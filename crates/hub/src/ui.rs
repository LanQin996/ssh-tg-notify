//! Dashboard data routes. Mount only behind the panel authentication middleware.
use crate::{database::Db, nodes};
use anyhow::Result;
use axum::{
    Json, Router,
    body::{Bytes, HttpBody},
    extract::{
        DefaultBodyLimit, Path, Query, Request, State,
        rejection::{BytesRejection, JsonRejection, PathRejection, QueryRejection},
    },
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, ErrorCode, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_tg_common::{DAY, label, now};
use std::net::IpAddr;

#[derive(Clone)]
struct Ui {
    db: Db,
    public_url: String,
}

pub fn router(db: Db, public_url: String) -> Router {
    Router::new()
        .route("/ui-api/overview", get(overview))
        .route("/ui-api/logs", get(logs))
        .route("/ui-api/nodes", post(add))
        .route("/ui-api/nodes/{id}/pair", post(pair))
        .route("/ui-api/nodes/{id}/rename", post(rename))
        .route("/ui-api/nodes/{id}/revoke", post(revoke))
        .method_not_allowed_fallback(|| async {
            Error(StatusCode::METHOD_NOT_ALLOWED, "请求方法不支持")
        })
        .layer(DefaultBodyLimit::max(4096))
        .route_layer(middleware::from_fn(check_request))
        .with_state(Ui { db, public_url })
}

#[derive(Debug)]
struct Error(StatusCode, &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}

type Reply = Result<Json<Value>, Error>;
fn bad(msg: &'static str) -> Error {
    Error(StatusCode::BAD_REQUEST, msg)
}
fn db_error(err: anyhow::Error) -> Error {
    if let Some(sql) = err.downcast_ref::<rusqlite::Error>() {
        match sql {
            rusqlite::Error::QueryReturnedNoRows => {
                return Error(StatusCode::NOT_FOUND, "分机不存在");
            }
            _ if sql.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) => {
                return Error(StatusCode::CONFLICT, "分机名称已存在");
            }
            _ => (),
        }
    }
    Error(StatusCode::INTERNAL_SERVER_ERROR, "数据库操作失败，请重试")
}

async fn check_request(req: Request, next: Next) -> Response {
    if (req.uri().path() != "/ui-api/logs" && req.uri().query().is_some())
        || (req.method() != Method::POST && req.body().size_hint().exact() != Some(0))
    {
        return bad("请求含多余参数").into_response();
    }
    next.run(req).await
}

async fn overview(State(ui): State<Ui>) -> Reply {
    ui.db
        .read_main(move |db| snapshot(db, &ui.public_url, now(), ui.db.telegram_enabled))
        .await
        .map(Json)
        .map_err(db_error)
}

fn snapshot(
    db: &mut Connection,
    public_url: &str,
    at: i64,
    telegram_enabled: bool,
) -> Result<Value> {
    let tx = db.transaction()?;
    let mut online = 0;
    let mut total = 0;
    let mut list = Vec::new();
    let mut stmt = tx.prepare(
        "SELECT n.id,n.name,n.hostname,n.os,n.seen,n.revoked,n.secret_hash IS NOT NULL,n.expires,
         COALESCE(p.team,''),COALESCE(p.login,1),COALESCE(p.offline,1),COALESCE(p.recovery,1),
         o.version,o.previous,o.changed,o.health,
         (SELECT max(occurred) FROM logins WHERE node=n.id),
         s.node,s.total,s.expiring,s.failed,s.seen,s.updated,r.expires,t.tags,
         (SELECT max(until_at) FROM node_maintenance WHERE node=n.id AND started<=?1
          AND until_at>?1 AND n.revoked=0)
         FROM nodes n LEFT JOIN node_policy p ON p.node=n.id
         LEFT JOIN node_tags t ON t.node=n.id
         LEFT JOIN node_observation o ON o.node=n.id
         LEFT JOIN cert_scope s ON s.node=n.id
         LEFT JOIN cert_requests r ON r.node=n.id AND r.expires>?1 ORDER BY n.id",
    )?;
    let mut rows = stmt.query([at])?;
    while let Some(r) = rows.next()? {
        let seen: Option<i64> = r.get(4)?;
        let status = if r.get::<_, bool>(5)? {
            "revoked"
        } else if !r.get::<_, bool>(6)? {
            if r.get::<_, Option<i64>>(7)?
                .is_some_and(|expires| expires > at)
            {
                "pending"
            } else {
                "expired"
            }
        } else if seen.is_some_and(|last| last >= at - 180) {
            "online"
        } else {
            "offline"
        };
        online += i64::from(status == "online");
        total += i64::from(status != "revoked");
        let health = r
            .get::<_, Option<String>>(15)?
            .and_then(|raw| serde_json::from_str::<ssh_tg_common::NodeHealth>(&raw).ok());
        let cert = if let Some(id) = r.get::<_, Option<i64>>(17)? {
            Some(json!({
                "id":id, "total":r.get::<_,Option<i64>>(18)?,
                "expiring":r.get::<_,Option<i64>>(19)?, "failed":r.get::<_,Option<i64>>(20)?,
                "seen":r.get::<_,Option<i64>>(21)?, "updated":r.get::<_,Option<i64>>(22)?
            }))
        } else {
            None
        };
        list.push(json!({
            "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?,
            "hostname": r.get::<_, Option<String>>(2)?, "os": r.get::<_, Option<String>>(3)?,
            "seen": seen, "status": status, "team":r.get::<_,String>(8)?,
            "tags":r.get::<_,Option<String>>(24)?.map(|s| serde_json::from_str::<Vec<String>>(&s)).transpose()?.unwrap_or_default(),
            "maintenance_until":r.get::<_,Option<i64>>(25)?,
            "login":r.get::<_,bool>(9)?,"offline":r.get::<_,bool>(10)?,"recovery":r.get::<_,bool>(11)?,
            "version":r.get::<_,Option<String>>(12)?, "previous_version":r.get::<_,Option<String>>(13)?,
            "version_changed":r.get::<_,Option<i64>>(14)?, "health":health,
            "last_login":r.get::<_,Option<i64>>(16)?, "cert":cert, "cert_pending_until":r.get::<_,Option<i64>>(23)?
        }));
    }
    let midnight = at - (at + 8 * 3600).rem_euclid(DAY);
    let waiting: i64 = tx.query_row("SELECT count(*) FROM logins WHERE sent IS NULL", [], |r| {
        r.get(0)
    })?;
    let status_waiting = crate::presence::pending_count(&tx).ok();
    let (today,ips,active): (i64,i64,i64) = tx.query_row(
        "SELECT count(*),count(DISTINCT ip),count(DISTINCT node) FROM logins WHERE occurred BETWEEN ? AND ?",
        [midnight, at],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    )?;
    let start = at - at.rem_euclid(3600) - 23 * 3600;
    let mut trend = [0_i64; 24];
    let mut buckets = tx.prepare(
        "SELECT (occurred-?1)/3600, count(*) FROM logins
         WHERE occurred BETWEEN ?1 AND ?2 GROUP BY 1",
    )?;
    let mut rows = buckets.query([start, at])?;
    while let Some(r) = rows.next()? {
        trend[r.get::<_, usize>(0)?] = r.get(1)?;
    }
    let mut week = [0_i64; 7];
    let mut daily = tx.prepare(
        "SELECT (occurred-?1)/86400,count(*) FROM logins WHERE occurred BETWEEN ?1 AND ?2 GROUP BY 1"
    )?;
    let mut dates = daily.query([midnight - 6 * DAY, at])?;
    while let Some(r) = dates.next()? {
        week[r.get::<_, usize>(0)?] = r.get(1)?;
    }
    Ok(json!({
        "now": at, "public_url": public_url, "online": online, "total": total,
        "queue_limit":ssh_tg_common::QUEUE_LIMIT,
        "telegram_enabled": telegram_enabled,
        "ips":ips,"active":active,"days":crate::control::days(&tx)?,"version":env!("CARGO_PKG_VERSION"),
        "waiting": waiting, "status_waiting":status_waiting, "today": today, "trend": trend, "week":week, "nodes": list
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Delivery {
    Sent,
    Pending,
    Skipped,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    node: Option<i64>,
    user: Option<String>,
    ip: Option<IpAddr>,
    days: Option<u8>,
    page: Option<u32>,
    limit: Option<u16>,
    delivery: Option<Delivery>,
    flagged: Option<bool>,
    summary: Option<bool>,
    export: Option<bool>,
}

async fn logs(State(ui): State<Ui>, query: Result<Query<Filters>, QueryRejection>) -> Reply {
    let Query(f) = query.map_err(|_| bad("筛选条件格式不正确"))?;
    let (days, page, limit) = (
        f.days.unwrap_or(30),
        f.page.unwrap_or(1),
        f.limit.unwrap_or(10),
    );
    if !(1..=180).contains(&days)
        || page == 0
        || !(1..=100).contains(&limit)
        || f.node.is_some_and(|id| id < 1)
        || f.user.as_ref().is_some_and(|s| !label(s, 256))
    {
        return Err(bad("筛选条件超出范围"));
    }
    let exporting = f.export.unwrap_or(false);
    let limit = if exporting { 10000 } else { limit };
    let skip = if exporting {
        0
    } else {
        i64::from(page - 1) * i64::from(limit)
    };
    let ip = f.ip.map(|v| v.to_string());
    let sent = "(CASE WHEN a.leader IS NULL THEN l.sent ELSE parent.sent END)";
    let delivery = match f.delivery {
        Some(Delivery::Sent) => format!("{sent} > 0"),
        Some(Delivery::Pending) => format!("{sent} IS NULL"),
        Some(Delivery::Skipped) => format!("{sent} = 0"),
        None => "1".to_owned(),
    };
    let (data, audit_export) = ui.db
        .read_main(move |db| {
            let tx = db.transaction()?;
            let after = now() - i64::from(days) * DAY;
            let risk = if f.flagged.unwrap_or(false) { "a.reason<>''" } else { "1" };
            let filter = format!(
                "FROM logins l JOIN nodes n ON n.id=l.node
             LEFT JOIN login_notes a ON a.seq=l.seq LEFT JOIN logins parent ON parent.seq=a.leader
             WHERE l.occurred>=?1
            AND (?2 IS NULL OR l.node=?2) AND (?3 IS NULL OR l.username=?3)
             AND (?4 IS NULL OR l.ip=?4) AND {risk} AND {delivery}"
            );
            // Compact clients only need the returned row count, not a scan of
            // the whole retention period. Exports still enforce the global cap.
            let summary = !exporting && f.summary.unwrap_or(true);
            let counts = if summary {
                "count(*),count(NULLIF(a.reason,'')),count(DISTINCT l.username),count(DISTINCT l.ip)"
            } else {
                "count(*),NULL,NULL,NULL"
            };
            let (total, flagged, users, ips): (i64, Option<i64>, Option<i64>, Option<i64>) =
                if summary || exporting {
                    tx.query_row(
                        &format!("SELECT {counts} {filter}"),
                        params![after, f.node, f.user, ip],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )?
                } else {
                    (0, None, None, None)
                };
            if exporting && total > 10000 {
                return Ok((json!({"total":total,"items":[]}), false));
            }
            let mut stmt = tx.prepare(&format!(
                "SELECT l.seq,l.node,n.name,l.username,l.ip,l.port,l.method,l.occurred,
             l.utc_offset,{sent},
             COALESCE(a.reason,''),COALESCE(a.quiet,0),a.leader {filter}
             ORDER BY l.occurred DESC,l.seq DESC LIMIT ?5 OFFSET ?6"
            ))?;
            let mut rows = stmt.query(params![after, f.node, f.user, ip, limit, skip])?;
            let mut items = Vec::new();
            while let Some(r) = rows.next()? {
                let sent = r.get::<_, Option<i64>>(9)?;
                let note = r.get::<_, String>(10)?;
                let (risk, reason) = crate::login_rules::Risk::split(&note);
                items.push(json!({
                    "id": r.get::<_, i64>(0)?, "node": r.get::<_, i64>(1)?,
                    "name": r.get::<_, String>(2)?, "user": r.get::<_, String>(3)?,
                    "ip": r.get::<_, String>(4)?, "port": r.get::<_, u16>(5)?,
                    "method": r.get::<_, String>(6)?, "occurred": r.get::<_, i64>(7)?,
                    "offset": r.get::<_, i32>(8)?, "sent": sent.is_some_and(|t| t > 0),
                    "skipped": sent == Some(0), "risk":risk, "reason":reason,
                    "quiet":r.get::<_,bool>(11)?,"merged_into":r.get::<_,Option<i64>>(12)?
                }));
            }
            drop(rows);
            drop(stmt);
            tx.commit()?;
            let total = if summary || exporting { total } else { items.len() as i64 };
            Ok((json!({"total":total,"items":items,"flagged":flagged,"users":users,"ips":ips}), exporting))
        })
        .await
        .map_err(db_error)?;
    // Keep the long scan read-only. Do not release export data unless the
    // audit write succeeded; over-limit requests still return without one.
    if audit_export {
        ui.db
            .run(|db| crate::control::audit(db, "导出登录记录", None))
            .await
            .map_err(db_error)?;
    }
    Ok(Json(data))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}

fn default_hardening() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewNode {
    name: String,
    #[serde(default = "default_hardening")]
    hardening: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairOptions {
    #[serde(default = "default_hardening")]
    hardening: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

type Id = Result<Path<i64>, PathRejection>;
type NameBody = Result<Json<Name>, JsonRejection>;
type EmptyBody = Result<Bytes, BytesRejection>;
fn name(value: &str) -> Result<String, Error> {
    let name = value.trim().to_owned();
    if !label(&name, 128) {
        return Err(bad("分机名称不能为空，最长 128 字节"));
    }
    Ok(name)
}
fn id(path: Id) -> Result<i64, Error> {
    path.ok()
        .map(|Path(id)| id)
        .filter(|id| *id > 0)
        .ok_or_else(|| bad("分机编号不正确"))
}
fn empty(body: EmptyBody) -> Result<(), Error> {
    let data = body.map_err(|_| bad("请求正文过大"))?;
    if !data.is_empty() && serde_json::from_slice::<Empty>(&data).is_err() {
        return Err(bad("此操作无需参数"));
    }
    Ok(())
}

async fn add(State(ui): State<Ui>, body: Result<Json<NewNode>, JsonRejection>) -> Reply {
    let Json(request) = body.map_err(|_| bad("分机名称或防护选项格式不正确"))?;
    let name = name(&request.name)?;
    issue(ui, request.hardening, move |conn| nodes::add(conn, &name)).await
}
async fn pair(State(ui): State<Ui>, path: Id, body: EmptyBody) -> Reply {
    let data = body.map_err(|_| bad("请求正文过大"))?;
    let hardening = if data.is_empty() {
        default_hardening()
    } else {
        serde_json::from_slice::<PairOptions>(&data)
            .map_err(|_| bad("请仅提交布尔类型的防护选项"))?
            .hardening
    };
    let id = id(path)?;
    issue(ui, hardening, move |conn| {
        Ok((id, nodes::reissue(conn, id)?))
    })
    .await
}
async fn issue(
    ui: Ui,
    hardening: bool,
    operation: impl FnOnce(&Connection) -> Result<(i64, String)> + Send + 'static,
) -> Reply {
    ui.db
        .run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (id, code) = operation(&tx)?;
            let expires: i64 =
                tx.query_row("SELECT expires FROM nodes WHERE id=?", [id], |r| r.get(0))?;
            let install_command = crate::bootstrap::command(&ui.public_url, &code, hardening)?;
            tx.commit()?;
            Ok(json!({
                "id": id, "code": code, "expires": expires, "public_url": ui.public_url,
                "install_command": install_command, "hardening": hardening
            }))
        })
        .await
        .map(Json)
        .map_err(|e| {
            if e.downcast_ref::<rusqlite::Error>().is_some() {
                db_error(e)
            } else {
                Error(
                    StatusCode::CONFLICT,
                    "配对码生成失败，请检查分机是否存在且待配对",
                )
            }
        })
}
async fn rename(State(ui): State<Ui>, path: Id, body: NameBody) -> Reply {
    let Json(request) = body.map_err(|_| bad("请仅提交分机名称"))?;
    let (id, name) = (id(path)?, name(&request.name)?);
    change(ui, move |db| nodes::rename(db, id, &name)).await
}
async fn revoke(State(ui): State<Ui>, path: Id, body: EmptyBody) -> Reply {
    empty(body)?;
    let id = id(path)?;
    change(ui, move |db| nodes::revoke(db, id)).await
}
async fn change(
    ui: Ui,
    operation: impl FnOnce(&Connection) -> Result<()> + Send + 'static,
) -> Reply {
    ui.db.run(move |db| operation(db)).await.map_err(|e| {
        if e.downcast_ref::<rusqlite::Error>().is_some() {
            db_error(e)
        } else {
            Error(StatusCode::NOT_FOUND, "分机不存在")
        }
    })?;
    Ok(Json(json!({"ok":true})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database;
    use ssh_tg_common::{Host, hex_id, http_client};
    use tokio::net::TcpListener;

    fn memory() -> Connection {
        database::open(std::path::Path::new(":memory:")).unwrap()
    }

    async fn app(db: Db) -> String {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ui-api", socket.local_addr().unwrap());
        let ui = router(db, "https://notify.example.org".into());
        tokio::spawn(async move { axum::serve(socket, ui).await.unwrap() });
        url
    }

    async fn response(req: reqwest::RequestBuilder, status: u16) -> Value {
        let res = req.send().await.unwrap();
        assert_eq!(res.status(), status);
        let value = res.json::<Value>().await.unwrap();
        if status >= 400 {
            assert!(value["error"].is_string());
        }
        value
    }

    #[test]
    fn overview_buckets_utc_plus_eight_and_node_boundaries() {
        let mut db = memory();
        let midnight = DAY * 20_000 - 8 * 3600;
        let at = midnight + 300;
        db.execute(
            "INSERT INTO nodes(name,secret_hash,seen,expires,revoked) VALUES
            ('a','hash-a',?1,NULL,0),('b','hash-b',?2,NULL,0),('c',NULL,NULL,?3,0),
            ('d',NULL,NULL,?4,0),('e',NULL,?3,NULL,1)",
            params![at - 180, at - 181, at + 1, at],
        )
        .unwrap();
        for occurred in [
            midnight - 23 * 3600 - 1,
            midnight - 23 * 3600,
            midnight - 1,
            midnight,
            at,
        ] {
            db.execute(
                "INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method)
                VALUES(1,?1,?1,0,'alice','::1',22,'password')",
                [occurred],
            )
            .unwrap();
        }
        let data = snapshot(&mut db, "https://notify.example.org", at, true).unwrap();
        assert_eq!(data["online"], 1);
        assert_eq!(data["total"], 4);
        assert_eq!(data["today"], 2);
        assert_eq!(data["waiting"], 5);
        assert_eq!(data["trend"].as_array().unwrap().len(), 24);
        assert_eq!(data["trend"][0], 1);
        assert_eq!(data["trend"][22], 1);
        assert_eq!(data["trend"][23], 2);
        assert_eq!(data["week"][6], 2);
        assert_eq!(data["week"][5], 3);
        for (idx, status) in ["online", "offline", "pending", "expired", "revoked"]
            .iter()
            .enumerate()
        {
            assert_eq!(data["nodes"][idx]["status"], *status);
        }
        assert!(!data.to_string().contains("hash"));
    }

    #[tokio::test]
    async fn create_reissue_rename_and_revoke_match_cli() {
        let db = Db::new(memory());
        let base = app(db.clone()).await;
        let client = http_client().unwrap();
        let call = |path: &str| client.post(format!("{base}/nodes{path}"));
        let add = || call("").json(&json!({"name":"东京-01"}));
        let created = response(add(), 200).await;
        assert_eq!(created["hardening"], true);
        assert_eq!(created["id"], 1);
        assert_eq!(created["public_url"], "https://notify.example.org");
        assert!(hex_id(created["code"].as_str().unwrap()));
        assert_eq!(
            created["install_command"],
            crate::bootstrap::command(
                "https://notify.example.org",
                created["code"].as_str().unwrap(),
                true,
            )
            .unwrap()
        );
        assert!(created["expires"].as_i64().unwrap() > now());
        response(add(), 409).await;
        let paired = response(call("/1/pair"), 200).await;
        assert_eq!(paired["hardening"], true);
        assert_ne!(created["code"], paired["code"]);
        assert_ne!(created["install_command"], paired["install_command"]);
        db.run(move |c| {
            let host = Host {
                hostname: "web-01".into(),
                os: "Debian".into(),
            };
            assert!(nodes::enroll(c, created["code"].as_str().unwrap(), &host)?.is_none());
            assert!(nodes::enroll(c, paired["code"].as_str().unwrap(), &host)?.is_some());
            Ok(())
        })
        .await
        .unwrap();
        response(call("/1/pair"), 409).await;
        response(call("/1/rename").json(&json!({"name":"东京-02"})), 200).await;
        response(call("/1/revoke").json(&json!({})), 200).await;
        let overview = response(client.get(format!("{base}/overview")), 200).await;
        assert_eq!(overview["nodes"][0]["name"], "东京-02");
        assert_eq!(overview["nodes"][0]["status"], "revoked");
        assert_eq!(overview["total"], 0);
        assert!(!overview.to_string().contains("hash"));
    }

    #[tokio::test]
    async fn hardening_choices_apply_only_to_generated_commands() {
        let base = app(Db::new(memory())).await;
        let client = http_client().unwrap();
        let call = |path: &str, body: Value| client.post(format!("{base}/nodes{path}")).json(&body);
        for (path, body, enabled) in [
            ("", json!({"name":"opt-out", "hardening":false}), false),
            ("/1/pair", json!({}), true),
            ("/1/pair", json!({"hardening":false}), false),
            ("/1/pair", json!({"hardening":true}), true),
            ("", json!({"name":"opt-in", "hardening":true}), true),
        ] {
            let issued = response(call(path, body), 200).await;
            assert_eq!(issued["hardening"], enabled);
            assert_eq!(
                issued["install_command"]
                    .as_str()
                    .unwrap()
                    .contains(" --no-hardening"),
                !enabled
            );
        }
        for (path, body) in [
            ("", json!({"name":"bad", "hardening":"false"})),
            ("/1/pair", json!({"hardening":null})),
            ("/1/pair", json!({"name":"bad"})),
            ("/1/rename", json!({"name":"bad", "hardening":true})),
            ("/1/revoke", json!({"hardening":false})),
        ] {
            response(call(path, body), 400).await;
        }
    }

    #[tokio::test]
    async fn exact_filters_stable_pagination_and_strict_input() {
        let db = memory();
        nodes::add(&db, "web").unwrap();
        db.execute("INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent) VALUES
            (1,'e1',?1,28800,'alice','2001:db8::1',123,'publickey',NULL),
            (1,'e2',?1,28800,'bob','::1',456,'password',?1),
            (1,'e4',?2,0,'skipped','::1',789,'password',0),
            (1,'e3',?2,0,'alice','::1',789,'password',NULL)",params![now(),now()-8*DAY]).unwrap();
        let base = app(Db::new(db)).await;
        let client = http_client().unwrap();
        let logs = |q: &str| client.get(format!("{base}/logs?{q}"));
        let compact = response(logs("summary=false&limit=1"), 200).await;
        assert_eq!(compact["total"], 1);
        assert!(compact["ips"].is_null());
        assert_eq!(compact["items"][0]["id"], 2);
        let filtered = response(
            logs("node=1&days=7&ip=2001%3Adb8%3A%3A1&user=alice&delivery=pending"),
            200,
        )
        .await;
        assert_eq!(filtered["total"], 1);
        let exported = response(logs("export=true&limit=1&page=2&delivery=pending"), 200).await;
        assert_eq!(exported["items"].as_array().unwrap().len(), 2);
        assert_eq!(filtered["items"][0]["sent"], false);
        assert_eq!(filtered["items"][0]["offset"], 28800);
        let skipped = response(logs("delivery=skipped"), 200).await;
        assert_eq!(skipped["total"], 1);
        assert_eq!(skipped["items"][0]["skipped"], true);
        assert_eq!(skipped["items"][0]["sent"], false);
        assert_eq!(response(logs("delivery=pending"), 200).await["total"], 2);
        let page = response(logs("days=7&page=2&limit=1"), 200).await;
        assert_eq!(page["total"], 2);
        assert_eq!(page["items"][0]["id"], 1);
        assert_eq!(
            response(logs("delivery=sent"), 200).await["items"][0]["user"],
            "bob"
        );
        for q in [
            "unknown=1",
            "page=0",
            "days=181",
            "ip=not-an-ip",
            "delivery=other",
            "limit=101",
        ] {
            response(logs(q), 400).await;
        }
        response(
            client
                .post(format!("{base}/nodes"))
                .json(&json!({"name":"test","id":123})),
            400,
        )
        .await;
        response(
            client
                .post(format!("{base}/nodes/1/revoke"))
                .json(&json!({"name":"web"})),
            400,
        )
        .await;
        response(client.post(format!("{base}/nodes/1/revoke?node=2")), 400).await;
    }
}
