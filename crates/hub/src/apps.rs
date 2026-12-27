//! Scoped DNS integration. Certificate alerts may carry one DNS name, never a free-form message.
use crate::{bot::Telegram, database::Db};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_tg_common::{now, origin, sha256};
mod policy;
#[cfg(test)]
mod policy_tests;
use policy::Policy;

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch("
 CREATE TABLE IF NOT EXISTS cert_app(id TEXT PRIMARY KEY, digest TEXT NOT NULL, origin TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS cert_scope(node INTEGER PRIMARY KEY REFERENCES nodes(id), total INTEGER, expiring INTEGER, failed INTEGER, seen INTEGER, updated INTEGER);
 CREATE TABLE IF NOT EXISTS cert_queue(id TEXT PRIMARY KEY,node INTEGER NOT NULL REFERENCES cert_scope(node) ON DELETE CASCADE,kind TEXT NOT NULL,created INTEGER NOT NULL,due INTEGER NOT NULL,sent INTEGER NOT NULL DEFAULT 0);
 CREATE INDEX IF NOT EXISTS cert_due ON cert_queue(sent,due);
 CREATE INDEX IF NOT EXISTS cert_cool ON cert_queue(node,kind,created);")?;
    if !c
        .prepare("SELECT 1 FROM pragma_table_info('cert_queue') WHERE name='site'")?
        .exists([])?
    {
        c.execute_batch("ALTER TABLE cert_queue ADD COLUMN site TEXT;")?;
    }
    policy::init(c)
}
fn random() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b)?;
    Ok(sha256(b))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub code: String,
    action: String,
    origin: String,
    nodes: Vec<i64>,
    policy: Option<Policy>,
    expected: Option<String>,
}
pub fn change(c: &mut Connection, a: Change) -> Result<Value> {
    let t = c.transaction()?;
    let mut out = json!({});
    let exists = t.prepare("SELECT 1 FROM cert_app")?.exists([])?;
    if let Some(expected) = &a.expected {
        ensure!(
            policy::revision(&t)? == *expected,
            "授权已变更，请刷新后重试"
        );
    }
    match a.action.as_str() {
        "revoke" => {
            t.execute_batch("DELETE FROM cert_queue;DELETE FROM cert_scope;DELETE FROM cert_app;")?;
        }
        "rotate" if exists => {
            t.execute("DELETE FROM cert_requests", [])?;
            let token = random()?;
            t.execute("UPDATE cert_app SET digest=?", [sha256(&token)])?;
            out = json!({"token":token});
        }
        "create" | "scope" => {
            ensure!(
                exists == (a.action == "scope") && a.nodes.len() <= 500,
                "state"
            );
            let url = origin(&a.origin, false)?;
            if !exists {
                let token = random()?;
                t.execute(
                    "INSERT INTO cert_app VALUES(?,?,?)",
                    params![random()?, sha256(&token), url],
                )?;
                out = json!({"token":token})
            } else {
                t.execute("DELETE FROM cert_requests WHERE EXISTS(SELECT 1 FROM cert_app WHERE origin<>?)", [&url])?;
                t.execute("UPDATE cert_app SET origin=?", [url])?;
            }
            policy::apply(&t, &a.nodes, a.policy)?;
        }
        _ => anyhow::bail!("action"),
    };
    crate::control::audit(
        &t,
        match a.action.as_str() {
            "revoke" => "吊销证书应用",
            "rotate" => "轮换证书应用凭据",
            "scope" => "调整证书应用范围",
            _ => "创建证书应用",
        },
        None,
    )?;
    t.commit()?;
    Ok(out)
}
pub fn status(c: &Connection) -> Result<Value> {
    let url: Option<String> = c
        .query_row("SELECT origin FROM cert_app", [], |r| r.get(0))
        .optional()?;
    let mut q=c.prepare("SELECT node,total,expiring,failed,cert_scope.seen,updated FROM cert_scope JOIN nodes ON nodes.id=node WHERE revoked=0 ORDER BY node")?;
    let rows=q.query_map([],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"total":r.get::<_,Option<i64>>(1)?,"expiring":r.get::<_,Option<i64>>(2)?,"failed":r.get::<_,Option<i64>>(3)?,"seen":r.get::<_,Option<i64>>(4)?,"updated":r.get::<_,Option<i64>>(5)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let pending: i64 = c.query_row(
        "SELECT count(*) FROM cert_requests WHERE expires>?",
        [now()],
        |r| r.get(0),
    )?;
    Ok(
        json!({"origin":url,"nodes":rows,"policy":policy::read(c)?,"pending":pending,"revision":policy::revision(c)?}),
    )
}
pub fn routes() -> Router<Db> {
    Router::new()
        .route("/api/v1/apps/info", get(info))
        .route("/api/v1/apps/nodes", get(nodes))
        .route("/api/v1/cert-pair", post(request_pair))
        .route("/api/v1/apps/pair-claim", post(claim_pair))
        .route("/api/v1/apps/cert-status", post(summary))
        .route("/api/v1/apps/alerts", post(incoming))
}
type Reply = Result<Json<Value>, StatusCode>;
async fn run(
    db: Db,
    h: HeaderMap,
    node: Option<i64>,
    op: impl FnOnce(&mut Connection, String) -> Result<Value> + Send + 'static,
) -> Reply {
    let hash = crate::api::digest(&h)?;
    db.run(move|c|{let id=c.query_row("SELECT id FROM cert_app WHERE digest=?",[hash],|r|r.get(0))?;
 if let Some(n)=node{ensure!(c.prepare("SELECT 1 FROM cert_scope JOIN nodes ON node=nodes.id WHERE node=? AND revoked=0 AND secret_hash IS NOT NULL")?.exists([n])?,"scope")};op(c,id)}).await.map(Json).map_err(|_|StatusCode::FORBIDDEN)
}
async fn info(State(db): State<Db>, h: HeaderMap) -> Reply {
    run(db, h, None, |c, id| {
        Ok(json!({
            "id": id, "version": 1, "alert_site": true,
            "domain_alerts": crate::routing::accept_domains(c)?,
            "scopes": ["nodes:read", "cert-status:write", "alerts:write"]
        }))
    })
    .await
}
async fn nodes(State(db): State<Db>, h: HeaderMap) -> Reply {
    run(db,h,None,|c,_|{
        let mut st=c.prepare("SELECT n.id,n.name,coalesce(n.os,''),coalesce(n.seen,0),p.challenge,p.expires,s.node IS NULL,p.associate
            FROM nodes n LEFT JOIN cert_scope s ON n.id=s.node
            LEFT JOIN cert_requests p ON p.node=n.id AND p.expires>?1
            WHERE (s.node IS NOT NULL OR p.node IS NOT NULL) AND n.revoked=0 AND n.secret_hash IS NOT NULL ORDER BY n.id")?;
        let rows=st.query_map([now()],|r|{
            let mut row=json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"os":r.get::<_,String>(2)?,"online":r.get::<_,i64>(3)?>=now()-180});
            if let Some(hash)=r.get::<_,Option<String>>(4)?{
                row["pairing"]=json!(hash);row["expires"]=json!(r.get::<_,i64>(5)?);
                if r.get::<_,bool>(6)? {row["pending"]=json!(true);}
                if r.get::<_,bool>(7)? {row["associate"]=json!(true);}
            }
            Ok(row)
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!(rows))
    }).await
}

// Only the node knows the random verifier. The SSH credential authenticates
// this one request to its own Hub, never to the DNS application.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairRequest {
    challenge: String,
    #[serde(default)]
    associate: bool,
}
async fn request_pair(State(db): State<Db>, h: HeaderMap, Json(req): Json<PairRequest>) -> Reply {
    let hash = crate::api::digest(&h)?;
    if !ssh_tg_common::hex_id(&req.challenge)
        || req.challenge.bytes().any(|v| v.is_ascii_uppercase())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    db.run(move |c| policy::request(c, hash, req))
        .await
        .map(Json)
        .map_err(|_| StatusCode::FORBIDDEN)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    node: i64,
    #[serde(default)]
    associate: bool,
    challenge: String,
    app: String,
    origin: String,
}
async fn claim_pair(State(db): State<Db>, h: HeaderMap, Json(q): Json<Claim>) -> Reply {
    run(db, h, None, move |c, id| policy::claim(c, id, q)).await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    node: i64,
    total: u16,
    expiring: u16,
    failed: u16,
    seen: i64,
}
async fn summary(State(db): State<Db>, h: HeaderMap, Json(s): Json<Summary>) -> Reply {
    run(db, h, Some(s.node), move |c, _| {
        ensure!(
            s.expiring <= s.total
                && s.failed <= s.total
                && s.total <= 64
                && (0..=now() + 300).contains(&s.seen),
            "range"
        );
        c.execute(
            "UPDATE cert_scope SET total=?,expiring=?,failed=?,seen=?,updated=? WHERE node=?",
            params![s.total, s.expiring, s.failed, s.seen, now(), s.node],
        )?;
        Ok(json!({}))
    })
    .await
}
pub(crate) fn title(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "deployed" => "证书部署成功",
        "connected" => "证书组件已接入",
        "offline" => "证书组件超过 60 分钟未同步",
        "recovered" => "证书组件恢复同步",
        "failed" => "证书签发失败",
        "interrupted" => "签发中断，请核对验证记录",
        "expiring" => "证书即将到期",
        "deploy_failed" => "部署失败",
        "rolled_back" => "部署失败，已回滚",
        "rollback_failed" => "回滚失败，请立即检查",
        "rejected" => "节点拒绝证书",
        "drift" => "检测到证书指纹变化，续签已暂停",
        _ => return None,
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Alert {
    id: String,
    node: i64,
    kind: String,
    #[serde(default)]
    site: Option<String>,
}

// Accept a canonical ASCII SAN, not a URL, IP address or display label.
pub(crate) fn valid_site(site: &str) -> bool {
    let host = site.strip_prefix("*.").unwrap_or(site);
    site.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Incoming {
    Node(Alert),
    Domains(crate::routing::DomainBatch),
}

async fn incoming(db: State<Db>, h: HeaderMap, Json(body): Json<Incoming>) -> Reply {
    match body {
        Incoming::Node(a) => alert(db, h, Json(a)).await,
        Incoming::Domains(batch) => run(db.0, h, None, move |c, app| batch.store(c, app)).await,
    }
}

async fn alert(State(db): State<Db>, h: HeaderMap, Json(a): Json<Alert>) -> Reply {
    let enabled = db.telegram_enabled;
    run(db, h, Some(a.node), move |c, _| {
        ensure!(
            (16..=64).contains(&a.id.len())
                && a.id.bytes().all(|b| b.is_ascii_alphanumeric())
                && title(&a.kind).is_some(),
            "event"
        );
        if let Some(site) = &a.site {
            ensure!(
                !matches!(a.kind.as_str(), "connected" | "offline" | "recovered")
                    && valid_site(site),
                "site"
            );
        }
        // Also check the connection-local flag: a pause may have committed
        // while this request was waiting for the database.
        if enabled {
            c.execute(
                "INSERT OR IGNORE INTO cert_queue(id,node,kind,created,due,site)
                 SELECT ?1,?2,?3,?4,?4,?5 WHERE (SELECT tg FROM runtime_flags)=1
                 AND NOT EXISTS(SELECT 1 FROM cert_queue WHERE node=?2 AND kind=?3 AND site IS ?5 AND created>?4-600)",
                params![a.id, a.node, a.kind, now(), a.site],
            )?;
        }
        Ok(json!({}))
    })
    .await
}
// Separate queue and rate budget: one template every 10 seconds; no Telegram controls.
pub async fn deliver(db: Db, bot: Telegram, chat: String) -> Result<()> {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        deliver_one(&db, &bot, &chat).await?;
    }
}

async fn deliver_one(db: &Db, bot: &Telegram, chat: &str) -> Result<()> {
    let job = db
        .run(|c| {
            if crate::routing::active(c)? {
                return Ok(None);
            }
            Ok(c.query_row(
                "SELECT q.id,n.name,q.kind,q.node,q.attempts,q.site FROM cert_queue q
                 JOIN nodes n ON n.id=q.node JOIN cert_scope s ON s.node=q.node
                 WHERE n.revoked=0 AND q.sent=0 AND q.due<=?1 AND q.created>?1-86400
                 ORDER BY q.due LIMIT 1",
                [now()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, u32>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .optional()?)
        })
        .await?;
    if let Some((id, name, kind, node, attempts, site)) = job {
        let mut msg = format!(
            "【LanQin DNS】{}\n服务器：{}",
            title(&kind).unwrap_or("证书通知"),
            name
        );
        if let Some(site) = site {
            msg.push_str("\n证书域名：");
            msg.push_str(&site);
        }
        let res = bot
            .call(
                "sendMessage",
                json!({"chat_id":chat,"text":msg,"disable_web_page_preview":true}),
            )
            .await;
        let (code, retry) = match res {
            Ok(_) => (200, None),
            Err(e) if e.permanent() => (e.code, None),
            Err(e) => (e.code, Some(e.retry_after.unwrap_or(60).clamp(30, 3600))),
        };
        db.run(move |c| {
            let tx = c.transaction()?;
            if tx.execute(
                "UPDATE cert_queue SET sent=?,due=?,attempts=attempts+1 WHERE id=? AND node=? AND sent=0",
                params![retry.is_none(), now() + retry.unwrap_or(0) as i64, id, node],
            )? == 1
            {
                crate::control::history(&tx, "Telegram", "证书", code, retry, Some(node),Some((id,attempts+1)))?;
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_site_is_one_canonical_dns_name() {
        for site in ["example.org", "*.xn--bcher-kva.example", "x-1.example.org"] {
            assert!(valid_site(site));
        }
        for site in [
            "",
            "*.localhost",
            "*.*.example.org",
            "192.0.2.10",
            "*.192.0.2.10",
            "example.org.",
            "example..org",
            "-invalid.example.org",
            "A.example.org",
            "https://example.org",
            "example.org\nmessage",
            &format!("{}.org", "a".repeat(64)),
            &format!("*.{}org", "a.".repeat(125)),
        ] {
            assert!(!valid_site(site), "{site:?}");
        }
    }

    #[tokio::test]
    async fn cert_alerts_never_follow_a_recipient_change_or_pause() -> Result<()> {
        use crate::{config::Config, control};
        let c = crate::database::open(std::path::Path::new(":memory:"))?;
        let mut cfg = Config::from_input(&b"https://test.example.org\n\n\n\nlocal\n"[..], None)?;
        cfg.bot_token = "123:test".into();
        cfg.admin_id = 42;
        cfg.chat_id = "42".into();
        control::profile(&c, &cfg, true)?;
        c.execute(
            "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'one','a')",
            [],
        )?;
        let token = "a".repeat(64);
        c.execute(
            "INSERT INTO cert_app VALUES('test',?,'https://dns.example.test')",
            [sha256(&token)],
        )?;
        c.execute("INSERT INTO cert_scope(node) VALUES(1)", [])?;
        let mut h = HeaderMap::new();
        h.insert("authorization", format!("Bearer {token}").parse()?);
        let db = Db::new(c);
        let send = |kind: &str| {
            alert(
                State(db.clone()),
                h.clone(),
                Json(Alert {
                    node: 1,
                    kind: kind.into(),
                    id: sha256(kind),
                    site: None,
                }),
            )
        };
        let save = |cfg: Config| db.run(move |c| control::save_bot(c, &cfg, None));
        let pending = || {
            db.run(|c| {
                Ok(
                    c.query_row("SELECT count(*) FROM cert_queue WHERE sent=0", [], |r| {
                        r.get::<_, i64>(0)
                    })?,
                )
            })
        };
        assert!(send("expiring").await.is_ok());
        assert_eq!(pending().await?, 1);
        cfg.chat_id = "43".into();
        save(cfg.clone()).await?;
        assert_eq!(pending().await?, 0);
        assert!(send("offline").await.is_ok());
        assert_eq!(pending().await?, 1);
        cfg.paused = true;
        save(cfg.clone()).await?;
        assert!(send("failed").await.is_ok());
        assert_eq!(pending().await?, 0);
        cfg.paused = false;
        save(cfg.clone()).await?;
        assert_eq!(pending().await?, 0);

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let app = Router::new().route(
            "/sendMessage",
            post(move |Json(v): Json<Value>| async move {
                tx.send(v).unwrap();
                Json(json!({"ok":true,"result":{"message_id":1}}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let bot = Telegram::mock(format!("http://{}", listener.local_addr()?));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        deliver_one(&db, &bot, &cfg.chat_id).await?;
        assert!(rx.try_recv().is_err());
        assert!(send("recovered").await.is_ok());
        deliver_one(&db, &bot, &cfg.chat_id).await?;
        let received = rx.try_recv()?;
        assert_eq!(received["chat_id"], "43");
        assert_eq!(
            received["text"],
            "【LanQin DNS】证书组件恢复同步\n服务器：one"
        );
        assert_eq!(pending().await?, 0);

        // A second certificate on the same server must not be suppressed by
        // the ten-minute cooldown. Duplicate events for one site still coalesce.
        let deployed = |id: &str, site: &str| {
            let body = json!({"id": sha256(id), "node": 1, "kind": "deployed", "site": site});
            alert(
                State(db.clone()),
                h.clone(),
                Json(serde_json::from_value(body).unwrap()),
            )
        };
        assert!(deployed("first", "www.example.org").await.is_ok());
        assert!(deployed("retry", "www.example.org").await.is_ok());
        assert_eq!(pending().await?, 1);
        deliver_one(&db, &bot, &cfg.chat_id).await?;
        assert!(deployed("second", "*.example.net").await.is_ok());
        deliver_one(&db, &bot, &cfg.chat_id).await?;
        for site in ["www.example.org", "*.example.net"] {
            let body = rx.try_recv()?;
            assert_eq!(body["chat_id"], "43");
            assert_eq!(
                body["text"],
                format!("【LanQin DNS】证书部署成功\n服务器：one\n证书域名：{site}")
            );
        }
        assert_eq!(pending().await?, 0);
        let status = db
            .run(move |c| control::status(c, &cfg, &Default::default()))
            .await?;
        assert_eq!(status["events"][0]["kind"], "证书");
        assert_eq!(status["events"][0]["code"], 200);
        Ok(())
    }

    #[tokio::test]
    async fn pairing_is_scoped_expiring_and_single_use() -> Result<()> {
        let mut conn = crate::database::open(std::path::Path::new(":memory:"))?;
        let ssh = "a".repeat(64);
        let other = "b".repeat(64);
        conn.execute(
            "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'one',?1),(2,'two',?2)",
            params![sha256(&ssh), sha256(&other)],
        )?;
        let host = "https://dns.example.test";
        let grant = change(
            &mut conn,
            Change {
                code: String::new(),
                action: "create".into(),
                origin: host.into(),
                nodes: vec![1],
                policy: None,
                expected: None,
            },
        )?;
        let headers = |key: &str| {
            let mut h = HeaderMap::new();
            h.insert("authorization", format!("Bearer {key}").parse().unwrap());
            h
        };
        let app = headers(grant["token"].as_str().unwrap());
        let db = Db::new(conn);
        let id = info(State(db.clone()), app.clone()).await.unwrap().0["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let ask = |key: &str, proof: &str| {
            request_pair(
                State(db.clone()),
                headers(key),
                Json(PairRequest {
                    challenge: sha256(proof),
                    associate: false,
                }),
            )
        };
        let claim = |proof: &str, origin: &str| {
            claim_pair(
                State(db.clone()),
                app.clone(),
                Json(Claim {
                    node: 1,
                    associate: false,
                    app: id.clone(),
                    challenge: sha256(proof),
                    origin: origin.into(),
                }),
            )
        };
        assert!(ask(&other, "wrong").await.is_err());
        assert_eq!(
            ask(&ssh, "old").await.unwrap().0,
            json!({"node":1,"url":host})
        );
        assert!(ask(&ssh, "fresh").await.is_ok());
        let rows = nodes(State(db.clone()), app.clone()).await.unwrap().0;
        assert_eq!(rows[0]["pairing"], sha256("fresh"));
        assert!(!rows.to_string().contains("fresh"));
        assert!(claim("old", host).await.is_err());
        assert!(claim("fresh", "https://other.example.test").await.is_err());
        assert!(claim("fresh", host).await.is_ok());
        assert!(claim("fresh", host).await.is_err());
        assert!(ask(&ssh, "expired").await.is_ok());
        db.run(|db| {
            db.execute("UPDATE cert_requests SET expires=0", [])?;
            Ok(())
        })
        .await?;
        assert!(claim("expired", host).await.is_err());
        assert!(ask(&ssh, "revoked").await.is_ok());
        db.run(|db| {
            crate::nodes::revoke(db, 1)?;
            Ok(())
        })
        .await?;
        assert!(claim("revoked", host).await.is_err());
        assert!(ask(&ssh, "again").await.is_err());
        Ok(())
    }
    #[tokio::test]
    async fn scope_and_fixed_events() -> Result<()> {
        let mut c = crate::database::open(std::path::Path::new(":memory:"))?;
        c.execute_batch(
            "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'one','a'),(2,'two','b');",
        )?;
        let app = change(
            &mut c,
            Change {
                action: "create".into(),
                code: String::new(),
                nodes: vec![1],
                origin: "https://dns.example.test".into(),
                policy: None,
                expected: None,
            },
        )?;
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            format!("Bearer {}", app["token"].as_str().unwrap()).parse()?,
        );
        let db = Db::new(c);
        let capabilities = info(State(db.clone()), h.clone()).await.unwrap().0;
        assert_eq!(capabilities["alert_site"], true);
        let list = nodes(State(db.clone()), h.clone()).await.unwrap().0;
        assert_eq!(list, json!([{"id":1,"name":"one","os":"","online":false}]));
        let post = |id, kind: &str, site: Option<&str>| {
            alert(
                State(db.clone()),
                h.clone(),
                Json(Alert {
                    node: id,
                    kind: kind.into(),
                    id: "EXAMPLEEVENTNUMBER01".into(),
                    site: site.map(str::to_owned),
                }),
            )
        };
        assert!(post(2, "rejected", Some("example.org")).await.is_err());
        assert!(post(1, "arbitrary", None).await.is_err());
        assert!(post(1, "deployed", Some("free text")).await.is_err());
        for kind in ["connected", "offline", "recovered"] {
            assert!(post(1, kind, Some("example.org")).await.is_err());
        }
        assert!(post(1, "rejected", None).await.is_ok());
        assert!(post(1, "rejected", None).await.is_ok());
        assert_eq!(
            db.run(
                |c| Ok(c.query_row("SELECT count(*) FROM cert_queue", [], |r| r
                    .get::<_, i64>(0))?)
            )
            .await?,
            1
        );
        db.run(|c| {
            c.execute("UPDATE nodes SET revoked=1", [])?;
            Ok(())
        })
        .await?;
        assert!(post(1, "deployed", None).await.is_err());
        Ok(())
    }
    #[test]
    fn scopes_and_rotation() -> Result<()> {
        let mut c = crate::database::open(std::path::Path::new(":memory:"))?;
        c.execute(
            "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'one','test')",
            [],
        )?;
        let cmd = |v: &str| Change {
            code: String::new(),
            action: v.into(),
            nodes: vec![1],
            origin: "https://dns.example.com".into(),
            policy: None,
            expected: None,
        };
        let a = change(&mut c, cmd("create"))?;
        let b = change(&mut c, cmd("rotate"))?;
        assert_ne!(a, b);
        assert_eq!(status(&c)?["nodes"][0]["id"], 1);
        change(&mut c, cmd("revoke"))?;
        assert!(status(&c)?["origin"].is_null());
        Ok(())
    }
}
