//! One explicitly scoped DNS integration. No agent secret, address or free-form message crosses this API.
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

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch("
 CREATE TABLE IF NOT EXISTS cert_app(id TEXT PRIMARY KEY, digest TEXT NOT NULL, origin TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS cert_scope(node INTEGER PRIMARY KEY REFERENCES nodes(id), total INTEGER, expiring INTEGER, failed INTEGER, seen INTEGER, updated INTEGER);
 CREATE TABLE IF NOT EXISTS cert_queue(id TEXT PRIMARY KEY,node INTEGER NOT NULL REFERENCES cert_scope(node) ON DELETE CASCADE,kind TEXT NOT NULL,created INTEGER NOT NULL,due INTEGER NOT NULL,sent INTEGER NOT NULL DEFAULT 0);
 CREATE INDEX IF NOT EXISTS cert_due ON cert_queue(sent,due);
 CREATE INDEX IF NOT EXISTS cert_cool ON cert_queue(node,kind,created);")?;
    Ok(())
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
}
pub fn change(c: &mut Connection, a: Change) -> Result<Value> {
    let t = c.transaction()?;
    let mut out = json!({});
    let exists = t.prepare("SELECT 1 FROM cert_app")?.exists([])?;
    match a.action.as_str() {
        "revoke" => {
            t.execute_batch("DELETE FROM cert_queue;DELETE FROM cert_scope;DELETE FROM cert_app;")?;
        }
        "rotate" if exists => {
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
                t.execute("UPDATE cert_app SET origin=?", [url])?;
            }
            t.execute_batch("DELETE FROM cert_queue;DELETE FROM cert_scope;")?;
            for id in a.nodes {
                ensure!(t.execute("INSERT INTO cert_scope(node) SELECT id FROM nodes WHERE id=? AND revoked=0 AND secret_hash IS NOT NULL",[id])?==1,"node");
            }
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
    Ok(json!({"origin":url,"nodes":rows}))
}
pub fn routes() -> Router<Db> {
    Router::new()
        .route("/api/v1/apps/info", get(info))
        .route("/api/v1/apps/nodes", get(nodes))
        .route("/api/v1/apps/cert-status", post(summary))
        .route("/api/v1/apps/alerts", post(alert))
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
    run(db, h, None, |_, id| {
        Ok(json!({"id":id,"version":1,"scopes":["nodes:read","cert-status:write","alerts:write"]}))
    })
    .await
}
async fn nodes(State(db): State<Db>, h: HeaderMap) -> Reply {
    run(db,h,None,|c,_|{
 let mut st=c.prepare("SELECT id,name,coalesce(os,''),coalesce(nodes.seen,0) FROM nodes JOIN cert_scope ON id=node WHERE revoked=0 AND secret_hash IS NOT NULL ORDER BY id")?;
 let rows=st.query_map([],|r|Ok(json!({"id":r.get::<_,i64>(0)?,"name":r.get::<_,String>(1)?,"os":r.get::<_,String>(2)?,"online":r.get::<_,i64>(3)?>=now()-180})))?.collect::<rusqlite::Result<Vec<_>>>()?;Ok(json!(rows))}).await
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
fn title(kind: &str) -> Option<&'static str> {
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
}
async fn alert(State(db): State<Db>, h: HeaderMap, Json(a): Json<Alert>) -> Reply {
    run(db,h,Some(a.node),move|c,_|{
 ensure!((16..=64).contains(&a.id.len())&&a.id.bytes().all(|b|b.is_ascii_alphanumeric())&&title(&a.kind).is_some(),"event");
 let ts=now();c.execute("DELETE FROM cert_queue WHERE created<?",[ts-7*86400])?;
 c.execute("INSERT OR IGNORE INTO cert_queue(id,node,kind,created,due) SELECT ?1,?2,?3,?4,?4 WHERE NOT EXISTS(SELECT 1 FROM cert_queue WHERE node=?2 AND kind=?3 AND created>?4-600)",params![a.id,a.node,a.kind,ts])?;Ok(json!({}))}).await
}
// Separate queue and rate budget: one template every 10 seconds; no Telegram controls.
pub async fn deliver(db: Db, bot: Telegram, chat: String) -> Result<()> {
    loop {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        let job=db.run(|c|Ok(c.query_row("SELECT q.id,n.name,q.kind FROM cert_queue q JOIN nodes n ON n.id=q.node JOIN cert_scope s ON s.node=q.node WHERE n.revoked=0 AND q.sent=0 AND q.due<=?1 AND q.created>?1-86400 ORDER BY q.due LIMIT 1",[now()],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).optional()?)).await?;
        if let Some((id, name, kind)) = job {
            let msg = format!(
                "【LanQin DNS】{}\n服务器：{}",
                title(&kind).unwrap_or("证书通知"),
                name
            );
            let res = bot
                .call(
                    "sendMessage",
                    json!({"chat_id":chat,"text":msg,"disable_web_page_preview":true}),
                )
                .await;
            let (done, delay) = match res {
                Ok(_) => (true, 0),
                Err(e) => (e.permanent(), e.retry_after.unwrap_or(60).clamp(30, 3600)),
            };
            db.run(move |c| {
                c.execute(
                    "UPDATE cert_queue SET sent=?,due=? WHERE id=?",
                    params![done, now() + delay as i64, id],
                )?;
                Ok(())
            })
            .await?;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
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
            },
        )?;
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            format!("Bearer {}", app["token"].as_str().unwrap()).parse()?,
        );
        let db = Db::new(c);
        let list = nodes(State(db.clone()), h.clone()).await.unwrap().0;
        assert_eq!(list, json!([{"id":1,"name":"one","os":"","online":false}]));
        let post = |id, kind: &str| {
            alert(
                State(db.clone()),
                h.clone(),
                Json(Alert {
                    node: id,
                    kind: kind.into(),
                    id: "EXAMPLEEVENTNUMBER01".into(),
                }),
            )
        };
        assert!(post(2, "rejected").await.is_err());
        assert!(post(1, "arbitrary").await.is_err());
        assert!(post(1, "rejected").await.is_ok());
        assert!(post(1, "rejected").await.is_ok());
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
        assert!(post(1, "deployed").await.is_err());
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
