//! Local control plane. File settings stay read-only; Web overrides are bound
//! to the installer's configuration so replacing it explicitly wins.
use crate::config::Config;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use ssh_tg_common::{now, sha256};

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch("CREATE TABLE IF NOT EXISTS console(
        id INTEGER PRIMARY KEY CHECK(id=1), base TEXT NOT NULL DEFAULT '',
        bot TEXT, days INTEGER NOT NULL DEFAULT 30, username TEXT);
    INSERT OR IGNORE INTO console(id) VALUES(1);
    CREATE TABLE IF NOT EXISTS setup(code TEXT PRIMARY KEY, origin TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS panel_password(id INTEGER PRIMARY KEY CHECK(id=1),base TEXT NOT NULL,digest TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS installation(id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL, admin TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS node_policy(node INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
        team TEXT NOT NULL DEFAULT '', login INTEGER NOT NULL DEFAULT 1, offline INTEGER NOT NULL DEFAULT 1,
        recovery INTEGER NOT NULL DEFAULT 1, version TEXT);
    CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,action TEXT NOT NULL,node INTEGER);
    CREATE TABLE IF NOT EXISTS delivery_history(seq INTEGER PRIMARY KEY,at INTEGER NOT NULL,channel TEXT NOT NULL,
        kind TEXT NOT NULL,code INTEGER NOT NULL,due INTEGER,node INTEGER);
    CREATE TABLE IF NOT EXISTS channel_queue(seq INTEGER PRIMARY KEY AUTOINCREMENT,channel TEXT NOT NULL,
        node INTEGER NOT NULL REFERENCES nodes(id), kind TEXT NOT NULL,at INTEGER NOT NULL,body TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,due INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS bot_state(kind TEXT PRIMARY KEY,at INTEGER NOT NULL,code INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS channel_targets(channel TEXT PRIMARY KEY,destination TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS channel_ready ON channel_queue(channel,due,seq);
    CREATE INDEX IF NOT EXISTS channel_order ON channel_queue(channel,node,seq);
    CREATE TRIGGER IF NOT EXISTS audit_add AFTER INSERT ON nodes BEGIN
        INSERT INTO audit(at,action,node) VALUES(unixepoch(),'新增分机',new.id); END;
    CREATE TRIGGER IF NOT EXISTS audit_name AFTER UPDATE OF name ON nodes WHEN new.name<>old.name BEGIN
        INSERT INTO audit(at,action,node) VALUES(unixepoch(),'重命名',new.id); END;
    CREATE TRIGGER IF NOT EXISTS audit_pair AFTER UPDATE OF pair_hash ON nodes WHEN new.pair_hash IS NOT NULL BEGIN
        INSERT INTO audit(at,action,node) VALUES(unixepoch(),'重发配对码',new.id); END;
    CREATE TRIGGER IF NOT EXISTS audit_enroll AFTER UPDATE OF secret_hash ON nodes WHEN new.secret_hash IS NOT NULL BEGIN
        INSERT INTO audit(at,action,node) VALUES(unixepoch(),'分机接入',new.id); END;
    CREATE TRIGGER IF NOT EXISTS audit_revoke AFTER UPDATE OF revoked ON nodes WHEN new.revoked=1 AND old.revoked=0 BEGIN
        INSERT INTO audit(at,action,node) VALUES(unixepoch(),'撤销分机',new.id);
        DELETE FROM channel_queue WHERE node=new.id; END;
    CREATE TEMP TABLE IF NOT EXISTS active_channels(channel TEXT PRIMARY KEY);
    CREATE TEMP TABLE IF NOT EXISTS runtime_flags(tg INTEGER NOT NULL,offline INTEGER NOT NULL,recovery INTEGER NOT NULL);
    INSERT INTO runtime_flags SELECT 1,1,1 WHERE NOT EXISTS(SELECT 1 FROM runtime_flags);
    CREATE TEMP TRIGGER IF NOT EXISTS filter_status BEFORE INSERT ON main.presence_outbox
    WHEN NOT (SELECT CASE new.recovered WHEN 1 THEN f.recovery AND COALESCE(p.recovery,1)
         ELSE f.offline AND COALESCE(p.offline,1) END FROM runtime_flags f LEFT JOIN node_policy p ON p.node=new.node)
    BEGIN SELECT RAISE(IGNORE); END;
    CREATE TEMP TRIGGER IF NOT EXISTS fanout_status AFTER INSERT ON main.presence_outbox BEGIN
        INSERT INTO channel_queue(channel,node,kind,at,body)
        SELECT channel,new.node,CASE new.recovered WHEN 1 THEN '恢复' ELSE '离线' END,new.occurred,
        name||CASE new.recovered WHEN 1 THEN ' 已恢复在线' ELSE ' 已离线' END
        FROM active_channels JOIN nodes ON nodes.id=new.node;
        DELETE FROM presence_outbox WHERE seq=new.seq AND (SELECT tg FROM runtime_flags)=0;
    END;")?;
    Ok(())
}

pub fn days(c: &Connection) -> Result<i64> {
    Ok(c.query_row("SELECT days FROM console WHERE id=1", [], |r| r.get(0))?)
}
pub fn audit(c: &Connection, action: &str, node: Option<i64>) -> Result<()> {
    c.execute(
        "INSERT INTO audit(at,action,node) VALUES(?,?,?)",
        params![now(), action, node],
    )?;
    Ok(())
}

pub fn profile(c: &Connection, base: &Config, activate: bool) -> Result<Config> {
    let fingerprint = sha256(serde_json::to_vec(base)?);
    let (prior, bot): (String, Option<String>) =
        c.query_row("SELECT base,bot FROM console WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let mut cfg = base.clone();
    if prior == fingerprint {
        if let Some(bot) = bot {
            cfg = serde_json::from_str(&bot)?;
            cfg.validate()?;
        }
    } else if activate {
        let tx = c.unchecked_transaction()?;
        if !prior.is_empty() {
            reset_delivery(&tx)?;
            crate::routing::clear(&tx)?;
        }
        tx.execute(
            "UPDATE console SET base=?,bot=NULL,username=NULL WHERE id=1",
            [fingerprint],
        )?;
        tx.commit()?;
    }
    Ok(cfg)
}
fn reset_delivery(c: &Connection) -> Result<()> {
    // Keep completed IDs for deduplication, but never hand pending alerts
    // to a replacement bot or recipient.
    c.execute_batch(
        "UPDATE logins SET sent=0 WHERE sent IS NULL;
    UPDATE cert_queue SET sent=1 WHERE sent=0;
    DELETE FROM presence_outbox; DELETE FROM bot_state;
    UPDATE tg_domains SET sent=1 WHERE sent=0;
    UPDATE tg_plan SET amount=0; UPDATE tg_policy SET generation=generation+1,retry=0;",
    )?;
    crate::presence::set_enabled(c, true)
}
pub fn save_bot(c: &mut Connection, cfg: &Config, username: Option<String>) -> Result<()> {
    cfg.validate()?;
    let tx = c.transaction()?;
    reset_delivery(&tx)?;
    if !cfg.paused && !crate::routing::same_target(&tx, cfg)? {
        crate::routing::clear(&tx)?;
    }
    tx.execute(
        "UPDATE console SET bot=?,username=COALESCE(?,username) WHERE id=1",
        params![serde_json::to_string(cfg)?, username],
    )?;
    tx.execute("UPDATE runtime_flags SET tg=?", [cfg.telegram_enabled()])?;
    audit(
        &tx,
        if cfg.paused {
            "停用 Telegram"
        } else {
            "更新 Telegram"
        },
        None,
    )?;
    tx.commit()?;
    Ok(())
}

pub fn track(c: &Connection, kind: &str, code: u16) -> Result<()> {
    c.execute(
        "INSERT OR REPLACE INTO bot_state(kind,at,code) VALUES(?,?,?)",
        params![kind, now(), code],
    )?;
    Ok(())
}
pub fn history(
    c: &Connection,
    channel: &str,
    kind: &str,
    code: u16,
    retry: Option<u64>,
    node: Option<i64>,
    job: Option<(String, u32)>,
) -> Result<()> {
    c.execute(
        "INSERT INTO delivery_history(at,channel,kind,code,due,node) VALUES(?,?,?,?,?,?)",
        params![
            now(),
            channel,
            kind,
            code,
            retry.map(|s| now() + s as i64),
            node
        ],
    )?;
    if let Some((key, attempt)) = job {
        c.execute(
            "INSERT INTO delivery_attempt(history,attempt,item) VALUES(?,?,?)",
            params![c.last_insert_rowid(), attempt, retry.map(|_| key)],
        )?;
    }
    Ok(())
}
pub fn status(c: &Connection, cfg: &Config, filter: &crate::delivery::Filter) -> Result<Value> {
    let username: Option<String> = c.query_row("SELECT username FROM console", [], |r| r.get(0))?;
    let issue: Option<i64> = c
        .query_row(
            "SELECT code FROM bot_state WHERE code<>200 ORDER BY at DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let checked: Option<i64> = c.query_row("SELECT max(at) FROM bot_state", [], |r| r.get(0))?;
    let last:Option<i64>=c.query_row("SELECT at FROM delivery_history WHERE channel='Telegram' AND code=200 ORDER BY seq DESC LIMIT 1",[],|r|r.get(0)).optional()?;
    let state = if cfg.bot_token.is_empty() {
        "未配置"
    } else if cfg.paused {
        "已手动停用"
    } else {
        match issue {
            Some(401 | 404) => "Token 无效",
            Some(409) => "轮询冲突",
            Some(400 | 403) => "通知目标不可用",
            Some(429) => "请求受限",
            Some(_) => "网络或服务异常",
            None if checked.is_none_or(|t| now() - t > 100) => "等待检测",
            None => "运行正常",
        }
    };
    let pending: i64 = c.query_row("SELECT count(*) FROM channel_queue", [], |r| r.get(0))?;
    let mut info = json!({"state":state,"username":username,"configured":!cfg.bot_token.is_empty(),"paused":cfg.paused,"admin_id":cfg.admin_id,"chat_id":cfg.chat_id,"checked":checked,"last":last,"issue":issue,"extra_pending":pending,"channels":crate::channels::available()});
    crate::delivery::report(c, filter, &mut info)?;
    info["routing"] = crate::routing::status(c, cfg)?;
    Ok(info)
}
