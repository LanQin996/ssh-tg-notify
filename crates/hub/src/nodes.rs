use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use ssh_tg_common::{
    AgentConfig, Event, Grant, Host, LOOPBACK, label, now, sha256, timestamp, write_json,
};
use std::path::Path;

fn secret() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn add(db: &Connection, name: &str) -> Result<(i64, String)> {
    ensure!(label(name, 128), "分机名不能为空，最长 128 字节");
    let code = secret()?;
    db.execute(
        "INSERT INTO nodes(name,pair_hash,expires) VALUES(?,?,?)",
        params![name, sha256(&code), now() + 600],
    )?;
    Ok((db.last_insert_rowid(), code))
}

pub fn reissue(db: &Connection, id: i64) -> Result<String> {
    let code = secret()?;
    let updated = db.execute(
        "UPDATE nodes SET pair_hash=?,expires=? WHERE id=? AND revoked=0 AND secret_hash IS NULL",
        params![sha256(&code), now() + 600, id],
    )?;
    ensure!(updated == 1, "只能为未配对且未撤销的分机补发配对码");
    Ok(code)
}

pub fn rename(db: &Connection, id: i64, name: &str) -> Result<()> {
    ensure!(label(name, 128), "无效的分机名");
    ensure!(
        db.execute("UPDATE nodes SET name=? WHERE id=?", params![name, id])? == 1,
        "没有该分机"
    );
    Ok(())
}

pub fn revoke(db: &Connection, id: i64) -> Result<()> {
    let updated = db.execute(
        "UPDATE nodes SET revoked=1,pair_hash=NULL,expires=NULL,secret_hash=NULL WHERE id=?",
        [id],
    )?;
    ensure!(updated == 1, "没有该分机");
    Ok(())
}

pub fn provision_local(db: &mut Connection, name: &str, path: &Path) -> Result<()> {
    ensure!(!path.try_exists()?, "本机分机已配置，拒绝覆盖");
    ensure!(label(name, 128), "无效的本机名称");
    let tx = db.transaction()?;
    let credential = secret()?;
    tx.execute(
        "INSERT INTO nodes(name,secret_hash) VALUES(?,?)",
        params![name, sha256(&credential)],
    )?;
    let cfg = AgentConfig {
        hub_url: LOOPBACK.into(),
        node_id: tx.last_insert_rowid(),
        credential,
    };
    write_json(path, &cfg)?;
    tx.commit()?;
    Ok(())
}

/// Atomic compare-and-consume, including expiry and revocation. No plaintext in SQLite.
pub fn enroll(db: &Connection, code: &str, host: &Host) -> Result<Option<Grant>> {
    let credential = secret()?;
    let id = db
        .query_row(
            "UPDATE nodes SET pair_hash=NULL,expires=NULL,secret_hash=?1,hostname=?2,os=?3,seen=NULL
        WHERE pair_hash=?5 AND expires>?4 AND revoked=0 AND secret_hash IS NULL RETURNING id",
            params![
                sha256(&credential),
                host.hostname,
                host.os,
                now(),
                sha256(code)
            ],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id.map(|node_id| Grant {
        node_id,
        credential,
    }))
}

pub fn heartbeat(db: &Connection, digest: &str, host: &Host, notify: bool) -> Result<bool> {
    crate::presence::heartbeat_at(db, digest, host, now(), notify)
}

/// A login row is also the persistent Telegram outbox entry. Both are acknowledged
/// only after commit; retries from the same node cannot make a second entry.
/// sent is NULL for pending, zero for record-only, or the delivery timestamp.
pub fn ingest(
    db: &mut Connection,
    digest: &str,
    event: &Event,
    notify: bool,
) -> Result<Option<bool>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let id: Option<i64> = tx
        .query_row(
            "SELECT id FROM nodes WHERE secret_hash=? AND revoked=0",
            [digest],
            |r| r.get(0),
        )
        .optional()?;
    let Some(id) = id else { return Ok(None) };
    let enabled = crate::settings::load(&tx).unwrap_or_default().login_alerts
        && tx.query_row(
            "SELECT COALESCE((SELECT login FROM node_policy WHERE node=?),1)",
            [id],
            |r| r.get::<_, bool>(0),
        )?;
    if event.occurred_at < now() - crate::control::days(&tx)? * ssh_tg_common::DAY {
        return Ok(Some(false));
    }
    let inserted = tx.execute(
        "INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent)
        VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(node,event_id) DO NOTHING",
        params![
            id,
            event.id,
            event.occurred_at,
            event.offset_seconds,
            event.user,
            event.ip.to_string(),
            event.port,
            event.method,
            (!(notify && enabled)).then_some(0)
        ],
    )?;
    if enabled && inserted == 1 {
        tx.execute("INSERT INTO channel_queue(channel,node,kind,at,body)
            SELECT channel,id,'登录',?,name||' · SSH 登录：'||?||' · '||?||' · '||? FROM nodes CROSS JOIN active_channels WHERE id=?",
            params![event.occurred_at,event.user,event.ip.to_string(),event.method,id])?;
    }
    tx.commit()?;
    Ok(Some(inserted == 1))
}

pub fn list(db: &Connection, id: Option<i64>) -> Result<()> {
    let mut stmt = db.prepare("SELECT id,name,hostname,os,seen,revoked,secret_hash IS NOT NULL,expires FROM nodes WHERE ?1 IS NULL OR id=?1 ORDER BY id")?;
    let mut rows = stmt.query([id])?;
    let mut count = 0;
    println!("ID\t服务器名称\t主机名\t系统\t状态\t最后心跳 (UTC)");
    while let Some(r) = rows.next()? {
        let seen: Option<i64> = r.get(4)?;
        let state = if r.get::<_, bool>(5)? {
            "已撤销"
        } else if !r.get::<_, bool>(6)? {
            if r.get::<_, Option<i64>>(7)?.is_some_and(|t| t > now()) {
                "等待配对"
            } else {
                "配对码已过期"
            }
        } else if seen.is_some_and(|s| now() - s <= 180) {
            "在线"
        } else {
            "离线"
        };
        let last = seen.map(|t| timestamp(t, 0)).unwrap_or_else(|| "-".into());
        println!(
            "{}\t{}\t{}\t{}\t{state}\t{last}",
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?.as_deref().unwrap_or("-"),
            r.get::<_, Option<String>>(3)?.as_deref().unwrap_or("-")
        );
        count += 1;
    }
    ensure!(id.is_none() || count == 1, "没有该分机");
    Ok(())
}
