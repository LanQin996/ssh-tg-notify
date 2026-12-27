//! Persist the open outage separately from its delivery queue. Acknowledging or
//! expiring a notification must never re-arm the same outage on the next scan.
use crate::{
    database::{Db, Pending},
    settings,
};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use ssh_tg_common::{HEARTBEAT, Host, RETENTION, now, timestamp};
use std::time::Duration;

const STALE: i64 = 180;

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS presence_down (
            node INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
            last_seen INTEGER NOT NULL, notify INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS presence_outbox (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            node INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
            last_seen INTEGER NOT NULL, occurred INTEGER NOT NULL, recovered INTEGER NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS presence_order ON presence_outbox(node,seq);
        CREATE TEMP TABLE IF NOT EXISTS presence_start (until_at INTEGER NOT NULL);",
    )?;
    Ok(())
}

/// Called inside the settings transaction, only on a change of the switch.
/// On re-enable, baseline existing outages silently, including those that began
/// while the Hub was stopped. Their matching recoveries must also stay silent.
pub fn set_enabled(db: &Connection, enabled: bool) -> Result<()> {
    db.execute("DELETE FROM presence_outbox", [])?;
    db.execute("DELETE FROM presence_down", [])?;
    if enabled {
        db.execute(
            "INSERT INTO presence_down(node,last_seen,notify)
             SELECT id,seen,0 FROM nodes WHERE revoked=0 AND secret_hash IS NOT NULL AND seen<?",
            [now() - STALE],
        )?;
    }
    Ok(())
}

fn scan(db: &Connection, at: i64) -> Result<bool> {
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    if !settings::load(&tx)?.status_alerts {
        return Ok(false);
    }
    // Evaluate the whole outage, not just the instant of this scan: a restart
    // or a short window may put the first scan after maintenance has ended.
    let changed = tx.execute(
        "INSERT INTO presence_outbox(node,last_seen,occurred,recovered)
         SELECT id,seen,?1,0 FROM nodes WHERE revoked=0 AND secret_hash IS NOT NULL
           AND seen<?2 AND NOT EXISTS (SELECT 1 FROM presence_down WHERE node=nodes.id)
           AND NOT EXISTS (SELECT 1 FROM node_maintenance WHERE node=nodes.id
                           AND started<=?1 AND until_at>nodes.seen+?3)",
        params![at, at - STALE, STALE + 1],
    )?;
    // Track the outage even when only recovery notifications are enabled.
    tx.execute(
        "INSERT OR IGNORE INTO presence_down(node,last_seen,notify)
         SELECT id,seen,1 FROM nodes WHERE revoked=0 AND secret_hash IS NOT NULL AND seen<?",
        [at - STALE],
    )?;
    tx.commit()?;
    Ok(changed > 0)
}

/// Grace is connection-local: opening the DB in a separate CLI must not restart
/// the running Hub's timer. Already-announced outages still recover immediately.
pub fn start_grace(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM presence_start", [])?;
    conn.execute(
        "INSERT INTO presence_start VALUES(?)",
        [now() + HEARTBEAT as i64],
    )?;
    Ok(())
}

pub async fn monitor(db: Db) -> Result<()> {
    tokio::time::sleep(Duration::from_secs(HEARTBEAT)).await;
    loop {
        if db.run(|conn| scan(conn, now())).await? {
            db.ready.notify_one();
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

pub fn heartbeat_at(
    db: &Connection,
    digest: &str,
    host: &Host,
    at: i64,
    notify: bool,
) -> Result<bool> {
    // Read the previous timestamp and commit the heartbeat and both possible
    // transitions together. In particular, don't lose a gap between two scans.
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    let row = tx.query_row(
        "SELECT n.id,COALESCE(d.last_seen,n.seen),d.notify FROM nodes n LEFT JOIN presence_down d ON d.node=n.id
         WHERE n.secret_hash=? AND n.revoked=0",
        [digest],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<bool>>(2)?)),
    )
    .optional()?;
    let Some((id, previous, outage)) = row else {
        return Ok(false);
    };
    // The node's last heartbeat is the open interval. Persist it as history
    // before overwriting seen, independently of the notification switches.
    if let Some(seen) = previous
        && seen < at - STALE
    {
        tx.execute(
            "INSERT OR IGNORE INTO node_outages(node,last_seen,recovered) VALUES(?,?,?)",
            params![id, seen, at],
        )?;
    }
    if let Some(seen) = previous
        && notify
        && outage != Some(false)
        && (outage.is_some() || seen < at - STALE)
        && !tx
            .prepare_cached(
                "SELECT 1 FROM node_maintenance WHERE node=? AND started<=? AND until_at>?",
            )?
            .exists(params![id, at, seen + STALE + 1])?
        && settings::load(&tx).is_ok_and(|prefs| prefs.status_alerts)
    {
        let missed = outage.is_none()
            && !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM presence_start WHERE until_at>?)",
                [at],
                |r| r.get::<_, bool>(0),
            )?;
        if missed {
            tx.execute(
                "INSERT INTO presence_outbox(node,last_seen,occurred,recovered) VALUES(?,?,?,0)",
                params![id, seen, seen + STALE + 1],
            )?;
        }
        if missed || outage == Some(true) {
            tx.execute(
                "INSERT INTO presence_outbox(node,last_seen,occurred,recovered) VALUES(?,?,?,1)",
                params![id, seen, at],
            )?;
        }
    }
    if outage.is_some() {
        tx.execute("DELETE FROM presence_down WHERE node=?", [id])?;
    }
    tx.execute(
        "UPDATE nodes SET hostname=?,os=?,seen=? WHERE id=?",
        params![host.hostname, host.os, at, id],
    )?;
    tx.commit()?;
    Ok(true)
}

pub fn history(db: &Connection, id: i64, at: i64) -> Result<Value> {
    let mut stmt = db.prepare(
        "SELECT seen AS last_seen,NULL AS recovered FROM nodes
         WHERE id=?1 AND revoked=0 AND secret_hash IS NOT NULL AND seen<?2
         UNION ALL
         SELECT last_seen,recovered FROM node_outages WHERE node=?1 AND recovered>=?3
         ORDER BY last_seen DESC LIMIT 20",
    )?;
    let cutoff = at - crate::control::days(db)? * ssh_tg_common::DAY;
    let rows = stmt.query_map(params![id, at - STALE, cutoff], |r| {
        let last_seen: i64 = r.get(0)?;
        Ok(json!({"offline_at": last_seen + STALE + 1, "recovered": r.get::<_,Option<i64>>(1)?}))
    })?;
    Ok(json!({"now":at, "outages":rows.collect::<rusqlite::Result<Vec<_>>>()?}))
}

pub fn next_pending(db: &mut Connection) -> Result<Option<Pending>> {
    if !settings::load(db)?.status_alerts {
        return Ok(None);
    }
    let at = now();
    // A retry blocks only later transitions of the same node, not other nodes.
    let item = db.query_row(
        "SELECT o.seq,o.attempts,n.name,o.last_seen,o.occurred,o.recovered
         FROM presence_outbox o JOIN nodes n ON n.id=o.node
         WHERE n.revoked=0 AND n.secret_hash IS NOT NULL AND o.due<=?1 AND o.occurred>=?2
           AND NOT EXISTS (SELECT 1 FROM presence_outbox older
               WHERE older.node=o.node AND older.seq<o.seq AND older.occurred>=?2)
         ORDER BY o.seq LIMIT 1",
        params![at, at - RETENTION],
        |r| {
            let name: String = r.get(2)?;
            let seen: i64 = r.get(3)?;
            let occurred: i64 = r.get(4)?;
            let state = if r.get::<_, bool>(5)? {
                "🟢 分机恢复在线"
            } else {
                "🔴 分机离线"
            };
            let duration = occurred.saturating_sub(seen).max(0);
            let message = format!(
                "{state}\n🖥 服务器：{name}\n最后心跳：{}\n离线时长（自上次心跳）：{} 小时 {} 分 {} 秒\n时间：{}",
                timestamp(seen, 28800), duration / 3600, duration / 60 % 60,
                duration % 60, timestamp(occurred, 28800),
            );
            Ok(Pending { seq: r.get(0)?, attempts: r.get(1)?, message })
        },
    )
    .optional()?;
    Ok(item)
}

pub fn record_delivery(db: &Connection, seq: i64, retry_in: Option<u64>) -> Result<()> {
    if let Some(retry) = retry_in {
        let due = now().saturating_add(i64::try_from(retry).unwrap_or(i64::MAX));
        db.execute(
            "UPDATE presence_outbox SET attempts=attempts+1,due=? WHERE seq=?",
            params![due, seq],
        )?;
    } else {
        db.execute("DELETE FROM presence_outbox WHERE seq=?", [seq])?;
    }
    Ok(())
}

pub fn pending_count(db: &Connection) -> Result<i64> {
    if !settings::load(db)?.status_alerts {
        return Ok(0);
    }
    Ok(db.query_row(
        "SELECT count(*) FROM presence_outbox o JOIN nodes n ON n.id=o.node
         WHERE n.revoked=0 AND n.secret_hash IS NOT NULL AND o.occurred>=?",
        [now() - RETENTION],
        |r| r.get(0),
    )?)
}

pub fn cleanup(db: &Connection) -> Result<()> {
    db.execute(
        "DELETE FROM presence_outbox WHERE occurred<? OR node IN
            (SELECT id FROM nodes WHERE revoked<>0 OR secret_hash IS NULL)",
        [now() - RETENTION],
    )?;
    db.execute(
        "DELETE FROM presence_down WHERE node IN
            (SELECT id FROM nodes WHERE revoked<>0 OR secret_hash IS NULL)",
        [],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
