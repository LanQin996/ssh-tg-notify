//! Server-local SQLite snapshots only. No download/upload of credentials over the panel.
use crate::{control, settings};
use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use serde_json::{Value, json};
use ssh_tg_common::now;
use std::{
    fs,
    path::{Path, PathBuf},
};

pub const LIMIT: usize = 20;

fn folder(c: &Connection) -> Result<PathBuf> {
    let file = Path::new(c.path().context("缺少数据库路径")?);
    let dir = file.parent().context("需要磁盘数据库")?.join("snapshots");
    if !dir.try_exists()? {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    ensure!(dir.symlink_metadata()?.is_dir(), "快照目录异常");
    Ok(dir)
}
fn valid(name: &str) -> bool {
    name.strip_suffix(".db").is_some_and(|id| {
        id.len() == 27
            && id.as_bytes()[10] == b'-'
            && id.bytes().enumerate().all(|(i, b)| match i {
                0..=9 => b.is_ascii_digit(),
                10 => true,
                _ => b.is_ascii_hexdigit(),
            })
    })
}
pub fn list(c: &Connection) -> Result<Vec<Value>> {
    let mut rows = vec![];
    for entry in fs::read_dir(folder(c)?)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if valid(&name) && entry.file_type()?.is_file() {
            rows.push(
                json!({"id":name,"at":name[..10].parse::<i64>()?,"bytes":entry.metadata()?.len()}),
            );
        }
    }
    rows.sort_by_key(|row| std::cmp::Reverse(row["at"].as_i64()));
    Ok(rows)
}
pub fn create(c: &Connection) -> Result<String> {
    // The last slot is exclusively for the automatic rollback copy.
    save(c, LIMIT - 1)
}

fn save(c: &Connection, limit: usize) -> Result<String> {
    ensure!(list(c)?.len() < limit, "快照已达上限");
    let name = format!("{}-{}.db", now(), &crate::panel::random_hex()?[..16]);
    let dir = folder(c)?;
    let temp = dir.join(format!("{name}.partial"));
    ensure!(!temp.try_exists()?, "快照已存在");
    c.execute(
        "VACUUM main INTO ?",
        [temp.to_str().context("目录编码错误")?],
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(temp, dir.join(&name))?;
    control::audit(c, "创建本地快照", None)?;
    Ok(name)
}

fn existing(c: &Connection, name: &str) -> Result<PathBuf> {
    ensure!(valid(name), "无效快照");
    let path = folder(c)?.join(name);
    ensure!(path.symlink_metadata()?.is_file(), "快照异常");
    Ok(path)
}

pub fn delete(c: &mut Connection, name: &str) -> Result<()> {
    let path = existing(c, name)?;
    let tx = c.transaction()?;
    control::audit(&tx, &format!("删除本地快照 {name}"), None)?;
    fs::remove_file(path)?;
    tx.commit()?;
    Ok(())
}

fn check_nodes(c: &Connection) -> Result<()> {
    let conflicts: bool = c.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM main.nodes n LEFT JOIN snapshot.nodes b ON b.id=n.id
            WHERE b.id IS NULL OR n.secret_hash IS NOT b.secret_hash OR n.revoked<>b.revoked
         ) OR EXISTS(
            SELECT 1 FROM snapshot.nodes b LEFT JOIN main.nodes n ON n.id=b.id WHERE n.id IS NULL
         )",
        [],
        |r| r.get(0),
    )?;
    ensure!(!conflicts, "分机凭证已改变，禁止在线回滚");
    Ok(())
}

// Restore only the business tables; never roll back OTP counters, administrator or
// bot identity, pair codes, revocations, visitor restrictions or delivered messages.
pub fn restore(c: &mut Connection, name: &str) -> Result<String> {
    let path = existing(c, name)?;
    c.execute(
        "ATTACH DATABASE ? AS snapshot",
        [path.to_str().context("目录编码错误")?],
    )?;
    let result = (|| -> Result<String> {
        let ok: String = c.query_row("PRAGMA snapshot.quick_check", [], |r| r.get(0))?;
        ensure!(ok == "ok", "快照校验失败");
        check_nodes(c)?;
        let fallback = save(c, LIMIT)?;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // A separate CLI could have changed a node during the backup.
        check_nodes(&tx)?;
        tx.execute_batch("UPDATE main.nodes SET name='snapshot-'||hex(randomblob(16));
            UPDATE main.nodes SET name=(SELECT name FROM snapshot.nodes b WHERE b.id=nodes.id);
            DELETE FROM main.node_policy;
            INSERT INTO main.node_policy SELECT * FROM snapshot.node_policy;
            DELETE FROM main.runtime_settings;
            INSERT INTO main.runtime_settings SELECT * FROM snapshot.runtime_settings;
            UPDATE main.console SET days=(SELECT days FROM snapshot.console WHERE id=1) WHERE id=1;
            INSERT OR IGNORE INTO main.logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent)
                SELECT node,event_id,occurred,utc_offset,username,ip,port,method,COALESCE(sent,0) FROM snapshot.logins;")?;
        // Login sequence numbers can differ after a merge. Match by the original
        // event identity, never by a sequence number from the backup.
        if tx
            .prepare(
                "SELECT 1 FROM snapshot.sqlite_master WHERE type='table' AND name='login_notes'",
            )?
            .exists([])?
        {
            tx.execute_batch(
                "INSERT OR IGNORE INTO main.login_notes(seq,reason,quiet,leader,until_at)
                SELECT l.seq,a.reason,a.quiet,p.seq,0 FROM snapshot.login_notes a
                JOIN snapshot.logins b ON b.seq=a.seq
                JOIN main.logins l ON l.node=b.node AND l.event_id=b.event_id
                LEFT JOIN snapshot.logins old ON old.seq=a.leader
                LEFT JOIN main.logins p ON p.node=old.node AND p.event_id=old.event_id;",
            )?;
        }
        let prefs = settings::load(&tx)?;
        ensure!(
            matches!(control::days(&tx)?, 7 | 30 | 90 | 180),
            "无效保留期限"
        );
        crate::channels::configure(&tx, &prefs)?;
        tx.execute_batch(
            "UPDATE main.logins SET sent=0 WHERE sent IS NULL;DELETE FROM main.channel_queue;
             DELETE FROM main.cert_queue; DELETE FROM main.cert_scope; DELETE FROM main.cert_app;",
        )?;
        crate::presence::set_enabled(&tx, prefs.status_alerts)?;
        control::audit(&tx, "恢复业务数据", None)?;
        tx.commit()?;
        Ok(fallback)
    })();
    c.execute_batch("DETACH DATABASE snapshot")?;
    result
}
