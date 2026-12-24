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
    ensure!(list(c)?.len() < 20, "快照已达上限");
    let name = format!("{}-{}.db", now(), &crate::panel::random_hex()?[..16]);
    let dir = folder(c)?;
    let temp = dir.join(format!("{name}.partial"));
    ensure!(!temp.try_exists()?, "快照已存在");
    c.execute("VACUUM INTO ?", [temp.to_str().context("目录编码错误")?])?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(temp, dir.join(&name))?;
    control::audit(c, "创建本地快照", None)?;
    Ok(name)
}
// Restore only the business tables; never roll back OTP counters, administrator or
// bot identity, pair codes, revocations, visitor restrictions or delivered messages.
pub fn restore(c: &mut Connection, name: &str) -> Result<String> {
    ensure!(valid(name), "无效快照");
    let path = folder(c)?.join(name);
    ensure!(path.symlink_metadata()?.is_file(), "快照异常");
    let fallback = create(c)?;
    c.execute(
        "ATTACH DATABASE ? AS snapshot",
        [path.to_str().context("目录编码错误")?],
    )?;
    let result = (|| -> Result<()> {
        let ok: String = c.query_row("PRAGMA snapshot.quick_check", [], |r| r.get(0))?;
        ensure!(ok == "ok", "快照校验失败");
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Do not silently discard newly paired nodes or resurrect revoked credentials.
        let conflicts: i64 = tx.query_row(
            "SELECT count(*) FROM main.nodes n LEFT JOIN snapshot.nodes b ON b.id=n.id
            WHERE b.id IS NULL OR n.secret_hash IS NOT b.secret_hash OR n.revoked<>b.revoked",
            [],
            |r| r.get(0),
        )?;
        let missing:i64=tx.query_row("SELECT count(*) FROM snapshot.nodes b LEFT JOIN main.nodes n ON n.id=b.id WHERE n.id IS NULL",[],|r|r.get(0))?;
        ensure!(
            conflicts == 0 && missing == 0,
            "分机凭证已改变，禁止在线回滚"
        );
        tx.execute_batch("UPDATE main.nodes SET name='snapshot-'||hex(randomblob(16));
            UPDATE main.nodes SET name=(SELECT name FROM snapshot.nodes b WHERE b.id=nodes.id);
            DELETE FROM main.node_policy;
            INSERT INTO main.node_policy SELECT * FROM snapshot.node_policy;
            DELETE FROM main.runtime_settings;
            INSERT INTO main.runtime_settings SELECT * FROM snapshot.runtime_settings;
            UPDATE main.console SET days=(SELECT days FROM snapshot.console WHERE id=1) WHERE id=1;
            INSERT OR IGNORE INTO main.logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent)
                SELECT node,event_id,occurred,utc_offset,username,ip,port,method,COALESCE(sent,0) FROM snapshot.logins;")?;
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
        Ok(())
    })();
    c.execute_batch("DETACH DATABASE snapshot")?;
    result?;
    Ok(fallback)
}
