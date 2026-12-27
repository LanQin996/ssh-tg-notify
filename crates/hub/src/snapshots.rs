//! Server-local SQLite snapshots only. No download/upload of credentials over the panel.
use crate::{control, database::Db, settings};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use ssh_tg_common::now;
use std::{
    fs,
    path::{Path, PathBuf},
};

mod backup;

pub const LIMIT: usize = 20;

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch("
        CREATE TABLE IF NOT EXISTS snapshot_schedule(
            id INTEGER PRIMARY KEY CHECK(id=1), hours INTEGER NOT NULL,
            keep INTEGER NOT NULL, due INTEGER, last_ok INTEGER, failed INTEGER);
        INSERT OR IGNORE INTO snapshot_schedule(id,hours,keep) VALUES(1,0,7);
        CREATE TABLE IF NOT EXISTS automatic_snapshots(name TEXT PRIMARY KEY, created INTEGER NOT NULL);
    ")?;
    Ok(())
}

pub fn schedule(c: &Connection) -> Result<Value> {
    Ok(c.query_row(
        "SELECT hours,keep,due,last_ok,failed FROM snapshot_schedule WHERE id=1",
        [],
        |r| {
            Ok(
                json!({"hours":r.get::<_,i64>(0)?, "keep":r.get::<_,i64>(1)?,
            "due":r.get::<_,Option<i64>>(2)?, "last_ok":r.get::<_,Option<i64>>(3)?,
            "failed":r.get::<_,Option<i64>>(4)?}),
            )
        },
    )?)
}

pub fn configure(c: &mut Connection, hours: i64, keep: i64) -> Result<()> {
    ensure!(
        matches!(hours, 0 | 6 | 12 | 24 | 168) && (1..=14).contains(&keep),
        "无效备份策略"
    );
    let tx = c.transaction()?;
    tx.execute(
        "UPDATE snapshot_schedule SET hours=?,keep=?,due=?,failed=NULL WHERE id=1",
        params![hours, keep, (hours > 0).then(|| now() + hours * 3600)],
    )?;
    control::audit(
        &tx,
        &format!("自动快照：间隔 {hours} 小时，保留 {keep} 份"),
        None,
    )?;
    tx.commit()?;
    Ok(())
}

// Only the Hub service runs this timer. Never rotate by filename alone; manual
// and recovery copies have no entry in the automatic snapshot inventory.
fn due(c: &Connection, at: i64) -> Result<Option<(i64, usize)>> {
    use rusqlite::OptionalExtension;
    let due = c
        .query_row(
            "SELECT hours,keep FROM snapshot_schedule
        WHERE id=1 AND hours>0 AND due<=?",
            [at],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, usize>(1)?)),
        )
        .optional()?;
    let Some((hours, keep)) = due else {
        return Ok(None);
    };
    ensure!(
        matches!(hours, 6 | 12 | 24 | 168) && (1..=14).contains(&keep),
        "自动备份配置无效"
    );
    Ok(Some((hours, keep)))
}

pub async fn tick(db: &Db, at: i64) -> Result<()> {
    tick_with(db, at, backup::automatic).await
}

async fn tick_with(
    db: &Db,
    at: i64,
    stage: impl FnOnce(&str, usize) -> Result<tempfile::TempPath> + Send + 'static,
) -> Result<()> {
    let lock = db.control_lock.clone();
    let plan = db
        .run(move |c| {
            let Some((hours, keep)) = due(c, at)? else {
                return Ok(None);
            };
            // Manual create/delete, schedule changes and restore use this same
            // lock. If busy, leave the schedule due for the next timer tick.
            Ok(lock
                .try_lock_owned()
                .ok()
                .map(|guard| (guard, hours, keep, c.path().unwrap_or_default().to_owned())))
        })
        .await?;
    let Some((guard, hours, keep, path)) = plan else {
        return Ok(());
    };
    // Keep exclusion inside each blocking job even on service reload. Only
    // the writer publishes a validated copy or changes inventory and audit.
    let (guard, staged) = tokio::task::spawn_blocking(move || (guard, stage(&path, keep))).await?;
    db.run(move |c| {
        let _guard = guard;
        let result = staged.and_then(|temp| rotate(c, keep, at, temp));
        finish(c, at, hours, result)
    })
    .await
}

fn finish(c: &Connection, at: i64, hours: i64, result: Result<()>) -> Result<()> {
    if result.is_err() {
        c.execute(
            "UPDATE snapshot_schedule SET failed=?,due=? WHERE id=1",
            params![at, at + 3600],
        )?;
        control::audit(c, "自动快照失败，请检查磁盘和快照名额", None)?;
    } else {
        c.execute(
            "UPDATE snapshot_schedule SET last_ok=?,due=?,failed=NULL WHERE id=1",
            params![at, at + hours * 3600],
        )?;
    }
    result
}

fn rotation(c: &Connection, keep: usize) -> Result<Vec<Value>> {
    let rows = list(c)?;
    let count = rows.len();
    let old: Vec<_> = rows
        .into_iter()
        .filter(|v| v["automatic"] == true)
        .collect();
    // Make a complete replacement before removing any previous good copy.
    // At 19 slots, only a rotation that frees a slot may stage the 20th.
    let limit = if old.len() >= keep { LIMIT } else { LIMIT - 1 };
    ensure!(count < limit, "快照已达上限");
    Ok(old)
}

fn rotate(c: &mut Connection, keep: usize, at: i64, temp: tempfile::TempPath) -> Result<()> {
    let old = rotation(c, keep)?;
    let name = backup::publish(c, temp, at)?;
    c.execute(
        "INSERT INTO automatic_snapshots(name,created) VALUES(?,?)",
        params![name, at],
    )?;
    for item in old.into_iter().skip(keep - 1) {
        delete(c, item["id"].as_str().context("快照名称异常")?)?;
    }
    control::audit(c, "完成自动快照", None)
}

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
    let mut automatic = c.prepare("SELECT 1 FROM automatic_snapshots WHERE name=?")?;
    for entry in fs::read_dir(folder(c)?)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if valid(&name) && entry.file_type()?.is_file() {
            rows.push(
                json!({"id":name,"at":name[..10].parse::<i64>()?,"bytes":entry.metadata()?.len(),
                    "automatic":automatic.exists([&name])?}),
            );
        }
    }
    rows.sort_by_key(|row| std::cmp::Reverse(row["at"].as_i64()));
    Ok(rows)
}
pub fn create(c: &Connection) -> Result<String> {
    // The last slot is exclusively for the automatic rollback copy.
    save(c, LIMIT - 1, now())
}

fn save(c: &Connection, limit: usize, at: i64) -> Result<String> {
    ensure!(list(c)?.len() < limit, "快照已达上限");
    backup::publish(c, backup::stage(c)?, at)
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
    tx.execute("DELETE FROM automatic_snapshots WHERE name=?", [name])?;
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
        let fallback = save(c, LIMIT, now())?;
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
        crate::fleet::restore(&tx, now())?;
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
                SELECT l.seq,a.reason,a.quiet,CASE WHEN b.sent=0 THEN p.seq END,0 FROM snapshot.login_notes a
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
             DELETE FROM main.cert_queue; DELETE FROM main.cert_scope; DELETE FROM main.cert_app;
             UPDATE main.tg_plan SET amount=0; UPDATE main.tg_policy SET generation=generation+1,retry=0;",
        )?;
        crate::presence::set_enabled(&tx, prefs.status_alerts)?;
        control::audit(&tx, "恢复业务数据", None)?;
        tx.commit()?;
        Ok(fallback)
    })();
    c.execute_batch("DETACH DATABASE snapshot")?;
    result
}

#[tokio::test]
async fn staging_releases_the_writer_and_excludes_competing_backups() -> Result<()> {
    use std::time::Duration;
    use tokio::time::timeout;

    let dir = tempfile::tempdir()?;
    let mut c = crate::database::open(&dir.path().join("hub.db"))?;
    c.execute("INSERT INTO nodes(name,seen) VALUES('web',1)", [])?;
    configure(&mut c, 6, 1)?;
    let at = schedule(&c)?["due"].as_i64().unwrap();
    let db = Db::new(c);
    let (started, ready) = tokio::sync::oneshot::channel();
    let (resume, wait) = std::sync::mpsc::channel();
    let timer = tick_with(&db, at, move |path, keep| {
        let temp = backup::automatic(path, keep)?;
        started.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(10))?;
        Ok(temp)
    });
    let heartbeat = async {
        ready.await?;
        assert!(db.control_lock.try_lock().is_err());
        db.run(|c| {
            assert!(list(c)?.is_empty());
            assert_eq!(c.execute("UPDATE nodes SET seen=2 WHERE id=1", [])?, 1);
            Ok(())
        })
        .await?;
        resume.send(())?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(10), async {
        tokio::try_join!(timer, heartbeat)
    })
    .await??;
    db.run(|c| {
        let rows = list(c)?;
        assert_eq!(rows.len(), 1);
        let path = existing(c, rows[0]["id"].as_str().unwrap())?;
        let copy = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let seen =
            |db: &Connection| db.query_row("SELECT seen FROM nodes", [], |r| r.get::<_, i64>(0));
        assert_eq!(seen(&copy)?, 1);
        assert_eq!(seen(c)?, 2);
        Ok(())
    })
    .await
}
