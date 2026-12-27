use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use ssh_tg_common::{DAY, RETENTION, now, timestamp};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Notify};

mod readers;

pub fn open(path: &Path) -> Result<Connection> {
    let mut db = Connection::open(path).context("打开总控 SQLite 数据库失败")?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF;
        PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
            pair_hash TEXT UNIQUE, expires INTEGER, secret_hash TEXT UNIQUE,
            hostname TEXT, os TEXT, seen INTEGER, revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS logins (
            seq INTEGER PRIMARY KEY, node INTEGER NOT NULL REFERENCES nodes(id),
            event_id TEXT NOT NULL, occurred INTEGER NOT NULL, utc_offset INTEGER NOT NULL,
            username TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL, method TEXT NOT NULL,
            sent INTEGER, attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL DEFAULT 0,
            UNIQUE(node,event_id)
        );
        CREATE INDEX IF NOT EXISTS login_time ON logins(occurred);
        CREATE INDEX IF NOT EXISTS login_node_time ON logins(node,occurred);
        CREATE TABLE IF NOT EXISTS node_observation (
            node INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
            version TEXT, previous TEXT, changed INTEGER, health TEXT
        );
        CREATE INDEX IF NOT EXISTS pending ON logins(due,seq) WHERE sent IS NULL;
        CREATE TABLE IF NOT EXISTS routes (
            scope TEXT NOT NULL, mid INTEGER NOT NULL, visitor INTEGER NOT NULL,
            created INTEGER NOT NULL, PRIMARY KEY(scope,mid)
        );
        CREATE TABLE IF NOT EXISTS progress (
            scope TEXT PRIMARY KEY, next_id INTEGER NOT NULL, updated INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS visitor_access (
            scope TEXT NOT NULL, visitor INTEGER NOT NULL, challenge TEXT,
            expires INTEGER NOT NULL, verified INTEGER NOT NULL DEFAULT 0,
            window INTEGER NOT NULL, messages INTEGER NOT NULL, last_update INTEGER,
            PRIMARY KEY(scope,visitor)
        );
        CREATE TABLE IF NOT EXISTS visitor_prompts (
            scope TEXT NOT NULL, visitor INTEGER NOT NULL, mid INTEGER NOT NULL,
            due INTEGER DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY(scope,visitor,mid),
            FOREIGN KEY(scope,visitor) REFERENCES visitor_access(scope,visitor) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS prompt_updates ON visitor_prompts(scope,due) WHERE due IS NOT NULL;",
    )?;
    crate::settings::init(&db)?;
    crate::presence::init(&db)?;
    crate::control::init(&db)?;
    crate::fleet::init(&db)?;
    // Migrate the previous version once per node, without changing the legacy
    // policy schema used by snapshots. Observations are not restored as settings.
    db.execute(
        "INSERT OR IGNORE INTO node_observation(node,version)
         SELECT node,version FROM node_policy WHERE version IS NOT NULL",
        [],
    )?;
    crate::apps::init(&db)?;
    // The CLI may open the database while the Hub is starting. Serialize the
    // column checks and ALTER statements so the migration only runs once.
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    crate::login_rules::init(&tx)?;
    crate::delivery::init(&tx)?;
    crate::routing::init(&tx)?;
    crate::snapshots::init(&tx)?;
    tx.commit()?;
    Ok(db)
}

/// One short SQLite operation per blocking task. Never hold a transaction over HTTP.
#[derive(Clone)]
pub struct Db {
    inner: Arc<Mutex<Connection>>,
    readers: Option<readers::Readers>,
    pub ready: Arc<Notify>,
    pub telegram_enabled: bool,
    pub profile: Option<Arc<crate::config::Config>>,
    pub reload: Arc<Notify>,
    pub control_lock: Arc<Mutex<()>>,
    pub sessions: crate::panel::Sessions,
    pub extra: bool,
}

impl Db {
    #[cfg(test)]
    pub fn new(db: Connection) -> Self {
        Self::for_hub(db, true)
    }
    pub fn for_hub(db: Connection, telegram_enabled: bool) -> Self {
        Self {
            readers: readers::Readers::open(&db),
            inner: Arc::new(Mutex::new(db)),
            ready: Arc::new(Notify::new()),
            telegram_enabled,
            profile: None,
            reload: Arc::default(),
            control_lock: Arc::default(),
            sessions: Default::default(),
            extra: false,
        }
    }
    pub async fn run<T, F>(&self, op: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        // Serialize before entering the blocking pool. Concurrent heartbeats must
        // not allocate one OS thread per request just to wait for the same DB.
        let start = Instant::now();
        let conn = self.inner.clone().lock_owned().await;
        execute("primary", start, conn, op).await
    }
}

async fn execute<T, F>(
    lane: &'static str,
    start: Instant,
    mut conn: tokio::sync::OwnedMutexGuard<Connection>,
    op: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let running = Instant::now();
        let result = op(&mut conn);
        drop(conn);
        if start.elapsed() >= Duration::from_millis(250) {
            // Static call site only: never log SQL, parameters or error details.
            eprintln!(
                "SQLite 慢操作 {lane} {} wait={}ms run={}ms",
                std::any::type_name::<F>(),
                running.duration_since(start).as_millis(),
                running.elapsed().as_millis(),
            );
        }
        result
    })
    .await?
}

pub fn cleanup(db: &Connection) -> Result<()> {
    let logs_cutoff = now() - crate::control::days(db)? * DAY;
    db.execute("DELETE FROM logins WHERE occurred < ?", [logs_cutoff])?;
    db.execute("DELETE FROM delivery_history WHERE at < ?", [logs_cutoff])?;
    cleanup_remaining(db, logs_cutoff)
}

// Release the writer between hourly cleanup pages. Explicit retention
// changes still use cleanup() in their original all-or-nothing transaction.
fn cleanup_page(db: &Connection) -> Result<bool> {
    const PAGE: usize = 512;
    let cutoff = now() - crate::control::days(db)? * DAY;
    let logs = db.execute(
        "DELETE FROM logins WHERE seq IN
         (SELECT seq FROM logins WHERE occurred<? ORDER BY occurred LIMIT ?)",
        params![cutoff, PAGE],
    )?;
    let history = db.execute(
        "DELETE FROM delivery_history WHERE seq IN
         (SELECT seq FROM delivery_history WHERE at<? ORDER BY at LIMIT ?)",
        params![cutoff, PAGE],
    )?;
    if logs == PAGE || history == PAGE {
        return Ok(true);
    }
    cleanup_remaining(db, cutoff)?;
    Ok(false)
}

#[test]
fn periodic_cleanup_rechecks_retention_between_pages() -> Result<()> {
    let c = open(Path::new(":memory:"))?;
    c.execute_batch(
        "INSERT INTO nodes(id,name) VALUES(1,'sample');
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<520)
         INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent)
         SELECT 1,i,unixepoch()-40*86400,0,'alice','::1',22,'publickey',0 FROM n;
         INSERT INTO delivery_history(at,channel,kind,code)
         SELECT occurred,'Telegram','登录',200 FROM logins;",
    )?;
    assert!(cleanup_page(&c)?);
    c.execute("UPDATE console SET days=90", [])?;
    assert!(!cleanup_page(&c)?);
    for table in ["logins", "delivery_history"] {
        assert_eq!(
            c.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                .get::<_, i64>(0))?,
            8
        );
    }
    Ok(())
}

fn cleanup_remaining(db: &Connection, logs_cutoff: i64) -> Result<()> {
    let cutoff = now() - RETENTION;
    db.execute(
        "UPDATE logins SET sent=0 WHERE sent IS NULL AND occurred<?",
        [cutoff],
    )?;
    crate::fleet::cleanup(db, logs_cutoff)?;
    db.execute("DELETE FROM audit WHERE at < ?", [cutoff])?;
    db.execute("DELETE FROM cert_queue WHERE created<?", [now() - 7 * DAY])?;
    db.execute("DELETE FROM tg_domains WHERE created<?", [now() - 45 * DAY])?;
    db.execute("DELETE FROM cert_requests WHERE expires<=?", [now()])?;
    db.execute(
        "DELETE FROM channel_queue WHERE at < ?",
        [logs_cutoff.max(cutoff)],
    )?;
    db.execute("DELETE FROM routes WHERE created < ?", [cutoff])?;
    db.execute("DELETE FROM visitor_access WHERE expires <= ?", [now()])?;
    crate::settings::cleanup(db)?;
    crate::presence::cleanup(db)?;
    db.execute(
        "UPDATE nodes SET pair_hash=NULL WHERE pair_hash IS NOT NULL AND expires<=?",
        [now()],
    )?;
    Ok(())
}

pub async fn maintain(db: Db) -> Result<()> {
    let mut cleanup_timer = tokio::time::interval(Duration::from_secs(3600));
    cleanup_timer.tick().await; // serve() already cleaned up at startup.
    let mut backups = tokio::time::interval(Duration::from_secs(60));
    backups.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = cleanup_timer.tick() => {
                while db.run(|c| cleanup_page(c)).await? {
                    tokio::task::yield_now().await;
                }
            }
            _ = backups.tick() => {
                if crate::snapshots::tick(&db, now()).await.is_err() {
                    eprintln!("自动快照失败，请检查磁盘、权限及剩余名额。");
                }
            }
        }
    }
}

pub struct Pending {
    pub seq: i64,
    pub attempts: u32,
    pub message: String,
}

pub fn next_pending(db: &mut Connection) -> Result<Option<Pending>> {
    let row = db.query_row(
        "SELECT l.seq,l.attempts,n.name,l.username,l.ip,l.port,l.method,l.occurred,l.utc_offset,
            (SELECT reason FROM login_notes WHERE seq=l.seq),
            (SELECT count(*) FROM login_notes WHERE leader=l.seq)
            FROM logins l JOIN nodes n ON n.id=l.node
            WHERE l.sent IS NULL AND l.due<=?1 AND l.occurred>=?2 ORDER BY l.due,l.seq LIMIT 1",
        params![now(), now() - RETENTION],
        |r| {
            let name: String = r.get(2)?;
            let user: String = r.get(3)?;
            let ip: String = r.get(4)?;
            let port: u16 = r.get(5)?;
            let method: String = r.get(6)?;
            let method = match method.as_str() {
                "publickey" => "SSH 密钥",
                "password" => "密码",
                "keyboard-interactive/pam" => "PAM",
                other => other,
            };
            let date = timestamp(r.get(7)?, r.get(8)?);
            let mut message = format!(
                "🔐 SSH 登录成功\n━━━━━━━━━━━━━━━━━━\n\
                 🖥 服务器：{name}\n👤 登录用户：{user}\n🌐 来源 IP：{ip}\n\
                 🔌 来源端口：{port}\n🔑 认证方式：{method}\n🕐 登录时间：{date}\n━━━━━━━━━━━━━━━━━━"
            );
            let reason: Option<String> = r.get(9)?;
            let extra: i64 = r.get(10)?;
            if let Some(reason) = reason.filter(|s| !s.is_empty()) {
                message.insert_str(0,&format!("⚠️ 异常登录提醒：{reason}\n"));
            }
            if extra > 0 {
                message.push_str(&format!("\n同源登录共 {} 次，以上为首条记录",extra+1));
            }
            Ok(Pending { seq: r.get(0)?, attempts: r.get(1)?, message })
        },
    ).optional()?;
    Ok(row)
}

pub fn record_delivery(db: &Connection, seq: i64, retry_in: Option<u64>) -> Result<()> {
    if let Some(secs) = retry_in {
        db.execute(
            "UPDATE logins SET attempts=attempts+1, due=? WHERE seq=?",
            params![now() + secs as i64, seq],
        )?;
    } else {
        db.execute("UPDATE logins SET sent=? WHERE seq=?", params![now(), seq])?;
    }
    Ok(())
}

pub fn offset(db: &Connection, scope: &str) -> Result<i64> {
    // After a week of inactivity Telegram may choose a new random update ID.
    Ok(db
        .query_row(
            "SELECT next_id FROM progress WHERE scope=? AND updated>?",
            params![scope, now() - 6 * DAY],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

pub fn destination(db: &Connection, scope: &str, mid: i64) -> Result<Option<i64>> {
    Ok(db
        .query_row(
            "SELECT visitor FROM routes WHERE scope=? AND mid=? AND created>=?",
            params![scope, mid, now() - RETENTION],
            |r| r.get(0),
        )
        .optional()?)
}

pub fn commit_update(
    db: &mut Connection,
    scope: &str,
    next_id: i64,
    route: Option<(i64, i64)>,
) -> Result<()> {
    let tx = db.transaction()?;
    record_update(&tx, scope, next_id, route)?;
    tx.commit()?;
    Ok(())
}

pub fn record_update(
    tx: &rusqlite::Transaction<'_>,
    scope: &str,
    next_id: i64,
    route: Option<(i64, i64)>,
) -> Result<()> {
    if let Some((mid, visitor)) = route {
        tx.execute(
            "INSERT OR REPLACE INTO routes VALUES(?,?,?,?)",
            params![scope, mid, visitor, now()],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO progress VALUES(?,?,?)",
        params![scope, next_id, now()],
    )?;
    Ok(())
}

/// Import only the original Python relay's numeric mapping for this bot + administrator.
pub fn import_legacy(db: &mut Connection, path: &Path, scope: &str) -> Result<usize> {
    let legacy = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    legacy.execute_batch("PRAGMA trusted_schema=OFF;")?;
    let tx = db.transaction()?;
    let mut count = 0;
    let mut stmt = legacy.prepare("SELECT mid,visitor,created FROM routes WHERE created>=?")?;
    let mut rows = stmt.query([now() - RETENTION])?;
    while let Some(row) = rows.next()? {
        let (mid, visitor, created) = (
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
        );
        ensure!(mid > 0 && visitor > 0, "旧版私聊映射不合法");
        count += tx.execute(
            "INSERT OR IGNORE INTO routes VALUES(?,?,?,?)",
            params![scope, mid, visitor, created],
        )?;
    }
    if let Some((next, updated)) = legacy
        .query_row("SELECT next_id,updated FROM progress WHERE id=1", [], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })
        .optional()?
    {
        tx.execute(
            "INSERT OR IGNORE INTO progress VALUES(?,?,?)",
            params![scope, next, updated],
        )?;
    }
    tx.commit()?;
    Ok(count)
}
