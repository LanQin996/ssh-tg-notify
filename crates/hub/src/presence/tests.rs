use super::*;
use crate::database;
use std::path::Path;

fn open(path: &Path) -> Connection {
    let db = database::open(path).unwrap();
    init(&db).unwrap();
    settings::init(&db).unwrap();
    db
}

fn host() -> Host {
    Host {
        hostname: "test-host".into(),
        os: "Debian".into(),
    }
}

fn register(db: &Connection, key: &str, seen: Option<i64>) -> Result<()> {
    db.execute(
        "INSERT INTO nodes(name,secret_hash,seen) VALUES(?1,?1,?2)",
        params![key, seen],
    )?;
    Ok(())
}

#[test]
fn recovery_only_and_per_node_rules_are_independent() -> Result<()> {
    let db = open(Path::new(":memory:"));
    let t = now();
    register(&db, "first", Some(t - 400))?;
    register(&db, "second", Some(t - 400))?;
    db.execute_batch(
        "INSERT INTO node_policy(node,offline,recovery) VALUES(1,0,1),(2,1,0);
        INSERT INTO active_channels VALUES('Webhook');",
    )?;
    assert!(scan(&db, t)?);
    assert!(!scan(&db, t + 1)?);
    heartbeat_at(&db, "first", &host(), t + 2, true)?;
    heartbeat_at(&db, "second", &host(), t + 2, true)?;
    assert_eq!(pending_count(&db)?, 2);
    let events: String = db.query_row(
        "SELECT group_concat(node||kind,',') FROM channel_queue",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(events, "2离线,1恢复");
    db.execute_batch("DELETE FROM presence_outbox;UPDATE runtime_flags SET tg=0,offline=0;")?;
    scan(&db, t + 400)?;
    heartbeat_at(&db, "first", &host(), t + 401, true)?;
    assert_eq!(pending_count(&db)?, 0);
    assert_eq!(
        db.query_row("SELECT count(*) FROM channel_queue", [], |r| r
            .get::<_, i64>(0))?,
        3
    );
    Ok(())
}

#[test]
fn maintenance_spans_scans_and_preserves_history_without_replaying_gaps() -> Result<()> {
    let db = open(Path::new(":memory:"));
    let t = now() - 1200;
    for name in ["during", "late-scan", "late-heartbeat"] {
        register(&db, name, Some(t))?;
    }
    db.execute("INSERT INTO active_channels VALUES('Webhook')", [])?;
    db.execute(
        "INSERT INTO node_maintenance SELECT id,?1,?2 FROM nodes",
        params![t, t + 300],
    )?;
    assert!(!scan(&db, t + 181)?);
    let open = history(&db, 1, t + 181)?;
    assert_eq!(open["outages"][0]["offline_at"], t + 181);
    assert!(open["outages"][0]["recovered"].is_null());
    heartbeat_at(&db, "during", &host(), t + 240, true)?;
    // No scan happened for these two nodes before expiry (e.g. Hub restart).
    db.execute("DELETE FROM presence_down", [])?;
    heartbeat_at(&db, "late-heartbeat", &host(), t + 301, true)?;
    assert!(!scan(&db, t + 302)?);
    heartbeat_at(&db, "late-scan", &host(), t + 310, true)?;
    assert_eq!(pending_count(&db)?, 0);
    assert!(!db.prepare("SELECT 1 FROM channel_queue")?.exists([])?);
    for (id, offset) in [(1, 240), (2, 310), (3, 301)] {
        let rows = history(&db, id, t + 310)?;
        assert_eq!(
            rows["outages"],
            json!([{"offline_at":t + 181, "recovered":t + offset}])
        );
    }
    assert!(scan(&db, t + 421)?);
    heartbeat_at(&db, "during", &host(), t + 422, true)?;
    assert_eq!(pending_count(&db)?, 2);
    heartbeat_at(&db, "during", &host(), t + 700, false)?;
    assert_eq!(
        history(&db, 1, t + 700)?["outages"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(pending_count(&db)?, 2);
    Ok(())
}

#[test]
fn first_heartbeat_and_strict_timeout() -> Result<()> {
    let mut db = open(Path::new(":memory:"));
    let t = now();
    register(&db, "first", None)?;
    register(&db, "revoked", Some(t - 500))?;
    db.execute("UPDATE nodes SET revoked=1 WHERE name='revoked'", [])?;
    db.execute(
        "INSERT INTO nodes(name,seen) VALUES('unpaired',?)",
        [t - 500],
    )?;
    assert!(!scan(&db, t)?);
    assert!(!heartbeat_at(&db, "revoked", &host(), t, true)?);
    assert!(!heartbeat_at(&db, "unknown", &host(), t, true)?);
    assert!(heartbeat_at(&db, "first", &host(), t, true)?);
    assert!(!scan(&db, t + 180)?);
    assert_eq!(pending_count(&db)?, 0);
    assert!(scan(&db, t + 181)?);
    assert!(!scan(&db, t + 190)?);
    let down = next_pending(&mut db)?.unwrap();
    assert!(down.message.contains("分机离线"));
    assert!(down.message.contains("first"));
    assert!(down.message.contains(&timestamp(t, 28800)));
    assert!(down.message.contains("3 分 1 秒"));
    record_delivery(&db, down.seq, None)?;
    assert!(!scan(&db, t + 200)?);
    assert!(heartbeat_at(&db, "first", &host(), t + 210, true)?);
    assert!(heartbeat_at(&db, "first", &host(), t + 220, true)?);
    assert_eq!(pending_count(&db)?, 1);
    let up = next_pending(&mut db)?.unwrap();
    assert!(up.message.contains("恢复在线"));
    assert!(up.message.contains("3 分 30 秒"));
    assert!(up.message.contains(&timestamp(t + 210, 28800)));
    Ok(())
}

#[test]
fn restart_preserves_open_outage_and_grace_suppresses_only_unannounced_gaps() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("state.db");
    let t = now();
    let db = open(&path);
    register(&db, "old", Some(t - 600))?;
    assert!(scan(&db, t - 300)?);
    drop(db);
    let mut db = open(&path);
    assert!(!scan(&db, t)?);
    assert_eq!(pending_count(&db)?, 1);
    let first = next_pending(&mut db)?.unwrap();
    record_delivery(&db, first.seq, None)?;
    drop(db);
    let mut db = open(&path);
    register(&db, "back", Some(t - 550))?;
    register(&db, "missing", Some(t - 550))?;
    db.execute("INSERT INTO presence_start VALUES(?)", [t + 60])?;
    heartbeat_at(&db, "old", &host(), t + 1, true)?;
    heartbeat_at(&db, "back", &host(), t + 2, true)?;
    assert_eq!(pending_count(&db)?, 1);
    let recovery = next_pending(&mut db)?.unwrap();
    assert!(recovery.message.contains("old"));
    assert!(recovery.message.contains("恢复在线"));
    record_delivery(&db, recovery.seq, None)?;
    assert!(scan(&db, t + 60)?);
    assert_eq!(pending_count(&db)?, 1);
    assert!(next_pending(&mut db)?.unwrap().message.contains("missing"));
    Ok(())
}

#[test]
fn gap_between_scans_retries_in_node_order_and_does_not_block_other_nodes() -> Result<()> {
    let mut db = open(Path::new(":memory:"));
    let t = now();
    register(&db, "node-a", Some(t - 181))?;
    register(&db, "node-b", Some(t - 185))?;
    heartbeat_at(&db, "node-a", &host(), t, true)?;
    assert_eq!(pending_count(&db)?, 2);
    let missed = next_pending(&mut db)?.unwrap();
    assert!(missed.message.contains("分机离线"));
    record_delivery(&db, missed.seq, Some(300))?;
    assert!(next_pending(&mut db)?.is_none());
    assert!(scan(&db, t)?);
    let other = next_pending(&mut db)?.unwrap();
    assert!(other.message.contains("node-b"));
    record_delivery(&db, other.seq, None)?;
    db.execute("UPDATE presence_outbox SET due=0 WHERE seq=?", [missed.seq])?;
    let retry = next_pending(&mut db)?.unwrap();
    assert_eq!(retry.seq, missed.seq);
    assert_eq!(retry.attempts, 1);
    record_delivery(&db, retry.seq, None)?;
    let recovery = next_pending(&mut db)?.unwrap();
    assert!(recovery.message.contains("恢复在线"));
    assert!(recovery.message.contains("node-a"));
    Ok(())
}

#[test]
fn toggles_do_not_replay_old_outages_and_revocation_cancels_retries() -> Result<()> {
    let mut db = open(Path::new(":memory:"));
    let t = now();
    register(&db, "server", Some(t - 300))?;
    assert!(scan(&db, t)?);
    let mut prefs = settings::load(&db)?;
    prefs.status_alerts = false;
    settings::save(&mut db, &prefs)?;
    assert_eq!(pending_count(&db)?, 0);
    assert!(!scan(&db, t)?);
    register(&db, "returned-while-disabled", Some(t - 400))?;
    heartbeat_at(&db, "returned-while-disabled", &host(), t, true)?;
    assert!(next_pending(&mut db)?.is_none());
    prefs.status_alerts = true;
    settings::save(&mut db, &prefs)?;
    assert!(!scan(&db, t)?);
    heartbeat_at(&db, "server", &host(), t, true)?;
    assert_eq!(pending_count(&db)?, 0);
    assert!(scan(&db, t + 190)?);
    db.execute("UPDATE nodes SET revoked=1, secret_hash=NULL", [])?;
    assert!(next_pending(&mut db)?.is_none());
    assert_eq!(pending_count(&db)?, 0);
    cleanup(&db)?;
    for table in ["presence_down", "presence_outbox"] {
        let count: i64 = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })?;
        assert_eq!(count, 0);
    }
    Ok(())
}

#[test]
fn expiration_does_not_rearm_same_outage() -> Result<()> {
    let mut db = open(Path::new(":memory:"));
    let t = now() - RETENTION - 3600;
    register(&db, "stale", Some(t - 500))?;
    assert!(scan(&db, t)?);
    assert!(next_pending(&mut db)?.is_none());
    cleanup(&db)?;
    assert!(!scan(&db, now())?);
    assert_eq!(pending_count(&db)?, 0);
    Ok(())
}
