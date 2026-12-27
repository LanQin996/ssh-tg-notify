use super::*;
use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use ssh_tg_common::{DAY, Event, Grant, Host, http_client, now, sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{sleep, timeout};

async fn serve_test(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}
fn memory() -> Connection {
    database::open(Path::new(":memory:")).unwrap()
}
fn host() -> Host {
    Host {
        hostname: "test-host".into(),
        os: "Debian 12".into(),
    }
}
fn login() -> Event {
    Event {
        id: sha256("cursor"),
        occurred_at: now(),
        offset_seconds: 28800,
        user: "alice".into(),
        ip: "2001:db8::4".parse().unwrap(),
        port: 22345,
        method: "publickey".into(),
    }
}
fn register(conn: &Connection, name: &str) -> Grant {
    let (_, code) = nodes::add(conn, name).unwrap();
    nodes::enroll(conn, &code, &host()).unwrap().unwrap()
}

#[tokio::test]
async fn login_rules_distinguish_trust_root_quiet_and_history() -> Result<()> {
    let mut c = memory();
    let key = sha256(&register(&c, "node").credential);
    let rules = login_rules::Rules {
        root_password: true,
        new_ip: true,
        new_user: true,
        quiet_start: 22,
        quiet_end: 7,
        merge_minutes: 10,
        trusted: "2001:db8::/32\n192.0.2.1".into(),
        ..Default::default()
    };
    let prefs = settings::Settings {
        login_rules: rules.clone(),
        ..Default::default()
    };
    settings::save(&mut c, &prefs)?;
    let root = Event {
        user: "root".into(),
        method: "password".into(),
        ..login()
    };
    assert_eq!(nodes::ingest(&mut c, &key, &root, true)?, Some(true));
    assert_eq!(nodes::ingest(&mut c, &key, &root, true)?, Some(false));
    let job = database::next_pending(&mut c)?.unwrap();
    assert!(job.message.contains("root 密码登录") && job.message.contains("首次出现的用户"));
    assert!(!job.message.contains("首次出现的 IP"));
    database::record_delivery(&c, job.seq, None)?;
    let ordinary = Event {
        id: sha256("next"),
        user: "root".into(),
        ..login()
    };
    let night = 15 * 3600; // 23:00 in UTC+8.
    login_rules::store(&c, 1, &ordinary, &rules, true, true, night)?;
    assert!(database::next_pending(&mut c)?.is_none());
    let url = serve_test(ui::router(
        database::Db::new(c),
        "https://test.example".into(),
    ))
    .await;
    let logs = |params: &str| {
        http_client()
            .unwrap()
            .get(format!("{url}/ui-api/logs?{params}"))
            .send()
    };
    let filtered = logs("flagged=true").await?.json::<Value>().await?;
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["flagged"], 1);
    assert_eq!(filtered["users"], 1);
    assert_eq!(filtered["ips"], 1);
    assert!(
        filtered["items"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("root")
    );
    let quiet = logs("delivery=skipped").await?.json::<Value>().await?;
    assert_eq!(quiet["items"][0]["quiet"], true);
    Ok(())
}

#[test]
fn many_sources_skip_trusted_ips_and_restored_flags_follow_event_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = database::open(&dir.path().join("hub.db"))?;
    let key = sha256(&register(&c, "edge").credential);
    let rules = login_rules::Rules {
        multiple_ips: true,
        trusted: "192.0.2.0/24".into(),
        ..Default::default()
    };
    settings::save(
        &mut c,
        &settings::Settings {
            login_rules: rules,
            ..Default::default()
        },
    )?;
    let at = now();
    let addresses = ["198.51.100.1", "192.0.2.1", "198.51.100.2", "198.51.100.3"];
    for (n, addr) in addresses.iter().enumerate() {
        let event = Event {
            id: sha256(addr),
            ip: addr.parse()?,
            occurred_at: at - 3 + n as i64,
            ..login()
        };
        nodes::ingest(&mut c, &key, &event, true)?;
    }
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM login_notes WHERE reason<>''",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    let backup = snapshots::create(&c)?;
    c.execute("DELETE FROM logins", [])?;
    c.execute(
        "INSERT INTO logins(seq,node,event_id,occurred,utc_offset,username,ip,port,method,sent)
        VALUES(4,1,'unrelated',unixepoch(),0,'alice','::1',22,'password',0)",
        [],
    )?;
    snapshots::restore(&mut c, &backup)?;
    let restored: String = c.query_row(
        "SELECT ip FROM logins JOIN login_notes USING(seq)
        WHERE reason LIKE '%10 分钟%'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(restored, addresses[3]);
    assert!(database::next_pending(&mut c)?.is_none());
    Ok(())
}

#[test]
fn routed_logins_keep_independent_telegram_and_channel_state() -> Result<()> {
    let c = memory();
    register(&c, "node");
    c.execute_batch(
        "INSERT INTO active_channels VALUES('Webhook');
        UPDATE tg_policy SET body='{}';",
    )?;
    let rules = login_rules::Rules {
        merge_minutes: 5,
        ..Default::default()
    };
    let start = now();
    let add = |i: i64| {
        login_rules::store(
            &c,
            1,
            &Event {
                id: sha256(i.to_string()),
                ..login()
            },
            &rules,
            true,
            true,
            start + i,
        )
    };
    assert!(add(1)?);
    assert!(add(2)?);
    database::record_delivery(&c, 1, None)?;
    c.execute("INSERT INTO active_channels VALUES('Bark')", [])?;
    assert!(add(3)?);
    assert!(!add(3)?);
    assert_eq!(
        c.query_row("SELECT count(*) FROM tg_pending", [], |r| r
            .get::<_, i64>(0))?,
        2
    );
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM login_notes WHERE leader IS NOT NULL",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        0
    );
    let totals = |name| {
        c.query_row(
            "SELECT count(*),sum(merged) FROM channel_queue WHERE channel=?",
            [name],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
    };
    assert_eq!(totals("Webhook")?, (1, 2));
    assert_eq!(totals("Bark")?, (1, 0));
    c.execute(
        "UPDATE channel_queue SET attempts=1 WHERE channel='Bark'",
        [],
    )?;
    assert!(add(4)?);
    assert_eq!(totals("Webhook")?, (1, 3));
    assert_eq!(totals("Bark")?, (2, 0));
    assert!(add(301)?);
    assert_eq!(totals("Webhook")?, (2, 3));
    Ok(())
}

#[test]
fn upgrade_separates_legacy_forum_followers_once() -> Result<()> {
    let c = memory();
    register(&c, "node");
    c.execute_batch(
        "ALTER TABLE channel_queue DROP COLUMN merged;
        INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent)
        VALUES (1,'one',unixepoch(),0,'a','::1',22,'publickey',unixepoch()),
               (1,'two',unixepoch(),0,'a','::1',22,'publickey',NULL);
        INSERT INTO login_notes(seq,reason,quiet,leader,until_at) VALUES(2,'',0,1,0);
        INSERT INTO channel_queue(channel,node,kind,at,body,login_seq)
            VALUES('Email',1,'登录',unixepoch(),'sample',1);",
    )?;
    login_rules::init(&c)?;
    login_rules::init(&c)?;
    assert_eq!(
        c.query_row("SELECT merged FROM channel_queue", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    assert!(
        c.prepare("SELECT 1 FROM login_notes WHERE seq=2 AND leader IS NULL")?
            .exists([])?
    );
    Ok(())
}

#[test]
fn login_batches_are_bounded_idempotent_and_keep_all_rows() -> Result<()> {
    let c = memory();
    register(&c, "node");
    c.execute("INSERT INTO active_channels VALUES('Bark')", [])?;
    let rules = login_rules::Rules {
        merge_minutes: 5,
        ..Default::default()
    };
    let start = now() - 300;
    let add = |id: &str, seconds: i64| {
        login_rules::store(
            &c,
            1,
            &Event {
                id: sha256(id),
                ..login()
            },
            &rules,
            true,
            true,
            start + seconds,
        )
    };
    assert!(add("one", 0)?);
    assert!(add("two", 299)?);
    assert!(!add("two", 299)?);
    assert!(add("three", 300)?);
    assert_eq!(
        c.query_row("SELECT count(*) FROM logins", [], |r| r.get::<_, i64>(0))?,
        3
    );
    assert_eq!(
        c.query_row("SELECT count(*) FROM channel_queue", [], |r| r
            .get::<_, i64>(0))?,
        2
    );
    c.execute("DELETE FROM channel_queue", [])?;
    assert!(add("another", 301)?);
    let mut c = c;
    assert!(
        database::next_pending(&mut c)?
            .unwrap()
            .message
            .contains("共 2 次")
    );
    Ok(())
}

#[tokio::test]
async fn heartbeat_inventory_is_optional_scoped_and_independent_of_snapshots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hub.db");
    let mut c = database::open(&path)?;
    let grant = register(&c, "edge");
    register(&c, "other");
    c.execute(
        "INSERT INTO node_policy(node,version) VALUES(1,'1.11.6')",
        [],
    )?;
    let event = login();
    nodes::ingest(&mut c, &sha256(&grant.credential), &event, false)?;
    let backup = snapshots::create(&c)?;
    drop(c);
    let db = database::Db::new(database::open(&path)?);
    let base = serve_test(
        api::router(db.clone()).merge(ui::router(db.clone(), "https://test.example".into())),
    )
    .await;
    let client = http_client()?;
    let read = || async {
        client
            .get(format!("{base}/ui-api/overview"))
            .send()
            .await?
            .json::<Value>()
            .await
    };
    assert_eq!(read().await?["nodes"][0]["version"], "1.11.6");
    let beat = || {
        client
            .post(format!("{base}/api/v1/heartbeat"))
            .bearer_auth(&grant.credential)
            .header("x-agent-version", "1.12.0")
            .json(&host())
    };
    let mut health = json!({"queued":12,"evicted":3,"cli":true,"cert":true,"helper":true,
        "fail2ban":null,"timer":"active","socket":"failed","jail_service":"unknown"});
    assert_eq!(
        beat()
            .header("x-agent-health", health.to_string())
            .send()
            .await?
            .status(),
        200
    );
    let data = read().await?;
    let node = &data["nodes"][0];
    assert_eq!(node["health"], health);
    assert_eq!(node["previous_version"], "1.11.6");
    assert!(node["version_changed"].is_number());
    assert_eq!(node["last_login"], event.occurred_at);
    assert!(data["nodes"][1]["health"].is_null());
    db.run(move |c| snapshots::restore(c, &backup)).await?;
    assert_eq!(read().await?["nodes"][0]["version"], "1.12.0");
    health["queued"] = json!(1001);
    assert_eq!(
        beat()
            .header("x-agent-health", health.to_string())
            .send()
            .await?
            .status(),
        200
    );
    let data = read().await?;
    assert!(data["nodes"][0]["health"].is_null());
    assert_eq!(data["nodes"][0]["previous_version"], "1.11.6");
    assert_eq!(beat().send().await?.status(), 200);
    db.run(|c| nodes::revoke(c, 1)).await?;
    assert_eq!(beat().send().await?.status(), 401);
    Ok(())
}

#[tokio::test]
async fn console_profile_uses_explicit_replacements_and_never_returns_tokens() -> Result<()> {
    let mut c = memory();
    let mut cfg =
        config::Config::from_input(&b"https://test.example.org\n\n\n\nlocal\n"[..], None)?;
    control::profile(&c, &cfg, true)?;
    let mut bot = cfg.clone();
    bot.bot_token = "123:test".into();
    bot.admin_id = 42;
    bot.chat_id = "42".into();
    control::save_bot(&mut c, &bot, Some("test_bot".into()))?;
    assert!(control::profile(&c, &cfg, false)?.telegram_enabled());
    control::track(&c, "poll", 409)?;
    let status = control::status(&c, &bot, &Default::default())?;
    assert!(!status.to_string().contains(&bot.bot_token));
    assert_eq!(status["state"], "轮询冲突");
    bot.paused = true;
    control::save_bot(&mut c, &bot, None)?;
    assert!(!control::profile(&c, &cfg, true)?.telegram_enabled());
    cfg.server_name = "new".into();
    assert!(control::profile(&c, &cfg, true)?.bot_token.is_empty());
    Ok(())
}

#[test]
fn upgrade_old_business_tables_and_restore_pre_schedule_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("hub.db");
    let snap = "1700000000-0123456789abcdef.db";
    let folder = dir.path().join("snapshots");
    std::fs::create_dir(&folder)?;
    // Recreate the pre-1.12 columns without relying on any production data.
    let legacy = Connection::open(&file)?;
    legacy.execute_batch("
        CREATE TABLE nodes(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE,pair_hash TEXT UNIQUE,
          expires INTEGER,secret_hash TEXT UNIQUE,hostname TEXT,os TEXT,seen INTEGER,revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE node_policy(node INTEGER PRIMARY KEY, team TEXT,login INTEGER,offline INTEGER,recovery INTEGER,version TEXT);
        CREATE TABLE console(id INTEGER PRIMARY KEY,base TEXT,bot TEXT,days INTEGER,username TEXT);
        CREATE TABLE runtime_settings(id INTEGER PRIMARY KEY,data TEXT NOT NULL);
        CREATE TABLE logins(seq INTEGER PRIMARY KEY,node INTEGER,event_id TEXT,occurred INTEGER,
          utc_offset INTEGER,username TEXT,ip TEXT,port INTEGER,method TEXT,sent INTEGER,
          attempts INTEGER DEFAULT 0,due INTEGER DEFAULT 0,UNIQUE(node,event_id));
        CREATE TABLE channel_queue(seq INTEGER PRIMARY KEY AUTOINCREMENT,channel TEXT,node INTEGER,
          kind TEXT,at INTEGER,body TEXT,attempts INTEGER DEFAULT 0,due INTEGER DEFAULT 0);
        CREATE TABLE cert_queue(id TEXT PRIMARY KEY,node INTEGER,kind TEXT,created INTEGER,due INTEGER,sent INTEGER DEFAULT 0);
        INSERT INTO console VALUES(1,'',NULL,30,NULL);
        INSERT INTO nodes(id,name,secret_hash) VALUES(1,'old','fixture');
        INSERT INTO node_policy VALUES(1,'legacy',1,1,1,'1.11.6');
        INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method)
          VALUES(1,'prior',unixepoch(),0,'user','192.0.2.1',22,'publickey');")?;
    let mut prefs = serde_json::to_value(settings::Settings::default())?;
    prefs.as_object_mut().unwrap().remove("login_rules");
    legacy.execute(
        "INSERT INTO runtime_settings VALUES(1,?)",
        [prefs.to_string()],
    )?;
    legacy.execute("VACUUM INTO ?", [folder.join(snap).to_str().unwrap()])?;
    drop(legacy);
    let upgraded = database::open(&file)?;
    assert_eq!(snapshots::schedule(&upgraded)?["hours"], 0);
    assert_eq!(settings::load(&upgraded)?, settings::Settings::default());
    assert_eq!(
        upgraded.query_row("SELECT version FROM node_observation", [], |r| r
            .get::<_, String>(0))?,
        "1.11.6"
    );
    upgraded.execute_batch("DELETE FROM logins; UPDATE nodes SET name='new';")?;
    drop(upgraded);
    let mut db = database::open(&file)?;
    snapshots::configure(&mut db, 24, 3)?;
    snapshots::restore(&mut db, snap)?;
    assert_eq!(snapshots::schedule(&db)?["keep"], 3);
    assert_eq!(
        db.query_row("SELECT name FROM nodes", [], |r| r.get::<_, String>(0))?,
        "old"
    );
    assert_eq!(
        db.query_row("SELECT sent FROM logins WHERE event_id='prior'", [], |r| {
            r.get::<_, i64>(0)
        })?,
        0
    );
    assert!(database::next_pending(&mut db)?.is_none());
    Ok(())
}

#[tokio::test]
async fn wal_overview_and_logs_keep_export_auditing() -> Result<()> {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use tower::ServiceExt;

    async fn get(db: &database::Db, uri: &str, success: bool) -> Result<Value> {
        let response = ui::router(db.clone(), "https://notify.example.org".into())
            .oneshot(Request::get(uri).body(Body::empty())?)
            .await?;
        assert_eq!(response.status().is_success(), success);
        Ok(serde_json::from_slice(
            &to_bytes(response.into_body(), 65536).await?,
        )?)
    }
    let dir = tempfile::tempdir()?;
    let c = database::open(&dir.path().join("hub.db"))?;
    nodes::add(&c, "web")?;
    c.execute(
        "INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method)
        VALUES(1,'event',?,0,'alice','::1',22,'password')",
        [now()],
    )?;
    c.execute_batch(
        "INSERT INTO node_tags VALUES(1,'[\"edge\"]');
        INSERT INTO node_maintenance VALUES(1,unixepoch()-60,unixepoch()+600);
        INSERT INTO login_notes(seq,reason,quiet,until_at) VALUES(1,'【高风险】测试',0,0);",
    )?;
    let db = database::Db::new(c);
    let overview = get(&db, "/ui-api/overview", true).await?;
    assert_eq!(overview["nodes"][0]["tags"], json!(["edge"]));
    assert!(overview["nodes"][0]["maintenance_until"].is_number());
    let compact = get(&db, "/ui-api/logs?summary=false&limit=1", true).await?;
    assert_eq!(compact["total"], 1);
    assert_eq!(compact["items"][0]["risk"], "high");
    assert_eq!(overview["waiting"], 1);
    assert_eq!(overview["status_waiting"], 0);
    let page = get(&db, "/ui-api/logs", true).await?;
    let export = "/ui-api/logs?export=true";
    assert_eq!(get(&db, export, true).await?["items"], page["items"]);
    db.run(|c| {
        let count: i64 = c.query_row(
            "SELECT count(*) FROM audit WHERE action='导出登录记录'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(count, 1);
        c.execute_batch(
            "CREATE TEMP TRIGGER reject_export BEFORE INSERT ON audit
            BEGIN SELECT RAISE(ABORT, 'audit failed'); END;",
        )?;
        Ok(())
    })
    .await?;
    assert!(get(&db, export, false).await?["items"].is_null());
    Ok(())
}

#[tokio::test]
async fn scheduled_backups_survive_restart_and_only_rotate_managed_copies() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hub.db");
    let mut c = database::open(&path)?;
    let manual = snapshots::create(&c)?;
    assert!(snapshots::configure(&mut c, 1, 10).is_err());
    assert!(snapshots::configure(&mut c, 24, 0).is_err());
    snapshots::configure(&mut c, 6, 2)?;
    let start = snapshots::schedule(&c)?["due"].as_i64().unwrap();
    let db = database::Db::new(c);
    snapshots::tick(&db, start - 1).await?;
    let manual_lock = db.control_lock.lock().await;
    snapshots::tick(&db, start).await?;
    assert_eq!(db.run(|c| snapshots::list(c)).await?.len(), 1);
    drop(manual_lock);
    snapshots::tick(&db, start).await?;
    drop(db);
    let db = database::Db::new(database::open(&path)?);
    snapshots::tick(&db, start).await?;
    let id = manual.clone();
    let fallback = db.run(move |c| snapshots::restore(c, &id)).await?;
    snapshots::tick(&db, start + 21600).await?;
    snapshots::tick(&db, start + 43200).await?;
    let rows = db.run(|c| snapshots::list(c)).await?;
    assert_eq!(rows.len(), 4);
    assert_eq!(rows.iter().filter(|r| r["automatic"] == true).count(), 2);
    assert!(rows.iter().any(|r| r["id"] == manual));
    assert!(rows.iter().any(|r| r["id"] == fallback));
    assert!(!rows.iter().any(|r| r["at"] == start));
    db.run(|c| snapshots::configure(c, 0, 1)).await?;
    snapshots::tick(&db, start + DAY).await?;
    assert_eq!(db.run(|c| snapshots::list(c)).await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn backup_limit_preserves_manual_files_on_failure_and_retries_later() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = database::open(&dir.path().join("hub.db"))?;
    snapshots::configure(&mut c, 24, 1)?;
    let first = snapshots::create(&c)?;
    for _ in 1..snapshots::LIMIT - 1 {
        snapshots::create(&c)?;
    }
    let due = snapshots::schedule(&c)?["due"].as_i64().unwrap();
    let db = database::Db::new(c);
    assert!(snapshots::tick(&db, due).await.is_err());
    assert_eq!(db.run(|c| snapshots::schedule(c)).await?["failed"], due);
    assert_eq!(db.run(|c| snapshots::list(c)).await?.len(), 19);
    db.run(move |c| snapshots::delete(c, &first)).await?;
    snapshots::tick(&db, due + 3600).await?;
    snapshots::tick(&db, due + 3600 + DAY).await?;
    assert!(db.run(|c| snapshots::schedule(c)).await?["failed"].is_null());
    assert_eq!(db.run(|c| snapshots::list(c)).await?.len(), 19);
    Ok(())
}

#[test]
fn maintenance_cancels_queues_skips_delayed_logins_and_restores_settings() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = database::open(&dir.path().join("hub.db"))?;
    let digest = sha256(&register(&c, "edge").credential);
    c.execute_batch(
        "INSERT INTO active_channels VALUES('Webhook');
        INSERT INTO presence_outbox(node,last_seen,occurred,recovered) VALUES(1,1,unixepoch(),0);",
    )?;
    nodes::ingest(&mut c, &digest, &login(), true)?;
    let mut policy: fleet::Policy = serde_json::from_value(json!({
        "tags":["production"],"maintenance_minutes":15
    }))?;
    assert!(policy.validate(1));
    assert!(policy.save(&mut c)?);
    let active = snapshots::create(&c)?;
    let at = now();
    let event = |key, occurred_at| Event {
        id: sha256(key),
        occurred_at,
        ..login()
    };
    assert_eq!(
        nodes::ingest(&mut c, &digest, &event("live", at - 600), true)?,
        Some(true)
    );
    c.execute(
        "UPDATE node_maintenance SET started=?1,until_at=?2",
        params![at - 120, at],
    )?;
    assert_eq!(
        nodes::ingest(&mut c, &digest, &event("late", at - 60), true)?,
        Some(true)
    );
    assert_eq!(
        c.query_row("SELECT count(*) FROM logins WHERE sent=0", [], |r| r
            .get::<_, i64>(0))?,
        3
    );
    assert!(!c.prepare("SELECT 1 FROM channel_queue")?.exists([])?);
    assert_eq!(presence::pending_count(&c)?, 0);
    nodes::ingest(&mut c, &digest, &event("fresh", at), true)?;
    assert!(database::next_pending(&mut c)?.is_some());
    assert!(c.prepare("SELECT 1 FROM channel_queue")?.exists([])?);
    c.execute("DELETE FROM node_tags", [])?;
    snapshots::restore(&mut c, &active)?;
    assert!(
        c.prepare("SELECT 1 FROM node_maintenance WHERE until_at>?")?
            .exists([at])?
    );
    assert_eq!(
        c.query_row("SELECT tags FROM node_tags", [], |r| r.get::<_, String>(0))?,
        r#"["production"]"#
    );
    assert!(database::next_pending(&mut c)?.is_none());
    Ok(())
}

#[test]
fn snapshot_rolls_back_business_state_not_credentials_or_revocations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = database::open(&dir.path().join("hub.db"))?;
    let grant = register(&c, "edge");
    let digest = sha256(&grant.credential);
    nodes::ingest(&mut c, &digest, &login(), false)?;
    c.execute("INSERT INTO node_policy(node,team) VALUES(1,'test')", [])?;
    let id = snapshots::create(&c)?;
    c.execute_batch("DELETE FROM logins;DELETE FROM node_policy;UPDATE console SET days=90;")?;
    nodes::rename(&c, 1, "new")?;
    assert!(snapshots::restore(&mut c, "../hub.db").is_err());
    snapshots::restore(&mut c, &id)?;
    assert_eq!(snapshots::list(&c)?.len(), 2);
    assert_eq!(control::days(&c)?, 30);
    assert_eq!(
        c.query_row(
            "SELECT name||team FROM nodes JOIN node_policy p ON id=p.node",
            [],
            |r| r.get::<_, String>(0)
        )?,
        "edgetest"
    );
    assert_eq!(nodes::ingest(&mut c, &digest, &login(), true)?, Some(false));
    assert!(database::next_pending(&mut c)?.is_none());
    nodes::revoke(&c, 1)?;
    assert!(snapshots::restore(&mut c, &id).is_err());
    assert_eq!(snapshots::list(&c)?.len(), 2);
    assert!(!nodes::heartbeat(&c, &digest, &host(), true)?);
    Ok(())
}

#[test]
fn snapshot_preflight_preserves_the_last_slot_and_deletion_releases_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = database::open(&dir.path().join("hub.db"))?;
    let obsolete = snapshots::create(&c)?;
    register(&c, "edge");
    let current = snapshots::create(&c)?;
    for _ in 2..snapshots::LIMIT - 1 {
        snapshots::create(&c)?;
    }
    assert!(snapshots::create(&c).is_err());
    assert!(snapshots::restore(&mut c, &obsolete).is_err());
    assert_eq!(snapshots::list(&c)?.len(), snapshots::LIMIT - 1);
    let rollback = snapshots::restore(&mut c, &current)?;
    assert_eq!(snapshots::list(&c)?.len(), snapshots::LIMIT);
    assert!(snapshots::restore(&mut c, &current).is_err());
    assert!(snapshots::delete(&mut c, "../hub.db").is_err());
    assert!(snapshots::delete(&mut c, &format!("{current}.partial")).is_err());
    snapshots::delete(&mut c, &obsolete)?;
    assert!(snapshots::delete(&mut c, &obsolete).is_err());
    assert_eq!(snapshots::list(&c)?.len(), snapshots::LIMIT - 1);
    snapshots::restore(&mut c, &rollback)?;
    assert_eq!(snapshots::list(&c)?.len(), snapshots::LIMIT);
    Ok(())
}

#[test]
fn login_policy_retention_and_extra_delivery_are_separate() -> Result<()> {
    let mut c = memory();
    let grant = register(&c, "edge");
    let digest = sha256(&grant.credential);
    c.execute_batch("INSERT INTO node_policy(node,login) VALUES(1,0);INSERT INTO active_channels VALUES('Bark');")?;
    nodes::ingest(&mut c, &digest, &login(), true)?;
    assert!(database::next_pending(&mut c)?.is_none());
    c.execute_batch("UPDATE node_policy SET login=1;UPDATE console SET days=90;")?;
    let e = Event {
        id: sha256("old"),
        occurred_at: now() - 45 * DAY,
        ..login()
    };
    nodes::ingest(&mut c, &digest, &e, false)?;
    assert_eq!(
        c.query_row("SELECT count(*) FROM channel_queue", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    database::cleanup(&c)?;
    assert_eq!(
        c.query_row("SELECT count(*) FROM logins", [], |r| r.get::<_, i64>(0))?,
        2
    );
    c.execute("UPDATE console SET days=7", [])?;
    database::cleanup(&c)?;
    assert_eq!(
        c.query_row("SELECT count(*) FROM logins", [], |r| r.get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn record_only_accepts_heartbeats_and_never_requeues_old_logins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hub.json");
    ssh_tg_common::write_json(
        &path,
        &json!({"public_url":"https://test.example.org","server_name":"local"}),
    )?;
    let cfg = config::Config::load(&path)?;
    assert!(!cfg.telegram_enabled());
    let conn = memory();
    let grant = register(&conn, "edge");
    conn.execute("UPDATE nodes SET seen=?", [now() - 600])?;
    let db = database::Db::for_hub(conn, cfg.telegram_enabled());
    let (app, gate) = web_services(
        &cfg,
        db.clone(),
        &dir.path().join("admin.json"),
        &dir.path().join("visitor.json"),
    );
    assert!(gate.is_none());
    let base = serve_test(app).await;
    let http = http_client()?;
    let post = |path: &str| {
        http.post(format!("{base}/api/v1/{path}"))
            .bearer_auth(&grant.credential)
    };
    post("heartbeat")
        .json(&host())
        .send()
        .await?
        .error_for_status()?;
    post("events")
        .json(&login())
        .send()
        .await?
        .error_for_status()?;
    db.run(move |c| {
        assert_eq!(presence::pending_count(c)?, 0);
        let (seen, sent): (i64, i64) = c.query_row(
            "SELECT seen,sent FROM nodes JOIN logins ON nodes.id=logins.node",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert!(seen > now() - 180);
        assert_eq!(sent, 0);
        let digest = sha256(&grant.credential);
        assert_eq!(nodes::ingest(c, &digest, &login(), true)?, Some(false));
        assert!(database::next_pending(c)?.is_none());
        let new = Event {
            id: sha256("new"),
            ..login()
        };
        nodes::ingest(c, &digest, &new, true)?;
        assert!(database::next_pending(c)?.is_some());
        Ok(())
    })
    .await
}

#[tokio::test]
async fn malformed_optional_configuration_does_not_prevent_ingestion_and_delivery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let admin = dir.path().join("admin.json");
    let visitor = dir.path().join("visitor.json");
    std::fs::write(&admin, "invalid")?;
    std::fs::write(&visitor, "{}")?;
    let cfg = config::Config::from_input(
        &b"https://test.example.org\n123:test\n42\n42\nserver\n"[..],
        None,
    )?;
    let c = memory();
    let grant = register(&c, "edge");
    let db = database::Db::new(c);
    let (app, gate) = web_services(&cfg, db.clone(), &admin, &visitor);
    let gate = gate.expect("unavailable visitor gate");
    assert_eq!(
        gate.admit_message(101, None, 1, None, false).await?.0,
        visitor::Decision::Unavailable
    );
    let base = serve_test(app).await;
    let http = http_client()?;
    for path in ["/", "/?verify", "/ui-api/overview", "/ui-api/settings"] {
        assert_eq!(
            http.get(format!("{base}{path}")).send().await?.status(),
            404
        );
    }
    // A damaged feature preference must not poison either the journal or the SSH queue.
    db.run(|c| {
        c.execute("INSERT INTO runtime_settings VALUES(1,'bad')", [])?;
        Ok(())
    })
    .await?;
    assert_eq!(
        http.post(format!("{base}/api/v1/events"))
            .bearer_auth(&grant.credential)
            .json(&login())
            .send()
            .await?
            .status(),
        200
    );
    let (capture, mut sent) = mpsc::unbounded_channel();
    let tg = bot::Telegram::mock(
        serve_test(Router::new().route(
            "/sendMessage",
            post(move |Json(data): Json<Value>| {
                capture.send(data).unwrap();
                async { Json(json!({"ok":true,"result":{"message_id":1}})) }
            }),
        ))
        .await,
    );
    let (tx, rx) = mpsc::channel(1);
    let worker = tokio::spawn(bot::deliver(db.clone(), tg, "42".into(), rx));
    let alert = timeout(Duration::from_secs(3), sent.recv()).await?.unwrap();
    assert!(alert["text"].as_str().unwrap().contains("SSH 登录成功"));
    drop(tx);
    worker.await??;
    assert!(db.run(database::next_pending).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn stalled_private_send_cannot_block_ssh_or_mix_confirmation_ids() -> Result<()> {
    let conn = memory();
    let grant = register(&conn, "edge");
    let digest = sha256(&grant.credential);
    // Login and presence sequences both begin at one, but acknowledgements must
    // affect only the source queue. A missed scan queues offline, then recovery.
    conn.execute("UPDATE nodes SET seen=?", [now() - 240])?;
    let db = database::Db::new(conn);
    let (capture, mut observed) = mpsc::unbounded_channel();
    let tg = bot::Telegram::mock(
        serve_test(Router::new().route(
            "/sendMessage",
            post(move |Json(data): Json<Value>| {
                capture.send(data.clone()).unwrap();
                async move {
                    if data["chat_id"] == 101 {
                        sleep(Duration::from_secs(10)).await;
                    }
                    Json(json!({"ok":true,"result":{"message_id":1}}))
                }
            }),
        ))
        .await,
    );
    let (tx, rx) = mpsc::channel(1);
    let worker = tokio::spawn(bot::deliver(db.clone(), tg, "-10001".into(), rx));
    let private = tokio::spawn(async move {
        bot::send(&tx, "sendMessage", json!({"chat_id":101,"text":"fixture"})).await
    });
    assert_eq!(
        timeout(Duration::from_secs(3), observed.recv())
            .await?
            .unwrap()["chat_id"],
        101
    );
    db.run(move |c| {
        assert!(nodes::heartbeat(c, &digest, &host(), true)?);
        assert_eq!(nodes::ingest(c, &digest, &login(), true)?, Some(true));
        Ok(())
    })
    .await?;
    db.ready.notify_one();
    timeout(Duration::from_secs(4), async {
        for label in ["SSH 登录成功", "分机离线", "分机恢复在线"] {
            let item = observed.recv().await.unwrap();
            assert_eq!(item["chat_id"], "-10001");
            assert!(item["text"].as_str().unwrap().contains(label));
            assert!(item.get("reply_markup").is_none());
        }
        while db.run(|c| presence::pending_count(c)).await.unwrap() != 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    assert!(db.run(database::next_pending).await?.is_none());
    assert!(!private.is_finished());
    worker.abort();
    private.abort();
    Ok(())
}

#[tokio::test]
async fn failed_worker_restarts_without_orphaning_the_first_attempt() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let attempts = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(supervise("test", move || {
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        let tx = tx.clone();
        async move {
            if n == 0 {
                anyhow::bail!("expected test failure");
            }
            tx.send(n)?;
            std::future::pending().await
        }
    }));
    assert_eq!(timeout(Duration::from_secs(6), rx.recv()).await?, Some(1));
    task.abort();
    assert_eq!(timeout(Duration::from_secs(2), rx.recv()).await?, None);
    Ok(())
}

#[tokio::test]
async fn http_pair_once_ingest_twice_revoke_and_isolate_nodes() {
    let conn = memory();
    let (id, code) = nodes::add(&conn, "香港-01").unwrap();
    let other = register(&conn, "香港-02");
    let db = database::Db::new(conn);
    let base = serve_test(api::router(db.clone())).await;
    let client = http_client().unwrap();
    let post = |path: &str| client.post(format!("{base}/api/v1/{path}"));
    let enroll = || {
        post("enroll")
            .json(&json!({"code":code,"host":host()}))
            .send()
    };
    let (a, b) = tokio::join!(enroll(), enroll());
    let (a, b) = (a.unwrap(), b.unwrap());
    let (ok, bad) = if a.status().is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    let grant: Grant = ok.json().await.unwrap();
    assert_eq!(grant.node_id, id);
    let event = login();
    let push = |credential: &str| post("events").bearer_auth(credential).json(&event).send();
    assert_eq!(
        post("events").json(&event).send().await.unwrap().status(),
        401
    );
    assert_eq!(push(&code).await.unwrap().status(), 401);
    for token in [&grant.credential, &grant.credential, &other.credential] {
        assert_eq!(
            push(token).await.unwrap().json::<Value>().await.unwrap(),
            json!({"accepted":true})
        );
    }
    let mut invalid = serde_json::to_value(&event).unwrap();
    invalid["node_id"] = json!(other.node_id);
    assert_eq!(
        post("events")
            .bearer_auth(&grant.credential)
            .json(&invalid)
            .send()
            .await
            .unwrap()
            .status(),
        422
    );
    let mut expired = event;
    expired.occurred_at -= 31 * DAY;
    assert_eq!(
        post("events")
            .bearer_auth(&grant.credential)
            .json(&expired)
            .send()
            .await
            .unwrap()
            .status(),
        410
    );
    let beat = |key: &str| post("heartbeat").bearer_auth(key).json(&host()).send();
    assert_eq!(beat(&grant.credential).await.unwrap().status(), 200);
    let expected_hash = sha256(&grant.credential);
    db.run(move |c| {
        assert_eq!(
            c.query_row("SELECT count(*) FROM logins", [], |r| r.get::<_, i64>(0))?,
            2
        );
        let hash: String = c.query_row(
            "SELECT secret_hash FROM nodes WHERE id=? AND pair_hash IS NULL",
            [id],
            |r| r.get(0),
        )?;
        assert_eq!(hash, expected_hash);
        nodes::revoke(c, id)
    })
    .await
    .unwrap();
    assert_eq!(beat(&grant.credential).await.unwrap().status(), 401);
    assert_eq!(beat(&other.credential).await.unwrap().status(), 200);
    assert_eq!(
        client
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .get(format!("{base}/api/v1/logs"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[test]
fn expiry_renewal_and_history_retention() {
    let mut conn = memory();
    let (id, expired) = nodes::add(&conn, "test").unwrap();
    conn.execute("UPDATE nodes SET expires=?", [now() - 1])
        .unwrap();
    assert!(nodes::enroll(&conn, &expired, &host()).unwrap().is_none());
    let code = nodes::reissue(&conn, id).unwrap();
    let grant = nodes::enroll(&conn, &code, &host()).unwrap().unwrap();
    assert!(nodes::reissue(&conn, id).is_err());
    nodes::rename(&conn, id, "renamed").unwrap();
    let mut e = login();
    nodes::ingest(&mut conn, &sha256(&grant.credential), &e, true).unwrap();
    let pending = database::next_pending(&mut conn).unwrap().unwrap();
    assert!(pending.message.contains("renamed"));
    database::record_delivery(&conn, pending.seq, Some(20)).unwrap();
    assert!(database::next_pending(&mut conn).unwrap().is_none());
    e.occurred_at -= 31 * DAY;
    e.id = sha256("expired");
    nodes::ingest(&mut conn, &sha256(&grant.credential), &e, true).unwrap();
    database::cleanup(&conn).unwrap();
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM logins", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn imports_python_config_and_mapping_only_for_matching_scope() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("old.json");
    ssh_tg_common::write_json(
        &cfg_path,
        &json!({"bot_token":"123:test","admin_id":42,"chat_id":-100,"server_name":"web-1"}),
    )
    .unwrap();
    let cfg = config::Config::from_input(
        &b"https://notify.example.com\n\n\n\n\n"[..],
        Some(&cfg_path),
    )
    .unwrap();
    assert_eq!(cfg.chat_id, "-100");
    assert_eq!(cfg.scope(), "123-42");
    let legacy = dir.path().join("relay-123-42.sqlite3");
    let old = Connection::open(&legacy).unwrap();
    old.execute_batch("CREATE TABLE routes(mid INTEGER PRIMARY KEY,visitor INTEGER,created INTEGER); CREATE TABLE progress(id INTEGER PRIMARY KEY,next_id INTEGER,updated INTEGER);").unwrap();
    old.execute(
        "INSERT INTO routes VALUES (5,101,?),(6,102,?)",
        params![now(), now() - 31 * DAY],
    )
    .unwrap();
    old.execute("INSERT INTO progress VALUES(1,18,?)", [now()])
        .unwrap();
    drop(old);
    let db_path = dir.path().join("hub.db");
    let mut db = database::open(&db_path).unwrap();
    assert_eq!(
        database::import_legacy(&mut db, &legacy, &cfg.scope()).unwrap(),
        1
    );
    database::commit_update(&mut db, &cfg.scope(), 20, None).unwrap();
    assert_eq!(
        database::import_legacy(&mut db, &legacy, &cfg.scope()).unwrap(),
        0
    );
    drop(db);
    let db = database::open(&db_path).unwrap();
    assert_eq!(database::offset(&db, &cfg.scope()).unwrap(), 20);
    assert_eq!(
        database::destination(&db, &cfg.scope(), 5).unwrap(),
        Some(101)
    );
    assert_eq!(database::destination(&db, &cfg.scope(), 6).unwrap(), None);
    assert_eq!(database::destination(&db, "123-43", 5).unwrap(), None);
}

#[tokio::test]
async fn persisted_outbox_then_two_visitors_and_admin_replies_via_mock_telegram() {
    type Mail = Arc<Mutex<Vec<Value>>>;
    async fn capture(State(sent): State<Mail>, Json(body): Json<Value>) -> Json<Value> {
        let mut sent = sent.lock().unwrap();
        sent.push(body);
        Json(json!({"ok":true,"result":{"message_id":sent.len()}}))
    }
    async fn poll(Json(body): Json<Value>) -> Json<Value> {
        if body["offset"] == 0 {
            let update = |n: i64, uid: i64, reply: i64| json!({"update_id":n,"message":{"chat":{"type":"private","id":uid},"from":{"id":uid},"message_id":n,"text":"hello","reply_to_message":{"message_id":reply}}});
            Json(
                json!({"ok":true,"result":[update(10,101,0),update(11,102,0),update(12,42,3),update(13,42,2),update(14,42,1)]}),
            )
        } else {
            sleep(Duration::from_secs(5)).await;
            Json(json!({"ok":true,"result":[]}))
        }
    }
    let sent: Mail = Arc::default();
    let app = Router::new()
        .route("/sendMessage", post(capture))
        .route("/copyMessage", post(capture))
        .route("/getUpdates", post(poll))
        .with_state(sent.clone());
    let tg = bot::Telegram::mock(serve_test(app).await);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hub.db");
    let mut conn = database::open(&path).unwrap();
    let grant = register(&conn, "server-a");
    nodes::ingest(&mut conn, &sha256(&grant.credential), &login(), true).unwrap();
    drop(conn);
    let db = database::Db::new(database::open(&path).unwrap());
    let (tx, rx) = mpsc::channel(4);
    let worker = tokio::spawn(bot::deliver(db.clone(), tg.clone(), "42".into(), rx));
    let gate = visitor::Gate::fixture(db.clone(), &[101, 102]).await;
    let polling = tokio::spawn(relay::poll(tg, tx, Arc::new(gate)));
    timeout(Duration::from_secs(5), async {
        while db.run(|c| database::offset(c, "123-42")).await.unwrap() != 15 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    polling.abort();
    worker.abort();
    let calls = sent.lock().unwrap();
    assert_eq!(calls.len(), 6);
    assert!(calls[0]["text"].as_str().unwrap().contains("SSH 登录成功"));
    assert_eq!(calls[3]["chat_id"], 102);
    assert_eq!(calls[4]["chat_id"], 101);
    assert_eq!(calls[5]["chat_id"], 42);
    assert!(calls[5]["text"].as_str().unwrap().contains("未发送"));
    let mut reopened = database::open(&path).unwrap();
    assert!(database::next_pending(&mut reopened).unwrap().is_none());
    assert_eq!(database::destination(&reopened, "123-42", 1).unwrap(), None);
    assert_eq!(
        database::destination(&reopened, "123-42", 2).unwrap(),
        Some(101)
    );
}

#[tokio::test]
async fn bot_throttle_is_respected_and_webhooks_are_never_removed() {
    let app = Router::new()
        .route(
            "/sendMessage",
            post(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({"ok":false,"parameters":{"retry_after":7}})),
                )
            }),
        )
        .route(
            "/getWebhookInfo",
            post(|| async { Json(json!({"ok":true,"result":{"url":"https://example.org/"}})) }),
        );
    let tg = bot::Telegram::mock(serve_test(app).await);
    let cfg =
        config::Config::from_input(&b"https://example.org\n123:test\n42\n42\nhub\n"[..], None)
            .unwrap();
    assert!(
        tg.check(&cfg)
            .await
            .unwrap_err()
            .to_string()
            .contains("Webhook")
    );
    assert_eq!(
        tg.call("sendMessage", json!({}))
            .await
            .unwrap_err()
            .retry_after,
        Some(7)
    );
}
