use super::*;
use crate::{database, nodes, settings, snapshots, ui};
use serde_json::{Value, json};
use ssh_tg_common::{http_client, now, sha256};
use std::path::Path;
use tokio::net::TcpListener;

fn fixture(path: &Path) -> Result<Connection> {
    let c = database::open(path)?;
    c.execute_batch(
        "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'one','one'),(2,'two','two'),(3,'three','three');
         INSERT INTO node_policy(node,team) VALUES(1,'prod'),(2,'prod');",
    )?;
    Ok(c)
}

fn login(at: i64, ip: &str) -> Event {
    Event {
        id: sha256(format!("{at}/{ip}")),
        occurred_at: at,
        offset_seconds: 0,
        user: "alice".into(),
        ip: ip.parse().unwrap(),
        port: 2222,
        method: "publickey".into(),
    }
}

#[test]
fn overrides_follow_live_team_and_restore_from_snapshot() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut c = fixture(&dir.path().join("hub.db"))?;
    let prefs = settings::Settings {
        login_rules: Rules {
            new_ip: true,
            trusted: "192.0.2.1".into(),
            ..Default::default()
        },
        login_overrides: serde_json::from_value(json!([
            {"target":{"node":2},"trusted":"","new_user":false,"quiet":[0,0],"merge_minutes":0},
            {"target":{"team":"prod"},"trusted":"2001:db8::/32","new_user":true,
             "quiet":[22,8],"unusual":[23,7],"merge_minutes":5}
        ]))?,
        ..Default::default()
    };
    settings::save(&mut c, &prefs)?;
    let resolve = |c: &Connection, id| {
        let saved = settings::load(c)?;
        saved.login_rules.for_node(c, id, &saved.login_overrides)
    };
    let group = resolve(&c, 1)?;
    assert!(group.new_user && group.new_ip && group.merge_minutes == 5);
    assert_eq!(group.trusted, "2001:db8::/32");
    let local = resolve(&c, 2)?;
    assert!(local.new_ip && !local.new_user && local.trusted.is_empty());
    assert_eq!(
        (local.quiet_start, local.quiet_end, local.merge_minutes),
        (0, 0, 0)
    );
    assert_eq!((local.unusual_start, local.unusual_end), (23, 7));
    assert_eq!(resolve(&c, 3)?, prefs.login_rules);
    let backup = snapshots::create(&c)?;
    c.execute("UPDATE node_policy SET team='dev' WHERE node=1", [])?;
    assert_eq!(resolve(&c, 1)?, prefs.login_rules);
    settings::save(&mut c, &Default::default())?;
    snapshots::restore(&mut c, &backup)?;
    assert_eq!(resolve(&c, 1)?, group);
    assert_eq!(resolve(&c, 2)?, local);
    Ok(())
}

#[tokio::test]
async fn cross_node_risk_respects_time_trust_replay_and_delivery() -> Result<()> {
    let mut c = fixture(Path::new(":memory:"))?;
    let at = now();
    let hour = ((at / 3600 + 8) % 24) as u8;
    let prefs = settings::Settings {
        login_rules: Rules {
            quiet_start: hour,
            quiet_end: (hour + 2) % 24,
            merge_minutes: 5,
            ..Default::default()
        },
        login_overrides: serde_json::from_value(json!([
            {"target":{"team":"prod"},"cross_nodes":true,"trusted":"2001:db8::/32"},
            {"target":{"node":2},"trusted":"192.0.2.0/24"}
        ]))?,
        ..Default::default()
    };
    settings::save(&mut c, &prefs)?;
    c.execute("INSERT INTO active_channels VALUES('Bark')", [])?;
    for (node, age, ip) in [
        ("one", 601, "203.0.113.1"),
        ("two", 0, "203.0.113.1"),
        ("three", 100, "192.0.2.4"),
        ("two", 0, "192.0.2.4"),
        ("three", 600, "2001:db8::4"),
        ("one", 600, "2001:db8::4"),
        ("one", 601, "2001:db8::4"),
        ("two", 10, "198.51.100.2"),
        ("two", 0, "198.51.100.2"),
        ("one", 11, "198.51.100.2"),
    ] {
        nodes::ingest(&mut c, node, &login(at - age, ip), true)?;
    }
    assert!(database::next_pending(&mut c)?.is_none());
    let e = login(at, "2001:db8::4");
    assert_eq!(nodes::ingest(&mut c, "two", &e, true)?, Some(true));
    assert_eq!(nodes::ingest(&mut c, "two", &e, true)?, Some(false));
    let job = database::next_pending(&mut c)?.unwrap();
    assert!(
        job.message
            .contains("【高风险】同一 IP 10 分钟内跨分机登录")
    );
    let bodies: Vec<String> = c
        .prepare("SELECT body FROM channel_queue")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("【高风险】"));
    let app = ui::router(database::Db::new(c), "https://test.example".into());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/ui-api/logs?flagged=true", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let logs = http_client()?
        .get(url)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(logs["total"], 1);
    assert_eq!(logs["items"][0]["risk"], "high");
    assert_eq!(logs["items"][0]["quiet"], false);
    assert!(
        logs["items"][0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("同一 IP")
    );
    Ok(())
}

#[test]
fn delayed_high_risk_login_during_maintenance_is_graded_but_never_queued() -> Result<()> {
    let mut c = fixture(Path::new(":memory:"))?;
    let prefs = settings::Settings {
        login_overrides: serde_json::from_value(json!([
            {"target":{"team":"prod"},"cross_nodes":true}
        ]))?,
        ..Default::default()
    };
    settings::save(&mut c, &prefs)?;
    let at = now();
    let ip = "203.0.113.7";
    nodes::ingest(&mut c, "one", &login(at - 180, ip), false)?;
    c.execute_batch(
        "INSERT INTO node_maintenance VALUES(2,unixepoch()-150,unixepoch()-30);
         INSERT INTO active_channels VALUES('Bark');
         UPDATE tg_policy SET body='{}';",
    )?;
    nodes::ingest(&mut c, "two", &login(at - 90, ip), true)?;
    assert!(
        c.prepare("SELECT 1 FROM login_notes WHERE reason LIKE '【高风险】%'")?
            .exists([])?
    );
    for table in ["tg_pending", "channel_queue"] {
        assert!(!c.prepare(&format!("SELECT 1 FROM {table}"))?.exists([])?);
    }
    nodes::ingest(&mut c, "two", &login(at, ip), true)?;
    assert!(
        c.prepare("SELECT 1 FROM tg_pending WHERE kind='risk'")?
            .exists([])?
    );
    assert!(
        c.prepare("SELECT 1 FROM channel_queue WHERE node=2")?
            .exists([])?
    );
    Ok(())
}

#[test]
fn highest_grade_wins_and_legacy_notes_stay_ungraded() -> Result<()> {
    let c = fixture(Path::new(":memory:"))?;
    let mut rules: Rules = serde_json::from_value(json!({"unusual_start":8,"unusual_end":9}))?;
    assert!(!rules.cross_nodes);
    let e = login(0, "192.0.2.1");
    assert!(rules.reasons(&c, 1, &e)?.starts_with("【低风险】"));
    rules.new_ip = true;
    assert!(rules.reasons(&c, 1, &e)?.starts_with("【中风险】"));
    rules.root_password = true;
    let root = Event {
        user: "root".into(),
        method: "password".into(),
        ..e
    };
    assert!(rules.reasons(&c, 1, &root)?.starts_with("【高风险】"));
    assert!(Risk::split("首次出现的 IP") == (Risk::Unknown, "首次出现的 IP"));
    assert!(Risk::split("") == (Risk::Normal, ""));
    Ok(())
}

#[tokio::test]
async fn settings_reject_invalid_overrides_and_accept_large_valid_policies() -> Result<()> {
    let db = database::Db::new(fixture(Path::new(":memory:"))?);
    let app = settings::router(db, "test".to_owned(), 42);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/ui-api/settings", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = http_client()?;
    let mut body = json!(settings::Settings::default());
    for items in [
        json!([{"target":{"node":0}}]),
        json!([{"target":{"team":" "}}]),
        json!([{"target":{"node":1}},{"target":{"node":1}}]),
        json!([{"target":{"team":"prod"},"trusted":"192.0.2.1/24"}]),
        json!([{"target":{"node":2},"quiet":[24,0]}]),
        json!([{"target":{"node":2},"merge_minutes":61}]),
        json!([{"target":{"node":2},"unknown":false}]),
    ] {
        body["login_overrides"] = items;
        assert_eq!(client.post(&url).json(&body).send().await?.status(), 400);
    }
    let mut items: Vec<_> = (0..65)
        .map(|i| {
            json!({
                "target":{"team":format!("team-{i}")},"trusted":"2001:db8::/32\n".repeat(32)
            })
        })
        .collect();
    body["login_overrides"] = json!(items);
    assert_eq!(client.post(&url).json(&body).send().await?.status(), 400);
    items.pop();
    body["login_overrides"] = json!(items);
    assert_eq!(client.post(&url).json(&body).send().await?.status(), 200);
    let saved = client
        .get(&url)
        .send()
        .await?
        .json::<settings::Settings>()
        .await?;
    assert_eq!(saved.login_overrides.len(), 64);
    Ok(())
}
