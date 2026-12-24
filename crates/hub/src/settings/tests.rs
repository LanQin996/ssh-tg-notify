use super::*;
use crate::{
    database,
    visitor::{Decision, Gate},
};
use std::path::Path as FilePath;
use tokio::net::TcpListener;

fn memory() -> Connection {
    database::open(FilePath::new(":memory:")).unwrap()
}

#[test]
fn preferences_and_scoped_limits_survive_restart_and_expire() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("hub.db");
    let mut conn = database::open(&path)?;
    let prefs = Settings {
        max_per_minute: 3,
        verify_hours: 168,
        dedup_seconds: 0,
        welcome: "你好".into(),
        ..Default::default()
    };
    save(&mut conn, &prefs)?;
    moderate(&mut conn, "123-42", 42, 101, "block")?;
    moderate(&mut conn, "123-42", 42, 102, "mute_1h")?;
    assert!(moderate(&mut conn, "123-42", 42, 101, "mute_24h").is_err());
    assert!(moderate(&mut conn, "123-42", 42, 42, "block").is_err());
    assert!(moderate(&mut conn, "123-42", 42, 103, "invalid").is_err());
    drop(conn);
    let mut conn = database::open(&path)?;
    assert_eq!(load(&conn)?, prefs);
    assert!(restricted(&conn, "123-42", 101)?);
    assert!(restricted(&conn, "123-42", 102)?);
    assert!(!restricted(&conn, "123-43", 101)?);
    conn.execute("UPDATE visitor_limits SET muted_until=0", [])?;
    assert!(!restricted(&conn, "123-42", 102)?);
    cleanup(&conn)?;
    assert!(restricted(&conn, "123-42", 101)?);
    moderate(&mut conn, "123-42", 42, 101, "clear")?;
    assert!(!restricted(&conn, "123-42", 101)?);
    Ok(())
}

#[tokio::test]
async fn toggles_duplicate_checks_and_moderation_apply_without_restarts() -> Result<()> {
    let db = Db::new(memory());
    let gate = Gate::fixture(db.clone(), &[101, 102]).await;
    let send =
        |uid, id| gate.admit_message(uid, None, id, Some("opaque-fingerprint".to_owned()), false);
    assert_eq!(send(101, 1).await?.0, Decision::Pass);
    assert_eq!(send(101, 1).await?.0, Decision::Pass);
    assert_eq!(send(101, 2).await?.0, Decision::Duplicate);
    assert_eq!(send(102, 3).await?.0, Decision::Pass);
    db.run(|c| {
        save(
            c,
            &Settings {
                dedup_seconds: 0,
                allow_media: false,
                ..Default::default()
            },
        )
    })
    .await?;
    assert_eq!(send(101, 4).await?.0, Decision::Pass);
    assert_eq!(
        gate.admit_message(101, None, 5, None, true).await?.0,
        Decision::MediaDenied
    );
    db.run(|c| moderate(c, "123-42", 42, 101, "mute_7d"))
        .await?;
    assert_eq!(send(101, 6).await?.0, Decision::Ignore);
    db.run(|c| moderate(c, "123-42", 42, 101, "clear")).await?;
    assert_eq!(send(101, 7).await?.0, Decision::Challenge);
    db.run(|c| {
        save(
            c,
            &Settings {
                chat_enabled: false,
                ..Default::default()
            },
        )
    })
    .await?;
    assert_eq!(send(102, 8).await?.0, Decision::Disabled);
    assert_eq!(send(102, 9).await?.0, Decision::Ignore);
    assert_eq!(send(42, 10).await?.0, Decision::Pass);
    assert_eq!(
        db.run(|c| Ok(c.query_row(
            "SELECT COUNT(*) FROM visitor_access WHERE verified=0",
            [],
            |r| r.get::<_, i64>(0)
        )?))
        .await?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn panel_filters_validate_settings_and_isolate_visitors() -> Result<()> {
    let mut conn = memory();
    database::commit_update(&mut conn, "123-42", 1, Some((1, 101)))?;
    database::commit_update(&mut conn, "123-42", 2, Some((2, 101)))?;
    database::commit_update(&mut conn, "123-43", 3, Some((3, 999)))?;
    let db = Db::new(conn);
    let _gate = Gate::fixture(db.clone(), &[101, 102]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}/ui-api", listener.local_addr()?);
    let app = router(db, "123-42".into(), 42);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let http = ssh_tg_common::http_client()?;
    let get = |path: &str| http.get(format!("{base}/{path}")).send();
    let post = |path: &str, body: Value| http.post(format!("{base}/{path}")).json(&body).send();
    let mut data = get("settings").await?.json::<Value>().await?;
    assert_eq!(data, json!(Settings::default()));
    for (key, value) in [
        ("verify_hours", json!(99)),
        ("max_per_minute", json!(0)),
        ("dedup_seconds", json!(-1)),
        (
            "display",
            json!({"mini_app":true,"short_name":"https://invalid.test"}),
        ),
        ("display", json!({"minutes":61})),
        (
            "display",
            json!({"nickname":false,"username":false,"tgid":false}),
        ),
        ("welcome", json!("字".repeat(501))),
        ("bogus", json!(true)),
    ] {
        let mut invalid = data.clone();
        invalid[key] = value;
        assert_eq!(post("settings", invalid).await?.status(), 400);
    }
    data["welcome"] = json!("你好，欢迎联系！");
    data["display"]["mini_app"] = json!(true);
    data["display"]["short_name"] = json!("visitors");
    assert_eq!(
        post("settings", data.clone())
            .await?
            .json::<Value>()
            .await?,
        data
    );
    assert_eq!(get("settings").await?.json::<Value>().await?, data);
    assert_eq!(get("visitors").await?.json::<Value>().await?["total"], 2);
    assert_eq!(
        post("visitors/42/moderate", json!({"action":"block"}))
            .await?
            .status(),
        400
    );
    assert_eq!(
        post("visitors/555/moderate", json!({"action":"block"}))
            .await?
            .status(),
        200
    );
    assert_eq!(
        post("visitors/101/moderate", json!({"action":"mute_24h"}))
            .await?
            .status(),
        200
    );
    let results = get("visitors?status=muted&page=1&limit=1")
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(results["total"], 1);
    let v = &results["items"][0];
    assert_eq!(v["received"], 2);
    assert_eq!(v["id"], 101);
    assert!(v["verified_until"].is_null());
    assert!(v["muted_until"].as_i64().unwrap() >= now() + DAY - 5);
    assert_eq!(
        get("visitors?status=blocked&q=555")
            .await?
            .json::<Value>()
            .await?["items"][0]["last_seen"],
        Value::Null
    );
    assert_eq!(
        get("visitors?status=normal").await?.json::<Value>().await?["items"][0]["id"],
        102
    );
    assert_eq!(get("visitors?limit=0").await?.status(), 400);
    assert_eq!(get("visitors?page=0").await?.status(), 400);
    assert_eq!(get("visitors?status=bad").await?.status(), 400);
    assert_eq!(
        get("visitors?q=999").await?.json::<Value>().await?["total"],
        0
    );
    assert_eq!(
        post("visitors/555/moderate", json!({"action":"clear"}))
            .await?
            .status(),
        200
    );
    assert_eq!(
        get("visitors?status=blocked")
            .await?
            .json::<Value>()
            .await?["total"],
        0
    );
    Ok(())
}
