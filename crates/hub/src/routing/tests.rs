use super::*;
use crate::{database, delivery};
use std::path::Path;

fn setup() -> Result<(Connection, Config, Policy)> {
    let mut c = database::open(Path::new(":memory:"))?;
    let mut cfg = Config::from_input(&b"https://notify.example.org\n\n\n\nhub\n"[..], None)?;
    cfg.bot_token = "123:test".to_owned();
    cfg.chat_id = "-100123".to_owned();
    cfg.admin_id = 42;
    let p = Policy {
        enabled: true,
        group: cfg.chat_id.clone(),
        window: 60,
        offset: 480,
        minute: 1320,
        report: true,
        report_topic: 55,
        report_silent: true,
        rules: KINDS
            .iter()
            .map(|(k, _)| {
                let (mode, topic) = match *k {
                    "login" => ("batch", 22),
                    "deployed" => ("batch", 33),
                    "domain" => ("instant", 44),
                    "component" => ("record", 0),
                    "recovery" => ("daily", 0),
                    "expiry" => ("off", 0),
                    _ => ("instant", 11),
                };
                (
                    k.to_string(),
                    Rule {
                        mode: mode.into(),
                        topic,
                        silent: mode == "batch",
                    },
                )
            })
            .collect(),
    };
    save(&mut c, &cfg, p.clone(), 0)?;
    c.execute_batch("INSERT INTO nodes(id,name,secret_hash) VALUES(1,'one','s1'),(2,'two','s2');
 INSERT INTO cert_app VALUES('app','hash','https://example.org'); INSERT INTO cert_scope(node) VALUES(1),(2);")?;
    Ok((c, cfg, p))
}
fn login(c: &Connection, id: i64, node: i64) -> Result<()> {
    c.execute("INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method) VALUES(?,?,unixepoch(),0,'alice','192.0.2.33',22,'publickey')",params![node,id])?;
    Ok(())
}
#[test]
fn ready_batches_get_a_turn_without_starving_instant_alerts() -> Result<()> {
    let (mut c, cfg, _) = setup()?;
    login(&c, 1, 1)?;
    c.execute_batch(
        "UPDATE tg_policy SET deadline=unixepoch()+86400;
         UPDATE tg_received SET at=unixepoch()-61;
         WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<8)
         INSERT INTO cert_queue(id,node,kind,created,due)
            SELECT x,1,'offline',unixepoch(),0 FROM n;",
    )?;
    let at = now();
    for topic in [11, 11, 11, 11, 11, 22] {
        let job = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
        assert_eq!(job.body["message_thread_id"], topic);
        worker::finish(&mut c, job, 200, None, at)?;
    }
    // Even a flood of very old batches leaves room for real-time alerts.
    login(&c, 2, 1)?;
    login(&c, 3, 2)?;
    c.execute("UPDATE tg_received SET at=?-seq*300", [at])?;
    for topic in [11, 22, 11, 22] {
        let job = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
        assert_eq!(job.body["message_thread_id"], topic);
        worker::finish(&mut c, job, 200, None, at)?;
    }
    Ok(())
}

#[test]
fn route_history_expedites_only_the_intact_original_batch() -> Result<()> {
    let (mut c, cfg, _) = setup()?;
    for (id, node) in [(1, 1), (2, 2), (3, 2)] {
        login(&c, id, node)?;
    }
    c.execute("UPDATE tg_received SET at=unixepoch()-90", [])?;
    let at = now();
    let batch = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
    worker::finish(&mut c, batch, 503, Some(300), at)?;
    let mut info = json!({});
    let filter = delivery::Filter {
        node: Some(2),
        ..Default::default()
    };
    delivery::report(&c, &filter, &mut info)?;
    let event = &info["events"][0];
    assert_eq!(event["batch"], true);
    assert_eq!(event["nodes"], json!([1, 2]));
    assert_eq!(event["count"], 3);
    assert_eq!(event["attempt"], 1);
    assert_eq!(event["retryable"], true);
    assert!(!info.to_string().contains("alice"));
    login(&c, 4, 1)?;
    c.execute("UPDATE logins SET due=? WHERE seq=4", [at + 200])?;
    delivery::retry(&mut c, 1)?;
    assert!(delivery::retry(&mut c, 1).is_err());
    assert_eq!(
        c.query_row("SELECT count(*) FROM logins WHERE due=0", [], |r| r
            .get::<_, i64>(0))?,
        3
    );
    let again = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
    worker::finish(&mut c, again, 502, Some(300), at)?;
    assert!(delivery::retry(&mut c, 1).is_err());
    c.execute("UPDATE logins SET sent=0 WHERE seq=2", [])?;
    assert!(delivery::retry(&mut c, 2).is_err());
    assert!(!c.prepare("SELECT 1 FROM logins WHERE due=0")?.exists([])?);
    c.execute("DELETE FROM delivery_history", [])?;
    assert!(!c.prepare("SELECT 1 FROM tg_member")?.exists([])?);
    Ok(())
}

#[test]
fn instant_retry_and_group_backoff_are_enforced_at_dispatch_and_in_history() -> Result<()> {
    let (mut c, cfg, _) = setup()?;
    c.execute_batch(
        "INSERT INTO presence_outbox(node,last_seen,occurred,recovered)
        VALUES(1,1,unixepoch(),0),(2,1,unixepoch(),0);",
    )?;
    let at = now();
    let first = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
    worker::finish(&mut c, first, 500, Some(300), at)?;
    let mut info = json!({});
    delivery::report(&c, &Default::default(), &mut info)?;
    assert_eq!(info["events"][0]["retryable"], true);
    delivery::retry(&mut c, 1)?;
    let again = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
    worker::finish(&mut c, again, 503, Some(300), at)?;
    let other = worker::next(&mut c, &cfg.chat_id, at)?.unwrap();
    worker::finish(&mut c, other, 429, Some(90), at)?;
    login(&c, 1, 1)?;
    assert!(worker::next(&mut c, &cfg.chat_id, at + 70)?.is_none());
    assert!(delivery::retry(&mut c, 2).is_err());
    assert!(delivery::retry(&mut c, 3).is_err());
    delivery::report(&c, &Default::default(), &mut info)?;
    let queue = &info["queues"][0];
    assert_eq!(queue["channel"], "Telegram");
    assert_eq!(queue["pending"], 3);
    assert_eq!(queue["retries"], 2);
    assert_eq!(queue["merging"], 1);
    assert_eq!(queue["limited_until"], at + 90);
    assert_eq!(queue["next_retry"], at + 90);
    c.execute("UPDATE tg_dispatch SET limited_until=0", [])?;
    assert!(delivery::retry(&mut c, 3).is_err());
    delivery::retry(&mut c, 2)?;
    Ok(())
}

#[test]
fn routes_priority_batches_retries_and_reconfiguration() -> Result<()> {
    let (mut c, cfg, p) = setup()?;
    let chat = &cfg.chat_id;
    for i in 1..=4 {
        login(&c, i, if i == 3 { 2 } else { 1 })?;
    }
    c.execute_batch("INSERT INTO login_notes VALUES(4,'new IP',0,NULL,0);")?;
    let now = now();
    let risk = worker::next(&mut c, chat, now)?.unwrap();
    assert_eq!(risk.body["chat_id"], "-100123");
    assert_eq!(risk.body["message_thread_id"], 11);
    assert_eq!(risk.body["disable_notification"], false);
    assert!(risk.body["text"].as_str().unwrap().contains("new IP"));
    worker::finish(&mut c, risk, 200, None, now)?;
    assert!(worker::next(&mut c, chat, now)?.is_none());
    let merged = worker::next(&mut c, chat, now + 61)?.unwrap();
    let body = merged.body.clone();
    assert_eq!(body["message_thread_id"], 22);
    assert_eq!(body["disable_notification"], true);
    let text = body["text"].as_str().unwrap();
    assert!(
        text.contains("one")
            && text.contains("two")
            && text.contains("× 2")
            && text.contains("3 条")
    );
    worker::finish(&mut c, merged, 429, Some(60), now + 61)?;
    assert!(worker::next(&mut c, chat, now + 62)?.is_none());
    let retry = worker::next(&mut c, chat, now + 122)?.unwrap();
    assert_eq!(retry.body, body);
    worker::finish(&mut c, retry, 200, None, now + 122)?;
    assert_eq!(
        c.query_row("SELECT count(*) FROM logins WHERE sent>0", [], |r| r
            .get::<_, i64>(0))?,
        4
    );
    login(&c, 5, 1)?;
    let old = worker::next(&mut c, chat, now + 123)?.unwrap();
    assert!(save(&mut c, &cfg, p.clone(), 0).is_err());
    save(&mut c, &cfg, p, 1)?;
    worker::finish(&mut c, old, 200, None, now + 124)?;
    assert!(worker::next(&mut c, chat, now + 125)?.is_none());
    assert_eq!(
        c.query_row("SELECT sent FROM logins WHERE seq=5", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}
#[test]
fn cert_domains_presence_and_daily_report() -> Result<()> {
    let (mut c, cfg, p) = setup()?;
    let chat = &cfg.chat_id;
    let at = now();
    c.execute_batch("INSERT INTO cert_queue(id,node,kind,created,due,site) VALUES ('a',1,'deployed',unixepoch(),0,'www.example.org'),('b',2,'deployed',unixepoch(),0,'*.example.org'),('c',1,'connected',unixepoch(),0,NULL),('d',1,'expiring',unixepoch(),0,'x.example.org');
 INSERT INTO presence_outbox(node,last_seen,occurred,recovered) VALUES(1,1,unixepoch(),0),(1,2,unixepoch(),1);")?;
    let offline = worker::next(&mut c, chat, at)?.unwrap();
    assert_eq!(offline.body["message_thread_id"], 11);
    worker::finish(&mut c, offline, 200, None, at)?;
    let expires = at.div_euclid(DAY) * DAY + 3 * DAY;
    for _ in 0..2 {
        DomainBatch {
            domains: vec![Milestone {
                site: "example.org".into(),
                expires,
                stage: 7,
            }],
        }
        .store(&mut c, "app".into())?;
    }
    let domain = worker::next(&mut c, chat, at + 1)?.unwrap();
    assert_eq!(domain.body["message_thread_id"], 44);
    assert!(
        domain.body["text"]
            .as_str()
            .unwrap()
            .contains("example.org")
    );
    worker::finish(&mut c, domain, 200, None, at + 1)?;
    assert!(worker::next(&mut c, chat, at + 2)?.is_none());
    let certs = worker::next(&mut c, chat, at + 61)?.unwrap();
    assert_eq!(certs.body["message_thread_id"], 33);
    assert!(
        certs.body.to_string().contains("www.example.org")
            && certs.body.to_string().contains("*.example.org")
    );
    worker::finish(&mut c, certs, 200, None, at + 61)?;
    let deadline = p.next(at + 61);
    let daily = worker::next(&mut c, chat, deadline)?.unwrap();
    assert_eq!(daily.body["message_thread_id"], 55);
    let text = daily.body["text"].as_str().unwrap();
    assert!(
        text.contains("分机恢复：1")
            && text.contains("证书部署成功：2")
            && !text.contains("证书组件状态")
            && !text.contains("证书即将到期")
    );
    worker::finish(&mut c, daily, 200, None, deadline)?;
    assert!(worker::next(&mut c, chat, deadline + 5)?.is_none());
    assert_eq!(status(&c, &cfg)?["recorded"]["component"], 1);
    assert_eq!(p.next(0), 14 * 3600);
    assert_eq!(p.next(14 * 3600), DAY + 14 * 3600);
    Ok(())
}
#[test]
fn invalid_targets_and_private_delivery_are_rejected() -> Result<()> {
    let (mut c, mut cfg, mut p) = setup()?;
    assert!(worker::next(&mut c, "42", now())?.is_none());
    assert!(
        payload("-100", 0, false, "test")
            .get("message_thread_id")
            .is_none()
    );
    p.report = false;
    assert!(!p.valid(&cfg));
    p.report = true;
    cfg.chat_id = "42".into();
    p.group = cfg.chat_id.clone();
    assert!(!p.valid(&cfg));
    control::save_bot(&mut c, &cfg, None)?;
    assert!(!active(&c)? && !accept_domains(&c)?);
    Ok(())
}

#[tokio::test]
async fn mock_forum_receives_one_probe_and_a_real_batch_without_admin_messages() -> Result<()> {
    use axum::{Json, Router, routing::post};
    use tokio::{net::TcpListener, sync::mpsc, time::timeout};
    let (c, cfg, mut p) = setup()?;
    for rule in p.rules.values_mut() {
        rule.topic = 22;
    }
    p.report_topic = 22;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let app=Router::new().route("/sendMessage",post(move |Json(msg):Json<Value>| {
     tx.send(msg).unwrap();
     async{Json(json!({"ok":true,"result":{"message_id":11,"message_thread_id":22,"chat":{"id":-100123}}}))}
 }));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let bot = Telegram::mock(format!("http://{}", listener.local_addr()?));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    p.test(&bot).await?;
    let probe = rx.try_recv()?;
    assert_eq!(probe["disable_notification"], true);
    assert_eq!(probe["message_thread_id"], 22);
    assert!(rx.try_recv().is_err());
    login(&c, 1, 1)?;
    login(&c, 2, 2)?;
    c.execute("UPDATE tg_received SET at=at-65", [])?;
    let db = Db::new(c);
    let task = tokio::spawn(deliver(db, bot, cfg.chat_id));
    let msg = timeout(Duration::from_secs(3), rx.recv()).await?.unwrap();
    task.abort();
    assert_eq!(msg["chat_id"], "-100123");
    assert_eq!(msg["message_thread_id"], 22);
    assert!(msg["text"].as_str().unwrap().contains("2 条"));
    Ok(())
}
