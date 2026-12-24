use super::*;
use crate::database::Db;
use axum::{Json, Router, routing::post};
use ssh_tg_common::{hex_id, now};
use std::path::Path;
use tokio::sync::mpsc;

const SCOPE: &str = "123-42";

async fn fixture() -> Gate {
    let mut db = database::open(Path::new(":memory:")).unwrap();
    database::commit_update(&mut db, SCOPE, 1, Some((10, 101))).unwrap();
    database::commit_update(&mut db, SCOPE, 2, Some((11, 102))).unwrap();
    Gate::fixture(Db::new(db), &[101, 102]).await
}

fn callback(action: &str) -> Value {
    json!({
        "id":"query", "from":{"id":42,"is_bot":false}, "data":action,
        "message":{
            "from":{"id":123,"is_bot":true}, "date":now(), "message_id":10,
            "chat":{"id":42,"type":"private"}, "text":"访客 ID：102"
        }
    })
}

async fn restricted(gate: &Gate, uid: i64) -> bool {
    gate.db
        .run(move |db| settings::restricted(db, SCOPE, uid))
        .await
        .unwrap()
}

async fn mock() -> (Telegram, mpsc::UnboundedReceiver<Value>) {
    let (capture, messages) = mpsc::unbounded_channel();
    let mut app = Router::new();
    for method in ["answerCallbackQuery", "sendMessage", "copyMessage"] {
        let capture = capture.clone();
        app = app.route(
            &format!("/{method}"),
            post(move |Json(mut body): Json<Value>| {
                body["method"] = json!(method);
                capture.send(body).unwrap();
                async { Json(json!({"ok":true,"result":{"message_id":30}})) }
            }),
        );
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tg = Telegram::mock(format!("http://{}", listener.local_addr().unwrap()));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (tg, messages)
}

#[test]
fn stable_fingerprints_do_not_include_transport_or_commands() {
    let text = json!({"text":"hello","message_id":10});
    let same = json!({"text":"hello","message_id":11});
    assert!(hex_id(&fingerprint(&text).unwrap()));
    assert_eq!(fingerprint(&text), fingerprint(&same));
    for cmd in ["/start", "/help@my_bot", " /id", "/other"] {
        assert!(fingerprint(&json!({"text":cmd})).is_none());
    }
    let photo = json!({"photo":[{"file_unique_id":"small"},{"file_unique_id":"stable","file_id":"x"}],"caption":"caption"});
    let mut another = photo.clone();
    another["photo"][1]["file_id"] = json!("changed");
    assert_eq!(fingerprint(&photo), fingerprint(&another));
    another["caption"] = json!("different");
    assert_ne!(fingerprint(&photo), fingerprint(&another));
    assert_ne!(fingerprint(&photo), fingerprint(&text));
    assert!(fingerprint(&json!({"document":{}})).is_none());
}

#[tokio::test]
async fn welcome_media_policy_and_private_admin_buttons() {
    let gate = fixture().await;
    let prefs = Settings {
        welcome: "欢迎访客".into(),
        verify_hours: 168,
        protect_content: true,
        ..Settings::default()
    };
    let prompt = challenge(&gate, 101, &prefs);
    assert!(prompt.body["text"].as_str().unwrap().contains("欢迎访客"));
    assert!(prompt.body["text"].as_str().unwrap().contains("168 小时"));
    let start = compose(&json!({"text":"/start"}), 101, 42, None, &prefs);
    assert!(start.body["text"].as_str().unwrap().contains("欢迎访客"));
    assert!(start.body["reply_markup"].is_null());
    for msg in [
        json!({"text":"hi"}),
        json!({"video":{"file_unique_id":"unique"},"message_id":11}),
    ] {
        let copy = compose(&msg, 101, 42, None, &prefs);
        assert_eq!(copy.body["chat_id"], 42);
        assert_eq!(copy.body["protect_content"], true);
        let keys = &copy.body["reply_markup"]["inline_keyboard"];
        let actions: Vec<_> = keys
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|row| row.as_array().unwrap())
            .map(|k| k["callback_data"].as_str().unwrap())
            .collect();
        assert_eq!(
            actions,
            ["info", "block", "clear", "mute_1h", "mute_24h", "mute_7d"]
        );
        let reply = compose(&msg, 42, 42, Some(101), &prefs);
        assert_eq!(reply.body["protect_content"], true);
        assert!(reply.body["reply_markup"].is_null());
    }
}

#[tokio::test]
async fn callback_requires_admin_bot_private_chat_and_live_visitor_route() {
    let gate = fixture().await;
    gate.db
        .run(|db| {
            db.execute("UPDATE routes SET created=1 WHERE mid=11", [])?;
            Ok(())
        })
        .await
        .unwrap();
    let (tg, mut messages) = mock().await;
    for (n, (pointer, value)) in [
        ("/from/id", json!(102)),
        ("/message/from/id", json!(999)),
        ("/message/from/is_bot", json!(false)),
        ("/message/chat/id", json!(777)),
        ("/message/chat/type", json!("group")),
        ("/message/message_id", json!(11)),
        ("/message/message_id", json!(999)),
        ("/message/date", json!(0)),
        ("/data", json!("block:102")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut query = callback("block");
        *query.pointer_mut(pointer).unwrap() = value;
        let update = json!({"update_id":n+10,"callback_query":query});
        handle_callback(&gate, &tg, &update).await.unwrap();
        let ack = messages.try_recv().unwrap();
        assert_eq!(ack["method"], "answerCallbackQuery");
        assert_eq!(ack["show_alert"], true);
        assert_eq!(
            gate.db.run(|db| database::offset(db, SCOPE)).await.unwrap(),
            n as i64 + 11
        );
    }
    assert!(!restricted(&gate, 101).await);
    assert!(!restricted(&gate, 102).await);
}

#[tokio::test]
async fn button_targets_only_mapped_visitor_and_restricted_replies_are_not_sent() {
    let gate = fixture().await;
    let (tg, mut messages) = mock().await;
    let (tx, rx) = mpsc::channel(2);
    let worker = tokio::spawn(bot::deliver(gate.db.clone(), tg.clone(), "42".into(), rx));
    let info = json!({"update_id":20,"callback_query":callback("info")});
    handle_callback(&gate, &tg, &info).await.unwrap();
    let result = messages.try_recv().unwrap();
    assert_eq!(result["show_alert"], true);
    assert!(result["text"].as_str().unwrap().contains("101"));
    for action in ["mute_1h", "mute_24h", "mute_7d", "block"] {
        let (_, alert) = moderate(&gate, &callback(action)).await.unwrap();
        assert!(!alert);
        assert!(restricted(&gate, 101).await);
        assert!(!restricted(&gate, 102).await);
    }
    let mut reply = json!({"update_id":21,"message":{"chat":{"type":"private","id":42},"from":{"id":42},"message_id":25,"text":"reply","reply_to_message":{"message_id":10}}});
    process(&gate, &tx, &reply).await.unwrap();
    let result = messages.try_recv().unwrap();
    assert_eq!(result["method"], "sendMessage");
    assert_eq!(result["chat_id"], 42);
    assert!(result["text"].as_str().unwrap().contains("未发送"));
    moderate(&gate, &callback("clear")).await.unwrap();
    assert!(!restricted(&gate, 101).await);
    reply["update_id"] = json!(22);
    process(&gate, &tx, &reply).await.unwrap();
    let result = messages.try_recv().unwrap();
    assert_eq!(result["method"], "copyMessage");
    assert_eq!(result["chat_id"], 101);
    drop(tx);
    worker.await.unwrap().unwrap();
}

#[tokio::test]
async fn polling_accepts_button_and_advances_even_if_answer_is_expired() {
    let gate = Arc::new(fixture().await);
    let (observed, mut requests) = mpsc::unbounded_channel();
    let app=Router::new().route("/getUpdates",post(move |Json(body):Json<Value>| {
        let tx=observed.clone();
        async move {
            tx.send(body.clone()).unwrap();
            if body["offset"]==2 {
                return Json(json!({"ok":true,"result":[{"update_id":5,"callback_query":callback("block")}]}));
            }
            sleep(Duration::from_secs(5)).await;
            Json(json!({"ok":true,"result":[]}))
        }
    })).route("/answerCallbackQuery",post(||async {axum::http::StatusCode::BAD_REQUEST}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tg = Telegram::mock(format!("http://{}", listener.local_addr().unwrap()));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    // No delivery worker: callback acknowledgements must not wait for the SSH outbox.
    let (tx, _rx) = mpsc::channel(1);
    let task = tokio::spawn(poll(tg, tx, gate.clone()));
    timeout(Duration::from_secs(5), async {
        let first = requests.recv().await.unwrap();
        assert_eq!(
            first["allowed_updates"],
            json!(["message", "callback_query"])
        );
        assert_eq!(requests.recv().await.unwrap()["offset"], 6);
        assert!(restricted(&gate, 101).await);
    })
    .await
    .unwrap();
    task.abort();
}

#[tokio::test]
async fn guest_settings_apply_without_disabling_admin_messages() {
    let gate = fixture().await;
    let (tg, mut messages) = mock().await;
    let (tx, rx) = mpsc::channel(2);
    let worker = tokio::spawn(bot::deliver(gate.db.clone(), tg, "42".into(), rx));
    let update = |id: i64, uid: i64, content: &str| json!({"update_id":id,"message":{"chat":{"type":"private","id":uid},"from":{"id":uid},"message_id":id,"text":content}});
    let set = |enabled| {
        gate.db.run(move |db| {
            settings::save(
                db,
                &Settings {
                    chat_enabled: enabled,
                    allow_media: false,
                    protect_content: true,
                    welcome: "欢迎测试".into(),
                    verify_hours: 1,
                    ..Settings::default()
                },
            )
        })
    };
    set(true).await.unwrap();
    process(&gate, &tx, &update(21, 103, "/start"))
        .await
        .unwrap();
    let prompt = messages.try_recv().unwrap();
    assert_eq!(prompt["chat_id"], 103);
    assert!(prompt["text"].as_str().unwrap().contains("欢迎测试"));
    assert!(prompt["text"].as_str().unwrap().contains("1 小时"));
    let mut media = update(22, 102, "");
    media["message"]["video"] = json!({"file_unique_id":"video-1"});
    process(&gate, &tx, &media).await.unwrap();
    assert_eq!(messages.try_recv().unwrap()["chat_id"], 102);
    process(&gate, &tx, &update(23, 101, "repeat"))
        .await
        .unwrap();
    assert_eq!(messages.try_recv().unwrap()["chat_id"], 42);
    process(&gate, &tx, &update(24, 101, "repeat"))
        .await
        .unwrap();
    let duplicate = messages.try_recv().unwrap();
    assert_eq!(duplicate["chat_id"], 101);
    assert!(duplicate["text"].as_str().unwrap().contains("重复"));
    set(false).await.unwrap();
    process(&gate, &tx, &update(25, 104, "closed"))
        .await
        .unwrap();
    assert_eq!(messages.try_recv().unwrap()["chat_id"], 104);
    let mut reply = update(26, 42, "");
    reply["message"]["video"] = json!({"file_unique_id":"video-2"});
    reply["message"]["reply_to_message"] = json!({"message_id":10});
    process(&gate, &tx, &reply).await.unwrap();
    let result = messages.try_recv().unwrap();
    assert_eq!(result["method"], "copyMessage");
    assert_eq!(result["chat_id"], 101);
    assert_eq!(result["protect_content"], true);
    drop(tx);
    worker.await.unwrap().unwrap();
}
