use super::*;
use crate::{api, bot, database, relay};
use axum::routing::post;
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    time::{Duration, sleep, timeout},
};

const HOST: &str = "notify.example.org";
const ORIGIN: &str = "https://notify.example.org";

fn memory() -> Db {
    Db::new(database::open(Path::new(":memory:")).unwrap())
}
async fn listen(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

fn signed(uid: i64, at: i64) -> String {
    let user = json!({"id":uid,"first_name":"测试"}).to_string();
    let mut derive = Hmac256::new_from_slice(b"WebAppData").unwrap();
    derive.update(b"123:test");
    let mut mac = Hmac256::new_from_slice(&derive.finalize().into_bytes()).unwrap();
    mac.update(format!("auth_date={at}\nquery_id=test\nuser={user}").as_bytes());
    let hash = format!("{:x}", mac.finalize().into_bytes());
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("user", &user)
        .append_pair("query_id", "test")
        .append_pair("hash", &hash)
        .append_pair("auth_date", &at.to_string())
        .finish()
}

#[tokio::test]
async fn validates_independent_telegram_vector_and_rejects_ambiguous_or_stale_data() {
    let gate = Gate::fixture(memory(), &[]).await;
    // Independently computed by Python hmac for fixture token 123:test.
    let raw = "user=%7B%22id%22%3A101%2C%22first_name%22%3A%22test+A+%2B+B%22%7D&query_id=example-1&auth_date=1700000000&signature=example&hash=b42db0ab828e5acb139e5a9b2f1eda59ddf26ae29e3aeb39d2b24be1d91e57e9";
    let at = 1_700_000_000;
    assert_eq!(gate.visitor_id(raw, at), Some(101));
    assert_eq!(gate.visitor_id(&raw.replace("101", "100"), at), None);
    assert_eq!(gate.visitor_id(&format!("{raw}&auth_date={at}"), at), None);
    assert_eq!(gate.visitor_id(&signed(42, at), at), None);
    assert_eq!(gate.visitor_id(&signed(101, at), at + 301), None);
    assert_eq!(gate.visitor_id(&signed(101, at), at - 31), None);
}

struct Browser {
    http: reqwest::Client,
    base: String,
}
impl Browser {
    async fn start(gate: Arc<Gate>) -> Self {
        let base = listen(api::router(gate.db.clone()).merge(router(gate))).await;
        Self {
            http: http_client().unwrap(),
            base,
        }
    }
    fn post(&self) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}/?verify", self.base))
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN)
    }
    async fn proof(&self, uid: i64, token: Option<&str>, expected: u16) -> Value {
        let response = self
            .post()
            .json(&json!({"init_data":signed(uid,now()),"turnstile":token}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        let data = response.json::<Value>().await.unwrap();
        assert!(!data.to_string().contains("private-test-key"));
        data
    }
}

async fn mock_siteverify(State(count): State<Arc<AtomicUsize>>, body: String) -> Response {
    count.fetch_add(1, Ordering::SeqCst);
    let fields = url::form_urlencoded::parse(body.as_bytes()).collect::<BTreeMap<_, _>>();
    assert_eq!(fields.len(), 2);
    assert_eq!(&fields["secret"], "private-test-key");
    let token = &fields["response"];
    let (mode, binding) = token.split_once(':').unwrap_or(("", token));
    if mode == "down" {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    Json(json!({
        "success":mode!="fail", "action":if mode=="login" {"login"}else{"tg_chat"},
        "hostname":if mode=="other" {"other.example.org"}else{HOST},"cdata":binding
    }))
    .into_response()
}
async fn mock_gate(db: Db) -> (Arc<Gate>, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::default());
    let mut gate = Gate::fixture(db, &[]).await;
    gate.endpoint = listen(
        Router::new()
            .route("/", post(mock_siteverify))
            .with_state(count.clone()),
    )
    .await;
    (Arc::new(gate), count)
}

#[tokio::test]
async fn block_and_close_cancel_pending_proofs_and_lifetime_uses_current_settings() -> Result<()> {
    let db = memory();
    let (gate, calls) = mock_gate(db.clone()).await;
    let web = Browser::start(gate.clone()).await;
    assert_eq!(gate.admit(101, None).await?, Decision::Challenge);
    let proof = web.proof(101, None, 200).await;
    db.run(|c| settings::moderate(c, "123-42", 42, 101, "block"))
        .await?;
    web.proof(101, proof["cdata"].as_str(), 410).await;
    assert_eq!(gate.admit(101, None).await?, Decision::Ignore);
    assert_eq!(gate.admit(102, None).await?, Decision::Challenge);
    let ticket = web.proof(102, None, 200).await;
    db.run(|c| {
        settings::save(
            c,
            &Settings {
                chat_enabled: false,
                ..Default::default()
            },
        )
    })
    .await?;
    web.proof(102, ticket["cdata"].as_str(), 410).await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    db.run(|c| {
        settings::save(
            c,
            &Settings {
                verify_hours: 1,
                ..Default::default()
            },
        )
    })
    .await?;
    assert_eq!(gate.admit(103, None).await?, Decision::Challenge);
    let fresh = web.proof(103, None, 200).await;
    let result = web.proof(103, fresh["cdata"].as_str(), 200).await;
    assert_eq!(result["verify_hours"], 1);
    assert_eq!(
        db.run(|c| Ok(c.query_row(
            "SELECT expires-verified FROM visitor_access WHERE visitor=103",
            [],
            |r| r.get::<_, i64>(0)
        )?))
        .await?,
        3600
    );
    Ok(())
}

#[tokio::test]
async fn siteverify_is_bound_to_user_scope_action_and_host_and_is_single_use() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("visitor.db");
    let (gate, count) = mock_gate(Db::new(database::open(&path).unwrap())).await;
    let web = Browser::start(gate.clone()).await;
    web.proof(101, None, 410).await;
    assert_eq!(gate.admit(101, None).await.unwrap(), Decision::Challenge);
    assert_eq!(gate.admit(102, None).await.unwrap(), Decision::Challenge);
    let ticket = web.proof(101, None, 200).await;
    let binding = ticket["cdata"].as_str().unwrap();
    assert!(hex_id(binding));
    web.proof(102, Some(binding), 403).await;
    for (mode, status) in [("fail", 403), ("other", 403), ("login", 403), ("down", 503)] {
        web.proof(101, Some(&format!("{mode}:{binding}")), status)
            .await;
        assert_eq!(gate.admit(101, None).await.unwrap(), Decision::Ignore);
    }
    let ok = web.proof(101, Some(binding), 200).await;
    assert_eq!(ok, json!({"verified":true,"verify_hours":24}));
    web.proof(101, Some(binding), 410).await;
    assert_eq!(count.load(Ordering::SeqCst), 6);
    assert_eq!(gate.admit(102, None).await.unwrap(), Decision::Ignore);
    let restarted = Gate::fixture(Db::new(database::open(&path).unwrap()), &[]).await;
    assert_eq!(
        restarted.admit(101, Some(now() - 600)).await.unwrap(),
        Decision::Ignore
    );
    assert_eq!(
        restarted.admit(101, Some(now())).await.unwrap(),
        Decision::Pass
    );
    assert_eq!(restarted.admit(42, None).await.unwrap(), Decision::Pass);
    let db = database::open(&path).unwrap();
    assert_eq!(
        admission(
            &db,
            "another-bot",
            101,
            now(),
            Incoming::default(),
            Rules {
                enabled: true,
                can_prompt: true,
                limit: 10
            }
        )
        .unwrap(),
        Decision::Challenge
    );
    assert_eq!(
        admission(
            &db,
            "123-42",
            101,
            now() + DAY + 1,
            Incoming::default(),
            Rules {
                enabled: true,
                can_prompt: true,
                limit: 10
            }
        )
        .unwrap(),
        Decision::Challenge
    );
}

#[tokio::test]
async fn no_panel_access_or_cloudflare_calls_for_unsigned_or_wrong_origin_requests() {
    let (mut gate, count) = mock_gate(memory()).await;
    Arc::get_mut(&mut gate).unwrap().login_enabled = false;
    let web = Browser::start(gate.clone()).await;
    let get = |path: &str| {
        web.http
            .get(format!("{}{path}", web.base))
            .header(header::HOST, HOST)
            .send()
    };
    assert_eq!(get("/").await.unwrap().status(), 404);
    assert_eq!(get("/ui-api/overview").await.unwrap().status(), 404);
    let page = get("/?verify").await.unwrap();
    assert_eq!(page.status(), 200);
    assert!(!page.headers().contains_key(header::SET_COOKIE));
    assert!(
        page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("web.telegram.org")
    );
    assert!(page.text().await.unwrap().contains("tgWebAppData"));
    assert_eq!(get("/health").await.unwrap().status(), 200);
    let proof = json!({"init_data":"user=101","turnstile":"fake"});
    assert_eq!(web.post().json(&proof).send().await.unwrap().status(), 401);
    assert_eq!(
        web.post()
            .json(&json!({"visitor":101,"init_data":signed(101,now())}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        web.http
            .post(format!("{}/?verify", web.base))
            .header(header::HOST, HOST)
            .header(header::ORIGIN, "https://invalid.example")
            .json(&proof)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn telegram_retries_do_not_consume_quota_and_proof_attempts_are_capped() {
    let (gate, count) = mock_gate(memory()).await;
    let web = Browser::start(gate.clone()).await;
    assert_eq!(gate.admit(103, None).await.unwrap(), Decision::Challenge);
    for _ in 0..5 {
        web.proof(103, Some("invalid"), 403).await;
    }
    web.proof(103, Some("invalid"), 410).await;
    assert_eq!(count.load(Ordering::SeqCst), 5);
    let verified = Gate::fixture(memory(), &[104]).await;
    for _ in 0..20 {
        assert_eq!(
            verified.admit_update(104, None, Some(10)).await.unwrap(),
            Decision::Pass
        );
    }
    for id in 11..20 {
        assert_eq!(
            verified.admit_update(104, None, Some(id)).await.unwrap(),
            Decision::Pass
        );
    }
    assert_eq!(
        verified.admit_update(104, None, Some(20)).await.unwrap(),
        Decision::SlowDown
    );
}

#[tokio::test]
async fn missing_keys_fail_closed_and_prompts_and_messages_are_bounded() {
    let mut gate = Gate::fixture(memory(), &[21]).await;
    for _ in 0..Settings::default().max_per_minute {
        assert_eq!(gate.admit(21, None).await.unwrap(), Decision::Pass);
    }
    assert_eq!(gate.admit(21, None).await.unwrap(), Decision::SlowDown);
    assert_eq!(gate.admit(21, None).await.unwrap(), Decision::Ignore);
    for uid in 100..100 + MAX_PROMPTS as i64 {
        assert_eq!(gate.admit(uid, None).await.unwrap(), Decision::Challenge);
    }
    assert_eq!(gate.admit(500, None).await.unwrap(), Decision::Ignore);
    assert_eq!(gate.admit(42, None).await.unwrap(), Decision::Pass);
    gate.keys = None;
    gate.prompts.lock().await.clear();
    assert_eq!(gate.admit(21, None).await.unwrap(), Decision::Unavailable);
    assert_eq!(gate.admit(21, None).await.unwrap(), Decision::Ignore);
    assert_eq!(gate.admit(42, None).await.unwrap(), Decision::Pass);
    gate.db
        .run(|c| {
            c.execute("UPDATE visitor_access SET expires=0", [])?;
            database::cleanup(c)?;
            assert_eq!(
                c.query_row("SELECT COUNT(*) FROM visitor_access", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn unverified_media_and_text_never_reach_admin_then_verified_resend_and_reply_work() {
    let (gate, _) = mock_gate(memory()).await;
    let web = Browser::start(gate.clone()).await;
    let (capture, mut sent) = mpsc::unbounded_channel::<Value>();
    let (push, input) = mpsc::channel::<Vec<Value>>(3);
    let incoming = Arc::new(Mutex::new(input));
    let mut app = Router::new().route(
        "/getUpdates",
        post(move || {
            let incoming = incoming.clone();
            async move {
                let batch = incoming.lock().await.recv().await.unwrap_or_default();
                Json(json!({"ok":true,"result":batch}))
            }
        }),
    );
    let id = Arc::new(AtomicUsize::default());
    for method in ["sendMessage", "copyMessage"] {
        let id = id.clone();
        let capture = capture.clone();
        app = app.route(
            &format!("/{method}"),
            post(move |Json(body): Json<Value>| {
                capture.send(body).unwrap();
                let mid = id.fetch_add(1, Ordering::SeqCst) + 1;
                async move { Json(json!({"ok":true,"result":{"message_id":mid}})) }
            }),
        );
    }
    let tg = bot::Telegram::mock(listen(app).await);
    let (tx, rx) = mpsc::channel(4);
    let worker = tokio::spawn(bot::deliver(gate.db.clone(), tg.clone(), "42".into(), rx));
    let poll = tokio::spawn(relay::poll(tg, tx, gate.clone()));
    let msg = |id: i64, uid: i64, mut body: Value| {
        body["chat"] = json!({"type":"private","id":uid});
        body["from"] = json!({"id":uid});
        body["message_id"] = json!(id);
        body["date"] = json!(now());
        json!({"update_id":id,"message":body})
    };
    timeout(Duration::from_secs(8), async {
        push.send(vec![
            msg(1, 101, json!({"text":"spam"})),
            msg(2, 101, json!({"photo":[{}]})),
            msg(3, 102, json!({"document":{}})),
        ])
        .await
        .unwrap();
        for uid in [101, 102] {
            let prompt = sent.recv().await.unwrap();
            assert_eq!(prompt["chat_id"], uid);
            assert!(!prompt.to_string().contains("spam"));
            assert_eq!(
                prompt["reply_markup"]["inline_keyboard"][0][0]["web_app"]["url"],
                "https://notify.example.org/?verify"
            );
        }
        let ticket = web.proof(101, None, 200).await;
        web.proof(101, ticket["cdata"].as_str(), 200).await;
        push.send(vec![
            msg(4, 102, json!({"voice":{}})),
            msg(5, 101, json!({"text":"hello"})),
            msg(6, 101, json!({"photo":[{}]})),
            msg(
                7,
                42,
                json!({"text":"reply","reply_to_message":{"message_id":3}}),
            ),
        ])
        .await
        .unwrap();
        let text = sent.recv().await.unwrap();
        assert_eq!(text["chat_id"], 42);
        assert!(text["text"].as_str().unwrap().contains("hello"));
        let media = sent.recv().await.unwrap();
        assert_eq!(media["chat_id"], 42);
        assert_eq!(media["message_id"], 6);
        let reply = sent.recv().await.unwrap();
        assert_eq!(reply["chat_id"], 101);
        assert_eq!(reply["from_chat_id"], 42);
        while gate
            .db
            .run(|c| database::offset(c, "123-42"))
            .await
            .unwrap()
            != 8
        {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(sent.try_recv().is_err());
    })
    .await
    .unwrap();
    poll.abort();
    worker.abort();
}
