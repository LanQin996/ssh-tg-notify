//! Real loopback HTTP requests through the production routers. Only Siteverify is simulated.
use super::*;
use crate::{api, database};
use argon2::{Argon2, PasswordHasher, password_hash::SaltString};
use reqwest::{Client, RequestBuilder};
use serde_json::Value;
use std::{path::Path, sync::OnceLock};
use tokio::net::TcpListener;
use totp_rs::{Algorithm, TOTP};

const HOST: &str = "notify.example.org";
const ORIGIN: &str = "https://notify.example.org";
const PASSWORD: &str = "test-only panel password";

fn otp() -> TOTP {
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        vec![7; 20],
        Some("SSH-TG".into()),
        HOST.into(),
    )
    .unwrap()
}

fn admin() -> Admin {
    static FIXTURE: OnceLock<Admin> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let salt = SaltString::encode_b64(&[8; 16]).unwrap();
            let hash = Argon2::default()
                .hash_password(PASSWORD.as_bytes(), &salt)
                .unwrap();
            serde_json::from_value(json!({
                "site_key":"public-test-site", "secret_key":"secret-test-key",
                "password_hash":hash.to_string(), "totp_secret":otp().get_secret_base32()
            }))
            .unwrap()
        })
        .clone()
}

async fn listen(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

async fn siteverify(form: String) -> Response {
    let Some(token) = form.strip_prefix("secret=secret-test-key&response=") else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let body = match token {
        "pass" => json!({"success":true,"hostname":HOST,"action":"login"}),
        "wrong-domain" => json!({"success":true,"hostname":"another.example.org","action":"login"}),
        "wrong-action" => json!({"success":true,"hostname":HOST,"action":"signup"}),
        "unavailable" => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        _ => json!({"success":false,"hostname":HOST,"action":"login"}),
    };
    Json(body).into_response()
}

struct Browser {
    http: Client,
    base: String,
}

impl Browser {
    async fn open(db: Db) -> Self {
        let mock = listen(Router::new().route("/verify", post(siteverify))).await;
        let mut state = Panel::new(admin(), db.clone(), ORIGIN).unwrap();
        state.verify_url = format!("{mock}/verify");
        let gate = crate::visitor::Gate::fixture(db.clone(), &[]).await;
        let base = listen(
            api::router(db)
                .merge(crate::visitor::router(Arc::new(gate)))
                .merge(routes(Arc::new(state), "123-42".into(), 42)),
        )
        .await;
        Self {
            base,
            http: http_client().unwrap(),
        }
    }
    fn get(&self, path: &str) -> RequestBuilder {
        self.http
            .get(format!("{}{path}", self.base))
            .header(header::HOST, HOST)
    }
    fn post(&self, path: &str) -> RequestBuilder {
        self.http
            .post(format!("{}{path}", self.base))
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN)
    }
    async fn login(
        &self,
        password: &str,
        code: &str,
        token: &str,
        status: StatusCode,
    ) -> reqwest::Response {
        let response = self
            .post("/ui-api/login")
            .json(&json!({"password":password,"code":code,"turnstile":token}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            response.headers().contains_key(header::SET_COOKIE),
            status.is_success()
        );
        response
    }
}

fn db() -> Db {
    Db::new(database::open(Path::new(":memory:")).unwrap())
}

async fn signed_in(db: Db) -> Result<(Browser, String)> {
    let session = random_hex()?;
    db.sessions
        .lock()
        .await
        .insert(sha256(&session), Instant::now() + Duration::from_secs(60));
    Ok((Browser::open(db).await, format!("{COOKIE}={session}")))
}

#[tokio::test]
async fn delivery_filters_and_retry_use_the_live_job_and_a_fresh_otp() -> Result<()> {
    let mut db = db();
    db.profile = Some(Arc::new(crate::config::Config::from_input(
        &b"https://notify.example.org\n123:test\n42\n42\nhub\n"[..],
        None,
    )?));
    db.run(|c|{
        c.execute_batch("INSERT INTO nodes(id,name,secret_hash) VALUES(1,'edge','private');
            INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,attempts,due)
              VALUES(1,'test-job',unixepoch(),0,'alice','::1',22,'password',1,unixepoch()+90);")?;
        crate::control::history(c,"Telegram","登录",500,Some(90),Some(1),Some(("test-job".into(),1)))?;
        crate::control::history(c,"Telegram","测试",200,None,None,None)?;
        Ok(())
    }).await?;
    let (web, cookie) = signed_in(db.clone()).await?;
    let report = || {
        web.get("/ui-api/bot?failed=true&channel=Telegram&node=1&page=1")
            .header(header::COOKIE, &cookie)
            .send()
    };
    let data = report().await?.json::<Value>().await?;
    assert_eq!(data["events"].as_array().unwrap().len(), 1);
    assert_eq!(data["events"][0]["retryable"], true);
    assert_eq!(data["stats"][0]["total"], 1);
    assert!(!data.to_string().contains("test-job"));
    let retry = |code: &str| {
        web.post("/ui-api/bot")
            .header(header::COOKIE, &cookie)
            .json(&json!({"action":"retry","history_id":1,"code":code}))
            .send()
    };
    assert_eq!(retry("").await?.status(), 403);
    let code = otp().generate(now() as u64);
    assert_eq!(retry(&code).await?.status(), 200);
    assert_eq!(retry(&code).await?.status(), 403);
    assert!(db.run(database::next_pending).await?.is_some());
    assert_eq!(
        report().await?.json::<Value>().await?["events"][0]["retryable"],
        false
    );
    let invalid = web
        .post("/ui-api/bot")
        .header(header::COOKIE, &cookie)
        .json(&json!({"action":"test_channel","channel":"unknown"}))
        .send()
        .await?;
    assert_eq!(invalid.status(), 400);
    Ok(())
}

#[tokio::test]
async fn configuring_scheduled_backups_requires_a_fresh_code() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Db::new(database::open(&dir.path().join("hub.db"))?);
    let (web, cookie) = signed_in(db).await?;
    let save = |code: &str| {
        web.post("/ui-api/system")
            .header(header::COOKIE, &cookie)
            .json(&json!({"action":"schedule","hours":12,"keep":4,"code":code}))
            .send()
    };
    assert_eq!(save("").await?.status(), 403);
    let code = otp().generate(now() as u64);
    assert_eq!(save(&code).await?.status(), 200);
    assert_eq!(save(&code).await?.status(), 403);
    let state = web
        .get("/ui-api/system")
        .header(header::COOKIE, &cookie)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(state["schedule"]["hours"], 12);
    assert_eq!(state["schedule"]["keep"], 4);
    assert!(state["schedule"]["due"].is_number());
    Ok(())
}

#[tokio::test]
async fn snapshot_delete_requires_a_fresh_code_and_is_audited() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let c = database::open(&dir.path().join("hub.db"))?;
    let first = crate::snapshots::create(&c)?;
    let second = crate::snapshots::create(&c)?;
    let (web, cookie) = signed_in(Db::new(c)).await?;
    let delete = |id: &str, code: &str| {
        web.post("/ui-api/system")
            .header(header::COOKIE, &cookie)
            .json(&json!({"action":"delete_snapshot","id":id,"code":code}))
            .send()
    };
    assert_eq!(delete(&first, "").await?.status(), 403);
    let code = otp().generate(now() as u64);
    assert_eq!(delete(&first, &code).await?.status(), 200);
    assert_eq!(delete(&second, &code).await?.status(), 403);
    let data = web
        .get("/ui-api/system")
        .header(header::COOKIE, &cookie)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(data["snapshot_limit"], crate::snapshots::LIMIT);
    assert_eq!(data["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(data["snapshots"][0]["id"], second);
    assert_eq!(data["audit"][0]["action"], format!("删除本地快照 {first}"));
    Ok(())
}

#[tokio::test]
async fn fleet_policy_is_private_atomic_and_preserves_unspecified_fields() -> Result<()> {
    let db = db();
    db.run(|c| {
        c.execute_batch(
            "INSERT INTO nodes(id,name,secret_hash,seen) VALUES
            (1,'one','first',unixepoch()-300),(2,'two','second',NULL);
            INSERT INTO nodes(id,name,revoked) VALUES(3,'archive',1);",
        )?;
        Ok(())
    })
    .await?;
    let (web, cookie) = signed_in(db).await?;
    let path = "/ui-api/nodes/1/policy";
    assert_eq!(web.get(path).send().await?.status(), 401);
    let post = |body: Value| {
        web.post(path)
            .header(header::COOKIE, &cookie)
            .json(&body)
            .send()
    };
    let overview = || {
        web.get("/ui-api/overview")
            .header(header::COOKIE, &cookie)
            .send()
    };
    assert_eq!(
        post(json!({"team":"old","login":true,"offline":false,"recovery":true}))
            .await?
            .status(),
        200
    );
    for bad in [
        json!({"ids":[1,3],"login":false,"team":"invalid","maintenance_minutes":60}),
        json!({"ids":[1,99],"login":false}),
        json!({"ids":[1,1],"login":false}),
        json!({"ids":[2],"login":false}),
        json!({"tags":["same"," same "]}),
        json!({"maintenance_minutes":10081}),
        json!({}),
    ] {
        assert_eq!(post(bad).await?.status(), 400);
    }
    let before = overview().await?.json::<Value>().await?;
    assert_eq!(before["nodes"][0]["team"], "old");
    assert_eq!(before["nodes"][0]["login"], true);
    assert!(before["nodes"][0]["maintenance_until"].is_null());
    assert_eq!(post(json!({"ids":[1,2],"team":" edge ","login":false,"tags":[" 蓝 "],"maintenance_minutes":15})).await?.status(), 200);
    let data = overview().await?.json::<Value>().await?;
    for i in 0..2 {
        let n = &data["nodes"][i];
        assert_eq!(n["team"], "edge");
        assert_eq!(n["login"], false);
        assert_eq!(n["offline"], i == 1);
        assert_eq!(n["tags"], json!(["蓝"]));
        assert!(n["maintenance_until"].as_i64().unwrap() > now());
    }
    let history = web
        .get(path)
        .header(header::COOKIE, &cookie)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(history["outages"].as_array().unwrap().len(), 1);
    assert_eq!(
        post(json!({"tags":[],"maintenance_minutes":0}))
            .await?
            .status(),
        200
    );
    let after = overview().await?.json::<Value>().await?;
    assert_eq!(after["nodes"][0]["tags"], json!([]));
    assert!(after["nodes"][0]["maintenance_until"].is_null());
    assert_eq!(after["nodes"][0]["offline"], false);
    Ok(())
}

#[tokio::test]
async fn only_dns_scope_accepts_large_management_requests() -> Result<()> {
    let (web, cookie) = signed_in(db()).await?;
    let teams: Vec<_> = (0..500)
        .map(|n| format!("华东生产环境应用服务部署分组{n}"))
        .collect();
    let mut body = json!({
        "action":"create","code":otp().generate(now() as u64),
        "origin":"https://dns.example.test","nodes":[],
        "policy":{"mode":"teams","teams":teams,"blocked":[]}
    });
    let size = serde_json::to_vec(&body)?.len();
    assert!((8193..65536).contains(&size));
    let submit = |input: &Value| {
        web.post("/ui-api/apps")
            .header(header::COOKIE, &cookie)
            .json(input)
            .send()
    };
    assert_eq!(submit(&body).await?.status(), 200);
    body["origin"] = json!("a".repeat(65536));
    assert_eq!(submit(&body).await?.status(), 413);
    let other = web
        .post("/ui-api/nodes/1/policy")
        .header(header::COOKIE, &cookie)
        .json(&json!({"team":"a".repeat(5000),"login":true,"offline":true,"recovery":true}))
        .send()
        .await?;
    assert_eq!(other.status(), 413);
    Ok(())
}

#[tokio::test]
async fn panel_stays_available_without_telegram_but_visitor_verification_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("admin.json");
    ssh_tg_common::write_json(&path, &admin()).unwrap();
    let cfg =
        crate::config::Config::from_input(&b"https://notify.example.org\n\n\n\nlocal\n"[..], None)
            .unwrap();
    let db = Db::for_hub(database::open(Path::new(":memory:")).unwrap(), false);
    let (app, gate) = crate::web_services(&cfg, db, &path, &dir.path().join("visitor.json"));
    assert!(gate.is_none());
    let browser = Browser {
        base: listen(app).await,
        http: http_client().unwrap(),
    };
    for path in ["/", "/ui-api/session"] {
        assert_eq!(browser.get(path).send().await.unwrap().status(), 200);
    }
    assert_eq!(browser.get("/?verify").send().await.unwrap().status(), 404);
    assert_eq!(
        browser
            .post("/?verify")
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
}

#[tokio::test]
async fn route_changes_check_topic_and_otp_before_commit() -> Result<()> {
    let mock = listen(Router::new().route(
        "/sendMessage",
        post(|Json(body): Json<Value>| async move {
            assert_eq!(body["chat_id"], "-100123");
            Json(json!({"ok":true,"result":{"chat":{"id":-100123},"message_thread_id":12}}))
        }),
    ))
    .await;
    let cfg = crate::config::Config::from_input(
        &b"https://notify.example.org\n123:test\n42\n-100123\nhub\n"[..],
        None,
    )?;
    let c = database::open(Path::new(":memory:"))?;
    crate::control::profile(&c, &cfg, true)?;
    let mut db = Db::new(c);
    db.profile = Some(Arc::new(cfg.clone()));
    let mut p = Panel::new(admin(), db.clone(), ORIGIN)?;
    p.mock_bot = Some(crate::bot::Telegram::mock(mock));
    let session = random_hex()?;
    p.sessions
        .lock()
        .await
        .insert(sha256(&session), Instant::now() + Duration::from_secs(60));
    let browser = Browser {
        http: http_client()?,
        base: listen(routes(Arc::new(p), cfg.scope(), 42)).await,
    };
    let cookie = format!("{COOKIE}={session}");
    let send = |topic: i32, code: String| {
        let mut rules = json!({});
        for key in [
            "login",
            "risk",
            "offline",
            "recovery",
            "deployed",
            "failure",
            "expiry",
            "component",
            "domain",
        ] {
            rules[key] = json!({"mode":"batch","topic":topic,"silent":true});
        }
        browser
            .post("/ui-api/bot")
            .header(header::COOKIE, &cookie)
            .json(&json!({
                "action":"routes_save","generation":0,"code":code,"routing":{
                "enabled":true,"group":"-100123","window":60,"minute":1320,"offset":480,
                "report":false,"report_topic":0,"report_silent":true,"rules":rules}
            }))
            .send()
    };
    assert_eq!(send(12, "invalid".into()).await?.status(), 403);
    let at = now() as u64;
    assert_eq!(send(25, otp().generate(at)).await?.status(), 400);
    assert!(!db.run(|c| crate::routing::active(c)).await?);
    assert_eq!(send(12, otp().generate(at + 30)).await?.status(), 200);
    let info = browser
        .get("/ui-api/bot")
        .header(header::COOKIE, &cookie)
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(info["routing"]["config"]["rules"]["login"]["topic"], 12);
    assert!(!info.to_string().contains("123:test"));
    Ok(())
}

#[tokio::test]
async fn bot_binding_checks_delivery_before_commit_and_does_not_echo_token() -> Result<()> {
    let mock = listen(
        Router::new()
            .route(
                "/getMe",
                post(|| async { Json(json!({"ok":true,"result":{"username":"fixture_bot"}})) }),
            )
            .route(
                "/getWebhookInfo",
                post(|| async { Json(json!({"ok":true,"result":{"url":""}})) }),
            )
            .route(
                "/sendMessage",
                post(|Json(msg): Json<Value>| async move {
                    if msg["chat_id"] == "-100" {
                        Json(json!({"ok":false,"error_code":403}))
                    } else {
                        Json(json!({"ok":true,"result":{"message_id":1}}))
                    }
                }),
            ),
    )
    .await;
    let cfg =
        crate::config::Config::from_input(&b"https://notify.example.org\n\n\n\nhub\n"[..], None)?;
    let c = database::open(Path::new(":memory:"))?;
    crate::control::profile(&c, &cfg, true)?;
    let mut db = Db::for_hub(c, false);
    db.profile = Some(Arc::new(cfg.clone()));
    let mut p = Panel::new(admin(), db.clone(), ORIGIN)?;
    p.mock_bot = Some(crate::bot::Telegram::mock(mock));
    let session = random_hex()?;
    p.sessions
        .lock()
        .await
        .insert(sha256(&session), Instant::now() + Duration::from_secs(60));
    let browser = Browser {
        http: http_client()?,
        base: listen(routes(Arc::new(p), cfg.scope(), 0)).await,
    };
    let cookie = format!("{COOKIE}={session}");
    let send = |chat: &str, code: String| {
        browser.post("/ui-api/bot").header(header::COOKIE,&cookie)
        .json(&json!({"action":"save","bot_token":"123:test","admin_id":"42","chat_id":chat,"code":code})).send()
    };
    let at = now();
    let first = otp().generate(at as u64);
    let second = otp().generate((at + 30) as u64);
    let missing = browser
        .post("/ui-api/bot")
        .header(header::COOKIE, &cookie)
        .json(&json!({"action":"save","admin_id":"42","chat_id":"42","code":first}))
        .send()
        .await?;
    assert_eq!(missing.status(), 400);
    assert_eq!(send("42", "invalid".into()).await?.status(), 403);
    let failed = send("-100", first).await?;
    assert_eq!(failed.status(), 400);
    assert!(!failed.text().await?.contains("123:test"));
    let base = cfg.clone();
    assert!(
        db.run(move |c| Ok(crate::control::profile(c, &base, false)?
            .bot_token
            .is_empty()))
            .await?
    );
    let ok = send("42", second.clone()).await?;
    assert_eq!(ok.status(), 200);
    assert!(!ok.text().await?.contains("123:test"));
    assert_eq!(send("42", second).await?.status(), 403);
    tokio::time::timeout(Duration::from_secs(1), db.reload.notified()).await?;
    assert!(
        db.run(move |c| Ok(crate::control::profile(c, &cfg, true)?.telegram_enabled()))
            .await?
    );
    Ok(())
}

#[tokio::test]
async fn bot_recipient_edits_use_stored_token_for_test_and_save() -> Result<()> {
    let (tx, mut received) = tokio::sync::mpsc::unbounded_channel();
    let mock = listen(
        Router::new()
            .route(
                "/getMe",
                post(|| async { Json(json!({"ok":true,"result":{"username":"fixture_bot"}})) }),
            )
            .route(
                "/getWebhookInfo",
                post(|| async { Json(json!({"ok":true,"result":{"url":""}})) }),
            )
            .route(
                "/sendMessage",
                post(move |Json(msg): Json<Value>| {
                    tx.send(msg["chat_id"].clone()).unwrap();
                    async { Json(json!({"ok":true,"result":{"message_id":1}})) }
                }),
            ),
    )
    .await;
    let cfg = crate::config::Config::from_input(
        &b"https://notify.example.org\n123:test\n42\n42\nhub\n"[..],
        None,
    )?;
    let c = database::open(Path::new(":memory:"))?;
    crate::control::profile(&c, &cfg, true)?;
    let mut db = Db::new(c);
    db.profile = Some(Arc::new(cfg.clone()));
    let mut panel = Panel::new(admin(), db.clone(), ORIGIN)?;
    panel.mock_bot = Some(crate::bot::Telegram::mock(mock));
    let session = random_hex()?;
    panel
        .sessions
        .lock()
        .await
        .insert(sha256(&session), Instant::now() + Duration::from_secs(60));
    let browser = Browser {
        http: http_client()?,
        base: listen(routes(Arc::new(panel), cfg.scope(), 42)).await,
    };
    let cookie = format!("{COOKIE}={session}");
    let at = now() as u64;
    for (action, delta) in [("test", 0), ("save", 30)] {
        let mut body = json!({"action":action,"admin_id":"43","chat_id":"-100123","code":otp().generate(at+delta)});
        if action == "test" {
            body["bot_token"] = json!("  ");
        }
        let response = browser
            .post("/ui-api/bot")
            .header(header::COOKIE, &cookie)
            .json(&body)
            .send()
            .await?;
        assert_eq!(response.status(), 200);
        assert!(!response.text().await?.contains("123:test"));
        assert_eq!(received.try_recv()?, "-100123");
        assert_eq!(received.try_recv()?, 43);
        let base = cfg.clone();
        let stored = db
            .run(move |c| crate::control::profile(c, &base, false))
            .await?;
        assert!(stored.bot_token == cfg.bot_token);
        assert_eq!(
            stored.chat_id,
            if action == "test" { "42" } else { "-100123" }
        );
        assert_eq!(stored.admin_id, if action == "test" { 42 } else { 43 });
    }
    Ok(())
}

#[tokio::test]
async fn agent_router_without_admin_exposes_no_browser_routes() {
    let base = listen(api::router(db())).await;
    let http = http_client().unwrap();
    for path in ["/", "/ui-api/session", "/ui-api/overview", "/ui-api/logs"] {
        let res = http
            .get(format!("{base}{path}"))
            .header(header::HOST, HOST)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
    assert_eq!(
        http.post(format!("{base}/ui-api/login"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn public_site_key_only_and_no_guest_access_to_private_routes() {
    let web = Browser::open(db()).await;
    let home = web.get("/").send().await.unwrap();
    assert_eq!(home.status(), StatusCode::OK);
    assert_eq!(home.headers()[header::X_FRAME_OPTIONS], "DENY");
    let visitor = web.get("/?verify").send().await.unwrap();
    assert_eq!(visitor.status(), StatusCode::OK);
    assert!(!visitor.headers().contains_key(header::X_FRAME_OPTIONS));
    assert!(!visitor.headers().contains_key(header::SET_COOKIE));
    let res = web.get("/ui-api/session").send().await.unwrap();
    assert_eq!(res.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(
        res.json::<Value>().await.unwrap(),
        json!({"site_key":"public-test-site","authenticated":false})
    );
    for path in [
        "/ui-api/overview",
        "/ui-api/logs",
        "/ui-api/apps",
        "/ui-api/system",
        "/ui-api/bot",
        "/ui-api/settings",
        "/ui-api/visitors",
    ] {
        assert_eq!(
            web.get(path).send().await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    for path in [
        "/ui-api/nodes",
        "/ui-api/nodes/1/pair",
        "/ui-api/nodes/1/rename",
        "/ui-api/nodes/1/revoke",
        "/ui-api/nodes/1/policy",
        "/ui-api/apps",
        "/ui-api/bot",
        "/ui-api/system",
        "/ui-api/settings",
        "/ui-api/visitors/101/moderate",
    ] {
        assert_eq!(
            web.post(path)
                .json(&json!({}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let login_url = format!("{}/ui-api/login", web.base);
    for request in [
        web.http
            .get(format!("{}/ui-api/session", web.base))
            .header(header::HOST, "wrong.example.org"),
        web.get("/ui-api/session")
            .header(header::ORIGIN, "https://wrong.example.org"),
        web.http.post(&login_url).header(header::HOST, HOST),
        web.http
            .post(&login_url)
            .header(header::HOST, HOST)
            .header(header::ORIGIN, "https://wrong.example.org"),
    ] {
        assert_eq!(
            request.send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn login_fails_closed_when_turnstile_fails_or_wrong_site_or_action() {
    let web = Browser::open(db()).await;
    let code = otp().generate(now() as u64);
    for reason in ["invalid", "wrong-domain", "wrong-action"] {
        web.login(PASSWORD, &code, reason, StatusCode::FORBIDDEN)
            .await;
    }
    web.login(
        PASSWORD,
        &code,
        "unavailable",
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    web.login(PASSWORD, &code, "", StatusCode::BAD_REQUEST)
        .await;
}

#[tokio::test]
async fn password_and_otp_issue_secure_session_then_logout_and_restart_reject_replay() {
    let db = db();
    let web = Browser::open(db.clone()).await;
    let authenticator = otp();
    let at = now();
    let invalid = (0..10)
        .map(|i| format!("{i:06}"))
        .find(|code| (-1..=2).all(|step| !authenticator.check(code, (at + 30 * step) as u64)))
        .unwrap();
    web.login(PASSWORD, &invalid, "pass", StatusCode::UNAUTHORIZED)
        .await;
    let code = authenticator.generate(now() as u64);
    web.login(
        "wrong test password",
        &code,
        "pass",
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let login = web.login(PASSWORD, &code, "pass", StatusCode::OK).await;
    let header = login.headers()[header::SET_COOKIE].to_str().unwrap();
    for flag in ["Secure", "HttpOnly", "Path=/", "SameSite=Strict"] {
        assert!(header.split("; ").any(|s| s == flag));
    }
    let cookie = header.split(';').next().unwrap();
    assert!(hex_id(cookie.strip_prefix("__Host-ssh_tg=").unwrap()));
    let overview = || {
        web.get("/ui-api/overview")
            .header(header::COOKIE, cookie)
            .send()
    };
    assert_eq!(overview().await.unwrap().status(), StatusCode::OK);
    let prefs = crate::settings::Settings {
        welcome: "面板测试".into(),
        chat_enabled: false,
        ..Default::default()
    };
    let posted = web
        .post("/ui-api/settings")
        .header(header::COOKIE, cookie)
        .json(&prefs)
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), StatusCode::OK);
    let fetched = web
        .get("/ui-api/settings")
        .header(header::COOKIE, cookie)
        .send()
        .await
        .unwrap()
        .json::<crate::settings::Settings>()
        .await
        .unwrap();
    assert_eq!(fetched, prefs);
    let restricted = web
        .post("/ui-api/visitors/101/moderate")
        .header(header::COOKIE, cookie)
        .json(&json!({"action":"block"}))
        .send()
        .await
        .unwrap();
    assert_eq!(restricted.status(), StatusCode::OK);
    let page = web
        .get("/ui-api/visitors?q=101")
        .header(header::COOKIE, cookie)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(page["items"][0]["status"], "blocked");
    let logout = web
        .post("/ui-api/logout")
        .header(header::COOKIE, cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), StatusCode::OK);
    assert!(
        logout.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(overview().await.unwrap().status(), StatusCode::UNAUTHORIZED);
    // New Panel instance, no in-memory sessions. The used OTP step remains in SQLite.
    let restarted = Browser::open(db).await;
    restarted
        .login(PASSWORD, &code, "pass", StatusCode::UNAUTHORIZED)
        .await;
}
