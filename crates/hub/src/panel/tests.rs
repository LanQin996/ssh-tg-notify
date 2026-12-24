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
