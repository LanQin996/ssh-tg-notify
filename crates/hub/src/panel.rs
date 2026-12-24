//! Browser-only surface. Agent routes are intentionally outside this router.
use crate::{admin::Admin, database::Db, turnstile, ui};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;
use ssh_tg_common::{hex_id, http_client, now, origin, sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Semaphore};

const INDEX: &str = include_str!("../../../web/dist/index.html");
const COOKIE: &str = "__Host-ssh_tg";
const SESSION_LIFE: u64 = 8 * 3600;
pub type Sessions = Arc<Mutex<HashMap<String, Instant>>>;
mod management;

struct Panel {
    admin: Admin,
    db: Db,
    origin: String,
    hostname: String,
    client: reqwest::Client,
    sessions: Sessions,
    attempts: Mutex<VecDeque<Instant>>,
    // Bound memory for Argon2 and concurrent requests to Siteverify independently.
    site_slots: Semaphore,
    hash_slot: Arc<Semaphore>,
    verify_url: String,
    #[cfg(test)]
    mock_bot: Option<crate::bot::Telegram>,
}

impl Panel {
    async fn current_admin(&self) -> Result<Admin> {
        let base = self.admin.clone();
        self.db.run(move |c| base.current(c)).await
    }
    fn new(admin: Admin, db: Db, public_url: &str) -> Result<Self> {
        admin.validate()?;
        let origin = origin(public_url, false)?;
        let hostname = reqwest::Url::parse(&origin)?
            .host_str()
            .context("总控域名无效")?
            .to_owned();
        Ok(Self {
            admin,
            sessions: db.sessions.clone(),
            db,
            origin,
            hostname,
            client: http_client()?,
            attempts: Mutex::default(),
            site_slots: Semaphore::new(4),
            hash_slot: Arc::new(Semaphore::new(1)),
            verify_url: turnstile::SITEVERIFY.into(),
            #[cfg(test)]
            mock_bot: None,
        })
    }

    async fn authenticated(&self, headers: &HeaderMap) -> bool {
        let Some(key) = session_key(headers) else {
            return false;
        };
        self.sessions
            .lock()
            .await
            .get(&key)
            .is_some_and(|expires| *expires > Instant::now())
    }

    async fn turnstile(&self, token: &str) -> Result<bool> {
        turnstile::verify(
            &self.client,
            &self.verify_url,
            &self.admin.secret_key,
            token,
            &self.hostname,
            "login",
            None,
        )
        .await
    }

    async fn rate_allowed(&self) -> bool {
        // Do not trust X-Forwarded-For supplied by anonymous callers. This cap is
        // per single-administrator installation. Apply per-IP limits at the proxy.
        let mut attempts = self.attempts.lock().await;
        while attempts
            .front()
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
        {
            attempts.pop_front();
        }
        if attempts.len() >= 12 {
            return false;
        }
        attempts.push_back(Instant::now());
        true
    }

    async fn accept_step(&self, step: i64) -> Result<bool> {
        self.db.run(move |db| {
            db.execute_batch("CREATE TABLE IF NOT EXISTS panel_otp(id INTEGER PRIMARY KEY, step INTEGER NOT NULL)")?;
            let changed=db.execute("INSERT INTO panel_otp(id,step) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET step=excluded.step WHERE excluded.step>panel_otp.step", [step])?;
            Ok(changed==1)
        }).await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    password: String,
    code: String,
    turnstile: String,
}

type Shared = Arc<Panel>;

pub fn router(admin: Admin, db: Db, cfg: &crate::config::Config) -> Result<Router> {
    Ok(routes(
        Arc::new(Panel::new(admin, db, &cfg.public_url)?),
        cfg.scope(),
        cfg.admin_id,
    ))
}

fn routes(state: Shared, scope: String, admin_id: i64) -> Router {
    let protected = ui::router(state.db.clone(), state.origin.clone())
        .merge(crate::settings::router(state.db.clone(), scope, admin_id))
        .merge(management::routes(state.clone()))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticated));
    Router::new()
        .route("/ui-api/session", get(session))
        .route("/ui-api/login", post(login))
        .route("/ui-api/logout", post(logout))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(state.clone())
        .merge(protected)
        .layer(middleware::from_fn_with_state(state, browser))
}

fn error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"error":msg}))).into_response()
}

fn session_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (name, val) = pair.trim().split_once('=')?;
            (name == COOKIE && hex_id(val)).then(|| sha256(val))
        })
}

pub(crate) fn random_hex() -> Result<String> {
    let mut data = [0; 32];
    getrandom::fill(&mut data)?;
    Ok(data.iter().map(|b| format!("{b:02x}")).collect())
}

async fn browser(State(p): State<Shared>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    let from = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok());
    let valid_host = host.eq_ignore_ascii_case(&p.origin["https://".len()..]);
    let same_origin = from.is_none_or(|value| value == p.origin);
    let post_ok = req.method() != Method::POST || from == Some(p.origin.as_str());
    let mut response = if valid_host && same_origin && post_ok {
        next.run(req).await
    } else {
        error(StatusCode::FORBIDDEN, "请使用已配置的总控 HTTPS 域名访问")
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn authenticated(State(p): State<Shared>, req: Request, next: Next) -> Response {
    if !p.authenticated(req.headers()).await {
        return error(StatusCode::UNAUTHORIZED, "登录已过期，请重新验证");
    }
    next.run(req).await
}

pub fn index(visitor: bool) -> Response {
    let Ok(nonce) = random_hex() else {
        return internal();
    };
    let html = INDEX.replacen("<script ", &format!("<script nonce=\"{nonce}\" "), 1);
    let ancestors = if visitor {
        "https://web.telegram.org https://*.web.telegram.org"
    } else {
        "'none'"
    };
    let policy = format!(
        "default-src 'none'; script-src 'nonce-{nonce}' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; base-uri 'none'; form-action 'self'; frame-ancestors {ancestors}"
    );
    let mut response = ([(header::CONTENT_SECURITY_POLICY, policy)], Html(html)).into_response();
    if !visitor {
        response
            .headers_mut()
            .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    response
}

async fn session(State(p): State<Shared>, headers: HeaderMap) -> Response {
    Json(json!({"authenticated":p.authenticated(&headers).await,"site_key":p.admin.site_key}))
        .into_response()
}

fn internal() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "认证服务暂时不可用，请稍后重试",
    )
}
fn limited() -> Response {
    error(
        StatusCode::TOO_MANY_REQUESTS,
        "验证请求过于频繁，请稍后重试",
    )
}
fn denied() -> Response {
    error(
        StatusCode::UNAUTHORIZED,
        "密码或动态码无效，请使用最新的动态码重新登录",
    )
}

async fn login(
    State(p): State<Shared>,
    headers: HeaderMap,
    payload: Result<Json<Login>, JsonRejection>,
) -> Response {
    let Ok(Json(input)) = payload else {
        return error(StatusCode::BAD_REQUEST, "登录请求格式错误");
    };
    if input.turnstile.is_empty()
        || input.turnstile.len() > 2048
        || input.password.len() > 512
        || input.code.len() != 6
    {
        return error(StatusCode::BAD_REQUEST, "请完成密码、动态码和人机验证");
    }
    let Ok(site_permit) = p.site_slots.try_acquire() else {
        return limited();
    };
    match p.turnstile(&input.turnstile).await {
        Err(_) => return internal(),
        Ok(false) => return error(StatusCode::FORBIDDEN, "人机验证未通过，请重试"),
        Ok(true) => (),
    }
    drop(site_permit);
    if !p.rate_allowed().await {
        return limited();
    }
    let Ok(permit) = p.hash_slot.clone().try_acquire_owned() else {
        return limited();
    };
    let Ok(admin) = p.current_admin().await else {
        return internal();
    };
    let step = tokio::task::spawn_blocking(move || {
        let _guard = permit;
        admin.verify(&input.password, &input.code, now())
    })
    .await;
    let step = match step {
        Ok(Some(step)) => step,
        Ok(None) => return denied(),
        Err(_) => return internal(),
    };
    match p.accept_step(step).await {
        Ok(true) => (),
        Ok(false) => return denied(),
        Err(_) => return internal(),
    }
    let Ok(value) = random_hex() else {
        return internal();
    };
    let mut sessions = p.sessions.lock().await;
    let at = Instant::now();
    sessions.retain(|_, expires| *expires > at);
    if let Some(old) = session_key(&headers) {
        sessions.remove(&old);
    }
    if sessions.len() >= 8
        && let Some(old) = sessions
            .iter()
            .min_by_key(|(_, v)| *v)
            .map(|(key, _)| key.clone())
    {
        sessions.remove(&old);
    }
    sessions.insert(sha256(&value), at + Duration::from_secs(SESSION_LIFE));
    drop(sessions);
    let _ =
        p.db.run(|c| crate::control::audit(c, "面板登录", None))
            .await;
    cookie_response(&value, SESSION_LIFE)
}

fn cookie_response(value: &str, life: u64) -> Response {
    let cookie =
        format!("{COOKIE}={value}; Path=/; Max-Age={life}; Secure; HttpOnly; SameSite=Strict");
    ([(header::SET_COOKIE, cookie)], Json(json!({"ok":true}))).into_response()
}

async fn logout(State(p): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(key) = session_key(&headers) {
        p.sessions.lock().await.remove(&key);
    }
    cookie_response("", 0)
}

#[cfg(test)]
mod tests;
