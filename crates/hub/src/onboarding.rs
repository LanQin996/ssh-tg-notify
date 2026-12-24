//! Before first use only health, setup and the static web app are served.
use crate::{admin::Admin, config::Config, control, database::Db, panel, turnstile};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_tg_common::{http_client, label, now, origin, sha256};
use std::sync::Arc;
use tokio::sync::Mutex;

pub fn installed(c: &Connection) -> Result<Option<(Config, Admin)>> {
    let row = c
        .query_row(
            "SELECT config,admin FROM installation WHERE id=1",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    row.map(|(cfg, admin)| {
        let cfg: Config = serde_json::from_str(&cfg)?;
        let admin: Admin = serde_json::from_str(&admin)?;
        cfg.validate()?;
        admin.validate()?;
        Ok((cfg, admin))
    })
    .transpose()
}
pub fn issue(c: &mut Connection, url: &str) -> Result<String> {
    let url = origin(url, false)?;
    let code = panel::random_hex()?;
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    ensure!(installed(&tx)?.is_none(), "已经初始化");
    tx.execute("DELETE FROM setup", [])?;
    tx.execute(
        "INSERT INTO setup VALUES(?,?,?)",
        params![sha256(&code), url, now() + 600],
    )?;
    tx.commit()?;
    Ok(code)
}
struct Pending {
    hash: String,
    admin: Admin,
    config: Config,
    ticket: String,
}
struct Setup {
    db: Db,
    endpoint: String,
    pending: Mutex<Option<Pending>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    code: String,
    password: String,
    name: String,
    site_key: String,
    secret_key: String,
    proof: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    ticket: String,
    otp: String,
}
type Reply = Result<Json<Value>, (StatusCode, Json<Value>)>;
fn failed(_: impl std::fmt::Debug) -> (StatusCode, Json<Value>) {
    bad("初始化失败，请检查域名、密钥和验证码")
}
fn bad(msg: &str) -> (StatusCode, Json<Value>) {
    (StatusCode::BAD_REQUEST, Json(json!({"error":msg})))
}
fn same_host(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?;
    let url = origin(&format!("https://{host}"), false).ok()?;
    (headers.get(header::ORIGIN)?.to_str().ok()? == url).then_some(url)
}
async fn begin(State(s): State<Arc<Setup>>, headers: HeaderMap, Json(input): Json<Start>) -> Reply {
    let url = same_host(&headers).ok_or_else(|| bad("请使用 HTTPS 域名"))?;
    let mut pending = s.pending.try_lock().map_err(|_| bad("已有初始化请求"))?;
    let hash = sha256(input.code.trim());
    let (digest, domain) = (hash.clone(), url.clone());
    let valid =
        s.db.run(move |c| {
            Ok(c.query_row(
                "SELECT EXISTS(SELECT 1 FROM setup WHERE code=? AND origin=? AND expires>?)",
                params![digest, domain, now()],
                |r| r.get::<_, bool>(0),
            )?)
        })
        .await
        .map_err(failed)?;
    if !valid {
        return Err(bad("初始化码无效、已过期或域名不匹配"));
    }
    if !label(&input.name, 128) {
        return Err(bad("请填写主控名称"));
    }
    let hostname = reqwest::Url::parse(&url)
        .map_err(failed)?
        .host_str()
        .ok_or_else(|| bad("域名错误"))?
        .to_string();
    let keys = turnstile::Keys {
        site_key: input.site_key,
        secret_key: input.secret_key,
    };
    keys.validate().map_err(failed)?;
    if !turnstile::verify(
        &http_client().map_err(failed)?,
        &s.endpoint,
        &keys.secret_key,
        &input.proof,
        &hostname,
        "login",
        None,
    )
    .await
    .map_err(failed)?
    {
        return Err(bad("Turnstile 验证失败"));
    }
    let (admin, otp) = tokio::task::spawn_blocking(move || {
        Admin::init(&input.password, keys.site_key, keys.secret_key, &hostname)
    })
    .await
    .map_err(failed)?
    .map_err(failed)?;
    let svg = qrcode::QrCode::new(otp.get_url())
        .map_err(failed)?
        .render::<qrcode::render::svg::Color>()
        .build();
    let ticket = panel::random_hex().map_err(failed)?;
    let config = Config {
        public_url: url,
        server_name: input.name,
        bot_token: String::new(),
        admin_id: 0,
        chat_id: String::new(),
        paused: false,
    };
    *pending = Some(Pending {
        hash,
        admin,
        config,
        ticket: sha256(&ticket),
    });
    Ok(Json(
        json!({"ticket":ticket,"secret":otp.get_secret_base32(),"svg":svg}),
    ))
}
fn commit(c: &mut Connection, p: Pending, step: i64) -> Result<()> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    ensure!(
        tx.execute(
            "DELETE FROM setup WHERE code=? AND origin=? AND expires>?",
            params![p.hash, p.config.public_url, now()]
        )? == 1,
        "初始化码无效"
    );
    tx.execute(
        "INSERT INTO installation VALUES(1,?,?)",
        params![
            serde_json::to_string(&p.config)?,
            serde_json::to_string(&p.admin)?
        ],
    )?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS panel_otp(id INTEGER PRIMARY KEY,step INTEGER NOT NULL)",
    )?;
    tx.execute("INSERT INTO panel_otp VALUES(1,?)", [step])?;
    control::audit(&tx, "首次初始化", None)?;
    tx.commit()?;
    Ok(())
}
async fn finish(
    State(s): State<Arc<Setup>>,
    headers: HeaderMap,
    Json(input): Json<Finish>,
) -> Reply {
    let mut pending = s.pending.lock().await;
    let p = pending
        .as_ref()
        .filter(|p| {
            p.ticket == sha256(&input.ticket)
                && same_host(&headers).as_ref() == Some(&p.config.public_url)
        })
        .ok_or_else(|| bad("请重新初始化"))?;
    let step = p
        .admin
        .verify_code(&input.otp, now())
        .ok_or_else(|| bad("动态码无效"))?;
    let p = pending.take().unwrap();
    let reload = s.db.reload.clone();
    s.db.run(move |c| {
        commit(c, p, step)?;
        reload.notify_one();
        Ok(())
    })
    .await
    .map_err(failed)?;
    Ok(Json(json!({"ok":true})))
}
pub fn router(db: Db) -> Router {
    routes(db, turnstile::SITEVERIFY.to_owned())
}
fn routes(db: Db, endpoint: String) -> Router {
    Router::new()
        .route("/health", get(|| async { Json(json!({"ok":true})) }))
        .route("/", get(|| async { panel::index(false) }))
        .route(
            "/ui-api/session",
            get(|| async { Json(json!({"setup":true,"authenticated":false})) }),
        )
        .route("/ui-api/setup", post(begin))
        .route("/ui-api/setup/finish", post(finish))
        .layer(DefaultBodyLimit::max(8192))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("private, no-store"),
                );
                response.headers_mut().insert(
                    header::REFERRER_POLICY,
                    header::HeaderValue::from_static("no-referrer"),
                );
                response.into_response()
            },
        ))
        .with_state(Arc::new(Setup {
            db,
            endpoint,
            pending: Mutex::default(),
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use totp_rs::{Algorithm, Secret, TOTP};
    async fn listen(app: Router) -> Result<String> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Ok(url)
    }
    #[tokio::test]
    async fn web_setup_requires_the_current_origin_bound_ticket_and_otp() -> Result<()> {
        let mock = listen(Router::new().route(
            "/",
            post(|| async {
                Json(json!({"success":true,"hostname":"panel.example.org","action":"login"}))
            }),
        ))
        .await?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hub.db");
        let mut c = crate::database::open(&path)?;
        let origin = "https://panel.example.org";
        let stale = issue(&mut c, origin)?;
        let code = issue(&mut c, origin)?;
        let db = Db::for_hub(c, false);
        let url = listen(routes(db.clone(), mock)).await?;
        let http = http_client()?;
        let submit = |suffix: &str, body: Value| {
            http.post(format!("{url}/ui-api/setup{suffix}"))
                .header(header::HOST, "panel.example.org")
                .header(header::ORIGIN, origin)
                .json(&body)
                .send()
        };
        let body = |code: &str| json!({"name":"hub","code":code,"password":"local test password here","site_key":"public","secret_key":"private","proof":"ok"});
        assert_eq!(submit("", body(&stale)).await?.status(), 400);
        assert_eq!(
            http.get(format!("{url}/ui-api/overview"))
                .send()
                .await?
                .status(),
            404
        );
        let result = submit("", body(&code))
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        let seed = Secret::Encoded(result["secret"].as_str().unwrap().into())
            .to_bytes()
            .unwrap();
        let otp = TOTP::new(Algorithm::SHA1, 6, 0, 30, seed, None, "admin".into()).unwrap();
        let mut finish = json!({"ticket":result["ticket"],"otp":"invalid"});
        assert_eq!(submit("/finish", finish.clone()).await?.status(), 400);
        finish["otp"] = json!(otp.generate(now() as u64));
        assert_eq!(submit("/finish", finish.clone()).await?.status(), 200);
        assert_eq!(submit("/finish", finish).await?.status(), 400);
        let mut c = crate::database::open(&path)?;
        assert!(issue(&mut c, origin).is_err());
        let (cfg, admin) = installed(&c)?.unwrap();
        assert_eq!(cfg.public_url, origin);
        assert!(!cfg.telegram_enabled());
        admin.validate()?;
        Ok(())
    }
}
