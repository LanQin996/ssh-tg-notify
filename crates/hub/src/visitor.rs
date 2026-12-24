//! Telegram private-message admission. Only signed Mini App data identifies the
//! visitor; opening a URL or returning a browser-supplied user ID proves nothing.
use crate::{
    config::Config,
    database::Db,
    panel,
    settings::{self, Settings},
    turnstile::{self, Keys},
};
use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, RawQuery, Request, State, rejection::JsonRejection},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
#[cfg(test)]
use ssh_tg_common::DAY;
use ssh_tg_common::{hex_id, http_client, now, origin, sha256, write_json};
use std::{
    collections::{BTreeMap, VecDeque},
    io::{self, BufRead, IsTerminal},
    path::Path,
    sync::Arc,
};
use tokio::sync::{Mutex, Semaphore};
mod manage;

const CHALLENGE: i64 = 300;
const WINDOW: i64 = 60;
const MAX_PROMPTS: usize = 30;
const MAX_RECENT: usize = 4096;
type Hmac256 = Hmac<Sha256>;

pub fn configure(path: &Path) -> Result<()> {
    let stdin = io::stdin();
    ensure!(!stdin.is_terminal(), "请通过安装脚本配置访客验证");
    let mut lines = stdin.lock().lines();
    let keys = Keys {
        site_key: lines.next().context("缺少 Site Key")??.trim().into(),
        secret_key: lines.next().context("缺少 Secret Key")??.trim().into(),
    };
    keys.validate()?;
    write_json(path, &keys)
}

pub struct Gate {
    pub db: Db,
    pub scope: String,
    pub admin: i64,
    pub feedback: tokio::sync::Notify,
    origin: String,
    hostname: String,
    login_enabled: bool,
    keys: Option<Keys>,
    launch_key: Hmac256,
    client: reqwest::Client,
    endpoint: String,
    slots: Semaphore,
    prompts: Mutex<VecDeque<(i64, i64)>>,
    recent: Mutex<VecDeque<Recent>>,
}

// Only keep short-lived fingerprints in RAM. Never persist text, captions or file IDs.
struct Recent {
    uid: i64,
    update: i64,
    at: i64,
    fingerprint: String,
}

#[derive(PartialEq, Debug)]
pub enum Decision {
    Pass,
    Challenge,
    Unavailable,
    SlowDown,
    Disabled,
    MediaDenied,
    Duplicate,
    Ignore,
}

impl Gate {
    pub fn new(cfg: &Config, db: Db, keys: Option<Keys>, login_enabled: bool) -> Result<Self> {
        if let Some(keys) = &keys {
            keys.validate()?;
        }
        let origin = origin(&cfg.public_url, false)?;
        let hostname = reqwest::Url::parse(&origin)?
            .host_str()
            .context("域名无效")?
            .to_owned();
        // Telegram Mini Apps: https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app
        let mut derive = Hmac256::new_from_slice(b"WebAppData")?;
        derive.update(cfg.bot_token.as_bytes());
        let launch_key = Hmac256::new_from_slice(&derive.finalize().into_bytes())?;
        Ok(Self {
            db,
            scope: cfg.scope(),
            admin: cfg.admin_id,
            feedback: tokio::sync::Notify::new(),
            origin,
            hostname,
            login_enabled,
            keys,
            launch_key,
            client: http_client()?,
            endpoint: turnstile::SITEVERIFY.into(),
            slots: Semaphore::new(4),
            prompts: Mutex::default(),
            recent: Mutex::default(),
        })
    }

    /// The signature covers every decoded field except hash, including signature
    /// when present. No untrusted initDataUnsafe, usernames or chat IDs are used.
    fn launch(&self, raw: &str, at: i64) -> Option<(i64, Option<String>)> {
        if raw.is_empty() || raw.len() > 8192 {
            return None;
        }
        let mut fields = BTreeMap::new();
        for (name, value) in url::form_urlencoded::parse(raw.as_bytes()) {
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || value.contains(['\r', '\n'])
                || fields.insert(name, value).is_some()
            {
                return None;
            }
        }
        let hash = fields.remove("hash")?;
        if !hex_id(&hash) {
            return None;
        }
        let mut signature = [0u8; 32];
        for (n, b) in signature.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hash[n * 2..n * 2 + 2], 16).ok()?;
        }
        let check = fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut mac = self.launch_key.clone();
        mac.update(check.as_bytes());
        mac.verify_slice(&signature).ok()?;
        let issued = fields.get("auth_date")?.parse::<i64>().ok()?;
        if !(at - CHALLENGE..=at + 30).contains(&issued) {
            return None;
        }
        #[derive(Deserialize)]
        struct User {
            id: i64,
            #[serde(default)]
            is_bot: bool,
        }
        let user: User = serde_json::from_str(fields.get("user")?).ok()?;
        (!user.is_bot && user.id > 0).then(|| {
            (
                user.id,
                fields.remove("start_param").map(|p| p.into_owned()),
            )
        })
    }

    fn visitor_id(&self, raw: &str, at: i64) -> Option<i64> {
        let (uid, _) = self.launch(raw, at)?;
        (uid != self.admin).then_some(uid)
    }

    #[cfg(test)]
    async fn admit(&self, uid: i64, sent: Option<i64>) -> Result<Decision> {
        self.admit_update(uid, sent, None).await
    }

    #[cfg(test)]
    async fn admit_update(
        &self,
        uid: i64,
        sent: Option<i64>,
        update: Option<i64>,
    ) -> Result<Decision> {
        Ok(self.check(uid, Incoming { sent, update }).await?.0)
    }

    pub async fn admit_message(
        &self,
        uid: i64,
        sent: Option<i64>,
        update: i64,
        fingerprint: Option<String>,
        media: bool,
    ) -> Result<(Decision, Settings)> {
        let (mut decision, prefs) = self
            .check(
                uid,
                Incoming {
                    sent,
                    update: Some(update),
                },
            )
            .await?;
        if decision == Decision::Pass && uid != self.admin {
            if media && !prefs.allow_media {
                decision = Decision::MediaDenied;
            } else if let Some(fingerprint) = fingerprint {
                let at = now();
                let mut recent = self.recent.lock().await;
                while recent
                    .front()
                    .is_some_and(|r| r.at <= at - prefs.dedup_seconds)
                {
                    recent.pop_front();
                }
                if prefs.dedup_seconds > 0 {
                    if let Some(entry) = recent
                        .iter()
                        .rev()
                        .find(|r| r.uid == uid && r.fingerprint == fingerprint)
                    {
                        if entry.update != update {
                            decision = Decision::Duplicate;
                        }
                    } else {
                        if recent.len() >= MAX_RECENT {
                            recent.pop_front();
                        }
                        recent.push_back(Recent {
                            uid,
                            update,
                            at,
                            fingerprint,
                        });
                    }
                }
            }
        }
        Ok((decision, prefs))
    }

    async fn check(&self, uid: i64, incoming: Incoming) -> Result<(Decision, Settings)> {
        let admin = self.admin;
        let now = now();
        let scope = self.scope.clone();
        let enabled = self.keys.is_some();
        // Bound both new challenge rows and bot prompts across accounts. The
        // polling worker is sequential; never hold this lock across an HTTP call.
        let mut queue = self.prompts.lock().await;
        while queue.front().is_some_and(|(_, at)| *at <= now - WINDOW) {
            queue.pop_front();
        }
        let can_prompt = queue.len() < MAX_PROMPTS;
        let notified = queue.iter().any(|(id, _)| *id == uid);
        let (decision, prefs) = self
            .db
            .run(move |db| {
                let prefs = settings::load(db)?;
                let decision = if uid == admin {
                    Decision::Pass
                } else if settings::restricted(db, &scope, uid)? {
                    Decision::Ignore
                } else if !prefs.chat_enabled {
                    if can_prompt && !notified {
                        Decision::Disabled
                    } else {
                        Decision::Ignore
                    }
                } else {
                    admission(
                        db,
                        &scope,
                        uid,
                        now,
                        incoming,
                        Rules {
                            enabled,
                            can_prompt,
                            limit: prefs.max_per_minute,
                        },
                    )?
                };
                Ok((decision, prefs))
            })
            .await?;
        if matches!(
            decision,
            Decision::Challenge | Decision::Unavailable | Decision::Disabled
        ) {
            queue.push_back((uid, now));
        }
        Ok((decision, prefs))
    }

    pub fn url(&self) -> String {
        format!("{}/?verify", self.origin)
    }

    #[cfg(test)]
    pub async fn fixture(db: Db, verified: &[i64]) -> Self {
        let cfg = Config::from_input(
            &b"https://notify.example.org\n123:test\n42\n42\nhub\n"[..],
            None,
        )
        .unwrap();
        let keys = Keys {
            site_key: "public-test-site".into(),
            secret_key: "private-test-key".into(),
        };
        let visitors = verified.to_vec();
        db.run(move |c| {
            for uid in visitors {
                c.execute("INSERT INTO visitor_access(scope,visitor,expires,verified,window,messages) VALUES('123-42',?,?,?, ?,0)",params![uid,now()+DAY,now()-10,now()])?;
            }
            Ok(())
        }).await.unwrap();
        Self::new(&cfg, db, Some(keys), true).unwrap()
    }
}

#[derive(Default)]
struct Incoming {
    sent: Option<i64>,
    update: Option<i64>,
}

struct Rules {
    enabled: bool,
    can_prompt: bool,
    limit: i64,
}

/// A challenge is keyed by both bot/admin scope and signed user identity. A
/// single-use cData value is returned only to that user's Telegram Mini App.
fn admission(
    db: &Connection,
    scope: &str,
    uid: i64,
    at: i64,
    Incoming { sent, update }: Incoming,
    Rules {
        enabled,
        can_prompt,
        limit,
    }: Rules,
) -> Result<Decision> {
    let row = db
        .query_row(
            "SELECT verified,expires,window,messages,challenge IS NOT NULL,last_update
         FROM visitor_access WHERE scope=? AND visitor=? AND expires>?",
            params![scope, uid, at],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .optional()?;
    if let Some((verified, expires, window, count, has_challenge, last_update)) = row {
        if enabled && verified > 0 {
            if sent.is_some_and(|date| date < verified) {
                return Ok(Decision::Ignore);
            }
            // A transient Telegram delivery failure replays this update. Do not
            // count a retry as a new visitor message, even across a restart.
            if update.is_some() && last_update == update {
                return Ok(if count <= limit {
                    Decision::Pass
                } else {
                    Decision::Ignore
                });
            }
            let (window, count) = if window <= at - WINDOW {
                (at, 0)
            } else {
                (window, count)
            };
            if count > limit {
                return Ok(Decision::Ignore);
            }
            db.execute(
                "UPDATE visitor_access SET window=?,messages=?,last_update=? WHERE scope=? AND visitor=?",
                params![window, count + 1, update, scope, uid],
            )?;
            return Ok(if count == limit {
                Decision::SlowDown
            } else {
                Decision::Pass
            });
        }
        if !can_prompt || (verified == 0 && has_challenge == enabled && window > at - WINDOW) {
            return Ok(Decision::Ignore);
        }
        // Do not rotate a challenge that another Telegram WebView may still be solving.
        if enabled && has_challenge && verified == 0 && expires > at + WINDOW && count < 5 {
            db.execute(
                "UPDATE visitor_access SET window=? WHERE scope=? AND visitor=?",
                params![at, scope, uid],
            )?;
            return Ok(Decision::Challenge);
        }
    }
    if !can_prompt {
        return Ok(Decision::Ignore);
    }
    let challenge = if enabled {
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)?;
        Some(sha256(random))
    } else {
        None
    };
    db.execute(
        "INSERT OR REPLACE INTO visitor_access(scope,visitor,challenge,expires,verified,window,messages)
         VALUES(?,?,?,?,0,?,0)",
        params![scope,uid,challenge,at+CHALLENGE,at],
    )?;
    Ok(if enabled {
        Decision::Challenge
    } else {
        Decision::Unavailable
    })
}

/// Use the existing root proxy location. No personal data or challenge tokens in URLs.
pub fn router(gate: Arc<Gate>) -> Router {
    Router::new()
        .route("/", get(page).post(verify))
        .layer(DefaultBodyLimit::max(16384))
        .layer(middleware::from_fn_with_state(gate.clone(), web_origin))
        .with_state(gate)
}
async fn web_origin(State(gate): State<Arc<Gate>>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if !host.eq_ignore_ascii_case(&gate.origin["https://".len()..])
        || (req.method() == Method::POST && origin != Some(gate.origin.as_str()))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}
fn is_verification(query: Option<&str>) -> bool {
    query.is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(key, _)| key == "verify"))
}
fn is_management(query: Option<&str>) -> bool {
    query.is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(key, _)| key == "manage"))
}

async fn page(State(gate): State<Arc<Gate>>, RawQuery(query): RawQuery) -> Response {
    if is_management(query.as_deref()) {
        return if gate.db.telegram_enabled && gate.keys.is_some() {
            panel::index(true)
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    let visitor = is_verification(query.as_deref());
    if (visitor && gate.keys.is_some()) || (!visitor && gate.login_enabled) {
        panel::index(visitor)
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    init_data: String,
    turnstile: Option<String>,
}

fn expired() -> Response {
    (
        StatusCode::GONE,
        Json(json!({"error":"验证已过期，请返回机器人发送 /start。"})),
    )
        .into_response()
}
fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error":"验证服务暂时不可用，请稍后重试。"})),
    )
        .into_response()
}

fn success(expires: i64, hours: i64, allow_media: bool) -> Response {
    Json(json!({"verified":true,"expires":expires,"verify_hours":hours,"allow_media":allow_media}))
        .into_response()
}

async fn verify(
    State(gate): State<Arc<Gate>>,
    RawQuery(query): RawQuery,
    body: Result<Json<serde_json::Value>, JsonRejection>,
) -> Response {
    if is_management(query.as_deref()) {
        if !gate.db.telegram_enabled || gate.keys.is_none() {
            return StatusCode::NOT_FOUND.into_response();
        }
        let Ok(Json(value)) = body else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        return manage::handle(&gate, value).await;
    }
    let Some(keys) = gate
        .keys
        .as_ref()
        .filter(|_| is_verification(query.as_deref()))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(input) = body
        .ok()
        .and_then(|Json(value)| serde_json::from_value::<Proof>(value).ok())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Some(uid) = gate.visitor_id(&input.init_data, now()) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"请在 Telegram 内重新点击机器人的验证按钮。"})),
        )
            .into_response();
    };
    let scope = gate.scope.clone();
    let reading = input.turnstile.is_none();
    let state =
        gate.db
            .run(move |db| {
                let prefs=settings::load(db)?;
                if !prefs.chat_enabled || settings::restricted(db, &scope, uid)? {
                    return Ok(None);
                }
                Ok(db.query_row(
                    "SELECT challenge,verified,expires FROM visitor_access WHERE scope=? AND visitor=? AND expires>?
                     AND ((verified=0 AND challenge IS NOT NULL AND messages<5) OR (verified>0 AND ?))",
                    params![scope,uid,now(),reading],
                    |r| Ok((
                        r.get::<_,Option<String>>(0)?, r.get::<_,i64>(1)?,
                        r.get::<_,i64>(2)?, prefs.allow_media,
                    )),
                ).optional()?)
            })
            .await;
    // Reopening a solved prompt is read-only. Never accept a second proof or extend its lifetime.
    let ticket = match state {
        Ok(Some((Some(t), 0, _, _))) => t,
        Ok(Some((_, verified, expires, media))) if reading && verified > 0 => {
            return success(expires, (expires - verified) / 3600, media);
        }
        Ok(_) => return expired(),
        Err(_) => return unavailable(),
    };
    let Some(token) = input.turnstile else {
        return Json(json!({"site_key":keys.site_key,"cdata":ticket})).into_response();
    };
    let Ok(_permit) = gate.slots.try_acquire() else {
        return unavailable();
    };
    // While pending, messages counts submissions, not incoming Telegram updates.
    // Limit external Siteverify requests even from a valid Telegram session.
    let scope = gate.scope.clone();
    let challenge = ticket.clone();
    match gate
        .db
        .run(move |db| {
            Ok(db.execute(
                "UPDATE visitor_access SET messages=messages+1 WHERE scope=? AND visitor=?
             AND challenge=? AND verified=0 AND expires>? AND messages<5",
                params![scope, uid, challenge, now()],
            )? == 1)
        })
        .await
    {
        Ok(true) => (),
        Ok(false) => return expired(),
        Err(_) => return unavailable(),
    }
    match turnstile::verify(
        &gate.client,
        &gate.endpoint,
        &keys.secret_key,
        &token,
        &gate.hostname,
        "tg_chat",
        Some(&ticket),
    )
    .await
    {
        Ok(true) => (),
        Ok(false) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error":"人机验证未通过，请重试。"})),
            )
                .into_response();
        }
        Err(_) => return unavailable(),
    }
    let scope = gate.scope.clone();
    let updated = gate
        .db
        .run(move |db| {
            let at = now();
            let prefs=settings::load(db)?;
            // Recheck after the network roundtrip: moderation may have changed.
            if !prefs.chat_enabled || settings::restricted(db,&scope,uid)? {return Ok(None);}
            let expires = at + prefs.verify_hours * 3600;
            let changed=db.execute(
                "UPDATE visitor_access SET verified=?1,expires=?2,window=?1,messages=0,challenge=NULL,last_update=NULL
                 WHERE scope=?3 AND visitor=?4 AND challenge=?5 AND verified=0 AND expires>?1",
                params![at,expires,scope,uid,ticket],
            )?;
            Ok((changed==1).then_some((expires,prefs.verify_hours,prefs.allow_media)))
        })
        .await;
    match updated {
        Ok(Some((expires, hours, media))) => {
            gate.feedback.notify_one();
            success(expires, hours, media)
        }
        Ok(None) => expired(),
        Err(_) => unavailable(),
    }
}

#[cfg(test)]
mod tests;
