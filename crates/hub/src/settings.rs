//! Non-secret feature preferences and Telegram visitor moderation. All writes
//! go through these functions, whether issued by the panel or a bot button.
use crate::database::Db;
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ssh_tg_common::{DAY, RETENTION, now, timestamp};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub chat_enabled: bool,
    pub welcome: String,
    pub verify_hours: i64,
    pub max_per_minute: i64,
    pub dedup_seconds: i64,
    pub allow_media: bool,
    pub protect_content: bool,
    pub status_alerts: bool,
    #[serde(default = "yes")]
    pub login_alerts: bool,
    #[serde(default)]
    pub login_rules: crate::login_rules::Rules,
    #[serde(default)]
    pub login_overrides: Vec<crate::login_rules::Override>,
    #[serde(default = "yes")]
    pub offline_alerts: bool,
    #[serde(default = "yes")]
    pub recovery_alerts: bool,
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default)]
    pub display: Display,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Display {
    pub mini_app: bool,
    pub short_name: String,
    pub smart: bool,
    pub minutes: i64,
    pub nickname: bool,
    pub username: bool,
    pub tgid: bool,
    pub reply_hint: bool,
}
impl Default for Display {
    fn default() -> Self {
        Self {
            mini_app: false,
            short_name: String::new(),
            smart: true,
            minutes: 5,
            nickname: true,
            username: true,
            tgid: true,
            reply_hint: false,
        }
    }
}
impl Display {
    fn valid(&self) -> bool {
        (1..=60).contains(&self.minutes)
            && (self.nickname || self.username || self.tgid)
            && (self.short_name.is_empty() && !self.mini_app
                || (3..=30).contains(&self.short_name.len())
                    && self
                        .short_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    }
}
fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            chat_enabled: true,
            welcome: String::new(),
            verify_hours: 24,
            max_per_minute: 10,
            dedup_seconds: 30,
            allow_media: true,
            protect_content: false,
            status_alerts: true,
            login_alerts: true,
            login_rules: Default::default(),
            login_overrides: Vec::new(),
            offline_alerts: true,
            recovery_alerts: true,
            channels: Vec::new(),
            display: Display::default(),
        }
    }
}

impl Settings {
    fn valid(&self) -> bool {
        matches!(self.verify_hours, 1 | 24 | 168)
            && self.login_rules.valid()
            && crate::login_rules::valid_overrides(&self.login_overrides)
            && self.display.valid()
            && self.channels.len() <= 3
            && self
                .channels
                .iter()
                .all(|s| matches!(s.as_str(), "Webhook" | "Bark" | "Email"))
            && (1..=60).contains(&self.max_per_minute)
            && (0..=300).contains(&self.dedup_seconds)
            && self.welcome.chars().count() <= 500
            && !self
                .welcome
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
    }
}

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS runtime_settings (
            id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS visitor_limits (
            scope TEXT NOT NULL,visitor INTEGER NOT NULL,blocked INTEGER NOT NULL,
            muted_until INTEGER NOT NULL,PRIMARY KEY(scope,visitor)
         );
         CREATE INDEX IF NOT EXISTS routes_visitor ON routes(scope,visitor,created);
         CREATE TABLE IF NOT EXISTS visitor_cards (
            scope TEXT NOT NULL, visitor INTEGER NOT NULL, mid INTEGER NOT NULL,
            launch TEXT UNIQUE, nickname TEXT, username TEXT, keyboard INTEGER NOT NULL DEFAULT 0,
            note TEXT NOT NULL DEFAULT '', tag TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(scope,visitor),
            FOREIGN KEY(scope,mid) REFERENCES routes(scope,mid) ON DELETE CASCADE
         );
         CREATE TABLE IF NOT EXISTS visitor_actions (
            scope TEXT NOT NULL, visitor INTEGER NOT NULL, at INTEGER NOT NULL,
            action TEXT NOT NULL, seconds INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS action_lookup ON visitor_actions(scope,visitor,at);",
    )?;
    Ok(())
}

pub fn load(db: &Connection) -> Result<Settings> {
    let data: Option<String> = db
        .query_row("SELECT data FROM runtime_settings WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    let prefs: Settings = match data {
        Some(data) => serde_json::from_str(&data)?,
        None => Settings::default(),
    };
    ensure!(prefs.valid(), "功能设置无效");
    Ok(prefs)
}

pub fn save(db: &mut Connection, prefs: &Settings) -> Result<()> {
    ensure!(prefs.valid(), "无效的功能设置");
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A newly submitted valid form can also repair a malformed settings record.
    let old = load(&tx).ok();
    tx.execute(
        "INSERT OR REPLACE INTO runtime_settings(id,data) VALUES(1,?)",
        [serde_json::to_string(prefs)?],
    )?;
    if old
        .as_ref()
        .is_none_or(|s| s.status_alerts != prefs.status_alerts)
    {
        crate::presence::set_enabled(&tx, prefs.status_alerts)?;
    }
    if !prefs.chat_enabled {
        tx.execute("DELETE FROM visitor_access WHERE verified=0", [])?;
    }
    if !prefs.display.mini_app
        || old
            .as_ref()
            .is_some_and(|s| s.display.short_name != prefs.display.short_name)
    {
        tx.execute("UPDATE visitor_cards SET launch=NULL,nickname=NULL,username=NULL WHERE launch IS NOT NULL",[])?;
    }
    crate::channels::configure(&tx, prefs)?;
    if !prefs.login_alerts {
        tx.execute("UPDATE logins SET sent=0 WHERE sent IS NULL", [])?;
        tx.execute("DELETE FROM channel_queue WHERE kind='登录'", [])?;
    }
    if !prefs.status_alerts || !prefs.offline_alerts {
        tx.execute_batch("DELETE FROM presence_outbox WHERE recovered=0;DELETE FROM channel_queue WHERE kind='离线';")?;
    }
    if !prefs.status_alerts || !prefs.recovery_alerts {
        tx.execute_batch("DELETE FROM presence_outbox WHERE recovered=1;DELETE FROM channel_queue WHERE kind='恢复';")?;
    }
    crate::control::audit(&tx, "修改功能设置", None)?;
    tx.commit()?;
    Ok(())
}

pub fn cleanup(db: &Connection) -> Result<()> {
    db.execute(
        "DELETE FROM visitor_actions WHERE at<?",
        [now() - RETENTION],
    )?;
    db.execute(
        "DELETE FROM visitor_limits WHERE blocked=0 AND muted_until<=?",
        [now()],
    )?;
    Ok(())
}

fn valid_id(uid: i64) -> bool {
    (1..(1_i64 << 52)).contains(&uid)
}

pub fn restricted(db: &Connection, scope: &str, uid: i64) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM visitor_limits WHERE scope=? AND visitor=? AND (blocked=1 OR muted_until>?))",
        params![scope,uid,now()], |r|r.get(0))?)
}

fn duration(action: &str) -> Option<i64> {
    match action {
        "mute_1h" => Some(3600),
        "mute_24h" => Some(DAY),
        "mute_7d" => Some(7 * DAY),
        "block" | "clear" => Some(0),
        _ => None,
    }
}

pub fn moderate(
    db: &mut Connection,
    scope: &str,
    admin: i64,
    uid: i64,
    action: &str,
) -> Result<()> {
    let seconds = duration(action).ok_or_else(|| anyhow::anyhow!("无效的操作"))?;
    apply_limit(db, scope, admin, uid, action, seconds)
}

pub(crate) fn apply_limit(
    db: &mut Connection,
    scope: &str,
    admin: i64,
    uid: i64,
    action: &str,
    seconds: i64,
) -> Result<()> {
    ensure!(valid_id(uid) && uid != admin, "无效的访客 ID");
    ensure!(
        duration(action) == Some(seconds)
            || (action == "mute" && (60..=30 * DAY).contains(&seconds))
            || (action == "reverify" && seconds == 0),
        "无效的操作"
    );
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if action == "clear" {
        tx.execute(
            "DELETE FROM visitor_limits WHERE scope=? AND visitor=?",
            params![scope, uid],
        )?;
    } else if action != "reverify" {
        let changed=tx.execute(
            "INSERT INTO visitor_limits(scope,visitor,blocked,muted_until) VALUES(?,?,?,?)
             ON CONFLICT(scope,visitor) DO UPDATE SET blocked=excluded.blocked,muted_until=excluded.muted_until
             WHERE visitor_limits.blocked=0 OR excluded.blocked=1",
            params![scope,uid,action=="block",now()+seconds])?;
        ensure!(changed == 1, "该访客已拉黑，请先解除限制");
    }
    if action != "clear" {
        // Cancel outstanding challenges as well as unexpired verification.
        tx.execute(
            "DELETE FROM visitor_access WHERE scope=? AND visitor=?",
            params![scope, uid],
        )?;
    }
    tx.execute(
        "INSERT INTO visitor_actions(scope,visitor,at,action,seconds) VALUES(?,?,?,?,?)",
        params![scope, uid, now(), action, seconds],
    )?;
    crate::control::audit(&tx, "调整访客限制", None)?;
    tx.commit()?;
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Filter {
    q: Option<i64>,
    status: Option<String>,
    page: Option<u32>,
    limit: Option<u16>,
}

#[derive(Serialize)]
struct Visitor {
    id: i64,
    last_seen: Option<i64>,
    received: i64,
    verified_until: Option<i64>,
    status: String,
    muted_until: Option<i64>,
}

// Use the existing 30-day route index instead of storing private messages or
// extra profile data. Pending challenges do not create visitor list entries.
const DIRECTORY:&str = "
    WITH activity AS (
        SELECT visitor,MAX(created) last_seen,count(*) received FROM routes
        WHERE scope=?1 AND created>=?2 AND (?3 IS NULL OR visitor=?3) GROUP BY visitor
    ), verified AS (
        SELECT visitor,verified,expires FROM visitor_access
        WHERE scope=?1 AND verified>0 AND expires>?4 AND (?3 IS NULL OR visitor=?3)
    ), limits AS (
        SELECT visitor,blocked,muted_until FROM visitor_limits
        WHERE scope=?1 AND (blocked=1 OR muted_until>?4) AND (?3 IS NULL OR visitor=?3)
    ), people AS (
        SELECT visitor FROM activity UNION SELECT visitor FROM verified UNION SELECT visitor FROM limits
    ), directory AS (
        SELECT p.visitor id, NULLIF(MAX(COALESCE(a.last_seen,0),COALESCE(v.verified,0)),0) last_seen,
               COALESCE(a.received,0) received,v.expires verified_until,
               CASE WHEN l.blocked=1 THEN 'blocked' WHEN l.muted_until>?4 THEN 'muted' ELSE 'normal' END status,
               CASE WHEN l.blocked=0 THEN l.muted_until END muted_until
        FROM people p LEFT JOIN activity a USING(visitor) LEFT JOIN verified v USING(visitor)
        LEFT JOIN limits l USING(visitor)
    )";

fn directory(db: &Connection, scope: &str, filter: &Filter) -> Result<(i64, Vec<Visitor>)> {
    let at = now();
    let status = filter.status.as_deref().unwrap_or("all");
    let limit = i64::from(filter.limit.unwrap_or(10));
    let skip = i64::from(filter.page.unwrap_or(1) - 1) * limit;
    let where_clause = "FROM directory WHERE ?5='all' OR status=?5";
    let total = db.query_row(
        &format!("{DIRECTORY} SELECT count(*) {where_clause}"),
        params![scope, at - RETENTION, filter.q, at, status],
        |r| r.get(0),
    )?;
    let mut stmt = db.prepare(&format!(
        "{DIRECTORY} SELECT * {where_clause} ORDER BY last_seen DESC,id DESC LIMIT ?6 OFFSET ?7"
    ))?;
    let items = stmt
        .query_map(
            params![scope, at - RETENTION, filter.q, at, status, limit, skip],
            |r| {
                Ok(Visitor {
                    id: r.get(0)?,
                    last_seen: r.get(1)?,
                    received: r.get(2)?,
                    verified_until: r.get(3)?,
                    status: r.get(4)?,
                    muted_until: r.get(5)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((total, items))
}

pub fn visitor_status(db: &Connection, scope: &str, uid: i64) -> Result<Value> {
    let (_, items) = directory(
        db,
        scope,
        &Filter {
            q: Some(uid),
            ..Default::default()
        },
    )?;
    Ok(serde_json::to_value(
        items
            .first()
            .ok_or_else(|| anyhow::anyhow!("访客信息已过期"))?,
    )?)
}

pub fn visitor_info(db: &Connection, scope: &str, uid: i64) -> Result<String> {
    let (_, items) = directory(
        db,
        scope,
        &Filter {
            q: Some(uid),
            ..Default::default()
        },
    )?;
    let v = items
        .first()
        .ok_or_else(|| anyhow::anyhow!("访客信息已过期"))?;
    let status = match v.status.as_str() {
        "blocked" => "已拉黑".to_owned(),
        "muted" => format!(
            "禁言至 {}",
            timestamp(v.muted_until.unwrap_or_default(), 28800)
        ),
        _ => "正常".to_owned(),
    };
    let verified = if v.verified_until.is_some() {
        "已验证"
    } else {
        "未验证或已过期"
    };
    Ok(format!(
        "访客 ID：{uid}\n状态：{status}\n人机验证：{verified}\n近 30 天已转发：{} 条",
        v.received
    ))
}

#[derive(Clone)]
struct StateData {
    db: Db,
    scope: String,
    admin: i64,
}

/// Merge with the authenticated management routes, never the public Agent API.
pub fn router(db: Db, scope: String, admin: i64) -> Router {
    let mut routes = Router::new().route(
        "/ui-api/settings",
        get(fetch)
            .post(update)
            .layer(DefaultBodyLimit::max(192 * 1024)),
    );
    if db.telegram_enabled {
        routes = routes
            .route("/ui-api/visitors", get(visitors))
            .route("/ui-api/visitors/{id}/moderate", post(action));
    }
    routes
        .layer(DefaultBodyLimit::max(4096))
        .with_state(StateData { db, scope, admin })
}
struct Failure(StatusCode, &'static str);
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
fn bad(msg: &'static str) -> Failure {
    Failure(StatusCode::BAD_REQUEST, msg)
}
fn failed(_: anyhow::Error) -> Failure {
    Failure(StatusCode::SERVICE_UNAVAILABLE, "操作失败，请稍后重试")
}
async fn fetch(State(ctx): State<StateData>) -> Result<Json<Settings>, Failure> {
    ctx.db.run(|c| load(c)).await.map(Json).map_err(failed)
}
async fn update(
    State(ctx): State<StateData>,
    body: Result<Json<Settings>, JsonRejection>,
) -> Result<Json<Settings>, Failure> {
    let Json(mut prefs) = body.map_err(|_| bad("设置字段不完整或格式错误"))?;
    prefs.welcome = prefs.welcome.trim().to_owned();
    prefs.login_rules.trusted = prefs.login_rules.trusted.trim().to_owned();
    for item in &mut prefs.login_overrides {
        if let Some(list) = &mut item.trusted {
            *list = list.trim().to_owned();
        }
    }
    if !crate::login_rules::valid_overrides(&prefs.login_overrides) {
        return Err(bad(
            "分组和分机策略最多 64 项且目标不可重复。请检查时段、合并窗口及可信 IP / CIDR（每项最多 32 行）。",
        ));
    }
    if !prefs.login_rules.valid() {
        return Err(bad(
            "请检查 SSH 提醒时段、合并窗口和可信地址。每行一个 IP 或规范 CIDR 网段，最多 32 项。",
        ));
    }
    prefs.display.short_name = prefs.display.short_name.trim().to_owned();
    if !prefs.display.valid() {
        return Err(bad("请检查 Mini App 短名称、连续消息间隔和身份显示选项"));
    }
    if !prefs.valid() {
        return Err(bad("请检查欢迎语长度、验证有效期、消息上限及去重时长"));
    }
    ctx.db
        .run(move |c| {
            save(c, &prefs)?;
            Ok(prefs)
        })
        .await
        .map(Json)
        .map_err(failed)
}
async fn visitors(
    State(ctx): State<StateData>,
    query: Result<Query<Filter>, QueryRejection>,
) -> Result<Json<Value>, Failure> {
    let Query(f) = query.map_err(|_| bad("访客筛选参数错误"))?;
    if f.page == Some(0)
        || !(1..=100).contains(&f.limit.unwrap_or(10))
        || f.q.is_some_and(|id| !valid_id(id))
        || !matches!(
            f.status.as_deref(),
            None | Some("all" | "normal" | "muted" | "blocked")
        )
    {
        return Err(bad("无效的状态、ID 或分页参数"));
    }
    ctx.db
        .run(move |c| {
            let tx = c.transaction()?;
            let (total, items) = directory(&tx, &ctx.scope, &f)?;
            Ok(Json(json!({"total":total,"items":items})))
        })
        .await
        .map_err(failed)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    action: String,
}
async fn action(
    State(ctx): State<StateData>,
    Path(id): Path<String>,
    body: Result<Json<Action>, JsonRejection>,
) -> Result<Json<Value>, Failure> {
    let uid = id.parse::<i64>().map_err(|_| bad("访客 ID 无效"))?;
    let Json(request) = body.map_err(|_| bad("访客操作参数错误"))?;
    if uid == ctx.admin || !valid_id(uid) || duration(&request.action).is_none() {
        return Err(bad("请使用有效的访客 ID 和操作，不能限制管理员"));
    }
    ctx.db
        .run(move |conn| moderate(conn, &ctx.scope, ctx.admin, uid, &request.action))
        .await
        .map_err(|e| {
            if e.downcast_ref::<rusqlite::Error>().is_some() {
                failed(e)
            } else {
                Failure(StatusCode::CONFLICT, "该访客已拉黑，请先解除限制")
            }
        })?;
    Ok(Json(json!({"ok":true})))
}

#[cfg(test)]
mod tests;
