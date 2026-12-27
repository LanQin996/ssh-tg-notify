//! Private console APIs. Only numeric delivery results and non-secret settings leave this module.
use super::*;
use crate::{bot::Telegram, control, snapshots};
use axum::extract::{Path, Query};
use rusqlite::params;
use serde_json::Value;

pub(super) fn routes(p: Shared) -> Router {
    Router::new()
        .route("/ui-api/bot", get(bot_info).post(bot_action))
        .route(
            "/ui-api/apps",
            get(app_info)
                .post(app_change)
                .layer(DefaultBodyLimit::max(65536)),
        )
        .route("/ui-api/system", get(system).post(change))
        .route("/ui-api/nodes/{id}/policy", post(policy))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(p)
}
async fn step(p: &Panel, code: &str) -> bool {
    if !p.rate_allowed().await {
        return false;
    }
    let Some(n) = p.admin.verify_code(code, now()) else {
        return false;
    };
    p.accept_step(n).await.unwrap_or(false)
}
fn invalid(msg: &str) -> Response {
    error(StatusCode::BAD_REQUEST, msg)
}
async fn app_info(State(p): State<Shared>) -> Response {
    response(p.db.run(|c| crate::apps::status(c)).await)
}
async fn app_change(State(p): State<Shared>, Json(req): Json<crate::apps::Change>) -> Response {
    if !step(&p, &req.code).await {
        return otp_error();
    }
    match p.db.run(move |c| crate::apps::change(c, req)).await {
        Ok(v) => Json(v).into_response(),
        Err(_) => invalid("请刷新后检查 DNS HTTPS 地址、分组和分机授权范围"),
    }
}
fn otp_error() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "请使用新的 6 位动态码，每个动态码仅可使用一次",
    )
}
fn response(result: Result<Value>) -> Response {
    match result {
        Ok(v) => Json(v).into_response(),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "操作失败，请检查服务配置或磁盘空间",
        ),
    }
}
async fn bot_info(
    State(p): State<Shared>,
    Query(filter): Query<crate::delivery::Filter>,
) -> Response {
    if !filter.valid() {
        return invalid("投递记录筛选参数不正确");
    }
    let Some(cfg) = p.db.profile.clone() else {
        return internal();
    };
    response(p.db.run(move |c| control::status(c, &cfg, &filter)).await)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
#[derive(Default)]
struct BotRequest {
    action: String,
    channel: String,
    history_id: i64,
    code: String,
    bot_token: String,
    admin_id: String,
    chat_id: String,
    routing: Option<crate::routing::Policy>,
    generation: Option<i64>,
}
async fn bot_action(
    State(p): State<Shared>,
    body: Result<Json<BotRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(input)) = body else {
        return invalid("机器人参数格式错误");
    };
    let Ok(_guard) = p.db.control_lock.try_lock() else {
        return limited();
    };
    if input.action == "retry" {
        if !step(&p, &input.code).await {
            return otp_error();
        }
        if p.db
            .run(move |c| crate::delivery::retry(c, input.history_id))
            .await
            .is_err()
        {
            return invalid("任务已处理、已取消或不允许提前重试，请刷新记录。");
        }
        p.db.ready.notify_one();
        return Json(json!({"ok":true})).into_response();
    }
    if input.action == "test_channel" {
        let channel = input.channel;
        if !crate::channels::available().contains(&channel.as_str()) {
            return invalid("请先在主控配置该通知渠道");
        }
        if !step(&p, &input.code).await {
            return otp_error();
        }
        let result = crate::channels::test(&channel).await.unwrap_or(0);
        return response(
            p.db.run(move |c| {
                let tx = c.transaction()?;
                control::audit(&tx, &format!("测试 {channel}"), None)?;
                control::history(&tx, &channel, "测试", result, None, None, None)?;
                tx.commit()?;
                Ok(json!({"code":result}))
            })
            .await,
        );
    }
    let Some(base) = p.db.profile.as_deref() else {
        return internal();
    };
    let mut cfg = base.clone();
    let action = input.action.as_str();
    if matches!(action, "routes_save" | "routes_test") {
        let (Some(policy), Some(generation)) = (input.routing, input.generation) else {
            return invalid("缺少路由配置");
        };
        if !policy.valid(&cfg) {
            return invalid("请先设置群组通知 Chat ID，并检查话题、时间及日报策略");
        }
        if !step(&p, &input.code).await {
            return otp_error();
        }
        if policy.enabled || action == "routes_test" {
            let Ok(bot) = Telegram::new(&cfg) else {
                return internal();
            };
            #[cfg(test)]
            let bot = p.mock_bot.clone().unwrap_or(bot);
            match tokio::time::timeout(Duration::from_secs(45), policy.test(&bot)).await {
                Ok(Ok(())) => (),
                Ok(Err(e)) => return invalid(&e.to_string()),
                Err(_) => return invalid("话题测试超时，路由未更改"),
            }
        }
        let save = action == "routes_save";
        let result =
            p.db.run(move |c| {
                if save {
                    crate::routing::save(c, &cfg, policy, generation)?;
                } else {
                    control::audit(c, "测试 Telegram 消息路由", None)?;
                }
                Ok(())
            })
            .await;
        return if result.is_ok() {
            Json(json!({"ok":true})).into_response()
        } else {
            invalid("配置已变化或未能保存，请刷新后重试")
        };
    }
    match action {
        "test"
            if input.bot_token.trim().is_empty()
                && input.admin_id.is_empty()
                && input.chat_id.is_empty()
                && !cfg.bot_token.is_empty() => {}
        "save" | "test" => {
            // A destination edit never needs a round trip of the stored secret.
            let token = input.bot_token.trim();
            if !token.is_empty() {
                cfg.bot_token = token.to_owned();
            } else if cfg.bot_token.is_empty() {
                return invalid("首次绑定机器人需要填写 Bot Token");
            }
            cfg.admin_id = input.admin_id.trim().parse().unwrap_or(0);
            cfg.chat_id = input.chat_id.trim().into();
            if cfg.chat_id.is_empty() {
                cfg.chat_id = cfg.admin_id.to_string();
            }
            cfg.paused = false;
        }
        "pause" if cfg.telegram_enabled() => cfg.paused = true,
        "resume" if cfg.paused => cfg.paused = false,
        _ => return invalid("请提供完整的机器人配置"),
    }
    if cfg.validate().is_err() || cfg.bot_token.is_empty() {
        return invalid("请检查 Token、管理员 ID 与 Chat ID");
    }
    if !step(&p, &input.code).await {
        return otp_error();
    }
    let mut username = None;
    if action != "pause" {
        let Ok(client) = Telegram::new(&cfg) else {
            return internal();
        };
        #[cfg(test)]
        let client = p.mock_bot.clone().unwrap_or(client);
        let me = match client.call("getMe", json!({})).await {
            Ok(me) => me,
            Err(e) => {
                return invalid(&format!(
                    "机器人验证失败，状态码 {}，请检查 Token 和网络",
                    e.code
                ));
            }
        };
        username = me["username"].as_str().map(str::to_string);
        if let Err(err) = client.check(&cfg).await {
            return invalid(&err.to_string());
        }
    }
    let reload = p.db.reload.clone();
    response(
        p.db.run(move |c| {
            if input.action == "test" {
                control::audit(c, "测试 Telegram", None)?;
            } else {
                control::save_bot(c, &cfg, username.clone())?;
                reload.notify_one();
            }
            if input.action != "pause" {
                control::history(c, "Telegram", "测试", 200, None, None, None)?;
            }
            Ok(json!({"ok":true,"username":username}))
        })
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    team: String,
    login: bool,
    offline: bool,
    recovery: bool,
}
async fn policy(
    State(p): State<Shared>,
    Path(id): Path<i64>,
    Json(input): Json<Policy>,
) -> Response {
    let team = input.team.trim().to_string();
    if id < 1 || !team.is_empty() && !ssh_tg_common::label(&team, 64) {
        return invalid("分组名称不合法，最多 64 字节");
    }
    let result =
        p.db.run(move |c| {
            let tx = c.transaction()?;
            let n = tx.execute(
                "INSERT INTO node_policy(node,team,login,offline,recovery)
             SELECT id,?,?,?,? FROM nodes WHERE id=? AND revoked=0
             ON CONFLICT(node) DO UPDATE SET team=excluded.team,login=excluded.login,
             offline=excluded.offline,recovery=excluded.recovery",
                params![team, input.login, input.offline, input.recovery, id],
            )?;
            anyhow::ensure!(n == 1, "分机不可用");
            if !input.login {
                tx.execute(
                    "UPDATE logins SET sent=0 WHERE node=? AND sent IS NULL",
                    [id],
                )?;
            }
            tx.execute(
                "DELETE FROM presence_outbox WHERE node=? AND
             ((recovered=0 AND NOT ?) OR (recovered=1 AND NOT ?))",
                params![id, input.offline, input.recovery],
            )?;
            tx.execute(
                "DELETE FROM channel_queue WHERE node=? AND ((kind='登录' AND NOT ?)
             OR (kind='离线' AND NOT ?) OR (kind='恢复' AND NOT ?))",
                params![id, input.login, input.offline, input.recovery],
            )?;
            control::audit(&tx, "更新分组与通知规则", Some(id))?;
            tx.commit()?;
            Ok(json!({"ok":true}))
        })
        .await;
    response(result)
}
async fn system(State(p): State<Shared>) -> Response {
    let result =
        p.db.run(|c| {
            let mut stmt =
                c.prepare("SELECT at,action,node FROM audit ORDER BY seq DESC LIMIT 100")?;
            let audit=stmt.query_map([],|r| Ok(json!({
            "at":r.get::<_,i64>(0)?,"action":r.get::<_,String>(1)?,"node":r.get::<_,Option<i64>>(2)?
        })))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(json!({
                "days":control::days(c)?,"audit":audit,
                "snapshots":snapshots::list(c).ok(),"snapshot_limit":snapshots::LIMIT,
                "schedule":snapshots::schedule(c)?,
                "version":env!("CARGO_PKG_VERSION")
            }))
        })
        .await;
    response(result)
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SystemRequest {
    action: String,
    hours: Option<i64>,
    keep: Option<i64>,
    days: i64,
    code: String,
    id: String,
    current: String,
    password: String,
}
async fn change(
    State(p): State<Shared>,
    body: Result<Json<SystemRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(input)) = body else {
        return invalid("系统请求格式错误");
    };
    let Ok(_guard) = p.db.control_lock.try_lock() else {
        return limited();
    };
    if input.action == "updates" {
        let res = p
            .client
            .get("https://api.github.com/repos/LanQin996/ssh-tg-notify/releases/latest")
            .send()
            .await;
        if let Ok(res) = res
            && res.status().is_success()
            && let Ok(data) = res.json::<Value>().await
            && let Some(tag) = data["tag_name"].as_str()
        {
            return Json(json!({"tag":tag})).into_response();
        }
        return invalid("暂时无法查询 GitHub Releases");
    }
    if !step(&p, &input.code).await {
        return otp_error();
    }
    if input.action == "password" {
        let Ok(permit) = p.hash_slot.clone().try_acquire_owned() else {
            return limited();
        };
        let Ok(admin) = p.current_admin().await else {
            return internal();
        };
        let Ok(Ok(digest)) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            admin.replacement(&input.current, &input.password, &input.code)
        })
        .await
        else {
            return invalid("请检查原密码、动态码与新密码长度，不能复用旧密码");
        };
        let base = p.admin.clone();
        if p.db
            .run(move |c| base.store_password(c, digest))
            .await
            .is_err()
        {
            return internal();
        }
        p.sessions.lock().await.clear();
        return Json(json!({"ok":true})).into_response();
    }
    let restore = input.action == "restore";
    let result =
        p.db.run(move |c| {
            let id = match input.action.as_str() {
                "backup" => snapshots::create(c)?,
                "schedule" => {
                    snapshots::configure(c, input.hours.unwrap_or(-1), input.keep.unwrap_or(0))?;
                    String::new()
                }
                "restore" => snapshots::restore(c, &input.id)?,
                "delete_snapshot" => {
                    snapshots::delete(c, &input.id)?;
                    input.id
                }
                "retention" if matches!(input.days, 7 | 30 | 90 | 180) => {
                    let tx = c.transaction()?;
                    tx.execute("UPDATE console SET days=?", [input.days])?;
                    crate::database::cleanup(&tx)?;
                    control::audit(&tx, "调整登录记录保留期", None)?;
                    tx.commit()?;
                    String::new()
                }
                _ => anyhow::bail!("请求错误"),
            };
            Ok(json!({"ok":true,"id":id}))
        })
        .await;
    if restore && result.is_ok() {
        p.sessions.lock().await.clear();
        p.db.reload.notify_one();
    }
    if result.is_err() {
        return invalid("操作失败：请检查磁盘、快照数量及分机配对状态。");
    }
    response(result)
}
