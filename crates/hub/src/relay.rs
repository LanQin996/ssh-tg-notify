use crate::{
    bot::{self, Failure, Mailbox, Telegram},
    database,
    settings::{self, Settings},
    visitor::{Decision, Gate},
};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use ssh_tg_common::sha256;
use std::{sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

struct Outgoing {
    method: &'static str,
    body: Value,
    // A visitor ID is set *only* on copies addressed to the administrator.
    route: Option<i64>,
}

fn text(chat: i64, content: &str) -> Outgoing {
    Outgoing {
        method: "sendMessage",
        body: json!({"chat_id":chat,"text":content,"link_preview_options":{"is_disabled":true}}),
        route: None,
    }
}

fn sender(message: &Value) -> Option<i64> {
    let id = message["from"]["id"].as_i64()?;
    (id > 0
        && message["chat"]["id"] == id
        && message["chat"]["type"] == "private"
        && message["from"]["is_bot"] != true
        && message["via_bot"].is_null())
    .then_some(id)
}

fn command(content: &str) -> &str {
    content
        .split_whitespace()
        .next()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("")
}

fn media(msg: &Value) -> Option<&Value> {
    // Animations can also have a compatibility document field. A photo has
    // several sizes; choose the last (largest) one consistently.
    ["photo", "animation", "voice", "video", "audio", "document"]
        .iter()
        .map(|kind| &msg[*kind])
        .find(|v| !v.is_null())
}

fn fingerprint(msg: &Value) -> Option<String> {
    if let Some(value) = msg["text"].as_str() {
        if value.is_empty() || command(value).starts_with('/') {
            return None;
        }
        return Some(sha256(format!("text\0{value}")));
    }
    let media = media(msg)?;
    let file = if let Some(sizes) = media.as_array() {
        sizes.last()?
    } else {
        media
    };
    let unique = file["file_unique_id"].as_str().filter(|s| !s.is_empty())?;
    let caption = msg["caption"].as_str().unwrap_or_default();
    Some(sha256(format!("media\0{unique}\0{caption}")))
}

fn welcome(settings: &Settings) -> &str {
    let custom = settings.welcome.trim();
    if custom.is_empty() {
        "欢迎联系管理员！"
    } else {
        custom
    }
}

fn challenge(gate: &Gate, uid: i64, settings: &Settings) -> Outgoing {
    let mut prompt = text(
        uid,
        &format!(
            "{}\n\n为防止垃圾消息，请先在 Telegram 内完成人机验证。\n通过后请重新发送消息，{} 小时内无需重复验证。消息、用户 ID 和用户名将转给管理员。",
            welcome(settings),
            settings.verify_hours
        ),
    );
    prompt.body["reply_markup"] =
        json!({"inline_keyboard":[[{"text":"开始人机验证","web_app":{"url":gate.url()}}]]});
    prompt
}

fn controls() -> Value {
    // Telegram supplies the real chat and message ID. Do not put a visitor
    // identifier or a message body in user-controlled callback data.
    json!({"inline_keyboard":[
        [{"text":"用户信息","callback_data":"info"},
         {"text":"拉黑","callback_data":"block"},
         {"text":"解除限制","callback_data":"clear"}],
        [{"text":"禁言 1 小时","callback_data":"mute_1h"},
         {"text":"禁言 24 小时","callback_data":"mute_24h"},
         {"text":"禁言 7 天","callback_data":"mute_7d"}]
    ]})
}

fn compose(
    msg: &Value,
    uid: i64,
    admin: i64,
    destination: Option<i64>,
    settings: &Settings,
) -> Outgoing {
    let content = msg["text"].as_str().unwrap_or_default();
    match command(content) {
        "/start" | "/help" => {
            if uid == admin {
                return text(
                    uid,
                    "直接回复访客消息即可转达。使用消息下方按钮管理访客。SSH 提醒不会转给访客。\n/id 查看自己的数字 ID。",
                );
            }
            let instructions = if settings.allow_media {
                "发送文字、图片、视频、语音或文件联系管理员。"
            } else {
                "目前仅接受文字消息。"
            };
            return text(
                uid,
                &format!(
                    "{}\n\n{instructions}消息、用户 ID 和用户名将转交管理员。\n/id 查看自己的数字 ID。",
                    welcome(settings)
                ),
            );
        }
        "/id" => return text(uid, &format!("你的 ID：{uid}")),
        other if other.starts_with('/') => return text(uid, "仅支持 /start、/help、/id。"),
        _ => (),
    }
    if content.is_empty() && media(msg).is_none() {
        return text(
            uid,
            "暂不支持该消息类型。请发送文字、图片、视频、语音或文件。",
        );
    }
    if uid == admin {
        let Some(to) = destination.filter(|id| *id > 0 && *id != admin) else {
            return text(
                admin,
                "未发送。请使用「回复」功能回复 30 天内的访客消息，不要回复 SSH 提醒。",
            );
        };
        let mut reply = Outgoing {
            method: "copyMessage",
            body: json!({"chat_id":to,"from_chat_id":admin,"message_id":msg["message_id"]}),
            route: None,
        };
        if settings.protect_content {
            reply.body["protect_content"] = json!(true);
        }
        return reply;
    }
    let username = msg["from"]["username"]
        .as_str()
        .map(|s| format!("@{s}"))
        .unwrap_or_else(|| "未设置".into());
    let header = format!(
        "💬 收到访客消息\n━━━━━━━━━━━━━━━━━━\n👤 用户：{username}\n🆔 ID：{uid}\n━━━━━━━━━━━━━━━━━━\n\n"
    );
    let body = if content.is_empty() {
        msg["caption"].as_str().unwrap_or("")
    } else {
        content
    };
    let combined = header + body;
    if combined.chars().count() > if content.is_empty() { 1024 } else { 4096 } {
        return text(uid, "消息或说明过长，未转发，请分段发送。");
    }
    let mut outbound = if content.is_empty() {
        Outgoing {
            method: "copyMessage",
            body: json!({"chat_id":admin,"from_chat_id":uid,"message_id":msg["message_id"],"caption":combined}),
            route: None,
        }
    } else {
        text(admin, &combined)
    };
    outbound.body["reply_markup"] = controls();
    if settings.protect_content {
        outbound.body["protect_content"] = json!(true);
    }
    outbound.route = Some(uid);
    outbound
}

fn callback_target(query: &Value, gate: &Gate) -> Option<(i64, &'static str)> {
    let bot_id = gate.scope.split_once('-')?.0.parse::<i64>().ok()?;
    let msg = &query["message"];
    if query["from"]["id"] != gate.admin
        || query["from"]["is_bot"] == true
        || msg["chat"]["type"] != "private"
        || msg["chat"]["id"] != gate.admin
        || msg["from"]["is_bot"] != true
        || msg["from"]["id"] != bot_id
        || msg["date"] == 0
        || !query["inline_message_id"].is_null()
    {
        return None;
    }
    let mid = msg["message_id"].as_i64().filter(|id| *id > 0)?;
    let action = ["info", "block", "clear", "mute_1h", "mute_24h", "mute_7d"]
        .into_iter()
        .find(|a| query["data"] == *a)?;
    Some((mid, action))
}

async fn moderate(gate: &Gate, query: &Value) -> Result<(String, bool)> {
    let denied = || ("该操作不可用，消息已过期或没有权限。".to_owned(), true);
    let Some((mid, action)) = callback_target(query, gate) else {
        return Ok(denied());
    };
    let scope = gate.scope.clone();
    let admin = gate.admin;
    gate.db
        .run(move |conn| {
            let Some(uid) =
                database::destination(conn, &scope, mid)?.filter(|uid| *uid > 0 && *uid != admin)
            else {
                return Ok(denied());
            };
            if action == "info" {
                return Ok((settings::visitor_info(conn, &scope, uid)?, true));
            }
            settings::moderate(conn, &scope, admin, uid, action)?;
            let result = match action {
                "block" => "已拉黑",
                "clear" => "已解除限制",
                "mute_1h" => "已禁言 1 小时",
                "mute_24h" => "已禁言 24 小时",
                "mute_7d" => "已禁言 7 天",
                _ => unreachable!(),
            };
            Ok((format!("{result} · 访客 {uid}"), false))
        })
        .await
}

async fn handle_callback(gate: &Gate, telegram: &Telegram, update: &Value) -> Result<()> {
    let next = next_offset(update)?;
    let query = &update["callback_query"];
    let id = query["id"].as_str().filter(|s| !s.is_empty());
    let answer = if id.is_some() {
        moderate(gate, query)
            .await
            .unwrap_or_else(|_| ("处理失败，请稍后重新操作。".into(), true))
    } else {
        (String::new(), false)
    };
    // An expired callback or a failed acknowledgement must not replay moderation.
    let key = gate.scope.clone();
    gate.db
        .run(move |conn| database::commit_update(conn, &key, next, None))
        .await?;
    if let Some(id) = id {
        let (content, alert) = answer;
        let payload = json!({"callback_query_id":id,"text":content.chars().take(200).collect::<String>(),"show_alert":alert});
        // Keep acknowledgements separate from the prioritized SSH outbox. They
        // are time-sensitive and must not consume the delivery worker's slot.
        let _ = timeout(
            Duration::from_secs(3),
            telegram.call("answerCallbackQuery", payload),
        )
        .await;
    }
    Ok(())
}

fn next_offset(update: &Value) -> Result<i64> {
    update["update_id"]
        .as_i64()
        .and_then(|n| n.checked_add(1))
        .context("Telegram update_id 格式错误")
}

async fn process(gate: &Gate, tx: &Mailbox, update: &Value) -> Result<Option<Failure>> {
    let db = &gate.db;
    let scope = gate.scope.as_str();
    let admin = gate.admin;
    let next = next_offset(update)?;
    let msg = &update["message"];
    let mut mapping = None;
    let mut notice = None;
    if let Some(uid) = sender(msg) {
        // Gate before compose, including media and commands. Do not save the
        // original text/file, defer it, or ever route an unverified update.
        let (admission, settings) = gate
            .admit_message(
                uid,
                msg["date"].as_i64(),
                next - 1,
                fingerprint(msg),
                media(msg).is_some(),
            )
            .await?;
        if admission != Decision::Pass {
            let prompt = match admission {
                Decision::Challenge => Some(challenge(gate, uid, &settings)),
                Decision::Disabled => Some(text(uid, "管理员已关闭私聊，暂不接收消息。")),
                Decision::MediaDenied => Some(text(uid, "暂不接收媒体，请改发文字消息。")),
                Decision::Duplicate => Some(text(uid, "近期已收到相同消息，请勿重复发送。")),
                Decision::Unavailable => Some(text(uid, "访客验证尚未配置，暂时无法转发消息。")),
                Decision::SlowDown => Some(text(uid, "发送过于频繁，这条消息未转发。请稍后重试。")),
                Decision::Ignore => None,
                Decision::Pass => unreachable!(),
            };
            let key = scope.to_owned();
            db.run(move |conn| database::commit_update(conn, &key, next, None))
                .await?;
            if let Some(prompt) = prompt {
                let _ = bot::send(tx, prompt.method, prompt.body).await;
            }
            return Ok(None);
        }
        // Quoted message bodies and forward metadata are never used as addresses.
        let (destination, restricted) =
            match (uid == admin, msg["reply_to_message"]["message_id"].as_i64()) {
                (true, Some(mid)) => {
                    let key = scope.to_owned();
                    db.run(move |conn| {
                        let target = database::destination(conn, &key, mid)?;
                        let restricted = match target {
                            Some(id) => settings::restricted(conn, &key, id)?,
                            None => false,
                        };
                        Ok((target, restricted))
                    })
                    .await?
                }
                _ => (None, false),
            };
        let mut outbound = compose(msg, uid, admin, destination, &settings);
        if restricted && outbound.body["chat_id"] != uid {
            outbound = text(uid, "未发送。该访客已被拉黑或禁言，请先解除限制。");
        }
        let is_forward = outbound.route.is_some() || outbound.body["chat_id"] != uid;
        match bot::send(tx, outbound.method, outbound.body).await {
            Ok(result) => {
                if let Some(visitor) = outbound.route {
                    // Telegram may accept scheduled media with message_id=0.
                    // Never route that placeholder or resend an accepted copy.
                    if let Some(mid) = result["message_id"].as_i64().filter(|mid| *mid > 0) {
                        mapping = Some((mid, visitor));
                    } else {
                        notice = Some(text(
                            uid,
                            "消息已提交，但暂时无法关联回复。请补发一条文字消息，方便管理员回复。",
                        ));
                    }
                }
            }
            Err(e) if e.permanent() => {
                if is_forward {
                    notice = Some(text(
                        uid,
                        "未送达，可能是对方屏蔽了机器人或消息不支持转发。",
                    ));
                }
            }
            Err(e) => return Ok(Some(e)),
        }
    }
    let key = scope.to_owned();
    db.run(move |conn| database::commit_update(conn, &key, next, mapping))
        .await?;
    if let Some(notice) = notice {
        let _ = bot::send(tx, notice.method, notice.body).await;
    }
    Ok(None)
}

pub async fn poll(telegram: Telegram, tx: Mailbox, gate: Arc<Gate>) -> Result<()> {
    loop {
        let key = gate.scope.clone();
        let offset = gate
            .db
            .run(move |conn| database::offset(conn, &key))
            .await?;
        let updates = telegram
            .call(
                "getUpdates",
                json!({"offset":offset,"timeout":30,"limit":20,"allowed_updates":["message","callback_query"]}),
            )
            .await;
        match updates {
            Ok(batch) => {
                for update in batch.as_array().context("Telegram 轮询返回格式错误")? {
                    if !update["callback_query"].is_null() {
                        handle_callback(&gate, &telegram, update).await?;
                        continue;
                    }
                    if let Some(e) = process(&gate, &tx, update).await? {
                        eprintln!("私聊发送失败 ({}), 未确认当前更新", e.code);
                        sleep(Duration::from_secs(e.retry_after.unwrap_or(5))).await;
                        break;
                    }
                }
            }
            Err(e) => {
                if e.code == 409 {
                    eprintln!("Telegram 轮询冲突，请确认只有一个总控且未配置 Webhook");
                } else {
                    eprintln!("Telegram 长轮询失败 (状态码 {})", e.code);
                }
                sleep(Duration::from_secs(e.retry_after.unwrap_or(10))).await;
            }
        }
    }
}

#[cfg(test)]
mod moderation_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Db;
    #[tokio::test]
    async fn scheduled_media_commits_without_route_and_notifies_visitor() {
        use axum::{Json, Router, routing::post};
        use tokio::sync::mpsc;
        let (capture, mut notices) = mpsc::unbounded_channel();
        let app = Router::new()
            .route(
                "/copyMessage",
                post(|| async { Json(json!({"ok":true,"result":{"message_id":0}})) }),
            )
            .route(
                "/sendMessage",
                post(move |Json(body): Json<Value>| {
                    capture.send(body).unwrap();
                    async { Json(json!({"ok":true,"result":{"message_id":1}})) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tg = Telegram::mock(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let db = Db::new(database::open(std::path::Path::new(":memory:")).unwrap());
        let (tx, rx) = mpsc::channel(2);
        let worker = tokio::spawn(bot::deliver(db.clone(), tg, "42".into(), rx));
        let update = json!({"update_id":7,"message":{"from":{"id":101},"chat":{"id":101,"type":"private"},"message_id":11,"video":{}}});
        let gate = Gate::fixture(db.clone(), &[101]).await;
        let result = process(&gate, &tx, &update).await.unwrap();
        assert!(result.is_none());
        assert_eq!(notices.try_recv().unwrap()["chat_id"], 101);
        assert_eq!(db.run(|c| database::offset(c, "123-42")).await.unwrap(), 8);
        assert_eq!(
            db.run(|c| database::destination(c, "123-42", 0))
                .await
                .unwrap(),
            None
        );
        drop(tx);
        worker.await.unwrap().unwrap();
    }
    #[test]
    fn rejects_groups_spoofed_sender_and_bots() {
        assert!(sender(&json!({"from":{"id":5},"chat":{"id":5,"type":"group"}})).is_none());
        assert!(sender(&json!({"from":{"id":5},"chat":{"id":6,"type":"private"}})).is_none());
        assert!(
            sender(&json!({"from":{"id":5,"is_bot":true},"chat":{"id":5,"type":"private"}}))
                .is_none()
        );
    }
    #[test]
    fn only_private_relay_routes_are_addressable() {
        let msg = json!({"text":"hello","message_id":99,"reply_to_message":{"message_id":50,"text":"ID：777"}});
        let settings = Settings::default();
        assert_eq!(compose(&msg, 42, 42, None, &settings).body["chat_id"], 42);
        assert_eq!(
            compose(&msg, 42, 42, Some(123), &settings).body,
            json!({"chat_id":123,"from_chat_id":42,"message_id":99})
        );
        assert_eq!(
            compose(&msg, 222, 42, Some(123), &settings).route,
            Some(222)
        );
        for command in ["/logins", "/servers", "/status", "/help", "/id", "/start"] {
            let outgoing = compose(&json!({"text":command}), 222, 42, None, &settings);
            assert!(outgoing.route.is_none());
            assert_eq!(outgoing.body["chat_id"], 222);
        }
    }
    #[test]
    fn media_relay_has_numeric_visitor_label() {
        for kind in ["photo", "voice", "video", "audio", "document", "animation"] {
            let msg = json!({kind:{},"caption":"ok","message_id":12});
            let outgoing = compose(&msg, 202, 42, None, &Settings::default());
            assert_eq!(outgoing.route, Some(202));
            assert_eq!(outgoing.method, "copyMessage");
            assert!(outgoing.body["caption"].as_str().unwrap().contains("202"));
        }
    }
}
