//! Keep the Telegram chat in sync even while getUpdates is long-polling.
//! Only retain bot message IDs; expiry, replacement and moderation cascade from visitor_access.
use super::*;
use rusqlite::{OptionalExtension, params};

pub(super) async fn remember(gate: &Gate, uid: i64, mid: i64) -> Result<()> {
    let scope = gate.scope.clone();
    gate.db
        .run(move |c| {
            c.execute(
                "INSERT OR IGNORE INTO visitor_prompts(scope,visitor,mid)
            SELECT scope,visitor,? FROM visitor_access WHERE scope=? AND visitor=? AND expires>?",
                params![mid, scope, uid, now()],
            )?;
            Ok(())
        })
        .await?;
    // The visitor may have completed the challenge just before sendMessage returned.
    gate.feedback.notify_one();
    Ok(())
}

pub(super) async fn first_delivery(gate: &Gate, uid: i64) -> Result<bool> {
    let scope = gate.scope.clone();
    gate.db
        .run(move |c| {
            let changed = c.execute(
                "UPDATE visitor_prompts SET acknowledged=1
                 WHERE scope=? AND visitor=? AND acknowledged=0",
                params![scope, uid],
            )?;
            Ok(changed > 0)
        })
        .await
}

struct Prompt {
    uid: i64,
    mid: i64,
    expires: i64,
    attempts: i64,
    media: bool,
}
async fn pending(gate: &Gate) -> Result<Option<Prompt>> {
    let scope = gate.scope.clone();
    gate.db
        .run(move |c| {
            let prefs = settings::load(c)?;
            if !prefs.chat_enabled {
                return Ok(None);
            }
            let row = c
                .query_row(
                    "SELECT p.visitor,p.mid,a.expires,p.attempts FROM visitor_prompts p
             JOIN visitor_access a USING(scope,visitor)
             WHERE p.scope=?1 AND p.due<=?2 AND a.expires>?2 AND a.verified>0
               AND a.verified>=?2-600 ORDER BY p.due,p.mid DESC LIMIT 1",
                    params![scope, now()],
                    |r| {
                        Ok(Prompt {
                            uid: r.get(0)?,
                            mid: r.get(1)?,
                            expires: r.get(2)?,
                            attempts: r.get(3)?,
                            media: prefs.allow_media,
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
}

pub(super) async fn run(gate: &Gate, tx: &Mailbox) -> Result<()> {
    loop {
        let Some(prompt) = pending(gate).await? else {
            tokio::select! {
                _=gate.feedback.notified()=>(),
                _=sleep(Duration::from_secs(10))=>(),
            }
            continue;
        };
        let Prompt {
            uid,
            mid,
            expires,
            attempts,
            media,
        } = prompt;
        let message = format!(
            "✅ 验证已通过\n有效至 {}（北京时间）\n\n{}\n验证前的消息没有转发，请重新发送。管理员的回复会出现在这里。\n\n/help 查看说明 · /id 查看自己的 ID",
            timestamp(expires, 28800).trim_end_matches(" +08:00"),
            how_to_send(media)
        );
        let mut edit = text(uid, &message).body;
        edit["message_id"] = json!(mid);
        edit["reply_markup"] = json!({"inline_keyboard":[]});
        let result = bot::send(tx, "editMessageText", edit).await;
        let due = match result {
            Err(e) if e.code == 400 && attempts == 0 => {
                // The original may have been deleted. Do not resend on ambiguous retries.
                let _ = bot::send(tx, "sendMessage", text(uid, &message).body).await;
                None
            }
            Err(e) if !e.permanent() && attempts < 3 => {
                Some(now() + e.retry_after.unwrap_or(10) as i64)
            }
            _ => None,
        };
        let scope = gate.scope.clone();
        gate.db
            .run(move |c| {
                c.execute(
                    "UPDATE visitor_prompts SET due=?,attempts=attempts+1
                 WHERE scope=? AND visitor=? AND mid=?",
                    params![due, scope, uid, mid],
                )?;
                Ok(())
            })
            .await?;
    }
}
