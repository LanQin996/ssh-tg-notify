//! Presentation is independent of the per-message reply mapping. Only a confirmed
//! delivery may replace the previous visitor's control or advance the compact run.
use super::*;
use crate::settings::Display;
use rusqlite::{Connection, OptionalExtension, params};
use ssh_tg_common::RETENTION;

#[derive(Default)]
pub(super) struct Card {
    pub compact: bool,
    pub url: Option<String>,
    launch: Option<String>,
    pub previous: Option<i64>,
}

pub(super) fn prepare(
    c: &Connection,
    scope: &str,
    uid: i64,
    display: &Display,
    at: i64,
) -> Result<Card> {
    let prior = c
        .query_row(
            "SELECT v.mid,v.launch,v.keyboard FROM visitor_cards v JOIN routes r USING(scope,mid,visitor)
         WHERE v.scope=? AND v.visitor=? AND r.created>=?",
            params![scope, uid, at - RETENTION],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?,r.get::<_,bool>(2)?)),
        )
        .optional()?;
    let mut card = Card::default();
    if let Some((mid, _, true)) = &prior {
        card.previous = Some(*mid);
    }
    if display.mini_app {
        let bot: Option<String> =
            c.query_row("SELECT username FROM console WHERE id=1", [], |r| r.get(0))?;
        if let Some(bot) = bot.filter(|s| {
            !s.is_empty()
                && s.len() <= 32
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            let key = match &prior {
                Some((_, Some(key), _)) => key.clone(),
                _ => crate::panel::random_hex()?,
            };
            card.url = Some(format!(
                "https://t.me/{bot}/{}?startapp={key}&mode=compact",
                display.short_name
            ));
            card.launch = Some(key);
        }
    }
    if display.smart
        && let Some((mid, launch, _)) = prior
        && card.launch == launch
    {
        // Telegram's private chat message IDs give deterministic ordering even
        // when two visitors are forwarded in the same second.
        card.compact=c.query_row(
            "SELECT mid=? AND created BETWEEN ? AND ? FROM routes WHERE scope=? ORDER BY mid DESC LIMIT 1",
            params![mid,at-display.minutes*60,at,scope],|r|r.get(0))?;
    }
    Ok(card)
}

pub(super) fn commit(
    c: &mut Connection,
    scope: &str,
    next: i64,
    route: (i64, i64),
    card: Card,
    identity: Identity,
) -> Result<()> {
    let (mid, uid) = route;
    let tx = c.transaction()?;
    database::record_update(&tx, scope, next, Some(route))?;
    let (name, handle) = if card.launch.is_some() {
        (identity.name, identity.handle)
    } else {
        (None, None)
    };
    tx.execute(
        "INSERT INTO visitor_cards(scope,visitor,mid,launch,nickname,username,keyboard) VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(scope,visitor) DO UPDATE SET mid=excluded.mid,launch=excluded.launch,
        nickname=excluded.nickname,username=excluded.username,keyboard=excluded.keyboard",
        params![scope, uid, mid, card.launch, name, handle,card.url.is_none()],
    )?;
    tx.commit()?;
    Ok(())
}

pub(super) struct Identity {
    name: Option<String>,
    handle: Option<String>,
}
impl Identity {
    pub fn read(msg: &Value) -> Self {
        let field = |key: &str| {
            [&msg["from"], &msg["chat"]]
                .into_iter()
                .filter_map(|user| user[key].as_str().map(str::trim))
                .find(|v| !v.is_empty())
        };
        let handle = field("username")
            .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .map(str::to_owned);
        let raw = [field("first_name"), field("last_name")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let name = raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .filter(|c| {
                !c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
            .take(96)
            .collect::<String>();
        Self {
            name: (!name.trim().is_empty()).then_some(name),
            handle,
        }
    }
    pub fn label(&self, uid: i64, d: &Display, card: &Card) -> (String, Value) {
        let mut links = Vec::new();
        let mut header = String::from("👤 ");
        let mut link = |header: &mut String, value: &str, url: &str| {
            links.push(
                json!({"type":"text_link","offset":header.encode_utf16().count(),
                "length":value.encode_utf16().count(),"url":url}),
            );
            header.push_str(value);
        };
        let profile = format!("tg://user?id={uid}");
        let mut named = false;
        if d.nickname
            && let Some(name) = &self.name
        {
            link(&mut header, name, &profile);
            named = true;
        }
        if d.username
            && (!card.compact || !named)
            && let Some(handle) = &self.handle
        {
            if named {
                header.push_str(" · ");
            }
            link(
                &mut header,
                &format!("@{handle}"),
                &format!("https://t.me/{handle}"),
            );
            named = true;
        }
        if d.tgid && (!card.compact || !named) {
            if named {
                header.push_str("\n🆔 ");
            }
            let id = uid.to_string();
            if let Some(url) = &card.url {
                link(&mut header, &id, url);
            } else {
                header.push_str(&id);
            }
        } else if let Some(url) = &card.url {
            header.push_str(if named { " · " } else { "访客 · " });
            link(&mut header, "管理", url);
        } else if !named {
            header.push_str("访客");
        }
        if !card.compact && d.reply_hint {
            header.push_str("\n↩️ 长按或右键此消息，选择「回复」即可转达。");
        }
        header.push_str(if card.compact {
            "\n"
        } else {
            "\n━━━━━━━━━━━━\n"
        });
        (header, Value::Array(links))
    }
}

pub(super) fn folded() -> Value {
    json!({"inline_keyboard":[[{"text":"⚙️ 管理访客","callback_data":"manage"}]]})
}

// A /manage fallback on a Mini App message should disappear again when closed.
pub(super) async fn close(gate: &Gate, mid: i64) -> Result<Value> {
    let scope = gate.scope.clone();
    gate.db.run(move|c|{
        let mini=c.execute("UPDATE visitor_cards SET keyboard=0 WHERE scope=? AND mid=? AND launch IS NOT NULL",params![scope,mid])?;
        Ok(if mini>0 {json!({"inline_keyboard":[]})} else {folded()})
    }).await
}

pub(super) fn latest(c: &Connection, scope: &str, visitor: i64) -> Result<Option<i64>> {
    let mid=c.query_row(
        "SELECT mid FROM routes WHERE scope=? AND visitor=? AND created>=? ORDER BY mid DESC LIMIT 1",
        params![scope,visitor,now()-RETENTION],|r|r.get::<_,i64>(0)
    ).optional()?;
    if let Some(mid) = mid {
        c.execute(
            "UPDATE visitor_cards SET keyboard=1 WHERE scope=? AND visitor=? AND mid=?",
            params![scope, visitor, mid],
        )?;
    }
    Ok(mid)
}

pub(super) fn markup(admin: i64, mid: i64, keyboard: Value) -> Value {
    json!({"chat_id":admin,"message_id":mid,"reply_markup":keyboard})
}
