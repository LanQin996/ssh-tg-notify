//! Extra destinations are operator-provisioned, never arbitrary URLs received over HTTP.
use crate::{database::Db, settings::Settings};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;
use ssh_tg_common::{http_client, now, read_json, timestamp};
use std::{path::Path, sync::OnceLock, time::Duration};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Targets {
    webhook: String,
    bark: String,
    resend_key: String,
    email_from: String,
    email_to: String,
}
fn targets() -> &'static Targets {
    static TARGETS: OnceLock<Targets> = OnceLock::new();
    TARGETS.get_or_init(|| {
        let file = Path::new("/etc/ssh-tg/channels.json");
        if !file.exists() {
            return Targets::default();
        }
        read_json(file).unwrap_or_else(|_| {
            eprintln!("channels.json 无效，扩展通知暂停");
            Targets::default()
        })
    })
}
fn url_ok(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
    })
}

pub fn available() -> Vec<&'static str> {
    let t = targets();
    let mut names = vec![];
    if url_ok(&t.webhook) {
        names.push("Webhook");
    }
    if url_ok(&t.bark) {
        names.push("Bark");
    }
    if !t.resend_key.is_empty() && !t.email_to.is_empty() && !t.email_from.is_empty() {
        names.push("Email");
    }
    names
}
pub fn configure(c: &Connection, s: &Settings) -> Result<()> {
    let t = targets();
    c.execute(
        "UPDATE runtime_flags SET offline=?,recovery=?",
        params![s.offline_alerts, s.recovery_alerts],
    )?;
    c.execute("DELETE FROM active_channels", [])?;
    for name in available() {
        if s.channels.iter().any(|n| n == name) {
            let address = match name {
                "Webhook" => &t.webhook,
                "Bark" => &t.bark,
                _ => &t.email_to,
            };
            let fingerprint = ssh_tg_common::sha256(address);
            // A new recipient must not inherit messages from the previous one.
            c.execute(
                "DELETE FROM channel_queue WHERE channel=?1 AND NOT EXISTS(
                SELECT 1 FROM channel_targets WHERE channel=?1 AND destination=?2)",
                params![name, fingerprint],
            )?;
            c.execute(
                "INSERT OR REPLACE INTO channel_targets VALUES(?,?)",
                params![name, fingerprint],
            )?;
            c.execute("INSERT INTO active_channels VALUES(?)", [name])?;
        }
    }
    c.execute(
        "DELETE FROM channel_queue WHERE channel NOT IN (SELECT channel FROM active_channels)",
        [],
    )?;
    Ok(())
}
fn request(
    client: &reqwest::Client,
    t: &Targets,
    name: &str,
    kind: &str,
    at: i64,
    body: &str,
) -> Option<reqwest::RequestBuilder> {
    let title = format!("SSH · {kind}");
    let text = format!("{body} · {}", timestamp(at, 28800));
    let request = match name {
        "Webhook" => client
            .post(&t.webhook)
            .json(&json!({"title":title,"text":text,"event":kind,"timestamp":at})),
        "Bark" => client
            .post(&t.bark)
            .json(&json!({"title":title,"body":text})),
        "Email" => client
            .post("https://api.resend.com/emails")
            .bearer_auth(&t.resend_key)
            .json(&json!({"from":t.email_from,"to":[t.email_to],"subject":title,"text":text})),
        _ => return None,
    };
    Some(request)
}
async fn send(client: &reqwest::Client, name: &str, kind: &str, at: i64, body: &str) -> u16 {
    let Some(request) = request(client, targets(), name, kind, at, body) else {
        return 400;
    };
    let Ok(response) = request.send().await else {
        return 0;
    };
    let status = response.status().as_u16();
    if name == "Bark"
        && (200..300).contains(&status)
        && !response
            .json::<serde_json::Value>()
            .await
            .is_ok_and(|v| v["code"] == 200)
    {
        return 502;
    }
    status
}
pub async fn test(channel: &str) -> Result<u16> {
    let client = http_client()?;
    Ok(send(&client, channel, "测试", now(), "SSH-TG 通知渠道测试").await)
}

pub async fn worker(db: Db, channel: &'static str) -> Result<()> {
    let client = http_client()?;
    loop {
        let item = db.run(move |c| {
            let row = c.query_row(
                "SELECT seq,node,kind,at,body,attempts,
                    (SELECT count(*) FROM login_notes WHERE leader=q.login_seq) FROM channel_queue q
                 WHERE channel=? AND due<=? AND NOT EXISTS(
                    SELECT 1 FROM channel_queue older WHERE older.channel=q.channel
                    AND older.node=q.node AND older.seq<q.seq AND older.kind<>'登录' AND q.kind<>'登录')
                 ORDER BY seq LIMIT 1",
                params![channel,now()],
                |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,
                        r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,u32>(5)?,r.get::<_,i64>(6)?))
            ).optional()?;
            Ok(row)
        }).await?;
        let Some((seq, node, kind, at, mut body, attempts, extra)) = item else {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        };
        if extra > 0 {
            body.push_str(&format!(" · 同源登录共 {} 次", extra + 1));
        }
        let code = send(&client, channel, &kind, at, &body).await;
        let retry = (!(200..300).contains(&code)).then_some(5u64 << attempts.min(7));
        db.run(move |c| {
            let tx = c.transaction()?;
            if let Some(delay) = retry {
                tx.execute(
                    "UPDATE channel_queue SET attempts=attempts+1,due=? WHERE seq=?",
                    params![now() + delay as i64, seq],
                )?;
            } else {
                tx.execute("DELETE FROM channel_queue WHERE seq=?", [seq])?;
            }
            crate::control::history(
                &tx,
                channel,
                &kind,
                code,
                retry,
                Some(node),
                Some((seq.to_string(), attempts + 1)),
            )?;
            tx.commit()?;
            Ok(())
        })
        .await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_independent_https_destinations_without_cross_channel_credentials() -> Result<()> {
        let t = Targets {
            webhook: "https://example.org/events".into(),
            bark: "https://bark.example.org/device".into(),
            resend_key: "test-only".into(),
            email_from: "hub@example.org".into(),
            email_to: "owner@example.org".into(),
        };
        assert!(!url_ok("http://example.org"));
        let client = http_client()?;
        for (name, field) in [("Webhook", "text"), ("Bark", "body"), ("Email", "text")] {
            let req = request(&client, &t, name, "登录", 1, "sample")
                .unwrap()
                .build()?;
            assert_eq!(req.headers().contains_key("authorization"), name == "Email");
            let data: serde_json::Value =
                serde_json::from_slice(req.body().unwrap().as_bytes().unwrap())?;
            assert!(data[field].as_str().unwrap().contains("sample"));
            assert!(!data.to_string().contains("test-only"));
        }
        Ok(())
    }
}
