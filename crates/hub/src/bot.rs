use crate::{
    config::Config,
    database::{self, Db},
    presence,
};
use anyhow::{Result, anyhow, ensure};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use ssh_tg_common::http_client;
use std::time::Duration;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::sleep,
};

#[derive(Clone)]
pub struct Telegram {
    client: reqwest::Client,
    base: String,
}

#[derive(Debug)]
pub struct Failure {
    pub code: u16,
    pub retry_after: Option<u64>,
}

impl Failure {
    pub fn permanent(&self) -> bool {
        matches!(self.code, 400 | 403)
    }
    fn transport() -> Self {
        Self {
            code: 0,
            retry_after: None,
        }
    }
}

impl Telegram {
    pub fn new(cfg: &Config) -> Result<Self> {
        Ok(Self {
            client: http_client()?,
            base: format!("https://api.telegram.org/bot{}", cfg.bot_token),
        })
    }

    #[cfg(test)]
    pub fn mock(base: String) -> Self {
        Self {
            client: http_client().unwrap(),
            base,
        }
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, Failure> {
        // reqwest errors may include the token-bearing URL: expose only numeric status.
        let timeout = if method == "getUpdates" { 40 } else { 12 };
        let response = self
            .client
            .post(format!("{}/{method}", self.base))
            .json(&params)
            .timeout(Duration::from_secs(timeout))
            .send()
            .await
            .map_err(|_| Failure::transport())?;
        let status = response.status();
        let mut body = response.json::<Value>().await.unwrap_or_default();
        if status.is_success() && body["ok"] == true && !body["result"].is_null() {
            return Ok(body["result"].take());
        }
        let code = body["error_code"]
            .as_u64()
            .and_then(|c| u16::try_from(c).ok())
            .unwrap_or(status.as_u16());
        let retry_after = (code == 429).then(|| {
            body["parameters"]["retry_after"]
                .as_u64()
                .unwrap_or(5)
                .clamp(1, 86400)
        });
        Err(Failure { code, retry_after })
    }

    pub async fn check(&self, cfg: &Config) -> Result<()> {
        let webhook = self
            .call("getWebhookInfo", json!({}))
            .await
            .map_err(|e| anyhow!("Telegram 检查失败，状态码 {}", e.code))?;
        ensure!(
            webhook["url"].as_str() == Some(""),
            "机器人已配置 Webhook，不会自动覆盖。请改用空闲机器人。"
        );
        self.call("sendMessage",json!({"chat_id":cfg.chat_id,"text":format!("SSH 登录通知测试\n服务器：{}",cfg.server_name)}))
            .await.map_err(|e|anyhow!("SSH 通知测试失败，状态码 {}",e.code))?;
        if cfg.admin_id.to_string() != cfg.chat_id {
            self.call(
                "sendMessage",
                json!({"chat_id":cfg.admin_id,"text":"私聊总控测试：管理员请直接回复访客消息。"}),
            )
            .await
            .map_err(|e| anyhow!("管理员私聊测试失败，状态码 {}，请先发送 /start", e.code))?;
        }
        Ok(())
    }
}

pub struct Job {
    method: &'static str,
    payload: Value,
    done: oneshot::Sender<Result<Value, Failure>>,
}

pub type Mailbox = mpsc::Sender<Job>;

pub async fn send(tx: &Mailbox, method: &'static str, payload: Value) -> Result<Value, Failure> {
    let (done, rx) = oneshot::channel();
    tx.send(Job {
        method,
        payload,
        done,
    })
    .await
    .map_err(|_| Failure::transport())?;
    rx.await.map_err(|_| Failure::transport())?
}

async fn deliver_private(telegram: &Telegram, job: Job) {
    let result = telegram.call(job.method, job.payload).await;
    let delay = result.as_ref().err().and_then(|e| e.retry_after);
    let _ = job.done.send(result);
    if let Some(secs) = delay {
        sleep(Duration::from_secs(secs)).await;
    }
}

const SSH_BURST: usize = 8;

#[derive(Clone, Copy)]
enum Source {
    Login,
    Presence,
}

fn next_alert(
    conn: &mut rusqlite::Connection,
    prefer_presence: bool,
) -> Result<Option<(Source, database::Pending)>> {
    if crate::routing::active(conn)? {
        return Ok(None);
    }
    // A presence settings error must never prevent delivery of login events.
    if !prefer_presence && let Some(item) = database::next_pending(conn)? {
        return Ok(Some((Source::Login, item)));
    }
    if let Ok(Some(item)) = presence::next_pending(conn) {
        return Ok(Some((Source::Presence, item)));
    }
    if prefer_presence && let Some(item) = database::next_pending(conn)? {
        return Ok(Some((Source::Login, item)));
    }
    Ok(None)
}

async fn dispatch_private(worker: &mut JoinSet<()>, telegram: &Telegram, job: Job) {
    let client = telegram.clone();
    worker.spawn(async move { deliver_private(&client, job).await });
    // Usually the request completes immediately. A stalled private send or its
    // 429 backoff must not block the durable login and presence outboxes.
    tokio::select! {
        _=worker.join_next()=>(),
        _=sleep(Duration::from_millis(250))=>(),
    }
}

/// Prefer login alerts, but give presence and private messages bounded turns.
pub async fn deliver(
    db: Db,
    telegram: Telegram,
    chat: String,
    mut inbox: mpsc::Receiver<Job>,
) -> Result<()> {
    let mut consecutive = 0;
    let mut private = JoinSet::new();
    loop {
        while private.try_join_next().is_some() {}
        if consecutive >= SSH_BURST {
            consecutive = 0;
            if private.is_empty()
                && let Ok(job) = inbox.try_recv()
            {
                dispatch_private(&mut private, &telegram, job).await;
            }
        }
        if let Some((source, item)) = db.run(move |c| next_alert(c, consecutive % 4 == 3)).await? {
            consecutive += 1;
            let result = telegram
                .call("sendMessage", json!({"chat_id":chat,"text":item.message}))
                .await;
            let mut throttle = None;
            let code = result.as_ref().err().map_or(200, |e| e.code);
            let retry = match result {
                Ok(_) => None,
                Err(error) => {
                    eprintln!("通知待重试，Telegram 状态码 {}", error.code);
                    throttle = error.retry_after;
                    Some(throttle.unwrap_or_else(|| (1u64 << item.attempts.min(8)).max(2)))
                }
            };
            db.run(move |c| {
                let tx = c.transaction()?;
                let (table, kind) = match source {
                    Source::Login => ("logins", "登录"),
                    Source::Presence => ("presence_outbox", "上下线"),
                };
                let node = tx
                    .query_row(
                        &format!("SELECT node FROM {table} WHERE seq=?"),
                        [item.seq],
                        |r| r.get::<_, i64>(0),
                    )
                    .ok();
                match source {
                    Source::Login => database::record_delivery(&tx, item.seq, retry)?,
                    Source::Presence => presence::record_delivery(&tx, item.seq, retry)?,
                }
                crate::control::track(&tx, "send", code)?;
                let key = match source {
                    Source::Login => tx
                        .query_row("SELECT event_id FROM logins WHERE seq=?", [item.seq], |r| {
                            r.get::<_, String>(0)
                        })
                        .optional()?,
                    Source::Presence => Some(item.seq.to_string()),
                };
                crate::control::history(
                    &tx,
                    "Telegram",
                    kind,
                    code,
                    retry,
                    node,
                    key.map(|v| (v, item.attempts + 1)),
                )?;
                tx.commit()?;
                Ok(())
            })
            .await?;
            if let Some(seconds) = throttle {
                sleep(Duration::from_secs(seconds)).await;
            }
            continue;
        }
        consecutive = 0;
        tokio::select! {
            biased;
            _ = db.ready.notified() => (),
            _ = private.join_next(), if !private.is_empty() => (),
            job = inbox.recv(), if private.is_empty() => {
                let Some(job) = job else {return Ok(())};
                dispatch_private(&mut private,&telegram,job).await;
            }
            _ = sleep(Duration::from_secs(2)) => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use std::path::Path;

    #[tokio::test]
    async fn waiting_chat_gets_a_turn_during_ssh_backlog() {
        let conn = database::open(Path::new(":memory:")).unwrap();
        conn.execute("INSERT INTO nodes(id,name) VALUES(1,'test')", [])
            .unwrap();
        for id in 1..=SSH_BURST + 1 {
            conn.execute(
                "INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method)
                VALUES(1,?,unixepoch(),0,'alice','::1',22,'publickey')",
                [id as i64],
            )
            .unwrap();
        }
        let (capture, mut observed) = mpsc::unbounded_channel();
        let app = Router::new().route(
            "/sendMessage",
            post(move |Json(body): Json<Value>| {
                capture.send(body["chat_id"].clone()).unwrap();
                async { Json(json!({"ok":true,"result":{"message_id":1}})) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let telegram = Telegram::mock(format!("http://{}", listener.local_addr().unwrap()));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let (tx, rx) = mpsc::channel(1);
        let (done, reply) = oneshot::channel();
        tx.try_send(Job {
            method: "sendMessage",
            payload: json!({"chat_id":101,"text":"hello"}),
            done,
        })
        .unwrap();
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            deliver(Db::new(conn), telegram, "42".into(), rx),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(reply.await.unwrap().is_ok());
        for _ in 0..SSH_BURST {
            assert_eq!(observed.try_recv().unwrap(), "42");
        }
        assert_eq!(observed.try_recv().unwrap(), 101);
        assert_eq!(observed.try_recv().unwrap(), "42");
    }
}
