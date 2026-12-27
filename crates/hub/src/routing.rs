//! Opt-in forum delivery. The original durable outboxes remain the authority:
//! changing node permissions, pausing or revoking an app cancels pending work.
use crate::{apps, bot::Telegram, config::Config, control, database::Db};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ssh_tg_common::{DAY, now, sha256, timestamp};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

#[cfg(test)]
mod tests;
mod worker;

const KINDS: [(&str, &str); 9] = [
    ("login", "普通 SSH 登录"),
    ("risk", "异常 SSH 登录"),
    ("offline", "分机离线"),
    ("recovery", "分机恢复"),
    ("deployed", "证书部署成功"),
    ("failure", "证书异常"),
    ("expiry", "证书即将到期"),
    ("component", "证书组件状态"),
    ("domain", "域名注册到期"),
];

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch(include_str!("routing/schema.sql"))?;
    Ok(())
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    mode: String,
    topic: i32,
    silent: bool,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub group: String,
    window: i64,
    offset: i32,
    minute: i64,
    report: bool,
    report_topic: i32,
    report_silent: bool,
    rules: BTreeMap<String, Rule>,
}

impl Policy {
    pub fn valid(&self, cfg: &Config) -> bool {
        cfg.telegram_enabled()
            && self.group == cfg.chat_id
            && (!self.enabled || self.group.parse::<i64>().is_ok_and(|v| v < 0))
            && (10..=3600).contains(&self.window)
            && (-720..=840).contains(&self.offset)
            && self.offset % 15 == 0
            && (0..1440).contains(&self.minute)
            && self.report_topic >= 0
            && self.rules.len() == KINDS.len()
            && KINDS.iter().all(|(key, _)| {
                self.rules.get(*key).is_some_and(|r| {
                    r.topic >= 0
                        && (matches!(r.mode.as_str(), "instant" | "batch" | "record" | "off")
                            || (self.report && r.mode == "daily"))
                })
            })
    }
    fn next(&self, at: i64) -> i64 {
        let shift = i64::from(self.offset) * 60 - self.minute * 60;
        ((at + shift).div_euclid(DAY) + 1) * DAY - shift
    }
    pub async fn test(&self, bot: &Telegram) -> Result<()> {
        ensure!(self.enabled, "请先开启消息路由");
        let mut topics: BTreeSet<i32> = self
            .rules
            .values()
            .filter(|r| matches!(r.mode.as_str(), "instant" | "batch"))
            .map(|r| r.topic)
            .collect();
        if self.report {
            topics.insert(self.report_topic);
        }
        for (i, topic) in topics.into_iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let request = payload(
                &self.group,
                topic,
                true,
                "蓝钦运维 · 消息路由测试（未包含业务数据）",
            );
            let sent = bot.call("sendMessage", request).await.map_err(|e| {
                anyhow::anyhow!(
                    "话题 {topic} 测试失败（{}），请检查群组、话题 ID 和发言权限",
                    e.code
                )
            })?;
            ensure!(
                sent["chat"]["id"].as_i64() == self.group.parse().ok()
                    && (topic == 0 || sent["message_thread_id"] == topic),
                "话题 {topic} 投递目标不符"
            );
        }
        Ok(())
    }
}
fn payload(chat: &str, topic: i32, silent: bool, text: &str) -> Value {
    let mut body = json!({"chat_id":chat,"text":text,"disable_notification":silent,"disable_web_page_preview":true});
    if topic > 0 {
        body["message_thread_id"] = json!(topic);
    }
    body
}
fn target(cfg: &Config) -> String {
    sha256(format!("{}:{}", cfg.scope(), cfg.chat_id))
}
pub fn same_target(c: &Connection, cfg: &Config) -> Result<bool> {
    Ok(c.query_row(
        "SELECT target=? FROM tg_policy WHERE id=1",
        [target(cfg)],
        |r| r.get(0),
    )?)
}
pub fn active(c: &Connection) -> Result<bool> {
    Ok(c.query_row(
        "SELECT body IS NOT NULL FROM tg_policy WHERE id=1",
        [],
        |r| r.get(0),
    )?)
}
pub fn accept_domains(c: &Connection) -> Result<bool> {
    Ok(c.prepare_cached("SELECT 1 FROM tg_plan WHERE kind='domain' AND mode<>'off' AND (SELECT tg FROM runtime_flags)=1")?.exists([])?)
}
pub fn clear(c: &Connection) -> Result<()> {
    c.execute_batch("UPDATE tg_policy SET body=NULL,target='',generation=generation+1,deadline=0,retry=0; DELETE FROM tg_plan; DELETE FROM tg_domains;")?;
    Ok(())
}
pub fn status(c: &Connection, cfg: &Config) -> Result<Value> {
    let (generation, body): (i64, Option<String>) =
        c.query_row("SELECT generation,body FROM tg_policy", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let config = body
        .as_deref()
        .map(serde_json::from_str::<Policy>)
        .transpose()?;
    let mut counts = BTreeMap::new();
    let mut q = c.prepare("SELECT kind,amount FROM tg_plan WHERE mode='record'")?;
    for item in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))? {
        let (k, v) = item?;
        counts.insert(k, v);
    }
    Ok(json!({"generation":generation,"config":config,"recorded":counts,"group":cfg.chat_id}))
}
pub fn save(c: &mut Connection, cfg: &Config, policy: Policy, expected: i64) -> Result<()> {
    ensure!(policy.valid(cfg), "invalid settings");
    let tx = c.transaction()?;
    ensure!(
        tx.prepare(
            "SELECT 1 FROM tg_policy WHERE generation=? AND (SELECT tg FROM runtime_flags)=1"
        )?
        .exists([expected])?,
        "settings changed"
    );
    // Never redirect an existing job or a previous report to a new topic.
    tx.execute_batch("UPDATE logins SET sent=0 WHERE sent IS NULL;DELETE FROM presence_outbox;
        UPDATE cert_queue SET sent=1 WHERE sent=0; UPDATE tg_domains SET sent=1 WHERE sent=0;
        DELETE FROM tg_plan; UPDATE tg_policy SET generation=generation+1,body=NULL,retry=0,deadline=0,target='';")?;
    if policy.enabled {
        tx.execute(
            "UPDATE tg_policy SET body=?,target=?,deadline=?",
            params![
                serde_json::to_string(&policy)?,
                target(cfg),
                policy.next(now())
            ],
        )?;
        for (k, r) in &policy.rules {
            tx.execute(
                "INSERT INTO tg_plan(kind,mode) VALUES(?,?)",
                params![k, r.mode],
            )?;
        }
    }
    control::audit(
        &tx,
        if policy.enabled {
            "启用或修改 Telegram 消息路由"
        } else {
            "关闭 Telegram 消息路由"
        },
        None,
    )?;
    tx.commit()?;
    Ok(())
}

// Registration milestones are application-level alerts, not fabricated SSH nodes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainBatch {
    domains: Vec<Milestone>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Milestone {
    site: String,
    expires: i64,
    stage: u8,
}
impl DomainBatch {
    pub fn store(self, c: &mut Connection, app: String) -> Result<Value> {
        let tx = c.transaction()?;
        ensure!(
            accept_domains(&tx)? && (1..=20).contains(&self.domains.len()),
            "domain alerts disabled"
        );
        let at = now();
        for m in self.domains {
            ensure!(
                apps::valid_site(&m.site)
                    && !m.site.starts_with("*.")
                    && m.expires.rem_euclid(DAY) == 0
                    && (at - 31 * DAY..=at + 31 * DAY).contains(&m.expires),
                "registration"
            );
            let remaining = m.expires + DAY - at;
            let stage = if remaining <= 0 {
                0
            } else if remaining <= 7 * DAY {
                7
            } else {
                30
            };
            ensure!(stage == m.stage && remaining <= 30 * DAY + 300, "milestone");
            let id = sha256(format!("{app}:{}:{}:{}", m.site, m.expires, m.stage));
            tx.execute("INSERT OR IGNORE INTO tg_domains(id,app,site,expires,stage,created) VALUES(?,?,?,?,?,?)",params![id,app,m.site,m.expires,m.stage,at])?;
        }
        tx.commit()?;
        Ok(json!({}))
    }
}

pub async fn deliver(db: Db, bot: Telegram, group: String) -> Result<()> {
    loop {
        let chat = group.clone();
        let job = db.run(move |c| worker::next(c, &chat, now())).await?;
        let mut delay = 2;
        if let Some(job) = job {
            // Pace the entire group, not each topic separately.
            delay = 3;
            let res = bot.call("sendMessage", job.body.clone()).await;
            let code = res.as_ref().err().map_or(200, |e| e.code);
            let retry = res.err().map(|e| {
                e.retry_after
                    .unwrap_or(if e.permanent() { 1800 } else { 60 })
            });
            if code == 429 {
                delay = retry.unwrap_or(5);
            }
            db.run(move |c| worker::finish(c, job, code, retry, now()))
                .await?;
        }
        tokio::time::sleep(Duration::from_secs(delay)).await;
    }
}
