//! Delivery history contains no payloads or destinations. A manual retry can
//! only move an existing, still-current failed attempt forward, never replay it.
use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};
use ssh_tg_common::{DAY, now};
use std::collections::BTreeSet;

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS delivery_time ON delivery_history(at,channel);
        CREATE TABLE IF NOT EXISTS delivery_attempt(
            history INTEGER PRIMARY KEY REFERENCES delivery_history(seq) ON DELETE CASCADE,
            attempt INTEGER NOT NULL, item TEXT);",
    )?;
    if !db
        .prepare("SELECT 1 FROM pragma_table_info('cert_queue') WHERE name='attempts'")?
        .exists([])?
    {
        db.execute_batch("ALTER TABLE cert_queue ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;")?;
    }
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filter {
    pub channel: Option<String>,
    pub kind: Option<String>,
    pub node: Option<i64>,
    pub failed: Option<bool>,
    pub page: Option<u32>,
}

impl Filter {
    pub fn valid(&self) -> bool {
        self.channel
            .as_deref()
            .is_none_or(|s| matches!(s, "Telegram" | "Bark" | "Webhook" | "Email"))
            && self.kind.as_deref().is_none_or(|s| {
                matches!(
                    s,
                    "登录" | "上下线" | "离线" | "恢复" | "证书" | "域名" | "日报" | "测试"
                )
            })
            && self.node.is_none_or(|n| n > 0)
            && self.page != Some(0)
    }
}

struct Job {
    channel: String,
    kind: String,
    node: i64,
    item: String,
    attempt: u32,
}

impl Job {
    fn live(&self, c: &Connection, expedite: bool) -> Result<bool> {
        // All SQL fragments are fixed, not supplied by the panel. Re-check
        // node, attempt, delivery state and retention at the time of mutation.
        let (table, selector) = match (self.channel.as_str(), self.kind.as_str()) {
            ("Telegram", "登录") => (
                "logins",
                "event_id=?1 AND sent IS NULL AND occurred>=?4-2592000",
            ),
            ("Telegram", "上下线") => ("presence_outbox", "seq=?1 AND occurred>=?4-2592000"),
            ("Telegram", "证书") => ("cert_queue", "id=?1 AND sent=0 AND created>?4-86400"),
            ("Webhook" | "Bark" | "Email", _) => (
                "channel_queue",
                "seq=?1 AND channel=?5 AND kind=?6 AND at>=?4-2592000",
            ),
            _ => return Ok(false),
        };
        let active = if self.channel == "Telegram" {
            "(SELECT tg FROM runtime_flags)=1 AND (SELECT body FROM tg_policy) IS NULL"
        } else {
            "channel IN (SELECT channel FROM active_channels)"
        };
        let condition = format!(
            "{selector} AND node=?2 AND attempts=?3 AND due>?4 AND {active}
            AND EXISTS(SELECT 1 FROM nodes WHERE id=?2 AND revoked=0 AND secret_hash IS NOT NULL)"
        );
        let args = params![
            self.item,
            self.node,
            self.attempt,
            now(),
            self.channel,
            self.kind
        ];
        let args = if self.channel == "Telegram" {
            &args[..4]
        } else {
            args
        };
        if expedite {
            Ok(c.execute(&format!("UPDATE {table} SET due=0 WHERE {condition}"), args)? == 1)
        } else {
            Ok(
                c.prepare_cached(&format!("SELECT 1 FROM {table} WHERE {condition}"))?
                    .exists(args)?,
            )
        }
    }
}

// A history row is one send, not a template to replay. Require the entire
// original set to still be pending at the same attempt, deadline and policy.
fn route_live(c: &Connection, id: i64, expedite: bool) -> Result<bool> {
    let mut q = c.prepare_cached(
        "SELECT e.kind,e.item FROM tg_member m
         JOIN tg_pending e ON e.kind=m.kind AND e.item=m.item AND e.node IS m.node
           AND e.received=m.received AND e.attempts=m.attempt AND e.due=m.retry_due
         JOIN tg_plan p ON p.kind=e.kind AND p.mode IN ('instant','batch')
         JOIN delivery_history h ON h.seq=m.history
         WHERE m.history=?1 AND e.due>?2 AND h.code<>429 AND h.due IS NOT NULL
           AND (SELECT tg FROM runtime_flags)=1 AND (SELECT limited_until FROM tg_dispatch)<=?2
           AND m.generation=(SELECT generation FROM tg_policy WHERE body IS NOT NULL)",
    )?;
    let items = q
        .query_map(params![id, now()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if items.is_empty()
        || items.len()
            != c.query_row(
                "SELECT count(*) FROM tg_member WHERE history=?",
                [id],
                |r| r.get::<_, usize>(0),
            )?
    {
        return Ok(false);
    }
    // Under the same IMMEDIATE transaction as the check above. Do not
    // recreate canceled work or send directly around the paced worker.
    if expedite {
        for (kind, item) in items {
            let sql = match kind.as_str() {
                "login" | "risk" => "UPDATE logins SET due=0 WHERE seq=?",
                "offline" | "recovery" => "UPDATE presence_outbox SET due=0 WHERE seq=?",
                "domain" => "UPDATE tg_domains SET due=0 WHERE id=?",
                _ => "UPDATE cert_queue SET due=0 WHERE id=?",
            };
            ensure!(c.prepare_cached(sql)?.execute([item])? == 1, "任务已更新");
        }
    }
    Ok(true)
}

pub fn retry(c: &mut Connection, id: i64) -> Result<()> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let job = tx.query_row("SELECT h.channel,h.kind,h.node,a.item,a.attempt FROM delivery_history h
        JOIN delivery_attempt a ON a.history=h.seq WHERE h.seq=? AND h.code<>429 AND h.due IS NOT NULL AND a.item IS NOT NULL",
        [id], |r|Ok(Job{channel:r.get(0)?,kind:r.get(1)?,node:r.get(2)?,item:r.get(3)?,attempt:r.get(4)?})).optional()?;
    let (channel, node) = if let Some(job) = job {
        ensure!(job.live(&tx, true)?, "任务已更新");
        (job.channel, Some(job.node))
    } else {
        ensure!(route_live(&tx, id, true)?, "不支持重试");
        let node = tx.query_row("SELECT node FROM delivery_history WHERE seq=?", [id], |r| {
            r.get(0)
        })?;
        ("Telegram".into(), node)
    };
    crate::control::audit(&tx, &format!("提前重试 {channel} 投递 #{id}"), node)?;
    tx.commit()?;
    Ok(())
}

// Count original queue rows, not rendered messages. Include transitions
// waiting behind a predecessor and failed reports, but not muted routes.
fn queues(c: &Connection) -> Result<Vec<Value>> {
    let at = now();
    let mut q = c.prepare_cached(
        "WITH channels(name) AS (VALUES ('Telegram'),('Webhook'),('Bark'),('Email')),
         jobs(channel,received,attempts,due,merging) AS (
           SELECT 'Telegram',e.received,e.attempts,e.due,
                  e.attempts=0 AND (p.mode='batch' OR e.due>?1)
           FROM tg_outbox e LEFT JOIN tg_plan p USING(kind)
           WHERE (SELECT tg FROM runtime_flags)=1 AND
             ((p.mode IN ('instant','batch')) OR
              ((SELECT body FROM tg_policy) IS NULL AND e.kind<>'domain'))
           UNION ALL SELECT 'Telegram',deadline,1,retry,0 FROM tg_policy
             WHERE body IS NOT NULL AND retry>0 AND (SELECT tg FROM runtime_flags)=1
           UNION ALL SELECT channel,at,attempts,due,attempts=0 AND due>?1
             FROM channel_queue JOIN active_channels USING(channel)
             JOIN nodes n ON n.id=node WHERE n.revoked=0 AND n.secret_hash IS NOT NULL
         ), totals AS (
           SELECT channel,count(*) AS pending,sum(attempts>0) AS retries,
                  sum(merging) AS merging,min(received) AS oldest,
                  min(CASE WHEN attempts>0 THEN due END) AS next_retry
           FROM jobs GROUP BY channel
         )
         SELECT name,coalesce(pending,0),coalesce(retries,0),coalesce(merging,0),
                max(0,?1-oldest),next_retry,
                CASE WHEN name='Telegram' AND limited_until>?1
                   AND (SELECT body FROM tg_policy) IS NOT NULL THEN limited_until END
         FROM channels LEFT JOIN totals ON name=channel CROSS JOIN tg_dispatch",
    )?;
    let rows = q.query_map([at], |r| {
        let next: Option<i64> = r.get(5)?;
        let limit: Option<i64> = r.get(6)?;
        Ok(json!({
            "channel":r.get::<_,String>(0)?, "pending":r.get::<_,i64>(1)?,
            "retries":r.get::<_,i64>(2)?, "merging":r.get::<_,i64>(3)?,
            "oldest_wait":r.get::<_,Option<i64>>(4)?, "limited_until":limit,
            "next_retry":next.map(|due| due.max(at).max(limit.unwrap_or(0))),
        }))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn report(c: &Connection, filter: &Filter, info: &mut Value) -> Result<()> {
    info["queues"] = Value::Array(queues(c)?);
    let mut stats = c.prepare(
        "SELECT channel,count(*),sum(code BETWEEN 200 AND 299) FROM delivery_history
         WHERE at>=? AND kind<>'测试' GROUP BY channel ORDER BY channel",
    )?;
    info["stats"] = json!(stats.query_map([now()-DAY],|r|Ok(json!({
        "channel":r.get::<_,String>(0)?,"total":r.get::<_,i64>(1)?,"success":r.get::<_,i64>(2)?
    })))?.collect::<rusqlite::Result<Vec<_>>>()?);
    let mut query = c.prepare(
        "SELECT h.seq,h.at,h.channel,h.kind,h.code,h.due,h.node,a.attempt,a.item
         FROM delivery_history h LEFT JOIN delivery_attempt a ON a.history=h.seq
         WHERE (?1 IS NULL OR h.channel=?1) AND (?2 IS NULL OR h.kind=?2)
         AND (?3 IS NULL OR h.node=?3 OR EXISTS(
             SELECT 1 FROM tg_member m WHERE m.history=h.seq AND m.node=?3))
         AND (?4 IS NULL OR (h.code NOT BETWEEN 200 AND 299)=?4)
         ORDER BY h.seq DESC LIMIT 21 OFFSET ?5",
    )?;
    let mut rows = query.query(params![
        filter.channel,
        filter.kind,
        filter.node,
        filter.failed,
        i64::from(filter.page.unwrap_or(1) - 1) * 20
    ])?;
    let mut events = vec![];
    let mut members =
        c.prepare_cached("SELECT node,attempt,batch FROM tg_member WHERE history=?")?;
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let channel: String = r.get(2)?;
        let kind: String = r.get(3)?;
        let code: u16 = r.get(4)?;
        let node: Option<i64> = r.get(6)?;
        let mut attempt: Option<u32> = r.get(7)?;
        let mut nodes = BTreeSet::<i64>::new();
        let mut attempts = BTreeSet::<u32>::new();
        let mut count = 0;
        let mut batch = false;
        let mut group = members.query([id])?;
        while let Some(member) = group.next()? {
            nodes.extend(member.get::<_, Option<i64>>(0)?);
            attempts.insert(member.get(1)?);
            batch = member.get(2)?;
            count += 1;
        }
        if attempts.len() == 1 {
            attempt = attempts.first().copied();
        }
        let due: Option<i64> = r.get(5)?;
        let retryable = if code == 429 || due.is_none_or(|t| t <= now()) {
            false
        } else if count > 0 {
            route_live(c, id, false)?
        } else if let (Some(item), Some(node), Some(attempt)) =
            (r.get::<_, Option<String>>(8)?, node, attempt)
        {
            Job {
                channel: channel.clone(),
                kind: kind.clone(),
                node,
                item,
                attempt,
            }
            .live(c, false)?
        } else {
            false
        };
        events.push(json!({"id":id, "at":r.get::<_,i64>(1)?,
            "channel":channel,"kind":kind,"code":code,"node":node,"attempt":attempt,
            "due":due,"retryable":retryable,"batch":batch,"count":count,"nodes":nodes}));
    }
    info["more"] = json!(events.len() > 20);
    events.truncate(20);
    info["events"] = Value::Array(events);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{control, database};

    #[test]
    fn depth_counts_blocked_transitions_but_not_disabled_channels() -> Result<()> {
        let c = database::open(std::path::Path::new(":memory:"))?;
        c.execute_batch(
            "INSERT INTO nodes(id,name,secret_hash) VALUES(1,'demo','demo');
             INSERT INTO active_channels VALUES('Webhook');
             INSERT INTO presence_outbox(node,last_seen,occurred,recovered)
                VALUES(1,1,unixepoch()-70,0),(1,2,unixepoch()-10,1);
             UPDATE channel_queue SET attempts=1,due=unixepoch()+300 WHERE kind='离线';
             INSERT INTO channel_queue(channel,node,kind,at,body)
                VALUES('Email',1,'登录',unixepoch(),'private');",
        )?;
        let stats = queues(&c)?;
        assert_eq!(stats.len(), 4);
        assert_eq!(stats[0]["pending"], 2);
        assert_eq!(stats[1]["channel"], "Webhook");
        assert_eq!(stats[1]["pending"], 2);
        assert_eq!(stats[1]["retries"], 1);
        assert!(stats[1]["oldest_wait"].as_i64().unwrap() >= 70);
        assert!(stats[1]["next_retry"].as_i64().unwrap() > now());
        assert_eq!(stats[3]["pending"], 0);
        assert!(stats[3]["oldest_wait"].is_null());
        c.execute("UPDATE runtime_flags SET tg=0", [])?;
        assert_eq!(queues(&c)?[0]["pending"], 0);
        Ok(())
    }

    #[test]
    fn retries_only_expedite_the_current_failed_attempt() -> Result<()> {
        let mut c = database::open(std::path::Path::new(":memory:"))?;
        c.execute_batch("
            INSERT INTO nodes(id,name,secret_hash) VALUES(1,'demo','demo');
            INSERT INTO active_channels VALUES('Bark');
            INSERT INTO channel_queue(seq,channel,node,kind,at,body,attempts,due)
              VALUES(1,'Bark',1,'登录',unixepoch(),'private',2,unixepoch()+60);
            INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,attempts,due)
              VALUES(1,'event-id',unixepoch(),0,'alice','::1',22,'password',1,unixepoch()+60);
            INSERT INTO presence_outbox(seq,node,last_seen,occurred,recovered,attempts,due)
              VALUES(1,1,0,unixepoch(),0,1,unixepoch()+60);
            INSERT INTO cert_scope(node) VALUES(1);
            INSERT INTO cert_queue(id,node,kind,created,due,attempts)
              VALUES('cert-id',1,'offline',unixepoch(),unixepoch()+60,1);")?;
        for (channel, kind, key, n) in [
            ("Bark", "登录", "1", 1),
            ("Bark", "登录", "1", 2),
            ("Telegram", "登录", "event-id", 1),
            ("Telegram", "上下线", "1", 1),
            ("Telegram", "证书", "cert-id", 1),
        ] {
            control::history(
                &c,
                channel,
                kind,
                502,
                Some(60),
                Some(1),
                Some((key.into(), n)),
            )?;
        }
        let mut info = json!({});
        report(
            &c,
            &Filter {
                channel: Some("Bark".into()),
                failed: Some(true),
                ..Default::default()
            },
            &mut info,
        )?;
        assert_eq!(info["events"].as_array().unwrap().len(), 2);
        assert_eq!(info["events"][0]["retryable"], true);
        assert_eq!(info["events"][1]["retryable"], false);
        assert!(!info.to_string().contains("private"));
        assert!(retry(&mut c, 1).is_err());
        for id in 2..=5 {
            retry(&mut c, id)?;
            assert!(retry(&mut c, id).is_err());
        }
        c.execute("UPDATE logins SET due=unixepoch()+90, attempts=2", [])?;
        control::history(
            &c,
            "Telegram",
            "登录",
            429,
            Some(90),
            Some(1),
            Some(("event-id".into(), 2)),
        )?;
        assert!(retry(&mut c, 6).is_err());
        c.execute("DELETE FROM channel_queue", [])?;
        assert!(retry(&mut c, 2).is_err());
        Ok(())
    }
}
