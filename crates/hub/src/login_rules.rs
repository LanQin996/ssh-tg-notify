//! Classify once at ingestion. Replays never reclassify an event or grow a batch.
use anyhow::Result;
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use ssh_tg_common::Event;
use std::net::IpAddr;

mod policy;
#[cfg(test)]
mod risk_tests;
pub use policy::{Override, valid_overrides};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub new_ip: bool,
    pub new_user: bool,
    pub root_password: bool,
    pub multiple_ips: bool,
    pub cross_nodes: bool,
    pub unusual_start: u8,
    pub unusual_end: u8,
    pub quiet_start: u8,
    pub quiet_end: u8,
    pub merge_minutes: u8,
    pub trusted: String,
}

fn network(line: &str) -> Option<IpNet> {
    let s = line.trim();
    s.parse::<IpAddr>().map(IpNet::from).ok().or_else(|| {
        s.parse::<IpNet>()
            .ok()
            .filter(|net| net.addr() == net.network())
    })
}

fn during(at: i64, start: u8, end: u8) -> bool {
    let hour = ((at.div_euclid(3600) + 8).rem_euclid(24)) as u8;
    if start < end {
        (start..end).contains(&hour)
    } else {
        start != end && (hour >= start || hour < end)
    }
}

impl Rules {
    pub fn valid(&self) -> bool {
        [
            self.unusual_start,
            self.unusual_end,
            self.quiet_start,
            self.quiet_end,
        ]
        .iter()
        .all(|&h| h < 24)
            && self.merge_minutes <= 60
            && policy::valid_trusted(&self.trusted)
    }

    fn reasons(&self, db: &Connection, node: i64, e: &Event) -> Result<String> {
        let mut flags = Vec::<String>::new();
        let mut level = Risk::Low;
        let networks: Vec<_> = self.trusted.lines().filter_map(network).collect();
        let trusted = networks.iter().any(|n| n.contains(&e.ip));
        let ip = e.ip.to_string();
        if self.root_password && e.user == "root" && e.method == "password" {
            flags.push("root 密码登录".into());
            level = Risk::High;
        }
        if self.new_user
            && !db
                .prepare_cached("SELECT 1 FROM logins WHERE node=? AND username=?")?
                .exists(params![node, e.user])?
        {
            flags.push("首次出现的用户".into());
            level = level.max(Risk::Medium);
        }
        if !trusted
            && self.new_ip
            && !db
                .prepare_cached("SELECT 1 FROM logins WHERE node=? AND ip=?")?
                .exists(params![node, ip])?
        {
            flags.push("首次出现的 IP".into());
            level = level.max(Risk::Medium);
        }
        if !trusted && self.cross_nodes {
            let other: Option<i64> = db
                .prepare_cached(
                    "SELECT node FROM logins WHERE ip=? AND occurred BETWEEN ? AND ? AND node<>?
                     ORDER BY occurred DESC LIMIT 1",
                )?
                .query_row(params![ip, e.occurred_at - 600, e.occurred_at, node], |r| {
                    r.get(0)
                })
                .optional()?;
            if let Some(id) = other {
                flags.push(format!("同一 IP 10 分钟内跨分机登录（另见分机 #{id}）"));
                level = Risk::High;
            }
        }
        if !trusted && self.multiple_ips {
            let mut seen = vec![ip];
            let mut stmt = db.prepare_cached(
                "SELECT DISTINCT ip FROM logins WHERE node=? AND username=? AND occurred BETWEEN ? AND ?"
            )?;
            let mut rows = stmt.query(params![node, e.user, e.occurred_at - 600, e.occurred_at])?;
            while let Some(row) = rows.next()? {
                let value: String = row.get(0)?;
                if !seen.contains(&value)
                    && value
                        .parse::<IpAddr>()
                        .is_ok_and(|addr| !networks.iter().any(|n| n.contains(&addr)))
                {
                    seen.push(value);
                    if seen.len() == 3 {
                        flags.push("同一用户 10 分钟内来自多个 IP".into());
                        level = Risk::High;
                        break;
                    }
                }
            }
        }
        if during(e.occurred_at, self.unusual_start, self.unusual_end) {
            flags.push("非常用时段".into());
        }
        if flags.is_empty() {
            return Ok(String::new());
        }
        Ok(format!("{}{}", level.prefix(), flags.join("、")))
    }
}

// Keep the immutable grade in the same note as the reasons. All notification
// paths and snapshots already preserve this field. Never re-grade legacy rows.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Normal,
    Unknown,
    Low,
    Medium,
    High,
}

impl Risk {
    fn prefix(self) -> &'static str {
        match self {
            Self::Low => "【低风险】",
            Self::Medium => "【中风险】",
            Self::High => "【高风险】",
            Self::Normal | Self::Unknown => "",
        }
    }

    pub fn split(note: &str) -> (Self, &str) {
        if note.is_empty() {
            return (Self::Normal, note);
        }
        for risk in [Self::Low, Self::Medium, Self::High] {
            if let Some(reason) = note.strip_prefix(risk.prefix()) {
                return (risk, reason);
            }
        }
        (Self::Unknown, note)
    }
}

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS login_source ON logins(node,ip);
        CREATE INDEX IF NOT EXISTS login_ip_time ON logins(ip,occurred,node);
        CREATE INDEX IF NOT EXISTS login_account ON logins(node,username,occurred);
        CREATE TABLE IF NOT EXISTS login_notes(
            seq INTEGER PRIMARY KEY REFERENCES logins(seq) ON DELETE CASCADE,
            reason TEXT NOT NULL, quiet INTEGER NOT NULL,
            leader INTEGER REFERENCES logins(seq) ON DELETE SET NULL, until_at INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS batch_members ON login_notes(leader);
        CREATE INDEX IF NOT EXISTS batch_end ON login_notes(until_at) WHERE until_at>0;",
    )?;
    if !c
        .prepare("SELECT 1 FROM pragma_table_info('channel_queue') WHERE name='login_seq'")?
        .exists([])?
    {
        c.execute_batch("ALTER TABLE channel_queue ADD COLUMN login_seq INTEGER;")?;
    }
    c.execute_batch("CREATE INDEX IF NOT EXISTS queued_login ON channel_queue(login_seq);")?;
    if !c
        .prepare("SELECT 1 FROM pragma_table_info('channel_queue') WHERE name='merged'")?
        .exists([])?
    {
        // Preserve pending channel totals before separating old forum rows. A
        // direct Telegram follower always has sent=0, never its own job.
        c.execute_batch(
            "ALTER TABLE channel_queue ADD COLUMN merged INTEGER NOT NULL DEFAULT 0;
             UPDATE channel_queue SET merged=(SELECT count(*) FROM login_notes
                WHERE leader=channel_queue.login_seq) WHERE login_seq IS NOT NULL;
             UPDATE login_notes SET leader=NULL WHERE leader IS NOT NULL
                AND EXISTS(SELECT 1 FROM logins WHERE seq=login_notes.seq AND sent IS NOT 0);",
        )?;
    }
    Ok(())
}

// The login leader represents direct Telegram delivery only. Forum routing
// uses the individual login rows and each extra channel has its own deadline.
fn open_batch(c: &Connection, node: i64, e: &Event, at: i64) -> Result<Option<i64>> {
    Ok(c.query_row(
        "SELECT b.seq FROM login_notes b JOIN logins l ON l.seq=b.seq
         WHERE b.until_at>?1 AND l.node=?2 AND l.username=?3 AND l.ip=?4 AND l.method=?5
           AND l.sent IS NULL AND l.attempts=0 AND l.due>?1
         ORDER BY b.seq DESC LIMIT 1",
        params![at, node, e.user, e.ip.to_string(), e.method],
        |r| r.get(0),
    )
    .optional()?)
}

pub fn store(
    c: &Connection,
    node: i64,
    e: &Event,
    rules: &Rules,
    enabled: bool,
    notify: bool,
    at: i64,
) -> Result<bool> {
    if c.prepare_cached("SELECT 1 FROM logins WHERE node=? AND event_id=?")?
        .exists(params![node, e.id])?
    {
        return Ok(false);
    }
    let reason = rules.reasons(c, node, e)?;
    let quiet = reason.is_empty() && during(at, rules.quiet_start, rules.quiet_end);
    let send = enabled && !quiet;
    let tg = send && notify;
    // Forum batches are cross-node. Keep per-origin batching for other channels.
    let routed = tg && crate::routing::active(c)?;
    let merge = send && reason.is_empty() && rules.merge_minutes > 0;
    let tg_merge = merge && tg && !routed;
    let leader = if tg_merge {
        open_batch(c, node, e, at)?
    } else {
        None
    };
    let due = if merge {
        at + i64::from(rules.merge_minutes) * 60
    } else {
        0
    };
    c.execute(
        "INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method,sent,due)
         VALUES(?,?,?,?,?,?,?,?,?,?)",
        params![
            node,
            e.id,
            e.occurred_at,
            e.offset_seconds,
            e.user,
            e.ip.to_string(),
            e.port,
            e.method,
            (!tg || leader.is_some()).then_some(0),
            if tg_merge && leader.is_none() { due } else { 0 }
        ],
    )?;
    let seq = c.last_insert_rowid();
    if !reason.is_empty() || quiet || tg_merge {
        c.execute(
            "INSERT INTO login_notes(seq,reason,quiet,leader,until_at) VALUES(?,?,?,?,?)",
            params![
                seq,
                reason,
                quiet,
                leader,
                if leader.is_none() { due } else { 0 }
            ],
        )?;
    }
    if send {
        let prefix = if reason.is_empty() {
            String::new()
        } else {
            format!("异常：{reason} · ")
        };
        let mut channels = c.prepare_cached("SELECT channel FROM active_channels")?;
        for channel in channels.query_map([], |r| r.get::<_, String>(0))? {
            let channel = channel?;
            if merge
                && c.execute(
                    "UPDATE channel_queue SET merged=merged+1 WHERE seq=(
                   SELECT q.seq FROM channel_queue q JOIN logins l ON l.seq=q.login_seq
                   WHERE q.channel=? AND q.node=? AND q.kind='登录' AND q.attempts=0
                     AND q.due>? AND l.username=? AND l.ip=? AND l.method=?
                   ORDER BY q.seq DESC LIMIT 1)",
                    params![channel, node, at, e.user, e.ip.to_string(), e.method],
                )? == 1
            {
                continue;
            }
            c.execute(
                "INSERT INTO channel_queue(channel,node,kind,at,body,due,login_seq)
            SELECT ?,id,'登录',?,name||' · '||?||'SSH 登录：'||?||' · '||?||' · '||?,?,?
            FROM nodes WHERE id=?",
                params![
                    channel,
                    e.occurred_at,
                    prefix,
                    e.user,
                    e.ip.to_string(),
                    e.method,
                    due,
                    seq,
                    node
                ],
            )?;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_wrap_midnight_and_trust_requires_valid_networks() {
        assert!(during(14 * 3600, 22, 7));
        assert!(!during(23 * 3600, 22, 7));
        assert!(!during(9 * 3600, 0, 0));
        assert!(during(3600, 9, 12));
        assert!(network("192.0.2.0/24").is_some());
        assert!(network("192.0.2.3/24").is_none());
        assert!(network("host.example").is_none());
        assert!(
            !Rules {
                trusted: "::1\n".repeat(33),
                ..Default::default()
            }
            .valid()
        );
    }
}
