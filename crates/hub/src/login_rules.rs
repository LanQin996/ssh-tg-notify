//! Classify once at ingestion. Replays never reclassify an event or grow a batch.
use anyhow::Result;
use ipnet::IpNet;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use ssh_tg_common::Event;
use std::net::IpAddr;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub new_ip: bool,
    pub new_user: bool,
    pub root_password: bool,
    pub multiple_ips: bool,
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
            && self.trusted.len() <= 1536
            && self.trusted.lines().count() <= 32
            && self
                .trusted
                .lines()
                .all(|s| s.trim().is_empty() || network(s).is_some())
    }

    fn reasons(&self, db: &Connection, node: i64, e: &Event) -> Result<String> {
        let mut flags = vec![];
        let networks: Vec<_> = self.trusted.lines().filter_map(network).collect();
        let trusted = networks.iter().any(|n| n.contains(&e.ip));
        let ip = e.ip.to_string();
        if self.root_password && e.user == "root" && e.method == "password" {
            flags.push("root 密码登录");
        }
        if self.new_user
            && !db
                .prepare_cached("SELECT 1 FROM logins WHERE node=? AND username=?")?
                .exists(params![node, e.user])?
        {
            flags.push("首次出现的用户");
        }
        if !trusted
            && self.new_ip
            && !db
                .prepare_cached("SELECT 1 FROM logins WHERE node=? AND ip=?")?
                .exists(params![node, ip])?
        {
            flags.push("首次出现的 IP");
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
                        flags.push("同一用户 10 分钟内来自多个 IP");
                        break;
                    }
                }
            }
        }
        if during(e.occurred_at, self.unusual_start, self.unusual_end) {
            flags.push("非常用时段");
        }
        Ok(flags.join("、"))
    }
}

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch(
        "
        CREATE INDEX IF NOT EXISTS login_source ON logins(node,ip);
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
    Ok(())
}

// Merge only unattempted, not-yet-due batches for exactly the same recipients.
// A target removal, bot change or rule change must not revive a cancelled job.
fn open_batch(c: &Connection, node: i64, e: &Event, tg: bool, at: i64) -> Result<Option<i64>> {
    Ok(c.query_row(
        "SELECT b.seq FROM login_notes b JOIN logins l ON l.seq=b.seq
         WHERE b.until_at>?1 AND l.node=?2 AND l.username=?3 AND l.ip=?4 AND l.method=?5
           AND (l.sent IS NULL)=?6 AND l.attempts=0
           AND (?6 OR EXISTS(SELECT 1 FROM active_channels))
           AND NOT EXISTS(SELECT channel FROM active_channels EXCEPT
               SELECT channel FROM channel_queue WHERE login_seq=b.seq)
           AND NOT EXISTS(SELECT channel FROM channel_queue WHERE login_seq=b.seq EXCEPT
               SELECT channel FROM active_channels)
         ORDER BY b.seq DESC LIMIT 1",
        params![at, node, e.user, e.ip.to_string(), e.method, tg],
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
    let merge = send
        && reason.is_empty()
        && rules.merge_minutes > 0
        && (tg && !routed
            || c.prepare_cached("SELECT 1 FROM active_channels")?
                .exists([])?);
    let leader = if merge {
        open_batch(c, node, e, tg, at)?
    } else {
        None
    };
    let due = if merge && leader.is_none() {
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
            (!tg || (!routed && leader.is_some())).then_some(0),
            if routed { 0 } else { due }
        ],
    )?;
    let seq = c.last_insert_rowid();
    if !reason.is_empty() || quiet || merge {
        c.execute(
            "INSERT INTO login_notes(seq,reason,quiet,leader,until_at) VALUES(?,?,?,?,?)",
            params![seq, reason, quiet, leader, due],
        )?;
    }
    if send && leader.is_none() {
        let prefix = if reason.is_empty() {
            String::new()
        } else {
            format!("异常：{reason} · ")
        };
        c.execute(
            "INSERT INTO channel_queue(channel,node,kind,at,body,due,login_seq)
            SELECT channel,id,'登录',?,name||' · '||?||'SSH 登录：'||?||' · '||?||' · '||?,?,?
            FROM nodes CROSS JOIN active_channels WHERE id=?",
            params![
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
