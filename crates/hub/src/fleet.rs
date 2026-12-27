//! Fleet policy extensions stay separate from the legacy snapshot table.
use crate::control;
use anyhow::Result;
use rusqlite::{Connection, TransactionBehavior, params};
use serde::Deserialize;
use ssh_tg_common::{DAY, label, now};
use std::collections::HashSet;

pub fn init(c: &Connection) -> Result<()> {
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS node_tags(
            node INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
            tags TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS node_maintenance(
            node INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
            started INTEGER NOT NULL, until_at INTEGER NOT NULL,
            PRIMARY KEY(node,started));
         CREATE INDEX IF NOT EXISTS maintenance_end ON node_maintenance(node,until_at);
         CREATE TABLE IF NOT EXISTS node_outages(
            node INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
            last_seen INTEGER NOT NULL, recovered INTEGER NOT NULL,
            PRIMARY KEY(node,last_seen));
         CREATE INDEX IF NOT EXISTS outage_end ON node_outages(recovered);",
    )?;
    Ok(())
}

pub fn cleanup(c: &Connection, cutoff: i64) -> Result<()> {
    c.execute("DELETE FROM node_outages WHERE recovered<?", [cutoff])?;
    // Even after retention expires a still-open gap must not be announced.
    c.execute(
        "DELETE FROM node_maintenance WHERE until_at<? AND EXISTS(
            SELECT 1 FROM nodes WHERE id=node AND (revoked OR seen IS NULL OR seen>=until_at))",
        [cutoff],
    )?;
    Ok(())
}

pub fn restore(c: &Connection, at: i64) -> Result<()> {
    // Restore settings, not observations. Keep elapsed windows for delayed
    // logins, and never restart an expired window from its original duration.
    c.execute("DELETE FROM main.node_tags", [])?;
    c.execute(
        "UPDATE main.node_maintenance SET until_at=?1 WHERE until_at>?1",
        [at],
    )?;
    if c.prepare("SELECT 1 FROM snapshot.sqlite_master WHERE type='table' AND name='node_tags'")?
        .exists([])?
    {
        c.execute_batch("INSERT INTO main.node_tags SELECT node,tags FROM snapshot.node_tags;")?;
        c.execute(
            "INSERT INTO main.node_maintenance(node,started,until_at)
             SELECT node,?1,until_at FROM snapshot.node_maintenance WHERE until_at>?1
             ON CONFLICT(node,started) DO UPDATE SET until_at=excluded.until_at",
            [at],
        )?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    ids: Option<Vec<i64>>,
    team: Option<String>,
    login: Option<bool>,
    offline: Option<bool>,
    recovery: Option<bool>,
    tags: Option<Vec<String>>,
    maintenance_minutes: Option<i64>,
}

impl Policy {
    pub fn validate(&mut self, id: i64) -> bool {
        let ids = self.ids.get_or_insert_with(|| vec![id]);
        let mut unique = HashSet::new();
        if ids.first() != Some(&id)
            || ids.len() > 100
            || !ids.iter().all(|&i| i > 0 && unique.insert(i))
        {
            return false;
        }
        if let Some(team) = &mut self.team {
            *team = team.trim().to_owned();
            if !team.is_empty() && !label(team, 64) {
                return false;
            }
        }
        if let Some(tags) = &mut self.tags {
            let mut seen = HashSet::new();
            for tag in tags.iter_mut() {
                *tag = tag.trim().to_owned();
                if !label(tag, 32) || tag.contains([',', '，']) || !seen.insert(tag.clone()) {
                    return false;
                }
            }
            if tags.len() > 10 {
                return false;
            }
        }
        self.maintenance_minutes
            .is_none_or(|m| (0..=7 * DAY / 60).contains(&m))
            && (self.team.is_some()
                || self.tags.is_some()
                || self.maintenance_minutes.is_some()
                || self.login.is_some()
                || self.offline.is_some()
                || self.recovery.is_some())
    }

    pub fn save(self, c: &mut Connection) -> Result<bool> {
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let at = now();
        let tags = self.tags.as_ref().map(serde_json::to_string).transpose()?;
        for id in self.ids.unwrap_or_default() {
            if !tx
                .prepare_cached("SELECT 1 FROM nodes WHERE id=? AND revoked=0")?
                .exists([id])?
            {
                return Ok(false);
            }
            if self.team.is_some()
                || self.login.is_some()
                || self.offline.is_some()
                || self.recovery.is_some()
            {
                tx.execute(
                    "INSERT OR IGNORE INTO node_policy(node,team,login,offline,recovery) VALUES(?,'',1,1,1)",
                    [id],
                )?;
            }
            // Only fire certificate scope triggers on actual team changes.
            if let Some(team) = &self.team {
                tx.execute(
                    "UPDATE node_policy SET team=?1 WHERE node=?2 AND team IS NOT ?1",
                    params![team, id],
                )?;
            }
            if self.login.is_some() || self.offline.is_some() || self.recovery.is_some() {
                tx.execute(
                    "UPDATE node_policy SET login=COALESCE(?,login),offline=COALESCE(?,offline),
                     recovery=COALESCE(?,recovery) WHERE node=?",
                    params![self.login, self.offline, self.recovery, id],
                )?;
            }
            if let Some(tags) = &tags {
                tx.execute(
                    "INSERT INTO node_tags VALUES(?,?) ON CONFLICT(node) DO UPDATE SET tags=excluded.tags",
                    params![id, tags],
                )?;
            }
            let pause = self.maintenance_minutes.is_some_and(|m| m > 0);
            if let Some(minutes) = self.maintenance_minutes {
                tx.execute(
                    "UPDATE node_maintenance SET until_at=?1 WHERE node=?2 AND until_at>?1",
                    params![at, id],
                )?;
                if pause {
                    tx.execute(
                        "INSERT INTO node_maintenance VALUES(?,?,?)
                         ON CONFLICT(node,started) DO UPDATE SET until_at=excluded.until_at",
                        params![id, at, at + minutes * 60],
                    )?;
                    tx.execute("UPDATE presence_down SET notify=0 WHERE node=?", [id])?;
                }
            }
            let login = pause || self.login == Some(false);
            let offline = pause || self.offline == Some(false);
            let recovery = pause || self.recovery == Some(false);
            if login {
                tx.execute(
                    "UPDATE logins SET sent=0 WHERE node=? AND sent IS NULL",
                    [id],
                )?;
            }
            if offline || recovery {
                tx.execute(
                    "DELETE FROM presence_outbox WHERE node=? AND
                     ((recovered=0 AND ?) OR (recovered=1 AND ?))",
                    params![id, offline, recovery],
                )?;
            }
            if login || offline || recovery {
                tx.execute(
                    "DELETE FROM channel_queue WHERE node=? AND ((kind='登录' AND ?)
                     OR (kind='离线' AND ?) OR (kind='恢复' AND ?))",
                    params![id, login, offline, recovery],
                )?;
            }
            let action = match self.maintenance_minutes {
                Some(0) => "更新分机设置 · 结束维护".to_owned(),
                Some(m) => format!("更新分机设置 · 维护 {m} 分钟"),
                None => "更新分组、标签与通知规则".to_owned(),
            };
            control::audit(&tx, &action, Some(id))?;
        }
        tx.commit()?;
        Ok(true)
    }
}
