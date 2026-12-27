use super::{Rules, network};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
enum Target {
    Team(String),
    Node(i64),
}

// Missing/null means inherit. Explicit false, empty networks, equal hours and
// zero minutes must be able to cancel a broader policy independently.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Override {
    target: Target,
    new_ip: Option<bool>,
    new_user: Option<bool>,
    root_password: Option<bool>,
    multiple_ips: Option<bool>,
    cross_nodes: Option<bool>,
    unusual: Option<[u8; 2]>,
    quiet: Option<[u8; 2]>,
    merge_minutes: Option<u8>,
    pub trusted: Option<String>,
}

pub(super) fn valid_trusted(text: &str) -> bool {
    text.len() <= 1536
        && text.lines().count() <= 32
        && text
            .lines()
            .all(|s| s.trim().is_empty() || network(s).is_some())
}

pub fn valid_overrides(items: &[Override]) -> bool {
    let mut seen = HashSet::new();
    items.len() <= 64
        && items.iter().all(|item| {
            let valid = match &item.target {
                Target::Team(team) => team.trim() == team && ssh_tg_common::label(team, 64),
                Target::Node(id) => (1..(1_i64 << 53)).contains(id),
            };
            valid
                && seen.insert(&item.target)
                && item.trusted.as_deref().is_none_or(valid_trusted)
                && item.merge_minutes.is_none_or(|minutes| minutes <= 60)
                && [item.unusual, item.quiet]
                    .into_iter()
                    .flatten()
                    .flatten()
                    .all(|h| h < 24)
        })
}

impl Rules {
    pub fn for_node(mut self, db: &Connection, node: i64, items: &[Override]) -> Result<Self> {
        if items.is_empty() {
            return Ok(self);
        }
        let team = db
            .prepare_cached("SELECT team FROM node_policy WHERE node=?")?
            .query_row([node], |r| r.get::<_, String>(0))
            .optional()?;
        let group = team.map(Target::Team);
        let local = Target::Node(node);
        for target in group.iter().chain([&local]) {
            let Some(item) = items.iter().find(|item| &item.target == target) else {
                continue;
            };
            self.new_ip = item.new_ip.unwrap_or(self.new_ip);
            self.new_user = item.new_user.unwrap_or(self.new_user);
            self.root_password = item.root_password.unwrap_or(self.root_password);
            self.multiple_ips = item.multiple_ips.unwrap_or(self.multiple_ips);
            self.cross_nodes = item.cross_nodes.unwrap_or(self.cross_nodes);
            self.merge_minutes = item.merge_minutes.unwrap_or(self.merge_minutes);
            if let Some([start, end]) = item.unusual {
                (self.unusual_start, self.unusual_end) = (start, end);
            }
            if let Some([start, end]) = item.quiet {
                (self.quiet_start, self.quiet_end) = (start, end);
            }
            if let Some(list) = &item.trusted {
                self.trusted.clone_from(list);
            }
        }
        Ok(self)
    }
}
