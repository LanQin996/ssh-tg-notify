use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use ssh_tg_common::{AgentConfig, Event, QUEUE_LIMIT as LIMIT, now, read_json, write_json};
use std::{cell::RefCell, collections::VecDeque, path::PathBuf};
use tokio::sync::Notify;

#[derive(Serialize, Deserialize)]
struct Snapshot {
    hub: String,
    node: i64,
    started_at: i64,
    cursor: Option<String>,
    events: VecDeque<Event>,
    #[serde(default)]
    evicted: u32,
}

/// On the single-thread executor, only synchronous commits borrow the snapshot.
/// Journal cursor and pending events advance in the same durable rename.
pub struct Queue {
    path: PathBuf,
    snapshot: RefCell<Snapshot>,
    pub ready: Notify,
}

impl Queue {
    pub fn open(path: PathBuf, cfg: &AgentConfig) -> Result<Self> {
        let data: Snapshot = if path.try_exists()? {
            read_json(&path)?
        } else {
            let s = Snapshot {
                hub: cfg.hub_url.clone(),
                node: cfg.node_id,
                started_at: now(),
                cursor: None,
                events: VecDeque::new(),
                evicted: 0,
            };
            write_json(&path, &s)?;
            s
        };
        ensure!(
            data.hub == cfg.hub_url && data.node == cfg.node_id,
            "队列属于其他分机，请先备份旧队列"
        );
        Ok(Self {
            path,
            snapshot: RefCell::new(data),
            ready: Notify::new(),
        })
    }

    pub fn journal_start(&self) -> String {
        let s = self.snapshot.borrow();
        match &s.cursor {
            Some(cursor) => format!("--after-cursor={cursor}"),
            None => format!("--since=@{}", s.started_at),
        }
    }

    pub fn push(&self, cursor: String, event: Event) -> Result<()> {
        let mut s = self.snapshot.borrow_mut();
        if s.cursor.as_ref() == Some(&cursor) || s.events.iter().any(|e| e.id == event.id) {
            return Ok(());
        }
        if s.events.len() >= LIMIT {
            s.events.pop_front();
            s.evicted = s.evicted.saturating_add(1);
            eprintln!("分机队列达到 {LIMIT} 条，已淘汰最旧事件");
        }
        s.cursor = Some(cursor);
        s.events.push_back(event);
        write_json(&self.path, &*s)?;
        self.ready.notify_one();
        Ok(())
    }

    pub fn stats(&self) -> (u16, u32) {
        let s = self.snapshot.borrow();
        (s.events.len().min(LIMIT) as u16, s.evicted)
    }

    pub fn front(&self) -> Option<Event> {
        self.snapshot.borrow().events.front().cloned()
    }

    pub fn finish(&self, id: &str) -> Result<()> {
        let mut s = self.snapshot.borrow_mut();
        // The oldest item can have been evicted while its POST was in flight.
        if s.events.front().is_some_and(|e| e.id == id) {
            s.events.pop_front();
            write_json(&self.path, &*s)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_tg_common::sha256;
    #[test]
    fn restart_ack_eviction_and_identity_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("q");
        let mut cfg = AgentConfig {
            hub_url: "https://test.example".into(),
            node_id: 2,
            credential: "private".into(),
        };
        let q = Queue::open(path.clone(), &cfg).unwrap();
        assert_eq!(q.stats(), (0, 0));
        let mut legacy: serde_json::Value = read_json(&path).unwrap();
        legacy.as_object_mut().unwrap().remove("evicted");
        write_json(&path, &legacy).unwrap();
        assert_eq!(Queue::open(path.clone(), &cfg).unwrap().stats(), (0, 0));
        let event = |i: usize| Event {
            id: sha256(i.to_string()),
            occurred_at: now(),
            offset_seconds: 0,
            user: "u".into(),
            ip: "::1".parse().unwrap(),
            port: 22,
            method: "password".into(),
        };
        q.push("abc".into(), event(0)).unwrap();
        q.push("abc".into(), event(0)).unwrap();
        let q = Queue::open(path.clone(), &cfg).unwrap();
        assert_eq!(q.journal_start(), "--after-cursor=abc");
        assert_eq!(q.snapshot.borrow().events.len(), 1);
        assert!(!std::fs::read_to_string(&path).unwrap().contains("private"));
        q.snapshot.borrow_mut().events.extend((1..LIMIT).map(event));
        q.push("def".into(), event(LIMIT)).unwrap();
        assert_eq!(Queue::open(path.clone(), &cfg).unwrap().stats(), (1000, 1));
        q.finish(&event(0).id).unwrap();
        assert_eq!(q.front().unwrap().id, event(1).id);
        q.finish(&event(1).id).unwrap();
        assert_eq!(q.stats(), (999, 1));
        assert_eq!(
            Queue::open(path.clone(), &cfg).unwrap().front().unwrap().id,
            event(2).id
        );
        cfg.node_id = 3;
        assert!(Queue::open(path, &cfg).is_err());
    }
}
