//! Shared types and secure I/O helpers. Certificate IPC is independent of SSH events.
pub mod cert;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, FixedOffset, Utc};
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, net::IpAddr, path::Path, time::Duration};

pub const LOOPBACK: &str = "http://127.0.0.1:8787";
pub const DAY: i64 = 86_400;
pub const RETENTION: i64 = 30 * DAY;
pub const HEARTBEAT: u64 = 60;
pub const QUEUE_LIMIT: usize = 1000;

/// Optional heartbeat metadata. Keep the original Host JSON unchanged for older Hubs.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UnitState {
    Active,
    Inactive,
    Failed,
    Unknown,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct NodeHealth {
    pub queued: u16,
    pub evicted: u32,
    pub cli: Option<bool>,
    pub cert: Option<bool>,
    pub helper: Option<bool>,
    pub fail2ban: Option<bool>,
    pub timer: UnitState,
    pub socket: UnitState,
    pub jail_service: UnitState,
}

pub fn now() -> i64 {
    Utc::now().timestamp()
}

pub fn timestamp(seconds: i64, offset: i32) -> String {
    let Some(at) = DateTime::from_timestamp(seconds, 0) else {
        return "-".into();
    };
    let Some(zone) = FixedOffset::east_opt(offset) else {
        return "-".into();
    };
    at.with_timezone(&zone).format("%F %T %:z").to_string()
}

pub fn sha256(input: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(input))
}

pub fn hex_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Single-line labels only, even in terminal output and plain-text Telegram alerts.
pub fn label(s: &str, max: usize) -> bool {
    !s.trim().is_empty()
        && s.len() <= max
        && !s.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

pub fn origin(input: &str, allow_loopback: bool) -> Result<String> {
    let s = input.trim().trim_end_matches('/');
    if allow_loopback && s == LOOPBACK {
        return Ok(s.into());
    }
    let url = Url::parse(s).context("总控地址格式错误")?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.path() == "/"
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "必须使用 HTTPS 根地址，例如 https://notify.example.com"
    );
    Ok(url.origin().ascii_serialization())
}

pub fn http_client() -> Result<Client> {
    Ok(Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(12))
        .user_agent(concat!("ssh-tg/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("读取 {} 失败", path.display()))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| anyhow::anyhow!("{}: JSON 格式错误 (行 {})", path.display(), err.line()))
}

/// Commit a complete, private file, including the directory entry, before returning.
pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, value)?;
    tmp.write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub hub_url: String,
    pub node_id: i64,
    pub credential: String,
}

impl AgentConfig {
    pub fn validate(&mut self) -> Result<()> {
        self.hub_url = origin(&self.hub_url, true)?;
        ensure!(
            self.node_id > 0 && hex_id(&self.credential),
            "无效的分机凭证"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub hostname: String,
    pub os: String,
}

impl Host {
    pub fn valid(&self) -> bool {
        label(&self.hostname, 255) && label(&self.os, 200)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enroll {
    pub code: String,
    pub host: Host,
}

#[derive(Serialize, Deserialize)]
pub struct Grant {
    pub node_id: i64,
    pub credential: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub id: String,
    pub occurred_at: i64,
    pub offset_seconds: i32,
    pub user: String,
    pub ip: IpAddr,
    pub port: u16,
    pub method: String,
}

impl Event {
    pub fn valid(&self) -> bool {
        hex_id(&self.id)
            && self.port != 0
            && label(&self.user, 256)
            && (-50400..=50400).contains(&self.offset_seconds)
            && label(&self.method, 64)
            && self
                .method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_/+.@".contains(&b))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Ack {
    pub accepted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_loopback_allows_cleartext() {
        assert_eq!(
            origin("https://notify.example.com/", false).unwrap(),
            "https://notify.example.com"
        );
        assert!(origin(LOOPBACK, true).is_ok());
        for url in [
            LOOPBACK,
            "http://example.com",
            "https://a@host",
            "https://host/?q=x",
            "https://host/api",
        ] {
            assert!(origin(url, false).is_err());
        }
        assert!(origin("http://127.0.0.1:8787.evil.example", true).is_err());
        assert!(!label("a\nuser: root", 30));
        assert_eq!(timestamp(0, 28800), "1970-01-01 08:00:00 +08:00");
    }
}
