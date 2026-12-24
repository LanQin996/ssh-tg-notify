use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ssh_tg_common::{label, origin, read_json};
use std::{io::BufRead, path::Path};

#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    pub public_url: String,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub admin_id: i64,
    #[serde(default)]
    pub chat_id: String,
    pub server_name: String,
    #[serde(default)]
    pub paused: bool,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let config: Self = read_json(path)?;
        config.validate()?;
        Ok(config)
    }

    /// Installer passes all sensitive settings on stdin. Never put them in argv or errors.
    pub fn from_input(input: impl BufRead, legacy: Option<&Path>) -> Result<Self> {
        let old: Value = match legacy {
            Some(path) => read_json(path)?,
            None => Value::Null,
        };
        let mut lines = input.lines();
        let mut field = |name: &str| -> Result<String> {
            let raw = lines.next().context("配置输入不完整")??;
            let value = raw.trim();
            if value.is_empty() {
                match &old[name] {
                    Value::String(v) => return Ok(v.trim().into()),
                    Value::Number(v) => return Ok(v.to_string()),
                    _ => (),
                }
            }
            Ok(value.into())
        };
        let public_url = origin(&field("public_url")?, false)?;
        let bot_token = field("bot_token")?;
        let owner = field("admin_id")?;
        let admin_id = if bot_token.is_empty() && owner.is_empty() {
            0
        } else {
            owner.parse().context("管理员 ID 必须是正整数")?
        };
        let chat_id = field("chat_id")?;
        let mut server_name = field("server_name")?;
        if server_name.is_empty() {
            server_name = std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_else(|_| "local".into())
                .trim()
                .into();
        }
        let config = Self {
            public_url,
            bot_token,
            admin_id,
            chat_id,
            server_name,
            paused: false,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn telegram_enabled(&self) -> bool {
        !self.paused && !self.bot_token.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        origin(&self.public_url, false)?;
        ensure!(label(&self.server_name, 128), "无效的服务器名称");
        if self.bot_token.is_empty() {
            ensure!(
                self.admin_id == 0 && self.chat_id.is_empty(),
                "请配置 Bot Token 或同时留空 Telegram 管理员 ID 和 Chat ID"
            );
            return Ok(());
        }
        let (id, key) = self
            .bot_token
            .split_once(':')
            .context("Bot Token 格式错误")?;
        ensure!(
            id.parse::<u64>().is_ok_and(|v| v > 0)
                && !key.is_empty()
                && key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
            "Bot Token 格式错误"
        );
        ensure!(
            (1..(1_i64 << 52)).contains(&self.admin_id),
            "管理员 ID 必须是正整数"
        );
        ensure!(
            self.chat_id.parse::<i64>().is_ok_and(|i| i != 0)
                || self
                    .chat_id
                    .strip_prefix('@')
                    .is_some_and(|s| !s.is_empty()
                        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')),
            "SSH 通知 Chat ID 不正确"
        );
        Ok(())
    }

    pub fn scope(&self) -> String {
        format!(
            "{}-{}",
            self.bot_token.split(':').next().unwrap_or_default(),
            self.admin_id
        )
    }
}
