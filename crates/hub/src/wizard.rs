//! Offline Docker setup. Only the controlling terminal sees the QR code;
//! confidential input is never passed as a command argument or echoed.
use crate::{admin, config::Config, turnstile::Keys};
use anyhow::{Context, Result, ensure};
use ssh_tg_common::write_json;
use std::{
    fs::OpenOptions,
    io::{self, IsTerminal, Write},
    path::Path,
};

pub fn configure(
    config_path: &Path,
    admin_path: &Path,
    visitor_path: &Path,
    mode: &str,
) -> Result<()> {
    ensure!(
        io::stdin().is_terminal(),
        "交互初始化需要终端，请使用 docker run --rm -it"
    );
    let mut tty = OpenOptions::new()
        .write(true)
        .open(if cfg!(windows) { "CONOUT$" } else { "/dev/tty" })
        .context("无法打开交互终端，请使用 docker run --rm -it")?;
    ensure!(tty.is_terminal(), "需要交互终端");
    run(
        config_path,
        admin_path,
        visitor_path,
        mode,
        &mut tty,
        |hidden| {
            if hidden {
                return rpassword::read_password().context("隐藏输入失败，请检查终端");
            }
            let mut line = String::new();
            ensure!(io::stdin().read_line(&mut line)? != 0, "输入已中断");
            Ok(line.trim_end_matches(['\r', '\n']).to_owned())
        },
    )
}

fn run(
    config_path: &Path,
    admin_path: &Path,
    visitor_path: &Path,
    mode: &str,
    tty: &mut impl Write,
    mut read: impl FnMut(bool) -> Result<String>,
) -> Result<()> {
    let mut ask = |prompt: &str, hidden: bool| -> Result<String> {
        write!(tty, "{prompt}")?;
        tty.flush()?;
        let value = read(hidden)?;
        ensure!(!value.contains(['\n', '\r']), "每个配置项只能输入一行");
        Ok(value)
    };
    if matches!(mode, "hub" | "bot") {
        let existing = if mode == "bot" {
            Some(Config::load(config_path)?)
        } else {
            None
        };
        let domain = match &existing {
            Some(cfg) => cfg.public_url.clone(),
            None => ask("总控域名（例如 notify.example.com）：", false)?,
        };
        let domain = domain.trim();
        let prefix = if domain.contains("://") {
            ""
        } else {
            "https://"
        };
        let token = if existing.is_some() {
            let token = ask("Telegram Bot Token（不回显）：", true)?;
            ensure!(!token.trim().is_empty(), "Bot Token 不能为空");
            token
        } else {
            ask(
                "Telegram Bot Token（不回显，回车跳过，稍后用 --setup-bot 配置）：",
                true,
            )?
        };
        let (owner, chat) = if token.trim().is_empty() {
            (String::new(), String::new())
        } else {
            (
                ask("管理员 Telegram 数字 ID：", false)?,
                ask("SSH 通知 Chat ID（回车使用管理员 ID）：", false)?,
            )
        };
        let name = match existing {
            Some(cfg) => cfg.server_name,
            None => ask("服务器名称（回车使用「主控」）：", false)?,
        };
        let chat = if chat.trim().is_empty() {
            &owner
        } else {
            &chat
        };
        let name = if name.trim().is_empty() {
            "主控"
        } else {
            &name
        };
        // Same normalization and validation as the existing systemd installer.
        let fields = format!("{prefix}{domain}\n{token}\n{owner}\n{chat}\n{name}\n");
        let cfg = Config::from_input(fields.as_bytes(), None)?;
        return write_json(config_path, &cfg);
    }
    ensure!(
        matches!(mode, "admin" | "visitor"),
        "初始化模式须为 hub、bot、admin 或 visitor"
    );
    let cfg = Config::load(config_path)?;
    let hostname = reqwest::Url::parse(&cfg.public_url)?;
    let hostname = hostname.host_str().context("总控地址缺少主机名")?;
    let password = if mode == "admin" {
        let password = ask("新管理密码（12～128 个字符，不回显）：", true)?;
        ensure!(
            password == ask("重复管理密码（不回显）：", true)?,
            "两次密码输入不一致"
        );
        Some(password)
    } else {
        None
    };
    let target = if mode == "admin" {
        "管理面板"
    } else {
        "访客验证"
    };
    let keys = Keys {
        site_key: ask(&format!("{target} Turnstile Site Key："), false)?
            .trim()
            .into(),
        secret_key: ask(&format!("{target} Turnstile Secret Key（不回显）："), true)?
            .trim()
            .into(),
    };
    keys.validate()?;
    match password {
        Some(password) => admin::bind(admin_path, hostname, &password, keys, tty, || read(true)),
        None => write_json(visitor_path, &keys),
    }
}

#[cfg(test)]
mod tests;
