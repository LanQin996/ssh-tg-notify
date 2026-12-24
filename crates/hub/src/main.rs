//! Central SSH notification hub.
mod admin;
mod api;
mod bootstrap;
mod bot;
mod cli;
mod config;
mod database;
mod nodes;
mod panel;
mod presence;
mod relay;
mod settings;
#[cfg(test)]
mod tests;
mod turnstile;
mod ui;
mod visitor;
mod wizard;

use anyhow::{Context, Result};
use clap::Parser;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::mpsc, task::JoinSet};

/// Never allow a broken optional component to stop SSH ingestion. JoinSet aborts
/// its child on drop, so restarting delivery cannot leave an old poller running.
async fn supervise<F, Task>(name: &'static str, worker: F)
where
    F: Fn() -> Task,
    Task: Future<Output = Result<()>> + Send + 'static,
{
    let mut child = JoinSet::new();
    loop {
        child.spawn(worker());
        let _ = child.join_next().await;
        eprintln!("{name}任务已停止，3 秒后重启");
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

fn web_services(
    cfg: &config::Config,
    db: database::Db,
    admin_path: &Path,
    visitor_path: &Path,
) -> (axum::Router, Option<Arc<visitor::Gate>>) {
    let mut app = api::router(db.clone());
    let admin = match admin_path.try_exists() {
        Ok(false) => None,
        _ => match ssh_tg_common::read_json::<admin::Admin>(admin_path).and_then(|a| {
            a.validate()?;
            Ok(a)
        }) {
            Ok(a) => Some(a),
            Err(_) => {
                eprintln!("管理面板配置无效，仅停用面板。请检查 admin.json。");
                None
            }
        },
    };
    // An invalid explicit visitor file must not silently select a different key.
    let keys = match visitor_path.try_exists() {
        Ok(false) => admin.as_ref().map(admin::Admin::turnstile_keys),
        _ => match ssh_tg_common::read_json::<turnstile::Keys>(visitor_path).and_then(|keys| {
            keys.validate()?;
            Ok(keys)
        }) {
            Ok(keys) => Some(keys),
            Err(_) => {
                eprintln!("访客验证配置无效，请检查 visitor.json。");
                None
            }
        },
    };
    let panel = admin.and_then(|a| match panel::router(a, db.clone(), cfg) {
        Ok(panel) => Some(panel),
        Err(_) => {
            eprintln!("面板初始化失败，已停用面板。");
            None
        }
    });
    let enabled = keys.is_some();
    let gate = match visitor::Gate::new(cfg, db, keys, panel.is_some()) {
        Ok(gate) => Arc::new(gate),
        Err(_) => {
            eprintln!("私聊和页面初始化失败，仍接受分机上报。");
            return (app, None);
        }
    };
    if enabled || panel.is_some() {
        app = app.merge(visitor::router(gate.clone()));
    }
    if !enabled {
        eprintln!(
            "未配置有效 Turnstile，暂不转发访客消息。请运行 sudo bash install.sh --setup-visitor。"
        );
    }
    if let Some(panel) = panel {
        app = app.merge(panel);
        eprintln!("已开启管理面板，强制执行密码、动态码与 Turnstile 验证");
    }
    (app, Some(gate))
}

async fn notifications(
    cfg: Arc<config::Config>,
    db: database::Db,
    gate: Option<Arc<visitor::Gate>>,
) -> Result<()> {
    let telegram = bot::Telegram::new(&cfg)?;
    let (tx, rx) = mpsc::channel(8);
    let mut relay_task = JoinSet::new();
    if let Some(gate) = gate {
        let bot = telegram.clone();
        let sender = tx.clone();
        relay_task.spawn(supervise("私聊轮询", move || {
            relay::poll(bot.clone(), sender.clone(), gate.clone())
        }));
    }
    // Keep the original sender alive even if the relay is disabled or restarting.
    bot::deliver(db, telegram, cfg.chat_id.clone(), rx).await
}

async fn serve(
    cfg: config::Config,
    conn: rusqlite::Connection,
    admin_config: std::path::PathBuf,
    visitor_config: std::path::PathBuf,
    container: bool,
) -> Result<()> {
    let address = if container {
        "0.0.0.0:8787"
    } else {
        "127.0.0.1:8787"
    };
    let listener = TcpListener::bind(address)
        .await
        .context("总控端口已被占用")?;
    if database::cleanup(&conn).is_err() {
        eprintln!("启动清理失败，稍后重试。");
    }
    // Set the grace window before accepting any heartbeat, not in a racing task.
    presence::start_grace(&conn)?;
    let db = database::Db::new(conn);
    let (app, gate) = web_services(&cfg, db.clone(), &admin_config, &visitor_config);
    let mut background = JoinSet::new();
    let maintenance = db.clone();
    background.spawn(supervise("数据清理", move || {
        database::maintain(maintenance.clone())
    }));
    let heartbeats = db.clone();
    background.spawn(supervise("分机监控", move || {
        presence::monitor(heartbeats.clone())
    }));
    let cfg = Arc::new(cfg);
    background.spawn(supervise("消息投递", move || {
        notifications(cfg.clone(), db.clone(), gate.clone())
    }));
    eprintln!("总控已启动，监听 {address}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await
        .context("HTTP 服务停止")
}

// The scratch container runs this process as PID 1. Listen for Docker's SIGTERM
// explicitly and let in-flight HTTP writes finish before releasing SQLite.
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => (),
                _ = tokio::signal::ctrl_c() => (),
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    cli::Cli::parse().execute().await
}
