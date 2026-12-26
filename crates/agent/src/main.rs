//! SSH login journal agent.
mod health;
mod journal;
mod parser;
mod queue;
mod report;

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use ssh_tg_common::{AgentConfig, http_client, read_json, write_json};
use std::{io, path::PathBuf};

#[derive(Parser)]
#[command(version, about = "SSH 登录通知分机")]
struct Cli {
    #[arg(long, global = true, default_value = "/etc/ssh-tg/agent.json")]
    config: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// 从标准输入读取一次性配对码，不把密钥写入命令行参数
    Enroll {
        #[arg(long)]
        hub: String,
    },
    /// 检查配置文件
    Check,
    /// 后台监听 SSH 登录
    Run {
        #[arg(long, default_value = "/var/lib/ssh-tg-agent/queue.json")]
        queue: PathBuf,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Cli::parse();
    if let Action::Enroll { hub } = args.command {
        ensure!(!args.config.try_exists()?, "分机已配置，拒绝覆盖");
        let mut code = String::new();
        io::stdin().read_line(&mut code)?;
        let cfg = report::enroll(&http_client()?, &hub, code.trim().into()).await?;
        write_json(&args.config, &cfg)?;
        println!("配对成功，分机 ID：{}", cfg.node_id);
        return Ok(());
    }
    let mut cfg: AgentConfig = read_json(&args.config)?;
    cfg.validate()?;
    if let Action::Run { queue } = args.command {
        let queue = queue::Queue::open(queue, &cfg)?;
        let client = http_client()?;
        eprintln!("监听 SSH 登录，分机 ID：{}", cfg.node_id);
        tokio::try_join!(
            journal::watch(&queue),
            report::drain(&client, &cfg, &queue),
            report::heartbeats(&client, &cfg, &queue)
        )?;
    }
    Ok(())
}
