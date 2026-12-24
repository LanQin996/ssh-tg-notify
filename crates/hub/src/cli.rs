use crate::{admin, bot::Telegram, config::Config, database, nodes};
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use rusqlite::{Connection, params};
use ssh_tg_common::{DAY, LOOPBACK, http_client, now, timestamp, write_json};
use std::{io, net::IpAddr, path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(version, about = "SSH 通知与 Telegram 私聊总控")]
pub struct Cli {
    #[arg(long, global = true, default_value = "/etc/ssh-tg/hub.json")]
    config: PathBuf,
    #[arg(long, global = true, default_value = "/etc/ssh-tg/admin.json")]
    admin_config: PathBuf,
    #[arg(long, global = true, default_value = "/etc/ssh-tg/visitor.json")]
    visitor_config: PathBuf,
    #[arg(long, global = true, default_value = "/var/lib/ssh-tg-hub/hub.db")]
    db: PathBuf,
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// 启动总控服务；默认仅监听本机 127.0.0.1:8787
    Run {
        /// 只用于容器桥接网络，在容器内监听 0.0.0.0:8787
        #[arg(long)]
        container: bool,
    },
    /// 检查本机 HTTP 服务，不打开数据库或访问外网
    Health,
    /// 仅在空白 Web 部署中签发十分钟有效的首次初始化码
    SetupCode { public_url: String },
    /// 仅用于 Web 首启部署；在交互终端重置管理员，完成后需重启主控
    ResetWebAdmin,
    /// 在临时交互容器中初始化主控或验证信息
    DockerSetup {
        #[arg(value_parser=["hub", "bot", "admin", "visitor"])]
        mode: String,
    },
    /// 仅配置 Telegram，保留总控地址和服务器名称
    SetupBot,
    /// 通过安装脚本初始化或重设面板密码、动态口令和 Turnstile
    SetupAdmin,
    /// 仅配置访客 Turnstile，不启用管理面板
    SetupVisitor,
    /// 安装时从标准输入读取配置，支持沿用旧版配置字段
    Configure {
        #[arg(long)]
        legacy: Option<PathBuf>,
    },
    /// 验证 Telegram 连通性并发送测试通知
    Check {
        /// 允许安装时跳过尚未配置的 Telegram
        #[arg(long)]
        if_configured: bool,
    },
    /// 建立数据库并可选导入旧版回复映射
    Init {
        #[arg(long)]
        legacy_dir: Option<PathBuf>,
    },
    /// 生成本机分机的私有配置，不经过公网
    InitLocal {
        #[arg(long)]
        out: PathBuf,
    },
    /// 管理分机
    Node {
        #[command(subcommand)]
        action: Node,
    },
    /// 查询最近 1 至 180 天的登录历史（默认 30 天，最多 100 条）
    Logs(Filter),
    /// 总控状态和待发送数
    Status,
}

#[derive(Subcommand)]
enum Node {
    /// 添加分机，输出有效期 10 分钟的一键安装命令
    Add {
        name: String,
        /// 跳过新装分机时的 SSH Fail2ban 防护
        #[arg(long)]
        no_hardening: bool,
    },
    /// 为尚未配对的分机重新签发配对码
    Pair {
        id: i64,
        /// 跳过新装分机时的 SSH Fail2ban 防护
        #[arg(long)]
        no_hardening: bool,
    },
    List,
    Info {
        id: i64,
    },
    Rename {
        id: i64,
        name: String,
    },
    Revoke {
        id: i64,
    },
}

#[derive(clap::Args)]
struct Filter {
    #[arg(long)]
    node: Option<i64>,
    #[arg(long)]
    user: Option<String>,
    #[arg(long)]
    ip: Option<IpAddr>,
    #[arg(long,default_value_t=30,value_parser=clap::value_parser!(i64).range(1..=180))]
    days: i64,
    #[arg(long,default_value_t=100,value_parser=clap::value_parser!(i64).range(1..=10000))]
    limit: i64,
}

fn logs(db: &Connection, f: Filter) -> Result<()> {
    let mut stmt = db.prepare(
        "SELECT n.name,l.username,l.ip,l.port,l.method,l.occurred,l.utc_offset,l.sent
        FROM logins l JOIN nodes n ON n.id=l.node WHERE occurred>=?1 AND (?2 IS NULL OR l.node=?2)
        AND (?3 IS NULL OR l.username=?3) AND (?4 IS NULL OR l.ip=?4) ORDER BY l.occurred DESC,l.seq DESC LIMIT ?5",
    )?;
    let mut rows = stmt.query(params![
        now() - f.days * DAY,
        f.node,
        f.user,
        f.ip.map(|ip| ip.to_string()),
        f.limit
    ])?;
    println!("时间\t服务器\t登录用户\t来源 IP\t端口\t认证方式\t投递状态");
    while let Some(r) = rows.next()? {
        let at = timestamp(r.get(5)?, r.get(6)?);
        let state = match r.get::<_, Option<i64>>(7)? {
            None => "待发送",
            Some(0) => "仅记录",
            Some(_) => "已发送",
        };
        println!(
            "{at}\t{}\t{}\t{}\t{}\t{}\t{state}",
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, u16>(3)?,
            r.get::<_, String>(4)?
        );
    }
    Ok(())
}

fn manage(conn: &Connection, cfg: &Config, action: Node) -> Result<()> {
    let ((id, code), hardening) = match action {
        Node::Add { name, no_hardening } => (nodes::add(conn, &name)?, !no_hardening),
        Node::Pair { id, no_hardening } => ((id, nodes::reissue(conn, id)?), !no_hardening),
        Node::List => return nodes::list(conn, None),
        Node::Info { id } => return nodes::list(conn, Some(id)),
        Node::Rename { id, name } => {
            nodes::rename(conn, id, &name)?;
            return nodes::list(conn, Some(id));
        }
        Node::Revoke { id } => {
            nodes::revoke(conn, id)?;
            println!("已撤销分机 {id}");
            return Ok(());
        }
    };
    let name: String = conn.query_row("SELECT name FROM nodes WHERE id=?", [id], |r| r.get(0))?;
    let command = crate::bootstrap::command(&cfg.public_url, &code, hardening)?;
    let policy = if hardening {
        "新装时尝试从系统源安装 Fail2ban，仅防护 SSH；同一 IP 10 分钟内失败 5 次，临时封禁 10 分钟。不覆盖已有配置，不修改 SSH 配置。"
    } else {
        "本次安装跳过 Fail2ban。"
    };
    println!(
        "分机 ID：{id}\n服务器名称：{name}\n{policy}\n复制下一整行到目标服务器运行（仅限一次，10 分钟内有效）：\n{command}"
    );
    Ok(())
}

async fn healthy() -> bool {
    let Ok(client) = http_client() else {
        return false;
    };
    let Ok(response) = client
        .get(format!("{LOOPBACK}/health"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
    else {
        return false;
    };
    response.status().is_success()
        && response
            .json::<serde_json::Value>()
            .await
            .is_ok_and(|body| body["ok"] == true)
}

async fn status(conn: &Connection) -> Result<()> {
    let up = healthy().await;
    let (nodes, online, waiting): (i64, i64, i64) = conn.query_row(
        "SELECT count(*),count(CASE WHEN seen>=? THEN 1 END),
        (SELECT count(*) FROM logins WHERE sent IS NULL)
        FROM nodes WHERE revoked=0 AND secret_hash IS NOT NULL",
        [now() - 180],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    println!(
        "总控 API：{}\n分机：{online}/{nodes} 在线\n待发送登录通知：{waiting}",
        if up { "在线" } else { "离线" }
    );
    match crate::presence::pending_count(conn) {
        Ok(count) => println!("待发送上下线提醒：{count}"),
        Err(_) => eprintln!("无法读取分机提醒队列，请检查功能设置。"),
    }
    ensure!(up, "无法连接本地总控 API");
    Ok(())
}

impl Cli {
    pub async fn execute(mut self) -> Result<()> {
        if let Action::Health = self.command {
            ensure!(healthy().await, "总控健康检查失败");
            return Ok(());
        }
        let wizard = match &self.command {
            Action::DockerSetup { mode } => Some(mode.as_str()),
            Action::SetupBot => Some("bot"),
            _ => None,
        };
        if let Some(mode) = wizard {
            return crate::wizard::configure(
                &self.config,
                &self.admin_config,
                &self.visitor_config,
                mode,
            );
        }
        if let Action::Configure { legacy } = self.command {
            ensure!(!self.config.try_exists()?, "配置文件已存在，拒绝覆盖");
            let cfg = Config::from_input(io::stdin().lock(), legacy.as_deref())?;
            return write_json(&self.config, &cfg);
        }
        let file = self.config.try_exists()?;
        if file && let Some(dir) = std::env::var_os("SSH_TG_WEB_DIR") {
            ensure!(
                !PathBuf::from(dir).join("hub.db").try_exists()?,
                "同时发现 Web 数据卷和文件配置，拒绝混用，请确认部署方式"
            );
        }
        if !file && let Some(dir) = std::env::var_os("SSH_TG_WEB_DIR") {
            ensure!(
                !self.db.try_exists()?
                    && !self.admin_config.try_exists()?
                    && !self.visitor_config.try_exists()?,
                "已有安装数据，拒绝重新初始化，请恢复原 hub.json"
            );
            self.db = PathBuf::from(dir).join("hub.db");
        }
        if let Action::SetupCode { public_url } = &self.command {
            use std::io::IsTerminal;
            ensure!(
                !file && std::env::var_os("SSH_TG_WEB_DIR").is_some() && io::stdout().is_terminal(),
                "仅可在首次 Web 部署的交互式终端签发"
            );
            let mut c = database::open(&self.db)?;
            let code = crate::onboarding::issue(&mut c, public_url)?;
            println!("初始化码（10 分钟内有效，勿分享）：{code}");
            return Ok(());
        }
        let base = if file {
            Some(Config::load(&self.config)?)
        } else {
            ensure!(
                std::env::var_os("SSH_TG_WEB_DIR").is_some(),
                "缺少 hub.json，请先初始化"
            );
            None
        };
        if let Action::Run { container } = self.command {
            return crate::serve(
                base,
                database::open(&self.db)?,
                self.admin_config,
                self.visitor_config,
                container,
            )
            .await;
        }
        let cfg = match base {
            Some(cfg) => cfg,
            None => {
                crate::onboarding::installed(&database::open(&self.db)?)?
                    .context("请先完成 Web 初始化")?
                    .0
            }
        };
        if matches!(self.command, Action::SetupVisitor) {
            return crate::visitor::configure(&self.visitor_config);
        }
        if matches!(self.command, Action::ResetWebAdmin) {
            ensure!(!file, "请使用安装脚本 --setup-admin");
            let temp = tempfile::tempdir()?;
            let hub = temp.path().join("hub.json");
            let admin = temp.path().join("admin.json");
            write_json(&hub, &cfg)?;
            crate::wizard::configure(&hub, &admin, &self.visitor_config, "admin")?;
            let account: admin::Admin = ssh_tg_common::read_json(&admin)?;
            account.validate()?;
            let mut c = database::open(&self.db)?;
            let tx = c.transaction()?;
            ensure!(
                tx.execute(
                    "UPDATE installation SET admin=? WHERE id=1",
                    [serde_json::to_string(&account)?]
                )? == 1,
                "没有已初始化的账号"
            );
            tx.execute("DELETE FROM panel_password", [])?;
            crate::control::audit(&tx, "终端重置管理员", None)?;
            tx.commit()?;
            println!(
                "管理员已重设，请立即执行 docker compose restart hub 以注销旧会话并启用新凭据。"
            );
            return Ok(());
        }
        if matches!(self.command, Action::SetupAdmin) {
            let url = reqwest::Url::parse(&cfg.public_url)?;
            let hostname = url.host_str().context("总控地址缺少主机名")?;
            return admin::configure(&self.admin_config, hostname);
        }
        if let Action::Check { if_configured } = self.command {
            let cfg = if !if_configured && self.db.try_exists()? {
                crate::control::profile(&database::open(&self.db)?, &cfg, false)?
            } else {
                cfg
            };
            if !cfg.telegram_enabled() {
                ensure!(
                    if_configured,
                    "Telegram 未配置，请先运行安装脚本 --setup-bot"
                );
                println!("Telegram 未配置，跳过测试。稍后可用 --setup-bot 开启通知。");
                return Ok(());
            }
            return Telegram::new(&cfg)?.check(&cfg).await;
        }
        let mut conn = database::open(&self.db)?;
        match self.command {
            Action::Run { .. } | Action::SetupCode { .. } | Action::ResetWebAdmin => unreachable!(),
            Action::Init { legacy_dir } => {
                if let Some(dir) = legacy_dir
                    && cfg.telegram_enabled()
                {
                    let path = dir.join(format!("relay-{}.sqlite3", cfg.scope()));
                    if path.try_exists()? {
                        let n = database::import_legacy(&mut conn, &path, &cfg.scope())?;
                        println!("已导入 {n} 个旧版私聊对应关系");
                    }
                }
                database::cleanup(&conn)
            }
            Action::InitLocal { out } => nodes::provision_local(&mut conn, &cfg.server_name, &out),
            Action::Node { action } => manage(&conn, &cfg, action),
            Action::Logs(filter) => logs(&conn, filter),
            Action::Status => {
                let cfg = crate::control::profile(&conn, &cfg, false)?;
                println!(
                    "Telegram：{}",
                    if cfg.telegram_enabled() {
                        "已配置"
                    } else {
                        "未配置（仅记录）"
                    }
                );
                status(&conn).await
            }
            Action::Check { .. }
            | Action::SetupBot
            | Action::Health
            | Action::DockerSetup { .. }
            | Action::Configure { .. }
            | Action::SetupAdmin
            | Action::SetupVisitor => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_listening_requires_an_explicit_switch() {
        let bare = Cli::try_parse_from(["hub", "run"]).unwrap();
        assert!(matches!(bare.command, Action::Run { container: false }));
        let docker = Cli::try_parse_from(["hub", "run", "--container"]).unwrap();
        assert!(matches!(docker.command, Action::Run { container: true }));
        assert!(Cli::try_parse_from(["hub", "docker-setup", "bad"]).is_err());
        assert!(Cli::try_parse_from(["hub", "health"]).is_ok());
    }
}
