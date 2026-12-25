//! Local operator interface. No daemon, remote commands or shell prompts.
mod components;
mod maintenance;
mod menu;
mod pairing;
mod sources;
mod uninstall;
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use std::{
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::Command,
};

const SSH: &str = "ssh-tg-agent.service";
const CERT: &str = "lanqin-cert.service";
const TIMER: &str = "lanqin-cert.timer";
const SOCKET: &str = "lanqin-cert-helper.socket";
const HELPER: &str = "/usr/local/bin/lanqin-cert-helper";
const CTL: &str = "/usr/bin/systemctl";
const VERSION: &str = env!("CARGO_PKG_VERSION");
#[derive(Parser, Debug)]
#[command(
    name = "lanqin",
    version,
    about = "LanQin 分机 · 不传参数打开本机菜单。管理操作需 sudo。"
)]
struct Cli {
    /// 跳过已指定目标的二次确认，不能跳过配对或站点授权
    #[arg(short = 'y', long, global = true)]
    yes: bool,
    #[command(subcommand)]
    action: Option<Action>,
}
#[derive(Debug, Subcommand)]
enum Action {
    /// Internal: runs as the existing SSH Agent account, not as root.
    #[command(hide = true)]
    PairRequest {
        #[arg(long)]
        associate: bool,
    },
    /// 查看本机运行状态
    Status,
    /// 查看管理工具版本
    Version,
    /// 查看分机日志
    Logs {
        #[arg(value_enum, default_value = "all")]
        module: Module,
        #[arg(short='n',long,default_value_t=80,value_parser=clap::value_parser!(u16).range(1..=1000))]
        lines: u16,
    },
    /// 检查服务、SSH 配置与本机证书，不执行同步
    Doctor,
    /// 本机组件管理：查看、补装、修复或校验
    #[command(subcommand)]
    Components(components::Operation),
    /// SSH 登录监控（不会重启 sshd）
    #[command(subcommand)]
    Ssh(Ssh),
    /// SSL 证书与本地授权
    #[command(subcommand)]
    Cert(Cert),
    /// 管理 SSH 防护
    #[command(subcommand)]
    Fail2ban(Protection),
    /// 管理本地下载源与测速策略
    #[command(subcommand)]
    Source(sources::Manage),
    /// 从主控缓存、CDN 或 GitHub 验签安装
    Install {
        #[arg(value_enum)]
        module: Module,
        /// HTTPS 主控根地址，仅用于下载
        #[arg(long)]
        hub: Option<String>,
        /// 额外的 HTTPS 镜像目录，可重复
        #[arg(long)]
        mirror: Vec<String>,
        #[arg(long)]
        no_hardening: bool,
        #[arg(long)]
        source: Option<String>,
    },
    /// 在线验签更新；使用 --from 指定本地离线包目录
    Update {
        #[arg(value_enum, default_value = "all")]
        module: Module,
        #[arg(long, conflicts_with = "source")]
        from: Option<PathBuf>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        check: bool,
    },
    /// 卸载分机组件；all --purge 同时清除本地配对和配置
    Uninstall {
        #[command(subcommand)]
        module: Option<Remove>,
    },
}
#[derive(Debug, Copy, Clone, ValueEnum)]
enum Module {
    All,
    Ssh,
    Cert,
}
#[derive(Debug, Copy, Clone, Subcommand)]
enum Remove {
    /// 仅卸载 SSH 监控
    Ssh,
    /// 仅卸载证书组件
    Cert,
    /// 仅卸载本地管理工具和验签缓存
    Cli,
    /// 卸载所有分机程序和服务，不卸载主控或 Fail2ban
    All {
        /// 同时清理分机身份、队列、下载源和站点授权；保留线上证书和回滚备份
        #[arg(long)]
        purge: bool,
    },
}
#[derive(Debug, Subcommand)]
enum Ssh {
    /// 服务状态
    Status,
    /// 仅重启 SSH 监控组件
    Restart,
    /// 更换 SSH Hub 并重新配对
    Repair,
}
#[derive(Debug, Subcommand)]
enum Cert {
    /// 查看证书定时器、最近执行结果及本地套接字
    Status,
    /// 查看已授权站点、指纹、剩余天数
    List,
    /// 检查有效期、证书链、指纹和本地 HTTPS 入口
    Check,
    /// 按证书服务的隔离策略检查 Nginx 和未完成事务，不部署
    Preflight,
    /// 扫描已授权站点，本机一次确认批量迁移、恢复、检查并启动同步
    Auto,
    /// 本机交互迁移单个或多个反代站点的公开信任证书，不重载
    Trust,
    /// 确认后在隔离恢复服务内处理遗留事务，可能重载 Nginx
    Recover,
    /// 立即触发一次同步，不强制签发
    Sync,
    /// 交互追加站点授权
    Authorize,
    /// 仅撤销指定站点的本地管理授权，不吊销 CA 证书
    Revoke {
        #[arg(value_parser=parse_id)]
        id: Option<String>,
    },
    /// 重新配对证书，优先通过已授权的 SSH 分机发现 DNS 主控
    Repair,
    /// 只关联现有 SSH 和证书身份，不更换凭据或暂停托管
    Associate,
}
#[derive(Debug, Subcommand)]
enum Protection {
    /// 查看 SSH 防护
    Status,
    /// 启用受管防护
    Enable,
    /// 撤回本安装器管理的规则
    Disable,
}
fn parse_id(s: &str) -> Result<String, String> {
    if s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        Ok(s.to_owned())
    } else {
        Err("请使用 cert list 显示的完整站点 ID".into())
    }
}
fn ask(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut s = String::new();
    if io::stdin().read_line(&mut s)? == 0 {
        return Ok("0".into());
    }
    Ok(s.trim().to_owned())
}
fn confirm(yes: bool, what: &str) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    ensure!(io::stdin().is_terminal(), "非交互操作需明确目标并加 --yes");
    Ok(ask(&format!("{what} [y/N] "))?.eq_ignore_ascii_case("y"))
}
fn require_root() -> Result<()> {
    // SAFETY: geteuid only reads this process's effective identity.
    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0 {
        return Ok(());
    }
    bail!("请在 Linux 分机上使用 sudo lanqin-node 执行此操作")
}
fn fixed(program: &str) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C.UTF-8")
        .env("SYSTEMD_PAGER", "cat");
    c
}
fn run(c: &mut Command) -> Result<()> {
    let result = c
        .status()
        .with_context(|| format!("无法启动 {}", c.get_program().to_string_lossy()))?;
    ensure!(
        result.success(),
        "{} 执行失败 ({result})",
        c.get_program().to_string_lossy()
    );
    Ok(())
}
fn installed(unit: &str) -> bool {
    Path::new("/etc/systemd/system").join(unit).is_file()
}
fn require_unit(unit: &str) -> Result<()> {
    ensure!(
        installed(unit),
        "未安装 {unit}，请在 sudo lanqin-node 的「组件管理」中补装"
    );
    Ok(())
}
fn state(unit: &str) -> String {
    if !installed(unit) {
        return "未安装".into();
    }
    match fixed(CTL).args(["is-active", unit]).output() {
        Ok(out) if !out.stdout.is_empty() => String::from_utf8_lossy(&out.stdout).trim().into(),
        _ => "未知".into(),
    }
}
fn status() {
    println!("LanQin 分机  v{VERSION}");
    if let Ok(host) = std::fs::read_to_string("/etc/hostname") {
        let host = host.trim();
        if !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            println!("  本机名称：{host}");
        }
    }
    println!("  SSH 监控：{}", state(SSH));
    println!(
        "  证书定时器：{}　Helper 套接字：{}",
        state(TIMER),
        state(SOCKET)
    )
}
fn show(unit: &str) -> Result<()> {
    require_unit(unit)?;
    run(fixed(CTL).args(["show","--no-pager","--property=Id,ActiveState,SubState,Result,ExecMainStatus,ExecMainExitTimestamp,NextElapseUSecMonotonic",unit]))
}
fn doctor() -> Result<()> {
    let mut failed = false;
    let mut test = |name: &str, ok: bool| {
        println!("{}  {name}", if ok { "[通过]" } else { "[异常]" });
        failed |= !ok;
    };
    test("分机组件已安装", installed(SSH) || installed(TIMER));
    if installed(SSH) {
        test("SSH 监控服务", state(SSH) == "active");
        test(
            "SSH 监控配置",
            run(fixed("/usr/local/bin/ssh-tg-agent").arg("check")).is_ok(),
        )
    }
    if installed(TIMER) {
        test("证书定时器", state(TIMER) == "active");
        test("Helper 套接字", state(SOCKET) == "active");
        test(
            "证书配对配置",
            Path::new("/var/lib/lanqin-cert/agent.json").is_file(),
        );
        test(
            "同步服务无失败记录",
            matches!(state(CERT).as_str(), "active" | "inactive" | "activating"),
        );
        test(
            "证书与本地 HTTPS 入口",
            run(fixed(HELPER).arg("check")).is_ok(),
        )
    }
    test(
        "独立发行签名",
        maintenance::verified(Path::new(maintenance::CACHE)).is_ok(),
    );
    ensure!(!failed, "请检查异常项");
    Ok(())
}
fn execute(action: Action, yes: bool) -> Result<()> {
    match action {
        Action::PairRequest { associate } => return pairing::request(associate),
        Action::Version => {
            println!("LanQin Node {VERSION}");
            return Ok(());
        }
        Action::Status => {
            status();
            return Ok(());
        }
        Action::Ssh(Ssh::Status) => return show(SSH),
        Action::Cert(Cert::Status) => {
            show(TIMER)?;
            show(SOCKET)?;
            return show(CERT);
        }
        _ => require_root()?,
    }
    match action {
        Action::Doctor => doctor(),
        Action::Components(op) => components::execute(op, yes),
        Action::Logs { module, lines } => {
            let mut c = fixed("/usr/bin/journalctl");
            c.args(["--no-pager", "-n", &lines.to_string()]);
            if matches!(module, Module::Ssh | Module::All) {
                c.args(["-u", SSH]);
            }
            if matches!(module, Module::Cert | Module::All) {
                c.args([
                    "-u",
                    CERT,
                    "-u",
                    "lanqin-cert-helper@*.service",
                    "-u",
                    "lanqin-cert-recover.service",
                ]);
            }
            run(&mut c)
        }
        Action::Ssh(Ssh::Restart) => {
            require_unit(SSH)?;
            run(fixed(CTL).args(["restart", SSH]))
        }
        Action::Cert(Cert::Associate) => {
            ensure!(io::stdin().is_terminal(), "请在分机本机终端确认关联");
            require_unit(CERT)?;
            require_unit(SSH)?;
            maintenance::guard_ssh_host()?;
            let bundle = maintenance::verified(Path::new(maintenance::CACHE))?;
            maintenance::script(&bundle, "node-install.sh", &["--cert-associate"])
        }
        Action::Cert(Cert::Preflight) => run(fixed(HELPER).arg("preflight")),
        Action::Cert(Cert::Auto) => {
            ensure!(
                !yes && io::stdin().is_terminal(),
                "必须本机交互确认，不接受 --yes"
            );
            for unit in [TIMER, SOCKET, CERT, "lanqin-cert-recover.service"] {
                require_unit(unit)?;
            }
            run(fixed(HELPER).arg("auto"))
        }
        Action::Cert(Cert::Trust) => {
            ensure!(
                !yes && io::stdin().is_terminal(),
                "必须本机交互确认，不接受 --yes"
            );
            run(fixed(HELPER).arg("trust"))
        }
        Action::Cert(Cert::Recover) => {
            ensure!(
                !yes && io::stdin().is_terminal(),
                "必须本机交互确认，不接受 --yes"
            );
            let journal = Path::new("/var/lib/lanqin-helper/journal");
            if !journal.try_exists()? {
                println!("没有未完成的证书部署事务。");
                return Ok(());
            }
            let unit = "lanqin-cert-recover.service";
            require_unit(unit)?;
            ensure!(
                state(TIMER) == "inactive" && matches!(state(CERT).as_str(), "inactive" | "failed"),
                "请先暂停定时器并等待同步结束：sudo systemctl stop lanqin-cert.timer"
            );
            if confirm(
                false,
                "已核对备份、确认无其他程序写入证书？恢复可能还原旧证书并重载 Nginx。继续？",
            )? {
                run(fixed(CTL).args(["start", unit]))?;
                ensure!(
                    !journal.try_exists()?,
                    "恢复未完成，请保留 journal 和备份并查看证书日志"
                );
                println!(
                    "已处理遗留事务，不代表新证书部署成功。请执行 sudo lanqin-node cert check，确认后执行 sudo systemctl start lanqin-cert-helper.socket lanqin-cert.timer 并核对主控计划。"
                );
            }
            Ok(())
        }
        Action::Cert(Cert::Sync) => {
            require_unit(CERT)?;
            ensure!(
                !Path::new("/var/lib/lanqin-helper/journal").try_exists()?,
                "有未完成的证书事务；请先执行 sudo lanqin-node cert preflight，勿删除 journal"
            );
            run(fixed(CTL).args(["start", CERT]))
                .context("同步或部署未完成，请执行 sudo lanqin-node logs cert -n 40")?;
            println!("本轮同步结束。部署结果请查看主控站点状态；签发中的任务会在后续同步处理。");
            Ok(())
        }
        Action::Cert(Cert::List | Cert::Check | Cert::Authorize) => {
            require_unit(CERT)?;
            let op = match action {
                Action::Cert(Cert::List) => "list",
                Action::Cert(Cert::Check) => "check",
                _ => "authorize",
            };
            if op == "authorize" {
                ensure!(io::stdin().is_terminal(), "新增授权必须在本机终端逐项确认")
            }
            run(fixed(HELPER).arg(op))
        }
        Action::Cert(Cert::Revoke { id }) => {
            require_unit(CERT)?;
            ensure!(id.is_some() || !yes, "--yes 必须同时指定完整站点 ID");
            ensure!(
                yes || io::stdin().is_terminal(),
                "请在本机确认，或指定站点 ID 和 --yes"
            );
            let mut c = fixed(HELPER);
            c.arg("revoke");
            if let Some(id) = id {
                c.arg(id);
            }
            if yes {
                c.arg("--yes");
            }
            run(&mut c)
        }
        Action::Ssh(Ssh::Repair) | Action::Cert(Cert::Repair) => {
            maintenance::repair(matches!(action, Action::Ssh(_)), yes)
        }
        Action::Fail2ban(mode) => maintenance::protect(mode, yes),
        Action::Source(op) => sources::manage(op),
        Action::Install {
            module,
            hub,
            mirror,
            no_hardening,
            source,
        } => sources::install(module, hub, mirror, no_hardening, source.as_deref(), yes),
        Action::Update {
            module,
            from,
            source,
            check,
        } => maintenance::update(module, from.as_deref(), source.as_deref(), check, yes),
        Action::Uninstall { module } => maintenance::uninstall(module, yes),
        _ => unreachable!(),
    }
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.action {
        Some(action) => execute(action, cli.yes),
        None => menu::open(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_commands() {
        for args in [
            "exec date",
            "ssh restart sshd",
            "cert revoke ../site",
            "cert sync --force",
            "cert auto --path /tmp/cert",
            "cert auto --force",
            "cert auto example.org",
            "cert trust --path /tmp/key",
            "cert trust /etc/example",
            "cert recover --force",
            "logs -n 1001",
            "uninstall --purge",
            "uninstall ssh --purge",
            "uninstall cert --purge",
            "uninstall cli --purge",
            "uninstall all --force",
            "update --url https://example.org",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("lanqin").chain(args.split_ascii_whitespace()))
                    .is_err()
            )
        }
        assert!(parse_id(&"a".repeat(64)).is_ok());
        assert!(
            Cli::try_parse_from(["lanqin", "cert", "revoke", &"a".repeat(64), "--yes"])
                .unwrap()
                .yes
        );
    }
}
