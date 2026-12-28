//! Local component inventory. Service health, installed files and retained
//! identities are separate: a stopped service is not an unpaired machine.
use super::*;
use std::fs;
use tempfile::TempDir;

#[derive(Debug, Subcommand)]
pub enum Operation {
    /// 查看安装状态及服务健康情况
    List,
    /// 与本机已验签发行包逐文件比对（不启动服务）
    Check,
    /// 补装缺失的组件，优先使用本机签名缓存
    Install {
        #[arg(value_enum)]
        target: Component,
    },
    /// 重装程序与服务，保留配对和站点授权，不换绑
    Repair {
        #[arg(value_enum)]
        target: Component,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Component {
    Ssh,
    Cert,
}
const BIN: &str = "/usr/local/bin/";
const UNITS: &str = "/etc/systemd/system/";
const SSH_FILES: &[&str] = &["ssh-tg-agent", SSH];
const CERT_FILES: &[&str] = &[
    "lanqin-cert-agent",
    "lanqin-cert-helper",
    CERT,
    TIMER,
    SOCKET,
    "lanqin-cert-helper@.service",
    "lanqin-cert-recover.service",
    NATIVE,
];
const SSH_ID: &str = "/etc/ssh-tg/agent.json";
const CERT_ID: &str = "/var/lib/lanqin-cert/agent.json";
pub(super) const SITES: &str = "/etc/lanqin-cert/sites.json";
const FAIL2BAN: &str = "/usr/bin/fail2ban-client";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Missing,
    Retained,
    Incomplete,
    Stopped,
    Failed,
    Running,
}
impl Health {
    fn label(self) -> &'static str {
        match self {
            Self::Missing => "未安装",
            Self::Retained => "已卸载 · 保留原配对",
            Self::Incomplete => "安装不完整",
            Self::Stopped => "已安装 · 未运行",
            Self::Failed => "已安装 · 服务异常",
            Self::Running => "已安装 · 运行中",
        }
    }
    pub fn absent(self) -> bool {
        matches!(self, Self::Missing | Self::Retained)
    }
}
impl Component {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH 登录监控",
            Self::Cert => "SSL 证书管理",
        }
    }
    pub(super) fn files(self) -> &'static [&'static str] {
        match self {
            Self::Ssh => SSH_FILES,
            Self::Cert => CERT_FILES,
        }
    }
    pub(super) fn identity(self) -> &'static str {
        match self {
            Self::Ssh => SSH_ID,
            Self::Cert => CERT_ID,
        }
    }
    fn services(self) -> &'static [&'static str] {
        match self {
            Self::Ssh => &[SSH],
            Self::Cert => &[TIMER, SOCKET],
        }
    }
    pub fn health(self) -> Health {
        self.inspect(regular, state)
    }
    fn inspect(self, exists: impl Fn(&str) -> bool, service: impl Fn(&str) -> String) -> Health {
        let mut present = false;
        let mut incomplete = false;
        for &name in self.files() {
            if exists(&destination(name)) {
                present = true;
            } else if name != NATIVE {
                // Older certificate installations predate the native one-shot.
                incomplete = true;
            }
        }
        let paired = exists(self.identity());
        if !present {
            return if paired {
                Health::Retained
            } else {
                Health::Missing
            };
        }
        if incomplete || !paired || (self == Self::Cert && !exists(SITES)) {
            return Health::Incomplete;
        }
        // The one-shot cert service normally returns to inactive between polls.
        let mut result = Health::Running;
        for unit in self.services() {
            match service(unit).as_str() {
                "active" | "activating" | "reloading" => (),
                "inactive" | "deactivating" => result = Health::Stopped,
                _ => return Health::Failed,
            }
        }
        if self == Self::Cert && (service(CERT) == "failed" || service(NATIVE) == "failed") {
            return Health::Failed;
        }
        result
    }
    pub fn action(self, health: Health) -> Operation {
        if health.absent() {
            Operation::Install { target: self }
        } else {
            Operation::Repair { target: self }
        }
    }
}
pub(super) fn destination(name: &str) -> String {
    format!("{}{name}", if name.contains('.') { UNITS } else { BIN })
}
fn regular(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}
fn fail2ban() -> &'static str {
    if !Path::new(FAIL2BAN).is_file() {
        return "未安装";
    }
    if fixed(FAIL2BAN)
        .args(["status", "sshd"])
        .output()
        .is_ok_and(|s| s.status.success())
    {
        "已安装 · SSH 防护运行中"
    } else {
        "已安装 · SSH 防护未确认"
    }
}
pub fn inventory() -> [(Component, Health); 2] {
    let rows = [Component::Ssh, Component::Cert].map(|target| (target, target.health()));
    for (target, health) in rows {
        println!("  {}：{}", target.label(), health.label())
    }
    println!("  Fail2ban：{}", fail2ban());
    rows
}
fn cache() -> Result<TempDir> {
    let release = maintenance::verified(Path::new(maintenance::CACHE))?;
    sources::version(&release)?;
    Ok(release)
}
// The CLI and each installed component can be updated independently.
// A matching CLI version is not evidence that a previous upgrade finished.
pub(super) fn differs(target: Component, release: &TempDir, verbose: bool) -> Result<bool> {
    if target == Component::Ssh {
        run(fixed("/usr/bin/tar")
            .current_dir(release.path())
            .args(["--no-same-owner", "-xzf", maintenance::AGENT_PACKAGE, "--"])
            .args(SSH_FILES))?;
    }
    let mut changed = false;
    for &name in target.files() {
        let path = destination(name);
        let source = release.path().join(name);
        if name == NATIVE && !source.try_exists()? {
            continue; // Legacy signed bundle.
        }
        let expected = fs::read(source)?;
        let valid = matches_file(Path::new(&path), &expected, path.starts_with(BIN));
        if !valid {
            println!("[缺失、权限异常或内容不同] {path}");
            changed = true;
        } else if verbose {
            println!("[一致] {path}");
        }
    }
    Ok(changed)
}

fn check() -> Result<()> {
    let release = cache().context("本机发行包不可用或验签失败；请先恢复签名缓存")?;
    println!(
        "比对基准：已验签 v{}。单独更新过的组件可能版本不同。",
        sources::version(&release)?
    );
    let mut errors = 0;
    for target in [Component::Ssh, Component::Cert] {
        if target.health().absent() {
            println!("{}：未安装，跳过", target.label());
            continue;
        }
        if differs(target, &release, true)? {
            errors += 1;
        }
        if target.health() == Health::Incomplete {
            println!("{}：请检查配对和授权文件", target.label());
            errors += 1
        }
    }
    ensure!(errors == 0, "检查发现异常，请核对版本后按组件修复");
    Ok(())
}
fn matches_file(path: &Path, expected: &[u8], executable: bool) -> bool {
    let Ok(m) = fs::symlink_metadata(path) else {
        return false;
    };
    if !m.is_file() || m.len() != expected.len() as u64 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.uid() != 0 || m.mode() & 0o6022 != 0 || (executable && m.mode() & 0o100 == 0) {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = executable;
    fs::read(path).is_ok_and(|v| v == expected)
}
fn arguments(target: Component, paired: bool) -> &'static [&'static str] {
    match (target, paired) {
        (Component::Ssh, false) => &["--signed-ssh", "--no-hardening"],
        (Component::Ssh, true) => &["--signed-ssh-update"],
        (Component::Cert, _) => &["--cert"],
    }
}
fn apply(target: Component, repair: bool, yes: bool) -> Result<()> {
    let health = target.health();
    if !repair && !health.absent() {
        println!(
            "{} 已有安装记录，请在组件管理中选择修复或重装。",
            target.label()
        );
        return Ok(());
    }
    ensure!(!repair || !health.absent(), "未安装，请先选择补装");
    if target == Component::Ssh {
        maintenance::guard_ssh_host()?
    }
    let identity = target.identity();
    let paired = regular(identity);
    for path in [identity, SITES] {
        if path == SITES && target != Component::Cert {
            continue;
        }
        if let Err(err) = fs::symlink_metadata(path) {
            if err.kind() == io::ErrorKind::NotFound {
                continue;
            }
            return Err(err.into());
        }
        ensure!(
            regular(path),
            "{path} 不是有效普通文件，请先手动核对，不覆盖原配置"
        );
    }
    if !paired || (target == Component::Cert && !regular(SITES)) {
        ensure!(
            io::stdin().is_terminal(),
            "需要在分机终端完成配对或站点授权"
        );
    }
    let op = if repair { "修复/重装" } else { "补装" };
    let note = if paired {
        "保留原配对"
    } else if target == Component::Cert && regular(SSH_ID) {
        "将尝试通过已配对的 SSH 分机发现 DNS，在 DNS 面板确认即可"
    } else {
        "需输入对应主控地址和一次性配对码"
    };
    println!("{note}。只处理所选组件，不修改 Fail2ban 或另一组件的配置。服务可能短暂中断。");
    if !confirm(yes, &format!("确认{op}{}？", target.label()))? {
        return Ok(());
    }
    let release = match cache() {
        Ok(v) => v,
        Err(_) => {
            if !confirm(yes, "本机签名缓存不可用，改用已配置的在线源下载并验签？")?
            {
                return Ok(());
            }
            sources::online(None)?
        }
    };
    println!("使用已验签分机包 v{}", sources::version(&release)?);
    maintenance::script(&release, "node-install.sh", arguments(target, paired))?;
    let after = target.health();
    println!("{}：{}", target.label(), after.label());
    ensure!(after == Health::Running, "组件未正常运行，请检查分机日志");
    Ok(())
}
pub fn execute(op: Operation, yes: bool) -> Result<()> {
    match op {
        Operation::List => {
            inventory();
            Ok(())
        }
        Operation::Check => check(),
        Operation::Install { target } => apply(target, false, yes),
        Operation::Repair { target } => apply(target, true, yes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn component_inventory_does_not_confuse_idle_and_missing() {
        let cert = Component::Cert;
        let active = |_: &str| "active".to_owned();
        assert_eq!(
            cert.inspect(
                |_| true,
                |unit| if unit == NATIVE {
                    "failed".into()
                } else {
                    active(unit)
                }
            ),
            Health::Failed
        );
        assert_eq!(cert.inspect(|_| false, active), Health::Missing);
        assert_eq!(cert.inspect(|p| p == CERT_ID, active), Health::Retained);
        assert_eq!(cert.inspect(|p| p != HELPER, active), Health::Incomplete);
        assert_eq!(cert.inspect(|p| p != SITES, active), Health::Incomplete);
        assert!(cert.files().contains(&NATIVE));
        assert_eq!(
            cert.inspect(|p| p != destination(NATIVE), active),
            Health::Running
        );
        assert_eq!(
            cert.inspect(
                |_| true,
                |unit| if unit == CERT {
                    "inactive".into()
                } else {
                    active(unit)
                }
            ),
            Health::Running
        );
        assert_eq!(
            cert.inspect(
                |_| true,
                |unit| if unit == CERT {
                    "failed".into()
                } else {
                    active(unit)
                }
            ),
            Health::Failed
        );
        assert_eq!(
            Component::Ssh.inspect(|_| true, |_| "inactive".into()),
            Health::Stopped
        );
    }
    #[test]
    fn repair_never_rebinds() {
        assert_eq!(arguments(Component::Ssh, true), ["--signed-ssh-update"]);
        assert_eq!(
            arguments(Component::Ssh, false),
            ["--signed-ssh", "--no-hardening"]
        );
        assert_eq!(arguments(Component::Cert, true), ["--cert"]);
        assert!(matches!(
            Component::Ssh.action(Health::Retained),
            Operation::Install { .. }
        ));
        assert!(matches!(
            Component::Cert.action(Health::Incomplete),
            Operation::Repair { .. }
        ));
    }
}
