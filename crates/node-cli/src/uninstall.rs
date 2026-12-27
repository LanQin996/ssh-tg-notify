//! Local-only, fixed inventory. No downloaded code, arbitrary paths or recursive
//! removal. A damaged or missing installer cache must not prevent decommissioning.
use super::*;
use components::Component;
use std::fs::{self, File, OpenOptions};

const HELPER_DATA: &str = "/var/lib/lanqin-helper";
const RECOVER: &str = "lanqin-cert-recover.service";
const ALIASES: [&str; 2] = ["/usr/local/bin/lanqin", "/usr/local/bin/lanqin-node"];

// Production always uses /. Tests use a temporary filesystem tree and never
// invoke the real service manager.
fn path(root: &Path, absolute: &str) -> PathBuf {
    root.join(absolute.strip_prefix('/').expect("absolute inventory path"))
}
fn metadata(p: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("无法检查 {}", p.display())),
    }
}
fn check_dirs(root: &Path, p: &Path) -> Result<()> {
    for parent in p.ancestors().skip(1).take_while(|v| *v != root) {
        if let Some(m) = metadata(parent)? {
            ensure!(m.is_dir(), "目录异常或为符号链接：{}", parent.display())
        }
    }
    Ok(())
}
fn regular(root: &Path, p: &Path) -> Result<bool> {
    check_dirs(root, p)?;
    let Some(m) = metadata(p)? else {
        return Ok(false);
    };
    ensure!(m.is_file(), "不是普通文件，拒绝删除：{}", p.display());
    Ok(true)
}
fn remove_file(root: &Path, p: &Path) -> Result<()> {
    if regular(root, p)? {
        fs::remove_file(p).with_context(|| format!("无法移除 {}", p.display()))?
    }
    Ok(())
}
fn lock(p: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(p)?;
    file.try_lock()
        .context("安装、更新或证书部署正在进行，请稍后再试")?;
    Ok(file)
}
fn guard(root: &Path) -> Result<()> {
    for p in [
        "/etc/ssh-tg/hub.json",
        "/etc/systemd/system/ssh-tg-hub.service",
        "/usr/local/bin/ssh-tg-hub",
    ] {
        ensure!(
            metadata(&path(root, p))?.is_none(),
            "检测到原生 SSH-TG Hub，拒绝全部卸载。需要时请仅卸载独立证书组件。"
        )
    }
    for marker in ["journal", "native-journal"] {
        ensure!(
            metadata(&path(root, HELPER_DATA).join(marker))?.is_none(),
            "存在未完成的证书部署事务（{marker}），请先在本机检查并恢复；未删除任何文件"
        );
    }
    Ok(())
}
fn purge_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut items = [
        Component::Ssh.identity(),
        Component::Cert.identity(),
        components::SITES,
        "/etc/lanqin-cert/uid",
        "/var/lib/ssh-tg-agent/queue.json",
        sources::CONFIG,
    ]
    .map(|p| path(root, p))
    .to_vec();
    let base = path(root, HELPER_DATA);
    check_dirs(root, &base.join("lock"))?;
    if base.try_exists()? {
        items.push(base.join("reload"));
        items.push(base.join("native-pending"));
        for entry in fs::read_dir(&base)? {
            let entry = entry?;
            if parse_id(&entry.file_name().to_string_lossy()).is_err() {
                continue;
            }
            ensure!(entry.file_type()?.is_dir(), "站点状态目录异常，已中止清理");
            // Do not follow any path from sites.json, and never descend into
            // rollback snapshots or touch live fullchain.pem / privkey.pem.
            items.push(entry.path().join("state"));
            items.push(entry.path().join("pending.pem"));
        }
    }
    Ok(items)
}
fn cli_files(root: &Path) -> Vec<PathBuf> {
    let cache = path(root, maintenance::CACHE);
    [
        maintenance::PACKAGE,
        &format!("{}.sig", maintenance::PACKAGE),
        "version",
    ]
    .iter()
    .map(|file| cache.join(file))
    .collect()
}
fn own_binary(root: &Path, exe: &Path) -> Result<PathBuf> {
    let binary = path(root, maintenance::HOME).join("lanqin-node");
    ensure!(
        binary == exe && regular(root, &binary)?,
        "只能从已安装的本地管理入口卸载"
    );
    Ok(binary)
}
fn remove_cli(root: &Path, binary: &Path) -> Result<()> {
    for p in cli_files(root) {
        remove_file(root, &p)?
    }
    for alias in ALIASES {
        let p = path(root, alias);
        check_dirs(root, &p)?;
        if fs::read_link(&p).is_ok_and(|v| v == binary) {
            fs::remove_file(p)?;
        }
    }
    remove_file(root, binary)?;
    // Only empty tool-owned directories. Foreign entries are preserved.
    for dir in [maintenance::CACHE, maintenance::HOME] {
        let _ = fs::remove_dir(path(root, dir));
    }
    Ok(())
}
pub fn cli() -> Result<()> {
    let root = Path::new("/");
    let _installer = lock(Path::new("/run/lanqin-cert-installer.lock"))?;
    let bin = own_binary(root, &std::env::current_exe()?)?;
    remove_cli(root, &bin)
}

#[derive(Default)]
struct Plan {
    files: Vec<PathBuf>,
    units: Vec<&'static str>,
    purge: Vec<PathBuf>,
}
impl Plan {
    fn inspect(root: &Path, purge: bool) -> Result<Self> {
        guard(root)?;
        let mut plan = Self::default();
        for component in [Component::Cert, Component::Ssh] {
            for &name in component.files() {
                let file = path(root, &components::destination(name));
                if regular(root, &file)? {
                    if name.contains('.') {
                        plan.units.push(name)
                    }
                    plan.files.push(file)
                }
            }
        }
        if purge {
            plan.purge = purge_files(root)?;
        }
        for p in plan.purge.iter().chain(cli_files(root).iter()) {
            regular(root, p)?;
        }
        for alias in ALIASES {
            check_dirs(root, &path(root, alias))?;
        }
        Ok(plan)
    }
    fn apply(
        &self,
        root: &Path,
        binary: &Path,
        mut ctl: impl FnMut(&[&str]) -> Result<()>,
        check_stopped: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        // Disable only installed managed units. Leave the CLI, cache and all
        // identities intact if stopping or reloading fails, so retry is possible.
        for unit in [TIMER, SOCKET, RECOVER, SSH] {
            if self.units.contains(&unit) {
                ctl(&["disable", "--now", unit])?;
            }
        }
        for unit in [CERT, NATIVE] {
            if self.units.contains(&unit) {
                ctl(&["stop", unit])?;
            }
        }
        check_stopped()?;
        guard(root)?;
        for file in &self.files {
            remove_file(root, file)?
        }
        if !self.units.is_empty() {
            ctl(&["daemon-reload"])?;
        }
        for file in &self.purge {
            remove_file(root, file)?
        }
        remove_cli(root, binary)
    }
}
fn idle(after_stop: bool) -> Result<()> {
    let mut cmd = fixed(CTL);
    cmd.args([
        "list-units",
        "--no-legend",
        "--no-pager",
        "--plain",
        "--state=active,activating,deactivating,reloading",
        CERT,
        NATIVE,
        RECOVER,
        "lanqin-cert-helper@*.service",
    ]);
    if after_stop {
        cmd.args([SSH, TIMER, SOCKET]);
    }
    let output = cmd.output()?;
    ensure!(
        output.status.success(),
        "无法核对 systemd 服务状态，停止卸载"
    );
    ensure!(
        output.stdout.iter().all(u8::is_ascii_whitespace),
        "仍有分机任务在运行，请等待部署或恢复完成后重试"
    );
    Ok(())
}
pub fn all(purge: bool, yes: bool) -> Result<()> {
    let root = Path::new("/");
    guard(root)?;
    println!(
        "卸载 SSH 监控、证书组件、本地管理工具及其安装缓存，跳过未安装组件。保留网站证书、回滚备份、发行公钥和 Fail2ban。"
    );
    if purge {
        println!(
            "同时清除本机配对身份、SSH 待投递队列、下载源、站点授权和待签发状态。重新安装需要重新配对。"
        );
        if !yes {
            ensure!(
                io::stdin().is_terminal(),
                "批处理须显式指定 uninstall all --purge --yes"
            );
            if ask("确认彻底卸载请输入 PURGE，其他输入取消：")? != "PURGE" {
                println!("已取消。");
                return Ok(());
            }
        }
    } else if !confirm(yes, "确认全部卸载并保留配置？")? {
        return Ok(());
    }
    let _installer = lock(Path::new("/run/lanqin-cert-installer.lock"))?;
    let _ssh = lock(Path::new("/run/ssh-tg-installer.lock"))?;
    let binary = own_binary(root, &std::env::current_exe()?)?;
    let helper = path(root, HELPER_DATA);
    check_dirs(root, &helper.join("lock"))?;
    let _deployment = if helper.try_exists()? {
        Some(lock(&helper.join("lock"))?)
    } else {
        None
    };
    let plan = Plan::inspect(root, purge)?;
    idle(false)?;
    plan.apply(
        root,
        &binary,
        |args| run(fixed(CTL).args(args)),
        || idle(true),
    )?;
    println!("分机卸载完成。请按需在 SSH-TG 和 DNS 后台分别撤销对应身份。");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(p: &Path) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"fixture").unwrap()
    }
    fn installed_cli(root: &Path) -> PathBuf {
        let p = path(root, maintenance::HOME).join("lanqin-node");
        put(&p);
        p
    }
    #[test]
    fn typed_flags_require_explicit_all() {
        for (line, purge, yes) in [
            ("uninstall all", false, false),
            ("uninstall all --yes", false, true),
            ("uninstall all --purge", true, false),
            ("uninstall all --purge --yes", true, true),
            ("--yes uninstall all --purge", true, true),
        ] {
            let args =
                Cli::try_parse_from(std::iter::once("lanqin").chain(line.split_whitespace()))
                    .unwrap();
            assert_eq!(args.yes, yes);
            assert!(
                matches!(args.action,Some(Action::Uninstall{module:Some(Remove::All{purge:p})}) if p==purge)
            );
        }
    }
    #[test]
    fn normal_and_purge_keep_live_certs_and_backups() -> Result<()> {
        for purge in [false, true] {
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            let bin = installed_cli(root);
            for target in [Component::Ssh, Component::Cert] {
                for name in target.files() {
                    put(&path(root, &components::destination(name)));
                }
            }
            for file in cli_files(root) {
                put(&file);
            }
            let site = path(root, HELPER_DATA).join("a".repeat(64));
            let configs = [
                path(root, Component::Ssh.identity()),
                path(root, Component::Cert.identity()),
                path(root, components::SITES),
                path(root, sources::CONFIG),
                path(root, "/var/lib/ssh-tg-agent/queue.json"),
                path(root, "/etc/lanqin-cert/uid"),
                site.join("state"),
                site.join("pending.pem"),
                path(root, HELPER_DATA).join("native-pending"),
            ];
            let keep = [
                path(root, "/etc/ssh-tg/fail2ban.sha256"),
                path(root, "/etc/lanqin-release.pem"),
                path(root, "/usr/local/bin/lanqin"),
                path(
                    root,
                    "/www/server/panel/vhost/cert/example.test/privkey.pem",
                ),
                path(
                    root,
                    "/www/server/panel/vhost/cert/example.test/fullchain.pem",
                ),
                site.join("b".repeat(64)).join("privkey.pem"),
                site.join("notes"),
                path(root, "/etc/systemd/system/sshd.service"),
            ];
            for file in configs.iter().chain(&keep) {
                put(file);
            }
            let plan = Plan::inspect(root, purge)?;
            let mut calls = vec![];
            plan.apply(
                root,
                &bin,
                |args| {
                    calls.push(args.join(" "));
                    Ok(())
                },
                || Ok(()),
            )?;
            assert_eq!(
                calls,
                [
                    format!("disable --now {TIMER}"),
                    format!("disable --now {SOCKET}"),
                    format!("disable --now {RECOVER}"),
                    format!("disable --now {SSH}"),
                    format!("stop {CERT}"),
                    format!("stop {NATIVE}"),
                    "daemon-reload".into()
                ]
            );
            for file in &keep {
                assert_eq!(fs::read(file)?, b"fixture");
            }
            for file in &configs {
                assert_eq!(file.exists(), !purge, "{}", file.display())
            }
            assert!(
                !bin.exists()
                    && plan
                        .files
                        .iter()
                        .chain(cli_files(root).iter())
                        .all(|f| !f.exists())
            );
        }
        Ok(())
    }
    #[test]
    fn partial_install_and_failed_stop_preserve_identity_and_cli() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let bin = installed_cli(root);
        let unit = path(root, &components::destination(SSH));
        let id = path(root, Component::Ssh.identity());
        put(&unit);
        put(&id);
        let plan = Plan::inspect(root, true)?;
        assert_eq!(plan.units, [SSH]);
        assert!(
            plan.apply(root, &bin, |_| bail!("failed"), || Ok(()))
                .is_err()
        );
        assert!(
            plan.apply(root, &bin, |_| Ok(()), || bail!("busy"))
                .is_err()
        );
        assert!(id.exists() && unit.exists() && bin.exists());
        plan.apply(root, &bin, |_| Ok(()), || Ok(()))?;
        assert!(!id.exists() && !bin.exists());
        Ok(())
    }
    #[test]
    fn refuses_hub_and_interrupted_deployment_before_changes() -> Result<()> {
        for marker in [
            "/etc/ssh-tg/hub.json",
            "/etc/systemd/system/ssh-tg-hub.service",
            "/var/lib/lanqin-helper/journal",
            "/var/lib/lanqin-helper/native-journal",
        ] {
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            let bin = installed_cli(root);
            let plan = Plan::inspect(root, true)?;
            put(&path(root, marker));
            assert!(Plan::inspect(root, true).is_err());
            assert!(Plan::inspect(root, false).is_err());
            assert!(plan.apply(root, &bin, |_| Ok(()), || Ok(())).is_err());
            assert!(path(root, marker).exists());
            assert!(bin.exists())
        }
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_state_and_keeps_unrelated_alias() -> Result<()> {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let bin = installed_cli(root);
        let outside = root.join("other");
        put(&outside.join("agent.json"));
        fs::create_dir_all(root.join("etc"))?;
        symlink(&outside, root.join("etc/ssh-tg"))?;
        assert!(Plan::inspect(root, true).is_err());
        let alias = path(root, ALIASES[0]);
        fs::create_dir_all(alias.parent().unwrap())?;
        symlink("/other/dns", &alias)?;
        symlink(&bin, path(root, ALIASES[1]))?;
        remove_cli(root, &bin)?;
        assert!(
            alias.is_symlink()
                && !path(root, ALIASES[1]).is_symlink()
                && outside.join("agent.json").exists()
        );
        Ok(())
    }
}
