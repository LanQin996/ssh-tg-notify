//! Administrative changes use only the independently signed, local distribution.
use super::*;
use std::fs;
use tempfile::TempDir;
pub(super) const HOME: &str = "/usr/local/lib/lanqin-node";
pub const CACHE: &str = "/usr/local/lib/lanqin-node/release";
pub const PACKAGE: &str = if cfg!(target_arch = "aarch64") {
    "lanqin-node-linux-aarch64.tar.gz"
} else {
    "lanqin-node-linux-x86_64.tar.gz"
};
pub const AGENT_PACKAGE: &str = if cfg!(target_arch = "aarch64") {
    "ssh-tg-agent-linux-aarch64.tar.gz"
} else {
    "ssh-tg-agent-linux-x86_64.tar.gz"
};
const KEY: &str = "/etc/lanqin-release.pem";

fn checked_key(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).context("请先从独立可信渠道安装 /etc/lanqin-release.pem")?;
    ensure!(m.is_file(), "发布公钥必须是普通文件");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            m.uid() == 0 && m.mode() & 0o022 == 0,
            "发布公钥必须由 root 独占管理"
        );
    }
    Ok(())
}
fn snapshot(source: &Path, work: &Path) -> Result<()> {
    for (name, target, cap) in [
        (PACKAGE, "package", 64 * 1024 * 1024),
        (format!("{PACKAGE}.sig").as_str(), "signature", 16384),
    ] {
        let p = source.join(name);
        let m =
            fs::symlink_metadata(&p).with_context(|| format!("缺少本地文件 {}", p.display()))?;
        ensure!(
            m.is_file() && m.len() > 0 && m.len() <= cap,
            "发行文件类型或大小不符：{name}"
        );
        fs::copy(p, work.join(target))?;
    }
    Ok(())
}
pub fn trust() -> Result<()> {
    checked_key(Path::new(KEY))
}
pub fn private_dir() -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    Ok(builder.prefix("lanqin-cli.").tempdir_in("/var/tmp")?)
}
pub fn verified(dir: &Path) -> Result<TempDir> {
    trust()?;
    let temp = private_dir()?;
    snapshot(dir, temp.path())?;
    run(fixed("/usr/bin/openssl")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .current_dir(temp.path())
        .args([
            "dgst",
            "-sha256",
            "-verify",
            KEY,
            "-signature",
            "signature",
            "package",
        ]))
    .context("发行签名验证失败，已停止")?;
    run(fixed("/usr/bin/tar")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .current_dir(temp.path())
        .args(["--no-same-owner", "-xzf", "package"]))?;
    ensure!(
        temp.path().join(AGENT_PACKAGE).is_file(),
        "发行包与当前处理器架构不匹配"
    );
    for name in ["lanqin-node", "node-install.sh", "install.sh"] {
        ensure!(
            temp.path().join(name).is_file(),
            "此发行包不含新版分机管理工具"
        );
    }
    Ok(temp)
}
pub fn script(dir: &TempDir, file: &str, args: &[&str]) -> Result<()> {
    run(fixed("/bin/bash")
        .current_dir(dir.path())
        .env("SSH_TG_RELEASE_DIR", dir.path())
        .arg(file)
        .args(args))
}
pub fn guard_ssh_host() -> Result<()> {
    ensure!(
        !Path::new("/etc/ssh-tg/hub.json").try_exists()? && !installed("ssh-tg-hub.service"),
        "同机有原生 SSH-TG Hub，禁止通过分机工具更换或卸载主控组件"
    );
    Ok(())
}
fn ssh_standalone() -> Result<()> {
    require_unit(SSH)?;
    guard_ssh_host()
}
pub fn repair(ssh: bool, yes: bool) -> Result<()> {
    ensure!(io::stdin().is_terminal(), "请在分机本机终端确认重新配对");
    if ssh {
        ssh_standalone()?
    } else {
        require_unit(CERT)?
    }
    let prompt = if ssh {
        "更换当前 SSH 配对？请同时在旧主控撤销原身份。"
    } else {
        "重新配对证书？优先从已授权的 SSH 分机发现 DNS 主控，领到新身份后才替换本地配置。"
    };
    if !confirm(yes, prompt)? {
        return Ok(());
    }
    let release = verified(Path::new(CACHE))?;
    if ssh {
        script(
            &release,
            "install.sh",
            &["--agent", "--reconfigure", "--no-hardening"],
        )
    } else {
        script(&release, "node-install.sh", &["--cert-repair"])
    }
}
pub fn protect(op: Protection, yes: bool) -> Result<()> {
    let (flag, prompt) = match op {
        Protection::Status => {
            return run(fixed("/usr/bin/fail2ban-client").args(["status", "sshd"]));
        }
        Protection::Enable => ("--harden", "确认启用 SSH 防护？可能安装系统软件包。"),
        Protection::Disable => ("--undo-hardening", "确认撤回本工具管理的 SSH 防护规则？"),
    };
    if !confirm(yes, prompt)? {
        return Ok(());
    }
    script(&verified(Path::new(CACHE))?, "install.sh", &[flag])
}
pub fn update(
    module: Module,
    dir: Option<&Path>,
    source: Option<&str>,
    check: bool,
    yes: bool,
) -> Result<()> {
    let release = match dir {
        Some(path) => verified(path)?,
        None => sources::online(source)?,
    };
    let version = sources::version(&release)?;
    println!("验签通过。当前管理工具 v{VERSION}，发行包 v{version}。");
    run(fixed("/usr/bin/sha256sum")
        .current_dir(release.path())
        .arg("package"))?;
    let mut ssh = matches!(module, Module::Ssh) || matches!(module, Module::All) && installed(SSH);
    let mut cert =
        matches!(module, Module::Cert) || matches!(module, Module::All) && installed(CERT);
    if dir.is_none() && version == VERSION && matches!(module, Module::All) {
        ssh = ssh && components::differs(components::Component::Ssh, &release, false)?;
        cert = cert && components::differs(components::Component::Cert, &release, false)?;
        if !ssh && !cert {
            println!("可用源没有更高版本，已安装组件与签名包一致。");
            return Ok(());
        }
        println!("管理工具版本相同，但存在未完成升级或本机文件差异；仅更新有差异的组件。");
    }
    if check {
        return Ok(());
    }
    ensure!(cert || ssh, "未找到可升级的分机组件");
    if ssh {
        ssh_standalone()?
    }
    if cert {
        require_unit(CERT)?
    }
    if !confirm(yes, "将升级选定组件和本地管理工具，服务会短暂中断。继续？")?
    {
        return Ok(());
    }
    if ssh {
        script(&release, "node-install.sh", &["--signed-ssh-update"])?
    }
    if cert {
        script(&release, "node-install.sh", &["--cert-update"])?
    }
    println!("更新完成，请重新运行 lanqin doctor。");
    Ok(())
}
pub fn uninstall(target: Option<Remove>, yes: bool) -> Result<()> {
    let target = match target {
        Some(m) => m,
        None => {
            ensure!(
                !yes && io::stdin().is_terminal(),
                "请明确指定 ssh、cert、cli 或 all"
            );
            match ask("卸载：1. SSH 监控  2. 证书组件  3. 本地管理工具  4. 全部卸载  5. 全部卸载并清理配置  0. 取消：")?.as_str()
            {
                "1" => Remove::Ssh,
                "2" => Remove::Cert,
                "3" => Remove::Cli,
                "4" => Remove::All { purge: false },
                "5" => Remove::All { purge: true },
                "" | "0" => return Ok(()),
                _ => bail!("选项无效"),
            }
        }
    };
    let label = match target {
        Remove::Ssh => {
            ssh_standalone()?;
            "SSH 监控分机"
        }
        Remove::Cert => {
            require_unit(CERT)?;
            "证书组件"
        }
        Remove::Cli => "本地管理工具及验签缓存",
        Remove::All { purge } => return super::uninstall::all(purge, yes),
    };
    if !confirm(yes, &format!("确认卸载{label}？线上证书和配对配置将保留。"))? {
        return Ok(());
    }
    match target {
        Remove::All { .. } => unreachable!(),
        Remove::Ssh => script(&verified(Path::new(CACHE))?, "install.sh", &["--uninstall"]),
        Remove::Cert => script(
            &verified(Path::new(CACHE))?,
            "node-install.sh",
            &["--cert-uninstall"],
        ),
        Remove::Cli => super::uninstall::cli(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_requires_archive_and_signature() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        fs::write(src.path().join(PACKAGE), "example").unwrap();
        assert!(snapshot(src.path(), dst.path()).is_err());
        fs::write(src.path().join(format!("{PACKAGE}.sig")), "signature").unwrap();
        snapshot(src.path(), dst.path()).unwrap();
        fs::write(src.path().join(PACKAGE), "new").unwrap();
        assert_eq!(fs::read(dst.path().join("package")).unwrap(), b"example");
    }
    #[test]
    fn unattended_removal_needs_explicit_target() {
        assert!(uninstall(None, true).is_err())
    }
}
