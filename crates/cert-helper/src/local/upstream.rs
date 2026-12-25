//! Local, interactive only. A socket request cannot select a source, destination,
//! configuration file or command. Never open the Docker server.key.
use super::*;
use std::os::fd::{AsRawFd, FromRawFd};

// Docker installs certs/ and server.crt for its fixed unprivileged user. Pin
// every component and never reopen a path through a mutable container directory.
fn read_public(path: &str) -> Result<Vec<u8>> {
    ensure!(
        trust::source_path(path),
        "仅支持明确的 /home/<项目>/certs/server.crt"
    );
    let mut file = File::open("/")?;
    for (index, part) in path[1..].split('/').enumerate() {
        let last = index == 3;
        let name = std::ffi::CString::new(part)?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if last { 0 } else { libc::O_DIRECTORY };
        // SAFETY: file is live, name is a single NUL-terminated component, no O_CREAT.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a fresh owned descriptor.
        file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata()?;
        ensure!(
            (m.uid() == 0 || (index >= 2 && m.uid() == 65532)) && m.mode() & 0o022 == 0,
            "来源属主或权限不可信"
        );
        if last {
            ensure!(
                m.is_file() && m.nlink() == 1 && m.len() <= LIMIT as u64,
                "证书不是受支持的普通文件"
            );
        }
    }
    let mut raw = Vec::new();
    file.take(LIMIT as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() <= LIMIT, "证书文件过大");
    Ok(raw)
}

fn store_public(path: &Path, pem: &[u8]) -> Result<()> {
    checked(Path::new("/etc"), true)?;
    for dir in [Path::new("/etc/lanqin"), Path::new(trust::STORE)] {
        if !dir.try_exists()? {
            fs::create_dir(dir)?;
        }
        checked(dir, true)?;
    }
    if !path.try_exists()? {
        create_new(path, pem)?;
    }
    ensure!(bytes(path)? == pem, "目标已存在且内容不匹配，拒绝覆盖");
    Ok(())
}

fn input() -> Result<String> {
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

pub(super) fn wizard() -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "仅允许本机交互终端操作"
    );
    let sites = grants()?;
    ensure!(!sites.is_empty(), "无已授权站点，不能通过本向导修改配置");
    for (i, site) in sites.iter().enumerate() {
        println!("{}. {}", i + 1, site.sni);
    }
    println!("选择已授权站点序号（回车取消）。仅迁移上游公开信任证书，不重载、不恢复事务：");
    let answer = input()?;
    if answer.is_empty() {
        return Ok(());
    }
    let g = answer
        .parse::<usize>()?
        .checked_sub(1)
        .and_then(|i| sites.get(i))
        .context("无效站点")?;
    ensure!(
        g.conf.parent() == Some(Path::new(CONF))
            && g.conf.extension().is_some_and(|s| s == "conf")
            && g.config_hash.is_empty(),
        "仅支持已授权的普通 HTTPS 配置；不自动改写绑定了首签配置指纹的站点"
    );
    let original = bytes(&g.conf)?;
    let text = std::str::from_utf8(&original)?;
    let (dir, sni) = location(text)?;
    ensure!(dir == g.dir && sni == g.sni, "授权站点已变化");
    let from = field(text, trust::DIRECTIVE)?;
    let source = if trust::source_path(from) {
        from.to_owned()
    } else {
        // On rotation, require the currently configured pin and the original
        // source from our own root-only record. Never prompt for a path.
        ensure!(
            from.starts_with(trust::STORE),
            "仅支持 /home/<项目>/certs/server.crt 或本向导创建的副本"
        );
        let saved = bytes(&source_record(g))?;
        let saved = std::str::from_utf8(&saved)?;
        let (pin, src) = saved.split_once(' ').context("无可信来源记录")?;
        ensure!(
            ssh_tg_common::hex_id(pin)
                && from == format!("{}/{pin}.crt", trust::STORE)
                && trust::source_path(src),
            "信任路径已变更，请人工核对"
        );
        src.to_owned()
    };
    let (pem, fingerprint) = trust::public_pem(&read_public(&source)?)?;
    let dest = format!("{}/{fingerprint}.crt", trust::STORE);
    let updated = trust::rewrite(text, from, &dest)?;
    if from == dest {
        ensure!(
            bytes(Path::new(&dest))? == pem.as_bytes(),
            "信任副本与来源不符，请人工检查"
        );
        println!("当前公开信任副本已是最新，未修改配置。");
        return Ok(());
    }
    ensure!(updated.len() <= LIMIT, "配置过大");
    println!(
        "{} · {:?}\n来源：{source}\n目标：{dest}\n公开证书 SHA-256：{fingerprint}",
        g.sni, g.conf
    );
    println!("请通过可信渠道核对证书，确认后输入上述指纹最后 12 位以备份并修改此站点。回车取消：");
    if input()? != fingerprint[52..] {
        println!("已取消，未修改文件。");
        return Ok(());
    }
    nginx_cmd(&["-t"]).context("原配置在宿主机检查失败，请先人工检查")?;
    ensure!(
        trust::public_pem(&read_public(&source)?)?.0 == pem,
        "来源证书已变化"
    );
    store_public(Path::new(&dest), pem.as_bytes())?;
    let backup = root(&format!("trust-{}.bak", sha256(&original)));
    if !backup.try_exists()? {
        create_new(&backup, &original)?;
    }
    ensure!(bytes(&backup)? == original, "备份校验失败");
    println!("配置备份：{}", backup.display());
    let mode = checked(&g.conf, false)?.mode() & 0o644;
    ensure!(bytes(&g.conf)? == original, "配置已变化，未写入");
    atomic(&g.conf, updated.as_bytes(), mode)?;
    if nginx_cmd(&["-t"]).is_err()
        || preflight(true).is_err()
        || atomic(
            &source_record(g),
            format!("{fingerprint} {source}").as_bytes(),
            0o600,
        )
        .is_err()
    {
        ensure!(
            bytes(&g.conf)? == updated.as_bytes(),
            "配置被外部改动，停止自动恢复，请核对备份"
        );
        atomic(&g.conf, &original, mode)?;
        anyhow::bail!("校验失败，已还原原配置，未重载");
    }
    println!(
        "配置已更新并通过检查，尚未重载。若有遗留事务，请先核对备份并执行 sudo lanqin-node cert recover；否则请按维护流程重载 Nginx。上游证书轮换时需重新核对信任副本。"
    );
    Ok(())
}

fn source_record(g: &Grant) -> PathBuf {
    root(&format!(
        "upstream-{}",
        sha256(g.conf.as_os_str().as_encoded_bytes())
    ))
}
