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

struct Plan<'a> {
    grant: &'a Grant,
    original: Vec<u8>,
    updated: String,
    mode: u32,
    source: String,
    pem: String,
    fingerprint: String,
    dest: String,
    old_record: Option<Vec<u8>>,
}

fn plan(g: &Grant) -> Result<Option<Plan<'_>>> {
    ensure!(
        g.conf.parent() == Some(Path::new(CONF)) && g.conf.extension().is_some_and(|s| s == "conf"),
        "不支持的站点配置位置"
    );
    let original = bytes(&g.conf)?;
    let text = std::str::from_utf8(&original)?;
    if !text.lines().any(|s| {
        s.split('#')
            .next()
            .unwrap_or_default()
            .contains(trust::DIRECTIVE)
    }) {
        return Ok(None);
    }
    let from = field(text, trust::DIRECTIVE)?;
    if !from.starts_with("/home/") && !from.starts_with(trust::STORE) {
        ensure!(
            !from.starts_with("/root/") && !from.starts_with("/run/user/"),
            "不支持自动迁移此受保护路径"
        );
        return Ok(None);
    }
    ensure!(
        g.config_hash.is_empty(),
        "不自动改写绑定了首签配置指纹的站点"
    );
    native_binding(g, text)?;
    let record = source_record(g);
    let old_record = record.try_exists()?.then(|| bytes(&record)).transpose()?;
    let source = if trust::source_path(from) {
        from.to_owned()
    } else {
        // On rotation, require the currently configured pin and the original
        // source from our own root-only record. Never prompt for a path.
        ensure!(
            from.starts_with(trust::STORE),
            "仅支持 /home/<项目>/certs/server.crt 或本向导创建的副本"
        );
        let saved = std::str::from_utf8(old_record.as_deref().context("无可信来源记录")?)?;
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
        return Ok(None);
    }
    ensure!(updated.len() <= LIMIT, "配置过大");
    let mode = checked(&g.conf, false)?.mode() & 0o644;
    Ok(Some(Plan {
        grant: g,
        original,
        updated,
        mode,
        source,
        pem,
        fingerprint,
        dest,
        old_record,
    }))
}

impl Plan<'_> {
    fn record(&self) -> String {
        format!("{} {}", self.fingerprint, self.source)
    }

    fn prepare(&self) -> Result<()> {
        ensure!(
            trust::public_pem(&read_public(&self.source)?)?.0 == self.pem,
            "来源证书已变化"
        );
        store_public(Path::new(&self.dest), self.pem.as_bytes())?;
        let backup = root(&format!("trust-{}.bak", sha256(&self.original)));
        if !backup.try_exists()? {
            create_new(&backup, &self.original)?;
        }
        ensure!(bytes(&backup)? == self.original, "备份校验失败");
        println!("{} · 配置备份：{}", self.grant.sni, backup.display());
        Ok(())
    }

    fn apply(&self) -> Result<()> {
        let path = &self.grant.conf;
        let record = source_record(self.grant);
        ensure!(
            bytes(path)? == self.original
                && record.try_exists()?.then(|| bytes(&record)).transpose()? == self.old_record,
            "{}：配置或来源记录发生变化",
            self.grant.sni
        );
        atomic(&record, self.record().as_bytes(), 0o600)?;
        atomic(path, self.updated.as_bytes(), self.mode)
    }

    fn restore(&self) -> Result<()> {
        let path = &self.grant.conf;
        let now = bytes(path)?;
        if now != self.original {
            ensure!(
                now == self.updated.as_bytes(),
                "{path:?} 已被外部改动，保留现场"
            );
            atomic(path, &self.original, self.mode)?;
        }
        let record = source_record(self.grant);
        let saved = record.try_exists()?.then(|| bytes(&record)).transpose()?;
        if saved != self.old_record {
            ensure!(
                saved.as_deref() == Some(self.record().as_bytes()),
                "{path:?} 来源记录已变化"
            );
            if let Some(old) = &self.old_record {
                atomic(&record, old, 0o600)?;
            } else {
                fs::remove_file(record)?;
                File::open(BASE)?.sync_all()?;
            }
        }
        Ok(())
    }
}

fn validate() -> Result<()> {
    host_test().context("宿主机 Nginx 配置检查失败")?;
    preflight().context("Nginx 隔离预检未通过")
}

fn apply_batch(plans: &[Plan<'_>]) -> Result<()> {
    if plans.is_empty() {
        return validate();
    }
    host_test().context("原配置在宿主机检查失败，未修改配置")?;
    for p in plans {
        p.prepare()
            .with_context(|| format!("{}：准备失败，未改写站点", p.grant.sni))?;
    }
    // Only this locally confirmed rewrite may advance an existing native pin.
    // Don't absorb any other edit that raced the review or nginx -t.
    let validate_batch = || -> Result<()> {
        validate()?;
        if plans.iter().any(|p| !p.grant.https_hash.is_empty()) {
            let mut sites: Vec<Grant> = read_json(Path::new(CONFIG))?;
            for p in plans.iter().filter(|p| !p.grant.https_hash.is_empty()) {
                let site = sites
                    .iter_mut()
                    .find(|g| g.id == p.grant.id)
                    .context("站点授权已变化")?;
                ensure!(
                    site.conf == p.grant.conf
                        && site.https_hash == p.grant.https_hash
                        && bytes(&site.conf)? == p.updated.as_bytes(),
                    "配置或授权已变化"
                );
                site.https_hash = nginx::native_hash(&p.updated);
                if let Some(pin) = &site.panel_template {
                    // The trust wizard confirms only the upstream CA path, not a
                    // new panel SSL policy. Keep the strict hash on any mismatch.
                    site.panel_template = native::capture(site, &p.updated)?
                        .filter(|changed| pin.same_policy(changed));
                }
            }
            write_json(Path::new(CONFIG), &sites)?;
        }
        Ok(())
    };
    trust::batch(plans, Plan::apply, validate_batch, Plan::restore)?;
    println!("已更新 {} 个站点并通过 Nginx 检查。", plans.len());
    Ok(())
}

fn scan(sites: &[Grant]) -> Result<Vec<Plan<'_>>> {
    let mut plans = Vec::new();
    let mut skipped = 0;
    let mut seen = std::collections::HashSet::new();
    for g in sites {
        ensure!(seen.insert(&g.conf), "站点配置重复，请先核对授权");
        match plan(g) {
            Ok(None) => (),
            Ok(Some(p)) => {
                println!(
                    "待更新：{} · {:?}\n来源：{}\n公开证书 SHA-256：{}",
                    g.sni, g.conf, p.source, p.fingerprint
                );
                plans.push(p);
            }
            Err(err) => {
                skipped += 1;
                eprintln!("需人工核对：{} · {err:#}", g.sni);
            }
        }
    }
    println!(
        "上游信任证书：已扫描 {} 个授权站点，待更新 {}，未计划更新 {}，需人工核对 {skipped}。",
        sites.len(),
        plans.len(),
        sites.len() - plans.len() - skipped
    );
    if !plans.is_empty() {
        println!(
            "请独立核对来源和完整指纹。仅备份并更新上述站点的上游信任路径，公开副本存放在 {}。",
            trust::STORE
        );
    }
    Ok(plans)
}

pub(super) fn wizard() -> Result<()> {
    let sites = interactive_sites()?;
    for (i, site) in sites.iter().enumerate() {
        println!("{}. {}", i + 1, site.sni);
    }
    println!(
        "输入 a 批量扫描，或输入单个站点序号（回车取消）。仅处理信任证书，不重载、不恢复事务："
    );
    let answer = input()?;
    if answer.is_empty() {
        return Ok(());
    }
    let selected = if answer.eq_ignore_ascii_case("a") {
        &sites[..]
    } else {
        let site = answer
            .parse::<usize>()?
            .checked_sub(1)
            .and_then(|i| sites.get(i))
            .context("无效站点")?;
        std::slice::from_ref(site)
    };
    let plans = scan(selected)?;
    if plans.is_empty() {
        return Ok(());
    }
    println!("确认更新上述 {} 个站点？[y/N]", plans.len());
    if !yes()? {
        println!("已取消，未修改文件。");
        return Ok(());
    }
    apply_batch(&plans)?;
    println!("尚未重载。有遗留事务请执行 sudo lanqin-node cert auto，否则请按维护流程重载 Nginx。");
    Ok(())
}

fn interactive_sites() -> Result<Vec<Grant>> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "仅允许本机交互终端操作"
    );
    let sites = grants()?;
    ensure!(!sites.is_empty(), "无已授权站点，请先在本机确认站点授权");
    Ok(sites)
}

// Only local, fixed commands. No unit name, argument or path comes from DNS.
fn systemctl(args: &[&str]) -> Result<()> {
    let result = Command::new("/usr/bin/systemctl")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(args)
        .status()?;
    ensure!(
        result.success(),
        "systemctl {} 失败，请检查本机服务日志",
        args.join(" ")
    );
    Ok(())
}

fn state(unit: &str) -> Result<String> {
    let output = Command::new("/usr/bin/systemctl")
        .env_clear()
        .args(["show", "--property=ActiveState", "--value", unit])
        .output()?;
    ensure!(output.status.success(), "无法检查 {unit}");
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

pub(super) fn automatic(lock: File) -> Result<()> {
    const TIMER: &str = "lanqin-cert.timer";
    const SYNC: &str = "lanqin-cert.service";
    const RECOVER: &str = "lanqin-cert-recover.service";
    let sites = interactive_sites()?;
    let plans = scan(&sites)?;
    let journal = root("journal");
    let pending = journal.try_exists()?;
    // Recovery can replace the certificate underneath a preview. Do not
    // prepare or replay legacy plans across that boundary.
    let migrations = if pending {
        println!("先处理证书事务；恢复后请重新运行 cert auto 核对历史 HTTPS 配置。");
        native::Migrations::default()
    } else {
        native::scan(&sites, true)?
    };
    let timer = state(TIMER)?;
    ensure!(
        matches!(timer.as_str(), "active" | "inactive" | "failed"),
        "定时器状态变化中，请稍后重试"
    );
    if pending {
        let j: Journal = read_json(&journal)?;
        let site = sites
            .iter()
            .find(|g| g.id == j.id)
            .context("未找到遗留事务的授权站点")?;
        println!(
            "{} 有未完成的事务。请确认已核对备份、无其他程序写入。恢复可能还原旧证书并重载 Nginx。",
            site.sni
        );
    } else if !plans.is_empty() || !migrations.is_empty() {
        println!("将按清单更新配置，逐站备份并切换历史 HTTPS，检查通过后重载 Nginx。");
    }
    if plans.is_empty() {
        validate()?;
    }
    if policy::auto_check_only(plans.is_empty(), migrations.is_empty(), pending, &timer) {
        inspect(true)?;
        println!("预检通过，无遗留事务，定时器已运行。未改动配置或服务。");
        return Ok(());
    }
    println!(
        "确认执行以上操作？将暂停定时器，检查通过后启动自动同步并立即同步一次（可能部署已批准的证书）。[y/N]"
    );
    if !yes()? {
        println!("已取消，未修改配置或服务。");
        return Ok(());
    }
    policy::pause_for_maintenance(
        timer == "active",
        || {
            for unit in [SYNC, RECOVER, "lanqin-cert-native.service"] {
                ensure!(
                    matches!(state(unit)?.as_str(), "inactive" | "failed"),
                    "{unit} 正在运行，请等待结束后重新执行 cert auto"
                );
            }
            Ok(())
        },
        |enable| systemctl(&[if enable { "start" } else { "stop" }, TIMER]),
    )?;
    println!("定时器已暂停，若中途失败请先检查提示，不要删除 journal。");
    apply_batch(&plans)?;
    // Recovery and sync acquire this lock themselves. Reacquire it before
    // inspecting the recovered pair, never read a half-written certificate.
    if pending {
        lock.unlock()?;
        systemctl(&["start", RECOVER])?;
        lock.lock()?;
        ensure!(!journal.try_exists()?, "恢复未完成，已停止自动处理");
        println!("遗留事务已处理。若主控计划已暂停，仍需在主控核对后恢复。");
    } else {
        if !plans.is_empty() {
            checked_reload()?;
        }
        migrations.apply(true)?;
    }
    inspect(true).context("站点检查未通过，定时器保持暂停")?;
    ensure!(
        !journal.try_exists()? && !root("native-journal").try_exists()?,
        "发现新的未完成事务，未启动同步"
    );
    drop(lock);
    systemctl(&["start", "lanqin-cert-helper.socket"])?;
    // Wants= starts the ordered native job, but waiting for SYNC alone
    // can return while native still holds a journal or is about to fail.
    systemctl(&["start", SYNC, "lanqin-cert-native.service"])
        .context("同步或原生切换未成功，定时器保持暂停。请检查 sudo lanqin-node logs cert -n 40")?;
    ensure!(
        !journal.try_exists()?
            && !root("native-journal").try_exists()?
            && !root("native-pending").try_exists()?,
        "同步后仍有未完成事务，定时器保持暂停"
    );
    systemctl(&["start", TIMER])?;
    println!("本轮检查和同步完成，自动同步已启动。是否部署新证书以主控站点状态为准。");
    Ok(())
}

fn source_record(g: &Grant) -> PathBuf {
    root(&format!(
        "upstream-{}",
        sha256(g.conf.as_os_str().as_encoded_bytes())
    ))
}
