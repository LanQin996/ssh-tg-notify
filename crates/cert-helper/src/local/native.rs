//! Fixed, locally approved BaoTa vhosts only. The network-facing socket can
//! request first issuance but cannot write the panel, vhost or grant file.
use super::*;
use crate::baota::Project;
use std::os::fd::AsRawFd;

const PROJECTS: &str = "/www/dk_project/sites";
const QUEUE: &str = "native-pending";
const TXN: &str = "native-journal";

// BaoTa can own the two project directories as uid 1000. Pin every directory
// descriptor and reject links instead of following a replaceable project path.
struct Settings {
    _dir: File,
    path: PathBuf,
}

impl Settings {
    fn open(g: &Grant) -> Result<Self> {
        ensure!(
            nginx::dns_name(&g.sni)
                && g.conf == Path::new(CONF).join(format!("{}.conf", g.sni))
                && g.dir == Path::new(CERT).join(&g.sni)
                && g.id == sha256(g.dir.as_os_str().as_encoded_bytes()),
            "非标准宝塔站点路径"
        );
        checked(Path::new("/www/dk_project"), true)?;
        let open = |path: &Path| -> Result<File> {
            let f = File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(path)?;
            let meta = f.metadata()?;
            ensure!(
                matches!(meta.uid(), 0 | 1000) && meta.mode() & 0o022 == 0,
                "不可信的项目目录"
            );
            Ok(f)
        };
        let fd_path = |f: &File| PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
        let parent = open(Path::new(PROJECTS))?;
        let dir = open(&fd_path(&parent).join(&g.sni))?;
        let path = fd_path(&dir).join(format!("{}.json", g.sni));
        Ok(Self { _dir: dir, path })
    }

    fn read(&self) -> Result<(Vec<u8>, u32)> {
        let f = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)?;
        let meta = f.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "不可信的宝塔项目文件"
        );
        let mut buf = Vec::new();
        f.take((LIMIT + 1) as u64).read_to_end(&mut buf)?;
        ensure!(buf.len() <= LIMIT, "项目配置过大");
        Ok((buf, meta.mode() & 0o644))
    }

    fn replace(&self, expected: &[u8], data: &[u8]) -> Result<()> {
        let (current, mode) = self.read()?;
        ensure!(
            current == expected && data.len() <= LIMIT,
            "宝塔项目已被外部修改"
        );
        if current != data {
            let mut tmp = tempfile::NamedTempFile::new_in(self.path.parent().context("项目目录")?)?;
            tmp.write_all(data)?;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(mode))?;
            tmp.as_file().sync_all()?;
            ensure!(self.read()?.0 == expected, "写入前项目变化");
            tmp.persist(&self.path)?;
            self._dir.sync_all()?;
        }
        Ok(())
    }
}

fn project(g: &Grant) -> Result<Option<Project>> {
    if !nginx::dns_name(&g.sni) || g.conf != Path::new(CONF).join(format!("{}.conf", g.sni)) {
        return Ok(None);
    }
    let path = Path::new(PROJECTS)
        .join(&g.sni)
        .join(format!("{}.json", g.sni));
    if matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let data = Settings::open(g)?.read()?.0;
    Ok(Some(Project::parse(&data, &g.sni, &g.names)?))
}

pub(super) fn needs_conversion(g: &Grant) -> Result<bool> {
    Ok(g.panel_ipv6.is_some() || project(g)?.is_some())
}

pub(super) fn capture(g: &Grant, text: &str) -> Result<Option<nginx::panel::TemplatePin>> {
    let Some(v6) = g.panel_ipv6 else {
        return Ok(None);
    };
    let p = project(g)?.context("宝塔项目已消失")?;
    let Some(template) = p.ssl_template() else {
        return Ok(None);
    };
    let rendered;
    let text = if g.config_hash.is_empty() {
        text
    } else {
        rendered = nginx::panel::render(text, &g.sni, v6)?;
        &rendered
    };
    Ok(nginx::panel::TemplatePin::capture(
        text, &g.sni, v6, template,
    ))
}

pub(super) fn confirm_template(g: &Grant) -> Result<()> {
    if g.panel_ipv6.is_some() {
        let text = String::from_utf8(bytes(&g.conf)?)?;
        ensure!(
            capture(g, &text)? == g.panel_template,
            "确认期间宝塔 SSL 模板或站点配置发生变化"
        );
    }
    Ok(())
}

pub(super) fn regenerated(g: &Grant, text: &str) -> Result<Option<bool>> {
    let (Some(pin), Some(v6)) = (&g.panel_template, g.panel_ipv6) else {
        return Ok(None);
    };
    let p = project(g)?.context("宝塔项目已消失")?;
    if p.ipv6 != v6 {
        return Ok(None);
    }
    Ok(p.ssl_template()
        .and_then(|t| pin.matches(text, &g.sni, v6, t)))
}

pub(super) fn queued(g: &Grant) -> bool {
    read_json::<String>(&root(QUEUE)).is_ok_and(|id| id == g.id)
}

pub(super) fn first_issue(g: &Grant, text: &str) -> Result<Option<bool>> {
    let Some(p) = project(g)? else {
        return Ok(None);
    };
    ensure!(!p.ssl, "宝塔已启用 SSL，请先核对证书配置");
    let ipv6 = p.ipv6 || text.lines().any(|l| l.trim() == "listen [::]:80;");
    nginx::panel::render(text, &g.sni, ipv6)?;
    Ok(Some(ipv6))
}

pub(super) fn check(g: &Grant, text: &str) -> Result<Option<bool>> {
    let Some(p) = project(g)? else {
        ensure!(g.panel_ipv6.is_none(), "宝塔项目不存在");
        return Ok(None);
    };
    let v6 = p.ipv6 || g.panel_ipv6 == Some(true);
    ensure!(
        p.ssl && p.ipv6 == v6 && nginx::panel::active(text, &g.sni, v6),
        "宝塔 SSL 开关、443 监听或证书引用与实际部署不一致"
    );
    Ok(Some(v6))
}

#[derive(Serialize, Deserialize, PartialEq)]
pub(super) struct Plan {
    id: String,
    pin: String,
    fp: String,
    ipv6: bool,
    old_conf: String,
    old_json: String,
    new_conf: String,
    new_json: String,
}

pub(super) fn legacy(g: &Grant, verified: &str) -> Result<Plan> {
    let plan = preview(g, false)?.context(PanelDrift)?;
    ensure!(
        plan.old_conf == verified && !nginx::has_tls(verified),
        "旧版配置在检查期间变化"
    );
    Ok(plan)
}

// Only interactive authorization may also review an already-native TLS
// configuration or repair an independently changed panel switch.
pub(super) fn review(g: &Grant) -> Result<Option<Plan>> {
    if g.config_hash.is_empty() || nginx::has_tls(std::str::from_utf8(&bytes(&g.conf)?)?) {
        return preview(g, false);
    }
    match assess(g)? {
        Assessment::Legacy(plan) => Ok(Some(*plan)),
        Assessment::Ready(_) => Ok(None),
    }
}

fn preview(g: &Grant, automatic: bool) -> Result<Option<Plan>> {
    let Some(project) = project(g)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes(&g.conf)?)?;
    let v6 = project.ipv6
        || g.panel_ipv6 == Some(true)
        || text.lines().any(|l| l.trim() == "listen [::]:80;");
    if g.config_hash.is_empty() && check(g, &text).is_ok() {
        return Ok(None);
    }
    if !g.dir.join("fullchain.pem").try_exists()? {
        return Ok(None);
    }
    let s = stats(g)?;
    ensure!(s.active.is_empty(), "站点仍有在途订单");
    let fp = if s.fingerprint.is_empty() {
        g.expected.clone()
    } else {
        s.fingerprint
    };
    let meta = tls::metadata(&g.id, &bytes(&g.dir.join("fullchain.pem"))?)?;
    ensure!(
        meta.names == g.names
            && meta.fingerprint == fp
            && meta.expires > now()
            && checked(&g.dir.join("privkey.pem"), false)?.mode() & 0o077 == 0,
        "原证书、授权指纹或权限不符"
    );
    if automatic {
        ensure!(
            g.panel_ipv6 == Some(v6)
                && !g.config_hash.is_empty()
                && s.result == "deployed"
                && !pending(g, &text)?,
            "非已批准的首签部署"
        );
        probe(&g.sni, &fp)?;
    }
    let new_conf = if nginx::has_tls(&text) {
        ensure!(
            nginx::panel::active(&text, &g.sni, v6),
            "已有 TLS 指令冲突，请手动核对"
        );
        text.clone()
    } else {
        let parsed = nginx::http(&text)?;
        ensure!(
            parsed.names == g.names && parsed.host == g.sni,
            "域名与授权不符"
        );
        if !g.config_hash.is_empty() {
            managed_binding(g, &text)?;
            nginx::panel::render_legacy(&text, &parsed, &bytes(&g.dir.join(SNIPPET))?, v6)?
        } else {
            nginx::panel::render(&text, &g.sni, v6)?
        }
    };
    if g.config_hash.is_empty() {
        // The panel can still be disabled at this point. Validate the pinned
        // target now, then validate both sources after writing the changes.
        native_pin(g, &new_conf)?;
    }
    ensure!(
        new_conf.len() <= LIMIT && nginx::panel::active(&new_conf, &g.sni, v6),
        "无法安全生成宝塔 SSL 配置"
    );
    let old_json = String::from_utf8(Settings::open(g)?.read()?.0)?;
    let p = Project::parse(old_json.as_bytes(), &g.sni, &g.names)?;
    ensure!(
        p.ssl == project.ssl && p.ipv6 == project.ipv6,
        "项目配置已变化"
    );
    let new_json = if p.ssl && p.ipv6 == v6 {
        old_json.clone()
    } else {
        String::from_utf8(p.enabled(v6)?)?
    };
    Ok(Some(Plan {
        id: g.id.clone(),
        pin: sha256(serde_json::to_vec(g)?),
        fp,
        ipv6: v6,
        old_conf: text,
        old_json,
        new_conf,
        new_json,
    }))
}

fn finish(path: &Path) -> Result<()> {
    fs::remove_file(path)?;
    File::open(BASE)?.sync_all()?;
    Ok(())
}

pub(super) fn queue(g: &Grant) -> Result<()> {
    if g.panel_ipv6.is_some() && !g.config_hash.is_empty() {
        ensure!(
            !root(QUEUE).try_exists()? || queued(g),
            "上一个站点仍等待宝塔原生切换"
        );
        write_json(&root(QUEUE), &g.id)?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Approval {
    Reviewed,
    Queued,
    Legacy { interactive: bool },
}

#[derive(Default)]
pub(super) struct Migrations {
    plans: Vec<Plan>,
    blocked: usize,
}

pub(super) fn scan(sites: &[Grant], interactive: bool) -> Result<Migrations> {
    ensure!(
        !root(QUEUE).try_exists()?,
        "存在待处理的首签原生切换，请等待 lanqin-cert-native.service 完成；若定时器已停，核对后执行 sudo systemctl start lanqin-cert-native.service"
    );
    let mut batch = Migrations::default();
    let mut seen = std::collections::HashSet::new();
    for g in sites {
        ensure!(seen.insert(&g.conf), "站点配置重复，请先核对授权");
        match assess(g) {
            Ok(Assessment::Legacy(plan)) => {
                if plan.ipv6 && g.panel_ipv6 != Some(true) && !interactive {
                    batch.blocked += 1;
                    eprintln!(
                        "{}：历史配置待迁移，新增 IPv6 443 需通过 sudo lanqin-node cert auto 本机确认",
                        g.sni
                    );
                    continue;
                }
                println!(
                    "历史 {SNIPPET} 待迁移：{} · {} · SHA-256 {}",
                    g.sni,
                    plan.describe(),
                    plan.fp
                );
                batch.plans.push(*plan);
            }
            Ok(Assessment::Ready(_)) => (),
            Err(e) => {
                batch.blocked += 1;
                eprintln!("{}：需人工核对，未纳入旧版迁移：{e}", g.sni);
            }
        }
    }
    println!(
        "宝塔原生 SSL：已检查 {} 个授权站点，历史配置待迁移 {} 个，需人工核对 {} 个。",
        sites.len(),
        batch.plans.len(),
        batch.blocked
    );
    Ok(batch)
}

impl Migrations {
    pub(super) fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    pub(super) fn apply(&self, interactive: bool) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        ensure!(
            !root(QUEUE).try_exists()?,
            "存在待处理的首签原生切换，请稍后重试"
        );
        let mut audit = File::options()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root("migration-audit.jsonl"))?;
        let meta = audit.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.uid() == 0 && meta.mode() & 0o077 == 0,
            "迁移审计文件不可信"
        );
        for plan in &self.plans {
            let digest = sha256(serde_json::to_vec(plan)?);
            let mut record = |status: &str| -> Result<()> {
                let entry = serde_json::json!({
                    "time": now(), "site": plan.id, "plan": digest,
                    "mode": if interactive { "auto" } else { "migrate" }, "status": status
                });
                writeln!(audit, "{entry}")?;
                audit.sync_all()?;
                Ok(())
            };
            record("started")?;
            let result = plan.apply(Approval::Legacy { interactive });
            record(if result.is_ok() {
                "committed"
            } else {
                "failed"
            })?;
            result.with_context(|| format!("站点 {} 迁移未完成；已停止后续迁移", plan.id))?;
        }
        Ok(())
    }
}

// The caller holds the same deployment lock as serve/native/recover. Never
// enroll sites, start an order, clear a queue or change the timer here.
pub(super) fn migrate(apply: bool) -> Result<()> {
    let batch = scan(&grants()?, false)?;
    if !apply {
        println!("仅预览，未修改配置。核对后可执行 sudo lanqin-node cert migrate --apply。");
    } else if !batch.is_empty() {
        batch.apply(false)?;
        println!("本次已迁移 {} 个站点，未更换证书。", batch.plans.len());
    }
    ensure!(
        batch.blocked == 0,
        "{} 个站点仍需人工核对，请执行 sudo lanqin-node cert list",
        batch.blocked
    );
    Ok(())
}

impl Plan {
    pub(super) fn describe(&self) -> String {
        format!(
            "{} · 宝塔原生 SSL（IPv4{}），保留原证书",
            self.id,
            if self.ipv6 { " + IPv6" } else { "" }
        )
    }

    fn restore(&self, g: &Grant) -> Result<()> {
        let file = Settings::open(g)?;
        let active = String::from_utf8(bytes(&g.conf)?)?;
        let project = file.read()?.0;
        ensure!(
            project == self.old_json.as_bytes() || project == self.new_json.as_bytes(),
            "宝塔项目已被外部修改，未覆盖站点配置"
        );
        if active != self.old_conf {
            ensure!(active == self.new_conf, "外部修改，未覆盖站点配置");
            atomic(
                &g.conf,
                self.old_conf.as_bytes(),
                checked(&g.conf, false)?.mode() & 0o644,
            )?;
        }
        if project != self.old_json.as_bytes() {
            file.replace(self.new_json.as_bytes(), self.old_json.as_bytes())?;
        }
        checked_reload()?;
        ensure!(
            bytes(&g.conf)? == self.old_conf.as_bytes()
                && Settings::open(g)?.read()?.0 == self.old_json.as_bytes(),
            "回退期间配置被改写，保留恢复日志"
        );
        Ok(())
    }

    pub(super) fn apply(&self, approval: Approval) -> Result<()> {
        ensure!(
            !root("journal").try_exists()? && !root(TXN).try_exists()?,
            "请先恢复上次事务"
        );
        let config_path = Path::new(CONFIG);
        checked(config_path, false)?;
        let policy = fs::read(config_path)?;
        let mut all: Vec<Grant> = serde_json::from_slice(&policy)?;
        let g = all
            .iter_mut()
            .find(|g| g.id == self.id)
            .context("站点已撤销")?;
        ensure!(
            sha256(serde_json::to_vec(&*g)?) == self.pin
                && !ledger()?.get(&g.id).is_some_and(|v| v.retired),
            "站点授权已变化"
        );
        let (chain, key) = live_pair(g)?;
        ensure!(
            tls::metadata(&g.id, &chain)?.fingerprint == self.fp,
            "迁移前证书已变化"
        );
        let original = policy::PairPin::new(&chain, &key);
        preflight().context("原生迁移前 Nginx 隔离预检未通过")?;
        if let Approval::Legacy { interactive } = approval {
            let Assessment::Legacy(fresh) = assess(g)? else {
                anyhow::bail!("站点已不属于旧版迁移目标");
            };
            ensure!(*fresh == *self, "待迁移内容已变化，请重新预览");
            ensure!(
                interactive || !self.ipv6 || g.panel_ipv6 == Some(true),
                "旧授权未确认 IPv6 443，请使用 sudo lanqin-node cert auto 逐项核对"
            );
            probe(&g.sni, &self.fp).context("迁移前 HTTPS 入口与原证书不一致")?;
        }
        let file = Settings::open(g)?;
        let mode = checked(&g.conf, false)?.mode() & 0o644;
        require_pair(g, &original)?;
        ensure!(
            bytes(&g.conf)? == self.old_conf.as_bytes()
                && file.read()?.0 == self.old_json.as_bytes()
                && fs::read(config_path)? == policy,
            "确认期间配置已变化"
        );
        let backup = root(&g.id).join(format!("native-{}.json", sha256(serde_json::to_vec(self)?)));
        checked(&root(&g.id), true)?;
        write_json(&backup, self)?;
        write_json(&root(TXN), self)?;
        let mut next = g.clone();
        next.config_hash.clear();
        next.https_hash = nginx::native_hash(&self.new_conf);
        next.panel_ipv6 = Some(self.ipv6);
        next.expected = self.fp.clone();
        let reviewed = Project::parse(self.new_json.as_bytes(), &g.sni, &g.names)?;
        let shape = reviewed.ssl_template().and_then(|template| {
            nginx::panel::TemplatePin::capture(&self.new_conf, &g.sni, self.ipv6, template)
        });
        // Automatic conversion cannot approve a new template after local enrollment.
        if approval == Approval::Reviewed && g.panel_ipv6.is_none() && !g.config_hash.is_empty() {
            next.panel_template = shape;
        } else if g.panel_template != shape {
            next.panel_template = None;
        }
        let change = (|| -> Result<()> {
            file.replace(self.old_json.as_bytes(), self.new_json.as_bytes())?;
            ensure!(
                bytes(&g.conf)? == self.old_conf.as_bytes(),
                "站点已被外部修改"
            );
            if self.new_conf != self.old_conf {
                atomic(&g.conf, self.new_conf.as_bytes(), mode)?;
            }
            ensure!(current(&next)?.fingerprint == self.fp, "证书已变化");
            reload(&next.sni, &self.fp)?;
            if self.ipv6 {
                probe_at(&next.sni, &self.fp, "[::1]:443")?;
            }
            require_pair(&next, &original)?;
            ensure!(
                bytes(&g.conf)? == self.new_conf.as_bytes()
                    && Settings::open(g)?.read()?.0 == self.new_json.as_bytes()
                    && fs::read(config_path)? == policy,
                "验证期间配置被改写"
            );
            Ok(())
        })();
        if let Err(err) = change {
            self.restore(g)?;
            finish(&root(TXN))?;
            return Err(err.context("切换失败，已回退宝塔项目及 Nginx 配置"));
        }
        *g = next;
        if let Err(err) = write_json(config_path, &all) {
            // An fsync error may occur after rename. Never roll back a committed pin.
            recover()?;
            return Err(err.context("原生切换授权落盘失败，请复核"));
        }
        finish(&root(TXN))?;
        println!("宝塔原生 SSL 切换完成，备份：{}", backup.display());
        Ok(())
    }
}

pub(super) fn recover() -> Result<()> {
    if !root(TXN).try_exists()? {
        return Ok(());
    }
    checked(&root(TXN), false)?;
    let plan: Plan = read_json(&root(TXN))?;
    let all = grants()?;
    let g = all
        .iter()
        .find(|g| g.id == plan.id)
        .context("找不到待恢复站点")?;
    if sha256(serde_json::to_vec(g)?) == plan.pin {
        plan.restore(g)?;
    } else {
        ensure!(
            g.config_hash.is_empty()
                && g.https_hash == nginx::native_hash(&plan.new_conf)
                && bytes(&g.conf)? == plan.new_conf.as_bytes()
                && Settings::open(g)?.read()?.0 == plan.new_json.as_bytes()
                && current(g)?.fingerprint == plan.fp,
            "站点被外部修改，保留备份"
        );
    }
    finish(&root(TXN))
}

pub(super) fn after_sync() -> Result<()> {
    recover()?;
    if !root(QUEUE).try_exists()? {
        return Ok(());
    }
    checked(&root(QUEUE), false)?;
    let id: String = read_json(&root(QUEUE))?;
    let list = grants()?;
    if let Some(g) = list
        .iter()
        .find(|g| g.id == id && !g.config_hash.is_empty())
    {
        let attempt = preview(g, true)
            .and_then(|plan| plan.context("宝塔项目不可用")?.apply(Approval::Queued));
        if !root(TXN).try_exists()? {
            finish(&root(QUEUE))?;
        }
        return attempt;
    }
    finish(&root(QUEUE))
}
