use crate::{
    nginx::{self, CERT, SNIPPET, STUB},
    nginx_guard::{self, NGINX, Operation},
    policy, retirement, tls, trust,
};
mod native;
mod upstream;
use anyhow::{Context, Result, ensure};
use rcgen::KeyPair;
use serde::{Deserialize, Serialize};
use ssh_tg_common::{
    cert::{LocalIssue, NginxIssue, Reply, Request, Site, Task},
    now, read_json, sha256, write_json,
};
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    net::TcpStream,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const BASE: &str = "/var/lib/lanqin-helper";
const CONFIG: &str = "/etc/lanqin-cert/sites.json";
const CONF: &str = "/www/server/panel/vhost/nginx";
const LIMIT: usize = 65536;
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Grant {
    id: String,
    names: Vec<String>,
    sni: String,
    dir: PathBuf,
    conf: PathBuf,
    expected: String,
    initial: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    config_hash: String,
    // Empty for HTTP bootstrap grants and pre-upgrade native TLS grants.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    https_hash: String,
    // Set only after local review. Some(false) is an IPv4-only panel site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    panel_ipv6: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    panel_template: Option<nginx::panel::TemplatePin>,
}
#[derive(Default, Serialize, Deserialize)]
struct Stats {
    attempts: Vec<i64>,
    #[serde(default)]
    initial_used: bool,
    active: String,
    #[serde(default)]
    csr: String,
    stage: bool,
    finished: String,
    result: String,
    fingerprint: String,
    history: Vec<String>,
}
#[derive(Serialize, Deserialize)]
struct Journal {
    id: String,
    order: String,
    new: String,
    old: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pair: Option<policy::PairChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_chain: Option<String>,
}
fn root(name: &str) -> PathBuf {
    Path::new(BASE).join(name)
}
fn checked(p: &Path, dir: bool) -> Result<fs::Metadata> {
    ensure!(p.is_absolute() && p.canonicalize()? == p, "path changed");
    for parent in p.ancestors() {
        let m = fs::symlink_metadata(parent)?;
        ensure!(
            m.uid() == 0 && m.mode() & 0o022 == 0 && !m.is_symlink(),
            "untrusted path"
        );
        if parent == p {
            ensure!(
                if dir {
                    m.is_dir()
                } else {
                    m.is_file() && m.nlink() == 1
                },
                "not private path"
            )
        }
    }
    Ok(fs::metadata(p)?)
}
fn bytes(p: &Path) -> Result<Vec<u8>> {
    let m = checked(p, false)?;
    ensure!(m.len() <= LIMIT as u64, "file too large");
    Ok(fs::read(p)?)
}
fn atomic(p: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = p.parent().context("dir")?;
    checked(dir, true)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    tmp.persist(p)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
fn field<'a>(text: &'a str, key: &str) -> Result<&'a str> {
    let mut values = text.lines().filter_map(|l| {
        let line = l.split('#').next()?.trim();
        let mut parts = line.split_whitespace();
        if parts.next()? != key {
            return None;
        };
        Some(line[key.len()..].trim().trim_end_matches(';').trim())
    });
    let first = values
        .next()
        .with_context(|| format!("缺少独立的 {key} 指令"))?;
    ensure!(values.next().is_none(), "重复的 {key} 指令");
    Ok(first)
}
fn location(text: &str) -> Result<(PathBuf, String)> {
    let cert = Path::new(field(text, "ssl_certificate")?);
    let dir = cert.parent().context("cert directory")?;
    ensure!(
        dir.parent() == Some(Path::new(CERT))
            && cert == dir.join("fullchain.pem")
            && Path::new(field(text, "ssl_certificate_key")?) == dir.join("privkey.pem"),
        "证书路径不符合宝塔标准目录结构"
    );
    checked(dir, true).context("请检查站点证书目录和父目录权限")?;
    let host = field(text, "server_name")?
        .split_whitespace()
        .find(|s| !s.contains('*') && s.contains('.'))
        .context("需要至少一个明确的 SNI 域名")?
        .to_ascii_lowercase();
    rustls::pki_types::ServerName::try_from(host.as_str())?;
    Ok((dir.to_owned(), host))
}
#[derive(Debug)]
struct PanelDrift;
impl std::fmt::Display for PanelDrift {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "宝塔 SSL 开关、443 监听或证书引用已变化，请核对后运行 sudo lanqin-node cert authorize",
        )
    }
}

fn native_binding(g: &Grant, text: &str) -> Result<()> {
    native::check(g, text).context(PanelDrift)?;
    native_pin(g, text)
}

fn native_pin(g: &Grant, text: &str) -> Result<()> {
    let (d, sni) = location(text)?;
    ensure!(d == g.dir && sni == g.sni, "site changed");
    if !g.https_hash.is_empty() {
        let stats = match nginx::native_delta(text, &g.sni, &g.https_hash) {
            Some(stats) => stats,
            None => native::regenerated(g, text)?
                .context("HTTPS 配置超出已确认的宝塔模板或调参范围，请重新核对授权")?,
        };
        if stats {
            check_site_total(&g.sni)?;
        }
    }
    Ok(())
}

#[derive(Debug)]
struct LegacyHttps;

impl std::fmt::Display for LegacyHttps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("历史 lanqin-https.inc 配置待迁移至宝塔原生 SSL；请执行 sudo lanqin-node cert migrate 预览，或执行 sudo lanqin-node cert auto")
    }
}

enum Assessment {
    Ready(Site),
    Legacy(Box<native::Plan>),
}

// All inventory and install paths fail closed on a pending migration. Only
// local, explicitly approved maintenance can consume the plan itself.
fn current(g: &Grant) -> Result<Site> {
    match assess(g)? {
        Assessment::Ready(site) => Ok(site),
        Assessment::Legacy(_) => Err(anyhow::anyhow!(LegacyHttps)),
    }
}

fn assess(g: &Grant) -> Result<Assessment> {
    let text = String::from_utf8(bytes(&g.conf)?)?;
    if g.config_hash.is_empty() {
        native_binding(g, &text)?;
    } else if pending(g, &text).map_err(|e| {
        if !text.contains(SNIPPET) && g.dir.join("fullchain.pem").is_file() {
            e.context(PanelDrift)
        } else {
            e
        }
    })? {
        return Ok(Assessment::Ready(Site {
            id: g.id.clone(),
            names: g.names.clone(),
            expires: 0,
            fingerprint: String::new(),
            first_issue: true,
            local_issue: None,
        }));
    }
    let key =
        checked(&g.dir.join("privkey.pem"), false).context("请检查 privkey.pem 文件及权限")?;
    ensure!(key.mode() & 0o077 == 0, "privkey.pem 仅限 root 访问");
    let site = tls::metadata(&g.id, &bytes(&g.dir.join("fullchain.pem"))?)?;
    ensure!(site.names == g.names, "SAN drift");
    if !g.config_hash.is_empty()
        && native::needs_conversion(g).context(PanelDrift)?
        && !native::queued(g)
    {
        // pending() already validated the pinned vhost and exact active
        // snippet. Do not infer legacy status from the filename alone.
        let plan = native::legacy(g, &text)?;
        return Ok(Assessment::Legacy(Box::new(plan)));
    }
    Ok(Assessment::Ready(site))
}
fn local_issue(g: &Grant, err: &anyhow::Error) -> LocalIssue {
    if err.is::<LegacyHttps>() {
        return LocalIssue::LegacyHttpsMigration;
    }
    if err.is::<PanelDrift>() {
        return LocalIssue::PanelSslDrift;
    }
    match err.downcast_ref::<io::Error>().map(io::Error::kind) {
        Some(io::ErrorKind::NotFound) => match fs::symlink_metadata(&g.conf) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => LocalIssue::ConfigMissing,
            _ => LocalIssue::FileMissing,
        },
        Some(io::ErrorKind::PermissionDenied) => LocalIssue::PermissionDenied,
        _ => LocalIssue::ValidationFailed,
    }
}

// Only inventory tolerates a broken grant. Prepare/install still call current().
// An omitted ID means revocation, so keep an explicit, non-installable report.
fn inventory(g: &Grant) -> Site {
    current(g).unwrap_or_else(|err| Site {
        id: g.id.clone(),
        names: g.names.clone(),
        expires: 0,
        fingerprint: String::new(),
        first_issue: false,
        local_issue: Some(local_issue(g, &err)),
    })
}

// The socket service must not gain write access to /etc. The separate ledger
// is protected by the existing transaction lock and can only subtract grants.
fn ledger() -> Result<retirement::Ledger> {
    let path = root("retirement.json");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Default::default()),
        _ => Ok(serde_json::from_slice(&bytes(&path)?)?),
    }
}

fn grants() -> Result<Vec<Grant>> {
    checked(Path::new(CONFIG), false)?;
    let mut sites: Vec<Grant> = read_json(Path::new(CONFIG))?;
    let state = ledger()?;
    sites.retain(|g| !state.get(&g.id).is_some_and(|s| s.retired));
    Ok(sites)
}

fn missing_config(g: &Grant) -> bool {
    g.names.len() == 1
        && g.names[0] == g.sni
        && nginx::dns_name(&g.sni)
        && g.conf.as_os_str() == Path::new(CONF).join(format!("{}.conf", g.sni)).as_os_str()
        && g.dir.as_os_str() == Path::new(CERT).join(&g.sni).as_os_str()
        && g.id == sha256(g.dir.as_os_str().as_encoded_bytes())
        && matches!(fs::symlink_metadata(&g.conf), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

fn panel_deletions(sites: &[Grant]) -> Result<Vec<String>> {
    use rusqlite::{Connection, OpenFlags};
    let missing =
        |p: &Path| matches!(fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound);
    let sidecars = |p: &Path| ["db-wal", "db-shm", "db-journal"].map(|ext| p.with_extension(ext));
    let open = |path: &Path| -> Result<Connection> {
        ensure!(checked(path, false)?.mode() & 0o400 != 0, "站点库不可读");
        for file in sidecars(path) {
            if !missing(&file) {
                checked(&file, false)?;
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let db = Connection::open_with_flags(path, flags)?;
        db.busy_timeout(Duration::from_millis(500))?;
        Ok(db)
    };
    checked(Path::new(CONF), true)?;
    let db = Path::new("/www/server/panel/data/db");
    let mut site = open(&db.join("site.db"))?;
    let tx = site.transaction()?;
    let docker = db.join("docker.db");
    let base = Path::new("/www/dk_project");
    // Only a host with no Docker evidence can use site.db alone. A partial
    // installation, dangling link or read error invalidates this observation.
    let panel = if sites.iter().all(|g| g.panel_ipv6.is_none())
        && missing(&docker)
        && sidecars(&docker).iter().all(|file| missing(file))
        && missing(base)
    {
        retirement::Panel::read(&tx, None)?
    } else {
        checked(base, true)?;
        let mut docker = open(&docker)?;
        let docker_tx = docker.transaction()?;
        retirement::Panel::read(&tx, Some((&docker_tx, &base.join("sites"))))?
    };
    drop(tx);
    let queue = root("native-pending");
    let queued: Option<String> = if missing(&queue) {
        None
    } else {
        Some(serde_json::from_slice(&bytes(&queue)?)?)
    };
    let mut candidates = Vec::new();
    let mut live = false;
    for g in sites {
        if missing_config(g) {
            if panel.absent(&g.sni)
                && queued.as_ref() != Some(&g.id)
                && checked(&root(&g.id).join("state"), false).is_ok()
                && stats(g).is_ok_and(|s| s.active.is_empty())
                && missing(&root(&g.id).join("pending.pem"))
            {
                candidates.push(g);
            }
        } else if !live && checked(&g.conf, false).is_ok() && panel.live(&g.sni) {
            live = true;
        }
    }
    // No independent live binding: the panel may be migrating or unmounted.
    ensure!(live, "无法确认宝塔站点库与配置目录可用");
    // A renamed vhost or another config referencing the old name is ambiguous.
    for entry in fs::read_dir(CONF)? {
        if candidates.is_empty() {
            break;
        }
        let file = entry?.path();
        if file.extension().is_some_and(|ext| ext == "conf") {
            let text = String::from_utf8(bytes(&file)?)?.to_ascii_lowercase();
            candidates.retain(|g| !text.contains(&g.sni.to_ascii_lowercase()));
        }
    }
    Ok(candidates.into_iter().map(|g| g.id.clone()).collect())
}

fn sync_grants() -> Result<Vec<Grant>> {
    let mut sites = grants()?;
    let mut state = ledger()?;
    let before = state.clone();
    let deleted = if sites.iter().any(missing_config) {
        panel_deletions(&sites).unwrap_or_else(|error| {
            if let Some(reason) =
                retirement::diagnostic(&error, &root("retirement-warning.json"), now())
            {
                eprintln!("宝塔站点退出检查暂停，保留授权并重新计时：{reason}");
            }
            vec![]
        })
    } else {
        vec![]
    };
    let ts = now();
    for g in &sites {
        retirement::observe(
            &mut state,
            &g.id,
            deleted.contains(&g.id) && missing_config(g),
            ts,
        );
    }
    if state != before {
        if write_json(&root("retirement.json"), &state).is_err() {
            eprintln!("无法保存站点退出记录，本轮保留原授权清单");
            return Ok(sites);
        }
        sites.retain(|g| {
            let retired = state.get(&g.id).is_some_and(|v| v.retired);
            if retired {
                eprintln!("宝塔站点持续缺失，已退出托管，证书文件保留：{}", g.id);
            }
            !retired
        });
    }
    Ok(sites)
}

fn save_grants(sites: &[Grant]) -> Result<()> {
    // Only a confirmed local edit compacts the read-only list. Commit it first:
    // if interrupted, a retired site stays disabled until local reauthorization.
    let mut state = ledger()?;
    write_json(Path::new(CONFIG), &sites)?;
    let count = state.len();
    state.retain(|id, entry| !entry.retired && sites.iter().any(|g| &g.id == id));
    if state.len() != count {
        write_json(&root("retirement.json"), &state)?;
    }
    Ok(())
}

// Local CLI only; none of these operations is an IPC request. Hold the same
// lock as deployment to avoid displaying a half-installed certificate pair.
fn inspect(check: bool) -> Result<()> {
    let sites = grants()?;
    println!("本机授权站点：{}", sites.len());
    let mut failures = 0;
    for g in &sites {
        println!("{}  ·  {}", g.sni, g.id);
        println!("  SAN：{}", g.names.join(", "));
        let site = match current(g) {
            Ok(site) => site,
            Err(err) => {
                if err.is::<LegacyHttps>() {
                    eprintln!("  待迁移：{err}");
                } else {
                    eprintln!("  需人工核对路径、权限、配置和 SAN：{err}");
                }
                if local_issue(g, &err) == LocalIssue::ConfigMissing {
                    eprintln!(
                        "  Nginx 配置不存在。仅在确认站点已删除后执行 sudo lanqin-node cert revoke {}",
                        g.id
                    );
                }
                failures += 1;
                continue;
            }
        };
        if site.first_issue {
            println!("  HTTP · 等待首次签发，尚未启用 HTTPS");
            continue;
        }
        let left = site.expires - now();
        let validity = if left <= 0 {
            "已过期".to_owned()
        } else {
            format!("剩余 {} 天", (left + 86399) / 86400)
        };
        println!("  {validity}  ·  SHA-256 {}", site.fingerprint);
        if check {
            let state = stats(g)?;
            let expected = if state.fingerprint.is_empty() {
                &g.expected
            } else {
                &state.fingerprint
            };
            if left <= 0
                || &site.fingerprint != expected
                || probe(&g.sni, &site.fingerprint).is_err()
                || (g.panel_ipv6 == Some(true)
                    && g.config_hash.is_empty()
                    && probe_at(&g.sni, &site.fingerprint, "[::1]:443").is_err())
            {
                failures += 1;
                eprintln!("  异常：请核对有效期、授权指纹、证书链及本地 HTTPS 入口");
            } else {
                println!("  通过：本地 SNI、证书链及指纹一致");
            }
        }
    }
    ensure!(failures == 0, "{failures} 个站点需要处理");
    Ok(())
}

fn revoke(id: Option<String>, confirmed: bool) -> Result<()> {
    let mut sites = grants()?;
    ensure!(!sites.is_empty(), "当前没有授权站点");
    let i = if let Some(id) = id {
        sites
            .iter()
            .position(|g| g.id == id)
            .context("未找到授权站点，请核对完整站点 ID")?
    } else {
        ensure!(!confirmed, "非交互撤销必须指定完整站点 ID");
        for (i, g) in sites.iter().enumerate() {
            println!("{}. {} · {}", i + 1, g.sni, g.names.join(", "));
        }
        println!("输入要撤销的序号（回车取消）：");
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if line.trim().is_empty() {
            return Ok(());
        }
        line.trim()
            .parse::<usize>()?
            .checked_sub(1)
            .filter(|&i| i < sites.len())
            .context("无效序号")?
    };
    if !confirmed {
        println!(
            "仅取消 {} 的本地管理授权，保留线上证书和密钥。确认？[y/N]",
            sites[i].sni
        );
        if !yes()? {
            return Ok(());
        }
    }
    sites.remove(i);
    save_grants(&sites)?;
    println!("本地授权已撤销，DNS 将在下次同步时更新。此操作不会吊销 CA 证书。");
    Ok(())
}

fn empty_target(dir: &Path) -> Result<()> {
    for file in ["fullchain.pem", "privkey.pem"] {
        ensure!(
            matches!(fs::symlink_metadata(dir.join(file)), Err(e) if e.kind() == io::ErrorKind::NotFound),
            "已有证书或私钥，拒绝覆盖"
        );
    }
    Ok(())
}

// Never trust a new wildcard include on its path alone. Recheck the actual
// files on every use, without updating the grant or accepting arbitrary logs.
fn check_site_total(host: &str) -> Result<()> {
    let dir = Path::new(nginx::EXTENSIONS).join(host);
    checked(&dir, true)?;
    for item in fs::read_dir(&dir)? {
        let name = item?.file_name();
        ensure!(
            !name.as_encoded_bytes().ends_with(b".conf") || name == "site_total.conf",
            "宝塔扩展目录包含其他配置，请重新核对授权"
        );
    }
    let log = bytes(&dir.join("site_total.conf"))?;
    ensure!(
        nginx::site_total_log(std::str::from_utf8(&log)?),
        "宝塔统计扩展内容不匹配，请重新核对授权"
    );
    Ok(())
}

// Backups are candidates, not authority: tuning_delta must reproduce the
// root-approved digest before it compares any normalized configuration.
fn verified_tuning(g: &Grant, http: &nginx::HttpSite) -> Option<bool> {
    if g.id != sha256(g.dir.as_os_str().as_encoded_bytes()) {
        return None;
    }
    let dir = root(&g.id);
    checked(&dir, true).ok()?;
    let exact = dir.join(format!("http-{}.bak", g.config_hash));
    let backups = fs::read_dir(dir).ok()?.flatten().filter_map(|e| {
        let f = e.file_name();
        let hash = f.to_str()?.strip_prefix("http-")?.strip_suffix(".bak")?;
        let hash = hash.strip_prefix("panel-").unwrap_or(hash);
        (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then(|| e.path())
    });
    std::iter::once(exact)
        .chain(backups.take(16))
        .find_map(|path| {
            let backup = String::from_utf8(bytes(&path).ok()?).ok()?;
            http.tuning_delta(&backup, &g.config_hash)
        })
}

fn managed_binding(g: &Grant, text: &str) -> Result<()> {
    let http = nginx::http(text)?;
    ensure!(
        http.prepared == text
            && http.host == g.sni
            && http.names == g.names
            && g.dir == Path::new(CERT).join(&http.host),
        "首签配置与本机授权不符"
    );
    if http
        .binding_delta(&g.config_hash)
        .or_else(|| verified_tuning(g, &http))
        .context("站点配置已变化，请重新核对授权")?
    {
        check_site_total(&http.host)?;
    }
    checked(&g.dir, true)?;
    Ok(())
}

fn pending(g: &Grant, text: &str) -> Result<bool> {
    managed_binding(g, text)?;
    let inc = bytes(&g.dir.join(SNIPPET))?;
    if inc == STUB.as_bytes() {
        ensure!(g.expected.is_empty(), "已接管站点不能退回首签");
        empty_target(&g.dir)?;
        return Ok(true);
    }
    ensure!(
        inc == nginx::snippet(&g.sni).as_bytes(),
        "HTTPS include 已修改"
    );
    Ok(false)
}

// Called only by the interactive root-only configure/authorize path. IPC,
// inspection and deployment always use current() and never repair permissions.
fn confirm_key_access(g: &Grant, text: &str, chain: &[u8]) -> Result<()> {
    let path = g.dir.join("privkey.pem");
    let before = checked(&path, false).context("请检查 privkey.pem 文件及权限")?;
    if before.mode() & 0o077 == 0 {
        return Ok(());
    }
    let target = policy::restricted_key_mode(before.mode())
        .context("privkey.pem 权限异常，请在本机手动检查")?;
    ensure!(
        io::stdin().is_terminal(),
        "privkey.pem 权限过宽，需在本机终端确认修复"
    );
    let kind = if nginx::reverse_proxy(text) {
        "Nginx 反向代理"
    } else {
        "Nginx 网站"
    };
    println!("发现站点：{} · {kind} · 已配置 HTTPS", g.sni);
    println!(
        "私钥：{path:?} · 当前权限 {:03o} → 建议 {target:03o}",
        before.mode() & 0o777
    );
    println!(
        "若其他非 root 服务需要读取此私钥，请选 N。修复立即生效，不等同于授权。是否修复？[y/N]"
    );
    ensure!(yes()?, "未修复私钥权限，文件未修改");

    host_test().context("修复前 Nginx 检查失败，未修改权限")?;
    ensure!(
        bytes(&g.conf)? == text.as_bytes() && bytes(&g.dir.join("fullchain.pem"))? == chain,
        "确认期间配置或证书已变化，请重新扫描"
    );
    // Bind chmod to the checked inode rather than following a replaced path.
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    let same = |m: &fs::Metadata| m.dev() == before.dev() && m.ino() == before.ino();
    let pinned = file.metadata()?;
    ensure!(
        same(&pinned)
            && same(&checked(&path, false)?)
            && pinned.mode() == before.mode()
            && pinned.ctime() == before.ctime()
            && pinned.ctime_nsec() == before.ctime_nsec(),
        "确认期间私钥或权限已变化，请重新扫描"
    );
    file.set_permissions(fs::Permissions::from_mode(target))?;
    let after = checked(&path, false)?;
    ensure!(
        same(&after) && after.mode() & 0o7777 == target,
        "私钥权限复核失败"
    );
    host_test().context("已收紧私钥权限，但 Nginx 检查失败；请检查配置，未重载")?;
    println!("私钥权限已修复为 {target:03o}，Nginx 配置检查通过。");
    Ok(())
}

fn candidate(p: &Path, allow_key_repair: bool) -> Result<Option<(Grant, Site)>> {
    let text = String::from_utf8(bytes(p).context("请核对配置文件及父目录权限")?)?;
    if nginx::auxiliary(
        p.file_name().and_then(|s| s.to_str()).unwrap_or_default(),
        &text,
    ) {
        return Ok(None);
    }
    let (dir, sni, names, config_hash, prepared) = if nginx::has_tls(&text) {
        let (dir, host) = location(&text)?;
        (dir, host, vec![], String::new(), false)
    } else {
        let http = nginx::http(&text)?;
        let dir = Path::new(CERT).join(&http.host);
        checked(Path::new(CERT), true)?;
        if dir.try_exists()? {
            checked(&dir, true)?;
        }
        (
            dir,
            http.host,
            http.names,
            sha256(&text),
            http.prepared == text,
        )
    };
    let mut g = Grant {
        id: sha256(dir.as_os_str().as_encoded_bytes()),
        names,
        sni,
        dir,
        conf: p.to_owned(),
        expected: String::new(),
        initial: false,
        panel_ipv6: None,
        panel_template: None,
        https_hash: if config_hash.is_empty() {
            nginx::native_hash(&text)
        } else {
            String::new()
        },
        config_hash,
    };
    let first = if g.config_hash.is_empty() {
        false
    } else if prepared {
        pending(&g, &text)?
    } else {
        empty_target(&g.dir)?;
        let inc = g.dir.join(SNIPPET);
        ensure!(
            !inc.try_exists()? || bytes(&inc)? == STUB.as_bytes(),
            "已存在其他 HTTPS include"
        );
        true
    };
    let site = if first {
        Site {
            id: g.id.clone(),
            names: g.names.clone(),
            fingerprint: String::new(),
            expires: 0,
            first_issue: true,
            local_issue: None,
        }
    } else {
        let chain =
            bytes(&g.dir.join("fullchain.pem")).context("请检查 fullchain.pem 文件及权限")?;
        let site = tls::metadata(&g.id, &chain).context("无法识别证书或 SAN")?;
        ensure!(
            g.config_hash.is_empty() || site.names == g.names,
            "域名与证书 SAN 不符"
        );
        g.names = site.names.clone();
        g.expected = site.fingerprint.clone();
        if allow_key_repair {
            confirm_key_access(&g, &text, &chain)?;
        } else {
            ensure!(
                checked(&g.dir.join("privkey.pem"), false)?.mode() & 0o077 == 0,
                "私钥权限过宽；请先在本机核对并收紧权限"
            );
        }
        site
    };
    if first {
        g.panel_ipv6 = native::first_issue(&g, &text)?;
    } else if g.config_hash.is_empty() {
        g.panel_ipv6 = native::check(&g, &text).context(PanelDrift)?;
    }
    g.panel_template = native::capture(&g, &text)?;
    Ok(Some((g, site)))
}

// Runs only after interactive approval, never from the socket service. The
// service retains its read-only vhost mount and can activate only the snippet.
fn prepare_http(g: &mut Grant, base: &Path) -> Result<()> {
    let original = bytes(&g.conf)?;
    ensure!(sha256(&original) == g.config_hash, "确认期间配置已改变");
    let http = nginx::http(std::str::from_utf8(&original)?)?;
    // Bootstrap only. Never put fake certificate directives in comments.
    let prepared = http.prepared;
    ensure!(prepared.len() <= LIMIT, "配置过大");
    if prepared.as_bytes() != original {
        host_test()?;
        if !g.dir.try_exists()? {
            fs::create_dir(&g.dir)?;
            File::open(CERT)?.sync_all()?;
        }
        checked(&g.dir, true)?;
        empty_target(&g.dir)?;
        let inc = g.dir.join(SNIPPET);
        if !inc.try_exists()? {
            create_new(&inc, STUB.as_bytes())?;
        }
        ensure!(bytes(&inc)? == STUB.as_bytes(), "首签 include 冲突");
        let backup = base.join(format!("http-{}.bak", g.config_hash));
        atomic(&backup, &original, 0o600)?;
        let mode = checked(&g.conf, false)?.mode() & 0o644;
        ensure!(bytes(&g.conf)? == original, "配置已改变");
        atomic(&g.conf, prepared.as_bytes(), mode)?;
        g.config_hash = sha256(&prepared);
        if let Err(e) = check_include(g) {
            ensure!(
                bytes(&g.conf)? == prepared.as_bytes(),
                "配置被外部修改，请检查备份"
            );
            atomic(&g.conf, &original, mode)?;
            return Err(e.context("已恢复原 HTTP 配置"));
        }
        println!("原 HTTP 配置备份：{}", backup.display());
    } else {
        check_include(g)?;
    }
    ensure!(current(g)?.first_issue, "首签目标已变化");
    Ok(())
}

fn create_new(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("dir")?;
    checked(dir, true)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn configure(append: bool) -> Result<()> {
    checked(Path::new(CONF), true)?;
    let mut grants = if append { grants()? } else { vec![] };
    let retained = grants.len();
    println!("宝塔 Nginx：扫描可授权站点。请先停用其他工具的重复续签。");
    if append {
        println!("保留 {retained} 个已授权站点及其未完成的请求。")
    } else {
        println!("重新配置会替换整个授权清单。")
    }
    let mut auxiliary = 0;
    let mut choices: Vec<(Grant, Site)> = Vec::new();
    let mut legacy = Vec::new();
    let mut paths = fs::read_dir(CONF)?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    for p in paths {
        if p.extension().is_none_or(|x| x != "conf") {
            continue;
        }
        let (grant, site) = match candidate(&p, !append) {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                auxiliary += 1;
                continue;
            }
            Err(err) => {
                eprintln!("跳过 {:?}：{err:#}", p.file_name().unwrap_or_default());
                continue;
            }
        };
        if let Some((i, old)) = grants.iter().enumerate().find(|(_, g)| g.dir == grant.dir)
            && old.config_hash.is_empty()
            && (old.https_hash.is_empty()
                || (old.panel_template.is_none() && grant.panel_template.is_some()))
            && !grant.https_hash.is_empty()
            && old.conf == grant.conf
            && old.sni == grant.sni
            && old.names == grant.names
        {
            let state = stats(old)?;
            let expected = if state.fingerprint.is_empty() {
                &old.expected
            } else {
                &state.fingerprint
            };
            if *expected == site.fingerprint
                && probe(&old.sni, expected).is_ok()
                && current(old).is_ok()
            {
                println!(
                    "{}：旧版 HTTPS 授权，待确认当前配置基线 {:?}，不换证。",
                    old.sni, old.conf
                );
                legacy.push((
                    i,
                    grant.https_hash,
                    site.fingerprint,
                    grant.panel_ipv6,
                    grant.panel_template,
                ));
            } else {
                eprintln!("跳过 {}：旧授权指纹或 HTTPS 入口不一致", old.sni);
            }
            continue;
        }
        if grants.iter().any(|g| g.dir == grant.dir)
            || choices.iter().any(|(g, _)| g.dir == grant.dir)
        {
            println!("{}：相同证书目录已授权或已列出", grant.sni);
            continue;
        }
        if !site.first_issue && probe(&grant.sni, &site.fingerprint).is_err() {
            eprintln!("跳过 {}：本机 HTTPS 与证书指纹不一致或不可用", grant.sni);
            continue;
        }
        choices.push((grant, site));
    }
    if auxiliary > 0 {
        println!("已略过 {auxiliary} 个宝塔系统配置。");
    }
    // Migration keeps the original order, fingerprint and rolling budget.
    let mut migrations = vec![];
    for g in &grants {
        match native::review(g) {
            Ok(Some(plan)) => {
                println!(
                    "{}：{}，将更新宝塔项目、检查并重载 Nginx。",
                    g.sni,
                    plan.describe()
                );
                migrations.push((g.sni.clone(), plan));
            }
            Err(e) => eprintln!("跳过 {} 的宝塔原生迁移：{e}", g.sni),
            _ => {}
        }
    }
    if choices.is_empty() && migrations.is_empty() && legacy.is_empty() {
        println!("没有可新增的站点，保留原授权。");
        return Ok(());
    }
    for (i, (g, site)) in choices.iter().enumerate() {
        let state = if site.first_issue {
            match g.panel_ipv6 {
                Some(true) => "HTTP 首签后同步宝塔原生 SSL · 双栈",
                Some(false) => "HTTP 首签后同步宝塔原生 SSL · IPv4",
                None => "HTTP 首签",
            }
            .to_string()
        } else {
            format!("HTTPS · 剩余 {} 天", (site.expires - now()) / 86400)
        };
        println!(
            "{}. {} · {state} · {:?}",
            i + 1,
            site.names.join(", "),
            g.conf
        );
    }
    println!(
        "HTTP 站点将备份配置并加入空的 HTTPS 引用。新增授权不等于立即签发，需在 DNS 后台创建计划。"
    );
    println!(
        "默认全选 {} 个，剩余名额 {}。全选不允许已有证书提前换签。",
        choices.len(),
        64usize.saturating_sub(retained)
    );
    let dual = choices
        .iter()
        .any(|(g, site)| site.first_issue && g.panel_ipv6 == Some(false));
    if dual {
        println!(
            "若这些宝塔首签站点还需 IPv6，可输入 v 全选并额外开启 IPv6 443。请先核对 AAAA 与本机 IPv6。"
        );
    }
    if choices.iter().any(|(g, _)| g.panel_template.is_some())
        || legacy.iter().any(|v| v.4.is_some())
        || !migrations.is_empty()
    {
        println!(
            "宝塔反代：同时确认当前标准 SSL 模板和 HTTP/2、HTTP/3 生成格式。请核对 ssl_conf 的 TLS 版本、套件、HSTS；部分模板含 TLSv1.1，HTTP/3 模板可含会话票据及 0-RTT。分机不会主动开启这些选项。"
        );
    }
    println!("输入 y 确认以上站点及配置基线，m 逐项选择及设置提前接管，回车取消：");
    let mut mode = String::new();
    io::stdin().read_line(&mut mode)?;
    let manual = match mode.trim().to_ascii_lowercase().as_str() {
        "y" => false,
        "v" if dual => false,
        "m" => true,
        _ => return Ok(()),
    };
    for (mut grant, site) in choices {
        if mode.trim().eq_ignore_ascii_case("v") && site.first_issue && grant.panel_ipv6.is_some() {
            grant.panel_ipv6 = Some(true);
        }
        if manual {
            println!("授权 {}？[y/N]", site.names.join(", "));
            if !yes()? {
                continue;
            }
            if !site.first_issue {
                println!("允许一次窗口外的首次接管签发？[y/N]");
                grant.initial = yes()?;
            }
        }
        grants.push(grant);
    }
    ensure!(grants.len() <= 64, "最多 64 个站点，请用 m 选择子集");
    let mut pinned = vec![];
    for (i, hash, fp, ipv6, template) in legacy {
        let g = &mut grants[i];
        if manual {
            println!("确认 {} 当前 HTTPS 配置作为基线？[y/N]", g.sni);
            if !yes()? {
                continue;
            }
        }
        g.https_hash = hash;
        g.panel_ipv6 = ipv6;
        g.panel_template = template;
        pinned.push((i, fp));
    }
    if grants.len() == retained && migrations.is_empty() && pinned.is_empty() {
        return Ok(());
    }
    if manual {
        println!("保存 {} 个授权站点？[y/N]", grants.len());
        ensure!(yes()?, "未保存");
    }
    // The review can take time. Check all targets again before changing any vhost.
    for (i, fp) in pinned {
        let g = &grants[i];
        native::confirm_template(g)?;
        ensure!(current(g)?.fingerprint == fp, "确认期间证书已改变");
        probe(&g.sni, &fp)?;
    }
    for g in &grants[retained..] {
        native::confirm_template(g)?;
        if g.expected.is_empty() {
            ensure!(
                sha256(bytes(&g.conf)?) == g.config_hash,
                "确认期间配置已改变"
            );
        } else {
            ensure!(current(g)?.fingerprint == g.expected, "确认期间证书已改变");
            probe(&g.sni, &g.expected)?;
        }
    }
    // A local re-authorization invalidates any outstanding request. Keep
    // the rolling rate limit and previous successful backups intact.
    for g in &mut grants[retained..] {
        let base = root(&g.id);
        fs::create_dir_all(&base)?;
        checked(&base, true)?;
        if !g.config_hash.is_empty() && g.expected.is_empty() {
            prepare_http(g, &base)?;
        }
        if !g.config_hash.is_empty() {
            let pinned = bytes(&g.conf)?;
            ensure!(
                sha256(&pinned) == g.config_hash,
                "配置已改变，拒绝记录授权基线"
            );
            atomic(
                &base.join(format!("http-{}.bak", g.config_hash)),
                &pinned,
                0o600,
            )?;
        }
        let mut state = stats(g)?;
        state.active.clear();
        state.csr.clear();
        if state.fingerprint != g.expected {
            state.fingerprint.clear();
            state.finished.clear()
        }
        save(g, &state)?;
    }
    save_grants(&grants)?;
    for (host, plan) in migrations {
        if manual {
            println!("切换 {host} 为宝塔原生 SSL 并重载 Nginx？[y/N]");
            if !yes()? {
                continue;
            }
        }
        plan.apply(native::Approval::Reviewed)
            .with_context(|| format!("{host} 原生切换未完成"))?;
    }
    Ok(())
}
fn yes() -> Result<bool> {
    let mut a = String::new();
    io::stdin().read_line(&mut a)?;
    Ok(a.trim().eq_ignore_ascii_case("y"))
}
fn stats(g: &Grant) -> Result<Stats> {
    let p = root(&g.id).join("state");
    if p.exists() {
        read_json(&p)
    } else {
        Ok(Stats::default())
    }
}
fn save(g: &Grant, s: &Stats) -> Result<()> {
    write_json(&root(&g.id).join("state"), s)
}
fn done(s: &Stats) -> Reply {
    Reply::Done {
        state: s.result.clone(),
        fingerprint: s.fingerprint.clone(),
    }
}
fn process(grants: &[Grant], req: Request) -> Result<Reply> {
    let (t, chain) = match req {
        Request::List => {
            return Ok(Reply::Sites {
                sites: grants.iter().map(inventory).collect(),
            });
        }
        Request::Prepare { task } => (task, None),
        Request::Install { task, chain } => (task, Some(chain)),
    };
    let Task {
        site,
        order,
        state,
        days,
        stage,
    } = t;
    ensure!(
        policy::valid_days(days)
            && (16..=64).contains(&order.len())
            && order.bytes().all(|b| b.is_ascii_alphanumeric()),
        "task"
    );
    let g = grants
        .iter()
        .find(|g| g.id == site)
        .context("not authorized")?;
    let old = current(g)?;
    let base = root(&g.id);
    fs::create_dir_all(&base)?;
    checked(&base, true)?;
    let mut s = stats(g)?;
    let expected = if s.fingerprint.is_empty() {
        &g.expected
    } else {
        &s.fingerprint
    };
    ensure!(expected == &old.fingerprint, "unexpected local change");
    if s.finished == order {
        return Ok(done(&s));
    }
    let keypath = base.join("pending.pem");
    let ts = now();
    if chain.is_none() {
        ensure!(state == "csr", "stage");
        if s.active != order {
            let initial = g.initial && !s.initial_used && s.fingerprint.is_empty();
            // An explicitly approved first issuance is due now, with the same rate limit.
            let due = if old.first_issue { ts } else { old.expires };
            if !policy::reserve(&mut s.attempts, ts, due, days, stage, initial) {
                return Ok(Reply::Wait);
            }
            let key = KeyPair::generate()?;
            s.csr = tls::csr(&old.names, &key)?;
            atomic(&keypath, key.serialize_pem().as_bytes(), 0o600)?;
            s.active = order;
            s.stage = stage;
            s.initial_used |= !stage;
            save(g, &s)?;
        }
        ensure!(s.stage == stage, "mode");
        ensure!(
            !s.csr.is_empty() && keypath.is_file(),
            "missing pending CSR"
        );
        return Ok(Reply::Csr { csr: s.csr });
    }
    ensure!(
        state == "ready" && !stage && !s.stage && s.active == order,
        "no pending request"
    );
    let key = KeyPair::from_pem(std::str::from_utf8(&bytes(&keypath)?)?)?;
    let raw = chain.context("chain")?;
    let (new, pem) = tls::verify(&raw, &old, &key, &g.sni, tls::roots())?;
    let stamp = root("reload");
    let last = stamp
        .try_exists()?
        .then(|| read_json::<i64>(&stamp))
        .transpose()?;
    if !policy::may_reload(ts, last) {
        return Ok(Reply::Wait);
    }
    if old.first_issue && g.panel_ipv6.is_some() && root("native-pending").try_exists()? {
        return Ok(Reply::Wait);
    }
    let before = if old.first_issue {
        None
    } else {
        let (chain, key) = live_pair(g)?;
        ensure!(
            tls::metadata(&g.id, &chain)?.fingerprint == old.fingerprint,
            "预检前证书已变化"
        );
        Some(policy::PairPin::new(&chain, &key))
    };
    // Wait for the isolated check before backups, cooldown,
    // journal creation, or any live certificate/configuration write. The same
    // pending key and order can be reused after the local issue is resolved.
    policy::guarded_install(preflight, || {
        let backup_id = sha256(&order);
        ensure!(!s.history.contains(&backup_id), "reused order");
        let dir = base.join(&backup_id);
        let key_pem = key.serialize_pem();
        let pair = if let Some(before) = before {
            let (chain, original_key) = live_pair(g)?;
            ensure!(
                before == policy::PairPin::new(&chain, &original_key),
                "预检期间证书或私钥已变化，停止部署"
            );
            fs::create_dir_all(&dir)?;
            File::open(&base)?.sync_all()?;
            atomic(&dir.join("fullchain.pem"), &chain, 0o600)?;
            atomic(&dir.join("privkey.pem"), &original_key, 0o600)?;
            Some(policy::PairChange {
                before,
                after: policy::PairPin::new(&pem, key_pem.as_bytes()),
            })
        } else {
            None
        };
        let journal = Journal {
            id: g.id.clone(),
            order: order.clone(),
            new: new.fingerprint.clone(),
            old: old.fingerprint,
            pair,
            first_chain: old.first_issue.then(|| sha256(&pem)),
        };
        write_json(&stamp, &ts)?;
        write_json(&root("journal"), &journal)?;
        let result = if let Some(pair) = &journal.pair {
            replace(g, &pem, key_pem.as_bytes(), &new.fingerprint, &pair.before)
        } else {
            activate(g, &pem, key_pem.as_bytes(), &new.fingerprint)
        };
        if let Err(error) = result {
            return Ok(policy::after_failure(error, || rollback(g, &journal)));
        }
        s.finished = order.clone();
        s.active.clear();
        s.result = "deployed".into();
        s.fingerprint = new.fingerprint;
        if !old.first_issue {
            s.history.push(backup_id);
        }
        let expired = if s.history.len() > 2 {
            Some(s.history.remove(0))
        } else {
            None
        };
        save(g, &s)?;
        if old.first_issue {
            native::queue(g)?;
        }
        clear_journal()?;
        let _ = fs::remove_file(keypath);
        if let Some(id) = expired {
            let dir = base.join(id);
            for name in ["privkey.pem", "fullchain.pem"] {
                let _ = fs::remove_file(dir.join(name));
            }
            let _ = fs::remove_dir(dir);
        }
        Ok(done(&s))
    })
}
fn clear_journal() -> Result<()> {
    fs::remove_file(root("journal"))?;
    File::open(BASE)?.sync_all()?;
    Ok(())
}
fn rollback(g: &Grant, j: &Journal) -> Result<Reply> {
    if j.old.is_empty() && !g.config_hash.is_empty() {
        restore_http(g, j)?;
    } else {
        restore_pair(g, j)?;
    }
    let mut s = stats(g)?;
    s.active.clear();
    s.finished = j.order.clone();
    s.result = "rolled_back".into();
    save(g, &s)?;
    clear_journal()?;
    Ok(done(&s))
}
fn live_pair(g: &Grant) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((
        bytes(&g.dir.join("fullchain.pem"))?,
        bytes(&g.dir.join("privkey.pem"))?,
    ))
}

fn require_pair(g: &Grant, expected: &policy::PairPin) -> Result<()> {
    let (chain, key) = live_pair(g)?;
    ensure!(
        &policy::PairPin::new(&chain, &key) == expected,
        "证书链或私钥已被外部修改，保留现场"
    );
    Ok(())
}

fn restore_pair(g: &Grant, j: &Journal) -> Result<()> {
    let dir = root(&g.id).join(sha256(&j.order));
    let chain = bytes(&dir.join("fullchain.pem"))?;
    let key = bytes(&dir.join("privkey.pem"))?;
    ensure!(
        tls::metadata(&g.id, &chain)?.fingerprint == j.old,
        "备份证书指纹不符"
    );
    let (live_chain, live_key) = live_pair(g)?;
    let current = tls::metadata(&g.id, &live_chain)?;
    ensure!(
        current.fingerprint == j.old || current.fingerprint == j.new,
        "external change during recovery"
    );
    let live = policy::PairPin::new(&live_chain, &live_key);
    if let Some(pair) = &j.pair {
        ensure!(
            pair.can_restore(&policy::PairPin::new(&chain, &key), &live),
            "证书备份或线上文件已变化，拒绝覆盖，请人工核对"
        );
    } else {
        // Pre-upgrade journals predate pair pins. The pending key is kept
        // until commit, so an unrelated key is never a recovery target.
        ensure!(
            live_key == key || live_key == bytes(&root(&g.id).join("pending.pem"))?,
            "旧版事务的私钥已被外部修改，拒绝覆盖"
        );
    }
    replace(g, &chain, &key, &j.old, &live)
}
fn restore_http(g: &Grant, j: &Journal) -> Result<()> {
    managed_binding(g, &String::from_utf8(bytes(&g.conf)?)?)?;
    let inc = g.dir.join(SNIPPET);
    let text = bytes(&inc)?;
    ensure!(
        text == STUB.as_bytes() || text == nginx::snippet(&g.sni).as_bytes(),
        "external include change"
    );
    let cert = g.dir.join("fullchain.pem");
    let key = g.dir.join("privkey.pem");
    let snapshot = |path: &Path| -> Result<Option<Vec<u8>>> {
        path.try_exists()?.then(|| bytes(path)).transpose()
    };
    let certificate = snapshot(&cert)?;
    let private_key = snapshot(&key)?;
    if let Some(data) = &certificate {
        ensure!(
            tls::metadata(&g.id, data)?.fingerprint == j.new
                && j.first_chain
                    .as_ref()
                    .is_none_or(|expected| &sha256(data) == expected),
            "external certificate change"
        );
    }
    if let Some(data) = &private_key {
        ensure!(
            data == &bytes(&root(&g.id).join("pending.pem"))?,
            "external key change"
        );
    }
    atomic(&inc, STUB.as_bytes(), 0o600)?;
    checked_reload()?;
    ensure!(
        bytes(&inc)? == STUB.as_bytes()
            && snapshot(&cert)? == certificate
            && snapshot(&key)? == private_key,
        "回滚重载期间文件已变化，保留现场"
    );
    for (path, previous) in [(cert, certificate), (key, private_key)] {
        if let Some(data) = previous {
            ensure!(bytes(&path)? == data, "文件已被外部修改，未删除");
            fs::remove_file(path)?;
        }
    }
    File::open(&g.dir)?.sync_all()?;
    Ok(())
}
fn activate(g: &Grant, chain: &[u8], key: &[u8], expected: &str) -> Result<()> {
    ensure!(current(g)?.first_issue, "not pending");
    create_new(&g.dir.join("privkey.pem"), key)?;
    create_new(&g.dir.join("fullchain.pem"), chain)?;
    atomic(
        &g.dir.join(SNIPPET),
        nginx::snippet(&g.sni).as_bytes(),
        0o600,
    )?;
    reload(&g.sni, expected)?;
    require_pair(g, &policy::PairPin::new(chain, key))
}
fn replace(
    g: &Grant,
    chain: &[u8],
    key: &[u8],
    expected: &str,
    previous: &policy::PairPin,
) -> Result<()> {
    ensure!(!current(g)?.first_issue, "missing original certificate");
    let cert = g.dir.join("fullchain.pem");
    let mode = checked(&cert, false)?.mode() & 0o644;
    require_pair(g, previous)?;
    atomic(&g.dir.join("privkey.pem"), key, 0o600)?;
    atomic(&cert, chain, mode)?;
    reload(&g.sni, expected)?;
    if g.panel_ipv6 == Some(true) && g.config_hash.is_empty() {
        probe_at(&g.sni, expected, "[::1]:443").context(NginxIssue::ReloadFailed)?;
    }
    require_pair(g, &policy::PairPin::new(chain, key))
}
fn nginx_process() -> Result<Command> {
    checked(Path::new(NGINX), false)?;
    let mut cmd = Command::new(NGINX);
    cmd.args(["-c", nginx_guard::CONFIG])
        .env_clear()
        .stdin(std::process::Stdio::null());
    Ok(cmd)
}

// Resolve anew for every command. A root-managed symlink to NetworkManager
// or systemd-resolved is normal. Never follow a link into a writable tree.
fn resolver_snapshot(source: &Path) -> Result<String> {
    let path = source.canonicalize()?;
    let parent = path.parent().context("resolver directory")?;
    let owner = if parent == Path::new("/run/systemd/resolve") {
        // resolved owns its private runtime directory on some distributions.
        checked(Path::new("/run/systemd"), true)?;
        let m = fs::symlink_metadata(parent)?;
        ensure!(m.is_dir() && m.mode() & 0o022 == 0, "resolver directory");
        m.uid()
    } else {
        checked(parent, true)?;
        0
    };
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)?;
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && (m.uid() == 0 || m.uid() == owner)
            && m.mode() & 0o022 == 0
            && m.len() <= LIMIT as u64,
        "untrusted resolver"
    );
    let mut text = String::new();
    file.take(LIMIT as u64 + 1).read_to_string(&mut text)?;
    ensure!(
        text.len() <= LIMIT && source.canonicalize()? == path,
        "resolver changed"
    );
    Ok(text)
}

fn run_isolated(mut cmd: Command) -> io::Result<(std::process::ExitStatus, Vec<u8>)> {
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stderr.take().expect("piped stderr");
    let mut diagnostic = Vec::new();
    let read = pipe
        .by_ref()
        .take(LIMIT as u64)
        .read_to_end(&mut diagnostic)
        .and_then(|_| io::copy(&mut pipe, &mut io::sink()));
    drop(pipe);
    let status = child.wait()?;
    read?;
    Ok((status, diagnostic))
}

fn system_dns() -> String {
    resolver_snapshot(Path::new("/etc/resolv.conf")).unwrap_or_else(|_| {
        eprintln!("无法安全读取系统 DNS 配置，仅允许回环解析");
        String::new()
    })
}

fn guarded_nginx(op: Operation) -> Result<(), NginxIssue> {
    let binary = Path::new(NGINX);
    let issue = if matches!(binary.try_exists(), Ok(false)) {
        NginxIssue::BinaryNotFound
    } else if !checked(binary, false).is_ok_and(|m| m.mode() & 0o111 != 0) {
        NginxIssue::PermissionDenied
    } else {
        match run_isolated(nginx_guard::command(op, &system_dns())) {
            Ok((status, _)) if status.success() => return Ok(()),
            Ok((status, stderr)) => {
                if let Some(location) = nginx_guard::location(&stderr) {
                    eprintln!("Nginx 配置报错位置：{location}");
                }
                nginx_guard::classify(op, status.code(), &stderr)
            }
            Err(_) => NginxIssue::SandboxRestricted,
        }
    };
    let (code, message, suggestion) = issue.details();
    eprintln!("{code}：{message}；{suggestion}");
    Err(issue)
}

fn preflight() -> Result<(), NginxIssue> {
    guarded_nginx(Operation::Test)
}
fn check_include(g: &Grant) -> Result<()> {
    // -T validates syntax and confirms this isn't an unused vhost file.
    // Never log the dump: unrelated server blocks can contain credentials.
    let dump = nginx_process()?.arg("-T").output()?;
    ensure!(dump.status.success(), "Nginx 配置检查失败");
    for path in [&g.conf, &g.dir.join(SNIPPET)] {
        let marker = format!("# configuration file {}:", path.display());
        ensure!(
            dump.stdout
                .split(|&b| b == 10)
                .any(|line| line == marker.as_bytes()),
            "Nginx 未加载站点或首签 include"
        );
    }
    Ok(())
}
// Only interactive admin workflows compare the host with the isolated unit.
fn host_test() -> Result<()> {
    ensure!(
        nginx_process()?.arg("-t").output()?.status.success(),
        "nginx failed"
    );
    Ok(())
}
fn checked_reload() -> Result<()> {
    preflight()?;
    guarded_nginx(Operation::Reload)?;
    Ok(())
}
fn reload(host: &str, expected: &str) -> Result<()> {
    checked_reload()?;
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(350));
        if probe(host, expected).is_ok() {
            return Ok(());
        }
    }
    Err(NginxIssue::ReloadFailed.into())
}
fn probe(host: &str, fp: &str) -> Result<()> {
    probe_at(host, fp, "127.0.0.1:443")
}
fn probe_at(host: &str, fp: &str, address: &str) -> Result<()> {
    let timeout = Duration::from_secs(1);
    let mut sock = TcpStream::connect_timeout(&address.parse()?, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let cfg = rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(tls::roots())
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(cfg.into(), host.to_owned().try_into()?)?;
    conn.complete_io(&mut sock)?;
    ensure!(
        conn.peer_certificates()
            .and_then(|v| v.first())
            .is_some_and(|x| sha256(x) == fp),
        "wrong certificate"
    );
    Ok(())
}
fn peer() -> Result<()> {
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    // SAFETY: systemd gives us the connected AF_UNIX socket on stdin. The buffer is a full ucred.
    ensure!(
        unsafe {
            libc::getsockopt(
                0,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut len,
            )
        } == 0
            && peer.uid != 0
            && peer.uid == read_json::<u32>(Path::new("/etc/lanqin-cert/uid"))?,
        "unauthorized peer"
    );
    Ok(())
}
pub fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().context("mode")?;
    if cmd == "serve" {
        peer()?
    } else {
        // SAFETY: geteuid takes no arguments and reads the current process identity.
        ensure!(unsafe { libc::geteuid() } == 0, "仅本地管理员可以操作");
        if cmd == "sandbox-check" {
            // Installer holds the transaction lock. This read-only probe
            // takes no inputs and must never try to acquire it recursively.
            ensure!(args.len() == 0, "参数无效");
            let (status, _) = run_isolated(nginx_guard::installation_probe(&system_dns()))?;
            ensure!(
                status.success(),
                "systemd 无法启动完整隔离策略，请核对单元属性、目录与权限"
            );
            return Ok(());
        }
        ensure!(
            matches!(
                cmd.as_str(),
                "configure"
                    | "native"
                    | "recover"
                    | "list"
                    | "check"
                    | "authorize"
                    | "revoke"
                    | "preflight"
                    | "trust"
                    | "auto"
                    | "migrate"
                    | "migrate-apply"
            ),
            "mode"
        );
    }
    ensure!(cmd == "revoke" || args.len() == 0, "参数无效");
    checked(Path::new(BASE), true)?;
    let lock = File::create(root("lock"))?;
    lock.lock()?;
    if cmd == "native" || cmd == "authorize" {
        ensure!(!root("journal").try_exists()?, "请先处理未完成的证书事务");
        if cmd == "native" {
            return native::after_sync();
        }
        if root("native-journal").try_exists()? {
            println!(
                "检测到未完成的宝塔原生切换，恢复可能重载 Nginx。已确认没有其他写入，继续？[y/N]"
            );
            ensure!(yes()?, "保留原生部署日志，未修改");
            native::recover()?;
        }
    }
    ensure!(
        !root("native-journal").try_exists()?,
        "宝塔原生切换未完成，请核对并运行 sudo lanqin-node cert authorize"
    );
    if cmd == "auto" {
        return upstream::automatic(lock);
    }
    let unfinished = root("journal").try_exists()?;
    if cmd == "preflight" || cmd == "trust" {
        if unfinished {
            eprintln!(
                "存在未完成的部署事务。请保留 journal 和备份，修复配置后执行 sudo lanqin-node cert recover。"
            );
        }
        if cmd == "trust" {
            return upstream::wizard();
        }
        preflight().context("隔离预检未通过；未修改站点")?;
        println!("Nginx 隔离预检通过（部署时将重新读取 DNS 并再次检查）。");
        ensure!(!unfinished, "仍需处理未完成的部署事务");
        return Ok(());
    }
    if matches!(
        cmd.as_str(),
        "list" | "check" | "authorize" | "revoke" | "migrate" | "migrate-apply"
    ) {
        ensure!(
            !unfinished,
            "存在未完成的部署事务，请先执行 sudo lanqin-node cert preflight，勿删除 journal"
        );
        return match cmd.as_str() {
            "authorize" => configure(true),
            "migrate" | "migrate-apply" => native::migrate(cmd == "migrate-apply"),
            "revoke" => {
                let id = args.next();
                let yes = args.next();
                ensure!(
                    args.len() == 0 && yes.as_deref().is_none_or(|v| v == "--yes"),
                    "撤销参数无效"
                );
                revoke(id, yes.is_some())
            }
            _ => inspect(cmd == "check"),
        };
    }
    if unfinished {
        ensure!(
            cmd == "recover",
            "存在未完成的部署事务，请保留备份并执行 sudo lanqin-node cert preflight；请勿删除 journal"
        );
        let j: Journal = read_json(&root("journal"))?;
        let grants: Vec<Grant> = read_json(Path::new(CONFIG))?;
        let g = grants
            .iter()
            .find(|g| g.id == j.id)
            .context("recovery grant")?;
        let s = stats(g)?;
        if s.finished == j.order {
            if j.old.is_empty() && s.result == "deployed" {
                native::queue(g)?;
            }
            clear_journal()?
        } else {
            rollback(g, &j)?;
        }
    }
    match cmd.as_str() {
        "configure" => configure(false),
        "recover" => Ok(()),
        _ => {
            let request: Request = serde_json::from_reader(io::stdin().take(131072))?;
            let grants = if matches!(request, Request::List) {
                sync_grants()?
            } else {
                grants()?
            };
            let reply = process(&grants, request).unwrap_or(Reply::Denied);
            serde_json::to_writer(io::stdout(), &reply)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previous_release_journals_can_still_be_read() {
        let old = r#"{"id":"site","order":"order","new":"new","old":"old"}"#;
        let journal: Journal = serde_json::from_str(old).unwrap();
        assert!(journal.pair.is_none() && journal.first_chain.is_none());
        assert_eq!(serde_json::to_string(&journal).unwrap(), old);
    }

    // The Linux verify job installs nginx-light. Use its parser only; never
    // load the machine's vhosts, contact a backend or signal a running master.
    #[test]
    fn global_nginx_test_includes_unrelated_vhosts() -> Result<()> {
        let binary = Path::new("/usr/sbin/nginx");
        if !binary.is_file() {
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let config = tmp.path().join("nginx.conf");
        let other = tmp.path().join("other.conf");
        fs::write(
            &config,
            r#"
            pid nginx.pid;
            error_log stderr;
            events {}
            http {
                access_log off;
                client_body_temp_path body;
                proxy_temp_path proxy;
                fastcgi_temp_path fastcgi;
                uwsgi_temp_path uwsgi;
                scgi_temp_path scgi;
                server { listen 127.0.0.1:18789; server_name target.test; return 204; }
                include other.conf;
            }
        "#,
        )?;
        for (action, problem) in [
            ("return 200;", None),
            ("proxy_pass http://192.0.2.1/;", None),
            ("proxy_pass http://localhost/;", None),
            (
                "proxy_pass http://bad..invalid/;",
                Some(NginxIssue::DnsResolutionFailed),
            ),
            ("not_a_directive;", Some(NginxIssue::ConfigInvalid)),
        ] {
            fs::write(
                &other,
                format!(
                    "server {{ listen 127.0.0.1:18789; server_name other.test; location / {{ {action} }} }}"
                ),
            )?;
            let mut cmd = Command::new(binary);
            cmd.arg("-t")
                .arg("-p")
                .arg(tmp.path().join(""))
                .arg("-c")
                .arg(&config);
            let (status, stderr) = run_isolated(cmd)?;
            let actual = (!status.success())
                .then(|| nginx_guard::classify(Operation::Test, status.code(), &stderr));
            assert_eq!(actual, problem, "{action}");
        }
        Ok(())
    }

    #[test]
    fn resolver_link_to_writable_tree_is_not_authoritative() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join("managed");
        let link = tmp.path().join("resolv.conf");
        fs::write(&target, "nameserver 192.0.2.1\n")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o666))?;
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(resolver_snapshot(&link).is_err());
        Ok(())
    }

    #[test]
    fn missing_vhost_is_reported_without_paths_or_install_permission() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let g = Grant {
            id: "old".into(),
            names: vec!["old.example.test".into()],
            sni: "old.example.test".into(),
            dir: tmp.path().join("cert"),
            conf: tmp.path().join("missing.conf"),
            expected: String::new(),
            initial: true,
            config_hash: "a".repeat(64),
            https_hash: String::new(),
            panel_ipv6: None,
            panel_template: None,
        };
        let Reply::Sites { sites } = process(std::slice::from_ref(&g), Request::List)? else {
            panic!("missing site must not deny inventory")
        };
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].local_issue, Some(LocalIssue::ConfigMissing));
        assert!(!sites[0].first_issue);
        assert!(sites[0].fingerprint.is_empty());
        assert!(!serde_json::to_string(&sites)?.contains("missing.conf"));
        assert!(current(&g).is_err());
        Ok(())
    }
}
