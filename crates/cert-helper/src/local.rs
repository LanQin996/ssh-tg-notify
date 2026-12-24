use crate::{policy, tls};
use anyhow::{Context, Result, ensure};
use rcgen::KeyPair;
use serde::{Deserialize, Serialize};
use ssh_tg_common::{
    cert::{Reply, Request, Site, Task},
    now, read_json, sha256, write_json,
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::TcpStream,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const BASE: &str = "/var/lib/lanqin-helper";
const CONFIG: &str = "/etc/lanqin-cert/sites.json";
const CERT: &str = "/www/server/panel/vhost/cert";
const CONF: &str = "/www/server/panel/vhost/nginx";
const NGINX: &str = "/www/server/nginx/sbin/nginx";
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
    let first = values.next().context("directive")?;
    ensure!(values.next().is_none(), "ambiguous config");
    Ok(first)
}
fn location(p: &Path) -> Result<(PathBuf, String)> {
    let text = String::from_utf8(bytes(p)?)?;
    let cert = Path::new(field(&text, "ssl_certificate")?);
    let dir = cert.parent().context("cert directory")?;
    ensure!(
        dir.parent() == Some(Path::new(CERT))
            && cert == dir.join("fullchain.pem")
            && Path::new(field(&text, "ssl_certificate_key")?) == dir.join("privkey.pem"),
        "nonstandard layout"
    );
    checked(dir, true)?;
    let key = checked(&dir.join("privkey.pem"), false)?;
    ensure!(key.mode() & 0o077 == 0, "privkey.pem must be root only");
    let host = field(&text, "server_name")?
        .split_whitespace()
        .find(|s| !s.contains('*') && s.contains('.'))
        .context("concrete SNI required")?
        .to_ascii_lowercase();
    rustls::pki_types::ServerName::try_from(host.as_str())?;
    Ok((dir.to_owned(), host))
}
fn current(g: &Grant) -> Result<Site> {
    let (d, sni) = location(&g.conf)?;
    ensure!(d == g.dir && sni == g.sni, "site changed");
    let site = tls::metadata(&g.id, &bytes(&d.join("fullchain.pem"))?)?;
    ensure!(site.names == g.names, "SAN drift");
    Ok(site)
}
fn grants() -> Result<Vec<Grant>> {
    checked(Path::new(CONFIG), false)?;
    read_json(Path::new(CONFIG))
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
        let Ok(site) = current(g) else {
            eprintln!("  无法读取或站点配置已变化，请核对路径、权限和 SAN");
            failures += 1;
            continue;
        };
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
    write_json(Path::new(CONFIG), &sites)?;
    println!("本地授权已撤销，DNS 将在下次同步时更新。此操作不会吊销 CA 证书。");
    Ok(())
}

fn configure(append: bool) -> Result<()> {
    checked(Path::new(CONF), true)?;
    let mut grants = if append { grants()? } else { vec![] };
    let retained = grants.len();
    println!("仅授权已启用 HTTPS 的宝塔 Nginx 站点。先停用宝塔或其他工具的重复续签。默认不选。");
    if append {
        println!("保留 {retained} 个已授权站点及其未完成的请求。")
    } else {
        println!("重新配置会替换整个授权清单。")
    }
    for entry in fs::read_dir(CONF)? {
        let p = entry?.path();
        if p.extension().is_none_or(|x| x != "conf") {
            continue;
        }
        let Ok((dir, sni)) = location(&p) else {
            continue;
        };
        if grants.iter().any(|g| g.dir == dir) {
            continue;
        }
        let id = sha256(dir.as_os_str().as_encoded_bytes());
        let Ok(site) = bytes(&dir.join("fullchain.pem")).and_then(|raw| tls::metadata(&id, &raw))
        else {
            eprintln!("跳过不支持的证书：{sni}");
            continue;
        };
        println!(
            "{} · {} · 剩余 {} 天。确认无其他自动续签并授权？[y/N]",
            sni,
            site.names.join(", "),
            (site.expires - now()) / 86400
        );
        if !yes()? {
            continue;
        }
        ensure!(
            probe(&sni, &site.fingerprint).is_ok(),
            "当前 127.0.0.1:443 SNI 与文件证书不一致"
        );
        println!("允许一次窗口外的首次接管签发？[y/N]");
        let initial = yes()?;
        grants.push(Grant {
            id,
            names: site.names,
            sni,
            dir,
            conf: p,
            expected: site.fingerprint,
            initial,
        });
    }
    ensure!(grants.len() <= 64, "最多 64 个站点");
    if append && grants.len() == retained {
        println!("没有新增授权。");
        return Ok(());
    }
    println!("保存 {} 个授权站点？[y/N]", grants.len());
    ensure!(yes()?, "未保存");
    // A local re-authorization invalidates any outstanding request. Keep
    // the rolling rate limit and previous successful backups intact.
    for g in &grants[retained..] {
        let base = root(&g.id);
        fs::create_dir_all(&base)?;
        checked(&base, true)?;
        let mut state = stats(g)?;
        state.active.clear();
        state.csr.clear();
        if state.fingerprint != g.expected {
            state.fingerprint.clear();
            state.finished.clear()
        }
        save(g, &state)?;
    }
    write_json(Path::new(CONFIG), &grants)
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
                sites: grants.iter().map(current).collect::<Result<_>>()?,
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
            if !policy::reserve(&mut s.attempts, ts, old.expires, days, stage, initial) {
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
    let backup_id = sha256(&order);
    ensure!(!s.history.contains(&backup_id), "reused order");
    let dir = base.join(&backup_id);
    fs::create_dir_all(&dir)?;
    File::open(&base)?.sync_all()?;
    for name in ["fullchain.pem", "privkey.pem"] {
        atomic(&dir.join(name), &bytes(&g.dir.join(name))?, 0o600)?
    }
    let journal = Journal {
        id: g.id.clone(),
        order: order.clone(),
        new: new.fingerprint.clone(),
        old: old.fingerprint,
    };
    write_json(&stamp, &ts)?;
    write_json(&root("journal"), &journal)?;
    if replace(g, &pem, key.serialize_pem().as_bytes(), &new.fingerprint).is_err() {
        return Ok(rollback(g, &journal).unwrap_or(Reply::Done {
            state: "rollback_failed".into(),
            fingerprint: String::new(),
        }));
    }
    s.finished = order.clone();
    s.active.clear();
    s.result = "deployed".into();
    s.fingerprint = new.fingerprint;
    s.history.push(backup_id);
    let expired = if s.history.len() > 2 {
        Some(s.history.remove(0))
    } else {
        None
    };
    save(g, &s)?;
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
}
fn clear_journal() -> Result<()> {
    fs::remove_file(root("journal"))?;
    File::open(BASE)?.sync_all()?;
    Ok(())
}
fn rollback(g: &Grant, j: &Journal) -> Result<Reply> {
    let dir = root(&g.id).join(sha256(&j.order));
    let current = tls::metadata(&g.id, &bytes(&g.dir.join("fullchain.pem"))?)?;
    ensure!(
        current.fingerprint == j.old || current.fingerprint == j.new,
        "external change during recovery"
    );
    replace(
        g,
        &bytes(&dir.join("fullchain.pem"))?,
        &bytes(&dir.join("privkey.pem"))?,
        &j.old,
    )?;
    let mut s = stats(g)?;
    s.active.clear();
    s.finished = j.order.clone();
    s.result = "rolled_back".into();
    save(g, &s)?;
    clear_journal()?;
    Ok(done(&s))
}
fn replace(g: &Grant, chain: &[u8], key: &[u8], expected: &str) -> Result<()> {
    let (d, host) = location(&g.conf)?;
    ensure!(d == g.dir && host == g.sni, "binding");
    checked(Path::new(NGINX), false)?;
    let cert = d.join("fullchain.pem");
    let mode = checked(&cert, false)?.mode() & 0o644;
    atomic(&d.join("privkey.pem"), key, 0o600)?;
    atomic(&cert, chain, mode)?;
    for args in [&["-t"][..], &["-s", "reload"]] {
        ensure!(
            Command::new(NGINX)
                .args(args)
                .env_clear()
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .status()?
                .success(),
            "nginx failed"
        )
    }
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(350));
        if probe(&host, expected).is_ok() {
            return Ok(());
        }
    }
    anyhow::bail!("fingerprint mismatch")
}
fn probe(host: &str, fp: &str) -> Result<()> {
    let timeout = Duration::from_secs(1);
    let mut sock = TcpStream::connect_timeout(&"127.0.0.1:443".parse()?, timeout)?;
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
        ensure!(
            matches!(
                cmd.as_str(),
                "configure" | "recover" | "list" | "check" | "authorize" | "revoke"
            ),
            "mode"
        );
    }
    ensure!(cmd == "revoke" || args.len() == 0, "参数无效");
    checked(Path::new(BASE), true)?;
    let lock = File::create(root("lock"))?;
    lock.lock()?;
    if matches!(cmd.as_str(), "list" | "check" | "authorize" | "revoke") {
        ensure!(
            !root("journal").try_exists()?,
            "存在未完成的部署事务，请先检查并恢复"
        );
        return match cmd.as_str() {
            "authorize" => configure(true),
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
    if root("journal").exists() {
        let j: Journal = read_json(&root("journal"))?;
        let grants: Vec<Grant> = read_json(Path::new(CONFIG))?;
        let g = grants
            .iter()
            .find(|g| g.id == j.id)
            .context("recovery grant")?;
        let s = stats(g)?;
        if s.finished == j.order {
            clear_journal()?
        } else {
            rollback(g, &j)?;
        }
    }
    match cmd.as_str() {
        "configure" => configure(false),
        "recover" => Ok(()),
        _ => {
            checked(Path::new(CONFIG), false)?;
            let grants: Vec<Grant> = read_json(Path::new(CONFIG))?;
            let request: Request = serde_json::from_reader(io::stdin().take(131072))?;
            let reply = process(&grants, request).unwrap_or(Reply::Denied);
            serde_json::to_writer(io::stdout(), &reply)?;
            Ok(())
        }
    }
}
