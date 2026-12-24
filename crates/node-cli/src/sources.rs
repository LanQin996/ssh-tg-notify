//! Download hosts are untrusted. Never load pairing credentials or contact the agent API.
use super::*;
use anyhow::anyhow;
use maintenance::PACKAGE;
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    time::{Duration, Instant},
};
use tempfile::TempDir;
pub(super) const CONFIG: &str = "/etc/lanqin-sources.json";
const OFFICIAL: &str = "https://github.com/LanQin996/ssh-tg-notify/releases/latest/download";
const HINT: &str = "lanqin-node-version.txt";
#[derive(Subcommand, Debug)]
pub enum Manage {
    /// 查看本机来源及策略
    List,
    /// 从分机并行测试各版本文件延迟
    Test,
    /// 同版本优先响应最快的来源
    Auto,
    /// 同版本优先主控、镜像、GitHub
    Priority,
    /// 仅使用指定来源
    Set { name: Option<String> },
    /// 添加或替换 HTTPS 镜像目录，hub 使用主控根地址
    Add {
        name: Option<String>,
        url: Option<String>,
    },
    /// 移除自定义镜像
    Remove { name: Option<String> },
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Source {
    name: String,
    url: String,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: String,
    mirrors: Vec<Source>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            mode: "auto".into(),
            mirrors: vec![],
        }
    }
}
fn base(raw: &str) -> Result<String> {
    ensure!(
        raw.starts_with("https://")
            && raw.len() <= 512
            && raw.is_ascii()
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~:/[]".contains(&b))
            && !raw.split('/').any(|s| matches!(s, "." | "..")),
        "仅支持无凭据、无参数的 HTTPS 目录"
    );
    let u = Url::parse(raw).map_err(|_| anyhow!("HTTPS 地址无效"))?;
    ensure!(
        u.host().is_some() && u.port() != Some(0) && u.host_str() != Some("github.com"),
        "请使用官方 github 源或其他 HTTPS 地址"
    );
    Ok(u.as_str().trim_end_matches('/').to_owned())
}
fn member(name: &str) -> bool {
    !matches!(name, "github" | "ghfast" | "auto" | "priority")
        && (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
impl Config {
    fn load() -> Result<Self> {
        let p = Path::new(CONFIG);
        if !p.try_exists()? {
            return Ok(Self::default());
        }
        let meta = fs::symlink_metadata(p)?;
        ensure!(meta.is_file() && meta.len() < 16384, "来源配置异常");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                meta.uid() == 0 && meta.mode() & 0o022 == 0,
                "来源配置权限错误"
            );
        }
        let c: Self = serde_json::from_slice(&fs::read(p)?)?;
        ensure!(c.mirrors.len() <= 8, "来源数量超限");
        let mut seen = std::collections::HashSet::new();
        for s in &c.mirrors {
            ensure!(
                member(&s.name) && seen.insert(&s.name) && base(&s.url)? == s.url,
                "来源配置无效"
            )
        }
        c.selected(None)?;
        Ok(c)
    }
    fn save(&self) -> Result<()> {
        self.selected(None)?;
        let mut f = tempfile::NamedTempFile::new_in("/etc")?;
        serde_json::to_writer_pretty(&mut f, self)?;
        f.as_file().sync_all()?;
        f.persist(CONFIG)?;
        Ok(())
    }
    fn add(&mut self, name: &str, url: &str) -> Result<()> {
        ensure!(
            member(name),
            "使用 1–32 个小写字母、数字、短横线，不得覆盖保留名"
        );
        let mut url = base(url)?;
        if name == "hub" {
            ensure!(Url::parse(&url)?.path() == "/", "hub 仅接受主控根地址");
            url.push_str("/api/v1/node-files")
        }
        ensure!(url.len() <= 512, "URL 过长");
        self.mirrors.retain(|s| s.name != name);
        ensure!(self.mirrors.len() < 8, "最多 8 个自定义源");
        let s = Source {
            name: name.into(),
            url,
        };
        if name == "hub" {
            self.mirrors.insert(0, s)
        } else {
            self.mirrors.push(s)
        };
        Ok(())
    }
    fn all(&self) -> Vec<Source> {
        let mut entries = self.mirrors.clone();
        entries.push(Source {
            name: "github".into(),
            url: OFFICIAL.into(),
        });
        entries.push(Source {
            name: "ghfast".into(),
            url: format!("https://ghfast.top/{OFFICIAL}"),
        });
        entries
    }
    fn selected(&self, override_name: Option<&str>) -> Result<Vec<Source>> {
        let mode = override_name.unwrap_or(&self.mode);
        let mut all = self.all();
        if !matches!(mode, "auto" | "priority") {
            all.retain(|s| s.name == mode)
        }
        ensure!(
            !all.is_empty(),
            "未配置该来源，请先执行 source list 或 source add"
        );
        Ok(all)
    }
}
fn input(arg: Option<String>, prompt: &str) -> Result<String> {
    if let Some(v) = arg {
        return Ok(v);
    }
    ensure!(io::stdin().is_terminal(), "缺少参数");
    ask(prompt)
}
pub fn manage(op: Manage) -> Result<()> {
    let mut cfg = Config::load()?;
    match op {
        Manage::List => {
            println!("当前策略：{}", cfg.mode);
            for s in cfg.all() {
                println!("{:<15} {}", s.name, s.url)
            }
            return Ok(());
        }
        Manage::Test => {
            ensure!(!probe(cfg.all(), true)?.is_empty(), "无可用源");
            return Ok(());
        }
        Manage::Auto => cfg.mode = "auto".into(),
        Manage::Priority => cfg.mode = "priority".into(),
        Manage::Set { name } => cfg.mode = input(name, "指定来源名：")?,
        Manage::Add { name, url } => cfg.add(
            &input(name, "名称（主控填 hub）：")?,
            &input(url, "HTTPS 地址：")?,
        )?,
        Manage::Remove { name } => {
            let name = input(name, "移除的来源名：")?;
            let count = cfg.mirrors.len();
            cfg.mirrors.retain(|s| s.name != name);
            ensure!(cfg.mirrors.len() != count, "该来源不存在或不可删除");
            if cfg.mode == name {
                cfg.mode = "auto".into()
            }
        }
    };
    cfg.save()?;
    println!("已保存本机下载源，策略：{}", cfg.mode);
    Ok(())
}
// Version hints affect selection only. Verify the archive independently and require agreement.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Version([u32; 3]);
fn parse(raw: &str) -> Result<Version> {
    let mut parts = raw.trim_end_matches(['\r', '\n']).split('.');
    let mut n = [0; 3];
    for item in &mut n {
        let s = parts.next().context("缺少版本字段")?;
        *item = s.parse()?;
        ensure!(item.to_string() == s, "不是标准版本号")
    }
    ensure!(parts.next().is_none(), "仅支持稳定版本");
    Ok(Version(n))
}
pub fn version(release: &TempDir) -> Result<String> {
    let raw = fs::read_to_string(release.path().join(HINT))
        .context("缺少包内版本号，请使用新版签名包")?;
    ensure!(parse(&raw)? >= parse(VERSION)?, "拒绝降级");
    Ok(raw.trim().into())
}
fn client(src: &Source) -> Result<Client> {
    let redirect = if src.name == "github" {
        Policy::custom(|attempt| {
            let u = attempt.url();
            if attempt.previous().len() < 5
                && u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.port_or_known_default() == Some(443)
                && matches!(
                    u.host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    } else {
        Policy::none()
    };
    Ok(Client::builder()
        .no_proxy()
        .redirect(redirect)
        .connect_timeout(Duration::from_secs(4))
        .user_agent("LanQin-Node")
        .build()?)
}
async fn get(c: &Client, src: &Source, file: &str, cap: usize, timeout: u64) -> Result<Vec<u8>> {
    let mut response = c
        .get(format!("{}/{file}", src.url))
        .timeout(Duration::from_secs(timeout))
        .send()
        .await
        .map_err(|_| anyhow!("HTTPS 请求失败"))?;
    ensure!(
        response.status() == 200 && response.content_length().is_none_or(|n| n <= cap as u64),
        "文件不可用或过大"
    );
    let mut buf = Vec::new();
    while let Some(bytes) = response.chunk().await.map_err(|_| anyhow!("下载中断"))? {
        ensure!(buf.len() + bytes.len() <= cap, "文件过大");
        buf.extend_from_slice(&bytes)
    }
    ensure!(!buf.is_empty(), "文件为空");
    Ok(buf)
}
struct Candidate {
    src: Source,
    version: Version,
    elapsed: Duration,
    index: usize,
}
fn rank(rows: &mut [Candidate], auto: bool) {
    rows.sort_by_key(|x| {
        (
            std::cmp::Reverse(x.version),
            if auto { x.elapsed } else { Duration::ZERO },
            x.index,
        )
    })
}
fn probe(sources: Vec<Source>, auto: bool) -> Result<Vec<Candidate>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for (index, src) in sources.into_iter().enumerate() {
            tasks.spawn(async move {
                let start = Instant::now();
                let info = async {
                    let c = client(&src)?;
                    let raw = get(&c, &src, HINT, 48, 6).await?;
                    parse(std::str::from_utf8(&raw)?)
                }
                .await;
                let elapsed = start.elapsed();
                match info {
                    Ok(version) => {
                        let [a, b, c] = version.0;
                        println!(
                            "{} · {} ms · 声明 v{a}.{b}.{c}",
                            src.name,
                            elapsed.as_millis()
                        );
                        Some(Candidate {
                            src,
                            version,
                            index,
                            elapsed,
                        })
                    }
                    Err(_) => {
                        eprintln!("{} · 无响应或版本文件无效", src.name);
                        None
                    }
                }
            });
        }
        let mut out = vec![];
        while let Some(v) = tasks.join_next().await {
            if let Some(row) = v? {
                out.push(row)
            }
        }
        rank(&mut out, auto);
        Ok(out)
    })
}
fn first_valid<T>(
    rows: Vec<Candidate>,
    mut attempt: impl FnMut(&Candidate) -> Result<T>,
) -> Result<T> {
    let floor = parse(VERSION)?;
    for row in rows {
        if row.version < floor {
            eprintln!("{}：版本过旧，跳过", row.src.name);
            continue;
        }
        match attempt(&row) {
            Ok(release) => return Ok(release),
            Err(e) => eprintln!("{}：{e}，跳过该来源", row.src.name),
        }
    }
    bail!("无可用的签名发行包，请检查下载源、版本文件、公钥和 .sig，或使用 --from 离线目录")
}
fn fetch(cfg: &Config, source: Option<&str>) -> Result<TempDir> {
    maintenance::trust()?;
    let mode = source.unwrap_or(&cfg.mode);
    let sources = cfg.selected(source)?;
    with_fallback(sources, mode, |group| fetch_group(group, mode == "auto"))
}
fn with_fallback<T>(
    sources: Vec<Source>,
    mode: &str,
    mut fetch: impl FnMut(Vec<Source>) -> Result<T>,
) -> Result<T> {
    if !matches!(mode, "auto" | "priority") {
        return fetch(sources);
    }
    let (last, normal) = sources.into_iter().partition(|s| s.name == "ghfast");
    fetch(normal).or_else(|_| {
        eprintln!("常规源不可用，尝试 ghfast.top 公开发行包镜像…");
        fetch(last)
    })
}
fn fetch_group(sources: Vec<Source>, auto: bool) -> Result<TempDir> {
    let rows = probe(sources, auto)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    first_valid(rows, |row| {
        let dir = maintenance::private_dir()?;
        rt.block_on(async {
            let c = client(&row.src)?;
            let sig = format!("{PACKAGE}.sig");
            fs::write(
                dir.path().join(&sig),
                get(&c, &row.src, &sig, 16384, 12).await?,
            )?;
            fs::write(
                dir.path().join(PACKAGE),
                get(&c, &row.src, PACKAGE, 64 << 20, 90).await?,
            )?;
            Ok::<(), anyhow::Error>(())
        })?;
        let release = maintenance::verified(dir.path())?;
        ensure!(
            parse(&version(&release)?)? == row.version,
            "声明版本与签名包不符"
        );
        println!("采用已验签来源：{}", row.src.name);
        Ok(release)
    })
}
pub fn online(source: Option<&str>) -> Result<TempDir> {
    fetch(&Config::load()?, source)
}
pub fn install(
    module: Module,
    hub: Option<String>,
    mirror: Vec<String>,
    no_hardening: bool,
    source: Option<&str>,
    yes: bool,
) -> Result<()> {
    ensure!(io::stdin().is_terminal(), "请在本机终端完成配对和授权");
    if matches!(module, Module::Ssh) {
        maintenance::guard_ssh_host()?;
    }
    let mut cfg = Config::load()?;
    if let Some(url) = hub {
        cfg.add("hub", &url)?
    }
    for (i, url) in mirror.iter().enumerate() {
        cfg.add(&format!("cdn{}", i + 1), url)?
    }
    if let Some(mode) = source {
        cfg.mode = mode.to_owned();
    }
    let release = fetch(&cfg, None)?;
    let mode = match module {
        Module::Cert => "--cert",
        Module::Ssh => "--signed-ssh",
        Module::All => "--both",
    };
    if !confirm(
        yes,
        &format!(
            "确认安装 v{} ({mode}) 并保存本机下载源？",
            version(&release)?
        ),
    )? {
        return Ok(());
    }
    let mut args = vec![mode];
    if no_hardening {
        args.push("--no-hardening")
    }
    maintenance::script(&release, "node-install.sh", &args)?;
    cfg.save()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validation_and_pinning() {
        let mut cfg = Config::default();
        for bad in [
            "http://x",
            "https://user@x",
            "https://x/a?code=1",
            "https://x/#fragment",
            "https://x/../bad",
            "https://github.com/a",
            "https://x/a b",
        ] {
            assert!(cfg.add("cdn", bad).is_err())
        }
        assert!(cfg.add("github", "https://x").is_err());
        cfg.add("cdn", "https://cdn.test/releases/").unwrap();
        cfg.add("hub", "https://dns.test:8443").unwrap();
        assert_eq!(cfg.all()[0].url, "https://dns.test:8443/api/v1/node-files");
        assert_eq!(cfg.selected(Some("cdn")).unwrap().len(), 1);
        assert!(cfg.selected(Some("unknown")).is_err())
    }
    #[test]
    fn github_proxy_is_last_resort_only() {
        let mut cfg = Config::default();
        cfg.add("hub", "https://hub.test").unwrap();
        assert!(cfg.add("ghfast", "https://example.test").is_err());
        for (mode, fail, expected) in [
            ("auto", false, vec!["hub,github"]),
            ("priority", true, vec!["hub,github", "ghfast"]),
            ("hub", true, vec!["hub"]),
            ("github", true, vec!["github"]),
            ("ghfast", false, vec!["ghfast"]),
        ] {
            let mut groups = vec![];
            let result = with_fallback(cfg.selected(Some(mode)).unwrap(), mode, |batch| {
                groups.push(
                    batch
                        .iter()
                        .map(|s| s.name.as_str())
                        .collect::<Vec<_>>()
                        .join(","),
                );
                if fail && groups.len() == 1 {
                    bail!("primary failed")
                }
                Ok(())
            });
            assert_eq!(groups, expected);
            assert_eq!(result.is_err(), fail && expected.len() == 1);
        }
    }
    #[test]
    fn ranking_and_fallback() {
        let mut rows: Vec<_> = [
            ([0, 1, 0], 1),
            ([5, 1, 2], 100),
            ([5, 1, 2], 10),
            ([5, 0, 0], 3),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (n, t))| Candidate {
            index,
            src: Source {
                name: format!("cdn{index}"),
                url: String::new(),
            },
            version: Version(n),
            elapsed: Duration::from_millis(t),
        })
        .collect();
        rank(&mut rows, false);
        assert_eq!(rows[0].index, 1);
        rank(&mut rows, true);
        assert_eq!(rows[0].index, 2);
        let mut tries = vec![];
        assert!(
            first_valid::<()>(rows, |r| {
                tries.push(r.index);
                bail!("invalid signature")
            })
            .is_err()
        );
        assert_eq!(tries, [2, 1, 3]);
    }
    #[test]
    fn rejects_downgrade_and_untrusted_version() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["0.0.0", "1.02.3", "1.0.0-rc1", "999.0.0\nextra"] {
            fs::write(dir.path().join(HINT), bad).unwrap();
            assert!(version(&dir).is_err())
        }
        fs::write(dir.path().join(HINT), VERSION).unwrap();
        assert_eq!(version(&dir).unwrap(), VERSION)
    }
}
