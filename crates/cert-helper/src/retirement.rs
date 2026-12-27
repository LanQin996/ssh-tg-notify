//! Only local observations can retire a grant. Unknown evidence resets the grace period.
use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::os::{
    fd::AsRawFd,
    unix::fs::{MetadataExt, OpenOptionsExt},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

const GRACE: i64 = 600;
const MAX_GAP: i64 = 180;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Absence {
    first: i64,
    last: i64,
    pub retired: bool,
}

pub type Ledger = BTreeMap<String, Absence>;

// The helper is socket-activated, so rate limiting must survive process exits.
// Never pass OS errors, paths, domain names or project JSON to journald.
pub fn diagnostic(error: &anyhow::Error, marker: &Path, now: i64) -> Option<&'static str> {
    let reason = if error.is::<rusqlite::Error>() {
        "站点库读取失败，请核对表结构和数据库状态"
    } else if error.is::<serde_json::Error>() {
        "项目或待处理任务的配置格式异常"
    } else if error.is::<io::Error>() {
        "文件读取失败，请核对站点目录及权限"
    } else {
        "站点证据不足，请核对面板绑定、可用站点和目录权限"
    };
    if let Ok((last, previous)) = ssh_tg_common::read_json::<(i64, String)>(marker)
        && previous == reason
        && (0..600).contains(&now.saturating_sub(last))
    {
        return None;
    }
    let _ = ssh_tg_common::write_json(marker, &(now, reason));
    Some(reason)
}

// Read every row, including aliases, before accepting any negative result.
type Names = BTreeSet<String>;

fn key(name: &str) -> String {
    let name = name.trim();
    let host = match name.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => name,
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn bindings(db: &Connection, sql: &str) -> Result<Names> {
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut names = Names::new();
    while let Some(row) = rows.next()? {
        names.insert(key(&row.get::<_, String>(0)?));
    }
    Ok(names)
}

pub struct Panel {
    sites: Names,
    docker: Names,
    projects: Names,
}

impl Panel {
    pub fn read(site: &Connection, docker: Option<(&Connection, &Path)>) -> Result<Self> {
        let sites = bindings(
            site,
            "SELECT name FROM sites UNION ALL SELECT rname FROM sites WHERE rname IS NOT NULL
             UNION ALL SELECT name FROM domain",
        )?;
        let (docker, projects) = match docker {
            Some((db, root)) => (
                bindings(
                    db,
                    "SELECT name FROM docker_sites UNION ALL SELECT name FROM docker_domain
                     UNION ALL SELECT name FROM dk_sites UNION ALL SELECT name FROM dk_domain",
                )?,
                project_names(root)?,
            ),
            None => (Names::new(), Names::new()),
        };
        Ok(Self {
            sites,
            docker,
            projects,
        })
    }

    // JSON alone can veto retirement, but cannot prove the databases are live.
    pub fn live(&self, name: &str) -> bool {
        let k = key(name);
        self.sites.contains(&k) || (self.docker.contains(&k) && self.projects.contains(&k))
    }

    pub fn absent(&self, name: &str) -> bool {
        let k = key(name);
        let known = |n: &str| {
            self.sites.contains(n) || self.docker.contains(n) || self.projects.contains(n)
        };
        if known(&k) {
            return false;
        }
        // A wildcard binding on a renamed project is not proof that the old
        // host was orphaned. It can veto deletion but cannot qualify as live.
        !k.match_indices('.')
            .any(|(i, _)| known(&format!("*{}", &k[i..])))
    }
}

#[cfg(target_os = "linux")]
fn root_owned(meta: &fs::Metadata) -> bool {
    // Temporary fixtures belong to the unprivileged test runner.
    #[cfg(test)]
    let owner = fs::metadata("/proc/self").unwrap().uid();
    #[cfg(not(test))]
    let owner = 0;
    meta.uid() == owner
}

// Keep both directory descriptors open: uid 1000 owns the project tree and
// could replace a checked directory before the JSON is opened by root.
#[cfg(target_os = "linux")]
fn directory(path: &Path) -> Result<(File, PathBuf)> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        (root_owned(&meta) || meta.uid() == 1000) && meta.mode() & 0o522 == 0o500,
        "不可信的项目目录"
    );
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    Ok((file, path))
}

#[cfg(not(target_os = "linux"))]
fn directory(path: &Path) -> Result<((), PathBuf)> {
    ensure!(fs::symlink_metadata(path)?.is_dir(), "项目目录无效");
    Ok(((), path.to_owned()))
}

#[derive(Deserialize)]
struct Project {
    site_name: String,
    domain_list: Vec<String>,
}

fn project_names(root: &Path) -> Result<Names> {
    const LIMIT: u64 = 65536;
    let (_root, path) = directory(root)?;
    let mut names = Names::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let name = entry.file_name().into_string().ok().context("项目名无效")?;
        // These are regular files next to the site directories on BaoTa,
        // not projects. Never skip a link or a directory with the same name.
        if entry.file_type()?.is_file()
            && matches!(
                name.as_str(),
                "default_index.html"
                    | "default_stop.html"
                    | "default_404.html"
                    | "synced_docker_sites.pl"
                    | "init_exts_templates.pl"
            )
        {
            continue;
        }
        let (_dir, dir) = directory(&entry.path())?;
        let json = dir.join(format!("{name}.json"));
        // BaoTa also creates a non-project directory called stop.
        match fs::symlink_metadata(&json) {
            Err(e) if name == "stop" && e.kind() == io::ErrorKind::NotFound => continue,
            meta => ensure!(meta?.is_file(), "项目配置无效"),
        }
        let mut options = File::options();
        options.read(true);
        #[cfg(target_os = "linux")]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = options.open(json)?;
        #[cfg(target_os = "linux")]
        {
            let m = file.metadata()?;
            ensure!(
                m.is_file() && root_owned(&m) && m.nlink() == 1 && m.mode() & 0o422 == 0o400,
                "不可信的项目配置"
            );
        }
        let mut data = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut data)?;
        ensure!(data.len() as u64 <= LIMIT, "项目配置过大");
        // Serde also accepts positional arrays for structs; BaoTa requires an object.
        ensure!(data.trim_ascii_start().starts_with(b"{"), "项目配置无效");
        let p: Project = serde_json::from_slice(&data)?;
        ensure!(!p.domain_list.is_empty(), "缺少项目域名");
        names.insert(key(&name));
        for binding in std::iter::once(p.site_name).chain(p.domain_list) {
            let k = key(&binding);
            ensure!(!k.is_empty(), "项目域名无效");
            names.insert(k);
        }
    }
    Ok(names)
}

pub fn observe(ledger: &mut Ledger, id: &str, missing: bool, now: i64) {
    if ledger.get(id).is_some_and(|v| v.retired) {
        return;
    }
    if !missing || now <= 0 {
        ledger.remove(id);
        return;
    }
    let entry = ledger.entry(id.to_owned()).or_insert(Absence {
        first: now,
        last: now,
        retired: false,
    });
    if !(0..=MAX_GAP).contains(&now.saturating_sub(entry.last)) {
        entry.first = now;
    }
    entry.last = now;
    entry.retired = now.saturating_sub(entry.first) >= GRACE;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_are_bounded_and_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("warning");
        let err = anyhow::Error::from(io::Error::other("sensitive.test"));
        let first = diagnostic(&err, &path, 10).unwrap();
        assert!(!first.contains("sensitive"));
        assert!(!fs::read_to_string(&path).unwrap().contains("sensitive"));
        assert!(diagnostic(&err, &path, 609).is_none());
        assert_eq!(diagnostic(&err, &path, 610), Some(first));
        assert!(diagnostic(&anyhow::anyhow!("sensitive"), &path, 611).is_some());
    }

    #[test]
    fn require_continuous_absence_and_never_revive_on_recreation() {
        let mut state = Ledger::new();
        for t in [100, 100, 220, 340, 460, 580] {
            observe(&mut state, "a", true, t);
            assert!(!state["a"].retired);
        }
        observe(&mut state, "a", false, 610);
        assert!(state.is_empty());
        for t in [620, 650, 1200, 1100, 1220, 1340, 1460, 1580] {
            observe(&mut state, "a", true, t);
            assert!(!state["a"].retired);
        }
        observe(&mut state, "a", true, 1700);
        observe(&mut state, "a", false, 1760);
        assert!(state["a"].retired);
    }

    #[test]
    fn panel_must_have_neither_site_nor_alias() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE sites(name TEXT,rname TEXT);
            INSERT INTO sites VALUES('one.test','two.test');",
        )?;
        assert!(Panel::read(&db, None).is_err());
        db.execute_batch(
            "CREATE TABLE domain(name TEXT); INSERT INTO domain VALUES('alias.test');",
        )?;
        let panel = Panel::read(&db, None)?;
        for name in ["one.test", "TWO.test", "alias.test"] {
            assert!(panel.live(name));
            assert!(!panel.absent(name));
        }
        assert!(panel.absent("other.test"));
        Ok(())
    }

    #[test]
    fn docker_only_and_mixed_panels_preserve_all_bindings() -> Result<()> {
        let site = Connection::open_in_memory()?;
        site.execute_batch("CREATE TABLE sites(name,rname); CREATE TABLE domain(name);")?;
        let docker = Connection::open_in_memory()?;
        docker.execute_batch(
            "CREATE TABLE docker_sites(name); CREATE TABLE docker_domain(name);
             CREATE TABLE dk_sites(name); CREATE TABLE dk_domain(name);
             INSERT INTO docker_sites VALUES('Live.test');
             INSERT INTO docker_domain VALUES('alias.test');",
        )?;
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("stop"))?;
        for name in [
            "default_index.html",
            "default_stop.html",
            "default_404.html",
            "synced_docker_sites.pl",
            "init_exts_templates.pl",
        ] {
            fs::write(root.path().join(name), b"template")?;
        }
        let dir = root.path().join("live.test");
        fs::create_dir(&dir)?;
        fs::write(
            dir.join("live.test.json"),
            br#"{"site_name":"project.test","domain_list":["live.test","JSON.test:443"]}"#,
        )?;
        let read = || Panel::read(&site, Some((&docker, root.path())));
        let panel = read()?;
        assert!(panel.live("live.test"));
        assert!(!panel.live("json.test"));
        assert!(panel.absent("gone.test"));
        for name in ["live.test", "ALIAS.test", "project.test", "json.test"] {
            assert!(!panel.absent(name));
        }
        site.execute_batch("INSERT INTO sites VALUES('old.test','other.test');")?;
        docker.execute_batch(
            "INSERT INTO dk_sites VALUES('dk.test'); INSERT INTO dk_domain VALUES('DK-alias.test');",
        )?;
        let panel = read()?;
        for name in ["other.test", "dk.test", "dk-alias.test", "alias.test"] {
            assert!(!panel.absent(name));
        }
        docker.execute_batch("DROP TABLE dk_domain;")?;
        assert!(read().is_err());
        Ok(())
    }

    #[test]
    fn docker_reappearance_resets_the_entire_grace_period() -> Result<()> {
        let site = Connection::open_in_memory()?;
        site.execute_batch("CREATE TABLE sites(name,rname); CREATE TABLE domain(name);")?;
        let docker = Connection::open_in_memory()?;
        docker.execute_batch(
            "CREATE TABLE docker_sites(name); CREATE TABLE docker_domain(name);
            CREATE TABLE dk_sites(name); CREATE TABLE dk_domain(name);
            INSERT INTO docker_sites VALUES('live.test');",
        )?;
        let root = tempfile::tempdir()?;
        let live = root.path().join("live.test");
        fs::create_dir(&live)?;
        let file = live.join("live.test.json");
        let standard = br#"{"site_name":"live.test","domain_list":["live.test"]}"#;
        fs::write(&file, standard)?;
        let mut state = Ledger::new();
        let mut tick = |t| {
            let verified = Panel::read(&site, Some((&docker, root.path())))
                .is_ok_and(|p| p.live("live.test") && p.absent("gone.example.test"));
            observe(&mut state, "old", verified, t);
            state.get("old").map(|s| (s.first, s.retired))
        };
        for t in [60, 180, 300, 420, 540] {
            assert_eq!(tick(t), Some((60, false)));
        }
        docker.execute_batch("INSERT INTO docker_domain VALUES('*.EXAMPLE.test.');")?;
        assert_eq!(tick(660), None);
        docker.execute_batch("DELETE FROM docker_domain;")?;
        assert_eq!(tick(720), Some((720, false)));
        fs::write(
            &file,
            br#"{"site_name":"live.test","domain_list":["live.test","gone.example.test:443"]}"#,
        )?;
        assert_eq!(tick(780), None);
        fs::write(&file, standard)?;
        assert_eq!(tick(840), Some((840, false)));
        fs::write(&file, b"{")?;
        assert_eq!(tick(900), None);
        fs::write(&file, standard)?;
        for t in [960, 1080, 1200, 1320, 1440] {
            assert_eq!(tick(t), Some((960, false)));
        }
        assert_eq!(tick(1560), Some((960, true)));
        Ok(())
    }

    #[test]
    fn unreadable_docker_database_is_not_an_empty_panel() -> Result<()> {
        let site = Connection::open_in_memory()?;
        site.execute_batch(
            "CREATE TABLE sites(name,rname); CREATE TABLE domain(name);
             INSERT INTO sites VALUES('other.test',NULL);",
        )?;
        let dir = tempfile::tempdir()?;
        let projects = dir.path().join("sites");
        fs::create_dir(&projects)?;
        let path = dir.path().join("docker.db");
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        assert!(Connection::open_with_flags(&path, flags).is_err());
        fs::write(&path, b"not a SQLite database")?;
        let db = Connection::open_with_flags(&path, flags)?;
        assert!(Panel::read(&site, Some((&db, &projects))).is_err());
        Ok(())
    }

    #[test]
    fn incomplete_project_invalidates_absence() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("renamed.test");
        assert!(project_names(&dir).is_err());
        fs::create_dir(&dir)?;
        assert!(project_names(root.path()).is_err());
        for bad in [
            "{",
            r#"["one.test",["one.test"]]"#,
            r#"{"site_name":"one.test"}"#,
            r#"{"site_name":"one.test","domain_list":[null]}"#,
            r#"{"site_name":"one.test","domain_list":[]}"#,
        ] {
            fs::write(dir.join("renamed.test.json"), bad)?;
            assert!(project_names(root.path()).is_err());
        }
        Ok(())
    }
}
