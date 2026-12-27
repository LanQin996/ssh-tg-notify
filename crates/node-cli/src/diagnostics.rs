//! Allowlist diagnostic fields rather than attempting to redact arbitrary logs.
use super::*;
use serde::{Deserialize, Serialize, de::IgnoredAny};
use std::{fs, io::Read, process::Stdio};

#[derive(Deserialize)]
struct LocalQueue {
    events: Vec<IgnoredAny>,
    #[serde(default)]
    evicted: u32,
}

#[derive(Serialize)]
struct Counts {
    pending: usize,
    evicted: u32,
}

fn counts(path: &Path) -> Option<Counts> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 4 << 20 {
        return None;
    }
    let queue: LocalQueue =
        serde_json::from_reader(fs::File::open(path).ok()?.take(4 << 20)).ok()?;
    Some(Counts {
        pending: queue.events.len(),
        evicted: queue.evicted,
    })
}

fn check(binary: &str) -> bool {
    fixed(binary)
        .arg("check")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Serialize)]
struct Report {
    version: &'static str,
    arch: &'static str,
    ok: bool,
    checks: std::collections::BTreeMap<&'static str, bool>,
    queue: Option<Counts>,
}

pub(super) fn doctor(json: bool) -> Result<()> {
    let ssh = installed(SSH);
    let cert = installed(TIMER) || installed(CERT) || installed(SOCKET);
    let queue = ssh
        .then(|| counts(Path::new("/var/lib/ssh-tg-agent/queue.json")))
        .flatten();
    let mut checks = std::collections::BTreeMap::new();
    checks.insert("分机组件已安装", ssh || cert);
    if ssh {
        checks.insert("SSH 监控服务", state(SSH) == "active");
        checks.insert("SSH 监控配置", check("/usr/local/bin/ssh-tg-agent"));
        checks.insert(
            "队列可读取且未满",
            queue.as_ref().is_some_and(|q| q.pending < 1000),
        );
    }
    if cert {
        checks.insert("证书定时器", state(TIMER) == "active");
        checks.insert("Helper 套接字", state(SOCKET) == "active");
        checks.insert(
            "证书配对配置",
            Path::new("/var/lib/lanqin-cert/agent.json").is_file(),
        );
        checks.insert(
            "同步服务无失败记录",
            matches!(state(CERT).as_str(), "active" | "inactive" | "activating"),
        );
        checks.insert("无待恢复事务",["/var/lib/lanqin-helper/journal", "/var/lib/lanqin-helper/native-journal"].iter().all(|p| matches!(fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound)));
        checks.insert("证书与本地 HTTPS 入口", check(HELPER));
    }
    checks.insert(
        "独立发行签名",
        maintenance::verified(Path::new(maintenance::CACHE)).is_ok(),
    );
    let report = Report {
        version: VERSION,
        arch: std::env::consts::ARCH,
        ok: checks.values().all(|v| *v),
        checks,
        queue,
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("LanQin Node v{VERSION} · {}", report.arch);
        for (name, ok) in report.checks {
            println!("{}  {name}", if ok { "[通过]" } else { "[异常]" });
        }
        if let Some(q) = report.queue {
            println!(
                "本机队列：待补报 {} 条，累计溢出淘汰 {} 条",
                q.pending, q.evicted
            );
        }
    }
    ensure!(report.ok, "请检查异常项");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn report_only_keeps_queue_counts() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("q");
        fs::write(
            &file,
            br#"{"hub":"private","node":17,"events":[{"user":"alice","ip":"192.0.2.1"}]}"#,
        )
        .unwrap();
        let q = counts(&file).unwrap();
        assert_eq!(
            serde_json::to_value(q).unwrap(),
            serde_json::json!({"pending":1,"evicted":0})
        );
        fs::write(&file, b"bad queue secret").unwrap();
        assert!(counts(&file).is_none());
        assert!(Cli::try_parse_from(["lanqin", "doctor", "--json"]).is_ok());
    }
}
