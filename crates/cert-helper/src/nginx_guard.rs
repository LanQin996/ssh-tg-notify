//! No shell, path, property or command supplied by the Agent. The transient
//! unit, not the process holding pending keys, gets the resolver exceptions.
use crate::trust;
use ssh_tg_common::cert::NginxIssue;
use std::{collections::BTreeSet, net::IpAddr, process::Command};

pub const NGINX: &str = "/www/server/nginx/sbin/nginx";
pub const CONFIG: &str = "/www/server/nginx/conf/nginx.conf";
const PROPERTIES: &str = include_str!("../../../deploy/systemd/nginx-guard.properties");

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Test,
    Reload,
}

// Never interpolate resolv.conf text into systemd options. Reject a malformed
// nameserver list as a whole; the caller can still test with localhost only.
fn resolvers(text: &str) -> Option<BTreeSet<IpAddr>> {
    let mut addresses = BTreeSet::new();
    for line in text.lines() {
        let mut fields = line.split(['#', ';']).next()?.split_ascii_whitespace();
        if fields.next() != Some("nameserver") {
            continue;
        }
        let addr = fields.next()?.parse::<IpAddr>().ok()?;
        if fields.next().is_some()
            || addr.is_unspecified()
            || addr.is_multicast()
            || matches!(addr, IpAddr::V4(v) if v.is_broadcast() || v.octets()[0] == 0)
            || matches!(addr, IpAddr::V6(v) if v.to_ipv4_mapped().is_some())
        {
            return None;
        }
        if !addr.is_loopback() {
            addresses.insert(addr);
            if addresses.len() > 16 {
                return None;
            }
        }
    }
    Some(addresses)
}

fn sandbox(resolv_conf: &str) -> Command {
    let mut cmd = Command::new("/usr/bin/systemd-run");
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(["--quiet", "--pipe", "--wait", "--collect"]);
    for property in PROPERTIES
        .lines()
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        cmd.arg("-p").arg(property);
    }
    if let Some(servers) = resolvers(resolv_conf) {
        for ip in servers {
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            cmd.arg("-p").arg(format!("IPAddressAllow={ip}/{bits}"));
        }
    } else {
        eprintln!("系统 DNS 地址格式无效或过多，仅允许回环解析");
    }
    cmd.args([
        "--",
        "/usr/bin/env",
        "-i",
        "/usr/bin/timeout",
        "-k",
        "1s",
        "12s",
    ]);
    cmd
}

// Exercise the actual resource, mount and capability options without
// loading a site's configuration or sending any signal to Nginx.
pub fn installation_probe(resolv_conf: &str) -> Command {
    let mut cmd = sandbox(resolv_conf);
    cmd.arg("/usr/bin/true");
    cmd
}

pub fn command(op: Operation, resolv_conf: &str) -> Command {
    let mut cmd = sandbox(resolv_conf);
    cmd.args([NGINX, "-c", CONFIG]);
    match op {
        Operation::Test => cmd.arg("-t"),
        Operation::Reload => cmd.args(["-s", "reload"]),
    };
    cmd
}

pub fn classify(op: Operation, status: Option<i32>, stderr: &[u8]) -> NginxIssue {
    use NginxIssue::*;
    if matches!(status, Some(124 | 137)) {
        return if op == Operation::Reload {
            ReloadFailed
        } else {
            PreflightTimeout
        };
    }
    let text = String::from_utf8_lossy(stderr);
    // A nonfatal startup warning (e.g. the default error log) can precede
    // the actual configuration failure.
    let text = text
        .lines()
        .find(|line| line.contains("[emerg]"))
        .unwrap_or(&text);
    if text.contains("host not found in upstream")
        || text.contains("could not be resolved")
        || text.contains("Temporary failure in name resolution")
    {
        DnsResolutionFailed
    } else if trust::home_error(stderr) {
        ProtectedHome
    } else if text.contains("Read-only file system") || text.contains("Operation not permitted") {
        SandboxRestricted
    } else if text.contains("Permission denied") {
        PermissionDenied
    } else if !text.contains("nginx:") && !text.contains("[emerg]") {
        SandboxRestricted
    } else if op == Operation::Reload {
        ReloadFailed
    } else {
        ConfigInvalid
    }
}

// Keep only a panel vhost basename and line in the local journal. Never
// forward these or an upstream URL (which can contain credentials).
pub fn location(stderr: &[u8]) -> Option<String> {
    String::from_utf8_lossy(stderr).lines().find_map(|line| {
        let (_, path) = line.rsplit_once(" in /www/server/panel/vhost/nginx/")?;
        let (file, number) = path.rsplit_once(':')?;
        let number = number.trim().parse::<u32>().ok()?;
        (file.len() <= 255
            && file.ends_with(".conf")
            && !file.starts_with('.')
            && file
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        .then(|| format!("{file}:{number}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;

    fn args(op: Operation, conf: &str) -> Vec<String> {
        command(op, conf)
            .get_args()
            .map(|x| x.to_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn installer_and_preflight_use_identical_sandboxes() {
        let conf = "nameserver 192.0.2.53\nnameserver 2001:db8::53";
        let probe = installation_probe(conf);
        let test = command(Test, conf);
        assert_eq!(probe.get_program(), test.get_program());
        let probe: Vec<_> = probe.get_args().collect();
        let prefix: Vec<_> = test.get_args().take_while(|arg| *arg != NGINX).collect();
        assert_eq!(probe[..probe.len() - 1], prefix);
        assert_eq!(probe[probe.len() - 1], "/usr/bin/true");
    }

    #[test]
    fn transient_rules_are_exact_deduplicated_and_refresh_without_state() {
        let mixed = args(
            Test,
            "# generated by NetworkManager\nsearch example.test\n nameserver\t10.0.0.2 # LAN\nnameserver 2001:db8::53\nnameserver 10.0.0.2;dup\n",
        );
        let allow = |a: Vec<String>| {
            a.into_iter()
                .filter(|s| s.starts_with("IPAddressAllow="))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            allow(mixed),
            [
                "IPAddressAllow=localhost",
                "IPAddressAllow=10.0.0.2/32",
                "IPAddressAllow=2001:db8::53/128"
            ]
        );
        for conf in [
            "",
            "nameserver 127.0.0.53\nnameserver ::1",
            "nameserver 127.0.0.1",
        ] {
            assert_eq!(allow(args(Reload, conf)), ["IPAddressAllow=localhost"]);
        }
        assert_eq!(
            allow(args(Test, "nameserver 192.0.2.53")),
            ["IPAddressAllow=localhost", "IPAddressAllow=192.0.2.53/32"]
        );
    }

    #[test]
    fn malformed_dns_never_opens_a_network() {
        for invalid in [
            "0.0.0.0",
            "::",
            "0.0.0.0/0",
            "any",
            "10.0.0.2 -p",
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:192.0.2.53",
            "ff02::1",
            "host.test",
            "fe80::1%eth0",
        ] {
            assert_eq!(
                args(Test, &format!("nameserver 10.0.0.1\nnameserver {invalid}")),
                args(Test, "")
            );
        }
    }

    #[test]
    fn sandbox_has_only_fixed_actions_and_log_writes() {
        for op in [Test, Reload] {
            let a = args(op, "");
            for required in [
                "IPAddressDeny=any",
                "ProtectHome=yes",
                "ProtectSystem=strict",
                "PrivateTmp=yes",
                "NoNewPrivileges=yes",
                "ProtectControlGroups=yes",
                "ProtectKernelTunables=yes",
                "ReadOnlyPaths=/www/server/panel/vhost/cert",
                "ReadWritePaths=-/www/wwwlogs -/www/server/nginx/logs",
            ] {
                assert!(a.iter().any(|s| s == required));
            }
            let i = a.iter().position(|s| s == NGINX).unwrap();
            assert_eq!(a[i + 1..i + 3], ["-c", CONFIG]);
            if op == Test {
                assert_eq!(a[i + 3..], ["-t"]);
            } else {
                assert_eq!(a[i + 3..], ["-s", "reload"]);
            }
        }
    }

    #[test]
    fn timestamped_nginx_emergency_is_not_a_sandbox_failure() {
        let stderr = b"nginx: [alert] Permission denied\n2026/12/28 08:56:07 [emerg] 123#123: unknown directive \"not_a_directive\" in /example.conf:1\nnginx: configuration file /nginx.conf test failed";
        assert_eq!(classify(Test, Some(1), stderr), NginxIssue::ConfigInvalid);
    }

    #[test]
    fn classifies_without_echoing_an_unrelated_vhost() {
        use NginxIssue::*;
        let dns = br#"nginx: [emerg] host not found in upstream "token:secret@other.test" in /private/other.conf:77"#;
        assert_eq!(classify(Test, Some(1), dns), DnsResolutionFailed);
        assert_eq!(location(dns), None);
        assert_eq!(
            location(b"nginx: [emerg] token in /www/server/panel/vhost/nginx/other.test.conf:77")
                .as_deref(),
            Some("other.test.conf:77")
        );
        assert_eq!(
            location(b"nginx: in /www/server/panel/vhost/nginx/../../private.conf:1"),
            None
        );
        assert_eq!(classify(Test, Some(124), b""), PreflightTimeout);
        assert_eq!(
            classify(
                Test,
                Some(1),
                b"nginx: [alert] Permission denied\nnginx: [emerg] invalid directive"
            ),
            ConfigInvalid
        );
        assert_eq!(
            classify(Test, Some(1), b"nginx: Permission denied"),
            PermissionDenied
        );
        assert_eq!(
            classify(Test, Some(1), b"nginx: [emerg] /home/secret"),
            ProtectedHome
        );
        assert_eq!(
            classify(Test, Some(1), b"Failed to start transient service"),
            SandboxRestricted
        );
        assert_eq!(
            classify(Reload, Some(1), b"nginx: kill failed"),
            ReloadFailed
        );
    }
}
