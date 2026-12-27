//! Exercise the public management interface without a running daemon or Telegram account.
use rusqlite::{Connection, params};
use ssh_tg_common::{AgentConfig, DAY, now, read_json, sha256};
use std::{
    io::{Seek, Write},
    path::Path,
    process::{Command, Stdio},
};

struct Hub<'a>(&'a Path);
impl Hub<'_> {
    fn run(&self, args: &[&str], input: &str, success: bool) -> String {
        // An existing config is rejected before the CLI reads stdin. Prepare
        // all input before spawning so that a fast exit cannot break a pipe.
        let mut stdin = tempfile::tempfile_in(self.0).unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        stdin.rewind().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_ssh-tg-hub"))
            .current_dir(self.0)
            .args(["--config", "hub.json", "--db", "hub.db"])
            .args(args)
            .stdin(Stdio::from(stdin))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stdout.contains("123:test") && !stderr.contains("123:test"));
        assert_eq!(output.status.success(), success, "{args:?}: {stderr}");
        stdout
    }
    fn ok(&self, args: &[&str]) -> String {
        self.run(args, "", true)
    }
}

#[test]
fn optional_telegram_skips_only_the_install_check() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub(dir.path());
    for partial in ["\n42\n42", "123:test\n42\n", "\n\n42"] {
        hub.run(
            &["configure"],
            &format!("https://notify.example.com\n{partial}\nlocal\n"),
            false,
        );
    }
    hub.run(
        &["configure"],
        "https://notify.example.com\n\n\n\nlocal\n",
        true,
    );
    assert!(hub.ok(&["check", "--if-configured"]).contains("跳过"));
    hub.run(&["check"], "", false);
    hub.ok(&["init"]);
    hub.ok(&["init-local", "--out", "agent.json"]);
    assert!(hub.ok(&["node", "list"]).contains("local"));
}

#[test]
fn visitor_keys_can_be_configured_without_an_admin_or_exposing_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub(dir.path());
    hub.run(
        &["configure"],
        "https://notify.example.com\n123:test\n42\n42\nlocal\n",
        true,
    );
    let args = ["--visitor-config", "visitor.json", "setup-visitor"];
    hub.run(&args, "site\nsite\n", false);
    assert!(!dir.path().join("visitor.json").exists());
    assert!(
        hub.run(&args, "test-public\ntest-private\n", true)
            .is_empty()
    );
    assert!(!dir.path().join("admin.json").exists());
    let keys: serde_json::Value = read_json(&dir.path().join("visitor.json")).unwrap();
    assert_eq!(keys["site_key"], "test-public");
    assert_eq!(keys["secret_key"], "test-private");
}

#[test]
fn node_hardening_is_opt_out_and_never_interpolates_node_names() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub(dir.path());
    hub.run(
        &["configure"],
        "https://notify.example.com\n123:test\n42\n42\nlocal\n",
        true,
    );
    for (args, skip) in [
        (&["node", "add", "东京-01"][..], false),
        (&["node", "pair", "1", "--no-hardening"][..], true),
        (&["node", "add", "--no-hardening", "东京-02"][..], true),
        (&["node", "pair", "2"][..], false),
    ] {
        let result = hub.ok(args);
        let cmd = result.lines().last().unwrap();
        assert!(result.contains("Fail2ban"));
        assert!(!cmd.contains("东京"));
        assert!(cmd.contains("sha256sum -c -"));
        assert!(cmd.contains(r#"--join="$0""#));
        assert_eq!(cmd.contains(" --no-hardening"), skip);
    }
}

#[test]
fn configure_provision_manage_and_filter_history() {
    let dir = tempfile::tempdir().unwrap();
    let hub = Hub(dir.path());
    let config = "https://notify.example.com\n123:test\n42\n-100\nhub-local\n";
    hub.run(&["configure"], config, true);
    hub.run(&["configure"], config, false);
    hub.ok(&["init"]);
    hub.ok(&["init-local", "--out", "agent.json"]);
    let local: AgentConfig = read_json(&dir.path().join("agent.json")).unwrap();
    assert_eq!(local.node_id, 1);
    assert_eq!(local.hub_url, "http://127.0.0.1:8787");
    let code = hub.ok(&["node", "add", "东京-01"]);
    assert!(code.contains("东京-01"));
    assert!(code.contains("https://notify.example.com"));
    let install = code.lines().last().unwrap();
    assert!(
        install.starts_with("(r=")
            && install.contains("--join=")
            && install.contains("sha256sum -c -")
    );
    assert_ne!(code, hub.ok(&["node", "pair", "2"]));
    hub.ok(&["node", "rename", "2", "东京-02"]);
    assert!(hub.ok(&["node", "info", "2"]).contains("东京-02"));
    hub.ok(&["node", "revoke", "2"]);
    assert!(hub.ok(&["node", "list"]).contains("已撤销"));
    hub.run(&["node", "pair", "2"], "", false);
    let db = Connection::open(dir.path().join("hub.db")).unwrap();
    let digest: String = db
        .query_row("SELECT secret_hash FROM nodes WHERE id=1", [], |r| r.get(0))
        .unwrap();
    assert_eq!(digest, sha256(local.credential));
    for (n, user, ip, age) in [
        (1, "alice", "2001:db8::4", 1),
        (1, "bob", "192.0.2.2", 2),
        (2, "carol", "192.0.2.3", 8),
    ] {
        db.execute("INSERT INTO logins(node,event_id,occurred,utc_offset,username,ip,port,method) VALUES(?,?,?,28800,?,?,22345,'publickey')",params![n,sha256(user),now()-age*DAY,user,ip]).unwrap();
    }
    drop(db);
    let logs = hub.ok(&[
        "logs",
        "--node",
        "1",
        "--ip",
        "2001:db8::4",
        "--user",
        "alice",
        "--days",
        "7",
    ]);
    assert_eq!(logs.lines().count(), 2);
    assert!(logs.contains("alice") && logs.contains("+08:00"));
    assert!(!hub.ok(&["logs", "--days", "7"]).contains("carol"));
    assert!(hub.ok(&["logs", "--node", "2"]).contains("carol"));
    assert_eq!(hub.ok(&["logs", "--limit", "1"]).lines().count(), 2);
    hub.ok(&["logs", "--days", "180"]);
    hub.run(&["logs", "--days", "181"], "", false);
    hub.run(&["logs", "--ip", "not-an-ip"], "", false);
}
