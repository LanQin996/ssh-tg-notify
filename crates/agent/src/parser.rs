use chrono::{Local, TimeZone};
use serde::Deserialize;
use ssh_tg_common::{Event, label, sha256};

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
struct Record {
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    micros: String,
    #[serde(rename = "__CURSOR")]
    cursor: String,
    #[serde(rename = "_UID")]
    uid: String,
    #[serde(rename = "_COMM")]
    comm: String,
    message: String,
}

/// Do not retain the raw log line, a key fingerprint, or untrusted syslog tags.
pub fn parse(line: &[u8]) -> Option<(String, Event)> {
    let r: Record = serde_json::from_slice(line).ok()?;
    if r.uid != "0"
        || !matches!(r.comm.as_str(), "sshd" | "sshd-session" | "sshd-auth")
        || !label(&r.cursor, 1024)
    {
        return None;
    }
    let (method, remaining) = r.message.strip_prefix("Accepted ")?.split_once(" for ")?;
    let (user, remaining) = remaining.rsplit_once(" from ")?;
    let (address, remaining) = remaining.split_once(" port ")?;
    let (port, protocol) = remaining.split_once(' ')?;
    if !(protocol == "ssh2" || protocol.starts_with("ssh2:") || protocol.starts_with("ssh2 ")) {
        return None;
    }
    let occurred_at = r.micros.parse::<i64>().ok()? / 1_000_000;
    let time = Local.timestamp_opt(occurred_at, 0).single()?;
    let event = Event {
        id: sha256(&r.cursor),
        occurred_at,
        offset_seconds: time.offset().local_minus_utc(),
        user: user.to_owned(),
        ip: address.parse().ok()?,
        port: port.parse().ok()?,
        method: method.to_owned(),
    };
    event.valid().then_some((r.cursor, event))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn record(message: &str) -> serde_json::Value {
        json!({"__REALTIME_TIMESTAMP":"1700000000123456", "__CURSOR":"s=1;i=77", "_UID":"0", "_COMM":"sshd-session", "MESSAGE":message})
    }
    #[test]
    fn parses_password_pam_and_keys() {
        for (method, ip) in [
            ("password", "192.0.2.2"),
            ("publickey", "2001:db8::4"),
            ("keyboard-interactive/pam", "::1"),
        ] {
            let input = record(&format!(
                "Accepted {method} for user name from {ip} port 4242 ssh2: RSA SHA256:secret"
            ))
            .to_string();
            let (cursor, e) = parse(input.as_bytes()).unwrap();
            assert_eq!(e.method, method);
            assert_eq!(e.user, "user name");
            assert_eq!(e.ip.to_string(), ip);
            assert_eq!(e.occurred_at, 1700000000);
            assert_eq!(e.id, sha256(cursor));
            assert!(!serde_json::to_string(&e).unwrap().contains("secret"));
        }
    }
    #[test]
    fn rejects_irrelevant_and_forged_events() {
        for m in [
            "Failed password for root from 192.0.2.1 port 5555 ssh2",
            "pam_unix(sshd:session): session opened",
            "Accepted password for x from fake port 2 ssh2",
            "Accepted password for x from ::1 port 0 ssh2",
            "Accepted password for x from ::1 port 42 ssh2x",
        ] {
            assert!(parse(record(m).to_string().as_bytes()).is_none());
        }
        let mut fake = record("Accepted password for x from ::1 port 42 ssh2");
        fake["_UID"] = json!("1000");
        assert!(parse(fake.to_string().as_bytes()).is_none());
        fake["_UID"] = json!("0");
        fake["_COMM"] = json!("logger");
        assert!(parse(fake.to_string().as_bytes()).is_none());
        assert!(parse(b"not JSON").is_none());
    }
}
