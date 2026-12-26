//! Read-only, best-effort inventory. No elevated access, paths or unit output on the wire.
use crate::queue::Queue;
use ssh_tg_common::{NodeHealth, UnitState};
use std::{fs, io::ErrorKind, process::Stdio, time::Duration};
use tokio::{process::Command, time::timeout};

fn present(path: &str) -> Option<bool> {
    match fs::metadata(path) {
        Ok(info) => Some(info.is_file()),
        Err(e) if e.kind() == ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn states(output: &str) -> [UnitState; 3] {
    let mut lines = output.lines();
    let result = std::array::from_fn(|_| match lines.next() {
        Some("active" | "reloading") => UnitState::Active,
        Some("inactive" | "deactivating") => UnitState::Inactive,
        Some("failed") => UnitState::Failed,
        _ => UnitState::Unknown,
    });
    if output.lines().count() == 3 {
        result
    } else {
        [UnitState::Unknown; 3]
    }
}

pub async fn collect(queue: &Queue) -> NodeHealth {
    // Non-zero exit is normal when units are inactive. Require one result per unit.
    let mut command = Command::new("/usr/bin/systemctl");
    let probe = command
        .args([
            "is-active",
            "lanqin-cert.timer",
            "lanqin-cert-helper.socket",
            "fail2ban.service",
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    let [timer, socket, jail_service] = match timeout(Duration::from_secs(2), probe).await {
        Ok(Ok(out)) => states(&String::from_utf8_lossy(&out.stdout)),
        _ => [UnitState::Unknown; 3],
    };
    let (queued, evicted) = queue.stats();
    NodeHealth {
        queued,
        evicted,
        timer,
        socket,
        jail_service,
        cli: present("/usr/local/bin/lanqin-node"),
        cert: present("/usr/local/bin/lanqin-cert-agent"),
        helper: present("/usr/local/bin/lanqin-cert-helper"),
        fail2ban: present("/usr/bin/fail2ban-client"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_or_incomplete_status_is_not_a_service_failure() {
        use UnitState::*;
        assert_eq!(
            states("active\nfailed\ninactive\n"),
            [Active, Failed, Inactive]
        );
        assert_eq!(
            states("unknown\nactive\nreloading\n"),
            [Unknown, Active, Active]
        );
        assert_eq!(states("active\nfailed\n"), [Unknown; 3]);
        assert_eq!(states(""), [Unknown; 3]);
    }
}
