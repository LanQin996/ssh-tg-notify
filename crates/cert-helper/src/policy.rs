//! Times and rolling counters come from the locked local state, never the HTTP response.
use serde::{Deserialize, Serialize};
use ssh_tg_common::{
    cert::{NginxIssue, Reply},
    sha256,
};
const DAY: i64 = 86_400;
const MAX_PER_DAY: usize = 3;
const RELOAD_INTERVAL: i64 = 600;

pub fn valid_days(days: u8) -> bool {
    (7..=30).contains(&days)
}

/// An empty trust-certificate scan alone does not mean the site is current.
pub fn auto_check_only(
    trust_empty: bool,
    migrations_empty: bool,
    journal: bool,
    timer: &str,
) -> bool {
    trust_empty && migrations_empty && !journal && timer == "active"
}

// The timer can launch a sync between the first status check and stop.
// Until writes begin, a busy service is not a reason to leave a timer off.
pub fn pause_for_maintenance(
    active: bool,
    mut idle: impl FnMut() -> anyhow::Result<()>,
    mut set_timer: impl FnMut(bool) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    idle()?;
    if active {
        set_timer(false)?;
        if let Err(e) = idle() {
            set_timer(true).map_err(|resume| anyhow::anyhow!("{e}；恢复原定时器失败：{resume}"))?;
            return Err(e);
        }
    }
    Ok(())
}

// Strip only excess read access. Never grant owner write permission to a
// read-only key, or attempt to repair a writable/executable or special file.
pub fn restricted_key_mode(mode: u32) -> Option<u32> {
    let bits = mode & 0o7777;
    (bits & 0o400 != 0 && bits & 0o044 != 0 && bits & !0o644 == 0).then_some(bits & 0o600)
}

/// Called only for a new order. Subsequent polls reuse the original CSR.
/// Both staging and takeover count toward the same production safety cap.
pub fn reserve(
    attempts: &mut Vec<i64>,
    now: i64,
    expires: i64,
    days: u8,
    staging: bool,
    initial: bool,
) -> bool {
    if !valid_days(days) || now <= 0 || expires <= 0 {
        return false;
    }
    attempts.retain(|&at| at > now - DAY);
    if attempts.len() >= MAX_PER_DAY || attempts.iter().any(|&at| at > now) {
        return false;
    }
    if !staging && !initial && expires - now > i64::from(days) * DAY {
        return false;
    }
    attempts.push(now);
    true
}

/// A rollback is part of the original transaction, not a separate deployment.
pub fn may_reload(now: i64, last: Option<i64>) -> bool {
    now > 0 && last.is_none_or(|ts| ts > 0 && now - ts >= RELOAD_INTERVAL)
}

// A leaf fingerprint alone cannot identify the full chain or the key.
// The root-only journal needs only digests, not a second copy of the key.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub struct PairPin {
    chain: String,
    key: String,
}

impl PairPin {
    pub fn new(chain: &[u8], key: &[u8]) -> Self {
        Self {
            chain: sha256(chain),
            key: sha256(key),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct PairChange {
    pub before: PairPin,
    pub after: PairPin,
}

impl PairChange {
    pub fn can_restore(&self, backup: &PairPin, live: &PairPin) -> bool {
        // Each rename is atomic, the pair is not. A crash during either
        // deployment or rollback can leave a mix of the two known versions.
        backup == &self.before
            && (live.chain == self.before.chain || live.chain == self.after.chain)
            && (live.key == self.before.key || live.key == self.after.key)
    }
}

/// Never enter the live-file transaction after a failed service-side check.
pub fn guarded_install(
    check: impl FnOnce() -> Result<(), NginxIssue>,
    install: impl FnOnce() -> anyhow::Result<Reply>,
) -> anyhow::Result<Reply> {
    match check() {
        Ok(()) => install(),
        Err(issue) => Ok(Reply::NginxFailed {
            issue,
            rolled_back: None,
        }),
    }
}

/// Reporting a precise failure must never replace or short-circuit rollback.
pub fn after_failure(
    error: anyhow::Error,
    rollback: impl FnOnce() -> anyhow::Result<Reply>,
) -> Reply {
    let restored = rollback();
    if let Some(&issue) = error.downcast_ref::<NginxIssue>() {
        return Reply::NginxFailed {
            issue,
            rolled_back: Some(restored.is_ok()),
        };
    }
    restored.unwrap_or(Reply::Done {
        state: "rollback_failed".into(),
        fingerprint: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_accepts_interrupted_pairs_but_not_other_writers_or_damaged_backups() {
        let changes = PairChange {
            before: PairPin::new(b"old", b"key1"),
            after: PairPin::new(b"new", b"key2"),
        };
        for chain in [b"old", b"new"] {
            for key in [b"key1", b"key2"] {
                assert!(changes.can_restore(&changes.before, &PairPin::new(chain, key)));
            }
        }
        for foreign in [
            PairPin::new(b"new", b"foreign"),
            PairPin::new(b"old-extra", b"key1"),
        ] {
            assert!(!changes.can_restore(&changes.before, &foreign));
            assert!(!changes.can_restore(&foreign, &changes.after));
        }
        let record = serde_json::to_string(&changes).unwrap();
        assert!(!record.contains("key1") && !record.contains("key2"));
    }

    #[test]
    fn busy_before_maintenance_never_strands_a_running_timer() {
        for (active, busy_at, expected) in [
            (true, 1, vec![]),
            (true, 2, vec![false, true]),
            (true, 0, vec![false]),
            (false, 1, vec![]),
            (false, 0, vec![]),
        ] {
            let mut calls = 0;
            let mut actions = vec![];
            let result = pause_for_maintenance(
                active,
                || {
                    calls += 1;
                    anyhow::ensure!(calls != busy_at, "busy");
                    Ok(())
                },
                |enable| {
                    actions.push(enable);
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), busy_at == 0);
            assert_eq!(actions, expected);
        }
    }

    #[test]
    fn active_timer_must_not_hide_legacy_https_work() {
        assert!(auto_check_only(true, true, false, "active"));
        assert!(!auto_check_only(true, false, false, "active"));
        assert!(!auto_check_only(false, true, false, "active"));
        assert!(!auto_check_only(true, true, true, "active"));
        assert!(!auto_check_only(true, true, false, "inactive"));
    }

    #[test]
    fn preflight_failure_never_enters_transaction() {
        use ssh_tg_common::cert::Reply;
        for problem in [
            NginxIssue::ProtectedHome,
            NginxIssue::DnsResolutionFailed,
            NginxIssue::PreflightTimeout,
        ] {
            let result =
                guarded_install(|| Err(problem), || panic!("transaction started")).unwrap();
            assert!(
                matches!(result, Reply::NginxFailed { issue, rolled_back: None } if issue == problem)
            );
        }
        assert!(matches!(
            guarded_install(|| Ok(()), || Ok(Reply::Wait)),
            Ok(Reply::Wait)
        ));
    }

    #[test]
    fn reload_errors_run_rollback_and_keep_its_outcome() {
        for ok in [false, true] {
            let mut calls = 0;
            let reply = after_failure(NginxIssue::ReloadFailed.into(), || {
                calls += 1;
                anyhow::ensure!(ok, "recovery required");
                Ok(Reply::Done {
                    state: "rolled_back".into(),
                    fingerprint: String::new(),
                })
            });
            assert_eq!(calls, 1);
            assert!(
                matches!(reply, Reply::NginxFailed { issue: NginxIssue::ReloadFailed, rolled_back: Some(value) } if value == ok)
            );
        }
    }

    #[test]
    fn key_repair_only_removes_read_permissions() {
        for mode in [0o644, 0o640, 0o604, 0o100644] {
            assert_eq!(restricted_key_mode(mode), Some(0o600));
        }
        assert_eq!(restricted_key_mode(0o444), Some(0o400));
        for mode in [0o600, 0o400, 0o666, 0o664, 0o755, 0o4644, 0o044] {
            assert_eq!(restricted_key_mode(mode), None);
        }
    }

    #[test]
    fn bounded_renewal_window_includes_exact_boundary() {
        for days in [7, 20, 30] {
            let mut log = vec![];
            let expires = DAY + i64::from(days) * DAY;
            assert!(!reserve(&mut log, DAY, expires + 1, days, false, false));
            assert!(log.is_empty());
            assert!(reserve(&mut log, DAY, expires, days, false, false));
            assert_eq!(log, vec![DAY]);
        }
        for days in [0, 6, 31, 255] {
            assert!(!reserve(&mut vec![], DAY, DAY, days, true, true));
        }
    }

    #[test]
    fn takeover_and_staging_share_the_rolling_limit() {
        let mut log = vec![];
        let expires = DAY * 90;
        assert!(reserve(&mut log, DAY, expires, 20, false, true));
        assert!(!reserve(&mut log, DAY + 1, expires, 20, false, false));
        assert!(reserve(&mut log, DAY + 2, expires, 20, true, false));
        assert!(reserve(&mut log, DAY + 3, expires, 20, true, false));
        assert!(!reserve(&mut log, DAY * 2 - 1, expires, 20, false, true));
        assert!(reserve(&mut log, DAY * 2, expires, 20, true, false));
        assert_eq!(log, vec![DAY + 2, DAY + 3, DAY * 2]);
    }

    #[test]
    fn clock_rollback_cannot_shorten_cooldowns() {
        let mut log = vec![DAY];
        assert!(!reserve(&mut log, DAY - 1, DAY, 20, false, false));
        assert!(!may_reload(DAY - 1, Some(DAY)));
        assert!(!may_reload(DAY, Some(i64::MIN)));
        assert!(may_reload(DAY, None));
        assert!(!may_reload(DAY + 599, Some(DAY)));
        assert!(may_reload(DAY + 600, Some(DAY)));
    }
}
