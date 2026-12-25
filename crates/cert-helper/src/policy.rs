//! Times and rolling counters come from the locked local state, never the HTTP response.
const DAY: i64 = 86_400;
const MAX_PER_DAY: usize = 3;
const RELOAD_INTERVAL: i64 = 600;

pub fn valid_days(days: u8) -> bool {
    (7..=30).contains(&days)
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

/// Never enter the live-file transaction after a failed service-side check.
pub fn guarded_install(
    check: impl FnOnce() -> Result<(), bool>,
    install: impl FnOnce() -> anyhow::Result<ssh_tg_common::cert::Reply>,
) -> anyhow::Result<ssh_tg_common::cert::Reply> {
    match check() {
        Ok(()) => install(),
        Err(home) => Ok(ssh_tg_common::cert::Reply::PreflightFailed { home }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_failure_never_enters_transaction() {
        use ssh_tg_common::cert::Reply;
        for protected in [false, true] {
            let result =
                guarded_install(|| Err(protected), || panic!("transaction started")).unwrap();
            assert!(matches!(result, Reply::PreflightFailed { home } if home == protected));
        }
        assert!(matches!(
            guarded_install(|| Ok(()), || Ok(Reply::Wait)),
            Ok(Reply::Wait)
        ));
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
