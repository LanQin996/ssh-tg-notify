use super::*;
use crate::admin::Admin;
use ssh_tg_common::{now, read_json};
use std::{cell::RefCell, fs};
use totp_rs::{Algorithm, Secret, TOTP};

const TOKEN: &str = "123:fixture-token";
const PASSWORD: &str = "a test-only passphrase";

/// The terminal mock captures prompts locally and checks the echo policy on each read.
fn simulate(dir: &Path, mode: &str, responses: &[(&str, bool)]) -> Result<()> {
    let mut fields = responses.iter();
    let mut output = Vec::new();
    let result = run(
        &dir.join("hub.json"),
        &dir.join("admin.json"),
        &dir.join("visitor.json"),
        mode,
        &mut output,
        |hidden| {
            let &(value, expected) = fields.next().context("测试输入已结束")?;
            assert_eq!(hidden, expected);
            Ok(value.into())
        },
    );
    let output = String::from_utf8(output)?;
    for &(value, hidden) in responses {
        if hidden && !value.is_empty() {
            assert!(!output.contains(value));
            if let Err(err) = &result {
                assert!(!format!("{err:#}").contains(value));
            }
        }
    }
    result
}

fn hub(dir: &Path) {
    simulate(
        dir,
        "hub",
        &[
            ("notify.example.org", false),
            (TOKEN, true),
            ("42", false),
            ("", false),
            ("", false),
        ],
    )
    .unwrap();
}

#[test]
fn hub_defaults_https_and_explicit_options() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    hub(dir);
    let path = dir.join("hub.json");
    let cfg = Config::load(&path).unwrap();
    assert_eq!(cfg.public_url, "https://notify.example.org");
    assert_eq!(cfg.admin_id, 42);
    assert_eq!(cfg.chat_id, "42");
    assert_eq!(cfg.server_name, "主控");
    assert!(!dir.join("visitor.json").exists());
    assert!(!dir.join("admin.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    }
    simulate(
        dir,
        "hub",
        &[
            ("https://notify.example.org:8443/", false),
            (TOKEN, true),
            ("42", false),
            ("-1001", false),
            ("东京", false),
        ],
    )
    .unwrap();
    let cfg = Config::load(&path).unwrap();
    assert_eq!(cfg.public_url, "https://notify.example.org:8443");
    assert_eq!(cfg.chat_id, "-1001");
    assert_eq!(cfg.server_name, "东京");
}

#[test]
fn skip_bot_then_add_it_without_reconfiguring_the_hub() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let path = dir.join("hub.json");
    simulate(
        dir,
        "hub",
        &[
            ("notify.example.org:8443", false),
            ("", true),
            ("东京", false),
        ],
    )
    .unwrap();
    assert!(!Config::load(&path).unwrap().telegram_enabled());
    let original = fs::read(&path).unwrap();
    assert!(simulate(dir, "bot", &[("", true)]).is_err());
    assert!(simulate(dir, "bot", &[(TOKEN, true), ("", false), ("", false)]).is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
    simulate(dir, "bot", &[(TOKEN, true), ("42", false), ("", false)]).unwrap();
    let cfg = Config::load(&path).unwrap();
    assert!(cfg.telegram_enabled());
    assert_eq!(cfg.public_url, "https://notify.example.org:8443");
    assert_eq!(cfg.server_name, "东京");
    assert_eq!(cfg.chat_id, "42");
}

#[test]
fn visitor_requires_hub_and_only_writes_its_own_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let fields = [("visitor-public", false), ("visitor-private", true)];
    assert!(simulate(dir, "visitor", &fields).is_err());
    assert!(!dir.join("visitor.json").exists());
    hub(dir);
    fs::write(dir.join("admin.json"), b"unrelated").unwrap();
    let cfg = fs::read(dir.join("hub.json")).unwrap();
    simulate(dir, "visitor", &fields).unwrap();
    let keys: Keys = read_json(&dir.join("visitor.json")).unwrap();
    keys.validate().unwrap();
    assert_eq!(keys.site_key, "visitor-public");
    assert_eq!(keys.secret_key, "visitor-private");
    assert_eq!(fs::read(dir.join("hub.json")).unwrap(), cfg);
    assert_eq!(fs::read(dir.join("admin.json")).unwrap(), b"unrelated");
}

#[test]
fn invalid_or_incomplete_input_preserves_previous_files() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    hub(dir);
    let cfg = fs::read(dir.join("hub.json")).unwrap();
    fs::write(dir.join("admin.json"), b"previous").unwrap();
    assert!(simulate(dir, "other", &[]).is_err());
    assert!(
        simulate(
            dir,
            "admin",
            &[(PASSWORD, true), ("another password", true)]
        )
        .is_err()
    );
    assert!(
        simulate(
            dir,
            "admin",
            &[
                (PASSWORD, true),
                (PASSWORD, true),
                ("site", false),
                ("secret-test", true),
                ("not-a-code", true)
            ]
        )
        .is_err()
    );
    assert!(simulate(dir, "visitor", &[("duplicate", false), ("duplicate", true)]).is_err());
    assert!(simulate(dir, "hub", &[("notify.example.org", false)]).is_err());
    assert!(
        simulate(
            dir,
            "hub",
            &[
                ("http://invalid.test", false),
                (TOKEN, true),
                ("42", false),
                ("", false),
                ("", false)
            ]
        )
        .is_err()
    );
    assert!(
        simulate(
            dir,
            "hub",
            &[
                ("notify.example.org", false),
                ("bad-token", true),
                ("42", false),
                ("", false),
                ("", false)
            ]
        )
        .is_err()
    );
    assert_eq!(fs::read(dir.join("hub.json")).unwrap(), cfg);
    assert_eq!(fs::read(dir.join("admin.json")).unwrap(), b"previous");
    assert!(!dir.join("visitor.json").exists());
}

#[test]
fn admin_persists_only_after_a_matching_six_digit_code() {
    struct Terminal<'a>(&'a RefCell<Vec<u8>>);
    impl Write for Terminal<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    hub(dir);
    let path = dir.join("admin.json");
    let output = RefCell::new(Vec::new());
    let mut fields = [
        (PASSWORD, true),
        (PASSWORD, true),
        ("site", false),
        ("secret-test", true),
    ]
    .into_iter();
    let mut code = String::new();
    run(
        &dir.join("hub.json"),
        &path,
        &dir.join("visitor.json"),
        "admin",
        &mut Terminal(&output),
        |hidden| {
            if let Some((value, expected)) = fields.next() {
                assert_eq!(hidden, expected);
                return Ok(value.into());
            }
            assert!(hidden && !path.exists());
            let terminal = output.borrow();
            let prompts = std::str::from_utf8(&terminal)?;
            assert!(!prompts.contains(PASSWORD));
            assert!(!prompts.contains("secret-test"));
            let key = prompts
                .split_once("手工密钥：")
                .unwrap()
                .1
                .lines()
                .next()
                .unwrap();
            let secret = Secret::Encoded(key.into()).to_bytes().unwrap();
            let otp = TOTP::new(Algorithm::SHA1, 6, 0, 30, secret, None, "test".into()).unwrap();
            code = otp.generate(now() as u64);
            Ok(code.clone())
        },
    )
    .unwrap();
    let admin: Admin = read_json(&path).unwrap();
    assert!(admin.verify(PASSWORD, &code, now()).is_some());
    assert!(!fs::read_to_string(&path).unwrap().contains(PASSWORD));
    assert!(!dir.join("visitor.json").exists());
}
