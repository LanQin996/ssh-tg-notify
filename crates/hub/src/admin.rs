//! Panel credentials are independent of Telegram and are never included in public responses.
use anyhow::{Context, Result, anyhow, ensure};
use argon2::{
    Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString,
};
use qrcode::{QrCode, render::unicode::Dense1x2};
use serde::{Deserialize, Serialize};
use ssh_tg_common::{label, now, write_json};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    path::Path,
};
use totp_rs::{Algorithm, Secret, TOTP};

const PERIOD: i64 = 30;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admin {
    pub site_key: String,
    pub secret_key: String,
    password_hash: String,
    totp_secret: String,
}

fn password_valid(value: &str) -> bool {
    (12..=128).contains(&value.chars().count())
        && !value.trim().is_empty()
        && !value.chars().any(char::is_control)
}

fn authenticator(key: Vec<u8>, hostname: &str) -> Result<TOTP> {
    ensure!(key.len() == 20, "动态口令密钥格式错误");
    // Match each step explicitly so the caller can persist the actual matched counter.
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        PERIOD as u64,
        key,
        Some("SSH-TG".into()),
        hostname.into(),
    )
    .map_err(|_| anyhow!("动态口令配置无效"))
}

impl Admin {
    fn password_digest(password: &str) -> Result<String> {
        ensure!(password_valid(password), "密码须为 12 到 128 个字符");
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        let salt = SaltString::encode_b64(&bytes).map_err(|_| anyhow!("无法生成密码盐"))?;
        Ok(Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|_| anyhow!("生成密码摘要失败"))?
            .to_string())
    }

    // Rebinding with the installer creates a new salt, invalidating the Web override.
    pub fn current(&self, c: &rusqlite::Connection) -> Result<Self> {
        use rusqlite::OptionalExtension;
        let mut admin = self.clone();
        if let Some(hash) = c
            .query_row(
                "SELECT digest FROM panel_password WHERE base=?",
                [ssh_tg_common::sha256(&self.password_hash)],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            admin.password_hash = hash;
            admin.validate()?;
        }
        Ok(admin)
    }
    pub fn replacement(&self, current: &str, next: &str, code: &str) -> Result<String> {
        ensure!(
            self.verify(current, code, now()).is_some() && current != next,
            "原密码或动态码错误"
        );
        Self::password_digest(next)
    }
    pub fn store_password(&self, c: &mut rusqlite::Connection, digest: String) -> Result<()> {
        let tx = c.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO panel_password VALUES(1,?,?)",
            [ssh_tg_common::sha256(&self.password_hash), digest],
        )?;
        crate::control::audit(&tx, "修改管理密码", None)?;
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn init(
        password: &str,
        site_key: String,
        secret_key: String,
        hostname: &str,
    ) -> Result<(Self, TOTP)> {
        ensure!(
            password_valid(password),
            "密码须为 12 到 128 个字符，不能全为空白或含控制字符"
        );
        ensure!(label(hostname, 255), "面板主机名无效");
        let mut key = vec![0; 20];
        getrandom::fill(&mut key)?;
        let otp = authenticator(key, hostname)?;
        let password_hash = Self::password_digest(password)?;
        let admin = Self {
            site_key,
            secret_key,
            password_hash,
            totp_secret: otp.get_secret_base32(),
        };
        admin.validate()?;
        Ok((admin, otp))
    }

    fn otp(&self) -> Result<TOTP> {
        let key = Secret::Encoded(self.totp_secret.clone())
            .to_bytes()
            .map_err(|_| anyhow!("动态口令密钥无效"))?;
        authenticator(key, "admin")
    }

    fn hash(&self) -> Option<PasswordHash<'_>> {
        let hash = PasswordHash::new(&self.password_hash).ok()?;
        let params = Params::try_from(&hash).ok()?;
        (hash.algorithm.as_str() == "argon2id"
            && hash.version == Some(19)
            && hash.salt.is_some_and(|s| s.as_str().len() == 22)
            && hash
                .hash
                .as_ref()
                .is_some_and(|h| h.len() == Params::DEFAULT_OUTPUT_LEN)
            && params.m_cost() == Params::DEFAULT_M_COST
            && params.t_cost() == Params::DEFAULT_T_COST
            && params.p_cost() == Params::DEFAULT_P_COST)
            .then_some(hash)
    }

    pub fn turnstile_keys(&self) -> crate::turnstile::Keys {
        crate::turnstile::Keys {
            site_key: self.site_key.clone(),
            secret_key: self.secret_key.clone(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.turnstile_keys().validate()?;
        ensure!(self.hash().is_some(), "密码摘要无效");
        self.otp()?;
        Ok(())
    }

    /// CPU/memory intensive: call inside a bounded spawn_blocking executor.
    pub fn verify(&self, password: &str, code: &str, now: i64) -> Option<i64> {
        if !password_valid(password)
            || now < 0
            || code.len() != 6
            || !code.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let password_ok = Argon2::default()
            .verify_password(password.as_bytes(), &self.hash()?)
            .is_ok();
        if !password_ok {
            return None;
        }
        self.verify_code(code, now)
    }

    pub fn verify_code(&self, code: &str, now: i64) -> Option<i64> {
        if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) || now < 0 {
            return None;
        }
        let otp = self.otp().ok()?;
        let step = now / PERIOD;
        let mut matched = None;
        for candidate in (step - 1).max(0)..=step + 1 {
            if otp.check(code, candidate as u64 * PERIOD as u64) {
                matched = Some(candidate);
            }
        }
        matched
    }
}

pub fn configure(path: &Path, hostname: &str) -> Result<()> {
    let stdin = io::stdin();
    ensure!(!stdin.is_terminal(), "请通过安装脚本的隐藏输入配置密码");
    // No redirectable stdout/stderr output for the enrollment secret or QR code.
    let mut tty = std::fs::OpenOptions::new()
        .write(true)
        .open(if cfg!(windows) { "CONOUT$" } else { "/dev/tty" })
        .context("需要交互式终端才能显示动态口令二维码")?;
    ensure!(tty.is_terminal(), "需要交互式终端");
    let mut lines = stdin.lock().lines();
    let mut field =
        || -> Result<String> { Ok(lines.next().context("面板配置输入不完整")??) };
    let password = field()?;
    ensure!(password == field()?, "两次密码输入不一致");
    let keys = crate::turnstile::Keys {
        site_key: field()?.trim().into(),
        secret_key: field()?.trim().into(),
    };
    bind(path, hostname, &password, keys, &mut tty, field)
}

/// The legacy installer supplies the code over its pipe; Docker reads it from
/// the controlling terminal. Both use the same enrollment and verification.
pub(crate) fn bind(
    path: &Path,
    hostname: &str,
    password: &str,
    keys: crate::turnstile::Keys,
    tty: &mut impl Write,
    read_code: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let (admin, otp) = Admin::init(password, keys.site_key, keys.secret_key, hostname)?;
    let qr = QrCode::new(otp.get_url().as_bytes()).context("无法生成动态口令二维码")?;
    let image = qr.render::<Dense1x2>().module_dimensions(1, 1).build();
    writeln!(
        tty,
        "请使用身份验证器扫描二维码。请勿分享二维码或手工密钥。"
    )?;
    for line in image.lines() {
        writeln!(tty, "\x1b[30;47m{line}\x1b[0m")?;
    }
    write!(
        tty,
        "手工密钥：{}\n请输入 6 位动态验证码：",
        admin.totp_secret
    )?;
    tty.flush()?;
    let code = read_code()?;
    ensure!(
        admin.verify(password, code.trim(), now()).is_some(),
        "动态验证码不正确，未更改配置"
    );
    write_json(path, &admin)
}

#[cfg(test)]
mod tests {
    use super::*;
    const PASSWORD: &str = "a test-only passphrase";

    #[test]
    fn both_factors_and_matching_counter_are_required() {
        let (mut admin, otp) =
            Admin::init(PASSWORD, "public".into(), "private".into(), "example.org").unwrap();
        assert_eq!(admin.totp_secret, otp.get_secret_base32());
        // Fixed test-only material avoids a rare collision between neighboring codes.
        let otp = authenticator(vec![42; 20], "example.org").unwrap();
        admin.totp_secret = otp.get_secret_base32();
        let stored = serde_json::to_string(&admin).unwrap();
        assert!(!stored.contains(PASSWORD));
        let restored: Admin = serde_json::from_str(&stored).unwrap();
        restored.validate().unwrap();
        let at = 1_700_000_000;
        let code = otp.generate(at as u64);
        for shift in [-PERIOD, 0, PERIOD] {
            assert_eq!(
                restored.verify(PASSWORD, &code, at + shift),
                Some(at / PERIOD)
            );
        }
        assert_eq!(restored.verify("invalid password", &code, at), None);
        assert_eq!(restored.verify(PASSWORD, &code, at + 2 * PERIOD), None);
        assert_eq!(restored.verify(PASSWORD, "abc123", at), None);
    }

    #[test]
    fn password_override_is_bound_to_the_installed_account() -> Result<()> {
        let mut c = crate::database::open(Path::new(":memory:"))?;
        let account = || Admin::init(PASSWORD, "site".into(), "secret".into(), "example.org");
        let (a, otp) = account()?;
        let at = now();
        let code = otp.generate(at as u64);
        let next = "replacement local passphrase";
        let digest = a.replacement(PASSWORD, next, &code)?;
        a.store_password(&mut c, digest)?;
        assert!(a.current(&c)?.verify(PASSWORD, &code, at).is_none());
        assert!(a.current(&c)?.verify(next, &code, at).is_some());
        let (rebound, new_otp) = account()?;
        assert!(
            rebound
                .current(&c)?
                .verify(PASSWORD, &new_otp.generate(at as u64), at)
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_config_and_password_lengths() {
        for n in [11, 12, 128, 129] {
            assert_eq!(password_valid(&"a".repeat(n)), (12..=128).contains(&n));
        }
        let (admin, _) =
            Admin::init(PASSWORD, "public".into(), "private".into(), "example.org").unwrap();
        for field in ["password_hash", "totp_secret", "site_key", "secret_key"] {
            let mut val = serde_json::to_value(&admin).unwrap();
            val[field] = serde_json::json!("");
            assert!(
                serde_json::from_value::<Admin>(val)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
    }
}
