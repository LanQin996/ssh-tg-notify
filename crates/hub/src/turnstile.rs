//! Shared Siteverify transport. Admin and visitor proofs are never interchangeable.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Keys {
    pub site_key: String,
    pub secret_key: String,
}

impl Keys {
    pub fn validate(&self) -> Result<()> {
        for key in [&self.site_key, &self.secret_key] {
            ensure!(
                !key.is_empty()
                    && key.len() <= 256
                    && key
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)),
                "Turnstile 密钥格式错误"
            );
        }
        ensure!(
            self.site_key != self.secret_key,
            "请分别填写 Turnstile Site Key 和 Secret Key"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
struct Verdict {
    success: bool,
    hostname: Option<String>,
    action: Option<String>,
    cdata: Option<String>,
}

pub async fn verify(
    client: &reqwest::Client,
    endpoint: &str,
    secret: &str,
    token: &str,
    hostname: &str,
    action: &str,
    binding: Option<&str>,
) -> Result<bool> {
    if token.is_empty() || token.len() > 2048 {
        return Ok(false);
    }
    let verdict = client
        .post(endpoint)
        .timeout(Duration::from_secs(8))
        .form(&[("secret", secret), ("response", token)])
        .send()
        .await?
        .error_for_status()?
        .json::<Verdict>()
        .await?;
    Ok(verdict.success
        && verdict.hostname.as_deref() == Some(hostname)
        && verdict.action.as_deref() == Some(action)
        && binding.is_none_or(|cdata| verdict.cdata.as_deref() == Some(cdata)))
}
