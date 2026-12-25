//! Short-lived discovery under the SSH service uid. Only a public challenge
//! leaves this process; the certificate agent never gets SSH credentials.
use super::*;
use reqwest::Url;
use serde::Deserialize;
#[derive(Deserialize)]
struct Identity {
    hub_url: String,
    node_id: i64,
    credential: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Discovery {
    url: String,
    node: i64,
}
fn valid_origin(s: &str) -> bool {
    s.len() <= 500
        && s.starts_with("https://")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b))
        && Url::parse(s).is_ok_and(|u| {
            u.origin().ascii_serialization() == s
                && u.port() != Some(0)
                && u.domain()
                    .is_some_and(|d| d.contains('.') && !d.ends_with(".localhost"))
        })
}
fn hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn request(associate: bool) -> Result<()> {
    let mut challenge = String::new();
    io::stdin().read_line(&mut challenge)?;
    let challenge = challenge.trim();
    ensure!(hex(challenge), "配对请求格式无效");
    let id: Identity = serde_json::from_slice(&std::fs::read("/etc/ssh-tg/agent.json")?)
        .map_err(|_| anyhow::anyhow!("SSH 分机配置无效"))?;
    ensure!(
        id.node_id > 0 && hex(&id.credential) && valid_origin(&id.hub_url),
        "一键配对需要已接入 HTTPS Hub 的分机"
    );
    let discovery = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(discover(id, challenge, associate))?;
    println!("{} {}", discovery.node, discovery.url);
    Ok(())
}
async fn discover(id: Identity, challenge: &str, associate: bool) -> Result<Discovery> {
    let mut request = serde_json::json!({"challenge":challenge});
    if associate {
        request["associate"] = true.into();
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let mut response = client
        .post(format!("{}/api/v1/cert-pair", id.hub_url))
        .bearer_auth(id.credential)
        .json(&request)
        .send()
        .await?;
    ensure!(
        response.status() == 200,
        "请检查 Hub 版本、反代以及「关联应用」中的分机授权 (HTTP {})",
        response.status()
    );
    let mut data = vec![];
    while let Some(chunk) = response.chunk().await? {
        ensure!(data.len() + chunk.len() <= 1024, "Hub 响应过大");
        data.extend_from_slice(&chunk)
    }
    let grant: Discovery =
        serde_json::from_slice(&data).map_err(|_| anyhow::anyhow!("Hub 响应无效"))?;
    ensure!(
        grant.node == id.node_id && valid_origin(&grant.url),
        "分机编号或 DNS 来源不符"
    );
    Ok(grant)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_https_origins() {
        assert!(valid_origin("https://dns.example.test:8443"));
        for value in [
            "http://dns.test",
            "https://dns.test/path",
            "https://user@dns.test",
            "https://dns.test?token=1",
            "https://dns.test\n",
            "https://127.0.0.1",
            "https://dns.test:0",
        ] {
            assert!(!valid_origin(value))
        }
    }
}
