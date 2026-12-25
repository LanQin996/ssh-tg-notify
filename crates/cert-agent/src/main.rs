use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use ssh_tg_common::{
    cert::{Reply, Request, Site, Task},
    http_client, origin, read_json, write_json,
};
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;
const CFG: &str = "/var/lib/lanqin-cert/agent.json";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    url: String,
    credential: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    credential: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    tasks: Vec<Task>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    state: String,
    chain: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    accepted: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    state: String,
}
#[cfg(unix)]
fn local(req: Request) -> Result<Reply> {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };
    let mut socket = UnixStream::connect("/run/lanqin-cert.sock")?;
    socket.set_read_timeout(Some(Duration::from_secs(95)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    serde_json::to_writer(&socket, &req)?;
    socket.flush()?;
    socket.shutdown(std::net::Shutdown::Write)?;
    Ok(serde_json::from_reader(socket.take(524288))?)
}
#[cfg(not(unix))]
fn local(_: Request) -> Result<Reply> {
    anyhow::bail!("Linux required")
}
struct Client {
    http: reqwest::Client,
    cfg: Config,
}
impl Client {
    async fn call<T: DeserializeOwned>(&self, path: &str, body: Option<Value>) -> Result<T> {
        let url = format!("{}/api/v1/cert-agent/{path}", self.cfg.url);
        let mut q = match body {
            Some(v) => self.http.post(url).json(&v),
            None => self.http.get(url),
        };
        if !self.cfg.credential.is_empty() {
            q = q.bearer_auth(&self.cfg.credential)
        }
        let mut res = q.header("X-LanQin-Request", "1").send().await?;
        ensure!(res.status() == 200, "DNS HTTP {}", res.status());
        let mut buf = Vec::new();
        while let Some(b) = res.chunk().await? {
            ensure!(buf.len() + b.len() <= 131072, "response too large");
            buf.extend_from_slice(&b)
        }
        Ok(serde_json::from_slice(&buf)?)
    }
    async fn report(&self, task: &Task, state: &str, fp: &str) -> Result<()> {
        let ack: Ack = self
            .call(
                "results",
                Some(json!({
                    "site":task.site, "order":task.order, "state":state, "fingerprint":fp
                })),
            )
            .await
            .map_err(|_| anyhow::anyhow!("部署状态回传失败，请核对主控版本及连接"))?;
        ensure!(ack.accepted, "主控未确认部署结果");
        Ok(())
    }
    async fn task(&self, task: Task, sites: &[Site]) -> Result<()> {
        ensure!(
            sites.iter().any(|s| s.id == task.site)
                && valid_order(&task.order)
                && (7..=30).contains(&task.days),
            "invalid plan"
        );
        match task.state.as_str() {
            "csr" => match local(Request::Prepare { task: task.clone() })? {
                Reply::Csr { csr } => {
                    let r: Receipt = self
                        .call(
                            "csr",
                            Some(json!({"site":task.site,"order":task.order,"csr":csr})),
                        )
                        .await?;
                    ensure!(
                        matches!(r.state.as_str(), "queued" | "issuing" | "ready"),
                        "order rejected"
                    )
                }
                Reply::Wait => (),
                _ => anyhow::bail!("local policy"),
            },
            "ready" if !task.stage => {
                let order = match self
                    .call::<Order>(&format!("orders/{}", task.order), None)
                    .await
                {
                    Ok(order) if order.state == "ready" && order.chain.len() <= 65536 => order,
                    _ => {
                        self.report(&task, "pull_failed", "").await?;
                        anyhow::bail!("证书链拉取失败")
                    }
                };
                let reply = local(Request::Install {
                    task: task.clone(),
                    chain: order.chain,
                });
                let (state, fp) = deployment_result(reply.as_ref().ok());
                self.report(&task, state, fp).await?;
                ensure!(
                    matches!(state, "deployed" | "reload_wait"),
                    "部署未完成：{state}"
                );
            }
            "queued" | "issuing" | "failed" => (),
            _ => anyhow::bail!("unknown state"),
        };
        Ok(())
    }
}
// Only fixed codes and the deployed leaf fingerprint leave the node.
fn deployment_result(reply: Option<&Reply>) -> (&'static str, &str) {
    match reply {
        Some(Reply::PreflightFailed { home: true }) => ("preflight_home", ""),
        Some(Reply::PreflightFailed { home: false }) => ("preflight_failed", ""),
        Some(Reply::Wait) => ("reload_wait", ""),
        Some(Reply::Denied) => ("rejected", ""),
        Some(Reply::Done { state, fingerprint }) => match state.as_str() {
            "deployed" if ssh_tg_common::hex_id(fingerprint) => ("deployed", fingerprint),
            "rolled_back" => ("rolled_back", ""),
            "rollback_failed" => ("rollback_failed", ""),
            _ => ("deploy_failed", ""),
        },
        _ => ("helper_unavailable", ""),
    }
}
fn valid_order(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let path = Path::new(CFG);
    let http = http_client()?;
    let mut args = std::env::args().skip(1);
    let mode = args.next().context("expected sync, enroll or repair")?;
    if mode == "enroll" || mode == "repair" || mode == "link" {
        ensure!(mode == "repair" || !path.exists(), "already enrolled");
        let url = origin(&args.next().context("HTTPS origin")?, false)?;
        let mut code = String::new();
        std::io::stdin().read_line(&mut code)?;
        let mut c = Client {
            http,
            cfg: Config {
                url,
                credential: String::new(),
            },
        };
        let g: Grant = if mode == "link" {
            wait_approval(&c, code.trim()).await?
        } else {
            c.call("enroll", Some(json!({"code":code.trim()}))).await?
        };
        ensure!(
            g.credential.len() <= 128
                && g.credential
                    .split_once('.')
                    .is_some_and(|(id, key)| valid_order(id) && valid_order(key)),
            "invalid grant"
        );
        c.cfg.credential = g.credential;
        return write_json(path, &c.cfg);
    }
    ensure!(mode == "sync", "unknown mode");
    let mut cfg: Config = read_json(path)?;
    cfg.url = origin(&cfg.url, false)?;
    let c = Client { http, cfg };
    let Reply::Sites { sites } = local(Request::List)? else {
        anyhow::bail!("site policy unavailable")
    };
    let schedule: Schedule = c.call("sync", Some(json!({"sites":sites}))).await?;
    let mut seen = std::collections::HashSet::new();
    ensure!(schedule.tasks.len() <= sites.len(), "invalid schedule");
    let mut errors = 0;
    for task in schedule.tasks {
        if !seen.insert(task.site.clone()) {
            errors += 1;
        } else if let Err(err) = c.task(task, &sites).await {
            eprintln!("证书任务未完成：{err}");
            errors += 1;
        }
    }
    ensure!(errors == 0, "{errors} certificate tasks incomplete");
    Ok(())
}
// A pending approval is not a credential. Never retry a failed grant or send
// the local proof to the Hub, a mirror, or a redirected endpoint.
async fn wait_approval(c: &Client, proof: &str) -> Result<Grant> {
    ensure!(ssh_tg_common::hex_id(proof), "请求无效");
    let start = tokio::time::Instant::now();
    let url = format!("{}/api/v1/cert-agent/enroll", c.cfg.url);
    while start.elapsed().as_secs() < 600 {
        let mut r = c
            .http
            .post(&url)
            .header("X-LanQin-Request", "1")
            .json(&json!({"code":format!("link.{proof}")}))
            .send()
            .await?;
        if r.status() == 202 {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            continue;
        }
        ensure!(
            r.status() == 200,
            "配对未完成，请核对授权、反代和两端版本 (HTTP {})",
            r.status()
        );
        let mut data = Vec::new();
        while let Some(b) = r.chunk().await? {
            ensure!(data.len() + b.len() <= 1024, "配对响应过大");
            data.extend_from_slice(&b)
        }
        return Ok(serde_json::from_slice(&data)?);
    }
    anyhow::bail!("一键配对超时，请在分机重新发起")
}
#[test]
fn deployment_reports_are_sanitized() {
    for (home, code) in [(true, "preflight_home"), (false, "preflight_failed")] {
        assert_eq!(
            deployment_result(Some(&Reply::PreflightFailed { home })),
            (code, "")
        );
    }
    let reply = Reply::Done {
        state: "/home/private".into(),
        fingerprint: "secret".into(),
    };
    assert_eq!(deployment_result(Some(&reply)), ("deploy_failed", ""));
    assert_eq!(deployment_result(None), ("helper_unavailable", ""));
    assert_eq!(deployment_result(Some(&Reply::Wait)), ("reload_wait", ""));
}

#[test]
fn order_is_one_segment() {
    assert!(!valid_order("../orders/1234567890"));
    assert!(valid_order("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
}
