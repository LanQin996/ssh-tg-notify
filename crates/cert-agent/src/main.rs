use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use ssh_tg_common::{
    cert::{LocalIssue, NginxIssue, Reply, Request, Site, Task},
    http_client, origin, read_json, write_json,
};
use std::time::Duration;
use std::{path::Path, process::ExitCode};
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
    async fn request(&self, path: &str, body: Option<Value>) -> Result<reqwest::Response> {
        let url = format!("{}/api/v1/cert-agent/{path}", self.cfg.url);
        let mut q = match body {
            Some(v) => self.http.post(url).json(&v),
            None => self.http.get(url),
        };
        if !self.cfg.credential.is_empty() {
            q = q.bearer_auth(&self.cfg.credential)
        }
        Ok(q.header("X-LanQin-Request", "1").send().await?)
    }
    async fn call<T: DeserializeOwned>(&self, path: &str, body: Option<Value>) -> Result<T> {
        Self::decode(self.request(path, body).await?).await
    }
    async fn decode<T: DeserializeOwned>(mut res: reqwest::Response) -> Result<T> {
        ensure!(res.status() == 200, "DNS HTTP {}", res.status());
        let mut buf = Vec::new();
        while let Some(b) = res.chunk().await? {
            ensure!(buf.len() + b.len() <= 131072, "response too large");
            buf.extend_from_slice(&b)
        }
        Ok(serde_json::from_slice(&buf)?)
    }
    async fn report(
        &self,
        task: &Task,
        state: &str,
        fp: &str,
        reply: Option<&Reply>,
    ) -> Result<()> {
        let mut body = json!({
            "site":task.site, "order":task.order, "state":state, "fingerprint":fp
        });
        if let Some(detail) = nginx_detail(reply) {
            eprintln!("Nginx 部署诊断：{detail}");
            body["error"] = detail;
        }
        let failed = |_| anyhow::anyhow!("部署状态回传失败，请核对主控版本及连接");
        let mut response = self
            .request("results", Some(body.clone()))
            .await
            .map_err(failed)?;
        // Only retry an explicit schema rejection. Never re-run an installation.
        if body.get("error").is_some() && matches!(response.status().as_u16(), 400 | 409 | 422) {
            if let Some(fields) = body.as_object_mut() {
                fields.remove("error");
            }
            response = self.request("results", Some(body)).await.map_err(failed)?;
        }
        let ack: Ack = Self::decode(response).await.map_err(failed)?;
        ensure!(ack.accepted, "主控未确认部署结果");
        Ok(())
    }
    async fn task(&self, mut task: Task, sites: &[Site]) -> Result<Option<Task>> {
        ensure!(
            sites
                .iter()
                .any(|s| s.id == task.site && s.local_issue.is_none())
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
                    );
                    task.state = r.state;
                    if !task.stage {
                        return Ok(Some(task));
                    }
                }
                Reply::Wait => (),
                _ => anyhow::bail!("local policy"),
            },
            "ready" if !task.stage => {
                let order = match self
                    .call::<Order>(&format!("orders/{}", task.order), None)
                    .await
                {
                    Ok(order) if order.installable() => order,
                    _ => {
                        self.report(&task, "pull_failed", "", None).await?;
                        anyhow::bail!("证书链拉取失败")
                    }
                };
                self.install(task, order).await?;
            }
            "queued" | "issuing" if !task.stage => return Ok(Some(task)),
            "queued" | "issuing" | "failed" => (),
            _ => anyhow::bail!("unknown state"),
        };
        Ok(None)
    }

    async fn install(&self, mut task: Task, order: Order) -> Result<()> {
        ensure!(
            !task.stage && order.installable(),
            "invalid deployment order"
        );
        task.state = order.state;
        let reply = local(Request::Install {
            task: task.clone(),
            chain: order.chain,
        });
        let (state, fp) = deployment_result(reply.as_ref().ok());
        self.report(&task, state, fp, reply.as_ref().ok()).await?;
        ensure!(
            matches!(state, "deployed" | "reload_wait"),
            "部署未完成：{state}"
        );
        Ok(())
    }

    // Follow only orders accepted in this sync, never repeat inventory or CSR writes.
    // Bound the entire batch, not each site. Never cancel a local installation.
    async fn follow(&self, mut pending: Vec<Task>) -> usize {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(35);
        let mut budget = 12;
        let mut errors = 0;
        for delay in [5, 5, 10, 10] {
            if pending.is_empty() || budget == 0 {
                break;
            }
            let wake = tokio::time::Instant::now() + Duration::from_secs(delay);
            if wake >= deadline {
                break;
            }
            tokio::time::sleep_until(wake).await;
            let mut next = Vec::new();
            for task in pending {
                if budget == 0 || tokio::time::Instant::now() >= deadline {
                    return errors;
                }
                budget -= 1;
                let path = format!("orders/{}", task.order);
                let result =
                    tokio::time::timeout_at(deadline, self.call::<Order>(&path, None)).await;
                match result {
                    Ok(Ok(order)) if order.installable() => {
                        if let Err(err) = self.install(task, order).await {
                            eprintln!("证书任务未完成：{err}");
                            errors += 1;
                        }
                    }
                    Ok(Ok(order)) if matches!(order.state.as_str(), "queued" | "issuing") => {
                        next.push(task);
                    }
                    // No chain is expected for paused, replaced or failed orders.
                    // A failed optional read leaves reconciliation to the next sync.
                    _ => (),
                }
            }
            pending = next;
        }
        errors
    }
}

impl Order {
    fn installable(&self) -> bool {
        self.state == "ready" && (1..=65536).contains(&self.chain.len())
    }
}
fn nginx_detail(reply: Option<&Reply>) -> Option<Value> {
    let Reply::NginxFailed { issue, rolled_back } = reply? else {
        return None;
    };
    let (code, message, suggestion) = issue.details();
    let stage = if rolled_back.is_none() {
        "nginx_preflight"
    } else if *issue == NginxIssue::ReloadFailed {
        "nginx_reload"
    } else {
        "nginx_validation"
    };
    Some(json!({"stage":stage,"error_code":code,"message":message,"suggestion":suggestion}))
}

// Keep existing order transitions, including the distinction between a
// pre-write failure and a failed rollback requiring local recovery.
fn deployment_result(reply: Option<&Reply>) -> (&'static str, &str) {
    match reply {
        Some(Reply::NginxFailed { issue, rolled_back }) => match rolled_back {
            Some(true) => ("rolled_back", ""),
            Some(false) => ("rollback_failed", ""),
            None if *issue == NginxIssue::ProtectedHome => ("preflight_home", ""),
            None => ("preflight_failed", ""),
        },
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

// Only an explicit repair may replace an existing identity. Both link modes
// use the short-lived proof and must wait for the DNS administrator's grant.
fn linked_pairing(mode: &str, enrolled: bool) -> Result<bool> {
    match mode {
        "link" if !enrolled => Ok(true),
        "relink" if enrolled => Ok(true),
        "enroll" if !enrolled => Ok(false),
        "repair" => Ok(false),
        _ => anyhow::bail!("配对状态已改变，请确认当前证书身份后重试"),
    }
}

fn compatible_inventory(sites: &[Site], status: u16) -> Option<Vec<Site>> {
    if !matches!(status, 400 | 409 | 422) {
        return None;
    }
    let mut changed = false;
    let mut compatible = sites.to_vec();
    for site in &mut compatible {
        if matches!(
            site.local_issue,
            Some(LocalIssue::PanelSslDrift | LocalIssue::LegacyHttpsMigration)
        ) {
            site.local_issue = Some(LocalIssue::ValidationFailed);
            changed = true;
        }
    }
    changed.then_some(compatible)
}

fn sync_outcome(errors: usize, blocked: usize) -> Result<ExitCode> {
    ensure!(errors == 0, "{errors} certificate tasks incomplete");
    if blocked > 0 {
        eprintln!("本轮同步部分完成：仍有 {blocked} 个授权站点被本机校验阻止，未对其执行部署。");
        return Ok(ExitCode::from(78));
    }
    Ok(ExitCode::SUCCESS)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<ExitCode> {
    let path = Path::new(CFG);
    let http = http_client()?;
    let mut args = std::env::args().skip(1);
    let mode = args.next().context("expected sync, enroll or repair")?;
    if mode == "associate" {
        let mut cfg: Config = read_json(path)?;
        cfg.url = origin(&cfg.url, false)?;
        let discovered = origin(&args.next().context("HTTPS origin")?, false)?;
        ensure!(
            cfg.url == discovered && !cfg.credential.is_empty(),
            "发现的 DNS 与原证书身份不一致，已取消关联"
        );
        let mut proof = String::new();
        std::io::stdin().read_line(&mut proof)?;
        let ack: Ack = wait_approval(&Client { http, cfg }, proof.trim()).await?;
        ensure!(ack.accepted, "DNS 未接受关联");
        return Ok(ExitCode::SUCCESS);
    }
    if mode != "sync" {
        let linked = linked_pairing(&mode, path.try_exists()?)?;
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
        let g: Grant = if linked {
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
        write_json(path, &c.cfg)?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut cfg: Config = read_json(path)?;
    cfg.url = origin(&cfg.url, false)?;
    let c = Client { http, cfg };
    let Reply::Sites { sites } = local(Request::List)? else {
        anyhow::bail!(
            "site policy unavailable：本机站点策略不可用，请执行 sudo lanqin-node cert list 核对授权、配置和权限"
        )
    };
    let blocked = sites.iter().filter(|s| s.local_issue.is_some()).count();
    let legacy = sites
        .iter()
        .filter(|s| s.local_issue == Some(LocalIssue::LegacyHttpsMigration))
        .count();
    if legacy > 0 {
        eprintln!(
            "{legacy} 个站点仍使用历史 lanqin-https.inc，请执行 sudo lanqin-node cert migrate 预览或运行 sudo lanqin-node cert auto"
        );
    }
    if blocked > 0 {
        eprintln!(
            "{blocked} 个站点本机校验异常，请执行 sudo lanqin-node cert list 核对；其余站点继续同步"
        );
    }
    let mut response = c.request("sync", Some(json!({"sites":sites}))).await?;
    // Older controllers reject the new diagnostic before committing inventory.
    // Preserve every ID and the blocked status on a single compatibility retry.
    if let Some(compatible) = compatible_inventory(&sites, response.status().as_u16()) {
        response = c.request("sync", Some(json!({"sites":compatible}))).await?;
    }
    // Older controllers reject this report. Never resend a truncated inventory.
    if blocked > 0 && matches!(response.status().as_u16(), 400 | 409 | 422) {
        anyhow::bail!("主控拒绝异常站点清单，请升级 DNS 主控并核对本机授权；未省略异常站点")
    }
    // Only an explicit 401 on the authenticated inventory request is a
    // reason to offer re-pairing. Never infer that from a generic failure.
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        eprintln!("DNS 同步返回 HTTP 401，请核对节点授权和反代 Authorization 转发。");
        return Ok(ExitCode::from(77));
    }
    let schedule: Schedule = Client::decode(response).await?;
    let mut seen = std::collections::HashSet::new();
    ensure!(schedule.tasks.len() <= sites.len(), "invalid schedule");
    let mut errors = 0;
    let mut pending = Vec::new();
    for task in schedule.tasks {
        if !seen.insert(task.site.clone()) {
            errors += 1;
            continue;
        }
        match c.task(task, &sites).await {
            Ok(Some(order)) => pending.push(order),
            Ok(None) => (),
            Err(err) => {
                eprintln!("证书任务未完成：{err}");
                errors += 1;
            }
        }
    }
    errors += c.follow(pending).await;
    sync_outcome(errors, blocked)
}
// A pending approval is not a credential. Never retry a failed grant or send
// the local proof to the Hub, a mirror, or a redirected endpoint.
async fn wait_approval<T: DeserializeOwned>(c: &Client, proof: &str) -> Result<T> {
    ensure!(ssh_tg_common::hex_id(proof), "请求无效");
    let start = tokio::time::Instant::now();
    let op = if c.cfg.credential.is_empty() {
        "link"
    } else {
        "associate"
    };
    while start.elapsed().as_secs() < 600 {
        let mut r = c
            .request("enroll", Some(json!({"code":format!("{op}.{proof}")})))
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
fn follow_requires_a_ready_nonempty_bounded_chain() {
    for (state, size, ok) in [
        ("queued", 1, false),
        ("issuing", 1, false),
        ("failed", 1, false),
        ("ready", 0, false),
        ("ready", 65536, true),
        ("ready", 65537, false),
    ] {
        let order = Order {
            state: state.into(),
            chain: "x".repeat(size),
        };
        assert_eq!(order.installable(), ok);
    }
}

#[tokio::test]
async fn follow_only_active_production_orders() -> Result<()> {
    let client = Client {
        http: http_client()?,
        cfg: Config {
            url: String::new(),
            credential: String::new(),
        },
    };
    let sites = [Site {
        id: "site".into(),
        names: vec!["example.test".into()],
        expires: 0,
        fingerprint: String::new(),
        first_issue: true,
        local_issue: None,
    }];
    let mut task = Task {
        site: "site".into(),
        order: "A".repeat(26),
        state: "queued".into(),
        days: 20,
        stage: false,
    };
    for state in ["queued", "issuing", "failed"] {
        task.state = state.into();
        for stage in [true, false] {
            task.stage = stage;
            let pending = client.task(task.clone(), &sites).await?;
            assert_eq!(pending.is_some(), !stage && state != "failed");
        }
    }
    task.state = "issuing".into();
    let mut blocked = sites.clone();
    blocked[0].local_issue = Some(ssh_tg_common::cert::LocalIssue::ConfigMissing);
    assert!(client.task(task.clone(), &blocked).await.is_err());
    task.site = "not-authorized".into();
    assert!(client.task(task, &sites).await.is_err());
    Ok(())
}

#[test]
fn two_legacy_sites_do_not_disappear_or_turn_a_partial_sync_green() {
    let sites: Vec<_> = (0..3)
        .map(|i| Site {
            id: format!("site{i}"),
            names: vec![format!("site{i}.test")],
            fingerprint: String::new(),
            expires: 0,
            first_issue: false,
            local_issue: (i != 1).then_some(LocalIssue::LegacyHttpsMigration),
        })
        .collect();
    assert_eq!(json!(sites)[0]["local_issue"], "legacy_https_migration");
    for status in [400, 409, 422] {
        let legacy = compatible_inventory(&sites, status).unwrap();
        assert_eq!(legacy.len(), 3);
        assert_eq!(legacy[1].id, "site1");
        assert_eq!(legacy[1].local_issue, None);
        assert_eq!(legacy[0].local_issue, Some(LocalIssue::ValidationFailed));
        assert_eq!(legacy[2].local_issue, Some(LocalIssue::ValidationFailed));
    }
    assert!(compatible_inventory(&sites, 401).is_none());
    assert_eq!(sync_outcome(0, 2).unwrap(), ExitCode::from(78));
    assert_eq!(sync_outcome(0, 0).unwrap(), ExitCode::SUCCESS);
    assert!(sync_outcome(1, 2).is_err());
}

#[test]
fn nginx_errors_preserve_transaction_state_and_do_not_accept_free_text() {
    for (rolled_back, state) in [
        (None, "preflight_failed"),
        (Some(true), "rolled_back"),
        (Some(false), "rollback_failed"),
    ] {
        let reply = Reply::NginxFailed {
            issue: NginxIssue::DnsResolutionFailed,
            rolled_back,
        };
        assert_eq!(deployment_result(Some(&reply)), (state, ""));
        let detail = nginx_detail(Some(&reply)).unwrap();
        assert_eq!(detail["error_code"], "nginx_dns_resolution_failed");
        assert_eq!(detail.as_object().unwrap().len(), 4);
        if rolled_back.is_none() {
            assert_eq!(detail["stage"], "nginx_preflight");
        }
    }
    assert!(serde_json::from_str::<Reply>(r#"{"result":"nginx_failed","issue":"dns_resolution_failed","rolled_back":null,"stderr":"secret"}"#).is_err());
    let failed = Reply::NginxFailed {
        issue: NginxIssue::ReloadFailed,
        rolled_back: Some(true),
    };
    assert_eq!(
        nginx_detail(Some(&failed)).unwrap()["stage"],
        "nginx_reload"
    );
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

#[tokio::test]
async fn schema_rejection_retries_only_the_legacy_result() -> Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    let server = std::net::TcpListener::bind("127.0.0.1:0")?;
    let client = Client {
        http: reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()?,
        cfg: Config {
            url: format!("http://{}", server.local_addr()?),
            credential: String::new(),
        },
    };
    let handler = std::thread::spawn(move || -> Result<()> {
        for status in ["422 Unprocessable Entity", "200 OK"] {
            let (mut socket, _) = server.accept()?;
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut reader = BufReader::new(&socket);
            let mut length = 0;
            for line in reader.by_ref().lines() {
                let line = line?;
                if line.is_empty() {
                    break;
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                    length = n.parse()?;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body)?;
            let body: Value = serde_json::from_slice(&body)?;
            assert_eq!(body["state"], "preflight_failed");
            assert_eq!(body.get("error").is_some(), status.starts_with("422"));
            let ack = r#"{"accepted":true}"#;
            write!(
                socket,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{ack}",
                ack.len()
            )?;
        }
        Ok(())
    });
    let task = Task {
        site: "a".into(),
        order: "b".repeat(18),
        state: "ready".into(),
        stage: false,
        days: 20,
    };
    let reply = Reply::NginxFailed {
        issue: NginxIssue::DnsResolutionFailed,
        rolled_back: None,
    };
    client
        .report(&task, "preflight_failed", "", Some(&reply))
        .await?;
    handler.join().unwrap()
}

#[test]
fn order_is_one_segment() {
    assert!(!valid_order("../orders/1234567890"));
    assert!(valid_order("ABCDEFGHIJKLMNOPQRSTUVWXYZ"));
}

#[test]
fn replacement_requires_an_explicit_mode() {
    assert!(linked_pairing("link", false).unwrap());
    assert!(linked_pairing("relink", true).unwrap());
    assert!(linked_pairing("link", true).is_err());
    assert!(linked_pairing("relink", false).is_err());
    assert!(linked_pairing("enroll", true).is_err());
    assert!(!linked_pairing("enroll", false).unwrap());
    assert!(!linked_pairing("repair", true).unwrap());
    assert!(linked_pairing("other", false).is_err());
}
