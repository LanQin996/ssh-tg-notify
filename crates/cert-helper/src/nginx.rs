//! Conservative first-issuance adapter for a single public HTTP vhost.
use anyhow::{Result, ensure};
use std::net::IpAddr;

pub const CERT: &str = "/www/server/panel/vhost/cert";
pub const STUB: &str = "# LanQin: waiting for the first certificate\n";
pub const SNIPPET: &str = "lanqin-https.inc";

pub struct HttpSite {
    pub names: Vec<String>,
    pub host: String,
    pub prepared: String,
}

pub fn snippet(host: &str) -> String {
    format!(
        "listen 443 ssl;\nssl_certificate {CERT}/{host}/fullchain.pem;\nssl_certificate_key {CERT}/{host}/privkey.pem;\n"
    )
}

fn directive(line: &str) -> &str {
    line.split('#').next().unwrap_or_default().trim()
}

pub fn has_tls(text: &str) -> bool {
    text.lines().any(|line| {
        matches!(
            directive(line).split_whitespace().next(),
            Some("ssl_certificate" | "ssl_certificate_key")
        )
    })
}

// Hide only known panel fragments, never a real vhost sharing their filename.
pub fn auxiliary(name: &str, text: &str) -> bool {
    matches!(
        name,
        "0.default.conf"
            | "0.site_total_log_format.conf"
            | "0.websocket.conf"
            | "waf2monitor_data.conf"
            | "0.fastcgi_cache.conf"
            | "phpfpm_status.conf"
    ) && !has_tls(text)
        && !text.lines().any(|line| {
            let mut fields = directive(line).trim_end_matches(';').split_whitespace();
            fields.next() == Some("server_name")
                && fields.any(|s| !matches!(s, "_" | "localhost" | "127.0.0.1" | "::1"))
        })
}

pub fn reverse_proxy(text: &str) -> bool {
    text.lines()
        .any(|line| directive(line).split_whitespace().next() == Some("proxy_pass"))
}

fn dns_name(name: &str) -> bool {
    name.contains('.')
        && name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// Never derive names or paths from upstream URLs or document roots.
pub fn http(text: &str) -> Result<HttpSite> {
    let mut depth = 0usize;
    let mut opened = false;
    let mut pending = false;
    let mut listen = false;
    let mut offset = 0;
    let mut at = 0;
    let mut names = vec![];
    let mut managed = None;
    for raw in text.split_inclusive('\n') {
        offset += raw.len();
        let line = directive(raw);
        if line.is_empty() {
            continue;
        }
        if depth == 0 {
            ensure!(!opened, "仅支持单个 server 块");
            if line == "server" && !pending {
                pending = true;
                continue;
            }
            ensure!(
                (pending && line == "{")
                    || (!pending && line.strip_prefix("server").is_some_and(|v| v.trim() == "{")),
                "需要独立的 server 块"
            );
            opened = true;
            depth = 1;
            continue;
        }
        if line == "}" {
            depth -= 1;
            continue;
        }
        let key = line.split_whitespace().next().unwrap_or_default();
        ensure!(
            !matches!(
                key,
                "ssl_certificate" | "ssl_certificate_key" | "ssl" | "server"
            ),
            "已有 SSL 配置或多个 server"
        );
        if matches!(key, "listen" | "server_name") {
            ensure!(
                depth == 1 && line.ends_with(';') && line.matches(';').count() == 1,
                "listen 和 server_name 需要独立成行"
            );
            let args = line[key.len()..line.len() - 1].trim();
            if key == "listen" {
                ensure!(
                    !listen && matches!(args, "80" | "0.0.0.0:80" | "*:80"),
                    "仅支持单独监听公共 80 端口的 HTTP 站点，请核对 listen"
                );
                listen = true;
            } else {
                ensure!(at == 0, "存在多个 server_name");
                names = args
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect();
                ensure!(
                    (1..=25).contains(&names.len()) && names.iter().all(|n| dns_name(n)),
                    "需要 1–25 个明确域名，不接受变量、IP 或通配符"
                );
                at = offset;
            }
        }
        if line.contains(SNIPPET) {
            ensure!(
                depth == 1 && managed.is_none(),
                "首签 include 重复或位置异常"
            );
            managed = Some(line);
        }
        if line.ends_with('{') {
            depth += 1;
        }
    }
    ensure!(
        opened && depth == 0 && listen && at != 0,
        "需要完整的 HTTP server、listen 80 和 server_name"
    );
    let host = names[0].clone();
    names.sort();
    ensure!(names.windows(2).all(|p| p[0] != p[1]), "重复域名");
    let include = format!("include {CERT}/{host}/{SNIPPET};");
    let mut prepared = text.to_owned();
    if let Some(existing) = managed {
        ensure!(existing == include, "首签 include 路径不匹配");
    } else {
        prepared.insert_str(at, &format!("    {include}\n"));
    }
    Ok(HttpSite {
        host,
        names,
        prepared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "server\n{\n listen 80;\n server_name dns.example.test;\n #ssl_certificate ignored;\n root /custom/path;\n location / {\n proxy_pass https://127.0.0.1:8443;\n }\n}\n";

    #[test]
    fn suppress_only_known_non_site_configs() {
        assert!(auxiliary("0.default.conf", "server_name _; # default"));
        assert!(auxiliary("phpfpm_status.conf", "server_name 127.0.0.1;"));
        for name in [
            "0.site_total_log_format.conf",
            "0.websocket.conf",
            "waf2monitor_data.conf",
            "0.fastcgi_cache.conf",
        ] {
            assert!(auxiliary(name, "# server_name ignored.example;"));
            assert!(!auxiliary(name, PROXY));
        }
        assert!(!auxiliary("0.default.conf", "server_name _ example.test;"));
        assert!(!auxiliary("0.default.conf", "ssl_certificate /existing;"));
        assert!(!auxiliary("0.example.test.conf", "server_name _;"));
        assert!(reverse_proxy(PROXY));
        assert!(!reverse_proxy("# proxy_pass http://localhost;"));
    }

    #[test]
    fn https_upstream_is_not_frontend_tls() {
        assert!(!has_tls(PROXY));
        let site = http(PROXY).unwrap();
        assert_eq!(site.names, ["dns.example.test"]);
        assert!(site.prepared.contains("proxy_pass https://127.0.0.1:8443;"));
        assert_eq!(site.prepared.matches(SNIPPET).count(), 1);
        assert_eq!(http(&site.prepared).unwrap().prepared, site.prepared);
        assert!(!STUB.contains("listen"));
        assert!(has_tls(&snippet(&site.host)));
    }

    #[test]
    fn first_name_controls_path_not_document_root_or_san_sorting() {
        let input = PROXY
            .replace("dns.example.test", "www.example.test api.example.test")
            .replace("/custom/path", "/www/dk_project/wwwroot/another.test");
        let site = http(&input).unwrap();
        assert_eq!(site.names, ["api.example.test", "www.example.test"]);
        let inc = format!("    include {CERT}/www.example.test/{SNIPPET};\n");
        assert_eq!(site.prepared.replace(&inc, ""), input);
        let tls = snippet(&site.host);
        assert!(tls.contains("listen 443 ssl;"));
        assert!(!tls.contains("proxy_pass"));
        assert!(tls.contains("/www.example.test/privkey.pem;"));
    }

    #[test]
    fn refuse_uncertain_targets() {
        for bad in [
            "_",
            "localhost",
            "127.0.0.1",
            "*.test",
            "a.test/../a",
            "a.test; return 200",
            "a.test a.TEST",
        ] {
            assert!(http(&PROXY.replace("dns.example.test", bad)).is_err());
        }
        for bad in [
            "listen 443 ssl;",
            "listen 127.0.0.1:80;",
            "listen 80;\nssl_certificate /old;",
            "listen 80;\ninclude /tmp/lanqin-https.inc;",
        ] {
            assert!(http(&PROXY.replace("listen 80;", bad)).is_err());
        }
        assert!(http(&PROXY.repeat(2)).is_err());
    }
}
