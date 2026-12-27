//! Conservative first-issuance adapter for a single public HTTP vhost.
use anyhow::{Context, Result, ensure};
use ssh_tg_common::sha256;
use std::net::IpAddr;

pub mod panel;
mod tuning;
#[cfg(target_os = "linux")]
pub use tuning::{native_delta, native_hash};

pub const CERT: &str = "/www/server/panel/vhost/cert";
pub const STUB: &str = "# LanQin: waiting for the first certificate\n";
pub const SNIPPET: &str = "lanqin-https.inc";
pub const EXTENSIONS: &str = "/www/server/panel/vhost/nginx/extension";

pub struct HttpSite {
    pub names: Vec<String>,
    pub host: String,
    pub prepared: String,
    extension: Option<std::ops::Range<usize>>,
}

impl HttpSite {
    // BaoTa may add the statistics include after enrollment. Only subtract
    // one complete server-level line; every other byte stays pinned.
    pub fn stats_delta(&self, expected: &str) -> bool {
        let Some(range) = &self.extension else {
            return false;
        };
        let include = format!("include {EXTENSIONS}/{}/*.conf;", self.host);
        if self.prepared[range.clone()].trim_ascii() != include {
            return false;
        }
        let mut original = self.prepared.clone();
        original.replace_range(range.clone(), "");
        sha256(original) == expected
    }

    // Some(false): the pinned bytes, optionally with our exact inert marker.
    // Some(true): also validate the contents of the newly included stats directory.
    pub fn binding_delta(&self, expected: &str) -> Option<bool> {
        if sha256(&self.prepared) == expected {
            return Some(false);
        }
        if self.stats_delta(expected) {
            return Some(true);
        }
        let at = include_end(&self.prepared, &self.host)?;
        let marker = panel_marker(&self.host);
        if !self.prepared[at..].starts_with(&marker) {
            return None;
        }
        let mut original = self.prepared.clone();
        original.replace_range(at..at + marker.len(), "");
        if sha256(&original) == expected {
            return Some(false);
        }
        http(&original).ok()?.stats_delta(expected).then_some(true)
    }
}

pub fn site_total_log(text: &str) -> bool {
    let mut parts = text.split_ascii_whitespace();
    parts.next() == Some("access_log")
        && parts
            .next()
            .and_then(|s| s.strip_prefix("syslog:server=unix:/tmp/site_total.sock,nohostname,tag="))
            .and_then(|s| s.strip_suffix("__access"))
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        && parts.next() == Some("site_total;")
        && parts.next().is_none()
}

pub fn snippet(host: &str) -> String {
    format!(
        "listen 443 ssl;\nssl_certificate {CERT}/{host}/fullchain.pem;\nssl_certificate_key {CERT}/{host}/privkey.pem;\n"
    )
}

pub fn panel_marker(host: &str) -> String {
    format!(
        "    # LanQin managed SSL compatibility marker\n    # ssl_certificate {CERT}/{host}/fullchain.pem;\n    # ssl_certificate_key {CERT}/{host}/privkey.pem;\n"
    )
}

fn include_end(text: &str, host: &str) -> Option<usize> {
    let include = format!("include {CERT}/{host}/{SNIPPET};");
    let mut end = 0;
    for line in text.split_inclusive('\n') {
        end += line.len();
        if directive(line) == include {
            return Some(end);
        }
    }
    None
}

pub fn add_panel_marker(text: &str, host: &str) -> Result<String> {
    let at = include_end(text, host).context("缺少已授权的 HTTPS include")?;
    let marker = panel_marker(host);
    if text[at..].starts_with(&marker) {
        return Ok(text.to_owned());
    }
    let mut prepared = text.to_owned();
    prepared.insert_str(at, &marker);
    Ok(prepared)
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

pub(crate) fn dns_name(name: &str) -> bool {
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
    let mut listen6 = false;
    let mut underscores = false;
    let mut offset = 0;
    let mut at = 0;
    let mut names = vec![];
    let mut managed = None;
    let mut extensions = vec![];
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        offset += raw.len();
        let line = directive(raw);
        if line.is_empty() {
            continue;
        }
        if depth == 0 {
            ensure!(!opened, "仅支持单个 server 块");
            // This BaoTa http-level option stays in the pinned configuration;
            // accepting its syntax does not authorize a later value change.
            if !pending
                && !underscores
                && matches!(
                    line,
                    "underscores_in_headers on;" | "underscores_in_headers off;"
                )
            {
                underscores = true;
                continue;
            }
            // BaoTa puts cache zones before the vhost. Keep their bytes in
            // the original buffer so the include offset and grant hash agree.
            if !pending && line.split_whitespace().next() == Some("proxy_cache_path") {
                ensure!(
                    line.strip_suffix(';').is_some_and(|body| {
                        body.split_whitespace().nth(1).is_some()
                            && !body.contains([';', '{', '}', '\\'])
                            && body.matches('"').count() % 2 == 0
                            && body.matches('\'').count() % 2 == 0
                    }),
                    "第 {} 行：proxy_cache_path 需要独立成行并以分号结束",
                    index + 1
                );
                continue;
            }
            if line == "server" && !pending {
                pending = true;
                continue;
            }
            ensure!(
                (pending && line == "{")
                    || (!pending && line.strip_prefix("server").is_some_and(|v| v.trim() == "{")),
                "第 {} 行：需要独立的 server 块，前面仅支持单行 proxy_cache_path 或 underscores_in_headers",
                index + 1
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
        if key == "include" && line.contains(EXTENSIONS) {
            extensions.push((depth, offset - raw.len()..offset));
        }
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
                if !listen6 && args == "[::]:80" {
                    listen6 = true;
                    continue;
                }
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
    let extension = match extensions.as_slice() {
        [(1, range)] if managed.is_some() => Some(range.clone()),
        _ => None,
    };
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
        extension,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROXY: &str = "server\n{\n listen 80;\n server_name dns.example.test;\n #ssl_certificate ignored;\n root /custom/path;\n location / {\n proxy_pass https://127.0.0.1:8443;\n }\n}\n";

    #[test]
    fn only_one_same_site_statistics_include_can_be_added() {
        let original = http(PROXY).unwrap().prepared;
        let hash = sha256(&original);
        let inc = format!("    include {EXTENSIONS}/dns.example.test/*.conf;\n");
        let updated = original.replace(" location /", &format!("{inc} location /"));
        assert!(http(&updated).unwrap().stats_delta(&hash));
        assert!(!http(&original).unwrap().stats_delta(&hash));
        for bad in [
            updated.replace("/dns.example.test/*", "/else.test/*"),
            updated.replace("*.conf;", "*.conf; return 404;"),
            updated.replace("*.conf;", "site_total.conf;"),
            updated.replace(&inc, &inc.repeat(2)),
            updated.replace("/custom/path", "/other"),
            updated.replace("127.0.0.1:8443", "127.0.0.1:8444"),
            updated.replace("server_name dns", "server_name other"),
            original.replace(" proxy_pass", &format!("{inc} proxy_pass")),
        ] {
            assert!(!http(&bad).is_ok_and(|site| site.stats_delta(&hash)));
        }
    }

    #[test]
    fn statistics_extension_only_accepts_the_panel_log() {
        let log = "access_log syslog:server=unix:/tmp/site_total.sock,nohostname,tag=1000001__access site_total;\n";
        assert!(site_total_log(log));
        assert!(site_total_log(&log.replace("1000001", "42")));
        for bad in [
            log.replace("1000001", ""),
            log.replace("1000001", "$host"),
            log.replace("site_total.sock", "other.sock"),
            log.replace("site_total;", "combined;"),
            format!("{log}include /other.conf;"),
            log.repeat(2),
        ] {
            assert!(!site_total_log(&bad));
        }
    }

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
    fn baota_cache_before_http_reverse_proxy() {
        for host in ["s3.example.test", "oss.example.test"] {
            let input = format!(
                "proxy_cache_path /cache/{host} levels=1:2 keys_zone=cache:10m inactive=60m; # panel\n\
                 server {{\n\
                 listen 80;\n\
                 server_name {host};\n\
                 root /custom/{host};\n\
                 include /panel/extension/{host}/*.conf;\n\
                 include /panel/rewrite/{host}.conf;\n\
                 location / {{\n proxy_pass https://127.0.0.1:8443;\n proxy_set_header Host $host;\n }}\n\
                 location /health\n {{\n return 200;\n }}\n\
                 location /private {{\n return 403;\n }}\n\
                 location /status {{\n allow 127.0.0.1;\n }}\n\
                 if ($request_method = OPTIONS) {{\n return 204;\n }}\n\
                 access_log /logs/{host}.log;\n error_log /logs/{host}.error.log;\n}}\n"
            );
            assert!(!has_tls(&input));
            let site = http(&input).unwrap();
            assert_eq!(site.host, host);
            assert_eq!(site.names, [host]);
            let expected = input.replace(
                &format!("server_name {host};\n"),
                &format!("server_name {host};\n    include {CERT}/{host}/{SNIPPET};\n"),
            );
            assert_eq!(site.prepared, expected);
            assert_eq!(http(&expected).unwrap().prepared, expected);
        }
    }

    #[test]
    fn cache_prefix_must_not_hide_another_directive_or_server() {
        let cache = "proxy_cache_path /cache keys_zone=zone:10m;";
        let ok = format!(
            "# cache\n{cache}\nproxy_cache_path /other keys_zone=other:10m; # second zone\n{PROXY}"
        );
        assert!(
            http(&ok)
                .unwrap()
                .prepared
                .starts_with(&ok[..ok.find("server_name").unwrap()])
        );
        for bad in [
            "proxy_cache_path /cache keys_zone=a:10m",
            "proxy_cache_path /cache; include /other.conf;",
            "proxy_cache_path /cache { } ;",
            "proxy_cache_path /cache\\;",
            "proxy_cache_path \"/cache;",
            "proxy_cache_path_extra /cache;",
            "include /other.conf;",
        ] {
            assert!(http(&format!("{bad}\n{PROXY}")).is_err());
        }
        assert!(http(&format!("{cache}\n{PROXY}{PROXY}")).is_err());
        assert!(http(&format!("{PROXY}{cache}\n")).is_err());
        assert!(http(&PROXY.replace("server\n{", &format!("server\n{cache}\n{{"))).is_err());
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
