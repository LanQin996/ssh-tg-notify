//! Convert only the standard BaoTa HTTP template, never an arbitrary TLS vhost.
use super::{CERT, SNIPPET, http, panel_marker};
use anyhow::{Context, Result, bail, ensure};

mod regenerated;
#[cfg(target_os = "linux")]
pub use regenerated::TemplatePin;

pub fn render(text: &str, host: &str, ipv6: bool) -> Result<String> {
    process(text, host, ipv6, false)
}

// Unlike first issuance, a migration may not synthesize a missing include
// or accept the inactive placeholder as evidence of an existing HTTPS site.
pub fn render_legacy(
    text: &str,
    site: &super::HttpSite,
    include: &[u8],
    ipv6: bool,
) -> Result<String> {
    ensure!(site.prepared == text, "历史 HTTPS 引用缺失，不自动迁移");
    ensure!(
        include == super::snippet(&site.host).as_bytes(),
        "历史 HTTPS 引用不是原有托管内容"
    );
    render(text, &site.host, ipv6)
}

pub fn active(text: &str, host: &str, ipv6: bool) -> bool {
    process(text, host, ipv6, true).is_ok()
}

// One complete directive or block delimiter per line. A quoted header value
// can contain ';', '#' and braces; none of those may hide a second directive.
fn statement(line: &str) -> Option<&str> {
    let mut bytes = line.bytes().enumerate().peekable();
    let mut quote = None;
    let mut boundary = true;
    while let Some((i, c)) = bytes.next() {
        if c == b'\\' {
            bytes.next()?;
            boundary = false;
        } else if let Some(q) = quote {
            if c == q {
                quote = None;
            }
        } else {
            match c {
                b'#' if boundary => {
                    let prefix = line[..i].trim_end_matches([' ', '\t']);
                    return (!prefix.ends_with([';', '{', '}'])).then_some(prefix);
                }
                b'\'' | b'"' if boundary => quote = Some(c),
                b'$' if matches!(bytes.peek(), Some((_, b'{'))) => {
                    bytes.next();
                }
                b';' | b'{' | b'}' if c != b'}' || boundary => {
                    let rest = line[i + 1..].trim_start_matches([' ', '\t']);
                    return (rest.is_empty() || rest.starts_with('#')).then_some(&line[..=i]);
                }
                _ => {}
            }
            boundary = matches!(c, b' ' | b'\t');
        }
    }
    (quote.is_none() && !line.ends_with([';', '{', '}'])).then_some(line)
}

#[derive(Default)]
struct Syntax {
    depth: usize,
    pending: bool,
}

impl Syntax {
    // Allow a split block header, but never treat the continuation of a
    // directive or quoted value as a new listener, marker or certificate.
    fn scan<'a>(&mut self, line: &'a str) -> Option<&'a str> {
        let code = statement(line)?;
        if code.is_empty() {
            return Some("");
        }
        if self.pending {
            if code != "{" {
                return None;
            }
            self.pending = false;
            self.depth += 1;
        } else if code == "}" {
            self.depth = self.depth.checked_sub(1)?;
        } else if let Some(body) = code.strip_suffix(';') {
            let name = body.split([' ', '\t']).next()?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return None;
            }
            return Some(body);
        } else {
            let name = code.split([' ', '\t', '{']).next()?;
            match name {
                "server" if self.depth == 0 => {}
                "location" | "if" | "limit_except" if self.depth > 0 => {}
                _ => return None,
            }
            self.pending = !code.ends_with('{');
            if !self.pending {
                self.depth += 1;
            }
        }
        Some("")
    }
}

#[derive(PartialEq)]
enum Region {
    Before,
    Start,
    After404,
    Done,
}

fn process(text: &str, host: &str, ipv6: bool, native: bool) -> Result<String> {
    let marker = panel_marker(host);
    let include = format!("include {CERT}/{host}/{SNIPPET};");
    let chain = format!("{CERT}/{host}/fullchain.pem");
    let key = format!("{CERT}/{host}/privkey.pem");
    let mut region = Region::Before;
    let mut syntax = Syntax::default();
    let mut marker_end = 0;
    let mut include_end = None;
    let mut ssl = [false; 2];
    let mut quic = [false; 2];
    let mut cert = false;
    let mut private_key = false;
    // In verification mode build the HTTP projection, otherwise the TLS site.
    let mut out = String::with_capacity(text.len());
    let mut offset = 0;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        if start < marker_end {
            continue;
        }
        let line = raw.trim_end_matches(['\r', '\n']).trim_matches([' ', '\t']);
        ensure!(!line.contains(['\0', '\r']), "站点配置包含异常控制字符");
        let eol = if raw.ends_with("\r\n") { "\r\n" } else { "\n" };
        let server = syntax.depth == 1 && !syntax.pending;
        let body = syntax
            .scan(line)
            .with_context(|| format!("第 {} 行：需要独立的指令或块头", index + 1))?;
        let mut words = body.split([' ', '\t']).filter(|s| !s.is_empty());
        let name = words.next().unwrap_or_default();

        if line.starts_with("#SSL-START") {
            ensure!(
                server
                    && region == Region::Before
                    && line.split_ascii_whitespace().next() == Some("#SSL-START"),
                "SSL-START 重复或位置异常"
            );
            region = Region::Start;
        } else if line == "#error_page 404/404.html;" {
            ensure!(
                server && region == Region::Start,
                "SSL 区域的 404 注释重复或位置异常"
            );
            region = Region::After404;
        } else if line.starts_with("#SSL-END") {
            ensure!(
                server && region == Region::After404 && line == "#SSL-END",
                "SSL-END 重复或位置异常"
            );
            region = Region::Done;
            if !native {
                out.push_str(&format!(
                    "    ssl_certificate    {chain};{eol}    ssl_certificate_key    {key};{eol}"
                ));
            }
        } else if line.starts_with("# LanQin managed SSL compatibility marker") {
            let rest = text[start..]
                .strip_prefix(&marker)
                .context("SSL 兼容标记不匹配")?;
            let before_end = region == Region::After404
                && rest.lines().next().is_some_and(|s| s.trim() == "#SSL-END");
            ensure!(
                !native && server && marker_end == 0 && (include_end == Some(start) || before_end),
                "SSL 兼容标记重复或位置异常"
            );
            marker_end = start + marker.len();
            continue;
        }

        // Only remove a whole managed line, never an adjacent comment.
        if body.contains(SNIPPET) {
            ensure!(
                !native && server && include_end.is_none() && line == include,
                "首签 include 重复、位置或路径异常"
            );
            include_end = Some(offset);
            continue;
        }
        if !native && matches!(region, Region::Start | Region::After404) {
            ensure!(
                line.is_empty() || line.starts_with('#'),
                "SSL 区域包含其他业务配置"
            );
        }
        if name == "server_name" {
            ensure!(server && !body.contains('#'), "server_name 位置或格式异常");
        }
        if name == "listen" {
            ensure!(server, "listen 必须在 server 层");
            let args: Vec<_> = words.collect();
            match args.as_slice() {
                ["80" | "*:80" | "0.0.0.0:80"] if !native => {
                    out.push_str(raw);
                    out.push_str(&format!("    listen 443 ssl;{eol}"));
                    if ipv6 {
                        out.push_str(&format!("    listen [::]:443 ssl;{eol}"));
                    }
                    continue;
                }
                [addr @ ("443" | "[::]:443"), opts @ ..] if native => {
                    let family = usize::from(*addr == "[::]:443");
                    let seen = match opts {
                        ["ssl"] | ["ssl", "http2"] => &mut ssl[family],
                        ["quic"] | ["quic", "reuseport"] => &mut quic[family],
                        _ => bail!("无法确认 443 监听方式"),
                    };
                    ensure!(!*seen, "重复监听 443");
                    *seen = true;
                    continue;
                }
                ["80" | "*:80" | "0.0.0.0:80" | "[::]:80"] => {} // http() checks duplicates.
                _ => bail!("不支持的 listen 或监听冲突"),
            }
        } else if matches!(name, "ssl_certificate" | "ssl_certificate_key") {
            ensure!(
                native && server && region == Region::After404,
                "证书指令冲突或位置异常"
            );
            let (seen, expected) = if name == "ssl_certificate" {
                (&mut cert, &chain)
            } else {
                (&mut private_key, &key)
            };
            ensure!(
                !*seen && words.eq([expected.as_str()]),
                "证书路径不匹配或指令重复"
            );
            *seen = true;
            continue;
        }
        if name.starts_with("ssl_") || name == "http2" {
            ensure!(native && server, "已有 SSL 配置或位置异常");
            ensure!(
                name != "ssl_reject_handshake" || body == "ssl_reject_handshake off",
                "站点拒绝 TLS 握手"
            );
        }
        out.push_str(raw);
    }
    ensure!(
        !syntax.pending && syntax.depth == 0 && region == Region::Done,
        "缺少完整的宝塔 SSL 区域或 server 块"
    );
    // Validate the original HTTP input, or the native site minus precisely
    // the verified 443 listeners and certificate pair.
    ensure!(
        http(if native { &out } else { text })?.host == host,
        "站点主域名不匹配"
    );
    if native {
        ensure!(
            cert && private_key && ssl[0] && (!ipv6 || ssl[1]),
            "原生 TLS 配置不完整"
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "s3.example.test";
    const SITE: &str = r#"server
{
    listen 80; # keep HTTP
    server_name s3.example.test alias.example.test;
    #SSL-START SSL相关配置，请勿删除或修改下一行带注释的404规则
    #error_page 404/404.html;
    #SSL-END
    include /www/server/panel/vhost/nginx/extension/s3.example.test/*.conf;
    location ^~ /
    {
        add_header X-Test 'listen 443 ssl; # }';
        proxy_pass https://127.0.0.1:9443;
        proxy_ssl_verify on;
    }
}
"#;

    #[test]
    fn migrate_only_active_managed_includes_and_preserve_other_directives() {
        let http = http(SITE).unwrap();
        let snippet = super::super::snippet(HOST);
        let original = &http.prepared;
        let tls = render_legacy(original, &http, snippet.as_bytes(), false).unwrap();
        assert!(active(&tls, HOST, false));
        assert!(!tls.contains(SNIPPET));
        assert!(tls.contains("proxy_pass https://127.0.0.1:9443;"));
        assert!(tls.contains("proxy_ssl_verify on;"));
        assert!(render_legacy(SITE, &http, snippet.as_bytes(), false).is_err());
        assert!(render_legacy(&tls, &http, snippet.as_bytes(), false).is_err());
        for bad in [
            super::super::STUB.to_string(),
            format!("{snippet}return 403;\n"),
            super::super::snippet("other.example.test"),
        ] {
            assert!(render_legacy(original, &http, bad.as_bytes(), false).is_err());
        }
    }

    #[test]
    fn only_replace_our_include_and_exact_marker() {
        let managed = http(SITE).unwrap().prepared;
        let marked = super::super::add_panel_marker(&managed, HOST).unwrap();
        let moved = managed.replace(
            "    #SSL-END",
            &format!("{}    #SSL-END", panel_marker(HOST)),
        );
        let expected = SITE.replace("# keep HTTP", "# keep HTTP\n    listen 443 ssl;").replace(
            "    #SSL-END",
            "    ssl_certificate    /www/server/panel/vhost/cert/s3.example.test/fullchain.pem;\n    ssl_certificate_key    /www/server/panel/vhost/cert/s3.example.test/privkey.pem;\n    #SSL-END",
        );
        for input in [SITE, &managed, &marked, &moved] {
            assert!(!active(input, HOST, false));
            assert_eq!(render(input, HOST, false).unwrap(), expected);
        }
        assert!(active(&expected, HOST, false));
        assert!(!active(&expected, HOST, true));
        assert!(render(&expected, HOST, false).is_err());
        assert_eq!(
            render(&SITE.replace('\n', "\r\n"), HOST, false).unwrap(),
            expected.replace('\n', "\r\n")
        );
    }

    #[test]
    fn panel_proxy_preamble_and_dual_stack() {
        let prefix = "proxy_cache_path /www/wwwroot/s3/cache levels=1:2 keys_zone=s3:10m inactive=60m;\nunderscores_in_headers on;\n";
        let input = format!("{prefix}{SITE}")
            .replace("    server_name", "    listen [::]:80;\n    server_name");
        let result = render(&input, HOST, true).unwrap();
        assert!(result.starts_with(prefix));
        assert!(result.contains("listen 443 ssl;\n    listen [::]:443 ssl;\n    listen [::]:80;"));
        assert!(active(&result, HOST, true));
    }

    #[test]
    fn reject_conflicting_or_ambiguous_http() {
        let managed = http(SITE).unwrap().prepared;
        let marked = super::super::add_panel_marker(&managed, HOST).unwrap();
        assert!(render(SITE, "alias.example.test", false).is_err());
        for bad in [
            SITE.repeat(2),
            SITE.replace("#SSL-END", "#SSL-END\n    #SSL-END"),
            SITE.replace("#error_page", "#not_error_page"),
            SITE.replace("#SSL-START", "location /fake {\n    #SSL-START")
                .replace("#SSL-END", "#SSL-END\n    }"),
            SITE.replace("listen 80;", "listen 80; listen 443 ssl;"),
            SITE.replace("listen 80;", "listen 80;\n    listen 443 ssl;"),
            SITE.replace(
                "listen 80;",
                "listen 80;\n    listen [::]:80;\n    listen [::]:80;",
            ),
            SITE.replace("listen 80;", "set $x\n    listen 80;"),
            SITE.replace("listen 80;", "set $x 'start\n    listen 80;\n    end';"),
            SITE.replace("proxy_pass", "ssl_certificate /old;\n        proxy_pass"),
            SITE.replace(
                "proxy_pass",
                "return 200; ssl_certificate /old;\n        proxy_pass",
            ),
            managed.replace("/cert/s3.", "/cert/other."),
            managed.replace(".inc;", ".inc; return 200;"),
            marked.replace("privkey.pem", "other.pem"),
            marked.replace(".inc;", ".inc;\n    # intervening comment"),
        ] {
            assert!(render(&bad, HOST, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn regenerated_panel_requires_real_server_tls() {
        let tls = render(SITE, HOST, true)
            .unwrap()
            .replace(
                "    listen 443 ssl;",
                "    listen 443 ssl http2;\n    listen 443 quic;\n    http2 on;",
            )
            .replace("#SSL-END", "ssl_protocols TLSv1.2 TLSv1.3;\n    #SSL-END");
        assert!(active(&tls, HOST, true));
        assert!(!active(&tls, "alias.example.test", true));
        let chain = format!("ssl_certificate    {CERT}/{HOST}/fullchain.pem;");
        for bad in [
            tls.repeat(2),
            tls.replace("listen 443 ssl http2;", "#listen 443 ssl http2;"),
            tls.replace("listen [::]:443 ssl;", "listen [::]:443 quic;"),
            tls.replace("listen 443 quic;", "listen 443 ssl;"),
            tls.replace("/cert/s3.", "/cert/other."),
            tls.replace("privkey.pem;", "privkey.pem.bak;"),
            tls.replace("ssl_certificate_key", "# ssl_certificate_key"),
            tls.replace(&chain, &format!("{chain}\n    {chain}")),
            tls.replace(&chain, &format!("root /tmp; {chain}")),
            tls.replace(&chain, &format!("add_header X-Test\n    {chain}")),
            tls.replace(&chain, &format!("location /fake {{\n    {chain}\n    }}")),
            tls.replace(&chain, "")
                .replace("#SSL-END", &format!("#SSL-END\n    {chain}")),
            tls.replace(
                "#SSL-END",
                &format!("#SSL-END\n    include {CERT}/{HOST}/{SNIPPET};"),
            ),
        ] {
            assert!(!active(&bad, HOST, true), "{bad}");
        }
    }
}
