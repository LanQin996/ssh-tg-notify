//! A second, locally approved comparison for BaoTa's generated SSL block.
//! Never execute a JSON template or use live panel data as an authorization.
use super::super::tuning::{native_delta, native_hash};
use super::{CERT, Syntax, active};
use serde::{Deserialize, Serialize};
use ssh_tg_common::sha256;

// Fixed renderer additions seen on the panel. They are not a general
// allowlist: a partial group, other ports, extra arguments or a custom
// header must not disappear from the comparison.
const ALT: &str = r#"add_header Alt-Svc 'quic=":443"; h3=":443"; h3-29=":443"; h3-27=":443";h3-25=":443"; h3-T050=":443"; h3-Q050=":443";h3-Q049=":443";h3-Q048=":443"; h3-Q046=":443"; h3-Q043=":443"';"#;
const CIPHERS: &str = "ssl_ciphers EECDH+CHACHA20:EECDH+CHACHA20-draft:EECDH+AES128:RSA+AES128:EECDH+AES256:RSA+AES256:EECDH+3DES:RSA+3DES:!MD5;";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TemplatePin {
    policy: String,
    business: String,
    require_full: bool,
}

fn template(ssl_conf: &str, host: &str) -> Option<Vec<String>> {
    let expanded = ssl_conf.replace("{site_name}", host);
    let lines: Vec<_> = expanded
        .lines()
        .map(str::trim_ascii)
        .filter(|l| !l.is_empty())
        .collect();
    let [
        "#error_page 404/404.html;",
        cert,
        key,
        protocols,
        ciphers,
        "ssl_prefer_server_ciphers on;",
        "ssl_session_cache shared:SSL:10m;",
        "ssl_session_timeout 10m;",
        "add_header Strict-Transport-Security \"max-age=31536000\";",
        "error_page 497  https://$host$request_uri;",
    ] = lines.as_slice()
    else {
        return None;
    };
    if !matches!(
        *protocols,
        "ssl_protocols TLSv1.2 TLSv1.3;"
            | "ssl_protocols TLSv1.3;"
            | "ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;"
    ) || *ciphers != CIPHERS
        || !cert
            .split_ascii_whitespace()
            .eq(["ssl_certificate", &format!("{CERT}/{host}/fullchain.pem;")])
        || !key.split_ascii_whitespace().eq([
            "ssl_certificate_key",
            &format!("{CERT}/{host}/privkey.pem;"),
        ])
    {
        return None;
    }
    Some(lines[3..].iter().map(|s| s.to_string()).collect())
}

struct Projection {
    body: String,
    full: bool,
}

fn projection(text: &str, host: &str, v6: bool, policy: &[String]) -> Option<Projection> {
    // active checks block scope, exact live certificate paths, port 80,
    // duplicate directives, the SSL markers and all required TLS listeners.
    if !active(text, host, v6) {
        return None;
    }
    let mut out = String::new();
    let mut syntax = Syntax::default();
    let mut inside = false;
    let mut settings = Vec::new();
    let mut http2 = false;
    let mut http3 = false;
    let mut quic = [false; 2];
    for raw in text.split_inclusive('\n') {
        let line = raw.trim_ascii();
        let server = syntax.depth == 1 && !syntax.pending;
        let code = syntax.scan(line)?;
        if server {
            let tokens: Vec<_> = code.split_ascii_whitespace().collect();
            match tokens.as_slice() {
                ["listen", addr @ ("443" | "[::]:443"), kind, ..] => {
                    if *addr == "[::]:443" && !v6 {
                        return None;
                    }
                    if *kind == "quic" {
                        quic[usize::from(*addr == "[::]:443")] = true;
                    }
                    continue;
                }
                ["listen", "[::]:80"] if v6 => continue,
                ["http2", "on"] if !http2 => {
                    http2 = true;
                    continue;
                }
                ["http3", "on"] if !http3 => {
                    http3 = true;
                    continue;
                }
                ["http2" | "http3", ..] => return None,
                ["ssl_certificate" | "ssl_certificate_key", ..] => continue,
                _ => {}
            }
            if line == "#SSL-END" {
                inside = false;
            }
            if inside && !line.is_empty() {
                settings.push(line);
                continue;
            }
            if line == "#error_page 404/404.html;" {
                inside = true;
            }
        }
        out.push_str(raw);
    }
    if quic[0] != http3 || quic[1] && !http3 {
        return None;
    }
    let full = !settings.is_empty();
    if full {
        let mut expected: Vec<&str> = policy.iter().map(String::as_str).collect();
        if settings.get(3) == Some(&"ssl_session_tickets on;") {
            expected.insert(3, "ssl_session_tickets on;");
        }
        if http3 {
            let i = expected.len() - 1;
            expected.splice(i..i, [ALT, "quic_retry on;", "quic_gso on;"]);
            if settings.get(i + 3) == Some(&"ssl_early_data on;") {
                expected.insert(i + 3, "ssl_early_data on;");
            }
        }
        if settings != expected {
            return None;
        }
    } else if http3 {
        return None;
    }
    Some(Projection { body: out, full })
}

impl TemplatePin {
    #[cfg(target_os = "linux")]
    pub fn same_policy(&self, other: &Self) -> bool {
        self.policy == other.policy && (!self.require_full || other.require_full)
    }

    pub fn capture(text: &str, host: &str, v6: bool, ssl_conf: &str) -> Option<Self> {
        let profile = template(ssl_conf, host)?;
        let current = projection(text, host, v6, &profile)?;
        Some(Self {
            policy: sha256(profile.join("\n")),
            business: native_hash(&current.body),
            require_full: current.full,
        })
    }

    // As with native_delta, true requires a separate check of the stats directory.
    pub fn matches(&self, text: &str, host: &str, v6: bool, ssl_conf: &str) -> Option<bool> {
        let profile = template(ssl_conf, host)?;
        if self.policy != sha256(profile.join("\n")) {
            return None;
        }
        let current = projection(text, host, v6, &profile)?;
        if self.require_full && !current.full {
            return None;
        }
        native_delta(&current.body, host, &self.business)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST: &str = "s3.example.test";
    const HEADER: &str = "#error_page 404/404.html;";

    fn fixture() -> (String, String, String) {
        let json_template = format!(
            "{HEADER}\n    ssl_certificate    {CERT}/{{site_name}}/fullchain.pem;\n    ssl_certificate_key    {CERT}/{{site_name}}/privkey.pem;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    {CIPHERS}\n    ssl_prefer_server_ciphers on;\n    ssl_session_cache shared:SSL:10m;\n    ssl_session_timeout 10m;\n    add_header Strict-Transport-Security \"max-age=31536000\";\n    error_page 497  https://$host$request_uri;"
        );
        let plain = format!(
            "underscores_in_headers on;\nserver {{\n    listen 80;\n    server_name {HOST};\n    #SSL-START\n    {HEADER}\n    #SSL-END\n    location / {{\n        proxy_pass http://127.0.0.1:8808;\n        proxy_read_timeout 60s;\n    }}\n}}\n"
        );
        let original = super::super::render(&plain, HOST, true).unwrap();
        let regenerated=plain.replace("listen 80;", "listen 80;\n    listen 443 ssl  ;\n    listen [::]:80;\n    listen [::]:443 ssl;\n    http2 on;")
            .replace(HEADER,&json_template.replace("{site_name}",HOST))
            .replace("timeout 60s;","timeout 300s;");
        (json_template, original, regenerated)
    }

    fn quic(s: &str) -> String {
        s.replace("http2 on;","listen 443 quic;\n    listen [::]:443 quic;\n    http2 on;\n    http3 on;")
         .replace("ssl_session_cache", "ssl_session_tickets on;\n    ssl_session_cache")
         .replace("    error_page 497", &format!("    {ALT}\n    quic_retry on;\n    quic_gso on;\n    ssl_early_data on;\n    error_page 497"))
    }

    #[test]
    fn minimal_to_both_standard_panel_variants() {
        let (template, original, full) = fixture();
        let pin = TemplatePin::capture(&original, HOST, true, &template).unwrap();
        let serialized = serde_json::to_vec(&pin).unwrap();
        let restored: TemplatePin = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(restored.matches(&full, HOST, true, &template), Some(false));
        assert_eq!(
            restored.matches(&quic(&full), HOST, true, &template),
            Some(false)
        );
        let added = full.replace(
            "    location /",
            &format!(
                "    include /www/server/panel/vhost/nginx/extension/{HOST}/*.conf;\n    location /"
            ),
        );
        assert_eq!(restored.matches(&added, HOST, true, &template), Some(true));
        let legacy = template.replace("TLSv1.2 TLSv1.3", "TLSv1.1 TLSv1.2 TLSv1.3");
        let old = full.replace("TLSv1.2 TLSv1.3", "TLSv1.1 TLSv1.2 TLSv1.3");
        let legacy_pin = TemplatePin::capture(&original, HOST, true, &legacy).unwrap();
        assert_eq!(legacy_pin.matches(&old, HOST, true, &legacy), Some(false));
        assert_eq!(pin.matches(&old, HOST, true, &legacy), None);
        assert_eq!(pin.matches(&old, HOST, true, &template), None);
    }

    #[test]
    fn custom_tls_or_business_edits_are_not_panel_regeneration() {
        let (template, original, full) = fixture();
        let pin = TemplatePin::capture(&original, HOST, true, &template).unwrap();
        for (from, to) in [
            ("443 ssl  ;", "443 quic;"),
            ("listen [::]:443 ssl;", ""),
            ("ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1;"),
            (CIPHERS, "ssl_ciphers DEFAULT;"),
            ("max-age=31536000", "max-age=0"),
            ("ssl_session_timeout 10m;", "ssl_session_timeout 1m;"),
            ("#SSL-END", "include /tmp/not-approved;\n    #SSL-END"),
            ("#SSL-END", "ssl_early_data on;\n    #SSL-END"),
            ("#SSL-END", "ssl_verify_client off;\n    #SSL-END"),
            ("privkey.pem;", "wrong.pem;"),
            ("fullchain.pem;", "wrong.pem;"),
            ("8808;", "8809;"),
            ("server_name s3.", "server_name fake."),
            ("underscores_in_headers on;", "underscores_in_headers off;"),
        ] {
            assert_eq!(
                pin.matches(&full.replace(from, to), HOST, true, &template),
                None,
                "{from}"
            );
        }
        assert_eq!(
            pin.matches(
                &quic(&full).replace("h3-29=\":443\"", "h3-29=\":8443\""),
                HOST,
                true,
                &template
            ),
            None
        );
        let complete = TemplatePin::capture(&full, HOST, true, &template).unwrap();
        assert_eq!(complete.matches(&original, HOST, true, &template), None);
        assert!(
            TemplatePin::capture(&original, HOST, true, &format!("{template}\nreturn 200;"))
                .is_none()
        );
    }
}
