use super::{
    EXTENSIONS, HttpSite, SNIPPET, add_panel_marker, directive, http, include_end, panel_marker,
    sha256,
};

impl HttpSite {
    /// As in binding_delta, Some(true) requires checking the stats directory.
    pub fn tuning_delta(&self, backup: &str, expected: &str) -> Option<bool> {
        // Managed snapshots pass through http unchanged. For HTTP backups,
        // reconstruct the grant using only the backup's own server_name.
        let old = http(backup).ok()?;
        let mut pinned = old.prepared;
        if sha256(&pinned) != expected {
            pinned = add_panel_marker(&pinned, &old.host).ok()?;
            if sha256(&pinned) != expected {
                return None;
            }
        }

        // Only after authenticating the complete bytes may we compare reduced
        // configurations, with the same marker/stats rules as an exact binding.
        let baseline = stable(&pinned)?;
        let current = stable(&self.prepared)?;
        // Reduction must not assemble a marker from separated comments or
        // turn an ineligible extension in the original file into a stats delta.
        let marker = panel_marker(&self.host);
        let marked =
            |s: &str| include_end(s, &self.host).is_some_and(|i| s[i..].starts_with(&marker));
        if marked(&current) && !marked(&self.prepared) {
            return None;
        }
        let stats = http(&current).ok()?.binding_delta(&sha256(baseline))?;
        (!stats || self.extension.is_some()).then_some(stats)
    }
}

fn size(value: &str) -> bool {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    digits > 0
        && value[..digits].parse::<u64>().is_ok()
        && matches!(&value[digits..], "" | "k" | "K" | "m" | "M" | "g" | "G")
}

fn tuning(line: &str) -> bool {
    let Some(body) = line.strip_suffix(';') else {
        return false;
    };
    let mut words = body.split([' ', '\t']).filter(|s| !s.is_empty());
    let (Some(key), Some(value)) = (words.next(), words.next()) else {
        return false;
    };
    if key == "proxy_buffers" {
        return value.bytes().all(|b| b.is_ascii_digit())
            && value.parse::<u32>().is_ok_and(|count| count >= 2)
            && words.next().is_some_and(size)
            && words.next().is_none();
    }
    if words.next().is_some() {
        return false;
    }
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let number = digits > 0 && value[..digits].parse::<u64>().is_ok();
    match key {
        "proxy_connect_timeout" | "proxy_read_timeout" | "proxy_send_timeout" => {
            number && matches!(&value[digits..], "" | "ms" | "s" | "m" | "h" | "d" | "w")
        }
        "client_max_body_size"
        | "client_body_buffer_size"
        | "proxy_buffer_size"
        | "proxy_busy_buffers_size"
        | "proxy_temp_file_write_size" => size(value),
        "proxy_buffering"
        | "proxy_request_buffering"
        | "chunked_transfer_encoding"
        | "ignore_invalid_headers" => matches!(value, "on" | "off"),
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Block {
    Server,
    Location,
    Other,
}

#[derive(Default)]
struct Syntax {
    blocks: Vec<Block>,
    pending: Option<Block>,
    quote: Option<u8>,
}

impl Syntax {
    // A location header may precede its opening brace by a line. Keep the
    // directive pending across lines, even inside quoted arguments.
    fn scan(&mut self, line: &str) -> Option<()> {
        let mut token = false;
        let mut bytes = line.bytes().enumerate().peekable();
        while let Some((i, c)) = bytes.next() {
            if let Some(q) = self.quote {
                if c == b'\\' {
                    bytes.next()?;
                } else if c == q {
                    self.quote = None;
                }
                continue;
            }
            match c {
                b' ' | b'\t' | b'\r' => token = false,
                b'#' if !token => break,
                b';' => {
                    self.pending.take()?;
                    token = false;
                }
                b'{' => {
                    self.blocks.push(self.pending.take()?);
                    token = false;
                }
                b'}' if !token => {
                    if self.pending.is_some() {
                        return None;
                    }
                    self.blocks.pop()?;
                }
                _ => {
                    self.pending.get_or_insert_with(|| {
                        let key = line[i..].split([' ', '\t', '{']).next();
                        match (self.blocks.last(), key) {
                            (None, Some("server")) => Block::Server,
                            (Some(Block::Server | Block::Location), Some("location")) => {
                                Block::Location
                            }
                            _ => Block::Other,
                        }
                    });
                    match c {
                        b'\'' | b'"' if !token => self.quote = Some(c),
                        b'\\' => {
                            bytes.next()?;
                        }
                        b'$' if matches!(bytes.peek(), Some((_, b'{'))) => {
                            bytes.next(); // variable, not a block opener
                        }
                        _ => {}
                    }
                    token = true;
                }
            }
        }
        Some(())
    }
}

// Existing TLS vhosts need their own baseline: http() deliberately rejects
// native SSL directives. Fall back to an exact pin on unfamiliar syntax.
pub fn native_hash(text: &str) -> String {
    match stable(text) {
        Some(binding) => sha256(binding),
        None => format!("exact:{}", sha256(text)),
    }
}

pub fn native_delta(text: &str, host: &str, expected: &str) -> Option<bool> {
    if native_hash(text) == expected {
        return Some(false);
    }
    let include = format!("include {EXTENSIONS}/{host}/*.conf;");
    let without = reduce(text, Some(&include))?;
    (sha256(without) == expected).then_some(true)
}

fn stable(text: &str) -> Option<String> {
    reduce(text, None)
}

fn reduce(text: &str, stats: Option<&str>) -> Option<String> {
    let mut syntax = Syntax::default();
    let mut out = String::with_capacity(text.len());
    let mut removed = false;
    for raw in text.split_inclusive('\n') {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim_matches([' ', '\t']);
        let boundary = syntax.pending.is_none();
        let scope = syntax.blocks.last();
        if stats == Some(trimmed) {
            if removed || !boundary || scope != Some(&Block::Server) {
                return None;
            }
            removed = true;
            continue;
        }
        if boundary
            && matches!(scope, Some(Block::Server | Block::Location))
            && (trimmed.is_empty() || tuning(trimmed))
        {
            continue;
        }
        // binding_delta is line-based. Never let it subtract an apparent
        // include or marker from the middle of a string or another directive.
        let code = directive(line);
        if (code.contains(SNIPPET) || (code.starts_with("include") && code.contains(EXTENSIONS)))
            && (!boundary || scope != Some(&Block::Server) || !trimmed.starts_with("include "))
        {
            return None;
        }
        syntax.scan(line)?;
        out.push_str(raw);
    }
    (syntax.blocks.is_empty() && syntax.pending.is_none() && removed == stats.is_some())
        .then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const S3: &str = r#"proxy_cache_path /cache/s3 levels=1:2 keys_zone=s3:10m inactive=60m;
server
{
    listen 80;
    server_name s3.example.test;

    location ~ ^/(\.user.ini|\.htaccess|\.git)
    {
        return 404;
    }
    location ^~ / {
        proxy_pass https://127.0.0.1:9443;
        proxy_ssl_verify on;
        proxy_set_header Host $host;
        proxy_connect_timeout 60s;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
    }
}
"#;

    fn tuned(text: &str) -> String {
        text.replace("timeout 60s;", "timeout 300s;")
            .replace("timeout 600s;", "timeout 1800s;")
            .replace("        proxy_pass", "        chunked_transfer_encoding on;\n        proxy_pass")
            .replace(
                "\n\n    location ~",
                "\n    ignore_invalid_headers off;\n    client_max_body_size 512m;\n    proxy_buffering off;\n    proxy_request_buffering off;\n    location ~",
            )
    }

    #[test]
    fn s3_requires_the_complete_original_grant_before_tuning() {
        let old = http(S3).unwrap();
        let marked = add_panel_marker(&old.prepared, &old.host).unwrap();
        for pinned in [&old.prepared, &marked] {
            let hash = sha256(pinned);
            let site = http(&tuned(pinned)).unwrap();
            assert_eq!(site.binding_delta(&hash), None);
            assert!(!site.stats_delta(&hash));
            assert_eq!(site.tuning_delta(S3, &hash), Some(false));
            assert_eq!(site.tuning_delta(pinned, &hash), Some(false));
            assert_eq!(site.tuning_delta(&tuned(S3), &hash), None);
            assert_eq!(site.tuning_delta(&site.prepared, &hash), None);
            assert_eq!(
                site.tuning_delta(S3, &sha256(stable(pinned).unwrap())),
                None
            );
        }
    }

    #[test]
    fn s3_preserves_marker_and_stats_checks() {
        let old = http(S3).unwrap();
        let hash = sha256(&old.prepared);
        let marked = add_panel_marker(&tuned(&old.prepared), &old.host).unwrap();
        let inc = format!("    include {EXTENSIONS}/{host}/*.conf;\n", host = old.host);
        let added = marked.replace("    location ~", &format!("{inc}    location ~"));
        let check = |s: &str| http(s).unwrap().tuning_delta(S3, &hash);
        assert_eq!(check(&marked), Some(false));
        assert_eq!(check(&added), Some(true));
        let unmarked =
            tuned(&old.prepared).replace("    location ~", &format!("{inc}    location ~"));
        assert_eq!(check(&unmarked), Some(true));
        assert_eq!(check(&marked.replace("marker\n", "marker\n\n")), None);
        let unmanaged = tuned(S3).replace("    location ~", &format!("{inc}    location ~"));
        assert_eq!(check(&unmanaged), None);
        assert_eq!(check(&added.replace(&inc, &inc.repeat(2))), None);
        assert_eq!(
            check(&added.replace("s3.example.test/*", "other.test/*")),
            None
        );
        assert_eq!(
            check(&added.replace("*.conf;", "*.conf; return 200;")),
            None
        );
        assert_eq!(check(&added.replace("privkey.pem", "other.pem")), None);
        assert_eq!(
            check(&marked.replace("        proxy_pass", &format!("{inc}        proxy_pass"))),
            None
        );
    }

    #[test]
    fn s3_cannot_change_the_upstream_or_certificate_verification() {
        let pinned = http(S3).unwrap().prepared;
        let hash = sha256(&pinned);
        let current = tuned(&pinned);
        for (from, to) in [
            ("127.0.0.1:9443", "127.0.0.1:9444"),
            ("proxy_ssl_verify on;", "proxy_ssl_verify off;"),
            ("proxy_ssl_verify on;", ""),
            ("Host $host", "Host other.test"),
            ("location ^~ /", "location /"),
            ("inactive=60m", "inactive=30m"),
            ("512m;", "512m; include /other.conf;"),
            ("512m;", "512m; # changed"),
            (
                "512m;",
                "512m;\n    proxy_ssl_trusted_certificate /other.pem;",
            ),
        ] {
            let changed = http(&current.replace(from, to)).unwrap();
            assert_eq!(changed.tuning_delta(S3, &hash), None, "{from} -> {to}");
        }
    }

    #[test]
    fn native_tls_pins_route_names_and_certificates_but_not_tuning() {
        let host = "s3.example.test";
        let original = S3.replace("listen 80;", "listen 443 ssl;\n    ssl_certificate /cert/fullchain.pem;\n    ssl_certificate_key /cert/privkey.pem;");
        let hash = native_hash(&original);
        let changed = tuned(&original);
        let check = |s: &str| native_delta(s, host, &hash);
        assert_eq!(check(&changed), Some(false));
        let line = format!("    include {EXTENSIONS}/{host}/*.conf;\n");
        let with_stats = changed.replace("    location ~", &format!("{line}    location ~"));
        assert_eq!(check(&with_stats), Some(true));
        assert_eq!(check(&with_stats.replace(&line, &line.repeat(2))), None);
        for (old, new) in [
            ("9443", "9444"),
            (host, "other.test"),
            (host, "s3.example.test alias.test"),
            ("privkey.pem", "new.pem"),
            ("fullchain.pem", "other.pem"),
            ("proxy_ssl_verify on;", "proxy_ssl_verify off;"),
            ("return 404;", "return 403;"),
        ] {
            assert_eq!(check(&changed.replace(old, new)), None);
        }
    }

    #[test]
    fn only_complete_values_and_standalone_lines() {
        let pinned = http(S3).unwrap().prepared;
        let hash = sha256(&pinned);
        let check = |line: &str| {
            let text = pinned.replace("return 404;", &format!("{line}\n        return 404;"));
            http(&text).unwrap().tuning_delta(S3, &hash)
        };
        for ok in [
            "\t ",
            "proxy_read_timeout 500ms;",
            "proxy_send_timeout 2m;",
            "client_max_body_size 0;",
            "client_body_buffer_size 256k;",
            "proxy_buffer_size 16k;",
            "proxy_buffers 8 16k;",
            "proxy_busy_buffers_size 32k;",
            "proxy_temp_file_write_size 128k;",
            "proxy_buffering\ton;",
        ] {
            assert_eq!(check(ok), Some(false), "{ok}");
        }
        for bad in [
            "proxy_connect_timeout 10s",
            "proxy_read_timeout $timeout;",
            "proxy_send_timeout 10sec;",
            "client_max_body_size -1m;",
            "client_max_body_size 512ms;",
            "proxy_buffers 8;",
            "proxy_buffers 8 16k; return 404;",
            "proxy_buffers 1 16k;",
            "proxy_buffers 8 $size;",
            "proxy_buffer_size 16k more;",
            "proxy_buffering off extra;",
            "proxy_buffering on; proxy_request_buffering off;",
            "proxy_buffering\u{a0}on;",
            "proxy_buffering off;;",
            "ignore_invalid_headers on#;",
            "chunked_transfer_encoding 1;",
        ] {
            assert_eq!(check(bad), None, "{bad}");
        }
    }

    #[test]
    fn never_strip_continuations_quoted_data_or_other_blocks() {
        for fragment in [
            "set $x \"start; # }\nproxy_buffering on;\nend\";",
            "set $x 'start;\nproxy_buffering on;\nend';",
            "add_header X-Test\nproxy_buffering on;",
            "if ($host) {\nproxy_buffering on;\n}",
        ] {
            let backup = S3.replace("return 404;", fragment);
            let pinned = http(&backup).unwrap().prepared;
            let hash = sha256(&pinned);
            for replacement in ["proxy_buffering off;", " ", ""] {
                let changed = pinned.replace("proxy_buffering on;", replacement);
                assert_eq!(
                    http(&changed).unwrap().tuning_delta(&backup, &hash),
                    None,
                    "{fragment}"
                );
            }
        }
        let backup = S3.replace("return 404;", "set $x \"start;\n  \nend\";");
        let pinned = http(&backup).unwrap().prepared;
        let changed = pinned.replace("\n  \n", "\n\n");
        assert_eq!(
            http(&changed)
                .unwrap()
                .tuning_delta(&backup, &sha256(pinned)),
            None
        );
    }
}
