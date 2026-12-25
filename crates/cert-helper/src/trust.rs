//! Pure validation for the local upstream trust wizard. No IPC path input.
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ssh_tg_common::sha256;
use x509_parser::prelude::*;

pub const STORE: &str = "/etc/lanqin/trust";
pub const DIRECTIVE: &str = "proxy_ssl_trusted_certificate";

// A global nginx -t must run *after* all selected sites have been updated.
// Running it between writes makes two inaccessible trust files unfixable.
pub fn batch<T>(
    plans: &[T],
    apply: impl Fn(&T) -> Result<()>,
    validate: impl FnOnce() -> Result<()>,
    restore: impl Fn(&T) -> Result<()>,
) -> Result<()> {
    let mut started = 0;
    let result = plans
        .iter()
        .try_for_each(|plan| {
            // An atomic rename may have completed even if the final fsync failed.
            started += 1;
            apply(plan)
        })
        .and_then(|()| validate());
    if let Err(err) = result {
        let mut failed = 0;
        for plan in plans[..started].iter().rev() {
            if let Err(e) = restore(plan) {
                eprintln!("还原失败：{e:#}");
                failed += 1;
            }
        }
        ensure!(
            failed == 0,
            "{err:#}；{failed} 项未能自动还原，请保留备份并人工核对，未重载"
        );
        return Err(err.context("本批配置已还原，未重载"));
    }
    Ok(())
}

pub fn home_error(stderr: &[u8]) -> bool {
    let message = String::from_utf8_lossy(stderr);
    message.lines().any(|line| {
        line.contains("[emerg]")
            && ["/home/", "/root/", "/run/user/"]
                .iter()
                .any(|p| line.contains(p))
    })
}

pub fn source_path(s: &str) -> bool {
    let Some(project) = s
        .strip_prefix("/home/")
        .and_then(|v| v.strip_suffix("/certs/server.crt"))
    else {
        return false;
    };
    !project.is_empty()
        && !project.starts_with('.')
        && project.len() <= 128
        && project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

// Restrict edits to one explicit, active, single-line directive. Do not
// rewrite upstream verification, SNI, frontend certificate or comments.
pub fn rewrite(text: &str, from: &str, to: &str) -> Result<String> {
    let mut location = None;
    let mut offset = 0;
    let mut verify = false;
    let mut server = false;
    for raw in text.split_inclusive('\n') {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line == "server"
            || line
                .strip_prefix("server")
                .is_some_and(|v| v.trim_start().starts_with('{'))
        {
            ensure!(!server, "不支持在多 server 配置中迁移证书");
            server = true;
        }
        if line.contains(DIRECTIVE) {
            let mut fields = line.split_whitespace();
            ensure!(
                location.is_none()
                    && fields.next() == Some(DIRECTIVE)
                    && fields.next().and_then(|v| v.strip_suffix(';')) == Some(from)
                    && fields.next().is_none(),
                "需要唯一、独立成行的上游信任证书指令"
            );
            location = raw.find(from).map(|i| offset + i);
        }
        if line.split_whitespace().any(|s| s == "proxy_ssl_verify") {
            ensure!(
                !verify && line.split_whitespace().eq(["proxy_ssl_verify", "on;"]),
                "必须明确启用 proxy_ssl_verify on;"
            );
            verify = true;
        }
        offset += raw.len();
    }
    ensure!(
        server && verify,
        "未找到独立的 server 和 proxy_ssl_verify on;，请手动核对"
    );
    let at = location.ok_or_else(|| anyhow::anyhow!("未找到上游信任证书指令"))?;
    let mut result = text.to_owned();
    result.replace_range(at..at + from.len(), to);
    Ok(result)
}

// Decode exactly one PEM block and regenerate it solely from validated DER.
// Reject extra blocks/comments rather than accidentally copying a key or bundle.
pub fn public_pem(input: &[u8]) -> Result<(String, String)> {
    let body = std::str::from_utf8(input)?
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|s| s.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or_else(|| anyhow::anyhow!("仅接受单张 PEM 公开证书"))?;
    let encoded: String = body.split_ascii_whitespace().collect();
    let der = STANDARD
        .decode(&encoded)
        .map_err(|_| anyhow::anyhow!("证书内容不合规，拒绝混合文件"))?;
    let (rest, cert) =
        X509Certificate::from_der(&der).map_err(|_| anyhow::anyhow!("不是 X.509 证书"))?;
    ensure!(
        rest.is_empty() && cert.validity().is_valid(),
        "证书未生效、已过期或含尾随内容"
    );
    let mut result = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in STANDARD.encode(&der).as_bytes().chunks(64) {
        result.push_str(std::str::from_utf8(line)?);
        result.push('\n');
    }
    result.push_str("-----END CERTIFICATE-----\n");
    Ok((result, sha256(der)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validate_once_after_all_sites_and_undo_in_reverse_order() {
        let events = std::cell::RefCell::new(Vec::new());
        for fail_at in [0, 2, 4] {
            events.borrow_mut().clear();
            let r = batch(
                &[1, 2, 3],
                |&n| {
                    events.borrow_mut().push(n);
                    ensure!(fail_at != n, "write");
                    Ok(())
                },
                || {
                    events.borrow_mut().push(4);
                    ensure!(fail_at != 4, "test");
                    Ok(())
                },
                |&n| {
                    events.borrow_mut().push(-n);
                    Ok(())
                },
            );
            assert_eq!(r.is_ok(), fail_at == 0);
            let expected: &[i32] = match fail_at {
                0 => &[1, 2, 3, 4],
                2 => &[1, 2, -2, -1],
                _ => &[1, 2, 3, 4, -3, -2, -1],
            };
            assert_eq!(&*events.borrow(), expected);
        }
    }

    #[test]
    fn restore_conflict_does_not_prevent_other_restores() {
        let restored = std::cell::Cell::new(false);
        let result = batch(
            &[1, 2],
            |_| Ok(()),
            || anyhow::bail!("check"),
            |&n| {
                ensure!(n != 2, "conflict");
                restored.set(true);
                Ok(())
            },
        );
        assert!(restored.get());
        assert!(result.unwrap_err().to_string().contains("1 项未能自动还原"));
    }
    const SRC: &str = "/home/example-project/certs/server.crt";
    #[test]
    fn narrowly_scoped() {
        assert!(source_path(SRC));
        for bad in [
            "/etc/shadow",
            "/home/a/certs/server.key",
            "/home/a/b/certs/server.crt",
            "/home/../certs/server.crt",
            "/home/$name/certs/server.crt",
        ] {
            assert!(!source_path(bad));
        }
        let text =
            format!("server {{\n# {SRC}\nproxy_ssl_verify on;\n  {DIRECTIVE} {SRC}; # keep\n}}\n");
        let after = rewrite(&text, SRC, STORE).unwrap();
        assert_eq!(
            after,
            format!(
                "server {{\n# {SRC}\nproxy_ssl_verify on;\n  {DIRECTIVE} {STORE}; # keep\n}}\n"
            )
        );
        assert!(rewrite(&format!("{text}server {{}}"), SRC, STORE).is_err());
        assert!(rewrite(&format!("{text}{DIRECTIVE} {SRC};"), SRC, STORE).is_err());
        assert!(rewrite(&text.repeat(2), SRC, STORE).is_err());
        assert!(rewrite(&text.replace("on;", "off;"), SRC, STORE).is_err());
        assert!(rewrite(&text.replace(DIRECTIVE, "ssl_certificate"), SRC, STORE).is_err());
        assert!(home_error(
            b"nginx: [emerg] cannot load certificate /home/demo/certs/server.crt"
        ));
        assert!(!home_error(b"nginx: [emerg] syntax error"));
    }
    #[test]
    fn public_certificate_only() {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = ck.cert.pem();
        let key = ck.key_pair.serialize_pem();
        let (safe, hash) = public_pem(pem.as_bytes()).unwrap();
        assert_eq!(hash, sha256(ck.cert.der()));
        assert_eq!(public_pem(safe.as_bytes()).unwrap().0, safe);
        for raw in [
            pem.repeat(2),
            format!("{pem}{key}"),
            key,
            "not a certificate".into(),
        ] {
            assert!(public_pem(raw.as_bytes()).is_err());
        }
    }
}
