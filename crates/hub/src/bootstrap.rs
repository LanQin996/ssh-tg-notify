//! A public, fixed allowlist of release files on the existing enrollment path.
//! No pairing codes, credentials or local config are included in these downloads.
use anyhow::{Result, ensure};
use axum::{
    Extension,
    body::Bytes,
    extract::RawQuery,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use ssh_tg_common::{hex_id, origin, sha256};
use std::{fs, path::Path};

const INSTALLER: &[u8] = include_bytes!("../../../install.sh");
const ARCHIVE: &str = if cfg!(target_arch = "aarch64") {
    "ssh-tg-agent-linux-aarch64.tar.gz"
} else {
    "ssh-tg-agent-linux-x86_64.tar.gz"
};

#[derive(Clone)]
pub struct Assets {
    archive: Option<Bytes>,
    checksums: Bytes,
}

impl Assets {
    pub fn installed() -> Self {
        let path = Path::new("/usr/local/share/ssh-tg").join(ARCHIVE);
        let archive = fs::read(path).ok().filter(|b| b.starts_with(&[0x1f, 0x8b]));
        if archive.is_none() {
            eprintln!("缺少分机发行包，一键安装不可用，请用新版安装脚本更新总控。");
        }
        Self::new(archive)
    }

    fn new(archive: Option<Vec<u8>>) -> Self {
        let checksums = archive
            .as_ref()
            .map(|bytes| format!("{}  {ARCHIVE}\n", sha256(bytes)))
            .unwrap_or_default();
        Self {
            archive: archive.map(Bytes::from),
            checksums: checksums.into(),
        }
    }
}

pub async fn download(Extension(assets): Extension<Assets>, RawQuery(query): RawQuery) -> Response {
    let Some(file) = query.as_deref().and_then(|q| q.strip_prefix("file=")) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(archive) = assets.archive else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let body = match file {
        "install.sh" => Bytes::from_static(INSTALLER),
        "SHA256SUMS" => assets.checksums,
        ARCHIVE => archive,
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CONTENT_DISPOSITION, "attachment"),
        ],
        body,
    )
        .into_response()
}

/// Use only normalized HTTPS origins and generated hexadecimal codes. The pairing
/// code goes through stdin, never in the request URL, sudo command or agent argv.
/// Download to a private file, verify against the digest pinned by the trusted
/// console, then execute. Do not pipe a partially downloaded script into Bash.
pub fn command(public_url: &str, code: &str, hardening: bool) -> Result<String> {
    let url = origin(public_url, false)?;
    ensure!(
        hex_id(code)
            && url
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b)),
        "无效的分机安装参数"
    );
    let digest = sha256(INSTALLER);
    // The default installer policy applies to fresh installs only. Never pass through user input.
    let option = if hardening { "" } else { " --no-hardening" };
    Ok(format!(
        r#"(r=; [ "$(id -u)" = 0 ] || r=sudo; printf '%s\n' '{code}' | $r bash -ec 'f=$(mktemp /tmp/ssh-tg.XXXXXXXX); trap "rm -f -- $f" EXIT; u="$0/api/v1/enroll?file=install.sh"; if command -v curl >/dev/null; then curl -qfsS --max-time 60 "$u" -o "$f"; else wget -T 60 -t 2 --max-redirect=0 -O "$f" "$u"; fi; echo "{digest}  $f" | sha256sum -c -; bash "$f" --join="$0"{option}' '{url}')"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use ssh_tg_common::http_client;
    use tokio::net::TcpListener;

    #[test]
    fn command_is_single_line_and_keeps_pairing_data_out_of_download_urls() {
        let code = sha256("test-pairing");
        let cmd = command("https://notify.example.org:8443/", &code, true).unwrap();
        assert!(!cmd.contains("--no-hardening"));
        let skip = command("https://notify.example.org:8443/", &code, false).unwrap();
        assert!(skip.contains(r#"bash "$f" --join="$0" --no-hardening'"#));
        assert_eq!(skip.replacen(" --no-hardening", "", 1), cmd);
        assert_eq!(cmd.lines().count(), 1);
        assert!(cmd.ends_with("'https://notify.example.org:8443')"));
        assert!(cmd.contains(&sha256(INSTALLER)));
        assert_eq!(cmd.matches(&code).count(), 1);
        let (input, runner) = cmd.split_once(" | ").unwrap();
        assert!(input.ends_with(&format!("'{code}'")));
        assert!(!runner.contains(&code));
        for hardening in [true, false] {
            assert!(command("https://bad.example/'oops", &code, hardening).is_err());
            assert!(command("http://example.org", &code, hardening).is_err());
            assert!(command("https://example.org", "invalid", hardening).is_err());
        }
    }

    #[tokio::test]
    async fn public_files_are_fixed_and_match_checksums() {
        let sample = b"public release only".to_vec();
        let app = Router::new()
            .route("/api/v1/enroll", get(download))
            .layer(Extension(Assets::new(Some(sample.clone()))));
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let prefix = format!(
            "http://{}/api/v1/enroll?file=",
            socket.local_addr().unwrap()
        );
        tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
        let client = http_client().unwrap();
        let fetch = |name: &str| client.get(format!("{prefix}{name}")).send();
        let script = fetch("install.sh").await.unwrap();
        assert_eq!(script.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(script.bytes().await.unwrap(), INSTALLER);
        assert_eq!(fetch(ARCHIVE).await.unwrap().bytes().await.unwrap(), sample);
        assert_eq!(
            fetch("SHA256SUMS").await.unwrap().text().await.unwrap(),
            format!("{}  {ARCHIVE}\n", sha256(sample))
        );
        for name in [
            "hub.json",
            "admin.json",
            "../agent.json",
            "install.sh&file=hub.json",
            "ssh-tg-hub-linux-x86_64.tar.gz",
        ] {
            assert_eq!(fetch(name).await.unwrap().status(), 404);
        }
    }
}
