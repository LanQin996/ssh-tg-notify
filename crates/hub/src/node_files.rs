//! Read a fixed snapshot of public distribution assets. No arbitrary paths or upstream proxy.
use crate::database::Db;
use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use std::{fs, io::Read, path::Path as Dir};
const VERSION: &str = "lanqin-node-version.txt";
const BUNDLE: &str = "lanqin-node-linux-x86_64.tar.gz";
const SIG: &str = "lanqin-node-linux-x86_64.tar.gz.sig";
const ARM_BUNDLE: &str = "lanqin-node-linux-aarch64.tar.gz";
const ARM_SIG: &str = "lanqin-node-linux-aarch64.tar.gz.sig";
#[derive(Clone)]
struct Files {
    entries: std::collections::BTreeMap<&'static str, Bytes>,
}
fn file(dir: &Dir, name: &str, cap: u64) -> Option<Bytes> {
    let p = dir.join(name);
    let info = fs::symlink_metadata(&p).ok()?;
    if !info.is_file() || info.len() == 0 || info.len() > cap {
        return None;
    }
    let mut data = Vec::new();
    fs::File::open(p)
        .ok()?
        .take(cap + 1)
        .read_to_end(&mut data)
        .ok()?;
    if data.len() as u64 != info.len() {
        return None;
    }
    Some(data.into())
}
impl Files {
    fn load(dir: &Dir) -> Option<Self> {
        let version = file(dir, VERSION, 48)?;
        let v = std::str::from_utf8(&version)
            .ok()?
            .trim_end_matches(['\r', '\n']);
        if v.split('.').count() != 3
            || !v
                .split('.')
                .all(|s| s.parse::<u32>().is_ok_and(|n| n.to_string() == s))
        {
            return None;
        }
        let mut entries = std::collections::BTreeMap::new();
        for (name, signature) in [(BUNDLE, SIG), (ARM_BUNDLE, ARM_SIG)] {
            let Some(sig) = file(dir, signature, 16384) else {
                continue;
            };
            let Some(archive) = file(dir, name, 64 << 20) else {
                continue;
            };
            if archive.starts_with(&[0x1f, 0x8b]) {
                entries.insert(name, archive);
                entries.insert(signature, sig);
            }
        }
        if entries.is_empty() {
            return None;
        }
        entries.insert(VERSION, version);
        Some(Self { entries })
    }
    fn get(&self, name: &str) -> Option<Bytes> {
        self.entries.get(name).cloned()
    }
}
pub fn routes() -> Router<Db> {
    let files = Files::load(Dir::new("/usr/local/share/lanqin-node"));
    Router::new()
        .route("/api/v1/node-files/{name}", get(download))
        .with_state(files)
}
async fn download(State(files): State<Option<Files>>, Path(name): Path<String>) -> Response {
    let payload = if name == "lanqin-bootstrap.sh" {
        Some(Bytes::from_static(include_bytes!(
            "../../../deploy/lanqin-bootstrap.sh"
        )))
    } else {
        files.and_then(|f| f.get(&name))
    };
    let Some(body) = payload else {
        return StatusCode::NOT_FOUND.into_response();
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
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_complete_sets() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::write(p.join(VERSION), "1.8.0\n").unwrap();
        fs::write(p.join(BUNDLE), [31, 139, 1]).unwrap();
        assert!(Files::load(p).is_none());
        fs::write(p.join(SIG), [1]).unwrap();
        let f = Files::load(p).unwrap();
        assert!(f.get("../etc/passwd").is_none());
        assert!(f.get("install.sh").is_none());
        assert_eq!(f.get(BUNDLE).unwrap().len(), 3);
        fs::write(p.join(ARM_BUNDLE), [31, 139, 2]).unwrap();
        assert!(Files::load(p).unwrap().get(ARM_BUNDLE).is_none());
        fs::write(p.join(ARM_SIG), [2]).unwrap();
        let both = Files::load(p).unwrap();
        assert_eq!(both.get(ARM_BUNDLE).unwrap()[2], 2);
        assert_eq!(both.get(SIG).unwrap()[0], 1);
        fs::write(p.join(VERSION), "not a version").unwrap();
        assert!(Files::load(p).is_none())
    }
}
