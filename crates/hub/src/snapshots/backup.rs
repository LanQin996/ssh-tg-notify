//! Stage the expensive part separately; publication and audit stay on the writer.
use super::{folder, rotation};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use std::{fs, time::Duration};
use tempfile::TempPath;

pub(super) fn automatic(path: &str, keep: usize) -> Result<TempPath> {
    ensure!(!path.is_empty(), "需要磁盘数据库");
    // No migrations, CREATE or writes to main. Unlike the UI readers, do not
    // set query_only: VACUUM INTO must be able to write its destination.
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(Duration::from_secs(5))?;
    c.execute_batch("PRAGMA trusted_schema=OFF;")?;
    rotation(&c, keep)?;
    stage(&c)
}

pub(super) fn stage(c: &Connection) -> Result<TempPath> {
    // VACUUM INTO accepts an empty file. TempPath removes incomplete copies
    // on failure; never sacrifice an older backup before validating the new one.
    let temp = tempfile::Builder::new()
        .suffix(".partial")
        .tempfile_in(folder(c)?)?
        .into_temp_path();
    c.execute(
        "VACUUM main INTO ?",
        [temp.to_str().context("目录编码错误")?],
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    }
    {
        let copy = Connection::open_with_flags(&temp, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        copy.execute_batch("PRAGMA trusted_schema=OFF;")?;
        let result: String = copy.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        ensure!(result == "ok", "新快照完整性检查失败");
    }
    fs::File::options().write(true).open(&temp)?.sync_all()?;
    Ok(temp)
}

pub(super) fn publish(c: &Connection, temp: TempPath, at: i64) -> Result<String> {
    let name = format!("{at}-{}.db", &crate::panel::random_hex()?[..16]);
    temp.persist_noclobber(folder(c)?.join(&name))?;
    crate::control::audit(c, "创建本地快照", None)?;
    Ok(name)
}
