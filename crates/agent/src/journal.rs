use crate::{parser, queue::Queue};
use anyhow::{Context, Result, bail};
use std::process::Stdio;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
};

pub async fn watch(queue: &Queue) -> Result<()> {
    let mut process = Command::new("journalctl")
        .args(["--no-pager", "--follow", "--no-tail", "--output=json"])
        .arg(queue.journal_start())
        .args([
            "_UID=0",
            "_COMM=sshd",
            "_COMM=sshd-session",
            "_COMM=sshd-auth",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("无法启动 journalctl")?;
    let stdout = process.stdout.take().context("无法读取 journalctl")?;
    let mut stream = BufReader::new(stdout).split(b'\n');
    while let Some(line) = stream.next_segment().await? {
        if let Some((cursor, event)) = parser::parse(&line) {
            queue.push(cursor, event)?;
        }
    }
    bail!("journalctl 已退出: {}", process.wait().await?)
}
