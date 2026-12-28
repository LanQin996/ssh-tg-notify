//! Linux-only, socket-activated certificate installer. No HTTP client or general command API.
#[cfg(any(target_os = "linux", test))]
mod baota;
#[cfg(target_os = "linux")]
mod local;
#[cfg(any(target_os = "linux", test))]
mod nginx;
#[cfg(any(target_os = "linux", test))]
mod nginx_guard;
#[cfg(any(target_os = "linux", test))]
mod policy;
#[cfg(any(target_os = "linux", test))]
mod retirement;
#[cfg(any(target_os = "linux", test))]
mod tls;
#[cfg(any(target_os = "linux", test))]
mod trust;
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    local::run()
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux only");
    std::process::exit(1)
}
