use super::*;
// Fixed entries only. Menu and typed commands share the exact same validation.
type Items = &'static [(&'static str, &'static str)];
const PAGES: &[(&str, Items)] = &[
    (
        "状态与自检",
        &[("查看运行状态", "status"), ("执行本机自检", "doctor")],
    ),
    (
        "SSH 登录监控",
        &[
            ("服务状态", "ssh status"),
            ("重启监控组件（不是 sshd）", "ssh restart"),
            ("监控日志", "logs ssh"),
        ],
    ),
    (
        "SSL 证书管理",
        &[
            ("服务状态", "cert status"),
            ("授权站点和证书", "cert list"),
            ("检查本机 HTTPS", "cert check"),
            ("立即同步", "cert sync"),
            ("证书日志", "logs cert"),
        ],
    ),
    (
        "网站授权管理",
        &[
            ("查看授权", "cert list"),
            ("追加授权", "cert authorize"),
            ("撤销单个站点", "cert revoke"),
        ],
    ),
    (
        "Fail2ban 防护",
        &[
            ("查看 SSH 防护", "fail2ban status"),
            ("启用受管防护", "fail2ban enable"),
            ("撤回受管规则", "fail2ban disable"),
        ],
    ),
    (
        "查看运行日志",
        &[
            ("全部分机日志", "logs"),
            ("SSH 监控日志", "logs ssh"),
            ("证书日志", "logs cert"),
        ],
    ),
    (
        "更换主控与配对",
        &[
            ("更换 SSH Hub", "ssh repair"),
            ("更换 DNS 主控", "cert repair"),
        ],
    ),
    (
        "检查与安装更新",
        &[
            ("在线检查最新签名版", "update --check"),
            ("检查当前目录的签名包", "update --check --from ."),
            ("离线更新已安装组件", "update --from ."),
            ("升级已安装组件", "update"),
            ("仅升级 SSH 监控", "update ssh"),
            ("仅升级证书模块", "update cert"),
        ],
    ),
    (
        "下载源管理",
        &[
            ("查看下载源", "source list"),
            ("本机测速", "source test"),
            ("自动选择", "source auto"),
            ("按优先级", "source priority"),
            ("固定单个源", "source set"),
            ("添加镜像", "source add"),
            ("删除镜像", "source remove"),
        ],
    ),
    (
        "卸载组件",
        &[
            ("卸载 SSH 监控", "uninstall ssh"),
            ("卸载证书组件", "uninstall cert"),
            ("卸载本地管理工具", "uninstall cli"),
        ],
    ),
];
fn select<T>(entries: &[(&str, T)], back: &str) -> Result<Option<usize>> {
    for (i, (title, _)) in entries.iter().enumerate() {
        println!("  {}. {title}", i + 1)
    }
    println!("  0. {back}");
    let s = ask("请选择：")?;
    if s == "0" || s.is_empty() {
        return Ok(None);
    }
    let index = s
        .parse::<usize>()
        .ok()
        .and_then(|i| i.checked_sub(1))
        .filter(|i| *i < entries.len())
        .context("无效选项")?;
    Ok(Some(index))
}
fn command(line: &str) -> Result<Action> {
    Cli::try_parse_from(std::iter::once("lanqin").chain(line.split_ascii_whitespace()))?
        .action
        .context("未选择操作")
}
pub fn open() -> Result<()> {
    ensure!(
        io::stdin().is_terminal(),
        "非交互环境请指定子命令，详见 --help"
    );
    loop {
        println!("──────────────────────────────────────");
        status();
        println!("──────────────────────────────────────");
        let page = match select(PAGES, "退出") {
            Ok(Some(p)) => PAGES[p],
            Ok(None) => return Ok(()),
            Err(e) => {
                eprintln!("{e}");
                continue;
            }
        };
        println!("【{}】", page.0);
        let line = match select(page.1, "返回") {
            Ok(Some(i)) => page.1[i].1,
            Ok(None) => continue,
            Err(e) => {
                eprintln!("{e}");
                continue;
            }
        };
        if let Err(err) = execute(command(line)?, false) {
            eprintln!("操作未完成：{err:#}")
        } else if (line.starts_with("update") && !line.contains("--check"))
            || line == "uninstall cli"
        {
            return Ok(());
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn menu_entries_are_valid() {
        for (_, items) in PAGES {
            for (_, line) in *items {
                command(line).unwrap();
                assert!(!line.contains("--yes"));
            }
        }
    }
}
