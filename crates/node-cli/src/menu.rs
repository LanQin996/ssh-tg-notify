use super::*;
use components::{Component, Health, Operation};
// Fixed entries only. Menu and typed commands share the exact same validation.
type Items = &'static [(&'static str, &'static str)];
const PAGES: &[(&str, Items)] = &[
    (
        "状态与自检",
        &[
            ("查看运行状态", "status"),
            ("执行本机自检", "doctor"),
            ("脱敏诊断报告", "doctor --json"),
        ],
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
            ("部署环境预检", "cert preflight"),
            ("上游公开信任证书迁移（本机确认）", "cert trust"),
            ("恢复未完成的证书事务（本机确认）", "cert recover"),
            ("一键检查与修复全部已授权站点", "cert auto"),
            ("预览历史 HTTPS 迁移（只读）", "cert migrate"),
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
            ("重新配对证书（自动发现 DNS）", "cert repair"),
            ("关联已有 SSH 和证书节点（保留原凭据）", "cert associate"),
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
    ("组件管理", &[]),
    (
        "卸载组件",
        &[
            ("卸载 SSH 监控", "uninstall ssh"),
            ("卸载证书组件", "uninstall cert"),
            ("卸载本地管理工具", "uninstall cli"),
            ("一键卸载全部组件（保留配对和配置）", "uninstall all"),
            ("彻底卸载并清理配置（需重新配对）", "uninstall all --purge"),
        ],
    ),
];
fn select<S: std::fmt::Display, T>(entries: &[(S, T)], back: &str) -> Result<Option<usize>> {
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
fn component_menu() -> Result<()> {
    require_root()?;
    let rows = components::inventory();
    let mut options = Vec::new();
    for (target, health) in rows {
        let label = match health {
            Health::Missing => "补装",
            Health::Retained => "按原配对恢复",
            Health::Running => "重新安装",
            _ => "修复异常组件",
        };
        options.push((
            format!("{label} · {}", target.label()),
            Action::Components(target.action(health)),
        ));
    }
    options.push((
        "检查组件完整性（对照已验签缓存）".into(),
        Action::Components(Operation::Check),
    ));
    options.push((
        "查看 Fail2ban 防护".into(),
        Action::Fail2ban(Protection::Status),
    ));
    options.push((
        "启用 Fail2ban 防护".into(),
        Action::Fail2ban(Protection::Enable),
    ));
    if let Some(i) = select(&options, "返回")? {
        execute(options.remove(i).1, false)?
    }
    Ok(())
}
fn quick_install(title: &str) -> Result<bool> {
    let target = match title {
        "SSH 登录监控" => Component::Ssh,
        "SSL 证书管理" | "网站授权管理" => Component::Cert,
        _ => return Ok(false),
    };
    let health = target.health();
    if health.absent() {
        println!("{} 尚未安装。", target.label());
        execute(Action::Components(target.action(health)), false)?;
        return Ok(true);
    }
    if health == Health::Incomplete {
        println!("安装不完整或无权读取配置，请用 sudo 进入组件管理检查。")
    }
    Ok(false)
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
        if page.0 == "组件管理" {
            if let Err(err) = component_menu() {
                eprintln!("操作未完成：{err:#}")
            }
            continue;
        }
        match quick_install(page.0) {
            Ok(true) => continue,
            Ok(false) => (),
            Err(e) => {
                eprintln!("操作未完成：{e:#}");
                continue;
            }
        }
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
            || (matches!(
                line,
                "uninstall cli" | "uninstall all" | "uninstall all --purge"
            ) && !Path::new(maintenance::HOME).join("lanqin-node").exists())
        {
            return Ok(());
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn component_management_precedes_uninstall() {
        assert_eq!(PAGES[9].0, "组件管理");
        assert_eq!(PAGES[10].0, "卸载组件");
        assert_eq!(PAGES[10].1[3].1, "uninstall all");
        assert_eq!(PAGES[10].1[4].1, "uninstall all --purge");
        for line in [
            "components list",
            "components check",
            "components install cert",
            "components repair ssh",
        ] {
            command(line).unwrap();
        }
        for line in [
            "components repair all",
            "components repair",
            "components install shell",
        ] {
            assert!(command(line).is_err())
        }
    }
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
