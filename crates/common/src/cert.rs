use serde::{Deserialize, Serialize};

// Never forward local paths, OS errors or certificate contents to the controller.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocalIssue {
    ConfigMissing,
    PanelSslDrift,
    LegacyHttpsMigration,
    FileMissing,
    PermissionDenied,
    ValidationFailed,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub id: String,
    pub names: Vec<String>,
    pub expires: i64,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first_issue: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_issue: Option<LocalIssue>,
}
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub site: String,
    pub order: String,
    pub state: String,
    pub days: u8,
    pub stage: bool,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields, tag = "op", rename_all = "snake_case")]
pub enum Request {
    List,
    Prepare { task: Task },
    Install { task: Task, chain: String },
}
// No untrusted strings in diagnostics: the controller is not necessarily
// authorized to know the names of other virtual hosts on this node.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NginxIssue {
    DnsResolutionFailed,
    ConfigInvalid,
    PermissionDenied,
    SandboxRestricted,
    ProtectedHome,
    BinaryNotFound,
    PreflightTimeout,
    ReloadFailed,
}

impl std::fmt::Display for NginxIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.details().0)
    }
}
impl std::error::Error for NginxIssue {}

impl NginxIssue {
    pub fn details(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::DnsResolutionFailed => (
                "nginx_dns_resolution_failed",
                "Nginx 上游域名解析失败",
                "检查全部站点的上游域名、系统 DNS 及隔离策略",
            ),
            Self::ConfigInvalid => (
                "nginx_config_invalid",
                "Nginx 配置检查失败",
                "检查全局配置及包含的站点文件",
            ),
            Self::PermissionDenied => (
                "nginx_permission_denied",
                "Nginx 文件访问被拒绝",
                "核对文件权限、所有者和路径",
            ),
            Self::SandboxRestricted => (
                "nginx_sandbox_restricted",
                "Nginx 隔离服务受限或无法启动",
                "检查 systemd-run、隔离目录和网络策略",
            ),
            Self::ProtectedHome => (
                "nginx_protected_home",
                "Nginx 引用了 ProtectHome 保护的路径",
                "请在本机执行 sudo lanqin-node cert trust 检查上游信任证书",
            ),
            Self::BinaryNotFound => (
                "nginx_binary_not_found",
                "找不到宝塔 Nginx",
                "检查本机 Nginx 安装路径",
            ),
            Self::PreflightTimeout => (
                "nginx_preflight_timeout",
                "Nginx 配置检查超时",
                "检查解析延迟及磁盘负载",
            ),
            Self::ReloadFailed => (
                "nginx_reload_failed",
                "Nginx 重载或 HTTPS 指纹验证失败",
                "核对回滚结果、Nginx 状态及本机 HTTPS 证书",
            ),
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields, tag = "result", rename_all = "snake_case")]
pub enum Reply {
    Sites {
        sites: Vec<Site>,
    },
    Csr {
        csr: String,
    },
    Done {
        state: String,
        fingerprint: String,
    },
    // Only a category crosses the socket, never stderr, a path or PEM data.
    PreflightFailed {
        home: bool,
    },
    NginxFailed {
        issue: NginxIssue,
        // None: no transaction started. Otherwise the rollback outcome.
        rolled_back: Option<bool>,
    },
    Wait,
    Denied,
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_issue_is_explicit_and_old_reports_are_unchanged() {
        let original = serde_json::json!({
            "id": "example", "names": ["www.example.test"],
            "expires": 1800000000, "fingerprint": "a".repeat(64)
        });
        let mut site: Site = serde_json::from_value(original.clone()).unwrap();
        assert!(!site.first_issue);
        assert_eq!(serde_json::to_value(&site).unwrap(), original);
        site.first_issue = true;
        site.expires = 0;
        site.fingerprint.clear();
        assert_eq!(serde_json::to_value(site).unwrap()["first_issue"], true);
    }

    #[test]
    fn unavailable_grants_stay_in_the_inventory() {
        let mut report = serde_json::json!({
            "id": "site1", "names": ["example.test"], "expires": 0,
            "fingerprint": "", "local_issue": "config_missing"
        });
        let site: Site = serde_json::from_value(report.clone()).unwrap();
        assert_eq!(site.local_issue, Some(LocalIssue::ConfigMissing));
        assert_eq!(serde_json::to_value(site).unwrap(), report);
        report["local_issue"] = "/private/path".into();
        assert!(serde_json::from_value::<Site>(report).is_err());
    }

    #[test]
    fn fixed_ipc() {
        for raw in [
            r#"{"op":"shell"}"#,
            r#"{"op":"trust"}"#,
            r#"{"op":"auto"}"#,
            r#"{"op":"recover"}"#,
            r#"{"op":"install","path":"extra"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(raw).is_err())
        }
    }
}
