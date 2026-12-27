//! Read only the fields needed for a standard BaoTa Docker reverse proxy.
//! Never use template values or paths from panel JSON as Nginx directives.
use anyhow::{Context, Result, ensure};
use serde_json::Value;

pub struct Project {
    value: Value,
    original: String,
    pub ssl: bool,
    pub ipv6: bool,
}

impl Project {
    pub fn parse(data: &[u8], host: &str, names: &[String]) -> Result<Self> {
        let value: Value = serde_json::from_slice(data).context("宝塔项目配置无效")?;
        let port = &value["https_port"];
        ensure!(
            value["type"] == "proxy"
                && value["site_name"] == host
                && (port == "443" || port.as_u64() == Some(443)),
            "宝塔项目或端口不匹配"
        );
        let mut domains: Vec<String> = serde_json::from_value(value["domain_list"].clone())?;
        domains.iter_mut().for_each(|n| n.make_ascii_lowercase());
        domains.sort();
        ensure!(
            domains == names && domains.iter().any(|d| d == host),
            "宝塔绑定的域名与授权不一致"
        );
        let ssl = value["ssl_info"]["ssl_status"]
            .as_bool()
            .context("缺少宝塔 SSL 开关")?;
        let ipv6 = value["ipv6_status"]
            .as_bool()
            .context("缺少宝塔 IPv6 开关")?;
        Ok(Self {
            value,
            original: std::str::from_utf8(data)?.to_owned(),
            ssl,
            ipv6,
        })
    }

    pub fn ssl_template(&self) -> Option<&str> {
        self.value["ssl_info"]["ssl_conf"].as_str()
    }

    pub fn enabled(mut self, ipv6: bool) -> Result<Vec<u8>> {
        ensure!(!self.ipv6 || ipv6, "不能关闭已有 IPv6 监听");
        // Do not reserialize proxy_info, secrets, escaped templates or numbers.
        // Reject ambiguous keys rather than selecting a nested occurrence.
        for (key, change) in [
            ("ssl_status", !self.ssl),
            ("ipv6_status", ipv6 && !self.ipv6),
        ] {
            if !change {
                continue;
            }
            let literal = format!("\"{key}\"");
            let mut parts = self.original.match_indices(&literal);
            let (start, _) = parts.next().context("缺少开关")?;
            ensure!(parts.next().is_none(), "宝塔开关字段重复");
            let tail = self.original[start + literal.len()..]
                .trim_start()
                .strip_prefix(':')
                .context("开关格式异常")?
                .trim_start();
            ensure!(tail.starts_with("false"), "开关类型异常");
            let start = self.original.len() - tail.len();
            self.original.replace_range(start..start + 5, "true");
        }
        self.value["ssl_info"]["ssl_status"] = true.into();
        self.value["ipv6_status"] = ipv6.into();
        ensure!(
            serde_json::from_str::<Value>(&self.original)? == self.value,
            "宝塔项目有意外变更"
        );
        Ok(self.original.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn change_only_the_switch_bytes() -> Result<()> {
        let source = r#"{ "site_name":"a.test", "type":"proxy","https_port":443, "domain_list":["a.test"], "ssl_info":{"ssl_status" : false}, "ipv6_status":false, "info":1.00 }"#;
        let parse = |s: &str| Project::parse(s.as_bytes(), "a.test", &["a.test".into()]);
        assert_eq!(
            parse(source)?.enabled(false)?,
            source.replacen("false", "true", 1).as_bytes()
        );
        assert!(
            parse(&source.replace("\"info\":1.00", "\"ssl_status\":false"))?
                .enabled(false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn preserve_proxy_and_force_https_and_require_exact_binding() -> Result<()> {
        let mut doc = json!({"type":"proxy","site_name":"a.test","domain_list":["a.test"],"https_port":"443",
            "ipv6_status":false,"ssl_info":{"ssl_status":false,"force_https":false},
            "proxy_info":[{"target":"http://127.0.0.1:8808"}],"http_block":"underscores_in_headers on;"});
        let parse =
            |v: &Value| Project::parse(&serde_json::to_vec(v)?, "a.test", &["a.test".into()]);
        let project = parse(&doc)?;
        assert!(project.ssl_template().is_none());
        assert!(!project.ssl && !project.ipv6);
        let result: Value = serde_json::from_slice(&project.enabled(true)?)?;
        doc["ssl_info"]["ssl_status"] = true.into();
        doc["ipv6_status"] = true.into();
        assert_eq!(result, doc);
        assert!(parse(&result)?.enabled(false).is_err());
        for (field, wrong) in [
            ("site_name", json!("other.test")),
            ("domain_list", json!(["a.test", "other.test"])),
            ("https_port", json!(8443)),
            ("type", json!("other")),
            ("ssl_info", json!({})),
        ] {
            let mut bad = doc.clone();
            bad[field] = wrong;
            assert!(parse(&bad).is_err());
        }
        Ok(())
    }
}
