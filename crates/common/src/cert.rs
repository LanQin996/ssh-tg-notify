use serde::{Deserialize, Serialize};

// Never forward local paths, OS errors or certificate contents to the controller.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocalIssue {
    ConfigMissing,
    PanelSslDrift,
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
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields, tag = "result", rename_all = "snake_case")]
pub enum Reply {
    Sites { sites: Vec<Site> },
    Csr { csr: String },
    Done { state: String, fingerprint: String },
    // Only a category crosses the socket, never stderr, a path or PEM data.
    PreflightFailed { home: bool },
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
