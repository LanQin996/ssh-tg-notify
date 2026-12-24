use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub id: String,
    pub names: Vec<String>,
    pub expires: i64,
    pub fingerprint: String,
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
    Wait,
    Denied,
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_ipc() {
        for raw in [r#"{"op":"shell"}"#, r#"{"op":"install","path":"extra"}"#] {
            assert!(serde_json::from_str::<Request>(raw).is_err())
        }
    }
}
