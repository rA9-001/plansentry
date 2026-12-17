//! Data model for `terraform show -json` / `tofu show -json` plan output.
//! Only the fields we need are deserialized; everything else is skipped
//! without being allocated, which keeps large plans fast to load.

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
pub struct Plan {
    #[serde(default)]
    pub terraform_version: Option<String>,
    #[serde(default)]
    pub resource_changes: Vec<ResourceChange>,
}

#[derive(Debug, Deserialize)]
pub struct ResourceChange {
    pub address: String,
    #[serde(default)]
    pub mode: String,
    #[serde(rename = "type")]
    pub resource_type: String,
    pub change: Change,
}

#[derive(Debug, Deserialize)]
pub struct Change {
    pub actions: Vec<String>,
    #[serde(default)]
    pub before: Value,
    #[serde(default)]
    pub after: Value,
    #[serde(default)]
    pub replace_paths: Vec<Vec<Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    NoOp,
    Read,
    Create,
    Update,
    Delete,
    Replace,
    Forget,
}

impl ResourceChange {
    pub fn action(&self) -> Action {
        let a = &self.change.actions;
        let has = |s: &str| a.iter().any(|x| x == s);
        if has("delete") && has("create") {
            Action::Replace
        } else if has("delete") {
            Action::Delete
        } else if has("create") {
            Action::Create
        } else if has("update") {
            Action::Update
        } else if has("forget") {
            Action::Forget
        } else if has("read") {
            Action::Read
        } else {
            Action::NoOp
        }
    }

    pub fn is_managed(&self) -> bool {
        self.mode.is_empty() || self.mode == "managed"
    }

    /// True when the resource will exist after apply with new/changed attributes.
    pub fn writes(&self) -> bool {
        matches!(self.action(), Action::Create | Action::Update | Action::Replace)
    }

    /// Attributes forcing a replacement, formatted like `network_rules[0].ip_rules`.
    pub fn replace_reasons(&self) -> Vec<String> {
        self.change
            .replace_paths
            .iter()
            .map(|path| {
                let mut s = String::new();
                for seg in path {
                    match seg {
                        Value::Number(n) => s.push_str(&format!("[{n}]")),
                        Value::String(k) => {
                            if !s.is_empty() {
                                s.push('.');
                            }
                            s.push_str(k);
                        }
                        _ => {}
                    }
                }
                s
            })
            .collect()
    }
}
