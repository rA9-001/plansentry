use super::ChangeSet;
use crate::change::{Action, ResourceChange, Source};
use serde::Deserialize;
use serde_json::Value;

// Only the fields we need are deserialized; the rest of a (possibly huge) plan is
// skipped without allocation.
#[derive(Deserialize)]
struct Plan {
    #[serde(default)]
    terraform_version: Option<String>,
    #[serde(default)]
    resource_changes: Vec<RawChange>,
}

#[derive(Deserialize)]
struct RawChange {
    address: String,
    #[serde(default)]
    mode: String,
    #[serde(rename = "type")]
    resource_type: String,
    change: RawInner,
}

#[derive(Deserialize)]
struct RawInner {
    actions: Vec<String>,
    #[serde(default)]
    before: Value,
    #[serde(default)]
    after: Value,
    #[serde(default)]
    replace_paths: Vec<Vec<Value>>,
}

pub fn parse(bytes: &[u8]) -> anyhow::Result<ChangeSet> {
    let plan: Plan = serde_json::from_slice(bytes)?;
    let changes = plan
        .resource_changes
        .into_iter()
        .filter(|rc| rc.mode.is_empty() || rc.mode == "managed")
        .map(|rc| ResourceChange {
            source: Source::Terraform,
            action: action(&rc.change.actions),
            resource_id: azure_id(&rc.change.before).or_else(|| azure_id(&rc.change.after)),
            replace_reasons: rc.change.replace_paths.iter().map(|p| path_string(p)).collect(),
            address: rc.address,
            resource_type: rc.resource_type,
            before: rc.change.before,
            after: rc.change.after,
            note: None,
            potential: false,
        })
        .collect();
    Ok(ChangeSet { source: Source::Terraform, tool_version: plan.terraform_version, changes, noise: 0, diagnostics: Vec::new() })
}

fn action(actions: &[String]) -> Action {
    let has = |s: &str| actions.iter().any(|x| x == s);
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

/// azurerm resources carry their Azure resource id in `id`.
fn azure_id(v: &Value) -> Option<String> {
    let id = v.get("id")?.as_str()?;
    id.get(..15).is_some_and(|p| p.eq_ignore_ascii_case("/subscriptions/")).then(|| id.to_string())
}

/// `[["network_rules", 0, "ip_rules"]]` -> `network_rules[0].ip_rules`
fn path_string(path: &[Value]) -> String {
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
}
