//! Parser for ARM what-if results, as printed by
//! `az deployment group what-if ... --no-pretty-print` (Bicep or ARM JSON templates).

use super::{ChangeSet, Diagnostic};
use crate::azure_id;
use crate::change::{Action, ResourceChange, Source};
use anyhow::{bail, Context};
use serde_json::Value;

pub fn parse(bytes: &[u8], keep_noise: bool) -> anyhow::Result<ChangeSet> {
    let root: Value = serde_json::from_slice(bytes)?;
    // The CLI prints the result flattened; the REST API nests it under `properties`.
    let body = if root.get("changes").is_some() { &root } else { root.get("properties").unwrap_or(&root) };
    if let Some(err) = root.get("error").or(body.get("error")).filter(|e| !e.is_null()) {
        let msg = err.get("message").and_then(Value::as_str).unwrap_or("unknown error");
        bail!("what-if reported an error: {msg}");
    }
    let changes = body
        .get("changes")
        .and_then(Value::as_array)
        .context("no `changes` array: expected the JSON output of `az deployment ... what-if --no-pretty-print`")?;
    let potential = body.get("potentialChanges").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);

    let mut noise = 0;
    let mut out = Vec::with_capacity(changes.len() + potential.len());
    for c in changes {
        out.push(parse_change(c, false, keep_noise, &mut noise));
    }
    for c in potential {
        out.push(parse_change(c, true, keep_noise, &mut noise));
    }
    let diagnostics = body
        .get("diagnostics")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|d| {
            let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
            Diagnostic { level: s("level"), code: s("code"), message: s("message"), target: Some(s("target")).filter(|t| !t.is_empty()) }
        })
        .collect();
    Ok(ChangeSet { source: Source::Whatif, tool_version: None, changes: out, noise, diagnostics })
}

fn parse_change(c: &Value, potential: bool, keep_noise: bool, noise: &mut usize) -> ResourceChange {
    let s = |k: &str| c.get(k).and_then(Value::as_str);
    let resource_id = s("resourceId").map(str::to_string);
    let before = c.get("before").cloned().unwrap_or(Value::Null);
    let after = c.get("after").cloned().unwrap_or(Value::Null);
    let resource_type = [&after, &before]
        .iter()
        .find_map(|v| v.get("type").and_then(Value::as_str).map(str::to_string))
        .or_else(|| resource_id.as_deref().and_then(azure_id::arm_type))
        .unwrap_or_else(|| "unknown".into());
    let address = resource_id
        .as_deref()
        .map(azure_id::short_address)
        .or_else(|| s("symbolicName").map(str::to_string))
        .unwrap_or_else(|| resource_type.clone());

    let change_type = s("changeType").unwrap_or("");
    let mut action = match change_type {
        "Create" => Action::Create,
        "Delete" => Action::Delete,
        // Deploy: redeployed, what-if cannot tell whether anything changes.
        "Modify" | "Deploy" => Action::Update,
        "NoChange" | "Ignore" => Action::NoOp,
        _ => Action::Unknown,
    };
    if change_type == "Modify" && !keep_noise {
        let delta = c.get("delta").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        if !delta.is_empty() && delta.iter().all(is_noise) {
            *noise += 1;
            action = Action::NoOp;
        }
    }
    ResourceChange {
        source: Source::Whatif,
        address,
        resource_type,
        resource_id,
        action,
        before,
        after,
        replace_reasons: Vec::new(),
        note: s("unsupportedReason").map(str::to_string),
        potential,
    }
}

/// What-if is notorious for reporting changes that are not real: read-only
/// properties, case differences in ids and locations, and empty values appearing or
/// disappearing. A delta entry is noise if it is one of those.
pub fn is_noise(d: &Value) -> bool {
    let kind = d.get("propertyChangeType").and_then(Value::as_str).unwrap_or("");
    if kind.eq_ignore_ascii_case("NoEffect") {
        return true;
    }
    if let Some(children) = d.get("children").and_then(Value::as_array).filter(|c| !c.is_empty()) {
        return children.iter().all(is_noise);
    }
    let before = d.get("before").unwrap_or(&Value::Null);
    let after = d.get("after").unwrap_or(&Value::Null);
    match kind {
        "Modify" => equivalent(before, after),
        "Create" => is_empty(after),
        "Delete" => is_empty(before),
        _ => false,
    }
}

fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

/// ARM compares ids, locations and most enum values case-insensitively, and
/// `West Europe` is the same location as `westeurope`.
fn equivalent(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => normalize(x) == normalize(y),
        _ => a == b,
    }
}

fn normalize(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).flat_map(char::to_lowercase).collect()
}

#[cfg(test)]
mod tests {
    use super::is_noise;
    use serde_json::json;

    #[test]
    fn noise_detection() {
        assert!(is_noise(&json!({"path": "location", "propertyChangeType": "Modify", "before": "West Europe", "after": "westeurope"})));
        assert!(is_noise(&json!({"path": "properties.provisioningState", "propertyChangeType": "NoEffect", "before": "Succeeded"})));
        assert!(is_noise(&json!({"path": "properties.ipRules", "propertyChangeType": "Delete", "before": []})));
        assert!(!is_noise(&json!({"path": "properties.httpsOnly", "propertyChangeType": "Modify", "before": true, "after": false})));
        assert!(!is_noise(&json!({"path": "properties.subnets", "propertyChangeType": "Array",
            "children": [{"path": "1", "propertyChangeType": "Delete", "before": {"name": "snet-db"}}]})));
    }
}
