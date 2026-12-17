//! Rule registry. A rule inspects one resource change and pushes findings.

mod aws;
mod azure;
mod generic;

use crate::finding::{Finding, Severity};
use crate::plan::ResourceChange;
use serde_json::Value;

pub type RuleFn = fn(&ResourceChange, &mut Vec<Finding>);

pub struct Rule {
    pub id: &'static str,
    pub description: &'static str,
    pub check: RuleFn,
}

pub fn all() -> &'static [Rule] {
    &[
        generic::DESTROY_STATEFUL,
        generic::DESTROY_OUTAGE_PRONE,
        generic::DESTROY_OTHER,
        azure::NSG_OPEN_INBOUND,
        azure::DB_FIREWALL_OPEN,
        azure::PRIVILEGED_ROLE_ASSIGNMENT,
        azure::STORAGE_WEAKENED,
        azure::KEY_VAULT_NO_PURGE_PROTECTION,
        aws::SG_OPEN_INGRESS,
    ]
}

pub(crate) fn finding(rule: &'static str, sev: Severity, rc: &ResourceChange, msg: String) -> Finding {
    Finding { rule, severity: sev, address: rc.address.clone(), message: msg }
}

/// A predicate became true in `after` that was not true in `before`
/// (i.e. a regression, or a risky value set on create).
pub(crate) fn became(rc: &ResourceChange, key: &str, pred: impl Fn(&Value) -> bool) -> bool {
    let after = rc.change.after.get(key).unwrap_or(&Value::Null);
    let before = rc.change.before.get(key).unwrap_or(&Value::Null);
    pred(after) && !pred(before)
}

pub(crate) fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Collect a string field plus its plural list form, e.g. `source_address_prefix`
/// and `source_address_prefixes`, as used by azurerm.
pub(crate) fn str_and_list<'a>(v: &'a Value, single: &str, plural: &str) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    if let Some(s) = str_field(v, single)
        && !s.is_empty()
    {
        out.push(s);
    }
    if let Some(arr) = v.get(plural).and_then(Value::as_array) {
        out.extend(arr.iter().filter_map(Value::as_str));
    }
    out
}
