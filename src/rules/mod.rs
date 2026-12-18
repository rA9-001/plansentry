//! Rule registry. A rule inspects one resource change and pushes findings.
//! Rules handle both Terraform (azurerm) and Bicep/ARM attribute shapes.

mod aws;
mod azure;
mod generic;

use crate::change::ResourceChange;
use crate::finding::{Finding, Severity};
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
        azure::PUBLIC_ACCESS_ENABLED,
        azure::STORAGE_WEAKENED,
        azure::KEY_VAULT_NO_PURGE_PROTECTION,
        azure::SUBNET_REMOVED,
        azure::VNET_DNS_CHANGED,
        azure::WHATIF_UNSUPPORTED,
        aws::SG_OPEN_INGRESS,
    ]
}

pub(crate) fn finding(rule: &'static str, severity: Severity, rc: &ResourceChange, message: String) -> Finding {
    Finding {
        rule,
        severity,
        address: rc.address.clone(),
        resource_type: rc.resource_type.clone(),
        resource_id: rc.resource_id.clone(),
        message,
        evidence: None,
    }
}

/// A predicate became true in `after` that was not true in `before`
/// (a regression on update, or a risky value set on create).
pub(crate) fn became(rc: &ResourceChange, path: &str, pred: impl Fn(&Value) -> bool) -> bool {
    pred(rc.after_at(path)) && !pred(rc.before_at(path))
}

/// Case-insensitive string comparison on a JSON value.
pub(crate) fn is_str(v: &Value, s: &str) -> bool {
    v.as_str().is_some_and(|x| x.eq_ignore_ascii_case(s))
}

/// A string field plus its plural list form, e.g. `source_address_prefix` and
/// `source_address_prefixes`.
pub(crate) fn str_and_list<'a>(v: &'a Value, single: &str, plural: &str) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    if let Some(s) = v.get(single).and_then(Value::as_str)
        && !s.is_empty()
    {
        out.push(s);
    }
    if let Some(arr) = v.get(plural).and_then(Value::as_array) {
        out.extend(arr.iter().filter_map(Value::as_str));
    }
    out
}
