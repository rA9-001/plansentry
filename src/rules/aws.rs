//! Starter AWS rules — the engine is provider-agnostic; contributions welcome.

use super::azure::{classify_range, PortClass};
use super::{finding, Rule};
use crate::change::Source;
use crate::finding::{Finding, Severity};
use serde_json::Value;
use std::collections::BTreeSet;

fn is_open_cidr(v: &Value) -> bool {
    matches!(v.as_str(), Some("0.0.0.0/0" | "::/0"))
}

fn exposure(from: Option<i64>, to: Option<i64>, proto: Option<&str>) -> (String, Severity) {
    let (lo, hi) = if proto == Some("-1") {
        (0, u16::MAX)
    } else {
        (from.unwrap_or(0).clamp(0, 65535) as u16, to.unwrap_or(65535).clamp(0, 65535) as u16)
    };
    match classify_range(lo, hi) {
        PortClass::Sensitive(h) => (format!("allows {} from the internet", h.join(", ")), Severity::Critical),
        PortClass::Web => (format!("allows port {lo} from the internet"), Severity::Low),
        PortClass::Other => (format!("allows ports {lo}-{hi} from the internet"), Severity::Medium),
    }
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn exposures(rtype: &str, v: &Value) -> BTreeSet<(String, Severity)> {
    let mut out = BTreeSet::new();
    let ports = |r: &Value| {
        exposure(
            r.get("from_port").and_then(Value::as_i64),
            r.get("to_port").and_then(Value::as_i64),
            str_field(r, "ip_protocol").or(str_field(r, "protocol")),
        )
    };
    let any_open = |r: &Value, k: &str| r.get(k).and_then(Value::as_array).is_some_and(|a| a.iter().any(is_open_cidr));
    match rtype {
        "aws_vpc_security_group_ingress_rule" => {
            if v.get("cidr_ipv4").is_some_and(is_open_cidr) || v.get("cidr_ipv6").is_some_and(is_open_cidr) {
                out.insert(ports(v));
            }
        }
        "aws_security_group_rule" => {
            if str_field(v, "type") == Some("ingress") && (any_open(v, "cidr_blocks") || any_open(v, "ipv6_cidr_blocks")) {
                out.insert(ports(v));
            }
        }
        "aws_security_group" => {
            for r in v.get("ingress").and_then(Value::as_array).into_iter().flatten() {
                if any_open(r, "cidr_blocks") || any_open(r, "ipv6_cidr_blocks") {
                    out.insert(ports(r));
                }
            }
        }
        _ => {}
    }
    out
}

pub const SG_OPEN_INGRESS: Rule = Rule {
    id: "aws-sg-open-ingress",
    description: "Security group newly allows ingress from the internet",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.source != Source::Terraform || !rc.writes() || !rc.resource_type.starts_with("aws_") {
            return;
        }
        let before = exposures(&rc.resource_type, &rc.before);
        for (msg, sev) in exposures(&rc.resource_type, &rc.after).difference(&before) {
            out.push(finding("aws-sg-open-ingress", *sev, rc, msg.clone()));
        }
    },
};
