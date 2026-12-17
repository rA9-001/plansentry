use super::{became, finding, str_and_list, str_field, Rule};
use crate::finding::{Finding, Severity};
use crate::plan::{Action, ResourceChange};
use serde_json::Value;
use std::collections::BTreeSet;

// ---------- shared port helpers (also used by the AWS rules) ----------

/// Ports that should never be reachable from the whole internet.
pub(crate) const SENSITIVE_PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (445, "SMB"),
    (1433, "SQL Server"),
    (2375, "Docker API"),
    (2376, "Docker API"),
    (3306, "MySQL"),
    (3389, "RDP"),
    (5432, "PostgreSQL"),
    (5985, "WinRM"),
    (5986, "WinRM"),
    (6379, "Redis"),
    (6443, "Kubernetes API"),
    (9200, "Elasticsearch"),
    (10250, "Kubelet"),
    (27017, "MongoDB"),
];

/// Classifies an inclusive port range by how dangerous it is to expose.
pub(crate) fn classify_range(lo: u16, hi: u16) -> PortClass {
    if lo <= 1 && hi == u16::MAX {
        return PortClass::Sensitive(vec!["ALL ports".into()]);
    }
    let hits: Vec<String> = SENSITIVE_PORTS
        .iter()
        .filter(|(p, _)| (lo..=hi).contains(p))
        .map(|(p, n)| format!("{n}/{p}"))
        .collect();
    if !hits.is_empty() {
        PortClass::Sensitive(hits)
    } else if (lo == 80 || lo == 443) && lo == hi {
        PortClass::Web
    } else {
        PortClass::Other
    }
}

pub(crate) enum PortClass {
    Sensitive(Vec<String>),
    Web,
    Other,
}

fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let s = s.trim();
    if s == "*" {
        return Some((0, u16::MAX));
    }
    match s.split_once('-') {
        Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
        None => {
            let p = s.parse().ok()?;
            Some((p, p))
        }
    }
}

const OPEN_SOURCES: &[&str] = &["*", "0.0.0.0", "0.0.0.0/0", "internet", "any", "::/0"];

/// One internet-exposed inbound rule: (description, severity).
type Exposure = (String, Severity);

fn nsg_rule_exposures(rule: &Value) -> Vec<Exposure> {
    let eq = |k: &str, v: &str| str_field(rule, k).is_some_and(|x| x.eq_ignore_ascii_case(v));
    if !eq("direction", "Inbound") || !eq("access", "Allow") {
        return vec![];
    }
    let sources = str_and_list(rule, "source_address_prefix", "source_address_prefixes");
    let Some(src) = sources.iter().find(|s| OPEN_SOURCES.contains(&s.to_ascii_lowercase().as_str())) else {
        return vec![];
    };
    let name = str_field(rule, "name").unwrap_or("<unnamed>");
    str_and_list(rule, "destination_port_range", "destination_port_ranges")
        .into_iter()
        .filter_map(|p| {
            let (lo, hi) = parse_port_range(p)?;
            let (sev, what) = match classify_range(lo, hi) {
                PortClass::Sensitive(h) => (Severity::Critical, h.join(", ")),
                PortClass::Web => (Severity::Low, format!("port {p}")),
                PortClass::Other => (Severity::Medium, format!("port {p}")),
            };
            Some((format!("rule '{name}' allows {what} inbound from '{src}'"), sev))
        })
        .collect()
}

fn nsg_exposures(rc: &ResourceChange, v: &Value) -> BTreeSet<(String, Severity)> {
    if rc.resource_type == "azurerm_network_security_rule" {
        nsg_rule_exposures(v).into_iter().collect()
    } else {
        v.get("security_rule")
            .and_then(Value::as_array)
            .map(|rules| rules.iter().flat_map(nsg_rule_exposures).collect())
            .unwrap_or_default()
    }
}

pub const NSG_OPEN_INBOUND: Rule = Rule {
    id: "azure-nsg-open-inbound",
    description: "NSG rule newly allows inbound traffic from the internet",
    check: |rc, out: &mut Vec<Finding>| {
        let t = rc.resource_type.as_str();
        if !rc.writes() || !(t == "azurerm_network_security_rule" || t == "azurerm_network_security_group") {
            return;
        }
        let before = nsg_exposures(rc, &rc.change.before);
        for (msg, sev) in nsg_exposures(rc, &rc.change.after).difference(&before) {
            out.push(finding("azure-nsg-open-inbound", *sev, rc, msg.clone()));
        }
    },
};

// ---------- database firewall rules ----------

fn ipv4(s: &str) -> Option<u32> {
    s.parse::<std::net::Ipv4Addr>().ok().map(u32::from)
}

pub const DB_FIREWALL_OPEN: Rule = Rule {
    id: "azure-db-firewall-open",
    description: "Database firewall rule opens a very wide IP range",
    check: |rc, out: &mut Vec<Finding>| {
        const TYPES: &[&str] = &[
            "azurerm_mssql_firewall_rule",
            "azurerm_sql_firewall_rule",
            "azurerm_postgresql_flexible_server_firewall_rule",
            "azurerm_postgresql_firewall_rule",
            "azurerm_mysql_flexible_server_firewall_rule",
            "azurerm_mariadb_firewall_rule",
            "azurerm_redis_firewall_rule",
            "azurerm_synapse_firewall_rule",
        ];
        if !rc.writes() || !TYPES.contains(&rc.resource_type.as_str()) {
            return;
        }
        let range = |v: &Value| {
            Some((ipv4(str_field(v, "start_ip_address")?)?, ipv4(str_field(v, "end_ip_address")?)?))
        };
        let Some((start, end)) = range(&rc.change.after) else { return };
        if range(&rc.change.before) == Some((start, end)) {
            return; // unchanged
        }
        let (sev, msg) = if start == 0 && end == u32::MAX {
            (Severity::Critical, "firewall rule allows the ENTIRE internet (0.0.0.0 - 255.255.255.255)".to_string())
        } else if start == 0 && end == 0 {
            (
                Severity::Medium,
                "firewall rule enables 'Allow Azure services' — any Azure customer's resources can connect, not just yours".to_string(),
            )
        } else if end.saturating_sub(start) >= 1 << 24 {
            (Severity::High, format!("firewall rule allows {} addresses (wider than a /8)", end - start + 1))
        } else {
            return;
        };
        out.push(finding("azure-db-firewall-open", sev, rc, msg));
    },
};

// ---------- RBAC ----------

const PRIVILEGED_ROLES: &[(&str, &str)] = &[
    ("Owner", "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"),
    ("Contributor", "b24988ac-6180-42a0-ab88-20f7382dd24c"),
    ("User Access Administrator", "18d7d88d-d35e-4fb5-a5c3-7773c6b72448"),
    ("Role Based Access Control Administrator", "f58310d9-a9f6-439a-9e8d-f62e7b41a168"),
];

fn is_broad_scope(scope: &str) -> bool {
    let s = scope.trim_end_matches('/').to_ascii_lowercase();
    if s == "/" || s.starts_with("/providers/microsoft.management/managementgroups/") {
        return true;
    }
    // "/subscriptions/<id>" with nothing after it
    let parts: Vec<&str> = s.split('/').filter(|p| !p.is_empty()).collect();
    parts.len() == 2 && parts[0] == "subscriptions"
}

pub const PRIVILEGED_ROLE_ASSIGNMENT: Rule = Rule {
    id: "azure-privileged-role-assignment",
    description: "Owner/Contributor/access-admin role assigned",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.resource_type != "azurerm_role_assignment" || !matches!(rc.action(), Action::Create | Action::Replace) {
            return;
        }
        let a = &rc.change.after;
        let by_name = str_field(a, "role_definition_name");
        let by_id = str_field(a, "role_definition_id").map(str::to_ascii_lowercase);
        let Some((role, _)) = PRIVILEGED_ROLES.iter().find(|(n, g)| {
            by_name.is_some_and(|x| x.eq_ignore_ascii_case(n)) || by_id.as_deref().is_some_and(|id| id.ends_with(g))
        }) else {
            return;
        };
        let (sev, scope_txt) = match str_field(a, "scope") {
            Some(s) if is_broad_scope(s) => (Severity::Critical, format!("at broad scope '{s}'")),
            Some(s) => (Severity::High, format!("at scope '{s}'")),
            None => (Severity::High, "(scope not known until apply)".to_string()),
        };
        out.push(finding(
            "azure-privileged-role-assignment",
            sev,
            rc,
            format!("grants privileged role '{role}' {scope_txt}"),
        ));
    },
};

// ---------- storage accounts ----------

pub const STORAGE_WEAKENED: Rule = Rule {
    id: "azure-storage-weakened",
    description: "Storage account security setting weakened",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.resource_type != "azurerm_storage_account" || !rc.writes() {
            return;
        }
        let is_true = |v: &Value| v.as_bool() == Some(true);
        let is_false = |v: &Value| v.as_bool() == Some(false);
        let id = "azure-storage-weakened";
        if became(rc, "allow_nested_items_to_be_public", is_true) {
            out.push(finding(id, Severity::Medium, rc, "allow_nested_items_to_be_public = true — containers can be made anonymously readable".into()));
        }
        if became(rc, "https_traffic_only_enabled", is_false) || became(rc, "enable_https_traffic_only", is_false) {
            out.push(finding(id, Severity::High, rc, "HTTPS-only is disabled — unencrypted HTTP access allowed".into()));
        }
        if became(rc, "min_tls_version", |v| matches!(v.as_str(), Some("TLS1_0" | "TLS1_1"))) {
            out.push(finding(id, Severity::Medium, rc, "min_tls_version allows deprecated TLS 1.0/1.1".into()));
        }
        let before_pna = rc.change.before.get("public_network_access_enabled");
        let after_pna = rc.change.after.get("public_network_access_enabled");
        if before_pna.is_some_and(is_false) && after_pna.is_some_and(is_true) {
            out.push(finding(id, Severity::High, rc, "public network access is being RE-ENABLED".into()));
        }
    },
};

// ---------- key vault ----------

pub const KEY_VAULT_NO_PURGE_PROTECTION: Rule = Rule {
    id: "azure-keyvault-no-purge-protection",
    description: "Key Vault created without purge protection",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.resource_type != "azurerm_key_vault" || !rc.writes() {
            return;
        }
        if became(rc, "purge_protection_enabled", |v| v.as_bool() == Some(false)) {
            out.push(finding(
                "azure-keyvault-no-purge-protection",
                Severity::Low,
                rc,
                "purge_protection_enabled = false — deleted secrets/keys can be permanently purged".into(),
            ));
        }
    },
};
