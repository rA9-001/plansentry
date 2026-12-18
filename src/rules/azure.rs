use super::{became, finding, is_str, str_and_list, Rule};
use crate::azure_id;
use crate::change::{at, Action, ResourceChange, Source};
use crate::finding::{Finding, Severity};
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

pub(crate) enum PortClass {
    Sensitive(Vec<String>),
    Web,
    Other,
}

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

// ---------- NSG rules ----------

const OPEN_SOURCES: &[&str] = &["*", "0.0.0.0", "0.0.0.0/0", "internet", "any", "::/0"];

/// Attribute names of an NSG rule in azurerm vs ARM.
struct NsgKeys {
    src: &'static str,
    srcs: &'static str,
    port: &'static str,
    ports: &'static str,
}
const TF_NSG: NsgKeys = NsgKeys {
    src: "source_address_prefix",
    srcs: "source_address_prefixes",
    port: "destination_port_range",
    ports: "destination_port_ranges",
};
const ARM_NSG: NsgKeys = NsgKeys {
    src: "sourceAddressPrefix",
    srcs: "sourceAddressPrefixes",
    port: "destinationPortRange",
    ports: "destinationPortRanges",
};

/// One internet-exposed inbound rule: (description, severity).
type Exposure = (String, Severity);

fn rule_exposures(name: &str, props: &Value, k: &NsgKeys) -> Vec<Exposure> {
    if !is_str(at(props, "direction"), "Inbound") || !is_str(at(props, "access"), "Allow") {
        return vec![];
    }
    let sources = str_and_list(props, k.src, k.srcs);
    let Some(src) = sources.iter().find(|s| OPEN_SOURCES.contains(&s.to_ascii_lowercase().as_str())) else {
        return vec![];
    };
    str_and_list(props, k.port, k.ports)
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

fn name_of(v: &Value) -> &str {
    let n = v.get("name").and_then(Value::as_str).unwrap_or("<unnamed>");
    n.rsplit('/').next().unwrap_or(n) // ARM child names can be "nsg/rule"
}

fn nsg_exposures(rc: &ResourceChange, v: &Value) -> BTreeSet<Exposure> {
    let mut out = BTreeSet::new();
    let each = |rules: &Value| rules.as_array().cloned().unwrap_or_default();
    match rc.source {
        Source::Terraform if rc.is_type("azurerm_network_security_rule") => out.extend(rule_exposures(name_of(v), v, &TF_NSG)),
        Source::Terraform => {
            for r in each(at(v, "security_rule")) {
                out.extend(rule_exposures(name_of(&r), &r, &TF_NSG));
            }
        }
        Source::Whatif if rc.is_type("Microsoft.Network/networkSecurityGroups/securityRules") => {
            out.extend(rule_exposures(name_of(v), at(v, "properties"), &ARM_NSG))
        }
        Source::Whatif => {
            for r in each(at(v, "properties.securityRules")) {
                out.extend(rule_exposures(name_of(&r), at(&r, "properties"), &ARM_NSG));
            }
        }
    }
    out
}

pub const NSG_OPEN_INBOUND: Rule = Rule {
    id: "azure-nsg-open-inbound",
    description: "NSG rule newly allows inbound traffic from the internet",
    check: |rc, out: &mut Vec<Finding>| {
        const TYPES: &[&str] = &[
            "azurerm_network_security_rule",
            "azurerm_network_security_group",
            "Microsoft.Network/networkSecurityGroups",
            "Microsoft.Network/networkSecurityGroups/securityRules",
        ];
        if !rc.writes() || !rc.type_in(TYPES) {
            return;
        }
        let before = nsg_exposures(rc, &rc.before);
        for (msg, sev) in nsg_exposures(rc, &rc.after).difference(&before) {
            out.push(finding("azure-nsg-open-inbound", *sev, rc, msg.clone()));
        }
    },
};

// ---------- database firewall rules ----------

fn ipv4(v: &Value) -> Option<u32> {
    v.as_str()?.parse::<std::net::Ipv4Addr>().ok().map(u32::from)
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
            "Microsoft.Sql/servers/firewallRules",
            "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules",
            "Microsoft.DBforPostgreSQL/servers/firewallRules",
            "Microsoft.DBforMySQL/flexibleServers/firewallRules",
            "Microsoft.DBforMariaDB/servers/firewallRules",
            "Microsoft.Cache/redis/firewallRules",
            "Microsoft.Synapse/workspaces/firewallRules",
        ];
        if !rc.writes() || !rc.type_in(TYPES) {
            return;
        }
        let start = rc.path("start_ip_address", "properties.startIpAddress");
        let end = rc.path("end_ip_address", "properties.endIpAddress");
        let range = |v: &Value| Some((ipv4(at(v, start))?, ipv4(at(v, end))?));
        let Some((lo, hi)) = range(&rc.after) else { return };
        if range(&rc.before) == Some((lo, hi)) {
            return; // unchanged
        }
        let (sev, msg) = if lo == 0 && hi == u32::MAX {
            (Severity::Critical, "firewall rule allows the ENTIRE internet (0.0.0.0 - 255.255.255.255)".to_string())
        } else if lo == 0 && hi == 0 {
            (
                Severity::Medium,
                "firewall rule enables 'Allow Azure services' — any Azure customer's resources can connect, not just yours".to_string(),
            )
        } else if hi.saturating_sub(lo) >= 1 << 24 {
            (Severity::High, format!("firewall rule allows {} addresses (wider than a /8)", hi - lo + 1))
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
    if s.is_empty() || s.starts_with("/providers/microsoft.management/managementgroups/") {
        return true;
    }
    let parts: Vec<&str> = s.split('/').filter(|p| !p.is_empty()).collect();
    parts.len() == 2 && parts[0] == "subscriptions"
}

pub const PRIVILEGED_ROLE_ASSIGNMENT: Rule = Rule {
    id: "azure-privileged-role-assignment",
    description: "Owner/Contributor/access-admin role assigned",
    check: |rc, out: &mut Vec<Finding>| {
        if !rc.type_in(&["azurerm_role_assignment", "Microsoft.Authorization/roleAssignments"])
            || !matches!(rc.action, Action::Create | Action::Replace)
        {
            return;
        }
        let (name, def_id, scope) = match rc.source {
            Source::Terraform => (
                rc.after_at("role_definition_name").as_str(),
                rc.after_at("role_definition_id").as_str(),
                rc.after_at("scope").as_str().map(str::to_string),
            ),
            Source::Whatif => (
                None,
                rc.after_at("properties.roleDefinitionId").as_str(),
                rc.after_at("properties.scope")
                    .as_str()
                    .map(str::to_string)
                    .or_else(|| rc.resource_id.as_deref().and_then(azure_id::role_assignment_scope)),
            ),
        };
        let def_id = def_id.map(str::to_ascii_lowercase);
        let Some((role, _)) = PRIVILEGED_ROLES.iter().find(|(n, guid)| {
            name.is_some_and(|x| x.eq_ignore_ascii_case(n)) || def_id.as_deref().is_some_and(|id| id.ends_with(guid))
        }) else {
            return;
        };
        let (sev, scope_txt) = match scope {
            Some(s) if is_broad_scope(&s) => (Severity::Critical, format!("at broad scope '{s}'")),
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

// ---------- public network access (any Azure resource) ----------

pub const PUBLIC_ACCESS_ENABLED: Rule = Rule {
    id: "azure-public-access-enabled",
    description: "Public network access re-enabled, or network firewall default changed from Deny to Allow",
    check: |rc, out: &mut Vec<Finding>| {
        if !rc.writes() {
            return;
        }
        let id = "azure-public-access-enabled";
        let deny_to_allow = |path: &str| is_str(rc.before_at(path), "Deny") && is_str(rc.after_at(path), "Allow");
        let acl_msg = "network firewall default action changes from Deny to Allow — all networks can reach it";
        match rc.source {
            Source::Terraform => {
                if !rc.resource_type.starts_with("azurerm_") {
                    return;
                }
                let p = "public_network_access_enabled";
                if rc.before_at(p).as_bool() == Some(false) && rc.after_at(p).as_bool() == Some(true) {
                    out.push(finding(id, Severity::High, rc, "public network access is being RE-ENABLED".into()));
                }
                let mut acl_paths = vec!["network_rules.0.default_action", "network_acls.0.default_action"];
                if rc.is_type("azurerm_storage_account_network_rules") {
                    acl_paths.push("default_action");
                }
                if acl_paths.into_iter().any(deny_to_allow) {
                    out.push(finding(id, Severity::High, rc, acl_msg.into()));
                }
            }
            Source::Whatif => {
                let p = "properties.publicNetworkAccess";
                if is_str(rc.before_at(p), "Disabled") && is_str(rc.after_at(p), "Enabled") {
                    out.push(finding(id, Severity::High, rc, "public network access is being RE-ENABLED".into()));
                }
                if deny_to_allow("properties.networkAcls.defaultAction") {
                    out.push(finding(id, Severity::High, rc, acl_msg.into()));
                }
            }
        }
    },
};

// ---------- storage accounts ----------

pub const STORAGE_WEAKENED: Rule = Rule {
    id: "azure-storage-weakened",
    description: "Storage account security setting weakened",
    check: |rc, out: &mut Vec<Finding>| {
        if !rc.writes() || !rc.type_in(&["azurerm_storage_account", "Microsoft.Storage/storageAccounts"]) {
            return;
        }
        let is_true = |v: &Value| v.as_bool() == Some(true);
        let is_false = |v: &Value| v.as_bool() == Some(false);
        let old_tls = |v: &Value| is_str(v, "TLS1_0") || is_str(v, "TLS1_1");
        let (blob_public, https, tls): (&str, &[&str], &str) = match rc.source {
            Source::Terraform => (
                "allow_nested_items_to_be_public",
                &["https_traffic_only_enabled", "enable_https_traffic_only"],
                "min_tls_version",
            ),
            Source::Whatif => (
                "properties.allowBlobPublicAccess",
                &["properties.supportsHttpsTrafficOnly"],
                "properties.minimumTlsVersion",
            ),
        };
        let id = "azure-storage-weakened";
        if became(rc, blob_public, is_true) {
            out.push(finding(id, Severity::Medium, rc, "blob public access allowed — containers can be made anonymously readable".into()));
        }
        if https.iter().any(|p| became(rc, p, is_false)) {
            out.push(finding(id, Severity::High, rc, "HTTPS-only is disabled — unencrypted HTTP access allowed".into()));
        }
        if became(rc, tls, old_tls) {
            out.push(finding(id, Severity::Medium, rc, "minimum TLS version allows deprecated TLS 1.0/1.1".into()));
        }
    },
};

// ---------- key vault ----------

pub const KEY_VAULT_NO_PURGE_PROTECTION: Rule = Rule {
    id: "azure-keyvault-no-purge-protection",
    description: "Key Vault created without purge protection",
    check: |rc, out: &mut Vec<Finding>| {
        if !rc.writes() || !rc.type_in(&["azurerm_key_vault", "Microsoft.KeyVault/vaults"]) {
            return;
        }
        let unprotected = match rc.source {
            Source::Terraform => became(rc, "purge_protection_enabled", |v| v.as_bool() == Some(false)),
            // ARM only accepts `true` or an absent value here.
            Source::Whatif => {
                rc.action == Action::Create && rc.after_at("properties.enablePurgeProtection").as_bool() != Some(true)
            }
        };
        if unprotected {
            out.push(finding(
                "azure-keyvault-no-purge-protection",
                Severity::Low,
                rc,
                "purge protection is off — deleted secrets/keys can be permanently purged".into(),
            ));
        }
    },
};

// ---------- virtual network subnets ----------

pub const SUBNET_REMOVED: Rule = Rule {
    id: "azure-subnet-removed",
    description: "Subnet removed from a virtual network's inline subnet list",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.action != Action::Update || !rc.type_in(&["azurerm_virtual_network", "Microsoft.Network/virtualNetworks"]) {
            return;
        }
        let path = rc.path("subnet", "properties.subnets");
        // Terraform: an unknown/computed subnet list says nothing about removals.
        if rc.source == Source::Terraform && rc.after_at(path).is_null() {
            return;
        }
        let names = |v: &Value| -> BTreeSet<String> {
            at(v, path)
                .as_array()
                .map(|a| a.iter().map(|s| name_of(s).to_string()).collect())
                .unwrap_or_default()
        };
        let after = names(&rc.after);
        for gone in names(&rc.before).difference(&after) {
            out.push(finding(
                "azure-subnet-removed",
                Severity::High,
                rc,
                format!(
                    "subnet '{gone}' is missing from the subnet list and will be DELETED — \
                     everything in it loses connectivity (or the deployment fails if it is in use)"
                ),
            ));
        }
    },
};

// ---------- what-if blind spots ----------

pub const WHATIF_UNSUPPORTED: Rule = Rule {
    id: "whatif-unsupported",
    description: "What-if cannot predict the change for this resource",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.source != Source::Whatif || rc.action != Action::Unknown {
            return;
        }
        let why = rc.note.as_deref().map(|r| format!(": {r}")).unwrap_or_default();
        out.push(finding("whatif-unsupported", Severity::Info, rc, format!("what-if cannot predict this change{why}")));
    },
};

// ---------- VNet DNS servers ----------

pub const VNET_DNS_CHANGED: Rule = Rule {
    id: "azure-vnet-dns-changed",
    description: "Virtual network's DNS servers change (affects name resolution for everything in it)",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.action != Action::Update || !rc.type_in(&["azurerm_virtual_network", "Microsoft.Network/virtualNetworks"]) {
            return;
        }
        let path = rc.path("dns_servers", "properties.dhcpOptions.dnsServers");
        if rc.source == Source::Terraform && rc.after_at(path).is_null() {
            return; // unknown until apply
        }
        let servers = |v: &Value| -> Vec<String> {
            at(v, path).as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
        };
        let (before, after) = (servers(&rc.before), servers(&rc.after));
        if before == after {
            return;
        }
        let show = |s: &[String]| if s.is_empty() { "Azure-provided DNS".to_string() } else { s.join(", ") };
        out.push(finding(
            "azure-vnet-dns-changed",
            Severity::Medium,
            rc,
            format!(
                "DNS servers change from {} to {}: name resolution for everything in this VNet, including private endpoints, follows the new servers",
                show(&before),
                show(&after)
            ),
        ));
    },
};
