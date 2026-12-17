use super::{finding, Rule};
use crate::finding::{Finding, Severity};
use crate::plan::{Action, ResourceChange};

/// Resources whose destruction loses data or identity that cannot be recreated.
const STATEFUL: &[&str] = &[
    // Azure
    "azurerm_resource_group",
    "azurerm_storage_account",
    "azurerm_storage_container",
    "azurerm_storage_share",
    "azurerm_managed_disk",
    "azurerm_mssql_server",
    "azurerm_mssql_database",
    "azurerm_mssql_managed_instance",
    "azurerm_postgresql_flexible_server",
    "azurerm_postgresql_flexible_server_database",
    "azurerm_mysql_flexible_server",
    "azurerm_mysql_flexible_database",
    "azurerm_cosmosdb_account",
    "azurerm_cosmosdb_sql_database",
    "azurerm_cosmosdb_sql_container",
    "azurerm_redis_cache",
    "azurerm_key_vault",
    "azurerm_key_vault_key",
    "azurerm_key_vault_secret",
    "azurerm_key_vault_certificate",
    "azurerm_recovery_services_vault",
    "azurerm_data_protection_backup_vault",
    "azurerm_log_analytics_workspace",
    "azurerm_container_registry",
    "azurerm_kubernetes_cluster",
    "azurerm_linux_virtual_machine",
    "azurerm_windows_virtual_machine",
    "azurerm_servicebus_namespace",
    "azurerm_eventhub_namespace",
    "azurerm_user_assigned_identity",
    "azurerm_dns_zone",
    "azurerm_private_dns_zone",
    // AWS
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_dynamodb_table",
    "aws_s3_bucket",
    "aws_ebs_volume",
    "aws_efs_file_system",
    "aws_elasticache_cluster",
    "aws_kms_key",
    "aws_route53_zone",
    "aws_eks_cluster",
];

/// Resources whose loss or replacement typically causes an outage
/// (changed IPs, dropped traffic, broken name resolution).
const OUTAGE_PRONE: &[&str] = &[
    "azurerm_public_ip",
    "azurerm_virtual_network",
    "azurerm_subnet",
    "azurerm_lb",
    "azurerm_application_gateway",
    "azurerm_frontdoor",
    "azurerm_cdn_frontdoor_profile",
    "azurerm_cdn_frontdoor_endpoint",
    "azurerm_firewall",
    "azurerm_virtual_network_gateway",
    "azurerm_private_endpoint",
    "azurerm_api_management",
    "aws_eip",
    "aws_lb",
    "aws_vpc",
    "aws_subnet",
    "aws_nat_gateway",
    "aws_cloudfront_distribution",
];

fn is_dns_record(t: &str) -> bool {
    (t.starts_with("azurerm_dns_") || t.starts_with("azurerm_private_dns_")) && t.ends_with("_record")
        || t == "aws_route53_record"
}

fn verb_and_reason(rc: &ResourceChange) -> Option<(&'static str, String)> {
    match rc.action() {
        Action::Delete => Some(("will be DESTROYED", String::new())),
        Action::Replace => {
            let reasons = rc.replace_reasons();
            let why = if reasons.is_empty() {
                String::new()
            } else {
                format!(" (forced by: {})", reasons.join(", "))
            };
            Some(("will be REPLACED (destroyed and recreated)", why))
        }
        _ => None,
    }
}

pub const DESTROY_STATEFUL: Rule = Rule {
    id: "destroy-stateful",
    description: "A resource holding data or identity is destroyed or replaced",
    check: |rc, out: &mut Vec<Finding>| {
        if !STATEFUL.contains(&rc.resource_type.as_str()) {
            return;
        }
        if let Some((verb, why)) = verb_and_reason(rc) {
            let extra = if rc.resource_type == "azurerm_resource_group" {
                " — everything inside the resource group is deleted too"
            } else {
                " — data loss is likely"
            };
            out.push(finding(
                "destroy-stateful",
                Severity::Critical,
                rc,
                format!("{} {verb}{why}{extra}", rc.resource_type),
            ));
        }
    },
};

pub const DESTROY_OUTAGE_PRONE: Rule = Rule {
    id: "destroy-outage-prone",
    description: "Networking/DNS resource destroyed or replaced (IP changes, traffic loss)",
    check: |rc, out: &mut Vec<Finding>| {
        let t = rc.resource_type.as_str();
        if !(OUTAGE_PRONE.contains(&t) || is_dns_record(t)) {
            return;
        }
        if let Some((verb, why)) = verb_and_reason(rc) {
            let extra = if t == "azurerm_public_ip" || t == "aws_eip" {
                " — the public IP address will change"
            } else if is_dns_record(t) {
                " — name resolution may break"
            } else {
                " — expect a traffic interruption"
            };
            out.push(finding("destroy-outage-prone", Severity::High, rc, format!("{t} {verb}{why}{extra}")));
        }
    },
};

pub const DESTROY_OTHER: Rule = Rule {
    id: "destroy",
    description: "Any other resource is destroyed or replaced",
    check: |rc, out: &mut Vec<Finding>| {
        let t = rc.resource_type.as_str();
        if STATEFUL.contains(&t) || OUTAGE_PRONE.contains(&t) || is_dns_record(t) {
            return;
        }
        if let Some((verb, why)) = verb_and_reason(rc) {
            out.push(finding("destroy", Severity::Medium, rc, format!("{t} {verb}{why}")));
        }
    },
};
