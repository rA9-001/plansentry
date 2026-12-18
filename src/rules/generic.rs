use super::{finding, Rule};
use crate::change::{Action, ResourceChange, Source};
use crate::finding::{Finding, Severity};

/// Resources whose destruction loses data or identity that cannot be recreated.
const STATEFUL: &[&str] = &[
    // Terraform azurerm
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
    "azurerm_application_insights",
    "azurerm_container_registry",
    "azurerm_kubernetes_cluster",
    "azurerm_linux_virtual_machine",
    "azurerm_windows_virtual_machine",
    "azurerm_servicebus_namespace",
    "azurerm_eventhub_namespace",
    "azurerm_user_assigned_identity",
    "azurerm_dns_zone",
    "azurerm_private_dns_zone",
    // Bicep / ARM
    "Microsoft.Resources/resourceGroups",
    "Microsoft.Storage/storageAccounts",
    "Microsoft.Storage/storageAccounts/blobServices/containers",
    "Microsoft.Storage/storageAccounts/fileServices/shares",
    "Microsoft.Compute/disks",
    "Microsoft.Compute/virtualMachines",
    "Microsoft.Sql/servers",
    "Microsoft.Sql/servers/databases",
    "Microsoft.Sql/managedInstances",
    "Microsoft.DBforPostgreSQL/flexibleServers",
    "Microsoft.DBforPostgreSQL/flexibleServers/databases",
    "Microsoft.DBforMySQL/flexibleServers",
    "Microsoft.DBforMySQL/flexibleServers/databases",
    "Microsoft.DocumentDB/databaseAccounts",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases",
    "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers",
    "Microsoft.Cache/redis",
    "Microsoft.KeyVault/vaults",
    "Microsoft.KeyVault/vaults/secrets",
    "Microsoft.KeyVault/vaults/keys",
    "Microsoft.RecoveryServices/vaults",
    "Microsoft.DataProtection/backupVaults",
    "Microsoft.OperationalInsights/workspaces",
    "Microsoft.Insights/components",
    "Microsoft.ContainerRegistry/registries",
    "Microsoft.ContainerService/managedClusters",
    "Microsoft.ServiceBus/namespaces",
    "Microsoft.EventHub/namespaces",
    "Microsoft.ManagedIdentity/userAssignedIdentities",
    "Microsoft.Network/dnsZones",
    "Microsoft.Network/privateDnsZones",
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
    // Terraform azurerm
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
    // Bicep / ARM
    "Microsoft.Network/publicIPAddresses",
    "Microsoft.Network/virtualNetworks",
    "Microsoft.Network/virtualNetworks/subnets",
    "Microsoft.Network/virtualNetworks/virtualNetworkPeerings",
    "Microsoft.Network/loadBalancers",
    "Microsoft.Network/applicationGateways",
    "Microsoft.Network/frontDoors",
    "Microsoft.Cdn/profiles",
    "Microsoft.Cdn/profiles/afdEndpoints",
    "Microsoft.Network/azureFirewalls",
    "Microsoft.Network/virtualNetworkGateways",
    "Microsoft.Network/privateEndpoints",
    "Microsoft.ApiManagement/service",
    // AWS
    "aws_eip",
    "aws_lb",
    "aws_vpc",
    "aws_subnet",
    "aws_nat_gateway",
    "aws_cloudfront_distribution",
];

fn is_dns_record(rc: &ResourceChange) -> bool {
    let t = rc.resource_type.as_str();
    match rc.source {
        Source::Terraform => {
            (t.starts_with("azurerm_dns_") || t.starts_with("azurerm_private_dns_")) && t.ends_with("_record")
                || t == "azurerm_private_dns_zone_virtual_network_link"
                || t == "aws_route53_record"
        }
        // Children of a zone: record sets and private zone VNet links.
        Source::Whatif => {
            let l = t.to_ascii_lowercase();
            l.starts_with("microsoft.network/dnszones/") || l.starts_with("microsoft.network/privatednszones/")
        }
    }
}

fn is_public_ip(rc: &ResourceChange) -> bool {
    rc.type_in(&["azurerm_public_ip", "Microsoft.Network/publicIPAddresses", "aws_eip"])
}

fn verb_and_reason(rc: &ResourceChange) -> Option<(&'static str, String)> {
    match rc.action {
        Action::Delete => Some(("will be DESTROYED", String::new())),
        Action::Replace => {
            let why = if rc.replace_reasons.is_empty() {
                String::new()
            } else {
                format!(" (forced by: {})", rc.replace_reasons.join(", "))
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
        if !rc.type_in(STATEFUL) {
            return;
        }
        if let Some((verb, why)) = verb_and_reason(rc) {
            let extra = if rc.type_in(&["azurerm_resource_group", "Microsoft.Resources/resourceGroups"]) {
                " — everything inside the resource group is deleted too"
            } else {
                " — data loss is likely"
            };
            let t = &rc.resource_type;
            out.push(finding("destroy-stateful", Severity::Critical, rc, format!("{t} {verb}{why}{extra}")));
        }
    },
};

pub const DESTROY_OUTAGE_PRONE: Rule = Rule {
    id: "destroy-outage-prone",
    description: "Networking/DNS resource destroyed or replaced (IP changes, traffic loss)",
    check: |rc, out: &mut Vec<Finding>| {
        if !(rc.type_in(OUTAGE_PRONE) || is_dns_record(rc)) {
            return;
        }
        if let Some((verb, why)) = verb_and_reason(rc) {
            let extra = if is_public_ip(rc) {
                " — the public IP address will change"
            } else if is_dns_record(rc) {
                " — name resolution may break"
            } else {
                " — expect a traffic interruption"
            };
            let t = &rc.resource_type;
            out.push(finding("destroy-outage-prone", Severity::High, rc, format!("{t} {verb}{why}{extra}")));
        }
    },
};

pub const DESTROY_OTHER: Rule = Rule {
    id: "destroy",
    description: "Any other resource is destroyed or replaced",
    check: |rc, out: &mut Vec<Finding>| {
        if rc.type_in(STATEFUL) || rc.type_in(OUTAGE_PRONE) || is_dns_record(rc) {
            return;
        }
        if let Some((verb, why)) = verb_and_reason(rc) {
            let t = &rc.resource_type;
            out.push(finding("destroy", Severity::Medium, rc, format!("{t} {verb}{why}")));
        }
    },
};
