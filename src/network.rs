//! Private endpoint DNS checks. Unlike the per-resource rules, these look at how
//! resources fit together: a private endpoint only works by name if its private DNS
//! zone group points at the right zone, the zone exists, and the zone is linked to a
//! virtual network that clients resolve from.
//!
//! Works on the planned state from a Bicep/ARM what-if result. With an
//! [`AzureReader`] it also looks up resources outside the deployment, such as DNS
//! zones in a hub subscription.

use crate::azure_id::short_address;
use crate::change::{at, Action, ResourceChange, Source};
use crate::finding::{Finding, Severity};
use crate::input::ChangeSet;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Reads Azure resources by id. `Ok(None)` means the resource does not exist.
pub trait AzureReader: Sync {
    fn get(&self, id: &str, api_version: &str) -> Result<Option<Value>, String>;
}

pub const RULES: &[(&str, &str)] = &[
    ("private-endpoint-dns-missing", "Private endpoint without a private DNS zone group"),
    ("private-endpoint-dns-wrong-zone", "Private endpoint's DNS zone group points at the wrong zone for its service"),
    ("private-dns-zone-missing", "Private endpoint's DNS zone does not exist or is being deleted"),
    ("private-dns-zone-not-linked", "Private endpoint's DNS zone is not linked to a network that resolves it"),
];

const API_NETWORK: &str = "2023-11-01";
const API_PRIVATE_DNS: &str = "2020-06-01";

/// (target resource type, private link group id, acceptable private DNS zones).
/// Zone names match Microsoft's private-link-private-dns-zones Bicep module.
const ZONES: &[(&str, &str, &[&str])] = &[
    ("Microsoft.Storage/storageAccounts", "blob", &["privatelink.blob.core.windows.net"]),
    ("Microsoft.Storage/storageAccounts", "blob_secondary", &["privatelink.blob.core.windows.net"]),
    ("Microsoft.Storage/storageAccounts", "file", &["privatelink.file.core.windows.net"]),
    ("Microsoft.Storage/storageAccounts", "queue", &["privatelink.queue.core.windows.net"]),
    ("Microsoft.Storage/storageAccounts", "table", &["privatelink.table.core.windows.net"]),
    ("Microsoft.Storage/storageAccounts", "dfs", &["privatelink.dfs.core.windows.net"]),
    ("Microsoft.Storage/storageAccounts", "web", &["privatelink.web.core.windows.net"]),
    ("Microsoft.Sql/servers", "sqlServer", &["privatelink.database.windows.net"]),
    ("Microsoft.KeyVault/vaults", "vault", &["privatelink.vaultcore.azure.net"]),
    ("Microsoft.KeyVault/managedHSMs", "managedhsm", &["privatelink.managedhsm.azure.net"]),
    ("Microsoft.ContainerRegistry/registries", "registry", &["privatelink.azurecr.io"]),
    ("Microsoft.Web/sites", "sites", &["privatelink.azurewebsites.net"]),
    ("Microsoft.DocumentDB/databaseAccounts", "Sql", &["privatelink.documents.azure.com"]),
    ("Microsoft.DocumentDB/databaseAccounts", "MongoDB", &["privatelink.mongo.cosmos.azure.com"]),
    ("Microsoft.DocumentDB/databaseAccounts", "Cassandra", &["privatelink.cassandra.cosmos.azure.com"]),
    ("Microsoft.DocumentDB/databaseAccounts", "Gremlin", &["privatelink.gremlin.cosmos.azure.com"]),
    ("Microsoft.DocumentDB/databaseAccounts", "Table", &["privatelink.table.cosmos.azure.com"]),
    ("Microsoft.Cache/redis", "redisCache", &["privatelink.redis.cache.windows.net"]),
    ("Microsoft.DBforPostgreSQL/flexibleServers", "postgresqlServer", &["privatelink.postgres.database.azure.com"]),
    ("Microsoft.DBforMySQL/flexibleServers", "mysqlServer", &["privatelink.mysql.database.azure.com"]),
    ("Microsoft.ServiceBus/namespaces", "namespace", &["privatelink.servicebus.windows.net"]),
    ("Microsoft.EventHub/namespaces", "namespace", &["privatelink.servicebus.windows.net"]),
    ("Microsoft.Search/searchServices", "searchService", &["privatelink.search.windows.net"]),
    ("Microsoft.AppConfiguration/configurationStores", "configurationStores", &["privatelink.azconfig.io"]),
    ("Microsoft.ApiManagement/service", "Gateway", &["privatelink.azure-api.net"]),
    ("Microsoft.DataFactory/factories", "dataFactory", &["privatelink.datafactory.azure.net"]),
    ("Microsoft.DataFactory/factories", "portal", &["privatelink.adf.azure.com"]),
    (
        "Microsoft.CognitiveServices/accounts",
        "account",
        &["privatelink.cognitiveservices.azure.com", "privatelink.openai.azure.com", "privatelink.services.ai.azure.com"],
    ),
    ("Microsoft.EventGrid/topics", "topic", &["privatelink.eventgrid.azure.net"]),
    ("Microsoft.EventGrid/domains", "domain", &["privatelink.eventgrid.azure.net"]),
    ("Microsoft.SignalRService/SignalR", "signalr", &["privatelink.service.signalr.net"]),
    ("Microsoft.SignalRService/WebPubSub", "webpubsub", &["privatelink.webpubsub.azure.com"]),
    ("Microsoft.Synapse/workspaces", "Sql", &["privatelink.sql.azuresynapse.net"]),
    ("Microsoft.Synapse/workspaces", "SqlOnDemand", &["privatelink.sql.azuresynapse.net"]),
    ("Microsoft.Synapse/workspaces", "Dev", &["privatelink.dev.azuresynapse.net"]),
];

pub fn expected_zones(target_type: &str, group: &str) -> Option<&'static [&'static str]> {
    ZONES
        .iter()
        .find(|(t, g, _)| t.eq_ignore_ascii_case(target_type) && g.eq_ignore_ascii_case(group))
        .map(|(_, _, z)| *z)
}

const PE: &str = "Microsoft.Network/privateEndpoints";
const ZONE_GROUP: &str = "Microsoft.Network/privateEndpoints/privateDnsZoneGroups";
const LINK: &str = "Microsoft.Network/privateDnsZones/virtualNetworkLinks";

fn lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

fn last_segment(id: &str) -> &str {
    id.trim_end_matches('/').rsplit('/').next().unwrap_or(id)
}

/// `/…/virtualNetworks/vnet/subnets/snet` -> `/…/virtualNetworks/vnet`
fn vnet_of_subnet(subnet_id: &str) -> Option<String> {
    let i = lower(subnet_id).find("/subnets/")?;
    Some(subnet_id[..i].to_string())
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// The resources as they will be after the deployment, keyed by lowercase id.
struct Planned<'a> {
    present: BTreeMap<String, &'a ResourceChange>,
    deleted: BTreeSet<String>,
}

impl<'a> Planned<'a> {
    fn new(set: &'a ChangeSet) -> Self {
        let mut present = BTreeMap::new();
        let mut deleted = BTreeSet::new();
        for rc in &set.changes {
            let Some(id) = &rc.resource_id else { continue };
            if rc.action == Action::Delete {
                deleted.insert(lower(id));
            } else if rc.action != Action::Unknown {
                present.insert(lower(id), rc);
            }
        }
        Self { present, deleted }
    }

    fn payload(rc: &ResourceChange) -> &Value {
        if rc.after.is_null() { &rc.before } else { &rc.after }
    }

    fn get(&self, id: &str) -> Option<&'a ResourceChange> {
        self.present.get(&lower(id)).copied()
    }

    /// Planned child resources of `parent` with the given type.
    fn children(&self, parent: &str, child_type: &str) -> Vec<&'a ResourceChange> {
        let prefix = format!("{}/", lower(parent));
        self.present
            .iter()
            .filter(|(id, rc)| id.starts_with(&prefix) && rc.is_type(child_type))
            .map(|(_, rc)| *rc)
            .collect()
    }
}

/// Context for one check run: the planned state plus optional live lookups.
struct Ctx<'a> {
    planned: Planned<'a>,
    reader: Option<&'a dyn AzureReader>,
}

impl Ctx<'_> {
    fn live(&self, id: &str, api: &str) -> Option<Option<Value>> {
        let reader = self.reader?;
        match reader.get(id, api) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("plansentry: could not read {id}: {e}");
                None
            }
        }
    }

    /// Zone ids configured in the endpoint's DNS zone groups; `None` if unknown.
    fn zone_ids(&self, pe: &ResourceChange, pe_id: &str) -> Option<Vec<String>> {
        let from_groups = |groups: Vec<&Value>| -> Vec<String> {
            groups
                .iter()
                .flat_map(|g| at(g, "properties.privateDnsZoneConfigs").as_array().cloned().unwrap_or_default())
                .filter_map(|c| at(&c, "properties.privateDnsZoneId").as_str().map(str::to_string))
                .collect()
        };
        let planned = self.planned.children(pe_id, ZONE_GROUP);
        if !planned.is_empty() {
            return Some(from_groups(planned.into_iter().map(Planned::payload).collect()));
        }
        if pe.action == Action::Create {
            return Some(Vec::new()); // a new endpoint has no zone group outside this deployment
        }
        let live = self.live(&format!("{pe_id}/privateDnsZoneGroups"), API_NETWORK)??;
        let groups = live.get("value").and_then(Value::as_array).cloned().unwrap_or_default();
        let groups: Vec<Value> = groups
            .into_iter()
            .filter(|g| g.get("id").and_then(Value::as_str).is_none_or(|id| !self.planned.deleted.contains(&lower(id))))
            .collect();
        Some(from_groups(groups.iter().collect()))
    }

    /// Whether the zone exists after the deployment: `Some(true/false)`, or `None` if unknown.
    fn zone_exists(&self, zone_id: &str) -> Option<bool> {
        if self.planned.deleted.contains(&lower(zone_id)) {
            return Some(false);
        }
        if self.planned.get(zone_id).is_some() {
            return Some(true);
        }
        self.live(zone_id, API_PRIVATE_DNS).map(|v| v.is_some())
    }

    /// Lowercase ids of the VNets the zone is linked to after the deployment.
    fn zone_links(&self, zone_id: &str) -> Option<BTreeSet<String>> {
        let mut links: BTreeSet<String> = self
            .planned
            .children(zone_id, LINK)
            .into_iter()
            .filter_map(|l| at(Planned::payload(l), "properties.virtualNetwork.id").as_str().map(lower))
            .collect();
        let created_now = self.planned.get(zone_id).is_some_and(|z| z.action == Action::Create);
        if !created_now {
            let live = self.live(&format!("{zone_id}/virtualNetworkLinks"), API_PRIVATE_DNS)??;
            for l in live.get("value").and_then(Value::as_array).cloned().unwrap_or_default() {
                let removed = l.get("id").and_then(Value::as_str).is_some_and(|id| self.planned.deleted.contains(&lower(id)));
                if let (false, Some(vnet)) = (removed, at(&l, "properties.virtualNetwork.id").as_str()) {
                    links.insert(lower(vnet));
                }
            }
        }
        Some(links)
    }

    /// The VNet's custom DNS servers (empty = Azure-provided DNS), if known.
    fn vnet_dns_servers(&self, vnet_id: &str) -> Option<Vec<String>> {
        if let Some(v) = self.planned.get(vnet_id) {
            return Some(strs(at(Planned::payload(v), "properties.dhcpOptions.dnsServers")));
        }
        let vnet = self.live(vnet_id, API_NETWORK)??;
        Some(strs(at(&vnet, "properties.dhcpOptions.dnsServers")))
    }

    /// Whether the target resource will have public network access disabled.
    fn public_access_disabled(&self, target_id: &str) -> bool {
        self.planned
            .get(target_id)
            .is_some_and(|t| at(Planned::payload(t), "properties.publicNetworkAccess").as_str().is_some_and(|s| s.eq_ignore_ascii_case("Disabled")))
    }
}

fn finding(rule: &'static str, severity: Severity, pe: &ResourceChange, message: String) -> Finding {
    Finding {
        rule,
        severity,
        address: pe.address.clone(),
        resource_type: pe.resource_type.clone(),
        resource_id: pe.resource_id.clone(),
        message,
        evidence: None,
    }
}

/// Runs the private endpoint DNS checks on a what-if result.
pub fn check(set: &ChangeSet, reader: Option<&dyn AzureReader>) -> Vec<Finding> {
    if set.source != Source::Whatif {
        return Vec::new();
    }
    let ctx = Ctx { planned: Planned::new(set), reader };
    let mut out = Vec::new();
    for pe in set.changes.iter().filter(|c| c.is_type(PE) && matches!(c.action, Action::Create | Action::Update)) {
        let Some(pe_id) = pe.resource_id.as_deref() else { continue };
        check_endpoint(&ctx, pe, pe_id, &mut out);
    }
    out
}

fn check_endpoint(ctx: &Ctx, pe: &ResourceChange, pe_id: &str, out: &mut Vec<Finding>) {
    let props = at(&pe.after, "properties");
    let vnet_id = at(props, "subnet.id").as_str().and_then(vnet_of_subnet);
    let connections: Vec<Value> = ["privateLinkServiceConnections", "manualPrivateLinkServiceConnections"]
        .iter()
        .flat_map(|k| at(props, k).as_array().cloned().unwrap_or_default())
        .collect();

    // (target id, group id, acceptable zones) for each connection.
    let mut targets: Vec<(String, String, Option<&'static [&'static str]>)> = Vec::new();
    for c in &connections {
        let Some(target) = at(c, "properties.privateLinkServiceId").as_str() else { continue };
        let target_type = crate::azure_id::arm_type(target).unwrap_or_default();
        for g in strs(at(c, "properties.groupIds")) {
            targets.push((target.to_string(), g.clone(), expected_zones(&target_type, &g)));
        }
    }
    let wanted: Vec<&str> = targets.iter().filter_map(|(_, _, z)| *z).flatten().copied().collect();
    let wanted_txt = if wanted.is_empty() { String::new() } else { format!(" (expected zone: {})", wanted[0]) };
    let public_off = targets.iter().any(|(t, _, _)| ctx.public_access_disabled(t));

    let Some(zone_ids) = ctx.zone_ids(pe, pe_id) else { return };
    if zone_ids.is_empty() {
        let (severity, extra) = if public_off {
            (Severity::High, "; public access to the target is disabled, so connecting by name will fail")
        } else {
            (Severity::Medium, "")
        };
        out.push(finding(
            "private-endpoint-dns-missing",
            severity,
            pe,
            format!(
                "no private DNS zone group: clients will resolve the public address{wanted_txt}, unless Azure Policy or a manual record adds DNS{extra}"
            ),
        ));
        return;
    }

    let zone_names: Vec<String> = zone_ids.iter().map(|z| lower(last_segment(z))).collect();
    for (_, group, zones) in &targets {
        if let Some(zones) = zones
            && !zones.iter().any(|z| zone_names.contains(&lower(z)))
        {
            out.push(finding(
                "private-endpoint-dns-wrong-zone",
                Severity::High,
                pe,
                format!(
                    "DNS zone group uses {} but a '{group}' endpoint needs {}: the name will not resolve to the private IP",
                    zone_names.join(", "),
                    zones.join(" or ")
                ),
            ));
        }
    }

    for zone_id in &zone_ids {
        let zone = last_segment(zone_id);
        match ctx.zone_exists(zone_id) {
            Some(false) => {
                let what = if ctx.planned.deleted.contains(&lower(zone_id)) { "is being DELETED by this deployment" } else { "does not exist" };
                out.push(finding(
                    "private-dns-zone-missing",
                    Severity::High,
                    pe,
                    format!("private DNS zone {zone} ({}) {what}", short_address(zone_id)),
                ));
                continue;
            }
            None => continue,
            Some(true) => {}
        }
        let Some(links) = ctx.zone_links(zone_id) else { continue };
        if links.is_empty() {
            out.push(finding(
                "private-dns-zone-not-linked",
                Severity::High,
                pe,
                format!("private DNS zone {zone} is not linked to any virtual network, so nothing resolves it"),
            ));
        } else if let Some(vnet) = &vnet_id
            && !links.contains(&lower(vnet))
            && ctx.vnet_dns_servers(vnet).is_some_and(|servers| servers.is_empty())
        {
            out.push(finding(
                "private-dns-zone-not-linked",
                Severity::High,
                pe,
                format!(
                    "VNet {} uses Azure-provided DNS, but private DNS zone {zone} is not linked to it: clients there will resolve the public address",
                    last_segment(vnet)
                ),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_lookup() {
        assert_eq!(expected_zones("microsoft.storage/STORAGEACCOUNTS", "Blob").unwrap(), ["privatelink.blob.core.windows.net"]);
        assert_eq!(expected_zones("Microsoft.EventHub/namespaces", "namespace").unwrap(), ["privatelink.servicebus.windows.net"]);
        assert!(expected_zones("Microsoft.Foo/bars", "x").is_none());
        assert_eq!(
            vnet_of_subnet("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v1/subnets/pe").unwrap(),
            "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v1"
        );
    }
}
