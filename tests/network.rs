mod common;
use common::*;
use plansentry::finding::Severity::*;
use plansentry::network::AzureReader;
use plansentry::{analyze_full, Options};
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Mutex;

fn pe(name: &str) -> String {
    format!("rg-app/Microsoft.Network/privateEndpoints/{name}")
}

fn of<'a>(r: &'a plansentry::Report, name: &str) -> Vec<&'a plansentry::finding::Finding> {
    r.findings.iter().filter(|f| f.address == pe(name)).collect()
}

#[test]
fn offline_checks_use_the_planned_state() {
    let r = analyze_full(&load("whatif_network.json"), &Options::default(), None, None);

    let blob = of(&r, "pe-st-blob");
    assert_eq!(blob.len(), 1, "{blob:?}");
    assert_eq!((blob[0].rule, blob[0].severity), ("private-endpoint-dns-wrong-zone", High));
    assert!(blob[0].message.contains("privatelink.file.core.windows.net") && blob[0].message.contains("privatelink.blob.core.windows.net"));

    let kv = of(&r, "pe-kv");
    assert_eq!((kv[0].rule, kv[0].severity), ("private-endpoint-dns-missing", High), "escalated: Key Vault public access is disabled");
    assert!(kv[0].message.contains("privatelink.vaultcore.azure.net"));

    let sql = of(&r, "pe-sql");
    assert_eq!((sql[0].rule, sql[0].severity), ("private-dns-zone-not-linked", High));
    assert!(sql[0].message.contains("not linked to any virtual network"));

    let acr = of(&r, "pe-acr");
    assert!(acr[0].message.contains("VNet vnet-app uses Azure-provided DNS"), "{acr:?}");

    for ok in ["pe-redis", "pe-cosmos", "pe-old", "pe-mongo"] {
        assert!(of(&r, ok).is_empty(), "{ok}: correct, or outside the deployment and not checked offline: {:?}", of(&r, ok));
    }
    assert!(has(&r, "azure-vnet-dns-changed", "rg-app/Microsoft.Network/virtualNetworks/vnet-spoke2", Medium));
}

/// Azure as seen by the live lookups: a hub zone linked only to the hub VNet, a
/// missing hub zone, and an existing endpoint without a zone group.
struct FakeAzure(Mutex<Vec<String>>);
impl AzureReader for FakeAzure {
    fn get(&self, id: &str, _api: &str) -> Result<Option<Value>, String> {
        self.0.lock().unwrap().push(id.to_string());
        let hub_vnet = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-hub/providers/Microsoft.Network/virtualNetworks/vnet-hub";
        Ok(match id {
            _ if id.ends_with("privatelink.documents.azure.com") => Some(json!({"name": "privatelink.documents.azure.com"})),
            _ if id.ends_with("privatelink.documents.azure.com/virtualNetworkLinks") => {
                Some(json!({"value": [{"properties": {"virtualNetwork": {"id": hub_vnet}}}]}))
            }
            _ if id.ends_with("pe-old/privateDnsZoneGroups") => Some(json!({"value": []})),
            _ if id.ends_with("privatelink.file.core.windows.net") => Some(json!({"name": "privatelink.file.core.windows.net"})),
            _ if id.ends_with("privatelink.file.core.windows.net/virtualNetworkLinks") => Some(json!({"value": []})),
            _ => None,
        })
    }
}

#[test]
fn live_lookups_check_dns_outside_the_deployment() {
    let azure = FakeAzure(Mutex::new(Vec::new()));
    let r = analyze_full(&load("whatif_network.json"), &Options::default(), None, Some(&azure));

    let cosmos = of(&r, "pe-cosmos");
    assert_eq!(cosmos.len(), 1, "{cosmos:?}");
    assert!(cosmos[0].message.contains("VNet vnet-app uses Azure-provided DNS") && cosmos[0].message.contains("privatelink.documents.azure.com"));

    let old = of(&r, "pe-old");
    assert_eq!((old[0].rule, old[0].severity), ("private-endpoint-dns-missing", Medium));

    let mongo = of(&r, "pe-mongo");
    assert_eq!((mongo[0].rule, mongo[0].severity), ("private-dns-zone-missing", High));
    assert!(mongo[0].message.contains("does not exist"));

    // The wrong-zone endpoint's zone exists but has no links: reported as well.
    assert!(of(&r, "pe-st-blob").iter().any(|f| f.rule == "private-dns-zone-not-linked"));

    let calls = azure.0.lock().unwrap();
    assert!(!calls.iter().any(|c| c.contains("pe-kv") || c.contains("privatelink.database.windows.net")), "planned resources are not looked up: {calls:?}");
}

#[test]
fn rules_can_be_ignored_and_are_listed() {
    let opts = Options { ignore_rules: vec!["private-endpoint-dns-missing".into()], ..Default::default() };
    let r = analyze_full(&load("whatif_network.json"), &opts, None, None);
    assert!(of(&r, "pe-kv").is_empty());

    let list = Command::new(env!("CARGO_BIN_EXE_plansentry")).arg("--list-rules").output().unwrap();
    let list = String::from_utf8(list.stdout).unwrap();
    for id in ["private-endpoint-dns-wrong-zone", "private-dns-zone-not-linked", "azure-vnet-dns-changed"] {
        assert!(list.contains(id), "{list}");
    }
}

#[test]
fn terraform_plans_are_unaffected() {
    let r = analyze_full(&load("azure_risky.json"), &Options::default(), None, None);
    assert!(!r.findings.iter().any(|f| f.rule.starts_with("private-")));
}
