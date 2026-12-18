mod common;
use common::*;
use plansentry::change::Source;
use plansentry::finding::Severity::*;
use plansentry::input::{self, InputKind};
use plansentry::{analyze, Options};
use std::process::Command;

const RG: &str = "rg-app-prod";

fn addr(rest: &str) -> String {
    format!("{RG}/{rest}")
}

#[test]
fn parses_whatif_and_hides_noise() {
    let set = load("whatif_risky.json");
    assert_eq!(set.source, Source::Whatif);
    let r = analyze(&set, &Options::default());
    let s = &r.summary;
    // app-web only differs by location casing, a read-only property, an empty list
    // and resource-id casing: it is noise, not an update.
    assert_eq!((s.create, s.update, s.delete, s.unknown, s.noise), (5, 4, 2, 1, 1));

    let raw = std::fs::read(fixture("whatif_risky.json")).unwrap();
    let kept = input::parse(&raw, InputKind::Whatif, true).unwrap();
    let r = analyze(&kept, &Options::default());
    assert_eq!((r.summary.update, r.summary.noise), (5, 0));
}

#[test]
fn detects_bicep_risks() {
    let r = analyze(&load("whatif_risky.json"), &Options::default());
    assert!(has(&r, "destroy-stateful", &addr("Microsoft.Storage/storageAccounts/stappdata"), Critical));
    assert!(has(&r, "destroy-outage-prone", &addr("Microsoft.Network/publicIPAddresses/pip-agw"), High));

    let vnet = find(&r, "azure-subnet-removed", &addr("Microsoft.Network/virtualNetworks/vnet-app")).expect("subnet removal");
    assert!(vnet.message.contains("'snet-db'") && vnet.severity == High);

    let rdp = addr("Microsoft.Network/networkSecurityGroups/nsg-web/securityRules/allow-rdp");
    assert!(find(&r, "azure-nsg-open-inbound", &rdp).is_some_and(|f| f.severity == Critical && f.message.contains("RDP/3389")));
    let nsg = addr("Microsoft.Network/networkSecurityGroups/nsg-api");
    let nsg_findings: Vec<_> = r.findings.iter().filter(|f| f.address == nsg).collect();
    assert_eq!(nsg_findings.len(), 1, "only the new SSH rule, not the existing 443 rule");
    assert!(nsg_findings[0].message.contains("SSH/22"));

    assert!(has(&r, "azure-db-firewall-open", &addr("Microsoft.Sql/servers/sql-app/firewallRules/AllowAll"), Critical));
    let owner = "(subscription)/Microsoft.Authorization/roleAssignments/11111111-1111-1111-1111-111111111111";
    assert!(find(&r, "azure-privileged-role-assignment", owner).is_some_and(|f| f.severity == Critical && f.message.contains("Owner")));

    let stlogs = addr("Microsoft.Storage/storageAccounts/stlogs");
    let public: Vec<_> = r.findings.iter().filter(|f| f.address == stlogs && f.rule == "azure-public-access-enabled").collect();
    assert_eq!(public.len(), 2, "publicNetworkAccess and networkAcls");
    assert!(has(&r, "azure-storage-weakened", &stlogs, Medium));
    assert!(has(&r, "azure-keyvault-no-purge-protection", &addr("Microsoft.KeyVault/vaults/kv-app-prod"), Low));
    assert!(has(&r, "whatif-unsupported", &addr("Microsoft.Network/privateDnsZones/privatelink.database.windows.net/A/sql-app"), Info));
}

#[test]
fn no_false_positives_on_benign_bicep_changes() {
    let r = analyze(&load("whatif_risky.json"), &Options::default());
    for rest in [
        "Microsoft.Web/sites/app-web",
        "Microsoft.Web/sites/app-api",
        "Microsoft.Insights/components/appi-app",
        "Microsoft.Compute/virtualMachines/vm-legacy",
    ] {
        assert!(!r.findings.iter().any(|f| f.address == addr(rest)), "unexpected finding for {rest}");
    }
    assert!(!r.findings.iter().any(|f| f.address.contains("33333333")), "Reader role is not privileged");
}

#[test]
fn ignore_by_resource_group() {
    let opts = Options { ignore_addresses: vec!["RG-APP-PROD".into()], ..Default::default() };
    let r = analyze(&load("whatif_risky.json"), &opts);
    assert!(r.findings.iter().all(|f| f.address.starts_with("(subscription)")));
}

#[test]
fn cli_reviews_whatif_output() {
    let out = Command::new(env!("CARGO_BIN_EXE_plansentry")).args([&fixture("whatif_risky.json"), "-f", "markdown"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let md = String::from_utf8(out.stdout).unwrap();
    assert!(md.contains("Bicep/ARM what-if review"));
    assert!(md.contains("1 what-if noise change(s) hidden"));
}

#[test]
fn reviews_potential_changes_and_diagnostics() {
    let r = analyze(&load("whatif_potential.json"), &Options::default());
    assert_eq!(r.summary.delete, 1);
    let kv = find(&r, "destroy-stateful", &addr("Microsoft.KeyVault/vaults/kv-shared")).expect("potential delete is reviewed");
    assert_eq!(kv.severity, Critical);
    assert!(kv.message.ends_with("(potential change: what-if could not fully evaluate it)"));
    let diag = r.findings.iter().find(|f| f.rule == "whatif-diagnostic").expect("diagnostic reported");
    assert_eq!(diag.severity, Low);
    assert!(diag.message.contains("NestedDeploymentShortCircuited"));
}
