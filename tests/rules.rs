use plansentry::finding::Severity;
use plansentry::{analyze, parse_plan, Options};
use std::process::Command;

fn load(name: &str) -> plansentry::plan::Plan {
    let bytes = std::fs::read(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    parse_plan(&bytes).unwrap()
}

fn has(report: &plansentry::Report, rule: &str, addr: &str, sev: Severity) -> bool {
    report.findings.iter().any(|f| f.rule == rule && f.address == addr && f.severity == sev)
}

#[test]
fn summary_counts_managed_resources_only() {
    let r = analyze(&load("azure_risky.json"), &Options::default());
    assert_eq!((r.summary.create, r.summary.update, r.summary.delete, r.summary.replace), (7, 2, 2, 2));
}

#[test]
fn detects_azure_risks() {
    let r = analyze(&load("azure_risky.json"), &Options::default());
    use Severity::*;
    assert!(has(&r, "destroy-stateful", "azurerm_storage_account.data", Critical));
    assert!(has(&r, "azure-storage-weakened", "azurerm_storage_account.data", High), "public access re-enabled");
    assert!(has(&r, "azure-nsg-open-inbound", "azurerm_network_security_rule.ssh", Critical));
    assert!(has(&r, "azure-nsg-open-inbound", "azurerm_network_security_group.web", Critical), "RDP range added");
    assert!(has(&r, "azure-db-firewall-open", "azurerm_mssql_firewall_rule.everyone", Critical));
    assert!(has(&r, "azure-db-firewall-open", "azurerm_mssql_firewall_rule.azure_services", Medium));
    assert!(has(&r, "azure-privileged-role-assignment", "azurerm_role_assignment.ci", Critical));
    assert!(has(&r, "destroy-outage-prone", "azurerm_public_ip.lb", High));
    assert!(has(&r, "destroy-outage-prone", "azurerm_dns_a_record.api", High));
    assert!(has(&r, "azure-keyvault-no-purge-protection", "azurerm_key_vault.kv", Low));
    assert_eq!(r.max_severity, Some(Critical));
}

#[test]
fn no_false_positives_on_benign_changes() {
    let r = analyze(&load("azure_risky.json"), &Options::default());
    for addr in ["azurerm_resource_group.rg", "azurerm_linux_web_app.app", "azurerm_role_assignment.reader"] {
        assert!(!r.findings.iter().any(|f| f.address == addr), "unexpected finding for {addr}");
    }
    // The already-existing 443 rule must not be re-reported on update.
    assert!(!r.findings.iter().any(|f| f.message.contains("'https'")));
    // The Deny rule must never be reported.
    assert!(!r.findings.iter().any(|f| f.message.contains("deny-rest")));

    let safe = analyze(&load("azure_safe.json"), &Options::default());
    assert!(safe.findings.is_empty(), "{:?}", safe.findings);
}

#[test]
fn ignore_options() {
    let opts = Options {
        ignore_addresses: vec!["module.sandbox".into()],
        ignore_rules: vec!["azure-db-firewall-open".into()],
        min_severity: Some(Severity::High),
    };
    let r = analyze(&load("azure_risky.json"), &opts);
    assert!(!r.findings.iter().any(|f| f.address.starts_with("module.sandbox")));
    assert!(!r.findings.iter().any(|f| f.rule == "azure-db-firewall-open"));
    assert!(r.findings.iter().all(|f| f.severity >= Severity::High));
}

#[test]
fn cli_exit_codes_and_formats() {
    let bin = env!("CARGO_BIN_EXE_plansentry");
    let fixture = |n: &str| format!("{}/tests/fixtures/{n}", env!("CARGO_MANIFEST_DIR"));

    let out = Command::new(bin).arg(fixture("azure_risky.json")).output().unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = Command::new(bin).args([&fixture("azure_risky.json"), "--fail-on", "never"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));

    let out = Command::new(bin).args([&fixture("azure_safe.json")]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));

    let out = Command::new(bin).args([&fixture("azure_risky.json"), "-f", "azure"]).output().unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("##vso[task.logissue type=error]CRITICAL"));

    let out = Command::new(bin).args([&fixture("azure_risky.json"), "-f", "github"]).output().unwrap();
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("::error title=CRITICAL azurerm_role_assignment.ci::"));

    let out = Command::new(bin).args([&fixture("azure_risky.json"), "-f", "json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["max_severity"], "critical");
}
