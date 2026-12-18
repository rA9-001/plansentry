mod common;
use common::*;
use plansentry::change::Source;
use plansentry::finding::Severity::*;
use plansentry::{analyze, Options};
use std::process::Command;

#[test]
fn detects_terraform_input_and_counts_managed_resources_only() {
    let set = load("azure_risky.json");
    assert_eq!(set.source, Source::Terraform);
    let r = analyze(&set, &Options::default());
    let s = &r.summary;
    assert_eq!((s.create, s.update, s.delete, s.replace), (7, 2, 2, 2));
}

#[test]
fn detects_azure_risks() {
    let r = analyze(&load("azure_risky.json"), &Options::default());
    assert!(has(&r, "destroy-stateful", "azurerm_storage_account.data", Critical));
    assert!(has(&r, "azure-public-access-enabled", "azurerm_storage_account.data", High));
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
    // An already-existing rule must not be re-reported on update, and Deny rules never.
    assert!(!r.findings.iter().any(|f| f.message.contains("'https'") || f.message.contains("deny-rest")));

    let safe = analyze(&load("azure_safe.json"), &Options::default());
    assert!(safe.findings.is_empty(), "{:?}", safe.findings);
}

#[test]
fn ignore_options() {
    let opts = Options {
        ignore_addresses: vec!["module.sandbox".into()],
        ignore_rules: vec!["azure-db-firewall-open".into()],
        min_severity: Some(High),
    };
    let r = analyze(&load("azure_risky.json"), &opts);
    assert!(!r.findings.iter().any(|f| f.address.starts_with("module.sandbox")));
    assert!(!r.findings.iter().any(|f| f.rule == "azure-db-firewall-open"));
    assert!(r.findings.iter().all(|f| f.severity >= High));
}

#[test]
fn cli_exit_codes_and_formats() {
    let bin = env!("CARGO_BIN_EXE_plansentry");
    let run = |args: &[&str]| Command::new(bin).args(args).output().unwrap();
    let risky = fixture("azure_risky.json");

    assert_eq!(run(&[&risky]).status.code(), Some(2));
    assert_eq!(run(&[&risky, "--fail-on", "never"]).status.code(), Some(0));
    assert_eq!(run(&[&fixture("azure_safe.json")]).status.code(), Some(0));

    let s = String::from_utf8(run(&[&risky, "-f", "azure"]).stdout).unwrap();
    assert!(s.contains("##vso[task.logissue type=error]CRITICAL"));
    let s = String::from_utf8(run(&[&risky, "-f", "github"]).stdout).unwrap();
    assert!(s.contains("::error title=CRITICAL azurerm_role_assignment.ci::"));
    let v: serde_json::Value = serde_json::from_slice(&run(&[&risky, "-f", "json"]).stdout).unwrap();
    assert_eq!(v["max_severity"], "critical");
    assert_eq!(v["input"], "terraform");
}
