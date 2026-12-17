//! plansentry — flags risky changes in Terraform / OpenTofu plans before they ship.

pub mod finding;
pub mod plan;
pub mod report;
pub mod rules;

use finding::{Finding, Severity};
use plan::{Action, Plan};
use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub create: usize,
    pub update: usize,
    pub delete: usize,
    pub replace: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub terraform_version: Option<String>,
    pub summary: Summary,
    pub max_severity: Option<Severity>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Default)]
pub struct Options {
    /// Rule ids to skip.
    pub ignore_rules: Vec<String>,
    /// Resource address prefixes to skip, e.g. `module.sandbox`.
    pub ignore_addresses: Vec<String>,
    /// Hide findings below this severity.
    pub min_severity: Option<Severity>,
}

pub fn parse_plan(bytes: &[u8]) -> anyhow::Result<Plan> {
    Ok(serde_json::from_slice(bytes)?)
}

pub fn analyze(plan: &Plan, opts: &Options) -> Report {
    let mut summary = Summary::default();
    let mut findings = Vec::new();
    let rules: Vec<_> = rules::all().iter().filter(|r| !opts.ignore_rules.iter().any(|i| i == r.id)).collect();

    for rc in plan.resource_changes.iter().filter(|rc| rc.is_managed()) {
        match rc.action() {
            Action::Create => summary.create += 1,
            Action::Update => summary.update += 1,
            Action::Delete => summary.delete += 1,
            Action::Replace => summary.replace += 1,
            _ => continue,
        }
        if opts.ignore_addresses.iter().any(|p| address_matches(&rc.address, p)) {
            continue;
        }
        for rule in &rules {
            (rule.check)(rc, &mut findings);
        }
    }

    if let Some(min) = opts.min_severity {
        findings.retain(|f| f.severity >= min);
    }
    // Most severe first, then stable by address for readable, diff-friendly output.
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.address.cmp(&b.address)));

    Report {
        terraform_version: plan.terraform_version.clone(),
        max_severity: findings.first().map(|f| f.severity),
        summary,
        findings,
    }
}

/// `module.app` matches `module.app.azurerm_x.y` and `module.app["k"]...` but not `module.application`.
fn address_matches(addr: &str, prefix: &str) -> bool {
    addr.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.') || rest.starts_with('['))
}
