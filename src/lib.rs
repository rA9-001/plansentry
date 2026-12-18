//! plansentry — flags risky infrastructure changes before they ship: data loss,
//! outages, internet exposure and privilege escalation. Reads Terraform/OpenTofu
//! plans and Bicep/ARM what-if results, and can check real usage in Azure.

pub mod azure_id;
pub mod change;
pub mod evidence;
pub mod finding;
pub mod input;
pub mod network;
pub mod report;
pub mod rules;

use change::{Action, Source};
use evidence::{EvidenceSummary, UsageSource};
use finding::{Finding, Severity};
use input::ChangeSet;
use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub create: usize,
    pub update: usize,
    pub delete: usize,
    pub replace: usize,
    /// Changes the tool could not predict (what-if `Unsupported`).
    pub unknown: usize,
    /// What-if changes hidden as noise.
    pub noise: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub input: Source,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_version: Option<String>,
    pub summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceSummary>,
    pub max_severity: Option<Severity>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Default)]
pub struct Options {
    /// Rule ids to skip.
    pub ignore_rules: Vec<String>,
    /// Address prefixes to skip, e.g. `module.sandbox` or `rg-sandbox`.
    pub ignore_addresses: Vec<String>,
    /// Hide findings below this severity (applied after usage checks).
    pub min_severity: Option<Severity>,
}

pub fn analyze(set: &ChangeSet, opts: &Options) -> Report {
    analyze_with_evidence(set, opts, None)
}

/// Runs all rules, then (optionally) checks real usage of resources being removed.
pub fn analyze_with_evidence(set: &ChangeSet, opts: &Options, usage: Option<(&dyn UsageSource, u32)>) -> Report {
    analyze_full(set, opts, usage, None)
}

/// Runs all rules and the private endpoint DNS checks; with Azure access, also checks
/// real usage of resources being removed and reads DNS setup outside the deployment.
pub fn analyze_full(
    set: &ChangeSet,
    opts: &Options,
    usage: Option<(&dyn UsageSource, u32)>,
    reader: Option<&dyn network::AzureReader>,
) -> Report {
    let mut summary = Summary { noise: set.noise, ..Default::default() };
    let mut findings = Vec::new();
    let rules: Vec<_> = rules::all().iter().filter(|r| !opts.ignore_rules.iter().any(|i| i == r.id)).collect();

    for rc in &set.changes {
        match rc.action {
            Action::Create => summary.create += 1,
            Action::Update => summary.update += 1,
            Action::Delete => summary.delete += 1,
            Action::Replace => summary.replace += 1,
            Action::Unknown => summary.unknown += 1,
            _ => continue,
        }
        if opts.ignore_addresses.iter().any(|p| address_matches(&rc.address, p)) {
            continue;
        }
        let first_new = findings.len();
        for rule in &rules {
            (rule.check)(rc, &mut findings);
        }
        if rc.potential {
            for f in &mut findings[first_new..] {
                f.message.push_str(" (potential change: what-if could not fully evaluate it)");
            }
        }
    }

    // What-if's own warnings about its prediction.
    if !opts.ignore_rules.iter().any(|i| i == "whatif-diagnostic") {
        for d in &set.diagnostics {
            let severity = match d.level.to_ascii_lowercase().as_str() {
                "error" => Severity::Medium,
                "warning" => Severity::Low,
                _ => Severity::Info,
            };
            findings.push(Finding {
                rule: "whatif-diagnostic",
                severity,
                address: d.target.clone().unwrap_or_else(|| "what-if".into()),
                resource_type: "diagnostic".into(),
                resource_id: None,
                message: format!("what-if {}: {} ({})", d.level.to_ascii_lowercase(), d.message, d.code),
                evidence: None,
            });
        }
    }

    findings.extend(network::check(set, reader).into_iter().filter(|f| {
        !opts.ignore_rules.iter().any(|i| i == f.rule) && !opts.ignore_addresses.iter().any(|p| address_matches(&f.address, p))
    }));

    let evidence = usage.map(|(source, days)| evidence::enrich(&mut findings, source, days));
    let mut report = Report {
        input: set.source,
        tool_version: set.tool_version.clone(),
        summary,
        evidence,
        max_severity: None,
        findings,
    };
    report.finalize(opts.min_severity);
    report
}

impl Report {
    /// Filter by severity, sort most severe first (then by address, so output is
    /// stable and diff-friendly) and record the highest severity.
    pub fn finalize(&mut self, min_severity: Option<Severity>) {
        if let Some(min) = min_severity {
            self.findings.retain(|f| f.severity >= min);
        }
        self.findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.address.cmp(&b.address)));
        self.max_severity = self.findings.first().map(|f| f.severity);
    }
}

/// `module.app` matches `module.app.x`, `module.app["k"]` and `module.app/x` but not
/// `module.application`. Case-insensitive for ARM addresses.
fn address_matches(addr: &str, prefix: &str) -> bool {
    addr.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        && addr[prefix.len()..].chars().next().is_none_or(|c| matches!(c, '.' | '[' | '/'))
}
