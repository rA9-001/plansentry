use crate::finding::Severity;
use crate::Report;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Format {
    /// Human-readable terminal output
    Text,
    /// Markdown, for PR comments or $GITHUB_STEP_SUMMARY
    Markdown,
    /// GitHub Actions workflow commands (inline annotations)
    Github,
    /// Azure DevOps logging commands (pipeline warnings/errors)
    Azure,
    /// Machine-readable JSON
    Json,
}

pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Text => text(report),
        Format::Markdown => markdown(report),
        Format::Github => github(report),
        Format::Azure => azure(report),
        Format::Json => serde_json::to_string_pretty(report).expect("report serializes") + "\n",
    }
}

fn summary_line(r: &Report) -> String {
    let s = &r.summary;
    format!(
        "Plan: {} to add, {} to change, {} to destroy, {} to replace",
        s.create, s.update, s.delete, s.replace
    )
}

fn text(r: &Report) -> String {
    let mut out = summary_line(r) + "\n\n";
    if r.findings.is_empty() {
        out.push_str("No risky changes detected.\n");
        return out;
    }
    for f in &r.findings {
        let _ = writeln!(out, "{:<9} {}\n          [{}] {}\n", f.severity.label(), f.address, f.rule, f.message);
    }
    let _ = writeln!(out, "{} finding(s).", r.findings.len());
    out
}

fn icon(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "🔴",
        Severity::High => "🟠",
        Severity::Medium => "🟡",
        Severity::Low => "🔵",
        Severity::Info => "⚪",
    }
}

fn markdown(r: &Report) -> String {
    let mut out = String::from("### plansentry — Terraform plan review\n\n");
    let _ = writeln!(out, "**{}**\n", summary_line(r).trim_start_matches("Plan: "));
    if r.findings.is_empty() {
        out.push_str("✅ No risky changes detected.\n");
        return out;
    }
    out.push_str("| Severity | Resource | Finding |\n|---|---|---|\n");
    for f in &r.findings {
        let msg = f.message.replace('|', "\\|");
        let _ = writeln!(out, "| {} {} | `{}` | {} <sub>`{}`</sub> |", icon(f.severity), f.severity.label(), f.address, msg, f.rule);
    }
    out
}

fn gh_escape_data(s: &str) -> String {
    s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A")
}
fn gh_escape_prop(s: &str) -> String {
    gh_escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

fn github(r: &Report) -> String {
    let mut out = String::new();
    for f in &r.findings {
        let level = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            _ => "notice",
        };
        let title = gh_escape_prop(&format!("{} {}", f.severity.label(), f.address));
        let _ = writeln!(out, "::{level} title={title}::{}", gh_escape_data(&format!("[{}] {}", f.rule, f.message)));
    }
    let _ = writeln!(out, "{}", summary_line(r));
    out
}

fn azure_escape(s: &str) -> String {
    s.replace('%', "%AZP25").replace('\r', "%0D").replace('\n', "%0A")
}

fn azure(r: &Report) -> String {
    let mut out = String::new();
    for f in &r.findings {
        // Azure DevOps only has warning/error issue types.
        let level = if f.severity >= Severity::High { "error" } else { "warning" };
        let _ = writeln!(
            out,
            "##vso[task.logissue type={level}]{}",
            azure_escape(&format!("{} {}: [{}] {}", f.severity.label(), f.address, f.rule, f.message))
        );
    }
    let _ = writeln!(out, "{}", summary_line(r));
    out
}
