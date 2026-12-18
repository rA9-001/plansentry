use crate::change::Source;
use crate::finding::Severity;
use crate::Report;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Format {
    /// Human-readable terminal output
    Text,
    /// Markdown, for PR comments or pipeline summaries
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
    let mut line = format!("{} to add, {} to change, {} to destroy", s.create, s.update, s.delete);
    if r.input == Source::Terraform {
        let _ = write!(line, ", {} to replace", s.replace);
    }
    if s.unknown > 0 {
        let _ = write!(line, ", {} unpredictable", s.unknown);
    }
    if s.noise > 0 {
        let _ = write!(line, " ({} what-if noise change(s) hidden)", s.noise);
    }
    line
}

fn evidence_line(r: &Report) -> Option<String> {
    let e = r.evidence.as_ref()?;
    Some(match &e.error {
        Some(err) => format!("Usage checks unavailable: {err}"),
        None if e.checked == 0 => "Usage checks: no deleted or replaced resources with usage metrics".to_string(),
        None => format!(
            "Usage checked for {} resource(s) over {} days: {} in use, {} idle, {} unavailable",
            e.checked, e.days, e.in_use, e.idle, e.unavailable
        ),
    })
}

fn text(r: &Report) -> String {
    let mut out = format!("{}: {}\n", r.input.label(), summary_line(r));
    if let Some(e) = evidence_line(r) {
        let _ = writeln!(out, "{e}");
    }
    out.push('\n');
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
    let mut out = format!("### plansentry — {} review\n\n**{}**\n\n", r.input.label(), summary_line(r));
    if let Some(e) = evidence_line(r) {
        let _ = writeln!(out, "{e}\n");
    }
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
    let _ = writeln!(out, "{}: {}", r.input.label(), summary_line(r));
    if let Some(e) = evidence_line(r) {
        let _ = writeln!(out, "{e}");
    }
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
    let _ = writeln!(out, "{}: {}", r.input.label(), summary_line(r));
    if let Some(e) = evidence_line(r) {
        let _ = writeln!(out, "{e}");
    }
    out
}
