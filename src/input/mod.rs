//! Input parsers. Each turns a tool's output into a list of [`ResourceChange`]s.

pub mod terraform;
pub mod whatif;

use crate::change::{ResourceChange, Source};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InputKind {
    /// Detect from the content
    Auto,
    /// `terraform show -json` / `tofu show -json`
    Terraform,
    /// `az deployment group|sub|mg|tenant what-if --no-pretty-print`
    Whatif,
}

pub struct ChangeSet {
    pub source: Source,
    pub tool_version: Option<String>,
    pub changes: Vec<ResourceChange>,
    /// What-if `Modify` results dropped as noise (no real effect).
    pub noise: usize,
    /// Warnings what-if itself reported about its prediction.
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone)]
pub struct Diagnostic {
    /// `Error`, `Warning` or `Info`.
    pub level: String,
    pub code: String,
    pub message: String,
    pub target: Option<String>,
}

pub fn parse(bytes: &[u8], kind: InputKind, keep_noise: bool) -> anyhow::Result<ChangeSet> {
    match if kind == InputKind::Auto { detect(bytes) } else { kind } {
        InputKind::Whatif => whatif::parse(bytes, keep_noise),
        _ => terraform::parse(bytes),
    }
}

/// Terraform plans start with `format_version`/`terraform_version`; what-if results
/// carry `changes`/`changeType`. Only the start of the file is inspected.
pub fn detect(bytes: &[u8]) -> InputKind {
    let head = &bytes[..bytes.len().min(64 * 1024)];
    let has = |needle: &[u8]| head.windows(needle.len()).any(|w| w == needle);
    if has(b"\"format_version\"") || has(b"\"terraform_version\"") || has(b"\"resource_changes\"") {
        InputKind::Terraform
    } else if has(b"\"changeType\"") || has(b"\"changes\"") {
        InputKind::Whatif
    } else {
        InputKind::Terraform
    }
}
