#![allow(dead_code)]
use plansentry::finding::Severity;
use plansentry::input::{self, ChangeSet, InputKind};
use plansentry::Report;

pub fn fixture(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

pub fn load(name: &str) -> ChangeSet {
    input::parse(&std::fs::read(fixture(name)).unwrap(), InputKind::Auto, false).unwrap()
}

pub fn find<'a>(r: &'a Report, rule: &str, addr: &str) -> Option<&'a plansentry::finding::Finding> {
    r.findings.iter().find(|f| f.rule == rule && f.address == addr)
}

pub fn has(r: &Report, rule: &str, addr: &str, sev: Severity) -> bool {
    r.findings.iter().any(|f| f.rule == rule && f.address == addr && f.severity == sev)
}
