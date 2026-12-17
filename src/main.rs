use anyhow::{bail, Context};
use clap::{Parser, ValueEnum};
use plansentry::finding::Severity;
use plansentry::report::{render, Format};
use plansentry::{analyze, parse_plan, rules, Options};
use std::io::Read;
use std::process::{Command, ExitCode};

/// Flag risky changes in Terraform / OpenTofu plans: data loss, outages,
/// internet exposure and privilege escalation.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Plan file: JSON from `terraform show -json`, a binary plan file, or `-` for stdin
    #[arg(default_value = "-")]
    plan: String,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Exit with code 2 if any finding is at or above this severity
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,

    /// Hide findings below this severity
    #[arg(long, value_enum)]
    min_severity: Option<Severity>,

    /// Skip a rule by id (repeatable)
    #[arg(long = "ignore-rule", value_name = "RULE")]
    ignore_rules: Vec<String>,

    /// Skip resources under an address prefix, e.g. module.sandbox (repeatable)
    #[arg(long = "ignore-address", value_name = "PREFIX")]
    ignore_addresses: Vec<String>,

    /// Binary used to convert binary plan files to JSON (terraform or tofu)
    #[arg(long, default_value = "terraform", env = "PLANSENTRY_BINARY")]
    binary: String,

    /// List all rules and exit
    #[arg(long)]
    list_rules: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Critical,
    High,
    Medium,
    Low,
    Info,
    Never,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            FailOn::Critical => Some(Severity::Critical),
            FailOn::High => Some(Severity::High),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::Low => Some(Severity::Low),
            FailOn::Info => Some(Severity::Info),
            FailOn::Never => None,
        }
    }
}

fn read_input(cli: &Cli) -> anyhow::Result<Vec<u8>> {
    let bytes = if cli.plan == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf).context("reading plan from stdin")?;
        buf
    } else {
        std::fs::read(&cli.plan).with_context(|| format!("reading {}", cli.plan))?
    };
    let looks_like_json = bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    if looks_like_json {
        return Ok(bytes);
    }
    if cli.plan == "-" {
        bail!("stdin is not JSON; pipe the output of `terraform show -json <planfile>`");
    }
    // Binary plan file: let terraform/tofu render it (needs the initialized working dir).
    let out = Command::new(&cli.binary)
        .args(["show", "-json", &cli.plan])
        .output()
        .with_context(|| format!("running `{} show -json` (is it installed?)", cli.binary))?;
    if !out.status.success() {
        bail!("`{} show -json` failed:\n{}", cli.binary, String::from_utf8_lossy(&out.stderr));
    }
    Ok(out.stdout)
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    if cli.list_rules {
        for r in rules::all() {
            println!("{:<36} {}", r.id, r.description);
        }
        return Ok(ExitCode::SUCCESS);
    }
    let plan = parse_plan(&read_input(&cli)?).context("parsing plan JSON")?;
    let opts = Options {
        ignore_rules: cli.ignore_rules,
        ignore_addresses: cli.ignore_addresses,
        min_severity: cli.min_severity,
    };
    let report = analyze(&plan, &opts);
    print!("{}", render(&report, cli.format));

    let failed = matches!((cli.fail_on.threshold(), report.max_severity), (Some(t), Some(m)) if m >= t);
    Ok(if failed { ExitCode::from(2) } else { ExitCode::SUCCESS })
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("plansentry: error: {e:#}");
            ExitCode::from(1)
        }
    }
}
