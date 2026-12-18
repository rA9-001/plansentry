use anyhow::{bail, Context};
use clap::{Parser, ValueEnum};
use plansentry::evidence::{AzureClient, EvidenceSummary, UsageSource};
use plansentry::network::{self, AzureReader};
use plansentry::finding::Severity;
use plansentry::input::{self, InputKind};
use plansentry::report::{render, Format};
use plansentry::{analyze_full, rules, Options};
use std::io::Read;
use std::process::{Command, ExitCode};

/// Flag risky infrastructure changes before they ship: data loss, outages, internet
/// exposure and privilege escalation. Reads Terraform/OpenTofu plans and Bicep/ARM
/// what-if results.
#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Terraform plan JSON (`terraform show -json`), a binary Terraform plan file,
    /// what-if JSON (`az deployment group what-if --no-pretty-print`), or `-` for stdin
    #[arg(default_value = "-")]
    plan: String,

    /// Input format
    #[arg(long, value_enum, default_value_t = InputKind::Auto)]
    input: InputKind,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Also write the Markdown report to this file (for pipeline summary pages)
    #[arg(long, value_name = "PATH")]
    markdown_file: Option<std::path::PathBuf>,

    /// Exit with code 2 if any finding is at or above this severity
    #[arg(long, value_enum, default_value_t = FailOn::High)]
    fail_on: FailOn,

    /// Hide findings below this severity
    #[arg(long, value_enum)]
    min_severity: Option<Severity>,

    /// Skip a rule by id (repeatable)
    #[arg(long = "ignore-rule", value_name = "RULE")]
    ignore_rules: Vec<String>,

    /// Skip resources under an address prefix, e.g. module.sandbox or rg-sandbox (repeatable)
    #[arg(long = "ignore-address", value_name = "PREFIX")]
    ignore_addresses: Vec<String>,

    /// Keep what-if changes that look like noise (read-only properties, case-only differences)
    #[arg(long)]
    keep_noise: bool,

    /// Read Azure for context: real usage (Azure Monitor metrics) of resources about to
    /// be deleted or replaced, and private DNS setup outside the deployment. Needs Azure
    /// read access: `az login`, or PLANSENTRY_AZURE_TOKEN
    #[arg(long)]
    evidence: bool,

    /// Days of usage history to check
    #[arg(long, default_value_t = 7, value_parser = clap::value_parser!(u32).range(1..=93))]
    evidence_days: u32,

    /// Azure Resource Manager endpoint (change for sovereign clouds)
    #[arg(long, env = "PLANSENTRY_ARM_ENDPOINT", default_value = "https://management.azure.com")]
    arm_endpoint: String,

    /// Binary used to convert binary Terraform plan files to JSON (terraform or tofu)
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
        std::io::stdin().read_to_end(&mut buf).context("reading input from stdin")?;
        buf
    } else {
        std::fs::read(&cli.plan).with_context(|| format!("reading {}", cli.plan))?
    };
    // Tolerate a UTF-8 byte-order mark (PowerShell's `Out-File` writes one).
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").map(<[u8]>::to_vec).unwrap_or(bytes);
    let looks_like_json = bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
    if looks_like_json {
        return Ok(bytes);
    }
    if cli.plan == "-" || cli.input == InputKind::Whatif {
        bail!("input is not JSON; pass `terraform show -json` output or `az deployment ... what-if --no-pretty-print` output");
    }
    // Binary Terraform plan file: let terraform/tofu render it (needs the initialized working dir).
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
        for (id, description) in network::RULES {
            println!("{id:<36} {description}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let set = input::parse(&read_input(&cli)?, cli.input, cli.keep_noise).context("parsing input")?;
    let opts = Options {
        ignore_rules: cli.ignore_rules,
        ignore_addresses: cli.ignore_addresses,
        min_severity: cli.min_severity,
    };

    let report = if cli.evidence {
        match AzureClient::connect(&cli.arm_endpoint) {
            Ok(client) => analyze_full(
                &set,
                &opts,
                Some((&client as &dyn UsageSource, cli.evidence_days)),
                Some(&client as &dyn AzureReader),
            ),
            // Usage checks are advisory: never fail the review because Azure is unreachable.
            Err(e) => {
                eprintln!("plansentry: warning: usage checks skipped: {e:#}");
                let mut r = analyze_full(&set, &opts, None, None);
                r.evidence = Some(EvidenceSummary { days: cli.evidence_days, error: Some(format!("{e:#}")), ..Default::default() });
                r
            }
        }
    } else {
        analyze_full(&set, &opts, None, None)
    };
    print!("{}", render(&report, cli.format));
    if let Some(path) = &cli.markdown_file {
        std::fs::write(path, render(&report, Format::Markdown)).with_context(|| format!("writing {}", path.display()))?;
    }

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
