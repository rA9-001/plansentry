# plansentry

**Catch dangerous Terraform / OpenTofu changes before they hit production.**

`terraform plan` output for a real environment is hundreds of lines, and the one
line that deletes your production database looks just like the other 300.
plansentry reads the plan and tells you, in seconds, what actually matters:

- 💥 **Data loss**: stateful resources being destroyed or *replaced* (storage accounts, databases, Key Vaults, disks, resource groups…), including *which attribute* forced the replacement
- 🌐 **Outages**: public IPs that will change, DNS records deleted, VNets/subnets/gateways recreated
- 🔓 **Exposure**: NSG rules newly opening SSH/RDP/DB ports to the internet, DB firewalls opened to `0.0.0.0–255.255.255.255`, "Allow Azure services", storage accounts losing HTTPS-only or regaining public access
- 👑 **Privilege**: `Owner` / `Contributor` / `User Access Administrator` granted, flagged critical at subscription or management-group scope

Azure-first, with starter AWS rules. Only **new** risks are reported: an NSG rule that already
existed is not re-flagged on every update.

It's a single static binary with no runtime, no cloud credentials, and no network access.
It analyses a 150 MB plan in under a second.

## Usage

```sh
terraform plan -out tfplan
terraform show -json tfplan > plan.json
plansentry plan.json

# or point it at the binary plan directly (runs `terraform show -json` for you)
plansentry tfplan
PLANSENTRY_BINARY=tofu plansentry tfplan     # OpenTofu
```

```
Plan: 7 to add, 2 to change, 2 to destroy, 2 to replace

CRITICAL  azurerm_mssql_firewall_rule.everyone
          [azure-db-firewall-open] firewall rule allows the ENTIRE internet (0.0.0.0 - 255.255.255.255)

CRITICAL  azurerm_storage_account.data
          [destroy-stateful] azurerm_storage_account will be REPLACED (destroyed and recreated) (forced by: name) — data loss is likely

HIGH      azurerm_public_ip.lb
          [destroy-outage-prone] azurerm_public_ip will be REPLACED (destroyed and recreated) (forced by: sku) — the public IP address will change
```

| Option | |
|---|---|
| `-f, --format` | `text` (default), `markdown`, `github`, `azure`, `json` |
| `--fail-on <sev>` | exit `2` if any finding ≥ severity. Default `high`; `never` to only report |
| `--min-severity <sev>` | hide findings below a severity |
| `--ignore-rule <id>` | skip a rule (repeatable). See `--list-rules` |
| `--ignore-address <prefix>` | skip resources, e.g. `module.sandbox` (repeatable) |

Exit codes: `0` OK, `1` error, `2` risky changes found.

## Add it to your pipeline (one step)

### GitHub Actions

```yaml
- run: terraform plan -out tfplan
- uses: rA9-001/plansentry@v0.1.0
  with:
    plan: tfplan               # binary plan or `terraform show -json` output
    # fail-on: high            # critical | high | medium | low | info | never
    # args: --ignore-address module.sandbox
```

You get inline annotations, a report table on the run summary page, and the step fails on high/critical findings.

### Azure DevOps

Reference this repo once, then use the template like an import:

```yaml
resources:
  repositories:
    - repository: plansentry
      type: github
      name: rA9-001/plansentry
      endpoint: my-github-connection   # any GitHub service connection
      ref: refs/tags/v0.1.0

steps:
  - script: terraform plan -out tfplan
  - template: templates/plansentry.yml@plansentry
    parameters:
      plan: tfplan
      # failOn: high
```

Findings appear as pipeline errors/warnings, a report is added to the run's **Extensions** summary tab, and the step fails on high/critical findings.

### Anywhere else

`plansentry plan.json --format json` gives you machine-readable output for any CI system or script.

## Install locally

```sh
cargo install --path .          # or download a binary from Releases
```

## Rules

```
plansentry --list-rules
```

Rules are plain Rust functions in `src/rules/`; each gets one resource change
(`before`, `after`, actions, replace paths) and pushes findings. Adding one is
~20 lines plus a fixture in `tests/fixtures/`.

## Roadmap

- Config file (`.plansentry.toml`): custom severities, per-resource allowlists, custom stateful types
- Post/update a PR comment directly (GitHub + Azure DevOps APIs)
- More Azure coverage: AKS (public API server, local accounts), App Service (HTTPS-only, TLS), SQL (TDE, auditing), Private Endpoint removal
- `azapi_resource` support
- AWS and GCP rule packs
- Post/update a PR comment from the Action and the Azure DevOps template
- Publish to crates.io and the GitHub Marketplace
