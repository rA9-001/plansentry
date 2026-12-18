# plansentry

**Catch dangerous infrastructure changes before they hit production: Bicep and Terraform.**

A preview of a real deployment (`az deployment what-if` or `terraform plan`) lists hundreds of
changes, and the one that deletes a production database looks just like the rest.
plansentry reads the preview and tells you what matters:

- 💥 **Data loss**: storage accounts, databases, Key Vaults, disks, resource groups deleted or replaced
- 🌐 **Outages**: public IPs that will change, DNS records deleted, **subnets silently removed from a VNet**
- 🔓 **Exposure**: SSH/RDP/database ports opened to the internet, DB firewalls open to `0.0.0.0–255.255.255.255`,
  public network access re-enabled, network firewalls switched from Deny to Allow, storage losing HTTPS-only
- 👑 **Privilege**: Owner / Contributor / User Access Administrator granted, critical at subscription scope
- 🔗 **Private endpoint DNS** (Bicep): endpoints without DNS, pointed at the wrong zone (a blob endpoint
  using the file zone), zones that don't exist or aren't linked to the network clients resolve from,
  and VNet DNS server changes. These cause the classic "private endpoint works, but the name resolves
  to the public IP" outage.

It also does two things other tools don't:

- **Usage evidence** (`--evidence`): for every resource about to be deleted or replaced, it checks
  Azure Monitor and says *"IN USE: 2.1M transactions in the last 7 days"* or *"no activity in the last
  7 days"*, and raises or lowers the severity to match. Reviewers stop guessing.
- **What-if noise filter**: Bicep what-if reports many changes that aren't real (read-only properties,
  `West Europe` vs `westeurope`, resource-id casing). plansentry hides them, so the real changes stand out.

Only **new** risks are reported: an NSG rule that already existed is not re-flagged on every deployment.
It's a single binary; a 150 MB plan is reviewed in about a second.

## Add it to your pipeline (one step)

### Azure DevOps + Bicep

Reference this repo once, then add one step before your deployment:

```yaml
resources:
  repositories:
    - repository: plansentry
      type: github
      name: rA9-001/plansentry
      endpoint: my-github-connection   # any GitHub service connection
      ref: refs/tags/v0.2.0

steps:
  - template: templates/bicep.yml@plansentry
    parameters:
      azureSubscription: my-azure-connection
      resourceGroup: rg-app-prod          # leave out for subscription-scope deployments (set location)
      templateFile: infra/main.bicep
      parametersFile: infra/prod.bicepparam
      evidence: true                      # read Azure: usage of anything being deleted, DNS outside the deployment
  # ... your existing deployment step, unchanged
```

It runs what-if, reports findings as pipeline errors/warnings, adds a report to the run's
**Extensions** tab, and fails the step on high/critical findings.

### Azure DevOps + Terraform

```yaml
steps:
  - script: terraform plan -out tfplan
  - template: templates/plansentry.yml@plansentry
    parameters:
      plan: tfplan
      azureSubscription: my-azure-connection   # optional, needed for evidence
      evidence: true
```

### GitHub Actions

```yaml
- uses: azure/login@v2            # only needed for Bicep or evidence
  with: { client-id: ..., tenant-id: ..., subscription-id: ... }

- uses: rA9-001/plansentry@v0.2.0
  with:
    bicep-file: infra/main.bicep        # or: plan: tfplan
    parameters-file: infra/prod.bicepparam
    resource-group: rg-app-prod
    evidence: true
```

Common options for all three: `failOn` / `fail-on` (`critical`, `high` (default), `medium`, `low`, `info`, `never`)
and `args` (e.g. `--ignore-address rg-sandbox --ignore-rule destroy`).

## Command line

```sh
# Bicep / ARM
az deployment group what-if -g rg-app-prod -f main.bicep -p prod.bicepparam --no-pretty-print > whatif.json
plansentry whatif.json

# Terraform / OpenTofu
terraform plan -out tfplan && plansentry tfplan     # or pass `terraform show -json` output
PLANSENTRY_BINARY=tofu plansentry tfplan

# With usage evidence (uses your `az login`)
plansentry whatif.json --evidence --evidence-days 14
```

```
Bicep/ARM what-if: 5 to add, 4 to change, 2 to destroy (1 what-if noise change(s) hidden)
Usage checked for 2 resource(s) over 7 days: 1 in use, 1 idle, 0 unavailable

CRITICAL  rg-app-prod/Microsoft.Storage/storageAccounts/stappdata
          [destroy-stateful] Microsoft.Storage/storageAccounts will be DESTROYED — data loss is likely — IN USE: 2.1M transactions in the last 7 days

HIGH      rg-app-prod/Microsoft.Network/virtualNetworks/vnet-app
          [azure-subnet-removed] subnet 'snet-db' is missing from the subnet list and will be DELETED — ...

MEDIUM    rg-app-prod/Microsoft.Network/publicIPAddresses/pip-agw
          [destroy-outage-prone] Microsoft.Network/publicIPAddresses will be DESTROYED — the public IP address will change — no activity in the last 7 days
```

| Option | |
|---|---|
| `-f, --format` | `text` (default), `markdown`, `github`, `azure`, `json` |
| `--markdown-file <path>` | also write the Markdown report (for summary pages) |
| `--fail-on <sev>` | exit `2` if any finding ≥ severity. Default `high`; `never` to only report |
| `--min-severity <sev>` | hide findings below a severity |
| `--evidence`, `--evidence-days <n>` | read Azure: real usage of deleted/replaced resources (Azure Monitor, default 7 days, max 93) and private DNS setup outside the deployment |
| `--ignore-rule <id>` | skip a rule (repeatable). See `--list-rules` |
| `--ignore-address <prefix>` | skip resources, e.g. `module.sandbox` or `rg-sandbox` (repeatable) |
| `--keep-noise` | don't hide what-if noise |
| `--input` | `auto` (default), `terraform`, `whatif` |

Exit codes: `0` OK, `1` error, `2` risky changes found.

## How the private endpoint DNS checks work

For every private endpoint the deployment creates or changes, plansentry follows the chain a client
uses to reach it by name:

1. **Zone group**: the endpoint has a private DNS zone group. Without one, the name resolves to the public
   address. This is reported as High when the target's public access is disabled, because connections will fail.
2. **Right zone**: the zone matches the service (`privatelink.blob.core.windows.net` for a `blob`
   endpoint, `privatelink.vaultcore.azure.net` for Key Vault, ...). The zone names come from
   Microsoft's private-link DNS zones module.
3. **Zone exists** and isn't being deleted.
4. **Zone is linked**: to at least one VNet, and to the endpoint's own VNet when that VNet uses
   Azure-provided DNS. VNets with custom DNS servers are assumed to resolve through a DNS resolver
   in the hub.

Resources outside the deployment (for example DNS zones in a hub subscription) are only checked
with `--evidence`, which reads them from Azure. Without it, those checks are skipped, never guessed.
If Azure Policy adds DNS zone groups in your environment, add
`--ignore-rule private-endpoint-dns-missing`.

## How usage evidence works

For each resource that will be **deleted or replaced**, plansentry reads one Azure Monitor platform
metric that shows real use: transactions for storage, connections for databases, requests for web
apps and Key Vaults, bytes for public IPs and load balancers, and more (`src/evidence.rs`).
Platform metrics are collected for every resource by default, so no setup is needed: only read
access, which a deployment identity already has.

- **In use** → severity goes up one level and the finding says how busy it is.
- **Idle** → severity goes down one level (data-loss findings stay, because the data is lost either way).
- **Can't check** (no access, unsupported type) → nothing changes; the review never fails because of it.
  If Azure rejects the aggregation type for a metric, plansentry retries with the metric's default one.

Metric names confirmed against Microsoft's metric reference: storage `Transactions`, Key Vault
`ServiceApiHit`, load balancer and public IP `ByteCount`, Application Gateway `TotalRequests`,
Redis `connectedclients`, Cosmos DB `TotalRequests`. The others still need confirming in a real
subscription; if one is wrong, that resource type shows as "unavailable" in the summary.

The Azure token comes from `PLANSENTRY_AZURE_TOKEN` if set, otherwise from the Azure CLI
(`az account get-access-token`), which the AzureCLI@2 task and `azure/login` provide.
Sovereign clouds: set `PLANSENTRY_ARM_ENDPOINT`.

## Install locally

```sh
cargo install --path .          # or download a binary from Releases
```

## Rules

`plansentry --list-rules`. Rules are plain Rust functions in `src/rules/`. Each one gets a
resource change (Terraform or ARM) and pushes findings. Adding one takes about 20 lines plus a
fixture in `tests/fixtures/`.

## Roadmap

- Private endpoint DNS checks for Terraform plans
- Evidence for NSG rules from VNet flow logs ("this rule allowed 38k connections last week") and for
  role assignments from sign-in logs ("unused for 90 days")
- Config file (`.plansentry.toml`): custom severities, allowlists, extra stateful types
- Post/update a PR comment from the Action and the Azure DevOps templates
- Confirm the remaining metric names in a real subscription
- Deployment stacks (`az stack ... what-if`) and management-group/tenant scope templates
- AWS and GCP rule packs

## Releasing

Bump `version` in `Cargo.toml` and push to `main`: the release workflow builds Linux, macOS and
Windows binaries and publishes release `vX.Y.Z` automatically. Then update the default `version`
in the pipeline templates (`templates/*.yml`) to the new tag.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
