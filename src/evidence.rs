//! Usage evidence: before a resource is deleted or replaced, look at whether it is
//! actually being used, using Azure Monitor platform metrics. These are collected
//! for every resource by default, so no extra setup (diagnostic settings, flow logs)
//! is needed — only read access, which the pipeline identity already has.

use crate::azure_id;
use crate::finding::Finding;
use anyhow::{bail, Context};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Which platform metric shows that a resource type is in use.
pub struct MetricSpec {
    pub arm_type: &'static str,
    pub metric: &'static str,
    /// `Total`, `Count` (summed) or `Maximum` (peak).
    pub aggregation: &'static str,
    pub label: &'static str,
}

const fn m(arm_type: &'static str, metric: &'static str, aggregation: &'static str, label: &'static str) -> MetricSpec {
    MetricSpec { arm_type, metric, aggregation, label }
}

pub const METRICS: &[MetricSpec] = &[
    m("Microsoft.Storage/storageAccounts", "Transactions", "Total", "transactions"),
    m("Microsoft.Sql/servers/databases", "connection_successful", "Total", "successful connections"),
    m("Microsoft.DBforPostgreSQL/flexibleServers", "active_connections", "Maximum", "active connections"),
    m("Microsoft.DBforMySQL/flexibleServers", "active_connections", "Maximum", "active connections"),
    m("Microsoft.DocumentDB/databaseAccounts", "TotalRequests", "Count", "requests"),
    m("Microsoft.Cache/redis", "connectedclients", "Maximum", "connected clients"),
    m("Microsoft.KeyVault/vaults", "ServiceApiHit", "Count", "API requests"),
    m("Microsoft.Web/sites", "Requests", "Total", "requests"),
    m("Microsoft.ApiManagement/service", "Requests", "Total", "API requests"),
    m("Microsoft.Network/publicIPAddresses", "ByteCount", "Total", "of traffic"),
    m("Microsoft.Network/loadBalancers", "ByteCount", "Total", "of traffic"),
    m("Microsoft.Network/applicationGateways", "TotalRequests", "Total", "requests"),
    m("Microsoft.Network/privateEndpoints", "PEBytesIn", "Total", "of inbound traffic"),
    m("Microsoft.Network/dnsZones", "QueryVolume", "Total", "DNS queries"),
    m("Microsoft.Cdn/profiles", "RequestCount", "Total", "requests"),
    m("Microsoft.ServiceBus/namespaces", "IncomingMessages", "Total", "incoming messages"),
    m("Microsoft.EventHub/namespaces", "IncomingMessages", "Total", "incoming messages"),
    m("Microsoft.ContainerRegistry/registries", "TotalPullCount", "Total", "image pulls"),
    m("Microsoft.Compute/virtualMachines", "Network In Total", "Total", "of inbound network traffic"),
];

pub fn metric_for(arm_type: &str) -> Option<&'static MetricSpec> {
    METRICS.iter().find(|s| s.arm_type.eq_ignore_ascii_case(arm_type))
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub metric: String,
    pub value: f64,
    pub unit: String,
    pub days: u32,
    pub in_use: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EvidenceSummary {
    pub days: u32,
    pub checked: usize,
    pub in_use: usize,
    pub idle: usize,
    pub unavailable: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Something that can report how much a resource was used. Implemented by
/// [`AzureClient`]; tests use fakes.
pub trait UsageSource: Sync {
    /// Returns (value, unit) for the metric over the last `days` days.
    fn usage(&self, resource_id: &str, spec: &MetricSpec, days: u32) -> Result<(f64, String), String>;
}

/// Annotates delete/replace findings with real usage and adjusts their severity:
/// in use -> one level higher; idle -> one level lower (except data-loss findings,
/// because the data is lost either way).
pub fn enrich(findings: &mut [Finding], source: &dyn UsageSource, days: u32) -> EvidenceSummary {
    let mut targets: BTreeMap<String, &'static MetricSpec> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.rule.starts_with("destroy")) {
        if let Some(id) = &f.resource_id
            && let Some(spec) = azure_id::arm_type(id).as_deref().and_then(metric_for)
        {
            targets.insert(id.clone(), spec);
        }
    }
    let targets: Vec<(String, &'static MetricSpec)> = targets.into_iter().collect();

    // A handful of independent HTTP calls: run up to 8 at a time.
    let results: BTreeMap<String, Result<(f64, String), String>> = std::thread::scope(|s| {
        targets
            .chunks(8)
            .flat_map(|chunk| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|(id, spec)| s.spawn(move || (id.clone(), source.usage(id, spec, days))))
                    .collect();
                handles.into_iter().map(|h| h.join().expect("usage lookup thread panicked")).collect::<Vec<_>>()
            })
            .collect()
    });

    let mut summary = EvidenceSummary { days, checked: results.len(), ..Default::default() };
    for (id, result) in &results {
        match result {
            Ok((value, _)) if *value > 0.0 => summary.in_use += 1,
            Ok(_) => summary.idle += 1,
            Err(e) => {
                summary.unavailable += 1;
                eprintln!("plansentry: usage check unavailable for {id}: {e}");
            }
        }
    }
    if summary.checked > 0 && summary.unavailable == summary.checked {
        summary.error = results.values().find_map(|r| r.as_ref().err().cloned());
    }

    for f in findings.iter_mut().filter(|f| f.rule.starts_with("destroy")) {
        let Some(id) = f.resource_id.clone() else { continue };
        let (Some(spec), Some(Ok((value, unit)))) = (targets.iter().find(|(t, _)| *t == id).map(|(_, s)| *s), results.get(&id))
        else {
            continue;
        };
        let text = describe(spec, *value, unit);
        let in_use = *value > 0.0;
        if in_use {
            f.severity = f.severity.raised();
            f.message.push_str(&format!(" — IN USE: {text} in the last {days} days"));
        } else if f.rule == "destroy-stateful" {
            f.message.push_str(&format!(" — no activity in the last {days} days (its data would still be lost)"));
        } else {
            f.severity = f.severity.lowered();
            f.message.push_str(&format!(" — no activity in the last {days} days"));
        }
        f.evidence = Some(Evidence {
            metric: spec.metric.to_string(),
            value: *value,
            unit: unit.clone(),
            days,
            in_use,
            summary: text,
        });
    }
    summary
}

fn describe(spec: &MetricSpec, value: f64, unit: &str) -> String {
    if spec.aggregation == "Maximum" {
        format!("up to {} {}", human_count(value), spec.label)
    } else if unit.eq_ignore_ascii_case("Bytes") {
        format!("{} {}", human_bytes(value), spec.label)
    } else {
        format!("{} {}", human_count(value), spec.label)
    }
}

pub fn human_count(v: f64) -> String {
    match v {
        v if v >= 1e9 => format!("{:.1}B", v / 1e9),
        v if v >= 1e6 => format!("{:.1}M", v / 1e6),
        v if v >= 1e3 => format!("{:.1}k", v / 1e3),
        v => format!("{}", v.round() as u64),
    }
}

pub fn human_bytes(v: f64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = v;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{} B", v.round() as u64) } else { format!("{v:.1} {}", UNITS[i]) }
}

// ---------- Azure access (metrics and resource reads) ----------

pub struct AzureClient {
    agent: ureq::Agent,
    endpoint: String,
    token: String,
}

impl AzureClient {
    /// Uses `PLANSENTRY_AZURE_TOKEN` if set, otherwise asks the Azure CLI for a token
    /// (works inside the AzureCLI@2 task and after `azure/login` in GitHub Actions).
    pub fn connect(endpoint: &str) -> anyhow::Result<Self> {
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let token = match std::env::var("PLANSENTRY_AZURE_TOKEN") {
            Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
            _ => az_token(&endpoint)?,
        };
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .http_status_as_error(false)
            // OS trust store, so TLS-inspecting corporate proxies on self-hosted agents work.
            .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
            .build();
        Ok(Self { agent: config.into(), endpoint, token })
    }
}

fn az_token(endpoint: &str) -> anyhow::Result<String> {
    let az = if cfg!(windows) { "az.cmd" } else { "az" };
    let out = Command::new(az)
        .args(["account", "get-access-token", "--resource", &format!("{endpoint}/"), "--query", "accessToken", "-o", "tsv"])
        .output()
        .context("could not run the Azure CLI (`az`) to get a token: install it and log in, or set PLANSENTRY_AZURE_TOKEN")?;
    if !out.status.success() {
        bail!("`az account get-access-token` failed (not logged in?): {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let token = String::from_utf8(out.stdout)?.trim().to_string();
    if token.is_empty() {
        bail!("`az account get-access-token` returned no token");
    }
    Ok(token)
}

impl AzureClient {
    fn query(&self, resource_id: &str, spec: &MetricSpec, days: u32, aggregation: Option<&str>) -> Result<Value, (u16, String)> {
        let end = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| (0, e.to_string()))?.as_secs();
        let start = end - u64::from(days) * 86_400;
        let aggregation = aggregation.map(|a| format!("&aggregation={a}")).unwrap_or_default();
        let url = format!(
            "{}{}/providers/Microsoft.Insights/metrics?api-version=2023-10-01&metricnames={}{aggregation}&interval=P1D&timespan={}/{}",
            self.endpoint,
            resource_id.replace(' ', "%20"),
            spec.metric.replace(' ', "%20"),
            iso_utc(start),
            iso_utc(end)
        );
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &format!("Bearer {}", self.token))
            .call()
            .map_err(|e| (0, e.to_string()))?;
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().map_err(|e| (status, format!("HTTP {status}: {e}")))?;
        if !(200..300).contains(&status) {
            let msg = body.pointer("/error/message").and_then(Value::as_str).unwrap_or("request failed");
            return Err((status, format!("HTTP {status}: {msg}")));
        }
        Ok(body)
    }
}

impl crate::network::AzureReader for AzureClient {
    fn get(&self, id: &str, api_version: &str) -> Result<Option<Value>, String> {
        let url = format!("{}{}?api-version={api_version}", self.endpoint, id.replace(' ', "%20"));
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &format!("Bearer {}", self.token))
            .call()
            .map_err(|e| e.to_string())?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        let body: Value = resp.body_mut().read_json().map_err(|e| format!("HTTP {status}: {e}"))?;
        if !(200..300).contains(&status) {
            let msg = body.pointer("/error/message").and_then(Value::as_str).unwrap_or("request failed");
            return Err(format!("HTTP {status}: {msg}"));
        }
        Ok(Some(body))
    }
}

impl UsageSource for AzureClient {
    fn usage(&self, resource_id: &str, spec: &MetricSpec, days: u32) -> Result<(f64, String), String> {
        let body = match self.query(resource_id, spec, days, Some(spec.aggregation)) {
            Ok(body) => body,
            // Unsupported aggregation for this metric: retry with its default one.
            Err((400, _)) => self.query(resource_id, spec, days, None).map_err(|(_, e)| e)?,
            Err((_, e)) => return Err(e),
        };
        parse_metrics(&body, spec)
    }
}

/// Sum (or peak, for `Maximum`) of all data points in an Azure Monitor metrics response.
pub fn parse_metrics(body: &Value, spec: &MetricSpec) -> Result<(f64, String), String> {
    let metric = body.pointer("/value/0").ok_or("response contains no metric")?;
    if let Some(code) = metric.get("errorCode").and_then(Value::as_str)
        && code != "Success"
    {
        let msg = metric.get("errorMessage").and_then(Value::as_str).unwrap_or(code);
        return Err(msg.to_string());
    }
    let unit = metric.get("unit").and_then(Value::as_str).unwrap_or("Count").to_string();
    let points: Vec<&Value> = metric
        .get("timeseries")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|ts| ts.get("data").and_then(Value::as_array))
        .flatten()
        .collect();
    // Use the requested aggregation, or whichever one the API returned instead.
    let wanted = spec.aggregation.to_ascii_lowercase();
    let key = [wanted.as_str(), "total", "count", "maximum", "average"]
        .into_iter()
        .find(|k| points.iter().any(|p| p.get(*k).is_some_and(Value::is_number)))
        .unwrap_or(&wanted);
    let values = points.iter().filter_map(|p| p.get(key).and_then(Value::as_f64));
    let value = if matches!(key, "maximum" | "average") { values.fold(0.0, f64::max) } else { values.sum() };
    Ok((value, unit))
}

/// Seconds since the Unix epoch -> `2026-12-18T09:30:00Z`.
pub fn iso_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant), valid for all dates after 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso_utc(1_797_582_645), "2026-12-18T08:30:45Z");
    }

    #[test]
    fn metric_parsing() {
        let spec = metric_for("microsoft.storage/STORAGEACCOUNTS").unwrap();
        let body = json!({"value": [{"name": {"value": "Transactions"}, "unit": "Count", "errorCode": "Success",
            "timeseries": [{"data": [{"timeStamp": "t1", "total": 1000.0}, {"timeStamp": "t2"}, {"timeStamp": "t3", "total": 234.0}]}]}]});
        assert_eq!(parse_metrics(&body, spec).unwrap(), (1234.0, "Count".to_string()));

        // The API answered with a different aggregation than requested.
        let kv = metric_for("Microsoft.KeyVault/vaults").unwrap();
        let body = json!({"value": [{"unit": "Count", "timeseries": [{"data": [{"total": 5.0}, {"total": 7.0}]}]}]});
        assert_eq!(parse_metrics(&body, kv).unwrap().0, 12.0);

        let redis = metric_for("Microsoft.Cache/redis").unwrap();
        let body = json!({"value": [{"unit": "Count", "timeseries": [{"data": [{"maximum": 3.0}, {"maximum": 12.0}]}]}]});
        assert_eq!(parse_metrics(&body, redis).unwrap().0, 12.0);
    }

    #[test]
    fn humanize() {
        assert_eq!(human_count(2_134_567.0), "2.1M");
        assert_eq!(human_count(12.0), "12");
        assert_eq!(human_bytes(1_288_490_189.0), "1.2 GB");
    }
}
