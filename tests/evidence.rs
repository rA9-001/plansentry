mod common;
use common::*;
use plansentry::evidence::{MetricSpec, UsageSource};
use plansentry::finding::Severity::*;
use plansentry::{analyze_with_evidence, Options};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};

/// Storage accounts are busy, everything else is idle.
struct Fake;
impl UsageSource for Fake {
    fn usage(&self, id: &str, _spec: &MetricSpec, _days: u32) -> Result<(f64, String), String> {
        Ok(if id.contains("storageAccounts") { (2_134_567.0, "Count".into()) } else { (0.0, "Bytes".into()) })
    }
}

struct Down;
impl UsageSource for Down {
    fn usage(&self, _: &str, _: &MetricSpec, _: u32) -> Result<(f64, String), String> {
        Err("HTTP 403: AuthorizationFailed".into())
    }
}

#[test]
fn usage_raises_busy_and_lowers_idle_findings() {
    for (fixture_name, storage, pip) in [
        ("azure_risky.json", "azurerm_storage_account.data", "azurerm_public_ip.lb"),
        ("whatif_risky.json", "rg-app-prod/Microsoft.Storage/storageAccounts/stappdata", "rg-app-prod/Microsoft.Network/publicIPAddresses/pip-agw"),
    ] {
        let r = analyze_with_evidence(&load(fixture_name), &Options::default(), Some((&Fake, 7)));
        let st = find(&r, "destroy-stateful", storage).unwrap();
        assert_eq!(st.severity, Critical);
        assert!(st.message.contains("IN USE: 2.1M transactions in the last 7 days"), "{}", st.message);
        assert!(st.evidence.as_ref().unwrap().in_use);

        let ip = find(&r, "destroy-outage-prone", pip).unwrap();
        assert_eq!(ip.severity, Medium, "idle public IP is lowered from High");
        assert!(ip.message.contains("no activity in the last 7 days"));

        let e = r.evidence.as_ref().unwrap();
        assert_eq!((e.checked, e.in_use, e.idle, e.unavailable), (2, 1, 1, 0));
    }
}

#[test]
fn usage_failures_change_nothing() {
    let plain = analyze_with_evidence(&load("whatif_risky.json"), &Options::default(), None);
    let r = analyze_with_evidence(&load("whatif_risky.json"), &Options::default(), Some((&Down, 7)));
    let sev = |r: &plansentry::Report| r.findings.iter().map(|f| (f.address.clone(), f.severity)).collect::<Vec<_>>();
    assert_eq!(sev(&plain), sev(&r));
    assert!(r.evidence.unwrap().error.unwrap().contains("403"));
}

/// Minimal stand-in for the Azure Monitor metrics API. `reply` maps a request path
/// to (status, JSON body).
fn mock_azure_monitor(reply: fn(&str) -> (u16, String)) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or_default().to_string();
            let (status, body) = reply(&path);
            log.lock().unwrap().push(req);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (base, seen)
}

fn metrics_body(key: &str, value: f64) -> String {
    format!(r#"{{"value":[{{"name":{{"value":"m"}},"unit":"Count","errorCode":"Success","timeseries":[{{"data":[{{"{key}":{value}}},{{"{key}":{value}}}]}}]}}]}}"#)
}

fn run_with_mock(plan: &str, endpoint: &str, extra: &[&str]) -> (bool, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_plansentry"));
    cmd.args([&fixture(plan), "--evidence", "--fail-on", "never"])
        .args(extra)
        .env("PLANSENTRY_ARM_ENDPOINT", endpoint)
        .env("PLANSENTRY_AZURE_TOKEN", "test-token");
    for v in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        cmd.env_remove(v);
    }
    let out = cmd.output().unwrap();
    (out.status.success(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn cli_queries_azure_monitor() {
    let (endpoint, seen) = mock_azure_monitor(|path| (200, metrics_body("total", if path.contains("storageAccounts") { 1500.0 } else { 0.0 })));
    let (ok, text, stderr) = run_with_mock("whatif_risky.json", &endpoint, &["--evidence-days", "14"]);
    assert!(ok, "{text}\n{stderr}");
    assert!(text.contains("IN USE: 3.0k transactions in the last 14 days"), "{text}");
    assert!(text.contains("Usage checked for 2 resource(s) over 14 days: 1 in use, 1 idle, 0 unavailable"), "{text}");

    let requests = seen.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.contains("authorization: Bearer test-token") || r.contains("Authorization: Bearer test-token")));
    let storage = requests.iter().find(|r| r.contains("storageAccounts")).unwrap();
    assert!(storage.contains("/providers/Microsoft.Insights/metrics?api-version=2023-10-01&metricnames=Transactions&aggregation=Total"));
}

#[test]
fn cli_without_azure_login_still_reviews() {
    let out = Command::new(env!("CARGO_BIN_EXE_plansentry"))
        .args([&fixture("whatif_risky.json"), "--evidence", "--fail-on", "never"])
        .env_remove("PLANSENTRY_AZURE_TOKEN")
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("Usage checks unavailable"));
    assert!(String::from_utf8(out.stderr).unwrap().contains("usage checks skipped"));
}

#[test]
fn cli_retries_without_unsupported_aggregation() {
    // Reject any explicit aggregation; answer with the metric's default one.
    let (endpoint, seen) = mock_azure_monitor(|path| {
        if path.contains("aggregation=") {
            (400, r#"{"error":{"code":"BadRequest","message":"Aggregation not supported"}}"#.to_string())
        } else {
            (200, metrics_body("count", 21.0))
        }
    });
    let (ok, text, stderr) = run_with_mock("whatif_potential.json", &endpoint, &[]);
    assert!(ok, "{text}\n{stderr}");
    assert!(text.contains("IN USE: 42 API requests in the last 7 days"), "{text}");
    assert_eq!(seen.lock().unwrap().len(), 2, "one rejected request, one retry");
}

#[test]
fn cli_reads_dns_setup_outside_the_deployment() {
    let (endpoint, seen) = mock_azure_monitor(|path| {
        let p = path.split('?').next().unwrap_or_default();
        let hub_vnet = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-hub/providers/Microsoft.Network/virtualNetworks/vnet-hub";
        match p {
            _ if p.ends_with("privatelink.documents.azure.com") => (200, r#"{"name":"privatelink.documents.azure.com"}"#.into()),
            _ if p.ends_with("privatelink.documents.azure.com/virtualNetworkLinks") => {
                (200, format!(r#"{{"value":[{{"properties":{{"virtualNetwork":{{"id":"{hub_vnet}"}}}}}}]}}"#))
            }
            _ if p.ends_with("pe-old/privateDnsZoneGroups") => (403, r#"{"error":{"code":"AuthorizationFailed","message":"no access"}}"#.into()),
            _ => (404, r#"{"error":{"code":"NotFound","message":"not found"}}"#.into()),
        }
    });
    let (ok, text, stderr) = run_with_mock("whatif_network.json", &endpoint, &[]);
    assert!(ok, "{text}\n{stderr}");
    assert!(text.contains("pe-cosmos") && text.contains("VNet vnet-app uses Azure-provided DNS, but private DNS zone privatelink.documents.azure.com"), "{text}");
    assert!(text.contains("private DNS zone privatelink.mongo.cosmos.azure.com") && text.contains("does not exist"), "{text}");
    // No access is reported on stderr and treated as unknown, never as a finding.
    assert!(!text.contains("pe-old"), "{text}");
    assert!(stderr.contains("could not read") && stderr.contains("HTTP 403"), "{stderr}");
    assert!(seen.lock().unwrap().iter().all(|r| r.contains("api-version=")));
}
