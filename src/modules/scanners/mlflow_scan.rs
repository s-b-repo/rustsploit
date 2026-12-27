//! MLflow Tracking Server Scanner
//!
//! Fingerprints an MLflow tracking server (default port 5000): liveness via
//! `GET /health` and — the exposure that matters — whether the experiment
//! registry is readable without authentication via
//! `GET /api/2.0/mlflow/experiments/list`. MLflow has no built-in auth
//! (auth is an enterprise/extension feature), so a reachable tracking server
//! typically discloses every experiment, run parameter, and artifact URI to
//! anyone who can connect.
//!
//! For authorized penetration testing only.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::network::{build_http_client, format_host_port, http_get_status_body};
use crate::utils::{cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_port};

/// Cap on experiment names printed / stored, so a registry with thousands of
/// experiments stays a bounded finding instead of a context flood.
const MAX_LISTED_EXPERIMENTS: usize = 50;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "MLflow Tracking Server Scanner".into(),
        description: "Fingerprints an MLflow tracking server: GET /health for liveness and \
            GET /api/2.0/mlflow/experiments/list for the experiment registry. MLflow has no \
            built-in authentication, so a reachable server normally discloses all experiments \
            (and their artifact URIs) unauthenticated — reported here as the exposure."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://mlflow.org/docs/latest/tracking.html".into(),
            "https://mlflow.org/docs/latest/api_reference/rest-api.html".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: Some(5000),
    }
}

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   MLflow Tracking Server Scanner                             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Health + experiment registry check (5000)                  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Validate the operator-supplied scheme (see ollama_scan::check_scheme).
fn check_scheme(scheme: &str) -> Result<String> {
    match scheme.trim().to_ascii_lowercase().as_str() {
        "http" => Ok("http".to_string()),
        "https" => Ok("https".to_string()),
        other => Err(anyhow!(
            "Invalid scheme '{}' (expected http or https)",
            other
        )),
    }
}

/// MLflow `/health` answers the literal body `OK` when the server is up.
fn is_healthy(status: u16, body: &str) -> bool {
    status == 200 && body.trim() == "OK"
}

/// `(experiment_id, name)` pairs from an experiments-list body:
/// `{"experiments":[{"experiment_id":"0","name":"Default",...}]}`.
fn parse_experiments(body: &str) -> Vec<(String, String)> {
    let parsed = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("mlflow_scan: experiments body was not JSON: {}", e);
            return Vec::new();
        }
    };
    let items = match parsed.get("experiments") {
        Some(serde_json::Value::Array(items)) => items,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in items {
        let id = match item.get("experiment_id") {
            Some(serde_json::Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        match item.get("name") {
            Some(serde_json::Value::String(name)) if !name.is_empty() => {
                out.push((id, name.clone()));
            }
            other => {
                tracing::debug!(
                    "mlflow_scan: skipping experiment without a name: {:?}",
                    other
                );
            }
        }
    }
    out
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("mlflow_scan requires a single-host target")?;

    display_banner();
    let mut outcome = ModuleOutcome::ok();

    let port = cfg_prompt_port("port", "MLflow port", 5000).await?;
    let scheme = check_scheme(&cfg_prompt_default("scheme", "Scheme (http/https)", "http").await?)?;
    let timeout_secs = u64::try_from(
        cfg_prompt_int_range("timeout", "Connection timeout (seconds)", 10, 1, 60).await?,
    )
    .with_context(|| "timeout out of range")?;

    if ctx.prompt_only {
        return Ok(outcome);
    }

    let base = format!("{}://{}", scheme, format_host_port(target, port));
    crate::mprintln!(
        "{}",
        format!("[*] Target: {} (timeout {}s)", base, timeout_secs).cyan()
    );

    let client = build_http_client(Duration::from_secs(timeout_secs))
        .with_context(|| format!("failed to build HTTP client for {}", base))?;

    // --- Health probe ---
    ctx.rate_limit(target).await;
    let health_url = format!("{}/health", base);
    let healthy = match http_get_status_body(&client, &health_url).await {
        Ok((status, body)) => {
            let up = is_healthy(status, &body);
            if up {
                crate::mprintln!("{}", "[+] GET /health -> 200 OK (MLflow up)".green());
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {} (body not 'OK')", health_url, status).yellow()
                );
            }
            up
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", health_url, e);
            false
        }
    };

    // --- Experiment registry probe ---
    ctx.rate_limit(target).await;
    let list_url = format!("{}/api/2.0/mlflow/experiments/list", base);
    let (list_status, experiments) = match http_get_status_body(&client, &list_url).await {
        Ok((status, body)) => {
            if status == 200 {
                let experiments = parse_experiments(&body);
                if experiments.is_empty() {
                    crate::mprintln!(
                        "{}",
                        "[*] experiments/list reachable but listed zero experiments".dimmed()
                    );
                } else {
                    crate::mprintln!(
                        "{}",
                        format!("[+] {} experiment(s) registered:", experiments.len()).green()
                    );
                    for (id, name) in experiments.iter().take(MAX_LISTED_EXPERIMENTS) {
                        crate::mprintln!("    [{}] {}", id, name);
                    }
                    if experiments.len() > MAX_LISTED_EXPERIMENTS {
                        crate::mprintln!(
                            "    ... and {} more",
                            experiments.len() - MAX_LISTED_EXPERIMENTS
                        );
                    }
                }
                (Some(status), experiments)
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {}", list_url, status).yellow()
                );
                (Some(status), Vec::new())
            }
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", list_url, e);
            (None, Vec::new())
        }
    };

    if !healthy && list_status.is_none() {
        return Err(anyhow!(
            "No response from {} — host unreachable or port closed",
            base
        ));
    }

    let listed: Vec<String> = experiments
        .iter()
        .take(MAX_LISTED_EXPERIMENTS)
        .map(|(id, name)| format!("{}:{}", id, name))
        .collect();

    if healthy || list_status == Some(200) {
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Banner,
            message: format!("MLflow tracking server at {}:{}", target, port),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "mlflow",
                "healthy": healthy,
                "experiments": listed,
                "experiment_count": experiments.len(),
            })),
        });
        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
            host: target.to_string(),
            port,
            service: "mlflow".to_string(),
            version: None,
        });
    }

    if list_status == Some(200) {
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Vulnerable,
            message: format!(
                "MLflow tracking server at {}:{} allows unauthenticated experiment registry access ({} experiment(s) via GET /api/2.0/mlflow/experiments/list)",
                target,
                port,
                experiments.len()
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "mlflow",
                "auth": "none",
                "experiments": listed,
                "experiment_count": experiments.len(),
            })),
        });
    } else if list_status == Some(401) || list_status == Some(403) {
        let status = match list_status {
            Some(s) => s,
            None => 0,
        };
        crate::mprintln!(
            "{}",
            "[*] experiments/list requires authentication (401/403)".dimmed()
        );
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Note,
            message: format!(
                "MLflow at {}:{} requires authentication for the experiment registry (HTTP {})",
                target, port, status
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "mlflow",
                "auth": "required",
                "http_status": status,
            })),
        });
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "mlflow_scan", native);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthy_requires_200_and_ok_body() {
        assert!(is_healthy(200, "OK")); // audit-allow: test
        assert!(is_healthy(200, "OK\n")); // audit-allow: test
        assert!(!is_healthy(200, "<html>MLflow</html>")); // audit-allow: test
        assert!(!is_healthy(404, "OK")); // audit-allow: test
    }

    #[test]
    fn parse_experiments_happy_and_shapes() {
        let body = r#"{"experiments":[{"experiment_id":"0","name":"Default"},{"experiment_id":"42","name":"fraud-model"}]}"#;
        let parsed = parse_experiments(body);
        assert_eq!(parsed.len(), 2); // audit-allow: test
        assert_eq!(parsed.first().map(|p| p.1.as_str()), Some("Default")); // audit-allow: test
        assert_eq!(parsed.get(1).map(|p| p.0.as_str()), Some("42")); // audit-allow: test
        assert!(parse_experiments("{}").is_empty()); // audit-allow: test
        assert!(parse_experiments("garbage").is_empty()); // audit-allow: test
    }
}
