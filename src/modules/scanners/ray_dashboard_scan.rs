//! Ray Dashboard Scanner
//!
//! Fingerprints a Ray cluster dashboard (default port 8265): dashboard page
//! at `/` and job history via `GET /api/jobs/`. The dashboard ships with no
//! authentication, and the same unauthenticated API accepts job submissions
//! — i.e. remote code execution as the Ray user (see
//! `exploits/ray_unauth_rce`, which proves execution with an `echo` canary).
//! This scanner only reads; it never submits work.
//!
//! For authorized penetration testing only.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::network::{build_http_client, format_host_port, http_get_status_body};
use crate::utils::{cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_port};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Ray Dashboard Scanner".into(),
        description: "Fingerprints a Ray dashboard (port 8265): dashboard page and GET \
            /api/jobs/ job history. The dashboard and Jobs API ship without authentication; \
            an unauthenticated GET /api/jobs/ here indicates the job-submission RCE path \
            proven by exploits/ray_unauth_rce. Read-only: submits no jobs."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://docs.ray.io/en/latest/cluster/kubernetes/user-guides/dashboard.html".into(),
            "https://docs.ray.io/en/latest/jobs/usage.html".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: Some(8265),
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
        "║   Ray Dashboard Scanner                                      ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Dashboard + job-history check (8265)                       ║".cyan()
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

/// Is this the Ray dashboard page? The SPA shell references the "Ray
/// Dashboard" title and its JS bundle; a generic 200 from another service
/// on 8265 should not be reported as Ray.
fn looks_like_ray_dashboard(body: &str) -> bool {
    body.contains("Ray Dashboard") || (body.contains("/static/js/") && body.contains("ray"))
}

/// Job count from a `GET /api/jobs/` body. Newer Ray returns a bare JSON
/// array; some builds wrap it. `None` when the body is not a job listing at
/// all (so a 200 from an unrelated service is not counted as Ray).
fn parse_job_count(body: &str) -> Option<usize> {
    let parsed = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("ray_dashboard_scan: /api/jobs/ body was not JSON: {}", e);
            return None;
        }
    };
    match &parsed {
        serde_json::Value::Array(items) => Some(items.len()),
        serde_json::Value::Object(_) => match parsed.get("jobs") {
            Some(serde_json::Value::Array(items)) => Some(items.len()),
            _ => match parsed.get("data") {
                Some(serde_json::Value::Array(items)) => Some(items.len()),
                _ => None,
            },
        },
        _ => None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("ray_dashboard_scan requires a single-host target")?;

    display_banner();
    let mut outcome = ModuleOutcome::ok();

    let port = cfg_prompt_port("port", "Ray dashboard port", 8265).await?;
    let scheme = check_scheme(&cfg_prompt_default("scheme", "Scheme (http/https)", "http").await?)?;
    let timeout_secs = u64::try_from(
        cfg_prompt_int_range("timeout", "Connection timeout (seconds)", 10, 1, 60).await?,
    )
    .with_context(|| "timeout out of range")?;

    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let host_port = format_host_port(target, port);
    let base = crate::utils::sanitize::build_base_url(&scheme, target, port);
    crate::mprintln!(
        "{}",
        format!("[*] Target: {} (timeout {}s)", base, timeout_secs).cyan()
    );

    let client = build_http_client(Duration::from_secs(timeout_secs))
        .with_context(|| format!("failed to build HTTP client for {}", base))?;

    // --- Dashboard page probe ---
    ctx.rate_limit(target).await;
    let root_url = format!("{}/", base);
    let dashboard_found = match http_get_status_body(&client, &root_url).await {
        Ok((status, body)) => {
            if status == 200 && looks_like_ray_dashboard(&body) {
                crate::mprintln!("{}", "[+] Ray dashboard page detected at /".green());
                true
            } else {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[-] GET {} -> HTTP {} (not a Ray dashboard page)",
                        root_url, status
                    )
                    .yellow()
                );
                false
            }
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", root_url, e);
            false
        }
    };

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    // --- Job history probe ---
    ctx.rate_limit(target).await;
    let jobs_url = format!("{}/api/jobs/", base);
    let (jobs_status, job_count) = match http_get_status_body(&client, &jobs_url).await {
        Ok((status, body)) => {
            if status == 200 {
                match parse_job_count(&body) {
                    Some(count) => {
                        crate::mprintln!(
                            "{}",
                            format!("[+] Job history readable unauthenticated: {} job(s)", count)
                                .green()
                        );
                        (Some(status), Some(count))
                    }
                    None => {
                        crate::mprintln!(
                            "{}",
                            format!("[-] GET {} -> 200 but body is not a job listing", jobs_url)
                                .yellow()
                        );
                        (Some(status), None)
                    }
                }
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {}", jobs_url, status).yellow()
                );
                (Some(status), None)
            }
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", jobs_url, e);
            (None, None)
        }
    };

    if !dashboard_found && jobs_status.is_none() {
        return Err(anyhow!(
            "No response from {} — host unreachable or port closed",
            base
        ));
    }

    let jobs_readable = job_count.is_some();
    if dashboard_found || jobs_readable {
        outcome.findings.push(Finding {
            target: host_port.clone(),
            kind: FindingKind::Banner,
            message: format!("Ray dashboard at {}", host_port),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "ray-dashboard",
                "dashboard_found": dashboard_found,
                "jobs_status": jobs_status,
                "job_count": job_count,
            })),
        });
        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
            host: target.to_string(),
            port,
            service: "ray-dashboard".to_string(),
            version: None,
        });
    }

    if jobs_readable {
        outcome.findings.push(Finding {
            target: host_port.clone(),
            kind: FindingKind::Vulnerable,
            message: format!(
                "Ray dashboard at {} exposes unauthenticated job history (GET /api/jobs/) — the Jobs API on this dashboard accepts unauthenticated job submission (RCE); see exploits/ray_unauth_rce",
                host_port
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "ray-dashboard",
                "auth": "none",
                "job_count": job_count,
                "proof_module": "exploits/ray_unauth_rce",
            })),
        });
    } else if let Some(status @ (401 | 403)) = jobs_status {
        crate::mprintln!(
            "{}",
            "[*] /api/jobs/ requires authentication (401/403)".dimmed()
        );
        outcome.findings.push(Finding {
            target: host_port.clone(),
            kind: FindingKind::Note,
            message: format!(
                "Ray dashboard at {} requires authentication for /api/jobs/ (HTTP {})",
                host_port, status
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "ray-dashboard",
                "auth": "required",
                "http_status": status,
            })),
        });
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "ray_dashboard_scan",
    native
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_detection() {
        assert!(looks_like_ray_dashboard("<title>Ray Dashboard</title>")); // audit-allow: test
        assert!(!looks_like_ray_dashboard("<title>Welcome</title>")); // audit-allow: test
        assert!(!looks_like_ray_dashboard("")); // audit-allow: test
    }

    #[test]
    fn job_count_shapes() {
        assert_eq!(parse_job_count("[]"), Some(0)); // audit-allow: test
        let got = parse_job_count(r#"[{"job_id":"1"},{"job_id":"2"}]"#);
        assert_eq!(got, Some(2)); // audit-allow: test
        assert_eq!(parse_job_count(r#"{"jobs":[{"job_id":"1"}]}"#), Some(1)); // audit-allow: test
        assert_eq!(parse_job_count(r#"{"error":"nope"}"#), None); // audit-allow: test
        assert_eq!(parse_job_count("garbage"), None); // audit-allow: test
    }
}
