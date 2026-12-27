//! Ollama LLM Server Scanner
//!
//! Fingerprints an Ollama instance (default port 11434): version from
//! `GET /api/version`, installed-model catalog from `GET /api/tags`.
//! Ollama ships with no authentication, so on most deployments the model
//! catalog — names, sizes, parameter counts — is enumerable by anyone who
//! can reach the port. That unauthenticated enumeration is reported as a
//! vulnerable finding; the matching proof-of-impact module is
//! `exploits/ollama_unauth_api`.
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
        name: "Ollama LLM Server Scanner".into(),
        description: "Fingerprints an Ollama instance: version via GET /api/version and the \
            installed-model catalog via GET /api/tags. Ollama has no built-in authentication, \
            so a reachable instance usually exposes its model inventory to anyone — reported \
            here as unauthenticated enumeration. Companion proof module: exploits/ollama_unauth_api."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://github.com/ollama/ollama/blob/main/docs/api.md".into(),
            "https://ollama.com/blog/api".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: Some(11434),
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
        "║   Ollama LLM Server Scanner                                  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Version + model catalog enumeration (11434)                ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Validate the operator-supplied scheme; anything else is a typo that would
/// otherwise produce confusing connection errors against every probe.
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

/// `{"version":"0.9.3"}` → `0.9.3`. `None` on any shape mismatch — a 200 from
/// some other service on this port must not be reported as Ollama.
fn parse_version(body: &str) -> Option<String> {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(value) => match value.get("version") {
            Some(serde_json::Value::String(v)) if !v.is_empty() => Some(v.clone()),
            _ => None,
        },
        Err(e) => {
            tracing::debug!("ollama_scan: /api/version body was not JSON: {}", e);
            None
        }
    }
}

/// `{"models":[{"name":"llama3.1:8b","size":4922328320,...}]}` → (name, size)
/// pairs in server order. Malformed entries are skipped with a trace, never
/// silently mistaken for an empty catalog.
fn parse_models(body: &str) -> Vec<(String, Option<u64>)> {
    let parsed = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("ollama_scan: /api/tags body was not JSON: {}", e);
            return Vec::new();
        }
    };
    let models = match parsed.get("models") {
        Some(serde_json::Value::Array(items)) => items,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in models {
        match item.get("name") {
            Some(serde_json::Value::String(name)) if !name.is_empty() => {
                let size = match item.get("size") {
                    Some(serde_json::Value::Number(n)) => n.as_u64(),
                    _ => None,
                };
                out.push((name.clone(), size));
            }
            other => {
                tracing::debug!(
                    "ollama_scan: skipping model entry without a name: {:?}",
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
        .context("ollama_scan requires a single-host target")?;

    display_banner();
    let mut outcome = ModuleOutcome::ok();

    let port = cfg_prompt_port("port", "Ollama port", 11434).await?;
    let scheme = check_scheme(&cfg_prompt_default("scheme", "Scheme (http/https)", "http").await?)?;
    let timeout_secs = u64::try_from(
        cfg_prompt_int_range("timeout", "Connection timeout (seconds)", 10, 1, 60).await?,
    )
    .with_context(|| "timeout out of range")?;

    // Prompt-harvest dry run: answers are cached for the batch; do not probe
    // the placeholder host.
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

    // --- Version probe ---
    ctx.rate_limit(target).await;
    let version_url = format!("{}/api/version", base);
    let version = match http_get_status_body(&client, &version_url).await {
        Ok((status, body)) => {
            if status == 200 {
                match parse_version(&body) {
                    Some(v) => {
                        crate::mprintln!("{}", format!("[+] Ollama version: {}", v).green().bold());
                        Some(v)
                    }
                    None => {
                        crate::mprintln!(
                            "{}",
                            format!(
                                "[-] {} returned 200 without a version field — not Ollama?",
                                version_url
                            )
                            .yellow()
                        );
                        None
                    }
                }
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {}", version_url, status).yellow()
                );
                None
            }
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", version_url, e);
            None
        }
    };

    // --- Model catalog probe ---
    ctx.rate_limit(target).await;
    let tags_url = format!("{}/api/tags", base);
    let (tags_status, models) = match http_get_status_body(&client, &tags_url).await {
        Ok((status, body)) => {
            if status == 200 {
                let models = parse_models(&body);
                if models.is_empty() {
                    crate::mprintln!(
                        "{}",
                        "[*] /api/tags reachable but catalogued zero models".dimmed()
                    );
                } else {
                    crate::mprintln!(
                        "{}",
                        format!("[+] {} model(s) installed:", models.len()).green()
                    );
                    for (name, size) in models.iter().take(20) {
                        match size {
                            // Integer tenths-of-GiB: exact, and avoids an
                            // `as f64` truncation cast on untrusted sizes.
                            Some(bytes) => crate::mprintln!(
                                "    {}  ({}.{} GiB)",
                                name,
                                bytes / 1_073_741_824,
                                (bytes % 1_073_741_824) * 10 / 1_073_741_824
                            ),
                            None => crate::mprintln!("    {}", name),
                        }
                    }
                    if models.len() > 20 {
                        crate::mprintln!("    ... and {} more", models.len() - 20);
                    }
                }
                (Some(status), models)
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {}", tags_url, status).yellow()
                );
                (Some(status), Vec::new())
            }
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", tags_url, e);
            (None, Vec::new())
        }
    };

    if version.is_none() && tags_status.is_none() {
        return Err(anyhow!(
            "No response from {} — host unreachable or port closed",
            base
        ));
    }

    let model_names: Vec<String> = models.iter().map(|(name, _)| name.clone()).collect();
    let model_sizes: Vec<Option<u64>> = models.iter().map(|(_, size)| *size).collect();
    let version_label = match &version {
        Some(v) => v.clone(),
        None => "unknown".to_string(),
    };

    if version.is_some() || tags_status == Some(200) {
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Banner,
            message: format!("Ollama {} at {}:{}", version_label, target, port),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "ollama",
                "version": version,
                "models": model_names,
                "model_sizes": model_sizes,
                "model_count": models.len(),
            })),
        });
        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
            host: target.to_string(),
            port,
            service: "ollama".to_string(),
            version: version.clone(),
        });
    }

    if tags_status == Some(200) {
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Vulnerable,
            message: format!(
                "Ollama API at {}:{} allows unauthenticated model enumeration ({} model(s) listed via GET /api/tags)",
                target,
                port,
                models.len()
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "ollama",
                "auth": "none",
                "version": version,
                "models": model_names,
            })),
        });
    } else if tags_status == Some(401) || tags_status == Some(403) {
        let status = match tags_status {
            Some(s) => s,
            None => 0,
        };
        crate::mprintln!(
            "{}",
            "[*] /api/tags requires authentication (401/403) — enumeration blocked".dimmed()
        );
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Note,
            message: format!(
                "Ollama at {}:{} requires authentication for /api/tags (HTTP {})",
                target, port, status
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "ollama",
                "auth": "required",
                "http_status": tags_status,
            })),
        });
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "ollama_scan", native);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version_happy_and_shapes() {
        let got = parse_version(r#"{"version":"0.9.3"}"#);
        assert_eq!(got, Some("0.9.3".to_string())); // audit-allow: test
        assert_eq!(parse_version(r#"{"version":""}"#), None); // audit-allow: test
        assert_eq!(parse_version(r#"{"other":1}"#), None); // audit-allow: test
        assert_eq!(parse_version("not json"), None); // audit-allow: test
    }

    #[test]
    fn parse_models_extracts_names_and_sizes() {
        let body = r#"{"models":[{"name":"llama3.1:8b","size":4922328320},{"name":"phi3:mini"},{"size":3}]}"#;
        let models = parse_models(body);
        assert_eq!(models.len(), 2); // audit-allow: test
        assert_eq!(models.first().map(|m| m.0.as_str()), Some("llama3.1:8b")); // audit-allow: test
        assert_eq!(models.first().and_then(|m| m.1), Some(4_922_328_320)); // audit-allow: test
        assert_eq!(models.get(1).and_then(|m| m.1), None); // audit-allow: test
        assert!(parse_models("{}").is_empty()); // audit-allow: test
        assert!(parse_models("garbage").is_empty()); // audit-allow: test
    }

    #[test]
    fn scheme_validation() {
        match check_scheme("HTTP") {
            Ok(s) => assert_eq!(s, "http"),                 // audit-allow: test
            Err(e) => panic!("HTTP must normalize: {}", e), // audit-allow: test
        }
        match check_scheme("gopher") {
            Ok(s) => panic!("gopher must be rejected, got {}", s), // audit-allow: test
            Err(e) => assert!(format!("{}", e).contains("Invalid scheme")), // audit-allow: test
        }
    }
}
