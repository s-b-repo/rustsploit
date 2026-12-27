//! vLLM OpenAI-Compatible Server Scanner
//!
//! Fingerprints a vLLM server (default port 8000): liveness via
//! `GET /health` and the served-model catalog via `GET /v1/models`. vLLM's
//! OpenAI-compatible API has no authentication unless the operator sets
//! `--api-key`, so the model inventory (and, per
//! `exploits/vllm_unauth_api`, inference itself) is commonly open to anyone
//! who can reach the port.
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
        name: "vLLM Server Scanner".into(),
        description: "Fingerprints a vLLM server: GET /health for liveness and GET /v1/models \
            for the served-model catalog. With no --api-key configured (the default) the \
            OpenAI-compatible API is unauthenticated, including the catalog checked here. \
            Companion proof module: exploits/vllm_unauth_api."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html".into(),
            "https://docs.vllm.ai/en/latest/configuration/engine_args.html".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: Some(8000),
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
        "║   vLLM Server Scanner                                        ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Health + /v1/models catalog check (8000)                   ║".cyan()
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

/// Model ids from an OpenAI-style `GET /v1/models` body:
/// `{"object":"list","data":[{"id":"meta-llama/Llama-3.1-8B-Instruct",...}]}`.
fn parse_model_ids(body: &str) -> Vec<String> {
    let parsed = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("vllm_scan: /v1/models body was not JSON: {}", e);
            return Vec::new();
        }
    };
    let data = match parsed.get("data") {
        Some(serde_json::Value::Array(items)) => items,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for item in data {
        match item.get("id") {
            Some(serde_json::Value::String(id)) if !id.is_empty() => out.push(id.clone()),
            other => {
                tracing::debug!("vllm_scan: skipping model entry without an id: {:?}", other);
            }
        }
    }
    out
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("vllm_scan requires a single-host target")?;

    display_banner();
    let mut outcome = ModuleOutcome::ok();

    let port = cfg_prompt_port("port", "vLLM port", 8000).await?;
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
    let health_status = match http_get_status_body(&client, &health_url).await {
        Ok((status, _body)) => {
            if status == 200 {
                crate::mprintln!("{}", "[+] GET /health -> 200 (server up)".green());
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {}", health_url, status).yellow()
                );
            }
            Some(status)
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", health_url, e);
            None
        }
    };

    // --- Model catalog probe ---
    ctx.rate_limit(target).await;
    let models_url = format!("{}/v1/models", base);
    let (models_status, model_ids) = match http_get_status_body(&client, &models_url).await {
        Ok((status, body)) => {
            if status == 200 {
                let ids = parse_model_ids(&body);
                if ids.is_empty() {
                    crate::mprintln!(
                        "{}",
                        "[*] /v1/models reachable but listed zero models".dimmed()
                    );
                } else {
                    crate::mprintln!("{}", format!("[+] {} model(s) served:", ids.len()).green());
                    for id in ids.iter().take(20) {
                        crate::mprintln!("    {}", id);
                    }
                    if ids.len() > 20 {
                        crate::mprintln!("    ... and {} more", ids.len() - 20);
                    }
                }
                (Some(status), ids)
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[-] GET {} -> HTTP {}", models_url, status).yellow()
                );
                (Some(status), Vec::new())
            }
        }
        Err(e) => {
            crate::meprintln!("[!] GET {} failed: {:#}", models_url, e);
            (None, Vec::new())
        }
    };

    if health_status.is_none() && models_status.is_none() {
        return Err(anyhow!(
            "No response from {} — host unreachable or port closed",
            base
        ));
    }

    let confirmed = health_status == Some(200) || models_status == Some(200);
    if confirmed {
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Banner,
            message: format!("vLLM (OpenAI-compatible) at {}:{}", target, port),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "vllm",
                "health_status": health_status,
                "models": model_ids,
                "model_count": model_ids.len(),
            })),
        });
        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
            host: target.to_string(),
            port,
            service: "vllm".to_string(),
            version: None,
        });
    }

    // A 200 catalog is only an exposure finding when it actually enumerated
    // models unauthenticated; a healthy-but-locked server is just a banner.
    if models_status == Some(200) && !model_ids.is_empty() {
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Vulnerable,
            message: format!(
                "vLLM API at {}:{} allows unauthenticated model enumeration ({} model(s) via GET /v1/models)",
                target,
                port,
                model_ids.len()
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "vllm",
                "auth": "none",
                "models": model_ids,
            })),
        });
    } else if models_status == Some(401) || models_status == Some(403) {
        let status = match models_status {
            Some(s) => s,
            None => 0,
        };
        crate::mprintln!(
            "{}",
            "[*] /v1/models requires authentication (401/403) — enumeration blocked".dimmed()
        );
        outcome.findings.push(Finding {
            target: format_host_port(target, port),
            kind: FindingKind::Note,
            message: format!(
                "vLLM at {}:{} requires authentication for /v1/models (HTTP {}) — --api-key appears set",
                target, port, status
            ),
            data: Some(serde_json::json!({
                "host": target,
                "port": port,
                "service": "vllm",
                "auth": "required",
                "http_status": status,
            })),
        });
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "vllm_scan", native);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_model_ids_happy_and_shapes() {
        let body = r#"{"object":"list","data":[{"id":"m1","object":"model"},{"id":"m2"}]}"#;
        let want = vec!["m1".to_string(), "m2".to_string()];
        assert_eq!(parse_model_ids(body), want); // audit-allow: test
        assert!(parse_model_ids("{}").is_empty()); // audit-allow: test
        assert!(parse_model_ids(r#"{"data":[{"name":"x"}]}"#).is_empty()); // audit-allow: test
        assert!(parse_model_ids("garbage").is_empty()); // audit-allow: test
    }
}
