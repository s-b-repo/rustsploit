//! WordPress XML-RPC scanner (Canterbury / Pureplesier finding pattern).
//!
//! Probes `/xmlrpc.php` and reports:
//!   - Endpoint reachable (HEAD/GET 405 means it's there)
//!   - `system.listMethods` returns method list
//!   - `system.multicall` available (used to amplify password-spray and
//!     pingback DDoS)
//!   - `pingback.ping` available (SSRF / pingback DDoS primitive)

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_default, is_batch_mode};

fn banner() {
    if is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   WordPress XML-RPC Scanner                                  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Detects xmlrpc.php + system.multicall + pingback primitives║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "WordPress XML-RPC Scanner".to_string(),
        description: "Detects /xmlrpc.php exposure on WordPress sites, enumerates allowed methods \
                      via system.listMethods, and flags system.multicall (password-spray amplifier) \
                      and pingback.ping (SSRF / DDoS primitive)."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://hackerone.com/reports/178665".to_string(),
            "https://www.acunetix.com/blog/articles/wordpress-xml-rpc-amplification/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn url_with_scheme(t: &str) -> String {
    let trimmed = t.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return crate::utils::sanitize::build_base_url("https", trimmed, 443);
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        if let Some(port_str) = after.strip_prefix(':') {
            match port_str.parse::<u16>() {
                Ok(port) => {
                    let scheme = crate::utils::exploit_helper::scheme_for(port);
                    return crate::utils::sanitize::build_base_url(scheme, host, port);
                }
                Err(e) => {
                    tracing::trace!("ignoring non-numeric bracketed port '{}': {}", port_str, e);
                }
            }
        }
        return crate::utils::sanitize::build_base_url("https", host, 443);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        match port_str.parse::<u16>() {
            Ok(port) => {
                let scheme = crate::utils::exploit_helper::scheme_for(port);
                return crate::utils::sanitize::build_base_url(scheme, host, port);
            }
            Err(e) => {
                tracing::trace!("ignoring non-numeric port '{}': {}", port_str, e);
            }
        }
    }
    crate::utils::sanitize::build_base_url("https", trimmed, 443)
}

/// Extract method names from a non-fault XML-RPC `system.listMethods` response.
/// Rejects `<fault>` responses so disabled-XML-RPC messages like
/// `"Method system.multicall is disabled"` never trigger false positives.
fn extract_xmlrpc_methods(body: &str) -> Option<Vec<String>> {
    if !body.contains("<methodResponse>") || body.contains("<fault>") {
        return None;
    }
    let mut methods = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<string>") {
        let after_open = rest.get(start + "<string>".len()..)?;
        let Some(end) = after_open.find("</string>") else {
            break;
        };
        if let Some(inner) = after_open.get(..end) {
            let trimmed = inner.trim();
            if !trimmed.is_empty() {
                methods.push(trimmed.to_string());
            }
        }
        rest = after_open.get(end + "</string>".len()..).unwrap_or("");
    }
    if methods.is_empty() {
        None
    } else {
        Some(methods)
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("wp_xmlrpc_scanner requires a single-host target")?;
    banner();
    let base = cfg_prompt_default("url", "Target base URL", &url_with_scheme(target)).await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let endpoint = format!("{}/xmlrpc.php", base.trim().trim_end_matches('/'));

    let client = build_http_client(Duration::from_secs(10))?;
    let mut outcome = ModuleOutcome::ok();

    if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
        return Ok(outcome);
    }

    // 1) GET should return 405 "XML-RPC server accepts POST requests only."
    crate::mprintln!("{}", format!("[*] GET  {}", endpoint).cyan());
    ctx.rate_limit(target).await;
    let get = client.get(&endpoint).send().await;
    let mut reachable = false;
    match get {
        Ok(r) => {
            let s = r.status().as_u16();
            let body = match crate::utils::network::read_http_body_text_capped(
                r,
                crate::utils::safe_io::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!("Failed to read response body: {}", e);
                    String::new()
                }
            };
            if body.contains("XML-RPC server accepts POST requests only") || s == 405 {
                crate::mprintln!(
                    "{}",
                    format!("[+] xmlrpc.php reachable (status {})", s)
                        .green()
                        .bold()
                );
                reachable = true;
                outcome.findings.push(Finding {
                    target: target.to_string(),
                    kind: FindingKind::Note,
                    message: format!("WordPress xmlrpc.php reachable at {endpoint} (status {s})"),
                    data: Some(serde_json::json!({
                        "endpoint": endpoint,
                        "status": s,
                    })),
                });
            } else if s == 404 {
                crate::mprintln!(
                    "{}",
                    format!("[~] {} -> 404, no WordPress XML-RPC here", endpoint).dimmed()
                );
                return Ok(outcome);
            } else {
                let preview = crate::utils::sanitize::scrub_stored_text(
                    &body.chars().take(100).collect::<String>(),
                );
                crate::mprintln!(
                    "{}",
                    format!("[?] status={} body_preview={:?}", s, preview).yellow()
                );
            }
        }
        Err(e) => {
            crate::mprintln!("{}", format!("[-] GET {} failed: {}", endpoint, e).yellow());
        }
    }
    if !reachable {
        crate::mprintln!(
            "{}",
            "[~] Endpoint did not confirm WordPress; continuing with POST tests anyway".dimmed()
        );
    }

    if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
        return Ok(outcome);
    }

    // 2) system.listMethods
    let list_body = r#"<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>"#;
    crate::mprintln!(
        "{}",
        format!("[*] POST system.listMethods -> {}", endpoint).cyan()
    );
    ctx.rate_limit(target).await;
    let resp = client
        .post(&endpoint)
        .header("Content-Type", "text/xml")
        .body(list_body)
        .send()
        .await;

    let mut has_multicall = false;
    let mut has_pingback = false;

    match resp {
        Ok(r) => {
            let s = r.status().as_u16();
            let body = match crate::utils::network::read_http_body_text_capped(
                r,
                crate::utils::safe_io::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!("Failed to read response body: {}", e);
                    String::new()
                }
            };
            if (200..300).contains(&s)
                && let Some(methods) = extract_xmlrpc_methods(&body)
            {
                has_multicall = methods.iter().any(|m| m == "system.multicall");
                has_pingback = methods.iter().any(|m| m == "pingback.ping");
                let count = methods.len();
                crate::mprintln!(
                    "{}",
                    format!("[+] listMethods OK (status {}, {} methods)", s, count)
                        .green()
                        .bold()
                );
                if has_multicall {
                    crate::mprintln!("{}", "[!!] system.multicall AVAILABLE — password-spray amplifier (200+ creds per request)".red().bold());
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Vulnerable,
                        message: format!(
                            "system.multicall enabled at {endpoint} — password-spray amplifier"
                        ),
                        data: Some(serde_json::json!({
                            "endpoint": endpoint,
                            "method": "system.multicall",
                            "method_count": count,
                        })),
                    });
                }
                if has_pingback {
                    crate::mprintln!(
                        "{}",
                        "[!!] pingback.ping AVAILABLE — SSRF / pingback-DDoS primitive"
                            .red()
                            .bold()
                    );
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Vulnerable,
                        message: format!(
                            "pingback.ping enabled at {endpoint} — SSRF / DDoS primitive"
                        ),
                        data: Some(serde_json::json!({
                            "endpoint": endpoint,
                            "method": "pingback.ping",
                            "method_count": count,
                        })),
                    });
                }
            } else {
                let preview = crate::utils::sanitize::scrub_stored_text(
                    &body.chars().take(200).collect::<String>(),
                );
                crate::mprintln!(
                    "{}",
                    format!("[?] status={} body_preview={:?}", s, preview).yellow()
                );
            }
        }
        Err(e) => {
            crate::mprintln!(
                "{}",
                format!("[-] POST system.listMethods failed: {}", e).yellow()
            );
        }
    }

    // 3) Active pingback.ping probe (NON-destructive — points target at itself, no delivery target)
    if has_pingback {
        crate::mprintln!(
            "{}",
            "[*] (Skipping live pingback.ping probe — would require attacker callback URL.)"
                .dimmed()
        );
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== Summary ===".bold());
    if has_multicall || has_pingback {
        crate::mprintln!(
            "{}",
            format!(
                "  Findings: multicall={} pingback={} — file as low/medium with amplification CVSS",
                has_multicall, has_pingback
            )
            .yellow()
        );
    } else if reachable {
        crate::mprintln!("  xmlrpc.php reachable but no high-risk methods detected.");
    } else {
        crate::mprintln!("{}", "  No xmlrpc.php exposure.".green());
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "wp_xmlrpc_scanner",
    native
);

#[cfg(test)]
mod tests {
    use super::extract_xmlrpc_methods;

    #[test]
    fn extracts_methods_and_rejects_faults() {
        let ok_xml = r#"<?xml version="1.0"?><methodResponse><params><param><value><array><data><value><string>system.multicall</string></value><value><string>pingback.ping</string></value></data></array></value></param></params></methodResponse>"#;
        let methods = extract_xmlrpc_methods(ok_xml);
        let expected = vec!["system.multicall".to_string(), "pingback.ping".to_string()];
        assert_eq!(methods, Some(expected)); // audit-allow: test

        let fault_xml = r#"<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultString</name><value><string>system.multicall is disabled</string></value></member></struct></value></fault></methodResponse>"#;
        assert_eq!(extract_xmlrpc_methods(fault_xml), None); // audit-allow: test
    }
}
