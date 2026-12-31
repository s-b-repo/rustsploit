//! Redfish unauthenticated information-disclosure enumerator.
//!
//! BMCs (Baseboard Management Controllers) frequently misconfigure ACLs on
//! their Redfish API: while `/redfish/v1` is intentionally open for
//! discovery, deep system nodes (`Systems/1`, `Managers/1`, `Chassis/1`,
//! `AccountService`, `SecurityService`) are supposed to require auth — but
//! many vendors leave them readable to anonymous (or "guest") sessions
//! gated by nothing more than a cookie like `RSAIndex=28`.
//!
//! This module walks the standard Redfish tree against a target and reports
//! which sensitive endpoints answer 200 without credentials. Each hit
//! discloses fingerprintable data: serial number, model, firmware versions,
//! account-lockout policy, MAC addresses, RSA modulus, etc. — exactly the
//! "glass box" that lets an attacker pivot to a precision-targeted exploit
//! without burning a single login attempt.
//!
//! Also probes the auxiliary `/cc/bmc_cc.xml` capabilities file, which on
//! many vendors leaks the full set of error strings (and therefore the
//! account-lockout / pairing / firmware-upgrade subsystem layout) without
//! authentication.
//!
//! FOR AUTHORIZED TESTING ONLY.

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{
    build_http_client, cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_yes_no,
};

const HTTP_TIMEOUT_SECS: i64 = 8;

/// Redfish endpoints that should require authentication on a properly
/// configured BMC. Each entry: (path, description, expected sensitive fields).
const SENSITIVE_ENDPOINTS: &[(&str, &str, &[&str])] = &[
    (
        "/redfish/v1/Systems/1",
        "system identity",
        &["SerialNumber", "UUID", "Manufacturer", "Model", "HostName"],
    ),
    (
        "/redfish/v1/Managers/1",
        "BMC manager",
        &["FirmwareVersion", "Model", "DateTime", "GraphicalConsole"],
    ),
    (
        "/redfish/v1/Managers/1/EthernetInterfaces",
        "BMC NICs",
        &["MACAddress", "IPv4Addresses"],
    ),
    (
        "/redfish/v1/Chassis/1",
        "chassis",
        &["SerialNumber", "PartNumber", "AssetTag"],
    ),
    (
        "/redfish/v1/Systems/1/Bios",
        "BIOS settings",
        &["AttributeRegistry", "Attributes"],
    ),
    (
        "/redfish/v1/AccountService",
        "account policy",
        &[
            "AccountLockoutThreshold",
            "AccountLockoutDuration",
            "MinPasswordLength",
        ],
    ),
    (
        "/redfish/v1/AccountService/Accounts",
        "user accounts",
        &["UserName", "RoleId"],
    ),
    (
        "/redfish/v1/SessionService/Sessions",
        "active sessions",
        &["UserName", "ClientOriginIPAddress"],
    ),
    (
        "/redfish/v1/Managers/1/SecurityService",
        "security service",
        &["RSAModulus", "PublicKey", "CertificateCollection"],
    ),
    (
        "/redfish/v1/UpdateService/FirmwareInventory",
        "firmware inventory",
        &["Version", "SoftwareId"],
    ),
    (
        "/redfish/v1/Systems/1/LogServices",
        "system logs",
        &["Entries"],
    ),
    (
        "/redfish/v1/Managers/1/LogServices/SEL/Entries",
        "BMC SEL",
        &["EntryType", "Message"],
    ),
];

/// Auxiliary endpoints — non-Redfish but commonly disclosed without auth on
/// the same management plane.
const AUX_ENDPOINTS: &[(&str, &str)] = &[
    ("/cc/bmc_cc.xml", "BMC capability/error catalog"),
    ("/api/settings/lan", "LAN settings (vendor REST)"),
    ("/api/system/system_info", "system info (vendor REST)"),
];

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
        "║   Redfish Unauthenticated Enumeration                        ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Walks Systems/Managers/Chassis/AccountService anonymously  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Reports any BMC that leaks identity / firmware / policy    ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Redfish Unauthenticated Enumeration".to_string(),
        description: "Walks the standard Redfish tree (Systems, Managers, Chassis, AccountService, \
                      SecurityService, UpdateService) against a BMC target and reports any endpoint \
                      that returns sensitive identity/firmware/policy data without authentication. \
                      Also probes vendor-aux endpoints like /cc/bmc_cc.xml that commonly leak \
                      capability catalogs and error-string enums.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://www.dmtf.org/standards/redfish".to_string(),
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/".to_string(),
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("redfish_unauth_enum requires a single-host target")?;

    display_banner();
    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let mut outcome = ModuleOutcome::ok();

    let scheme = cfg_prompt_default("scheme", "Scheme (http/https/auto)", "auto").await?;
    let timeout_secs = u64::try_from(
        cfg_prompt_int_range(
            "timeout",
            "HTTP timeout (seconds)",
            HTTP_TIMEOUT_SECS,
            1,
            60,
        )
        .await?,
    )
    .context("timeout out of range")?;
    let probe_aux = cfg_prompt_yes_no(
        "probe_aux",
        "Probe auxiliary endpoints (bmc_cc.xml, /api/...)",
        true,
    )
    .await?;
    let verbose = cfg_prompt_yes_no("verbose", "Verbose (show 401/403 too)", false).await?;

    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let (host, explicit_port) = parse_host_and_port(target);
    let client = build_http_client(Duration::from_secs(timeout_secs))
        .context("Failed to build HTTP client")?;

    let base_for = |s: &str| -> String {
        let port = explicit_port.unwrap_or(if s == "https" { 443 } else { 80 });
        crate::utils::sanitize::build_base_url(s, &host, port)
    };

    // Resolve scheme — try requested first, fall back to the other if "auto"
    let schemes: &[&str] = match scheme.trim().to_ascii_lowercase().as_str() {
        "http" => &["http"],
        "https" => &["https"],
        _ => &["https", "http"],
    };

    let mut working_base: Option<String> = None;
    let mut last_probe_error: Option<String> = None;
    for s in schemes {
        if ctx.is_cancelled() {
            return Ok(outcome);
        }
        let candidate_base = base_for(s);
        let root = format!("{}/redfish/v1", candidate_base);
        ctx.rate_limit(&host).await;
        match client.get(&root).send().await {
            Ok(r) if r.status().is_success() => {
                let status = r.status();
                let body = match crate::utils::network::read_http_body_text_capped(
                    r,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::debug!("redfish root body read failed: {e:#}");
                        String::new()
                    }
                };
                if body.contains("@odata")
                    || body.contains("RedfishVersion")
                    || body.contains("/redfish/v1")
                {
                    working_base = Some(candidate_base);
                    crate::mprintln!(
                        "{}",
                        format!("[+] Redfish reachable: {} ({})", root, status).green()
                    );
                    break;
                }
                last_probe_error = Some(format!("HTTP {} (not Redfish JSON)", status));
                if verbose {
                    crate::mprintln!(
                        "{}",
                        format!("[-] {} -> {} (body lacks Redfish markers)", root, status).dimmed()
                    );
                }
            }
            Ok(r) => {
                last_probe_error = Some(format!("HTTP {}", r.status()));
                if verbose {
                    crate::mprintln!("{}", format!("[-] {} -> {}", root, r.status()).dimmed());
                }
            }
            Err(e) => {
                last_probe_error = Some(format!("{e}"));
                if verbose {
                    crate::mprintln!("{}", format!("[-] {}: {}", root, e).dimmed());
                }
            }
        }
    }

    let Some(base_url) = working_base else {
        crate::mprintln!(
            "{}",
            "[-] No Redfish endpoint reachable on either scheme.".red()
        );
        // Distinguish "unreachable (transport/HTTP error)" from a confirmed
        // scan with no leaks: push a Note carrying the last probe error so
        // automation can tell a connectivity failure apart from a safe host.
        let last_err_desc = match last_probe_error {
            Some(ref e) => crate::utils::sanitize::scrub_stored_text(e),
            None => "no response".to_string(),
        };
        outcome.findings.push(Finding {
            target: host.clone(),
            kind: FindingKind::Note,
            message: format!(
                "Redfish endpoint unreachable on {} (last probe: {}); host could not be assessed",
                host, last_err_desc
            ),
            data: Some(serde_json::json!({
                "host": host,
                "status": "unreachable",
                "last_probe_error": last_err_desc,
            })),
        });
        return Ok(outcome);
    };

    let mut hits = 0usize;

    crate::mprintln!("\n{}", "── Redfish endpoints ──".bold());
    for (path, label, fields) in SENSITIVE_ENDPOINTS {
        if ctx.is_cancelled() {
            break;
        }
        let url = format!("{}{}", base_url, path);
        ctx.rate_limit(&host).await;
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    let body = match crate::utils::network::read_http_body_text_capped(
                        resp,
                        crate::utils::safe_io::DEFAULT_BODY_CAP,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(e) => {
                            crate::mprintln!("{} body decode failed: {}", "[-]".red(), e);
                            String::new()
                        }
                    };
                    let leaked: Vec<&&str> = fields.iter().filter(|f| body.contains(**f)).collect();
                    if leaked.is_empty() {
                        crate::mprintln!(
                            "{}",
                            format!(
                                "[~] {} ({}) -> 200 but no sensitive fields matched",
                                path, label
                            )
                            .yellow()
                        );
                    } else {
                        hits += 1;
                        let leaked_names: Vec<String> =
                            leaked.iter().map(|s| (**s).to_string()).collect();
                        crate::mprintln!(
                            "{}",
                            format!(
                                "[+] {} ({}) -> 200 — leaks: {}",
                                path,
                                label,
                                leaked_names.join(", ")
                            )
                            .red()
                            .bold()
                        );
                        // Surface up to 3 sample leaked field values
                        for f in leaked.iter().take(3) {
                            if let Some(snippet) = extract_field_snippet(&body, f) {
                                crate::mprintln!("    {} = {}", f, snippet.dimmed());
                            }
                        }
                        outcome.findings.push(Finding {
                            target: host.clone(),
                            kind: FindingKind::Vulnerable,
                            message: format!(
                                "Redfish unauthenticated leak at {} ({}): {}",
                                url,
                                label,
                                leaked_names.join(", ")
                            ),
                            data: Some(serde_json::json!({
                                "host": host,
                                "url": url,
                                "label": label,
                                "leaked_fields": leaked_names,
                            })),
                        });
                    }
                } else if verbose {
                    crate::mprintln!("{}", format!("[-] {} -> {}", path, status).dimmed());
                }
            }
            Err(e) => {
                if verbose {
                    crate::mprintln!("{}", format!("[-] {}: {}", path, e).dimmed());
                }
            }
        }
    }

    if probe_aux && !ctx.is_cancelled() {
        crate::mprintln!("\n{}", "── Auxiliary endpoints ──".bold());
        for (path, label) in AUX_ENDPOINTS {
            if ctx.is_cancelled() {
                break;
            }
            let url = format!("{}{}", base_url, path);
            ctx.rate_limit(&host).await;
            match client.get(&url).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let body = match crate::utils::network::read_http_body_text_capped(
                            resp,
                            crate::utils::safe_io::DEFAULT_BODY_CAP,
                        )
                        .await
                        {
                            Ok(b) => b,
                            Err(e) => {
                                crate::mprintln!("{} body decode failed: {}", "[-]".red(), e);
                                String::new()
                            }
                        };
                        let len = body.len();
                        // Content-validate before flagging: a bare 200 can be a
                        // login redirect rendered as 200, a marketing page, or an
                        // empty body. Each aux endpoint needs its expected marker
                        // plus a minimum body size; anything else is only a Note
                        // pending manual validation.
                        let trimmed = body.trim_start();
                        let lower = body.to_ascii_lowercase();
                        let is_html = lower.contains("<!doctype html") || lower.contains("<html");
                        let marker_hit = match *path {
                            "/cc/bmc_cc.xml" => {
                                len >= 64
                                    && !is_html
                                    && (lower.contains("<?xml")
                                        || lower.contains("<bmc")
                                        || lower.contains("error_code"))
                            }
                            "/api/settings/lan" => {
                                len >= 32
                                    && !is_html
                                    && trimmed.starts_with('{')
                                    && (lower.contains("mac")
                                        || lower.contains("ipv4")
                                        || lower.contains("gateway")
                                        || lower.contains("lan"))
                            }
                            "/api/system/system_info" => {
                                len >= 32
                                    && !is_html
                                    && trimmed.starts_with('{')
                                    && (lower.contains("firmware")
                                        || lower.contains("serial")
                                        || lower.contains("system")
                                        || lower.contains("hostname"))
                            }
                            _ => false,
                        };
                        if marker_hit {
                            hits += 1;
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "[+] {} ({}) -> 200 ({} bytes leaked unauth)",
                                    path, label, len
                                )
                                .red()
                                .bold()
                            );
                            outcome.findings.push(Finding {
                                target: host.clone(),
                                kind: FindingKind::Vulnerable,
                                message: format!(
                                    "Auxiliary unauth endpoint {} ({}) returned {} bytes with expected content marker",
                                    url, label, len
                                ),
                                data: Some(serde_json::json!({
                                    "host": host,
                                    "url": url,
                                    "label": label,
                                    "size": len,
                                    "validated": true,
                                })),
                            });
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "[~] {} ({}) -> 200 ({} bytes) but content marker not matched — unconfirmed",
                                    path, label, len
                                )
                                .yellow()
                            );
                            outcome.findings.push(Finding {
                                target: host.clone(),
                                kind: FindingKind::Note,
                                message: format!(
                                    "Auxiliary endpoint {} ({}) returned {} bytes but content did not match the expected marker — leak unconfirmed",
                                    url, label, len
                                ),
                                data: Some(serde_json::json!({
                                    "host": host,
                                    "url": url,
                                    "label": label,
                                    "size": len,
                                    "validated": false,
                                })),
                            });
                        }
                    } else if verbose {
                        crate::mprintln!("{}", format!("[-] {} -> {}", path, status).dimmed());
                    }
                }
                Err(e) => {
                    tracing::warn!("aux endpoint {} probe failed: {e}", url);
                    if verbose {
                        crate::mprintln!("{}", format!("[-] {}: {}", path, e).dimmed());
                    }
                }
            }
        }
    }

    crate::mprintln!();
    if hits == 0 {
        crate::mprintln!(
            "{}",
            "[*] Redfish reachable but no sensitive endpoint disclosed without auth.".cyan()
        );
    } else {
        crate::mprintln!(
            "{}",
            format!(
                "[!] {} unauthenticated info-disclosure endpoint(s) found.",
                hits
            )
            .red()
            .bold()
        );
    }

    Ok(outcome)
}

/// Extract a short snippet of a JSON field's value for display.
/// Defensive — handles both quoted strings and bare values without byte slicing.
fn extract_field_snippet(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{}\"", field);
    let (_, after_key) = body.split_once(&needle)?;
    let (_, after_colon) = after_key.split_once(':')?;
    let rest = after_colon.trim_start();
    if rest.is_empty() {
        return None;
    }
    let snippet: String = if let Some(stripped) = rest.strip_prefix('"') {
        stripped
            .chars()
            .take_while(|c| *c != '"')
            .take(80)
            .collect()
    } else {
        rest.chars()
            .take_while(|c| *c != ',' && *c != '}' && *c != '\n')
            .take(80)
            .collect()
    };
    let scrubbed = crate::utils::sanitize::scrub_stored_text(snippet.trim());
    if scrubbed.is_empty() {
        None
    } else {
        Some(scrubbed)
    }
}

/// Strip scheme + path and split an optional explicit port while preserving
/// bare and bracketed IPv6 literals.
fn parse_host_and_port(target: &str) -> (String, Option<u16>) {
    let t = target.trim();
    let t = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t);
    let authority = t.split('/').next().unwrap_or(t);
    if authority.parse::<std::net::IpAddr>().is_ok() {
        return (authority.to_string(), None);
    }
    if let Some(stripped) = authority.strip_prefix('[')
        && let Some((ipv6, rest)) = stripped.split_once(']')
    {
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p > 0);
        return (ipv6.to_string(), port);
    }
    if authority.matches(':').count() == 1
        && let Some((before, after)) = authority.rsplit_once(':')
    {
        match after.parse::<u16>() {
            Ok(port) if port > 0 => return (before.to_string(), Some(port)),
            Ok(_) => {}
            Err(e) => tracing::trace!("non-numeric port suffix '{}' ignored: {e}", after),
        }
    }
    (authority.to_string(), None)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "redfish_unauth_enum",
    native
);
