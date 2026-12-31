//! PHP end-of-life detector + Vicidial install probe.
//!
//! Reads the X-Powered-By header from / and a small list of common PHP /
//! Vicidial paths. Reports any PHP major branch that has reached
//! end-of-life (5.x, 7.x), and notes when a Vicidial control panel
//! responds — Vicidial installs frequently pin to legacy PHP and so
//! often cluster with this finding.

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_int_range, cfg_prompt_yes_no};

const HTTP_TIMEOUT_SECS: i64 = 8;

const VICIDIAL_PATHS: &[&str] = &[
    "/vicidial/welcome.php",
    "/vicidial/admin.php",
    "/vicidial/AST_VDauto_dial.php",
    "/agc/vicidial.php",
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
        "║   PHP EOL + Vicidial Detector                                ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Flags X-Powered-By PHP/4.x/5.x/7.x and Vicidial endpoints  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "PHP EOL + Vicidial Detector".to_string(),
        description: "Reads the X-Powered-By header from /, then probes a small list of common \
                      Vicidial paths. Flags PHP major branches that have reached EOL (4.x, 5.x, \
                      7.x — all unsupported as of 2026). Detection only — no exploitation."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://www.php.net/supported-versions.php".to_string(),
            "https://www.cvedetails.com/product/128/PHP-PHP.html".to_string(),
            "https://www.vicidial.org/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("php_version_eol requires a single-host target")?;
    display_banner();
    let (host, explicit_port) = parse_host_and_port(target);
    crate::mprintln!("{}", format!("[*] Target: {}", host).cyan());

    let mut outcome = ModuleOutcome::ok();

    let timeout_secs = u64::try_from(
        cfg_prompt_int_range(
            "timeout",
            "Per-request HTTP timeout (seconds)",
            HTTP_TIMEOUT_SECS,
            2,
            60,
        )
        .await?,
    )
    .context("timeout out of range")?;
    let probe_vicidial =
        cfg_prompt_yes_no("probe_vicidial", "Probe common Vicidial paths?", true).await?;

    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let client = build_http_client(Duration::from_secs(timeout_secs))
        .context("Failed to build HTTP client")?;

    let url_for = |scheme: &str, path: &str| -> String {
        let port = explicit_port.unwrap_or(if scheme == "https" { 443 } else { 80 });
        format!(
            "{}{}",
            crate::utils::sanitize::build_base_url(scheme, &host, port),
            path
        )
    };

    let mut php_seen: Option<(String, String)> = None;
    let mut eol_reported = false;
    for scheme in ["https", "http"] {
        if ctx.is_cancelled() {
            break;
        }
        let url = url_for(scheme, "/");
        ctx.rate_limit(&host).await;
        match client.get(&url).send().await {
            Ok(resp) => {
                let raw = crate::utils::network::header_string(resp.headers(), "x-powered-by");
                let powered_by = if raw.is_empty() || raw == "<non-utf8>" {
                    None
                } else {
                    Some(crate::utils::sanitize::scrub_stored_text(&raw))
                };
                if let Some(banner) = powered_by {
                    php_seen = Some((url.clone(), banner.clone()));
                    if is_eol_php(&banner) {
                        eol_reported = true;
                        crate::mprintln!(
                            "{}",
                            format!("[!] EOL PHP detected via {}: X-Powered-By: {}", url, banner)
                                .red()
                                .bold()
                        );
                        outcome.findings.push(Finding {
                            target: host.clone(),
                            kind: FindingKind::Vulnerable,
                            message: format!("EOL PHP at {}: {}", url, banner),
                            data: Some(serde_json::json!({
                                "host": host,
                                "url": url,
                                "x_powered_by": banner,
                            })),
                        });
                    } else {
                        crate::mprintln!(
                            "{}",
                            format!("[*] PHP banner on {}: {}", url, banner).cyan()
                        );
                    }
                } else {
                    crate::mprintln!(
                        "{}",
                        format!("[-] No X-Powered-By header on {}", url).dimmed()
                    );
                }
            }
            Err(e) => {
                crate::mprintln!(
                    "{}",
                    format!("[-] {} unreachable: {}", url, redact_err(&e.to_string())).dimmed()
                );
            }
        }
    }

    if php_seen.is_none() {
        crate::mprintln!(
            "{}",
            "[*] No PHP banner observed (server may strip headers or not be PHP)".dimmed()
        );
    }

    if probe_vicidial && !ctx.is_cancelled() {
        crate::mprintln!();
        crate::mprintln!("{}", "[*] Probing Vicidial paths...".cyan());
        let mut vicidial_hit = false;
        'vicidial: for path in VICIDIAL_PATHS {
            for scheme in ["http", "https"] {
                if ctx.is_cancelled() {
                    break 'vicidial;
                }
                let url = url_for(scheme, path);
                ctx.rate_limit(&host).await;
                let resp = match client.get(&url).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        crate::mprintln!(
                            "{}",
                            format!("[-] {} probe failed: {}", url, redact_err(&e.to_string()))
                                .dimmed()
                        );
                        continue;
                    }
                };
                let status = resp.status();
                let raw_banner =
                    crate::utils::network::header_string(resp.headers(), "x-powered-by");
                let banner = if raw_banner.is_empty() || raw_banner == "<non-utf8>" {
                    String::new()
                } else {
                    crate::utils::sanitize::scrub_stored_text(&raw_banner)
                };
                if !eol_reported && !banner.is_empty() && is_eol_php(&banner) {
                    eol_reported = true;
                    crate::mprintln!(
                        "{}",
                        format!("[!] EOL PHP detected via {}: X-Powered-By: {}", url, banner)
                            .red()
                            .bold()
                    );
                    outcome.findings.push(Finding {
                        target: host.clone(),
                        kind: FindingKind::Vulnerable,
                        message: format!("EOL PHP at {}: {}", url, banner),
                        data: Some(serde_json::json!({
                            "host": host,
                            "url": url,
                            "x_powered_by": banner,
                        })),
                    });
                }
                if !(status.is_success() || status.as_u16() == 401 || status.as_u16() == 302) {
                    continue;
                }
                // Read the body so we can require a Vicidial-specific fingerprint.
                // A bare success/401/302 status is returned by a huge fraction of
                // ordinary endpoints and is NOT proof of Vicidial.
                let body = match crate::utils::network::read_http_body_text_capped(
                    resp,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::debug!(
                            "body read failed for {}: {}",
                            url,
                            redact_err(&e.to_string())
                        );
                        continue;
                    }
                };
                let is_vicidial = is_vicidial_fingerprint(&body);
                vicidial_hit = true;
                if is_vicidial {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[+] Vicidial install confirmed: {} (status={}, X-Powered-By='{}')",
                            url, status, banner
                        )
                        .green()
                        .bold()
                    );
                    outcome.findings.push(Finding {
                        target: host.clone(),
                        kind: FindingKind::Vulnerable,
                        message: format!(
                            "Vicidial install confirmed at {} (status {})",
                            url, status
                        ),
                        data: Some(serde_json::json!({
                            "host": host,
                            "url": url,
                            "status": status.as_u16(),
                            "x_powered_by": banner,
                            "fingerprint": "vicidial-marker-in-body",
                        })),
                    });
                } else {
                    crate::mprintln!(
                            "{}",
                            format!(
                                "[*] Vicidial path reachable but unconfirmed: {} (status={}, X-Powered-By='{}')",
                                url, status, banner
                            )
                            .cyan()
                        );
                    outcome.findings.push(Finding {
                            target: host.clone(),
                            kind: FindingKind::Note,
                            message: format!(
                                "Vicidial path {} reachable (status {}) but no Vicidial fingerprint in body; unconfirmed",
                                url, status
                            ),
                            data: Some(serde_json::json!({
                                "host": host,
                                "url": url,
                                "status": status.as_u16(),
                                "x_powered_by": banner,
                            })),
                        });
                }
            }
        }
        if !vicidial_hit {
            crate::mprintln!(
                "{}",
                "[-] No Vicidial endpoint responded on the probed paths".dimmed()
            );
        }
    }

    Ok(outcome)
}

fn is_eol_php(banner: &str) -> bool {
    let trimmed = banner.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("php/") else {
        return false;
    };
    let mut parts = rest.split('.');
    let major: u32 = match parts.next().and_then(|p| p.parse().ok()) {
        Some(m) => m,
        None => return false,
    };
    if major < 8 {
        return true;
    }
    if major == 8
        && let Some(minor_part) = parts.next()
    {
        let minor_str: String = minor_part
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        match minor_str.parse::<u32>() {
            Ok(minor) => return minor <= 1,
            Err(e) => tracing::trace!("PHP minor version '{}' not numeric: {e}", minor_str),
        }
    }
    false
}

/// Returns true only when the response body carries a Vicidial-specific
/// fingerprint. A reachable path / success-or-redirect status alone is NOT
/// sufficient — those are returned by countless unrelated endpoints.
fn is_vicidial_fingerprint(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("vicidial")
        || lower.contains("vicidial.org")
        || lower.contains("vicidial group")
        || lower.contains("astguiclient")
}

fn redact_err(s: &str) -> String {
    s.replace('\n', " ").chars().take(200).collect()
}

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

crate::register_native_module!(crate::module::Category::Scanners, "php_version_eol", native);
