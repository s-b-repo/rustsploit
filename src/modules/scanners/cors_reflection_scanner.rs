//! CORS reflection / misconfiguration scanner.
//!
//! Probes a target URL with a battery of `Origin:` headers (attacker, null,
//! suffix-confusion, scheme-downgrade) and an OPTIONS preflight to detect:
//!   - Origin reflection in `Access-Control-Allow-Origin`
//!   - Wildcard ACAO with `Access-Control-Allow-Credentials: true`
//!   - `null` origin acceptance
//!   - Suffix/prefix bypasses (`https://target.com.attacker.evil`)
//!   - Trust of arbitrary subdomains via `*` ACAO with credentials
//!
//! Mirrors the `curl -H "Origin: ..."` pattern used across Twilio, Optus,
//! Playtika, Luno engagements.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::parallel::{BoxFut, run_buffered};
use crate::utils::{build_http_client, cfg_prompt_default, cfg_prompt_yes_no, is_batch_mode};

const CORS_CONCURRENCY: usize = 8;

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
        "║   CORS Reflection Scanner                                    ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Tests Access-Control-Allow-Origin trust boundaries         ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "CORS Reflection Scanner".to_string(),
        description:
            "Sends a battery of Origin headers (attacker, null, suffix/prefix confusion, scheme \
             downgrade) plus an OPTIONS preflight, and reports any reflected or wildcard ACAO, \
             especially when paired with Access-Control-Allow-Credentials: true."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties".to_string(),
            "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn url_with_scheme(t: &str) -> String {
    let trimmed = t.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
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

fn host_of(url: &str) -> Option<String> {
    match url::Url::parse(url) {
        Ok(u) => u.host_str().map(str::to_string),
        Err(e) => {
            tracing::debug!("CORS URL parse failed for '{}': {}", url, e);
            None
        }
    }
}

fn origin_payloads(target_host: &str) -> Vec<(&'static str, String)> {
    let bare = target_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(target_host);
    let is_ip = bare.parse::<std::net::IpAddr>().is_ok();

    let mut payloads = vec![
        ("attacker", "https://attacker.evil".to_string()),
        ("null", "null".to_string()),
        ("file", "file://".to_string()),
        ("data", "data://attacker.evil".to_string()),
        (
            "scheme-downgrade",
            crate::utils::sanitize::build_base_url("http", target_host, 80),
        ),
        ("https-wild", "https://*".to_string()),
    ];

    if !is_ip {
        let suffix_host = format!("{}.attacker.evil", target_host);
        let prefix_host = format!("attacker{}", target_host);
        let sub_host = format!("evil.{}", target_host);
        let dot_host = format!("{}..attacker.evil", target_host);
        payloads.push((
            "suffix-confusion",
            crate::utils::sanitize::build_base_url("https", &suffix_host, 443),
        ));
        payloads.push((
            "prefix-confusion",
            crate::utils::sanitize::build_base_url("https", &prefix_host, 443),
        ));
        payloads.push((
            "subdomain-wildcard",
            crate::utils::sanitize::build_base_url("https", &sub_host, 443),
        ));
        payloads.push((
            "trailing-dot",
            crate::utils::sanitize::build_base_url("https", &dot_host, 443),
        ));
    }

    payloads
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("cors_reflection_scanner requires a single-host target")?;

    let url = cfg_prompt_default(
        "url",
        "Target URL (will infer scheme)",
        &url_with_scheme(target),
    )
    .await?;
    let test_preflight =
        cfg_prompt_yes_no("preflight", "Run OPTIONS preflight tests?", true).await?;
    let timeout_secs = ctx.options.get_or("timeout", 10u64).clamp(1, 120);

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    banner();

    let host = host_of(&url).ok_or_else(|| anyhow!("Could not parse host from URL: {}", url))?;

    let client = build_http_client(Duration::from_secs(timeout_secs))?;
    let mut outcome = ModuleOutcome::ok();

    crate::mprintln!("{}", format!("[*] Target: {}", url).cyan());
    crate::mprintln!("{}", format!("[*] Host:   {}", host).cyan());
    crate::mprintln!();

    let mut findings: Vec<String> = Vec::new();

    // Probe each Origin payload concurrently (up to CORS_CONCURRENCY in
    // flight). Output preserves payload order so the operator reads a
    // stable per-payload table.
    let work: Vec<
        BoxFut<(
            &'static str,
            String,
            Option<reqwest::Result<reqwest::Response>>,
        )>,
    > = origin_payloads(&host)
        .into_iter()
        .map(|(label, origin)| {
            let client = client.clone();
            let url = url.clone();
            let cancel = ctx.cancel.clone();
            let limiter = ctx.limiter.clone();
            let module_path = ctx.module_path.clone();
            let rate_target = target.to_string();
            let fut: BoxFut<(
                &'static str,
                String,
                Option<reqwest::Result<reqwest::Response>>,
            )> = Box::pin(async move {
                if cancel.is_cancelled() || crate::context::is_cancelled() {
                    return (label, origin, None);
                }
                limiter.acquire(&module_path, &rate_target).await;
                if cancel.is_cancelled() || crate::context::is_cancelled() {
                    return (label, origin, None);
                }
                let resp = client.get(&url).header("Origin", &origin).send().await;
                (label, origin, Some(resp))
            });
            fut
        })
        .collect();
    let results = run_buffered(work, CORS_CONCURRENCY).await;

    for (label, origin, maybe_result) in results {
        if ctx.is_cancelled() {
            break;
        }
        let result = match maybe_result {
            Some(r) => r,
            None => continue,
        };
        let resp = match result {
            Ok(r) => r,
            Err(e) => {
                crate::mprintln!(
                    "{}",
                    format!("[-] {:<18} -> request error: {}", label, e).red()
                );
                continue;
            }
        };

        let status = resp.status();
        let acao = crate::utils::header_string(resp.headers(), "access-control-allow-origin");
        let acac = crate::utils::header_string(resp.headers(), "access-control-allow-credentials");
        let acam = crate::utils::header_string(resp.headers(), "access-control-allow-methods");
        let vary = crate::utils::header_string(resp.headers(), "vary");

        let safe_acao = crate::utils::sanitize::scrub_stored_text(&acao);
        let safe_acac = crate::utils::sanitize::scrub_stored_text(&acac);
        let safe_acam = crate::utils::sanitize::scrub_stored_text(&acam);
        let safe_vary = crate::utils::sanitize::scrub_stored_text(&vary);

        let credentials = acac.eq_ignore_ascii_case("true");
        let reflected = !acao.is_empty() && acao.eq_ignore_ascii_case(&origin);
        let wildcard = acao == "*";

        let severity = if reflected && credentials {
            let msg = format!(
                "CRITICAL: Origin '{}' reflected with credentials (status {})",
                origin, status
            );
            findings.push(msg.clone());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Vulnerable,
                message: msg,
                data: None,
            });
            "CRIT".red().bold().to_string()
        } else if reflected {
            let msg = format!("HIGH: Origin '{}' reflected (no credentials)", origin);
            findings.push(msg.clone());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Vulnerable,
                message: msg,
                data: None,
            });
            "HIGH".yellow().bold().to_string()
        } else if wildcard && credentials {
            let msg = format!(
                "CRITICAL: Wildcard ACAO with credentials (origin '{}')",
                origin
            );
            findings.push(msg.clone());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Vulnerable,
                message: msg,
                data: None,
            });
            "CRIT".red().bold().to_string()
        } else if !acao.is_empty() {
            "ok ".dimmed().to_string()
        } else {
            "—  ".dimmed().to_string()
        };

        crate::mprintln!(
            "[{}] {:<18} status={} acao='{}' creds='{}' methods='{}' vary='{}'",
            severity,
            label,
            status.as_u16(),
            safe_acao,
            safe_acac,
            safe_acam,
            safe_vary
        );
    }

    if test_preflight && !ctx.is_cancelled() {
        crate::mprintln!();
        crate::mprintln!("{}", "[*] Preflight (OPTIONS) tests".cyan());
        let preflight_origins = [("attacker", "https://attacker.evil"), ("null", "null")];
        for (label, origin) in preflight_origins {
            if ctx.is_cancelled() || crate::context::is_cancelled() {
                break;
            }
            ctx.rate_limit(target).await;
            let resp = client
                .request(reqwest::Method::OPTIONS, &url)
                .header("Origin", origin)
                .header("Access-Control-Request-Method", "GET")
                .header(
                    "Access-Control-Request-Headers",
                    "authorization,content-type",
                )
                .send()
                .await;
            match resp {
                Ok(r) => {
                    let status = r.status();
                    let acao =
                        crate::utils::header_string(r.headers(), "access-control-allow-origin");
                    let acac = crate::utils::header_string(
                        r.headers(),
                        "access-control-allow-credentials",
                    );
                    let acah =
                        crate::utils::header_string(r.headers(), "access-control-allow-headers");
                    let safe_acao = crate::utils::sanitize::scrub_stored_text(&acao);
                    let safe_acac = crate::utils::sanitize::scrub_stored_text(&acac);
                    let safe_acah = crate::utils::sanitize::scrub_stored_text(&acah);

                    let creds = acac.eq_ignore_ascii_case("true");
                    let reflected = !acao.is_empty() && acao.eq_ignore_ascii_case(origin);
                    let wildcard = acao == "*";
                    if reflected || (wildcard && creds) {
                        let tag = if creds {
                            "CRIT".red().bold().to_string()
                        } else {
                            "HIGH".yellow().bold().to_string()
                        };
                        let msg = format!(
                            "Preflight {} accepted with origin '{}' creds={}",
                            label, origin, creds
                        );
                        findings.push(msg.clone());
                        outcome.findings.push(Finding {
                            target: target.to_string(),
                            kind: FindingKind::Vulnerable,
                            message: msg,
                            data: None,
                        });
                        crate::mprintln!(
                            "[{}] preflight {:<8} status={} acao='{}' creds='{}' headers='{}'",
                            tag,
                            label,
                            status.as_u16(),
                            safe_acao,
                            safe_acac,
                            safe_acah
                        );
                    } else {
                        crate::mprintln!(
                            "[ ok ] preflight {:<8} status={} acao='{}' creds='{}'",
                            label,
                            status.as_u16(),
                            safe_acao,
                            safe_acac
                        );
                    }
                }
                Err(e) => {
                    crate::mprintln!("{}", format!("[-] preflight {} -> {}", label, e).red());
                }
            }
        }
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== Summary ===".bold());
    if findings.is_empty() {
        crate::mprintln!("{}", "  No CORS misconfigurations detected.".green());
    } else {
        for f in &findings {
            crate::mprintln!("{}", format!("  - {}", f).yellow());
        }
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "cors_reflection_scanner",
    native
);
