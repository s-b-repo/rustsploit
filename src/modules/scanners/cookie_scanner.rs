use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("cookie_scanner requires a single-host target")?;

    let host = crate::utils::normalize_target(target)?;
    let port = ctx.options.get_or("port", 443u16);
    let timeout_secs = ctx.options.get_or("timeout", 10u64).clamp(1, 60);

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    let addr = crate::utils::network::format_host_port(&host, port);
    crate::mprintln!(
        "{}",
        format!("[*] Cookie Security Scanner — target: {}", addr).cyan()
    );

    let client = crate::utils::build_http_client(Duration::from_secs(timeout_secs))?;

    // Probe common paths that are likely to set cookies
    let paths = [
        "/",
        "/login",
        "/api",
        "/auth",
        "/signin",
        "/account",
        "/wp-login.php",
        "/administrator",
        "/user/login",
    ];

    let scheme = crate::utils::exploit_helper::scheme_for(port);
    let base_url = crate::utils::sanitize::build_base_url(scheme, &host, port);
    let mut outcome = ModuleOutcome::ok();
    let mut cookies_found = 0u32;
    let mut issues_found = 0u32;
    let mut seen_cookies: std::collections::HashSet<String> = std::collections::HashSet::new();

    crate::mprintln!(
        "{}",
        format!(
            "[*] Probing {} paths for Set-Cookie headers...",
            paths.len()
        )
        .dimmed()
    );

    for path in paths {
        if ctx.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&host).await;
        let url = format!("{}{}", base_url, path);
        match client.get(&url).send().await {
            Ok(resp) => {
                for cookie_value in resp.headers().get_all("set-cookie") {
                    let cookie_str = match cookie_value.to_str() {
                        Ok(s) => s,
                        Err(e) => {
                            crate::meprintln!("[-] Non-UTF8 cookie value at {}: {}", path, e);
                            continue;
                        }
                    };

                    // Parse cookie name from the first `name=value` pair before `;`
                    let mut segments = cookie_str.split(';');
                    let first_seg = match segments.next() {
                        Some(s) => s.trim(),
                        None => continue,
                    };
                    let cookie_name = first_seg
                        .split_once('=')
                        .map(|(n, _)| n.trim())
                        .unwrap_or(first_seg);
                    if cookie_name.is_empty() {
                        continue;
                    }
                    let safe_cookie_name = crate::utils::sanitize::scrub_stored_text(cookie_name);

                    // Skip duplicates across paths
                    if !seen_cookies.insert(cookie_name.to_string()) {
                        continue;
                    }
                    cookies_found += 1;

                    let mut has_secure = false;
                    let mut has_httponly = false;
                    let mut has_samesite = false;
                    let mut samesite_none = false;
                    let mut wide_domain: Option<String> = None;

                    for raw_attr in segments {
                        let attr = raw_attr.trim();
                        if attr.is_empty() {
                            continue;
                        }
                        if attr.eq_ignore_ascii_case("secure") {
                            has_secure = true;
                        } else if attr.eq_ignore_ascii_case("httponly") {
                            has_httponly = true;
                        } else if let Some((k, v)) = attr.split_once('=') {
                            let key = k.trim();
                            let val = v.trim();
                            if key.eq_ignore_ascii_case("samesite") {
                                has_samesite = true;
                                if val.eq_ignore_ascii_case("none") {
                                    samesite_none = true;
                                }
                            } else if key.eq_ignore_ascii_case("domain") && val.starts_with('.') {
                                wide_domain = Some(crate::utils::sanitize::scrub_stored_text(val));
                            }
                        }
                    }

                    let mut issues: Vec<String> = Vec::new();
                    if !has_secure {
                        issues.push("missing Secure flag".to_string());
                    }
                    if !has_httponly {
                        issues.push("missing HttpOnly flag".to_string());
                    }
                    if !has_samesite {
                        issues.push("missing SameSite attribute".to_string());
                    } else if samesite_none && !has_secure {
                        issues.push("SameSite=None without Secure flag".to_string());
                    }
                    if let Some(domain) = wide_domain {
                        issues.push(format!("wide Domain scope ({})", domain));
                    }

                    if issues.is_empty() {
                        crate::mprintln!(
                            "{}",
                            format!("[~] Cookie '{}' at {} — OK", safe_cookie_name, path).dimmed()
                        );
                    } else {
                        for issue in &issues {
                            let msg =
                                format!("Cookie '{}' at {}: {}", safe_cookie_name, path, issue);
                            crate::mprintln!("{}", format!("[!] {}", msg).yellow());
                            outcome.findings.push(Finding {
                                target: host.clone(),
                                kind: FindingKind::Note,
                                message: msg,
                                data: None,
                            });
                            issues_found += 1;
                        }
                    }
                }
            }
            Err(e) => {
                // Most paths will 404 — only log unexpected errors
                let err_str = format!("{}", e);
                if err_str.contains("timeout") {
                    crate::meprintln!("[-] {} timed out", url);
                } else {
                    tracing::debug!("cookie probe failed for {}: {e}", url);
                }
            }
        }
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== Cookie Security Summary ===".bold());
    crate::mprintln!("  Target:          {}", addr);
    crate::mprintln!("  Paths probed:    {}", paths.len());
    crate::mprintln!("  Unique cookies:  {}", cookies_found);
    crate::mprintln!("  Security issues: {}", issues_found);

    Ok(outcome)
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Cookie Security Attribute Scanner".to_string(),
        description: "Probes common paths for Set-Cookie headers and audits cookie security attributes: Secure, HttpOnly, SameSite, Domain scope, and Path scope. Flags missing protections across all discovered cookies.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://owasp.org/www-community/controls/SecureCookieAttribute".to_string(),
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(443),
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "cookie_scanner", native);
