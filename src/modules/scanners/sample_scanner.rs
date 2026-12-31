use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::fmt::Write;

use std::time::{Duration, Instant};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no};

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   HTTP Connectivity Scanner                               ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Checks HTTP/HTTPS reachability and response codes       ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("sample_scanner requires a single-host target")?;

    display_banner();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Timeout in seconds", 10, 1, 120).await?)
            .context("timeout out of range")?;
    let check_http = cfg_prompt_yes_no("check_http", "Check HTTP (port 80)?", true).await?;
    let check_https = cfg_prompt_yes_no("check_https", "Check HTTPS (port 443)?", true).await?;
    let verbose = cfg_prompt_yes_no("verbose", "Verbose output?", false).await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;
    let output_filename = if save_results {
        Some(
            cfg_prompt_output_file("output_file", "Output filename", "http_scan_results.txt")
                .await?,
        )
    } else {
        None
    };

    let mut outcome = ModuleOutcome::ok();
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(outcome);
    }

    if !check_http && !check_https {
        return Err(anyhow!("At least one protocol must be selected"));
    }

    let client = crate::utils::build_http_client(Duration::from_secs(timeout_secs))?;

    let mut results = Vec::new();
    let start = Instant::now();
    let trimmed_target = target.trim();

    let header_or_unknown = |headers: &reqwest::header::HeaderMap, name: &str| -> String {
        let v = crate::utils::network::header_string(headers, name);
        if v.is_empty() {
            "unknown".to_string()
        } else {
            crate::utils::sanitize::scrub_stored_text(&v)
        }
    };

    crate::mprintln!();
    crate::mprintln!("{}", "[*] Starting scan...".cyan().bold());

    // Check HTTP
    if check_http && !ctx.is_cancelled() {
        let url = if trimmed_target.contains("://") {
            trimmed_target.to_string()
        } else {
            crate::utils::sanitize::build_base_url("http", trimmed_target, 80)
        };

        if verbose {
            crate::mprintln!("{}", format!("[*] Checking {}...", url).dimmed());
        }

        ctx.rate_limit(target).await;
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let status_str = status.to_string();
                let content_type = header_or_unknown(resp.headers(), "content-type");
                let server = header_or_unknown(resp.headers(), "server");

                if status.is_success() {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[+] HTTP {} -> {} (Server: {}, Content-Type: {})",
                            url, status_str, server, content_type
                        )
                        .green()
                    );
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Banner,
                        message: format!(
                            "HTTP {} {} server={} content-type={}",
                            status_str, url, server, content_type
                        ),
                        data: None,
                    });
                } else if status.is_redirection() {
                    let location = header_or_unknown(resp.headers(), "location");
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[~] HTTP {} -> {} (Redirect: {})",
                            url, status_str, location
                        )
                        .yellow()
                    );
                } else {
                    crate::mprintln!("{}", format!("[-] HTTP {} -> {}", url, status_str).red());
                }

                results.push(format!(
                    "HTTP {} -> {} (Server: {})",
                    url, status_str, server
                ));
            }
            Err(e) => {
                crate::mprintln!("{}", format!("[-] HTTP {} -> Error: {}", url, e).red());
                results.push(format!("HTTP {} -> Error: {}", url, e));
            }
        }
    }

    // Check HTTPS
    if check_https && !ctx.is_cancelled() {
        let url = if let Some(rest) = trimmed_target.strip_prefix("http://") {
            format!("https://{}", rest)
        } else if trimmed_target.contains("://") {
            trimmed_target.to_string()
        } else {
            crate::utils::sanitize::build_base_url("https", trimmed_target, 443)
        };

        if verbose {
            crate::mprintln!("{}", format!("[*] Checking {}...", url).dimmed());
        }

        ctx.rate_limit(target).await;
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let status_str = status.to_string();
                let server = header_or_unknown(resp.headers(), "server");
                let content_type = header_or_unknown(resp.headers(), "content-type");

                if status.is_success() {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[+] HTTPS {} -> {} (Server: {}, Content-Type: {})",
                            url, status_str, server, content_type
                        )
                        .green()
                    );
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Banner,
                        message: format!(
                            "HTTPS {} {} server={} content-type={}",
                            status_str, url, server, content_type
                        ),
                        data: None,
                    });
                } else if status.is_redirection() {
                    let location = header_or_unknown(resp.headers(), "location");
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[~] HTTPS {} -> {} (Redirect: {})",
                            url, status_str, location
                        )
                        .yellow()
                    );
                } else {
                    crate::mprintln!("{}", format!("[-] HTTPS {} -> {}", url, status_str).red());
                }

                results.push(format!(
                    "HTTPS {} -> {} (Server: {})",
                    url, status_str, server
                ));
            }
            Err(e) => {
                crate::mprintln!("{}", format!("[-] HTTPS {} -> Error: {}", url, e).red());
                results.push(format!("HTTPS {} -> Error: {}", url, e));
            }
        }
    }

    let elapsed = start.elapsed();

    // Print summary
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Summary ===".bold());
    crate::mprintln!("  Target:         {}", target);
    crate::mprintln!("  Duration:       {:.2}s", elapsed.as_secs_f64());
    crate::mprintln!("  Checks:         {}", results.len());

    // Save results
    if let Some(filename) = output_filename
        && !results.is_empty()
    {
        let mut out = String::new();
        writeln!(out, "HTTP Connectivity Scan Results")?;
        writeln!(out, "Target: {}", target)?;
        writeln!(out, "Duration: {:.2}s", elapsed.as_secs_f64())?;
        writeln!(out)?;
        for result in &results {
            writeln!(out, "{}", result)?;
        }
        crate::utils::persistence::atomic_write(std::path::Path::new(&filename), out.as_bytes())
            .await
            .context("Failed to write output file")?;
        if let Err(e) = crate::utils::set_secure_permissions(&filename, 0o600) {
            crate::meprintln!("[!] Failed to set file permissions: {}", e);
        }
        crate::mprintln!("{}", format!("[+] Results saved to '{}'", filename).green());
    }

    Ok(outcome)
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "HTTP Connectivity Scanner".to_string(),
        description: "Checks HTTP and HTTPS reachability and response codes for target hosts."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "sample_scanner", native);
