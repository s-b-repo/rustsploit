use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::fs::File;
use std::io::Write;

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
        cfg_prompt_int_range("timeout", "Timeout in seconds", 10, 1, 120).await? as u64;
    let check_http = cfg_prompt_yes_no("check_http", "Check HTTP (port 80)?", true).await?;
    let check_https = cfg_prompt_yes_no("check_https", "Check HTTPS (port 443)?", true).await?;
    let verbose = cfg_prompt_yes_no("verbose", "Verbose output?", false).await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;

    if !check_http && !check_https {
        return Err(anyhow!("At least one protocol must be selected"));
    }

    let client = crate::utils::build_http_client(Duration::from_secs(timeout_secs))?;

    let mut results = Vec::new();
    let mut outcome = ModuleOutcome::ok();
    let start = Instant::now();

    crate::mprintln!();
    crate::mprintln!("{}", "[*] Starting scan...".cyan().bold());

    // Check HTTP
    if check_http {
        let url = if target.contains("://") {
            target.to_string()
        } else {
            format!("http://{}", target)
        };

        if verbose {
            crate::mprintln!("{}", format!("[*] Checking {}...", url).dimmed());
        }

        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let status_str = status.to_string();
                let content_type = resp
                    .headers()
                    .get("content-type")
                    .map(|v| v.to_str().unwrap_or("unknown"))
                    .unwrap_or("unknown");
                let server = resp
                    .headers()
                    .get("server")
                    .map(|v| v.to_str().unwrap_or("unknown"))
                    .unwrap_or("unknown");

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
                    let location = resp
                        .headers()
                        .get("location")
                        .map(|v| v.to_str().unwrap_or("unknown"))
                        .unwrap_or("unknown");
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
    if check_https {
        let url = if target.contains("://") {
            target.replace("http://", "https://")
        } else {
            format!("https://{}", target)
        };

        if verbose {
            crate::mprintln!("{}", format!("[*] Checking {}...", url).dimmed());
        }

        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let status_str = status.to_string();
                let server = resp
                    .headers()
                    .get("server")
                    .map(|v| v.to_str().unwrap_or("unknown"))
                    .unwrap_or("unknown");
                let content_type = resp
                    .headers()
                    .get("content-type")
                    .map(|v| v.to_str().unwrap_or("unknown"))
                    .unwrap_or("unknown");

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
                    let location = resp
                        .headers()
                        .get("location")
                        .map(|v| v.to_str().unwrap_or("unknown"))
                        .unwrap_or("unknown");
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
    if save_results && !results.is_empty() {
        let filename =
            cfg_prompt_output_file("output_file", "Output filename", "http_scan_results.txt")
                .await?;
        let mut file = File::create(&filename).context("Failed to create output file")?;
        if let Err(e) = crate::utils::set_secure_permissions(&filename, 0o600) {
            crate::meprintln!(
                "[!] Failed to chmod 0o600 on {}: {} — file may be world-readable",
                filename,
                e
            );
        }
        writeln!(file, "HTTP Connectivity Scan Results")?;
        writeln!(file, "Target: {}", target)?;
        writeln!(file, "Duration: {:.2}s", elapsed.as_secs_f64())?;
        writeln!(file)?;
        for result in &results {
            writeln!(file, "{}", result)?;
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
