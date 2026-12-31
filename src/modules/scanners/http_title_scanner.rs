use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use colored::Colorize;
use regex::Regex;
use reqwest::{Client, StatusCode, Url};
use std::collections::HashSet;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no,
    safe_read_to_string,
};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Compiled once; a compile failure of the hardcoded pattern is surfaced as
/// an error at use time instead of panicking during static init.
fn title_regex() -> Result<&'static Regex> {
    static RE: OnceLock<std::result::Result<Regex, regex::Error>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title\b[^>]*>(.*?)</title>"))
        .as_ref()
        .map_err(|e| anyhow!("title regex failed to compile: {}", e))
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let initial_target = ctx
        .target
        .as_single()
        .context("http_title_scanner requires a single-host target")?;

    if crate::utils::get_global_source_port().await.is_some() {
        crate::mprintln!(
            "{}",
            "[*] Note: source_port does not apply to HTTP connections.".dimmed()
        );
    }

    banner();

    let mut outcome = ModuleOutcome::ok();

    let mut targets = collect_initial_targets(initial_target);

    let additional = cfg_prompt_default(
        "additional_targets",
        "Enter additional comma-separated targets (optional)",
        "",
    )
    .await?;
    if !additional.is_empty() {
        targets.extend(split_targets(&additional));
    }

    let file_path =
        cfg_prompt_default("target_file", "Path to file with targets (optional)", "").await?;

    let check_http = cfg_prompt_yes_no("check_http", "Check HTTP (http://)?", true).await?;
    let check_https = cfg_prompt_yes_no("check_https", "Check HTTPS (https://)?", true).await?;

    let use_ports = cfg_prompt_yes_no(
        "use_ports",
        "Test via specific ports (port tunneling)?",
        false,
    )
    .await?;
    let ports = if use_ports {
        let ports_str =
            cfg_prompt_default("ports", "Enter port(s) comma-separated (e.g. 80,8080)", "").await?;
        parse_ports_from_string(&ports_str)
    } else {
        Vec::new()
    };

    let timeout_secs_raw =
        cfg_prompt_int_range("timeout", "Request timeout in seconds", 10, 1, 120).await?;
    let timeout_secs = u64::try_from(timeout_secs_raw).unwrap_or(10);
    let save_output = cfg_prompt_yes_no("save_results", "Save results to file?", true).await?;
    let output_path = if save_output {
        let default_name = format!("http_title_scan_{}.txt", Utc::now().format("%Y%m%d_%H%M%S"));
        Some(cfg_prompt_output_file("output_file", "Enter output file path", &default_name).await?)
    } else {
        None
    };
    let verbose = cfg_prompt_yes_no("verbose", "Enable verbose output?", false).await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    if !file_path.is_empty() {
        let file_targets = load_targets_from_file(&file_path)?;
        targets.extend(file_targets);
    }

    if !check_http && !check_https {
        crate::mprintln!("[!] Neither HTTP nor HTTPS selected; nothing to scan.");
        return Ok(outcome);
    }

    let mut normalized = normalize_targets(targets, check_http, check_https);
    if !ports.is_empty() {
        let expanded = expand_targets_with_ports(&normalized, &ports);
        if expanded.is_empty() {
            crate::mprintln!(
                "[!] No valid port combinations derived; continuing without port tunneling."
            );
        } else {
            normalized = expanded;
        }
    }
    if normalized.is_empty() {
        return Err(anyhow!("No valid targets provided"));
    }
    normalized.sort();

    let client = Client::builder()
        .danger_accept_invalid_certs(!crate::utils::network::get_global_strict_tls())
        .user_agent("RustSploit-HTTP-Title-Scanner/1.0")
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("Failed to build HTTP client")?;

    let title_re: &Regex = title_regex()?;
    let mut all_results = Vec::new();
    let mut success_count = 0usize;
    let mut error_count = 0usize;
    let start_time = Instant::now();
    let total_targets = normalized.len();

    crate::mprintln!(
        "{}",
        format!("[*] Scanning {} target(s)...", total_targets)
            .cyan()
            .bold()
    );
    crate::mprintln!();

    for (idx, url) in normalized.iter().enumerate() {
        if ctx.is_cancelled() {
            break;
        }
        // Progress indicator
        if (idx + 1) % 10 == 0 || idx + 1 == total_targets {
            let done_f64 = f64::from(u32::try_from(idx + 1).unwrap_or(u32::MAX));
            let total_f64 = f64::from(u32::try_from(total_targets.max(1)).unwrap_or(u32::MAX));
            crate::mprint!(
                "\r{}",
                format!(
                    "[*] Progress: {}/{} ({:.0}%)",
                    idx + 1,
                    total_targets,
                    (done_f64 / total_f64) * 100.0
                )
                .dimmed()
            );
            if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
                crate::meprintln!("[!] Flush failed: {}", e);
            }
        }

        ctx.rate_limit(url).await;
        match fetch_title(&client, url, title_re).await {
            Ok(result) => {
                if let Some(title) = &result.title {
                    crate::mprintln!("\r{}", format!("[+] {} -> {}", url, title).green());
                    success_count += 1;
                    outcome.findings.push(Finding {
                        target: url.clone(),
                        kind: FindingKind::Banner,
                        message: format!("HTTP title for {}: {}", url, title),
                        data: Some(serde_json::json!({
                            "url": url,
                            "title": title,
                        })),
                    });
                } else if let Some(status) = result.status {
                    if status.is_success() {
                        crate::mprintln!(
                            "\r{}",
                            format!("[+] {} -> <no title> (status: {})", url, status).green()
                        );
                        success_count += 1;
                        outcome.findings.push(Finding {
                            target: url.clone(),
                            kind: FindingKind::Banner,
                            message: format!("HTTP {} {} (no title)", status.as_u16(), url),
                            data: Some(serde_json::json!({
                                "url": url,
                                "status": status.as_u16(),
                            })),
                        });
                    } else {
                        crate::mprintln!(
                            "\r{}",
                            format!("[~] {} -> <no title> (status: {})", url, status).yellow()
                        );
                    }
                } else {
                    crate::mprintln!("\r{}", format!("[~] {} -> <no title>", url).yellow());
                }
                if verbose {
                    if let Some(status) = result.status {
                        crate::mprintln!("    Status: {}", status);
                    }
                    crate::mprintln!("    Duration: {} ms", result.duration_ms);
                }
                all_results.push(result);
            }
            Err(err) => {
                crate::mprintln!("\r{}", format!("[-] {} -> error: {}", url, err).red());
                error_count += 1;
                all_results.push(TitleResult {
                    url: url.clone(),
                    status: None,
                    title: None,
                    error: Some(err.to_string()),
                    duration_ms: 0,
                });
            }
        }
    }

    let elapsed = start_time.elapsed();

    // Print statistics
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Statistics ===".bold());
    crate::mprintln!("  Total scanned:  {}", total_targets);
    crate::mprintln!("  Successful:     {}", success_count.to_string().green());
    crate::mprintln!("  Errors:         {}", error_count.to_string().red());
    crate::mprintln!("  Duration:       {:.2}s", elapsed.as_secs_f64());
    if elapsed.as_secs() > 0 {
        let total_f64 = f64::from(u32::try_from(total_targets).unwrap_or(u32::MAX));
        crate::mprintln!(
            "  Rate:           {:.1} requests/s",
            total_f64 / elapsed.as_secs_f64()
        );
    }

    if let Some(output_path) = output_path {
        write_report(&output_path, &all_results).await?;
        crate::mprintln!("[*] Results saved to {}", output_path);
    }

    crate::mprintln!("\n[*] Scan complete.");
    Ok(outcome)
}

struct TitleResult {
    url: String,
    status: Option<StatusCode>,
    title: Option<String>,
    error: Option<String>,
    duration_ms: u128,
}

impl TitleResult {
    fn display_title(&self) -> String {
        match (&self.title, &self.error) {
            (Some(title), _) => title.clone(),
            (None, Some(err)) => format!("error: {}", err),
            (None, None) => "<no title>".to_string(),
        }
    }
}

async fn fetch_title(client: &Client, url: &str, title_re: &Regex) -> Result<TitleResult> {
    use futures_util::StreamExt;
    const MAX_BODY: usize = 256 * 1024;
    let start = std::time::Instant::now();
    let response = client.get(url).send().await.context("Request failed")?;
    let status = response.status();
    let mut buffer = Vec::with_capacity(64 * 1024);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("Failed to read response stream")?;
        let remaining = MAX_BODY.saturating_sub(buffer.len());
        let take = chunk.len().min(remaining);
        if let Some(slice) = chunk.get(..take) {
            buffer.extend_from_slice(slice);
        }
        if buffer.len() >= MAX_BODY {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buffer).to_string();
    let title = title_re
        .captures(&text)
        .and_then(|cap| cap.get(1))
        .map(|m| sanitize_title(m.as_str()));
    let duration = start.elapsed().as_millis();

    Ok(TitleResult {
        url: url.to_string(),
        status: Some(status),
        title,
        error: None,
        duration_ms: duration,
    })
}

fn sanitize_title(raw: &str) -> String {
    let joined: String = raw
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    crate::utils::sanitize::scrub_stored_text(&joined)
        .chars()
        .take(200)
        .collect()
}

fn collect_initial_targets(initial_target: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let trimmed = initial_target.trim();
    if !trimmed.is_empty() && trimmed != "http_title_scanner" {
        targets.extend(split_targets(trimmed));
    }
    targets
}

fn split_targets(input: &str) -> Vec<String> {
    input
        .split([',', '\n', ';'])
        .map(|item| item.trim().trim_end_matches('/').to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn load_targets_from_file(path: &str) -> Result<Vec<String>> {
    let data = safe_read_to_string(path, None)
        .with_context(|| format!("Failed to read target file: {}", path))?;
    Ok(split_targets(&data))
}

fn normalize_targets(targets: Vec<String>, check_http: bool, check_https: bool) -> Vec<String> {
    let mut unique = HashSet::new();
    let mut normalized = Vec::new();

    for raw in targets {
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }

        let lower = target.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            if unique.insert(target.to_string()) {
                normalized.push(target.to_string());
            }
            continue;
        }

        if check_https {
            let https = crate::utils::sanitize::build_base_url("https", target, 443);
            if unique.insert(https.clone()) {
                normalized.push(https);
            }
        }

        if check_http {
            let http = crate::utils::sanitize::build_base_url("http", target, 80);
            if unique.insert(http.clone()) {
                normalized.push(http);
            }
        }
    }

    normalized
}

fn parse_ports_from_string(s: &str) -> Vec<u16> {
    s.split(',')
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .collect()
}

fn expand_targets_with_ports(targets: &[String], ports: &[u16]) -> Vec<String> {
    let mut expanded = Vec::new();
    let mut seen = HashSet::new();

    for target in targets {
        match Url::parse(target) {
            Ok(url) => {
                for port in ports {
                    let mut candidate = url.clone();
                    if candidate.set_port(Some(*port)).is_ok() {
                        let final_url = candidate.to_string();
                        if seen.insert(final_url.clone()) {
                            expanded.push(final_url);
                        }
                    }
                }
            }
            Err(e) => {
                tracing::trace!(
                    "target '{}' is not a full URL ({e}); expanding as host",
                    target
                );
                for port in ports {
                    let final_url = crate::utils::network::format_host_port(target, *port);
                    if seen.insert(final_url.clone()) {
                        expanded.push(final_url);
                    }
                }
            }
        }
    }

    expanded
}

async fn write_report(path: &str, results: &[TitleResult]) -> Result<()> {
    let mut lines = Vec::new();
    lines.push("HTTP Title Scanner Report".to_string());
    lines.push(format!("Generated at: {}", Utc::now()));
    lines.push(String::new());

    for result in results {
        let status_text = result
            .status
            .map(|s| s.as_u16().to_string())
            .unwrap_or_else(|| "n/a".to_string());
        lines.push(format!(
            "{} | status: {:<5} | title: {}",
            result.url,
            status_text,
            result.display_title()
        ));
        if result.duration_ms > 0 {
            lines.push(format!("    duration: {} ms", result.duration_ms));
        }
    }

    tokio::fs::write(path, lines.join("\n"))
        .await
        .with_context(|| format!("Failed to write report to {}", path))
}

fn banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   HTTP Title Scanner                                         ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Enumerate page titles over HTTP/HTTPS endpoints            ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "HTTP Title Scanner".to_string(),
        description:
            "Enumerates HTML page titles across HTTP and HTTPS endpoints for target fingerprinting."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "http_title_scanner",
    native
);
