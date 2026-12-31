use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use colored::Colorize;
use reqwest::{Client, Method, StatusCode, Url};
use std::collections::HashSet;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no,
    safe_read_to_string_async,
};
use std::time::{Duration, Instant};

const METHODS: &[&str] = &[
    "GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT",
];

struct MethodResult {
    method: &'static str,
    status: Option<StatusCode>,
    ok: bool,
    error: Option<String>,
    duration_ms: u128,
}

struct TargetResult {
    target: String,
    results: Vec<MethodResult>,
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let initial_target = ctx
        .target
        .as_single()
        .context("http_method_scanner requires a single-host target")?;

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

    let default_scheme_input =
        cfg_prompt_default("scheme", "Preferred scheme (http/https)", "https").await?;
    let default_scheme = match default_scheme_input.to_lowercase().as_str() {
        "http" => "http",
        _ => "https",
    };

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

    let verbose = cfg_prompt_yes_no("verbose", "Enable verbose output?", false).await?;
    let save_output = cfg_prompt_yes_no("save_results", "Save results to file?", true).await?;
    let output_path = if save_output {
        let default_name = format!(
            "http_method_scan_{}.txt",
            Utc::now().format("%Y%m%d_%H%M%S")
        );
        cfg_prompt_output_file("output_file", "Enter output file path", &default_name).await?
    } else {
        String::new()
    };

    if ctx.prompt_only {
        return Ok(outcome);
    }

    if !file_path.is_empty() {
        let file_targets = load_targets_from_file(&file_path).await?;
        targets.extend(file_targets);
    }

    let mut normalized = normalize_targets(targets, default_scheme);
    if !ports.is_empty() {
        let expanded = expand_targets_with_ports(&normalized, &ports, default_scheme);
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
        .user_agent("RustSploit-HTTP-Method-Scanner/1.0")
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("Failed to build HTTP client")?;

    let mut all_results = Vec::new();
    let mut total_success = 0usize;
    let mut total_errors = 0usize;
    let start_time = Instant::now();

    crate::mprintln!(
        "{}",
        format!(
            "[*] Scanning {} target(s) with {} methods each...",
            normalized.len(),
            METHODS.len()
        )
        .cyan()
        .bold()
    );

    for target in &normalized {
        if ctx.is_cancelled() {
            break;
        }
        crate::mprintln!("\n{}", format!("=== Target: {} ===", target).bold());
        let mut method_results = Vec::new();

        for &method_name in METHODS {
            if ctx.is_cancelled() {
                break;
            }
            let method = Method::from_bytes(method_name.as_bytes()).unwrap_or(Method::GET);
            let body = match method_name {
                "POST" | "PUT" | "PATCH" => Some("RustSploit HTTP method scanner test".to_string()),
                _ => None,
            };

            let start = std::time::Instant::now();
            ctx.rate_limit(target).await;
            let response = if let Some(ref payload) = body {
                client
                    .request(method.clone(), target)
                    .body(payload.clone())
                    .send()
                    .await
            } else {
                client.request(method.clone(), target).send().await
            };
            let elapsed = start.elapsed();

            match response {
                Ok(resp) => {
                    let status = resp.status();
                    let ok = status.is_success();
                    drop(resp);
                    if ok {
                        total_success += 1;
                        if verbose {
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "  [{}] {} -> {} ({:.2?})",
                                    method_name, target, status, elapsed
                                )
                                .green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("  [{}] {}", method_name, status).green()
                            );
                        }
                        outcome.findings.push(Finding {
                            target: target.clone(),
                            kind: FindingKind::Note,
                            message: format!(
                                "HTTP method {} allowed at {} (status {})",
                                method_name,
                                target,
                                status.as_u16()
                            ),
                            data: Some(serde_json::json!({
                                "url": target,
                                "method": method_name,
                                "status": status.as_u16(),
                            })),
                        });
                    } else {
                        if verbose {
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "  [{}] {} -> {} ({:.2?})",
                                    method_name, target, status, elapsed
                                )
                                .yellow()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("  [{}] {}", method_name, status).yellow()
                            );
                        }
                    }
                    method_results.push(MethodResult {
                        method: method_name,
                        status: Some(status),
                        ok,
                        error: None,
                        duration_ms: elapsed.as_millis(),
                    });
                }
                Err(err) => {
                    total_errors += 1;
                    if verbose {
                        crate::mprintln!(
                            "{}",
                            format!(
                                "  [{}] {} -> error: {} ({:.2?})",
                                method_name, target, err, elapsed
                            )
                            .red()
                        );
                    } else {
                        crate::mprintln!("{}", format!("  [{}] error: {}", method_name, err).red());
                    }
                    method_results.push(MethodResult {
                        method: method_name,
                        status: None,
                        ok: false,
                        error: Some(err.to_string()),
                        duration_ms: elapsed.as_millis(),
                    });
                }
            }
        }

        all_results.push(TargetResult {
            target: target.clone(),
            results: method_results,
        });
    }

    let total_elapsed = start_time.elapsed();
    let total_requests = all_results.iter().map(|r| r.results.len()).sum::<usize>();

    // Print statistics
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Statistics ===".bold());
    crate::mprintln!("  Targets:        {}", normalized.len());
    crate::mprintln!("  Methods tested: {}", METHODS.len());
    crate::mprintln!("  Total requests: {}", total_requests);
    crate::mprintln!("  Successful:     {}", total_success.to_string().green());
    crate::mprintln!("  Errors:         {}", total_errors.to_string().red());
    crate::mprintln!("  Duration:       {:.2}s", total_elapsed.as_secs_f64());
    if total_elapsed.as_secs() > 0 {
        let reqs_f64 = f64::from(u32::try_from(total_requests).unwrap_or(u32::MAX));
        crate::mprintln!(
            "  Rate:           {:.1} requests/s",
            reqs_f64 / total_elapsed.as_secs_f64()
        );
    }

    if save_output && !output_path.is_empty() {
        write_report(&output_path, &all_results).await?;
        crate::mprintln!("[*] Results saved to {}", output_path);
    }

    crate::mprintln!("\n[*] Scan complete.");
    Ok(outcome)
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
        "║   HTTP Method Capability Scanner                             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Checks support for common HTTP verbs (GET, POST, etc.)     ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

fn collect_initial_targets(initial_target: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let trimmed = initial_target.trim();
    if !trimmed.is_empty() && trimmed != "http_method_scanner" {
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

async fn load_targets_from_file(path: &str) -> Result<Vec<String>> {
    let data = safe_read_to_string_async(path, None)
        .await
        .with_context(|| format!("Failed to read target file: {}", path))?;
    Ok(split_targets(&data))
}

fn normalize_targets(targets: Vec<String>, default_scheme: &str) -> Vec<String> {
    let mut unique = HashSet::new();
    let mut normalized = Vec::new();

    for raw in targets {
        let target = raw.trim();
        if target.is_empty() {
            continue;
        }
        let formatted = if target.starts_with("http://")
            || target.starts_with("https://")
            || target.contains("://")
        {
            target.to_string()
        } else if target.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("{}://[{}]", default_scheme, target)
        } else {
            format!("{}://{}", default_scheme, target)
        };
        if unique.insert(formatted.clone()) {
            normalized.push(formatted);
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

fn expand_targets_with_ports(
    targets: &[String],
    ports: &[u16],
    default_scheme: &str,
) -> Vec<String> {
    let mut expanded = Vec::new();
    let mut seen = HashSet::new();

    for target in targets {
        match Url::parse(target) {
            Ok(mut url) => {
                for port in ports {
                    if url.set_port(Some(*port)).is_ok() {
                        let final_url = url.to_string();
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
                    let final_url =
                        crate::utils::sanitize::build_base_url(default_scheme, target, *port);
                    if seen.insert(final_url.clone()) {
                        expanded.push(final_url);
                    }
                }
            }
        }
    }

    expanded
}

async fn write_report(path: &str, results: &[TargetResult]) -> Result<()> {
    let mut lines = Vec::new();
    lines.push("HTTP Method Scanner Report".to_string());
    lines.push(format!("Generated at: {}", Utc::now()));
    lines.push(String::new());

    for target in results {
        lines.push(format!("Target: {}", target.target));
        for method in &target.results {
            if let Some(status) = method.status {
                lines.push(format!(
                    "  - {:<7} status: {:<5} success: {:<5} time: {} ms",
                    method.method,
                    status.as_u16(),
                    method.ok,
                    method.duration_ms
                ));
            } else if let Some(ref error) = method.error {
                lines.push(format!(
                    "  - {:<7} error: {} time: {} ms",
                    method.method, error, method.duration_ms
                ));
            }
        }
        lines.push(String::new());
    }

    crate::utils::persistence::atomic_write(std::path::Path::new(path), lines.join("\n").as_bytes())
        .await
        .with_context(|| format!("Failed to write report to {}", path))
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "HTTP Method Scanner".to_string(),
        description: "Enumerates allowed HTTP methods on a target to identify dangerous or misconfigured endpoints.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "http_method_scanner",
    native
);
