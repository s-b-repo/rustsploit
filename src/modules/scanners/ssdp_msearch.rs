use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use anyhow::{Context, Result};
use colored::Colorize;
use regex::Regex;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;

use crate::utils::{cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_port, cfg_prompt_yes_no};
use std::net::SocketAddr;
use std::time::Instant;
use tokio::time::{Duration, timeout as tokio_timeout};

/// SSDP Search Target types
#[derive(Clone, Debug)]
enum SearchTarget {
    RootDevice,
    All,
    Custom(String),
}

impl SearchTarget {
    fn st_header(&self) -> &str {
        match self {
            SearchTarget::RootDevice => "upnp:rootdevice",
            SearchTarget::All => "ssdp:all",
            SearchTarget::Custom(st) => st,
        }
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
        "║   SSDP M-SEARCH Scanner                                      ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Discovers UPnP devices via SSDP protocol                   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;

    display_banner();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let port = cfg_prompt_port("port", "Enter custom port", 1900).await?;
    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Timeout in seconds", 3, 1, 60).await?)
            .context("invalid timeout")?;
    let retries =
        u32::try_from(cfg_prompt_int_range("retries", "Number of retries", 1, 1, 10).await?)
            .context("invalid retries")?;
    let verbose = cfg_prompt_yes_no("verbose", "Verbose output?", false).await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;

    // Determine search targets
    let search_target_choice = cfg_prompt_default(
        "search_target",
        "SSDP Search Target (1=rootdevice, 2=all, 3=custom, 4=both)",
        "1",
    )
    .await?;
    let search_targets = match search_target_choice.as_str() {
        "2" => vec![SearchTarget::All],
        "3" => {
            let custom_st =
                cfg_prompt_default("custom_st", "Enter custom ST", "upnp:rootdevice").await?;
            vec![SearchTarget::Custom(custom_st)]
        }
        "4" => vec![SearchTarget::RootDevice, SearchTarget::All],
        _ => vec![SearchTarget::RootDevice],
    };

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let target = clean_ipv6_brackets(target);
    // Validate + normalize the target ONCE. The normalized form is the
    // authoritative `host:port` / `[ipv6]:port` used for the socket address;
    // the bare `target` stays for HOST headers, findings and file names.
    // The previous code called normalize_target and threw the result away, so
    // the unbracketed `format!("{}:{}", target, port)` below could never parse
    // as a SocketAddr for an IPv6 target.
    let normalized = crate::utils::network::format_host_port(&target, port);

    crate::mprintln!();
    crate::mprintln!(
        "{}",
        format!("[*] Sending SSDP M-SEARCH to {}...", normalized).bold()
    );

    let mut found_any = false;
    let mut results = Vec::new();
    let mut outcome = ModuleOutcome::ok();
    let start_time = Instant::now();

    for (idx, st) in search_targets.iter().enumerate() {
        if ctx.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        if search_targets.len() > 1 {
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Trying ST: {} ({}/{})",
                    st.st_header(),
                    idx + 1,
                    search_targets.len()
                )
                .cyan()
            );
        }

        for attempt in 1..=retries {
            if ctx.is_cancelled() || crate::context::is_cancelled() {
                break;
            }
            ctx.rate_limit(&target).await;
            if retries > 1 {
                crate::mprintln!("  [*] Attempt {}/{}", attempt, retries);
            }

            match send_ssdp_request(
                &target,
                &normalized,
                port,
                st,
                Duration::from_secs(timeout_secs),
                verbose,
            )
            .await
            {
                Ok(Some(response)) => {
                    found_any = true;
                    let result = parse_ssdp_response(&response, &target, port, st.st_header());
                    if let Some(r) = result {
                        outcome.findings.push(Finding {
                            target: normalized.clone(),
                            kind: FindingKind::Banner,
                            message: format!("SSDP/UPnP device discovered: {}", r),
                            data: Some(serde_json::json!({
                                "host": target,
                                "port": port,
                                "search_target": st.st_header(),
                                "result": r,
                            })),
                        });
                        results.push(r);
                    }
                    break; // Success, no need to retry
                }
                Ok(None) => {
                    if verbose {
                        crate::mprintln!("  {} No response received", "[-]".dimmed());
                    }
                }
                Err(e) => {
                    if verbose {
                        crate::meprintln!("  {} Error: {}", "[!]".yellow(), e);
                    }
                }
            }

            // Small delay between retries
            if attempt < retries {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }

    let elapsed = start_time.elapsed();

    // Print statistics
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Statistics ===".bold());
    crate::mprintln!("  Target:           {}", normalized);
    crate::mprintln!("  Search types:     {}", search_targets.len());
    crate::mprintln!("  Retries:          {}", retries);
    crate::mprintln!(
        "  Devices found:    {}",
        if found_any {
            results.len().to_string().green().to_string()
        } else {
            "0".red().to_string()
        }
    );
    crate::mprintln!("  Duration:         {:.2}s", elapsed.as_secs_f64());

    if !found_any {
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            "[-] Target did not respond to any M-SEARCH requests".yellow()
        );
    }

    // Save results if requested
    if save_results && !results.is_empty() {
        let filename = format!(
            "ssdp_scan_{}.txt",
            target.replace([':', '.', '[', ']'], "_")
        );
        let mut content = String::new();
        if let Err(e) = writeln!(content, "SSDP M-SEARCH Scan Results") {
            tracing::debug!("ssdp log format: {e}");
        }
        if let Err(e) = writeln!(content, "Target: {}", normalized) {
            tracing::debug!("ssdp log format: {e}");
        }
        if let Err(e) = writeln!(content, "Duration: {:.2}s", elapsed.as_secs_f64()) {
            tracing::debug!("ssdp log format: {e}");
        }
        if let Err(e) = writeln!(content) {
            tracing::debug!("ssdp log format: {e}");
        }
        for result in &results {
            if let Err(e) = writeln!(content, "{}", result) {
                tracing::debug!("ssdp log format: {e}");
            }
        }
        let path = PathBuf::from(&filename);
        match tokio::task::spawn_blocking(move || {
            crate::utils::persistence::atomic_write_private(&path, content.as_bytes())
        })
        .await
        {
            Ok(Ok(())) => {
                crate::mprintln!("{}", format!("[+] Results saved to '{}'", filename).green());
            }
            Ok(Err(e)) => {
                crate::meprintln!("[!] Failed to write results file {}: {}", filename, e);
            }
            Err(e) => {
                crate::meprintln!("[!] Failed to save results file {}: {}", filename, e);
            }
        }
    }

    Ok(outcome)
}

async fn send_ssdp_request(
    target: &str,
    normalized: &str,
    port: u16,
    st: &SearchTarget,
    timeout: Duration,
    verbose: bool,
) -> Result<Option<String>> {
    let remote_addr: SocketAddr =
        crate::utils::network::resolve_host_port_one(target, port).await?;

    // Bind in the target's address family. `udp_bind(None)` binds the IPv4
    // wildcard (AF_INET), so `connect`/`send` to an IPv6 SSDP target fails with
    // EAFNOSUPPORT.
    let socket = crate::utils::udp_bind(Some(remote_addr.ip()))
        .await
        .context("Failed to bind UDP socket")?;

    socket
        .connect(&remote_addr)
        .await
        .with_context(|| format!("Failed to connect to {}", normalized))?;

    let request = format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: {}\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: {}\r\n\
         ST: {}\r\n\
         USER-AGENT: RustSploit/1.0\r\n\r\n",
        normalized,
        timeout.as_secs().max(1),
        st.st_header()
    );

    if verbose {
        crate::mprintln!("  [*] Sending request:\n{}", request.dimmed());
    }

    socket
        .send(request.as_bytes())
        .await
        .context("Failed to send SSDP request")?;

    let mut buf = vec![0u8; 4096]; // Increased buffer size for larger responses
    match tokio_timeout(timeout, socket.recv(&mut buf)).await {
        Ok(Ok(size)) => {
            let slice = buf.get(..size).unwrap_or(&buf);
            let response = String::from_utf8_lossy(slice).to_string();
            Ok(Some(response))
        }
        Ok(Err(e)) => Err(anyhow::anyhow!("Failed to receive response: {}", e)),
        Err(e) => {
            tracing::debug!("SSDP response timed out: {e}");
            Ok(None)
        }
    }
}

/// Cleans up accidental double or triple brackets like [[::1]] → ::1
fn clean_ipv6_brackets(ip: &str) -> String {
    ip.trim_start_matches('[').trim_end_matches(']').to_string()
}

fn parse_ssdp_response(response: &str, target_ip: &str, port: u16, st: &str) -> Option<String> {
    let regexps = vec![
        ("server", r"(?im)^Server:[ \t]*([^\r\n]*)"),
        ("location", r"(?im)^Location:[ \t]*([^\r\n]*)"),
        ("usn", r"(?im)^USN:[ \t]*([^\r\n]*)"),
        ("st", r"(?im)^ST:[ \t]*([^\r\n]*)"),
        ("nt", r"(?im)^NT:[ \t]*([^\r\n]*)"),
        ("cache-control", r"(?im)^Cache-Control:[ \t]*([^\r\n]*)"),
        ("ext", r"(?im)^EXT:[ \t]*([^\r\n]*)"),
    ];

    let mut results: HashMap<&str, String> = HashMap::new();

    for (key, pattern) in regexps {
        let re = match Regex::new(pattern) {
            Ok(re) => re,
            Err(e) => {
                crate::meprintln!("[!] internal regex error for '{}' header: {}", key, e);
                continue;
            }
        };
        if let Some(caps) = re.captures(response) {
            let value = match caps.get(1) {
                Some(m) => m.as_str().trim().to_string(),
                None => String::new(),
            };
            results.insert(key, value);
        } else {
            results.insert(key, String::new());
        }
    }

    // A genuine SSDP response is `HTTP/1.1 200 OK` on the status line.
    // Accepting any line containing "200" or "HTTP/1.1" previously reported
    // 404/503/captive-portal HTTP speakers as discovered UPnP devices.
    let status_line = match response.lines().next() {
        Some(l) => l,
        None => "",
    };
    let status_ok =
        status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    // Require at least one SSDP-specific header so a generic HTTP responder
    // can't pass the status check alone.
    let has_ssdp_header = ["usn", "st", "nt", "location"]
        .iter()
        .any(|k| results.get(*k).is_some_and(|v| !v.is_empty()));

    let target_display = crate::utils::network::format_host_port(target_ip, port);

    if status_ok && has_ssdp_header {
        let st_value = crate::utils::sanitize::scrub_stored_text(
            results
                .get("st")
                .filter(|v| !v.is_empty())
                .or_else(|| results.get("nt").filter(|v| !v.is_empty()))
                .map(String::as_str)
                .unwrap_or(st),
        );
        let server = crate::utils::sanitize::scrub_stored_text(
            results.get("server").map(String::as_str).unwrap_or(""),
        );
        let location = crate::utils::sanitize::scrub_stored_text(
            results.get("location").map(String::as_str).unwrap_or(""),
        );
        let usn = crate::utils::sanitize::scrub_stored_text(
            results.get("usn").map(String::as_str).unwrap_or(""),
        );

        let result_line = format!(
            "{} | ST: {} | Server: {} | Location: {} | USN: {}",
            target_display, st_value, server, location, usn
        );

        crate::mprintln!("{}", format!("[+] {}", result_line).green());

        // Show additional headers if present
        if let Some(cache) = results.get("cache-control")
            && !cache.is_empty()
        {
            let clean_cache = crate::utils::sanitize::scrub_stored_text(cache);
            crate::mprintln!(
                "  {} Cache-Control: {}",
                "  |".dimmed(),
                clean_cache.dimmed()
            );
        }

        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
            host: target_ip.to_string(),
            port,
            service: format!("ssdp:{}", st_value),
            version: if server.is_empty() {
                None
            } else {
                Some(server.clone())
            },
        });
        Some(result_line)
    } else {
        let clean_status = crate::utils::sanitize::scrub_stored_text(status_line);
        crate::mprintln!(
            "{}",
            format!(
                "[!] {} | Unexpected response: {}",
                target_display, clean_status
            )
            .yellow()
        );
        None
    }
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "SSDP M-SEARCH Scanner".to_string(),
        description:
            "Discovers UPnP devices on a network via SSDP M-SEARCH multicast and unicast probes."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "ssdp_msearch", native);
