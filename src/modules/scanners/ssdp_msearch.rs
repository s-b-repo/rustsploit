use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use anyhow::{Context, Result};
use colored::Colorize;
use regex::Regex;
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;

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
        cfg_prompt_int_range("timeout", "Timeout in seconds", 3, 1, 60).await? as u64;
    let retries = cfg_prompt_int_range("retries", "Number of retries", 1, 1, 10).await? as u32;
    let verbose = cfg_prompt_yes_no("verbose", "Verbose output?", false).await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;

    let target = clean_ipv6_brackets(target);
    // Validate + normalize the target ONCE. The normalized form is the
    // authoritative `host:port` / `[ipv6]:port` used for the socket address;
    // the bare `target` stays for HOST headers, findings and file names.
    // The previous code called normalize_target and threw the result away, so
    // the unbracketed `format!("{}:{}", target, port)` below could never parse
    // as a SocketAddr for an IPv6 target.
    let normalized = normalize_target(&target, port)
        .with_context(|| format!("Failed to normalize target '{}'", target))?;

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

    crate::mprintln!();
    crate::mprintln!(
        "{}",
        format!("[*] Sending SSDP M-SEARCH to {}:{}...", target, port).bold()
    );

    let mut found_any = false;
    let mut results = Vec::new();
    let mut outcome = ModuleOutcome::ok();
    let start_time = Instant::now();

    for (idx, st) in search_targets.iter().enumerate() {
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
    crate::mprintln!("  Target:           {}:{}", target, port);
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
        match File::create(&filename) {
            Ok(mut file) => {
                if let Err(e) = crate::utils::set_secure_permissions(&filename, 0o600) {
                    crate::meprintln!(
                        "[!] Failed to chmod 0o600 on {}: {} — file may be world-readable",
                        filename,
                        e
                    );
                }
                if let Err(e) = writeln!(file, "SSDP M-SEARCH Scan Results") {
                    tracing::debug!("ssdp log write: {e}");
                }
                if let Err(e) = writeln!(file, "Target: {}", normalized) {
                    tracing::debug!("ssdp log write: {e}");
                }
                if let Err(e) = writeln!(file, "Duration: {:.2}s", elapsed.as_secs_f64()) {
                    tracing::debug!("ssdp log write: {e}");
                }
                if let Err(e) = writeln!(file) {
                    tracing::debug!("ssdp log write: {e}");
                }
                for result in &results {
                    if let Err(e) = writeln!(file, "{}", result) {
                        tracing::debug!("ssdp log write: {e}");
                    }
                }
                crate::mprintln!("{}", format!("[+] Results saved to '{}'", filename).green());
            }
            Err(e) => {
                crate::meprintln!("[!] Failed to create results file {}: {}", filename, e);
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
            let response = String::from_utf8_lossy(&buf[..size]).to_string();
            Ok(Some(response))
        }
        Ok(Err(e)) => Err(anyhow::anyhow!("Failed to receive response: {}", e)),
        Err(e) => {
            tracing::debug!("SSDP response timed out: {e}");
            Ok(None)
        }
    }
}

/// Normalize the target: IPv6 -> [ipv6]:port, IPv4 stays as ipv4:port
fn normalize_target(target: &str, port: u16) -> Result<String> {
    let addr = if target.contains(':') && !target.contains(']') {
        // Plain IPv6 without brackets
        format!("[{}]:{}", target, port)
    } else if target.contains('[') {
        // Already bracketed IPv6 (sanitize just in case)
        format!("[{}]:{}", target.trim_matches(&['[', ']'][..]), port)
    } else {
        // IPv4 or hostname
        crate::utils::network::format_host_port(target, port)
    };
    Ok(addr)
}

/// Cleans up accidental double or triple brackets like [[::1]] → ::1
fn clean_ipv6_brackets(ip: &str) -> String {
    ip.trim_start_matches('[').trim_end_matches(']').to_string()
}

fn parse_ssdp_response(response: &str, target_ip: &str, port: u16, st: &str) -> Option<String> {
    let regexps = vec![
        ("server", r"(?i)Server:\s*(.*?)\r\n"),
        ("location", r"(?i)Location:\s*(.*?)\r\n"),
        ("usn", r"(?i)USN:\s*(.*?)\r\n"),
        ("st", r"(?i)ST:\s*(.*?)\r\n"),
        ("nt", r"(?i)NT:\s*(.*?)\r\n"),
        ("cache-control", r"(?i)Cache-Control:\s*(.*?)\r\n"),
        ("ext", r"(?i)EXT:\s*(.*?)\r\n"),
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

    if status_ok && has_ssdp_header {
        let st_value = match results.get("st").or(results.get("nt")) {
            Some(v) if !v.is_empty() => v.clone(),
            _ => st.to_string(),
        };
        let server = match results.get("server") {
            Some(v) => v.clone(),
            None => String::new(),
        };
        let location = match results.get("location") {
            Some(v) => v.clone(),
            None => String::new(),
        };
        let usn = match results.get("usn") {
            Some(v) => v.clone(),
            None => String::new(),
        };

        let result_line = format!(
            "{}:{} | ST: {} | Server: {} | Location: {} | USN: {}",
            target_ip, port, st_value, server, location, usn
        );

        crate::mprintln!("{}", format!("[+] {}", result_line).green());

        // Show additional headers if present
        if let Some(cache) = results.get("cache-control")
            && !cache.is_empty()
        {
            crate::mprintln!("  {} Cache-Control: {}", "  |".dimmed(), cache.dimmed());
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
        crate::mprintln!(
            "{}",
            format!(
                "[!] {}:{} | Unexpected response: {}",
                target_ip, port, status_line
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
