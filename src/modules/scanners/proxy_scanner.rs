//! Open Proxy Scanner
//!
//! Detects open HTTP CONNECT, SOCKS4, SOCKS5, and HTTP transparent proxies.
//! Supports single-target, subnet, and mass scan modes.
//!
//! FOR AUTHORIZED SECURITY TESTING ONLY.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, timeout};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{cfg_prompt_default, cfg_prompt_int_range};

const DEFAULT_PORTS: &str = "8080,3128,1080,8888,9050,80,3129,8118";
const CONNECT_HOST: &str = "httpbin.org";
const CONNECT_IP: [u8; 4] = [54, 147, 74, 89]; // httpbin.org fallback IP

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "Open Proxy Scanner".to_string(),
        description: "Scans for open proxy servers: HTTP CONNECT, SOCKS4, SOCKS5, and HTTP transparent. Identifies proxies that can be used for traffic relay without authentication.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

// ============================================================================
// PROXY DETECTION
// ============================================================================

#[derive(Debug, Clone)]
struct ProxyHit {
    port: u16,
    kind: &'static str,
    detail: String,
}

/// Check for HTTP CONNECT proxy.
async fn check_http_connect(ip: IpAddr, port: u16, dur: Duration) -> Option<ProxyHit> {
    // Already have an `IpAddr` — build the SocketAddr directly. Formatting
    // `"{ip}:{port}"` round-trips through DNS (and produces an unparseable
    // address for an IPv6 literal, which has no brackets).
    let mut stream = crate::utils::network::tcp_connect_addr(SocketAddr::new(ip, port), dur)
        .await
        .ok()?;
    let req = format!(
        "CONNECT {}:80 HTTP/1.1\r\nHost: {}\r\n\r\n",
        CONNECT_HOST, CONNECT_HOST
    );
    timeout(dur, stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 1024];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    if resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200") {
        Some(ProxyHit {
            port,
            kind: "HTTP CONNECT",
            detail: "tunnel established".to_string(),
        })
    } else if resp.starts_with("HTTP/") && resp.contains("407") {
        Some(ProxyHit {
            port,
            kind: "HTTP CONNECT (auth required)",
            detail: "proxy requires authentication".to_string(),
        })
    } else {
        None
    }
}

/// Check for SOCKS5 proxy (no auth).
async fn check_socks5(ip: IpAddr, port: u16, dur: Duration) -> Option<ProxyHit> {
    let mut stream = crate::utils::network::tcp_connect_addr(SocketAddr::new(ip, port), dur)
        .await
        .ok()?;
    // Greeting: version 5, 2 methods (no-auth + user/pass)
    timeout(dur, stream.write_all(&[0x05, 0x02, 0x00, 0x02]))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 2];
    timeout(dur, stream.read_exact(&mut buf)).await.ok()?.ok()?;
    if buf[0] != 0x05 {
        return None;
    }
    match buf[1] {
        0x00 => Some(ProxyHit {
            port,
            kind: "SOCKS5",
            detail: "open, no auth required".to_string(),
        }),
        0x02 => Some(ProxyHit {
            port,
            kind: "SOCKS5 (auth required)",
            detail: "accepts user/pass auth".to_string(),
        }),
        _ => None,
    }
}

/// Check for SOCKS4 proxy.
async fn check_socks4(ip: IpAddr, port: u16, dur: Duration) -> Option<ProxyHit> {
    let mut stream = crate::utils::network::tcp_connect_addr(SocketAddr::new(ip, port), dur)
        .await
        .ok()?;
    // SOCKS4 CONNECT to httpbin.org:80
    let mut pkt = vec![0x04u8, 0x01, 0x00, 0x50]; // version, connect, port 80
    pkt.extend_from_slice(&CONNECT_IP);
    pkt.push(0x00); // null-terminated userid
    timeout(dur, stream.write_all(&pkt)).await.ok()?.ok()?;
    let mut buf = [0u8; 8];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n >= 2 && buf[1] == 0x5A {
        Some(ProxyHit {
            port,
            kind: "SOCKS4",
            detail: "request granted".to_string(),
        })
    } else if n >= 2 && buf[1] == 0x5B {
        Some(ProxyHit {
            port,
            kind: "SOCKS4 (rejected)",
            detail: "request rejected".to_string(),
        })
    } else {
        None
    }
}

/// Check for HTTP transparent/forward proxy.
async fn check_http_forward(ip: IpAddr, port: u16, dur: Duration) -> Option<ProxyHit> {
    let mut stream = crate::utils::network::tcp_connect_addr(SocketAddr::new(ip, port), dur)
        .await
        .ok()?;
    let req = format!(
        "GET http://{}/ip HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        CONNECT_HOST, CONNECT_HOST
    );
    timeout(dur, stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 2048];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    if resp.starts_with("HTTP/") && resp.contains("200") && resp.contains("origin") {
        Some(ProxyHit {
            port,
            kind: "HTTP Forward",
            detail: "transparent proxy (forwards requests)".to_string(),
        })
    } else {
        None
    }
}

/// Probe all proxy types on a single port.
async fn probe_port(ip: IpAddr, port: u16, dur: Duration) -> Vec<ProxyHit> {
    let mut hits = Vec::new();
    // Try SOCKS5 first (fastest detection)
    if let Some(h) = check_socks5(ip, port, dur).await {
        hits.push(h);
        return hits;
    }
    // SOCKS4
    if let Some(h) = check_socks4(ip, port, dur).await {
        hits.push(h);
        return hits;
    }
    // HTTP CONNECT
    if let Some(h) = check_http_connect(ip, port, dur).await {
        hits.push(h);
        return hits;
    }
    // HTTP Forward
    if let Some(h) = check_http_forward(ip, port, dur).await {
        hits.push(h);
        return hits;
    }
    hits
}

// ============================================================================
// MAIN
// ============================================================================

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "+=================================================================+".cyan()
    );
    crate::mprintln!(
        "{}",
        "|              Open Proxy Scanner                                 |".cyan()
    );
    crate::mprintln!(
        "{}",
        "|   HTTP CONNECT | SOCKS4 | SOCKS5 | HTTP Forward                |".cyan()
    );
    crate::mprintln!(
        "{}",
        "+=================================================================+".cyan()
    );
    crate::mprintln!();
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("proxy_scanner requires a single-host target")?;

    // --- Single target ---
    display_banner();

    let mut outcome = ModuleOutcome::ok();

    let ports_input = cfg_prompt_default("ports", "Ports to scan", DEFAULT_PORTS).await?;
    let ports = parse_ports(&ports_input);
    // The `timeout` option is shared across modules and is interpreted in
    // SECONDS everywhere else (http_title_scanner, ssl_scanner, snmp_scanner,
    // redfish_unauth_enum, …). This module used to read it as milliseconds,
    // so a global `setg timeout 10` (= 10s elsewhere) became 10ms here —
    // every TCP probe timed out before it could connect and the scanner
    // reported "no proxy detected" for every host. Read seconds, floor at 1s.
    let timeout_secs =
        cfg_prompt_int_range("timeout", "Timeout per probe (seconds)", 5, 1, 60).await? as u64;
    let dur = Duration::from_secs(timeout_secs);
    let verbose = !crate::utils::is_batch_mode();

    if verbose {
        crate::mprintln!("[*] Target: {}", target.yellow());
        crate::mprintln!("[*] Ports: {:?}", ports);
        crate::mprintln!("[*] Timeout: {}s", timeout_secs);
        crate::mprintln!();
    }

    let ip: IpAddr = resolve_target(target)?;
    let mut found = Vec::new();

    for &port in &ports {
        if ctx.is_cancelled() {
            break;
        }
        if verbose {
            crate::mprintln!("[*] Probing {}:{}...", ip, port);
        }
        ctx.rate_limit(target).await;
        let hits = probe_port(ip, port, dur).await;
        if hits.is_empty() && verbose {
            crate::mprintln!(
                "  {}",
                format!("[-] {}:{} — no proxy detected", ip, port).dimmed()
            );
        }
        for h in &hits {
            // Always print a found proxy, even under mass/batch scan — a live
            // open proxy is exactly the high-value event the operator is here
            // for, so it must never be suppressed alongside the routine
            // "probing/no proxy" noise (which IS gated by `verbose`).
            crate::mprintln!(
                "  {}",
                format!("[+] {}:{} — {} ({})", ip, h.port, h.kind, h.detail)
                    .green()
                    .bold()
            );
            outcome.findings.push(Finding {
                target: ip.to_string(),
                kind: FindingKind::Vulnerable,
                message: format!("Open proxy {}:{} ({}) — {}", ip, h.port, h.kind, h.detail),
                data: Some(serde_json::json!({
                    "host": ip.to_string(),
                    "port": h.port,
                    "kind": h.kind,
                    "detail": h.detail,
                })),
            });
        }
        found.extend(hits);
    }

    if verbose {
        crate::mprintln!();
        if found.is_empty() {
            crate::mprintln!("{}", "[-] No open proxies found.".yellow());
        } else {
            crate::mprintln!(
                "{}",
                format!("[+] {} proxy(ies) found:", found.len())
                    .green()
                    .bold()
            );
            crate::mprintln!();
            crate::mprintln!(
                "  {:<8} {:<25} {}",
                "Port".bold(),
                "Type".bold(),
                "Detail".bold()
            );
            crate::mprintln!("  {}", "-".repeat(60).dimmed());
            for h in &found {
                crate::mprintln!("  {:<8} {:<25} {}", h.port, h.kind.green(), h.detail);
            }
        }
        crate::mprintln!();
    }
    Ok(outcome)
}

fn parse_ports(input: &str) -> Vec<u16> {
    input
        .split(',')
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .collect()
}

fn resolve_target(target: &str) -> Result<IpAddr> {
    target.parse::<IpAddr>().or_else(|e| {
        tracing::debug!("Proxy target parse failed ({e:#}), falling back to DNS");
        use std::net::ToSocketAddrs;
        format!("{}:0", target)
            .to_socket_addrs()
            .with_context(|| format!("Cannot resolve {}", target))?
            .next()
            .map(|sa| sa.ip())
            .ok_or_else(|| anyhow!("No addresses for {}", target))
    })
}

crate::register_native_module!(crate::module::Category::Scanners, "proxy_scanner", native);
