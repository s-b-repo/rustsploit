//! Amplification Scanner Module
//!
//! Scans for servers vulnerable to UDP amplification attacks.
//! Probes DNS (open resolvers), NTP (monlist), SSDP (M-SEARCH),
//! and Memcached (stats) to identify reflectors that could be
//! abused for volumetric DDoS.
//!
//! FOR AUTHORIZED SECURITY TESTING ONLY.

use anyhow::{Context, Result};
use colored::Colorize;
use std::net::{IpAddr, SocketAddr};
use tokio::time::{Duration, timeout};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{cfg_prompt_default, cfg_prompt_yes_no};

// ============================================================================
// MODULE INFO
// ============================================================================

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "Amplification Scanner".to_string(),
        description: "Scans for UDP amplification vulnerabilities (DNS open resolver, NTP monlist, SSDP M-SEARCH, Memcached stats). Identifies reflectors that could be abused for volumetric DDoS attacks.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://www.us-cert.gov/ncas/alerts/TA14-017A".to_string(),
            "https://www.cloudflare.com/learning/ddos/udp-amplification-attack/".to_string(),
        ],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Excellent,
        default_port: None,
    }
}

// ============================================================================
// PROTOCOL PROBES
// ============================================================================

/// DNS ANY query for "google.com" — open resolvers respond with large records.
/// Amplification factor: ~28-54x (ANY queries on popular domains).
fn dns_probe(txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(33);
    // Transaction ID — random per probe and VERIFIED in the response; a
    // fixed ID with no check accepts any spoofed/previous datagram as proof.
    pkt.extend_from_slice(&txid.to_be_bytes());
    // Flags: standard query, recursion desired
    pkt.extend_from_slice(&[0x01, 0x00]);
    // Questions: 1, Answers: 0, Authority: 0, Additional: 0
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    // QNAME: google.com
    pkt.push(6);
    pkt.extend_from_slice(b"google");
    pkt.push(3);
    pkt.extend_from_slice(b"com");
    pkt.push(0); // root label
    // QTYPE: ANY (0x00FF), QCLASS: IN (0x0001)
    pkt.extend_from_slice(&[0x00, 0xFF, 0x00, 0x01]);
    pkt
}

/// NTP MON_GETLIST_1 — vulnerable servers return a list of monitored clients.
/// Amplification factor: ~556x.
const NTP_MONLIST_PROBE: [u8; 8] = [0x17, 0x00, 0x03, 0x2A, 0x00, 0x00, 0x00, 0x00];

/// SSDP M-SEARCH — UPnP devices respond with service descriptions.
/// Amplification factor: ~30x.
const SSDP_MSEARCH_PROBE: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\
ST: ssdp:all\r\n\
\r\n";

/// Memcached UDP stats — exposed servers return megabytes of cache statistics.
/// Amplification factor: ~51,000x.
fn memcached_probe(req_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(15);
    // UDP binary header (request ID, sequence 0, total datagrams 1, reserved 0)
    pkt.extend_from_slice(&req_id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);
    // "stats\r\n"
    pkt.extend_from_slice(b"stats\r\n");
    pkt
}

/// Compute amplification ratio without raw `as f64` casts.
fn calc_amplification(resp_bytes: usize, probe_bytes: usize) -> f64 {
    let r = u32::try_from(resp_bytes).unwrap_or(u32::MAX);
    let p = u32::try_from(probe_bytes.max(1)).unwrap_or(u32::MAX);
    f64::from(r) / f64::from(p)
}

// ============================================================================
// PROTOCOL DETECTION
// ============================================================================

#[derive(Debug, Clone)]
struct ProbeResult {
    protocol: &'static str,
    port: u16,
    response_size: usize,
    amplification: f64,
    detail: String,
}

/// Check if a DNS response indicates an open resolver.
fn check_dns(buf: &[u8], n: usize, probe_len: usize, expected_txid: u16) -> Option<ProbeResult> {
    if n < 12 || buf.len() < 12 {
        return None;
    }
    let response_txid = u16::from_be_bytes([*buf.first()?, *buf.get(1)?]);
    if response_txid != expected_txid {
        tracing::debug!(
            "DNS reply TXID {:#06x} != probe {:#06x} — not proof",
            response_txid,
            expected_txid
        );
        return None;
    }
    // Byte 2: QR(1) Opcode(4) AA(1) TC(1) RD(1); byte 3: RA(1) Z(3) RCODE(4).
    let b2 = *buf.get(2)?;
    let b3 = *buf.get(3)?;
    let qr = (b2 >> 7) & 1;
    // Recursion Available — authoritative-only nameservers answer our query
    // (QR=1) but never offer recursion, so they are NOT usable amplification
    // resolvers even though they reply.
    let ra = (b3 >> 7) & 1;
    let rcode = b3 & 0x0F;
    if qr != 1 {
        return None;
    }
    let answer_count = u16::from_be_bytes([*buf.get(6)?, *buf.get(7)?]);
    let rcode_str = match rcode {
        0 => "NOERROR",
        2 => "SERVFAIL",
        5 => "REFUSED",
        _ => "OTHER",
    };
    if rcode == 5 {
        return None; // REFUSED = not open
    }
    // Only flag a resolver when it (a) advertises recursion AND (b) actually
    // answered the query for a third-party domain with records. A SERVFAIL or
    // an empty answer section means the server did not perform recursion for
    // us — typical of authoritative-only servers — and is not an amplifier.
    if ra != 1 {
        tracing::debug!("DNS reply with RA=0 (authoritative-only) — not an open resolver");
        return None;
    }
    if rcode != 0 || answer_count == 0 {
        tracing::debug!(
            "DNS reply rcode={} answers={} — no recursion performed, not an open resolver",
            rcode_str,
            answer_count
        );
        return None;
    }
    Some(ProbeResult {
        protocol: "DNS",
        port: 53,
        response_size: n,
        amplification: calc_amplification(n, probe_len),
        detail: format!("rcode={}, answers={}", rcode_str, answer_count),
    })
}

/// Check if an NTP response indicates monlist support.
fn check_ntp(buf: &[u8], n: usize) -> Option<ProbeResult> {
    if n < 8 {
        return None;
    }
    // NTP mode 6/7 response: response bit (0x80) set and mode == 7 or 6
    let b0 = *buf.first()?;
    let is_response = (b0 & 0x80) != 0;
    let mode = b0 & 0x07;
    if !is_response || (mode != 7 && mode != 6) {
        return None;
    }
    Some(ProbeResult {
        protocol: "NTP",
        port: 123,
        response_size: n,
        amplification: calc_amplification(n, NTP_MONLIST_PROBE.len()),
        detail: format!("monlist response ({} bytes)", n),
    })
}

/// Check if an SSDP response indicates a UPnP device.
fn check_ssdp(buf: &[u8], n: usize) -> Option<ProbeResult> {
    if n < 10 {
        return None;
    }
    let slice = buf.get(..n)?;
    let response = String::from_utf8_lossy(slice);
    if !response.contains("HTTP/1.1") && !response.contains("NOTIFY") {
        return None;
    }
    let server = match response
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("server:"))
    {
        Some(line) => match line.split_once(':') {
            Some((_, v)) => crate::utils::sanitize::scrub_stored_text(v.trim()),
            None => String::new(),
        },
        None => String::new(),
    };
    Some(ProbeResult {
        protocol: "SSDP",
        port: 1900,
        response_size: n,
        amplification: calc_amplification(n, SSDP_MSEARCH_PROBE.len()),
        detail: if server.is_empty() {
            "UPnP device".to_string()
        } else {
            format!("UPnP: {}", server)
        },
    })
}

/// Check if a Memcached response indicates an exposed instance.
fn check_memcached(
    buf: &[u8],
    n: usize,
    probe_len: usize,
    expected_req_id: u16,
) -> Option<ProbeResult> {
    if n < 8 || buf.len() < 8 {
        return None;
    }
    let resp_req_id = u16::from_be_bytes([*buf.first()?, *buf.get(1)?]);
    if resp_req_id != expected_req_id {
        tracing::debug!(
            "Memcached reply req_id {:#06x} != probe {:#06x}",
            resp_req_id,
            expected_req_id
        );
        return None;
    }
    let slice = buf.get(8..n)?;
    let response = String::from_utf8_lossy(slice);
    let stat_count = response.matches("STAT ").count();
    if stat_count == 0 {
        return None;
    }
    Some(ProbeResult {
        protocol: "Memcached",
        port: 11211,
        response_size: n,
        amplification: calc_amplification(n, probe_len),
        detail: format!("{} stats returned", stat_count),
    })
}

// ============================================================================
// PROBE ENGINE
// ============================================================================

/// Minimum amplification factor counted as a usable reflector, per protocol.
/// A single small datagram (e.g. a 60-byte DNS reply to a 33-byte probe)
/// is a responding server, not an amplifier.
fn meets_threshold(protocol: &str, amplification: f64) -> bool {
    let min = match protocol {
        "DNS" => 2.0,
        "NTP" => 5.0,
        "SSDP" => 2.0,
        "Memcached" => 10.0,
        _ => 2.0,
    };
    amplification.is_finite() && amplification >= min
}

/// Probe a single IP for all selected amplification protocols.
async fn probe_host(
    ctx: &ModuleCtx,
    ip: IpAddr,
    protocols: &ProbeConfig,
    timeout_ms: u64,
) -> Vec<ProbeResult> {
    let mut results = Vec::new();
    let dur = Duration::from_millis(timeout_ms);

    if protocols.dns && !ctx.is_cancelled() {
        // Two independent TXID-verified samples: a single truncated/unsolicited
        // datagram must not decide the verdict.
        let mut dns_ok: Option<ProbeResult> = None;
        let mut samples_ok = 0usize;
        for _ in 0..2 {
            if ctx.is_cancelled() {
                break;
            }
            let txid: u16 = rand::random::<u16>();
            let probe = dns_probe(txid);
            let probe_len = probe.len();
            if let Some(r) = probe_single(ip, 53, &probe, dur, move |buf, n, _| {
                check_dns(buf, n, probe_len, txid)
            })
            .await
            {
                samples_ok += 1;
                dns_ok = Some(r);
            }
        }
        if samples_ok >= 2
            && let Some(r) = dns_ok
            && meets_threshold(r.protocol, r.amplification)
        {
            results.push(r);
        } else if samples_ok == 1 {
            tracing::debug!(
                "DNS probe to {}: only 1/2 TXID samples verified — not counted",
                ip
            );
        }
    }
    if protocols.ntp
        && !ctx.is_cancelled()
        && let Some(r) = probe_single(ip, 123, &NTP_MONLIST_PROBE, dur, |buf, n, _| {
            check_ntp(buf, n)
        })
        .await
        && meets_threshold(r.protocol, r.amplification)
    {
        results.push(r);
    }
    if protocols.ssdp
        && !ctx.is_cancelled()
        && let Some(r) = probe_single(ip, 1900, SSDP_MSEARCH_PROBE, dur, |buf, n, _| {
            check_ssdp(buf, n)
        })
        .await
        && meets_threshold(r.protocol, r.amplification)
    {
        results.push(r);
    }
    if protocols.memcached && !ctx.is_cancelled() {
        let req_id: u16 = rand::random::<u16>();
        let probe = memcached_probe(req_id);
        let probe_len = probe.len();
        if let Some(r) = probe_single(ip, 11211, &probe, dur, move |buf, n, _| {
            check_memcached(buf, n, probe_len, req_id)
        })
        .await
            && meets_threshold(r.protocol, r.amplification)
        {
            results.push(r);
        }
    }

    results
}

/// Send a single UDP probe and check the response.
async fn probe_single(
    ip: IpAddr,
    port: u16,
    payload: &[u8],
    dur: Duration,
    check: impl Fn(&[u8], usize, usize) -> Option<ProbeResult>,
) -> Option<ProbeResult> {
    // Bind in the target's address family. `udp_bind(None)` binds the IPv4
    // wildcard (AF_INET), so `send_to`/`connect` to an IPv6 reflector fails
    // with EAFNOSUPPORT.
    let sock = match crate::utils::udp_bind(Some(ip)).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("UDP bind failed for {}:{} probe: {}", ip, port, e);
            return None;
        }
    };
    let addr = SocketAddr::new(ip, port);
    // Connect the probe socket: `recv_from` on an unconnected socket accepts a
    // datagram from any source (a false amplification "hit"), and on Linux the
    // asynchronous ICMP port-unreachable error is only delivered to a connected
    // socket — so an unconnected probe always waits out the full timeout and
    // misreports a closed port as filtered.
    if let Err(e) = sock.connect(addr).await {
        tracing::warn!("UDP probe connect to {} failed: {}", addr, e);
        return None;
    }
    if let Err(e) = sock.send(payload).await {
        tracing::warn!("UDP probe send to {} failed: {}", addr, e);
        return None;
    }

    // Collect every datagram arriving within the window (amplification
    // services like memcached stats span many datagrams): the FIRST packet
    // carries the protocol evidence, the total bytes carry the factor.
    let Some(deadline) = std::time::Instant::now().checked_add(dur) else {
        return None;
    };
    let mut first_buf = [0u8; 4096];
    let mut first_n = 0usize;
    let mut total: usize = 0;
    let mut datagrams = 0usize;
    loop {
        let remaining = match deadline.checked_duration_since(std::time::Instant::now()) {
            Some(r) if !r.is_zero() => r,
            _ => break,
        };
        let mut buf = [0u8; 4096];
        match timeout(remaining, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                if n == 0 {
                    break;
                }
                datagrams += 1;
                total = total.saturating_add(n);
                if datagrams == 1 {
                    let copy_len = n.min(first_buf.len());
                    if let (Some(dst), Some(src)) =
                        (first_buf.get_mut(..copy_len), buf.get(..copy_len))
                    {
                        dst.copy_from_slice(src);
                    }
                    first_n = copy_len;
                }
                if total >= 1024 * 1024 || datagrams >= 64 {
                    break;
                }
            }
            Ok(Err(e)) => {
                tracing::debug!("probe recv error from {}:{}: {}", ip, port, e);
                break;
            }
            Err(elapsed) => {
                tracing::debug!(
                    "probe window elapsed ({elapsed}) with {} datagram(s) collected",
                    datagrams
                );
                break;
            }
        }
    }
    if first_n == 0 {
        tracing::debug!("probe to {}:{} produced no datagrams", ip, port);
        return None;
    }
    let mut result = check(&first_buf, first_n, payload.len())?;
    result.response_size = total;
    result.amplification = calc_amplification(total, payload.len());
    Some(result)
}

// ============================================================================
// CONFIGURATION
// ============================================================================

#[derive(Clone)]
struct ProbeConfig {
    dns: bool,
    ntp: bool,
    ssdp: bool,
    memcached: bool,
}

impl ProbeConfig {
    fn all() -> Self {
        Self {
            dns: true,
            ntp: true,
            ssdp: true,
            memcached: true,
        }
    }

    fn enabled_names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.dns {
            v.push("DNS");
        }
        if self.ntp {
            v.push("NTP");
        }
        if self.ssdp {
            v.push("SSDP");
        }
        if self.memcached {
            v.push("Memcached");
        }
        v
    }
}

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
        "|         UDP Amplification Vulnerability Scanner                 |".cyan()
    );
    crate::mprintln!(
        "{}",
        "|   DNS (53) | NTP (123) | SSDP (1900) | Memcached (11211)       |".cyan()
    );
    crate::mprintln!(
        "{}",
        "+=================================================================+".cyan()
    );
    crate::mprintln!();
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("reflect_scanner requires a single-host target")?;

    // --- Single/multi-target mode ---
    let batch = crate::utils::is_batch_mode();
    display_banner();

    let mut outcome = ModuleOutcome::ok();

    let protos_input = cfg_prompt_default(
        "protocols",
        "Protocols to scan (dns,ntp,ssdp,memcached,all)",
        "all",
    )
    .await?;
    let protocols = parse_protocols(&protos_input);

    let timeout_ms: u64 = match cfg_prompt_default("timeout", "Probe timeout (ms)", "3000")
        .await?
        .trim()
        .parse::<u64>()
    {
        Ok(v) => v.clamp(100, 60_000),
        Err(e) => {
            crate::meprintln!("[!] Invalid probe timeout ({}); falling back to 3000ms", e);
            3000
        }
    };

    let verbose = if batch {
        false
    } else {
        cfg_prompt_yes_no("verbose", "Verbose output?", false).await?
    };

    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    if !batch {
        crate::mprintln!(
            "[*] Protocols: {}",
            protocols.enabled_names().join(", ").cyan()
        );
        crate::mprintln!("[*] Target: {}", target.yellow());
        crate::mprintln!("[*] Timeout: {}ms", timeout_ms);
        crate::mprintln!();
    }

    // Resolve target IP (handles IPv4, bare/bracketed IPv6, and DNS hostnames with timeout)
    let trimmed_target = target.trim().trim_start_matches('[').trim_end_matches(']');
    let ip: IpAddr = match trimmed_target.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(e) => {
            tracing::debug!("parse IP failed: {e}");
            timeout(
                Duration::from_secs(5),
                crate::utils::network::resolve_host_port_one(trimmed_target, 0),
            )
            .await
            .with_context(|| format!("DNS lookup timed out for target: {}", target))?
            .with_context(|| format!("Cannot resolve target {}", target))?
            .ip()
        }
    };
    let ip_str = ip.to_string();

    if !batch {
        crate::mprintln!("[*] Scanning {}...", ip_str);
        crate::mprintln!();
    }

    ctx.rate_limit(target).await;
    let results = probe_host(ctx, ip, &protocols, timeout_ms).await;

    for r in &results {
        let host_port = crate::utils::network::format_host_port(&ip_str, r.port);
        outcome.findings.push(Finding {
            target: ip_str.clone(),
            kind: FindingKind::Vulnerable,
            message: format!(
                "{} amplification on {} — {:.1}x ({} bytes, {})",
                r.protocol, host_port, r.amplification, r.response_size, r.detail
            ),
            data: Some(serde_json::json!({
                "host": ip_str,
                "port": r.port,
                "protocol": r.protocol,
                "amplification": r.amplification,
                "response_size": r.response_size,
                "detail": r.detail,
            })),
        });
    }

    if results.is_empty() {
        if !batch {
            crate::mprintln!("{}", "[-] No amplification vulnerabilities found.".yellow());
        }
    } else if batch {
        for r in &results {
            let host_port = crate::utils::network::format_host_port(&ip_str, r.port);
            crate::mprintln!(
                "{}",
                format!(
                    "[+] {} {} — {:.1}x amplification ({} bytes, {})",
                    host_port, r.protocol, r.amplification, r.response_size, r.detail
                )
                .green()
                .bold()
            );
        }
    } else {
        crate::mprintln!(
            "{}",
            format!(
                "[+] Found {} amplification vulnerability(ies):",
                results.len()
            )
            .green()
            .bold()
        );
        crate::mprintln!();

        crate::mprintln!(
            "  {:<12} {:<8} {:<12} {:<14} {}",
            "Protocol".bold(),
            "Port".bold(),
            "Resp Size".bold(),
            "Amplification".bold(),
            "Details".bold()
        );
        crate::mprintln!("  {}", "-".repeat(70).dimmed());

        for r in &results {
            let amp_color = if r.amplification > 100.0 {
                format!("{:.1}x", r.amplification).red().bold().to_string()
            } else if r.amplification > 10.0 {
                format!("{:.1}x", r.amplification).yellow().to_string()
            } else {
                format!("{:.1}x", r.amplification).to_string()
            };

            crate::mprintln!(
                "  {:<12} {:<8} {:<12} {:<14} {}",
                r.protocol.green(),
                r.port,
                format!("{} B", r.response_size),
                amp_color,
                r.detail
            );

            if verbose {
                crate::mprintln!(
                    "    {} Probe: {} bytes -> Response: {} bytes",
                    "->".dimmed(),
                    probe_size(r.protocol),
                    r.response_size
                );
            }
        }
        crate::mprintln!();

        // Risk summary
        let max_amp = results
            .iter()
            .map(|r| r.amplification)
            .fold(0.0_f64, f64::max);
        let risk = if max_amp > 500.0 {
            "CRITICAL".red().bold()
        } else if max_amp > 50.0 {
            "HIGH".red()
        } else if max_amp > 10.0 {
            "MEDIUM".yellow()
        } else {
            "LOW".green()
        };
        crate::mprintln!(
            "[*] Risk level: {} (max amplification: {:.1}x)",
            risk,
            max_amp
        );

        // Recommendations
        crate::mprintln!();
        crate::mprintln!("{}", "[*] Recommendations:".cyan().bold());
        for r in &results {
            match r.protocol {
                "DNS" => crate::mprintln!(
                    "  - DNS: Restrict recursion to authorized clients (allow-recursion ACL)"
                ),
                "NTP" => {
                    crate::mprintln!("  - NTP: Disable monlist (restrict noquery in ntp.conf)")
                }
                "SSDP" => {
                    crate::mprintln!("  - SSDP: Disable UPnP or block port 1900 at the firewall")
                }
                "Memcached" => crate::mprintln!(
                    "  - Memcached: Disable UDP listener (-U 0) or bind to localhost only"
                ),
                _ => {}
            }
        }
    }

    if !batch {
        crate::mprintln!();
    }
    Ok(outcome)
}

// ============================================================================
// HELPERS
// ============================================================================

fn parse_protocols(input: &str) -> ProbeConfig {
    let lower = input.to_lowercase();
    if lower.contains("all") {
        return ProbeConfig::all();
    }
    ProbeConfig {
        dns: lower.contains("dns"),
        ntp: lower.contains("ntp"),
        ssdp: lower.contains("ssdp"),
        memcached: lower.contains("memcache"),
    }
}

fn probe_size(protocol: &str) -> usize {
    match protocol {
        "DNS" => 33,
        "NTP" => 8,
        "SSDP" => SSDP_MSEARCH_PROBE.len(),
        "Memcached" => 15,
        _ => 0,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "reflect_scanner", native);

#[cfg(test)]
mod tests {
    use super::{check_dns, meets_threshold};

    fn dns_response(txid: u16) -> Vec<u8> {
        // QR=1 RD=1 RA=1, NOERROR, 1 answer; padded to a plausible size.
        let mut v = vec![0u8; 64];
        if let Some(head) = v.get_mut(0..2) {
            head.copy_from_slice(&txid.to_be_bytes());
        }
        if let Some(b) = v.get_mut(2) {
            *b = 0x81;
        }
        if let Some(b) = v.get_mut(3) {
            *b = 0x80;
        }
        if let Some(b) = v.get_mut(6) {
            *b = 0;
        }
        if let Some(b) = v.get_mut(7) {
            *b = 1;
        }
        v
    }

    #[test]
    fn dns_txid_is_verified() {
        let resp = dns_response(0x1234);
        assert!(check_dns(&resp, resp.len(), 33, 0x1234).is_some()); // audit-allow: test
        assert!(check_dns(&resp, resp.len(), 33, 0x9999).is_none()); // audit-allow: test
    }

    #[test]
    fn amplification_thresholds() {
        assert!(meets_threshold("DNS", 15.0)); // audit-allow: test
        assert!(!meets_threshold("DNS", 1.8)); // audit-allow: test
        assert!(!meets_threshold("NTP", 4.0)); // audit-allow: test
        assert!(meets_threshold("Memcached", 500.0)); // audit-allow: test
        assert!(!meets_threshold("Memcached", 5.0)); // audit-allow: test
    }
}
