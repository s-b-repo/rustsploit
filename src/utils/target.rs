// src/utils/target.rs
//
// Target normalization, IPv6/hostname validation, and IP extraction.

use std::net::{Ipv6Addr, ToSocketAddrs};

use anyhow::{Context, Result, anyhow};
use colored::*;
use once_cell::sync::Lazy;
use regex::Regex;
use url::Url;

use super::prompt::{prompt_default, prompt_port, prompt_yes_no};
use super::sanitize::MAX_TARGET_LENGTH;

// ============================================================
// TARGET NORMALIZATION
// ============================================================

/// Comprehensive target normalization function.
///
/// Supports IPv4, IPv6, hostnames, URLs, and CIDR notation.
/// Returns normalized format with proper IPv6 bracketing.
pub fn normalize_target(raw: &str) -> Result<String> {
    let trimmed = raw.trim();

    if trimmed.is_empty() {
        return Err(anyhow!("Target cannot be empty"));
    }
    if trimmed.len() > MAX_TARGET_LENGTH {
        return Err(anyhow!(
            "Target too long (max {} characters, got {})",
            MAX_TARGET_LENGTH,
            trimmed.len()
        ));
    }

    // Comma-separated multi-target: normalize each individually
    if trimmed.contains(',') {
        // Cap the number of comma-separated entries to avoid huge Vec
        // allocations from malformed/malicious input.
        const MAX_TARGETS: usize = 4096;
        let parts: Vec<&str> = trimmed
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .take(MAX_TARGETS + 1)
            .collect();
        if parts.is_empty() {
            return Err(anyhow!("No valid targets in comma-separated list"));
        }
        if parts.len() > MAX_TARGETS {
            return Err(anyhow!(
                "Too many comma-separated targets (max {})",
                MAX_TARGETS
            ));
        }
        if parts.len() == 1 {
            return normalize_target(parts[0]);
        }
        let mut normalized = Vec::with_capacity(parts.len());
        for part in parts {
            normalized.push(normalize_target(part)?);
        }
        return Ok(normalized.join(", "));
    }

    // Path-traversal guard. URL schemes contain a legitimate `//`, so strip a
    // leading `http(s)://` before testing. The `..` check still catches
    // `../etc/passwd`-style traversal in the host or path component.
    {
        let probe = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        if probe.contains("..") || probe.contains("//") {
            return Err(anyhow!(
                "Invalid target format: contains path traversal characters"
            ));
        }
    }

    // Try to parse as URL first
    match Url::parse(trimmed) {
        Ok(url) => match url.host_str() {
            Some(host) => {
                let port = url.port().unwrap_or(0);
                let normalized = if port > 0 {
                    format!("{}:{}", host, port)
                } else {
                    host.to_string()
                };
                return normalize_target(&normalized);
            }
            None => {}
        },
        // Not a URL — fall through to the IP/CIDR/hostname branches below.
        Err(e) => tracing::debug!("target is not a URL form: {e}"),
    }

    // Basic sanitization
    let sanitized: String = trimmed
        .chars()
        .filter(|c| !c.is_control() || *c == ' ' || *c == '\t')
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    if sanitized.is_empty() {
        return Err(anyhow!("Target contains only invalid characters"));
    }

    // A Bluetooth device address (`AA:BB:CC:DD:EE:FF`) is a legitimate
    // target: the radio modules address a peer by MAC (`set target
    // AA:BB:CC:DD:EE:FF`, `run -t AA:BB:CC:DD:EE:FF`, see
    // docs/Bluetooth-Framework.md). It carries five colons, so the IPv6
    // heuristic further down claimed it and rejected it with "Invalid IPv6
    // address format" — the documented per-run Bluetooth targeting was
    // unreachable and `setg target_mac` was the only working path.
    if super::mac::is_mac_addr(&sanitized) {
        return Ok(sanitized.to_string());
    }

    // CIDR notation
    if sanitized.contains('/') {
        let parts: Vec<&str> = sanitized.split('/').collect();
        if parts.len() != 2 {
            return Err(anyhow!("Invalid CIDR format: expected 'network/prefix'"));
        }
        let network = parts[0].trim();
        let prefix_str = parts[1].trim();
        let prefix: u8 = prefix_str.parse().map_err(|e| {
            anyhow!(
                "Invalid CIDR prefix: '{}' (must be 0-128 for IPv6, 0-32 for IPv4): {e}",
                prefix_str
            )
        })?;
        let normalized_network = normalize_target(network)?;
        // `normalize_target` bracket-wraps bare IPv6 literals ("2001:db8::" ->
        // "[2001:db8::]") because that is the correct form for a host:port
        // target. A CIDR must keep the address UNBRACKETED: `ipnetwork`
        // rejects "[2001:db8::]/64", so leaving the brackets in place made
        // every IPv6 subnet scan fail with "Invalid CIDR".
        let normalized_network = match normalized_network
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            Some(bare) => bare.to_string(),
            None => normalized_network,
        };
        let is_ipv6 = normalized_network.matches(':').count() >= 2;
        if is_ipv6 {
            if prefix > 128 {
                return Err(anyhow!("Invalid IPv6 CIDR prefix: {} (max 128)", prefix));
            }
        } else if prefix > 32 {
            return Err(anyhow!("Invalid IPv4 CIDR prefix: {} (max 32)", prefix));
        }
        return Ok(format!("{}/{}", normalized_network, prefix));
    }

    // IPv6 with brackets
    if sanitized.starts_with('[') {
        if let Some(bracket_end) = sanitized.find(']') {
            let ipv6_part = &sanitized[1..bracket_end];
            let after_bracket = &sanitized[bracket_end + 1..];
            if !is_valid_ipv6(ipv6_part) {
                return Err(anyhow!("Invalid IPv6 address: '{}'", ipv6_part));
            }
            if let Some(port_part) = after_bracket.strip_prefix(':') {
                let port_str = port_part.trim();
                if port_str.is_empty() {
                    return Err(anyhow!("Invalid port format: missing port number"));
                }
                let port: u16 = port_str
                    .parse()
                    .map_err(|e| anyhow!("Invalid port number: '{}': {e}", port_str))?;
                if port == 0 {
                    return Err(anyhow!("Port cannot be 0"));
                }
                return Ok(format!("[{}]:{}", ipv6_part, port));
            } else if !after_bracket.is_empty() {
                return Err(anyhow!(
                    "Invalid format after IPv6 address: '{}'",
                    after_bracket
                ));
            }
            return Ok(format!("[{}]", ipv6_part));
        } else {
            return Err(anyhow!("Invalid IPv6 format: missing closing bracket"));
        }
    }

    // IPv6 detection (multiple colons). Also recognise IPv4-mapped IPv6
    // (`::ffff:192.0.2.1`) by attempting an Ipv6Addr parse — those contain
    // dots and would otherwise fall through to the IPv4/host-with-port path
    // and be misparsed (last-colon split treats `1` as a port).
    let colon_count = sanitized.matches(':').count();
    let has_dots = sanitized.contains('.');
    let parses_as_ipv6 = sanitized.parse::<Ipv6Addr>().is_ok();
    let is_likely_ipv6 = parses_as_ipv6 || (colon_count >= 2 && !has_dots);

    if is_likely_ipv6 {
        // If the full string is valid IPv6, prefer the full-address
        // interpretation and skip port-splitting to avoid ambiguity
        // (e.g. "::1" should not treat "1" as a port).
        if parses_as_ipv6 {
            return Ok(format!("[{}]", sanitized));
        }
        if let Some(last_colon_pos) = sanitized.rfind(':') {
            let before_colon = &sanitized[..last_colon_pos];
            let after_colon = &sanitized[last_colon_pos + 1..];
            if after_colon.chars().all(|c| c.is_ascii_digit()) && !after_colon.is_empty() {
                let port: u16 = after_colon
                    .parse()
                    .map_err(|e| anyhow!("Invalid port number: '{}': {e}", after_colon))?;
                if port == 0 {
                    return Err(anyhow!("Port cannot be 0"));
                }
                if !is_valid_ipv6(before_colon) {
                    return Err(anyhow!("Invalid IPv6 address: '{}'", before_colon));
                }
                return Ok(format!("[{}]:{}", before_colon, port));
            }
        }
        if !is_valid_ipv6(&sanitized) {
            return Err(anyhow!("Invalid IPv6 address format: '{}'", sanitized));
        }
        return Ok(format!("[{}]", sanitized));
    }

    // IPv4 or hostname with port
    if sanitized.contains(':')
        && let Some(colon_pos) = sanitized.rfind(':')
    {
        let host_part = &sanitized[..colon_pos];
        let port_str = &sanitized[colon_pos + 1..];
        if port_str.is_empty() {
            return Err(anyhow!("Invalid port format: missing port number"));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|e| anyhow!("Invalid port number: '{}': {e}", port_str))?;
        if port == 0 {
            return Err(anyhow!("Port cannot be 0"));
        }
        if host_part.is_empty() {
            return Err(anyhow!("Invalid target: empty hostname/IP"));
        }
        if !is_valid_hostname_or_ipv4(host_part) {
            return Err(anyhow!("Invalid hostname or IPv4 address: '{}'", host_part));
        }
        return Ok(format!("{}:{}", host_part, port));
    }

    // No port
    if sanitized.contains(' ') {
        return Err(anyhow!(
            "Invalid target format: contains spaces (did you mean to include a port?)"
        ));
    }
    if !is_valid_hostname_or_ipv4(&sanitized) {
        return Err(anyhow!(
            "Invalid hostname or IPv4 address format: '{}'",
            sanitized
        ));
    }
    Ok(sanitized.to_string())
}

// ============================================================
// IPv6 / HOSTNAME VALIDATION
// ============================================================

/// Validate IPv6 address format using the standard library parser.
/// `Ipv6Addr::from_str` correctly rejects malformed input like `:::::::::`
/// that the previous regex+heuristic check accepted.
fn is_valid_ipv6(addr: &str) -> bool {
    addr.parse::<Ipv6Addr>().is_ok()
}

/// Validate hostname or IPv4 address format.
fn is_valid_hostname_or_ipv4(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    static HOST_RE: Lazy<Result<Regex, regex::Error>> =
        Lazy::new(|| Regex::new(r"^[a-zA-Z0-9.\-_]+$"));
    let re = match &*HOST_RE {
        Ok(re) => re,
        Err(e) => {
            tracing::error!("HOST_RE failed to compile: {e}");
            return false;
        }
    };
    if !re.is_match(host) {
        return false;
    }
    if host.contains('.') {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() == 4 {
            let is_ipv4 = parts.iter().all(|part| part.parse::<u8>().is_ok());
            if is_ipv4 {
                return true;
            }
        }
    }
    if host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    if host.starts_with('-') || host.ends_with('-') {
        return false;
    }
    if host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.len() > 63 {
            return false;
        }
    }
    true
}

// ============================================================
// DOMAIN TARGETING
// ============================================================

/// Resolve a domain name to its first IP address.
fn resolve_domain(domain: &str) -> Result<String> {
    let lookup = format!("{}:0", domain);
    let mut addrs = lookup
        .to_socket_addrs()
        .with_context(|| format!("Failed to resolve domain '{}'", domain))?;
    match addrs.next() {
        Some(addr) => Ok(addr.ip().to_string()),
        None => Err(anyhow!("Domain '{}' resolved to no addresses", domain)),
    }
}

/// Hard ceiling on how many addresses one hostname may fan out to.
///
/// The scheduler fans out per resolved IP, so a single lookup that returns
/// thousands of records (a hostile/typo'd wildcard record, or a deliberate
/// DNS-amplification target) would turn one operator target into an unbounded
/// number of concurrent module runs. Sixteen is already far beyond any real
/// multi-record site; extra records are reported, never silently dropped.
const MAX_RESOLVED_IPS: usize = 16;

/// Keep the first `limit` addresses and report how many more existed.
/// Returns `(kept, dropped)` so the caller can surface the truncation instead
/// of losing records silently.
fn take_bounded(addrs: impl Iterator<Item = String>, limit: usize) -> (Vec<String>, usize) {
    let mut kept: Vec<String> = Vec::new();
    let mut dropped = 0usize;
    for addr in addrs {
        if kept.len() < limit {
            kept.push(addr);
        } else {
            dropped += 1;
        }
    }
    (kept, dropped)
}

/// Resolve a domain and return all IPs.
fn resolve_domain_all(domain: &str) -> Result<Vec<String>> {
    let lookup = format!("{}:0", domain);
    let (addrs, dropped) = take_bounded(
        lookup
            .to_socket_addrs()
            .with_context(|| format!("Failed to resolve domain '{}'", domain))?
            .map(|a| a.ip().to_string()),
        MAX_RESOLVED_IPS,
    );
    if dropped > 0 {
        // Never silent: the operator must know the fan-out was truncated, or a
        // partial sweep silently looks like a complete one.
        tracing::warn!(
            "domain '{}' resolved to more than {} addresses; fanning out to the first {} and dropping the rest",
            domain,
            MAX_RESOLVED_IPS,
            MAX_RESOLVED_IPS
        );
    }
    if addrs.is_empty() {
        return Err(anyhow!("Domain '{}' resolved to no addresses", domain));
    }
    Ok(addrs)
}

/// Check if a string looks like a domain name (not an IP).
pub fn is_domain(input: &str) -> bool {
    let trimmed = input.trim();
    // Strip protocol prefix if present
    let host = if let Some(rest) = trimmed.strip_prefix("https://") {
        rest.split('/')
            .next()
            .unwrap_or(rest)
            .split(':')
            .next()
            .unwrap_or(rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        rest.split('/')
            .next()
            .unwrap_or(rest)
            .split(':')
            .next()
            .unwrap_or(rest)
    } else {
        trimmed.split(':').next().unwrap_or(trimmed)
    };
    if !host.contains('.') || host.is_empty() {
        return false;
    }
    if !host.chars().any(|c| c.is_alphabetic()) {
        return false; // Likely an IPv4
    }
    if host.contains("::") || host.matches(':').count() >= 2 {
        return false;
    }
    true
}

/// Interactive domain targeting prompt.
/// Asks user for protocol (http/https) and optional custom port,
/// then resolves the domain and returns (resolved_target, full_url).
pub async fn prompt_domain_target(domain: &str) -> Result<(String, String)> {
    let clean_domain = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(domain)
        .split(':')
        .next()
        .unwrap_or(domain)
        .trim();

    if clean_domain.is_empty() {
        return Err(anyhow!("Domain cannot be empty"));
    }

    crate::mprintln!(
        "{}",
        format!("[*] Domain target detected: {}", clean_domain).cyan()
    );

    // Resolve domain
    match resolve_domain_all(clean_domain) {
        Ok(ips) => {
            crate::mprintln!("{}", format!("[+] Resolved to: {}", ips.join(", ")).green());
        }
        Err(e) => {
            crate::mprintln!("{}", format!("[!] DNS resolution failed: {}", e).red());
            crate::mprintln!(
                "{}",
                "[*] Continuing with domain name (some modules may fail)".yellow()
            );
        }
    }

    // Ask protocol
    crate::mprintln!("\n{}", "Select protocol:".bold());
    crate::mprintln!("  1) https (default)");
    crate::mprintln!("  2) http");
    crate::mprintln!("  3) https with custom port");
    crate::mprintln!("  4) http with custom port");
    crate::mprintln!("  5) Use resolved IP directly (no protocol)");

    let choice = prompt_default("Choice", "1").await?;

    let (scheme, port) = match choice.as_str() {
        "1" => ("https".to_string(), 443u16),
        "2" => ("http".to_string(), 80u16),
        "3" => {
            let p = prompt_port("HTTPS port", 443).await?;
            ("https".to_string(), p)
        }
        "4" => {
            let p = prompt_port("HTTP port", 80).await?;
            ("http".to_string(), p)
        }
        "5" => {
            let ip = resolve_domain(clean_domain)?;
            let use_port = prompt_yes_no("Specify a port?", false).await?;
            if use_port {
                let p = prompt_port("Port", 80).await?;
                let target = format!("{}:{}", ip, p);
                crate::mprintln!("{}", format!("[*] Target: {}", target).green());
                return Ok((target.clone(), target));
            }
            crate::mprintln!("{}", format!("[*] Target: {}", ip).green());
            return Ok((ip.clone(), ip));
        }
        _ => {
            crate::mprintln!("{}", "[*] Defaulting to https:443".yellow());
            ("https".to_string(), 443u16)
        }
    };

    // Ask whether to target the domain name or resolved IP
    let use_ip = prompt_yes_no("Target the resolved IP instead of domain name?", false).await?;

    let host = if use_ip {
        match resolve_domain(clean_domain) {
            Ok(ip) => ip,
            Err(e) => {
                crate::mprintln!(
                    "{}",
                    format!("[!] Resolution failed ({e}), using domain name").yellow()
                );
                clean_domain.to_string()
            }
        }
    } else {
        clean_domain.to_string()
    };

    let full_url = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        format!("{}://{}", scheme, host)
    } else {
        format!("{}://{}:{}", scheme, host, port)
    };

    let resolved_target = if port == 443 || port == 80 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };

    crate::mprintln!("{}", format!("[*] Target: {}", resolved_target).green());
    crate::mprintln!("{}", format!("[*] URL:    {}", full_url).cyan());

    Ok((resolved_target, full_url))
}

// ============================================================
// IP EXTRACTION
// ============================================================

/// Extract IP address or hostname from target string.
pub fn extract_ip_from_target(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if let Some(slash_pos) = trimmed.find('/') {
        let network_part = &trimmed[..slash_pos];
        return extract_ip_from_target(network_part);
    }
    if trimmed.starts_with('[') {
        if let Some(bracket_end) = trimmed.find(']') {
            let ipv6_part = &trimmed[1..bracket_end];
            return Some(ipv6_part.to_string());
        }
        return Some(trimmed.trim_start_matches('[').to_string());
    }
    // A bare IPv6 literal (e.g. "2001:db8::1") must never be split on its
    // last colon: that treats the final hextet as a port and returns a
    // truncated, unparseable address ("2001:db8:"). Only fall through to
    // host:port splitting when the string is NOT a valid IPv6 address.
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return Some(trimmed.to_string());
    }
    if let Some(colon_pos) = trimmed.rfind(':') {
        let before_colon = &trimmed[..colon_pos];
        let after_colon = &trimmed[colon_pos + 1..];
        if after_colon.chars().all(|c| c.is_ascii_digit()) && !after_colon.is_empty() {
            return Some(before_colon.to_string());
        }
    }
    let colon_count = trimmed.matches(':').count();
    if colon_count >= 2 {
        return Some(trimmed.to_string());
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv6 CIDR must keep the address UNBRACKETED.
    ///
    /// `normalize_target` bracket-wraps bare IPv6 literals because that is
    /// the right form for a host:port target — but `ipnetwork` rejects
    /// "[2001:db8::]/64", which made every IPv6 subnet scan fail to parse.
    #[test]
    fn ipv6_cidr_is_not_bracket_wrapped() {
        let out = normalize_target("2001:db8::/64").expect("should normalize"); // audit-allow: test
        assert_eq!(out, "2001:db8::/64"); // audit-allow: test
        let has_bracket = out.contains('[');
        assert!(!has_bracket, "must not be bracket-wrapped: {out}"); // audit-allow: test
        // The result must be parseable as a network.
        let net: ipnetwork::IpNetwork = out.parse().expect("should parse"); // audit-allow: test
        assert!(net.is_ipv6()); // audit-allow: test
    }

    #[test]
    fn bracketed_ipv6_cidr_is_normalized_to_bare_form() {
        let out =
            normalize_target("[2001:db8::]/64").expect("bracketed IPv6 CIDR should normalize"); // audit-allow: test
        assert_eq!(out, "2001:db8::/64"); // audit-allow: test
    }

    #[test]
    fn ipv4_cidr_still_normalizes() {
        let out = normalize_target("10.0.0.0/24").expect("IPv4 CIDR should normalize"); // audit-allow: test
        assert_eq!(out, "10.0.0.0/24"); // audit-allow: test
    }

    /// A bare IPv6 literal whose last hextet is decimal must not be split on
    /// its last colon — that returned a truncated, unparseable address.
    #[test]
    fn extract_ip_keeps_bare_ipv6_intact() {
        for input in ["2001:db8::1", "fe80::1", "2001:db8::100", "::1"] {
            let got = extract_ip_from_target(input).expect("should extract"); // audit-allow: test
            assert_eq!(got, input, "input {input} was mangled into {got}"); // audit-allow: test
            let parses = got.parse::<Ipv6Addr>().is_ok();
            assert!(parses, "extracted value {got} is not valid IPv6"); // audit-allow: test
        }
    }

    #[test]
    fn extract_ip_still_splits_host_and_port() {
        let ip = extract_ip_from_target("10.0.0.1:8080");
        assert_eq!(ip.as_deref(), Some("10.0.0.1")); // audit-allow: test
        let host = extract_ip_from_target("example.com:443");
        assert_eq!(host.as_deref(), Some("example.com")); // audit-allow: test
    }

    /// A Bluetooth device address must survive target normalization.
    ///
    /// It has five colons, so the IPv6 heuristic used to claim it and reject
    /// it with "Invalid IPv6 address format" — which made `set target
    /// AA:BB:CC:DD:EE:FF` (documented in docs/Bluetooth-Framework.md) fail
    /// before it ever reached a radio module.
    #[test]
    fn bluetooth_address_is_a_valid_target() {
        let out = normalize_target("AA:BB:CC:DD:EE:FF").expect("MAC should normalize"); // audit-allow: test
        assert_eq!(out, "AA:BB:CC:DD:EE:FF"); // audit-allow: test
        let dashed = normalize_target("aa-bb-cc-dd-ee-ff").expect("dashed MAC should normalize"); // audit-allow: test
        assert_eq!(dashed, "aa-bb-cc-dd-ee-ff"); // audit-allow: test
    }

    #[test]
    fn extract_ip_handles_bracketed_ipv6() {
        let got = extract_ip_from_target("[2001:db8::1]:443");
        assert_eq!(got.as_deref(), Some("2001:db8::1")); // audit-allow: test
    }

    #[test]
    fn take_bounded_keeps_everything_under_the_limit() {
        let (kept, dropped) = take_bounded(
            ["1.1.1.1".to_string(), "2.2.2.2".to_string()].into_iter(),
            16,
        );
        assert_eq!(kept, vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()]); // audit-allow: test
        assert_eq!(dropped, 0); // audit-allow: test
    }

    #[test]
    fn take_bounded_keeps_exactly_the_limit_without_counting_a_drop() {
        let (kept, dropped) = take_bounded((0..16).map(|i| format!("10.0.0.{i}")), 16);
        assert_eq!(kept.len(), 16); // audit-allow: test
        assert_eq!(dropped, 0); // audit-allow: test
    }

    #[test]
    fn take_bounded_truncates_and_reports_the_dropped_count() {
        let (kept, dropped) = take_bounded((0..50).map(|i| format!("10.0.0.{i}")), 16);
        assert_eq!(kept.len(), 16); // audit-allow: test
        assert_eq!(kept.first().map(String::as_str), Some("10.0.0.0")); // audit-allow: test
        assert_eq!(dropped, 34); // audit-allow: test
    }

    #[test]
    fn take_bounded_handles_an_empty_resolver_answer() {
        let (kept, dropped) = take_bounded(std::iter::empty(), 16);
        assert!(kept.is_empty()); // audit-allow: test
        assert_eq!(dropped, 0); // audit-allow: test
    }
}
