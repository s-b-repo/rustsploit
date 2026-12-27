// src/utils/target.rs
//
// Target normalization, IPv6/hostname validation, and IP extraction.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use anyhow::{Result, anyhow};
use colored::Colorize;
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
pub(crate) fn normalize_target(raw: &str) -> Result<String> {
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
            if let Some(only) = parts.first() {
                return normalize_target(only);
            }
            return Err(anyhow!("No valid targets in comma-separated list"));
        }
        let mut normalized = Vec::with_capacity(parts.len());
        for part in parts {
            normalized.push(normalize_target(part)?);
        }
        return Ok(normalized.join(", "));
    }

    if trimmed.contains('\0') {
        return Err(anyhow!("Target cannot contain null bytes"));
    }

    // Path-traversal guard. URL schemes contain a legitimate `//`, so strip a
    // valid leading `scheme://` before testing. The `..` check still catches
    // `../etc/passwd`-style traversal in the host or path component.
    {
        let lowered = trimmed.to_ascii_lowercase();
        let probe = if let Some((scheme, rest)) = lowered.split_once("://") {
            let valid_scheme = scheme.len() >= 2
                && scheme
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
            if valid_scheme { rest } else { &lowered }
        } else {
            &lowered
        };
        if probe.contains("..") || probe.contains("//") {
            return Err(anyhow!(
                "Invalid target format: contains path traversal characters"
            ));
        }
    }

    // Try to parse as URL first
    match Url::parse(trimmed) {
        Ok(url) => {
            if let Some(host) = url.host_str() {
                let port = url.port();
                // Host and port must stay SEPARATE for IPv6: concatenating
                // `2001:db8::1` with `:8443` unbracketed yielded the
                // unparseable `2001:db8::1:8443`.
                let host_field = bracket_ipv6_host(host);
                let normalized = match port {
                    Some(0) => return Err(anyhow!("Port cannot be 0")),
                    Some(p) => format!("{}:{}", host_field, p),
                    None => host_field,
                };
                return normalize_target(&normalized);
            }
        }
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
        let Some((raw_net, raw_prefix)) = sanitized.split_once('/') else {
            return Err(anyhow!("Invalid CIDR format: expected 'network/prefix'"));
        };
        if raw_prefix.contains('/') {
            return Err(anyhow!("Invalid CIDR format: expected 'network/prefix'"));
        }
        let network = raw_net.trim();
        let prefix_str = raw_prefix.trim();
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
        // A CIDR network must be an IP literal. `normalize_target` happily
        // normalized hostnames and MACs, so "example.com/24" and
        // "AA:BB:CC:DD:EE:FF/64" were returned as bogus networks that blew
        // up later inside the fan-out parser.
        let is_v6 = normalized_network.parse::<Ipv6Addr>().is_ok();
        let is_v4 = normalized_network.parse::<Ipv4Addr>().is_ok();
        if !is_v4 && !is_v6 {
            return Err(anyhow!(
                "Invalid CIDR network: '{}' is not an IP address",
                network
            ));
        }
        if is_v6 {
            if prefix > 128 {
                return Err(anyhow!("Invalid IPv6 CIDR prefix: {} (max 128)", prefix));
            }
        } else if prefix > 32 {
            return Err(anyhow!("Invalid IPv4 CIDR prefix: {} (max 32)", prefix));
        }
        return Ok(format!("{}/{}", normalized_network, prefix));
    }

    // IPv6 with brackets
    if let Some(rest) = sanitized.strip_prefix('[') {
        if let Some((ipv6_part, after_bracket)) = rest.split_once(']') {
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
        if let Some((before_colon, after_colon)) = sanitized.rsplit_once(':') {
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
    if let Some((host_part, port_str)) = sanitized.rsplit_once(':') {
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

/// One dotted-decimal IPv4 octet: 1-3 ASCII digits, no leading zero (the
/// octet "0" itself is fine), value 0-255.
fn is_valid_ipv4_octet(octet: &str) -> bool {
    if octet.is_empty() || octet.len() > 3 {
        return false;
    }
    if octet.len() > 1 && octet.starts_with('0') {
        return false; // leading zeros are ambiguous (decimal vs octal)
    }
    match octet.parse::<u8>() {
        Ok(_) => true,
        Err(e) => {
            tracing::debug!("IPv4 octet '{}' is out of range: {e}", octet);
            false
        }
    }
}

/// Wrap a bare IPv6 literal in `[...]` so it can be concatenated with a
/// port or embedded in a URL authority unambiguously. Hostnames, IPv4
/// literals, and already-bracketed hosts pass through unchanged.
pub(crate) fn bracket_ipv6_host(host: &str) -> String {
    let h = host.trim();
    if h.starts_with('[') {
        return h.to_string();
    }
    let is_v6 = h.parse::<Ipv6Addr>().is_ok()
        || h.split_once('%')
            .is_some_and(|(addr, zone)| !zone.is_empty() && addr.parse::<Ipv6Addr>().is_ok());
    if is_v6 {
        return format!("[{}]", h);
    }
    h.to_string()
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
        if parts.len() == 4
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
        {
            // IPv4-shaped input must be validated AS IPv4. The old check
            // (`part.parse::<u8>()`) fell through to the hostname validator
            // on failure, so "999.999.999.999" was accepted as a hostname
            // — and "010.0.0.1" (leading zeros) as well.
            let valid = parts.iter().all(|part| is_valid_ipv4_octet(part));
            if !valid {
                tracing::debug!("rejecting malformed IPv4-shaped host: {host}");
            }
            return valid;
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
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    true
}

// ============================================================
// DOMAIN TARGETING
// ============================================================

/// Wall-clock ceiling for one DNS resolution so an unresponsive resolver
/// cannot stall interactive targeting indefinitely.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Async, timeout-bounded, cancel-aware DNS lookup returning up to
/// [`MAX_RESOLVED_IPS`] stringified addresses.
async fn resolve_domain_all_async(domain: &str) -> Result<Vec<String>> {
    let lookup_fut = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((domain, 0u16)));
    let iter = match crate::context::cancellation_token() {
        Some(tok) => {
            tokio::select! {
                res = lookup_fut => res,
                () = tok.cancelled() => {
                    return Err(anyhow!("DNS resolution of '{domain}' cancelled"));
                }
            }
        }
        None => lookup_fut.await,
    }
    .map_err(|e| {
        anyhow!(
            "DNS resolution of '{domain}' timed out after {}s: {e}",
            DNS_TIMEOUT.as_secs()
        )
    })?
    .map_err(|e| anyhow!("Failed to resolve domain '{domain}': {e}"))?;

    let (addrs, dropped) = take_bounded(iter.map(|a| a.ip().to_string()), MAX_RESOLVED_IPS);
    if dropped > 0 {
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

/// Async, timeout-bounded wrapper returning the first resolved IP address.
async fn resolve_domain_async(domain: &str) -> Result<String> {
    resolve_domain_all_async(domain)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("Domain '{}' resolved to no addresses", domain))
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

/// Check if a string looks like a domain name (not an IP).
pub(crate) fn is_domain(input: &str) -> bool {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host = super::sanitize::sanitize_host(trimmed);
    if !host.contains('.') || host.is_empty() {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() || host.parse::<Ipv6Addr>().is_ok() {
        return false;
    }
    if !host.chars().any(|c| c.is_ascii_alphabetic()) {
        return false; // Likely a numeric IPv4 or malformed numeric input
    }
    if host.contains("::") || host.matches(':').count() >= 2 {
        return false;
    }
    true
}

/// Interactive domain targeting prompt.
/// Asks user for protocol (http/https) and optional custom port,
/// then resolves the domain and returns (resolved_target, full_url).
pub(crate) async fn prompt_domain_target(domain: &str) -> Result<(String, String)> {
    let clean_domain = super::sanitize::sanitize_host(domain);
    let clean_domain = clean_domain.trim();

    if clean_domain.is_empty() {
        return Err(anyhow!("Domain cannot be empty"));
    }

    crate::mprintln!(
        "{}",
        format!("[*] Domain target detected: {}", clean_domain).cyan()
    );

    // Resolve domain
    match resolve_domain_all_async(clean_domain).await {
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
            let ip = resolve_domain_async(clean_domain).await?;
            let use_port = prompt_yes_no("Specify a port?", false).await?;
            if use_port {
                let p = prompt_port("Port", 80).await?;
                // Bracket an IPv6 result: `2001:db8::1:8443` is not a
                // host:port pair.
                let target = format!("{}:{}", bracket_ipv6_host(&ip), p);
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
        match resolve_domain_async(clean_domain).await {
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

    // A resolved IPv6 literal must be bracketed wherever it meets a port or
    // a URL authority: `https://2001:db8::1:8443` is not a URL, and
    // `2001:db8::1:8443` is not a host:port pair.
    let host_field = bracket_ipv6_host(&host);
    let is_default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    let full_url = if is_default_port {
        format!("{}://{}", scheme, host_field)
    } else {
        format!("{}://{}:{}", scheme, host_field, port)
    };

    let resolved_target = if is_default_port {
        host_field
    } else {
        format!("{}:{}", host_field, port)
    };

    crate::mprintln!("{}", format!("[*] Target: {}", resolved_target).green());
    crate::mprintln!("{}", format!("[*] URL:    {}", full_url).cyan());

    Ok((resolved_target, full_url))
}

// ============================================================
// IP EXTRACTION
// ============================================================

/// Extract the host address from a target string.
///
/// Understands URLs (any scheme, any case — `Url::parse` also strips
/// userinfo and resolves IPv6 brackets), bracketed and bare IPv6 literals,
/// CIDR networks, `host:port` pairs, and Bluetooth device addresses.
/// Returns `None` when no host can be recovered: the old implementation
/// always returned `Some`, so a caller could never tell a mangled
/// extraction ("https:" from "https://example.com/x") from a real address,
/// and its last-colon split truncated URLs and numeric-ending MACs.
pub(crate) fn extract_ip_from_target(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return None;
    }

    // A Bluetooth device address is not an IP, but it IS a legitimate radio
    // target: return it whole rather than mangling it (the host:port split
    // used to eat the final octet of every numeric-ending MAC —
    // "AA:BB:CC:DD:EE:11" became "AA:BB:CC:DD:EE").
    if super::mac::is_mac_addr(trimmed) {
        return Some(trimmed.to_string());
    }

    // A bare IPv6 literal must be handled before any scheme or port logic:
    // "2001:db8::1" has a leading colon pair that looks like a URI scheme
    // prefix and a final hextet that looks like a port.
    if trimmed.parse::<Ipv6Addr>().is_ok() {
        return Some(trimmed.to_string());
    }

    // Bracketed IPv6 (`[2001:db8::1]`, `[2001:db8::1]:443`, or `[2001:db8::1]/64`) —
    // must close its bracket, carry a genuine IPv6 literal, and have no trailing
    // garbage after `]`.
    if let Some(after_brk) = trimmed.strip_prefix('[') {
        let (inner, rest) = after_brk.split_once(']')?;
        let valid_rest = rest.is_empty()
            || rest
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok_and(|n| n > 0))
            || rest
                .strip_prefix('/')
                .is_some_and(|p| p.parse::<u8>().is_ok_and(|n| n <= 128));
        if !valid_rest {
            return None;
        }
        let valid_v6 = inner.parse::<Ipv6Addr>().is_ok()
            || inner
                .split_once('%')
                .is_some_and(|(addr, zone)| !zone.is_empty() && addr.parse::<Ipv6Addr>().is_ok());
        return valid_v6.then(|| inner.to_string());
    }

    // URI form: parse the scheme properly instead of truncating at the
    // first `/`, which turned "https://example.com/path" into "https:".
    if looks_like_uri(trimmed) {
        return match Url::parse(trimmed) {
            Ok(url) => match url.host_str() {
                // `host_str` keeps the brackets on a bracketed IPv6 host
                // (`[2001:db8::1]`); callers want the bare literal.
                Some(host) if !host.is_empty() => Some(
                    host.trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_string(),
                ),
                _ => None,
            },
            Err(e) => {
                tracing::debug!("extract_ip_from_target: '{trimmed}' is not a parseable URL: {e}");
                None
            }
        };
    }

    // CIDR: keep the network part, drop the prefix length.
    if let Some((network, _prefix)) = trimmed.split_once('/') {
        if network.is_empty() {
            return None;
        }
        return extract_ip_from_target(network);
    }

    // `host:port` — a single colon with a valid port suffix is a port, not
    // part of the address. Validate the host half so garbage like
    // `"not a host!:80"` or `"a:b:80"` returns `None`.
    if let Some((before_colon, after_colon)) = trimmed.rsplit_once(':')
        && !before_colon.is_empty()
        && !after_colon.is_empty()
        && after_colon.chars().all(|c| c.is_ascii_digit())
        && after_colon.parse::<u16>().is_ok_and(|p| p > 0)
        && is_valid_hostname_or_ipv4(before_colon)
    {
        return Some(before_colon.to_string());
    }

    // Anything left: accept it only when it still looks like a host or IP,
    // so a mangled or hostile string yields `None` instead of a bogus host.
    if is_valid_hostname_or_ipv4(trimmed) {
        return Some(trimmed.to_string());
    }
    None
}

/// True when the string starts with a URI scheme (`http://`, `ftp://`, …).
/// A scheme is `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"` followed by
/// `//`; requiring the `//` and at least two leading scheme characters keeps
/// bare IPv6 literals (`::1`) and `host:port` pairs out of this branch.
fn looks_like_uri(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let Some((scheme, _rest)) = lower.split_once("://") else {
        return false;
    };
    scheme.len() >= 2
        && scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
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

    /// A URL must be parsed scheme-first: truncating at the first `/` turned
    /// "https://example.com/path" into the bogus host "https".
    #[test]
    fn extract_ip_parses_the_url_scheme_instead_of_truncating() {
        let got = extract_ip_from_target("https://example.com/path");
        assert_eq!(got.as_deref(), Some("example.com")); // audit-allow: test
        let got = extract_ip_from_target("HTTP://10.0.0.5:8080/a/b");
        assert_eq!(got.as_deref(), Some("10.0.0.5")); // audit-allow: test
        let got = extract_ip_from_target("https://[2001:db8::1]:8443/x");
        assert_eq!(got.as_deref(), Some("2001:db8::1")); // audit-allow: test
        let got = extract_ip_from_target("https://user:pass@example.com/");
        assert_eq!(got.as_deref(), Some("example.com")); // audit-allow: test
    }

    /// A numeric-ending MAC must survive whole: the host:port split used to
    /// eat its final octet.
    #[test]
    fn extract_ip_keeps_a_numeric_ending_mac_intact() {
        let got = extract_ip_from_target("AA:BB:CC:DD:EE:11");
        assert_eq!(got.as_deref(), Some("AA:BB:CC:DD:EE:11")); // audit-allow: test
        let got = extract_ip_from_target("AA:BB:CC:DD:EE:FF");
        assert_eq!(got.as_deref(), Some("AA:BB:CC:DD:EE:FF")); // audit-allow: test
    }

    /// Extraction that yields nothing must say so — the old code always
    /// returned `Some(...)`, even for empty input.
    #[test]
    fn extract_ip_returns_none_when_nothing_can_be_recovered() {
        assert!(extract_ip_from_target("   ").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("/24").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("[]").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("https://").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("not a host!").is_none()); // audit-allow: test
    }

    /// A URL with an IPv6 host and a port must keep host and port SEPARATE:
    /// unbracketed concatenation produced `2001:db8::1:8443`.
    #[test]
    fn url_with_ipv6_host_and_port_is_bracketed() {
        let out = normalize_target("https://[2001:db8::1]:8443/path").expect("should normalize"); // audit-allow: test
        assert_eq!(out, "[2001:db8::1]:8443"); // audit-allow: test
        let out = normalize_target("http://[::1]:8080/").expect("should normalize"); // audit-allow: test
        assert_eq!(out, "[::1]:8080"); // audit-allow: test
        let out = normalize_target("https://[2001:db8::1]/").expect("should normalize"); // audit-allow: test
        assert_eq!(out, "[2001:db8::1]"); // audit-allow: test
    }

    /// Octets above 255 and leading zeros must be rejected in the IPv4
    /// validator — they used to pass as "hostnames".
    #[test]
    fn invalid_numeric_ipv4_is_rejected() {
        assert!(normalize_target("999.999.999.999").is_err()); // audit-allow: test
        assert!(normalize_target("256.1.1.1").is_err()); // audit-allow: test
        assert!(normalize_target("010.0.0.1").is_err()); // audit-allow: test
        assert!(normalize_target("1.2.3.04").is_err()); // audit-allow: test
        assert!(!is_valid_hostname_or_ipv4("999.999.999.999")); // audit-allow: test
        assert!(!is_valid_hostname_or_ipv4("010.0.0.1")); // audit-allow: test
        assert!(is_valid_hostname_or_ipv4("10.0.0.1")); // audit-allow: test
        assert!(is_valid_hostname_or_ipv4("0.0.0.0")); // audit-allow: test
        assert!(is_valid_hostname_or_ipv4("example.com")); // audit-allow: test
        assert!(is_valid_hostname_or_ipv4("1a.2b.example")); // audit-allow: test
    }

    /// A CIDR network must be an IP literal.
    #[test]
    fn cidr_rejects_non_ip_networks() {
        assert!(normalize_target("example.com/24").is_err()); // audit-allow: test
        assert!(normalize_target("AA:BB:CC:DD:EE:FF/64").is_err()); // audit-allow: test
        assert!(normalize_target("10.0.0.0/24").is_ok()); // audit-allow: test
        assert!(normalize_target("2001:db8::/64").is_ok()); // audit-allow: test
    }

    /// The traversal guard must strip the scheme case-insensitively.
    #[test]
    fn traversal_guard_is_case_insensitive() {
        assert!(normalize_target("HTTPS://example.com/../secret").is_err()); // audit-allow: test
        assert!(normalize_target("HTTP://example.com//x").is_err()); // audit-allow: test
        assert!(normalize_target("HTTPS://example.com/").is_ok()); // audit-allow: test
    }

    /// IPv6 hosts get bracketed for host:port and URL construction.
    #[test]
    fn bracket_ipv6_host_wraps_only_bare_ipv6() {
        assert_eq!(bracket_ipv6_host("2001:db8::1"), "[2001:db8::1]"); // audit-allow: test
        assert_eq!(bracket_ipv6_host("::1"), "[::1]"); // audit-allow: test
        assert_eq!(bracket_ipv6_host("[::1]"), "[::1]"); // audit-allow: test
        assert_eq!(bracket_ipv6_host("example.com"), "example.com"); // audit-allow: test
        assert_eq!(bracket_ipv6_host("10.0.0.1"), "10.0.0.1"); // audit-allow: test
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

    #[test]
    fn target_edge_cases_handled() {
        assert!(normalize_target("http://10.0.0.1:0").is_err()); // audit-allow: test
        assert!(!is_valid_hostname_or_ipv4("a..b.com")); // audit-allow: test
        assert!(!is_valid_hostname_or_ipv4("foo.-bar.com")); // audit-allow: test
        assert!(is_domain("HTTPS://example.com")); // audit-allow: test
        assert!(is_domain("http://user:pass@example.com/path")); // audit-allow: test
        assert!(!is_domain("10.0.0.1?a=b")); // audit-allow: test
        assert!(extract_ip_from_target("[not-an-ip").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("[garbage]").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("[::1]garbage").is_none()); // audit-allow: test
        assert!(extract_ip_from_target("[::1]:0").is_none()); // audit-allow: test
        assert_eq!(extract_ip_from_target("[::1]/64").as_deref(), Some("::1")); // audit-allow: test
        assert_eq!(bracket_ipv6_host("fe80::1%eth0"), "[fe80::1%eth0]"); // audit-allow: test
        assert!(extract_ip_from_target("not a host!:80").is_none()); // audit-allow: test
        assert!(!looks_like_uri("12://foo")); // audit-allow: test
    }
}
