use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use axum::{
    Router,
    body::Bytes,
    extract::Path as AxumPath,
    http::{Method, StatusCode, Uri},
    response::{IntoResponse, Json, Response},
    routing::{any, get, post},
};
use colored::Colorize;
use serde_json::{Value, json};
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;

// ─── Validation Helpers ─────────────────────────────────────────────

pub(crate) fn validate_module_name(module: &str) -> bool {
    !module.is_empty()
        && module.len() <= 256
        && module
            .chars()
            .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '/' | '_' | '-'))
}

pub(crate) fn validate_target(target: &str) -> bool {
    !target.is_empty() && target.len() <= 2048 && !target.chars().any(|c| c.is_control())
}

pub(crate) fn is_blocked_target(target: &str) -> bool {
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    // Multi-target (comma-separated): block if ANY element is blocked, so a
    // benign-looking list like "8.8.8.8,127.0.0.1" can't smuggle a blocked
    // host past the filter. Mirrors Target::parse's multi-target handling.
    if target.contains(',') {
        return target
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(is_blocked_target);
    }
    // Mass-scan keywords are deliberately allowed — this function exists for
    // SSRF mitigation, not for restricting scan scope. Modules that opt in
    // to mass-scan mode parse these keywords themselves.
    // M45: "0.0.0.0" alone resolves to localhost and must NOT be allowlisted.
    // Only "0.0.0.0/0" (full-internet CIDR) and "random" are genuine
    // mass-scan keywords that modules parse themselves.
    const MASS_SCAN_KEYWORDS: &[&str] = &["random", "0.0.0.0/0"];
    if MASS_SCAN_KEYWORDS.contains(&target) {
        return false;
    }

    let lower = target.to_lowercase();

    // Block all `file:` URLs (both `file://` and `file:/...`) unconditionally.
    if lower.starts_with("file:") {
        return true;
    }

    if !lower.contains("://") && lower.contains('/') {
        match lower.parse::<ipnetwork::IpNetwork>() {
            Ok(net) => return cidr_overlaps_blocked(net),
            Err(e) => {
                tracing::trace!("target '{lower}' contains '/' but is not a CIDR ({e})");
            }
        }
    }

    // Try proper URL parsing first — handles @, port, scheme, and obfuscated
    // IPv4 forms (decimal, hex, octal, short) correctly.
    let host_no_port = match url::Url::parse(&lower) {
        Ok(parsed) => {
            if parsed.scheme() == "file" {
                return true;
            }
            // Percent-decode the host and strip IPv6 brackets before parsing.
            parsed.host_str().map(|h| {
                let decoded = percent_decode_host(h);
                decoded
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(&decoded)
                    .to_string()
            })
        }
        Err(e) => {
            tracing::trace!("target '{lower}' is not a full URL ({e})");
            None
        }
    };

    // If URL parsing succeeded, check the extracted host
    if let Some(ref host) = host_no_port {
        if check_blocked_hostname(host) {
            return true;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return is_blocked_ip(ip);
        }
    }

    // Fallback: manual extraction for bare hostnames/IPs (no scheme)
    let host_part = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .or_else(|| lower.strip_prefix("ftp://"))
        .or_else(|| lower.strip_prefix("gopher://"))
        .unwrap_or_else(|| {
            // Generic scheme stripping for any other protocol (e.g. dict://, tftp://)
            if let Some(idx) = lower.find("://") {
                &lower[idx + 3..]
            } else {
                &lower
            }
        });
    // Cut off path / backslash / query / fragment before userinfo parsing so
    // `host\@other` cannot hide the real host before the backslash.
    let host_part = host_part
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or(host_part);
    // Strip userinfo (everything before the LAST `@`, per RFC 3986).
    let host_part = match host_part.rsplit_once('@') {
        Some((_, after)) => after,
        None => host_part,
    };

    // Strip port from host
    let bare_host: &str = if host_part.starts_with('[') {
        host_part
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(host_part)
    } else if host_part.matches(':').count() == 1 {
        host_part.split(':').next().unwrap_or(host_part)
    } else {
        host_part
    };

    let decoded = percent_decode_host(bare_host);

    if check_blocked_hostname(&decoded) {
        return true;
    }
    if let Ok(ip) = decoded.parse::<std::net::IpAddr>() {
        return is_blocked_ip(ip);
    }
    if let Ok(ip) = bare_host.parse::<std::net::IpAddr>() {
        return is_blocked_ip(ip);
    }
    // Normalize non-canonical bare IPv4 literals (e.g. `127.1`, `0177.0.0.1`,
    // `0x7f000001`, `2130706433`) via the URL host parser.
    match url::Url::parse(&format!("http://{decoded}")) {
        Ok(parsed) => {
            if let Some(norm) = parsed.host_str() {
                if check_blocked_hostname(norm) {
                    return true;
                }
                let norm = norm
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(norm);
                match norm.parse::<std::net::IpAddr>() {
                    Ok(ip) => return is_blocked_ip(ip),
                    Err(e) => {
                        tracing::trace!("normalized host {norm:?} is not an IP literal: {e}");
                    }
                }
            }
        }
        Err(e) => {
            tracing::trace!("bare host {decoded:?} could not be parsed as URL host: {e}");
        }
    }

    false
}

fn cidr_overlaps_blocked(net: ipnetwork::IpNetwork) -> bool {
    match net {
        ipnetwork::IpNetwork::V4(v4net) => {
            let start = u32::from(v4net.network());
            let end = u32::from(v4net.broadcast());
            // Precomputed (start, end) inclusive ranges for every blocked IPv4 prefix.
            const BLOCKED_V4: &[(u32, u32)] = &[
                (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
                (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8
                (0x6440_0000, 0x647F_FFFF), // 100.64.0.0/10 CGNAT
                (0x6464_64C8, 0x6464_64C8), // 100.100.100.200/32 Alibaba metadata
                (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8 loopback
                (0xA83F_8110, 0xA83F_8110), // 168.63.129.16/32 Azure wireserver
                (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16 link-local / IMDS
                (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12 RFC1918
                (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16 RFC1918
                (0xE000_0000, 0xFFFF_FFFF), // 224.0.0.0/3 multicast + reserved + broadcast
            ];
            BLOCKED_V4
                .iter()
                .any(|&(b_start, b_end)| start <= b_end && b_start <= end)
        }
        ipnetwork::IpNetwork::V6(v6net) => {
            let start = u128::from(v6net.network());
            let end = u128::from(v6net.broadcast());
            const BLOCKED_V6: &[(u128, u128)] = &[
                // ::/96 (unspecified, ::1 loopback, IPv4-compatible)
                (
                    0x0000_0000_0000_0000_0000_0000_0000_0000,
                    0x0000_0000_0000_0000_0000_0000_FFFF_FFFF,
                ),
                // ::ffff:0:0/96 (IPv4-mapped)
                (
                    0x0000_0000_0000_0000_0000_FFFF_0000_0000,
                    0x0000_0000_0000_0000_0000_FFFF_FFFF_FFFF,
                ),
                // 64:ff9b::/96 (NAT64 well-known)
                (
                    0x0064_FF9B_0000_0000_0000_0000_0000_0000,
                    0x0064_FF9B_0000_0000_0000_0000_FFFF_FFFF,
                ),
                // 64:ff9b:1::/48 (NAT64 local-use)
                (
                    0x0064_FF9B_0001_0000_0000_0000_0000_0000,
                    0x0064_FF9B_0001_FFFF_FFFF_FFFF_FFFF_FFFF,
                ),
                // 100::/64 (discard prefix)
                (
                    0x0100_0000_0000_0000_0000_0000_0000_0000,
                    0x0100_0000_0000_0000_FFFF_FFFF_FFFF_FFFF,
                ),
                // 2001::/32 (Teredo)
                (
                    0x2001_0000_0000_0000_0000_0000_0000_0000,
                    0x2001_0000_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                ),
                // 2002::/16 (6to4)
                (
                    0x2002_0000_0000_0000_0000_0000_0000_0000,
                    0x2002_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                ),
                // fc00::/7 (ULA, includes AWS fd00:ec2::/32)
                (
                    0xFC00_0000_0000_0000_0000_0000_0000_0000,
                    0xFDFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                ),
                // fe80::/10 (link-local)
                (
                    0xFE80_0000_0000_0000_0000_0000_0000_0000,
                    0xFEBF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                ),
                // ff00::/8 (multicast)
                (
                    0xFF00_0000_0000_0000_0000_0000_0000_0000,
                    0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                ),
            ];
            BLOCKED_V6
                .iter()
                .any(|&(b_start, b_end)| start <= b_end && b_start <= end)
        }
    }
}

fn percent_decode_host(host: &str) -> String {
    let bytes = host.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(hi), Some(lo)) = (hex_val(b1), hex_val(b2))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn check_blocked_hostname(host: &str) -> bool {
    // Strip trailing DNS root-label dot(s) so `metadata.google.internal.` and
    // `127.0.0.1.nip.io.` match the same block rules as their bare forms.
    let host = host.trim_end_matches('.');
    // Each entry is `(exact, dotted_suffix)`. Pre-built so the per-call hot
    // path is just two `eq`/`ends_with` checks per entry instead of a
    // `format!(".{suffix}")` allocation each time.
    const BLOCKED_HOST_SUFFIXES: &[(&str, &str)] = &[
        ("metadata.google.internal", ".metadata.google.internal"),
        ("metadata.goog", ".metadata.goog"),
        ("metadata.internal", ".metadata.internal"),
        ("metadata.azure.com", ".metadata.azure.com"),
        ("metadata.oraclecloud.com", ".metadata.oraclecloud.com"),
    ];
    const BLOCKED_HOST_EXACT: &[&str] = &["metadata", "instance-data"];
    const BLOCKED_WILDCARD_SUFFIXES: &[&str] = &[
        ".sslip.io",
        ".nip.io",
        ".xip.io",
        ".traefik.me",
        ".local.gd",
    ];

    for (exact, dotted) in BLOCKED_HOST_SUFFIXES {
        if host == *exact || host.ends_with(dotted) {
            return true;
        }
    }
    for exact in BLOCKED_HOST_EXACT {
        if host == *exact {
            return true;
        }
    }
    for wildcard in BLOCKED_WILDCARD_SUFFIXES {
        if host.ends_with(wildcard) {
            return true;
        }
    }
    false
}

pub(crate) fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segs = v6.segments();
            if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
                return true;
            }
            if segs[0] & 0xfe00 == 0xfc00 {
                return true;
            }
            if segs[0] & 0xffc0 == 0xfe80 {
                return true;
            }
            // Use to_ipv4() (not to_ipv4_mapped()) so both IPv4-mapped
            // (::ffff:a.b.c.d) and the deprecated IPv4-compatible (::a.b.c.d)
            // forms are unwrapped — otherwise ::127.0.0.1 bypasses the filter.
            if let Some(v4) = v6.to_ipv4() {
                return is_blocked_ipv4(v4);
            }
            false
        }
        std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4),
    }
}

fn is_blocked_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0                                   // 0.0.0.0/8 ("this network"; routes to localhost on Linux)
        || o[0] == 127                          // 127.0.0.0/8 loopback
        || o[0] == 10                           // 10.0.0.0/8 RFC1918
        || (o[0] == 172 && (o[1] & 0xf0) == 16) // 172.16.0.0/12 RFC1918
        || (o[0] == 192 && o[1] == 168)         // 192.168.0.0/16 RFC1918
        || (o[0] == 169 && o[1] == 254)         // 169.254.0.0/16 link-local
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || o[0] >= 224                          // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255
        || o == [168, 63, 129, 16]              // Azure wireserver metadata
        || o == [100, 100, 100, 200] // Alibaba metadata
}

/// Is this `output_file` value unsafe to hand to a module?
///
/// Rejects path traversal (`..`), any path separator, embedded NULs, and
/// leading-dot filenames so a client can't trick a module into writing to
/// `.bashrc`, `.ssh/...`, or an absolute path outside the operator's CWD.
///
/// Applied to BOTH the top-level `output_file` parameter and the
/// `prompts["output_file"]` entry on every transport: the prompt map has the
/// highest precedence, so validating only the top-level parameter left the
/// guard trivially bypassable.
pub(crate) fn is_unsafe_output_file(of: &str) -> bool {
    of.contains("..")
        || of.contains('/')
        || of.contains('\\')
        || of.contains('\0')
        || of.starts_with('.')
}

/// Prompt keys whose value is the module's real network destination.
/// These are always SSRF-checked, regardless of whether the value happens to
/// look like a URL.
const PROMPT_DESTINATION_KEYS: &[&str] = &[
    "url",
    "host",
    "endpoint",
    "lhost",
    "rhost",
    "remote_host",
    "target_url",
    "uri",
    // Generic callback-style keys modules commonly read their destination
    // from. Each of these used to be "unlisted", so
    // `{"callback": "127.0.0.1"}` passed the filter untouched.
    "callback",
    "callback_url",
    "proxy",
    "proxy_url",
    "base_url",
    "api_url",
    "webhook",
    "webhook_url",
    "redirect",
    "redirect_url",
];

/// Keys that must never be set through a prompt map or a global option.
///
/// A prompt named `target` would override the request's own `target` (the prompt
/// map has the highest precedence), so the transports strip it; a *global*
/// option of the same name would silently retarget every later run.
const TARGET_LIKE_KEYS: &[&str] = &["target", "__target"];

/// Reduce an attacker-supplied prompt value to a bare host suitable for the
/// SSRF block-check chain (`is_blocked_target` / `ssrf_gate`), which expect an
/// IP/hostname rather than a full URL. Returns None when the value can't yield
/// a host to check.
pub(crate) fn extract_ssrf_candidate(raw: &str) -> Option<String> {
    let val = raw.trim();
    if val.is_empty() {
        return None;
    }
    // Strip a scheme (e.g. http://, https://, ftp://, gopher://) if present.
    let after_scheme = match val.find("://") {
        Some(idx) => &val[idx + 3..],
        None => val,
    };
    // Cut off path / backslash / query / fragment BEFORE stripping userinfo so
    // `127.0.0.1\@public.com` cannot hide the real host before the backslash.
    let before_path = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    // Strip any userinfo (user:pass@host).
    let authority = match before_path.rsplit_once('@') {
        Some((_, host_part)) => host_part,
        None => before_path,
    };
    // Strip a trailing :port. Handle bracketed IPv6 literals separately.
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        // [ipv6]:port or [ipv6]
        stripped.split(']').next().unwrap_or(stripped)
    } else if authority.matches(':').count() > 1 {
        // Bare IPv6 literal (e.g. `::1`, `fe80::1`) — there is no port to strip;
        // keep the whole authority. Without this, `rsplit_once(':')` on `::1`
        // yields host `":"`, which sails past the loopback/link-local SSRF
        // filters (mirrors the single-colon guard in api::is_blocked_target).
        authority
    } else if let Some((h, _port)) = authority.rsplit_once(':') {
        // Only treat the suffix as a port if it is all digits; otherwise the
        // colon is part of the host (shouldn't happen for unbracketed) — keep
        // the whole authority.
        let port_part = &authority[h.len() + 1..];
        if !port_part.is_empty() && port_part.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            authority
        }
    } else {
        authority
    };
    let host = host.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Heuristic: does this value look like a network destination at all?
///
/// Used so the SSRF check is applied to a value under an *unlisted* key only
/// when the value could plausibly be one, which is what keeps unrelated string
/// options (`username=admin`, `loot_type=config`) from being rejected.
///
/// The old check accepted only URLs and `host:port` pairs, so a bare blocked
/// destination — `{"callback": "127.0.0.1"}` or
/// `{"webhook": "169.254.169.254"}` — sailed past the filter: the key was
/// unknown and the value was neither a URL nor a host:port pair. A bare IP
/// literal and a bare dotted hostname are destinations too.
pub(crate) fn looks_like_destination(raw: &str) -> bool {
    // URLs and host:port pairs were already recognised.
    if looks_like_url_or_hostport(raw) {
        return true;
    }
    let val = raw.trim();
    if val.is_empty() {
        return false;
    }
    // A bare IP literal (v4 or v6) is a destination.
    if val.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    // A bracketed IP literal without a port: `[::1]`.
    if let Some(inner) = val.strip_prefix('[') {
        let host = inner.split(']').next().unwrap_or(inner);
        if !host.is_empty() && host.parse::<std::net::IpAddr>().is_ok() {
            return true;
        }
    }
    // A bare hostname: strip trailing DNS root dots first so
    // `metadata.google.internal.` and `127.0.0.1.nip.io.` are still recognized.
    let val_no_root = val.trim_end_matches('.');
    if !val_no_root.contains(char::is_whitespace)
        && !val_no_root.contains('/')
        && !val_no_root.contains('\\')
        && val_no_root.contains('.')
        && val_no_root
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        match val_no_root.rsplit_once('.') {
            Some((_, tld)) if !tld.is_empty() && tld.chars().all(|c| c.is_ascii_alphabetic()) => {
                return true;
            }
            _ => return false,
        }
    }
    false
}

/// Does this value look like a URL or a host:port pair?
pub(crate) fn looks_like_url_or_hostport(raw: &str) -> bool {
    let val = raw.trim();
    if val.is_empty() {
        return false;
    }
    if val.contains("://") {
        return true;
    }
    // host:port form (e.g. 169.254.169.254:80) — digits after the last colon.
    if let Some((host, port)) = val.rsplit_once(':') {
        if !host.is_empty()
            && !port.is_empty()
            && port.chars().all(|c| c.is_ascii_digit())
            && !host.contains(' ')
        {
            return true;
        }
    }
    false
}

/// Validate every prompt value that could carry a network destination.
///
/// Many modules read their real connection target from a prompt key other
/// than `target` (`url`, `host`, `endpoint`, `lhost`, ...). Checking only the
/// `target` field therefore leaves the SSRF filter trivially bypassable: a
/// benign `target` plus `prompts:{"url":"http://169.254.169.254/..."}` reaches
/// the cloud metadata endpoint.
///
/// The same applies to keys nobody listed: `prompts:{"callback":"127.0.0.1"}`
/// passed untouched because the value was not a URL and not a host:port pair.
/// So EVERY value that looks like a destination is now routed through the
/// block-check chain, not only the values under a known destination key.
///
/// This helper is the single implementation used by BOTH the REST/WS RPC path
/// and the MCP tool path, so the two surfaces cannot drift apart again.
///
/// Returns `Err((code, message))` on the first offending key.
pub(crate) async fn validate_prompt_destinations(
    prompts: &std::collections::HashMap<String, String>,
) -> Result<(), (&'static str, String)> {
    for (key, raw) in prompts.iter() {
        let lkey = key.to_ascii_lowercase();
        let is_dest_key = PROMPT_DESTINATION_KEYS.contains(&lkey.as_str());
        let trimmed_raw = raw.trim();
        let Some(candidate) = extract_ssrf_candidate(trimmed_raw) else {
            // `extract_ssrf_candidate` yields `None` for host-less URLs such as
            // `file:///etc/passwd`; still check `is_blocked_target` so blocked
            // schemes cannot slip past the destination validator.
            if (is_dest_key || looks_like_destination(trimmed_raw))
                && is_blocked_target(trimmed_raw)
            {
                return Err((
                    "SSRF_BLOCKED",
                    format!("Prompt '{key}' targets a blocked scheme or address range"),
                ));
            }
            continue;
        };
        // Always check explicit destination keys; for any other key check the
        // value when it is plausibly a destination (URL, host:port, bare IP
        // literal or dotted hostname) to avoid false rejections of unrelated
        // string options.
        if !is_dest_key && !looks_like_destination(raw) {
            continue;
        }
        // Static literal-range block-check first: not subject to DNS rebinding,
        // and it covers hostnames that never resolve (`metadata.google.internal`).
        if is_blocked_target(&candidate) {
            return Err((
                "SSRF_BLOCKED",
                format!("Prompt '{key}' targets a blocked address range"),
            ));
        }
        if let Err((code, msg)) = ssrf_gate(&candidate).await {
            // An unknown key that merely fails to resolve is not evidence of an
            // SSRF attempt: `notes: "see example.com"` must not fail the run.
            // Only a real block (or a KNOWN destination key that cannot be
            // resolved, where the operator plainly meant a host) is an error.
            if !is_dest_key && code == "TARGET_ERROR" {
                tracing::debug!(
                    "prompt '{}' looks like a destination but does not resolve ({}), allowing",
                    key,
                    msg
                );
                continue;
            }
            return Err((code, format!("Prompt '{key}' [{code}]: {msg}")));
        }
    }
    Ok(())
}

/// Validate a single persisted option value that may carry a destination.
///
/// Global options (`setg`) feed `cfg_prompt_*` with a precedence ABOVE the
/// request target, so a persisted `callback = 169.254.169.254` is a stored
/// SSRF destination: it survives the per-request prompt checks entirely and
/// fires on every later run, long after the request that set it.
///
/// Shared by the WS `set_option` RPC and the MCP `set_option` tool so a value
/// that is rejected on one transport cannot be stored through the other.
pub(crate) async fn validate_option_destination(
    key: &str,
    value: &str,
) -> Result<(), (String, String)> {
    let mut prompts = std::collections::HashMap::new();
    prompts.insert(key.to_string(), value.to_string());
    match validate_prompt_destinations(&prompts).await {
        Ok(()) => Ok(()),
        Err((code, msg)) => Err((code.to_string(), format!("Option '{key}': {msg}"))),
    }
}

/// Validate the prompt/option key charset and the value's shell metacharacters,
/// the same contract the WS RPC path applies (an MCP prompt used to be able to
/// carry `` ` `` / `$(...)` into a module option, which several modules inline
/// into a shell command line).
pub(crate) fn validate_prompt_key_and_value(key: &str, value: &str) -> Result<()> {
    // An empty key satisfies `all(..)` vacuously; reject it explicitly.
    if key.is_empty() || !key.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Err(anyhow!("Invalid prompt key: {}", key));
    }
    if contains_shell_metacharacters(value) {
        return Err(anyhow!(
            "Shell metacharacters in prompt value for key '{}'",
            key
        ));
    }
    Ok(())
}

/// Is this key a target-like name that must never be written through a prompt
/// map or a global option? Case-insensitive because `options::canonical_key`
/// folds option spellings to lowercase.
pub(crate) fn is_target_like_key(key: &str) -> bool {
    TARGET_LIKE_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

/// Typed classification for SSRF resolution failures so callers never have to
/// guess by substring-matching `"blocked"` in a DNS error message.
pub(crate) enum SsrfCheckError {
    Blocked(String),
    Resolution(String),
}

impl SsrfCheckError {
    pub(crate) fn into_code_and_message(self) -> (&'static str, String) {
        match self {
            SsrfCheckError::Blocked(msg) => ("SSRF_BLOCKED", msg),
            SsrfCheckError::Resolution(msg) => ("TARGET_ERROR", msg),
        }
    }
}

/// SSRF/resolution gate: resolve `target` and verify no resolved IP is blocked.
/// On failure, distinguishes a genuine SSRF block from a mere DNS failure so
/// callers don't report an unresolvable/slow host as a 403 SSRF block (which
/// violates "failures must be distinguishable from negatives" and makes real
/// engagement failures undebuggable). Returns `(error_code, message)`:
/// `SSRF_BLOCKED` for a real block, `TARGET_ERROR` for resolution failure.
pub(crate) async fn ssrf_gate(target: &str) -> Result<(), (&'static str, String)> {
    match resolve_and_check_typed(target).await {
        Ok(_) => Ok(()),
        Err(e) => Err(e.into_code_and_message()),
    }
}

/// Resolve a hostname and verify none of the returned IPs are blocked,
/// distinguishing policy blocks from DNS resolution errors without fragile
/// string matching. Callers should connect to the returned addresses directly
/// (not re-resolve) to prevent DNS rebinding attacks.
pub(crate) async fn resolve_and_check_typed(
    target: &str,
) -> std::result::Result<Vec<std::net::SocketAddr>, SsrfCheckError> {
    // Multi-target (comma-separated): resolve and SSRF-check each element
    // individually; the whole list is rejected if any element is blocked or
    // fails to resolve. Without this, the list is fed to lookup_host as one
    // string, which always fails DNS and rejects even legitimate lists.
    if target.contains(',') {
        const MAX_SSRF_TARGETS: usize = 16;
        let parts: Vec<&str> = target
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(MAX_SSRF_TARGETS + 1)
            .collect();
        if parts.len() > MAX_SSRF_TARGETS {
            return Err(SsrfCheckError::Resolution(format!(
                "Too many comma-separated targets for SSRF check (max {})",
                MAX_SSRF_TARGETS
            )));
        }
        let mut all = Vec::new();
        for part in parts {
            all.extend(Box::pin(resolve_and_check_typed(part)).await?);
        }
        return Ok(all);
    }
    // M45: "0.0.0.0" alone resolves to localhost — must not be allowlisted.
    const MASS_SCAN_KEYWORDS: &[&str] = &["random", "0.0.0.0/0"];
    if MASS_SCAN_KEYWORDS.contains(&target) {
        return Ok(vec![]);
    }

    // A Bluetooth device address is NOT a network host: there is nothing to
    // resolve and nothing to SSRF into — the radio modules use it to address
    // a peer over the local radio. Running it through the resolver made
    // every API / WS / MCP request that carried a device address fail with
    // "DNS resolution failed", so a Bluetooth module was unreachable from
    // every transport but the shell.
    if crate::utils::is_mac_addr(target) {
        return Ok(vec![]);
    }

    if is_blocked_target(target) {
        return Err(SsrfCheckError::Blocked(
            "target blocked by SSRF filter".to_string(),
        ));
    }
    // Non-URL CIDR ranges that survived `is_blocked_target` above do not
    // overlap any blocked prefix and have no hostname to DNS-resolve.
    let trimmed = target.trim();
    if !trimmed.contains("://")
        && trimmed.contains('/')
        && trimmed.parse::<ipnetwork::IpNetwork>().is_ok()
    {
        return Ok(vec![]);
    }
    let host_only = extract_ssrf_candidate(target)
        .map(|h| h.to_lowercase())
        .ok_or_else(|| {
            SsrfCheckError::Resolution("Invalid target host for resolution".to_string())
        })?;
    let lookup_addr = format!("{}:80", host_only);
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host((host_only.as_str(), 80u16)),
    )
    .await
    {
        Ok(Ok(addrs)) => {
            let resolved: Vec<std::net::SocketAddr> = addrs.collect();
            for addr in &resolved {
                if is_blocked_ip(addr.ip()) {
                    return Err(SsrfCheckError::Blocked(format!(
                        "resolved IP {} is blocked",
                        addr.ip()
                    )));
                }
            }
            // Pin the validated IPs to the bare hostname so the subsequent module
            // connect reuses exactly these addresses instead of re-resolving the
            // name (which a rebinding attacker could point at a blocked IP after
            // this check passes). reqwest clients built via build_http_client_with
            // consult these pins. IP-literal targets are not resolved by reqwest,
            // so pinning them is a harmless no-op.
            crate::utils::network::pin_resolved_ips(
                &host_only,
                &resolved.iter().map(|s| s.ip()).collect::<Vec<_>>(),
            );
            Ok(resolved)
        }
        Ok(Err(e)) => {
            tracing::debug!(
                target = lookup_addr,
                "SSRF resolve failed → blocking: {}",
                e
            );
            Err(SsrfCheckError::Resolution(format!(
                "DNS resolution failed: {}",
                e
            )))
        }
        Err(e) => {
            tracing::debug!(
                target = lookup_addr,
                "SSRF resolve timed out (5s) → blocking: {e}"
            );
            Err(SsrfCheckError::Resolution(format!(
                "DNS resolution timed out: {e}"
            )))
        }
    }
}

/// Resolve `target` and return the validated address set, ready to hand to a
/// dispatcher.
///
/// The reqwest path is already covered by address pinning (see
/// [`resolve_and_check_typed`]), but a module that opens its own socket re-resolves
/// the name at connect time — the DNS-rebinding window. Callers use the IPs
/// returned here, or at minimum verify the resolved set themselves, so a
/// rebinding attacker cannot flip the answer between the gate and the connect.
///
/// Each resolved address is re-checked against the block list even though
/// [`resolve_and_check_typed`] already did: this is the last check before dispatch,
/// and it must not trust the resolver's answer.
pub(crate) async fn ssrf_pre_dispatch(
    target: &str,
) -> Result<Vec<std::net::IpAddr>, (&'static str, String)> {
    match resolve_and_check_typed(target).await {
        Ok(addrs) => {
            let mut ips = Vec::with_capacity(addrs.len());
            for addr in &addrs {
                if is_blocked_ip(addr.ip()) {
                    return Err((
                        "SSRF_BLOCKED",
                        format!("resolved IP {} is blocked", addr.ip()),
                    ));
                }
                ips.push(addr.ip());
            }
            Ok(ips)
        }
        Err(e) => Err(e.into_code_and_message()),
    }
}

pub(crate) fn contains_shell_metacharacters(input: &str) -> bool {
    input.chars().any(|c| {
        matches!(
            c,
            '&' | '|' | ';' | '`' | '$' | '>' | '<' | '\n' | '\r' | '\0' | '(' | ')' | '{' | '}'
        )
    }) || input.contains("$(")
        || input.contains("${")
}

pub(crate) fn validate_result_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.is_ascii()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !name.starts_with('.')
        && name.ends_with(".txt")
}

// ─── Health Endpoint ────────────────────────────────────────────────

async fn health_check() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
    }))
}

/// Resolve the ArcticFox-compatible `POST /api/modules/<path>/run|check` route.
///
/// Returns `(module_path, rpc_method)`. A module path is itself
/// `category/name`, so the module name is everything between the leading
/// `modules` component and the trailing `run`/`check` action — the old matcher
/// required `segments[2] == "run"`, which only ever matched a single-segment
/// name and answered `ROUTE_NOT_FOUND` for `scanners/port_scan/run`.
///
/// `segments` is the path split on `/` with no leading empty component.
fn nested_module_route(segments: &[&str]) -> Option<(String, &'static str)> {
    // `modules`, at least one path component, and the action component.
    // (`modules/scanners/run` — a single-component name — is the historical
    // flat-module form and must keep resolving, hence the ≥3 bound.)
    if segments.len() < 3 || segments[0] != "modules" {
        return None;
    }
    let action = match *segments.last()? {
        "run" => "run_module",
        "check" => "check_module",
        _ => return None,
    };
    let module = segments[1..segments.len() - 1].join("/");
    if module.is_empty() {
        return None;
    }
    Some((module, action))
}

// ─── HTTP → JSON-RPC Adapter ────────────────────────────────────────
//
// Maps the REST surface (GET/POST/PUT/DELETE on `/api/<resource>[/<id>...]`)
// onto the existing `crate::ws::dispatch_rpc` handlers so we keep one
// canonical dispatch table for both transports.
//
// The middleware in `pq_middleware::pq_middleware` has already decrypted the
// body, restored the original semantic HTTP method (from `X-PQ-Method`), and
// scrubbed the PQ envelope headers by the time these handlers run.

fn rpc_status(code: &str) -> StatusCode {
    match code {
        "INVALID_INPUT"
        | "INVALID_OUTPUT_FILE"
        | "INVALID_JOB_ID"
        | "PARSE_ERROR"
        | "INVALID_PORT"
        | "INVALID_CONCURRENCY" => StatusCode::BAD_REQUEST,
        "NOT_FOUND" | "MODULE_NOT_FOUND" | "METHOD_NOT_FOUND" => StatusCode::NOT_FOUND,
        "SSRF_BLOCKED" | "SECURITY" => StatusCode::FORBIDDEN,
        "TENANT_REJECTED" => StatusCode::SERVICE_UNAVAILABLE,
        // Genuine capacity/limit conflicts the caller can retry later.
        "JOB_LIMIT" | "OPTION_LIMIT" | "SUB_LIMIT" | "SPOOL_BUSY" => StatusCode::CONFLICT,
        // A foreground module run that could not start because the run gate is
        // full: the caller retries (or switches to background), exactly like a
        // rate limit.
        "RUN_BUSY" => StatusCode::TOO_MANY_REQUESTS,
        // A foreground module run that outran its overall deadline.
        "RUN_TIMEOUT" => StatusCode::GATEWAY_TIMEOUT,
        "RATE_LIMIT" => StatusCode::TOO_MANY_REQUESTS,
        // Module / IO / serialization / persistence failures are server-side
        // runtime failures, not client conflicts. `OPTION_ERROR`/`TARGET_ERROR`/
        // `STORE_ERROR` mean "failed to persist", so they belong here (500), not
        // 409 — a 409 wrongly tells the client its request conflicts with state.
        "MODULE_ERROR" | "EXPORT_ERROR" | "SPOOL_ERROR" | "IO_ERROR" | "STORE_ERROR"
        | "OPTION_ERROR" | "TARGET_ERROR" | "SERIALIZE_ERROR" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

fn ok(value: Value) -> Response {
    Json(value).into_response()
}

fn err_resp(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": message, "code": code }))).into_response()
}

fn parse_query(query: &str) -> std::collections::BTreeMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// Run a single RPC call and turn its result into an HTTP response with a
/// uniform `{ data: ... }` envelope on success and `{ error, code }` on
/// failure. This is the single canonical shape every REST client sees.
async fn invoke_rpc(method: &str, params: Value) -> Response {
    match crate::ws::dispatch_rpc(method, &params).await {
        Ok(data) => ok(json!({ "data": data })),
        Err((code, msg)) => err_resp(rpc_status(&code), &code, &msg),
    }
}

/// The single catch-all `/api/{*tail}` handler. Parses the path tail,
/// method, query string, and JSON body into a `(rpc_method, params)` pair
/// and forwards to `crate::ws::dispatch_rpc`.
async fn api_dispatcher(
    method: Method,
    AxumPath(tail): AxumPath<String>,
    uri: Uri,
    axum::Extension(identity): axum::Extension<crate::pq_middleware::AuthenticatedIdentity>,
    body: Bytes,
) -> Response {
    let path = format!("/{}", tail.trim_start_matches('/'));
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let head = segments.first().copied().unwrap_or("");
    let sub = segments.get(1).copied();
    let third = segments.get(2).copied();

    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("API JSON parse error: {e}");
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "PARSE_ERROR",
                    "Request body is not valid JSON",
                );
            }
        }
    };
    // A non-object, non-null JSON body (array/string/number) cannot merge into
    // the params map — EXCEPT `POST /api/creds/import`, where ArcticFox sends a
    // raw JSON array of credentials. Reject all other non-object bodies cleanly.
    let is_creds_import = method.as_str() == "POST" && head == "creds" && sub == Some("import");
    let body_obj = match &body_value {
        Value::Object(o) => o.clone(),
        Value::Null => serde_json::Map::new(),
        Value::Array(_) if is_creds_import => serde_json::Map::new(),
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "PARSE_ERROR",
                "Request body must be a JSON object",
            );
        }
    };
    let query = parse_query(uri.query().unwrap_or(""));

    let mut params = serde_json::Map::new();

    macro_rules! merge_query {
        ($params:ident, $query:ident, [$($key:literal),* $(,)?]) => {
            $(
                if let Some(v) = $query.get($key) {
                    $params.insert($key.to_string(), Value::String(v.clone()));
                }
            )*
        };
    }
    macro_rules! merge_query_int {
        ($params:ident, $query:ident, [$($key:literal),* $(,)?]) => {
            $(
                if let Some(v) = $query.get($key).and_then(|s| s.parse::<u64>().ok()) {
                    $params.insert($key.to_string(), Value::Number(v.into()));
                }
            )*
        };
    }
    macro_rules! body_into_params {
        ($params:ident, $body:ident) => {
            for (k, v) in $body.iter() {
                $params.insert(k.clone(), v.clone());
            }
        };
    }

    let nested_run_route = nested_module_route(&segments);
    let rpc_method: &str = match (method.as_str(), head, sub, third) {
        // ── Module run / check with a NESTED module path ────────────
        //
        // `/api/modules/scanners/port_scan/run` was a ROUTE_NOT_FOUND before:
        // the single-segment arm below requires `segments[2] == "run"`, and a
        // module path is itself `category/name`, so every two-segment module —
        // most of the registry — was unreachable over the REST surface.
        ("POST", "modules", Some(_), _) if let Some((ref module_name, _)) = nested_run_route => {
            body_into_params!(params, body_obj);
            // The path value is inserted AFTER the body merge: previously the
            // body keys overwrote it, so `POST /api/modules/scanners/foo/run`
            // with body `{"module":"exploits/bar"}` ran `exploits/bar` and
            // attributed the run in the access log to `foo`.
            params.insert("module".to_string(), Value::String(module_name.clone()));
            // The action component is re-derived here rather than carried in the
            // guard binding.
            match segments[segments.len() - 1] {
                "run" => "run_module",
                _ => "check_module",
            }
        }
        // ── Health ──────────────────────────────────────────────────
        ("GET", "health", None, _) => "health",

        // ── Modules ─────────────────────────────────────────────────
        ("GET", "modules", None, _) => "list_modules",
        ("GET", "modules", Some("enriched"), _) => "list_modules_enriched",
        ("GET", "modules", Some("search"), _) => {
            merge_query!(params, query, ["q"]);
            "search_modules"
        }
        ("GET", "module", Some(_), _) => {
            // /api/module/<modulepath...> — everything after /module/ is the module path.
            let module_path = path.strip_prefix("/module/").unwrap_or("");
            params.insert("path".to_string(), Value::String(module_path.to_string()));
            "module_info"
        }

        // ── Run / Check / Honeypot ──────────────────────────────────
        ("POST", "run", None, _) => {
            body_into_params!(params, body_obj);
            "run_module"
        }
        ("POST", "run", Some("all"), _) | ("POST", "run_all", None, _) => {
            // There is no multi-module runner; these routes previously aliased
            // run_module (which needs a single `module`), so they advertised a
            // capability that does not exist. Be explicit rather than misleading.
            return err_resp(
                StatusCode::NOT_IMPLEMENTED,
                "NOT_IMPLEMENTED",
                "Multi-module run is not implemented. POST /api/run with an explicit `module` per request (enumerate via GET /api/modules and loop client-side).",
            );
        }
        ("POST", "honeypot-check", None, _) => {
            body_into_params!(params, body_obj);
            "honeypot_check"
        }

        // ── Target ──────────────────────────────────────────────────
        ("GET", "target", None, _) => "get_target",
        ("POST", "target", None, _) => {
            body_into_params!(params, body_obj);
            "set_target"
        }
        ("DELETE", "target", None, _) => "clear_target",

        // ── Options ─────────────────────────────────────────────────
        ("GET", "options", None, _) => "list_options",
        ("POST", "options", None, _) => {
            // set_option takes the multi-key body directly.
            body_into_params!(params, body_obj);
            "set_option"
        }
        ("DELETE", "options", None, _) => {
            let tenant_name = identity.client_name.clone();
            // Fail closed, same as the main dispatcher.
            if let Err(e) = crate::tenant::resolve_for(&tenant_name) {
                return err_resp(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "TENANT_REJECTED",
                    &e.to_string(),
                );
            }
            if body_obj.is_empty() {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "Request body must list at least one option key to delete",
                );
            }
            let mut deleted = Vec::new();
            let mut errors = Vec::new();
            for k in body_obj.keys() {
                let single = json!({ "key": k });
                let tn = tenant_name.clone();
                let result = crate::tenant::CURRENT_TENANT
                    .scope(tn, crate::ws::dispatch_rpc("delete_option", &single))
                    .await;
                match result {
                    Ok(v) => deleted.push(v),
                    Err((code, msg)) => errors.push(json!({"key": k, "code": code, "error": msg})),
                }
            }
            // If nothing was deleted and everything errored, surface a non-2xx
            // so a client can't mistake an all-failed delete for success.
            if deleted.is_empty() && !errors.is_empty() {
                let all_not_found = errors
                    .iter()
                    .all(|e| e.get("code").and_then(|c| c.as_str()) == Some("NOT_FOUND"));
                let status = if all_not_found {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::CONFLICT
                };
                return (
                    status,
                    Json(json!({ "data": { "deleted": deleted, "errors": errors } })),
                )
                    .into_response();
            }
            return ok(json!({
                "data": { "deleted": deleted, "errors": errors }
            }));
        }

        // ── Credentials ─────────────────────────────────────────────
        ("GET", "creds", None, _) => {
            merge_query!(params, query, ["host", "service", "search"]);
            merge_query_int!(params, query, ["limit", "offset"]);
            if let Some(v) = query.get("reveal")
                && (v == "1" || v.eq_ignore_ascii_case("true"))
            {
                params.insert("reveal".to_string(), Value::Bool(true));
            }
            "list_creds"
        }
        ("GET", "creds", Some("search"), _) => {
            merge_query!(params, query, ["q"]);
            "search_creds"
        }
        ("POST", "creds", None, _) => {
            body_into_params!(params, body_obj);
            "add_cred"
        }
        ("DELETE", "creds", None, _) => {
            body_into_params!(params, body_obj);
            "delete_cred"
        }
        ("POST", "creds", Some("import"), _) => {
            // ArcticFox sends a raw JSON array of credentials.
            // `body_into_params!` only works for objects; for arrays
            // we stash the whole value under the "credentials" key so
            // the handler can find it regardless of format.
            if let Some(_arr) = body_value.as_array() {
                params.insert("credentials".to_string(), body_value.clone());
            } else {
                body_into_params!(params, body_obj);
            }
            "creds_import"
        }
        ("POST", "creds", Some("clear"), _) => "clear_creds",

        // ── Hosts ───────────────────────────────────────────────────
        ("GET", "hosts", None, _) => {
            merge_query!(params, query, ["os", "search"]);
            merge_query_int!(params, query, ["limit", "offset"]);
            "list_hosts"
        }
        ("POST" | "PUT", "hosts", None, _) => {
            body_into_params!(params, body_obj);
            "add_host"
        }
        ("DELETE", "hosts", None, _) => {
            body_into_params!(params, body_obj);
            "delete_host"
        }
        ("POST", "hosts", Some("notes"), _) => {
            body_into_params!(params, body_obj);
            "add_host_note"
        }
        ("POST", "hosts", Some("clear"), _) => "clear_hosts",

        // ── Services ────────────────────────────────────────────────
        ("GET", "services", None, _) => {
            merge_query!(params, query, ["host", "search"]);
            merge_query_int!(params, query, ["port", "limit", "offset"]);
            "list_services"
        }
        ("POST", "services", None, _) => {
            body_into_params!(params, body_obj);
            "add_service"
        }
        ("DELETE", "services", None, _) => {
            body_into_params!(params, body_obj);
            "delete_service"
        }

        // ── Loot ────────────────────────────────────────────────────
        ("GET", "loot", None, _) => {
            merge_query!(params, query, ["host", "loot_type", "search"]);
            merge_query_int!(params, query, ["limit", "offset"]);
            "list_loot"
        }
        ("GET", "loot", Some("search"), _) => {
            merge_query!(params, query, ["q"]);
            "search_loot"
        }
        ("POST", "loot", None, _) => {
            body_into_params!(params, body_obj);
            "add_loot"
        }
        ("DELETE", "loot", None, _) => {
            body_into_params!(params, body_obj);
            "delete_loot"
        }
        ("POST", "loot", Some("clear"), _) => "clear_loot",

        // ── Workspace ───────────────────────────────────────────────
        ("GET", "workspace", None, _) => "get_workspace",
        ("POST", "workspace", None, _) => {
            body_into_params!(params, body_obj);
            "switch_workspace"
        }
        ("GET", "workspaces", None, _) => "list_workspaces",

        // ── Jobs ────────────────────────────────────────────────────
        ("GET", "jobs", None, _) => "list_jobs",
        ("POST", "jobs", Some("limit"), _) => {
            body_into_params!(params, body_obj);
            "set_job_limit"
        }
        ("GET", "jobs", Some(id), None) => {
            if let Ok(n) = id.parse::<u64>() {
                params.insert("id".to_string(), Value::Number(n.into()));
            } else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "job id must be numeric",
                );
            }
            merge_query_int!(params, query, ["from"]);
            "get_job"
        }
        ("DELETE", "jobs", Some(id), None) => {
            if let Ok(n) = id.parse::<u64>() {
                params.insert("id".to_string(), Value::Number(n.into()));
            } else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "job id must be numeric",
                );
            }
            "kill_job"
        }
        ("DELETE", "jobs", None, _) => {
            // Body-style {id: N} — accept either a number or a numeric string.
            if let Some(id_val) = body_obj.get("id") {
                if let Some(n) = id_val.as_u64() {
                    params.insert("id".to_string(), Value::Number(n.into()));
                } else if let Some(s) = id_val.as_str().and_then(|s| s.parse::<u64>().ok()) {
                    params.insert("id".to_string(), Value::Number(s.into()));
                } else {
                    return err_resp(StatusCode::BAD_REQUEST, "INVALID_INPUT", "invalid job id");
                }
            } else {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "INVALID_INPUT",
                    "job id is required",
                );
            }
            "kill_job"
        }

        // ── Spool ───────────────────────────────────────────────────
        ("GET", "spool", None, _) => "spool_status",
        ("POST", "spool", None, _) => {
            // Body shape: {action: "start"|"stop", filename?: ...}
            let action = body_obj
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match action {
                "start" => {
                    if let Some(f) = body_obj.get("filename") {
                        params.insert("filename".to_string(), f.clone());
                    }
                    "spool_start"
                }
                "stop" => "spool_stop",
                _ => {
                    return err_resp(
                        StatusCode::BAD_REQUEST,
                        "INVALID_INPUT",
                        "action must be 'start' or 'stop'",
                    );
                }
            }
        }

        // ── Results ─────────────────────────────────────────────────
        ("GET", "results", None, _) => "list_results",
        ("GET", "results", Some(name), None) => {
            params.insert("filename".to_string(), Value::String(name.to_string()));
            "get_result"
        }

        // ── Export ──────────────────────────────────────────────────
        ("GET", "export", None, _) => {
            merge_query!(params, query, ["format"]);
            "export"
        }

        // ── Shell (intentionally not exposed via REST until ACL design lands) ─
        ("POST", "shell", None, _) => {
            return err_resp(
                StatusCode::NOT_IMPLEMENTED,
                "NOT_IMPLEMENTED",
                "Shell-over-API is disabled; use individual RPC methods (set_target, run_module, …)",
            );
        }

        // ── Default: nothing matched ────────────────────────────────
        _ => {
            return err_resp(
                StatusCode::NOT_FOUND,
                "ROUTE_NOT_FOUND",
                &format!("No mapping for {} /api/{}", method, tail),
            );
        }
    };

    // Fail closed, mirroring the WS dispatch guard (ws.rs): only run under a
    // tenant that still resolves. `tenant::resolve()` silently falls back to the
    // process-global stores when the registry rejects a tenant (e.g. the
    // MAX_TENANTS cap is hit), which would otherwise let a REST caller read and
    // write another tenant's loot/creds/options/jobs.
    if let Err(e) = crate::tenant::resolve_for(&identity.client_name) {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "TENANT_REJECTED",
            &e.to_string(),
        );
    }
    crate::tenant::CURRENT_TENANT
        .scope(
            identity.client_name,
            invoke_rpc(rpc_method, Value::Object(params)),
        )
        .await
}

// ─── Server Entry Point ─────────────────────────────────────────────

pub(crate) async fn start_api_server(
    bind_address: &str,
    verbose: bool,
    host_key_path: &std::path::Path,
    authorized_keys_path: &std::path::Path,
    passphrase: Option<&str>,
) -> Result<()> {
    if verbose {
        tracing::info!("Starting API server in verbose mode");
    }
    // We don't refuse any bind address. The bootstrap path is gated by a
    // one-time enrollment token printed at startup (see /pq/register-key),
    // not by the bind interface — the token is the sole authority that
    // permits the very first authorized_keys entry.
    let host_identity =
        crate::pq_channel::HostIdentity::load_or_generate(host_key_path, passphrase)
            .context("Failed to load/generate PQ host key")?;

    let authorized_keys = crate::pq_channel::load_authorized_keys(authorized_keys_path)
        .context("Failed to load authorized keys")?;

    let pq_sessions = crate::pq_channel::new_session_store();

    let n_plugins = crate::commands::plugin_count();
    if n_plugins > 0 {
        eprintln!("{}", "[!] WARNING: Third-party plugins loaded. RustSploit is NOT responsible for third-party plugin behavior.".red().bold());
        eprintln!("[!] Loaded plugins: {}", n_plugins);
    }

    println!("Starting RustSploit WS server (PQ-encrypted)...");
    println!("Binding to: {}", bind_address);
    println!("Host key fingerprint: {}", host_identity.fingerprint());
    println!("Authorized clients: {}", authorized_keys.len());
    for key in &authorized_keys {
        println!(
            "  {} ({})",
            key.name,
            crate::pq_channel::fingerprint(&[
                &key.x25519_public,
                &key.mlkem_ek,
                &key.mceliece_public
            ])
        );
    }

    // Generate a one-time enrollment token. Operators bootstrap remote
    // clients by POSTing their PQ public keys to /pq/register-key with this
    // token. The token is printed at startup, held only in memory, and
    // consumed on first successful registration. Subsequent key changes
    // must use the established PQ session.
    //
    // It also EXPIRES: an operator who never bootstraps a client used to leave a
    // valid enrollment token sitting in the journal/scrollback (and in the
    // process memory) indefinitely, so anyone who later read the log could
    // register their own key. The consumption above makes it one-time; this TTL
    // bounds how long it is usable at all.
    let enrollment_token = crate::pq_channel::generate_enrollment_token();
    let enrollment_token_print = enrollment_token.clone();
    const ENROLLMENT_TOKEN_TTL_SECS: u64 = 900;

    let pq_state = Arc::new(crate::pq_middleware::PqSharedState {
        sessions: pq_sessions,
        host_identity: Arc::new(host_identity),
        authorized_keys: tokio::sync::RwLock::new(authorized_keys),
        authorized_keys_path: authorized_keys_path.to_path_buf(),
        handshake_rate_limiter: crate::pq_middleware::new_handshake_rate_limiter(),
        enrollment_token: tokio::sync::Mutex::new(Some(enrollment_token)),
    });

    // Expire the enrollment token after the TTL by dropping it from the shared
    // Bind the TCP listener BEFORE spawning background maintenance tasks so a
    // bind error (e.g. EADDRINUSE) never leaks background tasks retaining
    // `Arc<PqSharedState>`, and abort both tasks automatically when the server
    // exits via an RAII Drop guard.
    let listener = tokio::net::TcpListener::bind(bind_address)
        .await
        .context(format!("Failed to bind to {}", bind_address))?;

    struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            for handle in &self.0 {
                handle.abort();
            }
        }
    }

    let enrollment_expiry_state = pq_state.clone();
    let expiry_handle = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(ENROLLMENT_TOKEN_TTL_SECS)).await;
        let mut slot = enrollment_expiry_state.enrollment_token.lock().await;
        if slot.take().is_some() {
            tracing::info!(
                "enrollment token expired after {}s and is no longer accepted",
                ENROLLMENT_TOKEN_TTL_SECS
            );
            eprintln!(
                "{}",
                format!(
                    "[!] Enrollment token expired after {}s — register through an established PQ session instead.",
                    ENROLLMENT_TOKEN_TTL_SECS
                )
                .yellow()
            );
        }
    });

    let cleanup_sessions = pq_state.sessions.clone();
    let cleanup_rate_limiter = pq_state.handshake_rate_limiter.clone();
    let cleanup_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            let doomed: Vec<[u8; 16]> = {
                let store = cleanup_sessions.read().await;
                let mut out = Vec::new();
                for (id, sess_arc) in store.iter() {
                    if let Ok(sess) = sess_arc.try_lock()
                        && sess.last_activity.elapsed() >= std::time::Duration::from_secs(3600)
                    {
                        out.push(*id);
                    }
                }
                out
            };
            let removed_n = if !doomed.is_empty() {
                let mut store = cleanup_sessions.write().await;
                let mut n = 0usize;
                for id in &doomed {
                    let still_idle = match store.get(id) {
                        Some(sess_arc) => match sess_arc.try_lock() {
                            Ok(sess) => {
                                sess.last_activity.elapsed() >= std::time::Duration::from_secs(3600)
                            }
                            Err(e) => {
                                tracing::debug!(
                                    "pq session {id:02x?} busy during idle sweep ({e}) — keeping it"
                                );
                                false
                            }
                        },
                        None => false,
                    };
                    if still_idle && store.remove(id).is_some() {
                        n += 1;
                    }
                }
                n
            } else {
                0
            };
            if removed_n > 0 {
                let remaining = cleanup_sessions.read().await.len();
                tracing::info!(
                    "PQ session cleanup: removed {} idle sessions ({} remaining)",
                    removed_n,
                    remaining
                );
            }

            let mut limiter = cleanup_rate_limiter.lock().await;
            let window =
                std::time::Duration::from_secs(crate::pq_middleware::HANDSHAKE_RATE_WINDOW_SECS);
            limiter.retain(|_, timestamps| {
                timestamps.retain(|t| t.elapsed() < window);
                !timestamps.is_empty()
            });
        }
    });
    let bg_tasks = AbortOnDrop(vec![expiry_handle, cleanup_handle]);

    // The PQ middleware MUST be the outermost wrapper for /api/* so it can
    // see the encrypted body before any extractor tries to parse it. Mount
    // it as a `route_layer` so it only runs on the /api/* surface and not
    // on /health, /pq/handshake, /pq/ws which speak their own protocols.
    let api_router: Router = Router::new()
        .route(
            "/api/pq/revoke-key",
            post(crate::pq_middleware::revoke_key_handler),
        )
        .route("/api/{*tail}", any(api_dispatcher))
        .route_layer(axum::middleware::from_fn(
            crate::pq_middleware::pq_middleware,
        ));

    const MAX_REQUEST_BODY: usize = 2 * 1024 * 1024;

    let app = Router::new()
        .route("/health", get(health_check))
        .route(
            "/pq/handshake",
            post(crate::pq_middleware::handshake_handler),
        )
        .route(
            "/pq/register-key",
            post(crate::pq_middleware::register_key_handler),
        )
        .route("/pq/ws", get(crate::ws::ws_upgrade))
        .merge(api_router)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .layer(axum::Extension(pq_state))
        .layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()));

    let bound_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| bind_address.to_string());
    println!("Server running on http://{}", bound_addr);
    println!(
        "Transport: Post-Quantum encryption (ML-KEM-1024 + Classic McEliece + X25519 + ChaCha20-Poly1305)"
    );
    println!(
        "Endpoints: GET /health, POST /pq/handshake, POST /pq/register-key, GET /pq/ws, ALL /api/*"
    );
    println!();
    println!(
        "{}",
        "═══════════════════════════════════════════════════════════════".cyan()
    );
    println!(
        "{} {}",
        "ENROLLMENT TOKEN (one-time, expires in 15m):"
            .yellow()
            .bold(),
        enrollment_token_print.bright_white().bold()
    );
    println!(
        "{}",
        "Bootstrap a client by POSTing its PQ public keys + this".dimmed()
    );
    println!("{}", "token to POST /pq/register-key:".dimmed());
    println!(
        "{}",
        "  { token, name, x25519_pub, mlkem_ek, mceliece_pub }".dimmed()
    );
    println!(
        "{}",
        format!(
            "Valid for {}s or one successful registration, whichever comes first; \
             further key changes must use the established PQ session.",
            ENROLLMENT_TOKEN_TTL_SECS
        )
        .dimmed()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════════════════".cyan()
    );
    println!();

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .context("API server error")?;

    drop(bg_tasks);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A bare blocked destination under an UNLISTED prompt key must be rejected.
    ///
    /// The old heuristic only checked a value that was a URL or a `host:port`
    /// pair, so `{"callback": "127.0.0.1"}` — a bare IP under a key nobody
    /// listed — passed the filter untouched.
    #[tokio::test]
    async fn unlisted_key_bare_destination_is_checked() {
        for (key, value) in [
            ("callback", "127.0.0.1"),
            ("webhook", "169.254.169.254"),
            ("notify", "10.0.0.5"),
            ("junk", "metadata.google.internal"),
            ("junk", "192.168.1.1:8080"),
            ("junk", "http://127.0.0.1/x"),
            ("junk", "::1"),
        ] {
            let mut prompts = HashMap::new();
            prompts.insert(key.to_string(), value.to_string());
            let err = validate_prompt_destinations(&prompts)
                .await
                .expect_err("a bare blocked destination must be rejected"); // audit-allow: test
            assert_eq!(err.0, "SSRF_BLOCKED", "key {key} value {value}"); // audit-allow: test
        }
    }

    /// Ordinary string options must NOT be treated as destinations — the check
    /// only applies to values that could plausibly be one.
    #[tokio::test]
    async fn ordinary_prompt_values_are_not_destinations() {
        for (key, value) in [
            ("username", "admin"),
            ("loot_type", "config"),
            ("notes", "see report.v1.txt"),
            ("mode", "fast"),
            ("severity", "high"),
            ("path", "/etc/hosts"),
            ("ids", "1-100"),
        ] {
            let mut prompts = HashMap::new();
            prompts.insert(key.to_string(), value.to_string());
            let ok = validate_prompt_destinations(&prompts).await.is_ok();
            assert!(ok, "{key}={value} must not be treated as a destination"); // audit-allow: test
        }
    }

    /// A non-resolving string that merely looks like a hostname under an
    /// UNLISTED key is allowed through (nothing to connect to), while a value
    /// under a KNOWN destination key must resolve.
    #[tokio::test]
    async fn unresolvable_values_are_distinguished_by_key() {
        // An 80-character label cannot be a DNS name, so this fails to resolve
        // on any resolver (including a wildcard one) rather than by luck.
        let unresolvable = format!("{}.invalid", "a".repeat(80));
        let mut prompts = HashMap::new();
        prompts.insert("callback".to_string(), unresolvable.clone());
        let err = validate_prompt_destinations(&prompts)
            .await
            .expect_err("a destination key that will not resolve must fail"); // audit-allow: test
        assert_eq!(err.0, "TARGET_ERROR"); // audit-allow: test

        let mut prompts = HashMap::new();
        prompts.insert("notes".to_string(), unresolvable);
        let ok = validate_prompt_destinations(&prompts).await.is_ok();
        assert!(ok, "unresolvable value under unrelated key is not SSRF"); // audit-allow: test
    }

    /// A stored option value that is a destination runs through the same check
    /// as a request prompt — this is what closes the persisted-option SSRF hole.
    #[tokio::test]
    async fn option_destinations_are_validated() {
        let err = validate_option_destination("callback", "169.254.169.254")
            .await
            .expect_err("a blocked stored destination must be rejected"); // audit-allow: test
        assert_eq!(err.0, "SSRF_BLOCKED"); // audit-allow: test
        // A benign, non-destination option is untouched.
        let ok = validate_option_destination("timeout", "60").await.is_ok();
        assert!(ok); // audit-allow: test
    }

    #[tokio::test]
    async fn prompt_blocks_file_scheme_and_obfuscated_hosts() {
        for (key, value) in [
            ("url", "file:///etc/passwd"),
            ("notes", "file:///etc/shadow"),
            ("url", "http://metadata.google.internal./latest/meta-data"),
            ("url", "http://127.0.0.1.nip.io./"),
            ("url", "http://127.0.0.1\\@8.8.8.8/"),
            ("host", "2130706433"),
            ("host", "127.1"),
            ("host", "0x7f000001"),
            ("host", "224.0.0.1"),
            ("host", "240.0.0.1"),
        ] {
            let mut prompts = HashMap::new();
            prompts.insert(key.to_string(), value.to_string());
            let err = validate_prompt_destinations(&prompts)
                .await
                .expect_err(&format!("expected {key}={value} to be blocked")); // audit-allow: test
            assert_eq!(err.0, "SSRF_BLOCKED", "key {key} value {value}"); // audit-allow: test
        }
        assert!(is_target_like_key("target")); // audit-allow: test
        assert!(is_target_like_key("TARGET")); // audit-allow: test
        assert!(is_target_like_key("__TARGET")); // audit-allow: test
        assert!(contains_shell_metacharacters("abc\0def")); // audit-allow: test
    }

    /// The prompt key/value shape contract is shared with the MCP tool path.
    #[test]
    fn prompt_key_and_value_shape_contract() {
        assert!(validate_prompt_key_and_value("port", "8080").is_ok()); // audit-allow: test
        assert!(validate_prompt_key_and_value("output_file", "results.txt").is_ok()); // audit-allow: test
        // Non-alphanumeric keys are rejected (parity with the WS RPC path).
        assert!(validate_prompt_key_and_value("port-x", "8080").is_err()); // audit-allow: test
        assert!(validate_prompt_key_and_value("port.x", "8080").is_err()); // audit-allow: test
        assert!(validate_prompt_key_and_value("", "8080").is_err()); // audit-allow: test
        // Shell metacharacters are rejected.
        for bad in ["$(id)", "`id`", "a|b", "x;y", "${HOME}", "a\nb"] {
            let verdict = validate_prompt_key_and_value("cmd", bad);
            assert!(verdict.is_err(), "{bad:?} must be rejected"); // audit-allow: test
        }
    }

    /// The destination heuristic must recognise exactly the shapes that could
    /// carry a network destination — and nothing else.
    #[test]
    fn destination_shapes_are_recognised() {
        for dest in [
            "127.0.0.1",
            "169.254.169.254:80",
            "http://example.com/x",
            "https://10.0.0.1",
            "::1",
            "[::1]:8080",
            "metadata.google.internal",
            "host.example.com",
        ] {
            assert!(looks_like_destination(dest), "{dest} must be recognised"); // audit-allow: test
        }
        for not_dest in [
            "admin",
            "config",
            "v1.2",
            "2026-05-01",
            "/etc/passwd",
            "see report.v1.txt",
            "a.b c",
            "",
        ] {
            let recognized = looks_like_destination(not_dest);
            assert!(!recognized, "{not_dest:?} must not be recognised"); // audit-allow: test
        }
    }

    /// The pre-dispatch gate must reject a target whose RESOLVED address is in a
    /// blocked range, not just one whose name looks blocked.
    #[tokio::test]
    async fn pre_dispatch_validates_resolved_addresses() {
        // Loopback: blocked at the literal check, before any resolution.
        let err = ssrf_pre_dispatch("127.0.0.1")
            .await
            .expect_err("loopback must be blocked"); // audit-allow: test
        assert_eq!(err.0, "SSRF_BLOCKED"); // audit-allow: test
        // A mass-scan keyword resolves to nothing and is allowed through (the
        // module parses it itself).
        let ips = ssrf_pre_dispatch("random")
            .await
            .expect("a mass-scan keyword must pass the gate"); // audit-allow: test
        assert!(ips.is_empty()); // audit-allow: test
    }

    /// A NESTED module path must resolve to `run_module` / `check_module` with
    /// the full `category/name` path, instead of `ROUTE_NOT_FOUND`.
    #[test]
    fn nested_module_run_route() {
        let segs: Vec<&str> = "modules/scanners/port_scan/run".split('/').collect();
        let (module, method) = nested_module_route(&segs).expect("nested run route must resolve"); // audit-allow: test
        assert_eq!(module, "scanners/port_scan"); // audit-allow: test
        assert_eq!(method, "run_module"); // audit-allow: test
        let segs: Vec<&str> = "modules/exploits/ssh/brute/check".split('/').collect();
        let (module, method) = nested_module_route(&segs).expect("nested check route must resolve"); // audit-allow: test
        assert_eq!(module, "exploits/ssh/brute"); // audit-allow: test
        assert_eq!(method, "check_module"); // audit-allow: test
        // A single-segment name still resolves (the historical REST form).
        let segs: Vec<&str> = "modules/scanners/run".split('/').collect();
        let (module, method) =
            nested_module_route(&segs).expect("single-segment run route must resolve"); // audit-allow: test
        assert_eq!(module, "scanners"); // audit-allow: test
        assert_eq!(method, "run_module"); // audit-allow: test
        // Non-module routes and unknown actions are not this route.
        for path in [
            "modules/scanners/port_scan/reload",
            "target",
            "modules",
            "modules/scanners",
        ] {
            let segs: Vec<&str> = path.split('/').collect();
            let route = nested_module_route(&segs);
            assert!(
                route.is_none(),
                "{path} must not match the module-run route"
            ); // audit-allow: test
        }
    }

    /// The `output_file` guard must reject path traversal, path separators,
    /// NULs and leading-dot names.
    #[test]
    fn unsafe_output_file_is_rejected() {
        for bad in [
            "../escape",
            "/etc/passwd",
            "sub/dir.txt",
            "back\\slash",
            ".bashrc",
            ".ssh/authorized_keys",
        ] {
            let rejected = is_unsafe_output_file(bad);
            assert!(rejected, "{bad:?} should be rejected"); // audit-allow: test
        }
        for good in ["results.txt", "scan-2026-05-01.log", "out.csv"] {
            let accepted = !is_unsafe_output_file(good);
            assert!(accepted, "{good:?} should be accepted"); // audit-allow: test
        }
    }

    /// The SSRF candidate extractor must pull a bare host out of every shape
    /// a prompt value can take.
    #[test]
    fn ssrf_candidate_extraction() {
        let meta = extract_ssrf_candidate("http://169.254.169.254/latest/meta-data/");
        assert_eq!(meta.as_deref(), Some("169.254.169.254")); // audit-allow: test
        let hostport = extract_ssrf_candidate("169.254.169.254:80");
        assert_eq!(hostport.as_deref(), Some("169.254.169.254")); // audit-allow: test
        let userinfo = extract_ssrf_candidate("http://user:pw@example.com/x");
        assert_eq!(userinfo.as_deref(), Some("example.com")); // audit-allow: test
        // A bare IPv6 literal must not be truncated to ":".
        assert_eq!(extract_ssrf_candidate("::1").as_deref(), Some("::1")); // audit-allow: test
        assert_eq!(extract_ssrf_candidate("[::1]:8080").as_deref(), Some("::1")); // audit-allow: test
        assert_eq!(extract_ssrf_candidate("   ").as_deref(), None); // audit-allow: test
    }

    /// A prompt value carrying a blocked destination must be rejected — this
    /// is the check the REST/WS path used to skip entirely.
    #[tokio::test]
    async fn prompt_destinations_are_ssf_checked() {
        let mut prompts = HashMap::new();
        prompts.insert(
            "url".to_string(),
            "http://169.254.169.254/latest/".to_string(),
        );
        let err = validate_prompt_destinations(&prompts)
            .await
            .expect_err("metadata endpoint must be blocked"); // audit-allow: test
        assert_eq!(err.0, "SSRF_BLOCKED"); // audit-allow: test

        // Loopback is blocked too.
        let mut prompts = HashMap::new();
        prompts.insert("host".to_string(), "127.0.0.1".to_string());
        assert!(validate_prompt_destinations(&prompts).await.is_err()); // audit-allow: test

        // An unrelated, non-destination prompt value must NOT be rejected.
        let mut prompts = HashMap::new();
        prompts.insert("username".to_string(), "admin".to_string());
        assert!(validate_prompt_destinations(&prompts).await.is_ok()); // audit-allow: test
    }
}
