// src/utils/network.rs
//
// Network utility functions: honeypot detection, TCP connection with source port, etc.

use anyhow::Context;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use colored::Colorize;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use super::target::extract_ip_from_target;

// ============================================================
// SSRF DNS pinning (anti-rebinding)
// ============================================================
//
// The API/MCP SSRF guard (`crate::api::resolve_and_check`) resolves a target
// hostname and verifies none of the resolved IPs are blocked (cloud-metadata /
// link-local / loopback / RFC1918). Without pinning, the module re-resolves the
// hostname at connect time, so an attacker-controlled DNS name can return a
// public IP for the validation lookup and a blocked IP for the connect
// (DNS-rebinding / TOCTOU), bypassing the filter. To close that window,
// `resolve_and_check` records the validated IPs here via `pin_resolved_ips`, and
// every reqwest client built through `build_http_client_with` installs
// `PinningResolver`, which returns the pinned IPs for a pinned host (no
// re-resolution) and otherwise performs a standard system lookup. Pins expire
// after a short TTL. In shell mode the SSRF guard never runs, so the cache stays
// empty and the resolver always falls back — behaviour identical to reqwest's
// default GAI resolver.

const DNS_PIN_TTL: Duration = Duration::from_secs(30);

/// Hard cap on live pins. The 30 s TTL plus this cap keep the map bounded in
/// both axes: a long-lived API daemon that validates one hostname per request
/// cannot grow the cache past `MAX_DNS_PINS` entries even if it never idles
/// long enough for a TTL sweep to reclaim them.
const MAX_DNS_PINS: usize = 512;

type PinMap = std::collections::HashMap<String, (Vec<IpAddr>, std::time::Instant)>;

fn dns_pins() -> &'static std::sync::Mutex<PinMap> {
    static PINS: std::sync::OnceLock<std::sync::Mutex<PinMap>> = std::sync::OnceLock::new();
    PINS.get_or_init(|| std::sync::Mutex::new(PinMap::new()))
}

/// Canonical lookup key for a DNS pin.
///
/// The SSRF guard pins under whatever host string it extracted from the target
/// ("Example.COM.", "BÜcher.example"), while reqwest's `Resolve` callback is
/// handed the host as it appears in the parsed URL — IDNA-encoded punycode,
/// ASCII-lowercased, no trailing dot. Keying on the raw string therefore
/// misses: the pin never matches, `PinningResolver` falls back to a fresh
/// system lookup, and the exact DNS-rebinding TOCTOU this cache exists to
/// close is back open. Every read and write goes through this function so both
/// sides agree on one canonical form:
///
///   - surrounding brackets (`[::1]` → `::1`) are dropped,
///   - the DNS root anchor (trailing `.`) is dropped,
///   - ASCII case is folded,
///   - anything non-ASCII is IDNA-encoded (via `url`'s host parser — the same
///     code path reqwest uses), and
///   - anything the host parser rejects keeps the folded ASCII form.
pub(crate) fn canonical_pin_key(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    // A DNS root-anchored name and its bare form are the same name, so
    // `example.com.` and `example.com` must share one cache slot.
    let unfolded = unbracketed.trim_end_matches('.');
    let folded = unfolded.to_ascii_lowercase();
    // Canonicalize literal IP addresses (e.g. `0:0::1` and `[::1]` -> `::1`)
    // so every textual spelling of the same address shares one pin slot.
    match folded.parse::<IpAddr>() {
        Ok(ip) => return ip.to_string(),
        Err(e) => tracing::trace!("pin key '{folded}' is not a bare IP literal: {e}"),
    }
    // Not a parseable host (e.g. stray `_`, empty label): fall back to the
    // folded form so the key is still stable across pin and lookup.
    url::Host::parse(&folded).map_or_else(
        |_| folded.clone(),
        |host| match host {
            url::Host::Domain(domain) => domain,
            other => other.to_string(),
        },
    )
}

/// Record the SSRF-validated IPs for `host` (canonicalised hostname, no port)
/// so a subsequent HTTP connect to that hostname uses exactly these addresses,
/// preventing a DNS-rebinding TOCTOU between the SSRF check and the connect.
pub(crate) fn pin_resolved_ips(host: &str, ips: &[IpAddr]) {
    let key = canonical_pin_key(host);
    if key.is_empty() || ips.is_empty() {
        return;
    }
    // Recover from a poisoned lock rather than dropping the pin: the map is still
    // logically valid after another thread panicked, and silently skipping the
    // insert would leave the host unpinned (re-resolved at connect → the very
    // rebind window we are closing). The data is non-secret, so reusing it is safe.
    let mut m = dns_pins()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Evict stale entries first so a long-lived daemon scanning many hostnames
    // can't grow the map without bound. `retain` always passes the key; we keep
    // an entry iff its pin is still within the TTL.
    m.retain(|_host, entry| {
        let (_ips, pinned_at) = entry;
        pinned_at.elapsed() < DNS_PIN_TTL
    });
    // Then enforce the hard entry cap. The oldest pin is evicted first — it is
    // the closest to expiry and therefore the least likely to still be needed.
    // Each eviction is O(n) over ≤ MAX_DNS_PINS entries and happens only while
    // the map is full, so the amortised cost per insert is negligible.
    while m.len() >= MAX_DNS_PINS {
        let oldest = m
            .iter()
            .min_by_key(|(_k, (_ips, pinned_at))| *pinned_at)
            .map(|(k, _v)| k.clone());
        match oldest {
            Some(k) => {
                m.remove(&k);
            }
            None => break,
        }
    }
    m.insert(key, (ips.to_vec(), std::time::Instant::now()));
}

/// Return the pinned IPs for `host` if the pin is still fresh.
fn pinned_ips(host: &str) -> Option<Vec<IpAddr>> {
    // Recover a poisoned lock (see pin_resolved_ips) so a fresh pin is still
    // honoured rather than silently falling back to re-resolution.
    let m = dns_pins()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (ips, t) = m.get(&canonical_pin_key(host))?;
    (t.elapsed() < DNS_PIN_TTL).then(|| ips.clone())
}

/// reqwest DNS resolver that honours SSRF-validated pins and otherwise performs
/// a standard system lookup (matching reqwest's default behaviour).
#[derive(Debug, Clone, Copy)]
struct PinningResolver;

impl reqwest::dns::Resolve for PinningResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if let Some(ips) = pinned_ips(&host) {
                // Port 0 — reqwest substitutes the URL/scheme port per the
                // `Resolve` trait contract.
                let addrs: reqwest::dns::Addrs =
                    Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            // Not pinned: ordinary system resolution.
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0u16))
                .await?
                .collect();
            let addrs: reqwest::dns::Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// True if a non-blocking `connect()` returned the platform's "in progress"
/// indicator (Unix: EINPROGRESS, Windows: WSAEWOULDBLOCK → ErrorKind::WouldBlock).
/// Used to distinguish a real connect failure from the expected async-pending
/// state when binding a source port via socket2.
#[inline]
fn is_in_progress(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    {
        let einprogress = libc::EINPROGRESS; // audit-allow: non-blocking connect EINPROGRESS errno
        if e.raw_os_error() == Some(einprogress) {
            return true;
        }
    }
    false
}

/// P1-4: gate destructive DoS modules so an operator can't accidentally
/// flood `127.0.0.1`, RFC1918 ranges, or cloud-metadata addresses.
///
/// Returns `Ok(())` if the target is fine to attack. If the target resolves
/// to a blocked range, prints a strong warning and forces an explicit
/// "I HAVE AUTHORIZATION" prompt; if the operator can't produce that, we
/// return an error and the module bails before sending a single packet.
///
/// Modules call this once at the top of `run()` after they've parsed the
/// target. Mass-scan / random-IP / file-list targets are intentionally not
/// passed in here — those have their own per-IP gates downstream.
pub(crate) async fn assert_dos_target_authorized(target: &str) -> anyhow::Result<()> {
    // Resolve the target and inspect every resolved address, not just the
    // literal string. `is_blocked_target` alone misses a hostname (or an
    // encoded-IP literal like the decimal form of 127.0.0.1) that *resolves*
    // to a loopback/RFC1918/metadata address — the warning text even says
    // "resolves to", so the check must actually resolve.
    //
    // `resolve_and_check` returns Ok when the target resolves with no blocked
    // addresses, an Err containing "blocked" when the literal target or any
    // resolved address is blocked, and a DNS-failure Err otherwise. A transient
    // DNS failure is NOT treated as authorization-required: the flood cannot
    // reach an unresolvable host, so gating on it would only false-positive.
    let blocked = matches!(
        crate::api::resolve_and_check_typed(target).await,
        Err(crate::api::SsrfCheckError::Blocked(_))
    );
    if !blocked {
        return Ok(());
    }
    crate::mprintln!("{}", "!!! DoS TARGET WARNING !!!".on_red().white().bold());
    crate::mprintln!(
        "{}",
        format!(
            "Target {} resolves to a private / loopback / metadata address.",
            target
        )
        .red()
        .bold()
    );
    crate::mprintln!(
        "{}",
        "Flooding this address can take down YOUR OWN infrastructure or hit cloud metadata services.".red()
    );
    let confirm = crate::utils::cfg_prompt_required(
        "dos_target_ack",
        "Type 'I HAVE AUTHORIZATION' to proceed against this target",
    )
    .await?;
    if confirm.trim() != "I HAVE AUTHORIZATION" {
        anyhow::bail!(
            "DoS target authorization not confirmed — aborting before any packets are sent."
        );
    }
    Ok(())
}

/// Get the globally configured source port (from `setg source_port` or `set source_port`).
/// Returns `None` if not set or invalid.
pub(crate) async fn get_global_source_port() -> Option<u16> {
    crate::tenant::resolve()
        .global_options()
        .get("source_port")
        .await
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
}

/// Synchronous version of `get_global_source_port` for use in blocking contexts.
/// Uses `try_read()` which returns immediately without awaiting.
pub(crate) fn get_global_source_port_sync() -> Option<u16> {
    crate::tenant::resolve()
        .global_options()
        .try_get("source_port")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
}

/// Format a host (IPv4, IPv6, or hostname) and port as `host:port` or `[ipv6]:port`.
/// Safe for bare IPv6 literals (`2001:db8::1`), bracketed IPv6 (`[2001:db8::1]`),
/// IPv4 addresses, and hostnames.
pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if is_ipv6_literal(bare) {
        format!("[{}]:{}", bare, port)
    } else {
        format!("{}:{}", bare, port)
    }
}

/// True only for an address that really is an IPv6 literal.
///
/// The old test was `bare.contains(':')`, which also matched a Bluetooth
/// device address (`AA:BB:CC:DD:EE:FF`) and an already-ported host
/// (`example.com:8080`), wrapping both in brackets and turning them into a
/// string `lookup_host` can never parse. Only a genuine IPv6 literal — with or
/// without a zone index (`fe80::1%eth0`) — is bracketed.
fn is_ipv6_literal(bare: &str) -> bool {
    if bare.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    // A scoped/zoned literal (`fe80::1%eth0`) is not accepted by
    // `Ipv6Addr::from_str` (it rejects the scope) but still needs brackets or
    // the port is swallowed into the address part.
    bare.contains(':')
        && bare
            .split_once('%')
            .map(|(addr, _zone)| !addr.is_empty() && addr.parse::<Ipv6Addr>().is_ok())
            .unwrap_or(false)
}

/// Bind a TCP socket to an explicit local `port` (with `SO_REUSEADDR` and, on
/// Linux, `SO_REUSEPORT` so concurrent probes sharing a source port to distinct
/// destinations succeed) and perform a non-blocking connect with `timeout`.
async fn connect_addr_with_bound_source(
    addr: SocketAddr,
    timeout: Duration,
    port: u16,
) -> std::io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };

    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(std::io::Error::other)?;

    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if let Err(e) = socket.set_reuse_port(true) {
        tracing::debug!("set_reuse_port on TCP source-port socket failed: {e}");
    }
    socket.set_nonblocking(true)?;

    let bind_addr = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    };
    socket.bind(&bind_addr.into())?;

    // Initiate non-blocking connect — returns EINPROGRESS on success.
    // Surface anything else (EACCES from a privileged source port,
    // EAFNOSUPPORT, etc.) so the caller doesn't block forever on writable().
    if let Err(e) = socket.connect(&addr.into())
        && !is_in_progress(&e)
    {
        return Err(e);
    }
    let std_stream: std::net::TcpStream = socket.into(); // audit-allow: socket2 to tokio TcpStream bridge
    let stream = TcpStream::from_std(std_stream)?;

    tokio::time::timeout(timeout, stream.writable())
        .await
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("Connection timed out: {e}"),
            )
        })??;

    if let Some(err) = stream.take_error()? {
        return Err(err);
    }

    Ok(stream)
}

/// Resolve `addr` with a bounded timeout and return up to `MAX_RESOLVED_ADDRS`
/// candidate `SocketAddr`s. Honours SSRF DNS pins recorded by `pin_resolved_ips`
/// so TCP/UDP connect helpers cannot be re-bound to a blocked address after
/// validation.
async fn resolve_addrs_bounded(addr: &str, timeout: Duration) -> std::io::Result<Vec<SocketAddr>> {
    const MAX_RESOLVED_ADDRS: usize = 16;
    if let Some((host_part, port_str)) = addr.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && let Some(ips) = pinned_ips(host_part)
    {
        let pinned: Vec<SocketAddr> = ips
            .into_iter()
            .take(MAX_RESOLVED_ADDRS)
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        if !pinned.is_empty() {
            return Ok(pinned);
        }
    }
    let dns_timeout = timeout.max(Duration::from_secs(5));
    let iter = tokio::time::timeout(dns_timeout, tokio::net::lookup_host(addr))
        .await
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("DNS resolution timed out for '{}': {e}", addr),
            )
        })?
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let addrs: Vec<SocketAddr> = iter.take(MAX_RESOLVED_ADDRS).collect();
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Cannot resolve address: {}", addr),
        ));
    }
    Ok(addrs)
}

/// Resolve `host`/`port` into candidate `SocketAddr`s.
///
/// The host may be a bare IPv6 literal (`2001:db8::1`), an already-bracketed
/// IPv6 literal (`[2001:db8::1]`), an IPv4 address, or a hostname. It goes
/// through [`format_host_port`] first, because the naive
/// `format!("{}:{}", host, port)` produces `2001:db8::1:80` — which
/// `lookup_host` cannot parse (a bare IPv6 literal already contains colons) —
/// and would break every IPv6 target that took that path.
///
/// Uses the same bounded-timeout resolver as the connect helpers, so a
/// blackholed DNS server cannot hang a scan.
pub(crate) async fn resolve_host_port(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    resolve_addrs_bounded(&format_host_port(host, port), Duration::from_secs(5)).await
}

/// Resolve `host`/`port` to a single `SocketAddr`, taking the first candidate.
/// Convenience wrapper over [`resolve_host_port`] for callers that need one
/// address (the UDP scanners probe one remote endpoint per socket).
pub(crate) async fn resolve_host_port_one(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    match resolve_host_port(host, port).await?.into_iter().next() {
        Some(addr) => Ok(addr),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("No address candidates for {}:{}", host, port),
        )),
    }
}

/// Compute per-candidate connect budget given an overall deadline and remaining
/// address count so a single blackholed address doesn't starve the next one.
fn per_candidate_timeout(
    deadline: tokio::time::Instant,
    remaining_addrs: usize,
) -> Option<Duration> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return None;
    }
    let remaining = deadline.saturating_duration_since(now);
    if remaining_addrs <= 1 {
        Some(remaining)
    } else {
        let denom = u32::try_from(remaining_addrs).unwrap_or(u32::MAX);
        let fair_share = remaining / denom;
        Some(fair_share.max(Duration::from_millis(250)).min(remaining))
    }
}

/// Create a TCP connection to `addr` with an optional source port binding.
/// Checks the global `source_port` option automatically.
/// Falls back to OS-assigned source port if none is configured.
pub(crate) async fn tcp_connect(addr: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    tcp_connect_with_source(addr, timeout, get_global_source_port().await).await
}

/// Create a TCP connection to `addr` with an explicit source port override.
/// If `source_port` is `None`, uses the global option or OS-assigned port.
pub(crate) async fn tcp_connect_with_source(
    addr: &str,
    timeout: Duration,
    source_port: Option<u16>,
) -> std::io::Result<TcpStream> {
    // Resolve the source port: explicit arg > global option > OS-assigned
    let src_port = match source_port {
        Some(_) => source_port,
        None => get_global_source_port().await,
    };

    // Fast path: a literal `ip:port` needs no DNS lookup. Handle the failure
    // explicitly rather than with a bare `if let Ok(..)`, so a refused-parse
    // falls through to the resolver below (and never silently looks like a
    // resolved address).
    match addr.parse::<SocketAddr>() {
        Ok(sa) => return tcp_connect_addr_with_resolved_source(sa, timeout, src_port).await,
        Err(e) => tracing::trace!(addr, "not a literal SocketAddr, falling back to DNS: {}", e),
    }

    let addrs = resolve_addrs_bounded(addr, timeout).await?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "all addresses failed",
    );
    for (idx, &sa) in addrs.iter().enumerate() {
        let Some(slice_timeout) = per_candidate_timeout(deadline, addrs.len() - idx) else {
            last_err = std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Connection timed out across resolved addresses",
            );
            break;
        };
        match tcp_connect_addr_with_resolved_source(sa, slice_timeout, src_port).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn tcp_connect_addr_with_resolved_source(
    addr: SocketAddr,
    timeout: Duration,
    src_port: Option<u16>,
) -> std::io::Result<TcpStream> {
    // io_uring connect path — only when no source port is needed (the ring
    // service uses tokio_uring::net::TcpStream::connect which doesn't support
    // socket2-level source port binding).
    #[cfg(all(target_os = "linux", feature = "io_uring"))]
    {
        if src_port.is_none()
            && let Some(result) = crate::utils::uring_connect::connect(addr, timeout).await
        {
            return result.and_then(|std_stream| {
                std_stream.set_nonblocking(true)?;
                TcpStream::from_std(std_stream).map_err(|e| {
                    std::io::Error::other(format!("io_uring stream conversion failed: {e}"))
                })
            });
        }
    }

    if let Some(port) = src_port {
        connect_addr_with_bound_source(addr, timeout, port).await
    } else {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("Connection timed out: {e}"),
            )),
        }
    }
}

/// Create a TCP connection to a resolved `SocketAddr` with optional source port binding.
/// Skips DNS resolution — use this when you already have an IP address.
/// Under the `io_uring` feature (no source port configured), routes the connect
/// through the dedicated io_uring ring service for lower CPU and higher throughput.
#[inline]
pub(crate) async fn tcp_connect_addr(
    addr: SocketAddr,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let src_port = get_global_source_port().await;
    tcp_connect_addr_with_resolved_source(addr, timeout, src_port).await
}

/// Like [`tcp_connect_addr`] but with an explicit source port override.
/// When `source_port` is `None`, delegates to [`tcp_connect_addr`] (uses global
/// option, routes through io_uring when available).
/// When `source_port` is `Some(port)`, binds to that port via socket2 then
/// performs a non-blocking connect + writable check.
pub(crate) async fn tcp_connect_addr_with_source(
    addr: SocketAddr,
    timeout: Duration,
    source_port: Option<u16>,
) -> std::io::Result<TcpStream> {
    let Some(port) = source_port else {
        return tcp_connect_addr(addr, timeout).await;
    };
    connect_addr_with_bound_source(addr, timeout, port).await
}

/// Quick TCP port open check with global source port support.
/// Uses zero-alloc SocketAddr path — no format!() or DNS resolution.
#[inline]
pub(crate) async fn tcp_port_open(ip: std::net::IpAddr, port: u16, timeout: Duration) -> bool {
    let src_port = get_global_source_port().await;
    // Under the `io_uring` feature, the no-source-port probe (the mass-scan
    // common case) is routed to the dedicated io_uring connect service, which
    // drives many connects on one ring instead of a connect()/writable()
    // syscall pair per host. A `None` verdict means the ring couldn't answer
    // definitively (service down / ring-level failure) — self-heal on the
    // tokio path below. Source-port binding always uses the socket2/tokio path.
    #[cfg(all(target_os = "linux", feature = "io_uring"))]
    {
        if src_port.is_none()
            && let Some(open) =
                crate::utils::uring_connect::probe(SocketAddr::new(ip, port), timeout).await
        {
            return open;
        }
    }
    tcp_connect_addr_with_resolved_source(SocketAddr::new(ip, port), timeout, src_port)
        .await
        .is_ok()
}

/// Convenience wrapper: resolve a "host:port" string (or bare IP+port) via
/// `ToSocketAddrs` and then delegate to [`tcp_connect_addr`]. Exploit modules
/// that accept hostnames from user input should prefer this over raw
/// `TcpStream::connect(&str)` so they still get source-port binding and
/// consistent EINPROGRESS handling.
///
/// DNS resolution results are cached with a 30-second TTL, so repeated connects
/// to the same hostname during a mass scan avoid re-resolution.
pub(crate) async fn tcp_connect_str(
    addr_str: &str,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    use std::collections::HashMap;
    use std::sync::LazyLock;
    use std::time::Instant;
    use tokio::sync::Mutex;

    // Fast path: a literal `ip:port` needs no cache lock or DNS lookup.
    match addr_str.parse::<SocketAddr>() {
        Ok(sa) => return tcp_connect_addr(sa, timeout).await,
        Err(e) => {
            tracing::trace!(
                addr_str,
                "not a literal SocketAddr, resolving via DNS: {}",
                e
            )
        }
    }

    // SSRF DNS pins take precedence over the generic DNS cache so a fresh
    // API/MCP pin is always honoured immediately.
    if let Some((host_part, port_str)) = addr_str.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && let Some(ips) = pinned_ips(host_part)
    {
        let src_port = get_global_source_port().await;
        let deadline = tokio::time::Instant::now() + timeout;
        let mut last_err = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "all pinned addresses failed",
        );
        for (idx, ip) in ips.iter().enumerate() {
            let sa = SocketAddr::new(*ip, port);
            let Some(slice_timeout) = per_candidate_timeout(deadline, ips.len() - idx) else {
                last_err = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Connection timed out across pinned addresses",
                );
                break;
            };
            match tcp_connect_addr_with_resolved_source(sa, slice_timeout, src_port).await {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    tracing::trace!(addr_str, candidate = %sa, "tcp_connect_str pinned candidate failed: {}", e);
                    last_err = e;
                }
            }
        }
        return Err(last_err);
    }

    type DnsCacheMap = HashMap<String, (Instant, Vec<SocketAddr>)>;
    static DNS_CACHE: LazyLock<Mutex<DnsCacheMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));
    const DNS_TTL: Duration = Duration::from_secs(30);
    const MAX_DNS_CACHE_ENTRIES: usize = 4096;

    let cache_key = addr_str.trim().to_ascii_lowercase();
    let addrs = {
        let cached = {
            let mut cache = DNS_CACHE.lock().await;
            if let Some((t, addrs)) = cache.get(&cache_key) {
                if t.elapsed() < DNS_TTL {
                    Some(addrs.clone())
                } else {
                    cache.remove(&cache_key);
                    None
                }
            } else {
                None
            }
        };

        if let Some(addrs) = cached {
            addrs
        } else {
            let resolved = resolve_addrs_bounded(addr_str, timeout).await?;
            let mut cache = DNS_CACHE.lock().await;
            if cache.len() >= MAX_DNS_CACHE_ENTRIES {
                cache.retain(|_, (t, _)| t.elapsed() < DNS_TTL);
                if cache.len() >= MAX_DNS_CACHE_ENTRIES {
                    // Cache still full with fresh entries: drop the oldest entry.
                    if let Some(oldest_key) = cache
                        .iter()
                        .min_by_key(|(_, (t, _))| *t)
                        .map(|(k, _)| k.clone())
                    {
                        cache.remove(&oldest_key);
                    }
                }
            }
            cache.insert(cache_key, (Instant::now(), resolved.clone()));
            resolved
        }
    };
    let src_port = get_global_source_port().await;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_err = std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "all addresses failed",
    );
    for (idx, &sa) in addrs.iter().enumerate() {
        let Some(slice_timeout) = per_candidate_timeout(deadline, addrs.len() - idx) else {
            last_err = std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Connection timed out across resolved addresses",
            );
            break;
        };
        match tcp_connect_addr_with_resolved_source(sa, slice_timeout, src_port).await {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                tracing::trace!(addr_str, candidate = %sa, "tcp_connect_str candidate failed: {}", e);
                last_err = e;
            }
        }
    }
    Err(last_err)
}

type BlockingTcpStream = std::net::TcpStream; // audit-allow: canonical blocking TCP wrapper
type BlockingUdpSocket = std::net::UdpSocket; // audit-allow: canonical blocking UDP wrapper

/// Blocking TCP connection with automatic global source port binding.
/// Drop-in replacement for `std::net::TcpStream::connect_timeout()`.
/// Used by SSH modules, blocking protocol modules (SMTP, POP3, Heartbleed, etc.).
/// Under the `io_uring` feature (no source port configured), routes through the
/// dedicated io_uring ring service via a blocking bridge for lower CPU.
pub(crate) fn blocking_tcp_connect(
    addr: &SocketAddr,
    timeout: Duration,
) -> std::io::Result<BlockingTcpStream> {
    blocking_tcp_connect_with_source(addr, timeout, get_global_source_port_sync())
}

/// Blocking TCP connection with explicit source port override.
pub(crate) fn blocking_tcp_connect_with_source(
    addr: &SocketAddr,
    timeout: Duration,
    source_port: Option<u16>,
) -> std::io::Result<BlockingTcpStream> {
    let src_port = source_port.or_else(get_global_source_port_sync);

    // io_uring blocking path — bridge synchronous connect to the ring service
    // when no source port is configured. Falls back to std TcpStream on None.
    #[cfg(all(target_os = "linux", feature = "io_uring"))]
    {
        if src_port.is_none()
            && let Some(result) = crate::utils::uring_connect::blocking_connect(*addr, timeout)
        {
            return result;
        }
    }

    if let Some(port) = src_port {
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };

        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        if let Err(e) = socket.set_reuse_port(true) {
            tracing::debug!("set_reuse_port on blocking TCP source-port socket failed: {e}");
        }

        let bind_addr = if addr.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
        };
        socket.bind(&bind_addr.into())?;
        socket.connect_timeout(&(*addr).into(), timeout)?;

        Ok(socket.into())
    } else {
        std::net::TcpStream::connect_timeout(addr, timeout) // audit-allow: canonical blocking TCP wrapper for spawn_blocking callers
    }
}

/// Async UDP socket with automatic global source port binding.
/// Pass `Some(ip)` to select IPv4 vs IPv6 address family; `None` defaults to IPv4.
pub(crate) async fn udp_bind(target_ip: Option<IpAddr>) -> std::io::Result<tokio::net::UdpSocket> {
    let is_v6 = matches!(target_ip, Some(IpAddr::V6(_)));
    let any_addr: IpAddr = if is_v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let domain = if is_v6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };

    if let Some(port) = get_global_source_port().await {
        let bind_addr = SocketAddr::new(any_addr, port);
        // Try binding to the source port, fall back to SO_REUSEPORT on failure
        match tokio::net::UdpSocket::bind(bind_addr).await {
            Ok(sock) => return Ok(sock),
            Err(e) => {
                tracing::debug!(
                    bind = %bind_addr,
                    "UDP plain bind failed ({}), retrying with SO_REUSEADDR/SO_REUSEPORT",
                    e
                );
                let socket = socket2::Socket::new(
                    domain,
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                socket.set_reuse_address(true)?;
                #[cfg(target_os = "linux")]
                socket.set_reuse_port(true)?;
                socket.set_nonblocking(true)?;
                socket.bind(&bind_addr.into())?;
                let std_sock: std::net::UdpSocket = socket.into(); // audit-allow: socket2 to tokio UdpSocket bridge
                return tokio::net::UdpSocket::from_std(std_sock);
            }
        }
    }
    tokio::net::UdpSocket::bind(SocketAddr::new(any_addr, 0)).await
}

/// Blocking UDP socket with automatic global source port binding.
/// Pass `Some(ip)` to select IPv4 vs IPv6 address family; `None` defaults to IPv4.
pub(crate) fn blocking_udp_bind(target_ip: Option<IpAddr>) -> std::io::Result<BlockingUdpSocket> {
    let is_v6 = matches!(target_ip, Some(IpAddr::V6(_)));
    let any_addr: IpAddr = if is_v6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let domain = if is_v6 {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };

    if let Some(port) = get_global_source_port_sync() {
        let bind_addr = SocketAddr::new(any_addr, port);
        let socket =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        socket.set_reuse_port(true)?;
        socket.bind(&bind_addr.into())?;
        return Ok(socket.into());
    }
    std::net::UdpSocket::bind(SocketAddr::new(any_addr, 0)) // audit-allow: canonical blocking UDP wrapper for spawn_blocking callers
}

/// Optional knobs for [`build_http_client_with`]. Use `HttpClientOpts::permissive()`
/// for the standard pentest client that respects `--strict-tls`.
#[derive(Clone)]
pub(crate) struct HttpClientOpts {
    /// Enable persistent cookie jar across requests on the same client.
    pub cookie_store: bool,
    /// Follow HTTP 3xx redirects (reqwest default is 10-hop; we default to OFF
    /// so exploit modules see the raw response they asked for).
    pub follow_redirects: bool,
    /// Override the default User-Agent header.
    pub user_agent: Option<String>,
    /// Default headers applied to every request from this client.
    pub default_headers: Option<reqwest::header::HeaderMap>,
    /// Disable TLS cert verification. SECURE DEFAULT: `false` — certificates
    /// are verified unless a caller explicitly opts out via `permissive()` /
    /// `permissive_unconditional()` or by setting this field. The doc comment
    /// used to claim the default was `true`, which made `..Default::default()`
    /// read as permissive while `#[derive(Default)]` quietly supplied `false`;
    /// the explicit `Default` impl below pins the secure value so the doc and
    /// the code cannot drift apart again.
    pub accept_invalid_certs: bool,
    /// Disable TLS hostname verification on top of cert verification —
    /// useful when targets present a cert valid for the wrong hostname
    /// (common on devices with self-signed certs hardcoded to a vendor
    /// hostname). Independent of `accept_invalid_certs` per reqwest's API.
    pub accept_invalid_hostnames: bool,
    /// Override `pool_max_idle_per_host` (reqwest default: usize::MAX). DoS
    /// modules and high-concurrency scanners can pass a smaller cap, or
    /// `Some(0)` to fully disable the connection pool.
    pub pool_max_idle_per_host: Option<usize>,
    /// Override `pool_idle_timeout` (reqwest default: ~90s) — how long an idle
    /// keep-alive connection is retained before being reaped. The cached
    /// permissive client sets a shorter timeout so a long full-internet sweep
    /// doesn't accumulate idle connections to huge numbers of distinct hosts.
    /// `None` keeps reqwest's default.
    pub pool_idle_timeout: Option<Duration>,
}

impl Default for HttpClientOpts {
    /// Secure default: certificate verification stays ON. Callers that need
    /// permissive TLS must ask for it by name (`permissive()`,
    /// `permissive_unconditional()`, or the struct literal).
    fn default() -> Self {
        Self {
            cookie_store: false,
            follow_redirects: false,
            user_agent: None,
            default_headers: None,
            accept_invalid_certs: false,
            accept_invalid_hostnames: false,
            pool_max_idle_per_host: None,
            pool_idle_timeout: None,
        }
    }
}

impl HttpClientOpts {
    /// Convenience: lab-permissive HTTP client — accepts self-signed certs.
    ///
    /// P0-2: when the operator launched with `--strict-tls`, this returns a
    /// strict-TLS configuration instead. Modules that genuinely need
    /// permissive TLS (e.g. testing a self-signed Fortinet appliance on a
    /// closed lab network) should construct `HttpClientOpts` directly with
    /// the explicit field set, or call `permissive_unconditional()` below.
    pub(crate) fn permissive() -> Self {
        Self {
            accept_invalid_certs: !get_global_strict_tls(),
            ..Default::default()
        }
    }

    /// Convenience: full pentest-permissive — invalid certs + invalid
    /// hostnames + cookie jar. Same `--strict-tls` honoring as
    /// `permissive()`.
    pub(crate) fn pentest_session() -> Self {
        let lab_mode = !get_global_strict_tls();
        Self {
            accept_invalid_certs: lab_mode,
            accept_invalid_hostnames: lab_mode,
            cookie_store: true,
            ..Default::default()
        }
    }

    /// Force-permissive — ignores `--strict-tls`. Use only for modules that
    /// literally cannot work without permissive TLS (e.g. talking to a
    /// device that hardcodes a vendor-issued self-signed cert with the
    /// wrong hostname). Document the reason at the call site.
    pub(crate) fn permissive_unconditional() -> Self {
        Self {
            accept_invalid_certs: true,
            accept_invalid_hostnames: true,
            cookie_store: true,
            ..Default::default()
        }
    }
}

/// P0-2 strict-TLS toggle. Set once at startup from the CLI flag; consulted
/// every time a module asks for a "permissive" client. `Lazy<AtomicBool>`
/// keeps the read path branchless after init.
static GLOBAL_STRICT_TLS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_global_strict_tls(on: bool) {
    GLOBAL_STRICT_TLS.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn get_global_strict_tls() -> bool {
    GLOBAL_STRICT_TLS.load(std::sync::atomic::Ordering::SeqCst)
}

/// P1-9 proxy-trust toggle for the handshake rate limiter. Off by default
/// so the limiter uses the TCP peer address; flip on when behind a proxy
/// the operator trusts to scrub `X-Forwarded-For`.
static GLOBAL_TRUST_PROXY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_global_trust_proxy(on: bool) {
    GLOBAL_TRUST_PROXY.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn get_global_trust_proxy() -> bool {
    GLOBAL_TRUST_PROXY.load(std::sync::atomic::Ordering::SeqCst)
}

/// Build a standard reqwest HTTP client with common defaults (permissive TLS,
/// no cookies, no redirects). Prints a one-time info notice if source_port is
/// set (reqwest doesn't support it).
pub(crate) fn build_http_client(timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    // Hot-path cache. The permissive client is rebuilt on essentially every HTTP
    // module run, and each `reqwest::Client::builder().build()` re-initialises the
    // TLS config and a brand-new connection pool. reqwest clients are `Arc`
    // internally and share their pool across clones, so we keep one per
    // (timeout, accept_invalid_certs) and hand out cheap clones instead — reusing
    // warm connections across runs in the common scan loop.
    //
    // The key includes `accept_invalid_certs` because `permissive()` derives it
    // from the live `strict_tls` global; without it, toggling `setg strict_tls`
    // would be ignored once a client was cached. Custom-opts clients (cookies,
    // headers, redirects, …) go through `build_http_client_with` and are NOT
    // cached, since those options can't be shared safely or keyed cheaply.
    static CACHE: once_cell::sync::Lazy<
        std::sync::Mutex<std::collections::HashMap<(Duration, bool), reqwest::Client>>,
    > = once_cell::sync::Lazy::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

    let mut opts = HttpClientOpts::permissive();
    // This client is long-lived and shared across the whole process, so bound
    // how long idle keep-alives linger. Short enough to reap stale hosts during
    // a sweep, long enough to reuse connections within a single run.
    opts.pool_idle_timeout = Some(Duration::from_secs(30));
    let key = (timeout, opts.accept_invalid_certs);

    // A poisoned lock here is recoverable: the map holds only cloneable clients,
    // so a prior panic cannot have left it logically inconsistent. Recover rather
    // than propagate a panic into every HTTP caller.
    {
        let cache = match CACHE.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(client) = cache.get(&key) {
            return Ok(client.clone());
        }
    }

    // Build outside the lock so a slow `build()` can't serialise other callers.
    let client = build_http_client_with(timeout, opts)?;

    const MAX_CLIENT_CACHE: usize = 64;
    let mut cache = match CACHE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if cache.len() >= MAX_CLIENT_CACHE && !cache.contains_key(&key) {
        cache.clear();
    }
    // A concurrent caller may have inserted an equivalent client meanwhile; last
    // writer wins and both are interchangeable, so just overwrite.
    cache.insert(key, client.clone());
    Ok(client)
}

/// Build a reqwest HTTP client with extended options. Every exploit module
/// should go through this function (or the simpler [`build_http_client`])
/// instead of rolling its own `reqwest::Client::builder()` so that source-port
/// warnings, TLS defaults, and redirect policy stay centralised.
/// Install the aws-lc-rs CryptoProvider required by reqwest
/// (`rustls-no-provider` build). aws-lc-rs is the PQ-capable rustls
/// provider (hybrid ML-KEM key exchange); the `ring` provider's
/// `default_provider()` is deprecated upstream for lacking PQ groups.
/// Idempotent; safe to call anywhere a raw
/// `reqwest::Client` is created — including tests, which bypass the shared
/// client builders and would otherwise panic with "No provider set".
pub(crate) fn ensure_crypto_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        if let Err(e) = rustls::crypto::aws_lc_rs::default_provider().install_default() {
            tracing::warn!("Failed to install default crypto provider: {:?}", e);
        }
    });
}

pub(crate) fn build_http_client_with(
    timeout: Duration,
    opts: HttpClientOpts,
) -> Result<reqwest::Client, reqwest::Error> {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if get_global_source_port_sync().is_some()
        && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        crate::mprintln!(
            "{}",
            "[*] Note: source_port is set but HTTP (reqwest) does not support source port binding. TCP/UDP/SSH modules will use the configured source port.".yellow()
        );
    }

    // reqwest is built with `rustls-no-provider`, so a CryptoProvider must be
    // installed before the first TLS handshake or rustls panics with
    // "No provider set". Install the ring provider once, lazily.
    ensure_crypto_provider();

    let mut builder = reqwest::Client::builder() // audit-allow: canonical framework HTTP client builder
        .timeout(timeout)
        .danger_accept_invalid_certs(opts.accept_invalid_certs);

    if opts.accept_invalid_hostnames {
        builder = builder.danger_accept_invalid_hostnames(true);
    }
    if opts.cookie_store {
        builder = builder.cookie_store(true);
    }

    builder = if opts.follow_redirects {
        builder.redirect(reqwest::redirect::Policy::limited(10))
    } else {
        builder.redirect(reqwest::redirect::Policy::none())
    };

    if let Some(ua) = opts.user_agent {
        builder = builder.user_agent(ua);
    }

    if let Some(headers) = opts.default_headers {
        builder = builder.default_headers(headers);
    }

    if let Some(cap) = opts.pool_max_idle_per_host {
        builder = builder.pool_max_idle_per_host(cap);
    }

    if let Some(idle) = opts.pool_idle_timeout {
        builder = builder.pool_idle_timeout(idle);
    }

    // Honour SSRF DNS pins (anti-rebinding). For unpinned hosts this falls back
    // to a standard system lookup, so behaviour is unchanged outside API mode.
    builder = builder.dns_resolver(PinningResolver);

    builder.build()
}

// ============================================================
// Honeypot detection (mass-scan / single-target precheck)
// ============================================================

/// Banner substrings that positively identify well-known honeypot frameworks.
/// Matched case-insensitively against the first line a service sends
/// unprompted on connect (SSH, FTP, SMTP, POP3, IMAP and Telnet all greet
/// before we speak; request/response protocols like HTTP stay silent, which
/// is a *weaker* signal — never a negative one).
///
/// A single hit is a DEFINITIVE verdict. The connect-only heuristic this
/// replaces could only count open ports, so a single-service cowrie VM (one
/// or two ports) looked perfectly clean while a busy public web host with
/// 11+ listeners was condemned as a honeypot.
pub(crate) const HONEYPOT_BANNER_SIGNATURES: &[&str] = &[
    "cowrie",
    "kippo",
    "dionaea",
    "honeyd",
    "glastopf",
    "conpot",
    "elastichoney",
    "amun",
    "nepenthes",
    "honeytrap",
    "mushmush",
    "t-pot",
    "honeypy",
    "beeswarm",
    "honeypot",
];

/// TCP ports that are, in the wild, almost exclusively honeypot appliances:
/// cowrie's alternate SSH ports and ConPot's industrial-protocol set. A host
/// listening here carries evidence independent of how many "common" service
/// ports happen to be open.
pub(crate) const HONEYPOT_SPECIFIC_PORTS: &[u16] = &[2222, 2223, 502, 102, 44_818, 47_808, 20_000];

/// Common service ports probed by the mass-scan precheck.
const HONEYPOT_QUICK_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 3306, 3389, 5432,
    5900, 6379, 8080, 8443, 8888, 9090, 11211, 27017, 1521, 161, 389,
];

/// Cap on how many open ports get a banner read: bounds precheck latency on
/// hosts that leave many ports open (reads run in parallel and are each
/// bounded by their own timeout, so this is one extra wave, not N).
const MAX_BANNER_PROBES: usize = 8;

/// Structured verdict returned by [`honeypot_verdict`]. Carries the *evidence*
/// so callers (shell, scheduler, WS RPC, scanner module) can explain the
/// decision instead of the old opaque "11+ ports open".
#[derive(Debug, Clone, Default)]
pub(crate) struct HoneypotVerdict {
    /// Final verdict: skip this host as a probable honeypot.
    pub is_honeypot: bool,
    /// Common service ports that accepted a connection.
    pub open_ports: Vec<u16>,
    /// Subset of `open_ports` that are honeypot-appliance ports.
    pub specific_ports: Vec<u16>,
    /// Banner evidence, formatted as `"ip:port 'signature' — banner"`.
    pub signatures: Vec<String>,
    /// Why the verdict was reached (empty when clean).
    pub reason: String,
}

/// Match a service banner against the known honeypot signatures.
/// Returns the matched signature so callers can report WHAT was seen.
pub(crate) fn match_honeypot_banner(banner: &str) -> Option<&'static str> {
    let lowered = banner.to_ascii_lowercase();
    HONEYPOT_BANNER_SIGNATURES
        .iter()
        .copied()
        .find(|sig| lowered.contains(sig))
}

/// Connect and read whatever the peer sends unprompted (its greeting), with
/// the read bounded so a silent service (HTTP, TLS-only ports) costs one
/// short timeout instead of hanging the precheck. Public so the honeypot
/// scanner module can fingerprint hosts with the same primitive.
pub(crate) async fn read_service_banner(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> Option<String> {
    let mut stream = match tcp_connect_addr(SocketAddr::new(ip, port), timeout).await {
        Ok(s) => s,
        Err(e) => {
            tracing::trace!("banner probe {ip}:{port} connect failed: {e}");
            return None;
        }
    };
    let mut buf = [0u8; 512];
    match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let slice = buf.get(..n)?;
            let text = String::from_utf8_lossy(slice);
            let first_line = text.lines().next().unwrap_or("").trim();
            (!first_line.is_empty()).then(|| first_line.to_string())
        }
        Ok(Ok(_)) => {
            tracing::trace!("banner probe {ip}:{port}: peer closed without a greeting");
            None
        }
        Ok(Err(e)) => {
            tracing::trace!("banner probe {ip}:{port} read failed: {e}");
            None
        }
        Err(e) => {
            tracing::trace!("banner probe {ip}:{port} read timed out: {e}");
            None
        }
    }
}

/// Full honeypot verdict for one target: port evidence PLUS banner
/// fingerprinting. This is the detection primitive behind the scheduler's
/// mass-scan precheck and the shell's pre-run check.
///
/// Verdict precedence (strongest evidence first):
/// 1. a known honeypot framework banner on any open port — definitive;
/// 2. three or more honeypot-only ports open — definitive;
/// 3. two or more honeypot-only ports on a host with other open ports;
/// 4. 11+ common service ports open — the old heuristic, now the last resort.
pub(crate) async fn honeypot_verdict(target: &str) -> HoneypotVerdict {
    let mut verdict = HoneypotVerdict::default();

    let parsed_ip = match extract_ip_from_target(target) {
        Some(ip) => ip,
        None => return verdict,
    };
    // Only bare IP literals can be probed: a hostname would make every lookup
    // a DNS miss, and the scheduler pre-resolves file/CIDR/hostname targets
    // before this runs.
    let Ok(ip_addr) = parsed_ip.parse::<IpAddr>() else {
        return verdict;
    };
    if crate::context::is_cancelled() {
        return verdict;
    }

    // Phase 1 — connect probes across common + honeypot-specific ports.
    let scan_timeout = Duration::from_millis(200);
    let mut tasks = Vec::with_capacity(HONEYPOT_QUICK_PORTS.len() + HONEYPOT_SPECIFIC_PORTS.len());
    for &port in HONEYPOT_QUICK_PORTS
        .iter()
        .chain(HONEYPOT_SPECIFIC_PORTS.iter())
    {
        tasks.push(crate::utils::spawn::spawn_scoped(async move {
            tcp_port_open(ip_addr, port, scan_timeout)
                .await
                .then_some(port)
        }));
    }
    let mut open_ports = Vec::new();
    for task in tasks {
        match task.await {
            Ok(Some(port)) => open_ports.push(port),
            Ok(None) => {}
            Err(e) => crate::meprintln!("[!] Honeypot probe task failed: {e}"),
        }
    }
    open_ports.sort_unstable();
    open_ports.dedup();
    verdict.specific_ports = open_ports
        .iter()
        .copied()
        .filter(|p| HONEYPOT_SPECIFIC_PORTS.contains(p))
        .collect();
    verdict.open_ports = open_ports;

    // Phase 2 — banner fingerprinting on the open ports (honeypot-specific
    // ports first: they carry the strongest evidence), bounded so a host with
    // 30 listeners still costs at most one extra parallel read wave.
    //
    // `setg honeypot_mode ports` downgrades to the old port-count-only
    // heuristic — cheaper on huge sparse sweeps, at the cost of missing
    // single-service honeypots (a cowrie on one port looks clean).
    let banner_mode = crate::tenant::resolve()
        .global_options()
        .get("honeypot_mode")
        .await
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "full".to_string());
    if banner_mode != "ports" && !verdict.open_ports.is_empty() && !crate::context::is_cancelled() {
        let mut order: Vec<u16> = verdict.specific_ports.clone();
        order.extend(
            verdict
                .open_ports
                .iter()
                .copied()
                .filter(|p| !HONEYPOT_SPECIFIC_PORTS.contains(p)),
        );
        order.truncate(MAX_BANNER_PROBES);
        let mut banner_tasks = Vec::with_capacity(order.len());
        for port in order {
            banner_tasks.push(crate::utils::spawn::spawn_scoped(async move {
                let banner = read_service_banner(ip_addr, port, Duration::from_millis(400)).await?;
                match_honeypot_banner(&banner).map(|sig| (port, sig.to_string(), banner))
            }));
        }
        for task in banner_tasks {
            match task.await {
                Ok(Some((port, sig, banner))) => {
                    let safe_banner = crate::utils::sanitize::scrub_stored_text(&banner);
                    verdict
                        .signatures
                        .push(format!("{ip_addr}:{port} '{sig}' — {safe_banner}"));
                }
                Ok(None) => {}
                Err(e) => crate::meprintln!("[!] Honeypot banner probe task failed: {e}"),
            }
        }
    }

    // Phase 3 — verdict, strongest evidence first.
    if !verdict.signatures.is_empty() {
        verdict.is_honeypot = true;
        verdict.reason = format!(
            "honeypot framework banner: {}",
            verdict.signatures.join("; ")
        );
    } else if verdict.specific_ports.len() >= 3 {
        verdict.is_honeypot = true;
        verdict.reason = format!("honeypot-only ports open: {:?}", verdict.specific_ports);
    } else if verdict.specific_ports.len() >= 2 && verdict.open_ports.len() >= 4 {
        verdict.is_honeypot = true;
        verdict.reason = format!(
            "multiple honeypot-only ports {:?} on a host with {} open ports",
            verdict.specific_ports,
            verdict.open_ports.len()
        );
    } else if verdict.open_ports.len() >= 11 {
        verdict.is_honeypot = true;
        verdict.reason = format!("{} common service ports open", verdict.open_ports.len());
    }
    verdict
}

/// Fast bool honeypot check for a single IP — the mass-scan precheck entry
/// point. Connects across the common + honeypot-specific port sets and
/// fingerprints banners; the port-only `open_count >= 11` rule survives as
/// the last fallback, not the only signal.
pub(crate) async fn quick_honeypot_check(ip: &str) -> bool {
    honeypot_verdict(ip).await.is_honeypot
}

/// Pre-check a random IP before dispatching a module in mass-scan mode.
/// Returns `true` if the IP should be scanned, `false` if it should be skipped.
///
/// Checks performed (in order, fastest to slowest):
/// 1. **Port pre-check** — if `service_port` is Some, verifies TCP port is open (3s timeout).
///    Skips 90%+ of random IPs that don't run the target service.
/// 2. **Honeypot detection** — if `honeypot_check` is true, runs [`honeypot_verdict`]
///    (port evidence + banner fingerprinting) and skips probable honeypots.
///
/// Called from the scheduler fan-outs (`fanout_random`, `fanout_cidr`,
/// `fanout_file`, `fanout_sequential`).
pub(crate) async fn mass_scan_precheck(
    ip: std::net::IpAddr,
    service_port: Option<u16>,
    honeypot_check: bool,
) -> bool {
    if let Some(port) = service_port
        && !tcp_port_open(ip, port, Duration::from_secs(3)).await
    {
        return false;
    }
    if honeypot_check {
        let ip_str = ip.to_string();
        if quick_honeypot_check(&ip_str).await {
            return false;
        }
    }
    true
}

/// HTTP probe helper used by exploit modules.
///
/// Sends a `GET` and returns `(status_code, body_text)` on success. Any
/// transport or body-decode failure is propagated as `anyhow::Error` with a
/// descriptive `Context` so callers can do
///   `let (status, body) = http_get_status_body(&client, &url).await?;`
/// in `run()`, or branch via `match` in `check()`. The intent is to give
/// modules a single call that surfaces both kinds of failure explicitly
/// rather than silently swallowing them.
pub(crate) async fn http_get_status_body(
    client: &reqwest::Client,
    url: &str,
) -> anyhow::Result<(u16, String)> {
    use anyhow::Context;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {} failed", url))?;
    let status = resp.status().as_u16();
    // OOM-safe: cap the body so a hostile/large response can't exhaust memory
    // (reqwest has no built-in response-size limit). See DEFAULT_BODY_CAP.
    let body = read_http_body_text_capped(resp, DEFAULT_BODY_CAP)
        .await
        .with_context(|| format!("decode body of {}", url))?;
    Ok((status, body))
}

/// Same as [`http_get_status_body`] but returns the body and the response
/// headers (so callers can inspect e.g. `Server`/`X-Powered-By`).
pub(crate) async fn http_get_status_headers_body(
    client: &reqwest::Client,
    url: &str,
) -> anyhow::Result<(u16, reqwest::header::HeaderMap, String)> {
    use anyhow::Context;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("GET {} failed", url))?;
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    // OOM-safe: cap the body so a hostile/large response can't exhaust memory
    // (reqwest has no built-in response-size limit). See DEFAULT_BODY_CAP.
    let body = read_http_body_text_capped(resp, DEFAULT_BODY_CAP)
        .await
        .with_context(|| format!("decode body of {}", url))?;
    Ok((status, headers, body))
}

/// Default maximum number of bytes any single HTTP response body read through
/// the helpers in this module should buffer into memory.
///
/// reqwest has **no** built-in response-size limit: `Response::text()` /
/// `Response::bytes()` buffer the *entire* body, so a malicious or misbehaving
/// server can stream gigabytes and OOM-kill the scanner — especially during a
/// mass /16 sweep with high concurrency. The OOM-safe primitive itself lives in
/// [`crate::utils::safe_io::read_http_body_capped`]; this re-export keeps a
/// single default cap value next to the HTTP client builder so call sites in
/// this module (and modules that prefer the `network::` path) don't hardcode a
/// magic number.
pub(crate) use crate::utils::safe_io::DEFAULT_BODY_CAP;

/// Lossy-UTF-8 convenience wrapper over
/// [`crate::utils::safe_io::read_http_body_capped`] — the OOM-safe analogue of
/// `resp.text().await`. Streams the body chunk-by-chunk, rejecting an oversized
/// advertised `Content-Length` up front and bailing as soon as the running
/// total would exceed `max_bytes`, then decodes via [`String::from_utf8_lossy`]
/// so non-UTF-8 bodies don't error (matching the permissiveness most detection
/// heuristics expect). Exploit/scanner modules that need the response as text
/// SHOULD adopt this instead of raw `resp.text().await`.
pub(crate) async fn read_http_body_text_capped(
    resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<String> {
    let bytes = crate::utils::safe_io::read_http_body_capped(resp, max_bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read a HTTP response header as an owned `String`.
///
/// Returns the empty string when the header is absent, or the sentinel
/// `"<non-utf8>"` when the value is present but not valid UTF-8 — so the
/// non-utf8 case shows up in module output rather than being silently
/// turned into "" the way `.to_str().ok().unwrap_or("")` does. Callers that
/// need to distinguish non-utf8 from absent should use `headers.get(name)`
/// directly and match on `to_str()` themselves.
pub(crate) fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> String {
    match headers.get(name) {
        None => String::new(),
        Some(v) => match v.to_str() {
            Ok(s) => s.to_string(),
            Err(e) => {
                tracing::trace!("non-utf8 header value: {e}");
                String::from("<non-utf8>")
            }
        },
    }
}

/// Build a rustls [`rustls::pki_types::ServerName`] for a TLS connection to
/// `host`, falling back to `fallback` when `host` is an IP literal or otherwise
/// not a valid DNS name (rustls rejects those in SNI position). The fallback is
/// used for the SNI extension only; certificate validation on exploit paths is
/// typically disabled, so the name does not need to resolve.
pub(crate) fn server_name_with_fallback(
    host: &str,
    fallback: &'static str,
) -> anyhow::Result<rustls::pki_types::ServerName<'static>> {
    match rustls::pki_types::ServerName::try_from(host.to_string()) {
        Ok(n) => Ok(n),
        Err(e) => {
            tracing::trace!(
                "'{host}' is not a valid TLS server name ({e}) — using '{fallback}' for SNI"
            );
            rustls::pki_types::ServerName::try_from(fallback.to_string())
                .with_context(|| format!("building fallback TLS server name '{fallback}'"))
        }
    }
}

/// Maximum IPv4 entries accepted from a list/file — guards an accidentally huge
/// file from allocating an unbounded `Vec`.
pub(crate) const MAX_IPV4_LIST_ENTRIES: usize = 65_536;

/// Parse an IP list from a file ONE LINE AT A TIME with bounded total and
/// per-line byte caps.
///
/// The old implementation did `read_to_string` first and only then counted
/// entries, and even `BufRead::lines()` could OOM on a newline-less binary
/// blob or spin indefinitely on a multi-GB file of `#` comments. Bounding both
/// the total file bytes (`MAX_IP_LIST_FILE_BYTES`) and each line (`4096` bytes)
/// keeps memory O(1) and fails fast on malformed or runaway inputs.
fn parse_ip_list_from_file<T, F>(path: &str, label: &str, parse: F) -> anyhow::Result<Vec<T>>
where
    F: Fn(&str) -> anyhow::Result<T>,
{
    use anyhow::{Context, anyhow};
    use std::io::{BufRead, Read};

    const MAX_IP_LIST_FILE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_IP_LIST_LINE_BYTES: usize = 4096;

    let safe_path = crate::utils::sanitize::validate_safe_file_path(path)
        .with_context(|| format!("Invalid {label} list file path '{path}'"))?;
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let file = open_opts
        .open(&safe_path)
        .with_context(|| format!("Failed to read {label} list file '{safe_path}'"))?;
    let mut reader = std::io::BufReader::with_capacity(
        64 * 1024,
        file.take(MAX_IP_LIST_FILE_BYTES.saturating_add(1)),
    );
    let mut out: Vec<T> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();
    let mut total_bytes: u64 = 0;

    loop {
        let available = reader
            .fill_buf()
            .with_context(|| format!("Failed to read {label} list file '{path}'"))?;
        if available.is_empty() {
            if !raw.is_empty() {
                let s = std::str::from_utf8(&raw)
                    .with_context(|| format!("Invalid UTF-8 in {label} list file '{path}'"))?;
                let line = s.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    if out.len() >= MAX_IPV4_LIST_ENTRIES {
                        return Err(anyhow!(
                            "Too many {label} entries (max {MAX_IPV4_LIST_ENTRIES})"
                        ));
                    }
                    out.push(parse(line)?);
                }
            }
            break;
        }
        let nl_pos = available.iter().position(|&b| b == b'\n');
        let (take_len, found_nl) = match nl_pos {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        total_bytes = total_bytes.saturating_add(u64::try_from(take_len).unwrap_or(u64::MAX));
        if total_bytes > MAX_IP_LIST_FILE_BYTES {
            return Err(anyhow!(
                "{label} list file '{path}' exceeds {} MiB size cap",
                MAX_IP_LIST_FILE_BYTES / (1024 * 1024)
            ));
        }
        let payload_len = if found_nl { take_len - 1 } else { take_len };
        if raw.len().saturating_add(payload_len) > MAX_IP_LIST_LINE_BYTES {
            return Err(anyhow!(
                "{label} list file '{path}' contains a line exceeding {MAX_IP_LIST_LINE_BYTES} bytes"
            ));
        }
        if let Some(chunk) = available.get(..payload_len) {
            raw.extend_from_slice(chunk);
        }
        reader.consume(take_len);
        if found_nl {
            let s = std::str::from_utf8(&raw)
                .with_context(|| format!("Invalid UTF-8 in {label} list file '{path}'"))?;
            let line = s.trim();
            if !line.is_empty() && !line.starts_with('#') {
                if out.len() >= MAX_IPV4_LIST_ENTRIES {
                    return Err(anyhow!(
                        "Too many {label} entries (max {MAX_IPV4_LIST_ENTRIES})"
                    ));
                }
                out.push(parse(line)?);
            }
            raw.clear();
        }
    }
    Ok(out)
}

/// Parse an IPv4 list from either a file path (one IP per line; blank lines and
/// `#` comments skipped) or a comma-separated string. `label` customises the
/// error text (e.g. "resolver", "NTP server", "SSDP reflector").
///
/// The `MAX_IPV4_LIST_ENTRIES` cap is enforced on BOTH the file and comma paths
/// — the per-module parsers this replaces capped only the file path, letting a
/// huge comma list through.
pub(crate) fn parse_ipv4_list(input: &str, label: &str) -> anyhow::Result<Vec<Ipv4Addr>> {
    use anyhow::anyhow;
    let trimmed = input.trim();

    if std::path::Path::new(trimmed).is_file() {
        return parse_ip_list_from_file(trimmed, label, |line| {
            line.parse::<Ipv4Addr>()
                .map_err(|e| anyhow!("Invalid {label} IP in file: '{line}': {e}"))
        });
    }

    let mut addrs: Vec<Ipv4Addr> = Vec::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if addrs.len() >= MAX_IPV4_LIST_ENTRIES {
            return Err(anyhow!(
                "Too many {label} entries (max {MAX_IPV4_LIST_ENTRIES})"
            ));
        }
        let ip = part
            .parse::<Ipv4Addr>()
            .map_err(|e| anyhow!("Invalid {label} IP: '{part}': {e}"))?;
        addrs.push(ip);
    }
    Ok(addrs)
}

/// Strip one matching pair of surrounding brackets (`[::1]` -> `::1`),
/// leaving unbalanced inputs like `[[::1` intact so they fail parsing cleanly.
fn strip_single_brackets(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s)
}

/// IPv6 sibling of [`parse_ipv4_list`]. Same file-or-comma source and same
/// per-entry cap. Used by the v6 paths of the amplification modules (dns/ntp/
/// memcached/ssdp) — those modules ask the operator separately for an IPv6
/// reflector list when the victim is IPv6, because reflectors on the public
/// internet rarely respond on both families.
pub(crate) fn parse_ipv6_list(input: &str, label: &str) -> anyhow::Result<Vec<Ipv6Addr>> {
    use anyhow::anyhow;
    let trimmed = input.trim();

    if std::path::Path::new(trimmed).is_file() {
        return parse_ip_list_from_file(trimmed, label, |line| {
            let stripped = strip_single_brackets(line);
            stripped
                .parse::<Ipv6Addr>()
                .map_err(|e| anyhow!("Invalid {label} IPv6 in file: '{line}': {e}"))
        });
    }

    let mut addrs: Vec<Ipv6Addr> = Vec::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if addrs.len() >= MAX_IPV4_LIST_ENTRIES {
            return Err(anyhow!(
                "Too many {label} entries (max {MAX_IPV4_LIST_ENTRIES})"
            ));
        }
        let stripped = strip_single_brackets(part);
        let ip = stripped
            .parse::<Ipv6Addr>()
            .map_err(|e| anyhow!("Invalid {label} IPv6: '{part}': {e}"))?;
        addrs.push(ip);
    }
    Ok(addrs)
}

/// Best-effort IPv6 victim parser used at the top of every raw DoS module.
/// Accepts bare `2001:db8::1` and bracketed `[2001:db8::1]` forms (the latter
/// is what `crate::utils::network::normalize_target` emits). Returns `None`
/// for IPv4 / hostnames / anything else, so the caller's existing IPv4 path
/// keeps handling those.
pub(crate) fn parse_ipv6_victim(normalized: &str) -> Option<Ipv6Addr> {
    strip_single_brackets(normalized.trim())
        .parse::<Ipv6Addr>()
        .ok()
}

// ============================================================
// Connect-storm benchmark (baseline for the io_uring migration)
// ============================================================
//
// Measures the framework's real connect-probe hot path — `tcp_port_open` →
// `tcp_connect_addr` → `TcpStream::connect` — which is what the mass-scan
// scheduler fans out across a sweep. This is the path io_uring is meant to
// accelerate, so we record a "before" number here and re-run the identical
// harness after the migration.
//
// Gated on `BENCH_RUN=1` (NOT `#[ignore]`, which the bad-pattern audit forbids)
// so a normal `cargo test` skips it instantly. Reproducible run:
//
//   BENCH_RUN=1 cargo test --no-default-features --bin rustsploit \
//       connect_bench -- --nocapture --test-threads=1
//
// Tunables (env): BENCH_CLOSED, BENCH_OPEN, BENCH_CONCURRENCY.
//
// Metrics, all apples-to-apples before/after on the same host:
//   * throughput  — completed connect attempts per wall-clock second
//   * cpu_sys     — kernel CPU jiffies (the per-op syscall overhead io_uring cuts)
//   * cpu_user    — user CPU jiffies
//   * peak_rss    — VmHWM, to catch any memory regression from batching

// ============================================================
// WAF Bypass Integration — framework-level HTTP request with
// automatic bypass retry when `setg waf_bypass true`.
// ============================================================

/// Send an HTTP request with automatic WAF bypass retry.
///
/// When global option `waf_bypass` is `true`, blocked requests (403/406/429/503
/// or WAF-signature body matches) are automatically retried with bypass
/// techniques: GET body smuggling (CVE-2024-56523), URL-encoding, double
/// URL-encoding, and unicode normalization. The first non-blocked response
/// is returned. When bypass is disabled, this is equivalent to
/// `client.request(method, url).headers(...).body(...).send().await`.
///
/// Bypass configuration is read from global options:
///   setg waf_bypass true
///   setg waf_bypass_mode adaptive|exhaustive|incremental
///   setg waf_bypass_retries 5
///   setg waf_bypass_timeout 10
///   setg waf_bypass_techniques get_body,encoding
pub(crate) async fn http_request_with_bypass(
    client: &reqwest::Client,
    method: http::Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> anyhow::Result<reqwest::Response> {
    use crate::utils::waf_bypass;

    let config = waf_bypass::WafBypassConfig::from_global_options().await;
    if !config.enabled {
        let mut req = client.request(method.clone(), url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        return req
            .send()
            .await
            .with_context(|| format!("{} {} failed", method, url));
    }

    let outcome = waf_bypass::send_with_bypass(client, method, url, headers, body, &config).await?;

    if !crate::utils::is_batch_mode()
        && (outcome.technique_used.is_some() || !outcome.waf_detected.is_empty())
    {
        crate::mprintln!(
            "{}",
            format!(
                "[*] WAF bypass: {} attempt(s), technique used: {}, WAF detected: {:?}",
                outcome.attempts,
                outcome
                    .technique_used
                    .map_or("none".to_string(), |t| t.name().to_string()),
                outcome.waf_detected
            )
            .cyan()
        );
    }

    Ok(outcome.response)
}

#[cfg(test)]
mod dns_pin_tests {
    use super::*;
    use anyhow::Result;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    /// 4.17: the pin key must be canonical, so every spelling of the same name
    /// lands in the same cache slot. Without this, `pin_resolved_ips` writes
    /// under one spelling and reqwest's resolver reads under another, the pin
    /// misses, and the host is re-resolved at connect time — reopening the
    /// DNS-rebinding window this cache exists to close.
    #[test]
    fn pin_key_folds_case_dot_and_brackets() -> Result<()> {
        let base = canonical_pin_key("example.com");
        check_eq_str(&canonical_pin_key("EXAMPLE.com"), &base, "case fold")?;
        check_eq_str(&canonical_pin_key("Example.COM."), &base, "trailing dot")?;
        check_eq_str(&canonical_pin_key("  example.com.  "), &base, "whitespace")?;
        check_eq_str(&canonical_pin_key("example.com..."), &base, "root anchor")?;
        check_eq_str(&canonical_pin_key("0:0:0:0:0:0:0:1"), "::1", "ipv6 fold")?;
        check_eq_str(&canonical_pin_key("[::1]"), "::1", "bracketed ipv6")?;
        Ok(())
    }

    /// 4.17: a Unicode hostname must canonicalise to the IDNA/punycode form
    /// that reqwest's resolver is handed (it parses the URL host), otherwise
    /// the pin is written under `BÜcher.example` and read as
    /// `xn--bcher-kva.example`.
    #[test]
    fn pin_key_idna_encodes_unicode() -> Result<()> {
        let unicode = canonical_pin_key("BÜcher.example");
        let punycode = canonical_pin_key("xn--bcher-kva.example");
        check_eq_str(&unicode, &punycode, "IDNA folding")?;
        check_eq_str(&unicode, &punycode, "IDNA folding (pin side)")?;
        Ok(())
    }

    /// 4.17: a pin recorded under one spelling must be readable under every
    /// other spelling of the same name.
    #[test]
    fn pin_is_readable_under_every_spelling() -> Result<()> {
        let host = "pin-canonicalisation-test.example";
        pin_resolved_ips(host, &[v4(203, 0, 113, 7)]);
        for spelling in [
            "pin-canonicalisation-test.example",
            "PIN-CANONICALISATION-TEST.EXAMPLE",
            "pin-canonicalisation-test.example.",
            "  pin-canonicalisation-test.example.  ",
        ] {
            let got = pinned_ips(spelling)
                .ok_or_else(|| anyhow::anyhow!("pin not found under '{spelling}'"))?;
            check_eq_str(
                &format!("{got:?}"),
                &format!("{:?}", vec![v4(203, 0, 113, 7)]),
                spelling,
            )?;
        }
        Ok(())
    }

    /// 4.18: the pin cache is capped. Writing far more distinct pins than
    /// `MAX_DNS_PINS` must leave the map bounded, and the eviction must never
    /// grow it past the cap.
    #[test]
    fn pin_cache_is_bounded() -> Result<()> {
        for i in 0..(MAX_DNS_PINS + 200) {
            pin_resolved_ips(&format!("cache-bound-{i}.example"), &[v4(198, 51, 100, 1)]);
        }
        let m = dns_pins()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        check_eq_str(&m.len().to_string(), &MAX_DNS_PINS.to_string(), "cap")?;
        Ok(())
    }

    /// A pin that expired with its TTL must not be served back (that would be
    /// a stale-address rebind, not a pin).
    #[test]
    fn expired_pin_is_not_served() -> Result<()> {
        let host = "expired-pin.example";
        pin_resolved_ips(host, &[v4(203, 0, 113, 9)]);
        {
            let mut m = dns_pins()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let key = canonical_pin_key(host);
            if let Some(entry) = m.get_mut(&key) {
                entry.1 = std::time::Instant::now() - DNS_PIN_TTL - Duration::from_secs(1);
            }
        }
        let served = pinned_ips(host);
        check_eq_str(
            &format!("{served:?}"),
            "None",
            "expired pin must be dropped",
        )?;
        Ok(())
    }

    fn check_eq_str(actual: &str, expected: &str, what: &str) -> Result<()> {
        if actual == expected {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "{what}: expected {expected:?}, got {actual:?}"
            ))
        }
    }
}

#[cfg(test)]
mod host_port_format_tests {
    use super::*;
    use anyhow::Context;
    // `Result<()>` below is anyhow's alias; without this the bare `Result<()>`
    // in the test signatures would resolve to `core::result::Result`.
    use anyhow::Result;

    fn check_eq<T, E>(actual: T, expected: E, what: &str) -> Result<()>
    where
        T: PartialEq<E> + std::fmt::Debug,
        E: std::fmt::Debug,
    {
        if actual == expected {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "{what}: expected {expected:?}, got {actual:?}"
            ))
        }
    }

    #[test]
    fn ipv4_is_not_bracketed() -> Result<()> {
        check_eq(
            format_host_port("192.168.1.1", 80),
            "192.168.1.1:80",
            "ipv4",
        )?;
        check_eq(
            format_host_port(" 10.0.0.1 ", 443),
            "10.0.0.1:443",
            "trimming",
        )?;
        Ok(())
    }

    #[test]
    fn hostnames_are_not_bracketed() -> Result<()> {
        check_eq(
            format_host_port("example.com", 8080),
            "example.com:8080",
            "hostname",
        )?;
        check_eq(
            format_host_port("localhost", 22),
            "localhost:22",
            "localhost",
        )?;
        Ok(())
    }

    #[test]
    fn bare_ipv6_is_bracketed() -> Result<()> {
        // The failure mode this guards: `format!("{}:{}", host, port)` on a bare
        // IPv6 literal yields `2001:db8::1:80`, which `SocketAddr` parses with
        // the port swallowed into the address (port 0) — a silent mis-connect.
        check_eq(
            format_host_port("2001:db8::1", 443),
            "[2001:db8::1]:443",
            "bare ipv6",
        )?;
        check_eq(format_host_port("::1", 1900), "[::1]:1900", "loopback v6")?;
        check_eq(
            format_host_port("fe80::1", 53),
            "[fe80::1]:53",
            "link-local v6",
        )?;
        Ok(())
    }

    #[test]
    fn already_bracketed_ipv6_is_not_double_wrapped() -> Result<()> {
        check_eq(
            format_host_port("[2001:db8::1]", 443),
            "[2001:db8::1]:443",
            "bracketed",
        )?;
        check_eq(
            format_host_port("[::1]", 80),
            "[::1]:80",
            "bracketed loopback",
        )?;
        Ok(())
    }

    #[test]
    fn ip_literals_always_parse_back_as_a_socket_addr_with_the_right_port() -> Result<()> {
        // This is the regression guard. For an IP literal the round-trip must
        // preserve the port — with the old unbracketed `format!("{}:{}", ..)` a
        // bare IPv6 literal silently absorbed the port into the address.
        for (host, port) in [
            ("127.0.0.1", 80u16),
            ("10.0.0.8", 443),
            ("2001:db8::1", 8443),
            ("::1", 53),
            ("fe80::abcd", 1900),
            ("[2001:db8::1]", 443),
        ] {
            let formatted = format_host_port(host, port);
            let parsed: SocketAddr = formatted
                .parse()
                .with_context(|| format!("'{formatted}' must parse as a SocketAddr"))?;
            check_eq(
                parsed.port(),
                port,
                &format!("port must survive for {host}"),
            )?;
        }
        Ok(())
    }

    #[test]
    fn hostnames_stay_a_dns_lookup_not_a_literal() -> Result<()> {
        // Hostnames are NOT parseable SocketAddrs — they go through
        // `ToSocketAddrs`. What matters is that no colon other than the port
        // separator leaks into the host part.
        let formatted = format_host_port("example.com", 443);
        check_eq(&formatted, "example.com:443", "hostname round-trip")?;
        check_eq(
            formatted.matches(':').count(),
            1,
            "only the port separator may be a colon",
        )?;
        Ok(())
    }

    /// 4.20: only a genuine IPv6 literal is bracketed. The old
    /// `bare.contains(':')` also wrapped a Bluetooth device address and an
    /// already-ported host, producing `[AA:BB:CC:DD:EE:FF]:443` — a string
    /// `lookup_host` can never parse, so the target failed with an opaque
    /// "invalid socket address" instead of reaching its own code path.
    #[test]
    fn mac_and_ported_hosts_are_not_bracketed() -> Result<()> {
        check_eq(
            format_host_port("AA:BB:CC:DD:EE:FF", 443),
            "AA:BB:CC:DD:EE:FF:443",
            "bluetooth mac",
        )?;
        check_eq(
            format_host_port("aa:bb:cc:dd:ee:ff", 22),
            "aa:bb:cc:dd:ee:ff:22",
            "lowercase mac",
        )?;
        check_eq(
            format_host_port("example.com:8080", 443),
            "example.com:8080:443",
            "already-ported host keeps its own colon",
        )?;
        Ok(())
    }

    /// 4.20: a scoped IPv6 literal still gets brackets, because without them
    /// the port is swallowed into the address part.
    #[test]
    fn zoned_ipv6_is_bracketed() -> Result<()> {
        check_eq(
            format_host_port("fe80::1%eth0", 53),
            "[fe80::1%eth0]:53",
            "zoned link-local v6",
        )?;
        Ok(())
    }

    #[test]
    fn ipv4_is_still_not_bracketed() -> Result<()> {
        check_eq(
            format_host_port("192.0.2.1", 8080),
            "192.0.2.1:8080",
            "ipv4 never bracketed",
        )?;
        Ok(())
    }
}
