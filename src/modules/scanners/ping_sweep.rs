//! Single-host liveness probe. The scheduler handles target fan-out
//! (CIDR / file / random / multi); this module only probes one host.
//!
//! Probe order: one ICMP echo (via the system `ping` binary so we don't
//! need cap_net_raw), then a TCP connect on a small set of commonly-open
//! ports. Reports a host as up if any probe succeeds.
//!
//! Honours the global `port` option for the TCP probe (falls back to a
//! built-in port list).

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use tokio::process::Command;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

const DEFAULT_TCP_PORTS: &[u16] = &[80, 443, 22, 445, 3389, 8080];
const DEFAULT_ICMP_TIMEOUT_SECS: u64 = 2;
const DEFAULT_TCP_TIMEOUT_MS: u64 = 800;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "ICMP Ping Sweep".to_string(),
        description: "Single-host liveness probe — ICMP echo, then a small TCP connect \
                      pre-check on common ports. Used as a per-host probe inside the \
                      scheduler's CIDR / random / file fan-out, so the operator gets \
                      the same `up?` answer for one host or a /16 with no extra plumbing."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("ping_sweep requires a single-host target")?;
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    let host = host_only(target);
    ctx.rate_limit(&host).await;
    let ip: IpAddr = match resolve_async(&host).await {
        Ok(ip) => ip,
        Err(e) => {
            crate::meprintln!("[-] {}: resolve failed: {e:#}", host);
            return Ok(ModuleOutcome::ok());
        }
    };

    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    // Ping the resolved IP literal, never raw operator input: a target like
    // `-c5`/`--help` would otherwise be parsed as ping options.
    let icmp_ok = icmp_probe(ip, DEFAULT_ICMP_TIMEOUT_SECS).await;
    if !icmp_ok && ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    let tcp_ok = if !icmp_ok {
        tcp_fallback(ctx, ip).await
    } else {
        true
    };

    if !icmp_ok && !tcp_ok {
        if !ctx.is_cancelled() && !crate::utils::is_batch_mode() {
            crate::mprintln!("{}", format!("[-] {}: no response", host).dimmed());
        }
        return Ok(ModuleOutcome::ok());
    }

    let method = if icmp_ok { "ICMP" } else { "TCP" };
    crate::mprintln!(
        "{}",
        format!("[+] {} is up ({})", host, method).green().bold()
    );
    crate::workspace::track_host(&host, None, None).await;
    crate::workspace::add_note(&host, &format!("[ping_sweep] alive via {}", method)).await;

    let mut outcome = ModuleOutcome::ok();
    outcome.findings.push(Finding {
        target: host.clone(),
        kind: FindingKind::Note,
        message: format!("{} is up (via {})", host, method),
        data: Some(serde_json::json!({
            "method": method,
            "ip": ip.to_string(),
        })),
    });
    Ok(outcome)
}

fn host_only(target: &str) -> String {
    let trimmed = target.trim();
    let trimmed = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let trimmed = trimmed.split('/').next().unwrap_or(trimmed);
    // Bare IPv6 literal FIRST: the rsplit(':') below truncated `2001:db8::1`
    // to `2001:db8:` (final segment "1" looks like a port).
    if trimmed.parse::<IpAddr>().is_ok() {
        return trimmed.to_string();
    }
    if let Some(stripped) = trimmed.strip_prefix('[')
        && let Some((ipv6, _)) = stripped.split_once(']')
    {
        return ipv6.to_string();
    }
    // host:port only when there is exactly ONE colon (hostname/IPv4 + port).
    if trimmed.matches(':').count() == 1
        && let Some((before, after)) = trimmed.rsplit_once(':')
        && !after.is_empty()
        && after.chars().all(|c| c.is_ascii_digit())
    {
        return before.to_string();
    }
    trimmed.to_string()
}

async fn resolve_async(host: &str) -> Result<IpAddr> {
    match host.parse::<IpAddr>() {
        Ok(ip) => return Ok(ip),
        Err(e) => tracing::trace!("'{}' is not a literal IP ({e}); resolving via DNS", host),
    }
    // Async DNS (tokio::net::lookup_host) — the std ToSocketAddrs call blocked
    // a runtime thread per probe.
    let lookup = crate::utils::network::format_host_port(host, 0);
    let mut addrs = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(&lookup))
        .await
        .with_context(|| format!("DNS lookup timed out for '{}'", host))?
        .with_context(|| format!("DNS lookup failed for '{}'", host))?;
    addrs
        .next()
        .map(|a| a.ip())
        .ok_or_else(|| anyhow!("no addresses returned for '{}'", host))
}

async fn icmp_probe(ip: IpAddr, timeout_secs: u64) -> bool {
    let host_str = ip.to_string();
    let host = host_str.as_str();

    #[cfg(target_os = "linux")]
    let bin = "ping";
    #[cfg(target_os = "linux")]
    let timeout_str = timeout_secs.to_string();
    #[cfg(target_os = "linux")]
    let args = vec!["-c", "1", "-W", timeout_str.as_str(), "--", host];

    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    let bin = if ip.is_ipv6() { "ping6" } else { "ping" };
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    let timeout_str = timeout_secs.to_string();
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    let args = vec!["-c", "1", "-t", timeout_str.as_str(), "--", host];

    #[cfg(target_os = "windows")]
    let bin = "ping";
    #[cfg(target_os = "windows")]
    let timeout_str = (timeout_secs * 1000).to_string();
    #[cfg(target_os = "windows")]
    let args = vec!["-n", "1", "-w", timeout_str.as_str(), host];

    let result = tokio::time::timeout(
        Duration::from_secs(timeout_secs + 1),
        Command::new(bin).args(&args).output(),
    )
    .await;
    match result {
        Ok(Ok(out)) => out.status.success(),
        _ => false,
    }
}

async fn tcp_fallback(ctx: &ModuleCtx, ip: IpAddr) -> bool {
    let mut ports: Vec<u16> = Vec::with_capacity(DEFAULT_TCP_PORTS.len() + 1);
    if let Some(p) = crate::tenant::resolve()
        .global_options()
        .try_get("port")
        .and_then(|v| v.parse::<u16>().ok())
    {
        ports.push(p);
    }
    for &p in DEFAULT_TCP_PORTS {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }

    let timeout = Duration::from_millis(DEFAULT_TCP_TIMEOUT_MS);
    for port in ports {
        if ctx.is_cancelled() {
            return false;
        }
        if crate::utils::tcp_port_open(ip, port, timeout).await {
            return true;
        }
    }
    false
}

crate::register_native_module!(crate::module::Category::Scanners, "ping_sweep", native);

#[cfg(test)]
mod tests {
    use super::host_only;

    #[test]
    fn host_only_keeps_bare_ipv6_intact() {
        assert_eq!(host_only("2001:db8::1"), "2001:db8::1"); // audit-allow: test
        assert_eq!(host_only("[2001:db8::1]:8443"), "2001:db8::1"); // audit-allow: test
        assert_eq!(host_only("example.com:8443"), "example.com"); // audit-allow: test
        assert_eq!(host_only("10.0.0.1:22"), "10.0.0.1"); // audit-allow: test
        assert_eq!(host_only("example.com"), "example.com"); // audit-allow: test
    }
}
