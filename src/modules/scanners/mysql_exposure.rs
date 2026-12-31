//! MySQL/MariaDB exposure detector.
//!
//! Connects to TCP/3306 (configurable), reads the initial server-greeting
//! handshake packet and reports the server protocol + version. If the
//! server replies with an ERR packet (often "Host '...' is not allowed to
//! connect"), that still confirms the service is exposed and reachable
//! from the test origin — which is itself a finding.

use anyhow::{Context, Result};
use colored::Colorize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_int_range, cfg_prompt_port, tcp_port_open};

const TCP_TIMEOUT_SECS: i64 = 4;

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
        "║   MySQL / MariaDB Exposure Detector                          ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Reads handshake banner — exposes version & ACL behaviour   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "MySQL / MariaDB Exposure Detector".to_string(),
        description: "Connects to TCP/3306 (configurable), reads the server greeting handshake, \
                      and reports the protocol byte + advertised version. If the server replies \
                      with an ERR packet (host not allowed) the banner still confirms exposure. \
                      Detection only — no authentication is attempted."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://dev.mysql.com/doc/internals/en/connection-phase-packets.html".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("mysql_exposure requires a single-host target")?;
    display_banner();
    let host = sanitize_host(target);

    let port = cfg_prompt_port("port", "MySQL port", 3306).await?;
    let timeout_secs = u64::try_from(
        cfg_prompt_int_range("timeout", "TCP timeout (seconds)", TCP_TIMEOUT_SECS, 1, 30).await?,
    )
    .context("timeout out of range")?;

    let mut outcome = ModuleOutcome::ok();
    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let timeout_dur = Duration::from_secs(timeout_secs);
    let host_port = crate::utils::network::format_host_port(&host, port);
    crate::mprintln!("{}", format!("[*] Target: {}", host_port).cyan());

    ctx.rate_limit(&host).await;

    let remote = timeout(
        timeout_dur,
        crate::utils::network::resolve_host_port_one(&host, port),
    )
    .await
    .with_context(|| format!("DNS resolution timed out for {}", host))?
    .with_context(|| format!("Could not resolve {}", host))?;
    let ip = remote.ip();

    if !tcp_port_open(ip, port, timeout_dur).await {
        crate::mprintln!("{}", format!("[-] {} closed/filtered", host_port).red());
        return Ok(outcome);
    }

    match grab_handshake(ip, port, timeout_dur).await {
        Ok(banner) => {
            let clean_banner = crate::utils::sanitize::scrub_stored_text(&banner);
            crate::mprintln!(
                "{}",
                format!(
                    "[+] MySQL/MariaDB exposed on {} — {}",
                    host_port, clean_banner
                )
                .green()
                .bold()
            );
            outcome.findings.push(Finding {
                target: host_port.clone(),
                kind: FindingKind::Banner,
                message: format!("MySQL/MariaDB on {} — {}", host_port, clean_banner),
                data: Some(serde_json::json!({
                    "host": host,
                    "port": port,
                    "service": "mysql",
                    "banner": clean_banner,
                })),
            });
        }
        Err(e) => {
            crate::mprintln!(
                "{}",
                format!("[?] {} reachable but banner read failed: {}", host_port, e).yellow()
            );
        }
    }
    Ok(outcome)
}

async fn grab_handshake(ip: IpAddr, port: u16, timeout_dur: Duration) -> Result<String> {
    let addr = SocketAddr::new(ip, port);
    let mut stream = crate::utils::network::tcp_connect_addr(addr, timeout_dur)
        .await
        .context("connect failed")?;
    let mut buf = [0u8; 256];
    let n = timeout(timeout_dur, stream.read(&mut buf))
        .await
        .context("read timeout")?
        .context("read failed")?;
    let slice = buf.get(..n).context("short handshake")?;
    parse_mysql_handshake(slice)
}

fn parse_mysql_handshake(buf: &[u8]) -> Result<String> {
    if buf.len() < 5 {
        anyhow::bail!("short handshake ({} bytes)", buf.len());
    }
    let len0 = usize::from(*buf.first().context("missing len0")?);
    let len1 = usize::from(*buf.get(1).context("missing len1")?);
    let len2 = usize::from(*buf.get(2).context("missing len2")?);
    let payload_len = len0 | (len1 << 8) | (len2 << 16);
    let seq = *buf.get(3).context("missing sequence id")?;
    let protocol = *buf.get(4).context("missing protocol byte")?;

    // MySQL initial server greeting or initial ERR packet always uses sequence_id == 0
    // and a reasonable non-zero payload length.
    if seq != 0 || payload_len == 0 || payload_len > 65_535 {
        anyhow::bail!("not a MySQL/MariaDB handshake packet (invalid framing)");
    }

    if protocol == 0xff {
        if buf.len() < 7 {
            anyhow::bail!("truncated MySQL ERR packet");
        }
        let err_lo = *buf.get(5).context("missing err_lo")?;
        let err_hi = *buf.get(6).context("missing err_hi")?;
        let err_code = u16::from_le_bytes([err_lo, err_hi]);
        let msg_start = 7usize;
        let tail = buf.get(msg_start..).unwrap_or(&[]);
        let tail_start = tail.len().saturating_sub(96);
        let tail_slice = tail.get(tail_start..).unwrap_or(&[]);
        let s: String = tail_slice
            .iter()
            .map(|b| {
                if (0x20..=0x7e).contains(b) {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        return Ok(format!("ERR({}) packet: {}", err_code, s.trim()));
    }

    // Valid MySQL/MariaDB server greeting protocol versions are 9 or 10.
    if protocol != 10 && protocol != 9 {
        anyhow::bail!(
            "not a MySQL/MariaDB handshake packet (unexpected protocol byte {})",
            protocol
        );
    }

    let mut end = 5usize;
    let mut found_nul = false;
    while let Some(&b) = buf.get(end) {
        if b == 0 {
            found_nul = true;
            break;
        }
        end += 1;
    }
    if !found_nul || end == 5 {
        anyhow::bail!("not a MySQL/MariaDB handshake packet (missing version string)");
    }
    let version = buf
        .get(5..end)
        .and_then(|s| std::str::from_utf8(s).ok())
        .filter(|s| s.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        .context("not a MySQL/MariaDB handshake packet (non-printable version)")?;
    Ok(format!("proto={} version={}", protocol, version))
}

fn sanitize_host(target: &str) -> String {
    let t = target.trim();
    let t = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .unwrap_or(t);
    let t = t.split('/').next().unwrap_or(t);
    if t.parse::<IpAddr>().is_ok() {
        return t.to_string();
    }
    if let Some(stripped) = t.strip_prefix('[')
        && let Some((ipv6, _)) = stripped.split_once(']')
    {
        return ipv6.to_string();
    }
    if t.matches(':').count() == 1
        && let Some((before, after)) = t.rsplit_once(':')
        && !after.is_empty()
        && after.chars().all(|c| c.is_ascii_digit())
    {
        return before.to_string();
    }
    t.to_string()
}

crate::register_native_module!(crate::module::Category::Scanners, "mysql_exposure", native);
