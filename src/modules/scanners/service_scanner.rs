//! Multi-Protocol Service Version Detection Scanner
//!
//! Connects to multiple ports concurrently and grabs banners/versions for
//! various network services in a single scan pass. Supports FTP, SSH, Telnet,
//! SMTP, POP3, IMAP, MySQL, PostgreSQL, Redis, MongoDB, Memcached, RDP, VNC,
//! and Elasticsearch.
//!
//! For authorized penetration testing only.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no,
};

/// Default ports to scan when the user accepts the default list.
const DEFAULT_PORTS: &str = "21,22,23,25,110,143,443,3306,3389,5432,5900,6379,9200,11211,27017";
const DEFAULT_CONCURRENCY: i64 = 20;
const DEFAULT_TIMEOUT_SECS: i64 = 5;

// ---------------------------------------------------------------------------
// Module metadata
// ---------------------------------------------------------------------------

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Multi-Protocol Service Version Scanner".to_string(),
        description: "Connects to common service ports and grabs banners/version \
                       strings using protocol-specific probes. Detects FTP, SSH, \
                       Telnet, SMTP, POP3, IMAP, MySQL, PostgreSQL, Redis, MongoDB, \
                       Memcached, RDP, VNC, and Elasticsearch."
            .to_string(),
        authors: vec!["rustsploit contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

// ---------------------------------------------------------------------------
// Service result
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ServiceResult {
    port: u16,
    service: String,
    version: String,
    banner: String,
    notes: String,
}

impl ServiceResult {
    fn new(port: u16) -> Self {
        Self {
            port,
            service: String::new(),
            version: String::new(),
            banner: String::new(),
            notes: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("service_scanner requires a single-host target")?;

    display_banner();

    let mut outcome = ModuleOutcome::ok();

    // --- Prompts ---
    let port_list_str =
        cfg_prompt_default("ports", "Ports to scan (comma-separated)", DEFAULT_PORTS).await?;

    let ports = parse_port_list(&port_list_str)?;
    if ports.is_empty() {
        return Err(anyhow!("No valid ports specified"));
    }

    let concurrency_raw = cfg_prompt_int_range(
        "concurrency",
        "Concurrency (simultaneous probes)",
        DEFAULT_CONCURRENCY,
        1,
        500,
    )
    .await?;
    let concurrency = usize::try_from(concurrency_raw).context("invalid concurrency")?;

    let timeout_secs_raw = cfg_prompt_int_range(
        "timeout",
        "Connection timeout (seconds)",
        DEFAULT_TIMEOUT_SECS,
        1,
        60,
    )
    .await?;
    let timeout_secs = u64::try_from(timeout_secs_raw).context("invalid timeout")?;

    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;
    let output_file = if save_results {
        cfg_prompt_output_file("output_file", "Output filename", "service_scan_results.txt").await?
    } else {
        String::new()
    };

    // Prompt-harvest dry run: every `cfg_prompt_*` answer above is now cached
    // for the batch, so there's nothing more to do. Returning here means the
    // placeholder host is never actually scanned and no results file is written.
    if ctx.prompt_only {
        return Ok(outcome);
    }

    // --- Run scan ---
    // Suppress per-host scan-status messages in batch mode so the console
    // isn't flooded with "[*] Scanning X ports on <ip>" for every host.
    if !crate::utils::is_batch_mode() {
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!(
                "[*] Scanning {} ports on {} (concurrency={}, timeout={}s)",
                ports.len(),
                target,
                concurrency,
                timeout_secs
            )
            .cyan()
            .bold()
        );
        crate::mprintln!();
    }

    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(concurrency));
    let target_str = target.to_string();

    let mut handles = Vec::with_capacity(ports.len());
    for port in &ports {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        let permit = semaphore.clone().acquire_owned().await?;
        let tgt = target_str.clone();
        let p = *port;
        let to = timeout_secs;
        let cancel = ctx.cancel.clone();
        handles.push(tokio::spawn(async move {
            let permit = permit;
            if cancel.is_cancelled() {
                drop(permit);
                return None;
            }
            let res = probe_service(&tgt, p, to).await;
            drop(permit);
            res
        }));
    }

    let mut results: Vec<ServiceResult> = Vec::new();
    for handle in handles {
        match handle.await {
            Ok(Some(r)) => {
                outcome.findings.push(Finding {
                    target: target_str.clone(),
                    kind: FindingKind::Banner,
                    message: format!(
                        "{}:{} {} {} {}",
                        target_str, r.port, r.service, r.version, r.banner
                    ),
                    data: Some(serde_json::json!({
                        "host": target_str,
                        "port": r.port,
                        "service": r.service,
                        "version": r.version,
                        "banner": r.banner,
                        "notes": r.notes,
                    })),
                });
                results.push(r);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::debug!("probe failed: {e}");
            }
        }
    }

    // Sort by port number for tidy output.
    results.sort_by_key(|r| r.port);

    // --- Display results table ---
    print_results_table(&results);

    // --- Save to file ---
    // In a mass-scan fan-out (`batch_mode`), every host runs this module. A
    // per-host file save would have all hosts racing to overwrite the same path,
    // and the status lines would spam the console once per host. So restrict the
    // file save + the per-host "scan complete" summary to interactive
    // single-target runs; in a sweep, findings flow through `outcome` instead and
    // only hosts that actually have services print their results table.
    if save_results && !output_file.is_empty() && !crate::utils::is_batch_mode() {
        save_results_to_file(&results, &output_file, target).await?;
        crate::mprintln!("{}", format!("[*] Results saved to {}", output_file).cyan());
    }

    if !crate::utils::is_batch_mode() {
        crate::mprintln!(
            "\n{}",
            format!(
                "[*] Scan complete: {} services detected on {}",
                results.len(),
                target
            )
            .green()
            .bold()
        );
    }

    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Display helpers
// ---------------------------------------------------------------------------

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Multi-Protocol Service Version Scanner                        ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Detect service versions across common network ports           ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

fn print_results_table(results: &[ServiceResult]) {
    if results.is_empty() {
        // Don't print "no services" for every host of a mass sweep — that is the
        // common case across millions of hosts and would bury the real hits.
        // Keep it for interactive single-target runs where it's useful feedback.
        if !crate::utils::is_batch_mode() {
            crate::mprintln!("{}", "[!] No services detected.".yellow());
        }
        return;
    }

    // Column widths
    let w_port = 7;
    let w_svc = 16;
    let w_ver = 28;
    let w_banner = 40;
    let w_notes = 24;

    let separator = format!(
        "+{:-<w_port$}+{:-<w_svc$}+{:-<w_ver$}+{:-<w_banner$}+{:-<w_notes$}+",
        "",
        "",
        "",
        "",
        "",
        w_port = w_port + 2,
        w_svc = w_svc + 2,
        w_ver = w_ver + 2,
        w_banner = w_banner + 2,
        w_notes = w_notes + 2
    );

    crate::mprintln!("\n{}", "=== Service Detection Results ===".cyan().bold());
    crate::mprintln!("{}", separator);
    crate::mprintln!(
        "| {:<w_port$} | {:<w_svc$} | {:<w_ver$} | {:<w_banner$} | {:<w_notes$} |",
        "Port",
        "Service",
        "Version",
        "Banner",
        "Notes",
        w_port = w_port,
        w_svc = w_svc,
        w_ver = w_ver,
        w_banner = w_banner,
        w_notes = w_notes
    );
    crate::mprintln!("{}", separator);

    for r in results {
        let banner_display = truncate_display(&sanitize_banner(&r.banner), w_banner);
        let version_display = truncate_display(&r.version, w_ver);
        let notes_display = truncate_display(&r.notes, w_notes);

        crate::mprintln!(
            "| {:<w_port$} | {:<w_svc$} | {:<w_ver$} | {:<w_banner$} | {:<w_notes$} |",
            r.port.to_string().green(),
            r.service.yellow(),
            version_display,
            banner_display.dimmed(),
            notes_display,
            w_port = w_port,
            w_svc = w_svc,
            w_ver = w_ver,
            w_banner = w_banner,
            w_notes = w_notes
        );
    }

    crate::mprintln!("{}", separator);
}

fn truncate_display(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let end = max.saturating_sub(3);
        let truncated: String = s.chars().take(end).collect();
        format!("{}...", truncated)
    }
}

/// Strip control characters and collapse whitespace for readable banner display.
fn sanitize_banner(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Run the captured banner through the Recog fingerprint database `db_name`
/// (e.g. "ssh", "ftp", "smtp", "http", "mysql") and, on a match, enrich the
/// `ServiceResult` with the structured product/version/OS Recog extracted.
///
/// Recog's structured product+version takes precedence over the manual
/// substring parse (which it supersedes); OS and vendor details are recorded in
/// the `notes` field. Returns `true` when a Recog fingerprint matched.
fn enrich_with_recog(r: &mut ServiceResult, db_name: &str, banner: &str) -> bool {
    if banner.trim().is_empty() {
        return false;
    }
    let m = crate::utils::recog::match_banner(db_name, banner);
    if !m.matched {
        return false;
    }
    tracing::debug!(
        db = db_name,
        port = r.port,
        "service_scanner: recog fingerprint matched"
    );

    // Prefer Recog's product+version summary as the version label.
    if let Some(summary) = m.summary() {
        if !summary.is_empty() {
            r.version = summary;
        }
    }

    // Append vendor / OS detail to notes without clobbering existing notes.
    let mut extra: Vec<String> = Vec::new();
    if let Some(vendor) = m.vendor() {
        extra.push(format!("vendor={}", vendor));
    }
    if let Some(os) = m.os_product() {
        extra.push(format!("os={}", os));
    }
    if let Some(cpe) = m.get("service.cpe23") {
        extra.push(format!("cpe={}", cpe));
    }
    if !extra.is_empty() {
        let detail = format!("recog: {}", extra.join(", "));
        if r.notes.is_empty() {
            r.notes = detail;
        } else {
            r.notes = format!("{}, {}", r.notes, detail);
        }
    }

    true
}

async fn save_results_to_file(results: &[ServiceResult], path: &str, target: &str) -> Result<()> {
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(out, "Service Version Scan Results for {}", target)?;
    writeln!(
        out,
        "Timestamp: {}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
    )?;
    writeln!(out, "{}", "-".repeat(80))?;
    writeln!(
        out,
        "{:<8} {:<16} {:<30} Notes",
        "Port", "Service", "Version"
    )?;
    writeln!(out, "{}", "-".repeat(80))?;

    for r in results {
        writeln!(
            out,
            "{:<8} {:<16} {:<30} {}",
            r.port, r.service, r.version, r.notes
        )?;
        if !r.banner.is_empty() {
            writeln!(out, "         Banner: {}", sanitize_banner(&r.banner))?;
        }
    }

    writeln!(out, "\n{} services detected.", results.len())?;
    crate::utils::persistence::atomic_write(std::path::Path::new(path), out.as_bytes())
        .await
        .with_context(|| format!("Failed to write output file: {}", path))?;
    Ok(())
}

async fn read_with_timeout(
    stream: &mut TcpStream,
    buf: &mut [u8],
    dur: Duration,
    label: &str,
) -> Option<usize> {
    match timeout(dur, stream.read(buf)).await {
        Ok(Ok(n)) => Some(n),
        Ok(Err(e)) => {
            tracing::trace!("{label} read error: {e}");
            None
        }
        Err(e) => {
            tracing::trace!("{label} read timed out: {e}");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Port list parsing
// ---------------------------------------------------------------------------

fn parse_port_list(input: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for token in input.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start_str, end_str)) = token.split_once('-') {
            let start: u16 = start_str
                .trim()
                .parse()
                .with_context(|| format!("Invalid port range start: {}", start_str))?;
            let end: u16 = end_str
                .trim()
                .parse()
                .with_context(|| format!("Invalid port range end: {}", end_str))?;
            if start > end {
                return Err(anyhow!("Invalid port range: {}-{}", start, end));
            }
            for p in start..=end {
                ports.push(p);
            }
        } else {
            let p: u16 = token
                .parse()
                .with_context(|| format!("Invalid port number: {}", token))?;
            ports.push(p);
        }
    }
    // Deduplicate while preserving order.
    let mut seen = std::collections::HashSet::new();
    ports.retain(|p| seen.insert(*p));
    Ok(ports)
}

// ---------------------------------------------------------------------------
// Core probe dispatcher
// ---------------------------------------------------------------------------

async fn probe_service(target: &str, port: u16, timeout_secs: u64) -> Option<ServiceResult> {
    let addr = crate::utils::network::format_host_port(target, port);
    let dur = Duration::from_secs(timeout_secs);

    let stream = match crate::utils::network::tcp_connect_str(&addr, dur).await {
        Ok(s) => s,
        Err(e) => {
            tracing::trace!(target = %addr, port, "service probe connect failed: {}", e);
            return None;
        }
    };

    let probed = match port {
        21 => probe_ftp(stream, port, dur).await,
        22 => probe_ssh(stream, port, dur).await,
        23 => probe_telnet(stream, port, dur).await,
        25 => probe_smtp(stream, port, dur).await,
        110 => probe_pop3(stream, port, dur).await,
        143 => probe_imap(stream, port, dur).await,
        443 | 8443 => {
            drop(stream);
            probe_https(target, port, dur).await
        }
        3306 => probe_mysql(stream, port, dur).await,
        3389 => probe_rdp(stream, port, dur).await,
        5432 => probe_postgres(stream, port, dur).await,
        5900 => probe_vnc(stream, port, dur).await,
        6379 => probe_redis(stream, port, dur).await,
        9200 => probe_elasticsearch(stream, port, dur).await,
        11211 => probe_memcached(stream, port, dur).await,
        27017 => probe_mongodb(stream, port, dur).await,
        _ => probe_generic(stream, port, dur).await,
    };
    // Evidence gate: several probes preset `service` from the port number and
    // return Some(...) even on immediate EOF / write failure. A bare port
    // number is not a service identification — require banner/version (or a
    // protocol-response note) before reporting the service at all.
    match probed {
        Some(mut r) if has_service_evidence(&r) => {
            r.banner = crate::utils::sanitize::scrub_stored_text(&r.banner);
            r.version = crate::utils::sanitize::scrub_stored_text(&r.version);
            r.notes = crate::utils::sanitize::scrub_stored_text(&r.notes);
            Some(r)
        }
        Some(r) => {
            tracing::debug!(
                port,
                service = %r.service,
                "service probe on port {port} returned no banner evidence — not reporting as a service"
            );
            None
        }
        None => None,
    }
}

/// True when a probe produced actual protocol evidence (banner/version, or a
/// note that only a real protocol response produces). Port-number-only
/// results and EOF/write-failure stubs have none of these.
fn has_service_evidence(r: &ServiceResult) -> bool {
    if !r.banner.trim().is_empty() || !r.version.trim().is_empty() {
        return true;
    }
    !matches!(
        r.notes.trim(),
        "" | "Open, no banner" | "TLS connection failed or timeout"
    )
}

// ---------------------------------------------------------------------------
// Protocol-specific probes
// ---------------------------------------------------------------------------

/// FTP (port 21) -- read banner, detect server software, check anonymous.
async fn probe_ftp(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "FTP".to_string();

    let mut buf = vec![0u8; 2048];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    let slice = buf.get(..n)?;
    let banner = String::from_utf8_lossy(slice).to_string();
    r.banner = banner.trim().to_string();

    // Detect version
    let lower = r.banner.to_lowercase();
    if lower.contains("proftpd") {
        r.version = extract_version_after(&r.banner, "ProFTPD");
    } else if lower.contains("vsftpd") {
        r.version = extract_version_after(&r.banner, "vsftpd");
    } else if lower.contains("pure-ftpd") {
        r.version = extract_version_after(&r.banner, "Pure-FTPd");
    } else if lower.contains("filezilla") {
        r.version = extract_version_after(&r.banner, "FileZilla");
    } else if lower.contains("microsoft ftp") {
        r.version = "Microsoft FTP Service".to_string();
    } else if lower.contains("wu-") {
        r.version = extract_version_after(&r.banner, "wu-");
    }

    // Recog fingerprint pass — overrides/augments the manual parse above with a
    // structured product/version and vendor/OS detail when a fingerprint hits.
    let ftp_banner = r.banner.clone();
    enrich_with_recog(&mut r, "ftp", &ftp_banner);

    // Check anonymous access — proper FTP handshake
    let anon_cmd = b"USER anonymous\r\n";
    if stream.write_all(anon_cmd).await.is_ok() {
        let mut anon_buf = vec![0u8; 512];
        if let Some(an) = read_with_timeout(&mut stream, &mut anon_buf, dur, "FTP USER").await
            && an > 0
            && let Some(slice) = anon_buf.get(..an)
        {
            let resp = String::from_utf8_lossy(slice);
            if resp.starts_with("230") {
                // 230 = Logged in without password
                r.notes = "ANONYMOUS LOGIN ALLOWED (no password)".to_string();
            } else if resp.starts_with("331") {
                // 331 = Password required — send anonymous email
                if stream.write_all(b"PASS anonymous@\r\n").await.is_ok() {
                    let mut pass_buf = vec![0u8; 512];
                    if let Some(pn) =
                        read_with_timeout(&mut stream, &mut pass_buf, dur, "FTP PASS").await
                        && pn > 0
                        && let Some(pslice) = pass_buf.get(..pn)
                    {
                        let pass_resp = String::from_utf8_lossy(pslice);
                        if pass_resp.starts_with("230") {
                            r.notes = "ANONYMOUS LOGIN ALLOWED".to_string();
                        } else if pass_resp.starts_with("530") {
                            r.notes = "Anonymous login denied".to_string();
                        }
                    }
                }
            } else if resp.starts_with("530") {
                r.notes = "Anonymous login denied".to_string();
            }
        }
    }

    Some(r)
}

/// SSH (port 22) -- read banner line (e.g. SSH-2.0-OpenSSH_8.9).
async fn probe_ssh(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "SSH".to_string();

    let mut buf = vec![0u8; 512];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    let slice = buf.get(..n)?;
    let banner = String::from_utf8_lossy(slice).trim().to_string();
    r.banner = banner.clone();

    // SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6
    if let Some(idx) = banner.find("SSH-")
        && let Some(rest) = banner.get(idx..)
    {
        r.version = rest.to_string();
        if let Some(sw) = rest.split_whitespace().next() {
            r.version = sw.to_string();
        }
    }

    // Recog fingerprint pass — resolves OpenSSH/Dropbear/RouterOS etc. to a
    // structured product + version, replacing the raw banner-prefix above.
    enrich_with_recog(&mut r, "ssh", &banner);

    Some(r)
}

/// Telnet (port 23) -- connect and read initial data.
async fn probe_telnet(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "Telnet".to_string();

    let mut buf = vec![0u8; 2048];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    // Telnet negotiation bytes (IAC commands) start with 0xFF. Strip them for
    // display but keep the readable portion.
    let slice = buf.get(..n)?;
    let text_start = slice
        .iter()
        .position(|&b| (b != 0xFF && b.is_ascii_graphic()) || b == b' ')
        .unwrap_or(slice.len());

    let readable = String::from_utf8_lossy(slice.get(text_start..).unwrap_or(&[]))
        .trim()
        .to_string();
    r.banner = readable;

    if !r.banner.is_empty() {
        let lower = r.banner.to_lowercase();
        if lower.contains("linux") || lower.contains("ubuntu") || lower.contains("debian") {
            r.notes = "Linux-based device".to_string();
        } else if lower.contains("busybox") {
            r.notes = "BusyBox embedded".to_string();
        } else if lower.contains("mikrotik") {
            r.notes = "MikroTik router".to_string();
        }
    }

    Some(r)
}

/// SMTP (port 25) -- read banner, detect MTA software.
async fn probe_smtp(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "SMTP".to_string();

    let mut buf = vec![0u8; 2048];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    let slice = buf.get(..n)?;
    let banner = String::from_utf8_lossy(slice).trim().to_string();
    r.banner = banner.clone();

    let lower = banner.to_lowercase();
    if lower.contains("postfix") {
        r.version = "Postfix".to_string();
        r.version = extract_version_after(&banner, "Postfix");
        if r.version.is_empty() {
            r.version = "Postfix".to_string();
        }
    } else if lower.contains("exim") {
        r.version = extract_version_after(&banner, "Exim");
        if r.version.is_empty() {
            r.version = "Exim".to_string();
        }
    } else if lower.contains("sendmail") {
        r.version = extract_version_after(&banner, "Sendmail");
        if r.version.is_empty() {
            r.version = "Sendmail".to_string();
        }
    } else if lower.contains("microsoft") || lower.contains("exchange") {
        r.version = "Microsoft Exchange/SMTP".to_string();
    }

    if banner.starts_with("220") {
        r.notes = "Service ready".to_string();
    }

    // Recog fingerprint pass — structured MTA product/version (Exim, Postfix,
    // Sendmail, Exchange) plus OS detail when the banner reveals it.
    enrich_with_recog(&mut r, "smtp", &banner);

    Some(r)
}

/// POP3 (port 110) -- read +OK banner.
async fn probe_pop3(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "POP3".to_string();

    let mut buf = vec![0u8; 1024];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    let slice = buf.get(..n)?;
    let banner = String::from_utf8_lossy(slice).trim().to_string();
    r.banner = banner.clone();

    if banner.starts_with("+OK") {
        r.notes = "POP3 ready".to_string();
        let lower = banner.to_lowercase();
        if lower.contains("dovecot") {
            r.version = "Dovecot".to_string();
        } else if lower.contains("cyrus") {
            r.version = "Cyrus".to_string();
        } else if lower.contains("courier") {
            r.version = "Courier".to_string();
        }
    }

    Some(r)
}

/// IMAP (port 143) -- read * OK banner.
async fn probe_imap(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "IMAP".to_string();

    let mut buf = vec![0u8; 1024];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    let slice = buf.get(..n)?;
    let banner = String::from_utf8_lossy(slice).trim().to_string();
    r.banner = banner.clone();

    if banner.starts_with("* OK") {
        r.notes = "IMAP ready".to_string();
        let lower = banner.to_lowercase();
        if lower.contains("dovecot") {
            r.version = "Dovecot".to_string();
        } else if lower.contains("cyrus") {
            r.version = "Cyrus".to_string();
        } else if lower.contains("courier") {
            r.version = "Courier".to_string();
        }
    }

    Some(r)
}

/// HTTPS (port 443/8443) -- use reqwest to make an HTTPS request and extract server info.
async fn probe_https(target: &str, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "HTTPS".to_string();

    let url = format!(
        "{}/",
        crate::utils::sanitize::build_base_url("https", target, port)
    );
    let client = crate::utils::build_http_client(dur).ok()?;
    match client.get(&url).send().await {
        Ok(resp) => {
            let status = resp.status();
            let server = crate::utils::header_string(resp.headers(), "server");
            let powered_by = crate::utils::header_string(resp.headers(), "x-powered-by");
            r.banner = format!("{}", status);
            if !server.is_empty() {
                r.version = server.clone();
                r.notes = format!("Server: {}", server);
                // Recog fingerprint pass over the HTTP Server header — yields a
                // structured web-server product/version and host-OS detail.
                enrich_with_recog(&mut r, "http", &server);
            }
            if !powered_by.is_empty() {
                if r.notes.is_empty() {
                    r.notes = format!("X-Powered-By: {}", powered_by);
                } else {
                    r.notes = format!("{}, X-Powered-By: {}", r.notes, powered_by);
                }
            }
        }
        Err(e) => {
            tracing::debug!("TLS probe failed: {e}");
            r.notes = "TLS connection failed or timeout".to_string();
        }
    }
    Some(r)
}

/// MySQL (port 3306) -- read greeting packet, extract version string.
async fn probe_mysql(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "MySQL".to_string();

    let mut buf = vec![0u8; 2048];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n < 5 {
        return Some(r);
    }

    // MySQL greeting packet layout:
    //   bytes 0-2: payload length (little-endian)
    //   byte  3  : sequence id
    //   byte  4  : protocol version (typically 10)
    //   byte  5+ : null-terminated version string
    let protocol_version = *buf.get(4)?;
    r.notes = format!("Protocol v{}", protocol_version);

    // Extract null-terminated version string starting at byte 5.
    if let Some(version_bytes) = buf.get(5..n) {
        let version_end = version_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(version_bytes.len());
        let version_str =
            String::from_utf8_lossy(version_bytes.get(..version_end).unwrap_or(version_bytes))
                .to_string();
        if !version_str.is_empty() {
            r.version = version_str.clone();
            r.banner = format!("MySQL {}", version_str);
            if version_str.to_lowercase().contains("mariadb") {
                r.service = "MariaDB".to_string();
            }
            // Recog fingerprint pass over the raw handshake version string —
            // distinguishes MySQL vs MariaDB and pins the numeric version/CPE.
            enrich_with_recog(&mut r, "mysql", &version_str);
        }
    }

    Some(r)
}

/// PostgreSQL (port 5432) -- send SSLRequest, read response.
async fn probe_postgres(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "PostgreSQL".to_string();

    // Send an SSLRequest message: length (8 bytes big-endian) + SSL request code.
    // This is a safe way to detect PostgreSQL -- it responds with 'N' (no SSL) or
    // 'S' (SSL supported) without requiring authentication.
    let ssl_request: [u8; 8] = [
        0x00, 0x00, 0x00, 0x08, // length = 8
        0x04, 0xd2, 0x16, 0x2f, // SSL request code = 80877103
    ];

    if let Err(e) = stream.write_all(&ssl_request).await {
        tracing::trace!("PostgreSQL SSL request write failed: {e}");
        return Some(r);
    }

    let mut buf = vec![0u8; 1024];
    if let Some(n) = read_with_timeout(&mut stream, &mut buf, dur, "PostgreSQL SSL").await
        && n > 0
        && let Some(slice) = buf.get(..n)
    {
        match slice.first().copied() {
            Some(b'S') => {
                r.notes = "SSL supported".to_string();
                r.version = "PostgreSQL (SSL)".to_string();
            }
            Some(b'N') => {
                r.notes = "SSL not supported".to_string();
                r.version = "PostgreSQL".to_string();
            }
            _ => {
                r.banner = String::from_utf8_lossy(slice).trim().to_string();
            }
        }
    }

    Some(r)
}

/// Redis (port 6379) -- send INFO, check for redis_version, detect auth.
async fn probe_redis(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "Redis".to_string();

    if let Err(e) = stream.write_all(b"INFO\r\n").await {
        tracing::trace!("Redis INFO write failed: {e}");
        return Some(r);
    }

    let mut buf = vec![0u8; 4096];
    let n = match timeout(dur, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Some(r),
    };

    let Some(slice) = buf.get(..n) else {
        return Some(r);
    };
    let response = String::from_utf8_lossy(slice).to_string();

    if response.contains("NOAUTH") || response.contains("-ERR") {
        r.notes = "Authentication required".to_string();
        // Even with auth required, the error message often reveals the version.
        if response.contains("redis_version") {
            r.version = extract_redis_version(&response);
        }
        return Some(r);
    }

    if response.contains("redis_version") {
        r.version = extract_redis_version(&response);
        r.notes = "No authentication (open)".to_string();
    }

    r.banner = truncate_display(&sanitize_banner(&response), 120);
    Some(r)
}

/// MongoDB (port 27017) -- send isMaster command, read response.
async fn probe_mongodb(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "MongoDB".to_string();

    // Minimal OP_MSG with isMaster: {isMaster: 1, $db: "admin"}
    // We use a lightweight OP_QUERY to the admin.$cmd collection.
    // OP_QUERY header (standard wire protocol v1):
    //   messageLength (4), requestID (4), responseTo (4), opCode=2004 (4),
    //   flags (4), fullCollectionName (null-terminated), numberToSkip (4),
    //   numberToReturn (4), query BSON document
    let is_master_bson: Vec<u8> = build_is_master_query();

    if let Err(e) = stream.write_all(&is_master_bson).await {
        tracing::trace!("MongoDB isMaster write failed: {e}");
        return Some(r);
    }

    let mut buf = vec![0u8; 4096];
    if let Some(n) = read_with_timeout(&mut stream, &mut buf, dur, "MongoDB isMaster").await
        && n > 0
        && let Some(data) = buf.get(..n)
    {
        // Look for version string pattern in the BSON response.
        // MongoDB includes "version" : "x.y.z" in the isMaster reply.
        let text = String::from_utf8_lossy(data);
        if let Some(ver) = extract_bson_string_field(&text, "version") {
            r.version = ver;
        }
        r.banner = format!("MongoDB ({}B response)", n);
        r.notes = "Responded to isMaster".to_string();
    }

    Some(r)
}

/// Memcached (port 11211) -- send "version\r\n", read VERSION response.
async fn probe_memcached(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "Memcached".to_string();

    if let Err(e) = stream.write_all(b"version\r\n").await {
        tracing::trace!("Memcached version write failed: {e}");
        return Some(r);
    }

    let mut buf = vec![0u8; 512];
    let n = match timeout(dur, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Some(r),
    };

    let Some(slice) = buf.get(..n) else {
        return Some(r);
    };
    let response = String::from_utf8_lossy(slice).trim().to_string();
    r.banner = response.clone();

    // Expected: "VERSION x.y.z"
    if response.starts_with("VERSION")
        && let Some((_, ver)) = response.split_once(' ')
    {
        r.version = ver.trim().to_string();
    }

    Some(r)
}

/// RDP (port 3389) -- send X.224 Connection Request, check response.
async fn probe_rdp(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "RDP".to_string();

    // X.224 Connection Request (CR) TPDU wrapped in a TPKT header.
    // TPKT: version=3, reserved=0, length=19
    // X.224 CR: length=14, CR code=0xE0, dst-ref=0, src-ref=0, class=0
    // Cookie: "Cookie: mstshash=test\r\n"
    let cookie = b"Cookie: mstshash=test\r\n";
    let x224_len = match u8::try_from(6 + cookie.len()) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("X.224 payload too large for u8 length: {e}");
            return None;
        }
    };
    let tpkt_len: u16 = 4 + 1 + u16::from(x224_len); // TPKT header (4) + x224 length byte + x224 payload

    let mut pkt = Vec::with_capacity(usize::from(tpkt_len));
    // TPKT header
    pkt.push(0x03); // version
    pkt.push(0x00); // reserved
    pkt.extend_from_slice(&tpkt_len.to_be_bytes()); // length
    // X.224 CR TPDU
    pkt.push(x224_len); // length indicator
    pkt.push(0xE0); // CR code
    pkt.extend_from_slice(&[0x00, 0x00]); // dst-ref
    pkt.extend_from_slice(&[0x00, 0x00]); // src-ref
    pkt.push(0x00); // class option
    pkt.extend_from_slice(cookie);

    if let Err(e) = stream.write_all(&pkt).await {
        tracing::trace!("RDP X.224 CR write failed: {e}");
        return Some(r);
    }

    let mut buf = vec![0u8; 1024];
    if let Some(n) = read_with_timeout(&mut stream, &mut buf, dur, "RDP X.224 CC").await {
        if n >= 7 {
            // TPKT response: version=3, X.224 CC code=0xD0
            if buf.first() == Some(&0x03) && buf.get(5) == Some(&0xD0) {
                r.version = "RDP (X.224 CC confirmed)".to_string();
                r.notes = "RDP service confirmed".to_string();
            } else {
                r.notes = "Unexpected response to X.224 CR".to_string();
            }
        } else if n > 0 {
            r.notes = format!("Short response ({}B)", n);
        }
    }

    Some(r)
}

/// VNC (port 5900) -- read RFB protocol version string.
async fn probe_vnc(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "VNC".to_string();

    let mut buf = vec![0u8; 256];
    let n = timeout(dur, stream.read(&mut buf)).await.ok()?.ok()?;
    if n == 0 {
        return Some(r);
    }

    let Some(slice) = buf.get(..n) else {
        return Some(r);
    };
    let banner = String::from_utf8_lossy(slice).trim().to_string();
    r.banner = banner.clone();

    // Expected: "RFB 003.008\n" (or 003.003, 003.007, etc.)
    if banner.starts_with("RFB ")
        && let Some((_, ver)) = banner.split_once(' ')
    {
        r.version = format!("RFB {}", ver.trim());
        r.notes = "VNC server".to_string();
    }

    Some(r)
}

/// Elasticsearch (port 9200) -- send HTTP GET /, parse JSON for version.
async fn probe_elasticsearch(
    mut stream: TcpStream,
    port: u16,
    dur: Duration,
) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "Elasticsearch".to_string();

    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if let Err(e) = stream.write_all(request).await {
        tracing::trace!("Elasticsearch HTTP request write failed: {e}");
        return Some(r);
    }

    let mut buf = vec![0u8; 8192];
    let n = match timeout(dur, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return Some(r),
    };

    let Some(slice) = buf.get(..n) else {
        return Some(r);
    };
    let response = String::from_utf8_lossy(slice).to_string();

    // Extract the JSON body (after the blank line).
    if let Some(body_start) = response.find("\r\n\r\n")
        && let Some(body) = response.get(body_start + 4..)
    {
        // Extract "number" field from the version object.
        // We parse manually to avoid pulling in serde_json just for this probe.
        if let Some(ver) = extract_json_field(body, "number") {
            r.version = ver;
        }
        if let Some(name) = extract_json_field(body, "cluster_name") {
            r.notes = format!("cluster={}", name);
        }

        r.banner = truncate_display(body.trim(), 120);
    } else {
        // Maybe not HTTP -- store whatever we got.
        r.banner = truncate_display(&sanitize_banner(&response), 120);
    }

    Some(r)
}

/// Generic probe for unknown ports -- try reading a banner, then send an
/// HTTP GET as a fallback.
async fn probe_generic(mut stream: TcpStream, port: u16, dur: Duration) -> Option<ServiceResult> {
    let mut r = ServiceResult::new(port);
    r.service = "unknown".to_string();

    let mut buf = vec![0u8; 2048];

    // First, try a passive read (many services send banners on connect).
    let short_dur = Duration::from_secs(dur.as_secs().min(2));
    if let Some(n) = read_with_timeout(&mut stream, &mut buf, short_dur, "generic banner").await
        && n > 0
        && let Some(slice) = buf.get(..n)
    {
        let banner = String::from_utf8_lossy(slice).trim().to_string();
        r.banner = banner.clone();
        detect_service_from_banner(&banner, &mut r);
        return Some(r);
    }

    // Fallback: send an HTTP GET and see if we get an HTTP response.
    let http_req = "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_string();
    if stream.write_all(http_req.as_bytes()).await.is_ok()
        && let Some(n) =
            read_with_timeout(&mut stream, &mut buf, short_dur, "generic HTTP fallback").await
        && n > 0
        && let Some(slice) = buf.get(..n)
    {
        let resp = String::from_utf8_lossy(slice).to_string();
        if resp.starts_with("HTTP/") {
            r.service = "HTTP".to_string();
            if let Some(server) = extract_http_header(&resp, "server") {
                r.version = server;
            }
        }
        r.banner = sanitize_banner(&resp);
        r.banner = truncate_display(&r.banner, 120);
        return Some(r);
    }

    // Port is open but no data -- still report it.
    r.notes = "Open, no banner".to_string();
    Some(r)
}

// ---------------------------------------------------------------------------
// Helper utilities
// ---------------------------------------------------------------------------

/// Try to detect a service from a banner string and update the ServiceResult.
fn detect_service_from_banner(banner: &str, r: &mut ServiceResult) {
    let lower = banner.to_lowercase();

    if lower.contains("ssh-") {
        r.service = "SSH".to_string();
        if let Some(idx) = banner.find("SSH-")
            && let Some(rest) = banner.get(idx..)
        {
            r.version = rest.split_whitespace().next().unwrap_or("").to_string();
        }
    } else if lower.starts_with("220") && (lower.contains("ftp") || lower.contains("ready")) {
        r.service = "FTP".to_string();
    } else if lower.starts_with("220") && lower.contains("smtp") {
        r.service = "SMTP".to_string();
    } else if lower.starts_with("+ok") {
        r.service = "POP3".to_string();
    } else if lower.starts_with("* ok") {
        r.service = "IMAP".to_string();
    } else if lower.starts_with("rfb ") {
        r.service = "VNC".to_string();
    } else if lower.starts_with("http/") {
        r.service = "HTTP".to_string();
    }
}

/// Extract a version string that follows a keyword (case-insensitive search,
/// preserving the original case). Returns the keyword + trailing
/// version-like characters (digits, dots, dashes, underscores).
fn extract_version_after(text: &str, keyword: &str) -> String {
    let lower = text.to_lowercase();
    let kw_lower = keyword.to_lowercase();
    if let Some(idx) = lower.find(&kw_lower) {
        let rest = text
            .get(idx..)
            .unwrap_or_else(|| lower.get(idx..).unwrap_or(""));
        // Take until whitespace or end.
        let token = rest.split(['\r', '\n']).next().unwrap_or("").trim();
        token.to_string()
    } else {
        String::new()
    }
}

/// Extract `redis_version:x.y.z` from an INFO response.
fn extract_redis_version(text: &str) -> String {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("redis_version:") {
            return trimmed
                .strip_prefix("redis_version:")
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }
    String::new()
}

/// Extract an HTTP header value by name (case-insensitive).
fn extract_http_header(response: &str, header: &str) -> Option<String> {
    let header_lower = header.to_lowercase();
    for line in response.lines() {
        let line_lower = line.to_lowercase();
        if line_lower.starts_with(&header_lower) && line.contains(':') {
            let value = line.split_once(':')?.1.trim().to_string();
            return Some(value);
        }
    }
    None
}

/// Minimal JSON field extractor -- finds `"key" : "value"` patterns.
/// Does not handle nested objects or escaped quotes; sufficient for simple
/// version responses from Elasticsearch and similar services.
fn extract_json_field(json: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{}\"", key);
    let idx = json.find(&pattern)?;
    let after_key = json.get(idx + pattern.len()..)?;
    // Skip whitespace and colon.
    let after_colon = after_key.trim_start().strip_prefix(':')?;
    let after_ws = after_colon.trim_start();
    if after_ws.starts_with('"') {
        let value_start = 1; // skip opening quote
        let rest = after_ws.get(value_start..)?;
        let value_end = rest.find('"')?;
        rest.get(..value_end).map(|s| s.to_string())
    } else {
        None
    }
}

/// Try to find a string field in raw BSON-like data. This is a best-effort
/// text search in the lossy UTF-8 representation of the response bytes.
fn extract_bson_string_field(text: &str, field: &str) -> Option<String> {
    // In the UTF-8 lossy view of BSON, string values appear after
    // their field names separated by null bytes. We look for readable
    // version-like patterns near the field name.
    let idx = text.find(field)?;
    let after = text.get(idx + field.len()..)?;
    // Skip non-printable / null padding and look for a version pattern.
    let clean: String = after
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if clean.is_empty() || !clean.contains('.') {
        return None;
    }
    Some(clean)
}

/// Build a minimal MongoDB OP_QUERY message for `admin.$cmd` with the
/// document `{isMaster: 1}`.
fn build_is_master_query() -> Vec<u8> {
    // BSON document: { isMaster: 1 }
    //   int32  document size (including self) = 18
    //   0x10   type = int32
    //   "isMaster\0" name
    //   int32  value = 1
    //   0x00   document terminator
    let mut bson = Vec::new();
    let doc_body: Vec<u8> = {
        let mut d = Vec::new();
        d.push(0x10); // type: int32
        d.extend_from_slice(b"isMaster\0"); // field name
        d.extend_from_slice(&1i32.to_le_bytes()); // value
        d.push(0x00); // terminator
        d
    };
    let doc_size = i32::try_from(4 + doc_body.len()).unwrap_or(i32::MAX);
    bson.extend_from_slice(&doc_size.to_le_bytes());
    bson.extend_from_slice(&doc_body);

    let collection = b"admin.$cmd\0";

    // OP_QUERY wire message
    let mut msg = Vec::new();
    // We'll fill in messageLength at the end.
    let request_id: i32 = 1;
    let response_to: i32 = 0;
    let op_code: i32 = 2004; // OP_QUERY
    let flags: i32 = 0;
    let number_to_skip: i32 = 0;
    let number_to_return: i32 = 1;

    // placeholder for length
    msg.extend_from_slice(&[0u8; 4]);
    msg.extend_from_slice(&request_id.to_le_bytes());
    msg.extend_from_slice(&response_to.to_le_bytes());
    msg.extend_from_slice(&op_code.to_le_bytes());
    msg.extend_from_slice(&flags.to_le_bytes());
    msg.extend_from_slice(collection);
    msg.extend_from_slice(&number_to_skip.to_le_bytes());
    msg.extend_from_slice(&number_to_return.to_le_bytes());
    msg.extend_from_slice(&bson);

    let total_len = i32::try_from(msg.len()).unwrap_or(i32::MAX);
    if let Some(hdr) = msg.get_mut(0..4) {
        hdr.copy_from_slice(&total_len.to_le_bytes());
    }

    msg
}

crate::register_native_module!(crate::module::Category::Scanners, "service_scanner", native);

#[cfg(test)]
mod tests {
    use super::{ServiceResult, has_service_evidence};

    #[test]
    fn evidence_gate_rejects_port_only_results() {
        let mut r = ServiceResult::new(6379);
        r.service = "Redis".to_string();
        assert!(!has_service_evidence(&r)); // audit-allow: test
        r.notes = "Open, no banner".to_string();
        assert!(!has_service_evidence(&r)); // audit-allow: test
        r.notes = "Authentication required".to_string();
        assert!(has_service_evidence(&r)); // audit-allow: test
        r.banner = "SSH-2.0-OpenSSH_9.3".to_string();
        r.notes = String::new();
        assert!(has_service_evidence(&r)); // audit-allow: test
    }
}
