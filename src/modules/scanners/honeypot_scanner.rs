use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::network::{HONEYPOT_SPECIFIC_PORTS, match_honeypot_banner, read_service_banner};
use crate::utils::target::extract_ip_from_target;
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no,
};
use crate::utils::{is_subnet_target, parse_subnet, subnet_host_count};
use anyhow::{Context, Result};
use colored::Colorize;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Instant;
use tokio::sync::Semaphore;

/// Ports to scan for honeypot detection (common service ports + the
/// ports that are, in the wild, almost exclusively honeypot appliances —
/// cowrie's alternate SSH ports and ConPot's industrial-protocol set).
const HONEYPOT_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 502, 554, 587, 636,
    993, 995, 1433, 1521, 1723, 1883, 2049, 3306, 3389, 5060, 5432, 5900, 6379, 6667, 8080, 8443,
    8888, 9090, 9200, 9300, 11211, 27017, 5672, 15672, 2181, 4848, 7001, 8000, 8081, 10000, 102,
    2222, 2223, 44818, 47808, 20000,
];

/// How many open ports get their connect-time banner read. Bounds the extra
/// latency a single host costs; reads run in parallel, so this is one wave.
const MAX_MODULE_BANNER_PROBES: usize = 12;

/// Everything observed about one host. The old scanner only counted open
/// ports, so a one-port cowrie VM looked clean while a busy web host was
/// condemned — banners (framework fingerprints) and honeypot-only ports are
/// now first-class evidence.
#[derive(Debug, Clone, Default)]
struct HostEvidence {
    open_ports: Vec<u16>,
    /// Subset of `open_ports` that are honeypot-appliance ports.
    specific_ports: Vec<u16>,
    /// Banner evidence, formatted as `"ip:port 'signature' — banner"`.
    signatures: Vec<String>,
}

/// Per-host result row used by the printer, saver, workspace and findings.
#[derive(Clone)]
struct HostResult {
    ip: String,
    open_count: usize,
    status: &'static str,
    color: &'static str,
    /// True verdict: this host is a probable honeypot.
    is_honeypot: bool,
    evidence: HostEvidence,
}

/// Probe every configured port, then fingerprint the banners of the open ones
/// (honeypot-specific ports first). Returns the open-port count and evidence.
async fn scan_ip_ports(ip: &str, timeout_ms: u64) -> (usize, HostEvidence) {
    let parsed_ip: std::net::IpAddr = match ip.parse() {
        Ok(addr) => addr,
        Err(parse_err) => {
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                crate::utils::network::resolve_host_port_one(ip, 80),
            )
            .await
            {
                Ok(Ok(sa)) => sa.ip(),
                Ok(Err(e)) => {
                    tracing::debug!("resolve host '{ip}' failed ({parse_err}): {e}");
                    return (0, HostEvidence::default());
                }
                Err(e) => {
                    tracing::debug!("resolve host '{ip}' timed out ({parse_err}): {e}");
                    return (0, HostEvidence::default());
                }
            }
        }
    };

    let timeout = std::time::Duration::from_millis(timeout_ms);
    let semaphore = Arc::new(Semaphore::new(50));
    let open_count = Arc::new(AtomicUsize::new(0));
    let open_ports = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut tasks = Vec::with_capacity(HONEYPOT_PORTS.len());

    for &port in HONEYPOT_PORTS {
        let sem = semaphore.clone();
        let count = open_count.clone();
        let ports = open_ports.clone();
        tasks.push(crate::utils::spawn::spawn_scoped(async move {
            let permit = match sem.acquire().await {
                Ok(p) => p,
                Err(e) => {
                    tracing::debug!("semaphore closed: {e}");
                    return;
                }
            };
            if crate::utils::network::tcp_port_open(parsed_ip, port, timeout).await {
                count.fetch_add(1, Ordering::Relaxed);
                // A poisoned mutex still holds the shared data — recover and
                // surface the poisoning instead of silently dropping the hit.
                let mut list = match ports.lock() {
                    Ok(l) => l,
                    Err(poisoned) => {
                        crate::meprintln!(
                            "[!] Port-list mutex was poisoned (a worker panicked); recovering data"
                        );
                        poisoned.into_inner()
                    }
                };
                list.push(port);
            }
            drop(permit);
        }));
    }

    for task in tasks {
        if let Err(e) = task.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }

    let count = open_count.load(Ordering::Relaxed);
    let mut open = match open_ports.lock() {
        Ok(l) => l.clone(),
        Err(poisoned) => {
            crate::meprintln!(
                "[!] Port-list mutex was poisoned (a worker panicked); recovering data"
            );
            poisoned.into_inner().clone()
        }
    };
    open.sort_unstable();

    let mut evidence = HostEvidence {
        specific_ports: open
            .iter()
            .copied()
            .filter(|p| HONEYPOT_SPECIFIC_PORTS.contains(p))
            .collect(),
        ..HostEvidence::default()
    };

    // Banner fingerprinting on the open ports: specific ports first, bounded
    // so a host with 50 listeners still costs one parallel read wave.
    if !open.is_empty() {
        let mut order: Vec<u16> = evidence.specific_ports.clone();
        order.extend(
            open.iter()
                .copied()
                .filter(|p| !HONEYPOT_SPECIFIC_PORTS.contains(p)),
        );
        order.truncate(MAX_MODULE_BANNER_PROBES);
        // A greeting read needs more headroom than a connect probe: allow
        // twice the port timeout, clamped so one slow service can't stall a
        // whole host scan.
        let banner_timeout =
            std::time::Duration::from_millis(timeout_ms.saturating_mul(2).clamp(200, 1000));
        let mut banner_tasks = Vec::with_capacity(order.len());
        for port in order {
            banner_tasks.push(crate::utils::spawn::spawn_scoped(async move {
                let banner = read_service_banner(parsed_ip, port, banner_timeout).await?;
                match_honeypot_banner(&banner).map(|sig| (port, sig.to_string(), banner))
            }));
        }
        for task in banner_tasks {
            match task.await {
                Ok(Some((port, sig, banner))) => {
                    let safe_banner = crate::utils::sanitize::scrub_stored_text(&banner);
                    let host_port = crate::utils::network::format_host_port(ip, port);
                    evidence
                        .signatures
                        .push(format!("{host_port} '{sig}' — {safe_banner}"));
                }
                Ok(None) => {}
                Err(e) => crate::meprintln!("[!] Banner probe task failed: {e}"),
            }
        }
    }

    evidence.open_ports = open;
    (count, evidence)
}

/// Classify honeypot status. ONLY banner signatures and honeypot-only-port
/// clusters are positive evidence; open-port COUNT bands are weak,
/// circumstantial signals (busy legitimate hosts open many ports) and are
/// labelled as such — never "Definite"/"Likely" verdicts.
fn classify(
    open_count: usize,
    specific_ports: &[u16],
    signatures: &[String],
) -> (&'static str, &'static str, bool) {
    if !signatures.is_empty() {
        return ("Honeypot signature matched", "red_bold", true);
    }
    if specific_ports.len() >= 3 {
        return (
            "Multiple honeypot-only ports (strong indicator)",
            "red",
            true,
        );
    }
    match open_count {
        0..=5 => ("Clean", "green", false),
        6..=10 => ("Suspicious (many open ports)", "yellow", false),
        11..=20 => (
            "Unusually many open ports (weak indicator)",
            "yellow",
            false,
        ),
        _ => ("Very many open ports (weak indicator)", "yellow", false),
    }
}

/// Print a colored status string.
fn colored_status(status: &str, color: &str) -> String {
    match color {
        "green" => status.green().to_string(),
        "yellow" => status.yellow().to_string(),
        "red" => status.red().to_string(),
        "red_bold" => status.red().bold().to_string(),
        _ => status.to_string(),
    }
}

/// Scan a list of IPs for honeypot indicators with concurrency control.
async fn scan_targets(
    ctx: &ModuleCtx,
    ips: Vec<String>,
    timeout_ms: u64,
    concurrency: usize,
    verbose: bool,
) -> Vec<HostResult> {
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let results = Arc::new(std::sync::Mutex::new(Vec::new()));
    let total = ips.len();
    let progress = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::with_capacity(total);

    for ip_str in ips {
        if ctx.is_cancelled() {
            break;
        }
        let permit = semaphore.clone().acquire_owned().await;
        let permit = match permit {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("semaphore closed: {e}");
                continue;
            }
        };
        let res = results.clone();
        let prog = progress.clone();
        ctx.rate_limit(&ip_str).await;

        tasks.push(crate::utils::spawn::spawn_scoped(async move {
            if crate::context::is_cancelled() {
                drop(permit);
                return;
            }
            let (open_count, evidence) = scan_ip_ports(&ip_str, timeout_ms).await;
            let (status, color, is_honeypot) =
                classify(open_count, &evidence.specific_ports, &evidence.signatures);

            let mut list = match res.lock() {
                Ok(l) => l,
                Err(poisoned) => {
                    crate::meprintln!(
                        "[!] Results mutex was poisoned (a worker panicked); recovering data"
                    );
                    poisoned.into_inner()
                }
            };
            list.push(HostResult {
                ip: ip_str.clone(),
                open_count,
                status,
                color,
                is_honeypot,
                evidence,
            });

            let idx = prog.fetch_add(1, Ordering::Relaxed) + 1;
            // Under mass-scan fan-out this module runs once per host; the
            // progress table would flood stdout for every host. Batch runs
            // report through ModuleOutcome.findings instead.
            if !crate::utils::is_batch_mode()
                && (verbose || idx % 20 == 0 || idx == 1 || idx == total)
            {
                crate::mprintln!("[*] Honeypot scan progress: {}/{} hosts", idx, total);
            }

            drop(permit);
        }));
    }

    for task in tasks {
        if let Err(e) = task.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }

    let mut out = match results.lock() {
        Ok(l) => l.clone(),
        Err(poisoned) => {
            crate::meprintln!(
                "[!] Results mutex was poisoned (a worker panicked); recovering data"
            );
            poisoned.into_inner().clone()
        }
    };
    out.sort_by(|a, b| a.ip.cmp(&b.ip));
    out
}

/// Print results table.
fn print_results(results: &[HostResult], verbose: bool) {
    crate::mprintln!();
    crate::mprintln!("{}", "=== Honeypot Detection Results ===".cyan().bold());
    crate::mprintln!();
    crate::mprintln!(
        "  {:<40} {:<8} {:<22} {}",
        "IP".bold(),
        "Open".bold(),
        "Status".bold(),
        "Evidence".bold()
    );
    crate::mprintln!("  {}", "-".repeat(100));

    for row in results {
        let status_str = colored_status(row.status, row.color);
        let mut evidence_parts: Vec<String> = Vec::new();
        if !row.evidence.specific_ports.is_empty() {
            let specific: Vec<String> = row
                .evidence
                .specific_ports
                .iter()
                .map(|p| p.to_string())
                .collect();
            evidence_parts.push(format!("honeypot-ports:{}", specific.join(",")));
        }
        for sig in &row.evidence.signatures {
            evidence_parts.push(sig.clone());
        }
        let evidence_str = if evidence_parts.is_empty() {
            let ports: Vec<String> = row
                .evidence
                .open_ports
                .iter()
                .map(|p| p.to_string())
                .collect();
            if verbose || row.open_count <= 25 {
                ports.join(",")
            } else {
                let shown: Vec<String> = ports.iter().take(15).cloned().collect();
                format!(
                    "{}... (+{})",
                    shown.join(","),
                    row.open_count.saturating_sub(15)
                )
            }
        } else {
            evidence_parts.join(" | ")
        };
        crate::mprintln!(
            "  {:<40} {:<8} {:<22} {}",
            row.ip,
            row.open_count,
            status_str,
            evidence_str.dimmed()
        );
    }
    crate::mprintln!();
}

/// Save results atomically with private `0o600` permissions (no blocking I/O on the executor).
async fn save_results(results: &[HostResult], output_file: &str) -> Result<()> {
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(out, "Honeypot Detection Results")?;
    writeln!(out, "=========================")?;
    writeln!(
        out,
        "Scan time: {}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
    )?;
    writeln!(out)?;
    writeln!(out, "{:<40} {:<8} {:<22} Evidence", "IP", "Open", "Status")?;
    writeln!(out, "{}", "-".repeat(100))?;

    for row in results {
        let ports: Vec<String> = row
            .evidence
            .open_ports
            .iter()
            .map(|p| p.to_string())
            .collect();
        writeln!(
            out,
            "{:<40} {:<8} {:<22} {}",
            row.ip,
            row.open_count,
            row.status,
            ports.join(",")
        )?;
        for sig in &row.evidence.signatures {
            writeln!(out, "    banner: {sig}")?;
        }
        if !row.evidence.specific_ports.is_empty() {
            let specific: Vec<String> = row
                .evidence
                .specific_ports
                .iter()
                .map(|p| p.to_string())
                .collect();
            writeln!(out, "    honeypot-ports: {}", specific.join(","))?;
        }
    }

    let honeypots: Vec<_> = results.iter().filter(|r| r.is_honeypot).collect();
    let suspicious: Vec<_> = results
        .iter()
        .filter(|r| !r.is_honeypot && r.open_count >= 6)
        .collect();
    let clean: Vec<_> = results.iter().filter(|r| r.open_count < 6).collect();
    writeln!(out)?;
    writeln!(
        out,
        "Summary: {} total | {} honeypot | {} suspicious | {} clean",
        results.len(),
        honeypots.len(),
        suspicious.len(),
        clean.len()
    )?;

    crate::utils::persistence::atomic_write(std::path::Path::new(output_file), out.as_bytes())
        .await?;
    Ok(())
}

/// Store honeypot hosts in the workspace with notes.
async fn store_to_workspace(results: &[HostResult]) {
    for row in results {
        if row.open_count >= 6 || row.is_honeypot {
            crate::workspace::track_host(&row.ip, None, None).await;
            let mut note = format!(
                "Honeypot scan: {} ({}/{} ports open)",
                row.status,
                row.open_count,
                HONEYPOT_PORTS.len()
            );
            if !row.evidence.signatures.is_empty() {
                note.push_str(&format!(
                    " | banners: {}",
                    row.evidence.signatures.join("; ")
                ));
            }
            if !row.evidence.specific_ports.is_empty() {
                let specific: Vec<String> = row
                    .evidence
                    .specific_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect();
                note.push_str(&format!(" | honeypot-ports: {}", specific.join(",")));
            }
            crate::tenant::resolve()
                .workspace()
                .add_note(&row.ip, &note)
                .await;
        }
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("honeypot_scanner requires a single-host target")?;

    // Only print the header if we're NOT running inside a batch/mass scan context
    if !crate::utils::is_batch_mode() {
        crate::mprintln!();
        crate::mprintln!("{}", "=== Honeypot Detection Scanner ===".cyan().bold());
        crate::mprintln!();
    }

    let mut outcome = ModuleOutcome::ok();

    // Prompts
    let target_input = cfg_prompt_default("target", "Target (IP/CIDR/file)", target).await?;
    let timeout_ms_raw =
        cfg_prompt_int_range("port_timeout_ms", "Port timeout (ms)", 200, 50, 5000).await?;
    let timeout_ms = u64::try_from(timeout_ms_raw).unwrap_or(200);
    let concurrency_raw =
        cfg_prompt_int_range("concurrency", "Max concurrent hosts", 50, 1, 1000).await?;
    let concurrency = usize::try_from(concurrency_raw).unwrap_or(50);
    let save_results_opt =
        cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;
    let output_file = if save_results_opt {
        let default_name = format!(
            "honeypot_results_{}.txt",
            target.replace(['/', ':', '.', '[', ']', '\\'], "_")
        );
        cfg_prompt_output_file("output_file", "Output file", &default_name).await?
    } else {
        String::new()
    };
    let verbose = cfg_prompt_yes_no("verbose", "Verbose output?", false).await?;

    // Confirmation
    let confirm = cfg_prompt_yes_no("confirm", "Start honeypot scan?", true).await?;
    if ctx.prompt_only {
        return Ok(outcome);
    }
    if !confirm {
        crate::mprintln!("{}", "[*] Scan cancelled.".yellow());
        return Ok(outcome);
    }

    let start = Instant::now();

    // Build target list
    let ips: Vec<String> = if tokio::fs::metadata(&target_input)
        .await
        .is_ok_and(|m| m.is_file())
    {
        // File-based target list
        let content = crate::utils::safe_read_to_string_async(&target_input, None).await?;
        content
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
            .collect()
    } else if is_subnet_target(&target_input) {
        // CIDR subnet
        let network = parse_subnet(&target_input)?;
        let host_count = subnet_host_count(&network);
        crate::mprintln!(
            "{}",
            format!("[*] Subnet {} — {} hosts to scan", target_input, host_count).cyan()
        );
        network.iter().map(|ip| ip.to_string()).collect()
    } else {
        // Single IP
        let ip = extract_ip_from_target(&target_input).unwrap_or_else(|| target_input.clone());
        vec![ip]
    };

    let total = ips.len();
    if !crate::utils::is_batch_mode() {
        crate::mprintln!(
            "{}",
            format!("[*] Scanning {} host(s) for honeypot indicators...", total).cyan()
        );
        crate::mprintln!(
            "{}",
            format!(
                "[*] Checking {} ports per host | timeout {}ms | concurrency {}",
                HONEYPOT_PORTS.len(),
                timeout_ms,
                concurrency
            )
            .cyan()
        );
    }

    // Run scan
    let results = scan_targets(ctx, ips, timeout_ms, concurrency, verbose).await;

    // Capture findings for hosts that look honeypot-y. The verdict now comes
    // from banner/port evidence too, so a one-port cowrie VM is reported even
    // though its open-port count never reaches the old >= 8 bar.
    for row in &results {
        if row.is_honeypot || row.open_count >= 8 {
            outcome.findings.push(Finding {
                target: row.ip.clone(),
                kind: FindingKind::Note,
                message: format!(
                    "Honeypot indicator at {} ({} open ports, status={})",
                    row.ip, row.open_count, row.status
                ),
                data: Some(serde_json::json!({
                    "host": row.ip,
                    "open_ports": row.evidence.open_ports,
                    "honeypot_ports": row.evidence.specific_ports,
                    "banners": row.evidence.signatures,
                    "status": row.status,
                    "verdict": row.is_honeypot,
                })),
            });
        }
    }

    let elapsed = start.elapsed();

    // Results table / summary are console reporting only; under fan-out this
    // would print once per host. Batch runs rely on ModuleOutcome.findings.
    let honeypots: Vec<_> = results.iter().filter(|r| r.is_honeypot).collect();
    let suspicious: Vec<_> = results
        .iter()
        .filter(|r| !r.is_honeypot && r.open_count >= 6)
        .collect();
    let clean: Vec<_> = results.iter().filter(|r| r.open_count < 6).collect();

    if !crate::utils::is_batch_mode() {
        print_results(&results, verbose);

        crate::mprintln!("{}", "=== Summary ===".cyan().bold());
        crate::mprintln!("  Total hosts:    {}", total);
        crate::mprintln!("  {}", format!("Clean:          {}", clean.len()).green());
        crate::mprintln!(
            "  {}",
            format!("Suspicious:     {}", suspicious.len()).yellow()
        );
        crate::mprintln!("  {}", format!("Honeypots:      {}", honeypots.len()).red());
        crate::mprintln!("  Scan duration:  {:.2}s", elapsed.as_secs_f64());
        crate::mprintln!();
    }

    // Save to file
    if save_results_opt && !output_file.is_empty() {
        match save_results(&results, &output_file).await {
            Ok(_) => crate::mprintln!(
                "{}",
                format!("[+] Results saved to {}", output_file).green()
            ),
            Err(e) => crate::meprintln!("{}", format!("[!] Failed to save results: {}", e).red()),
        }
    }

    // Store honeypot hosts to workspace
    store_to_workspace(&results).await;
    if !crate::utils::is_batch_mode() && (!honeypots.is_empty() || !suspicious.is_empty()) {
        crate::mprintln!(
            "{}",
            "[+] Honeypot/suspicious hosts added to workspace with notes.".green()
        );
    }

    Ok(outcome)
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "Honeypot Detection Scanner".to_string(),
        description: "Scans targets for honeypot indicators. Probes common service ports plus \
            honeypot-only ports (cowrie alt-SSH, ConPot ICS) and fingerprints connect-time \
            banners for known honeypot frameworks (cowrie, dionaea, conpot, ...). A framework \
            banner is strong evidence; open-port counts are only weak indicators \
            (Clean 0-5, Suspicious 6-10, weak-indicator bands above that) and are \
            never presented as definitive honeypot verdicts. Supports \
            single IP, CIDR subnets, file-based target lists, and random/mass scanning. Results \
            are stored to the workspace with honeypot notes."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec!["https://en.wikipedia.org/wiki/Honeypot_(computing)".to_string()],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

/// Pre-flight: the scanner runs over CIDR/file/mass targets with its own
/// internal host pool, so its concurrency/timeout options are validated once
/// (up front) instead of drifting per host.
async fn honeypot_scanner_pre_check(ctx: &crate::module::ModuleCtx) -> anyhow::Result<()> {
    crate::utils::precheck::validate_common_with(
        ctx,
        &[("concurrency", 1, 1000), ("port_timeout_ms", 50, 5000)],
    )
    .await
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "honeypot_scanner",
    native,
    pre_check = honeypot_scanner_pre_check
);
