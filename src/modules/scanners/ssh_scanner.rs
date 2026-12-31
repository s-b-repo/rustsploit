//! SSH Service Scanner Module
//!
//! Based on SSHPWN framework - scans for SSH services and grabs banners.
//! Supports IPv4/IPv6, CIDR ranges, and concurrent scanning.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use anyhow::{Result, anyhow};
use colored::Colorize;
use std::{
    collections::HashSet,
    fmt::Write as _,
    fs::File,
    io::{BufRead, BufReader, Read},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use crate::utils::{cfg_prompt_default, cfg_prompt_output_file, cfg_prompt_yes_no};
use anyhow::Context;
use ipnetwork::IpNetwork;
use tokio::{sync::Semaphore, task::spawn_blocking, time::sleep};

const DEFAULT_SSH_PORT: u16 = 22;
const DEFAULT_TIMEOUT_SECS: u64 = 5;
const DEFAULT_THREADS: usize = 50;
const PROGRESS_INTERVAL_SECS: u64 = 2;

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
        "║   SSH Service Scanner                                             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Scan networks for SSH services and grab banners                 ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║                                                                   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Features:                                                       ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   - CIDR range support                                            ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   - IPv4/IPv6 support                                             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   - Banner grabbing                                               ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   - Concurrent scanning                                           ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   - Results export                                                ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Statistics tracking
struct Statistics {
    total_scanned: AtomicU64,
    ssh_found: AtomicU64,
    errors: AtomicU64,
    start_time: Instant,
}

impl Statistics {
    fn new() -> Self {
        Self {
            total_scanned: AtomicU64::new(0),
            ssh_found: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            start_time: Instant::now(),
        }
    }

    fn record_scan(&self, found_ssh: bool, error: bool) {
        self.total_scanned.fetch_add(1, Ordering::Relaxed);
        if found_ssh {
            self.ssh_found.fetch_add(1, Ordering::Relaxed);
        }
        if error {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn print_progress(&self) {
        let scanned = self.total_scanned.load(Ordering::Relaxed);
        let found = self.ssh_found.load(Ordering::Relaxed);
        let errors = self.errors.load(Ordering::Relaxed);
        let elapsed = self.start_time.elapsed().as_secs_f64();
        let scanned_f = f64::from(u32::try_from(scanned).unwrap_or(u32::MAX));
        let rate = if elapsed > 0.0 {
            scanned_f / elapsed
        } else {
            0.0
        };

        crate::mprint!(
            "\r{} {} scanned | {} SSH | {} errors | {:.1}/s    ",
            "[Progress]".cyan(),
            scanned.to_string().bold(),
            found.to_string().green(),
            errors.to_string().red(),
            rate
        );
        if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
            crate::meprintln!("[!] Flush failed: {}", e);
        }
    }

    fn print_summary(&self) {
        crate::mprintln!();
        crate::mprintln!("{}", "=== Scan Summary ===".cyan().bold());
        crate::mprintln!(
            "Total scanned: {}",
            self.total_scanned.load(Ordering::Relaxed)
        );
        crate::mprintln!(
            "SSH services found: {}",
            self.ssh_found.load(Ordering::Relaxed).to_string().green()
        );
        crate::mprintln!("Errors: {}", self.errors.load(Ordering::Relaxed));
        crate::mprintln!("Elapsed: {:.2}s", self.start_time.elapsed().as_secs_f64());
    }
}

/// SSH scan result
#[derive(Clone, Debug)]
pub(crate) struct SshScanResult {
    pub host: String,
    pub port: u16,
    pub banner: String,
}

/// Grab SSH banner from resolved socket addresses
fn grab_ssh_banner_addrs(addrs: &[SocketAddr], timeout_secs: u64) -> Option<String> {
    if addrs.is_empty() {
        return None;
    }

    let timeout = Duration::from_secs(timeout_secs);

    for addr in addrs {
        let stream = match crate::utils::blocking_tcp_connect(addr, timeout) {
            Ok(s) => s,
            Err(e) => {
                tracing::trace!("SSH connect to {} failed: {e}", addr);
                continue;
            }
        };
        if let Err(e) = stream.set_read_timeout(Some(timeout)) {
            tracing::trace!("set_read_timeout failed for {}: {}", addr, e);
            continue;
        }
        if let Err(e) = stream.set_write_timeout(Some(timeout)) {
            tracing::trace!("set_write_timeout failed for {}: {}", addr, e);
            continue;
        }

        let mut stream = stream;
        let mut buffer = [0u8; 1024];

        match stream.read(&mut buffer) {
            Ok(n) if n > 0 => {
                if let Some(slice) = buffer.get(..n) {
                    let banner = crate::utils::sanitize::scrub_stored_text(
                        String::from_utf8_lossy(slice).trim(),
                    );
                    if banner.starts_with("SSH-") {
                        return Some(banner);
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::trace!("SSH banner read from {} failed: {e}", addr);
            }
        }
    }

    None
}

/// Parse targets from string (CIDR, range, single IP)
fn parse_targets(spec: &str, port: u16) -> Vec<(String, u16)> {
    let mut targets = Vec::new();

    for s in spec.split([',', ' ', '\n']) {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }

        // Try CIDR
        if s.contains('/')
            && let Ok(network) = s.parse::<IpNetwork>()
        {
            const MAX_CIDR_HOSTS: usize = 65536;
            const MAX_CIDR_HOSTS_U128: u128 = 65536;
            let host_count: u128 = match network.size() {
                ipnetwork::NetworkSize::V4(n) => u128::from(n),
                ipnetwork::NetworkSize::V6(n) => n,
            };
            if host_count > MAX_CIDR_HOSTS_U128 {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[!] CIDR {} has {} hosts — scanning first {} only",
                        s, host_count, MAX_CIDR_HOSTS
                    )
                    .yellow()
                );
            }
            for ip in network.iter().take(MAX_CIDR_HOSTS) {
                targets.push((ip.to_string(), port));
            }
            continue;
        }

        // Try IP range (e.g., 192.168.1.1-254)
        if s.contains('-')
            && s.contains('.')
            && let Some((base, range_part)) = s.rsplit_once('.')
            && let Some((start_str, end_str)) = range_part.split_once('-')
            && let (Ok(start), Ok(end)) = (start_str.parse::<u8>(), end_str.parse::<u8>())
        {
            for i in start..=end {
                targets.push((format!("{}.{}", base, i), port));
            }
            continue;
        }

        // Single IP/hostname
        targets.push((s.to_string(), port));
    }

    targets
}

/// Load targets from file
fn load_targets_from_file(path: &str, port: u16) -> Result<Vec<(String, u16)>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut targets = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Bare IPv4 or IPv6 literal without explicit port override.
        if line.parse::<IpAddr>().is_ok() {
            targets.push((line.to_string(), port));
            continue;
        }

        // Check for port override (host:port or [ipv6]:port)
        if let Some((host, port_str)) = line.rsplit_once(':')
            && ((host.starts_with('[') && host.ends_with(']')) || !host.contains(':'))
            && let Ok(p) = port_str.parse::<u16>()
        {
            let clean_host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            targets.push((clean_host.to_string(), p));
            continue;
        }

        targets.push((line.to_string(), port));
    }

    Ok(targets)
}

/// Main scan function
/// Clamp operator thread counts: 0 would deadlock the semaphore and a huge
/// value would panic Semaphore::new / exhaust file descriptors.
fn clamp_threads(raw: usize) -> usize {
    raw.clamp(1, 256)
}

async fn scan_ssh(
    ctx: &ModuleCtx,
    targets: Vec<(String, u16)>,
    threads: usize,
    timeout_secs: u64,
) -> Vec<SshScanResult> {
    let threads = clamp_threads(threads);
    let total = targets.len();
    crate::mprintln!("{}", format!("[*] Scanning {} targets...", total).cyan());

    let results = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let stats = Arc::new(Statistics::new());
    let semaphore = Arc::new(Semaphore::new(threads));
    let stop = Arc::new(AtomicBool::new(false));

    // Progress reporter
    let stats_clone = Arc::clone(&stats);
    let stop_clone = Arc::clone(&stop);
    let progress_handle = tokio::spawn(async move {
        while !stop_clone.load(Ordering::Relaxed) {
            stats_clone.print_progress();
            sleep(Duration::from_secs(PROGRESS_INTERVAL_SECS)).await;
        }
    });

    // Scan tasks
    let cancel = ctx.cancel.clone();
    let mut handles = Vec::new();

    for (host, port) in targets {
        if ctx.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&host).await;
        let results = Arc::clone(&results);
        let stats = Arc::clone(&stats);
        let cancel_task = cancel.clone();

        // Acquire BEFORE spawning: bounded outstanding tasks instead of
        // spawning one task per target and letting them queue on the permit.
        let permit = match Arc::clone(&semaphore).acquire_owned().await {
            Ok(permit) => permit,
            Err(e) => {
                crate::meprintln!("[!] SSH scan semaphore closed — stopping spawn: {e}");
                break;
            }
        };

        let handle: tokio::task::JoinHandle<Result<()>> = tokio::spawn(async move {
            let permit = permit;
            if cancel_task.is_cancelled() || crate::context::is_cancelled() {
                drop(permit);
                return Ok(());
            }

            let addrs = match crate::utils::network::resolve_host_port(&host, port).await {
                Ok(a) => a,
                Err(e) => {
                    tracing::trace!(target = %host, "SSH scanner DNS resolve failed: {e}");
                    drop(permit);
                    stats.record_scan(false, false);
                    return Ok(());
                }
            };

            let result = spawn_blocking(move || grab_ssh_banner_addrs(&addrs, timeout_secs)).await;
            drop(permit);

            match result {
                Ok(Some(banner)) => {
                    stats.record_scan(true, false);
                    let target_display = crate::utils::network::format_host_port(&host, port);
                    let result = SshScanResult {
                        host: host.clone(),
                        port,
                        banner: banner.clone(),
                    };
                    crate::mprintln!(
                        "\r{}",
                        format!("[+] {} - {}", target_display, banner).green()
                    );
                    if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
                        crate::meprintln!("[!] Flush failed: {}", e);
                    }
                    crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                        host: host.clone(),
                        port,
                        service: "SSH".to_string(),
                        version: Some(banner.clone()),
                    });
                    results.lock().await.push(result);
                }
                Ok(None) => {
                    stats.record_scan(false, false);
                }
                Err(e) => {
                    tracing::debug!("SSH scan failed: {e}");
                    stats.record_scan(false, true);
                }
            }
            Ok(())
        });

        handles.push(handle);
    }

    // Wait for all tasks
    for handle in handles {
        if let Err(e) = handle.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }

    // Stop progress reporter
    stop.store(true, Ordering::Relaxed);
    if let Err(e) = progress_handle.await {
        crate::meprintln!("[!] Task join failed: {}", e);
    }

    // Print summary
    stats.print_summary();

    let results = results.lock().await;
    results.clone()
}

/// Save results to file
async fn save_results(results: &[SshScanResult], path: &str) -> Result<()> {
    let mut content = String::new();
    writeln!(content, "# SSH Scan Results")?;
    writeln!(content, "# Generated by RustSploit SSH Scanner")?;
    writeln!(content, "# Total: {} SSH services found", results.len())?;
    writeln!(content)?;

    for result in results {
        let target_display = crate::utils::network::format_host_port(&result.host, result.port);
        writeln!(content, "{} - {}", target_display, result.banner)?;
    }

    let out_path = PathBuf::from(path);
    spawn_blocking(move || {
        crate::utils::persistence::atomic_write_private(&out_path, content.as_bytes())
    })
    .await
    .context("save results task failed")??;

    crate::mprintln!("{}", format!("[+] Results saved to: {}", path).green());
    Ok(())
}

/// Main entry point
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;

    display_banner();

    let mut targets = Vec::new();

    // Parse initial target
    if !target.trim().is_empty() {
        crate::mprintln!("{}", format!("[*] Initial target: {}", target).cyan());
    }

    // Get port
    let port_str = cfg_prompt_default("port", "SSH Port", "22").await?;
    let port: u16 = match port_str.trim().parse::<u16>() {
        Ok(p) => p,
        Err(e) => {
            crate::meprintln!(
                "[!] invalid port '{}': {e} — using default {}",
                port_str,
                DEFAULT_SSH_PORT
            );
            DEFAULT_SSH_PORT
        }
    };

    // Get additional targets
    let more_targets = cfg_prompt_default(
        "additional_targets",
        "Additional targets (comma-separated, CIDR, or leave empty)",
        "",
    )
    .await?;

    // Load from file?
    let target_file =
        if cfg_prompt_yes_no("load_from_file", "Load targets from file?", false).await? {
            let file_path = cfg_prompt_default("target_file", "File path", "").await?;
            if file_path.is_empty() {
                None
            } else {
                Some(file_path)
            }
        } else {
            None
        };

    // Get scan options
    let threads_str = cfg_prompt_default(
        "threads",
        "Concurrent threads",
        &DEFAULT_THREADS.to_string(),
    )
    .await?;
    let threads: usize = match threads_str.trim().parse::<usize>() {
        Ok(n) => {
            let clamped = clamp_threads(n);
            if clamped != n {
                crate::meprintln!("[!] threads={n} clamped to {clamped} (valid range 1..=256)");
            }
            clamped
        }
        Err(e) => {
            crate::meprintln!(
                "[!] invalid threads '{}': {e} — using default {}",
                threads_str,
                DEFAULT_THREADS
            );
            DEFAULT_THREADS
        }
    };
    let timeout_str = cfg_prompt_default(
        "timeout",
        "Connection timeout (seconds)",
        &DEFAULT_TIMEOUT_SECS.to_string(),
    )
    .await?;
    let timeout: u64 = match timeout_str.trim().parse::<u64>() {
        Ok(t) => t,
        Err(e) => {
            crate::meprintln!(
                "[!] invalid timeout '{}': {e} — using default {}",
                timeout_str,
                DEFAULT_TIMEOUT_SECS
            );
            DEFAULT_TIMEOUT_SECS
        }
    };

    let save_results_opt = cfg_prompt_yes_no("save_results", "Save results to file?", true).await?;
    let output_path = if save_results_opt {
        Some(cfg_prompt_output_file("output_file", "Output file", "ssh_scan_results.txt").await?)
    } else {
        None
    };

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    // Add initial target
    if !target.trim().is_empty() {
        targets.extend(parse_targets(target, port));
    }

    // Add additional targets
    if !more_targets.is_empty() {
        targets.extend(parse_targets(&more_targets, port));
    }

    if let Some(file_path) = target_file {
        match spawn_blocking(move || load_targets_from_file(&file_path, port)).await {
            Ok(Ok(file_targets)) => {
                crate::mprintln!(
                    "{}",
                    format!("[*] Loaded {} targets from file", file_targets.len()).cyan()
                );
                targets.extend(file_targets);
            }
            Ok(Err(e)) => {
                crate::mprintln!("{}", format!("[-] Failed to load file: {}", e).red());
            }
            Err(e) => {
                crate::mprintln!("{}", format!("[-] Failed to load file task: {}", e).red());
            }
        }
    }

    // Deduplicate
    let unique: HashSet<_> = targets.into_iter().collect();
    let targets: Vec<_> = unique.into_iter().collect();

    if targets.is_empty() {
        return Err(anyhow!("No targets specified"));
    }

    crate::mprintln!(
        "{}",
        format!("[*] Total unique targets: {}", targets.len()).cyan()
    );

    crate::mprintln!();

    // Run scan
    let results = scan_ssh(ctx, targets, threads, timeout).await;

    let mut outcome = ModuleOutcome::ok();

    // Build findings from scan results
    for r in &results {
        // Each discovered SSH service is a Banner finding
        outcome.findings.push(Finding {
            target: crate::utils::network::format_host_port(&r.host, r.port),
            kind: FindingKind::Banner,
            message: format!("SSH service: {}", r.banner),
            data: Some(serde_json::json!({
                "host": r.host,
                "port": r.port,
                "banner": r.banner,
            })),
        });

        // Flag weak/outdated SSH versions as Note (misconfiguration)
        let banner_lower = r.banner.to_lowercase();
        if banner_lower.contains("ssh-1.") {
            outcome.findings.push(Finding {
                target: crate::utils::network::format_host_port(&r.host, r.port),
                kind: FindingKind::Note,
                message: format!("Deprecated SSH protocol version: {}", r.banner),
                data: Some(serde_json::json!({
                    "host": r.host,
                    "port": r.port,
                    "issue": "deprecated_ssh_version",
                    "banner": r.banner,
                })),
            });
        }
    }

    // Save results?
    if !results.is_empty()
        && let Some(output_path) = output_path
        && let Err(e) = save_results(&results, &output_path).await
    {
        crate::mprintln!("{}", format!("[-] Failed to save: {}", e).red());
    }

    crate::mprintln!();
    crate::mprintln!(
        "{}",
        format!(
            "[*] SSH scanner complete. Found {} services.",
            results.len()
        )
        .green()
    );

    Ok(outcome)
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "SSH Service Scanner".to_string(),
        description: "Scans networks for SSH services with banner grabbing, CIDR range support, and concurrent scanning.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "ssh_scanner", native);
