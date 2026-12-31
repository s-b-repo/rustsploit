//! SMTP Username Enumeration Scanner Module
//!
//! Enumerates usernames on an SMTP server using the VRFY command.
//! Supports wordlist-based enumeration with concurrent scanning.
//!
//! For authorized penetration testing only.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::fs::File;
use std::io::{BufRead, BufReader};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::network::{format_host_port, resolve_host_port_one};
use crate::utils::sanitize::scrub_stored_text;
use crate::utils::{
    cfg_prompt_default, cfg_prompt_existing_file, cfg_prompt_int_range, cfg_prompt_output_file,
    cfg_prompt_port, cfg_prompt_yes_no, set_secure_permissions_async,
};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use telnet::{Event, Telnet};
use tokio::sync::mpsc;

const PROGRESS_INTERVAL_SECS: u64 = 2;
const DEFAULT_SMTP_PORT: u16 = 25;
const DEFAULT_THREADS: i64 = 10;
const DEFAULT_TIMEOUT_MS: i64 = 3000;
/// Bounded channel capacity for queueing username probes
const PROBE_QUEUE_CAPACITY: usize = 4096;
/// If username wordlist is larger than this, switch to streaming mode
const STREAMING_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024; // 50 MB

fn u64_to_f64(value: u64) -> f64 {
    if let Ok(v) = u32::try_from(value) {
        f64::from(v)
    } else {
        let shifted = u32::try_from(value >> 16).unwrap_or(u32::MAX);
        f64::from(shifted) * 65536.0
    }
}

struct Statistics {
    total_checked: AtomicU64,
    valid_users: AtomicU64,
    invalid_users: AtomicU64,
    error_attempts: AtomicU64,
    start_time: Instant,
}

impl Statistics {
    fn new() -> Self {
        Self {
            total_checked: AtomicU64::new(0),
            valid_users: AtomicU64::new(0),
            invalid_users: AtomicU64::new(0),
            error_attempts: AtomicU64::new(0),
            start_time: Instant::now(),
        }
    }

    fn record_check(&self, valid: bool, error: bool) {
        self.total_checked.fetch_add(1, Ordering::Relaxed);
        if error {
            self.error_attempts.fetch_add(1, Ordering::Relaxed);
        } else if valid {
            self.valid_users.fetch_add(1, Ordering::Relaxed);
        } else {
            self.invalid_users.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn print_progress(&self) {
        let total = self.total_checked.load(Ordering::Relaxed);
        let valid = self.valid_users.load(Ordering::Relaxed);
        let invalid = self.invalid_users.load(Ordering::Relaxed);
        let errors = self.error_attempts.load(Ordering::Relaxed);
        let elapsed = self.start_time.elapsed().as_secs_f64();
        let rate = if elapsed > 0.0 {
            u64_to_f64(total) / elapsed
        } else {
            0.0
        };

        crate::mprint!(
            "\r{} {} checked | {} valid | {} invalid | {} err | {:.1}/s    ",
            "[Progress]".cyan(),
            total.to_string().bold(),
            valid.to_string().green(),
            invalid,
            errors.to_string().red(),
            rate
        );
        if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
            crate::meprintln!("[!] Flush failed: {}", e);
        }
    }

    fn print_final(&self) {
        crate::mprintln!();
        let total = self.total_checked.load(Ordering::Relaxed);
        let valid = self.valid_users.load(Ordering::Relaxed);
        let invalid = self.invalid_users.load(Ordering::Relaxed);
        let errors = self.error_attempts.load(Ordering::Relaxed);
        let elapsed = self.start_time.elapsed().as_secs_f64();

        crate::mprintln!("{}", "=== Statistics ===".bold());
        crate::mprintln!("  Total checked:     {}", total);
        crate::mprintln!("  Valid users:        {}", valid.to_string().green().bold());
        crate::mprintln!("  Invalid users:      {}", invalid);
        crate::mprintln!("  Errors:             {}", errors.to_string().red());
        crate::mprintln!("  Elapsed time:       {:.2}s", elapsed);
        if elapsed > 0.0 {
            crate::mprintln!(
                "  Average rate:       {:.1} checks/s",
                u64_to_f64(total) / elapsed
            );
        }
    }
}

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   SMTP Username Enumeration Scanner                        ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Enumerates usernames using SMTP VRFY command             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

#[derive(Clone)]
struct SmtpUserEnumConfig {
    /// Raw target strings (IP/hostname) before normalization
    targets: Vec<String>,
    /// Port used for all targets
    port: u16,
    /// Username wordlist path
    username_wordlist: String,
    /// Number of worker threads
    threads: usize,
    /// Per-connection timeout in milliseconds
    timeout_ms: u64,
    /// Verbose output flag
    verbose: bool,
}

/// Main entry point
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("smtp_user_enum requires a single-host target")?;

    display_banner();
    crate::mprintln!("{}", format!("[*] Initial target: {}", target).cyan());
    crate::mprintln!();

    let mode = if crate::utils::is_batch_mode() {
        // Framework already orchestrated the target — proceed as Single target.
        "1".to_string()
    } else {
        crate::mprintln!("{}", "[ Configuration Menu ]".bold().green());
        crate::mprintln!("  1. Single target (use current target only)");
        crate::mprintln!("  2. Targets from file (ignore current target)");
        crate::mprintln!("  3. Current target + targets from file");
        crate::mprintln!();
        cfg_prompt_default("mode", "Select mode [1-3] (default 1)", "1").await?
    };

    let mut include_current = false;
    let mut target_file: Option<String> = None;
    match mode.trim() {
        "2" => {
            let file_path =
                cfg_prompt_existing_file("target_file", "Targets file (one IP/hostname per line)")
                    .await?;
            target_file = Some(file_path);
        }
        "3" => {
            include_current = true;
            let file_path = cfg_prompt_existing_file(
                "additional_target_file",
                "Additional targets file (one IP/hostname per line)",
            )
            .await?;
            target_file = Some(file_path);
        }
        // Default: mode 1 – single target only
        _ => {
            include_current = true;
        }
    }

    let port = cfg_prompt_port("port", "SMTP Port", DEFAULT_SMTP_PORT).await?;
    let username_wordlist = cfg_prompt_existing_file("wordlist", "Username wordlist file").await?;
    let threads_raw = cfg_prompt_int_range("threads", "Threads", DEFAULT_THREADS, 1, 1024).await?;
    let threads = usize::try_from(threads_raw).context("Invalid thread count")?;
    let timeout_raw = cfg_prompt_int_range(
        "timeout_ms",
        "Timeout in milliseconds",
        DEFAULT_TIMEOUT_MS,
        100,
        60000,
    )
    .await?;
    let timeout_ms = u64::try_from(timeout_raw).context("Invalid timeout")?;
    let verbose = cfg_prompt_yes_no("verbose", "Verbose mode?", false).await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    // Build initial target list after prompt_only check to avoid blocking/file side effects
    let mut targets: Vec<String> = Vec::new();
    if include_current && !target.trim().is_empty() {
        targets.push(target.trim().to_string());
    }
    if let Some(file_path) = target_file {
        let trimmed = file_path.trim().to_string();
        if trimmed.is_empty() {
            return Err(anyhow!(
                "Targets file path cannot be empty in mode {}",
                mode.trim()
            ));
        }
        let loaded = tokio::task::spawn_blocking(move || load_targets_from_file(&trimmed))
            .await
            .context("Target file reader task panicked")??;
        if loaded.is_empty() {
            return Err(anyhow!("No valid targets loaded from file"));
        }
        targets.extend(loaded);
    }

    if targets.is_empty() {
        return Err(anyhow!("No targets specified for SMTP enumeration"));
    }

    let config = SmtpUserEnumConfig {
        targets,
        port,
        username_wordlist,
        threads,
        timeout_ms,
        verbose,
    };

    run_smtp_user_enum(ctx, config).await
}

type ProbeJob = (String, String, SocketAddr, String);
type FoundUser = (String, String, String);

async fn run_smtp_user_enum(ctx: &ModuleCtx, config: SmtpUserEnumConfig) -> Result<ModuleOutcome> {
    // Normalize and resolve all targets asynchronously
    let mut normalized_targets: Vec<(String, String, SocketAddr)> = Vec::new();
    for raw in &config.targets {
        if ctx.is_cancelled() {
            return Ok(ModuleOutcome::ok());
        }
        match normalize_and_resolve_target(raw, config.port).await {
            Ok((addr, socket)) => normalized_targets.push((raw.clone(), addr, socket)),
            Err(e) => {
                crate::mprintln!(
                    "{}",
                    format!("[!] Skipping target '{}': {}", raw, e).yellow()
                );
            }
        }
    }

    if normalized_targets.is_empty() {
        return Err(anyhow!("All targets failed validation/normalization"));
    }

    // Decide whether to load usernames into memory or stream line-by-line
    let metadata = tokio::fs::metadata(&config.username_wordlist)
        .await
        .with_context(|| {
            format!(
                "Failed to stat username wordlist: {}",
                config.username_wordlist
            )
        })?;
    let size_bytes = metadata.len();
    let use_streaming = size_bytes > STREAMING_THRESHOLD_BYTES;

    // Pace one rate-limit token per host per scan invocation. The hot loop
    // sits behind a thread pool, so we record one acquire per target up front.
    for (_raw, addr, _socket) in &normalized_targets {
        ctx.rate_limit(addr).await;
    }

    // Catch-all baseline: VRFY a random NONEXISTENT user per target. If the
    // server answers 250/251 anyway, every VRFY 250 verdict on that host is
    // meaningless (catch-all domain) and is downgraded to "unknown" below.
    let mut catch_all_list: Vec<String> = Vec::new();
    for (raw, addr, socket) in &normalized_targets {
        if ctx.is_cancelled() {
            return Ok(ModuleOutcome::ok());
        }
        let baseline_user = format!("rsprobe{}zzqc", rand::random::<u32>());
        let socket_owned = *socket;
        let timeout_ms = config.timeout_ms;
        match tokio::task::spawn_blocking(move || {
            verify_smtp_user(socket_owned, &baseline_user, timeout_ms)
        })
        .await
        {
            Ok(Ok(Some(resp))) => {
                crate::meprintln!(
                    "[!] Catch-all VRFY detected on {}: nonexistent baseline user also returned 250 ({}) — VRFY verdicts unreliable there",
                    raw,
                    scrub_stored_text(resp.trim())
                );
                catch_all_list.push(addr.clone());
            }
            Ok(Ok(None)) => {
                crate::mprintln!("[*] {}: no catch-all (baseline user rejected)", raw);
            }
            Ok(Err(e)) => {
                crate::meprintln!("[!] Catch-all baseline for {} inconclusive: {}", raw, e);
            }
            Err(e) => {
                crate::meprintln!("[!] Catch-all baseline task for {} failed: {}", raw, e);
            }
        }
    }
    let catch_all_addrs = Arc::new(catch_all_list);

    let (tx, rx) = mpsc::channel::<ProbeJob>(PROBE_QUEUE_CAPACITY);
    let producer_handle = if !use_streaming {
        let wordlist_path = config.username_wordlist.clone();
        let usernames = tokio::task::spawn_blocking(move || read_lines(&wordlist_path))
            .await
            .context("Wordlist reader task panicked")??;

        if usernames.is_empty() {
            return Err(anyhow!("Username wordlist is empty."));
        }

        crate::mprintln!(
            "{}",
            format!("[*] Loaded {} username(s).", usernames.len()).cyan()
        );
        crate::mprintln!(
            "{}",
            format!(
                "[*] Total targets: {} (port {})",
                normalized_targets.len(),
                config.port
            )
            .cyan()
        );
        crate::mprintln!("{}", format!("[*] Threads: {}", config.threads).cyan());
        crate::mprintln!("{}", format!("[*] Timeout: {}ms", config.timeout_ms).cyan());
        crate::mprintln!();

        let targets_clone = normalized_targets.clone();
        let cancel = ctx.cancel.clone();
        tokio::spawn(async move {
            for (raw_target, addr, socket) in &targets_clone {
                for username in &usernames {
                    if cancel.is_cancelled() {
                        return;
                    }
                    if tx
                        .send((raw_target.clone(), addr.clone(), *socket, username.clone()))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        })
    } else {
        let size_mb = u64_to_f64(size_bytes) / (1024.0 * 1024.0);
        crate::mprintln!(
            "{}",
            format!(
                "[*] Large username wordlist detected (~{:.1} MB) – streaming line by line",
                size_mb
            )
            .cyan()
        );
        crate::mprintln!(
            "{}",
            format!(
                "[*] Total targets: {} (port {})",
                normalized_targets.len(),
                config.port
            )
            .cyan()
        );
        crate::mprintln!("{}", format!("[*] Threads: {}", config.threads).cyan());
        crate::mprintln!("{}", format!("[*] Timeout: {}ms", config.timeout_ms).cyan());
        crate::mprintln!();

        let targets_clone = normalized_targets.clone();
        let path_clone = config.username_wordlist.clone();
        let cancel = ctx.cancel.clone();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = enqueue_streaming_usernames(&path_clone, &targets_clone, &tx, &cancel) {
                crate::meprintln!("\r{}", format!("[!] Username producer error: {}", e).red());
            }
        })
    };

    run_enumeration_workers(ctx, &config, rx, producer_handle, catch_all_addrs).await
}

async fn run_enumeration_workers(
    ctx: &ModuleCtx,
    config: &SmtpUserEnumConfig,
    rx: mpsc::Receiver<ProbeJob>,
    producer_handle: tokio::task::JoinHandle<()>,
    catch_all_addrs: Arc<Vec<String>>,
) -> Result<ModuleOutcome> {
    let found: Arc<Mutex<Vec<FoundUser>>> = Arc::new(Mutex::new(Vec::new()));
    let unknown: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Statistics::new());
    let semaphore = Arc::new(tokio::sync::Semaphore::new(config.threads));
    let rx = Arc::new(tokio::sync::Mutex::new(rx));

    // Start async progress reporter task (avoids blocking sleep/join on executor)
    let progress_stop = Arc::clone(&stop_flag);
    let progress_stats = Arc::clone(&stats);
    let progress_handle = tokio::spawn(async move {
        while !progress_stop.load(Ordering::Relaxed) {
            progress_stats.print_progress();
            tokio::time::sleep(Duration::from_secs(PROGRESS_INTERVAL_SECS)).await;
        }
    });

    // Worker tasks
    let mut handles = Vec::new();
    for _ in 0..config.threads {
        let rx = Arc::clone(&rx);
        let stop_flag = Arc::clone(&stop_flag);
        let found = Arc::clone(&found);
        let unknown = Arc::clone(&unknown);
        let stats = Arc::clone(&stats);
        let config = config.clone();
        let semaphore = Arc::clone(&semaphore);
        let catch_all_addrs = Arc::clone(&catch_all_addrs);
        let cancel = ctx.cancel.clone();

        let handle = tokio::spawn(async move {
            loop {
                if stop_flag.load(Ordering::Relaxed) || cancel.is_cancelled() {
                    break;
                }
                let next_job = {
                    let mut guard = rx.lock().await;
                    guard.recv().await
                };
                let Some((raw_target, addr, socket, username)) = next_job else {
                    break;
                };
                if stop_flag.load(Ordering::Relaxed) || cancel.is_cancelled() {
                    break;
                }

                // Hold the permit for the probe duration; a closed
                // semaphore means shutdown — skip this probe.
                let permit = match semaphore.acquire().await {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::debug!("SMTP probe skipped: semaphore closed ({e})");
                        continue;
                    }
                };

                let username_c = username.clone();
                let timeout_ms = config.timeout_ms;
                let result = tokio::task::spawn_blocking(move || {
                    verify_smtp_user(socket, &username_c, timeout_ms)
                })
                .await;
                drop(permit);

                let result = match result {
                    Ok(r) => r,
                    Err(e) => Err(anyhow::anyhow!("Task join error: {}", e)),
                };

                // Catch-all downgrade: a 250 here proves nothing.
                let result = if catch_all_addrs.contains(&addr) {
                    match result {
                        Ok(Some(_)) => Err(anyhow!(
                            "Unknown VRFY response for '{}': catch-all baseline (nonexistent user also 250)",
                            username
                        )),
                        other => other,
                    }
                } else {
                    result
                };

                match result {
                    Ok(Some(response)) => {
                        let clean_resp = scrub_stored_text(response.trim());
                        crate::mprintln!(
                            "\r{}",
                            format!("[+] VALID: {}@{} - {}", username, raw_target, clean_resp)
                                .green()
                                .bold()
                        );
                        let mut users = found.lock().unwrap_or_else(|e| e.into_inner());
                        users.push((raw_target, username, clean_resp));
                        stats.record_check(true, false);
                    }
                    Ok(None) => {
                        stats.record_check(false, false);
                        if config.verbose {
                            crate::mprintln!(
                                "\r{}",
                                format!("[-] Invalid: {}@{}", username, raw_target).dimmed()
                            );
                        }
                    }
                    Err(e) => {
                        stats.record_check(false, true);
                        let msg = scrub_stored_text(&e.to_string());
                        if msg.starts_with("Unknown VRFY response for '") {
                            {
                                let mut unk = unknown.lock().unwrap_or_else(|e| e.into_inner());
                                unk.push((format!("{}@{}", username, raw_target), msg.clone()));
                            }
                            if config.verbose {
                                crate::meprintln!(
                                    "\r{}",
                                    format!("[?] {}@{} -> {}", username, raw_target, msg).yellow()
                                );
                            }
                        } else if config.verbose {
                            crate::meprintln!("\r{}", format!("[!] {}: {}", username, msg).red());
                        }
                    }
                }
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        if let Err(e) = handle.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }

    if let Err(e) = producer_handle.await {
        crate::meprintln!("[!] Producer task failed: {}", e);
    }

    // Stop progress reporter
    stop_flag.store(true, Ordering::Relaxed);
    progress_handle.abort();
    if let Err(e) = progress_handle.await
        && !e.is_cancelled()
    {
        crate::meprintln!("[!] Progress reporter task failed: {}", e);
    }

    // Final reporting including unknown responses
    finalize_and_report(config.port, found, unknown, stats).await
}

/// True when `line` begins with a 3-digit SMTP reply code and is a final
/// (non-continuation) line (`XXX ...` or `XXX`, not `XXX-...`).
fn is_final_smtp_status_line(line: &str) -> bool {
    let trimmed = line.trim_end_matches('\r');
    let mut bytes = trimmed.bytes();
    let three_digits = bytes.next().is_some_and(|c| c.is_ascii_digit())
        && bytes.next().is_some_and(|c| c.is_ascii_digit())
        && bytes.next().is_some_and(|c| c.is_ascii_digit());
    three_digits && bytes.next() != Some(b'-')
}

/// Verify a username using SMTP VRFY command
/// Returns Ok(Some(response)) if user exists, Ok(None) if user doesn't exist, Err on connection/protocol error
fn verify_smtp_user(socket: SocketAddr, username: &str, timeout_ms: u64) -> Result<Option<String>> {
    let stream = crate::utils::blocking_tcp_connect(&socket, Duration::from_millis(timeout_ms))
        .context("Connection timeout")?;
    if let Err(e) = stream.set_nodelay(true) {
        crate::meprintln!("[!] Failed to set nodelay: {}", e);
    }

    stream.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    stream.set_write_timeout(Some(Duration::from_millis(timeout_ms)))?;

    let mut telnet = Telnet::from_stream(Box::new(stream), 256);
    let timeout = Duration::from_millis(timeout_ms);
    const MAX_RESPONSE: usize = 8192;

    // Read initial banner (220 response), accumulating across TCP chunks
    let mut banner_ok = false;
    let mut banner_text = String::new();
    let start = Instant::now();
    while start.elapsed() < timeout {
        match telnet.read() {
            Ok(Event::Data(data)) => {
                let chunk = String::from_utf8_lossy(&data);
                if banner_text.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                    break;
                }
                banner_text.push_str(&chunk);
                if banner_text.contains('\n') {
                    if let Some(final_line) = banner_text
                        .lines()
                        .find(|line| is_final_smtp_status_line(line))
                    {
                        banner_ok = final_line.trim_end_matches('\r').starts_with("220");
                        break;
                    }
                }
            }
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!("Error reading SMTP banner: {e}");
                break;
            }
        }
    }

    if !banner_ok {
        return Err(anyhow!("No 220 banner received"));
    }

    // CRLF injection guard: the username is interpolated into the VRFY line.
    if username.contains(['\r', '\n']) {
        return Err(anyhow!(
            "username contains CR/LF — rejected (protocol injection guard)"
        ));
    }
    // Send VRFY command
    let vrfy_cmd = format!("VRFY {}\r\n", username);
    telnet.write(vrfy_cmd.as_bytes())?;

    // Read VRFY response (cap at 8KB to prevent OOM from malicious servers)
    let start = Instant::now();
    let mut response_text = String::new();

    while start.elapsed() < timeout {
        match telnet.read() {
            Ok(Event::Data(data)) => {
                let chunk = String::from_utf8_lossy(&data);
                if response_text.len().saturating_add(chunk.len()) > MAX_RESPONSE {
                    break; // Cap response accumulation
                }
                response_text.push_str(&chunk);

                if !response_text.contains('\n') {
                    continue;
                }

                // Wait until a complete (non-continuation) SMTP status line arrives
                let Some(status_line) = response_text
                    .lines()
                    .map(|l| l.trim_end_matches('\r'))
                    .find(|l| is_final_smtp_status_line(l))
                else {
                    continue;
                };

                if let Err(e) = telnet.write(b"QUIT\r\n") {
                    tracing::trace!("SMTP QUIT write failed: {e}");
                }

                // Check for valid user responses (250, 251)
                if status_line.starts_with("250") || status_line.starts_with("251") {
                    return Ok(Some(response_text.trim().to_string()));
                }

                // Check for invalid user responses (550, 551, 553)
                if status_line.starts_with("550")
                    || status_line.starts_with("551")
                    || status_line.starts_with("553")
                {
                    return Ok(None);
                }

                // Check for ambiguous response (252 - cannot verify)
                if status_line.starts_with("252") {
                    return Err(anyhow!(
                        "Server returned 252 (cannot VRFY) for user '{}'",
                        username
                    ));
                }

                return Err(anyhow!(
                    "Unknown VRFY response for '{}': {}",
                    username,
                    response_text.trim()
                ));
            }
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!("Error reading VRFY response: {e}");
                break;
            }
        }
    }

    // If we didn't get a clear response, treat as error
    if let Err(e) = telnet.write(b"QUIT\r\n") {
        tracing::trace!("SMTP QUIT write failed: {e}");
    }
    Err(anyhow!("No valid VRFY response received"))
}

fn read_lines(path: &str) -> Result<Vec<String>> {
    let file = File::open(path).context(format!("Failed to open file: {}", path))?;
    Ok(BufReader::new(file)
        .lines()
        .filter_map(|r| match r {
            Ok(l) => Some(l),
            Err(e) => {
                tracing::trace!("Skipping non-UTF-8 line: {e}");
                None
            }
        })
        .filter(|s| !s.trim().is_empty())
        .collect())
}

fn enqueue_streaming_usernames(
    path: &str,
    targets: &[(String, String, SocketAddr)],
    tx: &mpsc::Sender<ProbeJob>,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<()> {
    let file = File::open(path).context(format!("Failed to open username wordlist: {}", path))?;
    let reader = BufReader::new(file);

    for line in reader.lines() {
        if cancel.is_cancelled() {
            break;
        }
        let line = line?;
        let username = line.trim();
        if username.is_empty() || username.starts_with('#') {
            continue;
        }

        let username_owned = username.to_string();
        for (raw_target, addr, socket) in targets {
            if cancel.is_cancelled() {
                return Ok(());
            }
            if tx
                .blocking_send((
                    raw_target.clone(),
                    addr.clone(),
                    *socket,
                    username_owned.clone(),
                ))
                .is_err()
            {
                return Ok(());
            }
        }
    }

    Ok(())
}

fn load_targets_from_file(path: &str) -> Result<Vec<String>> {
    let file = File::open(path).context(format!("Failed to open targets file: {}", path))?;
    let reader = BufReader::new(file);
    let mut targets = Vec::new();

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        targets.push(trimmed.to_string());
    }

    Ok(targets)
}

async fn finalize_and_report(
    port: u16,
    found: Arc<Mutex<Vec<FoundUser>>>,
    unknown: Arc<Mutex<Vec<(String, String)>>>,
    stats: Arc<Statistics>,
) -> Result<ModuleOutcome> {
    let mut outcome = ModuleOutcome::ok();
    // Print final statistics
    stats.print_final();

    let found_snapshot = {
        let found_guard = found.lock().unwrap_or_else(|e| e.into_inner());
        found_guard.clone()
    };

    if found_snapshot.is_empty() {
        crate::mprintln!("{}", "[-] No valid usernames found.".yellow());
    } else {
        crate::mprintln!(
            "{}",
            format!("[+] Found {} valid username(s):", found_snapshot.len())
                .green()
                .bold()
        );
        for (raw_target, username, response) in &found_snapshot {
            crate::mprintln!(
                "  {}  {}@{} - {}",
                "✓".green(),
                username,
                raw_target,
                response
            );
            let target_addr = format_host_port(raw_target, port);
            outcome.findings.push(Finding {
                target: raw_target.clone(),
                kind: FindingKind::Credential,
                message: format!("Valid SMTP user {} on {}", username, target_addr),
                data: Some(serde_json::json!({
                    "host": raw_target,
                    "port": port,
                    "username": username,
                    "response": response,
                })),
            });
        }
    }

    if !found_snapshot.is_empty()
        && cfg_prompt_yes_no("save_valid", "Save valid usernames?", false).await?
    {
        let filename = cfg_prompt_output_file(
            "valid_output",
            "What should the valid results be saved as?",
            "smtp_valid_users.txt",
        )
        .await?;
        if filename.is_empty() {
            crate::mprintln!("{}", "[-] Filename cannot be empty.".red());
        } else {
            let content = format_valid_results(&found_snapshot);
            tokio::fs::write(&filename, content)
                .await
                .with_context(|| format!("Failed to write results to {}", filename))?;
            if let Err(e) = set_secure_permissions_async(&filename, 0o600).await {
                tracing::debug!("Failed to set permissions on {}: {}", filename, e);
            }
            crate::mprintln!("{}", format!("[+] Results saved to {}", filename).green());
        }
    }

    let unknown_snapshot = {
        let unknown_guard = unknown.lock().unwrap_or_else(|e| e.into_inner());
        unknown_guard.clone()
    };

    if !unknown_snapshot.is_empty() {
        crate::mprintln!(
            "{}",
            format!(
                "[?] Collected {} unknown VRFY response(s).",
                unknown_snapshot.len()
            )
            .yellow()
            .bold()
        );

        if cfg_prompt_yes_no("save_unknown", "Save unknown responses to file?", false).await? {
            let default_name = "smtp_unknown_responses.txt";
            let chosen = cfg_prompt_output_file(
                "unknown_output",
                "What should the unknown results be saved as?",
                default_name,
            )
            .await?;
            let content = format_unknown_responses(&unknown_snapshot);
            if let Err(e) = tokio::fs::write(&chosen, content).await {
                crate::mprintln!(
                    "{}",
                    format!("[!] Failed to save unknown responses: {}", e).red()
                );
            } else {
                if let Err(e) = set_secure_permissions_async(&chosen, 0o600).await {
                    tracing::debug!("Failed to set permissions on {}: {}", chosen, e);
                }
                crate::mprintln!(
                    "{}",
                    format!("[+] Unknown responses saved to {}", chosen).green()
                );
            }
        }
    }

    Ok(outcome)
}

fn format_valid_results(users: &[FoundUser]) -> String {
    let mut lines = vec![
        "# SMTP Username Enumeration Results".to_string(),
        "# Generated by RustSploit SMTP User Enum Scanner".to_string(),
        format!("# Total: {} valid username(s)", users.len()),
        String::new(),
    ];
    for (raw_target, username, response) in users {
        lines.push(format!("{}@{} - {}", username, raw_target, response));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn format_unknown_responses(entries: &[(String, String)]) -> String {
    let mut lines = vec![
        "# SMTP Unknown VRFY Responses".to_string(),
        "# Generated by RustSploit SMTP User Enum Scanner".to_string(),
        format!("# Total: {} unknown response(s)", entries.len()),
        String::new(),
    ];
    for (identity, response) in entries {
        lines.push(format!("{} - {}", identity, response));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn split_host_and_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let t = raw.trim();
    if t.is_empty() {
        return Err(anyhow!("Empty target"));
    }
    if t.parse::<IpAddr>().is_ok() {
        return Ok((t.to_string(), default_port));
    }
    if let Some(rest) = t.strip_prefix('[') {
        let (inside, suffix) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("Unclosed '[' in target: {}", raw))?;
        if inside.is_empty() {
            return Err(anyhow!("Empty bracketed address in target: {}", raw));
        }
        if suffix.is_empty() {
            return Ok((inside.to_string(), default_port));
        }
        if let Some(port_str) = suffix.strip_prefix(':') {
            let p = port_str
                .parse::<u16>()
                .with_context(|| format!("Invalid port in target: {}", raw))?;
            return Ok((inside.to_string(), p));
        }
        return Err(anyhow!("Invalid bracketed target: {}", raw));
    }
    // Zoned IPv6 literal without brackets, e.g. fe80::1%eth0
    if t.contains(':')
        && t.split_once('%')
            .is_some_and(|(addr, _)| addr.parse::<Ipv6Addr>().is_ok())
    {
        return Ok((t.to_string(), default_port));
    }
    if let Some((h, port_str)) = t.rsplit_once(':')
        && !h.contains(':')
    {
        let p = port_str
            .parse::<u16>()
            .with_context(|| format!("Invalid port in target: {}", raw))?;
        return Ok((h.to_string(), p));
    }
    Ok((t.to_string(), default_port))
}

async fn normalize_and_resolve_target(host: &str, port: u16) -> Result<(String, SocketAddr)> {
    let (addr, p) = split_host_and_port(host, port)?;
    let formatted = format_host_port(&addr, p);
    let socket = resolve_host_port_one(&addr, p)
        .await
        .with_context(|| format!("DNS resolution failed: {}", formatted))?;
    Ok((formatted, socket))
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "SMTP User Enumeration".to_string(),
        description: "Enumerates valid usernames on SMTP servers using VRFY commands with wordlist-based concurrent scanning.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "smtp_user_enum", native);
