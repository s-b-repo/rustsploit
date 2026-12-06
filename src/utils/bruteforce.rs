use anyhow::{Context, Result};
use colored::*;
use futures::stream::{FuturesUnordered, StreamExt};
use rand::RngExt;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, Semaphore, mpsc};

/// Standard IP exclusion ranges for mass scanning (private, reserved, CDN, DNS).
pub const EXCLUDED_RANGES: &[&str] = &[
    "10.0.0.0/8",
    "127.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "0.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "255.255.255.255/32",
    // Cloudflare
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "108.162.192.0/18",
    "131.0.72.0/22",
    "141.101.64.0/18",
    "162.158.0.0/15",
    "172.64.0.0/13",
    "173.245.48.0/20",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "1.1.1.1/32",
    "1.0.0.1/32",
    // Google
    "8.8.8.8/32",
    "8.8.4.4/32",
];

/// Standard statistics tracking for bruteforce modules.
/// Provides real-time progress with ETA, percentage, speed, and lockout detection.
pub struct BruteforceStats {
    total_attempts: AtomicU64,
    successful_attempts: AtomicU64,
    failed_attempts: AtomicU64,
    error_attempts: AtomicU64,
    retried_attempts: AtomicU64,
    total_expected: AtomicU64,
    consecutive_errors: AtomicU64,
    start_time: Instant,
    unique_errors: Mutex<HashMap<String, usize>>,
}

impl BruteforceStats {
    pub fn new() -> Self {
        Self {
            total_attempts: AtomicU64::new(0),
            successful_attempts: AtomicU64::new(0),
            failed_attempts: AtomicU64::new(0),
            error_attempts: AtomicU64::new(0),
            retried_attempts: AtomicU64::new(0),
            total_expected: AtomicU64::new(0),
            consecutive_errors: AtomicU64::new(0),
            start_time: Instant::now(),
            unique_errors: Mutex::new(HashMap::new()),
        }
    }

    /// Set the total expected number of attempts (enables percentage + ETA display).
    pub fn set_total(&self, n: u64) {
        self.total_expected.store(n, Ordering::Relaxed);
    }

    pub fn record_attempt(&self, success: bool, error: bool) {
        self.total_attempts.fetch_add(1, Ordering::Relaxed);
        if error {
            self.error_attempts.fetch_add(1, Ordering::Relaxed);
            self.consecutive_errors.fetch_add(1, Ordering::Relaxed);
        } else if success {
            self.successful_attempts.fetch_add(1, Ordering::Relaxed);
            self.consecutive_errors.store(0, Ordering::Relaxed);
        } else {
            self.failed_attempts.fetch_add(1, Ordering::Relaxed);
            self.consecutive_errors.store(0, Ordering::Relaxed);
        }
    }

    pub fn record_success(&self) {
        self.record_attempt(true, false);
    }

    pub fn record_failure(&self) {
        self.record_attempt(false, false);
    }

    pub fn record_retry(&self) {
        self.retried_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns true if consecutive errors exceed the threshold (possible lockout).
    pub fn is_lockout_likely(&self, threshold: u64) -> bool {
        self.consecutive_errors.load(Ordering::Relaxed) >= threshold
    }

    pub async fn record_error_detail(&self, msg: String) {
        let mut guard = self.unique_errors.lock().await;
        *guard.entry(msg).or_insert(0) += 1;
    }

    pub async fn record_error(&self, msg: String) {
        self.record_attempt(false, true);
        self.record_error_detail(msg).await;
    }

    pub fn print_progress(&self) {
        let total = self.total_attempts.load(Ordering::Acquire);
        let success = self.successful_attempts.load(Ordering::Acquire);
        let errors = self.error_attempts.load(Ordering::Acquire);
        let retries = self.retried_attempts.load(Ordering::Acquire);
        let expected = self.total_expected.load(Ordering::Acquire);
        let elapsed_d = self.start_time.elapsed();
        let rate = crate::utils::stats::rate_per_sec(total, elapsed_d);

        if expected > 0 {
            let pct = crate::utils::stats::percent(total, expected);
            let eta_str = crate::utils::stats::format_duration(
                crate::utils::stats::eta(total, expected, elapsed_d).as_secs_f64(),
            );

            crate::mprint!(
                "\r{} {}/{} ({:.1}%) | {} OK | {} err | {} retry | {:.1}/s | ETA: {}    ",
                "[Progress]".cyan(),
                total.to_string().bold(),
                expected,
                pct,
                success.to_string().green(),
                errors.to_string().red(),
                retries,
                rate,
                eta_str.yellow()
            );
        } else {
            crate::mprint!(
                "\r{} {} attempts | {} OK | {} err | {} retry | {:.1}/s    ",
                "[Progress]".cyan(),
                total.to_string().bold(),
                success.to_string().green(),
                errors.to_string().red(),
                retries,
                rate
            );
        }
        if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
            crate::meprintln!("[!] Flush failed: {}", e);
        }
    }

    pub async fn print_final(&self) {
        crate::mprintln!();
        let total = self.total_attempts.load(Ordering::Acquire);
        let success = self.successful_attempts.load(Ordering::Acquire);
        let failed = self.failed_attempts.load(Ordering::Acquire);
        let errors = self.error_attempts.load(Ordering::Acquire);
        let retries = self.retried_attempts.load(Ordering::Acquire);
        let expected = self.total_expected.load(Ordering::Acquire);
        let elapsed = self.start_time.elapsed().as_secs_f64();
        let elapsed_str = crate::utils::stats::format_duration(elapsed);

        crate::mprintln!("{}", "=== Final Statistics ===".bold());
        if expected > 0 {
            crate::mprintln!(
                "  Total attempts:    {}/{} ({:.1}%)",
                total,
                expected,
                crate::utils::stats::percent(total, expected)
            );
        } else {
            crate::mprintln!("  Total attempts:    {}", total);
        }
        crate::mprintln!(
            "  Successful:        {}",
            success.to_string().green().bold()
        );
        crate::mprintln!("  Failed:            {}", failed);
        crate::mprintln!("  Errors:            {}", errors.to_string().red());
        crate::mprintln!("  Retries:           {}", retries);
        crate::mprintln!("  Elapsed time:      {}", elapsed_str);
        if elapsed > 0.0 {
            crate::mprintln!(
                "  Average rate:      {:.1} attempts/s",
                crate::utils::stats::rate_per_sec(total, self.start_time.elapsed())
            );
        }

        let errors_guard = self.unique_errors.lock().await;
        if !errors_guard.is_empty() {
            crate::mprintln!("\n{}", "Top Errors:".bold());
            let mut sorted_errors: Vec<_> = errors_guard.iter().collect();
            sorted_errors.sort_by(|a, b| b.1.cmp(a.1));
            for (msg, count) in sorted_errors.into_iter().take(5) {
                crate::mprintln!("  - {}: {}", msg.yellow(), count);
            }
        }
    }
}

/// Format seconds into HH:MM:SS display string.
/// Compute exponential backoff delay with random jitter.
/// `base_ms` — base delay in milliseconds (e.g. 500)
/// `attempt` — retry attempt number (0-indexed, delay doubles each time)
/// `max_multiplier` — cap on the 2^attempt multiplier (e.g. 8 = max 8x base)
pub fn backoff_delay(base_ms: u64, attempt: u32, max_multiplier: u64) -> Duration {
    let multiplier = (1u64 << attempt.min(16)).min(max_multiplier);
    let backoff = base_ms.saturating_mul(multiplier);
    let jitter = if backoff > 0 {
        rand::rng().random_range(0..=backoff / 2)
    } else {
        0
    };
    Duration::from_millis(backoff.saturating_add(jitter))
}

pub fn generate_random_public_ip(exclusions: &[ipnetwork::IpNetwork]) -> IpAddr {
    let mut rng = rand::rng();
    const MAX_ATTEMPTS: u32 = 500_000;
    for _ in 0..MAX_ATTEMPTS {
        let first = rng.random_range(1u8..224);
        if first == 10 || first == 127 {
            continue;
        }
        let ip = IpAddr::V4(Ipv4Addr::new(
            first,
            rng.random_range(0..=255),
            rng.random_range(0..=255),
            rng.random_range(1..=254),
        ));

        if !exclusions.iter().any(|net| net.contains(ip)) {
            return ip;
        }
    }
    // Exhausted attempts — exclusion set covers most of the IPv4 space.
    // Return a best-effort candidate from a rarely-excluded range, but still
    // honour the exclusions: an unchecked return could hand the scanner an
    // address the operator explicitly excluded (owned/Cloudflare/etc).
    tracing::warn!(
        "generate_random_public_ip: exhausted {} attempts; exclusion set may be too broad",
        MAX_ATTEMPTS
    );
    let mut last = Ipv4Addr::new(44, 0, 0, 1);
    for _ in 0..1024 {
        last = Ipv4Addr::new(
            rng.random_range(44u8..46),
            rng.random_range(0..=255),
            rng.random_range(0..=255),
            rng.random_range(1..=254),
        );
        let ip = IpAddr::V4(last);
        if !exclusions.iter().any(|net| net.contains(ip)) {
            return ip;
        }
    }
    // Even the fallback range is fully excluded — the operator has excluded
    // essentially the entire address space. Return the last public candidate
    // (never loopback/private) so the caller never scans its own host.
    IpAddr::V4(last)
}

/// Process-wide cache of the "already checked" IP set, keyed by state-file
/// name. Loading the file once per state file (instead of re-reading the whole
/// thing for every IP) turns the resume scan from O(n²) into O(n). The cached
/// set reflects the on-disk resume state captured the first time the file is
/// consulted in this run; IPs marked *during* the run aren't re-queried because
/// each address appears exactly once in `network.iter()`.
type CheckedSet = Arc<std::sync::Mutex<std::collections::HashSet<String>>>;
static CHECKED_IP_CACHE: once_cell::sync::Lazy<std::sync::Mutex<HashMap<String, CheckedSet>>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(HashMap::new()));

/// Cap state-file size to keep a corrupted/runaway file from OOMing us.
const MAX_STATE_FILE: u64 = 256 * 1024 * 1024;

/// Load (and cache) the set of IPs recorded in `state_file`. Each line is of
/// the form `checked: <ip>`; we store the `<ip>` token so lookups are exact
/// full-token matches rather than substring scans. The file is parsed once per
/// state file and the resulting set is reused for every subsequent IP, turning
/// the resume scan from O(n²) (one full re-read per IP) into O(n).
async fn checked_set_for(state_file: &str) -> CheckedSet {
    {
        let cache = CHECKED_IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(set) = cache.get(state_file) {
            return set.clone();
        }
    }

    let mut set = std::collections::HashSet::new();
    match tokio::fs::metadata(state_file).await {
        Ok(meta) if meta.len() > MAX_STATE_FILE => {
            tracing::warn!("state file {state_file} exceeds size cap; treating as empty");
        }
        Ok(_) => match tokio::fs::read_to_string(state_file).await {
            Ok(contents) => {
                for line in contents.lines() {
                    // Match the exact on-disk format `checked: <ip>` and pull
                    // out the full IP token (no substring matching, so
                    // `1.2.3.4` never matches `1.2.3.40` / `11.2.3.4`).
                    if let Some(ip) = line.strip_prefix("checked: ") {
                        let ip = ip.trim();
                        if !ip.is_empty() {
                            set.insert(ip.to_string());
                        }
                    }
                }
            }
            Err(e) => tracing::debug!("failed to read state file {state_file}: {e}"),
        },
        Err(e) => tracing::trace!("state file {state_file} not accessible: {e}"),
    }

    let set: CheckedSet = Arc::new(std::sync::Mutex::new(set));
    let mut cache = CHECKED_IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache
        .entry(state_file.to_string())
        .or_insert_with(|| set.clone())
        .clone()
}

pub async fn is_ip_checked(ip: &impl ToString, state_file: &str) -> bool {
    let path = std::path::Path::new(state_file);
    if path.is_absolute()
        || state_file.contains("..")
        || state_file.contains('\0')
        || state_file.contains('/')
        || state_file.contains('\\')
    {
        return false;
    }
    let set = checked_set_for(state_file).await;
    let guard = set.lock().unwrap_or_else(|e| e.into_inner());
    guard.contains(&ip.to_string())
}

pub async fn mark_ip_checked(ip: &impl ToString, state_file: &str) {
    let path = std::path::Path::new(state_file);
    if path.is_absolute() || state_file.contains("..") || state_file.contains('\0') {
        crate::meprintln!("[!] Invalid state file path: {}", state_file);
        return;
    }
    // Validate the filename contains no path separators (must be local file only)
    if state_file.contains('/') || state_file.contains('\\') {
        crate::meprintln!(
            "[!] Invalid state file path (no directories allowed): {}",
            state_file
        );
        return;
    }
    let ip_str = ip.to_string();
    let data = format!("checked: {}\n", ip_str);
    match OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_file)
        .await
    {
        Ok(mut file) => {
            if let Err(e) = file.write_all(data.as_bytes()).await {
                eprintln!("[!] Write failed: {}", e);
            } else {
                // Keep the in-memory checked-set cache consistent with the
                // append so a later `is_ip_checked` for the same file/IP agrees
                // with disk without re-reading.
                let cache = CHECKED_IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(set) = cache.get(state_file) {
                    set.lock().unwrap_or_else(|e| e.into_inner()).insert(ip_str);
                }
            }
        }
        Err(e) => {
            eprintln!("[!] Could not open state file '{}': {}", state_file, e);
        }
    }
}

/// Check if a target string is a CIDR subnet (e.g. "192.168.8.0/21").
/// Any valid CIDR notation (including 0.0.0.0/0) is treated as a subnet target.
pub fn is_subnet_target(target: &str) -> bool {
    if !target.contains('/') {
        return false;
    }
    target.parse::<ipnetwork::IpNetwork>().is_ok()
}

/// Parse a CIDR string into an IpNetwork for lazy iteration.
/// Does NOT allocate a Vec — callers iterate with `network.iter()`.
/// This handles ANY subnet size (/0 through /32) without OOM risk.
pub fn parse_subnet(target: &str) -> Result<ipnetwork::IpNetwork, anyhow::Error> {
    let network: ipnetwork::IpNetwork = target
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid CIDR '{}': {}", target, e))?;
    Ok(network)
}

/// Get the number of host IPs in a network (for display purposes).
pub fn subnet_host_count(net: &ipnetwork::IpNetwork) -> u128 {
    match net.size() {
        ipnetwork::NetworkSize::V4(n) => n as u128,
        ipnetwork::NetworkSize::V6(n) => n,
    }
}

// ============================================================
// UNIFIED MASS SCAN ENGINE
// ============================================================

/// Check if a target triggers mass scan mode.
/// Recognizes: "random", "0.0.0.0/0", bare "0.0.0.0", CIDR subnets, and file
/// paths. Bare "0.0.0.0" is an operator alias for the full-internet sweep
/// (2026-06-09, reversing the earlier M45 single-host rule); the scheduler
/// still gates the actual sweep behind an advisory + confirmation.
pub fn is_mass_scan_target(target: &str) -> bool {
    let lower = target.trim().to_ascii_lowercase();
    target == "random"
        || target == "0.0.0.0/0"
        || target == "0.0.0.0"
        || lower == "seq"
        || lower == "sequential"
        || lower.starts_with("seq:")
        || lower.starts_with("sequential:")
        || is_subnet_target(target)
        || std::path::Path::new(target).is_file()
}

// MassScanConfig and run_mass_scan removed in v0.5.1 — universal mass-scan
// fan-out is now handled by `crate::scheduler::run` for every module.
// See docs/Legacy.md for migration history.

// ============================================================
// GENERIC BRUTEFORCE ENGINE
// ============================================================

/// Result of a single login attempt.
#[derive(Debug)]
pub enum LoginResult {
    /// Authentication succeeded.
    Success,
    /// Authentication was explicitly rejected. Do not retry.
    AuthFailed,
    /// Connection/protocol error occurred.
    Error { message: String, retryable: bool },
}

/// Credential combination strategy.
#[derive(Clone, Copy, Debug)]
pub enum ComboMode {
    /// Pair user\[i\] with pass\[i\], cycling the shorter list.
    Linear,
    /// Full cross product: every user × every password.
    Combo,
    /// Password spray: for each password, try all users (avoids account lockout).
    Spray,
}

/// Hard cap on materialized combos. Beyond this, callers should route through
/// `run_bruteforce_streaming` so we don't OOM on a 10⁷×10⁵ wordlist combo.
const MAX_COMBOS: usize = 10_000_000;

/// Number of 10-consecutive-error lockout pauses tolerated (with no success)
/// before the engine gives up on a host instead of pausing-and-grinding forever.
const MAX_LOCKOUT_PAUSES: u64 = 3;

/// When to stop a host's bruteforce on a successful login. Controlled by
/// `setg cred_stop_mode` (host | user | all); defaults from `stop_on_success`.
#[derive(Clone, Copy, PartialEq)]
enum StopMode {
    /// Stop the whole host after the first valid credential (hydra `-f` / the
    /// historical default).
    Host,
    /// Stop trying a username once ITS password is found, but keep going for
    /// other usernames (medusa default).
    User,
    /// Never stop on success — find every valid credential (hydra default).
    All,
}

/// Resolve the stop mode from `setg cred_stop_mode`, falling back to the config's
/// `stop_on_success` (true => Host, false => All) when unset/unknown.
fn resolve_stop_mode(default_stop_on_success: bool) -> StopMode {
    let fallback = if default_stop_on_success {
        StopMode::Host
    } else {
        StopMode::All
    };
    match crate::tenant::resolve()
        .global_options()
        .try_get("cred_stop_mode")
    {
        Some(v) => match v.trim().to_lowercase().as_str() {
            "host" | "first" => StopMode::Host,
            "user" | "peruser" | "per_user" => StopMode::User,
            "all" | "findall" | "find_all" | "none" => StopMode::All,
            other => {
                tracing::debug!("unknown cred_stop_mode '{other}'; using default");
                fallback
            }
        },
        None => fallback,
    }
}

/// Generate credential pairs with full combo mode control.
/// - Linear: pairs user\[i\] with pass\[i\], cycling the shorter list.
/// - Combo: full cross product (user × pass).
/// - Spray: for each password, try all users (lockout-safe ordering).
///
/// Output is hard-capped at `MAX_COMBOS` entries; if the requested combo count
/// exceeds the cap, a warning is printed and the remainder is dropped.
pub fn generate_combos_mode(
    usernames: &[String],
    passwords: &[String],
    mode: ComboMode,
) -> Vec<(String, String)> {
    if usernames.is_empty() || passwords.is_empty() {
        return Vec::new();
    }
    let requested = match mode {
        ComboMode::Combo | ComboMode::Spray => usernames.len().saturating_mul(passwords.len()),
        ComboMode::Linear => std::cmp::max(usernames.len(), passwords.len()),
    };
    let cap = requested.min(MAX_COMBOS);
    if requested > MAX_COMBOS {
        crate::meprintln!(
            "{}",
            format!(
                "[!] Combo cap reached: requested {} pairs, truncated to {}. Use streaming mode for large wordlists.",
                requested, MAX_COMBOS
            ).yellow()
        );
    }
    let mut combos = Vec::with_capacity(cap);
    match mode {
        ComboMode::Combo => {
            'outer: for u in usernames {
                for p in passwords {
                    if combos.len() >= cap {
                        break 'outer;
                    }
                    combos.push((u.clone(), p.clone()));
                }
            }
        }
        ComboMode::Spray => {
            'outer: for p in passwords {
                for u in usernames {
                    if combos.len() >= cap {
                        break 'outer;
                    }
                    combos.push((u.clone(), p.clone()));
                }
            }
        }
        ComboMode::Linear => {
            for i in 0..cap {
                let u = &usernames[i % usernames.len()];
                let p = &passwords[i % passwords.len()];
                combos.push((u.clone(), p.clone()));
            }
        }
    }
    combos
}

/// Load user:pass credential pairs from a file (one pair per line, colon-separated).
/// Uses streaming for large files to avoid OOM with huge credential lists.
pub fn load_credential_file(path: &str) -> Result<Vec<(String, String)>> {
    let mut combos = Vec::new();
    if crate::utils::wordlist::should_stream(path) {
        // The "streaming" branch still accumulates every parsed pair into a
        // single in-memory Vec, so a multi-GB credential file would OOM the
        // process. Enforce a hard entry cap: once we hit MAX_COMBOS, stop
        // accumulating and warn, mirroring generate_combos_mode's behaviour.
        let mut capped = false;
        crate::utils::load_lines_batched(
            path,
            crate::utils::wordlist::DEFAULT_BATCH_SIZE,
            |batch| {
                if capped {
                    return;
                }
                for line in batch {
                    if combos.len() >= MAX_COMBOS {
                        capped = true;
                        break;
                    }
                    if let Some((user, pass)) = line.split_once(':') {
                        combos.push((user.to_string(), pass.to_string()));
                    }
                }
            },
        )?;
        if capped {
            crate::meprintln!(
                "{}",
                format!(
                    "[!] Credential file cap reached: truncated to {} pairs. Split the file or use a smaller list.",
                    MAX_COMBOS
                )
                .yellow()
            );
        }
    } else {
        let lines = crate::utils::load_lines(path)?;
        for line in lines {
            if let Some((user, pass)) = line.split_once(':') {
                combos.push((user.to_string(), pass.to_string()));
            }
        }
    }
    Ok(combos)
}

/// Generate brute-force candidate passwords from a hydra `-x`-style mask spec
/// `MIN:MAX:CHARSET`. CHARSET placeholders mirror hydra: `a` → a-z, `A` → A-Z,
/// `1` → 0-9; any other character is taken literally (and added to the set).
/// Every string of length `MIN..=MAX` over the (deduplicated) charset is
/// enumerated with an odometer counter. Output is hard-capped at `MAX_COMBOS`
/// with a warning so a wide mask can't OOM the process.
///
/// Examples: `1:4:a1` = 1–4 chars of [a-z0-9]; `6:8:A1!@#` = 6–8 chars of
/// [A-Z0-9] plus the literals `!`, `@`, `#`.
pub fn generate_mask_passwords(spec: &str) -> Result<Vec<String>> {
    let mut it = spec.splitn(3, ':');
    let (min_s, max_s, charset_s) = match (it.next(), it.next(), it.next()) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => anyhow::bail!("bruteforce_mask must be MIN:MAX:CHARSET (e.g. 1:4:a1); got '{spec}'"),
    };
    let min: usize = min_s
        .trim()
        .parse()
        .with_context(|| format!("mask MIN '{min_s}' is not a number"))?;
    let max: usize = max_s
        .trim()
        .parse()
        .with_context(|| format!("mask MAX '{max_s}' is not a number"))?;
    if min == 0 || max == 0 {
        anyhow::bail!("mask MIN/MAX must be >= 1 (got {min}:{max})");
    }
    if min > max {
        anyhow::bail!("mask MIN ({min}) is greater than MAX ({max})");
    }
    if max > 32 {
        anyhow::bail!("mask MAX ({max}) too large (>32) — refusing to enumerate");
    }

    // Expand the charset placeholders into concrete characters, deduplicating
    // while preserving the operator's ordering.
    let mut charset: Vec<char> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for c in charset_s.chars() {
        match c {
            'a' => {
                for ch in b'a'..=b'z' {
                    let ch = ch as char;
                    if seen.insert(ch) {
                        charset.push(ch);
                    }
                }
            }
            'A' => {
                for ch in b'A'..=b'Z' {
                    let ch = ch as char;
                    if seen.insert(ch) {
                        charset.push(ch);
                    }
                }
            }
            '1' => {
                for ch in b'0'..=b'9' {
                    let ch = ch as char;
                    if seen.insert(ch) {
                        charset.push(ch);
                    }
                }
            }
            other => {
                if seen.insert(other) {
                    charset.push(other);
                }
            }
        }
    }
    if charset.is_empty() {
        anyhow::bail!("mask CHARSET '{charset_s}' expanded to nothing");
    }

    let mut out: Vec<String> = Vec::new();
    let mut capped = false;
    'lengths: for len in min..=max {
        // Odometer over `len` positions, each indexing into `charset`. Start at
        // all-zero and increment the least-significant position with carry.
        let mut idx = vec![0usize; len];
        loop {
            if out.len() >= MAX_COMBOS {
                capped = true;
                break 'lengths;
            }
            out.push(idx.iter().map(|&i| charset[i]).collect());
            // Increment the odometer; `carry` stays true while a position wraps.
            let mut carry = true;
            let mut pos = len;
            while carry && pos > 0 {
                pos -= 1;
                idx[pos] += 1;
                if idx[pos] == charset.len() {
                    idx[pos] = 0;
                } else {
                    carry = false;
                }
            }
            // A carry that survives past position 0 means this length is done.
            if carry {
                break;
            }
        }
    }
    if capped {
        crate::meprintln!(
            "{}",
            format!(
                "[!] Mask cap reached: truncated to {} candidates. Narrow the charset or length range.",
                MAX_COMBOS
            )
            .yellow()
        );
    }
    Ok(out)
}

/// Whether streaming-bruteforce batch resume is enabled (`setg bruteforce_resume y`).
fn bruteforce_resume_enabled() -> bool {
    match crate::tenant::resolve()
        .global_options()
        .try_get("bruteforce_resume")
    {
        Some(v) => matches!(
            v.trim().to_lowercase().as_str(),
            "y" | "yes" | "true" | "1" | "on"
        ),
        None => false,
    }
}

/// Stable per-run resume key: changing the target, port, wordlist file, its
/// size, or the combo mode starts a fresh run rather than resuming a stale one.
fn bruteforce_resume_key(target: &str, port: u16, pass_path: &str, mode: ComboMode) -> String {
    let size = crate::utils::file_size(pass_path);
    let fname = match std::path::Path::new(pass_path)
        .file_name()
        .and_then(|s| s.to_str())
    {
        Some(f) => f,
        None => pass_path,
    };
    format!("bf_{target}_{port}_{fname}_{size}_{mode:?}")
}

/// Parse combo mode from user input string.
///
/// Accepts both vocabularies in use across the codebase: the standalone
/// bruteforce modules' `linear/combo/spray` and `creds_helper`'s
/// `cartesian/paired`. `cartesian` is a synonym for `combo` (full cross-product)
/// and `paired` for `linear` (user[i] with pass[i]). Previously only
/// combo/cross/spray were recognized, so `creds_helper`'s default `cartesian`
/// silently fell through to `Linear` — a 5×1000 run did 1000 attempts instead
/// of 5000 across ~15 harness modules.
pub fn parse_combo_mode(input: &str) -> ComboMode {
    match input.trim().to_lowercase().as_str() {
        "combo" | "cross" | "cartesian" => ComboMode::Combo,
        "spray" | "password_spray" => ComboMode::Spray,
        "linear" | "paired" => ComboMode::Linear,
        _ => ComboMode::Linear,
    }
}

/// Common configuration for the bruteforce engine.
#[derive(Clone)]
pub struct BruteforceConfig {
    pub target: String,
    pub port: u16,
    pub concurrency: usize,
    pub stop_on_success: bool,
    pub verbose: bool,
    pub delay_ms: u64,
    /// Random jitter added to delay_ms (0..jitter_ms) for IDS evasion.
    pub jitter_ms: u64,
    pub max_retries: usize,
    pub service_name: &'static str,
    pub source_module: &'static str,
}

/// Results from a bruteforce run.
pub struct BruteforceResult {
    /// Successful credentials: (display_addr, username, password).
    pub found: Vec<(String, String, String)>,
    /// Errored attempts: (display_addr, username, password, error_message).
    pub errors: Vec<(String, String, String, String)>,
}

impl BruteforceResult {
    /// Print found credentials to console.
    pub fn print_found(&self) {
        if self.found.is_empty() {
            crate::mprintln!("{}", "[-] No credentials found.".yellow());
        } else {
            crate::mprintln!(
                "{}",
                format!("[+] Found {} valid credential(s):", self.found.len())
                    .green()
                    .bold()
            );
            for (host, user, pass) in &self.found {
                crate::mprintln!("  {} {}  {}:{}", "✓".green(), host, user, pass);
            }
        }
    }

    /// Save found credentials to file with restricted permissions (0o600).
    pub fn save_to_file(&self, path: &str) -> Result<()> {
        if self.found.is_empty() {
            return Ok(());
        }
        let file_path = crate::utils::get_filename_in_current_dir(path);
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        match opts.open(&file_path) {
            Ok(mut file) => {
                use std::io::Write;
                for (host, user, pass) in &self.found {
                    if let Err(e) = writeln!(file, "{}:{}:{}", host, user, pass) {
                        eprintln!("[!] Write failed: {}", e);
                    }
                }
                crate::mprintln!("[+] Results saved to '{}'", file_path.display());
            }
            Err(e) => {
                crate::meprintln!("[!] Could not write to '{}': {}", file_path.display(), e);
            }
        }
        Ok(())
    }
}

/// Shared list of successful credentials: (host, username, password).
type BruteforceFoundList = Arc<Mutex<Vec<(String, String, String)>>>;
/// Shared list of errors: (host, username, password, error_message).
type BruteforceErrorList = Arc<Mutex<Vec<(String, String, String, String)>>>;

/// Run the generic bruteforce engine against a single target.
///
/// The `try_login` closure receives `(target, port, username, password)` and
/// returns a `LoginResult`. It captures any protocol-specific state (timeouts,
/// TLS flags, etc.) by move.
///
/// Handles: concurrency limiting, progress reporting, retry with backoff,
/// lockout detection, credential storage, and result collection.
pub async fn run_bruteforce<F, Fut>(
    config: &BruteforceConfig,
    combos: Vec<(String, String)>,
    try_login: F,
) -> Result<BruteforceResult>
where
    F: Fn(String, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    run_bruteforce_with_abort(config, combos, try_login, Arc::new(AtomicBool::new(false))).await
}

/// Like [`run_bruteforce`] but with a caller-supplied `abort` flag so a
/// multi-batch driver (the streaming path) can give up ACROSS batches: when the
/// engine trips `abort` (host blocking/dead, no success), the driver stops
/// feeding it the rest of the wordlist instead of re-pausing every batch.
pub async fn run_bruteforce_with_abort<F, Fut>(
    config: &BruteforceConfig,
    combos: Vec<(String, String)>,
    try_login: F,
    abort: Arc<AtomicBool>,
) -> Result<BruteforceResult>
where
    F: Fn(String, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    // Deduplicate combos preserving order
    let combos = {
        let mut seen = std::collections::HashSet::new();
        let mut deduped = combos;
        deduped.retain(|combo| seen.insert(combo.clone()));
        deduped
    };

    let total = combos.len();
    if total == 0 {
        anyhow::bail!("No credential combinations to test");
    }

    let display_addr = format!("{}:{}", config.target, config.port);
    crate::mprintln!("\n[*] Starting brute-force on {}", display_addr);
    crate::mprintln!("{}", format!("[*] Total attempts: {}", total).cyan());
    crate::mprintln!();

    let stats = Arc::new(BruteforceStats::new());
    stats.set_total(total as u64);
    let found: BruteforceFoundList = Arc::new(Mutex::new(Vec::new()));
    let errors: BruteforceErrorList = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let paused = Arc::new(AtomicBool::new(false));
    // Medusa-style "give up on this host": `abort` (caller-supplied) is set when
    // repeated lockout pauses make no progress. Unlike `stop` (gated on
    // stop_on_success), `abort` always halts the run so a dead/blocking host
    // can't grind the whole wordlist — and the streaming driver reuses the same
    // flag across batches.
    let lockout_pauses = Arc::new(AtomicU64::new(0));
    // Stop granularity (host / per-user / find-all). `found_users` backs per-user
    // mode: once a username's password is found, further attempts for that user
    // are skipped while other users keep going.
    let stop_mode = resolve_stop_mode(config.stop_on_success);
    let found_users: Arc<Mutex<std::collections::HashSet<String>>> =
        Arc::new(Mutex::new(std::collections::HashSet::new()));
    let semaphore = Arc::new(Semaphore::new(
        config.concurrency.clamp(1, Semaphore::MAX_PERMITS),
    ));

    // Progress reporter
    let stats_p = stats.clone();
    let stop_p = stop.clone();
    let progress_handle = tokio::spawn(async move {
        loop {
            if stop_p.load(Ordering::Relaxed) {
                break;
            }
            stats_p.print_progress();
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let mut tasks = FuturesUnordered::new();

    for (user, pass) in combos {
        if abort.load(Ordering::Relaxed) {
            break;
        }
        if stop_mode == StopMode::Host && stop.load(Ordering::Relaxed) {
            break;
        }

        // Acquire the permit BEFORE tokio::spawn so the spawn rate is gated by
        // concurrency, not just runtime parallelism. Otherwise a 100M-combo
        // wordlist would materialize 100M task structs immediately.
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("bruteforce semaphore closed, stopping: {e}");
                break;
            }
        };

        let target = config.target.clone();
        let port = config.port;
        let display = display_addr.clone();
        let service = config.service_name;
        let source = config.source_module;
        let found_c = found.clone();
        let errors_c = errors.clone();
        let stop_c = stop.clone();
        let paused_c = paused.clone();
        let abort_c = abort.clone();
        let lockout_pauses_c = lockout_pauses.clone();
        let stats_c = stats.clone();
        let try_login_c = try_login.clone();
        let verbose = config.verbose;
        let found_users_c = found_users.clone();
        let max_retries = config.max_retries;
        let delay_ms = config.delay_ms;
        let jitter_ms = config.jitter_ms;

        // Re-establish the parent OUTPUT_BUFFER inside the worker: tokio::spawn
        // does NOT inherit task-locals, so without this a bruteforce running as a
        // background job (or under an API request) would leak per-attempt output
        // to the real stdout / process-global spool instead of the captured
        // per-job buffer.
        let __task_buf = crate::output::OUTPUT_BUFFER.try_with(|b| b.clone()).ok();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let __body = async move {
            if abort_c.load(Ordering::Relaxed) { return; }
            if stop_mode == StopMode::Host && stop_c.load(Ordering::Relaxed) { return; }
            // Per-user mode: skip a username once its password has been found.
            if stop_mode == StopMode::User && found_users_c.lock().await.contains(&user) { return; }

            // Respect global rate-limit pause
            while paused_c.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }

            let mut retries = 0usize;
            loop {
                let result = try_login_c(target.clone(), port, user.clone(), pass.clone()).await;

                match result {
                    LoginResult::Success => {
                        crate::mprintln!("\r{}", format!("[+] {} -> {}:{}", display, user, pass).green().bold());
                        if crate::cred_store::store_credential(crate::cred_store::NewCred {
                            host: &target, port, service, username: &user, secret: &pass,
                            cred_type: crate::cred_store::CredType::Password,
                            source_module: source,
                        }).await.is_none() {
                            eprintln!("[!] Failed to store credential for {}:{}@{}", user, pass, target);
                        }
                        found_c.lock().await.push((display.clone(), user.clone(), pass.clone()));
                        stats_c.record_success();
                        match stop_mode {
                            // Stop the whole host on the first valid credential.
                            StopMode::Host => stop_c.store(true, Ordering::Relaxed),
                            // Remember this user so other workers skip it, but keep
                            // testing the remaining usernames.
                            StopMode::User => {
                                found_users_c.lock().await.insert(user.clone());
                            }
                            // Find-all: keep going.
                            StopMode::All => {}
                        }
                        break;
                    }
                    LoginResult::AuthFailed => {
                        stats_c.record_failure();
                        if verbose {
                            crate::mprintln!("\r{}", format!("[-] {} -> {}:{}", display, user, pass).dimmed());
                        }
                        break;
                    }
                    LoginResult::Error { message, retryable } => {
                        if retryable && retries < max_retries {
                            retries += 1;
                            stats_c.record_retry();
                            if verbose {
                                crate::mprintln!("\r{}", format!(
                                    "[!] {} -> {}:{} retry {}/{} - {}",
                                    display, user, pass, retries, max_retries, message
                                ).yellow());
                            }
                            tokio::time::sleep(backoff_delay(500, (retries - 1) as u32, 8)).await;
                            continue;
                        }
                        stats_c.record_error(message.clone()).await;
                        if stats_c.is_lockout_likely(10) && !paused_c.swap(true, Ordering::AcqRel) {
                            let pauses = lockout_pauses_c.fetch_add(1, Ordering::Relaxed) + 1;
                            // Give up (medusa-style) once repeated pauses make no
                            // progress: a dead host / wrong protocol / hard block
                            // shouldn't pause-and-grind the whole wordlist forever.
                            if pauses >= MAX_LOCKOUT_PAUSES && found_c.lock().await.is_empty() {
                                crate::meprintln!(
                                    "\n{}",
                                    format!(
                                        "[!] Giving up on {} — {} lockout pauses, no success (host blocking/down?)",
                                        display, pauses
                                    ).red().bold()
                                );
                                abort_c.store(true, Ordering::Relaxed);
                                paused_c.store(false, Ordering::Release);
                                break;
                            }
                            crate::meprintln!(
                                "\n{}",
                                format!(
                                    "[!] WARNING: 10+ consecutive errors — possible rate limiting. Pausing 30s... (pause {}/{})",
                                    pauses, MAX_LOCKOUT_PAUSES
                                ).red().bold()
                            );
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            stats_c.consecutive_errors.store(0, Ordering::Relaxed);
                            paused_c.store(false, Ordering::Release);
                        }
                        errors_c.lock().await.push((display.clone(), user.clone(), pass.clone(), message.clone()));
                        if verbose {
                            crate::mprintln!("\r{}", format!("[?] {} -> {}:{} error: {}", display, user, pass, message).yellow());
                        }
                        break;
                    }
                }
            }

            if delay_ms > 0 || jitter_ms > 0 {
                let jitter = if jitter_ms > 0 {
                    rand::rng().random_range(0..=jitter_ms)
                } else { 0 };
                tokio::time::sleep(Duration::from_millis(delay_ms + jitter)).await;
            }
            };
            match __task_buf {
                Some(b) => crate::output::OUTPUT_BUFFER.scope(b, __body).await,
                None => __body.await,
            }
        }));
    }

    // Wait for remaining tasks
    while let Some(res) = tasks.next().await {
        if let Err(e) = res {
            crate::meprintln!("[!] Task join error: {}", e);
        }
    }

    stop.store(true, Ordering::Relaxed);
    if let Err(e) = progress_handle.await {
        eprintln!("[!] Task join failed: {}", e);
    }
    stats.print_final().await;

    let found_creds = found.lock().await.clone();
    let error_list = errors.lock().await.clone();

    Ok(BruteforceResult {
        found: found_creds,
        errors: error_list,
    })
}

/// Run bruteforce with streaming wordlist support.
/// If the password wordlist file exceeds `STREAMING_THRESHOLD`, combos are
/// generated and processed in batches rather than materializing the full cross
/// product in memory (and without tripping the 100 MB `load_lines` hard cap).
/// For normal-sized wordlists, falls back to the standard `run_bruteforce`.
pub async fn run_bruteforce_streaming<F, Fut>(
    config: &BruteforceConfig,
    usernames: Vec<String>,
    password_file: Option<&str>,
    passwords: Vec<String>,
    mode: ComboMode,
    extra_combos: Vec<(String, String)>,
    try_login: F,
) -> Result<BruteforceResult>
where
    F: Fn(String, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    let needs_streaming = password_file
        .map(|p| crate::utils::file_size(p) > crate::utils::STREAMING_THRESHOLD)
        .unwrap_or(false);

    if !needs_streaming {
        let mut combos = generate_combos_mode(&usernames, &passwords, mode);
        combos.extend(extra_combos);
        return run_bruteforce(config, combos, try_login).await;
    }

    let pass_path = match password_file {
        Some(p) => p,
        None => {
            return run_bruteforce(
                config,
                generate_combos_mode(&usernames, &passwords, mode),
                try_login,
            )
            .await;
        }
    };
    crate::mprintln!(
        "{}",
        format!(
            "[*] Large wordlist detected ({:.0} MB), using streaming mode",
            crate::utils::file_size(pass_path) as f64 / (1024.0 * 1024.0)
        )
        .cyan()
    );

    let mut aggregate = BruteforceResult {
        found: Vec::new(),
        errors: Vec::new(),
    };

    const BATCH_SIZE: usize = 500_000;
    let config_ref = config;
    let mode_val = mode;
    let try_login_ref = &try_login;

    // Stream batches through a channel instead of collecting all into memory
    let (batch_tx, mut batch_rx) = tokio::sync::mpsc::channel::<Vec<String>>(2);

    let pass_path_owned = pass_path.to_string();
    let reader_handle = tokio::task::spawn_blocking(move || {
        // `_until`: stop reading the moment the receiver is gone. With the old
        // `load_lines_batched` an early return from the loop below (e.g. stop on
        // first success) dropped the receiver but the reader kept scanning the
        // whole multi-GB file, firing a failed `blocking_send` per batch.
        crate::utils::load_lines_batched_until(&pass_path_owned, BATCH_SIZE, |batch| match batch_tx
            .blocking_send(batch)
        {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!("Batch send failed (receiver dropped?): {}", e);
                false
            }
        })
    });

    // Shared across batches so a host the engine gives up on (medusa-style) is
    // not re-attempted batch after batch — the give-up propagates the whole run.
    let abort = Arc::new(AtomicBool::new(false));
    // Honour the stop mode for the cross-batch early-out: only Host mode stops
    // streaming after the first success; user/all modes keep streaming.
    let stop_after_first = resolve_stop_mode(config_ref.stop_on_success) == StopMode::Host;

    // Optional batch-level resume (`setg bruteforce_resume y`): skip the batches
    // a prior interrupted run already completed. The reader still streams every
    // batch in order (the file is read sequentially); we just don't re-attempt
    // batches at or below the recorded high-water index.
    let resume_key = if bruteforce_resume_enabled() {
        Some(bruteforce_resume_key(
            config_ref.target.as_str(),
            config_ref.port,
            pass_path,
            mode_val,
        ))
    } else {
        None
    };
    let resume_from = match &resume_key {
        Some(k) => crate::checkpoint::read_bruteforce_marker(k).await,
        None => 0,
    };
    if resume_from > 0 {
        crate::mprintln!(
            "{}",
            format!(
                "[*] Resuming streamed bruteforce of {} from batch {} (setg bruteforce_resume)",
                config_ref.target,
                resume_from + 1
            )
            .cyan()
        );
    }

    let mut batch_idx = 0usize;
    while let Some(pass_batch) = batch_rx.recv().await {
        batch_idx += 1;
        if batch_idx <= resume_from {
            // Already attempted in a prior run — skip without re-trying.
            continue;
        }
        crate::mprintln!(
            "{}",
            format!(
                "[*] Processing batch {} ({} passwords)",
                batch_idx,
                pass_batch.len()
            )
            .cyan()
        );
        let combos = generate_combos_mode(&usernames, &pass_batch, mode_val);
        let result =
            run_bruteforce_with_abort(config_ref, combos, try_login_ref.clone(), abort.clone())
                .await?;
        aggregate.found.extend(result.found);
        aggregate.errors.extend(result.errors);
        if abort.load(Ordering::Relaxed) {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] Stopping streamed bruteforce of {} — host gave up (no progress)",
                    config_ref.target
                )
                .yellow()
            );
            break;
        }
        // Batch fully attempted — record it so an interrupted run resumes here.
        if let Some(k) = &resume_key {
            crate::checkpoint::write_bruteforce_marker(k, batch_idx).await;
        }
        if stop_after_first && !aggregate.found.is_empty() {
            // Host is done — drop the marker so a later run starts fresh.
            if let Some(k) = &resume_key {
                crate::checkpoint::clear_bruteforce_marker(k).await;
            }
            return Ok(aggregate);
        }
    }

    // The reader task is a `spawn_blocking` worker parked inside
    // `blocking_send` on a BOUNDED channel (capacity 2). `break` above leaves
    // `batch_rx` alive, so that send never fails and the reader never
    // completes — and the `await` below then hangs forever on the
    // "host gave up" path, past the point where the operator has already been
    // told the run stopped. Dropping the receiver is the documented handshake
    // `load_lines_batched_until` uses to notice the consumer is gone, so the
    // send returns `Err`, the reader unwinds, and this await terminates.
    // (The `return Ok(aggregate)` path above is unaffected: it dropped the
    // receiver on return, which is why only the abort path deadlocked.)
    drop(batch_rx);
    reader_handle
        .await
        .context("batch reader task panicked")??;

    if !extra_combos.is_empty() && !abort.load(Ordering::Relaxed) {
        crate::mprintln!(
            "{}",
            format!(
                "[*] Processing {} extra combos from credential file",
                extra_combos.len()
            )
            .cyan()
        );
        let result = run_bruteforce_with_abort(
            config_ref,
            extra_combos,
            try_login_ref.clone(),
            abort.clone(),
        )
        .await?;
        aggregate.found.extend(result.found);
        aggregate.errors.extend(result.errors);
    }

    // Clean completion (not aborted): the wordlist is exhausted, so drop the
    // resume marker — a fresh run should start from the top.
    if !abort.load(Ordering::Relaxed)
        && let Some(k) = &resume_key
    {
        crate::checkpoint::clear_bruteforce_marker(k).await;
    }

    Ok(aggregate)
}

// ============================================================
// GENERIC SUBNET BRUTEFORCE ENGINE
// ============================================================

/// Configuration for subnet-mode bruteforce scanning.
#[derive(Clone)]
pub struct SubnetScanConfig {
    pub concurrency: usize,
    pub verbose: bool,
    pub output_file: String,
    pub service_name: &'static str,
    /// Random jitter added to delay between attempts (0..jitter_ms).
    pub jitter_ms: u64,
    pub source_module: &'static str,
    /// Skip the TCP port pre-check before attempting credentials.
    /// Set to `true` for UDP-based protocols (SNMP, L2TP) where a TCP
    /// connect would always fail.
    pub skip_tcp_check: bool,
    /// Optional CWD-relative checkpoint file (no path separators allowed).
    /// When set, IPs already marked in the file are skipped, and successfully
    /// processed IPs are appended on completion. Enables resume across runs.
    pub state_file: Option<String>,
}

/// Run bruteforce against all IPs in a CIDR subnet.
///
/// For each IP: optionally checks TCP connectivity (skipped when
/// `config.skip_tcp_check` is true for UDP protocols), then iterates all
/// credential pairs using the `try_login` closure. Stops per-host on first
/// success or fatal error.
pub async fn run_subnet_bruteforce<F, Fut>(
    target: &str,
    port: u16,
    usernames: Vec<String>,
    passwords: Vec<String>,
    config: &SubnetScanConfig,
    try_login: F,
) -> Result<Vec<(String, String, String)>>
where
    F: Fn(IpAddr, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    let network = parse_subnet(target)?;
    let count = subnet_host_count(&network);
    if count > 1_000_000 {
        crate::mprintln!(
            "{}",
            format!(
                "[!] Large subnet: {} ({} hosts) — this will take a while. Ctrl+C to stop.",
                target, count
            )
            .yellow()
            .bold()
        );
    }
    crate::mprintln!(
        "{}",
        format!("[*] Subnet {} — {} hosts to scan", target, count).cyan()
    );

    let semaphore = Arc::new(Semaphore::new(
        config.concurrency.clamp(1, Semaphore::MAX_PERMITS),
    ));
    let stats_checked = Arc::new(AtomicUsize::new(0));
    let stats_found = Arc::new(AtomicUsize::new(0));
    // Collect discovered (host, user, pass) hits so the caller can surface them
    // as Findings instead of them being silently dropped (only printed/stored).
    let found_hits: BruteforceFoundList = Arc::new(Mutex::new(Vec::new()));
    let creds_pkg = Arc::new((usernames, passwords));
    let total = count;
    let service: &'static str = config.service_name;
    let source: &'static str = config.source_module;

    // Progress reporter
    let s_checked = stats_checked.clone();
    let s_found = stats_found.clone();
    let progress_stop = Arc::new(AtomicBool::new(false));
    let stop_flag = progress_stop.clone();
    let progress_handle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            crate::mprintln!(
                "[*] Status: {}/{} IPs scanned, {} valid credentials found",
                s_checked.load(Ordering::Relaxed),
                total,
                s_found.load(Ordering::Relaxed).to_string().green().bold()
            );
        }
    });

    // Bounded channel for serialized file writes
    let (tx, mut rx) = mpsc::channel::<String>(1024);
    let out = config.output_file.clone();
    let writer_handle = tokio::spawn(async move {
        // This file receives plaintext credentials ("ip:port:user:pass"), so it
        // must NOT be world-readable. Without an explicit mode the file is
        // created 0644 (& ~umask), which leaks every harvested credential to
        // any local user. Every other credential sink in the codebase
        // (cred_store, loot, export) sets 0600 — this was the odd one out.
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        opts.mode(0o600);
        let file = opts.open(&out).await;
        match file {
            Ok(mut f) => {
                while let Some(line) = rx.recv().await {
                    if let Err(e) = f.write_all(line.as_bytes()).await {
                        eprintln!("[!] Write failed: {}", e);
                    }
                }
            }
            Err(e) => {
                crate::meprintln!("[!] Cannot open output file '{}': {}", out, e);
                while rx.recv().await.is_some() {}
            }
        }
    });

    let state_file = config.state_file.clone();
    for ip in network.iter() {
        // Resume support: skip IPs already recorded in the checkpoint file.
        if let Some(ref sf_name) = state_file
            && is_ip_checked(&ip, sf_name).await
        {
            stats_checked.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let permit = semaphore
            .clone()
            .acquire_owned()
            .await
            .context("Semaphore")?;
        let cp = creds_pkg.clone();
        let sc = stats_checked.clone();
        let sf = stats_found.clone();
        let hits_c = found_hits.clone();
        let tx = tx.clone();
        let try_login = try_login.clone();
        let verbose = config.verbose;
        let skip_tcp = config.skip_tcp_check;
        let jitter_ms = config.jitter_ms;
        let state_file_task = state_file.clone();

        // Re-establish the parent OUTPUT_BUFFER inside the worker (tokio::spawn
        // drops task-locals) so per-host output is captured when the subnet
        // bruteforce runs as a background job / API request.
        let __task_buf = crate::output::OUTPUT_BUFFER.try_with(|b| b.clone()).ok();
        tokio::spawn(async move {
            let __body = async move {
                // Quick TCP port check (skipped for UDP protocols).
                // Uses the helper so source-port (`setg src_port`) is honoured.
                if !skip_tcp {
                    let sa = SocketAddr::new(ip, port);
                    if let Err(e) =
                        crate::utils::network::tcp_connect_addr(sa, Duration::from_millis(3000))
                            .await
                    {
                        tracing::trace!("Pre-check TCP connect to {} failed: {}", sa, e);
                        sc.fetch_add(1, Ordering::Relaxed);
                        if let Some(ref sf_name) = state_file_task {
                            mark_ip_checked(&ip, sf_name).await;
                        }
                        drop(permit);
                        return;
                    }
                }

                // Track consecutive transient errors per host. A single
                // connection-refused/timeout/reset on one credential is often
                // transient (momentary packet loss, server hiccup, rate-limit
                // blip) and must NOT abandon every remaining credential for the
                // host. We only give up after a run of consecutive errors —
                // matching the lockout threshold used by `run_bruteforce`.
                const HOST_ERROR_THRESHOLD: u32 = 10;
                let mut consecutive_errors: u32 = 0;

                let (users, passes) = &*cp;
                'outer: for user in users {
                    for pass in passes {
                        if jitter_ms > 0 {
                            let jitter = rand::rng().random_range(0..=jitter_ms);
                            tokio::time::sleep(Duration::from_millis(jitter)).await;
                        }
                        let result = try_login(ip, port, user.clone(), pass.clone()).await;
                        match result {
                            LoginResult::Success => {
                                let msg = format!("{}:{}:{}:{}", ip, port, user, pass);
                                crate::mprintln!(
                                    "\r{}",
                                    format!("[+] FOUND: {}", msg).green().bold()
                                );
                                if crate::cred_store::store_credential(crate::cred_store::NewCred {
                                    host: &ip.to_string(),
                                    port,
                                    service,
                                    username: user,
                                    secret: pass,
                                    cred_type: crate::cred_store::CredType::Password,
                                    source_module: source,
                                })
                                .await
                                .is_none()
                                {
                                    eprintln!("[!] Failed to store credential for {}:{}", user, ip);
                                }
                                if let Err(e) = tx.send(format!("{}\n", msg)).await {
                                    eprintln!("[!] Channel send failed: {}", e);
                                }
                                hits_c.lock().await.push((
                                    ip.to_string(),
                                    user.clone(),
                                    pass.clone(),
                                ));
                                sf.fetch_add(1, Ordering::Relaxed);
                                break 'outer;
                            }
                            LoginResult::AuthFailed => {
                                // A definitive auth response means the host is
                                // reachable and responsive — clear the transient
                                // error streak.
                                consecutive_errors = 0;
                                if verbose {
                                    crate::mprintln!(
                                        "\r{}",
                                        format!("[-] {}:{} -> {}:{}", ip, port, user, pass)
                                            .dimmed()
                                    );
                                }
                            }
                            LoginResult::Error { message, .. } => {
                                // Don't abandon the host on a single transient
                                // error. Count consecutive errors and only give up
                                // once we've seen a sustained run of them (the host
                                // is genuinely unreachable / down), matching how
                                // `run_bruteforce` treats consecutive errors.
                                consecutive_errors = consecutive_errors.saturating_add(1);
                                if verbose {
                                    crate::mprintln!(
                                        "\r{}",
                                        format!(
                                            "[?] {}:{} -> {}:{} error: {}",
                                            ip, port, user, pass, message
                                        )
                                        .yellow()
                                    );
                                }
                                if consecutive_errors >= HOST_ERROR_THRESHOLD {
                                    if verbose {
                                        crate::mprintln!(
                                        "\r{}",
                                        format!(
                                            "[!] {}:{} -> {} consecutive errors, abandoning host",
                                            ip, port, consecutive_errors
                                        )
                                        .yellow()
                                    );
                                    }
                                    break 'outer; // host genuinely unreachable, skip
                                }
                            }
                        }
                    }
                }
                sc.fetch_add(1, Ordering::Relaxed);
                if let Some(ref sf_name) = state_file_task {
                    mark_ip_checked(&ip, sf_name).await;
                }
                drop(permit);
            };
            match __task_buf {
                Some(b) => crate::output::OUTPUT_BUFFER.scope(b, __body).await,
                None => __body.await,
            }
        });
    }

    // Drain barrier: wait until all in-flight tasks release their permits.
    // Use the same `.max(1)` as the Semaphore creation to stay consistent,
    // and cap to u32::MAX to avoid truncation on exotic configs.
    let drain_permits = (config.concurrency.max(1)).min(u32::MAX as usize) as u32;
    let drain = semaphore
        .acquire_many(drain_permits)
        .await
        .context("Semaphore closed")?;
    drop(drain);

    // Shut down writer task
    drop(tx);
    if let Err(e) = writer_handle.await {
        eprintln!("[!] Task join failed: {}", e);
    }

    progress_stop.store(true, Ordering::Relaxed);
    progress_handle.abort();
    crate::mprintln!(
        "\n{}",
        format!(
            "[*] Subnet scan complete. {} hosts scanned, {} credentials found.",
            stats_checked.load(Ordering::Relaxed),
            stats_found.load(Ordering::Relaxed)
        )
        .cyan()
        .bold()
    );
    let hits = found_hits.lock().await.clone();
    Ok(hits)
}
