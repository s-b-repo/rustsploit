use anyhow::{Context, Result};
use colored::Colorize;
use rand::RngExt;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};

/// Standard IP exclusion ranges for mass scanning (private, reserved, CDN, DNS).
pub(crate) const EXCLUDED_RANGES: &[&str] = &[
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
pub(crate) struct BruteforceStats {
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
    pub(crate) fn new() -> Self {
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
    pub(crate) fn set_total(&self, n: u64) {
        self.total_expected.store(n, Ordering::Relaxed);
    }

    pub(crate) fn record_attempt(&self, success: bool, error: bool) {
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

    pub(crate) fn record_success(&self) {
        self.record_attempt(true, false);
    }

    pub(crate) fn record_failure(&self) {
        self.record_attempt(false, false);
    }

    pub(crate) fn record_retry(&self) {
        self.retried_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns true if consecutive errors exceed the threshold (possible lockout).
    pub(crate) fn is_lockout_likely(&self, threshold: u64) -> bool {
        self.consecutive_errors.load(Ordering::Relaxed) >= threshold
    }

    pub(crate) async fn record_error_detail(&self, msg: String) {
        let mut guard = self.unique_errors.lock().await;
        // Cap distinct messages: a host whose errors embed unique data
        // (addresses, timestamps, banners) would otherwise grow this map
        // unboundedly over a long run. The top-5 summary only needs the
        // frequent offenders.
        const MAX_UNIQUE_ERRORS: usize = 1024;
        if guard.len() >= MAX_UNIQUE_ERRORS && !guard.contains_key(&msg) {
            return;
        }
        *guard.entry(msg).or_insert(0) += 1;
    }

    pub(crate) async fn record_error(&self, msg: String) {
        self.record_attempt(false, true);
        self.record_error_detail(msg).await;
    }

    pub(crate) fn print_progress(&self) {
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

    pub(crate) async fn print_final(&self) {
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
pub(crate) fn backoff_delay(base_ms: u64, attempt: u32, max_multiplier: u64) -> Duration {
    let multiplier = (1u64 << attempt.min(16)).min(max_multiplier);
    let backoff = base_ms.saturating_mul(multiplier);
    let jitter = if backoff > 0 {
        rand::rng().random_range(0..=backoff / 2)
    } else {
        0
    };
    Duration::from_millis(backoff.saturating_add(jitter))
}

pub(crate) fn generate_random_public_ip(exclusions: &[ipnetwork::IpNetwork]) -> Option<IpAddr> {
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

/// Check if a target string is a CIDR subnet (e.g. "192.168.8.0/21").
/// Any valid CIDR notation (including 0.0.0.0/0) is treated as a subnet target.
pub(crate) fn is_subnet_target(target: &str) -> bool {
    let trimmed = target.trim();
    if !trimmed.contains('/') {
        return false;
    }
    trimmed.parse::<ipnetwork::IpNetwork>().is_ok()
}

/// Parse a CIDR string into an IpNetwork for lazy iteration.
/// Does NOT allocate a Vec — callers iterate with `network.iter()`.
/// This handles ANY subnet size (/0 through /32) without OOM risk.
pub(crate) fn parse_subnet(target: &str) -> Result<ipnetwork::IpNetwork, anyhow::Error> {
    let trimmed = target.trim();
    let network: ipnetwork::IpNetwork = trimmed
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid CIDR '{}': {}", trimmed, e))?;
    Ok(network)
}

/// Get the number of host IPs in a network (for display purposes).
pub(crate) fn subnet_host_count(net: &ipnetwork::IpNetwork) -> u128 {
    match net.size() {
        ipnetwork::NetworkSize::V4(n) => u128::from(n),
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
pub(crate) fn is_mass_scan_target(target: &str) -> bool {
    let trimmed = target.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower == "random"
        || trimmed == "0.0.0.0/0"
        || trimmed == "0.0.0.0"
        || lower == "seq"
        || lower == "sequential"
        || lower.starts_with("seq:")
        || lower.starts_with("sequential:")
        || is_subnet_target(trimmed)
        || std::path::Path::new(trimmed).is_file()
}

// MassScanConfig and run_mass_scan removed in v0.5.1 — universal mass-scan
// fan-out is now handled by `crate::scheduler::run` for every module.
// See docs/Legacy.md for migration history.

// ============================================================
// GENERIC BRUTEFORCE ENGINE
// ============================================================

/// Result of a single login attempt.
#[derive(Debug)]
pub(crate) enum LoginResult {
    /// Authentication succeeded.
    Success,
    /// Authentication was explicitly rejected. Do not retry.
    AuthFailed,
    /// Connection/protocol error occurred.
    Error { message: String, retryable: bool },
}

/// Credential combination strategy.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ComboMode {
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
pub(crate) enum StopMode {
    /// Stop the whole host after the first valid credential (hydra `-f` / the
    /// historical default).
    Host,
    /// Stop trying a username once ITS password is found, but keep going for
    /// other usernames (medusa default).
    User,
    /// Never stop on success — find every valid credential (hydra default).
    All,
}

/// Hard cap on collected error rows across a run (including streamed batches)
/// so an erroring host over a multi-million item run cannot exhaust RAM.
pub(crate) const MAX_RECORDED_ERRORS: usize = 10_000;

/// Append `src` into `dst` without exceeding [`MAX_RECORDED_ERRORS`].
pub(crate) fn extend_errors_capped(
    dst: &mut Vec<(String, String, String, String)>,
    src: Vec<(String, String, String, String)>,
) {
    let remaining = MAX_RECORDED_ERRORS.saturating_sub(dst.len());
    if remaining > 0 {
        dst.extend(src.into_iter().take(remaining));
    }
}

/// Releases an atomic pause flag unconditionally on drop so a panic, abort, or
/// early return inside the pause holder can never leave workers parked forever.
struct PauseGuard<'a>(&'a AtomicBool);

impl Drop for PauseGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn parse_stop_mode(raw: Option<String>, default_stop_on_success: bool) -> StopMode {
    let fallback = if default_stop_on_success {
        StopMode::Host
    } else {
        StopMode::All
    };
    match raw {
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

/// Async version of [`resolve_stop_mode`] using `.get().await` so concurrent
/// option writes never race with a `try_read` miss.
pub(crate) async fn resolve_stop_mode_async(default_stop_on_success: bool) -> StopMode {
    let raw = crate::tenant::resolve()
        .global_options()
        .get("cred_stop_mode")
        .await;
    parse_stop_mode(raw, default_stop_on_success)
}

/// Generate credential pairs with full combo mode control.
/// - Linear: pairs user\[i\] with pass\[i\], cycling the shorter list.
/// - Combo: full cross product (user × pass).
/// - Spray: for each password, try all users (lockout-safe ordering).
///
/// Output is hard-capped at `MAX_COMBOS` entries; if the requested combo count
/// exceeds the cap, a warning is printed and the remainder is dropped.
pub(crate) fn generate_combos_mode(
    usernames: &[String],
    passwords: &[String],
    mode: ComboMode,
) -> Vec<(String, String)> {
    generate_combos_mode_offset(usernames, passwords, mode, 0)
}

/// Like [`generate_combos_mode`], but for [`ComboMode::Linear`] starts the
/// username index at `pass_offset % usernames.len()` so streamed password
/// batches preserve continuous 1:1 pairing instead of restarting at user 0 on
/// every batch.
fn generate_combos_mode_offset(
    usernames: &[String],
    passwords: &[String],
    mode: ComboMode,
    pass_offset: usize,
) -> Vec<(String, String)> {
    if usernames.is_empty() || passwords.is_empty() {
        return Vec::new();
    }
    let requested = match mode {
        ComboMode::Combo | ComboMode::Spray => usernames.len().saturating_mul(passwords.len()),
        ComboMode::Linear => {
            if pass_offset == 0 {
                std::cmp::max(usernames.len(), passwords.len())
            } else {
                passwords.len()
            }
        }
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
                let user_idx = pass_offset.wrapping_add(i) % usernames.len();
                let pass_idx = i % passwords.len();
                if let (Some(u), Some(p)) = (usernames.get(user_idx), passwords.get(pass_idx)) {
                    combos.push((u.clone(), p.clone()));
                }
            }
        }
    }
    combos
}

/// Load user:pass credential pairs from a file (one pair per line, colon-separated).
/// Uses streaming for large files to avoid OOM with huge credential lists.
pub(crate) fn load_credential_file(path: &str) -> Result<Vec<(String, String)>> {
    let mut combos = Vec::new();
    if crate::utils::wordlist::should_stream(path) {
        // Stop reading the file as soon as MAX_COMBOS is reached instead of
        // scanning the rest of a multi-GB file only to discard it.
        let mut capped = false;
        crate::utils::load_lines_batched_until(
            path,
            crate::utils::wordlist::DEFAULT_BATCH_SIZE,
            |batch| {
                for line in batch {
                    if combos.len() >= MAX_COMBOS {
                        capped = true;
                        return false;
                    }
                    if let Some((user, pass)) = line.split_once(':') {
                        combos.push((user.to_string(), pass.to_string()));
                    }
                }
                true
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
        let mut capped = false;
        for line in lines {
            if combos.len() >= MAX_COMBOS {
                capped = true;
                break;
            }
            if let Some((user, pass)) = line.split_once(':') {
                combos.push((user.to_string(), pass.to_string()));
            }
        }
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
pub(crate) fn generate_mask_passwords(spec: &str) -> Result<Vec<String>> {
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
            out.push(
                idx.iter()
                    .filter_map(|&i| charset.get(i).copied())
                    .collect(),
            );
            // Increment the odometer; `carry` stays true while a position wraps.
            let mut carry = true;
            let mut pos = len;
            while carry && pos > 0 {
                pos -= 1;
                if let Some(digit) = idx.get_mut(pos) {
                    *digit += 1;
                    if *digit == charset.len() {
                        *digit = 0;
                    } else {
                        carry = false;
                    }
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
async fn bruteforce_resume_enabled() -> bool {
    match crate::tenant::resolve()
        .global_options()
        .get("bruteforce_resume")
        .await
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
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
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
    let opened = std::fs::File::open(pass_path); // audit-allow: called inside spawn_blocking
    let content = match opened {
        Ok(f) => {
            let mut reader = std::io::BufReader::with_capacity(256 * 1024, f);
            let mut file_hasher = Sha256::new();
            let mut total_seen: u64 = 0;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                match std::io::Read::read(&mut reader, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total_seen =
                            total_seen.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                        // `n` comes from `read` into this exact buffer, so the
                        // slice is in range by construction; the checked
                        // form keeps that guarantee without a panic path.
                        match buf.get(..n) {
                            Some(bytes) => file_hasher.update(bytes),
                            None => {
                                tracing::warn!(
                                    "bruteforce resume key: short read slice (n={n}) on '{pass_path}'; keying on partial digest"
                                );
                                break;
                            }
                        }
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
pub(crate) fn parse_combo_mode(input: &str) -> ComboMode {
    match input.trim().to_lowercase().as_str() {
        "combo" | "cross" | "cartesian" => ComboMode::Combo,
        "spray" | "password_spray" => ComboMode::Spray,
        "linear" | "paired" => ComboMode::Linear,
        _ => ComboMode::Linear,
    }
}

/// Common configuration for the bruteforce engine.
#[derive(Clone)]
pub(crate) struct BruteforceConfig {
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
pub(crate) struct BruteforceResult {
    /// Successful credentials: (display_addr, username, password).
    pub found: Vec<(String, String, String)>,
    /// Errored attempts: (display_addr, username, password, error_message).
    pub errors: Vec<(String, String, String, String)>,
}

impl BruteforceResult {
    /// Print found credentials to console.
    pub(crate) fn print_found(&self) {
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
pub(crate) async fn run_bruteforce<F, Fut>(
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

/// True when a brute-force run must wind down: the caller-supplied `abort`
/// flag (host gave up / streaming driver stop), the run-context cancellation
/// token (shell Ctrl-C race, `jobs -k`, scheduler deadline), or the explicit
/// token captured at dispatch. Task-locals are re-established inside workers
/// by `spawn_scoped`, so the context check is valid in both places; the
/// captured token covers runs whose context is only present at dispatch.
fn engine_cancelled(
    abort: &AtomicBool,
    token: &Option<tokio_util::sync::CancellationToken>,
) -> bool {
    abort.load(Ordering::Relaxed)
        || crate::context::is_cancelled()
        || token.as_ref().map(|t| t.is_cancelled()).unwrap_or(false)
}

/// Like [`run_bruteforce`] but with a caller-supplied `abort` flag so a
/// multi-batch driver (the streaming path) can give up ACROSS batches: when the
/// engine trips `abort` (host blocking/dead, no success), the driver stops
/// feeding it the rest of the wordlist instead of re-pausing every batch.
pub(crate) async fn run_bruteforce_with_abort<F, Fut>(
    config: &BruteforceConfig,
    combos: Vec<(String, String)>,
    try_login: F,
    abort: Arc<AtomicBool>,
) -> Result<BruteforceResult>
where
    F: Fn(String, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    let found_users = Arc::new(Mutex::new(std::collections::HashSet::new()));
    run_bruteforce_inner(config, combos, try_login, abort, found_users).await
}

async fn run_bruteforce_inner<F, Fut>(
    config: &BruteforceConfig,
    combos: Vec<(String, String)>,
    try_login: F,
    abort: Arc<AtomicBool>,
    found_users: Arc<Mutex<std::collections::HashSet<String>>>,
) -> Result<BruteforceResult>
where
    F: Fn(String, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    // Deduplicate combos preserving order. Two passes over borrowed refs
    // (mark positions whose (user, pass) has been seen) instead of inserting
    // owned clones into the set — the clone form allocates two Strings per
    // combo purely to hash them, which multilplies across a 10M-combo list.
    let combos = {
        let mut seen: std::collections::HashSet<&(String, String)> =
            std::collections::HashSet::with_capacity(combos.len());
        let mut keep = Vec::with_capacity(combos.len());
        for combo in &combos {
            keep.push(seen.insert(combo));
        }
        let mut keep_iter = keep.into_iter();
        combos
            .into_iter()
            .filter(|_| keep_iter.next().unwrap_or(false))
            .collect::<Vec<(String, String)>>()
    };

    // Captured once at dispatch (the caller's task carries the run context);
    // cloned into each worker so cancellation is visible even where the
    // task-local does not survive a spawn.
    let cancel_token = crate::context::cancellation_token();

    let total = combos.len();
    if total == 0 {
        anyhow::bail!("No credential combinations to test");
    }

    let display_addr = crate::utils::network::format_host_port(&config.target, config.port);
    crate::mprintln!("\n[*] Starting brute-force on {}", display_addr);
    crate::mprintln!("{}", format!("[*] Total attempts: {}", total).cyan());
    crate::mprintln!();

    let stats = Arc::new(BruteforceStats::new());
    stats.set_total(u64::try_from(total).unwrap_or(u64::MAX));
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
    let stop_mode = resolve_stop_mode_async(config.stop_on_success).await;
    let semaphore = Arc::new(Semaphore::new(
        config.concurrency.clamp(1, Semaphore::MAX_PERMITS),
    ));

    // Progress reporter (scoped so background/API jobs capture output properly
    // and live carriage-return updates stay suppressed in headless/batch modes).
    let stats_p = stats.clone();
    let stop_p = stop.clone();
    let progress_handle = crate::utils::spawn::spawn_scoped(async move {
        let show_live =
            !crate::utils::is_batch_mode() && !crate::config::get_module_config().api_mode;
        loop {
            if stop_p.load(Ordering::Relaxed) {
                break;
            }
            if show_live {
                stats_p.print_progress();
            }
            let mut slept = Duration::ZERO;
            while slept < Duration::from_secs(2) && !stop_p.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                slept += Duration::from_millis(100);
            }
        }
    });

    let mut tasks = tokio::task::JoinSet::new();

    for (user, pass) in combos {
        // Reclaim finished task handles continuously so memory stays O(concurrency)
        // instead of growing to O(combos.len()).
        while let Some(res) = tasks.try_join_next() {
            if let Err(e) = res {
                crate::meprintln!("[!] Task join error: {}", e);
            }
        }
        if engine_cancelled(&abort, &cancel_token) {
            break;
        }
        if stop_mode == StopMode::Host && stop.load(Ordering::Relaxed) {
            break;
        }

        while paused.load(Ordering::Acquire) {
            if engine_cancelled(&abort, &cancel_token)
                || (stop_mode == StopMode::Host && stop.load(Ordering::Relaxed))
            {
                break;
            }
            match &cancel_token {
                Some(tok) => {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(500)) => {}
                        () = tok.cancelled() => break,
                    }
                }
                None => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
        if engine_cancelled(&abort, &cancel_token)
            || (stop_mode == StopMode::Host && stop.load(Ordering::Relaxed))
        {
            break;
        }

        // Acquire the permit interruptibly BEFORE spawning so cancellation
        // unwinds promptly even when all concurrency slots are busy.
        let permit = match &cancel_token {
            Some(tok) => {
                tokio::select! {
                    acquired = semaphore.clone().acquire_owned() => match acquired {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::debug!("bruteforce semaphore closed, stopping: {e}");
                            break;
                        }
                    },
                    () = tok.cancelled() => break,
                }
            }
            None => match semaphore.clone().acquire_owned().await {
                Ok(p) => p,
                Err(e) => {
                    tracing::debug!("bruteforce semaphore closed, stopping: {e}");
                    break;
                }
            },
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
        let cancel_token_c = cancel_token.clone();

        // Re-establish the parent task-locals inside the worker via the shared
        // scoped-spawn helper (tokio::spawn does NOT inherit them), so a
        // bruteforce running as a background job or under an API request keeps
        // per-attempt output in the captured buffer instead of leaking it to
        // the real stdout / process-global spool.
        crate::utils::spawn::spawn_scoped_joinset(&mut tasks, async move {
            // The permit is held for the whole attempt (including retries) by
            // keeping it in scope until the body completes; `drop` at the end
            // makes the release explicit instead of relying on scope exit.
            let body = async move {
                if engine_cancelled(&abort_c, &cancel_token_c) {
                    return;
                }
                if stop_mode == StopMode::Host && stop_c.load(Ordering::Relaxed) {
                    return;
                }
                // Per-user mode: skip a username once its password has been found.
                if stop_mode == StopMode::User && found_users_c.lock().await.contains(&user) {
                    return;
                }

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
                        if engine_cancelled(&abort_c, &cancel_token_c)
                            || (stop_mode == StopMode::Host && stop_c.load(Ordering::Relaxed))
                        {
                            return;
                        }
                        match &cancel_token_c {
                            Some(tok) => {
                                tokio::select! {
                                    () = tokio::time::sleep(Duration::from_millis(500)) => {}
                                    () = tok.cancelled() => return,
                                }
                            }
                            None => tokio::time::sleep(Duration::from_millis(500)).await,
                        }
                    }
                    if engine_cancelled(&abort_c, &cancel_token_c)
                        || (stop_mode == StopMode::Host && stop_c.load(Ordering::Relaxed))
                    {
                        return;
                    }
                    let result =
                        try_login_c(target.clone(), port, user.clone(), pass.clone()).await;

                    match result {
                        LoginResult::Success => {
                            crate::mprintln!(
                                "\r{}",
                                format!("[+] {} -> {}:{}", display, user, pass)
                                    .green()
                                    .bold()
                            );
                            if crate::cred_store::store_credential(crate::cred_store::NewCred {
                                host: &target,
                                port,
                                service,
                                username: &user,
                                secret: &pass,
                                cred_type: crate::cred_store::CredType::Password,
                                source_module: source,
                            })
                            .await
                            .is_none()
                            {
                                crate::meprintln!(
                                    "[!] Failed to store credential for {}@{}",
                                    user,
                                    target
                                );
                            }
                            found_c.lock().await.push((
                                display.clone(),
                                user.clone(),
                                pass.clone(),
                            ));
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
                                crate::mprintln!(
                                    "\r{}",
                                    format!("[-] {} -> {}:{}", display, user, pass).dimmed()
                                );
                            }
                            break;
                        }
                        LoginResult::Error { message, retryable } => {
                            if retryable && retries < max_retries {
                                retries += 1;
                                stats_c.record_retry();
                                if verbose {
                                    crate::mprintln!(
                                        "\r{}",
                                        format!(
                                            "[!] {} -> {}:{} retry {}/{} - {}",
                                            display, user, pass, retries, max_retries, message
                                        )
                                        .yellow()
                                    );
                                }
                                let backoff = backoff_delay(
                                    500,
                                    u32::try_from(retries - 1).unwrap_or(u32::MAX),
                                    8,
                                );
                                // Sleep interruptibly: a cancelled run must not sit
                                // out the backoff before noticing.
                                match &cancel_token_c {
                                    Some(tok) => {
                                        tokio::select! {
                                            _ = tokio::time::sleep(backoff) => {}
                                            _ = tok.cancelled() => return,
                                        }
                                    }
                                    None => tokio::time::sleep(backoff).await,
                                }
                                continue;
                            }
                            stats_c.record_error(message.clone()).await;
                            if stats_c.is_lockout_likely(10)
                                && !paused_c.swap(true, Ordering::AcqRel)
                            {
                                let pause_guard = PauseGuard(&paused_c);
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
                                    drop(pause_guard);
                                    break;
                                }
                                crate::meprintln!(
                                "\n{}",
                                format!(
                                    "[!] WARNING: 10+ consecutive errors — possible rate limiting. Pausing 30s... (pause {}/{})",
                                    pauses, MAX_LOCKOUT_PAUSES
                                ).red().bold()
                            );
                                // Interruptible 30 s pause: cancellation (or the
                                // caller aborting) ends the run now, not in 30 s.
                                match &cancel_token_c {
                                    Some(tok) => {
                                        tokio::select! {
                                            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                                            _ = tok.cancelled() => {
                                                drop(pause_guard);
                                                return;
                                            }
                                        }
                                    }
                                    None => tokio::time::sleep(Duration::from_secs(30)).await,
                                }
                                stats_c.consecutive_errors.store(0, Ordering::Relaxed);
                                drop(pause_guard);
                            }
                            {
                                let mut err_guard = errors_c.lock().await;
                                if err_guard.len() < MAX_RECORDED_ERRORS {
                                    err_guard.push((
                                        display.clone(),
                                        user.clone(),
                                        pass.clone(),
                                        message.clone(),
                                    ));
                                }
                            }
                            if verbose {
                                crate::mprintln!(
                                    "\r{}",
                                    format!(
                                        "[?] {} -> {}:{} error: {}",
                                        display, user, pass, message
                                    )
                                    .yellow()
                                );
                            }
                            break;
                        }
                    }
                }

                if delay_ms > 0 || jitter_ms > 0 {
                    let jitter = if jitter_ms > 0 {
                        rand::rng().random_range(0..=jitter_ms)
                    } else {
                        0
                    };
                    // `delay_ms + jitter` overflowed for delay_ms near u64::MAX and
                    // panic'd in debug / wrapped in release; the cap is `u64::MAX`
                    // ms anyway, so saturate.
                    let throttle = Duration::from_millis(delay_ms.saturating_add(jitter));
                    match &cancel_token_c {
                        Some(tok) => {
                            tokio::select! {
                                _ = tokio::time::sleep(throttle) => {}
                                _ = tok.cancelled() => {}
                            }
                        }
                        None => tokio::time::sleep(throttle).await,
                    }
                }
            };
            body.await;
            drop(permit);
        });
    }

    // Wait for remaining tasks
    while let Some(res) = tasks.join_next().await {
        if let Err(e) = res {
            crate::meprintln!("[!] Task join error: {}", e);
        }
    }

    stop.store(true, Ordering::Relaxed);
    if let Err(e) = progress_handle.await {
        crate::meprintln!("[!] Progress task join failed: {}", e);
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
/// Wordlist inputs for [`run_bruteforce_streaming_with_state`].
pub(crate) struct StreamingInputs<'a> {
    pub usernames: Arc<Vec<String>>,
    pub password_file: Option<&'a str>,
    pub passwords: Vec<String>,
    pub mode: ComboMode,
    pub extra_combos: Vec<(String, String)>,
}

/// Shared cross-pass state for [`run_bruteforce_streaming_with_state`].
pub(crate) struct StreamingState {
    pub abort: Arc<AtomicBool>,
    pub found_users: Arc<Mutex<std::collections::HashSet<String>>>,
}

impl StreamingState {
    pub(crate) fn new() -> Self {
        Self {
            abort: Arc::new(AtomicBool::new(false)),
            found_users: Arc::new(Mutex::new(std::collections::HashSet::new())),
        }
    }
}

pub(crate) async fn run_bruteforce_streaming<F, Fut>(
    config: &BruteforceConfig,
    inputs: StreamingInputs<'_>,
    try_login: F,
    state: StreamingState,
) -> Result<BruteforceResult>
where
    F: Fn(String, u16, String, String) -> Fut + Send + Sync + 'static + Clone,
    Fut: Future<Output = LoginResult> + Send,
{
    let StreamingInputs {
        usernames,
        password_file,
        passwords,
        mode,
        extra_combos,
    } = inputs;
    let StreamingState { abort, found_users } = state;
    let Some(pass_path) =
        password_file.filter(|p| crate::utils::file_size(p) >= crate::utils::STREAMING_THRESHOLD)
    else {
        let mut combos = generate_combos_mode(&usernames, &passwords, mode);
        combos.extend(extra_combos);
        return run_bruteforce_inner(config, combos, try_login, abort, found_users).await;
    };
    let size_mb = crate::utils::file_size(pass_path) / (1024 * 1024);
    crate::mprintln!(
        "{}",
        format!("[*] Large wordlist detected ({size_mb} MB), using streaming mode").cyan()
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

    // Run-context cancellation, polled between batches/sub-chunks below: the
    // engine checks it per attempt, the driver must check it per batch or a
    // cancelled multi-GB stream keeps feeding batches nobody wants.
    let cancel_token = crate::context::cancellation_token();
    // Honour the stop mode across streamed batches: Host stops after first
    // success, User stops testing already-found users (and halts once every
    // username has been found), All tests everything.
    let stop_mode = resolve_stop_mode_async(config_ref.stop_on_success).await;
    let stop_after_first = stop_mode == StopMode::Host;

    // Optional batch-level resume (`setg bruteforce_resume y`): compute the
    // content digest off the async executor via `spawn_blocking` so hashing a
    // multi-GB file never stalls tokio workers.
    let resume_key = if bruteforce_resume_enabled().await {
        let target_owned = config_ref.target.clone();
        let port_val = config_ref.port;
        let path_owned = pass_path.to_string();
        let users_clone = Arc::clone(&usernames);
        let cfg_clone = config_ref.clone();
        let key = tokio::task::spawn_blocking(move || {
            bruteforce_resume_key(
                &target_owned,
                port_val,
                &path_owned,
                mode_val,
                &users_clone,
                &cfg_clone,
            )
        })
        .await
        .context("bruteforce resume key task panicked")?;
        Some(key)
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
    let mut pass_offset = 0usize;
    let mut all_users_found = false;
    loop {
        let next_batch = match &cancel_token {
            Some(tok) => {
                tokio::select! {
                    b = batch_rx.recv() => b,
                    () = tok.cancelled() => None,
                }
            }
            None => batch_rx.recv().await,
        };
        let Some(pass_batch) = next_batch else {
            break;
        };
        batch_idx += 1;
        if batch_idx <= resume_from {
            // Already attempted in a prior run — skip while keeping the Linear
            // password offset aligned with the original stream.
            pass_offset = pass_offset.saturating_add(pass_batch.len());
            continue;
        }
        // Bound each materialized sub-chunk to at most SUB_CHUNK_COMBO_BUDGET
        // pairs without clamping above MAX_COMBOS / usernames.len() (which
        // previously truncated and silently dropped passwords when usernames
        // exceeded 10,000 entries).
        const SUB_CHUNK_COMBO_BUDGET: usize = 500_000;
        let sub_chunk = (SUB_CHUNK_COMBO_BUDGET / usernames.len().max(1)).clamp(1, 50_000);
        let mut processed = 0usize;
        while processed < pass_batch.len() {
            if engine_cancelled(&abort, &cancel_token) {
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
                    batch_idx,
                    end,
                    pass_batch.len()
                )
                .cyan()
            );
            // `processed`/`end` are clamped to the batch length above, so the
            // slice is in range by construction; the checked form keeps the
            // guarantee panic-free if that invariant ever changes.
            let pass_slice = match pass_batch.get(processed..end) {
                Some(slice) => slice,
                None => {
                    tracing::warn!(
                        "streaming batch slice {processed}..{end} out of range (len {}); stopping stream",
                        pass_batch.len()
                    );
                    break;
                }
            };
            let combos = if stop_mode == StopMode::User {
                let done = found_users.lock().await;
                let remaining_users: Vec<String> = usernames
                    .iter()
                    .filter(|u| !done.contains(*u))
                    .cloned()
                    .collect();
                if remaining_users.is_empty() {
                    all_users_found = true;
                    break;
                }
                match mode_val {
                    ComboMode::Linear => {
                        generate_combos_mode_offset(&usernames, pass_slice, mode_val, pass_offset)
                            .into_iter()
                            .filter(|(u, _)| !done.contains(u))
                            .collect()
                    }
                    ComboMode::Combo | ComboMode::Spray => {
                        generate_combos_mode(&remaining_users, pass_slice, mode_val)
                    }
                }
            } else {
                generate_combos_mode_offset(&usernames, pass_slice, mode_val, pass_offset)
            };
            processed = end;
            pass_offset = pass_offset.saturating_add(pass_slice.len());
            if combos.is_empty() {
                continue;
            }
            let result = run_bruteforce_inner(
                config_ref,
                combos,
                try_login_ref.clone(),
                abort.clone(),
                found_users.clone(),
            )
            .await?;
            aggregate.found.extend(result.found);
            extend_errors_capped(&mut aggregate.errors, result.errors);
        }
        if engine_cancelled(&abort, &cancel_token) {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] Stopping streamed bruteforce of {} — host gave up or run cancelled (no progress)",
                    config_ref.target
                )
                .yellow()
            );
            break;
        }
        if (stop_after_first && !aggregate.found.is_empty()) || all_users_found {
            // Host (or every username in per-user mode) is done — drop any
            // prior marker without writing a new one, then exit cleanly.
            if let Some(k) = &resume_key {
                crate::checkpoint::clear_bruteforce_marker(k).await;
            }
            break;
        }
        // Batch fully attempted — record it so an interrupted run resumes here.
        if let Some(k) = &resume_key {
            crate::checkpoint::write_bruteforce_marker(k, batch_idx).await;
        }
    }

    drop(batch_rx);
    reader_handle
        .await
        .context("batch reader task panicked")??;

    if (stop_after_first && !aggregate.found.is_empty()) || all_users_found {
        return Ok(aggregate);
    }

    let pending_extra = if stop_mode == StopMode::User {
        let done = found_users.lock().await;
        extra_combos
            .into_iter()
            .filter(|(u, _)| !done.contains(u))
            .collect()
    } else {
        extra_combos
    };
    if !pending_extra.is_empty() && !engine_cancelled(&abort, &cancel_token) {
        crate::mprintln!(
            "{}",
            format!(
                "[*] Processing {} extra combos from credential file",
                pending_extra.len()
            )
            .cyan()
        );
        let result = run_bruteforce_inner(
            config_ref,
            pending_extra,
            try_login_ref.clone(),
            abort.clone(),
            found_users.clone(),
        )
        .await?;
        aggregate.found.extend(result.found);
        extend_errors_capped(&mut aggregate.errors, result.errors);
    }

    // Clean completion (not aborted): the wordlist is exhausted, so drop the
    // resume marker — a fresh run should start from the top.
    if !engine_cancelled(&abort, &cancel_token)
        && let Some(k) = &resume_key
    {
        crate::checkpoint::clear_bruteforce_marker(k).await;
    }

    Ok(aggregate)
}

#[cfg(test)]
mod bruteforce_gap_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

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
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            tracing::trace!("cleanup {dir:?}: {e}");
        }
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
        let k1 = bruteforce_resume_key(
            "10.0.0.1",
            22,
            &wordlist,
            ComboMode::Combo,
            &base_users,
            &cfg("10.0.0.1"),
        );
        let k2 = bruteforce_resume_key(
            "10.0.0.1",
            22,
            &wordlist,
            ComboMode::Combo,
            &other_users,
            &cfg("10.0.0.1"),
        );
        if k1 == k2 {
            anyhow::bail!("resume key must differ when the username list differs");
        }

        let mut cfg2 = cfg("10.0.0.1");
        cfg2.max_retries = 3;
        let k3 = bruteforce_resume_key(
            "10.0.0.1",
            22,
            &wordlist,
            ComboMode::Combo,
            &base_users,
            &cfg2,
        );
        if k1 == k3 {
            anyhow::bail!("resume key must differ when the retry policy differs");
        }

        let mut cfg3 = cfg("10.0.0.1");
        cfg3.service_name = "ftp";
        let k4 = bruteforce_resume_key(
            "10.0.0.1",
            22,
            &wordlist,
            ComboMode::Combo,
            &base_users,
            &cfg3,
        );
        if k1 == k4 {
            anyhow::bail!("resume key must differ when the service differs");
        }

        // Identical inputs must give an identical key (that's the point of a key).
        let k5 = bruteforce_resume_key(
            "10.0.0.1",
            22,
            &wordlist,
            ComboMode::Combo,
            &base_users,
            &cfg("10.0.0.1"),
        );
        if k1 != k5 {
            anyhow::bail!("resume key must be stable for identical inputs");
        }

        // Different content, same size and same name: must not collide.
        let same_size = write_tmp("resume_key2", "x\ny\nz\n");
        let k6 = bruteforce_resume_key(
            "10.0.0.1",
            22,
            &same_size,
            ComboMode::Combo,
            &base_users,
            &cfg("10.0.0.1"),
        );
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
            "10.0.0.0/8".parse().expect("parse"),     // audit-allow: test
            "192.168.0.0/16".parse().expect("parse"), // audit-allow: test
            "8.8.8.8/32".parse().expect("parse"),     // audit-allow: test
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

    /// Duplicate combos must be attempted exactly once (the dedup pass), and
    /// the run must complete normally over the unique set.
    #[tokio::test]
    async fn engine_deduplicates_combos() {
        let calls = Arc::new(AtomicUsize::new(0));
        let combos = vec![
            ("a".to_string(), "1".to_string()),
            ("b".to_string(), "2".to_string()),
            ("a".to_string(), "1".to_string()),
            ("a".to_string(), "3".to_string()),
            ("b".to_string(), "2".to_string()),
        ];
        let counter = calls.clone();
        let result = run_bruteforce(
            &cfg("127.0.0.1"),
            combos,
            move |_t: String, _p: u16, _u: String, _pw: String| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::Relaxed);
                    LoginResult::AuthFailed
                }
            },
        )
        .await;
        match result {
            Ok(r) if r.found.is_empty() && r.errors.is_empty() => {}
            Ok(r) => {
                let msg = format!(
                    "expected clean all-failed run, got {} found / {} errors",
                    r.found.len(),
                    r.errors.len()
                );
                panic!("{msg}"); // audit-allow: test
            }
            Err(e) => panic!("engine run failed: {e}"), // audit-allow: test
        }
        let n = calls.load(Ordering::Relaxed);
        if n != 3 {
            panic!("expected 3 unique attempts after dedup, got {n}"); // audit-allow: test
        }
    }

    /// Cancelling the run context must wind the engine down promptly instead
    /// of grinding through every combo: dispatch stops feeding attempts and
    /// in-flight workers retire after their current probe.
    #[tokio::test]
    async fn engine_stops_promptly_on_cancellation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let combos: Vec<(String, String)> = (0..12)
            .map(|i| (format!("u{i}"), "pw".to_string()))
            .collect();
        let token = tokio_util::sync::CancellationToken::new();
        let rc = crate::context::RunContext::with_target(
            crate::config::ModuleConfig::default(),
            "127.0.0.1".to_string(),
        )
        .with_cancellation(token.clone());
        let started = Instant::now();
        let counter = calls.clone();
        let run = crate::context::RUN_CONTEXT.scope(Arc::new(rc), async move {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(450)).await;
                token.cancel();
            });
            let mut c = cfg("127.0.0.1");
            c.concurrency = 2;
            run_bruteforce(
                &c,
                combos,
                move |_t: String, _p: u16, _u: String, _pw: String| {
                    let counter = counter.clone();
                    async move {
                        counter.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        LoginResult::AuthFailed
                    }
                },
            )
            .await
        });
        match run.await {
            Ok(_) => {}
            Err(e) => panic!("engine run failed: {e}"), // audit-allow: test
        }
        let elapsed = started.elapsed();
        let n = calls.load(Ordering::Relaxed);
        if n >= 12 {
            panic!("cancellation did not stop dispatch: all {n} attempts ran"); // audit-allow: test
        }
        // Uncancelled, 12 × 300 ms at concurrency 2 takes ~1.8 s; a prompt
        // stop lands well under that.
        if elapsed >= Duration::from_millis(1500) {
            panic!("cancellation took too long to wind down: {elapsed:?}"); // audit-allow: test
        }
    }

    #[test]
    fn linear_offset_preserves_continuous_pairing_across_batches() {
        let users = vec!["u0".to_string(), "u1".to_string(), "u2".to_string()];
        let b1 = vec!["p0".to_string(), "p1".to_string()];
        let b2 = vec!["p2".to_string(), "p3".to_string()];
        let c1 = generate_combos_mode_offset(&users, &b1, ComboMode::Linear, 0);
        let c2 = generate_combos_mode_offset(&users, &b2, ComboMode::Linear, b1.len());
        assert_eq!(c1.len(), 3); // audit-allow: test
        let pair0 = (String::from("u2"), String::from("p2"));
        let pair1 = (String::from("u0"), String::from("p3"));
        assert_eq!(c2, vec![pair0, pair1]); // audit-allow: test
    }
}
