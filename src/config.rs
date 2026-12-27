use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow};
use ipnetwork::IpNetwork;
use regex::Regex;

/// Maximum length for target strings
const MAX_TARGET_LENGTH: usize = 2048;

/// Maximum length for hostname
const MAX_HOSTNAME_LENGTH: usize = 253;

/// Global configuration for the framework
#[derive(Clone, Debug)]
pub(crate) struct GlobalConfig {
    /// Global target - can be a single IP or CIDR subnet
    target: Arc<RwLock<Option<TargetConfig>>>,
    /// `--plan` dry-run mode: harvest options, print the resolved scan plan,
    /// dispatch nothing. See `crate::scheduler::print_scan_plan`. Arc-wrapped
    /// because `GlobalConfig` derives `Clone`.
    plan_mode: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub(crate) enum TargetConfig {
    /// Single IP address or hostname
    Single(String),
    /// CIDR subnet (e.g., "192.168.1.0/24")
    Subnet(IpNetwork),
    /// Comma-separated list of targets (IPs, hostnames, and/or CIDRs)
    Multi(Vec<String>),
}

impl GlobalConfig {
    /// Create a new global configuration
    pub(crate) fn new() -> Self {
        Self {
            target: Arc::new(RwLock::new(None)),
            plan_mode: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Enter (or leave) plan mode. Set once from the CLI `--plan` flag.
    pub(crate) fn set_plan_mode(&self, on: bool) {
        self.plan_mode
            .store(on, std::sync::atomic::Ordering::Release);
    }

    /// True when this run should print its scan plan and dispatch nothing.
    pub(crate) fn plan_mode(&self) -> bool {
        self.plan_mode.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Set the global target (IP, hostname, or CIDR subnet)
    pub(crate) fn set_target(&self, target: &str) -> Result<()> {
        let trimmed = target.trim();

        // Basic validation
        if trimmed.is_empty() {
            return Err(anyhow!("Target cannot be empty"));
        }

        // Length check
        if trimmed.len() > MAX_TARGET_LENGTH {
            return Err(anyhow!(
                "Target too long (max {} characters)",
                MAX_TARGET_LENGTH
            ));
        }

        // Check for control characters
        if trimmed.chars().any(|c| c.is_control()) {
            return Err(anyhow!("Target cannot contain control characters"));
        }

        // Mass scan keyword: "random" — store as-is. "0.0.0.0/0" is handled
        // below as a CIDR subnet.
        if trimmed == "random" {
            let mut target_guard = self
                .target
                .write()
                .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
            *target_guard = Some(TargetConfig::Single(trimmed.to_string()));
            return Ok(());
        }

        // Bare "0.0.0.0" is an operator alias for the full-internet sweep
        // "0.0.0.0/0" (== "random"), added 2026-06-09 (reverses the earlier M45
        // single-host rule). Store it as the /0 subnet so every consumer treats
        // it as a mass scan; the scheduler still shows an advisory + an
        // interactive confirmation before it actually sweeps.
        if trimmed == "0.0.0.0" {
            let net: IpNetwork = "0.0.0.0/0"
                .parse()
                .map_err(|e| anyhow!("internal: failed to parse 0.0.0.0/0 as a network: {e}"))?;
            let mut target_guard = self
                .target
                .write()
                .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
            *target_guard = Some(TargetConfig::Subnet(net));
            return Ok(());
        }

        // Sequential mass-scan keywords: `seq`/`sequential` (whole public range)
        // or `seq:<ip>`/`sequential:<ip>` (explicit start). Stored verbatim;
        // `module::Target::parse` turns it into `Target::Sequential`.
        //
        // An explicit start IP is VALIDATED here. It used to be accepted raw,
        // so `seq:999.1.1.1` was stored verbatim and only failed later inside
        // the scheduler's sequential fan-out — after the mass-scan advisory had
        // already been printed and the run reported as a completed no-op sweep.
        // Fail at `set` time, where the operator can see and fix it.
        {
            let lower = trimmed.to_ascii_lowercase();
            if lower == "seq"
                || lower == "sequential"
                || lower.starts_with("seq:")
                || lower.starts_with("sequential:")
            {
                // `seq:` / `sequential:` with no start means "from the first
                // public address"; anything else must be a real IPv4.
                if let Some(rest) = lower
                    .strip_prefix("seq:")
                    .or_else(|| lower.strip_prefix("sequential:"))
                {
                    if !rest.is_empty() {
                        rest.parse::<std::net::Ipv4Addr>().map_err(|e| {
                            anyhow!(
                                "Invalid sequential start IP '{}' (expected an IPv4 address): {e}",
                                rest
                            )
                        })?;
                    }
                }
                let mut target_guard = self
                    .target
                    .write()
                    .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
                *target_guard = Some(TargetConfig::Single(trimmed.to_string()));
                return Ok(());
            }
        }

        // File-based target list: resolve canonical path to prevent traversal,
        // then store if the file exists. This check must come before the ".."
        // rejection so relative file paths like "../targets.txt" work.
        let path = std::path::Path::new(trimmed);
        if path.exists() && path.is_file() {
            // Resolve to canonical path (eliminates .., symlinks, etc.)
            let canonical = path
                .canonicalize()
                .with_context(|| format!("Failed to resolve file path '{}'", trimmed))?;
            let canonical_str = canonical.to_string_lossy().to_string();
            if canonical_str.len() > MAX_TARGET_LENGTH {
                return Err(anyhow!(
                    "Canonical path too long (max {} characters)",
                    MAX_TARGET_LENGTH
                ));
            }
            let mut target_guard = self
                .target
                .write()
                .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
            *target_guard = Some(TargetConfig::Single(canonical_str));
            return Ok(());
        }

        // Check for path traversal attempts (only for non-file targets)
        if trimmed.contains("..") || trimmed.contains("//") {
            return Err(anyhow!(
                "Target contains invalid characters (path traversal)"
            ));
        }

        // Comma-separated multi-target: "10.0.0.1, 192.168.1.0/24, example.com"
        if trimmed.contains(',') {
            let mut targets: Vec<String> = trimmed
                .split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect();
            if targets.is_empty() {
                return Err(anyhow!("No valid targets in comma-separated list"));
            }
            if targets.len() == 1 {
                // Single target after parsing — recurse without comma
                return self.set_target(&targets[0]);
            }
            // Validate each individual target. A file member is canonicalized
            // exactly as the single-file path is (eliminating `..`, symlinks
            // and relative spelling), so a comma-list member can never smuggle
            // a non-canonical path into the stored target while the bare form
            // is refused one.
            for t in targets.iter_mut() {
                let member = t.trim();
                // Mass-scan keywords, and sweep markers with an explicit start.
                if Self::is_mass_scan_keyword(member) {
                    continue;
                }
                if Self::is_sequential_marker(member) {
                    // Validate the optional start IP here too, so a bad
                    // `seq:<ip>` member fails at set time rather than deep in
                    // the scheduler's fan-out. Lowercase ONCE into a binding:
                    // borrowing `rest` out of a temporary `to_ascii_lowercase()`
                    // result does not compile (the String would be dropped
                    // while `rest` still points into it).
                    let lowered = member.to_ascii_lowercase();
                    if let Some(rest) = lowered
                        .strip_prefix("seq:")
                        .or_else(|| lowered.strip_prefix("sequential:"))
                        && !rest.is_empty()
                    {
                        let rest_owned = rest.to_string();
                        rest_owned.parse::<std::net::Ipv4Addr>().map_err(|e| {
                            anyhow!(
                                "Invalid sequential start IP '{}' (expected an IPv4 address): {e}",
                                rest_owned
                            )
                        })?;
                    }
                    continue;
                }
                if std::path::Path::new(member).is_file() {
                    let canonical = std::path::Path::new(member)
                        .canonicalize()
                        .with_context(|| format!("Failed to resolve file path '{}'", member))?;
                    let canonical_str = canonical.to_string_lossy().to_string();
                    if canonical_str.len() > MAX_TARGET_LENGTH {
                        return Err(anyhow!(
                            "Canonical path too long (max {} characters)",
                            MAX_TARGET_LENGTH
                        ));
                    }
                    *t = canonical_str;
                    continue;
                }
                if member.parse::<IpNetwork>().is_err() {
                    Self::validate_hostname_or_ip(member)?;
                }
            }
            let mut target_guard = self
                .target
                .write()
                .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
            *target_guard = Some(TargetConfig::Multi(targets));
            return Ok(());
        }

        // Try to parse as CIDR subnet first — but ONLY when an explicit prefix
        // is present. `IpNetwork::from_str` silently widens a bare address to a
        // host route (`0.0.0.0` -> `0.0.0.0/32`, `10.0.0.1` -> `10.0.0.1/32`),
        // which turned every single-IP target into a subnet: it surfaced as
        // "Using target: 0.0.0.0/32", routed single hosts through CIDR fan-out,
        // and tripped `is_mass_scan_target` (which then skips honeypot
        // detection). A bare IP is a single host (M45) — require the '/' so it
        // falls through to `TargetConfig::Single` below.
        if trimmed.contains('/')
            && let Ok(network) = trimmed.parse::<IpNetwork>()
        {
            // No size limit enforced here - user can set 0.0.0.0/0 if they want.
            // Consumers (looping logic) must handle large subnets responsibly (e.g. via iterators).
            let mut target_guard = self
                .target
                .write()
                .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
            *target_guard = Some(TargetConfig::Subnet(network));
            return Ok(());
        }

        // Validate hostname/IP format
        Self::validate_hostname_or_ip(trimmed)?;

        // Otherwise, treat as single IP or hostname
        let mut target_guard = self
            .target
            .write()
            .map_err(|e| anyhow!("Config lock poisoned: {e}"))?;
        *target_guard = Some(TargetConfig::Single(trimmed.to_string()));
        Ok(())
    }

    /// Validates a hostname or IP address format
    fn validate_hostname_or_ip(target: &str) -> Result<()> {
        // Length check for hostname
        if target.len() > MAX_HOSTNAME_LENGTH {
            return Err(anyhow!(
                "Hostname too long (max {} characters)",
                MAX_HOSTNAME_LENGTH
            ));
        }

        // Check for valid characters
        // Allow: a-z, A-Z, 0-9, '.', '-', '_', ':', '[', ']' (for IPv6)
        // Use OnceCell::get_or_try_init so a (theoretically impossible)
        // regex compile failure surfaces as a clean error instead of a
        // panic on first input. The literal pattern is hardcoded and has
        // never failed to compile in test, but proper plumbing matters.
        static VALID_CHARS: once_cell::sync::OnceCell<Regex> = once_cell::sync::OnceCell::new();
        let valid_chars = VALID_CHARS.get_or_try_init(|| {
            Regex::new(r"^[a-zA-Z0-9.\-_:\[\]]+$")
                .map_err(|e| anyhow!("internal error: VALID_CHARS regex failed to compile: {e}"))
        })?;
        if !valid_chars.is_match(target) {
            return Err(anyhow!(
                "Target contains invalid characters. Allowed: letters, numbers, '.', '-', '_', ':', '[', ']'"
            ));
        }

        // Basic hostname format check (not starting/ending with special chars)
        if target.starts_with('.') || target.starts_with('-') {
            return Err(anyhow!("Target cannot start with '.' or '-'"));
        }

        // A single trailing dot (FQDN root label, e.g. "example.com.") is
        // allowed implicitly; consecutive dots are rejected just below.
        // Check for consecutive dots (invalid in hostnames)
        if target.contains("..") {
            return Err(anyhow!("Target cannot contain consecutive dots"));
        }

        Ok(())
    }

    /// Get the global target as a single string (for display)
    pub(crate) fn get_target(&self) -> Option<String> {
        let guard = self.target.read().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|t| match t {
            TargetConfig::Single(ip) => ip.clone(),
            TargetConfig::Subnet(net) => net.to_string(),
            TargetConfig::Multi(targets) => targets.join(", "),
        })
    }

    /// Check if global target is set
    pub(crate) fn has_target(&self) -> bool {
        // Recover from poisoning (same policy as get_target) instead of
        // reporting "no target" — a poisoned lock must not silently make the
        // framework forget the operator's target.
        self.target
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Check if global target is a subnet
    ///
    /// Recovers from a poisoned lock (same policy as `get_target`/`has_target`)
    /// instead of returning `false`: a poisoned lock must not silently make the
    /// framework forget that the operator set a subnet, because that flips the
    /// mass-scan code paths (sweep advisory, fan-out, honeypot-skip) off and
    /// runs a mass scan as if it were a single host.
    pub(crate) fn is_subnet(&self) -> bool {
        self.target
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|t| matches!(t, TargetConfig::Subnet(_) | TargetConfig::Multi(_)))
    }

    /// Get the size of the target (number of IPs).
    ///
    /// A mass scan uses this for ETA and throttling, so an inaccurate count is
    /// not cosmetic: it drives how the scheduler paces itself.
    ///
    /// - A single IP/hostname is 1.
    /// - A subnet is its address count (computed, never expanded).
    /// - `random` / `seq:` / `0.0.0.0` (whole-internet sweeps) report
    ///   `u64::MAX`-class "unbounded" rather than 1. They were stored as
    ///   `Single`, so they counted as 1 host — which made the scheduler treat a
    ///   full-internet sweep as a single-target run (no advisory, no pacing).
    /// - A comma-list member that is a host file contributes its real line
    ///   count, streamed with a byte cap and lossy decoding so a huge or
    ///   partially-binary wordlist cannot be slurped whole into memory, and one
    ///   bad byte cannot fail the whole count.
    /// - A file member that cannot be read is **not** silently counted as 1:
    ///   the unreadable member is surfaced and the rest of the list is still
    ///   reported. Counting a failure as `1` made an unreadable host file look
    ///   like a one-host scan, so the scheduler silently under-paced it.
    pub(crate) fn get_target_size(&self) -> Option<u64> {
        let target_guard = self.target.read().unwrap_or_else(|e| e.into_inner());
        match target_guard.as_ref() {
            // Mass-scan markers are stored as `Single` by `set_target`; they are
            // unbounded sweeps, not one host.
            Some(TargetConfig::Single(s)) if Self::is_unbounded_sweep(s) => Some(u64::MAX),
            Some(TargetConfig::Single(_)) => Some(1),
            Some(TargetConfig::Subnet(net)) => Some(Self::network_size(net)),
            Some(TargetConfig::Multi(targets)) => {
                let mut total = 0u64;
                let mut unreadable: Vec<&str> = Vec::new();
                for t in targets {
                    if let Ok(net) = t.parse::<IpNetwork>() {
                        total = total.saturating_add(Self::network_size(&net));
                    } else if std::path::Path::new(t).is_file() {
                        match Self::count_file_targets(t) {
                            Ok(lines) => total = total.saturating_add(lines.max(1)),
                            Err(e) => {
                                // Propagate the failure to the caller's view
                                // rather than folding it into a flat 1, which
                                // would under-report the scan size.
                                unreadable.push(t.as_str());
                                tracing::warn!(
                                    "could not count targets in host file '{}': {:#}",
                                    t,
                                    e
                                );
                            }
                        }
                    } else if Self::is_unbounded_sweep(t) {
                        total = total.saturating_add(u64::MAX / 2);
                    } else {
                        total = total.saturating_add(1);
                    }
                }
                if !unreadable.is_empty() {
                    crate::meprintln!(
                        "[!] Target size is an UNDER-COUNT: could not read host file(s) {} — the scan will be larger than reported.",
                        unreadable.join(", ")
                    );
                }
                Some(total)
            }
            None => None,
        }
    }

    /// True for the whole-internet sweep spellings `set_target` accepts.
    /// Kept in one place so `set_target` and `get_target_size` cannot disagree
    /// about which targets are unbounded.
    fn is_unbounded_sweep(s: &str) -> bool {
        Self::is_mass_scan_keyword(s) || Self::is_sequential_marker(s)
    }

    /// The bare mass-sweep markers: `random` and the `/0` spellings. These are
    /// the spellings a comma-list member may use without being an IP, a CIDR
    /// or a file.
    fn is_mass_scan_keyword(s: &str) -> bool {
        let lower = s.trim().to_ascii_lowercase();
        lower == "random" || lower == "0.0.0.0" || lower == "0.0.0.0/0"
    }

    /// The sequential whole-range markers, with or without an explicit start IP
    /// (`seq`, `sequential`, `seq:<ip>`, `sequential:<ip>`).
    fn is_sequential_marker(s: &str) -> bool {
        let lower = s.trim().to_ascii_lowercase();
        lower == "seq"
            || lower == "sequential"
            || lower.starts_with("seq:")
            || lower.starts_with("sequential:")
    }

    /// Count the target lines in a host file, streaming with a hard byte cap and
    /// lossy per-line decoding. One invalid UTF-8 byte (a stray CRLF-NUL in a
    /// hand-edited list) must not fail the whole count, and a multi-gigabyte
    /// wordlist must not be read into memory to be counted.
    fn count_file_targets(path: &str) -> Result<u64> {
        /// Ceiling on how much of a host file is read to count its entries.
        /// A host list bigger than this is either a mistake or an attack; the
        /// count is capped rather than unbounded.
        const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
        /// A single line longer than this is not a host entry (an IP is 45
        /// bytes, a hostname 253). Skipping it keeps a garbage line from
        /// inflating the count.
        const MAX_LINE_BYTES: usize = 4096;

        let file =
            std::fs::File::open(path).with_context(|| format!("open host file '{}'", path))?;
        let mut reader = std::io::BufReader::new(file);
        let mut budget = MAX_FILE_BYTES;
        let mut count = 0u64;
        while budget > 0 {
            let mut line: Vec<u8> = Vec::with_capacity(64);
            let mut consumed = 0usize;
            let mut line_truncated = false;
            loop {
                let available = std::io::BufRead::fill_buf(&mut reader)
                    .with_context(|| format!("read host file '{}'", path))?;
                if available.is_empty() {
                    break;
                }
                let (take, found_nl) = match available.iter().position(|&b| b == b'\n') {
                    Some(pos) => (pos + 1, true),
                    None => (available.len(), false),
                };
                if line.len() < MAX_LINE_BYTES {
                    let room = MAX_LINE_BYTES - line.len();
                    let copy_len = take.min(room);
                    if let Some(chunk) = available.get(..copy_len) {
                        line.extend_from_slice(chunk);
                    }
                    if copy_len < take {
                        line_truncated = true;
                    }
                } else {
                    line_truncated = true;
                }
                consumed = consumed.saturating_add(take);
                std::io::BufRead::consume(&mut reader, take);
                if found_nl {
                    break;
                }
            }
            if consumed == 0 {
                break;
            }
            budget = budget.saturating_sub(consumed as u64);
            if line_truncated {
                continue;
            }
            // Lossy decode: a single non-UTF-8 byte is replaced rather than
            // failing the count.
            let text = String::from_utf8_lossy(&line);
            let trimmed = text.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                count = count.saturating_add(1);
            }
        }
        if budget == 0 {
            tracing::warn!(
                "host file '{}' exceeded the {} byte counting cap — its target count is an under-count",
                path,
                MAX_FILE_BYTES
            );
        }
        Ok(count)
    }

    /// Calculate the number of IPs in a network
    fn network_size(net: &IpNetwork) -> u64 {
        match net {
            IpNetwork::V4(net4) => {
                let prefix = net4.prefix() as u32;
                if prefix >= 32 {
                    1u64
                } else {
                    2u64.pow(32 - prefix)
                }
            }
            IpNetwork::V6(net6) => {
                let prefix = net6.prefix() as u32;
                if prefix >= 128 {
                    1u64
                } else {
                    let exp = 128u32.saturating_sub(prefix);
                    if exp > 63 { u64::MAX } else { 2u64.pow(exp) }
                }
            }
        }
    }

    /// Clear the global target
    pub(crate) fn clear_target(&self) {
        *self.target.write().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Global configuration instance
use once_cell::sync::Lazy;

pub(crate) static GLOBAL_CONFIG: Lazy<GlobalConfig> = Lazy::new(GlobalConfig::new);

/// Module-level configuration for API-driven execution
/// This is set by the API before running a module and read by modules
/// to get pre-configured values instead of prompting the user
///
/// # Unified Prompt Keys
///
/// These are the standardized `custom_prompts` keys used across all
/// scanner modules (via `cfg_prompt_*` in utils.rs). Supply them in the
/// JSON `"prompts"` object of an API `/api/run` request.
///
/// ## Common Keys (used by many modules)
/// | Key               | Type   | Description                                    |
/// |-------------------|--------|------------------------------------------------|
/// | `port`            | u16    | Target service port                            |
/// | `timeout`         | int    | Connection/request timeout (seconds or ms)     |
/// | `verbose`         | y/n    | Verbose output                                 |
/// | `save_results`    | y/n    | Save results to file                           |
/// | `output_file`     | string | Output filename for results                    |
/// | `concurrency`     | int    | Number of concurrent threads/tasks             |
/// | `threads`         | int    | Alias for concurrency (some modules)           |
/// | `wordlist`        | path   | Path to wordlist file                          |
/// | `target_file`     | path   | Path to file containing targets                |
/// | `additional_targets` | string | Comma-separated additional targets           |
/// | `mode`            | string | Operation mode selector (1, 2, 3, etc.)        |
///
/// ## Scanner-Specific Keys
///
/// ### Port Scanner (`scanners/port_scanner`)
/// `port_range`, `scan_method`, `show_only_open`, `ttl`, `source_port`, `data_length`
///
/// ### SSH Scanner (`scanners/ssh_scanner`)
/// `load_from_file`, `target_file`
///
/// ### DNS Recursion (`scanners/dns_recursion`)
/// `domain`, `record_type`
///
/// ### SMTP User Enum (`scanners/smtp_user_enum`)
/// `timeout_ms`, `save_valid`, `valid_output`, `save_unknown`, `unknown_output`
///
/// ### Ping Sweep (`scanners/ping_sweep`)
/// `add_manual_targets`, `manual_target`, `load_from_file`, `save_up_hosts`,
/// `up_hosts_file`, `save_down_hosts`, `down_hosts_file`, `use_icmp`, `use_tcp`,
/// `tcp_ports`, `use_syn`, `syn_ports`, `use_ack`, `ack_ports`
///
/// ### HTTP Title Scanner (`scanners/http_title_scanner`)
/// `check_http`, `check_https`, `use_ports`, `ports`
///
/// ### HTTP Method Scanner (`scanners/http_method_scanner`)
/// `scheme`, `use_ports`, `ports`
///
/// ### Dir Brute (`scanners/dir_brute`)
/// `scan_mode`, `delay_ms`, `random_agent`, `custom_cookies`, `cookies`,
/// `use_https`, `base_path`, `template_name`, `template_file`, `sort_by`
///
/// ### Sequential Fuzzer (`scanners/sequential_fuzzer`)
/// `min_length`, `max_length`, `charset`, `custom_charset`, `encoding`,
/// `add_cookies`, `cookies`, `append_slash`, `template_name`, `template_file`, `target_url`
///
/// ### API Endpoint Scanner (`scanners/api_endpoint_scanner`)
/// `output_dir`, `use_spoofing`, `use_generic_payload`, `enable_delete`,
/// `enable_extended_methods`, `modules`, `enum_mode`, `id_start`, `id_end`,
/// `id_file`, `endpoint_source`, `base_path`, `endpoint_file`
///
/// ### IPMI Enum/Exploit (`scanners/ipmi_enum_exploit`)
/// `cidr`, `target`, `test_cipher_zero`, `test_anonymous`, `test_default_creds`,
/// `test_rakp_hash`, `continue_large_scan`, `destroy_confirm`
///
/// ### SSDP MSearch (`scanners/ssdp_msearch`)
/// `retries`, `search_target`
///
/// ### Sample Scanner (`scanners/sample_scanner`)
/// `check_http`, `check_https`
#[derive(Clone, Debug, Default)]
pub struct ModuleConfig {
    pub custom_prompts: HashMap<String, String>,
    pub api_mode: bool,
    /// Optional per-run timeout override (seconds, clamped 1..=86_400 by the
    /// scheduler). Scoped to this run so callers like MCP never need to mutate
    /// persistent global options.
    pub timeout_secs: Option<u64>,
}

impl ModuleConfig {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Global module config instance (API-provided configuration)
pub(crate) static MODULE_CONFIG: Lazy<Arc<RwLock<ModuleConfig>>> =
    Lazy::new(|| Arc::new(RwLock::new(ModuleConfig::new())));

/// Get a clone of the current module config.
/// Checks the task-local RunContext first (for concurrent API runs),
/// then falls back to the global MODULE_CONFIG.
pub(crate) fn get_module_config() -> ModuleConfig {
    // Try task-local context first (set by API handler per-request)
    match crate::context::RUN_CONTEXT.try_with(|ctx| ctx.config.clone()) {
        Ok(config) => return config,
        Err(e) => {
            tracing::trace!("no RunContext in scope ({e}); using global module config");
        }
    }
    // Fallback to global (for CLI/shell mode). A poisoned lock recovers the
    // inner config instead of silently downgrading to defaults — losing
    // `api_mode` here would flip prompt behaviour for the whole process.
    match MODULE_CONFIG.read() {
        Ok(g) => g.clone(),
        Err(poisoned) => {
            tracing::warn!("module config lock poisoned; recovering inner config");
            poisoned.into_inner().clone()
        }
    }
}

/// Get the per-request target from the task-local RunContext, if set.
/// Returns `None` in shell/CLI mode or when no context is active.
pub(crate) fn get_run_target() -> Option<String> {
    crate::context::RUN_CONTEXT
        .try_with(|ctx| ctx.target.clone())
        .ok()
        .flatten()
}

/// Resolve `~/.rustsploit`, failing closed when `$HOME` is unset rather than
/// falling back to the current working directory or shared `/tmp`.
pub(crate) fn rustsploit_home_dir() -> anyhow::Result<std::path::PathBuf> {
    let home = home::home_dir().ok_or_else(|| {
        anyhow!("$HOME is not set — refusing to fall back to the current directory or /tmp")
    })?;
    Ok(home.join(".rustsploit"))
}

/// The per-run results directory, created (0700) on first use.
/// Fails closed when `$HOME` is unset rather than falling back to `.`.
pub(crate) fn try_results_dir() -> anyhow::Result<std::path::PathBuf> {
    let dir = rustsploit_home_dir()?.join("results");
    std::fs::DirBuilder::new()
        .recursive(true)
        .create(&dir)
        .and_then(|_| {
            #[cfg(unix)]
            {
                // `DirBuilder::mode` only applies on creation; an inherited
                // world-readable `results/` must be tightened too, or a prior run's
                // permissions leak into this one's artefacts.
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            }
            #[cfg(not(unix))]
            {
                Ok(())
            }
        })
        .with_context(|| {
            format!(
                "Failed to create/secure results directory {}",
                dir.display()
            )
        })?;
    Ok(dir)
}
