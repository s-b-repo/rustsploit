// src/scheduler.rs
//
// Unified scheduler. Single entry point for running a `Module` against any
// `Target` shape (single, CIDR, file, multi, random) with hierarchical
// concurrency control, automatic finding routing into
// `LootStore`/`Workspace`/`events`, cancellation, and prompt-cache propagation.
//
// Replaces the three parallel mass-scan loops in
// `src/commands/mod.rs::dispatch_single_target` by collapsing them into one
// streaming engine. Legacy callers can still hit `dispatch_single_target`
// during migration; new code (CLI, shell, API, MCP) calls
// `scheduler::run` directly.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use colored::Colorize;
use tokio::sync::Semaphore;

use crate::module::{
    Finding, FindingKind, Module, ModuleCtx, ModuleOptions, ModuleOutcome, Target,
};

// ============================================================
// LIMITS
// ============================================================

/// Factory-default host cap for a random/full-internet sweep.
///
/// The full-sweep auto-bump (a bare `random` / `0.0.0.0` target with no
/// operator-set cap) only fires when the effective cap is STILL exactly this
/// factory value. A programmatic caller that passes a different cap (e.g.
/// 20_000) must have it honoured rather than silently overridden to the full
/// public-IPv4 count — which is why the bump test is an equality against this
/// constant, not a `>=` comparison (bug 1.12).
const DEFAULT_MAX_RANDOM_HOSTS: usize = 10_000;

/// Factory-default concurrency, surfaced in the "rejected stored value"
/// warnings (bug 1.28) so the operator knows what was used instead.
const DEFAULT_CONCURRENCY: usize = 50;

/// Factory-default per-target timeout in seconds (same warning purpose).
const DEFAULT_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Copy)]
pub struct SchedulerLimits {
    /// Max concurrent in-flight tasks.
    pub concurrency: usize,
    /// Per-target deadline in seconds.
    pub timeout_secs: u64,
    /// Max hosts when fanning out a `Target::Random`.
    pub max_random_hosts: usize,
    /// Optional pre-check port for random scans.
    pub precheck_port: Option<u16>,
    /// Refuse IPv6 ranges wider than this.
    pub ipv6_max_hosts: u128,
    /// Warn / prompt above this IPv4 host count.
    pub warn_threshold: u128,
    /// Skip hosts that look like honeypots.
    pub honeypot_detection: bool,
}

impl Default for SchedulerLimits {
    fn default() -> Self {
        Self {
            concurrency: DEFAULT_CONCURRENCY,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_random_hosts: DEFAULT_MAX_RANDOM_HOSTS,
            precheck_port: None,
            ipv6_max_hosts: 1u128 << 32,
            warn_threshold: 65_536,
            honeypot_detection: true,
        }
    }
}

/// Effective concurrency for a fan-out.
///
/// A zero-permit semaphore never grants a permit, so `concurrency = 0` makes
/// every mass scan hang forever with no output and no error — the producer
/// loop never even reaches the first host. The cancel token is the only thing
/// that can escape it, so the scan simply stops responding.
///
/// The operator picks the concurrency that fits their target set — there is no
/// *policy* ceiling. The only cap is `tokio::sync::Semaphore::MAX_PERMITS`
/// (`usize::MAX >> 3`): `Semaphore::new` asserts `permits <= MAX_PERMITS` and
/// panics above it, so an absurd value such as `setg concurrency <usize::MAX>`
/// would abort the process the moment any mass scan built its semaphore. Real
/// scans are unaffected (no operator sets billions of permits); this only
/// removes the crash on a physically impossible value.
fn effective_concurrency(requested: usize) -> usize {
    requested.clamp(1, tokio::sync::Semaphore::MAX_PERMITS)
}

/// Sanitise a caller-supplied `SchedulerLimits` at scheduler entry (I2).
///
/// `SchedulerLimits::from_global_options()` clamps `concurrency` to at least
/// one permit and `timeout_secs` to at least one second, but every other
/// caller (tests, the API, future call sites) can hand the scheduler a
/// zero-value struct: `concurrency = 0` builds a zero-permit semaphore that
/// never grants (every mass scan hangs forever with no output and no error,
/// escapable only by the cancel token) and `timeout_secs = 0` turns each host
/// into an instant-deadline failure. Clamp the same fields here so the whole
/// scheduler — not just the global-options path — is safe.
fn sanitise_limits(mut limits: SchedulerLimits) -> SchedulerLimits {
    limits.concurrency = effective_concurrency(limits.concurrency);
    limits.timeout_secs = limits.timeout_secs.clamp(1, 86_400);
    limits
}

/// Whether a `Target::Random` sweep should auto-bump its host cap from the
/// factory default to the full public-IPv4 count (bug 1.12).
///
/// The bump means "the operator never set a cap, and a full-internet sweep
/// target was entered, so scan every reachable public host". Bumping on
/// merely "current >= default" silently destroyed an explicitly-passed
/// programmatic cap (e.g. 20_000) — `SchedulerLimits::default()` writes
/// 10_000, so any non-default value is a deliberate choice and must survive.
/// An explicit `setg max_random_hosts` is honoured regardless of its value.
fn should_auto_bump_random_cap(current: usize, operator_set: bool) -> bool {
    !operator_set && current == DEFAULT_MAX_RANDOM_HOSTS
}

impl SchedulerLimits {
    /// Pull defaults from the active tenant's `global_options`, overlaid by
    /// any ephemeral per-run `ModuleConfig` values (`--config`, MCP/API).
    pub fn from_global_options() -> Self {
        let mut l = Self::default();
        let scope = crate::tenant::resolve();
        let opts = scope.global_options();
        let run_cfg = crate::config::get_module_config();
        let lookup = |key: &str| {
            run_cfg
                .custom_prompts
                .get(key)
                .cloned()
                .or_else(|| opts.try_get(key))
        };
        if let Some(v) = lookup("concurrency").or_else(|| lookup("threads")) {
            // An unparseable stored value used to silently fall back to the
            // default: the operator typed `setg concurrency turbo`, saw no
            // error, and ran at 50 threads forever. Surface the rejection
            // (bug 1.28).
            match v.parse::<usize>() {
                Ok(n) => {
                    // A zero-permit semaphore never grants, so `concurrency = 0`
                    // hangs every mass scan forever with no output and no
                    // error. Enforce a floor of 1 permit. There is deliberately
                    // NO upper ceiling here: mass scanning is a legitimate
                    // research workflow and the operator picks the concurrency
                    // that fits their target set.
                    l.concurrency = effective_concurrency(n);
                }
                Err(e) => crate::meprintln!(
                    "[!] Ignoring invalid `setg concurrency` value '{}': {e} — using default {}.",
                    v,
                    DEFAULT_CONCURRENCY
                ),
            }
        }
        // A per-run `ModuleConfig::timeout_secs` override (set by MCP/API
        // callers or `--config`) wins over persistent global options without
        // mutating them.
        if let Some(n) = run_cfg.timeout_secs {
            l.timeout_secs = n.clamp(1, 86_400);
        } else if let Some(v) = lookup("module_timeout").or_else(|| lookup("timeout")) {
            // Same swallow-and-default shape as concurrency above (bug 1.28):
            // `setg timeout 0` turned every api-mode single-target run and
            // every mass-scan host into an immediate `Duration::from_secs(0)`
            // deadline, each retried once (the "timed out" message is classified
            // as transient), so a sweep burned two instant failures per host and
            // produced nothing — with no diagnostic saying the value was
            // rejected.
            match v.parse::<u64>() {
                Ok(n) => l.timeout_secs = n.clamp(1, 86_400),
                Err(e) => crate::meprintln!(
                    "[!] Ignoring invalid `setg timeout` value '{}': {e} — using default {}s.",
                    v,
                    DEFAULT_TIMEOUT_SECS
                ),
            }
        }
        if let Some(v) = lookup("max_random_hosts") {
            match v.parse::<usize>() {
                Ok(n) => l.max_random_hosts = n,
                Err(e) => crate::meprintln!(
                    "[!] Ignoring invalid `setg max_random_hosts` value '{}': {e} — using default {}.",
                    v,
                    DEFAULT_MAX_RANDOM_HOSTS
                ),
            }
        }
        if let Some(v) = lookup("port") {
            match v.trim().parse::<u16>() {
                Ok(p) => l.precheck_port = Some(p),
                // A bad `setg port` would otherwise be silently ignored and
                // the operator would never know why the precheck used a
                // different port (bug 1.28).
                Err(e) => crate::meprintln!(
                    "[!] Ignoring invalid `setg port` value '{}': {e} — no precheck port configured.",
                    v.trim()
                ),
            }
        }
        if let Some(v) = lookup("honeypot_detection") {
            l.honeypot_detection = !matches!(
                v.to_lowercase().as_str(),
                "n" | "no" | "false" | "0" | "off" | "disabled"
            );
        }
        l
    }
}

// ============================================================
// STATS
// ============================================================

#[derive(Default)]
struct ScanStats {
    /// Hosts on which the module ran and returned `Ok` with `success == true`.
    success: AtomicUsize,
    /// Hosts on which the module errored or returned `success == false`.
    failed: AtomicUsize,
    /// Hosts skipped before the module ran (precheck miss / honeypot /
    /// already-processed checkpoint).
    skipped: AtomicUsize,
    /// Hosts on which the module actually ran (`success + failed`).
    processed: AtomicUsize,
    /// Total `Finding`s collected across all hosts. This — not `success` —
    /// is the count the operator cares about: "did the scan find anything?".
    hits: AtomicUsize,
    /// Every host the fan-out looked at this run, whether skipped or run.
    /// Drives progress feedback so it advances even when most hosts are
    /// precheck-skipped (the common case on random/sparse mass scans).
    considered: AtomicUsize,
    abort: AtomicBool,
    findings: tokio::sync::Mutex<Vec<Finding>>,
    /// Unix-millis timestamp of the last emitted progress line. Drives the
    /// stale-progress rescue in `tick`: on huge sweeps (e.g. a full-internet
    /// scan whose step is 10_000 hosts) the count-based step alone can mean
    /// many minutes between lines, so elapsed time also triggers emission.
    last_emit_ms: AtomicU64,
    /// Optional process-visible mirror of `considered`. The sweep-log entry
    /// written by `run_with_limits_shared` (outside this fan-out) reports the
    /// hosts examined, which lives inside this struct; mirroring it out keeps
    /// the log honest without widening `ScanStats`'s visibility.
    hosts_seen: Option<Arc<AtomicUsize>>,
    /// Second, upstream mirror for `Target::Multi` sub-runs (bug 1.36): a
    /// sub-target's own counter feeds ITS sweep-log entry, while this one
    /// keeps the top-level multi sweep's entry honest. Without it
    /// `fanout_multi` discarded its mirror entirely and every multi sweep
    /// logged "0 hosts examined".
    hosts_seen_parent: Option<Arc<AtomicUsize>>,
}

/// Minimum wall-clock gap before the stale-progress rescue emits a line.
const PROGRESS_STALE_MS: u64 = 15_000;

/// Concurrency ceiling applied to modules that declare themselves unsuitable
/// for high concurrency (`safe_for_high_concurrency: false`) when the operator
/// has not set `setg concurrency` explicitly.
const GENTLE_DEFAULT_CONCURRENCY: usize = 8;

/// Millis since the Unix epoch; 0 when the clock is before the epoch (which
/// only degrades progress pacing, never correctness).
fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Point-in-time view of a running scan's counters.
struct StatsSnapshot {
    processed: usize,
    success: usize,
    failed: usize,
    skipped: usize,
    hits: usize,
    considered: usize,
}

impl ScanStats {
    /// Build stats that mirror their host count into one or two shared
    /// counters, so callers outside the fan-out (the sweep log) can report
    /// what was examined. A `Target::Multi` sub-run supplies both its own
    /// counter (for its own sweep-log entry) and the top-level counter (for
    /// the parent multi sweep's entry).
    fn with_hosts_mirror(
        hosts_seen: Arc<AtomicUsize>,
        hosts_seen_parent: Option<Arc<AtomicUsize>>,
    ) -> Self {
        Self {
            hosts_seen: Some(hosts_seen),
            hosts_seen_parent,
            ..ScanStats::default()
        }
    }

    async fn record(&self, outcome: Result<ModuleOutcome>) -> bool {
        match outcome {
            Ok(out) => {
                if out.success {
                    self.success.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.failed.fetch_add(1, Ordering::Relaxed);
                }
                if !out.findings.is_empty() {
                    self.hits.fetch_add(out.findings.len(), Ordering::Relaxed);
                    // Await the lock instead of try_lock-and-drop: dropping a
                    // host's findings while still counting them as hits made
                    // the summary report hits that were neither listed nor
                    // stored. The lock is only ever held briefly, so awaiting
                    // costs nothing here.
                    self.findings.lock().await.extend(out.findings);
                }
                false
            }
            Err(e) => {
                tracing::warn!("module run failed: {e:#}");
                self.failed.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    /// Record the outcome AND print live per-IP hit reports so the operator
    /// sees findings in real time during a mass scan instead of only at the
    /// final summary. Called from every fan-out spawned task.
    async fn record_and_report(&self, outcome: Result<ModuleOutcome>, target: &str) -> bool {
        // Print findings live before they're locked away in the Mutex.
        match &outcome {
            Err(e) => {
                tracing::debug!(
                    "record_and_report: host {target} errored ({e:#}); record() will count it"
                );
            }
            Ok(out) => {
                for f in &out.findings {
                    let prefix = match f.kind {
                        FindingKind::Vulnerable => "[+]".green(),
                        FindingKind::Credential => "[*]".green(),
                        FindingKind::OpenPort => "[o]".cyan(),
                        FindingKind::Banner => "[b]".dimmed(),
                        FindingKind::Note => "[n]".dimmed(),
                    };
                    crate::mprintln!("{} {}: {}", prefix, target, f.message);
                }
            }
        }
        self.record(outcome).await
    }

    fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            processed: self.processed.load(Ordering::Relaxed),
            success: self.success.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            skipped: self.skipped.load(Ordering::Relaxed),
            hits: self.hits.load(Ordering::Relaxed),
            considered: self.considered.load(Ordering::Relaxed),
        }
    }

    /// Count one host as examined (skipped or run) and report whether a
    /// progress line should be emitted now: the first host, every `step`
    /// hosts, OR whenever `PROGRESS_STALE_MS` has passed since the last line.
    /// The time-based rescue keeps feedback alive on huge sweeps where the
    /// count-based step alone would look frozen (e.g. ~10 minutes between
    /// lines on a full-internet scan at modest throughput). Called at the
    /// very top of each spawned task — *before* any precheck — so feedback
    /// keeps moving on sparse/random ranges where the vast majority of hosts
    /// never reach the module.
    fn tick(&self, step: usize) -> Option<usize> {
        let n = self.considered.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(ref mirror) = self.hosts_seen {
            mirror.fetch_add(1, Ordering::Relaxed);
        }
        // Keep the enclosing multi sweep's counter in step (bug 1.36).
        if let Some(ref mirror) = self.hosts_seen_parent {
            mirror.fetch_add(1, Ordering::Relaxed);
        }
        if n == 1 || step == 0 || n.is_multiple_of(step) {
            self.last_emit_ms.store(unix_millis(), Ordering::Release);
            return Some(n);
        }
        // Stale-progress rescue: emit if nothing was printed recently. The
        // compare_exchange arbitrates between concurrent tasks so exactly
        // one of them claims the emission slot.
        let now = unix_millis();
        let last = self.last_emit_ms.load(Ordering::Acquire);
        if now.saturating_sub(last) >= PROGRESS_STALE_MS
            && self
                .last_emit_ms
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            return Some(n);
        }
        None
    }
}

/// Choose a progress-report interval so a scan emits a sane number of lines
/// regardless of size: ~tens-to-hundreds of updates rather than one-per-host
/// (spam) or one-per-100k (looks frozen).
fn progress_step_for(total: u128) -> usize {
    if total > 10_000_000 {
        10_000
    } else if total > 100_000 {
        1_000
    } else if total > 1_000 {
        100
    } else if total > 100 {
        25
    } else {
        10
    }
}

/// Format the shared progress line used by every fan-out so the operator
/// always sees the one number that matters — `hits` — alongside throughput.
fn progress_line(considered: usize, total: u128, s: &StatsSnapshot) -> String {
    let pct = if total > 0 {
        // Shared percent helper (also drops the ad-hoc `as f64` casts). `total`
        // is u128 for theoretical IPv6 ranges; saturate to u64 for the ratio.
        let done = u64::try_from(considered).unwrap_or(u64::MAX);
        let tot = u64::try_from(total).unwrap_or(u64::MAX);
        format!(" ({:.1}%)", crate::utils::stats::percent(done, tot))
    } else {
        String::new()
    };
    format!(
        "[*] Progress: {}/{}{} examined | {} hits | {} ran ({} ok / {} err) | {} skipped",
        considered, total, pct, s.hits, s.processed, s.success, s.failed, s.skipped
    )
}

// ============================================================
// PUBLIC ENTRY POINTS
// ============================================================

/// Run a module against a target with limits pulled from `global_options`.
///
/// `module_path` is the canonical `category/name` path of the module being
/// run, as resolved by the dispatcher (`commands::run_module`). It is used
/// verbatim for rate-limit buckets, loot attribution, and checkpoints;
/// pass `""` only when the path is genuinely unknown (direct library use),
/// in which case a best-effort reverse lookup by display name is performed.
/// The reverse lookup mis-attributes when two modules share a display name,
/// so callers that know the path must always supply it.
pub async fn run(
    module: Arc<dyn Module>,
    target: Target,
    options: ModuleOptions,
    verbose: bool,
    module_path: &str,
) -> Result<ModuleOutcome> {
    run_with_limits(
        module,
        target,
        options,
        verbose,
        SchedulerLimits::from_global_options(),
        module_path,
    )
    .await
}

pub async fn run_with_limits(
    module: Arc<dyn Module>,
    target: Target,
    options: ModuleOptions,
    verbose: bool,
    limits: SchedulerLimits,
    module_path: &str,
) -> Result<ModuleOutcome> {
    run_with_limits_shared(
        module,
        target,
        options,
        verbose,
        limits,
        None,
        None,
        module_path,
    )
    .await
}

/// Internal entry that accepts an optional parent-shared semaphore so a
/// `fanout_multi` invocation can prevent its sub-targets' fan-outs from
/// each opening their own concurrency budget. When `shared_sem` is `None`
/// (top-level call), each fan-out function creates its own.
///
/// `parent_hosts_seen` carries the enclosing `Target::Multi` sweep's examined
/// host counter (bug 1.36): the sub-run keeps its own counter for its own
/// sweep-log entry while mirroring into the parent's, so the top-level multi
/// entry stops reporting zero hosts examined.
fn run_with_limits_shared(
    module: Arc<dyn Module>,
    target: Target,
    options: ModuleOptions,
    verbose: bool,
    mut limits: SchedulerLimits,
    shared_sem: Option<Arc<Semaphore>>,
    parent_hosts_seen: Option<Arc<AtomicUsize>>,
    module_path_arg: &str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ModuleOutcome>> + Send + '_>> {
    // A recursive async fn (`fanout_multi` -> this -> `fanout_multi`) cannot
    // have its future's Send-ness proven through the cycle: rustc evaluates
    // the cyclic auto-trait check inductively and reports the outermost
    // spawn as non-Send with no actionable frame. Returning a boxed
    // `dyn Future + Send` breaks the type cycle at the recursion point — the
    // trait object's declared Send makes the cyclic check co-inductive and
    // the bound is enforced HERE, at the coercion, where any real offender
    // would be named precisely.
    Box::pin(async move {
        // Sanitise the caller's limits before anything reads them (I2). This is
        // recursive (via `fanout_multi`), so it re-clamps on every sub-call —
        // idempotent, and it means a sub-target built from raw global options
        // can't smuggle a zero-permit semaphore back in.
        limits = sanitise_limits(limits);
        // Only the top-level call owns the module's lifecycle: `pre_check` and
        // `cleanup` run once per OPERATOR RUN, not once per sub-target. The
        // function is recursive through `fanout_multi`, so gating on the presence
        // of a shared semaphore (the marker of a sub-call) is what keeps a Multi
        // target from firing them N+1 times (bug 1.4).
        let is_sub_call = shared_sem.is_some();
        let cancel = match crate::context::cancellation_token() {
            Some(t) => t,
            None => tokio_util::sync::CancellationToken::new(),
        };
        let tenant_id = crate::context::current_tenant_id();
        let module_path = if module_path_arg.is_empty() {
            current_module_path(module.as_ref())
        } else {
            module_path_arg.to_string()
        };
        // Snapshot the ACTIVE module config once, before fan-out. The per-host
        // tasks below are spawned onto the tokio runtime where task-locals do
        // NOT propagate, so without this they would fall back to the process
        // global — losing api_mode and API-supplied custom_prompts for every
        // mass-scan host (single-target runs scope the real config and were
        // unaffected, which made the inconsistency hard to spot).
        let module_config = crate::config::get_module_config();

        // A module that drives the LOCAL Bluetooth radio — or that works purely
        // on local state — has no network host to attack: its target is a device
        // address (or nothing at all). The framework must therefore
        //   * never fan it out across a mass target. `0.0.0.0` is the operator's
        //     alias for the full-internet sweep, so a radio module used to
        //     answer "Random mass scan: 'WPair — Fast Pair Exploit' will probe
        //     public hosts across the whole Internet" — a sweep over 3.6 billion
        //     hosts for a module that never opens a socket, and for an
        //     interactive one a REPL per host; and
        //   * never hand it an IP address it can never connect to.
        //
        // This is enforced here, in the scheduler, so the shell, the CLI, the
        // API and the MCP server all behave identically.
        let target_kind = module.capabilities().effective_target_kind();
        let target = match target_kind {
            crate::module::TargetKind::Network => target,
            crate::module::TargetKind::Radio => {
                if target.is_mass() {
                    anyhow::bail!(
                        "'{}' drives the LOCAL Bluetooth radio and cannot be fanned out across a \
                     mass target ({}). Target a single device instead — e.g. \
                     'set target AA:BB:CC:DD:EE:FF' or 'setg target_mac <MAC>' — or run it \
                     with no target to work on every device in range.",
                        module.info().name,
                        target.as_legacy_str()
                    );
                }
                let single = match target.as_single() {
                    Some(s) => s,
                    None => "",
                };
                if !single.is_empty() && !crate::utils::is_mac_addr(single) {
                    crate::meprintln!(
                        "[!] '{}' targets a Bluetooth device — '{single}' is not a device address, \
                     ignoring it. Use 'set target AA:BB:CC:DD:EE:FF' or 'setg target_mac <MAC>'.",
                        module.info().name
                    );
                    crate::module::Target::Single(String::new())
                } else {
                    target
                }
            }
            crate::module::TargetKind::Local => {
                // A local-state module has no target at all, so there is nothing
                // to refuse: the target is simply dropped (a mass target included
                // — "everything" is not a thing a capture file can be).
                if let Some(single) = target.as_single()
                    && !single.is_empty()
                {
                    crate::meprintln!(
                        "[!] '{}' works on local state — ignoring network target '{single}'.",
                        module.info().name
                    );
                }
                crate::module::Target::Single(String::new())
            }
        };

        // Interactive modules own their lifetime (REPL / long-lived session).
        // Fanning them out per-host across a mass target would run one REPL per
        // host against batch defaults — refuse up front instead.
        if module.capabilities().interactive && target.is_mass() {
            anyhow::bail!(
                "'{}' is an interactive module and cannot be fanned out across a mass target \
             ({:?}). Set a single host as the target instead.",
                module.info().name,
                target.as_legacy_str()
            );
        }

        let cleanup_target = target
            .as_single()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "mass-scan".to_string());

        // Capability pre-flight, before anything is dispatched:
        //
        // * `requires_root` — refuse once, here, instead of failing identically
        //   on every host (a mass fan-out would otherwise emit thousands of the
        //   same "permission denied" for raw-socket modules).
        // * `safe_for_high_concurrency: false` — a module that declares itself
        //   fragile gets a gentle concurrency default unless the operator set
        //   `setg concurrency` explicitly.
        let caps = module.capabilities();
        if caps.requires_root && !crate::utils::is_root() {
            anyhow::bail!(
                "'{}' requires root (raw sockets / ICMP) — re-run as root (sudo).",
                module.info().name
            );
        }
        if !caps.safe_for_high_concurrency
            && !crate::tenant::resolve()
                .global_options()
                .try_get("concurrency")
                .is_some()
        {
            // Gentle default for self-declared fragile modules; the operator can
            // always override with `setg concurrency <n>`.
            let gentle = limits.concurrency.min(GENTLE_DEFAULT_CONCURRENCY);
            if gentle < limits.concurrency {
                crate::mprintln!(
                "{}",
                format!(
                    "[*] '{}' declares itself unsuitable for high concurrency — defaulting to {} concurrent tasks (`setg concurrency <n>` to override).",
                    module.info().name, gentle
                )
                .dimmed()
            );
            }
            limits.concurrency = gentle;
        }

        // Refresh the rate limiter from the current options at the start of each
        // top-level scan (not for `fanout_multi` sub-targets, which pass a shared
        // semaphore) so a `setg target_rps` / `setg module_rps` changed since the
        // last run actually takes effect instead of being pinned to the values the
        // process-global limiter was first built with.
        if shared_sem.is_none() {
            crate::rate_limit::shared().reload().await;
        }

        // Pre-flight: validate options once before fan-out so the operator
        // sees one error instead of N identical errors across N hosts.
        // Top-level only (bug 1.4): under `fanout_multi` this fired once per
        // sub-target, so a comma-list of three hosts pre-checked four times.
        if !is_sub_call {
            let mut precheck_ctx = ModuleCtx::new(target.clone());
            precheck_ctx.options = options.clone();
            precheck_ctx.cancel = cancel.clone();
            precheck_ctx.tenant_id = tenant_id.clone();
            precheck_ctx.verbose = verbose;
            precheck_ctx.module_path = module_path.clone();
            if let Err(e) = module.pre_check(&precheck_ctx).await {
                crate::meprintln!("[!] Pre-flight check failed: {e:#}");
                return Err(e);
            }
            drop(precheck_ctx);
        }

        // If no explicit `setg port` was given, fall back to the module's
        // declared default_port so mass-scan pre-checks can skip hosts that
        // don't have the service port open.
        let limits = {
            let mut l = limits;
            if l.precheck_port.is_none() {
                l.precheck_port = module.info().default_port;
            }
            // Full-sweep cap consistency: a literal `0.0.0.0/0` / `random` target
            // entered directly (e.g. `use <mod>; run`) never passes through the
            // shell's `setg target` handler, so without this it would silently fall
            // back to the scheduler default of 10_000 — while `setg target 0.0.0.0`
            // auto-bumps to the full public-IPv4 count. Normalise both paths: when
            // the operator hasn't set a DIFFERENT value (i.e. current value still
            // equals the factory default), a full sweep means every reachable public
            // host. An explicit `setg max_random_hosts` to a non-default value is
            // always honoured. The advisory + confirmation gate still runs.
            if matches!(target, Target::Random) {
                let current = l.max_random_hosts;
                // Auto-bump only when the operator never changed the default
                // (10_000) AND the value is still exactly that default. An explicit
                // `setg max_random_hosts` is detected by the key existing in
                // persistent global_options; a caller-supplied non-default
                // `SchedulerLimits` (e.g. a programmatic 20_000) is detected by the
                // value itself. Both are honoured (bug 1.12).
                let operator_set = crate::tenant::resolve()
                    .global_options()
                    .try_get("max_random_hosts")
                    .is_some();
                if should_auto_bump_random_cap(current, operator_set) {
                    l.max_random_hosts = crate::utils::cyclic::total_public_ipv4_count() as usize;
                }
            }
            l
        };

        // Plan mode (`--plan`): harvest the module's options exactly as a mass
        // scan does, print what WOULD run, and dispatch nothing. This reuses the
        // prompt-harvest phase the fan-outs already call, so a plan sees the same
        // resolved options the real run would.
        if crate::config::GLOBAL_CONFIG.plan_mode() {
            if should_pre_batch_prompt(&crate::config::get_module_config()) {
                pre_batch_prompt(
                    &module,
                    &options,
                    cancel.clone(),
                    tenant_id.clone(),
                    &module_path,
                )
                .await?;
            }
            print_scan_plan(&module, &target, &limits).await;
            let mut outcome = ModuleOutcome::ok();
            outcome.findings.push(Finding {
                target: target.as_legacy_str(),
                kind: FindingKind::Note,
                message: "Dry-run plan only — no hosts were dispatched (--plan)".to_string(),
                data: None,
            });
            return Ok(outcome);
        }

        // Mass-scan fan-out is universal: every module gets fanned out per host
        // for Cidr/Multi/File/Random, sees `Target::Single` inside `run()`.
        //
        // Accountability trail: every mass sweep is logged (start + finish) to the
        // tenant's `sweeps.log`, with host/finding counts and wall-clock, so an
        // engagement can be reconstructed afterwards instead of living in
        // console scrollback. See `utils::sweeplog`.
        let sweep_started = std::time::Instant::now();
        // Clones for the cleanup hook, taken BEFORE the fan-out match below moves
        // the originals. The old code handed cleanup a fresh-token `ModuleCtx`
        // with default options, so a cleanup that read `ctx.options` (or needed to
        // observe cancellation) silently saw the wrong state (bug 1.39).
        let cleanup_options = options.clone();
        let cleanup_cancel = cancel.clone();
        let sweep_is_mass = target.is_mass();
        // This run's OWN examined-host counter (for its sweep-log entries). A
        // `Target::Multi` sub-run additionally mirrors every host into the
        // parent's counter via `hosts_seen_parent`, so each sweep-log entry stays
        // honest about its own scope (bug 1.36).
        let hosts_seen = Arc::new(AtomicUsize::new(0));
        // Labels captured before `target`/`module_path` are moved into the
        // fan-out, so the finish entry can describe the same sweep.
        let sweep_module_label = module_path.clone();
        let sweep_target_label = target.as_legacy_str();
        if sweep_is_mass {
            crate::utils::sweeplog::record(
                "start",
                &sweep_module_label,
                &sweep_target_label,
                0,
                0,
                None,
            )
            .await;
        }
        let outcome = match target.clone() {
            Target::Single(_) => {
                fanout_single(
                    FanoutParams {
                        module: module.clone(),
                        target,
                        options,
                        cancel,
                        tenant_id: tenant_id.clone(),
                        limits,
                        module_path: module_path.clone(),
                        config: module_config.clone(),
                        hosts_seen: hosts_seen.clone(),
                        hosts_seen_parent: parent_hosts_seen.clone(),
                    },
                    verbose,
                )
                .await
            }
            Target::Cidr(_) => {
                fanout_cidr(
                    FanoutParams {
                        module: module.clone(),
                        target,
                        options,
                        cancel,
                        tenant_id: tenant_id.clone(),
                        limits,
                        module_path: module_path.clone(),
                        config: module_config.clone(),
                        hosts_seen: hosts_seen.clone(),
                        hosts_seen_parent: parent_hosts_seen.clone(),
                    },
                    shared_sem.clone(),
                )
                .await
            }
            Target::File(_) => {
                fanout_file(
                    FanoutParams {
                        module: module.clone(),
                        target,
                        options,
                        cancel,
                        tenant_id: tenant_id.clone(),
                        limits,
                        module_path: module_path.clone(),
                        config: module_config.clone(),
                        hosts_seen: hosts_seen.clone(),
                        hosts_seen_parent: parent_hosts_seen.clone(),
                    },
                    shared_sem.clone(),
                )
                .await
            }
            Target::Multi(_) => {
                fanout_multi(
                    FanoutParams {
                        module: module.clone(),
                        target,
                        options,
                        cancel,
                        tenant_id: tenant_id.clone(),
                        limits,
                        module_path: module_path.clone(),
                        config: module_config.clone(),
                        hosts_seen: hosts_seen.clone(),
                        hosts_seen_parent: parent_hosts_seen.clone(),
                    },
                    verbose,
                )
                .await
            }
            // `0.0.0.0/0` / `random` honour `setg scan_order sequential` so an
            // operator can flip the full-internet sweep between random and in-order.
            Target::Random => {
                if scan_order_is_sequential() {
                    fanout_sequential(SequentialSweep {
                        start: crate::module::FIRST_PUBLIC_IPV4,
                        module: module.clone(),
                        options,
                        cancel,
                        tenant_id: tenant_id.clone(),
                        limits,
                        module_path: module_path.clone(),
                        shared_sem: shared_sem.clone(),
                        config: module_config.clone(),
                        hosts_seen: hosts_seen.clone(),
                        hosts_seen_parent: parent_hosts_seen.clone(),
                    })
                    .await
                } else {
                    fanout_random(RandomSweep {
                        module: module.clone(),
                        options,
                        cancel,
                        tenant_id: tenant_id.clone(),
                        limits,
                        module_path: module_path.clone(),
                        shared_sem: shared_sem.clone(),
                        config: module_config.clone(),
                        hosts_seen: hosts_seen.clone(),
                        hosts_seen_parent: parent_hosts_seen.clone(),
                    })
                    .await
                }
            }
            Target::Sequential(start) => {
                fanout_sequential(SequentialSweep {
                    start,
                    module: module.clone(),
                    options,
                    cancel,
                    tenant_id: tenant_id.clone(),
                    limits,
                    module_path: module_path.clone(),
                    shared_sem: shared_sem.clone(),
                    config: module_config.clone(),
                    hosts_seen: hosts_seen.clone(),
                    hosts_seen_parent: parent_hosts_seen.clone(),
                })
                .await
            }
        };

        // Cleanup runs whether the fan-out succeeded or failed so modules
        // can release resources (connections, temp files) unconditionally.
        //
        // Top-level only (bug 1.4): under `fanout_multi` this fired once per
        // sub-target. It also gets the RUN'S cancel token and resolved options
        // rather than a fresh-token, default-options context (bug 1.39), so a
        // module that reads `ctx.options` during cleanup sees the same values it
        // just ran with, and it is wrapped in a timeout so a hanging cleanup hook
        // cannot wedge the whole dispatch path.
        if !is_sub_call {
            let fallback = ModuleOutcome::fail();
            let out = match outcome {
                Ok(ref o) => o,
                Err(ref e) => {
                    crate::meprintln!("[!] Fan-out failed: {e:#}");
                    &fallback
                }
            };
            let mut cleanup_ctx = ModuleCtx::new(Target::Single(cleanup_target));
            cleanup_ctx.options = cleanup_options;
            cleanup_ctx.cancel = cleanup_cancel;
            cleanup_ctx.tenant_id = tenant_id;
            cleanup_ctx.verbose = verbose;
            cleanup_ctx.module_path = module_path;
            cleanup_ctx.batch_mode = crate::utils::is_batch_mode();
            cleanup_ctx.prompt_cache = Some(crate::context::new_prompt_cache());
            let cleanup_deadline = Duration::from_secs(limits.timeout_secs.max(5));
            let cleanup_res =
                tokio::time::timeout(cleanup_deadline, module.cleanup(&cleanup_ctx, out)).await;
            if let Err(elapsed) = cleanup_res {
                // `timeout`'s only error variant IS Elapsed; bind it and surface it
                // rather than matching on the (private-constructor) type.
                crate::meprintln!(
                    "[!] Cleanup hook timed out after {}s ({elapsed}) — module resources may not be released.",
                    cleanup_deadline.as_secs()
                );
            }
        }

        // Close the sweep-log entry: hosts examined, findings produced, wall time.
        if sweep_is_mass {
            let findings = match &outcome {
                Ok(o) => o.findings.len(),
                Err(e) => {
                    tracing::debug!("sweep-log finish: fan-out errored, logging 0 findings: {e:#}");
                    0
                }
            };
            crate::utils::sweeplog::record(
                "finish",
                &sweep_module_label,
                &sweep_target_label,
                hosts_seen.load(Ordering::Relaxed),
                findings,
                Some(sweep_started),
            )
            .await;
        }

        outcome
    })
}

/// Resolve a `&dyn Module` back to its registered `category/name` path.
/// Used by the scheduler to populate `ModuleCtx::module_path` so the rate
/// limiter and finding-routing know which entry produced a given outcome.
fn current_module_path(module: &dyn Module) -> String {
    let info_name = module.info().name;
    // Cache: module_path is static per module type, compute once.
    static PATH_CACHE: std::sync::LazyLock<std::sync::Mutex<HashMap<String, String>>> =
        std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
    {
        let cache = PATH_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cache.get(&info_name) {
            return cached.clone();
        }
    }
    for entry in crate::module::registered() {
        if (entry.factory)().info().name == info_name {
            let path = format!("{}/{}", entry.category.as_str(), entry.name);
            PATH_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(info_name, path.clone());
            return path;
        }
    }
    info_name
}

/// One initial attempt plus a single retry per host. Bounded so a transient
/// blip is absorbed without doubling the wall-clock of a full sweep.
const MAX_HOST_ATTEMPTS: usize = 2;

/// Classify an error as a transient network condition worth one retry. A closed
/// port (`ConnectionRefused`) or a non-IO module error (e.g. "target not
/// affected") is terminal, so a mass scan never wastes a retry on a host that
/// simply does not run the service.
fn is_transient_error(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            if matches!(
                io.kind(),
                ErrorKind::TimedOut
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            ) {
                return true;
            }
        }
    }
    // The per-host deadline wrapper produces an anyhow error (not an io::Error)
    // whose message starts with "timed out".
    err.to_string().contains("timed out")
}

/// Run a module against one host with bounded retry on transient failures, then
/// return the outcome for the caller to record. A transient error is retried up
/// to `MAX_HOST_ATTEMPTS` with a short backoff; any other error returns
/// immediately. Either way a single host never aborts the surrounding mass-scan
/// loop — the caller records the outcome and continues to the next host.
async fn run_host_with_retry(
    module: &Arc<dyn Module>,
    ctx: &ModuleCtx,
    per_host_timeout: Option<Duration>,
) -> Result<ModuleOutcome> {
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let res = match per_host_timeout {
            Some(d) => match tokio::time::timeout(d, module.run(ctx)).await {
                Ok(r) => r,
                Err(e) => Err(anyhow::anyhow!("timed out: {e}")),
            },
            None => module.run(ctx).await,
        };
        match res {
            Ok(outcome) => return Ok(outcome),
            Err(e) => {
                if attempt < MAX_HOST_ATTEMPTS && !ctx.is_cancelled() && is_transient_error(&e) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                return Err(e);
            }
        }
    }
}

// ============================================================
// FAN-OUT
// ============================================================

/// Shared parameters for all fanout dispatch functions.
struct FanoutParams {
    module: Arc<dyn Module>,
    target: Target,
    options: ModuleOptions,
    cancel: tokio_util::sync::CancellationToken,
    tenant_id: Option<String>,
    limits: SchedulerLimits,
    module_path: String,
    /// Snapshot of the active `ModuleConfig` taken before fan-out. Spawned
    /// per-host tasks must scope this explicitly: tokio task-locals do not
    /// cross `tokio::spawn`, so without it each host loses api_mode and any
    /// API-supplied custom_prompts and silently falls back to process globals.
    config: crate::config::ModuleConfig,
    /// Mirror of this fan-out's examined-host count, so the caller outside
    /// the fan-out (the sweep log) can report it.
    hosts_seen: Arc<AtomicUsize>,
    /// Upstream mirror: the enclosing `Target::Multi` sweep's counter, when
    /// this run IS a multi sub-target. Keeps the top-level sweep-log entry
    /// honest instead of always zero (bug 1.36).
    hosts_seen_parent: Option<Arc<AtomicUsize>>,
    // (The `OUTPUT_BUFFER` snapshot that used to live here is gone:
    // `utils::spawn::spawn_scoped_joinset` captures the parent's task-locals
    // itself, so no fan-out has to hand-roll the re-scope any more.)
}

async fn fanout_single(params: FanoutParams, verbose: bool) -> Result<ModuleOutcome> {
    let FanoutParams {
        module,
        target,
        options,
        cancel,
        tenant_id,
        limits,
        module_path,
        config: _,
        hosts_seen: _,
        hosts_seen_parent: _,
    } = params;
    let host = target.as_single().unwrap_or("").to_string();
    // The honeypot probe is a TCP port scan. It is meaningless for a module
    // that drives the local radio or works on local state: its "target" is a
    // device address (or nothing), so every one of the port lookups would be a
    // DNS miss against a name that does not exist.
    let honeypot_probe =
        limits.honeypot_detection && module.capabilities().effective_target_kind().is_network();
    if honeypot_probe {
        let verdict = crate::utils::network::honeypot_verdict(&host).await;
        if verdict.is_honeypot {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] Target {} appears to be a honeypot ({}) — skipping",
                    host, verdict.reason
                )
                .red()
                .bold()
            );
            // Report the skip distinctly (bug 1.34): a plain
            // `ModuleOutcome::ok()` made "operator chose a honeypot" look like
            // a clean scan of nothing. Surface it as a failed run carrying a
            // Note finding so the shell, the API event and the background job
            // can all tell "nothing ran" from "ran and found nothing". The note
            // is routed below so it shows up in workspace/events too.
            let outcome = ModuleOutcome {
                success: false,
                findings: vec![Finding {
                    target: host.clone(),
                    kind: FindingKind::Note,
                    message: format!(
                        "Honeypot suspected ({}) — target skipped by scheduler",
                        verdict.reason
                    ),
                    data: None,
                }],
            };
            if let Some(c) = crate::context::scan_counters() {
                c.total.fetch_add(1, Ordering::Relaxed);
                c.failed.fetch_add(1, Ordering::Relaxed);
            }
            route_findings(&outcome, module.as_ref()).await;
            return Ok(outcome);
        }
    }
    let mut ctx = ModuleCtx::new(target);
    ctx.options = options;
    ctx.cancel = cancel;
    ctx.tenant_id = tenant_id;
    ctx.verbose = verbose;
    ctx.module_path = module_path;
    // The per-target deadline is a MASS-SCAN safeguard: when fanning out across
    // many hosts, one slow/hung host must not starve the scan. For a SINGLE,
    // deliberately-chosen target it is actively harmful:
    //   * interactive modules (wpair's REPL) own their own session lifetime, and
    //   * any module that prompts the operator inside run() (e.g. asyncssh's
    //     "Username to impersonate") gets killed the moment the human takes
    //     longer than the deadline to type. Worse, that prompt is a blocking
    //     `spawn_blocking` stdin read which cannot be cancelled — killing the
    //     run orphans the reader thread, which then races the shell for the next
    //     line (the "lag after error" + corrupted REPL input).
    //
    // Enforce the deadline only when there is NO human at the console to answer
    // prompts or hit Ctrl-C — i.e. an API/MCP/background run (api_mode), or a
    // scripted/piped CLI run whose stdin is not a terminal. In those contexts
    // cfg_prompt_* resolves from options/defaults (it never blocks on a real
    // keyboard) and the run must stay bounded so it can't hang a request or a
    // script. An interactive console (stdin is a TTY) is exempt: the operator
    // chose this single target, can watch it, and can interrupt it — and a
    // prompt blocking on the keyboard must never count against a deadline.
    // Interactive modules (wpair's REPL) are always exempt. Mass-scan fan-out
    // paths keep their own per-host timeouts (fanout_cidr/_file/_random).
    let no_console_operator =
        crate::config::get_module_config().api_mode || !std::io::stdin().is_terminal();
    let enforce_deadline = !module.capabilities().interactive && no_console_operator;
    let outcome = if enforce_deadline {
        tokio::time::timeout(Duration::from_secs(limits.timeout_secs), module.run(&ctx))
            .await
            .map_err(|e| {
                anyhow::anyhow!("Module timed out after {}s: {e}", limits.timeout_secs)
            })??
    } else {
        module.run(&ctx).await?
    };
    // Publish single-target progress to the job's scan counters (if any).
    // `fetch_add`, not `store` (bug 1.35): under `fanout_multi` each sub-target
    // ran one host and stored 1, so the last sub-target's value won and the
    // job reported one host examined no matter how many ran. Adding keeps the
    // aggregate across sub-targets (and is identical for a single run).
    if let Some(c) = crate::context::scan_counters() {
        c.total.fetch_add(1, Ordering::Relaxed);
        if outcome.success {
            c.succeeded.fetch_add(1, Ordering::Relaxed);
        } else {
            c.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    route_findings(&outcome, module.as_ref()).await;
    Ok(outcome)
}

async fn fanout_cidr(
    params: FanoutParams,
    shared_sem: Option<Arc<Semaphore>>,
) -> Result<ModuleOutcome> {
    let FanoutParams {
        module,
        target,
        options,
        cancel,
        tenant_id,
        limits,
        module_path,
        config: module_config,
        hosts_seen,
        hosts_seen_parent,
    } = params;
    let cidr = match &target {
        Target::Cidr(s) => s.clone(),
        // Reachable only via an internal dispatch bug; surface it as a clean
        // error rather than panicking the process (and it clears the no-panic gate).
        _ => anyhow::bail!("internal error: fanout_cidr called with non-Cidr target"),
    };
    let network = crate::utils::parse_subnet(&cidr)?;
    let host_count = crate::utils::subnet_host_count(&network);

    if host_count <= 1 {
        let single = Target::Single(network.network().to_string());
        return run_with_limits_shared(
            module,
            single,
            options,
            false,
            limits,
            shared_sem,
            hosts_seen_parent,
            &module_path,
        )
        .await;
    }
    if network.is_ipv6() && host_count > limits.ipv6_max_hosts {
        anyhow::bail!(
            "IPv6 subnet {} expands to {} hosts — too wide. Use a narrower prefix.",
            network,
            host_count
        );
    }
    if host_count > limits.warn_threshold {
        let est_secs = (host_count / (limits.concurrency.max(1) as u128))
            .saturating_mul(limits.timeout_secs as u128);
        let est = if est_secs > 86_400 {
            format!("{:.1} days", est_secs as f64 / 86_400.0)
        } else if est_secs > 3600 {
            format!("{:.1} hours", est_secs as f64 / 3600.0)
        } else {
            format!("{} minutes", est_secs / 60)
        };
        crate::mprintln!(
            "{}",
            format!(
                "[!] Large scan: {} expands to {} hosts (worst-case ~{} at concurrency {})",
                network, host_count, est, limits.concurrency
            )
            .yellow()
            .bold()
        );
        let cfg = crate::config::get_module_config();
        if !cfg.api_mode && !crate::utils::is_batch_mode() {
            let confirmed = crate::utils::prompt_yes_no(
                &format!("Proceed with scanning all {} hosts?", host_count),
                false,
            )
            .await?;
            if !confirmed {
                anyhow::bail!("CIDR scan of {} aborted by user.", network);
            }
        }
    }

    // --- Pre-batch interactive prompt phase ---
    // Only when a human is at an interactive console (bugs 1.19 / I27): the
    // harvest runs the whole module against 0.0.0.1, and in API/piped mode its
    // prompts would consume piped stdin or block until the 300s timeout.
    let cfg = crate::config::get_module_config();
    if should_pre_batch_prompt(&cfg) {
        pre_batch_prompt(
            &module,
            &options,
            cancel.clone(),
            tenant_id.clone(),
            &module_path,
        )
        .await?;
    }

    let batch_guard = crate::context::enter_batch_mode();
    let stats = Arc::new(ScanStats::with_hosts_mirror(
        hosts_seen.clone(),
        hosts_seen_parent,
    ));
    // When the parent (e.g. `fanout_multi`) supplies a shared semaphore,
    // use it so cross-target runs share one concurrency budget; otherwise
    // create a fresh one sized to the configured concurrency.
    let sem = shared_sem.unwrap_or_else(|| Arc::new(Semaphore::new(limits.concurrency)));
    let prompt_cache = crate::context::new_prompt_cache();

    let checkpoint = open_checkpoint(&module_path, &cidr).await;

    // Optional: hand the CIDR to masscan/zmap first, then run the module
    // only against live hosts. Speedup is dramatic on sparse ranges.
    let prescan_choice = crate::prescan::Prescan::from_global_options();
    let live_hosts: Option<Vec<std::net::IpAddr>> = if prescan_choice.is_enabled() {
        match crate::prescan::discover_live(&network, prescan_choice).await {
            // A prescan that COMPLETED is authoritative: an empty live list
            // means no host in the range is live, so the module must NOT blind
            // its way through the whole CIDR afterwards (bug 1.16). Only a
            // prescan that never finished (killed at its wall clock, or whose
            // output was cut short) falls back to per-IP fan-out — trusting a
            // partial list would silently scan only the hosts it happened to
            // see before the cut.
            Ok(crate::prescan::CaptureResult::Completed(ips)) => {
                // Parse each reported host and surface the ones we cannot use
                // instead of dropping them silently through `filter_map`.
                let mut parsed: Vec<std::net::IpAddr> = Vec::with_capacity(ips.len());
                let mut unparseable: Vec<String> = Vec::new();
                for entry in ips {
                    match entry.parse::<std::net::IpAddr>() {
                        Ok(ip) => parsed.push(ip),
                        Err(e) => {
                            tracing::debug!("prescan entry '{entry}' is not an IP literal: {e}");
                            unparseable.push(entry);
                        }
                    }
                }
                if !unparseable.is_empty() {
                    crate::meprintln!(
                        "[!] prescan returned {} non-IP host entr{} ({}) — ignoring {}.",
                        unparseable.len(),
                        if unparseable.len() == 1 { "y" } else { "ies" },
                        unparseable.join(", "),
                        if unparseable.len() == 1 { "it" } else { "them" }
                    );
                }
                if parsed.is_empty() {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[*] Prescan found no live hosts in {} — skipping module fan-out.",
                            network
                        )
                        .yellow()
                    );
                }
                Some(parsed)
            }
            Ok(
                crate::prescan::CaptureResult::TimedOut | crate::prescan::CaptureResult::Truncated,
            ) => {
                crate::meprintln!(
                    "[!] prescan did not finish for {} — falling back to per-IP fan-out.",
                    network
                );
                None
            }
            Err(e) => {
                crate::meprintln!("[!] prescan failed: {e:#}. Falling back to per-IP fan-out.");
                None
            }
        }
    } else {
        None
    };

    let effective_count: u128 = match &live_hosts {
        Some(v) => v.len() as u128,
        None => host_count,
    };
    let progress_step = progress_step_for(effective_count);
    crate::mprintln!(
        "{}",
        format!(
            "[*] Subnet: {} ({} {}) — running '{}' with concurrency {}",
            network,
            effective_count,
            if live_hosts.is_some() {
                "live hosts via prescan"
            } else {
                "hosts"
            },
            module.info().name,
            limits.concurrency
        )
        .cyan()
    );

    let ip_iter: Box<dyn Iterator<Item = std::net::IpAddr> + Send> = match live_hosts {
        Some(ips) => Box::new(ips.into_iter()),
        None => Box::new(network.iter()),
    };

    // Per-fanout JoinSet — tracks completion of *this* fan-out's spawns
    // even when the semaphore is shared with a sibling sub-target via
    // `fanout_multi`. Without this we couldn't tell when our own slice
    // of the work was done.
    let mut joinset = tokio::task::JoinSet::<()>::new();

    // Honor the operator's exclusion list and the service-port precheck on CIDR
    // scans too (previously only `fanout_random` did), so `setg exclusions ...`
    // actually filters a subnet sweep and a sparse range doesn't run the module
    // against every host whose service port is closed.
    let exclusions = crate::exclusions::shared();
    let precheck_port = limits.precheck_port;
    let honeypot = limits.honeypot_detection;

    for ip in ip_iter {
        if cancel.is_cancelled() || stats.abort.load(Ordering::Relaxed) {
            break;
        }
        let ip_str = ip.to_string();
        // Count every host the fan-out looks at as "considered" (even when
        // skipped here in the producer before spawning), so progress's
        // examined/total denominator stays accurate under exclusions/resume.
        //
        // I21: a /30 is the smallest prefix that still has a distinct network
        // ID and broadcast ID (a /31 is an RFC-3021 point-to-point link and a
        // /32 is a single host — every address there is usable). Probing the
        // two non-host IDs of a /30 wastes half of that subnet's sweep, and the
        // skipped pairs still count as "considered" so progress reaches 100%.
        if is_cidr_network_or_broadcast(ip, &network) {
            stats.considered.fetch_add(1, Ordering::Relaxed);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if exclusions.contains(ip) {
            stats.considered.fetch_add(1, Ordering::Relaxed);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Skip already-processed targets when resuming.
        if let Some(cp) = &checkpoint
            && cp.already_processed(&ip_str).await
        {
            stats.considered.fetch_add(1, Ordering::Relaxed);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Race the permit acquisition against cancellation: when the semaphore
        // is saturated this await can block for a long time, and without the
        // race a Ctrl-C would not stop the dispatcher from enqueuing more hosts
        // until a permit happened to free up. `biased` checks cancel first.
        // `politeness::tick()` paces host dispatch (no-op unless
        // `setg politeness <pps>` is set), bounding the probe rate aimed at a
        // target network.
        if cancel.is_cancelled() {
            break;
        }
        crate::utils::politeness::tick().await;
        let permit = match tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            p = sem.clone().acquire_owned() => p,
        } {
            Ok(p) => p,
            // A closed semaphore is the enclosing multi-run's budget being
            // dropped out from under us. Degrade gracefully (I22): stop
            // dispatching but still drain the in-flight tasks and print the
            // summary. The old `?` here returned before `drain_joinset` and
            // `finalize`, so the run lost its summary, its findings routing and
            // its checkpoint finalisation.
            Err(e) => {
                crate::meprintln!(
                    "[!] Concurrency semaphore closed while dispatching {}: {e} — \
                     holding the current hosts and finishing.",
                    network
                );
                break;
            }
        };
        let module_clone = module.clone();
        let opts = options.clone();
        let cache = prompt_cache.clone();
        let cancel_clone = cancel.clone();
        let tenant = tenant_id.clone();
        let stats_clone = stats.clone();
        let mp = module_path.clone();
        let cp_clone = checkpoint.clone();
        let cfg_clone = module_config.clone();
        crate::utils::spawn::spawn_scoped_joinset(&mut joinset, async move {
            let permit = permit;
            let ip_str = ip.to_string();
            // Re-scope the run context inside this spawned task: tokio
            // task-locals do not propagate across tokio::spawn. The config
            // snapshot carries api_mode + API-supplied custom_prompts so a
            // mass scan driven over the API behaves like its single-target
            // equivalent. (OUTPUT_BUFFER / tenant are re-established by the
            // `spawn_scoped_joinset` wrapper, which snapshots them from this
            // loop instead of each task hand-rolling the re-scope.)
            let run_ctx = std::sync::Arc::new(crate::context::RunContext {
                config: cfg_clone,
                target: Some(ip_str.clone()),
                prompt_cache: Some(cache.clone()),
                cancel: cancel_clone.clone(),
                tenant_id: tenant.clone(),
                module_path: mp.clone(),
                batch_mode: true,
                prompt_only: false,
                spawned: std::sync::Mutex::new(tokio::task::JoinSet::new()),
            });
            let inner = async move {
                crate::context::RUN_CONTEXT
                    .scope(run_ctx, async move {
                        if let Some(n) = stats_clone.tick(progress_step) {
                            crate::mprintln!(
                                "{}",
                                progress_line(n, effective_count, &stats_clone.snapshot())
                            );
                        }
                        // Service-port + honeypot precheck (skips hosts that don't have the
                        // module's port open), consistent with the random fan-out.
                        if !crate::utils::network::mass_scan_precheck(ip, precheck_port, honeypot)
                            .await
                        {
                            stats_clone.skipped.fetch_add(1, Ordering::Relaxed);
                            record_checkpoint(&cp_clone, &ip_str).await;
                            return;
                        }
                        stats_clone.processed.fetch_add(1, Ordering::Relaxed);
                        let mut ctx = ModuleCtx::new(Target::Single(ip_str.clone()));
                        ctx.options = opts;
                        ctx.cancel = cancel_clone;
                        ctx.tenant_id = tenant;
                        ctx.batch_mode = true;
                        ctx.prompt_cache = Some(cache);
                        ctx.module_path = mp;
                        let outcome = run_host_with_retry(
                            &module_clone,
                            &ctx,
                            Some(Duration::from_secs(limits.timeout_secs)),
                        )
                        .await;
                        let host_errored = stats_clone.record_and_report(outcome, &ip_str).await;
                        // I10: checkpoint only hosts we are DONE with — a
                        // precheck-skipped host (recorded above) or a host the
                        // module ran successfully on. A host that ERRORED is not
                        // recorded, so a resumed scan retries it instead of
                        // permanently skipping it.
                        if !host_errored {
                            record_checkpoint(&cp_clone, &ip_str).await;
                        }
                    })
                    .await
            };
            inner.await;
            drop(permit);
        });
    }

    drain_joinset(&mut joinset, &stats).await;
    let completed_cleanly = !cancel.is_cancelled() && !stats.abort.load(Ordering::Relaxed);
    finalize_checkpoint(&checkpoint, completed_cleanly).await;
    let outcome = finalize(
        &format!("Subnet Scan ({})", network),
        &stats,
        effective_count as usize,
        completed_cleanly,
    )
    .await;
    route_findings(&outcome, module.as_ref()).await;
    drop(batch_guard);
    Ok(outcome)
}

async fn fanout_file(
    params: FanoutParams,
    shared_sem: Option<Arc<Semaphore>>,
) -> Result<ModuleOutcome> {
    let FanoutParams {
        module,
        target,
        options,
        cancel,
        tenant_id,
        limits,
        module_path,
        config: module_config,
        hosts_seen,
        hosts_seen_parent,
    } = params;
    let path = match &target {
        Target::File(p) => p.clone(),
        _ => anyhow::bail!("internal error: fanout_file called with non-File target"),
    };
    // Pass the path itself, NOT `path.to_str().unwrap_or("")` (bug 1.40): a
    // non-UTF-8 target file made the lossy converted string come back empty and
    // the operator saw a misleading "Failed to stat file ''" with no clue which
    // file could not be read. `PathBuf: AsRef<Path>` needs no conversion, and
    // `Path::display()` is already lossy for the error text.
    let content = crate::utils::safe_read_to_string_async(&path, None)
        .await
        .with_context(|| format!("Failed to read target file '{}'", path.display()))?;
    let targets: Vec<String> = content
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    let count = targets.len();
    crate::mprintln!(
        "{}",
        format!(
            "[*] File target list: {} hosts from '{}' — running '{}'",
            count,
            path.display(),
            module.info().name
        )
        .cyan()
        .bold()
    );

    if count > limits.warn_threshold as usize && !crate::config::get_module_config().api_mode {
        crate::mprintln!(
            "{}",
            format!(
                "[!] {} hosts exceeds warn threshold ({}). Consider reducing scope or increasing concurrency.",
                count, limits.warn_threshold
            )
            .yellow()
        );
    }

    // --- Pre-batch interactive prompt phase ---
    // Interactive-console only (bugs 1.19 / I27), same as every other fan-out.
    let cfg = crate::config::get_module_config();
    if should_pre_batch_prompt(&cfg) {
        pre_batch_prompt(
            &module,
            &options,
            cancel.clone(),
            tenant_id.clone(),
            &module_path,
        )
        .await?;
    }

    let batch_guard = crate::context::enter_batch_mode();
    let stats = Arc::new(ScanStats::with_hosts_mirror(
        hosts_seen.clone(),
        hosts_seen_parent,
    ));
    let sem = shared_sem.unwrap_or_else(|| Arc::new(Semaphore::new(limits.concurrency)));
    let prompt_cache = crate::context::new_prompt_cache();
    // Checkpoint key includes the file path so different host lists
    // checkpoint independently.
    let checkpoint = open_checkpoint(&module_path, &path.to_string_lossy()).await;
    let progress_step = progress_step_for(count as u128);
    let mut joinset = tokio::task::JoinSet::<()>::new();

    // Apply exclusions + the service-port precheck to file scans too. Entries
    // that are IP literals get the same treatment as random/CIDR scans; hostname
    // entries can't be cheaply IP-filtered, so they fall back to the honeypot
    // check only (resolving every name up front would add latency).
    let exclusions = crate::exclusions::shared();
    let precheck_port = limits.precheck_port;
    let honeypot = limits.honeypot_detection;

    for host in targets {
        if cancel.is_cancelled() {
            break;
        }
        // Count producer-side skips as considered too (accurate progress).
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) if exclusions.contains(ip) => {
                stats.considered.fetch_add(1, Ordering::Relaxed);
                stats.skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                // Hostname entry: cannot IP-filter cheaply; dispatched below.
                tracing::trace!(
                    "file target '{host}' is not an IP literal ({e}); dispatching unverified"
                );
            }
        }
        if let Some(cp) = checkpoint.as_ref()
            && cp.already_processed(&host).await
        {
            stats.considered.fetch_add(1, Ordering::Relaxed);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        // Race the permit acquisition against cancellation: when the semaphore
        // is saturated this await can block for a long time, and without the
        // race a Ctrl-C would not stop the dispatcher from enqueuing more hosts
        // until a permit happened to free up. `biased` checks cancel first.
        // `politeness::tick()` paces host dispatch (no-op unless
        // `setg politeness <pps>` is set), bounding the probe rate aimed at a
        // target network.
        if cancel.is_cancelled() {
            break;
        }
        crate::utils::politeness::tick().await;
        let permit = match tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            p = sem.clone().acquire_owned() => p,
        } {
            Ok(p) => p,
            // Closed semaphore (the multi-run parent dropped its budget): stop
            // dispatching but drain and finalise rather than `?`-ing past them
            // (I22).
            Err(e) => {
                crate::meprintln!(
                    "[!] Concurrency semaphore closed while dispatching the file target list: {e} — \
                     holding the current hosts and finishing."
                );
                break;
            }
        };
        let module_clone = module.clone();
        let opts = options.clone();
        let cache = prompt_cache.clone();
        let cancel_clone = cancel.clone();
        let tenant = tenant_id.clone();
        let stats_clone = stats.clone();
        let mp = module_path.clone();
        let cp_clone = checkpoint.clone();
        let cfg_clone = module_config.clone();
        crate::utils::spawn::spawn_scoped_joinset(&mut joinset, async move {
            // Load-bearing: holds the owned semaphore permit for the task's
            // whole lifetime so concurrency stays bounded; the slot is freed
            // when this task ends. This is NOT a silent discard of an error.
            let permit = permit;
            // Re-scope the run context inside this spawned task: tokio
            // task-locals do not propagate across tokio::spawn. Mirrors the
            // CIDR fan-out (config snapshot, prompt cache, batch flag).
            let run_ctx = std::sync::Arc::new(crate::context::RunContext {
                config: cfg_clone,
                target: Some(host.clone()),
                prompt_cache: Some(cache.clone()),
                cancel: cancel_clone.clone(),
                tenant_id: tenant.clone(),
                module_path: mp.clone(),
                batch_mode: true,
                prompt_only: false,
                spawned: std::sync::Mutex::new(tokio::task::JoinSet::new()),
            });
            let inner =
                async move {
                    crate::context::RUN_CONTEXT
                .scope(run_ctx, async move {
                    if let Some(n) = stats_clone.tick(progress_step) {
                        crate::mprintln!(
                            "{}",
                            progress_line(n, count as u128, &stats_clone.snapshot())
                        );
                    }
                    // IP-literal entries get the full service-port + honeypot precheck;
                    // hostname entries keep the honeypot-only check.
                    let skip = match host.parse::<std::net::IpAddr>() {
                        Ok(ip) => {
                            !crate::utils::network::mass_scan_precheck(ip, precheck_port, honeypot)
                                .await
                        }
                        Err(e) => {
                            tracing::trace!(
                                "'{host}' is not an IP literal ({e}); honeypot-only precheck"
                            );
                            honeypot && crate::utils::network::quick_honeypot_check(&host).await
                        }
                    };
                    if skip {
                        stats_clone.skipped.fetch_add(1, Ordering::Relaxed);
                        record_checkpoint(&cp_clone, &host).await;
                        return;
                    }
                    stats_clone.processed.fetch_add(1, Ordering::Relaxed);
                    let mut ctx = ModuleCtx::new(Target::Single(host.clone()));
                    ctx.options = opts;
                    ctx.cancel = cancel_clone;
                    ctx.tenant_id = tenant;
                    ctx.batch_mode = true;
                    ctx.prompt_cache = Some(cache);
                    ctx.module_path = mp;
                    let outcome = run_host_with_retry(
                        &module_clone,
                        &ctx,
                        Some(Duration::from_secs(limits.timeout_secs)),
                    )
                    .await;
                    let host_errored = stats_clone.record_and_report(outcome, &host).await;
                    // I10: checkpoint only hosts that are DONE — precheck-skipped
                    // (recorded above) or run successfully. An errored host is
                    // left unrecorded so a resumed scan retries it.
                    if !host_errored {
                        record_checkpoint(&cp_clone, &host).await;
                    }
                })
                .await
                };
            inner.await;
            drop(permit);
        });
    }

    drain_joinset(&mut joinset, &stats).await;
    let completed_cleanly = !cancel.is_cancelled();
    finalize_checkpoint(&checkpoint, completed_cleanly).await;
    let outcome = finalize("File Target Scan", &stats, count, completed_cleanly).await;
    route_findings(&outcome, module.as_ref()).await;
    drop(batch_guard);
    Ok(outcome)
}

async fn fanout_multi(params: FanoutParams, verbose: bool) -> Result<ModuleOutcome> {
    let FanoutParams {
        module,
        target,
        options,
        cancel,
        tenant_id,
        limits,
        module_path,
        config: _,
        hosts_seen,
        hosts_seen_parent,
    } = params;
    // Label for this run's own checkpoint, captured before `target` is
    // consumed (the sub-targets fan out through their own checkpoints; this
    // one records the multi-level progress so a crash mid-run resumes at the
    // right sub-target even when every sub-target is a single host).
    let target_label = target.as_legacy_str();
    let parts = match target {
        Target::Multi(p) => p,
        _ => anyhow::bail!("internal error: fanout_multi called with non-Multi target"),
    };
    let total = parts.len();
    if let Some(tid) = &tenant_id {
        tracing::debug!("fanout_multi: tenant_id={}, targets={}", tid, total);
    }
    crate::mprintln!(
        "{}",
        format!(
            "[*] Multi-target detected: {} targets — running '{}' against each concurrently",
            total,
            module.info().name
        )
        .cyan()
    );
    // Single shared semaphore across every sub-target's fan-out so the
    // total in-flight task count never exceeds `limits.concurrency`,
    // regardless of how many CIDR/file/random sub-targets run.
    let shared_sem = Arc::new(Semaphore::new(limits.concurrency));
    // Checkpoint the multi-target run as a whole: the sub-targets each open
    // their own checkpoint when they fan out, but a Multi of only *single*
    // targets recorded nothing, so a crash mid-run restarted from target 1
    // with no resume marker. Recording each completed sub-target here closes
    // that hole (and makes the run visible to `--list-checkpoints`).
    let multi_label = target_label.clone();
    let checkpoint = open_checkpoint(&module_path, &multi_label).await;
    let combined = Arc::new(tokio::sync::Mutex::new(ModuleOutcome::ok()));
    // Per-host ticks happen inside the sub-targets' own fan-outs; the
    // multi-level stats exist only so a panicking sub-target task is counted
    // as a failure rather than vanishing (see `drain_joinset`).
    let stats = Arc::new(ScanStats::with_hosts_mirror(hosts_seen.clone(), None));

    // Concurrent dispatch (bug 1.5): the comma-list used to run each sub-target
    // serially in a `for ... .await` loop, so a list of ten hosts took ten
    // times the latency of its slowest member. Every sub-target is now spawned
    // onto a JoinSet and they all progress at once, bounded by the ONE shared
    // semaphore. A Single sub-target takes a permit for its whole lifetime so
    // concurrent singles stay within the operator's concurrency budget (a mass
    // sub-target already draws every one of its host permits from the same
    // semaphore, so it takes none here).
    let mut joinset = tokio::task::JoinSet::<()>::new();
    for (i, sub) in parts.into_iter().enumerate() {
        if cancel.is_cancelled() {
            break;
        }
        crate::mprintln!(
            "\n{}",
            format!("[*] === Target {}/{} ===", i + 1, total)
                .cyan()
                .bold()
        );
        let sub_label = sub.as_legacy_str();
        let bound_single = matches!(sub, Target::Single(_));
        let module_clone = module.clone();
        let opts = options.clone();
        let sem_clone = shared_sem.clone();
        let mp_clone = module_path.clone();
        let cp_clone = checkpoint.clone();
        let combined_clone = combined.clone();
        // Mirror each sub-target's examined hosts into THIS run's counter so
        // the top-level multi sweep-log entry reports real host counts instead
        // of always zero (bug 1.36).
        let parent_seen = Some(hosts_seen.clone());
        crate::utils::spawn::spawn_scoped_joinset(&mut joinset, async move {
            // Held for the whole sub-run (released when the task ends).
            let single_permit = if bound_single {
                match Arc::clone(&sem_clone).acquire_owned().await {
                    Ok(p) => Some(p),
                    Err(e) => {
                        crate::meprintln!(
                            "[!] Concurrency semaphore closed before target '{}': {e} — \
                             not dispatched.",
                            sub_label
                        );
                        None
                    }
                }
            } else {
                None
            };
            let res = run_with_limits_shared(
                module_clone,
                sub,
                opts,
                verbose,
                limits,
                Some(sem_clone),
                parent_seen,
                &mp_clone,
            )
            .await;
            // Aggregate without holding the lock across the checkpoint write.
            let (ok_success, findings) = match res {
                Ok(out) => (out.success, out.findings),
                Err(e) => {
                    crate::meprintln!("{}", format!("[!] Sub-target failed: {:?}", e).red());
                    (false, Vec::new())
                }
            };
            {
                let mut guard = combined_clone.lock().await;
                if !ok_success {
                    guard.success = false;
                }
                guard.findings.extend(findings);
            }
            record_checkpoint(&cp_clone, &sub_label).await;
            drop(single_permit);
        });
    }

    drain_joinset(&mut joinset, &stats).await;
    // Propagate the hosts examined by (possibly nested) sub-targets into the
    // enclosing sweep's counter. Leaf fan-outs already mirror directly; a
    // nested Multi's children only tick that inner multi's own counter, so
    // without this the outer multi's entry would still under-report.
    let own_seen = hosts_seen.load(Ordering::Relaxed);
    if let Some(parent) = hosts_seen_parent.as_ref() {
        parent.fetch_add(own_seen, Ordering::Relaxed);
    }
    let multi_clean = !cancel.is_cancelled();
    finalize_checkpoint(&checkpoint, multi_clean).await;
    let mut guard = combined.lock().await;
    Ok(std::mem::take(&mut *guard))
}

/// Parameters for a random full-internet sweep. Bundled into one struct so
/// `fanout_random` stays under clippy's too-many-arguments threshold
/// without lint suppression.
struct RandomSweep {
    module: Arc<dyn Module>,
    options: ModuleOptions,
    cancel: tokio_util::sync::CancellationToken,
    tenant_id: Option<String>,
    limits: SchedulerLimits,
    module_path: String,
    shared_sem: Option<Arc<Semaphore>>,
    config: crate::config::ModuleConfig,
    /// Mirror of the examined-host count for the sweep log.
    hosts_seen: Arc<AtomicUsize>,
    /// Upstream mirror: the enclosing `Target::Multi` sweep's counter (1.36).
    hosts_seen_parent: Option<Arc<AtomicUsize>>,
}

async fn fanout_random(
    RandomSweep {
        module,
        options,
        cancel,
        tenant_id,
        limits,
        module_path,
        shared_sem,
        config: module_config,
        hosts_seen,
        hosts_seen_parent,
    }: RandomSweep,
) -> Result<ModuleOutcome> {
    // Full-internet sweep advisory + interactive confirmation FIRST. Declining
    // must abort before anything is touched — including the prompt-harvest
    // dry-run below, which actually runs the module against a placeholder host.
    if !full_sweep_advisory_and_confirm(
        &module,
        &limits,
        Some(limits.max_random_hosts),
        "Random mass scan",
    )
    .await?
    {
        // Declining the sweep is an operator refusal, not a clean run that
        // found nothing: report it as an error so the CLI exit code, the
        // `ModuleFinished.success` event and the background job's status all
        // distinguish "operator said no" from "scanned, nothing found". The
        // CIDR path already bails for the same reason.
        anyhow::bail!("Full-internet sweep declined by operator");
    }

    // --- Pre-batch interactive prompt phase ---
    // Run module prompts ONCE before batch mode so the user can configure
    // interactively. Answers are cached and reused for all targets. Only with a
    // human at an interactive console (bugs 1.19 / I27).
    let cfg = crate::config::get_module_config();
    if should_pre_batch_prompt(&cfg) {
        pre_batch_prompt(
            &module,
            &options,
            cancel.clone(),
            tenant_id.clone(),
            &module_path,
        )
        .await?;
    }

    let batch_guard = crate::context::enter_batch_mode();
    let stats = Arc::new(ScanStats::with_hosts_mirror(
        hosts_seen.clone(),
        hosts_seen_parent,
    ));
    let sem = shared_sem.unwrap_or_else(|| Arc::new(Semaphore::new(limits.concurrency)));
    let prompt_cache = crate::context::new_prompt_cache();
    // Pluggable per-tenant exclusion list. Operators control via
    // `setg exclusions ...`; falls back to bogons + RFC1918 + Cloudflare + DNS.
    // `setg block_internal off` (interactive shell only) disables RFC1918
    // exclusions for operators scanning their own internal infrastructure.
    let exclusions = exclusion_set_for_sweep();
    let module_err = Arc::new(AtomicUsize::new(0));
    // Random scans checkpoint by IP so a kill-then-restart skips the IPs
    // that already ran. Useful when the operator sets `max_random_hosts`
    // high and aborts mid-scan.
    let checkpoint = open_checkpoint(&module_path, "random").await;
    let mut joinset = tokio::task::JoinSet::<()>::new();

    crate::mprintln!(
        "{}",
        format!(
            "[*] Random mass scan — running '{}' against random public IPs (Ctrl+C to stop)",
            module.info().name
        )
        .cyan()
        .bold()
    );
    crate::mprintln!(
        "{}",
        format!(
            "[*] Will scan up to {} hosts with concurrency {} (ZMap-style stateless permutation — no repeats)",
            limits.max_random_hosts, limits.concurrency
        )
        .cyan()
    );

    let progress_step = progress_step_for(limits.max_random_hosts as u128);
    // ZMap-style stateless permutation of the IPv4 space: every address is
    // visited at most once with O(1) memory and no dedup table (see
    // `crate::utils::cyclic`). This replaces the old random-sample + `HashSet`,
    // which grew unboundedly and — as coverage rose — wasted an ever-larger
    // share of samples re-drawing addresses it had already seen.
    let mut cyclic = crate::utils::cyclic::CyclicIp::random()?;
    let mut dispatched: usize = 0;
    while dispatched < limits.max_random_hosts {
        if cancel.is_cancelled() || stats.abort.load(Ordering::Relaxed) {
            break;
        }
        // Pull the next real, non-excluded address from the permutation.
        // Reserved ranges and operator exclusions are skipped without counting
        // against the host budget (they were never valid targets). `None` means
        // the entire address space has been enumerated.
        let ip = 'pick: loop {
            // Check the cancel token INSIDE the pick loop too (I23): a sweep
            // whose exclusions swallow most of the permutation can iterate this
            // loop for a long time without ever reaching the outer loop's
            // cancellation check, so a Ctrl-C appeared to be ignored.
            if cancel.is_cancelled() || stats.abort.load(Ordering::Relaxed) {
                break 'pick None;
            }
            match cyclic.next() {
                Some(addr) => {
                    if crate::utils::cyclic::is_reserved_ipv4(addr) {
                        continue;
                    }
                    let ip = std::net::IpAddr::V4(addr);
                    if exclusions.contains(ip) {
                        continue;
                    }
                    break 'pick Some(ip);
                }
                None => break 'pick None,
            }
        };
        let Some(ip) = ip else { break };
        let ip_str = ip.to_string();
        // Checkpoint skips do NOT consume the host budget: the budget counts
        // hosts actually dispatched this run, so a resumed sweep still makes
        // a full `max_random_hosts` of fresh progress. They DO count as
        // "considered" (bug 1.37) — the CIDR/file fan-outs already counted
        // their producer-side skips, so progress in a resumed random sweep no
        // longer stalls below 100% while it re-walks already-processed IPs.
        if let Some(cp) = checkpoint.as_ref()
            && cp.already_processed(&ip_str).await
        {
            stats.considered.fetch_add(1, Ordering::Relaxed);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        dispatched += 1;
        // Race the permit acquisition against cancellation: when the semaphore
        // is saturated this await can block for a long time, and without the
        // race a Ctrl-C would not stop the dispatcher from enqueuing more hosts
        // until a permit happened to free up. `biased` checks cancel first.
        // `politeness::tick()` paces host dispatch (no-op unless
        // `setg politeness <pps>` is set), bounding the probe rate aimed at a
        // target network.
        if cancel.is_cancelled() {
            break;
        }
        crate::utils::politeness::tick().await;
        let permit = match tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            p = sem.clone().acquire_owned() => p,
        } {
            Ok(p) => p,
            // Closed semaphore (multi-run parent dropped the budget): stop
            // dispatching but still drain + finalise (I22).
            Err(e) => {
                crate::meprintln!(
                    "[!] Concurrency semaphore closed mid-sweep: {e} — \
                     letting in-flight hosts finish and reporting."
                );
                break;
            }
        };
        let module_clone = module.clone();
        let opts = options.clone();
        let cache = prompt_cache.clone();
        let cancel_clone = cancel.clone();
        let tenant = tenant_id.clone();
        let stats_clone = stats.clone();
        let module_err_clone = module_err.clone();
        let port = limits.precheck_port;
        let honeypot = limits.honeypot_detection;
        let mp = module_path.clone();
        let cp_clone = checkpoint.clone();
        let cfg_clone = module_config.clone();
        crate::utils::spawn::spawn_scoped_joinset(&mut joinset, async move {
            // Load-bearing: holds the owned semaphore permit for the task's
            // whole lifetime so concurrency stays bounded; the slot is freed
            // when this task ends. This is NOT a silent discard of an error.
            let permit = permit;
            // Re-scope the run context inside this spawned task: tokio
            // task-locals do not propagate across tokio::spawn. Mirrors the
            // CIDR fan-out (config snapshot, batch flag).
            let run_ctx = std::sync::Arc::new(crate::context::RunContext {
                config: cfg_clone,
                target: Some(ip.to_string()),
                prompt_cache: Some(cache.clone()),
                cancel: cancel_clone.clone(),
                tenant_id: tenant.clone(),
                module_path: mp.clone(),
                batch_mode: true,
                prompt_only: false,
                spawned: std::sync::Mutex::new(tokio::task::JoinSet::new()),
            });
            let inner = async move {
                crate::context::RUN_CONTEXT
                .scope(run_ctx, async move {
                    // Tick BEFORE the precheck so progress advances even when (as is
                    // typical for random ranges) almost every host fails the port
                    // precheck and is skipped. Previously progress only moved on
                    // hosts that passed the precheck, so a sparse scan looked frozen.
                    if let Some(n) = stats_clone.tick(progress_step) {
                        crate::mprintln!(
                            "{}",
                            progress_line(
                                n,
                                limits.max_random_hosts as u128,
                                &stats_clone.snapshot()
                            )
                        );
                    }
                    if !crate::utils::network::mass_scan_precheck(ip, port, honeypot).await {
                        stats_clone.skipped.fetch_add(1, Ordering::Relaxed);
                        record_checkpoint(&cp_clone, &ip.to_string()).await;
                        return;
                    }
                    stats_clone.processed.fetch_add(1, Ordering::Relaxed);
                    let mut ctx = ModuleCtx::new(Target::Single(ip.to_string()));
                    ctx.options = opts;
                    ctx.cancel = cancel_clone;
                    ctx.tenant_id = tenant;
                    ctx.batch_mode = true;
                    ctx.prompt_cache = Some(cache);
                    ctx.module_path = mp;
                    let outcome = run_host_with_retry(
                        &module_clone,
                        &ctx,
                        Some(Duration::from_secs(limits.timeout_secs)),
                    )
                    .await;
                    let ip_s = ip.to_string();
                    let was_err = stats_clone.record_and_report(outcome, &ip_s).await;
                    // I10: checkpoint only the hosts that are DONE — precheck-
                    // skipped (recorded above) or run successfully. An errored
                    // host is left out so a resumed sweep retries it.
                    if !was_err {
                        record_checkpoint(&cp_clone, &ip_s).await;
                    }
                    if was_err {
                        let n = module_err_clone.fetch_add(1, Ordering::Relaxed) + 1;
                        let ok_so_far = stats_clone.success.load(Ordering::Relaxed);
                        // Warn once if the run looks misconfigured, but keep going:
                        // transient failures are already retried, and the operator asked
                        // for error -> retry -> continue rather than an automatic abort.
                        if n == 10 && ok_so_far == 0 {
                            crate::meprintln!(
                                "{}",
                                "[!] First 10 dispatches errored with no successes — continuing anyway (check module/target config if this persists; Ctrl+C to stop)."
                                    .yellow()
                            );
                        }
                    }
                })
                .await
            };
            inner.await;
            drop(permit);
        });
    }

    drain_joinset(&mut joinset, &stats).await;
    let completed_cleanly = !cancel.is_cancelled() && !stats.abort.load(Ordering::Relaxed);
    finalize_checkpoint(&checkpoint, completed_cleanly).await;
    // Denominator is the host budget, not the post-precheck count, so
    // "examined / total" reflects how far through the random sweep we got.
    let outcome = finalize(
        "Random Mass Scan",
        &stats,
        limits.max_random_hosts,
        completed_cleanly,
    )
    .await;
    route_findings(&outcome, module.as_ref()).await;
    drop(batch_guard);
    Ok(outcome)
}

/// `true` when the operator selected sequential mass-scan order via
/// `setg scan_order sequential` (also accepts `seq`).
fn scan_order_is_sequential() -> bool {
    crate::tenant::resolve()
        .global_options()
        .try_get("scan_order")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "sequential" || v == "seq"
        })
        .unwrap_or(false)
}

/// `true` when the operator disabled internal-IP blocking via
/// `setg block_internal off`. Only changeable from the interactive shell
/// (not API/MCP/scripts) to prevent accidental internal-network scans.
fn block_internal_disabled() -> bool {
    crate::tenant::resolve()
        .global_options()
        .try_get("block_internal")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "no" | "false" | "0" | "disabled"
            )
        })
        .unwrap_or(false)
}

/// The exclusion list a full-internet sweep should apply.
///
/// `setg block_internal off` disables the RFC1918/bogon block so an operator
/// can sweep their own infrastructure. Both sweep modes must consult the same
/// switch: `fanout_random` did, `fanout_sequential` did not, so the two
/// disagree about which hosts a single documented setting removes.
fn exclusion_set_for_sweep() -> Arc<crate::exclusions::ExclusionSet> {
    let mut exclusion_set = crate::exclusions::shared();
    if block_internal_disabled() {
        exclusion_set = Arc::new(crate::exclusions::ExclusionSet::empty());
    }
    exclusion_set
}

/// How many dispatched hosts to walk between sequential resume-marker writes.
/// Flushing every host would hammer the filesystem for a billion-address sweep;
/// 5_000 keeps at most 5_000 hosts of lost work on a crash.
const SEQ_MARKER_FLUSH_EVERY: usize = 5_000;

/// Checkpoint id for a sequential sweep, keyed by the REQUESTED start address
/// (bug 1.15).
///
/// The old key was just `<module>/sequential`, so two sweeps beginning at
/// different addresses shared one marker file and each resumed from the other's
/// high-water mark. Keying by the request (rather than the post-clamp or
/// post-resume address) keeps a resumed run pointing at the same marker.
fn sequential_scan_id(module_path: &str, start: u32) -> String {
    crate::checkpoint::auto_scan_id(
        module_path,
        &format!("sequential/{}", std::net::Ipv4Addr::from(start)),
    )
}

/// Sequential public-IPv4 sweep from `start` (clamped to the first public
/// address) up to the last public address (223.255.255.255), in order. Honors
/// the exclusion list, the service-port precheck, honeypot detection, and a
/// high-water-mark checkpoint so a killed scan resumes from where it left off.
/// Unbounded by default; capped only when the operator sets `max_random_hosts`.
/// Parameters for a sequential full-internet sweep. Bundled into one struct so
/// `fanout_sequential` stays under clippy's too-many-arguments threshold
/// without lint suppression.
struct SequentialSweep {
    start: u32,
    module: Arc<dyn Module>,
    options: ModuleOptions,
    cancel: tokio_util::sync::CancellationToken,
    tenant_id: Option<String>,
    limits: SchedulerLimits,
    module_path: String,
    shared_sem: Option<Arc<Semaphore>>,
    /// Config snapshot scoped into each spawned per-host task (task-locals
    /// don't cross `tokio::spawn`).
    config: crate::config::ModuleConfig,
    /// Mirror of the examined-host count for the sweep log.
    hosts_seen: Arc<AtomicUsize>,
    /// Upstream mirror: the enclosing `Target::Multi` sweep's counter (1.36).
    hosts_seen_parent: Option<Arc<AtomicUsize>>,
}

async fn fanout_sequential(
    SequentialSweep {
        start,
        module,
        options,
        cancel,
        tenant_id,
        limits,
        module_path,
        shared_sem,
        config: module_config,
        hosts_seen,
        hosts_seen_parent,
    }: SequentialSweep,
) -> Result<ModuleOutcome> {
    const LAST_PUBLIC: u32 = 0xDFFF_FFFF; // 223.255.255.255 (end of Class A-C)

    let cfg = crate::config::get_module_config();

    // Host cap for this sweep. A caller-supplied value in the limits struct
    // takes precedence: `limits.max_random_hosts` is loaded from the operator's
    // global options by `from_global_options`, but this fan-out used to derive
    // the cap ONLY from the tenant global, so a programmatic cap handed in by
    // the shell/API/MCP caller was silently ignored (bug 1.14). When the limits
    // value is still the factory default, fall back to the persisted option —
    // and an UNPARSEABLE persisted value must never degrade to an unbounded
    // sweep (bug 1.13): clamp it to the factory default instead, with a
    // visible warning.
    let cap: Option<usize> = if limits.max_random_hosts != DEFAULT_MAX_RANDOM_HOSTS {
        Some(limits.max_random_hosts)
    } else {
        match crate::tenant::resolve()
            .global_options()
            .try_get("max_random_hosts")
        {
            Some(v) => match v.trim().parse::<usize>() {
                Ok(n) => Some(n),
                Err(e) => {
                    crate::meprintln!(
                        "[!] invalid max_random_hosts '{}' ({e}) — refusing an UNBOUNDED sweep; falling back to the default cap of {}.",
                        v.trim(),
                        DEFAULT_MAX_RANDOM_HOSTS
                    );
                    Some(DEFAULT_MAX_RANDOM_HOSTS)
                }
            },
            None => None,
        }
    };

    // A zero cap dispatches nothing at all: the loop broke on its first
    // iteration and the sweep reported a clean success having examined zero
    // hosts — a silent no-op (bug 1.26). Report it instead.
    if let Some(0) = cap {
        anyhow::bail!(
            "max_random_hosts is 0 — a sequential sweep with a zero host cap cannot scan anything. Set `setg max_random_hosts <n>` (n > 0) or unset it for an unbounded sweep."
        );
    }
    // A start past the last public address can never dispatch anything either
    // (bug 1.26, same silent-no-op shape).
    if start > LAST_PUBLIC {
        anyhow::bail!(
            "Sequential sweep start {} is past the last public IPv4 address ({}) — nothing to scan.",
            std::net::Ipv4Addr::from(start),
            std::net::Ipv4Addr::from(LAST_PUBLIC)
        );
    }

    // Full-internet sweep advisory + interactive confirmation FIRST. Declining
    // must abort before anything is touched (the resume marker, and the
    // prompt-harvest dry-run below which runs the module against a placeholder).
    if !full_sweep_advisory_and_confirm(&module, &limits, cap, "Sequential mass scan").await? {
        anyhow::bail!("Full-internet sweep declined by operator");
    }

    // Pre-batch interactive prompt phase (after confirmation). Interactive-console
    // only (bugs 1.19 / I27), same as every other fan-out.
    if should_pre_batch_prompt(&cfg) {
        pre_batch_prompt(
            &module,
            &options,
            cancel.clone(),
            tenant_id.clone(),
            &module_path,
        )
        .await?;
    }

    let batch_guard = crate::context::enter_batch_mode();
    let stats = Arc::new(ScanStats::with_hosts_mirror(
        hosts_seen.clone(),
        hosts_seen_parent,
    ));
    let sem = shared_sem.unwrap_or_else(|| Arc::new(Semaphore::new(limits.concurrency)));
    let prompt_cache = crate::context::new_prompt_cache();
    // Honour `setg block_internal off` exactly as `fanout_random` does. The
    // sequential sweep is the same scan in the other order, but it passed the
    // shared exclusion set through unconditionally, so an operator scanning
    // their own infrastructure still had RFC1918 filtered out of a sequential
    // sweep while a random sweep targeted it.
    let exclusions = exclusion_set_for_sweep();
    let module_err = Arc::new(AtomicUsize::new(0));

    // High-water-mark resume: the per-IP set used by random/CIDR does not scale
    // to billions of addresses, so sequential stores the last dispatched IP and
    // resumes from `hi + 1`.
    //
    // The marker is keyed by the REQUESTED start address as well as the module
    // path (bug 1.15): the old key omitted the start, so `seq:1.0.0.0` and
    // `seq:2.0.0.0` shared one marker file and each resumed from the other's
    // high-water mark. Keyed by the request (not the post-clamp/post-resume
    // value) so a resumed run still finds the same marker.
    let scan_id = sequential_scan_id(&module_path, start);
    let mut start_ip = start.max(crate::module::FIRST_PUBLIC_IPV4);
    if let Some(hi) = crate::checkpoint::read_seq_marker(&scan_id).await {
        let resume = hi.saturating_add(1);
        if resume > start_ip {
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Resuming sequential scan from {}.",
                    std::net::Ipv4Addr::from(resume)
                )
                .green()
            );
            start_ip = resume;
        }
    }

    let range_total: u128 = if start_ip > LAST_PUBLIC {
        0
    } else {
        (LAST_PUBLIC - start_ip) as u128 + 1
    };
    let total: u128 = match cap {
        Some(c) => (c as u128).min(range_total),
        None => range_total,
    };

    crate::mprintln!(
        "{}",
        format!(
            "[*] Sequential mass scan — running '{}' from {} to {} (Ctrl+C to stop)",
            module.info().name,
            std::net::Ipv4Addr::from(start_ip),
            std::net::Ipv4Addr::from(LAST_PUBLIC)
        )
        .cyan()
        .bold()
    );
    match cap {
        Some(c) => crate::mprintln!(
            "{}",
            format!(
                "[*] Capped at {c} hosts (max_random_hosts), concurrency {}",
                limits.concurrency
            )
            .cyan()
        ),
        None => crate::mprintln!(
            "{}",
            format!("[*] Unbounded sweep, concurrency {}", limits.concurrency).cyan()
        ),
    }

    let progress_step = progress_step_for(total);
    let mut joinset = tokio::task::JoinSet::<()>::new();
    let mut dispatched: usize = 0;
    let mut ip = start_ip;
    // The last IP actually DISPATCHED, or `None` before the first dispatch.
    // Pre-seeding this with `start_ip` (the old bug) meant cancelling before
    // the first dispatch wrote a marker one PAST the start, so the first host
    // was permanently skipped on every resume (bug 1.15).
    let mut last_dispatched: Option<u32> = None;

    loop {
        if ip > LAST_PUBLIC || cancel.is_cancelled() || stats.abort.load(Ordering::Relaxed) {
            break;
        }
        if let Some(c) = cap
            && dispatched >= c
        {
            break;
        }
        // Pace dispatch (no-op unless `setg politeness <pps>` is set).
        crate::utils::politeness::tick().await;
        let addr = std::net::Ipv4Addr::from(ip);
        // Skip reserved/documentation addresses exactly as the random sweep
        // does (I11 — parity), plus operator exclusions. Both count as
        // "considered" (bug 1.37): they were invisible to progress before, so a
        // sweep spent mostly inside excluded ranges never reached 100%.
        if crate::utils::cyclic::is_reserved_ipv4(addr)
            || exclusions.contains(std::net::IpAddr::V4(addr))
        {
            stats.considered.fetch_add(1, Ordering::Relaxed);
            stats.skipped.fetch_add(1, Ordering::Relaxed);
            match ip.checked_add(1) {
                Some(n) => {
                    ip = n;
                    continue;
                }
                None => break,
            }
        }

        // Race permit acquisition against cancellation (see `fanout_random`).
        let permit = match tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            p = sem.clone().acquire_owned() => p,
        } {
            Ok(p) => p,
            // Closed semaphore (multi-run parent dropped the budget): stop
            // dispatching but still drain + finalise + write the marker (I22).
            Err(e) => {
                crate::meprintln!(
                    "[!] Concurrency semaphore closed mid-sweep: {e} — \
                     letting in-flight hosts finish and reporting."
                );
                break;
            }
        };

        let module_clone = module.clone();
        let opts = options.clone();
        let cache = prompt_cache.clone();
        let cancel_clone = cancel.clone();
        let tenant = tenant_id.clone();
        let stats_clone = stats.clone();
        let module_err_clone = module_err.clone();
        let port = limits.precheck_port;
        let honeypot = limits.honeypot_detection;
        let mp = module_path.clone();
        let timeout_secs = limits.timeout_secs;
        let cfg_clone = module_config.clone();

        crate::utils::spawn::spawn_scoped_joinset(&mut joinset, async move {
            // Load-bearing: holds the permit for the task's lifetime.
            let permit = permit;
            // Re-scope the run context inside this spawned task: tokio
            // task-locals do not propagate across tokio::spawn. Mirrors the
            // CIDR fan-out (config snapshot, batch flag).
            let run_ctx = std::sync::Arc::new(crate::context::RunContext {
                config: cfg_clone,
                target: Some(addr.to_string()),
                prompt_cache: Some(cache.clone()),
                cancel: cancel_clone.clone(),
                tenant_id: tenant.clone(),
                module_path: mp.clone(),
                batch_mode: true,
                prompt_only: false,
                spawned: std::sync::Mutex::new(tokio::task::JoinSet::new()),
            });
            let inner = async move {
                crate::context::RUN_CONTEXT
                .scope(run_ctx, async move {
                    if let Some(n) = stats_clone.tick(progress_step) {
                        crate::mprintln!(
                            "{}",
                            progress_line(n, total, &stats_clone.snapshot())
                        );
                    }
                    if !crate::utils::network::mass_scan_precheck(
                        std::net::IpAddr::V4(addr),
                        port,
                        honeypot,
                    )
                    .await
                    {
                        stats_clone.skipped.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    stats_clone.processed.fetch_add(1, Ordering::Relaxed);
                    let mut ctx = ModuleCtx::new(Target::Single(addr.to_string()));
                    ctx.options = opts;
                    ctx.cancel = cancel_clone;
                    ctx.tenant_id = tenant;
                    ctx.batch_mode = true;
                    ctx.prompt_cache = Some(cache);
                    ctx.module_path = mp;
                    let outcome = run_host_with_retry(
                        &module_clone,
                        &ctx,
                        Some(Duration::from_secs(timeout_secs)),
                    )
                    .await;
                    let addr_s = addr.to_string();
                    let was_err = stats_clone.record_and_report(outcome, &addr_s).await;
                    if was_err {
                        let n = module_err_clone.fetch_add(1, Ordering::Relaxed) + 1;
                        let ok_so_far = stats_clone.success.load(Ordering::Relaxed);
                        // Warn once if the run looks misconfigured, but keep going:
                        // transient failures are already retried, and the operator asked
                        // for error -> retry -> continue rather than an automatic abort.
                        if n == 10 && ok_so_far == 0 {
                            crate::meprintln!(
                                "{}",
                                "[!] First 10 dispatches errored with no successes — continuing anyway (check module/target config if this persists; Ctrl+C to stop)."
                                    .yellow()
                            );
                        }
                    }
                })
                .await
            };
            inner.await;
            drop(permit);
        });

        dispatched += 1;
        last_dispatched = Some(ip);

        // Flush the resume marker periodically (I6), not only at graceful exit:
        // a multi-hour sweep that was SIGKILLed or crashed lost every host
        // dispatched since the start line and re-walked the whole range.
        if last_dispatched.is_some()
            && dispatched.is_multiple_of(SEQ_MARKER_FLUSH_EVERY)
            && let Some(v) = last_dispatched
        {
            crate::checkpoint::write_seq_marker(&scan_id, v).await;
        }

        match ip.checked_add(1) {
            Some(n) => ip = n,
            None => break,
        }
    }

    drain_joinset(&mut joinset, &stats).await;
    // A capped sweep is COMPLETE when it has dispatched exactly the cap the
    // operator asked for (`setg max_random_hosts`) — that is the intended end of
    // the run, not a failure. `reached_end` alone only tested the address-space
    // bound, so a capped run that finished every one of its hosts still
    // reported `success: false`, exited non-zero, and wrote a resume marker
    // pointing at the first host a full sweep would examine next.
    let reached_cap = cap.is_some_and(|c| dispatched >= c);
    let reached_end = ip > LAST_PUBLIC || reached_cap;
    let completed_cleanly =
        reached_end && !cancel.is_cancelled() && !stats.abort.load(Ordering::Relaxed);
    if completed_cleanly {
        crate::checkpoint::clear_seq_marker(&scan_id).await;
    } else if let Some(v) = last_dispatched {
        // Save where we stopped so the next run resumes. When NOTHING was
        // dispatched the marker is deliberately left untouched (bug 1.15):
        // writing `start_ip` there made a cancel-before-first-dispatch skip the
        // first host on every subsequent resume.
        crate::checkpoint::write_seq_marker(&scan_id, v).await;
    }
    let outcome = finalize(
        "Sequential Mass Scan",
        &stats,
        total as usize,
        completed_cleanly,
    )
    .await;
    route_findings(&outcome, module.as_ref()).await;
    drop(batch_guard);
    Ok(outcome)
}

// ============================================================
// PRE-BATCH PROMPT COLLECTION
// ============================================================

/// Should the pre-batch prompt harvest run for this sweep? (bugs 1.19 / I27)
///
/// `pre_batch_prompt` executes the WHOLE module against the placeholder host
/// `0.0.0.1` purely to drive its `cfg_prompt_*` calls so a human can answer
/// them once. That is only meaningful when there IS a human: an API/MCP or
/// background run (`api_mode`) and a piped/scripted run (stdin is not a TTY)
/// never have their module prompts answered from the keyboard — `cfg_prompt_*`
/// returns defaults there — yet the harvest still ran the full module against
/// 0.0.0.1, where its prompts then consumed the piped stdin as answers or
/// blocked a `spawn_blocking` reader until the 300s timeout, hanging the scan.
/// Gate every fan-out site on both conditions.
fn should_pre_batch_prompt(cfg: &crate::config::ModuleConfig) -> bool {
    !cfg.api_mode && std::io::stdin().is_terminal()
}

/// Serialises the interactive prompt harvest. `fanout_multi` now dispatches its
/// sub-targets concurrently (bug 1.5), so two mass sub-targets could otherwise
/// interleave their `cfg_prompt_*` questions and the operator would answer one
/// module's questions against another's. Held for the whole harvest (the
/// module dry-run included), which restores the old one-target-at-a-time
/// prompting order. Uncontended in API/piped mode, where the harvest never runs.
static PROMPT_HARVEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Runs the module once against a dummy target BEFORE batch mode activates.
/// This lets `cfg_prompt_*` functions prompt interactively (since batch mode
/// is not yet active). Answers are stored in global options so that once
/// batch mode is entered, all tasks find the values pre-populated and never
/// need to prompt stdin.
///
/// If the module errors during this dry-run (expected — it can't reach the
/// dummy target), the error is ignored as long as prompts were collected.
async fn pre_batch_prompt(
    module: &Arc<dyn Module>,
    options: &ModuleOptions,
    cancel: tokio_util::sync::CancellationToken,
    tenant_id: Option<String>,
    module_path: &str,
) -> Result<()> {
    let harvest_guard = PROMPT_HARVEST_LOCK.lock().await;
    crate::mprintln!(
        "{}",
        "[*] Mass scan mode — configuring module options (answers apply to ALL targets)"
            .cyan()
            .bold()
    );
    crate::mprintln!(
        "{}",
        "    Tip: pre-set values with 'setg <key> <value>' to skip prompts next time.".dimmed()
    );
    crate::mprintln!();

    // Build a context that looks like a normal single-target run.
    // batch_mode is false, so cfg_prompt_* will prompt interactively.
    let mut ctx = ModuleCtx::new(Target::Single("0.0.0.1".to_string()));
    ctx.options = options.clone();
    ctx.cancel = cancel;
    ctx.tenant_id = tenant_id;
    ctx.batch_mode = false;
    // Mark this as a prompt-harvest dry run: `cfg_prompt_*` still prompts
    // (batch_mode is false), but a module that honours `prompt_only` will return
    // immediately after gathering answers instead of doing real work against the
    // placeholder host. Output is captured below as a belt-and-suspenders for
    // modules that don't yet check the flag.
    ctx.prompt_only = true;
    ctx.prompt_cache = None;
    ctx.module_path = module_path.to_string();

    // This dry-run exists ONLY to drive the module's `cfg_prompt_*` calls so a
    // human can answer them once before the batch starts. The operator is
    // typing at the console here, so the bound must be generous: a 5s deadline
    // (the old value) would fire while the operator is still answering, and
    // because each prompt is a blocking `spawn_blocking` stdin read that cannot
    // be cancelled, killing the dry-run orphaned that reader thread — which then
    // raced the next prompt / the shell for input. Keep a large backstop purely
    // so a misbehaving module's post-prompt network work can't hang batch setup
    // forever (the dummy target 0.0.0.1 normally fails fast); the operator can
    // always Ctrl-C.
    // Capture the dry-run's console output into a throwaway buffer so it never
    // reaches the operator. This phase exists ONLY to drive the module's
    // `cfg_prompt_*` calls; without this, a connect-based module (e.g.
    // service_scanner) actually "scans" the placeholder host 0.0.0.1 and prints
    // a confusing `Scanning 0.0.0.1 … 0 services detected` block. Interactive
    // prompts use `print!` (real stdout) and stay visible; only `mprintln!` /
    // `meprintln!` module output is suppressed.
    let run_fut =
        crate::output::OUTPUT_BUFFER.scope(crate::output::OutputBuffer::new(), module.run(&ctx));
    let result = tokio::time::timeout(Duration::from_secs(300), run_fut).await;

    // The prompts have already been answered and stored by cfg_prompt_*. The
    // dry-run's outcome is not actionable (it exists only to harvest prompts),
    // so each arm binds and logs it at debug — NOT propagated, because
    // propagating an expected dry-run error would abort the whole batch.
    match result {
        Ok(Ok(outcome)) => tracing::debug!(
            "pre_batch_prompt: dry-run completed with {} finding(s) (ignored — placeholder host)",
            outcome.findings.len()
        ),
        Ok(Err(e)) => tracing::warn!(
            "pre_batch_prompt: config dry-run errored (prompts may be incomplete): {e:#}"
        ),
        Err(elapsed) => tracing::warn!(
            "pre_batch_prompt: config dry-run timed out (prompts may be incomplete): {elapsed}"
        ),
    }

    crate::mprintln!();
    drop(harvest_guard);
    Ok(())
}

/// Print a one-time advisory before a full-internet sweep (`random` /
/// `0.0.0.0` / `0.0.0.0/0`, random or sequential) showing the knobs an operator
/// usually wants to set, then — on an interactive console only — ask for an
/// explicit confirmation. Returns `false` when the operator declines (the
/// caller aborts the sweep). API/MCP and piped/scripted runs are never prompted
/// (they proceed), mirroring how the per-target deadline is gated.
///
/// `cap` is the host ceiling for this sweep: `Some(n)` (random, or sequential
/// with `max_random_hosts` set) or `None` (an unbounded sequential sweep).
async fn full_sweep_advisory_and_confirm(
    module: &Arc<dyn Module>,
    limits: &SchedulerLimits,
    cap: Option<usize>,
    sweep_label: &str,
) -> Result<bool> {
    // Effective service port for the per-host precheck. `limits.precheck_port`
    // is already resolved to `setg port` if set, else the module's own
    // `default_port` (see run_with_limits_shared) — exactly the "default to the
    // module's port" behaviour. Surface where it came from so a stale global
    // `setg port` that differs from the module default is visible.
    let module_default = module.info().default_port;
    let global_port = match crate::tenant::resolve().global_options().try_get("port") {
        Some(v) => match v.trim().parse::<u16>() {
            Ok(p) => Some(p),
            Err(e) => {
                // Surface, don't swallow: a bad `setg port` would otherwise be
                // silently ignored and the operator would never know why the
                // precheck used a different port.
                crate::meprintln!("[!] Ignoring invalid `setg port` value '{}': {e}", v.trim());
                None
            }
        },
        None => None,
    };
    let port_line = match (limits.precheck_port, global_port, module_default) {
        (Some(p), Some(_), Some(d)) if p != d => {
            format!("{p}  (from `setg port`; this module's default is {d})")
        }
        (Some(p), Some(_), _) => format!("{p}  (from `setg port`)"),
        (Some(p), None, _) => format!("{p}  (module default)"),
        (None, _, _) => {
            "none — this module declares no default port, so every host is probed".to_string()
        }
    };
    let host_cap = match cap {
        Some(n) => format!("{n} hosts"),
        None => "unbounded (entire public IPv4 space)".to_string(),
    };
    // Report the EFFECTIVE exclusion count (bug 1.38): `shared().networks()`
    // ignores `setg block_internal off`, so an operator who disabled internal
    // blocking was told the default RFC1918/bogon count while the sweep
    // actually ran with none of those exclusions applied.
    let excl = exclusion_set_for_sweep().networks().len();

    crate::mprintln!(
        "{}",
        format!(
            "[!] {sweep_label}: '{}' will probe public hosts across the whole Internet.",
            module.info().name
        )
        .yellow()
        .bold()
    );
    crate::mprintln!(
        "{}",
        "    Settings for this sweep (override with `setg <key> <value>`):".yellow()
    );
    crate::mprintln!("      {:<17}{}", "port:", port_line);
    crate::mprintln!(
        "      {:<17}{}   {}",
        "concurrency:",
        limits.concurrency,
        "(setg concurrency <n>)".dimmed()
    );
    crate::mprintln!(
        "      {:<17}{}   {}",
        "host cap:",
        host_cap,
        "(setg max_random_hosts <n>)".dimmed()
    );
    crate::mprintln!(
        "      {:<17}{}s   {}",
        "per-host timeout:",
        limits.timeout_secs,
        "(setg timeout <n>)".dimmed()
    );
    crate::mprintln!(
        "      {:<17}{} networks excluded (RFC1918/bogons/...)   {}",
        "exclusions:",
        excl,
        "(setg exclusions ...)".dimmed()
    );

    // Only a human at an interactive console is asked to confirm. API/MCP runs
    // (api_mode) and piped/scripted CLI runs (stdin not a TTY) proceed — they
    // opted in by passing the target and there is no keyboard to answer —
    // except that an unattended API run needs an explicit, persisted opt-in:
    // a full-Internet sweep is the single most abusive operation the
    // framework can perform, and a hostile or misconfigured API caller
    // should not be able to trigger one silently. `setg
    // allow_internet_sweep y` is that opt-in; it is also recorded in the
    // sweep log so the decision is auditable.
    let cfg = crate::config::get_module_config();
    let interactive_console = !cfg.api_mode && std::io::stdin().is_terminal();
    if !interactive_console {
        if cfg.api_mode {
            let allowed = crate::tenant::resolve()
                .global_options()
                .try_get("allow_internet_sweep")
                .map(|v| crate::options::OptionSpec::parse_bool(&v))
                .unwrap_or(false);
            if !allowed {
                crate::meprintln!(
                    "{}",
                    "[!] Full-internet sweep refused in API/piped mode: set `setg allow_internet_sweep y` to permit it (the decision is recorded in the sweep log).".red()
                );
                return Ok(false);
            }
            crate::mprintln!(
                "{}",
                "[*] Full-internet sweep permitted by `setg allow_internet_sweep y` — logged."
                    .yellow()
            );
        }
        return Ok(true);
    }
    let proceed =
        crate::utils::prompt_yes_no("Proceed with the full-internet sweep?", false).await?;
    if !proceed {
        crate::mprintln!(
            "{}",
            "[*] Full-internet sweep aborted by operator.".yellow()
        );
    }
    Ok(proceed)
}

/// Print what a run WOULD do, then dispatch nothing (`--plan`).
///
/// Everything shown is resolved from the same sources the real run uses:
/// limits (with the module's default port / gentle-concurrency fallback),
/// the target shape, and the precheck settings. Host counts are exact for
/// CIDR/file/multi targets and the operator's cap for sweeps.
async fn print_scan_plan(module: &Arc<dyn Module>, target: &Target, limits: &SchedulerLimits) {
    let host_shape = match target {
        Target::Single(s) => format!("single host '{s}'"),
        Target::Cidr(c) => match crate::utils::parse_subnet(c) {
            Ok(net) => format!(
                "CIDR {} — {} host(s)",
                c,
                crate::utils::subnet_host_count(&net)
            ),
            Err(e) => format!("CIDR {} — unparseable ({e})", c),
        },
        Target::File(p) => {
            let count = std::fs::read_to_string(p)
                .map(|c| c.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0);
            format!("file '{}' — {} target(s)", p.display(), count)
        }
        Target::Multi(parts) => {
            format!("{} target(s)", parts.len())
        }
        Target::Random => {
            if limits.max_random_hosts >= 1_000_000 {
                "full-internet sweep (entire public IPv4 space)".to_string()
            } else {
                format!("random sweep — up to {} host(s)", limits.max_random_hosts)
            }
        }
        Target::Sequential(_) => {
            format!("in-order sweep — up to {} host(s)", limits.max_random_hosts)
        }
    };

    let caps = module.capabilities();
    crate::mprintln!();
    crate::mprintln!("{}", "=== Execution plan (dry run) ===".cyan().bold());
    crate::mprintln!("  {:<20}{}", "module:", module.info().name);
    crate::mprintln!(
        "  {:<20}{}",
        "default port:",
        module
            .info()
            .default_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "none (every host is probed)".to_string())
    );
    crate::mprintln!(
        "  {:<20}{}",
        "target kind:",
        format!("{:?}", caps.effective_target_kind())
    );
    crate::mprintln!("  {:<20}{}", "interactive:", caps.interactive);
    crate::mprintln!("  {:<20}{}", "non-destructive:", caps.check_only);
    crate::mprintln!(
        "  {:<20}{}",
        "high concurrency ok:",
        caps.safe_for_high_concurrency
    );
    crate::mprintln!("  {:<20}{}", "requires root:", caps.requires_root);
    crate::mprintln!("  {:<20}{}", "scope:", host_shape);
    crate::mprintln!(
        "  {:<20}{}",
        "precheck port:",
        limits
            .precheck_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "none".to_string())
    );
    crate::mprintln!(
        "  {:<20}{}   {}",
        "concurrency:",
        limits.concurrency,
        "(setg concurrency <n>)".dimmed()
    );
    crate::mprintln!(
        "  {:<20}{}s   {}",
        "per-host timeout:",
        limits.timeout_secs,
        "(setg timeout <n>)".dimmed()
    );
    crate::mprintln!(
        "  {:<20}{}",
        "honeypot precheck:",
        limits.honeypot_detection
    );
    crate::mprintln!("  {:<20}{:?}", "max host attempts:", MAX_HOST_ATTEMPTS);
    crate::mprintln!();
    crate::mprintln!(
        "{}",
        "[*] Plan only — nothing was dispatched. Re-run without --plan to execute.".green()
    );
    crate::mprintln!();
}

// ============================================================
// HELPERS
// ============================================================

/// Wait for every task currently in the per-fanout `JoinSet` to finish.
/// We can't use `Semaphore::acquire_many(concurrency)` for this barrier
/// when the semaphore is shared (a sibling sub-target via `fanout_multi`
/// might still hold permits). The `JoinSet` tracks *this* fanout's spawns
/// only.
/// True when `ip` is the network ID or the broadcast ID of `network` and those
/// two addresses are NOT usable hosts (I21).
///
/// Only a /30 qualifies: it is the smallest IPv4 prefix whose network and
/// broadcast IDs are distinct addresses that are nevertheless not hosts. A
/// /31 is an RFC-3021 point-to-point link and a /32 is a single host — every
/// address in both is usable, and `fanout_cidr` already short-circuits
/// one-address ranges before checking. Longer prefixes keep their .0/.255
/// hosts out via the reserved/exclusion filters that `fanout_random` already
/// applies, and probing them costs a vanishing share of the sweep.
fn is_cidr_network_or_broadcast(ip: std::net::IpAddr, network: &ipnetwork::IpNetwork) -> bool {
    if let (std::net::IpAddr::V4(v4), ipnetwork::IpNetwork::V4(net)) = (&ip, network) {
        let v4 = *v4;
        return net.prefix() == 30 && (v4 == net.network() || v4 == net.broadcast());
    }
    false
}

/// Wait for every task currently in the per-fanout `JoinSet` to finish,
/// counting a panicking host task as a FAILED host (bug 1.17).
///
/// A panicked per-host task used to be logged at `tracing::debug` and counted
/// as neither success nor failure, so a fan-out in which every host task
/// panicked still reported `success: true` and "0 failures" to the operator,
/// the exit code and the background job. Count it and warn on stderr so the
/// failure is impossible to miss.
async fn drain_joinset(joinset: &mut tokio::task::JoinSet<()>, stats: &ScanStats) {
    while let Some(res) = joinset.join_next().await {
        match res {
            Ok(()) => {}
            Err(e) if e.is_cancelled() => {
                // Cancellation is the normal Ctrl-C shutdown path, not a host
                // failure.
                tracing::trace!("spawned task cancelled: {e}");
            }
            Err(e) => {
                stats.failed.fetch_add(1, Ordering::Relaxed);
                crate::meprintln!("[!] Scanned host task panicked: {e:#}");
            }
        }
    }
}

/// Open (or resume) a crash-recovery checkpoint for a fan-out invocation.
/// On resume, prints how many targets were already processed. On failure,
/// logs and returns `None` so the scan continues without resume support.
async fn open_checkpoint(
    module_path: &str,
    target_label: &str,
) -> Option<Arc<crate::checkpoint::CheckpointWriter>> {
    // `--resume <SCAN_ID>` (when given) overrides the derived id for this
    // run; otherwise the deterministic `(module, target)` id resumes
    // implicitly.
    let derived = crate::checkpoint::auto_scan_id(module_path, target_label);
    let scan_id = match crate::checkpoint::requested_scan_id() {
        Some(requested) => {
            if requested != derived {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[*] Resuming explicit scan id '{}' (this run's derived id would be '{}').",
                        requested, derived
                    )
                    .cyan()
                );
            }
            requested.to_string()
        }
        None => derived,
    };
    match crate::checkpoint::CheckpointWriter::open(&scan_id, module_path, target_label) {
        Ok(cp) => {
            let prior = cp.count().await;
            if prior > 0 {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[*] Resuming checkpoint '{}' — {} targets already processed, will skip.",
                        scan_id, prior
                    )
                    .green()
                );
            }
            Some(Arc::new(cp))
        }
        Err(e) => {
            crate::meprintln!(
                "[!] Could not open checkpoint: {}. Continuing without resume.",
                e
            );
            None
        }
    }
}

/// Record a target as processed, swallowing only at debug-trace level so
/// scans don't terminate on transient disk errors.
async fn record_checkpoint(cp: &Option<Arc<crate::checkpoint::CheckpointWriter>>, target: &str) {
    if let Some(cp) = cp.as_ref()
        && let Err(e) = cp.record(target).await
    {
        tracing::debug!(target = %target, "checkpoint record failed: {e:#}");
    }
}

/// Final flush + delete-on-success. The checkpoint file is preserved on
/// cancellation/abort so the next run resumes; cleanly-finished scans
/// remove the file.
async fn finalize_checkpoint(
    cp: &Option<Arc<crate::checkpoint::CheckpointWriter>>,
    completed_cleanly: bool,
) {
    let Some(cp) = cp.as_ref() else { return };
    if let Err(e) = cp.flush().await {
        crate::meprintln!("[!] Checkpoint flush failed: {e:#}");
    }
    if completed_cleanly && let Err(e) = cp.finish().await {
        crate::meprintln!("[!] Checkpoint finalize failed: {e:#}");
    }
}

/// Build the end-of-scan summary and final `ModuleOutcome`.
///
/// Async because it awaits the findings lock. It used to call
/// `blocking_lock()`, which panics ("Cannot block the current thread from
/// within a runtime") whenever called inside the tokio runtime — i.e. at
/// the end of EVERY completed mass scan, killing the summary and skipping
/// finding routing entirely.
async fn finalize(
    label: &str,
    stats: &ScanStats,
    total: usize,
    completed_cleanly: bool,
) -> ModuleOutcome {
    let s = stats.snapshot();
    // Publish the final per-target breakdown to the job's scan counters (if this
    // run is a backgrounded job that scoped them) so `jobs`/get_detail reports
    // real total/succeeded/failed instead of always-zero.
    //
    // `fetch_add`, not `store` (bug 1.35): under `fanout_multi` every sub-target
    // ran `finalize` and stored ITS OWN totals, so the last sub-target's
    // numbers won and a multi run reported one host examined no matter how many
    // it had covered. Adding aggregates across sub-targets (and is identical
    // for a single, non-multi run, where exactly one `finalize` executes).
    if let Some(c) = crate::context::scan_counters() {
        c.total.fetch_add(total as u64, Ordering::Relaxed);
        c.succeeded.fetch_add(s.success as u64, Ordering::Relaxed);
        c.failed.fetch_add(s.failed as u64, Ordering::Relaxed);
    }
    crate::mprintln!("\n{}", format!("=== {} Summary ===", label).cyan().bold());
    crate::mprintln!("  Hosts examined:  {} / {}", s.considered, total);
    crate::mprintln!(
        "  Module ran on:   {}  ({} ok, {} errored)",
        s.processed,
        s.success,
        s.failed
    );
    if s.skipped > 0 {
        crate::mprintln!(
            "  {}",
            format!(
                "Skipped:         {}  (no service port / honeypot / already done)",
                s.skipped
            )
            .yellow()
        );
    }
    // The headline number the operator actually cares about: did the scan
    // find anything? `success`/`ok` only means a host did not error — it is
    // not a hit. Surface findings explicitly so a scan that ran cleanly but
    // found nothing reads as "0 findings", not "N successful".
    // Drain the findings instead of cloning them (I13): the old
    // `lock().iter().cloned().collect()` copied every finding — on a big sweep
    // that is a second full copy of the results purely to print them.
    let findings: Vec<Finding> = {
        let mut guard = stats.findings.lock().await;
        std::mem::take(&mut *guard)
    };
    if s.hits > 0 {
        crate::mprintln!(
            "  {}",
            format!("Findings:        {}  (saved to loot / workspace)", s.hits)
                .green()
                .bold()
        );
        // List what was actually found, not just the count. Under a mass scan
        // the per-host hit lines scroll away behind progress output, so the
        // operator otherwise sees "Findings: N" with no idea *what* — e.g.
        // which proxies/hosts. Cap the list so a huge sweep cannot flood the
        // terminal; the full set is still persisted to loot / workspace.
        const MAX_LISTED: usize = 100;
        for f in findings.iter().take(MAX_LISTED) {
            crate::mprintln!("    {}", format!("[+] {}", f.message).green());
        }
        if findings.len() > MAX_LISTED {
            crate::mprintln!(
                "    {}",
                format!(
                    "… and {} more (see loot / workspace)",
                    findings.len() - MAX_LISTED
                )
                .dimmed()
            );
        }
    } else {
        crate::mprintln!("  {}", "Findings:        0  (nothing found)".yellow());
    }
    // A scan that was cancelled (Ctrl-C) or auto-aborted stopped before
    // examining every host, so its result is NOT a clean success even if no
    // host errored — surfacing it as `success: true` would make an interrupted
    // run indistinguishable from a complete one.
    ModuleOutcome {
        success: completed_cleanly && s.failed == 0,
        findings,
    }
}

/// Auto-route findings into LootStore / Workspace / events bus.
async fn route_findings(outcome: &ModuleOutcome, module: &dyn Module) {
    let module_name = module.info().name;
    for f in &outcome.findings {
        let kind_str = match f.kind {
            FindingKind::Vulnerable => "vulnerable",
            FindingKind::Credential => "credential",
            FindingKind::OpenPort => "open_port",
            FindingKind::Banner => "banner",
            FindingKind::Note => "note",
        };
        match f.kind {
            FindingKind::Credential => {
                let payload = f
                    .data
                    .as_ref()
                    .and_then(|v| serde_json::to_vec(v).ok())
                    .unwrap_or_else(|| f.message.as_bytes().to_vec());
                if crate::loot::store_loot(
                    &f.target,
                    "credential",
                    &f.message,
                    &payload,
                    &module_name,
                )
                .await
                .is_none()
                {
                    // Buffer-aware output: raw eprintln! bypasses OUTPUT_BUFFER
                    // and is lost in API/job runs.
                    crate::meprintln!("[!] Failed to store loot for {}", f.target);
                }
                // Also persist to structured credential store if we can extract user/pass
                if let Some(ref data) = f.data {
                    if let (Some(user), Some(pass)) = (
                        data.get("username").and_then(|v| v.as_str()),
                        data.get("password").and_then(|v| v.as_str()),
                    ) {
                        let service = data
                            .get("service")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        // Validate the port instead of truncating it with
                        // `as u16` (bug 1.29): `port: 70000` used to collide
                        // with 4464, silently misfiling a credential under a
                        // port the service never listens on. An out-of-range
                        // port is reported and the structured store is skipped
                        // (the loot entry above still records the finding).
                        let port_raw = data.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
                        match u16::try_from(port_raw) {
                            Ok(port) => {
                                match crate::cred_store::store_credential(
                                    crate::cred_store::NewCred {
                                        host: &f.target,
                                        port,
                                        service,
                                        username: user,
                                        secret: pass,
                                        cred_type: crate::cred_store::CredType::Password,
                                        source_module: &module_name,
                                    },
                                )
                                .await
                                {
                                    Some(id) => tracing::debug!(
                                        target = %f.target,
                                        "stored structured credential {id}"
                                    ),
                                    None => crate::meprintln!(
                                        "[!] Failed to store structured credential for {} (credential was still saved to loot).",
                                        f.target
                                    ),
                                }
                            }
                            Err(e) => crate::meprintln!(
                                "[!] Credential finding for {} has out-of-range port {port_raw} ({e}) — refusing to truncate it; the credential was saved to loot but not to the structured store.",
                                f.target
                            ),
                        }
                    }
                }
            }
            FindingKind::Vulnerable => {
                // `add_note` no-ops (silently) for a host that was never
                // tracked, so register it first — otherwise a vuln found on a
                // freshly-seen host (or a non-IP target like a BLE MAC) would
                // be dropped on the floor.
                crate::workspace::track_host(&f.target, None, None).await;
                crate::workspace::add_note(&f.target, &format!("[{}] {}", module_name, f.message))
                    .await;
            }
            FindingKind::OpenPort | FindingKind::Banner | FindingKind::Note => {
                crate::workspace::track_host(&f.target, None, None).await;
                if !f.message.is_empty() {
                    crate::workspace::add_note(
                        &f.target,
                        &format!("[{}] {}", module_name, f.message),
                    )
                    .await;
                }
            }
        }
        crate::events::emit(crate::events::ModuleEvent::Finding {
            module: module_name.clone(),
            target: f.target.clone(),
            kind: kind_str.to_string(),
            message: f.message.clone(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `concurrency = 0` used to build a zero-permit semaphore, which never
    /// grants — the mass scan hung forever with no output and no error.
    #[test]
    fn zero_concurrency_is_raised_to_one() {
        assert_eq!(effective_concurrency(0), 1); // audit-allow: test
        assert_eq!(effective_concurrency(1), 1); // audit-allow: test
        assert_eq!(effective_concurrency(50), 50); // audit-allow: test
    }

    /// There is no *policy* ceiling on concurrency — the operator chooses the
    /// value that fits their target set. The only cap is the safety clamp to
    /// `Semaphore::MAX_PERMITS`, which exists solely so an absurd request such
    /// as `usize::MAX` cannot make `Semaphore::new` panic (the clamp in
    /// `effective_concurrency` is intentional and must not be retuned).
    #[test]
    fn concurrency_is_clamped_to_semaphore_max() {
        // A realistic operator value passes through untouched: no policy cap.
        assert_eq!(effective_concurrency(100_000), 100_000); // audit-allow: test
        // A physically impossible value is clamped to the semaphore ceiling
        // (usize::MAX >> 3) so Semaphore::new cannot panic; this is a crash
        // guard, NOT a policy ceiling on legitimate mass scans.
        assert_eq!(effective_concurrency(usize::MAX), Semaphore::MAX_PERMITS); // audit-allow: test
    }

    /// A semaphore built from the effective concurrency must actually grant a
    /// permit. This is the behaviour the zero-permit bug destroyed.
    #[tokio::test]
    async fn effective_concurrency_semaphore_grants() {
        let sem = Semaphore::new(effective_concurrency(0));
        let permit = sem.acquire().await;
        assert!(permit.is_ok(), "semaphore must grant at least one permit"); // audit-allow: test
    }

    /// A module that drives the local Bluetooth radio must never be fanned
    /// out across a mass target. `0.0.0.0` is the operator's alias for the
    /// full-internet sweep, so a radio module used to answer "will probe
    /// public hosts across the whole Internet" (3.6 billion hosts) for a
    /// module that never opens a socket.
    #[tokio::test]
    #[cfg_attr(miri, ignore)] // from_global_options resolves the home dir (getpwuid_r); Miri blocks it
    async fn radio_module_refuses_mass_target() {
        struct RadioModule;

        #[async_trait::async_trait]
        impl crate::module::Module for RadioModule {
            fn info(&self) -> crate::module_info::ModuleInfo {
                crate::module_info::ModuleInfo {
                    name: "test radio module".to_string(),
                    description: "test".to_string(),
                    authors: vec![],
                    references: vec![],
                    disclosure_date: None,
                    rank: crate::module_info::ModuleRank::Normal,
                    default_port: None,
                }
            }

            fn capabilities(&self) -> crate::module::Capabilities {
                crate::module::Capabilities {
                    target_kind: crate::module::TargetKind::Radio,
                    ..Default::default()
                }
            }

            async fn run(
                &self,
                _ctx: &crate::module::ModuleCtx,
            ) -> anyhow::Result<crate::module::ModuleOutcome> {
                Ok(crate::module::ModuleOutcome::ok())
            }
        }

        let module: Arc<dyn crate::module::Module> = Arc::new(RadioModule);
        let err = run_with_limits(
            module,
            crate::module::Target::Random,
            crate::module::ModuleOptions::default(),
            false,
            SchedulerLimits::from_global_options(),
            "test/radio",
        )
        .await
        .expect_err("a radio module must refuse a mass target"); // audit-allow: test
        let msg = format!("{err:#}");
        let explains_why = msg.contains("LOCAL Bluetooth radio");
        assert!(explains_why, "error must explain why: {msg}"); // audit-allow: test
    }

    /// A device address IS a target: the radio modules address a peer by MAC.
    /// The generic target parser used to claim it for IPv6 (five colons) and
    /// reject it with "Invalid IPv6 address format", which made `set target
    /// AA:BB:CC:DD:EE:FF` and `run -t AA:BB:CC:DD:EE:FF` unreachable.
    #[test]
    #[cfg_attr(miri, ignore)] // Target::parse stats the path (statx); Miri blocks that under isolation
    fn device_address_parses_as_a_target() {
        let target = crate::module::Target::parse("AA:BB:CC:DD:EE:FF").expect("MAC target"); // audit-allow: test
        assert_eq!(target.as_single(), Some("AA:BB:CC:DD:EE:FF")); // audit-allow: test
        assert!(!target.is_mass(), "a device address is not a mass target"); // audit-allow: test
    }
}
