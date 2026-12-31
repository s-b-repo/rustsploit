// src/module.rs
//
// Module trait + compile-time registry. Every module implements `Module`,
// self-registers via `register_native_module!` (which expands to an
// `inventory::submit!`), and gets dispatched by the unified `Scheduler`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;

use crate::module_info::ModuleInfo;

// ============================================================
// CATEGORY
// ============================================================

/// Module category — corresponds to `src/modules/<category>/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Category {
    Scanners,
    Exploits,
    Creds,
    Osint,
    Plugins,
    Post,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scanners => "scanners",
            Self::Exploits => "exploits",
            Self::Creds => "creds",
            Self::Osint => "osint",
            Self::Plugins => "plugins",
            Self::Post => "post",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "scanners" | "scanner" => Some(Self::Scanners),
            "exploits" | "exploit" => Some(Self::Exploits),
            "creds" | "credential" | "credentials" => Some(Self::Creds),
            "osint" => Some(Self::Osint),
            "plugins" | "plugin" => Some(Self::Plugins),
            "post" => Some(Self::Post),
            _ => None,
        }
    }
}

impl std::fmt::Display for Category {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ============================================================
// TARGET
// ============================================================

/// A scan target. Replaces the loose `&str` plumbed through every module.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Target {
    /// Single host: `"10.0.0.1"`, `"example.com"`, `"[2001:db8::1]:80"`.
    Single(String),
    /// CIDR range, normalized: `"10.0.0.0/24"`.
    Cidr(String),
    /// Multiple targets — recursively any other variant.
    Multi(Vec<Target>),
    /// File containing one target per line (blank/comment lines skipped).
    File(PathBuf),
    /// Random public-internet scan.
    Random,
    /// Sequential public-internet sweep starting at the given IPv4 (as a u32),
    /// running in order up to the last public address.
    Sequential(u32),
}

/// First public IPv4 address (`1.0.0.0`) — `0.0.0.0/8` is reserved.
pub const FIRST_PUBLIC_IPV4: u32 = 0x0100_0000;

impl Target {
    /// Parse a raw user-supplied string into a `Target`. Delegates host/port
    /// validation to `crate::utils::normalize_target` and reuses
    /// `crate::utils::bruteforce::is_subnet_target` / `is_mass_scan_target`
    /// to stay consistent with the legacy dispatcher.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            anyhow::bail!("Target cannot be empty");
        }
        // The sweep markers are matched case-insensitively (`random`,
        // `RANDOM`, `Random` are the same operator intent) — only the
        // hostname / file / comma-list spellings below keep the exact
        // original casing the operator typed.
        let lower = trimmed.to_ascii_lowercase();
        // `Target::Random` is the full-internet random sweep. It is triggered by
        // the markers `random`, `0.0.0.0/0`, and bare `0.0.0.0` (operator opt-in
        // 2026-06-09 — reverses the earlier M45 rule that made `0.0.0.0` a single
        // host). The scheduler shows a per-sweep advisory and, on an interactive
        // console, an explicit confirmation before it actually fans out (see
        // `fanout_random` / `fanout_sequential`). CIDR ranges and file paths are
        // handled below as `Cidr` / `File`.
        if lower == "random" || lower == "0.0.0.0/0" || lower == "0.0.0.0" {
            return Ok(Target::Random);
        }
        // Sequential full-public-IPv4 sweep: `seq`/`sequential` start at the
        // first public address; `seq:<ip>`/`sequential:<ip>` start at <ip>.
        if lower == "seq" || lower == "sequential" {
            return Ok(Target::Sequential(FIRST_PUBLIC_IPV4));
        }
        if let Some(rest) = lower
            .strip_prefix("seq:")
            .or_else(|| lower.strip_prefix("sequential:"))
        {
            let rest = rest.trim();
            if rest.is_empty() {
                return Ok(Target::Sequential(FIRST_PUBLIC_IPV4));
            }
            let ip: std::net::Ipv4Addr = rest
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid sequential start IP '{}': {e}", rest))?;
            return Ok(Target::Sequential(u32::from(ip)));
        }
        if trimmed.contains(',') {
            const MAX: usize = 4096;
            let parts: Vec<&str> = trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(MAX + 1)
                .collect();
            if parts.is_empty() {
                anyhow::bail!("Target list cannot be empty");
            }
            if parts.len() > MAX {
                anyhow::bail!("Too many comma-separated targets (max {})", MAX);
            }
            if parts.len() == 1 {
                if let Some(only) = parts.first() {
                    return Self::parse(only);
                }
                anyhow::bail!("Target list cannot be empty");
            }
            let mut out = Vec::with_capacity(parts.len());
            for p in parts {
                out.push(Self::parse(p)?);
            }
            return Ok(Target::Multi(out));
        }
        // File targets must be detected before normalize_target rejects them
        // as containing path traversal. In API/MCP/remote multi-tenant mode,
        // local file targets are strictly forbidden so remote callers cannot
        // read server-local files (e.g. /etc/passwd, pq_host_key) or bypass
        // SSRF filtering via file contents.
        let remote_api = crate::config::get_module_config().api_mode
            || crate::tenant::current_tenant_id().is_some();
        if !crate::utils::is_subnet_target(trimmed) {
            let candidate = std::path::Path::new(trimmed);
            if !remote_api && candidate.is_file() {
                return Ok(Target::File(PathBuf::from(trimmed)));
            }
            if remote_api && (trimmed.starts_with('/') || trimmed.contains("..")) {
                anyhow::bail!(
                    "File path targets ('{}') are not permitted in API/MCP mode",
                    trimmed
                );
            }
        }
        if crate::utils::is_subnet_target(trimmed) {
            return Ok(Target::Cidr(crate::utils::normalize_target(trimmed)?));
        }
        Ok(Target::Single(crate::utils::normalize_target(trimmed)?))
    }

    /// True if this target requires fan-out across many hosts.
    pub fn is_mass(&self) -> bool {
        matches!(
            self,
            Target::Cidr(_)
                | Target::Multi(_)
                | Target::File(_)
                | Target::Random
                | Target::Sequential(_)
        )
    }

    /// Borrow the underlying single-host string, if any.
    pub fn as_single(&self) -> Option<&str> {
        match self {
            Target::Single(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Render back into the canonical string form modules expect.
    /// `Multi` joins with `, `; `Random` becomes `"random"`; `File` becomes
    /// the file path. This is the value passed into legacy `run(&str)` shims.
    pub fn as_legacy_str(&self) -> String {
        match self {
            Target::Single(s) | Target::Cidr(s) => s.clone(),
            Target::Multi(parts) => parts
                .iter()
                .map(Self::as_legacy_str)
                .collect::<Vec<_>>()
                .join(", "),
            Target::File(p) => p.to_string_lossy().into_owned(),
            Target::Random => "random".to_string(),
            Target::Sequential(start) => {
                format!("seq:{}", std::net::Ipv4Addr::from(*start))
            }
        }
    }
}

// ============================================================
// OPTIONS
// ============================================================

/// Typed module options. Replaces ad-hoc `args: &str` parsing.
///
/// Modules read with `opts.get_or("port", 22u16)` etc. Values are also fed
/// into `RunContext.config.custom_prompts` so legacy `cfg_prompt_*` callers
/// see the same answers.
#[derive(Debug, Clone, Default)]
pub struct ModuleOptions {
    inner: Arc<HashMap<String, String>>,
}

impl ModuleOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read an option. The key is folded through
    /// [`crate::options::canonical_key`] the same way `set` folds it, so a
    /// value written as `PORT` is read back as `port` — and `RPORT` and
    /// `port` are the same option, never two.
    pub fn get(&self, key: &str) -> Option<&str> {
        let key = crate::options::canonical_key(key);
        self.inner.get(&key).map(String::as_str)
    }

    pub fn get_or<T>(&self, key: &str, default: T) -> T
    where
        T: std::str::FromStr,
        T::Err: std::fmt::Display,
    {
        let key = crate::options::canonical_key(key);
        match self.inner.get(&key) {
            None => default,
            Some(v) => match v.parse() {
                Ok(parsed) => parsed,
                Err(e) => {
                    tracing::warn!(
                        "option '{}' has invalid value '{}' ({} expected) — using default: {}",
                        key,
                        v,
                        std::any::type_name::<T>(),
                        e
                    );
                    default
                }
            },
        }
    }

    /// Store an option under its canonical key: case-folded and alias-folded
    /// (`PORT`/`RPORT` → `port`), so `{"PORT":"8080"}` lands where a module
    /// reading `port` expects it. This mirrors the `custom_prompts`
    /// precedence: an explicitly supplied option and the tenant-global value
    /// collapse onto the same key instead of shadowing each other.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        let key = crate::options::canonical_key(&key.into());
        Arc::make_mut(&mut self.inner).insert(key, value.into());
        self
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &String)> {
        self.inner.iter()
    }

    pub fn into_inner(self) -> HashMap<String, String> {
        Arc::unwrap_or_clone(self.inner)
    }

    /// Build from a raw map, folding every key through
    /// [`crate::options::canonical_key`] so a legacy map carrying `"PORT"`
    /// is addressed as `port`.
    pub fn from_map(map: HashMap<String, String>) -> Self {
        let folded: HashMap<String, String> = map
            .into_iter()
            .map(|(k, v)| (crate::options::canonical_key(&k), v))
            .collect();
        Self {
            inner: Arc::new(folded),
        }
    }
}

// ============================================================
// CAPABILITIES
// ============================================================

/// What a module's *target* refers to.
///
/// The scheduler and the shell need this to know what a target string means
/// for a given module: an IP/hostname for a network module, a Bluetooth
/// device address for a radio module, and nothing at all for a module that
/// works purely on local state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// A network host — IP, hostname, CIDR, host file or a random sweep.
    /// This is the default: almost every module talks to a host over IP.
    Network,
    /// A local Bluetooth peer, addressed by MAC (`AA:BB:CC:DD:EE:FF`).
    ///
    /// The module drives the LOCAL radio; it never opens a TCP connection to
    /// the target. A network target is therefore meaningless for it, and a
    /// mass target would fan the attack out over millions of hosts.
    Radio,
    /// No target at all — the module works on local state (a btsnoop
    /// capture, the local controller, a local corpus). Any target string is
    /// ignored.
    Local,
}

impl TargetKind {
    /// True when the target is a network host the scheduler can fan out to.
    pub fn is_network(self) -> bool {
        matches!(self, TargetKind::Network)
    }
}

/// Capabilities advertised by a module.
///
/// Mass-scan fan-out is **universal** — handled by `crate::scheduler` for
/// every module. There is no per-module mass-scan flag any more; modules
/// only ever see `Target::Single` per invocation.
///
/// The one exception is the *kind* of target: a module that drives the local
/// Bluetooth radio (or works purely on local state) declares it through
/// `target_kind`, and the framework then refuses to fan it out across a mass
/// target and does not ask the operator for an IP address.
#[derive(Debug, Clone, Copy)]
pub struct Capabilities {
    /// Module is rate-limit-friendly; safe to run with high concurrency.
    pub safe_for_high_concurrency: bool,
    /// Module needs root (raw sockets, ICMP, etc.).
    pub requires_root: bool,
    /// Module performs a non-destructive check and never writes to targets.
    pub check_only: bool,
    /// Module makes outbound network connections.
    pub network: bool,
    /// Module runs an interactive / long-lived session and manages its own
    /// lifetime — the scheduler must NOT wrap it in the per-target timeout.
    pub interactive: bool,
    /// What this module's target refers to.
    pub target_kind: TargetKind,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            // The framework's own default is "mass-scan friendly": every
            // module that does not say otherwise runs at the scheduler's
            // concurrency. A module that hammers a fragile service opts out
            // (`safe_for_high_concurrency: false`) and gets a gentle default
            // unless the operator sets `setg concurrency` explicitly.
            safe_for_high_concurrency: true,
            requires_root: false,
            check_only: false,
            network: true,
            interactive: false,
            target_kind: TargetKind::Network,
        }
    }
}

impl Capabilities {
    /// The target kind this module actually acts on. `network: false` means
    /// the module opens no sockets, so a network target is meaningless for
    /// it and the framework must not require one. The declared kind is kept
    /// where it still describes the target: a radio module drives the local
    /// radio against a device address even though it never opens a socket,
    /// so it stays `Radio`; everything else works on local state.
    ///
    /// Scheduler-facing code MUST use this (not the raw `target_kind`) when
    /// deciding fan-out and target requirements.
    pub fn effective_target_kind(&self) -> TargetKind {
        if !self.network {
            return match self.target_kind {
                TargetKind::Radio => TargetKind::Radio,
                _ => TargetKind::Local,
            };
        }
        self.target_kind
    }
}

// ============================================================
// FINDINGS / OUTCOME
// ============================================================

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum FindingKind {
    Vulnerable,
    Credential,
    OpenPort,
    Banner,
    Note,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub target: String,
    pub kind: FindingKind,
    pub message: String,
    pub data: Option<serde_json::Value>,
}

/// Outcome of a module run. The scheduler routes findings into
/// `LootStore`/`Workspace` automatically.
#[derive(Debug, Default)]
pub struct ModuleOutcome {
    pub success: bool,
    pub findings: Vec<Finding>,
}

impl ModuleOutcome {
    pub fn ok() -> Self {
        Self {
            success: true,
            findings: Vec::new(),
        }
    }

    pub fn fail() -> Self {
        Self {
            success: false,
            findings: Vec::new(),
        }
    }

    pub fn with(mut self, finding: Finding) -> Self {
        self.findings.push(finding);
        self
    }
}

// ============================================================
// CONTEXT
// ============================================================

/// Per-run module context. Constructed by the scheduler before `run` /
/// `check`. Modules read everything they need from here — no global state,
/// no string parsing, no ad-hoc parameter conventions.
pub struct ModuleCtx {
    pub target: Target,
    pub options: ModuleOptions,
    pub cancel: tokio_util::sync::CancellationToken,
    pub batch_mode: bool,
    /// Prompt-harvest dry run. Before a mass-scan batch the scheduler runs the
    /// module once against a placeholder host purely to gather the operator's
    /// `cfg_prompt_*` answers (which get cached for the whole batch). When this
    /// is set, a module should answer its prompts and then return EARLY without
    /// any network work or file writes — the run exists only to populate the
    /// prompt cache, so any real effect against the placeholder host is wasted
    /// and misleading.
    pub prompt_only: bool,
    pub verbose: bool,
    /// Tenant identity (multi-tenant API isolation). `None` in CLI/shell mode.
    pub tenant_id: Option<String>,
    /// Optional shared prompt cache (mass-scan / CIDR runs share answers).
    pub prompt_cache: Option<crate::context::PromptCache>,
    /// Process-wide hierarchical rate limiter (global → per-module → per-target).
    /// Native modules call `ctx.rate_limit(target).await` before each network
    /// round trip.
    pub limiter: Arc<crate::rate_limit::GlobalLimiter>,
    /// Module path (`"category/name"`) — set by the scheduler before
    /// invoking `run` so the rate limiter can key per-module buckets.
    pub module_path: String,
}

impl ModuleCtx {
    pub fn new(target: Target) -> Self {
        Self {
            target,
            options: ModuleOptions::default(),
            cancel: tokio_util::sync::CancellationToken::new(),
            batch_mode: false,
            prompt_only: false,
            verbose: false,
            tenant_id: None,
            prompt_cache: None,
            limiter: crate::rate_limit::shared(),
            module_path: String::new(),
        }
    }

    /// Acquire one permit at every rate-limit tier (global / module / target).
    /// No-op when all tiers have RPS = 0 (the default).
    pub async fn rate_limit(&self, target_host: &str) {
        self.limiter.acquire(&self.module_path, target_host).await;
    }

    /// Spawn a tracked tokio task whose handle is registered on the
    /// active `RunContext`. The scheduler aborts every tracked spawn in
    /// `Module::cleanup`, so cancelled / failed runs don't leak orphan
    /// tasks. Falls back to a plain `tokio::spawn` when invoked outside
    /// a scheduled run.
    pub fn spawn<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        crate::context::spawn(future);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Convert into a `RunContext` for executing modules.
    pub fn build_run_context(&self, target_str: String) -> crate::context::RunContext {
        let mut cfg = crate::config::get_module_config();
        // Canonicalise existing per-request `custom_prompts` keys first so a
        // caller's `RPORT`/`THREADS` cannot be shadowed by canonical `port`/
        // `concurrency` from `ModuleOptions`.
        let mut canonical_prompts =
            std::collections::HashMap::with_capacity(cfg.custom_prompts.len());
        let mut raw_entries: Vec<(String, String)> = cfg.custom_prompts.into_iter().collect();
        raw_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, v) in raw_entries {
            let ck = crate::options::canonical_key(&k);
            canonical_prompts.entry(ck).or_insert(v);
        }
        cfg.custom_prompts = canonical_prompts;
        // Surface non-reserved ModuleOptions into custom_prompts only when not
        // already provided per-request. Never promote `target` or `__*` keys
        // above `RunContext.target`: promoting a stale global `target` into
        // `custom_prompts` would override every per-host fan-out target.
        for (k, v) in self.options.iter() {
            let ck = crate::options::canonical_key(k);
            if ck == "target" || ck.starts_with("__") {
                continue;
            }
            cfg.custom_prompts.entry(ck).or_insert_with(|| v.clone());
        }
        let mut rc = if let Some(cache) = &self.prompt_cache {
            crate::context::RunContext::with_prompt_cache(cfg, cache.clone(), target_str)
        } else {
            crate::context::RunContext::with_target(cfg, target_str)
        };
        rc = rc.with_cancellation(self.cancel.clone());
        rc.tenant_id = self.tenant_id.clone();
        rc.module_path = self.module_path.clone();
        // Propagate batch / prompt-harvest state so cfg_prompt_* and
        // answer-persistence behave per-run instead of process-wide.
        rc.batch_mode = self.batch_mode;
        rc.prompt_only = self.prompt_only;
        rc
    }
}

// ============================================================
// MODULE TRAIT
// ============================================================

/// Every module implements this. Registered via `inventory::submit!`.
#[async_trait]
pub trait Module: Send + Sync {
    /// Static metadata (name, description, references, rank).
    fn info(&self) -> ModuleInfo;

    /// Capabilities — defaults to "single-target, network-bound module".
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    /// Pre-flight validation, run by the scheduler **once** per CLI/API
    /// invocation, *before* any per-host fan-out.
    ///
    /// Use this to validate `ctx.options` (required wordlist exists,
    /// supplied port is in 1..=65535, root privilege available, etc.) so
    /// the operator gets a single error instead of `N` identical errors
    /// across `N` hosts in a /16 scan. Default: succeed.
    async fn pre_check(&self, ctx: &ModuleCtx) -> Result<()> {
        tracing::trace!(
            "pre_check not implemented for {} (target {:?})",
            self.info().name,
            ctx.target
        );
        Ok(())
    }

    /// Cleanup hook, run by the scheduler **once** after the whole
    /// fan-out completes (or is cancelled). Use this to release
    /// long-lived resources (open files, persistent connections) that
    /// would otherwise leak.
    ///
    /// `outcome` is the final aggregate (`success` count, total findings).
    /// Default: no-op.
    async fn cleanup(&self, ctx: &ModuleCtx, outcome: &ModuleOutcome) -> Result<()> {
        tracing::trace!(
            "cleanup not implemented for {} (target {:?}, success: {})",
            self.info().name,
            ctx.target,
            outcome.success
        );
        Ok(())
    }

    /// Run the module against `ctx.target`. The scheduler dispatches this
    /// once per host. Mass-scan fan-out is handled at the scheduler tier;
    /// modules only ever see `Target::Single` here.
    async fn run(&self, ctx: &ModuleCtx) -> Result<ModuleOutcome>;
}

// ============================================================
// REGISTRY (compile-time, via `inventory`)
// ============================================================

/// One entry per module — registered with `inventory::submit!`.
pub struct ModuleEntry {
    pub category: Category,
    /// Slash-separated short name within its category, e.g. `"ssh/known_vuln"`.
    pub name: &'static str,
    /// Constructs the module instance. Modules are typically zero-sized.
    pub factory: fn() -> Box<dyn Module>,
}

inventory::collect!(ModuleEntry);

/// Walk every registered module.
pub fn registered() -> impl Iterator<Item = &'static ModuleEntry> {
    inventory::iter::<ModuleEntry>.into_iter()
}

/// Look up a module by:
///  - `"category/name/with/path"` (full match — exact `entry.name`),
///  - `"name/with/path"` (any category — exact `entry.name`),
///  - `"leaf"` (the part after the last `/` in `entry.name` — first match
///    wins, matching legacy short-name behaviour).
pub fn find(path: &str) -> Option<Box<dyn Module>> {
    // Normalise exactly like `commands::resolve_full_path` does: trim, then
    // case-fold. Registered paths are lower-case, so an operator typing
    // `  SCANNERS/PORT_SCANNER  ` means the same module as the canonical
    // spelling.
    let path = path.trim().to_ascii_lowercase();
    let path = path.as_str();
    let (maybe_cat, body) = match path.split_once('/') {
        Some((c, rest)) => match Category::parse(c) {
            Some(cat) => (Some(cat), rest),
            None => (None, path),
        },
        None => (None, path),
    };
    // Collect in deterministic sorted order (`category/name`) so linker
    // inventory iteration order never causes non-deterministic resolution.
    let mut entries: Vec<&'static ModuleEntry> = registered().collect();
    entries.sort_by(|a, b| {
        a.category
            .as_str()
            .cmp(b.category.as_str())
            .then_with(|| a.name.cmp(b.name))
    });

    // Pass 1: exact match on entry.name (with optional category constraint).
    for entry in &entries {
        if let Some(cat) = maybe_cat
            && entry.category != cat
        {
            continue;
        }
        if entry.name == body {
            return Some((entry.factory)());
        }
    }
    // Pass 2: category + leaf match (`exploits/wpair` -> `exploits/bluetooth/wpair`)
    // and bare leaf match (`wpair`). Matches `commands::resolve_full_path` so
    // every path accepted by `use` also resolves in `run_module` and `info`.
    let needle_leaf = if maybe_cat.is_some() { body } else { path };
    if !needle_leaf.contains('/') {
        let mut found: Option<Box<dyn Module>> = None;
        let mut matches: Vec<String> = Vec::new();
        for entry in &entries {
            if let Some(cat) = maybe_cat
                && entry.category != cat
            {
                continue;
            }
            let leaf = entry.name.rsplit('/').next().unwrap_or(entry.name);
            if leaf == needle_leaf {
                matches.push(format!("{}/{}", entry.category.as_str(), entry.name));
                if found.is_none() {
                    found = Some((entry.factory)());
                }
            }
        }
        if matches.len() > 1
            && let Some(first) = matches.first()
        {
            tracing::warn!(
                "ambiguous module name '{}': matches multiple modules ({}) — using '{}'; use a full path to disambiguate",
                path,
                matches.join(", "),
                first
            );
        }
        return found;
    }
    None
}

/// Total number of registered modules.
pub fn count() -> usize {
    registered().count()
}

/// All module paths in `category/name` form, sorted.
pub fn all_paths() -> Vec<String> {
    let mut v: Vec<String> = registered()
        .map(|e| format!("{}/{}", e.category, e.name))
        .collect();
    v.sort();
    v
}

/// Render a Markdown module catalog from the live registry. Used by
/// `--gen-module-catalog` to replace the hand-maintained
/// `docs/Module-Catalog.md`.
pub fn render_catalog_markdown() -> String {
    let mut by_cat: std::collections::BTreeMap<&'static str, Vec<&'static ModuleEntry>> =
        std::collections::BTreeMap::new();
    for e in registered() {
        by_cat.entry(e.category.as_str()).or_default().push(e);
    }
    for v in by_cat.values_mut() {
        v.sort_by_key(|e| e.name);
    }

    let total = registered().count();
    let mut out = String::new();
    out.push_str("# Module Catalog\n\n");
    out.push_str("> Auto-generated from the inventory registry by ");
    out.push_str("`rustsploit --gen-module-catalog`. Do not edit by hand.\n\n");
    out.push_str(&format!("**Total registered modules: {}**\n\n", total));

    out.push_str(
        "All modules support mass scan universally — `random` / CIDR / file targets / \
         comma-separated lists fan out through `crate::scheduler::run` regardless of \
         the module.\n\n",
    );

    // `post` is a real registered category (src/modules/post) — include it so
    // the generated catalog doesn't silently omit those modules.
    for cat in ["scanners", "exploits", "creds", "osint", "plugins", "post"] {
        let Some(entries) = by_cat.get(cat) else {
            continue;
        };
        out.push_str(&format!("## {} ({})\n\n", cat, entries.len()));
        out.push_str("| Module | Description | Rank |\n");
        out.push_str("|---|---|---|\n");
        for e in entries {
            let inst = (e.factory)();
            let info = inst.info();
            let desc = info
                .description
                .lines()
                .next()
                .unwrap_or("")
                .replace('|', "\\|");
            out.push_str(&format!(
                "| `{}/{}` | {} | {} |\n",
                e.category.as_str(),
                e.name,
                desc,
                info.rank,
            ));
        }
        out.push('\n');
    }
    out
}

// ============================================================
// PER-MODULE REGISTRATION MACRO
// ============================================================

/// Generate a per-module `Module` impl + inventory registration that calls
/// the module file's local `pub fn info()` and `pub async fn run(...)`. Used
/// at the bottom of every module file.
///
/// Two body shapes are supported, picked via the trailing `native` token:
///
/// **Legacy shape (default — most existing modules):**
/// ```ignore
/// pub fn info() -> ModuleInfo { ... }
/// pub async fn run(target: &str) -> anyhow::Result<()> { ... }
///
/// crate::register_native_module!(crate::module::Category::Scanners, "x");
/// ```
/// The macro translates `ctx.target → target_str` and discards return values
/// into `ModuleOutcome::ok()`. No findings flow into the scheduler.
///
/// **Native shape (preferred for new modules and migrations):**
/// ```ignore
/// pub fn info() -> ModuleInfo { ... }
/// pub async fn run(ctx: &ModuleCtx) -> anyhow::Result<ModuleOutcome> { ... }
///
/// crate::register_native_module!(crate::module::Category::Scanners, "x", native);
/// ```
/// The module receives `&ModuleCtx` directly and returns `ModuleOutcome`
/// with `Finding` records. The scheduler routes findings into LootStore /
/// Workspace / events automatically.
///
/// Both shapes share `RunContext` scoping + `abort_all_spawned()` cleanup
/// so `cfg_prompt_*` / `ctx.spawn(...)` / `is_cancelled()` work uniformly.
///
/// **Target kind** — a module that does not attack a network host declares
/// what its target means, so the framework never asks for (or fans out to) an
/// IP address it cannot use:
///
/// ```ignore
/// // Local Bluetooth peer — target is a MAC, not an IP.
/// crate::register_native_module!(Category::Exploits, "bluetooth/wpair", native, interactive, radio);
/// // Works purely on local state (a btsnoop capture) — no target at all.
/// crate::register_native_module!(Category::Exploits, "bluetooth/bluffs", native, local);
/// ```
#[macro_export]
macro_rules! register_native_module {
    ($category:expr, $name:expr) => {
        $crate::__register_native_module_impl!(@no_check $category, $name);
    };
    ($category:expr, $name:expr, native) => {
        $crate::__register_native_module_impl!(@native $category, $name, false, network);
    };
    // Interactive native module: the scheduler runs it without the per-target
    // timeout (it owns its own REPL / long-lived session lifetime).
    ($category:expr, $name:expr, native, interactive) => {
        $crate::__register_native_module_impl!(@native $category, $name, true, network);
    };
    // Local-radio module: the target is a Bluetooth device address.
    ($category:expr, $name:expr, native, radio) => {
        $crate::__register_native_module_impl!(@native $category, $name, false, radio);
    };
    ($category:expr, $name:expr, native, interactive, radio) => {
        $crate::__register_native_module_impl!(@native $category, $name, true, radio);
    };
    ($category:expr, $name:expr, native, radio, interactive) => {
        $crate::__register_native_module_impl!(@native $category, $name, true, radio);
    };
    // Local-state module: no target at all.
    ($category:expr, $name:expr, native, local) => {
        $crate::__register_native_module_impl!(@native $category, $name, false, local);
    };
    ($category:expr, $name:expr, native, interactive, local) => {
        $crate::__register_native_module_impl!(@native $category, $name, true, local);
    };
    ($category:expr, $name:expr, native, local, interactive) => {
        $crate::__register_native_module_impl!(@native $category, $name, true, local);
    };
    // ── Modules with a pre-flight hook ────────────────────────────────
    // `pre_check` validates resolved options ONCE before fan-out, so a bad
    // option fails the run with one error instead of one per host. It never
    // prompts (see `utils::precheck`); interactive answers are validated by
    // the module's own `run()`.
    ($category:expr, $name:expr, native, pre_check = $pre:path) => {
        $crate::__register_native_module_impl!(
            @kind_pre $category, $name, false, $crate::module::TargetKind::Network, $pre
        );
    };
    ($category:expr, $name:expr, native, interactive, pre_check = $pre:path) => {
        $crate::__register_native_module_impl!(
            @kind_pre $category, $name, true, $crate::module::TargetKind::Network, $pre
        );
    };
    ($category:expr, $name:expr, native, radio, pre_check = $pre:path) => {
        $crate::__register_native_module_impl!(
            @kind_pre $category, $name, false, $crate::module::TargetKind::Radio, $pre
        );
    };
    ($category:expr, $name:expr, native, local, pre_check = $pre:path) => {
        $crate::__register_native_module_impl!(
            @kind_pre $category, $name, false, $crate::module::TargetKind::Local, $pre
        );
    };
}

/// Internal macro arm — do not call directly; use `register_native_module!`.
#[macro_export]
#[doc(hidden)]
macro_rules! __register_native_module_impl {
    (@no_check $category:expr, $name:expr) => {
        struct __ModuleImpl;
        impl ::std::default::Default for __ModuleImpl {
            fn default() -> Self {
                Self
            }
        }
        #[::async_trait::async_trait]
        impl $crate::module::Module for __ModuleImpl {
            fn info(&self) -> $crate::module_info::ModuleInfo {
                info()
            }
            async fn run(
                &self,
                ctx: &$crate::module::ModuleCtx,
            ) -> ::anyhow::Result<$crate::module::ModuleOutcome> {
                let t = ctx.target.as_legacy_str();
                let spawn_guard = $crate::context::SpawnGuard::new();
                let rc = ctx
                    .build_run_context(t.clone())
                    .with_spawn_tracker(spawn_guard.weak());
                let ctx_arc = ::std::sync::Arc::new(rc);
                let result = $crate::context::RUN_CONTEXT
                    .scope(ctx_arc, async move { run(&t).await })
                    .await;
                spawn_guard.abort_and_drain().await;
                result?;
                ::std::result::Result::Ok($crate::module::ModuleOutcome::ok())
            }
        }
        inventory::submit! {
            $crate::module::ModuleEntry {
                category: $category,
                name: $name,
                factory: || ::std::boxed::Box::new(__ModuleImpl),
            }
        }
    };
    // Native shape: `run(ctx) -> Result<ModuleOutcome>`.
    //
    // The target-kind token is matched literally (`radio` / `local` /
    // `network`) and mapped onto the `TargetKind` variant here — a captured
    // `$kind:expr` fragment can no longer be matched against a literal
    // ident, so the mapping has to happen before the capture.
    (@native $category:expr, $name:expr, $interactive:expr, radio) => {
        $crate::__register_native_module_impl!(
            @kind $category, $name, $interactive, $crate::module::TargetKind::Radio
        );
    };
    (@native $category:expr, $name:expr, $interactive:expr, local) => {
        $crate::__register_native_module_impl!(
            @kind $category, $name, $interactive, $crate::module::TargetKind::Local
        );
    };
    (@native $category:expr, $name:expr, $interactive:expr, network) => {
        $crate::__register_native_module_impl!(
            @kind $category, $name, $interactive, $crate::module::TargetKind::Network
        );
    };
    (@kind $category:expr, $name:expr, $interactive:expr, $kind:expr) => {
        struct __ModuleImpl;
        impl ::std::default::Default for __ModuleImpl {
            fn default() -> Self {
                Self
            }
        }
        #[::async_trait::async_trait]
        impl $crate::module::Module for __ModuleImpl {
            fn info(&self) -> $crate::module_info::ModuleInfo {
                info()
            }
            fn capabilities(&self) -> $crate::module::Capabilities {
                $crate::module::Capabilities {
                    interactive: $interactive,
                    target_kind: $kind,
                    ..::core::default::Default::default()
                }
            }
            async fn run(
                &self,
                ctx: &$crate::module::ModuleCtx,
            ) -> ::anyhow::Result<$crate::module::ModuleOutcome> {
                // Keep `RunContext` scope so `cfg_prompt_*` / `is_cancelled()`
                // helpers used inside the body still resolve. `SpawnGuard`
                // owns the JoinSet outside `Arc<RunContext>` so dropping this
                // future on timeout/cancel aborts child tasks with no Arc cycle.
                let t = ctx.target.as_legacy_str();
                let spawn_guard = $crate::context::SpawnGuard::new();
                let rc = ctx
                    .build_run_context(t)
                    .with_spawn_tracker(spawn_guard.weak());
                let ctx_arc = ::std::sync::Arc::new(rc);
                let result = $crate::context::RUN_CONTEXT
                    .scope(ctx_arc, async move { run(ctx).await })
                    .await;
                spawn_guard.abort_and_drain().await;
                let outcome = result?;
                ::std::result::Result::Ok(outcome)
            }
        }
        inventory::submit! {
            $crate::module::ModuleEntry {
                category: $category,
                name: $name,
                factory: || ::std::boxed::Box::new(__ModuleImpl),
            }
        }
    };
    // Native module with a pre-flight hook. Identical to `@kind` except the
    // `Module::pre_check` default is replaced by the module's own validator,
    // so bad options fail ONCE before fan-out instead of once per host.
    (@kind_pre $category:expr, $name:expr, $interactive:expr, $kind:expr, $pre:path) => {
        struct __ModuleImpl;
        impl ::std::default::Default for __ModuleImpl {
            fn default() -> Self {
                Self
            }
        }
        #[::async_trait::async_trait]
        impl $crate::module::Module for __ModuleImpl {
            fn info(&self) -> $crate::module_info::ModuleInfo {
                info()
            }
            fn capabilities(&self) -> $crate::module::Capabilities {
                $crate::module::Capabilities {
                    interactive: $interactive,
                    target_kind: $kind,
                    ..::core::default::Default::default()
                }
            }
            async fn pre_check(
                &self,
                ctx: &$crate::module::ModuleCtx,
            ) -> ::anyhow::Result<()> {
                $pre(ctx).await
            }
            async fn run(
                &self,
                ctx: &$crate::module::ModuleCtx,
            ) -> ::anyhow::Result<$crate::module::ModuleOutcome> {
                let t = ctx.target.as_legacy_str();
                let spawn_guard = $crate::context::SpawnGuard::new();
                let rc = ctx
                    .build_run_context(t)
                    .with_spawn_tracker(spawn_guard.weak());
                let ctx_arc = ::std::sync::Arc::new(rc);
                let result = $crate::context::RUN_CONTEXT
                    .scope(ctx_arc, async move { run(ctx).await })
                    .await;
                spawn_guard.abort_and_drain().await;
                let outcome = result?;
                ::std::result::Result::Ok(outcome)
            }
        }
        inventory::submit! {
            $crate::module::ModuleEntry {
                category: $category,
                name: $name,
                factory: || ::std::boxed::Box::new(__ModuleImpl),
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_marker_is_case_insensitive() {
        // `RANDOM` / `Random` / `rAnDoM` are the same full-internet sweep
        // marker as `random` — they must not fall through and become a
        // hostname.
        for input in ["random", "RANDOM", "Random", "rAnDoM", "  RANDOM  "] {
            let is_rand = matches!(Target::parse(input), Ok(Target::Random));
            assert!(is_rand, "'{input}' should parse to Target::Random"); // audit-allow: test
        }
        for input in ["0.0.0.0/0", "0.0.0.0"] {
            let is_rand = matches!(Target::parse(input), Ok(Target::Random));
            assert!(is_rand, "'{input}' should parse to Target::Random"); // audit-allow: test
        }
        // A hostname that merely *contains* the marker stays a host.
        let is_single = matches!(
            Target::parse("randomhost.example.com"),
            Ok(Target::Single(_))
        );
        assert!(is_single); // audit-allow: test
    }

    #[test]
    fn sequential_marker_is_case_insensitive() {
        let is_seq = matches!(
            Target::parse("SEQ"),
            Ok(Target::Sequential(FIRST_PUBLIC_IPV4))
        );
        assert!(is_seq); // audit-allow: test
        let expected_ip = u32::from(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let is_seq_ip = matches!(
            Target::parse("Sequential:8.8.8.8"),
            Ok(Target::Sequential(ip)) if ip == expected_ip
        );
        assert!(is_seq_ip); // audit-allow: test
    }

    #[test]
    fn module_options_keys_are_canonicalised() {
        let mut opts = ModuleOptions::new();
        opts.set("PORT", "8080");
        // Written under one spelling, readable under every spelling.
        assert_eq!(opts.get("port"), Some("8080")); // audit-allow: test
        assert_eq!(opts.get("PORT"), Some("8080")); // audit-allow: test
        assert_eq!(opts.get_or("Port", 0u16), 8080u16); // audit-allow: test
        // Alias folding: RPORT lands on the same `port` key.
        opts.set("RPORT", "9090");
        assert_eq!(opts.get("port"), Some("9090")); // audit-allow: test
        assert_eq!(opts.get_or("rport", 0u16), 9090u16); // audit-allow: test
        // Module-scoped keys keep working (case-folded, no alias folding).
        opts.set("RTSP_Path", "/live");
        assert_eq!(opts.get("rtsp_path"), Some("/live")); // audit-allow: test
        // Plain keys are unaffected.
        opts.set("threads", "32");
        assert_eq!(opts.get("threads"), Some("32")); // audit-allow: test
        // `threads` aliases onto `concurrency`, so reading it under the
        // canonical spelling sees the same value.
        assert_eq!(opts.get("concurrency"), Some("32")); // audit-allow: test
        assert_eq!(opts.get_or("concurrency", 4u16), 32u16); // audit-allow: test
        // A genuinely missing key still yields the default.
        assert_eq!(opts.get_or("timeout", 4u16), 4u16); // audit-allow: test
        // from_map folds legacy maps too.
        let legacy: HashMap<String, String> = [("THREADS", "64"), ("Foo_Bar", "baz")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let folded = ModuleOptions::from_map(legacy);
        assert_eq!(folded.get("concurrency"), Some("64")); // audit-allow: test
        assert_eq!(folded.get("foo_bar"), Some("baz")); // audit-allow: test
    }

    #[test]
    fn network_false_folds_onto_the_effective_kind() {
        // network:false + Radio keeps Radio (it drives the local radio at a
        // device address — it just never opens a socket).
        let radio = Capabilities {
            network: false,
            target_kind: TargetKind::Radio,
            ..Capabilities::default()
        };
        assert_eq!(radio.effective_target_kind(), TargetKind::Radio); // audit-allow: test
        // network:false + Network means local state.
        let local = Capabilities {
            network: false,
            ..Capabilities::default()
        };
        assert_eq!(local.effective_target_kind(), TargetKind::Local); // audit-allow: test
        // Unset capability stays network.
        let net = Capabilities::default();
        assert_eq!(net.effective_target_kind(), TargetKind::Network); // audit-allow: test
        // network:true + Radio stays Radio.
        let radio_net = Capabilities {
            target_kind: TargetKind::Radio,
            ..Capabilities::default()
        };
        assert_eq!(radio_net.effective_target_kind(), TargetKind::Radio); // audit-allow: test
    }

    #[test]
    fn find_trims_and_case_folds_input() {
        // Self-consistent against whatever the registry happens to register
        // first — no hardcoded entry name.
        let entry = match registered().next() {
            Some(e) => e,
            None => return, // empty registry (impossible in the bin target)
        };
        let exact = format!("{}/{}", entry.category.as_str(), entry.name);
        let canonical = find(&exact).map(|m| m.info().name);
        assert!(canonical.is_some(), "'{exact}' should be findable"); // audit-allow: test
        // Trimmed + uppercased input resolves to the same module.
        let messy = format!("  {}  ", exact.to_ascii_uppercase());
        assert_eq!(find(&messy).map(|m| m.info().name), canonical); // audit-allow: test
        // A pure leaf lookup still works case-insensitively.
        let leaf = entry.name.rsplit('/').next().unwrap_or(entry.name);
        let found_leaf = find(&leaf.to_ascii_uppercase()).is_some();
        assert!(found_leaf, "leaf '{leaf}' should be findable"); // audit-allow: test
    }
}
