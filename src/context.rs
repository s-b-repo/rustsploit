// src/context.rs
//
// Per-run execution context using tokio task-locals.
// Provides per-task ModuleConfig, target, and output accumulator
// for concurrent API runs.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::config::ModuleConfig;

const MAX_PROMPT_CACHE_ENTRIES: usize = 256;

/// Shared prompt cache for mass scan / CIDR / file target modes.
/// The first concurrent task to need a prompt key acquires the lock,
/// prompts the user interactively, and caches the result. All subsequent tasks
/// find the cached answer and skip the prompt entirely.
pub(crate) type PromptCache = Arc<tokio::sync::Mutex<HashMap<String, String>>>;

/// Create a new empty prompt cache.
pub(crate) fn new_prompt_cache() -> PromptCache {
    Arc::new(tokio::sync::Mutex::new(HashMap::new()))
}

/// Try to insert into a prompt cache, respecting the size cap.
/// Returns false if the cache is full (entry not inserted).
pub(crate) fn cache_insert(map: &mut HashMap<String, String>, key: String, value: String) -> bool {
    if map.len() >= MAX_PROMPT_CACHE_ENTRIES && !map.contains_key(&key) {
        return false;
    }
    map.insert(key, value);
    true
}

// ============================================================
// GLOBAL BATCH MODE — fallback for when task-locals don't propagate
// ============================================================

/// Refcount of active batch guards. Batch mode is active when > 0.
static BATCH_REFCOUNT: AtomicUsize = AtomicUsize::new(0);
static BATCH_CACHE: std::sync::LazyLock<PromptCache> = std::sync::LazyLock::new(new_prompt_cache);
static LAST_CACHE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

static BATCH_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CACHE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// RAII guard that decrements the batch refcount on drop, even on early
/// `?` returns or panics. Use `enter_batch_mode()` to obtain one.
pub(crate) struct BatchGuard(());

impl Drop for BatchGuard {
    fn drop(&mut self) {
        BATCH_REFCOUNT.fetch_sub(1, Ordering::Release);
    }
}

/// Activate global batch mode. Returns a guard that automatically
/// deactivates it when dropped (including on `?` early returns).
/// Nested/concurrent calls are safe — batch stays active until all guards drop.
/// The cache is cleared lazily on first access in each new batch generation,
/// so this function is lock-free and safe to call from async code.
///
/// The generation advances on EVERY entry, not just the first: the old
/// `prev == 0` condition left two overlapping batches on the SAME generation,
/// so the second batch reused (was poisoned by) the first batch's cached
/// answers — colliding prompt keys across tenants and modules. Each batch
/// entry now starts a fresh generation whose first cache access clears it.
pub(crate) fn enter_batch_mode() -> BatchGuard {
    BATCH_REFCOUNT.fetch_add(1, Ordering::AcqRel);
    BATCH_GEN.fetch_add(1, Ordering::Release);
    BatchGuard(())
}

pub(crate) fn batch_cache() -> &'static PromptCache {
    let current_gen = BATCH_GEN.load(std::sync::atomic::Ordering::Acquire);
    let last_gen = LAST_CACHE_GEN.load(std::sync::atomic::Ordering::Acquire);
    if current_gen != last_gen {
        // Only advance the watermark once the clear actually happened. A
        // contended `try_lock` used to fall through to the store anyway,
        // permanently skipping the clear and leaking the previous batch's
        // answers into this one.
        match BATCH_CACHE.try_lock() {
            Ok(mut cache) => {
                cache.clear();
                LAST_CACHE_GEN.store(current_gen, std::sync::atomic::Ordering::Release);
            }
            Err(e) => {
                tracing::debug!(
                    "batch prompt cache contended ({e}); skipping clear (watermark not advanced)"
                );
            }
        }
    }
    &BATCH_CACHE
}

pub(crate) fn batch_generation() -> u64 {
    BATCH_GEN.load(Ordering::Acquire)
}

pub(crate) fn cache_generation() -> u64 {
    CACHE_GEN.load(Ordering::Acquire)
}

pub(crate) fn set_cache_generation(generation: u64) {
    CACHE_GEN.store(generation, Ordering::Release);
}

tokio::task_local! {
    /// Task-local run context. Set by the API/CLI dispatcher before invoking a module.
    /// Modules don't need to reference this directly — the `cfg_prompt_*` functions
    /// check it automatically.
    pub static RUN_CONTEXT: Arc<RunContext>;

    /// Optional per-target scan counters. The job manager scopes this around a
    /// backgrounded run so the scheduler can publish live progress (total /
    /// succeeded / failed targets) back into the job's `JobProgress`. Unset for
    /// foreground/CLI runs, in which case the scheduler simply skips it.
    pub static SCAN_COUNTERS: Arc<ScanCounters>;
}

/// Live per-target progress for a running scan, shared from the scheduler back
/// to the job manager. All counters are monotonic for the lifetime of one run.
#[derive(Default)]
pub(crate) struct ScanCounters {
    pub total: AtomicU64,
    pub succeeded: AtomicU64,
    pub failed: AtomicU64,
}

/// The active scan counters, if a job scoped them. `None` for foreground runs.
pub(crate) fn scan_counters() -> Option<Arc<ScanCounters>> {
    SCAN_COUNTERS.try_with(|c| c.clone()).ok()
}

/// Per-run context carrying module config, target, and structured output accumulator.
pub struct RunContext {
    /// Module configuration for this run (prompts, api_mode, etc.)
    pub config: ModuleConfig,
    /// Per-request target override (API mode). Shell mode leaves this None.
    pub target: Option<String>,
    /// Shared prompt cache for concurrent dispatch modes.
    /// When set, `cfg_prompt_*` functions check this cache before prompting stdin.
    pub prompt_cache: Option<PromptCache>,
    /// Cooperative cancellation signal for this run. `Job::kill` triggers
    /// `.cancel()` on this token; modules can check `crate::context::is_cancelled()`
    /// in their loops to terminate gracefully. Default is an unfired token, so
    /// modules that don't check it behave exactly as before.
    pub cancel: tokio_util::sync::CancellationToken,
    /// Tenant identity for multi-tenant isolation. Set from the PQ session's
    /// `client_name` in API mode; `None` in shell mode (falls back to "local").
    pub tenant_id: Option<String>,
    /// `category/name` path of the module being run. Set by the scheduler
    /// before invoking the module so `events::emit` and finding helpers
    /// can attribute output to the right module without each module
    /// passing the path manually. Empty when called outside a scheduled
    /// run (e.g. utility code invoked from the shell).
    pub module_path: String,
    /// Batch (mass-scan) flag for THIS run, scoped via the task-local.
    /// Prompt suppression reads this first so a concurrent batch in another
    /// task/job can't flip prompt behaviour for an unrelated interactive run;
    /// the process-global refcount stays only as a fallback for code running
    /// outside any RunContext scope. Set true by the scheduler on every
    /// mass-scan per-host context.
    pub batch_mode: bool,
    /// Prompt-harvest dry-run flag (pre-batch config collection). When set,
    /// interactive answers are persisted into global options so the whole
    /// batch can reuse them. Ordinary runs leave it false so a one-off
    /// answer does NOT silently become a sticky global option.
    pub prompt_only: bool,
    /// Tracked task spawns. Modules call `crate::context::spawn(...)` to
    /// register a `tokio::spawn`; the scheduler aborts every handle here
    /// in `Module::cleanup` so cancelled runs don't leak orphan tasks.
    ///
    /// A `std` Mutex (not tokio's) because `spawn()` is a sync fn called
    /// from async contexts: it only ever holds the guard across the cheap,
    /// non-awaiting `JoinSet::spawn` push. `abort_all_spawned()` swaps the
    /// set out under the lock so it can await task exits without holding a
    /// sync guard across an await point.
    pub spawned: std::sync::Mutex<tokio::task::JoinSet<()>>,
}

impl RunContext {
    /// Create a new run context with config and target.
    pub fn with_target(config: ModuleConfig, target: String) -> Self {
        Self {
            config,
            target: Some(target),
            prompt_cache: None,
            cancel: tokio_util::sync::CancellationToken::new(),
            tenant_id: None,
            module_path: String::new(),
            batch_mode: false,
            prompt_only: false,
            spawned: std::sync::Mutex::new(tokio::task::JoinSet::new()),
        }
    }

    /// Create a run context with a shared prompt cache (for mass scan / CIDR modes).
    /// All concurrent tasks share the same cache so prompts are answered only once.
    pub fn with_prompt_cache(config: ModuleConfig, cache: PromptCache, target: String) -> Self {
        Self {
            config,
            target: Some(target),
            prompt_cache: Some(cache),
            cancel: tokio_util::sync::CancellationToken::new(),
            tenant_id: None,
            module_path: String::new(),
            batch_mode: false,
            prompt_only: false,
            spawned: std::sync::Mutex::new(tokio::task::JoinSet::new()),
        }
    }

    /// Attach an externally-managed cancellation token (e.g. one owned by
    /// `JobManager` so `kill` can trigger it).
    pub fn with_cancellation(mut self, token: tokio_util::sync::CancellationToken) -> Self {
        self.cancel = token;
        self
    }

    /// Attach the module path so finding-emission helpers can attribute
    /// output to the right module.
    pub fn with_module_path(mut self, module_path: String) -> Self {
        self.module_path = module_path;
        self
    }
}

// ============================================================
// COOPERATIVE CANCELLATION HELPERS
// ============================================================

/// Returns `true` if the current run has been cancelled.
///
/// Module loops that want to be interruptible should call this each iteration:
///
/// ```ignore
/// for target in targets {
///     if crate::context::is_cancelled() { break; }
///     ...
/// }
/// ```
///
/// Returns `false` if called outside of a `RUN_CONTEXT` scope (e.g. in tests
/// or top-level CLI code), so it's always safe to call.
pub(crate) fn is_cancelled() -> bool {
    RUN_CONTEXT
        .try_with(|ctx| ctx.cancel.is_cancelled())
        .unwrap_or(false)
}

pub(crate) fn is_batch_active() -> bool {
    // Task-scoped flag is AUTHORITATIVE when a RunContext is active: this is
    // what the scheduler sets on every mass-scan per-host context, and a
    // concurrent batch in a DIFFERENT task (background job vs. foreground
    // interactive run) must not flip prompt behaviour for this task. OR-ing in
    // the process-global refcount (the old behaviour) meant every foreground
    // interactive run silently became a batch run — prompts suppressed,
    // defaults returned — whenever any other scan happened to be running.
    match RUN_CONTEXT.try_with(|ctx| ctx.batch_mode) {
        Ok(scoped) => scoped,
        // No RunContext in scope: fall back to the process-global refcount so
        // code outside a run (utilities, prompt helpers driven directly) still
        // sees batch mode.
        Err(e) => {
            tracing::trace!("no RunContext in scope ({e}); using process-global batch refcount");
            BATCH_REFCOUNT.load(Ordering::Acquire) > 0
        }
    }
}

/// `true` when the current run is a pre-batch prompt-harvest dry run (the
/// scheduler's `pre_batch_prompt` phase). Only then are interactive prompt
/// answers persisted into tenant global options so the whole batch can reuse
/// them; ordinary runs must not turn one-off answers into sticky globals.
pub(crate) fn is_prompt_harvest() -> bool {
    RUN_CONTEXT.try_with(|ctx| ctx.prompt_only).unwrap_or(false)
}

/// Returns a clone of the current run's cancellation token, suitable for
/// passing to `tokio::select!` or `child.cancelled().await`.
///
/// Returns `None` if called outside of a `RUN_CONTEXT` scope.
pub(crate) fn cancellation_token() -> Option<tokio_util::sync::CancellationToken> {
    RUN_CONTEXT.try_with(|ctx| ctx.cancel.clone()).ok()
}

/// Returns the tenant_id for the current run, or `None` if not in a
/// tenant-scoped context (shell mode / no RunContext).
///
/// Falls back to the `CURRENT_TENANT` task-local when the RunContext carries
/// no tenant (e.g. tasks the API dispatcher re-scoped without a RunContext).
/// Without that fallback, attribution helpers (`events::emit`, checkpoint
/// ownership) saw `None` while `tenant::resolve()` saw the real tenant —
/// splitting one request's findings and checkpoint markers across two stores.
pub(crate) fn current_tenant_id() -> Option<String> {
    match RUN_CONTEXT.try_with(|ctx| ctx.tenant_id.clone()) {
        Ok(Some(tid)) => return Some(tid),
        Ok(None) => {}
        Err(e) => {
            tracing::trace!("no RunContext in scope ({e}); falling back to CURRENT_TENANT");
        }
    }
    crate::tenant::CURRENT_TENANT.try_with(|t| t.clone()).ok()
}

/// [`current_tenant_id`] with the shell-mode empty-string fallback applied
/// by callers that key directories/stores by tenant ("" = the default
/// namespace, as before). Centralizes the CURRENT_TENANT → RunContext
/// precedence the ws spool/results handlers used to hand-roll five times.
pub(crate) fn current_tenant_id_or_empty() -> String {
    match crate::tenant::CURRENT_TENANT.try_with(|t| t.clone()) {
        Ok(t) => t,
        Err(e) => match current_tenant_id() {
            Some(id) => id,
            None => {
                tracing::trace!("no tenant in scope ({e}); using empty tenant id");
                String::new()
            }
        },
    }
}

/// Returns the `category/name` path of the module currently running in
/// this task. Empty when called outside a `RUN_CONTEXT` scope.
pub(crate) fn current_module_path() -> String {
    match RUN_CONTEXT.try_with(|ctx| ctx.module_path.clone()) {
        Ok(p) => p,
        Err(e) => {
            tracing::trace!("no RunContext in scope ({e}); module path is empty");
            String::new()
        }
    }
}

/// Spawn a tracked tokio task that will be aborted when the current run
/// finishes (via `Module::cleanup` or cancellation). Falls back to a
/// plain `tokio::spawn` if called outside a `RUN_CONTEXT` scope.
///
/// The join-set is a `std` Mutex held only across the non-awaiting
/// `JoinSet::spawn` push, so no spin-retry loop and no untracked fallback
/// are needed: under contention the caller briefly blocks on an uncontended
/// short critical section instead of letting tasks escape cancellation
/// tracking.
///
/// The spawned future runs inside a RE-SCOPED copy of the caller's
/// task-locals: tokio task-locals (`RUN_CONTEXT`, `CURRENT_TENANT`,
/// `OUTPUT_BUFFER`) do not propagate across `spawn` on their own, and without
/// this re-scope a tracked task lost the run's context entirely — module
/// output bypassed the API/job capture buffer, store lookups fell back to the
/// process-global singletons (cross-tenant leakage), and cancellation was
/// invisible to the detached code.
pub(crate) fn spawn<F>(future: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    // Capture the caller's task-local state before spawning. Each `try_with`
    // yields `None` when that task-local is not set in the caller.
    let attached = RUN_CONTEXT.try_with(|ctx| ctx.clone()).ok();
    let tenant = crate::tenant::CURRENT_TENANT.try_with(|t| t.clone()).ok();
    let out_buf = crate::output::OUTPUT_BUFFER.try_with(|b| b.clone()).ok();

    // Wrap the future so it re-establishes the captured task-locals. Scoping
    // is layered so each task-local wraps the previous one; the boxed trait
    // object erases the differing concrete future types.
    let scoped = async move {
        let mut fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
            Box::pin(future);
        if let Some(buf) = out_buf {
            fut = Box::pin(crate::output::OUTPUT_BUFFER.scope(buf, fut));
        }
        if let Some(tid) = tenant {
            fut = Box::pin(crate::tenant::CURRENT_TENANT.scope(tid, fut));
        }
        if let Some(ctx) = attached {
            fut = Box::pin(RUN_CONTEXT.scope(ctx, fut));
        }
        fut.await;
    };

    match RUN_CONTEXT.try_with(|ctx| ctx.clone()).ok() {
        Some(ctx) => {
            // Poison recovery via into_inner(): JoinSet holds plain task
            // handles, so its state stays valid even if another thread
            // panicked while holding the guard. Tracking must not be lost.
            let mut joinset = ctx.spawned.lock().unwrap_or_else(|e| e.into_inner());
            joinset.spawn(scoped);
        }
        None => {
            // Outside a RunContext the tracked-set path is unavailable; the
            // re-scoped wrapper is a no-op then (all captures are None), so a
            // plain spawn keeps the old behaviour.
            tokio::spawn(scoped);
        }
    }
}

/// Abort every tracked spawn registered during the current run. Called by
/// the scheduler in `Module::cleanup` and on cancellation paths.
pub(crate) async fn abort_all_spawned() {
    let run_ctx = match RUN_CONTEXT.try_with(|ctx| ctx.clone()) {
        Ok(ctx) => ctx,
        Err(e) => {
            tracing::trace!(
                "abort_all_spawned with no RunContext in scope ({e}); nothing to abort"
            );
            return;
        }
    };
    {
        let ctx = &run_ctx;
        // Loop until the tracked set STAYS empty. A single swap-drain pass (the
        // old behaviour) let a spawn that raced in after the swap land in the
        // fresh set and survive as an orphan; bounded rounds keep a
        // spawn-during-abort storm from livelocking the shutdown path.
        for _ in 0..16 {
            let mut joinset = {
                let mut guard = ctx.spawned.lock().unwrap_or_else(|e| e.into_inner());
                if guard.is_empty() {
                    break;
                }
                std::mem::take(&mut *guard)
            };
            joinset.abort_all();
            // Drain — abort_all only marks; we want to await so handles drop
            // before we return.
            while joinset.join_next().await.is_some() {}
        }
    }
}

// ============================================================
// HELPER: Run a future within a RunContext scope
// ============================================================

/// Inherit the tenant identity for a new `RunContext`: the explicit
/// `CURRENT_TENANT` task-local wins, otherwise fall back to an OUTER
/// `RUN_CONTEXT`'s tenant. Without that fallback a nested helper (job spawn,
/// API dispatch) built a fresh context with `tenant_id: None`, so
/// `tenant::resolve()` silently rebound the work to the process-global stores
/// while the outer request still ran under a tenant — splitting one request's
/// findings, options and checkpoint markers across two stores.
fn inherit_tenant_id(rc: &mut RunContext) {
    if rc.tenant_id.is_none() {
        rc.tenant_id = crate::tenant::CURRENT_TENANT
            .try_with(|t| t.clone())
            .ok()
            .or_else(|| {
                RUN_CONTEXT
                    .try_with(|ctx| ctx.tenant_id.clone())
                    .ok()
                    .flatten()
            });
    }
}

/// Execute an async closure inside a task-local `RUN_CONTEXT` with a target.
/// Returns the closure's result plus the `RunContext`.
/// Automatically inherits the tenant identity from `CURRENT_TENANT` (or an
/// outer `RUN_CONTEXT`) if set.
pub(crate) async fn run_with_context_target<F, Fut, T>(
    config: crate::config::ModuleConfig,
    target: String,
    f: F,
) -> (T, std::sync::Arc<RunContext>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let mut rc = RunContext::with_target(config, target);
    inherit_tenant_id(&mut rc);
    let ctx = std::sync::Arc::new(rc);
    let ctx_clone = ctx.clone();
    let result = RUN_CONTEXT.scope(ctx_clone, f()).await;
    (result, ctx)
}

/// Same as `run_with_context_target`, but threads an externally-managed
/// `CancellationToken` into the `RunContext`. Used by the job manager so that
/// `Job::kill` can signal cooperative cancellation to module code via
/// `crate::context::is_cancelled()`.
pub(crate) async fn run_with_context_target_and_cancel<F, Fut, T>(
    config: crate::config::ModuleConfig,
    target: String,
    cancel: tokio_util::sync::CancellationToken,
    f: F,
) -> (T, std::sync::Arc<RunContext>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let mut rc = RunContext::with_target(config, target).with_cancellation(cancel);
    inherit_tenant_id(&mut rc);
    let ctx = std::sync::Arc::new(rc);
    let ctx_clone = ctx.clone();
    let result = RUN_CONTEXT.scope(ctx_clone, f()).await;
    (result, ctx)
}
