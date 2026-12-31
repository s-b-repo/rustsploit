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
/// The cache is cleared under its mutex on first access in each new batch
/// generation (`cached_prompt`), so this function is lock-free and race-free.
pub(crate) fn enter_batch_mode() -> BatchGuard {
    BATCH_REFCOUNT.fetch_add(1, Ordering::AcqRel);
    BATCH_GEN.fetch_add(1, Ordering::Release);
    BatchGuard(())
}

/// Shared batch prompt cache. Generation-based clearing is performed strictly
/// while holding the mutex inside `utils::prompt::cached_prompt` so no
/// unsynchronized `try_lock` check-then-act race can wipe freshly cached keys.
pub(crate) fn batch_cache() -> &'static PromptCache {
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

/// Owns the tracked `JoinSet` for a single module run outside `Arc<RunContext>`
/// so spawned child futures that capture `Arc<RunContext>` do not create a
/// self-referential `Arc` cycle. Dropping this guard (on normal completion,
/// timeout, cancellation, or panic) synchronously aborts every tracked spawn
/// so child tasks can never leak as orphans.
pub(crate) struct SpawnGuard {
    set: Arc<std::sync::Mutex<tokio::task::JoinSet<()>>>,
}

impl SpawnGuard {
    pub(crate) fn new() -> Self {
        Self {
            set: Arc::new(std::sync::Mutex::new(tokio::task::JoinSet::new())),
        }
    }

    pub(crate) fn weak(&self) -> std::sync::Weak<std::sync::Mutex<tokio::task::JoinSet<()>>> {
        Arc::downgrade(&self.set)
    }

    pub(crate) async fn abort_and_drain(&self) {
        abort_joinset_arc(&self.set).await;
    }
}

impl Default for SpawnGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SpawnGuard {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
        guard.abort_all();
    }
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
    /// Weak reference to the run's tracked spawn `JoinSet` (owned by
    /// [`SpawnGuard`]). Weak breaks the `Arc<RunContext>` ↔ `JoinSet` cycle so
    /// dropping a run future on timeout/cancellation frees `SpawnGuard` and
    /// immediately aborts every child task.
    pub spawned: std::sync::Weak<std::sync::Mutex<tokio::task::JoinSet<()>>>,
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
            spawned: std::sync::Weak::new(),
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
            spawned: std::sync::Weak::new(),
        }
    }

    /// Attach a [`SpawnGuard`]'s weak handle so `context::spawn` tracks child
    /// tasks without forming an `Arc` cycle.
    pub fn with_spawn_tracker(
        mut self,
        spawned: std::sync::Weak<std::sync::Mutex<tokio::task::JoinSet<()>>>,
    ) -> Self {
        self.spawned = spawned;
        self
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

/// Clone the active run's `CancellationToken` (or a fresh never-cancelled
/// token when called outside a `RUN_CONTEXT`) so tasks launched via
/// `tokio::spawn` can check cancellation accurately without relying on the
/// task-local `RUN_CONTEXT` that spawned tasks do not inherit.
pub(crate) fn cancel_token() -> tokio_util::sync::CancellationToken {
    match RUN_CONTEXT.try_with(|ctx| ctx.cancel.clone()) {
        Ok(token) => token,
        Err(e) => {
            tracing::trace!(
                "no RunContext in scope ({e}); returning fresh never-cancelled token"
            );
            tokio_util::sync::CancellationToken::new()
        }
    }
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
/// Precedence matches `tenant::current_tenant_id()`, `inherit_tenant_id()`,
/// and `current_tenant_id_or_empty()`: explicit `CURRENT_TENANT` task-local
/// wins, falling back to `RUN_CONTEXT.tenant_id` so every subsystem resolves
/// the same tenant.
pub(crate) fn current_tenant_id() -> Option<String> {
    match crate::tenant::CURRENT_TENANT.try_with(|t| t.clone()) {
        Ok(tid) => return Some(tid),
        Err(e) => {
            tracing::trace!("no CURRENT_TENANT task-local in scope ({e})");
        }
    }
    match RUN_CONTEXT.try_with(|ctx| ctx.tenant_id.clone()) {
        Ok(tid) => tid,
        Err(e) => {
            tracing::trace!("no RunContext in scope ({e}); no tenant id active");
            None
        }
    }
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
    let counters = SCAN_COUNTERS.try_with(|c| c.clone()).ok();

    let tracker = attached.as_ref().and_then(|ctx| ctx.spawned.upgrade());

    let scoped = async move {
        let mut fut: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
            Box::pin(future);
        if let Some(c) = counters {
            fut = Box::pin(SCAN_COUNTERS.scope(c, fut));
        }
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

    match tracker {
        Some(set) => {
            let mut joinset = set.lock().unwrap_or_else(|e| e.into_inner());
            joinset.spawn(scoped);
        }
        None => {
            tokio::spawn(scoped);
        }
    }
}

async fn abort_joinset_arc(set: &Arc<std::sync::Mutex<tokio::task::JoinSet<()>>>) {
    for _ in 0..16 {
        let mut joinset = {
            let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_empty() {
                break;
            }
            std::mem::take(&mut *guard)
        };
        joinset.abort_all();
        while joinset.join_next().await.is_some() {}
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

/// Execute an async closure inside a task-local `RUN_CONTEXT` with a target
/// and an externally-managed `CancellationToken`. Returns the closure's result
/// plus the `RunContext`. Automatically inherits the tenant identity from
/// `CURRENT_TENANT` (or an outer `RUN_CONTEXT`) if set, and lets `Job::kill`
/// signal cooperative cancellation via `crate::context::is_cancelled()`.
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
    let spawn_guard = SpawnGuard::new();
    let mut rc = RunContext::with_target(config, target)
        .with_cancellation(cancel)
        .with_spawn_tracker(spawn_guard.weak());
    inherit_tenant_id(&mut rc);
    let ctx = std::sync::Arc::new(rc);
    let ctx_clone = ctx.clone();
    let result = RUN_CONTEXT.scope(ctx_clone, f()).await;
    spawn_guard.abort_and_drain().await;
    (result, ctx)
}
