// src/rate_limit.rs
//
// Hierarchical rate limiter shared across all scheduler invocations.
//
// Tiers (each must permit a request before it dispatches):
//   1. Global  — process-wide RPS cap (`GLOBAL_RPS` global option, default 0=unlimited)
//   2. Module  — per-module-type RPS cap (`module_rps:<name>` option, default 0=unlimited)
//   3. Target  — per-target-host cap (`target_rps` option, default 0=unlimited)
//
// Limiter uses a token-bucket implementation with per-bucket
// `tokio::sync::Semaphore` permits replenished by a background ticker. When
// RPS=0 the semaphore is bypassed entirely (no overhead).
//
// Wired into `ModuleCtx::limiter` so module code can call
// `ctx.acquire(target_str).await` before each network round trip.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use tokio::sync::Mutex;

/// Reservation-based token bucket (GCRA). `rps == 0` means "no limit, fast path".
///
/// Uses monotonic `Instant` slot scheduling rather than a background ticker task:
/// safe to construct outside a Tokio runtime, spawns zero background tasks per
/// bucket, and remains accurate at high RPS without timer-slack drift.
pub struct Bucket {
    rps: usize,
    interval: Duration,
    next_slot: Mutex<Instant>,
}

impl Bucket {
    pub fn new(rps: usize) -> Self {
        let interval = if rps > 0 {
            Duration::from_nanos((1_000_000_000u64 / rps as u64).max(1))
        } else {
            Duration::ZERO
        };
        let now = Instant::now();
        // Allow an initial 1-second burst (`rps` tokens), matching the previous
        // Semaphore::new(rps) initial capacity.
        let initial_slot = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        Self {
            rps,
            interval,
            next_slot: Mutex::new(initial_slot),
        }
    }

    /// Acquire one permit, awaiting until its scheduled slot if the bucket is throttled.
    pub async fn acquire(&self) {
        if self.rps == 0 {
            return;
        }
        let scheduled = {
            let mut slot = self.next_slot.lock().await;
            let now = Instant::now();
            let burst_floor = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
            let s = (*slot).max(burst_floor);
            *slot = s + self.interval;
            s
        };
        let now = Instant::now();
        if scheduled > now {
            tokio::time::sleep_until(tokio::time::Instant::from_std(scheduled)).await;
        }
    }
}

struct TenantLimiter {
    global: Arc<Bucket>,
    per_module: Mutex<HashMap<String, Arc<Bucket>>>,
    per_target: Mutex<HashMap<String, (Arc<Bucket>, Instant)>>,
    target_noop: Arc<Bucket>,
    module_default: usize,
    target_default: usize,
}

impl TenantLimiter {
    const MAX_TARGET_BUCKETS: usize = 16_384;

    fn from_options() -> Self {
        let global_rps = rps_option("global_rps");
        let module_default = rps_option("module_rps");
        let target_default = rps_option("target_rps");
        Self {
            global: Arc::new(Bucket::new(global_rps)),
            per_module: Mutex::new(HashMap::new()),
            per_target: Mutex::new(HashMap::new()),
            target_noop: Arc::new(Bucket::new(0)),
            module_default,
            target_default,
        }
    }

    async fn acquire(&self, module: &str, target: &str) {
        self.global.acquire().await;
        let mb = self.module_bucket(module).await;
        mb.acquire().await;
        let tb = self.target_bucket(target).await;
        tb.acquire().await;
    }

    async fn module_bucket(&self, module: &str) -> Arc<Bucket> {
        let mut m = self.per_module.lock().await;
        if let Some(b) = m.get(module) {
            return b.clone();
        }
        let rps = module_rps_from_options(module).unwrap_or(self.module_default);
        let b = Arc::new(Bucket::new(rps));
        m.insert(module.to_string(), b.clone());
        b
    }

    async fn target_bucket(&self, target: &str) -> Arc<Bucket> {
        let rps = self.target_default;
        // No per-target limit configured: hand back a shared no-op bucket and
        // never touch the map. This is the common case under a mass scan that
        // visits tens of thousands of hosts, so it must not allocate per host.
        if rps == 0 {
            return self.target_noop.clone();
        }
        let mut m = self.per_target.lock().await;
        if let Some(entry) = m.get_mut(target) {
            entry.1 = Instant::now();
            return entry.0.clone();
        }
        // Cap the number of per-target buckets to prevent unbounded growth.
        // Evict the least-recently-used bucket rather than an arbitrary one,
        // so an actively-rate-limited target isn't dropped under churn.
        if m.len() >= Self::MAX_TARGET_BUCKETS
            && let Some(old_key) = m
                .iter()
                .min_by_key(|(_, (_, last))| *last)
                .map(|(k, _)| k.clone())
        {
            tracing::debug!(
                "Rate limiter: evicting LRU target bucket '{}' (cap {} reached)",
                old_key,
                Self::MAX_TARGET_BUCKETS
            );
            m.remove(&old_key);
        }
        let b = Arc::new(Bucket::new(rps));
        m.insert(target.to_string(), (b.clone(), Instant::now()));
        b
    }
}

/// Process-wide rate limiter isolated per tenant, with global + per-module + per-target tiers.
pub struct GlobalLimiter {
    tenants: Mutex<HashMap<String, Arc<TenantLimiter>>>,
}

impl GlobalLimiter {
    const MAX_TENANTS: usize = 256;

    fn new() -> Self {
        Self {
            tenants: Mutex::new(HashMap::new()),
        }
    }

    fn current_tenant_key() -> String {
        crate::tenant::CURRENT_TENANT
            .try_with(|s| s.clone())
            .unwrap_or_default()
    }

    async fn tenant_limiter(&self) -> Arc<TenantLimiter> {
        let key = Self::current_tenant_key();
        let mut map = self.tenants.lock().await;
        if let Some(t) = map.get(&key) {
            return t.clone();
        }
        if map.len() >= Self::MAX_TENANTS
            && let Some(evict_key) = map.keys().find(|k| !k.is_empty()).cloned()
        {
            map.remove(&evict_key);
        }
        let t = Arc::new(TenantLimiter::from_options());
        map.insert(key, t.clone());
        t
    }

    /// Re-read the active tenant's `global_rps` / `module_rps` / `target_rps`
    /// options and replace ONLY that tenant's cached buckets so concurrent
    /// tenants remain isolated. Called at the start of each scheduler run.
    pub async fn reload(&self) {
        let key = Self::current_tenant_key();
        let fresh = Arc::new(TenantLimiter::from_options());
        let mut map = self.tenants.lock().await;
        if map.len() >= Self::MAX_TENANTS
            && !map.contains_key(&key)
            && let Some(evict_key) = map.keys().find(|k| !k.is_empty()).cloned()
        {
            map.remove(&evict_key);
        }
        map.insert(key, fresh);
    }

    /// Acquire all three tiers. Call once per network round trip.
    /// `module` is the module path (e.g. `"scanners/port_scanner"`),
    /// `target` is the host (without port).
    pub async fn acquire(&self, module: &str, target: &str) {
        let tl = self.tenant_limiter().await;
        tl.acquire(module, target).await;
    }
}

/// Look up `module_rps:<module>` in the active tenant's `global_options`.
/// Returns `None` to fall back to the default.
fn module_rps_from_options(module: &str) -> Option<usize> {
    let key = format!("module_rps:{}", module);
    let scope = crate::tenant::resolve();
    scope
        .global_options()
        .try_get(&key)
        .and_then(|v| v.parse().ok())
}

/// Read an rps option (`global_rps` / `module_rps` / `target_rps`) from the
/// active tenant's `global_options`, defaulting to 0 (unlimited).
fn rps_option(key: &str) -> usize {
    let raw = crate::tenant::resolve().global_options().try_get(key);
    match raw {
        Some(v) => match v.parse::<usize>() {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(
                    "rate limit option '{}' has invalid value '{}' ({}) — treating as 0 (unlimited)",
                    key,
                    v,
                    e
                );
                0
            }
        },
        None => 0,
    }
}

/// Process-wide singleton initialised lazily without spawning background tasks.
pub static LIMITER: Lazy<Arc<GlobalLimiter>> = Lazy::new(|| Arc::new(GlobalLimiter::new()));

/// Convenience accessor for `ModuleCtx::limiter`.
pub fn shared() -> Arc<GlobalLimiter> {
    LIMITER.clone()
}
