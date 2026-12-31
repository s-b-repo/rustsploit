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
use std::sync::atomic::{AtomicUsize, Ordering};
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
            let rps_u64 = u64::try_from(rps).unwrap_or(u64::MAX).max(1);
            Duration::from_nanos((1_000_000_000u64 / rps_u64).max(1))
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
    ///
    /// The reservation is ROLLED BACK if the caller is cancelled while waiting
    /// for its slot (a timed-out run, an aborted task, a dropped future). Without
    /// the rollback the slot stayed consumed forever, so every cancellation
    /// permanently shrunk the bucket's throughput by one permit per occurrence.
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
        // Disarm the rollback only once the wait has actually finished, so a
        // cancellation between the reservation and the sleep completing gives the
        // slot back. `ManuallyDrop` (not `forget`) keeps the guard's Drop in
        // play on the early-return path below.
        let mut rollback = ReservationGuard {
            bucket: self,
            scheduled,
            armed: true,
        };
        let now = Instant::now();
        if scheduled > now {
            tokio::time::sleep_until(tokio::time::Instant::from_std(scheduled)).await;
        }
        rollback.armed = false;
    }
}

/// Rolls a token-bucket reservation back if the acquiring task is dropped before
/// it finishes waiting for its slot.
struct ReservationGuard<'a> {
    bucket: &'a Bucket,
    scheduled: Instant,
    armed: bool,
}

impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // `Drop` cannot await, so take the lock without blocking: if another task
        // is reserving right now, its own rollback/correction will fix the clock
        // on its next pass, and skipping here is safe (it only makes the bucket
        // slightly stricter, never wrong in the permissive direction).
        match self.bucket.next_slot.try_lock() {
            Ok(mut slot) => {
                let before = *slot;
                let restored = rollback_next_slot(before, self.scheduled, self.bucket.interval);
                if restored < before {
                    *slot = restored;
                    let now = Instant::now();
                    tracing::trace!(
                        "rate limiter: rolled back a cancelled reservation ({}ms -> {}ms ahead)",
                        before.saturating_duration_since(now).as_millis(),
                        restored.saturating_duration_since(now).as_millis()
                    );
                }
            }
            Err(e) => {
                tracing::trace!(
                    "rate limiter: reservation rollback skipped, bucket lock busy: {}",
                    e
                );
            }
        }
    }
}

/// Subtract this reservation's own interval from the bucket's next-slot pointer
/// ONLY when no later caller has reserved a subsequent slot. Rolling back while
/// a later waiter is already scheduled at `scheduled + interval` would pull
/// `next_slot` back onto that waiter's instant and cause a synchronized 2x burst.
fn rollback_next_slot(next_slot: Instant, scheduled: Instant, interval: Duration) -> Instant {
    match scheduled.checked_add(interval) {
        Some(expected_next) if next_slot == expected_next => scheduled,
        _ => next_slot,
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

    /// The `(global, module, target)` limits this limiter was built with.
    ///
    /// Used to tell a real policy change from a no-op `reload`: replacing the
    /// buckets when nothing changed reset every window (and its 1-second burst)
    /// for no reason.
    fn limits_signature(&self) -> (usize, usize, usize) {
        (self.global.rps, self.module_default, self.target_default)
    }

    /// Refresh any cached `per_module` bucket whose `module_rps:<name>` option
    /// changed since it was created, preserving untouched buckets' windows.
    async fn refresh_module_overrides(&self) {
        let mut m = self.per_module.lock().await;
        for (module, bucket) in m.iter_mut() {
            let desired = module_rps_from_options(module).unwrap_or(self.module_default);
            if bucket.rps != desired {
                *bucket = Arc::new(Bucket::new(desired));
            }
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
///
/// The per-tenant map is capped (`MAX_TENANTS`); when it fills, the evicted
/// tenant's buckets are parked in a bounded `dormant` list rather than dropped,
/// so a tenant that comes back resumes its existing window (and burst state)
/// instead of getting a fresh unlimited one. Eviction used to pick the first
/// non-global entry in HashMap order, which could be the ACTIVE tenant — its own
/// limiter — silently resetting the window mid-scan.
pub struct GlobalLimiter {
    tenants: Mutex<HashMap<String, Arc<TenantLimiter>>>,
    /// Recently evicted limiters, most-recently-evicted last. Revived on the
    /// next `tenant_limiter()` call for that tenant.
    dormant: Mutex<Vec<(String, Arc<TenantLimiter>)>>,
}

impl GlobalLimiter {
    const MAX_TENANTS: usize = 256;
    /// How many evicted tenants' windows to remember. Large enough that ordinary
    /// tenant churn never loses a window, small enough to stay bounded.
    const MAX_DORMANT: usize = 64;

    fn new() -> Self {
        Self {
            tenants: Mutex::new(HashMap::new()),
            dormant: Mutex::new(Vec::new()),
        }
    }

    /// The tenant key rate limits are scoped by.
    ///
    /// This mirrors `tenant::resolve()`'s own resolution order exactly
    /// (the `CURRENT_TENANT` task-local, then the `RunContext` tenant id, then
    /// the process-global default), so a request's rate-limit attribution and
    /// its store attribution can no longer disagree — which used to let one
    /// tenant's scans be throttled by another's buckets.
    fn current_tenant_key() -> String {
        // Empty = the process-global (shell/CLI) tenant bucket. Named here
        // rather than `unwrap_or_default()`'d so the fallback is visible.
        match crate::tenant::CURRENT_TENANT
            .try_with(|t| t.clone())
            .ok()
            .or_else(crate::context::current_tenant_id)
        {
            Some(key) => key,
            None => String::new(),
        }
    }

    /// Move `key`'s limiter into the dormant list, evicting the oldest entry when
    /// the list is full.
    async fn park(
        map: &mut HashMap<String, Arc<TenantLimiter>>,
        dormant: &mut Vec<(String, Arc<TenantLimiter>)>,
        key: &str,
    ) {
        if let Some(limiter) = map.remove(key) {
            if let Some(pos) = dormant.iter().position(|(k, _)| k == key) {
                dormant.remove(pos);
            }
            dormant.push((key.to_string(), limiter));
            while dormant.len() > Self::MAX_DORMANT {
                let (dropped, _) = dormant.remove(0);
                tracing::debug!(
                    "rate limiter: dropped the oldest parked tenant window for '{}'",
                    dropped
                );
            }
        }
    }

    async fn tenant_limiter(&self) -> Arc<TenantLimiter> {
        let key = Self::current_tenant_key();
        {
            let map = self.tenants.lock().await;
            if let Some(t) = map.get(&key) {
                return t.clone();
            }
        }
        let mut map = self.tenants.lock().await;
        // Another task may have inserted it between the two lock acquisitions.
        if let Some(t) = map.get(&key) {
            return t.clone();
        }
        let mut dormant = self.dormant.lock().await;
        if let Some(pos) = dormant.iter().position(|(k, _)| k.as_str() == key) {
            // Revive the parked limiter so this tenant keeps its window.
            let (_, limiter) = dormant.remove(pos);
            map.insert(key, limiter.clone());
            return limiter;
        }
        // Cap reached: evict some OTHER tenant (never the one being requested),
        // and park it rather than dropping its window.
        if map.len() >= Self::MAX_TENANTS
            && let Some(evict_key) = map.keys().find(|k| k.as_str() != key).cloned()
        {
            Self::park(&mut map, &mut dormant, &evict_key).await;
            tracing::debug!(
                "rate limiter: evicted tenant '{}' at the {} tenant cap",
                evict_key,
                Self::MAX_TENANTS
            );
        }
        let t = Arc::new(TenantLimiter::from_options());
        map.insert(key, t.clone());
        t
    }

    /// Re-read the active tenant's `global_rps` / `module_rps` / `target_rps`
    /// options so concurrent tenants remain isolated. Called at the start of each
    /// scheduler run.
    ///
    /// When the effective limits are unchanged the existing buckets are KEPT:
    /// rebuilding them reset every rate-limit window (and its burst) on every
    /// run, which quietly turned a `target_rps` limit into a burst per target.
    pub async fn reload(&self) {
        let key = Self::current_tenant_key();
        let fresh = Arc::new(TenantLimiter::from_options());
        let mut map = self.tenants.lock().await;
        if let Some(existing) = map.get(&key).cloned() {
            if existing.limits_signature() == fresh.limits_signature() {
                drop(map);
                existing.refresh_module_overrides().await;
                return;
            }
            map.insert(key, fresh);
            return;
        }
        // Check dormant list too: revive a parked tenant if its limits match
        // (preserving its window), or drop the stale dormant entry if changed.
        let mut dormant = self.dormant.lock().await;
        if let Some(pos) = dormant.iter().position(|(k, _)| k.as_str() == key) {
            let (_, parked) = dormant.remove(pos);
            if parked.limits_signature() == fresh.limits_signature() {
                if map.len() >= Self::MAX_TENANTS
                    && let Some(evict_key) = map.keys().find(|k| k.as_str() != key).cloned()
                {
                    Self::park(&mut map, &mut dormant, &evict_key).await;
                }
                map.insert(key, parked.clone());
                drop(dormant);
                drop(map);
                parked.refresh_module_overrides().await;
                return;
            }
        }
        if map.len() >= Self::MAX_TENANTS
            && let Some(evict_key) = map.keys().find(|k| k.as_str() != key).cloned()
        {
            Self::park(&mut map, &mut dormant, &evict_key).await;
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

// ─── Foreground module-run concurrency gate ───────────────────────────────
//
// A foreground (blocking) `run_module` from the API/WS/MCP surface used to be
// unbounded: nothing limited how many an operator could have in flight, and
// nothing bounded how long one could run. A tenant issuing a few expensive
// modules (a full-internet random sweep, a slow bruteforce) therefore starved
// every other tenant and every other request, and a wedged module held its
// caller's connection open indefinitely.
//
// The gate is a small dedicated semaphore pair (per tenant plus process-wide)
// plus an overall deadline, and is deliberately separate from the RPS buckets:
// those throttle request RATE, this bounds concurrent EXPENSIVE work.

/// Concurrent foreground module runs allowed per tenant.
const MAX_FOREGROUND_RUNS_PER_TENANT: usize = 2;

/// Concurrent foreground module runs allowed process-wide.
const MAX_FOREGROUND_RUNS_TOTAL: usize = 8;

/// Overall deadline for one foreground module run. Background jobs are not
/// affected (they outlive the caller by design); an operator override is read
/// from `RUSTSPLOIT_FOREGROUND_RUN_TIMEOUT_SECS`, where 0 disables the cap.
const DEFAULT_FOREGROUND_RUN_TIMEOUT_SECS: u64 = 3600;

/// Error returned when a foreground run cannot start because the cap is full.
pub const FOREGROUND_BUSY: &str = "RUN_BUSY";

/// Error returned when a foreground run exceeds its overall deadline.
pub const FOREGROUND_TIMEOUT: &str = "RUN_TIMEOUT";

/// Guard for one foreground module run. Releasing it (drop, including on
/// cancellation) frees exactly the permits it claimed.
pub struct ForegroundRunPermit {
    tenant: Option<String>,
}

impl Drop for ForegroundRunPermit {
    fn drop(&mut self) {
        release_foreground_run(self.tenant.as_deref());
    }
}

struct ForegroundGate {
    total: AtomicUsize,
    // `std::sync::Mutex`: never held across `.await`, so `Drop` can always
    // release both `total` and `per_tenant` atomically without `try_lock()`
    // silently leaking a tenant slot under contention.
    per_tenant: std::sync::Mutex<HashMap<String, usize>>,
}

impl ForegroundGate {
    fn new() -> Self {
        Self {
            total: AtomicUsize::new(0),
            per_tenant: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Claim one run slot. `None` when either cap is already full.
    async fn try_claim(&self, tenant: &str) -> Option<ForegroundRunPermit> {
        let mut per_tenant = self.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
        let current = per_tenant.get(tenant).copied().unwrap_or(0);
        if current >= MAX_FOREGROUND_RUNS_PER_TENANT {
            return None;
        }
        // Cap the per-tenant map too: a rejected/unknown tenant name must not be
        // able to grow it without bound.
        if per_tenant.len() >= 4096 && !per_tenant.contains_key(tenant) {
            tracing::debug!(
                "foreground run gate: per-tenant map cap reached, refusing '{}'",
                tenant
            );
            return None;
        }
        // Process-wide cap. `fetch_add` without a check would let a race between
        // the load and the add admit too many; the compare-exchange loop keeps
        // the admission exact.
        let mut total = self.total.load(Ordering::Acquire);
        loop {
            if total >= MAX_FOREGROUND_RUNS_TOTAL {
                tracing::debug!(
                    "foreground run gate: process-wide cap ({}) reached for '{}'",
                    MAX_FOREGROUND_RUNS_TOTAL,
                    tenant
                );
                return None;
            }
            match self.total.compare_exchange_weak(
                total,
                total + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => total = observed,
            }
        }
        per_tenant.insert(tenant.to_string(), current + 1);
        Some(ForegroundRunPermit {
            tenant: Some(tenant.to_string()),
        })
    }
}

/// Process-wide foreground-run gate.
static FOREGROUND_GATE: Lazy<ForegroundGate> = Lazy::new(ForegroundGate::new);

/// Release one foreground-run slot for `tenant`.
fn release_foreground_run(tenant: Option<&str>) {
    let Some(tenant) = tenant else {
        FOREGROUND_GATE.total.fetch_sub(1, Ordering::AcqRel);
        return;
    };
    let mut per_tenant = FOREGROUND_GATE
        .per_tenant
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(count) = per_tenant.get_mut(tenant) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            per_tenant.remove(tenant);
        }
    }
    FOREGROUND_GATE.total.fetch_sub(1, Ordering::AcqRel);
}

/// Claim a foreground module-run slot for the active tenant.
///
/// Returns `Err((FOREGROUND_BUSY, msg))` when a cap is full; the caller should
/// answer the client immediately (429/503) instead of queueing unbounded work.
pub async fn acquire_foreground_run() -> Result<ForegroundRunPermit, (String, String)> {
    let tenant = GlobalLimiter::current_tenant_key();
    match FOREGROUND_GATE.try_claim(&tenant).await {
        Some(permit) => Ok(permit),
        None => Err((
            FOREGROUND_BUSY.to_string(),
            format!(
                "Foreground module-run limit reached (max {} per tenant, {} process-wide) — \
                 rerun with background:true or retry after a run finishes",
                MAX_FOREGROUND_RUNS_PER_TENANT, MAX_FOREGROUND_RUNS_TOTAL
            ),
        )),
    }
}

/// The overall deadline for one foreground module run.
pub fn foreground_run_timeout() -> Option<std::time::Duration> {
    match std::env::var("RUSTSPLOIT_FOREGROUND_RUN_TIMEOUT_SECS") {
        Ok(v) => match v.trim().parse::<u64>() {
            // 0 disables the cap: an operator can deliberately run a sweep that
            // takes longer than the default budget.
            Ok(0) => None,
            Ok(secs) => Some(std::time::Duration::from_secs(secs)),
            Err(e) => {
                tracing::warn!(
                    "RUSTSPLOIT_FOREGROUND_RUN_TIMEOUT_SECS is not a valid u64 ({}), using {}s",
                    e,
                    DEFAULT_FOREGROUND_RUN_TIMEOUT_SECS
                );
                Some(std::time::Duration::from_secs(
                    DEFAULT_FOREGROUND_RUN_TIMEOUT_SECS,
                ))
            }
        },
        Err(e) => {
            tracing::trace!(
                "RUSTSPLOIT_FOREGROUND_RUN_TIMEOUT_SECS unreadable ({}), using {}s default",
                e,
                DEFAULT_FOREGROUND_RUN_TIMEOUT_SECS
            );
            Some(std::time::Duration::from_secs(
                DEFAULT_FOREGROUND_RUN_TIMEOUT_SECS,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cancelled reservation must be rolled back, not consumed forever.
    #[tokio::test]
    async fn cancelled_reservation_is_rolled_back() {
        // 1 rps → a 1s interval. The initial 1-second burst lets two calls through
        // immediately, which pushes the next slot into the future; the third call
        // then has to WAIT for its slot, so cancelling it exercises the rollback.
        let bucket = Bucket::new(1);
        bucket.acquire().await;
        bucket.acquire().await;
        let before = *bucket.next_slot.lock().await;
        let cancelled =
            tokio::time::timeout(std::time::Duration::from_millis(20), bucket.acquire()).await;
        let msg = "the third acquire must still be waiting when it is cancelled";
        assert!(cancelled.is_err(), "{msg}"); // audit-allow: test
        let after = *bucket.next_slot.lock().await;
        let rb_msg = "a cancelled reservation must be handed back, not consumed";
        assert_eq!(after, before, "{rb_msg}"); // audit-allow: test
    }

    /// The rollback gives back our slot only when no later caller has booked
    /// past it; pulling back when a later waiter is already scheduled would
    /// hand the next waiter the exact same instant and cause a 2x burst.
    #[test]
    fn rollback_gives_back_only_its_own_interval() {
        let scheduled = std::time::Instant::now();
        let step = std::time::Duration::from_millis(500);
        // No later reservation: pointer returns to our own slot.
        let after_ours = scheduled + step;
        let back = rollback_next_slot(after_ours, scheduled, step);
        assert_eq!(back, scheduled); // audit-allow: test
        // One later reservation already advanced the pointer: leave `next_slot`
        // untouched so a new arrival does not collide with the later waiter.
        let after_two = after_ours + step;
        let kept = rollback_next_slot(after_two, scheduled, step);
        assert_eq!(kept, after_two); // audit-allow: test
    }

    /// The per-tenant cap must be enforced and the permit released exactly once.
    #[tokio::test]
    async fn foreground_gate_caps_and_releases() {
        let tenant = format!("unit-test-{}", std::process::id());
        let first = FOREGROUND_GATE
            .try_claim(&tenant)
            .await
            .expect("first claim must succeed"); // audit-allow: test
        let second = FOREGROUND_GATE.try_claim(&tenant).await;
        assert!(second.is_some(), "second claim must fit the per-tenant cap"); // audit-allow: test
        let third = FOREGROUND_GATE.try_claim(&tenant).await;
        let cap_msg = "third concurrent run for one tenant must be refused";
        assert!(third.is_none(), "{cap_msg}"); // audit-allow: test
        drop(second);
        drop(first);
        let again = FOREGROUND_GATE.try_claim(&tenant).await;
        assert!(again.is_some(), "cap must be released by Drop"); // audit-allow: test
        drop(again);
    }
}
