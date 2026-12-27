// src/utils/politeness.rs
//
// Global pacing for mass scans.
//
// `setg politeness <pps>` caps how fast the scheduler dispatches hosts. The
// default (0 = unset) changes nothing. A non-zero value enforces a minimum
// interval between host dispatches process-wide, which bounds the probe rate
// aimed at a target network — the honest version of "don't hammer the
// Internet": a full-internet sweep at concurrency 50 with 200 ms prechecks is
// otherwise thousands of probes/second with no ceiling.
//
// This paces the *dispatch* of hosts (and therefore their precheck + module
// run), not individual packets; that is the granularity the scheduler owns.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tokio::time::Instant as TokioInstant;

/// Next wall-clock slot at which a host may be dispatched. `None` = unlimited.
static NEXT_SLOT: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(|| Mutex::new(None));

/// Effective probes-per-second ceiling from `setg politeness` (0 = unlimited).
pub fn ceiling_pps() -> u64 {
    crate::tenant::resolve()
        .global_options()
        .try_get("politeness")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Wait for the next dispatch slot. No-op when politeness is unset or 0.
///
/// The slot is RESERVED under the lock and the guard released before
/// sleeping: holding the mutex across `sleep_until` (the old behaviour)
/// serialized every concurrent dispatcher behind a single sleeper, so at
/// concurrency 50 the whole fan-out advanced at the rate of one task at a
/// time and the pacer itself became the bottleneck (and a stale-target held
/// slot outlived its target). Each caller now reserves a distinct slot
/// spaced `min_interval` apart, then sleeps outside the critical section.
pub async fn tick() {
    let pps = ceiling_pps();
    if pps == 0 {
        return;
    }
    let min_interval = Duration::from_secs_f64(1.0 / pps as f64);
    let target = {
        let mut next = NEXT_SLOT.lock().await;
        let now = Instant::now();
        let t = match *next {
            Some(t) if t > now => t,
            _ => now,
        };
        *next = Some(t + min_interval);
        t
    };
    let now = Instant::now();
    if target > now {
        tokio::time::sleep_until(TokioInstant::from_std(target)).await;
    }
}

#[cfg(test)]
mod tests {
    /// Unlimited by default: `tick()` must return immediately with no
    /// politeness configured, so default scans keep their throughput.
    #[tokio::test]
    async fn unlimited_by_default() {
        super::tick().await;
    }
}
