//! Race-condition / TOCTOU tester for state-changing endpoints.
//!
//! Fires N identical requests concurrently at one endpoint and reports the
//! outcome distribution. Business-logic limits (coupon redemption, gift-card
//! redemption, balance transfers, vote counters, single-use invites) are
//! enforced by a check-then-act sequence that is not atomic: if a request
//! succeeds N times where the logic intends one, the limit is overrun and the
//! finding is a confirmed TOCTOU. Timestamps show whether the successes were
//! genuinely concurrent (spread over microseconds-milliseconds) or sequential
//! (the lock is working and this is ordinary traffic).
//!
//! The module makes no judgement about whether the endpoint *should* allow
//! concurrent success — that is the operator's call from the endpoint's
//! purpose. It reports counts, status codes and the inter-arrival spread, and
//! flags "limit overrun" when a method that changes state returns success for
//! more than one of the identical concurrent requests.

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use anyhow::{Context, Result};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::exploit_helper as eh;

const DEFAULT_PORT: u16 = 80;

/// Verdict for a batch of identical concurrent requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RaceVerdict {
    /// More than one success on a state-changing method — the intended
    /// one-at-a-time semantics did not hold.
    LimitOverrun { successes: usize },
    /// Exactly one success (or none): the limit held.
    LimitHeld { successes: usize },
    /// Not enough evidence to judge (all failed, or method is idempotent GET).
    Inconclusive,
}

/// Classify the outcome distribution of the burst.
pub(crate) fn classify(statuses: &[u16], changes_state: bool) -> RaceVerdict {
    let successes = statuses.iter().filter(|s| (200..300).contains(*s)).count();
    if !changes_state {
        return RaceVerdict::Inconclusive;
    }
    if successes > 1 {
        RaceVerdict::LimitOverrun { successes }
    } else {
        RaceVerdict::LimitHeld { successes }
    }
}

/// Millisecond spread between the first and last success — genuinely
/// concurrent successes land within a few milliseconds; a spread of seconds
/// means the requests were serialised and the limit held by accident of
/// timing rather than by design.
pub(crate) fn concurrency_spread_ms(started: &[Instant], first: Instant) -> u128 {
    started
        .iter()
        .map(|t| t.saturating_duration_since(first).as_millis())
        .max()
        .unwrap_or(0)
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Race Condition / TOCTOU Tester".to_string(),
        description:
            "Fires N identical concurrent requests at one state-changing endpoint and reports \
             the outcome distribution, success count and inter-arrival spread. More than one \
             success on a method that should only succeed once (coupon/balance redemption, \
             invite codes, vote counters) is a confirmed TOCTOU limit-overrun. Configure with \
             `setg race_path`, `race_method` (POST/PUT/…), `race_body`, `race_count` (default \
             20) and `setg concurrency` (default 10)."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://portswigger.net/research/smashing-the-state-machine".to_string(),
            "https://owasp.org/www-community/attacks/race_condition".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: Some(DEFAULT_PORT),
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("race-condition probe requires a single-host target")?;
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    let (host, port) = eh::parse_host_port(target, DEFAULT_PORT)?;
    let scheme = eh::scheme_for(port);
    let base = crate::utils::sanitize::build_base_url(scheme, &host, port);
    let host_port = crate::utils::network::format_host_port(&host, port);

    let opts = crate::tenant::resolve();
    let global_options = opts.global_options();
    let path = global_options
        .try_get("race_path")
        .filter(|p| !p.trim().is_empty())
        .context("no race_path set — `setg race_path /redeem-coupon` first")?;
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let method = global_options
        .try_get("race_method")
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| "POST".to_string());
    let parsed_method: reqwest::Method = method
        .trim()
        .parse()
        .with_context(|| format!("invalid HTTP method '{}'", method))?;
    let count: usize = global_options
        .try_get("race_count")
        .and_then(|v| v.parse().ok())
        .map(|n: usize| n.clamp(2, 10_000))
        .unwrap_or(20);
    let body = global_options.try_get("race_body");
    let content_type: &'static str = match body.as_deref().map(str::trim_start) {
        Some(s) if s.starts_with('{') || s.starts_with('[') => "application/json",
        _ => "application/x-www-form-urlencoded",
    };

    let changes_state = !matches!(
        parsed_method,
        reqwest::Method::GET | reqwest::Method::HEAD | reqwest::Method::OPTIONS
    );
    let client = eh::http_client(Duration::from_secs(15))?;
    let url = format!("{base}{path}");

    // Bound in-flight work with a permit acquired BEFORE spawning (the repo's
    // own rule: acquiring inside the spawned task never gates the spawn rate).
    let concurrency = scheduler_limits_concurrency().clamp(1, count.max(1));
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut joinset: JoinSet<(u16, Instant)> = JoinSet::new();

    for _ in 0..count {
        if ctx.is_cancelled() {
            break;
        }
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .context("semaphore closed")?;
        let client = client.clone();
        let url = url.clone();
        let req_method = parsed_method.clone();
        let body = body.clone();
        let cancel = ctx.cancel.clone();
        joinset.spawn(async move {
            let started = Instant::now();
            if cancel.is_cancelled() {
                drop(permit);
                return (0u16, started);
            }
            let mut req = client.request(req_method, &url);
            if let Some(b) = body {
                req = req.header("content-type", content_type).body(b);
            }
            let status = match req.send().await {
                Ok(resp) => resp.status().as_u16(),
                Err(e) => {
                    tracing::debug!("race probe request failed: {e:#}");
                    0u16
                }
            };
            // Hold the concurrency slot until this request is finished, then
            // release it for the next one (an early drop would let the spawn
            // rate exceed the permit count).
            drop(permit);
            (status, started)
        });
    }

    let mut statuses: Vec<u16> = Vec::with_capacity(count);
    let mut stamps: Vec<Instant> = Vec::with_capacity(count);
    while let Some(joined) = joinset.join_next().await {
        match joined {
            Ok((status, started)) => {
                statuses.push(status);
                stamps.push(started);
            }
            Err(e) => {
                // A panicked task must not abort the whole batch — record it as
                // a failed request and keep collecting.
                tracing::warn!("race probe task failed: {e:#}");
                statuses.push(0);
                stamps.push(Instant::now());
            }
        }
    }

    // Spread over SUCCESSFUL requests only, measured from the earliest
    // START time. (Completion-order stamps and failure timestamps made the
    // spread meaningless: the first joined task is the fastest finisher,
    // not the first starter.)
    let success_starts: Vec<Instant> = statuses
        .iter()
        .zip(stamps.iter())
        .filter(|(s, _)| (200..300).contains(*s))
        .map(|(_, started)| *started)
        .collect();
    let first_success_start = success_starts
        .iter()
        .min()
        .copied()
        .unwrap_or_else(Instant::now);
    let spread = concurrency_spread_ms(&success_starts, first_success_start);
    let verdict = classify(&statuses, changes_state);
    // Genuinely concurrent successes land together; successes straggling in
    // over >1s were serialised by the server and prove nothing about atomicity.
    const RACE_SPREAD_THRESHOLD_MS: u128 = 1000;
    let race_proven =
        matches!(verdict, RaceVerdict::LimitOverrun { .. }) && spread <= RACE_SPREAD_THRESHOLD_MS;

    let successes = statuses.iter().filter(|s| (200..300).contains(*s)).count();
    let distinct = {
        let mut v: Vec<u16> = statuses.clone();
        v.sort_unstable();
        v.dedup();
        v
    };

    let mut outcome = ModuleOutcome::ok();
    if race_proven {
        let payload = serde_json::json!({
            "host": host, "port": port,
            "path": path,
            "method": method,
            "requests": count,
            "concurrency": concurrency,
            "successes": successes,
            "status_codes": distinct,
            "success_spread_ms": spread,
            "verdict": "limit overrun — check-then-act is not atomic",
            "note": "confirm manually: successes spread over >1s may be serialised traffic rather than a true race",
            "source_module": "scanners/race_condition",
        });
        eh::report_vulnerable(
            &host,
            port,
            "race condition",
            &format!(
                "{} of {} concurrent {} {} succeeded (spread {}ms) — TOCTOU limit overrun",
                successes, count, method, path, spread
            ),
            payload.clone(),
            "scanners/race_condition",
        )
        .await;
        outcome.findings.push(Finding {
            target: host.clone(),
            kind: FindingKind::Vulnerable,
            message: format!(
                "Race/TOCTOU ({}{}): {}/{} successes ({}ms spread)",
                host_port, path, successes, count, spread
            ),
            data: Some(payload),
        });
    } else if let RaceVerdict::LimitOverrun { successes } = verdict {
        // Multiple successes, but spread over >1s: serialised traffic, the
        // limit may have held by timing. Inconclusive — NOT vulnerable.
        let msg = format!(
            "{successes} success(es) spread over {spread}ms (>{RACE_SPREAD_THRESHOLD_MS}ms) — likely serialised, race unconfirmed"
        );
        crate::mprintln!("[*] {}", msg);
        outcome.findings.push(Finding {
            target: host.clone(),
            kind: FindingKind::Note,
            message: format!("Race/TOCTOU inconclusive ({}{}): {}", host_port, path, msg),
            data: Some(serde_json::json!({
                "host": host, "port": port, "path": path, "method": method,
                "requests": count, "successes": successes,
                "success_spread_ms": spread,
                "verdict": "inconclusive — successes serialised",
                "source_module": "scanners/race_condition",
            })),
        });
        eh::report_not_vulnerable(&host, port, &msg);
    } else {
        let reason = match verdict {
            RaceVerdict::LimitHeld { successes } => {
                format!("{successes} success(es) for {count} concurrent requests — limit held")
            }
            RaceVerdict::Inconclusive => {
                "GET is idempotent — no state change to overrun".to_string()
            }
            RaceVerdict::LimitOverrun { .. } => "limit overrun".to_string(),
        };
        eh::report_not_vulnerable(&host, port, &reason);
    }

    Ok(outcome)
}

/// The scheduler's concurrency setting, mirrored locally so this module does
/// not need to import scheduler internals for a single value.
fn scheduler_limits_concurrency() -> usize {
    crate::tenant::resolve()
        .global_options()
        .try_get("concurrency")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_than_one_state_changing_success_is_an_overrun() {
        let rhs = RaceVerdict::LimitOverrun { successes: 3 };
        assert_eq!(classify(&[200, 200, 200], true), rhs); // audit-allow: test
        let rhs = RaceVerdict::LimitOverrun { successes: 2 };
        assert_eq!(classify(&[200, 409, 200], true), rhs); // audit-allow: test
        let held = classify(&[200, 409], true);
        assert_eq!(held, RaceVerdict::LimitHeld { successes: 1 }); // audit-allow: test
        let none_ok = classify(&[409, 409], true);
        assert_eq!(none_ok, RaceVerdict::LimitHeld { successes: 0 }); // audit-allow: test
    }

    #[test]
    fn get_is_never_an_overrun() {
        assert_eq!(classify(&[200, 200, 200], false), RaceVerdict::Inconclusive); // audit-allow: test
    }

    #[test]
    fn spread_is_zero_without_measurements() {
        let first = Instant::now();
        assert_eq!(concurrency_spread_ms(&[], first), 0); // audit-allow: test
        // A near-instant success is reported as 0ms, not a negative number.
        let near = first + Duration::from_micros(200);
        assert_eq!(concurrency_spread_ms(&[first, near], first), 0); // audit-allow: test
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "race_condition", native);
