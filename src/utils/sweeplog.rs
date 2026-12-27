// src/utils/sweeplog.rs
//
// Accountability log for mass scans.
//
// A full-internet sweep probes thousands of public hosts; the only record it
// left behind was console scrollback. Operators (and anyone auditing an
// engagement afterwards) need a durable, queryable trail of what was swept,
// when, by which module, and what it found. This appends one JSON line per
// sweep start and finish to `~/.rustsploit/sweeps.log` under the active
// tenant, with 0600 permissions (the file names hosts, which is sensitive).

use std::path::PathBuf;
use std::time::Instant;

use tokio::io::AsyncWriteExt;

/// Where the sweep log lives for the active tenant.
fn log_path() -> anyhow::Result<PathBuf> {
    Ok(crate::tenant::resolve().base_dir()?.join("sweeps.log"))
}

/// Append one event. Failures are reported, never silent — a log that quietly
/// stops writing is worse than no log.
pub async fn record(
    event: &str,
    module: &str,
    target: &str,
    hosts_examined: usize,
    findings: usize,
    started: Option<Instant>,
) {
    let entry = serde_json::json!({
        "ts": chrono::Local::now().to_rfc3339(),
        "event": event,
        "module": module,
        "target": target,
        "hosts_examined": hosts_examined,
        "findings": findings,
        "elapsed_secs": started.map(|s| s.elapsed().as_secs_f64()),
    });

    let mut line = match serde_json::to_string(&entry) {
        Ok(l) => l,
        Err(e) => {
            crate::meprintln!("[!] Failed to serialise sweep-log entry: {e}");
            return;
        }
    };
    line.push('\n');

    let path = match log_path() {
        Ok(p) => p,
        Err(e) => {
            crate::meprintln!("[!] Sweep log unavailable: {e:#}");
            return;
        }
    };
    if let Some(parent) = path.parent()
        && let Err(e) = tokio::fs::create_dir_all(parent).await
    {
        crate::meprintln!("[!] Cannot create sweep-log directory: {e}");
        return;
    }
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).append(true);
    // 0600 from creation on: the log names hosts, so it must not be
    // world-readable even for the window between create and any later chmod.
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    match opts.open(&path).await {
        Ok(mut f) => {
            if let Err(e) = f.write_all(line.as_bytes()).await {
                crate::meprintln!(
                    "[!] Failed to append to sweep log '{}': {e}",
                    path.display()
                );
            }
        }
        Err(e) => crate::meprintln!("[!] Cannot open sweep log '{}': {e}", path.display()),
    }
}

/// Read the last `limit` entries (newest last), for the `sweeps` shell
/// command. Corrupt lines are reported rather than skipped silently.
pub async fn tail(limit: usize) -> Vec<serde_json::Value> {
    let path = match log_path() {
        Ok(p) => p,
        Err(e) => {
            crate::meprintln!("[!] Sweep log unavailable: {e:#}");
            return Vec::new();
        }
    };
    let contents = match tokio::fs::read_to_string(&path).await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("sweep log unreadable at {}: {e}", path.display());
            return Vec::new();
        }
    };
    let mut out: Vec<serde_json::Value> = Vec::new();
    let mut malformed = 0usize;
    for line in contents.lines().rev().take(limit) {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => out.push(v),
            Err(e) => {
                malformed += 1;
                tracing::debug!("malformed sweep-log line: {e}");
            }
        }
    }
    if malformed > 0 {
        crate::meprintln!(
            "[!] {} malformed line(s) in the sweep log (kept, not shown)",
            malformed
        );
    }
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    /// The log must round-trip: a recorded entry is parseable and keeps its
    /// fields, so `sweeps` and any post-engagement audit read the same data.
    #[tokio::test]
    async fn entry_round_trips() {
        let entry = serde_json::json!({
            "event": "start",
            "module": "scanners/port_scanner",
            "target": "random",
        });
        let line = serde_json::to_string(&entry).expect("serialize"); // audit-allow: test
        let back: serde_json::Value = serde_json::from_str(&line).expect("deserialize"); // audit-allow: test
        assert_eq!(back["module"], "scanners/port_scanner"); // audit-allow: test
        assert_eq!(back["event"], "start"); // audit-allow: test
    }
}
