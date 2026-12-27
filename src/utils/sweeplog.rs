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
pub(crate) async fn record(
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
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        let dir_res = tokio::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)
            .await;
        #[cfg(not(unix))]
        let dir_res = tokio::fs::create_dir_all(parent).await;
        if let Err(e) = dir_res {
            crate::meprintln!("[!] Cannot create sweep-log directory: {e}");
            return;
        }
    }
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).append(true);
    // 0600 + O_NOFOLLOW from creation on: the log names hosts, so it must not
    // be world-readable or redirected through a planted symlink.
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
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

/// Maximum bytes read from `sweeps.log` by [`tail`] (16 MiB) so an unbounded
/// log file cannot OOM the process.
const MAX_SWEEPLOG_READ_BYTES: usize = 16 * 1024 * 1024;

/// Parse the last `limit` non-empty JSONL entries from `contents` (newest last).
fn parse_tail_entries(contents: &str, limit: usize) -> (Vec<serde_json::Value>, usize) {
    let mut out: Vec<serde_json::Value> = Vec::new();
    let mut malformed = 0usize;
    for line in contents
        .lines()
        .rev()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(limit)
    {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(v) => out.push(v),
            Err(e) => {
                malformed += 1;
                tracing::debug!("malformed sweep-log line: {e}");
            }
        }
    }
    out.reverse();
    (out, malformed)
}

/// Read the last `limit` entries (newest last), for the `sweeps` shell
/// command. Corrupt lines are reported rather than skipped silently.
pub(crate) async fn tail(limit: usize) -> Vec<serde_json::Value> {
    if limit == 0 {
        return Vec::new();
    }
    let path = match log_path() {
        Ok(p) => p,
        Err(e) => {
            crate::meprintln!("[!] Sweep log unavailable: {e:#}");
            return Vec::new();
        }
    };
    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        open_opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut file = match open_opts.open(&path).await {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!("sweep log not present yet at {}: {e}", path.display());
            return Vec::new();
        }
        Err(e) => {
            crate::meprintln!("[!] Sweep log unreadable at '{}': {e}", path.display());
            return Vec::new();
        }
    };
    // If the log exceeds our read cap, seek to the trailing window and drop
    // the leading partial line so we still inspect the most recent entries.
    let cap_u64 = u64::try_from(MAX_SWEEPLOG_READ_BYTES).unwrap_or(u64::MAX);
    let mut skipped_partial_line = false;
    match file.metadata().await {
        Ok(meta) => {
            if meta.len() > cap_u64 {
                let start = meta.len() - cap_u64;
                if let Err(e) =
                    tokio::io::AsyncSeekExt::seek(&mut file, std::io::SeekFrom::Start(start)).await
                {
                    crate::meprintln!("[!] Failed to seek sweep log '{}': {e}", path.display());
                    return Vec::new();
                }
                skipped_partial_line = true;
            }
        }
        Err(e) => {
            tracing::debug!(
                "sweep log metadata unavailable for '{}': {e}",
                path.display()
            );
        }
    }
    // Read at most `MAX_SWEEPLOG_READ_BYTES` via `take()` rather than failing
    // if concurrent scans append more lines between `metadata()` and `read()`.
    let mut raw = Vec::new();
    let mut limited = tokio::io::AsyncReadExt::take(file, cap_u64);
    if let Err(e) = tokio::io::AsyncReadExt::read_to_end(&mut limited, &mut raw).await {
        crate::meprintln!("[!] Failed to read sweep log '{}': {e:#}", path.display());
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&raw);
    let slice = if skipped_partial_line {
        match text.split_once('\n') {
            Some((_partial, rest)) => rest,
            None => "",
        }
    } else {
        text.as_ref()
    };
    let (out, malformed) = parse_tail_entries(slice, limit);
    if malformed > 0 {
        crate::meprintln!(
            "[!] {} malformed line(s) in the sweep log (kept, not shown)",
            malformed
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The log must round-trip: a recorded entry is parseable and keeps its
    /// fields, so `sweeps` and any post-engagement audit read the same data.
    #[tokio::test]
    async fn entry_round_trips() -> anyhow::Result<()> {
        let entry = serde_json::json!({
            "event": "start",
            "module": "scanners/port_scanner",
            "target": "random",
        });
        let line = serde_json::to_string(&entry)?;
        let log =
            format!("{line}\n\n{{\"event\":\"finish\",\"module\":\"scanners/port_scanner\"}}\n");
        let (rows, malformed) = parse_tail_entries(&log, 2);
        assert_eq!(malformed, 0); // audit-allow: test
        assert_eq!(rows.len(), 2); // audit-allow: test
        let ev0 = rows.first().and_then(|v| v.get("event"));
        let ev1 = rows.get(1).and_then(|v| v.get("event"));
        assert_eq!(ev0, Some(&serde_json::json!("start"))); // audit-allow: test
        assert_eq!(ev1, Some(&serde_json::json!("finish"))); // audit-allow: test
        Ok(())
    }
}
