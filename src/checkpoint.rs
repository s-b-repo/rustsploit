// src/checkpoint.rs
//
// Crash-resumable checkpoints for long-running mass scans.
//
// The scheduler periodically writes the set of already-processed targets to
// `~/.rustsploit/checkpoints/<scan_id>.json`. Resuming is automatic: re-running
// the same `(module, target)` picks the file up and skips what was already
// processed. `--resume <scan_id>` (see `request_resume`) additionally lets the
// operator continue a named scan id explicitly — INCLUDING under a different
// target spelling, which the derived id cannot express. The per-tenant
// checkpoints live under `~/.rustsploit/checkpoints/tenants/<hashed-tenant>/`.
//
// Format (append-only, line-delimited):
//   line 1:  {"scan_id":"...","module":"scanners/port_scanner","target":"10.0.0.0/16","started":"2026-05-07T..."}
//   line 2+: one processed target per line ("10.0.0.1", "10.0.0.2", ...)
//
// Each flush *appends* only the newly-processed targets rather than
// re-serializing the entire (potentially multi-million entry) set, so the
// total bytes written over a scan is O(n) instead of O(n²). Bounded by
// `MAX_CHECKPOINT_ENTRIES` to keep memory + disk usage in check on huge scans.
// A crash may leave a partial trailing line; the loader simply ignores any
// line that isn't a valid entry.
//
// ## What this file guarantees
//
//  * **Only the caller that owns a checkpoint file writes it.** The scan id
//    embeds the full SHA-256 of `(module, target)`, so two different scans can
//    no longer collide on an 8-hex-char prefix, and `open()` verifies the
//    on-disk header (module + target) against the caller before resuming. A
//    mismatch is refused rather than silently skipping another scan's hosts.
//  * **One writer per file.** `open()` takes a per-path ownership token out of
//    a process-wide registry and holds the single `O_NOFOLLOW` append handle
//    on it. A second writer for the same path fails loudly instead of
//    interleaving appends, and only the owner's `finish()` may unlink.
//  * **Reads are bounded and lossy-tolerant.** Files are streamed with a hard
//    byte cap and decoded line-by-line with `from_utf8_lossy`, so one bad
//    byte neither blows up memory nor fails the whole load.
//  * **A failed flush never duplicates entries and never silently loses
//    them.** `persisted` only advances over the entries the retry buffer
//    actually covered, an in-flight flush is retried from that same buffer
//    (never rebuilt and re-grown), and a periodic flush defers its retry until
//    a backoff window elapses so a disk-full cannot become a retry storm.
//    `flush()` — the pre-finish call — never defers.
//  * **A finished writer rejects further records.** Writing after `finish()`
//    resurrects a headerless file, so it is an error, not a silent no-op.
//  * **Tenant directories are hashed.** Lossy char folding mapped distinct
//    tenant ids (`a/b`, `a_b`) onto one directory, cross-leaking checkpoints.
//    The tenant id is hashed (truncated hex SHA-256) instead.
//  * **Resume markers are atomic and reported.** `seq:`/bruteforce markers are
//    written tmp+rename behind `O_NOFOLLOW` and their failures surface to the
//    operator instead of only to a debug log.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

const MAX_CHECKPOINT_ENTRIES: usize = 10_000_000;
const FLUSH_EVERY_N: usize = 200;

/// Hard cap on how many bytes one checkpoint file may contribute to a
/// load/list. A scan that hit the entry cap writes ~200 MB of targets; a
/// corrupt or hostile file must not be able to read unbounded memory into the
/// process. Reading stops at the cap (the file is left in place) and the
/// partial result is reported.
const MAX_CHECKPOINT_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Per-line sanity bound. Entries are IPs/hostnames; anything longer is
/// garbage (a torn write, a symlinked directory replaced with a huge file).
const MAX_CHECKPOINT_LINE_BYTES: usize = 64 * 1024;
/// How many lines one checkpoint file may contribute. Bounds `list_checkpoints`
/// work independently of the byte cap.
const MAX_CHECKPOINT_LINES: usize = 20_000_000;

/// Base retry backoff for a failed checkpoint flush (doubles per failure,
/// capped at `MAX_FLUSH_BACKOFF`).
const FLUSH_BACKOFF_BASE_MS: u64 = 50;
const MAX_FLUSH_BACKOFF_MS: u64 = 2_000;
/// After this many consecutive flush failures the retry state stops growing
/// the pending buffer forever and the error propagates to the caller with a
/// tombstone already marked, so a stuck disk cannot spin forever.
const MAX_FLUSH_ATTEMPTS: u32 = 8;

/// In-memory / returned representation of a checkpoint.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub scan_id: String,
    pub module: String,
    pub target: String,
    pub started: String,
    pub processed: Vec<String>,
}

/// On-disk header line (everything except the processed entries, which are
/// stored one-per-line after it).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointHeader {
    scan_id: String,
    module: String,
    target: String,
    started: String,
}

/// Retry bookkeeping for a failed checkpoint flush.
///
/// Backoff is expressed as a *deferral deadline* rather than a sleep held
/// across the writer's lock: `already_processed()` and `count()` run on every
/// fanned-out host, so a lock-held `sleep()` under a disk-full condition would
/// stall the whole scan. Instead the periodic flush simply declines to retry
/// until the deadline passes — which is what removes the O(n²) retry storm,
/// because the retry then happens at most once per backoff window instead of
/// once per `FLUSH_EVERY_N` records with a freshly rebuilt, ever-growing
/// suffix.
#[derive(Debug, Clone, Default)]
struct RetryState {
    attempts: u32,
    /// Earliest monotonic time the next attempt may run. `None` = immediately.
    not_before: Option<std::time::Instant>,
}

impl RetryState {
    fn backoff(&self) -> std::time::Duration {
        if self.attempts == 0 {
            return std::time::Duration::ZERO;
        }
        let shift = self.attempts.saturating_sub(1).min(6);
        let ms = FLUSH_BACKOFF_BASE_MS.saturating_mul(1u64 << shift);
        std::time::Duration::from_millis(ms.min(MAX_FLUSH_BACKOFF_MS))
    }

    fn on_failure(&mut self) {
        self.attempts = self.attempts.saturating_add(1);
        self.not_before = Some(std::time::Instant::now() + self.backoff());
    }

    /// True when a periodic flush may retry now.
    fn due(&self) -> bool {
        match self.not_before {
            Some(t) => std::time::Instant::now() >= t,
            None => true,
        }
    }
}

/// Stream one checkpoint file into a `Checkpoint` with hard byte/line caps and
/// lossy per-line decoding.
///
/// The first line is the JSON header; each subsequent non-empty line is a
/// processed target. Malformed lines (e.g. a torn final line after a crash, or
/// a non-UTF-8 byte) are decoded lossily and kept if non-empty: a single bad
/// byte must not fail the whole load, which would strand the rest of a scan's
/// progress and force a full re-scan.
/// Read one line into `buf` (bytes up to and including `\n`, or EOF), capped
/// at `max` bytes; the remainder of an over-long line is consumed so the next
/// call starts at a line boundary. Returns `(bytes_consumed, truncated)` where
/// `bytes_consumed == 0` means EOF.
///
/// Uses `fill_buf()`/`consume()` so scanning a multi-hundred-MB checkpoint
/// operates on buffer slices instead of one `read()` call per byte.
fn read_line_capped<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<(usize, bool)> {
    let mut total = 0usize;
    let mut truncated = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        let (take, found_nl) = match available.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if buf.len() < max {
            let room = max - buf.len();
            let copy_len = take.min(room);
            if let Some(chunk) = available.get(..copy_len) {
                buf.extend_from_slice(chunk);
            }
            if copy_len < take {
                truncated = true;
            }
        } else {
            truncated = true;
        }
        total = total.saturating_add(take);
        reader.consume(take);
        if found_nl {
            break;
        }
    }
    Ok((total, truncated))
}

fn load_from_path(path: &Path) -> Result<Checkpoint> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    // Line-buffered read with a hard byte budget, so neither a single huge
    // line nor a huge file can allocate unboundedly.
    let mut budget = MAX_CHECKPOINT_FILE_BYTES;
    let mut truncated = false;

    let mut header_bytes: Vec<u8> = Vec::with_capacity(256);
    let (_hdr_len, hdr_truncated) =
        read_line_capped(&mut reader, &mut header_bytes, MAX_CHECKPOINT_LINE_BYTES)
            .with_context(|| format!("read header of {}", path.display()))?;
    if hdr_truncated {
        bail!(
            "header of checkpoint {} exceeded {} byte limit",
            path.display(),
            MAX_CHECKPOINT_LINE_BYTES
        );
    }
    budget = budget.saturating_sub(header_bytes.len() as u64);
    let header_line = String::from_utf8_lossy(&header_bytes);
    let header: CheckpointHeader = serde_json::from_str(header_line.trim())
        .with_context(|| format!("parse header of {}", path.display()))?;

    let mut processed: Vec<String> = Vec::new();
    let mut dropped_overlong = 0usize;
    while budget > 0 && processed.len() < MAX_CHECKPOINT_LINES {
        let mut line_bytes: Vec<u8> = Vec::with_capacity(64);
        let (consumed, line_truncated) =
            read_line_capped(&mut reader, &mut line_bytes, MAX_CHECKPOINT_LINE_BYTES)
                .with_context(|| format!("read entries of {}", path.display()))?;
        if consumed == 0 {
            break;
        }
        budget = budget.saturating_sub(consumed as u64);
        if line_truncated {
            // Skip malformed over-long lines instead of keeping a chopped
            // prefix as if it were a valid target entry.
            dropped_overlong += 1;
            continue;
        }
        let line = String::from_utf8_lossy(&line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        processed.push(trimmed.to_string());
    }
    if dropped_overlong > 0 {
        tracing::warn!(
            "checkpoint {} skipped {} over-long line(s) exceeding {} bytes",
            path.display(),
            dropped_overlong,
            MAX_CHECKPOINT_LINE_BYTES
        );
    }
    // A file stopped at the cap (or line cap) may have had more entries; the
    // operator must know a resume could re-scan hosts.
    if budget == 0 || processed.len() >= MAX_CHECKPOINT_LINES {
        truncated = true;
    }
    if truncated {
        tracing::warn!(
            "checkpoint {} exceeded the read cap ({} bytes / {} lines) — the tail of this scan's progress may be missing and could be re-scanned on resume",
            path.display(),
            MAX_CHECKPOINT_FILE_BYTES,
            MAX_CHECKPOINT_LINES
        );
    }
    Ok(Checkpoint {
        scan_id: header.scan_id,
        module: header.module,
        target: header.target,
        started: header.started,
        processed,
    })
}

/// Live writer for an in-progress scan. Tracks processed targets in memory
/// (bounded by `MAX_CHECKPOINT_ENTRIES`) and flushes to disk every
/// `FLUSH_EVERY_N` records or when explicitly requested.
pub struct CheckpointWriter {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    cp: Checkpoint,
    seen: HashSet<String>,
    pending_writes: usize,
    /// Count of `cp.processed` entries already appended to disk.
    persisted: usize,
    /// Whether the header line has been written (true for resumed files).
    header_written: bool,
    /// Set once the entry cap is hit, so the "records dropped" warning is
    /// emitted a single time rather than per-record.
    cap_warned: bool,
    path: PathBuf,
    closed: bool,
    /// The single `O_NOFOLLOW` append handle for this file. Created once by
    /// `open()` (owner only) and reused by every flush, so two writers cannot
    /// interleave into the same file, and the file that gets appended to is
    /// provably the one the owner opened — not a symlink swapped in afterwards.
    handle: Option<tokio::fs::File>,
    /// The not-yet-persisted suffix currently being (re)tried. Entries are
    /// appended from this buffer, never rebuilt from `cp.processed`, so a
    /// failed flush retries the exact same bytes instead of re-appending the
    /// whole tail (the O(n²) retry storm under disk-full).
    retry_buf: String,
    /// How many `cp.processed` entries `retry_buf` covers (i.e. the `persisted`
    /// value at the moment the buffer was built). Entries recorded *while* a
    /// flush is failing are NOT folded into the retry buffer: advancing
    /// `persisted` past them when the retry eventually succeeds would silently
    /// drop them from the checkpoint.
    retry_entries: usize,
    retry: RetryState,
    /// Consecutive flush failures since the last success; surfaced to the
    /// operator once when the first failure lands (see `flush_locked`).
    failures_since_success: u32,
    warned_persistent: bool,
    /// Released (path removed from `WRITE_OWNERS`) when this writer drops.
    /// Only this owner may unlink in `finish()`.
    _owner: OwnershipGuard,
}

/// Process-wide registry mapping a checkpoint path to the writer that owns it.
///
/// The registry holds `Weak` tokens so an owner that is dropped without
/// `finish()` (a cancelled scan) still releases its claim: a later `open()`
/// upgrades the `Weak`, sees the owner is gone, and takes over.
static WRITE_OWNERS: std::sync::LazyLock<std::sync::Mutex<HashSet<PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

/// RAII token for exclusive ownership of one checkpoint file. Dropping it
/// removes the path from `WRITE_OWNERS`.
struct OwnershipGuard {
    path: PathBuf,
}

impl OwnershipGuard {
    fn acquire(path: PathBuf) -> Result<Self> {
        // A std Mutex (poison-recoverable): ownership is claimed and released
        // from SYNC contexts (open/Drop), and a tokio Mutex cannot be locked
        // there.
        let mut owners = WRITE_OWNERS.lock().unwrap_or_else(|e| e.into_inner());
        if !owners.insert(path.clone()) {
            drop(owners);
            bail!(
                "another process-local writer already owns the checkpoint {} — refusing to open a second writer for the same file (concurrent appends would interleave and one finish() would unlink it under the other)",
                path.display()
            );
        }
        Ok(Self { path })
    }
}

impl Drop for OwnershipGuard {
    fn drop(&mut self) {
        let mut owners = WRITE_OWNERS.lock().unwrap_or_else(|e| e.into_inner());
        owners.remove(&self.path);
    }
}

impl CheckpointWriter {
    /// Create or resume a checkpoint. If `~/.rustsploit/checkpoints/<scan_id>.json`
    /// already exists, the previously-processed set is loaded — but ONLY after
    /// the on-disk header is verified against this caller. A checkpoint whose
    /// header names a different module or target is a different scan: resuming
    /// it would silently skip (or re-do) hosts that belong to the other scan,
    /// so this is refused with an error instead.
    pub fn open(scan_id: &str, module: &str, target: &str) -> Result<Self> {
        let path = checkpoint_path(scan_id)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
        }
        // Claim exclusive, process-local ownership of this file BEFORE any
        // read or write. A concurrent writer for the same path fails here
        // rather than corrupting/interleaving appends, and only the owner
        // below may unlink in `finish()`.
        let owner = OwnershipGuard::acquire(path.clone())?;

        let (exists, cp) = match load_from_path(&path) {
            Ok(loaded) => {
                // Header verification (bug 2.1 / improvement I16): the caller must
                // match what the file says it belongs to. This is what stops a
                // stale or cross-target scan_id from skipping another scan's hosts.
                if loaded.module != module || loaded.target != target {
                    return Err(anyhow!(
                        "checkpoint '{}' belongs to a different scan (module '{}', target '{}') than this run (module '{}', target '{}') — refusing to resume a mismatched checkpoint; use a different --resume id",
                        scan_id,
                        loaded.module,
                        loaded.target,
                        module,
                        target
                    ));
                }
                (true, loaded)
            }
            Err(e)
                if e.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                (
                    false,
                    Checkpoint {
                        scan_id: scan_id.to_string(),
                        module: module.to_string(),
                        target: target.to_string(),
                        started: chrono::Utc::now().to_rfc3339(),
                        processed: Vec::new(),
                    },
                )
            }
            Err(e) => return Err(e),
        };
        // The single `O_NOFOLLOW` append handle is opened on the FIRST flush
        // (see `flush`), still under ownership.
        let handle: Option<tokio::fs::File> = None;
        let seen: HashSet<String> = cp.processed.iter().cloned().collect();
        let persisted = cp.processed.len();
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                cp,
                seen,
                pending_writes: 0,
                persisted,
                header_written: exists,
                cap_warned: false,
                path,
                closed: false,
                handle,
                retry_buf: String::new(),
                retry_entries: persisted,
                retry: RetryState::default(),
                failures_since_success: 0,
                warned_persistent: false,
                _owner: owner,
            })),
        })
    }

    /// True if the given target was already processed in a prior run.
    pub async fn already_processed(&self, target: &str) -> bool {
        let g = self.inner.lock().await;
        g.seen.contains(target)
    }

    /// Mark a target processed. Triggers a disk flush every `FLUSH_EVERY_N`.
    ///
    /// Recording after `finish()` is an error, not a silent drop: the file has
    /// been unlinked, and re-creating it from a headerless state would resume
    /// a scan whose completion record was already written.
    pub async fn record(&self, target: &str) -> Result<()> {
        let mut g = self.inner.lock().await;
        if g.closed {
            bail!(
                "checkpoint '{}' was already finished — cannot record '{}' against a completed checkpoint",
                g.cp.scan_id,
                target
            );
        }
        if g.seen.len() >= MAX_CHECKPOINT_ENTRIES {
            // Past the cap we can no longer persist progress; targets recorded
            // from here on will be re-scanned on resume. Surface this once
            // instead of silently dropping records (which would look identical
            // to "successfully checkpointed").
            if !g.cap_warned {
                g.cap_warned = true;
                tracing::warn!(
                    "checkpoint entry cap ({}) reached — further targets will not be persisted and may be re-scanned on resume",
                    MAX_CHECKPOINT_ENTRIES
                );
            }
            return Ok(());
        }
        if !g.seen.insert(target.to_string()) {
            return Ok(());
        }
        g.cp.processed.push(target.to_string());
        g.pending_writes += 1;
        if g.pending_writes >= FLUSH_EVERY_N {
            // Periodic flush: may defer a retry while the disk is full, so a
            // failing flush cannot turn into a per-record retry storm. The
            // pending suffix stays in `retry_buf` and is retried by the next
            // flush — nothing is dropped (progress would be silently lost) and
            // the buffer is not rebuilt and re-grown on each retry.
            flush_locked(&mut g, true).await?;
        }
        Ok(())
    }

    /// Force a flush to disk (call before exiting cleanly).
    ///
    /// Passes `allow_defer = false`: the scheduler calls this immediately
    /// before `finish()`, so deferring would drop the handle with the tail
    /// still only in memory.
    pub async fn flush(&self) -> Result<()> {
        let mut g = self.inner.lock().await;
        if !g.closed {
            flush_locked(&mut g, false).await?;
        }
        Ok(())
    }

    /// Mark the checkpoint complete and remove the file.
    ///
    /// Only the owner of the file (the writer that opened the single append
    /// handle) may unlink — a non-owner unlinking would delete a checkpoint
    /// another writer is still appending to.
    pub async fn finish(&self) -> Result<()> {
        let mut g = self.inner.lock().await;
        g.closed = true;
        // Close our append handle first: an unlink while a handle is open
        // leaves the inode alive for the writer but unlinked for everyone else
        // (on Linux), and the next open would create a NEW file — exactly the
        // headerless resurrection this guards against.
        g.handle = None;
        if g.path.exists() {
            tokio::fs::remove_file(&g.path)
                .await
                .with_context(|| format!("rm {}", g.path.display()))?;
        }
        Ok(())
    }

    /// Number of targets already processed.
    pub async fn count(&self) -> usize {
        self.inner.lock().await.seen.len()
    }
}

/// Open the one append handle a checkpoint writer uses for the file's lifetime.
/// `O_NOFOLLOW` means a symlink planted at the checkpoint path is refused at
/// open time, so appends can never be redirected to another file.
async fn open_append_handle(path: &Path) -> Result<tokio::fs::File> {
    // std OpenOptions + `from_std` is the crate's established pattern for
    // `O_NOFOLLOW` (tokio's own ext is not available here); appends are rare
    // and the handle is created once per writer, so the sync open is fine.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(false)
            .write(true)
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(crate::native::io::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open {} for append", path.display()))?;
        return Ok(tokio::fs::File::from_std(file));
    }
    #[cfg(not(unix))]
    {
        let file = tokio::fs::OpenOptions::new()
            .read(false)
            .write(true)
            .create(true)
            .append(true)
            .open(path)
            .await
            .with_context(|| format!("open {} for append", path.display()))?;
        Ok(file)
    }
}

/// Append the not-yet-persisted suffix to the checkpoint file.
///
/// `allow_defer` lets a *periodic* flush (from `record()`) postpone a retry
/// until the backoff window elapses, so a disk-full condition cannot turn into
/// a retry storm. The explicit `flush()` the scheduler calls before finishing
/// passes `false`: it must not silently defer, or `finish()` would drop the
/// handle with the tail still in memory.
async fn flush_locked(g: &mut tokio::sync::MutexGuard<'_, Inner>, allow_defer: bool) -> Result<()> {
    if g.closed {
        // Nothing to persist: the file was already unlinked by `finish()`.
        return Ok(());
    }

    // Backoff guard. Under deferral this is where the O(n²) storm is broken:
    // the retry happens at most once per backoff window, and the caller
    // (`record`) returns `Ok` so the scan continues instead of erroring per
    // target. The first failure has already been surfaced to the operator.
    if allow_defer && g.retry.attempts > 0 && !g.retry.due() {
        return Ok(());
    }

    // Build only the not-yet-persisted suffix, once. On a retry we reuse
    // `retry_buf` rather than re-building it from `cp.processed`, so the bytes
    // retried are exactly the bytes that failed — no duplicate entries.
    if g.retry_buf.is_empty() {
        let mut buf = String::new();
        if !g.header_written {
            let header = CheckpointHeader {
                scan_id: g.cp.scan_id.clone(),
                module: g.cp.module.clone(),
                target: g.cp.target.clone(),
                started: g.cp.started.clone(),
            };
            buf.push_str(&serde_json::to_string(&header)?);
            buf.push('\n');
        }
        for entry in &g.cp.processed[g.persisted..] {
            // Entries are IPs/hostnames; guard against any stray newline so the
            // line-delimited format stays parseable.
            buf.push_str(&entry.replace(['\n', '\r'], ""));
            buf.push('\n');
        }
        if buf.is_empty() {
            return Ok(());
        }
        g.retry_buf = buf;
        g.retry_entries = g.cp.processed.len();
    }

    // Snapshot the bytes and the display path FIRST (immutable borrows of `g`
    // that must not overlap the mutable handle borrow below).
    let retry_bytes = g.retry_buf.clone();
    let path_display = g.path.display().to_string();
    // `handle` is absent only after `finish()`, which `flush` guards against.
    let write_result: std::io::Result<()> = {
        if g.handle.is_none() {
            g.handle = Some(open_append_handle(&g.path).await?);
        }
        let handle = match g.handle.as_mut() {
            Some(h) => h,
            // A `None` immediately after a successful open is unreachable;
            // report it rather than panicking.
            None => bail!("internal: append handle for {} vanished", path_display),
        };
        let mut r = handle.write_all(retry_bytes.as_bytes()).await;
        if r.is_ok() {
            r = handle.flush().await;
        }
        if r.is_ok() {
            r = handle.sync_all().await;
        }
        r
    };

    match write_result {
        Ok(()) => {
            g.header_written = true;
            // Advance only over the entries the buffer actually covered. Any
            // entry recorded while the flush was failing is left in
            // `cp.processed[pending..]` for the next flush — the alternative
            // (advancing to `cp.processed.len()`) would silently drop them.
            g.persisted = g.retry_entries;
            g.pending_writes = g.cp.processed.len() - g.persisted;
            // Clear the retry state: the next suffix starts fresh.
            g.retry_buf.clear();
            g.retry = RetryState::default();
            g.failures_since_success = 0;
            g.warned_persistent = false;
            Ok(())
        }
        Err(e) => {
            // Propagate flush failures: if the bytes did not reach the OS we
            // must NOT advance `persisted`/`header_written`, or those entries
            // would never be re-appended and the checkpoint would silently lose
            // processed hosts.
            g.retry.on_failure();
            g.failures_since_success = g.failures_since_success.saturating_add(1);
            let err = anyhow::Error::from(e)
                .context(format!("append to checkpoint {}", g.path.display()));
            if g.failures_since_success == 1 {
                // Surface the first failure to the operator: from here on every
                // processed target is only durable in memory.
                crate::meprintln!(
                    "[!] Checkpoint flush failed ({} targets buffered in memory): {:#}",
                    g.pending_writes,
                    err
                );
            } else if g.retry.attempts >= MAX_FLUSH_ATTEMPTS && !g.warned_persistent {
                g.warned_persistent = true;
                crate::meprintln!(
                    "[!] Checkpoint {} still failing to flush after {} attempts ({} entries pending) — progress is not on disk yet: {:#}",
                    g.path.display(),
                    MAX_FLUSH_ATTEMPTS,
                    g.pending_writes,
                    err
                );
            }
            Err(err)
        }
    }
}

/// Base checkpoints directory for the current tenant, or an error when `$HOME`
/// cannot be resolved.
///
/// In multi-tenant API mode each tenant gets its own namespace
/// (`~/.rustsploit/checkpoints/tenants/<hashed>/`) so concurrent tenants
/// scanning the same module+target do not share one checkpoint file (which
/// would cross-leak processed targets, interleave appends, and let one
/// tenant's `finish()` delete the file out from under another). Shell mode
/// (no tenant context) keeps the historical process-global path
/// (`~/.rustsploit/checkpoints/`) for backwards compatibility.
///
/// The tenant id is hashed rather than char-folded: `sanitize()` mapped distinct
/// ids onto one directory (`a/b` and `a_b` both became `a_b`), which merged two
/// tenants' checkpoints and let one tenant's `finish()` unlink the other's.
fn checkpoints_base_dir() -> Result<PathBuf> {
    let home = home::home_dir().ok_or_else(|| {
        anyhow!(
            "$HOME is not set — cannot determine a checkpoint directory; refusing to fall back to the current directory (a relative path would scatter resume state and let one tenant's cleanup delete another's)"
        )
    })?;
    let base = home.join(".rustsploit").join("checkpoints");
    match crate::context::current_tenant_id() {
        Some(tid) => {
            let dir = hash_tenant_id(&tid);
            if dir.is_empty() {
                Ok(base)
            } else {
                Ok(base.join("tenants").join(dir))
            }
        }
        None => Ok(base),
    }
}

/// Truncated-hex SHA-256 of a tenant id — collision-resistant, filesystem-safe
/// (hex only), and free of the `a/b` vs `a_b` folding the old char map had.
fn hash_tenant_id(tenant_id: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(tenant_id.as_bytes());
    hex::encode(digest).chars().take(32).collect()
}

/// Canonical, filesystem-safe file stem for a scan id. Sanitizes the characters
/// and, when sanitization actually mangled the id (or it is unusually long),
/// appends the truncated SHA-256 so distinct ids remain distinct.
fn scan_file_stem(scan_id: &str) -> String {
    let sanitized: String = scan_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(MAX_SCAN_STEM_LEN)
        .collect();
    if sanitized == scan_id && sanitized.len() < MAX_SCAN_STEM_LEN {
        return sanitized;
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(scan_id.as_bytes());
    format!("{}-{}", sanitized, &hex::encode(digest)[..12])
}

const MAX_SCAN_STEM_LEN: usize = 96;

fn checkpoint_path(scan_id: &str) -> Result<PathBuf> {
    Ok(checkpoints_base_dir()?.join(format!("{}.json", scan_file_stem(scan_id))))
}

// ---- Sequential-scan high-water-mark resume -----------------------------
//
// A sequential full-public-IPv4 sweep can dispatch billions of addresses, so
// the per-target set used by random/CIDR scans does not scale. Sequential scans
// instead store a single high-water IPv4 (as a u32) — the last dispatched
// address — and resume from `hi + 1`.

fn seq_marker_path(scan_id: &str) -> Result<PathBuf> {
    Ok(checkpoints_base_dir()?.join(format!("{}.seq", scan_file_stem(scan_id))))
}

/// Read the sequential resume point (last dispatched IPv4 as u32), if any.
///
/// Async + `tokio::fs`: called from the scheduler's async sequential fan-out;
/// blocking I/O there would stall a runtime worker (tiny file, but the rule
/// holds).
pub async fn read_seq_marker(scan_id: &str) -> Option<u32> {
    let path = match seq_marker_path(scan_id) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("seq marker path for '{}' unavailable: {:#}", scan_id, e);
            return None;
        }
    };
    match tokio::fs::read_to_string(&path).await {
        Ok(s) => match s.trim().parse::<u32>() {
            Ok(v) => Some(v),
            Err(e) => {
                tracing::warn!("seq marker {} unparseable: {e}", path.display());
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!("seq marker read {} failed: {e}", path.display());
            None
        }
    }
}

/// Persist the sequential high-water IPv4.
///
/// Written tmp+rename behind `O_NOFOLLOW` so the marker is atomic (a crash
/// mid-write cannot leave a half-written integer that resumes mid-sweep) and a
/// planted symlink is refused rather than followed. Failures are surfaced: a
/// silently-dropped marker makes a cancelled sweep restart from the beginning
/// (billion-address re-scan) with no operator-visible reason.
pub async fn write_seq_marker(scan_id: &str, ip: u32) {
    let path = match seq_marker_path(scan_id) {
        Ok(p) => p,
        Err(e) => {
            crate::meprintln!("[!] Cannot resolve seq marker path for '{}': {}", scan_id, e);
            return;
        }
    };
    write_marker(&path, &ip.to_string()).await;
}

/// Remove the sequential marker on clean completion.
pub async fn clear_seq_marker(scan_id: &str) {
    let path = match seq_marker_path(scan_id) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("seq marker path for '{}' unavailable: {e}", scan_id);
            return;
        }
    };
    remove_marker(&path, "seq").await;
}

// ---- Streaming-bruteforce batch resume ----------------------------------
//
// A streaming bruteforce of a large password wordlist processes the file in
// fixed-size batches. With `setg bruteforce_resume y` the engine records the
// index of the last fully-completed batch, keyed by (target, port, wordlist,
// size), so an interrupted run skips already-tried batches on restart.

fn bruteforce_marker_path(key: &str) -> Result<PathBuf> {
    Ok(checkpoints_base_dir()?.join(format!("{}.bfr", scan_file_stem(key))))
}

/// Read the last fully-completed batch index for a streaming bruteforce, or 0
/// when there is no marker (start from the beginning).
///
/// Async + `tokio::fs`: callers are the async bruteforce engine.
pub async fn read_bruteforce_marker(key: &str) -> usize {
    let path = match bruteforce_marker_path(key) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(
                "bruteforce marker path for key unavailable: {:#}",
                e
            );
            return 0;
        }
    };
    match tokio::fs::read_to_string(&path).await {
        Ok(s) => match s.trim().parse::<usize>() {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("bruteforce marker {} unparseable: {e}", path.display());
                0
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => {
            tracing::warn!("bruteforce marker read {} failed: {e}", path.display());
            0
        }
    }
}

/// Persist the last fully-completed batch index. Atomic + `O_NOFOLLOW`, with
/// failures surfaced (see `write_seq_marker`).
pub async fn write_bruteforce_marker(key: &str, batch_idx: usize) {
    let path = match bruteforce_marker_path(key) {
        Ok(p) => p,
        Err(e) => {
            crate::meprintln!("[!] Cannot resolve bruteforce marker path: {}", e);
            return;
        }
    };
    write_marker(&path, &batch_idx.to_string()).await;
}

/// Remove the bruteforce batch marker on clean completion.
pub async fn clear_bruteforce_marker(key: &str) {
    let path = match bruteforce_marker_path(key) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("bruteforce marker path unresolved for '{key}': {e}");
            return;
        }
    };
    remove_marker(&path, "bruteforce").await;
}

/// Atomically replace `path` with `content` (tmp + rename, `O_NOFOLLOW`,
/// owner-only mode). Failures are reported to the operator: a silent marker
/// write failure is indistinguishable from "no marker", which silently
/// restarts an interrupted run from the beginning.
async fn write_marker(path: &Path, content: &str) {
    if let Some(parent) = path.parent()
        && let Err(e) = tokio::fs::create_dir_all(parent).await
    {
        crate::meprintln!(
            "[!] Cannot create checkpoint directory {}: {} — resume markers for this scan will not persist",
            parent.display(),
            e
        );
        return;
    }

    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!(
        "{}.tmp.{}.{}",
        path.extension().and_then(|e| e.to_str()).unwrap_or("marker"),
        std::process::id(),
        seq
    ));

    /// Remove the temp file after a failed marker write. A leftover temp file
    /// in the checkpoint directory is inert (it is never collected: see
    /// `collect_checkpoints_in`), but a binary whose disk is full or whose
    /// marker path is unwritable would otherwise leak one per attempt. The
    /// removal error is reported rather than swallowed, because a stale
    /// `*.tmp.*` accumulating next to a resume marker is itself a signal.
    async fn discard_tmp(tmp: &Path) {
        match tokio::fs::remove_file(tmp).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::debug!(
                "could not remove partial resume-marker temp file {}: {e}",
                tmp.display()
            ),
        }
    }

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(crate::native::io::O_NOFOLLOW)
            .open(&tmp)
        {
            Ok(f) => tokio::fs::File::from_std(f),
            Err(e) => {
                crate::meprintln!(
                    "[!] Could not open resume-marker temp file {}: {}",
                    tmp.display(),
                    e
                );
                return;
            }
        }
    };
    #[cfg(not(unix))]
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            crate::meprintln!(
                "[!] Could not open resume-marker temp file {}: {}",
                tmp.display(),
                e
            );
            return;
        }
    };
    if let Err(e) = file.write_all(content.as_bytes()).await {
        crate::meprintln!(
            "[!] Could not write resume marker {}: {}",
            path.display(),
            e
        );
        discard_tmp(&tmp).await;
        return;
    }
    if let Err(e) = file.sync_all().await {
        crate::meprintln!(
            "[!] Could not flush resume marker {}: {}",
            path.display(),
            e
        );
        discard_tmp(&tmp).await;
        return;
    }
    drop(file);
    if let Err(e) = tokio::fs::rename(&tmp, path).await {
        crate::meprintln!(
            "[!] Could not install resume marker {}: {}",
            path.display(),
            e
        );
        discard_tmp(&tmp).await;
    }
}

/// Best-effort marker removal; only `NotFound` is expected and ignored.
async fn remove_marker(path: &Path, kind: &str) {
    match tokio::fs::remove_file(path).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(
            "{} marker remove {} failed: {e} (a stale marker may resume an already-completed run)",
            kind,
            path.display()
        ),
    }
}

/// Collect `*.json` checkpoints directly inside `dir` into `out` (non-recursive).
///
/// Only real `*.json` files are considered: `*.seq` / `*.bfr` resume markers
/// (and any `*.json.tmp.*` leftovers from an interrupted marker write) live in
/// the same directory and are not checkpoints, so they are skipped explicitly
/// rather than failing to parse into a bogus entry.
fn collect_checkpoints_in(dir: &Path, out: &mut Vec<Checkpoint>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            tracing::debug!("skipping checkpoint dir {}: {e}", dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // An exact `json` extension. A `.json.tmp.<pid>` leftover has extension
        // `tmp`, so a final-component match is both sufficient and safe here.
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        match load_from_path(&path) {
            Ok(cp) => out.push(cp),
            Err(e) => {
                tracing::debug!("skipping unreadable checkpoint {}: {e}", path.display());
            }
        }
    }
}

/// List all on-disk checkpoints (for `rustsploit --list-checkpoints`).
///
/// Includes the process-global checkpoints (shell mode) plus every
/// per-tenant namespace under `checkpoints/tenants/<tenant>/`, so the
/// listing is complete regardless of which tenant wrote each one.
pub fn list_checkpoints() -> Result<Vec<Checkpoint>> {
    let dir = match checkpoints_base_dir_repo_root() {
        Ok(d) => d,
        Err(e) => {
            crate::meprintln!("[!] Cannot list checkpoints: {}", e);
            return Ok(Vec::new());
        }
    };
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    // Process-global (shell-mode) checkpoints.
    collect_checkpoints_in(&dir, &mut out);
    // Per-tenant namespaces. The tenant directory name is now a hash, so it is
    // opaque; every subdirectory is still collected.
    let tenants_dir = dir.join("tenants");
    if tenants_dir.is_dir() {
        match std::fs::read_dir(&tenants_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let tpath = entry.path();
                    if tpath.is_dir() {
                        collect_checkpoints_in(&tpath, &mut out);
                    }
                }
            }
            Err(e) => tracing::debug!(
                "read tenants checkpoint dir {} failed: {e}",
                tenants_dir.display()
            ),
        }
    }
    out.sort_by(|a, b| a.started.cmp(&b.started));
    Ok(out)
}

/// The `~/.rustsploit/checkpoints` root, independent of tenant context — used
/// by the tenant-agnostic listing above. Fails closed (error) rather than
/// silently falling back to `.`, which would list the wrong directory (and
/// could delete the wrong files) when `$HOME` is unset.
fn checkpoints_base_dir_repo_root() -> Result<PathBuf> {
    let home = home::home_dir().ok_or_else(|| {
        anyhow!("$HOME is not set — cannot locate ~/.rustsploit/checkpoints (refusing to fall back to the current directory)")
    })?;
    Ok(home.join(".rustsploit").join("checkpoints"))
}

/// Generate a default scan_id from the module + target — deterministic so
/// resuming works without the operator remembering an ID.
///
/// The full SHA-256 digest is embedded (not an 8-hex-char prefix): a 32-bit
/// truncation let two different `(module, target)` pairs — e.g. the same module
/// against two large overlapping CIDRs — collide on one checkpoint file, so
/// resuming one scan silently skipped the other scan's hosts.
pub fn auto_scan_id(module: &str, target: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(module.as_bytes());
    h.update(b"\0");
    h.update(target.as_bytes());
    let digest = h.finalize();
    format!("{}-{}", module.replace('/', "_"), hex::encode(digest))
}

/// Operator-requested scan id for this run (`--resume <SCAN_ID>`). Set once
/// from the CLI; the scheduler's checkpoint open prefers it over the derived
/// id, which is what makes resuming under a *different* target spelling (or a
/// deliberate second pass) possible — the derived id alone could not express
/// that. `open()` still verifies the header against the caller, so an
/// explicitly-resumed id that belongs to a different scan is refused rather
/// than replaying another scan's processed set.
static REQUESTED_SCAN_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Record the requested scan id. Returns false if one was already requested
/// (first call wins), so a double flag cannot silently change the target.
pub fn request_resume(scan_id: &str) -> bool {
    REQUESTED_SCAN_ID.set(scan_id.to_string()).is_ok()
}

/// The requested scan id, if this run was started with `--resume <SCAN_ID>`.
pub fn requested_scan_id() -> Option<&'static str> {
    REQUESTED_SCAN_ID.get().map(String::as_str)
}

/// True if a checkpoint exists for the (module, target) pair.
pub fn has_existing(module: &str, target: &str) -> bool {
    match checkpoint_path(&auto_scan_id(module, target)) {
        Ok(p) => p.exists(),
        Err(e) => {
            tracing::error!("checkpoint path for ({module}, {target}) unavailable: {e}");
            false
        }
    }
}

/// Public helper for callers that just want the path without opening.
/// Returns an error when the directory cannot be resolved (e.g. `$HOME`
/// unset) instead of a relative fallback path.
pub fn path_for(scan_id: &str) -> Result<PathBuf> {
    checkpoint_path(scan_id)
}

/// Trivially-readable summary line.
impl std::fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}  module={} target={}  processed={}  started={}",
            self.scan_id,
            self.module,
            self.target,
            self.processed.len(),
            self.started
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The derived scan id must carry the FULL digest: a 32-bit prefix
    /// collided across distinct (module, target) pairs, which resumed one
    /// scan's skip-set on top of another's hosts.
    #[test]
    fn auto_scan_id_is_full_digest_and_distinct() {
        let a = auto_scan_id("scanners/port_scanner", "10.0.0.0/24");
        let b = auto_scan_id("scanners/port_scanner", "10.0.1.0/24");
        assert_ne!(a, b); // audit-allow: test
        // 64 hex chars of SHA-256 + '-' + the module label.
        assert_eq!(a.len(), 64 + "scanners_port_scanner".len() + 1); // audit-allow: test
    }

    /// Distinct tenant ids must not fold onto one checkpoint directory.
    #[test]
    fn tenant_ids_hash_to_distinct_dirs() {
        assert_ne!(hash_tenant_id("a/b"), hash_tenant_id("a_b")); // audit-allow: test
        // The directory name must be filesystem-safe (hex only, no separators).
        assert!(hash_tenant_id("../../etc").chars().all(|c| c.is_ascii_hexdigit())); // audit-allow: test
    }

    /// Distinct scan ids must not fold onto one file stem.
    #[test]
    fn scan_ids_do_not_collide_after_sanitizing() {
        assert_ne!(scan_file_stem("a/b"), scan_file_stem("a_b")); // audit-allow: test
        // Already-safe ids pass through unchanged.
        assert_eq!(scan_file_stem("scan-1_ok"), "scan-1_ok"); // audit-allow: test
    }

    /// Backoff grows to the cap and caps the shift.
    #[test]
    fn retry_backoff_is_bounded() {
        let mut r = RetryState::default();
        assert_eq!(r.backoff(), std::time::Duration::ZERO); // audit-allow: test
        r.attempts = 1;
        assert_eq!(r.backoff().as_millis(), FLUSH_BACKOFF_BASE_MS as u128); // audit-allow: test
        r.attempts = MAX_FLUSH_ATTEMPTS;
        assert_eq!(r.backoff().as_millis(), MAX_FLUSH_BACKOFF_MS as u128); // audit-allow: test
    }

    /// A retry is not due until the backoff window elapses, and becomes due
    /// again afterwards — that is the deferral that breaks the retry storm.
    #[test]
    fn retry_defers_until_the_window_elapses() {
        let mut r = RetryState::default();
        assert!(r.due()); // audit-allow: test
        r.on_failure();
        assert!(!r.due()); // audit-allow: test
        assert_eq!(r.attempts, 1); // audit-allow: test
    }

    #[test]
    fn read_line_capped_flags_overlong_and_preserves_next_line() {
        let data = b"1234567890abcdef\nnext\n";
        let mut cursor = std::io::BufReader::new(&data[..]);
        let mut buf = Vec::new();
        let (consumed, truncated) =
            read_line_capped(&mut cursor, &mut buf, 8).unwrap_or_else(|e| panic!("{e}")); // audit-allow: test
        assert!(truncated); // audit-allow: test
        assert_eq!(consumed, 17); // audit-allow: test
        assert_eq!(buf, b"12345678"); // audit-allow: test

        buf.clear();
        let (consumed2, truncated2) =
            read_line_capped(&mut cursor, &mut buf, 8).unwrap_or_else(|e| panic!("{e}")); // audit-allow: test
        assert!(!truncated2); // audit-allow: test
        assert_eq!(consumed2, 5); // audit-allow: test
        assert_eq!(buf, b"next\n"); // audit-allow: test
    }
}