// src/results_sink.rs
//
// Per-run auto-save. When active, every console line a module emits is appended
// to `~/.rustsploit/loot/<module> <time> results.txt`. This mirrors the
// global-write pattern of `crate::spool` (so output from spawned per-host tasks
// in a mass scan is captured too), but it APPENDS rather than truncates and
// writes under the loot directory with an auto-generated, per-run filename.
//
// The caller (`commands::run_module`) scopes this to interactive console / CLI
// runs only — those are sequential, so a single global handle is race-free.
// API / MCP runs already return their captured output to the caller via
// `OUTPUT_BUFFER`, so they are not auto-saved here.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use once_cell::sync::Lazy;

/// The active per-run results file, or `None` when no run is being saved.
///
/// `tag` identifies the run that owns the file. A module that spawns per-host
/// tasks (a mass scan) can have a straggler outlive its own run, and the next
/// run may already have opened a DIFFERENT file: appending through the shared
/// guard would splice the old run's lines into the new run's transcript. Every
/// write takes the tag while it holds the lock and writes only if it still
/// matches (bug 2.46).
struct ActiveSink {
    file: File,
    tag: u64,
    /// Owning tenant id (`None` for local CLI/shell). Prevents concurrent
    /// tenant-scoped runs from ever splicing output into a foreground file.
    owner_tenant: Option<String>,
    /// Nesting count so recursive `run_module_collecting` calls (e.g. attack
    /// chains) keep the outer run's sink open until the outermost guard drops.
    depth: usize,
}

/// RAII guard returned by [`begin_scoped`]. Drops the active sink cleanly on
/// normal exit, early `?`, cancellation, or panic.
pub(crate) struct SinkGuard {
    active: bool,
}

impl Drop for SinkGuard {
    fn drop(&mut self) {
        if self.active {
            end();
        }
    }
}

/// Begin auto-saving with an RAII drop guard. If a sink is already active for
/// the same owner (nested module invocation such as an attack chain), bumps
/// its nesting depth instead of overwriting and prematurely closing the outer
/// sink.
pub(crate) fn begin_scoped(module_path: &str) -> SinkGuard {
    let caller_tenant = crate::tenant::current_tenant_id();
    {
        let mut guard = sink_write();
        if let Some(sink) = guard.as_mut()
            && sink.owner_tenant == caller_tenant
        {
            sink.depth = sink.depth.saturating_add(1);
            return SinkGuard { active: true };
        }
    }
    begin(module_path);
    SinkGuard { active: true }
}

/// Sentinel for "no run is being saved".
const NO_RUN: u64 = 0;

static SINK: Lazy<RwLock<Option<ActiveSink>>> = Lazy::new(|| RwLock::new(None));

/// Monotonic run identity. Never reused, so a straggler from run N can never
/// be confused with run N+1.
static RUN_COUNTER: AtomicU64 = AtomicU64::new(NO_RUN);

/// Warn at most once if appends start failing (e.g. disk full), so a broken
/// sink can't flood the console with one error per output line.
static WRITE_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn warn_once(e: std::io::Error) {
    if !WRITE_WARNED.swap(true, Ordering::Relaxed) {
        eprintln!("[!] Results auto-save write failed (further errors suppressed): {e}");
    }
}

/// Clear the "write failed" latch.
///
/// The flag keeps a persistently broken sink from flooding the console, but it
/// never used to be cleared, so after ONE failure (a full disk, a file
/// unlinked underneath us) every later failure in every later run was dropped
/// silently — the operator saw no warning for a run whose results were never
/// saved (bug 2.45).
fn reset_warned() {
    WRITE_WARNED.store(false, Ordering::Relaxed);
}

/// Acquire the sink write lock, recovering from a poisoned lock rather than
/// panicking — the guarded value is just an `Option<ActiveSink>` with no
/// broken invariant a prior panic could have left behind.
///
/// Writes go through the WRITE lock (not a read guard): concurrent tasks
/// appending through a shared read guard used to interleave mid-line, because
/// the position advance was not atomic with the write and each `writeln!`
/// issued its own `write(2)` per line (bug 2.46). One `write_all` under the
/// write lock makes each entry land whole.
fn sink_write() -> std::sync::RwLockWriteGuard<'static, Option<ActiveSink>> {
    match SINK.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Cheap check of whether a run is being saved and which one, without taking
/// the write lock. Returns `NO_RUN` when nothing is active.
fn active_tag() -> u64 {
    match SINK.read() {
        Ok(guard) => guard.as_ref().map_or(NO_RUN, |sink| sink.tag),
        Err(poisoned) => poisoned
            .into_inner()
            .as_ref()
            .map_or(NO_RUN, |sink| sink.tag),
    }
}

/// Force mode 0600 on the just-opened results file.
///
/// `.mode(0o600)` in `OpenOptions` only applies when the file is CREATED, and a
/// results file is the engagement's harvested output: a pre-existing 0644 file
/// would keep leaking it (I18).
#[cfg(unix)]
fn tighten_mode(file: &File, path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        crate::meprintln!(
            "[!] Could not tighten results file permissions on '{}': {}",
            path.display(),
            e
        );
    }
}

/// Begin auto-saving the current run's output. Opens (in APPEND mode) the
/// per-run file `<loot>/<module> <YYYY-MM-DD_HH-MM-SS> results.txt` and makes it
/// the active sink. Failure is non-fatal: the run continues, just unsaved.
pub fn begin(module_path: &str) {
    // A new run is a new episode: the latch must not stay set from the previous
    // one, or the first write failure of THIS run is dropped silently (bug 2.45).
    reset_warned();
    // Tenant-scoped loot directory (falls back to the global ~/.rustsploit/loot
    // store in shell/CLI mode); the store creates the directory if needed.
    let loot_dir = crate::tenant::resolve()
        .loot_store()
        .loot_directory()
        .clone();
    if loot_dir.as_os_str().is_empty() {
        crate::meprintln!(
            "[!] Results auto-save disabled: loot directory unavailable ($HOME not set)"
        );
        return;
    }

    // Module paths contain `/` (e.g. "scanners/service_scanner"); flatten them so
    // the result is a single file rather than a nested path. Strip traversal
    // sequences, NULs, control characters, and leading dots for defense in depth.
    let safe_module: String = module_path
        .replace(['/', '\\'], "_")
        .replace("..", "_")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let safe_module = safe_module.trim_start_matches('.');
    let safe_module = if safe_module.is_empty() {
        "module"
    } else {
        safe_module
    };
    let ts = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S");
    let file_name = format!("{safe_module} {ts} results.txt");
    let path = loot_dir.join(&file_name);

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
    }
    match opts.open(&path) {
        Ok(mut file) => {
            #[cfg(unix)]
            tighten_mode(&file, &path);
            let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
            let header = format!("\n# === {module_path} @ {stamp} ===\n");
            if let Err(e) = file.write_all(header.as_bytes()) {
                warn_once(e);
            }
            if let Err(e) = file.flush() {
                warn_once(e);
            }
            let tag = RUN_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
            let owner_tenant = crate::tenant::current_tenant_id();
            *sink_write() = Some(ActiveSink {
                file,
                tag,
                owner_tenant,
                depth: 1,
            });
        }
        Err(e) => {
            crate::meprintln!("[!] Could not open results file {}: {e}", path.display());
        }
    }
}

/// Stop auto-saving the current run (decrementing nesting depth for nested
/// invocations) and drop the file handle when the outermost guard exits.
pub fn end() {
    let mut guard = sink_write();
    if let Some(sink) = guard.as_mut() {
        if sink.depth > 1 {
            sink.depth -= 1;
            return;
        }
    }
    reset_warned();
    *guard = None;
}

/// Append one entry (single `write_all`, under the write lock) to the active
/// sink, if any and only if it belongs to the same tenant and is not inside a
/// captured `OUTPUT_BUFFER` (API/MCP/job/dry-run).
fn write_entry(text: &str, newline: bool) {
    let tag = active_tag();
    if tag == NO_RUN {
        return;
    }
    let caller_tenant = crate::tenant::current_tenant_id();
    let mut buf = String::with_capacity(text.len() + 1);
    buf.push_str(text);
    if newline {
        buf.push('\n');
    }
    let mut guard = sink_write();
    if let Some(sink) = guard.as_mut()
        && sink.tag == tag
        && sink.owner_tenant == caller_tenant
    {
        if let Err(e) = sink.file.write_all(buf.as_bytes()) {
            warn_once(e);
        }
    }
}

/// Append a line (with newline) to the active sink, if any. Invoked from the
/// console output routing functions next to the real stdout/stderr write.
pub fn write_line(text: &str) {
    write_entry(text, true);
}

/// Append raw text (no trailing newline) to the active sink, if any.
pub fn write_raw(text: &str) {
    write_entry(text, false);
}
