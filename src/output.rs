// src/output.rs
//
// Per-task output capture system. Replaces process-global gag::BufferRedirect
// with a task-local buffer so multiple API requests can run modules concurrently.
//
// Shell mode: macros write to real stdout/stderr + spool.
// API mode:   macros write to a task-local OutputBuffer.

use std::sync::{Arc, Mutex};

// ============================================================
// OUTPUT BUFFER (task-local text capture)
// ============================================================

/// Thread-safe text buffer for capturing module output.
/// Uses std::sync::Mutex intentionally (not tokio::sync::Mutex) — the lock
/// is held only for Vec::push/String::with_capacity, never across an await
/// point, so std::Mutex works correctly in both sync and async contexts.
#[derive(Debug, Clone)]
pub struct OutputBuffer {
    stdout: Arc<Mutex<Vec<String>>>,
    stderr: Arc<Mutex<Vec<String>>>,
    stdout_truncated: Arc<std::sync::atomic::AtomicBool>,
    stderr_truncated: Arc<std::sync::atomic::AtomicBool>,
    /// When true (e.g. pre-batch prompt-harvest dry run), captured output is a
    /// throwaway sink and must NOT be mirrored into spool or results_sink.
    suppress_sinks: bool,
}

impl Default for OutputBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputBuffer {
    pub fn new() -> Self {
        Self {
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            stdout_truncated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stderr_truncated: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            suppress_sinks: false,
        }
    }

    /// Create a throwaway capture buffer whose output is completely suppressed
    /// from both console and file sinks (spool / results_sink).
    pub fn new_silent() -> Self {
        Self {
            suppress_sinks: true,
            ..Self::new()
        }
    }

    const MAX_BUFFER_LINES: usize = 100_000;
    const MAX_LINE_BYTES: usize = 10_240; // 10 KB per line

    fn cap_line(text: String) -> String {
        if text.len() <= Self::MAX_LINE_BYTES {
            text
        } else {
            let mut truncated = text;
            // Find the last valid UTF-8 char boundary at or before MAX_LINE_BYTES
            let mut boundary = Self::MAX_LINE_BYTES;
            while boundary > 0 && !truncated.is_char_boundary(boundary) {
                boundary -= 1;
            }
            truncated.truncate(boundary);
            truncated.push_str(" [truncated]");
            truncated
        }
    }

    pub fn push_stdout(&self, text: String) {
        let text = Self::cap_line(text);
        let mut guard = self.stdout.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < Self::MAX_BUFFER_LINES {
            guard.push(text);
        } else if !self
            .stdout_truncated
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            guard.push(format!(
                "[!] Output buffer (stdout) reached {} lines — further output truncated\n",
                Self::MAX_BUFFER_LINES
            ));
        }
    }

    pub fn push_stderr(&self, text: String) {
        let text = Self::cap_line(text);
        let mut guard = self.stderr.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < Self::MAX_BUFFER_LINES {
            guard.push(text);
        } else if !self
            .stderr_truncated
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            guard.push(format!(
                "[!] Output buffer (stderr) reached {} lines — further output truncated\n",
                Self::MAX_BUFFER_LINES
            ));
        }
    }

    pub fn drain_stdout(&self) -> String {
        // Take the lines OUT under the lock, then join outside it: the join
        // allocates proportionally to everything captured, and holding the
        // lock across that blocks every producers' push (I2).
        let lines = {
            let mut guard = self.stdout.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let total: usize = lines.iter().map(|s| s.len()).sum();
        let mut result = String::with_capacity(total);
        for line in lines {
            result.push_str(&line);
        }
        result
    }

    pub fn drain_stderr(&self) -> String {
        let lines = {
            let mut guard = self.stderr.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let total: usize = lines.iter().map(|s| s.len()).sum();
        let mut result = String::with_capacity(total);
        for line in lines {
            result.push_str(&line);
        }
        result
    }
}

tokio::task_local! {
    /// When set, mprintln!/meprintln!/mprint!/meprint! write here instead
    /// of real stdout/stderr. Set by the API handler before module execution.
    pub static OUTPUT_BUFFER: OutputBuffer;
}

// ============================================================
// MACROS — drop-in replacements for println!/eprintln!/print!/eprint!
// ============================================================

/// Write a line to the output buffer (API mode) or stdout + spool (shell mode).
#[macro_export]
macro_rules! mprintln {
    () => { $crate::output::_mprint_newline() };
    ($($arg:tt)*) => {{
        $crate::output::_mprint_line(&format!($($arg)*))
    }};
}

/// Write a line to the output buffer (API mode) or stderr (shell mode).
#[macro_export]
macro_rules! meprintln {
    () => { $crate::output::_meprint_newline() };
    ($($arg:tt)*) => {{
        $crate::output::_meprint_line(&format!($($arg)*))
    }};
}

/// Write multiple lines atomically — concurrent tasks cannot interleave.
/// Usage: `mprintln_block!("line1", "line2", "line3");`
#[macro_export]
macro_rules! mprintln_block {
    ($($line:expr),+ $(,)?) => {{
        $crate::output::_mprint_block(&[$(& $line.to_string()),+])
    }};
}

/// Write text without newline to the buffer (API) or stdout (shell).
#[macro_export]
macro_rules! mprint {
    ($($arg:tt)*) => {{
        $crate::output::_mprint_raw(&format!($($arg)*))
    }};
}

/// Write text without newline to the buffer (API) or stderr (shell).
#[macro_export]
macro_rules! meprint {
    ($($arg:tt)*) => {{
        $crate::output::_meprint_raw(&format!($($arg)*))
    }};
}

// ============================================================
// INTERNAL ROUTING FUNCTIONS (called by macros)
// ============================================================

/// Global stdout lock for atomic multi-line output in shell mode.
/// Prevents concurrent tasks from interleaving lines within a block.
static STDOUT_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

static SPOOL_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn handle_spool_error(e: std::io::Error) {
    if !SPOOL_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!("[!] Spool write failed (further errors suppressed): {}", e);
    }
}

/// Clear the "spool write failed" latch.
///
/// The flag keeps a persistently broken spool from flooding the console with
/// one error per line, but it used to be set ONCE per process and never
/// cleared — so after a single transient failure (a full disk, a spool file
/// deleted underneath us) every later spool error was dropped silently, and a
/// NEW spool started afterwards inherited the latch. Clearing it when a spool
/// starts and after every successful write means one error is reported per
/// actual failure episode (bug 2.44).
pub fn reset_spool_warned() {
    SPOOL_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Mirrors `handle_spool_error` for a write that SUCCEEDED: clear the latch so
/// the next real failure is reported again.
fn note_spool_ok() {
    SPOOL_WARNED.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Write one line to stdout, treating a closed reader as a normal end of
/// output.
///
/// `rustsploit … | head -1` makes `head` exit after its first line, which
/// closes the pipe. Rust deliberately leaves SIGPIPE ignored so a program
/// cannot be killed by a vanished reader, which means `println!` PANICS with
/// "failed printing to stdout: Broken pipe" and takes the whole run down. So
/// the write is made fallible here: `BrokenPipe` is swallowed (the consumer
/// is gone; there is nothing to tell it), and any other error is surfaced
/// instead of being dropped (I2).
fn stdout_line(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout();
    if let Err(e) = writeln!(out, "{text}") {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("[!] Write to stdout failed: {}", e);
        }
    }
}

/// Write raw text (no newline) to stdout, with the same BrokenPipe tolerance.
fn stdout_raw(text: &str) {
    use std::io::Write;
    let mut out = std::io::stdout();
    if let Err(e) = write!(out, "{text}").and_then(|()| out.flush()) {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("[!] Write to stdout failed: {}", e);
        }
    }
}

/// Write one line to stderr without panicking on BrokenPipe or a dead stderr fd.
fn stderr_line(text: &str) {
    use std::io::Write;
    let mut err = std::io::stderr();
    if let Err(e) = writeln!(err, "{text}") {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            tracing::trace!("write to stderr failed: {e}");
        }
    }
}

/// Write raw text (no newline) to stderr without panicking on a broken stderr fd.
fn stderr_raw(text: &str) {
    use std::io::Write;
    let mut err = std::io::stderr();
    if let Err(e) = write!(err, "{text}").and_then(|()| err.flush()) {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            tracing::trace!("write to stderr failed: {e}");
        }
    }
}

/// Mirror one console line into the spool (and into the foreground results
/// sink only when output is NOT captured in an `OUTPUT_BUFFER`).
///
/// `raw` selects `write_raw` (no trailing newline) so a no-newline console
/// line is not split across two spool lines, keeping the transcript
/// byte-faithful to what the operator saw.
fn mirror_to_sinks(text: &str, raw: bool, buffered: bool) {
    let spool_result = if raw {
        crate::spool::SPOOL.write_raw(text)
    } else {
        crate::spool::SPOOL.write_line(text)
    };
    match spool_result {
        Ok(()) => note_spool_ok(),
        Err(e) => handle_spool_error(e),
    }
    if !buffered {
        if raw {
            crate::results_sink::write_raw(text);
        } else {
            crate::results_sink::write_line(text);
        }
    }
}

/// Route a line to buffer (stdout channel) or real stdout + spool.
pub fn _mprint_line(text: &str) {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            buf.push_stdout(format!("{text}\n"));
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => mirror_to_sinks(text, false, true),
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            stdout_line(text);
            mirror_to_sinks(text, false, false);
            drop(guard);
        }
    }
}

/// Route a bare newline.
pub fn _mprint_newline() {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            buf.push_stdout("\n".to_string());
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => mirror_to_sinks("", false, true),
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            stdout_line("");
            mirror_to_sinks("", false, false);
            drop(guard);
        }
    }
}

/// Route raw text (no newline) to buffer or stdout + spool.
pub fn _mprint_raw(text: &str) {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            buf.push_stdout(text.to_string());
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => mirror_to_sinks(text, true, true),
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            stdout_raw(text);
            mirror_to_sinks(text, true, false);
            drop(guard);
        }
    }
}

/// Write multiple lines atomically so concurrent tasks cannot interleave.
/// Each element is printed as a separate line. In API/buffer mode, lines are
/// pushed individually (the buffer is already per-task).
pub fn _mprint_block(lines: &[&str]) {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            for line in lines {
                buf.push_stdout(format!("{line}\n"));
            }
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => {
            for line in lines {
                mirror_to_sinks(line, false, true);
            }
        }
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            for line in lines {
                stdout_line(line);
                mirror_to_sinks(line, false, false);
            }
            drop(guard);
        }
    }
}

/// Route a line to buffer (stderr channel) or real stderr.
pub fn _meprint_line(text: &str) {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            buf.push_stderr(format!("{text}\n"));
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => mirror_to_sinks(text, false, true),
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            stderr_line(text);
            mirror_to_sinks(text, false, false);
            drop(guard);
        }
    }
}

/// Route a bare stderr newline.
pub fn _meprint_newline() {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            buf.push_stderr("\n".to_string());
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => mirror_to_sinks("", false, true),
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            stderr_line("");
            mirror_to_sinks("", false, false);
            drop(guard);
        }
    }
}

/// Route raw stderr text (no newline).
pub fn _meprint_raw(text: &str) {
    let buffered = OUTPUT_BUFFER
        .try_with(|buf| {
            buf.push_stderr(text.to_string());
            buf.suppress_sinks
        })
        .ok();
    match buffered {
        Some(true) => {}
        Some(false) => mirror_to_sinks(text, true, true),
        None => {
            let guard = STDOUT_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
            stderr_raw(text);
            mirror_to_sinks(text, true, false);
            drop(guard);
        }
    }
}

// ============================================================
// TESTS
// ============================================================
