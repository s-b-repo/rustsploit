// tests/common/mod.rs
//
// Shared harness for the end-to-end (`tests/`) suite.
//
// ## Why this folder exists, and why it is end-to-end
//
// `rustsploit` is a **binary crate** — there is no `[lib]` target and no
// `src/lib.rs`. An integration test in `tests/` is compiled as its own
// *separate* crate, and a bin crate exposes **no** library surface, so it
// cannot reach `crate::scheduler`, `crate::utils::…` or any other internal
// item. `use rustsploit::…` does not compile, and no amount of configuration
// changes that.
//
// The unit tests that *do* reach crate internals therefore live where they
// have always lived — in `#[cfg(test)] mod tests { … }` next to the code they
// test, and run via `cargo test --bin rustsploit` (see CLAUDE.md). This folder
// is the complementary layer: it drives the **built binary** over its real
// entry points (CLI, shell resource files, the MCP stdio transport, and the
// module registry), which is the only way to test those from outside.
//
// Everything here is deliberately READ-ONLY with respect to the framework's
// own state: every invocation is given a throwaway `HOME` so it writes its
// `~/.rustsploit` tree in a temp dir, never in the developer's real one.

// Each integration-test binary compiles this module separately, so a helper one
// binary does not call is "unused" in the others. Attribute once, here, rather
// than decorating every item (or deleting helpers a future suite will need).
//
// NOTE: `scripts/audit-bad-patterns.sh` scans `src/` only (see its `find src`),
// so this does not weaken the crate's own lint gate — and the reason is
// structural, not a suppression of a real finding.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Absolute path to the compiled binary under test.
///
/// `CARGO_BIN_EXE_<name>` is set by cargo when the crate has a `[[bin]]` of
/// that name; `<name>` is mangled to upper snake case. Using it (rather than a
/// hardcoded `target/debug/…`) also works for the `--profile fast-release` and
/// cross-compilation paths, and under `--target`.
pub(crate) fn rustsploit_bin() -> &'static PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    // Env var name: CARGO_BIN_EXE_rustsploit (hyphens/underscores → underscore,
    // upper-cased). Accessed via `env!` so a typo is a compile error rather
    // than a silently-skipped test.
    BIN.get_or_init(|| PathBuf::from(env!("CARGO_BIN_EXE_rustsploit")))
}

/// A rustsploit invocation, with `HOME` redirected so the run cannot touch the
/// developer's real `~/.rustsploit` (global options, loot, checkpoints).
#[derive(Clone, Debug)]
pub(crate) struct Harness {
    home: PathBuf,
    args: Vec<String>,
    stdin: Option<Vec<u8>>,
    timeout: Duration,
    cwd: Option<PathBuf>,
}

impl Harness {
    /// New invocation with a unique throwaway home directory.
    pub(crate) fn new() -> Self {
        Self {
            home: unique_dir("rustsploit-e2e"),
            args: Vec::new(),
            stdin: None,
            timeout: Duration::from_secs(60),
            cwd: None,
        }
    }

    /// Work in a specific directory (used for resource-file and host-list tests).
    /// The throwaway home directory this invocation writes to.
    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    /// Run the binary in a specific working directory (the isolated `HOME` is
    /// still applied). Used by tests that must observe what a run writes
    /// *relative* to its CWD — e.g. a module's default report file, before and
    /// after it was redirected into the loot directory.
    pub(crate) fn in_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.cwd = Some(dir.as_ref().to_path_buf());
        self
    }

    pub(crate) fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }

    pub(crate) fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for a in args {
            self.args.push(a.into());
        }
        self
    }

    /// Feed the process stdin (used by shell-resource tests).
    pub(crate) fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }

    pub(crate) fn timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }

    /// Run to completion, returning the captured output.
    ///
    /// A process that outlives `timeout` is killed and reported as a failure:
    /// that is how the deadlock-class bugs this suite guards against show up.
    pub(crate) fn run(&self) -> Output {
        use std::io::{Read, Write};

        let mut cmd = Command::new(rustsploit_bin());
        cmd.args(&self.args)
            .env("HOME", &self.home)
            .env("RUSTSPLOIT_E2E", "1")
            // Keep the run hermetic: no inherited config, no terminal probing.
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = &self.cwd {
            cmd.current_dir(dir);
        }
        if self.stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().expect("spawn rustsploit");

        // Drain stdout and stderr concurrently so large output never fills an
        // OS pipe buffer and deadlocks the child.
        let stdout_handle = child.stdout.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Err(e) = pipe.read_to_end(&mut buf) {
                    eprintln!("harness: reading child stdout failed: {e}");
                }
                buf
            })
        });
        let stderr_handle = child.stderr.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                if let Err(e) = pipe.read_to_end(&mut buf) {
                    eprintln!("harness: reading child stderr failed: {e}");
                }
                buf
            })
        });

        // Feed stdin in a writer thread (or drop immediately) so a child that
        // exits early or blocks reading does not stall the timeout monitor.
        let stdin_handle = if let Some(data) = self.stdin.clone() {
            child.stdin.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    if let Err(e) = pipe.write_all(&data) {
                        eprintln!("harness: writing child stdin failed: {e}");
                    }
                    drop(pipe);
                })
            })
        } else {
            None
        };

        let start = Instant::now();
        let status = loop {
            match child.try_wait().expect("poll rustsploit child") {
                Some(status) => break status,
                None if start.elapsed() >= self.timeout => {
                    if let Err(e) = child.kill() {
                        eprintln!("harness: kill timed-out child failed: {e}");
                    }
                    if let Err(e) = child.wait() {
                        eprintln!("harness: wait timed-out child failed: {e}");
                    }
                    let out = stdout_handle
                        .and_then(|h| h.join().ok())
                        .unwrap_or_default();
                    let err = stderr_handle
                        .and_then(|h| h.join().ok())
                        .unwrap_or_default();
                    if let Some(h) = stdin_handle
                        && h.join().is_err()
                    {
                        eprintln!("harness: stdin writer thread panicked");
                    }
                    panic!(
                        "rustsploit {:?} timed out after {:?}:\n--- stdout ---\n{}\n--- stderr ---\n{}",
                        self.args,
                        self.timeout,
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&err),
                    );
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        };

        if let Some(h) = stdin_handle
            && h.join().is_err()
        {
            eprintln!("harness: stdin writer thread panicked");
        }
        let stdout = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        Output {
            status,
            stdout,
            stderr,
        }
    }

    /// Run and require a zero exit status, returning stdout.
    pub(crate) fn run_ok(&self) -> String {
        let out = self.run();
        assert!(
            out.status.success(),
            "rustsploit {:?} failed ({}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Default for Harness {
    fn default() -> Self {
        Self::new()
    }
}

/// Combined stdout+stderr, with ANSI colour stripped so assertions read cleanly.
pub(crate) fn combined(out: &Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    strip_ansi(&s)
}

/// Strip ANSI escape sequences (the framework colours its output).
pub(crate) fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ ... final-byte, where the final byte is in 0x40..=0x7e
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if ('\u{40}'..='\u{7e}').contains(&n) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// A unique temp directory, created eagerly. Cleaned up on process exit by the
/// OS-level temp reaper; each test also gets a distinct name so tests can run
/// in parallel without sharing state.
pub(crate) fn unique_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let base = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
    std::fs::create_dir_all(&dir).expect("create temp home");
    dir
}

/// Did a run take longer than `max`? Used to assert that a scan *terminates*
/// (the deadlock regressions this suite exists to catch).
pub(crate) fn elapsed_of<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let v = f();
    (v, start.elapsed())
}

/// Snapshot of the framework's `~/.rustsploit` state tree, for assertions that
/// a run persisted (or did NOT persist) something.
pub(crate) struct HomeState {
    pub global_options_json: PathBuf,
    pub loot_dir: PathBuf,
    pub checkpoint_dir: PathBuf,
}

impl HomeState {
    pub(crate) fn new(home: &Path) -> Self {
        let base = home.join(".rustsploit");
        Self {
            global_options_json: base.join("global_options.json"),
            loot_dir: base.join("loot"),
            checkpoint_dir: base.join("checkpoints"),
        }
    }

    /// Parsed `global_options.json`, or `None` when the file does not exist.
    pub(crate) fn global_options(&self) -> Option<serde_json::Value> {
        let raw = std::fs::read_to_string(&self.global_options_json).ok()?;
        serde_json::from_str(&raw).ok()
    }
}
