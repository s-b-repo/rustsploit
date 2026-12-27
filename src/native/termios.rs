// src/native/termios.rs
//
// Minimal raw-mode terminal primitives for the interactive picker
// (`crate::utils::picker`). This file is the sanctioned home for the
// `unsafe` termios FFI (see docs/BAD_PATTERNS.md E4: unsafe lives under
// `src/native/`), following the same contract as `network.rs`.
//
// The safe picker state machine never touches termios itself; it only
// consumes bytes through `read_byte` / `byte_ready` and holds a
// `RawModeGuard` whose Drop restores the operator's original terminal
// settings on every exit path (selection, cancel, EOF, panic unwind).

#[cfg(unix)]
mod unix_impl {
    use libc::{
        ECHO, ICANON, POLLERR, POLLIN, POLLNVAL, STDIN_FILENO, STDOUT_FILENO, TCSANOW, VMIN, VTIME,
        cfmakeraw, isatty, poll, pollfd, read, tcgetattr, tcsetattr, termios,
    };
    use std::ffi::c_int;
    use std::io::{Error, ErrorKind};
    use std::sync::{Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    struct ActiveRawMode {
        depth: usize,
        saved: termios,
    }

    /// Reference-counted saved cooked terminal settings so nested or
    /// out-of-order `RawModeGuard` drops never overwrite the original cooked
    /// settings or prematurely leave raw mode while an outer guard is live.
    static RAW_MODE_STATE: Mutex<Option<ActiveRawMode>> = Mutex::new(None);

    fn lock_raw_mode() -> MutexGuard<'static, Option<ActiveRawMode>> {
        match RAW_MODE_STATE.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn tcgetattr_retry(out: &mut termios) -> std::io::Result<()> {
        loop {
            // SAFETY: `out` is a valid mutable `termios` owned by the caller;
            // `tcgetattr` populates it in place on success.
            let rc = unsafe { tcgetattr(STDIN_FILENO, out) };
            if rc == 0 {
                return Ok(());
            }
            let err = Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    fn tcsetattr_retry(settings: &termios) -> std::io::Result<()> {
        loop {
            // SAFETY: `settings` points to a valid `termios` that outlives the
            // call; `TCSANOW` applies it immediately.
            let rc = unsafe { tcsetattr(STDIN_FILENO, TCSANOW, settings) };
            if rc == 0 {
                return Ok(());
            }
            let err = Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    /// True when `fd` is a terminal. `fd` is 0 (stdin) or 1 (stdout) here.
    pub(super) fn is_tty(fd: c_int) -> bool {
        // SAFETY: `isatty` is a pure query on a small integer fd; no
        // pointers are involved and it cannot invalidate any Rust state.
        unsafe { isatty(fd) == 1 }
    }

    /// True when both stdin and stdout are terminals (safe wrapper keeping
    /// `STDIN_FILENO`/`STDOUT_FILENO` inside `src/native/`).
    pub(crate) fn is_stdio_tty() -> bool {
        is_tty(STDIN_FILENO) && is_tty(STDOUT_FILENO)
    }

    /// RAII guard: restores the termios settings captured when raw mode
    /// was entered. Dropping the last active guard (including during
    /// unwinding) puts the terminal back into cooked mode so the shell
    /// prompt works again.
    pub(crate) struct RawModeGuard(());

    impl RawModeGuard {
        /// Put stdin into raw mode (no echo, no canonical line editing,
        /// no signal generation from control bytes). Returns `None` —
        /// after surfacing the errno at debug level — when stdin is not
        /// a terminal or termios refuses, so callers fall back to plain
        /// text interaction instead of blocking on a cooked tty.
        pub(crate) fn enter() -> Option<Self> {
            let mut state = lock_raw_mode();
            if let Some(active) = state.as_mut() {
                let next_depth = active.depth.checked_add(1)?;
                active.depth = next_depth;
                return Some(Self(()));
            }
            let mut saved: termios = unsafe { std::mem::zeroed() };
            if let Err(err) = tcgetattr_retry(&mut saved) {
                tracing::debug!("picker: tcgetattr failed (stdin not a tty?): {err}");
                return None;
            }
            let mut raw = saved;
            // SAFETY: `raw` is a copy of the live termios; cfmakeraw only
            // rewrites flag fields of the struct we own.
            unsafe { cfmakeraw(&mut raw) };
            // macOS/BSD `cfmakeraw` does not reset `VMIN`/`VTIME` (unlike
            // glibc); set them explicitly so `read(2)` blocks until 1 byte is
            // available instead of returning 0 (which `read_byte` treats as EOF).
            if let Some(slot) = raw.c_cc.get_mut(VMIN) {
                *slot = 1;
            }
            if let Some(slot) = raw.c_cc.get_mut(VTIME) {
                *slot = 0;
            }
            if let Err(err) = tcsetattr_retry(&raw) {
                tracing::debug!("picker: tcsetattr(raw) failed: {err}");
                return None;
            }
            // POSIX `tcsetattr` reports success if *any* requested attribute
            // took effect; re-read to verify canonical mode and echo were
            // actually cleared.
            let mut actual = saved;
            if let Err(err) = tcgetattr_retry(&mut actual) {
                tracing::debug!("picker: tcgetattr verify failed: {err}");
                if let Err(restore_err) = tcsetattr_retry(&saved) {
                    tracing::debug!("picker: rollback tcsetattr failed: {restore_err}");
                }
                return None;
            }
            if (actual.c_lflag & (ICANON | ECHO)) != 0 {
                tracing::debug!(
                    "picker: terminal refused raw mode (c_lflag=0x{:x})",
                    actual.c_lflag
                );
                if let Err(restore_err) = tcsetattr_retry(&saved) {
                    tracing::debug!("picker: rollback tcsetattr failed: {restore_err}");
                }
                return None;
            }
            *state = Some(ActiveRawMode { depth: 1, saved });
            Some(Self(()))
        }
    }

    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let () = self.0;
            let mut state = lock_raw_mode();
            let Some(active) = state.as_mut() else {
                return;
            };
            if active.depth > 1 {
                active.depth -= 1;
                return;
            }
            if let Some(active) = state.take()
                && let Err(err) = tcsetattr_retry(&active.saved)
            {
                crate::meprintln!("[!] picker: failed to restore terminal settings: {err}");
            }
        }
    }

    /// Read exactly one byte directly from `STDIN_FILENO`, retrying on `EINTR`
    /// (e.g. `SIGWINCH` while waiting for input). `None` means EOF or a
    /// non-interrupt read error — the picker treats both as "cancel" rather
    /// than looping.
    ///
    /// Uses `read(2)` directly rather than `std::io::stdin().read(...)`
    /// because `Stdin` wraps an internal 8 KiB `BufReader`: a single buffered
    /// read would drain multi-byte escape sequences (such as `\x1b[A` for an
    /// arrow key) out of the kernel fd into userspace, causing a subsequent
    /// `byte_ready()` (`poll(2)`) to time out and misread arrow keys as Esc.
    pub(crate) fn read_byte() -> Option<u8> {
        let mut byte: u8 = 0;
        loop {
            // SAFETY: `STDIN_FILENO` is fd 0; `&raw mut byte` points to 1
            // writable byte in this stack frame and `count == 1`.
            let rc = unsafe { read(STDIN_FILENO, (&raw mut byte).cast(), 1) };
            match rc {
                1 => return Some(byte),
                0 => return None,
                n if n < 0 => {
                    let err = Error::last_os_error();
                    if err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    tracing::debug!("picker: stdin read failed: {err}");
                    return None;
                }
                other => {
                    tracing::debug!("picker: unexpected stdin read return value: {other}");
                    return None;
                }
            }
        }
    }

    #[derive(Clone, Copy)]
    pub(super) enum PollDeadline {
        Infinite,
        Until(Instant),
        /// Preserves finite semantics if `Instant::checked_add` ever overflows.
        RawFinite(c_int),
    }

    /// Compute the `poll(2)` timeout argument in milliseconds for `deadline`
    /// relative to `now`. Rounds sub-millisecond remainders up to 1 ms so a
    /// short timeout (e.g. 1 ms) or an `EINTR` retry near expiry does not
    /// truncate to a premature non-blocking `poll(..., 0)`.
    pub(super) fn compute_poll_timeout_ms(deadline: PollDeadline, now: Instant) -> c_int {
        match deadline {
            // POSIX specifies -1 for an infinite timeout; other negative values
            // can return EINVAL on BSD/macOS.
            PollDeadline::Infinite => -1,
            PollDeadline::RawFinite(ms) => ms,
            PollDeadline::Until(dl) => {
                if now >= dl {
                    return 0;
                }
                let rem = dl.saturating_duration_since(now);
                let ceil_ms = rem.as_nanos().saturating_add(999_999) / 1_000_000;
                c_int::try_from(ceil_ms).unwrap_or(c_int::MAX)
            }
        }
    }

    /// True when a byte is readable from stdin within `timeout_ms`, retrying
    /// on `EINTR` so a terminal resize does not split an arrow-key escape
    /// burst into a lone `Esc` cancel. Negative values wait indefinitely.
    pub(crate) fn byte_ready(timeout_ms: c_int) -> bool {
        let deadline = if timeout_ms < 0 {
            PollDeadline::Infinite
        } else {
            let ms = u64::try_from(timeout_ms).unwrap_or(0);
            match Instant::now().checked_add(Duration::from_millis(ms)) {
                Some(dl) => PollDeadline::Until(dl),
                None => PollDeadline::RawFinite(timeout_ms),
            }
        };
        loop {
            let remaining_ms = compute_poll_timeout_ms(deadline, Instant::now());
            let mut pfd = pollfd {
                fd: STDIN_FILENO,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid struct owned by this frame; poll only
            // reads the fd/events fields and writes revents.
            let rc = unsafe { poll(&mut pfd, 1, remaining_ms) };
            if rc < 0 {
                let err = Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    if let PollDeadline::Until(dl) = deadline
                        && Instant::now() >= dl
                    {
                        return false;
                    }
                    continue;
                }
                tracing::debug!("picker: poll on stdin failed: {err}");
                return false;
            }
            if (pfd.revents & (POLLERR | POLLNVAL)) != 0 {
                tracing::debug!("picker: poll on stdin reported revents=0x{:x}", pfd.revents);
                return false;
            }
            return rc > 0 && (pfd.revents & POLLIN) != 0;
        }
    }
}

#[cfg(unix)]
pub(crate) use unix_impl::{RawModeGuard, byte_ready, is_stdio_tty, read_byte};

#[cfg(not(unix))]
mod stub_impl {
    /// Non-Unix fallback: no raw mode, the picker reports itself
    /// unavailable and the shell keeps its text prompts. The release
    /// builds target Linux/macOS, both Unix, so this only matters for a
    /// hypothetical Windows port.
    pub(crate) struct RawModeGuard(());

    impl RawModeGuard {
        pub(crate) fn enter() -> Option<Self> {
            None
        }
    }

    pub(crate) fn is_stdio_tty() -> bool {
        false
    }

    pub(crate) fn read_byte() -> Option<u8> {
        None
    }

    pub(crate) fn byte_ready(timeout_ms: i32) -> bool {
        tracing::trace!("termios::byte_ready unavailable on non-unix (timeout_ms={timeout_ms})");
        false
    }
}

#[cfg(not(unix))]
pub(crate) use stub_impl::{RawModeGuard, byte_ready, is_stdio_tty, read_byte};

#[cfg(all(test, unix))]
mod tests {
    use super::unix_impl::{PollDeadline, compute_poll_timeout_ms, is_tty};
    use std::time::{Duration, Instant};

    #[test]
    fn poll_timeout_handles_infinite_zero_and_sub_ms_rounding() {
        let now = Instant::now();
        let past =
            compute_poll_timeout_ms(PollDeadline::Until(now), now + Duration::from_millis(5));
        let sub_1us =
            compute_poll_timeout_ms(PollDeadline::Until(now + Duration::from_micros(1)), now);
        let sub_999us =
            compute_poll_timeout_ms(PollDeadline::Until(now + Duration::from_micros(999)), now);
        let exact_1ms =
            compute_poll_timeout_ms(PollDeadline::Until(now + Duration::from_millis(1)), now);
        let over_1ms =
            compute_poll_timeout_ms(PollDeadline::Until(now + Duration::from_micros(1_001)), now);
        let exact_30ms =
            compute_poll_timeout_ms(PollDeadline::Until(now + Duration::from_millis(30)), now);

        let raw_finite = compute_poll_timeout_ms(PollDeadline::RawFinite(42), now);

        assert_eq!(compute_poll_timeout_ms(PollDeadline::Infinite, now), -1); // audit-allow: test
        assert_eq!(raw_finite, 42); // audit-allow: test
        assert_eq!(compute_poll_timeout_ms(PollDeadline::Until(now), now), 0); // audit-allow: test
        assert_eq!(past, 0); // audit-allow: test
        // Sub-millisecond remainder rounds up to 1 ms instead of truncating to 0.
        assert_eq!(sub_1us, 1); // audit-allow: test
        assert_eq!(sub_999us, 1); // audit-allow: test
        assert_eq!(exact_1ms, 1); // audit-allow: test
        assert_eq!(over_1ms, 2); // audit-allow: test
        assert_eq!(exact_30ms, 30); // audit-allow: test
    }

    #[test]
    fn invalid_fd_is_not_tty() {
        assert!(!is_tty(-1)); // audit-allow: test
    }
}
