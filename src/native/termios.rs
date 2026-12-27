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
    use std::io::Read;

    /// True when `fd` is a terminal. `fd` is 0 (stdin) or 1 (stdout) here.
    pub fn is_tty(fd: libc::c_int) -> bool {
        // SAFETY: `isatty` is a pure query on a small integer fd; no
        // pointers are involved and it cannot invalidate any Rust state.
        unsafe { libc::isatty(fd) == 1 }
    }

    /// True when both stdin and stdout are terminals (safe wrapper keeping
    /// `libc::STDIN_FILENO`/`STDOUT_FILENO` inside `src/native/`).
    pub fn is_stdio_tty() -> bool {
        is_tty(libc::STDIN_FILENO) && is_tty(libc::STDOUT_FILENO)
    }

    /// RAII guard: restores the termios settings captured when raw mode
    /// was entered. Dropping (including during unwinding) puts the
    /// terminal back into cooked mode so the shell prompt works again.
    pub struct RawModeGuard {
        saved: libc::termios,
    }

    impl RawModeGuard {
        /// Put stdin into raw mode (no echo, no canonical line editing,
        /// no signal generation from control bytes). Returns `None` —
        /// after surfacing the errno at debug level — when stdin is not
        /// a terminal or termios refuses, so callers fall back to plain
        /// text interaction instead of blocking on a cooked tty.
        pub fn enter() -> Option<Self> {
            let mut saved: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: `saved` is a valid, zero-initialised termios owned
            // by this stack frame; tcgetattr fills it in place.
            let rc = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut saved) };
            if rc != 0 {
                tracing::debug!(
                    "picker: tcgetattr failed (stdin not a tty?): {}",
                    std::io::Error::last_os_error()
                );
                return None;
            }
            let mut raw = saved;
            // SAFETY: `raw` is a copy of the live termios; cfmakeraw only
            // rewrites flag fields of the struct we own.
            unsafe { libc::cfmakeraw(&mut raw) };
            // SAFETY: `raw` outlives the call; TCSANOW applies it now.
            let rc = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) };
            if rc != 0 {
                tracing::debug!(
                    "picker: tcsetattr(raw) failed: {}",
                    std::io::Error::last_os_error()
                );
                return None;
            }
            Some(Self { saved })
        }
    }

    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            // SAFETY: `self.saved` was captured from this fd at enter()
            // time and is still owned by the guard; restoring it is the
            // exact inverse of enter().
            let rc = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.saved) };
            if rc != 0 {
                eprintln!(
                    "[!] picker: failed to restore terminal settings: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }

    /// Read exactly one byte from stdin, retrying on `EINTR` (e.g. `SIGWINCH`
    /// while waiting for input). `None` means EOF or a non-interrupt read
    /// error — the picker treats both as "cancel" rather than looping.
    pub fn read_byte() -> Option<u8> {
        let mut buf = [0u8; 1];
        loop {
            match std::io::stdin().read(&mut buf) {
                Ok(1) => return buf.first().copied(),
                Ok(_) => return None,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    tracing::debug!("picker: stdin read failed: {e}");
                    return None;
                }
            }
        }
    }

    /// True when a byte is readable from stdin within `timeout_ms`, retrying
    /// on `EINTR` so a terminal resize does not split an arrow-key escape
    /// burst into a lone `Esc` cancel.
    pub fn byte_ready(timeout_ms: libc::c_int) -> bool {
        let deadline = (timeout_ms >= 0)
            .then(|| std::time::Instant::now() + std::time::Duration::from_millis(u64::try_from(timeout_ms).unwrap_or(0)));
        loop {
            let remaining_ms = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(std::time::Instant::now());
                    libc::c_int::try_from(rem.as_millis()).unwrap_or(libc::c_int::MAX)
                }
                None => timeout_ms,
            };
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid struct owned by this frame; poll only
            // reads the fd/events fields and writes revents.
            let rc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
            if rc < 0 && crate::native::io::errno() == libc::EINTR {
                if let Some(dl) = deadline
                    && std::time::Instant::now() >= dl
                {
                    return false;
                }
                continue;
            }
            return rc > 0 && (pfd.revents & libc::POLLIN) != 0;
        }
    }
}

#[cfg(unix)]
pub use unix_impl::{RawModeGuard, byte_ready, is_stdio_tty, is_tty, read_byte};

#[cfg(not(unix))]
mod stub_impl {
    /// Non-Unix fallback: no raw mode, the picker reports itself
    /// unavailable and the shell keeps its text prompts. The release
    /// builds target Linux/macOS, both Unix, so this only matters for a
    /// hypothetical Windows port.
    pub struct RawModeGuard;

    impl RawModeGuard {
        pub fn enter() -> Option<Self> {
            None
        }
    }

    pub fn is_tty(_fd: i32) -> bool {
        false
    }

    pub fn is_stdio_tty() -> bool {
        false
    }

    pub fn read_byte() -> Option<u8> {
        None
    }

    pub fn byte_ready(_timeout_ms: i32) -> bool {
        false
    }
}

#[cfg(not(unix))]
pub use stub_impl::{RawModeGuard, byte_ready, is_stdio_tty, is_tty, read_byte};
