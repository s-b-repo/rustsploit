/// Platform `O_NOFOLLOW` open flag exposed through `src/native/` so the rest
/// of the crate does not scatter raw `libc::` constants across safe modules.
#[cfg(unix)]
pub(crate) const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Platform `ELOOP` errno (returned by `open(..., O_NOFOLLOW)` on a symlink).
#[cfg(unix)]
pub(crate) const ELOOP: i32 = libc::ELOOP;

#[cfg(unix)]
mod unix_stdout {
    use libc::{
        F_DUPFD_CLOEXEC, F_SETFD, O_CLOEXEC, O_WRONLY, STDOUT_FILENO, close, dup2, fcntl, open,
    };
    use std::ffi::c_int;
    use std::io::{Error, ErrorKind, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::sync::{Mutex, MutexGuard};

    /// Minimum fd number for duplicated internal/protocol handles so they
    /// never land on `0` (stdin), `1` (stdout), or `2` (stderr) even if one
    /// of the standard descriptors was closed before isolation.
    const MIN_INTERNAL_FD: c_int = 3;

    /// Serializes isolate/restore and owns the dup'd original stdout fd while
    /// isolated (`None` means stdout is not currently isolated). Binding the
    /// fd directly inside the mutex makes it impossible to touch the saved fd
    /// without holding the lock.
    static SAVED_STDOUT_FD: Mutex<Option<c_int>> = Mutex::new(None);

    fn lock_saved_stdout() -> MutexGuard<'static, Option<c_int>> {
        match SAVED_STDOUT_FD.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Minimal RAII owner for a raw fd before transfer to `File` or
    /// `SAVED_STDOUT_FD`. Ensures every error path closes temporary fds
    /// without needing `std::mem::forget` or fallible ownership transfer.
    pub(super) struct OwnedRawFd(c_int);

    impl OwnedRawFd {
        fn new(fd: c_int) -> Self {
            Self(fd)
        }

        pub(super) fn raw(&self) -> c_int {
            self.0
        }

        fn release(mut self) -> c_int {
            let fd = self.0;
            self.0 = -1;
            fd
        }

        fn into_tokio_file(self) -> tokio::fs::File {
            let fd = self.release();
            // SAFETY: `fd` was freshly created by `dup_cloexec`, exclusively
            // owned by this guard, and disarmed via `release()` so Drop will
            // not close it. `std::fs::File` becomes the sole owner.
            let std_file = unsafe { std::fs::File::from_raw_fd(fd) };
            tokio::fs::File::from_std(std_file)
        }
    }

    impl Drop for OwnedRawFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                let fd = self.0;
                self.0 = -1;
                // SAFETY: `fd` is exclusively owned by this guard and has not
                // been transferred out via `release()`.
                let rc = unsafe { close(fd) };
                if rc < 0 {
                    tracing::debug!(
                        "io: close({fd}) failed during cleanup: {}",
                        Error::last_os_error()
                    );
                }
            }
        }
    }

    /// Duplicate `fd` with `FD_CLOEXEC` set atomically at an fd >= 3 so
    /// saved/protocol stdout handles are never leaked into spawned child
    /// processes and never collide with stdin/stdout/stderr.
    pub(super) fn dup_cloexec(fd: c_int) -> std::io::Result<OwnedRawFd> {
        loop {
            // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` takes only integer arguments
            // and returns either a fresh open fd >= MIN_INTERNAL_FD with
            // FD_CLOEXEC set, or -1.
            let new_fd = unsafe { fcntl(fd, F_DUPFD_CLOEXEC, MIN_INTERNAL_FD) };
            if new_fd >= 0 {
                return Ok(OwnedRawFd::new(new_fd));
            }
            let err = Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    /// Open `/dev/null` write-only with `O_CLOEXEC`, retrying on `EINTR`.
    fn open_dev_null_cloexec() -> std::io::Result<OwnedRawFd> {
        loop {
            // SAFETY: `c"/dev/null"` is a statically allocated NUL-terminated
            // C string whose pointer is valid for the duration of the syscall.
            let fd = unsafe { open(c"/dev/null".as_ptr(), O_WRONLY | O_CLOEXEC) };
            if fd >= 0 {
                return Ok(OwnedRawFd::new(fd));
            }
            let err = Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    /// `dup2(src, dst)` with `EINTR` retry.
    fn dup2_retry(src: c_int, dst: c_int) -> std::io::Result<()> {
        loop {
            // SAFETY: callers pass valid open `src` and target fd `dst`;
            // `dup2` either succeeds or returns -1 with errno set.
            let ret = unsafe { dup2(src, dst) };
            if ret >= 0 {
                return Ok(());
            }
            let err = Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
    }

    /// Undo [`isolate_protocol_stdout`]: point fd 1 back at the original
    /// stdout. Idempotent — calling it when stdout is not isolated (or after
    /// a previous restore) is a no-op success.
    pub(crate) fn restore_protocol_stdout() -> anyhow::Result<()> {
        let mut saved_slot = lock_saved_stdout();
        let Some(saved_fd) = *saved_slot else {
            return Ok(());
        };
        // Flush any buffered output produced while fd 1 pointed at `/dev/null`
        // so stale bytes are not emitted onto the real stdout after restore.
        if let Err(e) = std::io::stdout().flush() {
            tracing::debug!("io: stdout flush before restore failed: {e}");
        }
        dup2_retry(saved_fd, STDOUT_FILENO)
            .map_err(|e| anyhow::anyhow!("dup2(saved_stdout, 1) failed: {e}"))?;
        *saved_slot = None;
        if saved_fd != STDOUT_FILENO {
            // Drop via OwnedRawFd so `close` runs and surfaces errors at debug level.
            drop(OwnedRawFd::new(saved_fd));
        }
        drop(saved_slot);
        Ok(())
    }

    /// Save the original stdout (fd 1) into a new `FD_CLOEXEC` fd, then
    /// redirect fd 1 to `/dev/null`. The returned tokio file is the caller's
    /// dedicated handle to the original stdout — used by the MCP server to
    /// emit JSON-RPC responses on a channel that `println!` can no longer
    /// corrupt.
    ///
    /// Idempotent: a second call while already isolated dup's the stored
    /// saved fd and returns another handle to the original stdout, instead of
    /// re-dup'ing `/dev/null` and losing the real stdout forever.
    pub(crate) fn isolate_protocol_stdout() -> anyhow::Result<tokio::fs::File> {
        let mut saved_slot = lock_saved_stdout();

        if let Some(already_saved) = *saved_slot {
            // Already isolated: hand out another CLOEXEC dup of the stored
            // original stdout. Never dup(1) here — fd 1 is /dev/null.
            let dup_fd = dup_cloexec(already_saved)
                .map_err(|e| anyhow::anyhow!("dup(saved stdout) failed: {e}"))?;
            drop(saved_slot);
            return Ok(dup_fd.into_tokio_file());
        }

        // Flush any buffered stdout bytes before redirecting fd 1 to /dev/null
        // so pre-isolation output is not silently dropped on a later flush.
        if let Err(e) = std::io::stdout().flush() {
            tracing::debug!("io: stdout flush before isolate failed: {e}");
        }

        let protocol_fd =
            dup_cloexec(STDOUT_FILENO).map_err(|e| anyhow::anyhow!("dup(1) failed: {e}"))?;
        let stored_fd = dup_cloexec(protocol_fd.raw())
            .map_err(|e| anyhow::anyhow!("dup(saved stdout) failed: {e}"))?;
        let null_fd =
            open_dev_null_cloexec().map_err(|e| anyhow::anyhow!("open(/dev/null) failed: {e}"))?;

        // Redirect fd 1 to `/dev/null` BEFORE mutating `SAVED_STDOUT_FD`: if
        // redirection fails, `protocol_fd`, `stored_fd`, and `null_fd` are all
        // closed cleanly on drop and the module stays in the un-isolated state.
        // Everything after this point is infallible.
        if null_fd.raw() == STDOUT_FILENO {
            // Edge case: another thread closed fd 1 between `dup_cloexec(1)`
            // and `open("/dev/null")`, so `open` landed directly on fd 1 with
            // `O_CLOEXEC`. Clear `FD_CLOEXEC` on fd 1 and disarm `null_fd` so
            // dropping it does not close stdout.
            // SAFETY: `STDOUT_FILENO` is open (`null_fd`), `F_SETFD` takes a c_int.
            let rc = unsafe { fcntl(STDOUT_FILENO, F_SETFD, 0) };
            if rc < 0 {
                let err = Error::last_os_error();
                anyhow::bail!("fcntl(1, F_SETFD, 0) failed: {err}");
            }
            let disarmed = null_fd.release();
            tracing::trace!("io: /dev/null opened directly on fd {disarmed}");
        } else {
            dup2_retry(null_fd.raw(), STDOUT_FILENO)
                .map_err(|e| anyhow::anyhow!("dup2(/dev/null, 1) failed: {e}"))?;
            drop(null_fd);
        }

        *saved_slot = Some(stored_fd.release());
        drop(saved_slot);

        Ok(protocol_fd.into_tokio_file())
    }

    /// Duplicate a connected tokio `TcpStream`'s underlying fd with
    /// `FD_CLOEXEC` set into an independent, non-blocking tokio `TcpStream`.
    pub(crate) fn dup_tcp_stream_cloexec(
        source: &tokio::net::TcpStream,
    ) -> std::io::Result<tokio::net::TcpStream> {
        let owned = dup_cloexec(source.as_raw_fd())?; // audit-allow: FFI fd duplication in src/native/io.rs
        let raw = owned.release();
        // SAFETY: `raw` is a fresh, exclusively-owned TCP socket fd returned
        // by `dup_cloexec` and disarmed via `release()`.
        let std_sock = unsafe { std::net::TcpStream::from_raw_fd(raw) };
        std_sock.set_nonblocking(true)?;
        tokio::net::TcpStream::from_std(std_sock).map_err(std::io::Error::other)
    }
}

#[cfg(unix)]
pub(crate) use unix_stdout::{
    dup_tcp_stream_cloexec, isolate_protocol_stdout, restore_protocol_stdout,
};

#[cfg(not(unix))]
pub(crate) fn restore_protocol_stdout() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn isolate_protocol_stdout() -> anyhow::Result<tokio::fs::File> {
    anyhow::bail!("protocol stdout fd isolation requires a Unix platform")
}

#[cfg(not(unix))]
pub(crate) fn dup_tcp_stream_cloexec(
    _source: &tokio::net::TcpStream,
) -> std::io::Result<tokio::net::TcpStream> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "socket fd duplication requires a Unix platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::restore_protocol_stdout;
    use super::unix_stdout::dup_cloexec;
    use libc::{EBADF, F_GETFD, FD_CLOEXEC, STDOUT_FILENO, fcntl};

    #[test]
    fn restore_when_not_isolated_is_idempotent_noop() {
        assert!(restore_protocol_stdout().is_ok()); // audit-allow: test
    }

    #[test]
    fn dup_cloexec_rejects_bad_fd_and_sets_errno() {
        let res = dup_cloexec(-1);
        assert!(res.is_err()); // audit-allow: test
        assert_eq!(res.err().and_then(|e| e.raw_os_error()), Some(EBADF)); // audit-allow: test
    }

    #[test]
    fn dup_cloexec_sets_fd_cloexec_flag() {
        let dup = dup_cloexec(STDOUT_FILENO);
        assert!(dup.is_ok()); // audit-allow: test
        match dup {
            Ok(owned) => {
                let fd = owned.raw();
                assert!(fd >= 3); // audit-allow: test
                // SAFETY: `fd` is a valid open fd owned by `owned`; F_GETFD is read-only.
                let flags = unsafe { fcntl(fd, F_GETFD) };
                assert!(flags >= 0); // audit-allow: test
                assert_ne!(flags & FD_CLOEXEC, 0); // audit-allow: test
            }
            Err(e) => {
                tracing::debug!("unexpected dup_cloexec error: {e}");
            }
        }
    }
}
