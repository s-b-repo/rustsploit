use std::os::fd::FromRawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};

/// Platform `O_NOFOLLOW` open flag exposed through `src/native/` so the rest
/// of the crate does not scatter raw `libc::` constants across safe modules.
#[cfg(unix)]
pub const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// Platform `ELOOP` errno (returned by `open(..., O_NOFOLLOW)` on a symlink).
#[cfg(unix)]
pub const ELOOP: i32 = libc::ELOOP;

/// Read the libc errno value for the current thread, in a portable way.
pub fn errno() -> i32 {
    // SAFETY: `__errno_location` / `__error` return a valid pointer to a
    // thread-local int that remains valid for the duration of the thread; a
    // single `*ptr` read of a primitive `c_int` cannot violate any invariant.
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    unsafe {
        *libc::__error()
    }

    #[cfg(target_os = "linux")]
    // SAFETY: see comment above; `__errno_location` mirrors the BSD `__error`.
    unsafe {
        *libc::__errno_location()
    }

    // Fallback for other platforms: ask std (which reads the platform
    // errno on first use) instead of always reporting 0.
    #[cfg(not(any(target_os = "freebsd", target_os = "macos", target_os = "linux")))]
    {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }
}

/// Serializes isolate/restore so the fd-1 surgery and the saved-fd state
/// below stay consistent; also makes both operations idempotent.
static ISOLATION_LOCK: Mutex<()> = Mutex::new(());

/// The dup of the original stdout held for [`restore_protocol_stdout`];
/// `-1` means stdout is not currently isolated.
static SAVED_STDOUT_FD: AtomicI32 = AtomicI32::new(-1);

fn lock_isolation() -> std::sync::MutexGuard<'static, ()> {
    match ISOLATION_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Restore logic with the isolation lock already held. Idempotent: a no-op
/// when stdout is not isolated.
fn restore_locked() -> anyhow::Result<()> {
    let saved_fd = SAVED_STDOUT_FD.load(Ordering::SeqCst);
    if saved_fd < 0 {
        return Ok(()); // not isolated — idempotent no-op
    }
    // SAFETY: `saved_fd` is a valid open fd we own (see SAVED_STDOUT_FD);
    // `dup2` either installs it as fd 1 or returns -1 with errno set.
    let ret = unsafe { libc::dup2(saved_fd, 1) };
    if ret < 0 {
        // Capture errno BEFORE any cleanup syscall can overwrite it.
        let captured = errno();
        return Err(anyhow::anyhow!(
            "dup2(saved_stdout, 1) failed: errno {captured}"
        ));
    }
    SAVED_STDOUT_FD.store(-1, Ordering::SeqCst);
    // SAFETY: `saved_fd` is the fd we dup'd for exactly this restore; fd 1
    // now references the same open file description, so closing our copy
    // does not close stdout.
    unsafe {
        libc::close(saved_fd);
    }
    Ok(())
}

/// Undo [`isolate_protocol_stdout`]: point fd 1 back at the original stdout.
/// Idempotent — calling it when stdout is not isolated (or after a previous
/// restore) is a no-op success.
pub fn restore_protocol_stdout() -> anyhow::Result<()> {
    let isolation_guard = lock_isolation();
    let result = restore_locked();
    drop(isolation_guard);
    result
}

/// Save the original stdout (fd 1) into a new fd, then redirect fd 1 to
/// `/dev/null`. The returned tokio file is the *only* remaining handle to the
/// original stdout — used by the MCP server to emit JSON-RPC responses on a
/// channel that user-mode `println!` calls can no longer corrupt.
///
/// Idempotent: a second call while already isolated dup's the stored saved
/// fd and returns another handle to the original stdout, instead of
/// re-dup'ing `/dev/null` and losing the real stdout forever.
pub fn isolate_protocol_stdout() -> anyhow::Result<tokio::fs::File> {
    let isolation_guard = lock_isolation();

    let already_saved = SAVED_STDOUT_FD.load(Ordering::SeqCst);
    if already_saved >= 0 {
        // Already isolated: hand out another dup of the stored original
        // stdout. Never dup(1) here — fd 1 is /dev/null at this point.
        // SAFETY: `already_saved` is a valid open fd owned by this module.
        let dup_fd = unsafe { libc::dup(already_saved) };
        if dup_fd < 0 {
            let captured = errno();
            anyhow::bail!("dup(saved stdout) failed: errno {captured}");
        }
        // SAFETY: `dup_fd` is owned by us; transferring it into a `File`
        // makes that file the sole owner so Drop closes it exactly once.
        let std_file = unsafe { std::fs::File::from_raw_fd(dup_fd) };
        drop(isolation_guard);
        return Ok(tokio::fs::File::from_std(std_file));
    }

    // SAFETY: `dup(1)` is a no-arg syscall that returns either a fresh valid
    // fd or -1. We immediately check the return value before doing anything
    // that depends on its validity.
    let saved_fd = unsafe { libc::dup(1) };
    if saved_fd < 0 {
        let captured = errno();
        anyhow::bail!("dup(1) failed: errno {captured}");
    }

    // Keep our own copy for restore, independent of the handle handed out.
    // SAFETY: `saved_fd` is a valid open fd at this point.
    let stored_fd = unsafe { libc::dup(saved_fd) };
    if stored_fd < 0 {
        let captured = errno();
        // SAFETY: `saved_fd` is a valid open fd we just received from `dup`.
        unsafe {
            libc::close(saved_fd);
        }
        anyhow::bail!("dup(saved stdout) failed: errno {captured}");
    }
    SAVED_STDOUT_FD.store(stored_fd, Ordering::SeqCst);

    let null_path = b"/dev/null\0";
    // SAFETY: `null_path` is a NUL-terminated, statically-allocated byte
    // string with a pointer valid for the duration of the call; `O_WRONLY` is
    // a libc-defined constant. `open` returns -1 on failure, checked below.
    let null_fd = unsafe { libc::open(null_path.as_ptr() as *const libc::c_char, libc::O_WRONLY) };
    if null_fd < 0 {
        // Capture errno BEFORE cleanup syscalls can overwrite it.
        let captured = errno();
        // Undo the state recorded above (fd 1 still points at the original
        // stdout, so restoring stored -> 1 is a harmless no-op dup2).
        match restore_locked() {
            Ok(()) => {
                // SAFETY: `saved_fd` was never handed out on this path.
                unsafe {
                    libc::close(saved_fd);
                }
                anyhow::bail!("open(/dev/null) failed: errno {captured}");
            }
            Err(restore_err) => {
                // SAFETY: `saved_fd` was never handed out on this path.
                unsafe {
                    libc::close(saved_fd);
                }
                anyhow::bail!(
                    "open(/dev/null) failed: errno {captured}; cleanup restore also failed: {restore_err}"
                );
            }
        }
    }

    // SAFETY: `null_fd` and `1` are both valid open fds (1 is stdout; the
    // dup above proved it is open and non-error). `dup2` either succeeds and
    // installs `null_fd` as fd 1, or returns -1.
    let dup2_ret = unsafe { libc::dup2(null_fd, 1) };
    if dup2_ret < 0 {
        // Capture errno BEFORE any cleanup closes below overwrite it.
        let captured = errno();
        // SAFETY: `null_fd` is a valid open fd at this point.
        unsafe {
            libc::close(null_fd);
        }
        match restore_locked() {
            Ok(()) => {
                // SAFETY: `saved_fd` was never handed out on this path.
                unsafe {
                    libc::close(saved_fd);
                }
                anyhow::bail!("dup2(null, 1) failed: errno {captured}");
            }
            Err(restore_err) => {
                // SAFETY: `saved_fd` was never handed out on this path.
                unsafe {
                    libc::close(saved_fd);
                }
                anyhow::bail!(
                    "dup2(null, 1) failed: errno {captured}; cleanup restore also failed: {restore_err}"
                );
            }
        }
    }
    // SAFETY: `null_fd` is a valid open fd; closing the source after a
    // successful `dup2` is the standard idiom — fd 1 keeps the kernel-side
    // open file description alive.
    unsafe {
        libc::close(null_fd);
    }

    // SAFETY: `saved_fd` is owned by us (returned by `dup`, never close()d
    // here, never given to anyone else); transferring it into a `File` makes
    // that file the sole owner so the eventual Drop closes it exactly once.
    // The module's own copy (`stored_fd`) stays in SAVED_STDOUT_FD for
    // restore / idempotent re-isolation.
    let std_file = unsafe { std::fs::File::from_raw_fd(saved_fd) };
    Ok(tokio::fs::File::from_std(std_file))
}
