// src/utils/privilege.rs
//
// Helper for modules that need elevated privileges (raw sockets, ICMP, etc.).
// Rather than letting the underlying socket bind fail with a cryptic
// "permission denied", modules call `require_root("context")` at the top of
// `run()` and get back a clean `anyhow::Error` if the current euid isn't 0.

use anyhow::{Result, bail};

/// Current effective UID on Unix.
#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, never fails, and returns a
    // primitive `uid_t`. It has no preconditions and no unsafe state.
    unsafe { libc::geteuid() } // audit-allow: geteuid has no safe std wrapper
}

/// Returns `true` if the current effective UID is root (0).
///
/// Safe wrapper around `libc::geteuid()` so callers don't need their own
/// `unsafe` block just to print a "you need sudo" warning.
pub(crate) fn is_root() -> bool {
    #[cfg(unix)]
    {
        current_euid() == 0
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Returns `Ok(())` if the current effective UID is root (0), otherwise a
/// friendly error mentioning the context (e.g. "icmp raw socket") so the
/// caller knows why root was required.
pub(crate) fn require_root(context: &str) -> Result<()> {
    #[cfg(unix)]
    {
        let euid = current_euid();
        if euid == 0 {
            Ok(())
        } else {
            bail!(
                "{} requires root privileges (current euid={}). Re-run with sudo.",
                context,
                euid
            );
        }
    }
    #[cfg(not(unix))]
    {
        bail!(
            "{} requires elevated privileges (unsupported on this platform).",
            context
        );
    }
}

/// Set file permissions (mode bits) for security-sensitive files.
/// Thin wrapper over `std::fs::set_permissions` that uses the unix mode bits
/// directly. Callers MUST handle the returned `Result` — a silent chmod
/// failure leaves the file world-readable.
pub(crate) fn set_secure_permissions<P: AsRef<std::path::Path>>(
    path: P,
    mode: u32,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        tracing::trace!(
            path = %path.as_ref().display(),
            mode,
            "set_secure_permissions: unix mode bits unsupported on this platform"
        );
        Ok(())
    }
}

/// Async variant of `set_secure_permissions` for tokio contexts.
pub(crate) async fn set_secure_permissions_async<P: AsRef<std::path::Path>>(
    path: P,
    mode: u32,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).await
    }
    #[cfg(not(unix))]
    {
        tracing::trace!(
            path = %path.as_ref().display(),
            mode,
            "set_secure_permissions_async: unix mode bits unsupported on this platform"
        );
        Ok(())
    }
}
