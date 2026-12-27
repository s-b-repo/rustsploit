use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use once_cell::sync::Lazy;

/// Global spool state for console logging.
pub struct SpoolState {
    // (file handle, display name, owning tenant, resolved path).
    //
    // The owner is tracked explicitly so cross-tenant ownership checks are
    // exact equality, not a brittle filename-prefix match (`foo` must not be
    // able to stop `foo_bar`'s spool).
    //
    // The resolved path is tracked so a restart onto the SAME file is
    // distinguishable from switching to a different transcript: writing a
    // "# Spool ended" trailer into the old handle and then truncating the same
    // path with the new one would just destroy the trailer (and leave a sparse
    // hole where the old handle's offset still points).
    file: RwLock<Option<(File, String, Option<String>, PathBuf)>>,
}

impl SpoolState {
    fn new() -> Self {
        Self {
            file: RwLock::new(None),
        }
    }

    /// Start spooling to a file. `owner` is the tenant that owns this spool
    /// (`None` in single-user shell mode); used for exact-match ownership checks.
    /// Path is validated against traversal, absolute paths, and symlinks.
    pub fn start(&self, path: &str, owner: Option<&str>) -> Result<()> {
        // Reject path traversal
        if path.contains("..") || path.contains('\0') {
            return Err(anyhow!(
                "Path traversal not allowed in spool path {:?}",
                path
            ));
        }
        // Reject absolute paths — spool files must be relative to CWD
        let p = Path::new(path);
        if p.is_absolute() {
            return Err(anyhow!(
                "Absolute paths not allowed for spool files. Use a relative path. Got: {:?}",
                path
            ));
        }
        // Reject paths with directory components to prevent writing outside CWD
        if let Some(parent) = p.parent()
            && parent != Path::new("")
        {
            // Ensure parent directory exists
            let resolved = resolve_spool_path(path)?;
            return self.start_at_path(&resolved, path, owner);
        }
        // Simple filename — write in CWD
        self.start_at_path(&PathBuf::from(path), path, owner)
    }

    /// Start spooling on behalf of a tenant, returning `Ok(false)` when another
    /// session already owns the active spool (atomic check under the write lock).
    pub fn start_if_unowned_or_same(&self, path: &str, owner: &str) -> Result<bool> {
        if path.contains("..") || path.contains('\0') {
            return Err(anyhow!(
                "Path traversal not allowed in spool path {:?}",
                path
            ));
        }
        let p = Path::new(path);
        if p.is_absolute() {
            return Err(anyhow!(
                "Absolute paths not allowed for spool files. Use a relative path. Got: {:?}",
                path
            ));
        }
        let resolved = if let Some(parent) = p.parent()
            && parent != Path::new("")
        {
            resolve_spool_path(path)?
        } else {
            PathBuf::from(path)
        };
        self.start_at_path_checked(&resolved, path, Some(owner), true)
    }

    fn start_at_path(
        &self,
        resolved: &Path,
        display_name: &str,
        owner: Option<&str>,
    ) -> Result<()> {
        if self.start_at_path_checked(resolved, display_name, owner, false)? {
            Ok(())
        } else {
            Err(anyhow!("Another session is currently spooling"))
        }
    }

    fn start_at_path_checked(
        &self,
        resolved: &Path,
        display_name: &str,
        owner: Option<&str>,
        refuse_other_owner: bool,
    ) -> Result<bool> {
        // Recover from a poisoned lock instead of failing: the guarded value is
        // an `Option<(File, …)>` with no invariant a prior panic could have
        // broken, and refusing to start means silently NOT spooling a
        // transcript the operator asked for (bug 2.57).
        let mut guard = self
            .file
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Enforce ownership atomically under the write lock BEFORE opening or
        // truncating the target path, so two racing tenants cannot overwrite
        // each other's active spool or truncate a file on a rejected request.
        if refuse_other_owner
            && let Some((_, _, ref existing_owner, _)) = *guard
            && existing_owner.as_deref() != owner
        {
            return Ok(false);
        }

        use std::fs::OpenOptions;
        #[cfg(unix)]
        let open_result = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                // The spool captures the ENTIRE console transcript, which
                // routinely includes harvested credentials ("[+] Valid creds:
                // admin:..."). Without an explicit mode the file is created
                // 0644 (& ~umask) and world-readable. Every other
                // secret-bearing store (loot, cred_store, export, workspace)
                // sets 0600.
                .mode(0o600)
                // O_NOFOLLOW: a symlink planted at the spool path cannot
                // redirect the write; the open fails with ELOOP instead. (No
                // O_EXCL here — unlike a temp file, the spool destination is
                // legitimately re-opened and truncated on a restart.)
                .custom_flags(libc::O_NOFOLLOW)
                .open(resolved)
        };
        #[cfg(not(unix))]
        let open_result = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(resolved);
        // `truncate(true)` above only bites for a brand-new file, so the mode
        // is enforced for the EXISTING-file case too: a spool path that already
        // holds a 0644 transcript from an older build (or a chmod'ed file)
        // stays world-readable without this, leaking every credential line it
        // captured (bug 2.56). Defer emitting any warning until AFTER `guard`
        // is dropped — calling `meprintln!` while holding this write lock
        // self-deadlocks via `mirror_to_sinks -> SPOOL.write_line`.
        #[cfg(unix)]
        let perms_warning = tighten_mode(&open_result, resolved);
        #[cfg(not(unix))]
        let perms_warning: Option<String> = None;
        let mut file = open_result
            .with_context(|| format!("Failed to create spool file at {:?}", resolved))?;
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        if let Err(e) = writeln!(file, "# RustSploit Console Log - Started {}", ts) {
            eprintln!("[!] Spool write error: {}", e);
        }
        if let Err(e) = writeln!(file, "# ==========================================") {
            eprintln!("[!] Spool write error: {}", e);
        }
        if let Err(e) = writeln!(file) {
            eprintln!("[!] Spool write error: {}", e);
        }
        if let Err(e) = file.flush() {
            eprintln!("[!] Flush error: {}", e);
        }
        // Close any previous spool BEFORE splicing in the new one. Dropping the
        // old `File` alone closes the fd without flushing a buffered writer and
        // without the `# Spool ended` trailer, so a second `spool other.log`
        // silently truncated the first transcript — the operator saw a complete
        // log in one file and a partial one in the other with no warning.
        // Fixing it here rather than at the call site covers every path that
        // starts a spool (shell, WS, and any future caller).
        //
        // Everything below talks to the old file DIRECTLY. Going through
        // `crate::meprintln!` here would re-enter `SPOOL.write_line` while this
        // function already holds the spool write lock — a self-deadlock on a
        // std::sync::RwLock, which would hang the whole shell.
        let (superseded_name, same_file) = match guard.take() {
            Some((mut old_file, old_name, _, old_path)) => {
                if old_path == resolved {
                    // Same file: the new handle already TRUNCATED the path, so
                    // any trailer written through the old handle would land at
                    // a stale offset (leaving a sparse hole) or be truncated
                    // away outright. Report the restart instead of pretending
                    // to close a transcript that is being re-opened in place.
                    (Some(old_name), true)
                } else {
                    let end_ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
                    if let Err(e) = writeln!(old_file, "\n# Spool ended {} (superseded)", end_ts) {
                        eprintln!("[!] Spool trailer write to '{}' failed: {}", old_name, e);
                    }
                    if let Err(e) = old_file.flush() {
                        eprintln!("[!] Flushing superseded spool '{}' failed: {}", old_name, e);
                    }
                    (Some(old_name), false)
                }
            }
            None => (None, false),
        };

        *guard = Some((
            file,
            display_name.to_string(),
            owner.map(|s| s.to_string()),
            resolved.to_path_buf(),
        ));
        // Release the guard before notifying, so the notice (and the fresh
        // spool) are not written under the lock we are about to drop.
        drop(guard);
        // A fresh spool is a fresh transcript: the one-shot "further spool
        // errors suppressed" flag must not stay latched from the previous
        // file's failures, or the new transcript's FIRST real write error is
        // silently dropped (bug 2.44).
        crate::output::reset_spool_warned();
        if let Some(warning) = perms_warning {
            crate::meprintln!("{}", warning);
        }
        if let Some(old_name) = superseded_name {
            let msg = if same_file {
                format!(
                    "[!] Spool to '{}' was closed and re-opened at the same path — the old transcript was truncated.",
                    old_name
                )
            } else {
                format!("[!] Spool to '{}' was closed and superseded.", old_name)
            };
            crate::meprintln!("{}", msg.yellow());
        }
        Ok(true)
    }

    /// Stop spooling.
    pub fn stop(&self) -> Option<String> {
        // Recover from a poisoned lock (see `start_at_path`): stopping is a
        // release of a resource the operator asked for, so it must work even
        // after a panic elsewhere (bug 2.57).
        let mut guard = self
            .file
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (mut file, name, _owner, _path) = guard.take()?;
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        if let Err(e) = writeln!(file) {
            eprintln!("[!] Spool write error: {}", e);
        }
        if let Err(e) = writeln!(file, "# Spool ended {}", ts) {
            eprintln!("[!] Spool write error: {}", e);
        }
        if let Err(e) = file.flush() {
            eprintln!("[!] Flush error: {}", e);
        }
        Some(name)
    }

    /// Check if spooling is active.
    ///
    /// Poison is recovered (same treatment as `current_file`) so the two
    /// accessors cannot disagree — `is_active()` reporting `false` while
    /// `current_file()` reports a filename makes the shell claim there is no
    /// spool while one is in fact open (bug 2.57).
    pub fn is_active(&self) -> bool {
        let guard = self
            .file
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.is_some()
    }

    /// Get the current spool filename.
    pub fn current_file(&self) -> Option<String> {
        let guard = self
            .file
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_ref().map(|(_, name, _, _)| name.clone())
    }

    /// The tenant that owns the active spool, if any. Used for exact-match
    /// cross-tenant ownership checks (a tenant may only stop/inspect its own).
    pub fn owner(&self) -> Option<String> {
        let guard = self
            .file
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.as_ref().and_then(|(_, _, owner, _)| owner.clone())
    }

    /// Write a line to the spool file (if active and owned by the caller's
    /// tenant, or if the active spool is unowned shell-mode spooling).
    /// Format the line outside the lock, then issue a single write_all under
    /// the lock so we minimise lock-hold time (every console print routes
    /// through here). `File::flush` is a no-op on `std::fs::File`; durability
    /// comes from the write syscall itself.
    pub fn write_line(&self, msg: &str) -> Result<(), std::io::Error> {
        let caller = crate::tenant::current_tenant_id();
        // Fast-path: skip formatting/write lock if no spool file is active or
        // the active spool belongs to a different tenant (prevents cross-tenant
        // output leakage in API mode).
        {
            let guard = self
                .file
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match *guard {
                None => return Ok(()),
                Some((_, _, ref owner, _))
                    if owner.is_some() && owner.as_deref() != caller.as_deref() =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        let mut buf = String::with_capacity(msg.len() + 1);
        buf.push_str(msg);
        buf.push('\n');
        // Recover from poison instead of dropping the line: returning `Ok(())`
        // with an active spool silently opened a hole in the transcript the
        // operator believes is complete (bug 2.57).
        let mut guard = self
            .file
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((ref mut file, _, ref owner, _)) = *guard
            && (owner.is_none() || owner.as_deref() == caller.as_deref())
        {
            file.write_all(buf.as_bytes())?;
        }
        Ok(())
    }

    /// Write raw text to the spool WITHOUT appending a newline. Used for
    /// no-newline console output (`mprint!`/`meprint!`) so a progress line
    /// rendered as one terminal line is not split across multiple spool lines.
    pub fn write_raw(&self, msg: &str) -> Result<(), std::io::Error> {
        let caller = crate::tenant::current_tenant_id();
        {
            let guard = self
                .file
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match *guard {
                None => return Ok(()),
                Some((_, _, ref owner, _))
                    if owner.is_some() && owner.as_deref() != caller.as_deref() =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        // Same poison treatment as `write_line`.
        let mut guard = self
            .file
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((ref mut file, _, ref owner, _)) = *guard
            && (owner.is_none() || owner.as_deref() == caller.as_deref())
        {
            file.write_all(msg.as_bytes())?;
        }
        Ok(())
    }
}

/// Force mode 0600 on the just-opened spool file.
///
/// `.mode(0o600)` in `OpenOptions` only applies when the file is CREATED. A
/// pre-existing spool path (from an older build, a restored backup, or a
/// hand-touched file) can be 0644, and every credential line the transcript
/// captures would be world-readable (bug 2.56). `fchmod` through the open
/// descriptor avoids the follow-the-symlink race a path-based `set_permissions`
/// would have. Returns a warning string instead of calling `meprintln!` directly
/// because the caller still holds `SPOOL.file`'s write lock.
#[cfg(unix)]
fn tighten_mode(open_result: &std::io::Result<File>, resolved: &Path) -> Option<String> {
    match open_result {
        Ok(file) => {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            if let Err(e) = file.set_permissions(perms) {
                return Some(format!(
                    "[!] Could not tighten spool file permissions on '{}': {}",
                    resolved.display(),
                    e
                ));
            }
            None
        }
        // The open itself failed; the caller surfaces that error. Log at
        // debug so a failed spool open is traceable from this side too.
        Err(e) => {
            tracing::debug!(
                "spool open failed for {} ({e}); caller surfaces the error",
                resolved.display()
            );
            None
        }
    }
}

fn resolve_spool_path(path: &str) -> Result<PathBuf> {
    let p = PathBuf::from(path);
    if let Some(parent) = p.parent()
        && !parent.as_os_str().is_empty()
    {
        // Bug #96 follow-up: O_NOFOLLOW on the target file is not enough — if
        // ANY ancestor directory is itself a symlink (e.g. `a/b` → /tmp/evil,
        // where the direct parent `b` is a real dir inside a symlinked `a`),
        // the spool file gets written inside the symlink target. Checking only
        // the final component left that hole open, and checking after opening
        // is a TOCTOU. Walk every ancestor and refuse a single symlinked or
        // missing component (bug 2.55).
        let mut ancestors: Vec<&Path> = p.ancestors().skip(1).collect();
        // Deepest first, so the most specific error is the one reported.
        ancestors.reverse();
        for ancestor in ancestors {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            match std::fs::symlink_metadata(ancestor) {
                Ok(md) if md.file_type().is_symlink() => {
                    return Err(anyhow!(
                        "'{}' is a symlink — refusing to spool through it",
                        ancestor.display()
                    ));
                }
                Ok(md) if md.is_dir() => {}
                Ok(_) => {
                    return Err(anyhow!(
                        "'{}' is not a directory — cannot spool through it",
                        ancestor.display()
                    ));
                }
                Err(e) => {
                    return Err(anyhow!("Failed to stat '{}': {}", ancestor.display(), e));
                }
            }
        }
        if !parent.exists() {
            return Err(anyhow!(
                "Parent directory '{}' does not exist",
                parent.display()
            ));
        }
    }
    Ok(p)
}

pub static SPOOL: Lazy<SpoolState> = Lazy::new(SpoolState::new);

/// Display spool status.
pub fn display_status() {
    // Routed through `mprintln!` so the status line is captured by an active
    // spool and by API/job output like every other console line.
    if let Some(name) = SPOOL.current_file() {
        crate::mprintln!("{}", format!("Spool active: writing to '{}'", name).green());
    } else {
        crate::mprintln!("{}", "Spool is not active.".dimmed());
    }
}
