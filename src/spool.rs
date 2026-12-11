use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use anyhow::{Context, Result, anyhow};
use colored::*;
use once_cell::sync::Lazy;

/// Global spool state for console logging.
pub struct SpoolState {
    // (file handle, filename, owning tenant). The owner is tracked explicitly
    // so cross-tenant ownership checks are exact equality, not a brittle
    // filename-prefix match (`foo` must not be able to stop `foo_bar`'s spool).
    file: RwLock<Option<(File, String, Option<String>)>>,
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

    fn start_at_path(
        &self,
        resolved: &Path,
        display_name: &str,
        owner: Option<&str>,
    ) -> Result<()> {
        let mut guard = self
            .file
            .write()
            .map_err(|e| anyhow!("Failed to acquire spool lock (poisoned): {e}"))?;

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
                .custom_flags(libc::O_NOFOLLOW)
                .open(resolved)
        };
        #[cfg(not(unix))]
        let open_result = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(resolved);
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
        let superseded_name = if let Some((mut old_file, old_name, _)) = guard.take() {
            let end_ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
            if let Err(e) = writeln!(old_file, "\n# Spool ended {} (superseded)", end_ts) {
                eprintln!("[!] Spool trailer write to '{}' failed: {}", old_name, e);
            }
            if let Err(e) = old_file.flush() {
                eprintln!("[!] Flushing superseded spool '{}' failed: {}", old_name, e);
            }
            Some(old_name)
        } else {
            None
        };

        *guard = Some((file, display_name.to_string(), owner.map(|s| s.to_string())));
        // Release the guard before notifying, so the notice (and the fresh
        // spool) are not written under the lock we are about to drop.
        drop(guard);
        if let Some(old_name) = superseded_name {
            crate::meprintln!(
                "{}",
                format!("[!] Spool to '{}' was closed and superseded.", old_name).yellow()
            );
        }
        Ok(())
    }

    /// Stop spooling.
    pub fn stop(&self) -> Option<String> {
        let mut guard = match self.file.write() {
            Ok(g) => g,
            Err(e) => {
                eprintln!("[!] Spool stop: lock poisoned: {}", e);
                return None;
            }
        };
        let (mut file, name, _owner) = guard.take()?;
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
    pub fn is_active(&self) -> bool {
        match self.file.read() {
            Ok(g) => g.is_some(),
            Err(e) => {
                eprintln!("[!] Spool is_active: lock poisoned: {}", e);
                false
            }
        }
    }

    /// Get the current spool filename.
    pub fn current_file(&self) -> Option<String> {
        let g = self.file.read().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map(|(_, name, _)| name.clone())
    }

    /// The tenant that owns the active spool, if any. Used for exact-match
    /// cross-tenant ownership checks (a tenant may only stop/inspect its own).
    pub fn owner(&self) -> Option<String> {
        let g = self.file.read().unwrap_or_else(|e| e.into_inner());
        g.as_ref().and_then(|(_, _, owner)| owner.clone())
    }

    /// Write a line to the spool file (if active).
    /// Format the line outside the lock, then issue a single write_all under
    /// the lock so we minimise lock-hold time (every console print routes
    /// through here). `File::flush` is a no-op on `std::fs::File`; durability
    /// comes from the write syscall itself.
    pub fn write_line(&self, msg: &str) -> Result<(), std::io::Error> {
        // Fast-path: skip lock entirely if no spool file is active.
        if let Ok(g) = self.file.read()
            && g.is_none()
        {
            return Ok(());
        }
        let mut buf = String::with_capacity(msg.len() + 1);
        buf.push_str(msg);
        buf.push('\n');
        let mut guard = match self.file.write() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("spool RwLock poisoned, dropping message: {e}");
                return Ok(());
            }
        };
        if let Some((ref mut file, _, _)) = *guard {
            file.write_all(buf.as_bytes())?;
        }
        Ok(())
    }

    /// Write raw text to the spool WITHOUT appending a newline. Used for
    /// no-newline console output (`mprint!`/`meprint!`) so a progress line
    /// rendered as one terminal line is not split across multiple spool lines.
    pub fn write_raw(&self, msg: &str) -> Result<(), std::io::Error> {
        if let Ok(g) = self.file.read()
            && g.is_none()
        {
            return Ok(());
        }
        let mut guard = match self.file.write() {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!("spool RwLock poisoned, dropping message: {e}");
                return Ok(());
            }
        };
        if let Some((ref mut file, _, _)) = *guard {
            file.write_all(msg.as_bytes())?;
        }
        Ok(())
    }
}

fn resolve_spool_path(path: &str) -> Result<PathBuf> {
    let p = PathBuf::from(path);
    if let Some(parent) = p.parent()
        && !parent.as_os_str().is_empty()
    {
        if !parent.exists() {
            return Err(anyhow!(
                "Parent directory '{}' does not exist",
                parent.display()
            ));
        }
        // Bug #96: O_NOFOLLOW on the target file is not enough — if the
        // parent directory is itself a symlink (e.g. `./logs` → /tmp/evil),
        // the spool file gets written inside the symlink target. Reject
        // symlinked parents so spool files stay in the intended CWD subtree.
        match std::fs::symlink_metadata(parent) {
            Ok(md) if md.file_type().is_symlink() => {
                return Err(anyhow!(
                    "Parent directory '{}' is a symlink — refusing to spool through it",
                    parent.display()
                ));
            }
            Ok(_) => {}
            Err(e) => {
                return Err(anyhow!(
                    "Failed to stat parent directory '{}': {}",
                    parent.display(),
                    e
                ));
            }
        }
    }
    Ok(p)
}

pub static SPOOL: Lazy<SpoolState> = Lazy::new(SpoolState::new);

/// Write a message to both stdout and the spool file.
pub fn sprintln(msg: &str) {
    println!("{}", msg);
    if let Err(e) = SPOOL.write_line(msg) {
        eprintln!("[!] Spool write error: {}", e);
    }
}

/// Display spool status.
pub fn display_status() {
    if let Some(name) = SPOOL.current_file() {
        println!("{}", format!("Spool active: writing to '{}'", name).green());
    } else {
        println!("{}", "Spool is not active.".dimmed());
    }
}
