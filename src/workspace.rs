use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use colored::Colorize;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

/// A tracked host discovered during an engagement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostEntry {
    pub ip: String,
    pub hostname: Option<String>,
    pub os_guess: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub notes: Vec<String>,
}

/// A tracked service on a host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub service_name: String,
    pub version: Option<String>,
    pub first_seen: String,
}

/// Workspace data container.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceData {
    pub hosts: Vec<HostEntry>,
    pub services: Vec<ServiceEntry>,
}

/// A named workspace with hosts and services.
pub struct Workspace {
    name: RwLock<String>,
    data: RwLock<WorkspaceData>,
    base_dir: PathBuf,
    save_mutex: Mutex<()>,
    persist_disabled_reason: Option<String>,
}

impl Workspace {
    /// Sync constructor for use in Lazy static init.
    /// File I/O here uses std::fs since this runs during lazy initialization
    /// before the tokio runtime may be fully available for blocking.
    fn new() -> Self {
        match crate::config::rustsploit_home_dir() {
            Ok(base) => Self::with_base_dir(base),
            Err(e) => {
                eprintln!("[!] Workspace running in-memory only (disk writes disabled): {e}");
                Self {
                    name: RwLock::new("default".to_string()),
                    data: RwLock::new(WorkspaceData::default()),
                    base_dir: PathBuf::new(),
                    save_mutex: Mutex::new(()),
                    persist_disabled_reason: Some(e.to_string()),
                }
            }
        }
    }

    /// Create a workspace rooted under a custom base directory.
    /// Used by the tenant registry for per-tenant isolation.
    pub(crate) fn with_base_dir(base: PathBuf) -> Self {
        let base_dir = base.join("workspaces");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if let Err(e) = std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&base_dir)
            {
                eprintln!(
                    "[!] Failed to create workspaces directory {}: {}",
                    base_dir.display(),
                    e
                );
            }
        }
        #[cfg(not(unix))]
        if let Err(e) = std::fs::create_dir_all(&base_dir) {
            eprintln!(
                "[!] Failed to create workspaces directory {}: {}",
                base_dir.display(),
                e
            );
        }

        let data = Self::load_sync(&base_dir, "default");
        Self {
            name: RwLock::new("default".to_string()),
            data: RwLock::new(data),
            base_dir,
            save_mutex: Mutex::new(()),
            persist_disabled_reason: None,
        }
    }

    fn is_valid_workspace_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }

    fn file_path(&self, name: &str) -> PathBuf {
        self.base_dir.join(format!("{}.json", name))
    }

    /// Write `contents` to a mode-0600 backup file without following symlinks.
    fn write_backup_0600_sync(backup: &Path, contents: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
        }
        let mut f = opts.open(backup)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(())
    }

    fn is_symlink_eloop(err: &std::io::Error) -> bool {
        #[cfg(unix)]
        {
            err.raw_os_error() == Some(crate::native::io::ELOOP)
        }
        #[cfg(not(unix))]
        {
            tracing::trace!("symlink ELOOP check unavailable on non-unix: {err}");
            false
        }
    }

    /// Sync load used only during initial construction (Lazy init).
    fn load_sync(base_dir: &Path, name: &str) -> WorkspaceData {
        let path = base_dir.join(format!("{}.json", name));
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(crate::native::io::O_NOFOLLOW);
        }
        let read_res = opts.open(&path).and_then(|mut f| {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut f, &mut s)?;
            Ok(s)
        });
        match read_res {
            Ok(contents) => match serde_json::from_str(&contents) {
                Ok(data) => data,
                Err(e) => {
                    eprintln!(
                        "[!] Warning: Workspace '{}' is corrupted ({}). Creating backup.",
                        name, e
                    );
                    let backup = path.with_extension("json.bak");
                    if let Err(be) = Self::write_backup_0600_sync(&backup, contents.as_bytes()) {
                        eprintln!(
                            "[!] Failed to backup corrupted workspace '{}': {}",
                            name, be
                        );
                    }
                    WorkspaceData::default()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => WorkspaceData::default(),
            Err(e) if Self::is_symlink_eloop(&e) => {
                eprintln!(
                    "[!] Refusing to open symlinked workspace '{}': {}. Leaving symlink untouched.",
                    name, e
                );
                WorkspaceData::default()
            }
            Err(e) => {
                eprintln!(
                    "[!] Failed to read workspace '{}': {}. Preserving original.",
                    name, e
                );
                let backup = path.with_extension("json.unreadable");
                if let Err(re) = std::fs::rename(&path, &backup) {
                    eprintln!("[!] Rename failed: {}", re);
                }
                WorkspaceData::default()
            }
        }
    }

    /// Load a workspace from disk (or create empty).
    /// Updates name and data together so they stay consistent.
    ///
    /// Returns `Err` when the workspace could not be read — a corrupt or
    /// unreadable file must be distinguishable from "that workspace is empty".
    /// On failure the in-memory `name`/`data` pair is left COMPLETELY
    /// untouched, so the caller (`switch`) can keep the previously active
    /// workspace instead of reporting a successful switch into an empty one.
    async fn load(&self, name: &str) -> Result<()> {
        if !Self::is_valid_workspace_name(name) {
            return Err(anyhow!(
                "Invalid workspace name '{}': must be 1-64 ASCII alphanumeric chars, '-' or '_'",
                name
            ));
        }
        if let Some(ref reason) = self.persist_disabled_reason {
            return Err(anyhow!("Workspace persistence disabled: {reason}"));
        }
        // Serialize against concurrent saves: `save()` snapshots (name, data)
        // and writes them to `file_path(name)`. If a save interleaves with
        // this load's name/data swap, the old workspace's data can be written
        // into the NEW workspace's file.
        let save_guard = self.save_mutex.lock().await;
        let path = self.file_path(name);
        let mut opts = tokio::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(crate::native::io::O_NOFOLLOW);
        let read_res = match opts.open(&path).await {
            Ok(mut f) => {
                let mut s = String::new();
                tokio::io::AsyncReadExt::read_to_string(&mut f, &mut s)
                    .await
                    .map(|_| s)
            }
            Err(e) => Err(e),
        };
        let data = match read_res {
            Ok(contents) => match serde_json::from_str(&contents) {
                Ok(data) => data,
                Err(e) => {
                    crate::meprintln!(
                        "[!] Warning: Workspace '{}' is corrupted ({}). Creating backup.",
                        name,
                        e
                    );
                    let backup = path.with_extension("json.bak");
                    if let Err(be) =
                        crate::utils::persistence::atomic_write(&backup, contents.as_bytes()).await
                    {
                        crate::meprintln!(
                            "[!] Failed to backup corrupted workspace '{}': {}",
                            name,
                            be
                        );
                    }
                    drop(save_guard);
                    return Err(anyhow!(
                        "workspace '{}' is corrupted ({}); kept the current workspace",
                        name,
                        e
                    ));
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => WorkspaceData::default(),
            Err(e) if Self::is_symlink_eloop(&e) => {
                crate::meprintln!("[!] Refusing to open symlinked workspace '{}': {}", name, e);
                drop(save_guard);
                return Err(anyhow!(
                    "refusing to open symlinked workspace '{}'; kept the current workspace",
                    name
                ));
            }
            Err(e) => {
                // Read errors (EACCES/EIO) leave the original file
                // intact. Move it aside so a subsequent successful
                // start doesn't silently overwrite the original.
                crate::meprintln!(
                    "[!] Warning: Failed to read workspace '{}': {}. Preserving original.",
                    name,
                    e
                );
                let backup = path.with_extension("json.unreadable");
                if let Err(re) = tokio::fs::rename(&path, &backup).await {
                    crate::meprintln!("[!] Rename failed: {}", re);
                }
                drop(save_guard);
                return Err(anyhow!(
                    "could not read workspace '{}' ({}); kept the current workspace",
                    name,
                    e
                ));
            }
        };
        // Update name and data TOGETHER. The previous code took the two write
        // guards in two separate statements, so the `name` guard was released
        // before the `data` guard was acquired. In that window a concurrent
        // `save()` could snapshot (new_name, OLD_data) and write the old
        // workspace's hosts/services into the new workspace's file — silent
        // engagement-data corruption with no error surfaced. Holding both
        // guards at once closes the window.
        {
            let mut name_g = self.name.write().await;
            let mut data_g = self.data.write().await;
            *name_g = name.to_string();
            *data_g = data;
        }
        drop(save_guard);
        Ok(())
    }

    /// Save current workspace to disk.
    /// P1-1: serialize disk writes via `save_mutex` so concurrent mutators
    /// cannot land their saves out of order. The snapshot is taken under
    /// the read lock *while holding* the save mutex, guaranteeing the
    /// on-disk file always matches a real in-memory state.
    ///
    /// Callers that already hold `save_mutex` (i.e. `mutate_and_save`, which
    /// holds it across the in-memory mutation too) must call
    /// `save_locked` instead — re-locking a `tokio::sync::Mutex` from the
    /// same task deadlocks.
    async fn save(&self) -> Result<()> {
        let save_guard = self.save_mutex.lock().await;
        self.save_locked().await?;
        drop(save_guard);
        Ok(())
    }

    /// Persist the current (name, data) pair. Assumes the caller holds
    /// `save_mutex` for the whole mutate+persist window.
    ///
    /// P1-7: the temp file is created with `O_EXCL` + mode `0o600` + `O_NOFOLLOW`
    /// via `utils::persistence::atomic_write`, so (a) the file is never visible
    /// at a world-readable mode (no truncate-then-chmod window), and (b) a
    /// symlink or stale temp file raced into place can't redirect or clobber
    /// the write — the open fails instead of truncating a file it doesn't own.
    async fn save_locked(&self) -> Result<()> {
        if let Some(ref reason) = self.persist_disabled_reason {
            return Err(anyhow!("Workspace persistence disabled: {reason}"));
        }
        // Snapshot name and data while holding BOTH locks (name before data,
        // the same order `load()` acquires its write locks). Reading them under
        // two separate lock acquisitions let a concurrent `switch()`/`load()`
        // swap the pair in between, so we could write one workspace's data to
        // another workspace's file.
        let (name, data_snapshot) = {
            let name_g = self.name.read().await;
            let data_g = self.data.read().await;
            (name_g.clone(), data_g.clone())
        };
        let path = self.file_path(&name);
        let json = serde_json::to_string_pretty(&data_snapshot)
            .map_err(|e| anyhow::anyhow!("Failed to serialize workspace data: {e}"))?;
        crate::utils::persistence::atomic_write(&path, json.as_bytes())
            .await
            .map_err(|e| anyhow::anyhow!("Failed to save workspace '{}': {e}", name))
    }

    /// Get current workspace name.
    pub async fn current_name(&self) -> String {
        self.name.read().await.clone()
    }

    /// Switch to a different workspace.
    ///
    /// The outgoing workspace is persisted first; if THAT fails there is
    /// nothing to switch away from and the error is returned with the current
    /// workspace untouched.
    ///
    /// `load()` now fails on a corrupt / unreadable workspace instead of
    /// silently substituting empty data, so a broken file no longer reports
    /// "Switched to X" while the operator is still viewing the previous
    /// workspace (bug 2.50). On failure the in-memory name/data pair is left
    /// exactly as it was, so the caller keeps working in the old workspace.
    pub async fn switch(&self, name: &str) -> Result<()> {
        if !Self::is_valid_workspace_name(name) {
            return Err(anyhow!(
                "Invalid workspace name '{}': must be 1-64 ASCII alphanumeric chars, '-' or '_'",
                name
            ));
        }
        self.save().await?;
        self.load(name).await
    }

    /// List available workspaces.
    pub async fn list_workspaces(&self) -> Vec<String> {
        if self.persist_disabled_reason.is_some() {
            return vec![self.current_name().await];
        }
        let mut names = Vec::new();
        let mut entries = match tokio::fs::read_dir(&self.base_dir).await {
            Ok(entries) => entries,
            Err(e) => {
                crate::meprintln!(
                    "[!] Failed to read workspaces directory {}: {}",
                    self.base_dir.display(),
                    e
                );
                names.push("default".to_string());
                return names;
            }
        };
        loop {
            match entries.next_entry().await {
                Ok(Some(entry)) => {
                    let path = entry.path();
                    // Only real `<name>.json` workspaces — skip `.json.bak` /
                    // `.json.tmp` / `.json.unreadable` backups (which `file_stem`
                    // would otherwise surface as phantom `default.json` names).
                    if path.extension().and_then(|e| e.to_str()) != Some("json") {
                        continue;
                    }
                    if let Some(fname) = path.file_stem().and_then(|s| s.to_str()) {
                        names.push(fname.to_string());
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    // A transient read error must be distinguishable from
                    // end-of-directory — don't silently return a partial list as
                    // if it were complete.
                    crate::meprintln!(
                        "[!] Error while listing workspaces in {}: {}",
                        self.base_dir.display(),
                        e
                    );
                    break;
                }
            }
        }
        if names.is_empty() {
            names.push("default".to_string());
        }
        names.sort();
        names.dedup();
        names
    }

    /// Canonicalise a host key. An IP literal is normalised to its canonical
    /// form (so `192.168.001.1` and `::1` vs `0:0:0:0:0:0:0:1` collapse to one
    /// host/service entry instead of duplicating); a hostname is lower-cased
    /// (so `EXAMPLE.COM` and `example.com` are one host, not two). Used by
    /// every host-keyed mutator so add/find/delete agree.
    fn normalize_host_key(host: &str) -> String {
        // `Err` here just means "hostname, not an IP literal" — the normal
        // path, not a failure — so fold it into the lowercase fallback.
        host.parse::<std::net::IpAddr>()
            .map_or_else(|_| host.to_ascii_lowercase(), |addr| addr.to_string())
    }

    /// Centralised input validation for every host-keyed mutator.
    ///
    /// Returns the canonical key on success, or `None` when the value is not
    /// usable as a host key: empty / over-long / control-character-bearing, or
    /// neither a parseable `IpAddr` nor a dotted hostname (alphanum + `.-_`).
    /// Rejecting here keeps junk like `not_an_ip` out of the tracked-host
    /// list, and keeps the shape check in ONE place instead of copying it
    /// into each mutator.
    fn valid_host_key(host: &str) -> Option<String> {
        let host = host.trim();
        if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control()) {
            return None;
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Some(Self::normalize_host_key(host));
        }
        if host.eq_ignore_ascii_case("localhost") {
            return Some("localhost".to_string());
        }
        // Dotted RFC-1123 hostname (allowing '_' inside interior label chars
        // for legacy service/AD names, rejecting empty labels like `"..."`
        // and leading/trailing hyphens like `"-.-"`).
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        if !trimmed.contains('.') {
            return None;
        }
        let mut has_alpha = false;
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            let bytes = label.as_bytes();
            let first_ok = bytes.first().is_some_and(u8::is_ascii_alphanumeric);
            let last_ok = bytes.last().is_some_and(u8::is_ascii_alphanumeric);
            if !first_ok || !last_ok {
                return None;
            }
            if !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return None;
            }
            if label.chars().any(|c| c.is_ascii_alphabetic()) {
                has_alpha = true;
            }
        }
        if !has_alpha {
            return None;
        }
        Some(Self::normalize_host_key(trimmed))
    }

    /// Apply `mutate` to the in-memory state and persist it — ATOMICALLY.
    ///
    /// `save_mutex` is held across BOTH the in-memory mutation and the disk
    /// write. Previously each half took its own locks, so a workspace switch
    /// (`load`, same mutex) landing in between silently discarded the mutation
    /// while the caller still reported success — engagement data lost with no
    /// error surfaced (bug 2.11). Holding the mutex for the whole window
    /// closes that hole: `load()` and every mutator now serialise on one lock.
    ///
    /// `mutate` returns `Ok(true)` when it changed state (→ persist),
    /// `Ok(false)` when there was nothing to do (→ no disk write), and `Err`
    /// when the write is rejected before it lands (e.g. unknown host).
    ///
    /// If the disk write fails after the in-memory mutation, the state is
    /// rolled back to the snapshot taken before `mutate` ran, and the error is
    /// returned — so the caller can report the failure AND the operator never
    /// sees a phantom entry that exists in memory but nowhere on disk.
    async fn mutate_and_save<F>(&self, op: &str, mutate: F) -> Result<bool>
    where
        F: FnOnce(&mut WorkspaceData) -> Result<bool>,
    {
        // Boundless guard (not `let _ =`) so the audit sees it bound, and so
        // the save mutex is held until this function returns.
        let save_guard = self.save_mutex.lock().await;
        let snapshot = {
            let data = self.data.read().await;
            data.clone()
        };
        let changed = {
            let mut data = self.data.write().await;
            mutate(&mut data)
        };
        let result = match changed {
            Ok(true) => match self.save_locked().await {
                Ok(()) => Ok(true),
                Err(e) => {
                    // Roll the mutation back: reporting failure while leaving
                    // the entry in memory makes the next save persist it anyway.
                    let mut data = self.data.write().await;
                    *data = snapshot;
                    drop(data);
                    Err(e.context(format!("workspace {op} could not be persisted")))
                }
            },
            unchanged => unchanged,
        };
        drop(save_guard);
        result
    }

    /// Add or update a host.
    ///
    /// Returns `false` when the entry was REJECTED — an empty / over-long /
    /// control-character-bearing key, or a value that is neither a parseable
    /// `IpAddr` nor a dotted hostname — or when the write could not be
    /// persisted (it is rolled back first). Returned rather than swallowed so
    /// the WS `add_host` RPC and the MCP `add_host` tool can answer
    /// `INVALID_INPUT` instead of an unconditional `{"added": ip}` for a host
    /// that was never stored (which made `list_hosts` contradict the success
    /// report).
    pub async fn add_host(&self, ip: &str, hostname: Option<&str>, os_guess: Option<&str>) -> bool {
        let key = match Self::valid_host_key(ip) {
            Some(key) => key,
            None => {
                tracing::debug!(
                    ip,
                    "workspace add_host rejected: not a valid IP or hostname shape"
                );
                return false;
            }
        };
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        match self
            .mutate_and_save("host", |data| {
                if let Some(existing) = data.hosts.iter_mut().find(|h| h.ip == key) {
                    existing.last_seen = now;
                    if let Some(hn) = hostname {
                        existing.hostname = Some(crate::utils::scrub_stored_text(hn));
                    }
                    if let Some(os) = os_guess {
                        existing.os_guess = Some(crate::utils::scrub_stored_text(os));
                    }
                } else {
                    data.hosts.push(HostEntry {
                        ip: key.clone(),
                        hostname: hostname.map(crate::utils::scrub_stored_text),
                        os_guess: os_guess.map(crate::utils::scrub_stored_text),
                        first_seen: now.clone(),
                        last_seen: now,
                        notes: Vec::new(),
                    });
                }
                Ok(true)
            })
            .await
        {
            Ok(_) => true,
            Err(e) => {
                // Surfaced (not logged-and-forgotten): the caller reports
                // failure because the host is NOT on disk.
                crate::meprintln!("[!] {}", e);
                false
            }
        }
    }

    /// Add a note to a host.
    ///
    /// `false` means either the host is not tracked or the note could not be
    /// persisted (rolled back first) — the caller must not report success.
    pub async fn add_note(&self, ip: &str, note: &str) -> bool {
        let key = match Self::valid_host_key(ip) {
            Some(key) => key,
            None => {
                tracing::debug!("workspace add_note rejected: invalid host key");
                return false;
            }
        };
        let note = crate::utils::scrub_stored_text(note);
        let found = self
            .mutate_and_save("note", move |data| {
                match data.hosts.iter_mut().find(|h| h.ip == key) {
                    Some(host) => {
                        host.notes.push(note);
                        Ok(true)
                    }
                    None => Ok(false),
                }
            })
            .await;
        match found {
            Ok(added) => added,
            Err(e) => {
                crate::meprintln!("[!] {}", e);
                false
            }
        }
    }

    /// Add or update a service. Updates service_name and version if the
    /// host:port/protocol already exists.
    ///
    /// Returns Err when the owning host is not tracked or the workspace could
    /// not be persisted — the shell needs both to avoid printing
    /// "[+] Service added." over a failed write.
    ///
    /// The host check AND the insert run inside ONE `data.write()` guard, so a
    /// concurrent `delete_host` can no longer slip between them and leave an
    /// orphan service row that `hosts delete` never cleans up (bug 2.49).
    pub async fn add_service(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        service_name: &str,
        version: Option<&str>,
    ) -> Result<()> {
        // A service without its parent host is an orphan row: `hosts delete`
        // would never clean it up and `hosts` never lists it.
        let host_key = match Self::valid_host_key(host) {
            Some(key) => key,
            None => {
                return Err(anyhow::anyhow!(
                    "'{}' is not a valid tracked host (not an IP or a dotted hostname)",
                    host
                ));
            }
        };
        // Scrub the protocol ONCE up front and compare against the scrubbed
        // value: the entry stores the scrubbed protocol, so dedup must match on
        // the scrubbed form too (else a control-char protocol inserts a dup).
        let protocol = crate::utils::scrub_stored_text(protocol);
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.mutate_and_save("service", move |data| {
            if !data.hosts.iter().any(|h| h.ip == host_key) {
                return Err(anyhow::anyhow!(
                    "host '{}' is not tracked — run 'hosts add {}' first",
                    host_key,
                    host_key
                ));
            }
            if let Some(existing) = data
                .services
                .iter_mut()
                .find(|s| s.host == host_key && s.port == port && s.protocol == protocol)
            {
                // Update service name and version on re-discovery
                existing.service_name = crate::utils::scrub_stored_text(service_name);
                if version.is_some() {
                    existing.version = version.map(crate::utils::scrub_stored_text);
                }
            } else {
                data.services.push(ServiceEntry {
                    host: host_key.clone(),
                    port,
                    protocol,
                    service_name: crate::utils::scrub_stored_text(service_name),
                    version: version.map(crate::utils::scrub_stored_text),
                    first_seen: now,
                });
            }
            Ok(true)
        })
        .await
        .map(|_| ())
    }

    /// Delete a host by IP. Returns true if found and removed.
    ///
    /// A persist failure returns `false` (rolled back first) rather than
    /// reporting removal the caller can still see on disk.
    pub async fn delete_host(&self, ip: &str) -> bool {
        let key = match Self::valid_host_key(ip) {
            Some(key) => key,
            None => return false,
        };
        let removed = self
            .mutate_and_save("host", move |data| {
                let before = data.hosts.len();
                data.hosts.retain(|h| h.ip != key);
                // Also remove services associated with this host
                data.services.retain(|s| s.host != key);
                Ok(data.hosts.len() < before)
            })
            .await;
        match removed {
            Ok(removed) => removed,
            Err(e) => {
                crate::meprintln!("[!] {}", e);
                false
            }
        }
    }

    /// Delete a service by host and port. Returns true if found and removed.
    ///
    /// `add_service` keys uniqueness on host+port+protocol, so tcp/80 and
    /// udp/80 are distinct records; pass `Some(proto)` to remove just that
    /// protocol. `None` preserves the legacy behaviour of removing every
    /// protocol on the port.
    ///
    /// A persist failure returns `false` (rolled back first) rather than
    /// reporting removal the caller can still see on disk.
    pub async fn delete_service(&self, host: &str, port: u16, protocol: Option<&str>) -> bool {
        let key = match Self::valid_host_key(host) {
            Some(key) => key,
            None => return false,
        };
        // Compare against the scrubbed protocol the entry was stored with.
        let protocol = protocol.map(crate::utils::scrub_stored_text);
        let removed = self
            .mutate_and_save("service", move |data| {
                let before = data.services.len();
                data.services.retain(|s| {
                    let matches = s.host == key
                        && s.port == port
                        && protocol.as_deref().is_none_or(|p| s.protocol == p);
                    !matches
                });
                Ok(data.services.len() < before)
            })
            .await;
        match removed {
            Ok(removed) => removed,
            Err(e) => {
                crate::meprintln!("[!] {}", e);
                false
            }
        }
    }

    /// Clear the tracked services only, leaving hosts intact.
    ///
    /// `clear_hosts` takes services with them, so an operator who wants to
    /// re-enumerate services without losing the host list needs this.
    pub async fn clear_services(&self) -> Result<()> {
        // A no-op clear (nothing to clear) skips the disk write entirely.
        self.mutate_and_save("services", |data| {
            if data.services.is_empty() {
                Ok(false)
            } else {
                data.services.clear();
                Ok(true)
            }
        })
        .await
        .map(|_| ())
    }

    /// Clear all hosts and services from the current workspace.
    pub async fn clear_hosts(&self) -> Result<()> {
        self.mutate_and_save("workspace", |data| {
            if data.hosts.is_empty() && data.services.is_empty() {
                Ok(false)
            } else {
                data.hosts.clear();
                data.services.clear();
                Ok(true)
            }
        })
        .await
        .map(|_| ())
    }

    /// Get all hosts.
    pub async fn hosts(&self) -> Vec<HostEntry> {
        self.data.read().await.hosts.clone()
    }

    /// Get all services.
    pub async fn services(&self) -> Vec<ServiceEntry> {
        self.data.read().await.services.clone()
    }

    /// Get full workspace data for export.
    pub async fn get_data(&self) -> WorkspaceData {
        self.data.read().await.clone()
    }

    /// Snapshot both workspace name and data atomically under consistent lock
    /// order (`name` then `data`, matching `load()` and `save_locked()`).
    pub async fn snapshot_with_name(&self) -> (String, WorkspaceData) {
        let name_g = self.name.read().await;
        let data_g = self.data.read().await;
        (name_g.clone(), data_g.clone())
    }

    /// Display hosts table.
    ///
    /// Routed through `crate::mprintln!` (not raw `println!`) so the table
    /// lands in the spool transcript and in API/job output capture like every
    /// other console line (bug 2.51).
    pub async fn display_hosts(&self) {
        let hosts = self.hosts().await;
        if hosts.is_empty() {
            crate::mprintln!(
                "{}",
                "No hosts tracked. Use 'hosts add <ip>' to add one.".dimmed()
            );
            return;
        }
        let name = self.current_name().await;
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!("Hosts ({} total) - Workspace: {}", hosts.len(), name)
                .bold()
                .underline()
        );
        crate::mprintln!();
        crate::mprintln!(
            "  {:<18} {:<25} {:<15} {:<20} {}",
            "IP".bold(),
            "Hostname".bold(),
            "OS".bold(),
            "Last Seen".bold(),
            "Notes".bold()
        );
        crate::mprintln!("  {}", "-".repeat(90).dimmed());
        for h in &hosts {
            crate::mprintln!(
                "  {:<18} {:<25} {:<15} {:<20} {}",
                h.ip.green(),
                h.hostname.as_deref().unwrap_or("-"),
                h.os_guess.as_deref().unwrap_or("-"),
                &h.last_seen,
                h.notes.len()
            );
        }
        crate::mprintln!();
    }

    /// Display services table. Same routing rationale as `display_hosts`.
    pub async fn display_services(&self) {
        let services = self.services().await;
        if services.is_empty() {
            crate::mprintln!(
                "{}",
                "No services tracked. Use 'services add' to add one.".dimmed()
            );
            return;
        }
        let name = self.current_name().await;
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!("Services ({} total) - Workspace: {}", services.len(), name)
                .bold()
                .underline()
        );
        crate::mprintln!();
        crate::mprintln!(
            "  {:<18} {:<8} {:<8} {:<15} {}",
            "Host".bold(),
            "Port".bold(),
            "Proto".bold(),
            "Service".bold(),
            "Version".bold()
        );
        crate::mprintln!("  {}", "-".repeat(70).dimmed());
        for s in &services {
            crate::mprintln!(
                "  {:<18} {:<8} {:<8} {:<15} {}",
                s.host.green(),
                s.port,
                s.protocol,
                s.service_name,
                s.version.as_deref().unwrap_or("-")
            );
        }
        crate::mprintln!();
    }
}

pub static WORKSPACE: Lazy<Workspace> = Lazy::new(Workspace::new);

/// Convenience functions for modules to auto-populate workspace data.
/// Routes through the tenant registry when in a tenant context (API mode),
/// otherwise uses the global singleton (shell mode). Also emits a
/// `ModuleEvent::Finding` so panel / MCP / WS subscribers see the
/// discovery in real time without each module having to call
/// `events::emit` itself.
pub async fn track_host(ip: &str, hostname: Option<&str>, os_guess: Option<&str>) -> bool {
    let s = crate::tenant::resolve();
    // Only announce the host when the write actually landed: a rejected key or
    // a failed persist must not fake a "host up" event that panel / MCP / WS
    // subscribers will act on (bug 2.48).
    if !s.workspace().add_host(ip, hostname, os_guess).await {
        return false;
    }
    // Typed event so subscribers get machine-readable fields, plus the legacy
    // Finding (human string) for backward compatibility.
    crate::events::emit(crate::events::ModuleEvent::HostUp {
        host: ip.to_string(),
    });
    crate::events::emit(crate::events::ModuleEvent::Finding {
        module: emitting_module(),
        target: ip.to_string(),
        kind: "host".to_string(),
        message: match (hostname, os_guess) {
            (Some(h), Some(o)) => format!("host up — hostname={h} os={o}"),
            (Some(h), None) => format!("host up — hostname={h}"),
            (None, Some(o)) => format!("host up — os={o}"),
            (None, None) => "host up".to_string(),
        },
    });
    true
}

pub async fn track_service(
    host: &str,
    port: u16,
    protocol: &str,
    service_name: &str,
    version: Option<&str>,
) -> bool {
    let s = crate::tenant::resolve();
    // Only announce the service when the write landed — an untracked host or a
    // persist failure is surfaced, never a phantom ServiceDetected event.
    if let Err(e) = s
        .workspace()
        .add_service(host, port, protocol, service_name, version)
        .await
    {
        crate::meprintln!("[!] {}", e);
        return false;
    }
    let version_str = match version {
        Some(v) => format!(" {v}"),
        None => String::new(),
    };
    // Typed event (machine-readable fields) + legacy Finding for compatibility.
    crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
        host: host.to_string(),
        port,
        service: service_name.to_string(),
        version: version.map(|v| v.to_string()),
    });
    crate::events::emit(crate::events::ModuleEvent::Finding {
        module: emitting_module(),
        target: format!("{host}:{port}"),
        kind: "service".to_string(),
        message: format!("{protocol}/{service_name}{version_str}"),
    });
    true
}

pub async fn add_note(host: &str, note: &str) {
    let s = crate::tenant::resolve();
    // Only announce the note when the write landed — an unknown host or a
    // persist failure must not fake a note that is not stored (bug 2.48).
    if !s.workspace().add_note(host, note).await {
        return;
    }
    crate::events::emit(crate::events::ModuleEvent::Finding {
        module: emitting_module(),
        target: host.to_string(),
        kind: "note".to_string(),
        message: note.to_string(),
    });
}

/// The module path that produced this finding. Resolved from the active
/// `RunContext` set by the scheduler before invoking the module. Falls
/// back to a generic `"workspace"` when called outside a scheduled run
/// (CLI / shell utility paths).
fn emitting_module() -> String {
    let path = crate::context::current_module_path();
    if path.is_empty() {
        "workspace".to_string()
    } else {
        path
    }
}
