use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use colored::*;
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
}

impl Workspace {
    /// Sync constructor for use in Lazy static init.
    /// File I/O here uses std::fs since this runs during lazy initialization
    /// before the tokio runtime may be fully available for blocking.
    fn new() -> Self {
        let base = home::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".rustsploit");
        Self::with_base_dir(base)
    }

    /// Create a workspace rooted under a custom base directory.
    /// Used by the tenant registry for per-tenant isolation.
    pub(crate) fn with_base_dir(base: PathBuf) -> Self {
        let base_dir = base.join("workspaces");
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

        let data = Self::load_sync(&base_dir, "default");
        Self {
            name: RwLock::new("default".to_string()),
            data: RwLock::new(data),
            base_dir,
            save_mutex: Mutex::new(()),
        }
    }

    fn file_path(&self, name: &str) -> PathBuf {
        self.base_dir.join(format!("{}.json", name))
    }

    /// Sync load used only during initial construction (Lazy init).
    fn load_sync(base_dir: &Path, name: &str) -> WorkspaceData {
        let path = base_dir.join(format!("{}.json", name));
        if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(contents) => match serde_json::from_str(&contents) {
                    Ok(data) => data,
                    Err(e) => {
                        eprintln!(
                            "[!] Warning: Workspace '{}' is corrupted ({}). Creating backup.",
                            name, e
                        );
                        let backup = path.with_extension("json.bak");
                        if let Err(e) = std::fs::copy(&path, &backup) {
                            eprintln!("[!] Failed to backup corrupted workspace '{}': {}", name, e);
                        }
                        WorkspaceData::default()
                    }
                },
                Err(e) => {
                    eprintln!(
                        "[!] Failed to read workspace '{}': {}. Preserving original.",
                        name, e
                    );
                    let backup = path.with_extension("json.unreadable");
                    if let Err(e) = std::fs::rename(&path, &backup) {
                        eprintln!("[!] Rename failed: {}", e);
                    }
                    WorkspaceData::default()
                }
            }
        } else {
            WorkspaceData::default()
        }
    }

    /// Load a workspace from disk (or create empty).
    /// Updates name and data together so they stay consistent.
    /// On I/O failure, starts with empty data for the new workspace
    /// rather than leaving stale data from the old one.
    async fn load(&self, name: &str) {
        // Serialize against concurrent saves: `save()` snapshots (name, data)
        // and writes them to `file_path(name)`. If a save interleaves with
        // this load's name/data swap, the old workspace's data can be written
        // into the NEW workspace's file.
        let _save_guard = self.save_mutex.lock().await;
        let path = self.file_path(name);
        let data = if path.exists() {
            match tokio::fs::read_to_string(&path).await {
                Ok(contents) => match serde_json::from_str(&contents) {
                    Ok(data) => data,
                    Err(e) => {
                        eprintln!(
                            "[!] Warning: Workspace '{}' is corrupted ({}). Creating backup.",
                            name, e
                        );
                        let backup = path.with_extension("json.bak");
                        if let Err(e) = tokio::fs::copy(&path, &backup).await {
                            eprintln!("[!] Failed to backup corrupted workspace '{}': {}", name, e);
                        }
                        WorkspaceData::default()
                    }
                },
                Err(e) => {
                    // Read errors (EACCES/EIO) leave the original file
                    // intact. Move it aside so a subsequent successful
                    // start doesn't silently overwrite the original.
                    eprintln!(
                        "[!] Warning: Failed to read workspace '{}': {}. Preserving original.",
                        name, e
                    );
                    let backup = path.with_extension("json.unreadable");
                    if let Err(e) = tokio::fs::rename(&path, &backup).await {
                        eprintln!("[!] Rename failed: {}", e);
                    }
                    WorkspaceData::default()
                }
            }
        } else {
            WorkspaceData::default()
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
    }

    /// Save current workspace to disk.
    /// P1-1: serialize disk writes via `save_mutex` so concurrent mutators
    /// cannot land their saves out of order. The snapshot is taken under
    /// the read lock *while holding* the save mutex, guaranteeing the
    /// on-disk file always matches a real in-memory state.
    async fn save(&self) -> Result<()> {
        let _save_guard = self.save_mutex.lock().await;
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
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(&data_snapshot)
            .map_err(|e| anyhow::anyhow!("Failed to serialize workspace data: {e}"))?;
        // P1-7: open the temp file atomically with mode 0o600 + O_NOFOLLOW so
        // (a) the file is never visible at world-readable mode (no
        // truncate-then-chmod window), and (b) a symlink raced into place
        // between create and write can't redirect the write to a privileged
        // path.
        use tokio::fs::OpenOptions;
        use tokio::io::AsyncWriteExt;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts
            .open(&tmp)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to open workspace tmp file: {e}"))?;
        file.write_all(json.as_bytes())
            .await
            .map_err(|e| anyhow::anyhow!("Failed to write workspace tmp file: {e}"))?;
        file.flush()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to flush workspace tmp file: {e}"))?;
        drop(file);
        tokio::fs::rename(&tmp, &path)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to save workspace: {e}"))?;
        Ok(())
    }

    /// Get current workspace name.
    pub async fn current_name(&self) -> String {
        self.name.read().await.clone()
    }

    /// Switch to a different workspace.
    pub async fn switch(&self, name: &str) -> Result<()> {
        self.save().await?;
        self.load(name).await;
        Ok(())
    }

    /// List available workspaces.
    pub async fn list_workspaces(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut entries = match tokio::fs::read_dir(&self.base_dir).await {
            Ok(entries) => entries,
            Err(e) => {
                eprintln!(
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
                    eprintln!(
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

    /// Add or update a host.
    ///
    /// `ip` may be a bare IPv4/IPv6 address or a hostname (the same shapes
    /// that `extract_ip_from_target` produces). Anything that fails both an
    /// IpAddr parse and the conservative hostname charset (alphanum + `.-_`)
    /// is rejected so junk like `not_an_ip` cannot land in the tracked-host
    /// list.
    /// Canonicalise a host key. An IP literal is normalised to its canonical
    /// form (so `192.168.001.1` and `::1` vs `0:0:0:0:0:0:0:1` collapse to one
    /// host/service entry instead of duplicating); a hostname is returned
    /// unchanged. Used by every host-keyed mutator so add/find/delete agree.
    fn normalize_host_key(host: &str) -> String {
        host.parse::<std::net::IpAddr>()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| host.to_string())
    }

    /// Add (or refresh) a host entry.
    ///
    /// Returns `false` when the entry was REJECTED — an empty / over-long /
    /// control-character-bearing key, or a value that is neither a parseable
    /// `IpAddr` nor a dotted hostname. Returned rather than swallowed so the
    /// WS `add_host` RPC and the MCP `add_host` tool can answer `INVALID_INPUT`
    /// instead of an unconditional `{"added": ip}` for a host that was never
    /// stored (which made `list_hosts` contradict the success report).
    pub async fn add_host(&self, ip: &str, hostname: Option<&str>, os_guess: Option<&str>) -> bool {
        // Input validation
        if ip.is_empty() || ip.len() > 256 {
            return false;
        }
        if ip.chars().any(|c| c.is_control()) {
            return false;
        }
        let is_ip = ip.parse::<std::net::IpAddr>().is_ok();
        let is_hostname = !is_ip
            && ip.contains('.')
            && ip
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
        if !is_ip && !is_hostname {
            tracing::debug!(
                ip,
                "workspace add_host rejected: not a valid IP or hostname shape"
            );
            return false;
        }
        let ip = Self::normalize_host_key(ip);
        let ip = ip.as_str();
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        {
            let mut data = self.data.write().await;
            if let Some(existing) = data.hosts.iter_mut().find(|h| h.ip == ip) {
                existing.last_seen = now;
                if let Some(hn) = hostname {
                    existing.hostname = Some(crate::utils::scrub_stored_text(hn));
                }
                if let Some(os) = os_guess {
                    existing.os_guess = Some(crate::utils::scrub_stored_text(os));
                }
            } else {
                data.hosts.push(HostEntry {
                    ip: ip.to_string(),
                    hostname: hostname.map(crate::utils::scrub_stored_text),
                    os_guess: os_guess.map(crate::utils::scrub_stored_text),
                    first_seen: now.clone(),
                    last_seen: now,
                    notes: Vec::new(),
                });
            }
        }
        // Keep the bool contract ("host accepted"); a *persist* failure is
        // logged so it is never silently dropped.
        if let Err(e) = self.save().await {
            tracing::error!("host accepted in memory but not persisted: {}", e);
        }
        true
    }

    /// Is this host tracked? Used to reject orphan service rows.
    async fn host_exists(&self, host: &str) -> bool {
        self.data.read().await.hosts.iter().any(|h| h.ip == host)
    }

    /// Add a note to a host.
    pub async fn add_note(&self, ip: &str, note: &str) -> bool {
        let ip = Self::normalize_host_key(ip);
        let ip = ip.as_str();
        let found = {
            let mut data = self.data.write().await;
            if let Some(host) = data.hosts.iter_mut().find(|h| h.ip == ip) {
                host.notes.push(crate::utils::scrub_stored_text(note));
                true
            } else {
                false
            }
        };
        if found {
            self.save().await;
        }
        found
    }

    /// Add or update a service. Updates service_name and version if the
    /// host:port/protocol already exists.
    /// Register a service. Returns Err when the owning host is not tracked or
    /// the workspace could not be persisted — the shell needs both to avoid
    /// printing "[+] Service added." over a failed write.
    pub async fn add_service(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        service_name: &str,
        version: Option<&str>,
    ) -> Result<()> {
        let host_key = Self::normalize_host_key(host);
        // A service without its parent host is an orphan row: `hosts delete`
        // would never clean it up and `hosts` never lists it.
        if !self.host_exists(&host_key).await {
            return Err(anyhow::anyhow!(
                "host '{}' is not tracked — run 'hosts add {}' first",
                host_key,
                host_key
            ));
        }
        let host = host_key.as_str();
        // Scrub the protocol ONCE up front and compare against the scrubbed
        // value: the entry stores the scrubbed protocol, so dedup must match on
        // the scrubbed form too (else a control-char protocol inserts a dup).
        let protocol = crate::utils::scrub_stored_text(protocol);
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        {
            let mut data = self.data.write().await;
            if let Some(existing) = data
                .services
                .iter_mut()
                .find(|s| s.host == host && s.port == port && s.protocol == protocol)
            {
                // Update service name and version on re-discovery
                existing.service_name = crate::utils::scrub_stored_text(service_name);
                if version.is_some() {
                    existing.version = version.map(crate::utils::scrub_stored_text);
                }
            } else {
                data.services.push(ServiceEntry {
                    host: host.to_string(),
                    port,
                    protocol,
                    service_name: crate::utils::scrub_stored_text(service_name),
                    version: version.map(crate::utils::scrub_stored_text),
                    first_seen: now,
                });
            }
        }
        self.save().await
    }

    /// Delete a host by IP. Returns true if found and removed.
    pub async fn delete_host(&self, ip: &str) -> bool {
        let ip = Self::normalize_host_key(ip);
        let ip = ip.as_str();
        let removed = {
            let mut data = self.data.write().await;
            let before = data.hosts.len();
            data.hosts.retain(|h| h.ip != ip);
            // Also remove services associated with this host
            data.services.retain(|s| s.host != ip);
            data.hosts.len() < before
        };
        if removed {
            // The bool contract stays (found/removed); a *persist* failure is a
            // separate concern and is logged rather than silently dropped.
            if let Err(e) = self.save().await {
                tracing::error!("service deleted in memory but not persisted: {}", e);
            }
        }
        removed
    }

    /// Delete a service by host and port. Returns true if found and removed.
    /// Delete service(s) on `host:port`. `add_service` keys uniqueness on
    /// host+port+protocol, so tcp/80 and udp/80 are distinct records; pass
    /// `Some(proto)` to remove just that protocol. `None` preserves the legacy
    /// behaviour of removing every protocol on the port.
    pub async fn delete_service(&self, host: &str, port: u16, protocol: Option<&str>) -> bool {
        let host = Self::normalize_host_key(host);
        let host = host.as_str();
        // Compare against the scrubbed protocol the entry was stored with.
        let protocol = protocol.map(crate::utils::scrub_stored_text);
        let removed = {
            let mut data = self.data.write().await;
            let before = data.services.len();
            data.services.retain(|s| {
                let matches = s.host == host
                    && s.port == port
                    && protocol.as_deref().is_none_or(|p| s.protocol == p);
                !matches
            });
            data.services.len() < before
        };
        if removed {
            self.save().await;
        }
        removed
    }

    /// Clear the tracked services only, leaving hosts intact.
    ///
    /// `clear_hosts` takes services with them, so an operator who wants to
    /// re-enumerate services without losing the host list needs this.
    pub async fn clear_services(&self) -> Result<()> {
        {
            let mut data = self.data.write().await;
            data.services.clear();
        }
        self.save().await
    }

    /// Clear all hosts and services from the current workspace.
    pub async fn clear_hosts(&self) -> Result<()> {
        {
            let mut data = self.data.write().await;
            data.hosts.clear();
            data.services.clear();
        }
        self.save().await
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

    /// Display hosts table.
    pub async fn display_hosts(&self) {
        let hosts = self.hosts().await;
        if hosts.is_empty() {
            println!(
                "{}",
                "No hosts tracked. Use 'hosts add <ip>' to add one.".dimmed()
            );
            return;
        }
        let name = self.current_name().await;
        println!();
        println!(
            "{}",
            format!("Hosts ({} total) - Workspace: {}", hosts.len(), name)
                .bold()
                .underline()
        );
        println!();
        println!(
            "  {:<18} {:<25} {:<15} {:<20} {}",
            "IP".bold(),
            "Hostname".bold(),
            "OS".bold(),
            "Last Seen".bold(),
            "Notes".bold()
        );
        println!("  {}", "-".repeat(90).dimmed());
        for h in &hosts {
            println!(
                "  {:<18} {:<25} {:<15} {:<20} {}",
                h.ip.green(),
                h.hostname.as_deref().unwrap_or("-"),
                h.os_guess.as_deref().unwrap_or("-"),
                &h.last_seen,
                h.notes.len()
            );
        }
        println!();
    }

    /// Display services table.
    pub async fn display_services(&self) {
        let services = self.services().await;
        if services.is_empty() {
            println!(
                "{}",
                "No services tracked. Use 'services add' to add one.".dimmed()
            );
            return;
        }
        let name = self.current_name().await;
        println!();
        println!(
            "{}",
            format!("Services ({} total) - Workspace: {}", services.len(), name)
                .bold()
                .underline()
        );
        println!();
        println!(
            "  {:<18} {:<8} {:<8} {:<15} {}",
            "Host".bold(),
            "Port".bold(),
            "Proto".bold(),
            "Service".bold(),
            "Version".bold()
        );
        println!("  {}", "-".repeat(70).dimmed());
        for s in &services {
            println!(
                "  {:<18} {:<8} {:<8} {:<15} {}",
                s.host.green(),
                s.port,
                s.protocol,
                s.service_name,
                s.version.as_deref().unwrap_or("-")
            );
        }
        println!();
    }
}

pub static WORKSPACE: Lazy<Workspace> = Lazy::new(Workspace::new);

/// Convenience functions for modules to auto-populate workspace data.
/// Routes through the tenant registry when in a tenant context (API mode),
/// otherwise uses the global singleton (shell mode). Also emits a
/// `ModuleEvent::Finding` so panel / MCP / WS subscribers see the
/// discovery in real time without each module having to call
/// `events::emit` itself.
pub async fn track_host(ip: &str, hostname: Option<&str>, os_guess: Option<&str>) {
    let s = crate::tenant::resolve();
    s.workspace().add_host(ip, hostname, os_guess).await;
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
}

pub async fn track_service(
    host: &str,
    port: u16,
    protocol: &str,
    service_name: &str,
    version: Option<&str>,
) {
    let s = crate::tenant::resolve();
    s.workspace()
        .add_service(host, port, protocol, service_name, version)
        .await;
    let version_str = version.map(|v| format!(" {v}")).unwrap_or_default();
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
}

pub async fn add_note(host: &str, note: &str) {
    let s = crate::tenant::resolve();
    s.workspace().add_note(host, note).await;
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
