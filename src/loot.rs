use std::path::PathBuf;

use colored::Colorize;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

/// Metadata for a stored loot item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LootEntry {
    pub id: String,
    pub host: String,
    pub loot_type: String,
    pub filename: String,
    pub description: String,
    pub source_module: String,
    pub timestamp: String,
}

/// Loot store backed by JSON index + file directory.
pub struct LootStore {
    entries: RwLock<Vec<LootEntry>>,
    index_path: PathBuf,
    loot_dir: PathBuf,
    persist_disabled_reason: Option<String>,
}

fn write_loot_backup_0600_sync(backup: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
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

impl LootStore {
    fn new() -> Self {
        match crate::config::rustsploit_home_dir() {
            Ok(base) => Self::with_base_dir(base),
            Err(e) => {
                eprintln!("[!] Loot store running in-memory only (disk writes disabled): {e}");
                Self {
                    entries: RwLock::new(Vec::new()),
                    index_path: PathBuf::new(),
                    loot_dir: PathBuf::new(),
                    persist_disabled_reason: Some(e.to_string()),
                }
            }
        }
    }

    /// Create a loot store under a custom base directory.
    pub(crate) fn with_base_dir(base: PathBuf) -> Self {
        let loot_dir = base.join("loot");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            if let Err(e) = std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&loot_dir)
            {
                eprintln!(
                    "[!] Failed to create loot directory {}: {}",
                    loot_dir.display(),
                    e
                );
            }
        }
        #[cfg(not(unix))]
        if let Err(e) = std::fs::create_dir_all(&loot_dir) {
            eprintln!(
                "[!] Failed to create loot directory {}: {}",
                loot_dir.display(),
                e
            );
        }

        let loot_dir = std::fs::canonicalize(&loot_dir).unwrap_or(loot_dir);

        let index_path = base.join("loot_index.json");
        let mut persist_disabled_reason: Option<String> = None;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(crate::native::io::O_NOFOLLOW);
        }
        let read_res = opts.open(&index_path).and_then(|mut f| {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut f, &mut s)?;
            Ok(s)
        });
        let entries = match read_res {
            Ok(contents) => match serde_json::from_str(&contents) {
                Ok(data) => data,
                Err(e) => {
                    eprintln!(
                        "[!] Warning: loot_index.json is corrupted ({}). Creating backup.",
                        e
                    );
                    let backup = index_path.with_extension("json.bak");
                    if let Err(be) = write_loot_backup_0600_sync(&backup, contents.as_bytes()) {
                        eprintln!("[!] Failed to backup corrupted loot index: {}", be);
                    }
                    Vec::new()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                #[cfg(unix)]
                let is_symlink = e.raw_os_error() == Some(crate::native::io::ELOOP);
                #[cfg(not(unix))]
                let is_symlink = false;
                if is_symlink {
                    eprintln!(
                        "[!] Refusing to open symlinked loot_index.json: {}. Persistence disabled.",
                        e
                    );
                    persist_disabled_reason = Some(format!("loot_index.json is a symlink: {e}"));
                } else {
                    eprintln!(
                        "[!] Failed to read loot_index.json: {}. Preserving original.",
                        e
                    );
                    let backup = index_path.with_extension("json.unreadable");
                    if let Err(re) = std::fs::rename(&index_path, &backup) {
                        eprintln!("[!] Rename failed ({}); disabling persistence.", re);
                        persist_disabled_reason = Some(format!(
                            "unreadable loot_index.json could not be moved aside: {re}"
                        ));
                    }
                }
                Vec::new()
            }
        };

        Self {
            entries: RwLock::new(entries),
            index_path,
            loot_dir,
            persist_disabled_reason,
        }
    }

    /// Maximum loot file size (100 MB).
    const MAX_LOOT_SIZE: usize = 100 * 1024 * 1024;
    /// P2-A6: cap on the total number of loot entries to bound disk + index
    /// growth. 10k entries × 100 MB max each = ~1 TB worst case, which is
    /// well past any realistic engagement; the per-entry cap is the real
    /// limit, this catches runaway-loop bugs.
    const MAX_LOOT_ENTRIES: usize = 10_000;

    /// Store loot data and return the entry ID.
    pub async fn add(
        &self,
        host: &str,
        loot_type: &str,
        description: &str,
        data: &[u8],
        source_module: &str,
    ) -> Option<String> {
        if let Some(ref reason) = self.persist_disabled_reason {
            crate::meprintln!("[!] Refusing to store loot on disk: {reason}");
            return None;
        }
        // Validate size
        if data.len() > Self::MAX_LOOT_SIZE {
            crate::meprintln!(
                "[!] Loot too large: {} bytes (max {} MB)",
                data.len(),
                Self::MAX_LOOT_SIZE / 1024 / 1024
            );
            return None;
        }
        // Validate inputs (both pre- and post-scrub so control-char-only hosts
        // are rejected cleanly).
        if host.is_empty() || host.len() > 256 {
            return None;
        }
        let scrubbed_host = crate::utils::scrub_stored_text(host);
        if scrubbed_host.trim().is_empty() {
            return None;
        }
        // P2-A6: refuse to insert past the global entry cap.
        if self.entries.read().await.len() >= Self::MAX_LOOT_ENTRIES {
            crate::meprintln!(
                "[!] Loot store full ({} entries) — delete or clear loot before adding more",
                Self::MAX_LOOT_ENTRIES
            );
            return None;
        }

        let raw_uuid = uuid::Uuid::new_v4().simple().to_string();
        let id = raw_uuid.get(..16).unwrap_or(&raw_uuid).to_string();
        let ext = match loot_type {
            "config" => "conf",
            "password_file" => "txt",
            "firmware" => "bin",
            "hash" => "txt",
            _ => "dat",
        };
        // Sanitize loot_type — only allow alphanumeric and underscore
        let safe_type: String = loot_type
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == '_')
            .take(64)
            .collect();
        let safe_type = if safe_type.is_empty() {
            "unknown".to_string()
        } else {
            safe_type
        };

        let filename = format!("{}_{}.{}", id, safe_type, ext);
        let file_path = self.loot_dir.join(&filename);

        // Verify both the lexical path and the canonicalized loot directory
        // (rejecting parent-directory symlinks that bypass lexical `starts_with`).
        let canon_dir = match tokio::fs::canonicalize(&self.loot_dir).await {
            Ok(p) => p,
            Err(e) => {
                crate::meprintln!(
                    "[!] Failed to resolve loot directory {}: {}",
                    self.loot_dir.display(),
                    e
                );
                return None;
            }
        };
        if !file_path.starts_with(&self.loot_dir) || canon_dir != self.loot_dir {
            crate::meprintln!(
                "[!] Loot path escapes loot directory (or loot dir was replaced by a symlink)"
            );
            return None;
        }
        let file_path = canon_dir.join(&filename);

        {
            // P1-7: O_NOFOLLOW + O_EXCL + create-with-mode atomically. A symlink
            // raced into the loot dir would otherwise redirect the write outside it.
            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
            }
            let mut file = match opts.open(&file_path).await {
                Ok(f) => f,
                Err(e) => {
                    crate::meprintln!("[!] Failed to create loot file: {}", e);
                    return None;
                }
            };
            if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut file, data).await {
                crate::meprintln!("[!] Failed to write loot data: {}", e);
                drop(file);
                if let Err(rm_err) = tokio::fs::remove_file(&file_path).await
                    && rm_err.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::debug!(
                        "failed to remove partial loot file {}: {rm_err}",
                        file_path.display()
                    );
                }
                return None;
            }
            if let Err(e) = file.sync_all().await {
                crate::meprintln!("[!] Failed to sync loot data: {}", e);
                drop(file);
                if let Err(rm_err) = tokio::fs::remove_file(&file_path).await
                    && rm_err.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::debug!(
                        "failed to remove unsynced loot file {}: {rm_err}",
                        file_path.display()
                    );
                }
                return None;
            }
        }

        let entry = LootEntry {
            // Scrub host + source_module too (not just loot_type/description):
            // both are printed raw by `loot` and could carry terminal-escape
            // bytes from an attacker-controlled banner / module string.
            id: id.clone(),
            host: scrubbed_host,
            loot_type: crate::utils::scrub_stored_text(loot_type),
            filename,
            description: crate::utils::scrub_stored_text(description),
            source_module: crate::utils::scrub_stored_text(source_module),
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };

        // P1-1: hold the write lock across the disk save. Roll back both the
        // in-memory vector and the just-written loot file if saving fails.
        {
            let mut entries = self.entries.write().await;
            // Re-check the cap under the write lock. The earlier read-lock check
            // is only a fast path: concurrent `add`s can each pass it and then
            // all push, blowing past the cap. Re-checking here also handles the
            // file we already wrote above — remove it so a rejected add doesn't
            // leave an orphan loot file on disk.
            if entries.len() >= Self::MAX_LOOT_ENTRIES {
                crate::meprintln!(
                    "[!] Loot store full ({} entries) — discarding just-written loot file",
                    Self::MAX_LOOT_ENTRIES
                );
                if let Err(e) = tokio::fs::remove_file(&file_path).await {
                    tracing::debug!(
                        "failed to remove orphan loot file {}: {e}",
                        file_path.display()
                    );
                }
                return None;
            }
            entries.push(entry);
            let snapshot = entries.clone();
            if !self.save_locked(&snapshot).await {
                entries.pop();
                if let Err(e) = tokio::fs::remove_file(&file_path).await
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::debug!(
                        "failed to remove loot file after index save failure {}: {e}",
                        file_path.display()
                    );
                }
                return None;
            }
        }
        Some(id)
    }

    /// Add loot from a string (convenience).
    pub async fn add_text(
        &self,
        host: &str,
        loot_type: &str,
        description: &str,
        text: &str,
        source_module: &str,
    ) -> Option<String> {
        self.add(host, loot_type, description, text.as_bytes(), source_module)
            .await
    }

    /// List all loot entries.
    pub async fn list(&self) -> Vec<LootEntry> {
        self.entries.read().await.clone()
    }

    /// Search loot by host or type.
    pub async fn search(&self, query: &str) -> Vec<LootEntry> {
        let q = query.to_lowercase();
        self.list()
            .await
            .into_iter()
            .filter(|e| {
                e.host.to_lowercase().contains(&q)
                    || e.loot_type.to_lowercase().contains(&q)
                    || e.description.to_lowercase().contains(&q)
            })
            .collect()
    }

    /// Delete a loot entry by ID and remove its loot file from disk.
    ///
    /// Saves the updated index BEFORE removing the file so a failed index
    /// save rolls back cleanly without having destroyed the file on disk.
    pub async fn delete(&self, id: &str) -> bool {
        let mut entries = self.entries.write().await;
        let Some(pos) = entries.iter().position(|e| e.id == id) else {
            return false;
        };
        let removed = entries.remove(pos);
        let snapshot = entries.clone();
        if !self.save_locked(&snapshot).await {
            entries.insert(pos, removed);
            return false;
        }
        if let Some(path) = self.file_path(&removed.filename) {
            match tokio::fs::remove_file(&path).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::debug!(path = %path.display(), "loot file already gone");
                }
                Err(e) => {
                    crate::meprintln!(
                        "[!] Index entry '{}' removed, but failed to unlink loot file {}: {}",
                        id,
                        path.display(),
                        e
                    );
                }
            }
        }
        true
    }

    /// Clear all loot entries and remove loot files from disk.
    /// Returns `true` if every file was removed and the empty index persisted.
    pub async fn clear(&self) -> bool {
        let mut entries = self.entries.write().await;
        let filenames: Vec<String> = entries.iter().map(|e| e.filename.clone()).collect();
        let mut removed_ids = std::collections::HashSet::new();
        for (idx, fname) in filenames.iter().enumerate() {
            if let Some(path) = self.file_path(fname) {
                match tokio::fs::remove_file(&path).await {
                    Ok(_) => {
                        removed_ids.insert(idx);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tracing::debug!(path = %path.display(), "loot file already gone during clear");
                        removed_ids.insert(idx);
                    }
                    Err(e) => {
                        crate::meprintln!(
                            "[!] Failed to remove loot file {}: {} — loot index preserved for remaining entries",
                            path.display(),
                            e
                        );
                        // Drop only entries whose files were already removed, and persist.
                        let mut i = 0usize;
                        entries.retain(|_| {
                            let keep = !removed_ids.contains(&i);
                            i += 1;
                            keep
                        });
                        let snapshot = entries.clone();
                        if !self.save_locked(&snapshot).await {
                            tracing::warn!(
                                "loot clear aborted before finishing; index save failed"
                            );
                        }
                        return false;
                    }
                }
            } else {
                removed_ids.insert(idx);
            }
        }
        entries.clear();
        if !self.save_locked(&entries).await {
            tracing::warn!("loot clear removed files but failed to persist empty index");
            return false;
        }
        true
    }

    /// Get the full path to a loot file.
    /// Returns None if the filename is empty, `.`, or contains path separators or traversal.
    pub fn file_path(&self, filename: &str) -> Option<PathBuf> {
        if filename.is_empty()
            || filename == "."
            || filename.contains('/')
            || filename.contains('\\')
            || filename.contains("..")
            || filename.contains('\0')
        {
            return None;
        }
        let path = self.loot_dir.join(filename);
        if !path.starts_with(&self.loot_dir) {
            return None;
        }
        Some(path)
    }

    /// Get the loot directory path.
    pub fn loot_directory(&self) -> &PathBuf {
        &self.loot_dir
    }

    async fn save_locked(&self, entries: &[LootEntry]) -> bool {
        if let Some(ref reason) = self.persist_disabled_reason {
            crate::meprintln!("[!] Refusing to persist loot index: {reason}");
            return false;
        }
        if let Err(e) =
            crate::utils::persistence::atomic_write_json(&self.index_path, &entries).await
        {
            crate::meprintln!("[!] Failed to persist loot index: {e:#}");
            return false;
        }
        true
    }

    /// Display loot table.
    pub async fn display(&self) {
        let entries = self.list().await;
        if entries.is_empty() {
            crate::mprintln!("{}", "No loot stored.".dimmed());
            return;
        }
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!("Loot ({} items):", entries.len())
                .bold()
                .underline()
        );
        crate::mprintln!();
        crate::mprintln!(
            "  {:<10} {:<18} {:<15} {:<30} {}",
            "ID".bold(),
            "Host".bold(),
            "Type".bold(),
            "Description".bold(),
            "Module".bold()
        );
        crate::mprintln!("  {}", "-".repeat(90).dimmed());
        for e in &entries {
            let desc = if e.description.chars().count() > 28 {
                format!("{}...", e.description.chars().take(25).collect::<String>())
            } else {
                e.description.clone()
            };
            crate::mprintln!(
                "  {:<10} {:<18} {:<15} {:<30} {}",
                e.id.yellow(),
                e.host.green(),
                e.loot_type,
                desc,
                e.source_module
            );
        }
        crate::mprintln!();
    }
}

pub static LOOT_STORE: Lazy<LootStore> = Lazy::new(LootStore::new);

/// Convenience function for modules to store loot.
/// Routes through the tenant registry when in a tenant context (API mode).
/// Also emits a `ModuleEvent::LootStored` and a `Finding` so panel / MCP /
/// WS subscribers see the discovery without each module having to call
/// `events::emit` manually.
pub async fn store_loot(
    host: &str,
    loot_type: &str,
    description: &str,
    data: &[u8],
    source_module: &str,
) -> Option<String> {
    let s = crate::tenant::resolve();
    let id = s
        .loot_store()
        .add(host, loot_type, description, data, source_module)
        .await;
    if let Some(id_str) = id.as_deref() {
        crate::events::emit(crate::events::ModuleEvent::LootStored {
            id: id_str.to_string(),
            host: host.to_string(),
            kind: loot_type.to_string(),
        });
    }
    if id.is_some() {
        crate::events::emit(crate::events::ModuleEvent::Finding {
            module: source_module.to_string(),
            target: host.to_string(),
            kind: loot_type.to_string(),
            message: description.to_string(),
        });
    }
    id
}
