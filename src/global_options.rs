use std::collections::HashMap;
use std::path::PathBuf;

use colored::Colorize;
use once_cell::sync::Lazy;
use tokio::sync::RwLock;

/// Persistent global options that apply across all modules.
/// Like Metasploit's `setg` — values are checked by `cfg_prompt_*`
/// after custom_prompts but before interactive stdin.
pub struct GlobalOptions {
    options: RwLock<HashMap<String, String>>,
    /// Serializes disk persistence. `set`/`unset` mutate the map and clone a
    /// snapshot under the short `options` write guard, then persist under this
    /// lock. Holding the map's write guard across the disk write (the old
    /// design) kept two concurrent writers from interleaving snapshots and
    /// renames, but it also meant a save in progress blocked every reader for
    /// the whole temp-write + rename — `try_read` spinners (67 sync call
    /// sites, many on mass-scan hot paths) gave up after 50 ms and returned
    /// `None`, silently turning `concurrency`/`timeout`/`port` into defaults.
    /// With this ordering the map lock is held only for a microsecond-scale
    /// clone; correctness is preserved because a snapshot taken by a later
    /// writer always includes the earlier writer's committed entry.
    ///
    /// Lock order everywhere: `save_lock` → `options`.
    save_lock: tokio::sync::Mutex<()>,
    file_path: PathBuf,
    persist_disabled_reason: Option<String>,
}

impl GlobalOptions {
    fn new() -> Self {
        match crate::config::rustsploit_home_dir() {
            Ok(base) => Self::with_base_dir(base),
            Err(e) => {
                eprintln!("[!] GlobalOptions running in-memory only (disk writes disabled): {e}");
                Self {
                    options: RwLock::new(HashMap::new()),
                    save_lock: tokio::sync::Mutex::new(()),
                    file_path: PathBuf::new(),
                    persist_disabled_reason: Some(e.to_string()),
                }
            }
        }
    }

    /// Create a global options store under a custom base directory.
    pub(crate) fn with_base_dir(base: PathBuf) -> Self {
        let file_path = base.join("global_options.json");

        let options = if file_path.exists() {
            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(crate::native::io::O_NOFOLLOW);
            }
            let read_res = opts.open(&file_path).and_then(|mut f| {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut f, &mut s)?;
                Ok(s)
            });
            match read_res {
                Ok(contents) => match serde_json::from_str::<HashMap<String, String>>(&contents) {
                    Ok(data) => Self::canonicalize_loaded(data),
                    Err(e) => {
                        eprintln!(
                            "[!] Warning: global_options.json is corrupted ({}). Starting fresh.",
                            e
                        );
                        let backup = file_path.with_extension("json.bak");
                        if let Err(e) = std::fs::copy(&file_path, &backup) {
                            eprintln!("[!] Failed to backup corrupted global_options.json: {}", e);
                        } else {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                if let Err(e) = std::fs::set_permissions(
                                    &backup,
                                    std::fs::Permissions::from_mode(0o600),
                                ) {
                                    eprintln!("[!] Failed to tighten global_options.json.bak perms: {}", e);
                                }
                            }
                        }
                        HashMap::new()
                    }
                },
                Err(e) => {
                    eprintln!("[!] Failed to read global_options.json: {}", e);
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };

        Self {
            options: RwLock::new(options),
            save_lock: tokio::sync::Mutex::new(()),
            file_path,
            persist_disabled_reason: None,
        }
    }

    const MAX_KEY_LEN: usize = 256;
    const MAX_VALUE_LEN: usize = 4096;
    const MAX_ENTRIES: usize = 1024;

    /// Canonicalise a loaded option map: fold every key to its canonical
    /// spelling (case + Metasploit aliases) so `PORT`/`RPORT`/`port` collapse
    /// into one entry instead of silently diverging — the exact split that was
    /// found live, where a module reading `port` saw one value and an operator
    /// editing `PORT` changed nothing. On collision the first spelling seen
    /// wins (deterministic) and the merge is reported once.
    fn canonicalize_loaded(loaded: HashMap<String, String>) -> HashMap<String, String> {
        let mut out: HashMap<String, String> = HashMap::with_capacity(loaded.len());
        // Fold in a DETERMINISTIC order: `HashMap` iteration order is
        // randomized per process, so on a canonical collision (`PORT` vs
        // `port`) the surviving value used to differ between runs — a
        // restart could silently flip `port` from 8080 to 2323. Sorting by
        // the raw key spelling pins the winner.
        let mut entries: Vec<(String, String)> = loaded.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in entries {
            let canonical = crate::options::canonical_key(&key);
            if let Some(existing) = out.get(&canonical) {
                if existing != &value {
                    eprintln!(
                        "[!] global_options.json: '{}' and '{}' both map to '{}' with different values; keeping the first ('{}')",
                        key, canonical, canonical, existing
                    );
                }
                continue;
            }
            if key != canonical {
                eprintln!(
                    "[!] global_options.json: option '{}' canonicalised to '{}'",
                    key, canonical
                );
            }
            out.insert(canonical, value);
        }
        out
    }

    /// Set a global option with validation. Framework keys (see
    /// `crate::options`) are type-checked and stored under their canonical
    /// spelling; module-scoped keys stay free-form. Persists to disk.
    pub async fn set_checked(&self, key: &str, value: &str) -> anyhow::Result<()> {
        if key.is_empty() || key.len() > Self::MAX_KEY_LEN || value.len() > Self::MAX_VALUE_LEN {
            return Err(anyhow::anyhow!(
                "key/value too long (max {}/{} bytes)",
                Self::MAX_KEY_LEN,
                Self::MAX_VALUE_LEN
            ));
        }
        let canonical = crate::options::canonical_key(key);
        if let Some(spec) = crate::options::find(&canonical) {
            if let Err(e) = crate::options::validate(spec, value) {
                return Err(e);
            }
        }
        // Persist ordering (see `save_lock`): acquire it before the map guard so
        // concurrent writers queue instead of interleaving snapshots and
        // renames — which used to let the rename that landed LAST win, so a
        // concurrently-set key was in memory but absent on disk and a restart
        // silently reverted it. The map guard is now held only for the clone.
        let save_guard = self.save_lock.lock().await;
        let mut opts = self.options.write().await;
        if opts.len() >= Self::MAX_ENTRIES && !opts.contains_key(&canonical) {
            return Err(anyhow::anyhow!("option limit reached"));
        }
        // Remember the previous value so a persist failure can roll the
        // in-memory map back: previously the failure was only `eprintln!`ed
        // and the caller was told the set succeeded, so the operator saw
        // "port => 2323" while a restart silently reverted the option.
        let canonical_for_rollback = canonical.clone();
        let previous = opts.insert(canonical, value.to_string());
        let snapshot = opts.clone();
        drop(opts);
        if let Some(ref reason) = self.persist_disabled_reason {
            let mut opts = self.options.write().await;
            match previous {
                Some(old) => {
                    opts.insert(canonical_for_rollback, old);
                }
                None => {
                    opts.remove(&canonical_for_rollback);
                }
            }
            return Err(anyhow::anyhow!(
                "failed to persist option '{}': {}",
                key,
                reason
            ));
        }
        if let Err(e) =
            crate::utils::persistence::atomic_write_json(&self.file_path, &snapshot).await
        {
            let mut opts = self.options.write().await;
            match previous {
                Some(old) => {
                    opts.insert(canonical_for_rollback, old);
                }
                None => {
                    opts.remove(&canonical_for_rollback);
                }
            }
            return Err(anyhow::anyhow!("failed to persist option '{}': {}", key, e));
        }
        drop(save_guard);
        Ok(())
    }

    /// Set a global option. Returns false on validation failure, size limits,
    /// or a persistence failure (in which case the in-memory map is left
    /// untouched so it still matches disk).
    /// Prefer [`set_checked`] where the reason matters to the operator.
    pub async fn set(&self, key: &str, value: &str) -> bool {
        self.set_checked(key, value).await.is_ok()
    }

    pub async fn unset(&self, key: &str) -> bool {
        // Same ordering contract as `set`: `save_lock` before the map guard.
        // A persist failure restores the in-memory entry and reports `false`
        // — the old code kept the removal in memory and only `eprintln!`ed, so
        // the option looked unset until the next restart brought it back.
        let canonical = crate::options::canonical_key(key);
        let save_guard = self.save_lock.lock().await;
        let mut opts = self.options.write().await;
        let removed = match opts.remove(&canonical) {
            Some(v) => v,
            None => return false,
        };
        let snapshot = opts.clone();
        drop(opts);
        if let Some(ref reason) = self.persist_disabled_reason {
            let mut opts = self.options.write().await;
            opts.insert(canonical, removed);
            tracing::error!("cannot persist unset of global option: {reason}");
            return false;
        }
        if let Err(e) =
            crate::utils::persistence::atomic_write_json(&self.file_path, &snapshot).await
        {
            // Restore the in-memory entry (keeps memory matching disk) and
            // surface the failure — the entry "was not unset" as far as the
            // operator is concerned, so the caller must be able to say so.
            let mut opts = self.options.write().await;
            opts.insert(canonical, removed);
            tracing::error!("failed to persist unset of global option: {e:#}");
            return false;
        }
        drop(save_guard);
        true
    }

    /// Get a global option value. Accepts any spelling of a framework key
    /// (`RPORT` reads the same entry as `port`).
    pub async fn get(&self, key: &str) -> Option<String> {
        let canonical = crate::options::canonical_key(key);
        self.options.read().await.get(&canonical).cloned()
    }

    /// Synchronous blocking get for use in non-async contexts.
    /// Spins briefly if a writer holds the lock, so user-set values
    /// are never silently replaced by defaults during a concurrent save.
    /// If all retries are exhausted (only possible if a long-running writer
    /// holds the lock), logs a debug warning so the silent-default fallback
    /// is observable in tracing.
    pub fn try_get(&self, key: &str) -> Option<String> {
        let canonical = crate::options::canonical_key(key);
        for _ in 0..50 {
            if let Ok(guard) = self.options.try_read() {
                return guard.get(&canonical).cloned();
            }
            // Yield rather than sleep: `try_get` is called from async
            // workers, and sleeping parks a runtime thread for the full
            // millisecond even when the writer releases in microseconds.
            std::thread::yield_now();
        }
        tracing::debug!(
            key,
            "global_options try_get gave up after 50 yield attempts — caller will fall back to default"
        );
        None
    }

    /// Get all global options.
    pub async fn all(&self) -> HashMap<String, String> {
        self.options.read().await.clone()
    }

    /// Display all global options in a formatted table.
    pub async fn display(&self) {
        let opts = self.all().await;
        if opts.is_empty() {
            println!(
                "{}",
                "No global options set. Use 'setg <key> <value>' to set one.".dimmed()
            );
            return;
        }
        println!();
        println!("{}", "Global Options:".bold().underline());
        println!();
        println!("  {:<30} {}", "Key".bold(), "Value".bold());
        println!("  {:<30} {}", "---".dimmed(), "-----".dimmed());
        let mut keys: Vec<_> = opts.keys().collect();
        keys.sort();
        for key in keys {
            if let Some(val) = opts.get(key) {
                println!("  {:<30} {}", key.green(), val);
            }
        }
        println!();
    }
}

pub static GLOBAL_OPTIONS: Lazy<GlobalOptions> = Lazy::new(GlobalOptions::new);
