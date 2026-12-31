use std::path::PathBuf;

use colored::Colorize;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

/// Type of credential stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CredType {
    Password,
    Hash,
    Key,
    Token,
}

impl std::fmt::Display for CredType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CredType::Password => write!(f, "password"),
            CredType::Hash => write!(f, "hash"),
            CredType::Key => write!(f, "key"),
            CredType::Token => write!(f, "token"),
        }
    }
}

/// A single credential entry. Manual `Debug` redacts `secret` so `{:?}`
/// logging or error formatting never leaks plaintext passwords/keys/tokens.
#[derive(Clone, Serialize, Deserialize)]
pub struct CredEntry {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub service: String,
    pub username: String,
    pub secret: String,
    pub cred_type: CredType,
    pub source_module: String,
    pub timestamp: String,
    pub valid: bool,
}

impl std::fmt::Debug for CredEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredEntry")
            .field("id", &self.id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("service", &self.service)
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .field("cred_type", &self.cred_type)
            .field("source_module", &self.source_module)
            .field("timestamp", &self.timestamp)
            .field("valid", &self.valid)
            .finish()
    }
}

/// Parameters for adding a new credential.
pub struct NewCred<'a> {
    pub host: &'a str,
    pub port: u16,
    pub service: &'a str,
    pub username: &'a str,
    pub secret: &'a str,
    pub cred_type: CredType,
    pub source_module: &'a str,
}

/// Credential store backed by a JSON file (optionally encrypted at rest with
/// Argon2id + ChaCha20-Poly1305 when `RUSTSPLOIT_CRED_PASSPHRASE` is set).
pub struct CredStore {
    entries: RwLock<Vec<CredEntry>>,
    /// Serializes mutate+save transactions so concurrent writers land on disk
    /// in order while readers (`list`/`search`) are NOT blocked across CPU-heavy
    /// Argon2id encryption and disk I/O.
    save_lock: Mutex<()>,
    file_path: PathBuf,
    passphrase: Option<zeroize::Zeroizing<String>>,
    /// When `Some`, persistence is refused (e.g. `$HOME` unset, or an encrypted
    /// store could not be unlocked — never silently overwrite it).
    persist_disabled_reason: Option<String>,
}

const CRED_ENC_VERSION: &str = "rustsploit-creds-v1";

fn env_store_passphrase() -> Option<zeroize::Zeroizing<String>> {
    match std::env::var("RUSTSPLOIT_CRED_PASSPHRASE") {
        Ok(v) if !v.trim().is_empty() => Some(zeroize::Zeroizing::new(v)),
        Ok(_) => None,
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => {
            eprintln!("[!] Warning: RUSTSPLOIT_CRED_PASSPHRASE unreadable: {e}");
            None
        }
    }
}

fn encrypt_creds_envelope(entries: &[CredEntry], passphrase: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    use chacha20poly1305::{
        ChaCha20Poly1305,
        aead::{Aead, KeyInit, Payload},
    };
    use rand::RngExt;
    let b64 = base64::engine::general_purpose::STANDARD;
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(entries)?);
    let mut salt = [0u8; 32];
    rand::rng().fill(&mut salt);
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill(&mut nonce_bytes);
    let key = crate::pq_channel::derive_passphrase_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce: chacha20poly1305::Nonce = nonce_bytes.into();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: CRED_ENC_VERSION.as_bytes(),
            },
        )
        .map_err(|e| anyhow::anyhow!("credential store encryption failed: {e}"))?;
    let envelope = serde_json::json!({
        "encrypted": true,
        "version": CRED_ENC_VERSION,
        "argon2_salt": b64.encode(salt),
        "nonce": b64.encode(nonce_bytes),
        "ciphertext": b64.encode(ciphertext),
    });
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

fn decrypt_creds_envelope(
    envelope: &serde_json::Value,
    passphrase: Option<&str>,
) -> anyhow::Result<Vec<CredEntry>> {
    use base64::Engine;
    use chacha20poly1305::{
        ChaCha20Poly1305,
        aead::{Aead, KeyInit, Payload},
    };
    let pass = passphrase.ok_or_else(|| {
        anyhow::anyhow!("creds.json is encrypted; set RUSTSPLOIT_CRED_PASSPHRASE to unlock it")
    })?;
    let version = envelope
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if version != CRED_ENC_VERSION {
        anyhow::bail!("unsupported encrypted creds.json version '{}'", version);
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let salt_vec = b64.decode(
        envelope
            .get("argon2_salt")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing argon2_salt in encrypted creds.json"))?,
    )?;
    let salt: [u8; 32] = salt_vec
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("invalid salt length ({} bytes)", v.len()))?;
    let nonce_vec = b64.decode(
        envelope
            .get("nonce")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing nonce in encrypted creds.json"))?,
    )?;
    let nonce_arr: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("invalid nonce length ({} bytes)", v.len()))?;
    let ciphertext = b64.decode(
        envelope
            .get("ciphertext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing ciphertext in encrypted creds.json"))?,
    )?;
    let key = crate::pq_channel::derive_passphrase_key(pass, &salt)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce: chacha20poly1305::Nonce = nonce_arr.into();
    let plaintext = zeroize::Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: CRED_ENC_VERSION.as_bytes(),
                },
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to decrypt creds.json (wrong passphrase or tampered file): {e:?}"
                )
            })?,
    );
    Ok(serde_json::from_slice(plaintext.as_slice())?)
}

fn write_cred_backup_0600_sync(backup: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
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

impl CredStore {
    fn new() -> Self {
        match crate::config::rustsploit_home_dir() {
            Ok(base) => Self::with_base_dir(base),
            Err(e) => {
                eprintln!(
                    "[!] Credential store running in-memory only (disk writes disabled): {e}"
                );
                Self {
                    entries: RwLock::new(Vec::new()),
                    save_lock: Mutex::new(()),
                    file_path: PathBuf::new(),
                    passphrase: env_store_passphrase(),
                    persist_disabled_reason: Some(e.to_string()),
                }
            }
        }
    }

    /// Create a credential store under a custom base directory.
    pub(crate) fn with_base_dir(base: PathBuf) -> Self {
        Self::with_base_dir_and_passphrase(base, env_store_passphrase())
    }

    /// Create a credential store with an explicit optional at-rest passphrase.
    pub(crate) fn with_base_dir_and_passphrase(
        base: PathBuf,
        passphrase: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        let file_path = base.join("creds.json");
        let mut persist_disabled_reason: Option<String> = None;

        // Synchronous load at init time (refusing symlinks via O_NOFOLLOW).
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
        let entries = match read_res {
            Ok(contents) => match serde_json::from_str::<serde_json::Value>(&contents) {
                Ok(value)
                    if value
                        .get("encrypted")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false) =>
                {
                    match decrypt_creds_envelope(&value, passphrase.as_ref().map(|p| p.as_str())) {
                        Ok(data) => data,
                        Err(e) => {
                            eprintln!(
                                "[!] Error: {e}. Refusing to overwrite encrypted creds.json."
                            );
                            persist_disabled_reason = Some(e.to_string());
                            Vec::new()
                        }
                    }
                }
                Ok(value) => match serde_json::from_value::<Vec<CredEntry>>(value) {
                    Ok(data) => {
                        if passphrase.is_some() && !data.is_empty() {
                            eprintln!(
                                "[*] Loaded legacy plaintext creds.json; next save will encrypt it."
                            );
                        }
                        data
                    }
                    Err(e) => {
                        eprintln!(
                            "[!] Warning: creds.json is corrupted ({}). Starting fresh.",
                            e
                        );
                        let backup = file_path.with_extension("json.bak");
                        if let Err(be) = write_cred_backup_0600_sync(&backup, contents.as_bytes()) {
                            eprintln!("[!] Failed to backup corrupted creds.json: {}", be);
                        }
                        Vec::new()
                    }
                },
                Err(e) => {
                    eprintln!(
                        "[!] Warning: creds.json is corrupted ({}). Starting fresh.",
                        e
                    );
                    let backup = file_path.with_extension("json.bak");
                    if let Err(be) = write_cred_backup_0600_sync(&backup, contents.as_bytes()) {
                        eprintln!("[!] Failed to backup corrupted creds.json: {}", be);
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
                        "[!] Refusing to open symlinked creds.json: {}. Persistence disabled.",
                        e
                    );
                    persist_disabled_reason = Some(format!("creds.json is a symlink: {e}"));
                } else {
                    // Read errors here are typically EACCES/EIO — back up the
                    // unreadable file so we don't silently overwrite a user's
                    // creds with an empty store. If rename fails, disable
                    // persistence so the next add() never clobbers the original.
                    eprintln!("[!] Failed to read creds.json: {}. Preserving original.", e);
                    let backup = file_path.with_extension("json.unreadable");
                    if let Err(re) = std::fs::rename(&file_path, &backup) {
                        eprintln!("[!] Rename failed ({}); disabling persistence.", re);
                        persist_disabled_reason = Some(format!(
                            "unreadable creds.json could not be moved aside: {re}"
                        ));
                    }
                }
                Vec::new()
            }
        };

        Self {
            entries: RwLock::new(entries),
            save_lock: Mutex::new(()),
            file_path,
            passphrase,
            persist_disabled_reason,
        }
    }

    /// Maximum length for credential fields to prevent memory abuse.
    const MAX_FIELD_LEN: usize = 4096;

    /// Runaway-entry cap (mirrors loot's `MAX_LOOT_ENTRIES`) so a buggy loop
    /// can't grow the store unbounded.
    const MAX_CRED_ENTRIES: usize = 100_000;

    /// Add a credential. Returns `Some(id)` on success, `None` on validation failure.
    pub async fn add(&self, cred: NewCred<'_>) -> Option<String> {
        // Input validation. Bound EVERY free-text field, not just host/secret/
        // username — `service` and `source_module` can carry attacker-influenced
        // banner text, and leaving them unbounded defeats the memory-abuse guard
        // this cap is here to provide.
        if cred.host.is_empty() || cred.host.len() > Self::MAX_FIELD_LEN {
            return None;
        }
        if cred.secret.len() > Self::MAX_FIELD_LEN
            || cred.username.len() > Self::MAX_FIELD_LEN
            || cred.service.len() > Self::MAX_FIELD_LEN
            || cred.source_module.len() > Self::MAX_FIELD_LEN
        {
            return None;
        }
        // Scrub control/ANSI bytes from host + non-secret metadata before
        // storage so a credential captured from a hostile banner can't inject
        // terminal escapes on `creds list` / CSV export — matching loot and the
        // workspace. `username`/`secret` are kept verbatim so the stored
        // credential stays an exact match for the real one.
        let host = crate::utils::scrub_stored_text(cred.host);
        if host.trim().is_empty() {
            return None;
        }
        let service = crate::utils::scrub_stored_text(cred.service);
        let source_module = crate::utils::scrub_stored_text(cred.source_module);
        let username = cred.username.to_string();
        let secret = cred.secret.to_string();
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

        let save_guard = self.save_lock.lock().await;
        // Take the write lock only for the in-memory update, release it before
        // running Argon2id / disk I/O (serialized by `save_lock`), and roll
        // back under `save_lock` if persistence fails.
        enum Action {
            Updated {
                id: String,
                prev_ts: String,
                prev_valid: bool,
                snapshot: Vec<CredEntry>,
            },
            Inserted {
                id: String,
                snapshot: Vec<CredEntry>,
            },
        }
        let action = {
            let mut entries = self.entries.write().await;
            if let Some(existing) = entries.iter_mut().find(|e| {
                e.host == host
                    && e.port == cred.port
                    && e.service == service
                    && e.username == username
                    && e.secret == secret
            }) {
                let prev_ts = existing.timestamp.clone();
                let prev_valid = existing.valid;
                let id = existing.id.clone();
                existing.timestamp = now;
                existing.valid = true;
                Action::Updated {
                    id,
                    prev_ts,
                    prev_valid,
                    snapshot: entries.clone(),
                }
            } else {
                if entries.len() >= Self::MAX_CRED_ENTRIES {
                    crate::meprintln!(
                        "[!] Credential store full ({} entries) — clear creds before adding more",
                        Self::MAX_CRED_ENTRIES
                    );
                    drop(save_guard);
                    return None;
                }
                let raw_uuid = uuid::Uuid::new_v4().simple().to_string();
                let id = raw_uuid.get(..16).unwrap_or(&raw_uuid).to_string();
                entries.push(CredEntry {
                    id: id.clone(),
                    host,
                    port: cred.port,
                    service,
                    username,
                    secret,
                    cred_type: cred.cred_type,
                    source_module,
                    timestamp: now,
                    valid: true,
                });
                Action::Inserted {
                    id,
                    snapshot: entries.clone(),
                }
            }
        };

        let result = match action {
            Action::Updated {
                id,
                prev_ts,
                prev_valid,
                snapshot,
            } => {
                if !self.save_locked(snapshot).await {
                    let mut entries = self.entries.write().await;
                    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
                        e.timestamp = prev_ts;
                        e.valid = prev_valid;
                    }
                    None
                } else {
                    Some(id)
                }
            }
            Action::Inserted { id, snapshot } => {
                if !self.save_locked(snapshot).await {
                    let mut entries = self.entries.write().await;
                    entries.retain(|e| e.id != id);
                    None
                } else {
                    Some(id)
                }
            }
        };
        drop(save_guard);
        result
    }

    /// List all credentials.
    pub async fn list(&self) -> Vec<CredEntry> {
        self.entries.read().await.clone()
    }

    /// Search credentials by host.
    pub async fn search(&self, query: &str) -> Vec<CredEntry> {
        let q = query.to_lowercase();
        self.list()
            .await
            .into_iter()
            .filter(|e| {
                e.host.to_lowercase().contains(&q)
                    || e.service.to_lowercase().contains(&q)
                    || e.username.to_lowercase().contains(&q)
            })
            .collect()
    }

    /// Delete a credential by ID.
    pub async fn delete(&self, id: &str) -> bool {
        let save_guard = self.save_lock.lock().await;
        let (prev, snapshot) = {
            let mut entries = self.entries.write().await;
            let prev = entries.clone();
            entries.retain(|e| e.id != id);
            if entries.len() == prev.len() {
                drop(entries);
                drop(save_guard);
                return false;
            }
            (prev, entries.clone())
        };
        let ok = if !self.save_locked(snapshot).await {
            let mut entries = self.entries.write().await;
            *entries = prev;
            false
        } else {
            true
        };
        drop(save_guard);
        ok
    }

    /// Mark a credential valid/invalid by id (e.g. after a re-test shows the
    /// password was rotated). Returns true if the id was found and persisted.
    pub async fn set_valid(&self, id: &str, valid: bool) -> bool {
        let save_guard = self.save_lock.lock().await;
        let (prev, snapshot) = {
            let mut entries = self.entries.write().await;
            if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
                let prev = e.valid;
                e.valid = valid;
                (prev, entries.clone())
            } else {
                drop(entries);
                drop(save_guard);
                return false;
            }
        };
        let ok = if !self.save_locked(snapshot).await {
            let mut entries = self.entries.write().await;
            if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
                e.valid = prev;
            }
            false
        } else {
            true
        };
        drop(save_guard);
        ok
    }

    /// Clear all credentials. Returns `true` if cleared and persisted, `false`
    /// if persistence failed (in-memory state is rolled back on failure).
    pub async fn clear(&self) -> bool {
        let save_guard = self.save_lock.lock().await;
        let prev = {
            let mut entries = self.entries.write().await;
            let prev = entries.clone();
            entries.clear();
            prev
        };
        let ok = if !self.save_locked(Vec::new()).await {
            let mut entries = self.entries.write().await;
            *entries = prev;
            false
        } else {
            true
        };
        drop(save_guard);
        ok
    }

    async fn save_locked(&self, entries: Vec<CredEntry>) -> bool {
        if let Some(ref reason) = self.persist_disabled_reason {
            crate::meprintln!("[!] Refusing to persist credentials: {reason}");
            return false;
        }
        let write_res = match self.passphrase.as_ref() {
            Some(pass) => {
                // Run CPU-intensive Argon2id KDF + AEAD encryption off the Tokio
                // worker pool so credential saves never stall concurrent tasks.
                let pass_clone = pass.clone();
                let enc_res = tokio::task::spawn_blocking(move || {
                    encrypt_creds_envelope(&entries, pass_clone.as_str())
                })
                .await;
                match enc_res {
                    Ok(Ok(bytes)) => {
                        crate::utils::persistence::atomic_write(&self.file_path, &bytes).await
                    }
                    Ok(Err(e)) => Err(e),
                    Err(e) => Err(anyhow::anyhow!("credential encryption task panicked: {e}")),
                }
            }
            None => crate::utils::persistence::atomic_write_json(&self.file_path, &entries).await,
        };
        if let Err(e) = write_res {
            crate::meprintln!("[!] Failed to persist credentials: {e:#}");
            return false;
        }
        true
    }

    /// Display all credentials in a formatted table.
    pub async fn display(&self) {
        let entries = self.list().await;
        if entries.is_empty() {
            crate::mprintln!(
                "{}",
                "No credentials stored. Use 'creds add' to add one.".dimmed()
            );
            return;
        }
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!("Credentials ({} total):", entries.len())
                .bold()
                .underline()
        );
        crate::mprintln!();
        crate::mprintln!(
            "  {:<10} {:<18} {:<6} {:<10} {:<16} {:<20} {:<10} {}",
            "ID".bold(),
            "Host".bold(),
            "Port".bold(),
            "Service".bold(),
            "Username".bold(),
            "Secret".bold(),
            "Type".bold(),
            "Valid".bold()
        );
        crate::mprintln!("  {}", "-".repeat(100).dimmed());
        for e in &entries {
            let valid_str = if e.valid { "yes".green() } else { "no".red() };
            // Scrub control/ANSI sequences only on display so the stored
            // credential stays an exact byte-for-byte match.
            let safe_user = crate::utils::scrub_stored_text(&e.username);
            let safe_secret = crate::utils::scrub_stored_text(&e.secret);
            crate::mprintln!(
                "  {:<10} {:<18} {:<6} {:<10} {:<16} {:<20} {:<10} {}",
                e.id,
                e.host,
                e.port,
                e.service,
                safe_user,
                if safe_secret.chars().count() > 18 {
                    format!("{}...", safe_secret.chars().take(15).collect::<String>())
                } else {
                    safe_secret
                },
                e.cred_type,
                valid_str
            );
        }
        crate::mprintln!();
    }

    /// Display search results.
    pub fn display_results(&self, results: &[CredEntry]) {
        if results.is_empty() {
            crate::mprintln!("{}", "No matching credentials found.".dimmed());
            return;
        }
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!("Found {} credential(s):", results.len()).bold()
        );
        crate::mprintln!();
        for e in results {
            crate::mprintln!(
                "  [{}] {}@{}:{} ({}) - {} [{}]",
                e.id.yellow(),
                crate::utils::scrub_stored_text(&e.username).green(),
                e.host,
                e.port,
                e.service,
                e.cred_type,
                if e.valid {
                    "valid".green()
                } else {
                    "invalid".red()
                }
            );
        }
        crate::mprintln!();
    }
}

pub static CRED_STORE: Lazy<CredStore> = Lazy::new(CredStore::new);

/// Convenience function for modules to store a discovered credential.
/// Routes through the tenant registry when in a tenant context (API mode).
pub async fn store_credential(cred: NewCred<'_>) -> Option<String> {
    let s = crate::tenant::resolve();
    s.cred_store().add(cred).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn encrypted_store_round_trips_and_refuses_overwrite_on_wrong_key() {
        let dir = std::env::temp_dir().join(format!(
            "rustsploit-cred-enc-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let pass = Some(zeroize::Zeroizing::new("test-passphrase-123".to_string()));
        let store = CredStore::with_base_dir_and_passphrase(dir.clone(), pass.clone());
        let id = store
            .add(NewCred {
                host: "192.0.2.10",
                port: 22,
                service: "ssh",
                username: "admin",
                secret: "s3cr3t!",
                cred_type: CredType::Password,
                source_module: "unit_test",
            })
            .await;
        assert!(id.is_some()); // audit-allow: test

        let raw = std::fs::read_to_string(dir.join("creds.json"))
            .unwrap_or_else(|e| panic!("read encrypted creds: {e}")); // audit-allow: test
        assert!(raw.contains("\"encrypted\": true")); // audit-allow: test
        assert!(!raw.contains("s3cr3t!")); // audit-allow: test

        let unlocked = CredStore::with_base_dir_and_passphrase(dir.clone(), pass);
        let listed = unlocked.list().await;
        assert_eq!(listed.len(), 1); // audit-allow: test
        assert_eq!(listed[0].secret, "s3cr3t!"); // audit-allow: test

        let wrong = CredStore::with_base_dir_and_passphrase(
            dir.clone(),
            Some(zeroize::Zeroizing::new("wrong-passphrase".to_string())),
        );
        assert!(wrong.persist_disabled_reason.is_some()); // audit-allow: test
        let rejected = wrong
            .add(NewCred {
                host: "192.0.2.11",
                port: 22,
                service: "ssh",
                username: "root",
                secret: "nope",
                cred_type: CredType::Password,
                source_module: "unit_test",
            })
            .await
            .is_none();
        assert!(rejected); // audit-allow: test

        if let Err(e) = std::fs::remove_dir_all(&dir)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("cleanup failed for {}: {e}", dir.display());
        }
    }
}
