use std::path::PathBuf;

use colored::Colorize;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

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

/// A single credential entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
        anyhow::anyhow!(
            "creds.json is encrypted; set RUSTSPLOIT_CRED_PASSPHRASE to unlock it"
        )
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
        let entries = if file_path.exists() {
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
                Ok(contents) => match serde_json::from_str::<serde_json::Value>(&contents) {
                    Ok(value)
                        if value
                            .get("encrypted")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false) =>
                    {
                        match decrypt_creds_envelope(
                            &value,
                            passphrase.as_ref().map(|p| p.as_str()),
                        ) {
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
                            if let Err(e) = std::fs::copy(&file_path, &backup) {
                                eprintln!("[!] Failed to backup corrupted creds.json: {}", e);
                            } else {
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    if let Err(e) = std::fs::set_permissions(
                                        &backup,
                                        std::fs::Permissions::from_mode(0o600),
                                    ) {
                                        eprintln!(
                                            "[!] Failed to tighten creds.json.bak perms: {}",
                                            e
                                        );
                                    }
                                }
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
                        if let Err(e) = std::fs::copy(&file_path, &backup) {
                            eprintln!("[!] Failed to backup corrupted creds.json: {}", e);
                        } else {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                if let Err(e) = std::fs::set_permissions(
                                    &backup,
                                    std::fs::Permissions::from_mode(0o600),
                                ) {
                                    eprintln!("[!] Failed to tighten creds.json.bak perms: {}", e);
                                }
                            }
                        }
                        Vec::new()
                    }
                },
                Err(e) => {
                    // Read errors here are typically EACCES/EIO — back up the
                    // unreadable file so we don't silently overwrite a user's
                    // creds with an empty store.
                    eprintln!("[!] Failed to read creds.json: {}. Preserving original.", e);
                    let backup = file_path.with_extension("json.unreadable");
                    if let Err(e) = std::fs::rename(&file_path, &backup) {
                        eprintln!("[!] Rename failed: {}", e);
                    }
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        Self {
            entries: RwLock::new(entries),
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
        let service = crate::utils::scrub_stored_text(cred.service);
        let source_module = crate::utils::scrub_stored_text(cred.source_module);
        let username = cred.username.to_string();
        let secret = cred.secret.to_string();
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        // P1-1: hold the write lock across the disk save. Previous code
        // released the lock before calling `save_locked`, letting two
        // concurrent writers land disk writes in the wrong order — disk
        // and in-memory state could diverge after restart.
        {
            let mut entries = self.entries.write().await;
            // Dedup: re-running a brute against the same target shouldn't append
            // an identical row each time. If the exact same credential tuple
            // already exists, refresh its timestamp + valid flag and return its
            // id instead of pushing a duplicate.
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
                let snapshot = entries.clone();
                if !self.save_locked(&snapshot).await {
                    if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
                        e.timestamp = prev_ts;
                        e.valid = prev_valid;
                    }
                    return None;
                }
                return Some(id);
            }
            // Runaway-entry cap, re-checked under the write lock.
            if entries.len() >= Self::MAX_CRED_ENTRIES {
                eprintln!(
                    "[!] Credential store full ({} entries) — clear creds before adding more",
                    Self::MAX_CRED_ENTRIES
                );
                return None;
            }
            let id = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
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
            let snapshot = entries.clone();
            if !self.save_locked(&snapshot).await {
                entries.pop();
                return None;
            }
            Some(id)
        }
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
        // P1-1: same lock-during-save fix as `add()`. Holding the write
        // lock through the disk write keeps in-memory and on-disk state in
        // agreement under concurrent ops.
        let mut entries = self.entries.write().await;
        let prev = entries.clone();
        entries.retain(|e| e.id != id);
        if entries.len() < prev.len() {
            let snapshot = entries.clone();
            if !self.save_locked(&snapshot).await {
                *entries = prev;
                return false;
            }
            return true;
        }
        false
    }

    /// Mark a credential valid/invalid by id (e.g. after a re-test shows the
    /// password was rotated). Returns true if the id was found. This is what
    /// makes the valid/invalid column shown by `display`/CSV actually settable.
    pub async fn set_valid(&self, id: &str, valid: bool) -> bool {
        let mut entries = self.entries.write().await;
        if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
            let prev = e.valid;
            e.valid = valid;
            let snapshot = entries.clone();
            if !self.save_locked(&snapshot).await {
                if let Some(e) = entries.iter_mut().find(|e| e.id == id) {
                    e.valid = prev;
                }
                return false;
            }
            true
        } else {
            false
        }
    }

    /// Clear all credentials.
    pub async fn clear(&self) {
        let mut entries = self.entries.write().await;
        let prev = entries.clone();
        entries.clear();
        if !self.save_locked(&entries).await {
            *entries = prev;
        }
    }

    async fn save_locked(&self, entries: &[CredEntry]) -> bool {
        if let Some(ref reason) = self.persist_disabled_reason {
            eprintln!("[!] Refusing to persist credentials: {reason}");
            return false;
        }
        let write_res = match self.passphrase.as_ref() {
            Some(pass) => match encrypt_creds_envelope(entries, pass.as_str()) {
                Ok(bytes) => crate::utils::persistence::atomic_write(&self.file_path, &bytes).await,
                Err(e) => Err(e),
            },
            None => crate::utils::persistence::atomic_write_json(&self.file_path, &entries).await,
        };
        if let Err(e) = write_res {
            eprintln!("[!] Failed to persist credentials: {e:#}");
            return false;
        }
        true
    }

    /// Display all credentials in a formatted table.
    pub async fn display(&self) {
        let entries = self.list().await;
        if entries.is_empty() {
            println!(
                "{}",
                "No credentials stored. Use 'creds add' to add one.".dimmed()
            );
            return;
        }
        println!();
        println!(
            "{}",
            format!("Credentials ({} total):", entries.len())
                .bold()
                .underline()
        );
        println!();
        println!(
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
        println!("  {}", "-".repeat(100).dimmed());
        for e in &entries {
            let valid_str = if e.valid { "yes".green() } else { "no".red() };
            // Scrub control/ANSI sequences only on display so the stored
            // credential stays an exact byte-for-byte match.
            let safe_user = crate::utils::scrub_stored_text(&e.username);
            let safe_secret = crate::utils::scrub_stored_text(&e.secret);
            println!(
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
        println!();
    }

    /// Display search results.
    pub fn display_results(&self, results: &[CredEntry]) {
        if results.is_empty() {
            println!("{}", "No matching credentials found.".dimmed());
            return;
        }
        println!();
        println!(
            "{}",
            format!("Found {} credential(s):", results.len()).bold()
        );
        println!();
        for e in results {
            println!(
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
        println!();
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
