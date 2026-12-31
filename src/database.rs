//! SQLite host/service/credential store.
//!
//! NOTE (verified): this API is currently UNWIRED — nothing outside this
//! module calls `Database`/`open_default` (engagement state lives in
//! `workspace`/`cred_store`, and `CredStore` supports encrypted storage via
//! `RUSTSPLOIT_CRED_PASSPHRASE`). Kept compiling and hardened (FK on, symlink
//! refusal, 0600 file, no `.` fallback when `$HOME` is unset) rather than
//! deleted, since removal needs the `main.rs` `mod database;` declaration
//! dropped by its owner.

use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::sync::Mutex;

pub struct Database {
    #[cfg(feature = "db")]
    conn: rusqlite::Connection,
}

impl Database {
    #[cfg(feature = "db")]
    pub fn open(path: &std::path::Path) -> Result<Self> {
        // Pre-open/create with O_NOFOLLOW + mode 0o600 before handing the path
        // to rusqlite so there is no symlink TOCTOU window and the credentials
        // database is never created world-readable (0644). Tighten permissions
        // via the open file descriptor (`fchmod`) rather than a path-based call.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(crate::native::io::O_NOFOLLOW)
                .open(path)
                .with_context(|| {
                    format!(
                        "refusing to open sqlite database {} (symlink or inaccessible)",
                        path.display()
                    )
                })?;
            let meta = file
                .metadata()
                .with_context(|| format!("fstat sqlite database {}", path.display()))?;
            if !meta.is_file() {
                anyhow::bail!(
                    "refusing to open non-regular sqlite database: {}",
                    path.display()
                );
            }
            if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                crate::meprintln!(
                    "[!] Could not tighten permissions on {} to 0600: {e}",
                    path.display()
                );
            }
            drop(file);
        }
        #[cfg(not(unix))]
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!(
                    "refusing to open sqlite database through symlink: {}",
                    path.display()
                );
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(anyhow::Error::from(e))
                    .with_context(|| format!("stat sqlite database {}", path.display()));
            }
        }
        let conn = rusqlite::Connection::open(path).context("failed to open sqlite database")?;
        // Foreign keys are OFF by SQLite default: without this pragma the
        // services.host_id REFERENCES was decorative and REPLACE-ing a host
        // orphaned its services. Enable per connection, before any writes.
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .context("enabling sqlite foreign_keys pragma")?;
        let db = Self { conn };
        db.init_tables()?;
        Ok(db)
    }

    #[cfg(not(feature = "db"))]
    pub fn open(path: &std::path::Path) -> Result<Self> {
        tracing::trace!(
            "db open requested for {} (db feature disabled)",
            path.display()
        );
        anyhow::bail!("database support not compiled (enable 'db' feature)");
    }

    #[cfg(feature = "db")]
    fn init_tables(&self) -> Result<()> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL UNIQUE,
                hostname TEXT,
                os TEXT,
                first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS services (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                service TEXT,
                version TEXT,
                FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE,
                UNIQUE(host_id, port, protocol)
            );
            CREATE TABLE IF NOT EXISTS credentials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                port INTEGER,
                service TEXT,
                username TEXT NOT NULL,
                password TEXT,
                source_module TEXT,
                discovered DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_services_host ON services(host_id);
            CREATE INDEX IF NOT EXISTS idx_credentials_host ON credentials(host);",
            )
            .context("initializing sqlite tables")?;
        Ok(())
    }

    #[cfg(feature = "db")]
    pub fn insert_host(&self, ip: &str, hostname: Option<&str>, os: Option<&str>) -> Result<()> {
        // Upsert by ip (the UNIQUE column) instead of INSERT OR REPLACE:
        // REPLACE deletes the conflicting row and inserts a new id, which
        // orphans (or, with FK enforced, violates) its services. Updating in
        // place keeps the host id — and every service pointing at it — alive.
        self.conn
            .execute(
                "INSERT INTO hosts (ip, hostname, os, last_seen) VALUES (?1, ?2, ?3, CURRENT_TIMESTAMP) \
                 ON CONFLICT(ip) DO UPDATE SET \
                     hostname = COALESCE(excluded.hostname, hosts.hostname), \
                     os = COALESCE(excluded.os, hosts.os), \
                     last_seen = CURRENT_TIMESTAMP",
                rusqlite::params![ip, hostname, os],
            )
            .context("insert host")?;
        Ok(())
    }

    #[cfg(not(feature = "db"))]
    pub fn insert_host(&self, ip: &str, hostname: Option<&str>, os: Option<&str>) -> Result<()> {
        tracing::trace!(
            "db insert_host no-op without 'db' feature (ip: {ip}, hostname: {:?}, os: {:?})",
            hostname,
            os
        );
        Ok(())
    }

    #[cfg(feature = "db")]
    pub fn insert_credential(
        &self,
        host: &str,
        port: u16,
        service: &str,
        username: &str,
        password: &str,
        source_module: &str,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO credentials (host, port, service, username, password, source_module) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![host, port, service, username, password, source_module],
            )
            .context("insert credential")?;
        Ok(())
    }

    #[cfg(not(feature = "db"))]
    pub fn insert_credential(
        &self,
        host: &str,
        port: u16,
        service: &str,
        username: &str,
        password: &str,
        source_module: &str,
    ) -> Result<()> {
        // Never log the credential value itself — only its shape.
        tracing::trace!(
            "db insert_credential no-op without 'db' feature (host: {host}, port: {port}, service: {service}, user: {username}, pass len: {}, source: {source_module})",
            password.len()
        );
        Ok(())
    }
}

pub type SharedDb = Arc<Mutex<Database>>;

pub fn open_default() -> Result<SharedDb> {
    let mut path = crate::config::rustsploit_home_dir()?;
    // Owner-only directory: the database inside holds plaintext passwords.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&path)
            .context("create .rustsploit directory")?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(&path).context("create .rustsploit directory")?;
    path.push("rustsploit.db");
    let db = Database::open(&path)?;
    Ok(Arc::new(Mutex::new(db)))
}
