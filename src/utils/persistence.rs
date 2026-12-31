// src/utils/persistence.rs
//
// Shared JSON file persistence helpers: atomic write + corruption-safe load.
// Eliminates ~320 lines of duplicated boilerplate across cred_store, loot,
// global_options, workspace, and export.

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Atomically write JSON-serializable data to `path`.
/// Writes to a unique `<path>.tmp.<pid>.<seq>` with `O_EXCL` + `O_NOFOLLOW` +
/// mode `0o600`, `sync_all()`s, then renames into place. Removes the temp file
/// on failure.
pub(crate) async fn atomic_write_json<T: Serialize>(path: &Path, data: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(data).context("serializing JSON")?;
    atomic_write(path, json.as_bytes()).await
}

/// Write `data` to `path` through an `O_EXCL` temp file created with mode
/// `0o600`, then rename over the target.
///
/// `O_EXCL` means the open FAILS if the temp name already exists instead of
/// silently truncating it: with plain `create(true).truncate(true)` a
/// pre-existing/symlinked temp path (left over from an earlier crash, or
/// planted by another user) gets truncate-written, which both loses data and
/// lets an attacker redirect the write. Combined with `.mode(0o600)` the new
/// file is never visible at a world-readable mode, so a secret-bearing store
/// has no truncate-then-chmod window.
///
/// `O_NOFOLLOW` additionally refuses a temp path whose final component is a
/// symlink, so a symlink raced into place cannot redirect the write into a
/// privileged path. Cleans up the temp file on any write/sync/rename failure.
pub(crate) async fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            tokio::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(parent)
                .await
                .context("creating parent directory")?;
        }
        #[cfg(not(unix))]
        tokio::fs::create_dir_all(parent)
            .await
            .context("creating parent directory")?;
    }
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut unique;
    let mut file;
    let mut attempts = 0u32;
    loop {
        unique = tmp_path_for(path);
        attempts = attempts.saturating_add(1);
        match opts.open(&unique).await {
            Ok(f) => {
                file = f;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => continue,
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("creating temp file '{}'", unique.display())));
            }
        }
    }
    let write_res: Result<()> = async {
        tokio::io::AsyncWriteExt::write_all(&mut file, data)
            .await
            .with_context(|| format!("writing temp file '{}'", unique.display()))?;
        // Flush to disk before the rename so a crash cannot leave the target
        // pointing at a file whose contents were never persisted. If the flush
        // fails we must NOT rename: propagate and leave the previous target intact.
        file.sync_all()
            .await
            .with_context(|| format!("syncing temp file '{}'", unique.display()))?;
        drop(file);
        tokio::fs::rename(&unique, path)
            .await
            .with_context(|| format!("renaming '{}' into place", unique.display()))?;
        Ok(())
    }
    .await;
    if write_res.is_err()
        && let Err(rm_err) = tokio::fs::remove_file(&unique).await
        && rm_err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::debug!(
            "failed to remove temp file '{}' after failed write: {}",
            unique.display(),
            rm_err
        );
    }
    write_res
}

/// Synchronous counterpart to [`atomic_write`] for sync helpers (payload
/// writers, local key caches, tests) that cannot `.await`.
///
/// Creates parent directories (`0o700` on Unix), writes to a unique sibling
/// temp file opened with `O_EXCL` + `O_NOFOLLOW` + mode `0o600`, syncs to
/// disk, and atomically renames over `path`. Cleans up the temp file on error.
pub(crate) fn atomic_write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            builder.mode(0o700);
        }
        builder
            .create(parent)
            .context("creating parent directory")?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut unique;
    let mut file;
    let mut attempts = 0u32;
    loop {
        unique = tmp_path_for(path);
        attempts = attempts.saturating_add(1);
        match opts.open(&unique) {
            Ok(f) => {
                file = f;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => continue,
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("creating temp file '{}'", unique.display())));
            }
        }
    }
    let write_res: Result<()> = (|| {
        file.write_all(data)
            .with_context(|| format!("writing temp file '{}'", unique.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing temp file '{}'", unique.display()))?;
        drop(file);
        std::fs::rename(&unique, path)
            .with_context(|| format!("renaming '{}' into place", unique.display()))?;
        Ok(())
    })();
    if write_res.is_err()
        && let Err(rm_err) = std::fs::remove_file(&unique)
        && rm_err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::debug!(
            "failed to remove temp file '{}' after failed write: {}",
            unique.display(),
            rm_err
        );
    }
    write_res
}

/// A per-call unique temp path for `path`, so two concurrent writers never
/// open the same file (which `O_EXCL` — correctly — rejects).
fn tmp_path_for(path: &Path) -> PathBuf {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Append the suffix to the FULL path (not `with_extension`, which would
    // drop the `.json` the caller needs back after the rename).
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".tmp.{}.{}", std::process::id(), seq));
    PathBuf::from(name)
}
