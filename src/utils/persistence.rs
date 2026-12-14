// src/utils/persistence.rs
//
// Shared JSON file persistence helpers: atomic write + corruption-safe load.
// Eliminates ~320 lines of duplicated boilerplate across cred_store, loot,
// global_options, workspace, and export.

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Atomically write JSON-serializable data to `path`.
/// Writes to a unique `<path>.tmp.<pid>.<seq>`, then renames to `path`.
///
/// The temp name must be UNIQUE per writer: a deterministic temp path means
/// two concurrent writers open the same file with `truncate(true)` and
/// interleave their bytes, producing a file that contains a mix of two JSON
/// documents. The next load then reports the file as corrupt and silently
/// discards every setting the operator had configured.
pub async fn atomic_write_json<T: Serialize>(path: &Path, data: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .context("creating parent directory")?;
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
    let json = serde_json::to_string_pretty(data).context("serializing JSON")?;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp).await.context("opening temp file")?;
    tokio::io::AsyncWriteExt::write_all(&mut file, json.as_bytes())
        .await
        .context("writing temp file")?;
    // Flush to disk before the rename so a crash cannot leave the target
    // pointing at a file whose contents were never persisted. If the flush
    // fails we must NOT rename: propagate and leave the previous target intact.
    file.sync_all().await.context("syncing temp file to disk")?;
    drop(file);
    tokio::fs::rename(&tmp, path)
        .await
        .context("renaming temp file")?;
    Ok(())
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
/// privileged path.
///
/// Use this for stores whose TEMP path is reused (unique-per-writer names are
/// still required — see `tmp_path_for`); `atomic_write_json` keeps its
/// truncating open for paths whose temp name is per-call unique.
pub async fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .context("creating parent directory")?;
    }
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let unique = tmp_path_for(path);
    let mut file = opts
        .open(&unique)
        .await
        .with_context(|| format!("creating temp file '{}'", unique.display()))?;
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
