// src/utils/wordlist.rs
//
// On-demand wordlist fetcher + streaming reader for large wordlists.
//
// Two surfaces:
//
//   1. `resolve(name)` — fetches a checksum-pinned wordlist from a known
//      URL into `~/.rustsploit/wordlists/`.
//
//   2. `BatchedReader` — async streaming reader that yields batches of
//      lines without loading the whole file. Use this in place of
//      `crate::utils::load_lines` whenever the wordlist might exceed
//      `STREAMING_THRESHOLD` (currently 16 MiB). `load_lines` is fine for
//      small lists; this is for `rockyou.txt`-class inputs where the whole
//      file in memory is the difference between a 250 MB and 2 GB process.
//
// Modules adopt this incrementally — there is no need to retrofit existing
// `cfg_prompt_existing_file("password_wordlist", …)` calls today.

use anyhow::{Context, Result, anyhow, bail};
use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::AsyncBufReadExt;

const FETCH_TIMEOUT_SECS: u64 = 120;
const MAX_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB hard cap on any one list.

/// A bundled wordlist descriptor. The catalogue lives in `KNOWN_LISTS` below.
struct WordlistSpec {
    /// Logical name used by callers (e.g. `wordlist::resolve("rockyou-top-1k")`).
    name: &'static str,
    /// HTTPS URL to download from. Must point at raw-content (not an HTML page).
    url: &'static str,
    /// SHA-256 of the file contents at `url`. The download is rejected if it
    /// doesn't match — protects against MitM and silent upstream replacement.
    sha256: &'static str,
    /// Local filename to use under `~/.rustsploit/wordlists/`.
    local_name: &'static str,
}

// IMPORTANT: every entry below MUST have a verified SHA-256. Adding an entry
// without a checksum opens an integrity hole. The recommended workflow is:
//
//   curl -L <url> | sha256sum
//
// then paste the digest here. Until a list has a real checksum, leave it out
// — there is no "TODO" placeholder, by design.
// Curated subset of SecLists (https://github.com/danielmiessler/SecLists, MIT).
// Each SHA-256 was computed over the exact raw bytes served from the pinned
// `master` raw URL (the same bytes `verify_sha256` hashes after download).
// Sizes are noted for reference; they are not enforced.
const KNOWN_LISTS: &[WordlistSpec] = &[
    // --- Passwords ---
    WordlistSpec {
        name: "passwords-top-1k",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/Pwdb_top-1000.txt",
        sha256: "9a648a4f30a399af3fed0ff097d7c4f98a73e2e043ba9748d84a1c49f23c0725",
        local_name: "seclists-pwdb-top-1000.txt",
    },
    WordlistSpec {
        name: "passwords-top-10k",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/Pwdb_top-10000.txt",
        sha256: "d9a018818f2357ac34c0534bdfd67826811859ae858bfd6398559085c7f4e925",
        local_name: "seclists-pwdb-top-10000.txt",
    },
    // --- Usernames ---
    WordlistSpec {
        name: "usernames-short",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/top-usernames-shortlist.txt",
        sha256: "dc44775d12dcdb4027017623ffaa935a018944839ce4b204ccb0c6ef566db5dd",
        local_name: "seclists-usernames-shortlist.txt",
    },
    // --- Web content discovery ---
    WordlistSpec {
        name: "web-common",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt",
        sha256: "fc320bacd30d93f5080029912b93667cd739401f81634579a7125fc0c027e6d5",
        local_name: "seclists-web-common.txt",
    },
    WordlistSpec {
        name: "web-raft-small-dirs",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-directories.txt",
        sha256: "06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f",
        local_name: "seclists-raft-small-directories.txt",
    },
    // --- Subdomains (DNS) ---
    WordlistSpec {
        name: "subdomains-top5k",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt",
        sha256: "e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19",
        local_name: "seclists-subdomains-top5000.txt",
    },
];

/// Resolve a logical wordlist name to a path on disk, downloading from the
/// upstream URL if needed. Returns the local path on success.
///
/// Errors:
///   - Unknown name → suggests close matches.
///   - Download failure (timeout, HTTP error, connection refused).
///   - Size cap exceeded (`MAX_BYTES`).
///   - Checksum mismatch — file is deleted and the call fails loudly.
enum VerifyError {
    ChecksumMismatch { expected: String, got: String },
    Io(anyhow::Error),
}

pub(crate) async fn resolve(name: &str) -> Result<PathBuf> {
    let spec = lookup(name)?;
    let dest = wordlist_dir().await?.join(spec.local_name);

    if dest.exists() {
        let check_path = dest.clone();
        let check_hash = spec.sha256.to_string();
        // Keep a typed distinction between a genuine checksum mismatch (delete
        // the corrupt cache entry) and an I/O / permission error (preserve the
        // cached file and surface the read error).
        let verified = tokio::task::spawn_blocking(move || verify_sha256(&check_path, &check_hash))
            .await
            .context("sha256 verify task panicked")?;
        match verified {
            Ok(()) => return Ok(dest),
            Err(VerifyError::Io(e)) => {
                return Err(e.context(format!(
                    "could not verify cached wordlist '{}' — keeping the cached file; retry later",
                    dest.display()
                )));
            }
            Err(VerifyError::ChecksumMismatch { expected, got }) => {
                if let Err(rm) = tokio::fs::remove_file(&dest).await {
                    tracing::warn!("failed to delete corrupt wordlist {:?}: {}", dest, rm);
                }
                anyhow::bail!(
                    "cached wordlist {} failed checksum (expected {}, got {}) — deleted; re-run to re-download",
                    spec.name,
                    expected,
                    got
                );
            }
        }
    }

    download_to(&dest, spec).await?;
    Ok(dest)
}

/// List the names of every wordlist this build knows about.
pub(crate) fn catalogue() -> Vec<&'static str> {
    KNOWN_LISTS.iter().map(|w| w.name).collect()
}

// ----------------------------------------------------------------------------
// Internals
// ----------------------------------------------------------------------------

fn lookup(name: &str) -> Result<&'static WordlistSpec> {
    if let Some(spec) = KNOWN_LISTS.iter().find(|w| w.name == name) {
        return Ok(spec);
    }
    let close: Vec<&str> = KNOWN_LISTS
        .iter()
        .map(|w| w.name)
        .filter(|n| strsim::levenshtein(n, name) <= 3)
        .collect();
    if close.is_empty() {
        let available = catalogue().join(", ");
        Err(anyhow!(
            "unknown wordlist '{}' (available: {})",
            name,
            available
        ))
    } else {
        Err(anyhow!(
            "unknown wordlist '{}'; closest matches: {}",
            name,
            close.join(", ")
        ))
    }
}

async fn wordlist_dir() -> Result<PathBuf> {
    let home =
        home::home_dir().ok_or_else(|| anyhow!("cannot resolve $HOME for wordlist cache"))?;
    let dir = home.join(".rustsploit").join("wordlists");
    tokio::fs::create_dir_all(&dir)
        .await
        .with_context(|| format!("failed to create {}", dir.display()))?;
    // Best-effort: tighten perms (700) on Unix so other local users can't read
    // wordlists that may be sensitive (e.g. client-specific lists).
    #[cfg(unix)]
    {
        if let Err(e) = crate::utils::privilege::set_secure_permissions_async(&dir, 0o700).await {
            tracing::debug!("could not chmod {}: {}", dir.display(), e);
        }
    }
    Ok(dir)
}

async fn download_to(dest: &Path, spec: &WordlistSpec) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    // Strict TLS verification for trusted upstream wordlist downloads.
    let client = crate::utils::network::build_http_client_with(
        Duration::from_secs(FETCH_TIMEOUT_SECS),
        crate::utils::network::HttpClientOpts::default(),
    )
    .context("failed to build HTTP client for wordlist download")?;

    let resp = client
        .get(spec.url)
        .send()
        .await
        .with_context(|| format!("download of {} failed (network)", spec.url))?;

    if !resp.status().is_success() {
        anyhow::bail!("download of {} returned HTTP {}", spec.url, resp.status());
    }

    if let Some(len) = resp.content_length()
        && len > MAX_BYTES
    {
        anyhow::bail!(
            "{} reports content-length {} bytes — exceeds {}-byte cap",
            spec.url,
            len,
            MAX_BYTES
        );
    }

    // Write to a UNIQUE, non-following temp file first; rename only after the
    // checksum passes so a crashed / cancelled download never leaves a corrupt
    // cached file.
    static DL_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut file;
    let mut tmp;
    let mut attempts = 0u32;
    loop {
        let mut tmp_name = dest.as_os_str().to_os_string();
        tmp_name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            DL_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        tmp = PathBuf::from(tmp_name);
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
        }
        attempts = attempts.saturating_add(1);
        match opts.open(&tmp).await {
            Ok(f) => {
                file = f;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempts < 8 => continue,
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("could not create {}", tmp.display()))
                );
            }
        }
    }

    let download_res: Result<()> = async {
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut stream = resp.bytes_stream();
        let cancel_token = crate::context::cancellation_token();
        use futures_util::StreamExt;
        loop {
            if crate::context::is_cancelled() {
                anyhow::bail!("download of {} cancelled", spec.name);
            }
            let next_chunk = match &cancel_token {
                Some(tok) => {
                    tokio::select! {
                        c = stream.next() => c,
                        () = tok.cancelled() => {
                            anyhow::bail!("download of {} cancelled", spec.name);
                        }
                    }
                }
                None => stream.next().await,
            };
            let Some(chunk) = next_chunk else {
                break;
            };
            let chunk = chunk.context("network read failed mid-download")?;
            total = total.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            if total > MAX_BYTES {
                anyhow::bail!(
                    "wordlist {} exceeded {}-byte cap mid-stream",
                    spec.name,
                    MAX_BYTES
                );
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await.context("disk write failed")?;
        }
        file.flush()
            .await
            .context("flush downloaded wordlist failed")?;
        file.sync_all()
            .await
            .context("sync downloaded wordlist failed")?;
        drop(file);

        let got = hex::encode(hasher.finalize());
        if !got.eq_ignore_ascii_case(spec.sha256) {
            anyhow::bail!(
                "checksum mismatch for {}: expected {}, got {} (file rejected)",
                spec.name,
                spec.sha256,
                got
            );
        }

        tokio::fs::rename(&tmp, dest)
            .await
            .with_context(|| format!("rename {} -> {} failed", tmp.display(), dest.display()))?;
        Ok(())
    }
    .await;

    if download_res.is_err()
        && let Err(rm_err) = tokio::fs::remove_file(&tmp).await
        && rm_err.kind() != std::io::ErrorKind::NotFound
    {
        crate::meprintln!(
            "[!] Failed to remove temp wordlist file '{}': {}",
            tmp.display(),
            rm_err
        );
    }
    download_res?;

    #[cfg(unix)]
    {
        if let Err(e) = crate::utils::privilege::set_secure_permissions_async(dest, 0o600).await {
            tracing::debug!("could not chmod {}: {}", dest.display(), e);
        }
    }
    Ok(())
}

fn verify_sha256(path: &Path, expected: &str) -> std::result::Result<(), VerifyError> {
    let mut file = std::fs::File::open(path) // audit-allow: called inside spawn_blocking
        .with_context(|| format!("could not open {}", path.display()))
        .map_err(VerifyError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("read failed on {}", path.display()))
            .map_err(VerifyError::Io)?;
        if n == 0 {
            break;
        }
        match buf.get(..n) {
            Some(bytes) => hasher.update(bytes),
            None => {
                return Err(VerifyError::Io(anyhow!(
                    "short read slice (n={n}) while hashing {}",
                    path.display()
                )));
            }
        }
    }
    let got = hex::encode(hasher.finalize());
    if got.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(VerifyError::ChecksumMismatch {
            expected: expected.to_string(),
            got,
        })
    }
}

// ============================================================================
// STREAMING WORDLIST READER
// ============================================================================
//
// `crate::utils::load_lines` reads a whole file into a `Vec<String>`, which
// is fine for ~10k entry lists but allocates ~14 GB for `rockyou.txt`-sized
// inputs (~14 M lines × kilobyte-ish tokenised lines + Vec metadata).
//
// `BatchedReader` instead reads the file line-by-line through an async
// `BufReader`, materialising at most `batch_size` lines at a time. The
// caller drives consumption with `next_batch()`; when the file is exhausted
// it returns `Ok(None)`. Memory use is bounded to:
//
//   `batch_size * average_line_length + 64 KiB` (the reader's buffer)
//
// regardless of input size. Lines are trimmed and empty / comment lines
// (starting with `#`) are skipped, matching `load_lines` semantics.

/// Files larger than this should prefer `BatchedReader::open` over
/// `crate::utils::load_lines`. The threshold is heuristic — a 16 MiB ASCII
/// wordlist is ~1.6 M entries, well above the size where eager loading
/// starts to dominate startup latency.
pub(crate) const STREAMING_THRESHOLD: u64 = 16 * 1024 * 1024;

/// Default batch size. Tuned so a single batch fits comfortably in L2 cache
/// for typical lengths (`8 KiB * 8 KiB = 64 MiB`-ish working set worst-case).
pub(crate) const DEFAULT_BATCH_SIZE: usize = 8 * 1024;

/// Maximum length of ONE line in a streamed wordlist (1 MiB).
///
/// `BufRead::read_line` grows its buffer to the length of the longest line it
/// has seen. A wordlist with one "line" that is actually 4 GB of binary
/// garbage (a corrupted file, a `.iso` renamed to `.txt`, a malicious upload)
/// therefore OOMs the process before the `MAX_BYTES` cap has anything to say.
/// The cap is enforced per line and the oversized line is skipped with a
/// warning, exactly as a non-UTF-8 line is.
pub(crate) const MAX_LINE_LEN: usize = 1024 * 1024;

/// Streaming wordlist reader. Yields `Vec<String>` batches of trimmed,
/// non-empty, non-comment lines.
///
/// ```ignore
/// use crate::utils::wordlist::BatchedReader;
///
/// let mut reader = BatchedReader::open_with_batch_size("rockyou.txt", 1000).await?;
/// while let Some(batch) = reader.next_batch().await? {
///     for password in &batch {
///         // try password against target
///         if crate::context::is_cancelled() { return Ok(()); }
///     }
/// }
/// ```
///
/// The reader is `!Send` across `await` points by virtue of holding a
/// `BufReader<File>` — keep it on a single task. For parallel work, send
/// each `Vec<String>` batch to worker tasks via a channel.
pub(crate) struct BatchedReader {
    inner: tokio::io::BufReader<tokio::fs::File>,
    batch_size: usize,
    /// Total bytes seen so far — used to enforce `MAX_BYTES` so a malicious
    /// or runaway file can't exhaust disk-driven memory pressure (think
    /// 200 GB sparse file or a `pipe`-mount with infinite content).
    bytes_seen: u64,
    /// `true` once we've returned the final batch. Subsequent calls return
    /// `Ok(None)` without re-opening the file.
    done: bool,
    /// Bytes dropped because they belonged to an over-long line (and the line
    /// was skipped). Reported once via `tracing` on the first skip.
    skipped_bytes: u64,
}

impl BatchedReader {
    /// Open `path` with an explicit batch size. `batch_size` of 0 is
    /// treated as 1 to avoid an infinite loop in pathological callers.
    pub(crate) async fn open_with_batch_size(
        path: impl AsRef<Path>,
        batch_size: usize,
    ) -> Result<Self> {
        let path = path.as_ref();
        let f = tokio::fs::File::open(path)
            .await
            .with_context(|| format!("could not open wordlist {}", path.display()))?;
        Ok(Self {
            inner: tokio::io::BufReader::with_capacity(64 * 1024, f),
            batch_size: batch_size.max(1),
            bytes_seen: 0,
            done: false,
            skipped_bytes: 0,
        })
    }

    /// Pull the next batch of up to `batch_size` lines.
    ///
    /// Returns:
    ///   - `Ok(Some(batch))` — non-empty batch ready for processing
    ///   - `Ok(None)` — file is exhausted, OR we hit the [`MAX_BYTES`] cap
    ///     and stopped reading (one warning is logged via `tracing` on the
    ///     transition; subsequent calls return `Ok(None)` silently). The
    ///     caller treats this exactly like a normal EOF — bounded memory
    ///     guarantees, no propagated error.
    ///   - `Err(_)` — I/O error (file disappeared, disk read failed, …).
    ///     The cap itself is fail-soft and never produces an `Err`.
    pub(crate) async fn next_batch(&mut self) -> Result<Option<Vec<String>>> {
        if self.done {
            return Ok(None);
        }
        let mut batch: Vec<String> = Vec::with_capacity(self.batch_size);
        let mut line: Vec<u8> = Vec::new();
        let mut discarding_overlong = false;
        let mut overlong_bytes: u64 = 0;

        while batch.len() < self.batch_size && !self.done {
            let available = self
                .inner
                .fill_buf()
                .await
                .context("wordlist read failed")?;
            if available.is_empty() {
                self.done = true;
                if discarding_overlong {
                    self.skipped_bytes = self.skipped_bytes.saturating_add(overlong_bytes);
                    tracing::warn!(
                        "wordlist line exceeded the {}-byte per-line cap at EOF — \
                         entry skipped ({} bytes dropped so far)",
                        MAX_LINE_LEN,
                        self.skipped_bytes
                    );
                } else if !line.is_empty() {
                    let record = std::mem::take(&mut line);
                    self.push_record(&mut batch, record)?;
                }
                break;
            }

            let nl_pos = available.iter().position(|&b| b == b'\n');
            let (take_len, found_nl) = match nl_pos {
                Some(pos) => (pos + 1, true),
                None => (available.len(), false),
            };

            let take_u64 = u64::try_from(take_len).unwrap_or(u64::MAX);
            if self.bytes_seen.saturating_add(take_u64) > MAX_BYTES {
                self.inner.consume(take_len);
                self.bytes_seen = self.bytes_seen.saturating_add(take_u64);
                tracing::warn!(
                    "wordlist exceeded {}-byte streaming cap (read so far: {}); \
                     stopping early — subsequent batches will be empty",
                    MAX_BYTES,
                    self.bytes_seen
                );
                self.done = true;
                break;
            }

            if discarding_overlong {
                overlong_bytes = overlong_bytes.saturating_add(take_u64);
                self.inner.consume(take_len);
                self.bytes_seen = self.bytes_seen.saturating_add(take_u64);
                if found_nl {
                    self.skipped_bytes = self.skipped_bytes.saturating_add(overlong_bytes);
                    tracing::warn!(
                        "wordlist line exceeded the {}-byte per-line cap at ~byte {} — \
                         entry skipped ({} bytes dropped so far)",
                        MAX_LINE_LEN,
                        self.bytes_seen.saturating_sub(overlong_bytes),
                        self.skipped_bytes
                    );
                    discarding_overlong = false;
                    overlong_bytes = 0;
                }
                continue;
            }

            let payload_len = if found_nl { take_len - 1 } else { take_len };
            if line.len().saturating_add(payload_len) > MAX_LINE_LEN {
                overlong_bytes = u64::try_from(line.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(take_u64);
                line.clear();
                self.inner.consume(take_len);
                self.bytes_seen = self.bytes_seen.saturating_add(take_u64);
                if found_nl {
                    self.skipped_bytes = self.skipped_bytes.saturating_add(overlong_bytes);
                    tracing::warn!(
                        "wordlist line exceeded the {}-byte per-line cap at ~byte {} — \
                         entry skipped ({} bytes dropped so far)",
                        MAX_LINE_LEN,
                        self.bytes_seen.saturating_sub(overlong_bytes),
                        self.skipped_bytes
                    );
                    overlong_bytes = 0;
                } else {
                    discarding_overlong = true;
                }
                continue;
            }

            if let Some(bytes) = available.get(..payload_len) {
                line.extend_from_slice(bytes);
            }
            self.inner.consume(take_len);
            self.bytes_seen = self.bytes_seen.saturating_add(take_u64);

            if found_nl {
                let record = std::mem::take(&mut line);
                self.push_record(&mut batch, record)?;
            }
        }
        if batch.is_empty() {
            Ok(None)
        } else {
            Ok(Some(batch))
        }
    }

    /// Decide whether one raw record becomes a batch entry.
    ///
    /// Blank / `#`-comment records are dropped (matching `load_lines`
    /// semantics). A record that is not valid UTF-8 is SKIPPED WITH A WARNING
    /// rather than aborting the read — the previous behaviour returned `Err`
    /// from `read_line`, which killed the whole streaming load on the first
    /// stray byte.
    fn push_record(&mut self, batch: &mut Vec<String>, record: Vec<u8>) -> Result<()> {
        match String::from_utf8(record) {
            Ok(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    return Ok(());
                }
                batch.push(trimmed.to_string());
                Ok(())
            }
            Err(e) => {
                self.skipped_bytes = self
                    .skipped_bytes
                    .saturating_add(u64::try_from(e.as_bytes().len()).unwrap_or(u64::MAX));
                crate::meprintln!(
                    "[!] Skipped a non-UTF-8 wordlist line ({} bytes) — wordlists with binary \
                     entries should be filtered before use",
                    e.as_bytes().len()
                );
                Ok(())
            }
        }
    }
}

/// Returns `true` if `path`'s file size is at or above
/// [`STREAMING_THRESHOLD`]. Callers can use this to decide between
/// `crate::utils::load_lines` (in-memory) and `BatchedReader` (streaming).
pub(crate) fn should_stream(path: impl AsRef<Path>) -> bool {
    std::fs::metadata(path.as_ref())
        .map(|m| m.len() >= STREAMING_THRESHOLD)
        .unwrap_or(false)
}

// ============================================================================
// SYNCHRONOUS LINE-LOADING FUNCTIONS (migrated from modules.rs)
// ============================================================================

/// Maximum file size for general text file loading (100 MB).
/// Wordlists bypass this via `load_lines_uncapped`.
const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

// ----- Wordlist cache -------------------------------------------------------
//
// Many scanners load the same wordlist (e.g. rockyou.txt) multiple times in
// a session. Keying by canonical path + mtime + len lets us share a single
// `Arc<Vec<String>>` across scanners while still invalidating if the file is
// edited mid-session.

#[derive(Clone)]
struct CachedWordlist {
    lines: Arc<Vec<String>>,
    mtime: Option<SystemTime>,
    len: u64,
}

static WORDLIST_CACHE: Lazy<Mutex<HashMap<PathBuf, CachedWordlist>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Cap so a scan that opens many distinct wordlists in a session can't pin
/// memory indefinitely. Oldest entry is evicted when the cap is hit; we don't
/// bother with LRU since the workload is "a handful of recurring lists".
const WORDLIST_CACHE_MAX_ENTRIES: usize = 16;

/// Load lines from a file with a process-wide cache. Returns an `Arc<Vec>`
/// shared with any earlier identical load. Cache is keyed by canonical path
/// + (mtime, len) so an in-place edit is detected on the next call.
///
/// Use this from scanner / bruteforce module hot paths where the same
/// wordlist is loaded repeatedly in a session. For one-shot loads
/// (`load_lines` callers that already cache themselves), the cache adds no
/// value — keep using `load_lines`.
pub(crate) fn load_lines_cached<P: AsRef<Path>>(path: P) -> Result<Arc<Vec<String>>> {
    let path = path.as_ref();
    // Canonicalize so `./list.txt` and `/abs/list.txt` share a cache slot.
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("Failed to canonicalize '{}'", path.display()))?;
    let metadata = fs::metadata(&canonical)
        .with_context(|| format!("Failed to stat '{}'", canonical.display()))?;
    let mtime = metadata.modified().ok();
    let len = metadata.len();

    {
        let cache = WORDLIST_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = cache.get(&canonical)
            && cached.len == len
            && cached.mtime == mtime
        {
            return Ok(cached.lines.clone());
        }
    }

    // Cache miss — load fresh. Honour the same size cap as `load_lines`.
    let lines = Arc::new(load_lines(&canonical)?);

    let mut cache = WORDLIST_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= WORDLIST_CACHE_MAX_ENTRIES {
        // Evict an arbitrary entry (HashMap iteration order is randomised).
        if let Some(victim) = cache.keys().next().cloned() {
            cache.remove(&victim);
        }
    }
    cache.insert(
        canonical,
        CachedWordlist {
            lines: lines.clone(),
            mtime,
            len,
        },
    );
    Ok(lines)
}

/// Format a byte count as MiB with one decimal place without narrowing to u32.
fn format_mib(bytes: u64) -> String {
    let tenths = bytes.saturating_mul(10) / (1024 * 1024);
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Helper to load lines from a file (bounded to `MAX_FILE_SIZE` both at stat
/// time and during reading to prevent TOCTOU/FIFO OOM).
pub(crate) fn load_lines<P: AsRef<Path>>(path: P) -> Result<Vec<String>> {
    let metadata = fs::metadata(path.as_ref())
        .with_context(|| format!("Failed to stat file '{}'", path.as_ref().display()))?;
    if metadata.len() > MAX_FILE_SIZE {
        bail!(
            "File '{}' is too large ({} MB, max {} MB)",
            path.as_ref().display(),
            format_mib(metadata.len()),
            MAX_FILE_SIZE / (1024 * 1024)
        );
    }
    let file = fs::File::open(path.as_ref())
        .with_context(|| format!("Failed to open file '{}'", path.as_ref().display()))?;
    let mut reader = BufReader::new(file.take(MAX_FILE_SIZE.saturating_add(1)));
    // Wordlists routinely contain stray non-UTF-8 bytes (binary garbage
    // in scraped dumps); skip invalid UTF-8 lines with a count while still
    // propagating genuine I/O errors.
    let mut skipped = 0u64;
    let mut bytes_read = 0u64;
    let mut lines = Vec::new();
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let n = reader
            .read_until(b'\n', &mut raw)
            .with_context(|| format!("Failed to read file '{}'", path.as_ref().display()))?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if bytes_read > MAX_FILE_SIZE {
            bail!(
                "File '{}' exceeded {} MB read limit",
                path.as_ref().display(),
                MAX_FILE_SIZE / (1024 * 1024)
            );
        }
        match std::str::from_utf8(&raw) {
            Ok(s) => {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    lines.push(trimmed.to_string());
                }
            }
            Err(e) => {
                tracing::trace!("Non-UTF-8 line in wordlist: {}", e);
                skipped += 1;
            }
        }
    }
    if skipped > 0 {
        crate::meprintln!("[*] Skipped {} non-UTF-8 lines from wordlist", skipped);
    }
    Ok(lines)
}

/// Load lines from a wordlist of any size.
/// Files <= 250 MB are loaded into memory. Larger files are streamed in
/// batches of `batch_size` lines, calling `on_batch` for each chunk.
/// Returns the total number of lines processed.
pub(crate) fn load_lines_batched<P, F>(path: P, batch_size: usize, mut on_batch: F) -> Result<usize>
where
    P: AsRef<Path>,
    F: FnMut(Vec<String>),
{
    load_lines_batched_until(path, batch_size, |batch| {
        on_batch(batch);
        true
    })
}

/// Like [`load_lines_batched`] but the callback returns `true` to continue or
/// `false` to STOP reading the file. Lets a consumer (e.g. the streaming
/// bruteforce driver whose channel receiver was dropped) halt the read instead
/// of scanning a multi-GB wordlist to the end for nothing.
///
/// Enforces [`MAX_LINE_LEN`] per line via `fill_buf`/`consume` so a corrupted
/// or binary file with no newlines cannot OOM the process.
pub(crate) fn load_lines_batched_until<P, F>(
    path: P,
    batch_size: usize,
    mut on_batch: F,
) -> Result<usize>
where
    P: AsRef<Path>,
    F: FnMut(Vec<String>) -> bool,
{
    let batch_size = batch_size.max(1);
    let file = fs::File::open(path.as_ref())
        .with_context(|| format!("Failed to open file '{}'", path.as_ref().display()))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut total = 0usize;
    let mut batch = Vec::with_capacity(batch_size);
    let mut raw: Vec<u8> = Vec::new();
    let mut discarding_overlong = false;
    let mut skipped_overlong: u64 = 0;

    let push_line = |raw_line: &mut Vec<u8>, batch: &mut Vec<String>| {
        match std::str::from_utf8(raw_line) {
            Ok(l) => {
                let trimmed = l.trim();
                if !trimmed.is_empty() {
                    batch.push(trimmed.to_string());
                }
            }
            Err(e) => {
                tracing::trace!(
                    "skipping non-UTF-8 wordlist line ({} bytes): {e}",
                    raw_line.len()
                );
            }
        }
        raw_line.clear();
        if raw_line.capacity() > 64 * 1024 {
            *raw_line = Vec::new();
        }
    };

    loop {
        let available = reader
            .fill_buf()
            .with_context(|| format!("Failed to read file '{}'", path.as_ref().display()))?;
        if available.is_empty() {
            if discarding_overlong {
                skipped_overlong = skipped_overlong.saturating_add(1);
            } else if !raw.is_empty() {
                push_line(&mut raw, &mut batch);
            }
            break;
        }
        let nl_pos = available.iter().position(|&b| b == b'\n');
        let (take_len, found_nl) = match nl_pos {
            Some(pos) => (pos + 1, true),
            None => (available.len(), false),
        };
        if discarding_overlong {
            reader.consume(take_len);
            if found_nl {
                discarding_overlong = false;
                skipped_overlong = skipped_overlong.saturating_add(1);
            }
            continue;
        }
        let payload_len = if found_nl { take_len - 1 } else { take_len };
        if raw.len().saturating_add(payload_len) > MAX_LINE_LEN {
            raw.clear();
            if raw.capacity() > 64 * 1024 {
                raw = Vec::new();
            }
            reader.consume(take_len);
            if found_nl {
                skipped_overlong = skipped_overlong.saturating_add(1);
            } else {
                discarding_overlong = true;
            }
            continue;
        }
        if let Some(chunk) = available.get(..payload_len) {
            raw.extend_from_slice(chunk);
        }
        reader.consume(take_len);
        if found_nl {
            push_line(&mut raw, &mut batch);
            if batch.len() >= batch_size {
                total = total.saturating_add(batch.len());
                if !on_batch(std::mem::replace(
                    &mut batch,
                    Vec::with_capacity(batch_size),
                )) {
                    if skipped_overlong > 0 {
                        tracing::warn!(
                            "Skipped {} wordlist line(s) exceeding {}-byte cap in '{}'",
                            skipped_overlong,
                            MAX_LINE_LEN,
                            path.as_ref().display()
                        );
                    }
                    return Ok(total);
                }
            }
        }
    }
    if skipped_overlong > 0 {
        tracing::warn!(
            "Skipped {} wordlist line(s) exceeding {}-byte cap in '{}'",
            skipped_overlong,
            MAX_LINE_LEN,
            path.as_ref().display()
        );
    }
    if !batch.is_empty() {
        total = total.saturating_add(batch.len());
        on_batch(batch);
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::{KNOWN_LISTS, catalogue};

    /// Every catalogue entry must be structurally sound: a non-empty logical
    /// name + local filename, an HTTPS raw URL, and a syntactically valid
    /// SHA-256 (64 lowercase hex chars). This does NOT hit the network — it
    /// guards against typos/placeholders that would make `resolve()` reject
    /// every download for that entry.
    #[test]
    fn known_lists_are_well_formed() {
        for spec in KNOWN_LISTS {
            assert!(!spec.name.is_empty(), "entry has empty name"); // audit-allow: test
            // Formatted as if/panic (not assert!) so the audit exemption
            // marker stays on the panicking line under rustfmt.
            if spec.local_name.is_empty() {
                let msg = format!("entry '{}' has empty local_name", spec.name);
                panic!("{msg}"); // audit-allow: test
            }
            if !spec.url.starts_with("https://") {
                let msg = format!("entry '{}' url is not https: {}", spec.name, spec.url);
                panic!("{msg}"); // audit-allow: test
            }
            if spec.sha256.len() != 64 {
                let msg = format!(
                    "entry '{}' sha256 is not 64 chars: {}",
                    spec.name, spec.sha256
                );
                panic!("{msg}"); // audit-allow: test
            }
            let sha256_is_hex = spec
                .sha256
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'));
            if !sha256_is_hex {
                let msg = format!(
                    "entry '{}' sha256 has non lowercase-hex chars: {}",
                    spec.name, spec.sha256
                );
                panic!("{msg}"); // audit-allow: test
            }
        }
    }

    /// Logical names are the public lookup key, so they must be unique.
    #[test]
    fn known_list_names_are_unique() {
        let names = catalogue();
        for (i, a) in names.iter().enumerate() {
            for b in names.iter().skip(i + 1) {
                assert_ne!(a, b, "duplicate wordlist name in catalogue: {a}"); // audit-allow: test
            }
        }
    }

    #[tokio::test]
    async fn batched_reader_preserves_every_line_and_skips_overlong() -> anyhow::Result<()> {
        let path = std::env::temp_dir().join(format!(
            "rustsploit_batched_reader_test_{}.txt",
            std::process::id()
        ));
        let mut content = Vec::new();
        content.extend_from_slice(b"# comment line\nalpha\n\nbeta\r\n");
        content.extend_from_slice(&[0xff, 0xfe, b'\n']); // invalid UTF-8 line
        content.extend_from_slice(&vec![b'x'; super::MAX_LINE_LEN + 10]);
        content.push(b'\n');
        content.extend_from_slice(b"gamma\ndelta"); // no trailing newline
        tokio::fs::write(&path, &content).await?;

        let mut reader = super::BatchedReader::open_with_batch_size(&path, 2).await?;
        let mut all = Vec::new();
        while let Some(batch) = reader.next_batch().await? {
            all.extend(batch);
        }
        if let Err(e) = tokio::fs::remove_file(&path).await {
            tracing::debug!("test cleanup failed: {e}");
        }
        assert_eq!(all, vec!["alpha", "beta", "gamma", "delta"]); // audit-allow: test
        Ok(())
    }

    #[test]
    fn verify_sha256_distinguishes_mismatch_from_io() -> anyhow::Result<()> {
        let path =
            std::env::temp_dir().join(format!("rustsploit_sha256_test_{}.txt", std::process::id()));
        std::fs::write(&path, b"hello")?; // audit-allow: test
        let wrong = "0".repeat(64);
        let mismatch = matches!(
            super::verify_sha256(&path, &wrong),
            Err(super::VerifyError::ChecksumMismatch { .. })
        );
        assert!(mismatch); // audit-allow: test
        let missing = path.with_extension("does_not_exist");
        let io_err = matches!(
            super::verify_sha256(&missing, &wrong),
            Err(super::VerifyError::Io(_))
        );
        assert!(io_err); // audit-allow: test
        if let Err(e) = std::fs::remove_file(&path) {
            tracing::debug!("test cleanup failed: {e}");
        }
        Ok(())
    }

    #[test]
    fn load_lines_batched_until_skips_overlong_and_keeps_eof() -> anyhow::Result<()> {
        let path = std::env::temp_dir().join(format!(
            "rustsploit_batched_sync_test_{}.txt",
            std::process::id()
        ));
        let mut content = Vec::new();
        content.extend_from_slice(b"#pass1\nalpha\n\n");
        content.extend_from_slice(&[0xff, 0xfe, b'\n']);
        content.extend_from_slice(&vec![b'z'; super::MAX_LINE_LEN + 5]);
        content.push(b'\n');
        content.extend_from_slice(b"omega"); // no trailing newline
        std::fs::write(&path, &content)?; // audit-allow: test

        let mut all = Vec::new();
        let count = super::load_lines_batched_until(&path, 2, |batch| {
            all.extend(batch);
            true
        })?;
        if let Err(e) = std::fs::remove_file(&path) {
            tracing::debug!("test cleanup failed: {e}");
        }
        assert_eq!(count, 3); // audit-allow: test
        assert_eq!(all, vec!["#pass1", "alpha", "omega"]); // audit-allow: test
        Ok(())
    }
}
