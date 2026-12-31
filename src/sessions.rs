use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

/// Maximum number of concurrently accepted reverse-TCP sessions.
///
/// A listener on `0.0.0.0` takes whatever the internet sends it. Without a
/// cap, one connection storm exhausts file descriptors and the accept task is
/// the only thing that can no longer be scheduled — the shell that would have
/// stopped the listener is a different task. Past the cap, new connections are
/// answered and closed immediately.
const MAX_SESSIONS: usize = 256;

/// Idle timeout for an accepted session. A reverse shell whose operator walked
/// away keeps its fd (and its `socks` mirror) alive forever; the connection is
/// closed after this much silence so the fd and the task are reclaimed.
const SESSION_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// How long the accept loop waits on one `accept()` before re-checking the
/// session cap and the stop notification.
const ACCEPT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

/// Maximum payload retained per session.
///
/// The reverse-TCP session used to be a sink: bytes were read, counted, and
/// dropped, so an operator with a live session had no way to see or drive what
/// the implant had said. The tail of the received bytes is retained on the
/// session and exposed through `session_payload_text()`; the cap bounds memory
/// on a chatty implant.
const MAX_PAYLOAD_BYTES: usize = 256 * 1024;

/// Interval between `last_active` updates. Refreshing it takes the store lock,
/// and it happened on every read chunk — on a busy implant that is the hottest
/// lock in the process. The timestamp is only used for display, so a coarse
/// resolution is fine (and `last_active` still reports "now" closely enough for
/// `sessions` output).
const TOUCH_THROTTLE: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Session {
    pub id: u32,
    pub session_type: String,
    pub target: String,
    pub port: u16,
    pub info: String,
    pub connected_at: chrono::DateTime<chrono::Utc>,
    pub last_active: chrono::DateTime<chrono::Utc>,
    /// Tail of the bytes received on this session (bounded by
    /// `MAX_PAYLOAD_BYTES`, kept as a lossy UTF-8 rendering of the raw stream).
    /// Empty until the implant sends something.
    pub payload: String,
    /// Total bytes received on the session, including any beyond the retained
    /// payload cap.
    pub bytes_received: u64,
}

impl Session {
    /// The retained payload, for a read API (shell / API / MCP) to expose.
    pub fn payload(&self) -> &str {
        &self.payload
    }
}

/// Append to a session's retained payload, trimming the head once the cap is
/// exceeded. A partial multi-byte UTF-8 sequence at the trim point is dropped
/// rather than kept as an invalid tail.
fn append_payload(existing: &mut String, chunk: &[u8], cap: usize) {
    let text = String::from_utf8_lossy(chunk);
    if text.is_empty() {
        return;
    }
    existing.push_str(&text);
    if existing.len() > cap {
        // Keep the last `cap` BYTES. `String::len` is bytes; only trim when a
        // char boundary exists at the cut, so a split code point is discarded
        // (already lossy) instead of corrupting the next read.
        let mut start = existing.len() - cap;
        while start < existing.len() && !existing.is_char_boundary(start) {
            start += 1;
        }
        if start >= existing.len() {
            existing.clear();
        } else {
            existing.drain(..start);
        }
    }
}

pub struct SessionStore {
    sessions: HashMap<u32, Session>,
    session_cancels: HashMap<u32, tokio_util::sync::CancellationToken>,
    next_id: u32,
    listeners: HashMap<String, tokio_util::sync::CancellationToken>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            session_cancels: HashMap::new(),
            next_id: 1,
            listeners: HashMap::new(),
        }
    }

    /// Allocate the next session id, skipping any id still live in the store.
    ///
    /// A monotonically increasing counter hands out an id that may already be
    /// in use: `remove()` frees an id, and a caller can re-add sessions in an
    /// interleaved order (a new connection accepted while a previous one is
    /// being torn down), so the duplicate id maps two live sessions onto one
    /// store entry and one `socks` mirror — the operator then kills the wrong
    /// session, or the removed session's socket stays open. Two live sessions
    /// can never be legitimate, so the duplicate id is simply never handed out.
    fn allocate_id(&mut self) -> Option<u32> {
        let start = self.next_id;
        // `next_id` is a `u32`; a scan lasting past 2^32 sessions cannot happen,
        // but the fallback stops the counter from wrapping into an in-use id.
        let mut candidate = start;
        while self.sessions.contains_key(&candidate) {
            match candidate.checked_add(1) {
                Some(next) => candidate = next,
                // Wrap exhausted the whole id space — the store is full.
                None => return None,
            }
        }
        self.next_id = candidate.saturating_add(1);
        Some(candidate)
    }

    pub fn create(&mut self, session_type: &str, target: &str, port: u16, info: &str) -> u32 {
        // `allocate_id` only fails when the store already holds every u32, in
        // which case the session cannot be tracked; 0 is the documented
        // "unusable" id and a subsequent `get(0)` returns `None`.
        let id = self.allocate_id().unwrap_or(0);
        let now = chrono::Utc::now();
        if id == 0 {
            return 0;
        }
        self.sessions.insert(
            id,
            Session {
                id,
                session_type: session_type.to_string(),
                target: target.to_string(),
                port,
                info: info.to_string(),
                connected_at: now,
                last_active: now,
                payload: String::new(),
                bytes_received: 0,
            },
        );
        id
    }

    pub fn list(&self) -> Vec<&Session> {
        let mut sessions: Vec<&Session> = self.sessions.values().collect();
        sessions.sort_by_key(|s| s.id);
        sessions
    }

    pub fn get(&self, id: u32) -> Option<&Session> {
        self.sessions.get(&id)
    }

    pub fn remove(&mut self, id: u32) -> Option<Session> {
        if let Some(cancel) = self.session_cancels.remove(&id) {
            cancel.cancel();
        }
        self.sessions.remove(&id)
    }

    pub fn register_session_cancel(
        &mut self,
        id: u32,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        if self.sessions.contains_key(&id) {
            self.session_cancels.insert(id, cancel);
        } else {
            cancel.cancel();
        }
    }

    pub fn touch(&mut self, id: u32) -> bool {
        if let Some(s) = self.sessions.get_mut(&id) {
            s.last_active = chrono::Utc::now();
            true
        } else {
            false
        }
    }

    /// Record bytes received on a session and update its retained payload.
    /// `touch_now` also refreshes `last_active`; the caller throttles that so a
    /// chatty implant does not make the store lock the hottest lock in the
    /// process. Returns false if the session no longer exists (same contract as
    /// `touch`), which is how the reader task learns its session is gone.
    pub fn note_activity(&mut self, id: u32, chunk: &[u8], touch_now: bool) -> bool {
        match self.sessions.get_mut(&id) {
            Some(s) => {
                let len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                s.bytes_received = s.bytes_received.saturating_add(len);
                append_payload(&mut s.payload, chunk, MAX_PAYLOAD_BYTES);
                if touch_now {
                    s.last_active = chrono::Utc::now();
                }
                true
            }
            None => false,
        }
    }

    /// Read the retained payload of a session.
    pub fn payload_of(&self, id: u32) -> Option<&str> {
        self.sessions.get(&id).map(|s| s.payload())
    }

    pub fn register_listener(
        &mut self,
        bind_addr: String,
        stop: tokio_util::sync::CancellationToken,
    ) {
        self.listeners.insert(bind_addr, stop);
    }

    pub fn unregister_listener(&mut self, bind_addr: &str) {
        self.listeners.remove(bind_addr);
    }

    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// Signal one listener's accept loop to stop. Uses a sticky
    /// `CancellationToken` so signals delivered before the first poll or during
    /// an accept/sleep step can never be lost. Returns false if no listener was
    /// registered for that address.
    pub fn stop_listener(&mut self, bind_addr: &str) -> bool {
        match self.listeners.get(bind_addr) {
            Some(stop) => {
                stop.cancel();
                true
            }
            None => false,
        }
    }

    /// The `stop` cancellation token registered for one listener, if any.
    pub fn listener_stop(&self, bind_addr: &str) -> Option<tokio_util::sync::CancellationToken> {
        self.listeners.get(bind_addr).cloned()
    }
}

pub(crate) static SESSION_STORE: std::sync::LazyLock<Arc<Mutex<SessionStore>>> =
    std::sync::LazyLock::new(|| Arc::new(Mutex::new(SessionStore::new())));

pub fn store() -> Arc<Mutex<SessionStore>> {
    crate::tenant::resolve().session_store()
}

pub async fn list_sessions() -> Vec<Session> {
    let s = store();
    let guard = s.lock().await;
    guard.list().into_iter().cloned().collect()
}

pub async fn get_session(id: u32) -> Option<Session> {
    let s = store();
    let guard = s.lock().await;
    guard.get(id).cloned()
}

/// Record bytes received on a session (payload capture + throttled touch).
/// Returns false when the session is gone, which is the reader task's cue to
/// stop reading a socket nobody can interact with.
pub async fn note_session_activity(id: u32, chunk: &[u8], touch_now: bool) -> bool {
    let s = store();
    let mut guard = s.lock().await;
    guard.note_activity(id, chunk, touch_now)
}

pub async fn create_session(session_type: &str, target: &str, port: u16, info: &str) -> u32 {
    let s = store();
    let mut guard = s.lock().await;
    guard.create(session_type, target, port, info)
}

pub async fn touch_session(id: u32) -> bool {
    let s = store();
    let mut guard = s.lock().await;
    guard.touch(id)
}

pub async fn remove_session(id: u32) -> Option<Session> {
    let s = store();
    let mut guard = s.lock().await;
    guard.remove(id)
}

/// Read the payload a session's implant has sent so far.
pub async fn session_payload_text(id: u32) -> Option<String> {
    let s = store();
    let guard = s.lock().await;
    guard.payload_of(id).map(str::to_string)
}

/// Signal the listener bound to `bind_addr` to stop accepting. The accept
/// loop unregisters itself on exit. Returns false when nothing is registered.
pub async fn stop_listener(bind_addr: &str) -> bool {
    let s = store();
    let mut guard = s.lock().await;
    guard.stop_listener(bind_addr)
}

/// Stop every registered listener; returns how many were signalled.
pub async fn stop_all_listeners() -> usize {
    let s = store();
    let mut guard = s.lock().await;
    let addrs: Vec<String> = guard.listeners.keys().cloned().collect();
    let mut stopped = 0usize;
    for addr in addrs {
        if guard.stop_listener(&addr) {
            stopped += 1;
        }
    }
    stopped
}

pub async fn start_tcp_listener(bind_addr: &str) -> Result<u16> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Failed to bind TCP listener on {}", bind_addr))?;
    let local_addr = listener.local_addr()?.to_string();
    let port = listener.local_addr()?.port();
    let stop = tokio_util::sync::CancellationToken::new();
    let s = store();
    {
        let mut guard = s.lock().await;
        guard.register_listener(local_addr.clone(), stop.clone());
    }

    let scope = crate::utils::spawn::TaskScope::capture();
    let handle = tokio::spawn(scope.run(accept_loop(listener, local_addr, stop, s)));
    tracing::trace!("spawned TCP listener accept loop task: {handle:?}");

    Ok(port)
}

/// Accept loop for reverse-TCP sessions.
///
/// `select!` with a poll interval (rather than a bare `accept()`) so the loop
/// re-checks the session cap and the sticky cancellation token even while idle.
async fn accept_loop(
    listener: TcpListener,
    local_addr: String,
    stop: tokio_util::sync::CancellationToken,
    session_store: Arc<Mutex<SessionStore>>,
) {
    let mut handlers: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        // Reap finished session handler tasks so JoinSet does not grow unboundedly.
        while handlers.try_join_next().is_some() {}
        if stop.is_cancelled() {
            tracing::info!("TCP listener {} stopped", local_addr);
            break;
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => {
                tracing::info!("TCP listener {} stopped", local_addr);
                break;
            }
            res = listener.accept() => match res {
                Ok((stream, addr)) => {
                    // Cap concurrent accepted sessions. Past the cap the new
                    // connection is closed immediately.
                    let live = {
                        let guard = session_store.lock().await;
                        guard.list().len()
                    };
                    if live >= MAX_SESSIONS {
                        tracing::warn!(
                            "TCP listener {} hit the {} session cap — closing connection from {}",
                            local_addr,
                            MAX_SESSIONS,
                            addr
                        );
                        close_accepted(stream).await;
                        continue;
                    }
                    let session_cancel = tokio_util::sync::CancellationToken::new();
                    let id = {
                        let mut guard = session_store.lock().await;
                        let id = guard.create(
                            "reverse_tcp",
                            &addr.ip().to_string(),
                            addr.port(),
                            "Reverse TCP shell",
                        );
                        if id != 0 {
                            guard.register_session_cancel(id, session_cancel.clone());
                        }
                        id
                    };
                    if id == 0 {
                        tracing::error!(
                            "TCP listener {} cannot allocate a session id — closing connection from {}",
                            local_addr,
                            addr
                        );
                        close_accepted(stream).await;
                        continue;
                    }
                    tracing::info!("New reverse TCP session {} from {}", id, addr);
                    let scope = crate::utils::spawn::TaskScope::capture();
                    handlers.spawn(scope.run(handle_session_stream(
                        id,
                        stream,
                        session_cancel,
                        session_store.clone(),
                    )));
                }
                Err(e) => {
                    // Transient accept errors (ECONNABORTED, EMFILE, ENOBUFS)
                    // must not permanently kill the listener.
                    tracing::warn!("TCP listener {} accept error (continuing): {}", local_addr, e);
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                }
            },
            _ = tokio::time::sleep(ACCEPT_POLL_INTERVAL) => {}
        }
    }
    let mut guard = session_store.lock().await;
    guard.unregister_listener(&local_addr);
}

async fn handle_session_stream(
    id: u32,
    mut stream: TcpStream,
    cancel: tokio_util::sync::CancellationToken,
    session_store: Arc<Mutex<SessionStore>>,
) {
    use tokio::io::AsyncReadExt;

    let peer = stream.peer_addr().ok();
    let target_label = peer
        .map(|p| p.to_string())
        .unwrap_or_else(|| "reverse_tcp".to_string());
    let tenant_stores = crate::tenant::resolve();
    if let Err(e) = tenant_stores
        .socks_proxy()
        .register_dup(id, &target_label, &stream)
        .await
    {
        // Losing the mirror only costs visibility; the session itself still
        // works, so surface the error and carry on.
        crate::meprintln!(
            "[!] Could not mirror session {} socket into the proxy manager: {}",
            id,
            e
        );
    }

    let (mut reader, _writer) = stream.split();
    let mut buf = [0u8; 4096];
    let mut total: u64 = 0;
    let mut last_touch = std::time::Instant::now();
    let mut last_payload_log: u64 = 0;
    loop {
        if cancel.is_cancelled() {
            tracing::info!("session {} cancelled after {} bytes", id, total);
            break;
        }
        // Race idle-bounded read against per-session cancellation (triggered
        // immediately by `remove()`).
        let read = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                tracing::info!("session {} removed/cancelled after {} bytes", id, total);
                break;
            }
            res = tokio::time::timeout(SESSION_IDLE_TIMEOUT, reader.read(&mut buf)) => res,
        };
        let n = match read {
            Ok(Ok(0)) => {
                tracing::info!("session {} closed after {} bytes", id, total);
                break;
            }
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                tracing::info!("session {} disconnected: {}", id, e);
                break;
            }
            Err(elapsed) => {
                tracing::info!(
                    "session {} idle for {:?} after {} bytes — closing ({elapsed})",
                    id,
                    SESSION_IDLE_TIMEOUT,
                    total
                );
                break;
            }
        };

        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        total = total.saturating_add(n_u64);
        let touch_now = last_touch.elapsed() >= TOUCH_THROTTLE;
        let slice = buf.get(..n).unwrap_or(&[]);
        let still_present = {
            let mut guard = session_store.lock().await;
            guard.note_activity(id, slice, touch_now)
        };
        if !still_present {
            tracing::debug!("session {} vanished from the store; stopping reader", id);
            break;
        }
        if touch_now {
            last_touch = std::time::Instant::now();
        }
        if total >= last_payload_log.saturating_add(64 * 1024) {
            last_payload_log = total;
            let retained = MAX_PAYLOAD_BYTES.min(usize::try_from(total).unwrap_or(usize::MAX));
            crate::meprintln!(
                "[*] Session {}: {} bytes received ({} retained). Use `sessions` to inspect it.",
                id,
                total,
                retained
            );
        }
    }
    // Drop the mirror (and its fd) whichever loop exit was taken.
    if !tenant_stores.socks_proxy().remove(id).await {
        tracing::debug!("no SOCKS proxy entry registered for session {}", id);
    }
    {
        let mut guard = session_store.lock().await;
        guard.remove(id);
    }
    if let Some(peer) = peer {
        tracing::debug!("session {} peer {} released", id, peer);
    }
}

/// Close a just-accepted connection that will not be tracked. Closing the
/// socket is the whole answer (a TCP RST reaches the peer) and it costs no
/// task, which is the point of the cap. The error is surfaced, not swallowed:
/// a persistent shutdown failure would otherwise look identical to "closed".
async fn close_accepted(stream: TcpStream) {
    let mut stream = stream;
    match tokio::io::AsyncWriteExt::shutdown(&mut stream).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotConnected => {}
        Err(e) => tracing::debug!("closing capped-out connection failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Allocating ids must never hand out one that is already live.
    #[test]
    fn allocate_id_skips_live_ids() {
        let mut store = SessionStore::new();
        let a = store.create("reverse_tcp", "10.0.0.1", 4000, "t");
        let b = store.create("reverse_tcp", "10.0.0.2", 4001, "t");
        assert_ne!(a, b); // audit-allow: test
        assert!(store.get(a).is_some()); // audit-allow: test
        assert!(store.get(b).is_some()); // audit-allow: test
        // Removing the first id and re-adding must not reuse it.
        store.remove(a);
        let c = store.create("reverse_tcp", "10.0.0.3", 4002, "t");
        assert_ne!(c, b); // audit-allow: test
        assert_ne!(c, a); // audit-allow: test
    }

    /// A payload chunk is captured on the session, not dropped.
    #[test]
    fn record_payload_retains_bytes() {
        let mut store = SessionStore::new();
        let id = store.create("reverse_tcp", "10.0.0.1", 4000, "t");
        assert!(store.note_activity(id, b"uname -a\n", false)); // audit-allow: test
        assert_eq!(store.payload_of(id), Some("uname -a\n")); // audit-allow: test
        let s = store.get(id);
        match s {
            Some(s) => assert_eq!(s.bytes_received, 9), // audit-allow: test
            None => panic!("session vanished after record"), // audit-allow: test
        }
    }

    /// The payload cap keeps the tail and drops the head.
    #[test]
    fn payload_is_capped() {
        let mut s = String::new();
        append_payload(&mut s, b"0123456789", 5);
        assert_eq!(s, "56789"); // audit-allow: test
    }

    /// A payload that splits a multi-byte codepoint is dropped, not corrupted.
    #[test]
    fn payload_trim_respects_char_boundaries() {
        let mut s = String::new();
        append_payload(&mut s, "éééé".as_bytes(), 2);
        // Two bytes of "éée" is one whole codepoint plus one byte of another;
        // the invalid trailing byte is dropped.
        assert!(s.is_char_boundary(0)); // audit-allow: test
        assert_eq!(s.chars().count(), 1); // audit-allow: test
    }

    /// Stopping a listener reports whether one was registered.
    #[test]
    fn stop_listener_reports_registration() {
        let mut store = SessionStore::new();
        assert!(!store.stop_listener("0.0.0.0:4444")); // audit-allow: test
        let stop = tokio_util::sync::CancellationToken::new();
        store.register_listener("0.0.0.0:4444".to_string(), stop.clone());
        assert!(store.stop_listener("0.0.0.0:4444")); // audit-allow: test
        assert!(stop.is_cancelled()); // audit-allow: test
    }
}
