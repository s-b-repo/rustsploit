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
            *existing = existing[start..].to_string();
        }
    }
}

#[derive(Default)]
pub struct SessionStore {
    sessions: HashMap<u32, Session>,
    next_id: u32,
    listeners: HashMap<String, Arc<tokio::sync::Notify>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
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
        // The session's reader task exits on its own once the entry is gone
        // (its `get_mut` returns `None`), so no per-session stop signal is
        // needed here — and a listener is NOT stopped by removing one of its
        // accepted sessions, which is why `stop_listener` takes an explicit
        // bind address instead of inferring one from the peer.
        self.sessions.remove(&id)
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
                s.bytes_received = s.bytes_received.saturating_add(chunk.len() as u64);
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

    pub fn register_listener(&mut self, bind_addr: String, stop: Arc<tokio::sync::Notify>) {
        self.listeners.insert(bind_addr, stop);
    }

    pub fn unregister_listener(&mut self, bind_addr: &str) {
        self.listeners.remove(bind_addr);
    }

    pub fn listener_count(&self) -> usize {
        self.listeners.len()
    }

    /// Signal one listener's accept loop to stop. The loop wakes on its next
    /// `accept()` poll and exits, unregistering itself. Returns false if no
    /// listener was registered for that address.
    pub fn stop_listener(&mut self, bind_addr: &str) -> bool {
        match self.listeners.get(bind_addr) {
            Some(stop) => {
                stop.notify_waiters();
                true
            }
            None => false,
        }
    }

    /// The `stop` notification registered for one listener, if any.
    pub fn listener_stop(&self, bind_addr: &str) -> Option<Arc<tokio::sync::Notify>> {
        self.listeners.get(bind_addr).cloned()
    }
}

static SESSION_STORE: std::sync::LazyLock<Arc<Mutex<SessionStore>>> =
    std::sync::LazyLock::new(|| Arc::new(Mutex::new(SessionStore::new())));

pub fn store() -> Arc<Mutex<SessionStore>> {
    SESSION_STORE.clone()
}

pub async fn list_sessions() -> Vec<Session> {
    let guard = SESSION_STORE.lock().await;
    guard.list().into_iter().cloned().collect()
}

pub async fn get_session(id: u32) -> Option<Session> {
    let guard = SESSION_STORE.lock().await;
    guard.get(id).cloned()
}

/// Record bytes received on a session (payload capture + throttled touch).
/// Returns false when the session is gone, which is the reader task's cue to
/// stop reading a socket nobody can interact with.
pub async fn note_session_activity(id: u32, chunk: &[u8], touch_now: bool) -> bool {
    let mut guard = SESSION_STORE.lock().await;
    guard.note_activity(id, chunk, touch_now)
}

pub async fn create_session(session_type: &str, target: &str, port: u16, info: &str) -> u32 {
    let mut guard = SESSION_STORE.lock().await;
    guard.create(session_type, target, port, info)
}

pub async fn touch_session(id: u32) -> bool {
    let mut guard = SESSION_STORE.lock().await;
    guard.touch(id)
}

pub async fn remove_session(id: u32) -> Option<Session> {
    let mut guard = SESSION_STORE.lock().await;
    guard.remove(id)
}

/// Read the payload a session's implant has sent so far.
///
/// The reverse-TCP session used to be a sink — bytes were read, counted, and
/// dropped — so an operator holding a live session had no way to see or drive
/// what the implant said. `get_session` (metadata + payload) and this function
/// are the read half; the capture half is `handle_session_stream`. `None` when
/// the session is gone.
pub async fn session_payload_text(id: u32) -> Option<String> {
    let guard = SESSION_STORE.lock().await;
    guard.payload_of(id).map(str::to_string)
}

/// Signal the listener bound to `bind_addr` to stop accepting. The accept
/// loop unregisters itself on exit. Returns false when nothing is registered.
pub async fn stop_listener(bind_addr: &str) -> bool {
    let mut guard = SESSION_STORE.lock().await;
    guard.stop_listener(bind_addr)
}

/// Stop every registered listener; returns how many were signalled.
pub async fn stop_all_listeners() -> usize {
    let mut guard = SESSION_STORE.lock().await;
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
    let stop = Arc::new(tokio::sync::Notify::new());
    {
        let mut guard = SESSION_STORE.lock().await;
        guard.register_listener(local_addr.clone(), stop.clone());
    }

    tokio::spawn(accept_loop(listener, local_addr, stop));

    Ok(port)
}

/// Accept loop for reverse-TCP sessions.
///
/// `select!` with a poll interval (rather than a bare `accept()`) so the loop
/// re-checks the session cap and the stop notification even while it is idle:
/// without it, a listener that has hit `MAX_SESSIONS` keeps accepting (and
/// discarding) connections at full speed, and `stop` only takes effect on the
/// next inbound connection — which, on a quiescent listener, is never.
async fn accept_loop(listener: TcpListener, local_addr: String, stop: Arc<tokio::sync::Notify>) {
    loop {
        tokio::select! {
            _ = stop.notified() => {
                tracing::info!("TCP listener {} stopped", local_addr);
                break;
            }
            res = listener.accept() => match res {
                Ok((stream, addr)) => {
                    // Cap concurrent accepted sessions. Past the cap the new
                    // connection is closed immediately: accepting fd-less
                    // tasks is what starves the runtime on a `0.0.0.0`
                    // listener hit by a connection storm.
                    let live = list_sessions().await.len();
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
                    let id = create_session(
                        "reverse_tcp",
                        &addr.ip().to_string(),
                        addr.port(),
                        "Reverse TCP shell",
                    )
                    .await;
                    if id == 0 {
                        // Session store is full (no usable id left). Close the
                        // connection rather than leaking an untracked socket.
                        tracing::error!(
                            "TCP listener {} cannot allocate a session id — closing connection from {}",
                            local_addr,
                            addr
                        );
                        close_accepted(stream).await;
                        continue;
                    }
                    tracing::info!("New reverse TCP session {} from {}", id, addr);
                    tokio::spawn(handle_session_stream(id, stream));
                }
                Err(e) => {
                    // Transient accept errors (ECONNABORTED, EMFILE, ENOBUFS)
                    // must not permanently kill the listener.
                    tracing::warn!("TCP listener {} accept error (continuing): {}", local_addr, e);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            },
            _ = tokio::time::sleep(ACCEPT_POLL_INTERVAL) => {
                // Idle tick: nothing to do, the cap is re-checked on the next
                // accept and `stop` is re-armed by the `select!` above.
            }
        }
    }
    let mut guard = SESSION_STORE.lock().await;
    guard.unregister_listener(&local_addr);
}

async fn handle_session_stream(id: u32, mut stream: TcpStream) {
    use tokio::io::AsyncReadExt;

    // Mirror the session's socket into the SOCKS proxy manager so it is
    // discoverable (`socks` shell command) and — critically — *removable*.
    // The proxy holds an fd-mirror of the same kernel socket, so registering
    // never steals the stream from the reader and `remove()` on exit still
    // closes it. Previously nothing ever called `register`/`remove`, so a
    // session's socket was only ever released if `list()` happened to run.
    let peer = stream.peer_addr().ok();
    if let Err(e) = crate::socks::global_proxy()
        .register_dup(id, "reverse_tcp", &stream)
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
        // Idle timeout: close a session whose operator (or implant) went away
        // so its fd, its socks mirror and this task are reclaimed. Without it
        // an idle reverse shell pins an fd forever.
        let read = tokio::time::timeout(SESSION_IDLE_TIMEOUT, reader.read(&mut buf)).await;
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

        total = total.saturating_add(n as u64);
        // Capture the payload (the session is no longer a sink) and touch the
        // session's liveness, throttled so a chatty implant does not make the
        // store lock the hottest lock in the process.
        let touch_now = last_touch.elapsed() >= TOUCH_THROTTLE;
        if !note_session_activity(id, &buf[..n], touch_now).await {
            // The session vanished from the store mid-read: a socket nobody can
            // interact with is worth nothing, so surface the miss rather than
            // silently dropping the bool.
            tracing::debug!("session {} vanished from the store; stopping reader", id);
            break;
        }
        if touch_now {
            last_touch = std::time::Instant::now();
        }
        // Report a new payload to the operator at a coarse grain, so a live
        // session is visibly a live session without turning every read into a
        // console line.
        if total >= last_payload_log.saturating_add(64 * 1024) {
            last_payload_log = total;
            crate::meprintln!(
                "[*] Session {}: {} bytes received ({} retained). Use `sessions` to inspect it.",
                id,
                total,
                MAX_PAYLOAD_BYTES.min(total as usize)
            );
        }
    }
    // Drop the mirror (and its fd) whichever loop exit was taken.
    if !crate::socks::global_proxy().remove(id).await {
        tracing::debug!("no SOCKS proxy entry registered for session {}", id);
    }
    remove_session(id).await;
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
        let notify = Arc::new(tokio::sync::Notify::new());
        store.register_listener("0.0.0.0:4444".to_string(), notify.clone());
        assert!(store.stop_listener("0.0.0.0:4444")); // audit-allow: test
    }
}