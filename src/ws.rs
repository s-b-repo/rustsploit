use std::collections::HashMap;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    extract::{
        ConnectInfo,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::Response,
};
use base64::Engine;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::pq_channel::{
    WsRole, WsSubSession, decrypt_ws_frame, derive_ws_subsession, encrypt_ws_frame,
};
use crate::pq_middleware::PqSharedState;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
const MAX_WS_FRAME_SIZE: usize = 1024 * 1024;
// Cap on a fully-reassembled (possibly fragmented) message. Without this an
// attacker could send many small frames and force unbounded reassembly.
const MAX_WS_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
const MAX_TOTAL_CONNECTIONS: usize = 100;
/// Concurrent WebSocket slots one tenant may hold. The process-wide cap above is
/// shared, so a single tenant opening slow/never-reading connections used to be
/// able to consume every slot in it and lock every other tenant out.
const MAX_CONNECTIONS_PER_TENANT: usize = 25;
const HEARTBEAT_INTERVAL_SECS: u64 = 30;
/// Bound on one outbound frame send. A slow reader that stops draining the TCP
/// window used to leave the writer task awaiting `ws_tx.send()` forever, which
/// held the connection (and its slot) open indefinitely.
const WS_SEND_TIMEOUT_SECS: u64 = 30;
/// A connection that sends nothing for this long is a dead or abandoned reader:
/// it still holds a slot and a subscriber on the event bus. Override with
/// `RUSTSPLOIT_WS_IDLE_SECS` (0 disables eviction).
const WS_IDLE_TIMEOUT_SECS: u64 = 900;

/// WebSocket connection slots: process-wide and per-tenant.
struct WsSlots {
    total: AtomicUsize,
    // `std::sync::Mutex`: never held across `.await`, so `Drop` releases both
    // `total` and `per_tenant` atomically without `try_lock()` leaking slots.
    per_tenant: std::sync::Mutex<HashMap<String, usize>>,
}

impl WsSlots {
    fn new() -> Self {
        Self {
            total: AtomicUsize::new(0),
            per_tenant: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Claim one slot for `tenant`, or `None` when a cap is already full.
    async fn claim(self: &Arc<Self>, tenant: &str) -> Option<WsSlotGuard> {
        let mut per_tenant = self.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
        let current = per_tenant.get(tenant).copied().unwrap_or(0);
        if current >= MAX_CONNECTIONS_PER_TENANT {
            tracing::debug!(
                "WS per-tenant connection cap ({}) reached for '{}'",
                MAX_CONNECTIONS_PER_TENANT,
                tenant
            );
            return None;
        }
        // Bound the bookkeeping map itself: a caller must not be able to grow it
        // without limit through distinct (rejected) tenant names.
        if per_tenant.len() >= 4096 && !per_tenant.contains_key(tenant) {
            tracing::debug!(
                "WS per-tenant connection map cap reached, refusing '{}'",
                tenant
            );
            return None;
        }
        let mut total = self.total.load(Ordering::Acquire);
        loop {
            if total >= MAX_TOTAL_CONNECTIONS {
                return None;
            }
            match self.total.compare_exchange_weak(
                total,
                total + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => total = observed,
            }
        }
        per_tenant.insert(tenant.to_string(), current + 1);
        Some(WsSlotGuard {
            owner: self.clone(),
            tenant: tenant.to_string(),
            released: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Release a slot atomically under the per-tenant lock (called from `Drop`
    /// and the failed-upgrade callback).
    fn release(&self, tenant: &str) {
        let mut per_tenant = self.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = per_tenant.get_mut(tenant) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_tenant.remove(tenant);
            }
        }
        self.total.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Holds one claimed slot for the lifetime of a connection.
///
/// Cloning shares the SAME release flag rather than duplicating the claim: the
/// upgrade path hands one clone to the failed-upgrade callback and keeps another
/// for the handler, and only one of the two ever runs. The `AtomicBool` makes
/// the release exactly-once no matter which clone is dropped first.
#[derive(Clone)]
struct WsSlotGuard {
    /// The slot table this claim came from. Release MUST go back here: the
    /// old code dropped into the process-global table, so a guard claimed
    /// from any other instance (tests, future per-tenant tables) released
    /// into the wrong table and its own table never freed the slot.
    owner: Arc<WsSlots>,
    tenant: String,
    released: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for WsSlotGuard {
    fn drop(&mut self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        self.owner.release(&self.tenant);
    }
}

static WS_SLOTS: once_cell::sync::Lazy<Arc<WsSlots>> =
    once_cell::sync::Lazy::new(|| Arc::new(WsSlots::new()));

/// How long a WebSocket connection may stay silent before it is evicted.
fn ws_idle_timeout() -> Option<std::time::Duration> {
    match std::env::var("RUSTSPLOIT_WS_IDLE_SECS") {
        Ok(v) => match v.trim().parse::<u64>() {
            // 0 disables eviction for an operator who really wants idle
            // subscribe-only clients to persist.
            Ok(0) => None,
            Ok(secs) => Some(std::time::Duration::from_secs(secs)),
            Err(e) => {
                tracing::warn!(
                    "RUSTSPLOIT_WS_IDLE_SECS is not a valid u64 ({}), using {}s default",
                    e,
                    WS_IDLE_TIMEOUT_SECS
                );
                Some(std::time::Duration::from_secs(WS_IDLE_TIMEOUT_SECS))
            }
        },
        Err(e) => {
            tracing::trace!(
                "RUSTSPLOIT_WS_IDLE_SECS unreadable ({}), using {}s default",
                e,
                WS_IDLE_TIMEOUT_SECS
            );
            Some(std::time::Duration::from_secs(WS_IDLE_TIMEOUT_SECS))
        }
    }
}

pub async fn ws_upgrade(
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let session_b64 = headers.get("X-PQ-Session");
    let session_b64 = match session_b64 {
        Some(v) => match v.to_str() {
            Ok(s) => Some(s.to_string()),
            Err(e) => {
                // A non-UTF-8 header value is a malformed request, not a
                // missing header — report the distinction instead of
                // silently reporting "missing".
                tracing::debug!("X-PQ-Session header is not valid UTF-8: {e}");
                return axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::BAD_REQUEST,
                    "Invalid X-PQ-Session header encoding",
                ));
            }
        },
        None => None,
    };

    let session_b64 = match session_b64 {
        Some(s) => s,
        None => {
            return axum::response::IntoResponse::into_response((
                axum::http::StatusCode::UNAUTHORIZED,
                "Missing X-PQ-Session header",
            ));
        }
    };

    let session_id_vec = match B64.decode(&session_b64) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("invalid session ID encoding: {e}");
            return axum::response::IntoResponse::into_response((
                axum::http::StatusCode::BAD_REQUEST,
                "Invalid session ID encoding",
            ));
        }
    };

    let session_id: [u8; 16] = match session_id_vec.try_into() {
        Ok(id) => id,
        Err(e) => {
            tracing::debug!("session ID wrong length: {} bytes", e.len());
            return axum::response::IntoResponse::into_response((
                axum::http::StatusCode::BAD_REQUEST,
                "Session ID must be 16 bytes",
            ));
        }
    };

    // Per-connection nonce: prevents two concurrent WS opens from the same
    // parent session deriving identical chain keys. Sent in the clear as
    // the first 16 bytes of the stream so the client can derive matching
    // chains. The nonce is not a key — confidentiality and integrity come
    // from the AEAD that follows.
    let connection_nonce = {
        let mut buf = [0u8; 16];
        use rand::RngExt;
        rand::rng().fill(&mut buf);
        buf
    };

    let (sub_session, client_name) = {
        let session_arc = {
            let store = pq.sessions.read().await;
            store.get(&session_id).cloned()
        };
        let session_arc = match session_arc {
            Some(s) => s,
            None => {
                return axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::UNAUTHORIZED,
                    "Unknown PQ session",
                ));
            }
        };
        let session = session_arc.lock().await;
        let name = session.client_name.clone();
        match derive_ws_subsession(&session, WsRole::Server, &connection_nonce) {
            Ok(sub) => (sub, name),
            Err(e) => {
                tracing::warn!("WS sub-session derivation failed for {}: {}", addr, e);
                return axum::response::IntoResponse::into_response((
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "Sub-session derivation failed",
                ));
            }
        }
    };

    // Claim a connection slot: one per-tenant cap plus the process-wide cap, so
    // a single tenant cannot exhaust every slot in the process (the old
    // process-global counter let 100 slow readers from one client lock out all
    // other tenants). Both caps are enforced atomically under the gate's own
    // lock, so concurrent upgrades cannot over-admit.
    let slot = match WS_SLOTS.claim(&client_name).await {
        Some(guard) => guard,
        None => {
            return axum::response::IntoResponse::into_response((
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "WebSocket connection limit reached",
            ));
        }
    };

    let pq_clone = pq.clone();
    let failed_upgrade_slot = slot.clone();
    ws.max_frame_size(MAX_WS_FRAME_SIZE)
        .max_message_size(MAX_WS_MESSAGE_SIZE)
        .on_failed_upgrade(move |err| {
            // The HTTP->WS upgrade failed (the client aborted the handshake),
            // so `handle_ws` will never run and the slot claimed above must be
            // released HERE. Without this, every aborted upgrade permanently
            // burned one of the MAX_TOTAL_CONNECTIONS slots, and 100 aborted
            // handshakes disabled the WebSocket API for every tenant until the
            // daemon restarted. The same holds for the per-tenant slot. This
            // clone shares the release flag with the handler's copy, so whichever
            // of the two runs first releases and the other is a no-op.
            tracing::debug!("WS upgrade failed; releasing connection slot: {}", err);
            drop(failed_upgrade_slot);
        })
        .on_upgrade(move |socket| {
            handle_ws(
                socket,
                sub_session,
                connection_nonce,
                session_id,
                pq_clone,
                addr,
                client_name,
                slot,
            )
        })
}

async fn handle_ws(
    socket: WebSocket,
    sub_session: WsSubSession,
    connection_nonce: [u8; 16],
    parent_session_id: [u8; 16],
    pq: Arc<PqSharedState>,
    addr: SocketAddr,
    client_name: String,
    // Claimed by `ws_upgrade` and held for this handler's lifetime: dropping it
    // (including on cancellation) releases the per-tenant and process-wide slot.
    _slot: WsSlotGuard,
) {
    tracing::info!("WS connected: {} ({})", addr, client_name);

    let session_id_b64 = B64.encode(sub_session.session_id);
    let sub = Arc::new(Mutex::new(sub_session));
    let subscribed_jobs: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));

    let (mut ws_tx, mut ws_rx) = socket.split();
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);

    // First frame on the wire: the per-connection nonce (16 bytes, plaintext).
    // Bound this initial send just like `writer_handle` so a client that
    // completes the handshake and never reads cannot hold a WS slot forever.
    match tokio::time::timeout(
        std::time::Duration::from_secs(WS_SEND_TIMEOUT_SECS),
        ws_tx.send(Message::Binary(connection_nonce.to_vec().into())),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::debug!("WS connection-nonce send failed for {}: {}", addr, e);
            return;
        }
        Err(elapsed) => {
            tracing::info!(
                "WS connection-nonce send timed out after {}s ({}) — evicting slow reader {}",
                WS_SEND_TIMEOUT_SECS,
                elapsed,
                addr
            );
            return;
        }
    }

    let writer_sub = sub.clone();
    let writer_aad: Vec<u8> = format!("ws|s2c|{}", session_id_b64).into_bytes();
    let writer_handle = tokio::spawn(async move {
        while let Some(plaintext) = outbound_rx.recv().await {
            let frame = {
                let mut s = writer_sub.lock().await;
                match encrypt_ws_frame(&mut s, &plaintext, &writer_aad) {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::warn!("WS encrypt error: {}", e);
                        break;
                    }
                }
            };
            // A bounded send: a client that stops reading eventually blocks the
            // TCP write, and an unbounded `send()` await held this task (and the
            // connection slot) open forever. On timeout the peer is declared
            // dead and the writer exits, which tears the connection down.
            match tokio::time::timeout(
                std::time::Duration::from_secs(WS_SEND_TIMEOUT_SECS),
                ws_tx.send(Message::Binary(frame.into())),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::debug!("WS send error: {}", e);
                    break;
                }
                Err(elapsed) => {
                    tracing::info!(
                        "WS send timed out after {}s ({}) — evicting slow reader {}",
                        WS_SEND_TIMEOUT_SECS,
                        elapsed,
                        addr
                    );
                    break;
                }
            }
        }
    });

    let tenant_stores = match crate::tenant::resolve_for(&client_name) {
        Ok(s) => s,
        Err(e) => {
            // Fail closed: the connect-time tenant could not be resolved/validated,
            // so we must not fall back to any process-global store. Tear down the
            // already-spawned writer; returning drops the slot guard, which
            // releases the per-tenant and process-wide connection slot.
            tracing::error!("Tenant rejected for '{}': {}", client_name, e);
            writer_handle.abort();
            return;
        }
    };
    let mut job_rx = tenant_stores.job_manager().subscribe();
    let event_tx = outbound_tx.clone();
    let event_jobs = subscribed_jobs.clone();
    let event_handle = tokio::spawn(async move {
        loop {
            match job_rx.recv().await {
                Ok(event) => {
                    let event_id = match &event {
                        crate::jobs::JobEvent::Started { id, .. } => *id,
                        crate::jobs::JobEvent::Completed { id } => *id,
                        crate::jobs::JobEvent::Failed { id, .. } => *id,
                        crate::jobs::JobEvent::Cancelled { id } => *id,
                    };
                    let is_started = matches!(&event, crate::jobs::JobEvent::Started { .. });
                    if !is_started && !event_jobs.lock().await.contains(&event_id) {
                        continue;
                    }
                    let event_json = match &event {
                        crate::jobs::JobEvent::Started { id, module, target } => {
                            json!({"type": "event", "event": "job:started", "data": {"id": id, "module": module, "target": target}})
                        }
                        crate::jobs::JobEvent::Completed { id } => {
                            json!({"type": "event", "event": "job:completed", "data": {"id": id}})
                        }
                        crate::jobs::JobEvent::Failed { id, error } => {
                            json!({"type": "event", "event": "job:failed", "data": {"id": id, "error": error}})
                        }
                        crate::jobs::JobEvent::Cancelled { id } => {
                            json!({"type": "event", "event": "job:cancelled", "data": {"id": id}})
                        }
                    };
                    let bytes = match serde_json::to_vec(&event_json) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::debug!("WS event serialize error: {}", e);
                            continue;
                        }
                    };
                    if let Err(e) = event_tx.send(bytes).await {
                        tracing::trace!("Event channel closed: {e}");
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!("WS event subscriber lagged by {} events", n);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    // Subscribe to the structured module-event bus and fan it out alongside
    // job events. Modules opt into emitting; subscribers see whatever the
    // current run produces. Lagged events are skipped (broadcast semantics).
    let mut module_rx = crate::events::subscribe();
    let module_event_tx = outbound_tx.clone();
    let my_tenant = client_name.clone();
    let module_event_handle = tokio::spawn(async move {
        loop {
            match module_rx.recv().await {
                Ok(te) => {
                    match te.tenant_id {
                        // Deliver only events tagged for THIS tenant. PQ
                        // lifecycle events are now tagged to their owning client
                        // via `events::emit_for` (pq_middleware), so they arrive
                        // here as `Some(my_tenant)`. Untagged (`None`) events are
                        // dropped per the bus's tenant-filtering contract —
                        // broadcasting them to every subscriber would leak one
                        // tenant's client name / peer IP / revocation details to
                        // all others.
                        Some(ref tid) if tid == &my_tenant => { /* deliver */ }
                        _ => continue,
                    }
                    let envelope = json!({"type": "event", "event": "module", "data": te.event});
                    let bytes = match serde_json::to_vec(&envelope) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::debug!("WS module-event serialize error: {}", e);
                            continue;
                        }
                    };
                    if let Err(e) = module_event_tx.send(bytes).await {
                        tracing::trace!("Module event channel closed: {e}");
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::debug!("WS module-event subscriber lagged by {} events", n);
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);
    let heartbeat_tx = outbound_tx.clone();
    let heartbeat_pq = pq.clone();
    let heartbeat_session = parent_session_id;
    let heartbeat_handle = tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(std::time::Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
        loop {
            interval.tick().await;
            let store = heartbeat_pq.sessions.read().await;
            if !store.contains_key(&heartbeat_session) {
                tracing::info!("WS parent PQ session expired or revoked, closing");
                if let Err(e) = close_tx.send(true) {
                    tracing::trace!("WS close signal send failed: {e}");
                }
                break;
            }
            drop(store);
            let pong = match serde_json::to_vec(&json!({"type": "heartbeat"})) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("Failed to serialize heartbeat: {e}");
                    continue;
                }
            };
            if let Err(e) = heartbeat_tx.send(pong).await {
                tracing::trace!("Heartbeat channel closed: {e}");
                break;
            }
        }
    });

    let reader_sub = sub.clone();
    let reader_tx = outbound_tx.clone();
    let reader_aad: Vec<u8> = format!("ws|c2s|{}", session_id_b64).into_bytes();
    let reader_jobs = subscribed_jobs.clone();

    // An idle connection that never sends another frame still holds a slot and a
    // subscriber on the event bus, and nothing in the old loop noticed: a client
    // that connected and stopped talking was served forever. The read is bounded
    // so a dead/abandoned reader is evicted. Resolved once, not per frame.
    let idle = ws_idle_timeout();

    loop {
        let msg = tokio::select! {
            _ = close_rx.changed() => {
                if *close_rx.borrow() {
                    break;
                }
                continue;
            }
            next = async {
                match idle {
                    Some(timeout) => match tokio::time::timeout(timeout, ws_rx.next()).await {
                        Ok(next) => next,
                        Err(elapsed) => {
                            tracing::info!(
                                "WS connection idle for over {}s ({}) — evicting {}",
                                timeout.as_secs(),
                                elapsed,
                                addr
                            );
                            None
                        }
                    },
                    None => ws_rx.next().await,
                }
            } => match next {
                Some(Ok(msg)) => msg,
                Some(Err(e)) => {
                    tracing::debug!("WS recv error from {}: {}", addr, e);
                    break;
                }
                None => break,
            }
        };

        // Ensure the parent PQ session is still valid (not revoked/evicted) and
        // refresh its last_activity timestamp on active WebSocket traffic.
        {
            let parent_arc = {
                let store = pq.sessions.read().await;
                store.get(&parent_session_id).cloned()
            };
            match parent_arc {
                Some(sess_arc) => match sess_arc.try_lock() {
                    Ok(mut s) => {
                        s.last_activity = std::time::Instant::now();
                    }
                    // A busy lock means another task is mid-write on this
                    // session; skipping the refresh is fine, but say so —
                    // silently skipping could mask a deadlock.
                    Err(e) => {
                        tracing::trace!(
                            "WS parent session lock busy; last_activity not refreshed: {e}"
                        );
                    }
                },
                None => {
                    tracing::info!(
                        "WS parent PQ session no longer active for {}, closing",
                        addr
                    );
                    break;
                }
            }
        }

        let frame_bytes = match msg {
            Message::Binary(b) => b.to_vec(),
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
            _ => continue,
        };

        if frame_bytes.len() > MAX_WS_FRAME_SIZE {
            // Close the connection on an oversize frame. The AEAD ratchet's
            // nonce embeds the receive counter and only advances on a SUCCESSFUL
            // decrypt, so skipping a frame (the old `continue`) permanently
            // desynced the channel and bricked every subsequent frame anyway —
            // "keep the connection alive" was unachievable. axum's
            // `max_frame_size` already rejects oversize at the framing layer, so
            // reaching here means a misbehaving peer; close cleanly (matching the
            // decrypt-failure path below) instead of silently wedging.
            tracing::warn!(
                "WS frame too large from {}: {} bytes (cap {}); closing connection",
                addr,
                frame_bytes.len(),
                MAX_WS_FRAME_SIZE
            );
            break;
        }

        let plaintext = {
            let mut s = reader_sub.lock().await;
            match decrypt_ws_frame(&mut s, &frame_bytes, &reader_aad) {
                Ok(pt) => pt,
                Err(e) => {
                    tracing::warn!("WS decrypt failed from {}: {}", addr, e);
                    break;
                }
            }
        };

        let request: Value = match serde_json::from_slice(&plaintext) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({"error": {"code": "PARSE_ERROR", "message": format!("Invalid JSON: {}", e)}});
                match serde_json::to_vec(&err_resp) {
                    Ok(bytes) => {
                        if let Err(e) = reader_tx.send(bytes).await {
                            tracing::trace!("RPC response channel closed: {e}");
                            break;
                        }
                    }
                    Err(e) => tracing::warn!("failed to serialize parse-error response: {e}"),
                }
                continue;
            }
        };

        let req_id = request.get("id").cloned();
        let method = request.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = request.get("params").cloned().unwrap_or(json!({}));

        if method == "subscribe:output" {
            if let Some(job_id_u64) = params.get("jobId").and_then(|v| v.as_u64()) {
                let job_id: u32 = match u32::try_from(job_id_u64) {
                    Ok(id) => id,
                    Err(e) => {
                        tracing::debug!("jobId exceeds u32 range: {e}");
                        let resp = json!({"id": req_id, "error": {"code": "INVALID_JOB_ID", "message": "jobId exceeds u32 range"}});
                        match serde_json::to_vec(&resp) {
                            Ok(bytes) => {
                                if let Err(e) = reader_tx.send(bytes).await {
                                    tracing::trace!("RPC response channel closed: {e}");
                                    break;
                                }
                            }
                            Err(e) => {
                                tracing::warn!("failed to serialize INVALID_JOB_ID response: {e}")
                            }
                        }
                        continue;
                    }
                };
                let at_cap = {
                    let jobs = reader_jobs.lock().await;
                    jobs.len() >= 100 && !jobs.contains(&job_id)
                };
                if at_cap {
                    let resp = json!({"id": req_id, "error": {"code": "SUB_LIMIT", "message": "Max 100 job subscriptions per connection"}});
                    match serde_json::to_vec(&resp) {
                        Ok(bytes) => {
                            if let Err(e) = reader_tx.send(bytes).await {
                                tracing::trace!("RPC response channel closed: {e}");
                                break;
                            }
                        }
                        Err(e) => tracing::warn!("failed to serialize SUB_LIMIT response: {e}"),
                    }
                } else {
                    // Send the ack without holding `reader_jobs` across `.await`
                    // so a full outbound buffer cannot stall `event_handle`.
                    let resp = json!({"id": req_id, "result": {"subscribed": job_id}});
                    let bytes = match serde_json::to_vec(&resp) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!("failed to serialize WS ack: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = reader_tx.send(bytes).await {
                        tracing::trace!("RPC response channel closed: {e}");
                        break;
                    }
                    let mut jobs = reader_jobs.lock().await;
                    if jobs.len() < 100 {
                        jobs.insert(job_id);
                    }
                }
            } else {
                // Missing/non-numeric jobId: a JSON-RPC client keyed by req_id
                // would hang forever without an ack or error, so emit one.
                let resp = json!({"id": req_id, "error": {"code": "INVALID_INPUT", "message": "jobId must be a number"}});
                match serde_json::to_vec(&resp) {
                    Ok(bytes) => {
                        if let Err(e) = reader_tx.send(bytes).await {
                            tracing::trace!("RPC response channel closed: {e}");
                            break;
                        }
                    }
                    Err(e) => tracing::warn!("failed to serialize INVALID_INPUT response: {e}"),
                }
            }
            continue;
        }
        if method == "unsubscribe:output" {
            let job_id = params
                .get("jobId")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok());
            match job_id {
                Some(job_id) => {
                    reader_jobs.lock().await.remove(&job_id);
                    let resp = json!({"id": req_id, "result": {"unsubscribed": job_id}});
                    match serde_json::to_vec(&resp) {
                        Ok(bytes) => {
                            if let Err(e) = reader_tx.send(bytes).await {
                                tracing::trace!("RPC response channel closed: {e}");
                                break;
                            }
                        }
                        Err(e) => tracing::warn!("failed to serialize unsubscribe response: {e}"),
                    }
                }
                None => {
                    let resp = json!({"id": req_id, "error": {"code": "INVALID_INPUT", "message": "jobId must be a number"}});
                    match serde_json::to_vec(&resp) {
                        Ok(bytes) => {
                            if let Err(e) = reader_tx.send(bytes).await {
                                tracing::trace!("RPC response channel closed: {e}");
                                break;
                            }
                        }
                        Err(e) => tracing::warn!("failed to serialize INVALID_INPUT response: {e}"),
                    }
                }
            }
            continue;
        }

        let cn = client_name.clone();
        // Fail closed: only dispatch under the tenant that was validated at
        // connect time. If the tenant can no longer be resolved (e.g. evicted
        // mid-session), reject the request rather than letting a handler fall
        // back to a process-global store and cross tenant boundaries.
        let response = if crate::tenant::resolve_for(&cn).is_err() {
            json!({"id": req_id, "error": {"code": "TENANT_REJECTED", "message": "Tenant no longer valid for this connection"}})
        } else {
            let result = crate::tenant::CURRENT_TENANT
                .scope(cn, dispatch_rpc(method, &params))
                .await;
            match result {
                Ok(data) => json!({"id": req_id, "result": data}),
                Err(e) => json!({"id": req_id, "error": {"code": e.0, "message": e.1}}),
            }
        };
        match serde_json::to_vec(&response) {
            Ok(bytes) => {
                if let Err(e) = reader_tx.send(bytes).await {
                    tracing::trace!("RPC response channel closed: {e}");
                    break;
                }
            }
            Err(e) => tracing::warn!("failed to serialize RPC response: {e}"),
        }
    }

    writer_handle.abort();
    event_handle.abort();
    module_event_handle.abort();
    heartbeat_handle.abort();
    tracing::info!("WS disconnected: {}", addr);
}

pub(crate) type RpcResult = Result<Value, (String, String)>;

pub(crate) fn rpc_err(code: &str, msg: impl Into<String>) -> (String, String) {
    (code.to_string(), msg.into())
}

fn require_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, (String, String)> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            rpc_err(
                "INVALID_INPUT",
                format!("Missing required parameter: {}", key),
            )
        })
}

pub(crate) async fn dispatch_rpc(method: &str, params: &Value) -> RpcResult {
    match method {
        "health" => rpc_health().await,
        "list_modules" => rpc_list_modules().await,
        "list_modules_enriched" => rpc_list_modules_enriched().await,
        "search_modules" => rpc_search_modules(params).await,
        "module_info" => rpc_module_info(params).await,
        "get_target" => rpc_get_target().await,
        "set_target" => rpc_set_target(params).await,
        "clear_target" => rpc_clear_target().await,
        "run_module" => rpc_run_module(params).await,
        "check_module" => rpc_check_module(params).await,
        // `run_all` (a real multi-module runner) is not implemented; it used to
        // silently alias run_module, advertising a capability that didn't exist.
        // Return METHOD_NOT_FOUND so callers loop client-side over run_module.
        "run_all" => Err(rpc_err(
            "METHOD_NOT_FOUND",
            "run_all is not implemented; call run_module per module (loop client-side)",
        )),
        "honeypot_check" => rpc_honeypot_check(params).await,
        "list_options" => rpc_list_options().await,
        "set_option" => rpc_set_option(params).await,
        "delete_option" => rpc_delete_option(params).await,
        "list_creds" => rpc_list_creds(params).await,
        "add_cred" => rpc_add_cred(params).await,
        "delete_cred" => rpc_delete_cred(params).await,
        "search_creds" => rpc_search_creds(params).await,
        "clear_creds" => rpc_clear_creds().await,
        "creds_import" => rpc_creds_import(params).await,
        "list_hosts" => rpc_list_hosts(params).await,
        "add_host" => rpc_add_host(params).await,
        "delete_host" => rpc_delete_host(params).await,
        "add_host_note" => rpc_add_host_note(params).await,
        "clear_hosts" => rpc_clear_hosts().await,
        "list_services" => rpc_list_services(params).await,
        "add_service" => rpc_add_service(params).await,
        "delete_service" => rpc_delete_service(params).await,
        "list_loot" => rpc_list_loot(params).await,
        "add_loot" => rpc_add_loot(params).await,
        "delete_loot" => rpc_delete_loot(params).await,
        "search_loot" => rpc_search_loot(params).await,
        "clear_loot" => rpc_clear_loot().await,
        "get_workspace" => rpc_get_workspace().await,
        "switch_workspace" => rpc_switch_workspace(params).await,
        "list_workspaces" => rpc_list_workspaces().await,
        "list_jobs" => rpc_list_jobs().await,
        "get_job" => rpc_get_job(params).await,
        "kill_job" => rpc_kill_job(params).await,
        "set_job_limit" => rpc_set_job_limit(params).await,
        "spool_status" => rpc_spool_status().await,
        "spool_start" => rpc_spool_start(params).await,
        "spool_stop" => rpc_spool_stop().await,
        "list_results" => rpc_list_results().await,
        "get_result" => rpc_get_result(params).await,
        "export" => rpc_export(params).await,
        _ => Err(rpc_err(
            "METHOD_NOT_FOUND",
            format!("Unknown method: {}", method),
        )),
    }
}

// ── Health ────────────────────────────────────────────────────────────

async fn rpc_health() -> RpcResult {
    let s = crate::tenant::resolve();
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "active_jobs": s.job_manager().running_count(),
        "max_jobs": s.job_manager().get_max_running(),
    }))
}

// ── Modules ──────────────────────────────────────────────────────────

async fn rpc_list_modules() -> RpcResult {
    let modules = crate::commands::discover_modules();
    let mut by_category: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for module in &modules {
        let category = module.split('/').next().unwrap_or("other").to_string();
        by_category
            .entry(category)
            .or_default()
            .push(module.clone());
    }
    Ok(json!({"modules": by_category, "total": modules.len()}))
}

async fn rpc_list_modules_enriched() -> RpcResult {
    let modules = crate::commands::discover_modules();
    let enriched: Vec<Value> = modules
        .iter()
        .map(|m| {
            let info =
                crate::commands::module_info(m).unwrap_or_else(|| crate::module_info::ModuleInfo {
                    name: m.to_string(),
                    description: String::new(),
                    authors: vec![],
                    references: vec![],
                    disclosure_date: None,
                    rank: crate::module_info::ModuleRank::Good,
                    default_port: None,
                });
            let category = m.split('/').next().unwrap_or("other");
            json!({
                "path": m,
                "name": info.name,
                "description": info.description,
                "authors": info.authors,
                "category": category,
                "rank": format!("{:?}", info.rank),
            })
        })
        .collect();
    let categories: Vec<&str> = crate::commands::categories().to_vec();
    Ok(json!({"modules": enriched, "total": enriched.len(), "categories": categories}))
}

async fn rpc_search_modules(params: &Value) -> RpcResult {
    let query = require_str(params, "q")?;
    if query.len() > 256 {
        return Err(rpc_err("INVALID_INPUT", "Search query too long (max 256)"));
    }
    let modules = crate::commands::discover_modules();
    let lower = query.to_lowercase();
    let matches: Vec<&String> = modules
        .iter()
        .filter(|m| m.to_lowercase().contains(&lower))
        .collect();
    Ok(json!({"matches": matches, "total": matches.len()}))
}

async fn rpc_module_info(params: &Value) -> RpcResult {
    let path = require_str(params, "path")?;
    if !crate::api::validate_module_name(path) {
        return Err(rpc_err("INVALID_INPUT", "Invalid module path"));
    }
    match crate::commands::module_info(path) {
        Some(info) => {
            serde_json::to_value(&info).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))
        }
        None => Err(rpc_err("NOT_FOUND", format!("Module '{}' not found", path))),
    }
}

// ── Target ───────────────────────────────────────────────────────────

async fn rpc_get_target() -> RpcResult {
    let s = crate::tenant::resolve();
    let target = s.global_options().get("__target").await;
    // Report the real subnet flag and host count instead of the old hardcoded
    // is_subnet:false / size:1 (which mislabeled CIDRs and comma-lists).
    let (is_subnet, size) = match target.as_deref() {
        None | Some("") => (false, 0u64),
        Some(t) if t.contains(',') => {
            let n = t.split(',').filter(|p| !p.trim().is_empty()).count() as u64;
            (n > 1, n.max(1))
        }
        Some(t) if t.contains('/') => match crate::utils::parse_subnet(t) {
            Ok(net) => {
                let sz = crate::utils::subnet_host_count(&net).min(u64::MAX as u128) as u64;
                (sz > 1, sz.max(1))
            }
            Err(e) => {
                tracing::debug!("subnet size estimate: parse failed for {:?}: {}", t, e);
                (false, 1)
            }
        },
        Some(_) => (false, 1),
    };
    Ok(json!({
        "target": target,
        "size": size,
        "is_subnet": is_subnet,
    }))
}

async fn rpc_set_target(params: &Value) -> RpcResult {
    let target = require_str(params, "target")?;
    if !crate::api::validate_target(target) {
        return Err(rpc_err("INVALID_INPUT", "Invalid target format"));
    }
    if crate::api::is_blocked_target(target) {
        return Err(rpc_err(
            "SSRF_BLOCKED",
            "Target matches blocked cloud metadata range",
        ));
    }
    if let Err((code, msg)) = crate::api::ssrf_gate(target).await {
        return Err(rpc_err(code, msg));
    }
    let s = crate::tenant::resolve();
    if !s.global_options().set("__target", target).await {
        return Err(rpc_err(
            "TARGET_ERROR",
            "Failed to store target in tenant options",
        ));
    }
    let stored = s.global_options().get("__target").await;
    let size = match stored.as_deref() {
        None | Some("") => 0u64,
        Some(t) if t.contains(',') => {
            u64::try_from(t.split(',').filter(|p| !p.trim().is_empty()).count()).unwrap_or(u64::MAX)
        }
        Some(t) if t.contains('/') => match crate::utils::parse_subnet(t) {
            Ok(net) => u64::try_from(crate::utils::subnet_host_count(&net)).unwrap_or(u64::MAX),
            Err(e) => {
                tracing::debug!("subnet size estimate: parse failed for {:?}: {}", t, e);
                1
            }
        },
        Some(_) => 1,
    };
    Ok(json!({"target": stored, "size": size}))
}

async fn rpc_clear_target() -> RpcResult {
    let s = crate::tenant::resolve();
    s.global_options().unset("__target").await;
    Ok(json!({"cleared": true}))
}

// ── Run Module ───────────────────────────────────────────────────────

async fn rpc_run_module(params: &Value) -> RpcResult {
    let module = require_str(params, "module")?;
    let target = require_str(params, "target")?;

    if !crate::api::validate_module_name(module) {
        return Err(rpc_err("INVALID_INPUT", "Invalid module name"));
    }
    if !crate::api::validate_target(target) {
        return Err(rpc_err("INVALID_INPUT", "Invalid target"));
    }
    // Static literal-range check first (not subject to DNS rebinding), then the
    // resolving check.
    if crate::api::is_blocked_target(target) {
        return Err(rpc_err(
            "SSRF_BLOCKED",
            "Target matches blocked cloud metadata range",
        ));
    }
    if let Err((code, msg)) = crate::api::ssrf_gate(target).await {
        return Err(rpc_err(code, msg));
    }
    if !crate::commands::is_known_module_path(module) {
        return Err(rpc_err(
            "MODULE_NOT_FOUND",
            format!("Module '{}' not found", module),
        ));
    }

    if let Some(prompts) = params.get("prompts").and_then(|v| v.as_object()) {
        for (k, v) in prompts {
            // Shared with the MCP tool path (`api::validate_prompt_key_and_value`)
            // so the two transports cannot drift on the key charset or the shell
            // metacharacter check again.
            if let Err(msg) = crate::api::validate_prompt_key_and_value(k, v.as_str().unwrap_or(""))
            {
                return Err(rpc_err("INVALID_INPUT", msg.to_string()));
            }
        }
    }

    if params
        .get("username_wordlist")
        .and_then(|v| v.as_str())
        .is_some_and(crate::api::contains_shell_metacharacters)
    {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Shell metacharacters in username_wordlist",
        ));
    }
    if params
        .get("password_wordlist")
        .and_then(|v| v.as_str())
        .is_some_and(crate::api::contains_shell_metacharacters)
    {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Shell metacharacters in password_wordlist",
        ));
    }
    if params
        .get("combo_mode")
        .and_then(|v| v.as_str())
        .is_some_and(crate::api::contains_shell_metacharacters)
    {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Shell metacharacters in combo_mode",
        ));
    }
    if params
        .get("output_file")
        .and_then(|v| v.as_str())
        .is_some_and(crate::api::is_unsafe_output_file)
    {
        // P2-X6: also reject leading-dot filenames so a client can't trick the
        // module into writing to `.bashrc`, `.ssh/...`, or other dotfile names
        // in the operator's CWD.
        return Err(rpc_err(
            "INVALID_OUTPUT_FILE",
            "Path traversal or dotfile in output_file",
        ));
    }

    let verbose = params
        .get("verbose")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let background = params
        .get("background")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut custom_prompts: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if let Some(prompts) = params.get("prompts").and_then(|v| v.as_object()) {
        for (k, v) in prompts {
            // A prompt named `target` (or `__target`) would override the
            // request's own target, because `custom_prompts` has the highest
            // precedence — so the request's target becomes advisory and the SSRF
            // gate above can be walked straight past.
            if crate::api::is_target_like_key(k) {
                continue;
            }
            if let Some(val) = v.as_str() {
                custom_prompts.insert(k.clone(), val.to_string());
            }
        }
    }
    if let Some(port) = params.get("port").and_then(|v| v.as_u64()) {
        // P2-A1: range-check port at the RPC boundary so 99999 / huge u64
        // values can't slip into prompt strings and reach module parsers.
        if !(1..=65535).contains(&port) {
            return Err(rpc_err("INVALID_PORT", "port must be 1..=65535"));
        }
        custom_prompts
            .entry("port".into())
            .or_insert_with(|| port.to_string());
    }
    if let Some(wl) = params.get("username_wordlist").and_then(|v| v.as_str()) {
        custom_prompts
            .entry("username_wordlist".into())
            .or_insert_with(|| wl.to_string());
    }
    if let Some(wl) = params.get("password_wordlist").and_then(|v| v.as_str()) {
        custom_prompts
            .entry("password_wordlist".into())
            .or_insert_with(|| wl.to_string());
    }
    if let Some(c) = params.get("concurrency").and_then(|v| v.as_u64()) {
        // P2-A2 / P2-X5: range-check concurrency at the RPC boundary. 0 would
        // create a `Semaphore::new(0)` and hang the bruteforcer forever; a
        // huge value would spawn unbounded tasks. 4096 is generous for any
        // realistic engagement.
        if c == 0 || c > 4096 {
            return Err(rpc_err(
                "INVALID_CONCURRENCY",
                "concurrency must be 1..=4096",
            ));
        }
        custom_prompts
            .entry("concurrency".into())
            .or_insert_with(|| c.to_string());
    }
    if let Some(s) = params.get("stop_on_success").and_then(|v| v.as_bool()) {
        custom_prompts
            .entry("stop_on_success".into())
            .or_insert_with(|| if s { "true" } else { "false" }.to_string());
    }
    if let Some(of) = params.get("output_file").and_then(|v| v.as_str()) {
        custom_prompts
            .entry("output_file".into())
            .or_insert_with(|| of.to_string());
    }
    if let Some(cm) = params.get("combo_mode").and_then(|v| v.as_str()) {
        custom_prompts
            .entry("combo_mode".into())
            .or_insert_with(|| cm.to_string());
    }

    // ---- Validate the MERGED prompt map -------------------------------
    //
    // `custom_prompts` has the highest precedence (custom_prompts >
    // run_context > global options > stdin), so a value arriving via the
    // `prompts` map OVERRIDES the equivalent top-level parameter and
    // bypasses every guard that only inspected the top level. Re-apply the
    // range/path checks to the merged map, plus the SSRF destination check.
    if let Some(of) = custom_prompts.get("output_file")
        && crate::api::is_unsafe_output_file(of)
    {
        return Err(rpc_err(
            "INVALID_OUTPUT_FILE",
            "Path traversal or dotfile in output_file",
        ));
    }
    if let Some(p) = custom_prompts.get("port")
        && let Ok(port) = p.parse::<u32>()
        && !(1..=65535).contains(&port)
    {
        return Err(rpc_err("INVALID_PORT", "port must be 1..=65535"));
    }
    if let Some(c) = custom_prompts.get("concurrency")
        && let Ok(conc) = c.parse::<u32>()
        && (conc == 0 || conc > 4096)
    {
        return Err(rpc_err(
            "INVALID_CONCURRENCY",
            "concurrency must be 1..=4096",
        ));
    }
    // SSRF guard for prompt-supplied destinations. Many modules read their
    // real connection target from a prompt key other than `target`
    // (`url`, `host`, `endpoint`, ...), so validating only `target` left the
    // metadata/link-local/loopback filter trivially bypassable.
    // Shared implementation with the MCP tool path.
    if let Err((code, msg)) = crate::api::validate_prompt_destinations(&custom_prompts).await {
        return Err(rpc_err(code, msg));
    }

    let module_config = crate::config::ModuleConfig {
        api_mode: true,
        custom_prompts,
        timeout_secs: None,
    };

    // SSRF TOCTOU mitigation: the module (or background job) re-resolves
    // `target` at connect time, which an attacker-controlled DNS name could
    // rebind to a blocked address (loopback / link-local / RFC1918 / cloud
    // metadata) after the initial validation above. Resolve+validate one final
    // time immediately before dispatch and validate the RESOLVED IP SET against
    // the SSRF policy (the reqwest clients reuse the pinned addresses; a module
    // that opens its own socket re-resolves, so the last thing checked before
    // handoff must be the addresses, not the name). Full address-pinning —
    // passing the resolved SocketAddrs into the module/job so it never
    // re-resolves — needs cross-file signature changes to job_manager().spawn /
    // commands::run_module, which are outside this handler's scope.
    let pinned_ips = match crate::api::ssrf_pre_dispatch(target).await {
        Ok(ips) => ips,
        Err((code, msg)) => return Err(rpc_err(code, msg)),
    };
    if pinned_ips.is_empty() {
        tracing::debug!(
            "target '{}' resolved to no addresses (mass-scan keyword or radio address)",
            target
        );
    }

    if background {
        let s = crate::tenant::resolve();
        match s.job_manager().spawn(
            module.to_string(),
            target.to_string(),
            verbose,
            Some(module_config),
        ) {
            Ok((job_id, _progress)) => Ok(json!({"job_id": job_id, "status": "started"})),
            Err(e) => Err(rpc_err("JOB_LIMIT", e.to_string())),
        }
    } else {
        // Bounded foreground execution (api_mode is what makes a foreground run
        // eligible: the interactive shell is deliberately exempt so prompts and
        // REPLs are never cut off mid-input).
        //
        // Two missing bounds used to apply here: nothing limited how many
        // foreground runs a tenant could have in flight, and nothing bounded how
        // long one could take. A few expensive modules (a random sweep, a slow
        // bruteforce) therefore starved every other tenant and every other
        // request, and a wedged module held its caller's connection open
        // forever. The permit is released by Drop, including on cancellation.
        let permit = match crate::rate_limit::acquire_foreground_run().await {
            Ok(permit) => permit,
            Err((code, msg)) => return Err(rpc_err(&code, msg)),
        };

        let target_owned = target.to_string();
        let module_owned = module.to_string();
        let output_buf = crate::output::OutputBuffer::new();
        let buf_clone = output_buf.clone();

        let run = crate::context::run_with_context_target(
            module_config,
            target_owned.clone(),
            || async move {
                crate::output::OUTPUT_BUFFER
                    .scope(buf_clone, async move {
                        crate::commands::run_module(&module_owned, &target_owned, verbose).await
                    })
                    .await
            },
        );
        let deadline = crate::rate_limit::foreground_run_timeout();
        let (result, run_ctx) = match deadline {
            Some(timeout) => match tokio::time::timeout(timeout, run).await {
                Ok(pair) => pair,
                Err(elapsed) => {
                    tracing::warn!(
                        "foreground run_module '{}' against '{}' exceeded the {}s deadline ({})",
                        module,
                        target,
                        timeout.as_secs(),
                        elapsed
                    );
                    // Surface whatever the module produced before it was cut off:
                    // a partial scan is still evidence, and dropping it silently
                    // made a timed-out run indistinguishable from one that
                    // produced nothing.
                    let mut partial = output_buf.drain_stdout();
                    let stderr_partial = output_buf.drain_stderr();
                    if !stderr_partial.is_empty() {
                        partial.push_str("\n--- stderr ---\n");
                        partial.push_str(&stderr_partial);
                    }
                    return Err(rpc_err(
                        crate::rate_limit::FOREGROUND_TIMEOUT,
                        format!(
                            "Module run exceeded the {}s foreground deadline; rerun with background:true{}",
                            timeout.as_secs(),
                            if partial.is_empty() {
                                String::new()
                            } else {
                                format!("\n--- partial output ---\n{}", partial)
                            }
                        ),
                    ));
                }
            },
            None => run.await,
        };

        // Release the foreground-run slot as soon as the run itself is done
        // (before response serialization); early returns above drop it too.
        drop(permit);
        let stdout = output_buf.drain_stdout();
        let stderr = output_buf.drain_stderr();
        drop(run_ctx);
        match result {
            Ok(_) => Ok(json!({
                "status": "completed",
                "module": module,
                "target": target,
                "stdout": stdout,
                "stderr": stderr,
            })),
            Err(e) => Err(rpc_err("MODULE_ERROR", e.to_string())),
        }
    }
}

// ── Check Module ──────────────────────────────────────────────────────

async fn rpc_check_module(params: &Value) -> RpcResult {
    // ArcticFox-compatible `check` endpoint. The Module trait does not
    // expose a dedicated `check()` method. Modules that are purely
    // non-destructive checks advertise `Capabilities { check_only: true }`
    // but are still invoked through `run()`. We search the module by name
    // and, if found, run it as a foreground check. If the module path is
    // not found we return NOT_FOUND so the bridge can distinguish
    // "not found" from "found but unsupported".
    let module = require_str(params, "module")?;
    let target = require_str(params, "target")?;

    if !crate::api::validate_module_name(module) {
        return Err(rpc_err("INVALID_INPUT", "Invalid module name"));
    }
    if !crate::api::validate_target(target) {
        return Err(rpc_err("INVALID_INPUT", "Invalid target"));
    }
    if !crate::commands::is_known_module_path(module) {
        return Err(rpc_err(
            "MODULE_NOT_FOUND",
            format!("Module '{}' not found", module),
        ));
    }

    // SSRF gate (same as run_module).
    if crate::api::is_blocked_target(target) {
        return Err(rpc_err(
            "SSRF_BLOCKED",
            "Target matches blocked cloud metadata range",
        ));
    }
    if let Err((code, msg)) = crate::api::ssrf_gate(target).await {
        return Err(rpc_err(code, msg));
    }

    let verbose = params
        .get("verbose")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Same pre-dispatch re-resolution and foreground concurrency/timeout bounds
    // as `rpc_run_module`, so `POST /api/modules/<m>/check` cannot bypass them.
    let pinned_ips = match crate::api::ssrf_pre_dispatch(target).await {
        Ok(ips) => ips,
        Err((code, msg)) => return Err(rpc_err(code, msg)),
    };
    if pinned_ips.is_empty() {
        tracing::debug!(
            "target '{}' resolved to no addresses (mass-scan keyword or radio address)",
            target
        );
    }
    let permit = match crate::rate_limit::acquire_foreground_run().await {
        Ok(permit) => permit,
        Err((code, msg)) => return Err(rpc_err(&code, msg)),
    };

    let output_buf = crate::output::OutputBuffer::new();
    let buf_clone = output_buf.clone();
    let target_owned = target.to_string();
    let module_owned = module.to_string();

    let module_config = crate::config::ModuleConfig {
        api_mode: true,
        custom_prompts: std::collections::HashMap::new(),
        timeout_secs: None,
    };

    let run = crate::context::run_with_context_target(
        module_config,
        target_owned.clone(),
        || async move {
            crate::output::OUTPUT_BUFFER
                .scope(buf_clone, async move {
                    crate::commands::run_module(&module_owned, &target_owned, verbose).await
                })
                .await
        },
    );
    let deadline = crate::rate_limit::foreground_run_timeout();
    let (result, run_ctx) = match deadline {
        Some(timeout) => match tokio::time::timeout(timeout, run).await {
            Ok(pair) => pair,
            Err(elapsed) => {
                tracing::warn!(
                    "foreground check_module '{}' against '{}' exceeded the {}s deadline ({})",
                    module,
                    target,
                    timeout.as_secs(),
                    elapsed
                );
                let mut partial = output_buf.drain_stdout();
                let stderr_partial = output_buf.drain_stderr();
                if !stderr_partial.is_empty() {
                    partial.push_str("\n--- stderr ---\n");
                    partial.push_str(&stderr_partial);
                }
                return Err(rpc_err(
                    crate::rate_limit::FOREGROUND_TIMEOUT,
                    format!(
                        "Module check exceeded the {}s foreground deadline{}",
                        timeout.as_secs(),
                        if partial.is_empty() {
                            String::new()
                        } else {
                            format!("\n--- partial output ---\n{}", partial)
                        }
                    ),
                ));
            }
        },
        None => run.await,
    };

    drop(permit);
    let stdout = output_buf.drain_stdout();
    let stderr = output_buf.drain_stderr();
    drop(run_ctx);

    match result {
        Ok(_) => Ok(json!({
            "status": "completed",
            "module": module,
            "target": target,
            "stdout": stdout,
            "stderr": stderr,
        })),
        Err(e) => Err(rpc_err("MODULE_ERROR", e.to_string())),
    }
}

async fn rpc_honeypot_check(params: &Value) -> RpcResult {
    let target = require_str(params, "target")?;
    if !crate::api::validate_target(target) {
        return Err(rpc_err("INVALID_INPUT", "Invalid target"));
    }
    // Static literal-range check first (not subject to DNS rebinding), then the
    // resolving check.
    if crate::api::is_blocked_target(target) {
        return Err(rpc_err(
            "SSRF_BLOCKED",
            "Target matches blocked cloud metadata range",
        ));
    }
    // SSRF TOCTOU mitigation: the honeypot check re-resolves `target`, so run
    // the resolving block-check immediately before handoff to shrink the
    // DNS-rebinding window. (A second identical pre-check added nothing — the
    // only meaningful window is right before the check itself.)
    if let Err((code, msg)) = crate::api::ssrf_gate(target).await {
        return Err(rpc_err(code, msg));
    }
    // Return the structured verdict, not just the bool: API consumers need to
    // know WHY a host was judged a honeypot (framework banner vs port profile).
    let verdict = crate::utils::network::honeypot_verdict(target).await;
    Ok(json!({
        "target": target,
        "is_honeypot": verdict.is_honeypot,
        "reason": verdict.reason,
        "open_ports": verdict.open_ports,
        "honeypot_ports": verdict.specific_ports,
        "banners": verdict.signatures,
    }))
}

// ── Options ──────────────────────────────────────────────────────────

async fn rpc_list_options() -> RpcResult {
    let s = crate::tenant::resolve();
    let opts = s.global_options().all().await;
    Ok(json!({"options": opts}))
}

/// The shape contract for one option entry, independent of the store.
///
/// Split out of `rpc_set_option` so the multi-key atomic path can validate the
/// entire request before any write (below), and so the rules are unit-testable.
/// It intentionally performs NO I/O: the destination check lives in
/// `api::validate_option_destination` because it resolves DNS.
fn validate_option_entry(key: &str, value: &str) -> anyhow::Result<()> {
    if key.is_empty() || key.len() > 256 {
        return Err(anyhow::anyhow!(
            "Option key '{}' invalid (1-256 chars)",
            key
        ));
    }
    // Reserved keys (e.g. `__target`) must only be written through their
    // dedicated validated RPC (set_target runs SSRF/format checks); allowing them
    // here would let a caller set the target bypassing those checks.
    if key.starts_with("__") {
        return Err(anyhow::anyhow!(
            "Option key '{}' is reserved; use the dedicated RPC",
            key
        ));
    }
    if value.len() > 4096 {
        return Err(anyhow::anyhow!("Value for '{}' too long (max 4096)", key));
    }
    Ok(())
}

async fn rpc_set_option(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let obj = params
        .as_object()
        .ok_or_else(|| rpc_err("INVALID_INPUT", "params must be an object"))?;
    const MAX_OPTIONS: usize = 256;

    // ── Validate the WHOLE request before writing anything ──────────────
    //
    // The loop below used to `set_checked` as it walked the map, so a request
    // whose 5th entry was malformed left the first four already persisted: the
    // caller got INVALID_INPUT while the store reported the earlier keys as set,
    // and a retry re-applied them. Validate everything up front, then write.
    let mut validated: Vec<(&String, &str)> = Vec::with_capacity(obj.len());
    for (key, val) in obj {
        let value = match val.as_str() {
            Some(v) => v,
            None => {
                return Err(rpc_err(
                    "INVALID_INPUT",
                    format!("Option '{}' value must be a string", key),
                ));
            }
        };
        if let Err(msg) = validate_option_entry(key, value) {
            return Err(rpc_err("INVALID_INPUT", msg.to_string()));
        }
        // Persisted options feed `cfg_prompt_*` with a precedence ABOVE the
        // request target, so a stored destination is a stored SSRF vector: it
        // survives every per-request prompt check and fires on all later runs.
        // Run the same destination validation request prompts get (shared with
        // the MCP `set_option` tool so the two transports cannot diverge).
        if let Err((code, msg)) = crate::api::validate_option_destination(key, value).await {
            return Err(rpc_err(&code, msg));
        }
        validated.push((key, value));
    }

    // Only NEW keys count against the cap: re-setting an existing key used to be
    // counted as growth, so an operator topping up `timeout` on a store that was
    // near the cap was refused with "cap exceeded" although nothing new was
    // being added. Keys are compared in their CANONICAL spelling, because that is
    // what the store keeps — otherwise `PORT` vs `port` looked like two keys.
    let existing_keys: std::collections::HashSet<String> =
        s.global_options().all().await.into_keys().collect();
    let new_keys = validated
        .iter()
        .filter(|(k, _)| !existing_keys.contains(&crate::options::canonical_key(k)))
        .count();
    if existing_keys.len() + new_keys > MAX_OPTIONS {
        return Err(rpc_err(
            "OPTION_LIMIT",
            format!(
                "Options cap exceeded ({} existing + {} new > {} max)",
                existing_keys.len(),
                new_keys,
                MAX_OPTIONS
            ),
        ));
    }

    let mut set_count = 0usize;
    for (key, value) in validated {
        // Route through the typed registry: framework keys are validated and
        // canonicalised here too (the shell and this RPC used to disagree,
        // which is how a file ended up holding both "PORT" and "port").
        if let Err(e) = s.global_options().set_checked(key, value).await {
            return Err(rpc_err(
                "OPTION_ERROR",
                format!("Failed to set '{}': {}", key, e),
            ));
        }
        set_count += 1;
    }
    Ok(json!({"set": set_count}))
}

async fn rpc_delete_option(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let key = require_str(params, "key")?;
    if key.starts_with("__") {
        return Err(rpc_err(
            "INVALID_INPUT",
            format!("Option key '{}' is reserved; use the dedicated RPC", key),
        ));
    }
    if s.global_options().unset(key).await {
        Ok(json!({"deleted": key}))
    } else {
        Err(rpc_err("NOT_FOUND", format!("Option '{}' not found", key)))
    }
}

// ── Credentials ──────────────────────────────────────────────────────

async fn rpc_list_creds(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let all = s.cred_store().list().await;

    let filter_host = params
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let filter_service = params
        .get("service")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let filter_search = params
        .get("search")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let reveal = params
        .get("reveal")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let filtered: Vec<_> = all
        .into_iter()
        .filter(|c| {
            if filter_host.is_some_and(|h| !c.host.contains(h)) {
                return false;
            }
            if filter_service.is_some_and(|s| !c.service.contains(s)) {
                return false;
            }
            if let Some(q) = filter_search {
                let q = q.to_lowercase();
                if !c.host.to_lowercase().contains(&q)
                    && !c.username.to_lowercase().contains(&q)
                    && !c.service.to_lowercase().contains(&q)
                {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .min(1000) as usize;
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let page: Vec<_> = filtered.into_iter().skip(offset).take(limit).collect();

    let creds_json = if reveal {
        serde_json::to_value(&page).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?
    } else {
        let redacted: Vec<Value> = page
            .iter()
            .map(|c| {
                // P3-5: do not leak any prefix of the secret. Previous code
                // returned the first 2 chars, which is up to 50% of a 4-char
                // password and a meaningful credential-stuffing oracle. The
                // unredacted value is still available to authorized callers via
                // `reveal=true`.
                let masked = "********".to_string();
                json!({
                    "id": c.id, "host": c.host, "port": c.port,
                    "service": c.service, "username": c.username,
                    "secret": masked, "cred_type": format!("{:?}", c.cred_type),
                    "valid": c.valid, "source_module": c.source_module,
                })
            })
            .collect();
        serde_json::to_value(redacted).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?
    };

    Ok(json!({"credentials": creds_json, "total": total, "limit": limit, "offset": offset}))
}

async fn rpc_add_cred(params: &Value) -> RpcResult {
    let host = require_str(params, "host")?;
    let username = require_str(params, "username")?;
    let secret = require_str(params, "secret")?;
    let port_raw = params.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
    if port_raw == 0 || port_raw > 65535 {
        return Err(rpc_err("INVALID_INPUT", "port must be 1-65535"));
    }
    let port = port_raw as u16;
    let service = params
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let source = params
        .get("source_module")
        .and_then(|v| v.as_str())
        .unwrap_or("ws");

    if host.len() > 4096 || username.len() > 4096 || secret.len() > 4096 || service.len() > 4096 {
        return Err(rpc_err("INVALID_INPUT", "Field exceeds max length (4096)"));
    }
    if source.is_empty() || source.len() > 256 {
        return Err(rpc_err(
            "INVALID_INPUT",
            "source_module must be 1-256 characters",
        ));
    }

    let cred_type = match params
        .get("cred_type")
        .and_then(|v| v.as_str())
        .unwrap_or("password")
    {
        "password" => crate::cred_store::CredType::Password,
        "hash" => crate::cred_store::CredType::Hash,
        "key" => crate::cred_store::CredType::Key,
        "token" => crate::cred_store::CredType::Token,
        other => {
            return Err(rpc_err(
                "INVALID_INPUT",
                format!(
                    "Unknown cred_type '{}' (valid: password, hash, key, token)",
                    other
                ),
            ));
        }
    };

    let s = crate::tenant::resolve();
    let id = match s
        .cred_store()
        .add(crate::cred_store::NewCred {
            host,
            port,
            service,
            username,
            secret,
            cred_type,
            source_module: source,
        })
        .await
    {
        Some(id) => id,
        None => {
            return Err(rpc_err(
                "STORE_ERROR",
                "Credential add failed (store limit or validation)",
            ));
        }
    };
    Ok(json!({"id": id}))
}

async fn rpc_delete_cred(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let id = require_str(params, "id")?;
    if s.cred_store().delete(id).await {
        Ok(json!({"deleted": id}))
    } else {
        Err(rpc_err(
            "NOT_FOUND",
            format!("Credential '{}' not found", id),
        ))
    }
}

async fn rpc_search_creds(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let query = require_str(params, "q")?;
    if query.len() > 256 {
        return Err(rpc_err("INVALID_INPUT", "Search query too long (max 256)"));
    }
    let reveal = params
        .get("reveal")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let results = s.cred_store().search(query).await;
    let total = results.len();
    let results_json = if reveal {
        serde_json::to_value(&results).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?
    } else {
        let redacted: Vec<Value> = results
            .iter()
            .map(|c| {
                let masked = "********".to_string();
                json!({
                    "id": c.id, "host": c.host, "port": c.port,
                    "service": c.service, "username": c.username,
                    "secret": masked, "cred_type": format!("{:?}", c.cred_type),
                    "valid": c.valid, "source_module": c.source_module,
                })
            })
            .collect();
        serde_json::to_value(redacted).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?
    };
    Ok(json!({"results": results_json, "total": total}))
}

async fn rpc_clear_creds() -> RpcResult {
    let s = crate::tenant::resolve();
    s.cred_store().clear().await;
    Ok(json!({"cleared": true}))
}

// ── Credentials Import (ArcticFox-compatible) ─────────────────────────

async fn rpc_creds_import(params: &Value) -> RpcResult {
    // ArcticFox sends the body as an array of credential
    // objects or a single object. However, the API dispatcher uses
    // `body_into_params!` which flattens the top-level object keys
    // into `params`. For bulk import the bridge sends the whole body
    // as the JSON value, so the dispatcher stores the array under
    // "body" or similar... Actually, the api_dispatcher puts the
    // _object body_ into `body_obj` and `body_into_params!` flattens
    // its keys. For an array body, the dispatcher would have
    // `body_value` as an array but `body_obj` would be empty
    // (since arrays aren't objects). We need to access the original
    // raw body to get the array.

    // The api_dispatcher in src/api.rs passes `body_obj` (the JSON
    // object) to `body_into_params!`. If the body is a JSON array,
    // `body_obj` is empty and `body_value` is the array. We don't
    // have direct access to `body_value` from the dispatcher because
    // only params are passed. For the import route, we require the
    // bridge to wrap the array in an object key "credentials":
    //   POST /api/creds/import  {"credentials": [...]}
    // In the dispatcher, body_into_params! puts each top-level key
    // into params. So params["credentials"] will be the array.

    let entries = params
        .get("credentials")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            rpc_err(
                "INVALID_INPUT",
                "Expected 'credentials' array in request body",
            )
        })?;

    if entries.is_empty() {
        return Err(rpc_err("INVALID_INPUT", "Empty credentials array"));
    }
    if entries.len() > 1000 {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Too many credentials (max 1000 per import)",
        ));
    }

    let s = crate::tenant::resolve();
    let mut imported = 0u64;
    let mut skipped = Vec::new();
    let mut errors = Vec::new();

    // Redaction helper: the import error payload used to echo the ENTIRE
    // submitted entry, secret included — so a typo'd import handed the plaintext
    // password back to the caller in the response body (and into every log that
    // captured it). Identify the rejected entry by its non-secret fields only.
    fn redacted_entry(entry: &Value) -> Value {
        json!({
            "host": entry.get("host").and_then(|v| v.as_str()).unwrap_or(""),
            "port": entry.get("port").and_then(|v| v.as_u64()).unwrap_or(0),
            "username": entry.get("username").and_then(|v| v.as_str()).unwrap_or(""),
            "service": entry.get("service").and_then(|v| v.as_str()).unwrap_or(""),
        })
    }

    for entry in entries {
        let host = entry.get("host").and_then(|v| v.as_str()).unwrap_or("");
        if host.is_empty() || host.len() > 4096 {
            errors
                .push(json!({"entry": redacted_entry(entry), "error": "Invalid or missing host"}));
            continue;
        }

        let port = entry.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
        if port == 0 || port > 65535 {
            errors.push(
                json!({"entry": redacted_entry(entry), "error": "Invalid port (1-65535 required)"}),
            );
            continue;
        }

        let username = entry.get("username").and_then(|v| v.as_str()).unwrap_or("");
        if username.is_empty() || username.len() > 4096 {
            errors.push(
                json!({"entry": redacted_entry(entry), "error": "Invalid or missing username"}),
            );
            continue;
        }

        // ArcticFox uses "password", RustSploit uses "secret".
        let secret = entry
            .get("password")
            .or_else(|| entry.get("secret"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if secret.is_empty() || secret.len() > 4096 {
            errors.push(json!({"entry": redacted_entry(entry), "error": "Invalid or missing password/secret"}));
            continue;
        }

        let service = entry
            .get("service")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        if service.len() > 4096 {
            errors.push(json!({"entry": redacted_entry(entry), "error": "Service name too long"}));
            continue;
        }

        // Caller-supplied attribution string. Every other caller-facing field in
        // this handler is length-bounded; `source` was not, so an unbounded value
        // was echoed into the stored credential row (and the response).
        let source = entry
            .get("source")
            .or_else(|| entry.get("source_module"))
            .and_then(|v| v.as_str())
            .unwrap_or("arcticfox");
        if source.is_empty() || source.len() > 256 {
            errors.push(json!({
                "entry": redacted_entry(entry),
                "error": "source/source_module must be 1-256 characters",
            }));
            continue;
        }

        let cred_type = entry
            .get("cred_type")
            .and_then(|v| v.as_str())
            .map(|ct| match ct.to_lowercase().as_str() {
                "hash" => crate::cred_store::CredType::Hash,
                "key" => crate::cred_store::CredType::Key,
                "token" => crate::cred_store::CredType::Token,
                _ => crate::cred_store::CredType::Password,
            })
            .unwrap_or(crate::cred_store::CredType::Password);

        match s
            .cred_store()
            .add(crate::cred_store::NewCred {
                host,
                port: port as u16,
                service,
                username,
                secret,
                cred_type,
                source_module: source,
            })
            .await
        {
            Some(_id) => {
                imported += 1;
            }
            None => {
                skipped.push(json!({"host": host, "port": port, "username": username, "reason": "duplicate or store full"}));
            }
        }
    }

    Ok(json!({
        "imported": imported,
        "skipped": skipped.len() as u64,
        "skipped_details": skipped,
        "errors": errors,
    }))
}

// ── Hosts ────────────────────────────────────────────────────────────

async fn rpc_list_hosts(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let all = s.workspace().hosts().await;
    let filter_os = params
        .get("os")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let filter_search = params
        .get("search")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let filtered: Vec<_> = all
        .into_iter()
        .filter(|h| {
            if let Some(os) = filter_os {
                match h.os_guess {
                    Some(ref guess) if guess.to_lowercase().contains(&os.to_lowercase()) => {}
                    _ => return false,
                }
            }
            if let Some(q) = filter_search {
                let q = q.to_lowercase();
                if !h.ip.to_lowercase().contains(&q)
                    && !h
                        .hostname
                        .as_deref()
                        .unwrap_or("")
                        .to_lowercase()
                        .contains(&q)
                {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .min(1000) as usize;
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let page: Vec<_> = filtered.into_iter().skip(offset).take(limit).collect();

    let hosts_json =
        serde_json::to_value(&page).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?;
    Ok(json!({"hosts": hosts_json, "total": total, "limit": limit, "offset": offset}))
}

async fn rpc_add_host(params: &Value) -> RpcResult {
    let ip = require_str(params, "ip")?;
    if ip.len() > 256 || ip.chars().any(|c| c.is_control()) {
        return Err(rpc_err("INVALID_INPUT", "Invalid IP format"));
    }
    if !ip
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | ':' | '-' | '[' | ']'))
    {
        return Err(rpc_err("INVALID_INPUT", "IP contains invalid characters"));
    }
    let hostname = params.get("hostname").and_then(|v| v.as_str());
    if hostname.is_some_and(|h| h.len() > 256 || h.chars().any(|c| c.is_control())) {
        return Err(rpc_err(
            "INVALID_INPUT",
            "hostname too long or contains control chars",
        ));
    }
    let os_guess = params.get("os_guess").and_then(|v| v.as_str());
    if os_guess.is_some_and(|o| o.len() > 256 || o.chars().any(|c| c.is_control())) {
        return Err(rpc_err(
            "INVALID_INPUT",
            "os_guess too long or contains control chars",
        ));
    }
    let s = crate::tenant::resolve();
    // `add_host` rejects entries that are neither an IP nor a dotted
    // hostname; surface that as `INVALID_INPUT` rather than reporting success.
    if !s.workspace().add_host(ip, hostname, os_guess).await {
        return Err(rpc_err(
            "INVALID_INPUT",
            format!(
                "'{}' is not a valid IP address or hostname (hostnames need at least one dot)",
                ip
            ),
        ));
    }
    Ok(json!({"added": ip}))
}

async fn rpc_delete_host(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let ip = require_str(params, "ip")?;
    if s.workspace().delete_host(ip).await {
        Ok(json!({"deleted": ip}))
    } else {
        Err(rpc_err("NOT_FOUND", format!("Host '{}' not found", ip)))
    }
}

async fn rpc_add_host_note(params: &Value) -> RpcResult {
    let ip = require_str(params, "ip")?;
    let note = require_str(params, "note")?;
    if note.len() > 4096 {
        return Err(rpc_err("INVALID_INPUT", "Note too long (max 4096)"));
    }
    let s = crate::tenant::resolve();
    if s.workspace().add_note(ip, note).await {
        Ok(json!({"added": true}))
    } else {
        Err(rpc_err(
            "NOT_FOUND",
            format!("Host '{}' not found or note limit reached", ip),
        ))
    }
}

async fn rpc_clear_hosts() -> RpcResult {
    let s = crate::tenant::resolve();
    s.workspace()
        .clear_hosts()
        .await
        .map_err(|e| rpc_err("INTERNAL", format!("Failed to clear hosts: {e:#}")))?;
    Ok(json!({"cleared": true}))
}

// ── Services ─────────────────────────────────────────────────────────

async fn rpc_list_services(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let all = s.workspace().services().await;
    let filter_host = params
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let filter_port = params
        .get("port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok());
    let filter_search = params
        .get("search")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let filtered: Vec<_> = all
        .into_iter()
        .filter(|s| {
            if filter_host.is_some_and(|h| !s.host.contains(h)) {
                return false;
            }
            if filter_port.is_some_and(|p| s.port != p) {
                return false;
            }
            if let Some(q) = filter_search {
                let q = q.to_lowercase();
                if !s.host.to_lowercase().contains(&q)
                    && !s.service_name.to_lowercase().contains(&q)
                {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .min(1000) as usize;
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let page: Vec<_> = filtered.into_iter().skip(offset).take(limit).collect();

    let services_json =
        serde_json::to_value(&page).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?;
    Ok(json!({"services": services_json, "total": total, "limit": limit, "offset": offset}))
}

async fn rpc_add_service(params: &Value) -> RpcResult {
    let host = require_str(params, "host")?;
    let port_raw = params.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
    if port_raw == 0 || port_raw > 65535 {
        return Err(rpc_err("INVALID_INPUT", "port must be 1-65535"));
    }
    let port = port_raw as u16;
    let service_name = require_str(params, "service_name")?;
    let protocol = params
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp");
    let version = params.get("version").and_then(|v| v.as_str());

    if host.len() > 256 || host.chars().any(|c| c.is_control()) {
        return Err(rpc_err(
            "INVALID_INPUT",
            "host too long or contains control chars",
        ));
    }
    if protocol.len() > 256 || protocol.chars().any(|c| c.is_control()) {
        return Err(rpc_err(
            "INVALID_INPUT",
            "protocol too long or contains control chars",
        ));
    }
    if service_name.len() > 256 || service_name.chars().any(|c| c.is_control()) {
        return Err(rpc_err(
            "INVALID_INPUT",
            "service_name too long or contains control chars",
        ));
    }
    if version.is_some_and(|v| v.len() > 256 || v.chars().any(|c| c.is_control())) {
        return Err(rpc_err(
            "INVALID_INPUT",
            "version too long or contains control chars",
        ));
    }

    let s = crate::tenant::resolve();
    // `Workspace::add_service` rejects a service whose parent host was never
    // tracked (and a failed persist). The Result used to be dropped in
    // statement position, so a service that was never stored was reported as
    // "added" — and `list_services` then contradicted the answer.
    match s
        .workspace()
        .add_service(host, port, protocol, service_name, version)
        .await
    {
        Ok(()) => Ok(json!({"added": format!("{}:{}", host, port)})),
        Err(e) => Err(rpc_err(
            "STORE_ERROR",
            format!("Failed to add service {}:{}: {}", host, port, e),
        )),
    }
}

async fn rpc_delete_service(params: &Value) -> RpcResult {
    let host = require_str(params, "host")?;
    let port_raw = params.get("port").and_then(|v| v.as_u64()).unwrap_or(0);
    if port_raw == 0 || port_raw > 65535 {
        return Err(rpc_err("INVALID_INPUT", "port must be 1-65535"));
    }
    let port = port_raw as u16;
    // Optional protocol scoping: omit to delete every protocol on the port.
    let protocol = params.get("protocol").and_then(|v| v.as_str());
    let s = crate::tenant::resolve();
    if s.workspace().delete_service(host, port, protocol).await {
        Ok(json!({"deleted": format!("{}:{}", host, port)}))
    } else {
        Err(rpc_err(
            "NOT_FOUND",
            format!("Service {}:{} not found", host, port),
        ))
    }
}

// ── Loot ─────────────────────────────────────────────────────────────

async fn rpc_list_loot(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let all = s.loot_store().list().await;
    let filter_host = params
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let filter_type = params
        .get("loot_type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let filter_search = params
        .get("search")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let filtered: Vec<_> = all
        .into_iter()
        .filter(|l| {
            if filter_host.is_some_and(|h| !l.host.contains(h)) {
                return false;
            }
            if filter_type.is_some_and(|t| !l.loot_type.contains(t)) {
                return false;
            }
            if let Some(q) = filter_search {
                let q = q.to_lowercase();
                if !l.host.to_lowercase().contains(&q) && !l.description.to_lowercase().contains(&q)
                {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    let limit = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(50)
        .min(1000) as usize;
    let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let page: Vec<_> = filtered.into_iter().skip(offset).take(limit).collect();

    let loot_json =
        serde_json::to_value(&page).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?;
    Ok(json!({"loot": loot_json, "total": total, "limit": limit, "offset": offset}))
}

async fn rpc_add_loot(params: &Value) -> RpcResult {
    let host = require_str(params, "host")?;
    let loot_type = require_str(params, "loot_type")?;
    let data = require_str(params, "data")?;
    let description = params
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let source = params
        .get("source_module")
        .and_then(|v| v.as_str())
        .unwrap_or("ws");

    if host.len() > 256 || loot_type.len() > 256 {
        return Err(rpc_err(
            "INVALID_INPUT",
            "host or loot_type too long (max 256)",
        ));
    }
    if description.len() > 4096 {
        return Err(rpc_err("INVALID_INPUT", "description too long (max 4096)"));
    }
    if source.is_empty() || source.len() > 256 {
        return Err(rpc_err(
            "INVALID_INPUT",
            "source_module must be 1-256 characters",
        ));
    }
    const MAX_LOOT_DATA: usize = 100 * 1024 * 1024;
    if data.len() > MAX_LOOT_DATA {
        return Err(rpc_err(
            "INVALID_INPUT",
            format!(
                "Data too large ({} bytes, max {} MB)",
                data.len(),
                MAX_LOOT_DATA / 1024 / 1024
            ),
        ));
    }

    let s = crate::tenant::resolve();
    match s
        .loot_store()
        .add_text(host, loot_type, description, data, source)
        .await
    {
        Some(id) => Ok(json!({"id": id})),
        None => Err(rpc_err(
            "STORE_ERROR",
            "Failed to store loot (limit or I/O error)",
        )),
    }
}

async fn rpc_delete_loot(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let id = require_str(params, "id")?;
    if s.loot_store().delete(id).await {
        Ok(json!({"deleted": id}))
    } else {
        Err(rpc_err("NOT_FOUND", format!("Loot '{}' not found", id)))
    }
}

async fn rpc_search_loot(params: &Value) -> RpcResult {
    let s = crate::tenant::resolve();
    let query = require_str(params, "q")?;
    if query.len() > 256 {
        return Err(rpc_err("INVALID_INPUT", "Search query too long (max 256)"));
    }
    let results = s.loot_store().search(query).await;
    let results_json =
        serde_json::to_value(&results).map_err(|e| rpc_err("SERIALIZE_ERROR", e.to_string()))?;
    Ok(json!({"results": results_json, "total": results.len()}))
}

async fn rpc_clear_loot() -> RpcResult {
    let s = crate::tenant::resolve();
    s.loot_store().clear().await;
    Ok(json!({"cleared": true}))
}

// ── Workspace ────────────────────────────────────────────────────────

async fn rpc_get_workspace() -> RpcResult {
    let s = crate::tenant::resolve();
    let name = s.workspace().current_name().await;
    let hosts = s.workspace().hosts().await;
    let services = s.workspace().services().await;
    Ok(json!({
        "name": name,
        "host_count": hosts.len(),
        "service_count": services.len(),
    }))
}

async fn rpc_switch_workspace(params: &Value) -> RpcResult {
    let name = require_str(params, "name")?;
    if name.len() > 64
        || name
            .chars()
            .any(|c| !c.is_alphanumeric() && c != '_' && c != '-')
    {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Workspace name must be 1-64 alphanumeric chars, dashes, or underscores",
        ));
    }
    let s = crate::tenant::resolve();
    // `Workspace::switch` persists the workspace being left first. A failed save
    // (disk full, EACCES) used to be dropped in statement position and the RPC
    // still reported success, so the operator lost the previous workspace's
    // unsaved hosts with no diagnostic at all.
    match s.workspace().switch(name).await {
        Ok(()) => Ok(json!({"workspace": name})),
        Err(e) => Err(rpc_err(
            "STORE_ERROR",
            format!("Failed to switch to workspace '{}': {}", name, e),
        )),
    }
}

async fn rpc_list_workspaces() -> RpcResult {
    let s = crate::tenant::resolve();
    let workspaces = s.workspace().list_workspaces().await;
    Ok(json!({"workspaces": workspaces}))
}

// ── Jobs ─────────────────────────────────────────────────────────────

async fn rpc_list_jobs() -> RpcResult {
    let s = crate::tenant::resolve();
    let jobs = s.job_manager().list();
    let items: Vec<Value> = jobs.iter().map(|(id, module, target, started, status)| {
        json!({"id": id, "module": module, "target": target, "started": started, "status": status})
    }).collect();
    Ok(json!({
        "jobs": items,
        "total": items.len(),
        "running": s.job_manager().running_count(),
        "max_running": s.job_manager().get_max_running(),
    }))
}

async fn rpc_get_job(params: &Value) -> RpcResult {
    let id_u64 = params
        .get("id")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_err("INVALID_INPUT", "Missing required parameter: id"))?;
    let id = u32::try_from(id_u64)
        .map_err(|e| rpc_err("INVALID_INPUT", format!("id exceeds u32 range: {e}")))?;
    let from = params.get("from").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

    let s = crate::tenant::resolve();
    match s.job_manager().get_detail(id) {
        Some((module, target, started, status, progress)) => {
            let (output, total_pushed) = progress.get_output(from);
            Ok(json!({
                "id": id,
                "module": module,
                "target": target,
                "started": started,
                "status": status,
                "output": output,
                // Absolute cumulative cursor, not `from + output.len()`:
                // with a sliding output buffer those differ once the window
                // has wrapped, which is exactly when a client starts to lose
                // lines. Advancing to the true total is also idempotent for a
                // client that re-polls the same `from`.
                "output_offset": total_pushed.max(from),
                "success_count": progress.success_count.load(Ordering::Relaxed),
                "fail_count": progress.fail_count.load(Ordering::Relaxed),
                "total_targets": progress.total_targets.load(Ordering::Relaxed),
            }))
        }
        None => Err(rpc_err("NOT_FOUND", format!("Job {} not found", id))),
    }
}

async fn rpc_kill_job(params: &Value) -> RpcResult {
    let id_u64 = params
        .get("id")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_err("INVALID_INPUT", "Missing required parameter: id"))?;
    let id = u32::try_from(id_u64)
        .map_err(|e| rpc_err("INVALID_INPUT", format!("id exceeds u32 range: {e}")))?;
    let s = crate::tenant::resolve();
    if s.job_manager().kill(id) {
        Ok(json!({"killed": id}))
    } else {
        Err(rpc_err("NOT_FOUND", format!("Job {} not found", id)))
    }
}

async fn rpc_set_job_limit(params: &Value) -> RpcResult {
    let limit_u64 = params
        .get("limit")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| rpc_err("INVALID_INPUT", "Missing required parameter: limit"))?;
    let limit = u32::try_from(limit_u64)
        .map_err(|e| rpc_err("INVALID_INPUT", format!("limit exceeds u32 range: {e}")))?;
    if limit == 0 || limit > 100 {
        return Err(rpc_err("INVALID_INPUT", "limit must be 1-100"));
    }
    let s = crate::tenant::resolve();
    s.job_manager().set_max_running(limit);
    Ok(json!({"max_running": limit}))
}

// ── Spool ────────────────────────────────────────────────────────────

async fn rpc_spool_status() -> RpcResult {
    let tenant_id = crate::context::current_tenant_id_or_empty();
    // Only report active if the spool is owned by the requesting tenant
    // (exact owner match, not a filename prefix that '_' could collide on).
    let is_mine = crate::spool::SPOOL.owner().as_deref() == Some(tenant_id.as_str());
    let filename = if is_mine {
        crate::spool::SPOOL.current_file()
    } else {
        None
    };
    Ok(json!({"active": crate::spool::SPOOL.is_active() && is_mine, "filename": filename}))
}

async fn rpc_spool_start(params: &Value) -> RpcResult {
    let filename = require_str(params, "filename")?;
    if filename.len() > 255 {
        return Err(rpc_err("INVALID_INPUT", "Filename too long (max 255)"));
    }
    if !filename.is_ascii() {
        return Err(rpc_err("INVALID_INPUT", "Filename must be ASCII"));
    }
    if filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
        || filename.contains('\0')
        || filename.starts_with('.')
    {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Filename contains invalid characters or path traversal",
        ));
    }
    if !filename
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(rpc_err(
            "INVALID_INPUT",
            "Filename must be alphanumeric with _ - . only",
        ));
    }
    let tenant_id = crate::context::current_tenant_id_or_empty();
    // Keep the tenant prefix in the on-disk filename so different tenants' spool
    // files never collide; ownership itself is checked and claimed atomically
    // inside `SPOOL.start_if_unowned_or_same` under the write lock.
    let scoped_filename = format!("{}_{}", tenant_id, filename);
    match crate::spool::SPOOL.start_if_unowned_or_same(&scoped_filename, &tenant_id) {
        Ok(true) => Ok(json!({"started": filename})),
        Ok(false) => Err(rpc_err(
            "SPOOL_BUSY",
            "Another session is currently spooling; try again later",
        )),
        Err(e) => Err(rpc_err("SPOOL_ERROR", format!("{:#}", e))),
    }
}

async fn rpc_spool_stop() -> RpcResult {
    let tenant_id = crate::context::current_tenant_id_or_empty();
    if !crate::spool::SPOOL.is_active() {
        return Err(rpc_err("SPOOL_ERROR", "Spool is not active"));
    }
    // Exact owner match: a tenant may only stop its own spool.
    if crate::spool::SPOOL.owner().as_deref() != Some(tenant_id.as_str()) {
        return Err(rpc_err(
            "SPOOL_ERROR",
            "Spool is not active for this tenant",
        ));
    }
    match crate::spool::SPOOL.stop() {
        Some(name) => Ok(json!({"stopped": name})),
        None => Err(rpc_err("SPOOL_ERROR", "Spool is not active")),
    }
}

// ── Results ──────────────────────────────────────────────────────────

async fn rpc_list_results() -> RpcResult {
    let tenant_id = crate::context::current_tenant_id_or_empty();
    let results_dir = crate::config::try_results_dir()
        .map_err(|e| rpc_err("IO_ERROR", format!("Results directory unavailable: {e:#}")))?
        .join(&tenant_id);
    // Async metadata probe instead of the blocking `Path::exists()`: an Err
    // (missing dir or unreadable) means "no results", matching the old check.
    if tokio::fs::metadata(&results_dir).await.is_err() {
        return Ok(json!({"files": [], "total": 0}));
    }
    let mut files = Vec::new();
    let mut entries = match tokio::fs::read_dir(&results_dir).await {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!("Failed to read results directory: {}", e);
            return Ok(json!({"files": [], "total": 0}));
        }
    };
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(e)) => e,
            Ok(None) => break,
            Err(e) => {
                tracing::debug!("Skipping unreadable entry: {}", e);
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().to_string();
        if name.ends_with(".txt") && crate::api::validate_result_filename(&name) {
            let meta = entry.metadata().await;
            files.push(json!({
                "filename": name,
                "size": meta.as_ref().map(|m| m.len()).unwrap_or(0),
            }));
        }
    }
    Ok(json!({"files": files, "total": files.len()}))
}

async fn rpc_get_result(params: &Value) -> RpcResult {
    let filename = require_str(params, "filename")?;
    if !crate::api::validate_result_filename(filename) {
        return Err(rpc_err("INVALID_INPUT", "Invalid result filename"));
    }
    let tenant_id = crate::context::current_tenant_id_or_empty();
    let tenant_results_dir = crate::config::try_results_dir()
        .map_err(|e| rpc_err("IO_ERROR", format!("Results directory unavailable: {e:#}")))?
        .join(&tenant_id);
    let path = tenant_results_dir.join(filename);
    // Path traversal protection: verify resolved path stays within the tenant's results dir
    let canonical_path = tokio::fs::canonicalize(&path).await.map_err(|e| {
        rpc_err(
            "NOT_FOUND",
            format!("Result file '{}' not found: {}", filename, e),
        )
    })?;
    let canonical_dir = tokio::fs::canonicalize(&tenant_results_dir)
        .await
        .map_err(|e| rpc_err("IO_ERROR", format!("Results directory error: {}", e)))?;
    if !canonical_path.starts_with(&canonical_dir) {
        return Err(rpc_err(
            "SECURITY",
            "Path traversal detected in result filename",
        ));
    }
    // Open the original path with O_NOFOLLOW after verifying canonical containment
    // so symlinks (even inside `canonical_dir`) are rejected atomically at open time.
    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    open_opts.custom_flags(crate::native::io::O_NOFOLLOW);
    let mut file = open_opts.open(&path).await.map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(crate::native::io::ELOOP) {
            return rpc_err("SECURITY", "Symlink result files are not allowed");
        }
        rpc_err("IO_ERROR", e.to_string())
    })?;
    let file_meta = file
        .metadata()
        .await
        .map_err(|e| rpc_err("IO_ERROR", e.to_string()))?;
    if !file_meta.is_file() {
        return Err(rpc_err("INVALID_INPUT", "Result path is not a regular file"));
    }
    // Match the 10 MiB response envelope cap in `pq_middleware` (leave room for
    // JSON escaping) so an enormous result file cannot OOM the API server.
    const MAX_RESULT_READ_BYTES: usize = 8 * 1024 * 1024;
    let max_bytes_u64 = u64::try_from(MAX_RESULT_READ_BYTES).unwrap_or(u64::MAX);
    if file_meta.len() > max_bytes_u64 {
        return Err(rpc_err(
            "INVALID_INPUT",
            format!(
                "Result file exceeds {} byte read limit",
                MAX_RESULT_READ_BYTES
            ),
        ));
    }
    let bytes = crate::utils::safe_io::read_async_capped(&mut file, MAX_RESULT_READ_BYTES)
        .await
        .map_err(|e| rpc_err("IO_ERROR", e.to_string()))?;
    let content =
        String::from_utf8(bytes).map_err(|e| rpc_err("IO_ERROR", format!("invalid UTF-8: {e}")))?;
    Ok(json!({"filename": filename, "content": content, "size": content.len()}))
}

// ── Export ────────────────────────────────────────────────────────────

async fn rpc_export(params: &Value) -> RpcResult {
    let format = params
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or("json");
    match format {
        "json" => {
            let data = crate::export::export_json_string()
                .await
                .map_err(|e| rpc_err("EXPORT_ERROR", e.to_string()))?;
            Ok(json!({"format": "json", "data": data}))
        }
        "csv" => {
            let csv = crate::export::export_csv_string()
                .await
                .map_err(|e| rpc_err("EXPORT_ERROR", e.to_string()))?;
            Ok(json!({"format": "csv", "data": csv}))
        }
        "summary" => {
            let summary = crate::export::export_summary_string()
                .await
                .map_err(|e| rpc_err("EXPORT_ERROR", e.to_string()))?;
            Ok(json!({"format": "summary", "data": summary}))
        }
        "html" => {
            let html = crate::export::export_html_string()
                .await
                .map_err(|e| rpc_err("EXPORT_ERROR", e.to_string()))?;
            Ok(json!({"format": "html", "data": html}))
        }
        "sarif" => {
            let sarif = crate::export::export_sarif_string()
                .await
                .map_err(|e| rpc_err("EXPORT_ERROR", e.to_string()))?;
            Ok(json!({"format": "sarif", "data": sarif}))
        }
        _ => Err(rpc_err(
            "INVALID_INPUT",
            "format must be json, csv, summary, html, or sarif",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One option entry's shape contract (lengths, reserved keys). This is the
    /// pure half of the multi-key `set_option` path, which validates EVERY entry
    /// before writing any of them.
    #[test]
    fn option_entry_shape_contract() {
        assert!(validate_option_entry("timeout", "60").is_ok()); // audit-allow: test
        assert!(validate_option_entry("port", "2323").is_ok()); // audit-allow: test
        // Reserved transport state.
        for key in ["__target", "__", "__anything"] {
            assert!(
                // audit-allow: test
                validate_option_entry(key, "x").is_err(),
                "{key} must be refused"
            ); // audit-allow: test
        }
        // Bad key / value lengths.
        assert!(validate_option_entry("", "x").is_err()); // audit-allow: test
        assert!(validate_option_entry(&"k".repeat(257), "x").is_err()); // audit-allow: test
        assert!(validate_option_entry("k", &"v".repeat(4097)).is_err()); // audit-allow: test
        // The cap is exactly 256/4096, and an entry at the limit is accepted.
        assert!(validate_option_entry(&"k".repeat(256), &"v".repeat(4096)).is_ok()); // audit-allow: test
    }

    /// A slot is released exactly once on Drop, and the per-tenant cap is
    /// enforced independently of the process-wide one — a single tenant must not
    /// be able to consume every slot in the process.
    #[tokio::test]
    async fn ws_slots_are_per_tenant_and_released() {
        let slots = Arc::new(WsSlots::new());
        let tenant = format!("unit-test-tenant-{}", std::process::id());
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_TENANT {
            match slots.claim(&tenant).await {
                Some(guard) => held.push(guard),
                None => panic!("per-tenant cap must admit MAX_CONNECTIONS_PER_TENANT"), // audit-allow: test
            }
        }
        assert!(
            // audit-allow: test
            slots.claim(&tenant).await.is_none(),
            "one more slot for the same tenant must be refused"
        ); // audit-allow: test
        // A different tenant still gets its own allowance.
        let other = format!("unit-test-other-{}", std::process::id());
        assert!(slots.claim(&other).await.is_some()); // audit-allow: test
        // Dropping a guard releases the tenant slot, so the cap frees up.
        drop(held.pop());
        assert!(slots.claim(&tenant).await.is_some()); // audit-allow: test
        drop(held);
        assert_eq!(slots.total.load(Ordering::Acquire), 0); // audit-allow: test
        let per_tenant = slots.per_tenant.lock().unwrap_or_else(|e| e.into_inner());
        assert!(per_tenant.is_empty(), "tenant entries must be cleaned up"); // audit-allow: test
    }

    /// The nested REST route reconstruction is shared with the MCP/WS surfaces
    /// through `api::nested_module_route`; this pins the pure contract here too.
    #[test]
    fn run_module_prompts_reject_shell_metacharacters() {
        for bad in ["$(id)", "`id`", "a|b", "x;y", "a\nb", "${HOME}"] {
            let verdict = crate::api::validate_prompt_key_and_value("cmd", bad);
            let err = verdict.unwrap_err().to_string(); // audit-allow: test
            assert!(err.contains("Shell metacharacters")); // audit-allow: test
        }
        for key in ["port", "output_file", "user", "a"] {
            assert!(crate::api::validate_prompt_key_and_value(key, "8080").is_ok()); // audit-allow: test
        }
        for key in ["port-x", "port.x", "", "port x"] {
            assert!(
                // audit-allow: test
                crate::api::validate_prompt_key_and_value(key, "8080").is_err(),
                "{key:?} must be refused"
            ); // audit-allow: test
        }
    }
}
