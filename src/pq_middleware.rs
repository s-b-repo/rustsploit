//! Axum middleware for transparent PQ encryption/decryption on all API routes.
//!
//! - If `X-PQ-Session` header → decrypt request, encrypt response
//! - If absent → reject with 401 (PQ is mandatory)
//! - `POST /pq/handshake` → establish new PQ session

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{HeaderValue, Request, Response, StatusCode},
    middleware::Next,
    response::IntoResponse,
};
use base64::Engine;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};

use crate::pq_channel::{
    ClientPublicIdentity, HandshakeRequest, HandshakeResponse, HostIdentity, PqSession,
    SessionStore, decrypt_request, encrypt_response, process_handshake, remove_authorized_key,
    upsert_authorized_key,
};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Shared PQ state — passed via Axum extension, not State extractor.
pub struct PqSharedState {
    pub sessions: SessionStore,
    pub host_identity: Arc<HostIdentity>,
    /// Mutable so `/pq/register-key` can append a new client at runtime
    /// without restarting the server.
    pub authorized_keys: RwLock<Vec<ClientPublicIdentity>>,
    pub authorized_keys_path: PathBuf,
    pub handshake_rate_limiter: HandshakeRateLimiter,
    /// One-time enrollment token printed at startup. Set to `Some(_)` until
    /// the first successful `/pq/register-key` consumes it; `None` thereafter
    /// (further key changes must use the established PQ session). Compared
    /// in constant time. `None` makes the endpoint return 403.
    pub enrollment_token: Mutex<Option<String>>,
}

const MAX_PQ_SESSIONS: usize = 1000;
const MAX_TRACKED_IPS: usize = 10_000;
pub(crate) const HANDSHAKE_RATE_WINDOW_SECS: u64 = 60;
/// Per-IP budget for unauthenticated PQ bootstrap endpoints
/// (`/pq/handshake`, `/pq/register-key`), enforced BEFORE the body is read
/// and before any base64 decode or key-size validation, so an unauthenticated
/// flood costs a counter bump rather than a McEliece key validation (3.12).
const UNAUTH_RATE_MAX_PER_IP: usize = 20;
/// Pre-parse cap on the `/pq/register-key` JSON body (3.12). The body carries
/// base64 of a 524160-byte McEliece public key (~700 KiB base64) plus two
/// smaller keys, so ~1 MiB is the legitimate ceiling and everything beyond it
/// is rejected before any base64 decode or key validation runs.
const MAX_REGISTER_KEY_BODY_BYTES: usize = 1024 * 1024;
/// Pre-parse cap on the `/pq/handshake` JSON body (3.12). The request is a
/// handful of 32-byte keys plus small ciphertexts, so 64 KiB is generous.
const MAX_HANDSHAKE_BODY_BYTES: usize = 64 * 1024;
/// Hard cap on the PQ request ciphertext body read by the middleware before
/// the session is even known (3.9). A garbage/unknown session id now costs one
/// bounded 64 KiB read instead of buffering up to 2 MiB first.
const MAX_PQ_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Per-IP budget for failed decrypts on the PQ HTTP path (3.9). Exceeding it
/// blocks the source for the same window, so a CPU-amplification attacker who
/// replays garbage at a valid-looking session id cannot keep burning ChaCha
/// cycles.
const DECRYPT_FAIL_MAX_PER_IP: usize = 20;
/// Window (seconds) for the failed-decrypt budget and for the unauthenticated
/// pre-parse budget — one window serves both so the numbers stay comparable.
const RATE_WINDOW_SECS: u64 = 60;
/// Backoff once the decrypt-failure budget is exhausted (seconds).
const DECRYPT_FAIL_BACKOFF_SECS: u64 = 30;
/// Bound on the log-sanitized identity so a hostile `client_name` cannot
/// inject newlines/ANSI into the audit log or pad a log line unbounded.
const MAX_LOG_NAME_LEN: usize = 64;

/// Render a peer-supplied identity safe for one log line: strip control
/// characters (log injection / ANSI escape), cap the length, and mark the
/// empty case explicitly. Never fails, never echoes raw bytes.
fn sanitize_log_name(name: &str) -> String {
    let mut out = String::with_capacity(MAX_LOG_NAME_LEN.min(name.len()) + 2);
    let mut count = 0usize;
    for c in name.chars() {
        if count >= MAX_LOG_NAME_LEN {
            out.push('…');
            break;
        }
        if c.is_control() || c == '\u{7f}' {
            out.push('?');
        } else {
            out.push(c);
        }
        count += 1;
    }
    if out.is_empty() {
        out.push_str("<unnamed>");
    }
    out
}

/// Identity proven by AEAD on the current request. Injected as a request
/// extension by `pq_middleware`; handlers should prefer this over any
/// header- or body-supplied identity claim.
#[derive(Clone, Debug)]
pub struct AuthenticatedIdentity {
    pub client_name: String,
}

pub type HandshakeRateLimiter = Arc<Mutex<HashMap<IpAddr, Vec<Instant>>>>;

pub fn new_handshake_rate_limiter() -> HandshakeRateLimiter {
    Arc::new(Mutex::new(HashMap::new()))
}

/// Per-IP failed-decrypt counter with backoff (3.9).
///
/// One AEAD verification costs a ChaCha20-Poly1305 open over up to a 64 KiB
/// body — cheap per request, but unbounded if an attacker who knows (or
/// guesses) a session id can keep feeding it garbage. This throttles the
/// *decrypt path itself*: once an IP burns `DECRYPT_FAIL_MAX_PER_IP` failures
/// in the window it is locked out for `DECRYPT_FAIL_BACKOFF_SECS`.
///
/// Process-global (not a `PqSharedState` field) on purpose: the middleware
/// needs it before it has resolved anything per-connection, and keeping it
/// out of the state struct means the constructor used by the API server does
/// not have to learn about it.
pub struct DecryptFailThrottle {
    failures: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    blocked_until: Mutex<HashMap<IpAddr, Instant>>,
}

impl DecryptFailThrottle {
    fn new() -> Self {
        Self {
            failures: Mutex::new(HashMap::new()),
            blocked_until: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` when the caller must be refused right now, and prunes
    /// stale buckets across the whole map so distinct IPs cannot grow memory
    /// without bound. Called before the (expensive) decrypt runs.
    async fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(RATE_WINDOW_SECS);
        let mut blocked = self.blocked_until.lock().await;
        blocked.retain(|_, until| now < *until);
        if blocked.contains_key(&ip) {
            tracing::debug!("PQ decrypt-fail throttle is blocking {} (in backoff)", ip);
            return true;
        }
        drop(blocked);
        let mut failures = self.failures.lock().await;
        failures.retain(|_, ts| {
            ts.retain(|t| now.duration_since(*t) < window);
            !ts.is_empty()
        });
        false
    }

    /// Record one failed decrypt; engage a backoff when the budget is spent.
    async fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(RATE_WINDOW_SECS);
        let mut failures = self.failures.lock().await;
        failures.retain(|_, ts| {
            ts.retain(|t| now.duration_since(*t) < window);
            !ts.is_empty()
        });
        if !failures.contains_key(&ip) && failures.len() >= MAX_TRACKED_IPS {
            // Evict the stalest bucket so a distributed flood within a single
            // active window cannot grow the map without bound.
            if let Some(evict_ip) = failures
                .iter()
                .min_by_key(|(_, ts)| ts.last().copied())
                .map(|(k, _)| *k)
            {
                failures.remove(&evict_ip);
            }
        }
        let ts = failures.entry(ip).or_default();
        ts.push(now);
        let budget_spent = ts.len() >= DECRYPT_FAIL_MAX_PER_IP;
        drop(failures);
        if budget_spent {
            let until = now + std::time::Duration::from_secs(DECRYPT_FAIL_BACKOFF_SECS);
            let mut blocked = self.blocked_until.lock().await;
            blocked.retain(|_, u| now < *u);
            if !blocked.contains_key(&ip)
                && blocked.len() >= MAX_TRACKED_IPS
                && let Some(evict_ip) = blocked.iter().min_by_key(|(_, u)| **u).map(|(k, _)| *k)
            {
                blocked.remove(&evict_ip);
            }
            blocked.insert(ip, until);
            tracing::warn!(
                "PQ decrypt-fail budget exhausted for {}: {} failures in {}s; blocking for {}s \
                 (possible CPU-amplification attempt)",
                ip,
                DECRYPT_FAIL_MAX_PER_IP,
                RATE_WINDOW_SECS,
                DECRYPT_FAIL_BACKOFF_SECS
            );
        }
    }
}

static DECRYPT_FAIL_THROTTLE: once_cell::sync::Lazy<DecryptFailThrottle> =
    once_cell::sync::Lazy::new(DecryptFailThrottle::new);

/// Read an HTTP request body with a hard byte cap and a read deadline.
///
/// Returns the body bytes on success, or the status code the caller should
/// surface. Used for the pre-parse bootstrap endpoints: the cap is applied
/// BEFORE any JSON parsing, base64 decoding or key-size validation, so an
/// oversized body costs nothing but a length check (3.12).
async fn read_body_capped(
    body: axum::body::Body,
    cap: usize,
    what: &str,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        axum::body::to_bytes(body, cap),
    )
    .await
    .map_err(|e| {
        tracing::debug!("PQ {} body read timed out: {e:?}", what);
        (
            StatusCode::REQUEST_TIMEOUT,
            format!("{what} request body read timed out"),
        )
    })?
    .map_err(|e| {
        tracing::debug!("PQ {} body too large: {e:?}", what);
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("{what} request body too large"),
        )
    })?;
    Ok(bytes.to_vec())
}

/// POST /pq/handshake — establish new PQ session
///
/// 3.12: the unauthenticated per-IP rate limit runs BEFORE the body is read
/// and before any parsing/KEM work, so a flood costs a counter bump rather
/// than a McEliece encapsulation.
///
/// 3.26: the response body carries no distinguishing detail — every failure is
/// the same "handshake failed" string, so the wire response cannot be used to
/// enumerate enrolled identities, probe the protocol version, or learn whether
/// a key exists. The specific reason is logged server-side with the peer
/// sanitized (`sanitize_log_name`), never echoed from `client_name`.
pub async fn handshake_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    body: axum::body::Body,
) -> Result<axum::Json<HandshakeResponse>, (StatusCode, String)> {
    // P1-9: when the operator launched with --trust-proxy, attribute the
    // request to the client IP recorded in X-Forwarded-For; otherwise ignore
    // the header so a malicious client can't lie its way past the rate limit.
    //
    // A trusted reverse proxy APPENDS the real peer address to the RIGHT of any
    // client-supplied X-Forwarded-For. The leftmost entry is therefore fully
    // client-controlled — taking it (the old behaviour) let a caller prepend a
    // fresh bogus IP per request to mint an unlimited number of rate-limit
    // buckets. We take the RIGHTMOST entry, which is the hop our own trusted
    // proxy added. (Assumes a single trusted proxy directly in front; deeper
    // proxy chains would need a configurable trusted-hop count.)
    let client_ip = if crate::utils::network::get_global_trust_proxy() {
        xff_client_ip(&headers).unwrap_or_else(|| addr.ip())
    } else {
        addr.ip()
    };

    // 3.12: unauthenticated rate limit, ahead of any parsing or key work.
    // Prune stale entries first and enforce `MAX_TRACKED_IPS` (matching
    // `register_key_handler`) so a multi-IP flood cannot grow the map unbounded.
    {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(HANDSHAKE_RATE_WINDOW_SECS);
        let mut limiter = pq.handshake_rate_limiter.lock().await;
        limiter.retain(|_, ts| {
            ts.retain(|t| now.duration_since(*t) < window);
            !ts.is_empty()
        });
        if !limiter.contains_key(&client_ip) && limiter.len() >= MAX_TRACKED_IPS {
            tracing::warn!(
                "PQ handshake rate-limiter full ({} active IPs); rejecting {}",
                MAX_TRACKED_IPS,
                client_ip
            );
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Rate limit exceeded".to_string(),
            ));
        }
        let timestamps = limiter.entry(client_ip).or_default();
        if timestamps.len() >= UNAUTH_RATE_MAX_PER_IP {
            tracing::debug!(
                "PQ handshake rate-limited for {}: {}/{} in {}s window (pre-parse)",
                client_ip,
                timestamps.len(),
                UNAUTH_RATE_MAX_PER_IP,
                HANDSHAKE_RATE_WINDOW_SECS
            );
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Rate limit exceeded".to_string(),
            ));
        }
        timestamps.push(now);
    }

    // 3.12: hard body cap BEFORE parsing. The handshake request is a handful of
    // 32-byte keys plus small ciphertexts, so 64 KiB is generous.
    let body_bytes = read_body_capped(body, MAX_HANDSHAKE_BODY_BYTES, "handshake").await?;

    let request: HandshakeRequest = serde_json::from_slice(&body_bytes).map_err(|e| {
        tracing::debug!("PQ handshake request is not valid JSON: {e:?}");
        // Indistinguishable from every other rejection (3.26).
        (StatusCode::BAD_REQUEST, "Handshake failed".to_string())
    })?;
    // 3.26: the raw `client_name` is peer-controlled and MUST NOT reach the log
    // (newline/ANSI injection) or the response (distinguishes enrolled from
    // unknown identities). Log the sanitized form; answer every failure
    // identically.
    let tenant_id = request.client_name.clone();
    let tenant_label = sanitize_log_name(&tenant_id);

    // Clone only the matching enrolled client entry (if any) under a brief read
    // lock, then run the CPU-intensive Classic McEliece + ML-KEM encapsulation
    // inside `spawn_blocking` so concurrent async tasks are never stalled.
    let matched_keys: Vec<ClientPublicIdentity> = {
        let keys = pq.authorized_keys.read().await;
        keys.iter()
            .filter(|k| k.name == tenant_id)
            .cloned()
            .collect()
    };
    let pq_for_hs = pq.clone();
    let tenant_for_hs = tenant_id.clone();
    let hs_result = tokio::task::spawn_blocking(move || {
        process_handshake(
            &request,
            &pq_for_hs.host_identity,
            matched_keys.as_slice(),
            &tenant_for_hs,
        )
    })
    .await
    .map_err(|e| {
        tracing::error!(
            "PQ handshake worker task panicked for {}: {e}",
            tenant_label
        );
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Handshake failed".to_string(),
        )
    })?;

    let (response, session) = hs_result.map_err(|e| {
        tracing::warn!("PQ handshake rejected for {}: {}", tenant_label, e);
        crate::events::emit(crate::events::ModuleEvent::PqHandshakeRejected {
            reason: format!("{e}"),
            peer: client_ip.to_string(),
        });
        (StatusCode::BAD_REQUEST, "Handshake failed".to_string())
    })?;

    let new_session_client_name = session.client_name.clone();

    // Lock order everywhere: `enrollment_token` -> `authorized_keys` ->
    // `sessions` -> per-session mutex. Re-check `authorized_keys` before
    // inserting so a concurrent `revoke_key_handler` can never miss a session
    // that completed its handshake mid-revocation.
    let keys = pq.authorized_keys.read().await;
    if !keys.iter().any(|k| k.name == new_session_client_name) {
        tracing::warn!(
            "PQ handshake aborted: identity '{}' was revoked during handshake",
            sanitize_log_name(&new_session_client_name)
        );
        return Err((StatusCode::BAD_REQUEST, "Handshake failed".to_string()));
    }
    let mut store = pq.sessions.write().await;
    if store.len() >= MAX_PQ_SESSIONS {
        // Eviction: pick the session with the oldest last_activity. This
        // requires briefly locking each session to read the field; holding
        // the write lock on the map while we acquire per-session locks is
        // safe because no other code path holds a session lock while
        // waiting for the map.
        let mut oldest: Option<([u8; 16], std::time::Instant, String)> = None;
        for (id, sess_arc) in store.iter() {
            match sess_arc.try_lock() {
                Ok(sess) => {
                    let la = sess.last_activity;
                    if oldest.as_ref().map(|(_, ts, _)| la < *ts).unwrap_or(true) {
                        oldest = Some((*id, la, sess.client_name.clone()));
                    }
                }
                Err(e) => {
                    // Busy session: its last_activity is unreadable right now,
                    // so it simply isn't a candidate this pass (the arbitrary
                    // fallback below still bounds the store).
                    tracing::debug!(
                        "pq session {id:02x?} busy during eviction scan ({e}) — skipped"
                    );
                }
            }
        }
        // Fallback: if every session was locked at this instant, pick an
        // arbitrary key to evict so the cap is still honoured. Otherwise
        // a burst of concurrent registrations could grow the store
        // unboundedly while their per-session mutexes were busy.
        let evict_pair = oldest
            .map(|(id, _, name)| (id, Some(name)))
            .or_else(|| store.keys().next().copied().map(|id| (id, None)));
        if let Some((id, evicted_name)) = evict_pair {
            store.remove(&id);
            let evicted = evicted_name.unwrap_or_else(|| "<unknown>".to_string());
            // Route to the evicted client's own tenant, not every subscriber.
            crate::events::emit_for(
                Some(evicted.clone()),
                crate::events::ModuleEvent::PqSessionEvicted {
                    client_name: evicted,
                },
            );
        }
    }
    store.insert(
        session.session_id,
        Arc::new(tokio::sync::Mutex::new(session)),
    );
    drop(store);
    drop(keys);

    // Route to the accepting client's own tenant only.
    crate::events::emit_for(
        Some(new_session_client_name.clone()),
        crate::events::ModuleEvent::PqHandshakeAccepted {
            client_name: new_session_client_name,
        },
    );

    Ok(axum::Json(response))
}

#[derive(serde::Deserialize)]
pub struct RegisterKeyRequest {
    /// One-time enrollment token, printed at server startup.
    pub token: String,
    /// Logical client name (commonly the tenant id).
    pub name: String,
    /// Base64-encoded X25519 long-lived public key (32 raw bytes).
    pub x25519_pub: String,
    /// Base64-encoded ML-KEM-1024 encapsulation key (1568 raw bytes).
    pub mlkem_ek: String,
    /// Base64-encoded Classic McEliece 460896 public key (524160 raw bytes).
    pub mceliece_pub: String,
}

#[derive(serde::Serialize)]
pub struct RegisterKeyResponse {
    pub registered: bool,
    pub fingerprint: String,
    /// Server's long-term X25519 identity public key (base64), required by
    /// newly enrolled clients to compute `HandshakeRequest::client_identity_proof`.
    pub server_identity_x25519_pub: String,
    /// Server's pinned identity fingerprint.
    pub server_fingerprint: String,
}

/// `POST /pq/register-key` — bootstrap a remote panel without filesystem
/// access on the server. Authenticated by a one-time enrollment token
/// printed at startup.
pub async fn register_key_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    body: axum::body::Body,
) -> Result<axum::Json<RegisterKeyResponse>, (StatusCode, String)> {
    // Honor `--trust-proxy` consistently with `handshake_handler`.
    let client_ip = if crate::utils::network::get_global_trust_proxy() {
        xff_client_ip(&headers).unwrap_or_else(|| addr.ip())
    } else {
        addr.ip()
    };
    // 3.12: rate-limit the unauthenticated caller and cap the body BEFORE any
    // base64 decode. The endpoint parses a ~512 KiB Classic McEliece public
    // key, so an unthrottled flood was an amplifier: a few hundred KiB of
    // request bought ~700 KiB of allocation plus key-length validation per
    // request, all before the enrolment token was ever checked. Now the
    // per-IP budget and the byte cap both trip first.
    {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(HANDSHAKE_RATE_WINDOW_SECS);
        let mut limiter = pq.handshake_rate_limiter.lock().await;
        limiter.retain(|_, ts| {
            ts.retain(|t| now.duration_since(*t) < window);
            !ts.is_empty()
        });
        if !limiter.contains_key(&client_ip) && limiter.len() >= MAX_TRACKED_IPS {
            tracing::warn!(
                "Unauthenticated /pq/register-key tracker full ({} active IPs); rejecting {}",
                MAX_TRACKED_IPS,
                client_ip
            );
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Rate limit exceeded".to_string(),
            ));
        }
        let timestamps = limiter.entry(client_ip).or_default();
        if timestamps.len() >= UNAUTH_RATE_MAX_PER_IP {
            tracing::debug!(
                "Rate-limited unauthenticated /pq/register-key from {}: {}/{} in {}s window (pre-parse)",
                client_ip,
                timestamps.len(),
                UNAUTH_RATE_MAX_PER_IP,
                HANDSHAKE_RATE_WINDOW_SECS
            );
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Rate limit exceeded".to_string(),
            ));
        }
        timestamps.push(now);
    }

    // 3.12: hard body cap BEFORE parsing. The legitimate worst case is base64
    // of the 524160-byte McEliece key plus two smaller keys (~700 KiB), so
    // 1 MiB is the ceiling; anything larger never reaches the decoder.
    let body_bytes = read_body_capped(body, MAX_REGISTER_KEY_BODY_BYTES, "register-key").await?;

    let request: RegisterKeyRequest = serde_json::from_slice(&body_bytes).map_err(|e| {
        tracing::debug!("register-key request is not valid JSON: {e:?}");
        (
            StatusCode::BAD_REQUEST,
            "register-key request is not valid JSON".into(),
        )
    })?;

    // Validate the input shape FIRST so we can fail fast without taking the
    // token lock. Costs nothing to do this before authentication.
    if request.name.is_empty()
        || request.name.len() > 64
        || !request
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "name must be 1-64 [a-zA-Z0-9_-]".into(),
        ));
    }
    let x25519_bytes = B64.decode(&request.x25519_pub).map_err(|e| {
        tracing::debug!("x25519_pub is not base64: {e:?}");
        (StatusCode::BAD_REQUEST, "x25519_pub is not base64".into())
    })?;
    let x25519_pub: [u8; 32] = x25519_bytes.try_into().map_err(|e: Vec<u8>| {
        tracing::debug!("x25519_pub must decode to 32 bytes (got {} bytes)", e.len());
        (
            StatusCode::BAD_REQUEST,
            "x25519_pub must decode to 32 bytes".into(),
        )
    })?;
    // Reject low-order Curve25519 points (which yield an all-zero shared secret
    // with any clamped scalar and would make `client_identity_proof` forgeable).
    {
        let probe = x25519_dalek::StaticSecret::from([1u8; 32]);
        let shared = probe.diffie_hellman(&x25519_dalek::PublicKey::from(x25519_pub));
        if !shared.was_contributory() {
            return Err((
                StatusCode::BAD_REQUEST,
                "x25519_pub is a non-contributory low-order point".into(),
            ));
        }
    }
    let mlkem_ek = B64.decode(&request.mlkem_ek).map_err(|e| {
        tracing::debug!("mlkem_ek is not base64: {e:?}");
        (StatusCode::BAD_REQUEST, "mlkem_ek is not base64".into())
    })?;
    // ML-KEM-1024 encapsulation key is exactly 1568 bytes.
    if mlkem_ek.len() != 1568 {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("mlkem_ek must be 1568 bytes, got {}", mlkem_ek.len()),
        ));
    }
    let mceliece_public = B64.decode(&request.mceliece_pub).map_err(|e| {
        tracing::debug!("mceliece_pub is not base64: {e:?}");
        (StatusCode::BAD_REQUEST, "mceliece_pub is not base64".into())
    })?;
    // Classic McEliece 460896 public key is exactly 524160 bytes.
    if mceliece_public.len() != classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "mceliece_pub must be {} bytes, got {}",
                classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES,
                mceliece_public.len()
            ),
        ));
    }

    // Token check + atomic consume. Holding the lock across the persist
    // step is intentional — it prevents two concurrent callers with the
    // same token both succeeding.
    let mut tok_slot = pq.enrollment_token.lock().await;
    let expected = match tok_slot.as_deref() {
        Some(t) => t,
        None => {
            // Token already consumed; the panel must use its established PQ
            // session for any further key rotation.
            return Err((
                StatusCode::FORBIDDEN,
                "Enrollment token already used; rotate via the PQ session instead".into(),
            ));
        }
    };
    // P1-13: equalize the comparison cost regardless of supplied length so
    // the response time can't be used to learn the expected token length.
    // Pad both sides to the longer of the two and run `ct_eq` over the full
    // padded buffer; the mismatched-length case ends up false but in
    // constant time relative to the supplied input.
    let supplied = request.token.as_bytes();
    let expected_b = expected.as_bytes();
    let max_len = supplied.len().max(expected_b.len());
    let mut padded_supplied = vec![0u8; max_len];
    let mut padded_expected = vec![0u8; max_len];
    padded_supplied[..supplied.len()].copy_from_slice(supplied);
    padded_expected[..expected_b.len()].copy_from_slice(expected_b);
    let bytes_match = padded_supplied.ct_eq(&padded_expected).unwrap_u8() == 1;
    let token_ok = bytes_match && supplied.len() == expected_b.len();
    if !token_ok {
        // Already counted against `handshake_rate_limiter` in the pre-parse
        // gate above — do not double-push here (which halved the configured
        // per-IP budget).
        tracing::warn!("Rejected /pq/register-key from {} (bad token)", client_ip);
        return Err((StatusCode::UNAUTHORIZED, "Invalid enrollment token".into()));
    }

    let new_key = ClientPublicIdentity {
        name: request.name.clone(),
        x25519_public: x25519_pub,
        mlkem_ek,
        mceliece_public,
    };
    let fp = crate::pq_channel::fingerprint(&[
        &new_key.x25519_public,
        &new_key.mlkem_ek,
        &new_key.mceliece_public,
    ]);

    // Hold `authorized_keys` write lock across disk persistence + in-memory
    // update so concurrent register/revoke cannot interleave on disk, running
    // the blocking fsync inside `spawn_blocking`.
    // Lock order everywhere: `enrollment_token` -> `authorized_keys`.
    let mut keys = pq.authorized_keys.write().await;
    let persist_path = pq.authorized_keys_path.clone();
    let persist_key = new_key.clone();
    let persist_res =
        tokio::task::spawn_blocking(move || upsert_authorized_key(&persist_path, &persist_key))
            .await
            .map_err(|e| {
                tracing::error!("register-key persist task panicked: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("persist task failed: {e}"),
                )
            })?;
    if let Err(e) = persist_res {
        tracing::error!(
            "Failed to persist authorized key for {}: {}",
            new_key.name,
            e
        );
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("persist failed: {e}"),
        ));
    }

    keys.retain(|k| k.name != new_key.name);
    keys.push(new_key.clone());
    drop(keys);

    // Consume the token: subsequent registrations must use the PQ-session
    // path. Zeroize the in-memory copy on the way out.
    use zeroize::Zeroize;
    if let Some(mut t) = tok_slot.take() {
        t.zeroize();
    }

    tracing::info!(
        "Registered PQ client '{}' ({}) from {}; enrollment token consumed",
        new_key.name,
        fp,
        addr
    );
    Ok(axum::Json(RegisterKeyResponse {
        registered: true,
        fingerprint: fp,
        server_identity_x25519_pub: B64.encode(pq.host_identity.x25519_public.as_bytes()),
        server_fingerprint: pq.host_identity.fingerprint(),
    }))
}

/// UTF-8 header value with failures logged instead of silently dropped
/// (a non-UTF8 header is client-visible misbehavior worth a debug line).
fn header_str<'a>(headers: &'a axum::http::HeaderMap, name: &str) -> Option<&'a str> {
    match headers.get(name) {
        Some(v) => match v.to_str() {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::debug!("header {name} not valid UTF-8: {e:?}");
                None
            }
        },
        None => None,
    }
}

/// RIGHTMOST X-Forwarded-For entry from the LAST `X-Forwarded-For` header line
/// (RFC 9110 §5.3 allows proxies to append a new header field instead of
/// comma-merging into a client-supplied header, so reading `headers.get(...)`
/// would read an attacker-spoofed first header).
fn xff_client_ip(headers: &axum::http::HeaderMap) -> Option<IpAddr> {
    let last_header = headers.get_all("x-forwarded-for").iter().next_back()?;
    let s = match last_header.to_str() {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("header x-forwarded-for not valid UTF-8: {e:?}");
            return None;
        }
    };
    let last = s.split(',').next_back()?.trim();
    match last.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(e) => {
            tracing::debug!("x-forwarded-for last hop {last:?} not an IP: {e}");
            None
        }
    }
}

/// Attribute a middleware request to the peer IP, honouring the same
/// rightmost-X-Forwarded-For rule as the pre-auth endpoints when the operator
/// enabled `--trust-proxy`. Used for the decrypt-failure throttle (3.9).
fn client_ip_from_request(request: &Request<Body>) -> IpAddr {
    if crate::utils::network::get_global_trust_proxy()
        && let Some(ip) = xff_client_ip(request.headers())
    {
        return ip;
    }
    // Fall back to the socket peer address recorded by axum's ConnectInfo.
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
}

/// Middleware layer — wraps all /api/* routes. PQ is mandatory.
pub async fn pq_middleware(
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    request: Request<Body>,
    next: Next,
) -> Result<Response<Body>, StatusCode> {
    let client_ip = client_ip_from_request(&request);
    let pq_header = match request.headers().get("X-PQ-Session") {
        Some(h) => h.clone(),
        None => {
            tracing::debug!("PQ middleware rejected request missing X-PQ-Session header");
            // PQ is mandatory — reject unencrypted requests
            return Err(StatusCode::UNAUTHORIZED);
        }
    };

    let session_id_b64 = pq_header.to_str().map_err(|e| {
        tracing::debug!("X-PQ-Session header not valid UTF-8: {e:?}");
        StatusCode::BAD_REQUEST
    })?;
    let session_id_vec = B64.decode(session_id_b64).map_err(|e| {
        tracing::debug!("X-PQ-Session not valid base64: {e:?}");
        StatusCode::BAD_REQUEST
    })?;
    let session_id: [u8; 16] = session_id_vec.try_into().map_err(|e: Vec<u8>| {
        tracing::debug!("session ID wrong length: got {} bytes", e.len());
        StatusCode::BAD_REQUEST
    })?;

    let nonce_b64 = match header_str(request.headers(), "X-PQ-Nonce") {
        Some(s) => s.to_string(),
        None => return Err(StatusCode::BAD_REQUEST),
    };
    let nonce: [u8; 12] = B64
        .decode(&nonce_b64)
        .map_err(|e| {
            tracing::debug!("X-PQ-Nonce not valid base64: {e:?}");
            StatusCode::BAD_REQUEST
        })?
        .try_into()
        .map_err(|e: Vec<u8>| {
            tracing::debug!("X-PQ-Nonce wrong length: got {} bytes", e.len());
            StatusCode::BAD_REQUEST
        })?;

    // X-PQ-Epoch is informational on the request side (the AAD is built
    // from the post-ratchet session epoch on both sides; AEAD verification
    // covers the rest). We still parse it for trace logging.
    let header_epoch: Option<u64> = match header_str(request.headers(), "X-PQ-Epoch") {
        Some(s) => match s.parse() {
            Ok(n) => Some(n),
            Err(e) => {
                tracing::debug!("X-PQ-Epoch {s:?} unparsable: {e:?}");
                None
            }
        },
        None => None,
    };

    let rekey_pub: Option<[u8; 32]> = match header_str(request.headers(), "X-PQ-Rekey") {
        Some(s) => match B64.decode(s) {
            Ok(v) => match v.try_into() {
                Ok(k) => Some(k),
                Err(e) => {
                    tracing::debug!("X-PQ-Rekey wrong length: {} bytes", e.len());
                    None
                }
            },
            Err(e) => {
                tracing::debug!("X-PQ-Rekey not valid base64: {e:?}");
                None
            }
        },
        None => None,
    };

    // The wire HTTP method is always POST (Node forbids GET-with-body), so the
    // *semantic* method the client used to compute its AAD comes from the
    // X-PQ-Method header. Falling back to the wire method keeps us compatible
    // with non-Node clients that send GET/PUT/DELETE directly.
    let semantic_method = match header_str(request.headers(), "X-PQ-Method") {
        Some(s) => s.to_uppercase(),
        None => request.method().as_str().to_string(),
    };
    // The client's AAD path includes the query string (it builds AAD from the
    // exact path it passes to fetch). Use path_and_query for parity.
    let path_aad = request
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| request.uri().path().to_string());

    // 3.9: LOOK UP THE SESSION FIRST — cheap header/size validation only, no
    // body read. An unknown (or forged) session id must be refused before we
    // spend a bounded-but-nonzero body read, and before any AEAD work. This
    // also means a caller without a live session cannot probe the decrypt path
    // at all.
    //
    // Look up the per-session mutex via a SHORT read lock on the map. Hold
    // an Arc clone so the session survives concurrent registrations. The
    // actual crypto state is then locked separately, so concurrent requests
    // for **different** tenants don't serialize through one map lock.
    let session_arc = {
        // 3.9: per-IP failed-decrypt throttle. Checked before the AEAD open so
        // an attacker who already burned the window is rejected without ever
        // reaching the cipher.
        if DECRYPT_FAIL_THROTTLE.is_blocked(client_ip).await {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let store = pq.sessions.read().await;
        store
            .get(&session_id)
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)?
    };

    let (mut parts, body) = request.into_parts();
    // 3.9: the body is read only now that the session is known to exist, with
    // a tighter cap than the generic /api/* router default — the ciphertext
    // envelope for one API call is far smaller than a raw 2 MiB body, and an
    // undersized cap is not a correctness limit (oversized payloads were never
    // legitimate). Symmetric with the response side: a slow/malicious peer can
    // otherwise hold this read open indefinitely.
    let body_bytes = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        axum::body::to_bytes(body, MAX_PQ_REQUEST_BODY_BYTES),
    )
    .await
    .map_err(|e| {
        tracing::debug!("PQ request body read timed out: {e:?}");
        StatusCode::REQUEST_TIMEOUT
    })?
    .map_err(|e| {
        tracing::debug!("PQ request body too large: {e:?}");
        StatusCode::PAYLOAD_TOO_LARGE
    })?;

    let (plaintext, authenticated_identity) = {
        let mut session = session_arc.lock().await;
        // AAD is built INSIDE decrypt_request using the post-ratchet epoch
        // so that, when this very message carries a rekey_pub, the AAD lines
        // up with what the sender computed (also post-ratchet).
        let session_id_b64_for_aad = session_id_b64.to_string();
        let path_aad_for_aad = path_aad.clone();
        let semantic_method_for_aad = semantic_method.clone();
        let decrypt_result = decrypt_request(
            &mut session,
            &body_bytes,
            &nonce,
            move |epoch| {
                format!(
                    "{semantic_method_for_aad}|{path_aad_for_aad}|{epoch}|{session_id_b64_for_aad}"
                )
                .into_bytes()
            },
            rekey_pub.as_ref(),
        );
        let pt = match decrypt_result {
            Ok(pt) => pt,
            Err(e) => {
                tracing::debug!(?header_epoch, "PQ decrypt failed: {}", e);
                // 3.9: count this failed decrypt against the peer's budget; the
                // throttle engages a backoff once the window's budget is spent.
                DECRYPT_FAIL_THROTTLE.record_failure(client_ip).await;
                // Always 400: the caller must not be able to tell a bad
                // ciphertext apart from "you are now throttled".
                return Err(StatusCode::BAD_REQUEST);
            }
        };
        // The session's `client_name` was bound at handshake time from the
        // matching authorized_keys entry; surfacing it here lets handlers
        // ACL on the identity proven by AEAD rather than trusting any
        // client-supplied header or path component.
        let identity = AuthenticatedIdentity {
            client_name: session.client_name.clone(),
        };
        (pt, identity)
        // session lock released here, BEFORE next.run — so the application
        // handler is free to call back into the middleware (or other
        // requests on the same session can proceed if the user issues
        // them concurrently).
    };

    let decrypted: serde_json::Value = serde_json::from_slice(&plaintext).map_err(|e| {
        tracing::debug!("PQ decrypted body is not valid JSON: {e:?}");
        StatusCode::BAD_REQUEST
    })?;

    let inner_body = match decrypted.get("body") {
        Some(v) if v.is_string() => match v.as_str() {
            Some(s) => s.to_string(),
            None => {
                tracing::debug!("PQ decrypted body string field is not a valid str");
                String::new()
            }
        },
        Some(v) => v.to_string(),
        None => String::new(),
    };

    // Restore the original semantic HTTP method so the inner router matches
    // GET/PUT/DELETE handlers — the wire request was always POST so without
    // this restore, only POST routes would dispatch.
    match semantic_method.parse::<axum::http::Method>() {
        Ok(restored) => parts.method = restored,
        Err(e) => tracing::debug!(
            "X-PQ-Method {:?} is not a valid HTTP method, keeping wire method: {e}",
            semantic_method
        ),
    }

    let mut new_req = Request::from_parts(parts, Body::from(inner_body));
    new_req
        .headers_mut()
        .insert("Content-Type", HeaderValue::from_static("application/json"));
    for h in [
        "X-PQ-Session",
        "X-PQ-Nonce",
        "X-PQ-Epoch",
        "X-PQ-Rekey",
        "X-PQ-Method",
    ] {
        new_req.headers_mut().remove(h);
    }
    // Inject the AEAD-authenticated identity so handlers can `Extension(id)`
    // it. This is the only trustworthy way to know who the request is from.
    new_req.extensions_mut().insert(authenticated_identity);

    // 3.10: MEMBERSHIP RECHECK before the privileged work runs.
    //
    // The session lock above was released *before* `next.run`, so between the
    // decrypt and the handler the session could have been revoked (via
    // `/api/pq/revoke-key`), evicted to make room for a new handshake, or
    // reaped by the idle-session cleanup task. Without this recheck a request
    // that had already decrypted successfully would still execute its
    // privileged handler — i.e. a revoked tenant finished the work it had just
    // been cut off from. Re-take the map read lock (short, no per-session
    // lock, so we cannot deadlock against a session that is mid-request) and
    // refuse if the session is no longer registered.
    //
    // Note this check is about *authorisation to act now*, not about the
    // ciphertext we already verified — the AEAD still proves the request came
    // from the holder of the enrolled key.
    let still_registered = {
        let store = pq.sessions.read().await;
        store.contains_key(&session_id)
    };
    if !still_registered {
        tracing::debug!(
            "PQ session was revoked or evicted after decrypt; refusing in-flight privileged work"
        );
        return Err(StatusCode::UNAUTHORIZED);
    }

    let response = next.run(new_req).await;

    let (resp_parts, resp_body) = response.into_parts();
    let resp_bytes = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        axum::body::to_bytes(resp_body, 10 * 1024 * 1024),
    )
    .await
    .map_err(|e| {
        tracing::debug!("PQ response body read timed out: {e:?}");
        StatusCode::GATEWAY_TIMEOUT
    })?
    .map_err(|e| {
        tracing::debug!("PQ response body read failed: {e:?}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let session_id_b64_for_aad = session_id_b64.to_string();
    let status_code = resp_parts.status.as_u16();
    let is_self_revocation = resp_parts
        .extensions
        .get::<SelfRevocationResponse>()
        .is_some();

    // 3.10: re-verify the session is STILL registered BEFORE sealing the
    // response. Self-revocation (`POST /api/pq/revoke-key`) intentionally
    // removes the caller's own session from `pq.sessions` and tags its final
    // `RevokeKeyResponse` with `SelfRevocationResponse` so the caller receives
    // its encrypted confirmation instead of an unencrypted 401.
    if !is_self_revocation {
        let store = pq.sessions.read().await;
        if !store.contains_key(&session_id) {
            tracing::debug!(
                "PQ session was revoked or evicted before the response was sealed; \
                 dropping the response instead of encrypting it for a dead session"
            );
            return Err(StatusCode::UNAUTHORIZED);
        }
    }

    let (ct, resp_nonce, rekey, effective_epoch) = {
        let mut session = session_arc.lock().await;
        encrypt_response(&mut session, &resp_bytes, move |ep| {
            format!("{status_code}|{ep}|{session_id_b64_for_aad}").into_bytes()
        })
        .map_err(|e| {
            tracing::debug!("PQ response encryption failed: {e:?}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
    };

    let mut resp = Response::new(Body::from(ct));
    *resp.status_mut() = resp_parts.status;
    resp.headers_mut().insert(
        "Content-Type",
        HeaderValue::from_static("application/octet-stream"),
    );
    resp.headers_mut().insert(
        "X-PQ-Nonce",
        HeaderValue::from_str(&B64.encode(resp_nonce)).map_err(|e| {
            tracing::debug!("X-PQ-Nonce header value invalid: {e:?}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    );
    // Surface the post-encryption (post-ratchet, if rekey fired) epoch so the
    // client can sanity-check against its session state.
    resp.headers_mut().insert(
        "X-PQ-Epoch",
        HeaderValue::from_str(&effective_epoch.to_string()).map_err(|e| {
            tracing::debug!("X-PQ-Epoch header value invalid: {e:?}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?,
    );

    if let Some(pub_key) = rekey {
        resp.headers_mut().insert(
            "X-PQ-Rekey",
            HeaderValue::from_str(&B64.encode(pub_key.as_bytes())).map_err(|e| {
                tracing::debug!("X-PQ-Rekey header value invalid: {e:?}");
                StatusCode::INTERNAL_SERVER_ERROR
            })?,
        );
    }

    Ok(resp)
}

/// Internal response extension attached by `revoke_key_handler` on successful
/// self-revocation so `pq_middleware` seals and delivers the final
/// `RevokeKeyResponse` using the held `session_arc` even though the session was
/// just evicted from `pq.sessions`.
#[derive(Clone, Copy)]
struct SelfRevocationResponse;

#[derive(serde::Deserialize)]
pub struct RevokeKeyRequest {
    /// Logical client name to revoke. Must match an existing entry in
    /// `authorized_keys`.
    pub name: String,
}

#[derive(serde::Serialize)]
pub struct RevokeKeyResponse {
    pub revoked: bool,
    /// Number of active PQ sessions torn down as part of the revocation.
    pub sessions_terminated: usize,
}

/// `POST /api/pq/revoke-key` — revoke an authorized key.
pub async fn revoke_key_handler(
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    axum::Extension(caller): axum::Extension<AuthenticatedIdentity>,
    axum::Json(request): axum::Json<RevokeKeyRequest>,
) -> Result<Response<Body>, (StatusCode, String)> {
    let target = request.name.trim();
    if target.is_empty()
        || target.len() > 64
        || !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "name must be 1-64 [a-zA-Z0-9_-]".into(),
        ));
    }

    if target != caller.client_name {
        tracing::warn!(
            "PQ key revocation refused: caller={:?} tried to revoke a key owned by another tenant",
            sanitize_log_name(&caller.client_name)
        );
        return Err((
            StatusCode::FORBIDDEN,
            "a client may only revoke its own enrolled key".into(),
        ));
    }

    let candidates: Vec<([u8; 16], std::sync::Arc<tokio::sync::Mutex<PqSession>>)> = {
        let mut keys = pq.authorized_keys.write().await;
        if keys.len() <= 1 && keys.iter().any(|k| k.name == target) {
            return Err((
                StatusCode::CONFLICT,
                "Refusing to revoke the last remaining authorized key".into(),
            ));
        }

        let path_owned = pq.authorized_keys_path.clone();
        let target_owned = target.to_string();
        let removed_res =
            tokio::task::spawn_blocking(move || remove_authorized_key(&path_owned, &target_owned))
                .await
                .map_err(|e| {
                    tracing::error!("revoke-key persist task panicked: {e}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("persist task failed: {e}"),
                    )
                })?;
        let removed = match removed_res {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("Failed to persist key revocation for {}: {}", target, e);
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("persist failed: {e}"),
                ));
            }
        };

        if !removed {
            return Err((
                StatusCode::NOT_FOUND,
                format!("No authorized key named '{}'", target),
            ));
        }

        keys.retain(|k| k.name != target);
        let store = pq.sessions.read().await;
        store.iter().map(|(id, arc)| (*id, arc.clone())).collect()
    };

    let mut to_remove: Vec<[u8; 16]> = Vec::new();
    for (id, sess_arc) in candidates {
        let s = sess_arc.lock().await;
        if s.client_name == target {
            to_remove.push(id);
        }
    }

    let mut terminated = 0usize;
    if !to_remove.is_empty() {
        let mut store = pq.sessions.write().await;
        for id in &to_remove {
            if store.remove(id).is_some() {
                terminated += 1;
            }
        }
    }

    tracing::info!(
        "PQ key revoked: name='{}' by caller='{}' (sessions terminated: {})",
        target,
        caller.client_name,
        terminated,
    );

    crate::events::emit_for(
        Some(target.to_string()),
        crate::events::ModuleEvent::PqIdentityRevoked {
            name: target.to_string(),
            by: caller.client_name.clone(),
            sessions_terminated: terminated,
        },
    );

    let mut resp = axum::Json(RevokeKeyResponse {
        revoked: true,
        sessions_terminated: terminated,
    })
    .into_response();
    resp.extensions_mut().insert(SelfRevocationResponse);
    Ok(resp)
}
