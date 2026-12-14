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
    for c in name.chars() {
        if out.chars().count() >= MAX_LOG_NAME_LEN {
            out.push('…');
            break;
        }
        if c.is_control() || c == '\u{7f}' {
            out.push('?');
        } else {
            out.push(c);
        }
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
    /// stale buckets. Called before the (expensive) decrypt runs.
    async fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(RATE_WINDOW_SECS);
        let mut blocked = self.blocked_until.lock().await;
        if let Some(until) = blocked.get(&ip) {
            if now < *until {
                tracing::debug!("PQ decrypt-fail throttle is blocking {} (in backoff)", ip);
                return true;
            }
            // Backoff expired — drop both the block and the history it was
            // based on so the peer starts from a clean slate.
            blocked.remove(&ip);
            self.failures.lock().await.remove(&ip);
            return false;
        }
        let mut failures = self.failures.lock().await;
        if let Some(ts) = failures.get_mut(&ip) {
            ts.retain(|t| now.duration_since(*t) < window);
            if ts.is_empty() {
                failures.remove(&ip);
            }
        }
        false
    }

    /// Record one failed decrypt; engage a backoff when the budget is spent.
    async fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(RATE_WINDOW_SECS);
        let mut failures = self.failures.lock().await;
        let ts = failures.entry(ip).or_default();
        ts.retain(|t| now.duration_since(*t) < window);
        ts.push(now);
        let budget_spent = ts.len() >= DECRYPT_FAIL_MAX_PER_IP;
        drop(failures);
        if budget_spent {
            let until = now + std::time::Duration::from_secs(DECRYPT_FAIL_BACKOFF_SECS);
            self.blocked_until.lock().await.insert(ip, until);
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
    let bytes =
        tokio::time::timeout(std::time::Duration::from_secs(30), axum::body::to_bytes(body, cap))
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
        let xff = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next_back())
            .map(|s| s.trim())
            .and_then(|s| s.parse::<std::net::IpAddr>().ok());
        xff.unwrap_or_else(|| addr.ip())
    } else {
        addr.ip()
    };

    // 3.12: unauthenticated rate limit, ahead of any parsing or key work.
    // Shares the handshake budget with `/pq/register-key`'s bad-token path so
    // a caller cannot dodge one by switching endpoints.
    {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(HANDSHAKE_RATE_WINDOW_SECS);
        let mut limiter = pq.handshake_rate_limiter.lock().await;
        let timestamps = limiter.entry(client_ip).or_default();
        timestamps.retain(|t| now.duration_since(*t) < window);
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
        // Evict stale entries (IPs with no recent timestamps) to prevent unbounded growth
        //
        // The bucket for THIS IP was pruned above, so every entry's Vec is
        // non-empty — `retain(|_, ts| !ts.is_empty())` therefore matched
        // nothing and `evicted` was permanently 0 (dead code that also
        // misled the next reader). An IP that simply went quiet keeps a Vec
        // full of *old* Instants, and only its own next request ever pruned
        // it. Drop entries whose newest timestamp fell out of the window.
        let before = limiter.len();
        limiter.retain(|ip, ts| {
            let keep = ts.iter().any(|t| now.duration_since(*t) < window);
            if !keep {
                tracing::trace!("Evicting stale rate-limit entry for {}", ip);
            }
            keep
        });
        let evicted = before.saturating_sub(limiter.len());
        if evicted > 0 {
            tracing::debug!(
                "Rate limiter: evicted {} stale IP entries, {} remaining",
                evicted,
                limiter.len()
            );
        }
    }

    // 3.12: hard body cap BEFORE parsing. The handshake request is a handful of
    // 32-byte keys plus small ciphertexts, so 64 KiB is generous.
    let body_bytes = read_body_capped(body, MAX_HANDSHAKE_BODY_BYTES, "handshake").await?;

    let request: HandshakeRequest = serde_json::from_slice(&body_bytes).map_err(|e| {
        tracing::debug!("PQ handshake request is not valid JSON: {e:?}");
        // Indistinguishable from every other rejection (3.26).
        (
            StatusCode::BAD_REQUEST,
            "Handshake failed".to_string(),
        )
    })?;
    // 3.26: the raw `client_name` is peer-controlled and MUST NOT reach the log
    // (newline/ANSI injection) or the response (distinguishes enrolled from
    // unknown identities). Log the sanitized form; answer every failure
    // identically.
    let tenant_id = &request.client_name;
    let tenant_label = sanitize_log_name(tenant_id);

    let (response, session) = {
        let keys = pq.authorized_keys.read().await;
        process_handshake(&request, &pq.host_identity, keys.as_slice(), tenant_id).map_err(|e| {
            tracing::warn!("PQ handshake rejected for {}: {}", tenant_label, e);
            crate::events::emit(crate::events::ModuleEvent::PqHandshakeRejected {
                reason: format!("{e}"),
                peer: client_ip.to_string(),
            });
            // Indistinguishable: no reason string, no identity, no state
            // (3.26). The detail is in the server-side log above only.
            (StatusCode::BAD_REQUEST, "Handshake failed".to_string())
        })?
    };

    let new_session_client_name = session.client_name.clone();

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
                    tracing::debug!("pq session {id:02x?} busy during eviction scan ({e}) — skipped");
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
}

/// `POST /pq/register-key` — bootstrap a remote panel without filesystem
/// access on the server. Authenticated by a one-time enrollment token
/// printed at startup.
pub async fn register_key_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    body: axum::body::Body,
) -> Result<axum::Json<RegisterKeyResponse>, (StatusCode, String)> {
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
        let timestamps = limiter.entry(addr.ip()).or_default();
        timestamps.retain(|t| now.duration_since(*t) < window);
        if timestamps.len() >= UNAUTH_RATE_MAX_PER_IP {
            tracing::debug!(
                "Rate-limited unauthenticated /pq/register-key from {}: {}/{} in {}s window (pre-parse)",
                addr.ip(),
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
        // Reuse the handshake rate limiter so brute-forcers eat the same
        // per-IP budget that hammering /pq/handshake would — and actually
        // ENFORCE it: once the budget is spent, reject with 429 instead of
        // letting attempts continue unthrottled.
        //
        // The pre-parse gate above already counted this request, so a bad
        // token does not get a second free attempt — the count here only
        // catches callers who arrived when the budget was not yet spent.
        {
            let mut limiter = pq.handshake_rate_limiter.lock().await;
            let now = Instant::now();
            let window = std::time::Duration::from_secs(HANDSHAKE_RATE_WINDOW_SECS);
            let timestamps = limiter.entry(addr.ip()).or_default();
            timestamps.retain(|t| now.duration_since(*t) < window);
            if timestamps.len() >= UNAUTH_RATE_MAX_PER_IP {
                tracing::warn!(
                    "Rate-limited /pq/register-key from {} (bad token, budget exhausted)",
                    addr
                );
                return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded".into()));
            }
            timestamps.push(now);
        }
        tracing::warn!("Rejected /pq/register-key from {} (bad token)", addr);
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

    // Persist to disk first so a restart doesn't lose the registration. If
    // persist fails, do NOT consume the token — the operator can retry.
    if let Err(e) = upsert_authorized_key(&pq.authorized_keys_path, &new_key) {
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

    let mut keys = pq.authorized_keys.write().await;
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
    }))
}

/// Attribute a middleware request to the peer IP, honouring the same
/// rightmost-X-Forwarded-For rule as the pre-auth endpoints when the operator
/// enabled `--trust-proxy`. Used for the decrypt-failure throttle (3.9).
fn client_ip_from_request(request: &Request<Body>) -> IpAddr {
    if crate::utils::network::get_global_trust_proxy() {
        let xff = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next_back())
            .map(|s| s.trim())
            .and_then(|s| s.parse::<IpAddr>().ok());
        if let Some(ip) = xff {
            return ip;
        }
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

    let nonce_b64 = request
        .headers()
        .get("X-PQ-Nonce")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::BAD_REQUEST)?
        .to_string();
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
    let header_epoch: Option<u64> = request
        .headers()
        .get("X-PQ-Epoch")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());

    let rekey_pub: Option<[u8; 32]> = request
        .headers()
        .get("X-PQ-Rekey")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| B64.decode(v).ok())
        .and_then(|v| v.try_into().ok());

    // The wire HTTP method is always POST (Node forbids GET-with-body), so the
    // *semantic* method the client used to compute its AAD comes from the
    // X-PQ-Method header. Falling back to the wire method keeps us compatible
    // with non-Node clients that send GET/PUT/DELETE directly.
    let semantic_method = request
        .headers()
        .get("X-PQ-Method")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_uppercase())
        .unwrap_or_else(|| request.method().as_str().to_string());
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
        if DECRYPT_FAIL_THROTTLE.is_blocked(client_ip_from_request(&request)).await {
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

    let inner_body = decrypted
        .get("body")
        .map(|v| {
            if v.is_string() {
                v.as_str().unwrap_or("").to_string()
            } else {
                v.to_string()
            }
        })
        .unwrap_or_default();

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

    let (ct, resp_nonce, rekey, effective_epoch) = {
        // Re-lock the same per-session mutex (the map may have evicted us
        // in the meantime, in which case we error cleanly). No write lock
        // on the global map for this path.
        let mut session = session_arc.lock().await;
        encrypt_response(&mut session, &resp_bytes, move |ep| {
            format!("{status_code}|{ep}|{session_id_b64_for_aad}").into_bytes()
        })
        .map_err(|e| {
            tracing::debug!("PQ response encryption failed: {e:?}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
    };

    // 3.10: re-verify the session is STILL registered immediately before the
    // response leaves. The privileged handler ran on the strength of the
    // pre-run recheck above, but a long-running request can be evicted (or its
    // key revoked) while it is in flight; the response is a privileged
    // disclosure, so it must not be sealed for a session that no longer exists.
    {
        let store = pq.sessions.read().await;
        if !store.contains_key(&session_id) {
            tracing::debug!(
                "PQ session was revoked or evicted before the response was sealed; \
                 dropping the response instead of encrypting it for a dead session"
            );
            return Err(StatusCode::UNAUTHORIZED);
        }
    }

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

#[derive(serde::Deserialize)]
pub struct RevokeKeyRequest {
    /// Logical client name to revoke. Must match an existing entry in
    /// `authorized_keys`.
    pub name: String,
}

#[derive(serde::Serialize)]
pub struct RevokeKeyResponse {
    pub revoked: bool,
    /// `true` if any active PQ sessions were torn down as part of the
    /// revocation. The caller can use this to detect whether the revoked
    /// identity was actively connected.
    pub sessions_terminated: usize,
}

/// `POST /api/pq/revoke-key` — revoke an authorized key. Lives behind the
/// PQ middleware so the request is AEAD-authenticated; only an existing
/// authorized client can revoke, and only its OWN key: the caller's tenant is
/// proven by AEAD on the request (`AuthenticatedIdentity`), so a tenant that
/// can revoke another tenant's key could terminate that tenant's sessions and
/// evict it from the deployment. Refuses to let a caller revoke its own only
/// key (would brick the deployment with no recovery short of restart
/// + re-enrollment-token).
pub async fn revoke_key_handler(
    axum::Extension(pq): axum::Extension<Arc<PqSharedState>>,
    axum::Extension(caller): axum::Extension<AuthenticatedIdentity>,
    axum::Json(request): axum::Json<RevokeKeyRequest>,
) -> Result<axum::Json<RevokeKeyResponse>, (StatusCode, String)> {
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

    // OWNERSHIP: the revoke request is AEAD-authenticated, so `caller` is the
    // identity that actually holds the enrolled private key. An authenticated
    // tenant may only revoke the key enrolled to ITSELF. Cross-tenant
    // revocation is refused outright (403) — it used to be allowed, letting
    // any tenant evict any other and terminate its live sessions.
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

    // Don't let a caller revoke its own key while it's the only one left —
    // that would lock everyone out (the enrollment token is one-shot).
    {
        let keys = pq.authorized_keys.read().await;
        if keys.len() <= 1 && keys.iter().any(|k| k.name == target) {
            return Err((
                StatusCode::CONFLICT,
                "Refusing to revoke the last remaining authorized key".into(),
            ));
        }
    }

    // Persist to disk first; if that fails, refuse to mutate in-memory state
    // (otherwise a restart would resurrect the revoked key).
    let removed = match remove_authorized_key(&pq.authorized_keys_path, target) {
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

    // Drop from in-memory list so future handshakes from this identity are
    // rejected immediately.
    {
        let mut keys = pq.authorized_keys.write().await;
        keys.retain(|k| k.name != target);
    }

    // Tear down any live sessions belonging to the revoked identity. Without
    // this, an in-flight session would keep working until idle-eviction or
    // restart — the whole point of revocation is that it takes effect now.
    //
    // We hold the map write lock and `lock().await` per session so a session
    // that is currently mid-decrypt cannot slip through revocation. The lock
    // order matches the rest of the codebase (map first, then per-session)
    // because no other path holds a per-session mutex while reaching for the
    // map. Worst case the revoke briefly serialises behind one in-flight
    // request — that's the correct trade-off for "revocation takes effect now".
    let mut terminated = 0usize;
    {
        let mut store = pq.sessions.write().await;
        let mut to_remove: Vec<[u8; 16]> = Vec::new();
        // Snapshot the (id, Arc) pairs first so we don't iterate `store` while
        // also awaiting per-session locks (the borrow checker forbids that).
        let candidates: Vec<([u8; 16], std::sync::Arc<tokio::sync::Mutex<PqSession>>)> =
            store.iter().map(|(id, arc)| (*id, arc.clone())).collect();
        for (id, sess_arc) in candidates {
            let s = sess_arc.lock().await;
            if s.client_name == target {
                to_remove.push(id);
            }
        }
        for id in &to_remove {
            store.remove(id);
            terminated += 1;
        }
    }

    tracing::info!(
        "PQ key revoked: name='{}' by caller='{}' (sessions terminated: {})",
        target,
        caller.client_name,
        terminated,
    );

    // Route to the revoked identity's own tenant so they learn of the
    // revocation, rather than broadcasting the name/revoker to all tenants.
    crate::events::emit_for(
        Some(target.to_string()),
        crate::events::ModuleEvent::PqIdentityRevoked {
            name: target.to_string(),
            by: caller.client_name.clone(),
            sessions_terminated: terminated,
        },
    );

    Ok(axum::Json(RevokeKeyResponse {
        revoked: true,
        sessions_terminated: terminated,
    }))
}
