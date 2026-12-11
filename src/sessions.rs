use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct Session {
    pub id: u32,
    pub session_type: String,
    pub target: String,
    pub port: u16,
    pub info: String,
    pub connected_at: chrono::DateTime<chrono::Utc>,
    pub last_active: chrono::DateTime<chrono::Utc>,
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

    pub fn create(&mut self, session_type: &str, target: &str, port: u16, info: &str) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        let now = chrono::Utc::now();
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

    pub fn register_listener(&mut self, bind_addr: String, stop: Arc<tokio::sync::Notify>) {
        self.listeners.insert(bind_addr, stop);
    }

    pub fn unregister_listener(&mut self, bind_addr: &str) {
        self.listeners.remove(bind_addr);
    }

    pub fn listener_count(&self) -> usize {
        self.listeners.len()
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

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.notified() => {
                    tracing::info!("TCP listener {} stopped", local_addr);
                    break;
                }
                res = listener.accept() => match res {
                    Ok((stream, addr)) => {
                        let id = create_session(
                            "reverse_tcp",
                            &addr.ip().to_string(),
                            addr.port(),
                            "Reverse TCP shell",
                        )
                        .await;
                        tracing::info!("New reverse TCP session {} from {}", id, addr);
                        tokio::spawn(handle_session_stream(id, stream));
                    }
                    Err(e) => {
                        // Transient accept errors (ECONNABORTED, EMFILE, ENOBUFS)
                        // must not permanently kill the listener.
                        tracing::warn!("TCP listener {} accept error (continuing): {}", local_addr, e);
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        }
        let mut guard = SESSION_STORE.lock().await;
        guard.unregister_listener(&local_addr);
    });

    Ok(port)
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
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => {
                tracing::info!("session {} closed after {} bytes", id, total);
                break;
            }
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if !touch_session(id).await {
                    // The session vanished from the store mid-read: a socket
                    // nobody can interact with is worth nothing, so surface
                    // the miss rather than silently dropping the bool.
                    tracing::debug!("session {} vanished from the store; stopping reader", id);
                    break;
                }
            }
            Err(e) => {
                tracing::info!("session {} disconnected: {}", id, e);
                break;
            }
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
