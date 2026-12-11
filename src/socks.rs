use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct SocksSession {
    pub id: u32,
    pub target: String,
    pub stream: Arc<Mutex<Option<TcpStream>>>,
}

pub struct SocksProxy {
    sessions: Mutex<Vec<SocksSession>>,
}

impl SocksProxy {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(Vec::new()),
        }
    }

    pub async fn register(&self, id: u32, target: &str, stream: TcpStream) {
        self.sessions.lock().await.push(SocksSession {
            id,
            target: target.to_string(),
            stream: Arc::new(Mutex::new(Some(stream))),
        });
    }

    /// Register a *mirror* of `source`'s socket under `id`.
    ///
    /// `tokio::net::TcpStream` has no `try_clone`, and taking ownership of
    /// `source` would steal it from the caller that is still reading it. So we
    /// duplicate the underlying fd (close-on-exec, so child processes such as
    /// masscan/ping never inherit a live session socket) and wrap the new fd in
    /// its own `TcpStream`. The proxy's handle is therefore independent: the
    /// session reader can keep reading, `list()` sees the socket as live, and
    /// `remove()` on exit still closes it.
    pub async fn register_dup(
        &self,
        id: u32,
        target: &str,
        source: &TcpStream,
    ) -> std::io::Result<()> {
        let mirror = duplicate_socket(source).await?;
        self.sessions.lock().await.push(SocksSession {
            id,
            target: target.to_string(),
            stream: Arc::new(Mutex::new(Some(mirror))),
        });
        Ok(())
    }

    pub async fn list(&self) -> Vec<SocksSession> {
        let mut sessions = self.sessions.lock().await;
        // Prune sessions whose stream has been explicitly taken/closed.
        let mut kept = Vec::with_capacity(sessions.len());
        for s in sessions.drain(..) {
            let has_stream = s.stream.lock().await.is_some();
            if has_stream {
                kept.push(s);
            }
        }
        *sessions = kept.clone();
        kept
    }

    pub async fn remove(&self, id: u32) -> bool {
        let mut sessions = self.sessions.lock().await;
        let before = sessions.len();
        sessions.retain(|s| s.id != id);
        sessions.len() < before
    }
}

/// Duplicate a connected tokio `TcpStream`'s fd into a new, independent
/// `TcpStream`. `F_DUPFD_CLOEXEC` is the same primitive `uring_connect` uses,
/// so a forked child process (masscan, ping) can never inherit the socket.
async fn duplicate_socket(source: &TcpStream) -> std::io::Result<TcpStream> {
    let raw_fd = source.as_raw_fd();
    // SAFETY: F_DUPFD_CLOEXEC creates a new, close-on-exec fd referring to the
    // same kernel socket. `raw_fd` belongs to `source`, which the caller keeps
    // alive across this call, so the reference cannot dangle. The original fd
    // is closed when `source` drops; the dup outlives it.
    let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: dup_fd is a valid, connected TCP socket fd we exclusively own.
    let std_sock = unsafe { std::net::TcpStream::from_raw_fd(dup_fd) };
    // A tokio socket must be non-blocking to register with the reactor.
    std_sock.set_nonblocking(true)?;
    TcpStream::from_std(std_sock).map_err(std::io::Error::other)
}

static GLOBAL_PROXY: std::sync::LazyLock<SocksProxy> = std::sync::LazyLock::new(SocksProxy::new);

pub fn global_proxy() -> &'static SocksProxy {
    &GLOBAL_PROXY
}

#[cfg(test)]
mod mirror_tests {
    use super::*;
    use anyhow::{Context, Result};

    /// Panic-free check helpers (see the note in
    /// `dns_zone_transfer::axfr_query_tests`): `#[test]` fns may return
    /// `Result`, so every assertion reports through `?`.
    fn check_eq<T, E>(actual: T, expected: E, what: &str) -> Result<()>
    where
        T: PartialEq<E> + std::fmt::Debug,
        E: std::fmt::Debug,
    {
        if actual == expected {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "{what}: expected {expected:?}, got {actual:?}"
            ))
        }
    }

    fn check(cond: bool, what: &str) -> Result<()> {
        if cond {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", what))
        }
    }

    /// The fd-mirror must be a genuinely independent descriptor: dropping the
    /// original must not invalidate the registered copy, and both must refer
    /// to the same kernel socket.
    #[tokio::test]
    async fn mirror_survives_the_source_being_dropped() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .context("bind loopback")?;
        let addr = listener.local_addr().context("local_addr")?;
        let server = tokio::spawn(async move { listener.accept().await.map(|(stream, _)| stream) });
        let source = tokio::net::TcpStream::connect(addr)
            .await
            .context("connect")?;
        let accepted = server
            .await
            .context("server task join")?
            .context("accept")?;

        let proxy = SocksProxy::new();
        proxy
            .register_dup(7, "reverse_tcp", &source)
            .await
            .context("register_dup")?;

        // Dropping the original socket must leave the registered mirror usable.
        drop(source);
        let listed = proxy.list().await;
        let entry = listed
            .iter()
            .find(|s| s.id == 7)
            .ok_or_else(|| anyhow::anyhow!("mirror entry not listed"))?;
        check(
            entry.stream.lock().await.is_some(),
            "mirrored socket must stay live after the source is dropped",
        )?;

        // Both descriptors alias one socket: the mirror still sees the peer.
        let peer = accepted.local_addr().context("accepted local_addr")?;
        let mirror_peer = entry
            .stream
            .lock()
            .await
            .as_ref()
            .and_then(|s| s.peer_addr().ok())
            .ok_or_else(|| anyhow::anyhow!("mirror has no peer_addr"))?;
        check_eq(mirror_peer, peer, "mirror must alias the same peer")?;

        // remove() is what actually releases the slot.
        check(
            proxy.remove(7).await,
            "remove must drop the registered mirror",
        )?;
        check(
            proxy.list().await.iter().all(|s| s.id != 7),
            "removed session must disappear from list()",
        )?;
        Ok(())
    }

    /// A non-existent id must report false rather than silently succeed, so
    /// callers can distinguish "nothing to clean up" from "cleaned up".
    #[tokio::test]
    async fn remove_of_unknown_id_reports_false() -> Result<()> {
        let proxy = SocksProxy::new();
        check(
            !proxy.remove(999).await,
            "remove of an unknown id must be false",
        )?;
        Ok(())
    }
}
