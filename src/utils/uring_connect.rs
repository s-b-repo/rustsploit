//! io_uring-backed TCP connect probe + stream service (feature = "io_uring").
//!
//! The framework runs on a multi-thread Tokio runtime where all module futures
//! must be `Send`. tokio_uring's I/O types are `!Send` and can only live inside
//! a `tokio_uring::start` current-thread `LocalSet`, so uring futures cannot be
//! embedded in module futures.
//!
//! We run io_uring on a **pool of dedicated threads** — one ring per thread,
//! count = min(cores, 16), round-robin dispatch — and bridge to the main runtime
//! with `Send` channel API. Only `SocketAddr` / `Duration` / verdicts cross the
//! boundary. Operations:
//!
//!   - [`probe`] — port-open boolean check (mass-scan precheck)
//!   - [`connect`] — full TCP stream connect, returns `io::Result<StdTcpStream>`
//!     converted from io_uring fd via dup(2); caller wraps in `TcpStream::from_std`
//!   - [`blocking_connect`] — synchronous bridge for `blocking_tcp_connect` in
//!     `spawn_blocking` contexts; submits to ring and blocks on oneshot
//!
//! All functions self-heal: `None` → caller falls back to tokio/blocking path.

use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

// =========================================================================
// Request types
// =========================================================================

enum RingRequest {
    Probe {
        addr: SocketAddr,
        timeout: Duration,
        reply: oneshot::Sender<Option<bool>>,
    },
    Connect {
        addr: SocketAddr,
        timeout: Duration,
        reply: oneshot::Sender<io::Result<StdTcpStream>>,
    },
    /// Blocking-bridge variant of `Connect`.
    ///
    /// Uses a `std::sync::mpsc` channel instead of a tokio oneshot so the
    /// caller can block on `recv()` WITHOUT a tokio runtime handle. A tokio
    /// oneshot would require `Handle::block_on`, which PANICS with
    /// "Cannot start a runtime from within a runtime" whenever the calling
    /// thread is inside a tokio runtime context (which is the case for
    /// every module that calls `blocking_tcp_connect` from an `async fn`).
    /// With `panic = "abort"` in the release profile that aborts the whole
    /// process, losing all scan state.
    ConnectBlocking {
        addr: SocketAddr,
        timeout: Duration,
        reply: std_mpsc::Sender<io::Result<StdTcpStream>>,
    },
}

// =========================================================================
// Ring thread pool
// =========================================================================

struct Pool {
    rings: Vec<mpsc::UnboundedSender<RingRequest>>,
    next: AtomicUsize,
}

impl Pool {
    fn pick(&self) -> Option<&mpsc::UnboundedSender<RingRequest>> {
        let len = self.rings.len();
        if len == 0 {
            return None;
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed) % len;
        self.rings.get(i)
    }
}

pub(crate) fn ring_count() -> usize {
    const DEFAULT_MAX_RINGS: usize = 16;
    const HARD_MAX_RINGS: usize = 64;
    match std::env::var("RUSTSPLOIT_URING_RINGS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        Some(n) if n > 0 => n.min(HARD_MAX_RINGS),
        _ => std::thread::available_parallelism()
            .map(|n| n.get().min(DEFAULT_MAX_RINGS))
            .unwrap_or(1),
    }
}

/// Probe whether the kernel permits `io_uring_setup` before calling
/// `tokio_uring::start` (which panics — and aborts in release builds — when
/// `io_uring` is disabled via seccomp or `kernel.io_uring_disabled`).
///
/// Passing `entries = 0, params = NULL` allocates zero kernel resources: a
/// kernel that permits `io_uring` rejects it with `EINVAL`/`EFAULT`, whereas
/// a kernel or seccomp filter that blocks `io_uring` returns `ENOSYS`,
/// `EPERM`, or `EACCES`.
fn io_uring_kernel_available() -> bool {
    // SAFETY: `SYS_io_uring_setup` with 0 entries and a null params pointer
    // fails immediately with an errno without allocating a ring or touching
    // userspace memory.
    let null_params = std::ptr::null_mut::<libc::c_void>(); // audit-allow: null params for non-allocating probe
    let rc = unsafe { libc::syscall(libc::SYS_io_uring_setup, 0u32, null_params) }; // audit-allow: probe kernel io_uring availability
    if rc >= 0 {
        // Unexpectedly succeeded; close the fd so we never leak it.
        // SAFETY: `rc` is a valid freshly returned fd.
        let fd = i32::try_from(rc).unwrap_or(-1);
        if fd >= 0 {
            let closed = unsafe { libc::close(fd) }; // audit-allow: close unexpected probe fd
            if closed < 0 {
                tracing::debug!("close(fd) failed on io_uring probe fd");
            }
        }
        return true;
    }
    let errno = io::Error::last_os_error().raw_os_error();
    !matches!(errno, Some(libc::ENOSYS | libc::EPERM | libc::EACCES)) // audit-allow: kernel io_uring errno classification
}

fn pool() -> Option<&'static Pool> {
    static POOL: OnceLock<Option<Pool>> = OnceLock::new();
    POOL.get_or_init(|| {
        if !io_uring_kernel_available() {
            tracing::warn!("io_uring syscall disabled/blocked by kernel; using tokio connect");
            return None;
        }
        let n = ring_count();
        let mut rings = Vec::with_capacity(n);
        for idx in 0..n {
            match spawn_ring_thread(idx) {
                Ok(tx) => rings.push(tx),
                Err(e) => tracing::warn!("io_uring ring {idx} failed to start ({e})"),
            }
        }
        if rings.is_empty() {
            tracing::warn!("io_uring: no rings available; using tokio connect");
            None
        } else {
            tracing::debug!(
                "io_uring connect service started with {} ring(s)",
                rings.len()
            );
            Some(Pool {
                rings,
                next: AtomicUsize::new(0),
            })
        }
    })
    .as_ref()
}

fn spawn_ring_thread(idx: usize) -> io::Result<mpsc::UnboundedSender<RingRequest>> {
    let (tx, mut rx) = mpsc::unbounded_channel::<RingRequest>();
    std::thread::Builder::new()
        .name(format!("io_uring-connect-{idx}"))
        .spawn(move || {
            tokio_uring::start(async move {
                while let Some(req) = rx.recv().await {
                    match req {
                        RingRequest::Probe {
                            addr,
                            timeout,
                            reply,
                        } => {
                            tokio_uring::spawn(async move {
                                let verdict = probe_once(addr, timeout).await;
                                if reply.send(verdict).is_err() {
                                    tracing::trace!(addr = %addr, "io_uring probe reply dropped");
                                }
                            });
                        }
                        RingRequest::Connect {
                            addr,
                            timeout,
                            reply,
                        } => {
                            tokio_uring::spawn(async move {
                                let result = connect_stream_once(addr, timeout).await;
                                if reply.send(result).is_err() {
                                    tracing::trace!(addr = %addr, "io_uring connect reply dropped");
                                }
                            });
                        }
                        RingRequest::ConnectBlocking {
                            addr,
                            timeout,
                            reply,
                        } => {
                            tokio_uring::spawn(async move {
                                let result = connect_stream_once(addr, timeout).await;
                                if reply.send(result).is_err() {
                                    tracing::trace!(
                                        addr = %addr,
                                        "io_uring blocking connect reply dropped"
                                    );
                                }
                            });
                        }
                    }
                }
            });
        })?;
    Ok(tx)
}

// =========================================================================
// Ring-thread connect operations
// =========================================================================

async fn probe_once(addr: SocketAddr, timeout: Duration) -> Option<bool> {
    use std::io::ErrorKind;
    use tokio_uring::net::TcpStream;
    match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => {
            drop(stream);
            Some(true)
        }
        Ok(Err(e)) => match e.kind() {
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable => Some(false),
            other => {
                tracing::debug!(%addr, kind = ?other,
                    "io_uring connect ring-level failure ({e}); caller will fall back");
                None
            }
        },
        Err(e) => {
            tracing::trace!(%addr, "io_uring connect probe timed out: {e}");
            Some(false)
        }
    }
}

async fn connect_stream_once(addr: SocketAddr, timeout: Duration) -> io::Result<StdTcpStream> {
    use tokio_uring::net::TcpStream;
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("io_uring connect timed out: {e}"),
            )
        })??;
    let raw_fd = stream.as_raw_fd(); // audit-allow: io_uring to std::net::TcpStream fd handoff
    // SAFETY: F_DUPFD_CLOEXEC creates a new close-on-exec fd referring to the
    // same kernel socket so child processes never inherit live sockets.
    // The original fd is closed when `stream` drops; the dup survives.
    let dup_fd = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 0) }; // audit-allow: dup connected io_uring socket fd with CLOEXEC
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    drop(stream);
    // SAFETY: dup_fd is a valid, connected TCP socket fd.
    Ok(unsafe { StdTcpStream::from_raw_fd(dup_fd) }) // audit-allow: take ownership of freshly duped CLOEXEC socket fd
}

// =========================================================================
// Async Public API (Send-safe, called from main runtime)
// =========================================================================

pub(crate) async fn probe(addr: SocketAddr, timeout: Duration) -> Option<bool> {
    let tx = pool()?.pick()?;
    let (reply_tx, reply_rx) = oneshot::channel();
    if tx
        .send(RingRequest::Probe {
            addr,
            timeout,
            reply: reply_tx,
        })
        .is_err()
    {
        tracing::debug!(%addr, "io_uring ring stopped; falling back to tokio");
        return None;
    }
    let wait = timeout.saturating_add(Duration::from_secs(5));
    match tokio::time::timeout(wait, reply_rx).await {
        Ok(Ok(verdict)) => verdict,
        Ok(Err(e)) => {
            tracing::debug!(%addr, "io_uring probe reply lost ({e}); falling back to tokio");
            None
        }
        Err(e) => {
            tracing::debug!(%addr, "io_uring probe ring reply timed out ({e}); falling back to tokio");
            None
        }
    }
}

pub(crate) async fn connect(
    addr: SocketAddr,
    timeout: Duration,
) -> Option<io::Result<StdTcpStream>> {
    let tx = pool()?.pick()?;
    let (reply_tx, reply_rx) = oneshot::channel();
    if tx
        .send(RingRequest::Connect {
            addr,
            timeout,
            reply: reply_tx,
        })
        .is_err()
    {
        tracing::debug!(%addr, "io_uring ring stopped; falling back to tokio");
        return None;
    }
    let wait = timeout.saturating_add(Duration::from_secs(5));
    match tokio::time::timeout(wait, reply_rx).await {
        Ok(Ok(Ok(std_stream))) => Some(std_stream.set_nonblocking(true).map(|()| std_stream)),
        Ok(Ok(Err(e))) => Some(Err(e)),
        Ok(Err(e)) => {
            tracing::debug!(%addr, "io_uring connect reply lost ({e}); falling back to tokio");
            None
        }
        Err(e) => {
            tracing::debug!(%addr, "io_uring connect ring reply timed out ({e}); falling back to tokio");
            None
        }
    }
}

// =========================================================================
// Blocking Public API — for use inside spawn_blocking contexts
// =========================================================================

/// Blocking bridge: submit a Connect request to the io_uring ring pool and
/// block the calling thread on the reply. Returns `None` if the ring service
/// is unavailable (caller falls back to `std::net::TcpStream::connect_timeout`).
///
/// Safe to call from ANY thread — including a thread that is currently
/// inside a tokio runtime context. The reply travels over a
/// `std::sync::mpsc` channel, so no `Handle::block_on` is involved. The
/// previous implementation used a tokio oneshot plus `Handle::block_on`,
/// which panicked with "Cannot start a runtime from within a runtime" for
/// every module that called `blocking_tcp_connect` from inside an `async fn`
/// (and, with `panic = "abort"`, killed the whole process).
pub(crate) fn blocking_connect(
    addr: SocketAddr,
    timeout: Duration,
) -> Option<io::Result<StdTcpStream>> {
    let tx = pool()?.pick()?;
    let (reply_tx, reply_rx) = std_mpsc::channel::<io::Result<StdTcpStream>>();
    if tx
        .send(RingRequest::ConnectBlocking {
            addr,
            timeout,
            reply: reply_tx,
        })
        .is_err()
    {
        tracing::debug!(%addr, "io_uring ring stopped; falling back to blocking connect");
        return None;
    }
    // The connect itself is bounded by `timeout` inside `connect_stream_once`;
    // the extra slack covers scheduling and the ring thread waking up.
    let wait = timeout.saturating_add(Duration::from_secs(5));
    match reply_rx.recv_timeout(wait) {
        Ok(Ok(std_stream)) => Some(std_stream.set_nonblocking(false).map(|()| std_stream)),
        Ok(Err(e)) => Some(Err(e)),
        Err(std_mpsc::RecvTimeoutError::Timeout) => {
            tracing::debug!(%addr, "io_uring blocking connect reply timed out; falling back");
            None
        }
        Err(std_mpsc::RecvTimeoutError::Disconnected) => {
            tracing::debug!(%addr, "io_uring blocking connect reply lost; falling back");
            None
        }
    }
}
