// src/native/network.rs
//
// Native raw-socket FFI helpers shared across the DoS modules.
//
// Centralising these in one place collapses what used to be 8 near-duplicate
// copies of `make_dst_sockaddr` / `send_one_raw` into a single audited
// implementation, so every `unsafe` block in the project's raw-packet send
// path lives here.
//
// Three layers of API:
//
//   1. IPv4 fast path — `make_dst_sockaddr(Ipv4Addr) -> sockaddr_in` and
//      `send_one_raw(fd, buf, &sockaddr_in)`. The historical surface that
//      the 8 DoS modules already use; smallest unsafe footprint.
//
//   2. IPv6 fast path — `make_dst_sockaddr_v6(Ipv6Addr, scope_id) ->
//      sockaddr_in6` and `send_one_raw_v6(fd, buf, &sockaddr_in6)`. Same
//      shape as IPv4 but for AF_INET6 sockets / sockaddr_in6.
//
//   3. Family-agnostic wrapper — `DstAddr` enum + `make_dst_sockaddr_any`
//      + `send_one_raw_any`. Pick this when the module accepts both IPv4
//      and IPv6 targets and you don't want to fork the call site.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Default send-timeout for raw DoS sockets. Without this, a single congested
/// or blackholed route can wedge a worker thread inside `sendto(2)`
/// indefinitely, draining the worker pool and silently degrading throughput.
/// 5s is long enough that healthy networks never trip it but short enough
/// that a stuck send returns control to the worker quickly.
pub(crate) const DEFAULT_RAW_SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Apply `SO_SNDTIMEO` to a `socket2::Socket`. Errors are ignored — the
/// timeout is a defensive hint, not a correctness requirement, and some
/// kernels reject it on raw sockets without root. Callers should invoke this
/// once after creating a raw socket and before handing it to worker threads.
#[inline]
pub(crate) fn apply_raw_send_timeout(socket: &socket2::Socket) {
    if let Err(e) = socket.set_write_timeout(Some(DEFAULT_RAW_SEND_TIMEOUT)) {
        crate::meprintln!("[!] Failed to set write timeout: {}", e);
    }
}

// ============================================================================
// SYSTEM LIMITS (RLIMIT_NOFILE, RLIMIT_NPROC) — native getrlimit/setrlimit
// ============================================================================
//
// DoS modules open thousands of sockets / spawn thousands of worker threads.
// Without first checking and raising the per-process resource limits, the
// operator typically hits one of two failure modes:
//
//   * `EMFILE` ("too many open files") halfway through the run, after which
//     the module silently transitions from "flooding the target" to "flooding
//     itself with errno spam".
//   * Thread spawn failures (`EAGAIN` from `clone(2)`) once `RLIMIT_NPROC`
//     is hit, leaving the operator with a fraction of the requested workers
//     and no clear error.
//
// Both of those eat your *own* host's headroom — the user reported that on
// older runs they actually exhausted their workstation. So every raw-packet
// DoS module now calls `prepare_dos_limits(needed_fds)` before it allocates
// sockets or spawns threads. The helper:
//
//   1. Reads the current `(soft, hard)` for `RLIMIT_NOFILE` and
//      `RLIMIT_NPROC` via `getrlimit(2)`.
//   2. Computes a requested soft floor as `needed_fds + RESERVED_FDS`
//      (default headroom for stdio/tokio/log handles).
//   3. If the current soft is below that floor, calls `setrlimit(2)` to
//      raise it — first up to `hard`, and (when running as root) raising
//      `hard` to match if necessary.
//   4. Returns a struct describing what the new effective ceiling is so the
//      caller can clamp `worker_count` / `max_concurrent_fds` accordingly.
//
// Everything below uses `libc::getrlimit` / `libc::setrlimit` directly — no
// extra crate, and the unsafe lives in this single file alongside the rest
// of the FFI surface.

/// Headroom reserved for tokio internals, log file handles, /dev/urandom,
/// and the framework's own bookkeeping. Subtracted from the rlimit soft cap
/// before we report a "usable" budget back to the caller.
pub(crate) const RESERVED_FDS: u64 = 256;

/// Bounded stand-in used when the `RLIMIT_NPROC` query itself fails. The
/// previous fallback was `u64::MAX` ("unlimited"), which let a failed query
/// silently disable thread-count clamping. An unknown limit is now treated
/// as this finite default so worker clamping still applies.
pub(crate) const FALLBACK_NPROC_LIMIT: u64 = 1024;

/// Snapshot of the per-process resource limits relevant to DoS modules.
/// `usable_fds` is the FD budget the module is allowed to consume after we
/// account for `RESERVED_FDS`; modules should clamp `worker_count` /
/// `max_concurrent_fds` to this value.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DosLimits {
    pub nofile_soft: u64,
    pub nofile_hard: u64,
    pub nproc_soft: u64,
    pub nproc_hard: u64,
    /// Soft FD limit minus `RESERVED_FDS`, saturating at zero.
    pub usable_fds: u64,
    /// True if `prepare_dos_limits` actually raised at least one rlimit on
    /// this call (so the caller can log "raised to N" rather than just "N").
    pub raised: bool,
}

/// `rlimit` resource type: Linux exposes it as `__rlimit_resource_t`, BSDs
/// (incl. macOS) take a plain `c_int`. Alias so the helpers are portable
/// instead of Linux-only in disguise (`#[cfg(unix)]` promised more).
#[cfg(unix)]
#[cfg(target_os = "linux")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(unix)]
#[cfg(not(target_os = "linux"))]
type RlimitResource = libc::c_int;

#[cfg(unix)]
fn getrlimit_native(resource: RlimitResource) -> std::io::Result<(u64, u64)> {
    // SAFETY: `rlimit` is a POD struct of two integers; we zero-initialise
    // it before passing the pointer to `getrlimit(2)`, which fills it in
    // and returns 0 on success.
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::getrlimit(resource, &mut rl) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((
        u64::try_from(rl.rlim_cur).unwrap_or(u64::MAX),
        u64::try_from(rl.rlim_max).unwrap_or(u64::MAX),
    ))
}

#[cfg(unix)]
fn setrlimit_native(resource: RlimitResource, soft: u64, hard: u64) -> std::io::Result<()> {
    // Saturate into the platform `rlim_t` width instead of truncating.
    let rl = libc::rlimit {
        rlim_cur: libc::rlim_t::try_from(soft).unwrap_or(libc::rlim_t::MAX),
        rlim_max: libc::rlim_t::try_from(hard).unwrap_or(libc::rlim_t::MAX),
    };
    // SAFETY: `&rl` points to a fully initialised `rlimit` POD on the stack;
    // `setrlimit(2)` reads two integers and either succeeds (returns 0) or
    // fails with errno set.
    let ret = unsafe { libc::setrlimit(resource, &rl) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Read the current `(soft, hard)` limits for `RLIMIT_NOFILE` /
/// `RLIMIT_NPROC` without modifying them. Returns `None` on platforms /
/// configurations where the syscall fails.
#[cfg(unix)]
pub(crate) fn read_dos_limits() -> Option<DosLimits> {
    let (no_soft, no_hard) = match getrlimit_native(libc::RLIMIT_NOFILE) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("RLIMIT_NOFILE query failed: {e}");
            return None;
        }
    };
    // RLIMIT_NPROC is BSD/Linux; on every Unix we ship for it is defined.
    // If the syscall fails (rare), treat the limit as *unknown* with a
    // bounded default rather than "unlimited" — a failed query must not
    // silently disable worker clamping.
    let (np_soft, np_hard) = match getrlimit_native(libc::RLIMIT_NPROC) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                "RLIMIT_NPROC query failed ({e}); treating NPROC as unknown (bounded default {FALLBACK_NPROC_LIMIT})"
            );
            (FALLBACK_NPROC_LIMIT, FALLBACK_NPROC_LIMIT)
        }
    };
    Some(DosLimits {
        nofile_soft: no_soft,
        nofile_hard: no_hard,
        nproc_soft: np_soft,
        nproc_hard: np_hard,
        usable_fds: no_soft.saturating_sub(RESERVED_FDS),
        raised: false,
    })
}

#[cfg(not(unix))]
pub(crate) fn read_dos_limits() -> Option<DosLimits> {
    None
}

#[cfg(unix)]
#[inline]
fn is_root() -> bool {
    // SAFETY: `geteuid(2)` is signal-safe and has no preconditions; it just
    // returns the effective UID.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(unix)]
#[inline]
fn rlim_infinity_u64() -> u64 {
    u64::try_from(libc::RLIM_INFINITY).unwrap_or(u64::MAX)
}

#[cfg(unix)]
#[inline]
fn is_rlim_infinite(val: u64) -> bool {
    val >= rlim_infinity_u64()
}

#[cfg(not(unix))]
#[inline]
fn is_rlim_infinite(val: u64) -> bool {
    val == u64::MAX
}

/// One resource's raise policy for [`prepare_dos_limits`]: when root, lift
/// a finite hard cap to the target first, then raise a finite soft cap toward
/// it (including when `hard == RLIM_INFINITY` and `soft` is finite).
/// Returns true when a setrlimit succeeded.
#[cfg(unix)]
fn raise_one_limit(
    resource: RlimitResource,
    label: &str,
    soft: &mut u64,
    hard: &mut u64,
    target_soft: u64,
    root: bool,
) -> bool {
    if is_rlim_infinite(*soft) || *soft >= target_soft {
        return false;
    }
    let mut raised = false;
    if root && !is_rlim_infinite(*hard) && *hard < target_soft {
        let new_hard = target_soft;
        match setrlimit_native(resource, new_hard, new_hard) {
            Ok(()) => {
                *soft = new_hard;
                *hard = new_hard;
                raised = true;
            }
            Err(e) => {
                crate::meprintln!("[!] setrlimit {label} hard raise to {new_hard} failed: {e}");
            }
        }
    }
    if *soft < target_soft {
        let new_soft = if is_rlim_infinite(*hard) {
            target_soft
        } else {
            target_soft.min(*hard)
        };
        if new_soft > *soft {
            match setrlimit_native(resource, new_soft, *hard) {
                Ok(()) => {
                    *soft = new_soft;
                    raised = true;
                }
                Err(e) => {
                    crate::meprintln!("[!] setrlimit {label} soft raise to {new_soft} failed: {e}");
                }
            }
        }
    }
    raised
}

/// Inspect the current `RLIMIT_NOFILE` / `RLIMIT_NPROC` and raise them as
/// needed so a DoS module can safely use `needed_fds` file descriptors and
/// `needed_threads` worker threads without exhausting the operator's own
/// host. Returns the post-adjustment snapshot; callers should clamp their
/// concurrency to `result.usable_fds`.
///
/// Behaviour:
///
/// * If the current soft `NOFILE` already covers `needed_fds + RESERVED_FDS`,
///   nothing is changed.
/// * Otherwise we raise the soft limit toward the hard limit (or to the
///   target, whichever is smaller). When running as root we additionally
///   raise the hard limit so the soft can follow.
/// * Same logic applies to `NPROC` against `needed_threads`.
/// * Failures to raise are non-fatal but *logged* — we return whatever
///   ceiling we ended up with so the caller can clamp instead of bailing.
/// * A failed `RLIMIT_NPROC` query is treated as unknown/bounded
///   ([`FALLBACK_NPROC_LIMIT`]), never as unlimited.
#[cfg(unix)]
pub(crate) fn prepare_dos_limits(
    needed_fds: u64,
    needed_threads: u64,
) -> std::io::Result<DosLimits> {
    let (mut no_soft, mut no_hard) = getrlimit_native(libc::RLIMIT_NOFILE)?;
    // Unknown (query failed) is NOT unlimited: fall back to a bounded
    // default so clamping still applies, and surface the failure.
    let (mut np_soft, mut np_hard) = match getrlimit_native(libc::RLIMIT_NPROC) {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] RLIMIT_NPROC query failed ({e}); treating NPROC as unknown (bounded default {FALLBACK_NPROC_LIMIT})"
            );
            (FALLBACK_NPROC_LIMIT, FALLBACK_NPROC_LIMIT)
        }
    };

    let target_no_soft = needed_fds.saturating_add(RESERVED_FDS);
    let target_np_soft = needed_threads.saturating_add(64);
    let root = is_root();

    // Both resources share one raise policy (root may lift the hard cap
    // first, then the soft cap rides up toward it); failures are logged
    // inside the helper and leave the old ceiling in place for clamping.
    let mut raised = raise_one_limit(
        libc::RLIMIT_NOFILE,
        "RLIMIT_NOFILE",
        &mut no_soft,
        &mut no_hard,
        target_no_soft,
        root,
    );
    raised |= raise_one_limit(
        libc::RLIMIT_NPROC,
        "RLIMIT_NPROC",
        &mut np_soft,
        &mut np_hard,
        target_np_soft,
        root,
    );

    Ok(DosLimits {
        nofile_soft: no_soft,
        nofile_hard: no_hard,
        nproc_soft: np_soft,
        nproc_hard: np_hard,
        usable_fds: no_soft.saturating_sub(RESERVED_FDS),
        raised,
    })
}

#[cfg(not(unix))]
pub(crate) fn prepare_dos_limits(
    needed_fds: u64,
    needed_threads: u64,
) -> std::io::Result<DosLimits> {
    tracing::trace!(
        "prepare_dos_limits unavailable on this platform (needed fds: {needed_fds}, threads: {needed_threads})"
    );
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "rlimit not supported on this platform",
    ))
}

/// Convenience wrapper used by every DoS module: print a one-line status
/// line, raise the limits, clamp `requested_workers` to whatever the host
/// actually allows, and return the clamped value plus the snapshot. If the
/// host's hard cap simply can't accommodate the request, the returned worker
/// count will be smaller than `requested_workers` — log it and continue
/// rather than aborting the run.
///
/// `module` is just a label used in the log line ("syn_ack_flood" etc).
/// `fds_per_worker` lets reflection floods (1 socket per worker) and
/// connection floods (1 FD per in-flight connection per worker) ask for
/// the right amount of headroom.
pub(crate) fn ensure_dos_capacity(
    module: &str,
    requested_workers: usize,
    fds_per_worker: usize,
) -> (usize, Option<DosLimits>) {
    let needed_fds = u64::try_from(requested_workers)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(fds_per_worker.max(1)).unwrap_or(1));
    let needed_threads = u64::try_from(requested_workers).unwrap_or(u64::MAX);

    // Snapshot the starting state so operators can see what the host gave us
    // before any raise. This is the same data the kernel will use to gate
    // socket() / clone() failures, so logging it eliminates the "why did my
    // flood stall at exactly N workers?" guessing game.
    if let Some(initial) = read_dos_limits() {
        crate::mprintln!(
            "[*] {}: starting ulimits — RLIMIT_NOFILE soft={} hard={} | RLIMIT_NPROC soft={} hard={} | needed: {} fds, {} threads",
            module,
            initial.nofile_soft,
            initial.nofile_hard,
            initial.nproc_soft,
            initial.nproc_hard,
            needed_fds,
            needed_threads,
        );
    }

    let limits = match prepare_dos_limits(needed_fds, needed_threads) {
        Ok(l) => l,
        Err(e) => {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] {}: could not query/raise system limits ({}); proceeding with current ulimit.",
                    module, e
                )
            );
            return (requested_workers, None);
        }
    };

    let fds_per_worker_u64 = u64::try_from(fds_per_worker.max(1)).unwrap_or(1);
    let max_workers_by_fd = if is_rlim_infinite(limits.nofile_soft) {
        usize::MAX
    } else {
        usize::try_from(limits.usable_fds / fds_per_worker_u64).unwrap_or(usize::MAX)
    };
    // The kernel enforces `nproc_soft`, not `nproc_hard`: treat NPROC as
    // unlimited only when `nproc_soft` itself is RLIM_INFINITY.
    let max_workers_by_proc = if is_rlim_infinite(limits.nproc_soft) {
        usize::MAX
    } else {
        usize::try_from(limits.nproc_soft.saturating_sub(64)).unwrap_or(usize::MAX)
    };
    let cap = max_workers_by_fd.min(max_workers_by_proc).max(1);
    let clamped = requested_workers.min(cap);

    if limits.raised {
        crate::mprintln!(
            "[*] {}: raised RLIMIT_NOFILE to {} (hard {}) / RLIMIT_NPROC to {} (hard {})",
            module,
            limits.nofile_soft,
            limits.nofile_hard,
            limits.nproc_soft,
            limits.nproc_hard,
        );
    }
    if clamped < requested_workers {
        crate::mprintln!(
            "[!] {}: clamped workers {} -> {} to fit usable_fds={} (fds_per_worker={}) / nproc_soft={}",
            module,
            requested_workers,
            clamped,
            limits.usable_fds,
            fds_per_worker,
            limits.nproc_soft,
        );
    }
    (clamped, Some(limits))
}

/// Build a `sockaddr_in` for an IPv4 destination, ready to hand to libc.
///
/// The returned struct is a POSIX POD value with `sin_family = AF_INET` and
/// `sin_addr` populated from the supplied `Ipv4Addr`. `sin_port` and
/// `sin_zero` are left zero — appropriate for raw `sendto`/`sendmmsg` calls
/// where the L4 port lives inside the user-built packet, not the sockaddr.
#[cfg(unix)]
#[inline]
pub(crate) fn make_dst_sockaddr(ip: Ipv4Addr) -> libc::sockaddr_in {
    // SAFETY: `sockaddr_in` is a POSIX POD struct with no Rust-side
    // invariants. The all-zero value is the canonical "uninitialized" state;
    // we then populate `sin_family` and `sin_addr` before any libc call
    // observes it.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    };
    addr
}

/// Build a `sockaddr_in6` for an IPv6 destination.
///
/// `scope_id` is required for link-local addresses (`fe80::/10`); pass `0`
/// for global unicast. `sin6_flowinfo` is left zero. As with the IPv4
/// variant, `sin6_port` is left zero — for raw sockets the L4 port lives
/// in the user-built packet, not the sockaddr.
#[cfg(unix)]
#[inline]
pub(crate) fn make_dst_sockaddr_v6(ip: Ipv6Addr, scope_id: u32) -> libc::sockaddr_in6 {
    // SAFETY: `sockaddr_in6` is a POSIX POD struct; same reasoning as the
    // IPv4 variant — we zero-initialise then populate the fields the kernel
    // actually reads.
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_addr = libc::in6_addr {
        s6_addr: ip.octets(),
    };
    addr.sin6_scope_id = scope_id;
    addr
}

/// Family-agnostic destination wrapper. Carries the family + the right
/// IPv4 raw-send destination. Alias so flood modules can name the type
/// through the native layer instead of reaching for `libc::sockaddr_in`
/// directly (the batch API still passes these to `sendmmsg` under the hood).
#[cfg(unix)]
pub(crate) type RawDstV4 = libc::sockaddr_in;
/// IPv6 counterpart of [`RawDstV4`].
#[cfg(unix)]
pub(crate) type RawDstV6 = libc::sockaddr_in6;

/// `EPERM`/`EACCES`: the process lacks privilege for the operation (raw
/// sockets, tuning sysctl-adjacent ioctls) — fatal for a flood worker, not
/// retryable. Centralised here so modules compare errnos through the native
/// layer instead of spelling `libc::EPERM` at every call site.
#[cfg(unix)]
#[inline]
pub(crate) const fn errno_is_permission_denied(errno: i32) -> bool {
    errno == libc::EPERM || errno == libc::EACCES
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn errno_is_permission_denied(errno: i32) -> bool {
    tracing::trace!("errno_is_permission_denied({errno}) unsupported on non-unix");
    false
}

/// `ENOBUFS`/`ENOMEM`: kernel/local resource exhaustion — transient
/// back-pressure; flood workers back off briefly and retry. (Sites that
/// previously special-cased `ENOBUFS` alone now also treat `ENOMEM` the
/// same way; both mean "try again in a moment".)
#[cfg(unix)]
#[inline]
pub(crate) const fn errno_is_resource_exhausted(errno: i32) -> bool {
    errno == libc::ENOBUFS || errno == libc::ENOMEM
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn errno_is_resource_exhausted(errno: i32) -> bool {
    tracing::trace!("errno_is_resource_exhausted({errno}) unsupported on non-unix");
    false
}

/// `EINPROGRESS`: connect(2) on a non-blocking socket — the connection is
/// still in flight, not a failure. Centralised here so call sites compare
/// errnos through the native layer instead of spelling `libc::EINPROGRESS`.
#[cfg(unix)]
#[inline]
pub(crate) const fn errno_is_in_progress(errno: i32) -> bool {
    errno == libc::EINPROGRESS
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn errno_is_in_progress(errno: i32) -> bool {
    tracing::trace!("errno_is_in_progress({errno}) unsupported on non-unix");
    false
}

/// `IPPROTO_RAW` as a `socket2::Protocol`, for `Socket::new` call sites in
/// modules (keeps the `libc::` spelling in the native layer).
#[cfg(unix)]
#[inline]
pub(crate) fn raw_protocol() -> socket2::Protocol {
    socket2::Protocol::from(libc::IPPROTO_RAW)
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn raw_protocol() -> socket2::Protocol {
    socket2::Protocol::from(255)
}

/// `IPPROTO_ICMP` counterpart of [`raw_protocol`].
#[cfg(unix)]
#[inline]
pub(crate) fn icmp_protocol() -> socket2::Protocol {
    socket2::Protocol::from(libc::IPPROTO_ICMP)
}

#[cfg(not(unix))]
#[inline]
pub(crate) fn icmp_protocol() -> socket2::Protocol {
    socket2::Protocol::ICMPV4
}

/// sockaddr variant + the `socklen_t` value the kernel expects for a given
/// `sendto` call. Use with [`make_dst_sockaddr_any`] / [`send_one_raw_any`]
/// when the module needs to support both IPv4 and IPv6 targets.
#[cfg(unix)]
pub(crate) enum DstAddr {
    V4(libc::sockaddr_in),
    V6(libc::sockaddr_in6),
}

#[cfg(unix)]
impl DstAddr {
    /// Pointer + length the kernel needs for `sendto`. The lifetime ties
    /// the pointer to `&self`, so it's only valid for the duration of the
    /// borrow — which is exactly what `sendto` needs.
    #[inline]
    pub(crate) fn as_ptr_len(&self) -> (*const libc::sockaddr, libc::socklen_t) {
        match self {
            DstAddr::V4(a) => (
                a as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ),
            DstAddr::V6(a) => (
                a as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ),
        }
    }
}

/// Family-agnostic builder. For IPv6 link-local targets where `scope_id`
/// matters, build the `sockaddr_in6` directly with [`make_dst_sockaddr_v6`]
/// and wrap with [`DstAddr::V6`] — this convenience uses `scope_id = 0`.
#[cfg(unix)]
#[inline]
pub(crate) fn make_dst_sockaddr_any(ip: IpAddr) -> DstAddr {
    match ip {
        IpAddr::V4(v4) => DstAddr::V4(make_dst_sockaddr(v4)),
        IpAddr::V6(v6) => DstAddr::V6(make_dst_sockaddr_v6(v6, 0)),
    }
}

/// Send a single raw datagram via `sendto(2)` to an IPv4 destination.
///
/// Returns the number of bytes the kernel accepted on success, or the
/// underlying I/O error on failure. The caller is responsible for owning
/// `fd` and for matching `dst.sin_family` to whatever socket family `fd`
/// was opened with (this helper assumes AF_INET).
#[cfg(unix)]
#[inline]
pub(crate) fn send_one_raw(fd: i32, buf: &[u8], dst: &libc::sockaddr_in) -> std::io::Result<usize> {
    // SAFETY: caller owns `fd` (a valid open socket); `buf` is a Rust slice
    // so the `(ptr, len)` pair points to `buf.len()` initialised bytes;
    // `dst` is a valid `&sockaddr_in` whose layout is ABI-compatible with
    // `sockaddr` for `sin_family == AF_INET` (POSIX guarantees the prefix
    // layout).
    let ret = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr().cast::<libc::c_void>(),
            buf.len(),
            0,
            dst as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(usize::try_from(ret).unwrap_or(0))
    }
}

/// IPv6 counterpart of [`send_one_raw`]. Caller is responsible for the
/// `fd` being an AF_INET6 raw socket.
#[cfg(unix)]
#[inline]
pub(crate) fn send_one_raw_v6(
    fd: i32,
    buf: &[u8],
    dst: &libc::sockaddr_in6,
) -> std::io::Result<usize> {
    // SAFETY: identical contract to `send_one_raw` but for the IPv6 sockaddr.
    let ret = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr().cast::<libc::c_void>(),
            buf.len(),
            0,
            dst as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(usize::try_from(ret).unwrap_or(0))
    }
}

/// Family-agnostic `sendto`. The right `socklen_t` is computed from the
/// `DstAddr` variant — caller doesn't have to remember IPv4 vs IPv6 sizes.
#[cfg(unix)]
#[inline]
pub(crate) fn send_one_raw_any(fd: i32, buf: &[u8], dst: &DstAddr) -> std::io::Result<usize> {
    // Runtime guard (previously a `debug_assert_eq!`): the `socklen_t` from
    // `as_ptr_len` must match the size of the dispatched variant, in every
    // build profile — a mismatch here would hand the kernel a bogus length.
    let expected_len = match dst {
        DstAddr::V4(_) => std::mem::size_of::<libc::sockaddr_in>(),
        DstAddr::V6(_) => std::mem::size_of::<libc::sockaddr_in6>(),
    };
    let (_, len) = dst.as_ptr_len();
    if usize::try_from(len).ok() != Some(expected_len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "DstAddr length does not match its variant",
        ));
    }
    match dst {
        DstAddr::V4(addr) => send_one_raw(fd, buf, addr),
        DstAddr::V6(addr) => send_one_raw_v6(fd, buf, addr),
    }
}

/// Open an AF_INET6 raw socket with `IPV6_HDRINCL` enabled — the userspace
/// path builds the full IPv6 header (`crate::native::ip_packet::write_ipv6_*`).
///
/// `socket2 0.6` exposes no IPv6 header-included setter, so the option is set
/// via raw `libc::setsockopt`. `send_buf_size` is applied with
/// `set_send_buffer_size` (failures logged but non-fatal — some kernels reject
/// the request on unprivileged sockets, which is fine for tests).
///
/// SAFETY: the socket owns a valid fd for the `setsockopt` call; `one` is a
/// real `c_int` and we pass its real size; `setsockopt` copies the value.
#[cfg(target_os = "linux")]
pub(crate) fn create_raw_socket_v6(send_buf_size: usize) -> anyhow::Result<socket2::Socket> {
    use std::os::fd::AsRawFd;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::RAW,
        Some(socket2::Protocol::from(libc::IPPROTO_RAW)),
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "Failed to create AF_INET6 raw socket (requires root): {}",
            e
        )
    })?;
    let one: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_HDRINCL,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(anyhow::anyhow!(
            "Failed to set IPV6_HDRINCL: {}",
            std::io::Error::last_os_error()
        ));
    }
    if let Err(e) = socket.set_send_buffer_size(send_buf_size) {
        crate::meprintln!("[!] Failed to set v6 send buffer size: {}", e);
    }
    apply_raw_send_timeout(&socket);
    Ok(socket)
}

/// Non-Linux stub: `IPV6_HDRINCL` setsockopt semantics this path depends on
/// are Linux-specific; dos modules already handle the Err arm by skipping
/// the v6 reflector, so an honest error is the correct non-linux behavior.
#[cfg(not(target_os = "linux"))]
pub(crate) fn create_raw_socket_v6(send_buf_size: usize) -> anyhow::Result<socket2::Socket> {
    anyhow::bail!(
        "raw IPv6 sockets with IPV6_HDRINCL require Linux (requested send buffer {send_buf_size} bytes)"
    )
}

/// Send a batch of raw IPv4 packets in one `sendmmsg(2)` syscall — one
/// destination per message: `bufs[i][..pkt_len]` is sent to `dsts[i]`. The
/// message count is `min(bufs.len(), dsts.len())`. Returns
/// `(messages_sent, optional_errno)`; on partial success `sendmmsg` reports the
/// number actually accepted (which may be < the batch).
///
/// This is the batched counterpart of [`send_one_raw`]: amortising the syscall
/// over a batch lifts raw-flood throughput substantially. Per-message `dsts`
/// support reflectors/amplifiers that round-robin a different destination per
/// packet (DNS, NTP, memcached, SSDP, SYN-ACK); for a single fixed destination
/// pass a slice of the same `sockaddr_in` repeated.
#[cfg(target_os = "linux")]
pub(crate) fn send_batch_raw(
    fd: i32,
    bufs: &mut [Vec<u8>],
    pkt_len: usize,
    dsts: &[libc::sockaddr_in],
) -> (usize, Option<i32>) {
    // Convenience wrapper over `send_batch_raw_with`: allocates fresh iovec /
    // mmsghdr scratch buffers per call. Callers that send many batches back to
    // back (raw-flood modules) should hold on to the two Vecs and call
    // `send_batch_raw_with` instead, so the only allocation is amortised away.
    let mut iovecs: Vec<libc::iovec> = Vec::new();
    let mut msgs: Vec<libc::mmsghdr> = Vec::new();
    send_batch_raw_with(fd, bufs, pkt_len, dsts, &mut iovecs, &mut msgs)
}

/// Non-Linux Unix stub: `sendmmsg(2)` is a Linux syscall; callers (dos flood
/// modules) already treat (0, Some(errno)) as "batch failed, fall back".
#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn send_batch_raw(
    fd: i32,
    bufs: &mut [Vec<u8>],
    pkt_len: usize,
    dsts: &[libc::sockaddr_in],
) -> (usize, Option<i32>) {
    tracing::debug!(
        "send_batch_raw unsupported on this platform (fd={fd}, batch={}, pkt_len={pkt_len}, dsts={})",
        bufs.len(),
        dsts.len()
    );
    (0, Some(libc::ENOSYS))
}

/// [`send_batch_raw`] with caller-owned scratch buffers.
///
/// `iovecs` and `msgs` are cleared and re-filled on every call, so a flood loop
/// can allocate them once outside the loop instead of paying two heap
/// allocations per batch. Both are only borrowed for the duration of the
/// `sendmmsg(2)` call; callers must not alias them across concurrent batches.
#[cfg(target_os = "linux")]
pub(crate) fn send_batch_raw_with(
    fd: i32,
    bufs: &mut [Vec<u8>],
    pkt_len: usize,
    dsts: &[libc::sockaddr_in],
    iovecs: &mut Vec<libc::iovec>,
    msgs: &mut Vec<libc::mmsghdr>,
) -> (usize, Option<i32>) {
    let count = bufs.len().min(dsts.len());
    if count == 0 || pkt_len == 0 {
        return (0, None);
    }
    // Every buffer must actually hold `pkt_len` bytes: building an iovec whose
    // `iov_len` exceeds the backing allocation would make `sendmmsg` read past
    // the end of the `Vec<u8>` — an out-of-bounds read, not a clean EINVAL.
    let batch_bufs: &mut [Vec<u8>] = match bufs.get_mut(..count) {
        Some(s) => s,
        None => return (0, Some(libc::EINVAL)),
    };
    if batch_bufs.iter().any(|b| b.len() < pkt_len) {
        return (0, Some(libc::EINVAL));
    }

    iovecs.clear();
    iovecs.reserve(count);
    for b in batch_bufs.iter_mut() {
        iovecs.push(libc::iovec {
            iov_base: b.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: pkt_len,
        });
    }

    let dst_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;

    msgs.clear();
    msgs.reserve(count);
    // Zip the two parallel arrays instead of indexing both by position:
    // `dsts` and `iovecs` now have exactly `count` paired elements.
    for (dst, iov) in dsts.iter().take(count).zip(iovecs.iter_mut()) {
        // SAFETY: `mmsghdr` is a POSIX POD struct (libc Linux extension);
        // zero is its canonical empty state. Every field sendmmsg observes
        // is written explicitly below.
        let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
        msg.msg_hdr.msg_name = dst as *const libc::sockaddr_in as *mut libc::c_void;
        msg.msg_hdr.msg_namelen = dst_len;
        msg.msg_hdr.msg_iov = iov as *mut libc::iovec;
        msg.msg_hdr.msg_iovlen = 1;
        msgs.push(msg);
    }

    // On Linux `c_uint == u32`, so the cast cannot truncate a realistic batch;
    // saturate anyway for exotic targets.
    let vlen: libc::c_uint = libc::c_uint::try_from(count).unwrap_or(libc::c_uint::MAX);
    // SAFETY: `fd` is a caller-owned valid raw socket; `msgs` is a valid mut
    // pointer to `vlen` `mmsghdr`s; each `msg_iov` points to one valid `iovec`
    // whose `iov_base` refers to `pkt_len` initialised bytes inside the
    // corresponding `Vec<u8>` in `bufs`, and each `msg_name` to a live
    // `sockaddr_in` in `dsts`. None of these pointers escape this function.
    let ret = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), vlen, 0) };
    // Clear scratch vectors immediately so raw pointers into `bufs`/`dsts`
    // do not remain dangling in caller-owned storage after this call returns
    // (allocated capacity is preserved for subsequent batches).
    msgs.clear();
    iovecs.clear();
    if ret < 0 {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        (0, Some(errno))
    } else {
        (usize::try_from(ret).unwrap_or(0), None)
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn send_batch_raw_with(
    fd: i32,
    bufs: &mut [Vec<u8>],
    pkt_len: usize,
    dsts: &[libc::sockaddr_in],
    _iovecs: &mut Vec<libc::iovec>,
    _msgs: &mut Vec<()>,
) -> (usize, Option<i32>) {
    send_batch_raw(fd, bufs, pkt_len, dsts)
}
