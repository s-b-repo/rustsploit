# Networking layer: IPv6 probes, UDP sockets that actually detect closed ports, and a zone transfer that can no longer report a false success

The core networking layer, HTTP/WS/PQ transport, rate limiter, io_uring bridge and network scanners were audited end to end. Every finding was verified against the code in the tree before being fixed — a large part of the audited surface (SSRF comma-list truncation, URL/IPv6 parsing in `resolve_and_check`, IPv6 unspecified/multicast checks, the DNS/connect fast paths, the HTTP client cache cap, WebSocket session teardown, io_uring `F_DUPFD_CLOEXEC`, the GCRA rate limiter, listener registration, `send_batch_raw` bounds) was found already correct and is left untouched. The defects below were live.

## UDP probes were blind to closed ports and broken on IPv6

Five scanners bound their probe sockets with `udp_bind(None)`, which always binds the **IPv4 wildcard** — so an IPv6 target failed `send_to` with `EAFNOSUPPORT` on every probe. Worse, all of them sent with `send_to` and then waited on `recv_from` over an **unconnected** socket. On Linux, asynchronous ICMP Port Unreachable is delivered only to a *connected* UDP socket (or with `IP_RECVERR`), so the closed-port branch could not fire: every closed port burned the full `timeout` and came back **FILTERED**. `recv_from` on an unconnected socket also accepts a datagram from *any* source, so an unrelated host answering that ephemeral port produced a false positive.

`port_scanner::scan_udp`, `source_port_scanner::probe_udp`, `reflect_scanner::probe_single`, `nbns_scanner::query_nbns`, `snmp_scanner::test_community` and `ssdp_msearch::send_ssdp_request` now bind in the target's address family and **connect** the socket, so a closed port returns immediately with `CLOSED` and stray replies are filtered. `scan_udp` also returns on a send failure instead of still sleeping out the whole timeout.

Fixed in `port_scanner.rs`, `source_port_scanner.rs`, `reflect_scanner.rs`, `nbns_scanner.rs`, `snmp_scanner.rs`, `ssdp_msearch.rs`.

## An IPv6 literal silently connected to the wrong host

`format!("{}:{}", host, port)` on a bare IPv6 literal yields `2001:db8::1:443`, which `SocketAddr` **does** parse — with the port swallowed into the address and the real port defaulting to 0. The result is a silent mis-connect to the wrong host, not a clean error, which is why it survived so long.

New `utils::network::resolve_host_port` / `resolve_host_port_one` bracket IPv4, IPv6 and hostname forms through the existing `format_host_port` and resolve under the same bounded timeout as the connect helpers. `ssdp_msearch` was calling `normalize_target` and **discarding its result**, so its remote address could never parse for an IPv6 target; the result is now used, and the HOST header / findings / event host:port all come from it. `nbns` and `snmp` resolve once and take their display string from the same helper, which also fixes their `addr.split(':')` host extraction (an IPv6 address was split at the first colon). `proxy_scanner` already held an `IpAddr` and round-tripped it through `format!` + a redundant DNS lookup; it now calls `tcp_connect_addr(SocketAddr::new(ip, port))`. `port_scanner::resolve_target` bracketed nothing, so `[2001:db8::1]` could not resolve at all. `tls_fingerprint`'s JARM connect uses the helper.

Fixed in `utils/network.rs`, `ssdp_msearch.rs`, `nbns_scanner.rs`, `snmp_scanner.rs`, `proxy_scanner.rs`, `port_scanner.rs`, `tls_fingerprint.rs`.

## port_scanner: the configured source port was lost, and cancellation did not reach spawned probes

- A failed source-port `bind()` was only logged, then control fell through to `connect()` — so the probe left from a **random ephemeral port** with no change in reported status, silently discarding the operator's `setg source_port`. The bind now sets `SO_REUSEADDR`/`SO_REUSEPORT` (letting concurrent probes share one source port) and a failure is fatal for that probe.
- Spawned probes checked `crate::context::is_cancelled()`, a **tokio task-local** that `tokio::spawn` does not inherit — so it was always `false` inside a spawned task. A per-job `kill` in API/WS mode broke only the outer loop, and every in-flight probe still ran to its full timeout before the module could return. The job's `CancellationToken` is now captured into the task (same fix in `source_port_scanner`).
- `consecutive_filtered` is one counter shared by all in-flight probes, so at concurrency 1000 a blanket timeout resolves 50 ports "simultaneously" and tripped the bailout after 50 ports — even though nothing was *consecutive*. The threshold now scales with concurrency.

## DNS zone transfer could report success on any DNS response

`dns_zone_transfer` sent AXFR over **UDP** to hardcoded public recursive resolvers (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`) and treated **any response larger than 200 bytes** as a successful zone transfer — a `Vulnerable` finding produced by an NS answer, a REFUSED, or a truncation. AXFR (RFC 5936) is TCP-only and only an authoritative server for the zone will answer it, so this path could never legitimately succeed; it could only produce false positives.

Rewritten: discover the zone's authoritative nameservers (SOA → NS, with zone walking and `domain@nameserver` to override), open a **TCP** connection, send a conformant query, and read length-prefixed messages until the SOA repeats. RCODE is mapped to a name and reported; the record count and a readable sample of what leaked go into the finding. The old packet builder wrote `ARCOUNT = 1` with no Additional RR (guaranteeing `FORMERR`) and indexed a fixed 512-byte buffer with no bounds checks, so a long domain panicked. The builder is now label-by-label into a right-sized `Vec`, rejects labels over 63 octets, and includes a bounds-safe compressed-name decoder.

## Traceroute decoys left with invalid checksums, and burned a thread per poll

With no spoofed source configured, the decoy UDP/TCP probes computed their L4 pseudo-header checksum over `0.0.0.0`. Linux fills in the real IPv4 source address when `iph.saddr == 0`, but it does **not** recompute a userspace checksum — so every decoy probe left the host with an invalid UDP/TCP checksum and was dropped by anything that validates it. The effective source is now the address the kernel would actually use, obtained from a UDP `connect()` (a routing-table lookup that sends nothing). The probe also created and closed a fresh sender + receiver raw-socket pair **per probe** (up to 90 pairs per run) and parked a `spawn_blocking` thread on a 200 ms read timeout for every 10 ms poll iteration; it now uses one pair for the whole run, registered with the tokio reactor via `AsyncFd`.

Fixed in `stalkroute_full_traceroute.rs`.

## Sessions and the SOCKS proxy manager

`SocksProxy` had `register`/`remove` but nothing ever called them, so a session's socket was only released if `list()` happened to run and found it already taken. `handle_session_stream` now mirrors its socket into the manager (via a new `SocksProxy::register_dup` that dups the fd with `F_DUPFD_CLOEXEC`, the same primitive `uring_connect` uses, so a forked child such as masscan can never inherit a live session socket) and removes it on every exit path. `touch_session`'s return value is now surfaced instead of dropped.

Fixed in `socks.rs`, `sessions.rs`.

## Other fixes in the audited surface

- **`send_batch_raw`** keeps its buffer-length validation and gains a `send_batch_raw_with` variant that reuses caller-owned iovec/msgs scratch buffers, so a raw-flood loop pays no per-batch allocation.
- **JARM ALPN** — `parse_server_hello` captured the ALPN extension with an unclamped slice, so a server declaring a length longer than the bytes it sent lost the negotiated protocol from the JARM fingerprint. This was also a failing test on the tree before this pass; it now passes and the clamping behaviour is pinned by a new test.
- `utils/network.rs` — the two literal `ip:port` fast paths no longer use a bare `if let Ok(...)`, so a parse failure is logged and falls through to DNS resolution instead of looking like "resolved".

## Verification

`cargo check` clean (0 errors, 0 warnings in the touched files). Unit suite **237 passed / 0 failed** (a pre-existing JARM failure fixed as part of this pass); 12 new tests cover `format_host_port`'s IPv6 bracketing and `SocketAddr` round-trip, the AXFR query builder's `ARCOUNT`/QNAME/QTYPE layout, its long-domain and oversized-label handling, the compressed-name decoder, and the SOCKS fd-mirror's independence. `audit-bad-patterns.sh` A/B/C per-file gate clean on every touched file. Modules drain their sockets, per-host fan-out and cancellation behaviour are unchanged.