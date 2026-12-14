# Audit round 1 — core dispatch, PQ/API security, and state fixes

Fixes from the bugs.md audit across the framework core (sections 1–4 & 8 of
the audit). Highlights:

- **Context isolation**: `is_batch_active()` now treats the task-scoped flag
  as authoritative (a background batch no longer flips a foreground run into
  batch mode), each batch entry starts a fresh prompt-cache generation, and
  `context::spawn` re-scopes `RUN_CONTEXT`/`CURRENT_TENANT`/`OUTPUT_BUFFER`
  into tracked tasks. `current_tenant_id()` falls back to `CURRENT_TENANT`.
- **Tenant registry**: rejected tenants share one memoized isolated store on
  a symlink-safe path (instead of a fresh `/tmp` store per resolve), tenant
  disk I/O moved out of the registry write lock, directory-creation failures
  propagate, and non-canonical tenant names are refused at registration
  instead of colliding onto another tenant's store.
- **Global options**: deterministic collision resolution on load; persist
  failures roll back in-memory state and report errors; map lock is no
  longer held across disk writes (fixes the `try_get` busy-spin fallback).
- **Scheduler**: `pre_check`/`cleanup` run once per operator run (not N+1
  under `Target::Multi`), multi sub-targets fan out concurrently under one
  shared semaphore, random-sweep auto-bump only fires at the factory default
  cap, invalid `max_random_hosts` fails closed, prescan-empty no longer
  blind-sweeps the CIDR, task panics count as failures, cleanup gets the
  run's options/token plus a timeout, and `pre_batch_prompt` is gated on a
  TTY. Fixes the recursive-async-fn `Send` cycle by boxing the recursion
  point (`dyn Future + Send`).
- **PQ/API security**: key revocation is owner-only, handshake requires
  proof of private-key possession bound to server identity and ephemeral,
  WS sub-sessions rekey per epoch (nonce-tagged), enrollment charset +
  tenant canonicalization, foreground run caps/timeouts, SSRF validation on
  all prompt destinations and persisted options, secret redaction in
  errors/listings, nested REST module-run routes.
- **Shell/jobs/state**: quote-aware chain splitting, `spawn_blocking`
  readline, Ctrl-C cancellation for foreground runs, history ring buffer,
  jobs `kill()` keeps the concurrency slot until the task exits, retention
  pruning unified via `prune_retention`/`refresh_terminal`, checkpoint
  ownership lock + header verification + bounded streaming reads,
  workspace mutate+save atomicity, spool permission tightening.
- **Utils/network**: IPv6/MAC-safe host parsing and bracketing, bidi/format
  character stripping, `file://` always rejected by URL validation, DNS pin
  canonicalization and capping, panic-safe wordlist/exploit helpers,
  `generate_random_public_ip` returns `Option` (never an excluded address),
  nmap XML import handles self-closing `<address/>`/`<service/>` elements
  and `addrtype` filtering with accurate counts.
- **Bluetooth transport**: HCI CommandComplete status offsets corrected,
  RFCOMM frame reassembly, OBEX final-bit/length handling, BNEP/HIDP header
  fixes, SDP att/markdown bounds, SMT f6/g2/c1 fixes, ERTM validation.

Wave 2 (same audit, remaining sections):

- **Bluetooth codecs/stack**: SDP continuation paging + depth-bounded
  parsing + checked lengths + deadline/ID validation; OBEX final-bit
  matching, quantity-header and over-read fixes, capped GET; BNEP real
  header byte and filter semantics; AVDTP capability length, fragment
  validation, atomic transactions. SMP f6/g2/h6/c1 corrected to spec
  vectors (invented spec-violating `smp_c2` and text-prefix `h6` removed),
  exact-length PDU enforcement. Classic BlueZ JSON via real parser,
  deterministic adapter selection, D-Bus/GATT/discovery timeouts and
  scan ownership. Inventory account keys: 0600 atomic writes,
  tenant-routed paths, device-name scrubbing (whole ANSI sequences).
  Attack chain replans after recon, probes bare MACs, and never overwrites
  an unreadable inventory. BTSnoop: bounds-checked parsing, truncation
  surfacing, PB reassembly, RPA-aware SMP recovery.
- **Native/TLS**: JARM `supported_versions`, per-probe overall deadlines,
  handshake reassembly across TLS records; bounds-checked IP packet
  helpers; RDP FILETIME/length/cookie hardening; LNK layout vs flags;
  mutator seed cap; identity-XOR rejection; BasE91 bound.
- **Exploits (§5/§6)**: EOF-safe interactive loops; honest verdicts
  (fingerprint-only and silence/timeout no longer claim Vulnerable/RCE —
  evidence markers required across ~40 modules); bracket-aware IPv6
  target parsing; capped body reads across ~50 modules; char-boundary-safe
  truncations (no peer-data slice panics); BER length checks; strict-TLS
  honoured (Ruijie fleet, LDAPS fails closed pending a roots-capable
  connector); ssh2 work moved to `spawn_blocking`; capped JSON path
  indices; credentials redacted from console/findings.
- **Frameworks/plugins/scanners/creds (§7)**: generated modules compile
  (`.await`) and wire into `translated/mod.rs`; metadata injection
  escaped; nuclei TCP/HTTP/DNS timeouts, caps, per-type DNS, all protocol
  blocks, retargeted absolute URLs, matcher/extractor correctness;
  manifest category validation; MSF/Empire parsers fixed. Creds: MySQL
  auth-switch follow-through, RTSP anonymous baseline, CRLF rejection,
  MQTT oversize skip, secret redaction; scanners: thread/permit clamps,
  soft-404 calibration, wildcard union filtering, takeover/DNS
  inconclusive-on-error verdicts, smuggling honest-unsupported reporting,
  `ping --` injection guard, post modules registered `local`.

Verified: `cargo check` clean (0 warnings), unit tests 654 passed, all
integration suites pass; bad-pattern gates green (per-file A/B/C: zero
increases vs pre-wave baseline).
