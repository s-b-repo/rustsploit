# Creds module bug fixes

Credential modules were audited end to end; these defects are fixed and no
module or feature was removed.

## LE legacy-pairing TK cracker (`creds/bluetooth/le_legacy_crack`) — never matched a TK

- `crypto_extra::smp_c1` implemented the confirm as AES-CMAC over
  `r||pres||preq||iat||ia||rat||ra`. The spec construction (Core Spec Vol 3
  Part H §2.9.2.4, as implemented by BlueZ `bt_crypto_c1` and crackle) is
  `c1 = e(TK, e(TK, r ⊕ p1) ⊕ p2)` with `p1 = pres||preq||rat||iat` and
  `p2 = 0³²||ia||ra` — two AES block encryptions, not CMAC. No real device
  computes the old value, so the cracker could never confirm a candidate TK.
- The cracker paired the responder's confirm with the initiator's random;
  a confirm is always computed from the random of the *same* side. It now
  tries every (confirm, random) pair in the capture, so captures from either
  viewpoint crack.
- The candidate TK was built from the passkey little-endian in the low four
  octets; it is the big-endian 128-bit integer whose value is the passkey.
- `extract_smp_addresses` re-parsed the whole capture inside the candidate
  loop (10⁶ full capture parses per run) — hoisted out of the loop.
- The SMP address quadruple was left in on-air (LSO-first) order although
  `c1`'s `p2` wants display order; reversed to match the documented contract.
- Unit tests now pin the construction (two-`e()` longhand re-derivation plus
  an address-sensitivity check).

## Protocol probes

- `creds/camxploit/camxploit`: every RTSP basic-auth probe sent a corrupted
  header (`Authorization: Basic <b64> 1` — a stray `1` after the blob), so
  valid credentials were reported as rejected. Fixed to the RFC 7617 form
  and a `CSeq` header is now sent.
- `creds/generic/ftp_anonymous`: port 21 was hardcoded (`setg port` and a
  `host:port` target were ignored) and a bare IPv6 target collapsed to an
  empty host, storing the credential under host `""`. It now resolves
  host/port per target, and stores the password actually put on the wire
  (`anonymous`, not a never-sent `anonymous@`).
- `creds/generic/sample_cred_check`: the credential was always recorded on
  port 80; it now reports the port actually probed, and IPv6 targets produce
  a valid URL.
- `creds/camera/acti/acti_camera_default`: the HTTP form URL was built
  unbracketed for IPv6 (`http://::1:80/video.htm` — unparseable, every
  attempt failed silently), and the `stop_on_success` flag was a no-op (both
  branches returned the same thing).
- `creds/generic/ftp_bruteforce`: credentials were stored with the
  non-existent module path `creds/generic/ftp_credcheck` instead of this
  module's registration path.

## Verdicts that lied about a live target

- `creds/generic/telnet_hose`: a failed `help` write returned **success**;
  every transport failure (connect failure, EOF, read error, username/password
  write error, deadline) was laundered into `Ok(false)` — which
  `telnet_bruteforce` reported as `AuthFailed`. Hosts that merely failed to
  connect were typed as "password rejected", the retry/backoff path and the
  lockout detection were dead, and the operator got no diagnostics. Transport
  failures now surface as errors; only an observed rejection is `AuthFailed`.
  IPv6 targets (`::1`) were also skipped entirely (`::1:23` is not a parseable
  socket address) — hosts are bracketed before resolving.
- `creds/generic/smtp_bruteforce`: a rejected/unavailable EHLO (`502`, a
  STARTTLS-first server, a `4xx` throttle) returned `Ok(false)` =
  auth-failed for every credential, and any `4xx` during AUTH fell through
  into a second `AUTH LOGIN` on an already-failed session. `4xx` and protocol
  surprises now return errors; `5xx`-auth codes stay the definitive
  rejection. The hardcoded `max_retries: 2` now honours
  `setg bruteforce_retries`.
- `creds/generic/proxy_bruteforce`: the HTTP CONNECT request had no
  terminating blank line, so the proxy never saw end-of-headers and every
  attempt died on a read timeout — CONNECT proxy auth could never succeed.
  `502/503/504/408` are now retryable instead of non-retryable errors.
- `creds/generic/redis_bruteforce`: `-NOAUTH` on the empty-password probe was
  treated as a **valid credential** (it is the server rejecting the command
  because no auth succeeded). The genuinely-open case is already covered by
  the `+PONG` pre-flight probe.
- `creds/generic/rtsp_bruteforce`: any RTSP 200 was reported as a valid
  credential. Cameras that answer an anonymous DESCRIBE with 200 therefore
  produced a hit for every pair. A baseline anonymous probe now gates the
  verdict, the same pattern `couchdb`/`elasticsearch`/`http_basic` use.
- `creds/generic/l2tp_bruteforce`: (a) `creds_helper`'s TCP precheck always
  failed for a UDP-only service, so the module returned before attempting
  anything (`CredsRun::skip_precheck` added, set for UDP modules);
  (b) any L2TPv2 control packet — including a `StopCCN` whose result code
  *refuses* the tunnel ("not authorized", "unsupported version") — counted as
  a successful login. The Message-Type AVP is now parsed and only SCCRP passes.
- `creds/generic/m365_activesync_spray`: the ActiveSync "authenticated
  signature" fell back to sniffing the body for `<` / `Envelope` /
  `ActiveSync`, so a captive-portal or proxy 200 containing any of those
  words was reported as a valid credential. The MS-ASProtocol* header check is
  now the only ActiveSync proof; the throttle/inter-round sleeps end early on
  cancellation instead of blocking shutdown for 60s.
- `creds/generic/fortinet_bruteforce`: `redir=` (an SAML/2FA challenge — or a
  rejection path on some firmware lines) was reported as a successful login.
  Only `ret=1` passes.
- `creds/generic/http_basic_bruteforce` /
  `creds/generic/elasticsearch_bruteforce`: a baseline `403` (very common on
  appliances and `auth_basic` setups) was treated as "endpoint not protected",
  silently discarding genuine credentials. `401`/`403`/`407` now all count as
  a challenge.
- `creds/generic/imap_bruteforce`: `A001 BAD` (our command was malformed or
  the server throttled us) was classified as a wrong password; the banner and
  tagged response were read with a single unlooped `read()`, so a reply split
  across TCP segments was typed as a non-retryable protocol error; `n == 0`
  (server closed) shared that path. Replies now read to a full CRLF, EOF is a
  connection error, and `BAD` is no longer an auth verdict. The constant
  500ms retry sleep duplicated the engine's exponential back-off and was
  removed.
- `creds/generic/ssh_spray`: concurrency from `setg`/prompt was passed to
  `Semaphore::new` unclamped — `0` parks every worker forever and a value
  above the semaphore ceiling panics the process.

## Attempt-count math

- `creds/generic/ssh_bruteforce`, `http_basic_bruteforce` and `redis_bruteforce`
  (ACL mode) appended default credentials to the *user* list and *password*
  list separately, so combo mode tried the full cross product — roughly 6×
  more attempts than the intended pairs, with the matching lockout risk (and
  a message claiming the pair count). Defaults are now explicit pairs tried
  first.
- `creds/generic/h3c_redfish_session_spray`: a `users × passwords` wordlist
  pair was materialised with no cap (100k × 100k = 10¹⁰ tuples → OOM before
  the first attempt). Refuses above a cap now.
- `creds/generic/h3c_oem_kvm_bruteforce`: the transient-error backoff used
  `1u64 << (attempt - 1)` with no clamp — raising the retry constant would
  overflow-panic. Now uses the shared `backoff_delay`.
- `creds/generic/enablebruteforce`: the "raise limits" path asked the kernel to
  raise the **hard** limit to the target even when the current hard limit was
  lower (EPERM for unprivileged shells), so the useful raise-soft fallback was
  the only thing that could run — and only when hard > soft.

## Provenance and misc

- Credential records attributed to module paths that do not exist in the
  registry (`ssh_credcheck`, `ssh_sweep`, `imap_credcheck`, `pop3_credcheck`,
  `smtp_credcheck`, `http_basic_credcheck`, `proxy_credcheck`,
  `redis_credcheck`) now use the registered paths, matching the earlier
  `ftp_credcheck` fix.
- `creds/generic/ssh_user_enum`: hostname targets never resolved (every sample
  was dropped, so the module always failed with "cannot reach target") —
  a DNS fallback mirroring `ssh_spray` was added. An invalid `output_file`
  name also discarded the whole run's findings; it now reports and keeps them.
- `creds/generic/snmp_bruteforce`: the caller-side comment described a verdict
  flow the code no longer had (timeouts return retryable errors, not
  `AuthFailed`).
- `creds/generic/telnet_hose`: the "save results to a file?" prompt was a
  no-op — the operator's path was dropped on the floor. It now writes the
  matched credentials (0600), and a failed loot-store write is reported
  instead of silently ignored.
- `btsnoop::extract_smp_addresses`: for a master-side capture the initiator and
  responder addresses were swapped in the `c1` address quadruple (in LE the
  Central initiates *and* becomes master, so `ia` is the local address). Unit
  tests now pin the role assignment, the display-order bytes and the
  `Read_BD_ADDR` local-address recovery.