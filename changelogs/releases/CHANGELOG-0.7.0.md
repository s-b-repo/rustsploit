# v0.7.0 (2026-12-10) — Bluetooth attack hardening, plus the core networking / transport / scanner pass

**493 self-registering native modules** (unchanged — this release fixes and extends the existing
attack surface rather than adding modules). `cargo build --bin rustsploit`: clean (0 errors). Unit
suite **237 passed, 0 failed** (12 new); the Bluetooth subset is 148 passed. `scripts/audit-bad-patterns.sh
--file-baseline .github/bad-patterns.files.baseline --strict-sections A,B,C`: no per-file
regressions from this pass, with 10 entries lowered to zero and one new file registered clean.
`scripts/check-docs.sh`: clean. `docs/Module-Catalog.md` regenerated and stable.

Two operator-facing narratives:

- [`changelogs/fragments/bluetooth-attack-hardening.md`](../fragments/bluetooth-attack-hardening.md)
  — the Bluetooth pass (Part I of this file).
- [`changelogs/fragments/network-scanner-and-transport-hardening.md`](../fragments/network-scanner-and-transport-hardening.md)
  — the core networking, HTTP/WS/PQ transport, rate-limiter, io_uring and scanner pass (Part II, § 10–17).

This file is the per-subsystem detail for both.

Part I — three themes:

1. **The attack primitives were sending bytes no stack accepts.** AVDTP, ATT
   Read Multiple Variable, Fast Pair AES-CTR and the Fast Pair Key-Based
   Pairing request were all wrong in the field. Each was corrected against
   BlueZ's own implementation, Wireshark's dissector, the Bluetooth SIG
   assigned-numbers tables or the Google Fast Pair specification, and each is
   now pinned by a unit test over the exact bytes.
2. **Three modules reported results the evidence did not support.** An ATT
   Write Response was treated as Fast Pair acceptance, a silent link was
   treated as curve validation, and a random passkey was treated as a planted
   foothold. All three now report what they actually know.
3. **Live Fast Pair peers were invisible.** A second Google service UUID
   (`0xFCF1`), version-1 service data and 1-byte salts were all dropped by the
   classifier, and the nearby peers rotate their BLE address every few minutes,
   which broke MAC targeting altogether.

Everything in Part I was verified against an authoritative source before it was
changed, and run against the BLE peers actually in range.

---

## 1. AVDTP — the signalling codec is now the specified one

`src/bluetooth/avdtp.rs`

The header was mis-framed in every field. BlueZ's `struct avdtp_single_header`
and Wireshark's `packet-btavdtp.c` agree on the layout, and the repo disagreed
with both:

- **Header octet 0** is `transaction label (7-4) | packet type (3-2) | message
  type (1-0)`. The builder emitted
  `(label << 4) | (packet << 2) | (signal_id >> 4) & 3` — two bits of the
  **signal identifier** in the message-type slot. A peer read every frame as
  the wrong message type, so no AVDTP exchange could ever succeed.
- **Header octet 1** is `RFA (7-6) | signal identifier (5-0)`. The builder
  emitted `(signal_id & 0x0F) << 4`, losing the identifier's low bits and
  shifting the rest.
- **`pkt::ACCEPT`/`REJECT` were the packet-type codes**, not message types: the
  constants were `1` and `2` where the specification (and BlueZ's
  `AVDTP_MSG_TYPE_*`) is `2` and `3`. Every response this module read back was
  therefore classified as a command. The message type is now its own field on
  `AvdtpSignal`, and the fragmentation state is `fragment::*`.
- **Service categories were shifted.** AVDTP §8.7 puts Media Codec at `0x07`;
  the table had it at `0x02` with Content Protection / Header Compression /
  Multiplexing at `0x03`/`0x04`/`0x05` — those are Reporting / Recovery /
  Reporting / Header Compression in the real assignment. A SetConfiguration
  built with the old table offered a *Reporting* capability where the peer
  expected a codec, so the configuration was refused.
- **GetCapabilities sent 2 bytes where the `seid_req` parameter is 1 byte**,
  so the peer read the SEID from the wrong byte and answered `BAD_ACP_SEID`.
- **SetConfiguration / Open / Start set the ACP-SEID reserved bits** (`| 0x02`).
  RFA bits must be zero per AVDTP §8.1; strict peers reject the octet. All three
  now use the reserved-bit-free `seid_byte()` helper.
- **The SEP-info parser read the wrong fields.** InUse is bit 1 of the first
  octet (not bit 0) and the media type is the **high nibble** of the second
  (not bits 7-6), so every endpoint came back "not in use" and "audio". The
  endpoint also carries no codec type — those bits are reserved — so
  `AvdtpEndpoint.codec_type` is replaced by `tsep` (Source/Sink role).
- **The media transport is now opened between Open and Start.** BlueZ's
  `avdtp_open_resp` connects the transport right after the Open response and
  before it handles the Start command; opening it after Start meant the
  acceptor was never waiting for the channel.

`src/modules/exploits/bluetooth/avdtp_hijack.rs` re-orders the transport
channel accordingly and reports the endpoint role instead of a nonexistent
codec.

Seven unit tests pin the corrected bytes, including the reference sequence from
Wireshark's own AVDTP capture generator.

---

## 2. ATT — the Read Multiple Variable Request is now the protocol's shape

`src/bluetooth/att.rs`, `src/modules/exploits/bluetooth/gatt_att_prober.rs`

Opcode `0x20` is `opcode(1) | attribute_handle(2) | attribute_handle(2) | …`.
There is **no length or count octet** — BlueZ's `read_multiple_cb` computes
`length / 2` handles and pulls them little-endian, and AOSP's
`gatt_process_read_multi_req` does the same.

The builder inserted a byte between the opcode and the handles and called it a
"declared length". Consequences for the two handles the probe actually supplies:

```text
built:    20 02 01 00 02 00      -> peer reads handles 0x0102 and 0x0200
correct:  20 01 00 02 00         -> peer reads handles 0x0001 and 0x0002
```

The `0xFF` used for the destructive variant was merely the low byte of the
handle `0x01FF`, so it could not express 255 handles either. The CVE-2023-40129
integer underflow lives in the *response* size computed from the handle count,
so the malformed variant is now a **full-MTU handle list**
(`build_read_multiple_variable_overflow_request`, 517 octets = 258 handles)
rather than a corrupt length field. The finding payload records the handle
count and probe length instead of the phantom declared length.

---

## 3. Fast Pair — the request, the response, the crypto and the UUIDs

`src/bluetooth/fastpair/{protocol,crypto,db}.rs`,
`src/modules/exploits/bluetooth/wpair/mod.rs`,
`src/modules/exploits/bluetooth/invalid_curve.rs`

All four defects were confirmed against the Google Fast Pair specification and
its published test vectors.

### 3.1 AES-CTR counter block

`encryptedBlock[i] = clearBlock[i] ^ AES(key, concat((uint8) i, 0x00000000000000, nonce))`
— the block index in octet 0, **seven zero octets**, then the 8-byte nonce in
the low half. The builder had the nonce at octets 1..9 and zeros at 9..16. The
HMAC stays valid over the transmitted ciphertext, so a personalized-name write
looked correct and the Provider decrypted it to garbage. Pinned to Google's
published vector:

```text
key  = 0123456789ABCDEF0123456789ABCDEF
nonce = 0001020304050607
plain = "Someone's Google Headphone"
ct   = EE4A2483738052E44E9B2A145E5DDFAA44B9E5536AF438E1E5C6   (was BAAC2782...)
```

### 3.2 Additional Data characteristic UUID

`FE2C1237-8366-4814-8EB0-01DE32100BEA` is **Additional Data**. The repo had it as
a "Firmware Revision" characteristic and pointed the constant at the
unassigned `0xFE2C1238`. `find_characteristic` matches UUIDs exactly, so every
name write failed with "characteristic not found". Firmware Revision lives in
Device Information Service `0x180A` as `0x2A26`, not in Fast Pair.

The matcher now enumerates the specification's full service-characteristic
table — Model ID `0x1233`, KBP `0x1234`, Passkey `0x1235`, Account Key
`0x1236`, Additional Data `0x1237`, Message Stream PSM `0x1239`, Additional
Passkey `0x123A`, FP Device Action `0x123B` — and deliberately skips the
unassigned `0x1238`.

### 3.3 Key-Based Pairing request flags and address

Raw Request Table 1.1 numbers the flags from the **MSB**. The repo used
LSB-numbered constants and a `0x11` "verify" value:

| Flag | Spec value | Old value | Old value actually requests |
|---|---|---|---|
| Initiate bonding (Seeker address present) | `0x40` | `0x01` | deprecated Action-Request bit |
| Notify existing name | `0x20` | `0x20` (as "subsequent pairing") | notify existing name |
| Retroactively write account key | `0x10` | `0x10` (as "extended response") | retroactive account key |
| BLE Device capability | `0x08` | — | — |

There is no "request extended response" flag; the extended (type `0x02`)
response's layout is only defined for BLE Device. Octets 8–13 carry the
**Seeker's own BR/EDR address** whenever the bonding or retroactive-account-key
bit is set, and those bytes were never written — the Provider read the first
six salt bytes as the Seeker address. The builder now takes an optional
address and shortens the salt accordingly, sourced from the operator
(`setg kbp_seeker_addr <MAC>`) or the local BlueZ adapter (new
`classic::adapter_object_path()` / `adapter_property_string()`, which map the
selected adapter index onto the sorted `Adapter1` paths rather than reading
adapter 0).

### 3.4 Response parser

Two layouts exist and the parser only knew one:

```text
type 0x01 (Key-based Pairing Response):       type | provider BR/EDR addr[6] | salt[9]
type 0x02 (Extended Response):                type | flags | count | addr[6*count] | salt
```

It accepted only type `0x02`, treated the flags and count octets as the first
two address bytes, then read the remaining address and salt as a **name**. Both
decoders are now implemented, the address count is validated against the
specification's 1-or-2, and no name is derived from either response — the name
comes from the Additional Data notification requested with flag `0x20`.

### 3.5 Point validation — the probe is now conclusive

CVE-2018-5383-class testing of a Fast Pair provider needs the request encrypted
under a key the Provider can derive. The old probe corrupted a *valid* point and
encrypted under `A5A5…`, so a Provider that accepted the bad point derived a
different `K` and failed to decrypt — indistinguishable from a Provider that
rejected it outright. Silence was therefore meaningless, a response was
impossible, and the probe printed a false `PASS`.

New `src/bluetooth/fastpair/invalid_curve.rs` enumerates the reference attack's
candidates:

- the point `b70bf043… / 4a2e0ded…` is **not** on secp256r1 — it implies
  `b' = b + 4`, i.e. it lies on the quadratic twist, which is what gives it
  order 5 in the group a non-validating implementation computes;
- in a group of order 5 the Provider's `d · Q` is one of `P, 2P, 3P, 4P` for any
  secret `d`, and `3P = -2P` / `4P = -P` share an x-coordinate with their
  negatives, so there are exactly **two** distinct candidate secrets;
- the candidates are `SHA-256(hex(x))[0..16]`, where `hex(x)` is the minimal
  lowercase hex string `BN.toString("hex")` produces — leading zero *nibbles*
  dropped, not just whole zero bytes;
- the multiples are computed with a local short-Weierstrass group law over
  `p256::FieldElement` (which the new `expose-field` dependency feature
  unlocks), because a public key that decodes would refuse a point that is
  deliberately off the curve.

`invalid_curve` and `wpair curve` each send one request per candidate. A response
to any candidate is proof of acceptance; no response at all is now evidence of
rejection.

### 3.6 What counts as vulnerability

An ATT Write Response (`0x13`) proves only that the GATT write reached the
characteristic. A conformant provider can acknowledge the write and then ignore
a payload it cannot decrypt, so `wpair` flagged any device with a writable KBP
characteristic as CVE-2025-36911 (and a timed-out request that never got a
notification was equally "VULNERABLE"). Now only a Fast Pair **response
notification that decrypts with the session key** is a vulnerability; an
accepted write is reported as a `Note` candidate, and a bare probe with no
Anti-Spoofing key is described as such rather than as detection.

`followups()` no longer claims a planted account key after a random passkey: it
awaits the Provider's type-`0x03` passkey response, and
`setg fp_passkey <000000-999999>` supplies the real value from the target's
BR/EDR pairing.

`cmd_rename()` runs its handshake **on the link it writes over**. Fast Pair's
session key `K` is link-local — the Provider discards it when the LE link drops
(GATT procedure step 4) and again after an Account Key attempt (step 16), so
reusing the key captured by an earlier `exploit` on a fresh connection was
guaranteed to be rejected. The Provider's Anti-Spoofing key is now retained in
the module state (`provider_key`) so the fresh handshake is possible.

### 3.6 Point-validation probes

`invalid_curve` printed `PASS: off-curve point rejected` on silence. The
request is encrypted under a key unrelated to whatever secret the Provider
derived from the bad point, so a non-response means either "rejected" or
"accepted and undecryptable". Both `invalid_curve` and `wpair curve` now report
inconclusive with the reason recorded, and note that a conclusive result needs
the candidate-secret enumeration the KU Leuven reference implementation
performs (an unimplemented next step).

---

## 4. Discovery — Fast Pair peers that were invisible

`src/bluetooth/discovery.rs`, `src/bluetooth/mod.rs`,
`src/modules/scanners/bluetooth/ble_scan.rs`,
`src/modules/exploits/bluetooth/wpair/mod.rs`

### 4.1 A second Google Fast Pair service UUID

`0xFCF1` is a Bluetooth SIG **member UUID assigned to Google LLC**
(`assigned_numbers/uuids/member_uuids.yaml`), exactly as `0xFE2C` is. Devices
that advertise service data under it expose Google's Fast Pair GATT
characteristics in the GATT service of the same UUID — verified live against
`11:96:95:01:90:F6` / `3E:93:F5:73:45:F4`, one metre away, while `wpair scan`
reported "No Fast Pair devices visible".

Detection covers both service UUIDs. Only the canonical `0xFE2C` payload is
parsed for a model ID: the `0xFCF1` payload is neither the bare 3-byte model ID
nor the account-key-filter TLV, so nothing is inferred from it. A new
`BtDevice.fastpair_service` flag carries "this is a Fast Pair provider" without
inventing a model ID, and it is persisted with a serde default so older
inventories still load.

### 4.2 Version-1 service data and 1-byte salts

The parser demanded the literal version octet `0x00` and a 2-byte salt. Both
live devices below were dropped:

- **JBL PartyBox Club 120** (`71:D8:2F:7D:18:85`), advertising
  `10 60 08 42 42 54 43 fe 21 fd a3` — version 1, a 6-byte account-key filter
  and a 2-byte salt.
- An unnamed steady-state peer advertising `00 40 90 02 70 01 11 69` — a 4-byte
  account-key filter and a **1-byte** salt.

Both are now recognised as steady state (the prime WhisperPair target), version
octets `> 1` are still rejected, and a payload carrying a Model ID is pairing
mode rather than steady state.

### 4.3 `le-pairing-mode-observed` no longer fires on steady state

Steady state means the device is advertising in order **not** to be paired
with. The tag fired on `fastpair_pairing_mode || fastpair_steady_state`, so every
Fast Pair headset and speaker in range was tagged as a pairing-mode observation
and routed to `smp_invalid_curve`. It now requires an actual model ID.

### 4.4 `fastpair` classification requires any Fast Pair evidence

A provider caught in pairing mode with no service data yet (model ID only known
from the Model ID characteristic after a GATT connect) was not tagged at all,
because the tag depended on the model ID, the account-key filter or the service
UUID. Pairing mode is itself Fast Pair evidence and is now included.

---

## 5. Fingerprints — re-acquiring peers that rotate their address

New `src/bluetooth/fingerprint.rs`; `src/bluetooth/gatt_client.rs`

Several devices in range re-generate their random address every few minutes.
The same peripheral was observed, within one session, as
`55:03:FD:33:D2:56`, `5D:96:A0:A0:BD:11`, `71:F2:C7:AB:43:87` and
`47:2C:0B:60:FD:7A` — every time carrying the identical manufacturer payload
`356eb1885d0c`. A scan filtered on the operator's target MAC therefore finds
nothing, and every GATT module fails with *"device not found among discovered
peripherals"* while the peer is advertising one metre away.

`DeviceFingerprint` derives an identity from what survives an address change —
advertised service UUIDs, manufacturer data, service data — and matches
conservatively: the service sets must overlap (an empty set on either side is
not a discriminator) and at least one payload must be identical. A fingerprint
with no payload at all never matches, so re-acquisition cannot pick an arbitrary
device. `match_strength()` prefers service-data matches over company-ID-only
matches, then the strongest RSSI.

`gatt_client::connect()` now runs, after its scan-on-demand, a fingerprint
re-acquisition against the engagement inventory for the target MAC, and reports
the new address:

```text
[!] 11:96:95:01:90:F6 rotated its address — re-acquired as 3C:0B:5B:35:A3:29
    by advertisement fingerprint (strength 2/2; 1 service UUID(s), 1 service blob(s)).
```

`setg ble_fingerprint_reacquire off` disables it. The connect/retry path was
also refactored so the attach step is shared (`attach()`), rather than
duplicated between the direct and the re-acquired path.

---

## 6. Reconnect probe — the Fast Pair skip list actually matches

`src/modules/exploits/bluetooth/ble_reconn_spoof.rs`

The skip list was a **string-prefix** match
(`uuid_s.starts_with("fe2c1234")`). The Fast Pair characteristics exist in two
layouts — Google's vendor namespace `fe2c123X-8366-4814-8eb0-01de32100bea` and
the Bluetooth base form `0000fe2c-123X-1000-8000-00805f9b34fb` — and only the
first starts with `fe2c123X`. A peer using the canonical form therefore had its
Key-Based Pairing and Account Key characteristics written with `0x00 0x01 0x02`,
which is exactly the state corruption the module says it avoids. The matching
is now on the UUID value (`is_fast_pair_characteristic`), and the skip list
covers every characteristic the specification assigns rather than four.

---

## 7. Inventory, merge and classification plumbing

- `BtDevice.fastpair_service` is carried through `classify_advert`,
  `discovery::merge` (OR-ed, like the other Fast Pair flags), the inventory
  `From` conversions, `upsert`, and the `ble_scan` output and finding JSON.
- `apply_fast_pair_service_data()` is factored out of `classify_advert` so the
  two-service-UUID logic is directly unit-testable.
- `classic.rs` gained `adapter_object_path()` (selected-adapter-index-aware)
  and `adapter_property_string()`; the `From<BluezDevice>` conversion carries the
  new field.

---

## 8. Tests

- **Bluetooth unit suite: 148 passed, 0 failed.** New tests in this release:
  - `att` — the request is opcode-then-handles with no length octet, and the
    overflow builder fills a full 517-octet frame with well-formed handles.
  - `fastpair::crypto` — Google's published AES-CTR and HMAC-SHA256 vectors.
  - `fastpair::protocol` — vendor-namespace and Bluetooth-base characteristic
    matching, the Additional Data UUID, and the fact that the unassigned
    `0x1238` is *not* a Fast Pair characteristic.
  - `fastpair::db` — version-1 steady state, 1-byte salt, a model ID meaning
    pairing mode, unknown versions rejected, and that a truncated TLV walk is
    never a false positive.
  - `discovery` — model-ID parse, the alternate service UUID recognised with no
    invented model ID, and a non-Fast-Pair device left untagged.
  - `avdtp` — the corrected header/parameter bytes, SEID reserved bits, both
    SEP octets, and the `0x07` Media Codec category.
  - `fingerprint` — identical payloads match, different payloads do not,
    disjoint service sets do not, empty fingerprints never match, and a
    rotating payload matches any blob ever seen.
  - `mod` — steady state is *not* pairing mode; pairing mode is.
  - `inventory` — legacy entries still parse and the new field round-trips.
- Every touched file is clean in audit sections A, B and C, and the per-file
  baseline was lowered for 10 files (each now zero) plus the new
  `fingerprint.rs` registered clean. Baselines only ever go down.
- The pre-existing failure
  `utils::tls_fingerprint::tests::parse_server_hello_captures_the_alpn` was
  failing on `main` from the in-flight TLS/JARM rewrite. The core-networking
  pass (§ 5) traced it to a real parser defect and fixed it, so the whole
  unit suite is now green.

---

## 9. Docs

- `docs/Bluetooth-Framework.md` — architecture rows for the new `fingerprint.rs`
  and the corrected `att.rs` / `fastpair/protocol.rs` / `fastpair/db.rs`; the
  classification-tag table distinguishes *pairing mode* from *steady state* and
  names both Google service UUIDs; `invalid_curve`'s caveat is recorded on the
  module row.
- `docs/Module-Catalog.md` regenerated from the live registry (493 modules).
- `scripts/check-docs.sh`: clean — all links resolve, no banned tokens, every
  wiki file reachable.

---

## Part II — core networking, transport and scanner pass

The operator-facing narrative lives in
[`changelogs/fragments/network-scanner-and-transport-hardening.md`](../fragments/network-scanner-and-transport-hardening.md).
This part is the per-subsystem detail.

The audited surface was verified before being changed. These defects were live;
each fix is confined to the module that owned it. Modules, registration and
per-host fan-out are unchanged, and no scanner feature or option was removed.

## 10. UDP probes: address family and connected sockets

Five scanners bound with `udp_bind(None)` — always the IPv4 wildcard — so an
IPv6 target failed `send_to`/`connect` with `EAFNOSUPPORT` on every probe. All
of them then sent with `send_to` and waited on `recv_from` over an
**unconnected** socket. On Linux an asynchronous ICMP Port Unreachable error is
delivered only to a *connected* UDP socket (or with `IP_RECVERR`), so the
closed-port branch could not fire: every closed port burned the full
`timeout` and was reported FILTERED. `recv_from` on an unconnected socket also
accepts a datagram from *any* source, so an unrelated host answering that
ephemeral port produced a false positive.

- `port_scanner::scan_udp` — `udp_bind(Some(*ip))`, `connect` + `send` +
  `recv`, and an immediate return on send failure (it previously slept out
  `timeout_secs` in `recv_from` after a failed send).
- `source_port_scanner::probe_udp` — same connect change; a failed connect is
  reported as `ProbeResult::Error` rather than proceeding.
- `reflect_scanner::probe_single` — `udp_bind(Some(ip))` and a connected
  socket.
- `nbns_scanner::query_nbns` — takes a `SocketAddr` instead of a `&str`, so
  the host extraction no longer splits an IPv6 address at the first colon.
- `snmp_scanner::test_community` — `remote: SocketAddr` threaded through
  `probe_batch`; the event host/port now comes from the resolved address
  instead of splitting a bracketed IPv6 display string.
- `ssdp_msearch::send_ssdp_request` — `udp_bind(Some(remote_addr.ip()))`.

## 11. IPv6 address construction

`format!("{}:{}", host, port)` on a bare IPv6 literal yields
`2001:db8::1:443`, which `SocketAddr` **does** parse — with the port swallowed
into the address and the real port defaulting to 0. The failure is a silent
mis-connect to the wrong host, not a clean error.

New in `utils/network.rs`:

- `resolve_host_port(host, port)` — brackets IPv4 / IPv6 / hostname forms via
  the existing `format_host_port` and resolves under the same bounded timeout
  as the connect helpers, returning up to `MAX_RESOLVED_ADDRS` candidates.
- `resolve_host_port_one(host, port)` — first candidate, for the UDP scanners
  that probe one remote endpoint per socket.

`format_host_port` existed but had no callers; it is now covered by tests
pinning that IPv4, hostnames, bare IPv6 and already-bracketed IPv6 all produce
a `SocketAddr`-parseable string whose port survives the round trip.

Call sites converted: `ssdp_msearch` (which computed `normalize_target` and
**discarded the result** — the reason an IPv6 target could never parse; the
HOST header, finding target and the results-file `Target:` line now come from
the normalized form), `nbns_scanner`, `snmp_scanner`, `proxy_scanner` (four
`format!` + `tcp_connect` round-trips of an `IpAddr` it already held →
`tcp_connect_addr(SocketAddr::new(ip, port))`), `port_scanner::resolve_target`
(`[2001:db8::1]` was unparseable because brackets were stripped before
`lookup_host`), and `tls_fingerprint::run_probe_inner`.

`utils/network.rs`'s two literal-`ip:port` fast paths
(`tcp_connect_with_source`, `tcp_connect_str`) no longer use a bare
`if let Ok(...)`: a parse failure is traced and falls through to the resolver
instead of being indistinguishable from success.

## 12. `port_scanner` — source port, cancellation, firewall bailout

- **A failed source-port bind was only logged**, then control fell through to
  `connect()`, so the probe left from a random ephemeral port with no change
  in reported status — silently discarding the operator's configured source
  port. The bind now sets `SO_REUSEADDR` and, on Linux, `SO_REUSEPORT`
  (letting concurrent probes share one source port), and a bind failure is
  fatal for that probe (`ERROR`), matching the socket-creation failure path.
- **Spawned tasks checked `crate::context::is_cancelled()`**, a tokio
  task-local that `tokio::spawn` does not inherit, so it was always `false`
  inside a spawned probe. A per-job `kill` in API/WS mode broke only the outer
  `for` loop; every in-flight probe still ran to its full timeout before the
  module could return. Both the TCP and UDP loops now capture
  `ctx.cancel.clone()` into the task. Same fix in `source_port_scanner.rs:131`.
- **`consecutive_filtered` is a single counter shared by all in-flight
  probes.** At concurrency 1000 a blanket filter resolves 50 timeouts
  "simultaneously" and tripped the `50` bailout after 50 ports, even though
  not one *sequential* pair was filtered. The threshold is now
  `FILTERED_BAILOUT_BASE * concurrency`, so the heuristic measures "the whole
  outstanding wave timed out", which is its actual intent.

## 13. `dns_zone_transfer` — a conformant AXFR

The old implementation sent AXFR over **UDP** to hardcoded public recursive
resolvers (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`) and treated **any response over 200
bytes** as a successful zone transfer, emitting a `FindingKind::Vulnerable`. An
NS answer, a REFUSED truncation or the resolver's own cap would all qualify.
RFC 5936 defines AXFR as TCP-only to a server authoritative for the zone, so
this path could never legitimately succeed — it could only produce false
positives.

Rewritten: SOA-then-NS discovery for the zone (with zone walking up the label
tree and a `domain@nameserver` syntax to override), public resolvers retained
only as a fallback, a **TCP** connection via
`tcp_connect_addr`, a length-prefixed message stream terminating when the SOA
appears a second time, RCODE mapped to a name and reported, and the record
count plus a readable sample of what leaked in the finding. The target syntax
`example.com` and `example.com@ns.example.net` are both accepted.

`build_axfr_query` was rewritten: the old one wrote `ARCOUNT = 1`
(`buf[11] = 0x01`) with no Additional RR — every strict nameserver answers
FORMERR — and indexed a fixed `vec![0u8; 512]` with no bounds checks, so a
cumulative QNAME past ~500 bytes panicked (a >63-octet label instead wrote a
wrong length octet, which is an RFC 1035 violation rather than a crash). The
new builder is label-by-label into a right-sized `Vec`, rejects labels over 63
octets with a clear error, and asserts its own length math. `read_dns_name` /
`skip_dns_name` are new bounds-safe compressed-name helpers.

## 14. `stalkroute_full_traceroute` — checksums and socket churn

- With `SPOOF_SRC_IP_CONFIG = None` and no override, the decoy UDP/TCP probes
  computed their L4 pseudo-header checksum with source `0.0.0.0`, matching the
  IP header. Linux fills the real IPv4 source address when `iph.saddr == 0`
  but does **not** recompute a userspace L4 checksum, so every decoy probe left
  with an invalid UDP/TCP checksum and was dropped by anything validating it.
  The effective source is now the address the kernel would actually use, from
  `local_source_for()` — a `connect()` on a UDP socket, which performs only a
  routing-table lookup and sends no packets.
- The probe created and closed a fresh sender + receiver raw-socket pair **per
  probe** (up to `MAX_TTL * PROBE_COUNT` = 90 pairs per run) and parked a
  `spawn_blocking` thread on a 200 ms read timeout for every 10 ms poll
  iteration. It now holds one pair for the run (`ProbeSockets`) with the
  receiver registered with the tokio reactor via `AsyncFd`, waking on fd
  readiness instead of burning a blocking worker per poll.

## 15. Sessions and the SOCKS proxy manager

`SocksProxy` exposed `register` and `remove` but nothing ever called them, so
a session's socket was only released if `list()` happened to run and found it
already taken — the exact leak the audit predicted. `handle_session_stream`
now:

- mirrors its socket into the manager via `SocksProxy::register_dup`, which
  dups the fd with `fcntl(F_DUPFD_CLOEXEC)` (the same primitive
  `uring_connect` uses, so a forked child such as masscan/ping can never
  inherit a live session socket), wraps it, and sets it non-blocking for the
  reactor. A failure to mirror is surfaced and the session continues.
- removes the entry on every loop-exit path, so no session id or fd leaks.
- surfaces `touch_session`'s return value instead of dropping it, so a
  session vanishing from the store mid-read is visible.

## 16. Raw-socket batch sends and JARM

- `send_batch_raw` retains its per-buffer length validation (an iovec whose
  `iov_len` exceeds the backing `Vec<u8>` would be an out-of-bounds read in
  `sendmmsg`, not a clean EINVAL) and gains `send_batch_raw_with`, which
  reuses caller-owned `iovecs`/`msgs` scratch buffers so a raw-flood loop pays
  no per-batch allocation. `send_batch_raw` is now a thin wrapper that
  allocates once per call site.
- JARM `parse_server_hello` captured the ALPN extension with an unclamped
  slice. A server declaring a length longer than the bytes it actually sent
  made `.get()` return `None`, silently dropping the negotiated protocol from
  the JARM fingerprint — a real-server false negative, which was also the
  `parse_server_hello_captures_the_alpn` failure on the tree before this pass.
  The slice is now clamped to the block's real length and the behaviour is
  pinned by a new test.

## 17. Verified correct, left untouched

Audited, found already correct, and deliberately not rewritten: the SSRF
comma-list truncation (`extract_ssrf_candidate` plus a `MAX_SSRF_TARGETS`
rejection that errors rather than silently truncating), `resolve_and_check`'s
URL/IPv6/userinfo parsing, `is_blocked_ip`'s IPv6 unspecified and multicast
checks, `tcp_connect_with_source`'s fallback across resolved addresses with a
shared deadline, the bounded/lazily-evicted `DNS_CACHE` with its literal-`ip:port`
fast path, `build_http_client`'s capped client cache, `quick_honeypot_check`'s
`IpAddr`-based parallel ports with an early exit, `ws.rs`'s watch-based close
signal, aborts of all four spawned tasks on exit, per-frame `last_activity`
refresh and RAII `TOTAL_WS_CONNECTIONS` decrement, `uring_connect`'s
`F_DUPFD_CLOEXEC` and per-consumer `set_nonblocking`, `rate_limit.rs`'s
GCRA timestamp math (no background tasks, tenant-scoped `reload`), 
`sessions.rs`'s listener registration and transient-accept tolerance, and
`send_batch_raw`'s bounds check.

---

# Part III — the credential modules (34 modules + the shared engine)

Narrative: [`changelogs/fragments/creds-module-bug-fixes.md`](../fragments/creds-module-bug-fixes.md).
The same standard as Parts I and II: every defect below was verified in the
tree before it was changed, and no module or feature was removed.

## The cracker that could never succeed

`creds/bluetooth/le_legacy_crack` recomputes the LE legacy-pairing confirm
value for every candidate TK. `crypto_extra::smp_c1` had implemented that
confirm as AES-CMAC over `r || pres || preq || iat || ia || rat || ra`. The
spec construction (Vol 3 Part H §2.9.2.4, as implemented verbatim by BlueZ
`src/shared/crypto.c: bt_crypto_c1` and by crackle) is
`c1 = e(TK, e(TK, r ⊕ p1) ⊕ p2)` with `p1 = pres || preq || rat || iat` and
`p2 = 0³² || ia || ra` — two AES block encryptions, not CMAC. No real device
computes the old value, so no candidate could ever confirm. Three further
defects compounded it: the responder's confirm was compared against the
*initiator's* random (a confirm is always computed from the random of the
same side); the candidate TK was built little-endian in the low four octets
where the spec wants the big-endian 128-bit passkey; and
`extract_smp_addresses` re-parsed the whole capture inside the candidate
loop, turning a 10⁶-candidate run into 10⁶ full capture parses. The address
quadruple was also swapped for master-side captures (in LE the Central
initiates *and* becomes master, so `ia` is the local address) and left in
on-air byte order where `p2` wants display order; the local address is now
recovered from a `Read_BD_ADDR` command-complete when the capture carries
one. `aes_e`, the new spec test (two-`e()` longhand re-derivation plus an
address-sensitivity check) and btsnoop tests pin the layout.

## Verdicts that lied about a live target

- **telnet** — a failed `help` write returned `Ok((true, …))`: success on an
  I/O error. Every transport failure (connect, EOF, read error, username /
  password write error, deadline) was laundered into `Ok(false)`, which
  `telnet_bruteforce` reported as `AuthFailed` — the engine's "do not retry,
  definitively rejected" verdict. A host that merely failed to connect was
  typed as having rejected the password, the retry / back-off and lockout
  paths were dead for telnet, and the operator got no diagnostics. IPv6
  targets were skipped entirely (`::1:23` parses as neither a `SocketAddr`
  nor a DNS name).
- **SMTP** — a rejected or unavailable EHLO (`502`, a STARTTLS-first server,
  a `4xx` throttle) returned `Ok(false)` for every credential, and any `4xx`
  during AUTH fell through into a second `AUTH LOGIN` on an already-failed
  session, producing the inevitable `503 Bad sequence`.
- **HTTP CONNECT proxy** — the request literal ended at
  `Proxy-Authorization: Basic …` with no terminating `\r\n\r\n`, so the proxy
  never saw end-of-headers and every attempt died on the read timeout.
- **Redis** — `-NOAUTH` (the server *rejecting* the command because no
  password was accepted) returned `Ok(true)` for the empty-password pair.
- **RTSP** — any 200 was reported as a valid credential; an anonymous
  baseline DESCRIBE now gates the verdict, the pattern already used by the
  couchdb / elasticsearch / http_basic modules.
- **L2TP** — two defects: `creds_helper`'s TCP precheck can never succeed for
  a UDP-only service, so the module returned before attempting anything
  (new `CredsRun::skip_precheck`); and any L2TPv2 control packet — including
  a `StopCCN` whose result code *refuses* the tunnel — counted as a login.
  The Message-Type AVP is now parsed and only `SCCRP` passes.
- **M365** — the ActiveSync "authenticated signature" fell back to sniffing
  the body for `<` / `Envelope` / `ActiveSync`, which a captive portal or
  proxy error page satisfies.
- **FortiOS** — `redir=` (an SAML/2FA challenge, or a rejection path on some
  firmware lines) was reported as a successful login.
- **http_basic / elasticsearch** — a baseline `403` (very common on
  appliances and `auth_basic` setups) was read as "endpoint not protected",
  discarding genuine credentials.
- **ftp_anonymous** — port 21 was hardcoded, a bare IPv6 target collapsed to
  an empty host (credential stored under host `""`), and the stored secret
  was a password the module never sent.
- **acti_camera_default** — the HTTP form URL was built unbracketed for IPv6
  (`http://::1:80/video.htm`, unparseable), and `stop_on_success` was a
  no-op.
- **ssh_user_enum** — hostname targets never resolved, so every sample was
  dropped and the module always failed with "cannot reach target"; an invalid
  `output_file` name discarded the whole run's findings.
- **camxploit** — every RTSP basic-auth probe sent a corrupted header
  (`Authorization: Basic <b64> 1` — a stray `1` after the blob).
- **IMAP** — `A001 BAD` (our command was malformed or the server throttled
  us) was classified as a wrong password; the banner and tagged response
  were read with a single unlooped `read()`, so a reply split across TCP
  segments became a non-retryable protocol error; a constant 500 ms retry
  sleep duplicated the engine's exponential back-off.
- **ssh_spray** — an unclamped operator concurrency reached
  `Semaphore::new`: `0` parks every worker forever, and a value above the
  semaphore ceiling panics the process.

## Attempt-count math

Default credentials were appended to the *user* list and *password* list
separately, so combo mode tried the full cross product — roughly 6× more
attempts than the intended pairs, with the matching lockout risk — in
`ssh_bruteforce`, `http_basic_bruteforce` and `redis_bruteforce` (ACL mode).
They are now explicit pairs tried first. `h3c_redfish_session_spray` now
refuses rather than building an unbounded `users × passwords` list;
`h3c_oem_kvm`'s transient back-off uses the shared `backoff_delay` instead of
an unclamped `1u64 << (attempt - 1)`; `enablebruteforce`'s limit-raising path
no longer asks an unprivileged process to raise its own hard limit first.

## Provenance

Credentials were attributed to module paths that do not exist in the
registry (`ssh_credcheck`, `ssh_sweep`, and the `imap` / `pop3` / `smtp` /
`http_basic` / `proxy` / `redis` `_credcheck` aliases). Every one now uses
its module's registration path, matching the `ftp_credcheck` fix.
