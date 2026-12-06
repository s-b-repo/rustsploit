# Round 3: wire-format, scheduling and framework-correctness fixes

Two waves of auditing across the whole crate — core dispatch, the shared
helpers, the PQ/REST/WS/MCP surface, the per-tenant stores and the
`src/bluetooth/` protocol stack. Everything below was verified against an
authoritative source (the Debian 6.12 kernel headers, the Bluetooth Core
Spec, IrOBEX) or against an in-repo cross-reference, then tested.

## Build no longer requires clang

`.cargo/config.toml` hard-pinned `linker = "clang"`, so **every** build, test
and CI gate failed on a machine without clang — `cargo check` aborted at the
`parking_lot_core` build script with `error: linker 'clang' not found`, even
though the crate has no dependency on it. Cargo's config format has no
conditional, so a hard pin cannot express "clang when present, the default
linker when not". The linker is now left unset (the default `cc`, which ships
with rustc everywhere) and the fast-linker options are documented as a
`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER` override — the capability is
kept, the failure is gone.

## Bluetooth wire formats — the framework's attack primitives now work

- **`sockaddr_l2` was built to the wrong layout.** The PSM was written
  **big-endian** into an `__le16` field, so the kernel byte-swapped it back
  and `is_valid_psm` rejected the result: `connect()` returned `-EINVAL` for
  **every** valid classic PSM. RFCOMM/OBEX, SDP, AVDTP, HID and BNEP could not
  connect at all. `bdaddr_type` was written to offset 14 — past the end of the
  13-byte packed struct the kernel copies — so an LE peer was always addressed
  as BR/EDR. `connect_cid` additionally set *both* PSM and CID, which
  `l2cap_sock_connect` rejects outright with `-EINVAL`, so the ATT and SMP
  fixed-CID channels were unreachable. All three fixed in `hci.rs` and
  `sdp.rs`, verified against `include/net/bluetooth/l2cap.h`.
- **ATT response parsers read the entry-length from the wrong offset.**
  `Read By Group Type Response` is `opcode(1) | length(1) | attribute list`,
  but the code read `pdu[5]` and `&pdu[6..]`. Every real response parsed to an
  empty list, so handle discovery reported "Found 0 primary service(s)" and
  the CVE-2023-40129 probe silently fell back to hardcoded handles
  `0x0001`/`0x0002`. Fixed for both group-type and by-type.
- **HIDP transaction bytes were all in the handshake range.** HIDP encodes
  `type(4) | parameter(4)`, but the constants were standalone values
  (`0x01, 0x02, …`): `GET_PROTOCOL` sent `0x05` (an unknown handshake code the
  peer errors on or ignores) and `SET_REPORT` sent `0x01` — which *is*
  handshake "Not Ready" — so **keystroke injection never injected a
  keystroke**. Rewritten to the spec's nibble encoding.
- **LE Link-Layer opcodes were shifted by one or two slots** (4.1/4.2
  additions), so the SweynTooth probes emitted malformed PDUs:
  `build_ping_req` sent `LL_REJECT_IND`, which makes the peer *drop the link*
  rather than be pinged, and `build_length_req` sent `LL_REJECT_EXT_IND` while
  carrying 8 bytes of DLE parameters in a 2-byte slot. `LL_UNKNOWN_RSP` also
  collided with `LL_PING_RSP`, so a response could not be told from its
  request. Replaced with the Core Spec's opcode table; the test that asserted
  the old value was corrected.
- **RFCOMM `DISC` could never be decoded.** The control byte is masked with
  `& 0xEF` (clearing the P/F bit), so both DISC forms normalise to `0x43`; the
  arm asked for `0x53` and a peer's close hit the error arm instead.
- **OBEX packet and header length fields omitted themselves.** Per IrOBEX §2.1
  the packet length includes the 3-byte opcode+length header, so every request
  declared a length 3 bytes short and *every well-formed response* failed to
  parse (`data.get(3..3+len)` was always `None`) — `ObexClient::exchange`
  errored even when the peer answered. The header IDs were also from the wrong
  table (`NAME` was `Type`, `TARGET` collided with `APPLICATION_PARAMS`,
  `CONNECTION_ID` was `Name`, `Type` was `Time_ISO`), so a PUT announced itself
  as a Type header. SetPath now emits the `Flags|Constants` parameter block.
- **HCI event parsers read fields one byte early.** `Connection_Complete` is
  11 bytes; the guard asked for `>= 13`, so **every** classic connection ran to
  the 10-second deadline and reported "connection establishment timed out".
  `Encryption_Change`/`_v2` read `Status` as the enabled flag and the enabled
  flag as the key size, so the CVE-2022-25836 downgrade verdict reported
  "AES-CCM with a 1-byte key, encryption disabled". `LE_Connection_Complete`
  read the address and handle from the wrong offsets. All corrected.
- **`read_event` skipped ACL packets with a 1-byte length** (the ACL header is
  4 bytes: `handle(2) | length(2)`), desyncing the socket by the remaining
  bytes, and recursed once per skipped packet with no depth bound — a busy ACL
  connection exhausted the worker stack. Now a loop with correct ACL/SCO
  headers.
- **`Inquiry_Result` returned only the first device per event**, so a classic
  scan showed one peer per event instead of the `Num_Responses` the controller
  actually reported. The parse function now yields all of them.
- **btsnoop kept the `[event_code][param_length]` header bytes while the
  readers assumed they were dropped**, so every `LE_Meta_Event` was read from
  the wrong offsets and `extract_smp_addresses` never matched.
- **L2CAP `Configuration_Request` was missing its 2-byte command-length
  field**, shifting SCID/flags two bytes. **`build_adv_data`'s Service Data AD
  length omitted the 2 UUID bytes**, producing a malformed beacon. **AVDTP
  Discover read `In-use` from the reserved bit and `Media Type` from TSEP**, so
  a video endpoint was classified as audio and `start_stream` picked the wrong
  SEID. **BNEP `FilterNetTypeSet` indexed an unguarded buffer** (a peer's
  `[0x03]` panicked on PSM 0x000F). All fixed.

## Scheduler and prompt wiring

- **`OUTPUT_BUFFER` was dropped inside every mass-scan host task.** It is a
  `tokio::task_local`, which is not inherited across `tokio::spawn`, so a
  background job's `get_output()` contained only its framing lines: every
  `[+] ip: finding` line and every `[*] Progress:` line went to the server's
  real stdout, and `results_sink` auto-saved a file for an API run that had
  deliberately disabled auto-save. All four fan-outs now snapshot and
  re-scope it, mirroring `utils/bruteforce`.
- **`ModuleOptions` overwrote per-request `custom_prompts`**, which inverted the
  documented precedence order: a WS/API caller's `{"prompts":{"port":"8080"}}`
  was silently replaced by the tenant's `setg port 22`. Now
  `entry().or_insert_with()`.
- **A capped sequential sweep reported failure** (`success: false`, non-zero
  exit, job marked `Failed`) even when it had dispatched exactly the
  `max_random_hosts` the operator asked for, and wrote a resume marker for a
  finished run. The cap now counts as completion.
- **`fanout_sequential` ignored `setg block_internal off`**, so the two sweep
  modes disagreed about which hosts one documented setting removes. Both now
  share `exclusion_set_for_sweep`.
- **`setg timeout 0` made every run fail instantly** with no diagnostic, and
  each failure was retried once (the "timed out" message classifies as
  transient). Clamped to 1..86_400 s.
- **Declining a full-internet sweep returned `success: true`**, which is
  indistinguishable from a clean scan that found nothing. Both call sites now
  bail, matching the CIDR decline path.
- **The pre-batch prompt-harvest dry run persisted `target=0.0.0.1`** into the
  tenant's `global_options.json` — the only route by which a `target` key can
  enter that store — so every later run of any module reading the `target`
  prompt was answered with the placeholder. The placeholder is now skipped on
  both the answer and the persist path.
- **The streamed bruteforce deadlocked on the "host gave up" path.** The
  reader is a `spawn_blocking` worker parked in `blocking_send` on a bounded
  channel; `break` left the receiver alive, so the send never failed and the
  final `await` hung forever — past the point where the operator had already
  been told the run stopped. The receiver is now dropped first.
- **`sanitize_host` truncated every IPv6 target.** `split(':').next()` turned
  `[2001:db8::1]` into `[2001` and a bare `2001:db8::1` into `2001`, after
  which `dmarc_check` queried a bogus DNS name and reported a silent false
  negative. Bracketed and bare forms are both resolved.

## API, stores and tenancy

- **`GlobalOptions` wrote its JSON file outside the write lock**, so two
  concurrent `set`s could each snapshot, both rename, and the last rename win
  — losing a key that was present in memory. `cred_store`, `loot` and
  `workspace` already held their guard across the save; this store was the
  outlier.
- **The PQ handshake rate limiter's "evict stale entries" pass could never
  evict anything** (it tested `!ts.is_empty()`, which is always true right
  after a push), so growth was bounded only by the unrelated 300-second
  cleanup task — and that task used a 120-second window while the request path
  gated on 60. Both now prune by the same freshness window.
- **An enrolled identity key under two names was bound to the *last* entry**,
  making the other tenant permanently unreachable (its store looked empty
  while the last name saw everything). The handshake now refuses the
  ambiguity. `load_authorized_keys` also read `name` with no validation, so
  distinct names could sanitise onto one tenant id.
- **`encrypt_ws_frame` advanced the send chain before encrypting** and before
  its own epoch guard, so any failure desynced the sender permanently.
- **`add_host` reported success for hosts the workspace silently discarded**:
  the RPC shape check was looser than the store's, so
  `POST /api/hosts {"ip":"fileserver"}` returned `200 {"added":"fileserver"}`
  for a host that was never stored — immediately contradicted by
  `list_hosts`. `add_host` now returns `bool` and both the WS RPC and the MCP
  tool answer `INVALID_INPUT`.
- **A body `module` key silently overrode the module named in the URL path**,
  so `POST /api/modules/scanners/foo/run` with `{"module":"exploits/bar"}`
  ran `exploits/bar` and attributed the run to `foo` in the access log. The
  path value is inserted after the body merge.
- **MCP data handlers bypassed the tenant abstraction**, contradicting the
  `server.rs` doc comment and the design; `list_creds`/`list_loot`/
  `list_hosts`/`set_option`/`delete_host` … all read and wrote the
  process-global singletons. They now route through `tenant::resolve()`, and
  the option tools reject the reserved `__`-prefixed keys the WS RPC already
  blocks.
- **`JobProgress::get_output` applied a cursor to a sliding-window deque**, so
  every eviction past 5000 lines silently dropped one line from a streaming
  job's output — contiguously, with no way for the client to notice. The
  cursor is now converted against the number already evicted, and the WS
  handler reports the true cumulative total.
- **The `MAX_JOBS` cap could be exceeded**: when the table was full of jobs
  that had not yet finished, both recovery attempts were no-ops and the spawn
  fell through and inserted anyway. Now refuses with an explanation.
- **`McpClient` had no `Drop`**, so a call site that returned `Err` after
  `connect()` leaked the spawned MCP server subprocess with its stdio pipes
  still held.

## Tests that were validating the bugs

Five tests had been written to the old, wrong encodings and had to be corrected
against the specs — a test that pins a bug is what let it survive review:

- `att::read_by_group_type_response_is_parsed` placed the per-entry length five
  octets in, as the parser did.
- `obex::{connect_pdu_layout, parse_ok_response, parse_end_of_body_header,
  put_pdu_has_name_and_length}` hand-built PDUs whose length fields already
  omitted themselves — the exact shape the encoder produced and the parser
  accepted, so the off-by-three was invisible.
- `ll::ping_req_is_one_byte` and the HIDP response parsers asserted the shifted
  opcodes, matching on both the send and the receive side.
- `avdtp::discover_response_parses_two_endpoints` encoded video as
  `MediaType` `1<<4`, which is TSEP, so a video endpoint parsed as audio.

Three new tests pin the corrected behaviour:
`sockaddr_l2_layout_is_little_endian` (the kernel `struct sockaddr_l2` byte
layout, extracted from `connect_addr` into a pure builder so it can be tested
without a radio), `transaction_constants_sit_in_their_nibbles` (HIDP), and
`ll_control_opcodes_are_the_spec_values` (the full Core Spec opcode table,
including a duplicate check).
## Round 4 — the three remaining defects

Three items were deliberately left after the previous round because each needed
an authoritative reference or a peer to test against. All three are now fixed,
each against a source that was fetched or derived rather than assumed.

### JARM now matches the reference implementation

The fingerprint was structurally valid (62 chars, 30 + 32) but shared nothing
with jarm.py's. The **10-probe table was wrong on 8 of 10 probes**:

| probe | was | jarm.py |
|---|---|---|
| `tls1_2_forward` | ALPN All, ext REVERSE | ALPN, ext **REVERSE** |
| `tls1_2_reverse` | ALPN All, ext Forward | ALPN, ext **FORWARD** |
| `tls1_2_top_half` | ALPN **Rare** | ALPN |
| `tls1_2_bottom_half` | ALPN Rare | **Rare** |
| `tls1_2_middle_out` | ALPN Rare | **Rare** |
| `tls1_1_middle_out` | `No1_3` ciphers, ALPN **Rare** | **ALL** ciphers, APLN |
| `tls1_3_forward` | ext Forward | ext **REVERSE** |
| `tls1_3_reverse` | ext Reverse | ext **FORWARD** |
| `tls1_3_invalid` | `ALL`/MiddleOut/GREASE/Rare | **NO1.3**/FORWARD/**NO_GREASE**/APLN |
| `tls1_3_middle_out` | ALPN Rare | **APLN** |

Beyond the table, four further divergences, all fixed by porting jarm.py
directly (verified against the reference source, not from memory):

- **`Extension_Order` was applied to the wrong thing.** jarm.py keeps the
  extension *block* in one fixed order and only reorders the *value lists
  inside* ALPN and `supported_versions`. The code reversed the whole block, so
  no server ever saw the intended ClientHello.
- **Two extensions were missing entirely**: `max_fragment_length`
  (`0x0001 0x0001 0x01`), which jarm.py always sends, and the GREASE extension
  (`<grease> 0x0000`) whenever GREASE is on.
- **The ALPN tables were from an unrelated source** (18 and 20 entries of
  stun/webrtc/ftp/imap/coap/xmpp/acme-tls) instead of jarm.py's 9-protocol
  `APLN` and 7-protocol `RARE_APLN` lists. `supported_groups` sent 10 groups
  where jarm.py sends 4, `signature_algorithms` 16 where jarm.py sends 9, and
  the cipher-list `TOP_HALF`/`BOTTOM_HALF` transforms were each other's
  definitions (`BOTTOM_HALF` computed the *front* half, which is neither).
- **The fuzzy hash was wrong in all three of its components.** `cipher_bytes`
  indexed the *sender* cipher list in its own unsorted order instead of
  jarm.py's SORTED 69-entry table — 68 of 69 mappings differed, so e.g. `c02f`
  (the most common TLS 1.2 suite) hashed as `24` instead of `28`.
  `version_byte` used `"0123"` where jarm.py uses `options = "abcdef"`, so
  `0303` produced `"3"` where jarm.py produces `"d"`. And the extension digest
  omitted the negotiated ALPN entirely (so two servers differing only in ALPN
  hashed identically) while appending a `|` after every probe.

Eight new tests pin the corrected behaviour, including the complete 10-probe
table field-for-field, jarm.py's constant extensions, the cipher-mung
transforms as permutations, and a hand-computed reference SHA-256 of the digest
input.

### L2CAP ERTM encodings

- **`SAR` was a 3-bit field at bit 13 and included a non-existent
  `SAR_COMPLETE_L2CAP`.** The real field is 2 bits at 15-14 with
  `UNSEGMENTED 00 / START 01 / END 10 / CONTINUE 11`. The old `SAR_FIRST`
  encoded as bits 13, which the peer read as `SAR` `0b00` — i.e. *unsegmented* —
  so a 62-byte fragment was accepted as a whole SDU and the continuation was
  then treated as a new SDU. Reassembly on the peer was broken.
- **The FCR header bit layout was wrong in every field**: `SAR(3) @13 |
  ReqSeq(6) @13-7 | TxSeq(6) @7-1` instead of `SAR(2) @15-14 | ReqSeq(6) @13-8 |
  TxSeq(6) @7-2 | R @1 | F @0`.
- **`segment_sdu` always sent `reqseq = 0`**, so it never acknowledged the
  peer's TxSeq and a real peer's retransmission window never advanced.
  `segment_sdu_ack(sdu, mtu, reqseq)` is the acknowledged form;
  `segment_sdu` keeps its original signature.
- **`L2CAP Configuration_Request` was missing its 2-byte command-length field**
  (verified against `lmp.rs::build_conn_req`, which gets it right).

### OBEX MTU negotiation

`ObexClient::connect` hardcoded `max_packet_len: 1024` and **discarded the
CONNECT response's negotiated `MaxPacketSize`**, so a peer with a smaller MTU
received PDUs it had to reject and every multi-packet Put failed.
`connect_with_mtu(bdaddr, channel, requested)` now takes the minimum of the two
(floored at the OBEX minimum of 255), and `parse_response` splits the CONNECT
response's `version | flags | MaxPacketSize` parameter block off the header walk
so it is no longer parsed as a header.

## A fourth test layer: `tests/`

The crate is a **binary crate** — no `[lib]` target, no `src/lib.rs` — so a file
under `tests/` compiles as its own crate and cannot reach `crate::` internals.
The unit tests stay where they were (`#[cfg(test)] mod tests`, run via
`cargo test --bin rustsploit`) and the new folder adds the layer they cannot
cover: the binary driven from outside.

```
tests/
  common/mod.rs        shared harness ▸ throwaway HOME per run, arg/env, output
  cli_smoke.rs         CLI entry points: help, version, --list-modules, subcommands
  module_registry.rs   registry contracts: no duplicate paths, known categories,
                       catalog/registry agreement, setg persistence
  target_forms.rs      target handling: the scheduler fixes' observable surface
  execution.rs         termination/liveness: the hang regressions
  protocol_wire.rs     protocol-codec regressions, observable from outside
  shell_repl.rs        the interactive shell, driven non-interactively
```

48 end-to-end tests, all passing. Two of them are worth calling out because they
**caught bugs rather than confirming fixes**:

- `bruteforce_giving_up_terminates_instead_of_hanging` drives the exact
  deadlock path (a wordlist small enough to fill the bounded channel, against a
  closed port) and asserts on elapsed time — it would have caught the
  reader-task deadlock from the outside.
- `module_registry::setg_rejects_reserved_keyspace` found that the **shell's
  `setg` accepted reserved `__`-prefixed keys** that the WS RPC and the MCP
  option tools both reject, so a stray `setg __target …` silently overwrote the
  effective target of later runs. Fixed in `src/shell.rs`, with the same
  message the WS path gives.

`tests/README.md` documents the two layers, why they cannot be merged, and the
one trap worth repeating: **`--import-template` must never be run from a test**,
because it writes a module into `src/modules/<category>/translated/` and edits
that category's `mod.rs`, breaking the build until the tree is reverted (this
bit during development and is now guarded by the README).

## Two bugs the new suite found (and two vacuous tests it exposed)

Building `tests/` surfaced two defects that the in-crate unit tests could not
see, because both live at a boundary the unit tests do not cross.

### The CLI rejected host-list files

`src/main.rs` pre-validated `-t <target>` with `utils::normalize_target`, which
only understands IPs, hostnames and CIDRs — so

```
rustsploit -m scanners/http_title_scanner -t hosts.txt
# ❌ Invalid target 'hosts.txt': Invalid CIDR format: expected 'network/prefix'
```

even though `module::Target::parse` handles `Target::File` (and
`scheduler::fanout_file` implements exactly that), and the shell's
`set target <file>` accepted files all along via `GlobalConfig::set_target`.
Only the CLI form was broken. The pre-validation now defers to
`Target::parse`, which is the single authority for what a target means — so the
two transports cannot drift apart again.

### A run with no operator wrote its report into the working directory

`cfg_prompt_output_file` reduces any path to a bare **filename** (it strips the
directory), so a run where nobody is there to answer the prompt — an API/MCP
run, or a mass-scan batch run, or the prompt-harvest dry run — fell back to its
default name and wrote into the **process's CWD**. An API-triggered scan
littered the API server's working directory instead of the engagement's state
tree. Those three cases now land under the tenant's loot directory, which is
where `results_sink` already writes; an interactive console run is unchanged
and still writes the relative filename the operator typed.

### Two tests that were passing without testing anything

While wiring `in_dir` into the harness I found it had never set the
subprocess's working directory, so the CWD assertion was vacuous — and I proved
it by making the code path under test `panic!` unconditionally and watching the
test still pass. Two further tests (`cli_smoke::host_file_target_is_accepted`,
`execution::multi_target_scan_terminates_and_reports`) asserted only the absence
of one error string, which the "invalid target" failure did not contain.

All three now assert the *positive* observable outcome — that the file target
reaches the fan-out ("File Target Scan / Hosts examined") and that the report
lands in loot while the CWD stays empty. The harness's `in_dir` sets
`current_dir`, so the CWD assertion is real.
