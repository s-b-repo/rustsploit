# Native libraries and core (non-module) hardening pass

## Behaviour changes (operator-visible)

- **API dispatcher rejects non-object JSON bodies** with `400 PARSE_ERROR`
  ("Request body must be a JSON object") instead of silently discarding
  them and proceeding with query params only. Empty bodies are unaffected.
- **`global_options::try_get`** now yields instead of sleeping 1 ms per
  retry — it is called from async workers, where sleeping parked a runtime
  thread even for microsecond lock holds.
- **Poisoned config lock recovers** instead of silently returning default
  config (which dropped `api_mode` and per-request prompts process-wide).
- **CredSSP/NTLM parsing**: BER indefinite-length (0x80) is now rejected
  instead of being read as length 0, and `errorCode` INTEGERs wider than
  i64 are rejected instead of overflowing the shift loop.

## Native libraries (`src/native/`)

- **`FastRng` seed derivation** can no longer produce the all-zero
  XorShift128+ fixed point (every draw 0 — which also span `gen_ipv4_public`
  forever on 0.0.0.0); a pre-epoch clock no longer collapses the seed to
  thread-id-only (pid is mixed in).
- **`url_encoding`** regains its zero-copy fast path (the escaped buffer
  was allocated up front and discarded on the borrowed path).
- **`async_tls`** builds the dangerous-verify `ClientConfig` once
  process-wide instead of per connection, and the no-verify callbacks log
  at trace level what was accepted.
- **`prepare_dos_limits`**' duplicated NOFILE/NPROC raise blocks unified
  into one `raise_one_limit`; `send_batch_raw_with` zips its parallel
  arrays instead of positional indexing.
- **hex**: `decode` destructure via `first_chunk`, `InvalidChar(char)`
  error replaced by `InvalidByte(u8)` (byte-accurate), `encode` no longer
  uses `unsafe { String::from_utf8_unchecked }`.
- **RDP/NTLM + payload/obfuscator engines**: peer-controlled lengths are
  bounds-checked with checked slices throughout (X.224 CC, NTLM Type-2
  target-info, TPKT/CredSSP framing, BER INTEGER), truncating `as` casts
  replaced by `try_from`/`From` conversions.

## Core plumbing

- Scheduler foreground permits and the WS foreground-run permit are held
  under real names with explicit `drop` (the `_permit` idiom hid the
  release point); WS spool/results handlers share one
  `current_tenant_id_or_empty()` helper instead of five hand-rolled
  task-local chains.
- `pq_middleware`: one logged `header_str` helper and one deduped
  rightmost-XFF parser replace six silent `.to_str().ok()` drops
  (non-UTF8/unparsable PQ headers now log at debug before rejection).
- `context.rs` task-local fallbacks bound and trace their errors;
  `spool` open failures log at debug on the tighten path; the no-`desktop`
  notify stub uses its parameters (trace) instead of discarding them.

Verified: `cargo test --bin rustsploit` green, per-file A/B/C audit gate
clean on every touched file, `rustfmt --check` clean on touched files.
Bluetooth protocol parsers (att/avdtp/btsnoop/findmy/…) were sampled and
left unchanged — their fixed-offset reads are already length-guarded.
