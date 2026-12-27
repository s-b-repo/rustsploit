# Brute-force modules migrated onto the shared creds harness; engine cancellation/config fixes

## Behaviour changes (operator-visible)

- **Eight legacy creds modules** (`ssh`, `ftp`, `http_basic`, `imap`, `pop3`,
  `smtp`, `proxy`, `redis` under `creds/generic/`) now run on the shared
  `creds_helper` harness like the other creds modules, instead of each
  hand-rolling wordlist prompts, combo generation, retries and subnet scans
  (net −2,559 lines across the touched tree). Their bespoke per-module prompts
  (`use_defaults`, `save_results`, `verbose`, `retry_on_error`/`max_retries`,
  `delay_ms`, `output_file`, the mid-run credential-file prompt) are gone;
  the equivalent global options are `setg bruteforce_retries`,
  `setg bruteforce_delay_ms`, `setg bruteforce_jitter_ms`,
  `setg bruteforce_mask`, `setg credential_file[_only]`, `setg cred_extras`
  and `setg cred_stop_mode`, which were already honoured by the other
  creds modules. Module paths, info text and default ports are unchanged.
- **SSH/FTP/IMAP/POP3/SMTP/HTTP/Proxy/Redis prompt order**: wordlist prompts
  now happen before the TCP precheck, so mass-scan prompt harvesting works
  for every creds module (previously the precheck against the placeholder
  host aborted the harvest dry run before any prompt).
- **SMTP** gained a STARTTLS fallback: servers that advertise no AUTH
  mechanism until after TLS are now upgraded and retried instead of
  reported as unusable. **Redis** still shortcuts unauthenticated instances
  (+PONG) before any prompt. **HTTP Basic** now fetches its
  unauthenticated-baseline response once per run instead of per attempt
  (half the requests). **Proxy** probe destinations are overridable via
  `setg proxy_connect_target` / `setg proxy_forward_url` (default httpbin).

## Engine fixes (`utils/bruteforce.rs`, `utils/creds_helper.rs`)

- Brute-force runs now honour run cancellation (Ctrl-C / `jobs -k` /
  scheduler deadline) cooperatively at every loop — dispatch, workers,
  retry backoff, lockout pause, throttle delay, streaming batches —
  instead of only via the scheduler's hard abort. The progress reporter
  no longer delays engine return by up to 2s per batch.
- Streamed runs try built-in defaults **first** (previously appended
  behind a multi-GB wordlist), wordlists are loaded through the shared
  stat-keyed cache instead of re-read once per host, combo dedup no
  longer clones every pair to hash it, and the distinct-error map is
  capped. Per-request `prompts={"port": …}` are now honoured by all
  creds modules (custom_prompts → `setg port` → module default), and
  every attempt passes through the hierarchical rate limiter.
- The unreachable subnet-bruteforce engine and its resume-state cache
  were deleted (the scheduler's per-host fan-out superseded them); the
  `is_subnet_target`/`parse_subnet` helpers remain for the scheduler.
  Dead helpers only the legacy modules used (`wordlist::for_each_batch`,
  `load_lines_uncapped`, `BatchedReader::open`/`bytes_seen`,
  `get_filename_in_current_dir`, `BruteforceResult::save_to_file`) were
  removed with them — findings/loot now flow through the scheduler.
- **`ssh_spray`** (kept bespoke — it sprays one password across many
  hosts, which the single-host harness cannot express): permits are now
  acquired in the dispatch loop before spawning (a large spray no longer
  materializes unbounded task structs), every attempt passes through the
  rate limiter, dispatch honours cancellation, the libssh2 session
  timeout is actually set, save prompts moved before the spray (so they
  harvest), and IPv6 targets resolve correctly. **`ftp_anonymous`**:
  the duplicated plain-FTP/FTPS listing+storage blocks merged, the
  raw-target formatting bug (already-ported targets mishandled) fixed via
  the shared host/port resolver, and prompt-harvest dry runs return
  before connecting.

## Code-quality audit (creds tree)

Bad-pattern audit on the creds modules + engine: silent-error-swallow
sites 9 → 0, index/slice sites 52 → 0, truncating `as` casts 122 → 0 in
the touched files. All server-reply parsing is now bounds-checked
(snmp/postgres/mysql/vnc/l2tp/proxy/memcached/mqtt parsers), error
taxonomy enums replaced by explicit retryable/non-retryable verdicts at
each site, and 15 new unit tests cover the parsers, verdicts and engine
dedup/cancellation. Baselines lowered accordingly.
