# Creds engine hardening + honeypot detection now fingerprints banners

## Shared bruteforce engine (`utils/bruteforce.rs`)

- **Fire-and-forget subnet workers were invisible.** Every per-IP worker in
  `run_subnet_bruteforce` was `tokio::spawn`ed and its `JoinHandle` dropped.
  A worker that panicked (a bug in a module's `try_login` closure, an unwrap
  inside a protocol probe) was absorbed by the dropped handle: no log, no
  error, the host was left unmarked in the resume state file and its partial
  findings lost. Workers are now collected in a `JoinSet` and joined after
  the drain barrier, so a panic/abort is reported per host and counted in the
  run summary.
- **A bad resume-state-file name silently disabled resume.**
  `is_ip_checked` answered `false` ("not yet checked") for exactly the names
  `mark_ip_checked` refused to write (absolute paths, `..`, separators, NUL),
  so an operator-configured bad name marked every IP unchecked with no
  diagnostic while writes no-oped. Validation now lives in one
  `validate_state_file_name` helper, runs **once, up front** in
  `run_subnet_bruteforce` and fails the scan loudly; `is_ip_checked` returns
  `Result<bool>` instead of a silently-false `bool`.

## Honeypot detection (`utils/network.rs`, `scheduler.rs`, `shell.rs`, `ws.rs`, `scanners/honeypot_scanner.rs`)

Honeypot detection was a single connect-only heuristic — count the open ports
of a fixed 30-port list and judge a host a honeypot at 11+. That got both
directions wrong: a single-service cowrie VM (one or two listeners) looked
clean, while a busy public web host with 11+ listeners was skipped as a
honeypot.

- **Banner fingerprinting.** `honeypot_verdict` now reads the connect-time
  greeting of the open ports (bounded, parallel, max 8) and matches it against
  `HONEYPOT_BANNER_SIGNATURES` — cowrie, kippo, dionaea, honeyd, glastopf,
  conpot, elastichoney, amun, nepenthes, honeytrap, T-Pot, … A framework
  banner is a **definitive** verdict on its own, at any port count.
- **Honeypot-only ports.** The probe set now also covers ports that are, in
  the wild, almost exclusively honeypot appliances (cowrie alt-SSH 2222/2223,
  ConPot's ICS set 502/102/44818/47808/20000). Three such ports, or two plus
  other open ports, is a verdict independent of the common-port count.
- **Evidence, not a bool.** `HoneypotVerdict` carries the open ports, the
  honeypot-only ports, the matched banners and a human-readable `reason`.
  The scheduler skip message, the shell's pre-run prompt and the
  `honeypot_check` WS/RPC route all report *why* a host was judged a
  honeypot; the API response gained `reason` / `open_ports` / `honeypot_ports`
  / `banners` fields. The port-only `>= 11` rule survives as the last
  fallback.
- **The scanner module** (`scanners/honeypot_scanner`) uses the same
  primitives: its results, saved report, workspace notes and findings now
  include banner fingerprints and honeypot-only ports, and a signature hit
  classifies a host as "Definite Honeypot" regardless of how few ports are
  open.

## Verified unchanged

The 21 credential-module findings in `reports/_audit_findings.json` were
re-checked against the current tree before this pass (verdict logic in
http_basic/proxy/rtsp/redis/l2tp/m365/fortinet, the cartesian-product OOM in
h3c, the byte-slice panic in fortinet, the FTP/SSH/POP3/SMTP line-framing and
error classification, subnet-mode findings reaching `ModuleOutcome`, the
subnet spray's duplicate fan-out). All were already fixed and are left
untouched.