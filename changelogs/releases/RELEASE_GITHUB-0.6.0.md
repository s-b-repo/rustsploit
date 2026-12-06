# Rustsploit v0.6.0 — the 2026 attack surface, mass-scan performance, operator bug fixes

One binary, four interfaces (shell · CLI · PQ-encrypted API · MCP), **493 self-registering modules**. Build clean (0 errors, 0 warnings) · unit suite 333 passed · `tests/` integration layer 57 passed · strict BAD_PATTERNS 0 hits on every touched file · `audit-deadcode.sh` clean.

Ten new modules covering the vulnerabilities that were actually weaponised in 2026 — every CVE mechanic verified against the vendor advisory, GitHub advisory or NVD record rather than from memory, including the two flaws that defined 2026's news cycles. Both operator-reported bugs from live engagements are closed. Mass scanning is cheaper and more honest.

## 🆕 New modules — the 2026 attack surface (10)

- **GeoServer WFS GetFeatureById XML injection** — `exploits/webapps/geoserver/wfs_xml_injection_cve_2026_120705`. The WFS 2.0 `GetFeatureById` stored query pastes the caller's `id` into `<fes:ResourceId rid='${ID}'/>` unescaped, then reparses with XInclude enabled and a null entity resolver: an injected `xi:include` reads any local text file (`file://`, default `/etc/passwd`) or fetches an operator-supplied URL (SSRF), echoed in the `Illegal property name` error. Confirmation is differential against a normal-ID baseline, so a plain 200 can't false-positive. CVSS 8.6, CISA KEV, chained to unauth RCE in the wild.
- **MONAI Label datastore traversal** — `exploits/webapps/ai_ml/monai_label_traversal_cve_2026_133968`. `PUT /datastore/image` uses the caller's `image` query parameter as the image ID without confining the destination to the datastore → arbitrary file write, authentication off by default. This is the zero-day that **Cairn AI agents found and exploited autonomously** in September 2026 (~11 minutes recon→write, then `sitecustomize.py` + the training API → root, no human in the loop). Patched builds answer HTTP 400 for dot-prefixed IDs, so the 2xx/400 split *is* the oracle. CVSS 9.8, CISA KEV.
- **Drupal installer takeover** — `exploits/webapps/drupal_installer_takeover_cve_2026_132165`. Reports the precondition SA-CORE-2026-017 (CVE-2026-132165, CVSS 9.8) *and* SA-CORE-2026-019 (CVE-2026-136716, survives the first patch, no UI indication) both require: a remotely reachable installer, plus the running core version from the shipped `core/CHANGELOG.txt` against the per-branch fixed releases. Probe-only — never submits install parameters.
- **WordPress core upgrade-window RCE** — `exploits/webapps/wordpress/wp_core_upgrade_race_cve_2026_119977`. The predictable `wp-content/upgrade/…/wp-admin/setup-config.php` staging path plus a staged installer that can't find the live `wp-config.php` = unauthenticated code execution inside the seconds-long upgrade window. Fingerprints the version and maps it into the four staging-path bands (5.9–7.1.3 is the predictable one). CISA KEV; >240k blocked attempts post-disclosure.
- **WP Rocket beacon path-traversal RCE** — `exploits/webapps/wordpress/wp_rocket_rce_cve_2026_125812`. The unauthenticated `admin-ajax.php action=rocket_beacon` endpoint lets an attacker-supplied URL decide where fetched stylesheet/font content lands (CWE-22) → unauth RCE on sites running < 3.24.2 with LazyLoad-for-CSS-backgrounds or Self-host-Google-Fonts. Mass-exploited since 2026-11-25; reports the `wp-media-*.php` IoC.
- **Rejetto HFS session forgery** — `exploits/network_infra/rejetto_hfs_session_forgery_cve_2026_61500`. HFS 3.0.0–3.2.0 derives its cookie signing key from `Math.random()` and discloses the generator's outputs unauthenticated → state recovery → forged admin cookie → RCE via `server_code`. The module runs the recon stage (the `loginSrp1` bursts observed ahead of GT13's takeovers) and fingerprints the 3.x line; no key recovery, no forgery. CISA KEV.
- **GPUStack unauthenticated API** — `exploits/webapps/ai_ml/gpustack_auth_bypass_cve_2026_102895`. Asks `/v1/models` with no Authorization header: a 200 model listing is the flaw. Read-only — no workload submitted.
- **Mitel MiCollab AWV exposure** — `exploits/voip/mitel_micollab_cve_2026_133323`. The MISA-2026-0012 five-CVE zero-day chain (all five in CISA KEV; `CVE-2026-133323` is CVSS 10.0 blind command injection; root-in-30-minutes at one victim). Mitel doesn't disclose the endpoint, so this is an honest exposure probe of the condition their own mitigation depends on, ranked `Manual` rather than pretending to be an exploit.
- **Web cache poisoning** — `exploits/webapps/cache_poisoning`. Unkeyed-header reflection (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, …) *and* shared-cache detection — only the combination is exploitable, and the finding says which state you're looking at. Closes a Roadmap item.
- **Race condition / TOCTOU tester** — `scanners/race_condition`. N concurrent identical requests, permit-gated before spawn, with outcome distribution, success count and inter-arrival spread: >1 success on a state-changing method is a confirmed limit-overrun. Closes the last Roadmap item.

## 🐛 Operator-reported bugs (closed, with tests)

- **`exploitall`/`testall` did nothing without a prior scan** — they printed `run 'scan' first` and stopped. Both now auto-scan first (the same scan `scan` runs, honouring `setg scan_secs`/adapter settings), announce results, and proceed to every device found.
- **No way to test a device hidden from `scan`** — `select <MAC>` now registers an unknown MAC as a manual target (validated, canonicalised, acted on by `exploit`/`testall`/`exploitall`, survives rescans), and the new **`add <MAC> [model_id]`** command does the same with a Model-ID lookup. Command-line / `setg target_mac` MACs register the same way. 8 new tests.

## ⚡ Performance

- **`port_scanner` no longer allocates 65,535 ports before the first probe** — the range streams lazily (one iterator type, no boxing); both scan loops consume it and progress uses `port_count()`. Set equality + count pinned in tests.
- **One hostname can no longer fan out unboundedly** — `resolve_domain_all` is bounded at 16 addresses per hostname with a `tracing::warn!` recording the dropped count (never silent), so a hostile wildcard record can't turn one target into thousands of module runs.
- **Permit-before-spawn ordering** verified in the bruteforce and race-test paths, so spawn rate can never exceed the permit count.

## 🔒 Correctness & hardening — silent failure → surfaced

- **`port_scanner` silently dropped findings on a poisoned lock** while still counting them as hits → now surfaced.
- **`port_scanner::scan_tcp` read a failed probe as an open port** (`take_error()`-`Err` treated as "no socket error") → timeout/read/write failures are now logged instead of skipped.
- **`normalize_target` silently dropped non-URL targets** → now falls through to the IP/CIDR branches with a debug record.
- **New modules read bodies through a logging helper** and keep a `<non-utf8>` sentinel for un-readable header values — a swallowed error is indistinguishable from "nothing found", which is exactly what the detection predicates must never see.

## 🧰 Framework round (landed alongside)

Bluetooth wire formats corrected against the kernel headers / Core Spec / IrOBEX — `sockaddr_l2` layout wrong enough that **every** valid classic PSM and both LE fixed-CID channels failed `connect()` with `-EINVAL`, ATT entry length read from the wrong offset (every response parsed empty), HIDP transaction bytes in the handshake range (keystroke injection never injected a keystroke), LE link-layer opcodes shifted (the "ping" probe made the peer drop the link), OBEX/HCI/L2CAP-ERTM encodings wrong. Scheduler/prompt wiring fixed (`OUTPUT_BUFFER` lost across `tokio::spawn` so background-job output contained only framing lines; `custom_prompts` precedence inverted; capped sweeps reporting failure; `timeout 0` failing instantly). API/store/tenancy correctness fixed (options JSON written outside the write lock; identity key bound to the last tenant; `add_host` reporting hosts it never stored; a body key overriding the URL's module; MCP handlers bypassing the tenant abstraction; a deque cursor silently dropping a line per eviction; a leaked MCP subprocess). A new **`tests/` integration layer (57 tests)** drives the binary from outside and caught three real bugs of its own — including the CLI rejecting host-list files and a report writing into the process CWD.

## 📦 Module count

**483 → 493** (ten new). Full per-module detail in the release changelog: [`changelogs/releases/CHANGELOG-0.6.0.md`](https://github.com/s-b-repo/rustsploit/blob/main/changelogs/releases/CHANGELOG-0.6.0.md).

## ⚠️ Known issue

`utils::tls_fingerprint::tests::parse_server_hello_captures_the_alpn` fails on `main`: the assertion still expects the pre-rewrite `parse_server_hello` ALPN shape from the in-flight TLS/JARM work. The parser change is intentional; the stale assertion is corrected in the follow-up commit. Everything else passes.