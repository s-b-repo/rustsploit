# v0.6.0 (2026-12-06) — 2026 attack surface, mass-scan performance, operator bug fixes

**493 self-registering native modules** (483 → 493: ten new modules). `cargo build --bin rustsploit`: clean (0 errors, 0 warnings). Unit suite 333 passed; the six `tests/` integration binaries 57 passed (12 + 8 + 7 + 8 + 8 + 14). Zero new strict BAD_PATTERNS violations on every touched file (`scripts/audit-bad-patterns.sh --strict` → sections A/B/C/L/M/N/O: 0 hits). `audit-deadcode.sh`: no findings. `docs/Module-Catalog.md` regenerated from the live registry.

Three themes, in operator-impact order:

1. **The 2026 attack surface.** Ten new exploit/scanner modules covering the vulnerabilities that were actually weaponised in 2026 — every CVE mechanic verified against the vendor advisory, GitHub advisory or NVD record rather than from memory. Includes the two flaws that defined 2026 news cycles: the MONAI Label zero-day that autonomous Cairn AI agents found and exploited unaided, and the Rejetto HFS signing-key flaw that another AI (Mythos) chained into a Check Point breach.
2. **Mass scanning got cheaper and more honest.** Port enumeration no longer allocates 65,535 entries before the first probe; one hostname can no longer fan out into an unbounded number of module runs; and a set of silent-error-swallowing sites — the pattern that made a poisoned lock, a failed socket probe and a failed body read all look like "nothing found" — now surface.
3. **Operator-reported bugs from real engagements are fixed.** The two defects filed during live testing (`bugs.txt`) are closed: `exploitall`/`testall` now auto-scan when nothing is discovered, and a device hidden from `scan` can finally be targeted.

---

## 1. New modules — the 2026 attack surface (10)

Each module follows the repo's three-part contract (file, `register_native_module!`, `pub mod` in the parent `mod.rs`) and ships unit tests over its pure logic — payload builders, version→affected tables, response classifiers and the differential confirmation predicates.

### 1.1 `exploits/webapps/geoserver/wfs_xml_injection_cve_2026_120705`

**OSGeo GeoServer — unauthenticated WFS GetFeatureById XML injection.** CVE-2026-120705 (GHSA-39mw-5chv-jh47, CVSS 8.6, CISA KEV 2026-11-27).

GeoServer exposes the built-in WFS 2.0 stored query `urn:ogc:def:query:OGC-WFS::GetFeatureById` through the public `GetFeature` operation. `StoredQuery.compile()` substitutes the caller's `id` parameter into the XML template `<fes:ResourceId rid='${ID}'/>` with **plain string replacement** — no escaping — and the reload parser ran with XInclude enabled and a null entity resolver. Quotes and angle brackets in the `id` therefore close the `rid` attribute and inject arbitrary FES/XI elements; an `xi:include` pointing at a `file://` URL reads any text file the GeoServer process can read, and an `http(s)://` URL turns the server into a fetcher (SSRF). Content comes back inside the `Illegal property name` error response when the layer is published to the anonymous role.

The module sends the real request (proxying through `/geoserver/ows` or `/ows`, overridable with `setg geoserver_path`) and confirms the read **differentially**: a normal-ID baseline request always produces a WFS exception, so a probe that returns 200 and differs from that baseline while showing either a passwd-style marker or the `Illegal property name` signature is a confirmed read — the predicate cannot false-positive on a plain 200. Default target `/etc/passwd` (`setg geoserver_file`); SSRF against an operator-supplied URL (`setg geoserver_ssrf_url`). Payload builder, URL wire format and the confirmation predicate are unit-tested. Affected: GeoServer < 2.27.7, 2.28.0–2.28.5, 3.0.0–3.0.1 (GeoTools gt-metadata < 33.7 / 34.5 / 35.1). In the wild this read primitive chains into unauthenticated RCE (`users.xml` → forged `rememberme` → JDBC extension loading), which the finding records.

### 1.2 `exploits/webapps/ai_ml/monai_label_traversal_cve_2026_133968`

**MONAI Label — unauthenticated arbitrary file write.** CVE-2026-133968 (GHSA-qc22-rmgc-vg94, CVSS 9.8, CISA KEV 2026-11-23).

`PUT /datastore/image` reads the caller-supplied `image` query parameter and hands it to `LocalDatastore.add_image()` as the image ID **without validation**; the datastore appends the uploaded file's extension, joins it onto the datastore image directory and `shutil.copy()`s there. Because the resolved path is never checked against the datastore root, `image=../../../tmp/x` writes outside the datastore — anywhere the process can write. `PUT /datastore/label` builds its destination from the image ID + label tag the same way. Authentication is **disabled by default** (`MONAI_LABEL_AUTH_ENABLE=False` makes every request run as `DEFAULT_USER`, which holds the annotator role).

This is the exact zero-day that a China-nexus operator's **Cairn AI agents found and exploited autonomously** in September 2026 (Amazon Threat Intelligence, disclosed 2026-11-20): ~11 minutes from recon to arbitrary file write, then a `sitecustomize.py` reverse shell triggered through MONAI Label's own training API, giving root — all without a human choosing the next step, against university research servers in East Asia.

The module PUTs the advisory's own traversal value with a small benign marker file (no payload) and reads the answer: **2xx = the write was accepted, 400 = the patched containment check rejected the dot-prefixed ID** — the patched/unpatched split *is* the vulnerability oracle. Affected through 0.8.5; fixed in 0.8.6 (PR #1915).

### 1.3 `exploits/webapps/drupal_installer_takeover_cve_2026_132165`

**Drupal core — installer-based site takeover.** SA-CORE-2026-017 / CVE-2026-132165 (CWE-306, CVSS 9.8) and SA-CORE-2026-019 / CVE-2026-136716 (CWE-754, "Highly critical" 21/25) — both exploited in the wild, both in CISA KEV.

Drupal ships `install.php` in the web root (8+: `core/install.php`). Under specific conditions an unauthenticated attacker can use the installer to *attempt to reinstall* Drupal over an already-configured site: the installer does not fail closed when a site is already installed, so a partial reinstall can rewrite `settings.php`. SA-CORE-2026-019 covers sites left in an unusual or incomplete install state — including production sites already patched for 132165 — with **no UI indication**. Both are chainable into takeover/RCE.

The module reports the precondition both advisories require: whether the installer is remotely reachable (language/requirements step markers, not a generic Drupal page) and which core version is running, parsed from the shipped `core/CHANGELOG.txt` and compared against the per-branch first-fixed releases (10.6.23 / 11.3.23 / 11.4.14 — plus the end-of-life branches that have no fix). Probe-only: no install parameters are ever submitted, so it cannot reconfigure a target. A patched core with an exposed installer still gets a finding, because that is exactly the state the advisories tell operators to remove.

### 1.4 `exploits/webapps/wordpress/wp_core_upgrade_race_cve_2026_119977`

**WordPress core — unauthenticated upgrade-window staged-installer RCE.** CVE-2026-119977 (CWE-367 TOCTOU, CVSS 8.1, CISA KEV 2026-11-03). Wordfence blocked >240,000 exploit attempts after disclosure.

During a full-package core upgrade WordPress extracts the whole release — installer included — into a **predictable, web-served** directory under `wp-content/upgrade/`. The staged `wp-admin/setup-config.php` only looks for `wp-config.php` in a limited set of locations, misses the live one at the site root, concludes "fresh install", and offers the setup workflow. An unauthenticated attacker who requests the staged installer inside the (seconds-long) window can configure the temporary copy against their own database, log in, and run PHP with the web server's permissions.

The module fingerprints the running version (generator meta tag, emoji-release `?ver=` fallback), maps it into the four staging-path bands from the public analysis (2.7–4.3 fixed path → no fix exists; 4.4–5.8 random suffix, needs a path leak; **5.9–7.1.3 derived from the Content-Disposition filename → predictable**; 7.1.4+ random suffix plus hardening), and probes the package-derived staging paths. Recon only — no installer payload is submitted.

### 1.5 `exploits/webapps/wordpress/wp_rocket_rce_cve_2026_125812`

**WP Rocket — unauthenticated RCE via path traversal in cache/font writes.** CVE-2026-125812 (CWE-22, CVSS 9.8; mass-exploited since 2026-11-25, 5.5M+ installs).

WP Rocket ships a browser-side measurement beacon that POSTs page URLs to the public `admin-ajax.php` action `rocket_beacon`. The plugin then acts on those reported URLs without validating them: **LazyLoad for CSS background images** caches rewritten stylesheets under `wp-content/cache/background-css/<blog>/<host>/<path>` where `FilesystemCache::generate_path()` derives the on-disk path directly from the attacker-supplied stylesheet URL, and **Self-host Google Fonts** appends the remote CSS's path to the fonts directory unchecked. A crafted report makes the site fetch attacker-hosted content and write it to an attacker-chosen `.php` path, which the web server then executes.

The module fingerprints the installed plugin version from `readme.txt` (`Stable tag`), probes the unauthenticated beacon endpoint, and reports whether the served HTML shows LazyLoad rewriting (`rocket-lazyload` classes) — the feature the CVE needs — plus the `wp-media-*.php` indicator of compromise. Detection only, no payload written.

### 1.6 `exploits/network_infra/rejetto_hfs_session_forgery_cve_2026_61500`

**Rejetto HFS — session forgery via a predictable signing key.** CVE-2026-61500 (CWE-338, CVSS 9.8, CISA KEV 2026-11-30).

HFS 3.x runs on Node.js. Versions 3.0.0–3.2.0 derive the session-cookie signing key from the **non-cryptographic `Math.random()`** generator and, separately, disclose outputs of that same generator to *unauthenticated* clients during login. V8 implements `Math.random()` with xorshift128+, whose internal state can be reconstructed from a small number of observed outputs — Horizon3.ai recovered the key with Z3, in research where the *AI* (Mythos) recognised that the leak and the weak generator formed a chain. An attacker fires a burst of unauthenticated `loginSrp1` requests for one username, recovers the generator state, forges an administrator session cookie (`allow_session_ip_change:true`), and reaches RCE through the `server_code` configuration feature. Actor **GT13** used exactly this chain in Oct–Nov 2026 to compromise HFS servers and pivot them into relays against Check Point management servers across 22 organisations.

The module implements **stage 1 only** — the unauthenticated probing that precedes key recovery: it fingerprints the HFS 3.x line (the Vue SPA mount markers, not the `Server` header, which both lines send) and records what `loginSrp1` hands out without credentials. No key recovery, no cookie forgery, no code execution.

### 1.7 `exploits/webapps/ai_ml/gpustack_auth_bypass_cve_2026_102895`

**GPUStack — unauthenticated API access.** CVE-2026-102895 (improper authentication, CVSS 9.8, CISA KEV 2026-11-09 — exploitation evidence 101 days before it was catalogued). Asks the OpenAI-compatible `/v1/models` endpoint with **no Authorization header**: a 200 JSON model listing is the flaw — unauthenticated administrative control of the inference server's model/worker surface and any credentials its workers hold. Read-only probe: no workload submitted, nothing exfiltrated beyond the response already returned. Fingerprints the GPUStack dashboard for context.

### 1.8 `exploits/voip/mitel_micollab_cve_2026_133323`

**Mitel MiCollab — the AWV zero-day chain.** MISA-2026-0012, all five CVEs in CISA KEV on 2026-11-25.

| CVE | Class | CVSS |
|---|---|---|
| CVE-2026-133323 (MTLVULN-1864) | OS command injection — insufficient parameter sanitisation; **blind** | 10.0 |
| CVE-2026-133303 (MTLVULN-1862) | XML injection — pre-staged malicious content → command execution | 9.0 |
| CVE-2026-133311 (MTLVULN-1863) | Improper authentication | 5.9 |
| CVE-2026-133275 (MTLVULN-1861) | Unrestricted upload of dangerous type | 5.3 |
| CVE-2026-133324 (MTLVULN-1877) | Authentication bypass | 5.3 |

Attackers chained all five as zero days — at one victim, root within 30 minutes, then stored LDAP credentials reused to reach a domain controller. Mitel's advisory deliberately does **not** publish the vulnerable endpoint, parameter or HTTP method (MiCollab is closed source), so no module can send the real payload. This module is therefore an **exposure probe**: it fingerprints MiCollab over HTTPS, reports whether the AWV conferencing component is reachable (the precondition Mitel's own mitigation — "restrict external access to the AWV component" — depends on), and enumerates the five CVEs with their KEV status in the finding. It is ranked `ModuleRank::Manual` to say so, rather than pretending to be an exploit.

### 1.9 `exploits/webapps/cache_poisoning`

**Web cache poisoning via unkeyed headers** — closes an open Roadmap item. Re-requests a path with each classic unkeyed header (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Host`, `X-Forwarded-Server`, `X-Original-URL`, `X-Rewrite-URL`) set to a unique marker, and reports (a) where it is reflected — body, or the URL-bearing response headers `Location`/`Content-Location`/`Link`/`Content-Security-Policy`/`Refresh` — and (b) whether a shared cache layer is in front of the origin (`X-Cache`, `X-Cache-Hits`, `Age`, `CF-Cache-Status`, `X-Served-By`, `X-Fastly`, `X-Varnish`). Only the combination is exploitable, and the finding says which state the operator is looking at instead of crying wolf on every reflected header.

### 1.10 `scanners/race_condition`

**Race-condition / TOCTOU tester** — closes the last open Roadmap item. Fires N identical concurrent requests at one state-changing endpoint (permit acquired **before** spawn, bounded `JoinSet`) and reports the outcome distribution, success count and inter-arrival spread: more than one success on a method that should only succeed once (coupon/balance redemption, invite codes, vote counters) is a confirmed TOCTOU limit-overrun. `GET` is reported inconclusive rather than overrun, and successes spread over seconds are flagged as serialised traffic rather than a race. Configure with `setg race_path`, `race_method`, `race_body`, `race_count`, `setg concurrency`.

---

## 2. Operator-reported bugs from live engagements (closed)

Both defects in `bugs.txt` came from an operator session and are fixed, with tests.

- **`exploitall` did nothing without a prior scan.** Running `exploitall` first printed `[-] nothing discovered — run 'scan' first` and stopped, so an operator could not test anything. `exploitall` and `testall` now auto-scan when the target list is empty — the *same* scan the `scan` command runs, honouring `setg scan_secs`/adapter settings — announce the results, and proceed to every device found. If the auto-scan still finds nothing they say so and point at `scan`/`add`. A rescan no longer wipes or duplicates operator-added entries (`merge_discovered`, dedup case-insensitively).
- **No way to test a device hidden from `scan`.** `select <MAC>` now registers an unknown MAC as a *manual* target (validated, canonicalised to `AA:BB:CC:DD:EE:FF`, acted on by `exploit`/`testall`/`exploitall`, survives rescans), and a new **`add <MAC> [model_id]`** command does the same with a Model-ID for the Anti-Spoofing-key lookup. A MAC passed on the command line or via `setg target_mac` is registered the same way at session start. Manual entries are labelled `MANUAL TARGET (hidden from scan — GATT only)` in `info`, and the REPL help documents them. Eight new unit tests cover MAC parsing, model-ID forms, merge/dedup and registration.

---

## 3. Performance

- **`port_scanner` no longer materialises 65,535 ports before the first probe.** `PortRange::get_ports()` collected a 128 KiB `Vec<u16>` on every run, whatever the range. `ports()` now returns a single lazy iterator type (no boxing, no allocation) covering all four variants, and both the TCP and UDP loops consume it directly; callers that only need the total use the existing `port_count()`. Tests pin set equality for every variant plus `port_count() == ports().count()`.
- **One hostname can no longer fan out unboundedly.** `resolve_domain_all()` collected every `to_socket_addrs()` record, so a hostile wildcard record (or a deliberate DNS-amplification target) turned one operator target into an unbounded number of concurrent module runs. Now bounded at `MAX_RESOLVED_IPS = 16` with a `tracing::warn!` recording the domain and the dropped count — truncation is never silent. Four tests over the selection helper.
- **Mass-scan concurrency is permit-gated before spawn** in the bruteforce and race-test paths, so the spawn rate can never exceed the permit count.

## 4. Correctness and hardening (silent failure → surfaced)

The repo bans silent error swallowing because a swallowed error is indistinguishable from "nothing found". These sites were binding an error and dropping it on the floor:

- **`port_scanner` findings were silently lost on a poisoned lock** (`if let Ok(mut guard)`) — still counted as hits in the summary. Now surfaced via `crate::meprintln!`.
- **`port_scanner::scan_tcp` read a failed probe as an open port.** `take_error()` returning `Err` was treated as `None` ("no socket error"), and the banner reads used `if let Ok(Ok(n))` chains that skipped the failure silently. Rewritten as `match` arms that log timeouts, read/write failures and short reads at debug level.
- **`normalize_target` silently dropped non-URL targets** with `if let Ok(url) = Url::parse(..)`. Now a `match` that falls through to the IP/CIDR/hostname branches with a `tracing::debug!` record, so the two paths cannot drift apart again.
- **The new modules read response bodies through a logging helper** (`read_body`): a failed capped read is recorded, not replaced by an empty string that would look identical to "server returned nothing" in the detection predicates. Header values that fail UTF-8 conversion keep a visible `<non-utf8>` sentinel instead of degrading to `""`.

## 5. Framework follow-ups (from the wire-format/framework round)

The parallel correctness round over the whole crate also landed in this release — its full write-up lives in [`changelogs/fragments/wire-format-and-framework-followups-2.md`](../fragments/wire-format-and-framework-followups-2.md). Headlines:

- **Bluetooth wire formats — the framework's attack primitives now work.** `sockaddr_l2` was built to the wrong layout (PSM big-endian into an `__le16` field, `bdaddr_type` written past the end of the packed struct, both PSM and CID set where the kernel rejects it), so **every** valid classic PSM and both LE fixed-CID channels failed `connect()` with `-EINVAL` and RFCOMM/OBEX/SDP/AVDTP/HID/BNEP could not connect at all. ATT parsers read the entry length from the wrong offset (every real response parsed to an empty list). HIDP transaction bytes were all in the handshake range, so keystroke injection never injected a keystroke. LE link-layer opcodes were shifted by one or two slots (`build_ping_req` sent `LL_REJECT_IND`, which makes the peer *drop the link*). RFCOMM `DISC` could never be decoded. OBEX packet and header length fields omitted themselves, so every well-formed response failed to parse. HCI event parsers read fields one byte early, so every classic connection ran to its 10-second deadline. L2CAP ERTM encodings were wrong in every field. All corrected against the kernel headers / Core Spec / IrOBEX, with tests pinned to the specs.
- **Scheduler and prompt wiring.** `OUTPUT_BUFFER` was dropped inside every mass-scan host task (a tokio task-local is not inherited across `tokio::spawn`), so a background job's `get_output()` contained only its framing lines; all four fan-outs now snapshot and re-scope it. `ModuleOptions` overwrote per-request `custom_prompts`, inverting the documented precedence order. A capped sequential sweep reported failure even when it dispatched exactly the `max_random_hosts` asked for. `fanout_sequential` ignored `setg block_internal off`. `setg timeout 0` made every run fail instantly with no diagnostic. Declining a full-internet sweep returned `success: true`.
- **API, stores and tenancy.** `GlobalOptions` wrote its JSON file outside the write lock (two concurrent sets could both rename and lose a key). The PQ handshake rate limiter's eviction pass could never evict anything. An enrolled identity key under two names was bound to the *last* entry, making the other tenant permanently unreachable. `encrypt_ws_frame` advanced the send chain before encrypting. `add_host` reported success for hosts the workspace silently discarded. A body `module` key silently overrode the module named in the URL path. MCP data handlers bypassed the tenant abstraction entirely. `JobProgress::get_output` applied a cursor to a sliding-window deque, silently dropping one line per eviction. `McpClient` had no `Drop`, leaking the spawned MCP subprocess on an early return.
- **Two bugs the new test layer found:** the CLI rejected host-list files (`-t hosts.txt` → "Invalid CIDR format") even though `Target::parse` handles `Target::File`, and a run with no operator wrote its report into the *process CWD* instead of the tenant's loot directory.

## 6. Testing

- **A fourth test layer: `tests/`.** The crate is a binary crate — no `[lib]` target — so a `tests/` file compiles as its own crate and cannot reach `crate::` internals. Unit tests stay in `#[cfg(test)] mod tests` (`cargo test --bin rustsploit`); the new folder adds the layer they cannot cover: the binary driven from outside. Six binaries, 57 tests, all passing: `cli_smoke` (12), `module_registry` (8 — no duplicate paths, known categories, catalog/registry agreement), `target_forms` (7), `execution` (8 — termination/liveness), `protocol_wire` (8), `shell_repl` (14).
- Three of them **caught bugs rather than confirming fixes**: `bruteforce_giving_up_terminates_instead_of_hanging` drives the exact reader-task deadlock path and asserts on elapsed time; `module_registry::setg_rejects_reserved_keyspace` found that the shell's `setg` accepted reserved `__`-prefixed keys the WS RPC and MCP tools both reject; the CWD assertion found a report writing into the process working directory. Two tests had been passing without testing anything (the harness never set the subprocess's working directory) and were rebuilt to assert the positive observable outcome.
- 62 unit tests cover this release's changed modules (payload builders, version tables, response classifiers, the lazy port iterator, the bounded selection helper, the wpair REPL parsing/merge logic), plus the corrected JARM/L2CAP/OBEX/ATT encodings.

## 7. Docs and audit baselines

- `docs/Module-Catalog.md` regenerated from the live registry (493 modules).
- `docs/Roadmap.md`: the module wishlist is now **empty** — the last three open items (`subdomain_wordlist`, `cache_poisoning`, `race_condition`) shipped; the 2026 batch, the wpair fixes and the performance work are recorded under Recently Completed.
- `TODO.md`: M4 (unbounded DNS fan-out) and M6 (eager port-scan allocation) marked fixed with their new forms; the systemic-pattern and audit-finding tallies updated; the newly surfaced silent-swallow sites recorded with their fixes.
- `CLAUDE.md`, `docs/Getting-Started.md` refreshed; BAD_PATTERNS per-file baselines lowered where violations were fixed (baselines only ever go down).
- `changelogs/fragments/` carries the two narrative fragments for this release: `attacks-2026-and-system-fixes.md` (this work) and `wire-format-and-framework-followups-2.md` (the framework round).

---

## Known issue at release time

`utils::tls_fingerprint::tests::parse_server_hello_captures_the_alpn` fails on `main`. The test belongs to the in-flight TLS/JARM rewrite (the ALPN hashing was restructured to match jarm.py's handling of the value lists inside ALPN and `supported_versions`, and this assertion still expects the old `parse_server_hello` shape). The parser change is intentional; the assertion is stale and will be corrected in the follow-up commit. Everything else in the suite passes.