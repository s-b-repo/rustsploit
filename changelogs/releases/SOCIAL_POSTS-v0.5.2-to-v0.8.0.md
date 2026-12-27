# Rustsploit — LinkedIn & X/Twitter posts: v0.5.2 → v0.8.0

Copy-paste ready. Release links:
- v0.8.0: https://github.com/s-b-repo/rustsploit/releases/tag/v0.8.0
- v0.7.0: https://github.com/s-b-repo/rustsploit/releases/tag/v0.7.0
- v0.6.0: https://github.com/s-b-repo/rustsploit/releases/tag/v0.6.0
- v0.5.2: https://github.com/s-b-repo/rustsploit/releases/tag/v0.5.2

Module counts are the catalog totals at each tag (v0.5.2: 483 · v0.6.0: 493 · v0.7.0: 493 · v0.8.0: 495).

---

## v0.8.0 — 2026-12-14

### LinkedIn

🚀 Rustsploit v0.8.0 is out — our biggest hardening release yet.

This one isn't about adding modules. It's about making every verdict, every connection and every byte trustworthy.

Audit Round 1 (bugs.md §§1–8) across the whole framework:

🔒 PQ / API security — owner-only key revocation, handshake proof-of-possession bound to server identity, per-epoch WebSocket rekeying, enrollment token TTL, foreground run caps, SSRF validation on prompt destinations and persisted options, and secret redaction in errors and listings.

⚙️ Core dispatch — batch isolation and task-local inheritance fixed, tenant registry hardening, scheduler once-per-run hooks with concurrent multi-target fan-out and fail-closed caps, TTY-gated prompt harvest, checkpoint ownership verification, quote-aware shell splitting with Ctrl-C cancellation, and atomic workspace saves.

🎯 Verdict honesty — ~90 modules are now evidence-gated. A fingerprint, a status code, or silence no longer claims “Vulnerable” or “RCE”. Capped body reads across ~50 modules, bracket-aware IPv6 parsing, and char-boundary-safe handling so peer data can't panic the tool.

📡 Bluetooth — SMP f6/g2/h6/c1 corrected to spec test vectors, SDP/OBEX/BNEP/AVDTP wire correctness, RFCOMM reassembly, and 0600 atomic inventory writes.

Verified: `cargo check` clean (0 warnings), 654 unit + 50 integration tests passing, CLI/API/MCP smoke-tested live.

Automation gives speed. Verification is what makes it shippable.

👉 https://github.com/s-b-repo/rustsploit/releases/tag/v0.8.0

#RustLang #CyberSecurity #OffensiveSecurity #OpenSource #AppSec #SoftwareEngineering #InfoSec

### X / Twitter

Rustsploit v0.8.0 🦀

Audit Round 1: core dispatch, PQ/API security, verdict honesty & memory safety.

~90 modules now require evidence — silence no longer claims “Vulnerable/RCE”.

654 unit + 50 integration tests ✅

github.com/s-b-repo/rustsploit/releases/tag/v0.8.0

#RustLang #OffensiveSecurity

---

## v0.7.0 — 2026-12-11

### LinkedIn

🚀 Rustsploit v0.7.0 is out — Bluetooth attack hardening + the core networking pass.

No new modules this time (493 total). Instead we audited the existing attack surface against the authoritative sources — BlueZ, Wireshark, the Bluetooth SIG tables, and Google's Fast Pair spec — then ran it against live BLE peers in range.

What we found:

📡 Four attack paths couldn't talk to a peer — AVDTP signalling mis-framed in every field, ATT Read Multiple Variable carrying a length field that doesn't exist, Fast Pair AES-CTR with the nonce in the wrong half of the counter block, and a Key-Based Pairing request whose flags would have requested a retroactive account key. All corrected and pinned by unit tests over the exact bytes.

👀 Three modules reported what they didn't know — an ATT Write Response treated as Fast Pair acceptance, a silent link treated as curve validation, a random passkey treated as a planted key. All three now report what the evidence actually supports.

🔍 Live Fast Pair peers were invisible — a second Google service UUID (0xFCF1), v1 service data and 1-byte salts were all dropped by the parser. And since nearby peers rotate their BLE address every few minutes, we added address-independent fingerprinting so MAC targeting survives rotation.

🌐 Networking — five UDP scanners were blind to closed ports and broken on IPv6, `host:port` formatting silently connected to the wrong IPv6 host, and `dns_zone_transfer` reported success on any large UDP answer. It's now a conformant TCP AXFR.

🔑 Creds audit (all 34 modules) — the LE legacy-pairing TK cracker's SMP `c1` could never succeed, Redis stored a `-NOAUTH` rejection as a valid credential, RTSP reported a hit on every open camera. Fixed, with the attempt-count maths corrected too.

Bluetooth suite: 148 passed · Networking suite: 237 passed.

👉 https://github.com/s-b-repo/rustsploit/releases/tag/v0.7.0

#RustLang #CyberSecurity #OffensiveSecurity #Bluetooth #OpenSource #AppSec #InfoSec

### X / Twitter

Rustsploit v0.7.0 🦀

Bluetooth hardening + core networking pass. No new modules — we fixed the bytes.

AVDTP/ATT/Fast Pair corrected to spec, 5 UDP scanners fixed for IPv6, fake-success verdicts killed.

BT 148 ✅ · Net 237 ✅

github.com/s-b-repo/rustsploit/releases/tag/v0.7.0

#RustLang #OffensiveSecurity

---

## v0.6.0 — 2026-12-06

### LinkedIn

🚀 Rustsploit v0.6.0 is out — the 2026 attack surface, in 10 new modules (483 → 493).

Every CVE mechanic verified against the vendor advisory / NVD record, not from memory:

• GeoServer WFS XML injection — CVE-2026-120705, unauth file read + SSRF, CISA KEV
• MONAI Label path traversal — CVE-2026-133968, the zero-day Cairn AI agents found and exploited unaided
• Drupal installer takeover — CVE-2026-132165 + CVE-2026-136716, both KEV
• WordPress upgrade-window RCE — CVE-2026-119977 (TOCTOU)
• WP Rocket beacon RCE — CVE-2026-125812, mass-exploited
• Rejetto HFS session forgery — CVE-2026-61500, the Math.random() flaw GT13 pivoted into Check Point
• GPUStack unauthenticated API — CVE-2026-102895
• Mitel MiCollab AWV chain — MISA-2026-0012, five CVEs in KEV (honest exposure probe — Mitel never disclosed the endpoint)
• Plus `webapps/cache_poisoning` and `scanners/race_condition`, closing two long-standing roadmap items

Also in this release, from live engagements:

🛠️ `exploitall` / `testall` now auto-scan when nothing is discovered — they used to just stop.
🎯 Devices hidden from `scan` are targetable for the first time: `select <MAC>` and `add <MAC> [model_id]` register manual targets that survive rescans.
⚡ Mass-scan perf: no more materialising 65,535 ports before the first probe, and one hostname can no longer fan out unboundedly (capped at 16 IPs, never silently).

333 unit + 57 integration tests passing, 0-warning build.

👉 https://github.com/s-b-repo/rustsploit/releases/tag/v0.6.0

#RustLang #CyberSecurity #OffensiveSecurity #OpenSource #AppSec #InfoSec #CVE

### X / Twitter

Rustsploit v0.6.0 🦀 — 10 new 2026 modules (483 → 493)

GeoServer, MONAI Label, Drupal, WordPress, WP Rocket, Rejetto HFS, GPUStack, Mitel MiCollab + cache-poisoning & race-condition testers.

Verified vs advisories. 333 + 57 tests ✅

github.com/s-b-repo/rustsploit/releases/tag/v0.6.0

#OffensiveSecurity

---

## v0.5.2 — 2026-11-14

### LinkedIn

🚀 Rustsploit v0.5.2 is out — frameworks, Bluetooth wire-format fixes, and a green test suite.

What's in it:

🧩 Frameworks wired up — the template importer is wired to the CLI, generated-framework adapters and plugins productionised (incl. `origin_bypass`), with target-kinds/radio support. Metasploit/Empire import follow-ups landed alongside.

📡 Bluetooth wire-format corrections — OBEX and HCI encodings fixed against the kernel headers / Core Spec, so classic PSM and LE fixed-channel traffic behaves as specified.

🔍 New scanner: `scanners/subdomain_wordlist` — SecLists-catalog-fed DNS brute-force, riding the checksum-pinned wordlist catalog.

✅ Quality gate — 27 failing tests fixed to green, dead-code and bad-patterns audits cleared on touched files, CI gate made green (config bugs + review-confirmed bugs + rustfmt).

⚙️ Release engineering — cross and macOS release builds fixed to use an available linker, GitHub Actions pipeline bootstrapped, and a 30-minute test timeout so a hanging test fails fast instead of burning 6 hours.

483 registered modules. Clean build, verified end to end — because a release that merely looks done isn't done.

👉 https://github.com/s-b-repo/rustsploit/releases/tag/v0.5.2

#RustLang #CyberSecurity #OffensiveSecurity #OpenSource #SoftwareEngineering #InfoSec

### X / Twitter

Rustsploit v0.5.2 🦀

Frameworks template importer wired to CLI, OBEX/HCI wire-format fixes, new subdomain_wordlist scanner, 27 failing tests → green, CI + cross/macOS release builds fixed.

483 modules ✅

github.com/s-b-repo/rustsploit/releases/tag/v0.5.2

#RustLang #OffensiveSecurity
