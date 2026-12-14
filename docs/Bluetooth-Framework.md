# Bluetooth Framework

Rustsploit's Bluetooth stack: one binary (`rustsploit`) exposing ~40 Bluetooth
modules — 4 scanners, 34 exploits, 2 credential modules — through its four
interfaces (interactive shell, CLI runner, PQ-encrypted REST/WebSocket API,
MCP server), all converging on the same `commands::run_module` → `scheduler::run`
dispatch path. Everything below is compiled behind the **`bluetooth` feature**
(on by default; `cargo build --no-default-features` drops it, e.g. for
headless builds without `libdbus-1-dev`).

> ⚠️ **Ethics & legal**: Bluetooth modules are for **authorized testing only** —
> obtain explicit written permission before touching hardware you do not own.
> The active crash/fuzz modes called out in the [Ethics](#ethics--legal) section
> below are destructive and may permanently disrupt the target device.

---

## Hardware tiers

Not every module needs the same hardware. Three tiers, in decreasing order of
capability:

| Tier | What it uses | Requirements | Modules |
|------|-------------|--------------|---------|
| **BLE scan / GATT** | `btleplug` (BlueZ backend) | Any BLE-capable adapter; no root needed beyond what BlueZ requires | `ble_scan`, `gatt_enumerate`, `ble_reconn_spoof`, `wpair`, `invalid_curve` (FP path), `mesh_authvalue` |
| **Raw HCI / L2CAP** | `AF_BLUETOOTH`/`BTPROTO_HCI` sockets + L2CAP sockets (Linux only) | Linux, root or `CAP_NET_RAW`, a BR/EDR-capable adapter. **BlueZ should release the controller** (stop the service or dedicate an adapter) for user-channel / exclusive use | `classic_scan` (raw inquiry + SDP), `l2cap_probe`, `knob_probe`, `bias` (live), `mode_confusion`, `passkey_impersonation`, `classic_pin`, `hid_injection`, `fp_rogue_beacon`, `blueborne_l2cap`, `bluefrag`, `bleedingtooth`, `braktooth` (L2CAP fuzzer), `sweyntooth` (DTM) |
| **Capture analysis** | btsnoop files on disk | No radio at all — offline | `bias` (capture mode), `bluffs`, `injectable`, `le_legacy_crack`, `mesh_authvalue` (wordlist phase) |

Caveats from the code:

- When BlueZ owns the controller, raw-HCI modules can interfere with it.
  `fp_rogue_beacon`'s notes say it plainly: stop the BlueZ service or dedicate
  an adapter (`setg adapter <n>`) for exclusive user-channel use.
- Air-level LMP injection (full BrakTooth LMP fuzzing, true InjectaBLE
  injection, the BIAS/BLUFFS active MITM relay, SweynTooth over-the-air) needs
  a vendor-capable or SweynTooth-capable radio (nRF52/ESP32 class); the
  Rustsploit engines natively generate the corpora and run the L2CAP-side
  attacks.

---

## Targeting — a Bluetooth module has no IP address

A Bluetooth module does **not** attack a network host. It drives the *local*
radio and addresses a peer by device address (`AA:BB:CC:DD:EE:FF`), or it
works on purely local state (a btsnoop capture, the local controller) and has
no target at all.

The framework knows this: every Bluetooth module declares its *target kind*
at registration time, and the framework — shell, CLI, API and MCP alike —
behaves accordingly:

| Target kind | Meaning | Declared by | Target handling |
|-------------|---------|--------------|-----------------|
| `radio` | A local Bluetooth peer | `register_native_module!(…, native, radio)` | The target is a device address. A non-MAC target is ignored with a warning; a mass target (`0.0.0.0`, `random`, a CIDR, a host file) is **refused** instead of starting a full-internet sweep for a module that never opens a socket. |
| `local` | Local state only — no target | `register_native_module!(…, native, local)` | Any target is ignored — the module works on local state (a capture file, the local controller) and there is nothing to sweep. |
| `network` | A network host (default) | every other module | Unchanged: IP / hostname / CIDR / host file / random sweep, with the scheduler's fan-out. |

Concretely:

```
set target AA:BB:CC:DD:EE:FF      # a device address IS a valid target
use exploits/bluetooth/l2cap_probe
run                               # runs against that device
```

A device address is accepted as a target because it is a valid *target* for a
radio module — it is not an IPv6 literal, even though it has five colons. The
generic target parser used to claim it for IPv6 and reject it with *"Invalid
IPv6 address format"*, which made the per-run Bluetooth targeting documented
below unreachable; `setg target_mac` was the only working path.

Modules that need a device address but do not get one fall back to
`setg target_mac <MAC>` (see the global-options table below) or pick the
device in-session (`wpair`'s `select <MAC>`).

The split as it stands today:

| Kind | Modules |
|------|---------|
| `radio` — a device address is a meaningful target (the module addresses a peer, or filters its discovery by one) | `wpair`, `blueforge`, `l2cap_probe`, `knob_probe`, `bias`, `bleedingtooth`, `bleedingtooth_full`, `blueborne_l2cap`, `blueborne_full`, `bluefrag`, `braktooth`, `carwhisperer`, `ctkd_probe`, `mode_confusion`, `passkey_impersonation`, `smp_invalid_curve`, `invalid_curve`, `ble_reconn_spoof`, `gatt_att_prober`, `hidp_classic`, `lmp_injector`, `avdtp_hijack`, `bluebug_obex`, `bluesnarf_obex`, `classic_pin`, `ble_scan`, `classic_scan`, `gatt_enumerate`, `mesh_authvalue`, `bleedingbit` |
| `local` — the module acts on the local controller / a local capture file and has no peer target | `bluffs`, `injectable`, `le_legacy_crack`, `airoha_rce`, `controller_info`, `findmy_clone`, `fp_rogue_beacon`, `hid_gatt_server`, `hid_injection`, `sweyntooth` |

---

## Architecture — `src/bluetooth/` core layer

Every Bluetooth module is built on this layer:

| File | Responsibility |
|------|----------------|
| `mod.rs` | Shared core: `BtDevice` model + classification helpers, `resolve_target_mac` (reads `setg target_mac`), `uuid_short` (normalises a service UUID to its 16-bit SIG form so BlueZ's full 128-bit `Device1.UUIDs` and the bare `1812` form compare equal), re-exports of the submodules |
| `adapter.rs` | Local adapter enumeration/selection/power via btleplug; consumes `adapter` (alias `wpair_adapter`) and `scan_secs` global options |
| `discovery.rs` | Unified discovery (BLE adverts + Classic inquiry) and the advert classifier: Google Fast Pair (**0xFE2C and 0xFCF1**), Apple Find My, iBeacon, Microsoft Swift Pair, Mesh Proxy (0x1828) / Provisioning (0x1827), HID-over-GATT (0x1812); carries the advertised service-UUID list, manufacturer data and service data through verbatim. Peripheral properties are read **while the scan is still running** — BlueZ drops `Device1.RSSI` when the scan stops, so reading them afterwards lost every signal reading. `merge` de-duplication keeps the newest RSSI and unions the payload maps |
| `fingerprint.rs` | Stable device identity for BLE peripherals that **rotate their random address**. Built from the parts of an advert that survive an address change (advertised service UUIDs, manufacturer data, service data), matched conservatively, and used by `gatt_client` to re-acquire a peer under its new address instead of failing with "device not found among discovered peripherals" |
| `gatt_client.rs` | btleplug GATT plumbing: connect with retry + per-attempt timeout (`wpair_retries`/`wpair_retry_ms`), characteristic lookup, read/write, write-then-await-notification for Fast Pair request/response. `connect()` **scans on demand** when the peer is not in btleplug's peripheral list, so the GATT modules work standalone instead of requiring a preceding `ble_scan`. When the target MAC never appears, the peer is **re-acquired by advertisement fingerprint** — a device under a rotating random address is caught under whatever address it is using now (`ble_fingerprint_reacquire` to disable) |
| `fastpair/mod.rs` | Umbrella for the Google Fast Pair (services 0xFE2C and 0xFCF1) primitives shared by wpair, the rogue beacon and the invalid-curve probe |
| `fastpair/crypto.rs` | Fast Pair Key-Based Pairing crypto (CVE-2025-36911 / WhisperPair, KU Leuven COSIC): secp256r1 ECDH, AES-128-ECB, HMAC, AES-CTR |
| `fastpair/db.rs` | Model-ID → device database (KU Leuven COSIC WhisperPair dataset, ~2,900 models embedded at compile time), Anti-Spoofing key resolution (global option / metadata URL / local cache at `~/.rustsploit/wpair_keys`), and the **spec-exact service-data parser** (version octet + `0bLLLLTTTT` TLV fields → model ID, account-key-filter length, salt length, capability map). Version 1 payloads are accepted (a JBL PartyBox Club 120 advertises the steady-state shape with version 1), and a 1-byte salt is accepted as steady state rather than requiring the spec's 2 bytes |
| `fastpair/invalid_curve.rs` | Invalid-curve candidate secrets for the point-validation probe (CVE-2018-5383 class). Enumerates the order-5 invalid-curve point from the KU Leuven reference attack: the point is *off* secp256r1 and sits on the quadratic twist, so a Provider with no point validation can derive only a finite set of `K = SHA-256(hex(x))[0..16]` values — the two distinct ones are computed here with a local short-Weierstrass group law (p256's `FieldElement`, unlocked by the `expose-field` feature) rather than delegated to a point type that would refuse to decode it. The probe sends one request per candidate, so a response proves acceptance instead of leaving the result inconclusive |
| `fastpair/protocol.rs` | Key-Based Pairing message construction. The 16-byte request block follows Raw Request Table 1.1 — `[type][flags][provider addr 6B][seeker BR/EDR addr 6B if flags 0x40/0x10][salt]` — and the flags are numbered **from the MSB** (`0x40` initiate bonding, `0x20` notify name, `0x10` retroaccount key, `0x08` BLE Device). The Additional Data characteristic is `FE2C1237`, per the spec's service-characteristic table. The Fast Pair characteristic matcher accepts both the Google vendor namespace and the Bluetooth base form, and skips the unassigned `0xFE2C1238` |
| `classic.rs` | BR/EDR discovery, pairing and transport over BlueZ D-Bus (`Adapter1.StartDiscovery`, `Device1.Pair`/`Connect` with explicit cancellation); object-path resolution |
| `hci.rs` | Raw HCI socket (Linux, root/CAP_NET_RAW): classic inquiry, connection creation, remote name, `HCI_Read_Encryption_Key_Size` (KNOB), event parsing, `L2capChannel`; **ACL data TX/RX** (`write_acl`/`read_acl`) so LMP can be *sent*, not just read; **fixed-CID / LE-address-type** L2CAP addressing (`connect_cid`) so the ATT and SMP channels are reachable; controller capability queries (supported commands, BR/EDR and LE feature bitmaps, LE buffer sizes) |
| `att.rs` | ATT/GATT wire codec (pure Rust, offline-testable): the full opcode table, **client-chosen MTU** exchange, Read By Group Type / Read By Type database walks, Read/Write requests, and the **Read Multiple Variable Request**. The request is `opcode(0x20) | handles…` with **no length octet** — the peer derives the count as `pdu_length / 2` (BlueZ `read_multiple_cb`), so a builder that inserted a "declared length" byte produced requests the peer read as two shifted handles. The CVE-2023-40129 primitive is therefore reached by the long **handle list** in [`build_read_multiple_variable_overflow_request`], not by a corrupt length field. Talking ATT directly (rather than through the kernel's GATT stack) is what makes a malformed request possible at all |
| `hidp.rs` | Classic Bluetooth HID (HIDP 1.1) transaction codec: SET/GET_REPORT, SET/GET_PROTOCOL, suspend/resume, with report-type and protocol-mode decoding; the BR/EDR counterpart to the LE HID-over-GATT path |
| `l2cap_ertm.rs` | L2CAP Enhanced Retransmission Mode codec: ERTM configuration request/response negotiation (MTU, flush timeout, transmit window, max transmit), the FCR header, SDU segmentation and reassembly. ERTM is what lets a sender push a LARGE SDU as a sequence of fragments — the primitive a heap-spray style attack needs |
| `sdp.rs` | Minimal native SDP client over L2CAP PSM 1 — `ServiceSearchAttribute` transaction, no `sdptool` dependency; **continuation-state aware**, so a peer's record set that spans several PDUs is fully retrieved instead of being silently truncated. The data-element codec follows the specification's type/size tables (Vol 3, Part A, Tables 1.1/1.2) — the previous type table decoded every element into the wrong shape, and three of the codec's own unit tests were failing on `main`. The profile classifiers (HID / A2DP / HFP) use the **Bluetooth SIG** assigned numbers, and the same classifiers are shared with the OBEX modules so a profile is recognised identically wherever it is met. |
| `obex.rs` | IrOBEX client: CONNECT / GET / PUT / DISCONNECT PDU builders, the RFCOMM transport, and the peer's `MaxPacketSize` negotiation. The CONNECT body is exactly `version(1) \| flags(1) \| max packet(2)` per IrOBEX §3.1.1, optionally followed by a **Target** header (`0x46`) carrying the profile's IrOBEX target UUID (FTP, PBAP, IrMC-Sync) |
| `avdtp.rs` | AVDTP 1.3 signalling codec + stream helpers. The header is the specified two octets — `transaction label (7-4) \| packet type (3-2) \| message type (1-0)` then `RFA (7-6) \| signal id (5-0)` — and the service categories come from AVDTP §8.7 (Media Codec is `0x07`, not `0x02`). The media transport is a **second L2CAP channel on the signalling PSM (0x0019)** established after Open and before Start; there is no separate "AVDTP media" PSM — `0x001B` is AVCTP Browsing |
| `lmp.rs` | LMP and L2CAP wire codecs (pure Rust, offline-testable; parse functions never panic on malformed input) — used by KNOB/BIAS/BLUFFS/BrakTooth and the L2CAP probes |
| `ll.rs` | BLE link-layer packet codecs (advert PDUs, LL control) used by the SweynTooth/InjectaBLE engines; offline-testable |
| `btsnoop.rs` | btsnoop capture parser (Android HCI snoop / `btmon -w`): header + records; also extracts SMP Pairing Confirm/Random PDUs |
| `crypto_extra.rs` | Shared crypto: AES-CMAC (RFC 4493 over the `aes` crate), `s1`/`ah`, and the SMP `c1` confirm generator for the TK cracker |
| `inventory.rs` | Persistent device inventory — JSON under `~/.rustsploit/bluetooth_inventory.json`; every record carries the classification hints the attack matrix keys off, plus RSSI, class-of-device, the Fast Pair flags and the manufacturer/service payload maps. Every field carries a serde default, so an inventory written by an older build still loads instead of being discarded. It also stores what **attacks** learned: `observed` (device facts derived from probe findings), `open_psms`, `sdp_channels`, and an `attack_log` (module / timestamp / verdict) — the first two fields were what let the chain resume and the last is how it does |
| `matrix.rs` | Attack matrix: device class tag → ordered module recommendations (recon → probes → exploits); consumed by `blueforge` and by the attack chain. The rows are **remote-device classes only** — a local-radio module (`hid_gatt_server`, `airoha_rce`) or a probe outcome (`l2cap-config-anomaly`) is not a device class and has no row. `selecting_classes(module)` exposes which class tags select a module: the chain uses it to keep a BR/EDR exploit off a LE-only device, which `TargetKind::Radio` cannot do because both transports share that variant |
| `chain.rs` | The attack chain engine — the feedback loop that turns `matrix.rs` from a printout into a run. Plans recon → probe → exploit → creds, converts each probe's findings into outcome tags over an outcome row table, gates on the local radio's capability report, persists a verdict per step, and skips steps that already succeeded on resume |

---

## Device classification tags

`blueforge`, the inventory and the attack matrix all key on the same class
tags, produced by `BtDevice::classes()`. A tag is derived from the **advertised
service UUIDs** (and, where the spec says so, from the advertised payload) —
not from the Class-of-Device, which BlueZ only publishes for BR/EDR peers and
which is `None` for every LE device.

| Tag | Derived from | SIG / company ID |
|-----|--------------|------------------|
| `le` / `classic` | transport the device was seen on | — |
| `fastpair` | any evidence of the Fast Pair protocol — a model ID, an account-key filter, the service itself, or pairing mode | `0xFE2C` / `0xFCF1` |
| `le-pairing-mode-observed` | the Fast Pair advert carried a **model ID** — pairing mode only. Steady state is excluded: those devices advertise precisely *not* to be paired with | `0xFE2C` |
| `hid` | HID service | `0x1812` (GATT) / `0x1124` (HIDP) |
| `gatt-server` | Generic Access service | `0x1800` |
| `mesh` | Mesh Proxy service (or Mesh Provisioning) | `0x1828` / `0x1827` |
| `a2dp` | Advanced Audio Distribution | `0x110A` (Source) / `0x110B` (Sink) / `0x110D` |
| `a2dp-sink` | the device is the **sink** | `0x110B` |
| `handsfree` | Hands-Free / Headset / Audio | `0x111E` / `0x111F` / `0x1108` / `0x1112` |
| `obex-paired` | Object Push / File Transfer / Sync / Phonebook | `0x1105` / `0x1106` / `0x1104` / `0x112E` / `0x112F` / `0x1130` |
| `classic-bnep-reachable` | BNEP / Personal Area / Group Network | `0x000F` / `0x1115` / `0x1116` / `0x1117` |
| `apple-findmy` / `ibeacon` / `apple-continuity` | Apple manufacturer data subtype | company `0x004C` |
| `microsoft-swift-pair` | Microsoft manufacturer data | company `0x0006` |

Two details that bite in practice:

- **UUID form.** BlueZ publishes `Device1.UUIDs` in the full 128-bit form
  (`00001812-0000-1000-8000-00805f9b34fb`) while SDP records, operator input
  and the GATT world use the bare 16-bit form (`1812`). `uuid_short()`
  normalises both to the same `u16`; without it the `obex-paired` and
  `handsfree` tags could never fire from a Classic scan.
- **Role comes from the UUID, not the CoD.** A phone acting as an A2DP
  *Source* is not an AVDTP-hijack target. `a2dp-sink` is therefore derived
  from `0x110B` specifically, and the audio/video CoD major class is only a
  fallback for the generic `a2dp` tag.

---

## Module catalog

### Scanners (`Category::Scanners`)

| Path | Name | Summary |
|------|------|---------|
| `scanners/bluetooth/ble_scan` | BLE Scan & Classifier | LE reconnaissance: scans the selected adapter, classifies every advertisement (Fast Pair 0xFE2C/0xFCF1, Apple Find My, iBeacon, Microsoft Swift Pair, Mesh Proxy, HID-over-GATT) and persists devices into the engagement inventory. Prints the signal strength, the advertised UUIDs and the raw manufacturer/service payload, then feeds the blueforge attack matrix. Classification feeds the blueforge attack matrix. |
| `scanners/bluetooth/gatt_enumerate` | GATT Enumerator | Connects to a BLE target and dumps its full GATT surface: services, characteristics, properties and handles. Performs safe bounded reads of every readable characteristic and flags writable ones — the write surface BLESA/whisper-class exploits abuse. Scans on demand when the peer is not already known, so it works as a standalone command. |
| `scanners/bluetooth/classic_scan` | Classic (BR/EDR) Scanner + SDP | Runs a BlueZ discovery window (D-Bus) and/or raw HCI inquiry, resolves friendly names, optionally browses each target's SDP records natively over L2CAP PSM 1 (SPP/A2DP/HID/…). Feeds the classic attack chain (KNOB/BIAS/BLUFFS/L2CAP). Requires Linux + BR/EDR adapter; SDP browsing needs root. |
| `scanners/bluetooth/controller_info` | Controller Capability Enumerator | Queries the **local** controller for its supported HCI command bitmap, BR/EDR and LE feature bitmaps and LE buffer sizes, then reports which attack primitives the radio can actually service — LMP injection, LE Extended Advertising, encrypted-link creation. Tells the operator up front which chains are reachable on this host. No target: it probes the local radio. Needs root or CAP_NET_RAW. |

### Exploits (`Category::Exploits`)

| Path | Name | CVE(s) | Summary |
|------|------|--------|---------|
| `exploits/bluetooth/blueforge` | Blueforge — Bluetooth Framework Umbrella | — | Interactive umbrella console: unified discovery (BLE + Classic), persistent inventory, classification, and the attack matrix driving every Bluetooth module against each target. REPL commands: `scan`, `list`, `info <mac>`, `select <mac>`, `matrix`, `chain`, `run <module>`, `clear`, `help`. |
| `exploits/bluetooth/attack_chain` | Bluetooth Attack Chain | — | Runs the recommended chain against one device with feedback: recon (SDP browse forced on to fill the class tags) → surface probes → outcome-driven exploit selection → credential recovery. Each step's findings feed the next step's plan, so a probe that observes an open BNEP PSM or a sub-minimum encryption key size actually reaches BlueBorne / CTKD instead of waiting for an operator to read the console. Resumable; destructive payloads opt-in. |
| `exploits/bluetooth/wpair` | WPair — Fast Pair Exploit (WhisperPair) | CVE-2025-36911 | Interactive Fast Pair pairing-mode-bypass: discovers Fast Pair accessories (0xFE2C), performs the secp256r1 ECDH Key-Based Pairing handshake against the Anti-Spoofing key to force-pair out of pairing mode, with nonce-replay and invalid-curve conformance tests. Commands: `scan`, `info`, `exploit`, `exploitall`, `testall`, `nonce`, `curve`, `pair`, `rename`, `switch`, `harvest`. |
| `exploits/bluetooth/knob_probe` | KNOB — Key Entropy Probe | CVE-2019-9506 | Completes a Classic ACL connection and reads negotiated link-key entropy via `HCI_Read_Encryption_Key_Size`. Links pairing with key sizes below 7 bytes accept the KNOB LMP entropy downgrade — an active MITM can brute-force the key. Requires Linux + root. |
| `exploits/bluetooth/bias` | BIAS — Impersonation Analysis | CVE-2020-10135 | Live mode (raw HCI, root): authenticates and classifies the resulting link-key type — unauthenticated keys where authenticated bonds are expected indicate BIAS exposure. Capture mode (`setg bt_capture=…`): parses an HCI snoop log for link-key/encryption downgrades. Detection plane; full MITM needs a second radio. |
| `exploits/bluetooth/bluffs` | BLUFFS — Session Key Analysis | CVE-2023-24023 | Analyzes btsnoop captures for reused L2CAP signalling nonces, missing connection-id binding, and key-agreement without MITM protection. Feeds the offline portion of BLUFFS; the active relay requires a second radio. |
| `exploits/bluetooth/ctkd_probe` | BLURtooth — CTKD Probe | CVE-2020-15802 | Cross-Transport Key Derivation exposure: enumerates a dual-mode device's transports, pairing state and profile surface via BlueZ and reports whether both transports are bonded with weaker-transport indicators (key overwrite via the weaker transport). |
| `exploits/bluetooth/ble_reconn_spoof` | BLESA — Reconnection Spoofing Probe | CVE-2020-9770 | Tests whether a BLE device accepts unauthenticated writes after reconnection (BLESA: reconnected clients fail to re-verify the server, servers fail to enforce security levels). Probes writable characteristics without bonding and watches advertising for reconnection windows. |
| `exploits/bluetooth/invalid_curve` | Invalid Curve Probe — CVE-2018-5383 class | CVE-2018-5383 | Point-validation weakness: sends the order-5 invalid-curve point inside the Fast Pair Key-Based Pairing payload, once per candidate session key the Provider could derive from it (acceptance of any = no ECDH point validation), and generates malformed SMP Pairing Public Key PDUs for offline curve-membership verification. Shares the engine behind wpair §4.5. Because every candidate is enumerated, a negative result is meaningful evidence — the previous probe corrupted a valid point and encrypted under an unrelated key, so silence could not distinguish "rejected" from "accepted and undecryptable" |
| `exploits/bluetooth/bleedingbit` | BleedingBit — TI CC2640 Probe | CVE-2018-7080, CVE-2018-16986 | Detects TI OTA service adverts (unauthenticated OTA code load) on CC2640-series radios (LED fixtures, medical devices); can flood crafted TI vendor adverts (RCE via advert length overflow) — opt-in via `bleedingbit_flood=1`. |
| `exploits/bluetooth/blueborne_l2cap` | BlueBorne BNEP Probe | CVE-2017-0781, CVE-2017-0785 | Phase 1 fingerprints BNEP reachability; Phase 2 (`blueborne_payload=1`) sends a crafted BNEP Setup Connection Request with oversized UUID/extension lengths — vulnerable stacks (Android 4.4.4–7.0, ancient Linux) crash or drop the link. **Active crash PoC — destructive.** |
| `exploits/bluetooth/bluefrag` | BlueFrag — Android L2CAP PoC | CVE-2020-0022 | L2CAP first-fragment length confusion on Android 8.x/9.x: a Basic Mode frame whose declared length exceeds the first ACL fragment triggers an out-of-bounds write — remote crash on most builds, RCE-class on 8.0–8.1. Active PoC via `bluefrag_payload=1`. **Payload mode is destructive.** |
| `exploits/bluetooth/bleedingtooth` | BleedingTooth — BlueZ Probe | CVE-2020-12351, CVE-2020-12352, CVE-2020-24490 | Probes Linux BlueZ for type confusion via L2CAP config (remote kernel DoS), A2MP info leak, and extended-advertising HCI event overflow; sends a malformed Configuration Request with a zero-length MTU option and observes the link. |
| `exploits/bluetooth/injectable` | InjectaBLE — Connection Injection Analysis | CVE-2021-31615 | btsnoop analysis: reconstructs LE connection establishment, measures the CONNECT_IND → encryption-setup window and flags connections whose early state accepts injected LL control traffic. Active injection needs a real-time LL-capable radio; corpus + indicators are exported. |
| `exploits/bluetooth/mode_confusion` | Pairing Method Downgrade Probe | CVE-2020-10134, CVE-2020-25836/-25837 | Drives the SSP pairing exchange with NoInputNoOutput IO capability and MITM protection off; devices completing Just-Works or legacy PIN pairing where a protected method was expected are exposed to pairing-mode confusion / downgrade impersonation. |
| `exploits/bluetooth/passkey_impersonation` | Passkey Entry Impersonation Probe | CVE-2021-37577 | Exercises the BR/EDR passkey-entry path: opens an ACL link, answers the IO-capability exchange keyboard-only and replies to the passkey request with the dictionary value (`bt_passkey`). Single-guessable passkeys = passkey-entry impersonation exposure. |
| `exploits/bluetooth/mesh_authvalue` | Mesh AuthValue Probe | CVE-2020-26559 | Scans for Mesh Proxy / Mesh Provisioning beacons (0x1828 / 0x1827 — the beacon rides in the **service data**, not in manufacturer data), extracts device UUIDs + OOB info, then runs an offline confirmation-value dictionary attack against a capture's provisioning random/confirm pair. Weak/absent AuthValues let an attacker complete provisioning. |
| `exploits/bluetooth/hid_injection` | Bluetooth HID Injection | CVE-2023-45866 | Emulates a Bluetooth keyboard against hosts that accept unauthenticated HID pairing and auto-trust input devices: advertises HID-over-GATT (0x1812) via raw HCI and injects keystrokes through `uhid` once a host subscribes. Fixed benign `RUSTSPLOIT` marker payload. Test your own hosts only. |
| `exploits/bluetooth/l2cap_probe` | L2CAP Surface Probe | — | Enumerates reachable L2CAP PSMs on a Classic target (SDP, RFCOMM, HID, AVDTP, AVCTP Browsing, BNEP + dynamic range) and fingerprints the stack from accept/refuse/security-block behaviour — the entry surface for BlueBorne/BlueFrag-class attacks. The PSM sweep runs in parallel batches, so it completes well inside the per-target deadline instead of timing out on a peer that does not answer. |
| `exploits/bluetooth/braktooth` | BrakTooth — LMP/L2CAP Fuzzer | — (BrakTooth toolkit) | Generates the BrakTooth LMP fuzz corpus (host-connection floods, malformed extended-features, AES-CFB, truncated PDUs) and drives an L2CAP signalling fuzzer against reachable PSMs. Air-level LMP injection needs a vendor-capable controller. **Fuzzing is destructive.** |
| `exploits/bluetooth/sweyntooth` | SweynTooth — BLE LL DoS Engine | — | Generates the SweynTooth LL control corpus (LL_PING floods, malformed DLE negotiation, degenerate connection-update, all-zero channel-map PDUs) for export to nRF52/ESP32-class radios. DTM mode (`sweyntooth_dtm=1`, root) exercises the **local** controller directly. |
| `exploits/bluetooth/fp_rogue_beacon` | Fast Pair Rogue Beacon | — | Advertises a spoofed Google Fast Pair provider (0xFE2C) with an operator-chosen model ID (pairing-mode or SteadyState/account-key-filter form) and counts any Seeker that connects to the lure. For lure research, client fingerprinting and pairing DoS. |
| `exploits/bluetooth/blueborne_full` | BlueBorne — BNEP Full Vector Set | CVE-2017-0781, CVE-2017-0784 | Sends the full set of malformed BNEP setup vectors over PSM 0x000F rather than the single probe in `blueborne_l2cap` — a wider crash surface for the same underlying BNEP parser bug. |
| `exploits/bluetooth/bleedingtooth_full` | BleedingTooth — Full | CVE-2020-24490 | Extends `bleedingtooth` with the A2MP information-leak probe and the extended-advertising HCI event overflow (opcode 0x2037). |
| `exploits/bluetooth/smp_invalid_curve` | SMP Invalid Curve — LE SC Probe | CVE-2018-5383 | Sends a malformed SMP Pairing Public Key on the fixed SMP CID 0x0006 to check whether the peer validates the curve point. |
| `exploits/bluetooth/avdtp_hijack` | AVDTP Hijack — A2DP Stream Injector | CVE-2017-0785 (class) | Discovers, negotiates, opens and starts an AVDTP stream, then injects frames into it — the classic "play a sound on someone else's phone" primitive. The transport channel is opened between Open and Start, as AVDTP requires. |
| `exploits/bluetooth/carwhisperer` | CarWhisperer — HFP Audio Injector | CVE-2017-0785 (class) | Drives the HFP AT command set (VGS/VGM/ATA/CHUP/VTS) over RFCOMM to inject calls and audio into a hands-free device. |
| `exploits/bluetooth/bluebug_obex` | BlueBug — OBEX-FTP Probe | CVE-2005-0480, CVE-2004-0360 | OBEX PUT over RFCOMM to write a file to a phone that never paired — the original OBEX pairing-bypass. Resolves the OBEX profile from the peer's advertised service class (Object Push 0x1105 / File Transfer 0x1106 / Sync 0x1104) and announces the matching IrOBEX Target UUID in the CONNECT request. |
| `exploits/bluetooth/bluesnarf_obex` | BlueSnarf — OBEX-FTP / PBAP Exfil | CVE-2017-0732 | Lists and pulls files over OBEX, and reads the phonebook over PBAP. Same profile resolution and IrOBEX Target header as `bluebug_obex`. |
| `exploits/bluetooth/hid_gatt_server` | HID-over-GATT — Report Map Peripheral | CVE-2023-45866 | Advertises a rogue HIDoGATT server with a real report map, so a host that auto-trusts HID devices pairs with it. |
| `exploits/bluetooth/findmy_clone` | Find My Clone — Rogue Find My Advertiser | — | Forges an Apple Find My advertisement, so a real AirTag owner is lured to the operator's location. |
| `exploits/bluetooth/airoha_rce` | Airoha RCE — Vendor Diag Probe | CVE-2024-47875, CVE-2024-21743 | Airoha/MediaTek vendor HCI diagnostics (OGF 0x3F): firmware-version read and an opt-in vendor write-memory. |
| `exploits/bluetooth/lmp_injector` | LMP Injector — Active ACL-Level LMP Probing | CVE-2019-9506, CVE-2020-10135 | Opens a real ACL link and **writes** LMP PDUs onto it — the primitive every air-level BR/EDR attack needs, and the piece the framework previously lacked because the HCI socket discarded ACL packets. Sends `LMP_features_req_ext` (the BIAS signal: the answer differs between an authenticated and an unauthenticated link) and, opt-in via `setg lmp_keysize_probe=1`, `LMP_encryption_key_size_req` with a 1-byte key size (the KNOB entropy downgrade). |
| `exploits/bluetooth/hidp_classic` | Classic HID (HIDP) Surface Probe | — | Opens the **classic** HID control channel (PSM 0x0011) — the BR/EDR transport that the LE HID-over-GATT path does not cover — and interrogates the peer with GET_PROTOCOL and GET_REPORT. Read-only: it never sends SET_REPORT, so nothing is injected. |
| `exploits/bluetooth/gatt_att_prober` | ATT GATT Prober (MTU control + malformed Read Multiple Variable) | CVE-2023-40129 | Speaks ATT **directly** over L2CAP (PSM 0x001F over BR/EDR, fixed CID 0x0004 over LE) instead of going through the kernel's GATT stack, which means a client-chosen MTU and a malformed request are both possible. The probe sends a `Read Multiple Variable Request` whose length field disagrees with the number of handles supplied — the integer-underflow primitive behind the Android Fluoride GATT bug. Reachability only by default; the crashing variant is opt-in via `setg gatt_underflow_payload=1`. |

### Credentials (`Category::Creds`)

| Path | Name | Summary |
|------|------|---------|
| `creds/bluetooth/classic_pin` | Classic Legacy PIN Bruteforce | Dictionary attack on Classic legacy pairing: opens an ACL link, answers each `PIN_Code_Request` with the next candidate from `pin_wordlist` (default: 4–6 digit PINs such as `0000`/`1234`) and watches for `Link_Key_Notification` vs `Authentication_Failure`. Requires Linux + root. |
| `creds/bluetooth/le_legacy_crack` | LE Legacy Pairing TK Cracker | Offline dictionary attack on the LE legacy-pairing Temporal Key: parses a btsnoop capture, extracts SMP Pairing Confirm/Random + Pres/Preq/address bytes and recomputes the spec confirm `c1 = e(TK, e(TK, r ⊕ p1) ⊕ p2)` (`p1 = pres||preq||rat||iat`, `p2 = 0³²||ia||ra`, Vol 3 Part H §2.9.2.4) for every candidate TK (6-digit passkeys by default, `tk_wordlist` for custom lists). Pure offline crypto — no radio. |

---

## Global options (`setg`)

Bluetooth reads its inputs through the global options with the fixed
precedence `custom_prompts` → run-context target → global options → stdin.
All keys below live in the free-form `setg` store persisted to
`~/.rustsploit/global_options.json`.

| Key | Consumer(s) | Example | Notes |
|-----|-------------|---------|-------|
| `adapter` | every btleplug/HCI radio module (via `adapter::adapter_index`) | `setg adapter 1` | 0-based index; alias `wpair_adapter`; default 0 |
| `scan_secs` | `ble_scan`, `classic_scan`, blueforge scans | `setg scan_secs 30` | default 15, clamped 3–300 |
| `target_mac` | all targeted modules (via `resolve_target_mac`) | `setg target_mac AA:BB:CC:DD:EE:FF` | also settable per-run via `set target AA:BB:CC:DD:EE:FF` (a device address is a valid target — see [Targeting](#targeting--a-bluetooth-module-has-no-ip-address)) |
| `model_id` | `wpair` | `setg model_id 0x0582FD` | hex by convention; bare hex/decimal accepted; malformed values are warned, never ignored silently |
| `antispoofing_key` | `wpair` (via `fastpair/db`) | `setg antispoofing_key <base64>` | overrides DB/metadata lookup of the provider's Anti-Spoofing public key |
| `gfp_metadata_url` | `wpair` (via `fastpair/db`) | `setg gfp_metadata_url https://…/?ids={}` | metadata-fetch template for model-ID → key resolution |
| `gfp_api_key` | `wpair` (via `fastpair/db`) | `setg gfp_api_key <key>` | API key for the metadata endpoint |
| `wpair_retries` | every btleplug GATT connect (via `gatt_client`) | `setg wpair_retries 5` | default 3 |
| `wpair_retry_ms` | every btleplug GATT connect (via `gatt_client`) | `setg wpair_retry_ms 800` | default 400 |
| `wpair_harvest_delay_ms` | `wpair` (harvest step) | `setg wpair_harvest_delay_ms 500` | delay between harvest writes |
| `rogue_model_id` | `fp_rogue_beacon` | `setg rogue_model_id 0x00070E` | 3-byte model ID advertised by the lure |
| `rogue_steady` | `fp_rogue_beacon` | `setg rogue_steady 1` | SteadyState (account-key filter) advert form |
| `bleedingbit_flood` | `bleedingbit` | `setg bleedingbit_flood 1` | enables the CVE-2018-16986 crafted-advert flood (active/destructive) |
| `blueborne_payload` | `blueborne_l2cap` | `setg blueborne_payload 1` | enables Phase 2 malformed BNEP payload (active crash PoC) |
| `bluefrag_payload` | `bluefrag` | `setg bluefrag_payload 1` | enables the active OOB-write PoC frame |
| `bt_capture` | `bias` (capture mode), `bluffs`, `injectable`, `le_legacy_crack` | `setg bt_capture /tmp/hci_snoop.btsnoop` | path to a btsnoop/`btmon -w` capture |
| `bt_passkey` | `passkey_impersonation` | `setg bt_passkey 123456` | passkey guessed during entry; default `123456` |
| `pin_wordlist` | `classic_pin` | `setg pin_wordlist /usr/share/wordlists/pins.txt` | default: built-in 4–6 digit list |
| `tk_wordlist` | `le_legacy_crack` | `setg tk_wordlist /usr/share/wordlists/tks.txt` | default: 6-digit passkey space |
| `mesh_capture` | `mesh_authvalue` | `setg mesh_capture /tmp/provision.btsnoop` | capture holding provisioning random/confirm pair |
| `mesh_authwordlist` | `mesh_authvalue` | `setg mesh_authwordlist /tmp/authvalues.txt` | AuthValue candidate list |
| `sdp_browse` | `classic_scan` | `setg sdp_browse 1` | enables native SDP browsing (root) |
| `sweyntooth_dtm` | `sweyntooth` | `setg sweyntooth_dtm 1` | DTM mode against the local controller (root) |
| `gatt_att_mtu` | `gatt_att_prober` | `setg gatt_att_mtu 517` | client-chosen ATT MTU; bounds the peer's response buffer (default: the maximum, 517) |
| `gatt_underflow_payload` | `gatt_att_prober` | `setg gatt_underflow_payload 1` | sends the crashing variant of the malformed Read Multiple Variable Request (destructive) |
| `gatt_write_handle` | `gatt_att_prober` | `setg gatt_write_handle 0x0021` | attribute handle for the optional single-attribute write (decimal or `0x`-prefixed hex) |
| `gatt_write_value` | `gatt_att_prober` | `setg gatt_write_value deadbeef` | hex payload for that write; the module refuses an empty or non-hex value |
| `gatt_write_no_response` | `gatt_att_prober` | `setg gatt_write_no_response 1` | use the ATT Write Command (0x52) instead of the Write Request (0x12) |
| `bluebug_channel` | `bluebug_obex` | `setg bluebug_channel 3` | OBEX/RFCOMM channel to target on the phone |
| `bt_obex_payload` | `bluebug_obex` | `setg bt_obex_payload /tmp/x.txt` | file the OBEX PUT writes |
| `bluefrag_stage2` | `bluefrag` | `setg bluefrag_stage2 1` | enables the second-stage payload variant |
| `airoha_write_mem` | `airoha_rce` | `setg airoha_write_mem 1` | enables the vendor write-memory operation (destructive) |
| `airoha_target_addr` | `airoha_rce` | `setg airoha_target_addr 0x1234` | vendor memory address for the write |
| `ctkd_active` | `ctkd_probe` | `setg ctkd_active 1` | enables the active cross-transport key overwrite probe (destructive) |
| `lmp_keysize_probe` | `lmp_injector` | `setg lmp_keysize_probe 1` | sends the KNOB key-entropy downgrade (lowers the session's link-key entropy) |

---

## Quick starts

### 0) Run a whole chain (recommended entry point)

`blueforge` used to only *print* the recommended module order; the operator
then ran each module by hand. `chain` executes it:

```
use exploits/bluetooth/blueforge
run                       # enters the REPL
scan
select AA:BB:CC:DD:EE:FF
chain                     # recon → probes → outcome-driven exploits → creds
chain AA:BB:CC:DD:EE:FF   # chain one device without selecting it first
chain all                 # every device the session has seen
chain --fresh             # ignore attack history and re-run everything
```

Or drive the same chain from the shell/CLI/API/MCP without a REPL:

```
use exploits/bluetooth/attack_chain ; run -t AA:BB:CC:DD:EE:FF
```

#### What a chain does that a run of one module does not

| Gap it closes | How |
|---|---|
| Class tags collapse without SDP browsing | Recon forces `sdp_browse 1` for the duration of the chain (then restores your setting), so `uuids` is populated and `obex-paired`/`handsfree`/`classic-bnep-reachable`/`a2dp*` are reachable — otherwise a Classic device is tagged `["classic"]` and only the generic BR/EDR chain applies |
| Probe outcomes never became tags | A probe's *findings* are converted into device facts: an open BNEP PSM from `l2cap_probe` becomes `bnep-open`, a sub-7-byte key size from `knob_probe` becomes `knob-key-size`, writable GATT characteristics from `gatt_enumerate` become `gatt-writable`. Those facts select the exploit that follows |
| `controller_info` was never consulted | The chain probes the local radio first and gates the LMP-injection half on it, instead of letting `lmp_injector` discover the limitation by failing |
| Attack history was never recorded | `inventory::record_attack` had zero callers, so `attacks_attempted` was always empty. A chain now stamps a verdict per module, and a re-run skips steps that already succeeded |
| Wrong transport | `Capabilities::target_kind` is `Radio` for *both* BR/EDR and LE, so a BNEP frame could be handed to a LE-only device. A chain asks whether the device carries the class tag that selected the module instead |

Every step is an existing registered module dispatched by its canonical path —
a chain never invents an attack.

Interactive modules (`wpair`) are reported, not dispatched: they own your
stdin. Destructive payloads (`blueborne_l2cap`, `bluefrag`, `braktooth`,
`blueborne_full`) require `setg bt_chain_destructive 1`.

| Option | Default | Effect |
|---|---|---|
| `bt_chain_resume` | on | Skip steps that already succeeded on this device in a previous run. `0` re-runs everything |
| `bt_chain_destructive` | off | Enable crash/payload PoC steps |
| `sdp_browse` | restored | Forced on for a Classic chain, then restored |

### 1) Blueforge umbrella session

```
setg adapter 0
setg scan_secs 30
use exploits/bluetooth/blueforge
run                      # enters the REPL
scan                     # unified BLE + Classic discovery, inventory + classification
list                     # known devices
info AA:BB:CC:DD:EE:FF   # per-device class tags + inventory record
select AA:BB:CC:DD:EE:FF
matrix                   # recommended module order for the selected device
run exploits/bluetooth/knob_probe
```

### 2) WPair (Fast Pair / WhisperPair) session

```
use exploits/bluetooth/wpair
run                       # interactive REPL
scan                      # discover Fast Pair providers (0xFE2C)
info <mac>                # model lookup via the COSIC dataset
exploit <mac>             # Key-Based Pairing handshake vs Anti-Spoofing key
nonce                     # nonce-reuse / replay conformance test
curve                     # invalid-curve (point validation) conformance test
harvest                   # post-pairing harvest (see wpair_harvest_delay_ms)
```

Key options: `model_id`, `antispoofing_key`, `gfp_metadata_url`, `gfp_api_key`.

### 3) Classic chain (recon → surface → entropy)

```
use scanners/bluetooth/classic_scan
setg sdp_browse 1
run -t AA:BB:CC:DD:EE:FF          # discovery + names + SDP records (root)

use exploits/bluetooth/l2cap_probe
run -t AA:BB:CC:DD:EE:FF          # reachable PSms + stack fingerprint

use exploits/bluetooth/knob_probe
run -t AA:BB:CC:DD:EE:FF          # HCI_Read_Encryption_Key_Size; key < 7 bytes = KNOB exposure
```

Follow-ups: `bias` (live link-key classification), `mode_confusion`, `passkey_impersonation`,
`ctkd_probe`.

### 4) Offline capture analysis (no radio)

Grab an HCI snoop capture (Android developer options → Bluetooth HCI snoop
log, or `btmon -w`), then:

```
setg bt_capture /path/to/capture.btsnoop
use exploits/bluetooth/bias ; run            # link-key / encryption downgrade indicators
use exploits/bluetooth/bluffs                # session-key negotiation weaknesses (CVE-2023-24023)
use exploits/bluetooth/injectable            # InjectaBLE injectability window (CVE-2021-31615)
use creds/bluetooth/le_legacy_crack          # offline TK dictionary attack (c1 recomputation)
```

---

## Ethics & legal

Rustsploit is intended for **authorized security testing and research only**.
Always obtain explicit written permission before targeting any system or
device you do not own.

Some Bluetooth modules are **destructive by design** — they send malformed
traffic that crashes or permanently disrupts the target. These must only ever
run against devices you own or are explicitly authorized to test:

- `exploits/bluetooth/blueborne_l2cap` with `blueborne_payload=1` (crash PoC)
- `exploits/bluetooth/bluefrag` with `bluefrag_payload=1` (OOB-write PoC — RCE-class payload on some builds)
- `exploits/bluetooth/braktooth` fuzzing (LMP/L2CAP storm)
- `sweyntooth` DTM mode (`sweyntooth_dtm=1`)

Active third-party-device effects also apply to `bleedingbit` with
`bleedingbit_flood=1` and `hid_injection` (keystroke injection — test your own
hosts only). Passive scanners and offline capture analyzers are non-destructive.

**No liability**: the authors accept no responsibility for misuse or damage.