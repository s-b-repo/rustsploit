# Bluetooth attack modules — ten new exploit modules (v0.8.0)

Ten new `bluetooth/*` modules expanding the radio attack surface (495 → 505
registered; 376 → 386 exploits). Every module follows the framework's
radio-target contract (`radio` registration, MAC target, no fan-out),
degrades honestly on non-Linux/non-root builds, and separates crash
consistency from verdicts — a dropped bearer counts as evidence only
when the bearern was live before the probe.

- `cve_2023_40129_read_multiple` — negotiates a large MTU, discovers real
  attribute handles, then floods `Read Multiple Variable` requests whose
  handle count drives the AOSP response-size `uint16_t` wrap
  (CVE-2023-40129). ATT bearer death = crash-consistent; live ATT error
  responses = patched/robust.
- `smp_justworks_downgrade` — initiates LE pairing as NoInputNoOutput /
  no-MITM; a victim that answers with Just Works auth requirements
  accepts silent unauthenticated bonding from radio range.
- `le_conn_exhaustion` — 60× ATT connect/MTU/disconnect churn; reports
  the count at which (3-consecutive) refusals begin, with transient
  flicker filtered out.
- `rfcomm_session_churn` — complete RFCOMM sessions (SABM/PN/DISC) to an
  SPP channel; DLCI/credit state exhaustion under churn.
- `avdtp_codec_crash` — AVDTP Discover then a SetConfiguration whose
  codec capability claims far more bytes than it carries; clean reject
  vs. signaling death, liveness verified by a well-formed Discover.
- `obex_get_crash` — after a well-formed OBEX CONNECT, GETs with lying
  Name-header lengths; OPP providers that trust wire lengths wedge.
  Liveness re-probed with a fresh CONNECT.
- `hid_unauth_pairing` — SDP browse for HID services then pairing-free
  HIDP connects (PSM 0x11/0x13); an unbonded HIDP channel answered with
  GET_PROTOCOL exposes the CVE-2023-45866 keystroke-injection surface.
- `gatt_long_write_overflow` — discovers a writable characteristic, then
  floods Prepare/Execute long writes totalling 8 KiB plus a huge offset;
  ATT errors = rejected cleanly, bearer death = overflow-consistent.
- `le_conn_param_abuse` — raw-HCI LE connection with three hostile
  connection-parameter updates (min interval + max latency, min
  supervision timeout); acceptance counts distinguish full from partial
  exposure.
- `mesh_provisioning_flood` — floods PB-GATT Mesh Provisioning Invite
  PDUs (0x1827/0x2ADB) with fresh device UUIDs; lockup is proven by a
  fresh reconnect failing afterwards.

Each module ships unit tests over its pure verdict classifier
(overflow/exhaustion/churn/codec/obex/hid/long-write/abuse/mesh
classification), plus wire-shape tests for the invite/prepare-builders.