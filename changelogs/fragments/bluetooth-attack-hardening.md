# Bluetooth attacks: the wire formats now match the stack that answers

The Bluetooth attack surface was audited against the authoritative sources —
BlueZ's own `profiles/audio/avdtp.c`, Wireshark's `packet-btavdtp.c`, the
Bluetooth SIG assigned-numbers tables, the Google Fast Pair specification and
its published crypto test vectors — and then run against the BLE peers that
are actually in range. A large share of the attack primitives were sending
bytes no implementation would accept, and several were reporting results the
evidence did not support.

## Four attack paths could not talk to a peer

- **AVDTP signalling was mis-framed in every field.** The header builder put
  two bits of the *signal identifier* where the *message type* belongs and
  shifted the identifier across both octets, so a peer read every frame as the
  wrong message type and the wrong signal. The message-type constants were
  themselves the packet-type codes (`ACCEPT = 1`, `REJECT = 2` where the spec
  is `2` and `3`), so a response could never be recognised as one.
  GetCapabilities sent a 2-byte payload where the spec's `seid_req` is 1 byte,
  and SetConfiguration/Open/Start all set the ACP-SEID reserved bits — strict
  peers answer `BAD_ACP_SEID`. The service-category table had the Media Codec
  at `0x02` (it is `0x07`), so a configuration offered a *Reporting* capability
  where the peer expected a codec. The media transport is now opened after
  Open and before Start, which is when BlueZ's `avdtp_open_resp` wants it.
- **The ATT `Read Multiple Variable Request` carried a length field that does
  not exist.** Opcode `0x20` is `opcode | handle | handle | …`; BlueZ
  (`read_multiple_cb`) derives the count as `pdu_length / 2`. The inserted
  byte shifted every request by one, so `[0x0001, 0x0002]` was read as
  `0x0102`/`0x0200` and the `0xFF` "destructive" variant was the low byte of
  the handle `0x01FF`. The CVE-2023-40129 primitive is reached instead by a
  full-MTU **handle list**.
- **Fast Pair AES-CTR put the nonce in the wrong half of the counter block.**
  The specification is `concat((uint8) i, 0x00000000000000, nonce)`; the
  builder used `[i] || nonce || 0x00*7`. The HMAC stayed valid over the
  ciphertext, so a personalized-name write looked correct and the Provider
  decrypted it to garbage. Pinned to Google's published vector.
- **Fast Pair's Key-Based Pairing request was the wrong shape.** The flags are
  numbered from the **MSB** (`0x40` initiate bonding, `0x20` notify name,
  `0x10` retroaccount key, `0x08` BLE Device), not from the LSB: the module's
  `0x11` actually requested a retroactive account key. Bonding and
  retroaccount-key requests also carry the **Seeker's own BR/EDR address** in
  octets 8–13 — it was never written, so the first six salt bytes were the
  address. The response parser only accepted message type `0x02` and read its
  salt as a "provider name"; type `0x01` was discarded entirely.

## Three modules reported results the evidence did not support

- **An ATT Write Response is not Fast Pair acceptance.** It confirms only that
  the GATT write reached the characteristic — a conformant provider can
  acknowledge a write it cannot decrypt and then ignore it. `wpair` treated an
  ACK (and a timed-out request that never got a notification) as
  "VULNERABLE to WhisperPair", so any device with a writable KBP
  characteristic was flagged. Only a decrypted Fast Pair **response
  notification** is now a vulnerability; an accepted write is reported as a
  candidate.
- **`invalid_curve` could tell the operator neither that a point was accepted
  nor that it was rejected.** Its request was encrypted under a key unrelated to
  whatever secret the peer derived from the off-curve point, so a non-response
  meant either "rejected" or "accepted and undecryptable", and a response meant
  nothing because the peer could not decrypt the block. The probe now sends the
  KU Leuven reference **order-5 invalid-curve point**, once per candidate session
  key the peer could derive from it: the point is *off* secp256r1 and sits on the
  quadratic twist, so a peer with no point validation can derive only two
  distinct secrets and both are computed locally (a short-Weierstrass group law
  over p256's field, not a point type that would refuse to decode it). A response
  to any candidate now **proves** acceptance; no response at all is now evidence
  of rejection rather than a shrug.
- **A planted account key was claimed without verification.** A random
  passkey was written and the Provider's type-`0x03` passkey response was never
  read, so a bonding-required Provider ignored the Account Key while the module
  reported a foothold. The Provider's response is now awaited and
  `setg fp_passkey` supplies the real value.

## Fast Pair peers that were invisible are now found

Two live device classes were silently dropped:

- **A second Google service UUID.** `0xFCF1` is a Bluetooth SIG member UUID
  assigned to Google LLC (as `0xFE2C` is), and devices that advertise service
  data under it expose Google's Fast Pair GATT characteristics in the service
  of the same UUID. Filtering on `0xFE2C` alone made `wpair scan` report
  "No Fast Pair devices visible" with a provider one metre away.
- **Version-1 and 1-byte-salt service data.** The parser demanded the literal
  version octet `0x00` and a 2-byte salt. A JBL PartyBox Club 120 seen live
  advertises the steady-state shape with version `0x10` and another steady-state
  peer emits a 1-byte salt — exactly the WhisperPair targets the module exists
  to find. Both are now recognised as steady state, without inventing a model ID
  that the payload does not carry.

## Nearby peers rotate their address — and can now be re-acquired

Several devices in range re-generate their random address every few minutes:
the same peripheral was observed as `55:03:FD:33:D2:56`, `5D:96:A0:A0:BD:11`,
`71:F2:C7:AB:43:87` and `47:2C:0B:60:FD:7A`, each time with an identical
manufacturer payload. Targeting by MAC therefore stopped working within
minutes of a scan. `src/bluetooth/fingerprint.rs` derives a device identity
from the parts of an advert that survive an address change (advertised service
UUIDs, manufacturer data, service data), and `gatt_client::connect()` now
re-acquires the peer under whatever address it is using, reporting the change
instead of failing with "device not found among discovered peripherals".
Disable with `setg ble_fingerprint_reacquire off`.

## Two smaller behaviour changes

- **`le-pairing-mode-observed` no longer fires on steady-state Fast Pair
  devices.** Steady state means the device is advertising in order *not* to be
  paired with; the tag mis-tagged every Fast Pair headset and speaker in range.
- **`ble_reconn_spoof` skips the whole Fast Pair characteristic set** by UUID
  value. The old string-prefix match missed the canonical Bluetooth-base form
  (`0000fe2c-123X-…`), so the probe wrote into a Key-Based Pairing / Account Key
  characteristic — precisely the write it claimed to avoid.

New operator options: `setg kbp_seeker_addr <MAC>`, `setg fp_passkey <000000-999999>`,
`setg ble_fingerprint_reacquire off`.