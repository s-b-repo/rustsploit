//! btsnoop capture parsing (Android HCI snoop / `btmon -w` format).
//!
//! The BLUFFS / InjectaBLE analyzers and the LE legacy-pairing TK cracker all
//! consume captures in this format: header `btsnoop\0` + version + datalink,
//! then records `original_len | included_len | flags | drops | timestamp` +
//! packet. Datalink 1002 = HCI UART (H4), 1005 = Android internal — both put
//! HCI packets (0x02 ACL out, 0x04 event) in the record payload.

use anyhow::{Result, anyhow};

/// Datalink: HCI UART (H4).
pub const DATALINK_H4: u32 = 1002;
/// Datalink: Android internal logger.
pub const DATALINK_ANDROID: u32 = 1005;

/// HCI packet types as carried in H4 captures.
pub const HCI_ACL_PKT: u8 = 0x02;
pub const HCI_EVENT_PKT: u8 = 0x04;

/// One decoded capture record.
#[derive(Debug, Clone)]
pub struct BtsnoopRecord {
    /// Flags bit0: 0 = host→controller, 1 = controller→host.
    pub sent_by_host: bool,
    pub timestamp_us: u64,
    pub packet_type: u8,
    /// ACL handle (0 for events).
    pub conn_handle: u16,
    pub payload: Vec<u8>,
}

/// Result of a tolerant capture parse: the records that could be decoded
/// plus explicit signals for the ones that could not, so a truncated or
/// partially-corrupt capture is never silently indistinguishable from a
/// complete one.
#[derive(Debug, Clone)]
pub struct ParsedCapture {
    pub records: Vec<BtsnoopRecord>,
    /// True when the capture ended mid-record (short trailing header, a
    /// record whose declared length runs past the end of the buffer, or an
    /// ACL SDU whose fragments never completed).
    pub truncated: bool,
    /// Records that were present but dropped instead of being fabricated:
    /// ACL packets whose declared length exceeds the captured bytes,
    /// continuations with no preceding first fragment, abandoned partial
    /// SDUs, and unrecognised packet types.
    pub dropped_records: usize,
}

/// A partially reassembled multi-fragment ACL SDU (PB flag on the first
/// fragment says more fragments follow on this connection handle).
struct PendingFragment {
    expected: usize,
    buf: Vec<u8>,
    sent_by_host: bool,
    timestamp_us: u64,
}

/// Parse a full btsnoop file into records.
///
/// A capture that ends mid-record is an **error**, not a partial success:
/// analysis modules (BLUFFS, TK cracking) draw conclusions from the
/// *absence* of PDUs, so silently returning the prefix would fabricate a
/// negative finding out of a truncated file. Callers that prefer to work
/// with a prefix can use [`parse_capture`] and inspect `truncated`.
pub fn parse(data: &[u8]) -> Result<Vec<BtsnoopRecord>> {
    let parsed = parse_capture(data)?;
    if parsed.dropped_records > 0 {
        tracing::warn!(
            dropped = parsed.dropped_records,
            records = parsed.records.len(),
            "btsnoop parse dropped malformed record(s) instead of fabricating them"
        );
    }
    if parsed.truncated {
        return Err(anyhow!(
            "truncated btsnoop capture: {} record(s) recovered, {} dropped — the capture ends mid-record",
            parsed.records.len(),
            parsed.dropped_records
        ));
    }
    Ok(parsed.records)
}

/// Tolerant parse: returns every decodable record alongside explicit
/// `truncated` / `dropped_records` signals. ACL multi-fragment SDUs (PB
/// flag ≠ first-and-last) are reassembled per connection handle; a
/// continuation fragment is never misparsed as a fresh L2CAP header.
pub fn parse_capture(data: &[u8]) -> Result<ParsedCapture> {
    if data.len() < 16 || data.get(0..8) != Some(b"btsnoop\0".as_slice()) {
        return Err(anyhow!("not a btsnoop file (missing magic)"));
    }
    let version_bytes: [u8; 4] = data
        .get(8..12)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| anyhow!("btsnoop header too short for version"))?;
    let version = u32::from_be_bytes(version_bytes);
    if version != 1 {
        return Err(anyhow!("unsupported btsnoop version {version}"));
    }
    let datalink_bytes: [u8; 4] = data
        .get(12..16)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| anyhow!("btsnoop header too short for datalink"))?;
    let datalink = u32::from_be_bytes(datalink_bytes);
    if datalink != DATALINK_H4 && datalink != DATALINK_ANDROID {
        return Err(anyhow!(
            "unsupported btsnoop datalink {datalink} (expected H4={DATALINK_H4} or Android={DATALINK_ANDROID})"
        ));
    }
    let mut records = Vec::new();
    let mut dropped_records = 0usize;
    let mut truncated = false;
    // Key pending ACL reassembly by `(handle, sent_by_host)` so concurrent
    // Host→Controller and Controller→Host fragments on the same handle never mix.
    let mut pending: std::collections::HashMap<(u16, bool), PendingFragment> =
        std::collections::HashMap::new();
    let mut off = 16usize;
    while let Some(hdr_end) = off.checked_add(24)
        && hdr_end <= data.len()
    {
        let included = match data.get(off + 4..off + 8).and_then(|s| s.try_into().ok()) {
            Some(b) => match usize::try_from(u32::from_be_bytes(b)) {
                Ok(n) => n,
                Err(e) => {
                    tracing::debug!("btsnoop included_len overflows usize: {e}");
                    truncated = true;
                    break;
                }
            },
            None => {
                truncated = true;
                break;
            }
        };
        let flags = match data.get(off + 8..off + 12).and_then(|s| s.try_into().ok()) {
            Some(b) => u32::from_be_bytes(b),
            None => {
                truncated = true;
                break;
            }
        };
        let timestamp = match data.get(off + 16..off + 24).and_then(|s| s.try_into().ok()) {
            Some(b) => u64::from_be_bytes(b),
            None => {
                truncated = true;
                break;
            }
        };
        off = hdr_end;
        let Some(pkt_end) = off.checked_add(included) else {
            truncated = true;
            break;
        };
        if included == 0 || pkt_end > data.len() {
            truncated = true;
            break;
        }
        let pkt = match data.get(off..pkt_end) {
            Some(p) => p,
            None => {
                truncated = true;
                break;
            }
        };
        off = pkt_end;
        let sent_by_host = flags & 0x01 == 0;
        match pkt.first() {
            Some(&HCI_EVENT_PKT) => {
                records.push(BtsnoopRecord {
                    sent_by_host,
                    timestamp_us: timestamp,
                    packet_type: HCI_EVENT_PKT,
                    conn_handle: 0,
                    payload: pkt.get(1..).unwrap_or(&[]).to_vec(),
                });
            }
            Some(&HCI_ACL_PKT) => {
                if pkt.len() < 5 {
                    dropped_records += 1;
                    continue;
                }
                let handle_bytes: [u8; 2] = match pkt.get(1..3).and_then(|s| s.try_into().ok()) {
                    Some(b) => b,
                    None => {
                        dropped_records += 1;
                        continue;
                    }
                };
                let len_bytes: [u8; 2] = match pkt.get(3..5).and_then(|s| s.try_into().ok()) {
                    Some(b) => b,
                    None => {
                        dropped_records += 1;
                        continue;
                    }
                };
                let handle_flags = u16::from_le_bytes(handle_bytes);
                let handle = handle_flags & 0x0FFF;
                // Bluetooth Core Spec Vol 4 Part E §5.4.2:
                // PB = 0b00 (first non-auto-flushable) or 0b10 (first auto-flushable,
                // used by ALL Controller→Host first fragments) starts an L2CAP SDU
                // whose total length is `4 + l2cap_length`.
                // PB = 0b01 is a continuing fragment.
                // `declared` (Data_Total_Length) is ALWAYS this single HCI fragment's length.
                let pb = (handle_flags >> 12) & 0x03;
                let declared = usize::from(u16::from_le_bytes(len_bytes));
                let raw_frag = pkt.get(5..).unwrap_or(&[]);
                let Some(fragment) = raw_frag.get(..declared) else {
                    dropped_records += 1;
                    continue;
                };
                if declared == 0 {
                    dropped_records += 1;
                    continue;
                }
                let key = (handle, sent_by_host);
                if pb == 0x01 {
                    // Continuation fragment: raw SDU bytes, no L2CAP header.
                    match pending.remove(&key) {
                        None => {
                            dropped_records += 1;
                        }
                        Some(mut partial) => {
                            let space = partial.expected.saturating_sub(partial.buf.len());
                            if fragment.len() > space {
                                dropped_records += 1;
                            } else {
                                partial.buf.extend_from_slice(fragment);
                                if partial.buf.len() >= partial.expected {
                                    records.push(BtsnoopRecord {
                                        sent_by_host: partial.sent_by_host,
                                        timestamp_us: partial.timestamp_us,
                                        packet_type: HCI_ACL_PKT,
                                        conn_handle: handle,
                                        payload: partial.buf,
                                    });
                                } else {
                                    pending.insert(key, partial);
                                }
                            }
                        }
                    }
                } else if pb == 0x00 || pb == 0x02 {
                    if pending.remove(&key).is_some() {
                        dropped_records += 1;
                    }
                    // First fragment must contain at least the 4-byte L2CAP header
                    // (`length: u16 LE | cid: u16 LE`) to know the full SDU length.
                    let (Some(&l0), Some(&l1)) = (fragment.first(), fragment.get(1)) else {
                        dropped_records += 1;
                        continue;
                    };
                    let l2cap_expected =
                        4usize.saturating_add(usize::from(u16::from_le_bytes([l0, l1])));
                    if fragment.len() > l2cap_expected {
                        dropped_records += 1;
                    } else if fragment.len() == l2cap_expected {
                        records.push(BtsnoopRecord {
                            sent_by_host,
                            timestamp_us: timestamp,
                            packet_type: HCI_ACL_PKT,
                            conn_handle: handle,
                            payload: fragment.to_vec(),
                        });
                    } else {
                        pending.insert(
                            key,
                            PendingFragment {
                                expected: l2cap_expected,
                                buf: fragment.to_vec(),
                                sent_by_host,
                                timestamp_us: timestamp,
                            },
                        );
                    }
                } else {
                    dropped_records += 1;
                }
            }
            _ => {
                dropped_records += 1;
            }
        }
    }
    if off < data.len() {
        // Bytes remain that do not make a whole record header.
        truncated = true;
    }
    if !pending.is_empty() {
        truncated = true;
        dropped_records += pending.len();
    }
    Ok(ParsedCapture {
        records,
        truncated,
        dropped_records,
    })
}

/// L2CAP-signalling extract: every ACL record whose L2CAP CID is 0x0001,
/// decoded as (sent_by_host, handle, code, id, data).
#[derive(Debug, Clone)]
pub struct SignalingPdu {
    pub sent_by_host: bool,
    pub handle: u16,
    pub code: u8,
    pub id: u8,
    pub data: Vec<u8>,
    pub timestamp_us: u64,
}

/// Extract L2CAP signalling PDUs from parsed records (including multiple
/// concatenated commands per CID 0x0001 frame per Core Spec Vol 3 Part A §4).
pub fn extract_signaling(records: &[BtsnoopRecord]) -> Vec<SignalingPdu> {
    let mut out = Vec::new();
    for r in records {
        if r.packet_type != HCI_ACL_PKT || r.payload.len() < 4 {
            continue;
        }
        let (Some(&l0), Some(&l1), Some(&c0), Some(&c1)) = (
            r.payload.first(),
            r.payload.get(1),
            r.payload.get(2),
            r.payload.get(3),
        ) else {
            continue;
        };
        let len = usize::from(u16::from_le_bytes([l0, l1]));
        let cid = u16::from_le_bytes([c0, c1]);
        if cid != 0x0001 {
            continue;
        }
        let Some(sig_end) = 4usize.checked_add(len) else {
            continue;
        };
        let sig = match r.payload.get(4..sig_end) {
            Some(s) => s,
            None => continue,
        };
        let mut off = 0usize;
        while let Some(cmd_hdr_end) = off.checked_add(4)
            && cmd_hdr_end <= sig.len()
        {
            let (Some(&code), Some(&id), Some(&dl0), Some(&dl1)) = (
                sig.get(off),
                sig.get(off + 1),
                sig.get(off + 2),
                sig.get(off + 3),
            ) else {
                break;
            };
            let dlen = usize::from(u16::from_le_bytes([dl0, dl1]));
            let Some(cmd_end) = cmd_hdr_end.checked_add(dlen) else {
                break;
            };
            let Some(data_slice) = sig.get(cmd_hdr_end..cmd_end) else {
                break;
            };
            out.push(SignalingPdu {
                sent_by_host: r.sent_by_host,
                handle: r.conn_handle,
                code,
                id,
                data: data_slice.to_vec(),
                timestamp_us: r.timestamp_us,
            });
            off = cmd_end;
        }
    }
    out
}

/// SMP extract: every ACL record on the Security Manager CID (0x0006),
/// decoded as (sent_by_host, opcode, data). LE legacy pairing captures carry
/// `Pairing Confirm` (0x03) and `Pairing Random` (0x04) here.
#[derive(Debug, Clone)]
pub struct SmpPdu {
    pub sent_by_host: bool,
    pub opcode: u8,
    pub data: Vec<u8>,
}

pub const SMP_PAIRING_CONFIRM: u8 = 0x03;
pub const SMP_PAIRING_RANDOM: u8 = 0x04;

pub fn extract_smp(records: &[BtsnoopRecord]) -> Vec<SmpPdu> {
    let mut out = Vec::new();
    for r in records {
        if r.packet_type != HCI_ACL_PKT || r.payload.len() < 5 {
            continue;
        }
        let len = u16::from_le_bytes([r.payload[0], r.payload[1]]) as usize;
        let cid = u16::from_le_bytes([r.payload[2], r.payload[3]]);
        if cid != 0x0006 {
            continue;
        }
        if let Some(body) = r.payload.get(4..4 + len)
            && let Some(&opcode) = body.first()
        {
            out.push(SmpPdu {
                sent_by_host: r.sent_by_host,
                opcode,
                data: body.get(1..).unwrap_or(&[]).to_vec(),
            });
        }
    }
    out
}

/// SMP address quadruple extracted from a `LE_Connection_Complete` event.
/// `iat`/`rat`: 0 = public address, 1 = random. `ia`/`ra` are 6-byte addresses
/// in **display order** (most-significant octet first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpAddresses {
    pub iat: u8,
    pub ia: [u8; 6],
    pub rat: u8,
    pub ra: [u8; 6],
}

/// Reverse six on-air (LSO-first) address octets into display order.
fn on_air_to_display(on_air: &[u8]) -> [u8; 6] {
    let mut addr = [0u8; 6];
    for (dst, src) in addr.iter_mut().zip(on_air.iter().rev().take(6)) {
        *dst = *src;
    }
    addr
}

fn is_nonzero_addr(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| *b != 0)
}

/// HCI Command_Complete event code.
const HCI_CMD_COMPLETE: u8 = 0x0E;
/// HCI opcode for `Read_BD_ADDR`.
const OP_READ_BD_ADDR: u16 = 0x1009;

/// Recover the capturing adapter's own BD_ADDR from a `Read_BD_ADDR`
/// Command_Complete event, if the capture contains one.
///
/// The btsnoop v1 header has no local-address field, so without this the
/// local half of the SMP `c1` address pair stays all-zero. btmon / Android HCI
/// snoops routinely include the reply when a tool (or the stack itself)
/// queries the controller address, which is exactly what the LE legacy-pairing
/// cracker needs on its side of the pairing.
fn local_bdaddr_from_capture(records: &[BtsnoopRecord]) -> Option<[u8; 6]> {
    for r in records {
        // Event payload = [event_code][param_len][params...]; params start
        // with Num_HCI_Command_Packets(1) + Command_Opcode(2 LE).
        if r.packet_type != HCI_EVENT_PKT || r.payload.first() != Some(&HCI_CMD_COMPLETE) {
            continue;
        }
        // Bounds-check BEFORE slicing: a short event record ([0x0E] alone)
        // must be skipped, not panic.
        let Some(p) = r.payload.get(2..) else {
            continue;
        };
        // Num_HCI_Command_Packets(1) + Command_Opcode(2) + Status(1) + BD_ADDR(6).
        if p.len() < 10 {
            continue;
        }
        let (Some(&op_lo), Some(&op_hi)) = (p.get(1), p.get(2)) else {
            continue;
        };
        let opcode = u16::from_le_bytes([op_lo, op_hi]);
        if opcode != OP_READ_BD_ADDR || p.get(3) != Some(&0) {
            continue; // not our command, or a failed read
        }
        let Some(on_air) = p.get(4..10) else {
            continue;
        };
        // BD_ADDR is transmitted least-significant octet first; store it in
        // display order like every other address this module returns.
        let mut addr = [0u8; 6];
        for (dst, src) in addr.iter_mut().zip(on_air.iter().rev()) {
            *dst = *src;
        }
        return Some(addr);
    }
    None
}

/// Walk the records for the first `LE_Connection_Complete` event
/// (event 0x3E, subevent 0x01) and extract the initiator/responder address
/// quadruple the SMP `c1` confirm generator needs. The event payload (after
/// the 2-byte subevent code at bytes 1-2) carries:
///   status(1) + handle(2) + role(1: 0=master, 1=slave)
///   + peer_bdaddr_type(1: 0=public, 1=random) + peer_bdaddr(6)
///   + local_rpa(6) + peer_rpa(6)
/// We treat the capture's viewpoint as the responder (`ra`) — the local
/// device is implicitly on the radio that wrote the capture. The btsnoop
/// file header does not carry a `local_bdaddr` field (btsnoop v1 is just a
/// 16-byte magic+version+datalink header), so `ra` defaults to all-zero
/// when the local address cannot be determined; the cracker falls back to
/// the zero-path on that case.
pub fn extract_smp_addresses(records: &[BtsnoopRecord]) -> Result<SmpAddresses> {
    for r in records {
        if r.packet_type != HCI_EVENT_PKT || r.payload.len() < 4 {
            continue;
        }
        // `payload` is `[event_code][param_length][params...]`.
        // Handle both `LE_Connection_Complete` (0x01, Core Spec Vol 4 Part E
        // §7.7.65.1 — NO RPA fields; bytes 11..17 are timing parameters!) and
        // `LE_Enhanced_Connection_Complete` (0x0A, §7.7.65.10 — carries
        // `Local_RPA` at p[11..17] and `Peer_RPA` at p[17..23]).
        if r.payload.first() != Some(&0x3E) {
            continue;
        }
        let subevent = match r.payload.get(2).copied() {
            Some(s @ (0x01 | 0x0A)) => s,
            _ => continue,
        };
        let Some(p) = r.payload.get(3..) else {
            continue;
        };
        if p.len() < 11 {
            continue;
        }
        let Some(&status) = p.first() else {
            continue;
        };
        if status != 0 {
            continue;
        }
        let (Some(&role), Some(&peer_addr_type)) = (p.get(3), p.get(4)) else {
            continue;
        };
        let Some(peer_on_air) = p.get(5..11) else {
            continue;
        };
        let peer_addr = on_air_to_display(peer_on_air);
        // Only subevent 0x0A (`LE_Enhanced_Connection_Complete`) carries RPA
        // fields at offsets 11..17 and 17..23. On subevent 0x01 those bytes
        // are Connection_Interval / Peripheral_Latency / Supervision_Timeout.
        let (local_rpa, peer_rpa) = if subevent == 0x0A {
            (
                p.get(11..17).filter(|s| is_nonzero_addr(s)),
                p.get(17..23).filter(|s| is_nonzero_addr(s)),
            )
        } else {
            (None, None)
        };
        // btsnoop v1 has no local-bdaddr in the header — recover it from a
        // `Read_BD_ADDR` command-complete elsewhere in the same capture when
        // one was logged, rather than always leaving the local half of the
        // address pair zero (with a zero address the c1 confirm can never be
        // reproduced, so no candidate TK would ever match).
        let local_bdaddr = local_bdaddr_from_capture(records).unwrap_or([0u8; 6]);
        // Effective pair per side: the on-link RPA when the event carried
        // one (type = random), else the identity address (peer: the event's
        // Peer_Address_Type; local: recovered BD_ADDR, type public).
        let (peer_eff_type, peer_eff_addr) = match peer_rpa {
            Some(rpa) => (1u8, on_air_to_display(rpa)),
            None => (peer_addr_type & 0x01, peer_addr),
        };
        let (local_eff_type, local_eff_addr) = match local_rpa {
            Some(rpa) => (1u8, on_air_to_display(rpa)),
            None => (0u8, local_bdaddr),
        };
        let (iat, ia, rat, ra) = if role == 0 {
            // Local device is the master. In LE the initiator (the Central that
            // sends Pairing Request) becomes the master, so ia/iat are the LOCAL
            // address and ra/rat are the peer's.
            (local_eff_type, local_eff_addr, peer_eff_type, peer_eff_addr)
        } else {
            // Local device is the slave/responder: the peer is the initiator.
            (peer_eff_type, peer_eff_addr, local_eff_type, local_eff_addr)
        };
        return Ok(SmpAddresses { iat, ia, rat, ra });
    }
    Err(anyhow!(
        "no LE_Connection_Complete in capture — cannot recover SMP addresses"
    ))
}

/// Extract HCI `Encryption Change` (event 0x08) results:
/// (handle, enabled, key_size).
pub fn extract_encryption_changes(records: &[BtsnoopRecord]) -> Vec<(u16, bool, u8)> {
    let mut out = Vec::new();
    for r in records {
        if r.packet_type != HCI_EVENT_PKT || r.payload.first() != Some(&0x08) {
            continue;
        }
        // payload = [event_code][param_length][Status][Handle(2)][Enabled]
        // Bounds-check before slicing: a 1-byte [0x08] record is skipped,
        // never panics.
        let Some(p) = r.payload.get(2..) else {
            continue;
        };
        if p.len() >= 4
            && p.first() == Some(&0)
            && let (Some(&lo), Some(&hi), Some(&enabled)) = (p.get(1), p.get(2), p.get(3))
        {
            let handle = u16::from_le_bytes([lo, hi]);
            // 0x01 = E0 (BR/EDR) or AES-CCM (LE), 0x02 = AES-CCM (BR/EDR SC).
            out.push((handle, enabled != 0, 0));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_capture() {
        let mut data = Vec::new();
        data.extend_from_slice(b"btsnoop\0");
        data.extend_from_slice(&1u32.to_be_bytes()); // version
        data.extend_from_slice(&DATALINK_H4.to_be_bytes());
        // One ACL record: handle 0x000B, 4-byte L2CAP header + 4-byte signal.
        let mut pkt = vec![HCI_ACL_PKT];
        pkt.extend_from_slice(&0x000Bu16.to_le_bytes()); // handle+flags
        pkt.extend_from_slice(&12u16.to_le_bytes()); // ACL data total length (L2CAP pkt = 12 bytes)
        let mut l2 = vec![8u8, 0, 0x01, 0x00, 0x02, 0x07, 4, 0, 0x03, 0x00, 0x11, 0x00];
        pkt.append(&mut l2);
        data.extend_from_slice(&(pkt.len() as u32).to_be_bytes());
        data.extend_from_slice(&(pkt.len() as u32).to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes()); // flags: host→ctrl
        data.extend_from_slice(&0u32.to_be_bytes()); // drops
        data.extend_from_slice(&0u64.to_be_bytes()); // timestamp
        data.extend_from_slice(&pkt);

        let records = parse(&data).expect("parse");
        assert_eq!(records.len(), 1);
        assert!(records[0].sent_by_host);
        assert_eq!(records[0].conn_handle, 0x000B);
        let sig = extract_signaling(&records);
        assert_eq!(sig.len(), 1);
        assert_eq!(sig[0].code, 0x02);
        assert_eq!(sig[0].data, vec![0x03, 0x00, 0x11, 0x00]);
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(parse(b"nope").is_err());
    }

    /// Wrap one H4 packet in a btsnoop record.
    fn push_record(data: &mut Vec<u8>, pkt: &[u8], sent_by_host: bool) {
        data.extend_from_slice(&(pkt.len() as u32).to_be_bytes()); // original len
        data.extend_from_slice(&(pkt.len() as u32).to_be_bytes()); // included len
        // Flags bit0: 0 = host→controller, 1 = controller→host.
        let flags: u32 = if sent_by_host { 0 } else { 1 };
        data.extend_from_slice(&flags.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes()); // drops
        data.extend_from_slice(&0u64.to_be_bytes()); // timestamp
        data.extend_from_slice(pkt);
    }

    #[test]
    fn smp_addresses_are_display_order_with_local_bdaddr() {
        // BT spec Byte / sample-data style on-air addresses (LSO first):
        //   peer (responder) = 11:22:33:44:55:66, local = 0a:1b:2c:3d:4e:5f
        let mut data = Vec::new();
        data.extend_from_slice(b"btsnoop\0");
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&DATALINK_H4.to_be_bytes());

        // Read_BD_ADDR Command_Complete — discloses the local controller address.
        let mut rd = vec![HCI_EVENT_PKT, HCI_CMD_COMPLETE];
        let mut params: Vec<u8> = vec![1]; // Num_HCI_Command_Packets
        params.extend_from_slice(&0x1009u16.to_le_bytes()); // Command_Opcode
        params.push(0); // Status = success
        params.extend_from_slice(&[0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F]); // BD_ADDR
        rd.push(params.len() as u8); // Parameter_Total_Length
        rd.extend_from_slice(&params);
        push_record(&mut data, &rd, false);

        // LE_Connection_Complete — this device is the master.
        let mut ev = vec![HCI_EVENT_PKT, 0x3E]; // H4 type + LE Meta event code
        let mut p: Vec<u8> = Vec::new();
        p.push(0x01); // Subevent_Code = LE Connection Complete
        p.push(0); // Status
        p.extend_from_slice(&0x0040u16.to_le_bytes()); // Connection_Handle
        p.push(0); // Role = master
        p.push(1); // Peer_Address_Type = random
        p.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // Peer_Address
        p.extend_from_slice(&[0u8; 6]); // Local_Resolvable_Private_Address
        p.extend_from_slice(&[0u8; 6]); // Peer_Resolvable_Private_Address
        ev.push(p.len() as u8); // Parameter_Total_Length
        ev.extend_from_slice(&p);
        push_record(&mut data, &ev, false);

        let records = parse(&data).expect("parse"); // audit-allow: test
        let addr = extract_smp_addresses(&records).expect("addresses"); // audit-allow: test
        // Master-side capture: the local controller is the INITIATOR, so ia is
        // the local address recovered from Read_BD_ADDR and ra is the peer.
        // Both most-significant octet first.
        assert_eq!(addr.ia, [0x5F, 0x4E, 0x3D, 0x2C, 0x1B, 0x0A]); // audit-allow: test
        assert_eq!(addr.ra, [0x66, 0x55, 0x44, 0x33, 0x22, 0x11]); // audit-allow: test
        assert_eq!(addr.iat, 0); // audit-allow: test
        assert_eq!(addr.rat, 1); // audit-allow: test
    }

    #[test]
    fn smp_addresses_fall_back_to_zero_local_without_bdaddr() {
        // Same capture minus the Read_BD_ADDR reply: the local address stays
        // zero rather than being fabricated.
        let mut data = Vec::new();
        data.extend_from_slice(b"btsnoop\0");
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&DATALINK_H4.to_be_bytes());

        let mut ev = vec![HCI_EVENT_PKT, 0x3E]; // H4 type + LE Meta event code
        let mut p: Vec<u8> = Vec::new();
        p.push(0x01); // Subevent_Code = LE Connection Complete
        p.push(0); // Status
        p.extend_from_slice(&0x0040u16.to_le_bytes());
        p.push(0); // master
        p.push(0); // public
        p.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        p.extend_from_slice(&[0u8; 6]);
        p.extend_from_slice(&[0u8; 6]);
        ev.push(p.len() as u8); // Parameter_Total_Length
        ev.extend_from_slice(&p);
        push_record(&mut data, &ev, false);

        let records = parse(&data).expect("parse"); // audit-allow: test
        let addr = extract_smp_addresses(&records).expect("addresses"); // audit-allow: test
        // Master-side capture: ia = local (no Read_BD_ADDR in this capture, so
        // it stays zero), ra = the peer.
        assert_eq!(addr.ia, [0u8; 6]); // audit-allow: test
        assert_eq!(addr.ra, [0x66, 0x55, 0x44, 0x33, 0x22, 0x11]); // audit-allow: test
    }

    fn acl_pkt(handle: u16, pb: u8, declared: u16, fragment: &[u8]) -> Vec<u8> {
        let mut pkt = vec![HCI_ACL_PKT];
        pkt.extend_from_slice(&((handle & 0x0FFF) | (((pb as u16) & 0x03) << 12)).to_le_bytes());
        pkt.extend_from_slice(&declared.to_le_bytes());
        pkt.extend_from_slice(fragment);
        pkt
    }

    fn capture_header() -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(b"btsnoop\0");
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&DATALINK_H4.to_be_bytes());
        data
    }

    fn event_record(payload: &[u8]) -> BtsnoopRecord {
        BtsnoopRecord {
            sent_by_host: false,
            timestamp_us: 0,
            packet_type: HCI_EVENT_PKT,
            conn_handle: 0,
            payload: payload.to_vec(),
        }
    }

    /// 1-byte event records ([0x0E], [0x08], [0x3E, 0x01]) used to panic on
    /// `&payload[2..]` before any length check. They must be skipped.
    #[test]
    fn short_event_records_do_not_panic() {
        let records = vec![
            event_record(&[0x0E]),
            event_record(&[0x08]),
            event_record(&[0x3E]),
            event_record(&[0x3E, 0x01]),
            event_record(&[0x0E, 0x02]),
        ];
        assert_eq!(local_bdaddr_from_capture(&records), None); // audit-allow: test
        assert!(extract_encryption_changes(&records).is_empty()); // audit-allow: test
        assert!(extract_smp_addresses(&records).is_err()); // audit-allow: test
    }

    /// A capture cut off mid-record must surface as truncation — through
    /// `parse_capture`'s flag and as an error from `parse` — never as a
    /// silently-successful partial record list.
    #[test]
    fn truncated_capture_is_surfaced_not_silent() {
        let mut data = capture_header();
        let pkt = acl_pkt(0x000B, 0x02, 4, &[0x00, 0x00, 0x01, 0x00]);
        push_record(&mut data, &pkt, false);
        data.extend_from_slice(&[0x00, 0x00, 0x00]); // partial next header
        let parsed = parse_capture(&data).expect("parse_capture"); // audit-allow: test
        assert!(parsed.truncated); // audit-allow: test
        assert_eq!(parsed.records.len(), 1); // audit-allow: test
        assert!(parse(&data).is_err()); // audit-allow: test

        // Declared record length running past EOF is truncation too.
        let mut data2 = capture_header();
        data2.extend_from_slice(&50u32.to_be_bytes());
        data2.extend_from_slice(&50u32.to_be_bytes());
        data2.extend_from_slice(&0u32.to_be_bytes());
        data2.extend_from_slice(&0u32.to_be_bytes());
        data2.extend_from_slice(&0u64.to_be_bytes());
        data2.extend_from_slice(&[HCI_EVENT_PKT, 0x0E]);
        let parsed2 = parse_capture(&data2).expect("parse_capture"); // audit-allow: test
        assert!(parsed2.truncated); // audit-allow: test
        assert!(parsed2.records.is_empty()); // audit-allow: test
    }

    /// PB fragments must be reassembled: a continuation is SDU bytes, not a
    /// fresh L2CAP header, and the completed SDU decodes as one record (for
    /// both PB=0x00 Host→Controller and PB=0x02 Controller→Host first packets).
    #[test]
    fn pb_fragments_are_reassembled() {
        let sdu: [u8; 12] = [8, 0, 0x01, 0x00, 0x02, 0x07, 4, 0, 0x03, 0x00, 0x11, 0x00];
        for first_pb in [0x00u8, 0x02u8] {
            let mut data = capture_header();
            push_record(&mut data, &acl_pkt(0x000B, first_pb, 8, &sdu[..8]), false);
            push_record(&mut data, &acl_pkt(0x000B, 0x01, 4, &sdu[8..]), false);
            let parsed = parse_capture(&data).expect("parse_capture"); // audit-allow: test
            assert!(!parsed.truncated); // audit-allow: test
            assert_eq!(parsed.dropped_records, 0); // audit-allow: test
            assert_eq!(parsed.records.len(), 1); // audit-allow: test
            assert_eq!(parsed.records[0].payload, sdu.to_vec()); // audit-allow: test
            let sig = extract_signaling(&parsed.records);
            assert_eq!(sig.len(), 1); // audit-allow: test
        }
    }

    /// An ACL record declaring more bytes than were captured is dropped and
    /// counted, not fabricated into a short payload. An uncompleted
    /// fragmented SDU at EOF is truncation.
    #[test]
    fn acl_length_mismatch_is_dropped_with_count() {
        let mut data = capture_header();
        push_record(&mut data, &acl_pkt(0x000B, 0x02, 12, &[0x01, 0x00]), false);
        let parsed = parse_capture(&data).expect("parse_capture"); // audit-allow: test
        assert!(parsed.records.is_empty()); // audit-allow: test
        assert_eq!(parsed.dropped_records, 1); // audit-allow: test
        assert!(!parsed.truncated); // audit-allow: test

        let mut data2 = capture_header();
        let sdu: [u8; 12] = [8, 0, 0x01, 0x00, 0x02, 0x07, 4, 0, 0x03, 0x00, 0x11, 0x00];
        push_record(&mut data2, &acl_pkt(0x000B, 0x02, 8, &sdu[..8]), false);
        let parsed2 = parse_capture(&data2).expect("parse_capture"); // audit-allow: test
        assert!(parsed2.records.is_empty()); // audit-allow: test
        assert!(parsed2.truncated); // audit-allow: test
        assert_eq!(parsed2.dropped_records, 1); // audit-allow: test
    }

    /// Non-zero Local/Peer RPA fields on `LE_Enhanced_Connection_Complete`
    /// (subevent 0x0A) win over the identity addresses in the SMP c1 quadruple.
    #[test]
    fn smp_addresses_prefer_on_link_rpas() {
        let mut data = capture_header();
        let mut ev = vec![HCI_EVENT_PKT, 0x3E];
        let mut p: Vec<u8> = Vec::new();
        p.push(0x0A); // Subevent LE Enhanced Connection Complete
        p.push(0); // Status
        p.extend_from_slice(&0x0040u16.to_le_bytes());
        p.push(0); // master: local is initiator
        p.push(0); // Peer_Address_Type = public (identity)
        p.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // peer identity (LSO first)
        p.extend_from_slice(&[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5]); // Local RPA
        p.extend_from_slice(&[0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5]); // Peer RPA
        ev.push(p.len() as u8);
        ev.extend_from_slice(&p);
        push_record(&mut data, &ev, false);
        let records = parse(&data).expect("parse"); // audit-allow: test
        let addr = extract_smp_addresses(&records).expect("addresses"); // audit-allow: test
        assert_eq!(addr.ia, [0xA5, 0xA4, 0xA3, 0xA2, 0xA1, 0xA0]); // audit-allow: test
        assert_eq!(addr.iat, 1); // audit-allow: test
        assert_eq!(addr.ra, [0xB5, 0xB4, 0xB3, 0xB2, 0xB1, 0xB0]); // audit-allow: test
        assert_eq!(addr.rat, 1); // audit-allow: test
    }
}
