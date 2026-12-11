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

/// Parse a full btsnoop file into records.
pub fn parse(data: &[u8]) -> Result<Vec<BtsnoopRecord>> {
    if data.len() < 16 || &data[0..8] != b"btsnoop\0" {
        return Err(anyhow!("not a btsnoop file (missing magic)"));
    }
    let version = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    if version != 1 {
        return Err(anyhow!("unsupported btsnoop version {version}"));
    }
    let mut records = Vec::new();
    let mut off = 16usize;
    while off + 24 <= data.len() {
        let included = u32::from_be_bytes(data[off + 4..off + 8].try_into()?) as usize;
        let flags = u32::from_be_bytes(data[off + 8..off + 12].try_into()?);
        let timestamp = u64::from_be_bytes(data[off + 16..off + 24].try_into()?);
        off += 24;
        if included == 0 || off + included > data.len() {
            break;
        }
        let pkt = &data[off..off + included];
        off += included;
        let (packet_type, conn_handle, payload) = match pkt.first() {
            Some(&HCI_EVENT_PKT) => (HCI_EVENT_PKT, 0u16, pkt.get(1..).unwrap_or(&[]).to_vec()),
            Some(&HCI_ACL_PKT) => {
                if pkt.len() < 5 {
                    continue;
                }
                let handle_flags = u16::from_le_bytes([pkt[1], pkt[2]]);
                let len = u16::from_le_bytes([pkt[3], pkt[4]]) as usize;
                (
                    HCI_ACL_PKT,
                    handle_flags & 0x0FFF,
                    pkt.get(5..5 + len).unwrap_or(&[]).to_vec(),
                )
            }
            _ => continue,
        };
        records.push(BtsnoopRecord {
            sent_by_host: flags & 0x01 == 0,
            timestamp_us: timestamp,
            packet_type,
            conn_handle,
            payload,
        });
    }
    Ok(records)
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

/// Extract L2CAP signalling PDUs from parsed records.
pub fn extract_signaling(records: &[BtsnoopRecord]) -> Vec<SignalingPdu> {
    let mut out = Vec::new();
    for r in records {
        if r.packet_type != HCI_ACL_PKT || r.payload.len() < 4 {
            continue;
        }
        let len = u16::from_le_bytes([r.payload[0], r.payload[1]]) as usize;
        let cid = u16::from_le_bytes([r.payload[2], r.payload[3]]);
        if cid != 0x0001 {
            continue;
        }
        let sig = match r.payload.get(4..4 + len) {
            Some(s) => s,
            None => continue,
        };
        if sig.len() < 4 {
            continue;
        }
        let code = sig[0];
        let id = sig[1];
        let dlen = u16::from_le_bytes([sig[2], sig[3]]) as usize;
        let data = sig.get(4..4 + dlen).unwrap_or(&[]).to_vec();
        out.push(SignalingPdu {
            sent_by_host: r.sent_by_host,
            handle: r.conn_handle,
            code,
            id,
            data,
            timestamp_us: r.timestamp_us,
        });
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
        let p = &r.payload[2..];
        // Num_HCI_Command_Packets(1) + Command_Opcode(2) + Status(1) + BD_ADDR(6).
        if p.len() < 10 {
            continue;
        }
        let opcode = u16::from_le_bytes([p[1], p[2]]);
        if opcode != OP_READ_BD_ADDR || p[3] != 0 {
            continue; // not our command, or a failed read
        }
        // BD_ADDR is transmitted least-significant octet first; store it in
        // display order like every other address this module returns.
        let mut addr = [0u8; 6];
        for (dst, src) in addr.iter_mut().zip(p[4..10].iter().rev()) {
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
        // `payload` is `[event_code][param_length][params...]` — H4 drops the
        // packet-type byte but KEEPS the opcode and the parameter-length byte.
        // So the opcode is the FIRST byte and the params begin two
        // octets later; payload 1 is the length, not the sub-event code.
        let is_conn_complete = r.payload.first() == Some(&0x3E) && r.payload.get(2) == Some(&0x01);
        if !is_conn_complete {
            continue;
        }
        // params = Subevent(1)|Status(1)|Handle(2)|Role(1)|AddrType(1)|Addr(6)...
        let p = &r.payload[3..];
        if p.len() < 22 {
            continue;
        }
        let status = p[0];
        if status != 0 {
            continue;
        }
        let role = p[3];
        let peer_addr_type = p[4];
        // HCI carries BD_ADDR least-significant octet first; reverse the six
        // on-air octets into display order (most-significant first), which is
        // what this struct's contract — and the SMP c1 `p2` layout — expect.
        let mut peer_addr = [0u8; 6];
        for (dst, src) in peer_addr.iter_mut().zip(p[5..11].iter().rev()) {
            *dst = *src;
        }
        // btsnoop v1 has no local-bdaddr in the header — recover it from a
        // `Read_BD_ADDR` command-complete elsewhere in the same capture when
        // one was logged, rather than always leaving the local half of the
        // address pair zero (with a zero address the c1 confirm can never be
        // reproduced, so no candidate TK would ever match).
        let local_addr = local_bdaddr_from_capture(records).unwrap_or([0u8; 6]);
        let (iat, ia, rat, ra) = if role == 0 {
            // Local device is the master. In LE the initiator (the Central that
            // sends Pairing Request) becomes the master, so ia/iat are the LOCAL
            // address and ra/rat are the peer's. (The event carries the peer's
            // address type; the local type is not disclosed here and defaults
            // to public — the local RPA field, when the address is random, is
            // left alone rather than fabricating one.)
            (0u8, local_addr, peer_addr_type & 0x01, peer_addr)
        } else {
            // Local device is the slave/responder: the peer is the initiator.
            (peer_addr_type & 0x01, peer_addr, 0u8, local_addr)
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
        let p = &r.payload[2..];
        if p.len() >= 4 {
            let handle = u16::from_le_bytes([p[1], p[2]]);
            out.push((handle, p[3] == 0x01, 0));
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
}
