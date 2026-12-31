//! BNEP 1.0 (Bluetooth Network Encapsulation Protocol) over L2CAP PSM 0x000F.
//!
//! BNEP carries Ethernet frames on top of L2CAP. Before any data flow both
//! sides exchange a setup message (with UUID-sized service handles) and
//! optionally a filter net type set. This module owns:
//!
//! - General Ethernet / No Ethernet type encoders.
//! - Setup Connection Request/Response (2-byte and 16-byte UUID variants).
//! - Filter set / add / delete control commands.
//! - Connect / Connect Response (used by personal-area networking).
//!
//! All packet builders are pure (no I/O); the async helpers take a
//! `&mut L2capChannel` and run the blocking I/O on `spawn_blocking`.

#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;

use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use tokio::sync::Mutex;
#[cfg(target_os = "linux")]
use tokio::task;

#[cfg(target_os = "linux")]
use super::hci::L2capChannel;
#[cfg(target_os = "linux")]
use super::lmp::PSM_BNEP;

/// BNEP header octet 0 is `packet type (7 bits) | extension flag (bit 7)`.
/// Control packets carry a *second* header octet with the control type
/// (BNEP 1.0 §2.5/2.6; Linux `bnep.h`: `BNEP_TYPE_MASK 0x7f`,
/// `BNEP_EXT_HEADER 0x80`). The previous builders emitted the control type
/// *as* the packet type (or the packet type alone), so no packet this
/// module sent — or parsed — matched the real format: a peer's 0x81
/// (CONTROL | extension) packet was rejected as an unknown command (8.34).
pub const BNEP_TYPE_MASK: u8 = 0x7F;
pub const BNEP_EXT_HEADER: u8 = 0x80;
pub const BNEP_TYPE_GENERAL_ETHERNET: u8 = 0x00;
pub const BNEP_TYPE_CONTROL: u8 = 0x01;
pub const BNEP_TYPE_COMPRESSED_ETHERNET: u8 = 0x02;
pub const BNEP_TYPE_COMPRESSED_ETHERNET_SOURCE_ONLY: u8 = 0x03;
pub const BNEP_TYPE_COMPRESSED_ETHERNET_DEST_ONLY: u8 = 0x04;
/// Legacy names retained for call compatibility; BNEP 1.0 has no
/// "no ethernet" packet type (0x02 is Compressed Ethernet) and the
/// source/destination forms are the compressed packet types above.
pub const BNEP_TYPE_NO_ETHERNET: u8 = BNEP_TYPE_COMPRESSED_ETHERNET;
pub const BNEP_TYPE_COMPRESSED_EUREL: u8 = BNEP_TYPE_COMPRESSED_ETHERNET_DEST_ONLY;
pub const BNEP_TYPE_SOURCE_ADDR_EXT: u8 = BNEP_TYPE_COMPRESSED_ETHERNET_SOURCE_ONLY;
pub const BNEP_TYPE_DEST_ADDR_EXT: u8 = BNEP_TYPE_COMPRESSED_ETHERNET_DEST_ONLY;

pub const BNEP_CMD_NOT_UNDERSTOOD: u8 = 0x00;
pub const BNEP_CMD_SETUP_REQ: u8 = 0x01;
pub const BNEP_CMD_SETUP_RESP: u8 = 0x02;
pub const BNEP_CMD_FILTER_NET_TYPE_SET: u8 = 0x03;
pub const BNEP_CMD_FILTER_NET_TYPE_RESP: u8 = 0x04;
pub const BNEP_CMD_FILTER_ADD_REQ: u8 = 0x05;
pub const BNEP_CMD_FILTER_ADD_RESP: u8 = 0x06;
pub const BNEP_CMD_FILTER_DELETE_REQ: u8 = 0x07;
pub const BNEP_CMD_FILTER_DELETE_RESP: u8 = 0x08;
pub const BNEP_CMD_CONNECT_REQ: u8 = 0x09;
pub const BNEP_CMD_CONNECT_RESP: u8 = 0x0A;

pub const BNEP_SETUP_SUCCESS: u16 = 0x0000;
pub const BNEP_SETUP_INVALID_DEST_UUID: u16 = 0x0001;
pub const BNEP_SETUP_INVALID_SRC_UUID: u16 = 0x0002;
pub const BNEP_SETUP_UUID16_NOT_SUPPORTED: u16 = 0x0003;
pub const BNEP_SETUP_UUID32_NOT_SUPPORTED: u16 = 0x0004;
pub const BNEP_SETUP_UUID128_NOT_SUPPORTED: u16 = 0x0005;

pub const BNEP_SERVICE_PANU: u16 = 0x1115;
pub const BNEP_SERVICE_NAP: u16 = 0x1116;
pub const BNEP_SERVICE_GN: u16 = 0x1117;

/// The packet-type field of a BNEP header octet (extension bit masked off).
pub fn bnep_packet_type(header: u8) -> u8 {
    header & BNEP_TYPE_MASK
}

/// Whether a BNEP header octet carries the extension flag.
pub fn bnep_has_extension(header: u8) -> bool {
    header & BNEP_EXT_HEADER != 0
}

/// Build a BNEP control packet: `[type=CONTROL, control type, body...]`
/// (the 2-byte BNEP control header, 8.34).
fn control_packet(ctrl: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(BNEP_TYPE_CONTROL);
    out.push(ctrl);
    out.extend_from_slice(body);
    out
}

pub fn build_ethernet_packet(frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + frame.len());
    out.push(BNEP_TYPE_GENERAL_ETHERNET);
    out.extend_from_slice(frame);
    out
}

pub fn build_no_ethernet_packet(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(BNEP_TYPE_NO_ETHERNET);
    out.extend_from_slice(payload);
    out
}

pub fn build_setup_request_2byte(src_uuid: u16, dst_uuid: u16) -> Vec<u8> {
    let mut body = Vec::with_capacity(5);
    body.push(0x02); // UUID size = 2 bytes
    body.extend_from_slice(&dst_uuid.to_be_bytes());
    body.extend_from_slice(&src_uuid.to_be_bytes());
    control_packet(BNEP_CMD_SETUP_REQ, &body)
}

pub fn build_setup_request_4byte(src_uuid: u32, dst_uuid: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(9);
    body.push(0x04); // UUID size = 4 bytes
    body.extend_from_slice(&dst_uuid.to_be_bytes());
    body.extend_from_slice(&src_uuid.to_be_bytes());
    control_packet(BNEP_CMD_SETUP_REQ, &body)
}

pub fn build_setup_request_16byte(src_uuid: &[u8; 16], dst_uuid: &[u8; 16]) -> Vec<u8> {
    let mut body = Vec::with_capacity(33);
    body.push(0x10); // UUID size = 16 bytes
    body.extend_from_slice(dst_uuid);
    body.extend_from_slice(src_uuid);
    control_packet(BNEP_CMD_SETUP_REQ, &body)
}

/// Build a BNEP 1.0 §1.1.3.2 `SETUP_CONNECTION_RESPONSE_MSG`
/// (`[0x01, 0x02, code_hi, code_lo]`).
pub fn build_setup_response_2byte(src_uuid: u16, dst_uuid: u16, code: u16) -> Vec<u8> {
    tracing::trace!(
        "BNEP setup response code=0x{code:04X} (src=0x{src_uuid:04X}, dst=0x{dst_uuid:04X})"
    );
    control_packet(BNEP_CMD_SETUP_RESP, &code.to_be_bytes())
}

/// Build a BNEP 1.0 §1.1.3.2 `SETUP_CONNECTION_RESPONSE_MSG` with response `code`.
pub fn build_setup_response(code: u16) -> Vec<u8> {
    control_packet(BNEP_CMD_SETUP_RESP, &code.to_be_bytes())
}

/// Build a Filter Net Type Set control packet, truncating `types` to `u16::MAX`
/// (even octet boundary) if oversized so the wire length and payload always match.
pub fn build_filter_net_type_set(cnt: u16, types: &[u8]) -> Vec<u8> {
    let capped_len = types.len().min(usize::from(u16::MAX) & !1);
    let capped = types.get(..capped_len).unwrap_or(types);
    let byte_len = u16::try_from(capped.len()).unwrap_or(u16::MAX);
    if capped_len < types.len() {
        tracing::error!(
            "BNEP filter list of {} bytes exceeds u16 ceiling; truncating to {capped_len} bytes",
            types.len()
        );
    }
    if cnt != byte_len {
        tracing::warn!(
            "BNEP filter-net-type-set: declared cnt {cnt} != list byte length {byte_len}; emitting byte length"
        );
    }
    let mut body = Vec::with_capacity(2 + capped.len());
    body.extend_from_slice(&byte_len.to_be_bytes());
    body.extend_from_slice(capped);
    control_packet(BNEP_CMD_FILTER_NET_TYPE_SET, &body)
}

/// Build a BNEP 1.0 §1.1.3.4 `FILTER_NET_TYPE_RESPONSE_MSG` carrying a 2-byte
/// big-endian response message code.
pub fn build_filter_net_type_response(code: u16) -> Vec<u8> {
    control_packet(BNEP_CMD_FILTER_NET_TYPE_RESP, &code.to_be_bytes())
}

pub fn build_filter_add(dst_mac: &[u8; 6]) -> Vec<u8> {
    control_packet(BNEP_CMD_FILTER_ADD_REQ, dst_mac.as_slice())
}

pub fn build_filter_delete(dst_mac: &[u8; 6]) -> Vec<u8> {
    control_packet(BNEP_CMD_FILTER_DELETE_REQ, dst_mac.as_slice())
}

pub fn build_connect_request(src_uuid_size: u8, src_uuid: &[u8]) -> Vec<u8> {
    if src_uuid.len() != src_uuid_size as usize {
        tracing::warn!(
            "BNEP connect request: declared UUID size {src_uuid_size} != {} UUID bytes supplied",
            src_uuid.len()
        );
    }
    let mut body = Vec::with_capacity(1 + src_uuid.len());
    body.push(src_uuid_size);
    body.extend_from_slice(src_uuid);
    control_packet(BNEP_CMD_CONNECT_REQ, &body)
}

pub fn build_connect_response(src_uuid_size: u8, src_uuid: &[u8], code: u16) -> Vec<u8> {
    if src_uuid.len() != src_uuid_size as usize {
        tracing::warn!(
            "BNEP connect response: declared UUID size {src_uuid_size} != {} UUID bytes supplied",
            src_uuid.len()
        );
    }
    let mut body = Vec::with_capacity(3 + src_uuid.len());
    body.push(src_uuid_size);
    body.extend_from_slice(&code.to_be_bytes());
    body.extend_from_slice(src_uuid);
    control_packet(BNEP_CMD_CONNECT_RESP, &body)
}

pub fn build_command_not_understood(command: u8) -> Vec<u8> {
    control_packet(BNEP_CMD_NOT_UNDERSTOOD, &[command])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BnepControl {
    Setup {
        uuid_size: u8,
        dst: Vec<u8>,
        src: Vec<u8>,
    },
    SetupResponse {
        uuid_size: u8,
        code: u16,
        dst: Vec<u8>,
        src: Vec<u8>,
    },
    FilterNetTypeSet {
        /// List length in octets, as carried on the wire.
        len: u16,
        types: Vec<u8>,
    },
    /// BNEP 1.0 §1.1.3.4 2-byte response message code.
    FilterNetTypeResponse {
        code: u16,
    },
    FilterAdd([u8; 6]),
    FilterDelete([u8; 6]),
    Connect {
        uuid_size: u8,
        src: Vec<u8>,
    },
    ConnectResponse {
        uuid_size: u8,
        code: u16,
        src: Vec<u8>,
    },
    NotUnderstood(u8),
}

/// UUID size classes a Connect message may declare (8.36).
fn validate_uuid_size(size: usize) -> Result<()> {
    match size {
        2 | 4 | 16 => Ok(()),
        other => Err(anyhow!(
            "BNEP: invalid UUID size {other} (expected 2, 4 or 16)"
        )),
    }
}

fn be16(slice: &[u8], what: &str) -> Result<u16> {
    let bytes = slice
        .get(..2)
        .ok_or_else(|| anyhow!("BNEP: {what} truncated"))?;
    let arr: [u8; 2] = match <[u8; 2]>::try_from(bytes) {
        Ok(a) => a,
        Err(e) => return Err(anyhow!("BNEP: {what} conversion: {e}")),
    };
    Ok(u16::from_be_bytes(arr))
}

fn take_exact<'a>(body: &'a [u8], start: usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| anyhow!("BNEP: {what} length overflow"))?;
    match body.get(start..end) {
        Some(s) => Ok(s),
        None => Err(anyhow!(
            "BNEP: {what} truncated: need {len} bytes at offset {start}, have {}",
            body.len().saturating_sub(start)
        )),
    }
}

pub fn parse_control(data: &[u8]) -> Result<BnepControl> {
    let header = match data.first() {
        Some(h) => *h,
        None => return Err(anyhow!("BNEP: empty control packet")),
    };
    // Octet 0 is the packet type (+ extension flag); only CONTROL packets
    // are control messages. Masking the extension bit is what makes a
    // peer's 0x81 (CONTROL | EXT) parse instead of being rejected (8.34).
    let packet_type = bnep_packet_type(header);
    if packet_type != BNEP_TYPE_CONTROL {
        return Err(anyhow!(
            "BNEP: not a control packet (packet type 0x{packet_type:02X})"
        ));
    }
    let ctrl = match data.get(1) {
        Some(c) => *c,
        None => return Err(anyhow!("BNEP: control packet missing control type")),
    };
    let body = match data.get(2..) {
        Some(b) => b,
        None => return Err(anyhow!("BNEP: control packet truncated")),
    };
    match ctrl {
        BNEP_CMD_NOT_UNDERSTOOD => {
            let cmd = match body.first() {
                Some(c) => *c,
                None => return Err(anyhow!("BNEP: not-understood truncated")),
            };
            Ok(BnepControl::NotUnderstood(cmd))
        }
        BNEP_CMD_SETUP_REQ => {
            let size = match body.first() {
                Some(s) => *s as usize,
                None => return Err(anyhow!("BNEP: setup-req missing size")),
            };
            validate_uuid_size(size)?;
            let list = take_exact(body, 1, size * 2, "setup-req UUIDs")?;
            let dst = list
                .get(..size)
                .ok_or_else(|| anyhow!("BNEP: setup-req dst truncated"))?
                .to_vec();
            let src = list
                .get(size..)
                .ok_or_else(|| anyhow!("BNEP: setup-req src truncated"))?
                .to_vec();
            Ok(BnepControl::Setup {
                uuid_size: size as u8,
                dst,
                src,
            })
        }
        BNEP_CMD_SETUP_RESP => {
            // BNEP 1.0 §1.1.3.2: SETUP_CONNECTION_RESPONSE_MSG is always a
            // 2-byte big-endian response code (any trailing bytes when
            // BNEP_EXT_HEADER is set belong to extension headers).
            let code = be16(body, "setup-resp code")?;
            Ok(BnepControl::SetupResponse {
                uuid_size: 0,
                code,
                dst: Vec::new(),
                src: Vec::new(),
            })
        }
        BNEP_CMD_FILTER_NET_TYPE_SET => {
            let len = be16(body, "filter-net-type length")? as usize;
            if len % 2 != 0 {
                return Err(anyhow!(
                    "BNEP: filter-net-type list length {len} is odd; protocol types are 2-byte values"
                ));
            }
            let types = take_exact(body, 2, len, "filter-net-type list")?.to_vec();
            Ok(BnepControl::FilterNetTypeSet {
                len: len as u16,
                types,
            })
        }
        BNEP_CMD_FILTER_NET_TYPE_RESP => {
            // BNEP 1.0 §1.1.3.4: 2-byte big-endian response message code.
            let code = be16(body, "filter-net-type-resp code")?;
            Ok(BnepControl::FilterNetTypeResponse { code })
        }
        BNEP_CMD_FILTER_ADD_REQ | BNEP_CMD_FILTER_DELETE_REQ => {
            let mac_slice = take_exact(body, 0, 6, "filter-add/delete address")?;
            let mut mac = [0u8; 6];
            mac.copy_from_slice(mac_slice);
            Ok(if ctrl == BNEP_CMD_FILTER_ADD_REQ {
                BnepControl::FilterAdd(mac)
            } else {
                BnepControl::FilterDelete(mac)
            })
        }
        BNEP_CMD_CONNECT_REQ => {
            let size = match body.first() {
                Some(s) => *s as usize,
                None => return Err(anyhow!("BNEP: connect-req size missing")),
            };
            validate_uuid_size(size)?;
            // Previously an undersized packet silently truncated the UUID
            // (`unwrap_or(&[])`); truncation is an error (8.36).
            let src = take_exact(body, 1, size, "connect-req UUID")?.to_vec();
            Ok(BnepControl::Connect {
                uuid_size: size as u8,
                src,
            })
        }
        BNEP_CMD_CONNECT_RESP => {
            let size = match body.first() {
                Some(s) => *s as usize,
                None => return Err(anyhow!("BNEP: connect-resp size missing")),
            };
            validate_uuid_size(size)?;
            let code = be16(
                take_exact(body, 1, 2, "connect-resp code")?,
                "connect-resp code",
            )?;
            let src = take_exact(body, 3, size, "connect-resp UUID")?.to_vec();
            Ok(BnepControl::ConnectResponse {
                uuid_size: size as u8,
                code,
                src,
            })
        }
        other => Err(anyhow!("BNEP: unknown control command 0x{other:02X}")),
    }
}

#[cfg(target_os = "linux")]
pub async fn setup_connection(
    channel: Arc<Mutex<L2capChannel>>,
    src_uuid: u16,
    dst_uuid: u16,
) -> Result<()> {
    let req = build_setup_request_2byte(src_uuid, dst_uuid);
    let result = task::spawn_blocking(move || -> Result<u16> {
        let channel = channel.blocking_lock();
        let mut guard = channel;
        send_exact(&mut guard, &req)?;
        let mut buf = [0u8; 64];
        let n = guard.recv(&mut buf, Duration::from_secs(5))?;
        if n < 4 {
            return Err(anyhow!("BNEP: setup response truncated: {n} bytes"));
        }
        let slice = buf
            .get(..n)
            .ok_or_else(|| anyhow!("BNEP: read length {n} out of range"))?;
        let parsed = parse_control(slice)?;
        match parsed {
            BnepControl::SetupResponse { code, .. } => Ok(code),
            other => Err(anyhow!("BNEP: expected setup-response, got {other:?}")),
        }
    })
    .await
    .map_err(|e| anyhow!("BNEP setup task: {e}"))??;

    if result != BNEP_SETUP_SUCCESS {
        anyhow::bail!("BNEP setup refused: code 0x{result:04X}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn send_ethernet_frame(channel: Arc<Mutex<L2capChannel>>, frame: &[u8]) -> Result<()> {
    let pkt = build_ethernet_packet(frame);
    let payload = pkt.clone();
    task::spawn_blocking(move || -> Result<()> {
        let channel = channel.blocking_lock();
        let mut guard = channel;
        send_exact(&mut guard, &payload)
    })
    .await
    .map_err(|e| anyhow!("BNEP ethernet send task: {e}"))?
}

#[cfg(target_os = "linux")]
fn send_exact(channel: &mut L2capChannel, data: &[u8]) -> Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let chunk = data
            .get(off..)
            .ok_or_else(|| anyhow!("BNEP: send offset {off} out of range"))?;
        let n = channel.send(chunk)?;
        if n == 0 {
            return Err(anyhow!("BNEP: L2CAP send returned 0 bytes"));
        }
        off = off
            .checked_add(n)
            .ok_or_else(|| anyhow!("BNEP: send offset overflow"))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn connect_bnep(bdaddr: &str) -> Result<Arc<Mutex<L2capChannel>>> {
    let bdaddr_owned = bdaddr.to_string();
    let channel = task::spawn_blocking(move || -> Result<L2capChannel> {
        L2capChannel::connect(&bdaddr_owned, PSM_BNEP)
    })
    .await
    .map_err(|e| anyhow!("BNEP L2CAP connect task: {e}"))??;
    let arc = Arc::new(Mutex::new(channel));
    setup_connection(arc.clone(), BNEP_SERVICE_PANU, BNEP_SERVICE_NAP).await?;
    Ok(arc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_req_roundtrip() {
        let req = build_setup_request_2byte(BNEP_SERVICE_PANU, BNEP_SERVICE_NAP);
        let parsed = parse_control(&req).expect("parse"); // audit-allow: test
        match parsed {
            BnepControl::Setup {
                uuid_size,
                dst,
                src,
            } => {
                assert_eq!(uuid_size, 2); // audit-allow: test
                assert_eq!(dst, BNEP_SERVICE_NAP.to_be_bytes()); // audit-allow: test
                assert_eq!(src, BNEP_SERVICE_PANU.to_be_bytes()); // audit-allow: test
            }
            _ => panic!("wrong variant"), // audit-allow: test
        }
    }

    #[test]
    fn setup_resp_is_four_bytes_and_handles_ext_header() {
        let resp =
            build_setup_response_2byte(BNEP_SERVICE_PANU, BNEP_SERVICE_NAP, BNEP_SETUP_SUCCESS);
        let expected = vec![BNEP_TYPE_CONTROL, BNEP_CMD_SETUP_RESP, 0x00, 0x00];
        assert_eq!(resp, expected); // audit-allow: test
        let parsed = parse_control(&resp).expect("parse"); // audit-allow: test
        match parsed {
            BnepControl::SetupResponse { code, .. } => assert_eq!(code, BNEP_SETUP_SUCCESS), // audit-allow: test
            _ => panic!("wrong variant"), // audit-allow: test
        }
        // SETUP_RESP with BNEP_EXT_HEADER and trailing extension bytes.
        let with_ext = [
            BNEP_TYPE_CONTROL | BNEP_EXT_HEADER,
            BNEP_CMD_SETUP_RESP,
            0x00,
            0x01,
            0x00,
            0x02,
            0xAA,
            0xBB,
        ];
        let parsed_ext = parse_control(&with_ext).expect("parse ext setup-resp"); // audit-allow: test
        match parsed_ext {
            BnepControl::SetupResponse { code, .. } => assert_eq!(code, 0x0001), // audit-allow: test
            other => panic!("wrong variant: {other:?}"), // audit-allow: test
        }
        // Invalid UUID size in SETUP_REQ is rejected.
        let bad_setup = [
            BNEP_TYPE_CONTROL,
            BNEP_CMD_SETUP_REQ,
            0x03,
            1,
            2,
            3,
            4,
            5,
            6,
        ];
        assert!(parse_control(&bad_setup).is_err()); // audit-allow: test
    }

    #[test]
    fn filter_net_type_response_is_two_byte_code() {
        let resp = build_filter_net_type_response(0x0001);
        let expected = vec![BNEP_TYPE_CONTROL, BNEP_CMD_FILTER_NET_TYPE_RESP, 0x00, 0x01];
        assert_eq!(resp, expected); // audit-allow: test
        let parsed = parse_control(&resp).expect("parse filter resp"); // audit-allow: test
        match parsed {
            BnepControl::FilterNetTypeResponse { code } => assert_eq!(code, 0x0001), // audit-allow: test
            other => panic!("wrong variant: {other:?}"), // audit-allow: test
        }
    }

    #[test]
    fn ethernet_packet_has_type_prefix() {
        let pkt = build_ethernet_packet(&[0xAA; 14]);
        // General Ethernet packet type is 0x00 (BNEP 1.0 Table 1).
        assert_eq!(pkt[0], BNEP_TYPE_GENERAL_ETHERNET); // audit-allow: test
        assert_eq!(pkt[0], 0x00); // audit-allow: test
        assert_eq!(&pkt[1..], &[0xAA; 14]); // audit-allow: test
    }

    #[test]
    fn control_header_is_two_bytes() {
        // [packet type = CONTROL, control type, body...] (8.34).
        let req = build_setup_request_2byte(BNEP_SERVICE_PANU, BNEP_SERVICE_NAP);
        assert_eq!(req[0], BNEP_TYPE_CONTROL); // audit-allow: test
        assert_eq!(req[1], BNEP_CMD_SETUP_REQ); // audit-allow: test
        assert_eq!(req[2], 2); // uuid size // audit-allow: test
        // A peer packet with the extension bit set (0x81) parses too.
        let mut ext = req.clone();
        ext[0] = BNEP_TYPE_CONTROL | BNEP_EXT_HEADER;
        assert!(bnep_has_extension(ext[0])); // audit-allow: test
        let parsed_ext = parse_control(&ext).expect("parse 0x81 header"); // audit-allow: test
        match parsed_ext {
            BnepControl::Setup { uuid_size, .. } => assert_eq!(uuid_size, 2), // audit-allow: test
            other => panic!("wrong variant: {other:?}"),                      // audit-allow: test
        }
        // A data packet is not a control packet.
        assert!(parse_control(&build_ethernet_packet(&[0xAA; 14])).is_err()); // audit-allow: test
    }

    #[test]
    fn setup_resp_short_form_from_linux_parses() {
        // Linux kernel BNEP setup response: [CONTROL, SETUP_RESP, code].
        let pkt = [BNEP_TYPE_CONTROL, BNEP_CMD_SETUP_RESP, 0x00, 0x00];
        let parsed = parse_control(&pkt).expect("parse short setup-resp"); // audit-allow: test
        match parsed {
            BnepControl::SetupResponse { code, dst, src, .. } => {
                assert_eq!(code, BNEP_SETUP_SUCCESS); // audit-allow: test
                assert!(dst.is_empty() && src.is_empty()); // audit-allow: test
            }
            other => panic!("wrong variant: {other:?}"), // audit-allow: test
        }
    }

    #[test]
    fn filter_set_roundtrip() {
        // Two protocol types (IPv4, IPv6): the length field is the BYTE
        // length of the list (4), not the entry count (2) (8.35).
        let types = [0x08, 0x00, 0x86, 0xDD];
        let req = build_filter_net_type_set(4, &types);
        assert_eq!(req[0], BNEP_TYPE_CONTROL); // audit-allow: test
        assert_eq!(req[1], BNEP_CMD_FILTER_NET_TYPE_SET); // audit-allow: test
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), 4); // audit-allow: test
        let parsed = parse_control(&req).expect("parse"); // audit-allow: test
        match parsed {
            BnepControl::FilterNetTypeSet { len, types } => {
                assert_eq!(len, 4); // audit-allow: test
                assert_eq!(types, types.to_vec()); // audit-allow: test
            }
            other => panic!("wrong variant: {other:?}"), // audit-allow: test
        }
        // Truncated and odd-length lists are errors, not silent short reads.
        let short = [
            BNEP_TYPE_CONTROL,
            BNEP_CMD_FILTER_NET_TYPE_SET,
            0x00,
            0x04,
            0x08,
        ];
        assert!(parse_control(&short).is_err()); // audit-allow: test
        let odd = [
            BNEP_TYPE_CONTROL,
            BNEP_CMD_FILTER_NET_TYPE_SET,
            0x00,
            0x03,
            0x08,
            0x00,
            0x86,
        ];
        assert!(parse_control(&odd).is_err()); // audit-allow: test
    }

    #[test]
    fn connect_rejects_bad_uuid_sizes_and_truncation() {
        // Invalid size class (not 2/4/16) errors (8.36).
        let bad_size = [
            BNEP_TYPE_CONTROL,
            BNEP_CMD_CONNECT_REQ,
            0x03,
            0x01,
            0x02,
            0x03,
        ];
        assert!(parse_control(&bad_size).is_err()); // audit-allow: test
        let bad_resp = [
            BNEP_TYPE_CONTROL,
            BNEP_CMD_CONNECT_RESP,
            0x05,
            0x00,
            0x00,
            1,
            2,
            3,
            4,
            5,
        ];
        assert!(parse_control(&bad_resp).is_err()); // audit-allow: test
        // Valid size class but truncated UUID errors instead of silently
        // truncating (the old `unwrap_or(&[])` behaviour).
        let truncated = [BNEP_TYPE_CONTROL, BNEP_CMD_CONNECT_REQ, 0x02, 0x11];
        assert!(parse_control(&truncated).is_err()); // audit-allow: test
        // A well-formed connect request round-trips.
        let pkt = build_connect_request(2, &BNEP_SERVICE_PANU.to_be_bytes());
        let parsed = parse_control(&pkt).expect("parse connect"); // audit-allow: test
        match parsed {
            BnepControl::Connect { uuid_size, src } => {
                assert_eq!(uuid_size, 2); // audit-allow: test
                assert_eq!(src, BNEP_SERVICE_PANU.to_be_bytes()); // audit-allow: test
            }
            other => panic!("wrong variant: {other:?}"), // audit-allow: test
        }
    }

    #[test]
    fn not_understood_roundtrip() {
        let p = build_command_not_understood(0x55);
        let parsed = parse_control(&p).expect("parse"); // audit-allow: test
        match parsed {
            BnepControl::NotUnderstood(c) => assert_eq!(c, 0x55), // audit-allow: test
            _ => panic!("wrong variant"),                         // audit-allow: test
        }
    }
}
