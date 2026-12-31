//! LMP and L2CAP packet codecs (pure Rust, offline-testable).
//!
//! These are the wire primitives used by the KNOB / BIAS / BLUFFS / BrakTooth
//! attack engines and the L2CAP probing modules. All parse functions return
//! `Result` and never panic on malformed input.
//!
//! - LMP (Link Manager Protocol) PDUs travel inside ACL data on the LM
//!   connection (dest CID 0x0001 on the controller side). Stock BlueZ stacks
//!   refuse to let applications inject them — the codecs exist so attack
//!   engines can build/parse them over an `HCI_CHANNEL_USER` controller.
//! - L2CAP signalling (CID 0x0001) and connection-oriented channels (dynamic
//!   PSMs) are what BlueFrag / BlueBorne / BrakTooth class attacks ride on.

use anyhow::{Result, anyhow};

// ---------------------------------------------------------------------------
// L2CAP
// ---------------------------------------------------------------------------

/// Well-known L2CAP channel identifiers.
pub const L2CAP_CID_SIGNALING: u16 = 0x0001;
/// LMP messages tunnel over the LM channel on the controller side.
pub const L2CAP_CID_LM: u16 = 0x0001;
/// Attribute protocol (BLE GATT) CID.
pub const L2CAP_CID_ATT: u16 = 0x0004;
/// Security Manager protocol (BLE SMP) CID.
pub const L2CAP_CID_SMP: u16 = 0x0006;

/// Signalling command codes (BR/EDR).
pub const L2CAP_CONN_REQ: u8 = 0x02;
pub const L2CAP_CONN_RESP: u8 = 0x03;
pub const L2CAP_CONFIG_REQ: u8 = 0x04;
pub const L2CAP_CONFIG_RESP: u8 = 0x05;
pub const L2CAP_DISCONN_REQ: u8 = 0x06;
pub const L2CAP_DISCONN_RESP: u8 = 0x07;
pub const L2CAP_ECHO_REQ: u8 = 0x08;
pub const L2CAP_ECHO_RESP: u8 = 0x09;
pub const L2CAP_INFO_REQ: u8 = 0x0A;
pub const L2CAP_INFO_RESP: u8 = 0x0B;

/// Connection response result codes.
pub const L2CAP_CONN_RESP_SUCCESS: u16 = 0x0000;
pub const L2CAP_CONN_RESP_PSM_NOT_SUPPORTED: u16 = 0x0002;
pub const L2CAP_CONN_RESP_SECURITY_BLOCK: u16 = 0x0003;
/// Connection response "no resources" — used to fingerprint stack behaviour.
pub const L2CAP_CONN_RESP_NO_RESOURCES: u16 = 0x0004;

/// A parsed Basic Mode L2CAP PDU: `len(2) | cid(2) | payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2capPdu {
    pub cid: u16,
    pub payload: Vec<u8>,
}

/// Parse a Basic Mode L2CAP frame from an HCI ACL data payload.
pub fn parse_l2cap(frame: &[u8]) -> Result<L2capPdu> {
    if frame.len() < 4 {
        return Err(anyhow!("L2CAP frame too short: {} bytes", frame.len()));
    }
    let len = u16::from_le_bytes([frame[0], frame[1]]) as usize;
    let cid = u16::from_le_bytes([frame[2], frame[3]]);
    let total = 4usize
        .checked_add(len)
        .ok_or_else(|| anyhow!("L2CAP length overflow"))?;
    if frame.len() < total {
        return Err(anyhow!(
            "L2CAP frame truncated: header says {len}, got {}",
            frame.len() - 4
        ));
    }
    Ok(L2capPdu {
        cid,
        payload: frame[4..total].to_vec(),
    })
}

/// Build a Basic Mode L2CAP frame, rejecting payloads larger than `u16::MAX`.
pub fn build_l2cap(cid: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(payload.len()).map_err(|e| {
        anyhow!(
            "L2CAP payload length {} exceeds u16::MAX: {e}",
            payload.len()
        )
    })?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&cid.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse a BR/EDR signalling packet (CID 0x0001): sequence of
/// `code(1) | id(1) | len(2) | data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2capSignal {
    pub code: u8,
    pub id: u8,
    pub data: Vec<u8>,
}

pub fn parse_signaling(payload: &[u8]) -> Result<Vec<L2capSignal>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= payload.len() {
        let header = payload
            .get(off..off + 4)
            .ok_or_else(|| anyhow!("signaling PDU header truncated at offset {off}"))?;
        let code = header[0];
        let id = header[1];
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let data_start = off
            .checked_add(4)
            .ok_or_else(|| anyhow!("signaling PDU offset overflow"))?;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| anyhow!("signaling PDU length overflow"))?;
        let data = payload
            .get(data_start..data_end)
            .ok_or_else(|| anyhow!("signaling PDU truncated at offset {data_start}"))?
            .to_vec();
        out.push(L2capSignal { code, id, data });
        off = data_end;
    }
    if off != payload.len() {
        return Err(anyhow!(
            "trailing truncated L2CAP signaling header ({} bytes)",
            payload.len() - off
        ));
    }
    Ok(out)
}

/// Build a Connection Request signaling PDU payload.
pub fn build_conn_req(id: u8, psm: u16, source_cid: u16) -> Vec<u8> {
    let mut data = Vec::with_capacity(8);
    data.push(L2CAP_CONN_REQ);
    data.push(id);
    data.extend_from_slice(&4u16.to_le_bytes());
    data.extend_from_slice(&psm.to_le_bytes());
    data.extend_from_slice(&source_cid.to_le_bytes());
    data
}

/// Build an Information Request signaling PDU payload (extended features mask).
pub fn build_info_req(id: u8, info_type: u16) -> Vec<u8> {
    let mut data = Vec::with_capacity(6);
    data.push(L2CAP_INFO_REQ);
    data.push(id);
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&info_type.to_le_bytes());
    data
}

/// Information request types.
pub const L2CAP_INFO_CONNLESS_MTU: u16 = 0x0001;
/// Extended features mask — bit 5 = ERTM, bit 6 = streaming, bit 3 = FCS.
pub const L2CAP_INFO_EXTENDED_FEATURES: u16 = 0x0002;

/// PSM values of interest for probing.
pub const PSM_SDP: u16 = 0x0001;
pub const PSM_RFCOMM: u16 = 0x0003;
pub const PSM_BNEP: u16 = 0x000F;
pub const PSM_HID_CONTROL: u16 = 0x0011;
pub const PSM_HID_INTERRUPT: u16 = 0x0013;
/// AVCTP control channel (Bluetooth AVRCP transport).
pub const PSM_AVCTP: u16 = 0x0017;
/// AVDTP signalling channel.
pub const PSM_AVDTP: u16 = 0x0019;
/// AVCTP browsing channel. The Assigned Numbers register `0x001B` as
/// AVCTP_Browsing; there is no separate "AVDTP media" PSM — the AVDTP media
/// transport rides the signalling channel (0x0019). The previous code
/// declared the same value twice under two names, so the probe printed
/// "AVDTP-Media OPEN" for what is actually AVCTP browsing.
pub const PSM_AVCTP_BROWSING: u16 = 0x001B;
/// GATT over BR/EDR. This is the channel the Android Fluoride GATT
/// underflow (CVE-2023-40129) is reached over.
pub const PSM_GATT: u16 = 0x001F;
pub const PSM_A2MP: u16 = 0x0007;
/// GAP (Generic Access Profile) service channels.
pub const PSM_GAP_SVC: u16 = 0x1003;
pub const PSM_GAP_GEN: u16 = 0x1005;
pub const PSM_GAP: u16 = 0x1007;
/// First dynamically-allocatable PSM.
pub const PSM_L2CAP_DYNAMIC_START: u16 = 0x1001;

// ---------------------------------------------------------------------------
// LMP
// ---------------------------------------------------------------------------

/// LMP PDU opcodes per Bluetooth Core Spec Vol 2, Part C Table 5.1.
///
/// Standard 7-bit opcodes (`0..=123`) encode as a 1-byte header
/// `(opcode << 1) | (tid & 1)`. Escape opcodes (`124..=127`) encode as a
/// 2-byte header `[(escape << 1) | (tid & 1), ext_opcode]` and are represented
/// in `raw()` as `(escape << 8) | ext_opcode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LmpOpcode {
    /// `LMP_accepted` (7-bit opcode 3).
    Accepted,
    /// `LMP_not_accepted` (7-bit opcode 4).
    NotAccepted,
    /// `LMP_detach` (7-bit opcode 7).
    Detach,
    /// `LMP_encryption_key_size_req` (7-bit opcode 16 / 0x10).
    EncryptionKeySizeReq,
    /// `LMP_setup_complete` (7-bit opcode 49 / 0x31).
    SetupComplete,
    /// `LMP_host_connection_req` (7-bit opcode 51 / 0x33).
    HostConnectionReq,
    /// `LMP_features_req_ext` (escape 127, extended opcode 3).
    FeaturesReqExt,
    /// `LMP_features_res_ext` (escape 127, extended opcode 4).
    FeaturesResExt,
    /// `LMP_pause_encryption_aes_req` (escape 127, extended opcode 21).
    AesCfb,
    /// Any other standard (`<= 123`) or escape (`(escape << 8) | ext`) opcode.
    Unknown(u16),
}

impl LmpOpcode {
    /// Decode a standard 7-bit opcode (`0..=123`).
    pub fn from_standard(op7: u8) -> Self {
        match op7 {
            0x03 => Self::Accepted,
            0x04 => Self::NotAccepted,
            0x07 => Self::Detach,
            0x10 => Self::EncryptionKeySizeReq,
            0x31 => Self::SetupComplete,
            0x33 => Self::HostConnectionReq,
            other => Self::Unknown(u16::from(other)),
        }
    }

    /// Decode an escape opcode (`escape in 124..=127`, `ext_opcode in 0..=255`).
    pub fn from_escape(escape: u8, ext_opcode: u8) -> Self {
        match (escape, ext_opcode) {
            (127, 3) => Self::FeaturesReqExt,
            (127, 4) => Self::FeaturesResExt,
            (127, 21) => Self::AesCfb,
            (esc, ext) => Self::Unknown((u16::from(esc) << 8) | u16::from(ext)),
        }
    }

    /// Decode from the first one or two wire bytes of an LMP PDU.
    pub fn from_header(op1: u8, op2: u8) -> Self {
        let op7 = op1 >> 1;
        if op7 >= 124 {
            Self::from_escape(op7, op2)
        } else {
            Self::from_standard(op7)
        }
    }

    /// Canonical numeric representation: `0..=123` for standard 7-bit opcodes,
    /// `(escape << 8) | ext_opcode` for escape opcodes (`escape in 124..=127`).
    pub fn raw(self) -> u16 {
        match self {
            Self::Accepted => 0x0003,
            Self::NotAccepted => 0x0004,
            Self::Detach => 0x0007,
            Self::EncryptionKeySizeReq => 0x0010,
            Self::SetupComplete => 0x0031,
            Self::HostConnectionReq => 0x0033,
            Self::FeaturesReqExt => (127u16 << 8) | 3,
            Self::FeaturesResExt => (127u16 << 8) | 4,
            Self::AesCfb => (127u16 << 8) | 21,
            Self::Unknown(v) => v,
        }
    }

    /// True if this opcode uses a 2-byte escape header (`124..=127`).
    pub fn is_escape(self) -> bool {
        let high = (self.raw() >> 8) as u8;
        (124..=127).contains(&high)
    }
}

/// A parsed LMP PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LmpPdu {
    pub opcode: LmpOpcode,
    pub tid: u8,
    pub payload: Vec<u8>,
}

/// Parse an LMP PDU per Core Spec Vol 2, Part C §4.
///
/// Standard opcodes (`0..=123`) occupy a single header octet `(opcode << 1) | tid`;
/// escape opcodes (`124..=127`) occupy two header octets `[(escape << 1) | tid, ext]`.
pub fn parse_lmp(data: &[u8]) -> Result<LmpPdu> {
    let first = *data.first().ok_or_else(|| anyhow!("LMP PDU empty"))?;
    let tid = first & 0x01;
    let op7 = first >> 1;
    if op7 >= 124 {
        let ext = *data
            .get(1)
            .ok_or_else(|| anyhow!("LMP escape PDU (escape {op7}) missing extended opcode byte"))?;
        let payload = data.get(2..).unwrap_or(&[]).to_vec();
        Ok(LmpPdu {
            opcode: LmpOpcode::from_escape(op7, ext),
            tid,
            payload,
        })
    } else {
        let payload = data.get(1..).unwrap_or(&[]).to_vec();
        Ok(LmpPdu {
            opcode: LmpOpcode::from_standard(op7),
            tid,
            payload,
        })
    }
}

/// Build an LMP PDU per Core Spec Vol 2, Part C §4.
pub fn build_lmp(opcode: LmpOpcode, tid: u8, payload: &[u8]) -> Vec<u8> {
    let raw = opcode.raw();
    let tid_bit = tid & 0x01;
    if opcode.is_escape() {
        let escape = ((raw >> 8) & 0x7F) as u8;
        let ext = (raw & 0xFF) as u8;
        let mut out = Vec::with_capacity(2 + payload.len());
        out.push((escape << 1) | tid_bit);
        out.push(ext);
        out.extend_from_slice(payload);
        out
    } else {
        let op7 = (raw & 0x7F) as u8;
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push((op7 << 1) | tid_bit);
        out.extend_from_slice(payload);
        out
    }
}

/// `LMP_encryption_key_size_req` payload: single byte `key_size` (1..=16).
pub fn build_key_size_req(key_size: u8) -> Vec<u8> {
    build_lmp(LmpOpcode::EncryptionKeySizeReq, 0, &[key_size])
}

/// Parse the key size out of `LMP_encryption_key_size_req`.
pub fn parse_key_size(payload: &[u8]) -> Result<u8> {
    payload
        .first()
        .copied()
        .ok_or_else(|| anyhow!("key size PDU empty"))
}

/// `LMP_features_req_ext` payload (Core Spec Vol 2, Part C §4.2.7.5):
/// `features_page(1) | max_supported_page(1) | extended_lmp_features(8)`.
pub fn build_features_ext_req_with_max(
    page: u8,
    max_supported_page: u8,
    features: [u8; 8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(10);
    payload.push(page);
    payload.push(max_supported_page);
    payload.extend_from_slice(&features);
    build_lmp(LmpOpcode::FeaturesReqExt, 0, &payload)
}

/// Build `LMP_features_req_ext` with `max_supported_page = page.max(2)`.
pub fn build_features_ext_req(page: u8, features: [u8; 8]) -> Vec<u8> {
    build_features_ext_req_with_max(page, page.max(2), features)
}

/// Parse an extended features payload (`features_page(1) | max_supported_page(1) |
/// features(8)`) -> `(page, max_supported_page, feature_mask)`.
pub fn parse_features_ext_full(payload: &[u8]) -> Result<(u8, u8, u64)> {
    if payload.len() < 10 {
        return Err(anyhow!(
            "extended features PDU too short: {} bytes (need 10)",
            payload.len()
        ));
    }
    let page = payload[0];
    let max_supported_page = payload[1];
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(
        payload
            .get(2..10)
            .ok_or_else(|| anyhow!("extended features mask truncated"))?,
    );
    Ok((page, max_supported_page, u64::from_le_bytes(bytes)))
}

/// Parse an extended features response -> `(page, feature_mask)`.
pub fn parse_features_ext(payload: &[u8]) -> Result<(u8, u64)> {
    let (page, _max_page, mask) = parse_features_ext_full(payload)?;
    Ok((page, mask))
}

/// LMP error codes per Bluetooth Core Spec Vol 1, Part F §2 Table 2.1.
/// `0x19` = Unknown LMP PDU.
pub const LMP_ERROR_UNSUPPORTED_LMP_PDU: u8 = 0x19;
/// `0x1A` = Unsupported Remote Feature / Unsupported LMP Feature.
pub const LMP_ERROR_UNSUPPORTED_REMOTE_FEATURE: u8 = 0x1A;
/// `0x25` = Encryption Mode Not Acceptable.
pub const LMP_ERROR_ENCRYPTION_MODE_NOT_ACCEPTABLE: u8 = 0x25;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l2cap_roundtrip() {
        let payload = [1u8, 2, 3, 4, 5];
        let frame = build_l2cap(0x0040, &payload).expect("build"); // audit-allow: test
        let parsed = parse_l2cap(&frame).expect("parse"); // audit-allow: test
        assert_eq!(parsed.cid, 0x0040); // audit-allow: test
        assert_eq!(parsed.payload, payload.to_vec()); // audit-allow: test
    }

    #[test]
    fn l2cap_oversized_payload_rejected() {
        let huge = vec![0u8; usize::from(u16::MAX) + 1];
        assert!(build_l2cap(0x0040, &huge).is_err()); // audit-allow: test
    }

    #[test]
    fn l2cap_truncated_rejected() {
        let bad = [3u8, 0, 0x40, 0, 1, 2];
        assert!(parse_l2cap(&bad).is_err()); // audit-allow: test
        let tiny = [1u8, 0, 0];
        assert!(parse_l2cap(&tiny).is_err()); // audit-allow: test
    }

    #[test]
    fn signaling_parse_and_trailing_bytes_rejected() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&build_conn_req(0x07, PSM_RFCOMM, 0x0041));
        let pdus = parse_signaling(&payload).expect("parse"); // audit-allow: test
        assert_eq!(pdus.len(), 1); // audit-allow: test
        assert_eq!(pdus[0].code, L2CAP_CONN_REQ); // audit-allow: test
        assert_eq!(pdus[0].id, 0x07); // audit-allow: test

        payload.extend_from_slice(&[0x02, 0x08]);
        assert!(parse_signaling(&payload).is_err()); // audit-allow: test
    }

    #[test]
    fn lmp_standard_and_escape_roundtrip() {
        // Standard 7-bit opcode: EncryptionKeySizeReq = 0x10 -> 1-byte header (0x20 | tid).
        let ks = build_key_size_req(1);
        assert_eq!(ks, vec![0x20, 0x01]); // audit-allow: test
        let parsed = parse_lmp(&ks).expect("parse key size"); // audit-allow: test
        assert_eq!(parsed.opcode, LmpOpcode::EncryptionKeySizeReq); // audit-allow: test
        assert_eq!(parsed.tid, 0); // audit-allow: test
        assert_eq!(parsed.payload, vec![1]); // audit-allow: test

        // Escape opcode: FeaturesReqExt = (127, 3) -> 2-byte header [0xFE, 0x03] + 10-byte payload.
        let feats = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let req = build_features_ext_req_with_max(1, 2, feats);
        assert_eq!(req.len(), 12); // audit-allow: test
        assert_eq!(&req[..2], &[0xFE, 0x03]); // audit-allow: test
        let p = parse_lmp(&req).expect("parse ext"); // audit-allow: test
        assert_eq!(p.opcode, LmpOpcode::FeaturesReqExt); // audit-allow: test
        let (page, max_p, mask) = parse_features_ext_full(&p.payload).expect("ext payload"); // audit-allow: test
        assert_eq!(page, 1); // audit-allow: test
        assert_eq!(max_p, 2); // audit-allow: test
        assert_eq!(mask, u64::from_le_bytes(feats)); // audit-allow: test
    }
}
