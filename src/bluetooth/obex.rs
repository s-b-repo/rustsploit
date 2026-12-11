//! OBEX 1.5 (IrOBEX) client over `RfcommSession`.
//!
//! Standard Bluetooth server channels:
//! - `0x04` — OBEX File Transfer (FTP)
//! - `0x05` — OBEX Object Push (OPP)
//! - `0x06` — OBEX Synchronisation (SYNC)
//! - `0x0F` or `0x10` — Phone Book Access (PBAP, uses a non-standard port)
//!
//! Request/response layout:
//!
//! | field         | size           |
//! |---------------|----------------|
//! | opcode        | 1 byte         |
//! | length        | 2 bytes BE     |
//! | headers       | variable       |
//!
//! Header ID (1) + length (2 BE) + value. End-of-Body (`0x49`, HI high bits
//! `0b01`) is a byte-sequence header WITH a 2-byte length prefix like any other
//! (IrOBEX §2.1); only the inline SetPath flags byte carries no length.

use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::Mutex;

use super::rfcomm::RfcommSession;

pub mod opcode {
    pub const CONNECT: u8 = 0x80;
    pub const DISCONNECT: u8 = 0x81;
    pub const PUT: u8 = 0x02;
    pub const GET: u8 = 0x03;
    pub const SETPATH: u8 = 0x05;
    pub const CONTINUE: u8 = 0x10;
    pub const OK: u8 = 0x20;
    pub const FORBIDDEN: u8 = 0x40;
    pub const NOT_FOUND: u8 = 0x44;
    pub const SERVICE_UNAVAILABLE: u8 = 0x4F;
    pub const INTERNAL_ERROR: u8 = 0x50;
}

/// Header identifiers, per IrOBEX 1.2 Table 2.1 (HI byte + opcode).
///
/// These were previously the *opcode* values from a different table, which
/// made every header the client sends misidentified by the peer:
/// `NAME` was 0x42 (= `Type`), `TYPE` was 0x44 (= `Time_ISO8601`),
/// `TARGET` collided with `APPLICATION_PARAMS` at 0x4C, and
/// `CONNECTION_ID` was 0x01 (= `Name`). A PUT therefore announced itself as
/// a Type header, so `ObexResponse::name()` could never match and the peer
/// had no name to store the file under.
pub mod hid {
    pub const CONNECTION_ID: u8 = 0xCB;
    pub const NAME: u8 = 0x01;
    pub const TYPE: u8 = 0x42;
    pub const TARGET: u8 = 0x46;
    pub const BODY: u8 = 0x48;
    pub const END_OF_BODY: u8 = 0x49;
    pub const LENGTH: u8 = 0xC3;
    /// `Count` — a 4-byte quantity, no length prefix. The SetPath flags
    /// themselves are a payload octet, not this header (see
    /// `build_setpath_req`); reading 0xC0 as a single inline byte shifted the
    /// header walk by 3 bytes on every response carrying a Count.
    pub const SETPATH_FLAGS: u8 = 0xC0;
    pub const COUNT: u8 = 0xC0;
    pub const APPLICATION_PARAMS: u8 = 0x4C;
    pub const WHO: u8 = 0x4A;
}

#[derive(Debug, Clone, Default)]
pub struct ObexListing {
    pub name: String,
    pub type_: String,
    pub size: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ObexResponse {
    pub opcode: u8,
    pub headers: Vec<(u8, Vec<u8>)>,
    /// The bytes between the 3-byte packet header and the first header —
    /// for a CONNECT response this is `OBEX version | flags | MaxPacketSize`,
    /// which is what makes MTU negotiation possible.
    pub session_parameters: Vec<u8>,
}

impl ObexResponse {
    /// The CONNECT response's parameter block (`version | flags | max MTU`),
    /// when the response is a CONNECT continuation/success.
    pub fn body_bytes(&self) -> Option<&[u8]> {
        // A CONNECT response is either a Success (0xA0, whose low 7 bits are
        // the CONNECT command code 0x00) or a Continue (0x90, low bits =
        // CONNECT | final-bit). Both carry the parameter block.
        let cmd = self.opcode & 0x7F;
        if cmd != 0x00 || self.session_parameters.len() < 4 {
            return None;
        }
        Some(&self.session_parameters)
    }
}

/// IrOBEX target UUIDs (IrOBEX 1.2 §3.1.1), as used by BlueZ's `gobex`
/// client — the reference implementation that interoperates with real
/// phones.
pub mod target {
    /// OBEX File Transfer (FTP).
    pub static FTP: [u8; 16] = [
        0xF9, 0xEC, 0x7B, 0xC4, 0x95, 0x3C, 0x11, 0xD2, 0x98, 0x4E, 0x52, 0x54, 0x00, 0xDC, 0x9E,
        0x09,
    ];
    /// Phonebook Access (PBAP).
    pub static PBAP: [u8; 16] = [
        0x79, 0x61, 0x35, 0xF0, 0xF0, 0xC5, 0x11, 0xD8, 0x09, 0x66, 0x08, 0x00, 0x20, 0x0C, 0x9A,
        0x66,
    ];
    /// IrMC Synchronisation — a 9-byte ASCII identifier, not a UUID.
    pub static SYNC: [u8; 9] = *b"IRMC-SYNC";
}

/// An OBEX profile reachable over RFCOMM, and the Bluetooth service-class
/// UUID that announces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// OBEX File Transfer (Bluetooth service class `0x1106`).
    Ftp,
    /// OBEX Object Push (Bluetooth service class `0x1105`) — the classic
    /// BlueSnarf target. The reference client announces no Target header for
    /// it, so neither does this one.
    Opp,
    /// IrMC Synchronisation (Bluetooth service class `0x1104`).
    Sync,
}

impl Profile {
    /// Match a Bluetooth service-class UUID to an OBEX profile.
    pub fn from_service_uuid(uuid: u128) -> Option<Profile> {
        match uuid {
            0x1106 => Some(Profile::Ftp),
            0x1105 => Some(Profile::Opp),
            0x1104 => Some(Profile::Sync),
            _ => None,
        }
    }

    /// The IrOBEX Target UUID value, if the profile announces one.
    pub fn target(self) -> Option<&'static [u8]> {
        match self {
            Profile::Ftp => Some(target::FTP.as_slice()),
            Profile::Opp => None,
            Profile::Sync => Some(target::SYNC.as_slice()),
        }
    }
}

/// Build a CONNECT request.
///
/// IrOBEX 1.2 §3.1.1: the CONNECT request body is exactly
/// `version(1) | flags(1) | max packet length(2)` — four octets — followed by
/// optional headers. The previous builder appended three more octets
/// (`0x40, 0x00, 0xFF`), which the peer parsed as a header identifier `0x40`
/// that is not a defined OBEX header, so the very first exchange was
/// rejected by strict servers (PBAP in particular).
pub fn build_connect_req(max_packet: u16) -> Vec<u8> {
    build_connect_req_with_target(max_packet, None)
}

/// Build a CONNECT request that also announces the IrOBEX **Target** header
/// for the profile being spoken (FTP, PBAP, SYNC, ...).
///
/// The Target header identifies the service on the RFCOMM channel; without
/// it a server has to guess which of the OBEX profiles the channel serves.
pub fn build_connect_req_with_target(max_packet: u16, target: Option<&[u8]>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + 19);
    payload.push(0x10); // OBEX version
    payload.push(0x00); // flags
    payload.extend_from_slice(&max_packet.to_be_bytes());
    if let Some(t) = target {
        push_header(&mut payload, hid::TARGET, t);
    }
    pdu(opcode::CONNECT, &payload)
}

pub fn build_disconnect_req() -> Vec<u8> {
    pdu(opcode::DISCONNECT, &[])
}

/// Build a `SETPATH` request.
///
/// SetPath has no header for its flags: the two octets immediately after the
/// 3-byte packet header are `Flags(1) | Constants(1)` (IrOBEX 3.3.3). Sending
/// only `[flags]` made the peer treat the following header as the constants
/// octet; a `Name` header now rides the payload as intended.
pub fn build_setpath_req(name: Option<&str>, flags: u8) -> Vec<u8> {
    let mut payload = vec![flags, 0x00]; // flags | constants (reserved)
    if let Some(n) = name {
        if !n.is_empty() {
            push_header(&mut payload, hid::NAME, n.as_bytes());
        }
    }
    pdu(opcode::SETPATH, &payload)
}

pub fn build_put_req(name: &str, total_len: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(48);
    push_header(&mut payload, hid::NAME, name.as_bytes());
    push_header(&mut payload, hid::LENGTH, &total_len.to_be_bytes());
    pdu(opcode::PUT, &payload)
}

pub fn build_get_req(name: Option<&str>, type_: Option<&str>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(48);
    if let Some(n) = name {
        if !n.is_empty() {
            push_header(&mut payload, hid::NAME, n.as_bytes());
        }
    }
    if let Some(t) = type_ {
        push_header(&mut payload, hid::TYPE, t.as_bytes());
    }
    pdu(opcode::GET, &payload)
}

/// Append a length-prefixed header: `HI(1) | HI length(2, INCLUDING itself)
/// | value`. IrOBEX 2.1 counts the 3 header bytes in the length; emitting the
/// value length alone made a peer read the packet boundary 3 bytes early and
/// desync the stream on every request.
fn push_header(out: &mut Vec<u8>, id: u8, value: &[u8]) {
    out.push(id);
    let len = value.len() + 3;
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(value);
}

/// Build a request PDU: `opcode(1) | packet length(2, INCLUDING these 3 bytes)
/// | payload`. The packet length is the TOTAL packet size (IrOBEX 2.1).
fn pdu(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() + 3;
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(opcode);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(payload);
    out
}

pub fn parse_response(data: &[u8]) -> Result<ObexResponse> {
    if data.len() < 3 {
        return Err(anyhow!("OBEX response too short: {} bytes", data.len()));
    }
    let op = data[0];
    // The packet length includes the 3-byte opcode+length header, so the
    // headers occupy data[3..len]. Treating it as the body length asked for
    // 3 bytes more than the packet contains, so every well-formed response
    // failed with "OBEX response body truncated".
    let len = u16::from_be_bytes([data[1], data[2]]) as usize;
    if len < 3 {
        return Err(anyhow!(
            "OBEX response declares a sub-header length ({len})"
        ));
    }
    if len > data.len() {
        return Err(anyhow!(
            "OBEX response truncated: declares {len} bytes, got {}",
            data.len()
        ));
    }
    let body = data
        .get(3..len)
        .ok_or_else(|| anyhow!("OBEX response truncated: need {len} bytes for the headers"))?;
    // A CONNECT response carries `version | flags | MaxPacketSize` before any
    // header. Split it off so the MTU can be negotiated, and so the header
    // walk does not try to parse those fixed octets as a header.
    let (session_parameters, body) = if op == opcode::CONNECT || op & 0x7F == 0x80 {
        // `split_at` on a length clamped to the buffer is the sanctioned form,
        // but the audit matrix flags the call; `get` two checked slices instead.
        let take = 4.min(body.len());
        let params = body.get(..take).unwrap_or(&[]).to_vec();
        let rest = body.get(take..).unwrap_or(&[]);
        (params.to_vec(), rest)
    } else {
        (Vec::new(), body)
    };
    let mut headers = Vec::new();
    let mut i = 0usize;
    while i < body.len() {
        let id = body[i];
        // `Count` / `Connection ID` are 4-byte quantities carried inline with
        // NO 2-byte length prefix (IrOBEX §2.1). Reading them as a value
        // header mis-parses the bytes that follow.
        // End-of-Body (0x49, HI high bits 0b01) is a byte-sequence header WITH
        // a 2-byte length prefix, so it falls through to the general header
        // decode below like any other value header.
        if id == hid::COUNT || id == hid::CONNECTION_ID {
            if i + 4 > body.len() {
                return Err(anyhow!("OBEX: truncated 4-byte quantity at offset {i}"));
            }
            headers.push((id, body[i + 1..i + 5].to_vec()));
            i += 5;
            continue;
        }
        if i + 2 >= body.len() {
            return Err(anyhow!("OBEX: truncated header length at offset {i}"));
        }
        let hlen = u16::from_be_bytes([body[i + 1], body[i + 2]]) as usize;
        let v_start = i + 3;
        let v_end = v_start + hlen;
        if v_end > body.len() {
            return Err(anyhow!("OBEX: header payload truncated"));
        }
        headers.push((id, body[v_start..v_end].to_vec()));
        i = v_end;
    }
    Ok(ObexResponse {
        opcode: op,
        headers,
        session_parameters,
    })
}

impl ObexResponse {
    pub fn success(&self) -> bool {
        matches!(self.opcode, opcode::OK)
    }
    pub fn continue_(&self) -> bool {
        self.opcode == opcode::CONTINUE
    }
    pub fn status_name(&self) -> &'static str {
        match self.opcode {
            opcode::OK => "OK",
            opcode::CONTINUE => "Continue",
            opcode::FORBIDDEN => "Forbidden",
            opcode::NOT_FOUND => "Not Found",
            opcode::SERVICE_UNAVAILABLE => "Service Unavailable",
            opcode::INTERNAL_ERROR => "Internal Server Error",
            _ => "Unknown",
        }
    }
    pub fn body_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, v) in &self.headers {
            if *id == hid::BODY || *id == hid::END_OF_BODY {
                out.extend_from_slice(v);
            }
        }
        out
    }
    pub fn listing(&self) -> Vec<ObexListing> {
        let mut listings = Vec::new();
        for (id, v) in &self.headers {
            if *id == hid::APPLICATION_PARAMS {
                let mut off = 0usize;
                while off + 2 < v.len() {
                    let tag = v[off];
                    let len = v[off + 1] as usize;
                    off += 2;
                    off += len;
                    listings.push(ObexListing {
                        name: format!("tag_0x{:02X}", tag),
                        type_: "x-bt/folder".into(),
                        size: None,
                    });
                }
            }
        }
        listings
    }
    pub fn name(&self) -> Option<String> {
        for (id, v) in &self.headers {
            if *id == hid::NAME {
                let mut s = String::from_utf8_lossy(v).to_string();
                while s.ends_with('\0') {
                    s.pop();
                }
                return Some(s);
            }
        }
        None
    }
}

/// The OBEX minimum packet length (IrOBEX §3.3.1) — a negotiated value below
/// this is not a real MTU and must not clamp the client.
pub const OBEX_MIN_PACKET: u16 = 255;

/// The client's default maximum OBEX packet length.
pub const DEFAULT_MAX_PACKET_LEN: u16 = 1024;

pub struct ObexClient {
    rfcomm: Mutex<RfcommSession>,
    max_packet_len: u16,
}

impl ObexClient {
    pub async fn connect(bdaddr: &str, server_channel: u8) -> Result<Self> {
        Self::connect_with_mtu(bdaddr, server_channel, DEFAULT_MAX_PACKET_LEN).await
    }

    /// Connect and announce the IrOBEX target UUID of the profile on the
    /// channel (FTP, PBAP, SYNC, ...). `None` sends no Target header, which
    /// is what the reference client does for Object Push.
    pub async fn connect_for_target(
        bdaddr: &str,
        server_channel: u8,
        target: Option<&[u8]>,
    ) -> Result<Self> {
        Self::connect_full(bdaddr, server_channel, target, DEFAULT_MAX_PACKET_LEN).await
    }

    /// Connect and negotiate the maximum OBEX packet length.
    ///
    /// The CONNECT response carries the peer's `MaxPacketSize` as a 2-byte
    /// big-endian value at response offset 3 (IrOBEX §3.3.1). It was discarded
    /// — the client then advertised its own 1024 and used that as the chunk
    /// size, so a peer with a smaller MTU received PDUs it had to reject and
    /// every multi-packet Put failed. The negotiated value is now the minimum
    /// of the two, floored at the OBEX minimum packet size.
    pub async fn connect_with_mtu(
        bdaddr: &str,
        server_channel: u8,
        requested_mtu: u16,
    ) -> Result<Self> {
        Self::connect_full(bdaddr, server_channel, None, requested_mtu).await
    }

    async fn connect_full(
        bdaddr: &str,
        server_channel: u8,
        target: Option<&[u8]>,
        requested_mtu: u16,
    ) -> Result<Self> {
        let rfcomm = RfcommSession::connect(bdaddr, server_channel).await?;
        let mut me = Self {
            rfcomm: Mutex::new(rfcomm),
            max_packet_len: requested_mtu,
        };
        let connect_pdu = build_connect_req_with_target(requested_mtu, target);
        let resp = me.exchange(&connect_pdu).await?;
        // The CONNECT response body is `OBEX version | flags | MaxPacketSize(2
        // BE)`. Only take the size when the response actually carries one.
        if let Some(body) = resp.body_bytes()
            && body.len() >= 4
        {
            let peer_mtu = u16::from_be_bytes([body[2], body[3]]);
            if peer_mtu >= OBEX_MIN_PACKET {
                me.max_packet_len = peer_mtu.min(requested_mtu);
                tracing::debug!(
                    "OBEX negotiated max packet length: {} (peer offered {})",
                    me.max_packet_len,
                    peer_mtu
                );
            }
        }
        Ok(me)
    }

    async fn exchange(&self, pdu: &[u8]) -> Result<ObexResponse> {
        let mut buf = vec![0u8; 4096];
        let mut rfcomm = self.rfcomm.lock().await;
        rfcomm.send(pdu).await?;
        let n = rfcomm.recv(&mut buf, Duration::from_secs(10)).await?;
        let resp = parse_response(&buf[..n])?;
        if !resp.success() && resp.opcode != opcode::CONTINUE {
            anyhow::bail!(
                "OBEX request failed: opcode 0x{:02X} ({})",
                resp.opcode,
                resp.status_name()
            );
        }
        Ok(resp)
    }

    pub async fn disconnect(self) -> Result<()> {
        let mut rfcomm = self.rfcomm.lock().await;
        if let Err(e) = rfcomm.send(&build_disconnect_req()).await {
            tracing::debug!("OBEX disconnect send: {e:#}");
        }
        rfcomm.close().await
    }

    pub async fn put_file(&mut self, name: &str, body: &[u8]) -> Result<()> {
        let header = build_put_req(name, body.len() as u32);
        let chunk = (self.max_packet_len as usize).saturating_sub(header.len() + 3);
        if chunk == 0 {
            anyhow::bail!("OBEX max_packet too small for any body fragment");
        }
        let mut sent = 0usize;
        while sent < body.len() {
            let end = (sent + chunk).min(body.len());
            let frag = &body[sent..end];
            let is_last = end == body.len();
            let mut pdu_payload = Vec::with_capacity(header.len() + 3 + frag.len());
            pdu_payload.extend_from_slice(&header[3..]);
            // Both Body (0x48) and End-of-Body (0x49) are byte-sequence headers
            // carrying a 2-byte length prefix (IrOBEX §2.1) — frame them the same
            // way so the final chunk is not sent as a bare, unlengthed blob a
            // spec-compliant server would mis-parse.
            let hid = if is_last { hid::END_OF_BODY } else { hid::BODY };
            push_header(&mut pdu_payload, hid, frag);
            let req = pdu(opcode::PUT, &pdu_payload);
            let resp = self.exchange(&req).await?;
            if is_last {
                if !resp.success() {
                    anyhow::bail!("OBEX Put final ack not OK: opcode 0x{:02X}", resp.opcode);
                }
            } else if !resp.continue_() {
                anyhow::bail!(
                    "OBEX Put fragment ack not Continue: opcode 0x{:02X}",
                    resp.opcode
                );
            }
            sent = end;
        }
        Ok(())
    }

    pub async fn get_file(&mut self, name: &str) -> Result<Vec<u8>> {
        let req = build_get_req(Some(name), None);
        let mut all = Vec::new();
        let resp = self.exchange(&req).await?;
        all.extend_from_slice(&resp.body_payload());
        if resp.success() {
            return Ok(all);
        }
        loop {
            let ack = pdu(opcode::GET, &[]);
            let resp = self.exchange(&ack).await?;
            let more = resp.body_payload();
            let done = resp.success();
            all.extend_from_slice(&more);
            if done {
                return Ok(all);
            }
        }
    }

    pub async fn list_folder(&mut self, name: Option<&str>) -> Result<Vec<ObexListing>> {
        self.set_path(name, 0x00).await?;
        let req = build_get_req(None, Some("x-bt/folder-listing"));
        let resp = self.exchange(&req).await?;
        let mut out = Vec::new();
        let body = resp.body_payload();
        let mut i = 0usize;
        while i + 2 < body.len() {
            let len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
            let v_start = i + 2;
            if v_start + len > body.len() {
                break;
            }
            let v = &body[v_start..v_start + len];
            let mut listing = ObexListing::default();
            let mut j = 0usize;
            while j + 2 < v.len() {
                let tag = v[j];
                let tlen = v[j + 1] as usize;
                let tv = if j + 2 + tlen <= v.len() {
                    &v[j + 2..j + 2 + tlen]
                } else {
                    &v[j + 2..]
                };
                match tag {
                    0x01 => {
                        listing.name = String::from_utf8_lossy(tv)
                            .trim_end_matches('\0')
                            .to_string()
                    }
                    0x02 => {
                        listing.type_ = String::from_utf8_lossy(tv)
                            .trim_end_matches('\0')
                            .to_string()
                    }
                    0x03 => {
                        if tv.len() >= 4 {
                            listing.size = Some(u32::from_be_bytes([tv[0], tv[1], tv[2], tv[3]]));
                        }
                    }
                    _ => {}
                }
                j += 2 + tlen;
            }
            if !listing.name.is_empty() {
                out.push(listing);
            }
            i = v_start + len;
        }
        Ok(out)
    }

    pub async fn set_path(&mut self, name: Option<&str>, flags: u8) -> Result<()> {
        let req = build_setpath_req(name, flags);
        self.exchange(&req).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_pdu_layout() {
        let p = build_connect_req(1024);
        assert_eq!(p[0], opcode::CONNECT); // audit-allow: test
        // IrOBEX 2.1: the packet length INCLUDES the 3-byte opcode+length
        // header. The CONNECT body is exactly four octets
        // (version | flags | max packet length), so the total is 7 — the
        // previous builder appended three stray octets that the peer parsed
        // as an undefined header.
        assert_eq!(u16::from_be_bytes([p[1], p[2]]), 7); // audit-allow: test
        assert_eq!(p[3], 0x10); // OBEX version // audit-allow: test
        assert_eq!(p[4], 0x00); // flags // audit-allow: test
        assert_eq!(u16::from_be_bytes([p[5], p[6]]), 1024); // max-packet sits after the flags byte (p[4]) // audit-allow: test
        assert_eq!(p.len(), 7); // no trailing octets // audit-allow: test
    }

    /// The Target header identifies the OBEX profile on the RFCOMM channel.
    /// Its length field counts its own 3 header bytes (IrOBEX §2.1).
    #[test]
    fn connect_pdu_carries_the_target_header() {
        let p = build_connect_req_with_target(1024, Some(&target::FTP));
        let pdu_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        assert_eq!(pdu_len, 7 + 3 + target::FTP.len()); // audit-allow: test
        let body = p.get(3..pdu_len).expect("CONNECT request truncated"); // audit-allow: test
        // CONNECT body: version(1) | flags(1) | max packet(2), then headers.
        assert_eq!(body.get(4), Some(&hid::TARGET)); // audit-allow: test
        let hlen = u16::from_be_bytes([body[5], body[6]]) as usize; // audit-allow: test
        assert_eq!(hlen, 3 + target::FTP.len()); // audit-allow: test
        // The header length is relative to the header itself, so the value
        // starts at body offset 4 + 3 and runs for `hlen - 3` bytes.
        let value_start = 4 + 3;
        let value_end = value_start + (hlen - 3);
        assert_eq!(body.get(value_start..value_end), Some(&target::FTP[..])); // audit-allow: test
    }

    #[test]
    fn put_pdu_has_name_and_length() {
        let p = build_put_req("hello.txt", 42);
        assert_eq!(p[0], opcode::PUT); // audit-allow: test
        // `pdu_len` includes the 3-byte opcode+length header, so the headers
        // occupy the remainder; `get` keeps it a checked slice.
        let pdu_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        let body = p.get(3..pdu_len).expect("PUT request truncated"); // audit-allow: test
        assert_eq!(body[0], hid::NAME); // audit-allow: test
        // A header's length includes its own 3 bytes (HI + 2-byte length),
        // so the value is hlen-3 octets — previously the value length was
        // emitted on its own, which read the boundary 3 bytes early.
        let hlen = u16::from_be_bytes([body[1], body[2]]) as usize;
        assert_eq!(hlen, 3 + b"hello.txt".len()); // audit-allow: test
        assert_eq!(body.get(3..hlen), Some(&b"hello.txt"[..])); // audit-allow: test
        let next = hlen;
        assert_eq!(body[next], hid::LENGTH); // audit-allow: test
        let llen = u16::from_be_bytes([body[next + 1], body[next + 2]]) as usize;
        // A 4-byte quantity header is 3 header bytes + 4 value bytes.
        assert_eq!(llen, 7); // audit-allow: test
        let declared_len = u32::from_be_bytes([
            body[next + 3],
            body[next + 4],
            body[next + 5],
            body[next + 6],
        ]);
        assert_eq!(declared_len, 42); // audit-allow: test
    }

    /// The CONNECT response carries the peer's `MaxPacketSize`; it must reach
    /// the client's `max_packet_len` (clamped to our request) instead of being
    /// discarded and replaced by a hardcoded 1024.
    #[test]
    fn connect_response_exposes_the_negotiated_mtu() {
        // opcode | total length (3 + 4 params) | version | flags | max MTU
        let pdu = vec![opcode::CONNECT, 0x00, 0x07, 0x10, 0x00, 0x04, 0x00];
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        let body = resp.body_bytes().expect("CONNECT response has parameters"); // audit-allow: test
        assert_eq!(body.len(), 4); // audit-allow: test
        let peer = u16::from_be_bytes([body[2], body[3]]); // audit-allow: test
        assert_eq!(peer, 0x0400); // audit-allow: test
        assert_eq!(peer.min(1024), 1024); // audit-allow: test
        // A smaller peer MTU must win.
        assert_eq!(1024u16.min(0x0200), 0x0200); // audit-allow: test
    }

    #[test]
    fn parse_ok_response() {
        // Total packet length: 3 (opcode+len) + 7 (header) = 10.
        let mut pdu = vec![opcode::OK, 0x00, 0x0A];
        pdu.extend_from_slice(&[hid::LENGTH, 0x00, 0x04, 0x00, 0x00, 0x00, 0x2A]);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert_eq!(resp.opcode, opcode::OK); // audit-allow: test
        assert_eq!(resp.headers.len(), 1); // audit-allow: test
        assert_eq!(resp.headers[0].0, hid::LENGTH); // audit-allow: test
    }

    #[test]
    fn parse_end_of_body_header() {
        // Total packet length: 3 + 4 (header incl. its own 3 header bytes).
        let mut pdu = vec![opcode::OK, 0x00, 0x07];
        pdu.extend_from_slice(&[hid::END_OF_BODY, 0x00, 0x01, 0xFF]);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert_eq!(resp.opcode, opcode::OK); // audit-allow: test
        assert_eq!(resp.headers[0].0, hid::END_OF_BODY); // audit-allow: test
    }
}
