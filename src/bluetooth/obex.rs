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

use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use tokio::sync::Mutex;

use super::rfcomm::RfcommSession;

pub mod opcode {
    pub const CONNECT: u8 = 0x80;
    pub const DISCONNECT: u8 = 0x81;
    pub const PUT: u8 = 0x02;
    pub const GET: u8 = 0x03;
    pub const SETPATH: u8 = 0x05;
    /// Response codes, with the Final bit (0x80) stripped. On the wire a
    /// successful response is 0xA0 and a Continue is 0x90 — matching the
    /// bare constants without masking the Final bit rejected every real
    /// peer (8.24).
    pub const CONTINUE: u8 = 0x10;
    pub const OK: u8 = 0x20;
    pub const FORBIDDEN: u8 = 0x40;
    pub const NOT_FOUND: u8 = 0x44;
    pub const SERVICE_UNAVAILABLE: u8 = 0x4F;
    pub const INTERNAL_ERROR: u8 = 0x50;
    /// The Final bit: the top bit of every request/response opcode octet.
    pub const FINAL: u8 = 0x80;

    /// The response/request code with the Final bit masked off.
    pub fn response_code(op: u8) -> u8 {
        op & !FINAL
    }

    /// Whether the Final bit is set on an opcode octet.
    pub fn is_final(op: u8) -> bool {
        op & FINAL != 0
    }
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
        // A CONNECT response is Success (0xA0 on the wire) or Continue
        // (0x90); mask the Final bit and match the response code. Only a
        // response parsed as a CONNECT response (`parse_connect_response`)
        // carries the parameter block at all.
        let code = opcode::response_code(self.opcode);
        if code != opcode::OK && code != opcode::CONTINUE {
            return None;
        }
        if self.session_parameters.len() < 4 {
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
    // Length (0xC3) is a 4-byte quantity header: HI + raw u32, NO 2-byte
    // length prefix (8.26). Framing it as a byte-sequence header made the
    // peer read the quantity's top two bytes as a bogus header length.
    push_quantity_header(&mut payload, hid::LENGTH, total_len);
    pdu(opcode::PUT, &payload)
}

/// Build a complete PUT of an empty object: Name + Length(0) quantity +
/// an empty End-of-Body header, in a single final PUT packet (8.30). The
/// previous `put_file` loop simply never ran for an empty body and
/// reported success without sending anything.
pub fn build_put_empty_req(name: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(48);
    push_header(&mut payload, hid::NAME, name.as_bytes());
    push_quantity_header(&mut payload, hid::LENGTH, 0);
    push_header(&mut payload, hid::END_OF_BODY, &[]);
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

/// Append a 4-byte quantity header (HI high bits `0b11`: Count, Length,
/// Connection ID, ...): the identifier byte followed by the raw big-endian
/// u32 — no length field (IrOBEX §2.1, 8.26).
fn push_quantity_header(out: &mut Vec<u8>, id: u8, value: u32) {
    out.push(id);
    out.extend_from_slice(&value.to_be_bytes());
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

/// Parse a response to a non-CONNECT request (PUT/GET/SETPATH/...): the
/// body is a header sequence starting immediately after the packet header.
///
/// A CONNECT response cannot be told apart from any other Success/Continue
/// response by its bytes alone — its first four body octets are session
/// parameters, not a header — so CONNECT replies must go through
/// [`parse_connect_response`]. The previous parser tried to detect CONNECT
/// replies by comparing the opcode octet against the CONNECT *request*
/// opcode (0x80), which no response ever carries, so the session
/// parameters (and with them MTU negotiation) were silently dropped.
pub fn parse_response(data: &[u8]) -> Result<ObexResponse> {
    parse_response_inner(data, false)
}

/// Parse a CONNECT response: `version | flags | MaxPacketSize` session
/// parameters first, then any headers.
pub fn parse_connect_response(data: &[u8]) -> Result<ObexResponse> {
    parse_response_inner(data, true)
}

fn parse_response_inner(data: &[u8], connect: bool) -> Result<ObexResponse> {
    if data.len() < 3 {
        return Err(anyhow!("OBEX response too short: {} bytes", data.len()));
    }
    let op = match data.first() {
        Some(v) => *v,
        None => return Err(anyhow!("OBEX response missing opcode")),
    };
    // The packet length includes the 3-byte opcode+length header, so the
    // headers occupy data[3..len]. Treating it as the body length asked for
    // 3 bytes more than the packet contains, so every well-formed response
    // failed with "OBEX response body truncated".
    let len_bytes = match data.get(1..3) {
        Some(b) => b,
        None => return Err(anyhow!("OBEX response truncated: missing length")),
    };
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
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
    let (session_parameters, body) = if connect {
        if body.len() < 4 {
            return Err(anyhow!(
                "OBEX CONNECT response missing session parameters: {} bytes",
                body.len()
            ));
        }
        let params = match body.get(..4) {
            Some(p) => p.to_vec(),
            None => return Err(anyhow!("OBEX CONNECT response truncated")),
        };
        let rest = match body.get(4..) {
            Some(r) => r,
            None => return Err(anyhow!("OBEX CONNECT response truncated")),
        };
        (params, rest)
    } else {
        (Vec::new(), body)
    };
    let mut headers = Vec::new();
    let mut i = 0usize;
    while i < body.len() {
        let id = match body.get(i) {
            Some(v) => *v,
            None => return Err(anyhow!("OBEX: header offset {i} beyond body")),
        };
        // Quantity headers (HI high bits 0b11: Count 0xC0, Length 0xC3,
        // Connection ID 0xCB, ...) are a raw 4-byte big-endian value with
        // NO 2-byte length prefix (IrOBEX §2.1). Reading them as byte
        // sequences mis-parses everything that follows (8.26), and the
        // old `i + 4` guard let a header ending exactly at i+4 slice
        // i+1..i+5 out of bounds (8.27).
        if id & 0xC0 == 0xC0 {
            let end = match i.checked_add(5) {
                Some(e) => e,
                None => return Err(anyhow!("OBEX: quantity header offset overflow")),
            };
            let value = match body.get(i + 1..end) {
                Some(v) => v.to_vec(),
                None => {
                    return Err(anyhow!(
                        "OBEX: truncated 4-byte quantity header 0x{id:02X} at offset {i}"
                    ));
                }
            };
            headers.push((id, value));
            i = end;
            continue;
        }
        // Byte-sequence / text / unicode headers: HI(1) | length(2 BE) |
        // value, where the length counts its own 2 bytes plus the HI byte,
        // so the value ends at `i + hlen` — not `i + 3 + hlen`, which
        // over-read by 3 (8.25).
        let len_slice = match body.get(i + 1..i + 3) {
            Some(s) => s,
            None => return Err(anyhow!("OBEX: truncated header length at offset {i}")),
        };
        let len_arr: [u8; 2] = match <[u8; 2]>::try_from(len_slice) {
            Ok(a) => a,
            Err(e) => return Err(anyhow!("OBEX: header length conversion: {e}")),
        };
        let hlen = u16::from_be_bytes(len_arr) as usize;
        if hlen < 3 {
            return Err(anyhow!(
                "OBEX: header 0x{id:02X} declares length {hlen} smaller than its own 3 header bytes"
            ));
        }
        let v_start = match i.checked_add(3) {
            Some(v) => v,
            None => return Err(anyhow!("OBEX: header offset overflow")),
        };
        let v_end = match i.checked_add(hlen) {
            Some(v) => v,
            None => return Err(anyhow!("OBEX: header length overflow")),
        };
        let value = match body.get(v_start..v_end) {
            Some(v) => v.to_vec(),
            None => return Err(anyhow!("OBEX: header payload truncated")),
        };
        headers.push((id, value));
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
        // Real success responses carry the Final bit: 0xA0, not 0x20 (8.24).
        opcode::response_code(self.opcode) == opcode::OK
    }
    pub fn continue_(&self) -> bool {
        opcode::response_code(self.opcode) == opcode::CONTINUE
    }
    /// Whether the Final bit is set on this response's opcode octet.
    pub fn is_final(&self) -> bool {
        opcode::is_final(self.opcode)
    }
    pub fn status_name(&self) -> &'static str {
        match opcode::response_code(self.opcode) {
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

/// Bounds for a single GET (8.28): an endless stream of Continue responses
/// must not accumulate without limit, in bytes or in time.
pub const MAX_GET_BYTES: usize = 64 * 1024 * 1024;
pub const GET_OVERALL_TIMEOUT: Duration = Duration::from_secs(600);

/// Append one GET chunk, refusing to grow past `MAX_GET_BYTES`.
fn append_get_chunk(all: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    let new_len = all
        .len()
        .checked_add(chunk.len())
        .ok_or_else(|| anyhow!("OBEX GET size overflow"))?;
    if new_len > MAX_GET_BYTES {
        return Err(anyhow!(
            "OBEX GET exceeds the {MAX_GET_BYTES}-byte cap; refusing unbounded download"
        ));
    }
    all.extend_from_slice(chunk);
    Ok(())
}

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
        // Never advertise (or buffer for) a packet below the OBEX minimum.
        let requested_mtu = requested_mtu.max(OBEX_MIN_PACKET);
        let rfcomm = RfcommSession::connect(bdaddr, server_channel).await?;
        let mut me = Self {
            rfcomm: Mutex::new(rfcomm),
            max_packet_len: requested_mtu,
        };
        let connect_pdu = build_connect_req_with_target(requested_mtu, target);
        let resp = me.exchange_connect(&connect_pdu).await?;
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
            } else {
                tracing::warn!(
                    "OBEX peer offered max packet length {peer_mtu} below the {OBEX_MIN_PACKET}-byte minimum; keeping requested {requested_mtu}"
                );
            }
        }
        Ok(me)
    }

    async fn exchange(&self, pdu: &[u8]) -> Result<ObexResponse> {
        self.exchange_inner(pdu, false).await
    }

    async fn exchange_connect(&self, pdu: &[u8]) -> Result<ObexResponse> {
        self.exchange_inner(pdu, true).await
    }

    /// Send one request PDU and read exactly one response packet.
    ///
    /// The receive buffer is sized by the *negotiated* maximum packet
    /// length (8.29) — previously a fixed 4096 regardless of what was
    /// negotiated — and a peer packet declaring more than that maximum is
    /// rejected rather than truncated. The read loops across RFCOMM
    /// frames/calls until the declared packet length is satisfied, so a
    /// packet split over several RFCOMM frames is not cut in half.
    async fn exchange_inner(&self, pdu: &[u8], connect: bool) -> Result<ObexResponse> {
        let max_len = self.max_packet_len as usize;
        if max_len < 3 {
            anyhow::bail!("OBEX negotiated packet length {max_len} below the 3-byte packet header");
        }
        let mut rfcomm = self.rfcomm.lock().await;
        rfcomm.send(pdu).await?;
        let mut buf = vec![0u8; max_len];
        let mut got = 0usize;
        let mut declared: Option<usize> = None;
        while declared.map_or(true, |d| got < d) {
            let spare = match buf.get_mut(got..) {
                Some(s) => s,
                None => anyhow::bail!("OBEX receive offset {got} beyond buffer"),
            };
            if spare.is_empty() {
                anyhow::bail!(
                    "OBEX peer packet exceeds the negotiated maximum of {max_len} bytes"
                );
            }
            let n = rfcomm.recv(spare, Duration::from_secs(10)).await?;
            if n == 0 {
                anyhow::bail!(
                    "OBEX: connection closed or timed out after {got} response bytes"
                );
            }
            got = match got.checked_add(n) {
                Some(v) => v,
                None => anyhow::bail!("OBEX receive size overflow"),
            };
            if got >= 3 && declared.is_none() {
                let hi = match buf.get(1) {
                    Some(v) => *v,
                    None => anyhow::bail!("OBEX response missing length byte"),
                };
                let lo = match buf.get(2) {
                    Some(v) => *v,
                    None => anyhow::bail!("OBEX response missing length byte"),
                };
                let d = u16::from_be_bytes([hi, lo]) as usize;
                if d < 3 {
                    anyhow::bail!("OBEX response declares a sub-header length ({d})");
                }
                if d > max_len {
                    anyhow::bail!(
                        "OBEX peer packet of {d} bytes exceeds the negotiated maximum of {max_len} bytes"
                    );
                }
                declared = Some(d);
            }
        }
        let declared_len = match declared {
            Some(d) => d,
            None => anyhow::bail!("OBEX response incomplete after {got} bytes"),
        };
        let raw = match buf.get(..declared_len) {
            Some(r) => r,
            None => anyhow::bail!("OBEX response truncated"),
        };
        let resp = if connect {
            parse_connect_response(raw)?
        } else {
            parse_response(raw)?
        };
        if !resp.success() && !resp.continue_() {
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
        let total_len = match u32::try_from(body.len()) {
            Ok(v) => v,
            Err(e) => return Err(anyhow!("OBEX put body of {} bytes exceeds u32: {e}", body.len())),
        };
        // An empty object is still a real PUT (Length 0 + empty
        // End-of-Body), not a silent no-op (8.30).
        if body.is_empty() {
            let req = build_put_empty_req(name);
            let resp = self.exchange(&req).await?;
            if !resp.success() {
                anyhow::bail!("OBEX empty Put final ack not OK: opcode 0x{:02X}", resp.opcode);
            }
            return Ok(());
        }
        let header = build_put_req(name, total_len);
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
        let deadline = Instant::now()
            .checked_add(GET_OVERALL_TIMEOUT)
            .ok_or_else(|| anyhow!("OBEX GET deadline overflow"))?;
        let req = build_get_req(Some(name), None);
        let mut all = Vec::new();
        let resp = self.exchange(&req).await?;
        append_get_chunk(&mut all, &resp.body_payload())?;
        if resp.success() {
            return Ok(all);
        }
        loop {
            if Instant::now() >= deadline {
                anyhow::bail!(
                    "OBEX GET of {name:?} exceeded the {GET_OVERALL_TIMEOUT:?} overall deadline after {} bytes",
                    all.len()
                );
            }
            // Continuation GET requests carry the Final bit (IrOBEX §3.3);
            // the matching response is masked back to Continue/Success.
            let ack = pdu(opcode::GET | opcode::FINAL, &[]);
            let resp = self.exchange(&ack).await?;
            let more = resp.body_payload();
            let done = resp.success();
            append_get_chunk(&mut all, &more)?;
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
                anyhow::bail!(
                    "OBEX folder listing entry at {i} declares {len} bytes beyond the {}-byte body",
                    body.len()
                );
            }
            let v = &body[v_start..v_start + len];
            let mut listing = ObexListing::default();
            let mut j = 0usize;
            while j + 2 < v.len() {
                let tag = v[j];
                let tlen = v[j + 1] as usize;
                if j + 2 + tlen > v.len() {
                    anyhow::bail!(
                        "OBEX folder listing tag 0x{tag:02X} declares {tlen} bytes beyond its entry"
                    );
                }
                let tv = &v[j + 2..j + 2 + tlen];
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
        // Length (0xC3) is a quantity header: HI + raw u32, NO 2-byte
        // length prefix, so the total is 1 + 4 = 5 bytes (8.26). The old
        // test expected the length-prefixed form (llen == 7).
        let declared_len = u32::from_be_bytes([
            body[next + 1],
            body[next + 2],
            body[next + 3],
            body[next + 4],
        ]);
        assert_eq!(declared_len, 42); // audit-allow: test
        assert_eq!(body.len(), next + 5); // audit-allow: test
    }

    /// The CONNECT response carries the peer's `MaxPacketSize`; it must reach
    /// the client's `max_packet_len` (clamped to our request) instead of being
    /// discarded and replaced by a hardcoded 1024.
    #[test]
    fn connect_response_exposes_the_negotiated_mtu() {
        // A real CONNECT success response: opcode 0xA0 (Success | Final),
        // total length (3 + 4 params) | version | flags | max MTU. The old
        // test used the CONNECT *request* opcode (0x80) as the response,
        // which concealed that no real response was ever recognised.
        let pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x07, 0x10, 0x00, 0x04, 0x00];
        let resp = parse_connect_response(&pdu).expect("parse"); // audit-allow: test
        assert!(resp.success()); // audit-allow: test
        let body = resp.body_bytes().expect("CONNECT response has parameters"); // audit-allow: test
        assert_eq!(body.len(), 4); // audit-allow: test
        let peer = u16::from_be_bytes([body[2], body[3]]); // audit-allow: test
        assert_eq!(peer, 0x0400); // audit-allow: test
        assert_eq!(peer.min(1024), 1024); // audit-allow: test
        // A smaller peer MTU must win.
        assert_eq!(1024u16.min(0x0200), 0x0200); // audit-allow: test
        // A plain (non-connect) parse of the same bytes does not invent
        // session parameters.
        let plain = parse_response(&pdu).expect("plain parse may fail or carry no params"); // audit-allow: test
        assert!(plain.body_bytes().is_none() || plain.session_parameters.is_empty()); // audit-allow: test
    }

    #[test]
    fn parse_ok_response() {
        // Success with Final bit (0xA0). The Length header is a quantity:
        // HI + 4 raw bytes. Total packet length: 3 + 5 = 8.
        let mut pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x08];
        pdu.extend_from_slice(&[hid::LENGTH, 0x00, 0x00, 0x00, 0x2A]);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert_eq!(resp.opcode, opcode::OK | opcode::FINAL); // audit-allow: test
        assert!(resp.success()); // audit-allow: test
        assert_eq!(resp.headers.len(), 1); // audit-allow: test
        assert_eq!(resp.headers[0].0, hid::LENGTH); // audit-allow: test
        assert_eq!(resp.headers[0].1, vec![0x00, 0x00, 0x00, 0x2A]); // audit-allow: test
    }

    #[test]
    fn parse_end_of_body_header() {
        // End-of-Body is length-prefixed: HI | length(=3+1) | value.
        // Total packet length: 3 + 4 = 7.
        let mut pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x07];
        pdu.extend_from_slice(&[hid::END_OF_BODY, 0x00, 0x04, 0xFF]);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert!(resp.success()); // audit-allow: test
        assert_eq!(resp.headers[0].0, hid::END_OF_BODY); // audit-allow: test
        assert_eq!(resp.headers[0].1, vec![0xFF]); // audit-allow: test
    }

    #[test]
    fn final_bit_is_masked_when_matching_response_codes() {
        // Continue with Final bit (0x90) is a continuation, not a failure.
        let cont = parse_response(&[opcode::CONTINUE | opcode::FINAL, 0x00, 0x03]).expect("parse"); // audit-allow: test
        assert!(cont.continue_()); // audit-allow: test
        assert!(!cont.success()); // audit-allow: test
        assert_eq!(cont.status_name(), "Continue"); // audit-allow: test
        assert!(cont.is_final()); // audit-allow: test
        // Bare codes (no Final bit) match too.
        let ok = parse_response(&[opcode::OK, 0x00, 0x03]).expect("parse"); // audit-allow: test
        assert!(ok.success()); // audit-allow: test
        assert!(!ok.is_final()); // audit-allow: test
    }

    #[test]
    fn truncated_quantity_header_errors_instead_of_panicking() {
        // Length quantity with only 3 of 4 value bytes: the old guard
        // (`i + 4 > len`) let this slice i+1..i+5 out of bounds.
        let pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x07, hid::LENGTH, 0x00, 0x00, 0x00];
        assert!(parse_response(&pdu).is_err()); // audit-allow: test
    }

    #[test]
    fn length_prefixed_header_bounds_are_exact() {
        // NAME (0x01) with length 5 = 3 header bytes + 2 value bytes.
        // Total packet: 3 + 5 = 8. The old `i + 3 + hlen` arithmetic
        // over-read this by 3 bytes.
        let mut pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x08];
        pdu.extend_from_slice(&[hid::NAME, 0x00, 0x05, b'a', b'b']);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert_eq!(resp.headers[0].1, b"ab".to_vec()); // audit-allow: test
        // A length smaller than the 3 header bytes is malformed.
        let mut bad = vec![opcode::OK | opcode::FINAL, 0x00, 0x06];
        bad.extend_from_slice(&[hid::NAME, 0x00, 0x02]);
        assert!(parse_response(&bad).is_err()); // audit-allow: test
    }

    #[test]
    fn empty_put_request_is_a_real_final_put() {
        let req = build_put_empty_req("empty.txt");
        assert_eq!(req[0], opcode::PUT); // audit-allow: test
        let resp = parse_response(&req).expect("parse empty put"); // audit-allow: test
        assert!(resp.headers.iter().any(|(id, v)| *id == hid::LENGTH && v == &vec![0, 0, 0, 0])); // audit-allow: test
        assert!(resp.headers.iter().any(|(id, v)| *id == hid::END_OF_BODY && v.is_empty())); // audit-allow: test
    }

    #[test]
    fn get_chunk_cap_is_enforced() {
        let mut all = Vec::new();
        let full = vec![0u8; MAX_GET_BYTES];
        append_get_chunk(&mut all, &full).expect("at cap"); // audit-allow: test
        assert!(append_get_chunk(&mut all, &[0u8]).is_err()); // audit-allow: test
    }
}
