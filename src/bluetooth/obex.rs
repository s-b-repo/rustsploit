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
#[cfg(target_os = "linux")]
use std::time::Instant;

use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use tokio::sync::Mutex;

#[cfg(target_os = "linux")]
use super::rfcomm::RfcommSession;

pub mod opcode {
    pub const CONNECT: u8 = 0x80;
    pub const DISCONNECT: u8 = 0x81;
    pub const PUT: u8 = 0x02;
    pub const GET: u8 = 0x03;
    pub const SETPATH: u8 = 0x05;
    /// Response codes per IrOBEX 1.2 §3.2 (with the Final bit 0x80 stripped).
    pub const CONTINUE: u8 = 0x10;
    pub const OK: u8 = 0x20;
    pub const BAD_REQUEST: u8 = 0x40;
    pub const FORBIDDEN: u8 = 0x43;
    pub const NOT_FOUND: u8 = 0x44;
    pub const INTERNAL_ERROR: u8 = 0x50;
    pub const SERVICE_UNAVAILABLE: u8 = 0x53;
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

/// Encode an IrOBEX Unicode header value (HI high bits `0b00`, e.g. `hid::NAME`):
/// big-endian UTF-16 code units terminated with a 2-byte NUL `0x0000`
/// (IrOBEX 1.2 §2.1 & §2.2.2). An empty string encodes as 0 value bytes.
fn encode_obex_unicode(s: &str) -> Vec<u8> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_be_bytes());
    }
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

/// Decode an IrOBEX Unicode header value (UTF-16BE with optional trailing NUL).
fn decode_obex_unicode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.len() % 2 == 0 {
        let mut units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        while units.last() == Some(&0) {
            units.pop();
        }
        String::from_utf16_lossy(&units)
    } else {
        let mut s = String::from_utf8_lossy(bytes).into_owned();
        while s.ends_with('\0') {
            s.pop();
        }
        s
    }
}

/// Encode an IrOBEX `Type` header value as NUL-terminated ASCII/UTF-8 bytes
/// (IrOBEX 1.2 §2.2.6).
fn encode_obex_type(t: &str) -> Vec<u8> {
    let mut out = t.as_bytes().to_vec();
    if out.last() != Some(&0) {
        out.push(0);
    }
    out
}

/// Build a CONNECT request (7 octets: opcode | length | version | flags | max_packet).
pub fn build_connect_req(max_packet: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4);
    payload.push(0x10); // OBEX version
    payload.push(0x00); // flags
    payload.extend_from_slice(&max_packet.to_be_bytes());
    match pdu(opcode::CONNECT, &payload) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("OBEX fixed CONNECT PDU overflow: {e:#}");
            Vec::new()
        }
    }
}

/// Build a CONNECT request that also announces the IrOBEX **Target** header
/// for the profile being spoken (FTP, PBAP, SYNC, ...).
pub fn build_connect_req_with_target(max_packet: u16, target: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(4 + target.map_or(0, |t| 3 + t.len()));
    payload.push(0x10); // OBEX version
    payload.push(0x00); // flags
    payload.extend_from_slice(&max_packet.to_be_bytes());
    if let Some(t) = target {
        push_header(&mut payload, hid::TARGET, t)?;
    }
    pdu(opcode::CONNECT, &payload)
}

pub fn build_disconnect_req() -> Vec<u8> {
    vec![opcode::DISCONNECT, 0x00, 0x03]
}

fn build_disconnect_req_with_conn(connection_id: Option<u32>) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(5);
    if let Some(cid) = connection_id {
        push_quantity_header(&mut payload, hid::CONNECTION_ID, cid);
    }
    pdu(opcode::DISCONNECT, &payload)
}

/// Build a `SETPATH` request (`opcode = 0x85` with Final bit, `flags | 0x00`,
/// optional `Connection-Id`, and optional UTF-16BE `Name` header).
pub fn build_setpath_req(name: Option<&str>, flags: u8) -> Result<Vec<u8>> {
    build_setpath_req_with_conn(name, flags, None)
}

fn build_setpath_req_with_conn(
    name: Option<&str>,
    flags: u8,
    connection_id: Option<u32>,
) -> Result<Vec<u8>> {
    let mut payload = vec![flags, 0x00]; // flags | constants (reserved)
    if let Some(cid) = connection_id {
        push_quantity_header(&mut payload, hid::CONNECTION_ID, cid);
    }
    if let Some(n) = name {
        let encoded = encode_obex_unicode(n);
        push_header(&mut payload, hid::NAME, &encoded)?;
    }
    pdu(opcode::SETPATH | opcode::FINAL, &payload)
}

/// Build a non-final `PUT` packet carrying `Name` (UTF-16BE) and `Length`.
pub fn build_put_req(name: &str, total_len: u32) -> Result<Vec<u8>> {
    build_put_req_with_conn(name, total_len, None)
}

fn build_put_req_with_conn(
    name: &str,
    total_len: u32,
    connection_id: Option<u32>,
) -> Result<Vec<u8>> {
    let encoded_name = encode_obex_unicode(name);
    let mut payload = Vec::with_capacity(16 + encoded_name.len());
    if let Some(cid) = connection_id {
        push_quantity_header(&mut payload, hid::CONNECTION_ID, cid);
    }
    push_header(&mut payload, hid::NAME, &encoded_name)?;
    push_quantity_header(&mut payload, hid::LENGTH, total_len);
    pdu(opcode::PUT, &payload)
}

/// Build a complete final `PUT` (`0x82`) of an empty object: optional
/// `Connection-Id`, UTF-16BE `Name`, `Length(0)`, and empty `End-of-Body`.
pub fn build_put_empty_req(name: &str) -> Result<Vec<u8>> {
    build_put_empty_req_with_conn(name, None)
}

fn build_put_empty_req_with_conn(name: &str, connection_id: Option<u32>) -> Result<Vec<u8>> {
    let encoded_name = encode_obex_unicode(name);
    let mut payload = Vec::with_capacity(19 + encoded_name.len());
    if let Some(cid) = connection_id {
        push_quantity_header(&mut payload, hid::CONNECTION_ID, cid);
    }
    push_header(&mut payload, hid::NAME, &encoded_name)?;
    push_quantity_header(&mut payload, hid::LENGTH, 0);
    push_header(&mut payload, hid::END_OF_BODY, &[])?;
    pdu(opcode::PUT | opcode::FINAL, &payload)
}

/// Build a final `GET` request (`0x83`) with optional UTF-16BE `Name` and
/// NUL-terminated `Type` headers.
pub fn build_get_req(name: Option<&str>, type_: Option<&str>) -> Result<Vec<u8>> {
    build_get_req_with_conn(name, type_, None)
}

fn build_get_req_with_conn(
    name: Option<&str>,
    type_: Option<&str>,
    connection_id: Option<u32>,
) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(64);
    if let Some(cid) = connection_id {
        push_quantity_header(&mut payload, hid::CONNECTION_ID, cid);
    }
    if let Some(n) = name
        && !n.is_empty()
    {
        let encoded = encode_obex_unicode(n);
        push_header(&mut payload, hid::NAME, &encoded)?;
    }
    if let Some(t) = type_ {
        let encoded = encode_obex_type(t);
        push_header(&mut payload, hid::TYPE, &encoded)?;
    }
    pdu(opcode::GET | opcode::FINAL, &payload)
}

/// Append a length-prefixed header: `HI(1) | HI length(2 BE, INCLUDING itself) | value`.
fn push_header(out: &mut Vec<u8>, id: u8, value: &[u8]) -> Result<()> {
    let total = value
        .len()
        .checked_add(3)
        .ok_or_else(|| anyhow!("OBEX header 0x{id:02X} length overflow"))?;
    let len_u16 = u16::try_from(total).map_err(|e| {
        anyhow!("OBEX header 0x{id:02X} total length {total} exceeds u16::MAX: {e}")
    })?;
    out.push(id);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// Append a 4-byte quantity header (HI high bits `0b11`).
fn push_quantity_header(out: &mut Vec<u8>, id: u8, value: u32) {
    out.push(id);
    out.extend_from_slice(&value.to_be_bytes());
}

/// Build a request PDU: `opcode(1) | packet length(2 BE, INCLUDING these 3 bytes) | payload`.
fn pdu(opcode: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let total = payload
        .len()
        .checked_add(3)
        .ok_or_else(|| anyhow!("OBEX PDU length overflow"))?;
    let len_u16 = u16::try_from(total)
        .map_err(|e| anyhow!("OBEX PDU total length {total} exceeds u16::MAX: {e}"))?;
    let mut out = Vec::with_capacity(total);
    out.push(opcode);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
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
        // 1-byte quantity headers (HI high bits 0b10: SRM 0x97, SRMP 0x98,
        // Action ID 0x94, ...) carry 1 raw value octet with no length prefix
        // (IrOBEX §2.1).
        if id & 0xC0 == 0x80 {
            let end = i
                .checked_add(2)
                .ok_or_else(|| anyhow!("OBEX: 1-byte quantity header offset overflow"))?;
            let value = match body.get(i + 1..end) {
                Some(v) => v.to_vec(),
                None => {
                    return Err(anyhow!(
                        "OBEX: truncated 1-byte quantity header 0x{id:02X} at offset {i}"
                    ));
                }
            };
            headers.push((id, value));
            i = end;
            continue;
        }
        // 4-byte quantity headers (HI high bits 0b11: Count 0xC0, Length 0xC3,
        // Connection ID 0xCB, ...): raw 4-byte big-endian value, no length prefix.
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
            opcode::BAD_REQUEST => "Bad Request",
            opcode::FORBIDDEN => "Forbidden",
            opcode::NOT_FOUND => "Not Found",
            opcode::SERVICE_UNAVAILABLE => "Service Unavailable",
            opcode::INTERNAL_ERROR => "Internal Server Error",
            _ => "Unknown",
        }
    }
    /// Extract the 4-byte `Connection-Id` (`0xCB`) header if present.
    pub fn connection_id(&self) -> Option<u32> {
        for (id, v) in &self.headers {
            if *id == hid::CONNECTION_ID
                && let Some(b) = v.get(..4)
                && v.len() == 4
            {
                return Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
            }
        }
        None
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
                while off + 2 <= v.len() {
                    let tag = v[off];
                    let len = usize::from(v[off + 1]);
                    let end = match off.checked_add(2).and_then(|x| x.checked_add(len)) {
                        Some(e) if e <= v.len() => e,
                        _ => break,
                    };
                    listings.push(ObexListing {
                        name: format!("tag_0x{:02X}", tag),
                        type_: "x-bt/folder".into(),
                        size: None,
                    });
                    off = end;
                }
            }
        }
        listings
    }
    pub fn name(&self) -> Option<String> {
        for (id, v) in &self.headers {
            if *id == hid::NAME {
                return Some(decode_obex_unicode(v));
            }
        }
        None
    }
}

/// Unescape basic XML character entities in an OBEX folder-listing attribute.
fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Extract a named XML attribute value (case-insensitive) from a tag's
/// attribute slice (everything between the tag name and `>` or `/>`).
fn extract_xml_attr(attrs: &str, key: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let attr_name = attrs.get(name_start..i)?;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            if i == name_start {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let quote = match bytes.get(i).copied() {
            Some(q @ (b'"' | b'\'')) => {
                i += 1;
                q
            }
            _ => continue,
        };
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = attrs.get(val_start..i)?;
        if i < bytes.len() {
            i += 1;
        }
        if attr_name.eq_ignore_ascii_case(key) {
            return Some(unescape_xml(val));
        }
    }
    None
}

/// Parse an `x-bt/folder-listing` XML document (Bluetooth FTP 1.1 §5.4) into
/// [`ObexListing`] entries for `<folder .../>` and `<file .../>` elements.
pub fn parse_folder_listing_xml(xml_bytes: &[u8]) -> Result<Vec<ObexListing>> {
    let text = String::from_utf8_lossy(xml_bytes);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(lt) = rest.find('<') {
        let after_lt = match rest.get(lt + 1..) {
            Some(s) => s,
            None => break,
        };
        let gt = match after_lt.find('>') {
            Some(idx) => idx,
            None => break,
        };
        let tag_body = after_lt.get(..gt).unwrap_or("").trim();
        rest = after_lt.get(gt + 1..).unwrap_or("");
        if tag_body.is_empty()
            || tag_body.starts_with('/')
            || tag_body.starts_with('?')
            || tag_body.starts_with('!')
        {
            continue;
        }
        let clean = tag_body.trim_end_matches('/').trim();
        let (tag_name, attrs) = match clean.find(|c: char| c.is_ascii_whitespace()) {
            Some(ws) => (&clean[..ws], clean.get(ws..).unwrap_or("")),
            None => (clean, ""),
        };
        let default_type = if tag_name.eq_ignore_ascii_case("folder") {
            "folder"
        } else if tag_name.eq_ignore_ascii_case("file") {
            "file"
        } else {
            continue;
        };
        if let Some(name) = extract_xml_attr(attrs, "name")
            && !name.is_empty()
        {
            let type_ = extract_xml_attr(attrs, "type").unwrap_or_else(|| default_type.to_string());
            let size = extract_xml_attr(attrs, "size").and_then(|s| s.trim().parse::<u32>().ok());
            out.push(ObexListing { name, type_, size });
        }
    }
    Ok(out)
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

#[cfg(target_os = "linux")]
pub struct ObexClient {
    rfcomm: Mutex<RfcommSession>,
    max_packet_len: u16,
    connection_id: Option<u32>,
}

#[cfg(target_os = "linux")]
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
        let requested_mtu = requested_mtu.max(OBEX_MIN_PACKET);
        let rfcomm = RfcommSession::connect(bdaddr, server_channel).await?;
        let mut me = Self {
            rfcomm: Mutex::new(rfcomm),
            max_packet_len: requested_mtu,
            connection_id: None,
        };
        let connect_pdu = build_connect_req_with_target(requested_mtu, target)?;
        let resp = me.exchange_connect(&connect_pdu).await?;
        me.connection_id = resp.connection_id();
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
                anyhow::bail!("OBEX peer packet exceeds the negotiated maximum of {max_len} bytes");
            }
            let n = rfcomm.recv(spare, Duration::from_secs(10)).await?;
            if n == 0 {
                anyhow::bail!("OBEX: connection closed or timed out after {got} response bytes");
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
        match build_disconnect_req_with_conn(self.connection_id) {
            Ok(req) => {
                if let Err(e) = rfcomm.send(&req).await {
                    tracing::debug!("OBEX disconnect send: {e:#}");
                }
            }
            Err(e) => tracing::debug!("OBEX disconnect build: {e:#}"),
        }
        rfcomm.close().await
    }

    pub async fn put_file(&mut self, name: &str, body: &[u8]) -> Result<()> {
        let total_len = match u32::try_from(body.len()) {
            Ok(v) => v,
            Err(e) => {
                return Err(anyhow!(
                    "OBEX put body of {} bytes exceeds u32: {e}",
                    body.len()
                ));
            }
        };
        if body.is_empty() {
            let req = build_put_empty_req_with_conn(name, self.connection_id)?;
            let resp = self.exchange(&req).await?;
            if !resp.success() {
                anyhow::bail!(
                    "OBEX empty Put final ack not OK: opcode 0x{:02X}",
                    resp.opcode
                );
            }
            return Ok(());
        }
        let first_header = build_put_req_with_conn(name, total_len, self.connection_id)?;
        let first_chunk_max =
            usize::from(self.max_packet_len).saturating_sub(first_header.len().saturating_add(3));
        let cont_overhead = 3 + self.connection_id.map_or(0, |_| 5) + 3;
        let cont_chunk_max = usize::from(self.max_packet_len).saturating_sub(cont_overhead);
        if first_chunk_max == 0 || cont_chunk_max == 0 {
            anyhow::bail!("OBEX max_packet too small for any body fragment");
        }
        let mut sent = 0usize;
        let mut first = true;
        while sent < body.len() {
            let chunk_cap = if first {
                first_chunk_max
            } else {
                cont_chunk_max
            };
            let end = sent.saturating_add(chunk_cap).min(body.len());
            let frag = body
                .get(sent..end)
                .ok_or_else(|| anyhow!("OBEX put fragment range out of bounds"))?;
            let is_last = end == body.len();
            let mut pdu_payload =
                Vec::with_capacity((if first { first_header.len() } else { 8 }) + 3 + frag.len());
            if first {
                pdu_payload.extend_from_slice(first_header.get(3..).unwrap_or(&[]));
            } else if let Some(cid) = self.connection_id {
                push_quantity_header(&mut pdu_payload, hid::CONNECTION_ID, cid);
            }
            let body_hid = if is_last { hid::END_OF_BODY } else { hid::BODY };
            push_header(&mut pdu_payload, body_hid, frag)?;
            let op = if is_last {
                opcode::PUT | opcode::FINAL
            } else {
                opcode::PUT
            };
            let req = pdu(op, &pdu_payload)?;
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
            first = false;
            sent = end;
        }
        Ok(())
    }

    async fn get_object(&mut self, name: Option<&str>, type_: Option<&str>) -> Result<Vec<u8>> {
        let deadline = Instant::now()
            .checked_add(GET_OVERALL_TIMEOUT)
            .ok_or_else(|| anyhow!("OBEX GET deadline overflow"))?;
        let req = build_get_req_with_conn(name, type_, self.connection_id)?;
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
            let mut ack_payload = Vec::with_capacity(5);
            if let Some(cid) = self.connection_id {
                push_quantity_header(&mut ack_payload, hid::CONNECTION_ID, cid);
            }
            let ack = pdu(opcode::GET | opcode::FINAL, &ack_payload)?;
            let resp = self.exchange(&ack).await?;
            let more = resp.body_payload();
            let done = resp.success();
            append_get_chunk(&mut all, &more)?;
            if done {
                return Ok(all);
            }
        }
    }

    pub async fn get_file(&mut self, name: &str) -> Result<Vec<u8>> {
        self.get_object(Some(name), None).await
    }

    pub async fn list_folder(&mut self, name: Option<&str>) -> Result<Vec<ObexListing>> {
        self.set_path(name, 0x00).await?;
        let xml_body = self.get_object(None, Some("x-bt/folder-listing")).await?;
        parse_folder_listing_xml(&xml_body)
    }

    pub async fn set_path(&mut self, name: Option<&str>, flags: u8) -> Result<()> {
        let req = build_setpath_req_with_conn(name, flags, self.connection_id)?;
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
        assert_eq!(u16::from_be_bytes([p[1], p[2]]), 7); // audit-allow: test
        assert_eq!(p[3], 0x10); // audit-allow: test
        assert_eq!(p[4], 0x00); // audit-allow: test
        assert_eq!(u16::from_be_bytes([p[5], p[6]]), 1024); // audit-allow: test
        assert_eq!(p.len(), 7); // audit-allow: test
    }

    #[test]
    fn connect_pdu_carries_the_target_header() {
        let p = build_connect_req_with_target(1024, Some(&target::FTP)).expect("connect"); // audit-allow: test
        let pdu_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        assert_eq!(pdu_len, 7 + 3 + target::FTP.len()); // audit-allow: test
        let body = p.get(3..pdu_len).expect("CONNECT request truncated"); // audit-allow: test
        assert_eq!(body.get(4), Some(&hid::TARGET)); // audit-allow: test
        let hlen = u16::from_be_bytes([body[5], body[6]]) as usize;
        assert_eq!(hlen, 3 + target::FTP.len()); // audit-allow: test
        let value_start = 4 + 3;
        let value_end = value_start + (hlen - 3);
        assert_eq!(body.get(value_start..value_end), Some(&target::FTP[..])); // audit-allow: test
    }

    #[test]
    fn put_pdu_has_utf16be_name_and_length() {
        let p = build_put_req("hello.txt", 42).expect("put"); // audit-allow: test
        assert_eq!(p[0], opcode::PUT); // audit-allow: test
        let pdu_len = u16::from_be_bytes([p[1], p[2]]) as usize;
        let body = p.get(3..pdu_len).expect("PUT request truncated"); // audit-allow: test
        assert_eq!(body[0], hid::NAME); // audit-allow: test
        let expected_name = encode_obex_unicode("hello.txt");
        let hlen = u16::from_be_bytes([body[1], body[2]]) as usize;
        assert_eq!(hlen, 3 + expected_name.len()); // audit-allow: test
        assert_eq!(body.get(3..hlen), Some(expected_name.as_slice())); // audit-allow: test
        let next = hlen;
        assert_eq!(body[next], hid::LENGTH); // audit-allow: test
        let declared_len = u32::from_be_bytes([
            body[next + 1],
            body[next + 2],
            body[next + 3],
            body[next + 4],
        ]);
        assert_eq!(declared_len, 42); // audit-allow: test
        assert_eq!(body.len(), next + 5); // audit-allow: test
    }

    #[test]
    fn get_and_setpath_set_final_bit_and_nul_terminate_type() {
        let g = build_get_req(Some("note.txt"), Some("x-bt/folder-listing")).expect("get"); // audit-allow: test
        assert_eq!(g[0], opcode::GET | opcode::FINAL); // audit-allow: test
        let parsed = parse_response(&g).expect("parse get"); // audit-allow: test
        assert_eq!(parsed.name().as_deref(), Some("note.txt")); // audit-allow: test
        let type_hdr = parsed
            .headers
            .iter()
            .find(|(id, _)| *id == hid::TYPE)
            .expect("type"); // audit-allow: test
        assert_eq!(type_hdr.1, b"x-bt/folder-listing\0".to_vec()); // audit-allow: test

        let sp = build_setpath_req(Some("sub"), 0x02).expect("setpath"); // audit-allow: test
        assert_eq!(sp[0], opcode::SETPATH | opcode::FINAL); // audit-allow: test
        assert_eq!(&sp[3..5], &[0x02, 0x00]); // audit-allow: test
    }

    #[test]
    fn connect_response_exposes_mtu_and_connection_id() {
        // CONNECT OK (0xA0), len 12 = 3 + 4 params + 5 CONNECTION_ID header.
        let pdu = vec![
            opcode::OK | opcode::FINAL,
            0x00,
            0x0C,
            0x10,
            0x00,
            0x04,
            0x00,
            hid::CONNECTION_ID,
            0x00,
            0x00,
            0x00,
            0x07,
        ];
        let resp = parse_connect_response(&pdu).expect("parse"); // audit-allow: test
        assert!(resp.success()); // audit-allow: test
        assert_eq!(resp.connection_id(), Some(7)); // audit-allow: test
        let body = resp.body_bytes().expect("CONNECT response has parameters"); // audit-allow: test
        assert_eq!(u16::from_be_bytes([body[2], body[3]]), 0x0400); // audit-allow: test
    }

    #[test]
    fn parse_one_byte_quantity_headers() {
        // SRM (0x97) = 0x01 followed by Length (0xC3) = 42. Total = 3 + 2 + 5 = 10.
        let pdu = vec![
            opcode::OK | opcode::FINAL,
            0x00,
            0x0A,
            0x97,
            0x01,
            hid::LENGTH,
            0x00,
            0x00,
            0x00,
            0x2A,
        ];
        let resp = parse_response(&pdu).expect("parse 1-byte qty"); // audit-allow: test
        assert_eq!(resp.headers.len(), 2); // audit-allow: test
        assert_eq!(resp.headers[0], (0x97, vec![0x01])); // audit-allow: test
        assert_eq!(resp.headers[1], (hid::LENGTH, vec![0, 0, 0, 42])); // audit-allow: test
    }

    #[test]
    fn parse_ok_response_and_status_codes() {
        let mut pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x08];
        pdu.extend_from_slice(&[hid::LENGTH, 0x00, 0x00, 0x00, 0x2A]);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert_eq!(resp.opcode, opcode::OK | opcode::FINAL); // audit-allow: test
        assert!(resp.success()); // audit-allow: test
        assert_eq!(resp.headers.len(), 1); // audit-allow: test

        let forbidden =
            parse_response(&[opcode::FORBIDDEN | opcode::FINAL, 0x00, 0x03]).expect("43"); // audit-allow: test
        assert_eq!(forbidden.status_name(), "Forbidden"); // audit-allow: test
        let unavail =
            parse_response(&[opcode::SERVICE_UNAVAILABLE | opcode::FINAL, 0x00, 0x03]).expect("53"); // audit-allow: test
        assert_eq!(unavail.status_name(), "Service Unavailable"); // audit-allow: test
        let bad_req =
            parse_response(&[opcode::BAD_REQUEST | opcode::FINAL, 0x00, 0x03]).expect("40"); // audit-allow: test
        assert_eq!(bad_req.status_name(), "Bad Request"); // audit-allow: test
    }

    #[test]
    fn parse_end_of_body_header() {
        let mut pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x07];
        pdu.extend_from_slice(&[hid::END_OF_BODY, 0x00, 0x04, 0xFF]);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert!(resp.success()); // audit-allow: test
        assert_eq!(resp.headers[0].0, hid::END_OF_BODY); // audit-allow: test
        assert_eq!(resp.headers[0].1, vec![0xFF]); // audit-allow: test
    }

    #[test]
    fn final_bit_is_masked_when_matching_response_codes() {
        let cont = parse_response(&[opcode::CONTINUE | opcode::FINAL, 0x00, 0x03]).expect("parse"); // audit-allow: test
        assert!(cont.continue_()); // audit-allow: test
        assert!(!cont.success()); // audit-allow: test
        assert_eq!(cont.status_name(), "Continue"); // audit-allow: test
        assert!(cont.is_final()); // audit-allow: test
        let ok = parse_response(&[opcode::OK, 0x00, 0x03]).expect("parse"); // audit-allow: test
        assert!(ok.success()); // audit-allow: test
        assert!(!ok.is_final()); // audit-allow: test
    }

    #[test]
    fn truncated_quantity_header_errors_instead_of_panicking() {
        let pdu = vec![
            opcode::OK | opcode::FINAL,
            0x00,
            0x07,
            hid::LENGTH,
            0x00,
            0x00,
            0x00,
        ];
        assert!(parse_response(&pdu).is_err()); // audit-allow: test
    }

    #[test]
    fn length_prefixed_header_bounds_are_exact() {
        let mut pdu = vec![opcode::OK | opcode::FINAL, 0x00, 0x08];
        pdu.extend_from_slice(&[hid::NAME, 0x00, 0x05, 0x00, b'a']);
        let resp = parse_response(&pdu).expect("parse"); // audit-allow: test
        assert_eq!(resp.name().as_deref(), Some("a")); // audit-allow: test
        let mut bad = vec![opcode::OK | opcode::FINAL, 0x00, 0x06];
        bad.extend_from_slice(&[hid::NAME, 0x00, 0x02]);
        assert!(parse_response(&bad).is_err()); // audit-allow: test
    }

    #[test]
    fn empty_put_request_is_a_real_final_put() {
        let req = build_put_empty_req("empty.txt").expect("empty put"); // audit-allow: test
        assert_eq!(req[0], opcode::PUT | opcode::FINAL); // audit-allow: test
        let resp = parse_response(&req).expect("parse empty put"); // audit-allow: test
        assert_eq!(resp.name().as_deref(), Some("empty.txt")); // audit-allow: test
        let has_zero_len = resp
            .headers
            .iter()
            .any(|(id, v)| *id == hid::LENGTH && v == &vec![0, 0, 0, 0]);
        assert!(has_zero_len); // audit-allow: test
        let has_empty_eob = resp
            .headers
            .iter()
            .any(|(id, v)| *id == hid::END_OF_BODY && v.is_empty());
        assert!(has_empty_eob); // audit-allow: test
    }

    #[test]
    fn parse_ftp_xml_folder_listing() {
        let xml = br#"<?xml version="1.0"?>
<!DOCTYPE folder-listing SYSTEM "obex-folder-listing.dtd">
<folder-listing version="1.0">
  <folder name="DCIM"/>
  <file name="notes &amp; todo.txt" size="128" type="text/plain"/>
</folder-listing>"#;
        let items = parse_folder_listing_xml(xml).expect("parse xml"); // audit-allow: test
        assert_eq!(items.len(), 2); // audit-allow: test
        assert_eq!(items[0].name, "DCIM"); // audit-allow: test
        assert_eq!(items[0].type_, "folder"); // audit-allow: test
        assert_eq!(items[1].name, "notes & todo.txt"); // audit-allow: test
        assert_eq!(items[1].size, Some(128)); // audit-allow: test
        assert_eq!(items[1].type_, "text/plain"); // audit-allow: test
    }

    #[test]
    fn oversized_header_rejected_not_truncated() {
        let huge = vec![b'A'; usize::from(u16::MAX)];
        assert!(build_connect_req_with_target(1024, Some(&huge)).is_err()); // audit-allow: test
    }

    #[test]
    fn get_chunk_cap_is_enforced() {
        let mut all = Vec::new();
        let full = vec![0u8; MAX_GET_BYTES];
        append_get_chunk(&mut all, &full).expect("at cap"); // audit-allow: test
        assert!(append_get_chunk(&mut all, &[0u8]).is_err()); // audit-allow: test
    }
}
