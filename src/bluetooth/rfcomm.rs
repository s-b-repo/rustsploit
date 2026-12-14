//! RFCOMM 1.2 (ETS 300 916) codec + an async session over L2CAP PSM 0x0003.
//!
//! Frame layout per spec:
//!
//! | field    | size                | notes                                                  |
//! |----------|---------------------|--------------------------------------------------------|
//! | address  | 1 byte              | `(dlci << 3) | (cr << 2) | EA=1`                       |
//! | control  | 1 byte              | `0x2F` UIH initiator, `0x0F` UIH responder, ...        |
//! | length   | 1 or 2 bytes        | EA bit (LSB) — 2-byte form when payload > 127          |
//! | payload  | 0..=32767 bytes     | UIH: user data; control frames: 0                      |
//! | FCS      | 0 or 1 byte         | SABM/UA/DISC/DM only; 8-bit CRC over addr+ctrl+length  |
//!
//! The UIH FCS is OPTIONAL in 1.2 and modern stacks (BlueZ) ignore it; we
//! omit it on the data path and compute it on control frames.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::Mutex;
use tokio::task;

use super::hci::L2capChannel;
use super::lmp::PSM_RFCOMM;

/// RFCOMM address field: EA=1, CR=0 (responder) / CR=1 (initiator),
/// DLCI is the bottom 6 bits.
pub const RFCOMM_EA_BIT: u8 = 0x01;
/// DLCI 0 = control channel.
pub const RFCOMM_DLCI_CONTROL: u8 = 0;
/// Maximum payload that fits in the 1-byte length form.
pub const RFCOMM_MAX_1B_LEN: u16 = 127;
/// Maximum payload in the 2-byte length form.
pub const RFCOMM_MAX_2B_LEN: u16 = 32767;

/// Control field byte values per ETS 300 916 §5.4. UIH uses the polled-bit
/// to carry C/R: responder sends 0x0F, initiator sends 0x2F (P/F=1), and
/// 0x0F / 0x2F on subsequent frames.
pub mod ctrl {
    pub const SABM: u8 = 0x2F;
    pub const UA: u8 = 0x63;
    pub const DM: u8 = 0x0F;
    /// `DISC` with the poll/final bit SET (0x10). Frame comparison must strip
    /// that bit and match the base value `0x43` — see `parse_frame`.
    pub const DISC: u8 = 0x53;
    pub const UIH_CR1: u8 = 0xEF;
    pub const UIH_CR0: u8 = 0xFF;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Sabm,
    Ua,
    Dm,
    Disc,
    Uih,
}

/// A decoded RFCOMM frame.
#[derive(Debug, Clone)]
pub struct RfcommFrame {
    pub address: u8,
    pub control: u8,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
    pub fcs_valid: bool,
}

impl RfcommFrame {
    pub fn dlci(&self) -> u8 {
        (self.address >> 3) & 0x3F
    }
    pub fn cr(&self) -> bool {
        (self.address & 0x04) != 0
    }
    pub fn ea(&self) -> bool {
        (self.address & 0x01) != 0
    }
}

fn fcs8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for b in data {
        crc ^= *b;
        for _ in 0..8 {
            if crc & 0x01 != 0 {
                crc = (crc >> 1) ^ 0x0D;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn address_byte(dlci: u8, cr: bool) -> u8 {
    ((dlci & 0x3F) << 3) | ((cr as u8) << 2) | RFCOMM_EA_BIT
}

fn encode_length(len: u16) -> Vec<u8> {
    if len <= RFCOMM_MAX_1B_LEN {
        // 1-octet form: length in bits 7..1, EA=1 in bit 0 (TS 07.10 §5.2.1.2).
        vec![((len as u8) << 1) | 0x01]
    } else {
        // 2-octet form: octet 1 has EA=0 in bit 0 and the low 7 length bits in
        // bits 7..1; octet 2 carries the high 8 length bits.
        let low = ((len & 0x7F) as u8) << 1;
        let high = ((len >> 7) & 0xFF) as u8;
        vec![low, high]
    }
}

fn decode_length(data: &[u8]) -> Result<(usize, u16)> {
    if data.is_empty() {
        return Err(anyhow!("RFCOMM: empty length field"));
    }
    let first = data[0];
    if first & 0x01 != 0 {
        Ok((1usize, ((first >> 1) & 0x7F) as u16))
    } else {
        if data.len() < 2 {
            return Err(anyhow!("RFCOMM: truncated 2-byte length"));
        }
        let high = (data[1] as u16) << 7;
        let low = ((first >> 1) & 0x7F) as u16;
        Ok((2usize, high | low))
    }
}

pub fn build_sabm(dlci: u8, cr: bool) -> Vec<u8> {
    let addr = address_byte(dlci, cr);
    let len_bytes = encode_length(0);
    let mut out = Vec::with_capacity(3 + len_bytes.len());
    out.push(addr);
    out.push(ctrl::SABM);
    out.extend_from_slice(&len_bytes);
    out.push(fcs8(&out));
    out
}

pub fn build_ua(dlci: u8, cr: bool) -> Vec<u8> {
    let addr = address_byte(dlci, cr);
    let len_bytes = encode_length(0);
    let mut out = Vec::with_capacity(3 + len_bytes.len());
    out.push(addr);
    out.push(ctrl::UA);
    out.extend_from_slice(&len_bytes);
    out.push(fcs8(&out));
    out
}

pub fn build_disc(dlci: u8, cr: bool) -> Vec<u8> {
    let addr = address_byte(dlci, cr);
    let len_bytes = encode_length(0);
    let mut out = Vec::with_capacity(3 + len_bytes.len());
    out.push(addr);
    out.push(ctrl::DISC);
    out.extend_from_slice(&len_bytes);
    out.push(fcs8(&out));
    out
}

pub fn build_dm(dlci: u8, cr: bool) -> Vec<u8> {
    let addr = address_byte(dlci, cr);
    let len_bytes = encode_length(0);
    let mut out = Vec::with_capacity(3 + len_bytes.len());
    out.push(addr);
    out.push(ctrl::DM);
    out.extend_from_slice(&len_bytes);
    out.push(fcs8(&out));
    out
}

pub fn build_uih(dlci: u8, cr: bool, payload: &[u8]) -> Result<Vec<u8>> {
    // The 2-octet length form caps the payload at 32767 octets.
    // `payload.len() as u16` wrapped silently past that: the high bits were
    // truncated while every byte was still appended, so the receiver read a
    // length far smaller than the bytes that followed and desynchronised the
    // frame stream.
    if payload.len() > usize::from(RFCOMM_MAX_2B_LEN) {
        anyhow::bail!(
            "RFCOMM UIH payload of {} bytes exceeds the maximum {RFCOMM_MAX_2B_LEN}",
            payload.len()
        );
    }
    let len = u16::try_from(payload.len()).map_err(|e| {
        anyhow!(
            "RFCOMM UIH payload of {} bytes cannot be encoded in the length field ({e})",
            payload.len()
        )
    })?;
    let len_bytes = encode_length(len);
    let mut out = Vec::with_capacity(2 + len_bytes.len() + payload.len());
    out.push(address_byte(dlci, cr));
    out.push(if cr { ctrl::UIH_CR1 } else { ctrl::UIH_CR0 });
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn build_msc(dlci: u8, cr: bool, bits: u8) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(2);
    payload.push(0xE1);
    payload.push(bits | 0x10);
    build_uih(dlci, cr, &payload)
}

pub fn build_rpn(dlci: u8, params: &[u8; 14]) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(15);
    payload.push(0xE3);
    payload.extend_from_slice(params);
    build_uih(dlci, true, &payload)
}

pub fn build_rls(dlci: u8, line_status: u8) -> Result<Vec<u8>> {
    let payload = [0xE5, line_status];
    build_uih(dlci, true, &payload)
}

pub fn build_test(payload: &[u8]) -> Result<Vec<u8>> {
    build_uih(RFCOMM_DLCI_CONTROL, true, payload)
}

/// Parameter Negotiation (PN) on the control DLCI, asking for `mtu` and a
/// data DLCI derived from `server_channel` (DLCI = server_channel << 1).
pub fn build_pn(server_channel: u8, mtu: u16) -> Result<Vec<u8>> {
    let mut payload = [0u8; 8];
    payload[0] = 0x80;
    payload[1] = (server_channel as u8) << 1;
    payload[2] = 0;
    payload[3] = 0;
    payload[4] = 0xF0;
    payload[5] = 0;
    payload[6] = (mtu & 0xFF) as u8;
    payload[7] = (mtu >> 8) as u8;
    build_uih(RFCOMM_DLCI_CONTROL, true, &payload)
}

pub fn parse_frame(data: &[u8]) -> Result<RfcommFrame> {
    if data.len() < 3 {
        return Err(anyhow!("RFCOMM frame too short: {} bytes", data.len()));
    }
    let address = data[0];
    let control = data[1];
    let (consumed, payload_len) = decode_length(&data[2..])?;
    let payload_start = 2 + consumed;
    let after_payload = payload_start + payload_len as usize;
    let kind = match control & 0xEF {
        0x2F => FrameKind::Sabm,
        0x63 => FrameKind::Ua,
        0x0F => FrameKind::Dm,
        // `DISC` is 0x43 with P/F clear and 0x53 with P/F set. The `& 0xEF`
        // mask clears the P/F bit, so BOTH forms normalise to 0x43 — matching
        // 0x53 here could never fire and every peer DISC hit the error arm.
        0x43 => FrameKind::Disc,
        0xEF | 0xFF => FrameKind::Uih,
        _ => return Err(anyhow!("unknown RFCOMM control byte 0x{control:02X}")),
    };
    let mut fcs_valid = false;
    let payload = match kind {
        FrameKind::Uih => {
            if after_payload > data.len() {
                return Err(anyhow!(
                    "RFCOMM UIH payload truncated: need {payload_len}, have {}",
                    data.len() - payload_start
                ));
            }
            data[payload_start..after_payload].to_vec()
        }
        _ => {
            if after_payload + 1 > data.len() {
                return Err(anyhow!("RFCOMM control frame missing FCS"));
            }
            let fcs = data[after_payload];
            let expected = fcs8(&data[..after_payload]);
            fcs_valid = fcs == expected;
            Vec::new()
        }
    };
    Ok(RfcommFrame {
        address,
        control,
        kind,
        payload,
        fcs_valid,
    })
}

#[derive(Debug)]
pub struct RfcommSession {
    channel: Arc<Mutex<L2capChannel>>,
    dlci: u8,
    /// Payload bytes of a received frame that did not fit the caller's buffer.
    /// A frame can be far larger than the buffer a caller passes, and the old
    /// `recv` copied `min(len, buf)` and DROPPED the rest — a caller reading
    /// with a small buffer lost everything past it, mid-message.
    pending: Vec<u8>,
    _cr: bool,
    _msc_negotiated: bool,
}

impl RfcommSession {
    pub async fn connect(bdaddr: &str, server_channel: u8) -> Result<Self> {
        let channel = Arc::new(Mutex::new(
            task::spawn_blocking({
                let bdaddr = bdaddr.to_string();
                move || -> Result<L2capChannel> { L2capChannel::connect(&bdaddr, PSM_RFCOMM) }
            })
            .await
            .map_err(|e| anyhow!("RFCOMM L2CAP connect task: {e}"))??,
        ));

        let dlci = (server_channel << 1) & 0x3E;

        // SABM on control DLCI.
        {
            let sabm_ctrl = build_sabm(RFCOMM_DLCI_CONTROL, true);
            let ch = channel.clone();
            task::spawn_blocking(move || -> Result<RfcommFrame> {
                let mut guard = ch.blocking_lock();
                send_blocking(&mut guard, &sabm_ctrl)?;
                recv_frame_blocking(&mut guard, Duration::from_secs(5))
            })
            .await
            .map_err(|e| anyhow!("RFCOMM control-SABM task: {e}"))??
            .fcs_check(RFCOMM_DLCI_CONTROL, FrameKind::Ua)?;
        }

        // Parameter Negotiation on the data DLCI.
        {
            let mtu: u16 = 990;
            let pn = build_pn(server_channel, mtu)
                .map_err(|e| anyhow!("RFCOMM PN build: {e}"))?;
            let ch = channel.clone();
            let f = task::spawn_blocking(move || -> Result<RfcommFrame> {
                let mut guard = ch.blocking_lock();
                send_blocking(&mut guard, &pn)?;
                recv_frame_blocking(&mut guard, Duration::from_secs(5))
            })
            .await
            .map_err(|e| anyhow!("RFCOMM PN task: {e}"))??;
            if f.kind != FrameKind::Uih || f.dlci() != RFCOMM_DLCI_CONTROL {
                return Err(anyhow!("RFCOMM PN: unexpected reply kind={:?}", f.kind));
            }
            // A PN reply is a UIH on the control DLCI carrying
            // `type(1)=0x80 | dlci(1) | convergence(2) | priority(1) | ack(1) |
            // mtu(2)`. The old code accepted ANY UIH here, so a peer that
            // answered with something else (or nothing meaningful) counted as
            // a successful negotiation — validate the echoed DLCI.
            let pn = f.payload;
            let pn_type = pn
                .first()
                .copied()
                .ok_or_else(|| anyhow!("RFCOMM PN: empty reply payload"))?;
            if pn_type != 0x80 {
                return Err(anyhow!(
                    "RFCOMM PN: reply is not a PN command (type 0x{pn_type:02X})"
                ));
            }
            if pn.len() < 8 {
                return Err(anyhow!(
                    "RFCOMM PN: reply payload too short ({} bytes, need 8)",
                    pn.len()
                ));
            }
            let echoed = pn.get(1).copied().unwrap_or(0xFF);
            if echoed != dlci {
                return Err(anyhow!(
                    "RFCOMM PN: reply addresses dlci 0x{echoed:02X}, expected 0x{dlci:02X}"
                ));
            }
        }

        // SABM on the data DLCI.
        {
            let sabm_data = build_sabm(dlci, true);
            let ch = channel.clone();
            task::spawn_blocking(move || -> Result<RfcommFrame> {
                let mut guard = ch.blocking_lock();
                send_blocking(&mut guard, &sabm_data)?;
                recv_frame_blocking(&mut guard, Duration::from_secs(5))
            })
            .await
            .map_err(|e| anyhow!("RFCOMM data-SABM task: {e}"))??
            .fcs_check(dlci, FrameKind::Ua)?;
        }

        Ok(Self {
            channel,
            dlci,
            pending: Vec::new(),
            _cr: true,
            _msc_negotiated: false,
        })
    }

    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        let frame = build_uih(self.dlci, true, data)?;
        let ch = self.channel.clone();
        task::spawn_blocking(move || -> Result<()> {
            let mut guard = ch.blocking_lock();
            send_blocking(&mut guard, &frame)
        })
        .await
        .map_err(|e| anyhow!("RFCOMM send task: {e}"))?
    }

    pub async fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Drain whatever the previous frame left over before reading more, so
        // a payload larger than the caller's buffer is delivered across
        // successive calls instead of being dropped at the tail.
        while self.pending.is_empty() {
            let ch = self.channel.clone();
            let payload: Vec<u8> = task::spawn_blocking(move || -> Result<Vec<u8>> {
                let mut guard = ch.blocking_lock();
                let frame = recv_frame_blocking(&mut guard, timeout)?;
                Ok(frame.payload)
            })
            .await
            .map_err(|e| anyhow!("RFCOMM recv task: {e}"))??;
            self.pending = payload;
        }
        let take = self.pending.len().min(buf.len());
        let copied = self
            .pending
            .get(..take)
            .ok_or_else(|| anyhow!("RFCOMM: pending payload shrank during recv"))?
            .to_vec();
        buf.get_mut(..take)
            .ok_or_else(|| anyhow!("RFCOMM: caller buffer shrank during recv"))?
            .copy_from_slice(&copied);
        self.pending.drain(..take);
        Ok(take)
    }

    pub async fn close(&mut self) -> Result<()> {
        let disc = build_disc(self.dlci, true);
        let ch = self.channel.clone();
        if let Err(e) = task::spawn_blocking(move || -> Result<()> {
            let mut guard = ch.blocking_lock();
            send_blocking(&mut guard, &disc)
        })
        .await
        .map_err(|e| anyhow!("RFCOMM close task: {e}"))?
        {
            tracing::debug!("RFCOMM DISC send: {e:#}");
        }
        Ok(())
    }

    pub fn dlci(&self) -> u8 {
        self.dlci
    }
}

impl RfcommFrame {
    /// Check the frame is the expected kind on the expected DLCI AND — for the
    /// control frames that carry an FCS — that the frame's checksum matched.
    /// The old check only looked at kind/DLCI, so a UA with a corrupt FCS
    /// (which the peer would have discarded) still completed the handshake.
    pub fn fcs_check(self, expect_dlci: u8, expect_kind: FrameKind) -> Result<RfcommFrame> {
        if self.kind != expect_kind || self.dlci() != expect_dlci {
            return Err(anyhow!(
                "RFCOMM: expected kind={:?} dlci={}, got kind={:?} dlci={}",
                expect_kind,
                expect_dlci,
                self.kind,
                self.dlci()
            ));
        }
        if !self.fcs_valid {
            return Err(anyhow!(
                "RFCOMM: bad FCS on {:?} frame for dlci {}",
                self.kind,
                self.dlci()
            ));
        }
        Ok(self)
    }
}

fn send_blocking(channel: &mut L2capChannel, data: &[u8]) -> Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let n = channel.send(&data[off..])?;
        off += n;
    }
    Ok(())
}

/// Read at least one octet into `buf`, erroring (not returning 0) on timeout.
fn recv_some(channel: &mut L2capChannel, buf: &mut [u8], timeout: Duration) -> Result<usize> {
    let n = channel.recv(buf, timeout)?;
    if n == 0 {
        return Err(anyhow!("RFCOMM: recv timed out"));
    }
    Ok(n)
}

fn recv_frame_blocking(channel: &mut L2capChannel, timeout: Duration) -> Result<RfcommFrame> {
    // A frame is address(1) + control(1) + length(1 or 2) + payload + FCS, and
    // a single `recv` may return ANY prefix of it, so the frame is ASSEMBLED
    // across reads into a buffer. The previous version decoded the length from
    // `got[2..]` after only the address and control octets had arrived — an
    // empty slice, which made every single read fail with "empty length
    // field", so no frame could ever be decoded.
    let mut got: Vec<u8> = Vec::with_capacity(64);
    // 1. Address + control.
    while got.len() < 2 {
        let mut small = [0u8; 2];
        let want = 2 - got.len();
        if let Some(dest) = small.get_mut(..want) {
            let n = recv_some(channel, dest, timeout)?;
            if let Some(read) = small.get(..n) {
                got.extend_from_slice(read);
            }
        }
    }
    // 2. Length field. The EA bit of the FIRST length octet decides 1 vs 2
    //    octets, so keep reading until the whole field is present.
    while got.len() < 3 {
        let mut one = [0u8; 1];
        let n = recv_some(channel, &mut one, timeout)?;
        if let Some(read) = one.get(..n) {
            got.extend_from_slice(read);
        }
    }
    let (consumed, payload_len) = loop {
        let len_slice = got
            .get(2..)
            .ok_or_else(|| anyhow!("RFCOMM: frame too short to carry a length field"))?;
        match decode_length(len_slice) {
            Ok(v) => break v,
            Err(e) => {
                // The 2-octet form needs its second octet; anything shorter is
                // a malformed frame.
                if got.len() < 4 {
                    let mut one = [0u8; 1];
                    let n = recv_some(channel, &mut one, timeout)?;
                    if let Some(read) = one.get(..n) {
                        got.extend_from_slice(read);
                    }
                    continue;
                }
                return Err(e);
            }
        }
    };
    // 3. Payload, plus the FCS octet the non-UIH control frames carry.
    let kind_byte = match got.get(1).copied() {
        Some(ctrl_byte) => ctrl_byte & 0xEF,
        None => return Err(anyhow!("RFCOMM: frame has no control octet")),
    };
    let is_uih = kind_byte == 0xEF || kind_byte == 0xFF;
    let mut total = 2 + consumed + usize::from(payload_len);
    if !is_uih {
        total += 1;
    }
    while got.len() < total {
        let want = (total - got.len()).min(4096);
        let mut big = vec![0u8; want];
        let n = recv_some(channel, &mut big, timeout)?;
        if let Some(read) = big.get(..n) {
            got.extend_from_slice(read);
        }
    }
    parse_frame(&got)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sabm_roundtrip() {
        let f = build_sabm(5, true);
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Sabm); // audit-allow: test
        assert_eq!(p.dlci(), 5); // audit-allow: test
        assert!(p.cr()); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test
    }

    #[test]
    fn ua_roundtrip() {
        let f = build_ua(0, false);
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Ua); // audit-allow: test
        assert_eq!(p.dlci(), 0); // audit-allow: test
        assert!(!p.cr()); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test
    }

    #[test]
    fn uih_roundtrip_short() {
        let payload = b"hello";
        let f = build_uih(5, true, payload).expect("build"); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Uih); // audit-allow: test
        assert_eq!(p.dlci(), 5); // audit-allow: test
        assert_eq!(p.payload, payload); // audit-allow: test
    }

    #[test]
    fn uih_roundtrip_long() {
        let payload = vec![0xAA; 300];
        let f = build_uih(5, true, &payload).expect("build"); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Uih); // audit-allow: test
        assert_eq!(p.payload.len(), 300); // audit-allow: test
        assert_eq!(p.payload[100], 0xAA); // audit-allow: test
    }

    #[test]
    fn pn_has_correct_layout() {
        let pn = build_pn(7, 990).expect("build"); // audit-allow: test
        let p = parse_frame(&pn).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Uih); // audit-allow: test
        assert_eq!(p.dlci(), RFCOMM_DLCI_CONTROL); // audit-allow: test
        assert_eq!(p.payload[0], 0x80); // audit-allow: test
        assert_eq!(p.payload[1], 7 << 1); // audit-allow: test
    }

    #[test]
    fn msc_and_rls_build() {
        let m = build_msc(5, true, 0x00).expect("build"); // audit-allow: test
        assert!(!m.is_empty()); // audit-allow: test
        let r = build_rls(5, 0).expect("build"); // audit-allow: test
        assert!(!r.is_empty()); // audit-allow: test
    }

    #[test]
    fn length_encoding_bounds() {
        let short = encode_length(127);
        assert_eq!(short.len(), 1); // audit-allow: test
        let long = encode_length(128);
        assert_eq!(long.len(), 2); // audit-allow: test
        let long2 = encode_length(32767);
        assert_eq!(long2.len(), 2); // audit-allow: test
    }

    /// The 2-octet length form caps the payload at 32767 octets;
    /// `payload.len() as u16` wrapped past that and sent a frame whose
    /// declared length was a fraction of the bytes that followed.
    #[test]
    fn uih_rejects_an_unencodable_payload() {
        let too_big = vec![0xAAu8; 32768];
        assert!(build_uih(5, true, &too_big).is_err()); // audit-allow: test
        // The maximum still round-trips.
        let max = vec![0xAAu8; 32767];
        let f = build_uih(5, true, &max).expect("build"); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.payload.len(), 32767); // audit-allow: test
    }

    /// The 2-octet length form decodes back to the encoded value: low 7 bits
    /// in octet 1's bits 7..1, the high 8 bits in octet 2.
    #[test]
    fn two_byte_length_round_trips() {
        for len in [128u16, 300, 1000, 32767] {
            let enc = encode_length(len);
            assert_eq!(enc.len(), 2); // audit-allow: test
            let (consumed, decoded) = decode_length(&enc).expect("decode"); // audit-allow: test
            assert_eq!(consumed, 2); // audit-allow: test
            assert_eq!(decoded, len); // audit-allow: test
        }
        // The 1-octet form still round-trips at its boundary.
        let (consumed, decoded) = decode_length(&encode_length(127)).expect("decode"); // audit-allow: test
        assert_eq!((consumed, decoded), (1, 127)); // audit-allow: test
    }

    /// A control frame with a corrupt FCS must fail the handshake check: the
    /// old `fcs_check` only compared kind and DLCI, so a UA the peer would
    /// have discarded still opened the channel.
    #[test]
    fn a_bad_fcs_ua_fails_the_handshake_check() {
        let mut f = build_ua(5, false);
        let last = f.len() - 1;
        f[last] ^= 0xFF;
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Ua); // audit-allow: test
        assert!(!p.fcs_valid); // audit-allow: test
        assert!(p.fcs_check(5, FrameKind::Ua).is_err()); // audit-allow: test
        // A good FCS passes.
        let good = build_ua(5, false);
        let p = parse_frame(&good).expect("parse"); // audit-allow: test
        assert!(p.fcs_check(5, FrameKind::Ua).is_ok()); // audit-allow: test
    }
}
