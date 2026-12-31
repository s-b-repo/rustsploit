//! RFCOMM 1.2 (ETS 300 916 / TS 07.10) codec + async session over L2CAP PSM 0x0003.
//!
//! Frame layout per spec:
//!
//! | field    | size            | notes                                                        |
//! |----------|-----------------|--------------------------------------------------------------|
//! | address  | 1 byte          | `(dlci << 2) | (cr << 1) | EA=1`                             |
//! | control  | 1 byte          | `0x3F` SABM (P=1), `0x73` UA, `0x0F` DM, `0x53` DISC, `0xEF` UIH |
//! | length   | 1 or 2 bytes    | EA bit (LSB) — 2-byte form when payload > 127                |
//! | payload  | 0..=32767 bytes | UIH: user data or MCC frame on DLCI 0; control frames: 0     |
//! | FCS      | 1 byte          | CRC-8 (poly 0xE0) over addr+ctrl (UIH) or addr+ctrl+len      |

#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use tokio::sync::Mutex;
#[cfg(target_os = "linux")]
use tokio::task;

#[cfg(target_os = "linux")]
use super::hci::L2capChannel;
#[cfg(target_os = "linux")]
use super::lmp::PSM_RFCOMM;

/// RFCOMM address field: EA=1 (bit 0), C/R (bit 1), 6-bit DLCI (bits 7..2).
pub const RFCOMM_EA_BIT: u8 = 0x01;
/// DLCI 0 = control channel.
pub const RFCOMM_DLCI_CONTROL: u8 = 0;
/// Maximum payload that fits in the 1-byte length form.
pub const RFCOMM_MAX_1B_LEN: u16 = 127;
/// Maximum payload in the 2-byte length form.
pub const RFCOMM_MAX_2B_LEN: u16 = 32767;

/// Control field byte values per ETS 300 916 / TS 07.10 §5.4.
pub mod ctrl {
    /// SABM with Poll bit (0x10) set.
    pub const SABM: u8 = 0x3F;
    /// UA with Final bit (0x10) set.
    pub const UA: u8 = 0x73;
    /// DM with Final bit (0x10) set.
    pub const DM: u8 = 0x1F;
    /// DISC with Poll bit (0x10) set.
    pub const DISC: u8 = 0x53;
    /// Standard UIH frame (P/F = 0, no credit byte).
    pub const UIH: u8 = 0xEF;
    /// Legacy alias kept for compatibility.
    pub const UIH_CR1: u8 = 0xEF;
    /// UIH with P/F = 1 (carries 1-byte credit under credit-based flow control).
    pub const UIH_CR0: u8 = 0xFF;
}

/// Multiplexer Control Channel (MCC) command/response type octets (EA=1).
pub mod mcc {
    pub const PN_CMD: u8 = 0x83;
    pub const PN_RSP: u8 = 0x81;
    pub const MSC_CMD: u8 = 0xE3;
    pub const MSC_RSP: u8 = 0xE1;
    pub const RPN_CMD: u8 = 0x93;
    pub const RLS_CMD: u8 = 0x53;
    pub const TEST_CMD: u8 = 0x23;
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
        (self.address >> 2) & 0x3F
    }
    pub fn cr(&self) -> bool {
        (self.address & 0x02) != 0
    }
    pub fn ea(&self) -> bool {
        (self.address & 0x01) != 0
    }
}

/// TS 07.10 Annex B CRC-8 (`x^8 + x^2 + x + 1`, reflected polynomial `0xE0`).
fn fcs8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0xFF;
    for b in data {
        crc ^= *b;
        for _ in 0..8 {
            if crc & 0x01 != 0 {
                crc = (crc >> 1) ^ 0xE0;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn address_byte(dlci: u8, cr: bool) -> u8 {
    ((dlci & 0x3F) << 2) | ((cr as u8) << 1) | RFCOMM_EA_BIT
}

fn encode_length(len: u16) -> Vec<u8> {
    if len <= RFCOMM_MAX_1B_LEN {
        vec![((len as u8) << 1) | 0x01]
    } else {
        let low = ((len & 0x7F) as u8) << 1;
        let high = ((len >> 7) & 0xFF) as u8;
        vec![low, high]
    }
}

fn decode_length(data: &[u8]) -> Result<(usize, u16)> {
    let first = *data
        .first()
        .ok_or_else(|| anyhow!("RFCOMM: empty length field"))?;
    if first & 0x01 != 0 {
        Ok((1usize, u16::from((first >> 1) & 0x7F)))
    } else {
        let second = *data
            .get(1)
            .ok_or_else(|| anyhow!("RFCOMM: truncated 2-byte length"))?;
        let high = u16::from(second) << 7;
        let low = u16::from((first >> 1) & 0x7F);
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
    let mut out = Vec::with_capacity(3 + len_bytes.len() + payload.len());
    out.push(address_byte(dlci, cr));
    out.push(ctrl::UIH);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(payload);
    // TS 07.10 §5.3.6: UIH FCS is computed over address + control only.
    let fcs = fcs8(&[out[0], out[1]]);
    out.push(fcs);
    Ok(out)
}

/// Frame an MCC message (`Type(1) | Length(1..2) | Value`) inside a UIH frame
/// on `RFCOMM_DLCI_CONTROL` (DLCI 0).
fn build_mcc(mcc_type: u8, initiator: bool, value: &[u8]) -> Result<Vec<u8>> {
    if value.len() > usize::from(RFCOMM_MAX_2B_LEN) {
        anyhow::bail!("RFCOMM MCC value of {} bytes exceeds maximum", value.len());
    }
    let vlen =
        u16::try_from(value.len()).map_err(|e| anyhow!("RFCOMM MCC length conversion: {e}"))?;
    let len_bytes = encode_length(vlen);
    let mut payload = Vec::with_capacity(1 + len_bytes.len() + value.len());
    payload.push(mcc_type);
    payload.extend_from_slice(&len_bytes);
    payload.extend_from_slice(value);
    build_uih(RFCOMM_DLCI_CONTROL, initiator, &payload)
}

/// Modem Status Command (MSC) sent on DLCI 0 for `dlci`.
pub fn build_msc(dlci: u8, cr: bool, bits: u8) -> Result<Vec<u8>> {
    let mcc_type = if cr { mcc::MSC_CMD } else { mcc::MSC_RSP };
    let dlci_addr = ((dlci & 0x3F) << 2) | 0x03;
    let v24 = bits | 0x01;
    build_mcc(mcc_type, true, &[dlci_addr, v24])
}

/// Remote Port Negotiation (RPN) sent on DLCI 0 for `dlci`.
pub fn build_rpn(dlci: u8, params: &[u8; 14]) -> Result<Vec<u8>> {
    let mut value = Vec::with_capacity(15);
    value.push(((dlci & 0x3F) << 2) | 0x03);
    value.extend_from_slice(params);
    build_mcc(mcc::RPN_CMD, true, &value)
}

/// Remote Line Status (RLS) sent on DLCI 0 for `dlci`.
pub fn build_rls(dlci: u8, line_status: u8) -> Result<Vec<u8>> {
    let dlci_addr = ((dlci & 0x3F) << 2) | 0x03;
    build_mcc(mcc::RLS_CMD, true, &[dlci_addr, line_status])
}

/// MCC Test command sent on DLCI 0.
pub fn build_test(payload: &[u8]) -> Result<Vec<u8>> {
    build_mcc(mcc::TEST_CMD, true, payload)
}

/// Parameter Negotiation (PN) MCC command on DLCI 0, asking for `mtu` and a
/// data DLCI derived from `server_channel` (`1..=30`, `DLCI = server_channel << 1`).
pub fn build_pn(server_channel: u8, mtu: u16) -> Result<Vec<u8>> {
    if !(1..=30).contains(&server_channel) {
        anyhow::bail!("RFCOMM server channel {server_channel} out of valid range 1..=30");
    }
    let dlci = server_channel << 1;
    // 8-byte PN value: DLCI | I/CL | Priority | T1 | MTU(2 LE) | N2 | K
    let value = [
        dlci & 0x3F,
        0x00, // convergence layer 0 (no credit-based flow control)
        0x07, // priority
        0x00, // T1 ack timer
        (mtu & 0xFF) as u8,
        (mtu >> 8) as u8,
        0x00, // N2 max retransmissions
        0x00, // K window size
    ];
    build_mcc(mcc::PN_CMD, true, &value)
}

pub fn parse_frame(data: &[u8]) -> Result<RfcommFrame> {
    if data.len() < 4 {
        return Err(anyhow!("RFCOMM frame too short: {} bytes", data.len()));
    }
    let address = data[0];
    let control = data[1];
    let len_slice = data
        .get(2..)
        .ok_or_else(|| anyhow!("RFCOMM frame missing length"))?;
    let (consumed, payload_len) = decode_length(len_slice)?;
    let payload_start = 2usize
        .checked_add(consumed)
        .ok_or_else(|| anyhow!("RFCOMM payload start overflow"))?;
    let kind = match control & 0xEF {
        0x2F => FrameKind::Sabm,
        0x63 => FrameKind::Ua,
        0x0F => FrameKind::Dm,
        0x43 => FrameKind::Disc,
        0xEF => FrameKind::Uih,
        _ => return Err(anyhow!("unknown RFCOMM control byte 0x{control:02X}")),
    };
    let (payload, fcs_valid) = match kind {
        FrameKind::Uih => {
            // When P/F (0x10) is set on UIH, a 1-byte credit octet precedes
            // the information payload under credit-based flow control.
            let credit_octets = usize::from((control & 0x10) != 0);
            let info_start = payload_start
                .checked_add(credit_octets)
                .ok_or_else(|| anyhow!("RFCOMM UIH info start overflow"))?;
            let after_payload = info_start
                .checked_add(usize::from(payload_len))
                .ok_or_else(|| anyhow!("RFCOMM UIH payload end overflow"))?;
            let fcs_byte = *data.get(after_payload).ok_or_else(|| {
                anyhow!(
                    "RFCOMM UIH frame truncated (missing payload or trailing FCS): need {}, have {}",
                    after_payload + 1,
                    data.len()
                )
            })?;
            let expected = fcs8(&[address, control]);
            let body = data
                .get(info_start..after_payload)
                .ok_or_else(|| anyhow!("RFCOMM UIH payload out of bounds"))?
                .to_vec();
            (body, fcs_byte == expected)
        }
        _ => {
            let after_payload = payload_start
                .checked_add(usize::from(payload_len))
                .ok_or_else(|| anyhow!("RFCOMM control payload end overflow"))?;
            let fcs_byte = *data
                .get(after_payload)
                .ok_or_else(|| anyhow!("RFCOMM control frame missing FCS"))?;
            let covered = data
                .get(..after_payload)
                .ok_or_else(|| anyhow!("RFCOMM control frame truncated"))?;
            let expected = fcs8(covered);
            (Vec::new(), fcs_byte == expected)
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

#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct RfcommSession {
    channel: Arc<Mutex<L2capChannel>>,
    dlci: u8,
    pending: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl RfcommSession {
    pub async fn connect(bdaddr: &str, server_channel: u8) -> Result<Self> {
        if !(1..=30).contains(&server_channel) {
            anyhow::bail!("RFCOMM server channel {server_channel} out of valid range 1..=30");
        }
        let channel = Arc::new(Mutex::new(
            task::spawn_blocking({
                let bdaddr = bdaddr.to_string();
                move || -> Result<L2capChannel> { L2capChannel::connect(&bdaddr, PSM_RFCOMM) }
            })
            .await
            .map_err(|e| anyhow!("RFCOMM L2CAP connect task: {e}"))??,
        ));

        let dlci = server_channel << 1;

        // SABM on control DLCI 0.
        {
            let sabm_ctrl = build_sabm(RFCOMM_DLCI_CONTROL, true);
            let ch = channel.clone();
            task::spawn_blocking(move || -> Result<RfcommFrame> {
                let mut guard = ch.blocking_lock();
                send_blocking(&mut guard, &sabm_ctrl)?;
                let deadline = Instant::now() + Duration::from_secs(5);
                recv_frame_blocking(&mut guard, deadline)
            })
            .await
            .map_err(|e| anyhow!("RFCOMM control-SABM task: {e}"))??
            .fcs_check(RFCOMM_DLCI_CONTROL, FrameKind::Ua)?;
        }

        // Parameter Negotiation on DLCI 0 for the data DLCI.
        {
            let mtu: u16 = 990;
            let pn = build_pn(server_channel, mtu).map_err(|e| anyhow!("RFCOMM PN build: {e}"))?;
            let ch = channel.clone();
            let f = task::spawn_blocking(move || -> Result<RfcommFrame> {
                let mut guard = ch.blocking_lock();
                send_blocking(&mut guard, &pn)?;
                let deadline = Instant::now() + Duration::from_secs(5);
                recv_frame_blocking(&mut guard, deadline)
            })
            .await
            .map_err(|e| anyhow!("RFCOMM PN task: {e}"))??;
            if f.kind != FrameKind::Uih || f.dlci() != RFCOMM_DLCI_CONTROL || !f.fcs_valid {
                return Err(anyhow!(
                    "RFCOMM PN: unexpected reply kind={:?} dlci={} fcs_valid={}",
                    f.kind,
                    f.dlci(),
                    f.fcs_valid
                ));
            }
            // MCC PN response: Type(0x81) | Length(0x11) | DLCI | I/CL | Priority | T1 | MTU(2) | N2 | K.
            let pn = f.payload;
            let pn_type = pn
                .first()
                .copied()
                .ok_or_else(|| anyhow!("RFCOMM PN: empty reply payload"))?;
            if pn_type != mcc::PN_RSP {
                return Err(anyhow!(
                    "RFCOMM PN: reply is not a PN response (type 0x{pn_type:02X}, expected 0x{:02X})",
                    mcc::PN_RSP
                ));
            }
            if pn.len() < 10 {
                return Err(anyhow!(
                    "RFCOMM PN: reply payload too short ({} bytes, need 10)",
                    pn.len()
                ));
            }
            let echoed = pn.get(2).copied().unwrap_or(0xFF) & 0x3F;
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
                let deadline = Instant::now() + Duration::from_secs(5);
                recv_frame_blocking(&mut guard, deadline)
            })
            .await
            .map_err(|e| anyhow!("RFCOMM data-SABM task: {e}"))??
            .fcs_check(dlci, FrameKind::Ua)?;
        }

        Ok(Self {
            channel,
            dlci,
            pending: Vec::new(),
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
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("RFCOMM recv timeout overflow"))?;
        while self.pending.is_empty() {
            let ch = self.channel.clone();
            let dlci = self.dlci;
            let payload: Vec<u8> = task::spawn_blocking(move || -> Result<Vec<u8>> {
                let mut guard = ch.blocking_lock();
                loop {
                    let frame = recv_frame_blocking(&mut guard, deadline)?;
                    if matches!(frame.kind, FrameKind::Disc | FrameKind::Dm)
                        && (frame.dlci() == dlci || frame.dlci() == RFCOMM_DLCI_CONTROL)
                    {
                        return Err(anyhow!(
                            "RFCOMM peer closed channel (kind={:?}, dlci={})",
                            frame.kind,
                            frame.dlci()
                        ));
                    }
                    if frame.dlci() == RFCOMM_DLCI_CONTROL {
                        // Respond to peer MSC commands so peers waiting on
                        // modem status readiness begin sending user data.
                        if frame.kind == FrameKind::Uih
                            && frame.fcs_valid
                            && frame.payload.first() == Some(&mcc::MSC_CMD)
                        {
                            let mut rsp_payload = frame.payload;
                            rsp_payload[0] = mcc::MSC_RSP;
                            match build_uih(RFCOMM_DLCI_CONTROL, true, &rsp_payload) {
                                Ok(rsp) => {
                                    if let Err(e) = send_blocking(&mut guard, &rsp) {
                                        tracing::debug!("RFCOMM MSC reply failed: {e:#}");
                                    }
                                }
                                Err(e) => tracing::debug!("RFCOMM MSC reply build failed: {e:#}"),
                            }
                        }
                        continue;
                    }
                    if frame.dlci() != dlci || frame.kind != FrameKind::Uih {
                        continue;
                    }
                    if !frame.fcs_valid {
                        return Err(anyhow!("RFCOMM: bad FCS on UIH frame for dlci {dlci}"));
                    }
                    if !frame.payload.is_empty() {
                        return Ok(frame.payload);
                    }
                }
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

#[cfg(target_os = "linux")]
fn send_blocking(channel: &mut L2capChannel, data: &[u8]) -> Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let slice = data
            .get(off..)
            .ok_or_else(|| anyhow!("RFCOMM: send offset {off} out of bounds"))?;
        let n = channel.send(slice)?;
        if n == 0 {
            return Err(anyhow!("RFCOMM: L2CAP channel closed during send"));
        }
        off = off
            .checked_add(n)
            .ok_or_else(|| anyhow!("RFCOMM: send offset overflow"))?;
    }
    Ok(())
}

/// Read one complete RFCOMM frame from an L2CAP `SOCK_SEQPACKET` channel in a
/// single `recv` syscall so no trailing bytes of the SDU are discarded.
#[cfg(target_os = "linux")]
fn recv_frame_blocking(channel: &mut L2capChannel, deadline: Instant) -> Result<RfcommFrame> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow!("RFCOMM: recv timed out"))?;
    let mut buf = vec![0u8; usize::from(RFCOMM_MAX_2B_LEN) + 6];
    let n = channel.recv(&mut buf, remaining)?;
    if n == 0 {
        return Err(anyhow!("RFCOMM: recv timed out"));
    }
    let slice = buf
        .get(..n)
        .ok_or_else(|| anyhow!("RFCOMM: read length {n} out of bounds"))?;
    parse_frame(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sabm_dlci0_matches_spec_wire_bytes() {
        // Canonical TS 07.10 SABM on DLCI 0: addr=0x03, ctrl=0x3F, len=0x01, fcs=0x1C.
        let f = build_sabm(0, true);
        assert_eq!(f, vec![0x03, 0x3F, 0x01, 0x1C]); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Sabm); // audit-allow: test
        assert_eq!(p.dlci(), 0); // audit-allow: test
        assert!(p.cr()); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test
    }

    #[test]
    fn sabm_roundtrip_high_dlci() {
        // DLCI 40 exercises bit 5 (the top bit of the 6-bit DLCI field).
        let f = build_sabm(40, true);
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Sabm); // audit-allow: test
        assert_eq!(p.dlci(), 40); // audit-allow: test
        assert!(p.cr()); // audit-allow: test
        assert!(p.ea()); // audit-allow: test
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
    fn uih_roundtrip_short_and_fcs_verified() {
        let payload = b"hello";
        let f = build_uih(5, true, payload).expect("build"); // audit-allow: test
        assert_eq!(f[1], ctrl::UIH); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Uih); // audit-allow: test
        assert_eq!(p.dlci(), 5); // audit-allow: test
        assert_eq!(p.payload, payload); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test

        let mut bad = f;
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let parsed_bad = parse_frame(&bad).expect("parse bad fcs"); // audit-allow: test
        assert!(!parsed_bad.fcs_valid); // audit-allow: test
    }

    #[test]
    fn uih_roundtrip_long() {
        let payload = vec![0xAA; 300];
        let f = build_uih(5, true, &payload).expect("build"); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Uih); // audit-allow: test
        assert_eq!(p.dlci(), 5); // audit-allow: test
        assert_eq!(p.payload.len(), 300); // audit-allow: test
        assert_eq!(p.payload[100], 0xAA); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test
    }

    #[test]
    fn pn_has_correct_mcc_layout_and_validates_channel() {
        assert!(build_pn(0, 990).is_err()); // audit-allow: test
        assert!(build_pn(31, 990).is_err()); // audit-allow: test
        let pn = build_pn(7, 990).expect("build"); // audit-allow: test
        let p = parse_frame(&pn).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Uih); // audit-allow: test
        assert_eq!(p.dlci(), RFCOMM_DLCI_CONTROL); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test
        assert_eq!(p.payload.len(), 10); // audit-allow: test
        assert_eq!(p.payload[0], mcc::PN_CMD); // audit-allow: test
        assert_eq!(p.payload[1], 0x11); // audit-allow: test
        assert_eq!(p.payload[2], 7 << 1); // audit-allow: test
        assert_eq!(u16::from_le_bytes([p.payload[6], p.payload[7]]), 990); // audit-allow: test
    }

    #[test]
    fn msc_rpn_and_rls_travel_on_control_dlci() {
        let m = parse_frame(&build_msc(5, true, 0x8C).expect("msc")).expect("parse"); // audit-allow: test
        assert_eq!(m.dlci(), RFCOMM_DLCI_CONTROL); // audit-allow: test
        assert_eq!(m.payload[0], mcc::MSC_CMD); // audit-allow: test
        assert_eq!(m.payload[1], 0x05); // audit-allow: test
        let r = parse_frame(&build_rls(5, 0).expect("rls")).expect("parse"); // audit-allow: test
        assert_eq!(r.dlci(), RFCOMM_DLCI_CONTROL); // audit-allow: test
        assert_eq!(r.payload[0], mcc::RLS_CMD); // audit-allow: test
        let p = parse_frame(&build_rpn(5, &[0u8; 14]).expect("rpn")).expect("parse"); // audit-allow: test
        assert_eq!(p.dlci(), RFCOMM_DLCI_CONTROL); // audit-allow: test
        assert_eq!(p.payload[0], mcc::RPN_CMD); // audit-allow: test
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

    #[test]
    fn uih_rejects_an_unencodable_payload() {
        let too_big = vec![0xAAu8; 32768];
        assert!(build_uih(5, true, &too_big).is_err()); // audit-allow: test
        let max = vec![0xAAu8; 32767];
        let f = build_uih(5, true, &max).expect("build"); // audit-allow: test
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.payload.len(), 32767); // audit-allow: test
        assert!(p.fcs_valid); // audit-allow: test
    }

    #[test]
    fn two_byte_length_round_trips() {
        for len in [128u16, 300, 1000, 32767] {
            let enc = encode_length(len);
            assert_eq!(enc.len(), 2); // audit-allow: test
            let (consumed, decoded) = decode_length(&enc).expect("decode"); // audit-allow: test
            assert_eq!(consumed, 2); // audit-allow: test
            assert_eq!(decoded, len); // audit-allow: test
        }
        let (consumed, decoded) = decode_length(&encode_length(127)).expect("decode"); // audit-allow: test
        assert_eq!((consumed, decoded), (1, 127)); // audit-allow: test
    }

    #[test]
    fn a_bad_fcs_ua_fails_the_handshake_check() {
        let mut f = build_ua(5, false);
        let last = f.len() - 1;
        f[last] ^= 0xFF;
        let p = parse_frame(&f).expect("parse"); // audit-allow: test
        assert_eq!(p.kind, FrameKind::Ua); // audit-allow: test
        assert!(!p.fcs_valid); // audit-allow: test
        assert!(p.fcs_check(5, FrameKind::Ua).is_err()); // audit-allow: test
        let good = build_ua(5, false);
        let p = parse_frame(&good).expect("parse"); // audit-allow: test
        assert!(p.fcs_check(5, FrameKind::Ua).is_ok()); // audit-allow: test
    }
}
