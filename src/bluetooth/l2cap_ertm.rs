//! L2CAP Enhanced Retransmission Mode (ERTM) — Core Specification Vol 3, Part A §5.
//!
//! Basic Mode (what the framework's `L2capChannel` speaks) has no
//! segmentation and no flow control: an SDU larger than the MTU simply
//! cannot be sent, and the channel stalls if the peer is slow. ERTM fixes
//! both, and the fix is what a heap-spray style attack needs: ERTM lets a
//! sender push a LARGE SDU as a sequence of fragments, each of which the
//! peer allocates and copies separately. That is the primitive behind
//! "BlueBlue"-class Android Fluoride attacks, where a fragmented
//! configuration request is used to shape the peer's heap before the
//! overflow.
//!
//! This module is the wire half:
//!   - building the `L2CAP_CONFIG_REQ` that negotiates ERTM and the MTU
//!   - parsing the peer's configuration response
//!   - framing and segmenting SDUs with the FCR header
//!   - reassembling received fragments
//!
//! It is a pure codec — no I/O — so it is unit-testable.

use anyhow::{Result, anyhow};

/// L2CAP signalling command codes.
pub const L2CAP_CONN_REQ: u8 = 0x02;
pub const L2CAP_CONFIG_REQ: u8 = 0x04;
pub const L2CAP_CONFIG_RSP: u8 = 0x05;
pub const L2CAP_DISCONNECT_REQ: u8 = 0x06;

/// L2CAP configuration option types (Core Spec Vol 3, Part A §5).
pub const L2CAP_OPT_MTU: u8 = 0x01;
pub const L2CAP_OPT_FLUSH_TIMEOUT: u8 = 0x02;
pub const L2CAP_OPT_QOS: u8 = 0x03;
/// Retransmission and Flow Control option (9 bytes: mode | tx_window |
/// max_transmit | rtx_timeout(2) | monitor_timeout(2) | max_pdu_size(2)).
pub const L2CAP_OPT_RFC: u8 = 0x04;
pub const L2CAP_OPT_FCS: u8 = 0x05;
pub const L2CAP_OPT_EXT_FLOW_SPEC: u8 = 0x06;
pub const L2CAP_OPT_EXT_WINDOW_SIZE: u8 = 0x07;

/// Retransmission and Flow Control mode values (Core Spec Vol 3, Part A §5.4).
pub const L2CAP_MODE_BASIC: u8 = 0x00;
pub const L2CAP_MODE_ERTM: u8 = 0x03;

/// The L2CAP signalling MTU — the size of a configuration PDU.
pub const L2CAP_SIGNALLING_MTU: u16 = 1024;
/// The smallest MTU ERTM permits.
pub const ERTM_MIN_MTU: u16 = 64;
/// The Standard Control (FCR) header is 2 bytes on every fragment.
pub const FCR_HEADER_LEN: usize = 2;
/// `SAR_FIRST` I-frames carry a 2-byte little-endian L2CAP SDU Length field
/// immediately after the FCR control header (Core Spec Vol 3, Part A §3.3.1).
pub const SDU_LENGTH_FIELD_LEN: usize = 2;
/// The TxSeq/ReqSeq fields are 6 bits, so sequence numbers cycle modulo 64
/// and a single retransmission window can hold at most 64 fragments.
pub const ERTM_TXSEQ_MODULO: u16 = 64;
/// The largest SDU the reassembler will accumulate.
pub const ERTM_MAX_SDU: usize = 0xFFFF;

/// Segmentation-and-reassembly values (Core Spec Vol 3, Part A §3.3.2).
pub const SAR_UNSEGMENTED: u8 = 0b00;
pub const SAR_FIRST: u8 = 0b01;
pub const SAR_COMPLETE: u8 = 0b10;
pub const SAR_CONTINUATION: u8 = 0b11;

/// The negotiated ERTM parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErtmConfig {
    /// The peer's receive MTU / max PDU size — the largest fragment we may send.
    pub receive_mtu: u16,
    /// The peer's transmit window (1..=63 for standard 6-bit TxSeq).
    pub tx_window: u16,
    /// The peer's maximum transmit count.
    pub max_transmit: u8,
    /// Whether the peer accepted Enhanced Retransmission Mode (`mode == 0x03`).
    pub ertm_enabled: bool,
}

impl Default for ErtmConfig {
    fn default() -> Self {
        Self {
            receive_mtu: L2CAP_SIGNALLING_MTU,
            tx_window: 8,
            max_transmit: 8,
            ertm_enabled: false,
        }
    }
}

/// Build one L2CAP configuration option (`type(1) | length(1) | value`).
fn option(option_type: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(option_type);
    out.push(u8::try_from(value.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(value);
    out
}

/// Build a 9-byte Retransmission and Flow Control option payload
/// (Core Spec Vol 3, Part A §5.4).
fn rfc_option_value(
    mode: u8,
    tx_window: u8,
    max_transmit: u8,
    rtx_timeout: u16,
    monitor_timeout: u16,
    max_pdu_size: u16,
) -> [u8; 9] {
    let rtx = rtx_timeout.to_le_bytes();
    let mon = monitor_timeout.to_le_bytes();
    let mps = max_pdu_size.to_le_bytes();
    [
        mode,
        tx_window,
        max_transmit,
        rtx[0],
        rtx[1],
        mon[0],
        mon[1],
        mps[0],
        mps[1],
    ]
}

/// Build an `L2CAP_CONFIGURE_REQ` (Core Spec Vol 3, Part A §4.4) negotiating
/// ERTM (`mode = 0x03`) and `mtu` for peer channel `dst_cid`.
pub fn build_ertm_config_request(dst_cid: u16, mtu: u16) -> Vec<u8> {
    let mtu = mtu.clamp(ERTM_MIN_MTU, L2CAP_SIGNALLING_MTU);
    let mut options = Vec::new();
    options.extend(option(L2CAP_OPT_MTU, &mtu.to_le_bytes()));
    options.extend(option(L2CAP_OPT_FLUSH_TIMEOUT, &0xFFFFu16.to_le_bytes()));
    let rfc = rfc_option_value(L2CAP_MODE_ERTM, 8, 8, 2000, 12000, mtu);
    options.extend(option(L2CAP_OPT_RFC, &rfc));
    options.extend(option(L2CAP_OPT_FCS, &[0x00])); // No FCS

    let mut sig = Vec::with_capacity(8 + options.len());
    sig.push(L2CAP_CONFIG_REQ);
    sig.push(0x11); // identifier
    sig.extend_from_slice(
        &u16::try_from(4 + options.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    sig.extend_from_slice(&dst_cid.to_le_bytes());
    sig.extend_from_slice(&0x0000u16.to_le_bytes()); // flags
    sig.extend_from_slice(&options);
    sig
}

/// Parse an `L2CAP_CONFIGURE_RSP` (Core Spec Vol 3, Part A §4.5) into the
/// negotiated ERTM parameters.
///
/// Header layout (10 octets):
/// `code(1) | id(1) | length(2 LE) | src_cid(2 LE) | flags(2 LE) | result(2 LE) | options...`
pub fn parse_config_response(pdu: &[u8]) -> Result<ErtmConfig> {
    let mut cfg = ErtmConfig::default();
    if pdu.len() < 10 {
        return Err(anyhow!(
            "L2CAP config response too short: {} bytes (need at least 10)",
            pdu.len()
        ));
    }
    if pdu[0] != L2CAP_CONFIG_RSP {
        return Err(anyhow!(
            "not an L2CAP config response (code 0x{:02X})",
            pdu[0]
        ));
    }
    let sig_len = usize::from(u16::from_le_bytes([pdu[2], pdu[3]]));
    if sig_len < 6 {
        return Err(anyhow!(
            "L2CAP config response length {sig_len} too small for fixed header"
        ));
    }
    let sig_end = 4usize
        .checked_add(sig_len)
        .ok_or_else(|| anyhow!("L2CAP config response length overflow"))?;
    if sig_end > pdu.len() {
        return Err(anyhow!(
            "L2CAP config response truncated: header declares {sig_end} bytes, got {}",
            pdu.len()
        ));
    }
    let result = u16::from_le_bytes([pdu[8], pdu[9]]);
    if result != 0x0000 {
        return Err(anyhow!(
            "L2CAP config response rejected by peer with result 0x{result:04X}"
        ));
    }

    let options = pdu
        .get(10..sig_end)
        .ok_or_else(|| anyhow!("L2CAP config response options slice out of range"))?;
    let mut seen_mtu = false;
    let mut offset = 0usize;
    while offset < options.len() {
        let header = options
            .get(offset..offset + 2)
            .ok_or_else(|| anyhow!("L2CAP config option header truncated"))?;
        // Mask off the MSB hint bit (0x80) per Core Spec Vol 3, Part A §5.
        let opt_type = header[0] & 0x7F;
        let opt_len = usize::from(header[1]);
        let val_start = offset
            .checked_add(2)
            .ok_or_else(|| anyhow!("L2CAP config option offset overflow"))?;
        let val_end = val_start
            .checked_add(opt_len)
            .ok_or_else(|| anyhow!("L2CAP config option length overflow"))?;
        let value = options
            .get(val_start..val_end)
            .ok_or_else(|| anyhow!("L2CAP config option truncated"))?;
        match opt_type {
            L2CAP_OPT_MTU => {
                if value.len() != 2 {
                    return Err(anyhow!(
                        "L2CAP MTU option has invalid length {}",
                        value.len()
                    ));
                }
                cfg.receive_mtu = u16::from_le_bytes([value[0], value[1]]);
                seen_mtu = true;
            }
            L2CAP_OPT_RFC => {
                if value.len() != 9 {
                    return Err(anyhow!(
                        "L2CAP RFC option has invalid length {} (expected 9)",
                        value.len()
                    ));
                }
                let mode = value[0];
                cfg.ertm_enabled = mode == L2CAP_MODE_ERTM;
                if cfg.ertm_enabled {
                    cfg.tx_window = u16::from(value[1]);
                    cfg.max_transmit = value[2];
                    let mps = u16::from_le_bytes([value[7], value[8]]);
                    if !seen_mtu || mps < cfg.receive_mtu {
                        cfg.receive_mtu = mps;
                    }
                }
            }
            _ => {}
        }
        offset = val_end;
    }
    validate_ertm_config(&mut cfg)?;
    Ok(cfg)
}

/// The next TxSeq in the peer's sequence cycle (0..=63).
fn next_txseq(txseq: u8) -> u8 {
    (txseq + 1) % 64
}

fn validate_ertm_config(cfg: &mut ErtmConfig) -> Result<()> {
    if usize::from(cfg.receive_mtu) <= FCR_HEADER_LEN {
        return Err(anyhow!(
            "peer offered MTU {}, which cannot carry the {FCR_HEADER_LEN}-byte FCR header",
            cfg.receive_mtu
        ));
    }
    if cfg.tx_window == 0 || cfg.tx_window >= ERTM_TXSEQ_MODULO {
        return Err(anyhow!(
            "peer offered transmit window {}: the 6-bit window field permits 1..={}",
            cfg.tx_window,
            ERTM_TXSEQ_MODULO - 1
        ));
    }
    if cfg.max_transmit == 0 {
        return Err(anyhow!(
            "peer offered max-transmit 0: no retransmission would ever be attempted"
        ));
    }
    Ok(())
}

/// Build the 2-byte little-endian Standard Control (FCR) header for an I-frame
/// (Core Spec Vol 3, Part A §3.3.2):
///
/// ```text
///   bit 15-14  SAR          (2 bits)
///   bit 13-8   ReqSeq       (6 bits)
///   bit 7      F            (final)
///   bit 6-1    TxSeq        (6 bits)
///   bit 0      0            (I-frame)
/// ```
pub fn fcr_header(sar: u8, reqseq: u8, txseq: u8) -> [u8; 2] {
    let word: u16 = (u16::from(sar & 0x03) << 14)
        | (u16::from(reqseq & 0x3F) << 8)
        | (u16::from(txseq & 0x3F) << 1);
    word.to_le_bytes()
}

/// Split the 2-byte little-endian FCR I-frame header into `(sar, reqseq, txseq)`.
pub fn parse_fcr_header(header: [u8; 2]) -> (u8, u8, u8) {
    let word = u16::from_le_bytes(header);
    (
        ((word >> 14) & 0x03) as u8,
        ((word >> 8) & 0x3F) as u8,
        ((word >> 1) & 0x3F) as u8,
    )
}

/// Segment an SDU into ERTM I-frame fragments.
///
/// Unsegmented SDUs fit in `FCR(2) | payload`. Segmented SDUs prepend the
/// mandatory 2-byte little-endian `L2CAP SDU Length` field to the `SAR_FIRST`
/// fragment (`FCR(2) | SDU_len(2) | payload`).
pub fn segment_sdu(sdu: &[u8], receive_mtu: u16) -> Result<Vec<Vec<u8>>> {
    segment_sdu_ack(sdu, receive_mtu, 0)
}

/// Segment with an explicit `reqseq` to acknowledge the peer's last TxSeq.
pub fn segment_sdu_ack(sdu: &[u8], receive_mtu: u16, reqseq: u8) -> Result<Vec<Vec<u8>>> {
    let payload_max = usize::from(receive_mtu)
        .checked_sub(FCR_HEADER_LEN)
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            anyhow!(
                "peer receive MTU {receive_mtu} cannot carry the {FCR_HEADER_LEN}-byte FCR header"
            )
        })?;
    if sdu.is_empty() {
        return Err(anyhow!("cannot segment an empty SDU"));
    }
    let sdu_len_u16 = u16::try_from(sdu.len()).map_err(|e| {
        anyhow!(
            "SDU length {} exceeds ERTM maximum {ERTM_MAX_SDU}: {e}",
            sdu.len()
        )
    })?;
    if sdu.len() <= payload_max {
        let mut frag = Vec::with_capacity(FCR_HEADER_LEN + sdu.len());
        frag.extend_from_slice(&fcr_header(SAR_UNSEGMENTED, reqseq, 0));
        frag.extend_from_slice(sdu);
        return Ok(vec![frag]);
    }

    // SAR_FIRST carries a 2-octet LE L2CAP SDU Length field before payload.
    let first_payload_max = payload_max
        .checked_sub(SDU_LENGTH_FIELD_LEN)
        .filter(|&p| p > 0)
        .ok_or_else(|| {
            anyhow!(
                "peer receive MTU {receive_mtu} cannot carry FCR + SDU Length headers plus payload"
            )
        })?;

    let mut chunks: Vec<&[u8]> = Vec::new();
    let first_end = first_payload_max.min(sdu.len());
    chunks.push(&sdu[..first_end]);
    let mut offset = first_end;
    while offset < sdu.len() {
        let end = offset.saturating_add(payload_max).min(sdu.len());
        chunks.push(&sdu[offset..end]);
        offset = end;
    }

    let last = chunks.len() - 1;
    let mut fragments = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let txseq = u8::try_from(idx).map_err(|e| {
            anyhow!(
                "SDU needs {} fragments: an unrepresentable count ({e})",
                idx + 1
            )
        })?;
        if u16::from(txseq) >= ERTM_TXSEQ_MODULO {
            anyhow::bail!(
                "SDU needs {} fragments; the 6-bit TxSeq field permits at most \
                 {ERTM_TXSEQ_MODULO} in one window",
                idx + 1
            );
        }
        let sar = if idx == 0 {
            SAR_FIRST
        } else if idx == last {
            SAR_COMPLETE
        } else {
            SAR_CONTINUATION
        };
        let extra = if idx == 0 { SDU_LENGTH_FIELD_LEN } else { 0 };
        let mut frag = Vec::with_capacity(FCR_HEADER_LEN + extra + chunk.len());
        frag.extend_from_slice(&fcr_header(sar, reqseq, txseq));
        if idx == 0 {
            frag.extend_from_slice(&sdu_len_u16.to_le_bytes());
        }
        frag.extend_from_slice(chunk);
        fragments.push(frag);
    }
    Ok(fragments)
}

/// A reassembly buffer for received ERTM I-frame fragments.
#[derive(Debug)]
pub struct Reassembler {
    buffer: Vec<u8>,
    active: bool,
    expected_txseq: u8,
    expected_sdu_len: Option<usize>,
    max_len: usize,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self {
            buffer: Vec::new(),
            active: false,
            expected_txseq: 0,
            expected_sdu_len: None,
            max_len: ERTM_MAX_SDU,
        }
    }
}

impl Reassembler {
    /// A fresh reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// A fresh reassembler with an explicit SDU bound.
    pub fn with_max_len(max_len: usize) -> Self {
        Self {
            max_len,
            ..Self::default()
        }
    }

    /// Feed one received fragment.
    ///
    /// Returns the complete SDU once the final fragment arrives, and `None`
    /// while the SDU is still incomplete.
    pub fn push(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>> {
        let header_slice = fragment
            .get(..FCR_HEADER_LEN)
            .ok_or_else(|| anyhow!("ERTM fragment shorter than the FCR header"))?;
        let header = [header_slice[0], header_slice[1]];
        let (sar, _reqseq, txseq) = parse_fcr_header(header);
        let payload = fragment
            .get(FCR_HEADER_LEN..)
            .ok_or_else(|| anyhow!("ERTM fragment payload out of range"))?;

        match sar {
            SAR_UNSEGMENTED => {
                // Reset any stale in-progress state first so the bound checks
                // only the unsegmented payload itself.
                if payload.len() > self.max_len {
                    return Err(anyhow!(
                        "ERTM unsegmented SDU of {} bytes exceeds {}-byte bound",
                        payload.len(),
                        self.max_len
                    ));
                }
                self.buffer.clear();
                self.active = false;
                self.expected_sdu_len = None;
                Ok(Some(payload.to_vec()))
            }
            SAR_FIRST => {
                if self.active {
                    return Err(anyhow!(
                        "ERTM first fragment while an SDU is already in flight"
                    ));
                }
                let sdu_len_bytes = payload.get(..SDU_LENGTH_FIELD_LEN).ok_or_else(|| {
                    anyhow!("ERTM SAR_FIRST fragment missing 2-byte L2CAP SDU Length")
                })?;
                let declared_sdu_len =
                    usize::from(u16::from_le_bytes([sdu_len_bytes[0], sdu_len_bytes[1]]));
                if declared_sdu_len > self.max_len {
                    return Err(anyhow!(
                        "ERTM SAR_FIRST declares SDU length {declared_sdu_len} exceeding {}-byte bound",
                        self.max_len
                    ));
                }
                let body = payload
                    .get(SDU_LENGTH_FIELD_LEN..)
                    .ok_or_else(|| anyhow!("ERTM SAR_FIRST payload out of range"))?;
                if body.len() > declared_sdu_len {
                    return Err(anyhow!(
                        "ERTM SAR_FIRST payload ({} bytes) exceeds declared SDU length {declared_sdu_len}",
                        body.len()
                    ));
                }
                self.buffer.clear();
                self.buffer.extend_from_slice(body);
                self.active = true;
                self.expected_sdu_len = Some(declared_sdu_len);
                self.expected_txseq = next_txseq(txseq);
                Ok(None)
            }
            SAR_CONTINUATION => {
                if !self.active {
                    return Err(anyhow!(
                        "ERTM continuation fragment with no preceding first fragment"
                    ));
                }
                self.check_txseq(txseq)?;
                let projected = self.buffer.len().saturating_add(payload.len());
                if projected > self.max_len {
                    return Err(anyhow!(
                        "ERTM reassembly would exceed the {}-byte SDU bound (have {}, adding {})",
                        self.max_len,
                        self.buffer.len(),
                        payload.len()
                    ));
                }
                if let Some(expected_len) = self.expected_sdu_len
                    && projected > expected_len
                {
                    return Err(anyhow!(
                        "ERTM continuation exceeds declared SDU length {expected_len}"
                    ));
                }
                self.buffer.extend_from_slice(payload);
                self.expected_txseq = next_txseq(txseq);
                Ok(None)
            }
            SAR_COMPLETE => {
                if !self.active {
                    return Err(anyhow!(
                        "ERTM final fragment with no SDU in flight (TxSeq {txseq})"
                    ));
                }
                self.check_txseq(txseq)?;
                let projected = self.buffer.len().saturating_add(payload.len());
                if projected > self.max_len {
                    return Err(anyhow!(
                        "ERTM reassembly would exceed the {}-byte SDU bound (have {}, adding {})",
                        self.max_len,
                        self.buffer.len(),
                        payload.len()
                    ));
                }
                if let Some(expected_len) = self.expected_sdu_len
                    && projected != expected_len
                {
                    return Err(anyhow!(
                        "ERTM final SDU length {projected} does not match declared SDU length {expected_len}"
                    ));
                }
                self.buffer.extend_from_slice(payload);
                self.active = false;
                self.expected_sdu_len = None;
                let out = std::mem::take(&mut self.buffer);
                Ok(Some(out))
            }
            other => Err(anyhow!("unknown ERTM SAR value {other}")),
        }
    }

    /// A fragment must carry the TxSeq the peer's sequence number promises;
    /// anything else means the stream was reordered, duplicated or forged.
    fn check_txseq(&self, txseq: u8) -> Result<()> {
        if txseq != self.expected_txseq {
            return Err(anyhow!(
                "ERTM fragment TxSeq {txseq}, expected {} — the sequence stream is \
                 out of order or a fragment is missing",
                self.expected_txseq
            ));
        }
        Ok(())
    }

    /// Is a partially reassembled SDU in flight?
    pub fn in_progress(&self) -> bool {
        self.active
    }

    /// The bytes received so far for the SDU in flight.
    pub fn pending_len(&self) -> usize {
        self.buffer.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a spec-compliant 10-byte-header `L2CAP_CONFIGURE_RSP` PDU with
    /// the given `result` and `options`.
    fn config_rsp_pdu(result: u16, options: &[u8]) -> Vec<u8> {
        let sig_len = u16::try_from(6 + options.len()).unwrap_or(u16::MAX);
        let mut pdu = Vec::with_capacity(10 + options.len());
        pdu.push(L2CAP_CONFIG_RSP);
        pdu.push(0x11);
        pdu.extend_from_slice(&sig_len.to_le_bytes());
        pdu.extend_from_slice(&0x0040u16.to_le_bytes()); // src_cid
        pdu.extend_from_slice(&0x0000u16.to_le_bytes()); // flags
        pdu.extend_from_slice(&result.to_le_bytes()); // result
        pdu.extend_from_slice(options);
        pdu
    }

    #[test]
    fn config_request_carries_rfc_ertm_option() {
        let pdu = build_ertm_config_request(0x0040, 1024);
        assert_eq!(pdu[0], L2CAP_CONFIG_REQ); // audit-allow: test
        // Options: MTU(4) + FLUSH(4) + RFC(11) + FCS(3) = 22 bytes; LENGTH = 4 + 22 = 26.
        assert_eq!(u16::from_le_bytes([pdu[2], pdu[3]]), 26); // audit-allow: test
        assert_eq!(u16::from_le_bytes([pdu[4], pdu[5]]), 0x0040); // audit-allow: test
        // RFC option at offset 8 + 4 + 4 = 16: type=0x04, len=9, mode=0x03 (ERTM).
        assert_eq!(&pdu[16..19], &[L2CAP_OPT_RFC, 9, L2CAP_MODE_ERTM]); // audit-allow: test
    }

    #[test]
    fn config_response_reports_ertm_mtu_and_hint_bit() {
        let mut opts = Vec::new();
        opts.extend(option(L2CAP_OPT_MTU | 0x80, &1024u16.to_le_bytes()));
        let rfc = rfc_option_value(L2CAP_MODE_ERTM, 8, 8, 2000, 12000, 1024);
        opts.extend(option(L2CAP_OPT_RFC, &rfc));
        let pdu = config_rsp_pdu(0x0000, &opts);
        let cfg = parse_config_response(&pdu).expect("should parse"); // audit-allow: test
        assert!(cfg.ertm_enabled); // audit-allow: test
        assert_eq!(cfg.receive_mtu, 1024); // audit-allow: test
        assert_eq!(cfg.tx_window, 8); // audit-allow: test
        assert_eq!(cfg.max_transmit, 8); // audit-allow: test
    }

    #[test]
    fn config_response_rejects_nonzero_result() {
        let opts = option(L2CAP_OPT_MTU, &1024u16.to_le_bytes());
        let pdu = config_rsp_pdu(0x0001, &opts);
        assert!(parse_config_response(&pdu).is_err()); // audit-allow: test
    }

    #[test]
    fn config_response_without_ertm_is_reported() {
        let opts = option(L2CAP_OPT_MTU, &1024u16.to_le_bytes());
        let pdu = config_rsp_pdu(0x0000, &opts);
        let cfg = parse_config_response(&pdu).expect("should parse"); // audit-allow: test
        assert!(!cfg.ertm_enabled); // audit-allow: test
    }

    #[test]
    fn impossible_ertm_parameters_are_refused() {
        let mtu0 = config_rsp_pdu(0, &option(L2CAP_OPT_MTU, &0u16.to_le_bytes()));
        assert!(parse_config_response(&mtu0).is_err()); // audit-allow: test

        let rfc_w0 = rfc_option_value(L2CAP_MODE_ERTM, 0, 8, 2000, 12000, 512);
        let pdu_w0 = config_rsp_pdu(0, &option(L2CAP_OPT_RFC, &rfc_w0));
        assert!(parse_config_response(&pdu_w0).is_err()); // audit-allow: test

        let rfc_wbig = rfc_option_value(L2CAP_MODE_ERTM, 64, 8, 2000, 12000, 512);
        let pdu_wbig = config_rsp_pdu(0, &option(L2CAP_OPT_RFC, &rfc_wbig));
        assert!(parse_config_response(&pdu_wbig).is_err()); // audit-allow: test

        let rfc_tx0 = rfc_option_value(L2CAP_MODE_ERTM, 8, 0, 2000, 12000, 512);
        let pdu_tx0 = config_rsp_pdu(0, &option(L2CAP_OPT_RFC, &rfc_tx0));
        assert!(parse_config_response(&pdu_tx0).is_err()); // audit-allow: test
    }

    #[test]
    fn segmenting_against_a_too_small_mtu_is_an_error() {
        assert!(segment_sdu(b"hello", 2).is_err()); // audit-allow: test
        assert!(segment_sdu(b"hello", 0).is_err()); // audit-allow: test
        // Segmented SDU needs FCR(2) + SDU_LEN(2) + at least 1 byte = MTU 5.
        assert!(segment_sdu(b"hello", 4).is_err()); // audit-allow: test
        let frags = segment_sdu(b"hello", 5).expect("segment"); // audit-allow: test
        assert_eq!(frags.len(), 3); // 1 + 3 + 1? No: first=1, second=3, third=1 -> 3 frags // audit-allow: test
        assert_eq!(frags[0].len(), 5); // audit-allow: test
    }

    #[test]
    fn fcr_header_round_trips() {
        let h = fcr_header(SAR_FIRST, 0x2A, 0x15);
        let (sar, reqseq, txseq) = parse_fcr_header(h);
        assert_eq!(sar, SAR_FIRST); // audit-allow: test
        assert_eq!(reqseq, 0x2A); // audit-allow: test
        assert_eq!(txseq, 0x15); // audit-allow: test
    }

    #[test]
    fn a_small_sdu_is_one_complete_fragment() {
        let frags = segment_sdu(b"hello", 1024).expect("should segment"); // audit-allow: test
        assert_eq!(frags.len(), 1); // audit-allow: test
        let (sar, _, _) = parse_fcr_header([frags[0][0], frags[0][1]]);
        assert_eq!(sar, SAR_UNSEGMENTED); // audit-allow: test
        assert_eq!(&frags[0][FCR_HEADER_LEN..], b"hello"); // audit-allow: test
    }

    #[test]
    fn a_large_sdu_is_segmented_and_reassembles() {
        let sdu: Vec<u8> = (0..200u32).map(|i| (i % 251) as u8).collect();
        let frags = segment_sdu(&sdu, 64).expect("should segment"); // audit-allow: test
        assert!(frags.len() > 1, "expected multiple fragments"); // audit-allow: test
        for f in &frags {
            assert!(f.len() <= 64, "fragment exceeded the MTU"); // audit-allow: test
        }
        // SAR_FIRST carries the 2-byte LE L2CAP SDU Length at bytes 2..4.
        assert_eq!(u16::from_le_bytes([frags[0][2], frags[0][3]]), 200); // audit-allow: test

        let mut reasm = Reassembler::new();
        let mut out = None;
        for f in &frags {
            let done = reasm.push(f).expect("should reassemble"); // audit-allow: test
            if let Some(done) = done {
                out = Some(done);
            }
        }
        assert_eq!(out.expect("should complete"), sdu); // audit-allow: test
    }

    #[test]
    fn fcr_header_bit_layout_is_little_endian_spec() {
        let h = fcr_header(SAR_FIRST, 0x2A, 0x15);
        let word = u16::from_le_bytes(h);
        let sar_field = (word >> 14) & 0x03;
        let reqseq_field = (word >> 8) & 0x3F;
        let txseq_field = (word >> 1) & 0x3F;
        let iframe_bit = word & 0x01;
        assert_eq!(sar_field, u16::from(SAR_FIRST)); // audit-allow: test
        assert_eq!(reqseq_field, 0x2A); // audit-allow: test
        assert_eq!(txseq_field, 0x15); // audit-allow: test
        assert_eq!(iframe_bit, 0); // audit-allow: test
        // Low byte carries TxSeq<<1, high byte carries SAR<<6 | ReqSeq.
        assert_eq!(h[0], 0x15 << 1); // audit-allow: test
        assert_eq!(h[1], (SAR_FIRST << 6) | 0x2A); // audit-allow: test
    }

    #[test]
    fn segmented_first_fragment_is_sar_first() {
        let sdu = vec![0xAAu8; 200];
        let frags = segment_sdu(&sdu, 64).expect("segment"); // audit-allow: test
        assert!(frags.len() > 1); // audit-allow: test
        let (sar, _req, txseq) = parse_fcr_header([frags[0][0], frags[0][1]]); // audit-allow: test
        assert_eq!(sar, SAR_FIRST); // audit-allow: test
        assert_eq!(txseq, 0); // audit-allow: test
        let last = frags.len() - 1;
        let (sar, _, _) = parse_fcr_header([frags[last][0], frags[last][1]]);
        assert_eq!(sar, SAR_COMPLETE); // audit-allow: test
        for (n, f) in frags.iter().enumerate() {
            let (_, _, tx) = parse_fcr_header([f[0], f[1]]); // audit-allow: test
            assert_eq!(tx as usize, n); // audit-allow: test
        }
    }

    #[test]
    fn segment_carries_the_acknowledged_reqseq() {
        let frags = segment_sdu_ack(b"hello", 1024, 0x2A).expect("segment"); // audit-allow: test
        let (_, reqseq, _) = parse_fcr_header([frags[0][0], frags[0][1]]); // audit-allow: test
        assert_eq!(reqseq, 0x2A); // audit-allow: test
    }

    #[test]
    fn unsegmented_fragment_resets_incomplete_sdu_before_bound_check() {
        let mut r = Reassembler::with_max_len(8);
        let first = [
            fcr_header(SAR_FIRST, 0, 0).as_slice(),
            &8u16.to_le_bytes(),
            &[0xAA; 6],
        ]
        .concat();
        assert!(r.push(&first).expect("first").is_none()); // audit-allow: test
        let unseg = [
            fcr_header(SAR_UNSEGMENTED, 0, 0).as_slice(),
            b"12345678".as_slice(),
        ]
        .concat();
        let out = r.push(&unseg).expect("unseg succeeds after partial"); // audit-allow: test
        assert_eq!(out, Some(b"12345678".to_vec())); // audit-allow: test
    }

    #[test]
    fn a_continuation_without_a_first_is_an_error() {
        let mut reasm = Reassembler::new();
        let frag = [fcr_header(SAR_CONTINUATION, 0, 1).as_slice(), &[0xAA]].concat();
        assert!(reasm.push(&frag).is_err()); // audit-allow: test
    }

    #[test]
    fn txseq_is_six_bits_so_65_fragments_are_refused() {
        // MTU 64 -> first payload 60, remaining 63 payloads * 62 = 3966 bytes total.
        let exact = vec![0xAAu8; 60 + 63 * 62];
        let frags = segment_sdu(&exact, 64).expect("64 fragments fit"); // audit-allow: test
        assert_eq!(frags.len(), 64); // audit-allow: test
        assert_eq!(parse_fcr_header([frags[63][0], frags[63][1]]).2, 63); // audit-allow: test
        let one_too_many = vec![0xAAu8; 60 + 63 * 62 + 1];
        assert!(segment_sdu(&one_too_many, 64).is_err()); // audit-allow: test
    }

    #[test]
    fn a_final_fragment_with_no_sdu_in_flight_is_an_error() {
        let mut reasm = Reassembler::new();
        let frag = [fcr_header(SAR_COMPLETE, 0, 0).as_slice(), &[0xAA]].concat();
        assert!(reasm.push(&frag).is_err()); // audit-allow: test
        assert!(!reasm.in_progress()); // audit-allow: test
        assert_eq!(reasm.pending_len(), 0); // audit-allow: test
    }

    #[test]
    fn out_of_order_txseq_is_an_error() {
        let sdu = vec![0xAAu8; 200];
        let frags = segment_sdu(&sdu, 64).expect("segmented"); // audit-allow: test
        let mut reasm = Reassembler::new();
        assert!(reasm.push(&frags[0]).expect("first").is_none()); // audit-allow: test
        assert!(reasm.push(&frags[0]).is_err()); // audit-allow: test
    }

    #[test]
    fn the_reassembly_buffer_is_bounded() {
        let mut reasm = Reassembler::with_max_len(8);
        let first = [
            fcr_header(SAR_FIRST, 0, 0).as_slice(),
            &8u16.to_le_bytes(),
            &[0xAA; 6],
        ]
        .concat();
        assert!(reasm.push(&first).expect("first").is_none()); // audit-allow: test
        let cont = [fcr_header(SAR_CONTINUATION, 0, 1).as_slice(), &[0xBB; 4]].concat();
        assert!(reasm.push(&cont).is_err()); // audit-allow: test
    }

    #[test]
    fn an_in_order_stream_reassembles() {
        let sdu: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
        let frags = segment_sdu(&sdu, 64).expect("segmented"); // audit-allow: test
        let mut reasm = Reassembler::new();
        let mut out = None;
        for f in &frags {
            let pushed = reasm.push(f).expect("push"); // audit-allow: test
            if let Some(done) = pushed {
                out = Some(done);
            }
        }
        assert_eq!(out, Some(sdu)); // audit-allow: test
    }
}
