//! AVDTP 1.3 (Audio/Video Distribution Transport Protocol) signaling codec
//! + transport helpers over L2CAP PSM 0x0019.
//!
//! Signalling message layout (AVDTP 1.3 §8.1; BlueZ
//! `profiles/audio/avdtp.c`; Wireshark `packet-btavdtp.c`):
//!
//! | octet | bits | field                                             |
//! |-------|------|---------------------------------------------------|
//! | 0     | 7-4  | Transaction Label                                 |
//! | 0     | 3-2  | Packet Type (0 = single, 1 = start, 2 = continue) |
//! | 0     | 1-0  | Message Type (0 = command, 1 = general reject, 2 = accept, 3 = reject) |
//! | 1     | 7-6  | RFA (zero)                                        |
//! | 1     | 5-0  | Signal Identifier                                 |
//!
//! The byte layout is: `(label << 4) | (packet_type << 2) | message_type`
//! then `(signal_id & 0x3F)`. AVDTP does NOT use big-endian for the header;
//! the 16-bit value `(label | packet_type | msg_type)` is laid out
//! left-to-right MSB-first.

#[cfg(target_os = "linux")]
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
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
use super::lmp::PSM_AVDTP;

pub mod signal {
    pub const DISCOVER: u8 = 0x01;
    pub const GET_CAPABILITIES: u8 = 0x02;
    pub const SET_CONFIGURATION: u8 = 0x03;
    pub const GET_CONFIGURATION: u8 = 0x04;
    pub const RECONFIGURE: u8 = 0x05;
    pub const OPEN: u8 = 0x06;
    pub const START: u8 = 0x07;
    pub const CLOSE: u8 = 0x08;
    pub const SUSPEND: u8 = 0x09;
    pub const ABORT: u8 = 0x0A;
    pub const SECURITY_CONTROL: u8 = 0x0B;
    pub const GET_ALL_CAPABILITIES: u8 = 0x0C;
    pub const DELAY_REPORT: u8 = 0x0D;
}

pub mod pkt {
    /// AVDTP signalling **message type** — the low two bits of the first
    /// header octet (AVDTP 1.3 §8.1, BlueZ `AVDTP_MSG_TYPE_*`,
    /// Wireshark `MESSAGE_TYPE_*`).
    ///
    /// The previous constants used `ACCEPT = 1` / `REJECT = 2`, which are the
    /// *general reject* and *accept* codes of the **packet type** field, not
    /// of the message type: every response this module read back was
    /// classified as a command, so no AVDTP exchange could ever succeed.
    pub const COMMAND: u8 = 0x00;
    /// General Reject.
    pub const GENERAL_REJECT: u8 = 0x01;
    /// Accept — the peer's positive response.
    pub const ACCEPT: u8 = 0x02;
    /// Reject — the peer's negative response.
    pub const REJECT: u8 = 0x03;
}

/// AVDTP signalling **packet type** — bits 3-2 of the first header octet
/// (BlueZ `AVDTP_PKT_TYPE_*`). It describes the fragmentation state; every
/// frame this module sends is a single packet.
pub mod fragment {
    pub const SINGLE: u8 = 0x00;
    pub const START: u8 = 0x01;
    pub const CONTINUE: u8 = 0x02;
    pub const END: u8 = 0x03;
}

pub mod capability {
    /// AVDTP service categories (AVDTP 1.3 §8.7 "Service Category
    /// definitions", BlueZ `profiles/audio/avdtp.h`, Wireshark
    /// `SERVICE_CATEGORY_*`).
    ///
    /// The previous table used 0x02 for the Media Codec and 0x03/0x04/0x05
    /// for Content Protection / Header Compression / Multiplexing — in the
    /// real assignment those slots are Reporting / Recovery / Reporting /
    /// Header Compression. A SetConfiguration built with the old table
    /// offered a "Reporting" capability where the peer expected a Media
    /// Codec, so the configuration was refused.
    pub const MEDIA_TRANSPORT: u8 = 0x01;
    pub const REPORTING: u8 = 0x02;
    pub const RECOVERY: u8 = 0x03;
    pub const CONTENT_PROTECTION: u8 = 0x04;
    pub const HEADER_COMPRESSION: u8 = 0x05;
    pub const MULTIPLEXING: u8 = 0x06;
    pub const MEDIA_CODEC: u8 = 0x07;
    pub const DELAY_REPORTING: u8 = 0x08;
}

pub mod media_type {
    pub const AUDIO: u8 = 0x00;
    pub const VIDEO: u8 = 0x01;
}

pub mod codec {
    pub const SBC: u8 = 0x00;
    pub const MPEG_1_2_AUDIO: u8 = 0x01;
    pub const MPEG_2_4_AAC: u8 = 0x02;
    pub const ATRAC_FAMILY: u8 = 0x04;
    pub const VENDOR: u8 = 0xFF;
}

pub const AVDTP_ERROR_BAD_STATE: u8 = 0x31;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbcCodecInfo {
    pub sampling_freq_bitmap: u8,
    pub channel_mode_bitmap: u8,
    pub block_length_bitmap: u8,
    pub subbands_bitmap: u8,
    pub allocation_bitmap: u8,
    pub min_bitpool: u8,
    pub max_bitpool: u8,
}

impl SbcCodecInfo {
    /// A2DP v1.3.2 §4.3.2 Table 4.1 bitmasks (MSB-first within each field).
    pub const SAMPLING_16K: u8 = 0x08;
    pub const SAMPLING_32K: u8 = 0x04;
    pub const SAMPLING_44_1K: u8 = 0x02;
    pub const SAMPLING_48K: u8 = 0x01;
    pub const CHANNEL_MONO: u8 = 0x08;
    pub const CHANNEL_DUAL: u8 = 0x04;
    pub const CHANNEL_STEREO: u8 = 0x02;
    pub const CHANNEL_JOINT_STEREO: u8 = 0x01;
    pub const BLOCK_4: u8 = 0x08;
    pub const BLOCK_8: u8 = 0x04;
    pub const BLOCK_12: u8 = 0x02;
    pub const BLOCK_16: u8 = 0x01;
    pub const SUBBANDS_4: u8 = 0x02;
    pub const SUBBANDS_8: u8 = 0x01;
    pub const ALLOC_SNR: u8 = 0x02;
    pub const ALLOC_LOUDNESS: u8 = 0x01;

    pub fn default_sink() -> Self {
        Self {
            sampling_freq_bitmap: 0x0F,
            channel_mode_bitmap: 0x0F,
            block_length_bitmap: 0x0F,
            subbands_bitmap: 0x03,
            allocation_bitmap: 0x03,
            min_bitpool: 2,
            max_bitpool: 53,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        // A2DP v1.3.2 §4.3.2 Table 4.1: SBC Codec Specific Information is exactly
        // 4 octets; the seven logical fields pack into bit-fields:
        //   octet 0: sampling frequency (b7..4) | channel mode (b3..0)
        //   octet 1: block length (b7..4) | subbands (b3..2) | allocation (b1..0)
        //   octet 2: minimum bitpool    octet 3: maximum bitpool
        vec![
            ((self.sampling_freq_bitmap & 0x0F) << 4) | (self.channel_mode_bitmap & 0x0F),
            ((self.block_length_bitmap & 0x0F) << 4)
                | ((self.subbands_bitmap & 0x03) << 2)
                | (self.allocation_bitmap & 0x03),
            self.min_bitpool,
            self.max_bitpool,
        ]
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(anyhow!("SBC codec info too short: {} bytes", bytes.len()));
        }
        // Inverse of `encode`: unpack the 4 A2DP SBC octets into bit-fields.
        Ok(Self {
            sampling_freq_bitmap: (bytes[0] >> 4) & 0x0F,
            channel_mode_bitmap: bytes[0] & 0x0F,
            block_length_bitmap: (bytes[1] >> 4) & 0x0F,
            subbands_bitmap: (bytes[1] >> 2) & 0x03,
            allocation_bitmap: bytes[1] & 0x03,
            min_bitpool: bytes[2],
            max_bitpool: bytes[3],
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvdtpCapability {
    MediaTransport,
    MediaCodecSbc(SbcCodecInfo),
    MediaCodecMpeg12Audio {
        layer: u8,
        sampling_bitmap: u8,
        channels_bitmap: u8,
        bitrate: u16,
        mode: u8,
    },
    MediaCodecUnknown {
        codec_type: u8,
        media_type: u8,
        bytes: Vec<u8>,
    },
    ContentProtection {
        cp_type: u16,
        bytes: Vec<u8>,
    },
    HeaderCompression {
        recovery: bool,
    },
    MultiplexingFragment,
    ReedSolomon,
}

/// Maximum codec-specific / CP-specific byte slice length that fits after
/// the 2-octet prefix inside a 255-byte AVDTP capability TLV body.
const MAX_CAPABILITY_EXTRA_BYTES: usize = 253;

impl AvdtpCapability {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            AvdtpCapability::MediaTransport => vec![capability::MEDIA_TRANSPORT, 0x00],
            AvdtpCapability::MediaCodecSbc(info) => {
                let mut v = vec![
                    capability::MEDIA_CODEC,
                    6,
                    media_type::AUDIO << 4,
                    codec::SBC,
                ];
                v.extend_from_slice(&info.encode());
                v
            }
            AvdtpCapability::MediaCodecMpeg12Audio {
                layer,
                sampling_bitmap,
                channels_bitmap,
                bitrate,
                mode,
            } => {
                // A2DP v1.3.2 §4.4.2 Table 4.9: MPEG-1,2 Audio Codec Specific
                // Information is 4 octets (capability body length = 6).
                //   octet 0: Layer(3) | CRC(1) | Channel Mode(4)
                //   octet 1: RFA(1) | MPF(1) | Sampling Frequency(6)
                //   octet 2: VBR(1) | Bit Rate Index high(7)
                //   octet 3: Bit Rate Index low(8)
                let o0 = ((*layer & 0x07) << 5) | ((*mode & 0x01) << 4) | (*channels_bitmap & 0x0F);
                let o1 = ((*mode & 0x02) << 5) | (*sampling_bitmap & 0x3F);
                let o2 = ((*mode & 0x04) << 5) | (((*bitrate >> 8) as u8) & 0x7F);
                let o3 = (*bitrate & 0xFF) as u8;
                vec![
                    capability::MEDIA_CODEC,
                    6,
                    media_type::AUDIO << 4,
                    codec::MPEG_1_2_AUDIO,
                    o0,
                    o1,
                    o2,
                    o3,
                ]
            }
            AvdtpCapability::MediaCodecUnknown {
                codec_type,
                media_type,
                bytes,
            } => {
                let capped = if bytes.len() > MAX_CAPABILITY_EXTRA_BYTES {
                    tracing::warn!(
                        "AVDTP unknown codec bytes ({}) exceed {MAX_CAPABILITY_EXTRA_BYTES}; truncating to preserve TLV framing",
                        bytes.len()
                    );
                    bytes.get(..MAX_CAPABILITY_EXTRA_BYTES).unwrap_or(bytes)
                } else {
                    bytes.as_slice()
                };
                let mut v = vec![
                    capability::MEDIA_CODEC,
                    u8::try_from(capped.len() + 2).unwrap_or(u8::MAX),
                    (media_type & 0x0F) << 4,
                    *codec_type,
                ];
                v.extend_from_slice(capped);
                v
            }
            AvdtpCapability::ContentProtection { cp_type, bytes } => {
                // AVDTP 1.3 §8.21.5: CP_TYPE is little-endian (LSB first).
                let capped = if bytes.len() > MAX_CAPABILITY_EXTRA_BYTES {
                    tracing::warn!(
                        "AVDTP content protection bytes ({}) exceed {MAX_CAPABILITY_EXTRA_BYTES}; truncating to preserve TLV framing",
                        bytes.len()
                    );
                    bytes.get(..MAX_CAPABILITY_EXTRA_BYTES).unwrap_or(bytes)
                } else {
                    bytes.as_slice()
                };
                let [cp_lo, cp_hi] = cp_type.to_le_bytes();
                let mut v = vec![
                    capability::CONTENT_PROTECTION,
                    u8::try_from(capped.len() + 2).unwrap_or(u8::MAX),
                    cp_lo,
                    cp_hi,
                ];
                v.extend_from_slice(capped);
                v
            }
            AvdtpCapability::HeaderCompression { recovery } => {
                vec![capability::HEADER_COMPRESSION, 1, *recovery as u8]
            }
            AvdtpCapability::MultiplexingFragment => vec![capability::MULTIPLEXING, 0],
            AvdtpCapability::ReedSolomon => vec![capability::RECOVERY, 0],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvdtpEndpoint {
    pub seid: u8,
    pub in_use: bool,
    pub media_type: u8,
    /// 0 = Source, 1 = Sink (the SEP's role). The SEP info octet carries no
    /// codec type — the previous code read the low nibble of the second
    /// octet as a codec, but those bits are reserved.
    pub tsep: u8,
}

/// AVDTP signalling header octet 0:
/// `Transaction Label (bits 7-4) | Packet Type (bits 3-2) | Message Type
/// (bits 1-0)`.
///
/// The previous builder put two bits of the **signal identifier** in the
/// message-type slot and shifted the identifier across both octets, so a
/// peer read every frame as the wrong message type and the wrong signal.
fn hdr_byte(label: u8, msg: u8) -> u8 {
    ((label & 0x0F) << 4) | (msg & 0x03)
}

/// AVDTP signalling header octet 1: `RFA (bits 7-6) | Signal Identifier
/// (bits 5-0)`.
fn hdr_byte2(sig: u8) -> u8 {
    sig & 0x3F
}

/// Build a signalling command frame (single-packet form).
pub fn build_command(label: u8, sig: u8, params: &[u8]) -> Vec<u8> {
    build_message(label, pkt::COMMAND, sig, params)
}

/// Build a signalling frame with an explicit message type.
pub fn build_message(label: u8, msg: u8, sig: u8, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + params.len());
    out.push(hdr_byte(label, msg));
    out.push(hdr_byte2(sig));
    out.extend_from_slice(params);
    out
}

/// AVDTP SEID octet: `RFA (bits 7-6) | SEID (bits 5-0)`.
///
/// The reserved bits must be zero. The previous code set one of them, and
/// strict peers reject a SEID octet with a non-zero RFA.
fn seid_byte(seid: u8) -> u8 {
    (seid & 0x3F) << 2
}

#[derive(Debug, Clone)]
pub struct AvdtpSignal {
    /// Transaction label.
    pub label: u8,
    /// Packet type (fragmentation state).
    pub pkt: u8,
    /// Message type — command / general reject / accept / reject.
    pub msg: u8,
    /// Signal Identifier (present on SINGLE and START packets; 0 on CONTINUE/END).
    pub signal_id: u8,
    /// Number of Signal Packets (present only on START packets per AVDTP 1.3 §8.4.2).
    pub nosp: Option<u8>,
    pub payload: Vec<u8>,
}

/// Parse an AVDTP signalling packet per AVDTP 1.3 §8.4.2:
/// - `SINGLE`:   `hdr(1) | signal_id(1) | payload(...)`
/// - `START`:    `hdr(1) | nosp(1) | signal_id(1) | payload(...)`
/// - `CONTINUE`: `hdr(1) | payload(...)`
/// - `END`:      `hdr(1) | payload(...)`
pub fn parse_signal(data: &[u8]) -> Result<AvdtpSignal> {
    let b0 = *data.first().ok_or_else(|| anyhow!("AVDTP signal empty"))?;
    let label = (b0 >> 4) & 0x0F;
    let pkt = (b0 >> 2) & 0x03;
    let msg = b0 & 0x03;
    match pkt {
        fragment::SINGLE => {
            let b1 = *data
                .get(1)
                .ok_or_else(|| anyhow!("AVDTP SINGLE signal too short: {} bytes", data.len()))?;
            Ok(AvdtpSignal {
                label,
                pkt,
                msg,
                signal_id: b1 & 0x3F,
                nosp: None,
                payload: data.get(2..).unwrap_or(&[]).to_vec(),
            })
        }
        fragment::START => {
            if data.len() < 3 {
                return Err(anyhow!(
                    "AVDTP START signal too short: {} bytes (need >= 3)",
                    data.len()
                ));
            }
            let nosp = data[1];
            let sig = data[2] & 0x3F;
            Ok(AvdtpSignal {
                label,
                pkt,
                msg,
                signal_id: sig,
                nosp: Some(nosp),
                payload: data.get(3..).unwrap_or(&[]).to_vec(),
            })
        }
        fragment::CONTINUE | fragment::END => Ok(AvdtpSignal {
            label,
            pkt,
            msg,
            signal_id: 0,
            nosp: None,
            payload: data.get(1..).unwrap_or(&[]).to_vec(),
        }),
        other => Err(anyhow!("AVDTP signal has invalid packet type {other}")),
    }
}

pub fn parse_capabilities(payload: &[u8]) -> Result<Vec<AvdtpCapability>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < payload.len() {
        let cap = match payload.get(i) {
            Some(c) => *c,
            None => return Err(anyhow!("AVDTP cap truncated")),
        };
        let len = match payload.get(i + 1) {
            Some(l) => *l as usize,
            None => return Err(anyhow!("AVDTP cap truncated")),
        };
        let body_start = i
            .checked_add(2)
            .ok_or_else(|| anyhow!("AVDTP cap offset overflow"))?;
        let body_end = body_start
            .checked_add(len)
            .ok_or_else(|| anyhow!("AVDTP cap length overflow"))?;
        let body = payload
            .get(body_start..body_end)
            .ok_or_else(|| anyhow!("AVDTP cap body truncated"))?;
        match cap {
            capability::MEDIA_TRANSPORT => out.push(AvdtpCapability::MediaTransport),
            capability::MEDIA_CODEC => {
                if body.len() < 2 {
                    return Err(anyhow!("AVDTP media codec body too short"));
                }
                // Media type is the high nibble of the first body octet; the
                // codec type is the second octet.
                let mt = body[0] >> 4;
                let ct = body[1];
                let specific = &body[2..];
                match (mt, ct) {
                    (media_type::AUDIO, codec::SBC) => {
                        out.push(AvdtpCapability::MediaCodecSbc(SbcCodecInfo::decode(
                            specific,
                        )?));
                    }
                    (media_type::AUDIO, codec::MPEG_1_2_AUDIO) => {
                        // A2DP v1.3.2 §4.4.2 Table 4.9: 4 codec-specific octets
                        // (body length 6). Fall back to MediaCodecUnknown if the
                        // peer uses a different length.
                        if specific.len() == 4 {
                            let layer = (specific[0] >> 5) & 0x07;
                            let crc_bit = (specific[0] >> 4) & 0x01;
                            let channels_bitmap = specific[0] & 0x0F;
                            let mpf_bit = (specific[1] >> 6) & 0x01;
                            let sampling_bitmap = specific[1] & 0x3F;
                            let vbr_bit = (specific[2] >> 7) & 0x01;
                            let bitrate =
                                (u16::from(specific[2] & 0x7F) << 8) | u16::from(specific[3]);
                            let mode = crc_bit | (mpf_bit << 1) | (vbr_bit << 2);
                            out.push(AvdtpCapability::MediaCodecMpeg12Audio {
                                layer,
                                sampling_bitmap,
                                channels_bitmap,
                                bitrate,
                                mode,
                            });
                        } else {
                            out.push(AvdtpCapability::MediaCodecUnknown {
                                codec_type: ct,
                                media_type: mt,
                                bytes: specific.to_vec(),
                            });
                        }
                    }
                    _ => out.push(AvdtpCapability::MediaCodecUnknown {
                        codec_type: ct,
                        media_type: mt,
                        bytes: specific.to_vec(),
                    }),
                }
            }
            capability::CONTENT_PROTECTION => {
                if body.len() < 2 {
                    return Err(anyhow!("AVDTP content protection body too short"));
                }
                let cp_type = u16::from_le_bytes([body[0], body[1]]);
                out.push(AvdtpCapability::ContentProtection {
                    cp_type,
                    bytes: body[2..].to_vec(),
                });
            }
            capability::HEADER_COMPRESSION => {
                let recovery = body.first().is_some_and(|b| *b != 0);
                out.push(AvdtpCapability::HeaderCompression { recovery });
            }
            capability::MULTIPLEXING => out.push(AvdtpCapability::MultiplexingFragment),
            capability::RECOVERY => out.push(AvdtpCapability::ReedSolomon),
            other => {
                tracing::debug!("AVDTP: unknown capability 0x{other:02X}");
            }
        }
        i = body_end;
    }
    Ok(out)
}

/// Bound on one reassembled signalling message.
const MAX_ASSEMBLED_SIGNAL: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const AVDTP_SIGNAL_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const AVDTP_RECV_BUF: usize = 4096;

/// Transaction labels cycle 1..=15 (AVDTP 1.3 §8.1).
static NEXT_TRANSACTION_LABEL: AtomicU32 = AtomicU32::new(1);

fn next_transaction_label() -> u8 {
    let n = NEXT_TRANSACTION_LABEL.fetch_add(1, Ordering::SeqCst);
    ((n.wrapping_sub(1) % 15) + 1) as u8
}

/// Reassembles a fragmented AVDTP signalling response per AVDTP 1.3 §8.4.2.
///
/// `SINGLE` and `START` carry `signal_id`; `CONTINUE` and `END` carry no
/// `signal_id` on the wire and are validated against the active transaction
/// label, message type, and `NOSP` count declared in `START`.
struct FragmentAssembler {
    expected_label: u8,
    expected_signal: u8,
    message_type: Option<u8>,
    expected_packets: Option<u8>,
    received_packets: u8,
    payload: Vec<u8>,
    in_progress: bool,
}

impl FragmentAssembler {
    fn new(label: u8, signal: u8) -> Self {
        Self {
            expected_label: label,
            expected_signal: signal,
            message_type: None,
            expected_packets: None,
            received_packets: 0,
            payload: Vec::new(),
            in_progress: false,
        }
    }

    fn push(&mut self, sig: &AvdtpSignal) -> Result<Option<AvdtpSignal>> {
        if sig.label != self.expected_label {
            return Err(anyhow!(
                "AVDTP response label {} does not match request label {}",
                sig.label,
                self.expected_label
            ));
        }
        match sig.pkt {
            fragment::SINGLE => {
                if sig.signal_id != self.expected_signal {
                    return Err(anyhow!(
                        "AVDTP response signal 0x{:02X} does not match request signal 0x{:02X}",
                        sig.signal_id,
                        self.expected_signal
                    ));
                }
                if self.in_progress {
                    return Err(anyhow!(
                        "AVDTP single-packet response arrived mid-fragment (label {})",
                        sig.label
                    ));
                }
                Ok(Some(sig.clone()))
            }
            fragment::START => {
                if sig.signal_id != self.expected_signal {
                    return Err(anyhow!(
                        "AVDTP START signal 0x{:02X} does not match request signal 0x{:02X}",
                        sig.signal_id,
                        self.expected_signal
                    ));
                }
                if self.in_progress {
                    return Err(anyhow!(
                        "AVDTP START fragment while a fragmented response (label {}) is already in progress",
                        sig.label
                    ));
                }
                if let Some(nosp) = sig.nosp
                    && nosp < 2
                {
                    return Err(anyhow!(
                        "AVDTP START packet declares invalid NOSP {nosp} (must be >= 2)"
                    ));
                }
                self.in_progress = true;
                self.message_type = Some(sig.msg);
                self.expected_packets = sig.nosp;
                self.received_packets = 1;
                self.append(&sig.payload)?;
                Ok(None)
            }
            fragment::CONTINUE => {
                self.require_in_progress(sig.pkt)?;
                self.require_same_message_type(sig)?;
                self.received_packets = self.received_packets.saturating_add(1);
                if let Some(nosp) = self.expected_packets
                    && self.received_packets >= nosp
                {
                    return Err(anyhow!(
                        "AVDTP CONTINUE packet exceeded declared NOSP {nosp}"
                    ));
                }
                self.append(&sig.payload)?;
                Ok(None)
            }
            fragment::END => {
                self.require_in_progress(sig.pkt)?;
                self.require_same_message_type(sig)?;
                self.received_packets = self.received_packets.saturating_add(1);
                if let Some(nosp) = self.expected_packets
                    && self.received_packets != nosp
                {
                    return Err(anyhow!(
                        "AVDTP END packet count {} does not match START NOSP {nosp}",
                        self.received_packets
                    ));
                }
                self.append(&sig.payload)?;
                self.in_progress = false;
                self.message_type = None;
                self.expected_packets = None;
                self.received_packets = 0;
                Ok(Some(AvdtpSignal {
                    label: sig.label,
                    pkt: fragment::SINGLE,
                    msg: sig.msg,
                    signal_id: self.expected_signal,
                    nosp: None,
                    payload: std::mem::take(&mut self.payload),
                }))
            }
            other => Err(anyhow!("AVDTP response has unknown packet type {other}")),
        }
    }

    fn require_in_progress(&self, pkt: u8) -> Result<()> {
        if self.in_progress {
            Ok(())
        } else {
            Err(anyhow!(
                "AVDTP fragment packet type {pkt} received without a preceding START"
            ))
        }
    }

    fn require_same_message_type(&self, sig: &AvdtpSignal) -> Result<()> {
        match self.message_type {
            Some(m) if m == sig.msg => Ok(()),
            Some(m) => Err(anyhow!(
                "AVDTP fragment message type {} changed mid-assembly (started as {m})",
                sig.msg
            )),
            None => Err(anyhow!("AVDTP fragment received before START")),
        }
    }

    fn append(&mut self, chunk: &[u8]) -> Result<()> {
        let new_len = self
            .payload
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| anyhow!("AVDTP assembled signal size overflow"))?;
        if new_len > MAX_ASSEMBLED_SIGNAL {
            return Err(anyhow!(
                "AVDTP fragmented response exceeds the {MAX_ASSEMBLED_SIGNAL}-byte assembly cap"
            ));
        }
        self.payload.extend_from_slice(chunk);
        Ok(())
    }
}

/// One atomic signalling transaction (8.33): the channel lock is held
/// across send *and* the whole receive/reassembly loop inside a single
/// blocking task, so concurrent calls cannot interleave a request with
/// another call's response. The response is validated (label, signal,
/// fragment state) before it is returned.
#[cfg(target_os = "linux")]
async fn transact(
    channel: Arc<Mutex<L2capChannel>>,
    signal_id: u8,
    params: &[u8],
    op: &'static str,
) -> Result<AvdtpSignal> {
    let label = next_transaction_label();
    let frame = build_command(label, signal_id, params);
    task::spawn_blocking(move || -> Result<AvdtpSignal> {
        let guard = channel.blocking_lock();
        let mut ch = guard;
        let mut off = 0usize;
        while off < frame.len() {
            let chunk = match frame.get(off..) {
                Some(c) => c,
                None => return Err(anyhow!("AVDTP {op}: send offset {off} beyond frame")),
            };
            let n = ch.send(chunk)?;
            if n == 0 {
                return Err(anyhow!("AVDTP {op}: L2CAP send returned 0 bytes"));
            }
            off = match off.checked_add(n) {
                Some(v) => v,
                None => return Err(anyhow!("AVDTP {op}: send offset overflow")),
            };
        }
        let mut assembler = FragmentAssembler::new(label, signal_id);
        let mut buf = vec![0u8; AVDTP_RECV_BUF];
        loop {
            let n = ch.recv(&mut buf, AVDTP_SIGNAL_TIMEOUT)?;
            if n == 0 {
                return Err(anyhow!(
                    "AVDTP {op}: timed out waiting for response to signal 0x{signal_id:02X} (label {label})"
                ));
            }
            let raw = match buf.get(..n) {
                Some(r) => r,
                None => return Err(anyhow!("AVDTP {op}: received {n} bytes beyond buffer")),
            };
            let sig = parse_signal(raw)?;
            match assembler.push(&sig)? {
                Some(done) => return Ok(done),
                None => continue,
            }
        }
    })
    .await
    .map_err(|e| anyhow!("AVDTP {op} transaction task: {e}"))?
}

/// Require an Accept response, surfacing the peer's error code on Reject.
fn ensure_accept(sig: &AvdtpSignal, op: &str) -> Result<()> {
    if sig.msg == pkt::ACCEPT {
        return Ok(());
    }
    match sig.payload.first() {
        Some(code) => Err(anyhow!(
            "AVDTP {op}: rejected by peer (msg={}, error=0x{code:02X})",
            sig.msg
        )),
        None => Err(anyhow!("AVDTP {op}: not Accept (msg={})", sig.msg)),
    }
}

#[cfg(target_os = "linux")]
pub async fn discover(channel: Arc<Mutex<L2capChannel>>) -> Result<Vec<AvdtpEndpoint>> {
    let sig = transact(channel, signal::DISCOVER, &[], "Discover").await?;
    ensure_accept(&sig, "Discover")?;
    let endpoints = parse_endpoints(&sig.payload);
    Ok(endpoints)
}

/// Parse the SEP list of a "Get All SEPs" response.
///
/// AVDTP 1.3 §8.6.3, two octets per SEP:
///   octet 0: RFA(1) | InUse(1) | ACP SEID(6)
///   octet 1: RFA(3) | TSEP(1) | MediaType(4)
///
/// The previous parser read InUse from bit 0 (it is bit 1) and took the
/// media type from bits 7-6 (it is the high nibble), so every endpoint came
/// back as "not in use" and "audio".
pub fn parse_endpoints(payload: &[u8]) -> Vec<AvdtpEndpoint> {
    let mut endpoints = Vec::new();
    let mut i = 0usize;
    while i + 1 < payload.len() {
        let seid = (payload[i] >> 2) & 0x3F;
        let in_use = (payload[i] & 0x02) != 0;
        let media_type = (payload[i + 1] >> 4) & 0x0F;
        let tsep = (payload[i + 1] >> 3) & 0x01;
        endpoints.push(AvdtpEndpoint {
            seid,
            in_use,
            media_type,
            tsep,
        });
        i += 2;
    }
    endpoints
}

#[cfg(target_os = "linux")]
pub async fn get_capabilities(
    channel: Arc<Mutex<L2capChannel>>,
    seid: u8,
) -> Result<Vec<AvdtpCapability>> {
    // GetCapabilities carries a single SEID octet (AVDTP 1.3 §8.7). The
    // previous builder appended a second, redundant octet, so the peer read
    // the SEID from the wrong byte and answered BAD_ACP_SEID.
    let params = vec![seid_byte(seid)];
    let sig = transact(
        channel,
        signal::GET_CAPABILITIES,
        &params,
        "GetCapabilities",
    )
    .await?;
    ensure_accept(&sig, "GetCapabilities")?;
    parse_capabilities(&sig.payload)
}

#[cfg(target_os = "linux")]
pub async fn set_configuration(
    channel: Arc<Mutex<L2capChannel>>,
    acp_seid: u8,
    int_seid: u8,
    caps: &[AvdtpCapability],
) -> Result<()> {
    // SetConfiguration: ACP SEID octet, INT SEID octet, then the service
    // capabilities (AVDTP 1.3 §8.7). Both reserved bit pairs must be zero.
    let mut params = Vec::new();
    params.push(seid_byte(acp_seid));
    params.push(seid_byte(int_seid));
    for c in caps {
        params.extend_from_slice(&c.encode());
    }
    let sig = transact(
        channel,
        signal::SET_CONFIGURATION,
        &params,
        "SetConfiguration",
    )
    .await?;
    ensure_accept(&sig, "SetConfiguration")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn open_stream(channel: Arc<Mutex<L2capChannel>>, acp_seid: u8) -> Result<()> {
    let params = vec![seid_byte(acp_seid)];
    let sig = transact(channel, signal::OPEN, &params, "Open").await?;
    ensure_accept(&sig, "Open")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn start_stream(channel: Arc<Mutex<L2capChannel>>, acp_seid: u8) -> Result<()> {
    let params = vec![seid_byte(acp_seid)];
    let sig = transact(channel, signal::START, &params, "Start").await?;
    ensure_accept(&sig, "Start")?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn get_media_l2cap(bdaddr: &str) -> Result<L2capChannel> {
    let owned = bdaddr.to_string();
    task::spawn_blocking(move || -> Result<L2capChannel> {
        L2capChannel::connect(&owned, PSM_AVDTP)
    })
    .await
    .map_err(|e| anyhow!("AVDTP media L2CAP task: {e}"))?
}

#[cfg(target_os = "linux")]
pub async fn connect_signaling(bdaddr: &str) -> Result<Arc<Mutex<L2capChannel>>> {
    let owned = bdaddr.to_string();
    let channel = task::spawn_blocking(move || -> Result<L2capChannel> {
        L2capChannel::connect(&owned, PSM_AVDTP)
    })
    .await
    .map_err(|e| anyhow!("AVDTP signaling L2CAP task: {e}"))??;
    Ok(Arc::new(Mutex::new(channel)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signalling header is two octets:
    ///   octet 0 = transaction label (7-4) | packet type (3-2) | message type (1-0)
    ///   octet 1 = RFA (7-6) | signal identifier (5-0)
    ///
    /// The reference byte sequence is the one Wireshark's own AVDTP capture
    /// generator emits: `bytes([(trans & 0xf) << 4 | ptype << 2 | msg]) +
    /// bytes([sigid])`.
    #[test]
    fn header_byte_layout() {
        // label=1, message type=COMMAND(0), signal=DISCOVER(0x01).
        let b = build_command(1, signal::DISCOVER, &[]);
        assert_eq!(b, vec![0x10, 0x01]); // audit-allow: test

        // An Accept response with label 4 and signal DISCOVER.
        let b = build_message(4, pkt::ACCEPT, signal::DISCOVER, &[]);
        assert_eq!(b, vec![0x42, 0x01]); // audit-allow: test

        // A Reject response with label 0xA and signal SET_CONFIGURATION (0x03).
        let b = build_message(0xA, pkt::REJECT, signal::SET_CONFIGURATION, &[]);
        assert_eq!(b, vec![0xA3, 0x03]); // audit-allow: test
    }

    /// The previous builder put two bits of the signal identifier where the
    /// message type belongs and lost the identifier's low bits entirely.
    #[test]
    fn parse_signal_reads_the_specified_fields() {
        // Accept, signal = SET_CONFIGURATION (0x03).
        let s = parse_signal(&[0x42, 0x03]).expect("parse"); // audit-allow: test
        assert_eq!(s.label, 4); // audit-allow: test
        assert_eq!(s.pkt, fragment::SINGLE); // audit-allow: test
        assert_eq!(s.msg, pkt::ACCEPT); // audit-allow: test
        assert_eq!(s.signal_id, signal::SET_CONFIGURATION); // audit-allow: test

        // A 6-bit signal identifier must survive the round trip.
        let s = parse_signal(&[0x00, 0x3F]).expect("parse"); // audit-allow: test
        assert_eq!(s.signal_id, 0x3F); // audit-allow: test
        assert_eq!(s.msg, pkt::COMMAND); // audit-allow: test
    }

    /// The SEID octet is `RFA(2) | SEID(6)`; the reserved bits must be zero.
    #[test]
    fn seid_octet_has_no_reserved_bits() {
        assert_eq!(seid_byte(0), 0x00); // audit-allow: test
        assert_eq!(seid_byte(1), 0x04); // audit-allow: test
        assert_eq!(seid_byte(7), 0x1C); // audit-allow: test
        assert_eq!(seid_byte(0x3F), 0xFC); // audit-allow: test
    }

    #[test]
    fn sbc_roundtrip() {
        let info = SbcCodecInfo::default_sink();
        let encoded = info.encode();
        let back = SbcCodecInfo::decode(&encoded).expect("decode"); // audit-allow: test
        assert_eq!(info, back); // audit-allow: test
    }

    /// AVDTP 1.3 §8.6.3 "Get All SEPs response": two octets per SEP.
    ///   octet 0 = RFA(1) | InUse(1) | ACP SEID(6)
    ///   octet 1 = RFA(3) | TSEP(1) | MediaType(4)
    #[test]
    fn discover_response_parses_two_endpoints() {
        // Accept, signal DISCOVER, two endpoints.
        let mut frame = vec![0x42, 0x01];
        // Endpoint 1: SEID=1, in_use=0, source, audio → 0x04 | 0x00.
        frame.push(0x04);
        frame.push(0x00);
        // Endpoint 2: SEID=2, in_use=1, sink, video → 0x0A | 0x18.
        frame.push(0x0A);
        frame.push(0x18);
        let s = parse_signal(&frame).expect("parse signal"); // audit-allow: test
        assert_eq!(s.msg, pkt::ACCEPT); // audit-allow: test
        assert_eq!(s.signal_id, signal::DISCOVER); // audit-allow: test

        let endpoints = parse_endpoints(&s.payload);
        assert_eq!(endpoints.len(), 2); // audit-allow: test
        assert_eq!(endpoints[0].seid, 1); // audit-allow: test
        assert!(!endpoints[0].in_use); // audit-allow: test
        assert_eq!(endpoints[0].media_type, media_type::AUDIO); // audit-allow: test
        assert_eq!(endpoints[0].tsep, 0); // audit-allow: test
        assert_eq!(endpoints[1].seid, 2); // audit-allow: test
        assert!(endpoints[1].in_use); // audit-allow: test
        assert_eq!(endpoints[1].media_type, media_type::VIDEO); // audit-allow: test
        assert_eq!(endpoints[1].tsep, 1); // audit-allow: test
    }

    /// The service categories come from AVDTP 1.3 §8.7 / BlueZ
    /// `profiles/audio/avdtp.h`: the Media Codec is 0x07, not 0x02.
    #[test]
    fn media_codec_sbc_roundtrip() {
        let info = SbcCodecInfo::default_sink();
        let cap = AvdtpCapability::MediaCodecSbc(info.clone());
        let enc = cap.encode();
        // category 0x07, length 6, media type (audio) in the high nibble of
        // the first body octet, codec type 0x00 (SBC), then the 4 SBC octets.
        assert_eq!(enc[0], 0x07); // audit-allow: test
        assert_eq!(enc[1], 6); // audit-allow: test
        assert_eq!(enc[2], 0x00); // audit-allow: test
        assert_eq!(enc[3], 0x00); // audit-allow: test
        let parsed = parse_capabilities(&enc).expect("parse"); // audit-allow: test
        assert_eq!(parsed.len(), 1); // audit-allow: test
        match &parsed[0] {
            AvdtpCapability::MediaCodecSbc(i) => assert_eq!(*i, info), // audit-allow: test
            other => panic!("unexpected: {other:?}"),                  // audit-allow: test
        }
    }

    /// The Media Transport capability is category 0x01 with a zero-length
    /// body (AVDTP 1.3 §8.7).
    #[test]
    fn media_transport_capability_layout() {
        let enc = AvdtpCapability::MediaTransport.encode();
        assert_eq!(enc, vec![0x01, 0x00]); // audit-allow: test
        let parsed = parse_capabilities(&enc).expect("parse"); // audit-allow: test
        assert_eq!(parsed.len(), 1); // audit-allow: test
        assert!(matches!(parsed[0], AvdtpCapability::MediaTransport)); // audit-allow: test
    }

    #[test]
    fn sbc_bitmasks_match_a2dp_table_4_1() {
        assert_eq!(SbcCodecInfo::SAMPLING_16K, 0x08); // audit-allow: test
        assert_eq!(SbcCodecInfo::SAMPLING_48K, 0x01); // audit-allow: test
        assert_eq!(SbcCodecInfo::CHANNEL_MONO, 0x08); // audit-allow: test
        assert_eq!(SbcCodecInfo::CHANNEL_JOINT_STEREO, 0x01); // audit-allow: test
        assert_eq!(SbcCodecInfo::SUBBANDS_4, 0x02); // audit-allow: test
        assert_eq!(SbcCodecInfo::ALLOC_LOUDNESS, 0x01); // audit-allow: test
    }

    #[test]
    fn media_codec_mpeg12_four_octet_roundtrip() {
        let cap = AvdtpCapability::MediaCodecMpeg12Audio {
            layer: 0x07,
            sampling_bitmap: 0x0F,
            channels_bitmap: 0x03,
            bitrate: 320,
            mode: 0x05,
        };
        let enc = cap.encode();
        assert_eq!(enc.len(), 8); // category(1) + len(1) + body(6) // audit-allow: test
        assert_eq!(enc[0], capability::MEDIA_CODEC); // audit-allow: test
        assert_eq!(enc[1], 6); // audit-allow: test
        assert_eq!(enc[2], media_type::AUDIO << 4); // audit-allow: test
        assert_eq!(enc[3], codec::MPEG_1_2_AUDIO); // audit-allow: test
        let parsed = parse_capabilities(&enc).expect("parse"); // audit-allow: test
        assert_eq!(parsed.len(), 1); // audit-allow: test
        assert_eq!(parsed[0], cap); // audit-allow: test
    }

    #[test]
    fn content_protection_uses_little_endian_cp_type_and_caps_tlv_len() {
        let cp = AvdtpCapability::ContentProtection {
            cp_type: 0x0002, // SCMS-T
            bytes: vec![0xAA],
        };
        let enc = cp.encode();
        let expected = vec![capability::CONTENT_PROTECTION, 3, 0x02, 0x00, 0xAA];
        assert_eq!(enc, expected); // audit-allow: test
        let parsed = parse_capabilities(&enc).expect("parse cp"); // audit-allow: test
        assert_eq!(parsed, vec![cp]); // audit-allow: test

        // Oversized bytes truncate cleanly so TLV length matches emitted bytes.
        let big = AvdtpCapability::MediaCodecUnknown {
            codec_type: 0xFF,
            media_type: 0,
            bytes: vec![0x11; 300],
        };
        let enc_big = big.encode();
        assert_eq!(enc_big[1], 255); // audit-allow: test
        assert_eq!(enc_big.len(), 2 + 255); // audit-allow: test
    }

    #[test]
    fn parse_and_reassemble_wire_fragmented_signals() {
        // AVDTP 1.3 §8.4.2 wire bytes:
        // START:    hdr=(label=7<<4 | START=1<<2 | ACCEPT=2)=0x76, nosp=3, sig=0x02, payload=[0xAA]
        // CONTINUE: hdr=(label=7<<4 | CONT=2<<2  | ACCEPT=2)=0x7A, payload=[0xBB] (NO sig byte)
        // END:      hdr=(label=7<<4 | END=3<<2   | ACCEPT=2)=0x7E, payload=[0xCC] (NO sig byte)
        let s1 = parse_signal(&[0x76, 3, signal::GET_CAPABILITIES, 0xAA]).expect("start"); // audit-allow: test
        let s2 = parse_signal(&[0x7A, 0xBB]).expect("continue"); // audit-allow: test
        let s3 = parse_signal(&[0x7E, 0xCC]).expect("end"); // audit-allow: test
        assert_eq!(s1.nosp, Some(3)); // audit-allow: test
        assert_eq!(s1.signal_id, signal::GET_CAPABILITIES); // audit-allow: test
        assert_eq!(s2.payload, vec![0xBB]); // audit-allow: test
        assert_eq!(s3.payload, vec![0xCC]); // audit-allow: test

        let mut a = FragmentAssembler::new(7, signal::GET_CAPABILITIES);
        assert!(a.push(&s1).expect("p1").is_none()); // audit-allow: test
        assert!(a.push(&s2).expect("p2").is_none()); // audit-allow: test
        let done = a.push(&s3).expect("p3").expect("complete"); // audit-allow: test
        assert_eq!(done.payload, vec![0xAA, 0xBB, 0xCC]); // audit-allow: test
        assert_eq!(done.signal_id, signal::GET_CAPABILITIES); // audit-allow: test
        assert_eq!(done.pkt, fragment::SINGLE); // audit-allow: test
    }

    fn sig(label: u8, pkt: u8, msg: u8, signal: u8, payload: &[u8]) -> AvdtpSignal {
        AvdtpSignal {
            label,
            pkt,
            msg,
            signal_id: signal,
            nosp: if pkt == fragment::START {
                Some(3)
            } else {
                None
            },
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn assembler_accepts_single_packet_response() {
        let mut a = FragmentAssembler::new(3, signal::DISCOVER);
        let done = a
            .push(&sig(
                3,
                fragment::SINGLE,
                pkt::ACCEPT,
                signal::DISCOVER,
                &[1, 2],
            ))
            .expect("push") // audit-allow: test
            .expect("complete"); // audit-allow: test
        assert_eq!(done.payload, vec![1, 2]); // audit-allow: test
    }

    #[test]
    fn assembler_reassembles_fragments_in_order() {
        let mut a = FragmentAssembler::new(7, signal::GET_CAPABILITIES);
        let p_start = sig(
            7,
            fragment::START,
            pkt::ACCEPT,
            signal::GET_CAPABILITIES,
            &[0xAA],
        );
        let r1 = a.push(&p_start).expect("start"); // audit-allow: test
        assert!(r1.is_none()); // audit-allow: test
        let p_cont = sig(
            7,
            fragment::CONTINUE,
            pkt::ACCEPT,
            signal::GET_CAPABILITIES,
            &[0xBB],
        );
        let r2 = a.push(&p_cont).expect("continue"); // audit-allow: test
        assert!(r2.is_none()); // audit-allow: test
        let done = a
            .push(&sig(
                7,
                fragment::END,
                pkt::ACCEPT,
                signal::GET_CAPABILITIES,
                &[0xCC],
            ))
            .expect("end") // audit-allow: test
            .expect("complete"); // audit-allow: test
        assert_eq!(done.payload, vec![0xAA, 0xBB, 0xCC]); // audit-allow: test
        assert_eq!(done.pkt, fragment::SINGLE); // audit-allow: test
    }

    #[test]
    fn assembler_rejects_fragments_consumed_as_complete() {
        // CONTINUE without START.
        let mut a = FragmentAssembler::new(1, signal::DISCOVER);
        let cont = sig(1, fragment::CONTINUE, pkt::ACCEPT, signal::DISCOVER, &[1]);
        assert!(a.push(&cont).is_err()); // audit-allow: test
        // END without START.
        let mut a = FragmentAssembler::new(1, signal::DISCOVER);
        let end = sig(1, fragment::END, pkt::ACCEPT, signal::DISCOVER, &[1]);
        assert!(a.push(&end).is_err()); // audit-allow: test
        // SINGLE mid-fragment.
        let mut a = FragmentAssembler::new(1, signal::DISCOVER);
        let start = sig(1, fragment::START, pkt::ACCEPT, signal::DISCOVER, &[1]);
        assert!(a.push(&start).is_ok()); // audit-allow: test
        let single = sig(1, fragment::SINGLE, pkt::ACCEPT, signal::DISCOVER, &[2]);
        assert!(a.push(&single).is_err()); // audit-allow: test
        // Wrong label / wrong signal are rejected even for SINGLE.
        let mut a = FragmentAssembler::new(5, signal::DISCOVER);
        let bad_lbl = sig(6, fragment::SINGLE, pkt::ACCEPT, signal::DISCOVER, &[]);
        assert!(a.push(&bad_lbl).is_err()); // audit-allow: test
        let mut a = FragmentAssembler::new(5, signal::DISCOVER);
        let bad_sig = sig(5, fragment::SINGLE, pkt::ACCEPT, signal::OPEN, &[]);
        assert!(a.push(&bad_sig).is_err()); // audit-allow: test
    }

    #[test]
    fn transaction_labels_increment_within_range() {
        let a = next_transaction_label();
        let b = next_transaction_label();
        assert!((1..=15).contains(&a)); // audit-allow: test
        assert!((1..=15).contains(&b)); // audit-allow: test
        assert_eq!(b, (a % 15) + 1); // audit-allow: test
    }
}
