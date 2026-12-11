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

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::Mutex;
use tokio::task;

use super::hci::L2capChannel;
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
    pub const SAMPLING_16K: u8 = 0x01;
    pub const SAMPLING_32K: u8 = 0x02;
    pub const SAMPLING_44_1K: u8 = 0x04;
    pub const SAMPLING_48K: u8 = 0x08;
    pub const CHANNEL_MONO: u8 = 0x01;
    pub const CHANNEL_JOINT_STEREO: u8 = 0x02;
    pub const CHANNEL_STEREO: u8 = 0x04;
    pub const CHANNEL_DUAL: u8 = 0x08;
    pub const BLOCK_4: u8 = 0x01;
    pub const BLOCK_8: u8 = 0x02;
    pub const BLOCK_12: u8 = 0x04;
    pub const BLOCK_16: u8 = 0x08;
    pub const SUBBANDS_4: u8 = 0x01;
    pub const SUBBANDS_8: u8 = 0x02;
    pub const ALLOC_SNR: u8 = 0x01;
    pub const ALLOC_LOUDNESS: u8 = 0x02;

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

impl AvdtpCapability {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            AvdtpCapability::MediaTransport => vec![capability::MEDIA_TRANSPORT, 0x00],
            AvdtpCapability::MediaCodecSbc(info) => {
                // Media Codec capability: category | length | media type (high
                // nibble) | codec type | codec-specific info. The length
                // counts the category body only (2 + 4 for SBC).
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
                let mut v = vec![
                    capability::MEDIA_CODEC,
                    6,
                    media_type::AUDIO << 4,
                    codec::MPEG_1_2_AUDIO,
                    *layer,
                    *sampling_bitmap,
                    *channels_bitmap,
                    (bitrate >> 8) as u8,
                    (bitrate & 0xFF) as u8,
                ];
                v.push(*mode);
                v
            }
            AvdtpCapability::MediaCodecUnknown {
                codec_type,
                media_type,
                bytes,
            } => {
                let mut v = vec![
                    capability::MEDIA_CODEC,
                    (bytes.len() + 2) as u8,
                    (media_type & 0x0F) << 4,
                    *codec_type,
                ];
                v.extend_from_slice(bytes);
                v
            }
            AvdtpCapability::ContentProtection { cp_type, bytes } => {
                let mut v = vec![
                    capability::CONTENT_PROTECTION,
                    (bytes.len() + 2) as u8,
                    (cp_type >> 8) as u8,
                    (cp_type & 0xFF) as u8,
                ];
                v.extend_from_slice(bytes);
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
    pub signal_id: u8,
    pub payload: Vec<u8>,
}

pub fn parse_signal(data: &[u8]) -> Result<AvdtpSignal> {
    if data.len() < 2 {
        return Err(anyhow!("AVDTP signal too short: {} bytes", data.len()));
    }
    let label = (data[0] >> 4) & 0x0F;
    let pkt = (data[0] >> 2) & 0x03;
    let msg = data[0] & 0x03;
    let sig = data[1] & 0x3F;
    Ok(AvdtpSignal {
        label,
        pkt,
        msg,
        signal_id: sig,
        payload: data[2..].to_vec(),
    })
}

pub fn parse_capabilities(payload: &[u8]) -> Result<Vec<AvdtpCapability>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < payload.len() {
        let cap = payload[i];
        let len = *payload
            .get(i + 1)
            .ok_or_else(|| anyhow!("AVDTP cap truncated"))? as usize;
        let body = payload
            .get(i + 2..i + 2 + len)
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
                        if specific.len() < 6 {
                            return Err(anyhow!("AVDTP MPEG-1/2 body too short"));
                        }
                        let layer = specific[0];
                        let sampling_bitmap = specific[1];
                        let channels_bitmap = specific[2];
                        let bitrate = u16::from_be_bytes([specific[3], specific[4]]);
                        let mode = specific[5];
                        out.push(AvdtpCapability::MediaCodecMpeg12Audio {
                            layer,
                            sampling_bitmap,
                            channels_bitmap,
                            bitrate,
                            mode,
                        });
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
                let cp_type = u16::from_be_bytes([body[0], body[1]]);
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
        i += 2 + len;
    }
    Ok(out)
}

pub async fn discover(channel: Arc<Mutex<L2capChannel>>) -> Result<Vec<AvdtpEndpoint>> {
    let req = build_command(1, signal::DISCOVER, &[]);
    send_signal(channel.clone(), &req).await?;
    let mut buf = [0u8; 512];
    let n = recv_signal_blocking(channel.clone(), &mut buf, Duration::from_secs(5)).await?;
    let sig = parse_signal(&buf[..n])?;
    if sig.msg != pkt::ACCEPT || sig.signal_id != signal::DISCOVER {
        anyhow::bail!(
            "AVDTP Discover: expected Accept+Discover, got msg={} sig=0x{:02X}",
            sig.msg,
            sig.signal_id
        );
    }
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

pub async fn get_capabilities(
    channel: Arc<Mutex<L2capChannel>>,
    seid: u8,
) -> Result<Vec<AvdtpCapability>> {
    // GetCapabilities carries a single SEID octet (AVDTP 1.3 §8.7). The
    // previous builder appended a second, redundant octet, so the peer read
    // the SEID from the wrong byte and answered BAD_ACP_SEID.
    let params = vec![seid_byte(seid)];
    let req = build_command(2, signal::GET_CAPABILITIES, &params);
    send_signal(channel.clone(), &req).await?;
    let mut buf = [0u8; 512];
    let n = recv_signal_blocking(channel.clone(), &mut buf, Duration::from_secs(5)).await?;
    let sig = parse_signal(&buf[..n])?;
    if sig.msg != pkt::ACCEPT {
        anyhow::bail!("AVDTP GetCapabilities: not Accept (msg={})", sig.msg);
    }
    parse_capabilities(&sig.payload)
}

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
    let req = build_command(3, signal::SET_CONFIGURATION, &params);
    send_signal(channel.clone(), &req).await?;
    let mut buf = [0u8; 256];
    let n = recv_signal_blocking(channel.clone(), &mut buf, Duration::from_secs(5)).await?;
    let sig = parse_signal(&buf[..n])?;
    if sig.msg != pkt::ACCEPT {
        anyhow::bail!(
            "AVDTP SetConfiguration: not Accept (msg={}, sig=0x{:02X})",
            sig.msg,
            sig.signal_id
        );
    }
    Ok(())
}

pub async fn open_stream(channel: Arc<Mutex<L2capChannel>>, acp_seid: u8) -> Result<()> {
    let params = vec![seid_byte(acp_seid)];
    let req = build_command(4, signal::OPEN, &params);
    send_signal(channel.clone(), &req).await?;
    let mut buf = [0u8; 32];
    let n = recv_signal_blocking(channel.clone(), &mut buf, Duration::from_secs(5)).await?;
    let sig = parse_signal(&buf[..n])?;
    if sig.msg != pkt::ACCEPT {
        anyhow::bail!("AVDTP Open: not Accept (msg={})", sig.msg);
    }
    Ok(())
}

pub async fn start_stream(channel: Arc<Mutex<L2capChannel>>, acp_seid: u8) -> Result<()> {
    let params = vec![seid_byte(acp_seid)];
    let req = build_command(5, signal::START, &params);
    send_signal(channel.clone(), &req).await?;
    let mut buf = [0u8; 32];
    let n = recv_signal_blocking(channel.clone(), &mut buf, Duration::from_secs(5)).await?;
    let sig = parse_signal(&buf[..n])?;
    if sig.msg != pkt::ACCEPT {
        anyhow::bail!("AVDTP Start: not Accept (msg={})", sig.msg);
    }
    Ok(())
}

/// Open the AVDTP media transport channel.
///
/// AVDTP does **not** use a dedicated media PSM. The transport is a second
/// L2CAP channel on the *same* PSM as the signalling channel (0x0019) — the
/// peer demultiplexes the two by their L2CAP CIDs (see AVDTP 1.3 §6.1 and
/// BlueZ's `profiles/audio/avdtp.c`, which connects the transport with
/// `BT_IO_OPT_PSM, AVDTP_PSM` too).
///
/// The previous code connected to PSM 0x001B under the name
/// "AVDTP-Media"; 0x001B is the *AVCTP Browsing* PSM in the Bluetooth
/// Assigned Numbers, so the media channel never existed and the hijack
/// module always failed to establish a transport.
pub async fn get_media_l2cap(bdaddr: &str) -> Result<L2capChannel> {
    let owned = bdaddr.to_string();
    task::spawn_blocking(move || -> Result<L2capChannel> {
        L2capChannel::connect(&owned, PSM_AVDTP)
    })
    .await
    .map_err(|e| anyhow!("AVDTP media L2CAP task: {e}"))?
}

async fn send_signal(channel: Arc<Mutex<L2capChannel>>, sig: &[u8]) -> Result<()> {
    let channel = channel.clone();
    let payload = sig.to_vec();
    task::spawn_blocking(move || -> Result<()> {
        let guard = channel.blocking_lock();
        let mut ch = guard;
        let mut off = 0usize;
        while off < payload.len() {
            let n = ch.send(&payload[off..])?;
            off += n;
        }
        Ok(())
    })
    .await
    .map_err(|e| anyhow!("AVDTP send signal task: {e}"))?
}

async fn recv_signal_blocking(
    channel: Arc<Mutex<L2capChannel>>,
    buf: &mut [u8],
    timeout: Duration,
) -> Result<usize> {
    let channel = channel.clone();
    let buf_owned: Vec<u8> = buf.to_vec();
    let (data, n) = task::spawn_blocking(move || -> Result<(Vec<u8>, usize)> {
        let guard = channel.blocking_lock();
        let mut ch = guard;
        let mut tmp = buf_owned;
        let got = ch.recv(&mut tmp, timeout)?;
        Ok((tmp[..got].to_vec(), got))
    })
    .await
    .map_err(|e| anyhow!("AVDTP recv signal task: {e}"))??;
    let copy = n.min(buf.len());
    buf[..copy].copy_from_slice(&data[..copy]);
    Ok(copy)
}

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
}
