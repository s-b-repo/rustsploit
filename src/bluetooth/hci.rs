//! Raw HCI socket access (Linux, root/CAP_NET_RAW required).
//!
//! Drives the local controller directly over `AF_BLUETOOTH`/`BTPROTO_HCI`:
//! classic inquiry, connection creation, remote name, and — central to the
//! KNOB probe — `HCI_Read_Encryption_Key_Size` on an ACL handle. Commands and
//! events are codec-verified; malformed controller replies surface as errors,
//! never panics.

use std::os::unix::io::RawFd;
use std::time::Duration;

use anyhow::{Result, anyhow};
use libc::{c_int, poll, pollfd};

const BTPROTO_HCI: c_int = 1;
const BTPROTO_L2CAP: c_int = 0;
/// `HCI_CHANNEL_RAW` (shared with BlueZ).
pub const HCI_CHANNEL_RAW: u16 = 0;
/// `HCI_CHANNEL_USER` (exclusive controller takeover; BlueZ must release it).
pub const HCI_CHANNEL_USER: u16 = 1;

const HCI_COMMAND_PKT: u8 = 0x01;
const HCI_EVENT_PKT: u8 = 0x04;
/// HCI ACL data packet type.
const HCI_ACL_PKT: u8 = 0x02;
/// HCI SCO data packet type.
const HCI_SCO_PKT: u8 = 0x03;

/// Bluetooth address types for `sockaddr_l2.bdaddr_type`.
pub const BD_ADDR_BREDR: u8 = 0;
pub const BD_ADDR_LE_PUBLIC: u8 = 1;
pub const BD_ADDR_LE_RANDOM: u8 = 2;

/// Fixed L2CAP CIDs (Core Specification, Vol 3, Part A, 4.22).
pub const ATT_CID: u16 = 0x0004;
pub const LE_SIGNALING_CID: u16 = 0x0005;
pub const SMP_CID: u16 = 0x0006;

// Opcodes: OGF << 10 | OCF.
const OGF_LINK_CTL: u16 = 0x01;
const OGF_INFO_PARAM: u16 = 0x04;
const OGF_STATUS_PARAM: u16 = 0x05;
const HCI_OP_INQUIRY: u16 = (OGF_LINK_CTL << 10) | 0x0001;
const HCI_OP_INQUIRY_CANCEL: u16 = (OGF_LINK_CTL << 10) | 0x0002;
const HCI_OP_CREATE_CONN: u16 = (OGF_LINK_CTL << 10) | 0x0005;
const HCI_OP_DISCONNECT: u16 = (OGF_LINK_CTL << 10) | 0x0006;
const HCI_OP_REMOTE_NAME_REQ: u16 = (OGF_LINK_CTL << 10) | 0x0019;
const HCI_OP_PIN_CODE_REPLY: u16 = (OGF_LINK_CTL << 10) | 0x000D;
const HCI_OP_AUTH_REQUESTED: u16 = (OGF_LINK_CTL << 10) | 0x0011;
const HCI_OP_IO_CAPABILITY_REPLY: u16 = (OGF_LINK_CTL << 10) | 0x002B;
const HCI_OP_USER_CONFIRM_REPLY: u16 = (OGF_LINK_CTL << 10) | 0x002C;
const HCI_OP_USER_PASSKEY_REPLY: u16 = (OGF_LINK_CTL << 10) | 0x002E;
const HCI_OP_READ_LOCAL_VERSION: u16 = (OGF_INFO_PARAM << 10) | 0x0001;
const HCI_OP_READ_ENC_KEY_SIZE: u16 = (OGF_STATUS_PARAM << 10) | 0x0008;
const HCI_OP_READ_LOCAL_SUPPORTED_COMMANDS: u16 = (OGF_INFO_PARAM << 10) | 0x0002;
const HCI_OP_READ_LOCAL_SUPPORTED_FEATURES: u16 = (OGF_INFO_PARAM << 10) | 0x0003;
const HCI_OP_LE_READ_BUFFER_SIZE: u16 = (OGF_LE_CTL << 10) | 0x0002;
const HCI_OP_LE_READ_LOCAL_SUPPORTED_FEATURES: u16 = (OGF_LE_CTL << 10) | 0x0003;

// LE controller opcodes (OGF 0x08).
const OGF_LE_CTL: u16 = 0x08;
const HCI_OP_LE_SET_ADV_PARAMS: u16 = (OGF_LE_CTL << 10) | 0x0006;
const HCI_OP_LE_SET_ADV_DATA: u16 = (OGF_LE_CTL << 10) | 0x0008;
const HCI_OP_LE_SET_ADV_ENABLE: u16 = (OGF_LE_CTL << 10) | 0x000A;
const HCI_OP_LE_SET_SCAN_RSP_DATA: u16 = (OGF_LE_CTL << 10) | 0x0009;

// Events.
const EVT_INQUIRY_RESULT: u8 = 0x02;
const EVT_CONN_COMPLETE: u8 = 0x03;
const EVT_REMOTE_NAME_REQ_COMPLETE: u8 = 0x07;
const EVT_PIN_CODE_REQ: u8 = 0x16;
const EVT_LINK_KEY_NOTIFY: u8 = 0x18;
const EVT_IO_CAP_REQ: u8 = 0x31;
const EVT_USER_CONFIRM_REQ: u8 = 0x33;
const EVT_AUTH_COMPLETE: u8 = 0x06;
const EVT_CMD_COMPLETE: u8 = 0x0E;
const EVT_CMD_STATUS: u8 = 0x0F;
const EVT_INQUIRY_COMPLETE: u8 = 0x01;
const EVT_INQUIRY_RESULT_WITH_RSSI: u8 = 0x22;
const EVT_EXT_INQUIRY_RESULT: u8 = 0x2F;

/// Bluetooth address (6 bytes, little-endian on the wire).
pub type BdAddr = [u8; 6];

/// An ACL connection handle + peer.
#[derive(Debug, Clone)]
pub struct AclConnection {
    pub handle: u16,
    pub bdaddr: BdAddr,
    pub encryption_key_size: Option<u8>,
}

/// A raw HCI socket bound to one controller.
pub struct HciSocket {
    fd: RawFd,
}

impl HciSocket {
    /// Open controller `dev_id` on the given channel. `HCI_CHANNEL_USER`
    /// requires BlueZ to have released the controller (`rfkill`/stop bluetooth
    /// service or use `btmgmt`), otherwise bind fails with EBUSY.
    pub fn open(dev_id: u16, channel: u16) -> Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_BLUETOOTH,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                BTPROTO_HCI,
            )
        };
        if fd < 0 {
            return Err(anyhow!(
                "opening raw HCI socket failed (need root or CAP_NET_RAW): {}",
                std::io::Error::last_os_error()
            ));
        }
        // sockaddr_hci { sa_family_t hci_family; u16 hci_dev; u16 hci_channel; }
        // All three fields are in host byte order.
        let mut sa = [0u8; 6];
        let family = u16::try_from(libc::AF_BLUETOOTH).unwrap_or(0).to_ne_bytes();
        sa[0..2].copy_from_slice(&family);
        sa[2..4].copy_from_slice(&dev_id.to_ne_bytes());
        sa[4..6].copy_from_slice(&channel.to_ne_bytes());
        let rc = unsafe {
            libc::bind(
                fd,
                sa.as_ptr() as *const libc::sockaddr,
                sa.len() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!(
                "binding HCI socket to dev {dev_id} channel {channel} failed: {err} \
                 (channel USER requires BlueZ to release the controller)"
            ));
        }
        // On HCI_CHANNEL_RAW, the Linux kernel initializes the per-socket
        // HCI_FILTER to all zeroes (dropping every event and ACL frame).
        // Install a permissive filter accepting Event and ACL packets.
        if channel == HCI_CHANNEL_RAW {
            const SOL_HCI: c_int = 0;
            const HCI_FILTER: c_int = 2;
            // Linux `<bluetooth/hci.h>` `struct hci_filter` layout:
            //   u32 type_mask (0..4) | u32 event_mask[2] (4..12) | u16 opcode (12..14) | u16 pad (14..16)
            let [t0, t1, t2, t3] = ((1u32 << HCI_EVENT_PKT) | (1u32 << HCI_ACL_PKT)).to_ne_bytes();
            let [e0, e1, e2, e3] = u32::MAX.to_ne_bytes();
            let filter = [t0, t1, t2, t3, e0, e1, e2, e3, e0, e1, e2, e3, 0, 0, 0, 0];
            let frc = unsafe {
                libc::setsockopt(
                    fd,
                    SOL_HCI,
                    HCI_FILTER,
                    filter.as_ptr().cast(),
                    u32::try_from(filter.len()).unwrap_or(0),
                )
            };
            if frc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd) };
                return Err(anyhow!(
                    "setting HCI_FILTER on raw HCI socket dev {dev_id} failed: {err}"
                ));
            }
        }
        Ok(Self { fd })
    }

    /// Send an HCI command and return the payload of the matching
    /// `Command Complete`/`Command Status` event.
    pub fn command(&mut self, opcode: u16, params: &[u8], timeout: Duration) -> Result<HciEvent> {
        let mut pkt = Vec::with_capacity(3 + params.len());
        pkt.push(HCI_COMMAND_PKT);
        pkt.extend_from_slice(&opcode.to_le_bytes());
        // The HCI command packet's parameter-length field is ONE octet and
        // has no multi-octet form, so a longer parameter list cannot be
        // encoded at all: `params.len() as u8` truncated the high bits while
        // every byte was still appended, so the controller read a body far
        // shorter than what followed and desynchronised the command stream.
        let param_len = u8::try_from(params.len()).map_err(|e| {
            anyhow!(
                "HCI command parameter list too long: {} bytes (the length field is 8-bit) ({e})",
                params.len()
            )
        })?;
        pkt.push(param_len);
        pkt.extend_from_slice(params);
        self.write_all(&pkt)?;

        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow!("HCI event timeout waiting for opcode 0x{opcode:04X}"))?;
            let ev = self.read_event(remaining)?;
            if let Some(evt) = self::matches_command(&ev, opcode) {
                return Ok(evt);
            }
        }
    }

    /// Read the next event packet, bounded by `timeout`.
    ///
    /// Linux `AF_BLUETOOTH`/`BTPROTO_HCI` `SOCK_RAW` is datagram-oriented:
    /// each `read(2)` dequeues one complete HCI packet (`sk_buff`) and
    /// discards any unread trailing bytes, so each packet is read in a single
    /// call into a full packet buffer before inspecting the H4 packet type.
    pub fn read_event(&mut self, timeout: Duration) -> Result<HciEvent> {
        let deadline = std::time::Instant::now() + timeout;
        let mut pkt = [0u8; 4096];
        loop {
            let n = self.read_packet_bounded(&mut pkt, deadline)?;
            let frame = pkt.get(..n).unwrap_or(&[]);
            match frame.first().copied() {
                Some(HCI_EVENT_PKT) => {
                    let (Some(&code), Some(&body_len_u8)) = (frame.get(1), frame.get(2)) else {
                        tracing::trace!("skipping truncated HCI event packet ({n} bytes)");
                        continue;
                    };
                    let body_len = usize::from(body_len_u8);
                    let Some(body) = frame.get(3..3 + body_len) else {
                        tracing::trace!(
                            "skipping short HCI event 0x{code:02X}: expected {body_len} param bytes, got {}",
                            n.saturating_sub(3)
                        );
                        continue;
                    };
                    return Ok(HciEvent {
                        code,
                        params: body.to_vec(),
                    });
                }
                Some(HCI_ACL_PKT) | Some(HCI_SCO_PKT) => {
                    continue;
                }
                Some(other) => {
                    tracing::trace!("skipping unknown HCI packet type 0x{other:02X}");
                }
                None => {}
            }
        }
    }

    /// Send an ACL data packet to a connected handle.
    ///
    /// Prepends the H4 packet indicator `HCI_ACL_PKT` (`0x02`) required by
    /// Linux `hci_sock_sendmsg`, followed by `handle_flags(2 LE) | len(2 LE) | data`.
    pub fn write_acl(&mut self, handle: u16, pb: u8, data: &[u8]) -> Result<usize> {
        if data.len() > usize::from(u16::MAX) {
            return Err(anyhow!(
                "ACL payload of {} bytes exceeds the 16-bit length field",
                data.len()
            ));
        }
        let handle_field = (handle & 0x0FFF) | ((u16::from(pb) & 0x3) << 12);
        let mut pkt = Vec::with_capacity(5 + data.len());
        pkt.push(HCI_ACL_PKT);
        pkt.extend_from_slice(&handle_field.to_le_bytes());
        let data_len = u16::try_from(data.len()).unwrap_or(u16::MAX);
        pkt.extend_from_slice(&data_len.to_le_bytes());
        pkt.extend_from_slice(data);
        self.write_all(&pkt)?;
        Ok(data.len())
    }

    /// Read the next ACL data packet, bounded by `timeout`.
    ///
    /// Returns `(handle, payload)`. Non-ACL packets are skipped in a single
    /// datagram read per packet so unread packet tails are never lost.
    pub fn read_acl(&mut self, timeout: Duration) -> Result<(u16, Vec<u8>)> {
        let deadline = std::time::Instant::now() + timeout;
        let mut pkt = [0u8; 4096];
        loop {
            if std::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "timed out after {}ms waiting for an ACL packet",
                    timeout.as_millis()
                );
            }
            let n = self.read_packet_bounded(&mut pkt, deadline)?;
            let frame = pkt.get(..n).unwrap_or(&[]);
            match frame.first().copied() {
                Some(HCI_ACL_PKT) => {
                    let (Some(&h0), Some(&h1), Some(&l0), Some(&l1)) =
                        (frame.get(1), frame.get(2), frame.get(3), frame.get(4))
                    else {
                        return Err(anyhow!("truncated HCI ACL packet ({n} bytes)"));
                    };
                    let handle = u16::from_le_bytes([h0, h1]) & 0x0FFF;
                    let len = usize::from(u16::from_le_bytes([l0, l1]));
                    let payload = frame
                        .get(5..5 + len)
                        .ok_or_else(|| {
                            anyhow!(
                                "truncated HCI ACL payload: declared {len} bytes, got {}",
                                n.saturating_sub(5)
                            )
                        })?
                        .to_vec();
                    return Ok((handle, payload));
                }
                Some(HCI_EVENT_PKT) | Some(HCI_SCO_PKT) => continue,
                Some(other) => {
                    return Err(anyhow!(
                        "unexpected HCI packet type 0x{other:02X} while reading ACL"
                    ));
                }
                None => continue,
            }
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        let mut written = 0usize;
        while written < buf.len() {
            let Some(remaining) = buf.get(written..) else {
                break;
            };
            let n = unsafe { libc::write(self.fd, remaining.as_ptr().cast(), remaining.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("writing HCI command: {err}"));
            }
            if n == 0 {
                return Err(anyhow!("HCI socket closed during write"));
            }
            let n = usize::try_from(n).unwrap_or(0);
            written = written.saturating_add(n).min(buf.len());
        }
        Ok(())
    }

    /// Read one complete HCI packet datagram from the raw socket, bounded by
    /// `deadline`.
    fn read_packet_bounded(
        &mut self,
        buf: &mut [u8],
        deadline: std::time::Instant,
    ) -> Result<usize> {
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow!("HCI read timed out"))?;
            let mut pfd = pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = c_int::try_from(remaining.as_millis()).unwrap_or(c_int::MAX);
            let rc = unsafe { poll(&mut pfd as *mut pollfd, 1, millis.max(0)) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("polling HCI socket: {err}"));
            }
            if rc == 0 {
                return Err(anyhow!("HCI read timeout"));
            }
            let n = unsafe {
                libc::read(
                    self.fd,
                    buf.as_mut_ptr().cast(), // audit-allow: kernel FFI
                    buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("reading HCI socket: {err}"));
            }
            if n == 0 {
                return Err(anyhow!("HCI socket closed"));
            }
            return Ok(usize::try_from(n).unwrap_or(0).min(buf.len()));
        }
    }

    /// Run a Classic inquiry and collect discovered devices.
    pub fn inquiry(&mut self, duration_secs: u8, max_responses: u8) -> Result<Vec<InquiryResult>> {
        let mut params = [0u8; 5];
        params[0] = LAP_GIAC[0];
        params[1] = LAP_GIAC[1];
        params[2] = LAP_GIAC[2];
        params[3] = duration_secs;
        params[4] = max_responses;
        self.command(HCI_OP_INQUIRY, &params, Duration::from_secs(1))?;
        // Inquiry results stream as events until Inquiry Complete.
        let mut found = Vec::new();
        let deadline =
            std::time::Instant::now() + Duration::from_secs(u64::from(duration_secs) * 3 + 5);
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow!("inquiry did not complete"))?;
            let ev = self.read_event(remaining)?;
            match ev.code {
                EVT_INQUIRY_RESULT => {
                    found.extend(parse_inquiry_results(&ev.params, false));
                }
                EVT_INQUIRY_RESULT_WITH_RSSI => {
                    found.extend(parse_inquiry_results(&ev.params, true));
                }
                EVT_EXT_INQUIRY_RESULT => {
                    if let Some(r) = parse_ext_inquiry_result(&ev.params) {
                        found.push(r);
                    }
                }
                EVT_INQUIRY_COMPLETE => return Ok(found),
                _ => continue,
            }
            // `max_responses == 0` means unlimited in HCI_Inquiry.
            if max_responses > 0 && found.len() >= usize::from(max_responses) {
                if let Err(e) = self.command(HCI_OP_INQUIRY_CANCEL, &[], Duration::from_secs(2)) {
                    tracing::debug!("inquiry cancel failed: {e:#}");
                }
                return Ok(found);
            }
        }
    }

    /// Establish a Classic ACL connection (page timeout ~5s).
    pub fn create_connection(
        &mut self,
        bdaddr: &BdAddr,
        packet_type: u16,
    ) -> Result<AclConnection> {
        // Connection_Request params: bdaddr(6) packet_type(2) pscan_rep(1)
        // pscan_mode(1) clock_offset(2) allow_role_switch(1) = 13 bytes.
        let mut params = [0u8; 13];
        for (i, b) in bdaddr.iter().enumerate() {
            params[i] = *b;
        }
        let [pt_lo, pt_hi] = packet_type.to_le_bytes();
        params[6] = pt_lo;
        params[7] = pt_hi;
        // pscan modes 0, clock offset 0, allow role switch 1.
        params[12] = 0x01;
        // Command Status arrives first, then Connection Complete.
        self.command(HCI_OP_CREATE_CONN, &params, Duration::from_secs(2))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow!("connection establishment timed out"))?;
            let ev = self.read_event(remaining)?;
            // `Connection_Complete` is 11 bytes: Status(1) |
            // Connection_Handle(2) | BD_ADDR(6) | Link_Type(1) |
            // Encryption_Enabled(1). Requiring >= 13 never matched, so every
            // connect ran to the 10-second deadline and reported
            // "connection establishment timed out".
            if ev.code == EVT_CONN_COMPLETE && ev.params.len() >= 11 {
                let status = ev.params[0];
                if status != 0 {
                    anyhow::bail!(
                        "connection failed with HCI status 0x{status:02X} ({})",
                        hci_status_name(status)
                    );
                }
                let handle = u16::from_le_bytes([ev.params[1], ev.params[2]]);
                let mut addr = [0u8; 6];
                addr.copy_from_slice(&ev.params[3..9]);
                return Ok(AclConnection {
                    handle,
                    bdaddr: addr,
                    encryption_key_size: None,
                });
            }
        }
    }

    /// Disconnect an ACL handle.
    pub fn disconnect(&mut self, handle: u16) -> Result<()> {
        let mut params = [0u8; 3];
        params[0..2].copy_from_slice(&handle.to_le_bytes());
        params[2] = 0x13; // Remote User Terminated Connection
        let ev = self.command(HCI_OP_DISCONNECT, &params, Duration::from_secs(3))?;
        check_command_reply(&ev, "Disconnect")
    }

    /// `HCI_Read_Encryption_Key_Size(handle)` — the KNOB probe primitive.
    /// Returns the negotiated link key entropy in bytes (1..=16).
    pub fn read_encryption_key_size(&mut self, handle: u16) -> Result<u8> {
        let mut params = [0u8; 2];
        params.copy_from_slice(&handle.to_le_bytes());
        let ev = self.command(HCI_OP_READ_ENC_KEY_SIZE, &params, Duration::from_secs(3))?;
        // Return parameters: status(1) | handle(2) | key_size(1).
        let ret = ev.return_params()?;
        if ret.len() < 4 {
            return Err(anyhow!(
                "short Read_Encryption_Key_Size response: {} return octets",
                ret.len()
            ));
        }
        let status = ret[0];
        if status != 0 {
            anyhow::bail!(
                "Read_Encryption_Key_Size failed with status 0x{status:02X} ({})",
                hci_status_name(status)
            );
        }
        Ok(ret[3])
    }

    /// Request the friendly remote name of a Classic device.
    pub fn remote_name(&mut self, bdaddr: &BdAddr) -> Result<String> {
        let mut params = [0u8; 10];
        for (i, b) in bdaddr.iter().enumerate() {
            params[i] = *b;
        }
        params[6] = 0x01; // page_scan_repetition_mode = R1
        self.command(HCI_OP_REMOTE_NAME_REQ, &params, Duration::from_secs(2))?;
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow!("remote name request timed out"))?;
            let ev = self.read_event(remaining)?;
            if ev.code == EVT_REMOTE_NAME_REQ_COMPLETE && ev.params.len() >= 255 {
                let status = ev.params.first().copied().unwrap_or(0xFF);
                if ev.params.get(1..7) != Some(bdaddr.as_slice()) {
                    continue;
                }
                if status != 0 {
                    anyhow::bail!(
                        "remote name failed: status 0x{status:02X} ({})",
                        hci_status_name(status)
                    );
                }
                let raw = ev.params.get(7..255).unwrap_or(&[]);
                let len = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
                let slice = raw.get(..len).unwrap_or(&[]);
                return Ok(String::from_utf8_lossy(slice).to_string());
            }
        }
    }

    /// Local controller version info (for inventory / capability checks).
    pub fn read_local_version(&mut self) -> Result<(u16, u16, u16)> {
        let ev = self.command(HCI_OP_READ_LOCAL_VERSION, &[], Duration::from_secs(3))?;
        let ret = ev.return_params()?;
        check_return_status(ret, "Read_Local_Version")?;
        // Status(1) hci_ver(1) hci_rev(2) lmp_ver(1) manufacturer(2) lmp_subver(2)
        if ret.len() < 9 {
            return Err(anyhow!(
                "short Read_Local_Version response: {} return octets",
                ret.len()
            ));
        }
        let lmp_ver = u16::from(*ret.get(4).unwrap_or(&0));
        let manufacturer =
            u16::from_le_bytes([*ret.get(5).unwrap_or(&0), *ret.get(6).unwrap_or(&0)]);
        let lmp_subver = u16::from_le_bytes([*ret.get(7).unwrap_or(&0), *ret.get(8).unwrap_or(&0)]);
        Ok((lmp_ver, manufacturer, lmp_subver))
    }

    /// Read the controller's supported-command bitmap.
    ///
    /// Returns the 64-byte bitmap from `Read_Local_Supported_Commands`. Bit
    /// N of byte N/8 corresponds to opcode OGF/OCF = N.
    pub fn read_supported_commands(&mut self) -> Result<[u8; 64]> {
        let ev = self.command(
            HCI_OP_READ_LOCAL_SUPPORTED_COMMANDS,
            &[],
            Duration::from_secs(3),
        )?;
        let ret = ev.return_params()?;
        check_return_status(ret, "Read_Local_Supported_Commands")?;
        // Status(1) | Supported_Commands(64)
        let bytes = ret.get(1..65).ok_or_else(|| {
            anyhow!(
                "short Read_Local_Supported_Commands response: {} return octets",
                ret.len()
            )
        })?;
        let mut bitmap = [0u8; 64];
        bitmap.copy_from_slice(bytes);
        Ok(bitmap)
    }

    /// Read the controller's BR/EDR feature bitmap.
    pub fn read_supported_features(&mut self) -> Result<[u8; 8]> {
        let ev = self.command(
            HCI_OP_READ_LOCAL_SUPPORTED_FEATURES,
            &[],
            Duration::from_secs(3),
        )?;
        let ret = ev.return_params()?;
        check_return_status(ret, "Read_Local_Supported_Features")?;
        // Status(1) | LMP_Features(8)
        let bytes = ret.get(1..9).ok_or_else(|| {
            anyhow!(
                "short Read_Local_Supported_Features response: {} return octets",
                ret.len()
            )
        })?;
        let mut bitmap = [0u8; 8];
        bitmap.copy_from_slice(bytes);
        Ok(bitmap)
    }

    /// Read the controller's LE feature bitmap.
    pub fn read_le_supported_features(&mut self) -> Result<[u8; 8]> {
        let ev = self.command(
            HCI_OP_LE_READ_LOCAL_SUPPORTED_FEATURES,
            &[],
            Duration::from_secs(3),
        )?;
        let ret = ev.return_params()?;
        check_return_status(ret, "LE_Read_Local_Supported_Features")?;
        // Status(1) | LE_Features(8)
        let bytes = ret.get(1..9).ok_or_else(|| {
            anyhow!(
                "short LE_Read_Local_Supported_Features response: {} return octets",
                ret.len()
            )
        })?;
        let mut bitmap = [0u8; 8];
        bitmap.copy_from_slice(bytes);
        Ok(bitmap)
    }

    /// Read the controller's LE buffer sizes.
    ///
    /// Returns `(le_acl_data_packet_length, num_supported_packets,
    /// total_num_le_acl_data_packets)`. The first value is the largest ACL
    /// payload the controller will accept on an LE connection — it bounds
    /// every LE L2CAP COC segment the framework can send.
    pub fn read_le_buffer_size(&mut self) -> Result<(u16, u8, u16)> {
        let ev = self.command(HCI_OP_LE_READ_BUFFER_SIZE, &[], Duration::from_secs(3))?;
        parse_le_buffer_size(ev.return_params()?)
    }

    /// Read the next event whose code is one of `codes` (others are skipped),
    /// bounded by `timeout`.
    pub fn wait_for_event(&mut self, codes: &[u8], timeout: Duration) -> Result<HciEvent> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| anyhow!("timed out waiting for HCI events {codes:02X?}"))?;
            let ev = self.read_event(remaining)?;
            if codes.contains(&ev.code) {
                return Ok(ev);
            }
        }
    }

    /// Reply to a `PIN_Code_Request` with a legacy PIN (ASCII, ≤16 bytes).
    /// Returns once the command has been accepted (link key arrives via
    /// `Link_Key_Notification`, surfaced through [`Self::wait_for_event`]).
    pub fn pin_code_reply(&mut self, bdaddr: &BdAddr, pin: &str) -> Result<()> {
        let pin_bytes = pin.as_bytes();
        if pin_bytes.len() > 16 {
            anyhow::bail!("legacy PIN longer than 16 bytes");
        }
        let mut params = [0u8; 23];
        for (i, b) in bdaddr.iter().enumerate() {
            params[i] = *b;
        }
        params[6] = u8::try_from(pin_bytes.len()).unwrap_or(0);
        params[7..7 + pin_bytes.len()].copy_from_slice(pin_bytes);
        let ev = self.command(HCI_OP_PIN_CODE_REPLY, &params, Duration::from_secs(3))?;
        check_command_reply(&ev, "PIN_Code_Request_Reply")
    }

    /// Reply to an `IO_Capability_Request`. Capabilities: 0 display-only,
    /// 1 display-yes-no, 2 keyboard-only, 3 no-input-no-output.
    pub fn io_capability_reply(&mut self, bdaddr: &BdAddr, capability: u8) -> Result<()> {
        let mut params = [0u8; 9];
        for (i, b) in bdaddr.iter().enumerate() {
            params[i] = *b;
        }
        params[6] = capability;
        params[7] = 0x00; // OOB data not present
        params[8] = 0x00; // MITM protection off
        let ev = self.command(HCI_OP_IO_CAPABILITY_REPLY, &params, Duration::from_secs(3))?;
        check_command_reply(&ev, "IO_Capability_Request_Reply")
    }

    /// Reply to a `User_Confirmation_Request` (numeric comparison) with "yes".
    pub fn user_confirm_reply(&mut self, bdaddr: &BdAddr) -> Result<()> {
        let mut params = [0u8; 6];
        for (i, b) in bdaddr.iter().enumerate() {
            params[i] = *b;
        }
        let ev = self.command(HCI_OP_USER_CONFIRM_REPLY, &params, Duration::from_secs(3))?;
        check_command_reply(&ev, "User_Confirmation_Request_Reply")
    }

    /// Reply to a `User_Passkey_Request` with a 6-digit passkey.
    pub fn passkey_reply(&mut self, bdaddr: &BdAddr, passkey: u32) -> Result<()> {
        let mut params = [0u8; 10];
        for (i, b) in bdaddr.iter().enumerate() {
            params[i] = *b;
        }
        params[6..10].copy_from_slice(&passkey.to_le_bytes());
        let ev = self.command(HCI_OP_USER_PASSKEY_REPLY, &params, Duration::from_secs(3))?;
        check_command_reply(&ev, "User_Passkey_Request_Reply")
    }

    /// `HCI_Authentication_Requested` on an open ACL handle.
    pub fn authentication_requested(&mut self, handle: u16) -> Result<()> {
        let mut params = [0u8; 2];
        params.copy_from_slice(&handle.to_le_bytes());
        let ev = self.command(HCI_OP_AUTH_REQUESTED, &params, Duration::from_secs(2))?;
        check_command_reply(&ev, "Authentication_Requested")
    }

    /// Parse a `Link_Key_Notification` event → (bdaddr, key, link_key_type).
    pub fn parse_link_key_notification(ev: &HciEvent) -> Result<(BdAddr, [u8; 16], u8)> {
        if ev.code != EVT_LINK_KEY_NOTIFY || ev.params.len() < 23 {
            return Err(anyhow!("not a Link_Key_Notification event"));
        }
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&ev.params[0..6]);
        let mut key = [0u8; 16];
        key.copy_from_slice(&ev.params[6..22]);
        Ok((addr, key, ev.params[22]))
    }

    /// True when the event is `Authentication_Complete` with the given status.
    pub fn is_auth_complete(ev: &HciEvent) -> Option<u8> {
        (ev.code == EVT_AUTH_COMPLETE && !ev.params.is_empty()).then_some(ev.params[0])
    }

    /// Parse `Encryption_Change` (event 0x08) → (handle, enabled, key_size,
    /// encryption_mode). The legacy 0x08 event returns
    /// `(handle, 0/1=disabled/enabled, 0)` — the `encryption_mode` field is
    /// only present in the v2 variant (event 0x59), which we surface below.
    /// Mode 0x00 = E0 (legacy stream cipher), 0x01 = AES-CCM. Devices that
    /// grant AES-CCM where the initiator asked for E0 expose the
    /// CVE-2022-25836/-25837 downgrade surface.
    pub fn parse_encryption_change(ev: &HciEvent) -> Option<(u16, bool, u8, u8)> {
        // Params are Status(1) | Connection_Handle(2) | Encryption_Enabled(1).
        if ev.code != 0x08 || ev.params.len() < 4 || ev.params.first() != Some(&0) {
            return None;
        }
        let handle = u16::from_le_bytes([*ev.params.get(1)?, *ev.params.get(2)?]);
        let mode = *ev.params.get(3)?;
        let enabled = mode != 0;
        Some((handle, enabled, 0, mode))
    }

    /// Parse `Encryption_Change_v2` (event 0x59) → (handle, enabled, key_size,
    /// encryption_mode). Returns `None` for any other event or non-zero status.
    pub fn parse_encryption_change_v2(ev: &HciEvent) -> Option<(u16, bool, u8, u8)> {
        if ev.code != 0x59 || ev.params.len() < 5 || ev.params.first() != Some(&0) {
            return None;
        }
        let handle = u16::from_le_bytes([*ev.params.get(1)?, *ev.params.get(2)?]);
        let mode = *ev.params.get(3)?;
        let enabled = mode != 0;
        let key_size = *ev.params.get(4)?;
        Some((handle, enabled, key_size, mode))
    }

    /// True when the event is a `PIN_Code_Request` for `bdaddr`.
    pub fn is_pin_code_req(ev: &HciEvent, bdaddr: &BdAddr) -> bool {
        ev.code == EVT_PIN_CODE_REQ && ev.params.len() >= 6 && ev.params[0..6] == *bdaddr
    }

    /// True when the event is an `IO_Capability_Request` for `bdaddr`.
    pub fn is_io_cap_req(ev: &HciEvent, bdaddr: &BdAddr) -> bool {
        ev.code == EVT_IO_CAP_REQ && ev.params.len() >= 6 && ev.params[0..6] == *bdaddr
    }

    /// True when the event is a `User_Confirmation_Request` for `bdaddr`.
    pub fn is_user_confirm_req(ev: &HciEvent, bdaddr: &BdAddr) -> bool {
        ev.code == EVT_USER_CONFIRM_REQ && ev.params.len() >= 6 && ev.params[0..6] == *bdaddr
    }

    /// Start connectable, scannable LE advertising with `adv_data` (≤31 bytes
    /// of AD structures) on a dedicated user-channel socket. Returns once the
    /// controller confirms advertising is enabled.
    ///
    /// The advertising type is `ADV_IND` (connectable + scannable). The
    /// previous `ADV_NONCONN_IND` made the controller refuse every
    /// connection attempt, so every rogue-device module that waits for
    /// `LE_Connection_Complete` reported "0 connections" in every field run.
    pub fn le_advertise(dev_id: u16, adv_data: &[u8], interval_ms: u16) -> Result<HciSocket> {
        let mut sock = HciSocket::open(dev_id, HCI_CHANNEL_USER)?;
        // LE_SET_ADV_PARAMS: min(2) max(2) type(1)=0x00 ADV_IND (connectable)
        // own_addr(1)=0 public filter(1)=0x00 all. Interval is in 0.625ms units
        // (range 0x0020..=0x4000 per Core Spec Vol 4 Part E §7.8.5).
        let interval = u16::try_from((u32::from(interval_ms) * 16 / 10).clamp(0x0020, 0x4000))
            .unwrap_or(0x4000);
        let mut params = [0u8; 15];
        let [in_lo, in_hi] = interval.to_le_bytes();
        params[0] = in_lo;
        params[1] = in_hi;
        params[2] = in_lo;
        params[3] = in_hi;
        params[4] = 0x00; // ADV_IND — connectable, scannable
        let ev = sock.command(HCI_OP_LE_SET_ADV_PARAMS, &params, Duration::from_secs(2))?;
        check_command_reply(&ev, "LE_Set_Advertising_Parameters")?;
        // Advertising data (must be ≤31 bytes).
        if adv_data.len() > 31 {
            anyhow::bail!(
                "advertising data too long: {} bytes (max 31)",
                adv_data.len()
            );
        }
        let mut data = [0u8; 31];
        if let Some(dst) = data.get_mut(..adv_data.len()) {
            dst.copy_from_slice(adv_data);
        }
        let mut data_cmd = vec![u8::try_from(adv_data.len()).unwrap_or(0)];
        data_cmd.extend_from_slice(&data);
        let ev = sock.command(HCI_OP_LE_SET_ADV_DATA, &data_cmd, Duration::from_secs(2))?;
        check_command_reply(&ev, "LE_Set_Advertising_Data")?;
        // Scan response: empty.
        let mut empty = vec![0u8; 32];
        empty[0] = 0;
        let ev = sock.command(HCI_OP_LE_SET_SCAN_RSP_DATA, &empty, Duration::from_secs(2))?;
        check_command_reply(&ev, "LE_Set_Scan_Response_Data")?;
        // Enable.
        let ev = sock.command(HCI_OP_LE_SET_ADV_ENABLE, &[0x01], Duration::from_secs(2))?;
        check_command_reply(&ev, "LE_Set_Advertising_Enable")?;
        Ok(sock)
    }

    /// Stop LE advertising on a user-channel socket.
    pub fn le_advertise_stop(&mut self) -> Result<()> {
        let ev = self.command(HCI_OP_LE_SET_ADV_ENABLE, &[0x00], Duration::from_secs(2))?;
        check_command_reply(&ev, "LE_Set_Advertising_Enable(off)")
    }

    /// Parse an `LE_Connection_Complete` extended event (0x3E, subevent 0x01)
    /// → (handle, bdaddr). Returns `None` for other events.
    pub fn parse_le_conn_complete(ev: &HciEvent) -> Option<(u16, BdAddr)> {
        if ev.code != 0x3E || ev.params.len() < 19 || ev.params[0] != 0x01 {
            return None;
        }
        let sub_status = ev.params[1];
        if sub_status != 0 {
            return None;
        }
        let mut addr = [0u8; 6];
        let handle = u16::from_le_bytes([ev.params[2], ev.params[3]]);
        // Params are Subevent(1)|Status(1)|Handle(2)|Role(1)|Peer_Addr_Type(1)
        // | Peer_Addr(6)|..., i.e. the address is at offset 6 and the handle
        // at 2. Read at 7..13 / 13..14 they came from the role/address-type
        // bytes and the latency field.
        addr.copy_from_slice(&ev.params[6..12]);
        Some((handle, addr))
    }
}

impl Drop for HciSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

/// General/Unlimited Inquiry Access Code (GIAC).
const LAP_GIAC: [u8; 3] = [0x33, 0x8B, 0x9E];

/// One device found by a classic inquiry.
#[derive(Debug, Clone)]
pub struct InquiryResult {
    pub bdaddr: BdAddr,
    pub class_of_device: u32,
    pub rssi: Option<i8>,
    pub clock_offset: Option<u16>,
}

fn check_return_status(ret: &[u8], label: &str) -> Result<()> {
    let status = ret
        .first()
        .copied()
        .ok_or_else(|| anyhow!("{label}: missing HCI status octet"))?;
    if status != 0 {
        anyhow::bail!(
            "{label} failed with HCI status 0x{status:02X} ({})",
            hci_status_name(status)
        );
    }
    Ok(())
}

fn check_command_reply(ev: &HciEvent, label: &str) -> Result<()> {
    match ev.code {
        EVT_CMD_COMPLETE => check_return_status(ev.return_params()?, label),
        EVT_CMD_STATUS => {
            let status = ev
                .params
                .first()
                .copied()
                .ok_or_else(|| anyhow!("{label}: Command Status missing status octet"))?;
            if status != 0 {
                anyhow::bail!(
                    "{label} failed with HCI status 0x{status:02X} ({})",
                    hci_status_name(status)
                );
            }
            Ok(())
        }
        other => anyhow::bail!("{label}: unexpected reply event 0x{other:02X}"),
    }
}

/// Parse EVERY `Inquiry_Result` (0x02) or `Inquiry_Result_with_RSSI` (0x22)
/// response in one event using the Bluetooth Core Spec Vol 4 Part E §7.7.2 /
/// §7.7.33 struct-of-arrays layout (`14 * Num_Responses` bytes after count).
fn parse_inquiry_results(params: &[u8], with_rssi: bool) -> Vec<InquiryResult> {
    let Some(&count_u8) = params.first() else {
        return Vec::new();
    };
    let count = usize::from(count_u8);
    if count == 0 {
        return Vec::new();
    }
    let Some(body) = params.get(1..) else {
        return Vec::new();
    };
    // Both 0x02 and 0x22 carry 14 bytes per response in parallel arrays:
    //   0x02: BD_ADDR[6*N], Page_Scan_Rep[N], Reserved1[N], Reserved2[N], CoD[3*N], Clock[2*N]
    //   0x22: BD_ADDR[6*N], Page_Scan_Rep[N], Reserved[N],  CoD[3*N],     Clock[2*N], RSSI[N]
    let needed = match count.checked_mul(14) {
        Some(n) => n,
        None => return Vec::new(),
    };
    if body.len() < needed {
        return Vec::new();
    }
    let cod_base = if with_rssi { 8 * count } else { 9 * count };
    let clk_base = cod_base + 3 * count;
    let rssi_base = clk_base + 2 * count;

    let mut out = Vec::with_capacity(count);
    for n in 0..count {
        let mut addr = [0u8; 6];
        let Some(addr_slice) = body.get(n * 6..n * 6 + 6) else {
            break;
        };
        addr.copy_from_slice(addr_slice);
        let Some(cod_slice) = body.get(cod_base + n * 3..cod_base + n * 3 + 3) else {
            break;
        };
        let (Some(&c0), Some(&c1), Some(&c2)) =
            (cod_slice.first(), cod_slice.get(1), cod_slice.get(2))
        else {
            break;
        };
        let cod = u32::from(c0) | (u32::from(c1) << 8) | (u32::from(c2) << 16);
        let Some(clk_slice) = body.get(clk_base + n * 2..clk_base + n * 2 + 2) else {
            break;
        };
        let (Some(&k0), Some(&k1)) = (clk_slice.first(), clk_slice.get(1)) else {
            break;
        };
        let rssi = if with_rssi {
            body.get(rssi_base + n).map(|&b| i8::from_ne_bytes([b]))
        } else {
            None
        };
        out.push(InquiryResult {
            bdaddr: addr,
            class_of_device: cod,
            rssi,
            clock_offset: Some(u16::from_le_bytes([k0, k1])),
        });
    }
    out
}

fn parse_ext_inquiry_result(params: &[u8]) -> Option<InquiryResult> {
    // num(1) bdaddr(6) pscan(1) reserved(1) cod(3) clock(2) rssi(1) eir(240)
    if params.len() < 15 {
        return None;
    }
    let mut addr = [0u8; 6];
    addr.copy_from_slice(&params[1..7]);
    // Class_of_Device is 3 octets, little-endian (LSB first) on the HCI wire.
    let cod = u32::from(params[9]) | (u32::from(params[10]) << 8) | (u32::from(params[11]) << 16);
    Some(InquiryResult {
        bdaddr: addr,
        class_of_device: cod,
        rssi: Some(i8::from_ne_bytes([params[14]])),
        clock_offset: Some(u16::from_le_bytes([params[12], params[13]])),
    })
}

/// A decoded HCI event.
#[derive(Debug, Clone)]
pub struct HciEvent {
    pub code: u8,
    pub params: Vec<u8>,
}

impl HciEvent {
    /// The return parameters of a `Command Complete` event.
    ///
    /// A `Command Complete` event body is
    /// `Num_HCI_Command_Packets(1) | Command_Opcode(2) | Return_Parameters`, so
    /// the return parameters begin at offset 3 and open with the command's own
    /// Status octet. Reading the return parameters from offset 0/1 made every
    /// caller mistake `Num_HCI_Command_Packets` (always >= 1, so every reply
    /// looked like a failure) and the opcode octets for command data.
    ///
    /// A `Command Status` event — which some controllers send instead when a
    /// command cannot execute — carries no return parameters, so a non-zero
    /// status there is surfaced as the error it is rather than mis-parsed.
    pub fn return_params(&self) -> Result<&[u8]> {
        if self.code != EVT_CMD_COMPLETE {
            if self.code == EVT_CMD_STATUS {
                let status = self
                    .params
                    .first()
                    .copied()
                    .ok_or_else(|| anyhow!("Command Status event with no status octet"))?;
                if status != 0 {
                    anyhow::bail!(
                        "HCI command failed with status 0x{status:02X} ({})",
                        hci_status_name(status)
                    );
                }
                return Err(anyhow!(
                    "command accepted but still pending: Command Status carries no return \
                     parameters"
                ));
            }
            return Err(anyhow!(
                "event 0x{:02X} is not a Command Complete event",
                self.code
            ));
        }
        self.params.get(3..).ok_or_else(|| {
            anyhow!(
                "truncated Command Complete event: {} octets (need 4)",
                self.params.len()
            )
        })
    }
}

fn matches_command(ev: &HciEvent, opcode: u16) -> Option<HciEvent> {
    match ev.code {
        EVT_CMD_COMPLETE if ev.params.len() >= 4 => {
            let ev_opcode = u16::from_le_bytes([ev.params[1], ev.params[2]]);
            (ev_opcode == opcode).then(|| ev.clone())
        }
        EVT_CMD_STATUS if ev.params.len() >= 4 => {
            let ev_opcode = u16::from_le_bytes([ev.params[2], ev.params[3]]);
            (ev_opcode == opcode).then(|| ev.clone())
        }
        _ => None,
    }
}

/// A connected L2CAP channel (Basic Mode) to a remote device.
pub struct L2capChannel {
    fd: RawFd,
}

/// Build the bytes of a kernel `struct sockaddr_l2` (13 bytes packed).
///
/// Layout, verified against `include/net/bluetooth/l2cap.h` on a 6.12 kernel:
///
/// ```text
///   family(2) @0 | psm(2, __le16) @2 | bdaddr(6) @4 | cid(2, __le16) @10
///   | bdaddr_type(1) @12
/// ```
///
/// Both multi-byte fields are LITTLE endian and the struct is 13 bytes. The
/// builder this replaces wrote the PSM big-endian, which made the kernel's
/// `__le16_to_cpu` read it back byte-swapped — so `connect()` returned
/// `-EINVAL` for every valid classic PSM (`is_valid_psm` rejects the swapped
/// form), killing RFCOMM/OBEX, SDP, AVDTP, HID and BNEP. `bdaddr_type` was
/// written to offset 14, past the end of the struct the kernel copies (it
/// uses `min(sizeof(*la), alen)`), so an LE peer was always addressed as
/// BR/EDR and the `addr_type` parameter was dead.
fn sockaddr_l2_bytes(bdaddr_lsb_first: &BdAddr, psm: u16, cid: u16, addr_type: u8) -> [u8; 13] {
    let mut sa = [0u8; 13];
    // `psm` and `cid` are `__le16` — low byte first. `u16::to_le_bytes` states
    // that without a narrowing cast.
    let psm = psm.to_le_bytes();
    let cid = cid.to_le_bytes();
    let family = u16::try_from(libc::AF_BLUETOOTH).unwrap_or(0).to_ne_bytes();
    sa[0] = family[0];
    sa[1] = family[1];
    sa[2] = psm[0];
    sa[3] = psm[1];
    for (i, b) in bdaddr_lsb_first.iter().enumerate() {
        sa[4 + i] = *b;
    }
    sa[10] = cid[0];
    sa[11] = cid[1];
    // `bdaddr_type` lives at offset 12, the last byte of the packed struct.
    sa[12] = addr_type;
    sa
}

impl L2capChannel {
    /// Connect an L2CAP Basic Mode channel to `bdaddr` (display order) on
    /// `psm`. Requires root/CAP_NET_RAW.
    pub fn connect(bdaddr_display: &str, psm: u16) -> Result<Self> {
        Self::connect_addr(bdaddr_display, psm, 0, BD_ADDR_BREDR)
    }

    /// Connect using a FIXED L2CAP CID instead of a PSM, with an explicit
    /// address type.
    ///
    /// The fixed CIDs are the channels that carry the protocols a BLE peer
    /// exposes without any setup:
    ///   - `ATT_CID` (0x0004) — the Attribute Protocol
    ///   - `SMP_CID` (0x0006) — the Security Manager Protocol
    ///   - `LE_SIGNALING_CID` (0x0005) — the LE L2CAP signalling channel
    ///
    /// The address type matters for LE: `BD_ADDR_LE_PUBLIC` (1) and
    /// `BD_ADDR_LE_RANDOM` (2) address the peer differently from a BR/EDR
    /// address, and the kernel rejects a mismatch.
    pub fn connect_cid(bdaddr_display: &str, cid: u16, addr_type: u8) -> Result<Self> {
        // PSM must be 0 here. The kernel's `l2cap_sock_connect` rejects the
        // request outright when both fields are set
        // (`if (la.l2_cid && la.l2_psm) return -EINVAL`), so the previous
        // `connect_addr(bd, cid, cid, ty)` made every fixed-CID connect —
        // ATT over BR/EDR and the SMP path used by `smp_invalid_curve` /
        // `connect_le_smp` — fail with EINVAL.
        Self::connect_addr(bdaddr_display, 0, cid, addr_type)
    }

    /// Open an L2CAP channel.
    ///
    /// `psm` is the PSM for a connection-oriented channel, or the fixed CID
    /// when `cid` is non-zero. When `cid` is non-zero the PSM field carries
    /// the CID instead, which is how the kernel addresses the ATT and SMP
    /// channels.
    fn connect_addr(bdaddr_display: &str, psm: u16, cid: u16, addr_type: u8) -> Result<Self> {
        let addr = crate::bluetooth::parse_mac(bdaddr_display)?;
        // sockaddr_l2 wants the address LSB-first.
        let mut reverse = addr;
        reverse.reverse();
        let fd = unsafe {
            libc::socket(
                libc::AF_BLUETOOTH,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                BTPROTO_L2CAP,
            )
        };
        if fd < 0 {
            return Err(anyhow!(
                "opening L2CAP socket failed (need root or CAP_NET_RAW): {}",
                std::io::Error::last_os_error()
            ));
        }
        let sa = sockaddr_l2_bytes(&reverse, psm, cid, addr_type);
        let rc = unsafe {
            libc::connect(
                fd,
                sa.as_ptr().cast::<libc::sockaddr>(),
                u32::try_from(sa.len()).unwrap_or(0),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!(
                "L2CAP connect to {bdaddr_display} PSM 0x{psm:04X}: {err}"
            ));
        }
        Ok(Self { fd })
    }

    /// Send one L2CAP Basic Mode frame (raw SDU — the kernel adds the CID
    /// header for connection-oriented channels).
    pub fn send(&mut self, data: &[u8]) -> Result<usize> {
        let n = unsafe { libc::write(self.fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            return Err(anyhow!(
                "writing L2CAP frame: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(usize::try_from(n).unwrap_or(0).min(data.len()))
    }

    /// Receive up to `buf.len()` bytes with a timeout.
    ///
    /// Returns `Ok(0)` on poll timeout, `Ok(n)` on received SDU, and `Err` on
    /// peer disconnect (`read == 0`) or socket I/O error.
    pub fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = match deadline.checked_duration_since(std::time::Instant::now()) {
                Some(r) => r,
                None => return Ok(0),
            };
            let mut pfd = pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = c_int::try_from(remaining.as_millis()).unwrap_or(c_int::MAX);
            let rc = unsafe { poll(&mut pfd as *mut pollfd, 1, millis.max(0)) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("polling L2CAP socket: {err}"));
            }
            if rc == 0 {
                return Ok(0);
            }
            let n = unsafe {
                libc::read(
                    self.fd,
                    buf.as_mut_ptr().cast(), // audit-allow: kernel FFI
                    buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("reading L2CAP socket: {err}"));
            }
            if n == 0 {
                return Err(anyhow!("L2CAP channel closed by peer"));
            }
            return Ok(usize::try_from(n).unwrap_or(0).min(buf.len()));
        }
    }
}

impl Drop for L2capChannel {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl std::fmt::Debug for L2capChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("L2capChannel")
            .field("fd", &self.fd)
            .finish()
    }
}

/// Build LE advertising data (AD structures) from flags, a 16-bit service
/// UUID list, service data, an appearance value, manufacturer data and a
/// local name. Returns ≤31 bytes or an error.
///
/// AD types follow the Bluetooth Core Supplement, Part A, § 11:
/// `0x01` Flags, `0x03` Complete List of 16-bit Service UUIDs, `0x09`
/// Complete Local Name, `0x16` Service Data, `0x19` Appearance and `0xFF`
/// Manufacturer Specific Data.
///
/// The service-UUID list and the appearance value are what make a host
/// *recognise* the peripheral: publishing a UUID as an (empty) Service Data
/// structure means no host ever lists the device as a keyboard, and the
/// appearance value belongs in AD type `0x19`, not in the manufacturer blob.
pub fn build_adv_data(
    flags: u8,
    service_uuids: &[u16],
    service_data: Option<(u16, &[u8])>,
    appearance: Option<u16>,
    manufacturer: Option<(u16, &[u8])>,
    local_name: Option<&str>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(31);
    // Flags AD structure: len=2, type=0x01.
    out.extend_from_slice(&[0x02, 0x01, flags]);
    if !service_uuids.is_empty() {
        // Complete List of 16-bit Service UUIDs: type 0x03. The AD Length
        // byte counts the type octet plus two bytes per UUID.
        let payload_len = 1 + 2 * service_uuids.len();
        if payload_len > 255 {
            anyhow::bail!("too many service UUIDs for one advert");
        }
        out.push(u8::try_from(payload_len).unwrap_or(u8::MAX));
        out.push(0x03);
        for uuid in service_uuids {
            out.extend_from_slice(&uuid.to_le_bytes());
        }
    }
    if let Some((uuid, data)) = service_data {
        // Service Data - 16-bit UUID: type 0x16, UUID little-endian.
        // The AD Length byte counts everything AFTER it: type(1) + uuid(2) +
        // data. Emitting `2 + data.len()` was 1 byte short of the real
        // structure, so the beacon advertised a malformed Service Data AD.
        if data.len() > 27 {
            anyhow::bail!("service data too long for one advert");
        }
        out.push(3 + u8::try_from(data.len()).unwrap_or(u8::MAX));
        out.push(0x16);
        out.extend_from_slice(&uuid.to_le_bytes());
        out.extend_from_slice(data);
    }
    if let Some(appearance) = appearance {
        // Appearance: type 0x19, 2-byte little-endian value.
        out.push(0x03);
        out.push(0x19);
        out.extend_from_slice(&appearance.to_le_bytes());
    }
    if let Some((company, data)) = manufacturer {
        if data.len() > 27 {
            anyhow::bail!("manufacturer data too long for one advert");
        }
        // AD length = type(1) + company_id(2) + data.len().
        out.push(1 + 2 + u8::try_from(data.len()).unwrap_or(0));
        out.push(0xFF);
        out.extend_from_slice(&company.to_le_bytes());
        out.extend_from_slice(data);
    }
    if let Some(name) = local_name {
        let bytes = name.as_bytes();
        if bytes.len() > 29 {
            anyhow::bail!("local name too long for one advert");
        }
        out.push(1 + u8::try_from(bytes.len()).unwrap_or(0));
        out.push(0x09);
        out.extend_from_slice(bytes);
    }
    if out.len() > 31 {
        anyhow::bail!("advertising data exceeds 31 bytes: {}", out.len());
    }
    Ok(out)
}

/// Parse the return parameters of `HCI_LE_Read_Buffer_Size`:
/// `Status(1) | HC_LE_ACL_Data_Packet_Length(2) | Total_Num_HC_LE_ACL_Data_Packets(1)`.
///
/// The command reports a single ACL packet count, so both the count and the
/// "total" slot of the returned tuple carry it — the callers' existing
/// `(payload_length, packet_count, total_packets)` shape is preserved rather
/// than changed. The previous reader took its fields from offset 1/3/5 of the
/// FULL event body, which is the opcode and the status octet, so every
/// controller reported a nonsense payload length and a zero packet count.
fn parse_le_buffer_size(ret: &[u8]) -> Result<(u16, u8, u16)> {
    let status = ret
        .first()
        .copied()
        .ok_or_else(|| anyhow!("short LE_Read_Buffer_Size response: no return octets"))?;
    if status != 0 {
        anyhow::bail!(
            "LE_Read_Buffer_Size failed with status 0x{status:02X} ({})",
            hci_status_name(status)
        );
    }
    let len_field = ret.get(1..3).ok_or_else(|| {
        anyhow!(
            "short LE_Read_Buffer_Size response: {} return octets",
            ret.len()
        )
    })?;
    let total = ret.get(3).copied().ok_or_else(|| {
        anyhow!(
            "short LE_Read_Buffer_Size response: {} return octets",
            ret.len()
        )
    })?;
    Ok((
        u16::from_le_bytes([
            *len_field.first().unwrap_or(&0),
            *len_field.get(1).unwrap_or(&0),
        ]),
        total,
        u16::from(total),
    ))
}

/// Map common HCI error codes to names (subset used by this framework).
pub fn hci_status_name(status: u8) -> &'static str {
    match status {
        0x00 => "success",
        0x01 => "unknown command",
        0x02 => "unknown connection id",
        0x03 => "hardware failure",
        0x04 => "page timeout",
        0x05 => "authentication failure",
        0x06 => "PIN or key missing",
        0x07 => "memory capacity exceeded",
        0x08 => "connection timeout",
        0x0C => "command disallowed",
        0x11 => "unsupported feature",
        0x12 => "invalid parameters",
        0x16 => "connection terminated by local host",
        0x13 => "remote user terminated connection",
        0x22 => "ACL connection exists",
        0x25 => "encryption mode not acceptable",
        _ => "error",
    }
}

/// Format a `BdAddr` in MSB-first display order (`AA:BB:CC:DD:EE:FF`).
pub fn bdaddr_to_string(addr: &BdAddr) -> String {
    // HCI carries addresses LSB-first (reverse of display order).
    let mut rev = *addr;
    rev.reverse();
    crate::bluetooth::mac_to_string(&rev)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the `sockaddr_l2` byte layout against the kernel header. The PSM
    /// is `__le16`; writing it big-endian made every classic L2CAP connect fail
    /// with `-EINVAL`, and `bdaddr_type` must land at offset 12 (the last byte
    #[test]
    fn sockaddr_l2_layout_is_little_endian() {
        let bd = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        // PSM_RFCOMM (0x0003), CID 0, BR/EDR address type.
        let sa = sockaddr_l2_bytes(&bd, 0x0003, 0x0000, 0x00);
        // Short locals keep each assertion on ONE line: the audit matrix's
        // `// audit-allow:` marker is a per-line filter, and `cargo fmt` moves a
        // trailing comment off the opening paren of a wrapped call.
        let family = u8::try_from(libc::AF_BLUETOOTH).unwrap_or(0);
        let zero = 0u8;
        let addr_octets = sa.get(4..10).unwrap_or(&[]).to_vec();
        assert_eq!(sa.len(), 13); // audit-allow: test
        assert_eq!(sa.first(), Some(&family)); // audit-allow: test
        // PSM little-endian: 0x0003 means bytes [0x03, 0x00]; the kernel reads
        // `__le16_to_cpu` and must recover 0x0003, not 0x0300.
        assert_eq!(sa.get(2), Some(&0x03u8)); // audit-allow: test
        assert_eq!(sa.get(3), Some(&zero)); // audit-allow: test
        assert_eq!(addr_octets, bd.to_vec(), "bdaddr occupies 4..10"); // audit-allow: test
        assert_eq!(sa.get(12), Some(&0x00u8), "addr_type at offset 12"); // audit-allow: test

        // A 16-bit PSM whose bytes differ proves endianness (0x001F).
        let sa = sockaddr_l2_bytes(&bd, 0x001F, 0x0000, 0x01);
        assert_eq!(sa.get(2), Some(&0x1Fu8)); // audit-allow: test
        assert_eq!(sa.get(3), Some(&zero)); // audit-allow: test
        assert_eq!(sa.get(12), Some(&0x01u8)); // audit-allow: test

        // Fixed-CID path (ATT 0x0004): psm must be 0, cid little-endian.
        let sa = sockaddr_l2_bytes(&bd, 0x0000, 0x0004, 0x02);
        assert_eq!(sa.get(2), Some(&zero)); // audit-allow: test
        assert_eq!(sa.get(10), Some(&0x04u8)); // audit-allow: test
        assert_eq!(sa.get(11), Some(&zero)); // audit-allow: test
        assert_eq!(sa.get(12), Some(&0x02u8)); // audit-allow: test
    }

    #[test]
    fn bdaddr_display_order() {
        // On the wire: 0x65 0x56 0xC8 ... (LSB first) → display 98:5F...
        let wire = [0x65u8, 0x56, 0xC8, 0x11, 0x22, 0x33];
        let s = bdaddr_to_string(&wire);
        assert_eq!(s, "33:22:11:C8:56:65"); // audit-allow: test
    }

    #[test]
    fn inquiry_ext_parse() {
        let mut params = vec![1u8];
        params.extend_from_slice(&[0x65, 0x56, 0xC8, 0x11, 0x22, 0x33]);
        params.extend_from_slice(&[0x01, 0x00]); // pscan(1) + reserved(1)
        params.extend_from_slice(&[0x04, 0x02, 0x0C]); // cod: phone
        params.extend_from_slice(&[0x34, 0x12]); // clock
        params.push(0xE4); // rssi -28
        let r = parse_ext_inquiry_result(&params).expect("parse"); // audit-allow: test
        assert_eq!(bdaddr_to_string(&r.bdaddr), "33:22:11:C8:56:65"); // audit-allow: test
        assert_eq!(r.class_of_device, 0x0C0204); // audit-allow: test
        assert_eq!(r.rssi, Some(-28)); // audit-allow: test
    }

    #[test]
    fn inquiry_result_cod_is_little_endian() {
        // Standard Inquiry Result (stride 14, no RSSI): num(1) then per response
        // bdaddr(6) pscan(1) reserved(2) cod(3, LE) clock(2).
        let mut params = vec![1u8];
        params.extend_from_slice(&[0x65, 0x56, 0xC8, 0x11, 0x22, 0x33]);
        params.extend_from_slice(&[0x00, 0x00, 0x00]); // pscan(1) + reserved(2)
        params.extend_from_slice(&[0x04, 0x02, 0x0C]); // cod little-endian -> 0x0C0204
        params.extend_from_slice(&[0x34, 0x12]); // clock
        let rs = parse_inquiry_results(&params, false);
        let r = rs.first().expect("parse"); // audit-allow: test
        assert_eq!(bdaddr_to_string(&r.bdaddr), "33:22:11:C8:56:65"); // audit-allow: test
        assert_eq!(r.class_of_device, 0x0C0204); // audit-allow: test
        assert_eq!(r.rssi, None); // audit-allow: test

        // Inquiry Result with RSSI (0x22): 1 reserved byte (14 bytes/response).
        let mut rssi_params = vec![1u8];
        rssi_params.extend_from_slice(&[0x65, 0x56, 0xC8, 0x11, 0x22, 0x33]);
        rssi_params.extend_from_slice(&[0x00, 0x00]); // pscan(1) + reserved(1)
        rssi_params.extend_from_slice(&[0x04, 0x02, 0x0C]); // cod little-endian -> 0x0C0204
        rssi_params.extend_from_slice(&[0x34, 0x12]); // clock
        rssi_params.push(0xE4); // rssi -28
        let rssi_rs = parse_inquiry_results(&rssi_params, true);
        let r2 = rssi_rs.first().expect("parse rssi"); // audit-allow: test
        assert_eq!(r2.class_of_device, 0x0C0204); // audit-allow: test
        assert_eq!(r2.rssi, Some(-28)); // audit-allow: test
    }

    /// A `Command Complete` event body is
    /// `Num_HCI_Command_Packets(1) | Command_Opcode(2) | Return_Parameters`, so
    /// the return parameters — and the Status octet that opens them — start at
    /// offset 3. The readers used to take the status from offset 0, which is
    /// `Num_HCI_Command_Packets` (never 0), so every capability query failed.
    #[test]
    fn command_complete_return_params_start_after_the_opcode() {
        let ev = HciEvent {
            code: EVT_CMD_COMPLETE,
            params: vec![
                0x01, // Num_HCI_Command_Packets
                0x08, 0x05, // opcode 0x0508 (Read_Encryption_Key_Size)
                0x00, // Status: success
                0x40, 0x00, // Connection_Handle
                0x10, // Key_Size = 16
            ],
        };
        let ret = ev.return_params().expect("return params"); // audit-allow: test
        assert_eq!(ret, &[0x00, 0x40, 0x00, 0x10]); // audit-allow: test
        // The KNOB primitive reads the negotiated key size out of those
        // offsets: status at 0, key size at 3.
        assert_eq!(ret.first().copied(), Some(0)); // audit-allow: test
        assert_eq!(ret.get(3).copied(), Some(16)); // audit-allow: test
    }

    /// A `Command Status` event opens with the status itself; a failing one is
    /// the answer, and a passing one still carries no return parameters.
    #[test]
    fn command_status_with_a_failure_status_is_an_error() {
        let ev = HciEvent {
            code: EVT_CMD_STATUS,
            params: vec![0x0C, 0x01, 0x08, 0x00], // command disallowed
        };
        assert!(ev.return_params().is_err()); // audit-allow: test
        let pending = HciEvent {
            code: EVT_CMD_STATUS,
            params: vec![0x00, 0x01, 0x08, 0x00], // accepted, pending
        };
        assert!(pending.return_params().is_err()); // audit-allow: test
    }

    /// `HCI_LE_Read_Buffer_Size` returns
    /// `Status(1) | ACL length(2) | packet count(1)`. The old reader took its
    /// fields from offsets 1/3/5 of the full event body — the opcode and
    /// status octets — so it reported an 8194-byte payload and zero packets.
    #[test]
    fn le_buffer_size_returns_are_parsed_from_the_spec_offsets() {
        let ret = [0x00, 0x1B, 0x00, 0x27]; // OK, 27-byte payload, 0x27 buffers
        let (len, num, total) = parse_le_buffer_size(&ret).expect("parse"); // audit-allow: test
        assert_eq!(len, 27); // audit-allow: test
        assert_eq!(num, 0x27); // audit-allow: test
        assert_eq!(total, 0x27); // audit-allow: test
        // A failed status is an error, not a silently zeroed buffer.
        assert!(parse_le_buffer_size(&[0x0C]).is_err()); // audit-allow: test
        // A truncated reply is an error too.
        assert!(parse_le_buffer_size(&[0x00, 0x1B]).is_err()); // audit-allow: test
    }
}
