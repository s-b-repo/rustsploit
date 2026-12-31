//! Minimal SDP client over L2CAP PSM 1 (Linux).
//!
//! Implements the SDP `ServiceSearchAttribute` transaction natively — no
//! `sdptool` dependency — so `classic_scan` can enumerate service records
//! (SPP/A2DP/HID/...) directly from the target.

use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};

use super::hci::BdAddr;

const BTPROTO_L2CAP: i32 = 0;
const PSM_SDP: u16 = 0x0001;

/// SDP PDU identifiers for the ServiceSearchAttribute transaction
/// (Bluetooth Core Spec Vol 3, Part B §4.7).
pub const SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST: u8 = 0x06;
pub const SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE: u8 = 0x07;
pub const SDP_PDU_ERROR_RESPONSE: u8 = 0x01;

/// Maximum nesting depth of SDP data elements. Real records nest a handful
/// of levels; a peer-supplied element nested ~10^4 deep previously recursed
/// until the stack overflowed.
pub const MAX_DATA_ELEMENT_DEPTH: usize = 32;

/// Bounds for a single `browse` walk: pages of continuations followed,
/// total reassembled AttributeLists bytes, and total records accepted.
pub const MAX_BROWSE_PAGES: usize = 128;
pub const MAX_BROWSE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_BROWSE_RECORDS: usize = 4096;

/// Bluetooth Base UUID low 96 bits (`0000xxxx-0000-1000-8000-00805F9B34FB`).
const BT_BASE_UUID_LOW96: u128 = 0x0000_1000_8000_0080_5f9b_34fb;
const BT_BASE_UUID_LOW96_MASK: u128 = (1u128 << 96) - 1;

/// Normalize a 128-bit Bluetooth Base UUID (`0000xxxx-0000-1000-8000-00805F9B34FB`)
/// to its 16-bit short form so profile checks match both 16-bit and 128-bit
/// encodings identically.
pub fn normalize_bt_uuid(u: u128) -> u128 {
    if (u & BT_BASE_UUID_LOW96_MASK) == BT_BASE_UUID_LOW96 {
        let short = u >> 96;
        if short <= u128::from(u16::MAX) {
            return short;
        }
    }
    u
}

/// Deadline for the L2CAP connect itself, so a silent peer cannot hang the
/// caller in `connect(2)` indefinitely.
pub const SDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Attribute IDs of interest.
pub const ATTR_SERVICE_CLASS_ID_LIST: u16 = 0x0001;
pub const ATTR_PROTOCOL_DESCRIPTOR_LIST: u16 = 0x0004;

/// SDP data element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdpData {
    Nil,
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Str(Vec<u8>),
    Uuid(u128),
    Seq(Vec<SdpData>),
    /// An SDP Alternative element (type index 17): holds alternative
    /// encodings of a value, typically alternative sequences. Kept distinct
    /// from `Seq` so UUID collection can recurse into it (8.15).
    Alt(Vec<SdpData>),
}

impl SdpData {
    /// The child elements of a sequence/alternative, when this is one.
    pub fn items(&self) -> Option<&[SdpData]> {
        match self {
            SdpData::Seq(items) | SdpData::Alt(items) => Some(items),
            _ => None,
        }
    }

    /// Collect UUIDs from a service-class list, recursing into nested
    /// sequences *and* Alternatives. Iterative so a hand-built deep value
    /// cannot overflow the stack here either.
    pub fn uuids(&self) -> Vec<u128> {
        let mut out: Vec<u128> = Vec::new();
        let mut stack: Vec<&SdpData> = vec![self];
        while let Some(elem) = stack.pop() {
            match elem {
                SdpData::Uuid(u) => out.push(*u),
                SdpData::Seq(items) | SdpData::Alt(items) => {
                    stack.extend(items.iter().rev());
                }
                _ => {}
            }
        }
        out
    }

    /// Extract the RFCOMM channel from a protocol-descriptor list.
    pub fn rfcomm_channel(&self) -> Option<u8> {
        // [[L2CAP(0x0100)], [RFCOMM(0x0003), channel]]
        if let Some(protocols) = self.items() {
            for protocol in protocols {
                if let Some(stack) = protocol.items() {
                    for (i, elem) in stack.iter().enumerate() {
                        if matches!(elem, SdpData::Uuid(u) if normalize_bt_uuid(*u) == 0x0003) {
                            return stack.get(i + 1).and_then(|ch| match ch {
                                SdpData::U8(c) => Some(*c),
                                _ => None,
                            });
                        }
                    }
                }
            }
        }
        None
    }

    /// True when the record advertises the HID profile (`0x1124`).
    pub fn is_hid(&self) -> bool {
        self.uuids().iter().any(|u| normalize_bt_uuid(*u) == 0x1124)
    }

    /// True when the record advertises A2DP (source, sink or the profile
    /// itself). `0x110C` is *A/V Remote Control Target* (AVRCP), not A2DP.
    pub fn is_a2dp(&self) -> bool {
        self.uuids()
            .iter()
            .any(|u| matches!(normalize_bt_uuid(*u), 0x110A | 0x110B | 0x110D))
    }

    /// True when the record advertises HFP (0x111E/0x111F) or HSP
    /// (0x1108/0x1112).
    pub fn is_handsfree(&self) -> bool {
        self.uuids()
            .iter()
            .any(|u| matches!(normalize_bt_uuid(*u), 0x111E | 0x111F | 0x1108 | 0x1112))
    }
}

/// Human-readable label for well-known profile UUIDs.
///
/// Values follow the Bluetooth SIG assigned-numbers service-class registry.
pub fn profile_name(u: u128) -> String {
    match normalize_bt_uuid(u) {
        0x1101 => "SPP (Serial Port)".into(),
        0x1104 => "OBEX Synchronization".into(),
        0x1105 => "OBEX Object Push".into(),
        0x1106 => "OBEX File Transfer".into(),
        0x1108 => "HSP Headset".into(),
        0x110A => "Audio Source (A2DP)".into(),
        0x110B => "Audio Sink (A2DP)".into(),
        0x110C => "A/V Remote Control Target (AVRCP)".into(),
        0x110D => "Advanced Audio Distribution (A2DP)".into(),
        0x110E => "A/V Remote Control (AVRCP)".into(),
        0x1112 => "Headset Audio Gateway (HSP)".into(),
        0x1115 => "PANU (Personal Area Network User)".into(),
        0x1116 => "NAP (Network Access Point)".into(),
        0x1117 => "GN (Group Network)".into(),
        0x111E => "Hands-Free (HFP)".into(),
        0x111F => "AG Hands-Free (HFP)".into(),
        0x1124 => "Human Interface Device (HID)".into(),
        0x112E => "Phonebook Access - PCE (PBAP)".into(),
        0x112F => "Phonebook Access - PSE (PBAP)".into(),
        0x1130 => "Phonebook Access (PBAP)".into(),
        0x1203 => "Generic Audio".into(),
        other => format!("0x{other:04X}"),
    }
}

/// One parsed SDP service record.
#[derive(Debug, Clone, Default)]
pub struct SdpRecord {
    pub uuids: Vec<u128>,
    pub rfcomm_channel: Option<u8>,
    pub hid: bool,
    pub a2dp: bool,
    pub handsfree: bool,
}

/// An L2CAP socket connection to the SDP server of a target.
pub struct SdpClient {
    fd: i32,
    /// Next transaction ID to stamp on a request. Responses are matched
    /// against the ID actually sent (8.14), and the ID advances per request
    /// so a delayed duplicate cannot be mistaken for the current reply.
    next_tid: u16,
}

impl SdpClient {
    /// Connect the L2CAP PSM 1 (SDP) channel to `bdaddr` (display order).
    pub fn connect(bdaddr_display: &str) -> Result<Self> {
        let addr = super::parse_mac(bdaddr_display)?;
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
        // sockaddr_l2 — see `hci.rs::connect_addr` for the layout rationale.
        // family(2) | psm(2, LE) | bdaddr(6) | cid(2, LE) | bdaddr_type(1) = 13
        // bytes. PSM is LITTLE endian (it was written big-endian, which made
        // every SDP connect fail with -EINVAL once the kernel byte-swapped it).
        let mut sa = [0u8; 13];
        let fam = u16::try_from(libc::AF_BLUETOOTH)
            .map_err(|e| anyhow!("AF_BLUETOOTH out of u16 range: {e}"))?
            .to_ne_bytes();
        sa[0] = fam[0];
        sa[1] = fam[1];
        let [psm_lo, psm_hi] = PSM_SDP.to_le_bytes();
        sa[2] = psm_lo;
        sa[3] = psm_hi;
        for (i, b) in reverse.iter().enumerate() {
            sa[4 + i] = *b;
        }
        // Bounded connect (8.14): a blocking connect to a silent peer would
        // hang until the kernel's own timeout. Go non-blocking, poll for
        // completion up to SDP_CONNECT_TIMEOUT, then restore blocking mode
        // (browse() layers its own poll deadlines + SO_*TIMEO backstops).
        if let Err(e) = set_nonblocking(fd, true) {
            unsafe { libc::close(fd) };
            return Err(anyhow!(
                "setting SDP socket non-blocking for {bdaddr_display}: {e}"
            ));
        }
        let rc = unsafe {
            libc::connect(
                fd,
                sa.as_ptr().cast::<libc::sockaddr>(),
                u32::try_from(sa.len()).unwrap_or(0),
            )
        };
        if rc != 0 {
            let connect_err = std::io::Error::last_os_error();
            let aborted = match connect_err.raw_os_error() {
                Some(code) if code == libc::EINPROGRESS => {
                    finish_connect(fd, bdaddr_display, SDP_CONNECT_TIMEOUT)
                }
                _ => Err(anyhow!(
                    "L2CAP connect to {bdaddr_display} PSM 1 (SDP): {connect_err}"
                )),
            };
            if let Err(e) = aborted {
                unsafe { libc::close(fd) };
                return Err(e);
            }
        }
        if let Err(e) = set_nonblocking(fd, false) {
            unsafe { libc::close(fd) };
            return Err(anyhow!(
                "restoring blocking mode on SDP socket to {bdaddr_display}: {e}"
            ));
        }
        if let Err(e) = set_socket_timeouts(fd, SDP_CONNECT_TIMEOUT) {
            unsafe { libc::close(fd) };
            return Err(e);
        }
        Ok(Self { fd, next_tid: 1 })
    }

    /// Run a full `ServiceSearchAttribute` for the public browse root and
    /// parse every returned record.
    ///
    /// Follows the peer's continuation state until it reports completion,
    /// concatenating raw `AttributeLists` byte chunks across pages before
    /// decoding the outer sequence (Core Spec Vol 3, Part B §4.7.2).
    pub fn browse(&mut self, timeout: Duration) -> Result<Vec<SdpRecord>> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("SDP browse timeout overflow"))?;
        set_socket_timeouts(self.fd, timeout)?;
        let mut raw_lists: Vec<u8> = Vec::new();
        let mut continuation: Vec<u8> = Vec::new();
        let mut first_page = true;
        for _page in 0..MAX_BROWSE_PAGES {
            let tid = self.next_tid;
            self.next_tid = self.next_tid.wrapping_add(1);
            if self.next_tid == 0 {
                self.next_tid = 1;
            }
            let req = if first_page {
                build_search_attribute_request(tid, None)
            } else {
                build_search_attribute_request(tid, Some(&continuation))
            };
            first_page = false;
            self.send_pdu(&req, deadline)?;
            let resp = self.recv_pdu(deadline, tid)?;
            let (chunk, next_continuation) = parse_sdp_response_chunk(&resp)?;
            let total_bytes = raw_lists
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| anyhow!("SDP response byte count overflow"))?;
            if total_bytes > MAX_BROWSE_BYTES {
                return Err(anyhow!(
                    "SDP peer returned more than {MAX_BROWSE_BYTES} bytes of attributes; refusing unbounded browse"
                ));
            }
            raw_lists.extend_from_slice(&chunk);
            if next_continuation.is_empty() {
                let records = parse_attribute_lists(&raw_lists)?;
                if records.len() > MAX_BROWSE_RECORDS {
                    return Err(anyhow!(
                        "SDP peer returned more than {MAX_BROWSE_RECORDS} records; refusing unbounded browse"
                    ));
                }
                return Ok(records);
            }
            if next_continuation == continuation {
                return Err(anyhow!(
                    "SDP peer repeated its continuation token; aborting browse instead of looping"
                ));
            }
            continuation = next_continuation;
        }
        Err(anyhow!(
            "SDP browse exceeded {MAX_BROWSE_PAGES} continuation pages with more records pending"
        ))
    }

    fn send_pdu(&mut self, pdu: &[u8], deadline: Instant) -> Result<()> {
        let mut off = 0usize;
        while off < pdu.len() {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| anyhow!("SDP write timed out"))?;
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, poll_timeout_ms(remaining)) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(anyhow!("polling SDP socket for write: {err}"));
            }
            if rc == 0 {
                return Err(anyhow!("SDP write timed out"));
            }
            let chunk = match pdu.get(off..) {
                Some(c) => c,
                None => return Err(anyhow!("SDP write offset {off} beyond PDU")),
            };
            let n =
                unsafe { libc::write(self.fd, chunk.as_ptr() as *const libc::c_void, chunk.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                match err.kind() {
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock => {
                        continue;
                    }
                    _ => return Err(anyhow!("writing SDP PDU: {err}")),
                }
            }
            if n == 0 {
                return Err(anyhow!("SDP connection closed during write"));
            }
            off = off
                .checked_add(usize::try_from(n).unwrap_or(0))
                .ok_or_else(|| anyhow!("SDP write offset overflow"))?;
        }
        Ok(())
    }

    fn recv_pdu(&mut self, deadline: Instant, expected_tid: u16) -> Result<Vec<u8>> {
        // AF_BLUETOOTH SOCK_SEQPACKET is message-oriented: each read(2)
        // dequeues one full L2CAP SDU and discards unread trailing bytes.
        // Read the entire SDP PDU (5-byte header + up to u16::MAX parameter
        // bytes) in a single syscall.
        let mut packet = vec![0u8; 5 + usize::from(u16::MAX)];
        let n = read_packet_timeout(self.fd, &mut packet, deadline)?;
        if n > packet.len() {
            return Err(anyhow!(
                "SDP response datagram ({n} bytes) exceeded maximum PDU size ({})",
                packet.len()
            ));
        }
        let pdu = packet
            .get(..n)
            .ok_or_else(|| anyhow!("SDP response read size {n} out of range"))?;
        validate_sdp_response_header(pdu, expected_tid)?;
        let len_bytes = pdu
            .get(3..5)
            .ok_or_else(|| anyhow!("SDP response missing parameter length"))?;
        let param_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
        let expected_total = 5usize
            .checked_add(param_len)
            .ok_or_else(|| anyhow!("SDP response total length overflow"))?;
        if n != expected_total {
            return Err(anyhow!(
                "SDP response length mismatch: header declares {expected_total} bytes, got {n}"
            ));
        }
        Ok(pdu.to_vec())
    }
}

impl Drop for SdpClient {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl std::fmt::Debug for SdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SdpClient").field("fd", &self.fd).finish()
    }
}

/// Clamp a poll duration to `i32` milliseconds instead of wrapping.
fn poll_timeout_ms(remaining: Duration) -> i32 {
    i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX)
}

fn set_nonblocking(fd: i32, nonblocking: bool) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(anyhow!(
            "fcntl(F_GETFL) on SDP socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    let new_flags = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, new_flags) };
    if rc < 0 {
        return Err(anyhow!(
            "fcntl(F_SETFL) on SDP socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Wait for an in-progress non-blocking connect to settle, bounded by
/// `timeout`, and surface the kernel's SO_ERROR if it failed.
fn finish_connect(fd: i32, bdaddr_display: &str, timeout: Duration) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| anyhow!("SDP connect timeout overflow"))?;
    loop {
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(r) => r,
            None => {
                return Err(anyhow!(
                    "L2CAP connect to {bdaddr_display} PSM 1 (SDP) timed out"
                ));
            }
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, poll_timeout_ms(remaining)) };
        if rc > 0 {
            break;
        }
        if rc == 0 {
            return Err(anyhow!(
                "L2CAP connect to {bdaddr_display} PSM 1 (SDP) timed out"
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(anyhow!("polling SDP connect to {bdaddr_display}: {err}"));
        }
    }
    let mut so_error: libc::c_int = 0;
    let mut so_len = u32::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(0);
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut so_error as *mut libc::c_int as *mut libc::c_void,
            &mut so_len,
        )
    };
    if rc != 0 {
        return Err(anyhow!(
            "getsockopt(SO_ERROR) after SDP connect to {bdaddr_display}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if so_error != 0 {
        return Err(anyhow!(
            "L2CAP connect to {bdaddr_display} PSM 1 (SDP): {}",
            std::io::Error::from_raw_os_error(so_error)
        ));
    }
    Ok(())
}

/// SO_RCVTIMEO/SO_SNDTIMEO backstop so no single read/write can outlive the
/// caller's deadline even if a poll loop is bypassed.
fn set_socket_timeouts(fd: i32, timeout: Duration) -> Result<()> {
    let tv_sec: libc::time_t = match libc::time_t::try_from(timeout.as_secs()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("SDP timeout {timeout:?} overflows time_t seconds ({e}); clamping");
            libc::time_t::MAX
        }
    };
    let tv_usec: libc::suseconds_t = match libc::suseconds_t::try_from(timeout.subsec_micros()) {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("SDP timeout {timeout:?} overflows suseconds_t ({e}); clamping");
            0
        }
    };
    let tv = libc::timeval { tv_sec, tv_usec };
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                &tv as *const libc::timeval as *const libc::c_void,
                u32::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(0),
            )
        };
        if rc != 0 {
            return Err(anyhow!(
                "setting SDP socket timeout: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Validate the fixed 5-byte SDP response header: PDU-ID must be the
/// ServiceSearchAttributeResponse (an ErrorResponse or any other PDU is
/// rejected with its bytes surfaced) and the transaction ID must echo the
/// request that was sent.
fn validate_sdp_response_header(pdu: &[u8], expected_tid: u16) -> Result<()> {
    if pdu.len() < 5 {
        return Err(anyhow!(
            "SDP response too short for PDU header: {} bytes",
            pdu.len()
        ));
    }
    let pdu_id = match pdu.first() {
        Some(id) => *id,
        None => return Err(anyhow!("SDP response missing PDU-ID")),
    };
    if pdu_id == SDP_PDU_ERROR_RESPONSE {
        let shown: Vec<u8> = pdu.iter().copied().take(16).collect();
        return Err(anyhow!("SDP peer returned ErrorResponse: {shown:02X?}"));
    }
    if pdu_id != SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE {
        return Err(anyhow!(
            "unexpected SDP response PDU-ID 0x{pdu_id:02X} (expected 0x{:02X})",
            SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE
        ));
    }
    let tid_bytes = match pdu.get(1..3) {
        Some(b) => b,
        None => return Err(anyhow!("SDP response missing transaction ID")),
    };
    let tid = u16::from_be_bytes([tid_bytes[0], tid_bytes[1]]);
    if tid != expected_tid {
        return Err(anyhow!(
            "SDP response transaction-ID 0x{tid:04X} does not match request 0x{expected_tid:04X}"
        ));
    }
    Ok(())
}

/// Read one complete L2CAP SDU from a `SOCK_SEQPACKET` socket, bounded by
/// `deadline`. Uses `MSG_TRUNC` so an oversized peer datagram is detected
/// rather than silently truncated.
fn read_packet_timeout(fd: i32, buf: &mut [u8], deadline: Instant) -> Result<usize> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| anyhow!("SDP response timed out"))?;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, poll_timeout_ms(remaining)) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("polling SDP socket: {err}"));
        }
        if rc == 0 {
            return Err(anyhow!("SDP poll timed out"));
        }
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_TRUNC,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("reading SDP socket: {err}"));
        }
        if n == 0 {
            return Err(anyhow!("SDP connection closed"));
        }
        return usize::try_from(n).map_err(|e| anyhow!("negative SDP recv length: {e}"));
    }
}

/// Build a `ServiceSearchAttributeRequest` (PDU 0x06) against the public
/// browse group, requesting all attributes (`0x0000..=0xFFFF`).
///
/// Core Spec Vol 3, Part B §4.7.1 parameter layout:
///   ServiceSearchPattern      — Data Element Sequence holding PublicBrowseRoot UUID
///   MaximumAttributeByteCount — raw u16 BE (no Data Element header)
///   AttributeIDList           — Data Element Sequence holding one u32 range `0x0000FFFF`
///   ContinuationState         — raw `[len, bytes..]` (`0x00` on initial request)
pub fn build_service_search_attribute_request() -> Vec<u8> {
    build_search_attribute_request(1, None)
}

/// The parameter block shared by the initial and continuation requests
/// (excluding `ContinuationState`).
fn service_search_params() -> Vec<u8> {
    let mut params: Vec<u8> = Vec::new();

    // ServiceSearchPattern: Data Element Sequence (type 6, size index 5 = 1-byte len)
    // containing one 128-bit UUID (type 3, size index 4 = 16 bytes -> 0x1C).
    let mut pattern = Vec::with_capacity(17);
    pattern.push((3 << 3) | 4); // UUID, 16 octets
    pattern.extend_from_slice(&uuid128_bytes(0x0000_1002)); // PublicBrowseRoot
    params.push((6 << 3) | 5); // Sequence, 1-byte length
    params.push(u8::try_from(pattern.len()).unwrap_or(0));
    params.extend_from_slice(&pattern);

    // MaximumAttributeByteCount: raw big-endian u16 (not a Data Element).
    params.extend_from_slice(&u16::MAX.to_be_bytes());

    // AttributeIDList: Data Element Sequence (type 6, size index 5) holding one
    // 32-bit unsigned integer attribute range (type 1, size index 2 = 4 bytes -> 0x0A):
    // upper 16 bits = start (0x0000), lower 16 bits = end (0xFFFF).
    let mut ranges = Vec::with_capacity(5);
    ranges.push((1 << 3) | 2); // Uint32
    ranges.extend_from_slice(&0x0000_FFFFu32.to_be_bytes());
    params.push((6 << 3) | 5); // Sequence, 1-byte length
    params.push(u8::try_from(ranges.len()).unwrap_or(0));
    params.extend_from_slice(&ranges);

    params
}

/// Encode raw SDP `ContinuationState` (`count(1) | info(count)` per Core Spec
/// Vol 3, Part B §4.3). Count is at most 16 bytes in the spec; longer tokens
/// are clamped to 16 bytes with a warning rather than truncated silently.
fn encode_continuation(params: &mut Vec<u8>, continuation: &[u8]) {
    let slice = if continuation.len() > 16 {
        tracing::warn!(
            "SDP continuation state of {} bytes exceeds the 16-byte spec ceiling; clamping",
            continuation.len()
        );
        continuation.get(..16).unwrap_or(continuation)
    } else {
        continuation
    };
    params.push(u8::try_from(slice.len()).unwrap_or(16));
    params.extend_from_slice(slice);
}

fn build_search_attribute_request(tid: u16, continuation: Option<&[u8]>) -> Vec<u8> {
    let mut params = service_search_params();
    encode_continuation(&mut params, continuation.unwrap_or(&[]));
    if params.len() > usize::from(u16::MAX) {
        tracing::error!(
            "SDP request params of {} bytes exceed the u16 PDU length; truncating",
            params.len()
        );
        params.truncate(usize::from(u16::MAX));
    }
    let mut pdu = Vec::with_capacity(5 + params.len());
    pdu.push(SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST);
    pdu.extend_from_slice(&tid.to_be_bytes());
    let params_len = u16::try_from(params.len()).unwrap_or(u16::MAX);
    pdu.extend_from_slice(&params_len.to_be_bytes());
    pdu.extend_from_slice(&params);
    pdu
}

/// Build a `ServiceSearchAttributeRequest` carrying a continuation state.
pub fn build_service_search_attribute_request_continued(continuation: &[u8]) -> Vec<u8> {
    build_search_attribute_request(1, Some(continuation))
}

fn uuid128_bytes(short: u16) -> [u8; 16] {
    let full = (u128::from(short) << 96) | BT_BASE_UUID_LOW96;
    full.to_be_bytes()
}

/// Parse a complete single-PDU `ServiceSearchAttributeResponse` into records.
///
/// Use [`parse_sdp_response_chunk`] + [`parse_attribute_lists`] (or
/// [`SdpClient::browse`]) when reassembling multi-page continuation responses.
pub fn parse_sdp_response(pdu: &[u8]) -> Result<Vec<SdpRecord>> {
    let (records, continuation) = parse_sdp_response_full(pdu)?;
    if !continuation.is_empty() {
        tracing::debug!(
            "SDP response truncated: {} continuation bytes not followed by parse_sdp_response; use parse_sdp_response_chunk or SdpClient::browse",
            continuation.len()
        );
    }
    Ok(records)
}

/// Extract the raw `AttributeLists` chunk and raw `ContinuationState` bytes
/// from a `ServiceSearchAttributeResponse` PDU (Core Spec Vol 3, Part B §4.7.2).
///
/// Layout of `params`:
///   `AttributeListsByteCount(2 BE) | AttributeLists(count) | ContLen(1) | ContInfo(ContLen)`
pub fn parse_sdp_response_chunk(pdu: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if pdu.len() < 5 {
        return Err(anyhow!(
            "SDP response too short for PDU header: {} bytes",
            pdu.len()
        ));
    }
    let pdu_id = match pdu.first() {
        Some(id) => *id,
        None => return Err(anyhow!("SDP response missing PDU-ID")),
    };
    if pdu_id != SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE {
        return Err(anyhow!(
            "unexpected SDP response PDU-ID 0x{pdu_id:02X} (expected 0x{:02X})",
            SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE
        ));
    }
    let len_bytes = match pdu.get(3..5) {
        Some(b) => b,
        None => return Err(anyhow!("SDP response missing param length")),
    };
    let param_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
    let params_end = 5usize
        .checked_add(param_len)
        .ok_or_else(|| anyhow!("SDP response param length overflow"))?;
    let params = pdu
        .get(5..params_end)
        .ok_or_else(|| anyhow!("SDP response params truncated"))?;
    if params.len() < 3 {
        return Err(anyhow!(
            "SDP response params too short for AttributeListsByteCount + ContinuationState: {} bytes",
            params.len()
        ));
    }

    let attr_byte_count = usize::from(u16::from_be_bytes([params[0], params[1]]));
    let attr_end = 2usize
        .checked_add(attr_byte_count)
        .ok_or_else(|| anyhow!("SDP AttributeListsByteCount overflow"))?;
    let attr_chunk = params
        .get(2..attr_end)
        .ok_or_else(|| {
            anyhow!(
                "SDP AttributeLists truncated: declares {attr_byte_count} bytes, have {}",
                params.len().saturating_sub(2)
            )
        })?
        .to_vec();

    let cont_len = usize::from(
        *params
            .get(attr_end)
            .ok_or_else(|| anyhow!("SDP response missing ContinuationState length octet"))?,
    );
    if cont_len > 16 {
        return Err(anyhow!(
            "SDP ContinuationState length {cont_len} exceeds spec maximum of 16 bytes"
        ));
    }
    let cont_start = attr_end
        .checked_add(1)
        .ok_or_else(|| anyhow!("SDP ContinuationState offset overflow"))?;
    let cont_end = cont_start
        .checked_add(cont_len)
        .ok_or_else(|| anyhow!("SDP ContinuationState length overflow"))?;
    let continuation = params
        .get(cont_start..cont_end)
        .ok_or_else(|| {
            anyhow!(
                "SDP ContinuationState truncated: declares {cont_len} bytes, have {}",
                params.len().saturating_sub(cont_start)
            )
        })?
        .to_vec();
    if cont_end != params.len() {
        return Err(anyhow!(
            "SDP response has {} trailing bytes after ContinuationState",
            params.len().saturating_sub(cont_end)
        ));
    }
    Ok((attr_chunk, continuation))
}

/// Decode a fully reassembled `AttributeLists` Data Element Sequence into
/// [`SdpRecord`] entries.
pub fn parse_attribute_lists(attr_lists_bytes: &[u8]) -> Result<Vec<SdpRecord>> {
    if attr_lists_bytes.is_empty() {
        return Ok(Vec::new());
    }
    let (lists_element, _consumed) = split_data_element(attr_lists_bytes)?;
    let lists = parse_data_element(lists_element)?;

    let mut records = Vec::new();
    if let Some(record_elems) = lists.items() {
        for elem in record_elems {
            if let Some(attrs) = elem.items() {
                let mut record = SdpRecord::default();
                let mut i = 0usize;
                while i + 1 < attrs.len() {
                    let attr_id = match attrs.get(i) {
                        Some(SdpData::U16(v)) => *v,
                        _ => {
                            i += 2;
                            continue;
                        }
                    };
                    if let Some(value) = attrs.get(i + 1) {
                        match attr_id {
                            ATTR_SERVICE_CLASS_ID_LIST => record.uuids.extend(value.uuids()),
                            ATTR_PROTOCOL_DESCRIPTOR_LIST => {
                                record.rfcomm_channel = value.rfcomm_channel()
                            }
                            _ => {}
                        }
                    }
                    i += 2;
                }
                let class_list = SdpData::Seq(
                    record
                        .uuids
                        .clone()
                        .into_iter()
                        .map(SdpData::Uuid)
                        .collect(),
                );
                record.hid = class_list.is_hid();
                record.a2dp = class_list.is_a2dp();
                record.handsfree = class_list.is_handsfree();
                if !record.uuids.is_empty() {
                    records.push(record);
                }
            }
        }
    }
    Ok(records)
}

/// Parse a `ServiceSearchAttributeResponse`, returning the records and the
/// raw continuation state (empty when the peer sent everything).
pub fn parse_sdp_response_full(pdu: &[u8]) -> Result<(Vec<SdpRecord>, Vec<u8>)> {
    let (attr_chunk, continuation) = parse_sdp_response_chunk(pdu)?;
    let records = parse_attribute_lists(&attr_chunk)?;
    Ok((records, continuation))
}

/// The payload length and additional-size-field length of the element at the
/// front of `data` (Core Spec Vol 3, Part B §3.2–3.3, Tables 3.1 & 3.2).
///
/// Header byte: `type_descriptor(5) | size_index(3)`.
///
/// Size index (Table 3.2):
///   0   1 octet (except Nil type 0 which is 0 octets)
///   1   2 octets
///   2   4 octets
///   3   8 octets
///   4   16 octets
///   5   length in next 1 octet (u8)
///   6   length in next 2 octets (u16 BE)
///   7   length in next 4 octets (u32 BE)
fn element_payload_len(data: &[u8]) -> Result<(usize, usize)> {
    let (&header, rest) = data
        .split_first()
        .ok_or_else(|| anyhow!("empty data element"))?;
    let type_index = (header >> 3) & 0x1F;
    let size_index = header & 0x07;

    if type_index > 8 {
        return Err(anyhow!("invalid SDP type descriptor {type_index}"));
    }

    match size_index {
        0 => {
            if type_index == 0 {
                Ok((0, 0))
            } else {
                Ok((1, 0))
            }
        }
        1 => Ok((2, 0)),
        2 => Ok((4, 0)),
        3 => Ok((8, 0)),
        4 => Ok((16, 0)),
        5 => {
            let n = usize::from(
                *rest
                    .first()
                    .ok_or_else(|| anyhow!("SDP 8-bit size byte missing"))?,
            );
            Ok((n, 1))
        }
        6 => {
            let b = rest
                .get(..2)
                .ok_or_else(|| anyhow!("SDP 16-bit size truncated"))?;
            Ok((usize::from(u16::from_be_bytes([b[0], b[1]])), 2))
        }
        7 => {
            let b = rest
                .get(..4)
                .ok_or_else(|| anyhow!("SDP 32-bit size truncated"))?;
            let n = usize_from_u32(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))?;
            Ok((n, 4))
        }
        other => Err(anyhow!("invalid SDP size index {other}")),
    }
}

/// Split one data element off the front of `data`.
///
/// Returns the element (header included) and how many bytes of `data` it
/// consumed.
fn split_data_element(data: &[u8]) -> Result<(&[u8], usize)> {
    let (len, header_len) = element_payload_len(data)?;
    let total = 1usize
        .checked_add(header_len)
        .and_then(|n| n.checked_add(len))
        .ok_or_else(|| anyhow!("SDP element size overflow"))?;
    let element = data.get(..total).ok_or_else(|| {
        anyhow!(
            "SDP element truncated: need {total} bytes, have {}",
            data.len()
        )
    })?;
    Ok((element, total))
}

/// Guarded narrowing of a peer-supplied length.
fn usize_from_u32(v: u32) -> Result<usize> {
    match usize::try_from(v) {
        Ok(n) => Ok(n),
        Err(e) => Err(anyhow!("SDP size {v} overflows usize: {e}")),
    }
}

/// Parse one SDP data element per Bluetooth Core Spec Vol 3, Part B §3.2–3.3.
///
/// Type descriptors (Table 3.1):
///   0  Nil
///   1  Unsigned integer (1/2/4/8/16 octets)
///   2  Signed integer (1/2/4/8/16 octets)
///   3  UUID (2/4/16 octets)
///   4  Text string (size index 5/6/7)
///   5  Boolean (1 octet)
///   6  Data element sequence (size index 5/6/7)
///   7  Data element alternative (size index 5/6/7)
///   8  URL (size index 5/6/7)
pub fn parse_data_element(data: &[u8]) -> Result<SdpData> {
    parse_data_element_at_depth(data, 0)
}

fn parse_data_element_at_depth(data: &[u8], depth: usize) -> Result<SdpData> {
    if depth > MAX_DATA_ELEMENT_DEPTH {
        return Err(anyhow!(
            "SDP data element nesting exceeds {MAX_DATA_ELEMENT_DEPTH}"
        ));
    }
    let (&header, rest) = data
        .split_first()
        .ok_or_else(|| anyhow!("empty data element"))?;
    let type_index = (header >> 3) & 0x1F;
    let size_index = header & 0x07;

    let (len, header_len) = element_payload_len(data)?;
    let body_end = header_len
        .checked_add(len)
        .ok_or_else(|| anyhow!("SDP element body size overflow"))?;

    let body = rest.get(header_len..body_end).ok_or_else(|| {
        anyhow!(
            "SDP element truncated: need {len}, have {}",
            rest.len().saturating_sub(header_len)
        )
    })?;

    Ok(match type_index {
        0 => {
            if size_index != 0 {
                return Err(anyhow!(
                    "SDP Nil element requires size index 0, got {size_index}"
                ));
            }
            SdpData::Nil
        }
        1 | 2 => match size_index {
            0 => SdpData::U8(read_be_u8(body)?),
            1 => SdpData::U16(read_be_u16(body)?),
            2 => SdpData::U32(read_be_u32(body)?),
            3 => SdpData::U64(read_be_u64(body)?),
            4 => SdpData::U128(read_be_u128(body)?),
            _ => {
                return Err(anyhow!(
                    "SDP integer type {type_index} has invalid size index {size_index}"
                ));
            }
        },
        3 => SdpData::Uuid(match size_index {
            1 => u128::from(read_be_u16(body)?),
            2 => u128::from(read_be_u32(body)?),
            4 => read_be_u128(body)?,
            _ => {
                return Err(anyhow!(
                    "SDP UUID element has invalid size index {size_index}"
                ));
            }
        }),
        4 | 8 => {
            if size_index < 5 {
                return Err(anyhow!(
                    "SDP string/URL type {type_index} requires size index 5..=7, got {size_index}"
                ));
            }
            SdpData::Str(body.to_vec())
        }
        5 => {
            if size_index != 0 {
                return Err(anyhow!(
                    "SDP Boolean element requires size index 0, got {size_index}"
                ));
            }
            SdpData::U8(read_be_u8(body)?)
        }
        6 => {
            if size_index < 5 {
                return Err(anyhow!(
                    "SDP Sequence element requires size index 5..=7, got {size_index}"
                ));
            }
            SdpData::Seq(parse_element_list(body, depth)?)
        }
        7 => {
            if size_index < 5 {
                return Err(anyhow!(
                    "SDP Alternative element requires size index 5..=7, got {size_index}"
                ));
            }
            SdpData::Alt(parse_element_list(body, depth)?)
        }
        other => return Err(anyhow!("invalid SDP type descriptor {other}")),
    })
}

/// Parse the concatenated child elements of a sequence/alternative body.
fn parse_element_list(body: &[u8], depth: usize) -> Result<Vec<SdpData>> {
    let mut items = Vec::new();
    let mut off = 0usize;
    while off < body.len() {
        let slice = match body.get(off..) {
            Some(s) => s,
            None => return Err(anyhow!("SDP element offset {off} beyond body")),
        };
        let elem = parse_data_element_at_depth(slice, depth + 1)?;
        let used = element_size(slice)?;
        if used == 0 {
            return Err(anyhow!("SDP element of zero size at offset {off}"));
        }
        items.push(elem);
        off = off
            .checked_add(used)
            .ok_or_else(|| anyhow!("SDP element list offset overflow"))?;
    }
    Ok(items)
}

/// Total encoded size (header + payload) of the element starting at `data`.
pub fn element_size(data: &[u8]) -> Result<usize> {
    if data.is_empty() {
        return Err(anyhow!("empty element"));
    }
    let (len, header_len) = element_payload_len(data)?;
    1usize
        .checked_add(header_len)
        .and_then(|n| n.checked_add(len))
        .ok_or_else(|| anyhow!("SDP element size overflow"))
}

fn read_be_u8(b: &[u8]) -> Result<u8> {
    match b.first() {
        Some(v) => Ok(*v),
        None => Err(anyhow!("u8 truncated")),
    }
}

fn read_be_u16(b: &[u8]) -> Result<u16> {
    if b.len() < 2 {
        return Err(anyhow!("u16 truncated"));
    }
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_be_u64(b: &[u8]) -> Result<u64> {
    if b.len() < 8 {
        return Err(anyhow!("need 8 bytes for a u64, have {}", b.len()));
    }
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[..8]);
    Ok(u64::from_be_bytes(v))
}

fn read_be_u32(b: &[u8]) -> Result<u32> {
    if b.len() < 4 {
        return Err(anyhow!("u32 truncated"));
    }
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_be_u128(b: &[u8]) -> Result<u128> {
    if b.len() < 16 {
        return Err(anyhow!("u128 truncated"));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&b[..16]);
    Ok(u128::from_be_bytes(out))
}

/// Unused in hot paths but exported for probe modules building raw SDP.
pub fn bdaddr_for_socket(mac_display: &str) -> Result<BdAddr> {
    let mut addr = super::parse_mac(mac_display)?;
    addr.reverse();
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Core Spec Vol 3 Part B header byte: `(type_desc << 3) | size_index`.
    const fn de(type_desc: u8, size_index: u8) -> u8 {
        (type_desc << 3) | (size_index & 0x07)
    }

    #[test]
    fn parses_u16_element() {
        // Uint (type 1), 2 octets (size index 1) -> header 0x09.
        let data = [de(1, 1), 0x01, 0x02];
        let parsed = parse_data_element(&data).expect("parse"); // audit-allow: test
        assert_eq!(parsed, SdpData::U16(0x0102)); // audit-allow: test
        assert_eq!(element_size(&data).expect("size"), 3); // audit-allow: test
    }

    #[test]
    fn parses_u8_element() {
        // Uint (type 1), 1 octet (size index 0) -> header 0x08.
        let data = [de(1, 0), 0x07];
        assert_eq!(parse_data_element(&data).expect("parse"), SdpData::U8(7)); // audit-allow: test
        assert_eq!(element_size(&data).expect("size"), 2); // audit-allow: test
    }

    #[test]
    fn parses_u32_element() {
        // Uint (type 1), 4 octets (size index 2) -> header 0x0A.
        let data = [de(1, 2), 0x00, 0x01, 0x00, 0x00];
        let got = parse_data_element(&data).expect("parse"); // audit-allow: test
        assert_eq!(got, SdpData::U32(0x00010000)); // audit-allow: test
    }

    #[test]
    fn parses_16bit_uuid() {
        // UUID (type 3), 2 octets (size index 1) -> header 0x19.
        let data = [de(3, 1), 0x01, 0x01];
        let got = parse_data_element(&data).expect("parse"); // audit-allow: test
        assert_eq!(got, SdpData::Uuid(0x0101)); // audit-allow: test
    }

    #[test]
    fn parses_seq_of_uuids() {
        // Sequence (type 6, size index 5 -> 1-byte length) with two 16-bit UUIDs.
        let mut data = vec![de(6, 5), 6];
        data.extend_from_slice(&[de(3, 1), 0x01, 0x01]);
        data.extend_from_slice(&[de(3, 1), 0x00, 0x03]);
        let parsed = parse_data_element(&data).expect("parse"); // audit-allow: test
        assert_eq!(parsed.uuids(), vec![0x0101, 0x0003]); // audit-allow: test
    }

    #[test]
    fn rfcomm_channel_extraction_supports_16bit_and_128bit_base_uuids() {
        let mut seq = Vec::new();
        let mut stack1 = vec![de(6, 5), 6];
        stack1.extend_from_slice(&[de(3, 1), 0x01, 0x00]); // L2CAP
        stack1.extend_from_slice(&[de(1, 1), 0x00, 0x0F]); // PSM 15
        let mut stack2 = vec![de(6, 5), 19];
        stack2.push(de(3, 4)); // 128-bit RFCOMM base UUID
        stack2.extend_from_slice(&uuid128_bytes(0x0003));
        stack2.extend_from_slice(&[de(1, 0), 0x05]); // channel 5
        for stack in [stack1, stack2] {
            seq.extend_from_slice(&stack);
        }
        let mut outer = vec![de(6, 5), u8::try_from(seq.len()).unwrap_or(0)];
        outer.extend_from_slice(&seq);
        let parsed = parse_data_element(&outer).expect("parse"); // audit-allow: test
        assert_eq!(parsed.rfcomm_channel(), Some(5)); // audit-allow: test
    }

    #[test]
    fn base_uuid_128bit_classifiers_match_short_uuids() {
        let hid_128 = u128::from_be_bytes(uuid128_bytes(0x1124));
        let a2dp_128 = u128::from_be_bytes(uuid128_bytes(0x110B));
        let hfp_128 = u128::from_be_bytes(uuid128_bytes(0x111E));
        assert!(SdpData::Seq(vec![SdpData::Uuid(hid_128)]).is_hid()); // audit-allow: test
        assert!(SdpData::Seq(vec![SdpData::Uuid(a2dp_128)]).is_a2dp()); // audit-allow: test
        assert!(SdpData::Seq(vec![SdpData::Uuid(hfp_128)]).is_handsfree()); // audit-allow: test
        assert_eq!(profile_name(a2dp_128), "Audio Sink (A2DP)"); // audit-allow: test
    }

    #[test]
    fn request_matches_core_spec_wire_format() {
        let req = build_service_search_attribute_request();
        // PDU id 0x06 = ServiceSearchAttributeRequest.
        assert_eq!(req[0], 0x06); // audit-allow: test
        // First parameter: ServiceSearchPattern Sequence (0x35), len 17, 128-bit UUID (0x1C).
        assert_eq!(req[5], 0x35); // audit-allow: test
        assert_eq!(req[6], 17); // audit-allow: test
        assert_eq!(req[7], 0x1C); // audit-allow: test
        // MaximumAttributeByteCount: raw u16 BE = 0xFFFF right after the 19-byte pattern.
        assert_eq!(&req[24..26], &[0xFF, 0xFF]); // audit-allow: test
        // AttributeIDList: Sequence (0x35), len 5, Uint32 (0x0A) 0x0000FFFF.
        assert_eq!(&req[26..33], &[0x35, 0x05, 0x0A, 0x00, 0x00, 0xFF, 0xFF]); // audit-allow: test
        // Initial ContinuationState: single 0x00 byte.
        assert_eq!(req.last(), Some(&0x00)); // audit-allow: test
        assert_eq!(req.len(), 34); // audit-allow: test
    }

    /// Encode an `AttributeLists` outer sequence for one or more 16-bit service
    /// class UUID records.
    fn encode_attribute_lists(records: &[u16]) -> Vec<u8> {
        let mut lists_content = Vec::new();
        for uuid in records {
            let mut record_content = Vec::new();
            // AttrID = 0x0001 (Uint16), Value = Seq([Uuid16])
            record_content.extend_from_slice(&[de(1, 1), 0x00, 0x01]);
            let mut uuid_seq = vec![de(6, 5), 3];
            uuid_seq.extend_from_slice(&[de(3, 1), (uuid >> 8) as u8, (uuid & 0xFF) as u8]);
            record_content.extend_from_slice(&uuid_seq);
            let mut record = vec![de(6, 5), u8::try_from(record_content.len()).unwrap_or(0)];
            record.extend_from_slice(&record_content);
            lists_content.extend_from_slice(&record);
        }
        // Sequence with 2-byte length (size index 6).
        let mut lists = vec![de(6, 6)];
        lists.extend_from_slice(
            &u16::try_from(lists_content.len())
                .unwrap_or(0)
                .to_be_bytes(),
        );
        lists.extend_from_slice(&lists_content);
        lists
    }

    /// Build a spec-shaped `ServiceSearchAttributeResponse` (PDU 0x07) from raw
    /// `AttributeLists` bytes and an optional raw continuation token.
    fn build_response_from_bytes(attr_bytes: &[u8], continuation: Option<&[u8]>) -> Vec<u8> {
        let mut params = Vec::new();
        params.extend_from_slice(&u16::try_from(attr_bytes.len()).unwrap_or(0).to_be_bytes());
        params.extend_from_slice(attr_bytes);
        let cont = continuation.unwrap_or(&[]);
        params.push(u8::try_from(cont.len()).unwrap_or(0));
        params.extend_from_slice(cont);

        let mut pdu = vec![SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE, 0x00, 0x01];
        let params_len = u16::try_from(params.len()).unwrap_or(u16::MAX);
        pdu.extend_from_slice(&params_len.to_be_bytes());
        pdu.extend_from_slice(&params);
        pdu
    }

    fn build_response(records: &[u16], continuation: Option<&[u8]>) -> Vec<u8> {
        let lists = encode_attribute_lists(records);
        build_response_from_bytes(&lists, continuation)
    }

    #[test]
    fn response_records_are_parsed() {
        let pdu = build_response(&[0x1101, 0x110B], None);
        let records = parse_sdp_response(&pdu).expect("should parse"); // audit-allow: test
        assert_eq!(records.len(), 2); // audit-allow: test
        assert!(records.iter().any(|r| r.uuids.contains(&0x1101))); // audit-allow: test
        assert!(records.iter().any(|r| r.a2dp)); // audit-allow: test
    }

    #[test]
    fn continuation_state_is_reported() {
        let pdu = build_response(&[0x1101], Some(&[0x00, 0x40]));
        let (records, continuation) = parse_sdp_response_full(&pdu).expect("should parse"); // audit-allow: test
        assert_eq!(records.len(), 1); // audit-allow: test
        assert_eq!(continuation, vec![0x00, 0x40]); // audit-allow: test

        let req = build_service_search_attribute_request_continued(&continuation);
        assert_eq!(req[0], SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST); // audit-allow: test
        let param_len = usize::from(u16::from_be_bytes([req[3], req[4]]));
        assert_eq!(&req[5 + param_len - 3..5 + param_len], &[0x02, 0x00, 0x40]); // audit-allow: test
    }

    #[test]
    fn no_continuation_state_yields_an_empty_token() {
        let pdu = build_response(&[0x1101], None);
        let (_records, continuation) = parse_sdp_response_full(&pdu).expect("should parse"); // audit-allow: test
        assert!(continuation.is_empty()); // audit-allow: test
    }

    /// Simulate a multi-page continuation split mid-element (as real SDP
    /// servers do) and verify byte-stream reassembly before decoding.
    #[test]
    fn continuation_pages_reassemble_raw_attribute_lists() {
        let full_lists = encode_attribute_lists(&[0x1101, 0x110B]);
        let split = full_lists.len() / 2;
        let page1 = build_response_from_bytes(&full_lists[..split], Some(&[0x00, 0x40]));
        let page2 = build_response_from_bytes(&full_lists[split..], None);

        let (chunk1, token) = parse_sdp_response_chunk(&page1).expect("page 1"); // audit-allow: test
        assert_eq!(token, vec![0x00, 0x40]); // audit-allow: test
        let req = build_service_search_attribute_request_continued(&token);
        assert_eq!(req[0], SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST); // audit-allow: test

        let (chunk2, token2) = parse_sdp_response_chunk(&page2).expect("page 2"); // audit-allow: test
        assert!(token2.is_empty()); // audit-allow: test
        let mut combined = chunk1;
        combined.extend_from_slice(&chunk2);
        let records = parse_attribute_lists(&combined).expect("reassembled"); // audit-allow: test
        assert_eq!(records.len(), 2); // audit-allow: test
        assert!(records.iter().any(|r| r.uuids.contains(&0x1101))); // audit-allow: test
        assert!(records.iter().any(|r| r.a2dp)); // audit-allow: test
    }

    #[test]
    fn wrong_response_pdu_id_and_tid_are_rejected() {
        // 0x05 (ServiceAttributeResponse) must not parse as
        // ServiceSearchAttributeResponse (0x07).
        let mut pdu = build_response(&[0x1101], None);
        pdu[0] = 0x05;
        assert!(parse_sdp_response_full(&pdu).is_err()); // audit-allow: test
        let pdu = build_response(&[0x1101], None);
        assert!(validate_sdp_response_header(&pdu, 0x0001).is_ok()); // audit-allow: test
        assert!(validate_sdp_response_header(&pdu, 0x0002).is_err()); // audit-allow: test
    }

    /// Build `depth` nested sequences (2-byte length, size index 6) around Nil.
    fn deeply_nested_seq(depth: usize) -> Vec<u8> {
        let total = 3 * depth + 1;
        let mut data = vec![0u8; total];
        for level in 0..depth {
            let pos = level * 3;
            data[pos] = de(6, 6);
            let remaining = u16::try_from(total - (pos + 3)).unwrap_or(0);
            data[pos + 1] = (remaining >> 8) as u8;
            data[pos + 2] = (remaining & 0xFF) as u8;
        }
        data[total - 1] = 0x00; // Nil
        data
    }

    #[test]
    fn nesting_depth_is_capped() {
        assert!(parse_data_element(&deeply_nested_seq(10)).is_ok()); // audit-allow: test
        assert!(parse_data_element(&deeply_nested_seq(5000)).is_err()); // audit-allow: test
        assert!(parse_data_element(&deeply_nested_seq(MAX_DATA_ELEMENT_DEPTH + 2)).is_err()); // audit-allow: test
    }

    #[test]
    fn absurd_length_fields_are_rejected_not_wrapped() {
        // Text string (type 4) with a 4-octet length field (size index 7) of u32::MAX.
        let mut data = vec![de(4, 7)];
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_data_element(&data).is_err()); // audit-allow: test
        // Reserved type descriptor (> 8) is rejected.
        let bad_type = [de(16, 5), 0];
        assert!(parse_data_element(&bad_type).is_err()); // audit-allow: test
    }

    #[test]
    fn uuids_recurse_into_alternatives() {
        let alt = SdpData::Alt(vec![
            SdpData::Seq(vec![SdpData::Uuid(0x110B)]),
            SdpData::Uuid(0x1101),
        ]);
        assert_eq!(alt.uuids(), vec![0x110B, 0x1101]); // audit-allow: test
        assert!(alt.is_a2dp()); // audit-allow: test

        // Alternative (type 7, size index 5) holding Seq([0x110B]) + Uuid(0x1124).
        let mut data = vec![de(7, 5)];
        let mut inner = vec![de(6, 5), 3, de(3, 1), 0x11, 0x0B];
        inner.extend_from_slice(&[de(3, 1), 0x11, 0x24]);
        data.push(u8::try_from(inner.len()).unwrap_or(0));
        data.extend_from_slice(&inner);
        let parsed = parse_data_element(&data).expect("parse alt"); // audit-allow: test
        assert!(matches!(parsed, SdpData::Alt(_))); // audit-allow: test
        assert_eq!(parsed.uuids(), vec![0x110B, 0x1124]); // audit-allow: test
        assert!(parsed.is_hid()); // audit-allow: test
    }
}
