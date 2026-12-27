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

/// SDP PDU identifiers for the ServiceSearchAttribute transaction.
pub const SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST: u8 = 0x04;
pub const SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE: u8 = 0x05;
pub const SDP_PDU_ERROR_RESPONSE: u8 = 0x01;

/// Maximum nesting depth of SDP data elements. Real records nest a handful
/// of levels; a peer-supplied element nested ~10^4 deep previously recursed
/// until the stack overflowed.
pub const MAX_DATA_ELEMENT_DEPTH: usize = 32;

/// Bounds for a single `browse` walk: pages of continuations followed and
/// total records accepted from one peer.
pub const MAX_BROWSE_PAGES: usize = 128;
pub const MAX_BROWSE_RECORDS: usize = 4096;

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
                        if matches!(elem, SdpData::Uuid(0x0003)) {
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

    /// True when the record advertises the HID profile.
    ///
    /// HID is `0x1124` only. `0x111E`/`0x111F` are the Hands-Free profiles
    /// and were wrongly counted as HID, so every hands-free headset was
    /// reported as a HID device and pushed onto the keystroke-injection path.
    pub fn is_hid(&self) -> bool {
        self.uuids().iter().any(|u| *u == 0x1124)
    }

    /// True when the record advertises A2DP (source, sink or the profile
    /// itself). `0x110C` is *A/V Remote Control Target* (AVRCP), not A2DP.
    pub fn is_a2dp(&self) -> bool {
        self.uuids()
            .iter()
            .any(|u| *u == 0x110A || *u == 0x110B || *u == 0x110D)
    }

    /// True when the record advertises HFP (0x111E/0x111F) or HSP
    /// (0x1108/0x1112). `0x1203` is *Generic Audio* and matched nothing
    /// hands-free related.
    pub fn is_handsfree(&self) -> bool {
        self.uuids()
            .iter()
            .any(|u| *u == 0x111E || *u == 0x111F || *u == 0x1108 || *u == 0x1112)
    }
}

/// Human-readable label for well-known profile UUIDs.
///
/// Values follow the Bluetooth SIG assigned-numbers service-class registry
/// (as transcribed in BlueZ's `lib/bluetooth/uuid.h`): `0x110A` is an Audio
/// **Source** and `0x110B` an Audio **Sink**; `0x110C`/`0x110E` are the
/// AVRCP target/remote pair; `0x111E`/`0x111F` are Hands-Free / AG
/// Hands-Free; `0x1124` is Human Interface Device; `0x1203` is Generic Audio.
pub fn profile_name(u: u128) -> String {
    match u {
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
        sa[0] = u8::try_from(libc::AF_BLUETOOTH).unwrap_or(0);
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
    /// Follows the peer's continuation state until it reports completion
    /// (8.11): a record set that does not fit in one PDU is fetched page by
    /// page. The walk is bounded in pages (`MAX_BROWSE_PAGES`), records
    /// (`MAX_BROWSE_RECORDS`) and wall-clock (`timeout` covers the whole
    /// browse, not each read), and a peer that repeats the same continuation
    /// token is rejected instead of looping forever.
    pub fn browse(&mut self, timeout: Duration) -> Result<Vec<SdpRecord>> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| anyhow!("SDP browse timeout overflow"))?;
        set_socket_timeouts(self.fd, timeout)?;
        let mut all: Vec<SdpRecord> = Vec::new();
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
            let (mut page, next_continuation) = parse_sdp_response_full(&resp)?;
            let total = all
                .len()
                .checked_add(page.len())
                .ok_or_else(|| anyhow!("SDP record count overflow"))?;
            if total > MAX_BROWSE_RECORDS {
                return Err(anyhow!(
                    "SDP peer returned more than {MAX_BROWSE_RECORDS} records; refusing unbounded browse"
                ));
            }
            all.append(&mut page);
            if next_continuation.is_empty() {
                return Ok(all);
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
            let n = unsafe {
                libc::write(
                    self.fd,
                    chunk.as_ptr() as *const libc::c_void,
                    chunk.len(),
                )
            };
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
        // PDU header: PduId(1) TransactionId(2) ParamLength(2).
        let mut header = [0u8; 5];
        read_exact_timeout(self.fd, &mut header, deadline)?;
        // Validate PDU-ID/transaction-ID up front (8.14) so a mismatched or
        // error PDU is rejected before its body is consumed as if valid.
        validate_sdp_response_header(&header, expected_tid)?;
        let param_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let mut body = vec![0u8; param_len];
        read_exact_timeout(self.fd, &mut body, deadline)?;
        let mut full = header.to_vec();
        full.extend_from_slice(&body);
        Ok(full)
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
            return Err(anyhow!(
                "polling SDP connect to {bdaddr_display}: {err}"
            ));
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
    let secs: i64 = match i64::try_from(timeout.as_secs()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("SDP timeout {timeout:?} overflows i64 seconds ({e}); clamping");
            i64::MAX
        }
    };
    let tv = libc::timeval {
        tv_sec: secs,
        tv_usec: i64::from(timeout.subsec_micros()),
    };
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
        return Err(anyhow!(
            "SDP peer returned ErrorResponse: {shown:02X?}"
        ));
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

fn read_exact_timeout(fd: i32, buf: &mut [u8], deadline: Instant) -> Result<()> {
    let mut got = 0usize;
    while got < buf.len() {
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
        let spare = match buf.get_mut(got..) {
            Some(s) => s,
            None => return Err(anyhow!("SDP read offset {got} beyond buffer")),
        };
        let n = unsafe {
            libc::read(
                fd,
                spare.as_mut_ptr() as *mut libc::c_void,
                spare.len(),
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
        got = got
            .checked_add(usize::try_from(n).unwrap_or(0))
            .ok_or_else(|| anyhow!("SDP read offset overflow"))?;
    }
    Ok(())
}

/// Build a `ServiceSearchAttribute` request against the public browse group,
/// asking for the service-class list + protocol descriptor list.
///
/// The parameter block is encoded with the specification's data elements:
///   ServiceSearchPattern      — a sequence holding one 128-bit UUID
///   MaxServiceRecordCount     — u16, big-endian
///   AttributeIDList           — a sequence holding one 32-bit attribute range
///   MaximumAttributeByteCount — u16, big-endian
pub fn build_service_search_attribute_request() -> Vec<u8> {
    build_search_attribute_request(1, None)
}

/// The parameter block shared by the first and continuation requests.
fn service_search_params() -> Vec<u8> {
    let mut params: Vec<u8> = Vec::new();

    // ServiceSearchPattern: a sequence holding one 128-bit UUID.
    let mut pattern = Vec::new();
    pattern.push((13 << 3) | 0); // UUID, 16 octets, fixed size
    pattern.extend_from_slice(&uuid128_bytes(0x0000_1002)); // PublicBrowseRoot
    params.push((16 << 3) | 6); // sequence, 1-byte length
    params.push(u8::try_from(pattern.len()).unwrap_or(0));
    params.extend_from_slice(&pattern);

    // MaxServiceRecordCount: u16, big-endian, fixed size. The peer still
    // paginates by MaximumAttributeByteCount + continuation state; asking
    // for a generous record count just avoids one page per record when the
    // peer honours it.
    params.push((2 << 3) | 0);
    params.extend_from_slice(&255u16.to_be_bytes());

    // AttributeIDList: a sequence holding one 32-bit attribute range.
    let mut ranges = Vec::new();
    ranges.push((4 << 3) | 0); // u32, fixed size
    ranges.extend_from_slice(&0x0000u32.to_be_bytes()); // start
    ranges.extend_from_slice(&0xFFFFu32.to_be_bytes()); // end
    params.push((16 << 3) | 6); // sequence, 1-byte length
    params.push(u8::try_from(ranges.len()).unwrap_or(0));
    params.extend_from_slice(&ranges);

    // MaximumAttributeByteCount: u16, big-endian, fixed size.
    params.push((2 << 3) | 0);
    params.extend_from_slice(&u16::MAX.to_be_bytes());

    params
}

/// Encode a continuation element. A 2-byte token keeps the historical u16
/// element encoding; anything else goes out as a text-string element with
/// an explicit length (4-byte length index if it will not fit in u16).
fn encode_continuation(params: &mut Vec<u8>, continuation: &[u8]) {
    if continuation.is_empty() {
        // Nil continuation state (type 0, size index 0).
        params.push(0x00);
    } else if continuation.len() == 2 {
        // A u16 continuation offset: type 2 (u16), fixed size -> size index 0.
        params.push((2 << 3) | 0);
        params.extend_from_slice(continuation);
    } else {
        match u16::try_from(continuation.len()) {
            Ok(n) => {
                // Text string, 2-byte length -> size index 2.
                params.push((14 << 3) | 2);
                params.extend_from_slice(&n.to_be_bytes());
            }
            Err(e) => {
                tracing::error!(
                    "SDP continuation of {} bytes needs a 4-byte length ({e})",
                    continuation.len()
                );
                params.push((14 << 3) | 3);
                match u32::try_from(continuation.len()) {
                    Ok(n) => params.extend_from_slice(&n.to_be_bytes()),
                    Err(e2) => {
                        tracing::error!(
                            "SDP continuation of {} bytes exceeds u32 length ({e2})",
                            continuation.len()
                        );
                        params.extend_from_slice(&u32::MAX.to_be_bytes());
                    }
                }
            }
        }
        params.extend_from_slice(continuation);
    }
}

fn build_search_attribute_request(tid: u16, continuation: Option<&[u8]>) -> Vec<u8> {
    let mut params = service_search_params();
    if let Some(cont) = continuation {
        encode_continuation(&mut params, cont);
    }
    // The PDU length field is u16: a (never expected in practice) giant
    // continuation token must be surfaced and clamped, not wrapped.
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
    // Length clamped to u16::MAX immediately above.
    let params_len = u16::try_from(params.len()).unwrap_or(u16::MAX);
    pdu.extend_from_slice(&params_len.to_be_bytes());
    pdu.extend_from_slice(&params);
    pdu
}

/// Build a `ServiceSearchAttribute` request that carries a continuation
/// state.
///
/// The peer returns a continuation token when its record set does not fit
/// in one PDU; re-issuing the query with that token yields the next batch.
/// Without this the tail of a large service list was never retrieved.
pub fn build_service_search_attribute_request_continued(continuation: &[u8]) -> Vec<u8> {
    build_search_attribute_request(1, Some(continuation))
}

fn uuid128_bytes(short: u16) -> [u8; 16] {
    let full = (u128::from(short) << 96) | 0x0000_1000_8000_0080_5f9b_34fb;
    full.to_be_bytes()
}

/// Parse a `ServiceSearchAttributeResponse` PDU into records.
///
/// The response carries a continuation state: when the peer's record set is
/// larger than one PDU, it returns a partial list plus a continuation
/// token, and the client MUST re-issue the query with that token to get the
/// rest. The previous implementation treated every response as complete, so
/// a peer with more records than fit in one PDU silently lost the tail —
/// the scan reported fewer services than the device actually publishes.
///
/// Use [`parse_sdp_response_full`] when the continuation state is needed.
pub fn parse_sdp_response(pdu: &[u8]) -> Result<Vec<SdpRecord>> {
    let (records, continuation) = parse_sdp_response_full(pdu)?;
    if !continuation.is_empty() {
        tracing::debug!(
            "SDP response truncated: {} continuation bytes not followed by parse_sdp_response; use parse_sdp_response_full or SdpClient::browse",
            continuation.len()
        );
    }
    Ok(records)
}

/// Parse a `ServiceSearchAttributeResponse`, returning the records and the
/// continuation state (empty when the peer sent everything).
pub fn parse_sdp_response_full(pdu: &[u8]) -> Result<(Vec<SdpRecord>, Vec<u8>)> {
    if pdu.len() < 5 {
        return Err(anyhow!(
            "SDP response too short for PDU header: {} bytes",
            pdu.len()
        ));
    }
    // The response opcode is validated here as well as in the receive path
    // (8.14): an ErrorResponse or a request PDU must never be parsed as a
    // ServiceSearchAttributeResponse. The transaction ID is checked by the
    // caller against the request it sent (`validate_sdp_response_header`).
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
    if params.is_empty() {
        return Err(anyhow!("SDP response missing counts"));
    }

    // Spec layout: the params are `AttributeLists` — a data element — with
    // an optional `ContinuationState` data element after it.
    let (lists_element, consumed) = split_data_element(params)?;
    let lists = parse_data_element(lists_element)?;

    let mut records = Vec::new();
    if let Some(record_elems) = lists.items() {
        for elem in record_elems {
            if let Some(attrs) = elem.items() {
                let mut record = SdpRecord::default();
                let mut i = 0usize;
                while i + 1 < attrs.len() {
                    let attr_id = match &attrs[i] {
                        SdpData::U16(v) => *v,
                        _ => {
                            i += 2;
                            continue;
                        }
                    };
                    let value = &attrs[i + 1];
                    match attr_id {
                        ATTR_SERVICE_CLASS_ID_LIST => record.uuids.extend(value.uuids()),
                        ATTR_PROTOCOL_DESCRIPTOR_LIST => {
                            record.rfcomm_channel = value.rfcomm_channel()
                        }
                        _ => {}
                    }
                    i += 2;
                }
                // Reuse the shared classifiers so the per-record flags and
                // the `SdpData` helpers can never drift apart.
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

    // The continuation state is the next data element, if there is one.
    let mut continuation = Vec::new();
    if let Some(rest) = params.get(consumed..)
        && !rest.is_empty()
    {
        let (cont_element, _consumed) = split_data_element(rest)?;
        let (cont_len, cont_header_len) = element_payload_len(cont_element)?;
        let body_start = 1usize
            .checked_add(cont_header_len)
            .ok_or_else(|| anyhow!("SDP continuation header overflow"))?;
        let body_end = body_start
            .checked_add(cont_len)
            .ok_or_else(|| anyhow!("SDP continuation length overflow"))?;
        match cont_element.get(body_start..body_end) {
            Some(body) => continuation = body.to_vec(),
            None => {
                return Err(anyhow!(
                    "SDP continuation truncated: element is {} bytes",
                    cont_element.len()
                ));
            }
        }
    }

    Ok((records, continuation))
}

/// The payload length and header length of the element at the front of `data`.
///
/// With size index 0 the payload length comes from the type's own size; every
/// other size index carries an explicit length field.
fn element_payload_len(data: &[u8]) -> Result<(usize, usize)> {
    let header = match data.first() {
        Some(h) => *h,
        None => return Err(anyhow!("empty data element")),
    };
    let type_index = (header >> 3) & 0x1F;
    let size_index = header & 0x07;
    let (extent_len, header_len) = data_element_extent(data)?;
    let len = if size_index == 0 {
        match fixed_type_len(type_index) {
            Some(n) => n,
            None => return Err(anyhow!("invalid SDP type index {type_index}")),
        }
    } else {
        extent_len
    };
    Ok((len, header_len))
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

/// The length of the data element's payload and of its length field.
///
/// The header byte is `type_index(5) | size_index(3)`: the type descriptor
/// occupies the UPPER five bits and the size descriptor the lower three.
///
/// Size index (Core Specification, Vol 3, Part A, Table 1.1):
///   0   no length field — the length comes from the type's own size
///   1   1 octet of length
///   2   2 octets of length
///   3   4 octets of length
///   4   8 octets of length
///   5   16 octets of length
///   6   1 octet of length (alternative encoding)
///   7   2 octets of length (alternative encoding)
fn data_element_extent(data: &[u8]) -> Result<(usize, usize)> {
    let (&header, rest) = data
        .split_first()
        .ok_or_else(|| anyhow!("empty data element"))?;
    let size_index = header & 0x07;
    let (len, header_len) = match size_index {
        0 => (0usize, 0usize),
        1 | 6 => {
            let n = usize::from(*rest.first().ok_or_else(|| anyhow!("SDP size byte missing"))?);
            (n, 1)
        }
        2 | 7 => {
            if rest.len() < 2 {
                return Err(anyhow!("SDP 16-bit size truncated"));
            }
            (usize::from(u16::from_be_bytes([rest[0], rest[1]])), 2)
        }
        3 => {
            if rest.len() < 4 {
                return Err(anyhow!("SDP 32-bit size truncated"));
            }
            (
                usize_from_u32(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]))?,
                4,
            )
        }
        4 => {
            if rest.len() < 8 {
                return Err(anyhow!("SDP 64-bit size truncated"));
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&rest[..8]);
            (usize_from_u64(u64::from_be_bytes(b))?, 8)
        }
        5 => {
            if rest.len() < 16 {
                return Err(anyhow!("SDP 128-bit size truncated"));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&rest[..16]);
            (usize_from_u128(u128::from_be_bytes(b))?, 16)
        }
        other => return Err(anyhow!("invalid SDP size index {other}")),
    };
    Ok((len, header_len))
}

/// Guarded narrowing of a peer-supplied length. A u64/u128 size field must
/// never wrap into a small `usize` on any platform (8.13).
fn usize_from_u32(v: u32) -> Result<usize> {
    match usize::try_from(v) {
        Ok(n) => Ok(n),
        Err(e) => Err(anyhow!("SDP size {v} overflows usize: {e}")),
    }
}

fn usize_from_u64(v: u64) -> Result<usize> {
    match usize::try_from(v) {
        Ok(n) => Ok(n),
        Err(e) => Err(anyhow!("SDP size {v} overflows usize: {e}")),
    }
}

fn usize_from_u128(v: u128) -> Result<usize> {
    match usize::try_from(v) {
        Ok(n) => Ok(n),
        Err(e) => Err(anyhow!("SDP size {v} overflows usize: {e}")),
    }
}

/// The natural payload length of a fixed-size type, when the size index is 0.
///
/// Type index (Core Specification, Vol 3, Part A, Table 1.2).
fn fixed_type_len(type_index: u8) -> Option<usize> {
    match type_index {
        0 => Some(0),   // Nil
        1 => Some(1),   // Unsigned integer, 1 octet
        2 => Some(2),   // Unsigned integer, 2 octets
        3 => Some(4),   // Unsigned integer, 4 octets
        4 => Some(8),   // Unsigned integer, 8 octets
        5 => Some(16),  // Unsigned integer, 16 octets
        6 => Some(1),   // Signed integer, 1 octet
        7 => Some(2),   // Signed integer, 2 octets
        8 => Some(4),   // Signed integer, 4 octets
        9 => Some(8),   // Signed integer, 8 octets
        10 => Some(16), // Signed integer, 16 octets
        11 => Some(2),  // UUID, 2 octets
        12 => Some(4),  // UUID, 4 octets
        13 => Some(16), // UUID, 16 octets
        14 => Some(0),  // Text string — length always explicit
        15 => Some(1),  // Boolean, 1 octet
        16 => Some(0),  // Sequence — length always explicit
        17 => Some(0),  // Alternative — length always explicit
        18 => Some(0),  // URL — length always explicit
        _ => None,
    }
}

/// Parse one SDP data element.
///
/// The header byte is `type_index(5) | size_index(3)`. The type table is the
/// one from Core Specification Vol 3, Part A, Table 1.2; the size table is
/// Table 1.1.
///
/// The type TABLE is what was wrong: type 1 was read as a 128-bit integer,
/// type 4 as a text string and type 6 as a sequence. Every real SDP response
/// therefore decoded into the wrong shape, and the three unit tests that
/// exercised the decoder were failing on `main`.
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
        0 => SdpData::Nil,
        1 => SdpData::U8(read_be_u8(body)?),
        2 => SdpData::U16(read_be_u16(body)?),
        3 => SdpData::U32(read_be_u32(body)?),
        4 => SdpData::U64(read_be_u64(body)?),
        5 => SdpData::U128(read_be_u128(body)?),
        // Signed integers are decoded as their unsigned counterpart: the
        // framework only ever compares them against small positive values.
        6..=10 => match len {
            1 => SdpData::U8(read_be_u8(body)?),
            2 => SdpData::U16(read_be_u16(body)?),
            4 => SdpData::U32(read_be_u32(body)?),
            8 => SdpData::U64(read_be_u64(body)?),
            _ => SdpData::U128(read_be_u128(body)?),
        },
        11..=13 => SdpData::Uuid(match len {
            2 => u128::from(read_be_u16(body)?),
            4 => u128::from(read_be_u32(body)?),
            _ => read_be_u128(body)?,
        }),
        14 => SdpData::Str(body.to_vec()),
        15 => SdpData::U8(read_be_u8(body)?),
        // Sequence (16) and Alternative (17) are both encoded as a list of
        // elements, but they are different SDP types: an Alternative holds
        // alternative encodings (often sequences), and conflating the two
        // made nested-Alternative UUIDs invisible to `uuids()` (8.15).
        16 => SdpData::Seq(parse_element_list(body, depth)?),
        17 => SdpData::Alt(parse_element_list(body, depth)?),
        18 => SdpData::Str(body.to_vec()),
        other => return Err(anyhow!("invalid SDP type index {other}")),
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

    /// Header byte for a fixed-size type: `type_index << 3`.
    const fn hdr(type_index: u8) -> u8 {
        type_index << 3
    }

    #[test]
    fn parses_u16_element() {
        // u16 is type index 2 with a fixed 2-octet size → header 0x10.
        let data = [hdr(2), 0x01, 0x02];
        let parsed = parse_data_element(&data).expect("parse"); // audit-allow: test
        assert_eq!(parsed, SdpData::U16(0x0102)); // audit-allow: test
        assert_eq!(element_size(&data).expect("size"), 3); // audit-allow: test
    }

    #[test]
    fn parses_u8_element() {
        // u8 is type index 1 → header 0x08.
        let data = [hdr(1), 0x07];
        assert_eq!(parse_data_element(&data).expect("parse"), SdpData::U8(7)); // audit-allow: test
        assert_eq!(element_size(&data).expect("size"), 2); // audit-allow: test
    }

    #[test]
    fn parses_u32_element() {
        // u32 is type index 3 → header 0x18.
        let data = [hdr(3), 0x00, 0x01, 0x00, 0x00];
        assert_eq!( // audit-allow: test
            // audit-allow: test
            parse_data_element(&data).expect("parse"), // audit-allow: test
            SdpData::U32(0x00010000)
        );
    }

    #[test]
    fn parses_16bit_uuid() {
        // UUID, 2 octets → type index 11 → header 0x58.
        let data = [hdr(11), 0x01, 0x01];
        assert_eq!( // audit-allow: test
            // audit-allow: test
            parse_data_element(&data).expect("parse"), // audit-allow: test
            SdpData::Uuid(0x0101)
        );
    }

    #[test]
    fn parses_seq_of_uuids() {
        // Sequence (type 16, size index 6 → 1-byte length) with two
        // 16-bit UUIDs.
        let mut data = vec![hdr(16) | 6];
        data.push(6);
        data.extend_from_slice(&[hdr(11), 0x01, 0x01]); // uuid 0x0101
        data.extend_from_slice(&[hdr(11), 0x00, 0x03]); // uuid 0x0003 (RFCOMM)
        let parsed = parse_data_element(&data).expect("parse"); // audit-allow: test
        let uuids = parsed.uuids();
        assert_eq!(uuids, vec![0x0101, 0x0003]); // audit-allow: test
    }

    #[test]
    fn rfcomm_channel_extraction() {
        // [[L2CAP uuid, PSM], [RFCOMM uuid, channel 5]]
        let mut seq = Vec::new();
        // inner: L2CAP stack — a sequence of (uuid, u16)
        let mut stack1 = vec![hdr(16) | 6, 6];
        stack1.extend_from_slice(&[hdr(11), 0x01, 0x00]); // L2CAP
        stack1.extend_from_slice(&[hdr(2), 0x00, 0x0F]); // PSM 15
        // inner: RFCOMM stack
        let mut stack2 = vec![hdr(16) | 6, 5];
        stack2.extend_from_slice(&[hdr(11), 0x00, 0x03]); // RFCOMM
        stack2.extend_from_slice(&[hdr(1), 0x05]); // channel 5
        for stack in [stack1, stack2] {
            seq.extend_from_slice(&stack);
        }
        let mut outer = vec![hdr(16) | 6];
        outer.push(u8::try_from(seq.len()).unwrap_or(0));
        outer.extend_from_slice(&seq);
        let parsed = parse_data_element(&outer).expect("parse"); // audit-allow: test
        assert_eq!(parsed.rfcomm_channel(), Some(5)); // audit-allow: test
    }

    #[test]
    fn request_is_wellformed() {
        let req = build_service_search_attribute_request();
        // PDU id 0x04 = ServiceSearchAttributeRequest.
        assert_eq!(req[0], 0x04); // audit-allow: test
        // The first parameter is a sequence (type 16) with a 1-byte length.
        assert_eq!(req[5], hdr(16) | 6); // audit-allow: test
        // Inside it, a 128-bit UUID (type 13).
        assert_eq!(req[7], hdr(13)); // audit-allow: test
    }

    /// Build a spec-shaped `ServiceSearchAttributeResponse` carrying one
    /// service record and an optional continuation state.
    fn build_response(records: &[u16], continuation: Option<&[u8]>) -> Vec<u8> {
        // AttributeLists: a sequence of sequences.
        let mut lists_content = Vec::new();
        for uuid in records {
            // One record: a sequence of (attr_id u16, attr_value).
            let mut record_content = Vec::new();
            // AttributeID = 0x0001 (service class id list), value = a
            // sequence holding one 16-bit uuid.
            record_content.extend_from_slice(&[hdr(2), 0x00, 0x01]); // attr id
            // The uuid sequence holds one 16-bit uuid → a 3-byte body.
            let mut uuid_seq = vec![hdr(16) | 6, 3];
            uuid_seq.extend_from_slice(&[hdr(11), (uuid >> 8) as u8, (uuid & 0xFF) as u8]);
            record_content.extend_from_slice(&uuid_seq);
            let mut record = vec![hdr(16) | 6, u8::try_from(record_content.len()).unwrap_or(0)];
            record.extend_from_slice(&record_content);
            lists_content.extend_from_slice(&record);
        }
        // The lists sequence — a 2-byte length, so size index 7.
        let mut lists = vec![hdr(16) | 7];
        lists.extend_from_slice(&u16::try_from(lists_content.len()).unwrap_or(0).to_be_bytes());
        lists.extend_from_slice(&lists_content);

        let mut params = lists;
        if let Some(cont) = continuation {
            // Continuation state: a u16 data element.
            params.push(hdr(2));
            params.extend_from_slice(cont);
        }

        // 0x05 = ServiceSearchAttributeResponse (0x07 is ServiceAttributeResponse).
        let mut pdu = vec![SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE, 0x00, 0x01];
        // Length clamped to u16::MAX immediately above.
    let params_len = u16::try_from(params.len()).unwrap_or(u16::MAX);
    pdu.extend_from_slice(&params_len.to_be_bytes());
        pdu.extend_from_slice(&params);
        pdu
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
        // A peer with more records than fit in one PDU returns a token.
        let pdu = build_response(&[0x1101], Some(&[0x00, 0x40]));
        let (records, continuation) = parse_sdp_response_full(&pdu).expect("should parse"); // audit-allow: test
        assert_eq!(records.len(), 1); // audit-allow: test
        assert_eq!(continuation, vec![0x00, 0x40]); // audit-allow: test

        // And the token can be put back into the next request.
        let req = build_service_search_attribute_request_continued(&continuation);
        assert_eq!(req[0], 0x04); // audit-allow: test
        // The continuation state is the last data element.
        let param_len = usize::from(u16::from_be_bytes([req[3], req[4]]));
        assert_eq!( // audit-allow: test
            // audit-allow: test
            &req[5 + param_len - 3..5 + param_len],
            &[hdr(2), 0x00, 0x40]
        );
    }

    #[test]
    fn no_continuation_state_yields_an_empty_token() {
        let pdu = build_response(&[0x1101], None);
        let (_records, continuation) = parse_sdp_response_full(&pdu).expect("should parse"); // audit-allow: test
        assert!(continuation.is_empty()); // audit-allow: test
    }

    /// Simulate the browse walk over two pages without a socket: page 1
    /// carries a continuation token, the token goes back into the next
    /// request, page 2 completes the set.
    #[test]
    fn continuation_pages_are_followed_until_exhausted() {
        let page1 = build_response(&[0x1101], Some(&[0x00, 0x40]));
        let page2 = build_response(&[0x110B], None);

        let (mut records, token) = parse_sdp_response_full(&page1).expect("page 1"); // audit-allow: test
        assert!(!token.is_empty()); // audit-allow: test
        let req = build_service_search_attribute_request_continued(&token);
        assert_eq!(req[0], SDP_PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST); // audit-allow: test

        let (page2_records, token2) = parse_sdp_response_full(&page2).expect("page 2"); // audit-allow: test
        assert!(token2.is_empty()); // audit-allow: test
        records.extend(page2_records);
        assert_eq!(records.len(), 2); // audit-allow: test
        assert!(records.iter().any(|r| r.uuids.contains(&0x1101))); // audit-allow: test
        assert!(records.iter().any(|r| r.a2dp)); // audit-allow: test
    }

    #[test]
    fn wrong_response_pdu_id_and_tid_are_rejected() {
        // 0x07 (ServiceAttributeResponse) must not parse as a
        // ServiceSearchAttributeResponse.
        let mut pdu = build_response(&[0x1101], None);
        pdu[0] = 0x07;
        assert!(parse_sdp_response_full(&pdu).is_err()); // audit-allow: test
        // And the transaction ID must echo the request.
        let pdu = build_response(&[0x1101], None);
        assert!(validate_sdp_response_header(&pdu, 0x0001).is_ok()); // audit-allow: test
        assert!(validate_sdp_response_header(&pdu, 0x0002).is_err()); // audit-allow: test
    }

    /// Build `depth` nested sequences (2-byte length index) around a Nil.
    fn deeply_nested_seq(depth: usize) -> Vec<u8> {
        let total = 3 * depth + 1;
        let mut data = vec![0u8; total];
        for level in 0..depth {
            let pos = level * 3;
            data[pos] = hdr(16) | 7;
            let remaining = u16::try_from(total - (pos + 3)).unwrap_or(0);
            data[pos + 1] = (remaining >> 8) as u8;
            data[pos + 2] = (remaining & 0xFF) as u8; // audit-allow: test
        }
        data[total - 1] = 0x00; // Nil
        data
    }

    #[test]
    fn nesting_depth_is_capped() {
        // Shallow nesting still parses.
        assert!(parse_data_element(&deeply_nested_seq(10)).is_ok()); // audit-allow: test
        // A peer nesting thousands of sequences must error, not overflow
        // the stack.
        assert!(parse_data_element(&deeply_nested_seq(5000)).is_err()); // audit-allow: test
        assert!(parse_data_element(&deeply_nested_seq(MAX_DATA_ELEMENT_DEPTH + 2)).is_err()); // audit-allow: test
    }

    #[test]
    fn absurd_length_fields_are_rejected_not_wrapped() {
        // Text string with a 16-octet length field of all 0xFF: the u128
        // length overflows usize and must error instead of wrapping.
        let mut data = vec![hdr(14) | 5];
        data.extend_from_slice(&[0xFF; 16]);
        assert!(parse_data_element(&data).is_err()); // audit-allow: test
        // A 32-bit length far beyond the buffer errors as truncated.
        let mut data2 = vec![hdr(14) | 3];
        data2.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_data_element(&data2).is_err()); // audit-allow: test
    }

    #[test]
    fn uuids_recurse_into_alternatives() {
        // Hand-built: Alt([Seq([A2DP sink]), SPP]).
        let alt = SdpData::Alt(vec![
            SdpData::Seq(vec![SdpData::Uuid(0x110B)]),
            SdpData::Uuid(0x1101),
        ]);
        assert_eq!(alt.uuids(), vec![0x110B, 0x1101]); // audit-allow: test
        assert!(alt.is_a2dp()); // audit-allow: test

        // Parsed: Alternative (type 17, 1-byte length) holding a sequence of
        // one UUID plus a bare UUID.
        let mut data = vec![hdr(17) | 6];
        let mut inner = vec![hdr(16) | 6, 3, hdr(11), 0x11, 0x0B]; // Seq([0x110B])
        inner.extend_from_slice(&[hdr(11), 0x11, 0x24]); // HID 0x1124
        data.push(inner.len() as u8); // audit-allow: test
        data.extend_from_slice(&inner);
        let parsed = parse_data_element(&data).expect("parse alt"); // audit-allow: test
        assert!(matches!(parsed, SdpData::Alt(_))); // audit-allow: test
        assert_eq!(parsed.uuids(), vec![0x110B, 0x1124]); // audit-allow: test
        assert!(parsed.is_hid()); // audit-allow: test
    }
}
