//! Native RDP authentication - replaces external xfreerdp/rdesktop CLI dependency.
//!
//! Implements X.224 negotiation → TLS upgrade → CredSSP/NTLM authentication
//! to check RDP credentials without spawning external processes.

use anyhow::{Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

// ============================================================================
// RDP Protocol Constants
// ============================================================================

const TPKT_VERSION: u8 = 3;
const X224_TYPE_CR: u8 = 0xE0;
const X224_TYPE_CC: u8 = 0xD0;
const RDP_NEG_REQ: u8 = 0x01;
const RDP_NEG_RSP: u8 = 0x02;
const RDP_NEG_FAILURE: u8 = 0x03;

pub(crate) const PROTO_RDP: u32 = 0x00000000;
pub(crate) const PROTO_SSL: u32 = 0x00000001;
pub(crate) const PROTO_HYBRID: u32 = 0x00000002; // NLA (CredSSP)

// NTLM negotiate flags
const NTLM_FLAG_NEGOTIATE_SIGN: u32 = 0x0000_0010;
const NTLM_FLAG_NEGOTIATE_SEAL: u32 = 0x0000_0020;
const NTLM_FLAG_TARGET_INFO: u32 = 0x0080_0000;
const NTLM_FLAGS: u32 = 0x0000_0001 // UNICODE
    | 0x0000_0004 // REQUEST_TARGET
    | NTLM_FLAG_NEGOTIATE_SIGN
    | NTLM_FLAG_NEGOTIATE_SEAL
    | 0x0000_0200 // NTLM
    | 0x0000_8000 // ALWAYS_SIGN
    | 0x0008_0000 // EXTENDED_SESSIONSECURITY
    | 0x2000_0000 // 128-bit
    | 0x8000_0000; // 56-bit

const NTLMSSP_SIG: &[u8; 8] = b"NTLMSSP\0";

// ============================================================================
// Public API
// ============================================================================

/// Result of an RDP login attempt.
#[derive(Debug)]
pub(crate) enum RdpLoginResult {
    /// Credentials accepted
    Success,
    /// Credentials rejected (wrong user/pass)
    AuthFailed,
    /// Could not connect / host unreachable
    ConnectionFailed(String),
    /// Protocol or TLS error
    ProtocolError(String),
}

/// Attempt native RDP login. Returns Ok(RdpLoginResult).
pub(crate) async fn try_login(
    addr: &str,
    user: &str,
    pass: &str,
    timeout_duration: Duration,
    requested_protocols: u32,
) -> Result<RdpLoginResult> {
    let stream = match crate::utils::network::tcp_connect_str(addr, timeout_duration).await {
        Ok(s) => s,
        Err(e) => return Ok(RdpLoginResult::ConnectionFailed(e.to_string())),
    };

    // 2. X.224 Connection Request — the username is sanitized and bounded
    // for the cookie in build_x224_cr (raw user input must never reach the
    // Cookie header unsanitized, and a long username must not fail here).
    let cr_pdu = build_x224_cr(user, requested_protocols)?;

    let mut stream = stream;
    match timeout(timeout_duration, stream.write_all(&cr_pdu)).await {
        Err(elapsed) => {
            return Ok(RdpLoginResult::ConnectionFailed(format!(
                "Write CR timeout: {}",
                elapsed
            )));
        }
        Ok(Err(io_err)) => {
            return Ok(RdpLoginResult::ConnectionFailed(format!(
                "Write CR I/O error: {}",
                io_err
            )));
        }
        Ok(Ok(())) => {}
    }

    // 3. Read X.224 Connection Confirm (read full TPKT frame)
    let mut buf = vec![0u8; 1024];
    let n = match timeout(timeout_duration, read_tpkt_frame(&mut stream, &mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Ok(RdpLoginResult::ConnectionFailed(format!("Read CC: {}", e))),
        Err(e) => return Ok(RdpLoginResult::ConnectionFailed(format!("CC timeout: {e}"))),
    };

    let cc_bytes: &[u8] = match buf.get(..n) {
        Some(b) => b,
        None => {
            return Ok(RdpLoginResult::ProtocolError(
                "X.224 CC slice out of range".into(),
            ));
        }
    };
    let selected = match parse_x224_cc(cc_bytes) {
        Ok(p) => p,
        Err(e) => return Ok(RdpLoginResult::ProtocolError(format!("X.224 CC: {}", e))),
    };

    // 4. If NLA or TLS selected → upgrade to TLS
    if selected == PROTO_HYBRID || selected == PROTO_SSL {
        // TLS upgrade
        let tls_stream = match tls_upgrade(stream, addr, timeout_duration).await {
            Ok(s) => s,
            Err(e) => return Ok(RdpLoginResult::ProtocolError(format!("TLS: {}", e))),
        };

        if selected == PROTO_HYBRID {
            let server_pubkey = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|der| extract_x509_subject_public_key(der.as_ref()));
            // CredSSP + NTLM authentication
            return credssp_authenticate(
                tls_stream,
                user,
                pass,
                server_pubkey.as_deref(),
                timeout_duration,
            )
            .await;
        }
        // TLS-only: server doesn't require NLA, can't auth-check without full
        // RDP handshake; treat connection success as "host alive, auth untested"
        return Ok(RdpLoginResult::ProtocolError(
            "Server uses TLS without NLA; cannot auth-check natively".into(),
        ));
    }

    // 5. Standard RDP (no NLA/TLS) - legacy mode
    Ok(RdpLoginResult::ProtocolError(
        "Server uses legacy RDP security; cannot auth-check natively".into(),
    ))
}

// ============================================================================
// TPKT Frame Reader — ensures full PDU is read (handles partial TCP reads)
// ============================================================================

async fn read_tpkt_frame<S: AsyncReadExt + Unpin>(stream: &mut S, buf: &mut [u8]) -> Result<usize> {
    if buf.len() < 4 {
        return Err(anyhow!("TPKT buffer too small for header"));
    }
    // Read strictly the 4-byte TPKT header first so we never consume bytes
    // belonging to a following protocol record.
    let mut total = 0;
    while total < 4 {
        let hdr_window = buf
            .get_mut(total..4)
            .ok_or_else(|| anyhow!("TPKT header slice out of range"))?;
        let n = stream.read(hdr_window).await?;
        if n == 0 {
            return Err(anyhow!("Connection closed before TPKT header"));
        }
        total += n;
    }
    let [version_byte, _, len_hi, len_lo] = match buf.first_chunk::<4>() {
        Some(c) => *c,
        None => return Err(anyhow!("TPKT header truncated")),
    };
    if version_byte != TPKT_VERSION {
        return Err(anyhow!("Bad TPKT version 0x{:02x}", version_byte));
    }
    let frame_len = (usize::from(len_hi) << 8) | usize::from(len_lo);
    if frame_len < 4 {
        return Err(anyhow!("TPKT frame length too small: {}", frame_len));
    }
    if frame_len > buf.len() {
        return Err(anyhow!("TPKT frame too large: {} bytes", frame_len));
    }
    // Read remaining bytes strictly up to frame_len.
    while total < frame_len {
        let window: &mut [u8] = match buf.get_mut(total..frame_len) {
            Some(w) => w,
            None => return Err(anyhow!("TPKT frame slice out of range")),
        };
        let n = stream.read(window).await?;
        if n == 0 {
            return Err(anyhow!("Connection closed mid-TPKT frame"));
        }
        total += n;
    }
    Ok(frame_len)
}

// ============================================================================
// CredSSP BER-framed message reader — ensures full TSRequest is received
// ============================================================================

enum CredSspReadError {
    Timeout(String),
    PeerClosed(String),
    Io(String),
    MalformedBer(String),
}

impl std::fmt::Display for CredSspReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CredSspReadError::Timeout(m)
            | CredSspReadError::PeerClosed(m)
            | CredSspReadError::Io(m)
            | CredSspReadError::MalformedBer(m) => f.write_str(m),
        }
    }
}

fn classify_credssp_io(stage: &str, err: std::io::Error) -> CredSspReadError {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe => {
            CredSspReadError::PeerClosed(format!("{stage}: {err}"))
        }
        _ => CredSspReadError::Io(format!("{stage}: {err}")),
    }
}

/// Read a complete BER-encoded TSRequest from a stream.
/// Parses the BER tag+length header first, then reads exactly that many payload bytes.
async fn read_credssp_message<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    timeout_duration: Duration,
) -> std::result::Result<Vec<u8>, CredSspReadError> {
    let mut header = [0u8; 4];
    // Read the BER tag byte and first length byte
    let hdr_prefix = header
        .get_mut(..2)
        .ok_or_else(|| CredSspReadError::MalformedBer("header prefix slice error".into()))?;
    timeout(timeout_duration, stream.read_exact(hdr_prefix))
        .await
        .map_err(|elapsed| {
            CredSspReadError::Timeout(format!("CredSSP header read timeout: {elapsed}"))
        })?
        .map_err(|io_err| classify_credssp_io("CredSSP header read", io_err))?;

    let len_byte = header.get(1).copied().unwrap_or(0);
    // Parse BER length from header bytes
    let (total_len, header_size) = if len_byte & 0x80 == 0 {
        // Short form: length is directly in the second byte
        (usize::from(len_byte), 2)
    } else {
        let num_len_bytes = usize::from(len_byte & 0x7f);
        if num_len_bytes == 0 || num_len_bytes > 2 {
            return Err(CredSspReadError::MalformedBer(format!(
                "TSRequest BER length field unsupported: {} octets",
                num_len_bytes
            )));
        }
        let extra_end = 2 + num_len_bytes;
        let extra_slice = header
            .get_mut(2..extra_end)
            .ok_or_else(|| CredSspReadError::MalformedBer("BER length slice error".into()))?;
        timeout(timeout_duration, stream.read_exact(extra_slice))
            .await
            .map_err(|elapsed| {
                CredSspReadError::Timeout(format!("CredSSP length read timeout: {elapsed}"))
            })?
            .map_err(|io_err| classify_credssp_io("CredSSP length read", io_err))?;

        // Read the extended length bytes AFTER `read_exact` populated them.
        let len_extra0 = header.get(2).copied().unwrap_or(0);
        let len_extra1 = header.get(3).copied().unwrap_or(0);
        let len = if num_len_bytes == 1 {
            usize::from(len_extra0)
        } else {
            (usize::from(len_extra0) << 8) | usize::from(len_extra1)
        };
        (len, extra_end)
    };

    // Assemble the complete message: header + payload
    let mut buf = vec![0u8; header_size + total_len];
    match (buf.get_mut(..header_size), header.get(..header_size)) {
        (Some(dst), Some(src)) => dst.copy_from_slice(src),
        _ => {
            return Err(CredSspReadError::MalformedBer(
                "CredSSP header slice out of range".into(),
            ));
        }
    }
    let payload_dst = buf
        .get_mut(header_size..)
        .ok_or_else(|| CredSspReadError::MalformedBer("CredSSP payload slice error".into()))?;
    timeout(timeout_duration, stream.read_exact(payload_dst))
        .await
        .map_err(|elapsed| {
            CredSspReadError::Timeout(format!("CredSSP payload read timeout: {elapsed}"))
        })?
        .map_err(|io_err| classify_credssp_io("CredSSP payload read", io_err))?;

    Ok(buf)
}

// ============================================================================
// X.224 Protocol
// ============================================================================

/// Maximum username length embedded in the X.224 `mstshash` cookie. The
/// X.224 length-indicator byte caps the whole CR payload at 255 bytes, so an
/// unbounded username used to fail the entire connection attempt.
const MAX_X224_COOKIE_USERNAME: usize = 48;

/// Sanitize a username for the X.224 `Cookie: mstshash=` value: keep only
/// cookie-safe ASCII (`A-Za-z0-9._-@\`), dropping CR/LF and every other
/// control/delimiter byte (header injection), then truncate to
/// [`MAX_X224_COOKIE_USERNAME`] bytes at a char boundary. An empty result
/// falls back to the historical default.
fn sanitize_cookie_username(user: &str) -> String {
    let cleaned: String = user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '\\'))
        .collect();
    let truncated: String = cleaned.chars().take(MAX_X224_COOKIE_USERNAME).collect();
    if truncated.is_empty() {
        "rustsploit".to_string()
    } else {
        truncated
    }
}

fn build_x224_cr(cookie: &str, protocols: u32) -> Result<Vec<u8>> {
    let cookie_str = format!("Cookie: mstshash={}\r\n", sanitize_cookie_username(cookie));
    let cookie_bytes = cookie_str.as_bytes();
    // Negotiation Request: type(1) + flags(1) + length(2) + protocols(4) = 8
    let x224_payload_len = 6 + cookie_bytes.len() + 8; // 6 = CR fields after length
    let tpkt_len = 4 + 1 + x224_payload_len; // TPKT(4) + LI(1) + payload

    let mut pdu = Vec::with_capacity(tpkt_len);
    // TPKT header
    let tpkt_u16 = u16::try_from(tpkt_len).map_err(|e| {
        anyhow!(
            "X.224 connection request too large ({} bytes); max cookie length ~500 bytes: {e}",
            tpkt_len
        )
    })?;
    let [tpkt_hi, tpkt_lo] = tpkt_u16.to_be_bytes();
    pdu.extend_from_slice(&[TPKT_VERSION, 0, tpkt_hi, tpkt_lo]);
    // X.224 CR
    let x224_len_u8 = u8::try_from(x224_payload_len).map_err(|e| {
        anyhow!(
            "X.224 payload length too large ({} bytes); max cookie length ~500 bytes: {e}",
            x224_payload_len
        )
    })?;
    pdu.push(x224_len_u8); // length indicator
    pdu.push(X224_TYPE_CR);
    pdu.extend_from_slice(&[0, 0, 0, 0, 0]); // dst-ref(2) + src-ref(2) + class(1)
    pdu.extend_from_slice(cookie_bytes);
    // RDP Negotiation Request
    pdu.push(RDP_NEG_REQ);
    pdu.push(0x00); // flags
    pdu.extend_from_slice(&8u16.to_le_bytes()); // length = 8
    pdu.extend_from_slice(&protocols.to_le_bytes());
    Ok(pdu)
}

fn parse_x224_cc(data: &[u8]) -> Result<u32> {
    if data.len() < 11 {
        return Err(anyhow!("CC too short ({}B)", data.len()));
    }
    let [version_byte, _, len_hi, len_lo, _, x224_type, ..] = match data {
        [a, b, c, d, e, f, ..] => [*a, *b, *c, *d, *e, *f],
        _ => return Err(anyhow!("CC too short ({}B)", data.len())),
    };
    if version_byte != TPKT_VERSION {
        return Err(anyhow!("Bad TPKT version 0x{:02x}", version_byte));
    }
    let tpkt_len = (usize::from(len_hi) << 8) | usize::from(len_lo);
    if data.len() < tpkt_len {
        return Err(anyhow!("Truncated CC"));
    }
    if x224_type & 0xF0 != X224_TYPE_CC {
        return Err(anyhow!("Not CC (type=0x{:02x})", x224_type));
    }
    // Check for negotiation response (last 8 bytes of TPKT)
    if tpkt_len >= 19
        && let Some(off) = tpkt_len.checked_sub(8)
        && let Some(neg) = data.get(off..off + 8)
        && let Some(&neg_type) = neg.first()
        && let Some(code_bytes) = neg.get(4..8)
        && let Some(code_arr) = <[u8; 4]>::try_from(code_bytes).ok()
    {
        if neg_type == RDP_NEG_RSP {
            return Ok(u32::from_le_bytes(code_arr));
        } else if neg_type == RDP_NEG_FAILURE {
            let failure_code = u32::from_le_bytes(code_arr);
            return Err(anyhow!(
                "Server rejected negotiation (failure code: 0x{:08x})",
                failure_code
            ));
        }
    }
    Ok(PROTO_RDP)
}

// ============================================================================
// TLS Upgrade
// ============================================================================

async fn tls_upgrade(
    stream: TcpStream,
    addr: &str,
    timeout_duration: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connector = crate::native::async_tls::make_dangerous_tls_connector();
    // Extract host — handle IPv6 bracket notation like [::1]:3389
    let host = if addr.starts_with('[') {
        addr.split(']')
            .next()
            .unwrap_or("localhost")
            .trim_start_matches('[')
    } else {
        addr.split(':').next().unwrap_or("localhost")
    };
    let server_name = crate::utils::network::server_name_with_fallback(host, "localhost")
        .map_err(|e| anyhow!("Invalid server name: {e}"))?;

    match timeout(timeout_duration, connector.connect(server_name, stream)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(e)) => Err(anyhow!("TLS handshake failed: {}", e)),
        Err(e) => Err(anyhow!("TLS handshake timeout: {e}")),
    }
}

// ============================================================================
// CredSSP + NTLM Authentication
// ============================================================================

/// Split `DOMAIN\user` into `(domain, user)`, or `("", user)` if no backslash.
fn split_domain_user(raw: &str) -> (&str, &str) {
    match raw.split_once('\\') {
        Some((dom, usr)) => (dom, usr),
        None => ("", raw),
    }
}

/// Extract the SubjectPublicKey BIT STRING content bytes (used by MS-CSSP
/// `pubKeyAuth` binding) from a DER-encoded X.509 certificate.
fn extract_x509_subject_public_key(cert_der: &[u8]) -> Option<Vec<u8>> {
    // Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
    let mut pos = 0usize;
    if *cert_der.get(pos)? != 0x30 {
        return None;
    }
    pos += 1;
    let cert_len = ber_read_len(cert_der, &mut pos).ok()?;
    let cert_end = pos.checked_add(cert_len)?.min(cert_der.len());
    let cert_body = cert_der.get(pos..cert_end)?;

    // TBSCertificate ::= SEQUENCE {
    //   [0] version OPTIONAL,
    //   serialNumber INTEGER,
    //   signature AlgorithmIdentifier,
    //   issuer Name,
    //   validity Validity,
    //   subject Name,
    //   subjectPublicKeyInfo SubjectPublicKeyInfo, ...
    // }
    let mut tpos = 0usize;
    if *cert_body.get(tpos)? != 0x30 {
        return None;
    }
    tpos += 1;
    let tbs_len = ber_read_len(cert_body, &mut tpos).ok()?;
    let tbs_end = tpos.checked_add(tbs_len)?.min(cert_body.len());
    let tbs = cert_body.get(tpos..tbs_end)?;

    let mut cur = 0usize;
    // Skip optional [0] EXPLICIT version
    if tbs.get(cur) == Some(&0xA0) {
        cur += 1;
        let flen = ber_read_len(tbs, &mut cur).ok()?;
        cur = cur.checked_add(flen)?;
    }
    // Skip 5 mandatory fields: serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        if cur >= tbs.len() {
            return None;
        }
        cur += 1;
        let flen = ber_read_len(tbs, &mut cur).ok()?;
        cur = cur.checked_add(flen)?;
    }
    // subjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    if *tbs.get(cur)? != 0x30 {
        return None;
    }
    cur += 1;
    let spki_len = ber_read_len(tbs, &mut cur).ok()?;
    let spki_end = cur.checked_add(spki_len)?.min(tbs.len());
    let spki = tbs.get(cur..spki_end)?;

    // Skip algorithm SEQUENCE inside SubjectPublicKeyInfo
    let mut spos = 0usize;
    if *spki.get(spos)? != 0x30 {
        return None;
    }
    spos += 1;
    let alg_len = ber_read_len(spki, &mut spos).ok()?;
    spos = spos.checked_add(alg_len)?;
    // subjectPublicKey BIT STRING (tag 0x03; first content byte is unused-bits count)
    if *spki.get(spos)? != 0x03 {
        return None;
    }
    spos += 1;
    let bit_len = ber_read_len(spki, &mut spos).ok()?;
    if bit_len < 2 {
        return None;
    }
    let bit_end = spos.checked_add(bit_len)?;
    spki.get(spos + 1..bit_end).map(|b| b.to_vec())
}

/// Minimal stateful RC4 cipher for NTLMSSP GSS_Wrap sealing (seq 0).
struct Rc4State {
    s: [u8; 256],
    i: usize,
    j: usize,
}

impl Rc4State {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = u8::try_from(idx).unwrap_or(0);
        }
        if !key.is_empty() {
            let mut j = 0usize;
            for i in 0..256 {
                let si = s.get(i).copied().unwrap_or(0);
                let ki = key.get(i % key.len()).copied().unwrap_or(0);
                j = (j + usize::from(si) + usize::from(ki)) & 0xff;
                s.swap(i, j);
            }
        }
        Self { s, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &byte in data {
            self.i = (self.i + 1) & 0xff;
            let si = self.s.get(self.i).copied().unwrap_or(0);
            self.j = (self.j + usize::from(si)) & 0xff;
            self.s.swap(self.i, self.j);
            let si2 = self.s.get(self.i).copied().unwrap_or(0);
            let sj2 = self.s.get(self.j).copied().unwrap_or(0);
            let k = self
                .s
                .get((usize::from(si2) + usize::from(sj2)) & 0xff)
                .copied()
                .unwrap_or(0);
            out.push(byte ^ k);
        }
        out
    }
}

/// Build CredSSP v6 `pubKeyAuth` (MS-CSSP §3.1.5 + MS-NLMP §3.4.4.2 GSS_Wrap).
fn build_credssp_v6_pubkey_auth(
    session_base_key: &[u8; 16],
    client_nonce: &[u8; 32],
    server_pubkey: &[u8],
) -> Vec<u8> {
    use sha2::Digest;
    // Client-to-server binding hash for CredSSP v6
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"CredSSP Client-To-Server Binding Hash\0");
    hasher.update(client_nonce);
    hasher.update(server_pubkey);
    let binding_hash = hasher.finalize();

    // Derive NTLM2 client signing & sealing keys from ExportedSessionKey
    let mut sign_input = Vec::with_capacity(16 + 60);
    sign_input.extend_from_slice(session_base_key);
    sign_input.extend_from_slice(b"session key to client-to-server signing key magic constant\0");
    let sign_key = md5::compute(&sign_input).0; // audit-allow: MS-NLMP v2 mandates MD5

    let mut seal_input = Vec::with_capacity(16 + 60);
    seal_input.extend_from_slice(session_base_key);
    seal_input.extend_from_slice(b"session key to client-to-server sealing key magic constant\0");
    let seal_key = md5::compute(&seal_input).0; // audit-allow: MS-NLMP v2 mandates MD5

    let seq_num = 0u32.to_le_bytes();
    let mut mac_input = Vec::with_capacity(4 + binding_hash.len());
    mac_input.extend_from_slice(&seq_num);
    mac_input.extend_from_slice(&binding_hash);
    let full_mac = hmac_md5(&sign_key, &mac_input);
    let mac_prefix = full_mac.get(..8).unwrap_or(&[]);

    let mut rc4 = Rc4State::new(&seal_key);
    let encrypted_hash = rc4.apply(&binding_hash);

    // NTLMSSP_MESSAGE_SIGNATURE (16 bytes) || encrypted binding hash (32 bytes)
    let mut out = Vec::with_capacity(16 + encrypted_hash.len());
    out.extend_from_slice(&1u32.to_le_bytes()); // Version = 1
    out.extend_from_slice(mac_prefix);
    out.extend_from_slice(&seq_num);
    out.extend_from_slice(&encrypted_hash);
    out
}

async fn credssp_authenticate<S>(
    mut stream: S,
    user: &str,
    pass: &str,
    server_pubkey: Option<&[u8]>,
    timeout_duration: Duration,
) -> Result<RdpLoginResult>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    // Step 1: Send TSRequest with NTLM Negotiate (Type 1)
    let ntlm_negotiate = build_ntlm_negotiate();
    let spnego_init = wrap_spnego_init(&ntlm_negotiate);
    let ts_req1 = build_ts_request(6, Some(&spnego_init), None, None, None);

    match timeout(timeout_duration, stream.write_all(&ts_req1)).await {
        Err(elapsed) => {
            return Ok(RdpLoginResult::ConnectionFailed(format!(
                "CredSSP write timeout: {}",
                elapsed
            )));
        }
        Ok(Err(io_err)) => {
            return Ok(RdpLoginResult::ConnectionFailed(format!(
                "CredSSP write I/O error: {}",
                io_err
            )));
        }
        Ok(Ok(())) => {}
    }

    // Step 2: Read TSRequest with NTLM Challenge (Type 2)
    let challenge_buf = match read_credssp_message(&mut stream, timeout_duration).await {
        Ok(buf) => buf,
        Err(CredSspReadError::Timeout(msg)) | Err(CredSspReadError::Io(msg)) => {
            return Ok(RdpLoginResult::ConnectionFailed(msg));
        }
        Err(e) => {
            return Ok(RdpLoginResult::ProtocolError(format!(
                "CredSSP challenge read: {}",
                e
            )));
        }
    };

    let ts_resp = match parse_ts_request(&challenge_buf) {
        Ok(r) => r,
        Err(e) => {
            return Ok(RdpLoginResult::ProtocolError(format!(
                "TSRequest parse: {}",
                e
            )));
        }
    };

    // Check for error code → auth failed
    if let Some(err_code) = ts_resp.error_code
        && err_code != 0
    {
        return Ok(RdpLoginResult::AuthFailed);
    }

    let nego_token = match ts_resp.nego_tokens {
        Some(t) => t,
        None => {
            return Ok(RdpLoginResult::ProtocolError(
                "No negoToken in challenge".into(),
            ));
        }
    };

    // Unwrap SPNEGO to get NTLM Challenge
    let ntlm_challenge_bytes = unwrap_spnego_response(&nego_token).unwrap_or(nego_token.clone());

    let challenge = match parse_ntlm_challenge(&ntlm_challenge_bytes) {
        Ok(c) => c,
        Err(e) => {
            return Ok(RdpLoginResult::ProtocolError(format!(
                "NTLM challenge: {}",
                e
            )));
        }
    };

    // Step 3: Build NTLM Authenticate (Type 3) + CredSSP v6 pubKeyAuth + clientNonce
    let (domain, username) = split_domain_user(user);
    let (ntlm_auth, session_base_key) =
        match build_ntlm_authenticate(username, pass, domain, &challenge) {
            Ok(v) => v,
            Err(e) => {
                return Ok(RdpLoginResult::ProtocolError(format!(
                    "NTLM authenticate build: {e}"
                )));
            }
        };
    let spnego_resp = wrap_spnego_response(&ntlm_auth);
    let (pubkey_auth_vec, client_nonce_arr) = match server_pubkey {
        Some(pk) => {
            let nonce: [u8; 32] = rand::random();
            let sealed = build_credssp_v6_pubkey_auth(&session_base_key, &nonce, pk);
            (Some(sealed), Some(nonce))
        }
        None => (None, None),
    };
    let ts_req3 = build_ts_request(
        6,
        Some(&spnego_resp),
        None,
        pubkey_auth_vec.as_deref(),
        client_nonce_arr.as_ref().map(|n| n.as_slice()),
    );

    match timeout(timeout_duration, stream.write_all(&ts_req3)).await {
        Err(elapsed) => {
            return Ok(RdpLoginResult::ConnectionFailed(format!(
                "CredSSP auth write timeout: {}",
                elapsed
            )));
        }
        Ok(Err(io_err)) => {
            return Ok(RdpLoginResult::ConnectionFailed(format!(
                "CredSSP auth write I/O error: {}",
                io_err
            )));
        }
        Ok(Ok(())) => {}
    }

    // Step 4: Read final response — distinguish clean peer close (bad creds)
    // from network timeout/I/O failures and malformed BER framing.
    let final_buf = match read_credssp_message(&mut stream, timeout_duration).await {
        Ok(buf) => buf,
        Err(CredSspReadError::PeerClosed(msg)) => {
            tracing::debug!("CredSSP peer closed connection after auth: {msg}");
            return Ok(RdpLoginResult::AuthFailed);
        }
        Err(CredSspReadError::Timeout(msg)) | Err(CredSspReadError::Io(msg)) => {
            return Ok(RdpLoginResult::ConnectionFailed(msg));
        }
        Err(CredSspReadError::MalformedBer(msg)) => {
            return Ok(RdpLoginResult::ProtocolError(msg));
        }
    };

    // Parse final TSRequest
    match parse_ts_request(&final_buf) {
        Ok(resp) => {
            if let Some(err) = resp.error_code
                && err != 0
            {
                return Ok(RdpLoginResult::AuthFailed);
            }
            // If we get pubKeyAuth back → success
            if resp.pub_key_auth.is_some() {
                return Ok(RdpLoginResult::Success);
            }
            // If we get negoTokens back, this is a continuation, not success
            if resp.nego_tokens.is_some() {
                // Server sent more negotiation tokens -- multi-round SPNEGO not supported
                return Ok(RdpLoginResult::ProtocolError(
                    "Multi-round SPNEGO negotiation not supported".into(),
                ));
            }
            Ok(RdpLoginResult::AuthFailed)
        }
        Err(e) => {
            tracing::debug!("TSRequest parse failed: {e}");
            Ok(RdpLoginResult::ProtocolError(format!(
                "TSRequest parse: {e}"
            )))
        }
    }
}

// ============================================================================
// NTLM Message Building
// ============================================================================

fn to_utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

fn build_ntlm_negotiate() -> Vec<u8> {
    let mut msg = Vec::with_capacity(40);
    msg.extend_from_slice(NTLMSSP_SIG);
    msg.extend_from_slice(&1u32.to_le_bytes()); // Type 1
    msg.extend_from_slice(&NTLM_FLAGS.to_le_bytes());
    msg.extend_from_slice(&[0u8; 8]); // DomainName (empty)
    msg.extend_from_slice(&[0u8; 8]); // Workstation (empty)
    msg
}

struct NtlmChallenge {
    flags: u32,
    server_challenge: [u8; 8],
    target_info: Vec<u8>,
}

/// Hard cap on `target_info` we'll honour from a server-supplied NTLM
/// challenge. Real challenges top out around 1–2 KB; anything larger is
/// almost certainly a malformed/abusive server. Bounded by the upstream
/// 8 KB read buffer, but we tighten it here so a future buffer resize can't
/// regress the limit.
const MAX_NTLM_TARGET_INFO: usize = 4096;

fn parse_ntlm_challenge(data: &[u8]) -> Result<NtlmChallenge> {
    if data.len() < 32 {
        return Err(anyhow!("Challenge too short"));
    }
    match data.get(..8) {
        Some(sig) if sig == NTLMSSP_SIG.as_slice() => {}
        _ => return Err(anyhow!("Bad NTLMSSP sig")),
    }
    let msg_type = match data.get(8..12).and_then(|s| <[u8; 4]>::try_from(s).ok()) {
        Some(b) => u32::from_le_bytes(b),
        None => return Err(anyhow!("Challenge too short")),
    };
    if msg_type != 2 {
        return Err(anyhow!("Not Type 2"));
    }
    let flags = match data.get(20..24).and_then(|s| <[u8; 4]>::try_from(s).ok()) {
        Some(b) => u32::from_le_bytes(b),
        None => return Err(anyhow!("Challenge too short")),
    };
    let mut server_challenge = [0u8; 8];
    match data.get(24..32) {
        Some(ch) => server_challenge.copy_from_slice(ch),
        None => return Err(anyhow!("Challenge too short")),
    }

    let mut target_info = Vec::new();
    if data.len() >= 48 {
        let ti_len = usize::from(u16::from_le_bytes([
            match data.get(40) {
                Some(v) => *v,
                None => return Err(anyhow!("Challenge too short")),
            },
            match data.get(41) {
                Some(v) => *v,
                None => return Err(anyhow!("Challenge too short")),
            },
        ]));
        let ti_off = usize::try_from(u32::from_le_bytes([
            match data.get(44) {
                Some(v) => *v,
                None => return Err(anyhow!("Challenge too short")),
            },
            match data.get(45) {
                Some(v) => *v,
                None => return Err(anyhow!("Challenge too short")),
            },
            match data.get(46) {
                Some(v) => *v,
                None => return Err(anyhow!("Challenge too short")),
            },
            match data.get(47) {
                Some(v) => *v,
                None => return Err(anyhow!("Challenge too short")),
            },
        ]))
        .unwrap_or(usize::MAX);
        if ti_len > MAX_NTLM_TARGET_INFO {
            return Err(anyhow!("NTLM target_info too large: {} bytes", ti_len));
        }
        // checked_add prevents wrap on 32-bit usize where ti_off + ti_len
        // could overflow. Without this, a malicious NTLM challenge could
        // make the bounds check pass and panic on the slice.
        if let Some(end) = ti_off.checked_add(ti_len)
            && let Some(ti_slice) = data.get(ti_off..end)
        {
            target_info = ti_slice.to_vec();
        }
    }
    Ok(NtlmChallenge {
        flags,
        server_challenge,
        target_info,
    })
}

/// Checked `usize` → `u16` for an NTLM security-buffer length. Long
/// usernames/domains used to truncate silently with `as u16`, corrupting
/// the Type 3 layout; oversize is now a hard error.
fn secbuf_len(len: usize, field: &str) -> Result<u16> {
    u16::try_from(len).map_err(|e| anyhow!("NTLM {field} too long ({len} bytes, max 65535): {e}"))
}

fn checked_u32_len(len: usize, field: &str) -> Result<u32> {
    u32::try_from(len).map_err(|e| anyhow!("NTLM {field} too long ({len} bytes): {e}"))
}

fn build_ntlm_authenticate(
    user: &str,
    pass: &str,
    domain: &str,
    ch: &NtlmChallenge,
) -> Result<(Vec<u8>, [u8; 16])> {
    // NT Hash = MD4(UTF16LE(password))
    let nt_hash = md4_hash(&to_utf16le(pass));
    // ResponseKeyNT = HMAC_MD5(NT_Hash, UTF16LE(UPPER(user) + domain))
    let identity = format!("{}{}", user.to_uppercase(), domain);
    let response_key = hmac_md5(&nt_hash, &to_utf16le(&identity));

    // Client blob
    let client_challenge: [u8; 8] = rand::random();
    let timestamp = windows_filetime_now()?;
    let mut blob = Vec::new();
    blob.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    blob.extend_from_slice(&timestamp);
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&[0x00; 4]);
    blob.extend_from_slice(&ch.target_info);
    blob.extend_from_slice(&[0x00; 4]);

    // NTProofStr + blob, and SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)
    let mut proof_input = ch.server_challenge.to_vec();
    proof_input.extend_from_slice(&blob);
    let nt_proof = hmac_md5(&response_key, &proof_input);
    let session_base_key = hmac_md5(&response_key, &nt_proof);
    let mut nt_response = nt_proof.to_vec();
    nt_response.extend_from_slice(&blob);

    let lm_response = vec![0u8; 24];
    let domain_b = to_utf16le(domain);
    let user_b = to_utf16le(user);
    let ws_b = to_utf16le("RST");

    let base: u32 = 88;
    let lm_off = base;
    let nt_off = lm_off
        .checked_add(checked_u32_len(lm_response.len(), "LMResponse")?)
        .ok_or_else(|| anyhow!("NTLM payload offset overflow"))?;
    let dom_off = nt_off
        .checked_add(checked_u32_len(nt_response.len(), "NTResponse")?)
        .ok_or_else(|| anyhow!("NTLM payload offset overflow"))?;
    let usr_off = dom_off
        .checked_add(checked_u32_len(domain_b.len(), "DomainName")?)
        .ok_or_else(|| anyhow!("NTLM payload offset overflow"))?;
    let ws_off = usr_off
        .checked_add(checked_u32_len(user_b.len(), "UserName")?)
        .ok_or_else(|| anyhow!("NTLM payload offset overflow"))?;
    let sk_off = ws_off
        .checked_add(checked_u32_len(ws_b.len(), "Workstation")?)
        .ok_or_else(|| anyhow!("NTLM payload offset overflow"))?;

    let mut msg = Vec::new();
    msg.extend_from_slice(NTLMSSP_SIG);
    msg.extend_from_slice(&3u32.to_le_bytes()); // Type 3

    // Security buffer fields: Len(2) + MaxLen(2) + Offset(4), each length
    // checked-converted (oversize errors instead of truncating to u16).
    fn push_secbuf(v: &mut Vec<u8>, payload: &[u8], field: &str, off: u32) -> Result<()> {
        let len = secbuf_len(payload.len(), field)?;
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&off.to_le_bytes());
        Ok(())
    }
    push_secbuf(&mut msg, &lm_response, "LMResponse", lm_off)?;
    push_secbuf(&mut msg, &nt_response, "NTResponse", nt_off)?;
    push_secbuf(&mut msg, &domain_b, "DomainName", dom_off)?;
    push_secbuf(&mut msg, &user_b, "UserName", usr_off)?;
    push_secbuf(&mut msg, &ws_b, "Workstation", ws_off)?;
    push_secbuf(&mut msg, &[], "EncryptedRandomSessionKey", sk_off)?; // empty
    // Intersect advertised client flags with server flags so unsupported
    // features (KEY_EXCH, VERSION, etc.) are never falsely echoed back.
    let mut negotiated_flags = NTLM_FLAGS & ch.flags;
    if !ch.target_info.is_empty() && (ch.flags & NTLM_FLAG_TARGET_INFO) != 0 {
        negotiated_flags |= NTLM_FLAG_TARGET_INFO;
    }
    msg.extend_from_slice(&negotiated_flags.to_le_bytes());

    // Pad to base offset
    while msg.len() < usize::try_from(base).unwrap_or(usize::MAX) {
        msg.push(0);
    }

    // Payloads in order
    msg.extend_from_slice(&lm_response);
    msg.extend_from_slice(&nt_response);
    msg.extend_from_slice(&domain_b);
    msg.extend_from_slice(&user_b);
    msg.extend_from_slice(&ws_b);
    Ok((msg, session_base_key))
}

/// Windows FILETIME offset between the Unix epoch and 1601-01-01, in 100ns.
const WINDOWS_FILETIME_UNIX_OFFSET: u64 = 116_444_736_000_000_000;

fn windows_filetime_from_duration(dur: std::time::Duration) -> Result<[u8; 8]> {
    let intervals = u64::try_from(dur.as_nanos() / 100)
        .map_err(|e| anyhow!("system time too far in the future for FILETIME: {e}"))?;
    let ft = intervals
        .checked_add(WINDOWS_FILETIME_UNIX_OFFSET)
        .ok_or_else(|| anyhow!("system time overflowed FILETIME range"))?;
    Ok(ft.to_le_bytes())
}

fn windows_filetime_at(t: std::time::SystemTime) -> Result<[u8; 8]> {
    // A pre-epoch clock (bad RTC, VM snapshot) must error loudly here
    // instead of defaulting to a 1601 timestamp no server will accept.
    let dur = t
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| anyhow!("system clock is before the Unix epoch: {e}"))?;
    windows_filetime_from_duration(dur)
}

fn windows_filetime_now() -> Result<[u8; 8]> {
    windows_filetime_at(std::time::SystemTime::now())
}

// ============================================================================
// Inline MD4 (RFC 1320) - for NTLM NT password hash
// ============================================================================

fn md4_hash(data: &[u8]) -> [u8; 16] {
    let bit_len = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a, mut b, mut c, mut d) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);

    for block in msg.chunks_exact(64) {
        let mut x = [0u32; 16];
        for (slot, word) in x.iter_mut().zip(block.chunks_exact(4)) {
            if let [b0, b1, b2, b3] = *word {
                *slot = u32::from_le_bytes([b0, b1, b2, b3]);
            }
        }
        let (aa, bb, cc, dd) = (a, b, c, d);

        macro_rules! round1 {
            ($a:expr,$b:expr,$c:expr,$d:expr,$k:expr,$s:expr) => {
                $a = ($a.wrapping_add(($b & $c) | (!$b & $d)).wrapping_add(x[$k])).rotate_left($s);
            };
        }
        round1!(a, b, c, d, 0, 3);
        round1!(d, a, b, c, 1, 7);
        round1!(c, d, a, b, 2, 11);
        round1!(b, c, d, a, 3, 19);
        round1!(a, b, c, d, 4, 3);
        round1!(d, a, b, c, 5, 7);
        round1!(c, d, a, b, 6, 11);
        round1!(b, c, d, a, 7, 19);
        round1!(a, b, c, d, 8, 3);
        round1!(d, a, b, c, 9, 7);
        round1!(c, d, a, b, 10, 11);
        round1!(b, c, d, a, 11, 19);
        round1!(a, b, c, d, 12, 3);
        round1!(d, a, b, c, 13, 7);
        round1!(c, d, a, b, 14, 11);
        round1!(b, c, d, a, 15, 19);

        macro_rules! round2 {
            ($a:expr,$b:expr,$c:expr,$d:expr,$k:expr,$s:expr) => {
                $a = ($a
                    .wrapping_add(($b & $c) | ($b & $d) | ($c & $d))
                    .wrapping_add(x[$k])
                    .wrapping_add(0x5A827999))
                .rotate_left($s);
            };
        }
        round2!(a, b, c, d, 0, 3);
        round2!(d, a, b, c, 4, 5);
        round2!(c, d, a, b, 8, 9);
        round2!(b, c, d, a, 12, 13);
        round2!(a, b, c, d, 1, 3);
        round2!(d, a, b, c, 5, 5);
        round2!(c, d, a, b, 9, 9);
        round2!(b, c, d, a, 13, 13);
        round2!(a, b, c, d, 2, 3);
        round2!(d, a, b, c, 6, 5);
        round2!(c, d, a, b, 10, 9);
        round2!(b, c, d, a, 14, 13);
        round2!(a, b, c, d, 3, 3);
        round2!(d, a, b, c, 7, 5);
        round2!(c, d, a, b, 11, 9);
        round2!(b, c, d, a, 15, 13);

        macro_rules! round3 {
            ($a:expr,$b:expr,$c:expr,$d:expr,$k:expr,$s:expr) => {
                $a = ($a
                    .wrapping_add($b ^ $c ^ $d)
                    .wrapping_add(x[$k])
                    .wrapping_add(0x6ED9EBA1))
                .rotate_left($s);
            };
        }
        round3!(a, b, c, d, 0, 3);
        round3!(d, a, b, c, 8, 9);
        round3!(c, d, a, b, 4, 11);
        round3!(b, c, d, a, 12, 15);
        round3!(a, b, c, d, 2, 3);
        round3!(d, a, b, c, 10, 9);
        round3!(c, d, a, b, 6, 11);
        round3!(b, c, d, a, 14, 15);
        round3!(a, b, c, d, 1, 3);
        round3!(d, a, b, c, 9, 9);
        round3!(c, d, a, b, 5, 11);
        round3!(b, c, d, a, 13, 15);
        round3!(a, b, c, d, 3, 3);
        round3!(d, a, b, c, 11, 9);
        round3!(c, d, a, b, 7, 11);
        round3!(b, c, d, a, 15, 15);

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = [0u8; 16];
    for (dst, word) in out.chunks_exact_mut(4).zip([a, b, c, d]) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    out
}

// ============================================================================
// Inline HMAC-MD5 - for NTLMv2
// ============================================================================

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let h = md5::compute(key);
        if let Some(dst) = key_block.get_mut(..16) {
            dst.copy_from_slice(&h.0);
        }
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner = ipad.to_vec();
    inner.extend_from_slice(data);
    let inner_hash = md5::compute(&inner);

    let mut outer = opad.to_vec();
    outer.extend_from_slice(&inner_hash.0);
    md5::compute(&outer).0
}

// ============================================================================
// CredSSP TSRequest ASN.1 (minimal BER)
// ============================================================================

struct TsRequestData {
    nego_tokens: Option<Vec<u8>>,
    auth_info: Option<Vec<u8>>,
    pub_key_auth: Option<Vec<u8>>,
    error_code: Option<i64>,
}

fn ber_len(buf: &mut Vec<u8>, len: usize) {
    // Each branch range-guards its field widths; conversions saturate
    // instead of truncating for lengths beyond the 4-octet form.
    if len < 0x80 {
        buf.push(u8::try_from(len).unwrap_or(0));
    } else if len < 0x100 {
        buf.push(0x81);
        buf.push(u8::try_from(len).unwrap_or(0));
    } else if len < 0x10000 {
        let [hi, lo] = u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes();
        buf.push(0x82);
        buf.extend_from_slice(&[hi, lo]);
    } else if len < 0x1000000 {
        let [_, b1, b2, b3] = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        buf.push(0x83);
        buf.extend_from_slice(&[b1, b2, b3]);
    } else {
        let [b0, b1, b2, b3] = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        buf.push(0x84);
        buf.extend_from_slice(&[b0, b1, b2, b3]);
    }
}

fn ber_read_len(data: &[u8], pos: &mut usize) -> Result<usize> {
    let b = *data
        .get(*pos)
        .ok_or_else(|| anyhow!("BER length: read past end of data"))?;
    *pos += 1;
    if b < 0x80 {
        return Ok(usize::from(b));
    }
    let nb = usize::from(b & 0x7f);
    if nb == 0 {
        anyhow::bail!("BER length: indefinite length (0x80) unsupported");
    }
    if nb > std::mem::size_of::<usize>() {
        anyhow::bail!("BER length field too large: {} octets", nb);
    }
    let mut val = 0usize;
    for _ in 0..nb {
        let next = *data
            .get(*pos)
            .ok_or_else(|| anyhow!("BER length: truncated multi-byte length"))?;
        val = (val << 8) | usize::from(next);
        *pos += 1;
    }
    Ok(val)
}

fn build_ts_request(
    version: u32,
    nego: Option<&[u8]>,
    auth: Option<&[u8]>,
    pubkey: Option<&[u8]>,
    client_nonce: Option<&[u8]>,
) -> Vec<u8> {
    let mut inner = Vec::new();

    // version [0] INTEGER
    let ver_bytes = encode_ber_int(i64::try_from(version).unwrap_or(i64::MAX));
    let mut ver_val = vec![0x02]; // INTEGER tag
    ber_len(&mut ver_val, ver_bytes.len());
    ver_val.extend(&ver_bytes);
    let mut ver_ctx = vec![0xA0]; // [0]
    ber_len(&mut ver_ctx, ver_val.len());
    ver_ctx.extend(ver_val);
    inner.extend(ver_ctx);

    // negoTokens [1]
    if let Some(token) = nego {
        let mut octet = vec![0x04];
        ber_len(&mut octet, token.len());
        octet.extend(token);
        let mut ctx0 = vec![0xA0];
        ber_len(&mut ctx0, octet.len());
        ctx0.extend(octet);
        let mut seq1 = vec![0x30];
        ber_len(&mut seq1, ctx0.len());
        seq1.extend(ctx0);
        let mut seqof = vec![0x30];
        ber_len(&mut seqof, seq1.len());
        seqof.extend(seq1);
        let mut ctx1 = vec![0xA1];
        ber_len(&mut ctx1, seqof.len());
        ctx1.extend(seqof);
        inner.extend(ctx1);
    }

    if let Some(a) = auth {
        let mut octet = vec![0x04];
        ber_len(&mut octet, a.len());
        octet.extend(a);
        let mut ctx2 = vec![0xA2];
        ber_len(&mut ctx2, octet.len());
        ctx2.extend(octet);
        inner.extend(ctx2);
    }

    if let Some(pk) = pubkey {
        let mut octet = vec![0x04];
        ber_len(&mut octet, pk.len());
        octet.extend(pk);
        let mut ctx3 = vec![0xA3];
        ber_len(&mut ctx3, octet.len());
        ctx3.extend(octet);
        inner.extend(ctx3);
    }

    if let Some(nonce) = client_nonce {
        let mut octet = vec![0x04];
        ber_len(&mut octet, nonce.len());
        octet.extend(nonce);
        let mut ctx5 = vec![0xA5];
        ber_len(&mut ctx5, octet.len());
        ctx5.extend(octet);
        inner.extend(ctx5);
    }

    let mut result = vec![0x30]; // SEQUENCE
    ber_len(&mut result, inner.len());
    result.extend(inner);
    result
}

fn parse_ts_request(data: &[u8]) -> Result<TsRequestData> {
    let mut pos = 0;
    if data.get(pos) != Some(&0x30) {
        return Err(anyhow!("Not a SEQUENCE"));
    }
    pos += 1;
    let seq_len = ber_read_len(data, &mut pos)?;
    let seq_end = pos
        .checked_add(seq_len)
        .map_or(data.len(), |e| e.min(data.len()));

    let mut result = TsRequestData {
        nego_tokens: None,
        auth_info: None,
        pub_key_auth: None,
        error_code: None,
    };

    while pos < data.len() && pos < seq_end {
        let Some(&tag) = data.get(pos) else {
            break;
        };
        pos += 1;
        let field_len = ber_read_len(data, &mut pos)?;
        let field_end = match pos.checked_add(field_len) {
            Some(e) if e <= data.len() => e,
            _ => break,
        };
        let field_data: &[u8] = match data.get(pos..field_end) {
            Some(s) => s,
            None => break,
        };

        match tag {
            0xA0 => { /* version - skip */ }
            0xA1 => {
                result.nego_tokens = Some(extract_nested_octet(field_data)?);
            }
            0xA2 => {
                result.auth_info = Some(extract_octet(field_data)?);
            }
            0xA3 => {
                result.pub_key_auth = Some(extract_octet(field_data)?);
            }
            0xA4 => {
                if let Some(val) = extract_integer(field_data)? {
                    result.error_code = Some(val);
                }
            }
            _ => {}
        }
        pos = field_end;
    }
    Ok(result)
}

fn extract_octet(data: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0;
    if data.get(pos) == Some(&0x04) {
        pos += 1;
        let len = ber_read_len(data, &mut pos)?;
        if let Some(end) = pos.checked_add(len)
            && let Some(slice) = data.get(pos..end)
        {
            return Ok(slice.to_vec());
        }
    }
    Ok(data.to_vec())
}

fn extract_nested_octet(data: &[u8]) -> Result<Vec<u8>> {
    // Drill 4 ASN.1 layers: SEQUENCE OF -> SEQUENCE -> [0] -> OCTET STRING
    let mut pos = 0;
    for _ in 0..4 {
        let Some(&tag) = data.get(pos) else {
            return Ok(data.to_vec());
        };
        if tag == 0x30 || tag == 0xA0 || tag == 0x04 {
            pos += 1;
            let len = ber_read_len(data, &mut pos)?;
            if tag == 0x04 {
                let remaining = data.len().saturating_sub(pos);
                let actual_len = len.min(remaining);
                if let Some(slice) = data.get(pos..pos + actual_len) {
                    return Ok(slice.to_vec());
                }
                return Ok(Vec::new());
            }
        } else {
            break;
        }
    }
    Ok(data.to_vec())
}

fn extract_integer(data: &[u8]) -> Result<Option<i64>> {
    let mut pos = 0;
    if data.get(pos) == Some(&0x02) {
        pos += 1;
        let len = ber_read_len(data, &mut pos)?;
        // checked_add guards against a server-controlled `len` overflowing `pos`.
        if len == 0 || pos.checked_add(len).is_none_or(|e| e > data.len()) {
            return Ok(None);
        }
        // Values wider than i64 are not meaningful for CredSSP error codes;
        // the unchecked shift loop used to overflow (panic in debug) on a
        // server-supplied length. Reject instead.
        if len > 8 {
            return Ok(None);
        }
        // Sign-extend: if first byte has high bit set, the value is negative
        let first = match data.get(pos) {
            Some(v) => *v,
            None => return Ok(None),
        };
        let mut val: i64 = if first & 0x80 != 0 { -1 } else { 0 };
        for i in 0..len {
            match data.get(pos + i) {
                Some(b) => val = (val << 8) | i64::from(*b),
                None => return Ok(None),
            }
        }
        return Ok(Some(val));
    }
    Ok(None)
}

fn encode_ber_int(val: i64) -> Vec<u8> {
    if val == 0 {
        return vec![0x00];
    }
    let bytes = val.to_be_bytes();
    if val > 0 {
        // Skip leading zero bytes, but keep a 0x00 prefix if high bit is set
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let tail: &[u8] = match bytes.get(start..) {
            Some(s) => s,
            None => &[],
        };
        if tail.first().is_some_and(|b| b & 0x80 != 0) {
            let mut r = vec![0x00];
            r.extend_from_slice(tail);
            r
        } else {
            tail.to_vec()
        }
    } else {
        // Negative: skip leading 0xFF bytes, but keep one if next byte's high bit is 0
        let start = bytes.iter().position(|&b| b != 0xFF).unwrap_or(7);
        let tail: &[u8] = match bytes.get(start..) {
            Some(s) => s,
            None => &[],
        };
        if tail.first().is_some_and(|b| b & 0x80 == 0) {
            let mut r = vec![0xFF];
            r.extend_from_slice(tail);
            r
        } else {
            tail.to_vec()
        }
    }
}

// ============================================================================
// SPNEGO Wrapping (minimal - just enough for NTLM transport)
// ============================================================================

fn wrap_spnego_init(ntlm_token: &[u8]) -> Vec<u8> {
    // SPNEGO OID
    let spnego_oid: &[u8] = &[0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    // NTLM OID
    let ntlm_oid: &[u8] = &[
        0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
    ];

    // mechToken [2] OCTET STRING
    let mut mech_token = vec![0xA2];
    let mut mt_octet = vec![0x04];
    ber_len(&mut mt_octet, ntlm_token.len());
    mt_octet.extend(ntlm_token);
    ber_len(&mut mech_token, mt_octet.len());
    mech_token.extend(mt_octet);

    // mechTypes [0] SEQUENCE
    let mut mech_types_seq = vec![0x30];
    ber_len(&mut mech_types_seq, ntlm_oid.len());
    mech_types_seq.extend(ntlm_oid);
    let mut mech_types = vec![0xA0];
    ber_len(&mut mech_types, mech_types_seq.len());
    mech_types.extend(mech_types_seq);

    // NegTokenInit SEQUENCE
    let mut neg_init_inner: Vec<u8> = Vec::new();
    neg_init_inner.extend(&mech_types);
    neg_init_inner.extend(&mech_token);
    let mut neg_init = vec![0xA0]; // [0] constructed
    let mut neg_init_seq = vec![0x30];
    ber_len(&mut neg_init_seq, neg_init_inner.len());
    neg_init_seq.extend(neg_init_inner);
    ber_len(&mut neg_init, neg_init_seq.len());
    neg_init.extend(neg_init_seq);

    // Application [0] { OID + NegTokenInit }
    let mut app_inner: Vec<u8> = Vec::new();
    app_inner.extend(spnego_oid);
    app_inner.extend(&neg_init);
    let mut result = vec![0x60]; // Application [0]
    ber_len(&mut result, app_inner.len());
    result.extend(app_inner);
    result
}

fn wrap_spnego_response(ntlm_token: &[u8]) -> Vec<u8> {
    // NegTokenResp [1] SEQUENCE { responseToken [2] OCTET STRING }
    let mut rt_octet = vec![0x04];
    ber_len(&mut rt_octet, ntlm_token.len());
    rt_octet.extend(ntlm_token);
    let mut rt = vec![0xA2];
    ber_len(&mut rt, rt_octet.len());
    rt.extend(rt_octet);
    let mut seq = vec![0x30];
    ber_len(&mut seq, rt.len());
    seq.extend(rt);
    let mut result = vec![0xA1]; // [1] constructed
    ber_len(&mut result, seq.len());
    result.extend(seq);
    result
}

fn unwrap_spnego_response(data: &[u8]) -> Option<Vec<u8>> {
    // Find the NTLM token inside SPNEGO response.
    // Validate that the NTLMSSP signature appears at a reasonable offset
    // (within the first 128 bytes, where a responseToken field would be),
    // not deep in unrelated fields.
    if let Some(pos) = data.windows(8).position(|w| w == NTLMSSP_SIG) {
        if pos > 128 {
            tracing::warn!(
                "NTLMSSP signature found at suspicious offset {} (max 128); ignoring",
                pos
            );
            return None;
        }
        return data.get(pos..).map(|s| s.to_vec());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn filetime_rejects_pre_epoch_clock() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert!(windows_filetime_at(before).is_err()); // audit-allow: test
        let epoch = windows_filetime_at(UNIX_EPOCH).expect("epoch should convert"); // audit-allow: test
        assert_eq!(u64::from_le_bytes(epoch), WINDOWS_FILETIME_UNIX_OFFSET); // audit-allow: test
    }

    #[test]
    fn secbuf_length_is_checked_not_truncated() {
        assert_eq!(secbuf_len(65535, "UserName").expect("max fits"), 65535); // audit-allow: test
        assert!(secbuf_len(65536, "UserName").is_err()); // audit-allow: test
        let ch = NtlmChallenge {
            flags: 0,
            server_challenge: [0u8; 8],
            target_info: Vec::new(),
        };
        // >32767 UTF-16 chars => >65535 UTF-16LE bytes => checked error.
        let long_user = "a".repeat(40_000);
        assert!(build_ntlm_authenticate(&long_user, "pw", "", &ch).is_err()); // audit-allow: test
        assert!(build_ntlm_authenticate("alice", "pw", "", &ch).is_ok()); // audit-allow: test
    }

    #[test]
    fn x224_cookie_username_is_sanitized_and_bounded() {
        let cleaned = sanitize_cookie_username("alice\r\nInjected: x");
        assert_eq!(cleaned, "aliceInjectedx"); // audit-allow: test
        assert_eq!(sanitize_cookie_username(""), "rustsploit"); // audit-allow: test
        assert_eq!(sanitize_cookie_username("\r\n :"), "rustsploit"); // audit-allow: test
        let long = "a".repeat(500);
        let cleaned_len = sanitize_cookie_username(&long).len();
        assert_eq!(cleaned_len, MAX_X224_COOKIE_USERNAME); // audit-allow: test
        // A long hostile username no longer fails the whole attempt, and no
        // injected header line survives into the CR PDU.
        let cr = build_x224_cr(&format!("{long}\r\nInjected: evil"), PROTO_RDP)
            .expect("sanitized CR should build"); // audit-allow: test
        let text = String::from_utf8_lossy(&cr);
        assert!(!text.contains("Injected")); // audit-allow: test
        assert!(text.contains("mstshash=")); // audit-allow: test
    }

    #[test]
    fn parse_ts_request_huge_lengths_do_not_panic() {
        // Huge SEQUENCE length, clamped by the checked bounds (4.51, verified).
        let seq = [0x30u8, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(parse_ts_request(&seq).is_ok()); // audit-allow: test
        // Huge field length inside a tiny SEQUENCE.
        let field = [0x30u8, 0x06, 0xA0, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(parse_ts_request(&field).is_ok()); // audit-allow: test
    }
    #[test]
    fn ber_indefinite_length_rejected() {
        let mut pos = 1usize;
        assert!(ber_read_len(&[0x30, 0x80], &mut pos).is_err()); // audit-allow: test
        let mut pos2 = 0usize;
        let v = ber_read_len(&[0x82, 0x01, 0x00], &mut pos2);
        assert_eq!(v.ok(), Some(256)); // audit-allow: test
        assert_eq!(pos2, 3); // audit-allow: test
    }

    #[test]
    fn extract_integer_wide_values_rejected_not_overflow() {
        let wide: Vec<u8> = std::iter::once(0x02)
            .chain(std::iter::once(16u8))
            .chain(std::iter::repeat(0x01u8).take(16))
            .collect();
        let got = extract_integer(&wide);
        assert_eq!(got.ok(), Some(None)); // audit-allow: test
        let small = [0x02u8, 0x02, 0x01, 0x00];
        assert_eq!(extract_integer(&small).ok(), Some(Some(256))); // audit-allow: test
        let neg = [0x02u8, 0x01, 0xFF];
        assert_eq!(extract_integer(&neg).ok(), Some(Some(-1))); // audit-allow: test
    }

    #[test]
    fn parse_ntlm_challenge_bounds() {
        let short = vec![0u8; 20];
        assert!(parse_ntlm_challenge(&short).is_err()); // audit-allow: test
        let mut msg = vec![0u8; 48];
        msg[..8].copy_from_slice(NTLMSSP_SIG);
        msg[8..12].copy_from_slice(&2u32.to_le_bytes());
        msg[40..42].copy_from_slice(&0xFFFFu16.to_le_bytes()); // ti_len huge
        assert!(parse_ntlm_challenge(&msg).is_err()); // audit-allow: test
        msg[40..42].copy_from_slice(&4u16.to_le_bytes());
        msg[44..48].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes()); // ti_off overflow-ish
        let parsed = parse_ntlm_challenge(&msg);
        assert!(parsed.is_ok()); // audit-allow: test
        let empty_ti = parsed.map(|c| c.target_info.is_empty());
        assert_eq!(empty_ti.ok(), Some(true)); // audit-allow: test
    }

    #[test]
    fn parse_x224_cc_negotiation_outcomes() {
        let rsp: [u8; 19] = [
            3, 0, 0, 19, 7, 0xD0, 0, 0, 0, 0, 0, 0x02, 0, 0x10, 0, 0x02, 0, 0, 0,
        ];
        assert_eq!(parse_x224_cc(&rsp).ok(), Some(PROTO_HYBRID)); // audit-allow: test
        let mut fail = rsp;
        fail[11] = 0x03;
        assert!(parse_x224_cc(&fail).is_err()); // audit-allow: test
        let trunc = [3u8, 0, 0, 19, 7, 0xD0, 0, 0, 0, 0, 0];
        assert!(parse_x224_cc(&trunc).is_err()); // audit-allow: test
        let short = [3u8, 0];
        assert!(parse_x224_cc(&short).is_err()); // audit-allow: test
    }
}
