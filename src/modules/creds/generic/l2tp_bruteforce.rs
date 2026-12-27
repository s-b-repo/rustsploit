//! L2TPv2 detector. True L2TP credential brute-force requires a full PPP
//! stack with CHAP — out of scope for this module. Instead we send a
//! `Start-Control-Connection-Request` (SCCRQ) and check for an SCCRP /
//! StopCCN reply, reporting whether the gateway is reachable.
//!
//! Treats the first successful SCCRP as a "match" for the first cred pair
//! so the operator gets a workspace-tracked finding, then stops. The
//! actual L2TP password / shared-secret brute-force is deliberately not
//! implemented — operators should use a dedicated tool (e.g. `ike-scan`,
//! `xl2tpd-attack`).

use crate::module::{ModuleCtx, ModuleOutcome};
use anyhow::Result;
use std::time::Duration;

use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::LoginResult;
use crate::utils::creds_helper::{self, CredsRun};

const DEFAULT_PORT: u16 = 1701;

const DEFAULTS: &[(&str, &str)] = &[("", "detect")];

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "L2TPv2 Detector".to_string(),
        description:
            "Sends an L2TPv2 SCCRQ on UDP/1701 and reports whether the gateway responds with \
             SCCRP / StopCCN. Single-target — scheduler does fan-out. NOTE: real L2TP credential \
             brute-force needs a full PPP+CHAP stack, which is out of scope; this module detects \
             reachable gateways only."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec!["https://www.rfc-editor.org/rfc/rfc2661".to_string()],
        disclosure_date: None,
        rank: ModuleRank::Manual,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    creds_helper::run(
        ctx,
        CredsRun {
            service_name: "l2tp",
            default_port: DEFAULT_PORT,
            source_module: "creds/generic/l2tp_bruteforce",
            defaults: DEFAULTS,
            password_only: true,
            skip_precheck: true,
        },
        |host, port, user, pass, timeout| async move {
            drop((user, pass));
            detect(&host, port, timeout).await
        },
    )
    .await
}

async fn detect(host: &str, port: u16, timeout: Duration) -> LoginResult {
    use std::net::IpAddr;
    let ip: IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(e) => {
            tracing::debug!("parse IP failed: {e}");
            // Bounded lookup: an unbounded resolver hang must not stall the attempt.
            match tokio::time::timeout(
                timeout,
                tokio::net::lookup_host(crate::utils::network::format_host_port(host, port)),
            )
            .await
            {
                Ok(Ok(mut iter)) => match iter.next() {
                    Some(sa) => sa.ip(),
                    None => {
                        return LoginResult::Error {
                            message: "no DNS results".to_string(),
                            retryable: false,
                        };
                    }
                },
                Ok(Err(e)) => {
                    return LoginResult::Error {
                        message: format!("dns: {e}"),
                        retryable: false,
                    };
                }
                Err(e) => {
                    return LoginResult::Error {
                        message: format!("dns lookup timed out (inconclusive): {e}"),
                        retryable: true,
                    };
                }
            }
        }
    };

    let sock = match crate::utils::udp_bind(Some(ip)).await {
        Ok(s) => s,
        Err(e) => {
            return LoginResult::Error {
                message: format!("bind: {e}"),
                retryable: false,
            };
        }
    };

    let pkt = build_sccrq();
    if let Err(e) = sock.send_to(&pkt, (ip, port)).await {
        return LoginResult::Error {
            message: format!("send: {e}"),
            retryable: true,
        };
    }

    let mut buf = [0u8; 1500];
    let n = match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => n,
        Ok(Err(e)) => {
            return LoginResult::Error {
                message: format!("recv: {e}"),
                retryable: true,
            };
        }
        Err(e) => {
            // No reply within the window is INCONCLUSIVE (packet loss,
            // filtering, slow gateway), never a definitive auth rejection.
            return LoginResult::Error {
                message: format!("l2tp recv timeout (response inconclusive): {e}"),
                retryable: true,
            };
        }
    };
    // L2TPv2 control packet: byte 0 has T (control) + L (length present) bits set
    // (0xC0), and byte 1's low nibble is the protocol version (2). Requiring the
    // version stops an unrelated UDP responder whose first byte merely has the top
    // bits set from being reported as a live L2TP tunnel.
    //
    // The verdict must ALSO be SCCRP (Message-Type AVP == 2): a StopCCN
    // carries a result code that explicitly REFUSES the tunnel (4 = not
    // authorized, 5 = unsupported version), and treating any control packet as
    // success reported a "valid credential" on a gateway that told us to go
    // away. Walk the AVPs for attribute 0 before deciding.
    let header_ok = match buf.get(..2) {
        Some([b0, b1]) => (*b0 & 0xC0) == 0xC0 && (*b1 & 0x0F) == 2,
        _ => false,
    };
    if n >= 12 && header_ok {
        let msg_bytes: &[u8] = match buf.get(..n) {
            Some(b) => b,
            None => &[],
        };
        match l2tp_message_type(msg_bytes) {
            Some(2) => LoginResult::Success, // SCCRP — tunnel control accepted
            Some(mt) => {
                tracing::debug!("l2tp {host}:{port}: control reply message-type {mt}");
                LoginResult::AuthFailed
            }
            // A control packet with no parseable Message-Type AVP: the peer
            // answered, so the service exists, but we cannot claim a session.
            None => LoginResult::Error {
                message: "L2TP control reply without a Message-Type AVP".to_string(),
                retryable: false,
            },
        }
    } else {
        LoginResult::AuthFailed
    }
}

/// Walk the AVPs of an L2TPv2 control message and return the Message-Type
/// (attribute 0) value. The 12-byte header is present when the length (L) bit
/// is set, which both our SCCRQ and every peer reply use.
///
/// AVP layout (RFC 2661 §5.4.2): `flags|length` (2, length = low 10 bits,
/// including the 6-byte header), `vendor id` (2), `attribute` (2), value.
fn l2tp_message_type(msg: &[u8]) -> Option<u16> {
    let mut off = 12usize;
    while off + 6 <= msg.len() {
        let flags_len = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let len = usize::from(flags_len & 0x03FF);
        let hidden = flags_len & 0x4000 != 0;
        let attr = u16::from_be_bytes([msg[off + 4], msg[off + 5]]);
        // A hidden AVP carries a 4-octet offset before its (encrypted) value.
        let value_off = off + 6 + if hidden { 4 } else { 0 };
        if attr == 0 && value_off + 2 <= msg.len() {
            return Some(u16::from_be_bytes([msg[value_off], msg[value_off + 1]]));
        }
        if len < 6 {
            return None;
        }
        off += len;
    }
    None
}

/// Minimal L2TPv2 SCCRQ packet with the required AVPs:
///   - Message-Type SCCRQ (1)
///   - Protocol-Version 1.0
///   - Framing-Capabilities: sync+async
///   - Host-Name "rustsploit"
fn build_sccrq() -> Vec<u8> {
    let host_name = b"rustsploit";

    let mut avps = Vec::new();
    // AVP: Mandatory + length + vendor(0) + attribute + value
    // Message-Type = 1 (SCCRQ)
    avps.extend(avp_mandatory(0, 0, &1u16.to_be_bytes()));
    // Protocol-Version: 0x01 0x00
    avps.extend(avp_mandatory(0, 2, &[0x01, 0x00]));
    // Framing-Capabilities: 0x00000003 (async + sync)
    avps.extend(avp_mandatory(0, 3, &0x0000_0003u32.to_be_bytes()));
    // Host-Name
    avps.extend(avp_mandatory(0, 7, host_name));
    // Assigned-Tunnel-ID = 0
    avps.extend(avp_mandatory(0, 9, &0u16.to_be_bytes()));

    // L2TPv2 header: T=1 L=1 X=0 S=0 (start-of-control), version=2.
    let mut hdr = Vec::new();
    let total_len = 12 + avps.len();
    hdr.push(0xC8); // T=1, L=1, S=0, O=0, P=0, version high bits
    hdr.push(0x02); // version low bits: 2
    hdr.extend_from_slice(&u16::try_from(total_len).unwrap_or(u16::MAX).to_be_bytes());
    hdr.extend_from_slice(&0u16.to_be_bytes()); // tunnel id
    hdr.extend_from_slice(&0u16.to_be_bytes()); // session id
    hdr.extend_from_slice(&0u16.to_be_bytes()); // Ns
    hdr.extend_from_slice(&0u16.to_be_bytes()); // Nr
    hdr.extend(avps);
    hdr
}

fn avp_mandatory(vendor: u16, attribute: u16, value: &[u8]) -> Vec<u8> {
    let mut avp = Vec::with_capacity(6 + value.len());
    let len = u16::try_from(6 + value.len()).unwrap_or(u16::MAX);
    // Flags: M=1 H=0, length high bits
    let flags_len = 0x8000 | len;
    avp.extend_from_slice(&flags_len.to_be_bytes());
    avp.extend_from_slice(&vendor.to_be_bytes());
    avp.extend_from_slice(&attribute.to_be_bytes());
    avp.extend_from_slice(value);
    avp
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/l2tp_bruteforce",
    native
);
