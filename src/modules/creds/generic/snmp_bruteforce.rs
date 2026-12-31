//! SNMPv1/v2c community-string probe — sends a GetRequest for sysDescr.0
//! and reads the response.

use crate::module::{ModuleCtx, ModuleOutcome};
use anyhow::Result;
use std::time::Duration;

use rand::RngExt;

use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::LoginResult;
use crate::utils::creds_helper::{self, CredsRun};

const DEFAULT_PORT: u16 = 161;

const DEFAULT_COMMUNITIES: &[(&str, &str)] = &[
    ("", "public"),
    ("", "private"),
    ("", "community"),
    ("", "admin"),
    ("", "manager"),
    ("", "default"),
    ("", "secret"),
    ("", "snmp"),
    ("", "cisco"),
    ("", "router"),
];

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "SNMP Community Bruteforce".to_string(),
        description:
            "Tests SNMPv2c community strings via a sysDescr.0 GetRequest. Single-target — \
             scheduler does fan-out."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec!["https://www.rfc-editor.org/rfc/rfc1157".to_string()],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(161),
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    creds_helper::run(
        ctx,
        CredsRun {
            service_name: "snmp",
            default_port: DEFAULT_PORT,
            source_module: "creds/generic/snmp_bruteforce",
            defaults: DEFAULT_COMMUNITIES,
            password_only: true,
            skip_precheck: false,
        },
        |host, port, user, community, timeout| async move {
            drop(user);
            probe(&host, port, &community, timeout).await
        },
    )
    .await
}

async fn probe(host: &str, port: u16, community: &str, timeout: Duration) -> LoginResult {
    use std::net::IpAddr;
    let bare_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    let ip: IpAddr = match bare_host.parse() {
        Ok(ip) => ip,
        Err(e) => {
            tracing::debug!("parse IP failed: {e}");
            match tokio::time::timeout(
                Duration::from_secs(10),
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
                        message: format!("dns timeout: {e}"),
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
    let pkt = build_snmpv2c_get(community, &[1, 3, 6, 1, 2, 1, 1, 1, 0]); // sysDescr.0
    let dest = std::net::SocketAddr::new(ip, port);
    if let Err(e) = sock.send_to(&pkt, dest).await {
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
            // For UDP a missing response usually means the datagram was dropped,
            // the host is filtered, or the agent is slow — NOT that the community
            // string was rejected (SNMPv2c agents stay silent for bad communities,
            // there is no negative ack). Classify as a retryable error so the
            // engine retries the probe before concluding anything.
            tracing::debug!("SNMP recv timed out: {e}");
            return LoginResult::Error {
                message: format!("snmp recv timeout (response inconclusive): {e}"),
                retryable: true,
            };
        }
    };
    // A valid community elicits a GetResponse PDU; a wrong one is silently
    // dropped (no negative ack in SNMPv2c), so a missing reply surfaces as a
    // retryable timeout Error above. Walk the structure and require the PDU tag
    // to be GetResponse (0xa2) at its proper position — the old check accepted
    // any packet whose bytes merely *contained* 0xa2 anywhere (request-id, a
    // length, payload data), a false positive.
    let is_response = match buf.get(..n) {
        Some(bytes) => snmp_is_get_response(bytes),
        None => false,
    };
    if is_response {
        LoginResult::Success
    } else {
        LoginResult::AuthFailed
    }
}

/// Structurally confirm an SNMP datagram is a GetResponse PDU
/// (`SEQUENCE { version, community, [2] GetResponse {...} }`). Returns false on
/// any parse failure, so an unparseable or non-GetResponse reply is treated as a
/// rejection rather than a (false-positive) success.
fn snmp_is_get_response(buf: &[u8]) -> bool {
    // Minimal BER TLV reader: returns (tag, value, rest-after-this-tlv).
    fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (tag, first, rest) = match b {
            [t, f, tail @ ..] => (*t, *f, tail),
            _ => return None,
        };
        let (len, hdr) = if first & 0x80 == 0 {
            (usize::from(first), 2usize)
        } else {
            let num = usize::from(first & 0x7f);
            if num == 0 || num > 4 {
                return None;
            }
            let len_bytes = rest.get(..num)?;
            let mut l = 0usize;
            for byte in len_bytes {
                l = (l << 8) | usize::from(*byte);
            }
            (l, 2 + num)
        };
        let end = hdr.checked_add(len)?;
        Some((tag, b.get(hdr..end)?, b.get(end..)?))
    }
    // Outer SEQUENCE.
    let seq = match tlv(buf) {
        Some((0x30, val, _)) => val,
        _ => return false,
    };
    // version INTEGER, then community OCTET STRING — verify tags and skip their values.
    let after_version = match tlv(seq) {
        Some((0x02, _, rest)) => rest,
        _ => return false,
    };
    let after_community = match tlv(after_version) {
        Some((0x04, _, rest)) => rest,
        _ => return false,
    };
    // PDU: GetResponse is context-specific constructed tag 0xa2. Reject a
    // GetRequest echo (0xa0), Report (0xa8), Trap, etc.
    matches!(tlv(after_community), Some((0xa2, _, _)))
}

/// Minimal hand-rolled SNMPv2c GetRequest builder.
/// Returns SEQUENCE {version=1, community, GetRequest PDU{request-id, 0, 0, varbinds{oid, NULL}}}.
fn build_snmpv2c_get(community: &str, oid: &[u32]) -> Vec<u8> {
    let mut varbind = der_seq([der_oid(oid), der_null()].concat());
    varbind = der_seq(varbind);

    let pdu_inner: Vec<u8> = [
        der_int(i64::from(rand::rng().random_range(i32::MIN..=i32::MAX))), // request-id
        der_int(0),                                                        // error-status
        der_int(0),                                                        // error-index
        varbind,
    ]
    .concat();
    let pdu = der_context_constructed(0, pdu_inner); // GetRequest = 0xa0

    let mut top: Vec<u8> = Vec::new();
    top.extend(der_int(1)); // SNMPv2c
    top.extend(der_octet_string(community.as_bytes()));
    top.extend(pdu);
    der_seq(top)
}

fn der_seq(content: Vec<u8>) -> Vec<u8> {
    der_with_tag(0x30, content)
}
fn der_int(v: i64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let raw = v.to_be_bytes();
    let mut start = 0;
    if v >= 0 {
        while start < 7 {
            match (raw.get(start), raw.get(start + 1)) {
                (Some(0), Some(next)) if next & 0x80 == 0 => start += 1,
                _ => break,
            }
        }
    }
    match raw.get(start..) {
        Some(slice) => bytes.extend_from_slice(slice),
        None => bytes.extend_from_slice(&raw),
    }
    der_with_tag(0x02, bytes)
}
fn der_oid(parts: &[u32]) -> Vec<u8> {
    let mut content = Vec::new();
    // Saturating first-arc combination: `parts[0] * 40 + parts[1]` overflowed
    // (panic in debug, wrap in release) for arc values above ~107374182.
    // Saturate at u8::MAX instead — an OID arc that large is invalid anyway,
    // but encoding must never panic on adversarial input.
    if let Some(pair) = parts.get(..2) {
        match <[u32; 2]>::try_from(pair) {
            Ok([first, second]) => {
                let combined = first.saturating_mul(40).saturating_add(second);
                content.push(u8::try_from(combined).unwrap_or(u8::MAX));
            }
            Err(e) => {
                tracing::warn!("OID arc pair malformed ({e}); skipping first-arc byte");
            }
        }
        let rest_parts: &[u32] = match parts.get(2..) {
            Some(r) => r,
            None => &[],
        };
        for &part in rest_parts {
            let mut tmp = Vec::new();
            let mut v = part;
            // Masked to 7 bits, so the conversions cannot fail.
            tmp.push(u8::try_from(v & 0x7f).unwrap_or(0));
            v >>= 7;
            while v > 0 {
                tmp.push(u8::try_from((v & 0x7f) | 0x80).unwrap_or(0));
                v >>= 7;
            }
            for b in tmp.iter().rev() {
                content.push(*b);
            }
        }
    }
    der_with_tag(0x06, content)
}
fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}
fn der_octet_string(s: &[u8]) -> Vec<u8> {
    der_with_tag(0x04, s.to_vec())
}
fn der_context_constructed(tag_no: u8, content: Vec<u8>) -> Vec<u8> {
    der_with_tag(0xa0 | tag_no, content)
}
fn der_with_tag(tag: u8, content: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag);
    let len = content.len();
    // Each branch guarantees its fields fit in a byte (masked/guarded), so
    // the checked conversions never actually fall back.
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if len < 0x100 {
        out.extend_from_slice(&[0x81, u8::try_from(len).unwrap_or(0)]);
    } else if len < 0x10000 {
        out.extend_from_slice(&[
            0x82,
            u8::try_from(len >> 8).unwrap_or(0),
            u8::try_from(len).unwrap_or(0),
        ]);
    } else {
        out.extend_from_slice(&[
            0x83,
            u8::try_from(len >> 16).unwrap_or(0),
            u8::try_from(len >> 8).unwrap_or(0),
            u8::try_from(len).unwrap_or(0),
        ]);
    }
    out.extend(content);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        build_snmpv2c_get, der_int, der_null, der_octet_string, der_oid, der_seq, der_with_tag,
        snmp_is_get_response,
    };

    fn get_response_packet() -> Vec<u8> {
        let varbind = der_seq(der_seq(
            [der_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]), der_null()].concat(),
        ));
        let pdu_inner: Vec<u8> = [der_int(1), der_int(0), der_int(0), varbind].concat();
        let pdu = der_with_tag(0xa2, pdu_inner); // GetResponse
        let mut top: Vec<u8> = Vec::new();
        top.extend(der_int(1));
        top.extend(der_octet_string(b"public"));
        top.extend(pdu);
        der_seq(top)
    }

    #[test]
    fn get_response_recognised_request_rejected() {
        // audit-allow: test
        assert!(snmp_is_get_response(&get_response_packet())); // audit-allow: test
        let request = build_snmpv2c_get("public", &[1, 3, 6, 1, 2, 1, 1, 1, 0]);
        assert!(!snmp_is_get_response(&request)); // audit-allow: test
        assert!(!snmp_is_get_response(&[])); // audit-allow: test
        assert!(!snmp_is_get_response(&[0x30, 0x03, 0x02])); // audit-allow: test
    }

    #[test]
    fn der_oid_huge_arcs_do_not_overflow() {
        let encoded = der_oid(&[u32::MAX, u32::MAX, 5]);
        // audit-allow: test
        assert!(encoded.len() > 2); // audit-allow: test
        // First content byte saturates at 255 instead of panicking/wrapping.
        match encoded.get(2) {
            Some(b) => assert_eq!(*b, 255),               // audit-allow: test
            None => panic!("OID missing first arc byte"), // audit-allow: test
        }
    }
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/snmp_bruteforce",
    native
);
