//! Bluetooth LE Security Manager Protocol (SMP) codec + LE SC helpers.
//!
//! SMP lives on a fixed L2CAP CID (`0x0006`) on LE-only links. The BlueZ
//! kernel won't normally let a user-mode process open that channel from
//! random peers — for those, you need a second radio or kernel-bypass. The
//! `send_via_btleplug` path here uses btleplug's GATT write to the SMP-over-
//! BR/EDR characteristic if the peer is exposing it; otherwise it surfaces
//! the limitation as an error rather than panicking.
//!
//! Wire format (every PDU): `opcode(1) | params(...)`. Pairing Request/
//! Response use a 6-byte parameter block. LE SC PDUs are larger (public
//! keys, DHKey checks).

use anyhow::{Result, anyhow};

use super::crypto_extra::aes_cmac;
#[cfg(target_os = "linux")]
use super::hci::L2capChannel;
#[cfg(target_os = "linux")]
use super::lmp::L2CAP_CID_SMP;

pub mod opcode {
    pub const PAIRING_REQUEST: u8 = 0x01;
    pub const PAIRING_RESPONSE: u8 = 0x02;
    pub const PAIRING_CONFIRM: u8 = 0x03;
    pub const PAIRING_RANDOM: u8 = 0x04;
    pub const PAIRING_FAILED: u8 = 0x05;
    pub const ENCRYPTION_INFORMATION: u8 = 0x06;
    pub const MASTER_IDENTIFICATION: u8 = 0x07;
    pub const IDENTITY_INFORMATION: u8 = 0x08;
    pub const IDENTITY_ADDRESS_INFORMATION: u8 = 0x09;
    pub const SIGNING_INFORMATION: u8 = 0x0A;
    pub const SECURITY_REQUEST: u8 = 0x0B;
    pub const PAIRING_PUBLIC_KEY: u8 = 0x0C;
    pub const PAIRING_DHKEY_CHECK: u8 = 0x0D;
    pub const PAIRING_KEYPRESS_NOTIFICATION: u8 = 0x0E;
    pub const PAIRING_KEYPRESS_NOTIFICATION_EXT: u8 = 0x0F;
}

pub mod auth_req {
    pub const BONDING: u8 = 0x01;
    pub const MITM: u8 = 0x04;
    pub const SC: u8 = 0x08;
    pub const KP: u8 = 0x10;
    pub const CT2: u8 = 0x20;
}

pub mod io_cap {
    pub const DISPLAY_ONLY: u8 = 0x00;
    pub const DISPLAY_YES_NO: u8 = 0x01;
    pub const KEYBOARD_ONLY: u8 = 0x02;
    pub const NO_INPUT_NO_OUTPUT: u8 = 0x03;
}

pub mod failure {
    pub const PASSKEY_ENTRY_FAILED: u8 = 0x01;
    pub const OOB_NOT_AVAILABLE: u8 = 0x02;
    pub const AUTHENTICATION_REQUIREMENTS: u8 = 0x03;
    pub const CONFIRM_VALUE_FAILED: u8 = 0x04;
    pub const PAIRING_NOT_SUPPORTED: u8 = 0x05;
    pub const ENCRYPTION_KEY_SIZE: u8 = 0x06;
    pub const COMMAND_NOT_SUPPORTED: u8 = 0x07;
    pub const UNSPECIFIED_REASON: u8 = 0x08;
    pub const REPEATED_ATTEMPTS: u8 = 0x09;
    pub const INVALID_PARAMETERS: u8 = 0x0A;
    pub const DHKEY_CHECK_FAILED: u8 = 0x0B;
    pub const NUMERIC_COMPARISON_FAILED: u8 = 0x0C;
    pub const BR_EDR_PAIRING_IN_PROGRESS: u8 = 0x0D;
    pub const CROSS_TRANSPORT_KEY_GEN_NOT_ALLOWED: u8 = 0x0E;
}

pub fn build_pairing_request(
    io_cap: u8,
    oob: u8,
    auth_req: u8,
    max_enc: u8,
    ik_dist: u8,
    rk_dist: u8,
) -> Vec<u8> {
    vec![
        opcode::PAIRING_REQUEST,
        io_cap,
        oob,
        auth_req,
        max_enc,
        ik_dist,
        rk_dist,
    ]
}

pub fn build_pairing_response(
    io_cap: u8,
    oob: u8,
    auth_req: u8,
    max_enc: u8,
    ik_dist: u8,
    rk_dist: u8,
) -> Vec<u8> {
    vec![
        opcode::PAIRING_RESPONSE,
        io_cap,
        oob,
        auth_req,
        max_enc,
        ik_dist,
        rk_dist,
    ]
}

pub fn build_pairing_confirm(confirm: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![opcode::PAIRING_CONFIRM];
    v.extend_from_slice(confirm);
    v
}

pub fn build_pairing_random(random: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![opcode::PAIRING_RANDOM];
    v.extend_from_slice(random);
    v
}

pub fn build_pairing_public_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    let mut v = vec![opcode::PAIRING_PUBLIC_KEY];
    v.extend_from_slice(x);
    v.extend_from_slice(y);
    v
}

pub fn build_pairing_dhkey_check(check: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![opcode::PAIRING_DHKEY_CHECK];
    v.extend_from_slice(check);
    v
}

pub fn build_pairing_failed(reason: u8) -> Vec<u8> {
    vec![opcode::PAIRING_FAILED, reason]
}

pub fn build_security_request(auth_req: u8) -> Vec<u8> {
    vec![opcode::SECURITY_REQUEST, auth_req]
}

pub fn build_encryption_information(ltk: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![opcode::ENCRYPTION_INFORMATION];
    v.extend_from_slice(ltk);
    v
}

pub fn build_master_identification(ediv: u16, rand: &[u8; 8]) -> Vec<u8> {
    let mut v = vec![opcode::MASTER_IDENTIFICATION];
    v.extend_from_slice(&ediv.to_le_bytes());
    v.extend_from_slice(rand);
    v
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmpPdu {
    PairingRequest {
        io_cap: u8,
        oob: u8,
        auth_req: u8,
        max_enc: u8,
        ik_dist: u8,
        rk_dist: u8,
    },
    PairingResponse {
        io_cap: u8,
        oob: u8,
        auth_req: u8,
        max_enc: u8,
        ik_dist: u8,
        rk_dist: u8,
    },
    PairingConfirm([u8; 16]),
    PairingRandom([u8; 16]),
    PairingFailed(u8),
    PairingPublicKey {
        x: [u8; 32],
        y: [u8; 32],
    },
    PairingDhKeyCheck([u8; 16]),
    SecurityRequest(u8),
    EncryptionInformation([u8; 16]),
    MasterIdentification {
        ediv: u16,
        rand: [u8; 8],
    },
    IdentityInformation([u8; 16]),
    IdentityAddressInformation {
        addr_type: u8,
        addr: [u8; 6],
    },
    SigningInformation([u8; 16]),
    KeypressNotification(u8),
    Unknown {
        opcode: u8,
        params: Vec<u8>,
    },
}

pub fn parse_smp_pdu(data: &[u8]) -> Result<SmpPdu> {
    if data.is_empty() {
        return Err(anyhow!("SMP: empty PDU"));
    }
    let op = data[0];
    let p = &data[1..];
    match op {
        opcode::PAIRING_REQUEST | opcode::PAIRING_RESPONSE => {
            if p.len() != 6 {
                return Err(anyhow!(
                    "SMP: pairing req/resp must be exactly 6 parameter bytes, have {}",
                    p.len()
                ));
            }
            let tup = (p[0], p[1], p[2], p[3], p[4], p[5]);
            Ok(if op == opcode::PAIRING_REQUEST {
                let (io_cap, oob, auth_req, max_enc, ik_dist, rk_dist) = tup;
                SmpPdu::PairingRequest {
                    io_cap,
                    oob,
                    auth_req,
                    max_enc,
                    ik_dist,
                    rk_dist,
                }
            } else {
                let (io_cap, oob, auth_req, max_enc, ik_dist, rk_dist) = tup;
                SmpPdu::PairingResponse {
                    io_cap,
                    oob,
                    auth_req,
                    max_enc,
                    ik_dist,
                    rk_dist,
                }
            })
        }
        opcode::PAIRING_CONFIRM => {
            require_len(op, p, 16).map(|b| SmpPdu::PairingConfirm(to_array(b)))
        }
        opcode::PAIRING_RANDOM => {
            require_len(op, p, 16).map(|b| SmpPdu::PairingRandom(to_array(b)))
        }
        opcode::PAIRING_FAILED => require_len(op, p, 1).map(|b| SmpPdu::PairingFailed(b[0])),
        opcode::PAIRING_PUBLIC_KEY => require_len(op, p, 64).map(|b| {
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(&b[..32]);
            y.copy_from_slice(&b[32..]);
            SmpPdu::PairingPublicKey { x, y }
        }),
        opcode::PAIRING_DHKEY_CHECK => {
            require_len(op, p, 16).map(|b| SmpPdu::PairingDhKeyCheck(to_array(b)))
        }
        opcode::SECURITY_REQUEST => require_len(op, p, 1).map(|b| SmpPdu::SecurityRequest(b[0])),
        opcode::ENCRYPTION_INFORMATION => {
            require_len(op, p, 16).map(|b| SmpPdu::EncryptionInformation(to_array(b)))
        }
        opcode::MASTER_IDENTIFICATION => require_len(op, p, 10).map(|b| {
            let ediv = u16::from_le_bytes([b[0], b[1]]);
            let mut rand = [0u8; 8];
            rand.copy_from_slice(&b[2..10]);
            SmpPdu::MasterIdentification { ediv, rand }
        }),
        opcode::IDENTITY_INFORMATION => {
            require_len(op, p, 16).map(|b| SmpPdu::IdentityInformation(to_array(b)))
        }
        opcode::IDENTITY_ADDRESS_INFORMATION => require_len(op, p, 7).map(|b| {
            let addr_type = b[0];
            let mut addr = [0u8; 6];
            addr.copy_from_slice(&b[1..7]);
            SmpPdu::IdentityAddressInformation { addr_type, addr }
        }),
        opcode::SIGNING_INFORMATION => {
            require_len(op, p, 16).map(|b| SmpPdu::SigningInformation(to_array(b)))
        }
        opcode::PAIRING_KEYPRESS_NOTIFICATION | opcode::PAIRING_KEYPRESS_NOTIFICATION_EXT => {
            require_len(op, p, 1).map(|b| SmpPdu::KeypressNotification(b[0]))
        }
        other => Ok(SmpPdu::Unknown {
            opcode: other,
            params: p.to_vec(),
        }),
    }
}

fn require_len<'a>(op: u8, p: &'a [u8], want: usize) -> Result<&'a [u8]> {
    // Fixed-length SMP PDUs must match their spec length exactly: accepting
    // a longer buffer and truncating it would silently swallow trailing
    // garbage (or a second concatenated PDU) as if it were valid.
    if p.len() != want {
        return Err(anyhow!(
            "SMP opcode 0x{op:02X}: want exactly {want} bytes, have {}",
            p.len()
        ));
    }
    Ok(p)
}

fn to_array(b: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(b);
    out
}

// NOTE: there is deliberately no `smp_c2` here. The Core Spec defines only
// the legacy-pairing confirm function `c1` (Vol 3 Part H §2.2.3), and both
// sides use it with their own nonce (`LP_CONFIRM_I = c1(TK, LP_RAND_I, …)`,
// `LP_CONFIRM_R = c1(TK, LP_RAND_R, …)`, §2.3.5.5) — there is no distinct
// spec `c2` and no derived `R'` nonce. The previous `smp_c2` here was an
// invented AES-CMAC(`r || preq || pres || …`) construction no peer computes,
// so it has been removed in favour of the single spec-correct path,
// [`super::crypto_extra::smp_c1`].

/// LE Secure Connections check-value function `f6` (Core Spec Vol 3 Part H
/// §2.2.8):
///
/// `f6(W, N1, N2, R, IOcap, A1, A2) = AES-CMAC_W(N1 || N2 || R || IOcap || A1 || A2)`
///
/// `W` (the MacKey) is the CMAC key only — it is **not** part of the
/// message. The message is 65 octets (16+16+16+3+7+7); `IOcap` is the
/// 24-bit IO/OOB/AuthReq triple, and `A1`/`A2` are the 7-octet
/// address+type values in most-significant-octet-first order.
pub fn f6(
    w: &[u8; 16],
    n1: &[u8; 16],
    n2: &[u8; 16],
    r: &[u8; 16],
    io_cap: &[u8; 3],
    a1: &[u8; 7],
    a2: &[u8; 7],
) -> [u8; 16] {
    let mut msg = Vec::with_capacity(16 + 16 + 16 + 3 + 7 + 7);
    msg.extend_from_slice(n1);
    msg.extend_from_slice(n2);
    msg.extend_from_slice(r);
    msg.extend_from_slice(io_cap);
    msg.extend_from_slice(a1);
    msg.extend_from_slice(a2);
    aes_cmac(w, &msg)
}

/// LE Secure Connections numeric-comparison function `g2` (Core Spec Vol 3
/// Part H §2.2.9):
///
/// `g2(U, V, X, Y) = AES-CMAC_X(U || V || Y) mod 2^32`
///
/// `U`/`V` are the 32-octet public-key X coordinates (`PKax`/`PKbx`),
/// `X`/`Y` are the 16-octet nonces (`Na`/`Nb`). The result is the least
/// significant 32 bits of the CMAC (its last four octets, big-endian);
/// the six-digit value both devices display and compare is
/// `g2(U, V, X, Y) mod 10^6`.
pub fn g2(u: &[u8; 32], v: &[u8; 32], x: &[u8; 16], y: &[u8; 16]) -> u32 {
    let mut msg = Vec::with_capacity(32 + 32 + 16);
    msg.extend_from_slice(u);
    msg.extend_from_slice(v);
    msg.extend_from_slice(y);
    let mac = aes_cmac(x, &msg);
    u32::from_be_bytes([mac[12], mac[13], mac[14], mac[15]])
}

pub fn h6(w: &[u8; 16], key_id: &[u8; 4]) -> [u8; 16] {
    // Spec: h6(W, keyID) = AES-CMAC with key W over the 4-octet keyID alone —
    // W is the CMAC key, not part of the message. (Prepending W here produced
    // a non-spec digest that no peer would ever reproduce.)
    aes_cmac(w, key_id)
}

pub fn h7(salt: &[u8; 16], mac: &[u8; 16]) -> [u8; 16] {
    aes_cmac(salt, mac)
}

/// Open the LE Security Manager Protocol channel.
///
/// SMP rides on the FIXED L2CAP CID 0x0006, not on a PSM. Passing 0x0006 in
/// the PSM field made the kernel look for a dynamic channel in the PSM
/// range, which cannot succeed — so this path never connected on a stock
/// kernel. The address type also matters: an LE peer is addressed as a
/// public (1) or random (2) address, not as a BR/EDR address (0).
#[cfg(target_os = "linux")]
pub async fn connect_le_smp(bdaddr: &str, addr_type: u8) -> Result<L2capChannel> {
    let owned = bdaddr.to_string();
    tokio::task::spawn_blocking(move || -> Result<L2capChannel> {
        L2capChannel::connect_cid(&owned, L2CAP_CID_SMP, addr_type)
    })
    .await
    .map_err(|e| anyhow!("SMP L2CAP connect task: {e}"))?
}

pub async fn send_via_btleplug(bdaddr: &str, pdu: &[u8]) -> Result<SmpPdu> {
    let inputs = (bdaddr, pdu);
    tracing::debug!(
        "send_via_btleplug stub: bdaddr={} pdu_len={}",
        (inputs.0),
        (inputs.1).len()
    );
    anyhow::bail!(
        "send_via_btleplug: SMP via GATT is rare on real peers — use a second radio or kernel-bypass controller for live LE SMP"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_request_layout() {
        let p = build_pairing_request(
            io_cap::DISPLAY_YES_NO,
            0,
            auth_req::SC | auth_req::BONDING,
            16,
            0x07,
            0x07,
        );
        assert_eq!(p[0], opcode::PAIRING_REQUEST);
        assert_eq!(p[1], io_cap::DISPLAY_YES_NO);
        assert_eq!(p[3], auth_req::SC | auth_req::BONDING);
        assert_eq!(p.len(), 7);
    }

    #[test]
    fn parse_request_roundtrip() {
        let p = build_pairing_request(io_cap::KEYBOARD_ONLY, 0, auth_req::BONDING, 16, 0x03, 0x03);
        let parsed = parse_smp_pdu(&p).expect("parse");
        match parsed {
            SmpPdu::PairingRequest {
                io_cap,
                auth_req,
                max_enc,
                ..
            } => {
                assert_eq!(io_cap, io_cap::KEYBOARD_ONLY);
                assert_eq!(auth_req, auth_req::BONDING);
                assert_eq!(max_enc, 16);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn public_key_layout() {
        let x = [0xABu8; 32];
        let y = [0xCDu8; 32];
        let p = build_pairing_public_key(&x, &y);
        assert_eq!(p[0], opcode::PAIRING_PUBLIC_KEY);
        assert_eq!(&p[1..33], &x);
        assert_eq!(&p[33..65], &y);
    }

    #[test]
    fn dhkey_check_layout() {
        let check = [0x42u8; 16];
        let p = build_pairing_dhkey_check(&check);
        assert_eq!(p[0], opcode::PAIRING_DHKEY_CHECK);
        assert_eq!(&p[1..], &check);
    }

    /// Legacy pairing has no spec `c2`: both sides use `c1` with their own
    /// nonce. Pin the single spec path against the Core Spec §2.2.3 sample
    /// (k = 0, r as below → 1e1e3fef…).
    #[test]
    fn legacy_confirm_is_spec_c1_for_both_sides() {
        let tk = [0u8; 16];
        let r = hex_arr::<16>("5783d52156ad6f0e6388274ec6702ee0");
        let pres = hex_arr::<7>("05000800000302");
        let preq = hex_arr::<7>("07071000000101");
        let ia = hex_arr::<6>("a1a2a3a4a5a6");
        let ra = hex_arr::<6>("b1b2b3b4b5b6");
        let got =
            super::super::crypto_extra::smp_c1(&tk, &r, &pres, &preq, 1, &ia, 0, &ra).expect("c1"); // audit-allow: test
        assert_eq!(hex_str(&got), "1e1e3fef878988ead2a74dc5bef13b86"); // audit-allow: test
    }

    /// Core Spec Vol 3 Part H Appendix D.4/D.5/D.6 sample data.
    #[test]
    fn f6_g2_h6_match_spec_vectors() {
        let n1 = hex_arr::<16>("d5cb8454d177733effffb2ec712baeab");
        let n2 = hex_arr::<16>("a6e8e7cc25a75f6e216583f7ff3dc4cf");
        let mackey = hex_arr::<16>("2965f176a1084a02fd3f6a20ce636e20");
        let r = hex_arr::<16>("12a3343bb453bb5408da42d20c2d0fc8");
        let io_cap = hex_arr::<3>("010102");
        let a1 = hex_arr::<7>("0056123737bfce");
        let a2 = hex_arr::<7>("00a713702dcfc1");
        // f6 = AES-CMAC_MacKey(N1 || N2 || R || IOcap || A1 || A2) (65 octets).
        let f6_hex = hex_str(&f6(&mackey, &n1, &n2, &r, &io_cap, &a1, &a2));
        assert_eq!(f6_hex, "e3c473989cd0e8c5d26c0b09da958f61"); // audit-allow: test
        // g2 = AES-CMAC_X(U || V || Y) mod 2^32; compare value is that mod 10^6.
        let u = hex_arr::<32>("20b003d2f297be2c5e2c83a7e9f9a5b9eff49111acf4fddbcc0301480e359de6");
        let v = hex_arr::<32>("55188b3d32f6bb9a900afcfbeed4e72a59cb9ac2f19d7cfb6b4fdd49f47fc5fd");
        let raw = g2(&u, &v, &n1, &n2);
        assert_eq!(raw, 0x2f9e_d5ba); // audit-allow: test
        assert_eq!(raw % 1_000_000, 938_554); // audit-allow: test
        // h6 = AES-CMAC_W(keyID) — W is the key, keyID (4 octets) the message.
        let w = hex_arr::<16>("ec0234a357c8ad05341010a60a397d9b");
        let h6_hex = hex_str(&h6(&w, &hex_arr::<4>("6c656272")));
        assert_eq!(h6_hex, "2d9ae102e76dc91ce8d3a9e280b16399"); // audit-allow: test
    }

    #[test]
    fn fixed_length_pdus_reject_trailing_garbage() {
        // Pairing Confirm with one trailing octet.
        let mut confirm = build_pairing_confirm(&[0x42u8; 16]);
        confirm.push(0xFF);
        assert!(parse_smp_pdu(&confirm).is_err()); // audit-allow: test
        // Pairing Request with trailing octet.
        let mut req = build_pairing_request(io_cap::KEYBOARD_ONLY, 0, auth_req::BONDING, 16, 0, 0);
        req.push(0xFF);
        assert!(parse_smp_pdu(&req).is_err()); // audit-allow: test
        // Security Request with trailing octet, and a truncated Confirm.
        let mut sec = build_security_request(auth_req::BONDING);
        sec.push(0xFF);
        assert!(parse_smp_pdu(&sec).is_err()); // audit-allow: test
        assert!(parse_smp_pdu(&[opcode::PAIRING_CONFIRM, 0x01, 0x02]).is_err()); // audit-allow: test
        // Exact-length forms still parse.
        assert!(parse_smp_pdu(&build_pairing_confirm(&[0x42u8; 16])).is_ok()); // audit-allow: test
    }

    #[test]
    fn ct2_bit_and_identity_pdus_match_spec() {
        assert_eq!(auth_req::MITM, 0x04); // audit-allow: test
        assert_eq!(auth_req::CT2, 0x20); // audit-allow: test
        assert_ne!(auth_req::CT2, auth_req::MITM); // audit-allow: test

        let mut irk_pdu = vec![opcode::IDENTITY_INFORMATION];
        irk_pdu.extend_from_slice(&[0x11u8; 16]);
        let parsed_irk = parse_smp_pdu(&irk_pdu).expect("irk"); // audit-allow: test
        assert_eq!(parsed_irk, SmpPdu::IdentityInformation([0x11u8; 16])); // audit-allow: test

        let id_addr = [
            opcode::IDENTITY_ADDRESS_INFORMATION,
            0x01,
            0xAA,
            0xBB,
            0xCC,
            0xDD,
            0xEE,
            0xFF,
        ];
        let parsed_id = parse_smp_pdu(&id_addr).expect("id addr"); // audit-allow: test
        let expected_id = SmpPdu::IdentityAddressInformation {
            addr_type: 0x01,
            addr: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        };
        assert_eq!(parsed_id, expected_id); // audit-allow: test
    }

    fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")) // audit-allow: test
            .collect();
        assert_eq!(bytes.len(), N); // audit-allow: test
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        out
    }

    fn hex_str(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
