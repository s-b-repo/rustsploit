//! Extra cryptographic helpers shared across the Bluetooth attack engines:
//! AES-CMAC (SMP c1 / Mesh provisioning), the s1/ah functions and the SMP
//! `c1` confirm generator used by the LE legacy-pairing TK cracker.
//!
//! AES-CMAC is implemented on top of the `aes` crate (RFC 4493) so no extra
//! dependency is pulled in.

use aes::Aes128;
use anyhow::{Result, anyhow};
use cipher::{Block, BlockCipherEncrypt, KeyInit};

/// AES-CMAC over `msg` with `key` (RFC 4493).
pub fn aes_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    // Subkey generation: L = AES(K, 0^16), K1/K2 = shifts with 0x87 fold.
    let mut l_block = Block::<Aes128>::default();
    cipher.encrypt_block(&mut l_block);
    let l = block_to_array(&l_block);
    let k1 = shift_and_xor(l);
    let k2 = shift_and_xor(k1);

    let n = msg.len().div_ceil(16);
    if n == 0 {
        // Empty message: M_last = 10..0 padded, XORed with K2.
        let mut last = [0u8; 16];
        last[0] = 0x80;
        xor16(&mut last, &k2);
        return cmac_step(&cipher, &last, &[0u8; 16]);
    }

    let last_off = (n - 1) * 16;
    let last_len = msg.len() - last_off;
    let mut last = [0u8; 16];
    if last_len == 16 {
        last.copy_from_slice(&msg[last_off..]);
        xor16(&mut last, &k1);
    } else {
        last[..last_len].copy_from_slice(&msg[last_off..]);
        last[last_len] = 0x80;
        xor16(&mut last, &k2);
    }

    let mut x = [0u8; 16];
    for chunk in msg[..last_off].chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        x = cmac_step(&cipher, &block, &x);
    }
    cmac_step(&cipher, &last, &x)
}

fn cmac_step(cipher: &Aes128, block: &[u8; 16], x: &[u8; 16]) -> [u8; 16] {
    let mut b = Block::<Aes128>::default();
    for (i, v) in block.iter().enumerate() {
        b[i] = *v;
    }
    for (i, v) in x.iter().enumerate() {
        b[i] ^= *v;
    }
    cipher.encrypt_block(&mut b);
    block_to_array(&b)
}

fn block_to_array(b: &Block<Aes128>) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, v) in b.iter().enumerate() {
        out[i] = *v;
    }
    out
}

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

/// Left-shift one bit with the MSB folded into the final XOR (RFC 4493).
fn shift_and_xor(mut v: [u8; 16]) -> [u8; 16] {
    let msb = v[0] & 0x80 != 0;
    // One-bit left shift of the 128-bit big-endian value. The bit shifted into
    // byte `i` is the MSB of the next *less-significant* byte, `v[i + 1]`
    // (RFC 4493 §2.3). Iterate low -> high so that neighbour is still its
    // pre-shift value when it is read.
    for i in 0..16 {
        v[i] <<= 1;
        if i < 15 && v[i + 1] & 0x80 != 0 {
            v[i] |= 1;
        }
    }
    let rb = if msb { 0x87u8 } else { 0x00 };
    v[15] ^= rb;
    v
}

/// Single AES-128 ECB block encryption — Bluetooth Core Spec security function `e(key, data)`.
fn aes_e_infallible(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut b = Block::<Aes128>::from(*block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    out
}

/// Bluetooth `s1` key generation function (Core Spec Vol 3 Part H §2.2.4):
/// single-block AES-128 ECB `e(k, r)`.
pub fn s1(k: &[u8; 16], r: &[u8; 16]) -> [u8; 16] {
    aes_e_infallible(k, r)
}

/// Bluetooth `ah` random-address hash function (Core Spec Vol 3 Part H §2.2.2):
/// single-block AES-128 ECB `e(k, r)`.
pub fn ah(k: &[u8; 16], r: [u8; 16]) -> [u8; 16] {
    aes_e_infallible(k, &r)
}

/// Single AES-128 ECB block encryption — the Bluetooth spec's security
/// function `e(key, plaintext)`. Fixed-size key/block, so the `KeyInit`
/// fallible constructor is used purely to avoid any panic path.
fn aes_e(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16]> {
    let cipher = Aes128::new_from_slice(key).map_err(|e| anyhow!("AES-128 init: {e}"))?;
    let mut b = Block::<Aes128>::from(*block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    Ok(out)
}

/// SMP `c1` confirm-value generator for **LE legacy pairing**
/// (Core Spec Vol 3, Part H, §2.9.2.4 — NOT the AES-CMAC `f`-functions of
/// Secure Connections):
///
/// ```text
/// p1 = pres || preq || rat' || iat'      (16 octets, iat'/rat' = 1 flag octet)
/// p2 = padding || ia || ra               (16 octets; 4 zero octets, then the
///                                         initiator/responder 48-bit addresses
///                                         most-significant octet first)
/// c1 = e(TK, e(TK, r XOR p1) XOR p2)
/// ```
///
/// `iat`/`rat`: 0 = public address, 1 = random. `ia`/`ra` are 6-byte
/// addresses in **display order** (most-significant octet first).
///
/// This matches the reference implementations verbatim (BlueZ
/// `src/shared/crypto.c: bt_crypto_c1`, crackle `calc_confirm`). The earlier
/// AES-CMAC-over-`r||pres||preq||iat||ia||rat||ra` form produced a value no
/// real device ever computes, so the TK cracker could never confirm a
/// candidate — a guaranteed false negative.
///
/// This is the **only** legacy-pairing confirm path: the Core Spec defines
/// no distinct `c2` (Vol 3 Part H §2.2.3/§2.3.5.5 — initiator and responder
/// both compute `c1` with their own nonce), so callers must not invent a
/// second confirm construction (e.g. over a derived `R'`).
pub fn smp_c1(
    tk: &[u8; 16],
    r: &[u8; 16],
    pres: &[u8; 7],
    preq: &[u8; 7],
    iat: u8,
    ia: &[u8; 6],
    rat: u8,
    ra: &[u8; 6],
) -> Result<[u8; 16]> {
    if iat > 1 || rat > 1 {
        return Err(anyhow!("invalid address type (iat/rat must be 0 or 1)"));
    }

    // p1 = pres || preq || rat' || iat' (iat' = iat, rat' = rat; the flag is the
    // least significant bit of its octet).
    let mut p1 = [0u8; 16];
    p1[..7].copy_from_slice(pres);
    p1[7..14].copy_from_slice(preq);
    p1[14] = rat;
    p1[15] = iat;

    // p2 = padding || ia || ra (addresses MSB octet first).
    let mut p2 = [0u8; 16];
    p2[4..10].copy_from_slice(ia);
    p2[10..16].copy_from_slice(ra);

    // res = r XOR p1; res = e(TK, res)
    let mut x = [0u8; 16];
    for i in 0..16 {
        x[i] = r[i] ^ p1[i];
    }
    let first = aes_e(tk, &x)?;

    // res = res XOR p2; c1 = e(TK, res)
    let mut y = [0u8; 16];
    for i in 0..16 {
        y[i] = first[i] ^ p2[i];
    }
    aes_e(tk, &y)
}

/// Mesh provisioning confirmation (Mesh Profile §3.8.2 simplified form):
/// `confirm = AES-CMAC(AuthValue, Random)`.
pub fn mesh_confirm(auth_value: &[u8; 16], random: &[u8; 16]) -> [u8; 16] {
    aes_cmac(auth_value, random)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmac_rfc4493_case1() {
        // K = 2b7e151628aed2a6abf7158809cf4f3c, M = empty
        // → bb1d6929e95937287fa37d129b756746
        let k = hex16("2b7e151628aed2a6abf7158809cf4f3c");
        let out = aes_cmac(&k, &[]);
        assert_eq!(hex(&out), "bb1d6929e95937287fa37d129b756746");
    }

    #[test]
    fn cmac_rfc4493_case4_full_block() {
        // Mlen = 16 → 070a16b46b4d4144f79bdd9dd04a287c
        let k = hex16("2b7e151628aed2a6abf7158809cf4f3c");
        let m = hex16("6bc1bee22e409f96e93d7e117393172a");
        let out = aes_cmac(&k, &m);
        assert_eq!(hex(&out), "070a16b46b4d4144f79bdd9dd04a287c");
    }

    #[test]
    fn cmac_rfc4493_case3_multi_block() {
        // Mlen = 40 → dfa66747de9ae63030ca32611497c827
        let k = hex16("2b7e151628aed2a6abf7158809cf4f3c");
        let m = hex_bytes(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
        );
        let out = aes_cmac(&k, &m);
        assert_eq!(hex(&out), "dfa66747de9ae63030ca32611497c827");
    }

    #[test]
    fn smp_c1_matches_spec_construction() {
        // Bluetooth Core spec LE legacy pairing sample data:
        // TK = 000...0, r = 5782D507C32D5FA0DE8C360F9D0ACF9D,
        // pres/preq as in the sample, addresses 0xA1B2C3D4E5F6 / 0xB1A2C3D4E5F6.
        let tk = [0u8; 16];
        let r = hex16("5782d507c32d5fa0de8c360f9d0acf9d");
        let pres = [0x07u8, 0x07, 0x10, 0x00, 0x00, 0x01, 0x00];
        let preq = [0x07u8, 0x07, 0x10, 0x00, 0x00, 0x01, 0x01];
        let ia = [0xA1u8, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
        let ra = [0xB1u8, 0xA2, 0xC3, 0xD4, 0xE5, 0xF6];
        // Spec form: c1 = e(k, e(k, r XOR p1) XOR p2) with
        // p1 = pres || preq || rat' || iat' and p2 = padding || ia || ra.
        // Written out longhand here (independent of smp_c1's body) so a layout
        // regression inside smp_c1 fails this test.
        let mut p1 = [0u8; 16];
        p1[..7].copy_from_slice(&pres);
        p1[7..14].copy_from_slice(&preq);
        p1[14] = 1; // rat
        p1[15] = 0; // iat
        let mut p2 = [0u8; 16];
        p2[4..10].copy_from_slice(&ia);
        p2[10..16].copy_from_slice(&ra);
        let mut x = [0u8; 16];
        for i in 0..16 {
            x[i] = r[i] ^ p1[i];
        }
        let e1 = aes_e(&tk, &x).expect("first e()"); // audit-allow: test
        let mut y = [0u8; 16];
        for i in 0..16 {
            y[i] = e1[i] ^ p2[i];
        }
        let expected = aes_e(&tk, &y).expect("second e()"); // audit-allow: test
        let got = smp_c1(&tk, &r, &pres, &preq, 0, &ia, 1, &ra).expect("c1"); // audit-allow: test
        assert_eq!(hex(&got), hex(&expected)); // audit-allow: test
        // Deterministic across calls.
        let again = smp_c1(&tk, &r, &pres, &preq, 0, &ia, 1, &ra).expect("c1"); // audit-allow: test
        assert_eq!(got, again); // audit-allow: test
        // Invalid address type is rejected.
        assert!(smp_c1(&tk, &r, &pres, &preq, 2, &ia, 0, &ra).is_err()); // audit-allow: test
    }

    #[test]
    fn smp_c1_swapping_addresses_changes_result() {
        // ia and ra occupy distinct p2 slots — swapping them must change the
        // confirm, otherwise the address quad would be unverified.
        let tk = [0u8; 16];
        let r = [0x11u8; 16];
        let pres = [0x02u8; 7];
        let preq = [0x01u8; 7];
        let ia = [0xA1u8, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
        let ra = [0xB1u8, 0xA2, 0xC3, 0xD4, 0xE5, 0xF6];
        let a = smp_c1(&tk, &r, &pres, &preq, 0, &ia, 1, &ra).expect("c1"); // audit-allow: test
        let b = smp_c1(&tk, &r, &pres, &preq, 0, &ra, 1, &ia).expect("c1"); // audit-allow: test
        assert_ne!(hex(&a), hex(&b)); // audit-allow: test
    }

    #[test]
    fn s1_and_ah_use_single_block_aes_ecb() {
        // Core Spec Vol 3 Part H §2.2.4 / Appendix D.1 & D.2: e(K, R).
        let k = hex16("2b7e151628aed2a6abf7158809cf4f3c");
        let r = hex16("6bc1bee22e409f96e93d7e117393172a");
        let expected = aes_e(&k, &r).expect("aes_e"); // audit-allow: test
        assert_eq!(s1(&k, &r), expected); // audit-allow: test
        assert_eq!(ah(&k, r), expected); // audit-allow: test
        assert_ne!(s1(&k, &r), aes_cmac(&k, &r)); // audit-allow: test
    }

    fn hex16(s: &str) -> [u8; 16] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect();
        let mut out = [0u8; 16];
        out.copy_from_slice(&bytes);
        out
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")) // audit-allow: test
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
