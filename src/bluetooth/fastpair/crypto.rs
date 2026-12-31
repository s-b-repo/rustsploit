//! Cryptographic primitives for the Google Fast Pair Key-Based Pairing
//! handshake (CVE-2025-36911 / WhisperPair, KU Leuven COSIC).
//!
//! Per the Fast Pair specification (Paper §3.3.2):
//!   1. The Seeker generates an ephemeral secp256r1 keypair.
//!   2. It performs ECDH against the Provider's **Anti-Spoofing public key**
//!      (published per model ID by Google to Seekers).
//!   3. The 16-byte AES key is `K = SHA-256(z)[0..16]`, where `z` is the
//!      X-coordinate of the shared point.
//!   4. The 16-byte Key-Based Pairing request is AES-128-ECB encrypted with K
//!      and concatenated with the raw 64-byte ephemeral public key.
//!
//! The AES-128-ECB single-block primitive mirrors the idiom already used in
//! `src/modules/exploits/routers/zte/zte_zxv10_h201l_rce_authenticationbypass.rs`.

use aes::Aes128;
use anyhow::{Result, anyhow};
use cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

/// Generate a fresh ephemeral secp256r1 secret key.
///
/// We fill 32 random bytes with the same `rand::rng()` CSPRNG the rest of the
/// crate uses (see `pq_channel.rs`) and reject the astronomically unlikely
/// case where the value is not a valid scalar in `[1, n-1]`. This avoids
/// coupling to any single `rand_core` trait-version (the project carries
/// several in its dependency tree).
pub fn generate_ephemeral() -> SecretKey {
    use rand::RngExt;
    loop {
        let mut buf = [0u8; 32];
        rand::rng().fill(&mut buf);
        match SecretKey::from_slice(&buf) {
            Ok(sk) => return sk,
            Err(e) => {
                tracing::trace!("wpair: reject invalid scalar: {e}");
                continue;
            }
        }
    }
}

/// The seeker's ephemeral public key in raw `X || Y` form (64 bytes, no SEC1
/// `0x04` prefix) — exactly what the 80-byte Key-Based Pairing payload carries.
pub fn public_key_raw64(secret: &SecretKey) -> Result<[u8; 64]> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let encoded = secret.public_key().to_encoded_point(false); // 0x04 || X || Y
    let bytes = encoded.as_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(
        bytes
            .get(1..65)
            .ok_or_else(|| anyhow!("secp256r1 encoded point too short: {} bytes", bytes.len()))?,
    );
    Ok(out)
}

/// Parse a Provider Anti-Spoofing public key. Accepts raw 64-byte `X || Y`
/// (the form Google distributes), 65-byte uncompressed SEC1, or 33-byte
/// compressed SEC1.
pub fn parse_provider_pubkey(bytes: &[u8]) -> Result<PublicKey> {
    let parsed = match bytes.len() {
        64 => {
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(bytes);
            PublicKey::from_sec1_bytes(&sec1)
        }
        _ => PublicKey::from_sec1_bytes(bytes),
    };
    parsed.map_err(|e| {
        anyhow!(
            "invalid secp256r1 anti-spoofing public key ({} bytes): {e}",
            bytes.len()
        )
    })
}

/// Parse a base64-encoded Provider Anti-Spoofing public key (the format used
/// in the Google Nearby console and in our seed DB).
pub fn parse_provider_pubkey_b64(b64: &str) -> Result<PublicKey> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| anyhow!("anti-spoofing key is not valid base64: {e}"))?;
    parse_provider_pubkey(&raw)
}

/// Derive the 16-byte Key-Based Pairing AES key `K = SHA-256(ECDH_x)[0..16]`.
pub fn derive_k(seeker_secret: &SecretKey, provider_pub: &PublicKey) -> [u8; 16] {
    let shared =
        p256::ecdh::diffie_hellman(seeker_secret.to_nonzero_scalar(), provider_pub.as_affine());
    let z = shared.raw_secret_bytes(); // 32-byte X coordinate
    let digest = Sha256::digest(z.as_slice());
    let mut k = [0u8; 16];
    if let Some(prefix) = digest.get(..16) {
        k.copy_from_slice(prefix);
    }
    k
}

/// AES-128-ECB encrypt one 16-byte block.
pub fn aes128_ecb_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16]> {
    let cipher = Aes128::new_from_slice(key).map_err(|e| anyhow!("AES-128 key error: {e}"))?;
    let mut b = Block::<Aes128>::from(*block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    Ok(out)
}

/// AES-128-ECB decrypt one 16-byte block (used by the conformance / response
/// parsing paths).
pub fn aes128_ecb_decrypt_block(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16]> {
    let cipher = Aes128::new_from_slice(key).map_err(|e| anyhow!("AES-128 key error: {e}"))?;
    let mut b = Block::<Aes128>::from(*block);
    cipher.decrypt_block(&mut b);
    let mut out = [0u8; 16];
    out.copy_from_slice(&b);
    Ok(out)
}

/// AES-128 CTR exactly as Fast Pair "Additional Data" uses it (AOSP
/// `AesCtrMultipleBlockEncryption`): the keystream block for data block index
/// `counter[i]` is `AES-ECB(key, concat((uint8) i, 0x00000000000000, nonce))`
/// — that is, the **block index in octet 0, seven zero octets, then the
/// 8-byte nonce in the low half of the block** (Fast Pair spec, Additional
/// Data §3.3.5: `concat((uint8) i, 0x00000000000000, nonce)`).
///
/// This is NOT a generic incrementing-counter CTR: only byte 0 (the block
/// index) changes per block, and the 7 octets between it and the nonce are
/// zero. The previous implementation put the nonce at octets 1..9 and zeros at
/// 9..16, which swapped the two halves of the counter block. Encryption and
/// decryption are the same operation.
pub fn fast_pair_ctr(key: &[u8; 16], nonce: &[u8; 8], data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in data.chunks(16).enumerate() {
        let block_idx = u8::try_from(i).map_err(|e| {
            anyhow!(
                "fast_pair_ctr input ({} bytes) exceeds 4096-byte (256-block) counter limit: {e}",
                data.len()
            )
        })?;
        let mut counter = [0u8; 16];
        if let Some((hi, lo)) = counter.split_at_mut_checked(8) {
            if let Some(first) = hi.first_mut() {
                *first = block_idx;
            }
            // Octets 1..8 are zero; the nonce occupies the low 8 octets.
            lo.copy_from_slice(nonce);
        }
        let keystream = aes128_ecb_encrypt_block(key, &counter)?;
        for (&byte, &ks) in chunk.iter().zip(keystream.iter()) {
            out.push(byte ^ ks);
        }
    }
    Ok(out)
}

/// HMAC-SHA256, implemented directly over `sha2` to avoid pulling in an extra
/// crate. Used for the Additional Data integrity tag (Fast Pair §3.3.5).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = Sha256::digest(key);
        if let Some(dst) = block_key.get_mut(..32) {
            dst.copy_from_slice(&hashed);
        }
    } else if let Some(dst) = block_key.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for ((ip, op), &bk) in ipad.iter_mut().zip(opad.iter_mut()).zip(block_key.iter()) {
        *ip ^= bk;
        *op ^= bk;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rfc4231_case1() {
        let key = vec![0x0bu8; 20];
        let data = b"Hi There";
        let expected: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        let result = hmac_sha256(&key, data);
        assert_eq!(result, expected, "RFC 4231 Test Case 1 failed"); // audit-allow: test
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        let expected: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        let result = hmac_sha256(key, data);
        assert_eq!(result, expected, "RFC 4231 Test Case 2 failed"); // audit-allow: test
    }

    #[test]
    fn hmac_rfc4231_case3() {
        // RFC 4231 Test Case 6: key is 0xaa x 131 (longer than the 64-byte
        // block, so HMAC hashes the key first), data is the TC6 string.
        let key = vec![0xAAu8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let expected: [u8; 32] = [
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
            0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
            0x0e, 0xe3, 0x7f, 0x54,
        ];
        let result = hmac_sha256(&key, data);
        assert_eq!(result, expected, "RFC 4231 Test Case 6 failed"); // audit-allow: test
    }

    #[test]
    fn ecdh_reference() {
        let secret = generate_ephemeral();
        let pubkey = secret.public_key();
        let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), pubkey.as_affine());
        let z = shared.raw_secret_bytes();
        let digest = Sha256::digest(z.as_slice());
        let k: [u8; 16] = digest[..16].try_into().unwrap(); // audit-allow: test
        assert!(!k.iter().all(|&b| b == 0), "K must not be all-zero"); // audit-allow: test
    }

    #[test]
    fn derive_k_produces_16_bytes() {
        let secret = generate_ephemeral();
        let pubkey = secret.public_key();
        let k = derive_k(&secret, &pubkey);
        assert_eq!(k.len(), 16); // audit-allow: test
    }

    #[test]
    fn aes_ecb_roundtrip() {
        let key = [0x2bu8; 16];
        let plain = [0x6bu8; 16];
        let enc = aes128_ecb_encrypt_block(&key, &plain).unwrap(); // audit-allow: test
        assert_ne!(enc, plain); // audit-allow: test
        let dec = aes128_ecb_decrypt_block(&key, &enc).unwrap(); // audit-allow: test
        assert_eq!(dec, plain); // audit-allow: test
    }

    /// Google's published AES-CTR test vector (Fast Pair spec, Appendix "Crypto
    /// Test Cases", AES-CTR Encryption). The counter block is
    /// `index(1) || 0x00000000000000(7) || nonce(8)` — the nonce sits in the
    /// **low** half. The previous builder placed it at octets 1..9 and produced
    /// a completely different, unrecoverable ciphertext while the HMAC stayed
    /// valid over it.
    #[test]
    fn fast_pair_ctr_matches_the_published_vector() {
        let key = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB,
            0xCD, 0xEF,
        ];
        let nonce = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        let plain = "Someone's Google Headphone";
        let enc = fast_pair_ctr(&key, &nonce, plain.as_bytes()).unwrap(); // audit-allow: test
        let expected: Vec<u8> = vec![
            0xEE, 0x4A, 0x24, 0x83, 0x73, 0x80, 0x52, 0xE4, 0x4E, 0x9B, 0x2A, 0x14, 0x5E, 0x5D,
            0xDF, 0xAA, 0x44, 0xB9, 0xE5, 0x53, 0x6A, 0xF4, 0x38, 0xE1, 0xE5, 0xC6,
        ];
        assert_eq!(enc, expected); // audit-allow: test

        // And the HMAC over `nonce || ciphertext`, from the same appendix.
        let mut mac_input = Vec::with_capacity(8 + enc.len());
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(&enc);
        let tag = hmac_sha256(&key, &mac_input);
        let expected_tag = [
            0x55, 0xEC, 0x5E, 0x60, 0x55, 0xAF, 0x6E, 0x92, 0x61, 0x8B, 0x7D, 0x87, 0x10, 0xD4,
            0x41, 0x37, 0x09, 0xAB, 0x5D, 0xA2, 0x7C, 0xA2, 0x6A, 0x66,
        ];
        assert_eq!(tag.get(..24), Some(expected_tag.as_slice())); // audit-allow: test
    }

    #[test]
    fn fast_pair_ctr_rejects_counter_wrap_beyond_256_blocks() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 8];
        assert!(fast_pair_ctr(&key, &nonce, &vec![0u8; 4096]).is_ok()); // audit-allow: test
        assert!(fast_pair_ctr(&key, &nonce, &vec![0u8; 4097]).is_err()); // audit-allow: test
    }
}
