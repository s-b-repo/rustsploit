// Vendored from hex 0.4.3 (MIT/Apache-2.0). Maintained in-tree.

const HEX_CHARS_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_CHARS_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Encode a single byte as a lowercase hex pair (e.g. `0xab` -> `[b'a', b'b']`).
/// Avoids the `format!("{:02x}", b)` allocation in tight loops.
#[inline]
pub fn byte_to_lower(b: u8) -> [u8; 2] {
    [
        HEX_CHARS_LOWER[usize::from(b >> 4)],
        HEX_CHARS_LOWER[usize::from(b & 0x0f)],
    ]
}

/// Encode a single byte as an uppercase hex pair (e.g. `0xab` -> `[b'A', b'B']`).
#[inline]
pub fn byte_to_upper(b: u8) -> [u8; 2] {
    [
        HEX_CHARS_UPPER[usize::from(b >> 4)],
        HEX_CHARS_UPPER[usize::from(b & 0x0f)],
    ]
}

/// Encode bytes as a lowercase hex string.
#[inline]
pub fn encode(data: &[u8]) -> String {
    let mut buf = vec![0u8; data.len().saturating_mul(2)];
    encode_into(data, &mut buf);
    // `encode_into` only writes bytes from `HEX_CHARS_LOWER` (ASCII, hence
    // valid UTF-8 by construction). The lossy fallback is unreachable in
    // practice and exists so this path needs no `unsafe`.
    match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("hex encode produced non-UTF8 bytes (impossible by construction): {e}");
            String::from_utf8_lossy(e.as_bytes()).into_owned()
        }
    }
}

/// Encode `data` into the start of `out`. Writes at most `out.len() / 2`
/// bytes, so an undersized `out` truncates instead of panicking; the sole
/// caller passes an exactly-sized buffer.
#[inline]
fn encode_into(data: &[u8], out: &mut [u8]) {
    for (i, &byte) in data.iter().take(out.len() / 2).enumerate() {
        out[i * 2] = HEX_CHARS_LOWER[usize::from(byte >> 4)];
        out[i * 2 + 1] = HEX_CHARS_LOWER[usize::from(byte & 0x0f)];
    }
}

/// Decode a hex string into bytes. Accepts uppercase and lowercase.
/// Returns `Err` on odd-length input or invalid hex characters.
pub fn decode(hex: &str) -> Result<Vec<u8>, DecodeError> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(DecodeError::OddLength);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let Some([hi_byte, lo_byte]) = pair.first_chunk::<2>() else {
            return Err(DecodeError::OddLength);
        };
        let hi = nibble(*hi_byte)?;
        let lo = nibble(*lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn nibble(b: u8) -> Result<u8, DecodeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DecodeError::InvalidByte(b)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    OddLength,
    /// The offending byte (as a byte, not a `char`: input may be non-UTF8
    /// in the `&str`'s Latin-1 range after lossy upstream handling).
    InvalidByte(u8),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OddLength => write!(f, "odd-length hex string"),
            Self::InvalidByte(b) => write!(f, "invalid hex byte: 0x{b:02x}"),
        }
    }
}

impl std::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::{DecodeError, byte_to_lower, byte_to_upper, decode, encode};

    #[test]
    fn encode_decode_round_trip() {
        // audit-allow: test
        assert_eq!(encode(b"\x00\xff\xab\x10"), "00ffab10"); // audit-allow: test
        assert_eq!(decode("00FFab10"), Ok(vec![0x00, 0xff, 0xab, 0x10])); // audit-allow: test
        assert_eq!(decode(""), Ok(Vec::new())); // audit-allow: test
        assert_eq!(byte_to_lower(0xab), *b"ab"); // audit-allow: test
        assert_eq!(byte_to_upper(0xab), *b"AB"); // audit-allow: test
    }

    #[test]
    fn decode_rejects_odd_and_invalid() {
        // audit-allow: test
        assert_eq!(decode("abc"), Err(DecodeError::OddLength)); // audit-allow: test
        assert_eq!(decode("0g"), Err(DecodeError::InvalidByte(b'g'))); // audit-allow: test
        assert_eq!(decode("zz"), Err(DecodeError::InvalidByte(b'z'))); // audit-allow: test
    }
}
