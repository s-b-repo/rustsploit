// Vendored from hex 0.4.3 (MIT/Apache-2.0). Maintained in-tree.

const HEX_CHARS_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_CHARS_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Encode a single byte as a lowercase hex pair (e.g. `0xab` -> `[b'a', b'b']`).
/// Avoids the `format!("{:02x}", b)` allocation in tight loops.
#[inline]
pub(crate) fn byte_to_lower(b: u8) -> [u8; 2] {
    [
        HEX_CHARS_LOWER[usize::from(b >> 4)],
        HEX_CHARS_LOWER[usize::from(b & 0x0f)],
    ]
}

/// Encode a single byte as an uppercase hex pair (e.g. `0xab` -> `[b'A', b'B']`).
#[inline]
pub(crate) fn byte_to_upper(b: u8) -> [u8; 2] {
    [
        HEX_CHARS_UPPER[usize::from(b >> 4)],
        HEX_CHARS_UPPER[usize::from(b & 0x0f)],
    ]
}

/// Encode bytes as a lowercase hex string.
#[inline]
pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(2));
    for &byte in data {
        let [hi, lo] = byte_to_lower(byte);
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    out
}

/// Decode a hex string into bytes. Accepts uppercase and lowercase.
/// Returns `Err` on odd-length input or invalid hex characters.
pub(crate) fn decode(hex: &str) -> Result<Vec<u8>, DecodeError> {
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
pub(crate) enum DecodeError {
    OddLength,
    /// The first non-hex byte encountered (invalid ASCII or UTF-8 byte).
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
        assert_eq!(encode(b""), ""); // audit-allow: test
        assert_eq!(encode(b"\x00\xff\xab\x10"), "00ffab10"); // audit-allow: test
        assert_eq!(decode("00FFab10"), Ok(vec![0x00, 0xff, 0xab, 0x10])); // audit-allow: test
        assert_eq!(decode(""), Ok(Vec::new())); // audit-allow: test
        assert_eq!(byte_to_lower(0xab), *b"ab"); // audit-allow: test
        assert_eq!(byte_to_upper(0xab), *b"AB"); // audit-allow: test
    }

    #[test]
    fn encode_decode_all_bytes() {
        let all: Vec<u8> = (0u8..=255).collect();
        let encoded = encode(&all);
        assert_eq!(encoded.len(), 512); // audit-allow: test
        assert_eq!(decode(&encoded), Ok(all.clone())); // audit-allow: test
        assert_eq!(decode(&encoded.to_ascii_uppercase()), Ok(all)); // audit-allow: test
    }

    #[test]
    fn decode_rejects_odd_and_invalid() {
        assert_eq!(decode("abc"), Err(DecodeError::OddLength)); // audit-allow: test
        assert_eq!(decode("0g"), Err(DecodeError::InvalidByte(b'g'))); // audit-allow: test
        assert_eq!(decode("zz"), Err(DecodeError::InvalidByte(b'z'))); // audit-allow: test
        // Multi-byte UTF-8 ("é" is 2 bytes: 0xc3, 0xa9) fails on first non-hex byte.
        assert_eq!(decode("é"), Err(DecodeError::InvalidByte(0xc3))); // audit-allow: test
        assert_eq!(DecodeError::OddLength.to_string(), "odd-length hex string"); // audit-allow: test
        let invalid_msg = DecodeError::InvalidByte(b'g').to_string();
        assert_eq!(invalid_msg, "invalid hex byte: 0x67"); // audit-allow: test
    }
}
