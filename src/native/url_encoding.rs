// Vendored from urlencoding 2.1.3 (MIT). Maintained in-tree.
//
// Zero-copy percent-encoding using Cow<str>.
// Decode support was removed — no callers exist (react2shell uses its own
// form-urlencoded decoder with + → space semantics).

use std::borrow::Cow;

// ── encoding ───────────────────────────────────────────────────────

/// Percent-encode a UTF-8 string.
///
/// Every byte except alphanumerics and `-`, `_`, `.`, `~` is encoded.
/// Returns `Cow::Borrowed` when no encoding is needed.
#[inline(always)]
pub(crate) fn encode(data: &str) -> Cow<'_, str> {
    encode_binary(data.as_bytes())
}

#[inline]
fn is_unreserved(byte: u8) -> bool {
    matches!(
        byte,
        b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' | b'~'
    )
}

/// Percent-encode arbitrary bytes.
#[inline]
pub(crate) fn encode_binary(data: &[u8]) -> Cow<'_, str> {
    // Fast path: locate the first byte that needs escaping in a single scan.
    // When every byte is unreserved ASCII, borrow with zero allocation.
    let Some(first_unsafe) = data.iter().position(|&b| !is_unreserved(b)) else {
        match std::str::from_utf8(data) {
            Ok(s) => return Cow::Borrowed(s),
            Err(e) => {
                // Unreserved bytes are all ASCII, hence valid UTF-8 by
                // construction; fall through to lossless owned encoding
                // rather than panicking or returning an empty string.
                tracing::debug!("url encode: all-safe bytes not UTF-8 ({e}); encoding owned");
                let mut escaped = String::with_capacity(data.len().saturating_mul(3));
                encode_bytes_into(data, &mut escaped);
                return Cow::Owned(escaped);
            }
        }
    };

    // At least one byte needs `%XX` (+2 bytes over `data.len()`).
    let mut escaped = String::with_capacity(data.len().saturating_add(2));
    match data.split_at_checked(first_unsafe) {
        Some((prefix, rest)) => {
            push_ascii_run(prefix, &mut escaped);
            encode_bytes_into(rest, &mut escaped);
        }
        None => {
            tracing::debug!(
                "url encode: split index {first_unsafe} out of range (len {}); encoding full slice",
                data.len()
            );
            encode_bytes_into(data, &mut escaped);
        }
    }
    Cow::Owned(escaped)
}

#[inline]
fn push_percent_encoded(byte: u8, out: &mut String) {
    let [hi, lo] = super::hex::byte_to_upper(byte);
    out.push('%');
    out.push(char::from(hi));
    out.push(char::from(lo));
}

fn push_ascii_run(run: &[u8], out: &mut String) {
    if run.is_empty() {
        return;
    }
    // Every byte in `run` matched `is_unreserved` (pure ASCII), hence valid
    // UTF-8 by construction; percent-encoding is a lossless fallback.
    match std::str::from_utf8(run) {
        Ok(safe_str) => out.push_str(safe_str),
        Err(e) => {
            tracing::debug!("url encode: safe run not UTF-8 ({e}); percent-encoding");
            for &b in run {
                push_percent_encoded(b, out);
            }
        }
    }
}

fn encode_bytes_into(mut data: &[u8], out: &mut String) {
    while let Some((&byte, after_first)) = data.split_first() {
        if is_unreserved(byte) {
            let run_len = 1 + after_first
                .iter()
                .take_while(|&&b| is_unreserved(b))
                .count();
            match data.split_at_checked(run_len) {
                Some((safe, rest)) => {
                    push_ascii_run(safe, out);
                    data = rest;
                }
                None => {
                    push_ascii_run(data, out);
                    break;
                }
            }
        } else {
            push_percent_encoded(byte, out);
            data = after_first;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{encode, encode_binary};
    use std::borrow::Cow;

    #[test]
    fn encode_special() {
        let encoded = encode("hello world! foo@bar");
        assert_eq!(encoded, "hello%20world%21%20foo%40bar"); // audit-allow: test
    }

    #[test]
    fn borrow_when_clean() {
        assert!(matches!(encode("pureascii-._~09AZ"), Cow::Borrowed(_))); // audit-allow: test
        assert!(matches!(encode(""), Cow::Borrowed(""))); // audit-allow: test
    }

    #[test]
    fn emoji() {
        assert_eq!(encode("👾"), "%F0%9F%91%BE"); // audit-allow: test
    }

    #[test]
    fn binary_non_utf8_and_mixed() {
        assert_eq!(encode_binary(&[0xff, b'a']), "%FFa"); // audit-allow: test
        assert_eq!(encode_binary(b"a b"), "a%20b"); // audit-allow: test
        assert_eq!(encode_binary(b""), ""); // audit-allow: test
        assert_eq!(encode_binary(&[0x00, b'%', 0x7f, b'~']), "%00%25%7F~"); // audit-allow: test
    }
}
