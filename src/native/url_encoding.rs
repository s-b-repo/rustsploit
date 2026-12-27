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
pub fn encode(data: &str) -> Cow<'_, str> {
    encode_binary(data.as_bytes())
}

/// Percent-encode arbitrary bytes.
#[inline]
pub fn encode_binary(data: &[u8]) -> Cow<'_, str> {
    // Fast path: an all-safe input borrows with NO allocation. (The
    // previous flow allocated the escaped String up front and threw it
    // away on the borrowed path — defeating the zero-copy contract on
    // the common case.)
    if data
        .iter()
        .all(|&c| matches!(c, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' | b'~'))
    {
        match std::str::from_utf8(data) {
            Ok(s) => return Cow::Borrowed(s),
            Err(e) => {
                // All-safe bytes are ASCII by construction, hence UTF-8;
                // unreachable, but fall through to the owned encoding
                // rather than panicking.
                tracing::debug!("url encode: all-safe bytes not UTF-8 ({e}); encoding owned");
            }
        }
    }
    let mut escaped = String::with_capacity(data.len() | 15);
    append_string(data, &mut escaped, true);
    Cow::Owned(escaped)
}

fn append_string(data: &[u8], escaped: &mut String, may_skip: bool) -> bool {
    // The closure returns `Result<_, Infallible>`, so the only Err arm is
    // uninhabited — the compiler verifies this match is exhaustive without
    // any panic path. Cleaner than `.expect()` and provably no-panic.
    match encode_into(data, may_skip, |s| {
        escaped.push_str(s);
        Ok::<_, std::convert::Infallible>(())
    }) {
        Ok(v) => v,
        Err(never) => match never {},
    }
}

fn encode_into<E>(
    mut data: &[u8],
    may_skip_write: bool,
    mut push_str: impl FnMut(&str) -> Result<(), E>,
) -> Result<bool, E> {
    let mut pushed = false;
    loop {
        let ascii_len = data
            .iter()
            .take_while(|&&c| {
                matches!(c, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'.' | b'_' | b'~')
            })
            .count();

        let (safe, rest) = if ascii_len >= data.len() {
            if !pushed && may_skip_write {
                return Ok(true);
            }
            (data, &[][..])
        } else {
            // `ascii_len` counts bytes of `data`, so both slices exist by
            // construction; the checked form keeps that panic-free.
            match (data.get(..ascii_len), data.get(ascii_len..)) {
                (Some(s), Some(r)) => (s, r),
                _ => return Ok(false),
            }
        };
        pushed = true;
        if !safe.is_empty() {
            // Safe bytes are guaranteed ASCII alphanumeric or `-._~` by the
            // scan above, hence valid UTF-8; the lossy arm is unreachable
            // and exists to avoid a panic path.
            match std::str::from_utf8(safe) {
                Ok(safe_str) => push_str(safe_str)?,
                Err(e) => {
                    tracing::debug!("url encode: safe run not UTF-8 ({e}); using lossy");
                    let lossy = String::from_utf8_lossy(safe);
                    push_str(&lossy)?;
                }
            }
        }
        if rest.is_empty() {
            break;
        }

        match rest.split_first() {
            Some((byte, rest)) => {
                let enc = [b'%', to_hex_digit(byte >> 4), to_hex_digit(byte & 15)];
                // Hex digits are always ASCII by construction.
                match std::str::from_utf8(&enc) {
                    Ok(hex_str) => push_str(hex_str)?,
                    Err(e) => {
                        tracing::debug!("url encode: escape triple not UTF-8 ({e}); using %3F");
                        push_str("%3F")?;
                    }
                }
                data = rest;
            }
            None => break,
        }
    }
    Ok(false)
}

#[inline]
fn to_hex_digit(digit: u8) -> u8 {
    match digit {
        0..=9 => b'0' + digit,
        10..=255 => b'A' - 10 + digit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_special() {
        let encoded = encode("hello world! foo@bar");
        assert_eq!(encoded, "hello%20world%21%20foo%40bar");
    }

    #[test]
    fn borrow_when_clean() {
        assert!(matches!(encode("pureascii"), Cow::Borrowed(_)));
    }

    #[test]
    fn emoji() {
        assert_eq!(encode("👾"), "%F0%9F%91%BE");
    }
    #[test]
    fn binary_non_utf8_and_mixed() {
        // audit-allow: test
        assert_eq!(encode_binary(&[0xff, b'a']), "%FFa"); // audit-allow: test
        assert_eq!(encode_binary(b"a b"), "a%20b"); // audit-allow: test
        assert_eq!(encode_binary(b""), ""); // audit-allow: test
    }
}
