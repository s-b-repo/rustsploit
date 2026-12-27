pub(crate) fn chunk_body(body: &[u8], chunk_size: usize, extension: Option<&str>) -> Vec<u8> {
    let step = chunk_size.max(1);
    let ext = extension.unwrap_or("comment=bypass");
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let end = pos.saturating_add(step).min(body.len());
        let Some(chunk) = body.get(pos..end) else {
            break;
        };
        let size_hex = if ext.is_empty() {
            format!("{:X}\r\n", chunk.len())
        } else {
            format!("{:X};{}\r\n", chunk.len(), ext)
        };
        out.extend_from_slice(size_hex.as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
        pos = end;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

pub(crate) fn chunk_sizes() -> Vec<usize> {
    vec![4, 8, 16, 32, 64]
}

pub(crate) fn chunk_extensions() -> Vec<&'static str> {
    vec!["comment=bypass", "foo=bar", ""]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_body_works() {
        let body = b"HELLO WORLD";
        let chunked = chunk_body(body, 4, None);
        assert!(!chunked.is_empty()); // audit-allow: test
        assert!(chunked.ends_with(b"0\r\n\r\n")); // audit-allow: test
        // Zero chunk_size must not loop forever, and empty extension omits `;`.
        let zero_step = chunk_body(b"AB", 0, Some(""));
        assert_eq!(zero_step, b"1\r\nA\r\n1\r\nB\r\n0\r\n\r\n"); // audit-allow: test
    }

    #[test]
    fn chunk_sizes_nonempty() {
        assert!(!chunk_sizes().is_empty()); // audit-allow: test
    }

    #[test]
    fn chunk_extensions_nonempty() {
        assert!(!chunk_extensions().is_empty()); // audit-allow: test
    }
}
