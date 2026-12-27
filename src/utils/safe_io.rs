//! Bounded read helpers — never let an attacker-controlled stream OOM us.
//!
//! Use `read_async_capped` instead of `AsyncReadExt::read_to_end` whenever the
//! peer is untrusted (cameras, IPMI BMCs, honeypots, routers, anything we
//! probe). Use `read_http_body_capped` instead of `reqwest::Response::text()`
//! / `.bytes()` for the same reason.

use anyhow::{Context, Result, anyhow};
use std::io::Read;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Default upper bound for "I expect a small response" callers — 8 MiB.
///
/// Picked to be generous for banner / handshake / config-leak responses
/// without letting a malicious server force gigabyte allocations.
pub(crate) const DEFAULT_BODY_CAP: usize = 8 * 1024 * 1024;

/// Convert a `usize` byte cap into `u64`, saturating cleanly.
#[inline]
fn cap_as_u64(max: usize) -> u64 {
    u64::try_from(max).unwrap_or(u64::MAX)
}

/// Read up to `max` bytes from `reader` into a `Vec<u8>`. Returns `Err` if
/// the stream produces more than `max` (so the caller can decide whether to
/// treat truncation as a vulnerability indicator).
pub(crate) async fn read_async_capped<R>(reader: &mut R, max: usize) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut buf = Vec::new();
    let mut limited = AsyncReadExt::take(reader, cap_as_u64(max).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .await
        .context("read_async_capped: underlying read failed")?;
    if buf.len() > max {
        return Err(anyhow!(
            "response exceeded {} byte cap (peer sent at least {} bytes)",
            max,
            buf.len()
        ));
    }
    Ok(buf)
}

/// Synchronous twin of [`read_async_capped`] for blocking readers (e.g. ssh2
/// channels, raw `TcpStream`s used in spawn_blocking helpers). Caps reads at
/// `max` bytes and returns `Err` if the peer would have sent more.
pub(crate) fn read_sync_capped<R>(reader: &mut R, max: usize) -> Result<Vec<u8>>
where
    R: Read + ?Sized,
{
    let mut buf = Vec::new();
    let mut limited = Read::take(reader, cap_as_u64(max).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .context("read_sync_capped: underlying read failed")?;
    if buf.len() > max {
        return Err(anyhow!(
            "response exceeded {} byte cap (peer sent at least {} bytes)",
            max,
            buf.len()
        ));
    }
    Ok(buf)
}

/// Stream a reqwest response body into a `Vec<u8>`, refusing if it exceeds
/// `max`. Honours `Content-Length` early when present.
pub(crate) async fn read_http_body_capped(resp: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let max_u64 = cap_as_u64(max);
    let initial_cap = if let Some(len) = resp.content_length() {
        if len > max_u64 {
            return Err(anyhow!(
                "response Content-Length {} exceeds {} byte cap",
                len,
                max
            ));
        }
        // Cap pre-allocation so a spoofed header within `max` cannot reserve
        // megabytes up front before bytes arrive.
        usize::try_from(len).unwrap_or(0).min(64 * 1024)
    } else {
        0
    };
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = if initial_cap > 0 {
        Vec::with_capacity(initial_cap)
    } else {
        Vec::new()
    };
    use futures::StreamExt;
    let cancel_token = crate::context::cancellation_token();
    loop {
        if crate::context::is_cancelled() {
            return Err(anyhow!("read_http_body_capped: cancelled"));
        }
        let next_chunk = match &cancel_token {
            Some(tok) => {
                tokio::select! {
                    c = stream.next() => c,
                    () = tok.cancelled() => {
                        return Err(anyhow!("read_http_body_capped: cancelled"));
                    }
                }
            }
            None => stream.next().await,
        };
        let Some(chunk) = next_chunk else {
            break;
        };
        let chunk = chunk.context("read_http_body_capped: stream error")?;
        if buf.len().saturating_add(chunk.len()) > max {
            return Err(anyhow!(
                "response exceeded {} byte cap during streaming",
                max
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_sync_capped_enforces_exact_cap_and_handles_usize_max() -> Result<()> {
        let mut exact = std::io::Cursor::new(b"hello".as_slice());
        assert_eq!(read_sync_capped(&mut exact, 5)?, b"hello"); // audit-allow: test

        let mut over = std::io::Cursor::new(b"hello!".as_slice());
        assert!(read_sync_capped(&mut over, 5).is_err()); // audit-allow: test

        let mut huge_cap = std::io::Cursor::new(b"ok".as_slice());
        assert_eq!(read_sync_capped(&mut huge_cap, usize::MAX)?, b"ok"); // audit-allow: test
        Ok(())
    }

    #[tokio::test]
    async fn read_async_capped_enforces_exact_cap_and_handles_usize_max() -> Result<()> {
        let mut exact = std::io::Cursor::new(b"hello".as_slice());
        assert_eq!(read_async_capped(&mut exact, 5).await?, b"hello"); // audit-allow: test

        let mut over = std::io::Cursor::new(b"hello!".as_slice());
        assert!(read_async_capped(&mut over, 5).await.is_err()); // audit-allow: test

        let mut huge_cap = std::io::Cursor::new(b"ok".as_slice());
        assert_eq!(read_async_capped(&mut huge_cap, usize::MAX).await?, b"ok"); // audit-allow: test
        Ok(())
    }
}
