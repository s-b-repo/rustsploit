//! Origin-server reachability probe for WAF/CDN bypass.
//!
//! [`probe_origin`] connects directly to a candidate origin IP with the real
//! `Host` header and returns the HTTP response, bounded by an explicit
//! timeout. It is the shared primitive behind origin-discovery modules such as
//! `exploits/webapps/cloudflare_origin_bypass`, which walk a list of candidate
//! IPs and check whether any serves the target's content directly — i.e.
//! outside the CDN/WAF, which defeats the protection entirely.
//!
//! For authorized penetration testing only.

use reqwest::Client;
use std::time::Duration;

/// Probe a candidate origin: `GET scheme://origin_ip:port/` carrying
/// `host_header` as the `Host` header, bounded by `timeout`.
///
/// Returns the response (body left unread for the caller to consume) on
/// success, or an error string on failure. A timeout is surfaced as a
/// `"timed out …"` message so callers can categorise it the same way they
/// categorise a transport error, without depending on the HTTP client having
/// its own deadline configured.
pub(crate) async fn probe_origin(
    client: &Client,
    scheme: &str,
    origin_ip: &str,
    port: u16,
    host_header: &str,
    timeout: Duration,
) -> anyhow::Result<reqwest::Response> {
    let host = crate::utils::target::bracket_ipv6_host(origin_ip);
    let url = format!("{}://{}:{}/", scheme.trim(), host, port);
    match tokio::time::timeout(timeout, client.get(&url).header("Host", host_header).send()).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(anyhow::Error::from(e).context("origin request failed")),
        Err(elapsed) => Err(anyhow::anyhow!("timed out after {timeout:?}: {elapsed}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // real loopback socket + reqwest; Miri has no host sockets
    async fn probe_origin_hits_real_listener() -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            match tokio::time::timeout(Duration::from_secs(5), listener.accept()).await {
                Ok(Ok((mut sock, _))) => {
                    sock.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap_or_else(|e| tracing::debug!("test server write failed: {e}"));
                    sock.flush()
                        .await
                        .unwrap_or_else(|e| tracing::debug!("test server flush failed: {e}"));
                }
                Ok(Err(e)) => tracing::debug!("test server accept failed: {e}"),
                Err(elapsed) => tracing::debug!("test server accept timed out: {elapsed}"),
            }
        });

        let client = crate::utils::build_http_client(Duration::from_secs(5))?;
        let result = probe_origin(
            &client,
            "http",
            &addr.ip().to_string(),
            addr.port(),
            "localhost",
            Duration::from_secs(5),
        )
        .await;

        match tokio::time::timeout(Duration::from_secs(5), server).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!("server task error: {e}"),
            Err(elapsed) => tracing::debug!("server task join timed out: {elapsed}"),
        }

        assert_eq!(result.ok().map(|r| r.status().as_u16()), Some(200)); // audit-allow: test
        Ok(())
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)] // real loopback socket + reqwest; Miri has no host sockets
    async fn probe_origin_closed_port_completes_within_timeout() -> anyhow::Result<()> {
        let client = crate::utils::build_http_client(Duration::from_secs(2))?;
        let started = std::time::Instant::now();
        let result = probe_origin(
            &client,
            "http",
            "127.0.0.1",
            9,
            "localhost",
            Duration::from_secs(2),
        )
        .await;
        let ok = started.elapsed() < Duration::from_secs(5);
        assert!(ok, "probe must not hang"); // audit-allow: test
        drop(result);
        Ok(())
    }
}
