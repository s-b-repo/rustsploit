// Native async TLS utilities. Consolidates certificate-ignoring TLS for pentesting.
//
// Provides a single `make_dangerous_tls_connector()` that accepts *any*
// server certificate.  This replaces the identical `NoVerify` structs that
// were copy-pasted across mqtt_bruteforce, tapo_c200_vulns, fortisiem, etc.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

/// Default upper bound on TLS handshake duration. Prevents a slow/malicious
/// peer from hanging a worker indefinitely.
pub(crate) const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// A `ServerCertVerifier` that accepts every certificate without validation.
///
/// **This is intentionally insecure** — it exists because penetration-testing
/// tools routinely connect to targets with self-signed, expired, or otherwise
/// invalid certificates.
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, tokio_rustls::rustls::Error> {
        // Deliberately unverified (pentest tool): trace-level record of what
        // was accepted so a debug run shows which peer certs were waved through.
        tracing::trace!(
            "async_tls NoVerify accepting cert for {} ({} bytes, {} intermediates, ocsp {} bytes, now {})",
            server_name.to_str(),
            end_entity.len(),
            intermediates.len(),
            ocsp_response.len(),
            now.as_secs()
        );
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        tracing::trace!(
            "async_tls NoVerify accepting TLS1.2 signature (msg {} bytes, cert {} bytes, scheme {:?})",
            message.len(),
            cert.len(),
            dss.scheme
        );
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        tracing::trace!(
            "async_tls NoVerify accepting TLS1.3 signature (msg {} bytes, cert {} bytes, scheme {:?})",
            message.len(),
            cert.len(),
            dss.scheme
        );
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

/// Create a `TlsConnector` that accepts **any** server certificate.
///
/// Use this wherever you previously copy-pasted the `NoVerify` pattern.
///
/// ```ignore
/// let connector = crate::native::async_tls::make_dangerous_tls_connector();
/// let tls_stream = connector.connect(server_name, tcp_stream).await?;
/// ```
pub(crate) fn make_dangerous_tls_connector() -> TlsConnector {
    TlsConnector::from(shared_dangerous_config())
}

/// Shared process-wide dangerous-verify config. Building a `ClientConfig`
/// (crypto provider setup, verifier Arc) per connection was pure overhead
/// for modules that dial in loops; the config is immutable after build, so
/// one instance serves every connector.
fn shared_dangerous_config() -> Arc<ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            Arc::new(
                ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(NoVerify))
                    .with_no_client_auth(),
            )
        })
        .clone()
}

/// Perform a TLS handshake with the dangerous (no-verify) connector while
/// enforcing a timeout. Use this whenever the peer is attacker-controlled
/// (cameras, routers, BMCs, honeypots) so a stalled handshake can't pin a
/// worker forever.
pub(crate) async fn dangerous_tls_handshake<S>(
    server_name: ServerName<'static>,
    stream: S,
    timeout: Duration,
) -> anyhow::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let peer = server_name.to_str().into_owned();
    let connector = make_dangerous_tls_connector();
    let fut = connector.connect(server_name, stream);
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(anyhow::anyhow!("TLS handshake to {peer} failed: {e}")),
        Err(e) => Err(anyhow::anyhow!(
            "TLS handshake to {peer} timed out after {timeout:?}: {e}"
        )),
    }
}
