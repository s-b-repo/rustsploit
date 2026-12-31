//! Cobalt Strike — Team Server / Beacon Fingerprinting
//! ====================================================
//!
//! Cobalt Strike team servers and beacons expose a number of operational
//! tells over HTTP / TLS even when the operator deploys a Malleable C2
//! profile:
//!
//!   * The default self-signed CS certificate ships with SHA1
//!     `6ECE5ECE...` and CN/O fields that have appeared verbatim in
//!     CS distributions since 3.x.
//!   * The team server returns a 404 with a `Content-Length: 0` and an
//!     uppercase HTTP version banner for non-matching URIs.
//!   * Default unprofiled staging URIs (`/aaa9`, `/ab2h`, `/aab8` …) are
//!     the well-known "checksum8" routes that return the x86 / x64 stager.
//!   * 4-byte XOR keys at the start of a returned stager confirm a beacon
//!     payload.
//!
//! This scanner probes the target on the supplied port (default 443) and
//! reports any of the above markers. It is detection-only — no
//! key-material extraction or stager execution is attempted.

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_default, cfg_prompt_port, normalize_target};

const DEFAULT_PORT: u16 = 443;
const TIMEOUT_SECS: u64 = 10;

/// Well-known Cobalt Strike staging URIs (checksum8 endpoints).
const STAGING_URIS: &[&str] = &[
    "/aaa9", // x86 stager
    "/aab8", // alt x86
    "/ab2h", // x64 stager
    "/aaba", // alt x64
    "/ab9a", // alt
];

/// Hex SHA1 fingerprint of the long-shipped default Cobalt Strike cert.
const DEFAULT_CS_CERT_SHA1_PREFIX: &str = "6ece5ece";

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Cobalt Strike — Team Server / Beacon Fingerprint".to_string(),
        description: "Probes a target for Cobalt Strike team server / beacon\n\
                       indicators: default certificate SHA1 prefix (6ECE5ECE),\n\
                       NanoHTTPD 404 with Content-Length 0 quirk, well-known\n\
                       checksum8 staging URIs (aaa9/aab8/ab2h/...), 4-byte XOR\n\
                       key prologue on stager responses. Detection-only — does\n\
                       not extract beacon configurations or run stagers."
            .to_string(),
        authors: vec!["RustSploit Team".to_string()],
        references: vec![
            "https://www.cobaltstrike.com/".to_string(),
            "https://www.elastic.co/security-labs/disclosing-the-bloodhound-from-zero-to-hero"
                .to_string(),
            "https://attack.mitre.org/software/S0154/".to_string(),
        ],
        disclosure_date: Some("2026-06-12".to_string()),
        rank: ModuleRank::Great,
        default_port: Some(DEFAULT_PORT),
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("cobaltstrike_beacon_scanner requires a single-host target")?;
    let normalized = normalize_target(target)?;
    let port = cfg_prompt_port(
        "port",
        "Probe port (CS typically 443/80/8080)",
        DEFAULT_PORT,
    )
    .await?;
    let scheme = cfg_prompt_default("scheme", "Scheme (https/http)", "https").await?;
    let timeout_secs = ctx.options.get_or("timeout", TIMEOUT_SECS).clamp(1, 60);

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    let scheme = scheme.trim().to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        anyhow::bail!(
            "Unsupported scheme '{}' (expected 'http' or 'https')",
            scheme
        );
    }
    let base = crate::utils::sanitize::build_base_url(&scheme, &normalized, port);

    let client = crate::utils::build_http_client(Duration::from_secs(timeout_secs))
        .context("HTTP client")?;

    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║  Cobalt Strike — Team Server / Beacon Fingerprint                 ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!("{} {}", "[*] Target:".yellow(), base);

    let mut outcome = ModuleOutcome::ok();
    let mut indicators: Vec<&'static str> = Vec::new();
    let mut staging_hits: Vec<String> = Vec::new();
    let mut stager_xor_key: Option<String> = None;

    // 1. NanoHTTPD 404 quirk — non-existent path returns 404 with CL: 0
    ctx.rate_limit(&normalized).await;
    let probe_random = format!(
        "{}/{}",
        base,
        // 12-char alpha probe — collision odds with operator paths are negligible
        "rsprobe404chk"
    );
    crate::mprintln!("{} GET {}", "[*]".blue(), probe_random);
    let mut wildcard_200 = false;
    match client.get(&probe_random).send().await {
        Ok(r) => {
            let status = r.status().as_u16();
            let server = crate::utils::header_string(r.headers(), "server");
            let cl = crate::utils::header_string(r.headers(), "content-length");
            if status == 404
                && cl == "0"
                && (server.is_empty() || server.to_lowercase().contains("nano"))
            {
                crate::mprintln!(
                    "{} NanoHTTPD-style 404 with CL:0 (CS team server pattern)",
                    "[+]".green()
                );
                indicators.push("nanohttpd_404_cl0");
            } else if status == 200 {
                wildcard_200 = true;
            }
        }
        Err(e) => {
            tracing::debug!("Cobalt Strike 404 probe failed for {}: {e}", probe_random);
        }
    }

    // 2. Staging URI probes
    for uri in STAGING_URIS {
        if ctx.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&normalized).await;
        let url = format!("{}{}", base, uri);
        let r = match client.get(&url).send().await {
            Ok(resp) => resp,
            Err(e) => {
                tracing::debug!("Cobalt Strike staging probe {} failed: {e}", url);
                continue;
            }
        };
        let status = r.status().as_u16();
        if status != 200 {
            continue;
        }
        let ct = crate::utils::header_string(r.headers(), "content-type").to_ascii_lowercase();
        let bytes = match crate::utils::safe_io::read_http_body_capped(
            r,
            crate::utils::safe_io::DEFAULT_BODY_CAP,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                crate::mprintln!("{} stager {} body read failed: {}", "[-]".yellow(), uri, e);
                continue;
            }
        };
        if bytes.len() < 16 {
            continue;
        }

        // CS x86 stager begins with a small loader prologue; look for the
        // standard pattern `\xfc\xe8` (CLD; CALL) typical of shellcode.
        let has_prologue =
            bytes.starts_with(&[0xfc, 0xe8]) || bytes.starts_with(&[0xfc, 0x48, 0x83]);

        // Record the leading 4 bytes when an embedded MZ marker appears downstream.
        let has_mz_marker = if let Some(&[k0, k1, k2, k3]) = bytes.get(..4)
            && bytes
                .windows(2)
                .position(|w| w == b"MZ")
                .is_some_and(|i| i >= 8)
        {
            stager_xor_key = Some(format!("{:02x}{:02x}{:02x}{:02x}", k0, k1, k2, k3));
            true
        } else {
            false
        };

        // Avoid SPA/wildcard-200 or HTML/JSON error pages masquerading as stagers
        // unless binary stager markers matched.
        let trimmed_start = bytes.trim_ascii_start();
        let looks_html_or_json = ct.contains("text/html")
            || ct.contains("application/json")
            || trimmed_start.starts_with(b"<")
            || trimmed_start.starts_with(b"{");
        if (wildcard_200 || looks_html_or_json) && !has_prologue && !has_mz_marker {
            continue;
        }

        crate::mprintln!(
            "{} staging URI {} returned {} bytes",
            "[+]".green(),
            uri,
            bytes.len()
        );
        staging_hits.push((*uri).to_string());

        if has_prologue {
            crate::mprintln!(
                "{} stager prologue matches shellcode pattern",
                "[+]".green()
            );
            indicators.push("stager_shellcode_prologue");
        }
    }

    if !staging_hits.is_empty() {
        indicators.push("staging_uri_responsive");
    }

    // 3. TLS certificate SHA1 probe (HTTPS only)
    if scheme.eq_ignore_ascii_case("https")
        && !ctx.is_cancelled()
        && !crate::context::is_cancelled()
    {
        ctx.rate_limit(&normalized).await;
        match cert_sha1_for(&normalized, port, timeout_secs).await {
            Some(sha1_hex) => {
                let sha1_lc = sha1_hex.to_ascii_lowercase();
                crate::mprintln!("{} TLS cert SHA1: {}", "[*]".blue(), sha1_hex);
                if sha1_lc.starts_with(DEFAULT_CS_CERT_SHA1_PREFIX) {
                    crate::mprintln!(
                        "{} default Cobalt Strike self-signed cert detected (6ECE5ECE prefix)",
                        "[+]".green().bold()
                    );
                    indicators.push("default_cs_cert_sha1");
                }
            }
            None => {
                crate::mprintln!("{} could not retrieve TLS certificate", "[-]".yellow());
            }
        }
    }

    if indicators.is_empty() && staging_hits.is_empty() {
        crate::mprintln!("{} no Cobalt Strike indicators found", "[-]".yellow());
        return Ok(outcome);
    }

    crate::workspace::track_host(&normalized, None, Some("Cobalt Strike (suspected)")).await;
    outcome.findings.push(Finding {
        target: normalized.clone(),
        kind: FindingKind::Vulnerable,
        message: format!(
            "Cobalt Strike infrastructure indicators at {} ({} markers)",
            base,
            indicators.len() + staging_hits.len()
        ),
        data: Some(serde_json::json!({
            "host": normalized,
            "port": port,
            "indicators": indicators,
            "staging_hits": staging_hits,
            "stager_xor_key_hex": stager_xor_key,
        })),
    });
    Ok(outcome)
}

/// Retrieve the SHA1 hex string of the peer TLS leaf certificate. Accepts
/// any certificate (CS team servers are self-signed by design) using the
/// project's `dangerous` rustls verifier path — same shape used by
/// `scanners/ssl_scanner.rs`.
async fn cert_sha1_for(host: &str, port: u16, timeout_secs: u64) -> Option<String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
    use std::sync::Arc;
    use tokio_rustls::TlsConnector;

    #[derive(Debug)]
    struct CertCapture {
        leaf: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    }
    impl ServerCertVerifier for CertCapture {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            let mut g = self.leaf.lock().unwrap_or_else(|e| e.into_inner());
            *g = Some(end_entity.to_vec());
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let leaf: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::new(std::sync::Mutex::new(None));
    let verifier = CertCapture {
        leaf: Arc::clone(&leaf),
    };

    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let addr = crate::utils::network::format_host_port(host, port);
    let tcp = match crate::utils::network::tcp_connect_str(&addr, Duration::from_secs(timeout_secs))
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("Cobalt Strike TLS TCP connect failed for {}: {e}", addr);
            return None;
        }
    };
    // SNI must match the supplied host — substituting "localhost" would silently
    // hand the team server the wrong hostname and produce a misleading cert.
    let bare_host = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());
    let server_name = match ServerName::try_from(bare_host.to_string()) {
        Ok(n) => n,
        Err(e) => {
            tracing::debug!("Cobalt Strike TLS SNI parse failed for {}: {e}", bare_host);
            return None;
        }
    };
    let tls = match tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        connector.connect(server_name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::debug!("Cobalt Strike TLS handshake failed for {}: {e}", addr);
            return None;
        }
        Err(e) => {
            tracing::debug!("Cobalt Strike TLS handshake timed out for {}: {e}", addr);
            return None;
        }
    };
    drop(tls);

    let der = leaf.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    let mut hasher = sha1_state();
    sha1_update(&mut hasher, &der);
    let digest = sha1_finalize(hasher);
    Some(digest.iter().map(|b| format!("{:02x}", b)).collect())
}

// --- Minimal embedded SHA1 (no extra crate dependency) ---

#[derive(Clone)]
struct Sha1State {
    h: [u32; 5],
    buf: Vec<u8>,
    len: u64,
}

fn sha1_state() -> Sha1State {
    Sha1State {
        h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
        buf: Vec::with_capacity(64),
        len: 0,
    }
}

fn sha1_update(s: &mut Sha1State, data: &[u8]) {
    let added = u64::try_from(data.len()).unwrap_or(u64::MAX);
    s.len = s.len.wrapping_add(added);
    s.buf.extend_from_slice(data);
    while let Some(head) = s.buf.get(..64) {
        let mut block = [0u8; 64];
        block.copy_from_slice(head);
        sha1_compress(&mut s.h, &block);
        s.buf.drain(..64);
    }
}

fn sha1_finalize(mut s: Sha1State) -> [u8; 20] {
    let bit_len = s.len.wrapping_mul(8);
    s.buf.push(0x80);
    while s.buf.len() % 64 != 56 {
        s.buf.push(0);
    }
    s.buf.extend_from_slice(&bit_len.to_be_bytes());
    while let Some(head) = s.buf.get(..64) {
        let mut block = [0u8; 64];
        block.copy_from_slice(head);
        sha1_compress(&mut s.h, &block);
        s.buf.drain(..64);
    }
    let mut out = [0u8; 20];
    for (slot, word) in out.chunks_exact_mut(4).zip(s.h.iter()) {
        slot.copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha1_compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for (slot, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
        if let [b0, b1, b2, b3] = *chunk {
            *slot = u32::from_be_bytes([b0, b1, b2, b3]);
        }
    }
    for i in 16usize..80 {
        let a = w.get(i.saturating_sub(3)).copied().unwrap_or(0);
        let b = w.get(i.saturating_sub(8)).copied().unwrap_or(0);
        let c = w.get(i.saturating_sub(14)).copied().unwrap_or(0);
        let d = w.get(i.saturating_sub(16)).copied().unwrap_or(0);
        if let Some(slot) = w.get_mut(i) {
            *slot = (a ^ b ^ c ^ d).rotate_left(1);
        }
    }
    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, &word) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
            20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
            _ => (b ^ c ^ d, 0xCA62C1D6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    let [h0, h1, h2, h3, h4] = h;
    *h0 = h0.wrapping_add(a);
    *h1 = h1.wrapping_add(b);
    *h2 = h2.wrapping_add(c);
    *h3 = h3.wrapping_add(d);
    *h4 = h4.wrapping_add(e);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha1_hex(data: &[u8]) -> String {
        let mut s = sha1_state();
        sha1_update(&mut s, data);
        let d = sha1_finalize(s);
        d.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn sha1_known_vectors() {
        let empty = sha1_hex(b"");
        assert_eq!(empty, "da39a3ee5e6b4b0d3255bfef95601890afd80709"); // audit-allow: test
        let abc = sha1_hex(b"abc");
        assert_eq!(abc, "a9993e364706816aba3e25717850c26c9cd0d89d"); // audit-allow: test
        let fox = sha1_hex(b"The quick brown fox jumps over the lazy dog");
        assert_eq!(fox, "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12"); // audit-allow: test
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "cobaltstrike_beacon_scanner",
    native
);
