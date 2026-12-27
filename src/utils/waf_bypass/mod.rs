pub(crate) mod config;
pub(crate) mod detection;
pub(crate) mod engine;
pub(crate) mod signatures;
pub(crate) mod techniques;

pub(crate) use config::WafBypassConfig;
pub(crate) use engine::send_with_bypass;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults() {
        let cfg = WafBypassConfig::default();
        assert!(!cfg.enabled); // audit-allow: test
        assert_eq!(cfg.max_retries, 5); // audit-allow: test
        assert_eq!(cfg.techniques.len(), 13); // audit-allow: test
    }

    #[test]
    fn technique_names() {
        for t in techniques::Technique::all() {
            let name = t.name();
            assert!(!name.is_empty()); // audit-allow: test
        }
    }

    #[test]
    fn encoding_roundtrip_ascii_and_utf8() -> anyhow::Result<()> {
        let payload = b"hello world".to_vec();
        let encoded = techniques::encoding::encode_payload(
            &payload,
            techniques::Technique::UrlEncodeSpecials,
        )?;
        assert_eq!(std::str::from_utf8(&encoded)?, "hello%20world"); // audit-allow: test
        let dbl = techniques::encoding::encode_payload(
            "é".as_bytes(),
            techniques::Technique::DoubleUrlEncode,
        )?;
        assert_eq!(std::str::from_utf8(&dbl)?, "%25C3%25A9"); // audit-allow: test
        Ok(())
    }

    #[test]
    fn detection_blocked_403() -> anyhow::Result<()> {
        let mut headers = std::collections::HashMap::new();
        headers.insert("content-type".to_string(), "text/html".to_string());
        let result = detection::is_blocked(403, "", &headers);
        assert!(result.is_some()); // audit-allow: test
        match result {
            Some(detection::BypassVerdict::Blocked { status, .. }) => {
                assert_eq!(status, 403); // audit-allow: test
            }
            other => anyhow::bail!("expected Blocked, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn detection_cloudflare_body_and_normal_200() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("server".to_string(), "cloudflare".to_string());
        headers.insert("cf-ray".to_string(), "abc123".to_string());
        let blocked = detection::is_blocked(200, "cf-error-details here", &headers);
        assert!(blocked.is_some()); // audit-allow: test
        // Normal 200 OK with passive CDN headers or everyday words must not be
        // misclassified as blocked/challenged.
        let clean = detection::is_blocked(
            200,
            "<html>Welcome to waffle firewall docs</html>",
            &headers,
        );
        assert!(clean.is_none()); // audit-allow: test
    }

    #[test]
    fn detection_waf_cloudflare() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("cf-ray".to_string(), "abc123".to_string());
        let wafs = detection::detect_waf(&headers, "");
        assert!(!wafs.is_empty()); // audit-allow: test
        assert!(wafs.iter().any(|w| w.contains("Cloudflare"))); // audit-allow: test
        // Substring header names must not false-match exact WAF header signatures.
        let mut unrelated = std::collections::HashMap::new();
        unrelated.insert("x-custom-cf-ray-note".to_string(), "abc".to_string());
        let no_wafs = detection::detect_waf(&unrelated, "");
        assert!(no_wafs.is_empty()); // audit-allow: test
        // Prefix header signatures (`x-akamai-`) match prefixed names only at start.
        let mut akamai = std::collections::HashMap::new();
        akamai.insert("x-akamai-transformed".to_string(), "1".to_string());
        let aka = detection::detect_waf(&akamai, "");
        assert!(aka.iter().any(|w| w.contains("Akamai"))); // audit-allow: test
        let mut fake_aka = std::collections::HashMap::new();
        fake_aka.insert("foo-x-akamai-bar".to_string(), "1".to_string());
        assert!(detection::detect_waf(&fake_aka, "").is_empty()); // audit-allow: test
    }

    #[test]
    fn signatures_nonempty() {
        let sigs = signatures::known_signatures();
        assert!(!sigs.is_empty()); // audit-allow: test
        for sig in sigs {
            assert!(!sig.name.is_empty()); // audit-allow: test
        }
    }

    #[test]
    fn get_body_technique() {
        use http::Method;
        let mut method = Method::POST;
        let mut body: Option<Vec<u8>> = Some(b"test_payload".to_vec());
        techniques::get_body::apply(&mut method, &mut body, "https://example.com/");
        assert_eq!(method, Method::GET); // audit-allow: test
        assert_eq!(body.as_deref(), Some(b"test_payload" as &[u8])); // audit-allow: test
    }

    #[test]
    fn get_body_padding() {
        let mut body = b"payload".to_vec();
        let original_len = body.len();
        techniques::get_body::add_random_padding(&mut body);
        assert!(body.len() > original_len); // audit-allow: test
        assert!(body.ends_with(b"payload")); // audit-allow: test
    }
}
