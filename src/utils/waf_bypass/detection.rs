use super::signatures::known_signatures;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BypassVerdict {
    Success,
    Blocked { status: u16, reason: String },
    Challenged { reason: String },
    Unknown { status: u16 },
    Error { message: String },
}

fn header_name_matches(actual: &str, expected: &str) -> bool {
    if expected.ends_with('-') {
        actual.starts_with(expected)
    } else {
        actual == expected
    }
}

fn header_matches_sig(lower_headers: &[(String, String)], header_sig: &str) -> bool {
    if let Some((key_part, val_part)) = header_sig.split_once(':') {
        let key_lower = key_part.trim().to_ascii_lowercase();
        let val_lower = val_part.trim().to_ascii_lowercase();
        lower_headers
            .iter()
            .any(|(k, v)| header_name_matches(k, &key_lower) && v.contains(&val_lower))
    } else {
        let key_lower = header_sig.trim().to_ascii_lowercase();
        lower_headers
            .iter()
            .any(|(k, _)| header_name_matches(k, &key_lower))
    }
}

pub(crate) fn is_blocked(
    status: u16,
    body: &str,
    headers: &std::collections::HashMap<String, String>,
) -> Option<BypassVerdict> {
    let sigs = known_signatures();
    // Check if status code matches any known WAF block code
    for sig in sigs.iter() {
        if sig.status_codes.contains(&status) {
            return Some(BypassVerdict::Blocked {
                status,
                reason: format!(
                    "status {} matches {} (vendor: {})",
                    status,
                    sig.name,
                    sig.vendor_name()
                ),
            });
        }
    }

    let body_lower = body.to_lowercase();
    for sig in sigs.iter() {
        for pattern in sig.body_patterns {
            if body_lower.contains(pattern) {
                return Some(BypassVerdict::Blocked {
                    status,
                    reason: format!("body matches '{}' ({})", pattern, sig.name),
                });
            }
        }
    }

    let lower_headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect();

    // Active mitigation headers signal a challenge even on 2xx/3xx responses,
    // whereas passive CDN presence headers (`cf-ray`, `server: cloudflare`,
    // `x-amz-cf-id`, `x-cdn`) appear on every normal 200 OK response and only
    // indicate a block/challenge when paired with an error status (>= 400).
    if lower_headers
        .iter()
        .any(|(k, v)| k == "cf-mitigated" && v.contains("challenge"))
    {
        return Some(BypassVerdict::Challenged {
            reason: "header 'cf-mitigated: challenge' matches (Cloudflare WAF)".to_string(),
        });
    }

    if status >= 400 {
        for sig in sigs.iter() {
            for header_sig in sig.headers {
                if header_matches_sig(&lower_headers, header_sig) {
                    return Some(BypassVerdict::Challenged {
                        reason: format!("header '{}' matches ({})", header_sig, sig.name),
                    });
                }
            }
        }
    }

    None
}

pub(crate) fn classify_response(
    status: u16,
    body: &str,
    headers: &std::collections::HashMap<String, String>,
) -> BypassVerdict {
    if status == 0 {
        return BypassVerdict::Error {
            message: "connection failed".into(),
        };
    }
    if let Some(verdict) = is_blocked(status, body, headers) {
        return verdict;
    }
    if (200..400).contains(&status) {
        return BypassVerdict::Success;
    }
    BypassVerdict::Unknown { status }
}

pub(crate) fn detect_waf(
    headers: &std::collections::HashMap<String, String>,
    body: &str,
) -> Vec<String> {
    let body_lower = body.to_lowercase();
    let lower_headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect();
    let mut detected: Vec<String> = Vec::new();
    for sig in known_signatures().iter() {
        let matched = sig.body_patterns.iter().any(|p| body_lower.contains(p))
            || sig.cookies.iter().any(|cookie| {
                lower_headers
                    .iter()
                    .any(|(k, v)| k == "set-cookie" && v.contains(cookie))
            })
            || sig
                .headers
                .iter()
                .any(|hdr| header_matches_sig(&lower_headers, hdr));
        if matched {
            detected.push(sig.name.to_string());
        }
    }
    detected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn status_zero_is_error() {
        let got = classify_response(0, "", &HashMap::new());
        let expected = BypassVerdict::Error {
            message: "connection failed".into(),
        };
        assert_eq!(got, expected); // audit-allow: test
    }

    #[test]
    fn clean_2xx_3xx_is_success() {
        let v200 = classify_response(200, "welcome", &HashMap::new());
        assert_eq!(v200, BypassVerdict::Success); // audit-allow: test
        let v301 = classify_response(301, "", &HashMap::new());
        assert_eq!(v301, BypassVerdict::Success); // audit-allow: test
    }

    #[test]
    fn blocking_status_is_blocked() {
        let v = classify_response(403, "", &HashMap::new());
        let is_403 = matches!(v, BypassVerdict::Blocked { status: 403, .. });
        assert!(is_403); // audit-allow: test
    }

    #[test]
    fn unhandled_4xx_without_signature_is_unknown() {
        // 404 is not a WAF block code and matches no body/header signature.
        let v = classify_response(404, "", &HashMap::new());
        let is_404 = matches!(v, BypassVerdict::Unknown { status: 404 });
        assert!(is_404); // audit-allow: test
    }

    #[test]
    fn detect_waf_clean_page_is_empty() {
        let d = detect_waf(&HashMap::new(), "totally normal homepage");
        assert!(d.is_empty()); // audit-allow: test
    }

    #[test]
    fn detect_waf_cloudflare_body_and_header() {
        let d = detect_waf(&HashMap::new(), "Attention Required! | Cloudflare");
        let has_cf = d.contains(&"Cloudflare WAF".to_string());
        assert!(has_cf, "body detect got {:?}", d); // audit-allow: test

        let mut hdrs = HashMap::new();
        hdrs.insert("CF-RAY".to_string(), "7dabc-LAX".to_string());
        let d2 = detect_waf(&hdrs, "");
        let has_cf2 = d2.contains(&"Cloudflare WAF".to_string());
        assert!(has_cf2, "header detect got {:?}", d2); // audit-allow: test
    }
}
