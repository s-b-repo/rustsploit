use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Context, Result};
use http::Method;

use super::config::WafBypassConfig;
use super::detection::{BypassVerdict, classify_response};
use super::techniques::{self, Technique};

pub(crate) struct BypassOutcome {
    pub response: reqwest::Response,
    pub technique_used: Option<Technique>,
    pub attempts: u32,
    pub waf_detected: Vec<String>,
}

pub(crate) async fn send_with_bypass(
    client: &reqwest::Client,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
    config: &WafBypassConfig,
) -> Result<BypassOutcome> {
    let mut waf_detected: Vec<String> = Vec::new();
    let orig_method = method.clone();
    let orig_body = body.clone();

    if !config.enabled || config.mode == super::config::BypassMode::Off {
        let response = tokio::time::timeout(
            config.timeout,
            send_raw(client, &orig_method, url, headers, orig_body.as_deref()),
        )
        .await
        .map_err(|e| anyhow::anyhow!("original request timed out (bypass disabled): {}", e))?
        .context("send original request (bypass disabled)")?;
        return Ok(BypassOutcome {
            response,
            technique_used: None,
            attempts: 1,
            waf_detected,
        });
    }

    // Attempt 0: send the original request once, inspect status/headers/body
    // (capped against OOM), and reconstruct a `reqwest::Response` from the
    // buffered bytes so we never double-send non-idempotent requests.
    let orig_cap = send_and_buffer(
        client,
        &orig_method,
        url,
        headers,
        orig_body.as_deref(),
        config.timeout,
    )
    .await?;

    let verdict = classify_response(orig_cap.status, &orig_cap.body_text, &orig_cap.headers_map);
    match verdict {
        BypassVerdict::Success | BypassVerdict::Unknown { .. } => {
            return Ok(BypassOutcome {
                response: orig_cap.into_response()?,
                technique_used: None,
                attempts: 1,
                waf_detected,
            });
        }
        BypassVerdict::Blocked { ref reason, .. } => {
            waf_detected = super::detection::detect_waf(&orig_cap.headers_map, &orig_cap.body_text);
            tracing::debug!(
                "WAF bypass: original request blocked ({}), detected: {:?}",
                reason,
                waf_detected
            );
        }
        BypassVerdict::Challenged { ref reason } => {
            waf_detected = super::detection::detect_waf(&orig_cap.headers_map, &orig_cap.body_text);
            tracing::debug!(
                "WAF bypass: original request challenged ({}), detected: {:?}",
                reason,
                waf_detected
            );
        }
        BypassVerdict::Error { ref message } => {
            tracing::debug!("WAF bypass: original request failed ({})", message);
        }
    }

    let limit = match config.mode {
        super::config::BypassMode::Exhaustive => config.techniques.len(),
        _ => usize::try_from(config.max_retries)
            .unwrap_or(usize::MAX)
            .min(config.techniques.len()),
    };

    let mut tried: u32 = 0;
    let mut best_success: Option<(BufferedResponse, Technique)> = None;
    for &tech in config.techniques.iter().take(limit) {
        if crate::context::is_cancelled() {
            tracing::debug!("WAF bypass cancelled after {} attempt(s)", tried + 1);
            break;
        }
        tried = tried.saturating_add(1);

        let (tech_method, tech_body, extra_headers, modified_url) =
            apply_technique(&orig_method, orig_body.as_deref(), url, tech);

        let effective_url = modified_url.as_deref().unwrap_or(url);
        let merged_headers = merge_headers(headers, &extra_headers);

        let cap = match send_and_buffer(
            client,
            &tech_method,
            effective_url,
            &merged_headers,
            tech_body.as_deref(),
            config.timeout,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!(
                    "WAF bypass: technique '{}' transport failed ({e:#}); continuing",
                    tech.name()
                );
                continue;
            }
        };

        let verdict = classify_response(cap.status, &cap.body_text, &cap.headers_map);
        match verdict {
            BypassVerdict::Success => {
                if config.stop_on_success {
                    return Ok(BypassOutcome {
                        response: cap.into_response()?,
                        technique_used: Some(tech),
                        attempts: tried.saturating_add(1),
                        waf_detected,
                    });
                }
                if best_success.is_none() {
                    best_success = Some((cap, tech));
                }
            }
            _ => {
                tracing::debug!(
                    "WAF bypass: technique '{}' resulted in {:?} (status {})",
                    tech.name(),
                    verdict,
                    cap.status
                );
            }
        }
    }

    if let Some((cap, tech)) = best_success {
        return Ok(BypassOutcome {
            response: cap.into_response()?,
            technique_used: Some(tech),
            attempts: tried.saturating_add(1),
            waf_detected,
        });
    }

    // All techniques exhausted — return the buffered original response without
    // re-issuing the request.
    Ok(BypassOutcome {
        response: orig_cap.into_response()?,
        technique_used: None,
        attempts: tried.saturating_add(1),
        waf_detected,
    })
}

type AppliedTechnique = (
    Method,
    Option<Vec<u8>>,
    Vec<(&'static str, &'static str)>,
    Option<String>,
);

fn apply_technique(
    method: &Method,
    body: Option<&[u8]>,
    url: &str,
    tech: Technique,
) -> AppliedTechnique {
    let mut m = method.clone();
    let mut b = body.map(|b| b.to_vec());
    let mut extra_headers: Vec<(&'static str, &'static str)> = Vec::new();
    let mut modified_url: Option<String> = None;

    match tech {
        Technique::GetBodySmuggle => {
            techniques::get_body::apply(&mut m, &mut b, url);
            if let Some(ref mut body_vec) = b {
                techniques::get_body::add_random_padding(body_vec);
            }
        }
        Technique::UrlEncodeSpecials | Technique::DoubleUrlEncode | Technique::UnicodeNormalize => {
            if let Some(ref payload) = b {
                match techniques::encoding::encode_payload(payload, tech) {
                    Ok(encoded) => b = Some(encoded),
                    Err(e) => {
                        tracing::debug!("WAF bypass encoding failed: {}", e);
                    }
                }
            }
        }
        Technique::MethodOverride => {
            techniques::method_override::apply(&mut m);
            extra_headers.extend_from_slice(techniques::method_override::OVERRIDE_HEADERS);
            for _qp in techniques::method_override::OVERRIDE_QUERY_PARAMS {
                tracing::trace!("WAF bypass: method override query param available: {}", _qp);
            }
        }
        Technique::ContentTypeSpoof => {
            if let Some(ref payload) = b {
                b = Some(techniques::content_type::wrap_body_as_multipart(
                    payload,
                    "----wafbypass",
                ));
            }
            extra_headers.push((
                "Content-Type",
                "multipart/form-data; boundary=----wafbypass",
            ));
        }
        Technique::HeaderSmuggle => {
            extra_headers.extend_from_slice(techniques::header_smuggle::SMUGGLE_HEADERS);
        }
        Technique::ChunkedTe => {
            if let Some(ref payload) = b {
                let sizes = techniques::chunked::chunk_sizes();
                let chunk_sz = sizes.first().copied().unwrap_or(8);
                let exts = techniques::chunked::chunk_extensions();
                let ext = exts.first().copied().unwrap_or("comment=bypass");
                b = Some(techniques::chunked::chunk_body(
                    payload,
                    chunk_sz,
                    Some(ext),
                ));
            }
            extra_headers.push(("Transfer-Encoding", "chunked"));
        }
        Technique::Desync => {
            if let Some(ref payload) = b {
                b = Some(techniques::protocol::cl_te_body(payload));
            }
            extra_headers.push(("Transfer-Encoding", "chunked"));
            extra_headers.push(("Content-Length", "0"));
            for (te, _cl) in techniques::protocol::TE_CL_PAIRS {
                tracing::trace!("WAF bypass: desync pair te={}", te);
            }
        }
        Technique::Http10Downgrade => {
            let (_method, req_line) = techniques::protocol::http_10_request(url);
            tracing::trace!("WAF bypass: HTTP/1.0 downgrade: {}", req_line);
            extra_headers.push(("Connection", "close"));
        }
        Technique::WebSocketUpgrade => {
            extra_headers.extend_from_slice(techniques::websocket::WS_UPGRADE_HEADERS);
        }
        Technique::ParamPollution => {
            if let Some(dup) = techniques::param_pollution::HPP_DUPLICATE.first() {
                let (base, frag) = match url.split_once('#') {
                    Some((b, f)) => (b, Some(f)),
                    None => (url, None),
                };
                let sep = if base.contains('?') { "&" } else { "?" };
                modified_url = Some(match frag {
                    Some(f) => format!("{base}{sep}{dup}#{f}"),
                    None => format!("{base}{sep}{dup}"),
                });
            }
            for key in techniques::param_pollution::HPP_JSON_KEYS {
                tracing::trace!("WAF bypass: HPP JSON key: {}", key);
            }
        }
        Technique::CaseWhitespace => {
            if let Some(ref payload) = b {
                match std::str::from_utf8(payload) {
                    Ok(s) => {
                        let obf = techniques::case_whitespace::obfuscate_keyword(s);
                        let ws = techniques::case_whitespace::insert_whitespace(&obf);
                        b = Some(ws.into_bytes());
                    }
                    Err(e) => {
                        tracing::debug!("WAF bypass case/whitespace skipped non-UTF-8 body: {e}");
                    }
                }
            }
        }
    }

    (m, b, extra_headers, modified_url)
}

/// Captured HTTP response kept in memory (capped to `DEFAULT_BODY_CAP`) so the
/// engine can classify the response and hand back an unread `reqwest::Response`
/// without re-sending the request over the wire.
struct BufferedResponse {
    status: u16,
    http_status: http::StatusCode,
    version: http::Version,
    raw_headers: reqwest::header::HeaderMap,
    headers_map: HashMap<String, String>,
    body_bytes: Vec<u8>,
    body_text: String,
}

impl BufferedResponse {
    fn into_response(self) -> Result<reqwest::Response> {
        let mut builder = http::Response::builder()
            .status(self.http_status)
            .version(self.version);
        if let Some(headers) = builder.headers_mut() {
            *headers = self.raw_headers;
        }
        let http_resp = builder
            .body(self.body_bytes)
            .context("rebuilding buffered HTTP response")?;
        Ok(reqwest::Response::from(http_resp))
    }
}

async fn send_and_buffer(
    client: &reqwest::Client,
    method: &Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<BufferedResponse> {
    let resp = tokio::time::timeout(timeout, send_raw(client, method, url, headers, body))
        .await
        .map_err(|e| anyhow::anyhow!("WAF bypass request timed out: {}", e))??;

    let http_status = resp.status();
    let status = http_status.as_u16();
    let version = resp.version();
    let raw_headers = resp.headers().clone();

    // Preserve duplicate response headers (especially multiple Set-Cookie
    // headers) instead of overwriting earlier values in a HashMap.
    let mut headers_map: HashMap<String, String> = HashMap::new();
    for (k, v) in &raw_headers {
        let key = k.as_str().to_ascii_lowercase();
        let val = match v.to_str() {
            Ok(s) => s,
            Err(e) => {
                tracing::trace!("non-UTF-8 response header '{key}': {e}");
                "<non-utf8>"
            }
        };
        headers_map
            .entry(key.clone())
            .and_modify(|existing| {
                existing.push_str(if key == "set-cookie" { "; " } else { ", " });
                existing.push_str(val);
            })
            .or_insert_with(|| val.to_string());
    }

    let body_bytes =
        crate::utils::safe_io::read_http_body_capped(resp, crate::utils::network::DEFAULT_BODY_CAP)
            .await
            .context("WAF bypass buffered body read failed")?;
    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();

    Ok(BufferedResponse {
        status,
        http_status,
        version,
        raw_headers,
        headers_map,
        body_bytes,
        body_text,
    })
}

async fn send_raw(
    client: &reqwest::Client,
    method: &Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<reqwest::Response> {
    let mut req = client.request(method.clone(), url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(b) = body {
        req = req.body(b.to_vec());
    }
    req.send().await.map_err(anyhow::Error::from)
}

fn merge_headers<'a>(
    base: &'a [(&str, &str)],
    extra: &'a [(&'static str, &'static str)],
) -> Vec<(&'a str, &'a str)> {
    let mut merged: Vec<(&str, &str)> = Vec::with_capacity(base.len() + extra.len());
    for (k, v) in base {
        merged.push((*k, *v));
    }
    for (k, v) in extra {
        merged.push((*k, *v));
    }
    merged
}
