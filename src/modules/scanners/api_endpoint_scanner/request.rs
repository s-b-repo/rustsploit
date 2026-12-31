//! Per-request transport for the API scanner.
//!
//! `perform_request` is the single chokepoint that issues an HTTP request
//! with a random Chrome User-Agent, optional spoof header, and optional
//! generic JSON payload, then hands the response to `log_response` for
//! disk persistence (with body caps to keep memory bounded).

use std::fmt::Write as _;
use std::path::Path;

use anyhow::Result;
use colored::Colorize;
use futures::StreamExt;
use rand::seq::IndexedRandom;
use reqwest::{Client, Method, Response};
use tokio::io::AsyncWriteExt;

use crate::module::{Finding, FindingKind};

use super::config::{CHROME_USER_AGENTS, GenericPayload, ScanConfig};
use super::scan::FindingSink;

pub(super) struct RequestSpec<'a> {
    pub client: &'a Client,
    pub url: &'a str,
    pub method: Method,
    pub result_file: &'a Path,
    pub method_name: &'a str,
    pub valid_label: &'a str,
    pub header: Option<(&'a str, &'a str)>,
    pub custom_json: Option<serde_json::Value>,
    pub config: &'a ScanConfig,
    /// Injection category ("SQLi"/"NoSQLi"/"CMDi"/"Traversal") when this is an
    /// injection probe; `None` for baseline/spoofing requests.
    pub injection_type: Option<&'a str>,
    pub findings: &'a FindingSink,
}

/// Inspect a captured response body for a confirmed injection signature given
/// the injection category. Reuses standard, well-known indicators only — no new
/// heuristics beyond confirming the payload the scanner already sent.
fn detect_injection_signature(injection_type: &str, body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    match injection_type {
        "SQLi" => {
            const SQL_ERRORS: &[&str] = &[
                "sql syntax",
                "mysql_fetch",
                "you have an error in your sql syntax",
                "unclosed quotation mark",
                "ora-01756",
                "ora-00933",
                "sqlite3::",
                "sqlstate",
                "psql: error",
                "pg_query",
                "syntax error at or near",
            ];
            SQL_ERRORS.iter().copied().find(|sig| lower.contains(*sig))
        }
        "NoSQLi" => {
            const NOSQL_ERRORS: &[&str] = &["mongoerror", "unexpected token", "$where", "bson"];
            NOSQL_ERRORS
                .iter()
                .copied()
                .find(|sig| lower.contains(*sig))
        }
        "CMDi" => {
            // `id` output or /etc/passwd contents leaking into the response.
            const CMD_SIGNS: &[&str] = &["uid=", "gid=", "root:x:", "/bin/bash"];
            CMD_SIGNS.iter().copied().find(|sig| lower.contains(*sig))
        }
        "Traversal" => {
            // /etc/passwd or win.ini contents.
            const TRAVERSAL_SIGNS: &[&str] =
                &["root:x:0:0:", "daemon:x:", "[fonts]", "[extensions]"];
            TRAVERSAL_SIGNS
                .iter()
                .copied()
                .find(|sig| lower.contains(*sig))
        }
        _ => None,
    }
}

async fn append_log_bytes(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
    let mut file = opts.open(path).await?;
    file.write_all(data).await?;
    file.flush().await
}

pub(super) async fn perform_request(spec: &RequestSpec<'_>) {
    if crate::context::is_cancelled() {
        return;
    }

    let user_agent = match CHROME_USER_AGENTS.choose(&mut rand::rng()) {
        Some(ua) => *ua,
        None => "Mozilla/5.0",
    };

    let mut req_builder = spec
        .client
        .request(spec.method.clone(), spec.url)
        .header("User-Agent", user_agent);

    if let Some((k, v)) = spec.header {
        req_builder = req_builder.header(k, v);
    }

    if let Some(json) = &spec.custom_json {
        req_builder = req_builder.json(json);
    } else if spec.config.use_generic_payload
        && (spec.method == Method::POST || spec.method == Method::PUT)
    {
        req_builder = req_builder.json(&GenericPayload {
            name: "test_api_scanner".to_string(),
            description: "Automated scan".to_string(),
            test: true,
        });
    }

    let full_label = format!("{} [{}]", spec.method_name, spec.valid_label);

    match req_builder.send().await {
        Ok(resp) => {
            if let Err(e) = log_response(
                resp,
                spec.result_file,
                &full_label,
                spec.url,
                user_agent,
                spec.injection_type,
                spec.findings,
            )
            .await
            {
                crate::meprintln!(
                    "\n{}",
                    format!("[!] Failed to log response for {}: {}", full_label, e).red()
                );
            }
        }
        Err(e) => {
            let entry = format!("=== {} {} ===\nError: {}\n\n", full_label, spec.url, e);
            if let Err(write_err) = append_log_bytes(spec.result_file, entry.as_bytes()).await {
                tracing::debug!(
                    "could not append error log {}: {} (request error: {e})",
                    spec.result_file.display(),
                    write_err
                );
                crate::meprintln!(
                    "\n{}",
                    format!("[!] Request failed for {}: {}", full_label, e).red()
                );
            }
        }
    }
}

async fn log_response(
    resp: Response,
    path: &Path,
    method: &str,
    url: &str,
    user_agent: &str,
    injection_type: Option<&str>,
    findings: &FindingSink,
) -> Result<()> {
    if crate::context::is_cancelled() {
        return Ok(());
    }

    let status = resp.status();
    let headers = resp.headers().clone();
    let content_length = resp.content_length();

    let mut log_entry = String::new();

    // Early short-circuit: when the server advertises a body too large to
    // safely capture, don't even start the stream.
    if let Some(len) = content_length
        && len > 5_000_000
    {
        writeln!(log_entry, "Body skipped (Content-Length: {} > 5MB)", len)?;
        append_log_bytes(path, log_entry.as_bytes()).await?;
        return Ok(());
    }

    // Streaming body capture with a hard 5 MiB cap so a misbehaving server
    // can't OOM the scanner.
    let max_body = 5_000_000usize;
    let mut body_data = Vec::new();
    let mut stream_truncated = false;
    let mut stream = resp.bytes_stream();
    let cancel_token = crate::context::cancellation_token();
    loop {
        if crate::context::is_cancelled() {
            return Ok(());
        }
        let next_chunk = match &cancel_token {
            Some(tok) => {
                tokio::select! {
                    c = stream.next() => c,
                    () = tok.cancelled() => return Ok(()),
                }
            }
            None => stream.next().await,
        };
        let Some(chunk) = next_chunk else {
            break;
        };
        match chunk {
            Ok(chunk_bytes) => {
                if body_data.len().saturating_add(chunk_bytes.len()) > max_body {
                    let remaining = max_body.saturating_sub(body_data.len());
                    if let Some(prefix) = chunk_bytes.get(..remaining) {
                        body_data.extend_from_slice(prefix);
                    }
                    stream_truncated = true;
                    break;
                }
                body_data.extend_from_slice(&chunk_bytes);
            }
            Err(e) => {
                tracing::debug!("stream read error: {e}");
                break;
            }
        }
    }

    if stream_truncated {
        writeln!(log_entry, "  Body truncated (exceeded {}B limit)", max_body)?;
    }

    let max_len = 1_000_000usize;
    let truncated = body_data.len() > max_len;
    if truncated {
        body_data.truncate(max_len);
    }
    let body_len = body_data.len();

    writeln!(
        log_entry,
        "======================================================="
    )?;
    writeln!(
        log_entry,
        "Timestamp: {}",
        chrono::Local::now().to_rfc3339()
    )?;
    writeln!(log_entry, "Request: {} {}", method, url)?;
    writeln!(log_entry, "User-Agent: {}", user_agent)?;
    writeln!(
        log_entry,
        "-------------------------------------------------------"
    )?;
    writeln!(log_entry, "Status: {}", status)?;
    writeln!(log_entry, "Headers:")?;

    for (k, v) in headers.iter() {
        writeln!(log_entry, "  {}: {:?}", k, v)?;
    }
    writeln!(log_entry, "Body Length: {} bytes", body_len)?;
    writeln!(
        log_entry,
        "-------------------------------------------------------"
    )?;

    let utf8_body = match String::from_utf8(body_data) {
        Ok(s) => Ok(s),
        Err(err) if truncated && err.utf8_error().error_len().is_none() => {
            let valid_up_to = err.utf8_error().valid_up_to();
            let mut bytes = err.into_bytes();
            bytes.truncate(valid_up_to);
            String::from_utf8(bytes)
        }
        Err(err) => Err(err),
    };

    match utf8_body {
        Ok(body_str) => {
            writeln!(
                log_entry,
                "Body Preview{}:\n{}",
                if truncated { " (TRUNCATED)" } else { "" },
                body_str
            )?;

            // Confirmed-injection detection: only for injection probes, and only
            // when a standard signature for that category is present in the body.
            if let Some(itype) = injection_type
                && let Some(signature) = detect_injection_signature(itype, &body_str)
            {
                let clean_url = crate::utils::sanitize::scrub_stored_text(url);
                let clean_label = crate::utils::sanitize::scrub_stored_text(method);
                let message = format!(
                    "{} injection signature detected ({}) at {}",
                    itype, signature, clean_url
                );
                crate::events::emit(crate::events::ModuleEvent::Finding {
                    module: "api_endpoint_scanner".to_string(),
                    target: clean_url.clone(),
                    kind: "Vulnerable".to_string(),
                    message: message.clone(),
                });
                findings.lock().await.push(Finding {
                    target: clean_url.clone(),
                    kind: FindingKind::Vulnerable,
                    message,
                    data: Some(serde_json::json!({
                        "url": clean_url,
                        "injection_type": itype,
                        "signature": signature,
                        "status": status.as_u16(),
                        "label": clean_label,
                    })),
                });
            }
        }
        Err(e) => {
            writeln!(log_entry, "Body is binary or non-UTF8")?;
            tracing::debug!("response body from {url} is not UTF-8: {e}");
        }
    }
    writeln!(
        log_entry,
        "=======================================================\n"
    )?;

    append_log_bytes(path, log_entry.as_bytes()).await?;

    Ok(())
}
