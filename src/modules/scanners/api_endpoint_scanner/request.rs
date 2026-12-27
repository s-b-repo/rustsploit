//! Per-request transport for the API scanner.
//!
//! `perform_request` is the single chokepoint that issues an HTTP request
//! with a random Chrome User-Agent, optional spoof header, and optional
//! generic JSON payload, then hands the response to `log_response` for
//! disk persistence (with body caps to keep memory bounded).

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use anyhow::Result;
use colored::Colorize;
use futures::StreamExt;
use rand::seq::IndexedRandom;
use reqwest::{Client, Method, Response};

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

pub(super) async fn perform_request(spec: &RequestSpec<'_>) {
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
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(spec.result_file)
            {
                Ok(mut file) => {
                    if let Err(write_err) =
                        writeln!(file, "=== {} {} ===\nError: {}\n", full_label, spec.url, e)
                    {
                        crate::meprintln!("[!] Failed to write error log: {}", write_err);
                    }
                }
                Err(open_err) => {
                    tracing::debug!(
                        "could not open error log {}: {} (request error: {e})",
                        spec.result_file.display(),
                        open_err
                    );
                    crate::meprintln!(
                        "\n{}",
                        format!("[!] Request failed for {}: {}", full_label, e).red()
                    );
                }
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
    let status = resp.status();
    let headers = resp.headers().clone();

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;

    // Early short-circuit: when the server advertises a body too large to
    // safely capture, don't even start the stream.
    if let Some(cl) = headers.get("content-length")
        && let Ok(s) = cl.to_str()
        && let Ok(len) = s.parse::<usize>()
        && len > 5_000_000
    {
        writeln!(file, "Body skipped (Content-Length: {} > 5MB)", len)?;
        return Ok(());
    }

    // Streaming body capture with a hard 5 MiB cap so a misbehaving server
    // can't OOM the scanner.
    let max_body = 5_000_000usize;
    let mut body_data = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(chunk_bytes) => {
                body_data.extend_from_slice(&chunk_bytes);
                if body_data.len() > max_body {
                    writeln!(file, "  Body truncated (exceeded {}B limit)", max_body)?;
                    break;
                }
            }
            Err(e) => {
                tracing::debug!("stream read error: {e}");
                break;
            }
        }
    }
    let body_bytes = bytes::Bytes::from(body_data);
    let body_len = body_bytes.len();
    let max_len = 1_000_000;
    let truncated = body_len > max_len;
    let body = if truncated {
        &body_bytes[..max_len]
    } else {
        &body_bytes[..]
    };

    writeln!(
        file,
        "======================================================="
    )?;
    writeln!(file, "Timestamp: {}", chrono::Local::now().to_rfc3339())?;
    writeln!(file, "Request: {} {}", method, url)?;
    writeln!(file, "User-Agent: {}", user_agent)?;
    writeln!(
        file,
        "-------------------------------------------------------"
    )?;
    writeln!(file, "Status: {}", status)?;
    writeln!(file, "Headers:")?;

    for (k, v) in headers.iter() {
        writeln!(file, "  {}: {:?}", k, v)?;
    }
    writeln!(file, "Body Length: {} bytes", body.len())?;
    writeln!(
        file,
        "-------------------------------------------------------"
    )?;

    match String::from_utf8(body.to_vec()) {
        Ok(body_str) => {
            writeln!(
                file,
                "Body Preview{}:\n{}",
                if truncated { " (TRUNCATED)" } else { "" },
                body_str
            )?;

            // Confirmed-injection detection: only for injection probes, and only
            // when a standard signature for that category is present in the body.
            if let Some(itype) = injection_type
                && let Some(signature) = detect_injection_signature(itype, &body_str)
            {
                let message = format!(
                    "{} injection signature detected ({}) at {}",
                    itype, signature, url
                );
                crate::events::emit(crate::events::ModuleEvent::Finding {
                    module: "api_endpoint_scanner".to_string(),
                    target: url.to_string(),
                    kind: "Vulnerable".to_string(),
                    message: message.clone(),
                });
                findings.lock().await.push(Finding {
                    target: url.to_string(),
                    kind: FindingKind::Vulnerable,
                    message,
                    data: Some(serde_json::json!({
                        "url": url,
                        "injection_type": itype,
                        "signature": signature,
                        "status": status.as_u16(),
                        "label": method,
                    })),
                });
            }
        }
        Err(e) => {
            writeln!(file, "Body is binary or non-UTF8")?;
            tracing::debug!("response body from {url} is not UTF-8: {e}");
        }
    }
    writeln!(
        file,
        "=======================================================\n"
    )?;

    Ok(())
}
