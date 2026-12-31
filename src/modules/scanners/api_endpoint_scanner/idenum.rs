//! ID/Payload enumeration (IDOR-style sweep) for the API scanner.
//!
//! Locates the last numeric segment of the URL and substitutes each payload
//! in turn. Non-404 responses are logged with timestamp + URL; 2xx bodies
//! are written to `bodies/<payload>.txt` under the endpoint dir for offline
//! inspection.

use std::path::Path;

use reqwest::{Client, Method};
use tokio::io::AsyncWriteExt;

use crate::module::{Finding, FindingKind};
use crate::utils::load_lines;
use crate::utils::sanitize::scrub_stored_text;

use super::config::ScanConfig;
use super::scan::FindingSink;

pub(super) async fn perform_id_enumeration(
    client: &Client,
    url: &str,
    method: Method,
    dir: &Path,
    config: &ScanConfig,
    findings: &FindingSink,
) {
    if config.cancel.is_cancelled() {
        return;
    }

    let enum_dir = dir.join("enumeration");
    if let Err(e) = tokio::fs::create_dir_all(&enum_dir).await {
        crate::meprintln!("[!] Failed to create enumeration directory: {}", e);
        return;
    }

    let bodies_dir = enum_dir.join("bodies");
    if let Err(e) = tokio::fs::create_dir_all(&bodies_dir).await {
        crate::meprintln!("[!] Failed to create bodies directory: {}", e);
        return;
    }

    let results_file = enum_dir.join("results.txt");
    let mut results_file_handle = match tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&results_file)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            crate::meprintln!("[!] Failed to open results file: {}", e);
            return;
        }
    };
    if let Err(e) = crate::utils::set_secure_permissions_async(&results_file, 0o600).await {
        crate::meprintln!(
            "[!] Failed to chmod 0o600 on {}: {} — file may be world-readable",
            results_file.display(),
            e
        );
    }

    // Strategy: replace the last numeric path segment (excluding scheme/authority);
    // if none exists, append. Preserve any existing query string.
    let (base_url_part, query_part) = match url.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (url, None),
    };
    let parts: Vec<&str> = base_url_part.split('/').collect();
    let min_idx = if base_url_part.contains("://") { 3 } else { 0 };
    let mut numeric_index = None;

    for (i, part) in parts.iter().enumerate().rev() {
        if i < min_idx {
            break;
        }
        if !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()) {
            numeric_index = Some(i);
            break;
        }
    }

    let payloads: Vec<String> = if let Some(path) = &config.id_file_path {
        let path_owned = path.clone();
        match tokio::task::spawn_blocking(move || load_lines(&path_owned)).await {
            Ok(Ok(lines)) => lines,
            Ok(Err(e)) => {
                tracing::debug!("load lines failed: {e}");
                return;
            }
            Err(e) => {
                tracing::debug!("load lines task failed: {e}");
                return;
            }
        }
    } else if let (Some(start), Some(end)) = (config.id_start, config.id_end) {
        if start > end {
            return;
        }
        (start..=end).map(|i| i.to_string()).collect()
    } else {
        return;
    };

    for payload in payloads {
        if config.cancel.is_cancelled() {
            break;
        }
        config
            .limiter
            .acquire(&config.module_path, &config.target_host)
            .await;
        if config.cancel.is_cancelled() {
            break;
        }

        // ID payloads are path SEGMENTS: encode so `../`, `/` or `?` in a
        // fuzz payload cannot escape the substituted segment.
        let encoded_payload = crate::utils::url_encode(&payload);
        let path_url = if let Some(idx) = numeric_index {
            let mut new_parts = parts.clone();
            if let Some(slot) = new_parts.get_mut(idx) {
                *slot = &encoded_payload;
            }
            new_parts.join("/")
        } else {
            let base = if base_url_part.ends_with('/') {
                base_url_part.to_string()
            } else {
                format!("{}/", base_url_part)
            };
            format!("{}{}", base, encoded_payload)
        };
        let target_url = match query_part {
            Some(q) => format!("{}?{}", path_url, q),
            None => path_url,
        };

        let clean_payload = scrub_stored_text(&payload);
        let label = format!("ID-Enum-{}", clean_payload);

        let req_builder = client
            .request(method.clone(), &target_url)
            .header("User-Agent", "Mozilla/5.0 (IDEnum)");

        match req_builder.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status != reqwest::StatusCode::NOT_FOUND {
                    if let Err(e) = run_enum_logging_handle(
                        &mut results_file_handle,
                        &clean_payload,
                        &label,
                        status,
                        &target_url,
                    )
                    .await
                    {
                        crate::meprintln!("[!] Logging failed: {}", e);
                    }
                    let port = match reqwest::Url::parse(&target_url) {
                        Ok(u) => match u.port_or_known_default() {
                            Some(p) => p,
                            None => 0,
                        },
                        Err(e) => {
                            tracing::debug!("failed to parse URL {target_url}: {e}");
                            0
                        }
                    };
                    crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                        host: target_url.clone(),
                        port,
                        service: format!("api-endpoint:{}", label),
                        version: Some(format!("status={}", status.as_u16())),
                    });

                    // An enumeration hit (non-404) is an interesting endpoint; record
                    // it so it reaches the outcome/export, not just the disk log.
                    findings.lock().await.push(Finding {
                        target: target_url.clone(),
                        kind: FindingKind::Note,
                        message: format!(
                            "ID enumeration hit ({}): {} returned status {}",
                            clean_payload, target_url, status
                        ),
                        data: Some(serde_json::json!({
                            "url": target_url.clone(),
                            "id": clean_payload.clone(),
                            "label": label.clone(),
                            "status": status.as_u16(),
                        })),
                    });

                    if status.is_success() {
                        let safe_stem: String = payload
                            .chars()
                            .map(|c| {
                                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                    c
                                } else {
                                    '_'
                                }
                            })
                            .collect();
                        let file_stem = if safe_stem.is_empty() {
                            "empty".to_string()
                        } else {
                            safe_stem
                        };
                        let body_file = bodies_dir.join(format!("{}.txt", file_stem));
                        let body = match crate::utils::safe_io::read_http_body_capped(
                            resp,
                            crate::utils::safe_io::DEFAULT_BODY_CAP,
                        )
                        .await
                        {
                            Ok(b) => b,
                            Err(e) => {
                                tracing::debug!("read body failed: {e}");
                                Vec::new()
                            }
                        };
                        match tokio::fs::File::create(&body_file).await {
                            Ok(mut f) => {
                                if let Err(e) =
                                    crate::utils::set_secure_permissions_async(&body_file, 0o600)
                                        .await
                                {
                                    crate::meprintln!(
                                        "[!] Failed to chmod 0o600 on {}: {} — file may be world-readable",
                                        body_file.display(),
                                        e
                                    );
                                }
                                if let Err(e) = f.write_all(&body).await {
                                    crate::meprintln!("[!] Failed to write body: {}", e);
                                }
                            }
                            Err(e) => {
                                crate::meprintln!(
                                    "[!] Failed to create body file {}: {}",
                                    body_file.display(),
                                    e
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                // Transport failure for this ID — log it to the results file and
                // the console instead of silently treating it as "no hit".
                crate::meprintln!("[!] Request failed for {}: {}", label, e);
                let err_line = format!(
                    "[{}] {} - Request failed: {}\n",
                    chrono::Local::now().format("%H:%M:%S"),
                    label,
                    e
                );
                if let Err(werr) = results_file_handle.write_all(err_line.as_bytes()).await {
                    crate::meprintln!("[!] Logging failed: {}", werr);
                }
            }
        }
    }
}

async fn run_enum_logging_handle(
    file: &mut tokio::fs::File,
    payload: &str,
    label: &str,
    status: reqwest::StatusCode,
    url: &str,
) -> std::io::Result<()> {
    let line = format!(
        "[{}] [{}] ID: {} - Status: {} - URL: {}\n",
        chrono::Local::now().format("%H:%M:%S"),
        label,
        payload,
        status,
        url
    );
    file.write_all(line.as_bytes()).await
}
