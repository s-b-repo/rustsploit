//! Endpoint discovery for the API scanner.
//!
//! Two strategies live here:
//!   - `parse_endpoint_file` — operator-supplied list of `key path` lines.
//!   - `enumerate_endpoints` — wordlist-driven brute force against a base URL.
//!
//! `configure_injection_payloads` is the interactive helper that builds the
//! per-category payload set (defaults vs custom file) used by the injection
//! scan path.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Result, anyhow};
use colored::Colorize;
use futures::{StreamExt, stream};
use reqwest::Client;

use crate::module::ModuleCtx;
use crate::utils::{cfg_prompt_existing_file, cfg_prompt_yes_no, load_lines_cached};

use super::config::Endpoint;

pub(super) async fn configure_injection_payloads(
    ctx: &ModuleCtx,
    name: &str,
    default_payloads: &[&str],
) -> Result<Option<Vec<String>>> {
    crate::mprintln!(); // spacing
    if !cfg_prompt_yes_no(
        &format!("test_{}", name.to_lowercase()),
        &format!("Test for {} Injection?", name),
        false,
    )
    .await?
    {
        return Ok(None);
    }

    if cfg_prompt_yes_no(
        &format!("default_{}_payloads", name.to_lowercase()),
        &format!("Use default {} payloads?", name),
        true,
    )
    .await?
    {
        return Ok(Some(
            default_payloads.iter().map(|&s| s.to_string()).collect(),
        ));
    }

    let file_path = cfg_prompt_existing_file(
        &format!("{}_payload_file", name.to_lowercase()),
        &format!("Path to custom {} payload file", name),
    )
    .await?;
    if ctx.prompt_only {
        return Ok(None);
    }
    let content = crate::utils::safe_read_to_string_async(&file_path, None).await?;
    let payloads: Vec<String> = content
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();

    if payloads.is_empty() {
        return Err(anyhow!("Payload file is empty"));
    }

    Ok(Some(payloads))
}

pub(super) async fn parse_endpoint_file(path: &str) -> Result<Vec<Endpoint>> {
    let content = crate::utils::safe_read_to_string_async(path, None).await?;
    let mut endpoints = Vec::new();

    for line in content.lines() {
        let items: Vec<&str> = line.split_whitespace().collect();
        match items.as_slice() {
            [] => continue,
            [key, path_str, ..] => {
                endpoints.push(Endpoint {
                    key: (*key).to_string(),
                    path: (*path_str).to_string(),
                });
            }
            [path_str] => {
                // Single-column file: synthesise a key from the path.
                let key = path_str
                    .replace('/', "_")
                    .trim_start_matches('_')
                    .to_string();
                endpoints.push(Endpoint {
                    key: if key.is_empty() {
                        "root".to_string()
                    } else {
                        key
                    },
                    path: (*path_str).to_string(),
                });
            }
        }
    }
    Ok(endpoints)
}

pub(super) async fn enumerate_endpoints(
    ctx: &ModuleCtx,
    client: &Client,
    target_base: &str,
    target_host: &str,
    base_path: &str,
    wordlist_path: &str,
    concurrency: usize,
) -> Result<Vec<Endpoint>> {
    if ctx.is_cancelled() {
        return Ok(Vec::new());
    }
    crate::mprintln!("{}", "\n[*] Starting Endpoint Enumeration...".cyan());

    let wordlist_owned = wordlist_path.to_string();
    let lines = tokio::task::spawn_blocking(move || load_lines_cached(&wordlist_owned))
        .await
        .map_err(|e| anyhow!("Wordlist load task failed: {e}"))??;
    if lines.is_empty() {
        return Err(anyhow!("Wordlist is empty"));
    }
    let total = lines.len();
    crate::mprintln!(
        "[*] Enumerating {} potential endpoints with concurrency {}",
        total,
        concurrency
    );

    let clean_base_path = if base_path.starts_with('/') {
        base_path.trim_end_matches('/').to_string()
    } else {
        format!("/{}", base_path.trim_end_matches('/'))
    };
    let base_url = format!("{}{}/", target_base.trim_end_matches('/'), clean_base_path);

    let counter = Arc::new(AtomicUsize::new(0));

    let stream = stream::iter(lines.iter().cloned().collect::<Vec<_>>())
        .map(|word| {
            let client = client.clone();
            let counter = Arc::clone(&counter);
            let base_url = base_url.clone();
            let clean_base_path = clean_base_path.clone();
            async move {
                if ctx.is_cancelled() {
                    return None;
                }
                ctx.rate_limit(target_host).await;
                if ctx.is_cancelled() {
                    return None;
                }

                let current = counter.fetch_add(1, Ordering::SeqCst) + 1;
                if current % 50 == 0 || current == total {
                    crate::mprint!("\r[*] Brute-force Progress: {}/{}", current, total);
                    if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
                        tracing::trace!("stdout flush failed: {e}");
                    }
                }

                let trimmed_word = word.trim_start_matches('/');
                let encoded_word: String = trimmed_word
                    .split('/')
                    .map(crate::utils::url_encode)
                    .collect::<Vec<_>>()
                    .join("/");
                let url = format!("{}{}", base_url, encoded_word);
                match client.get(&url).send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        if status != reqwest::StatusCode::NOT_FOUND {
                            let clean_path = format!("{}/{}", clean_base_path, trimmed_word);

                            Some(Endpoint {
                                key: word,
                                path: clean_path,
                            })
                        } else {
                            None
                        }
                    }
                    Err(e) => {
                        tracing::debug!("request failed: {e}");
                        None
                    }
                }
            }
        })
        .buffer_unordered(concurrency);

    let results: Vec<Endpoint> = stream.filter_map(|x| async { x }).collect().await;

    crate::mprintln!(); // newline after progress

    if results.is_empty() {
        crate::mprintln!("{}", "[-] No endpoints occurred.".yellow());
    } else {
        crate::mprintln!(
            "{}",
            format!("[+] Discovered {} endpoints!", results.len())
                .green()
                .bold()
        );
        for ep in &results {
            crate::mprintln!("    - {}", ep.path);
        }
    }

    Ok(results)
}
