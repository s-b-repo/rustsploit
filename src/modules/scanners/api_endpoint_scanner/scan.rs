//! Per-endpoint scan orchestration.
//!
//! `scan_endpoint` is the per-(host, method, module) entry point. It
//! creates a per-endpoint output dir and dispatches into:
//!   - `scan_method` for baseline standard requests
//!   - `scan_spoofing` for IP / origin spoof headers
//!   - `perform_injection` for SQLi/NoSQLi/CMDi/Traversal
//!   - `super::idenum::perform_id_enumeration` for IDOR-style id sweeps

use std::path::Path;
use std::sync::Arc;

use colored::Colorize;
use reqwest::{Client, Method};
use serde_json::json;

use crate::module::Finding;
use crate::native::payload_engine::{self as payload_mutator, PayloadCategory};

/// Shared collector threaded through the scan path so detections reach the
/// `ModuleOutcome` instead of only the on-disk result files.
pub(super) type FindingSink = Arc<tokio::sync::Mutex<Vec<Finding>>>;

use super::config::{Endpoint, SPOOF_HEADERS, ScanConfig, ScanModule};
use super::idenum::perform_id_enumeration;
use super::request::RequestSpec;
use super::request::perform_request;

/// Shared per-endpoint scan context passed across scan helpers.
struct EndpointTarget<'a> {
    client: &'a Client,
    url: &'a str,
    dir: &'a Path,
    config: &'a ScanConfig,
    findings: &'a FindingSink,
}

/// Expand seed payloads with dynamic mutations if enabled.
fn expand_with_mutations(
    seeds: &[String],
    category: PayloadCategory,
    config: &ScanConfig,
) -> Vec<String> {
    if !config.mutation_enabled {
        return seeds.to_vec();
    }
    let mutated = payload_mutator::mutate_payloads(seeds, category, &config.mutator_config);
    crate::mprintln!(
        "  [~] {} seeds → {} payloads ({:?}, depth={})",
        seeds.len(),
        mutated.len(),
        category,
        config.mutator_config.depth
    );
    mutated
}

pub(super) async fn scan_endpoint(
    client: &Client,
    config: &ScanConfig,
    endpoint: Endpoint,
    findings: &FindingSink,
) {
    if crate::context::is_cancelled() {
        return;
    }

    // Per-endpoint output dir keyed on `<sanitized_key>_<path_hash>` so two
    // endpoints that sanitize to the same name still get separate directories.
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    endpoint.path.hash(&mut hasher);
    let path_hash = hasher.finish();

    let sanitized_key = format!(
        "{}_{:x}",
        endpoint
            .key
            .replace(|c: char| !c.is_alphanumeric() && c != '_', "_"),
        path_hash
    );
    let endpoint_dir = Path::new(&config.output_dir).join(&sanitized_key);

    if let Err(e) = tokio::fs::create_dir_all(&endpoint_dir).await {
        crate::meprintln!(
            "\n{}",
            format!("[!] Failed to create dir for {}: {}", endpoint.key, e).red()
        );
        return;
    }

    let encoded_path = encode_path_segments(&endpoint.path);
    let url = if encoded_path.is_empty()
        || encoded_path.starts_with('/')
        || encoded_path.starts_with('?')
    {
        format!("{}{}", config.target_base, encoded_path)
    } else {
        format!("{}/{}", config.target_base, encoded_path)
    };

    let target = EndpointTarget {
        client,
        url: &url,
        dir: &endpoint_dir,
        config,
        findings,
    };

    for method in &config.methods {
        if crate::context::is_cancelled() {
            return;
        }
        let method_str = method.as_str().to_string();

        for module in &config.modules {
            if crate::context::is_cancelled() {
                return;
            }
            match module {
                ScanModule::Baseline => {
                    scan_method(&target, method.clone(), &method_str).await;
                }
                ScanModule::Spoofing => {
                    scan_spoofing(&target, method.clone(), &method_str).await;
                }
                ScanModule::SQLi => {
                    run_injection_module(
                        &target,
                        method.clone(),
                        config.sqli_payloads.as_deref(),
                        PayloadCategory::SQLi,
                        "SQLi",
                    )
                    .await;
                }
                ScanModule::NoSQLi => {
                    run_injection_module(
                        &target,
                        method.clone(),
                        config.nosqli_payloads.as_deref(),
                        PayloadCategory::NoSQLi,
                        "NoSQLi",
                    )
                    .await;
                }
                ScanModule::CMDi => {
                    run_injection_module(
                        &target,
                        method.clone(),
                        config.cmdi_payloads.as_deref(),
                        PayloadCategory::CMDi,
                        "CMDi",
                    )
                    .await;
                }
                ScanModule::PathTraversal => {
                    run_injection_module(
                        &target,
                        method.clone(),
                        config.traversal_payloads.as_deref(),
                        PayloadCategory::Traversal,
                        "Traversal",
                    )
                    .await;
                }
                ScanModule::IdEnumeration => {
                    perform_id_enumeration(
                        client,
                        &url,
                        method.clone(),
                        &endpoint_dir,
                        config,
                        findings,
                    )
                    .await;
                }
            }
        }
    }
}

async fn run_injection_module(
    target: &EndpointTarget<'_>,
    method: Method,
    seeds: Option<&[String]>,
    category: PayloadCategory,
    type_name: &str,
) {
    let Some(payloads) = seeds else {
        return;
    };
    let effective = expand_with_mutations(payloads, category, target.config);
    for payload in &effective {
        if crate::context::is_cancelled() {
            return;
        }
        perform_injection(target, method.clone(), type_name, payload).await;
    }
}

async fn scan_method(target: &EndpointTarget<'_>, method: Method, method_name: &str) {
    let result_file = target.dir.join("results.txt");
    perform_request(&RequestSpec {
        client: target.client,
        url: target.url,
        method,
        result_file: &result_file,
        method_name,
        valid_label: "Standard",
        header: None,
        custom_json: None,
        config: target.config,
        injection_type: None,
        findings: target.findings,
    })
    .await;
}

async fn scan_spoofing(target: &EndpointTarget<'_>, method: Method, method_name: &str) {
    let result_file = target.dir.join("results.txt");
    for &header in SPOOF_HEADERS {
        if crate::context::is_cancelled() {
            return;
        }
        let value = if header == "X-Forwarded-Host" {
            "localhost"
        } else {
            "127.0.0.1"
        };
        perform_request(&RequestSpec {
            client: target.client,
            url: target.url,
            method: method.clone(),
            result_file: &result_file,
            method_name,
            valid_label: &format!("Spoof-{}", header),
            header: Some((header, value)),
            custom_json: None,
            config: target.config,
            injection_type: None,
            findings: target.findings,
        })
        .await;
    }
}

/// URL-encode a path segment-by-segment (`/` separators and any existing
/// query string preserved).
fn encode_path_segments(path: &str) -> String {
    let (path_part, query_part) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let mut out: String = path_part
        .split('/')
        .map(crate::utils::url_encode)
        .collect::<Vec<_>>()
        .join("/");
    if let Some(q) = query_part {
        out.push('?');
        out.push_str(q);
    }
    out
}

async fn perform_injection(
    target: &EndpointTarget<'_>,
    method: Method,
    type_name: &str,
    payload: &str,
) {
    let result_file = target.dir.join("injection_results.txt");

    // 1. URL injection — applies to every method.
    // Payloads are attacker-controlled test strings: URL-encode them so a
    // payload containing `&`, `#`, spaces or `%` cannot break out of the
    // `test=` parameter (or the whole request line).
    let encoded_payload = crate::utils::url_encode(payload);
    let injected_url = if target.url.contains('?') {
        format!("{}&test={}", target.url, encoded_payload)
    } else {
        format!("{}?test={}", target.url, encoded_payload)
    };

    perform_request(&RequestSpec {
        client: target.client,
        url: &injected_url,
        method: method.clone(),
        result_file: &result_file,
        method_name: type_name,
        valid_label: &format!("{}-URL-{}", method.as_str(), payload),
        header: None,
        custom_json: None,
        config: target.config,
        injection_type: Some(type_name),
        findings: target.findings,
    })
    .await;

    // 2. Body injection — only methods that typically carry a body.
    match method {
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE => {
            let json_payload = json!({
                "name": payload,
                "description": payload,
                "test": true,
                "id": payload,
                "query": payload,
            });

            perform_request(&RequestSpec {
                client: target.client,
                url: target.url,
                method,
                result_file: &result_file,
                method_name: type_name,
                valid_label: &format!("Body-{}", payload),
                header: None,
                custom_json: Some(json_payload),
                config: target.config,
                injection_type: Some(type_name),
                findings: target.findings,
            })
            .await;
        }
        _ => {}
    }
}
