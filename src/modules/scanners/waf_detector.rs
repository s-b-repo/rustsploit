//! WAF/CDN Detection Scanner
//!
//! Sends HTTP requests and analyzes responses to identify Web Application
//! Firewalls and CDN providers. Also sends malicious payloads to trigger
//! WAF block pages for more accurate detection.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no};
use anyhow::{Context, Result};
use colored::Colorize;
use std::collections::HashMap;
use std::time::Duration;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "WAF/CDN Detector".into(),
        description: "Detects Web Application Firewalls and CDN providers by analyzing HTTP \
            response headers, cookies, and body content. Sends benign and malicious payloads \
            to trigger WAF signatures for higher-confidence detection. Identifies Cloudflare, \
            AWS WAF, Akamai, Imperva, F5 BIG-IP, ModSecurity, Sucuri, Barracuda, Fortinet, \
            and Citrix NetScaler."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://github.com/EnableSecurity/wafw00f".into(),
            "https://book.hacktricks.wiki/en/network-services-pentesting/pentesting-web/waf-bypass.html".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   WAF / CDN Detection Scanner                                ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Fingerprint web application firewalls and CDN providers    ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

#[derive(Debug, Clone)]
struct WafSignature {
    name: &'static str,
    header_checks: Vec<(&'static str, &'static str)>,
    cookie_checks: Vec<&'static str>,
    body_checks: Vec<&'static str>,
}

fn get_waf_signatures() -> Vec<WafSignature> {
    vec![
        WafSignature {
            name: "Cloudflare",
            header_checks: vec![
                ("cf-ray", ""),
                ("server", "cloudflare"),
                ("cf-cache-status", ""),
            ],
            cookie_checks: vec!["__cfduid", "__cf_bm"],
            body_checks: vec!["cloudflare", "cf-error-details"],
        },
        WafSignature {
            name: "AWS WAF / CloudFront",
            header_checks: vec![
                ("x-amz-cf-id", ""),
                ("x-amz-cf-pop", ""),
                ("server", "CloudFront"),
                ("x-amzn-requestid", ""),
            ],
            cookie_checks: vec!["awsalb", "awsalbcors", "AWSALB"],
            body_checks: vec!["aws", "cloudfront"],
        },
        WafSignature {
            name: "Akamai",
            header_checks: vec![
                ("x-akamai-transformed", ""),
                ("server", "AkamaiGHost"),
                ("x-akamai-session-info", ""),
            ],
            cookie_checks: vec!["akamai", "ak_bmsc"],
            body_checks: vec!["akamai", "akam"],
        },
        WafSignature {
            name: "Imperva / Incapsula",
            header_checks: vec![("x-iinfo", ""), ("x-cdn", "Incapsula")],
            cookie_checks: vec!["incap_ses_", "visid_incap_", "nlbi_"],
            body_checks: vec!["incapsula", "imperva"],
        },
        WafSignature {
            name: "F5 BIG-IP",
            header_checks: vec![
                ("x-cnection", ""),
                ("server", "BIG-IP"),
                ("server", "BigIP"),
            ],
            cookie_checks: vec!["BIGipServer", "TS0", "f5_cspm"],
            body_checks: vec!["BIG-IP", "F5 Networks"],
        },
        WafSignature {
            name: "ModSecurity",
            header_checks: vec![("server", "ModSecurity"), ("server", "mod_security")],
            cookie_checks: vec![],
            body_checks: vec!["mod_security", "ModSecurity", "NOYB"],
        },
        WafSignature {
            name: "Sucuri",
            header_checks: vec![
                ("x-sucuri-id", ""),
                ("server", "Sucuri"),
                ("x-sucuri-cache", ""),
            ],
            cookie_checks: vec!["sucuri_"],
            body_checks: vec!["sucuri", "cloudproxy"],
        },
        WafSignature {
            name: "Barracuda",
            header_checks: vec![("server", "Barracuda")],
            cookie_checks: vec!["barra_counter_session", "BNI__BARRACUDA"],
            body_checks: vec!["barracuda"],
        },
        WafSignature {
            name: "Fortinet / FortiWeb",
            header_checks: vec![("server", "FortiWeb")],
            cookie_checks: vec!["FORTIWAFSID", "cookiesession1"],
            body_checks: vec!["fortigate", "fortiweb", "fortinet"],
        },
        WafSignature {
            name: "Citrix NetScaler",
            header_checks: vec![
                ("Citrix-TransactionId", ""),
                ("server", "NetScaler"),
                ("cneonction", ""),
            ],
            cookie_checks: vec!["ns_af", "citrix_ns_id", "NSC_"],
            body_checks: vec!["netscaler", "citrix"],
        },
    ]
}

/// Malicious payloads to trigger WAF block responses
const TRIGGER_PAYLOADS: &[&str] = &[
    "/?id=1' OR '1'='1",
    "/?q=<script>alert(1)</script>",
    "/?file=../../etc/passwd",
    "/?cmd=;cat /etc/passwd",
    "/?search=UNION SELECT 1,2,3--",
];

#[derive(Debug, Clone)]
struct WafDetection {
    name: String,
    confidence: &'static str,
    methods: Vec<String>,
}

/// Check headers/cookies/body against WAF signatures
fn check_signatures(
    headers: &HashMap<String, String>,
    cookies: &str,
    body: &str,
    sig: &WafSignature,
) -> Option<(Vec<String>, u32)> {
    let mut methods = Vec::new();
    let mut score = 0u32;

    // Check headers
    for (header_name, header_value) in &sig.header_checks {
        let key = header_name.to_lowercase();
        if let Some(val) = headers.get(&key)
            && (header_value.is_empty()
                || val.to_lowercase().contains(&header_value.to_lowercase()))
        {
            methods.push(format!("header '{}' = '{}'", header_name, val));
            score += 3;
        }
    }

    // Check cookies
    let cookies_lower = cookies.to_lowercase();
    for cookie_pattern in &sig.cookie_checks {
        if cookies_lower.contains(&cookie_pattern.to_lowercase()) {
            methods.push(format!("cookie pattern '{}'", cookie_pattern));
            score += 2;
        }
    }

    // Check body
    let body_lower = body.to_lowercase();
    for body_pattern in &sig.body_checks {
        if body_lower.contains(&body_pattern.to_lowercase()) {
            methods.push(format!("body pattern '{}'", body_pattern));
            score += 1;
        }
    }

    if score > 0 {
        Some((methods, score))
    } else {
        None
    }
}

/// Pulled-out response parts for signature analysis.
struct ResponseParts {
    headers: HashMap<String, String>,
    cookies: String,
    body: String,
}

/// Analyze a response: pull (headers, cookies, body) for signature matching.
/// A body-read error is surfaced as `Err` instead of silently becoming an
/// empty body (which would read as "no WAF signatures" when a WAF actually
/// reset the connection mid-body).
async fn extract_response_parts(resp: reqwest::Response) -> Result<ResponseParts> {
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut cookies = String::new();
    for (key, val) in resp.headers() {
        let key_str = key.as_str().to_lowercase();
        let val_str = match val.to_str() {
            Ok(v) => v.to_string(),
            Err(e) => {
                tracing::trace!("non-utf8 header value for {key_str}: {e}");
                String::new()
            }
        };
        if key_str == "set-cookie" {
            cookies.push_str(&val_str);
            cookies.push(';');
        }
        headers.insert(key_str, val_str);
    }

    let body_bytes =
        crate::utils::safe_io::read_http_body_capped(resp, crate::utils::safe_io::DEFAULT_BODY_CAP)
            .await
            .context("read WAF probe response body")?;
    const BODY_SNIFF_LIMIT: usize = 128 * 1024;
    let body = match body_bytes.get(..BODY_SNIFF_LIMIT) {
        Some(slice) => String::from_utf8_lossy(slice).to_string(),
        None => String::from_utf8_lossy(&body_bytes).to_string(),
    };
    Ok(ResponseParts {
        headers,
        cookies,
        body,
    })
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;

    display_banner();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let timeout_secs =
        cfg_prompt_int_range("timeout", "HTTP timeout (seconds)", 10, 1, 60).await? as u64;
    let send_triggers = cfg_prompt_yes_no(
        "send_triggers",
        "Send malicious payloads to trigger WAF?",
        true,
    )
    .await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;

    let timeout_dur = Duration::from_secs(timeout_secs);

    let client =
        crate::utils::build_http_client(timeout_dur).context("Failed to build HTTP client")?;

    // Build base URL — try HTTPS first for modern targets, fall back to HTTP.
    // The scheme-selection response is REUSED as the Phase-1 analysis input
    // instead of being discarded and re-requested; on HTTPS failure we fall
    // back to HTTP with the transport error logged.
    let mut base_url = target.to_string();
    let mut prefetched: Option<reqwest::Response> = None;
    if !target.starts_with("http://") && !target.starts_with("https://") {
        // Scheme probe: HTTPS first, fall back to HTTP with the transport
        // error logged. The successful probe response is reused as the
        // Phase-1 analysis input instead of being discarded.
        let https_url = format!("https://{}", target);
        match client.get(&https_url).send().await {
            Ok(resp) => {
                base_url = https_url;
                prefetched = Some(resp);
            }
            Err(e) => {
                tracing::debug!(
                    "HTTPS scheme probe to {} failed ({e}); falling back to HTTP",
                    https_url
                );
                base_url = format!("http://{}", target);
            }
        }
    }
    crate::mprintln!("{}", format!("[*] Using URL: {}", base_url).dimmed());

    let signatures = get_waf_signatures();
    let mut detections: Vec<WafDetection> = Vec::new();

    // Phase 1: Normal request (reusing the scheme-probe response when we
    // already have one).
    crate::mprintln!();
    crate::mprintln!(
        "{}",
        "[*] Phase 1: Analyzing normal HTTP response...".bold()
    );

    let phase1_result = match prefetched {
        Some(resp) => Ok(resp),
        None => client.get(&base_url).send().await,
    };
    match phase1_result {
        Ok(resp) => {
            let status = resp.status();
            crate::mprintln!("{}", format!("[*] Status: {}", status).dimmed());

            match extract_response_parts(resp).await {
                Ok(parts) => {
                    let ResponseParts {
                        headers,
                        cookies,
                        body,
                    } = parts;
                    // Check all signatures
                    for sig in &signatures {
                        if let Some((methods, score)) =
                            check_signatures(&headers, &cookies, &body, sig)
                        {
                            let confidence = if score >= 5 {
                                "High"
                            } else if score >= 3 {
                                "Medium"
                            } else {
                                "Low"
                            };
                            detections.push(WafDetection {
                                name: sig.name.to_string(),
                                confidence,
                                methods,
                            });
                        }
                    }
                }
                Err(e) => {
                    crate::mprintln!(
                        "{}",
                        format!("[!] Normal-response processing failed: {}", e).yellow()
                    );
                }
            }
        }
        Err(e) => {
            crate::mprintln!("{}", format!("[!] Normal request failed: {}", e).yellow());
        }
    }

    // Phase 2: Malicious payloads to trigger WAF
    if send_triggers {
        crate::mprintln!();
        crate::mprintln!("{}", "[*] Phase 2: Sending trigger payloads...".bold());

        for payload in TRIGGER_PAYLOADS {
            let url = format!("{}{}", base_url, payload);
            crate::mprintln!("{}", format!("  [*] Testing: {}", payload).dimmed());

            // When WAF bypass is enabled, route through the bypass engine
            let bypass_enabled = crate::tenant::resolve()
                .global_options()
                .get("waf_bypass")
                .await
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);

            let resp = if bypass_enabled {
                crate::utils::network::http_request_with_bypass(
                    &client,
                    http::Method::GET,
                    &url,
                    &[],
                    None,
                )
                .await
            } else {
                client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| anyhow::anyhow!("{}", e))
            };

            match resp {
                Ok(resp) => {
                    let status = resp.status();
                    let blocked = status.as_u16() == 403
                        || status.as_u16() == 406
                        || status.as_u16() == 429
                        || status.as_u16() == 503;

                    if blocked {
                        crate::mprintln!(
                            "{}",
                            format!("  [+] Blocked! Status: {}", status).green()
                        );
                    }

                    match extract_response_parts(resp).await {
                        Ok(parts) => {
                            let ResponseParts {
                                headers,
                                cookies,
                                body,
                            } = parts;
                            for sig in &signatures {
                                if let Some((methods, score)) =
                                    check_signatures(&headers, &cookies, &body, sig)
                                {
                                    // Only add if not already detected
                                    let already = detections.iter().any(|d| d.name == sig.name);
                                    if !already {
                                        let confidence = if score >= 5 {
                                            "High"
                                        } else if score >= 3 {
                                            "Medium"
                                        } else {
                                            "Low"
                                        };
                                        detections.push(WafDetection {
                                            name: sig.name.to_string(),
                                            confidence,
                                            methods,
                                        });
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            tracing::debug!("trigger-probe response processing failed: {e}");
                            crate::mprintln!(
                                "{}",
                                format!("  [-] Response processing failed: {}", e).dimmed()
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("WAF probe failed: {e}");
                    crate::mprintln!(
                        "{}",
                        format!("  [-] Request blocked/failed for: {}", payload).dimmed()
                    );
                }
            }
        }
    }

    // Results
    crate::mprintln!();
    crate::mprintln!("{}", "=== WAF Detection Results ===".bold());
    crate::mprintln!("  Target: {}", base_url);

    if detections.is_empty() {
        crate::mprintln!("  {}", "No WAF/CDN detected".dimmed());
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            "[*] Note: Absence of detection does not mean no WAF is present.".yellow()
        );
    } else {
        // Surface every WAF detection to the structured event bus before
        // printing the table, so subscribers see findings as they arrive.
        for d in &detections {
            crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                host: target.to_string(),
                port: 443,
                service: format!("waf:{}", d.name),
                version: Some(d.confidence.to_string()),
            });
        }
        crate::mprintln!("  Detected WAF/CDN(s):");
        crate::mprintln!();

        for det in &detections {
            let conf_colored = match det.confidence {
                "High" => det.confidence.red().bold().to_string(),
                "Medium" => det.confidence.yellow().to_string(),
                _ => det.confidence.dimmed().to_string(),
            };
            crate::mprintln!(
                "  {} {} (confidence: {})",
                "[+]".green(),
                det.name.green().bold(),
                conf_colored
            );
            for method in &det.methods {
                crate::mprintln!("      - {}", method);
            }
        }
    }

    let mut outcome = ModuleOutcome::ok();

    // Add Banner findings for each detected WAF/CDN
    for det in &detections {
        outcome.findings.push(Finding {
            target: target.to_string(),
            kind: FindingKind::Banner,
            message: format!(
                "WAF/CDN detected: {} (confidence: {})",
                det.name, det.confidence
            ),
            data: Some(serde_json::json!({
                "waf_name": det.name,
                "confidence": det.confidence,
                "detection_methods": det.methods,
                "url": base_url,
            })),
        });
    }

    if save_results && !detections.is_empty() {
        let output_path =
            cfg_prompt_output_file("output_file", "Output file", "waf_detect_results.txt").await?;
        let mut content = format!("WAF Detection Results - {}\n\n", base_url);
        for det in &detections {
            content.push_str(&format!(
                "WAF: {} (confidence: {})\n",
                det.name, det.confidence
            ));
            for method in &det.methods {
                content.push_str(&format!("  - {}\n", method));
            }
            content.push('\n');
        }
        tokio::fs::write(&output_path, content)
            .await
            .with_context(|| format!("Failed to write results to {}", output_path))?;
        if let Err(e) = crate::utils::set_secure_permissions(&output_path, 0o600) {
            crate::meprintln!("[!] Failed to set file permissions: {}", e);
        }
        crate::mprintln!(
            "{}",
            format!("[+] Results saved to '{}'", output_path).green()
        );
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "waf_detector", native);
