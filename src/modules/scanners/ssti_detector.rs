use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

/// SSTI polyglot payloads with engine-specific markers.
struct SstiPayload {
    name: &'static str,
    payload: &'static str,
    engine_fingerprints: &'static [&'static str],
}

const SSTI_PAYLOADS: &[SstiPayload] = &[
    SstiPayload {
        name: "polyglot",
        payload: "${{<%[%'\"}}%\\",
        engine_fingerprints: &[],
    },
    SstiPayload {
        name: "jinja2/basic",
        payload: "{{7*7}}",
        engine_fingerprints: &["49"],
    },
    SstiPayload {
        name: "jinja2/config",
        payload: "{{config}}",
        engine_fingerprints: &["<Config", "DEBUG"],
    },
    SstiPayload {
        name: "twig",
        payload: "{{7*'7'}}",
        engine_fingerprints: &["7777777"],
    },
    SstiPayload {
        name: "erb",
        payload: "<%= 7*7 %>",
        engine_fingerprints: &["49"],
    },
    SstiPayload {
        name: "freemarker",
        payload: "${7*7}",
        engine_fingerprints: &["49"],
    },
    SstiPayload {
        name: "handlebars",
        payload: "{{constructor.constructor('return 7*7')()}}",
        engine_fingerprints: &["49"],
    },
    SstiPayload {
        name: "velocity",
        payload: "#set($x=7*7)$x",
        engine_fingerprints: &["49"],
    },
    SstiPayload {
        name: "smarty",
        payload: "{$smarty.version}",
        engine_fingerprints: &["Smarty-", "3."],
    },
];

const PARAM_NAMES: &[&str] = &[
    "q", "search", "id", "name", "page", "query", "s", "url", "user", "email",
];

/// Capped body fetch: surfaces read errors, never an unbounded `.text()`.
async fn fetch_capped(client: &reqwest::Client, url: &str) -> Option<String> {
    match client.get(url).send().await {
        Ok(resp) => {
            match crate::utils::network::read_http_body_text_capped(
                resp,
                crate::utils::network::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(body) => Some(body),
                Err(e) => {
                    crate::meprintln!("[-] SSTI body read failed for {}: {:#}", url, e);
                    None
                }
            }
        }
        Err(e) => {
            crate::meprintln!("[-] SSTI request to {} failed: {:#}", url, e);
            None
        }
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("ssti_detector requires a single-host target")?;

    crate::mprintln!(
        "{}",
        format!("[*] SSTI Detector — target: {}", target).cyan()
    );

    let port = ctx.options.get_or("port", 443u16);
    let timeout_secs = ctx.options.get_or("timeout", 10u64).clamp(1, 60);

    let client = crate::utils::build_http_client(Duration::from_secs(timeout_secs))?;
    let base_url = format!(
        "https://{}",
        crate::utils::network::format_host_port(target, port)
    );

    let mut outcome = ModuleOutcome::ok();
    let mut tested = 0u32;
    let mut vulnerable = 0u32;

    // Per-parameter BASELINE first: a bare substring verdict ("49" anywhere
    // on the page) fires on innocent content. A fingerprint only counts when
    // it appears in the payload response but NOT in the baseline response
    // for a benign unique marker value on the same parameter.
    for param in PARAM_NAMES {
        let baseline_marker = format!("rsbase{}", rand::random::<u32>());
        let baseline_url = format!(
            "{}/?{}={}",
            base_url,
            param,
            crate::utils::url_encode(&baseline_marker)
        );
        let Some(baseline_body) = fetch_capped(&client, &baseline_url).await else {
            continue;
        };
        tested += 1;

        for payload in SSTI_PAYLOADS {
            if payload.engine_fingerprints.is_empty() {
                continue; // polyglot covers the header phase below
            }
            let url = format!(
                "{}/?{}={}",
                base_url,
                param,
                crate::utils::url_encode(payload.payload)
            );
            let Some(body) = fetch_capped(&client, &url).await else {
                continue;
            };
            tested += 1;

            let mut matched_fp: Option<&str> = None;
            for fp in payload.engine_fingerprints {
                if body.contains(fp) && !baseline_body.contains(fp) {
                    matched_fp = Some(fp);
                    break;
                }
            }

            if let Some(fp) = matched_fp {
                let msg = format!(
                    "SSTI detected with payload '{}' on param '{}': marker '{}' present only in payload response (baseline diff)",
                    payload.name, param, fp
                );
                crate::mprintln!("{}", format!("[+] {}", msg).green());
                outcome.findings.push(Finding {
                    target: target.to_string(),
                    kind: FindingKind::Vulnerable,
                    message: msg,
                    data: Some(serde_json::json!({
                        "payload": payload.name,
                        "param": param,
                        "marker": fp,
                        "baseline_diff": true,
                    })),
                });
                vulnerable += 1;
                // Short-circuit: one hit per payload is enough
                break;
            }
        }
    }

    // Header-based SSTI test with polyglot only
    crate::mprintln!("{}", "[*] Testing header-based SSTI (polyglot)".dimmed());
    let polyglot = "${{<%[%'\"}}%\\";
    // Baseline body without the polyglot header, for the diff.
    let header_baseline = fetch_capped(&client, &format!("{}/", base_url)).await;
    for header_name in &["User-Agent", "Referer", "X-Forwarded-For", "Cookie"] {
        match client
            .get(&base_url)
            .header(*header_name, polyglot)
            .send()
            .await
        {
            Ok(resp) => {
                tested += 1;
                let body = match crate::utils::network::read_http_body_text_capped(
                    resp,
                    crate::utils::network::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        crate::meprintln!(
                            "[-] Failed to read body for SSTI header '{}': {}",
                            header_name,
                            e
                        );
                        continue;
                    }
                };
                // Reflection alone is not execution: the polyglot has no
                // computed marker, so a reflected fragment (absent from the
                // no-header baseline) is reported as a Note, not Vuln.
                let reflected = body.contains("{{<%[%") || body.contains("7*7");
                let in_baseline = header_baseline
                    .as_deref()
                    .map(|b| b.contains("{{<%[%") || b.contains("7*7"))
                    .unwrap_or(false);
                if reflected && !in_baseline {
                    let msg = format!(
                        "SSTI polyglot reflected via '{}' header (reflection only — execution unconfirmed)",
                        header_name
                    );
                    crate::mprintln!("{}", format!("[*] {}", msg).yellow());
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Note,
                        message: msg,
                        data: None,
                    });
                    break;
                }
            }
            Err(e) => {
                crate::meprintln!("[-] SSTI header '{}' failed: {:#}", header_name, e);
            }
        }
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== SSTI Scan Summary ===".bold());
    crate::mprintln!("  Target:         {}", target);
    crate::mprintln!("  Payloads sent:  {}", tested);
    crate::mprintln!("  Vulnerabilities: {}", vulnerable);

    Ok(outcome)
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "SSTI Detector".to_string(),
        description: "Probes for Server-Side Template Injection (SSTI) using a polyglot payload and engine-specific probes (Jinja2, Twig, ERB, FreeMarker, Handlebars, Velocity, Smarty) across GET parameters and HTTP headers.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://portswigger.net/web-security/server-side-template-injection".to_string(),
            "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(443),
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "ssti_detector", native);
