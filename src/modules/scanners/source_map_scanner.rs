//! Source-map disclosure scanner.
//!
//! Reproduces the Reddit Devvit (P4 baseline ~$500) and Luno
//! `prod.lunostatic.com` (4-9 MB sourcemap) findings: fetches a target page,
//! pulls every `<script src=...>`, and probes each asset's `.map` companion.
//! Also probes a handful of common bundler conventions (main.*.js.map,
//! vendors~*.js.map) on the same path.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use anyhow::{Context, Result};
use colored::Colorize;
use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::time::Duration;

use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::parallel::{BoxFut, run_buffered, run_buffered_unordered};
use crate::utils::sanitize::{build_base_url, scrub_stored_text};
use crate::utils::{build_http_client, cfg_prompt_default, is_batch_mode};

const SOURCEMAP_CONCURRENCY: usize = 12;

/// Result from checking a single source-map URL: (status, byte_length, snippet).
type MapProbeResult = (String, Option<(u16, usize, String)>);

fn banner() {
    if is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   JavaScript Source-Map Disclosure Scanner                   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Probes <script src> + bundler conventions for .map leaks   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Source-Map Disclosure Scanner".to_string(),
        description: "Crawls the target HTML for <script src> URLs, then probes each .map \
                      companion to detect exposed JavaScript source-maps that leak original \
                      source code, internal API paths, and embedded secrets."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://hackerone.com/reports/2025-source-map-disclosure".to_string(),
            "https://github.com/denandz/sourcemapper".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn url_with_scheme(t: &str) -> String {
    let trimmed = t.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.parse::<Ipv6Addr>().is_ok()
        || trimmed
            .split_once('%')
            .is_some_and(|(addr, _)| addr.parse::<Ipv6Addr>().is_ok())
    {
        format!("https://[{}]", trimmed)
    } else {
        format!("https://{}", trimmed.trim_end_matches('/'))
    }
}

fn extract_script_srcs(html: &str, base: &url::Url) -> Vec<url::Url> {
    let lower = html.to_ascii_lowercase();
    let mut out: BTreeSet<url::Url> = BTreeSet::new();
    let mut cursor = 0usize;
    while let Some(rel) = lower.get(cursor..).and_then(|s| s.find("<script")) {
        let start = cursor + rel;
        let tag_end = match html.get(start..).and_then(|s| s.find('>')) {
            Some(i) => start + i,
            None => break,
        };
        let Some(tag) = html.get(start..tag_end) else {
            break;
        };
        if let Some(src_pos) = tag.to_ascii_lowercase().find("src=") {
            let after = tag.get(src_pos + 4..).unwrap_or("");
            let src = if let Some(rest) = after.strip_prefix('"') {
                rest.split('"').next().unwrap_or("")
            } else if let Some(rest) = after.strip_prefix('\'') {
                rest.split('\'').next().unwrap_or("")
            } else {
                after.split_ascii_whitespace().next().unwrap_or("")
            };
            if !src.is_empty()
                && let Ok(u) = base.join(src)
            {
                out.insert(u);
            }
        }
        cursor = tag_end + 1;
    }
    out.into_iter().collect()
}

const COMMON_BUNDLE_PATHS: &[&str] = &[
    "/static/js/main.js.map",
    "/static/js/bundle.js.map",
    "/static/js/runtime-main.js.map",
    "/dist/main.js.map",
    "/dist/bundle.js.map",
    "/dist/app.js.map",
    "/build/static/js/main.js.map",
    "/_next/static/chunks/main.js.map",
    "/_next/static/chunks/webpack.js.map",
    "/assets/index.js.map",
    "/assets/main.js.map",
    "/js/app.js.map",
    "/js/main.js.map",
    "/js/bundle.js.map",
    "/app.js.map",
    "/main.js.map",
    "/bundle.js.map",
    "/vendor.js.map",
];

/// Probe a candidate sourcemap URL. Only returns Some when the body has
/// the recognizable JSON sourcemap shape — never on plain HTML, since SPAs
/// commonly serve the same index.html for any path and would otherwise
/// flood the report with false positives.
async fn check_map(client: &reqwest::Client, url: &str) -> Option<(u16, usize, String)> {
    // CDNs serving JS assets occasionally 429 under burst load. The probe is
    // best-effort and we'd rather move on than wait minutes on a Retry-After,
    // so use the lenient backoff preset (1 retry, ≤10s cap).
    let r = match crate::utils::throttle::with_backoff(
        crate::utils::throttle::BackoffConfig::lenient(),
        url.to_string(),
        || async { client.get(url).send().await },
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => {
            tracing::debug!("Source-map probe failed for {}: {}", url, e);
            return None;
        }
    };
    let status = r.status().as_u16();
    if status >= 400 {
        return None;
    }
    let ct = crate::utils::header_string(r.headers(), "content-type").to_ascii_lowercase();
    let body = match crate::utils::network::read_http_body_text_capped(
        r,
        crate::utils::safe_io::DEFAULT_BODY_CAP,
    )
    .await
    {
        Ok(text) => text,
        Err(e) => {
            tracing::debug!("Source-map body read failed for {}: {}", url, e);
            return None;
        }
    };
    let trimmed = body.trim_start();
    let looks_like_map = trimmed.starts_with('{')
        && body.contains("\"version\":")
        && (body.contains("\"sources\"") || body.contains("\"mappings\""));
    let html_fallback =
        trimmed.starts_with("<!") || trimmed.starts_with("<html") || ct.starts_with("text/html");
    if looks_like_map && !html_fallback {
        let raw_snippet: String = body.chars().take(160).collect();
        let snippet = scrub_stored_text(&raw_snippet);
        Some((status, body.len(), snippet))
    } else {
        None
    }
}

fn build_probe_futs(
    urls: Vec<String>,
    client: &reqwest::Client,
    ctx: &ModuleCtx,
    target: &str,
) -> Vec<BoxFut<MapProbeResult>> {
    urls.into_iter()
        .map(|probe_url| {
            let client = client.clone();
            let cancel = ctx.cancel.clone();
            let limiter = std::sync::Arc::clone(&ctx.limiter);
            let module_path = ctx.module_path.clone();
            let target_host = target.to_string();
            Box::pin(async move {
                if cancel.is_cancelled() {
                    return (probe_url, None);
                }
                limiter.acquire(&module_path, &target_host).await;
                if cancel.is_cancelled() {
                    return (probe_url, None);
                }
                let r = check_map(&client, &probe_url).await;
                (probe_url, r)
            }) as _
        })
        .collect()
}

/// Strip query string and fragment from a URL before appending `.map` —
/// otherwise `https://x/main.js?v=1` becomes `https://x/main.js?v=1.map`,
/// which is meaningless to the server.
fn map_url_for(asset: &url::Url) -> String {
    let mut copy = asset.clone();
    copy.set_query(None);
    copy.set_fragment(None);
    format!("{}.map", copy)
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    banner();
    let mut outcome = ModuleOutcome::ok();
    let url = cfg_prompt_default("url", "Target URL", &url_with_scheme(target)).await?;
    if ctx.prompt_only {
        return Ok(outcome);
    }

    let base = url::Url::parse(&url).context("bad URL")?;

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let client = build_http_client(Duration::from_secs(15))?;

    crate::mprintln!("{}", format!("[*] Fetching {} ...", url).cyan());
    ctx.rate_limit(target).await;
    let resp = client.get(&url).send().await.context("fetch")?;
    let html = match crate::utils::network::read_http_body_text_capped(
        resp,
        crate::utils::safe_io::DEFAULT_BODY_CAP,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("Failed to read response body: {}", e);
            String::new()
        }
    };
    let scripts = extract_script_srcs(&html, &base);
    crate::mprintln!(
        "{}",
        format!("[*] Discovered {} <script src> URLs", scripts.len()).cyan()
    );

    let mut hits: Vec<(String, usize)> = Vec::new();

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    // Phase 1: probe each script's companion .map (concurrent fan-out).
    let phase1_urls: Vec<String> = scripts.iter().map(map_url_for).collect();
    let phase1_work = build_probe_futs(phase1_urls, &client, ctx, target);
    for (map_url, r) in run_buffered(phase1_work, SOURCEMAP_CONCURRENCY).await {
        if let Some((_status, len, snippet)) = r {
            crate::mprintln!(
                "{}",
                format!("[+] {} -> {} bytes (valid sourcemap)", map_url, len).green()
            );
            crate::mprintln!("{}", format!("    {}", snippet).dimmed());
            hits.push((map_url, len));
        }
    }

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    // Phase 2: probe bundler-convention paths under the origin.
    let host = base.host_str().context("Target URL has no host")?;
    let port =
        base.port_or_known_default()
            .unwrap_or(if base.scheme().eq_ignore_ascii_case("http") {
                80
            } else {
                443
            });
    let origin = build_base_url(base.scheme(), host, port);
    crate::mprintln!();
    crate::mprintln!(
        "{}",
        format!(
            "[*] Probing {} common bundler paths...",
            COMMON_BUNDLE_PATHS.len()
        )
        .cyan()
    );
    let phase2_urls: Vec<String> = COMMON_BUNDLE_PATHS
        .iter()
        .map(|path| format!("{}{}", origin, path))
        .collect();
    let phase2_work = build_probe_futs(phase2_urls, &client, ctx, target);
    // Bundler-convention probes are independent and printed as-they-complete,
    // so prefer completion-order over input-order — operators see hits faster
    // and the final summary sorts hits by URL regardless.
    for (full, r) in run_buffered_unordered(phase2_work, SOURCEMAP_CONCURRENCY).await {
        if let Some((_status, len, _snippet)) = r {
            crate::mprintln!(
                "{}",
                format!("[+] {} -> {} bytes (valid sourcemap)", full, len).green()
            );
            hits.push((full, len));
        }
    }

    hits.sort_by(|a, b| a.0.cmp(&b.0));
    hits.dedup_by(|a, b| a.0 == b.0);

    crate::mprintln!();
    crate::mprintln!("{}", "=== Summary ===".bold());
    if hits.is_empty() {
        crate::mprintln!("{}", "  No source-maps found.".green());
    } else {
        let total: usize = hits.iter().map(|(_, l)| *l).sum();
        crate::mprintln!(
            "{}",
            format!(
                "  {} valid source-map(s), {} bytes total — file each as P4 disclosure",
                hits.len(),
                total
            )
            .yellow()
        );
        for (u, l) in hits {
            let safe_url = scrub_stored_text(&u);
            crate::mprintln!("    - {} ({} bytes)", safe_url, l);
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Note,
                message: format!("source-map disclosed at {safe_url} ({l} bytes)"),
                data: None,
            });
        }
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "source_map_scanner",
    native
);
