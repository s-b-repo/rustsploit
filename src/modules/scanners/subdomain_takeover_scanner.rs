//! Subdomain takeover detector (live + dangling).
//!
//! Resolves a host's CNAME chain via UDP DNS, checks the terminal record
//! against a fingerprint table of well-known cloud services, then GETs the
//! URL and scans for service-specific "claim me" body fingerprints. Mirrors
//! the Optus / Canterbury / Playtika SDT chain workflow:
//!   `subfinder | dnsx -cname -resp-only | grep cloudfront/heroku/github.io | httpx`

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use anyhow::Context;
use anyhow::Result;
use colored::Colorize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;

use hickory_client::client::{Client, ClientHandle};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use hickory_proto::runtime::TokioRuntimeProvider;
use hickory_proto::udp::UdpClientStream;

use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::network::{HttpClientOpts, build_http_client_with};
use crate::utils::{cfg_prompt_default, is_batch_mode};

const DNS_TIMEOUT_SECS: u64 = 5;

/// (provider label, CNAME suffix, body fingerprint that proves dangling/unclaimed)
///
/// Fingerprints are intentionally specific — a generic "404" will produce
/// false positives because almost every cloud provider returns 404s for
/// unmapped hosts. We prefer literal phrases known to appear *only* on the
/// provider's unclaimed-resource page.
const FINGERPRINTS: &[(&str, &str, &str)] = &[
    (
        "AWS CloudFront",
        ".cloudfront.net",
        "The request could not be satisfied",
    ),
    ("AWS S3", ".s3.amazonaws.com", "<Code>NoSuchBucket</Code>"),
    (
        "AWS S3 (region)",
        ".s3-website",
        "<Code>NoSuchBucket</Code>",
    ),
    ("Heroku", ".herokuapp.com", "No such app"),
    ("Heroku DNS", ".herokudns.com", "No such app"),
    (
        "GitHub Pages",
        ".github.io",
        "There isn't a GitHub Pages site here",
    ),
    ("Azure CDN", ".azureedge.net", "Resource Not Found"),
    ("Azure Web", ".azurewebsites.net", "404 Web Site not found"),
    (
        "Azure TM",
        ".trafficmanager.net",
        "Our services aren't available right now",
    ),
    ("Netlify", ".netlify.app", "Not Found - Request ID"),
    ("Netlify (legacy)", ".netlify.com", "Not Found - Request ID"),
    (
        "WPEngine",
        ".wpengine.com",
        "The site you were looking for couldn",
    ),
    (
        "Beanstalk",
        ".elasticbeanstalk.com",
        "Environment is not Found",
    ),
    ("Surge", ".surge.sh", "project not found"),
    ("Pantheon", ".pantheonsite.io", "The gods are wise"),
    ("Bitbucket", ".bitbucket.io", "Repository not found"),
    ("Fastly", ".fastly.net", "Fastly error: unknown domain"),
    ("Ghost", ".ghost.io", "Domain error"),
    (
        "Helpjuice",
        ".helpjuice.com",
        "We could not find what you're looking for",
    ),
    (
        "Helpscout",
        ".helpscoutdocs.com",
        "No settings were found for this company",
    ),
    (
        "Tumblr",
        ".tumblr.com",
        "Whatever you were looking for doesn't currently exist",
    ),
    (
        "Shopify",
        ".myshopify.com",
        "Sorry, this shop is currently unavailable",
    ),
    (
        "Statuspage",
        ".statuspage.io",
        "There is no app configured at that hostname",
    ),
    ("Readthedocs", ".readthedocs.io", "unknown to Read the Docs"),
    (
        "Webflow",
        ".webflow.io",
        "The page you are looking for doesn't exist",
    ),
    ("Cargo", ".cargocollective.com", "404 Not Found"),
    ("Squarespace", ".squarespace.com", "No Such Account"),
    ("Vercel", ".vercel.app", "DEPLOYMENT_NOT_FOUND"),
    ("Zendesk", ".zendesk.com", "Help Center Closed"),
];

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
        "║   Subdomain Takeover Detector                                ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Resolves CNAME → matches provider → checks live fingerprint║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Subdomain Takeover Detector".to_string(),
        description: "Resolves the CNAME chain for a host, identifies the cloud provider, and \
                      probes the live URL for the provider-specific 'unclaimed' fingerprint. \
                      Covers CloudFront, Heroku, GitHub Pages, Azure, Netlify, WPEngine, Surge, \
                      Pantheon, Fastly, Vercel, Shopify, Statuspage, Zendesk, and 18 more."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://github.com/EdOverflow/can-i-take-over-xyz".to_string(),
            "https://0xpatrik.com/subdomain-takeover-basics/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn matches_provider_suffix(terminal: &str, suffix: &str) -> bool {
    let t = terminal.to_ascii_lowercase();
    let s = suffix.to_ascii_lowercase();
    if s == ".s3-website" {
        // Regional S3 website endpoints look like:
        // <bucket>.s3-website-us-east-1.amazonaws.com or
        // <bucket>.s3-website.us-east-2.amazonaws.com
        t.contains(".s3-website") && t.ends_with(".amazonaws.com")
    } else {
        t.ends_with(&s)
    }
}

fn sanitize_host(target: &str) -> String {
    // Bracket-aware (the old split(':') truncated every IPv6 literal/host).
    crate::utils::sanitize::sanitize_host(target)
}

async fn dns_lookup(name: &str, rtype: RecordType, resolver: &str) -> Result<Vec<String>> {
    let resolver_ip: IpAddr = resolver.parse()?;
    let socket = SocketAddr::new(resolver_ip, 53);
    let stream = UdpClientStream::builder(socket, TokioRuntimeProvider::new()).build();
    let (mut client, bg) = timeout(
        Duration::from_secs(DNS_TIMEOUT_SECS),
        Client::connect(stream),
    )
    .await
    .map_err(|e| anyhow::anyhow!("DNS client connect to {} timed out: {}", resolver, e))??;
    let bg_handle = tokio::spawn(async {
        if let Err(e) = bg.await {
            tracing::error!("DNS background task failed: {}", e);
        }
    });
    let qname = Name::from_str_relaxed(name)?;
    let resp = match timeout(
        Duration::from_secs(DNS_TIMEOUT_SECS),
        client.query(qname, DNSClass::IN, rtype),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            // Stop the per-lookup connection driver (and its UDP socket) on
            // every exit path — a detached task would otherwise leak one task +
            // socket per CNAME hop per host under a CIDR fan-out.
            bg_handle.abort();
            return Err(anyhow::anyhow!("DNS query for {} failed: {}", name, e));
        }
        Err(e) => {
            bg_handle.abort();
            return Err(anyhow::anyhow!("DNS query for {} timed out: {}", name, e));
        }
    };
    bg_handle.abort();
    let (msg, _) = resp.into_parts();
    // SERVFAIL/REFUSED are transport-level inconclusive outcomes, not
    // "no record": returning empty here fed the dangling-CNAME verdict.
    match msg.response_code() {
        hickory_proto::op::ResponseCode::ServFail
        | hickory_proto::op::ResponseCode::Refused
        | hickory_proto::op::ResponseCode::FormErr
        | hickory_proto::op::ResponseCode::NotImp => {
            return Err(anyhow::anyhow!(
                "DNS query for {} returned {} (inconclusive)",
                name,
                msg.response_code()
            ));
        }
        _ => {}
    }
    Ok(msg
        .answers()
        .iter()
        .map(|r| format!("{}", r.data()))
        .collect())
}

/// Returns (chain, transport_error). A transport error mid-chain means the
/// chain is INCOMPLETE — callers must not treat it as authoritative.
async fn resolve_cname_chain(
    host: &str,
    resolver: &str,
    cancel: &tokio_util::sync::CancellationToken,
) -> (Vec<String>, Option<String>) {
    let mut chain: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut current = host.to_string();
    seen.insert(current.to_ascii_lowercase());
    for _ in 0..10 {
        if cancel.is_cancelled() || crate::context::is_cancelled() {
            return (chain, Some("cancelled".to_string()));
        }
        match dns_lookup(&current, RecordType::CNAME, resolver).await {
            Ok(answers) => {
                let next = answers
                    .into_iter()
                    .map(|s| s.trim_end_matches('.').to_string())
                    .find(|s| !s.is_empty() && !seen.contains(&s.to_ascii_lowercase()));
                match next {
                    Some(n) => {
                        seen.insert(n.to_ascii_lowercase());
                        chain.push(n.clone());
                        current = n;
                    }
                    None => return (chain, None),
                }
            }
            Err(e) => {
                tracing::debug!("CNAME lookup failed: {e}");
                return (chain, Some(format!("{e}")));
            }
        }
    }
    (chain, None)
}

/// Ok(true) = an A or AAAA answer exists; Ok(false) = authoritatively none;
/// Err = transport/inconclusive (NEVER collapsed to false).
async fn resolves_to_address(host: &str, resolver: &str) -> Result<bool> {
    let mut last_err: Option<anyhow::Error> = None;
    for rtype in [RecordType::A, RecordType::AAAA] {
        match dns_lookup(host, rtype, resolver).await {
            Ok(v) if !v.is_empty() => return Ok(true),
            Ok(_) => {}
            Err(e) => last_err = Some(e),
        }
    }
    match last_err {
        // Both families errored: inconclusive. One family answered empty and
        // the other errored: still inconclusive (the erroring family might
        // have held the only answer).
        Some(e) => Err(e),
        None => Ok(false),
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    banner();
    let mut outcome = ModuleOutcome::ok();

    let host =
        cfg_prompt_default("host", "Target host (no scheme)", &sanitize_host(target)).await?;
    let resolver = cfg_prompt_default("resolver", "DNS resolver", "1.1.1.1").await?;

    if ctx.prompt_only {
        return Ok(outcome);
    }

    let host = sanitize_host(&host);
    if host.is_empty() {
        return Err(anyhow::anyhow!("Target host cannot be empty"));
    }

    crate::mprintln!(
        "{}",
        format!("[*] Resolving CNAME chain for {} via {}...", host, resolver).cyan()
    );
    ctx.rate_limit(&host).await;
    let (chain, chain_error) = resolve_cname_chain(&host, &resolver, &ctx.cancel).await;
    if let Some(err) = &chain_error {
        crate::meprintln!(
            "[!] CNAME chain lookup for {} was inconclusive (transport error: {}) — chain may be incomplete",
            host,
            err
        );
    }
    if chain.is_empty() {
        crate::mprintln!("{}", "[~] No CNAME records.".dimmed());
    } else {
        for (i, c) in chain.iter().enumerate() {
            crate::mprintln!(
                "    [{}] {}",
                i,
                crate::utils::sanitize::scrub_stored_text(c)
            );
        }
    }

    let terminal = chain.last().cloned().unwrap_or_else(|| host.clone());
    let terminal_safe = crate::utils::sanitize::scrub_stored_text(&terminal);

    let mut matched_provider: Option<&'static str> = None;
    let mut matched_fp: Option<&'static str> = None;
    for (label, suffix, fp) in FINGERPRINTS {
        if matches_provider_suffix(&terminal, suffix) {
            matched_provider = Some(label);
            matched_fp = Some(fp);
            break;
        }
    }

    if let Some(p) = matched_provider {
        crate::mprintln!(
            "{}",
            format!(
                "[!] Provider matched: {} (terminal CNAME = {})",
                p, terminal_safe
            )
            .yellow()
        );
    } else {
        crate::mprintln!(
            "{}",
            "[~] Terminal CNAME does not match any known takeover provider.".dimmed()
        );
    }

    if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
        return Ok(outcome);
    }

    // Dangling verdict requires AUTHORITATIVE emptiness: transport errors in
    // either the chain walk or the address lookup are inconclusive (Note),
    // never Vulnerable. IPv6-only hosts (AAAA but no A) are not dangling.
    ctx.rate_limit(&host).await;
    match (
        chain_error.as_ref(),
        resolves_to_address(&host, &resolver).await,
    ) {
        (_, Ok(true)) => {}
        (Some(err), _) => {
            outcome.findings.push(Finding {
                target: host.clone(),
                kind: FindingKind::Note,
                message: format!("CNAME chain for {host} inconclusive (transport error: {err}) — dangling status unknown"),
                data: Some(serde_json::json!({"terminal": terminal_safe, "error": err})),
            });
        }
        (None, Err(e)) => {
            outcome.findings.push(Finding {
                target: host.clone(),
                kind: FindingKind::Note,
                message: format!(
                    "Address lookup for {host} inconclusive ({e}) — dangling CNAME status unknown"
                ),
                data: Some(serde_json::json!({"terminal": terminal_safe, "error": format!("{e}")})),
            });
        }
        (None, Ok(false)) if !chain.is_empty() => {
            crate::mprintln!("{}", format!(
                "[!!] Host has CNAME but does not resolve to any address — DANGLING (potential takeover for {})",
                terminal_safe
            ).red().bold());
            outcome.findings.push(Finding {
                target: host.clone(),
                kind: FindingKind::Vulnerable,
                message: format!("Dangling CNAME: {host} -> {terminal_safe} (no A/AAAA record)"),
                data: Some(serde_json::json!({"terminal": terminal_safe})),
            });
        }
        _ => {}
    }

    // Follow redirects: cloud providers often 302 to a generic error page that
    // contains the takeover fingerprint. We need that final page.
    let client = build_http_client_with(
        Duration::from_secs(10),
        HttpClientOpts {
            follow_redirects: true,
            ..HttpClientOpts::permissive()
        },
    )?;
    for scheme in ["https", "http"] {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&host).await;
        let default_port = if scheme == "https" { 443 } else { 80 };
        let url = format!(
            "{}/",
            crate::utils::sanitize::build_base_url(scheme, &host, default_port)
        );
        match client.get(&url).send().await {
            Ok(r) => {
                let status = r.status();
                let body = match crate::utils::network::read_http_body_text_capped(
                    r,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        crate::meprintln!(
                            "[!] Failed to read response body from {}: {} — skipping fingerprint check for this scheme",
                            url,
                            e
                        );
                        continue;
                    }
                };
                let snippet = crate::utils::sanitize::scrub_stored_text(
                    &body.chars().take(200).collect::<String>(),
                );
                crate::mprintln!(
                    "{}",
                    format!("[*] {} status={} body_preview={:?}", url, status, snippet).cyan()
                );
                if let Some(fp) = matched_fp
                    && body.contains(fp)
                {
                    let provider = matched_provider.unwrap_or("?");
                    crate::mprintln!("{}", format!(
                            "[!!!] TAKEOVER FINGERPRINT MATCHED on {}: '{}' — register the resource on {} to claim",
                            url, fp, provider
                        ).red().bold());
                    outcome.findings.push(Finding {
                        target: host.clone(),
                        kind: FindingKind::Vulnerable,
                        message: format!(
                            "subdomain takeover candidate: {host} matches {provider} fingerprint at {url}"
                        ),
                        data: Some(serde_json::json!({
                            "provider": provider,
                            "terminal": terminal_safe,
                            "url": url,
                            "fingerprint": fp,
                            "status": status.as_u16(),
                        })),
                    });
                }
            }
            Err(e) => {
                crate::mprintln!("{}", format!("[-] {} -> {}", url, e).dimmed());
            }
        }
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "subdomain_takeover_scanner",
    native
);

#[cfg(test)]
mod tests {
    use super::matches_provider_suffix;

    #[test]
    fn matches_regional_s3_website_and_standard_suffixes() {
        let s3_us =
            matches_provider_suffix("assets.s3-website-us-east-1.amazonaws.com", ".s3-website");
        let s3_eu =
            matches_provider_suffix("assets.s3-website.eu-west-1.amazonaws.com", ".s3-website");
        let s3_other = matches_provider_suffix("assets.s3-website.example.com", ".s3-website");
        let cf = matches_provider_suffix("d123.cloudfront.net", ".cloudfront.net");
        let plain = matches_provider_suffix("example.com", ".cloudfront.net");
        assert!(s3_us); // audit-allow: test
        assert!(s3_eu); // audit-allow: test
        assert!(!s3_other); // audit-allow: test
        assert!(cf); // audit-allow: test
        assert!(!plain); // audit-allow: test
    }
}
