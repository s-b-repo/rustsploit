//! CNAME chain follower (osint).
//!
//! Workflow primitive used 6+ times across Pureplesier / Tasteofcannabis /
//! Reddit (`dig CNAME` is a top-9 sub-pattern). Follows CNAME chains for one
//! host or a file of hosts and tags terminal records that match known cloud
//! providers — feeder for `subdomain_takeover_scanner`.

use anyhow::{Context, Result};
use colored::Colorize;
use futures::stream::StreamExt;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::time::timeout;

use hickory_client::client::{Client, ClientHandle};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use hickory_proto::runtime::TokioRuntimeProvider;
use hickory_proto::udp::UdpClientStream;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_default, cfg_prompt_yes_no, is_batch_mode};

const CNAME_CONCURRENCY: usize = 16;

const SUFFIXES: &[(&str, &str)] = &[
    (".cloudfront.net", "AWS CloudFront"),
    (".s3.amazonaws.com", "AWS S3"),
    (".elasticbeanstalk.com", "AWS Beanstalk"),
    (".herokuapp.com", "Heroku"),
    (".herokudns.com", "Heroku DNS"),
    (".github.io", "GitHub Pages"),
    (".azureedge.net", "Azure CDN"),
    (".azurewebsites.net", "Azure WebApp"),
    (".trafficmanager.net", "Azure TM"),
    (".netlify.app", "Netlify"),
    (".netlify.com", "Netlify legacy"),
    (".wpengine.com", "WPEngine"),
    (".surge.sh", "Surge"),
    (".pantheonsite.io", "Pantheon"),
    (".bitbucket.io", "Bitbucket"),
    (".fastly.net", "Fastly"),
    (".ghost.io", "Ghost"),
    (".helpjuice.com", "Helpjuice"),
    (".helpscoutdocs.com", "Helpscout"),
    (".tumblr.com", "Tumblr"),
    (".myshopify.com", "Shopify"),
    (".statuspage.io", "Statuspage"),
    (".readthedocs.io", "Readthedocs"),
    (".webflow.io", "Webflow"),
    (".vercel.app", "Vercel"),
    (".zendesk.com", "Zendesk"),
    (".cloudflare.net", "Cloudflare"),
    (".akamaihd.net", "Akamai"),
    (".akadns.net", "Akamai"),
];

const DNS_TIMEOUT_SECS: u64 = 4;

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
        "║   CNAME Chain Follower (OSINT)                               ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Recursive CNAME → A; tags terminal cloud providers         ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "CNAME Chain Follower".to_string(),
        description: "Recursively follows CNAMEs for a single host (or a newline-separated file \
                      of hosts), tags terminal records that match known cloud providers, and \
                      flags hosts whose CNAME does not resolve to an A record (dangling)."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec!["https://datatracker.ietf.org/doc/html/rfc1034#section-3.6.2".to_string()],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

async fn dns_lookup(
    ctx: &ModuleCtx,
    name: &str,
    rtype: RecordType,
    resolver: &str,
) -> Result<Vec<String>> {
    let trimmed = resolver.trim();
    let socket: SocketAddr = match trimmed.parse::<SocketAddr>() {
        Ok(sa) => sa,
        Err(sa_err) => {
            tracing::trace!("resolver '{}' not a socket addr ({}); trying bare IP", trimmed, sa_err);
            let ip_str = trimmed.trim_matches(|c| c == '[' || c == ']');
            let resolver_ip: IpAddr = ip_str
                .parse()
                .with_context(|| format!("invalid DNS resolver IP '{}'", trimmed))?;
            SocketAddr::new(resolver_ip, 53)
        }
    };
    let stream = UdpClientStream::builder(socket, TokioRuntimeProvider::new()).build();
    let (mut client, bg) = timeout(
        Duration::from_secs(DNS_TIMEOUT_SECS),
        Client::connect(stream),
    )
    .await??;
    // Drive the background task via the framework's tracked spawn so it is
    // registered with the run's JoinSet and aborted on completion/cancellation
    // instead of leaking as a detached task per lookup.
    ctx.spawn(async move {
        if let Err(e) = bg.await {
            tracing::error!("DNS background driver task failed: {}", e);
        }
    });
    let qname = Name::from_str_relaxed(name)?;
    let resp = timeout(
        Duration::from_secs(DNS_TIMEOUT_SECS),
        client.query(qname, DNSClass::IN, rtype),
    )
    .await??;
    let (msg, _) = resp.into_parts();
    // Filter answers to the requested record type: when querying A/AAAA for a
    // host with a dangling CNAME, recursive resolvers include the CNAME RR in
    // `answers()` with zero A/AAAA records; counting unfiltered records would
    // misclassify every dangling CNAME as resolving.
    Ok(msg
        .answers()
        .iter()
        .filter(|r| r.record_type() == rtype)
        .map(|r| r.data().to_string())
        .collect())
}

/// Returns (chain, terminal-A/AAAA resolution state, mid-chain lookup error).
/// `chain_error` is Some(msg) when a CNAME hop lookup failed at the transport
/// level, which means the chain is INCOMPLETE — the caller must not treat the
/// truncated chain as authoritative.
async fn chain_for(
    ctx: &ModuleCtx,
    host: &str,
    resolver: &str,
) -> (Vec<String>, Option<bool>, Option<String>) {
    let mut chain = Vec::new();
    let mut chain_error: Option<String> = None;
    let mut current = host.to_string();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(host.to_ascii_lowercase());

    for _ in 0..10 {
        if ctx.is_cancelled() {
            break;
        }
        match dns_lookup(ctx, &current, RecordType::CNAME, resolver).await {
            Ok(ans) => {
                let next = ans
                    .into_iter()
                    .map(|s| s.trim_end_matches('.').to_string())
                    .find(|s| !s.is_empty() && !seen.contains(&s.to_ascii_lowercase()));
                match next {
                    Some(n) => {
                        seen.insert(n.to_ascii_lowercase());
                        chain.push(n.clone());
                        current = n;
                    }
                    None => break,
                }
            }
            Err(e) => {
                tracing::debug!("CNAME lookup for {} failed: {}", current, e);
                chain_error = Some(format!("CNAME lookup for {current} failed: {e}"));
                break;
            }
        }
    }
    if ctx.is_cancelled() {
        return (chain, None, chain_error);
    }
    // Distinguish a genuine empty/NXDOMAIN answer (real non-resolution -> dangling
    // candidate) from a transport error (timeout/SERVFAIL/packet loss -> unknown).
    // Check both A and AAAA so IPv6-only targets are not falsely flagged as
    // dangling CNAMEs. Retry a couple of times to tolerate lossy UDP.
    let mut a_resolves: Option<bool> = None;
    for attempt in 0..3 {
        if ctx.is_cancelled() {
            return (chain, None, chain_error);
        }
        match dns_lookup(ctx, host, RecordType::A, resolver).await {
            Ok(v) => {
                a_resolves = Some(!v.is_empty());
                break;
            }
            Err(e) => {
                tracing::debug!(
                    "A lookup for {} failed (attempt {}): {}",
                    host,
                    attempt + 1,
                    e
                );
            }
        }
    }
    let resolves = match a_resolves {
        Some(true) => Some(true),
        Some(false) => {
            let mut aaaa_resolves: Option<bool> = None;
            for attempt in 0..3 {
                if ctx.is_cancelled() {
                    return (chain, None, chain_error);
                }
                match dns_lookup(ctx, host, RecordType::AAAA, resolver).await {
                    Ok(v) => {
                        aaaa_resolves = Some(!v.is_empty());
                        break;
                    }
                    Err(e) => {
                        tracing::debug!(
                            "AAAA lookup for {} failed (attempt {}): {}",
                            host,
                            attempt + 1,
                            e
                        );
                    }
                }
            }
            aaaa_resolves
        }
        None => None,
    };
    (chain, resolves, chain_error)
}

fn tag_provider(host: &str) -> Option<&'static str> {
    let lh = host.to_ascii_lowercase();
    if lh.ends_with(".amazonaws.com") {
        if lh.contains(".s3-website") {
            return Some("AWS S3 (region)");
        }
        if lh.contains(".s3.") || lh.contains(".s3-") {
            return Some("AWS S3");
        }
    }
    for (suf, lbl) in SUFFIXES {
        if lh.ends_with(&suf.to_ascii_lowercase()) {
            return Some(lbl);
        }
    }
    None
}

fn sanitize(t: &str) -> String {
    // Bracket-aware: split(':') destroyed IPv6 literals (7.64).
    crate::utils::sanitize::sanitize_host(t)
}

/// Resolve one host's CNAME chain — the per-item future for the parallel
/// stream in `run`. Deliberately a named `async fn` rather than a closure
/// wrapping an `async move` block: an opaque async block that borrows the
/// enclosing scope (here `ctx` and the resolver) cannot be generalized over
/// lifetimes when it sits inside the async-trait-boxed module `run`, and rustc
/// rejects it with "implementation of FnOnce is not general enough". A
/// function-item future carries explicit lifetime parameters and checks fine.
/// Concurrency and result ordering are unchanged.
async fn resolve_host_chain(
    ctx: &ModuleCtx,
    host: String,
    resolver: &str,
) -> (String, Vec<String>, Option<bool>, Option<String>) {
    if ctx.is_cancelled() {
        return (host, Vec::new(), None, None);
    }
    ctx.rate_limit(&host).await;
    let (chain, resolves, chain_error) = chain_for(ctx, &host, resolver).await;
    (host, chain, resolves, chain_error)
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    banner();
    let mut outcome = ModuleOutcome::ok();
    let resolver = cfg_prompt_default("resolver", "DNS resolver", "1.1.1.1").await?;
    let from_file =
        cfg_prompt_yes_no("from_file", "Treat target as a path to a host list?", false).await?;
    if ctx.prompt_only {
        return Ok(outcome);
    }

    // Stream the host file in bounded batches (512 lines) instead of loading
    // it whole + collecting every result into one Vec before processing.
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut file_reader: Option<tokio::io::Lines<BufReader<tokio::fs::File>>> = if from_file {
        let file = tokio::fs::File::open(target)
            .await
            .with_context(|| format!("open {}", target))?;
        Some(BufReader::new(file).lines())
    } else {
        None
    };

    let mut dangling: usize = 0;
    let mut tagged: usize = 0;

    loop {
        if ctx.is_cancelled() {
            break;
        }
        let hosts: Vec<String> = match file_reader.as_mut() {
            Some(reader) => {
                let mut batch: Vec<String> = Vec::new();
                while batch.len() < 512 {
                    match reader.next_line().await {
                        Ok(Some(line)) => {
                            let cleaned = sanitize(&line);
                            if !cleaned.is_empty() && !cleaned.starts_with('#') {
                                batch.push(cleaned);
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            return Err(anyhow::anyhow!("reading {}: {}", target, e));
                        }
                    }
                }
                if batch.is_empty() {
                    break;
                }
                batch
            }
            None => {
                let cleaned = sanitize(target);
                if cleaned.is_empty() {
                    anyhow::bail!("empty target hostname '{}'", target);
                }
                vec![cleaned]
            }
        };

        // Resolve up to CNAME_CONCURRENCY hosts in parallel; preserve input order.
        type ResolvedChain = (String, Vec<String>, Option<bool>, Option<String>);
        let resolved: Vec<ResolvedChain> =
            futures::stream::iter(
                hosts
                    .iter()
                    .cloned()
                    .map(|host| resolve_host_chain(ctx, host, &resolver)),
            )
            .buffered(CNAME_CONCURRENCY)
            .collect()
            .await;

        for (host, chain, resolves, chain_error) in resolved {
            let terminal = chain.last().cloned().unwrap_or_else(|| host.clone());
            let provider = tag_provider(&terminal);
            let chain_str = if chain.is_empty() {
                "(none)".to_string()
            } else {
                chain.join(" -> ")
            };

            // Only treat as dangling when the terminal A lookup *succeeded* and returned
            // an empty answer (Some(false)). A transport error yields None (unknown) and
            // must not be reported as a takeover candidate.
            let dangling_tag = resolves == Some(false) && !chain.is_empty();
            let lookup_failed = resolves.is_none();
            if dangling_tag {
                dangling += 1;
            }
            if provider.is_some() {
                tagged += 1;
            }

            // A mid-chain CNAME lookup failure means the chain above is INCOMPLETE —
            // surface it at operator-visible level (outside batch mode) and carry it
            // into the finding message so a truncated chain is never authoritative.
            let chain_error_suffix = match &chain_error {
                Some(err) => {
                    if !is_batch_mode() {
                        crate::mprintln!("{}", format!("[?] {host}: {err}").yellow());
                    }
                    format!("; CNAME follow interrupted ({err})")
                }
                None => String::new(),
            };

            let label = match (provider, dangling_tag) {
                (_, true) => "[!!] DANGLING".red().bold().to_string(),
                (Some(ref p), false) if lookup_failed => format!("[?] {} (resolution unknown)", p)
                    .yellow()
                    .to_string(),
                (Some(ref p), false) => format!("[!] {}", p).yellow().to_string(),
                (None, false) if lookup_failed => "[?]".yellow().to_string(),
                (None, false) if chain.is_empty() => "[ ]".dimmed().to_string(),
                (None, false) => "[+]".green().to_string(),
            };
            let resolves_str = match resolves {
                Some(true) => "true",
                Some(false) => "false",
                None => "unknown",
            };
            crate::mprintln!(
                "{} {} -> {} (resolves={})",
                label,
                host,
                chain_str,
                resolves_str
            );
            if dangling_tag {
                outcome.findings.push(Finding {
                target: host.clone(),
                kind: FindingKind::Vulnerable,
                message: format!(
                    "Dangling CNAME {host} -> {chain_str} (terminal does not resolve){chain_error_suffix}"
                ),
                data: None,
            });
            } else if lookup_failed && !chain.is_empty() {
                // CNAME chain exists but the terminal A lookup could not be determined
                // (transport error). Surface as a Note so it can be re-checked rather than
                // silently dropped or falsely flagged as a takeover.
                outcome.findings.push(Finding {
                target: host.clone(),
                kind: FindingKind::Note,
                message: format!("CNAME {host} -> {chain_str} (terminal resolution unconfirmed; A lookup failed, requires re-check){chain_error_suffix}"),
                data: None,
            });
            } else if let Some(p) = provider {
                outcome.findings.push(Finding {
                    target: host.clone(),
                    kind: FindingKind::Note,
                    message: format!(
                        "CNAME {host} -> {chain_str} (provider: {p}){chain_error_suffix}"
                    ),
                    data: None,
                });
            } else if let Some(err) = chain_error {
                // Chain was truncated by a transport error and nothing else was
                // reported for this host — record an explicit Note.
                outcome.findings.push(Finding {
                    target: host.clone(),
                    kind: FindingKind::Note,
                    message: format!("CNAME chain for {host} incomplete: {err}"),
                    data: None,
                });
            }
        } // per-host results in this batch

        if file_reader.is_none() {
            break;
        }
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== Summary ===".bold());
    crate::mprintln!("  dangling CNAMEs: {}", dangling);
    crate::mprintln!("  cloud-tagged:    {}", tagged);
    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Osint, "cname_chain", native);
