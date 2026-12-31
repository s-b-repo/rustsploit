//! DNS Subdomain Wordlist Brute-forcer
//!
//! Dictionary-based subdomain enumeration fed from the checksum-pinned
//! SecLists catalog (`subdomains-top5k` by default) via
//! [`crate::utils::wordlist::resolve`], so the operator gets broad coverage
//! with zero setup. Any catalog name or a path to a local wordlist also works.
//!
//! Unlike `subdomain_scanner` (small built-in list or an explicit file), this
//! module defaults to auto-resolving the curated 5,000-entry SecLists DNS
//! wordlist and streams it, so a multi-million-line custom list stays within
//! bounded memory.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_yes_no};
use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Wildcard suppression predicate (subset logic): a candidate is a wildcard
/// hit only when EVERY IP it resolved to is a known wildcard IP.
fn is_wildcard_subset(candidate_ips: &[String], wildcard_union: &[String]) -> bool {
    !candidate_ips.is_empty()
        && candidate_ips
            .iter()
            .all(|ip| wildcard_union.iter().any(|w| w == ip))
}

/// Union of all wildcard probe answer sets (round-robin DNS varies per query).
fn wildcard_union(hits: &[Vec<String>]) -> Vec<String> {
    let mut union: Vec<String> = Vec::new();
    for set in hits {
        for ip in set {
            if !union.contains(ip) {
                union.push(ip.clone());
            }
        }
    }
    union
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "DNS Subdomain Wordlist Brute-forcer".into(),
        description: "Dictionary-based subdomain enumeration fed from the checksum-pinned \
            SecLists catalog (default 'subdomains-top5k', ~5,000 entries) or any catalog \
            name / local wordlist path. Streams the wordlist and resolves each candidate \
            via concurrent async DNS lookups, with wildcard-DNS detection to suppress \
            false positives."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS".into(),
            "https://owasp.org/www-community/attacks/Subdomain_Enumeration".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

const DEFAULT_WORDLIST: &str = "subdomains-top5k";
const BATCH_SIZE: usize = 100_000;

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
        "║   DNS Subdomain Wordlist Brute-forcer                        ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   SecLists-catalog-fed subdomain discovery via DNS           ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

#[derive(Debug, Clone)]
struct SubdomainResult {
    subdomain: String,
    ips: Vec<String>,
}

impl std::fmt::Display for SubdomainResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} -> {}", self.subdomain, self.ips.join(", "))
    }
}

/// Resolve a hostname to the set of IP addresses it points at.
async fn resolve_subdomain(fqdn: &str, timeout_dur: Duration) -> Option<Vec<String>> {
    let lookup_addr = crate::utils::network::format_host_port(fqdn, 80);
    match timeout(timeout_dur, tokio::net::lookup_host(&lookup_addr)).await {
        Ok(Ok(addrs)) => {
            let mut ips: Vec<String> = addrs
                .map(|a| a.ip().to_string())
                .collect::<std::collections::HashSet<_>>()
                .into_iter()
                .collect();
            if ips.is_empty() {
                None
            } else {
                ips.sort();
                Some(ips)
            }
        }
        Ok(Err(e)) => {
            tracing::trace!("DNS lookup failed for {}: {}", fqdn, e);
            None
        }
        Err(e) => {
            tracing::trace!("DNS lookup timed out for {}: {}", fqdn, e);
            None
        }
    }
}

struct ScanState {
    results: Arc<tokio::sync::Mutex<Vec<SubdomainResult>>>,
    tested: Arc<AtomicU64>,
    found: Arc<AtomicU64>,
    semaphore: Arc<Semaphore>,
    cancel: tokio_util::sync::CancellationToken,
}

/// Resolve one batch of candidate labels against `domain`, honouring the
/// concurrency limit, cancellation, and the wildcard filter.
async fn scan_batch(
    ctx: &ModuleCtx,
    batch: Vec<String>,
    domain: &str,
    timeout_dur: Duration,
    wildcard_filter: Option<Vec<String>>,
    state: &ScanState,
) {
    let ScanState {
        results,
        tested,
        found,
        semaphore,
        cancel,
    } = state;
    let mut handles = Vec::with_capacity(batch.len());
    for sub in batch {
        if cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        // Acquire the permit BEFORE spawning so a huge batch does not
        // materialize one task struct per line up front.
        let permit = match Arc::clone(semaphore).acquire_owned().await {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("semaphore closed: {e}");
                break;
            }
        };
        ctx.rate_limit(domain).await;
        let domain = domain.to_string();
        let results = Arc::clone(results);
        let tested = Arc::clone(tested);
        let found = Arc::clone(found);
        let wf = wildcard_filter.clone();
        let cancel_task = cancel.clone();

        handles.push(tokio::spawn(async move {
            let permit = permit;
            if cancel_task.is_cancelled() || crate::context::is_cancelled() {
                drop(permit);
                return;
            }
            let fqdn = format!("{}.{}", sub, domain);

            if let Some(ips) = resolve_subdomain(&fqdn, timeout_dur).await {
                if let Some(ref wildcard_ips) = wf
                    && is_wildcard_subset(&ips, wildcard_ips)
                {
                    tested.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                crate::mprintln!("{}", format!("[+] {} -> {}", fqdn, ips.join(", ")).green());
                found.fetch_add(1, Ordering::Relaxed);
                crate::events::emit(crate::events::ModuleEvent::HostUp { host: fqdn.clone() });
                results.lock().await.push(SubdomainResult {
                    subdomain: fqdn,
                    ips,
                });
            }

            let done = tested.fetch_add(1, Ordering::Relaxed) + 1;
            if done % 100 == 0 && !crate::utils::is_batch_mode() {
                crate::mprint!(
                    "\r{} {} tested, {} found    ",
                    "[Progress]".cyan(),
                    done,
                    found.load(Ordering::Relaxed).to_string().green()
                );
                if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
                    crate::meprintln!("[!] Flush failed: {}", e);
                }
            }

            // Hold the acquired permit for the whole lookup, then release the
            // concurrency slot (earlier returns release it at scope exit).
            drop(permit);
        }));
    }
    for h in handles {
        if let Err(e) = h.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    display_banner();

    // Clean domain: strip protocol, userinfo, path, port, brackets, trailing dot.
    let domain = crate::utils::sanitize::sanitize_host(target)
        .trim_end_matches('.')
        .to_string();

    crate::mprintln!("{}", format!("[*] Target domain: {}", domain).cyan());

    let wordlist_choice = cfg_prompt_default(
        "wordlist",
        "Wordlist (SecLists catalog name or path to a file)",
        DEFAULT_WORDLIST,
    )
    .await?;
    let concurrency: usize = cfg_prompt_int_range("concurrency", "Concurrent lookups", 50, 1, 500)
        .await?
        .try_into()
        .context("concurrency value out of range")?;
    let timeout_secs: u64 =
        cfg_prompt_int_range("timeout", "DNS timeout per lookup (seconds)", 5, 1, 300)
            .await?
            .try_into()
            .context("timeout value out of range")?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;
    let output_path = if save_results {
        let default_file = format!(
            "subdomains_{}.txt",
            domain.replace(['.', ':', '/', '[', ']', '\\'], "_")
        );
        Some(
            crate::utils::cfg_prompt_output_file("output_file", "Output file", &default_file)
                .await?,
        )
    } else {
        None
    };

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    if domain.is_empty() || !domain.contains('.') || domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(anyhow!(
            "Invalid domain: '{}'. Provide a domain like 'example.com'",
            target
        ));
    }

    let timeout_dur = Duration::from_secs(timeout_secs);

    // A known catalog name is downloaded + checksum-verified; anything else is
    // treated as a path to a local wordlist file.
    let is_catalog = crate::utils::wordlist::catalogue()
        .iter()
        .any(|n| *n == wordlist_choice.as_str());
    let wordlist_path = if is_catalog {
        crate::mprintln!(
            "{}",
            format!(
                "[*] Resolving catalog wordlist '{}' (download + checksum if needed)...",
                wordlist_choice
            )
            .cyan()
        );
        crate::utils::wordlist::resolve(&wordlist_choice)
            .await
            .with_context(|| format!("resolving catalog wordlist '{}'", wordlist_choice))?
    } else {
        let p = std::path::PathBuf::from(&wordlist_choice);
        if !tokio::fs::try_exists(&p).await.unwrap_or(false) {
            return Err(anyhow!(
                "Wordlist '{}' is neither a known catalog name ({}) nor an existing file path",
                wordlist_choice,
                crate::utils::wordlist::catalogue().join(", ")
            ));
        }
        p
    };

    let wordlist_display = wordlist_path.display().to_string();
    crate::mprintln!("{}", format!("[*] Wordlist: {}", wordlist_display).dimmed());
    crate::mprintln!(
        "{}",
        format!(
            "[*] Concurrency: {}, Timeout: {}s",
            concurrency, timeout_secs
        )
        .dimmed()
    );

    // Wildcard detection: random labels that should never exist. If they
    // resolve, the zone has wildcard DNS and raw hits are meaningless.
    let mut wildcard_hits: Vec<Vec<String>> = Vec::new();
    for i in 0..3u32 {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&domain).await;
        let probe = format!("zq7x4k{}v{}.{}", rand::random::<u32>(), i, domain);
        if let Some(ips) = resolve_subdomain(&probe, timeout_dur).await {
            wildcard_hits.push(ips);
        }
    }
    // Union-of-probes filter (see subdomain_scanner): engage on >=1 resolving
    // random probe, suppress by subset, never by exact-set equality.
    let wildcard_filter: Option<Vec<String>> = if wildcard_hits.is_empty() {
        crate::mprintln!("{}", "[+] No wildcard DNS detected".green());
        None
    } else {
        let union = wildcard_union(&wildcard_hits);
        if wildcard_hits.len() >= 2 {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] WILDCARD DNS DETECTED — *.{} resolves to {} ({}/3 probes). Filtering subset matches.",
                    domain,
                    union.join(", "),
                    wildcard_hits.len()
                )
                .yellow()
                .bold()
            );
        } else {
            crate::mprintln!(
                "{}",
                format!(
                    "[?] Possible wildcard DNS — 1/3 probes resolved for *.{} -> {}. Filtering subset matches only.",
                    domain,
                    union.join(", ")
                )
                .yellow()
            );
        }
        Some(union)
    };

    crate::mprintln!();
    crate::mprintln!("{}", "[*] Starting enumeration...".bold());

    let state = ScanState {
        results: Arc::new(tokio::sync::Mutex::new(Vec::<SubdomainResult>::new())),
        tested: Arc::new(AtomicU64::new(0)),
        found: Arc::new(AtomicU64::new(0)),
        semaphore: Arc::new(Semaphore::new(concurrency.clamp(1, Semaphore::MAX_PERMITS))),
        cancel: ctx.cancel.clone(),
    };

    // Stream the wordlist in batches on a blocking thread so memory stays
    // bounded regardless of file size; scan each batch on the async side.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<String>>(2);
    let read_path = wordlist_display.clone();
    let cancel_reader = ctx.cancel.clone();
    let reader_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
        crate::utils::load_lines_batched(&read_path, BATCH_SIZE, |raw_batch| {
            if cancel_reader.is_cancelled() || crate::context::is_cancelled() {
                return;
            }
            let cleaned: Vec<String> = raw_batch
                .into_iter()
                .map(|l| l.trim().trim_matches('.').to_lowercase())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            if !cleaned.is_empty()
                && let Err(e) = tx.blocking_send(cleaned)
                && !cancel_reader.is_cancelled()
                && !crate::context::is_cancelled()
            {
                crate::meprintln!("[!] Channel send failed: {}", e);
            }
        })
    });

    let mut batch_idx = 0usize;
    while let Some(batch) = rx.recv().await {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        batch_idx += 1;
        if batch_idx > 1 {
            crate::mprintln!(
                "{}",
                format!("[*] Batch {}: {} entries", batch_idx, batch.len()).dimmed()
            );
        }
        scan_batch(
            ctx,
            batch,
            &domain,
            timeout_dur,
            wildcard_filter.clone(),
            &state,
        )
        .await;
    }
    drop(rx);

    match reader_handle.await {
        Ok(Ok(total_lines)) => crate::mprintln!(
            "{}",
            format!("[*] Processed {} wordlist entries", total_lines).dimmed()
        ),
        Ok(Err(e)) => crate::meprintln!("[!] Wordlist read error: {}", e),
        Err(e) => crate::meprintln!("[!] Wordlist reader task panicked: {}", e),
    }

    crate::mprintln!(); // clear progress line

    let results = state.results.lock().await;
    let found_count = results.len();
    let total = state.tested.load(Ordering::Relaxed);

    crate::mprintln!();
    crate::mprintln!("{}", "=== Enumeration Summary ===".bold());
    crate::mprintln!("  Domain:            {}", domain);
    crate::mprintln!("  Candidates tested: {}", total);
    crate::mprintln!(
        "  Found:             {}",
        if found_count > 0 {
            found_count.to_string().green().bold().to_string()
        } else {
            "0".dimmed().to_string()
        }
    );

    let mut outcome = ModuleOutcome::ok();

    if !results.is_empty() {
        crate::mprintln!();
        crate::mprintln!("{}", "Found subdomains:".bold());
        for r in results.iter() {
            crate::mprintln!("  {} -> {}", r.subdomain.green(), r.ips.join(", "));
            outcome = outcome.with(Finding {
                target: r.subdomain.clone(),
                kind: FindingKind::Note,
                message: format!(
                    "Subdomain discovered: {} -> {}",
                    r.subdomain,
                    r.ips.join(", ")
                ),
                data: Some(serde_json::json!({
                    "subdomain": r.subdomain,
                    "ips": r.ips,
                    "domain": domain,
                    "wordlist": wordlist_display,
                })),
            });
        }
    }

    if let Some(ref output_path) = output_path
        && !results.is_empty()
    {
        let content = results
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        tokio::fs::write(
            output_path,
            format!("Subdomain Enumeration - {}\n\n{}", domain, content),
        )
        .await
        .with_context(|| format!("Failed to write results to {}", output_path))?;
        if let Err(e) =
            crate::utils::privilege::set_secure_permissions_async(output_path, 0o600).await
        {
            crate::meprintln!("[!] Failed to set file permissions: {}", e);
        }
        crate::mprintln!(
            "{}",
            format!("[+] Results saved to '{}'", output_path).green()
        );
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "subdomain_wordlist",
    native
);
