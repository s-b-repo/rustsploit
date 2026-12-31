//! DNS Subdomain Enumeration Scanner
//!
//! Brute-forces subdomains using a built-in or custom wordlist and
//! resolves each via DNS A/AAAA lookup.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no,
};
use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Wildcard suppression predicate (subset logic): a candidate is a wildcard
/// hit only when EVERY IP it resolved to is a known wildcard IP. Exact-set
/// equality leaked round-robin wildcard answers; suppressing on any overlap
/// hid genuine hosts sharing an edge IP. Subset is the safe middle ground.
fn is_wildcard_subset(candidate_ips: &[String], wildcard_union: &[String]) -> bool {
    !candidate_ips.is_empty()
        && candidate_ips
            .iter()
            .all(|ip| wildcard_union.iter().any(|w| w == ip))
}

/// Union of all wildcard probe answer sets (round-robin DNS returns a
/// different slice per query, so no single probe's set is authoritative).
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
        name: "DNS Subdomain Enumerator".into(),
        description: "Brute-forces subdomains of a target domain using DNS resolution. \
            Supports built-in wordlist or custom wordlist file. Uses concurrent \
            asynchronous DNS lookups for fast enumeration."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://book.hacktricks.wiki/en/generic-hacking/pentesting-network/pentesting-dns.html".into(),
            "https://owasp.org/www-community/attacks/Subdomain_Enumeration".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

const DEFAULT_SUBDOMAINS: &[&str] = &[
    "www",
    "mail",
    "ftp",
    "admin",
    "dev",
    "staging",
    "test",
    "api",
    "app",
    "blog",
    "cdn",
    "cloud",
    "db",
    "demo",
    "docs",
    "git",
    "jenkins",
    "jira",
    "lab",
    "login",
    "m",
    "ns1",
    "ns2",
    "portal",
    "proxy",
    "remote",
    "shop",
    "smtp",
    "ssh",
    "vpn",
    "webmail",
    "wiki",
    "beta",
    "ci",
    "crm",
    "dashboard",
    "exchange",
    "forum",
    "gateway",
    "grafana",
    "help",
    "hr",
    "internal",
    "intranet",
    "ldap",
    "monitoring",
    "mx",
    "mysql",
    "nagios",
    "office",
    "ops",
    "pma",
    "pop",
    "pop3",
    "preview",
    "prod",
    "rdp",
    "sentry",
    "sftp",
    "sip",
    "stage",
    "status",
    "support",
    "syslog",
    "vault",
    "web",
    "zabbix",
];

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
        "║   DNS Subdomain Enumerator                                   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Brute-force subdomain discovery via DNS resolution         ║".cyan()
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

fn format_mb(bytes: u64) -> String {
    let tenths = bytes.saturating_mul(10) / (1024 * 1024);
    format!("{}.{}", tenths / 10, tenths % 10)
}

/// Resolve a hostname and return all IP addresses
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

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    display_banner();

    // Clean domain: strip protocol, userinfo, paths, ports, brackets, trailing dot
    let domain = crate::utils::sanitize::sanitize_host(target)
        .trim_end_matches('.')
        .to_string();

    crate::mprintln!("{}", format!("[*] Target domain: {}", domain).cyan());

    let wordlist_choice =
        cfg_prompt_default("wordlist", "Wordlist (built-in / path to file)", "built-in").await?;
    let concurrency: usize = cfg_prompt_int_range("concurrency", "Concurrent lookups", 20, 1, 200)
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
        Some(cfg_prompt_output_file("output_file", "Output file", &default_file).await?)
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

    // Decide between in-memory load and streaming-batched load.
    // Wordlists <= STREAM_THRESHOLD load fully (cheap, simple); larger wordlists
    // stream in BATCH_SIZE-line batches so memory usage stays bounded.
    const STREAM_THRESHOLD: u64 = 10 * 1024 * 1024;
    const BATCH_SIZE: usize = 100_000;

    enum WordlistSource {
        InMemory(Vec<String>),
        Streaming { path: String, size: u64 },
    }

    let source = if wordlist_choice == "built-in" || wordlist_choice.is_empty() {
        WordlistSource::InMemory(DEFAULT_SUBDOMAINS.iter().map(|s| s.to_string()).collect())
    } else {
        let meta = tokio::fs::metadata(&wordlist_choice)
            .await
            .with_context(|| format!("Cannot stat wordlist: {}", wordlist_choice))?;
        if meta.len() > STREAM_THRESHOLD {
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Large wordlist detected ({} MB) — streaming in batches of {}",
                    format_mb(meta.len()),
                    BATCH_SIZE
                )
                .cyan()
            );
            WordlistSource::Streaming {
                path: wordlist_choice.clone(),
                size: meta.len(),
            }
        } else {
            let content = tokio::fs::read_to_string(&wordlist_choice)
                .await
                .with_context(|| format!("Failed to read wordlist: {}", wordlist_choice))?;
            let v: Vec<String> = content
                .lines()
                .map(|l| l.trim().trim_matches('.').to_lowercase())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            WordlistSource::InMemory(v)
        }
    };

    match &source {
        WordlistSource::InMemory(v) => {
            crate::mprintln!(
                "{}",
                format!("[*] Loaded {} subdomains to test", v.len()).cyan()
            );
        }
        WordlistSource::Streaming { size, .. } => {
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Streaming wordlist ({} MB, total unknown until processed)",
                    format_mb(*size)
                )
                .cyan()
            );
        }
    }
    crate::mprintln!(
        "{}",
        format!(
            "[*] Concurrency: {}, Timeout: {}s",
            concurrency, timeout_secs
        )
        .dimmed()
    );

    // Wildcard detection: test multiple random non-existent subdomains to reduce false negatives
    let mut wildcard_hits: Vec<Vec<String>> = Vec::new();
    for i in 0..3u32 {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&domain).await;
        let probe = format!("xz9q7k{}r{}.{}", rand::random::<u32>(), i, domain);
        if let Some(ips) = resolve_subdomain(&probe, timeout_dur).await {
            wildcard_hits.push(ips);
        }
    }
    // Union every probe's answers: round-robin wildcard DNS returns varying
    // slices per query. Even ONE random label resolving proves a wildcard
    // (labels carry ~32 bits of entropy), so filtering engages from the
    // first hit — but suppression is subset-only, so genuine hosts that
    // merely share a wildcard IP survive. >=2 hits = confirmed wildcard.
    let wildcard_filter: Option<Vec<String>> = if wildcard_hits.is_empty() {
        crate::mprintln!("{}", "[+] No wildcard DNS detected".green());
        None
    } else {
        let union = wildcard_union(&wildcard_hits);
        if wildcard_hits.len() >= 2 {
            crate::mprintln!("{}", format!(
                "[!] WILDCARD DNS DETECTED — *.{} resolves to {} ({}/3 probes matched). Filtering subset matches.",
                domain, union.join(", "), wildcard_hits.len()
            ).yellow().bold());
        } else {
            crate::mprintln!("{}", format!(
                "[?] Possible wildcard DNS — 1/3 probes resolved for *.{} -> {}. Filtering subset matches only.",
                domain, union.join(", ")
            ).yellow());
        }
        Some(union)
    };

    crate::mprintln!();
    crate::mprintln!("{}", "[*] Starting enumeration...".bold());

    let results = Arc::new(tokio::sync::Mutex::new(Vec::<SubdomainResult>::new()));
    let tested = Arc::new(AtomicU64::new(0));
    let found = Arc::new(AtomicU64::new(0));
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let wf_outer = wildcard_filter.clone();

    struct ScanState {
        results: Arc<tokio::sync::Mutex<Vec<SubdomainResult>>>,
        tested: Arc<AtomicU64>,
        found: Arc<AtomicU64>,
        semaphore: Arc<Semaphore>,
        cancel: tokio_util::sync::CancellationToken,
    }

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
            // Acquire the permit BEFORE tokio::spawn so that a 100k-line batch
            // doesn't materialize 100k task structs at once.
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
                        drop(permit);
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
                drop(permit);

                let done = tested.fetch_add(1, Ordering::Relaxed) + 1;
                if done % 50 == 0 && !crate::utils::is_batch_mode() {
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
            }));
        }
        for h in handles {
            if let Err(e) = h.await {
                crate::meprintln!("[!] Task join failed: {}", e);
            }
        }
    }

    let scan_state = ScanState {
        results: Arc::clone(&results),
        tested: Arc::clone(&tested),
        found: Arc::clone(&found),
        semaphore: Arc::clone(&semaphore),
        cancel: ctx.cancel.clone(),
    };

    match source {
        WordlistSource::InMemory(batch) => {
            scan_batch(
                ctx,
                batch,
                &domain,
                timeout_dur,
                wf_outer.clone(),
                &scan_state,
            )
            .await;
        }
        WordlistSource::Streaming { path, size: _ } => {
            // Read batches on a blocking thread, send to async side via channel.
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<String>>(2);
            let read_path = path.clone();
            let cancel_reader = ctx.cancel.clone();
            let reader_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
                crate::utils::load_lines_batched(&read_path, BATCH_SIZE, |raw_batch| {
                    if cancel_reader.is_cancelled() || crate::context::is_cancelled() {
                        return;
                    }
                    // normalize per-line (lowercase, drop comments) on the reader thread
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
                crate::mprintln!(
                    "{}",
                    format!("[*] Batch {}: {} entries", batch_idx, batch.len()).cyan()
                );
                scan_batch(
                    ctx,
                    batch,
                    &domain,
                    timeout_dur,
                    wf_outer.clone(),
                    &scan_state,
                )
                .await;
            }
            drop(rx);

            match reader_handle.await {
                Ok(Ok(total_lines)) => {
                    crate::mprintln!(
                        "{}",
                        format!("[*] Streamed {} total lines from wordlist", total_lines).dimmed()
                    );
                }
                Ok(Err(e)) => crate::meprintln!("[!] Wordlist read error: {}", e),
                Err(e) => crate::meprintln!("[!] Wordlist reader task panicked: {}", e),
            }
        }
    }

    crate::mprintln!(); // Clear progress line

    let results = results.lock().await;
    let found_count = results.len();
    let total = tested.load(Ordering::Relaxed);

    // Summary
    crate::mprintln!();
    crate::mprintln!("{}", "=== Enumeration Summary ===".bold());
    crate::mprintln!("  Domain:           {}", domain);
    crate::mprintln!("  Subdomains tested: {}", total);
    crate::mprintln!(
        "  Found:            {}",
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
    "subdomain_scanner",
    native
);

#[cfg(test)]
mod tests {
    use super::{is_wildcard_subset, wildcard_union};

    #[test]
    fn wildcard_union_and_subset_logic() {
        let hits = vec![
            vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()],
            vec!["2.2.2.2".to_string(), "3.3.3.3".to_string()],
        ];
        let union = wildcard_union(&hits);
        assert_eq!(union.len(), 3); // audit-allow: test
        // Round-robin slice (subset) suppressed; genuine extra IP kept.
        assert!(is_wildcard_subset(&["1.1.1.1".to_string()], &union)); // audit-allow: test
        let extra = ["1.1.1.1".to_string(), "9.9.9.9".to_string()];
        assert!(!is_wildcard_subset(&extra, &union)); // audit-allow: test
        assert!(!is_wildcard_subset(&[], &union)); // audit-allow: test
    }
}
