use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use suppaftp::async_native_tls::TlsConnector;
use suppaftp::tokio::{AsyncFtpStream, AsyncNativeTlsConnector, AsyncNativeTlsFtpStream};
use tokio::time::{Duration, timeout};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::cfg_prompt_yes_no;

const DEFAULT_TIMEOUT_SECS: u64 = 5;

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "FTP Anonymous Login Checker".to_string(),
        description: "Checks for anonymous FTP access on targets. Supports plain FTP and FTPS, IPv4/IPv6, and mass scanning (hose mode).".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: Some(21),
    }
}

/// Report a successful LIST (shared by the plain-FTP and FTPS paths, which
/// used to carry two copies of this block).
fn report_entries(entries: &[String], verbose: bool) {
    crate::mprintln!(
        "{}",
        "[+] LIST command successful - Read Access Confirmed".green()
    );
    if verbose {
        crate::mprintln!(
            "{}",
            format!("[VERBOSE] LIST returned {} entries", entries.len()).dimmed()
        );
        for entry in entries.iter().take(20) {
            let clean = crate::utils::sanitize::scrub_stored_text(entry);
            crate::mprintln!("{}", format!("[VERBOSE]   {}", clean).dimmed());
        }
        if entries.len() > 20 {
            crate::mprintln!(
                "{}",
                format!(
                    "[VERBOSE]   ... and {} more entries",
                    entries.len().saturating_sub(20)
                )
                .dimmed()
            );
        }
    }
}

/// Persist the anonymous credential and build its finding (shared by both
/// transports). Stores exactly what was sent on the wire ("anonymous").
async fn anon_finding(domain: &str, port: u16, tls: bool) -> Finding {
    if crate::cred_store::store_credential(crate::cred_store::NewCred {
        host: domain,
        port,
        service: "ftp",
        username: "anonymous",
        secret: "anonymous",
        cred_type: crate::cred_store::CredType::Password,
        source_module: "creds/generic/ftp_anonymous",
    })
    .await
    .is_none()
    {
        crate::meprintln!("[!] Failed to store credential");
    }
    let proto = if tls { "FTPS" } else { "FTP" };
    let host_port = crate::utils::network::format_host_port(domain, port);
    Finding {
        target: domain.to_string(),
        kind: FindingKind::Credential,
        message: format!("{} anonymous login at {}", proto, host_port),
        data: Some(serde_json::json!({
            "service": "ftp", "host": domain, "port": port,
            "username": "anonymous", "password": "anonymous",
            "tls": tls,
        })),
    }
}

/// Anonymous FTP/FTPS login test with IPv6 support
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("ftp_anonymous requires a single-host target")?;
    let mut outcome = ModuleOutcome::ok();

    // --- Standard Single Target Logic ---
    let verbose = cfg_prompt_yes_no("verbose", "Verbose output?", false).await?;
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(outcome);
    }

    // Resolve the host/port once via the shared creds resolver: honour
    // per-request/`setg port` and a `host:port` target (the old code
    // hardcoded 21 and split the target by naive `:`/`]` peeling, which
    // reduced a bare IPv6 literal like `::1` to an EMPTY host — the
    // credential then landed in the store under host "" and in a finding
    // with an empty target). parse_host_port brackets IPv6 correctly, and
    // format_host_port formats the PARSED host (the old format_addr was fed
    // the raw target string, mishandling already-ported targets).
    let (host, port) = crate::utils::creds_helper::parse_host_port(
        target,
        crate::utils::creds_helper::effective_port(21),
    )?;
    let addr = crate::utils::network::format_host_port(&host, port);
    let domain = host.as_str();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());
    crate::mprintln!(
        "{}",
        format!("[*] Connecting to FTP service on {}...", addr).cyan()
    );
    crate::mprintln!();

    // 1. Try plain FTP first
    if verbose {
        crate::mprintln!(
            "{}",
            format!("[VERBOSE] Attempting plain FTP connection to {}...", addr).dimmed()
        );
    }
    let tcp_result = timeout(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        crate::utils::network::tcp_connect_str(&addr, Duration::from_secs(DEFAULT_TIMEOUT_SECS)),
    )
    .await;
    match tcp_result {
        Ok(Ok(tcp_stream)) => {
            match timeout(
                Duration::from_secs(DEFAULT_TIMEOUT_SECS),
                AsyncFtpStream::connect_with_stream(tcp_stream),
            )
            .await
            {
                Ok(Ok(mut ftp)) => {
                    if verbose {
                        crate::mprintln!(
                            "{}",
                            format!("[VERBOSE] FTP connection established to {}", addr).dimmed()
                        );
                        crate::mprintln!(
                            "{}",
                            "[VERBOSE] Sending USER anonymous / PASS anonymous ...".dimmed()
                        );
                    }
                    let login_res = timeout(
                        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
                        ftp.login("anonymous", "anonymous"),
                    )
                    .await;
                    match login_res {
                        Ok(Ok(())) => {
                            crate::mprintln!(
                                "{}",
                                "[+] Anonymous login successful (FTP)".green().bold()
                            );
                            match timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS), ftp.list(None))
                                .await
                            {
                                Ok(Ok(entries)) => report_entries(&entries, verbose),
                                Ok(Err(e)) => crate::mprintln!(
                                    "{}",
                                    format!("[-] Login worked but LIST failed: {}", e).yellow()
                                ),
                                Err(e) => crate::mprintln!(
                                    "{}",
                                    format!("[-] Login worked but LIST timed out: {}", e).yellow()
                                ),
                            }
                            outcome
                                .findings
                                .push(anon_finding(domain, port, false).await);
                            if let Err(e) = ftp.quit().await {
                                crate::meprintln!("[!] FTP quit failed: {}", e);
                            }
                            return Ok(outcome);
                        }
                        Ok(Err(e)) => {
                            if e.to_string().contains("530") {
                                crate::mprintln!(
                                    "{}",
                                    "[-] Anonymous login rejected (FTP)".yellow()
                                );
                                if verbose {
                                    crate::mprintln!(
                                        "{}",
                                        format!("[VERBOSE] Server response: {}", e).dimmed()
                                    );
                                }
                                if let Err(e) = ftp.quit().await {
                                    tracing::debug!("FTP quit failed: {e}");
                                }
                                return Ok(outcome);
                            } else if e.to_string().contains("550 SSL") {
                                crate::mprintln!(
                                    "{}",
                                    "[*] FTP server requires TLS — upgrading to FTPS...".cyan()
                                );
                                if verbose {
                                    crate::mprintln!(
                                        "{}",
                                        format!("[VERBOSE] SSL required response: {}", e).dimmed()
                                    );
                                }
                            } else {
                                return Err(anyhow!("FTP error: {}", e));
                            }
                        }
                        Err(e) => return Err(anyhow!("FTP login timed out: {e}")),
                    }
                }
                Ok(Err(e)) => {
                    crate::mprintln!("{}", format!("[!] FTP handshake error: {}", e).red());
                    if verbose {
                        crate::mprintln!(
                            "{}",
                            format!("[VERBOSE] FTP handshake error details: {:?}", e).dimmed()
                        );
                    }
                }
                Err(e) => {
                    tracing::debug!("FTP handshake timeout: {e}");
                    crate::mprintln!("{}", "[-] FTP handshake timed out".yellow());
                }
            }
        }
        Ok(Err(e)) => {
            crate::mprintln!("{}", format!("[!] FTP connection error: {}", e).red());
            if verbose {
                crate::mprintln!(
                    "{}",
                    format!("[VERBOSE] Connection error details: {:?}", e).dimmed()
                );
            }
        }
        Err(e) => {
            tracing::debug!("timeout: {e}");
            crate::mprintln!("{}", "[-] FTP connection timed out".yellow());
            if verbose {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[VERBOSE] Timeout after {}s connecting to {}",
                        DEFAULT_TIMEOUT_SECS, addr
                    )
                    .dimmed()
                );
            }
        }
    }

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    // 2. Fallback to FTPS
    crate::mprintln!("{}", "[*] Attempting FTPS connection...".cyan());
    if verbose {
        crate::mprintln!(
            "{}",
            format!("[VERBOSE] Initiating TLS connection to {}...", addr).dimmed()
        );
    }

    let tcp_stream = timeout(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        crate::utils::network::tcp_connect_str(&addr, Duration::from_secs(DEFAULT_TIMEOUT_SECS)),
    )
    .await
    .map_err(|e| anyhow!("FTPS connection timed out: {e}"))?
    .context("FTPS TCP connect failed")?;

    let ftp_plain = timeout(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        AsyncNativeTlsFtpStream::connect_with_stream(tcp_stream),
    )
    .await
    .map_err(|e| anyhow!("FTPS FTP handshake timed out: {e}"))?
    .context("FTPS FTP handshake failed")?;

    if verbose {
        crate::mprintln!(
            "{}",
            "[VERBOSE] FTPS TCP connection established, performing TLS upgrade...".dimmed()
        );
    }

    let connector = AsyncNativeTlsConnector::from(
        TlsConnector::new()
            .danger_accept_invalid_certs(!crate::utils::network::get_global_strict_tls())
            .danger_accept_invalid_hostnames(true),
    );

    let mut ftps = timeout(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        ftp_plain.into_secure(connector, domain),
    )
    .await
    .map_err(|e| anyhow!("FTPS TLS upgrade timed out: {e}"))?
    .context("FTPS TLS upgrade failed")?;

    if verbose {
        crate::mprintln!(
            "{}",
            "[VERBOSE] TLS handshake complete, sending anonymous credentials...".dimmed()
        );
    }

    match timeout(
        Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        ftps.login("anonymous", "anonymous"),
    )
    .await
    .map_err(|e| anyhow!("FTPS login timed out: {e}"))?
    {
        Ok(()) => {
            crate::mprintln!("{}", "[+] Anonymous login successful (FTPS)".green().bold());
            match timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS), ftps.list(None)).await {
                Ok(Ok(entries)) => report_entries(&entries, verbose),
                Ok(Err(e)) => crate::mprintln!(
                    "{}",
                    format!("[-] Login worked but LIST failed: {}", e).yellow()
                ),
                Err(e) => crate::mprintln!(
                    "{}",
                    format!("[-] Login worked but LIST timed out: {}", e).yellow()
                ),
            }
            outcome
                .findings
                .push(anon_finding(domain, port, true).await);
            if let Err(e) = ftps.quit().await {
                crate::meprintln!("[!] FTP quit failed: {}", e);
            }
        }
        Err(e) if e.to_string().contains("530") => {
            crate::mprintln!("{}", "[-] Anonymous login rejected (FTPS)".yellow());
            if verbose {
                crate::mprintln!("{}", format!("[VERBOSE] FTPS rejection: {}", e).dimmed());
            }
        }
        Err(e) => return Err(anyhow!("FTPS login error: {}", e)),
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/ftp_anonymous",
    native
);
