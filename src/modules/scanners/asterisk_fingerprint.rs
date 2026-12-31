//! Asterisk PBX fingerprint detector.
//!
//! Pulls the HTTPS Server header from the Asterisk built-in HTTP/WS interface
//! (default port 8089) and flags end-of-life branches (≤ 16). Asterisk 13.x
//! reached EOL on 2021-10-24; running it leaves the PBX without security
//! updates and exposes it to a long list of remote DoS / crash CVEs.
//!
//! Only fingerprinting — no exploit traffic is sent.

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_port, tcp_port_open};

const HTTP_TIMEOUT_SECS: i64 = 8;
const TCP_PROBE_TIMEOUT_SECS: u64 = 4;

const EOL_MAJOR_PREFIXES: &[&str] = &[
    "/1.", "/10.", "/11.", "/12.", "/13.", "/14.", "/15.", "/16.",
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
        "║   Asterisk PBX Fingerprint                                   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Identifies version + flags EOL branches (≤ 16)             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Asterisk PBX Fingerprint".to_string(),
        description: "Connects to the Asterisk built-in HTTPS interface (default 8089/tcp), reads \
                      the Server header, and flags EOL major branches (1.x through 16.x). \
                      Detection only — no exploit traffic, no DoS vectors."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://www.asterisk.org/downloads/asterisk/all-asterisk-versions/".to_string(),
            "https://www.cvedetails.com/vendor/4528/Asterisk.html".to_string(),
            "https://wiki.asterisk.org/wiki/display/AST/Asterisk+Version+Numbers".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    let mut outcome = ModuleOutcome::ok();
    let host = crate::utils::sanitize::sanitize_host(target);

    let asterisk_host_input =
        cfg_prompt_default("asterisk_host", "Asterisk host (blank = use target)", "").await?;
    let host = if asterisk_host_input.trim().is_empty() {
        host
    } else {
        crate::utils::sanitize::sanitize_host(asterisk_host_input.trim())
    };

    let port = cfg_prompt_port("port", "Asterisk HTTP/WS port", 8089).await?;
    let timeout_raw = cfg_prompt_int_range(
        "timeout",
        "HTTPS timeout (seconds)",
        HTTP_TIMEOUT_SECS,
        2,
        60,
    )
    .await?;
    if ctx.prompt_only {
        return Ok(outcome);
    }
    display_banner();
    let timeout_secs = u64::try_from(timeout_raw).unwrap_or(8);

    let host_port = crate::utils::network::format_host_port(&host, port);
    crate::mprintln!("{}", format!("[*] Target: {}", host_port).cyan());

    let ip = crate::utils::network::resolve_host_port_one(&host, port)
        .await
        .with_context(|| format!("Could not resolve {}", host))?
        .ip();
    if !tcp_port_open(ip, port, Duration::from_secs(TCP_PROBE_TIMEOUT_SECS)).await {
        crate::mprintln!("{}", format!("[-] {} closed/filtered", host_port).red());
        return Ok(outcome);
    }
    crate::mprintln!(
        "{}",
        format!("[+] {} reachable; pulling HTTPS banner...", host_port).cyan()
    );

    match fetch_server_header(&host, port, timeout_secs).await {
        Ok(server) => {
            let safe_server = crate::utils::sanitize::scrub_stored_text(&server);
            let s = safe_server.to_ascii_lowercase();
            if !s.contains("asterisk") {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[?] Server header is not Asterisk: '{}' — port may be reused",
                        safe_server
                    )
                    .yellow()
                );
            } else if is_eol_version(&safe_server) {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[!] EOL Asterisk fingerprint: {} — branch is no longer maintained",
                        safe_server
                    )
                    .red()
                    .bold()
                );
                outcome.findings.push(Finding {
                    target: host.clone(),
                    kind: FindingKind::Vulnerable,
                    message: format!("EOL Asterisk on {host_port}: {safe_server}"),
                    data: Some(serde_json::json!({"host": host, "port": port, "service": "asterisk-eol", "banner": safe_server})),
                });
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[+] Asterisk in supported branch: {}", safe_server).green()
                );
                outcome.findings.push(Finding {
                    target: host.clone(),
                    kind: FindingKind::Banner,
                    message: format!("Asterisk on {host_port}: {safe_server}"),
                    data: Some(serde_json::json!({"host": host, "port": port, "service": "asterisk", "banner": safe_server})),
                });
            }
        }
        Err(e) => {
            crate::meprintln!("{}", format!("[!] Banner pull failed: {}", e).red());
        }
    }
    Ok(outcome)
}

fn is_eol_version(server: &str) -> bool {
    EOL_MAJOR_PREFIXES.iter().any(|p| server.contains(p))
}

async fn fetch_server_header(host: &str, port: u16, timeout_secs: u64) -> Result<String> {
    let opts = crate::utils::network::HttpClientOpts::permissive();
    let timeout = Duration::from_secs(timeout_secs);
    let client = crate::utils::network::build_http_client_with(timeout, opts)
        .context("HTTPS client init failed")?;
    let url = format!(
        "{}/",
        crate::utils::sanitize::build_base_url("https", host, port)
    );
    let resp = tokio::time::timeout(timeout, client.get(&url).send())
        .await
        .map_err(|e| anyhow::anyhow!("GET {} timed out: {}", url, e))?
        .with_context(|| format!("GET {} failed", url))?;
    Ok(crate::utils::header_string(resp.headers(), "server"))
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "asterisk_fingerprint",
    native
);
