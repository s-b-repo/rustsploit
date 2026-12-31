use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_int_range};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "SSL/TLS Cipher Scan".into(),
        description: "TLS fingerprint and certificate scan using JARM + HTTP probe.".into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://github.com/salesforce/jarm".into()],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: Some(443),
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("requires single-host target")?;
    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Timeout (seconds)", 15, 5, 60).await?)
            .context("timeout out of range")?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let mut outcome = ModuleOutcome::ok();
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let timeout = Duration::from_secs(timeout_secs);
    let client = build_http_client(timeout).context("build http client")?;

    let (host, port) = crate::utils::creds_helper::parse_host_port(target, 443)?;
    let scheme = if target.trim().to_ascii_lowercase().starts_with("http://") {
        "http"
    } else {
        "https"
    };
    let base_url = crate::utils::sanitize::build_base_url(scheme, &host, port);
    let display_addr = crate::utils::network::format_host_port(&host, port);

    crate::mprintln!(
        "{}",
        format!("[*] SSL/TLS Scan: {}", display_addr).cyan().bold()
    );

    ctx.rate_limit(&host).await;
    match tokio::time::timeout(timeout, client.get(&base_url).send()).await {
        Ok(Ok(resp)) => {
            let raw_server = crate::utils::header_string(resp.headers(), "server");
            let clean_server = crate::utils::sanitize::scrub_stored_text(&raw_server);
            let server = if clean_server.is_empty() {
                "unknown"
            } else {
                clean_server.as_str()
            };
            crate::mprintln!("{}", format!("[+] Server: {}", server).green());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Banner,
                message: format!("TLS server: {} on {}", server, display_addr),
                data: Some(serde_json::json!({"host": host, "port": port, "server": server})),
            });
        }
        Ok(Err(e)) => {
            crate::meprintln!("[-] HTTPS probe failed: {:#}", e);
        }
        Err(elapsed) => {
            crate::meprintln!("[-] HTTPS probe timed out: {}", elapsed);
        }
    }

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    // JARM fingerprint
    ctx.rate_limit(&host).await;
    match crate::utils::tls_fingerprint::jarm_fingerprint(&host, port, timeout).await {
        Ok(jarm) => {
            crate::mprintln!("{}", format!("[+] JARM: {}", jarm.jarm).green());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Banner,
                message: format!("JARM: {} on {}", jarm.jarm, display_addr),
                data: Some(serde_json::json!({"host": host, "port": port, "jarm": jarm.jarm})),
            });
        }
        Err(e) => {
            crate::meprintln!("[-] JARM probe: {}", e);
        }
    }

    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "ssl_tls_cipher_enum",
    native
);
