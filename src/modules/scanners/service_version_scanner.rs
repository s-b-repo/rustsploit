use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::cfg_prompt_int_range;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Service Version Scanner".into(),
        description: "Enhanced service detection with version fingerprinting using \
            Recog banner matching and heuristic version extraction."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://github.com/rapid7/recog".into()],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: None,
    }
}

const COMMON_SERVICE_PORTS: &[(u16, &str)] = &[
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (80, "http"),
    (110, "pop3"),
    (143, "imap"),
    (443, "https"),
    (993, "imaps"),
    (995, "pop3s"),
    (3306, "mysql"),
    (5432, "postgresql"),
    (6379, "redis"),
    (27017, "mongodb"),
    (8080, "http"),
];

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    let timeout_secs_raw = cfg_prompt_int_range("timeout", "Timeout (seconds)", 5, 1, 15).await?;
    let timeout = Duration::from_secs(u64::try_from(timeout_secs_raw).context("invalid timeout")?);
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let mut outcome = ModuleOutcome::ok();

    crate::mprintln!(
        "{}",
        format!("[*] Service Version Scanner: {}", target)
            .cyan()
            .bold()
    );

    for (port, service) in COMMON_SERVICE_PORTS {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;

        let addr_str = crate::utils::network::format_host_port(target, *port);
        let mut stream = match crate::utils::network::tcp_connect_str(&addr_str, timeout).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("connect '{}' failed: {}", addr_str, e);
                continue;
            }
        };

        let mut buf = [0u8; 512];
        use tokio::io::AsyncReadExt;
        match tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                let Some(slice) = buf.get(..n) else {
                    continue;
                };
                let raw_banner = String::from_utf8_lossy(slice);
                let banner = crate::utils::sanitize::scrub_stored_text(raw_banner.trim());
                if !banner.is_empty() {
                    let fingerprint = crate::utils::recog::match_banner(service, &banner);
                    let version_raw = if fingerprint.matched {
                        let product = fingerprint.product().unwrap_or(service);
                        let ver = fingerprint.get("service.version").unwrap_or("");
                        format!("{} {}", product, ver).trim().to_string()
                    } else {
                        format!("detected {}", service)
                    };
                    let version = crate::utils::sanitize::scrub_stored_text(&version_raw);

                    crate::mprintln!(
                        "{}",
                        format!(
                            "[+] {}/{} — {}",
                            addr_str,
                            service,
                            banner.chars().take(80).collect::<String>()
                        )
                        .green()
                    );
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Banner,
                        message: format!("{} {} — {}", addr_str, service, version),
                        data: Some(serde_json::json!({
                            "host": target,
                            "port": port,
                            "service": service,
                            "banner": banner
                        })),
                    });
                }
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::trace!("read from '{}' failed: {}", addr_str, e);
            }
            Err(e) => {
                tracing::trace!("read from '{}' timed out: {}", addr_str, e);
            }
        }
    }
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "service_version_scanner",
    native
);
