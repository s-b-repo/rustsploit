//! cPanel / WHM / Webmail exposure detector.
//!
//! Probes the standard cPanel control-plane ports (2082/2083 cPanel,
//! 2086/2087 WHM, 2095/2096 Webmail) and the auxiliary admin ports
//! 8888/8889 for reachable HTTP(S) responses. A reachable management
//! interface — especially over plain HTTP or without IP allow-listing —
//! is a recurring high-impact finding (OWASP A05:2021).

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_int_range, cfg_prompt_yes_no};

const DEFAULT_TIMEOUT_SECS: i64 = 8;

const PANEL_PORTS: &[(u16, &str, bool)] = &[
    (2082, "cPanel (HTTP)", false),
    (2083, "cPanel (HTTPS)", true),
    (2086, "WHM (HTTP)", false),
    (2087, "WHM (HTTPS)", true),
    (2095, "Webmail (HTTP)", false),
    (2096, "Webmail (HTTPS)", true),
    (8888, "Admin/Backend (HTTP)", false),
    (8889, "Admin/Backend (HTTPS)", true),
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
        "║   cPanel / WHM / Webmail Exposure Detector                   ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Flags reachable hosting-control-plane interfaces           ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "cPanel / WHM / Webmail Exposure Detector".to_string(),
        description: "Probes the cPanel control-plane ports (2082/2083, 2086/2087, 2095/2096) \
                      plus 8888/8889 for reachable HTTP(S) endpoints. Reports each panel that \
                      responds, its Server header, and any redirect chain — useful for finding \
                      management interfaces exposed to the internet without IP allow-lists."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/".to_string(),
            "https://docs.cpanel.net/whm/cpanel-webmail-and-whm-ports/".to_string(),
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
        .context("cpanel_exposure requires a single-host target")?;

    let timeout_raw = cfg_prompt_int_range(
        "timeout",
        "Per-port HTTP timeout (seconds)",
        DEFAULT_TIMEOUT_SECS,
        2,
        60,
    )
    .await?;
    let timeout_secs = u64::try_from(timeout_raw.clamp(2, 60)).unwrap_or(8);
    let include_aux = cfg_prompt_yes_no(
        "include_aux_ports",
        "Probe 8888/8889 in addition to 2082-2096?",
        true,
    )
    .await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let host = crate::utils::sanitize::sanitize_host(target);
    if host.is_empty() {
        anyhow::bail!("cpanel_exposure: empty host after sanitizing '{}'", target);
    }

    display_banner();
    crate::mprintln!("{}", format!("[*] Target host: {}", host).cyan());

    let mut outcome = ModuleOutcome::ok();
    let client = build_http_client(Duration::from_secs(timeout_secs))
        .context("Failed to build HTTP client")?;

    let mut exposed = 0usize;
    crate::mprintln!();
    for &(port, label, https) in PANEL_PORTS {
        if ctx.is_cancelled() {
            break;
        }
        if !include_aux && (port == 8888 || port == 8889) {
            continue;
        }
        let scheme = if https { "https" } else { "http" };
        let url = format!(
            "{}/",
            crate::utils::sanitize::build_base_url(scheme, &host, port)
        );
        ctx.rate_limit(&host).await;
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let raw_server = crate::utils::header_string(resp.headers(), "server");
                let server = if raw_server.is_empty() {
                    "?".to_string()
                } else {
                    crate::utils::sanitize::scrub_stored_text(&raw_server)
                };
                let location = crate::utils::sanitize::scrub_stored_text(
                    &crate::utils::header_string(resp.headers(), "location"),
                );
                let body = match crate::utils::network::read_http_body_text_capped(
                    resp,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        crate::mprintln!("{} body decode failed: {}", "[-]".red(), e);
                        String::new()
                    }
                };
                let title = extract_title(&body)
                    .map(|t| crate::utils::sanitize::scrub_stored_text(&t))
                    .unwrap_or_else(|| "<no title>".into());
                let looks_panel = title_indicates_panel(&title)
                    || server.to_ascii_lowercase().contains("cpsrvd")
                    || location.contains(":2087")
                    || location.contains(":2083")
                    || location.contains(":2096");
                if status.is_success() || status.is_redirection() || looks_panel {
                    exposed += 1;
                    let host_port = crate::utils::network::format_host_port(&host, port);
                    let line = format!(
                        "Exposed: {} ({}): status={} server='{}' title='{}'{}",
                        url,
                        label,
                        status,
                        server,
                        title,
                        if location.is_empty() {
                            String::new()
                        } else {
                            format!(" -> {}", location)
                        }
                    );
                    crate::mprintln!("{}", format!("[+] {}", line).green().bold());
                    outcome.findings.push(Finding {
                        target: host.clone(),
                        kind: FindingKind::OpenPort,
                        message: format!("Exposed {} on {} (server={})", label, host_port, server),
                        data: Some(serde_json::json!({
                            "host": host,
                            "port": port,
                            "service": format!("panel:{}", label),
                            "server": server,
                        })),
                    });
                } else {
                    crate::mprintln!(
                        "{}",
                        format!("[-] {} -> {} (server='{}')", url, status, server).dimmed()
                    );
                }
            }
            Err(e) => {
                crate::mprintln!(
                    "{}",
                    format!("[-] {} unreachable: {}", url, redact_err(&e.to_string())).dimmed()
                );
            }
        }
    }

    crate::mprintln!();
    crate::mprintln!("{}", "═══ Summary ═══".bold());
    crate::mprintln!("  Host:           {}", host);
    crate::mprintln!("  Exposed panels: {}", exposed);

    Ok(outcome)
}

fn title_indicates_panel(title: &str) -> bool {
    let t = title.to_ascii_lowercase();
    t.contains("cpanel") || t.contains("whm") || t.contains("webmail")
}

fn extract_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after_open = body.get(start..)?.find('>')? + start + 1;
    let end = body
        .get(after_open..)?
        .to_ascii_lowercase()
        .find("</title>")?
        + after_open;
    Some(body.get(after_open..end)?.trim().to_string())
}

fn redact_err(s: &str) -> String {
    s.replace('\n', " ").chars().take(200).collect()
}

crate::register_native_module!(crate::module::Category::Scanners, "cpanel_exposure", native);
