use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_int_range};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Reverse Proxy Host Mapper".into(),
        description: "Tests CDN/reverse proxy Host-header routing to discover which \
            internal hostnames are proxied. Sends requests with various Host values \
            and compares response differences."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://book.hacktricks.xyz/pentesting-web/host-header-injection".into()],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(443),
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Timeout (seconds)", 10, 1, 30).await?)
            .context("timeout out of range")?;
    let mut outcome = ModuleOutcome::ok();
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(outcome);
    }

    let timeout = Duration::from_secs(timeout_secs);
    let client = build_http_client(timeout).context("Failed to build HTTP client")?;
    let trimmed = target.trim().trim_end_matches('/');
    let base_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        crate::utils::sanitize::build_base_url("https", trimmed, 443)
    };

    // Establish a true baseline using a guaranteed-unknown Host value before
    // probing internal hostnames so `127.0.0.1` is evaluated rather than
    // silently absorbed as the baseline.
    ctx.rate_limit(target).await;
    let baseline: Option<(u16, usize)> = match tokio::time::timeout(
        timeout,
        client
            .get(&base_url)
            .header("Host", "rustsploit-nonexistent-baseline.invalid")
            .send(),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            match crate::utils::network::read_http_body_text_capped(
                resp,
                crate::utils::safe_io::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(b) => Some((status, b.len())),
                Err(e) => {
                    tracing::debug!("baseline body read failed: {e:#}");
                    None
                }
            }
        }
        Ok(Err(e)) => {
            tracing::debug!("baseline probe failed: {e:#}");
            None
        }
        Err(e) => {
            tracing::debug!("baseline probe timed out: {e}");
            None
        }
    };

    let Some((baseline_status, baseline_len)) = baseline else {
        crate::mprintln!(
            "{}",
            format!("[-] Unable to reach baseline endpoint {}", base_url).yellow()
        );
        return Ok(outcome);
    };

    let host_values = &[
        "127.0.0.1",
        "localhost",
        "internal",
        "admin",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
    ];
    for host in host_values {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        match tokio::time::timeout(timeout, client.get(&base_url).header("Host", *host).send())
            .await
        {
            Ok(Ok(resp)) => {
                let status = resp.status().as_u16();
                let body = match crate::utils::network::read_http_body_text_capped(
                    resp,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::trace!("body read failed for Host '{}': {}", host, e);
                        continue;
                    }
                };
                let len = body.len();
                let diff = len.abs_diff(baseline_len);
                let len_changed = diff > baseline_len / 4 && diff > 100;
                let status_changed = status != baseline_status;
                if status_changed || len_changed {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[+] Host '{}' routes to different backend (HTTP {} vs {}, {} vs {} bytes)",
                            host, status, baseline_status, len, baseline_len
                        )
                        .green()
                    );
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Note,
                        message: format!(
                            "Reverse proxy routes '{}' to different backend (HTTP {} vs {}, {} vs {} bytes)",
                            host, status, baseline_status, len, baseline_len
                        ),
                        data: Some(serde_json::json!({
                            "host": target,
                            "routed_host": host,
                            "status": status,
                            "baseline_status": baseline_status,
                            "length": len,
                            "baseline_length": baseline_len,
                        })),
                    });
                }
            }
            e => {
                tracing::trace!("probe timed out or connection failed: {:?}", e);
            }
        }
    }
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "reverse_proxy_mapper",
    native
);
