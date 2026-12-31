use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::cfg_prompt_int_range;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "HTTP Request Smuggling Detector".into(),
        description: "Sends raw ambiguous CL.TE / TE.CL / TE.TE wire-format probes over a \
             plain-HTTP socket and reports each server response honestly. A 400/501 \
             means the front-end REJECTED the ambiguous request (not a desync); a \
             held-open connection is inconclusive without a back-end timing oracle, \
             so this module never claims Vulnerable from status codes alone. \
             HTTPS targets are reported as unsupported (raw ambiguous requests \
             cannot be emitted through the high-level TLS client)."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://portswigger.net/research/http-desync-attacks".into()],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(80),
    }
}

/// Outcome of one raw ambiguous-request probe.
enum RawProbe {
    /// Complete response read; carries the status code (if parseable).
    Responded(Option<u16>, String),
    /// Server held the connection open past the timeout (possible front-end
    /// Content-Length behaviour) — inconclusive without a timing oracle.
    HeldOpen,
    /// Transport failure, surfaced to the operator.
    Failed(String),
}

async fn raw_probe(host: &str, port: u16, raw: &str, timeout: Duration) -> RawProbe {
    let addr = crate::utils::network::format_host_port(host, port);
    let mut stream = match crate::utils::network::tcp_connect_str(&addr, timeout).await {
        Ok(s) => s,
        Err(e) => return RawProbe::Failed(format!("connect {addr}: {e}")),
    };
    match tokio::time::timeout(timeout, stream.write_all(raw.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return RawProbe::Failed(format!("write to {addr}: {e}")),
        Err(e) => return RawProbe::Failed(format!("write to {addr} timed out: {e}")),
    }
    let mut buf = vec![0u8; 8192];
    match tokio::time::timeout(timeout, stream.read(&mut buf)).await {
        Ok(Ok(0)) => RawProbe::Failed(format!("peer {addr} closed connection without response")),
        Ok(Ok(n)) => {
            let slice = buf.get(..n).unwrap_or(&[]);
            let text = String::from_utf8_lossy(slice);
            let status = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok());
            let scrubbed = crate::utils::sanitize::scrub_stored_text(&text);
            RawProbe::Responded(status, scrubbed.chars().take(200).collect())
        }
        Ok(Err(e)) => RawProbe::Failed(format!("read from {addr}: {e}")),
        Err(elapsed) => {
            tracing::debug!("raw probe to {addr} held open past its deadline ({elapsed})");
            RawProbe::HeldOpen
        }
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    let timeout_secs_raw =
        cfg_prompt_int_range("timeout", "HTTP timeout (seconds)", 10, 1, 60).await?;
    let timeout_secs = u64::try_from(timeout_secs_raw).unwrap_or(10);
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    let timeout = Duration::from_secs(timeout_secs);

    // Parse scheme/host/port bracket-aware (target may be a bare host, a
    // host:port, or a full http(s) URL).
    let (scheme, hostport) = match target.split_once("://") {
        Some((s, rest)) => (
            s.to_ascii_lowercase(),
            rest.split('/').next().unwrap_or(rest),
        ),
        None => ("http".to_string(), target),
    };
    let (host, port) = crate::utils::creds_helper::parse_host_port(hostport, 80)
        .context("parse smuggling target")?;
    let authority = crate::utils::network::format_host_port(&host, port);

    let mut outcome = ModuleOutcome::ok();
    crate::mprintln!(
        "{}",
        format!(
            "[*] HTTP Smuggling Detection (raw probes): {}://{}",
            scheme, authority
        )
        .cyan()
        .bold()
    );

    if scheme != "http" {
        // Ambiguous wire format cannot be emitted through the high-level TLS
        // client (it normalizes Content-Length/Transfer-Encoding). Report
        // that honestly instead of fabricating verdicts.
        let msg = format!(
            "HTTP smuggling detection unsupported for {scheme} targets: ambiguous CL/TE wire format cannot be sent through the TLS client — probe {}:80 over plain HTTP or use a raw-socket tool",
            host
        );
        crate::meprintln!("{}", format!("[!] {}", msg).yellow());
        outcome.findings.push(Finding {
            target: target.to_string(),
            kind: FindingKind::Note,
            message: msg,
            data: Some(serde_json::json!({"unsupported": true, "scheme": scheme, "host": host})),
        });
        return Ok(outcome);
    }

    // (label, raw request template with {authority} substituted)
    let tests: &[(&str, &str)] = &[
        (
            "CL.TE",
            "POST / HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX",
        ),
        (
            "TE.CL",
            "POST / HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "TE.TE",
            "POST / HTTP/1.1\r\nHost: {authority}\r\nContent-Length: 0\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        ),
    ];

    for (name, template) in tests {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        crate::mprintln!("{}", format!("[*] Testing {} (raw)", name).dimmed());
        let raw = template.replace("{authority}", &authority);
        let (kind_msg, data) = match raw_probe(&host, port, &raw, timeout).await {
            RawProbe::Responded(Some(status), snippet) => {
                let verdict = if status == 400 || status == 501 {
                    "front-end rejected the ambiguous request (400/501 is NOT desync evidence)"
                } else if status == 200 {
                    "server answered the ambiguous request — desync unconfirmed (needs a back-end timing oracle)"
                } else {
                    "server answered with another status — desync unconfirmed"
                };
                (
                    format!("{name} probe to {authority}: HTTP {status} — {verdict}"),
                    serde_json::json!({"host": host, "port": port, "type": name, "status": status, "snippet": snippet, "verdict": "inconclusive"}),
                )
            }
            RawProbe::Responded(None, snippet) => (
                format!(
                    "{name} probe to {authority}: non-HTTP response — inconclusive ({snippet:?})"
                ),
                serde_json::json!({"host": host, "port": port, "type": name, "snippet": snippet, "verdict": "inconclusive"}),
            ),
            RawProbe::HeldOpen => (
                format!(
                    "{name} probe to {authority}: connection held open past timeout — possible front-end Content-Length behaviour, desync unconfirmed without timing oracle"
                ),
                serde_json::json!({"host": host, "port": port, "type": name, "verdict": "inconclusive-held-open"}),
            ),
            RawProbe::Failed(e) => (
                format!("{name} probe to {authority} failed: {e}"),
                serde_json::json!({"host": host, "port": port, "type": name, "error": e}),
            ),
        };
        crate::mprintln!("{}", format!("[*] {}", kind_msg).cyan());
        outcome.findings.push(Finding {
            target: target.to_string(),
            kind: FindingKind::Note,
            message: kind_msg,
            data: Some(data),
        });
    }
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "http_smuggling_detector",
    native
);
