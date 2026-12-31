use anyhow::{Context, Result, anyhow};
use colored::Colorize;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_port};
use std::net::{IpAddr, SocketAddr};
use tokio::time::{Duration, timeout};

use hickory_client::client::{Client, ClientHandle};
use hickory_proto::op::Message;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{DNSClass, Name, RecordType};
use hickory_proto::runtime::TokioRuntimeProvider;
use hickory_proto::udp::UdpClientStream;
use hickory_proto::xfer::DnsResponse;

#[derive(Clone, Debug)]
struct TargetSpec {
    input: String,
    host: String,
    port: Option<u16>,
}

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
        "║   DNS Recursion & Amplification Scanner                      ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Detects open resolvers that may be abused for DoS attacks  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Scan DNS resolvers for open recursion with improved input validation.
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let initial_target = ctx
        .target
        .as_single()
        .context("dns_recursion requires a single-host target")?;

    display_banner();

    let mut outcome = ModuleOutcome::ok();

    let mut targets = vec![parse_target_spec(initial_target)];

    let needs_default_port = targets.iter().any(|t| t.port.is_none());
    let default_port = if needs_default_port {
        cfg_prompt_port("port", "Default DNS port", 53).await?
    } else {
        53
    };

    let query_name_input = cfg_prompt_default("domain", "Domain to query", "google.com").await?;
    let query_name = validate_domain_input(&query_name_input)?;

    let record_input = cfg_prompt_default(
        "record_type",
        "Record type (A, AAAA, ANY, DNSKEY, TXT, MX)",
        "ANY",
    )
    .await?;
    let record_type = parse_record_type(&record_input)?;

    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Timeout (seconds)", 5, 1, 60).await?)
            .context("Invalid timeout value")?;

    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(outcome);
    }

    crate::mprintln!(
        "[*] Prepared {} query for {} across {} target(s)",
        record_type,
        query_name,
        targets.len()
    );

    let name = Name::from_str_relaxed(&query_name)
        .with_context(|| format!("Invalid domain name '{}'", query_name))?;

    let mut any_success = false;
    let mut last_error: Option<anyhow::Error> = None;
    let mut vulnerable_count = 0usize;
    let mut tested_count = 0usize;
    let start_time = std::time::Instant::now();

    crate::mprintln!();

    for spec in targets.drain(..) {
        if ctx.is_cancelled() {
            break;
        }
        let port = spec.port.unwrap_or(default_port);
        let display = crate::utils::network::format_host_port(&spec.host, port);
        crate::mprintln!(
            "\n[*] Processing target {} (input: {})",
            display.cyan(),
            spec.input
        );

        tested_count += 1;

        ctx.rate_limit(&spec.host).await;
        match resolve_target(&spec.host, port).await {
            Ok((socket_addr, resolved_display)) => {
                crate::mprintln!(
                    "{}",
                    format!("[*] Target resolver: {}", resolved_display).cyan()
                );
                match query_target(
                    ctx,
                    socket_addr,
                    &resolved_display,
                    &name,
                    record_type,
                    timeout_secs,
                )
                .await
                {
                    Ok(is_vulnerable) => {
                        any_success = true;
                        if is_vulnerable {
                            vulnerable_count += 1;
                            outcome.findings.push(Finding {
                                target: resolved_display.clone(),
                                kind: FindingKind::Vulnerable,
                                message: format!(
                                    "Open DNS recursion PROVEN at {} (recursive answer for {} {} with RD+RA, non-authoritative)",
                                    resolved_display, name, record_type
                                ),
                                data: Some(serde_json::json!({
                                    "host": resolved_display,
                                    "port": socket_addr.port(),
                                    "service": "dns-open-resolver",
                                })),
                            });
                        }
                    }
                    Err(err) => {
                        crate::meprintln!(
                            "{}",
                            format!("[!] Query failed for {}: {}", resolved_display, err).red()
                        );
                        last_error = Some(err);
                    }
                }
            }
            Err(err) => {
                crate::meprintln!(
                    "{}",
                    format!("[!] Failed to resolve {}: {}", spec.input, err).red()
                );
                last_error = Some(err);
            }
        }
    }

    let elapsed = start_time.elapsed();

    // Print statistics
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Statistics ===".bold());
    crate::mprintln!("  Targets tested:       {}", tested_count);
    crate::mprintln!(
        "  Vulnerable (open):    {}",
        if vulnerable_count > 0 {
            vulnerable_count.to_string().red().bold().to_string()
        } else {
            "0".green().to_string()
        }
    );
    crate::mprintln!("  Duration:             {:.2}s", elapsed.as_secs_f64());

    if vulnerable_count > 0 {
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            "[!] WARNING: Open recursive DNS resolvers detected!"
                .red()
                .bold()
        );
        crate::mprintln!(
            "{}",
            "    These can be abused for DNS amplification attacks.".yellow()
        );
    }

    if ctx.is_cancelled() || any_success {
        Ok(outcome)
    } else {
        Err(last_error.unwrap_or_else(|| anyhow!("All targets failed.")))
    }
}

async fn query_target(
    ctx: &ModuleCtx,
    socket_addr: SocketAddr,
    display_target: &str,
    name: &Name,
    record_type: RecordType,
    timeout_secs: u64,
) -> Result<bool> {
    crate::mprintln!(
        "[*] Sending {} query (timeout {}s) to {}",
        record_type,
        timeout_secs,
        display_target
    );

    let stream = UdpClientStream::builder(socket_addr, TokioRuntimeProvider::new()).build();

    let (mut client, bg) = timeout(Duration::from_secs(timeout_secs), Client::connect(stream))
        .await
        .context("DNS client connect timed out")?
        .context("Failed to initiate DNS client")?;
    // Tracked spawn: aborted with the run instead of leaking detached.
    ctx.spawn(async move {
        if let Err(e) = bg.await {
            tracing::error!("DNS background task failed: {}", e);
        }
    });

    let response: DnsResponse = timeout(
        Duration::from_secs(timeout_secs),
        client.query(name.clone(), DNSClass::IN, record_type),
    )
    .await
    .context("DNS query timed out")?
    .with_context(|| format!("DNS query to {} failed", display_target))?;

    let (message, _) = response.into_parts();
    Ok(report_result(&message, display_target, record_type))
}

/// Pure open-recursion proof predicate (unit-tested).
fn recursion_proven(
    ra: bool,
    rd: bool,
    authoritative: bool,
    rcode_noerror: bool,
    answer_count: usize,
) -> bool {
    ra && rd && rcode_noerror && !authoritative && answer_count > 0
}

fn report_result(message: &Message, display_target: &str, record_type: RecordType) -> bool {
    let recursion_available = message.recursion_available();
    let recursion_desired = message.recursion_desired();
    let authoritative = message.authoritative();
    let truncated = message.truncated();
    let rcode = message.response_code();

    crate::mprintln!();
    crate::mprintln!(
        "{}",
        format!(
            "[*] Response code: {:?} | Answers: {} | Authority: {} | Additional: {}",
            rcode,
            message.answers().len(),
            message.name_servers().len(),
            message.additionals().len()
        )
        .dimmed()
    );

    if truncated {
        crate::mprintln!("{}", "[!] Response was truncated (TC flag set).".yellow());
    }

    crate::mprintln!(
        "{}",
        format!(
            "[*] Flags: RD={} RA={} AA={}",
            recursion_desired, recursion_available, authoritative
        )
        .dimmed()
    );

    // Proof requires actual recursive resolution: RD requested, RA set,
    // NoError, NON-authoritative answer with records. The RA flag alone
    // (authoritative answer, or empty response) proves nothing.
    let proven = recursion_proven(
        recursion_available,
        recursion_desired,
        authoritative,
        rcode == ResponseCode::NoError,
        message.answers().len(),
    );
    if proven {
        crate::mprintln!(
            "{}",
            format!(
                "[+] {} PROVEN open recursion (RD+RA, non-authoritative answer) for {} queries.",
                display_target, record_type
            )
            .green()
            .bold()
        );
        crate::mprintln!(
            "{}",
            "    This resolver may be abused for reflection/amplification attacks (ANY/DNSSEC)."
                .yellow()
        );
        true
    } else if recursion_available && rcode == ResponseCode::Refused {
        crate::mprintln!(
            "{}",
            format!(
                "[-] {} reports recursion available but refused the request (likely ACL protected).",
                display_target
            )
            .yellow()
        );
        false
    } else if recursion_available {
        crate::mprintln!(
            "{}",
            format!(
                "[?] {} sets RA but recursion is NOT proven (rcode={:?}, authoritative={}, answers={}) — RA alone is not evidence.",
                display_target,
                rcode,
                authoritative,
                message.answers().len()
            )
            .yellow()
        );
        false
    } else {
        crate::mprintln!(
            "{}",
            format!(
                "[-] {} does not appear to allow recursion (RA flag unset or query refused).",
                display_target
            )
            .dimmed()
        );
        false
    }
}

fn parse_record_type(input: &str) -> Result<RecordType> {
    match input.trim().to_uppercase().as_str() {
        "A" => Ok(RecordType::A),
        "AAAA" => Ok(RecordType::AAAA),
        "ANY" => Ok(RecordType::ANY),
        "DNSKEY" => Ok(RecordType::DNSKEY),
        "TXT" => Ok(RecordType::TXT),
        "MX" => Ok(RecordType::MX),
        other => Err(anyhow!("Unsupported record type '{}'", other)),
    }
}

fn parse_target_spec(raw: &str) -> TargetSpec {
    let trimmed = raw.trim();
    match trimmed.parse::<SocketAddr>() {
        Ok(sa) => {
            return TargetSpec {
                input: raw.to_string(),
                host: sa.ip().to_string(),
                port: Some(sa.port()),
            };
        }
        Err(e) => tracing::trace!("Target '{}' is not a SocketAddr ({e})", trimmed),
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return TargetSpec {
            input: raw.to_string(),
            host: trimmed.to_string(),
            port: None,
        };
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            match p.parse::<u16>() {
                Ok(port) => {
                    return TargetSpec {
                        input: raw.to_string(),
                        host: crate::utils::sanitize::sanitize_host(h),
                        port: Some(port),
                    };
                }
                Err(e) => tracing::trace!("Suffix '{}' on '{}' is not a port ({e})", p, trimmed),
            }
        }
    }
    TargetSpec {
        input: raw.to_string(),
        host: crate::utils::sanitize::sanitize_host(trimmed),
        port: None,
    }
}

async fn resolve_target(host: &str, port: u16) -> Result<(SocketAddr, String)> {
    let addr = crate::utils::network::resolve_host_port_one(host, port)
        .await
        .with_context(|| {
            format!(
                "Unable to resolve '{}'",
                crate::utils::network::format_host_port(host, port)
            )
        })?;
    let display = if host.parse::<IpAddr>().is_ok() {
        crate::utils::network::format_host_port(host, port)
    } else {
        addr.to_string()
    };
    Ok((addr, display))
}

fn validate_domain_input(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Domain cannot be empty"));
    }
    if trimmed.len() > 253 {
        return Err(anyhow!(
            "Domain '{}' is too long (maximum 253 characters)",
            trimmed
        ));
    }
    let without_dot = trimmed.trim_end_matches('.');
    if without_dot.is_empty() {
        return Err(anyhow!("Domain cannot be empty"));
    }
    if without_dot
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
    {
        return Err(anyhow!(
            "Domain '{}' contains invalid characters. Allowed: A-Z, 0-9, '-', '_', '.'",
            trimmed
        ));
    }
    Ok(without_dot.to_lowercase())
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "DNS Recursion Scanner".to_string(),
        description:
            "Detects open DNS resolvers vulnerable to recursion and amplification attacks."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}
crate::register_native_module!(crate::module::Category::Scanners, "dns_recursion", native);

#[cfg(test)]
mod tests {
    use super::recursion_proven;

    #[test]
    fn ra_alone_is_not_proof() {
        assert!(recursion_proven(true, true, false, true, 3)); // audit-allow: test
        assert!(!recursion_proven(true, true, true, true, 3)); // audit-allow: test
        assert!(!recursion_proven(true, false, false, true, 3)); // audit-allow: test
        assert!(!recursion_proven(true, true, false, false, 3)); // audit-allow: test
        assert!(!recursion_proven(true, true, false, true, 0)); // audit-allow: test
        assert!(!recursion_proven(false, true, false, true, 3)); // audit-allow: test
    }
}
