//! SNMP Community String Scanner
//!
//! Tests SNMP v1/v2c community strings via UDP port 161.
//! Builds SNMP GET packets manually using BER/ASN.1 encoding.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::network::format_host_port;
use crate::utils::sanitize::scrub_stored_text;
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_port,
    cfg_prompt_yes_no, set_secure_permissions_async,
};
use anyhow::{Context, Result};
use colored::Colorize;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::timeout;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "SNMP Community String Scanner".into(),
        description: "Tests SNMP v1/v2c community strings against target devices. \
            Builds raw SNMP GET packets using BER/ASN.1 encoding to extract \
            sysDescr, sysName, and sysLocation from responding devices."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://book.hacktricks.wiki/en/network-services-pentesting/pentesting-snmp/".into(),
            "https://www.rfc-editor.org/rfc/rfc1157".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

const DEFAULT_COMMUNITIES: &[&str] = &[
    "public",
    "private",
    "community",
    "snmp",
    "monitor",
    "admin",
    "default",
    "read",
    "write",
    "test",
];

/// OID for sysDescr.0: 1.3.6.1.2.1.1.1.0
const OID_SYS_DESCR: &[u8] = &[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
/// OID for sysName.0: 1.3.6.1.2.1.1.5.0
const OID_SYS_NAME: &[u8] = &[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00];
/// OID for sysLocation.0: 1.3.6.1.2.1.1.6.0
const OID_SYS_LOCATION: &[u8] = &[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x06, 0x00];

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
        "║   SNMP Community String Scanner                              ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Tests SNMP v1/v2c communities via raw UDP packets          ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Encode a BER length field
fn ber_encode_length(len: usize) -> Vec<u8> {
    let [b3, b2, b1, b0] = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    if len < 0x80 {
        vec![b0]
    } else if len <= 0xFF {
        vec![0x81, b0]
    } else if len <= 0xFFFF {
        vec![0x82, b1, b0]
    } else if len <= 0xFF_FFFF {
        vec![0x83, b2, b1, b0]
    } else {
        vec![0x84, b3, b2, b1, b0]
    }
}

/// Build an SNMP v1/v2c GET request packet
fn build_snmp_get(community: &str, oid: &[u8], version: u8, request_id: u32) -> Vec<u8> {
    // Version: INTEGER (0 = v1, 1 = v2c)
    let version_tlv = vec![0x02, 0x01, version];

    // Community: OCTET STRING
    let community_bytes = community.as_bytes();
    let mut community_tlv = vec![0x04];
    community_tlv.extend(ber_encode_length(community_bytes.len()));
    community_tlv.extend_from_slice(community_bytes);

    // Request ID: INTEGER
    let [r0, r1, r2, r3] = request_id.to_be_bytes();
    let request_id_tlv = vec![0x02, 0x04, r0, r1, r2, r3];

    // Error status: INTEGER 0
    let error_status_tlv = vec![0x02, 0x01, 0x00];

    // Error index: INTEGER 0
    let error_index_tlv = vec![0x02, 0x01, 0x00];

    // OID: OBJECT IDENTIFIER
    let mut oid_tlv = vec![0x06];
    oid_tlv.extend(ber_encode_length(oid.len()));
    oid_tlv.extend_from_slice(oid);

    // Value: NULL
    let null_tlv = vec![0x05, 0x00];

    // VarBind: SEQUENCE { oid, null }
    let varbind_content_len = oid_tlv.len() + null_tlv.len();
    let mut varbind = vec![0x30];
    varbind.extend(ber_encode_length(varbind_content_len));
    varbind.extend(&oid_tlv);
    varbind.extend(&null_tlv);

    // VarBindList: SEQUENCE { varbind }
    let mut varbind_list = vec![0x30];
    varbind_list.extend(ber_encode_length(varbind.len()));
    varbind_list.extend(&varbind);

    // PDU: GetRequest (0xA0)
    let pdu_content_len =
        request_id_tlv.len() + error_status_tlv.len() + error_index_tlv.len() + varbind_list.len();
    let mut pdu = vec![0xA0];
    pdu.extend(ber_encode_length(pdu_content_len));
    pdu.extend(&request_id_tlv);
    pdu.extend(&error_status_tlv);
    pdu.extend(&error_index_tlv);
    pdu.extend(&varbind_list);

    // Message: SEQUENCE { version, community, pdu }
    let msg_content_len = version_tlv.len() + community_tlv.len() + pdu.len();
    let mut message = vec![0x30];
    message.extend(ber_encode_length(msg_content_len));
    message.extend(&version_tlv);
    message.extend(&community_tlv);
    message.extend(&pdu);

    message
}

/// Parse a BER length field, returning (length, number_of_header_bytes)
fn parse_ber_length(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first < 0x80 {
        Some((usize::from(first), 1))
    } else if first == 0x81 {
        let len_byte = *data.get(1)?;
        Some((usize::from(len_byte), 2))
    } else if first == 0x82 {
        let hi = usize::from(*data.get(1)?);
        let lo = usize::from(*data.get(2)?);
        Some(((hi << 8) | lo, 3))
    } else {
        None
    }
}

/// Read a single BER TLV from `data`, returning `(tag, value_slice, remainder)`.
fn read_ber_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *data.first()?;
    let after_tag = data.get(1..)?;
    let (len, hdr_len) = parse_ber_length(after_tag)?;
    let body_and_rest = after_tag.get(hdr_len..)?;
    let val = body_and_rest.get(..len)?;
    let rest = body_and_rest.get(len..)?;
    Some((tag, val, rest))
}

/// Decode a big-endian BER INTEGER value into `u32` (for request_id / error_status).
fn decode_ber_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
    }
    Some(acc)
}

/// Parse an SNMP GetResponse packet, verify it is a valid `0xA2` GetResponse
/// matching `expected_request_id`, and return the first varbind string value
/// (or `<no string value>` when `error_status == 0` with a non-string type).
fn parse_snmp_response(data: &[u8], expected_request_id: u32) -> Option<String> {
    let (msg_tag, msg_body, _) = read_ber_tlv(data)?;
    if msg_tag != 0x30 {
        return None;
    }
    // version (INTEGER)
    let (ver_tag, _, rest) = read_ber_tlv(msg_body)?;
    if ver_tag != 0x02 {
        return None;
    }
    // community (OCTET STRING)
    let (comm_tag, _, rest) = read_ber_tlv(rest)?;
    if comm_tag != 0x04 {
        return None;
    }
    // PDU: GetResponse (0xA2)
    let (pdu_tag, pdu_body, _) = read_ber_tlv(rest)?;
    if pdu_tag != 0xA2 {
        return None;
    }
    // request-id (INTEGER)
    let (rid_tag, rid_bytes, rest) = read_ber_tlv(pdu_body)?;
    if rid_tag != 0x02 || decode_ber_u32(rid_bytes) != Some(expected_request_id) {
        return None;
    }
    // error-status (INTEGER)
    let (err_tag, err_bytes, rest) = read_ber_tlv(rest)?;
    if err_tag != 0x02 {
        return None;
    }
    let error_status = decode_ber_u32(err_bytes)?;
    // error-index (INTEGER)
    let (idx_tag, _, rest) = read_ber_tlv(rest)?;
    if idx_tag != 0x02 {
        return None;
    }
    // varbind-list (SEQUENCE)
    let (vbl_tag, vbl_body, _) = read_ber_tlv(rest)?;
    if vbl_tag != 0x30 || error_status != 0 {
        return None;
    }
    // first varbind (SEQUENCE)
    let (vb_tag, vb_body, _) = read_ber_tlv(vbl_body)?;
    if vb_tag != 0x30 {
        return None;
    }
    // OID (OBJECT IDENTIFIER)
    let (oid_tag, _, rest) = read_ber_tlv(vb_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    // Value TLV
    let (val_tag, val_bytes, _) = read_ber_tlv(rest)?;
    if val_tag == 0x04 {
        let s = scrub_stored_text(&String::from_utf8_lossy(val_bytes));
        if s.is_empty() {
            Some("<empty string>".into())
        } else {
            Some(s)
        }
    } else if matches!(val_tag, 0x80 | 0x81 | 0x82) {
        // SNMPv2c noSuchObject / noSuchInstance / endOfMibView
        None
    } else {
        Some("<no string value>".into())
    }
}

struct SnmpProbeCtx<'a> {
    ctx: &'a ModuleCtx,
    target: &'a str,
    socket: &'a tokio::net::UdpSocket,
    timeout_dur: Duration,
}

/// Send SNMP GET and check for valid response
async fn test_community(
    probe: &SnmpProbeCtx<'_>,
    community: &str,
    oid: &[u8],
    version: u8,
) -> Result<Option<String>> {
    let request_id = rand::random::<u32>();
    let packet = build_snmp_get(community, oid, version, request_id);

    // Honor the global/per-module/per-target rate limiter before every UDP probe
    // (matches nbns_scanner / reflect_scanner) so fan-out scans don't flood targets.
    probe.ctx.rate_limit(probe.target).await;
    probe
        .socket
        .send(&packet)
        .await
        .context("Failed to send SNMP packet")?;

    let mut buf = [0u8; 4096];
    match timeout(probe.timeout_dur, probe.socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            let data = buf.get(..n).unwrap_or(&[]);
            Ok(parse_snmp_response(data, request_id))
        }
        Ok(Err(e)) => {
            tracing::debug!("SNMP recv error: {e}");
            Ok(None)
        }
        Err(e) => {
            tracing::debug!("timeout: {e}");
            Ok(None)
        }
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;

    display_banner();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let port = cfg_prompt_port("port", "SNMP port", 161).await?;
    let timeout_secs_raw =
        cfg_prompt_int_range("timeout", "Timeout per community (seconds)", 5, 1, 300).await?;
    let timeout_secs = u64::try_from(timeout_secs_raw).context("Invalid timeout")?;
    let version_choice =
        cfg_prompt_default("snmp_version", "SNMP version (1/2c/both)", "both").await?;
    let custom_wordlist = cfg_prompt_default(
        "wordlist",
        "Custom wordlist path (leave empty for built-in)",
        "",
    )
    .await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let timeout_dur = Duration::from_secs(timeout_secs);

    // Decide between in-memory load and streaming-batched load.
    // Wordlists <= STREAM_THRESHOLD load fully; larger files stream in batches.
    const STREAM_THRESHOLD: u64 = 10 * 1024 * 1024;
    const BATCH_SIZE: usize = 100_000;

    enum WordlistSource {
        InMemory(Vec<String>),
        Streaming(String),
    }

    let source = if custom_wordlist.is_empty() {
        WordlistSource::InMemory(DEFAULT_COMMUNITIES.iter().map(|s| s.to_string()).collect())
    } else {
        let meta = tokio::fs::metadata(&custom_wordlist)
            .await
            .with_context(|| format!("Cannot stat wordlist: {}", custom_wordlist))?;
        if meta.len() > STREAM_THRESHOLD {
            let size_mb = f64::from(u32::try_from(meta.len() / 1024).unwrap_or(u32::MAX)) / 1024.0;
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Large wordlist ({:.1} MB) — streaming in batches of {}",
                    size_mb, BATCH_SIZE
                )
                .cyan()
            );
            WordlistSource::Streaming(custom_wordlist.clone())
        } else {
            let content = tokio::fs::read_to_string(&custom_wordlist)
                .await
                .with_context(|| format!("Failed to read wordlist: {}", custom_wordlist))?;
            let v: Vec<String> = content
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            WordlistSource::InMemory(v)
        }
    };

    // Determine versions to test
    let versions: Vec<(u8, &str)> = match version_choice.trim().to_lowercase().as_str() {
        "1" => vec![(0x00, "v1")],
        "2c" | "2" => vec![(0x01, "v2c")],
        _ => vec![(0x00, "v1"), (0x01, "v2c")],
    };

    // Resolve once, in the target's address family. A bare IPv6 literal plus
    // `:port` is not a parseable SocketAddr, and `udp_bind(None)` binds the IPv4
    // wildcard so `send_to`/`connect` to an IPv6 SNMP agent fails with
    // EAFNOSUPPORT.
    let addr = format_host_port(target, port);
    let remote = crate::utils::network::resolve_host_port_one(target, port)
        .await
        .with_context(|| format!("Failed to resolve target '{}'", addr))?;
    let socket = crate::utils::udp_bind(Some(remote.ip()))
        .await
        .context("Failed to bind UDP socket")?;
    // Connected socket: filters the reply source so an unrelated host answering
    // this ephemeral port can't fake an SNMP response, and lets Linux deliver
    // ICMP Port Unreachable — an unconnected socket never sees it, so every
    // closed port would wait out the full timeout.
    socket
        .connect(remote)
        .await
        .context("Failed to connect SNMP UDP socket")?;

    let probe = SnmpProbeCtx {
        ctx,
        target,
        socket: &socket,
        timeout_dur,
    };

    crate::mprintln!();
    match &source {
        WordlistSource::InMemory(v) => {
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Testing {} communities across {} version(s) against {}",
                    v.len(),
                    versions.len(),
                    addr
                )
                .bold()
            );
        }
        WordlistSource::Streaming(_) => {
            crate::mprintln!(
                "{}",
                format!(
                    "[*] Streaming wordlist; testing across {} version(s) against {}",
                    versions.len(),
                    addr
                )
                .bold()
            );
        }
    }

    let mut valid_communities = Vec::new();
    let mut total_tested = 0usize;

    // Probe one batch sequentially across all configured SNMP versions.
    async fn probe_batch(
        probe: &SnmpProbeCtx<'_>,
        remote: SocketAddr,
        batch: &[String],
        versions: &[(u8, &str)],
        valid: &mut Vec<String>,
    ) {
        for (ver_byte, ver_name) in versions {
            for community in batch {
                if probe.ctx.is_cancelled() {
                    return;
                }
                crate::mprint!("  [*] {} '{}' ... ", ver_name, community);
                if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
                    crate::meprintln!("[!] Flush failed: {}", e);
                }

                match test_community(probe, community, OID_SYS_DESCR, *ver_byte).await {
                    Ok(Some(sys_descr)) => {
                        crate::mprintln!("{}", "VALID!".green().bold());
                        crate::mprintln!("    {}", format!("[+] sysDescr: {}", sys_descr).green());

                        match test_community(probe, community, OID_SYS_NAME, *ver_byte).await {
                            Ok(Some(sys_name)) => {
                                crate::mprintln!(
                                    "    {}",
                                    format!("[+] sysName: {}", sys_name).green()
                                );
                            }
                            Ok(None) => {}
                            Err(e) => {
                                crate::meprintln!("[!] sysName query failed: {}", e);
                            }
                        }
                        match test_community(probe, community, OID_SYS_LOCATION, *ver_byte).await {
                            Ok(Some(sys_loc)) => {
                                crate::mprintln!(
                                    "    {}",
                                    format!("[+] sysLocation: {}", sys_loc).green()
                                );
                            }
                            Ok(None) => {}
                            Err(e) => {
                                crate::meprintln!("[!] sysLocation query failed: {}", e);
                            }
                        }

                        // Derive the event host/port from the resolved
                        // SocketAddr, not the display string: splitting a
                        // bracketed IPv6 `[…]` form on the last ':' yields
                        // `[2001:db8::1]` as the "host".
                        let (ev_host, ev_port) = (remote.ip().to_string(), remote.port());
                        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                            host: ev_host,
                            port: ev_port,
                            service: format!("snmp/{}", ver_name),
                            version: Some(format!(
                                "community={} sysDescr={}",
                                community, sys_descr
                            )),
                        });

                        valid.push(format!("{} ({}): {}", community, ver_name, sys_descr));
                    }
                    Ok(None) => {
                        crate::mprintln!("{}", "no response".dimmed());
                    }
                    Err(e) => {
                        crate::mprintln!("{}", format!("error: {}", e).red());
                    }
                }
            }
        }
    }

    match source {
        WordlistSource::InMemory(communities) => {
            total_tested = communities.len();
            probe_batch(
                &probe,
                remote,
                &communities,
                &versions,
                &mut valid_communities,
            )
            .await;
        }
        WordlistSource::Streaming(path) => {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<String>>(2);
            let read_path = path.clone();
            let reader_handle = tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
                crate::utils::load_lines_batched(&read_path, BATCH_SIZE, |raw_batch| {
                    let cleaned: Vec<String> = raw_batch
                        .into_iter()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .collect();
                    if !cleaned.is_empty()
                        && let Err(e) = tx.blocking_send(cleaned)
                    {
                        crate::meprintln!("[!] Channel send failed: {}", e);
                    }
                })
            });

            let mut batch_idx = 0usize;
            while let Some(batch) = rx.recv().await {
                if ctx.is_cancelled() {
                    break;
                }
                batch_idx += 1;
                crate::mprintln!(
                    "{}",
                    format!("[*] Batch {}: {} communities", batch_idx, batch.len()).cyan()
                );
                total_tested += batch.len();
                probe_batch(&probe, remote, &batch, &versions, &mut valid_communities).await;
            }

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

    let mut outcome = ModuleOutcome::ok();

    // Summary
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Summary ===".bold());
    crate::mprintln!("  Target:               {}", addr);
    crate::mprintln!("  Communities tested:    {}", total_tested * versions.len());
    crate::mprintln!(
        "  Valid communities:     {}",
        if valid_communities.is_empty() {
            "0".dimmed().to_string()
        } else {
            valid_communities
                .len()
                .to_string()
                .green()
                .bold()
                .to_string()
        }
    );

    if !valid_communities.is_empty() {
        crate::mprintln!();
        crate::mprintln!("{}", "[!] Valid community strings found:".red().bold());
        for vc in &valid_communities {
            crate::mprintln!("    - {}", vc);

            // Each valid community string is a misconfiguration (default/guessable community)
            outcome.findings.push(Finding {
                target: addr.clone(),
                kind: FindingKind::Note,
                message: format!("SNMP community string accepted: {}", vc),
                data: Some(serde_json::json!({
                    "host": target,
                    "port": port,
                    "community": vc,
                })),
            });
        }
    }

    if save_results && !valid_communities.is_empty() {
        let default_name = format!(
            "snmp_scan_results_{}.txt",
            target.replace(['/', ':', '.', '[', ']', '\\'], "_")
        );
        let output_path =
            cfg_prompt_output_file("output_file", "Output file", &default_name).await?;
        let content = valid_communities.join("\n");
        tokio::fs::write(
            &output_path,
            format!("SNMP Scan Results - {}\n\n{}", addr, content),
        )
        .await
        .with_context(|| format!("Failed to write results to {}", output_path))?;
        if let Err(e) = set_secure_permissions_async(&output_path, 0o600).await {
            crate::meprintln!("[!] Failed to set file permissions: {}", e);
        }
        crate::mprintln!(
            "{}",
            format!("[+] Results saved to '{}'", output_path).green()
        );
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "snmp_scanner", native);
