//! NetBIOS Name Service (NBNS) Scanner
//!
//! Sends NBNS name queries to port 137/UDP to discover Windows hosts,
//! extracting NetBIOS names, domain/workgroup, MAC addresses, and
//! service flags.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{
    cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_port, cfg_prompt_yes_no,
};
use anyhow::{Context, Result};
use colored::Colorize;
use rand::RngExt;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::time::timeout;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "NetBIOS Name Service Scanner".into(),
        description: "Sends NBNS name queries to UDP port 137 to discover Windows hosts \
            on a network. Extracts NetBIOS computer names, domain/workgroup memberships, \
            MAC addresses, and service type flags. Useful for Windows network reconnaissance."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://www.rfc-editor.org/rfc/rfc1002".into(),
            "https://book.hacktricks.wiki/en/network-services-pentesting/137-138-139-pentesting-netbios.html".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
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
        "║   NetBIOS Name Service (NBNS) Scanner                        ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Discover Windows hosts via NBNS queries (UDP 137)          ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Build an NBNS wildcard name query packet and return `(packet, txn_id)`.
/// Query name "*" encoded as CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
fn build_nbns_query() -> (Vec<u8>, u16) {
    let txn_id: u16 = rand::rng().random();

    let mut packet = Vec::with_capacity(50);

    // Transaction ID (2 bytes)
    packet.extend_from_slice(&txn_id.to_be_bytes());

    // Flags: 0x0000 (standard query, no recursion)
    packet.push(0x00);
    packet.push(0x00);

    // Questions: 1
    packet.push(0x00);
    packet.push(0x01);

    // Answer RRs: 0
    packet.push(0x00);
    packet.push(0x00);

    // Authority RRs: 0
    packet.push(0x00);
    packet.push(0x00);

    // Additional RRs: 0
    packet.push(0x00);
    packet.push(0x00);

    // Query name: encoded "*" = 0x20 length, then CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, then 0x00
    // NetBIOS first-level encoding: each byte -> 2 chars (high nibble + 'A', low nibble + 'A')
    // '*' = 0x2A -> high = 2 -> 'C', low = A -> 'K' -> "CK"
    // pad with 0x00 -> 'A','A' x 15 times
    packet.push(0x20); // Length of encoded name (32 bytes)
    // "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" (32 chars)
    packet.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    packet.push(0x00); // Name terminator

    // Query type: NBSTAT (0x0021)
    packet.push(0x00);
    packet.push(0x21);

    // Query class: IN (0x0001)
    packet.push(0x00);
    packet.push(0x01);

    (packet, txn_id)
}

/// NetBIOS name entry type suffixes
fn nbns_suffix_name(suffix: u8) -> &'static str {
    match suffix {
        0x00 => "Workstation",
        0x03 => "Messenger",
        0x06 => "RAS Server",
        0x1B => "Domain Master Browser",
        0x1C => "Domain Controller",
        0x1D => "Master Browser",
        0x1E => "Browser Service Elections",
        0x1F => "NetDDE",
        0x20 => "File Server",
        0x21 => "RAS Client",
        0x22 => "MS Exchange Interchange",
        0x23 => "MS Exchange Store",
        0x24 => "MS Exchange Directory",
        0x2B => "Lotus Notes Server",
        0x30 => "Modem Sharing Server",
        0x43 => "SMS Client Remote Control",
        0x44 => "SMS Admin Remote Control",
        0x45 => "SMS Client Remote Chat",
        0x46 => "SMS Client Remote Transfer",
        0x4C => "DEC Pathworks TCP/IP",
        0x52 => "DEC Pathworks TCP/IP",
        0xBE => "Network Monitor Agent",
        0xBF => "Network Monitor Application",
        _ => "Unknown",
    }
}

#[derive(Debug, Clone)]
struct NbnsEntry {
    name: String,
    suffix: u8,
    is_group: bool,
}

#[derive(Debug, Clone)]
struct NbnsResult {
    host: String,
    entries: Vec<NbnsEntry>,
    mac_address: String,
}

impl std::fmt::Display for NbnsResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} | MAC: {}", self.host, self.mac_address)?;
        if let Some(name) = self.get_computer_name() {
            write!(f, " | Name: {}", name)?;
        }
        if let Some(domain) = self.get_domain() {
            write!(f, " | Domain: {}", domain)?;
        }
        Ok(())
    }
}

impl NbnsResult {
    fn get_computer_name(&self) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.suffix == 0x00 && !e.is_group)
            .map(|e| e.name.as_str())
    }

    fn get_domain(&self) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.suffix == 0x00 && e.is_group)
            .map(|e| e.name.as_str())
    }
}

/// Parse an NBNS response packet
fn parse_nbns_response(data: &[u8], host: &str, expected_txn_id: u16) -> Option<NbnsResult> {
    // Minimum NBNS response: 12 (header) + question/answer
    if data.len() < 50 {
        return None;
    }

    // Verify Transaction ID and QR response bit (0x80)
    let resp_txn_id = u16::from_be_bytes([*data.first()?, *data.get(1)?]);
    if resp_txn_id != expected_txn_id {
        tracing::debug!(
            "NBNS reply TXID {:#06x} != probe {:#06x}",
            resp_txn_id,
            expected_txn_id
        );
        return None;
    }
    if (*data.get(2)? & 0x80) == 0 {
        return None;
    }

    // Check answer count > 0
    let answer_count = u16::from_be_bytes([*data.get(6)?, *data.get(7)?]);
    if answer_count == 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([*data.get(4)?, *data.get(5)?]);

    // Skip header (12 bytes) + any question entries (NBSTAT responses typically have QDCOUNT == 0)
    let mut offset: usize = 12;

    for _ in 0..qdcount {
        // Skip question name (0x00 terminator or 0xC0 compression pointer)
        while let Some(&b) = data.get(offset) {
            if b == 0x00 {
                offset = offset.checked_add(1)?;
                break;
            }
            if b & 0xC0 == 0xC0 {
                offset = offset.checked_add(2)?;
                break;
            }
            let label_len = usize::from(b);
            offset = offset.checked_add(1)?.checked_add(label_len)?;
        }

        // Skip QTYPE (2) + QCLASS (2)
        offset = offset.checked_add(4)?;
        if offset >= data.len() {
            return None;
        }
    }

    // Skip answer name (compression pointer or labels, optionally terminated by pointer)
    let mut terminated = false;
    while let Some(&b) = data.get(offset) {
        if b == 0x00 {
            offset = offset.checked_add(1)?;
            terminated = true;
            break;
        }
        if b & 0xC0 == 0xC0 {
            offset = offset.checked_add(2)?;
            terminated = true;
            break;
        }
        let label_len = usize::from(b);
        offset = offset.checked_add(1)?.checked_add(label_len)?;
    }
    if !terminated {
        return None;
    }

    // Skip TYPE (2) + CLASS (2) + TTL (4) = 8 bytes
    offset = offset.checked_add(8)?;

    // RDLENGTH
    let rdlength = usize::from(u16::from_be_bytes([
        *data.get(offset)?,
        *data.get(offset.checked_add(1)?)?,
    ]));
    offset = offset.checked_add(2)?;

    if rdlength < 1 || offset.checked_add(rdlength)? > data.len() {
        return None;
    }

    // Number of names — cap stored entries to prevent DoS, but advance MAC offset
    // past ALL reported entries so MAC is read from the true UNIT_ID field.
    let total_names = usize::from(*data.get(offset)?);
    let num_names = std::cmp::min(total_names, 50);
    offset = offset.checked_add(1)?;
    let entries_start = offset;

    let mut entries = Vec::new();

    for _ in 0..num_names {
        // Each entry: 15 bytes name + 1 byte suffix + 2 bytes flags = 18 bytes
        let entry_end = offset.checked_add(18)?;
        if entry_end > data.len() {
            break;
        }

        let name_end = offset.checked_add(15)?;
        let name_bytes = data.get(offset..name_end)?;
        let raw_name = String::from_utf8_lossy(name_bytes);
        let name = crate::utils::sanitize::scrub_stored_text(raw_name.trim());
        let suffix = *data.get(name_end)?;
        let flags_offset = offset.checked_add(16)?;
        let flags = u16::from_be_bytes([
            *data.get(flags_offset)?,
            *data.get(flags_offset.checked_add(1)?)?,
        ]);
        let is_group = flags & 0x8000 != 0;
        offset = entry_end;

        entries.push(NbnsEntry {
            name,
            suffix,
            is_group,
        });
    }

    // MAC address: 6 bytes immediately after all `total_names` entries
    let mac_offset = entries_start.checked_add(total_names.checked_mul(18)?)?;
    let mac = if let Some(mac_bytes) = mac_offset
        .checked_add(6)
        .and_then(|end| data.get(mac_offset..end))
    {
        let mut s = String::with_capacity(17);
        for (i, &byte) in mac_bytes.iter().enumerate() {
            if i > 0 {
                s.push(':');
            }
            let pair = crate::native::hex::byte_to_upper(byte);
            if let Some(&hi) = pair.first() {
                s.push(hi as char);
            }
            if let Some(&lo) = pair.get(1) {
                s.push(lo as char);
            }
        }
        s
    } else {
        "00:00:00:00:00:00".to_string()
    };

    Some(NbnsResult {
        host: host.to_string(),
        entries,
        mac_address: mac,
    })
}

/// Send NBNS query and parse response
async fn query_nbns(
    socket: &tokio::net::UdpSocket,
    remote: SocketAddr,
    timeout_dur: Duration,
) -> Result<Option<NbnsResult>> {
    let (packet, txn_id) = build_nbns_query();

    // A connected socket both filters the reply source (so an unrelated host
    // answering this ephemeral port can't fake an NBNS result) and makes Linux
    // deliver ICMP Port Unreachable to `recv` — an unconnected socket never
    // sees it, so every closed port waited out the full timeout.
    socket
        .connect(remote)
        .await
        .context("Failed to connect NBNS socket")?;

    socket
        .send(&packet)
        .await
        .context("Failed to send NBNS query")?;

    let mut buf = [0u8; 4096];
    match timeout(timeout_dur, socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            // Pass the peer IP as a display string; `parse_nbns_response` only
            // uses it to fill the result's `host` field.
            let slice = buf.get(..n).unwrap_or(&[]);
            Ok(parse_nbns_response(slice, &remote.ip().to_string(), txn_id))
        }
        Ok(Err(e)) => {
            tracing::debug!("NBNS recv error: {e}");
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
        .context("nbns_scanner requires a single-host target")?;

    display_banner();

    let mut outcome = ModuleOutcome::ok();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let port = cfg_prompt_port("port", "NBNS port", 137).await?;
    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Query timeout (seconds)", 5, 1, 300).await?)
            .context("timeout out of range")?;
    let retries =
        u32::try_from(cfg_prompt_int_range("retries", "Number of retries", 2, 1, 5).await?)
            .context("retries out of range")?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;
    let output_path = if save_results {
        let default_name = format!(
            "nbns_scan_results_{}.txt",
            target.replace(['/', ':', '.', '[', ']', '\\'], "_")
        );
        Some(cfg_prompt_output_file("output_file", "Output file", &default_name).await?)
    } else {
        None
    };

    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let timeout_dur = Duration::from_secs(timeout_secs);
    // Resolve once, in the target's address family. A bare IPv6 literal plus
    // `:port` is not a parseable SocketAddr, and `udp_bind(None)` would bind the
    // IPv4 wildcard and fail `send_to` on an IPv6 target with EAFNOSUPPORT.
    let remote = timeout(
        timeout_dur,
        crate::utils::network::resolve_host_port_one(target, port),
    )
    .await
    .with_context(|| format!("DNS resolution timed out for '{}'", target))?
    .with_context(|| format!("Failed to resolve target '{}'", target))?;
    let addr = crate::utils::network::format_host_port(target, port);

    let socket = crate::utils::udp_bind(Some(remote.ip()))
        .await
        .context("Failed to bind UDP socket")?;

    crate::mprintln!();
    crate::mprintln!("{}", format!("[*] Querying {} ...", addr).bold());

    let mut result: Option<NbnsResult> = None;

    for attempt in 1..=retries {
        if ctx.is_cancelled() {
            break;
        }
        if retries > 1 {
            crate::mprintln!(
                "{}",
                format!("  [*] Attempt {}/{}", attempt, retries).dimmed()
            );
        }

        ctx.rate_limit(target).await;
        match query_nbns(&socket, remote, timeout_dur).await {
            Ok(Some(r)) => {
                result = Some(r);
                break;
            }
            Ok(None) => {
                if attempt < retries && !ctx.is_cancelled() {
                    crate::mprintln!("{}", "  [-] No response, retrying...".dimmed());
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
            Err(e) => {
                crate::mprintln!("{}", format!("  [!] Error: {}", e).yellow());
                if attempt < retries && !ctx.is_cancelled() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    }

    // Display results
    crate::mprintln!();
    crate::mprintln!("{}", "=== NBNS Query Results ===".bold());
    crate::mprintln!("  Target: {}", addr);

    match &result {
        Some(r) => {
            if let Some(name) = r.get_computer_name() {
                crate::mprintln!("  {}", format!("Computer Name:  {}", name).green().bold());
            }
            if let Some(domain) = r.get_domain() {
                crate::mprintln!("  {}", format!("Domain/Group:   {}", domain).green());
            }
            crate::mprintln!("  {}", format!("MAC Address:    {}", r.mac_address).green());

            if r.mac_address == "00:00:00:00:00:00" {
                crate::mprintln!(
                    "  {}",
                    "[*] Null MAC may indicate Samba/non-Windows NBNS".dimmed()
                );
            }

            crate::mprintln!();
            crate::mprintln!("  {}", "NetBIOS Name Table:".bold());
            crate::mprintln!(
                "  {:<20} {:<6} {:<8} {}",
                "Name",
                "Suffix",
                "Type",
                "Service"
            );
            crate::mprintln!("  {}", "-".repeat(60));

            for entry in &r.entries {
                let type_str = if entry.is_group { "GROUP" } else { "UNIQUE" };
                let service = nbns_suffix_name(entry.suffix);
                let line = format!(
                    "  {:<20} 0x{:02X}   {:<8} {}",
                    entry.name, entry.suffix, type_str, service
                );

                if entry.suffix == 0x20 {
                    crate::mprintln!("{}", line.green()); // File server
                } else if entry.suffix == 0x1C || entry.suffix == 0x1B {
                    crate::mprintln!("{}", line.red().bold()); // Domain controller
                } else {
                    crate::mprintln!("{}", line);
                }
            }

            // Check for interesting services
            let has_file_server = r.entries.iter().any(|e| e.suffix == 0x20);
            let has_dc = r
                .entries
                .iter()
                .any(|e| e.suffix == 0x1C || e.suffix == 0x1B);

            crate::mprintln!();
            if has_file_server {
                crate::mprintln!("{}", "[+] File sharing service detected (0x20)".green());
            }
            if has_dc {
                crate::mprintln!("{}", "[!] Domain Controller detected!".red().bold());
            }

            let computer_name = r.get_computer_name().map(|s| s.to_string());
            let domain = r.get_domain().map(|s| s.to_string());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Banner,
                message: format!(
                    "NBNS host {} (computer={:?} domain={:?} mac={})",
                    target,
                    computer_name.as_deref().unwrap_or("?"),
                    domain.as_deref().unwrap_or("?"),
                    r.mac_address,
                ),
                data: Some(serde_json::json!({
                    "host": target,
                    "computer_name": computer_name,
                    "domain": domain,
                    "mac": r.mac_address,
                    "is_dc": has_dc,
                    "is_file_server": has_file_server,
                })),
            });
        }
        None => {
            crate::mprintln!("  {}", "No response received.".dimmed());
            crate::mprintln!();
            crate::mprintln!("{}", "[-] Host did not respond to NBNS query.".yellow());
            crate::mprintln!(
                "{}",
                "    Possible reasons: host down, filtered, or not running NetBIOS.".dimmed()
            );
        }
    }

    if let (Some(output_path), Some(r)) = (output_path, &result) {
        let mut content = format!("NBNS Scan Results - {}\n\n", addr);
        content.push_str(&format!("MAC: {}\n", r.mac_address));
        if let Some(name) = r.get_computer_name() {
            content.push_str(&format!("Computer: {}\n", name));
        }
        if let Some(domain) = r.get_domain() {
            content.push_str(&format!("Domain: {}\n", domain));
        }
        content.push_str("\nName Table:\n");
        for entry in &r.entries {
            let type_str = if entry.is_group { "GROUP" } else { "UNIQUE" };
            content.push_str(&format!(
                "  {} 0x{:02X} {} {}\n",
                entry.name,
                entry.suffix,
                type_str,
                nbns_suffix_name(entry.suffix)
            ));
        }
        tokio::fs::write(&output_path, content)
            .await
            .with_context(|| format!("Failed to write results to {}", output_path))?;
        if let Err(e) = crate::utils::set_secure_permissions(&output_path, 0o600) {
            crate::meprintln!("[!] Failed to set file permissions: {}", e);
        }
        crate::mprintln!(
            "{}",
            format!("[+] Results saved to '{}'", output_path).green()
        );
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "nbns_scanner", native);
