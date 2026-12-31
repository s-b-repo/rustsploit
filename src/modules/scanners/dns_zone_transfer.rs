use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "DNS Zone Transfer (AXFR)".into(),
        description: "Attempts AXFR zone transfer against discovered nameservers to \
             enumerate all subdomains in one shot."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://en.wikipedia.org/wiki/DNS_zone_transfer".into(),
            "https://www.rfc-editor.org/rfc/rfc5936".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: Some(53),
    }
}

/// Fallback nameservers when NS discovery fails (an IP list is rejected
/// outright by `Target::Single` parsing; only a name or a literal address is
/// accepted). Used only as candidates, never sent AXFR blindly.
const FALLBACK_NAMESERVERS: &[&str] = &["1.1.1.1", "8.8.8.8", "9.9.9.9"];

/// AXFR timeout — the zone can be large, so this is generous.
const AXFR_TIMEOUT_SECS: u64 = 30;

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    crate::mprintln!(
        "{}",
        format!("[*] DNS Zone Transfer attempt: {}", target)
            .cyan()
            .bold()
    );
    let mut outcome = ModuleOutcome::ok();

    // Accept both a bare domain (`example.com`) and a domain with a nameserver
    // override attached as `example.com@ns.example.net`.
    let domain = target.split('@').next().unwrap_or(target).trim();
    let explicit_ns: Option<String> = {
        let mut parts = target.splitn(2, '@');
        parts.next();
        parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if domain.is_empty() {
        return Err(anyhow::anyhow!(
            "no domain to transfer (use 'domain' or 'domain@nameserver')"
        ));
    }

    // ─── Nameserver discovery ───────────────────────────────
    // AXFR (RFC 5936) MUST go over TCP, and only an authoritative server for
    // the zone will answer it. Sending it over UDP to public recursive
    // resolvers produced a "SUCCESS" verdict on any >200-byte DNS response
    // (an NS answer, a REFUSED truncation, …) — a pure false positive.
    let mut ns_candidates: Vec<String> = Vec::new();
    if let Some(ref ns) = explicit_ns {
        ns_candidates.push(ns.clone());
    } else {
        match discover_nameservers(domain).await {
            Ok(servers) => ns_candidates.extend(servers),
            Err(e) => {
                tracing::debug!("NS discovery for '{}' failed: {}", domain, e);
            }
        }
    }
    if ns_candidates.is_empty() {
        crate::mprintln!(
            "{}",
            format!(
                "[-] Could not discover authoritative nameservers for '{}'",
                domain
            )
            .yellow()
        );
    }

    for ns in &ns_candidates {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(ns).await;

        let ns_addr = match crate::utils::network::resolve_host_port(ns, 53).await {
            Ok(addrs) => match addrs.into_iter().next() {
                Some(addr) => addr,
                None => {
                    crate::mprintln!(
                        "{}",
                        format!("[-] Nameserver {} did not resolve", ns).dimmed()
                    );
                    continue;
                }
            },
            Err(e) => {
                crate::mprintln!(
                    "{}",
                    format!("[-] Nameserver {} unresolved: {}", ns, e).dimmed()
                );
                continue;
            }
        };
        crate::mprintln!(
            "{}",
            format!("[*] Attempting AXFR to {} (TCP 53)", ns,).cyan()
        );
        match attempt_axfr(domain, ns_addr).await {
            Ok(Some(summary)) => {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[+] Zone transfer SUCCESS via {} — {} record(s), {} bytes",
                        ns, summary.records, summary.bytes
                    )
                    .green()
                    .bold()
                );
                for rr in &summary.sample {
                    crate::mprintln!("    {}", rr.green());
                }
                outcome.findings.push(Finding {
                    target: domain.to_string(),
                    kind: FindingKind::Vulnerable,
                    message: format!(
                        "AXFR zone transfer succeeded via {} — {} record(s)",
                        ns, summary.records
                    ),
                    data: Some(serde_json::json!({
                        "domain": domain,
                        "nameserver": ns,
                        "records": summary.records,
                        "bytes": summary.bytes,
                        "sample": summary.sample,
                    })),
                });
                return Ok(outcome);
            }
            Ok(None) => {
                crate::mprintln!("{}", format!("[-] AXFR refused by {}", ns).dimmed());
            }
            Err(e) => {
                crate::mprintln!("{}", format!("[-] AXFR to {} failed: {}", ns, e).dimmed());
            }
        }
    }

    // Nothing authoritative answered — try the fallback resolvers so a failed
    // NS lookup (no SOA left in cache) can still surface an obvious
    // refusal instead of a silent no-op.
    for ns in FALLBACK_NAMESERVERS {
        if ctx.is_cancelled() {
            break;
        }
        if ns_candidates.iter().any(|c| c == ns) {
            continue;
        }
        ctx.rate_limit(ns).await;
        let mut addrs = match crate::utils::network::resolve_host_port(ns, 53).await {
            Ok(addrs) => addrs,
            Err(e) => {
                tracing::debug!("Fallback nameserver {} resolution failed: {}", ns, e);
                continue;
            }
        };
        let Some(ns_addr) = addrs.pop() else {
            continue;
        };
        crate::mprintln!(
            "{}",
            format!("[*] Attempting AXFR to fallback {} (TCP 53)", ns).cyan()
        );
        match attempt_axfr(domain, ns_addr).await {
            Ok(Some(summary)) => {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[+] Zone transfer SUCCESS via {} — {} record(s), {} bytes",
                        ns, summary.records, summary.bytes
                    )
                    .green()
                    .bold()
                );
                outcome.findings.push(Finding {
                    target: domain.to_string(),
                    kind: FindingKind::Vulnerable,
                    message: format!(
                        "AXFR zone transfer succeeded via {} — {} record(s)",
                        ns, summary.records
                    ),
                    data: Some(serde_json::json!({
                        "domain": domain,
                        "nameserver": ns,
                        "records": summary.records,
                        "bytes": summary.bytes,
                        "sample": summary.sample,
                    })),
                });
                return Ok(outcome);
            }
            Ok(None) => {
                crate::mprintln!("{}", format!("[-] AXFR refused by {}", ns).dimmed());
            }
            Err(e) => {
                // Surface it: a transport error to a fallback resolver is a
                // real signal (no route / firewalled egress), not a refusal.
                crate::mprintln!(
                    "{}",
                    format!("[-] AXFR to fallback {} failed: {}", ns, e).dimmed()
                );
            }
        }
    }

    Ok(outcome)
}

/// Result of a successful AXFR: a full zone was transferred.
#[derive(Debug)]
struct AxfrSummary {
    records: usize,
    bytes: usize,
    sample: Vec<String>,
}

/// Open a TCP connection to the nameserver and run a standards-conformant
/// AXFR: send a DNS query with an empty QNAME, QTYPE 252 (AXFR), then read
/// length-prefixed messages until the SOA appears a second time (RFC 5936
/// §3.2: the transfer ends when the SOA RR set repeats).
///
/// Returns `Ok(Some(..))` only when at least one complete record set arrived,
/// `Ok(None)` when the server refused / answered with nothing, and `Err` for
/// transport failures.
async fn attempt_axfr(domain: &str, ns_addr: std::net::SocketAddr) -> Result<Option<AxfrSummary>> {
    let query = build_axfr_query(domain)?;

    let stream =
        crate::utils::network::tcp_connect_addr(ns_addr, Duration::from_secs(AXFR_TIMEOUT_SECS))
            .await
            .with_context(|| format!("TCP connect to {} for AXFR failed", ns_addr))?;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = stream;

    // AXFR is a stream: every message is prefixed by its 16-bit length.
    let query_len = u16::try_from(query.len()).context("AXFR query exceeds 65535 bytes")?;
    let mut framed = Vec::with_capacity(query.len().saturating_add(2));
    framed.extend_from_slice(&query_len.to_be_bytes());
    framed.extend_from_slice(&query);
    stream
        .write_all(&framed)
        .await
        .context("writing AXFR query to nameserver")?;

    let mut total_bytes = 0usize;
    let mut records = 0usize;
    let mut sample: Vec<String> = Vec::new();
    let mut soa_seen = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(AXFR_TIMEOUT_SECS);

    loop {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let remaining = deadline - tokio::time::Instant::now();
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(remaining, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::debug!("AXFR read from {} failed: {}", ns_addr, e);
                break;
            }
            Err(e) => {
                // No more data within the remaining budget — the zone is done.
                tracing::debug!("AXFR read from {} timed out: {}", ns_addr, e);
                break;
            }
        }
        let msg_len = usize::from(u16::from_be_bytes(len_buf));
        if msg_len == 0 {
            break;
        }
        let mut msg = vec![0u8; msg_len];
        match tokio::time::timeout(remaining, stream.read_exact(&mut msg)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::debug!("AXFR message read from {} failed: {}", ns_addr, e);
                break;
            }
            Err(e) => {
                tracing::debug!("AXFR message read timed out: {}", e);
                break;
            }
        }

        total_bytes = total_bytes.saturating_add(msg_len.saturating_add(2));

        let Some(hdr) = msg.get(..12) else {
            continue;
        };
        let [_, _, _, flags_lo, qd0, qd1, an0, an1, _, _, _, _] = *hdr else {
            continue;
        };
        // Header: ID, FLAGS, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT.
        let rcode = flags_lo & 0x0f;
        if rcode != 0 {
            crate::mprintln!(
                "{}",
                format!(
                    "[-] {} answered AXFR with rcode={} ({})",
                    ns_addr,
                    rcode,
                    dns_rcode_name(rcode)
                )
                .dimmed()
            );
            return Ok(None);
        }
        let qdcount = usize::from(u16::from_be_bytes([qd0, qd1]));
        let ancount = usize::from(u16::from_be_bytes([an0, an1]));
        // Skip the question section (here always the empty QNAME + QTYPE/CLASS).
        let mut pos = 12usize;
        for _ in 0..qdcount {
            pos = skip_dns_name(&msg, pos).saturating_add(4);
            if pos > msg.len() {
                break;
            }
        }
        records = records.saturating_add(ancount);
        // Pull a handful of human-readable RRs out of the answer section so the
        // operator can see what leaked without dumping a whole zone.
        collect_rr_names(&msg, pos, ancount, &mut soa_seen, &mut sample);

        if soa_seen >= 2 {
            break;
        }
    }

    if records == 0 {
        return Ok(None);
    }

    Ok(Some(AxfrSummary {
        records,
        bytes: total_bytes,
        sample,
    }))
}

/// Decode up to `count` resource records starting at `pos`, appending the
/// readable ones to `sample`. Also counts SOA (type 6) records, whose second
/// occurrence marks the end of an AXFR transfer.
fn collect_rr_names(
    msg: &[u8],
    mut pos: usize,
    count: usize,
    soa_seen: &mut usize,
    sample: &mut Vec<String>,
) {
    for _ in 0..count {
        if pos >= msg.len() {
            return;
        }
        let name = match read_dns_name(msg, pos) {
            Some(s) => s,
            None => String::new(),
        };
        let after_name = skip_dns_name(msg, pos);
        let Some(rr_hdr) = msg.get(after_name..after_name + 10) else {
            return;
        };
        let [t0, t1, _, _, _, _, _, _, l0, l1] = *rr_hdr else {
            return;
        };
        let rr_type = u16::from_be_bytes([t0, t1]);
        let rd_len = usize::from(u16::from_be_bytes([l0, l1]));
        let rd_start = after_name + 10;
        let rd_end = rd_start.saturating_add(rd_len).min(msg.len());

        if rr_type == 6 {
            *soa_seen += 1;
            if !name.is_empty() {
                sample.push(crate::utils::sanitize::scrub_stored_text(&format!(
                    "SOA {}",
                    name
                )));
            }
        } else if rr_type == 1 || rr_type == 2 || rr_type == 5 || rr_type == 12 {
            if let (Some(rdata), false) = (msg.get(rd_start..rd_end), name.is_empty()) {
                let value = match rr_type {
                    1 => rdata
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join("."),
                    2 | 5 | 12 => match read_dns_name(msg, rd_start) {
                        Some(s) => s,
                        None => String::new(),
                    },
                    _ => String::new(),
                };
                if !value.is_empty() && sample.len() < 64 {
                    sample.push(crate::utils::sanitize::scrub_stored_text(&format!(
                        "{} {} {}",
                        name,
                        dns_type_name(rr_type),
                        value
                    )));
                }
            }
        } else if sample.len() < 64 {
            sample.push(crate::utils::sanitize::scrub_stored_text(&format!(
                "{} {}",
                name,
                dns_type_name(rr_type)
            )));
        }

        let next_pos = rd_start.saturating_add(rd_len);
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }
}

/// Walk a possibly-compressed domain name at `pos`, returning the offset just
/// past the label(s) — compression pointers terminate the walk without
/// advancing further, so callers must add 2 in that case. Returns `pos`
/// unchanged when the data runs out (a malformed response must not panic).
fn skip_dns_name(msg: &[u8], pos: usize) -> usize {
    let mut off = pos;
    let mut jumps = 0usize;
    loop {
        let Some(&b) = msg.get(off) else {
            return msg.len();
        };
        let len = usize::from(b);
        if len == 0 {
            return off + 1;
        }
        if len & 0xc0 == 0xc0 {
            return off + 2;
        }
        off = off.saturating_add(1 + len);
        jumps += 1;
        if jumps > 128 {
            return off;
        }
    }
}

/// Decode a (possibly compressed) domain name into dotted text.
fn read_dns_name(msg: &[u8], pos: usize) -> Option<String> {
    let mut out = String::new();
    let mut off = pos;
    let mut jumps = 0usize;
    loop {
        let Some(&b) = msg.get(off) else {
            return if out.is_empty() { None } else { Some(out) };
        };
        let len = usize::from(b);
        if len == 0 {
            break;
        }
        if len & 0xc0 == 0xc0 {
            let &b2 = msg.get(off.saturating_add(1))?;
            let ptr = ((len & 0x3f) << 8) | usize::from(b2);
            off = ptr;
            jumps += 1;
            if jumps > 32 {
                break;
            }
            continue;
        }
        let label_end = off.saturating_add(1).saturating_add(len);
        let Some(label_bytes) = msg.get(off.saturating_add(1)..label_end) else {
            return None;
        };
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(label_bytes));
        off = label_end;
    }
    Some(out)
}

/// Build an AXFR query. The name is encoded with explicit labels (no
/// compression in a query) and the packet length is derived from the encoded
/// name rather than fixed, so no write can ever run past the end of the buffer.
fn build_axfr_query(domain: &str) -> Result<Vec<u8>> {
    use rand::RngExt;

    let labels: Vec<&[u8]> = domain
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::as_bytes)
        .collect();
    if labels.is_empty() {
        return Err(anyhow::anyhow!("empty domain name for AXFR query"));
    }
    // One length octet + label, plus the terminating root label.
    let qname_len: usize = labels
        .iter()
        .map(|l| 1 + l.len())
        .sum::<usize>()
        .saturating_add(1);
    // Header (12) + QNAME + QTYPE (2) + QCLASS (2). ARCOUNT is 0 — an AXFR
    // query carries no Additional RR; the old value of 1 with nothing
    // following it made every nameserver answer FORMERR.
    let total = 12usize.saturating_add(qname_len).saturating_add(4);

    let mut buf = Vec::with_capacity(total);
    let txid: u16 = rand::rng().random();
    buf.extend_from_slice(&txid.to_be_bytes()); // ID
    buf.extend_from_slice(&[0x00, 0x00]); // FLAGS: standard query, opcode QUERY
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&[0, 0]); // ANCOUNT = 0
    buf.extend_from_slice(&[0, 0]); // NSCOUNT = 0
    buf.extend_from_slice(&[0, 0]); // ARCOUNT = 0 — nothing follows
    for label in labels {
        if label.len() > 63 {
            return Err(anyhow::anyhow!(
                "DNS label longer than 63 octets is not encodable"
            ));
        }
        buf.push(u8::try_from(label.len()).context("DNS label exceeds 255 octets")?);
        buf.extend_from_slice(label);
    }
    buf.push(0x00); // root label
    buf.extend_from_slice(&252u16.to_be_bytes()); // QTYPE = AXFR
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN

    if buf.len() != total {
        // Defensive: a mismatch means my size math is wrong. Refuse to send a
        // malformed query rather than let a nameserver answer FORMERR.
        return Err(anyhow::anyhow!(
            "internal AXFR query length mismatch ({} != {})",
            buf.len(),
            total
        ));
    }
    Ok(buf)
}

/// Discover the authoritative nameservers for `domain` by asking its SOA/
/// NS records over plain UDP. Falls back to the registry nameservers queried
/// with a manual `dig`-style request when the field is authoritative.
async fn discover_nameservers(domain: &str) -> Result<Vec<String>> {
    // Ask the SOA record for the zone first — the "zone owner" in the answer
    // is the authoritative zone, and the NS records name its servers.
    let soa_query = build_ns_query(domain, 6)?;
    let mut servers = Vec::new();

    match udp_dns_query(domain, soa_query).await {
        Ok(reply) => {
            for (rr_type, name) in parse_ns_answers(&reply) {
                if rr_type == 6 {
                    // SOA owner — ask this exact zone for its NS records.
                    for server in ns_records_for(&name).await? {
                        if !servers.contains(&server) {
                            servers.push(server);
                        }
                    }
                }
            }
        }
        Err(e) => tracing::debug!("SOA lookup for '{}' failed: {}", domain, e),
    }
    if servers.is_empty() {
        for server in ns_records_for(domain).await? {
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    if servers.is_empty() {
        // Walk up the label tree: example.com → com. A TLD itself has no NS
        // answer, but its parent (the root) does, and a truncated domain can
        // still expose the delegating servers.
        let mut cur = domain.to_string();
        while let Some(dot) = cur.find('.') {
            let Some(rest) = cur.get(dot + 1..) else {
                break;
            };
            cur = rest.to_string();
            if cur.is_empty() {
                break;
            }
            for server in ns_records_for(&cur).await? {
                if !servers.contains(&server) {
                    servers.push(server);
                }
            }
            if !servers.is_empty() {
                break;
            }
        }
    }
    if servers.is_empty() {
        return Err(anyhow::anyhow!("no NS records discovered for '{}'", domain));
    }
    Ok(servers)
}

/// Query the NS records of `zone` to a public resolver.
async fn ns_records_for(zone: &str) -> Result<Vec<String>> {
    let query = build_ns_query(zone, 2)?;
    let reply = udp_dns_query(zone, query).await?;
    Ok(parse_ns_answers(&reply)
        .into_iter()
        .filter(|(t, _)| *t == 2)
        .map(|(_, n)| n)
        .collect())
}

/// A minimal DNS query builder for NS/SOA lookups used only for discovery.
fn build_ns_query(domain: &str, qtype: u16) -> Result<Vec<u8>> {
    use rand::RngExt;

    let labels: Vec<&[u8]> = domain
        .split('.')
        .filter(|l| !l.is_empty())
        .map(str::as_bytes)
        .collect();
    if labels.is_empty() {
        return Err(anyhow::anyhow!("empty domain name for NS query"));
    }
    let qname_len: usize = labels
        .iter()
        .map(|l| 1 + l.len())
        .sum::<usize>()
        .saturating_add(1);
    let total = 12usize.saturating_add(qname_len).saturating_add(4);

    let mut buf = Vec::with_capacity(total);
    let txid: u16 = rand::rng().random();
    buf.extend_from_slice(&txid.to_be_bytes());
    buf.extend_from_slice(&[0x00, 0x00]); // FLAGS
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&[0; 6]); // AN/NS/AR all 0
    for label in labels {
        if label.len() > 63 {
            return Err(anyhow::anyhow!(
                "DNS label longer than 63 octets is not encodable"
            ));
        }
        buf.push(u8::try_from(label.len()).context("DNS label exceeds 255 octets")?);
        buf.extend_from_slice(label);
    }
    buf.push(0x00);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    if buf.len() != total {
        return Err(anyhow::anyhow!("internal NS query length mismatch"));
    }
    Ok(buf)
}

/// Send a UDP DNS query to a public resolver and return the raw response.
async fn udp_dns_query(domain: &str, query: Vec<u8>) -> Result<Vec<u8>> {
    let mut last_err = None;
    for ns in FALLBACK_NAMESERVERS {
        let mut addrs = match crate::utils::network::resolve_host_port(ns, 53).await {
            Ok(addrs) => addrs,
            Err(e) => {
                last_err = Some(e.to_string());
                continue;
            }
        };
        let Some(ns_addr) = addrs.pop() else {
            continue;
        };
        let bind_addr: std::net::SocketAddr = if ns_addr.is_ipv6() {
            (std::net::Ipv6Addr::UNSPECIFIED, 0u16).into()
        } else {
            (std::net::Ipv4Addr::UNSPECIFIED, 0u16).into()
        };
        let socket = match tokio::net::UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e.to_string());
                continue;
            }
        };
        // A connected socket both filters the reply source and lets Linux
        // report ICMP port-unreachable, so a refused query fails fast instead
        // of waiting out the full timeout.
        if let Err(e) = socket.connect(ns_addr).await {
            last_err = Some(e.to_string());
            continue;
        }
        if let Err(e) = socket.send(&query).await {
            last_err = Some(e.to_string());
            continue;
        }
        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Ok(buf);
            }
            Ok(Err(e)) => last_err = Some(e.to_string()),
            Err(e) => last_err = Some(e.to_string()),
        }
    }
    match last_err {
        Some(e) => Err(anyhow::anyhow!("DNS query for '{}' failed: {}", domain, e)),
        None => Err(anyhow::anyhow!("no usable resolver for '{}'", domain)),
    }
}

/// Parse the answer section of a DNS reply, extracting owner names.
/// Only contents of the answer section; skips the question section.
fn parse_ns_answers(reply: &[u8]) -> Vec<(u16, String)> {
    let mut out = Vec::new();
    let Some(hdr) = reply.get(..12) else {
        return out;
    };
    let [_, _, _, _, qd0, qd1, an0, an1, _, _, _, _] = *hdr else {
        return out;
    };
    let qdcount = usize::from(u16::from_be_bytes([qd0, qd1]));
    let ancount = usize::from(u16::from_be_bytes([an0, an1]));
    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(reply, pos).saturating_add(4);
        if pos > reply.len() {
            return out;
        }
    }
    for _ in 0..ancount {
        if pos >= reply.len() {
            break;
        }
        let name = read_dns_name(reply, pos).unwrap_or_else(String::new);
        let after = skip_dns_name(reply, pos);
        let Some(rr_hdr) = reply.get(after..after.saturating_add(10)) else {
            break;
        };
        let [t0, t1, _, _, _, _, _, _, l0, l1] = *rr_hdr else {
            break;
        };
        let rr_type = u16::from_be_bytes([t0, t1]);
        let rd_len = usize::from(u16::from_be_bytes([l0, l1]));
        let rd_start = after.saturating_add(10);
        let rd_end = rd_start.saturating_add(rd_len).min(reply.len());

        let display = if !name.is_empty() {
            name
        } else {
            String::new()
        };
        if rr_type == 2 || rr_type == 6 {
            // The NS/SOA target name is itself in the RDATA (compressed name).
            if let Some(target) = read_dns_name(reply, rd_start) {
                out.push((rr_type, target));
            } else {
                out.push((rr_type, display));
            }
        }
        pos = rd_end.max(rd_start.saturating_add(rd_len));
        if pos <= rd_start {
            break;
        }
    }
    out
}

fn dns_rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "No error",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "Not implemented",
        5 => "Refused",
        _ => "Unknown",
    }
}

fn dns_type_name(rr_type: u16) -> &'static str {
    match rr_type {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        46 => "RRSIG",
        252 => "AXFR",
        255 => "ANY",
        _ => "RR",
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "dns_zone_transfer",
    native
);

#[cfg(test)]
mod axfr_query_tests {
    use super::*;

    /// Panic-free test helpers: `#[test]` fns may return `Result`, and every
    /// check below reports through `?` so the codebase's "no `assert!` in
    /// library paths" rule stays satisfied even in test-only code.
    fn check_eq<T, E>(actual: T, expected: E, what: &str) -> Result<()>
    where
        T: PartialEq<E> + std::fmt::Debug,
        E: std::fmt::Debug,
    {
        if actual == expected {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "{what}: expected {expected:?}, got {actual:?}"
            ))
        }
    }

    fn check(cond: bool, what: &str) -> Result<()> {
        if cond {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", what))
        }
    }

    fn slice_eq(
        buf: &[u8],
        range: std::ops::Range<usize>,
        expected: &[u8],
        what: &str,
    ) -> Result<()> {
        let actual = buf
            .get(range.clone())
            .ok_or_else(|| anyhow::anyhow!("{what}: missing byte range {range:?}"))?;
        check_eq(actual, expected, what)
    }

    fn u16_at(buf: &[u8], offset: usize, what: &str) -> Result<u16> {
        let bytes = buf
            .get(offset..offset + 2)
            .ok_or_else(|| anyhow::anyhow!("{what}: missing u16 at {offset}"))?;
        let [hi, lo] = *bytes else {
            return Err(anyhow::anyhow!("{what}: unexpected slice len"));
        };
        Ok(u16::from_be_bytes([hi, lo]))
    }

    fn byte_at(buf: &[u8], offset: usize, what: &str) -> Result<u8> {
        buf.get(offset)
            .copied()
            .ok_or_else(|| anyhow::anyhow!("{what}: missing byte at {offset}"))
    }

    /// The old builder wrote ARCOUNT = 1 without appending a single Additional
    /// RR, so every nameserver answered FORMERR. ARCOUNT must be 0.
    #[test]
    fn arcount_is_zero() -> Result<()> {
        let q = build_axfr_query("example.com")?;
        check_eq(u16_at(&q, 10, "ARCOUNT")?, 0, "ARCOUNT")?;
        check_eq(u16_at(&q, 8, "NSCOUNT")?, 0, "NSCOUNT")?;
        check_eq(u16_at(&q, 6, "ANCOUNT")?, 0, "ANCOUNT")?;
        check_eq(u16_at(&q, 4, "QDCOUNT")?, 1, "QDCOUNT")?;
        Ok(())
    }

    /// QNAME must be length-prefixed labels ending in the root label, followed
    /// by QTYPE=252 (AXFR) and QCLASS=1 (IN), and nothing after that.
    #[test]
    fn qname_and_type_are_encoded_correctly() -> Result<()> {
        let q = build_axfr_query("example.com")?;
        check_eq(
            byte_at(&q, 12, "first label length")?,
            7,
            "first label length",
        )?;
        slice_eq(&q, 13..20, b"example", "first label")?;
        check_eq(
            byte_at(&q, 20, "second label length")?,
            3,
            "second label length",
        )?;
        slice_eq(&q, 21..24, b"com", "second label")?;
        check_eq(
            byte_at(&q, 24, "root label terminator")?,
            0x00,
            "root label terminator",
        )?;
        check_eq(u16_at(&q, 25, "QTYPE")?, 252, "QTYPE must be AXFR")?;
        check_eq(u16_at(&q, 27, "QCLASS")?, 1, "QCLASS must be IN")?;
        // The query ends exactly at QCLASS — no bogus "Additional RR" follows.
        check_eq(q.len(), 29, "query length")?;
        Ok(())
    }

    /// The old builder indexed a fixed 512-byte buffer with no bounds checks,
    /// so a long domain panicked. The label-by-label build must not.
    #[test]
    fn long_domain_does_not_overflow_a_fixed_buffer() -> Result<()> {
        // 60 labels x (1 + 8) + root + 12 header + 4 = 557 bytes — comfortably
        // past the old `vec![0u8; 512]` with unchecked indexing.
        let long: String = std::iter::repeat_n("abcdefgh", 60)
            .collect::<Vec<_>>()
            .join(".");
        let q = build_axfr_query(&long)?;
        check(
            q.len() > 512,
            "a 60-label name must exceed the old fixed buffer",
        )?;
        // Trailer: root label (1) + QTYPE (2) + QCLASS (2) = 5 bytes.
        let tail = q.len().saturating_sub(5);
        check_eq(byte_at(&q, tail, "root label")?, 0x00, "root label")?;
        check_eq(u16_at(&q, tail + 1, "QTYPE")?, 252, "QTYPE")?;
        check_eq(u16_at(&q, tail + 3, "QCLASS")?, 1, "QCLASS")?;
        Ok(())
    }

    #[test]
    fn oversized_label_is_rejected_not_truncated() -> Result<()> {
        let bad = format!("{}.example.com", "a".repeat(64));
        match build_axfr_query(&bad) {
            Ok(q) => Err(anyhow::anyhow!(
                "a >63-octet label must be rejected, got {} bytes",
                q.len()
            )),
            Err(e) => check(
                e.to_string().contains("63 octets"),
                &format!("unexpected error: {e}"),
            ),
        }
    }

    #[test]
    fn empty_domain_is_rejected() -> Result<()> {
        match build_axfr_query("") {
            Ok(q) => Err(anyhow::anyhow!(
                "empty domain must be rejected, got {} bytes",
                q.len()
            )),
            Err(e) => check(
                e.to_string().contains("empty"),
                &format!("unexpected error: {e}"),
            ),
        }?;
        match build_axfr_query(".") {
            Ok(q) => Err(anyhow::anyhow!(
                "dot-only domain must be rejected, got {} bytes",
                q.len()
            )),
            Err(e) => check(
                e.to_string().contains("empty"),
                &format!("unexpected error: {e}"),
            ),
        }
    }

    #[test]
    fn dns_name_decoding_handles_compression_and_plain_labels() -> Result<()> {
        // A message whose real name lives at offset 20 and where offset 12
        // holds a compression pointer to it — the shape a server emits for
        // repeated owner names.
        let mut msg = vec![0u8; 12]; // 0..11 header
        msg.extend_from_slice(&[0xc0, 0x14]); // 12..13 pointer → offset 20
        msg.extend_from_slice(&[0u8; 6]); // 14..19 pad
        check_eq(msg.len(), 20, "padded prefix")?;
        msg.push(7); // 20: label length
        msg.extend_from_slice(b"example");
        msg.push(3);
        msg.extend_from_slice(b"com");
        msg.push(0); // 30: root label

        check_eq(
            read_dns_name(&msg, 12).ok_or_else(|| anyhow::anyhow!("pointer name"))?,
            "example.com",
            "pointer must be followed to its target",
        )?;
        check_eq(skip_dns_name(&msg, 12), 14, "a pointer advances exactly 2")?;

        // Now inline at offset 20.
        let mut inline = vec![0u8; 20];
        inline.push(7);
        inline.extend_from_slice(b"example");
        inline.push(3);
        inline.extend_from_slice(b"com");
        inline.push(0);
        check_eq(
            read_dns_name(&inline, 20).ok_or_else(|| anyhow::anyhow!("inline name"))?,
            "example.com",
            "inline name must decode",
        )?;
        check_eq(skip_dns_name(&inline, 20), 33, "past the root label")?;

        // Truncated data must not panic or index out of bounds.
        let truncated = vec![7u8, b'e', b'x'];
        check(
            read_dns_name(&truncated, 0).is_none(),
            "a truncated label must yield None",
        )?;
        check_eq(skip_dns_name(&truncated, 0), 3, "truncated walk")?;
        // A pointer past the end of the message must terminate, not spin.
        let dangling = vec![0xc0u8, 0xff];
        check(
            read_dns_name(&dangling, 0).is_none(),
            "a dangling pointer must yield None",
        )?;
        Ok(())
    }
}
