use pnet_packet::Packet;
use pnet_packet::icmp::IcmpPacket;
use pnet_packet::icmp::{self, IcmpTypes, echo_reply, echo_request};
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::{self, MutableIpv4Packet};
use pnet_packet::tcp::{self, MutableTcpPacket, TcpFlags};
use pnet_packet::udp::{self, MutableUdpPacket};
use std::io::Read;

use rand::RngExt;
use rand::distr::Alphanumeric;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

use colored::Colorize;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use anyhow::{Context, Result, anyhow, bail};

const IPV4_FLAG_DF: u8 = 2;

const USE_RANDOM_OS_SIG: bool = true;
const SPOOF_SRC_IP_CONFIG: Option<&str> = None;
const JITTER_RANGE: (f32, f32) = (0.2, 1.1);
const MAX_TTL: u8 = 30;
const PROBE_COUNT: usize = 3;
const DECOY_PROB: f64 = 0.35;

#[derive(Debug, Clone)]
struct OsSignatureParams {
    id: u16,
    tos: u8,
    df_flag: bool,
}

fn generate_os_signature() -> OsSignatureParams {
    let mut rng = rand::rng();
    if !USE_RANDOM_OS_SIG {
        return OsSignatureParams {
            id: rng.random(),
            tos: 0,
            df_flag: false,
        };
    }

    let sigs = [
        OsSignatureParams {
            id: rng.random_range(0x4000..=0xffff),
            tos: 0,
            df_flag: true,
        },
        OsSignatureParams {
            id: rng.random(),
            tos: 0,
            df_flag: false,
        },
        OsSignatureParams {
            id: rng.random(),
            tos: 0,
            df_flag: true,
        },
        OsSignatureParams {
            id: rng.random(),
            tos: 0x10,
            df_flag: false,
        },
    ];
    let idx = rng.random_range(0..sigs.len());
    sigs.get(idx).cloned().unwrap_or(OsSignatureParams {
        id: rng.random(),
        tos: 0,
        df_flag: false,
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ProbeProtocolType {
    Icmp,
    Udp,
    Tcp,
}

impl ProbeProtocolType {
    fn to_ip_next_header_protocol(self) -> pnet_packet::ip::IpNextHeaderProtocol {
        match self {
            ProbeProtocolType::Icmp => IpNextHeaderProtocols::Icmp,
            ProbeProtocolType::Udp => IpNextHeaderProtocols::Udp,
            ProbeProtocolType::Tcp => IpNextHeaderProtocols::Tcp,
        }
    }

    fn to_string_lc(self) -> String {
        match self {
            ProbeProtocolType::Icmp => "icmp".to_string(),
            ProbeProtocolType::Udp => "udp".to_string(),
            ProbeProtocolType::Tcp => "tcp".to_string(),
        }
    }
}

#[derive(Debug)]
struct ReceivedIcmpInfo {
    icmp_type: u8,
    description: String,
}

#[derive(Debug)]
struct ProbeSingleResponse {
    source_ip: Ipv4Addr,
    rtt_ms: f32,
    icmp_info: ReceivedIcmpInfo,
    probe_protocol_used: String,
}

fn craft_probe_packet(
    dst_ip: Ipv4Addr,
    current_ttl: u8,
    src_ip_override: Option<Ipv4Addr>,
    icmp_id_val: u16,
    icmp_seq_val: u16,
) -> Result<(Vec<u8>, ProbeProtocolType, OsSignatureParams)> {
    const IPV4_HEADER_LEN: usize = 20;

    let mut rng = rand::rng();
    let sig = generate_os_signature();

    let mut protocol_type = ProbeProtocolType::Icmp;
    if rng.random_bool(DECOY_PROB) {
        protocol_type = if rng.random_bool(0.5) {
            ProbeProtocolType::Udp
        } else {
            ProbeProtocolType::Tcp
        };
    }

    let payload_size = rng.random_range(24..=56);
    let payload: Vec<u8> = rng
        .clone()
        .sample_iter(&Alphanumeric)
        .take(payload_size)
        .collect();

    let src_ip = src_ip_override
        .or_else(|| {
            SPOOF_SRC_IP_CONFIG.and_then(|s| match s.parse::<Ipv4Addr>() {
                Ok(ip) => Some(ip),
                Err(e) => {
                    tracing::warn!("Invalid SPOOF_SRC_IP_CONFIG '{}': {}", s, e);
                    None
                }
            })
        })
        .unwrap_or(Ipv4Addr::UNSPECIFIED);

    let (transport_header_len, transport_packet_data) = match protocol_type {
        ProbeProtocolType::Icmp => {
            let mut buf = vec![0u8; 8 + payload.len()];
            let mut pkt = echo_request::MutableEchoRequestPacket::new(&mut buf)
                .ok_or_else(|| anyhow!("Failed to create EchoRequest"))?;
            pkt.set_icmp_type(IcmpTypes::EchoRequest);
            pkt.set_icmp_code(echo_request::IcmpCodes::NoCode);
            pkt.set_identifier(icmp_id_val);
            pkt.set_sequence_number(icmp_seq_val);
            pkt.set_payload(&payload);
            let view = IcmpPacket::new(pkt.packet())
                .ok_or_else(|| anyhow!("Failed to create ICMP view"))?;
            pkt.set_checksum(icmp::checksum(&view));
            (buf.len(), buf)
        }
        ProbeProtocolType::Udp => {
            let mut buf = vec![0u8; 8 + payload.len()];
            let udp_len = u16::try_from(buf.len()).context("UDP packet length exceeds u16")?;
            let mut pkt = MutableUdpPacket::new(&mut buf)
                .ok_or_else(|| anyhow!("Failed to create UDP packet"))?;
            pkt.set_source(rng.random_range(33434..=65535));
            pkt.set_destination(rng.random_range(33434..=65535));
            pkt.set_length(udp_len);
            pkt.set_payload(&payload);
            pkt.set_checksum(udp::ipv4_checksum(&pkt.to_immutable(), &src_ip, &dst_ip));
            (buf.len(), buf)
        }
        ProbeProtocolType::Tcp => {
            let mut buf = vec![0u8; 20 + payload.len()];
            let mut pkt = MutableTcpPacket::new(&mut buf)
                .ok_or_else(|| anyhow!("Failed to create TCP packet"))?;
            pkt.set_source(rng.random_range(33434..=65535));
            pkt.set_destination(rng.random_range(33434..=65535));
            pkt.set_sequence(rng.random());
            pkt.set_acknowledgement(0);
            pkt.set_data_offset(5);
            pkt.set_flags(TcpFlags::SYN);
            pkt.set_window(rng.random_range(1024..=65535));
            pkt.set_urgent_ptr(0);
            pkt.set_payload(&payload);
            pkt.set_checksum(tcp::ipv4_checksum(&pkt.to_immutable(), &src_ip, &dst_ip));
            (buf.len(), buf)
        }
    };

    let total_len_usize = IPV4_HEADER_LEN + transport_header_len;
    let total_len = u16::try_from(total_len_usize).context("IPv4 packet length exceeds u16")?;
    let mut ip_buf = vec![0u8; total_len_usize];

    {
        let mut ip = MutableIpv4Packet::new(&mut ip_buf)
            .ok_or_else(|| anyhow!("Failed to create IPv4 packet"))?;
        ip.set_version(4);
        ip.set_header_length(5);
        ip.set_total_length(total_len);
        ip.set_identification(sig.id);
        ip.set_ttl(current_ttl);
        ip.set_next_level_protocol(protocol_type.to_ip_next_header_protocol());
        ip.set_source(src_ip);
        ip.set_destination(dst_ip);
        ip.set_dscp(sig.tos >> 2);
        ip.set_ecn(sig.tos & 0x03);
        let mut flags: u8 = 0;
        if sig.df_flag {
            flags |= IPV4_FLAG_DF;
        }
        ip.set_flags(flags);
        ip.set_payload(&transport_packet_data);
        ip.set_checksum(ipv4::checksum(&ip.to_immutable()));
    }

    Ok((ip_buf, protocol_type, sig))
}

/// One sender + receiver raw-socket pair, created ONCE per traceroute run.
///
/// The old code created and closed a fresh pair inside
/// `send_and_receive_one`, i.e. two raw sockets per probe (up to
/// MAX_TTL x PROBE_COUNT = 90 pairs per run) and parked a `spawn_blocking`
/// thread on a 200 ms socket read timeout for every 10 ms poll iteration.
/// Reusing a single pair removes that syscall churn, and the receiver is
/// registered with the tokio reactor via `AsyncFd` so a read parks an
/// async task on fd readiness instead of burning a blocking worker per poll.
struct ProbeSockets {
    sender: Socket,
    receiver_fd: tokio::io::unix::AsyncFd<Socket>,
}

impl ProbeSockets {
    fn new() -> Result<Self> {
        let sender = Socket::new(
            Domain::IPV4,
            Type::RAW,
            Some(crate::native::network::raw_protocol()),
        )
        .context("Failed to create sender raw socket")?;
        sender
            .set_header_included_v4(true)
            .context("Failed to set IP_HDRINCL on sender socket")?;

        // AsyncFd requires a non-blocking source: the reactor drives readiness
        // and a deliberately spurious wakeup is handled by the read loop.
        let receiver = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
            .context("Failed to create receiver raw socket for ICMP")?;
        receiver
            .set_nonblocking(true)
            .context("Failed to set O_NONBLOCK on receiver socket")?;

        let receiver_fd = tokio::io::unix::AsyncFd::new(receiver)
            .map_err(std::io::Error::other)
            .context("Failed to register receiver socket with the reactor")?;

        Ok(Self {
            sender,
            receiver_fd,
        })
    }

    /// Send one probe packet to the target.
    fn send_probe(&self, dst_ip: Ipv4Addr, packet: &[u8]) -> Result<()> {
        let dst_addr = SocketAddr::new(IpAddr::V4(dst_ip), 0);
        self.sender
            .send_to(packet, &dst_addr.into())
            .context("Failed to send raw IP packet")?;
        Ok(())
    }

    /// Await the next ICMP datagram, up to the overall deadline. Returns
    /// `None` when the deadline expires, `Some(data)` on a real datagram.
    async fn recv_until(&self, deadline: Instant) -> Option<Vec<u8>> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline - now;
            let mut guard = match tokio::time::timeout(remaining, self.receiver_fd.readable()).await
            {
                Ok(Ok(guard)) => guard,
                Ok(Err(e)) => {
                    tracing::debug!("ICMP receiver readiness failed: {}", e);
                    return None;
                }
                Err(e) => {
                    // Overall probe budget exhausted.
                    tracing::trace!("ICMP receiver wait timed out: {}", e);
                    return None;
                }
            };
            let mut buf = [0u8; 1500];
            let mut src = self.receiver_fd.get_ref();
            match Read::read(&mut src, &mut buf) {
                Ok(len) if len > 0 => return buf.get(..len).map(|s| s.to_vec()),
                Ok(_len) => {
                    // A zero-length read or a spurious wakeup: re-wait for the
                    // next readiness event.
                    guard.clear_ready();
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // Another consumer already drained the socket.
                    guard.clear_ready();
                }
                Err(e) => {
                    tracing::debug!("ICMP receiver read failed: {}", e);
                    return None;
                }
            }
        }
    }
}

/// Which local source address the kernel would use to reach `dst_ip`.
///
/// The decoy UDP/TCP probes used to compute their L4 pseudo-header checksum
/// with source `0.0.0.0` while `SPOOF_SRC_IP_CONFIG` was `None`. Linux fills in
/// the real IPv4 source address when `iph.saddr == 0`, but it does NOT recompute
/// a userspace L4 checksum, so every such probe left with an invalid UDP/TCP
/// checksum and was dropped by anything that validates it. `connect()` on a UDP
/// socket performs only a routing-table lookup and sends no packets, so this
/// is the exact address the kernel would have chosen.
async fn local_source_for(dst_ip: Ipv4Addr) -> Option<Ipv4Addr> {
    let probe = match tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0u16)).await {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("local_source_for bind failed: {}", e);
            return None;
        }
    };
    if let Err(e) = probe.connect(SocketAddr::new(IpAddr::V4(dst_ip), 80)).await {
        tracing::debug!("local_source_for route lookup to {} failed: {}", dst_ip, e);
        return None;
    }
    match probe.local_addr() {
        Ok(SocketAddr::V4(a)) => Some(*a.ip()),
        Ok(SocketAddr::V6(_)) => None,
        Err(e) => {
            tracing::debug!("local_source_for local_addr failed: {}", e);
            None
        }
    }
}

async fn send_and_receive_one(
    sockets: &ProbeSockets,
    target_final_dst_ip: Ipv4Addr,
    probe_packet_bytes: &[u8],
    probe_protocol: ProbeProtocolType,
    probe_ip_id: u16,
    probe_icmp_echo_id: u16,
    probe_icmp_echo_seq: u16,
    timeout: Duration,
) -> Result<Option<ProbeSingleResponse>> {
    sockets.send_probe(target_final_dst_ip, probe_packet_bytes)?;

    let start = Instant::now();
    let deadline = start + timeout;

    while let Some(data) = sockets.recv_until(deadline).await {
        let rtt = start.elapsed().as_secs_f32() * 1000.0;
        let Some(ip_pkt) = ipv4::Ipv4Packet::new(&data) else {
            continue;
        };
        let outer_ihl = usize::from(ip_pkt.get_header_length()) * 4;
        if ip_pkt.get_version() != 4
            || outer_ihl < 20
            || ip_pkt.get_next_level_protocol() != IpNextHeaderProtocols::Icmp
        {
            continue;
        }
        let responder = ip_pkt.get_source();
        let Some(ip_payload) = data.get(outer_ihl..) else {
            continue;
        };
        let Some(icmp_pkt) = icmp::IcmpPacket::new(ip_payload) else {
            continue;
        };

        let icmp_type = icmp_pkt.get_icmp_type();
        let icmp_code = icmp_pkt.get_icmp_code();
        tracing::trace!("ICMP response: type={}, code={}", icmp_type.0, icmp_code.0);
        let mut matched = false;

        if icmp_type == IcmpTypes::TimeExceeded || icmp_type == IcmpTypes::DestinationUnreachable {
            // RFC 792: TimeExceeded and DestinationUnreachable have an 8-byte
            // ICMP header (type, code, checksum, 4-byte unused/next-hop-MTU)
            // followed by the embedded original IPv4 header + 64 bits of payload.
            if let Some(embedded) = icmp_pkt.packet().get(8..)
                && let Some(inner) = ipv4::Ipv4Packet::new(embedded)
                && inner.get_version() == 4
                && inner.get_destination() == target_final_dst_ip
                && inner.get_identification() == probe_ip_id
            {
                let inner_ihl = usize::from(inner.get_header_length()) * 4;
                if inner_ihl >= 20 {
                    let proto = inner.get_next_level_protocol();
                    match probe_protocol {
                        ProbeProtocolType::Icmp => {
                            if proto == IpNextHeaderProtocols::Icmp
                                && let Some(inner_transport) = embedded.get(inner_ihl..)
                                && let Some(echo_req) =
                                    echo_request::EchoRequestPacket::new(inner_transport)
                                && echo_req.get_icmp_type() == IcmpTypes::EchoRequest
                                && echo_req.get_identifier() == probe_icmp_echo_id
                                && echo_req.get_sequence_number() == probe_icmp_echo_seq
                            {
                                matched = true;
                            }
                        }
                        ProbeProtocolType::Udp | ProbeProtocolType::Tcp => {
                            if proto == probe_protocol.to_ip_next_header_protocol() {
                                matched = true;
                            }
                        }
                    }
                }
            }
        } else if icmp_type == IcmpTypes::EchoReply
            && probe_protocol == ProbeProtocolType::Icmp
            && let Some(reply) = echo_reply::EchoReplyPacket::new(icmp_pkt.packet())
            && reply.get_identifier() == probe_icmp_echo_id
            && reply.get_sequence_number() == probe_icmp_echo_seq
            && responder == target_final_dst_ip
        {
            matched = true;
        }

        if matched {
            let desc = match icmp_type {
                IcmpTypes::EchoReply => "echo-reply".to_string(),
                IcmpTypes::DestinationUnreachable => "unreachable".to_string(),
                IcmpTypes::TimeExceeded => "time-exceeded".to_string(),
                _ => format!("type {}", icmp_type.0),
            };
            return Ok(Some(ProbeSingleResponse {
                source_ip: responder,
                rtt_ms: rtt,
                icmp_info: ReceivedIcmpInfo {
                    icmp_type: icmp_type.0,
                    description: desc,
                },
                probe_protocol_used: probe_protocol.to_string_lc(),
            }));
        }
    }

    Ok(None)
}

#[derive(Debug, Clone)]
struct TracerouteHop {
    ttl: u8,
    ip: String,
    rtt_ms: f32,
    protocol: String,
    icmp_desc: String,
    reached_target: bool,
}

async fn execute_traceroute(ctx: &ModuleCtx, target_name: &str) -> Result<Vec<TracerouteHop>> {
    crate::mprintln!(
        "{}",
        format!("[+] Traceroute to {} (max {} hops)", target_name, MAX_TTL).cyan()
    );

    let lookup_target = crate::utils::network::format_host_port(target_name, 0);
    let resolved_ips = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host(&lookup_target),
    )
    .await
    .with_context(|| format!("DNS lookup timed out for target: {}", target_name))?
    .with_context(|| format!("Could not resolve target: {}", target_name))?;

    let mut target_ipv4: Option<Ipv4Addr> = None;
    for sock_addr in resolved_ips {
        if let IpAddr::V4(ipv4) = sock_addr.ip() {
            target_ipv4 = Some(ipv4);
            break;
        }
    }

    let dst_ip = match target_ipv4 {
        Some(ip) => ip,
        None => bail!("Could not resolve {} to an IPv4 address", target_name),
    };

    crate::mprintln!(
        "{}",
        format!("[*] Resolved {} to {}", target_name, dst_ip).green()
    );

    let spoof_src: Option<Ipv4Addr> =
        SPOOF_SRC_IP_CONFIG.and_then(|s| match s.parse::<Ipv4Addr>() {
            Ok(ip) => Some(ip),
            Err(e) => {
                tracing::warn!("Invalid SPOOF_SRC_IP_CONFIG '{}': {}", s, e);
                None
            }
        });

    // Effective probe source for BOTH the IP header and the L4 pseudo-header.
    // When no spoof is configured this is the address the kernel would actually
    // use, so the decoy checksums are valid instead of being computed over
    // 0.0.0.0 (which the kernel fills in but does not re-checksum).
    let src_ip_override_opt: Option<Ipv4Addr> = match spoof_src {
        Some(ip) => Some(ip),
        None => match local_source_for(dst_ip).await {
            Some(ip) => {
                crate::mprintln!(
                    "{}",
                    format!("[*] Probing from local source address {}", ip).dimmed()
                );
                Some(ip)
            }
            None => {
                // No routable source found: probes will go out with 0.0.0.0.
                // Keep going rather than failing the whole trace.
                crate::mprintln!(
                    "{}",
                    "[!] No local source address for checksums; probes may be dropped".yellow()
                );
                None
            }
        },
    };

    // One sender/receiver raw-socket pair for the entire run, instead of a new
    // pair per probe.
    let sockets = ProbeSockets::new()?;

    let mut hops: Vec<TracerouteHop> = Vec::new();

    for ttl_val in 1..=MAX_TTL {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            crate::mprintln!("{}", "[!] Cancelled — stopping traceroute".yellow());
            break;
        }
        let line_prefix = format!("[TTL={:2}] ", ttl_val).yellow().to_string();
        let mut ttl_responded = false;
        let icmp_probe_seq = u16::from(ttl_val);

        for _probe_idx in 0..PROBE_COUNT {
            if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
                break;
            }
            ctx.rate_limit(target_name).await;
            // Scope RNG to avoid holding it across await
            let (icmp_probe_id, packet_bytes, protocol_used, os_sig_params) = {
                let mut rng = rand::rng();
                let icmp_probe_id = rng.random_range(33434..=65535);

                let (packet_bytes, protocol_used, os_sig_params) = craft_probe_packet(
                    dst_ip,
                    ttl_val,
                    src_ip_override_opt,
                    icmp_probe_id,
                    icmp_probe_seq,
                )?;
                (icmp_probe_id, packet_bytes, protocol_used, os_sig_params)
            };

            let response = send_and_receive_one(
                &sockets,
                dst_ip,
                &packet_bytes,
                protocol_used,
                os_sig_params.id,
                icmp_probe_id,
                icmp_probe_seq,
                Duration::from_secs(2),
            )
            .await?;

            if let Some(res) = response {
                ttl_responded = true;
                let rtt_str = format!("{:.1}ms", res.rtt_ms);

                // Surface every responding hop on the structured event bus so
                // subscribers can build a topology view from the trace.
                crate::events::emit(crate::events::ModuleEvent::HostUp {
                    host: res.source_ip.to_string(),
                });

                crate::mprint!(
                    "{}{:<16} ",
                    line_prefix,
                    res.source_ip.to_string().bright_white()
                );
                crate::mprint!("{} ", res.icmp_info.description);
                crate::mprintln!("({}) {}", res.probe_protocol_used.dimmed(), rtt_str);

                let reached = (res.icmp_info.icmp_type == IcmpTypes::DestinationUnreachable.0
                    || res.icmp_info.icmp_type == IcmpTypes::EchoReply.0)
                    && res.source_ip == dst_ip;
                hops.push(TracerouteHop {
                    ttl: ttl_val,
                    ip: res.source_ip.to_string(),
                    rtt_ms: res.rtt_ms,
                    protocol: res.probe_protocol_used.clone(),
                    icmp_desc: res.icmp_info.description.clone(),
                    reached_target: reached,
                });

                if reached {
                    crate::mprintln!(
                        "{}",
                        format!("[+] Target reached: {}", res.source_ip).green()
                    );
                    return Ok(hops);
                }
            }

            let jitter_duration = {
                let mut rng = rand::rng(); // New RNG for jitter
                rng.random_range(JITTER_RANGE.0..JITTER_RANGE.1)
            };
            tokio::select! {
                () = ctx.cancel.cancelled() => break,
                () = tokio::time::sleep(Duration::from_secs_f32(jitter_duration)) => {}
            }
        }

        if !ttl_responded {
            crate::mprintln!("{}{}", line_prefix, "BLOCKED / FILTERED".red().bold());
        }
    }

    Ok(hops)
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    crate::utils::require_root("stalkroute_full_traceroute (raw ICMP/TCP/UDP probes)")?;

    crate::mprintln!("by suicidalteddy");
    crate::mprintln!("github.com/s-b-repo");
    crate::mprintln!("medium.com/@suicdalteddy/about");

    let host = crate::utils::sanitize::sanitize_host(target);
    if host.is_empty() {
        bail!("No target provided.");
    }

    let hops = execute_traceroute(ctx, &host).await.map_err(|e| {
        crate::meprintln!("{}", format!("[-] Error: {}", e).red());
        e
    })?;

    let mut outcome = ModuleOutcome::ok();
    let hop_summaries: Vec<serde_json::Value> = hops
        .iter()
        .map(|h| {
            serde_json::json!({
                "ttl": h.ttl,
                "ip": h.ip,
                "rtt_ms": h.rtt_ms,
                "protocol": h.protocol,
                "icmp_desc": h.icmp_desc,
                "reached_target": h.reached_target,
            })
        })
        .collect();
    let total_hops = hops.len();
    let reached = hops.iter().any(|h| h.reached_target);
    outcome = outcome.with(Finding {
        target: target.to_string(),
        kind: FindingKind::Note,
        message: format!(
            "Traceroute to {} completed: {} hops, target {}",
            target,
            total_hops,
            if reached { "reached" } else { "not reached" }
        ),
        data: Some(serde_json::json!({
            "target": target,
            "total_hops": total_hops,
            "reached": reached,
            "hops": hop_summaries,
        })),
    });
    Ok(outcome)
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "StalkRoute Full Traceroute".to_string(),
        description: "Advanced traceroute with ICMP, TCP, and UDP probes, OS fingerprint spoofing, and decoy packet generation.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "stalkroute_full_traceroute",
    native
);
