use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_port,
    cfg_prompt_yes_no,
};
use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::sync::Semaphore;
use tokio::time::{Duration, timeout};

/// Module metadata for `info` command.
pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Source Port Scanner".into(),
        description: "Firewall bypass scanner that discovers which source ports are allowed \
            to connect to a target IP and destination port. Useful for identifying firewall \
            rules that permit traffic from specific source ports (e.g., DNS/53, HTTP/80). \
            Supports parallel scanning with configurable concurrency."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://nmap.org/book/firewall-subversion.html".into(),
            "https://book.hacktricks.wiki/en/generic-hacking/pentesting-network/firewall-ids-evasion.html".into(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

#[derive(Debug, Clone)]
struct ScanSettings {
    dest_port: u16,
    source_start: u16,
    source_end: u16,
    concurrency: usize,
    timeout_secs: u64,
    verbose: bool,
    output_file: String,
    scan_udp: bool,
}

/// Main module entrypoint.
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;

    if !crate::utils::is_batch_mode() {
        print_banner();
    }

    let settings = prompt_settings(target).await?;
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let (ip_str, ip) = resolve_target(target).await?;
    let target_display = crate::utils::network::format_host_port(&ip_str, settings.dest_port);

    // Warn about privileged ports requiring root
    if settings.source_start < 1024 && !crate::utils::is_root() {
        let priv_end = std::cmp::min(settings.source_end, 1023);
        crate::mprintln!(
            "{}",
            format!(
                "[!] Warning: Source ports {}-{} are privileged (< 1024). \
                 Binding requires root or CAP_NET_BIND_SERVICE. \
                 These ports will show as errors without elevated privileges.",
                settings.source_start, priv_end
            )
            .yellow()
            .bold()
        );
    }

    let source_ports: Vec<u16> = (settings.source_start..=settings.source_end).collect();
    let total = source_ports.len();
    let protocol_label = if settings.scan_udp { "UDP" } else { "TCP" };

    crate::mprintln!(
        "\n{}",
        format!(
            "[*] Scanning {} source ports ({}-{}) against {} via {}",
            total, settings.source_start, settings.source_end, target_display, protocol_label
        )
        .cyan()
        .bold()
    );
    crate::mprintln!(
        "{}",
        format!(
            "[*] Concurrency: {} | Timeout: {}s",
            settings.concurrency, settings.timeout_secs
        )
        .cyan()
    );

    let semaphore = Arc::new(Semaphore::new(settings.concurrency));
    let allowed_ports: Arc<Mutex<Vec<SourcePortResult>>> = Arc::new(Mutex::new(Vec::new()));
    let progress = Arc::new(Mutex::new(ProgressTracker::new(total)));
    let start_time = Instant::now();

    let mut tasks = Vec::with_capacity(total);

    for src_port in source_ports {
        if ctx.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&ip_str).await;
        let permit = semaphore.clone().acquire_owned().await?;
        let allowed = allowed_ports.clone();
        let prog = progress.clone();
        let verbose = settings.verbose;
        let dest_port = settings.dest_port;
        let timeout_secs = settings.timeout_secs;
        let scan_udp = settings.scan_udp;
        let ip_str = ip_str.clone();
        let target_display = target_display.clone();
        // Carry this job's CancellationToken into the spawned task.
        // `crate::context::is_cancelled()` reads a tokio task-local that
        // `tokio::spawn` does not inherit, so it is always false here and an
        // API/WS per-job `kill` never stopped in-flight source-port probes.
        let cancel = ctx.cancel.clone();

        let handle = tokio::spawn(async move {
            let permit = permit;
            if cancel.is_cancelled() {
                drop(permit);
                return;
            }

            let result = if scan_udp {
                probe_udp(ip, dest_port, src_port, timeout_secs).await
            } else {
                probe_tcp(ip, dest_port, src_port, timeout_secs).await
            };
            drop(permit);

            match result {
                ProbeResult::Allowed { banner } => {
                    let entry = SourcePortResult {
                        source_port: src_port,
                        banner: banner.clone(),
                    };
                    allowed
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(entry);

                    let proto = if scan_udp { "UDP" } else { "TCP" };
                    let line = if banner.is_empty() {
                        format!(
                            "[{}] src:{} -> {} => {}",
                            proto,
                            src_port,
                            target_display,
                            "ALLOWED".green().bold()
                        )
                    } else {
                        format!(
                            "[{}] src:{} -> {} => {} | Banner: {}",
                            proto,
                            src_port,
                            target_display,
                            "ALLOWED".green().bold(),
                            banner.trim().bright_black()
                        )
                    };
                    crate::mprintln!("{}", line);
                    crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                        host: ip_str.clone(),
                        port: dest_port,
                        service: format!("src-port-bypass:{}/{}", proto.to_lowercase(), src_port),
                        version: if banner.is_empty() {
                            None
                        } else {
                            Some(banner.trim().to_string())
                        },
                    });
                }
                ProbeResult::Denied => {
                    if verbose {
                        crate::mprintln!("  {} src:{} -> DENIED", "✗".red(), src_port);
                    }
                }
                ProbeResult::Timeout => {
                    if verbose {
                        crate::mprintln!("  {} src:{} -> FILTERED/TIMEOUT", "~".yellow(), src_port);
                    }
                }
                ProbeResult::Error(e) => {
                    if verbose {
                        crate::mprintln!("  {} src:{} -> ERROR: {}", "!".red(), src_port, e);
                    }
                }
            }

            let mut pg = prog.lock().unwrap_or_else(|e| e.into_inner());
            pg.increment();
            if pg.should_print() {
                pg.print_progress(&start_time);
            }
        });
        tasks.push(handle);
    }

    for task in tasks {
        if let Err(e) = task.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }

    let elapsed = start_time.elapsed();
    let mut results = allowed_ports
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    results.sort_by_key(|r| r.source_port);

    // Print summary
    crate::mprintln!("\n{}", "=== Source Port Scan Summary ===".cyan().bold());
    crate::mprintln!(
        "{}",
        format!("Target: {} ({})", target_display, protocol_label).white()
    );
    crate::mprintln!(
        "{}",
        format!("Duration: {:.2}s", elapsed.as_secs_f64()).green()
    );
    crate::mprintln!(
        "{}",
        format!(
            "Scanned: {} source ports ({}-{})",
            total, settings.source_start, settings.source_end
        )
        .white()
    );
    crate::mprintln!("{}", format!("Allowed: {}", results.len()).green().bold());

    if results.is_empty() {
        crate::mprintln!("\n{}", "[!] No source ports were allowed through. The destination port may be fully firewalled.".yellow());
    } else {
        crate::mprintln!("\n{}", "Allowed source ports:".yellow().bold());
        for r in &results {
            let well_known = well_known_source_port(r.source_port);
            let label = if well_known.is_empty() {
                format!("  {} port {}", "✓".green(), r.source_port)
            } else {
                format!(
                    "  {} port {} ({})",
                    "✓".green(),
                    r.source_port,
                    well_known.cyan()
                )
            };
            if r.banner.is_empty() {
                crate::mprintln!("{}", label);
            } else {
                crate::mprintln!("{} | Banner: {}", label, r.banner.trim().bright_black());
            }
        }
    }

    // Build structured findings for each allowed source port (firewall bypass)
    let mut outcome = ModuleOutcome::ok();
    for r in &results {
        let well_known = well_known_source_port(r.source_port);
        outcome = outcome.with(Finding {
            target: ip_str.clone(),
            kind: FindingKind::Vulnerable,
            message: format!(
                "Source port bypass: {} allows traffic from src port {} {}",
                target_display,
                r.source_port,
                if well_known.is_empty() {
                    String::new()
                } else {
                    format!("({})", well_known)
                }
            ),
            data: Some(serde_json::json!({
                "host": ip_str,
                "dest_port": settings.dest_port,
                "source_port": r.source_port,
                "protocol": protocol_label,
                "well_known_service": well_known,
                "banner": if r.banner.is_empty() { None } else { Some(r.banner.trim().to_string()) },
            })),
        });
    }

    // Save results
    if !settings.output_file.is_empty() {
        let mut content = String::new();
        writeln!(content, "Source Port Scan Results")?;
        writeln!(content, "Target: {} ({})", target_display, protocol_label)?;
        writeln!(
            content,
            "Range: {}-{}",
            settings.source_start, settings.source_end
        )?;
        writeln!(content, "Duration: {:.2}s", elapsed.as_secs_f64())?;
        writeln!(content, "Allowed: {}/{}\n", results.len(), total)?;
        for r in &results {
            let wk = well_known_source_port(r.source_port);
            if wk.is_empty() {
                writeln!(
                    content,
                    "ALLOWED src:{} -> {}",
                    r.source_port, target_display
                )?;
            } else {
                writeln!(
                    content,
                    "ALLOWED src:{} ({}) -> {}",
                    r.source_port, wk, target_display
                )?;
            }
            if !r.banner.is_empty() {
                writeln!(content, "  Banner: {}", r.banner.trim())?;
            }
        }
        let out_path = PathBuf::from(&settings.output_file);
        tokio::task::spawn_blocking(move || {
            crate::utils::persistence::atomic_write_private(&out_path, content.as_bytes())
        })
        .await
        .context("output write task failed")??;
        crate::mprintln!(
            "\n{}",
            format!("[*] Results saved to {}", settings.output_file).cyan()
        );
    }

    Ok(outcome)
}

fn print_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln_block!(
        format!("{}", r#" ╔══════════════════════════════════════════════════════════╗ ║              Source Port Scanner                          ║ ║  Discover which source ports bypass firewall rules       ║ ╚══════════════════════════════════════════════════════════╝"#.cyan())
    );
}

async fn prompt_settings(target: &str) -> Result<ScanSettings> {
    crate::mprintln!(
        "{}",
        "\n=== Source Port Scanner Configuration ===".cyan().bold()
    );

    let dest_port = cfg_prompt_port("dest_port", "Destination port to test against", 80).await?;

    let range_choice = cfg_prompt_default(
        "source_range",
        "Source port range (1=All 1-65535, 2=Privileged 1-1023, 3=Ephemeral 49152-65535, 4=Custom)",
        "1",
    )
    .await?;

    let (source_start, source_end) = match range_choice.trim() {
        "2" => (1u16, 1023u16),
        "3" => (49152, 65535),
        "4" => {
            let s = u16::try_from(
                cfg_prompt_int_range("source_start", "Start source port", 1, 1, 65535).await?,
            )
            .context("invalid source_start port")?;
            let e = u16::try_from(
                cfg_prompt_int_range("source_end", "End source port", 65535, 1, 65535).await?,
            )
            .context("invalid source_end port")?;
            if s > e {
                return Err(anyhow!("Start port must be <= end port"));
            }
            (s, e)
        }
        _ => (1, 65535),
    };

    let total = u32::from(source_end).saturating_sub(u32::from(source_start)) + 1;
    crate::mprintln!(
        "{}",
        format!(
            "[*] Will scan {} source ports ({}-{})",
            total, source_start, source_end
        )
        .green()
    );

    let scan_udp = cfg_prompt_yes_no("scan_udp", "Use UDP instead of TCP?", false).await?;
    let concurrency = usize::try_from(
        cfg_prompt_int_range(
            "concurrency",
            "Concurrency (parallel probes)",
            500,
            1,
            10000,
        )
        .await?,
    )
    .context("invalid concurrency")?;
    let timeout_secs = u64::try_from(
        cfg_prompt_int_range("timeout", "Connection timeout (seconds)", 3, 1, 60).await?,
    )
    .context("invalid timeout")?;
    let verbose =
        cfg_prompt_yes_no("verbose", "Verbose output (show denied/filtered)?", false).await?;
    let default_name = format!(
        "source_port_results_{}.txt",
        target.replace(['/', ':', '.', '[', ']', '\\'], "_")
    );
    let output_file =
        cfg_prompt_output_file("output_file", "Output filename", &default_name).await?;

    Ok(ScanSettings {
        dest_port,
        source_start,
        source_end,
        concurrency,
        timeout_secs,
        verbose,
        output_file,
        scan_udp,
    })
}

#[derive(Debug)]
enum ProbeResult {
    Allowed { banner: String },
    Denied,
    Timeout,
    Error(String),
}

/// Attempt a TCP connection from a specific source port to target:dest_port.
async fn probe_tcp(ip: IpAddr, dest_port: u16, src_port: u16, timeout_secs: u64) -> ProbeResult {
    let dest = SocketAddr::new(ip, dest_port);
    let timeout = Duration::from_secs(timeout_secs);

    match crate::utils::network::tcp_connect_addr_with_source(dest, timeout, Some(src_port)).await {
        Ok(stream) => {
            let banner = quick_banner(&stream, timeout_secs).await;
            ProbeResult::Allowed { banner }
        }
        Err(e) => {
            let kind = e.kind();
            if kind == std::io::ErrorKind::TimedOut {
                ProbeResult::Timeout
            } else if kind == std::io::ErrorKind::ConnectionRefused
                || kind == std::io::ErrorKind::ConnectionReset
            {
                ProbeResult::Denied
            } else {
                tracing::debug!("source-port connect to {dest} failed: {e}");
                ProbeResult::Error(e.to_string())
            }
        }
    }
}

/// Attempt a UDP probe from a specific source port.
async fn probe_udp(ip: IpAddr, dest_port: u16, src_port: u16, timeout_secs: u64) -> ProbeResult {
    let bind_addr = if ip.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), src_port)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), src_port)
    };

    let sock = match tokio::net::UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => return ProbeResult::Error(format!("bind src:{}: {}", src_port, e)),
    };

    let dest = SocketAddr::new(ip, dest_port);
    let probe_payload = b"\x00\x00\x10\x10";

    // Connect the probe socket to the destination. With an unconnected
    // socket Linux does not deliver asynchronous ICMP Port Unreachable errors to
    // `recv_from`, so every filtered source port waited out the full timeout and
    // a stray datagram from any peer could fake an `Allowed` verdict. A connected
    // socket filters the source and surfaces the ICMP error as a recv error.
    if let Err(e) = sock.connect(dest).await {
        return ProbeResult::Error(format!("connect: {}", e));
    }

    if let Err(e) = sock.send(probe_payload).await {
        return ProbeResult::Error(e.to_string());
    }

    let mut buf = [0u8; 512];
    match timeout(Duration::from_secs(timeout_secs), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            let banner = match buf.get(..n) {
                Some(slice) if !slice.is_empty() => {
                    crate::utils::sanitize::scrub_stored_text(&String::from_utf8_lossy(slice))
                }
                _ => String::new(),
            };
            ProbeResult::Allowed { banner }
        }
        Ok(Err(e)) => {
            tracing::debug!("UDP recv error: {e}");
            ProbeResult::Denied
        }
        Err(e) => {
            tracing::debug!("timeout: {e}");
            ProbeResult::Timeout
        }
    }
}

/// Quick banner read after successful TCP connect. The wait window is capped
/// by the operator-configured timeout so a very short `setg timeout` also
/// shortens the banner grab.
async fn quick_banner(stream: &tokio::net::TcpStream, timeout_secs: u64) -> String {
    let mut buf = [0u8; 1024];
    let window =
        Duration::from_millis(800).min(Duration::from_secs(timeout_secs.clamp(1, u64::MAX)));
    match timeout(window, stream.readable()).await {
        Ok(Ok(())) => match stream.try_read(&mut buf) {
            Ok(n) if n > 0 => match buf.get(..n) {
                Some(slice) => {
                    crate::utils::sanitize::scrub_stored_text(String::from_utf8_lossy(slice).trim())
                }
                None => String::new(),
            },
            _ => String::new(),
        },
        _ => String::new(),
    }
}

async fn resolve_target(input: &str) -> Result<(String, IpAddr)> {
    let cleaned = input.trim().trim_start_matches('[').trim_end_matches(']');
    let addrs = crate::utils::network::resolve_host_port(cleaned, 0).await?;
    if let Some(addr) = addrs.iter().find(|a| a.is_ipv4()) {
        Ok((addr.ip().to_string(), addr.ip()))
    } else if let Some(addr) = addrs.first() {
        Ok((addr.ip().to_string(), addr.ip()))
    } else {
        Err(anyhow!("Could not resolve target '{}'", input))
    }
}

fn well_known_source_port(port: u16) -> &'static str {
    match port {
        20 => "FTP-Data",
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 => "DHCP-Server",
        68 => "DHCP-Client",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        123 => "NTP",
        143 => "IMAP",
        161 => "SNMP",
        443 => "HTTPS",
        445 => "SMB",
        500 => "IKE/IPSec",
        514 => "Syslog",
        993 => "IMAPS",
        995 => "POP3S",
        1723 => "PPTP",
        3306 => "MySQL",
        3389 => "RDP",
        5060 => "SIP",
        8080 => "HTTP-Alt",
        _ => "",
    }
}

#[derive(Debug, Clone)]
struct SourcePortResult {
    source_port: u16,
    banner: String,
}

struct ProgressTracker {
    total: usize,
    current: usize,
    last_print: usize,
}

impl ProgressTracker {
    fn new(total: usize) -> Self {
        Self {
            total,
            current: 0,
            last_print: 0,
        }
    }

    fn increment(&mut self) {
        self.current += 1;
    }

    fn should_print(&self) -> bool {
        let diff = self.current.saturating_sub(self.last_print);
        diff >= 200 || self.current == self.total
    }

    fn print_progress(&mut self, start: &Instant) {
        if self.current == 0 || self.total == 0 {
            return;
        }
        let current_f = f64::from(u32::try_from(self.current).unwrap_or(u32::MAX));
        let total_f = f64::from(u32::try_from(self.total).unwrap_or(u32::MAX));
        let remaining_f =
            f64::from(u32::try_from(self.total.saturating_sub(self.current)).unwrap_or(u32::MAX));
        let pct = (current_f / total_f) * 100.0;
        let elapsed = start.elapsed();
        let rate = if elapsed.as_secs() > 0 {
            current_f / elapsed.as_secs_f64()
        } else {
            0.0
        };
        let eta = if rate > 0.0 { remaining_f / rate } else { 0.0 };

        crate::mprint!(
            "\r{}",
            format!(
                "[*] Progress: {}/{} ({:.1}%) | {:.0} probes/sec | ETA: {:.0}s",
                self.current, self.total, pct, rate, eta
            )
            .cyan()
        );
        if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
            crate::meprintln!("[!] Flush failed: {}", e);
        }

        if self.current == self.total {
            crate::mprintln!();
        }
        self.last_print = self.current;
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "source_port_scanner",
    native
);
