use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_yes_no,
};
use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use rand::{RngExt, rng};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::File,
    io::{BufWriter, Write},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::Semaphore,
    time::{Duration, timeout},
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ScanMethod {
    TcpConnect,
    Udp,
    Both,
}

#[derive(Debug, Clone)]
pub(crate) struct ScanSettings {
    pub concurrency: usize,
    pub timeout_secs: u64,
    pub show_only_open: bool,
    pub verbose: bool,
    pub scan_method: ScanMethod,
    pub output_file: String,
    pub port_range: PortRange,
    pub ttl: Option<u32>,
    pub data_length: Option<usize>,
    pub source_port: Option<u16>,
}

#[derive(Debug, Clone)]
pub(crate) enum PortRange {
    All,
    Custom { start: u16, end: u16 },
    Common,
    Top1000,
}

impl PortRange {
    /// Lazy port sequence — yields exactly the values the previous eager
    /// `collect()` version produced (`1..=65535` inclusive for `All`,
    /// `start..=end` inclusive for `Custom`, the `COMMON_PORTS` slice,
    /// `1..=1000` for `Top1000`) without allocating a 65,535-element
    /// `Vec<u16>` (128 KiB) before the first probe even leaves the host.
    ///
    /// Callers that only need the total should use `port_count()` instead.
    fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        // Two shapes cover all four variants: an inclusive range for the
        // numeric ones, and the static COMMON_PORTS slice. Routing both
        // through `Option::into_iter().flatten()` keeps this a single
        // iterator type — no boxing, no per-call allocation.
        let (range, slice): (Option<std::ops::RangeInclusive<u16>>, &[u16]) = match self {
            PortRange::All => (Some(1..=65535), &[]),
            PortRange::Custom { start, end } => (Some(*start..=*end), &[]),
            PortRange::Common => (None, COMMON_PORTS),
            PortRange::Top1000 => (Some(1..=1000), &[]),
        };
        range.into_iter().flatten().chain(slice.iter().copied())
    }

    /// Cheap count without materializing the port list — use this for
    /// progress reporting / pre-flight messages where the actual port values
    /// aren't needed yet.
    fn port_count(&self) -> usize {
        match self {
            PortRange::All => 65535,
            PortRange::Custom { start, end } => {
                if end >= start {
                    usize::from(*end) - usize::from(*start) + 1
                } else {
                    0
                }
            }
            PortRange::Common => COMMON_PORTS.len(),
            PortRange::Top1000 => 1000,
        }
    }
}

// Common ports list
const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900,
    8080,
];

// Service detection map
fn get_service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        111 => "RPC",
        135 => "MSRPC",
        139 => "NetBIOS",
        143 => "IMAP",
        443 => "HTTPS",
        445 => "SMB",
        993 => "IMAPS",
        995 => "POP3S",
        1723 => "PPTP",
        3306 => "MySQL",
        3389 => "RDP",
        5900 => "VNC",
        8080 => "HTTP-Proxy",
        _ => "",
    }
}

/// Interactive config prompt
pub(crate) async fn prompt_settings_for(target: &str) -> Result<ScanSettings> {
    if !crate::utils::is_batch_mode() {
        crate::mprintln!("{}", "\n=== Port Scanner Configuration ===".cyan().bold());
    }

    // Port range selection
    let range_choice_str = cfg_prompt_default(
        "port_range",
        "Port Range (1=All, 2=Common, 3=Top1000, 4=Custom)",
        "1",
    )
    .await?;
    let range_choice: usize = range_choice_str.parse().unwrap_or(1);
    let port_range = match range_choice {
        1 | 0 => PortRange::All,
        2 => PortRange::Common,
        3 => PortRange::Top1000,
        4 => {
            let start_val = cfg_prompt_int_range("port_start", "Start port", 1, 1, 65535).await?;
            let end_val = cfg_prompt_int_range("port_end", "End port", 65535, 1, 65535).await?;

            let start: u16 =
                u16::try_from(start_val).map_err(|e| anyhow!("Invalid start port: {e}"))?;
            let end: u16 = u16::try_from(end_val).map_err(|e| anyhow!("Invalid end port: {e}"))?;

            if start == 0 || end == 0 {
                return Err(anyhow!("Port 0 is reserved and cannot be scanned"));
            }
            if start > end {
                return Err(anyhow!("Start port must be <= end port"));
            }
            PortRange::Custom { start, end }
        }
        _ => PortRange::All,
    };

    crate::mprintln!(
        "{}",
        format!("[*] Selected {} ports to scan", port_range.port_count()).green()
    );

    // Scan Method Selection
    let method_choice_str =
        cfg_prompt_default("scan_method", "Scan Method (1=TCP, 2=UDP, 3=Both)", "1").await?;
    let method_choice: usize = method_choice_str.parse().unwrap_or(1);
    let scan_method = match method_choice {
        2 => ScanMethod::Udp,
        3 => ScanMethod::Both,
        _ => ScanMethod::TcpConnect,
    };

    // Advanced Options
    let ttl = if cfg_prompt_yes_no("enable_ttl", "Enable custom TTL?", false).await? {
        Some(
            u32::try_from(cfg_prompt_int_range("ttl", "TTL value", 64, 1, 255).await?)
                .context("TTL out of range")?,
        )
    } else {
        None
    };

    let source_port = if let Some(sp) = crate::utils::get_global_source_port().await {
        // Use globally configured source port
        Some(sp)
    } else if cfg_prompt_yes_no("enable_source_port", "Enable custom Source Port?", false).await? {
        Some(
            u16::try_from(
                cfg_prompt_int_range("source_port", "Source Port", 12345, 1, 65535).await?,
            )
            .context("source port out of range")?,
        )
    } else {
        None
    };

    let data_length = if cfg_prompt_yes_no(
        "enable_data_padding",
        "Enable garbage data / payload padding?",
        false,
    )
    .await?
    {
        Some(
            usize::try_from(
                cfg_prompt_int_range("data_length", "Data length (bytes)", 0, 0, 65535).await?,
            )
            .context("data length out of range")?,
        )
    } else {
        None
    };

    let concurrency =
        usize::try_from(cfg_prompt_int_range("concurrency", "Concurrency", 100, 1, 10000).await?)
            .context("concurrency out of range")?;
    let timeout_secs =
        u64::try_from(cfg_prompt_int_range("timeout", "Timeout (in seconds)", 3, 1, 120).await?)
            .context("timeout out of range")?;

    Ok(ScanSettings {
        concurrency,
        timeout_secs,
        show_only_open: cfg_prompt_yes_no("show_only_open", "Show only open ports?", true).await?,
        verbose: cfg_prompt_yes_no("verbose", "Verbose output?", false).await?,
        scan_method,
        output_file: {
            let safe_target =
                target.replace(|c: char| !c.is_alphanumeric() && c != '-' && c != '.', "_");
            let default_name = format!("port_scan_{}.txt", safe_target);
            cfg_prompt_output_file("output_file", "Output filename", &default_name).await?
        },
        port_range,
        ttl,
        source_port,
        data_length,
    })
}

/// Main entrypoint for interactive CLI mode
pub(crate) async fn run_interactive(ctx: &ModuleCtx, target: &str) -> Result<ModuleOutcome> {
    let settings = prompt_settings_for(target).await?;
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    run_with_settings(ctx, target, &settings).await
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("port_scanner requires a single-host target")?;
    run_interactive(ctx, target).await
}

/// === Core Scanner Logic ===
pub(crate) async fn run_with_settings(
    ctx: &ModuleCtx,
    target: &str,
    settings: &ScanSettings,
) -> Result<ModuleOutcome> {
    let concurrency = settings.concurrency;
    let timeout_secs = settings.timeout_secs;
    let verbose = settings.verbose;
    let show_only_open = settings.show_only_open;
    let scan_method = settings.scan_method;
    let output_file = &settings.output_file;
    let port_range = settings.port_range.clone();
    let ttl = settings.ttl;
    let source_port = settings.source_port;
    let data_length = settings.data_length;
    let start_time = Instant::now();
    let (resolved_ip_str, resolved_ip) = resolve_target(target).await?;
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let file = {
        let f = File::create(output_file)?;
        if let Err(e) = crate::utils::set_secure_permissions(output_file, 0o600) {
            crate::meprintln!(
                "[!] Failed to chmod 0o600 on {}: {} — file may be world-readable",
                output_file,
                e
            );
        }
        Arc::new(Mutex::new(BufWriter::new(f)))
    };

    // The port values are streamed lazily (see `PortRange::ports`) — a
    // full-range scan must not materialize 65,535 ports up front.
    // `port_count()` gives the progress total without touching them.
    let total_ports = port_range.port_count()
        * (if scan_method == ScanMethod::Both {
            2
        } else {
            1
        });

    let stats = Arc::new(Mutex::new(ScanStats::new()));
    let progress = Arc::new(Mutex::new(ProgressTracker::new(total_ports)));
    let findings_buf: Arc<Mutex<Vec<Finding>>> = Arc::new(Mutex::new(Vec::new()));

    // verbose is captured for move into async tasks
    crate::mprintln!(
        "\n{}",
        format!(
            "[*] Starting scan for target: {} (resolved: {})",
            target, resolved_ip_str
        )
        .cyan()
        .bold()
    );
    crate::mprintln!(
        "{}",
        format!(
            "[*] Scanning {} ports with concurrency: {}",
            total_ports, concurrency
        )
        .cyan()
    );
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "Port Scan Results for {} ({})\n",
        target,
        resolved_ip_str
    )?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::from_secs(0))
        .as_secs();
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "Scan started at: {}\n",
        timestamp
    )?;

    // TCP Scan
    let mut tcp_tasks = vec![];

    if scan_method == ScanMethod::TcpConnect || scan_method == ScanMethod::Both {
        crate::mprintln!("{}", "\n[*] Starting TCP scan...".yellow());
        let consecutive_filtered = Arc::new(std::sync::atomic::AtomicU32::new(0));
        // Base bailout: this many *opaque-to-filter* results in a row without an
        // OPEN/CLOSED reset means the host is firewalled and the remaining range
        // is not worth the timeout budget.
        const FILTERED_BAILOUT_BASE: u32 = 50;
        // The counter is process-wide shared across every concurrently spawned
        // probe, so at concurrency 1000 a blanket filter resolves 50 timeouts
        // "simultaneously" and trips a bare `MAX` after only 50 ports — even
        // though not a single *sequential* port pair was filtered. Scale the
        // threshold by the in-flight fan-out so the heuristic measures
        // "the whole outstanding wave timed out", which is its actual intent.
        let filtered_bailout = FILTERED_BAILOUT_BASE
            .saturating_mul(u32::try_from(concurrency).unwrap_or(u32::MAX))
            .max(FILTERED_BAILOUT_BASE);

        for port in port_range.ports() {
            if ctx.is_cancelled() {
                break;
            }
            if consecutive_filtered.load(std::sync::atomic::Ordering::Relaxed) >= filtered_bailout {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[!] {} consecutive filtered ports — host appears firewalled. Aborting scan.",
                        filtered_bailout
                    )
                    .yellow()
                );
                break;
            }
            ctx.rate_limit(&resolved_ip_str).await;
            let permit = semaphore.clone().acquire_owned().await?;
            let file = file.clone();
            let stats = stats.clone();
            let progress = progress.clone();
            let findings_buf = findings_buf.clone();
            let ip = resolved_ip;
            let ip_str = resolved_ip_str.clone();
            let filtered_counter = consecutive_filtered.clone();
            // `ctx.cancel` is THIS job/request's CancellationToken. It must be
            // captured into the spawned task: `tokio::spawn` does not inherit the
            // task-local `RUN_CONTEXT` that `crate::context::is_cancelled()`
            // reads, so that helper always returns false inside a spawned probe
            // and an API/WS per-job `kill` never stopped already-running scans.
            let cancel = ctx.cancel.clone();

            let handle = tokio::spawn(async move {
                if cancel.is_cancelled() {
                    return;
                }
                let result = scan_tcp(&ip, port, timeout_secs, ttl, source_port, data_length).await;

                let mut stats_guard = stats.lock().unwrap_or_else(|e| e.into_inner());
                let mut progress_guard = progress.lock().unwrap_or_else(|e| e.into_inner());

                if let Some((status, banner, service)) = result {
                    let host_port = crate::utils::network::format_host_port(&ip_str, port);
                    match status.as_str() {
                        "OPEN" => {
                            filtered_counter.store(0, std::sync::atomic::Ordering::Relaxed);
                            stats_guard.tcp_open += 1;
                            let service_name = if service.is_empty() {
                                get_service_name(port)
                            } else {
                                &service
                            };
                            let clean_banner =
                                crate::utils::sanitize::scrub_stored_text(banner.trim());
                            let line = format!(
                                "[TCP] {} ({}) => {}",
                                host_port,
                                service_name,
                                status.green()
                            );

                            let output_line = if !clean_banner.is_empty() {
                                format!("{} | Banner: {}", line, clean_banner.bright_black())
                            } else {
                                line
                            };

                            if let Err(e) = writeln!(
                                file.lock().unwrap_or_else(|e| e.into_inner()),
                                "{}",
                                output_line
                            ) {
                                crate::meprintln!("[!] Write failed: {}", e);
                            }
                            crate::mprintln!("{}", output_line);
                            match findings_buf.lock() {
                                Ok(mut buf) => {
                                    buf.push(Finding {
                                        target: ip_str.clone(),
                                        kind: FindingKind::OpenPort,
                                        message: format!(
                                            "TCP {} open ({})",
                                            host_port, service_name
                                        ),
                                        data: Some(serde_json::json!({
                                            "host": ip_str,
                                            "port": port,
                                            "transport": "tcp",
                                            "service": service_name,
                                            "banner": if clean_banner.is_empty() { None } else { Some(clean_banner) },
                                        })),
                                    });
                                }
                                Err(e) => {
                                    crate::meprintln!("[!] Mutex lock failed: {}", e);
                                }
                            }
                        }
                        "CLOSED" => {
                            filtered_counter.store(0, std::sync::atomic::Ordering::Relaxed);
                            stats_guard.tcp_closed += 1;
                            if verbose && !show_only_open {
                                crate::mprintln!("  {} TCP {} CLOSED", "✗".red(), host_port);
                            }
                        }
                        "TIMEOUT" | "FILTERED" => {
                            filtered_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            stats_guard.tcp_filtered += 1;
                            if verbose && !show_only_open {
                                crate::mprintln!("  {} TCP {} FILTERED", "~".yellow(), host_port);
                            }
                        }
                        _ => {} // ignore any other status variants
                    }
                }

                progress_guard.increment(&start_time);
                if progress_guard.should_print() {
                    progress_guard.print_progress();
                }
                // Release the concurrency slot only once this task's probe is
                // actually finished — dropping it here (rather than at the end
                // of the loop body) is what bounds in-flight scans.
                drop(permit);
            });
            tcp_tasks.push(handle);
        }
    }

    // UDP Scan
    let mut udp_tasks = vec![];
    if scan_method == ScanMethod::Udp || scan_method == ScanMethod::Both {
        crate::mprintln!("{}", "\n[*] Starting UDP scan...".yellow());
        for port in port_range.ports() {
            if ctx.is_cancelled() {
                break;
            }
            ctx.rate_limit(&resolved_ip_str).await;
            let permit = semaphore.clone().acquire_owned().await?;
            let file = file.clone();
            let stats = stats.clone();
            let progress = progress.clone();
            let findings_buf = findings_buf.clone();
            let ip = resolved_ip;
            let ip_str = resolved_ip_str.clone();
            // Same task-local reasoning as the TCP loop: carry the job's
            // CancellationToken into the spawned probe so a per-job cancel in
            // API/WS mode actually stops in-flight UDP scans.
            let cancel = ctx.cancel.clone();

            let handle = tokio::spawn(async move {
                if cancel.is_cancelled() {
                    return;
                }
                let result = scan_udp(&ip, port, timeout_secs, ttl, source_port, data_length).await;

                let mut stats_guard = stats.lock().unwrap_or_else(|e| e.into_inner());
                let mut progress_guard = progress.lock().unwrap_or_else(|e| e.into_inner());

                if let Some(status) = result {
                    let host_port = crate::utils::network::format_host_port(&ip_str, port);
                    match status.as_str() {
                        "OPEN" => {
                            stats_guard.udp_open += 1;
                            let service_name = get_service_name(port);
                            let line = format!(
                                "[UDP] {} ({}) => {}",
                                host_port,
                                service_name,
                                status.green()
                            );

                            if let Err(e) =
                                writeln!(file.lock().unwrap_or_else(|e| e.into_inner()), "{}", line)
                            {
                                crate::meprintln!("[!] Write failed: {}", e);
                            }
                            crate::mprintln!("{}", line);
                            match findings_buf.lock() {
                                Ok(mut buf) => {
                                    buf.push(Finding {
                                        target: ip_str.clone(),
                                        kind: FindingKind::OpenPort,
                                        message: format!(
                                            "UDP {} open ({})",
                                            host_port, service_name
                                        ),
                                        data: Some(serde_json::json!({
                                            "host": ip_str,
                                            "port": port,
                                            "transport": "udp",
                                            "service": service_name,
                                        })),
                                    });
                                }
                                Err(e) => {
                                    crate::meprintln!("[!] Mutex lock failed: {}", e);
                                }
                            }
                        }
                        "CLOSED" => stats_guard.udp_closed += 1,
                        "FILTERED" => stats_guard.udp_filtered += 1,
                        _ => {}
                    }
                }

                progress_guard.increment(&start_time);
                if progress_guard.should_print() {
                    progress_guard.print_progress();
                }
                // Hold the concurrency slot until the probe completes.
                drop(permit);
            });
            udp_tasks.push(handle);
        }
    }

    // Await all tasks
    for task in tcp_tasks {
        if let Err(e) = task.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }
    for task in udp_tasks {
        if let Err(e) = task.await {
            crate::meprintln!("[!] Task join failed: {}", e);
        }
    }

    let elapsed = start_time.elapsed();
    let stats = stats.lock().unwrap_or_else(|e| e.into_inner());

    // Print summary
    crate::mprintln!("\n{}", "=== Scan Summary ===".cyan().bold());
    crate::mprintln!(
        "{}",
        format!("Scan duration: {:.2} seconds", elapsed.as_secs_f64()).green()
    );
    crate::mprintln!("\n{}", "TCP Ports:".yellow());
    crate::mprintln!(
        "  {} Open: {}",
        "✓".green(),
        stats.tcp_open.to_string().green().bold()
    );
    crate::mprintln!("  {} Closed: {}", "✗".red(), stats.tcp_closed);
    crate::mprintln!(
        "  {} Filtered/Timeout: {}",
        "~".yellow(),
        stats.tcp_filtered
    );

    if scan_method == ScanMethod::Udp || scan_method == ScanMethod::Both {
        crate::mprintln!("\n{}", "UDP Ports:".yellow());
        crate::mprintln!(
            "  {} Open: {}",
            "✓".green(),
            stats.udp_open.to_string().green().bold()
        );
        crate::mprintln!("  {} Closed: {}", "✗".red(), stats.udp_closed);
        crate::mprintln!("  {} Filtered: {}", "~".yellow(), stats.udp_filtered);
    }

    crate::mprintln!(
        "\n{}",
        format!("[*] Results saved to {}", output_file).cyan()
    );

    // Write summary to file
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "\n=== Scan Summary ==="
    )?;
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "Scan duration: {:.2} seconds",
        elapsed.as_secs_f64()
    )?;
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "\nTCP Ports:"
    )?;
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "  Open: {}",
        stats.tcp_open
    )?;
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "  Closed: {}",
        stats.tcp_closed
    )?;
    writeln!(
        file.lock().unwrap_or_else(|e| e.into_inner()),
        "  Filtered/Timeout: {}",
        stats.tcp_filtered
    )?;
    if scan_method == ScanMethod::Udp || scan_method == ScanMethod::Both {
        writeln!(
            file.lock().unwrap_or_else(|e| e.into_inner()),
            "\nUDP Ports:"
        )?;
        writeln!(
            file.lock().unwrap_or_else(|e| e.into_inner()),
            "  Open: {}",
            stats.udp_open
        )?;
        writeln!(
            file.lock().unwrap_or_else(|e| e.into_inner()),
            "  Closed: {}",
            stats.udp_closed
        )?;
        writeln!(
            file.lock().unwrap_or_else(|e| e.into_inner()),
            "  Filtered: {}",
            stats.udp_filtered
        )?;
    }
    file.lock().unwrap_or_else(|e| e.into_inner()).flush()?;

    let mut outcome = ModuleOutcome::ok();
    match findings_buf.lock() {
        Ok(mut guard) => outcome.findings.append(&mut *guard),
        Err(e) => {
            crate::meprintln!("[!] Mutex lock failed: {}", e);
        }
    }
    Ok(outcome)
}

/// === TCP Port Scanner with Enhanced Banner Grabbing ===
async fn scan_tcp(
    ip: &std::net::IpAddr,
    port: u16,
    timeout_secs: u64,
    ttl: Option<u32>,
    source_port: Option<u16>,
    data_length: Option<usize>,
) -> Option<(String, String, String)> {
    let addr = SocketAddr::new(*ip, port);
    let dur = Duration::from_secs(timeout_secs);

    // Fast path: no TTL or source port configured → use framework connect
    // which routes through io_uring when the feature is on.
    if ttl.is_none() && source_port.is_none() {
        match crate::utils::network::tcp_connect_addr(addr, dur).await {
            Ok(mut stream) => {
                if let Some(len) = data_length
                    && len > 0
                {
                    let payload: Vec<u8> = {
                        let mut rng = rng();
                        (0..len).map(|_| rng.random()).collect()
                    };
                    if let Err(e) = stream.write_all(&payload).await {
                        tracing::trace!("Probe write failed: {e}");
                    }
                }
                let (banner, service) = grab_banner(&mut stream, port).await;
                return Some(("OPEN".into(), banner, service));
            }
            Err(e) => {
                let kind = e.kind();
                if kind == std::io::ErrorKind::TimedOut {
                    return Some(("TIMEOUT".into(), "".into(), "".into()));
                }
                if kind == std::io::ErrorKind::ConnectionRefused
                    || kind == std::io::ErrorKind::ConnectionReset
                    || kind == std::io::ErrorKind::ConnectionAborted
                {
                    return Some(("CLOSED".into(), "".into(), "".into()));
                }
                tracing::debug!("connect failed: {e}");
                return Some(("FILTERED".into(), "".into(), "".into()));
            }
        }
    }

    // TTL or source port configured — use socket2 connect path
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(e) => {
            tracing::debug!("socket create failed: {e}");
            return Some(("ERROR".into(), "".into(), "".into()));
        }
    };

    // Set options
    if let Some(ttl_val) = ttl {
        if domain == Domain::IPV4 {
            if let Err(e) = socket.set_ttl_v4(ttl_val) {
                crate::meprintln!("[!] Failed to set TTL: {}", e);
            }
        } else if let Err(e) = socket.set_unicast_hops_v6(ttl_val) {
            crate::meprintln!("[!] Failed to set hop limit: {}", e);
        }
    }

    if let Err(e) = socket.set_nonblocking(true) {
        crate::meprintln!("[!] Failed to set nonblocking: {}", e);
    }
    if let Err(e) = socket.set_tcp_nodelay(true) {
        crate::meprintln!("[!] Failed to set TCP nodelay: {}", e);
    }

    // Bind to custom source port if configured. SO_REUSEADDR/SO_REUSEPORT let
    // concurrent probes share one source port; a failed bind is fatal for this
    // probe, because falling through to connect() would silently emit it from a
    // random ephemeral port and drop the operator's configured source port.
    if let Some(src_port) = source_port {
        let bind_addr = if addr.is_ipv4() {
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                src_port,
            )
        } else {
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)),
                src_port,
            )
        };
        if let Err(e) = socket.set_reuse_address(true) {
            crate::meprintln!("[!] Failed to set SO_REUSEADDR: {}", e);
        }
        #[cfg(target_os = "linux")]
        if let Err(e) = socket.set_reuse_port(true) {
            crate::meprintln!("[!] Failed to set SO_REUSEPORT: {}", e);
        }
        if let Err(e) = socket.bind(&bind_addr.into()) {
            crate::meprintln!("[!] Failed to bind source port: {}", e);
            return Some(("ERROR".into(), "".into(), "".into()));
        }
    }

    // Connect (non-blocking). A connect(2) on a non-blocking socket can
    // return EINPROGRESS while the connection is still in flight; that is
    // the expected "in progress" signal, not a failure (and it does not
    // match WouldBlock). Whitelist it via the native errno helper.
    let connect_res = socket.connect(&addr.into());
    match connect_res {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(e)
            if e.raw_os_error()
                .is_some_and(crate::native::network::errno_is_in_progress) => {}
        Err(e) => {
            tracing::debug!("connect failed: {e}");
            return Some(("CLOSED".into(), "".into(), "".into()));
        }
    }

    // Convert non-blocking socket2::Socket to Tokio TcpStream
    let stream_res = TcpStream::from_std(socket.into());

    match stream_res {
        Ok(mut stream) => {
            // Wait for connection to complete
            if timeout(Duration::from_secs(timeout_secs), stream.writable())
                .await
                .is_ok()
            {
                // Check for socket error. A failed `take_error()` is not proof
                // that the port is open, so it must not be treated as `None`.
                match stream.take_error() {
                    Ok(None) => {
                        // Send garbage data if configured
                        if let Some(len) = data_length
                            && len > 0
                        {
                            let payload: Vec<u8> = {
                                let mut rng = rng();
                                (0..len).map(|_| rng.random()).collect()
                            };
                            if let Err(e) = stream.write_all(&payload).await {
                                tracing::trace!("Probe write failed: {e}");
                            }
                        }

                        // Try service-specific probes
                        let (banner, service) = grab_banner(&mut stream, port).await;
                        Some(("OPEN".into(), banner, service))
                    }
                    // `take_error()` succeeded but the socket reports an error,
                    // so the port is not usable.
                    Ok(Some(_)) => Some(("CLOSED".into(), "".into(), "".into())),
                    // A failed `take_error()` is not evidence either way; the
                    // safest reading is "not open".
                    Err(e) => {
                        tracing::debug!("take_error failed: {e:#}");
                        Some(("CLOSED".into(), "".into(), "".into()))
                    }
                }
            } else {
                Some(("TIMEOUT".into(), "".into(), "".into()))
            }
        }
        Err(e) => {
            tracing::debug!("from_std failed: {e}");
            Some(("CLOSED".into(), "".into(), "".into()))
        }
    }
}

/// Ports where TLS is typical: probe the handshake BEFORE claiming HTTPS.
const TLS_TYPICAL_PORTS: &[u16] = &[443, 8443, 993, 995, 465, 9443, 10443];

/// Send a minimal TLS ClientHello and report whether the peer answered with
/// a TLS record (ServerHello 0x16 or Alert 0x15). Plaintext servers answer
/// with HTTP errors/garbage or nothing — none of which is TLS evidence.
async fn probe_tls_handshake(stream: &mut TcpStream) -> bool {
    // Build a minimal ClientHello: record(5) + handshake hdr(4) + ver(2) +
    // random(32) + session-id-len(1)+0 + cipher-len(2)=2 + cipher 002f +
    // compression-len(1)=1 + compression 00 + extensions-len(2)=0.
    let mut hello: Vec<u8> = Vec::with_capacity(49);
    hello.extend_from_slice(&[0x01, 0x00, 0x00, 0x2b]); // handshake ClientHello, len 43
    hello.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 client version
    let mut random_bytes = [0u8; 32];
    for b in random_bytes.iter_mut() {
        *b = rand::random::<u8>();
    }
    hello.extend_from_slice(&random_bytes);
    hello.push(0x00); // session id: empty
    hello.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // one cipher suite
    hello.extend_from_slice(&[0x01, 0x00]); // null compression
    hello.extend_from_slice(&[0x00, 0x00]); // extensions: none
    let mut record: Vec<u8> = Vec::with_capacity(5 + hello.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]); // handshake record, TLS 1.0 framing
    let hello_len = u16::try_from(hello.len()).unwrap_or(0);
    record.extend_from_slice(&hello_len.to_be_bytes());
    record.extend_from_slice(&hello);
    if let Err(e) = stream.write_all(&record).await {
        tracing::debug!("tls probe write failed: {e:#}");
        return false;
    }
    let mut buf = [0u8; 64];
    match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => matches!(buf.first(), Some(0x16) | Some(0x15)),
        Ok(Ok(_)) => false,
        Ok(Err(e)) => {
            tracing::debug!("tls probe read failed: {e:#}");
            false
        }
        Err(e) => {
            tracing::debug!("tls probe read timed out: {e:#}");
            false
        }
    }
}

/// HTTP GET probe used for http-typical ports and as a generic fallback on
/// any port that gives no passive banner.
async fn probe_http_banner(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut buf = [0u8; 2048];
    if let Err(e) = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
    {
        tracing::debug!("http probe write failed: {e:#}");
        return None;
    }
    match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let response = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).to_string();
            if response.starts_with("HTTP/") {
                if let Some(server) = extract_http_server(&response) {
                    return Some((response.trim().to_string(), format!("HTTP ({})", server)));
                }
                return Some((response.trim().to_string(), "HTTP".into()));
            }
            None
        }
        Ok(Ok(_)) => None,
        Ok(Err(e)) => {
            tracing::debug!("http probe read failed: {e:#}");
            None
        }
        Err(e) => {
            tracing::debug!("http probe read timed out: {e:#}");
            None
        }
    }
}

/// Enhanced banner grabbing with service-specific probes
async fn grab_banner(stream: &mut TcpStream, port: u16) -> (String, String) {
    // TLS-typical ports: handshake-probe BEFORE claiming HTTPS. A failed
    // probe means "unknown", never an assumed HTTPS label.
    if TLS_TYPICAL_PORTS.contains(&port) && probe_tls_handshake(stream).await {
        return ("".into(), "HTTPS".into());
    }

    let mut buf = [0u8; 2048];

    // Try to read initial banner (works for FTP, SMTP, POP3, etc.)
    match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let banner = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]))
                .trim()
                .to_string();
            let service = detect_service_from_banner(&banner, port);
            return (banner, service);
        }
        _ => {}
    }

    // HTTP probe: http-typical ports first, then as a fallback on ANY port
    // that stayed silent (web services listen on far more than 80/8080).
    if let Some(found) = probe_http_banner(stream).await {
        return found;
    }

    if TLS_TYPICAL_PORTS.contains(&port) {
        // Neither TLS nor HTTP answered: do not claim HTTPS by port number.
        return ("".into(), "unknown".into());
    }

    ("".into(), "".into())
}

fn detect_service_from_banner(banner: &str, port: u16) -> String {
    // Anchored patterns only: a substring match anywhere in a banner (an
    // HTML page mentioning "http", a login prompt mentioning "ssh") is not
    // service evidence.
    let trimmed = banner.trim();
    if trimmed.starts_with("SSH-") {
        "SSH".into()
    } else if trimmed.starts_with("HTTP/") {
        "HTTP".into()
    } else if trimmed.starts_with("+OK") && (port == 110 || port == 995) {
        "POP3".into()
    } else if trimmed.starts_with("* OK") && (port == 143 || port == 993) {
        "IMAP".into()
    } else if trimmed.starts_with("220") && port == 21 {
        "FTP".into()
    } else if trimmed.starts_with("220") && (port == 25 || port == 587 || port == 465) {
        "SMTP".into()
    } else if (port == 3306 || port == 3307) && banner.to_ascii_lowercase().contains("mysql") {
        "MySQL".into()
    } else {
        "unknown".into()
    }
}

fn extract_http_server(response: &str) -> Option<String> {
    for line in response.lines() {
        if line.to_ascii_lowercase().starts_with("server:") {
            return line.split_once(':').map(|(_, val)| val.trim().to_string());
        }
    }
    None
}

/// === UDP Port Scanner ===
async fn scan_udp(
    ip: &std::net::IpAddr,
    port: u16,
    timeout_secs: u64,
    ttl: Option<u32>,
    source_port: Option<u16>,
    data_length: Option<usize>,
) -> Option<String> {
    // Bind address (source port logic) — use socket2 with SO_REUSEPORT
    // so concurrent mass-scan tasks sharing a source port don't fail.
    let sock = if let Some(src_port) = source_port {
        let bind_addr = if ip.is_ipv4() {
            SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)),
                src_port,
            )
        } else {
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)),
                src_port,
            )
        };
        match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("UDP bind to {bind_addr} failed ({e}), retrying with SO_REUSEPORT");
                let domain = if ip.is_ipv4() {
                    Domain::IPV4
                } else {
                    Domain::IPV6
                };
                let socket = match Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!("socket2 UDP create failed: {e}");
                        return Some("ERROR".into());
                    }
                };
                if let Err(e) = socket.set_reuse_address(true) {
                    tracing::debug!("set_reuse_address failed: {e}");
                }
                #[cfg(target_os = "linux")]
                if let Err(e) = socket.set_reuse_port(true) {
                    tracing::debug!("set_reuse_port failed: {e}");
                }
                if let Err(e) = socket.set_nonblocking(true) {
                    tracing::debug!("set_nonblocking failed: {e}");
                }
                if let Err(e) = socket.bind(&bind_addr.into()) {
                    tracing::debug!("socket2 UDP bind failed: {e}");
                    return Some("ERROR".into());
                }
                if let Some(ttl_val) = ttl
                    && ip.is_ipv6()
                    && let Err(e) = socket.set_unicast_hops_v6(ttl_val)
                {
                    crate::meprintln!("[!] Failed to set IPv6 hop limit: {}", e);
                }
                match UdpSocket::from_std(socket.into()) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!("UdpSocket::from_std failed: {e}");
                        return Some("ERROR".into());
                    }
                }
            }
        }
    } else {
        // Bind in the target's address family. `udp_bind(None)` binds the IPv4
        // wildcard (AF_INET), so `send_to`/`connect` to an IPv6 target fails with
        // EAFNOSUPPORT and every IPv6 UDP probe is reported as bogus.
        match crate::utils::udp_bind(Some(*ip)).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("UDP bind failed: {e}");
                return Some("ERROR".into());
            }
        }
    };

    // Set IPv4 TTL if configured (set_ttl sets IP_TTL which is IPv4-only)
    if let Some(ttl_val) = ttl
        && ip.is_ipv4()
        && let Err(e) = sock.set_ttl(ttl_val)
    {
        crate::meprintln!("[!] Failed to set TTL: {}", e);
    }

    let target = SocketAddr::new(*ip, port);

    // Connect the probe socket to the target before sending. An unconnected
    // `send_to`/`recv_from` pair has two problems on Linux: (a) `recv_from`
    // accepts a datagram from ANY source, so an unrelated host answering this
    // ephemeral port yields a false OPEN; and (b) asynchronous ICMP Port
    // Unreachable errors (ECONNREFUSED/ECONNRESET) are only delivered to a
    // *connected* UDP socket (or with IP_RECVERR), so every closed port waited
    // out the full `timeout_secs` and was reported FILTERED. Connecting fixes
    // both: the source filter drops stray replies and the ICMP error surfaces
    // as a recv error, which the CLOSED arm below already handles.
    if let Err(e) = sock.connect(target).await {
        crate::meprintln!("[!] UDP connect to {} failed: {}", target, e);
        return Some("ERROR".into());
    }

    // Payload generation
    let payload = if let Some(len) = data_length {
        if len > 0 {
            let mut rng = rng();
            (0..len).map(|_| rng.random()).collect()
        } else {
            b"\x00\x00\x10\x10".to_vec()
        }
    } else {
        b"\x00\x00\x10\x10".to_vec()
    };

    if let Err(e) = sock.send(&payload).await {
        // Send already failed — waiting out the full timeout in recv afterwards
        // would burn the budget for a probe that can never produce an answer.
        crate::meprintln!("[!] UDP send failed: {}", e);
        return Some("ERROR".into());
    }

    let mut buf = [0u8; 1500];
    match timeout(Duration::from_secs(timeout_secs), sock.recv(&mut buf)).await {
        Ok(Ok(_n)) => Some("OPEN".into()),
        Ok(Err(e)) => {
            let kind = e.kind();
            match kind {
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
                    tracing::debug!("UDP port closed: {e}");
                    Some("CLOSED".into())
                }
                std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::PermissionDenied => {
                    tracing::debug!("UDP port filtered: {e}");
                    Some("FILTERED".into())
                }
                _ => {
                    tracing::debug!("UDP recv error: {e}");
                    Some("CLOSED".into())
                }
            }
        }
        Err(e) => {
            tracing::debug!("timeout: {e}");
            Some("FILTERED".into())
        }
    }
}

/// === Target Resolution ===
async fn resolve_target(input: &str) -> Result<(String, std::net::IpAddr)> {
    let cleaned = input.trim().trim_start_matches('[').trim_end_matches(']');
    let lookup = crate::utils::network::format_host_port(cleaned, 0);
    let addrs: Vec<std::net::SocketAddr> =
        timeout(Duration::from_secs(10), tokio::net::lookup_host(&lookup))
            .await
            .with_context(|| format!("DNS lookup timed out for target '{}'", input))?
            .with_context(|| format!("Could not resolve target '{}'", input))?
            .collect();
    if let Some(addr) = addrs.iter().find(|a| a.is_ipv4()) {
        Ok((addr.ip().to_string(), addr.ip()))
    } else if let Some(addr) = addrs.first() {
        Ok((addr.ip().to_string(), addr.ip()))
    } else {
        Err(anyhow!("Could not resolve target '{}'", input))
    }
}

/// === Scan Statistics ===
struct ScanStats {
    tcp_open: usize,
    tcp_closed: usize,
    tcp_filtered: usize,
    udp_open: usize,
    udp_closed: usize,
    udp_filtered: usize,
}

impl ScanStats {
    fn new() -> Self {
        ScanStats {
            tcp_open: 0,
            tcp_closed: 0,
            tcp_filtered: 0,
            udp_open: 0,
            udp_closed: 0,
            udp_filtered: 0,
        }
    }
}

/// === Progress Tracker ===
struct ProgressTracker {
    total: usize,
    current: usize,
    last_print: usize,
    start_time: Option<Instant>,
}

impl ProgressTracker {
    fn new(total: usize) -> Self {
        ProgressTracker {
            total,
            current: 0,
            last_print: 0,
            start_time: None,
        }
    }

    fn increment(&mut self, start_time: &Instant) {
        if self.start_time.is_none() {
            self.start_time = Some(*start_time);
        }
        self.current += 1;
    }

    fn should_print(&self) -> bool {
        let diff = self.current.saturating_sub(self.last_print);
        diff >= 100 || self.current == self.total
    }

    fn print_progress(&mut self) {
        if self.current == 0 || self.total == 0 {
            return;
        }

        let cur_f = f64::from(u32::try_from(self.current).unwrap_or(u32::MAX));
        let tot_f = f64::from(u32::try_from(self.total).unwrap_or(u32::MAX));
        let percentage = (cur_f / tot_f) * 100.0;
        let elapsed = match self.start_time {
            Some(s) => s.elapsed(),
            None => std::time::Duration::ZERO,
        };

        let elapsed_secs = elapsed.as_secs_f64();
        let rate = if elapsed_secs >= 1.0 {
            cur_f / elapsed_secs
        } else {
            0.0
        };

        let rem_f =
            f64::from(u32::try_from(self.total.saturating_sub(self.current)).unwrap_or(u32::MAX));
        let remaining = if rate > 0.0 { rem_f / rate } else { 0.0 };

        crate::mprint!(
            "\r{}",
            format!(
                "[*] Progress: {}/{} ({:.1}%) | Rate: {:.0} ports/sec | ETA: {:.0}s",
                self.current, self.total, percentage, rate, remaining
            )
            .cyan()
        );
        // Note: This is in a sync context (ProgressTracker), so we use blocking flush
        // The ProgressTracker is called from async context but uses sync printing
        if let Err(e) = std::io::Write::flush(&mut std::io::stdout()) {
            crate::meprintln!("[!] Flush failed: {}", e);
        }

        if self.current == self.total {
            crate::mprintln!();
        }

        self.last_print = self.current;
    }
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "TCP Port Scanner".to_string(),
        description: "Concurrent TCP and UDP port scanner with service detection, banner grabbing, and configurable scan ranges.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "port_scanner", native);
