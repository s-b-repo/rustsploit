// src/prescan.rs
//
// Optional CIDR pre-scan via an external mass-scan tool (masscan or zmap).
// When enabled, the scheduler hands the CIDR to the prescan tool, ingests
// the live-host list, and only fans the module out against hits — instead
// of blindly probing every host in the range.
//
// Speedup is dramatic on sparse internet ranges: a /16 with 65535 hosts
// and a 0.1% live-host rate means ~65 hosts hit instead of 65535. At a
// per-host module timeout of 5 s and concurrency of 50, that's ~6 s
// instead of ~110 minutes.
//
// Configuration:
//   setg prescan masscan        # use masscan if installed
//   setg prescan zmap           # use zmap if installed
//   setg prescan auto           # masscan first, fall back to zmap (default)
//   setg prescan none           # disabled (legacy behaviour)
//   setg prescan_port 80,443    # port(s) to probe (default: depends on `port`)
//   setg prescan_rate 1000      # packets/sec for masscan (--rate flag)
//
// Pre-scan is opt-in: when `prescan` is unset or `none`, behaviour is
// identical to v0.5.1. Auto mode tries masscan/zmap in order and silently
// falls through to per-IP fan-out if neither is installed.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use ipnetwork::IpNetwork;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

const DEFAULT_PRESCAN_PORTS: &str = "80,443";
const DEFAULT_PRESCAN_RATE: u32 = 1000;

/// Which prescan tool to use, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prescan {
    /// No prescan — fan out to every host in the CIDR.
    None,
    /// Use masscan (`-rate`, fast SYN scan, root required).
    Masscan,
    /// Use zmap (`-r`, faster than masscan, root required).
    Zmap,
}

impl Prescan {
    /// Resolve the operator's `setg prescan` choice, falling back to `auto`
    /// → `masscan` → `zmap` → `none`.
    pub fn from_global_options() -> Self {
        let scope = crate::tenant::resolve();
        let raw = scope
            .global_options()
            .try_get("prescan")
            .unwrap_or_default();
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => {
                if which_path("masscan").is_some() {
                    Self::Masscan
                } else if which_path("zmap").is_some() {
                    Self::Zmap
                } else {
                    Self::None
                }
            }
            "masscan" => {
                if which_path("masscan").is_some() {
                    Self::Masscan
                } else {
                    crate::meprintln!(
                        "[!] setg prescan=masscan but `masscan` not on PATH — falling back to none."
                    );
                    Self::None
                }
            }
            "zmap" => {
                if which_path("zmap").is_some() {
                    Self::Zmap
                } else {
                    crate::meprintln!(
                        "[!] setg prescan=zmap but `zmap` not on PATH — falling back to none."
                    );
                    Self::None
                }
            }
            "none" | "off" | "false" | "0" | "no" => Self::None,
            other => {
                crate::meprintln!(
                    "[!] setg prescan='{}' not recognised — using none. Valid: auto/masscan/zmap/none.",
                    other
                );
                Self::None
            }
        }
    }

    pub fn is_enabled(self) -> bool {
        matches!(self, Self::Masscan | Self::Zmap)
    }
}

fn which_path(bin: &str) -> Option<PathBuf> {
    which::which(bin).ok()
}

/// Probe the network with the configured prescan tool.
///
/// Returns a [`CaptureResult`], NOT a bare `Vec<String>`: a completed scan that
/// found nothing, a scan killed at the wall clock, and a scan whose output was
/// cut short by the size cap are three DIFFERENT facts, and flattening the
/// last two into an "empty live-host list" made them indistinguishable from
/// "no host in the range is live" — which silently skipped the module's
/// fan-out for a scan that never actually finished (bug 2.63). The caller
/// decides what a timeout/truncation means.
///
/// Caps:
///   - Max output size: 100 MiB. masscan can be misconfigured to spew many
///     gigabytes of JSON; the cap keeps memory bounded.
///   - Hard wall-clock timeout: 4× (host_count / rate) seconds, plus 30 s
///     of slack — so a misconfigured tool can't hang forever.
pub async fn discover_live(cidr: &IpNetwork, tool: Prescan) -> Result<CaptureResult> {
    if !tool.is_enabled() {
        return Ok(CaptureResult::Completed(Vec::new()));
    }
    let ports = port_spec_from_options();
    let rate = rate_from_options();
    let max_output = 100 * 1024 * 1024usize;

    let host_count = crate::utils::subnet_host_count(cidr);
    let est_secs = host_count
        .saturating_div(u128::from(rate.max(1)))
        .saturating_add(30)
        .min(u64::MAX as u128) as u64;
    let wall_timeout = Duration::from_secs(est_secs.saturating_mul(4).min(3600));

    crate::mprintln!(
        "[*] prescan: {:?} → {} ports={} rate={}pps wall_timeout={}s",
        tool,
        cidr,
        ports,
        rate,
        wall_timeout.as_secs()
    );

    let cmd = match tool {
        Prescan::Masscan => masscan_cmd(cidr, &ports, rate),
        Prescan::Zmap => zmap_cmd(cidr, &ports, rate),
        Prescan::None => anyhow::bail!("internal error: Prescan::None reached dispatch"),
    };

    // The wall-clock timeout is enforced *inside* run_capture_lines so it can
    // explicitly kill the (root-privileged) child before returning. Wrapping
    // the future in tokio::time::timeout here would merely drop the future on
    // timeout; even with kill_on_drop that races the orphan-cleanup against
    // network traffic, so we kill explicitly instead.
    let result = run_capture_lines(cmd, tool, max_output, wall_timeout).await;
    match result {
        Ok(capture) => Ok(capture),
        Err(e) => Err(e.context("prescan tool exited with error")),
    }
}

/// Outcome of a capture run. `TimedOut` and `Truncated` are kept distinct
/// from `Completed(vec![])` so the caller can tell "scan hit the wall clock
/// and was killed" and "scan output was cut short" apart from "scan finished
/// and found nothing live". Both non-`Completed` states must make the caller
/// fall back to per-IP fan-out — trusting a partial live-host list would
/// silently scan only the hosts that happened to appear before the cut.
///
/// Every address in `Completed` is a parsed, validated `IpAddr` rendered back
/// to its canonical string form, so a caller that re-parses it cannot be fed
/// a non-address token (bug 2.66).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureResult {
    Completed(Vec<String>),
    TimedOut,
    Truncated,
}

/// The prescan port list, with every rejected value named.
///
/// The documented form is a comma-separated list of TCP ports (`80,443`).
/// An operator typo (`prescan_port = 80,https`) used to be silently ignored,
/// which handed masscan an argument it would reject — or a port list we never
/// intended to probe — with no diagnostic (bug 2.65).
fn port_spec_from_options() -> String {
    let scope = crate::tenant::resolve();
    let opts = scope.global_options();
    if let Some(p) = opts.try_get("prescan_port") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            let (valid, invalid): (Vec<&str>, Vec<&str>) = trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .partition(|s| s.parse::<u16>().is_ok());
            if !invalid.is_empty() {
                crate::meprintln!(
                    "[!] setg prescan_port: ignoring invalid port{} '{}'. Valid form: '80,443'.",
                    if invalid.len() == 1 { "" } else { "s" },
                    invalid.join(", ")
                );
            }
            if !valid.is_empty() {
                return valid.join(",");
            }
        }
    }
    // Fall back to the module's own `port`, but say so when it is not a
    // single usable port instead of silently switching to the defaults.
    if let Some(p) = opts.try_get("port") {
        let trimmed = p.trim();
        match trimmed.parse::<u16>() {
            Ok(port) => return port.to_string(),
            Err(e) => {
                crate::meprintln!(
                    "[!] setg port '{}' is not a valid port ({}) — using default prescan ports {}.",
                    trimmed,
                    e,
                    DEFAULT_PRESCAN_PORTS
                );
            }
        }
    }
    DEFAULT_PRESCAN_PORTS.to_string()
}

/// The prescan packet rate, with a rejected value reported instead of silently
/// falling back to the default (bug 2.65).
fn rate_from_options() -> u32 {
    let scope = crate::tenant::resolve();
    let opts = scope.global_options();
    let Some(raw) = opts.try_get("prescan_rate") else {
        return DEFAULT_PRESCAN_RATE;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_PRESCAN_RATE;
    }
    match trimmed.parse::<u32>() {
        Ok(rate) => rate,
        Err(e) => {
            crate::meprintln!(
                "[!] setg prescan_rate '{}' is not a valid rate ({}) — using {} pps.",
                trimmed,
                e,
                DEFAULT_PRESCAN_RATE
            );
            DEFAULT_PRESCAN_RATE
        }
    }
}

fn masscan_cmd(cidr: &IpNetwork, ports: &str, rate: u32) -> Command {
    // `--open-only` skips closed/filtered host reports, `-oG -` writes
    // grepable output to stdout (one finding per line), `--wait 0` ends
    // immediately after the last packet's window closes.
    let mut cmd = Command::new("masscan");
    cmd.arg(cidr.to_string())
        .args(["-p", ports])
        .args(["--rate", &rate.to_string()])
        .arg("--open-only")
        .args(["-oG", "-"])
        .args(["--wait", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Without this, dropping the future on the wall-clock timeout path
        // leaves a root-privileged SYN flooder running orphaned at `--rate`
        // pps. kill_on_drop ensures the child dies with the future.
        .kill_on_drop(true);
    cmd
}

fn zmap_cmd(cidr: &IpNetwork, ports: &str, rate: u32) -> Command {
    // zmap's port flag is comma-separated `-p`; output IPs to stdout.
    let mut cmd = Command::new("zmap");
    cmd.arg(cidr.to_string())
        .args(["-p", ports])
        .args(["-r", &rate.to_string()])
        .args(["-o", "-"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // See masscan_cmd: kill the orphaned root scanner when the capturing
        // future is dropped (e.g. wall-clock timeout).
        .kill_on_drop(true);
    cmd
}

/// Run the prescan command, capture stdout, parse out live IPs. Bounded by
/// `max_output` so a misconfigured run can't OOM us, and by `wall_timeout` so
/// a hung/misconfigured tool can't run forever. The wall-clock timeout is
/// enforced here (rather than via an outer tokio::time::timeout) so we own the
/// `Child` and can explicitly kill the root-privileged scanner before
/// returning, instead of relying on the future being dropped.
async fn run_capture_lines(
    mut cmd: Command,
    tool: Prescan,
    max_output: usize,
    wall_timeout: Duration,
) -> Result<CaptureResult> {
    let mut child = cmd.spawn().context("spawn prescan tool")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("prescan stdout missing"))?;
    let mut reader = BufReader::new(stdout).lines();

    // Drain stderr CONCURRENTLY with the stdout read loop.
    //
    // The child's stderr is a pipe with a ~64 KiB buffer. masscan/zmap write a
    // progress line roughly once a second, so the pipe fills within a minute.
    // If nobody is reading stderr while we read stdout, the child blocks in
    // write(2), stops producing stdout, and our read loop blocks forever —
    // the classic subprocess-pipe deadlock. The scan then hangs until the
    // wall timeout, the child is killed, and the prescan silently degrades to
    // a full per-IP fan-out (the operator sees "no live hosts" instead of an
    // error).
    //
    // This task keeps draining until EOF, but stops ACCUMULATING past the cap
    // so a chatty tool cannot OOM us.
    const MAX_STDERR_CAPTURE: usize = 64 * 1024;
    let stderr_task = child.stderr.take().map(|mut stderr| {
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stderr.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() < MAX_STDERR_CAPTURE {
                            let take = std::cmp::min(n, MAX_STDERR_CAPTURE - buf.len());
                            buf.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(e) => {
                        tracing::trace!("prescan stderr read error: {e}");
                        break;
                    }
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    });

    let mut ips: Vec<String> = Vec::new();
    // Host tokens the tool emitted that are not IP addresses. masscan's
    // grepable output is `Host: <addr> (...)`, and a misconfigured range, a
    // resolved name, or a tool build that echoes something else puts a
    // non-address token in that field — which then flowed into the scheduler's
    // fan-out. zmap's lines were already validated; masscan's were not
    // (bug 2.66). Collected here and reported once, dropped from the result.
    let mut malformed: Vec<String> = Vec::new();
    let mut bytes_seen = 0usize;
    let mut truncated = false;
    let mut timed_out = false;

    // Drive the read loop under the wall-clock deadline. tokio::time::timeout
    // around the whole loop lets us break out and kill the child explicitly.
    let read_loop = async {
        while let Some(line) = reader.next_line().await.context("read prescan line")? {
            bytes_seen = bytes_seen.saturating_add(line.len() + 1);
            if bytes_seen > max_output {
                crate::meprintln!(
                    "[!] prescan output exceeded {} MiB — truncating.",
                    max_output / (1024 * 1024)
                );
                truncated = true;
                break;
            }
            if let Some(ip) = parse_line(tool, &line, &mut malformed) {
                ips.push(ip);
            }
        }
        Ok::<(), anyhow::Error>(())
    };

    match tokio::time::timeout(wall_timeout, read_loop).await {
        Ok(res) => res?,
        Err(elapsed) => {
            tracing::trace!("prescan read loop hit wall_timeout: {elapsed}");
            timed_out = true;
        }
    }

    // On the timeout *or* output-cap truncation path the child is still
    // running (a misconfigured root scanner spewing output / SYNs at `--rate`
    // pps). Explicitly start_kill() it, then reap with wait() so it cannot
    // survive as an orphaned packet-blaster after rustsploit moves on.
    if timed_out || truncated {
        if let Err(e) = child.start_kill() {
            // An already-exited child is fine; anything else is worth a
            // breadcrumb so a failed kill of a packet-blasting scanner is not
            // silently ignored.
            tracing::debug!("prescan: start_kill on timed-out/truncated child failed: {e}");
        }
        // Reap the killed child so it doesn't linger as a zombie; the kill
        // signal makes this return promptly. kill_on_drop is also set as a
        // belt-and-braces backstop on any early-return paths above.
        if let Err(e) = child.wait().await {
            tracing::debug!("prescan: reaping killed child failed: {e}");
        }
        if timed_out {
            return Ok(CaptureResult::TimedOut);
        }
        // Truncated: the live-host list we managed to read is only a PREFIX
        // of the range. Returning it as authoritative would mean the module
        // only ever ran against the hosts seen before the cap — a silent
        // partial scan. Report it as truncated so the caller falls back to
        // per-IP fan-out over the whole range.
        crate::meprintln!(
            "[!] prescan output truncated — falling back to per-IP fan-out \
             (the partial live-host list cannot be trusted as complete)."
        );
        return Ok(CaptureResult::Truncated);
    }

    // Report every host token that was not a usable address, with a count,
    // instead of dropping it silently (bug 2.66).
    if !malformed.is_empty() {
        crate::meprintln!(
            "[!] prescan: dropped {} malformed host entr{} (not an IP address): {}.",
            malformed.len(),
            if malformed.len() == 1 { "y" } else { "ies" },
            malformed.join(", ")
        );
    }

    // Collect stderr captured by the concurrent drain task. The task reads to
    // EOF, so it completes once the child exits (or the pipe closes).
    let stderr_output = match stderr_task {
        Some(task) => match tokio::time::timeout(std::time::Duration::from_secs(5), task).await {
            Ok(Ok(buf)) => buf,
            Ok(Err(e)) => {
                tracing::trace!("prescan stderr task failed: {e}");
                String::new()
            }
            Err(e) => {
                tracing::trace!("prescan stderr collection timed out: {e}");
                String::new()
            }
        },
        None => String::new(),
    };

    // A tool that closed stdout but never exits (a stalled `--wait`, a wedged
    // root process) used to hang this wait forever: the whole scan stopped
    // making progress with no timeout of its own, because the wall clock only
    // bounded the READ loop, not the reap (bug 2.64). Bound the wait, then
    // kill and reap so the orphan cannot outlive the scan.
    const REAP_TIMEOUT: Duration = Duration::from_secs(30);
    let status = match tokio::time::timeout(REAP_TIMEOUT, child.wait()).await {
        Ok(res) => res.context("wait for prescan")?,
        Err(elapsed) => {
            crate::meprintln!(
                "[!] prescan child did not exit {}s after closing stdout ({}); killing it.",
                REAP_TIMEOUT.as_secs(),
                elapsed
            );
            if let Err(e) = child.start_kill() {
                tracing::debug!("prescan: start_kill on non-exiting child failed: {e}");
            }
            child
                .wait()
                .await
                .context("reap killed prescan child")?
        }
    };
    if !status.success() {
        let stderr_msg = if stderr_output.trim().is_empty() {
            String::new()
        } else {
            format!(": {}", stderr_output.trim())
        };
        anyhow::bail!("prescan exit status {:?}{}", status.code(), stderr_msg);
    }

    // De-dupe: masscan with multiple ports can emit the same IP twice.
    ips.sort();
    ips.dedup();
    crate::mprintln!(
        "[+] prescan: {} live host{} discovered.",
        ips.len(),
        if ips.len() == 1 { "" } else { "s" }
    );
    Ok(CaptureResult::Completed(ips))
}

/// Parse one output line into a live-host address.
///
/// `malformed` collects host tokens that are not IP addresses so they can be
/// reported to the operator instead of silently dropped (see bug 2.66).
fn parse_line(tool: Prescan, line: &str, malformed: &mut Vec<String>) -> Option<String> {
    match tool {
        Prescan::None => None,
        Prescan::Masscan => parse_masscan_grepable(line, malformed),
        Prescan::Zmap => parse_zmap_line(line, malformed),
    }
}

/// masscan -oG format: `Host: 1.2.3.4 ()    Ports: 80/open/tcp//http//`
///
/// The address field is validated with `IpAddr` — masscan can be pointed at a
/// name, a malformed range, or a build that echoes something else, and that
/// token used to flow straight into the fan-out (bug 2.66).
fn parse_masscan_grepable(line: &str, malformed: &mut Vec<String>) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with("Host:") {
        return None;
    }
    let rest = trimmed.strip_prefix("Host:")?.trim_start();
    let ip_end = rest
        .find(|c: char| c.is_whitespace() || c == '(')
        .unwrap_or(rest.len());
    let ip = &rest[..ip_end];
    if ip.is_empty() {
        return None;
    }
    match ip.parse::<std::net::IpAddr>() {
        Ok(addr) => Some(addr.to_string()),
        Err(e) => {
            tracing::debug!("prescan token '{ip}' is not an IP literal: {e}");
            malformed.push(ip.to_string());
            None
        }
    }
}

/// zmap `-o -` writes one IP per line (when no `--output-fields` override).
///
/// Same validation as the masscan path, so both tools behave identically.
fn parse_zmap_line(line: &str, malformed: &mut Vec<String>) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(addr) => Some(addr.to_string()),
        Err(e) => {
            tracing::debug!("prescan token '{trimmed}' is not an IP literal: {e}");
            malformed.push(trimmed.to_string());
            None
        }
    }
}
