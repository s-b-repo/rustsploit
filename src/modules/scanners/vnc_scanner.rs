//! VNC Service Scanner
//!
//! Connects to VNC servers, extracts protocol version, and enumerates
//! supported security types. Detects servers with no authentication.
//!
//! For authorized penetration testing only.

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{
    cfg_prompt_int_range, cfg_prompt_output_file, cfg_prompt_port, cfg_prompt_yes_no,
};
use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "VNC Security Scanner".into(),
        description: "Scans VNC servers for protocol version and security type enumeration. \
            Identifies servers with 'None' authentication (no password required) and reports \
            all supported security mechanisms."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec![
            "https://www.rfc-editor.org/rfc/rfc6143".into(),
            "https://book.hacktricks.wiki/en/network-services-pentesting/pentesting-vnc.html"
                .into(),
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
        "║   VNC Security Scanner                                       ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Enumerate VNC versions and security types                  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Decode a VNC security type number into a human-readable name
fn security_type_name(t: u8) -> &'static str {
    match t {
        0 => "Invalid",
        1 => "None (NO AUTH!)",
        2 => "VNC Authentication",
        5 => "RA2",
        6 => "RA2ne",
        16 => "Tight",
        17 => "Ultra",
        18 => "TLS",
        19 => "VeNCrypt",
        20 => "GTK-VNC SASL",
        21 => "MD5 hash",
        22 => "Colin Dean xvp",
        30 => "Apple Remote Desktop",
        _ => "Unknown",
    }
}

/// Parse `"RFB MMM.mmm"` into `(major, minor)`.
fn parse_rfb_version(banner: &str) -> Option<(u16, u16)> {
    let rest = banner.trim().strip_prefix("RFB ")?;
    let (maj, min) = rest.split_once('.')?;
    let major = maj.parse::<u16>().ok()?;
    let minor = min.parse::<u16>().ok()?;
    Some((major, minor))
}

/// Read an RFB failure reason string (4-byte big-endian length + UTF-8 text,
/// capped at 256 bytes).
async fn read_rfb_error_reason<S>(stream: &mut S, timeout_dur: Duration) -> Option<String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    match timeout(timeout_dur, stream.read_exact(&mut len_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            tracing::debug!("Failed to read VNC error length: {}", e);
            return None;
        }
        Err(e) => {
            tracing::debug!("Timed out reading VNC error length: {}", e);
            return None;
        }
    }
    let raw_len = u32::from_be_bytes(len_buf);
    let capped_len = usize::try_from(raw_len).unwrap_or(256).min(256);
    if capped_len == 0 {
        return None;
    }
    let mut reason_buf = vec![0u8; capped_len];
    match timeout(timeout_dur, stream.read_exact(&mut reason_buf)).await {
        Ok(Ok(_)) => Some(crate::utils::sanitize::scrub_stored_text(
            &String::from_utf8_lossy(&reason_buf),
        )),
        Ok(Err(e)) => {
            tracing::debug!("Failed to read VNC error reason: {}", e);
            None
        }
        Err(e) => {
            tracing::debug!("Timed out reading VNC error reason: {}", e);
            None
        }
    }
}

/// Scan a single VNC target and return findings
async fn scan_vnc(target: &str, port: u16, timeout_dur: Duration) -> Result<VncResult> {
    let addr = crate::utils::network::format_host_port(target, port);

    let mut stream = crate::utils::network::tcp_connect_str(&addr, timeout_dur)
        .await
        .context("Failed to connect to VNC server")?;

    // Step 1: Read server RFB version string (exact 12 bytes: "RFB XXX.YYY\n")
    let mut version_buf = [0u8; 12];
    timeout(timeout_dur, stream.read_exact(&mut version_buf))
        .await
        .context("Timed out reading VNC version")?
        .context("Failed to read VNC version")?;

    let raw_version = String::from_utf8_lossy(&version_buf).trim().to_string();
    let server_version = crate::utils::sanitize::scrub_stored_text(&raw_version);
    let Some((major, minor)) = parse_rfb_version(&server_version) else {
        return Err(anyhow!("Not a VNC server (got: {})", server_version));
    };

    // Step 2: Negotiate RFC 6143 client RFB version
    let (client_version, is_rfb_33): (&[u8; 12], bool) = if major == 3 && minor < 7 {
        (b"RFB 003.003\n", true)
    } else if major == 3 && minor == 7 {
        (b"RFB 003.007\n", false)
    } else {
        (b"RFB 003.008\n", false)
    };

    timeout(timeout_dur, stream.write_all(client_version))
        .await
        .context("Timed out sending VNC version")?
        .context("Failed to send VNC version")?;
    timeout(timeout_dur, stream.flush())
        .await
        .context("Timed out flushing VNC version")?
        .context("Failed to flush VNC version")?;

    // Step 3: Read security types
    // In RFB 3.3: server sends 4-byte security type
    // In RFB 3.7+: server sends 1-byte count followed by `count` type bytes
    let mut security_types = Vec::new();
    let mut no_auth = false;
    let mut error_msg = None;

    if is_rfb_33 {
        let mut sec_buf = [0u8; 4];
        timeout(timeout_dur, stream.read_exact(&mut sec_buf))
            .await
            .context("Timed out reading RFB 3.3 security type")?
            .context("Failed to read RFB 3.3 security type")?;
        let sec_type = u32::from_be_bytes(sec_buf);
        if sec_type == 0 {
            error_msg = read_rfb_error_reason(&mut stream, timeout_dur).await;
        } else {
            match u8::try_from(sec_type) {
                Ok(t) => {
                    security_types.push(t);
                    if t == 1 {
                        no_auth = true;
                    }
                }
                Err(e) => {
                    tracing::warn!("Unknown VNC security type {sec_type} ({e}), skipping");
                }
            }
        }
    } else {
        let mut count_buf = [0u8; 1];
        timeout(timeout_dur, stream.read_exact(&mut count_buf))
            .await
            .context("Timed out reading security type count")?
            .context("Failed to read security type count")?;
        let [count] = count_buf;
        if count == 0 {
            error_msg = read_rfb_error_reason(&mut stream, timeout_dur).await;
        } else {
            let mut types_buf = vec![0u8; usize::from(count)];
            timeout(timeout_dur, stream.read_exact(&mut types_buf))
                .await
                .context("Timed out reading security types")?
                .context("Failed to read security types")?;
            for t in types_buf {
                security_types.push(t);
                if t == 1 {
                    no_auth = true;
                }
            }
        }
    }

    Ok(VncResult {
        host: target.to_string(),
        port,
        version: server_version,
        security_types,
        no_auth,
        error_msg,
    })
}

#[derive(Debug, Clone)]
struct VncResult {
    host: String,
    port: u16,
    version: String,
    security_types: Vec<u8>,
    no_auth: bool,
    error_msg: Option<String>,
}

impl std::fmt::Display for VncResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} | {} | Security: [{}]",
            crate::utils::network::format_host_port(&self.host, self.port),
            self.version,
            self.security_types
                .iter()
                .map(|t| format!("{}({})", t, security_type_name(*t)))
                .collect::<Vec<_>>()
                .join(", ")
        )?;
        if self.no_auth {
            write!(f, " | NO AUTH")?;
        }
        if let Some(ref err) = self.error_msg {
            write!(f, " | Error: {}", err)?;
        }
        Ok(())
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;

    display_banner();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());

    let port = cfg_prompt_port("port", "VNC port", 5900).await?;
    let timeout_secs: u64 =
        cfg_prompt_int_range("timeout", "Connection timeout (seconds)", 5, 1, 300)
            .await?
            .try_into()
            .context("timeout value out of range")?;
    let scan_display_range = cfg_prompt_yes_no(
        "scan_range",
        "Scan display range :0-:10 (ports 5900-5910)?",
        false,
    )
    .await?;
    let save_results = cfg_prompt_yes_no("save_results", "Save results to file?", false).await?;
    let output_path = if save_results {
        let default_name = format!(
            "vnc_scan_results_{}.txt",
            target.replace(['/', ':', '.', '[', ']', '\\'], "_")
        );
        Some(cfg_prompt_output_file("output_file", "Output file", &default_name).await?)
    } else {
        None
    };

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let timeout_dur = Duration::from_secs(timeout_secs);

    let ports: Vec<u16> = if scan_display_range {
        (5900..=5910).collect()
    } else {
        vec![port]
    };

    let mut results = Vec::new();
    let mut outcome = ModuleOutcome::ok();

    for p in &ports {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        let display_num: Option<u16> = p.checked_sub(5900);
        let display_label = match display_num {
            Some(d) => format!(" (display :{})", d),
            None => String::new(),
        };
        let host_port = crate::utils::network::format_host_port(target, *p);
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            format!("[*] Scanning {}{}", host_port, display_label).bold()
        );

        match scan_vnc(target, *p, timeout_dur).await {
            Ok(result) => {
                if result.no_auth {
                    crate::mprintln!(
                        "{}",
                        format!("[+] {} - NO AUTHENTICATION REQUIRED!", result)
                            .red()
                            .bold()
                    );
                    let event_ver = match display_num {
                        Some(d) => format!("noauth display=:{}", d),
                        None => "noauth".to_string(),
                    };
                    crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                        host: target.to_string(),
                        port: *p,
                        service: "vnc".to_string(),
                        version: Some(event_ver),
                    });

                    // No-auth VNC is a vulnerability
                    outcome.findings.push(Finding {
                        target: host_port.clone(),
                        kind: FindingKind::Vulnerable,
                        message: format!("VNC server requires no authentication{}", display_label),
                        data: Some(serde_json::json!({
                            "host": target,
                            "port": p,
                            "display": display_num,
                            "version": result.version,
                            "no_auth": true,
                            "security_types": result.security_types.iter()
                                .map(|t| format!("{}({})", t, security_type_name(*t)))
                                .collect::<Vec<_>>(),
                        })),
                    });
                } else if !result.security_types.is_empty() {
                    crate::mprintln!("{}", format!("[+] {}", result).green());
                    crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                        host: target.to_string(),
                        port: *p,
                        service: "vnc".to_string(),
                        version: display_num.map(|d| format!("display=:{}", d)),
                    });

                    // Open VNC with auth is informational
                    outcome.findings.push(Finding {
                        target: host_port.clone(),
                        kind: FindingKind::Banner,
                        message: format!(
                            "VNC service detected: {}{}",
                            result.version, display_label
                        ),
                        data: Some(serde_json::json!({
                            "host": target,
                            "port": p,
                            "display": display_num,
                            "version": result.version,
                            "no_auth": false,
                            "security_types": result.security_types.iter()
                                .map(|t| format!("{}({})", t, security_type_name(*t)))
                                .collect::<Vec<_>>(),
                        })),
                    });
                } else if let Some(ref err) = result.error_msg {
                    crate::mprintln!("{}", format!("[!] Server error: {}", err).yellow());
                }

                // Print security type details
                for t in &result.security_types {
                    let name = security_type_name(*t);
                    let indicator = if *t == 1 {
                        "[!!!]".red().bold()
                    } else {
                        "[*]".dimmed()
                    };
                    crate::mprintln!("  {} Type {}: {}", indicator, t, name);
                }

                results.push(result);
            }
            Err(e) => {
                crate::mprintln!("{}", format!("[-] {} - {}", host_port, e).dimmed());
            }
        }
    }

    // Summary
    crate::mprintln!();
    crate::mprintln!("{}", "=== Scan Summary ===".bold());
    crate::mprintln!("  Ports scanned:    {}", ports.len());
    crate::mprintln!("  VNC found:        {}", results.len().to_string().green());
    let no_auth_count = results.iter().filter(|r| r.no_auth).count();
    if no_auth_count > 0 {
        crate::mprintln!(
            "  No-auth servers:  {}",
            no_auth_count.to_string().red().bold()
        );
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            "[!] WARNING: VNC servers with no authentication allow full remote desktop access!"
                .red()
                .bold()
        );
    }

    if let Some(ref output_path) = output_path
        && !results.is_empty()
    {
        let content = results
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        tokio::fs::write(output_path, content)
            .await
            .with_context(|| format!("Failed to write results to {}", output_path))?;
        if let Err(e) =
            crate::utils::privilege::set_secure_permissions_async(output_path, 0o600).await
        {
            crate::meprintln!("[!] Failed to set file permissions: {}", e);
        }
        crate::mprintln!(
            "{}",
            format!("[+] Results saved to '{}'", output_path).green()
        );
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "vnc_scanner", native);

#[cfg(test)]
mod tests {
    use super::parse_rfb_version;

    #[test]
    fn parses_rfb_versions() {
        assert_eq!(parse_rfb_version("RFB 003.003\n"), Some((3, 3))); // audit-allow: test
        assert_eq!(parse_rfb_version("RFB 003.008"), Some((3, 8))); // audit-allow: test
        assert_eq!(parse_rfb_version("RFB 004.001"), Some((4, 1))); // audit-allow: test
        assert_eq!(parse_rfb_version("SSH-2.0-OpenSSH"), None); // audit-allow: test
    }
}
