//! IMAP credential probe — blocking LOGIN exchange over plain TCP or
//! implicit TLS, deduplicated into a single generic-over-stream routine.
//! Harness concerns (wordlists, streaming, retries, loot) live in
//! `creds_helper` + the engine.

use anyhow::Result;
use native_tls::TlsConnector;
use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::time::Duration;

use crate::module::{ModuleCtx, ModuleOutcome};
use crate::utils::LoginResult;
use crate::utils::cfg_prompt_yes_no;
use crate::utils::creds_helper::{self, CredsRun};

const DEFAULT_IMAP_PORT: u16 = 143;
const DEFAULT_IMAPS_PORT: u16 = 993;

const DEFAULT_CREDENTIALS: &[(&str, &str)] = &[
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", ""),
    ("root", "root"),
    ("root", "password"),
    ("user", "user"),
    ("user", "password"),
    ("test", "test"),
    ("guest", "guest"),
    ("info", "info"),
    ("mail", "mail"),
    ("postmaster", "postmaster"),
];

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "IMAP Brute Force".to_string(),
        description: "Brute-force IMAP authentication using raw TCP protocol with TLS/IMAPS support. Sends IMAP LOGIN commands, handles greeting banners, and supports default credential testing, combo mode, concurrent connections, and subnet/mass scanning."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec!["https://datatracker.ietf.org/doc/html/rfc3501".to_string()],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: Some(143),
    }
}

/// One failed probe attempt: the wire message plus whether the engine
/// should retry it (transient transport faults) or record it as-is
/// (deterministic protocol/TLS rejections). Replaces the old
/// classify-by-substring error enum — the attempt knows which case it is
/// in at each site, so no message-string guessing is needed.
struct ProbeFailure {
    message: String,
    retryable: bool,
}

fn fail(message: impl Into<String>, retryable: bool) -> ProbeFailure {
    ProbeFailure {
        message: message.into(),
        retryable,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let use_tls = cfg_prompt_yes_no("use_tls", "Use TLS/IMAPS?", false).await?;
    let default_port = if use_tls {
        DEFAULT_IMAPS_PORT
    } else {
        DEFAULT_IMAP_PORT
    };

    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    let cancel = ctx.cancel.clone();
    let prompt_only = ctx.prompt_only;

    creds_helper::run(
        ctx,
        CredsRun {
            service_name: "imap",
            default_port,
            source_module: "creds/generic/imap_bruteforce",
            defaults: DEFAULT_CREDENTIALS,
            password_only: false,
            skip_precheck: false,
        },
        move |host, port, user, pass, timeout| {
            let cancel = cancel.clone();
            async move {
                if prompt_only {
                    return LoginResult::Error {
                        message: "prompt-only dry run".to_string(),
                        retryable: false,
                    };
                }
                if cancel.is_cancelled() {
                    return LoginResult::Error {
                        message: "cancelled".to_string(),
                        retryable: false,
                    };
                }
                // The probe is blocking std IO; run it off the async runtime.
                // The helper's outer timeout still bounds the attempt (the
                // blocking thread ends at its own socket deadline).
                let joined = tokio::task::spawn_blocking(move || {
                    attempt_imap_login(&host, port, &user, &pass, use_tls, timeout)
                })
                .await;
                match joined {
                    Ok(Ok(true)) => LoginResult::Success,
                    Ok(Ok(false)) => LoginResult::AuthFailed,
                    Ok(Err(f)) => LoginResult::Error {
                        message: f.message,
                        retryable: f.retryable,
                    },
                    Err(e) => LoginResult::Error {
                        message: format!("task panic: {e}"),
                        retryable: false,
                    },
                }
            }
        },
    )
    .await
}

/// Read one IMAP reply: loop until a CRLF-terminated chunk arrives (a
/// greeting split across TCP segments must not be misread), bounded by the
/// buffer (and the socket timeouts set by the caller).
fn read_imap_reply(stream: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let Some(rest) = buf.get_mut(total..) else {
            break;
        };
        let n = stream.read(rest)?;
        if n == 0 {
            break;
        }
        total += n;
        let filled: &[u8] = match buf.get(..total) {
            Some(b) => b,
            None => &[],
        };
        if filled.windows(2).any(|w| w == b"\r\n") || filled.ends_with(b"\n") {
            break;
        }
    }
    Ok(total)
}

/// Read an IMAP tagged LOGIN reply, allowing untagged `* ...` lines before
/// the tagged `A001 OK|NO|BAD` response (RFC 3501 §7.1), bounded by `buf`.
fn read_imap_tagged_reply(
    stream: &mut dyn Read,
    buf: &mut [u8],
    tag: &str,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        let Some(rest) = buf.get_mut(total..) else {
            break;
        };
        let n = stream.read(rest)?;
        if n == 0 {
            break;
        }
        total += n;
        let filled: &[u8] = match buf.get(..total) {
            Some(b) => b,
            None => &[],
        };
        if !(filled.windows(2).any(|w| w == b"\r\n") || filled.ends_with(b"\n")) {
            continue;
        }
        let text = String::from_utf8_lossy(filled);
        let mut saw_tagged = false;
        let mut saw_non_untagged = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with(tag) {
                saw_tagged = true;
                break;
            }
            if !trimmed.starts_with("* ") {
                saw_non_untagged = true;
                break;
            }
        }
        if saw_tagged || saw_non_untagged {
            break;
        }
    }
    Ok(total)
}

fn attempt_imap_login(
    target: &str,
    port: u16,
    user: &str,
    pass: &str,
    use_tls: bool,
    timeout: Duration,
) -> std::result::Result<bool, ProbeFailure> {
    let addr = crate::utils::network::format_host_port(target, port);

    // CRLF injection guard: even inside a quoted IMAP string, CR/LF breaks
    // out of the LOGIN line and injects a new command.
    if user.contains(['\r', '\n']) || pass.contains(['\r', '\n']) {
        return Err(fail(
            "credential contains CR/LF — rejected (protocol injection guard)",
            false,
        ));
    }
    // IMAP LOGIN command: escape backslashes and quotes per RFC 3501 Section 9
    let escaped_user = user.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped_pass = pass.replace('\\', "\\\\").replace('"', "\\\"");
    let login_cmd = format!("A001 LOGIN \"{}\" \"{}\"\r\n", escaped_user, escaped_pass);

    let socket_addr = addr
        .to_socket_addrs()
        .map_err(|e| fail(format!("resolve {addr}: {e}"), true))?
        .next()
        .ok_or_else(|| fail("Resolution failed", true))?;

    let stream = crate::utils::blocking_tcp_connect(&socket_addr, timeout)
        .map_err(|e| fail(format!("connect: {e}"), true))?;
    if let Err(e) = stream.set_nodelay(true) {
        crate::meprintln!("[!] Socket option error: {}", e);
    }
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| fail(format!("set read timeout: {e}"), false))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| fail(format!("set write timeout: {e}"), false))?;

    if use_tls {
        let connector = TlsConnector::builder()
            .danger_accept_invalid_certs(!crate::utils::network::get_global_strict_tls())
            .build()
            .map_err(|e| fail(format!("TLS connector: {e}"), false))?;
        let mut tls_stream = connector
            .connect(target, stream)
            .map_err(|e| fail(format!("TLS handshake: {e}"), false))?;
        imap_login_over(&mut tls_stream, &login_cmd)
    } else {
        let mut plain_stream = stream;
        imap_login_over(&mut plain_stream, &login_cmd)
    }
}

/// The LOGIN exchange itself, identical over plain TCP and TLS (the old
/// code carried two ~90-line copies of it, one per transport).
fn imap_login_over<S: Read + Write>(
    stream: &mut S,
    login_cmd: &str,
) -> std::result::Result<bool, ProbeFailure> {
    // Read IMAP greeting banner — loop to a full CRLF so a greeting split
    // across TCP segments is not misread as a protocol error.
    let mut buffer = [0u8; 2048];
    let n = read_imap_reply(stream, &mut buffer)
        .map_err(|e| fail(format!("IMAP banner: {e}"), true))?;
    if n == 0 {
        return Err(fail(
            "server closed the connection before the greeting",
            true,
        ));
    }
    let banner_bytes: &[u8] = match buffer.get(..n) {
        Some(b) => b,
        None => return Err(fail("IMAP banner slice out of range", false)),
    };
    let banner = String::from_utf8_lossy(banner_bytes);
    if !banner.contains("* OK") && !banner.contains("* PREAUTH") {
        let safe_banner = crate::utils::sanitize::scrub_stored_text(banner.trim());
        return Err(fail(
            format!("Unexpected IMAP banner: {safe_banner}"),
            false,
        ));
    }

    stream
        .write_all(login_cmd.as_bytes())
        .map_err(|e| fail(format!("IMAP LOGIN write: {e}"), true))?;

    let n = read_imap_tagged_reply(stream, &mut buffer, "A001 ")
        .map_err(|e| fail(format!("IMAP LOGIN response: {e}"), true))?;
    if n == 0 {
        return Err(fail("server closed the connection during LOGIN", true));
    }
    let response_bytes: &[u8] = match buffer.get(..n) {
        Some(b) => b,
        None => return Err(fail("IMAP LOGIN response slice out of range", false)),
    };
    let response = String::from_utf8_lossy(response_bytes);

    let status_code = response
        .lines()
        .find_map(|line| line.trim().strip_prefix("A001 "))
        .and_then(|rest| rest.split_whitespace().next())
        .map(str::to_ascii_uppercase);

    match status_code.as_deref() {
        Some("OK") => {
            // Clean logout (best-effort: the verdict is already success).
            if let Err(e) = stream.write_all(b"A002 LOGOUT\r\n") {
                crate::meprintln!("[!] IMAP LOGOUT write error: {}", e);
            }
            Ok(true)
        }
        // `A001 NO` is the definitive rejection. `A001 BAD` (RFC 3501 §7.1.3)
        // means the COMMAND was malformed/refused — not that the password was
        // wrong — so report it as a protocol error instead of a verdict.
        Some("NO") => Ok(false),
        Some("BAD") => {
            let safe_resp = crate::utils::sanitize::scrub_stored_text(response.trim());
            Err(fail(
                format!("server rejected the LOGIN command: {safe_resp}"),
                false,
            ))
        }
        _ => {
            let safe_resp = crate::utils::sanitize::scrub_stored_text(response.trim());
            Err(fail(
                format!("Unexpected LOGIN response: {safe_resp}"),
                false,
            ))
        }
    }
}

/// Pre-flight validation: wordlist/credential-file paths and port values
/// that are already resolved (globals / API custom_prompts) are checked once,
/// so a bad option fails the run here instead of once per host.
async fn imap_bruteforce_pre_check(ctx: &crate::module::ModuleCtx) -> anyhow::Result<()> {
    crate::utils::precheck::validate_common(ctx).await
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/imap_bruteforce",
    native,
    pre_check = imap_bruteforce_pre_check
);
