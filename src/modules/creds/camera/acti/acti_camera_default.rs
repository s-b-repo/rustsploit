use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::url_encode;
use anyhow::{Context, Result};
use colored::Colorize;
use ssh2::Session;
use std::time::Duration;
use suppaftp::tokio::AsyncFtpStream;
use telnet::{Event, Telnet};
use tokio::{join, task};

const DEFAULT_TIMEOUT_SECS: u64 = 10;

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   ACTi Camera Default Credentials Checker                 ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Multi-Protocol Scanner (FTP/SSH/Telnet/HTTP)            ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Supported Acti services
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceType {
    Ftp,
    Ssh,
    Telnet,
    Http,
}

impl ServiceType {
    fn as_str(&self) -> &'static str {
        match self {
            ServiceType::Ftp => "FTP",
            ServiceType::Ssh => "SSH",
            ServiceType::Telnet => "Telnet",
            ServiceType::Http => "HTTP",
        }
    }
}

/// Common config
#[derive(Clone)]
pub(crate) struct Config {
    pub target: String,
    pub port: u16,
    pub credentials: Vec<(&'static str, &'static str)>,
    pub stop_on_success: bool,
    pub verbosity: bool,
}

/// Helper to normalize IPv4, IPv6 (with any amount of brackets)
fn normalize_target(target: &str, port: u16) -> String {
    let cleaned = target.trim_matches(|c| c == '[' || c == ']');
    if cleaned.contains(':') && !cleaned.contains('.') {
        format!("[{}]:{}", cleaned, port) // IPv6
    } else {
        format!("{}:{}", cleaned, port) // IPv4 or hostname
    }
}

/// FTP check (async)
pub(crate) async fn check_ftp(config: &Config) -> Result<Option<(ServiceType, String, String)>> {
    crate::mprintln!(
        "{}",
        format!(
            "[*] Checking FTP credentials on {}:{}",
            config.target, config.port
        )
        .cyan()
    );

    // First valid credential seen while `stop_on_success` is false (the loop
    // keeps going, but the first hit is still the one reported).
    let mut first_hit: Option<(ServiceType, String, String)> = None;

    for (username, password) in &config.credentials {
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying FTP: {}:{}", username, password).dimmed()
            );
        }

        let address = normalize_target(&config.target, config.port);
        let tcp_stream = match crate::utils::network::tcp_connect_str(
            &address,
            Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "TCP connect failed: {}", e);
                continue;
            }
        };
        match AsyncFtpStream::connect_with_stream(tcp_stream).await {
            Ok(mut ftp) => {
                // Distinguish an explicit rejection from a transport error in the
                // trace log, but treat both as "this credential did not work" and
                // keep iterating (same semantics as before, minus the `.is_ok()`
                // conflation).
                match ftp.login(username, password).await {
                    Ok(()) => {
                        crate::mprintln!(
                            "{}",
                            format!("[+] FTP credentials valid: {}:{}", username, password)
                                .green()
                                .bold()
                        );
                        if let Err(e) = ftp.quit().await {
                            crate::meprintln!("[!] FTP quit failed: {}", e);
                        }
                        let hit = (ServiceType::Ftp, username.to_string(), password.to_string());
                        // Respect stop_on_success: when true (the default) the
                        // scan stops at the first valid credential.
                        if config.stop_on_success {
                            return Ok(Some(hit));
                        }
                        // Otherwise keep testing the rest of the list and report
                        // the first hit afterwards.
                        if first_hit.is_none() {
                            first_hit = Some(hit);
                        }
                    }
                    Err(e) => {
                        tracing::trace!(target = %config.target, port = config.port, user = %username, "FTP login rejected/failed: {}", e);
                        if let Err(e) = ftp.quit().await {
                            crate::meprintln!("[!] FTP quit failed: {}", e);
                        }
                    }
                }
            }
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "FTP login attempt failed: {}", e);
                continue;
            }
        }
    }

    if first_hit.is_none() {
        crate::mprintln!(
            "{}",
            format!(
                "[-] No valid FTP credentials found on {}:{}",
                config.target, config.port
            )
            .yellow()
        );
    }
    Ok(first_hit)
}

/// SSH check (blocking, so we use spawn_blocking)
pub(crate) fn check_ssh_blocking(config: &Config) -> Result<Option<(ServiceType, String, String)>> {
    crate::mprintln!(
        "{}",
        format!(
            "[*] Checking SSH credentials on {}:{}",
            config.target, config.port
        )
        .cyan()
    );

    for (username, password) in &config.credentials {
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying SSH: {}:{}", username, password).dimmed()
            );
        }

        let address = normalize_target(&config.target, config.port);
        let socket_addr: std::net::SocketAddr = match address.parse() {
            Ok(sa) => sa,
            Err(e) => {
                tracing::debug!(addr = %address, "SSH target parse failed: {}", e);
                continue;
            }
        };
        // libssh2 needs a blocking std stream — blocking_tcp_connect honors
        // `setg src_port` which the raw connect_timeout silently skipped.
        let stream = match crate::utils::network::blocking_tcp_connect(
            &socket_addr,
            Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        ) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("ACTi SSH TCP connect to {socket_addr} failed: {e}");
                continue;
            }
        };
        let mut session = Session::new().context("Failed to create SSH session")?;
        session.set_tcp_stream(stream);
        session.handshake().context("SSH handshake failed")?;

        match session.userauth_password(username, password) {
            Ok(()) if session.authenticated() => {
                crate::mprintln!(
                    "{}",
                    format!("[+] SSH credentials valid: {}:{}", username, password)
                        .green()
                        .bold()
                );
                return Ok(Some((
                    ServiceType::Ssh,
                    username.to_string(),
                    password.to_string(),
                )));
            }
            Ok(()) => {
                tracing::trace!(user = %username, "SSH auth completed but session not authenticated");
            }
            Err(e) => {
                tracing::trace!(target = %config.target, user = %username, "SSH auth rejected: {}", e);
            }
        }
    }

    crate::mprintln!(
        "{}",
        format!(
            "[-] No valid SSH credentials found on {}:{}",
            config.target, config.port
        )
        .yellow()
    );
    Ok(None)
}

/// Telnet check (blocking)
pub(crate) fn check_telnet_blocking(
    config: &Config,
) -> Result<Option<(ServiceType, String, String)>> {
    crate::mprintln!(
        "{}",
        format!(
            "[*] Checking Telnet credentials on {}:{}",
            config.target, config.port
        )
        .cyan()
    );

    for (username, password) in &config.credentials {
        // CRLF injection guard: credentials are written as bare telnet lines.
        if username.contains(['\r', '\n']) || password.contains(['\r', '\n']) {
            crate::meprintln!(
                "[!] Skipping credential containing CR/LF (protocol injection guard)"
            );
            continue;
        }
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying Telnet user '{}' (password redacted)", username).dimmed()
            );
        }

        let address = normalize_target(&config.target, config.port);
        // rsplitn(2, ':') yields at most two parts; peel them via the iterator
        // (no indexing) and surface a malformed port instead of a silent default.
        let mut rsplit = address.rsplitn(2, ':');
        let port_str = match rsplit.next() {
            Some(p) => p,
            None => continue,
        };
        let host = match rsplit.next() {
            Some(h) => h,
            None => continue,
        };
        let port: u16 = match port_str.parse() {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(
                    "Telnet port '{}' invalid ({}), defaulting to 23",
                    port_str,
                    e
                );
                23
            }
        };

        let socket_addr: std::net::SocketAddr =
            match crate::utils::network::format_host_port(host, port).parse() {
                Ok(sa) => sa,
                Err(e) => {
                    tracing::debug!(addr = %address, "Telnet target parse failed: {}", e);
                    continue;
                }
            };
        let tcp_stream = match crate::utils::network::blocking_tcp_connect(
            &socket_addr,
            Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        ) {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("ACTi Telnet TCP connect to {socket_addr} failed: {e}");
                continue;
            }
        };
        let mut telnet = Telnet::from_stream(Box::new(tcp_stream), 500);
        if let Err(e) = telnet.write(format!("{}\r\n", username).as_bytes()) {
            crate::meprintln!("[!] Write failed: {}", e);
        }
        if let Err(e) = telnet.write(format!("{}\r\n", password).as_bytes()) {
            crate::meprintln!("[!] Write failed: {}", e);
        }

        // Give device time to respond
        std::thread::sleep(Duration::from_millis(500));

        match telnet.read_timeout(Duration::from_millis(800)) {
            Ok(Event::Data(buffer)) => {
                let response = String::from_utf8_lossy(&buffer);
                // Explicit failure indicators -> auth failed
                if response.contains("incorrect") || response.contains("failed") {
                    continue;
                }
                // A prompt character alone is hearsay (login prompts contain
                // $/> too): corroborate by sending a harmless command and
                // requiring a session-like response before reporting success.
                let has_shell_prompt = response.contains('$')
                    || response.contains('#')
                    || response.contains('>')
                    || response.contains('~');
                let has_welcome = response.contains("Welcome") || response.contains("Last login");
                if has_shell_prompt || has_welcome {
                    if let Err(e) = telnet.write(b"help\r\n") {
                        crate::meprintln!("[!] ACTi corroboration write failed: {}", e);
                        continue;
                    }
                    match telnet.read_timeout(Duration::from_millis(800)) {
                        Ok(Event::Data(help_buf)) => {
                            let help_resp = String::from_utf8_lossy(&help_buf).to_lowercase();
                            let denied = help_resp.contains("incorrect")
                                || help_resp.contains("failed")
                                || help_resp.contains("denied");
                            let session_like = [
                                "help", "show", "system", "exit", "menu", "command", "config",
                            ]
                            .iter()
                            .any(|kw| help_resp.contains(kw))
                                || help_resp.contains('$')
                                || help_resp.contains('#')
                                || help_resp.contains('>');
                            if !denied && session_like {
                                crate::mprintln!(
                                    "{}",
                                    format!("[+] Telnet credentials valid for user '{}' (password redacted)", username)
                                        .green()
                                        .bold()
                                );
                                return Ok(Some((
                                    ServiceType::Telnet,
                                    username.to_string(),
                                    password.to_string(),
                                )));
                            }
                            crate::meprintln!(
                                "[!] ACTi telnet login for '{}' not corroborated — inconclusive",
                                username
                            );
                        }
                        Ok(other) => {
                            crate::meprintln!(
                                "[!] ACTi telnet corroboration inconclusive for '{}': {:?}",
                                username,
                                other
                            );
                        }
                        Err(e) => {
                            crate::meprintln!(
                                "[!] ACTi telnet corroboration read failed for '{}' (inconclusive): {}",
                                username,
                                e
                            );
                        }
                    }
                    continue;
                }
                // Otherwise the response is inconclusive (e.g. empty,
                // connection-closed, re-prompt of "login:") — not a definitive
                // rejection, but no success is reported either.
            }
            // A timeout/no-data event is inconclusive (not a rejection).
            Ok(other) => {
                crate::meprintln!(
                    "[!] ACTi telnet attempt for '{}' inconclusive (no data): {:?}",
                    username,
                    other
                );
            }
            Err(e) => {
                tracing::trace!(addr = %socket_addr, "Telnet read failed: {}", e);
            }
        }
    }

    crate::mprintln!(
        "{}",
        format!(
            "[-] No valid Telnet credentials found on {}:{}",
            config.target, config.port
        )
        .yellow()
    );
    Ok(None)
}

/// HTTP Web Login check (async)
pub(crate) async fn check_http_form(
    config: &Config,
) -> Result<Option<(ServiceType, String, String)>> {
    crate::mprintln!(
        "{}",
        format!(
            "[*] Checking HTTP Web Form credentials on {}:{}",
            config.target, config.port
        )
        .cyan()
    );

    let client = crate::utils::build_http_client(Duration::from_secs(DEFAULT_TIMEOUT_SECS))?;

    // normalize_target brackets IPv6 hosts, so reqwest receives a valid URL.
    // The old hand-rolled form emitted `http://::1:80/video.htm` for a bare
    // IPv6 literal — an unparseable URL, so every credential attempt failed
    // with a transport error and the service silently reported "not found".
    let url = format!(
        "http://{}/video.htm",
        normalize_target(&config.target, config.port)
    );

    for (username, password) in &config.credentials {
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying HTTP: {}:{}", username, password).dimmed()
            );
        }

        let data = [
            ("LOGIN_ACCOUNT", *username),
            ("LOGIN_PASSWORD", *password),
            ("LANGUAGE", "0"),
            ("btnSubmit", "Login"),
        ];

        // Manual form construction
        let mut body = String::new();
        for (key, val) in &data {
            if !body.is_empty() {
                body.push('&');
            }
            body.push_str(&format!("{}={}", key, url_encode(val)));
        }

        // Treat a transient request failure as a retryable/transport error: skip
        // this credential and continue, mirroring the FTP/SSH/Telnet loops above
        // instead of `?`-aborting the whole HTTP service check.
        let res = match client
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "HTTP form request failed: {}", e);
                continue;
            }
        };

        let status = res.status();

        // A failed body read is a transport error, NOT evidence of valid creds.
        // Previously this was mapped to an empty String, which trivially does not
        // contain the login-form marker and was misreported as a successful login.
        let body = match crate::utils::network::read_http_body_text_capped(
            res,
            crate::utils::safe_io::DEFAULT_BODY_CAP,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "HTTP form response body read failed: {}", e);
                continue;
            }
        };

        // Require a POSITIVE success signal rather than inferring success from the
        // mere absence of the ">Password<" login-form token:
        //  - HTTP status must indicate success/redirect (200 / 3xx login-redirect)
        //  - the login form must NO LONGER be presented (no LOGIN_PASSWORD field
        //    and no ">Password<" prompt — both are present on the re-served form)
        let still_login_form = body.contains(">Password<") || body.contains("LOGIN_PASSWORD");
        if (status.is_success() || status.is_redirection()) && !still_login_form && !body.is_empty()
        {
            crate::mprintln!(
                "{}",
                format!("[+] HTTP credentials valid: {}:{}", username, password)
                    .green()
                    .bold()
            );
            return Ok(Some((
                ServiceType::Http,
                username.to_string(),
                password.to_string(),
            )));
        }
    }

    crate::mprintln!(
        "{}",
        format!(
            "[-] No valid HTTP credentials found on {}:{}",
            config.target, config.port
        )
        .yellow()
    );
    Ok(None)
}

/// Entrypoint for module - parallel checks
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("acti_camera_default requires a single-host target")?;

    display_banner();
    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());
    crate::mprintln!();

    let mut outcome = ModuleOutcome::ok();
    ctx.rate_limit(target).await;

    let creds = vec![
        ("admin", "12345"),
        ("admin", "123456"),
        ("Admin", "12345"),
        ("Admin", "123456"),
    ];

    let base_config = Config {
        target: target.to_string(),
        port: 0,
        credentials: creds,
        stop_on_success: true,
        verbosity: true,
    };

    let ftp_conf = Config {
        port: 21,
        ..base_config.clone()
    };
    let ssh_conf = Config {
        port: 22,
        ..base_config.clone()
    };
    let telnet_conf = Config {
        port: 23,
        ..base_config.clone()
    };
    let http_conf = Config {
        port: 80,
        ..base_config.clone()
    };

    let (ftp_res, ssh_res, telnet_res, http_res) = join!(
        check_ftp(&ftp_conf),
        async { task::spawn_blocking(move || check_ssh_blocking(&ssh_conf)).await? },
        async { task::spawn_blocking(move || check_telnet_blocking(&telnet_conf)).await? },
        check_http_form(&http_conf),
    );

    // Collect all successful results
    let mut found_credentials = Vec::new();

    // A service check returning Err is a real transport/internal failure —
    // surface it rather than silently treating it as "no credentials found".
    for (svc, res) in [
        ("FTP", ftp_res),
        ("SSH", ssh_res),
        ("Telnet", telnet_res),
        ("HTTP", http_res),
    ] {
        match res {
            Ok(Some((service, user, pass))) => found_credentials.push((service, user, pass)),
            Ok(None) => {}
            Err(e) => crate::meprintln!("[!] {} service check failed: {}", svc, e),
        }
    }

    // Print summary and store credentials
    if !found_credentials.is_empty() {
        crate::mprintln!();
        crate::mprintln!("{}", "=== Summary ===".bold());
        for (service, user, pass) in &found_credentials {
            crate::mprintln!(
                "{}",
                format!("  {}: {}:{}", service.as_str(), user, pass).green()
            );
            let (svc_port, svc_name) = match service.as_str() {
                "FTP" => (21u16, "ftp"),
                "SSH" => (22, "ssh"),
                "Telnet" => (23, "telnet"),
                "HTTP" => (80, "http"),
                _ => (0, "unknown"),
            };
            if crate::cred_store::store_credential(crate::cred_store::NewCred {
                host: target,
                port: svc_port,
                service: svc_name,
                username: user,
                secret: pass,
                cred_type: crate::cred_store::CredType::Password,
                source_module: "creds/camera/acti/acti_camera_default",
            })
            .await
            .is_none()
            {
                crate::meprintln!("[!] Failed to store credential");
            }
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Credential,
                message: format!(
                    "ACTi default credentials valid {}:{} on {} ({}:{})",
                    user, pass, svc_name, target, svc_port
                ),
                data: Some(serde_json::json!({
                    "service": svc_name,
                    "port": svc_port,
                    "username": user,
                    "password": pass,
                })),
            });
        }
    } else {
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            "[-] No valid credentials found on any service.".yellow()
        );
    }

    Ok(outcome)
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "ACTi Camera Default Credentials".to_string(),
        description:
            "Tests default credentials across FTP, SSH, Telnet, and HTTP on ACTi IP cameras."
                .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "camera/acti/acti_camera_default",
    native
);
