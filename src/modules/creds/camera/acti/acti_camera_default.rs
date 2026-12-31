use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::url_encode;
use anyhow::{Context, Result};
use colored::Colorize;
use ssh2::Session;
use std::time::Duration;
use suppaftp::tokio::AsyncFtpStream;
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

/// FTP check (async)
pub(crate) async fn check_ftp(
    ctx: &ModuleCtx,
    config: &Config,
) -> Result<Option<(ServiceType, String, String)>> {
    let target_hp = crate::utils::network::format_host_port(&config.target, config.port);
    crate::mprintln!(
        "{}",
        format!("[*] Checking FTP credentials on {target_hp}").cyan()
    );

    // First valid credential seen while `stop_on_success` is false (the loop
    // keeps going, but the first hit is still the one reported).
    let mut first_hit: Option<(ServiceType, String, String)> = None;
    let timeout_dur = Duration::from_secs(DEFAULT_TIMEOUT_SECS);

    for (username, password) in &config.credentials {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(&config.target).await;
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying FTP: {username}:{password}").dimmed()
            );
        }

        let tcp_stream = match crate::utils::network::tcp_connect_str(&target_hp, timeout_dur).await
        {
            Ok(s) => s,
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "TCP connect failed: {e}");
                continue;
            }
        };
        let mut ftp = match tokio::time::timeout(
            timeout_dur,
            AsyncFtpStream::connect_with_stream(tcp_stream),
        )
        .await
        {
            Ok(Ok(f)) => f,
            Ok(Err(e)) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "FTP banner/connect failed: {e}");
                continue;
            }
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "FTP connect timed out: {e}");
                continue;
            }
        };

        // Distinguish an explicit rejection from a transport error in the
        // trace log, but treat both as "this credential did not work" and
        // keep iterating.
        match tokio::time::timeout(timeout_dur, ftp.login(username, password)).await {
            Ok(Ok(())) => {
                crate::mprintln!(
                    "{}",
                    format!("[+] FTP credentials valid: {username}:{password}")
                        .green()
                        .bold()
                );
                match tokio::time::timeout(timeout_dur, ftp.quit()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => crate::meprintln!("[!] FTP quit failed: {e}"),
                    Err(e) => tracing::trace!("FTP quit timed out: {e}"),
                }
                let hit = (ServiceType::Ftp, username.to_string(), password.to_string());
                if config.stop_on_success {
                    return Ok(Some(hit));
                }
                if first_hit.is_none() {
                    first_hit = Some(hit);
                }
            }
            Ok(Err(e)) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "FTP login rejected/failed: {e}");
                match tokio::time::timeout(timeout_dur, ftp.quit()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(qe)) => crate::meprintln!("[!] FTP quit failed: {qe}"),
                    Err(qe) => tracing::trace!("FTP quit timed out: {qe}"),
                }
            }
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "FTP login timed out: {e}");
            }
        }
    }

    if first_hit.is_none() {
        crate::mprintln!(
            "{}",
            format!("[-] No valid FTP credentials found on {target_hp}").yellow()
        );
    }
    Ok(first_hit)
}

/// SSH check (resolves hostname/IPv6 async, runs libssh2 per attempt off-runtime)
pub(crate) async fn check_ssh(
    ctx: &ModuleCtx,
    config: &Config,
) -> Result<Option<(ServiceType, String, String)>> {
    let target_hp = crate::utils::network::format_host_port(&config.target, config.port);
    crate::mprintln!(
        "{}",
        format!("[*] Checking SSH credentials on {target_hp}").cyan()
    );

    let timeout_dur = Duration::from_secs(DEFAULT_TIMEOUT_SECS);
    let socket_addr = match tokio::time::timeout(
        timeout_dur,
        crate::utils::network::resolve_host_port_one(&config.target, config.port),
    )
    .await
    {
        Ok(Ok(sa)) => sa,
        Ok(Err(e)) => {
            tracing::debug!(addr = %target_hp, "SSH target resolution failed: {e}");
            crate::mprintln!(
                "{}",
                format!("[-] No valid SSH credentials found on {target_hp}").yellow()
            );
            return Ok(None);
        }
        Err(e) => {
            tracing::debug!(addr = %target_hp, "SSH target resolution timed out: {e}");
            crate::mprintln!(
                "{}",
                format!("[-] No valid SSH credentials found on {target_hp}").yellow()
            );
            return Ok(None);
        }
    };

    for (username, password) in &config.credentials {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(&config.target).await;
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying SSH: {username}:{password}").dimmed()
            );
        }

        let user = (*username).to_string();
        let pass = (*password).to_string();
        let authed = task::spawn_blocking(move || -> Result<bool> {
            // libssh2 needs a blocking std stream — blocking_tcp_connect honors
            // `setg src_port` which raw connect_timeout silently skipped.
            let stream = match crate::utils::network::blocking_tcp_connect(&socket_addr, timeout_dur)
            {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("ACTi SSH TCP connect to {socket_addr} failed: {e}");
                    return Ok(false);
                }
            };
            if let Err(e) = stream.set_read_timeout(Some(timeout_dur)) {
                tracing::trace!("SSH set_read_timeout failed: {e}");
            }
            if let Err(e) = stream.set_write_timeout(Some(timeout_dur)) {
                tracing::trace!("SSH set_write_timeout failed: {e}");
            }
            let mut session = Session::new().context("Failed to create SSH session")?;
            session.set_timeout(u32::try_from(timeout_dur.as_millis()).unwrap_or(u32::MAX));
            session.set_tcp_stream(stream);
            session.handshake().context("SSH handshake failed")?;

            match session.userauth_password(&user, &pass) {
                Ok(()) if session.authenticated() => Ok(true),
                Ok(()) => {
                    tracing::trace!(user = %user, "SSH auth completed but session not authenticated");
                    Ok(false)
                }
                Err(e) => {
                    tracing::trace!(addr = %socket_addr, user = %user, "SSH auth rejected: {e}");
                    Ok(false)
                }
            }
        })
        .await??;

        if authed {
            crate::mprintln!(
                "{}",
                format!("[+] SSH credentials valid: {username}:{password}")
                    .green()
                    .bold()
            );
            return Ok(Some((
                ServiceType::Ssh,
                username.to_string(),
                password.to_string(),
            )));
        }
    }

    crate::mprintln!(
        "{}",
        format!("[-] No valid SSH credentials found on {target_hp}").yellow()
    );
    Ok(None)
}

/// Telnet check (async via `telnet_hose::try_login`)
pub(crate) async fn check_telnet(
    ctx: &ModuleCtx,
    config: &Config,
) -> Result<Option<(ServiceType, String, String)>> {
    let target_hp = crate::utils::network::format_host_port(&config.target, config.port);
    crate::mprintln!(
        "{}",
        format!("[*] Checking Telnet credentials on {target_hp}").cyan()
    );

    let timeout_dur = Duration::from_secs(DEFAULT_TIMEOUT_SECS);
    let socket_addr = match tokio::time::timeout(
        timeout_dur,
        crate::utils::network::resolve_host_port_one(&config.target, config.port),
    )
    .await
    {
        Ok(Ok(sa)) => sa,
        Ok(Err(e)) => {
            tracing::debug!(addr = %target_hp, "Telnet target resolution failed: {e}");
            crate::mprintln!(
                "{}",
                format!("[-] No valid Telnet credentials found on {target_hp}").yellow()
            );
            return Ok(None);
        }
        Err(e) => {
            tracing::debug!(addr = %target_hp, "Telnet target resolution timed out: {e}");
            crate::mprintln!(
                "{}",
                format!("[-] No valid Telnet credentials found on {target_hp}").yellow()
            );
            return Ok(None);
        }
    };

    for (username, password) in &config.credentials {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(&config.target).await;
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
                format!("[*] Trying Telnet user '{username}' (password redacted)").dimmed()
            );
        }

        match crate::modules::creds::generic::telnet_hose::try_login(
            &socket_addr,
            username,
            password,
            timeout_dur,
            timeout_dur,
        )
        .await
        {
            Ok(true) => {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[+] Telnet credentials valid for user '{username}' (password redacted)"
                    )
                    .green()
                    .bold()
                );
                return Ok(Some((
                    ServiceType::Telnet,
                    username.to_string(),
                    password.to_string(),
                )));
            }
            Ok(false) => {}
            Err(e) => {
                tracing::trace!(addr = %socket_addr, user = %username, "Telnet attempt inconclusive/failed: {e:#}");
            }
        }
    }

    crate::mprintln!(
        "{}",
        format!("[-] No valid Telnet credentials found on {target_hp}").yellow()
    );
    Ok(None)
}

/// HTTP Web Login check (async)
pub(crate) async fn check_http_form(
    ctx: &ModuleCtx,
    config: &Config,
) -> Result<Option<(ServiceType, String, String)>> {
    let target_hp = crate::utils::network::format_host_port(&config.target, config.port);
    crate::mprintln!(
        "{}",
        format!("[*] Checking HTTP Web Form credentials on {target_hp}").cyan()
    );

    let client = crate::utils::build_http_client(Duration::from_secs(DEFAULT_TIMEOUT_SECS))?;

    let scheme = crate::utils::exploit_helper::scheme_for(config.port);
    let base_url = crate::utils::sanitize::build_base_url(scheme, &config.target, config.port);
    let url = format!("{base_url}/video.htm");

    // Pre-flight baseline GET so a generic non-ACTi server returning the same
    // 200 OK body for every POST (e.g. nginx welcome / SPA fallback) cannot
    // trigger a false-positive login verdict.
    let baseline_body: Option<String> = match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            match crate::utils::network::read_http_body_text_capped(
                resp,
                crate::utils::safe_io::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(text) => Some(text),
                Err(e) => {
                    tracing::trace!(target = %config.target, port = config.port, "HTTP baseline GET body failed: {e}");
                    None
                }
            }
        }
        Ok(_) => None,
        Err(e) => {
            tracing::trace!(target = %config.target, port = config.port, "HTTP baseline GET failed: {e}");
            None
        }
    };

    for (username, password) in &config.credentials {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(&config.target).await;
        if config.verbosity {
            crate::mprintln!(
                "{}",
                format!("[*] Trying HTTP: {username}:{password}").dimmed()
            );
        }

        let data = [
            ("LOGIN_ACCOUNT", *username),
            ("LOGIN_PASSWORD", *password),
            ("LANGUAGE", "0"),
            ("btnSubmit", "Login"),
        ];

        let mut body = String::new();
        for (key, val) in &data {
            if !body.is_empty() {
                body.push('&');
            }
            body.push_str(&format!("{}={}", key, url_encode(val)));
        }

        let res = match client
            .post(&url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "HTTP form request failed: {e}");
                continue;
            }
        };

        let status = res.status();

        // A failed body read is a transport error, NOT evidence of valid creds.
        let body = match crate::utils::network::read_http_body_text_capped(
            res,
            crate::utils::safe_io::DEFAULT_BODY_CAP,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::trace!(target = %config.target, port = config.port, user = %username, "HTTP form response body read failed: {e}");
                continue;
            }
        };

        // Require a positive transition away from the login form and away from
        // the unauthenticated baseline response, without failure phrases.
        let still_login_form = body.contains(">Password<")
            || body.contains("LOGIN_PASSWORD")
            || body.contains("LOGIN_ACCOUNT");
        let body_lower = body.to_ascii_lowercase();
        let has_failure_marker = body_lower.contains("login fail")
            || body_lower.contains("invalid password")
            || body_lower.contains("incorrect")
            || body_lower.contains("unauthorized");
        let matches_baseline = baseline_body.as_deref() == Some(body.as_str());
        if (status.is_success() || status.is_redirection())
            && !still_login_form
            && !has_failure_marker
            && !matches_baseline
            && !body.is_empty()
        {
            crate::mprintln!(
                "{}",
                format!("[+] HTTP credentials valid: {username}:{password}")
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
        format!("[-] No valid HTTP credentials found on {target_hp}").yellow()
    );
    Ok(None)
}

/// Entrypoint for module - parallel checks
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("acti_camera_default requires a single-host target")?;

    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    display_banner();
    crate::mprintln!("{}", format!("[*] Target: {target}").cyan());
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
        ..base_config
    };

    let (ftp_res, ssh_res, telnet_res, http_res) = join!(
        check_ftp(ctx, &ftp_conf),
        check_ssh(ctx, &ssh_conf),
        check_telnet(ctx, &telnet_conf),
        check_http_form(ctx, &http_conf),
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
            Err(e) => crate::meprintln!("[!] {svc} service check failed: {e}"),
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
            let target_hp = crate::utils::network::format_host_port(target, svc_port);
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Credential,
                message: format!(
                    "ACTi default credentials valid {user}:{pass} on {svc_name} ({target_hp})"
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
