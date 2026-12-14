//! Telnet credential probe — wordlist-driven sibling of `telnet_hose`. The
//! latter only tries default creds; this iterates user-supplied wordlists.
//!
//! For the actual telnet state machine (IAC negotiation, banner detection,
//! shell-prompt heuristics) we delegate to the proven helper in
//! `telnet_hose` — keeps both modules consistent.

use crate::module::{ModuleCtx, ModuleOutcome};
use anyhow::{Context, Result};

use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::LoginResult;
use crate::utils::creds_helper::{self, CredsRun};

const DEFAULT_PORT: u16 = 23;

/// Defaults overlap with `telnet_hose` so this module is also useful as a
/// "wordlist + defaults" probe, not strictly default-only.
const DEFAULTS: &[(&str, &str)] = &[
    ("root", "root"),
    ("root", "admin"),
    ("root", ""),
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("user", "user"),
    ("guest", "guest"),
];

pub fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Telnet Bruteforce".to_string(),
        description: "Wordlist-driven Telnet credential probe with IAC handling. Single-target — \
             scheduler does fan-out."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(23),
    }
}

pub async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("telnet_bruteforce requires a single-host target")?;
    creds_helper::run(
        target,
        CredsRun {
            service_name: "telnet",
            default_port: DEFAULT_PORT,
            source_module: "creds/generic/telnet_bruteforce",
            defaults: DEFAULTS,
            password_only: false,
            skip_precheck: false,
        },
        |host, port, user, pass, timeout| async move { probe(&host, port, &user, &pass, timeout).await },
    )
    .await
}

async fn probe(
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    timeout: std::time::Duration,
) -> LoginResult {
    use std::net::SocketAddr;

    // A bare IPv6 literal (`::1`) would form the unparseable `::1:23` and then
    // fail DNS too — bracket colon-containing hosts before resolving.
    let host_hp = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        crate::utils::network::format_host_port(host, port)
    };
    let socket: SocketAddr = match host_hp.parse() {
        Ok(sa) => sa,
        Err(e) => {
            tracing::debug!("parse socket addr failed: {e}");
            match tokio::net::lookup_host(&host_hp).await {
                Ok(mut iter) => match iter.next() {
                    Some(sa) => sa,
                    None => {
                        return LoginResult::Error {
                            message: "no DNS results".to_string(),
                            retryable: false,
                        };
                    }
                },
                Err(e) => {
                    return LoginResult::Error {
                        message: format!("dns: {e}"),
                        retryable: false,
                    };
                }
            }
        }
    };

    use super::telnet_hose;
    match tokio::time::timeout(
        timeout,
        telnet_hose::try_login(&socket, user, pass, timeout / 2, timeout),
    )
    .await
    {
        Ok(Ok(true)) => LoginResult::Success,
        Ok(Ok(false)) => LoginResult::AuthFailed,
        Ok(Err(e)) => LoginResult::Error {
            message: format!("telnet: {e:#}"),
            retryable: true,
        },
        Err(e) => LoginResult::Error {
            message: format!("telnet timed out after {}s: {e}", timeout.as_secs()),
            retryable: true,
        },
    }
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/telnet_bruteforce",
    native
);
