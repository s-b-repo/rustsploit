use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};

const DEFAULT_TIMEOUT_SECS: u64 = 10;

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "Sample Default Credential Checker".to_string(),
        description: "Sample module that tests HTTP Basic Auth with default admin:admin credentials. Serves as a template for building custom credential checking modules — uses the native ModuleCtx/ModuleOutcome shape so credential findings flow into LootStore.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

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
        "║   Sample Default Credential Checker                       ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   HTTP Basic Auth Test Module                             ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Sample credential check — tries an HTTP Basic Auth login with `admin:admin`.
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("sample_cred_check requires a single-host target")?;

    display_banner();

    crate::mprintln!("{}", format!("[*] Target: {}", target).cyan());
    crate::mprintln!(
        "{}",
        "[*] Checking default credentials (admin:admin)...".cyan()
    );
    crate::mprintln!();

    // Resolve host/port (brackets IPv6 literals so reqwest gets a valid URL) and
    // report the port the probe actually used instead of a hardcoded 80.
    let (host, port) = crate::utils::creds_helper::parse_host_port(
        target,
        crate::utils::creds_helper::effective_port(80),
    )?;
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    let scheme = crate::utils::exploit_helper::scheme_for(port);
    let base = crate::utils::sanitize::build_base_url(scheme, &host, port);
    let url = format!("{base}/login");
    let client = crate::utils::build_http_client(Duration::from_secs(DEFAULT_TIMEOUT_SECS))?;

    let resp = client
        .post(&url)
        .basic_auth("admin", Some("admin"))
        .send()
        .await
        .context("Failed to send login request")?;
    let authed_ok = resp.status().is_success();

    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    // A bare 2xx on /login is usually just the login page rendering — it does NOT
    // prove the credentials worked. Confirm an UNauthenticated request is rejected
    // before reporting admin:admin as valid, so this template doesn't flood loot
    // with false positives on any host that serves a /login page. (This baseline
    // pattern is the correct way to verify a credential — copy it, not a bare 2xx.)
    let baseline = client
        .post(&url)
        .send()
        .await
        .context("Failed to send baseline request")?;
    let creds_valid = authed_ok && !baseline.status().is_success();

    let mut outcome = ModuleOutcome::ok();
    if creds_valid {
        crate::mprintln!(
            "{}",
            "[+] Default credentials admin:admin are valid!"
                .green()
                .bold()
        );
        // Persist discovered credential to the framework's credential store.
        // The scheduler also routes the Finding below into LootStore.
        if crate::cred_store::store_credential(crate::cred_store::NewCred {
            host: &host,
            port,
            service: scheme,
            username: "admin",
            secret: "admin",
            cred_type: crate::cred_store::CredType::Password,
            source_module: "creds/generic/sample_cred_check",
        })
        .await
        .is_none()
        {
            crate::meprintln!("[!] Failed to store credential");
        }
        outcome.findings.push(Finding {
            target: target.to_string(),
            kind: FindingKind::Credential,
            message: format!("HTTP basic auth admin:admin succeeded at {}", url),
            data: Some(serde_json::json!({
                "service": scheme,
                "port": port,
                "username": "admin",
                "password": "admin",
                "url": url,
            })),
        });
    } else {
        crate::mprintln!("{}", "[-] Default credentials admin:admin failed.".yellow());
    }

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/sample_cred_check",
    native
);
