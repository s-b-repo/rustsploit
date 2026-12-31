//! Synology DSM — Unauthenticated API Disclosure Scanner
//! ======================================================
//!
//! Synology DiskStation Manager (DSM 6.x / 7.x) exposes a `/webapi/entry.cgi`
//! dispatch interface. Several APIs are reachable WITHOUT an authenticated
//! session and leak high-value configuration data:
//!
//!   * `SYNO.API.Info`            — full API catalog (typically 800+ entries)
//!   * `SYNO.API.Auth.Type`       — accepted authentication methods
//!   * `SYNO.API.Auth.UIConfig`   — login UI / 2FA configuration
//!   * `SYNO.API.Encryption`      — 4096-bit RSA login encryption pubkey
//!   * `SYNO.Core.Desktop.SessionData` — hostname, internal HTTP/HTTPS ports,
//!     `is_secure` flag, language, 2FA settings
//!   * `SYNO.Core.Desktop.Initdata`    — installed package list (often
//!     reveals pirated / unofficial SPK packages such as `dmtc.spk`)
//!
//! This module is detection-only — it sends GET requests against the public
//! webapi dispatcher and records which endpoints leaked usable data.

use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::safe_io::DEFAULT_BODY_CAP;
use crate::utils::{cfg_prompt_default, cfg_prompt_port, normalize_target};

const DEFAULT_PORT: u16 = 5000;
const TIMEOUT_SECS: u64 = 12;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Synology DSM — Unauthenticated API Disclosure".to_string(),
        description: "Probes Synology DiskStation Manager web APIs reachable without\n\
                       authentication: API catalog, SessionData, Initdata, Auth type,\n\
                       RSA encryption key. Detects pirated / unofficial packages such\n\
                       as dmtc.spk and reports hostname / internal port mapping."
            .to_string(),
        authors: vec!["RustSploit Team".to_string()],
        references: vec![
            "https://kb.synology.com/en-global/DG/DSM_developer_guide/preface".to_string(),
        ],
        disclosure_date: Some("2026-06-12".to_string()),
        rank: ModuleRank::Great,
        default_port: Some(DEFAULT_PORT),
    }
}

const PROBE_APIS: &[(&str, &str, &str)] = &[
    (
        "/webapi/query.cgi?api=SYNO.API.Info&version=1&method=query&query=all",
        "SYNO.API.Info",
        "api_catalog",
    ),
    (
        "/webapi/entry.cgi?api=SYNO.API.Auth.Type&version=1&method=get",
        "SYNO.API.Auth.Type",
        "auth_type",
    ),
    (
        "/webapi/entry.cgi?api=SYNO.API.Auth.UIConfig&version=1&method=get",
        "SYNO.API.Auth.UIConfig",
        "auth_ui_config",
    ),
    (
        "/webapi/entry.cgi?api=SYNO.API.Encryption&version=1&method=getinfo",
        "SYNO.API.Encryption",
        "rsa_pubkey",
    ),
    (
        "/webapi/entry.cgi?api=SYNO.Core.Desktop.SessionData&version=1&method=get",
        "SYNO.Core.Desktop.SessionData",
        "session_data",
    ),
    (
        "/webapi/entry.cgi?api=SYNO.Core.Desktop.Initdata&version=1&method=get",
        "SYNO.Core.Desktop.Initdata",
        "initdata",
    ),
];

const PIRATED_PACKAGES: &[&str] = &["dmtc.spk", "yunmeng", "clouddream"];
const UNOFFICIAL_PACKAGES: &[&str] = &["alist3", "aliyundrive-webdav", "aria2", "homebridge"];

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("synology_dsm_disclosure requires a single-host target")?;
    let port = cfg_prompt_port(
        "port",
        "DSM HTTP port (often 5000, 5001 HTTPS)",
        DEFAULT_PORT,
    )
    .await?;
    let default_scheme = if port == 5001 {
        "https"
    } else {
        crate::utils::exploit_helper::scheme_for(port)
    };
    let scheme_raw = cfg_prompt_default("scheme", "Scheme (http/https)", default_scheme).await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let scheme = match scheme_raw.trim().to_ascii_lowercase().as_str() {
        "http" => "http",
        "https" => "https",
        other => {
            return Err(anyhow!(
                "Invalid scheme '{}' (expected http or https)",
                other
            ));
        }
    };
    let normalized = normalize_target(target)?;
    let base = crate::utils::sanitize::build_base_url(scheme, &normalized, port);

    let client = crate::utils::build_http_client(Duration::from_secs(TIMEOUT_SECS))
        .context("HTTP client")?;

    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║  Synology DSM — Unauthenticated API Disclosure                    ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!("{} {}", "[*] Target:".yellow(), base);

    let mut outcome = ModuleOutcome::ok();
    let mut leaked_apis: Vec<String> = Vec::new();
    let mut detected_packages: Vec<String> = Vec::new();
    let mut pirated_hits: Vec<String> = Vec::new();
    let mut hostname: Option<String> = None;
    let mut http_port_internal: Option<u32> = None;
    let mut https_port_internal: Option<u32> = None;
    let mut is_secure: Option<bool> = None;
    let mut api_count: Option<usize> = None;
    let mut dsm_fingerprinted = false;

    for (path, api_name, label) in PROBE_APIS {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(&normalized).await;
        let url = format!("{}{}", base, path);
        let r = match client.get(&url).send().await {
            Ok(resp) => resp,
            Err(e) => {
                tracing::debug!("Synology DSM probe {} failed: {e}", api_name);
                continue;
            }
        };
        let status = r.status();
        if !status.is_success() {
            continue;
        }
        let body =
            match crate::utils::network::read_http_body_text_capped(r, DEFAULT_BODY_CAP).await {
                Ok(b) => b,
                Err(e) => {
                    crate::mprintln!("{} {} body read failed: {}", "[-]".yellow(), api_name, e);
                    continue;
                }
            };
        let Some(data_obj) = parse_synology_api_data(label, &body) else {
            continue;
        };
        dsm_fingerprinted = true;
        crate::mprintln!(
            "{} {} reachable ({} bytes)",
            "[+]".green(),
            api_name,
            body.len()
        );
        leaked_apis.push((*api_name).to_string());

        match *label {
            "api_catalog" => {
                let count = data_obj
                    .as_object()
                    .map(|m| m.keys().filter(|k| k.starts_with("SYNO.")).count())
                    .unwrap_or(0);
                if count > 0 {
                    api_count = Some(count);
                }
            }
            "session_data" | "initdata" => {
                if let Some(h) = find_json_string(&data_obj, "hostname")
                    .or_else(|| extract_string_value(&body, "hostname"))
                {
                    let scrubbed = crate::utils::sanitize::scrub_stored_text(&h);
                    if !scrubbed.is_empty() {
                        hostname.get_or_insert(scrubbed);
                    }
                }
                if let Some(p) = find_json_u32(&data_obj, "dsm_http_port")
                    .or_else(|| extract_num_value(&body, "dsm_http_port"))
                {
                    http_port_internal.get_or_insert(p);
                }
                if let Some(p) = find_json_u32(&data_obj, "dsm_https_port")
                    .or_else(|| extract_num_value(&body, "dsm_https_port"))
                {
                    https_port_internal.get_or_insert(p);
                }
                if let Some(b) = find_json_bool(&data_obj, "is_secure")
                    .or_else(|| extract_bool_value(&body, "is_secure"))
                {
                    is_secure.get_or_insert(b);
                }
                // Scan for installed packages — deduplicate across session_data + initdata
                let lower = body.to_lowercase();
                for pkg in PIRATED_PACKAGES {
                    if lower.contains(&pkg.to_lowercase()) && !pirated_hits.iter().any(|p| p == pkg)
                    {
                        pirated_hits.push((*pkg).to_string());
                    }
                }
                for pkg in UNOFFICIAL_PACKAGES {
                    if lower.contains(&pkg.to_lowercase())
                        && !detected_packages.iter().any(|p| p == pkg)
                    {
                        detected_packages.push((*pkg).to_string());
                    }
                }
            }
            _ => {}
        }
    }

    if !dsm_fingerprinted {
        crate::mprintln!(
            "{} no DSM webapi responses — target may not be Synology or is firewalled",
            "[-]".yellow()
        );
        return Ok(outcome);
    }

    if let Some(h) = &hostname {
        crate::mprintln!("{} hostname: {}", "[+]".green(), h);
    }
    if let Some(p) = http_port_internal {
        crate::mprintln!("{} internal HTTP port: {}", "[+]".green(), p);
    }
    if let Some(p) = https_port_internal {
        crate::mprintln!("{} internal HTTPS port: {}", "[+]".green(), p);
    }
    if let Some(s) = is_secure {
        crate::mprintln!("{} is_secure flag: {}", "[+]".green(), s);
    }
    if let Some(c) = api_count {
        crate::mprintln!("{} approximate API catalog size: {}", "[+]".green(), c);
    }
    if !detected_packages.is_empty() {
        crate::mprintln!(
            "{} unofficial packages: {}",
            "[+]".green(),
            detected_packages.join(", ")
        );
    }
    if !pirated_hits.is_empty() {
        crate::mprintln!(
            "{} PIRATED / cracked packages detected: {}",
            "[!]".red().bold(),
            pirated_hits.join(", ")
        );
    }

    crate::workspace::track_host(&normalized, hostname.as_deref(), Some("Synology DSM")).await;
    outcome.findings.push(Finding {
        target: normalized.clone(),
        kind: FindingKind::Vulnerable,
        message: format!(
            "Synology DSM at {} exposes {} unauthenticated API endpoint(s)",
            base,
            leaked_apis.len()
        ),
        data: Some(serde_json::json!({
            "host": normalized,
            "port": port,
            "leaked_apis": leaked_apis,
            "hostname": hostname,
            "http_port_internal": http_port_internal,
            "https_port_internal": https_port_internal,
            "is_secure": is_secure,
            "api_catalog_size": api_count,
            "unofficial_packages": detected_packages,
            "pirated_packages": pirated_hits,
        })),
    });

    if !pirated_hits.is_empty() {
        outcome.findings.push(Finding {
            target: normalized.clone(),
            kind: FindingKind::Vulnerable,
            message: format!(
                "Synology DSM at {} runs pirated package(s): {}",
                normalized,
                pirated_hits.join(", ")
            ),
            data: Some(serde_json::json!({
                "host": normalized,
                "pirated_packages": pirated_hits,
            })),
        });
    }

    Ok(outcome)
}

/// Validates that `body` is a genuine Synology WebAPI JSON success payload
/// (`{"success": true, "data": { ... }}`) carrying endpoint-appropriate fields
/// so unrelated JSON/HTML servers do not trigger false positives.
fn parse_synology_api_data(label: &str, body: &str) -> Option<serde_json::Value> {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::trace!("Synology DSM {} response was not valid JSON: {}", label, e);
            return None;
        }
    };
    if parsed.get("success").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    let data = parsed.get("data")?;
    let obj = data.as_object()?;
    if obj.is_empty() {
        return None;
    }
    let matches_endpoint = match label {
        "api_catalog" => obj.keys().any(|k| k.starts_with("SYNO.")),
        "rsa_pubkey" => obj.contains_key("cipherkey") || obj.contains_key("public_key"),
        "auth_type" => {
            obj.contains_key("type")
                || obj.contains_key("enable_device_token")
                || obj.contains_key("account")
        }
        "auth_ui_config" => {
            obj.contains_key("login_style")
                || obj.contains_key("login_welcome_title")
                || obj.contains_key("enable_sso")
                || obj.contains_key("login_background_enable")
        }
        "session_data" | "initdata" => {
            find_json_string(data, "hostname").is_some()
                || find_json_u32(data, "dsm_http_port").is_some()
                || find_json_u32(data, "dsm_https_port").is_some()
                || find_json_bool(data, "is_secure").is_some()
                || obj.contains_key("Session")
                || obj.contains_key("AppPrivilege")
                || obj.contains_key("UserSettings")
        }
        _ => false,
    };
    if matches_endpoint {
        Some(data.clone())
    } else {
        None
    }
}

fn find_json_field<'a>(val: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(v) = map.get(key) {
                return Some(v);
            }
            for child in map.values() {
                if let Some(found) = find_json_field(child, key) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn find_json_string(val: &serde_json::Value, key: &str) -> Option<String> {
    find_json_field(val, key)
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn find_json_u32(val: &serde_json::Value, key: &str) -> Option<u32> {
    let field = find_json_field(val, key)?;
    if let Some(n) = field.as_u64() {
        u32::try_from(n).ok()
    } else if let Some(s) = field.as_str() {
        s.parse::<u32>().ok()
    } else {
        None
    }
}

fn find_json_bool(val: &serde_json::Value, key: &str) -> Option<bool> {
    find_json_field(val, key).and_then(|v| v.as_bool())
}

fn extract_string_value(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\":", key);
    let idx = body.find(&needle)?;
    let tail = body.get(idx + needle.len()..)?.trim_start();
    let tail = tail.strip_prefix('"')?;
    let end = tail.find('"')?;
    tail.get(..end).map(str::to_string)
}

fn extract_num_value(body: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{}\":", key);
    let idx = body.find(&needle)?;
    let tail = body.get(idx + needle.len()..)?.trim_start();
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn extract_bool_value(body: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{}\":", key);
    let idx = body.find(&needle)?;
    let tail = body.get(idx + needle.len()..)?.trim_start();
    if tail.starts_with("true") {
        Some(true)
    } else if tail.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{
        extract_bool_value, extract_num_value, extract_string_value, parse_synology_api_data,
    };

    #[test]
    fn parses_string_value() {
        let body = r#"{"hostname":"ChenHome","other":"x"}"#;
        let got = extract_string_value(body, "hostname");
        assert_eq!(got.as_deref(), Some("ChenHome")); // audit-allow: test
    }

    #[test]
    fn parses_num_value() {
        let body = r#"{"dsm_http_port":5000,"dsm_https_port":5001}"#;
        assert_eq!(extract_num_value(body, "dsm_http_port"), Some(5000)); // audit-allow: test
    }

    #[test]
    fn parses_bool_value() {
        let f = extract_bool_value(r#"{"is_secure":false}"#, "is_secure");
        assert_eq!(f, Some(false)); // audit-allow: test
        let t = extract_bool_value(r#"{"is_secure":true}"#, "is_secure");
        assert_eq!(t, Some(true)); // audit-allow: test
    }

    #[test]
    fn rejects_non_synology_or_failed_json() {
        let failed =
            parse_synology_api_data("api_catalog", r#"{"success":false,"data":{"SYNO.A":{}}}"#);
        let no_success = parse_synology_api_data("api_catalog", r#"{"data":{"unrelated":1}}"#);
        let unrelated =
            parse_synology_api_data("api_catalog", r#"{"success":true,"data":{"other":1}}"#);
        let ok_catalog = parse_synology_api_data(
            "api_catalog",
            r#"{"success":true,"data":{"SYNO.API.Info":{"maxVersion":1}}}"#,
        );
        let ok_rsa = parse_synology_api_data(
            "rsa_pubkey",
            r#"{"success":true,"data":{"cipherkey":"abc"}}"#,
        );
        assert!(failed.is_none()); // audit-allow: test
        assert!(no_success.is_none()); // audit-allow: test
        assert!(unrelated.is_none()); // audit-allow: test
        assert!(ok_catalog.is_some()); // audit-allow: test
        assert!(ok_rsa.is_some()); // audit-allow: test
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "synology_dsm_disclosure",
    native
);
