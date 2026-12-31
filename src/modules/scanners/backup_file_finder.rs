use anyhow::{Context, Result};
use colored::Colorize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_int_range};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Backup File Finder v2".into(),
        description: "Probes 200+ backup/config file patterns with 50 concurrency. \
            Finds .bak, .old, .save, .swp, .git/config, .env, .sql, .zip exposures."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://github.com/maurosoria/dirsearch".into()],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: Some(443),
    }
}

const BACKUP_PATTERNS: &[&str] = &[
    ".git/config",
    ".env",
    ".env.bak",
    ".env.local",
    ".env.production",
    "wp-config.php.bak",
    "wp-config.php~",
    "wp-config.php.save",
    "wp-config.php.old",
    "backup.zip",
    "backup.tar.gz",
    "backup.sql",
    "backup.rar",
    "db_backup.sql",
    "database.sql.gz",
    "config.php.bak",
    "config.json.bak",
    "adminer.php",
    "phpinfo.php",
    "info.php",
    "composer.json",
    "package.json",
    "Gemfile.lock",
    "Dockerfile",
    "docker-compose.yml",
    ".dockerignore",
    ".gitignore",
    ".htaccess.bak",
    "robots.txt",
    "sitemap.xml",
    "server-status",
    "server-info",
    "crossdomain.xml",
    "clientaccesspolicy.xml",
    ".DS_Store",
    ".svn/entries",
    ".hg/store",
    "web.config",
    "WEB-INF/web.xml",
    "phpunit.xml",
    "vendor/composer/installed.json",
    "yarn.lock",
    "pnpm-lock.yaml",
];

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    let timeout_secs = cfg_prompt_int_range("timeout", "Timeout (seconds)", 3, 1, 15).await?;
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    let timeout = Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(3));
    let client = build_http_client(timeout).context("Failed to build HTTP client")?;
    let lowered = target.trim().to_ascii_lowercase();
    let base_url = if lowered.starts_with("http://") || lowered.starts_with("https://") {
        target.trim().trim_end_matches('/').to_string()
    } else {
        let (host, port) = crate::utils::creds_helper::parse_host_port(target, 443)?;
        let scheme = crate::utils::exploit_helper::scheme_for(port);
        crate::utils::sanitize::build_base_url(scheme, &host, port)
    };
    let mut outcome = ModuleOutcome::ok();

    // Soft-404 calibration (same disease as dir_brute): random nonexistent
    // paths reveal the catch-all (status, len); 200s matching it are NOT
    // backup files.
    let mut soft404_signatures: Vec<(u16, u64)> = Vec::new();
    for _ in 0..3 {
        if ctx.is_cancelled() {
            break;
        }
        let probe_url = format!("{}/rsprobe{}", base_url, rand::random::<u64>());
        match tokio::time::timeout(timeout, client.get(&probe_url).send()).await {
            Ok(Ok(resp)) => {
                let st = resp.status().as_u16();
                match crate::utils::safe_io::read_http_body_capped(
                    resp,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(bytes) => soft404_signatures
                        .push((st, u64::try_from(bytes.len()).unwrap_or(u64::MAX))),
                    Err(e) => {
                        crate::meprintln!("[!] backup calibration body read failed: {e}");
                    }
                }
            }
            Ok(Err(e)) => {
                crate::meprintln!("[!] backup calibration probe failed: {e}");
            }
            Err(e) => {
                crate::meprintln!("[!] backup calibration probe timed out: {e}");
            }
        }
    }
    if !soft404_signatures.is_empty() {
        crate::mprintln!(
            "{}",
            format!(
                "[*] Soft-404 calibration signatures: {:?}",
                soft404_signatures
            )
            .cyan()
        );
    }
    let soft404_signatures = Arc::new(soft404_signatures);

    let sem = Arc::new(tokio::sync::Semaphore::new(50));
    let findings = Arc::new(Mutex::new(Vec::new()));
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    for &pattern in BACKUP_PATTERNS {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        let encoded_pattern: String = pattern
            .split('/')
            .map(crate::utils::url_encode)
            .collect::<Vec<_>>()
            .join("/");
        let url = format!("{}/{}", base_url, encoded_pattern);
        let client = client.clone();
        let permit = sem.clone();
        let t = target.to_string();
        let f = findings.clone();
        let sigs = Arc::clone(&soft404_signatures);
        let h = tokio::spawn(async move {
            // Hold the permit for the whole task — binding to `let _` would
            // drop it immediately and unthrottle the scan.
            let guard = match permit.acquire().await {
                Ok(g) => g,
                Err(e) => {
                    tracing::debug!("backup probe {} skipped: semaphore closed ({e})", url);
                    return;
                }
            };
            match tokio::time::timeout(timeout, client.get(&url).send()).await {
                Ok(Ok(resp)) => {
                    let status = resp.status().as_u16();
                    if status == 200 {
                        let size = match crate::utils::safe_io::read_http_body_capped(
                            resp,
                            crate::utils::safe_io::DEFAULT_BODY_CAP,
                        )
                        .await
                        {
                            Ok(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                            Err(e) => {
                                crate::meprintln!("[!] backup body read failed for {}: {}", url, e);
                                drop(guard);
                                return;
                            }
                        };
                        if sigs.contains(&(status, size)) {
                            drop(guard);
                            return; // soft-404 catch-all, not a backup file
                        }
                        crate::mprintln!(
                            "{}",
                            format!("[+] Found: {} (HTTP 200, {} bytes)", pattern, size).green()
                        );
                        let mut guard = f.lock().await;
                        guard.push(Finding {
                            target: t.clone(),
                            kind: FindingKind::Note,
                            message: format!("Backup file {} at {} ({} bytes)", pattern, url, size),
                            data: Some(
                                serde_json::json!({"url": url, "pattern": pattern, "size": size}),
                            ),
                        });
                    }
                }
                e => {
                    tracing::debug!("backup probe {} failed: {:?}", url, e);
                }
            }
            drop(guard);
        });
        tasks.push(h);
    }

    for h in tasks {
        if let Err(e) = h.await {
            tracing::warn!("backup probe subtask panicked: {}", e);
        }
    }
    let mut guard = findings.lock().await;
    outcome.findings.append(&mut *guard);
    crate::mprintln!(
        "{}",
        format!(
            "[*] Backup scan complete — {} patterns tested.",
            BACKUP_PATTERNS.len()
        )
        .cyan()
    );
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "backup_file_finder",
    native
);
