use anyhow::{Context, Result};
use colored::Colorize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

const EXPOSURE_PATHS: &[(&str, &str)] = &[
    (".git/HEAD", "Git repository exposed"),
    (".git/config", "Git configuration exposed"),
    (".git/index", "Git index exposed"),
    (".env", "Environment file exposed"),
    (".env.backup", "Backup env file exposed"),
    (".env.local", "Local env file exposed"),
    (".env.production", "Production env file exposed"),
    ("config.json", "JSON config exposed"),
    ("config.yml", "YAML config exposed"),
    ("config.yaml", "YAML config exposed"),
    ("settings.json", "Settings file exposed"),
    ("appsettings.json", ".NET appsettings exposed"),
    ("application.properties", "Spring config exposed"),
    ("backup.zip", "Backup archive exposed"),
    ("backup.tar.gz", "Backup archive exposed"),
    ("backup.sql", "Database backup exposed"),
    ("dump.sql", "Database dump exposed"),
    ("database.sql", "Database backup exposed"),
    ("db_backup.sql", "Database backup exposed"),
    ("wp-config.php.bak", "WordPress config backup exposed"),
    ("wp-config.php.old", "WordPress config backup exposed"),
    ("wp-config.php~", "WordPress config backup exposed"),
    ("wp-config.php.save", "WordPress config backup exposed"),
    ("wp-config.php.swp", "WordPress config backup exposed"),
    (".DS_Store", "macOS metadata file exposed"),
    ("docker-compose.yml", "Docker Compose config exposed"),
    ("docker-compose.yaml", "Docker Compose config exposed"),
    ("Dockerfile", "Docker build file exposed"),
    ("Makefile", "Build makefile exposed"),
    ("package.json", "Node.js package manifest exposed"),
    ("composer.json", "PHP Composer manifest exposed"),
    ("Gemfile", "Ruby Gemfile exposed"),
    ("requirements.txt", "Python requirements exposed"),
    ("Pipfile", "Python Pipenv file exposed"),
    (".travis.yml", "Travis CI config exposed"),
    (".gitlab-ci.yml", "GitLab CI config exposed"),
    ("Jenkinsfile", "Jenkins pipeline exposed"),
    (
        ".github/workflows/ci.yml",
        "GitHub Actions workflow exposed",
    ),
    ("id_rsa", "Private SSH key exposed"),
    ("id_ed25519", "Private SSH key exposed"),
    (".ssh/id_rsa", "SSH private key exposed"),
    (".ssh/authorized_keys", "SSH authorized keys exposed"),
    (".svn/entries", "SVN repository exposed"),
    (".hg/store", "Mercurial repository exposed"),
    (".bzr/branch-format", "Bazaar repository exposed"),
    ("debug.log", "Debug log exposed"),
    ("error.log", "Error log exposed"),
    ("access.log", "Access log exposed"),
    ("php_errors.log", "PHP error log exposed"),
    ("phpinfo.php", "PHP info page exposed"),
    ("info.php", "PHP info page exposed"),
    ("test.php", "PHP test file exposed"),
    ("admin.php", "Admin script exposed"),
    ("admin/", "Admin directory accessible"),
    ("wp-admin/", "WordPress admin accessible"),
];

/// Body-evidence predicate: a 200 alone proves nothing on a catch-all host.
/// Each sensitive path class needs its characteristic content marker.
fn body_evidence_for(path: &str, body: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let b = body;
    let bl = body.to_ascii_lowercase();
    if p.contains("id_rsa") || p.contains("id_ed25519") || p.contains("authorized_keys") {
        return b.contains("BEGIN") && (b.contains("PRIVATE KEY") || p.contains("authorized_keys"));
    }
    if p.ends_with(".sql") || p.contains("dump") || p.contains("backup") && p.contains("sql") {
        return bl.contains("insert into")
            || bl.contains("create table")
            || bl.contains("mysql dump")
            || bl.contains("sql dump");
    }
    if p.contains(".git/head") {
        return b.contains("ref:");
    }
    if p.contains(".git/config") {
        return bl.contains("[remote") || bl.contains("[core]") || bl.contains("[branch");
    }
    if p.contains("phpinfo") || p.ends_with("info.php") {
        return b.contains("PHP Version") || bl.contains("phpinfo");
    }
    if p.starts_with(".env") || p.contains(".env") {
        return body.lines().any(|l| {
            let l = l.trim();
            l.contains('=')
                && !l.starts_with('#')
                && [
                    "KEY", "SECRET", "PASSWORD", "PASS", "TOKEN", "DB_", "DATABASE", "APP_",
                ]
                .iter()
                .any(|k| l.to_ascii_uppercase().contains(k))
        });
    }
    // Generic fallback: distinctive sensitive-file content tokens.
    const MARKERS: &[&str] = &[
        "begin rsa private key",
        "begin openssh private key",
        "ref: refs/",
        "insert into",
        "create table",
        "[remote",
        "php version",
        "password=",
        "secret=",
        "api_key",
        "aws_secret",
    ];
    MARKERS.iter().any(|m| bl.contains(m))
}

struct ProbeCtx {
    client: reqwest::Client,
    target: String,
    findings: Arc<tokio::sync::Mutex<Vec<Finding>>>,
    exposed: Arc<std::sync::atomic::AtomicU32>,
    tested: Arc<std::sync::atomic::AtomicU32>,
    timeout_dur: Duration,
}

async fn probe_exposure_url(probe: &ProbeCtx, url: &str, path: &str, description: &str) {
    let resp = match tokio::time::timeout(probe.timeout_dur, probe.client.get(url).send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            crate::meprintln!("[!] exposure probe {} failed: {}", url, e);
            return;
        }
        Err(e) => {
            crate::meprintln!("[!] exposure probe {} timed out: {}", url, e);
            return;
        }
    };
    probe
        .tested
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let status = resp.status().as_u16();
    match status {
        200 => {
            let body = match crate::utils::network::read_http_body_text_capped(
                resp,
                crate::utils::network::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    crate::meprintln!("[!] exposure body read failed for {}: {}", url, e);
                    return;
                }
            };
            if body_evidence_for(path, &body) {
                probe
                    .exposed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                crate::mprintln!(
                    "{}",
                    format!(
                        "[+] {}: {} (HTTP 200, body evidence, {} bytes)",
                        url,
                        description,
                        body.len()
                    )
                    .green()
                );
                probe.findings.lock().await.push(Finding {
                    target: probe.target.clone(),
                    kind: FindingKind::Note,
                    message: format!("{} at {} (HTTP 200 with body evidence)", description, url),
                    data: Some(serde_json::json!({"url": url, "path": path, "status": 200, "evidence_bytes": body.len()})),
                });
            } else {
                crate::mprintln!(
                    "[*] {} returned 200 without sensitive-file body evidence — not counted exposed",
                    url
                );
            }
        }
        403 => {
            // 403 proves at most existence-behind-denial; content unconfirmed.
            crate::mprintln!(
                "[*] {} returned 403 (may exist but denied — unconfirmed)",
                url
            );
            probe.findings.lock().await.push(Finding {
                target: probe.target.clone(),
                kind: FindingKind::Note,
                message: format!("{} at {} returned 403 — exists-unconfirmed, content denied", description, url),
                data: Some(serde_json::json!({"url": url, "path": path, "status": 403, "evidence": "forbidden-only"})),
            });
        }
        301 | 302 | 307 | 308 => {
            // A redirect alone is never exposure evidence.
            tracing::debug!(
                "exposure probe {} redirected (HTTP {}) — not counted",
                url,
                status
            );
        }
        _ => {}
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("exposure_scanner requires a single-host target")?;

    crate::mprintln!(
        "{}",
        format!("[*] Exposure Scanner — target: {}", target).cyan()
    );

    let port = ctx.options.get_or("port", 443u16);
    let timeout_secs = ctx.options.get_or("timeout", 10u64).clamp(1, 60);
    let timeout_dur = Duration::from_secs(timeout_secs);

    let client = crate::utils::build_http_client(timeout_dur)?;
    let base_url = crate::utils::sanitize::build_base_url("https", target, port);
    let http_url =
        crate::utils::sanitize::build_base_url("http", target, if port == 443 { 80 } else { port });

    let mut outcome = ModuleOutcome::ok();

    crate::mprintln!(
        "{}",
        format!(
            "[*] Probing {} paths on HTTPS + HTTP (concurrency=20)...",
            EXPOSURE_PATHS.len()
        )
        .dimmed()
    );

    let sem = Arc::new(Semaphore::new(20));
    let tested = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let exposed = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let findings_lock = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let probe_ctx = Arc::new(ProbeCtx {
        client,
        target: target.to_string(),
        findings: findings_lock.clone(),
        exposed: exposed.clone(),
        tested: tested.clone(),
        timeout_dur,
    });
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    for (path, description) in EXPOSURE_PATHS.iter() {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        let path = *path;
        let description = *description;
        let probe = probe_ctx.clone();
        let base = base_url.clone();
        let http = http_url.clone();
        let permit = sem.clone();
        let cancel = ctx.cancel.clone();

        let h = tokio::spawn(async move {
            // Hold the permit for the task lifetime; a closed semaphore means
            // shutdown — skip this probe.
            let guard = match permit.acquire().await {
                Ok(g) => g,
                Err(e) => {
                    tracing::debug!("exposure probe skipped: semaphore closed ({e})");
                    return;
                }
            };
            if cancel.is_cancelled() {
                drop(guard);
                return;
            }
            let url = format!("{}/{}", base, path);
            probe_exposure_url(&probe, &url, path, description).await;
            if cancel.is_cancelled() {
                drop(guard);
                return;
            }
            let url = format!("{}/{}", http, path);
            probe_exposure_url(&probe, &url, path, description).await;
            drop(guard);
        });
        tasks.push(h);
    }

    for h in tasks {
        if let Err(e) = h.await {
            tracing::warn!("exposure scan subtask panicked: {}", e);
        }
    }

    // Drain findings into outcome (tokio mutex — no poison to recover from)
    {
        let mut guard = findings_lock.lock().await;
        outcome.findings.append(&mut *guard);
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== Exposure Scan Summary ===".bold());
    crate::mprintln!("  Target:         {}", target);
    crate::mprintln!(
        "  Paths tested:   {}",
        tested.load(std::sync::atomic::Ordering::Relaxed)
    );
    crate::mprintln!(
        "  Exposed files:  {}",
        exposed.load(std::sync::atomic::Ordering::Relaxed)
    );

    Ok(outcome)
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Sensitive File Exposure Scanner".to_string(),
        description: "Probes for exposed sensitive files with 20-way concurrency. Covers .git, .env, backup archives, config files, database dumps, SSH keys, version control metadata, CI/CD, debug logs.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://owasp.org/www-project-web-security-testing-guide/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: Some(443),
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "exposure_scanner",
    native
);

#[cfg(test)]
mod tests {
    use super::body_evidence_for;

    #[test]
    fn evidence_requires_file_content() {
        assert!(body_evidence_for(".env", "DB_PASSWORD=s3cret\nAPP_KEY=abc")); // audit-allow: test
        assert!(!body_evidence_for(".env", "<html>not found</html>")); // audit-allow: test
        assert!(body_evidence_for(".git/HEAD", "ref: refs/heads/main")); // audit-allow: test
        assert!(!body_evidence_for(".git/HEAD", "welcome to our site")); // audit-allow: test
        let sql_ok = body_evidence_for("backup.sql", "INSERT INTO users VALUES (1);");
        assert!(sql_ok); // audit-allow: test
        let key_ok = body_evidence_for("id_rsa", "-----BEGIN RSA PRIVATE KEY-----");
        assert!(key_ok); // audit-allow: test
    }
}
