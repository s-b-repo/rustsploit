//! CI/CD Pipeline Secret Scanner
//!
//! Probes for exposed CI/CD configuration files, pipeline definitions,
//! and development configuration files that may contain embedded secrets
//! (API keys, tokens, credentials, database URLs). Detects common
//! misconfigurations where build/deploy artifacts are inadvertently
//! published to production web roots.
//!
//! Based on bug bounty findings of exposed .git directories, .env files,
//! and CI/CD pipeline configs leaking sensitive credentials.

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::parallel::{BoxFut, run_buffered};
use crate::utils::{build_http_client, cfg_prompt_default, cfg_prompt_yes_no, is_batch_mode};

const CICD_CONCURRENCY: usize = 12;

/// CI/CD and config paths to probe. Each entry: (label, path).
const CICD_PATHS: &[(&str, &str)] = &[
    // Git exposure
    (".git HEAD", "/.git/HEAD"),
    (".git config", "/.git/config"),
    (".git index", "/.git/index"),
    (".git logs HEAD", "/.git/logs/HEAD"),
    (".git refs", "/.git/refs/heads/master"),
    (".git refs main", "/.git/refs/heads/main"),
    // Git hosting configs
    (".gitignore", "/.gitignore"),
    (".gitattributes", "/.gitattributes"),
    // CI/CD pipeline configs
    ("GitHub Actions", "/.github/workflows/ci.yml"),
    ("GitHub Actions (deploy)", "/.github/workflows/deploy.yml"),
    ("GitHub Actions (main)", "/.github/workflows/main.yml"),
    ("GitLab CI", "/.gitlab-ci.yml"),
    ("Jenkinsfile", "/Jenkinsfile"),
    ("CircleCI config", "/.circleci/config.yml"),
    ("Travis CI", "/.travis.yml"),
    ("Drone CI", "/.drone.yml"),
    ("Bitbucket Pipelines", "/bitbucket-pipelines.yml"),
    ("Azure Pipelines", "/azure-pipelines.yml"),
    ("Buildkite", "/.buildkite/pipeline.yml"),
    // Docker configs
    ("Dockerfile", "/Dockerfile"),
    ("docker-compose.yml", "/docker-compose.yml"),
    (".dockerignore", "/.dockerignore"),
    // Environment files
    (".env", "/.env"),
    (".env.production", "/.env.production"),
    (".env.local", "/.env.local"),
    (".env.development", "/.env.development"),
    (".env.staging", "/.env.staging"),
    (".env.example", "/.env.example"),
    (".env.backup", "/.env.backup"),
    (".env.old", "/.env.old"),
    // Config files
    ("wp-config.php", "/wp-config.php"),
    ("config.php", "/config.php"),
    ("config.json", "/config.json"),
    ("config.yml", "/config.yml"),
    ("config.yaml", "/config.yaml"),
    ("settings.py", "/settings.py"),
    ("settings.json", "/settings.json"),
    ("app.config", "/app.config"),
    ("web.config", "/web.config"),
    // Package manager lock files
    ("composer.json", "/composer.json"),
    ("composer.lock", "/composer.lock"),
    ("package.json", "/package.json"),
    ("package-lock.json", "/package-lock.json"),
    ("yarn.lock", "/yarn.lock"),
    ("Gemfile", "/Gemfile"),
    ("requirements.txt", "/requirements.txt"),
    ("Pipfile", "/Pipfile"),
    // IDE / editor configs
    (".vscode settings", "/.vscode/settings.json"),
    (".vscode launch", "/.vscode/launch.json"),
    (".idea workspace", "/.idea/workspace.xml"),
    // Debug / test artifacts
    ("debug.log", "/debug.log"),
    ("error.log", "/error.log"),
    ("phpinfo", "/phpinfo.php"),
    ("info.php", "/info.php"),
    ("test.php", "/test.php"),
    // Common secret files
    ("credentials.json", "/credentials.json"),
    ("secrets.yml", "/secrets.yml"),
    ("secret.key", "/secret.key"),
    ("api-keys.json", "/api-keys.json"),
    // Build artifacts
    ("Makefile", "/Makefile"),
    ("Gruntfile", "/Gruntfile.js"),
    ("gulpfile", "/gulpfile.js"),
    ("webpack config", "/webpack.config.js"),
    ("vite config", "/vite.config.js"),
    // Infrastructure as Code
    ("terraform tfvars", "/terraform.tfvars"),
    (".terraform tfstate", "/.terraform/terraform.tfstate"),
];

/// Secret patterns to scan for in exposed files.
const SECRET_PATTERNS: &[(&str, &str)] = &[
    // API keys
    (
        "Generic API key",
        "api[_-]?key\\s*[=:]\\s*[\"']?[A-Za-z0-9_\\-]{16,}[\"']?",
    ),
    ("AWS Access Key", "AKIA[0-9A-Z]{16}"),
    (
        "AWS Secret Key",
        "aws[_-]?secret[_-]?access[_-]?key\\s*[=:]",
    ),
    ("Google API Key", "AIza[0-9A-Za-z\\-_]{35}"),
    ("GitHub Token", "gh(?:p|o|u|s|r)_[A-Za-z0-9_]{36,}"),
    ("GitHub PAT", "github[_-]?token\\s*[=:]\\s*[\"']?ghp_"),
    ("Stripe secret key", "sk_live_[0-9a-zA-Z]{24,}"),
    ("Stripe test key", "sk_test_[0-9a-zA-Z]{24,}"),
    // Database
    ("MySQL URL", "mysql://[^\\s\"']+"),
    ("PostgreSQL URL", "postgres(ql)?://[^\\s\"']+"),
    ("MongoDB URL", "mongodb(\\+srv)?://[^\\s\"']+"),
    ("Redis URL", "redis://[^\\s\"']+"),
    // Credentials
    (
        "Password in config",
        "(pass(word)?|pwd)\\s*[=:]\\s*[\"']?[^\\s\"']{4,}[\"']?",
    ),
    ("JWT secret", "jwt[_-]?secret\\s*[=:]"),
    (
        "Private key header",
        "-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----",
    ),
    // Cloud credentials
    ("Azure connection string", "DefaultEndpointsProtocol=https"),
    ("GCP service account", "type\":\\s*\"service_account\""),
    // Generic tokens
    ("Bearer token", "bearer\\s+[A-Za-z0-9_\\-\\.]{20,}"),
    ("OAuth client secret", "client[_-]?secret\\s*[=:]"),
];

fn banner() {
    if is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   CI/CD Pipeline & Secret Scanner                           ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Discovers exposed pipeline configs, .env files, and keys  ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "CI/CD Pipeline Secret Scanner".to_string(),
        description: "Probes for exposed CI/CD pipeline configurations (GitHub Actions, \
                      GitLab CI, Jenkins, CircleCI, Travis), environment files (.env, \
                      .env.production), Docker configs, and development artifacts. Scans \
                      responses for embedded secrets: API keys, database URLs, cloud \
                      credentials, private keys, and authentication tokens."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions".to_string(),
            "https://docs.gitlab.com/ee/ci/variables/".to_string(),
            "https://owasp.org/www-project-top-ten/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn url_with_scheme(t: &str) -> String {
    let trimmed = t.trim().trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return trimmed.to_string();
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return crate::utils::sanitize::build_base_url("https", trimmed, 443);
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        if let Some(port_str) = after.strip_prefix(':') {
            match port_str.parse::<u16>() {
                Ok(port) => {
                    let scheme = crate::utils::exploit_helper::scheme_for(port);
                    return crate::utils::sanitize::build_base_url(scheme, host, port);
                }
                Err(e) => {
                    tracing::trace!("ignoring non-numeric bracketed port '{}': {}", port_str, e);
                }
            }
        }
        return crate::utils::sanitize::build_base_url("https", host, 443);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        match port_str.parse::<u16>() {
            Ok(port) => {
                let scheme = crate::utils::exploit_helper::scheme_for(port);
                return crate::utils::sanitize::build_base_url(scheme, host, port);
            }
            Err(e) => {
                tracing::trace!("ignoring non-numeric port '{}': {}", port_str, e);
            }
        }
    }
    crate::utils::sanitize::build_base_url("https", trimmed, 443)
}

/// Compiled secret regexes (compiled once on first use).
static COMPILED_SECRET_PATTERNS: std::sync::LazyLock<Vec<(&'static str, regex::Regex)>> =
    std::sync::LazyLock::new(|| {
        SECRET_PATTERNS
            .iter()
            .filter_map(
                |(label, pattern)| match regex::Regex::new(&format!("(?i){}", pattern)) {
                    Ok(re) => Some((*label, re)),
                    Err(e) => {
                        crate::meprintln!(
                            "[!] cicd secret pattern '{}' failed to compile: {}",
                            label,
                            e
                        );
                        None
                    }
                },
            )
            .collect()
    });

/// Scan body text for secret patterns. Returns list of (label, match snippet).
fn scan_secrets(body: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();

    for (label, re) in COMPILED_SECRET_PATTERNS.iter() {
        for m in re.find_iter(body).take(3) {
            // NEVER slice the secret into output (byte-slicing also
            // panicked on multibyte boundaries): record only a
            // redacted length marker. Char count via chars() is the
            // safe truncation primitive if a preview is ever needed.
            let redacted = format!("[REDACTED len={}]", m.as_str().chars().count());
            if !found.iter().any(|(l, _)| l == label) {
                found.push(((*label).to_string(), redacted));
            }
        }
    }

    found
}

/// Check if body looks like a valid git object or metadata file.
fn is_git_content(label: &str, body: &str) -> bool {
    if matches!(label, ".gitignore" | ".gitattributes") {
        return false;
    }
    let trimmed = body.trim();
    // Git objects and metadata start with specific markers, or detached HEAD / refs hold a 40-hex SHA1.
    body.starts_with("ref:")
        || body.starts_with("blob ")
        || body.starts_with("tree ")
        || body.starts_with("commit ")
        || body.starts_with("tag ")
        || body.starts_with("DIRC")
        || body.contains("[core]")
        || body.contains("[remote \"origin\"]")
        || (label.starts_with(".git")
            && trimmed.len() == 40
            && trimmed.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Check if body looks like env/config content (key=value pairs, export statements).
fn is_env_content(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    if lower.contains("<html") || lower.contains("<!doctype") {
        return false;
    }
    let lines: Vec<&str> = body.lines().take(10).collect();
    let kv_lines = lines
        .iter()
        .filter(|l| {
            let t = l.trim();
            if t.is_empty()
                || t.starts_with('#')
                || t.starts_with("//")
                || t.starts_with("/*")
                || t.starts_with('<')
            {
                return false;
            }
            let candidate = t.strip_prefix("export ").map(str::trim_start).unwrap_or(t);
            let Some((key, val)) = candidate.split_once('=') else {
                return false;
            };
            // Reject `==` comparisons (e.g. requirements.txt `pkg==1.0`) and invalid env var names.
            !val.starts_with('=')
                && !key.is_empty()
                && !key.contains(char::is_whitespace)
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && key
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        })
        .count();
    // At least 40% (2/5) of non-blank lines should be key=value
    let total = lines.iter().filter(|l| !l.trim().is_empty()).count();
    total > 0 && kv_lines.saturating_mul(5) >= total.saturating_mul(2)
}

/// Check if body looks like a CI/CD pipeline definition.
fn is_pipeline_content(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    (lower.contains("pipeline") || lower.contains("jobs:") || lower.contains("stages:"))
        && !lower.contains("<html")
        && !lower.contains("<!doctype")
}

/// Result from probing a single path.
type ProbeResult = (String, String, Option<(u16, String, String)>);

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("cicd_secret_scanner requires a single-host target")?;

    let mut outcome = ModuleOutcome::ok();
    let base = cfg_prompt_default("url", "Target base URL", &url_with_scheme(target)).await?;
    let base = base.trim().trim_end_matches('/').to_string();
    let scan_secrets_flag = cfg_prompt_yes_no(
        "scan_secrets",
        "Deep-scan responses for embedded secrets?",
        true,
    )
    .await?;
    let timeout_secs: u64 = ctx.options.get_or("timeout", 12u64).clamp(1, 120);

    if ctx.prompt_only {
        return Ok(outcome);
    }
    if ctx.is_cancelled() {
        return Ok(outcome);
    }
    if base.is_empty() {
        anyhow::bail!("Target base URL cannot be empty");
    }

    banner();

    let client = build_http_client(Duration::from_secs(timeout_secs))?;

    // Baseline probe for SPA detection
    ctx.rate_limit(target).await;
    let baseline_url = format!("{}/__rustsploit_ci_nonexistent_9f2a__", base);
    let baseline_len = match client.get(&baseline_url).send().await {
        Ok(r) => {
            let b = match crate::utils::network::read_http_body_text_capped(
                r,
                crate::utils::safe_io::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    crate::meprintln!("[!] cicd baseline body read failed: {}", e);
                    String::new()
                }
            };
            b.len()
        }
        Err(e) => {
            tracing::debug!("baseline request: {e:#}");
            0
        }
    };
    let spa_detected = baseline_len > 500;

    if spa_detected {
        crate::mprintln!(
            "{}",
            format!(
                "[*] SPA detected: nonexistent path returns {} bytes — filtering noise.",
                baseline_len
            )
            .dimmed()
        );
    }

    crate::mprintln!("{}", format!("[*] Target: {}", base).cyan());
    crate::mprintln!(
        "{}",
        format!(
            "[*] Probing {} CI/CD, config, and secret paths...",
            CICD_PATHS.len()
        )
        .cyan()
    );
    crate::mprintln!();

    // Probe all paths concurrently
    let work: Vec<BoxFut<ProbeResult>> = CICD_PATHS
        .iter()
        .map(|(label, path)| {
            let full = format!("{}{}", base, path);
            let client = client.clone();
            let label = label.to_string();
            let cancel = ctx.cancel.clone();
            let limiter = ctx.limiter.clone();
            let module_path = ctx.module_path.clone();
            let rate_target = target.to_string();
            let fut: BoxFut<ProbeResult> = Box::pin(async move {
                if cancel.is_cancelled() || crate::context::is_cancelled() {
                    return (label, full, None);
                }
                limiter.acquire(&module_path, &rate_target).await;
                if cancel.is_cancelled() || crate::context::is_cancelled() {
                    return (label, full, None);
                }
                let resp = client.get(&full).send().await;
                match resp {
                    Ok(r) => {
                        let status = r.status().as_u16();
                        if status >= 400 {
                            return (label, full, None);
                        }
                        let ct = crate::utils::header_string(r.headers(), "content-type")
                            .to_ascii_lowercase();
                        let body = match crate::utils::network::read_http_body_text_capped(
                            r,
                            crate::utils::safe_io::DEFAULT_BODY_CAP,
                        )
                        .await
                        {
                            Ok(b) => b,
                            Err(e) => {
                                crate::meprintln!("[!] cicd body read failed for {}: {}", full, e);
                                return (label, full, None);
                            }
                        };
                        (label, full, Some((status, ct, body)))
                    }
                    Err(e) => {
                        tracing::debug!("CICD probe failed for {}: {e}", full);
                        (label, full, None)
                    }
                }
            });
            fut
        })
        .collect();

    let results = run_buffered(work, CICD_CONCURRENCY).await;

    type CicdHit = (String, String, String, Vec<(String, String)>);
    let mut hits: Vec<CicdHit> = Vec::new();

    for (label, full, fetched) in results {
        if ctx.is_cancelled() {
            break;
        }
        let (status, ct, body) = match fetched {
            Some(v) => v,
            None => continue,
        };
        if body.is_empty() || body.len() < 5 {
            continue;
        }

        // SPA noise filter: skip HTML responses that match baseline length
        if spa_detected && ct.contains("text/html") && body.len().abs_diff(baseline_len) < 128 {
            continue;
        }

        // Skip HTML soft-404 / login redirects for non-HTML config/secret paths.
        let body_lower_prefix: String = body.trim_start().chars().take(16).collect();
        let body_looks_html = body_lower_prefix
            .to_ascii_lowercase()
            .starts_with("<!doctype")
            || body_lower_prefix.to_ascii_lowercase().starts_with("<html");
        if ct.contains("text/html") || body_looks_html {
            if matches!(label.as_str(), "phpinfo" | "info.php" | "test.php") {
                if !body.contains("PHP Version") && !body.contains("phpinfo()") {
                    continue;
                }
            } else {
                continue;
            }
        }

        // Classify the hit
        let mut severity = "LOW";
        let mut msg = format!(
            "Sensitive file '{}' accessible ({} bytes)",
            label,
            body.len()
        );
        let mut secrets: Vec<(String, String)> = Vec::new();

        if is_git_content(&label, &body) {
            severity = "CRITICAL";
            msg = ".git directory exposed — full source code history accessible".to_string();
        } else if label.starts_with(".env") && label != ".env.example" && is_env_content(&body) {
            severity = "CRITICAL";
            msg = "Environment file exposed — may contain credentials and secrets".to_string();
            if scan_secrets_flag {
                secrets = scan_secrets(&body);
            }
        } else if is_pipeline_content(&body) {
            severity = "HIGH";
            msg = "CI/CD pipeline configuration exposed".to_string();
            if scan_secrets_flag {
                secrets = scan_secrets(&body);
            }
        } else if label.starts_with(".env") && label != ".env.example" {
            severity = "CRITICAL";
            msg = format!("{} file exposed", label);
            if scan_secrets_flag {
                secrets = scan_secrets(&body);
            }
        } else if matches!(
            label.as_str(),
            ".terraform tfstate"
                | "secret.key"
                | "credentials.json"
                | "secrets.yml"
                | "api-keys.json"
        ) {
            severity = "HIGH";
            msg = format!("Sensitive secret/state file '{}' exposed", label);
            if scan_secrets_flag {
                secrets = scan_secrets(&body);
            }
        } else if matches!(label.as_str(), "phpinfo" | "info.php" | "test.php") {
            severity = "MEDIUM";
            msg = format!("PHP diagnostic page '{}' exposed", label);
        } else if label.contains("Docker") {
            severity = "MEDIUM";
            msg = "Docker configuration exposed".to_string();
        } else if label.contains("config")
            || label.contains(".json")
            || label.contains(".yml")
            || label == ".env.example"
        {
            severity = "MEDIUM";
            msg = format!("Configuration file '{}' exposed", label);
            if scan_secrets_flag {
                secrets = scan_secrets(&body);
            }
        }

        // Always scan for secrets in non-HTML responses when flag is set
        if scan_secrets_flag && !ct.contains("text/html") && secrets.is_empty() && body.len() > 20 {
            let found = scan_secrets(&body);
            if !found.is_empty() {
                secrets = found;
                if severity == "LOW" || severity == "MEDIUM" {
                    severity = "HIGH";
                    msg = format!(
                        "Secrets found in '{}': {} patterns matched",
                        label,
                        secrets.len()
                    );
                }
            }
        }

        let colored_sev = match severity {
            "CRITICAL" => severity.red().bold().to_string(),
            "HIGH" => severity.yellow().bold().to_string(),
            "MEDIUM" => severity.yellow().to_string(),
            _ => severity.dimmed().to_string(),
        };

        // First-140 preview only when NO secrets matched; a body that IS a
        // secret file must not land in persistent console/job output.
        let snippet: String = if secrets.is_empty() {
            crate::utils::sanitize::scrub_stored_text(
                &body
                    .chars()
                    .take(140)
                    .collect::<String>()
                    .replace(['\n', '\r'], " "),
            )
        } else {
            "[body redacted — secret pattern(s) matched]".to_string()
        };
        let safe_ct = crate::utils::sanitize::scrub_stored_text(&ct);
        crate::mprintln!(
            "[{}] {} status={} ct='{}' len={} :: {}",
            colored_sev,
            full,
            status,
            safe_ct,
            body.len(),
            snippet.dimmed()
        );

        if !secrets.is_empty() {
            crate::mprintln!("{}", "      *** SECRETS DETECTED ***".red().bold());
            for (pattern_name, match_snip) in &secrets {
                crate::mprintln!(
                    "{}",
                    format!("        {}: {}", pattern_name, match_snip).red()
                );
            }
        }

        hits.push((full, severity.to_string(), msg, secrets));
    }

    // Summary
    crate::mprintln!();
    crate::mprintln!("{}", "=== CI/CD Secret Scan Results ===".bold());
    crate::mprintln!("  Target: {}", base);

    if hits.is_empty() {
        crate::mprintln!("  {}", "No exposed CI/CD configs or secrets found.".green());
    } else {
        let critical = hits.iter().filter(|(_, s, _, _)| s == "CRITICAL").count();
        let high = hits.iter().filter(|(_, s, _, _)| s == "HIGH").count();
        let total_secrets: usize = hits.iter().map(|(_, _, _, secs)| secs.len()).sum();
        crate::mprintln!(
            "{}",
            format!(
                "  {} findings: {} CRITICAL, {} HIGH ({} total secrets detected)",
                hits.len(),
                critical,
                high,
                total_secrets
            )
            .yellow()
        );

        for (url, severity, msg, secrets) in &hits {
            let kind = if severity == "CRITICAL" || severity == "HIGH" {
                FindingKind::Vulnerable
            } else {
                FindingKind::Note
            };
            let safe_url = crate::utils::sanitize::scrub_stored_text(url);
            let safe_msg = crate::utils::sanitize::scrub_stored_text(msg);
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind,
                message: format!("CI/CD exposure at {}: {}", safe_url, safe_msg),
                data: Some(serde_json::json!({
                    "url": safe_url,
                    "severity": severity,
                    "detail": safe_msg,
                    "secrets_found": secrets.iter().map(|(l, _)| l).collect::<Vec<_>>(),
                })),
            });
        }
    }

    crate::mprintln!();
    crate::mprintln!(
        "{}",
        "[*] Review all CRITICAL/HIGH findings immediately — exposed credentials may be active."
            .yellow()
    );

    Ok(outcome)
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "cicd_secret_scanner",
    native
);
