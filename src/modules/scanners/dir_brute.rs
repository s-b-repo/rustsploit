use anyhow::{Context, Result, anyhow};
use colored::Colorize;
use futures::{StreamExt, stream};
use reqwest::{Method, header};
use serde::{Deserialize, Serialize};

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_existing_file, cfg_prompt_required, cfg_prompt_wordlist,
    cfg_prompt_yes_no, load_lines_cached, normalize_target, safe_read_to_string,
};
use rand::seq::IndexedRandom;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Mutex;

// --- Constants & Data ---

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:89.0) Gecko/20100101 Firefox/89.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 14_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:91.0) Gecko/20100101 Firefox/91.0",
    "RustSploit/0.3",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
];

const COMMON_STATUS_CODES: &[u16] = &[200, 201, 204, 301, 302, 307, 401, 403, 405, 421, 500];

/// URL-encode a wordlist word segment-by-segment (`/` separators preserved).
fn encode_word(word: &str) -> String {
    word.split('/')
        .map(crate::utils::url_encode)
        .collect::<Vec<_>>()
        .join("/")
}

/// Soft-404 calibration signature: (status, body_len) pairs returned for
/// random NONEXISTENT paths. A wordlist hit matching a signature is the
/// server's catch-all page, not a discovered file.
type Soft404Signatures = std::sync::Arc<Vec<(u16, u64)>>;

fn is_soft404(signatures: &[(u16, u64)], status: u16, len: u64) -> bool {
    signatures.contains(&(status, len))
}

// --- Configuration Structs ---

#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct DirBruteConfig {
    pub target_host: String,
    pub protocol: String, // http or https
    pub port: u16,
    pub base_path: String, // e.g. "/" or "/api/"
    pub wordlist_path: String,

    // Scan Settings
    pub scan_mode: u8, // 1=GET, 2=NUKE (Safe), 3=DESTROY (Delete)
    pub concurrency: usize,
    pub delay_ms: u64,

    // Evasion
    pub random_agent: bool,
    pub custom_cookies: Option<String>, // e.g. "cf_clearance=...; _cfduid=..."

    // Reporting
    pub verbose: bool,
}

impl Default for DirBruteConfig {
    fn default() -> Self {
        Self {
            target_host: String::new(),
            protocol: "http".to_string(),
            port: 80,
            base_path: "/".to_string(),
            wordlist_path: String::new(),
            scan_mode: 1,
            concurrency: 10,
            delay_ms: 200,
            random_agent: false,
            custom_cookies: None,
            verbose: false,
        }
    }
}

// --- Main Entry Point ---

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("dir_brute requires a single-host target")?;

    if crate::utils::get_global_source_port().await.is_some() {
        crate::mprintln!(
            "{}",
            "[*] Note: source_port does not apply to HTTP connections.".dimmed()
        );
    }

    if !crate::utils::is_batch_mode() {
        print_banner();

        // 1. Wizard Menu
        crate::mprintln!("{}", "Select Operation Mode:".cyan().bold());
        crate::mprintln!("1. Quick Attack (Default Settings)");
        crate::mprintln!("2. Create Template (Wizard -> Save)");
        crate::mprintln!("3. Load Template (Load -> Run)");
        crate::mprintln!("4. Custom Attack (Wizard -> Run)");
    }

    let choice = cfg_prompt_default("mode", "Selection", "1").await?;

    let config = match choice.as_str() {
        "1" => setup_quick_attack(target).await?,
        "2" => {
            let cfg = setup_wizard(target).await?;
            if ctx.prompt_only {
                return Ok(ModuleOutcome::ok());
            }
            save_template(&cfg).await?;
            crate::mprintln!("\n{}", "Template saved. Exiting module.".green());
            return Ok(ModuleOutcome::ok());
        }
        "3" => {
            if ctx.prompt_only {
                return Ok(ModuleOutcome::ok());
            }
            load_template().await?
        }
        "4" => setup_wizard(target).await?,
        _ => {
            crate::mprintln!(
                "{}",
                "Invalid selection. Defaulting to Quick Attack.".yellow()
            );
            setup_quick_attack(target).await?
        }
    };

    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    // 2. Execution
    execute_scan(ctx, config).await
}

fn print_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln_block!(
        format!(
            "{}",
            "╔═══════════════════════════════════════════════════════════╗".cyan()
        ),
        format!(
            "{}",
            "║              Advanced Directory Brute Force               ║".cyan()
        ),
        format!(
            "{}",
            "║      Features: Nuke Mode, WAF Evasion, Config Manager     ║".red()
        ),
        format!(
            "{}",
            "╚═══════════════════════════════════════════════════════════╝".cyan()
        )
    );
}

// --- Setup Helpers ---

async fn setup_quick_attack(initial_target: &str) -> Result<DirBruteConfig> {
    crate::mprintln!("\n{}", "--- Quick Attack Setup ---".blue().bold());

    // 1. Target
    let (proto, host, port, path) = parse_target_interactive(initial_target).await?;

    // 2. Wordlist
    let wordlist = cfg_prompt_wordlist("wordlist", "Wordlist path").await?;

    Ok(DirBruteConfig {
        target_host: host,
        protocol: proto,
        port,
        base_path: path,
        wordlist_path: wordlist,
        verbose: false,
        ..DirBruteConfig::default()
    })
}

async fn setup_wizard(initial_target: &str) -> Result<DirBruteConfig> {
    crate::mprintln!(
        "\n{}",
        "--- Advanced Configuration Wizard ---".blue().bold()
    );

    // 1. Target
    let (proto, host, port, path) = parse_target_interactive(initial_target).await?;

    // 2. Scan Mode
    crate::mprintln!("\n{}", "Select Scan Mode:".cyan());
    crate::mprintln!("1. Standard (GET only) - [Recommended]");
    crate::mprintln!("2. Nuke Mode (GET, POST, PUT, HEAD, OPTIONS...) - Noisy!");
    crate::mprintln!("3. TOTAL DESTRUCTION (Level 2 + DELETE) - DANGEROUS");

    let mode_str = cfg_prompt_default("scan_mode", "Mode", "1").await?;
    let scan_mode = match mode_str.as_str() {
        "3" => {
            crate::mprintln!("\n{}", "!!! CRITICAL WARNING !!!".on_red().white().bold());
            crate::mprintln!(
                "{}",
                "You have selected TOTAL DESTRUCTION mode.".red().bold()
            );
            crate::mprintln!("This will attempt HTTP DELETE method on discovered resources.");
            crate::mprintln!("This can PERMANENTLY DESTROY data on the target server.");
            let confirm =
                cfg_prompt_required("destroy_confirm", "Type 'DESTROY' to confirm").await?;
            if confirm != "DESTROY" {
                crate::mprintln!(
                    "{}",
                    "Confirmation failed. Reverting to Standard Mode.".yellow()
                );
                1
            } else {
                3
            }
        }
        "2" => {
            crate::mprintln!(
                "\n{}",
                "[!] Warning: Nuke Mode sends multiple requests per path.".yellow()
            );
            if cfg_prompt_yes_no("continue_nuke", "Continue?", true).await? {
                2
            } else {
                1
            }
        }
        _ => 1,
    };

    // 3. Wordlist
    let wordlist = cfg_prompt_wordlist("wordlist", "Wordlist path").await?;

    // 4. Performance
    let concurrency_raw = cfg_prompt_default("concurrency", "Concurrency (Threads)", "10").await?;
    let concurrency: usize = match concurrency_raw.trim().parse::<usize>() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid concurrency '{}' ({}); using default 10",
                concurrency_raw,
                e
            );
            10
        }
    };
    let delay_raw = cfg_prompt_default("delay_ms", "Delay per request (ms)", "200").await?;
    let delay_ms: u64 = match delay_raw.trim().parse::<u64>() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid delay '{}' ({}); using default 200ms",
                delay_raw,
                e
            );
            200
        }
    };

    // 5. Evasion
    let random_agent = cfg_prompt_yes_no("random_agent", "Use Random User-Agents?", false).await?;

    let custom_cookies = if cfg_prompt_yes_no(
        "custom_cookies",
        "Configure Custom Cookies (WAF/Cloudflare)?",
        false,
    )
    .await?
    {
        crate::mprintln!(
            "{}",
            "Enter cookie string (e.g. 'cf_clearance=<token>; _cfduid=<value>')".dimmed()
        );
        Some(cfg_prompt_required("cookies", "Cookies").await?)
    } else {
        None
    };

    // 6. Reporting
    let verbose = cfg_prompt_yes_no("verbose", "Verbose Output (show 403s)?", false).await?;

    Ok(DirBruteConfig {
        target_host: host,
        protocol: proto,
        port,
        base_path: path,
        wordlist_path: wordlist,
        scan_mode,
        concurrency,
        delay_ms,
        random_agent,
        custom_cookies,
        verbose,
    })
}

// Interactive target parser logic
async fn parse_target_interactive(raw: &str) -> Result<(String, String, u16, String)> {
    // Basic normalization from utils
    let raw_target = if raw.is_empty() {
        cfg_prompt_required("target", "Target Host/IP").await?
    } else {
        raw.to_string()
    };
    let normalized = normalize_target(&raw_target)?;
    // Strip port if present while preserving bare IPv6 addresses.
    let resolved_ip = crate::utils::sanitize::sanitize_host(&normalized);

    let use_https = cfg_prompt_yes_no("use_https", "Use HTTPS?", true).await?;
    let proto = if use_https {
        "https".to_string()
    } else {
        "http".to_string()
    };

    let def_port = if use_https { "443" } else { "80" };
    let port: u16 = cfg_prompt_default("port", &format!("Port (default {})", def_port), def_port)
        .await?
        .parse()
        .context("Invalid port")?;

    let path_input = cfg_prompt_default("base_path", "Base Path (must end with /)", "/").await?;

    // Slash check logic
    let path = if !path_input.ends_with('/') {
        if cfg_prompt_yes_no(
            "append_slash",
            "Path does not end with '/'. Append it?",
            true,
        )
        .await?
        {
            format!("{}/", path_input)
        } else {
            if !cfg_prompt_yes_no(
                "continue_no_slash",
                "Continue without trailing slash? (May break scanning)",
                false,
            )
            .await?
            {
                return Err(anyhow!("Aborted by user due to path format."));
            }
            path_input
        }
    } else {
        path_input
    };

    Ok((proto, resolved_ip, port, path))
}

// --- Persistence ---

async fn save_template(config: &DirBruteConfig) -> Result<()> {
    let name = cfg_prompt_default(
        "template_name",
        "Template Name (e.g. 'myscan.json')",
        "scan_template.json",
    )
    .await?;
    let json = serde_json::to_string_pretty(config)?;
    tokio::fs::write(&name, json)
        .await
        .context("Failed to write template file")?;
    crate::mprintln!("Saved config to {}", name);
    Ok(())
}

async fn load_template() -> Result<DirBruteConfig> {
    let path = cfg_prompt_existing_file("template_file", "Template File Path").await?;
    let content = safe_read_to_string(&path, None)?;
    let config: DirBruteConfig =
        serde_json::from_str(&content).context("Invalid template format")?;

    crate::mprintln!("{}", "Loaded Configuration:".green());
    crate::mprintln!(
        "Target: {}{}",
        crate::utils::sanitize::build_base_url(&config.protocol, &config.target_host, config.port),
        config.base_path
    );
    crate::mprintln!("Mode: Level {}", config.scan_mode);
    crate::mprintln!("Wordlist: {}", config.wordlist_path);

    if config.scan_mode == 3 {
        crate::mprintln!(
            "\n{}",
            "[!] WARNING: This template uses DESTROY mode (scan_mode=3)."
                .red()
                .bold()
        );
        crate::mprintln!(
            "{}",
            "    DELETE requests will be sent to discovered paths on the target.".red()
        );
    }

    if !cfg_prompt_yes_no("run_template", "Run this configuration?", true).await? {
        return Err(anyhow!("User cancelled after loading template."));
    }

    Ok(config)
}

// --- Execution Engine ---

struct ScanResult {
    path: String,
    method: String,
    status: u16,
    len: u64,
}

async fn execute_scan(ctx: &ModuleCtx, config: DirBruteConfig) -> Result<ModuleOutcome> {
    let mut outcome = ModuleOutcome::ok();

    // --- DESTROY mode (scan_mode=3) safety gate ---
    // This runs regardless of how the config was constructed (wizard, template, quick attack).
    if config.scan_mode == 3 {
        if crate::utils::is_batch_mode() || crate::config::get_module_config().api_mode {
            return Err(anyhow!(
                "DESTROY mode (scan_mode=3) is not allowed in batch or API mode. \
                 This mode sends HTTP DELETE requests and must be confirmed interactively."
            ));
        }

        crate::mprintln!(
            "\n{}",
            "[!] DESTROY mode will send DELETE requests to discovered paths on the target."
                .red()
                .bold()
        );
        crate::mprintln!(
            "{}",
            "    This can PERMANENTLY DESTROY data on the remote server.".red()
        );
        let confirm = cfg_prompt_required(
            "destroy_exec_confirm",
            "Type 'DESTROY' to confirm execution",
        )
        .await?;
        if confirm != "DESTROY" {
            crate::mprintln!("{}", "Confirmation failed. Aborting scan.".yellow());
            return Ok(outcome);
        }
    }

    let lines = load_lines_cached(&config.wordlist_path)?;
    let total = lines.len();
    crate::mprintln!(
        "\n{}",
        format!("Loaded {} words. Starting scan...", total)
            .blue()
            .bold()
    );

    let origin =
        crate::utils::sanitize::build_base_url(&config.protocol, &config.target_host, config.port);
    let base_url = if config.base_path.starts_with('/') {
        format!("{}{}", origin, config.base_path)
    } else {
        format!("{}/{}", origin, config.base_path)
    };

    // Build Client
    let mut headers = header::HeaderMap::new();
    if let Some(cookies) = &config.custom_cookies {
        headers.insert(
            header::COOKIE,
            cookies.parse().context("Invalid cookie string")?,
        );
    }

    let client = crate::utils::network::build_http_client_with(
        Duration::from_secs(10),
        crate::utils::network::HttpClientOpts {
            default_headers: Some(headers),
            accept_invalid_certs: !crate::utils::network::get_global_strict_tls(),
            ..Default::default()
        },
    )
    .context("Failed to build HTTP client")?;

    // Soft-404 calibration: probe random nonexistent paths and record their
    // (status, len) signatures. Without this, SPA catch-alls (200 + shell
    // page for every path) mark the ENTIRE wordlist FOUND.
    let soft404: Soft404Signatures = {
        let mut sigs = Vec::new();
        for _ in 0..3 {
            if ctx.is_cancelled() || crate::context::is_cancelled() {
                return Ok(outcome);
            }
            ctx.rate_limit(&config.target_host).await;
            let probe_word = format!("rsprobe{}", rand::random::<u64>());
            let probe_url = format!("{}{}", base_url, encode_word(&probe_word));
            match client.get(&probe_url).send().await {
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    match crate::utils::safe_io::read_http_body_capped(
                        resp,
                        crate::utils::safe_io::DEFAULT_BODY_CAP,
                    )
                    .await
                    {
                        Ok(bytes) => {
                            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                            sigs.push((st, len));
                        }
                        Err(e) => {
                            crate::meprintln!("[!] dir_brute calibration body read failed: {e}");
                        }
                    }
                }
                Err(e) => {
                    crate::meprintln!("[!] dir_brute calibration probe failed: {e}");
                }
            }
        }
        if !sigs.is_empty() {
            crate::mprintln!(
                "{}",
                format!("[*] Soft-404 calibration signatures: {:?}", sigs).cyan()
            );
        }
        Arc::new(sigs)
    };

    let results_mutex = Arc::new(Mutex::new(Vec::new()));
    let forbidden_count = Arc::new(AtomicUsize::new(0));

    let methods = get_methods_for_mode(config.scan_mode);
    let delay = Duration::from_millis(config.delay_ms);

    crate::mprintln!("{}", format!("Target Base: {}", base_url).cyan());
    crate::mprintln!(
        "{}",
        "Press Ctrl+C to stop (handler not implemented, so just wait)".dimmed()
    );
    crate::mprintln!("{}", "---------------------------------------------------");

    // Stream the wordlist through a bounded worker pool: only `concurrency`
    // futures are alive at any moment. (The previous implementation spawned
    // one tokio task per wordlist line up-front, allocating millions of
    // futures/JoinHandles for large wordlists regardless of the concurrency
    // setting.)
    stream::iter(lines.iter().cloned())
        .map(|word| {
            let client = client.clone();
            let base = base_url.clone();
            let r_mutex = Arc::clone(&results_mutex);
            let f_count = Arc::clone(&forbidden_count);
            let methods = methods.clone();

            let config_verbose = config.verbose;
            let random_agent = config.random_agent;

            let target_host = config.target_host.clone();
            let limiter = ctx.limiter.clone();
            let module_path = ctx.module_path.clone();
            let cancel = ctx.cancel.clone();
            let soft404 = Arc::clone(&soft404);

            async move {
                if cancel.is_cancelled() || crate::context::is_cancelled() {
                    return;
                }

                // Apply delay
                if delay.as_millis() > 0 {
                    tokio::time::sleep(delay).await;
                }

                let url = format!("{}{}", base, encode_word(word.trim()));

                for method in &methods {
                    // Stop destructive methods promptly on cancellation —
                    // after Ctrl+C no further DELETE/PUT/POST requests may
                    // be issued for this word.
                    if cancel.is_cancelled() || crate::context::is_cancelled() {
                        return;
                    }

                    let mut req_builder = client.request(method.clone(), &url);

                    if random_agent {
                        let agent = USER_AGENTS
                            .choose(&mut rand::rng())
                            .unwrap_or(&"RustSploit");
                        req_builder = req_builder.header(header::USER_AGENT, *agent);
                    } else {
                        req_builder = req_builder.header(header::USER_AGENT, "RustSploit/0.3");
                    }

                    limiter.acquire(&module_path, &target_host).await;
                    match req_builder.send().await {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            // Real body length (capped) — Content-Length is
                            // absent under chunked framing, which would break
                            // soft-404 matching.
                            let len = match crate::utils::safe_io::read_http_body_capped(
                                resp,
                                crate::utils::safe_io::DEFAULT_BODY_CAP,
                            )
                            .await
                            {
                                Ok(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                                Err(e) => {
                                    crate::meprintln!(
                                        "[!] dir_brute body read failed for {}: {}",
                                        url,
                                        e
                                    );
                                    continue;
                                }
                            };
                            if is_soft404(&soft404, status, len) {
                                continue; // catch-all page, not a hit
                            }

                            // Special handling for 403 Forbidden
                            if status == 403 {
                                f_count.fetch_add(1, Ordering::Relaxed);
                                if !config_verbose {
                                    continue; // Skip printing if not verbose
                                }
                            }

                            // Determine if "Interesting"
                            if COMMON_STATUS_CODES.contains(&status) {
                                let method_str = method.as_str();

                                // Enhanced Color Logic
                                let status_display = if (200..300).contains(&status) {
                                    format!(
                                        "{} {}",
                                        "[FOUND]".green().bold(),
                                        status.to_string().green()
                                    )
                                } else if (300..400).contains(&status) {
                                    format!(
                                        "{} {}",
                                        "[REDIR]".blue().bold(),
                                        status.to_string().blue()
                                    )
                                } else if status >= 500 {
                                    format!(
                                        "{} {}",
                                        "[ERROR]".red().bold(),
                                        status.to_string().red()
                                    )
                                } else if status == 403 || status == 401 {
                                    format!(
                                        "{} {}",
                                        "[AUTH]".yellow().bold(),
                                        status.to_string().yellow()
                                    )
                                } else {
                                    format!("[{}]", status).white().to_string()
                                };

                                crate::mprintln!(
                                    "{} Size: {} | Method: {} | {}",
                                    status_display,
                                    len.to_string().dimmed(),
                                    method_str.bold(),
                                    url
                                );

                                let res = ScanResult {
                                    path: url.clone(),
                                    method: method.to_string(),
                                    status,
                                    len,
                                };
                                r_mutex.lock().await.push(res);
                            }
                        }
                        Err(e) => {
                            if config_verbose {
                                crate::meprintln!("[!] Request failed for {}: {}", url, e);
                            }
                        }
                    }
                }
            }
        })
        .buffer_unordered(config.concurrency.max(1))
        .for_each(|_| async {})
        .await;

    crate::mprintln!("\n{}", "Scan Complete.".green().bold());

    // 403 Summary
    let f_total = forbidden_count.load(Ordering::Relaxed);
    if f_total > 0 && !config.verbose {
        crate::mprintln!(
            "{}",
            format!(
                "[*] Aggregated {} '403 Forbidden' responses. (Use verbose mode to see them)",
                f_total
            )
            .yellow()
        );
    }

    // Report & Save
    let final_results = results_mutex.lock().await;
    for r in final_results.iter() {
        if r.status >= 200 && r.status < 400 {
            outcome.findings.push(Finding {
                target: config.target_host.clone(),
                kind: FindingKind::Note,
                message: format!(
                    "dir_brute hit {} {} -> {} ({} bytes)",
                    r.method, r.path, r.status, r.len
                ),
                data: Some(serde_json::json!({
                    "url": r.path,
                    "method": r.method,
                    "status": r.status,
                    "size": r.len,
                })),
            });
        }
    }
    if !final_results.is_empty()
        && cfg_prompt_yes_no("save_results", "Save results to file?", true).await?
    {
        let sort_choice =
            cfg_prompt_default("sort_by", "Sort by (1) Status or (2) Size", "1").await?;

        let mut sorted: Vec<&ScanResult> = final_results.iter().collect();
        if sort_choice == "2" {
            sorted.sort_by_key(|b| std::cmp::Reverse(b.len)); // Size desc
        } else {
            sorted.sort_by_key(|a| a.status); // Status asc
        }

        let filename = format!(
            "scan_results_{}.txt",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        );
        let mut file_content = String::new();
        for r in sorted {
            use std::fmt::Write;
            writeln!(
                file_content,
                "[{}] {} | Size: {} | Method: {} | {}",
                r.status,
                get_status_text(r.status),
                r.len,
                r.method,
                r.path
            )
            .context("Failed to write to buffer")?;
        }

        tokio::fs::write(&filename, file_content).await?;
        crate::mprintln!("Results saved to {}", filename.green());
    }

    Ok(outcome)
}

fn get_methods_for_mode(mode: u8) -> Vec<Method> {
    match mode {
        3 => vec![
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
            Method::PATCH,
            Method::TRACE,
            Method::CONNECT,
        ],
        2 => vec![
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::HEAD,
            Method::OPTIONS,
            Method::PATCH,
            Method::TRACE,
            Method::CONNECT,
        ],
        _ => vec![Method::GET], // Level 1
    }
}

fn get_status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        421 => "Misdirected Request",
        500 => "Internal Server Error",
        _ => "",
    }
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "Directory Brute Force".to_string(),
        description: "HTTP directory and file enumeration via wordlist with multiple scan modes, evasion techniques, and concurrent requests.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(crate::module::Category::Scanners, "dir_brute", native);

#[cfg(test)]
mod tests {
    use super::{encode_word, is_soft404};

    #[test]
    fn words_are_encoded_segmentwise() {
        assert_eq!(encode_word("admin login"), "admin%20login"); // audit-allow: test
        assert_eq!(encode_word("a/b?c=d"), "a/b%3Fc%3Dd"); // audit-allow: test
        assert_eq!(encode_word("plain"), "plain"); // audit-allow: test
    }

    #[test]
    fn soft404_signature_matches_status_and_len() {
        let sigs = vec![(200u16, 4321u64)];
        assert!(is_soft404(&sigs, 200, 4321)); // audit-allow: test
        assert!(!is_soft404(&sigs, 200, 99)); // audit-allow: test
        assert!(!is_soft404(&sigs, 404, 4321)); // audit-allow: test
    }
}
