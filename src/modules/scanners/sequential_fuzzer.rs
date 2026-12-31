use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::{
    cfg_prompt_default, cfg_prompt_existing_file, cfg_prompt_required, cfg_prompt_yes_no,
    normalize_target, safe_read_to_string, url_encode,
};
use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose};
use colored::Colorize;
use rand::seq::IndexedRandom;
use reqwest::{Client, header};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as FmtWrite; // Rename to avoid conflict with io::Write
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, mpsc};

// --- Enums & Config ---

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq)]
pub(crate) enum EncodingType {
    None,
    Url,
    DoubleUrl,
    Hex,
    Unicode,
    HtmlEntity,
    Decimal,
    Octal,
    Base64,
    Mixed,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct SequentialFuzzerConfig {
    pub target_url: String,
    pub charset_mode: u8, // 1=SQL, 2=Traversal, 3=Cmd, 4=All, 5=Custom
    pub custom_charset: Option<String>,
    pub min_length: usize,
    pub max_length: usize,
    pub encoding: EncodingType,
    pub concurrency: usize,
    pub cookies: Option<String>,
    pub verbose: bool,
}

impl Default for SequentialFuzzerConfig {
    fn default() -> Self {
        Self {
            target_url: String::new(),
            charset_mode: 4,
            custom_charset: None,
            min_length: 1,
            max_length: 3,
            encoding: EncodingType::None,
            concurrency: 50,
            cookies: None,
            verbose: false,
        }
    }
}

struct FuzzResult {
    path: String,
    status: u16,
    size: u64,
}

// --- Charsets ---

const CHARSET_SQL: &str = "'\";-/*=";
const CHARSET_TRAVERSAL: &str = "./\\";
const CHARSET_CMD: &str = "|;&$()<> '\"";
const CHARSET_ALL: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()-_=+[]{};:'\",.<>/?|`~";

fn get_charset(config: &SequentialFuzzerConfig) -> Vec<char> {
    match config.charset_mode {
        1 => CHARSET_SQL.chars().collect(),
        2 => CHARSET_TRAVERSAL.chars().collect(),
        3 => CHARSET_CMD.chars().collect(),
        5 => config
            .custom_charset
            .as_deref()
            .unwrap_or("")
            .chars()
            .collect(),
        _ => CHARSET_ALL.chars().collect(),
    }
}

// --- Encoding Logic ---

fn encode_payload(input: &str, encoding: EncodingType) -> String {
    match encoding {
        EncodingType::None => input.to_string(),
        EncodingType::Url => url_encode(input).to_string(),
        EncodingType::DoubleUrl => url_encode(&url_encode(input).to_string()).to_string(),
        EncodingType::Hex => {
            // Encode each byte of the UTF-8 representation
            input
                .as_bytes()
                .iter()
                .map(|b| format!("\\x{:02X}", b))
                .collect()
        }
        EncodingType::Unicode => {
            // Use actual Unicode code points for proper encoding
            input
                .chars()
                .map(|c| format!("\\u{:04X}", u32::from(c)))
                .collect()
        }
        EncodingType::HtmlEntity => input
            .chars()
            .map(|c| match c {
                '"' => "&quot;".to_string(),
                '\'' => "&apos;".to_string(),
                '<' => "&lt;".to_string(),
                '>' => "&gt;".to_string(),
                '&' => "&amp;".to_string(),
                _ => c.to_string(),
            })
            .collect(),
        EncodingType::Decimal => {
            // Use Unicode code point for proper decimal encoding
            input
                .chars()
                .map(|c| format!("&#{};", u32::from(c)))
                .collect()
        }
        EncodingType::Octal => input
            .as_bytes()
            .iter()
            .map(|b| format!("\\{:03o}", b))
            .collect(),
        EncodingType::Base64 => general_purpose::STANDARD.encode(input),
        EncodingType::Mixed => {
            // Randomly apply an encoding per byte (simplified: raw or url or hex)
            let mut rng = rand::rng();
            input
                .as_bytes()
                .iter()
                .map(|b| match [0, 1, 2].choose(&mut rng).copied().unwrap_or(0) {
                    0 if b.is_ascii() => String::from(char::from(*b)),
                    0 => format!("%{:02X}", b),
                    1 => format!("%{:02X}", b),
                    _ => format!("\\x{:02X}", b),
                })
                .collect()
        }
    }
}

// --- Main Entry ---

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("sequential_fuzzer requires a single-host target")?;

    if !crate::utils::is_batch_mode() {
        print_banner();

        // Menu
        crate::mprintln!("{}", "Select Operation Mode:".cyan().bold());
        crate::mprintln!("1. Quick Attack (All ASCII, No Encoding)");
        crate::mprintln!("2. Create Template (Wizard -> Save)");
        crate::mprintln!("3. Load Template (Load -> Run)");
        crate::mprintln!("4. Custom Attack (Wizard -> Run)");
    }

    let choice = cfg_prompt_default("mode", "Selection", "1").await?;

    let config = match choice.as_str() {
        "1" => setup_quick_attack(target).await?,
        "2" => {
            let cfg = setup_wizard(target).await?;
            save_template(ctx, &cfg).await?;
            if !ctx.prompt_only {
                crate::mprintln!("\n{}", "Template saved. Exiting module.".green());
            }
            return Ok(ModuleOutcome::ok());
        }
        "3" => load_template(ctx).await?,
        "4" => setup_wizard(target).await?,
        _ => {
            crate::mprintln!(
                "{}",
                "Invalid selection. Defaulting to Quick Attack.".yellow()
            );
            setup_quick_attack(target).await?
        }
    };

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    execute_fuzz(ctx, target, config).await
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
            "║              Sequential Fuzzer (Brute Force)              ║".cyan()
        ),
        format!(
            "{}",
            "║  Features: Actor Storage, 10 Encodings, Instant Saving    ║".red()
        ),
        format!(
            "{}",
            "╚═══════════════════════════════════════════════════════════╝".cyan()
        )
    );
}

// --- Setup ---

async fn setup_quick_attack(initial_target: &str) -> Result<SequentialFuzzerConfig> {
    crate::mprintln!("\n{}", "--- Quick Attack Setup ---".blue().bold());
    let url = parse_target_interactive(initial_target).await?;

    // Forced Input for Reliability
    let min_len_str = cfg_prompt_required("min_length", "Min Sequence Length (e.g. 1)").await?;
    let min_len: usize = match min_len_str.trim().parse() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid min_length '{}': {} — defaulting to 1",
                min_len_str,
                e
            );
            1
        }
    };

    let max_len_str = cfg_prompt_required("max_length", "Max Sequence Length (e.g. 3)").await?;
    let max_len: usize = match max_len_str.trim().parse() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid max_length '{}': {} — defaulting to 3",
                max_len_str,
                e
            );
            3
        }
    };

    let verbose = cfg_prompt_yes_no("verbose", "Verbose Mode? (Print all 403s)", false).await?;

    Ok(SequentialFuzzerConfig {
        target_url: url,
        charset_mode: 4, // All
        min_length: min_len,
        max_length: max_len,
        encoding: EncodingType::None,
        concurrency: 50,
        verbose,
        ..SequentialFuzzerConfig::default()
    })
}

async fn setup_wizard(initial_target: &str) -> Result<SequentialFuzzerConfig> {
    crate::mprintln!("\n{}", "--- Configuration Wizard ---".blue().bold());

    // 1. Target
    let url = parse_target_interactive(initial_target).await?;

    // 2. Charset
    crate::mprintln!("\n{}", "Select Charset:".cyan());
    crate::mprintln!("1. SQL Injection ({})", CHARSET_SQL);
    crate::mprintln!("2. Path Traversal ({})", CHARSET_TRAVERSAL);
    crate::mprintln!("3. Command Injection ({})", CHARSET_CMD);
    crate::mprintln!("4. All Printable ASCII (Standard Brute)");
    crate::mprintln!("5. Custom");

    let c_mode_str = cfg_prompt_required("charset", "Charset Selection (1-5)").await?;
    let c_mode: u8 = match c_mode_str.trim().parse() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid charset '{}': {} — defaulting to 4",
                c_mode_str,
                e
            );
            4
        }
    };

    let custom = if c_mode == 5 {
        Some(cfg_prompt_required("custom_charset", "Custom Charset String").await?)
    } else {
        None
    };

    // 3. Lengths
    // Using cfg_prompt_required to prevent skipping issues with buffered inputs
    let min_len_str = cfg_prompt_required("min_length", "Min Sequence Length (e.g. 1)").await?;
    let min_len: usize = match min_len_str.trim().parse() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid min_length '{}': {} — defaulting to 1",
                min_len_str,
                e
            );
            1
        }
    };

    let max_len_str = cfg_prompt_required("max_length", "Max Sequence Length (e.g. 3)").await?;
    let max_len: usize = match max_len_str.trim().parse() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid max_length '{}': {} — defaulting to 3",
                max_len_str,
                e
            );
            3
        }
    };

    if max_len > 4 && c_mode == 4 {
        crate::mprintln!(
            "{}",
            "[!] Warning: Brute forcing printable ASCII > 4 chars will take a VERY long time."
                .yellow()
        );
    }

    // 4. Encoding
    crate::mprintln!("\n{}", "Select Encoding (WAF Bypass):".cyan());
    crate::mprintln!("0. None (Raw)");
    crate::mprintln!("1. URL Encode (%XX)");
    crate::mprintln!("2. Double URL Encode (%25XX)");
    crate::mprintln!("3. Hex Encode (\\xXX)");
    crate::mprintln!("4. Unicode (\\u00XX)");
    crate::mprintln!("5. HTML Entity (&quot;)");
    crate::mprintln!("6. Decimal (&#DDD;)");
    crate::mprintln!("7. Octal (\\OOO)");
    crate::mprintln!("8. Base64");
    crate::mprintln!("9. Mixed/Random");

    let enc_choice_str = cfg_prompt_required("encoding", "Encoding Selection (0-9)").await?;
    let enc_choice: u8 = match enc_choice_str.trim().parse() {
        Ok(v) => v,
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid encoding '{}': {} — defaulting to 0",
                enc_choice_str,
                e
            );
            0
        }
    };

    let encoding = match enc_choice {
        1 => EncodingType::Url,
        2 => EncodingType::DoubleUrl,
        3 => EncodingType::Hex,
        4 => EncodingType::Unicode,
        5 => EncodingType::HtmlEntity,
        6 => EncodingType::Decimal,
        7 => EncodingType::Octal,
        8 => EncodingType::Base64,
        9 => EncodingType::Mixed,
        _ => EncodingType::None,
    };

    // 5. Config
    let concurrency_str = cfg_prompt_required("concurrency", "Concurrency (Threads)").await?;
    let concurrency: usize = match concurrency_str.trim().parse::<usize>() {
        Ok(v) => {
            // 0 would deadlock the semaphore; huge values panic/truncate.
            let clamped = v.clamp(1, 256);
            if clamped != v {
                crate::meprintln!("[!] concurrency={v} clamped to {clamped} (valid range 1..=256)");
            }
            clamped
        }
        Err(e) => {
            crate::meprintln!(
                "[!] Invalid concurrency '{}': {} — defaulting to 50",
                concurrency_str,
                e
            );
            50
        }
    };

    let cookies = if cfg_prompt_yes_no("add_cookies", "Add Cookies?", false).await? {
        Some(cfg_prompt_required("cookies", "Cookie Header Value").await?)
    } else {
        None
    };

    let verbose = cfg_prompt_yes_no("verbose", "Verbose Mode? (Print all 403s)", false).await?;

    Ok(SequentialFuzzerConfig {
        target_url: url,
        charset_mode: c_mode,
        custom_charset: custom,
        min_length: min_len,
        max_length: max_len,
        encoding,
        concurrency,
        cookies,
        verbose,
    })
}

async fn parse_target_interactive(raw: &str) -> Result<String> {
    let base = if raw.is_empty() {
        normalize_target(&cfg_prompt_required("target_url", "Target URL").await?)?
    } else {
        normalize_target(raw)?
    };

    // Ensure protocol
    let lower = base.to_ascii_lowercase();
    let url = if !lower.starts_with("http://") && !lower.starts_with("https://") {
        crate::utils::sanitize::build_base_url("http", &base, 80)
    } else {
        base
    };

    // Ensure trailing slash
    if !url.ends_with('/') {
        crate::mprintln!("{}", format!("[*] Current Target: {}", url).cyan());
        if cfg_prompt_yes_no(
            "append_slash",
            "Target does not end with '/'. Append it?",
            true,
        )
        .await?
        {
            Ok(format!("{}/", url))
        } else {
            Ok(url)
        }
    } else {
        Ok(url)
    }
}

// --- Persistence ---

async fn save_template(ctx: &ModuleCtx, config: &SequentialFuzzerConfig) -> Result<()> {
    let name = cfg_prompt_default("template_name", "Template Name", "fuzz_template.json").await?;
    if ctx.prompt_only {
        return Ok(());
    }
    let json = serde_json::to_string_pretty(config)?;
    fs::write(&name, json)
        .await
        .context("Failed to write template")?;
    crate::mprintln!("Saved to {}", name);
    Ok(())
}

async fn load_template(ctx: &ModuleCtx) -> Result<SequentialFuzzerConfig> {
    let path = cfg_prompt_existing_file("template_file", "Template File").await?;
    if ctx.prompt_only {
        return Ok(SequentialFuzzerConfig::default());
    }
    let content = safe_read_to_string(&path, None)?;
    let config: SequentialFuzzerConfig = serde_json::from_str(&content).context("Invalid JSON")?;
    crate::mprintln!("{}", "Loaded Config.".green());
    Ok(config)
}

// --- Execution Engine ---

enum WriterMessage {
    Result(FuzzResult),
    Stop,
}

async fn execute_fuzz(
    ctx: &ModuleCtx,
    target: &str,
    config: SequentialFuzzerConfig,
) -> Result<ModuleOutcome> {
    // Defence in depth for JSON-loaded configs: never build a 0-permit or
    // unbounded semaphore.
    let config = SequentialFuzzerConfig {
        concurrency: config.concurrency.clamp(1, 256),
        ..config
    };
    let mut outcome = ModuleOutcome::ok();
    // 1. Prepare Output Dir
    let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let out_dir = format!("scans/fuzz_{}", timestamp);
    fs::create_dir_all(&out_dir)
        .await
        .context("Failed to create output dir")?;
    crate::mprintln!("Output Directory: {}", out_dir.cyan());

    // 2. Spawn Writer Actor
    let (tx, mut rx) = mpsc::channel::<WriterMessage>(1000);
    let writer_dir = out_dir.clone();
    let verbose = config.verbose;
    let writer_target = target.to_string();
    // Findings stream out of the writer as hits arrive; results themselves
    // go straight to the raw files on disk. Nothing buffers the full result
    // set in memory (a large charset run would otherwise OOM).
    let streamed_findings: Arc<tokio::sync::Mutex<Vec<Finding>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let writer_findings = Arc::clone(&streamed_findings);

    // We cannot move the JoinHandle out easily if we await it later, but we can spawn it.
    // We need to await it at the end.
    let writer_handle = tokio::spawn(async move {
        let mut status_counts: HashMap<u16, usize> = HashMap::new();
        // We don't keep file handles open to avoid limits, we append-open each time.

        while let Some(msg) = rx.recv().await {
            match msg {
                WriterMessage::Result(res) => {
                    // 1. Instant Save
                    let file_path = format!("{}/raw_{}.txt", writer_dir, res.status);
                    let line = format!("[Size: {}] {}\n", res.size, res.path);

                    match fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&file_path)
                        .await
                    {
                        Ok(mut file) => {
                            if let Err(e) = file.write_all(line.as_bytes()).await {
                                crate::meprintln!("[!] Write failed: {}", e);
                            }
                        }
                        Err(e) => {
                            crate::meprintln!("[!] Could not open {} for append: {}", file_path, e);
                        }
                    }

                    // 2. Print Control (Real-time Output)
                    let status = res.status;
                    let should_print = status != 403 || verbose;

                    if should_print {
                        let status_display = if (200..300).contains(&status) {
                            format!(
                                "{} {}",
                                "[FOUND]".green().bold(),
                                status.to_string().green()
                            )
                        } else if (300..400).contains(&status) {
                            format!("{} {}", "[REDIR]".blue().bold(), status.to_string().blue())
                        } else if status >= 500 {
                            format!("{} {}", "[ERROR]".red().bold(), status.to_string().red())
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
                            "{} Size: {} | {}",
                            status_display,
                            res.size.to_string().dimmed(),
                            res.path
                        );
                    }

                    // 3. Count + stream findings (never buffer every result).
                    *status_counts.entry(status).or_insert(0) += 1;
                    if status != 403 && status != 404 {
                        writer_findings.lock().await.push(Finding {
                            target: writer_target.clone(),
                            kind: FindingKind::Note,
                            message: format!(
                                "Sequential fuzz hit {} -> {} ({} bytes)",
                                res.path, status, res.size
                            ),
                            data: Some(serde_json::json!({
                                "url": res.path,
                                "status": status,
                                "size": res.size,
                            })),
                        });
                    }
                }
                WriterMessage::Stop => break,
            }
        }
        status_counts
    });

    // 3. Engine Setup
    let client = crate::utils::build_http_client(Duration::from_secs(10))?;

    // Aggregated transport-failure count, surfaced in the summary so an
    // unreachable / rate-limiting target is distinguishable from a clean scan
    // with zero hits.
    let request_errors = Arc::new(AtomicU64::new(0));

    let charset = get_charset(&config);
    let sem = Arc::new(Semaphore::new(config.concurrency));

    crate::mprintln!(
        "{}",
        "Starting Fuzzer... Press Ctrl+C to abort (not handled cleanly)".yellow()
    );

    // 4. Generator Loop
    // Memory Fix: Do not store JoinHandles in a Vec.
    // Instead, we rely on the semaphore to track active tasks.

    // We iterate lengths
    for len in config.min_length..=config.max_length {
        if ctx.is_cancelled() {
            break;
        }
        spawn_combinations_iterative(&CombinationCtx {
            ctx,
            target,
            client: &client,
            config: &config,
            charset: &charset,
            length: len,
            sem: &sem,
            tx: &tx,
            request_errors: &request_errors,
        })
        .await;
    }

    // 5. Wait for all tasks to finish
    // We do this by attempting to acquire ALL permits.
    // This will block until all active tasks release their permits.
    crate::mprintln!("Generation done. Waiting for active tasks to complete...");
    let permit_count = u32::try_from(config.concurrency).unwrap_or(256);
    if let Err(e) = sem.acquire_many(permit_count).await {
        crate::meprintln!("[!] Semaphore acquire failed: {}", e);
    }

    // Stop Writer
    if let Err(e) = tx.send(WriterMessage::Stop).await {
        crate::meprintln!("[!] Channel send failed: {}", e);
    }
    let status_counts = writer_handle.await?;
    // Drain streamed findings into the outcome (writer pushed them as hits arrived).
    {
        let mut drained = streamed_findings.lock().await;
        outcome.findings.append(&mut *drained);
    }

    crate::mprintln!("\n{}", "Scan Complete. Sorting results...".blue());

    let failed_requests = request_errors.load(Ordering::Relaxed);
    if failed_requests > 0 {
        crate::mprintln!(
            "{}",
            format!(
                "[!] {} fuzz request(s) failed with transport errors (connection reset, timeout, DNS, TLS) — the target may be unreachable or rate-limiting us.",
                failed_requests
            )
            .yellow()
            .bold()
        );
    }

    // 6. Sort and Final Save — per status, read back that status's raw file
    // (results already streamed to disk; only one status is held at a time).
    let mut total_403 = 0usize;
    let mut statuses: Vec<u16> = status_counts.keys().copied().collect();
    statuses.sort_unstable();
    for status in statuses {
        let count = status_counts.get(&status).copied().unwrap_or(0);
        if status == 403 {
            total_403 += count;
        }
        let raw_path = format!("{}/raw_{}.txt", out_dir, status);
        let raw_text = match fs::read_to_string(&raw_path).await {
            Ok(text) => text,
            Err(e) => {
                crate::meprintln!("[!] could not read back {} for sorting: {}", raw_path, e);
                continue;
            }
        };
        let mut rows: Vec<(u64, String)> = Vec::with_capacity(count);
        for line in raw_text.lines() {
            if line.is_empty() {
                continue;
            }
            let size: u64 = line
                .strip_prefix("[Size: ")
                .and_then(|rest| rest.split(']').next())
                .and_then(|n| n.trim().parse().ok())
                .unwrap_or(0);
            rows.push((size, line.to_string()));
        }
        rows.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
        let file_path = format!("{}/sorted_{}.txt", out_dir, status);
        let mut content = String::new();
        for (_, line) in &rows {
            if let Err(e) = writeln!(content, "{}", line) {
                crate::meprintln!("[!] Write failed: {}", e);
            }
        }
        fs::write(&file_path, content).await?;
        crate::mprintln!(
            "Saved sorted results for status {} to {}",
            status,
            file_path.green()
        );
    }

    if total_403 > 0 && !config.verbose {
        crate::mprintln!(
            "{}",
            format!(
                "\n[*] Aggregated {} '403 Forbidden' responses. (Use verbose mode to see them)",
                total_403
            )
            .yellow()
        );
    }

    Ok(outcome)
}

struct CombinationCtx<'a> {
    ctx: &'a ModuleCtx,
    target: &'a str,
    client: &'a Client,
    config: &'a SequentialFuzzerConfig,
    charset: &'a [char],
    length: usize,
    sem: &'a Arc<Semaphore>,
    tx: &'a mpsc::Sender<WriterMessage>,
    request_errors: &'a Arc<AtomicU64>,
}

// Iterative generator that spawns tasks (Base-N Counting)
async fn spawn_combinations_iterative(cc: &CombinationCtx<'_>) {
    let CombinationCtx {
        ctx,
        target,
        client,
        config,
        charset,
        length,
        sem,
        tx,
        request_errors,
    } = *cc;
    if charset.is_empty() || length == 0 {
        return;
    }

    // Performance: Parse headers ONCE, not per iteration
    let mut base_headers = header::HeaderMap::new();
    if let Some(c) = &config.cookies {
        match c.parse::<header::HeaderValue>() {
            Ok(val) => {
                base_headers.insert(header::COOKIE, val);
            }
            Err(e) => {
                crate::meprintln!("[!] Cookie header '{}' could not be parsed: {}", c, e);
            }
        }
    }

    // Indices for each position in the string (0 to charset.len()-1)
    let mut indices = vec![0; length];
    let charset_len = charset.len();

    loop {
        if ctx.is_cancelled() {
            return;
        }
        // 1. Build String from Indices
        let current_payload: String = indices.iter().filter_map(|&i| charset.get(i)).collect();

        // 2. Execute Task Logic
        ctx.rate_limit(target).await;
        // Safety: Handle semaphore error (closed) gracefully
        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!("semaphore closed: {e}");
                return;
            }
        };

        let client = client.clone();
        let tx = tx.clone();
        let request_errors = request_errors.clone();
        let base = config.target_url.clone();
        let encoding = config.encoding;
        let headers = base_headers.clone(); // Clone ARC-like/cheap map? No, HeaderMap clone is relatively cheap but doing it here is necessary for async move.

        // Apply encoding
        let encoded_payload = encode_payload(&current_payload, encoding);
        let url = format!("{}{}", base, encoded_payload);

        tokio::spawn(async move {
            // The permit is owned by this task and released when it completes,
            // which is what bounds concurrency via the semaphore.
            let req = client.get(&url).headers(headers);
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    // Prefer the advertised Content-Length; when it is absent
                    // (chunked/unknown framing) fall back to the actual capped
                    // body length so size-based sorting stays meaningful.
                    let size = match resp.content_length() {
                        Some(n) => n,
                        None => {
                            match crate::utils::safe_io::read_http_body_capped(
                                resp,
                                crate::utils::safe_io::DEFAULT_BODY_CAP,
                            )
                            .await
                            {
                                Ok(bytes) => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                                Err(e) => {
                                    request_errors.fetch_add(1, Ordering::Relaxed);
                                    tracing::warn!("body read failed for {}: {e}", url);
                                    0
                                }
                            }
                        }
                    };

                    let res = FuzzResult {
                        path: url,
                        status,
                        size,
                    };
                    // If receiver dropped, we just stop sending.
                    if let Err(e) = tx.send(WriterMessage::Result(res)).await {
                        crate::meprintln!("[!] Channel send failed: {}", e);
                    }
                }
                Err(e) => {
                    // Connection resets, timeouts, DNS and TLS failures are
                    // counted and logged so a host that fails every request
                    // does not look identical to a clean scan with zero hits.
                    request_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("fuzz request to {} failed: {}", url, e);
                }
            }
            // The permit is owned by this task; dropping it at the end of the
            // task body is what releases the concurrency slot.
            drop(permit);
        });

        // 3. Increment Indices (Standard Base-N Carry)
        let mut carry = true;
        for slot in indices.iter_mut().rev() {
            *slot += 1;
            if *slot < charset_len {
                carry = false;
                break; // No carry needed, valid state found
            }
            *slot = 0; // Reset this position and carry to left
        }

        if carry {
            return;
        }
    }
}

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "Sequential Fuzzer".to_string(),
        description: "Sequential character-based HTTP fuzzer with multiple encoding types, injection charsets, and concurrent request support.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "sequential_fuzzer",
    native
);
