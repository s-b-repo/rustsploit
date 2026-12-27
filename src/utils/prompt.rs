// src/utils/prompt.rs
//
// Interactive prompt functions and config-aware prompt wrappers.
// These check ModuleConfig.custom_prompts first, falling back
// to interactive stdin if no value is pre-set.
//
// All prompt functions are async — stdin reads are offloaded to
// a blocking thread via `tokio::task::spawn_blocking` so they
// never stall the tokio runtime (background jobs, API server, etc.
// continue to make progress while the user is typing).

use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use colored::Colorize;

use super::sanitize::{
    MAX_COMMAND_LENGTH, sanitize_string_input, strip_ansi_sequences, validate_safe_file_path,
};

// ============================================================
// INTERACTIVE PROMPTS
// ============================================================

/// Reads input from stdin, treating it as a literal string payload.
/// - Enforces max length (MAX_COMMAND_LENGTH).
/// - Strips null bytes and control characters.
/// - Returns sanitized text (trimmed).
///
/// Returns `None` at EOF (a closed / exhausted stdin). `read_line` reports
/// EOF as a zero-length read, which is what tells a closed stdin apart from
/// a line the operator left empty — a REPL that loops on input needs that
/// distinction, otherwise it spins forever on a piped stdin.
///
/// The blocking `stdin().read_line()` call runs on a dedicated OS thread
/// so the tokio runtime is free to drive other tasks.
async fn read_safe_input() -> Result<Option<String>> {
    // The stdout flush lives INSIDE the blocking closure: running it on the
    // async executor parked a worker for the duration of the write (a full
    // pipe buffer on `| head`-style consumers) right before a blocking stdin
    // read already off-thread.
    let raw = tokio::task::spawn_blocking(|| -> std::io::Result<Option<String>> {
        std::io::stdout().flush()?;
        // Cap single-line read so a hostile/piped stdin without newlines cannot
        // allocate unbounded memory before `sanitize_string_input` runs. When a
        // line exceeds the cap, drain the remainder through `\n` so leftover
        // bytes never leak into a subsequent prompt.
        const MAX_RAW_LINE_BYTES: usize = MAX_COMMAND_LENGTH.saturating_mul(4);
        let stdin = std::io::stdin(); // audit-allow: interactive prompt stdin read inside spawn_blocking
        let mut handle = stdin.lock();
        let mut raw_bytes: Vec<u8> = Vec::new();
        let mut overflowed = false;
        let mut read_any = false;
        loop {
            let available = handle.fill_buf()?;
            if available.is_empty() {
                break;
            }
            read_any = true;
            let nl_pos = available.iter().position(|&b| b == b'\n');
            let (take_len, found_nl) = match nl_pos {
                Some(pos) => (pos + 1, true),
                None => (available.len(), false),
            };
            if !overflowed {
                if raw_bytes.len().saturating_add(take_len) > MAX_RAW_LINE_BYTES {
                    overflowed = true;
                    raw_bytes.clear();
                } else if let Some(chunk) = available.get(..take_len) {
                    raw_bytes.extend_from_slice(chunk);
                }
            }
            handle.consume(take_len);
            if found_nl {
                break;
            }
        }
        if !read_any {
            return Ok(None);
        }
        if overflowed {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Input line exceeds {MAX_RAW_LINE_BYTES}-byte safety cap"),
            ));
        }
        let s = String::from_utf8(raw_bytes).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Input is not valid UTF-8: {e}"),
            )
        })?;
        Ok(Some(s))
    })
    .await
    .context("Blocking task panicked")?
    .context("Failed to read input")?;
    match raw {
        Some(line) => {
            // Arrow keys arrive as ANSI escape sequences (ESC `[` `A`, …) on a
            // plain line reader. Strip the whole sequence before the
            // control-character filter, otherwise the printable tail
            // (`[A`) survives and a REPL answers `unknown command '[A'`.
            let trimmed = strip_ansi_sequences(line.trim());
            Ok(Some(sanitize_string_input(&trimmed)?))
        }
        None => Ok(None),
    }
}

/// Maximum number of times any interactive prompt will retry on invalid input
/// before giving up. Prevents a closed/redirected stdin from pinning a worker
/// in an infinite loop.
const MAX_PROMPT_RETRIES: usize = 100;

/// Prompts the user for input, ensuring it is not empty.
pub(crate) async fn prompt_required(msg: &str) -> Result<String> {
    // Bound the retry loop so a closed/looping stdin can't pin a worker.
    for _ in 0..MAX_PROMPT_RETRIES {
        print!("{}", format!("{}: ", msg).cyan().bold());
        let Some(input) = read_safe_input().await? else {
            return Err(anyhow!("stdin closed — cannot prompt for '{}'", msg));
        };
        if !input.is_empty() {
            return Ok(input);
        }
        crate::mprintln!("{}", "This field is required.".yellow());
    }
    Err(anyhow!(
        "Prompt aborted after {} empty inputs",
        MAX_PROMPT_RETRIES
    ))
}

/// Prompts the user for input, using a default value if empty.
/// Like [`prompt_required`], but returns a pre-supplied value when one is
/// available and never touches stdin. Used by commands that accept both a
/// one-shot form (`services add <host> <port> <svc>`) and an interactive one.
pub(crate) async fn prompt_required_or(msg: &str, pre: Option<&str>) -> Result<String> {
    match pre {
        Some(v) => Ok(v.to_string()),
        None => prompt_required(msg).await,
    }
}

pub(crate) async fn prompt_default(msg: &str, default: &str) -> Result<String> {
    print!("{}", format!("{} [{}]: ", msg, default).cyan().bold());
    let Some(input) = read_safe_input().await? else {
        return Ok(default.to_string());
    };
    Ok(if input.is_empty() {
        default.to_string()
    } else {
        input
    })
}

/// Prompts the user for input and tells EOF apart from an empty line.
///
/// `prompt_default` cannot make that distinction: a closed stdin and an
/// empty line both read as "". A REPL that treats an empty command as "show
/// help" therefore spins forever when its stdin is closed or piped — it
/// re-prints the help millions of times and never returns. This variant
/// returns `None` at EOF so the caller can end its loop.
///
/// `Ok(Some(default))` is returned for an empty line, `Ok(None)` for EOF.
pub(crate) async fn prompt_line_eof(msg: &str, default: &str) -> Result<Option<String>> {
    print!("{}", format!("{} [{}]: ", msg, default).cyan().bold());
    Ok(read_safe_input()
        .await?
        .map(|l| if l.is_empty() { default.to_string() } else { l }))
}

/// Prompts the user for a yes/no answer.
pub(crate) async fn prompt_yes_no(msg: &str, default_yes: bool) -> Result<bool> {
    let default = if default_yes { "y" } else { "n" };
    for _ in 0..MAX_PROMPT_RETRIES {
        print!("{}", format!("{} (y/n) [{}]: ", msg, default).cyan().bold());
        let Some(input) = read_safe_input().await? else {
            // stdin closed — take the default instead of retrying forever.
            return Ok(default_yes);
        };
        match input.to_lowercase().as_str() {
            "" => return Ok(default_yes),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => crate::mprintln!("{}", "Invalid input. Please enter 'y' or 'n'.".yellow()),
        }
    }
    Err(anyhow!(
        "Yes/no prompt aborted after {} invalid inputs",
        MAX_PROMPT_RETRIES
    ))
}

/// Yes/no prompt with an arrow-key picker on a tty (↑↓ + Enter, the
/// default answer preselected so bare Enter matches the text prompt's
/// `[y]`/`[n]` behaviour); plain `y`/`n` input everywhere else. Esc in
/// the picker takes the default, exactly like pressing Enter at the text
/// prompt — cancelling a yes/no question must not abort the module run
/// that asked it. Never used in API/batch mode: callers there resolve to
/// defaults before reaching interactive input, and this helper re-checks.
pub(crate) async fn prompt_yes_no_interactive(msg: &str, default_yes: bool) -> Result<bool> {
    let picker_ok = crate::utils::picker::picker_available()
        && !crate::config::get_module_config().api_mode
        && !crate::context::is_batch_active();
    if picker_ok {
        let items = vec!["yes".to_string(), "no".to_string()];
        let initial = if default_yes { 0 } else { 1 };
        return match crate::utils::picker::pick_async_initial(msg, &items, initial).await {
            Some(0) => Ok(true),
            Some(_) => Ok(false),
            None => Ok(default_yes),
        };
    }
    prompt_yes_no(msg, default_yes).await
}

pub(crate) async fn prompt_int_range(msg: &str, default: i64, min: i64, max: i64) -> Result<i64> {
    if min > max {
        return Err(anyhow!(
            "Invalid integer range for '{}': min ({}) > max ({})",
            msg,
            min,
            max
        ));
    }
    let default_str = default.to_string();
    for _ in 0..MAX_PROMPT_RETRIES {
        let Some(input) = prompt_line_eof(msg, &default_str).await? else {
            if (min..=max).contains(&default) {
                return Ok(default);
            }
            return Err(anyhow!(
                "stdin closed and default {} is outside {}..={} for '{}'",
                default,
                min,
                max,
                msg
            ));
        };
        match input.trim().parse::<i64>() {
            Ok(n) if n >= min && n <= max => return Ok(n),
            _ => crate::mprintln!(
                "{}",
                format!("Please enter a number between {} and {}.", min, max).yellow()
            ),
        }
    }
    Err(anyhow!(
        "Integer range prompt aborted after {} invalid inputs",
        MAX_PROMPT_RETRIES
    ))
}

pub(crate) async fn prompt_port(msg: &str, default: u16) -> Result<u16> {
    let default_str = default.to_string();
    for _ in 0..MAX_PROMPT_RETRIES {
        let Some(input) = prompt_line_eof(msg, &default_str).await? else {
            if default > 0 {
                return Ok(default);
            }
            return Err(anyhow!("stdin closed and default port is 0 for '{}'", msg));
        };
        match input.trim().parse::<u16>() {
            Ok(n) if n > 0 => return Ok(n),
            _ => crate::mprintln!("{}", "Please enter a valid port (1-65535).".yellow()),
        }
    }
    Err(anyhow!(
        "Port prompt aborted after {} invalid inputs",
        MAX_PROMPT_RETRIES
    ))
}

/// Prompts for an existing file path.
/// Validates against path traversal, symlinks, and control characters.
pub(crate) async fn prompt_existing_file(msg: &str) -> Result<String> {
    for _ in 0..MAX_PROMPT_RETRIES {
        let candidate = prompt_required(msg).await?;
        match validate_safe_file_path(&candidate) {
            Ok(safe_path) => {
                if Path::new(&safe_path).is_file() {
                    return Ok(safe_path);
                } else {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "File '{}' does not exist or is not a regular file.",
                            safe_path
                        )
                        .yellow()
                    );
                }
            }
            Err(e) => {
                crate::mprintln!("{}", format!("Invalid path: {}", e).yellow());
            }
        }
    }
    Err(anyhow!(
        "Existing-file prompt aborted after {} invalid inputs",
        MAX_PROMPT_RETRIES
    ))
}

/// Prompts for a wordlist file path.
pub(crate) async fn prompt_wordlist(msg: &str) -> Result<String> {
    prompt_existing_file(msg).await
}

// ============================================================
// SHARED PROMPT CACHE (MASS SCAN / CIDR)
// ============================================================

/// Check the shared prompt cache (active in mass scan / CIDR / file modes).
///
/// When a prompt cache is active, the first task to request a given key will
/// run `fallback` (typically the interactive prompt) while holding the cache
/// lock, serializing access so only ONE prompt appears per key. All subsequent
/// tasks receive the cached answer instantly.
///
/// Returns `None` if no prompt cache is active (single-target / normal mode).
async fn cached_prompt<F, Fut>(key: &str, fallback: F) -> Option<Result<String>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    // Global batch cache — works even when task-locals don't propagate
    if crate::context::is_batch_active() {
        let cache = crate::context::batch_cache();
        let mut guard = cache.lock().await;
        let batch_gen = crate::context::batch_generation();
        if crate::context::cache_generation() != batch_gen {
            guard.clear();
            crate::context::set_cache_generation(batch_gen);
        }
        if let Some(val) = guard.get(key) {
            return Some(Ok(val.clone()));
        }
        let result = fallback().await;
        match &result {
            Ok(val) => {
                if !crate::context::cache_insert(&mut guard, key.to_string(), val.clone()) {
                    tracing::debug!("batch prompt cache full; '{key}' was not cached");
                }
            }
            Err(e) => tracing::debug!("batch prompt '{key}' failed (not cached): {e}"),
        }
        return Some(result);
    }

    // Task-local prompt cache
    let cache = crate::context::RUN_CONTEXT
        .try_with(|ctx| ctx.prompt_cache.clone())
        .ok()
        .flatten()?;
    let mut guard = cache.lock().await;
    if let Some(val) = guard.get(key) {
        return Some(Ok(val.clone()));
    }
    let result = fallback().await;
    match &result {
        Ok(val) => {
            if !crate::context::cache_insert(&mut guard, key.to_string(), val.clone()) {
                tracing::debug!("task prompt cache full; '{key}' was not cached");
            }
        }
        Err(e) => tracing::debug!("task prompt '{key}' failed (not cached): {e}"),
    }
    Some(result)
}

// ============================================================
// PERSIST PROMPT ANSWERS FOR BATCH REUSE
// ============================================================

/// After prompting the user interactively, store the answer in global options
/// so that batch-mode tasks (which skip interactive prompts) can find it.
/// This enables the "configure once, run against all targets" pattern.
///
/// The placeholder host the pre-batch prompt-harvest dry run mounts the
/// module against (`scheduler::pre_batch_prompt`). It exists only to make
/// `ModuleCtx::target` non-empty so the module body reaches its prompts; it
/// is NOT a target the operator chose and must never be persisted or handed
/// back as a prompt answer.
pub(crate) const PROMPT_HARVEST_PLACEHOLDER_TARGET: &str = "0.0.0.1";

/// Persisting is restricted to the pre-batch prompt-harvest dry run
/// (`context::is_prompt_harvest()`). Ordinary single-target runs used to hit
/// this too, which turned every one-off interactive answer into a sticky
/// tenant-wide global option affecting future runs of unrelated modules that
/// share the key.
async fn persist_prompt_answer(key: &str, value: &str) {
    if !crate::context::is_prompt_harvest() {
        return;
    }
    // The dry run runs against a placeholder target, so a `target` prompt
    // answered there would otherwise be written to the tenant's persistent
    // `global_options.json` as `target=0.0.0.1` — the only route by which a
    // `target` key can enter that store (the shell's `setg target` writes
    // `config::GLOBAL_CONFIG`, and the WS/API set-option RPCs reject
    // reserved keys). Every later run of any module reading the `target`
    // prompt would then be answered with the placeholder.
    if key == "target" && value == PROMPT_HARVEST_PLACEHOLDER_TARGET {
        return;
    }
    crate::tenant::resolve()
        .global_options()
        .set(key, value)
        .await;
}

// ============================================================
// CONFIG-AWARE PROMPT WRAPPERS
// ============================================================

/// Config-aware required prompt.
/// Priority: custom_prompts > run_context target > global_options > interactive stdin
pub(crate) async fn cfg_prompt_required(key: &str, msg: &str) -> Result<String> {
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key) {
        let sanitized =
            sanitize_string_input(val).with_context(|| format!("Invalid value for '{}'", key))?;
        if !sanitized.is_empty() {
            return Ok(sanitized);
        }
    }
    // For "target" key, check the per-request RunContext target (API mode).
    // The prompt-harvest dry run mounts a placeholder host, which must not be
    // offered as the answer (see `persist_prompt_answer`).
    if key == "target"
        && let Some(val) = crate::config::get_run_target()
    {
        let sanitized = sanitize_string_input(&val).context("Invalid run target")?;
        if !sanitized.is_empty() && sanitized != PROMPT_HARVEST_PLACEHOLDER_TARGET {
            return Ok(sanitized);
        }
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await {
        let sanitized = sanitize_string_input(&val)
            .with_context(|| format!("Invalid global option for '{}'", key))?;
        if !sanitized.is_empty() {
            return Ok(sanitized);
        }
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Err(anyhow!(
            "Missing required prompt key '{}' (prompt: '{}'). Set it with: setg {} <value>",
            key,
            msg,
            key
        ));
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    if let Some(result) =
        cached_prompt(key, || async move { prompt_required(&msg_owned).await }).await
    {
        return match result {
            Ok(val) => {
                persist_prompt_answer(key, &val).await;
                Ok(val)
            }
            Err(e) => Err(e),
        };
    }
    let val = prompt_required(msg).await?;
    persist_prompt_answer(key, &val).await;
    Ok(val)
}

/// Config-aware prompt with default value.
/// Priority: custom_prompts > global_options > interactive stdin
pub(crate) async fn cfg_prompt_default(key: &str, msg: &str, default: &str) -> Result<String> {
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key) {
        let sanitized =
            sanitize_string_input(val).with_context(|| format!("Invalid value for '{}'", key))?;
        return Ok(if sanitized.is_empty() {
            default.to_string()
        } else {
            sanitized
        });
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await {
        let sanitized = sanitize_string_input(&val)
            .with_context(|| format!("Invalid global option for '{}'", key))?;
        if !sanitized.is_empty() {
            return Ok(sanitized);
        }
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Ok(default.to_string());
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    let default_owned = default.to_string();
    if let Some(result) = cached_prompt(key, || async move {
        prompt_default(&msg_owned, &default_owned).await
    })
    .await
    {
        return match result {
            Ok(val) => {
                persist_prompt_answer(key, &val).await;
                Ok(val)
            }
            Err(e) => Err(e),
        };
    }
    let val = prompt_default(msg, default).await?;
    persist_prompt_answer(key, &val).await;
    Ok(val)
}

/// Config-aware yes/no prompt.
/// Priority: custom_prompts > global_options > interactive stdin
pub(crate) async fn cfg_prompt_yes_no(key: &str, msg: &str, default_yes: bool) -> Result<bool> {
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key) {
        let sanitized =
            sanitize_string_input(val).with_context(|| format!("Invalid value for '{}'", key))?;
        match sanitized.to_lowercase().trim() {
            "y" | "yes" | "true" | "1" | "on" => return Ok(true),
            "n" | "no" | "false" | "0" | "off" => return Ok(false),
            other if !other.is_empty() && config.api_mode => {
                return Err(anyhow!(
                    "Invalid boolean value for '{}': '{}'. Use y/n/yes/no/true/false/1/0.",
                    key,
                    other
                ));
            }
            _ => {} // fall through
        }
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await {
        let sanitized = sanitize_string_input(&val)
            .with_context(|| format!("Invalid global option for '{}'", key))?;
        match sanitized.to_lowercase().trim() {
            "y" | "yes" | "true" | "1" | "on" => return Ok(true),
            "n" | "no" | "false" | "0" | "off" => return Ok(false),
            other if !other.is_empty() => {
                tracing::warn!(
                    "Ignoring invalid global boolean option '{}' = '{}'",
                    key,
                    other
                );
            }
            _ => {}
        }
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Ok(default_yes);
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    if let Some(result) = cached_prompt(key, || async move {
        let val = prompt_yes_no_interactive(&msg_owned, default_yes).await?;
        Ok(if val {
            "y".to_string()
        } else {
            "n".to_string()
        })
    })
    .await
    {
        let val = result?;
        persist_prompt_answer(key, &val).await;
        return Ok(matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "y" | "yes" | "true" | "1" | "on"
        ));
    }
    let val = prompt_yes_no_interactive(msg, default_yes).await?;
    persist_prompt_answer(key, if val { "y" } else { "n" }).await;
    Ok(val)
}

/// Config-aware port prompt.
/// Priority: custom_prompts > global_options > interactive stdin
pub(crate) async fn cfg_prompt_port(key: &str, msg: &str, default: u16) -> Result<u16> {
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key) {
        let sanitized =
            sanitize_string_input(val).with_context(|| format!("Invalid value for '{}'", key))?;
        let trimmed = sanitized.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<u16>() {
                Ok(p) if p > 0 => return Ok(p),
                Ok(_) => return Err(anyhow!("Invalid port for '{}': port cannot be 0", key)),
                Err(e) => {
                    tracing::debug!("port parse error for '{key}': {e}");
                    if config.api_mode {
                        return Err(anyhow!("Invalid port value for '{}': '{}'", key, trimmed));
                    }
                }
            }
        }
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<u16>() {
                Ok(p) if p > 0 => return Ok(p),
                Ok(_) => tracing::warn!("Ignoring global port option '{}' = '0'", key),
                Err(e) => {
                    tracing::warn!(
                        "Ignoring invalid global port option '{}' = '{}': {e}",
                        key,
                        trimmed
                    );
                }
            }
        }
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Ok(default);
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    if let Some(result) = cached_prompt(key, || async move {
        let val = prompt_port(&msg_owned, default).await?;
        Ok(val.to_string())
    })
    .await
    {
        let val = result?;
        let port = val
            .trim()
            .parse::<u16>()
            .map_err(|e| anyhow!("Invalid cached port value for '{}': {e}", key))?;
        if port == 0 {
            return Err(anyhow!(
                "Invalid cached port for '{}': port cannot be 0",
                key
            ));
        }
        persist_prompt_answer(key, &val).await;
        return Ok(port);
    }
    let val = prompt_port(msg, default).await?;
    persist_prompt_answer(key, &val.to_string()).await;
    Ok(val)
}

/// Config-aware file path prompt (validates file exists).
/// Priority: custom_prompts > global_options > interactive stdin
pub(crate) async fn cfg_prompt_existing_file(key: &str, msg: &str) -> Result<String> {
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key)
        && !val.is_empty()
    {
        let safe_path = validate_safe_file_path(val)
            .with_context(|| format!("Invalid file path for '{}'", key))?;
        if Path::new(&safe_path).is_file() {
            return Ok(safe_path);
        }
        return Err(anyhow!("File not found: {}", safe_path));
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await
        && !val.is_empty()
    {
        let safe_path = validate_safe_file_path(&val)
            .with_context(|| format!("Invalid global file path for '{}'", key))?;
        if Path::new(&safe_path).is_file() {
            return Ok(safe_path);
        }
        tracing::warn!(
            "Global file option '{}' points at missing/non-file path '{}'",
            key,
            safe_path
        );
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Err(anyhow!(
            "Missing required prompt key '{}' (prompt: '{}'). Set it with: setg {} <path>",
            key,
            msg,
            key
        ));
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    if let Some(result) = cached_prompt(
        key,
        || async move { prompt_existing_file(&msg_owned).await },
    )
    .await
    {
        let val = result?;
        persist_prompt_answer(key, &val).await;
        return Ok(val);
    }
    let val = prompt_existing_file(msg).await?;
    persist_prompt_answer(key, &val).await;
    Ok(val)
}

/// Config-aware integer range prompt.
/// Priority: custom_prompts > global_options > interactive stdin
pub(crate) async fn cfg_prompt_int_range(
    key: &str,
    msg: &str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64> {
    if min > max {
        return Err(anyhow!(
            "Invalid integer range for '{}': min ({}) > max ({})",
            key,
            min,
            max
        ));
    }
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key) {
        let sanitized =
            sanitize_string_input(val).with_context(|| format!("Invalid value for '{}'", key))?;
        let trimmed = sanitized.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<i64>() {
                Ok(n) if n >= min && n <= max => return Ok(n),
                Ok(n) => {
                    if config.api_mode {
                        return Err(anyhow!(
                            "Value for '{}' out of range: {} (must be {}-{})",
                            key,
                            n,
                            min,
                            max
                        ));
                    }
                }
                Err(e) => {
                    tracing::debug!("numeric parse error for '{key}': {e}");
                    if config.api_mode {
                        return Err(anyhow!(
                            "Invalid numeric value for '{}': '{}'",
                            key,
                            trimmed
                        ));
                    }
                }
            }
        }
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<i64>() {
                Ok(n) if n >= min && n <= max => return Ok(n),
                Ok(n) => {
                    tracing::warn!(
                        "Ignoring global option '{}' = {} (outside {}..={})",
                        key,
                        n,
                        min,
                        max
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        "Ignoring non-integer global option '{}' = '{}': {e}",
                        key,
                        trimmed
                    );
                }
            }
        }
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Ok(default);
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    if let Some(result) = cached_prompt(key, || async move {
        let val = prompt_int_range(&msg_owned, default, min, max).await?;
        Ok(val.to_string())
    })
    .await
    {
        let val = result?;
        let parsed = val
            .trim()
            .parse::<i64>()
            .map_err(|e| anyhow!("Invalid cached int value for '{}': {e}", key))?;
        if parsed < min || parsed > max {
            return Err(anyhow!(
                "Cached value {} for '{}' is outside {}..={}",
                parsed,
                key,
                min,
                max
            ));
        }
        persist_prompt_answer(key, &val).await;
        return Ok(parsed);
    }
    let val = prompt_int_range(msg, default, min, max).await?;
    persist_prompt_answer(key, &val.to_string()).await;
    Ok(val)
}

/// Config-aware output file prompt.
///
/// The path is reduced to a **filename** (directory components are stripped, so
/// a run cannot be pointed at an arbitrary directory). When there is no operator
/// to choose a location — an API/MCP/background run, or a mass-scan batch run
/// where the prompt resolves to its default — a bare filename used to be
/// written into the **process's working directory**: an API-triggered scan
/// therefore littered the API server's CWD instead of the engagement's state
/// tree. Those runs now land under the tenant's loot directory, which is where
/// the rest of a run's output (`results_sink`) already goes. An interactive
/// console run is unchanged: it still writes a relative filename in the CWD,
/// because that is what the operator typed.
pub(crate) async fn cfg_prompt_output_file(key: &str, msg: &str, default: &str) -> Result<String> {
    let raw = cfg_prompt_default(key, msg, default).await?;
    let filename = match Path::new(&raw).file_name() {
        Some(n) => n.to_string_lossy().to_string(),
        None => {
            return Err(anyhow!(
                "Invalid output path '{}': no filename component",
                raw
            ));
        }
    };
    if filename.is_empty() || filename.starts_with('.') {
        return Err(anyhow!(
            "Invalid output filename: '{}'. Cannot be empty or start with '.'",
            raw
        ));
    }
    if filename.len() > 255 {
        return Err(anyhow!("Output filename too long (max 255 chars)"));
    }
    // `file_name()` guarantees `filename` has no directory components, so it
    // would otherwise resolve against the CWD. Redirect when nobody is there
    // to choose a location — an API/MCP/background run, a mass-scan batch run,
    // or the prompt-harvest dry run.
    let no_operator = crate::config::get_module_config().api_mode
        || crate::utils::is_batch_mode()
        || crate::context::is_prompt_harvest();
    if no_operator {
        let loot_dir = crate::tenant::resolve()
            .loot_store()
            .loot_directory()
            .clone();
        if loot_dir.as_os_str().is_empty() {
            return Err(anyhow::anyhow!(
                "$HOME is not set — refusing to redirect output '{}' into the current directory",
                filename
            ));
        }
        let redirected = loot_dir.join(&filename);
        crate::meprintln!(
            "[*] No operator to choose an output path — writing to {}",
            redirected.display()
        );
        return Ok(redirected.to_string_lossy().into_owned());
    }
    Ok(filename)
}

/// Config-aware wordlist prompt.
/// Priority: custom_prompts > global_options > interactive stdin
pub(crate) async fn cfg_prompt_wordlist(key: &str, msg: &str) -> Result<String> {
    let config = crate::config::get_module_config();
    if let Some(val) = config.custom_prompts.get(key)
        && !val.is_empty()
    {
        let safe_path = validate_safe_file_path(val)
            .with_context(|| format!("Invalid wordlist path for '{}'", key))?;
        if Path::new(&safe_path).is_file() {
            return Ok(safe_path);
        }
        return Err(anyhow!("Wordlist file not found: '{}'", val));
    }
    // Check global options (setg)
    if let Some(val) = crate::tenant::resolve().global_options().get(key).await
        && !val.is_empty()
    {
        let safe_path = validate_safe_file_path(&val)
            .with_context(|| format!("Invalid global wordlist path for '{}'", key))?;
        if Path::new(&safe_path).is_file() {
            return Ok(safe_path);
        }
        tracing::warn!(
            "Global wordlist option '{}' points at missing/non-file path '{}'",
            key,
            safe_path
        );
    }
    if config.api_mode || crate::context::is_batch_active() {
        return Err(anyhow!(
            "Missing required prompt key '{}' (prompt: '{}'). Set it with: setg {} <path>",
            key,
            msg,
            key
        ));
    }
    // Shared prompt cache: prompt once, reuse for all concurrent tasks
    let msg_owned = msg.to_string();
    if let Some(result) =
        cached_prompt(key, || async move { prompt_wordlist(&msg_owned).await }).await
    {
        let val = result?;
        persist_prompt_answer(key, &val).await;
        return Ok(val);
    }
    let val = prompt_wordlist(msg).await?;
    persist_prompt_answer(key, &val).await;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn int_range_rejects_inverted_bounds() {
        assert!(prompt_int_range("bad", 5, 10, 1).await.is_err()); // audit-allow: test
        assert!(cfg_prompt_int_range("bad", "bad", 5, 10, 1).await.is_err()); // audit-allow: test
    }
}
