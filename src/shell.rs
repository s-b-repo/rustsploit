use std::io::{self, Write};

use anyhow::{Context, Result};
use colored::Colorize;
use ipnetwork::IpNetwork;
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::FileHistory;
use rustyline::validate::Validator;
use rustyline::{Config, Editor, Helper};
use url::Url;

use crate::commands;
use crate::config;
use crate::utils;

const MAX_INPUT_LENGTH: usize = 4096;
/// Maximum number of `&` / `;` -separated commands in a single line.
/// Sized for multi-stage chains like:
///   `setg target 1.2.3.4 & use scanners/port_scanner & run & use exploits/... & run`
const MAX_COMMAND_CHAIN_LENGTH: usize = 32;
/// Characters that separate chained commands. `&` and `;` are equivalent.
/// Note: `&` here is sequential (NOT the bash background operator); the
/// shell does not support background commands.
const CHAIN_SEPARATORS: &[char] = &['&', ';'];
const MAX_URL_LENGTH: usize = 2048;

const MAX_PROMPT_INPUT_LENGTH: usize = 1024;

/// Maximum number of completion candidates shown at once. The registry holds
/// ~700 modules, so an uncapped list is unusable in a terminal.
const MAX_COMPLETION_CANDIDATES: usize = 64;

/// Maximum number of history entries shown by the `history` command.
const MAX_HISTORY_SHOWN: usize = 200;
/// Maximum number of in-session commands retained in memory (the disk file
/// holds the older ones). Bounded so a very long session cannot grow without
/// limit.
const MAX_SESSION_HISTORY: usize = 1000;

/// Shell commands available for tab completion.
const SHELL_COMMANDS: &[&str] = &[
    "help",
    "tommy",
    "modules",
    "find",
    "use",
    "set target",
    "set subnet",
    "set port",
    "set source_port",
    "set concurrency",
    "set timeout",
    "set threads",
    "set wordlist",
    "set verbose",
    "show_target",
    "clear_target",
    "run",
    "back",
    "exit",
    "quit",
    "info",
    "subnet",
    "setg",
    "unsetg",
    "unset",
    "save_profile",
    "load_profile",
    "db_import",
    "show options",
    "creds",
    "creds add",
    "creds search",
    "creds delete",
    "creds invalidate",
    "creds validate",
    "creds clear",
    "spool",
    "spool off",
    "resource",
    "makerc",
    "history",
    "desktop",
    "hosts",
    "devices",
    "hosts add",
    "hosts delete",
    "hosts clear",
    "services",
    "services add",
    "services delete",
    "services clear",
    "sessions",
    "socks",
    "notes",
    "workspace",
    "loot",
    "loot add",
    "loot search",
    "loot delete",
    "loot clear",
    "export json",
    "export csv",
    "export summary",
    "export html",
    "export sarif",
    "jobs",
    "jobs -k",
    "jobs clean",
    "sweeps",
    "sweeps clean",
];

/// Tab-completion helper for the interactive shell.
struct RsfCompleter {
    module_paths: Vec<String>,
}

impl RsfCompleter {
    fn new() -> Self {
        // Use build-time registry for reliable module discovery
        let modules = crate::commands::discover_modules();
        Self {
            module_paths: modules,
        }
    }
}

/// Detect a module-path context in the text up to the cursor: the segment
/// after the last `&`/`;` chain separator, matched case-insensitively
/// against `use `/`u `/`info `/`run `/`find `/`modules `. Returns
/// `(byte_offset_of_prefix, prefix)` relative to `line_up_to_cursor`.
///
/// The old check only recognised a lowercase trigger at the very start of
/// the line, so `USE <TAB>`, `use  <TAB>` (double space) and
/// `setg x y & use <TAB>` got no module completion at all.
fn module_completion_context(line_up_to_cursor: &str) -> Option<(usize, String)> {
    let seg_start = line_up_to_cursor
        .rfind(['&', ';'])
        .map(|i| i + 1)
        .unwrap_or(0);
    let segment = line_up_to_cursor.get(seg_start..)?;
    let leading_ws = segment.len() - segment.trim_start().len();
    let segment = segment.trim_start();
    let lower = segment.to_ascii_lowercase();
    for trigger in ["use ", "u ", "info ", "run ", "find ", "modules "] {
        if lower.starts_with(trigger) {
            let after_trigger = seg_start + leading_ws + trigger.len();
            let rest_after = line_up_to_cursor.get(after_trigger..)?;
            let extra_ws = rest_after.len() - rest_after.trim_start().len();
            let start = after_trigger + extra_ws;
            let prefix = line_up_to_cursor.get(start..)?.to_string();
            return Some((start, prefix));
        }
    }
    None
}

impl Completer for RsfCompleter {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        // rustyline's cursor `pos` is a raw byte offset. Clamp it to the line
        // length and snap it back to a UTF-8 char boundary before slicing — a
        // cursor landing mid-multibyte-codepoint would otherwise panic here and
        // crash the entire interactive shell. Byte 0 is always a boundary, so
        // this terminates.
        let mut pos = pos.min(line.len());
        while pos > 0 && !line.is_char_boundary(pos) {
            pos -= 1;
        }
        let line_up_to_cursor = &line[..pos];

        // Module completion is available after `use `, `u `, `info `,
        // `run `, `find ` and `modules ` — the operator should not have
        // to select a module before they can complete it.
        if let Some((start, prefix)) = module_completion_context(line_up_to_cursor) {
            // A prefix ending in `/` is a category: offer the children of
            // that category, so `use exploits/bluetooth/<TAB>` lists the
            // bluetooth modules rather than every path that happens to share
            // the prefix. A bare namespace segment (`use bluetooth<TAB>`)
            // matches mid-path too: canonical paths start with the real
            // category (`exploits/bluetooth/wpair`), so a start-of-path
            // check alone found nothing for the word operators actually type.
            let infix = format!("/{prefix}");
            let mut matches: Vec<Pair> = self
                .module_paths
                .iter()
                .filter(|m| m.starts_with(&prefix) || m.contains(&infix))
                .map(|m| Pair {
                    display: m.clone(),
                    replacement: m.clone(),
                })
                .collect();
            // Alphabetical order with the short leaf last would be nicer,
            // but rustyline's List completion already sorts, so leave the
            // order stable and let it sort.
            matches.truncate(MAX_COMPLETION_CANDIDATES);
            return Ok((start, matches));
        }

        // Command completion: match the LAST whitespace-separated token, so
        // `set tar<TAB>` completes the value rather than replacing the whole
        // line. Replacing the whole line meant an accidental Tab at the
        // start of an existing command destroyed it.
        let token_start = line_up_to_cursor
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let token = line_up_to_cursor.get(token_start..).unwrap_or("");
        let matches: Vec<Pair> = SHELL_COMMANDS
            .iter()
            .filter(|cmd| cmd.starts_with(token))
            .map(|cmd| Pair {
                display: cmd.to_string(),
                replacement: cmd.to_string(),
            })
            .collect();
        Ok((token_start, matches))
    }
}

impl Hinter for RsfCompleter {
    type Hint = String;

    fn hint(&self, line: &str, pos: usize, ctx: &rustyline::Context<'_>) -> Option<String> {
        tracing::trace!("hint at pos {} (history len {})", pos, ctx.history().len());
        if pos < line.len() {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }

        // After a module-path trigger, hint module paths (same context
        // detection as completion, so chains and upper-case work here too).
        if let Some((_, prefix)) = module_completion_context(trimmed) {
            if let Some(m) = self
                .module_paths
                .iter()
                .find(|m| m.starts_with(prefix.as_str()) && *m != &prefix)
            {
                return m.get(prefix.len()..).map(str::to_string);
            }
            return None;
        }

        // Hint shell commands
        if let Some(cmd) = SHELL_COMMANDS
            .iter()
            .find(|c| c.starts_with(trimmed) && **c != trimmed)
        {
            return Some(cmd[trimmed.len()..].to_string());
        }

        None
    }
}
impl Highlighter for RsfCompleter {}
impl Validator for RsfCompleter {}
impl Helper for RsfCompleter {}

/// Path to persistent command history file (does not perform blocking I/O).
fn history_file_path() -> std::path::PathBuf {
    home::home_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".rustsploit")
        .join("history.txt")
}

/// Ensure the config directory exists asynchronously (mode 0700 on Unix) and
/// return the command history path.
async fn ensure_history_path_async() -> std::path::PathBuf {
    let path = history_file_path();
    if let Some(dir) = path.parent() {
        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        if let Err(e) = builder.create(dir).await {
            crate::meprintln!(
                "[!] Failed to create rustsploit config directory {}: {}",
                dir.display(),
                e
            );
        }
    }
    path
}

/// Simple interactive shell context
struct ShellContext {
    current_module: Option<String>,
    verbose: bool,
    /// Arrow-key pickers may open after `use`/`find`. Disabled while a
    /// resource script runs (`execute_resource_file_inner`): a scripted
    /// `use bluetooth` in a tty must resolve or report textually, never
    /// park waiting for ↑/↓ keys nobody will press.
    allow_picker: bool,
    /// Current resource script nesting depth (prevents infinite recursion).
    resource_depth: usize,
    /// Ephemeral TOML config profile loaded via `set config <file>` (applied
    /// per-run without mutating `~/.rustsploit/global_options.json`).
    active_config: Option<std::path::PathBuf>,
    /// Commands typed in THIS session, oldest first.
    ///
    /// Rustyline only flushes history to disk on exit, so `history` and
    /// `makerc` used to read a file that had none of today's work: an operator
    /// typing `history` mid-session saw their previous sessions and none of the
    /// current one. This is the live half of that view; the on-disk file
    /// supplies the earlier sessions.
    ///
    /// It is a bounded ring buffer: the cap used to be a `len() < MAX` guard on
    /// `push`, so once a session passed MAX_SESSION_HISTORY commands every
    /// later command was silently dropped from the live view — `history`
    /// stopped listing today's work and `makerc` omitted the most recent (and
    /// usually most relevant) commands. Evict the oldest entry instead.
    session_history: std::collections::VecDeque<String>,
}

impl ShellContext {
    fn new(verbose: bool) -> Self {
        ShellContext {
            current_module: None,
            verbose,
            allow_picker: true,
            resource_depth: 0,
            active_config: None,
            session_history: std::collections::VecDeque::new(),
        }
    }

    /// Record one typed command in the live session history.
    fn record_command(&mut self, cmd: &str) {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return;
        }
        if self.session_history.len() >= MAX_SESSION_HISTORY {
            self.session_history.pop_front();
        }
        self.session_history.push_back(trimmed.to_string());
    }

    /// Every known command, newest first: today's session followed by the
    /// previously persisted history file (with rustyline's `#V2` header stripped).
    async fn full_history(&self) -> Vec<String> {
        let hist_path = history_file_path();
        let file_lines: Vec<String> = match tokio::fs::read_to_string(&hist_path).await {
            Ok(contents) => contents
                .lines()
                .filter(|l| !l.trim().is_empty() && l.trim() != "#V2")
                .map(str::to_string)
                .collect(),
            Err(e) => {
                tracing::debug!("no readable history file yet: {e}");
                Vec::new()
            }
        };
        let mut out: Vec<String> = self.session_history.iter().rev().cloned().collect();
        out.extend(file_lines.into_iter().rev());
        out
    }
}

pub(crate) async fn interactive_shell_with_config(
    verbose: bool,
    resource_file: Option<&str>,
    config_file: Option<&str>,
) -> Result<()> {
    interactive_shell_inner(verbose, resource_file, config_file).await
}

pub(crate) async fn interactive_shell(verbose: bool) -> Result<()> {
    interactive_shell_inner(verbose, None, None).await
}

async fn interactive_shell_inner(
    verbose: bool,
    resource_file: Option<&str>,
    config_file: Option<&str>,
) -> Result<()> {
    crate::mprintln!("Welcome to RustSploit Shell (inspired by RouterSploit)");
    crate::mprintln!("Type 'help' for a list of commands. Type 'exit' or 'quit' to leave.");
    crate::mprintln!(
        "{}",
        "[*] Tip: `use bluetooth`, `find blue` and bare `use` open an arrow-key picker (↑/↓ + Enter, type to filter, Esc cancels). Tab completes module paths; Ctrl-R searches history."
            .dimmed()
    );

    // Show global target if set
    if let Some(target_str) = config::GLOBAL_CONFIG.get_target() {
        if let Some(size) = config::GLOBAL_CONFIG.get_target_size() {
            if size > 1 {
                crate::mprintln!(
                    "{}",
                    format!("[*] Global target set: {} ({} IPs)", target_str, size).cyan()
                );
            } else {
                crate::mprintln!(
                    "{}",
                    format!("[*] Global target set: {}", target_str).cyan()
                );
            }
        } else {
            crate::mprintln!(
                "{}",
                format!("[*] Global target set: {}", target_str).cyan()
            );
        }
    }

    // Check for third-party plugins
    let n_plugins = crate::commands::plugin_count();
    if n_plugins > 0 {
        crate::mprintln!();
        crate::mprintln!(
            "{}",
            "╔══════════════════════════════════════════════════════════════════════════╗".red()
        );
        crate::mprintln!(
            "{}",
            "║                  WARNING: THIRD-PARTY PLUGINS DETECTED                  ║"
                .red()
                .bold()
        );
        crate::mprintln!(
            "{}",
            "╠══════════════════════════════════════════════════════════════════════════╣".red()
        );
        crate::mprintln!(
            "{}",
            "║  This instance has loaded third-party plugin modules from the           ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  plugins/ directory. These modules are NOT developed, maintained,       ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  reviewed, or endorsed by the RustSploit project.                       ║".red()
        );
        crate::mprintln!(
            "{}",
            "║                                                                         ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  DISCLAIMER:                                                            ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  - Third-party plugins may contain malicious code, backdoors, or        ║".red()
        );
        crate::mprintln!(
            "{}",
            "║    vulnerabilities that could compromise your system or network.         ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  - The RustSploit developers are NOT responsible or liable for any      ║".red()
        );
        crate::mprintln!(
            "{}",
            "║    damage, data loss, unauthorized access, legal consequences, or       ║".red()
        );
        crate::mprintln!(
            "{}",
            "║    other harm caused by third-party plugins.                            ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  - Use third-party plugins entirely at your own risk.                   ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  - Only install plugins from sources you trust and have audited.        ║".red()
        );
        crate::mprintln!(
            "{}",
            "║  - Plugins have full access to your system with the same privileges     ║".red()
        );
        crate::mprintln!(
            "{}",
            "║    as RustSploit itself.                                                ║".red()
        );
        crate::mprintln!("{}", format!("║  Loaded plugins: {:<56}║", n_plugins).red());
        crate::mprintln!(
            "{}",
            "║  To disable: remove files from src/modules/plugins/ and rebuild.        ║".red()
        );
        crate::mprintln!(
            "{}",
            "╚══════════════════════════════════════════════════════════════════════════╝".red()
        );
        crate::mprintln!();
    }

    // Show global options count if any are set
    let gopts = crate::tenant::resolve().global_options().all().await;
    if !gopts.is_empty() {
        crate::mprintln!(
            "{}",
            format!(
                "[*] {} global option(s) loaded (use 'show options' to view)",
                gopts.len()
            )
            .cyan()
        );
    }

    let mut ctx = ShellContext::new(verbose);
    if let Some(cfg_path) = config_file {
        match crate::profiles::load_run_config(
            std::path::Path::new(cfg_path),
            crate::config::ModuleConfig::default(),
        ) {
            Ok((contents, _mod_cfg)) => {
                ctx.active_config = Some(std::path::PathBuf::from(cfg_path));
                crate::mprintln!(
                    "{}",
                    format!(
                        "[*] Active config profile: {} ({} option(s), not persisted to global_options.json)",
                        cfg_path,
                        contents.options.len()
                    )
                    .cyan()
                );
            }
            Err(e) => {
                crate::meprintln!(
                    "{}",
                    format!("[!] Failed to load config profile '{}': {e:#}", cfg_path).red()
                );
            }
        }
    }

    let rl_config = Config::builder()
        .max_history_size(1000)
        .context("Failed to configure shell history size")?
        .auto_add_history(true)
        // Show the candidates as a LIST instead of cycling through them one
        // at a time. The registry holds ~700 modules, so circular completion
        // meant the operator had to press Tab dozens of times to reach the
        // one they wanted.
        .completion_type(rustyline::CompletionType::List)
        // Cap the candidate list so a very short prefix (`use s<TAB>`) does
        // not dump hundreds of paths into the terminal.
        .completion_prompt_limit(MAX_COMPLETION_CANDIDATES)
        .build();
    let mut rl: Option<Editor<RsfCompleter, FileHistory>> = Some(Editor::with_config(rl_config)?);
    if let Some(editor) = rl.as_mut() {
        editor.set_helper(Some(RsfCompleter::new()));
    }
    let hist = ensure_history_path_async().await;
    // Pre-create the history file with restrictive permissions: rustyline
    // creates it with the process umask (normally 0644), and the file records
    // every command ever typed — including any password or token passed as an
    // argument (`set wordlist`, loot descriptions, notes). Opening it once
    // here with mode 0600 + O_NOFOLLOW fixes the permissions for the whole session.
    {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
        if let Err(e) = opts.open(&hist).await {
            crate::meprintln!(
                "[!] Failed to prepare history file {} (mode 0600): {}",
                hist.display(),
                e
            );
        }
    }
    if let Some(editor) = rl.as_mut()
        && let Err(e) = editor.load_history(&hist)
    {
        // A missing history file is normal on first run (or after a clean
        // ~/.rustsploit) — don't alarm the operator. Only surface real failures
        // (permissions, corruption) loudly.
        if matches!(&e, rustyline::error::ReadlineError::Io(io) if io.kind() == std::io::ErrorKind::NotFound)
        {
            tracing::debug!("no command history yet at {}", hist.display());
        } else {
            crate::meprintln!("[!] Failed to load history: {}", e);
        }
    }

    // Auto-load startup.rc if it exists
    let startup_rc = home::home_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".rustsploit")
        .join("startup.rc");
    if tokio::fs::try_exists(&startup_rc).await.unwrap_or(false) {
        crate::mprintln!(
            "{}",
            format!("[*] Loading startup script: {}", startup_rc.display()).cyan()
        );
        match execute_resource_file_inner(&mut ctx, &startup_rc.to_string_lossy(), 0).await {
            Ok(ScriptOutcome::Completed) => {}
            Ok(ScriptOutcome::Quit) => {
                // An `exit` in the startup script leaves the shell.
                persist_history(&mut rl, &hist);
                shutdown_shell_state();
                return Ok(());
            }
            Err(e) => {
                // A script that could not run at all is a failed run, not a
                // warning: report it through the exit code so a scripted
                // invocation knows the startup script never applied.
                crate::meprintln!(
                    "[!] Startup script '{}' failed: {:#}",
                    startup_rc.display(),
                    e
                );
                persist_history(&mut rl, &hist);
                shutdown_shell_state();
                return Err(e.context("startup resource script failed"));
            }
        }
    }

    // Execute CLI-provided resource file (-r flag)
    if let Some(rc_file) = resource_file {
        crate::mprintln!(
            "{}",
            format!("[*] Loading resource script: {}", rc_file).cyan()
        );
        match execute_resource_file_inner(&mut ctx, rc_file, 0).await {
            Ok(ScriptOutcome::Completed) => {}
            Ok(ScriptOutcome::Quit) => {
                persist_history(&mut rl, &hist);
                shutdown_shell_state();
                return Ok(());
            }
            Err(e) => {
                // Same rule as the startup script: the operator asked for a
                // scripted run, the script could not run, so the process must
                // not report success.
                crate::meprintln!("[!] Resource script '{}' failed: {:#}", rc_file, e);
                persist_history(&mut rl, &hist);
                shutdown_shell_state();
                return Err(e.context(format!("resource script '{}' failed", rc_file)));
            }
        }
    }

    'main_loop: loop {
        // The prompt shows what `run` would act on: the selected module and
        // the current target. Without it the operator has to remember which
        // module is selected after a long `find`/`info` detour.
        let prompt = build_prompt(&ctx);
        // `rl.readline` puts the terminal in raw mode and BLOCKS until the
        // operator presses Enter. Called inline from this async fn it parks
        // the Tokio worker for the whole wait — every other task on the
        // runtime (background-job output drainers, the API server, the
        // spool) stalls with it. Run the read on a dedicated blocking thread
        // and take the editor back when it returns, so terminal and history
        // state survive across reads.
        let raw_input = match tokio::task::spawn_blocking({
            let prompt = prompt.clone();
            // The editor is moved onto the blocking thread and handed back
            // with the read result, so terminal and history state survive.
            let mut editor = match rl.take() {
                Some(editor) => editor,
                // No editor means the previous read lost it — nothing left to
                // read from.
                None => break 'main_loop,
            };
            move || {
                let result = editor.readline(&prompt);
                (result, editor)
            }
        })
        .await
        {
            Ok((Ok(line), editor)) => {
                rl = Some(editor);
                line
            }
            Ok((Err(ReadlineError::Interrupted), editor)) => {
                // Ctrl-C cancels the current LINE (bash/readline
                // semantics), it does not exit the shell — exiting on an
                // accidental Ctrl-C threw away the whole session,
                // selected module included. Ctrl-D (Eof below) still exits.
                rl = Some(editor);
                crate::mprintln!();
                continue 'main_loop;
            }
            Ok((Err(ReadlineError::Eof), editor)) => {
                rl = Some(editor);
                break 'main_loop;
            }
            Ok((Err(e), editor)) => {
                rl = Some(editor);
                // A readline failure still has to persist the history, or the
                // session's commands are lost.
                persist_history(&mut rl, &hist);
                shutdown_shell_state();
                return Err(e.into());
            }
            Err(e) => {
                // The blocking reader itself failed (panic / runtime
                // shutdown) and took the editor with it — there is nothing
                // left to read from, so say so and end the session with the
                // state flush rather than looping on a dead prompt.
                crate::meprintln!("[!] Shell input reader failed: {}", e);
                persist_history(&mut rl, &hist);
                shutdown_shell_state();
                return Err(anyhow::anyhow!("shell input reader failed: {e}"));
            }
        };

        if raw_input.len() > MAX_INPUT_LENGTH {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] Input length exceeds {} characters and was ignored.",
                    MAX_INPUT_LENGTH
                )
                .yellow()
            );
            continue;
        }
        let trimmed = raw_input.trim();

        if trimmed.is_empty() {
            continue;
        }

        // Support command chaining: `&` and `;` are equivalent sequential
        // separators. Each command runs in order; failures don't abort the
        // chain (modules emit their own error messages). Chain depth is
        // capped at MAX_COMMAND_CHAIN_LENGTH to bound runaway lines.
        //
        // The split is QUOTE-AWARE: the old `split` on the raw separators cut
        // inside a quoted value (`set note "a & b"`, `use 'exploits/x;y'`),
        // turning one command into two broken ones.
        let raw_segments = split_chain_segments(trimmed);
        let truncated = raw_segments.len() > MAX_COMMAND_CHAIN_LENGTH;
        let commands: Vec<&str> = raw_segments
            .into_iter()
            .take(MAX_COMMAND_CHAIN_LENGTH)
            .collect();

        if truncated {
            crate::mprintln!(
                "{}",
                format!(
                    "[!] Command chain exceeds maximum length of {}. Truncating.",
                    MAX_COMMAND_CHAIN_LENGTH
                )
                .yellow()
            );
        }

        let chain_len = commands.len();
        let is_chain = chain_len > 1;
        for (idx, cmd_input) in commands.iter().enumerate() {
            if cmd_input.is_empty() {
                continue;
            }

            // For chains, surface a progress prefix so the operator can
            // tell which segment is running and tie any error output back
            // to its segment. Single-command lines stay quiet.
            if is_chain {
                crate::mprintln!(
                    "{}",
                    format!("[chain {}/{}] {}", idx + 1, chain_len, cmd_input).cyan()
                );
            }

            ctx.record_command(cmd_input);
            // Spool the command line BEFORE it runs. Writing it afterwards
            // put the transcript out of order: the output of a command
            // appeared above the `rsf>` line that invoked it, so a replay
            // reading top-to-bottom could not tell which output belonged to
            // which command.
            if let Err(e) = crate::spool::SPOOL.write_line(&format!("rsf> {}", cmd_input)) {
                crate::meprintln!("[!] Spool write error: {}", e);
            }
            let should_break = execute_single_command(&mut ctx, cmd_input).await;
            if should_break {
                break 'main_loop;
            }
        }
    }

    persist_history(&mut rl, &hist);
    shutdown_shell_state();
    Ok(())
}

/// Persist the shell history to disk.
///
/// Called on every exit path — including the abnormal one — so a session that
/// ends in a readline error does not silently lose the operator's history.
/// Persist the shell history to disk.
///
/// The editor is held in an `Option` because the blocking read moves it onto
/// its thread and hands it back: when that transfer succeeds the history is
/// saved normally, and when the reader task itself died (taking the editor
/// with it) there is nothing left to save and the call is a no-op instead of
/// a panic.
fn persist_history(rl: &mut Option<Editor<RsfCompleter, FileHistory>>, hist: &std::path::Path) {
    if let Some(editor) = rl.as_mut()
        && let Err(e) = editor.save_history(hist)
    {
        crate::meprintln!("[!] Failed to save history: {}", e);
    }
}

/// Split a command line into its `&` / `;`-separated segments.
///
/// The split is quote-aware: a separator inside a single- or double-quoted
/// run belongs to the value being quoted, not to the chain. The old
/// `input.split(|c| CHAIN_SEPARATORS.contains(&c))` split anywhere, so
/// `set note "backup & restore"` executed `set note "backup` and then
/// `restore"` as a second command — corrupting the value and inventing a
/// command. The quotes themselves are left in the returned segments: they
/// are stripped by whoever consumes the value, and removing them here
/// would lose the distinction between `"a  b"` and `a b`.
fn split_chain_segments(input: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in input.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            c if CHAIN_SEPARATORS.contains(&c) && !in_single && !in_double => {
                segments.push(&input[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    segments.push(&input[start..]);
    segments
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Release everything a session holds when the shell goes away.
///
/// Called on EVERY exit path — normal `exit`, EOF/interrupt at the prompt, a
/// readline error, and a failed input reader. The old code only reached
/// `persist_history` on the two paths that fell out of the loop, so leaving
/// via a readline error still stopped the spool nowhere: the transcript
/// lost its trailer (and the `spool off` line), and background jobs this
/// shell started kept running with nothing to report them.
fn shutdown_shell_state() {
    if let Some(name) = crate::spool::SPOOL.stop() {
        crate::mprintln!(
            "{}",
            format!("[*] Spool stopped on exit — saved to '{}'.", name).cyan()
        );
    }
    // Cancel the shell's background jobs: they are detached tasks in this
    // process, so an exiting shell would otherwise leave them running with
    // no consumer for their events or output.
    let store = crate::tenant::resolve();
    let manager = store.job_manager();
    for (id, _module, _target, _started, status) in manager.list() {
        if status == "Running" && manager.kill(id) {
            crate::mprintln!(
                "{}",
                format!("[*] Job {} cancelled on shell exit.", id).cyan()
            );
        }
    }
}

/// Set the terminal window title.
///
/// Writes an OSC 2 sequence straight to the terminal, bypassing the output
/// buffer so it never lands in the spool or the per-run results file. The
/// sequence is ignored by a terminal that does not understand it.
fn set_terminal_title(title: &str) {
    use std::io::Write;
    let seq = crate::desktop::terminal_title(title);
    // A failed write is not worth interrupting the operator over — the title
    // is a convenience, not a result.
    if let Err(e) = io::stdout().write_all(seq.as_bytes()) {
        tracing::debug!("terminal title not set: {e}");
    }
    if let Err(e) = io::stdout().flush() {
        tracing::debug!("stdout flush failed: {e}");
    }
}

/// Notify the desktop that a module finished.
///
/// Sends a freedesktop notification, which KDE Plasma and GNOME both render.
/// A missing notification daemon is not an error worth interrupting the
/// operator for — it is reported once at debug level.
///
/// `failed` selects the urgency: a completed run is `Low` (informational),
/// a failed one is `Critical` so it stands out in the notification centre.
async fn notify_desktop_findings(module_path: &str, target: &str, failed: bool) {
    if !crate::desktop::detect().is_known() {
        return;
    }
    let title = if failed {
        format!("RustSploit: {module_path} failed")
    } else {
        format!("RustSploit: {module_path}")
    };
    let body = format!("Finished against {target}");
    let urgency = if failed {
        crate::desktop::Urgency::Critical
    } else {
        crate::desktop::Urgency::Low
    };
    match crate::desktop::notify(&title, &body, urgency).await {
        Ok(()) => tracing::debug!("desktop notification sent for {module_path}"),
        Err(e) => tracing::debug!("desktop notification not sent: {e}"),
    }
}

/// Build the interactive prompt.
/// Shows the selected module so the operator always knows what `run` is about
/// to act on. Only the leaf is shown — the full path is too long for a
/// prompt, and a prompt that wraps in an 80-column terminal is worse than
/// no prompt at all.
fn build_prompt(ctx: &ShellContext) -> String {
    let mut prompt = String::from("rsf");
    if let Some(module) = &ctx.current_module {
        let leaf = module.rsplit('/').next().unwrap_or(module);
        prompt.push('(');
        prompt.push_str(leaf);
        prompt.push(')');
    }
    prompt.push('>');
    format!("{}", prompt.cyan().bold())
}

/// Open the arrow-key picker for `items` when this command came from the
/// interactive prompt. Returns `None` in resource scripts, on a non-tty,
/// or when the operator cancels — callers fall back to text output.
async fn pick_from(ctx: &ShellContext, title: &str, items: &[String]) -> Option<usize> {
    if !ctx.allow_picker {
        return None;
    }
    utils::picker::pick_async(title, items).await
}

/// Select a module and say so — the one place `use`/`find` confirmation
/// wording lives, so a picker selection and a typed path read identically.
fn select_module(ctx: &mut ShellContext, path: String) {
    ctx.current_module = Some(path.clone());
    crate::mprintln!("{}", format!("Module '{}' selected.", path).green());
}

/// Closest shell command word to a mistyped one (`runs` → `run`), using
/// the same edit-distance idea as `commands::suggest_module`. Unknown
/// commands used to be a dead end with no pointer to the right spelling.
fn suggest_shell_command(word: &str) -> Option<String> {
    if word.len() < 3 {
        return None;
    }
    let mut candidates: Vec<&str> = Vec::new();
    for entry in SHELL_COMMANDS {
        if let Some(first) = entry.split_whitespace().next()
            && !candidates.contains(&first)
        {
            candidates.push(first);
        }
    }
    let best = candidates
        .iter()
        .map(|cand| (*cand, strsim::levenshtein(word, cand)))
        .min_by_key(|&(_, dist)| dist);
    match best {
        Some((cand, dist)) if dist <= 2 => Some(cand.to_string()),
        _ => None,
    }
}

/// Execute a single shell command. Returns true if the shell should exit.
async fn execute_single_command(ctx: &mut ShellContext, cmd_input: &str) -> bool {
    // Normalize the two compound commands: "show options" → "show_options" and
    // "show target" → "show_target".
    //
    // Match on a whitespace-COLLAPSED, case-folded copy, but dispatch the
    // ORIGINAL text: the collapsed form used to BE the dispatched line, so
    // every argument value was rewritten before its command ever saw it — a
    // password, note or path containing a run of spaces came back with single
    // spaces.
    let dispatched = {
        let folded = cmd_input.split_whitespace().collect::<Vec<_>>().join(" ");
        match folded.to_ascii_lowercase().as_str() {
            "show options" => "show_options",
            "show target" | "show targets" => "show_target",
            "clear target" | "clear targets" => "clear_target",
            _ => cmd_input,
        }
    };

    match split_command(dispatched) {
        Some((cmd, rest)) => {
            let command_key = resolve_command(&cmd);
            match command_key.as_str() {
                "exit" => {
                    crate::mprintln!("Exiting...");
                    return true;
                }
                "back" => {
                    ctx.current_module = None;
                    crate::mprintln!("{}", "Cleared current module.".green());
                }
                "show_target" | "target" => {
                    if let Some(target_str) = config::GLOBAL_CONFIG.get_target() {
                        let is_multi = target_str.contains(',');
                        let is_subnet = config::GLOBAL_CONFIG.is_subnet() && !is_multi;
                        if let Some(size) = config::GLOBAL_CONFIG.get_target_size() {
                            if is_multi {
                                let count = target_str.split(',').count();
                                crate::mprintln!(
                                    "{}",
                                    format!(
                                        "Target (multi): {} ({} entries, ~{} IPs)",
                                        target_str, count, size
                                    )
                                    .green()
                                );
                            } else if size > 1 && is_subnet {
                                crate::mprintln!(
                                    "{}",
                                    format!("Target (subnet): {} ({} IPs)", target_str, size)
                                        .green()
                                );
                            } else {
                                crate::mprintln!("{}", format!("Target: {}", target_str).green());
                            }
                        } else {
                            crate::mprintln!("{}", format!("Target: {}", target_str).green());
                        }
                    } else {
                        crate::mprintln!("{}", "No target set.".dimmed());
                    }
                    // Show port settings if set
                    let gopts = crate::tenant::resolve();
                    if let Some(port) = gopts.global_options().get("port").await {
                        crate::mprintln!("{}", format!("Port:        {}", port).green());
                    }
                    if let Some(sport) = gopts.global_options().get("source_port").await {
                        crate::mprintln!("{}", format!("Source Port: {}", sport).green());
                    }
                }
                "clear_target" => {
                    config::GLOBAL_CONFIG.clear_target();
                    crate::mprintln!("{}", "Cleared target.".green());
                }
                "help" => {
                    if rest.is_empty() {
                        render_help();
                    } else {
                        render_help_topic(&rest);
                    }
                }
                "tommy" => match tokio::task::spawn_blocking(crate::tommy::run_guide).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => crate::mprintln!("{} {}", "tommy:".red(), e),
                    Err(e) => crate::mprintln!("{} guide task failed: {}", "tommy:".red(), e),
                },
                "modules" => {
                    // `modules` lists everything; `modules <category>` narrows
                    // it down. With ~700 modules an unfiltered dump is not
                    // navigable.
                    let filter = rest.split_whitespace().next().unwrap_or("");
                    utils::list_all_modules(filter);
                }
                "find" => {
                    if rest.is_empty() {
                        crate::mprintln!("{}", "Usage: find <keyword>".yellow());
                    } else {
                        let results = utils::find_modules(&rest);
                        // The list is printed above; now let the operator
                        // ANSWER it with arrows instead of retyping the
                        // winning path. A single hit selects directly.
                        if results.len() == 1 {
                            if let Some(path) = results.first() {
                                select_module(ctx, path.clone());
                            }
                        } else if results.len() > 1 {
                            let title = format!(
                                "Modules matching '{}' — ↑↓ + Enter selects, Esc dismisses",
                                rest
                            );
                            if let Some(idx) = pick_from(ctx, &title, &results).await
                                && let Some(path) = results.get(idx)
                            {
                                select_module(ctx, path.clone());
                            }
                        }
                    }
                }

                "use" => {
                    if rest.is_empty() {
                        // Bare `use` browses: the picker over every module
                        // (type to filter — `bluetooth/wpair` narrows it
                        // instantly). Non-tty/script contexts keep the
                        // usage line.
                        let all = crate::commands::discover_modules_cached().clone();
                        match pick_from(
                            ctx,
                            "Select a module — type to filter, ↑↓ + Enter, Esc cancels",
                            &all,
                        )
                        .await
                        {
                            Some(idx) => {
                                if let Some(path) = all.get(idx) {
                                    let path = path.clone();
                                    select_module(ctx, path);
                                }
                            }
                            None => {
                                crate::mprintln!("{}", "Usage: use <module_path>".yellow());
                                crate::mprintln!(
                                    "{}",
                                    "  Tip: `use bluetooth` (namespace), `use wpair` (leaf) and Tab completion all work.".dimmed()
                                );
                            }
                        }
                    } else if let Some(safe_path) = sanitize_module_path(&rest) {
                        if utils::module_exists(&safe_path) {
                            select_module(ctx, safe_path.clone());
                        } else if let Some(canonical) =
                            crate::commands::resolve_full_path(&safe_path)
                        {
                            // Accept a bare short name (e.g. `use proxy_scanner`)
                            // or a leaf name (`use ssh_bruteforce`), matching what
                            // `info` and `run` already resolve, instead of
                            // requiring the full category/name path. When the
                            // leaf is shared, the first match wins (as in
                            // `module::find`) — but say so, with the full list,
                            // instead of silently selecting one.
                            let leaf_matches = crate::commands::ambiguous_leaf_matches(&safe_path);
                            if leaf_matches.len() > 1 {
                                crate::mprintln!(
                                    "{}",
                                    format!(
                                        "[!] '{}' is ambiguous — matches {} modules: {}",
                                        safe_path,
                                        leaf_matches.len(),
                                        leaf_matches.join(", ")
                                    )
                                    .yellow()
                                );
                                crate::mprintln!(
                                    "{}",
                                    format!("[*] Using '{}'.", canonical).yellow()
                                );
                            }
                            select_module(ctx, canonical);
                        } else {
                            // Not a module: a namespace (`bluetooth`), a
                            // fragment (`exploits/blue`) or a typo
                            // (`bluetoth`) — all resolve to a candidate
                            // list the picker can act on.
                            let candidates = crate::commands::module_candidates(&safe_path);
                            match candidates.len() {
                                0 => {
                                    crate::mprintln!(
                                        "{}",
                                        format!("Module '{}' not found.", rest).red()
                                    );
                                    if let Some(suggestion) =
                                        crate::commands::suggest_module(&safe_path)
                                    {
                                        crate::mprintln!(
                                            "{}",
                                            format!("  Did you mean: {}?", suggestion).yellow()
                                        );
                                        crate::mprintln!(
                                            "{}",
                                            "  (use it with: use <path>)".dimmed()
                                        );
                                    }
                                }
                                1 => {
                                    if let Some(path) = candidates.first() {
                                        select_module(ctx, path.clone());
                                    }
                                }
                                _ => {
                                    crate::mprintln!(
                                        "{}",
                                        format!(
                                            "'{}' matches {} modules — pick one with ↑↓ + Enter:",
                                            rest,
                                            candidates.len()
                                        )
                                        .yellow()
                                    );
                                    match pick_from(
                                        ctx,
                                        &format!("Modules matching '{}'", rest),
                                        &candidates,
                                    )
                                    .await
                                    {
                                        Some(idx) => {
                                            if let Some(path) = candidates.get(idx) {
                                                let path = path.clone();
                                                select_module(ctx, path);
                                            }
                                        }
                                        None => {
                                            if ctx.allow_picker && utils::picker::picker_available()
                                            {
                                                crate::mprintln!("{}", "  Selection cancelled — type a full path, e.g. use exploits/bluetooth/wpair".dimmed());
                                            } else {
                                                for path in candidates.iter().take(25) {
                                                    crate::mprintln!("  - {}", path);
                                                }
                                                if candidates.len() > 25 {
                                                    crate::mprintln!(
                                                        "{}",
                                                        format!("  … and {} more (refine the fragment, or Tab after `use `)", candidates.len() - 25).dimmed()
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        crate::mprintln!(
                            "{}",
                            "Module path contains invalid characters or traversal attempts.".red()
                        );
                    }
                }
                "set" => {
                    // Normalize Metasploit aliases to rustsploit keys
                    let rest_normalized = normalize_option_alias(&rest);
                    let rest_ref = rest_normalized.as_str();

                    // Detect "set <key> <value>" for ANY option
                    if let Some((raw_key, raw_val)) = rest_ref.split_once(char::is_whitespace) {
                        // Fold the key's case. `split_command` lower-cases the
                        // command WORD, but the key kept its case, so `set TARGET
                        // 1.2.3.4` and `set PORT 8080` missed every special-case
                        // below and fell through to the generic branch, which
                        // stored an orphan global option and printed a green
                        // success — the same failure mode `set subnet` had.
                        // Every command here is documented as case-insensitive.
                        let raw_key = raw_key.trim().to_ascii_lowercase();
                        let raw_key = raw_key.as_str();
                        let raw_val = raw_val.trim();

                        // Route target/rhost/rhosts to the target-setter
                        if raw_key == "target" || raw_key == "t" {
                            handle_set_target(raw_val).await;
                        } else if raw_key == "subnet" || raw_key == "sn" {
                            // `set subnet` / `set sn` are the documented long forms of
                            // the `subnet` / `sn` shortcuts, so they must reach the
                            // CIDR setter. Without this they fell through to the
                            // generic branch below and stored an orphan global option
                            // that nothing in this codebase ever reads — the shell
                            // looked like it succeeded while the target never changed.
                            // A valueless form falls back to the subnet-specific usage
                            // text rather than the generic "set <key> <value>" line.
                            handle_set_subnet(raw_val).await;
                        } else if raw_key == "config" {
                            let lower = raw_val.to_ascii_lowercase();
                            if matches!(lower.as_str(), "none" | "clear" | "off" | "unset") {
                                ctx.active_config = None;
                                crate::mprintln!("{}", "Active config profile cleared.".green());
                            } else {
                                match crate::profiles::load_run_config(
                                    std::path::Path::new(raw_val),
                                    crate::config::ModuleConfig::default(),
                                ) {
                                    Ok((contents, _mod_cfg)) => {
                                        ctx.active_config = Some(std::path::PathBuf::from(raw_val));
                                        crate::mprintln!(
                                            "{}",
                                            format!(
                                                "config => {} ({} option(s); applied per run without modifying global_options.json)",
                                                raw_val,
                                                contents.options.len()
                                            )
                                            .green()
                                        );
                                    }
                                    Err(e) => {
                                        crate::meprintln!(
                                            "{}",
                                            format!(
                                                "[!] Failed to load config profile '{}': {e:#}",
                                                raw_val
                                            )
                                            .red()
                                        );
                                    }
                                }
                            }
                        } else if raw_val.is_empty() {
                            crate::mprintln!(
                                "{}",
                                format!("Usage: set {} <value>", raw_key).yellow()
                            );
                        } else {
                            // Everything else goes through the setter shared with
                            // `setg` — alias folding, the reserved-`__` guard, port
                            // validation, framework-key checking and the `verbose`
                            // re-sync live there so the two spellings cannot drift.
                            apply_global_option(ctx, raw_key, raw_val).await;
                        }
                    } else {
                        // Bare "set" or "set <something>" without a value
                        let bare = rest_ref.trim();
                        if bare.is_empty() {
                            crate::mprintln!("{}", "Usage: set <key> <value>".yellow());
                            crate::mprintln!(
                                "{}",
                                "  set target <ip/cidr/file>  — Set target".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set port <1-65535>         — Set target port".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set source_port <val>      — Set source port (0=clear)".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set concurrency <N>        — Max concurrent tasks".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set timeout <secs>         — Per-module timeout".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set threads <N>            — Alias for concurrency".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set wordlist <path>        — Default wordlist".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set verbose y/n            — Verbose output".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  set config <file|clear>    — Ephemeral TOML run config profile"
                                    .dimmed()
                            );
                            crate::mprintln!();
                            crate::mprintln!("{}", "Metasploit aliases:".dimmed());
                            crate::mprintln!(
                                "{}",
                                "  RHOST/RHOSTS → target, RPORT → port".dimmed()
                            );
                            crate::mprintln!(
                                "{}",
                                "  LPORT → source_port, THREADS → concurrency".dimmed()
                            );
                        } else if bare == "target" || bare == "t" {
                            crate::mprintln!("{}", "Usage: set target <ip/cidr/file>".yellow());
                        } else if bare == "subnet" || bare == "sn" {
                            // Same routing as the valued form above: the subnet
                            // usage text, not the generic one.
                            handle_set_subnet("").await;
                        } else {
                            crate::mprintln!("{}", format!("Usage: set {} <value>", bare).yellow());
                        }
                    }
                }
                "set_target" => {
                    handle_set_target(&rest).await;
                }
                "set_subnet" => {
                    // Shortcut forms: "subnet <val>", "sn <val>" arrive here with
                    // `cmd` already the shortcut; the long forms ("set subnet <val>",
                    // "set sn <val>") arrive with the key still in `rest`. Both go
                    // through the shared helper so a documented long form cannot
                    // diverge from its shortcut.
                    let raw_value = if cmd == "subnet" || cmd == "sn" {
                        rest.to_string()
                    } else if let Some(val) = rest.strip_prefix("subnet ") {
                        val.to_string()
                    } else if let Some(val) = rest.strip_prefix("sn ") {
                        val.to_string()
                    } else {
                        // Neither documented spelling — show the usage rather
                        // than silently treating it as "no value".
                        handle_set_subnet("").await;
                        return false;
                    };
                    handle_set_subnet(&raw_value).await;
                }

                // ═══════════════════════════════════════════════
                // INFO command (Feature 1)
                // ═══════════════════════════════════════════════
                "info" => {
                    let module_path = if !rest.is_empty() {
                        Some(rest.clone())
                    } else {
                        ctx.current_module.clone()
                    };

                    if let Some(ref path) = module_path {
                        if let Some(info) = commands::module_info(path) {
                            crate::module_info::display_module_info(path, &info);
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("No metadata available for '{}'.", path).dimmed()
                            );
                            crate::mprintln!("{}", "Modules can provide metadata by adding a pub fn info() -> ModuleInfo function.".dimmed());
                        }
                    } else {
                        crate::mprintln!("{}", "No module selected. Use 'info <module_path>' or select a module first.".yellow());
                    }
                }

                // ═══════════════════════════════════════════════
                // GLOBAL OPTIONS (Feature 2)
                // ═══════════════════════════════════════════════
                "setg" => {
                    let rest_normalized = normalize_option_alias(&rest);
                    if let Some((key, value)) = rest_normalized.split_once(char::is_whitespace) {
                        // Fold the key's case for the same reason `set` does:
                        // every command here is documented as case-insensitive,
                        // and an unfolded key falls through to the generic
                        // branch and stores an orphan option with a green
                        // success message.
                        let key = key.trim().to_ascii_lowercase();
                        let key = key.as_str();
                        let value = value.trim();
                        if key.is_empty() || value.is_empty() {
                            crate::mprintln!("{}", "Usage: setg <key> <value>".yellow());
                        } else if key == "target" {
                            handle_set_target(value).await;
                        } else if key == "subnet" || key == "sn" {
                            // `set subnet` and `setg subnet` are documented as
                            // interchangeable; without this, `setg` fell through
                            // to the generic branch and stored an orphan option
                            // while the target never changed — the shell looked
                            // like it succeeded and the target never changed.
                            handle_set_subnet(value).await;
                        } else {
                            // Same canonical setter `set` uses: it owns the
                            // reserved-`__` rejection, the framework-key
                            // check, the port rules and the `verbose` re-sync
                            // (this arm used to carry a private copy of all
                            // four).
                            apply_global_option(ctx, key, value).await;
                        }
                    } else {
                        crate::mprintln!("{}", "Usage: setg <key> <value>".yellow());
                        crate::mprintln!("{}", "  Example: setg port 8080".dimmed());
                    }
                }
                "unsetg" => {
                    let key = rest.trim();
                    let key = match key.to_uppercase().as_str() {
                        "RPORT" => "port",
                        "LPORT" => "source_port",
                        "THREADS" => "concurrency",
                        _ => key,
                    };
                    if key.is_empty() {
                        crate::mprintln!("{}", "Usage: unsetg <key>".yellow());
                    } else if crate::tenant::resolve().global_options().unset(key).await {
                        crate::mprintln!("{}", format!("Unset global option '{}'", key).green());
                        if key.eq_ignore_ascii_case("verbose") {
                            sync_verbose_from_global(ctx).await;
                        }
                    } else {
                        crate::mprintln!(
                            "{}",
                            format!("Global option '{}' was not set.", key).dimmed()
                        );
                    }
                }
                "show_options" => {
                    display_all_options(&ctx).await;
                }
                "desktop" => {
                    // Desktop-environment integration: report what was
                    // detected, and let the operator send a test
                    // notification to confirm the daemon is reachable.
                    let arg = rest.trim();
                    if arg == "notify" || arg.starts_with("notify ") {
                        let message = arg
                            .strip_prefix("notify")
                            .map(str::trim)
                            .filter(|m| !m.is_empty())
                            .unwrap_or("RustSploit notification test");
                        match crate::desktop::notify(
                            "RustSploit",
                            message,
                            crate::desktop::Urgency::Normal,
                        )
                        .await
                        {
                            Ok(()) => crate::mprintln!("{}", "[+] Notification sent.".green()),
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Notification failed: {}", e).red()
                                )
                            }
                        }
                    } else {
                        let description = crate::desktop::describe().await;
                        for line in description.lines() {
                            crate::mprintln!("  {}", line);
                        }
                        crate::mprintln!();
                        crate::mprintln!(
                            "{}",
                            "  `desktop notify <message>` sends a test notification.".dimmed()
                        );
                    }
                }
                "load_profile" => {
                    let path = rest.trim();
                    if path.is_empty() {
                        crate::mprintln!("{}", "Usage: load_profile <path>".yellow());
                    } else {
                        match crate::profiles::apply_profile(std::path::Path::new(path)).await {
                            Ok(contents) => {
                                let n = contents.options.len();
                                crate::mprintln!(
                                    "{}",
                                    format!("Loaded {} option(s) from '{}'", n, path).green()
                                );
                                // A profile can carry `verbose`: re-sync the live
                                // shell flag from the option the profile just wrote
                                // (the same helper `set`/`unsetg` use) so the
                                // restored verbosity actually takes effect.
                                sync_verbose_from_global(ctx).await;
                                // Restore the target first so a prompt that
                                // follows sees it, then the module.
                                if let Some(target) = contents.target.as_deref() {
                                    handle_set_target(target).await;
                                }
                                match contents.module.as_deref() {
                                    Some(module) => match sanitize_module_path(module) {
                                        Some(safe) => {
                                            // Validate it really exists before
                                            // selecting it: a profile naming a
                                            // module that was removed (or never
                                            // compiled in) used to be "restored"
                                            // with a green line, and the next
                                            // `run` failed with "no module
                                            // selected"-style confusion.
                                            if utils::module_exists(&safe) {
                                                ctx.current_module = Some(safe.clone());
                                                crate::mprintln!(
                                                    "{}",
                                                    format!("Module '{}' restored.", safe).green()
                                                );
                                            } else if let Some(canonical) =
                                                crate::commands::resolve_full_path(&safe)
                                            {
                                                ctx.current_module = Some(canonical.clone());
                                                crate::mprintln!(
                                                    "{}",
                                                    format!(
                                                        "Module '{}' restored (resolved from '{}').",
                                                        canonical, safe
                                                    )
                                                    .green()
                                                );
                                            } else {
                                                ctx.current_module = None;
                                                crate::mprintln!(
                                                    "{}",
                                                    format!(
                                                        "[!] Profile module '{}' does not exist in this build — nothing restored.",
                                                        safe
                                                    )
                                                    .red()
                                                );
                                                if let Some(suggestion) =
                                                    crate::commands::suggest_module(&safe)
                                                {
                                                    crate::mprintln!(
                                                        "{}",
                                                        format!("  Did you mean: {}?", suggestion)
                                                            .yellow()
                                                    );
                                                }
                                            }
                                        }
                                        None => crate::mprintln!(
                                            "{}",
                                            format!(
                                                "[!] Profile module '{}' is not a valid module path.",
                                                module
                                            )
                                            .red()
                                        ),
                                    },
                                    None => {}
                                }
                            }
                            Err(e) => crate::mprintln!(
                                "{}",
                                format!("[!] Load profile '{}' failed: {}", path, e).red()
                            ),
                        }
                    }
                }
                "save_profile" => {
                    let path = rest.trim();
                    if path.is_empty() {
                        crate::mprintln!("{}", "Usage: save_profile <path>".yellow());
                    } else {
                        // The profile records the full session state — the
                        // selected module and the target as well as the global
                        // options — because that is what the command palette
                        // and `help save_profile` promise.
                        // Bind both to locals so the borrow in `SaveProfileState`
                        // cannot dangle past the temporaries.
                        let target_str = config::GLOBAL_CONFIG.get_target();
                        let state = crate::profiles::SaveProfileState {
                            module: ctx.current_module.as_deref(),
                            target: target_str.as_deref(),
                        };
                        match crate::profiles::save_profile(std::path::Path::new(path), &state)
                            .await
                        {
                            Ok(_) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("Saved profile to '{}'", path).green()
                                );
                                crate::mprintln!(
                                    "{}",
                                    "    (module, target and all global options)".dimmed()
                                );
                            }
                            Err(e) => crate::mprintln!(
                                "{}",
                                format!("[!] Save profile '{}' failed: {}", path, e).red()
                            ),
                        }
                    }
                }
                "db_import" => {
                    let path = rest.trim();
                    if path.is_empty() {
                        crate::mprintln!("{}", "Usage: db_import <nmap_xml_path>".yellow());
                    } else {
                        match crate::nmap_import::import_nmap_xml(std::path::Path::new(path)).await
                        {
                            Ok((hosts, services)) => crate::mprintln!(
                                "{}",
                                format!(
                                    "Imported {} hosts and {} services from '{}'",
                                    hosts, services, path
                                )
                                .green()
                            ),
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Import '{}' failed: {}", path, e).red()
                                )
                            }
                        }
                    }
                }

                // ═══════════════════════════════════════════════
                // CREDENTIALS (Feature 3)
                // ═══════════════════════════════════════════════
                "creds" => {
                    let scope = crate::tenant::resolve();
                    let cred_store = scope.cred_store();
                    if rest.is_empty() {
                        cred_store.display().await;
                    } else if rest == "add" {
                        // Interactive cred add
                        let host = match utils::prompt_required("Host").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let port_str = match utils::prompt_default("Port", "0").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let port: u16 = match port_str.parse() {
                            Ok(p) => p,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!(
                                        "[!] Invalid port '{}' (must be 0-65535): {e}",
                                        port_str
                                    )
                                    .red()
                                );
                                return false;
                            }
                        };
                        let service = match utils::prompt_default("Service", "unknown").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let username = match utils::prompt_required("Username").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let secret = match utils::prompt_required("Password/Hash/Key").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let ctype = match utils::prompt_default(
                            "Type (password/hash/key/token)",
                            "password",
                        )
                        .await
                        {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let cred_type = match ctype.as_str() {
                            "hash" => crate::cred_store::CredType::Hash,
                            "key" => crate::cred_store::CredType::Key,
                            "token" => crate::cred_store::CredType::Token,
                            _ => crate::cred_store::CredType::Password,
                        };
                        match cred_store
                            .add(crate::cred_store::NewCred {
                                host: &host,
                                port,
                                service: &service,
                                username: &username,
                                secret: &secret,
                                cred_type,
                                source_module: "manual",
                            })
                            .await
                        {
                            Some(id) => crate::mprintln!(
                                "{}",
                                format!("[+] Credential stored (ID: {})", id).green()
                            ),
                            None => crate::mprintln!(
                                "{}",
                                "[!] Failed to store credential (validation failure)".red()
                            ),
                        }
                    } else if let Some(query) = rest.strip_prefix("search ") {
                        let results = cred_store.search(query.trim()).await;
                        cred_store.display_results(&results);
                    } else if let Some(id) = rest.strip_prefix("delete ") {
                        if cred_store.delete(id.trim()).await {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Credential '{}' deleted.", id.trim()).green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("[-] Credential '{}' not found.", id.trim()).red()
                            );
                        }
                    } else if let Some(id) = rest.strip_prefix("invalidate ") {
                        if cred_store.set_valid(id.trim(), false).await {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Credential '{}' marked invalid.", id.trim()).green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("[-] Credential '{}' not found.", id.trim()).red()
                            );
                        }
                    } else if let Some(id) = rest.strip_prefix("validate ") {
                        if cred_store.set_valid(id.trim(), true).await {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Credential '{}' marked valid.", id.trim()).green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("[-] Credential '{}' not found.", id.trim()).red()
                            );
                        }
                    } else if rest == "clear" {
                        if cred_store.clear().await {
                            crate::mprintln!("{}", "[+] All credentials cleared.".green());
                        } else {
                            crate::mprintln!(
                                "{}",
                                "[!] Failed to clear credentials (rolled back).".red()
                            );
                        }
                    } else {
                        crate::mprintln!("{}", "Usage: creds [add|search <query>|delete <id>|invalidate <id>|validate <id>|clear]".yellow());
                    }
                }

                // ═══════════════════════════════════════════════
                // SPOOL (Feature 4)
                // ═══════════════════════════════════════════════
                "spool" => {
                    if rest.is_empty() {
                        crate::spool::display_status();
                    } else if rest == "off" {
                        if let Some(name) = crate::spool::SPOOL.stop() {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Spool stopped. Output saved to '{}'", name).green()
                            );
                        } else {
                            crate::mprintln!("{}", "Spool was not active.".dimmed());
                        }
                    } else {
                        match crate::utils::sanitize::validate_safe_file_path(&rest) {
                            Ok(safe_path) => match crate::spool::SPOOL.start(&safe_path, None) {
                                Ok(()) => crate::mprintln!(
                                    "{}",
                                    format!("[+] Spooling output to '{}'", safe_path).green()
                                ),
                                Err(e) => crate::mprintln!(
                                    "{}",
                                    format!("[!] Failed to start spool: {}", e).red()
                                ),
                            },
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Invalid spool path: {}", e).red()
                                )
                            }
                        }
                    }
                }

                // ═══════════════════════════════════════════════
                // RESOURCE SCRIPTS (Feature 5)
                // ═══════════════════════════════════════════════
                "resource" => {
                    if rest.is_empty() {
                        crate::mprintln!("{}", "Usage: resource <script_file>".yellow());
                    } else {
                        let depth = ctx.resource_depth;
                        ctx.resource_depth += 1;
                        let outcome = execute_resource_file_inner(ctx, &rest, depth).await;
                        // Restore the depth on every path so an `exit` inside a
                        // nested script cannot leave the counter inflated.
                        ctx.resource_depth = depth;
                        match outcome {
                            Ok(ScriptOutcome::Completed) => {}
                            // The script asked for a shell exit: propagate it up
                            // so the shell actually quits instead of dropping
                            // back to the prompt.
                            Ok(ScriptOutcome::Quit) => return true,
                            Err(e) => {
                                crate::meprintln!("[!] Resource script failed: {:#}", e);
                            }
                        }
                    }
                }
                "history" => {
                    // Show the command history, newest first, and include THIS
                    // session: rustyline only writes its history file on exit,
                    // so reading the file alone hid every command typed today.
                    let all = ctx.full_history().await;
                    if all.is_empty() {
                        crate::mprintln!("{}", "No history yet.".dimmed());
                    } else {
                        let shown = all.len().min(MAX_HISTORY_SHOWN);
                        for (idx, line) in all.iter().take(shown).enumerate() {
                            crate::mprintln!(
                                "{}",
                                format!("{:>5}  {}", all.len() - idx, line).dimmed()
                            );
                        }
                        if all.len() > shown {
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "  … {} earlier entries (use `makerc` to export)",
                                    all.len() - shown
                                )
                                .dimmed()
                            );
                        }
                    }
                }
                "makerc" => {
                    if rest.is_empty() {
                        crate::mprintln!("{}", "Usage: makerc <output_file>".yellow());
                    } else {
                        match crate::utils::sanitize::validate_safe_file_path(&rest) {
                            Ok(safe_path) => {
                                // Write the LIVE session plus the persisted file,
                                // and expand `&`/`;` chains into one command per
                                // line: `resource` replays every line through
                                // `execute_single_command`, which does NOT re-split
                                // on the chain separators. A chained history line
                                // used to replay as ONE bogus command and the rest
                                // of the chain was silently lost. The split is the
                                // quote-aware one, so a quoted `&`/`;` inside a
                                // value is not turned into two lines.
                                let mut script = String::from(
                                    "# Created by makerc — replay with `resource <this file>`\n",
                                );
                                let mut count = 0usize;
                                // The in-progress `makerc <file>` was recorded in
                                // the session history BEFORE this arm ran, so it
                                // would be emitted into the rc and replaying the
                                // rc re-writes the file (each pass shrinking the
                                // history it writes). Exclude the command being run
                                // now and every `makerc` line.
                                let this_command = cmd_input.trim();
                                // Iterate oldest-first (`full_history` returns newest-first)
                                // so replaying the generated `.rc` executes `use`/`set`
                                // BEFORE `run`.
                                for cmd in ctx.full_history().await.into_iter().rev() {
                                    let cmd = cmd.trim();
                                    if cmd.is_empty() || cmd == this_command {
                                        continue;
                                    }
                                    let head = cmd
                                        .split_once(char::is_whitespace)
                                        .map(|(w, _)| w)
                                        .unwrap_or(cmd);
                                    if head.eq_ignore_ascii_case("makerc") {
                                        continue;
                                    }
                                    for seg in split_chain_segments(cmd) {
                                        script.push_str(seg);
                                        script.push('\n');
                                        count += 1;
                                    }
                                }
                                if count == 0 {
                                    crate::mprintln!("{}", "[!] No history to write.".yellow());
                                } else {
                                    match crate::utils::persistence::atomic_write(
                                        std::path::Path::new(&safe_path),
                                        script.as_bytes(),
                                    )
                                    .await
                                    {
                                        Ok(_) => crate::mprintln!(
                                            "{}",
                                            format!(
                                                "[+] {} command(s) saved to '{}'",
                                                count, safe_path
                                            )
                                            .green()
                                        ),
                                        Err(e) => crate::mprintln!(
                                            "{}",
                                            format!("[!] Failed to write: {}", e).red()
                                        ),
                                    }
                                }
                            }
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Invalid output path: {}", e).red()
                                )
                            }
                        }
                    }
                }

                // ═══════════════════════════════════════════════
                // HOSTS / SERVICES / WORKSPACE (Feature 7)
                // ═══════════════════════════════════════════════
                "devices" => {
                    // The Bluetooth side of `hosts`: everything every
                    // scanner has ever put in the persistent inventory.
                    // With an argument it filters; bare it arrow-picks and
                    // writes `setg target_mac` for the next module — the
                    // scan→exploit handoff that used to be a copy-paste.
                    #[cfg(feature = "bluetooth")]
                    {
                        let filter = rest.trim().to_ascii_lowercase();
                        match crate::bluetooth::inventory::load() {
                            Ok(entries) if !entries.is_empty() => {
                                let mut macs: Vec<String> = entries
                                    .keys()
                                    .filter(|m| {
                                        filter.is_empty()
                                            || m.to_lowercase().contains(&filter)
                                            || entries
                                                .get(*m)
                                                .map(|e| e.name.to_lowercase().contains(&filter))
                                                .unwrap_or(false)
                                    })
                                    .cloned()
                                    .collect();
                                macs.sort();
                                if macs.is_empty() {
                                    crate::mprintln!(
                                        "{}",
                                        format!("No devices in the inventory match '{}'.", rest)
                                            .yellow()
                                    );
                                } else {
                                    let labels: Vec<String> = macs
                                        .iter()
                                        .map(|mac| {
                                            let entry = entries.get(mac);
                                            let name = entry
                                                .map(|e| e.name.clone())
                                                .filter(|n| !n.is_empty())
                                                .unwrap_or_else(|| "(unknown)".to_string());
                                            let kind = match entry {
                                                Some(e) => match (e.le, e.classic) {
                                                    (true, false) => "LE",
                                                    (false, true) => "classic",
                                                    (true, true) => "LE+classic",
                                                    _ => "?",
                                                },
                                                None => "?",
                                            };
                                            let attempted = entry
                                                .map(|e| e.attacks_attempted.len())
                                                .unwrap_or(0);
                                            format!(
                                                "{}  {:<24} {:>10}  {} attack(s) run",
                                                mac, name, format!("[{}]", kind), attempted
                                            )
                                        })
                                        .collect();
                                    for label in &labels {
                                        crate::mprintln!("  {}", label);
                                    }
                                    crate::mprintln!(
                                        "{}",
                                        format!("Total: {} device(s) in inventory", macs.len())
                                            .dimmed()
                                    );
                                    if ctx.allow_picker && utils::picker::picker_available() {
                                        if let Some(idx) = utils::picker::pick_async(
                                            "Pick a device for `run` (sets target_mac), Esc to skip",
                                            &labels,
                                        )
                                        .await
                                            && let Some(mac) = macs.get(idx)
                                        {
                                            apply_global_option(ctx, "target_mac", mac).await;
                                            crate::mprintln!(
                                                "{}",
                                                format!(
                                                    "[*] target_mac = {} — radio modules now attack this device",
                                                    mac
                                                )
                                                .cyan()
                                            );
                                        }
                                    } else {
                                        crate::mprintln!(
                                            "{}",
                                            "  Set one with: setg target_mac <MAC>".dimmed()
                                        );
                                    }
                                }
                            }
                            Ok(_) => crate::mprintln!(
                                "{}",
                                "Bluetooth inventory is empty — run scanners/bluetooth/ble_scan or classic_scan first."
                                    .yellow()
                            ),
                            Err(e) => crate::meprintln!(
                                "[!] Failed to read the Bluetooth inventory: {}",
                                e
                            ),
                        }
                    }
                    #[cfg(not(feature = "bluetooth"))]
                    {
                        drop(rest);
                        crate::mprintln!(
                            "{}",
                            "This build has no `bluetooth` feature — rebuild with `--features bluetooth` (default) for device inventory."
                                .yellow()
                        );
                    }
                }
                "hosts" => {
                    if rest.is_empty() {
                        let stores = crate::tenant::resolve();
                        stores.workspace().display_hosts().await;
                    } else if let Some(ip) = rest.strip_prefix("add ") {
                        let ip = ip.trim();
                        if ip.is_empty() {
                            crate::mprintln!("{}", "Usage: hosts add <ip>".yellow());
                        } else if let Err(e) = sanitize_target(ip) {
                            crate::mprintln!("{}", format!("[!] Invalid host: {}", e).red());
                        } else if crate::tenant::resolve()
                            .workspace()
                            .add_host(ip, None, None)
                            .await
                        {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Host '{}' added to workspace.", ip).green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("[!] Failed to add '{}': not a valid IP or hostname.", ip)
                                    .red()
                            );
                        }
                    } else if let Some(ip) = rest.strip_prefix("delete ") {
                        let ip = ip.trim();
                        if ip.is_empty() {
                            crate::mprintln!("{}", "Usage: hosts delete <ip>".yellow());
                        } else if crate::tenant::resolve().workspace().delete_host(ip).await {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Host '{}' and its services removed.", ip).green()
                            );
                        } else {
                            crate::mprintln!("{}", format!("[-] Host '{}' not found.", ip).red());
                        }
                    } else if rest == "clear" {
                        if let Err(e) = crate::tenant::resolve().workspace().clear_hosts().await {
                            crate::mprintln!(
                                "{}",
                                format!("[!] Failed to clear hosts (rolled back): {}", e).red()
                            );
                        } else {
                            crate::mprintln!("{}", "[+] All hosts and services cleared.".green());
                        }
                    } else {
                        crate::mprintln!(
                            "{}",
                            "Usage: hosts [add <ip>|delete <ip>|clear]".yellow()
                        );
                    }
                }
                "services" => {
                    if rest.is_empty() {
                        crate::tenant::resolve()
                            .workspace()
                            .display_services()
                            .await;
                    } else if rest == "add" || rest.starts_with("add ") {
                        // Both forms reach the same prompts: the documented
                        // one-shot `services add <host> <port> <service>`
                        // pre-fills them, a bare `add` asks for each value.
                        // Positional forms, both reaching the same prompts:
                        //   services add <host> <port> <service>            (3)
                        //   services add <host> <port> <proto> <service>     (4)
                        // A bare `add` supplies none of them and asks for each.
                        // `services delete` documents <host> <port> [protocol],
                        // so accept both arities rather than guessing by count.
                        let pre: Vec<&str> = match rest.strip_prefix("add") {
                            Some(args) => args.split_whitespace().collect(),
                            // `rest == "add"` has no separator, so there are no
                            // arguments at all.
                            None => Vec::new(),
                        };
                        // When any positional argument is supplied the command
                        // is one-shot: the remaining fields take their defaults
                        // instead of blocking on prompts, so a scripted
                        // `services add h p s` never stalls waiting on stdin.
                        let one_shot = !pre.is_empty();
                        let (host_pre, port_pre, proto_pre, svc_pre) = match pre.as_slice() {
                            [] => (None, None, None, None),
                            [h] => (Some(*h), None, None, None),
                            [h, p] => (Some(*h), Some(*p), None, None),
                            [h, p, s] => (Some(*h), Some(*p), None, Some(*s)),
                            [h, p, proto, s, ..] => (Some(*h), Some(*p), Some(*proto), Some(*s)),
                        };
                        if one_shot
                            && (host_pre.is_none() || port_pre.is_none() || svc_pre.is_none())
                        {
                            let mut missing: Vec<&str> = Vec::new();
                            if host_pre.is_none() {
                                missing.push("<host>");
                            }
                            if port_pre.is_none() {
                                missing.push("<port>");
                            }
                            if svc_pre.is_none() {
                                missing.push("<service>");
                            }
                            crate::mprintln!(
                                "{}",
                                format!("[!] services add: missing {}", missing.join(", ")).red()
                            );
                            crate::mprintln!(
                                "{}",
                                "Usage: services add <host> <port> [protocol] <service>".yellow()
                            );
                            return false;
                        }
                        let host = match utils::prompt_required_or("Host IP", host_pre).await {
                            Ok(v) => v,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] services add aborted: {}", e).red()
                                );
                                return false;
                            }
                        };
                        if let Err(e) = sanitize_target(&host) {
                            crate::mprintln!("{}", format!("[!] Invalid host: {}", e).red());
                            return false;
                        }
                        let port_str = match utils::prompt_required_or("Port", port_pre).await {
                            Ok(v) => v,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] services add aborted: {}", e).red()
                                );
                                return false;
                            }
                        };
                        let port: u16 = match port_str.parse() {
                            Ok(p) if p > 0 => p,
                            _ => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Invalid port '{}'. Must be 1-65535.", port_str)
                                        .yellow()
                                );
                                return false;
                            }
                        };
                        let proto = if one_shot {
                            proto_pre.unwrap_or("tcp").to_string()
                        } else {
                            match utils::prompt_default("Protocol", "tcp").await {
                                Ok(v) => v,
                                Err(e) => {
                                    crate::mprintln!(
                                        "{}",
                                        format!("[!] services add aborted: {}", e).red()
                                    );
                                    return false;
                                }
                            }
                        };
                        let svc = match utils::prompt_required_or("Service name", svc_pre).await {
                            Ok(v) => v,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] services add aborted: {}", e).red()
                                );
                                return false;
                            }
                        };
                        let ver = if one_shot {
                            String::new()
                        } else {
                            match utils::prompt_default("Version", "").await {
                                Ok(v) => v,
                                Err(e) => {
                                    crate::mprintln!(
                                        "{}",
                                        format!("[!] services add aborted: {}", e).red()
                                    );
                                    return false;
                                }
                            }
                        };
                        let version = if ver.is_empty() {
                            None
                        } else {
                            Some(ver.as_str())
                        };
                        if let Err(e) = crate::tenant::resolve()
                            .workspace()
                            .add_service(&host, port, &proto, &svc, version)
                            .await
                        {
                            // `add_service` refuses an untracked host and
                            // reports a failed persist. Printing green over
                            // either one is how an operator ends up trusting a
                            // service that was never saved.
                            crate::mprintln!("{}", format!("[!] Service not added: {}", e).red());
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Service {}:{}/{} added.", host, port, svc).green()
                            );
                        }
                    } else if rest == "clear" {
                        if let Err(e) = crate::tenant::resolve().workspace().clear_services().await
                        {
                            crate::mprintln!(
                                "{}",
                                format!("[!] Failed to clear services (rolled back): {}", e).red()
                            );
                        } else {
                            crate::mprintln!("{}", "[+] All tracked services cleared.".green());
                        }
                    } else if let Some(args) = rest.strip_prefix("delete ") {
                        let parts: Vec<&str> = args.split_whitespace().collect();
                        if let (Some(&raw_host), Some(&raw_port)) = (parts.first(), parts.get(1)) {
                            let host = raw_host.trim();
                            // Optional protocol scopes the delete to e.g. just tcp/80;
                            // omit it to remove every protocol on the port.
                            let protocol = parts.get(2).map(|s| s.trim());
                            match raw_port.trim().parse::<u16>() {
                                Ok(port) if port > 0 => {
                                    if crate::tenant::resolve()
                                        .workspace()
                                        .delete_service(host, port, protocol)
                                        .await
                                    {
                                        crate::mprintln!(
                                            "{}",
                                            format!("[+] Service {}:{} removed.", host, port)
                                                .green()
                                        );
                                    } else {
                                        crate::mprintln!(
                                            "{}",
                                            format!("[-] Service {}:{} not found.", host, port)
                                                .red()
                                        );
                                    }
                                }
                                _ => crate::mprintln!("{}", "Invalid port number.".yellow()),
                            }
                        } else {
                            crate::mprintln!(
                                "{}",
                                "Usage: services delete <host> <port> [protocol]".yellow()
                            );
                        }
                    } else {
                        crate::mprintln!(
                            "{}",
                            "Usage: services [add|delete <host> <port> [protocol]]".yellow()
                        );
                    }
                }
                "notes" => {
                    if let Some((ip, note)) = rest.split_once(char::is_whitespace) {
                        let ip = ip.trim();
                        let note = note.trim();
                        if ip.is_empty() || note.is_empty() {
                            crate::mprintln!("{}", "Usage: notes <ip> <note text>".yellow());
                        } else if crate::tenant::resolve()
                            .workspace()
                            .add_note(ip, note)
                            .await
                        {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Note added to host '{}'.", ip).green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "[-] Host '{}' not found. Add it first with 'hosts add {}'.",
                                    ip, ip
                                )
                                .red()
                            );
                        }
                    } else {
                        crate::mprintln!("{}", "Usage: notes <ip> <note text>".yellow());
                    }
                }
                "sessions" => {
                    // Require a true word boundary: `sessions start` or
                    // `sessions start <port>` only (`sessions start8080` and
                    // `sessions startup` are rejected).
                    let start_arg = if rest == "start" {
                        Some("")
                    } else {
                        rest.strip_prefix("start ")
                    };
                    if let Some(port_str) = start_arg {
                        let port_str = port_str.trim();
                        let port: u16 = match port_str.parse::<u16>() {
                            Ok(p) if p > 0 => p,
                            // An empty argument means "use the default" — that is
                            // the documented `sessions start` form. Anything else
                            // was a typo, and binding 4444 over it silently is how
                            // an operator ends up listening on a port they did not
                            // choose (and the old message named the wrong port).
                            _ if port_str.is_empty() => 4444,
                            _ => {
                                crate::mprintln!(
                                    "{}",
                                    format!(
                                        "[!] Invalid port '{}'. Usage: sessions start <port> (1-65535).",
                                        port_str
                                    )
                                    .red()
                                );
                                return false;
                            }
                        };
                        match crate::sessions::start_tcp_listener(&format!("0.0.0.0:{}", port))
                            .await
                        {
                            Ok(p) => crate::mprintln!(
                                "{}",
                                format!(
                                    "[+] TCP listener started on port {} (actual: {})",
                                    port, p
                                )
                                .green()
                            ),
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Failed to start listener: {}", e).red()
                                )
                            }
                        }
                    } else {
                        let sessions = crate::sessions::list_sessions().await;
                        if sessions.is_empty() {
                            crate::mprintln!(
                                "{}",
                                "No active sessions. Use 'sessions start <port>' to begin."
                                    .dimmed()
                            );
                        } else {
                            for s in &sessions {
                                crate::mprintln!(
                                    "  {}  {}  {}:{}  {}  {} ({})",
                                    s.id,
                                    s.session_type,
                                    s.target,
                                    s.port,
                                    s.info,
                                    s.connected_at.format("%H:%M:%S"),
                                    s.last_active.format("%H:%M:%S"),
                                );
                            }
                        }
                    }
                }
                "socks" => {
                    let sessions = crate::tenant::resolve().socks_proxy().list().await;
                    if sessions.is_empty() {
                        crate::mprintln!(
                            "{}",
                            "No SOCKS sessions registered. Use 'sessions' first.".dimmed()
                        );
                    } else {
                        for s in &sessions {
                            crate::mprintln!(
                                "  {} -> {}:{}",
                                s.id,
                                s.target,
                                s.stream.lock().await.is_some()
                            );
                        }
                    }
                }
                "workspace" => {
                    let ws_scope = crate::tenant::resolve();
                    let workspace = ws_scope.workspace();
                    if rest.is_empty() {
                        let current = workspace.current_name().await;
                        let workspaces = workspace.list_workspaces().await;
                        crate::mprintln!();
                        crate::mprintln!("{}", "Workspaces:".bold().underline());
                        for ws in &workspaces {
                            if *ws == current {
                                crate::mprintln!("  {} {}", "*".green().bold(), ws.green().bold());
                            } else {
                                crate::mprintln!("    {}", ws);
                            }
                        }
                        crate::mprintln!();
                    } else {
                        let name = rest.trim();
                        if name.is_empty() || name.len() > 64 {
                            crate::mprintln!("{}", "Workspace name must be 1-64 characters.".red());
                        } else if name
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                        {
                            if let Err(e) = workspace.switch(name).await {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Failed to switch to workspace '{}': {}", name, e)
                                        .red()
                                );
                            } else {
                                crate::mprintln!(
                                    "{}",
                                    format!("[+] Switched to workspace '{}'", name).green()
                                );
                                if ctx.current_module.is_some()
                                    || config::GLOBAL_CONFIG.has_target()
                                {
                                    crate::mprintln!("{}", "[*] Note: current module and target are preserved from previous workspace".yellow());
                                }
                            }
                        } else {
                            crate::mprintln!(
                                "{}",
                                "Workspace name must be ASCII alphanumeric (with _ and -).".red()
                            );
                        }
                    }
                }

                // ═══════════════════════════════════════════════
                // LOOT (Feature 8)
                // ═══════════════════════════════════════════════
                "loot" => {
                    if rest.is_empty() {
                        crate::tenant::resolve().loot_store().display().await;
                    } else if let Some(path) = rest.strip_prefix("add ") {
                        // `loot add <path>` captures a file that is already on
                        // disk. The old arm only handled a bare `add`, so this
                        // documented form printed its usage message instead.
                        let path = path.trim();
                        if path.is_empty() {
                            crate::mprintln!("{}", "Usage: loot add <path>".yellow());
                            return false;
                        }
                        // Validate the file BEFORE the three prompts and before
                        // reading it whole: a missing/oversized file used to be
                        // discovered only after the operator answered host,
                        // type and description (and a huge file was slurped
                        // into memory unchecked).
                        match tokio::fs::metadata(path).await {
                            Ok(meta) if !meta.is_file() => {
                                crate::meprintln!(
                                    "[!] '{}' is not a regular file — loot add aborted.",
                                    path
                                );
                                return false;
                            }
                            Ok(meta) => {
                                const MAX_LOOT_FILE_BYTES: u64 = 64 * 1024 * 1024;
                                if meta.len() > MAX_LOOT_FILE_BYTES {
                                    crate::meprintln!(
                                        "[!] '{}' is {} bytes — exceeds the {}-byte loot cap; aborted before prompting.",
                                        path,
                                        meta.len(),
                                        MAX_LOOT_FILE_BYTES
                                    );
                                    return false;
                                }
                            }
                            Err(e) => {
                                crate::meprintln!(
                                    "[!] Cannot stat '{}': {} — loot add aborted (no prompts asked).",
                                    path,
                                    e
                                );
                                return false;
                            }
                        }
                        // Prompt for host (defaulting to active target or "local",
                        // because `LootStore::add` requires a non-empty host),
                        // type, and description.
                        let default_host = config::GLOBAL_CONFIG
                            .get_target()
                            .filter(|t| !t.trim().is_empty())
                            .unwrap_or_else(|| "local".to_string());
                        let host = match utils::prompt_default("Host", &default_host).await {
                            Ok(v) => {
                                if v.trim().is_empty() {
                                    default_host
                                } else {
                                    v
                                }
                            }
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] loot add aborted: {}", e).red()
                                );
                                return false;
                            }
                        };
                        let ltype = match utils::prompt_default(
                            "Type (config/password_file/firmware/hash/other)",
                            "other",
                        )
                        .await
                        {
                            Ok(v) => v,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] loot add aborted: {}", e).red()
                                );
                                return false;
                            }
                        };
                        let file_name = std::path::Path::new(path)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| path.to_string());
                        let desc = match utils::prompt_default("Description", &file_name).await {
                            Ok(v) => v,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] loot add aborted: {}", e).red()
                                );
                                return false;
                            }
                        };
                        match tokio::fs::read(path).await {
                            Ok(bytes) => {
                                if let Some(id) = crate::tenant::resolve()
                                    .loot_store()
                                    .add(&host, &ltype, &desc, &bytes, path)
                                    .await
                                {
                                    crate::mprintln!(
                                        "{}",
                                        format!("[+] Loot stored from '{}' (ID: {})", path, id)
                                            .green()
                                    );
                                } else {
                                    crate::mprintln!(
                                        "{}",
                                        format!(
                                            "[!] Failed to store loot from '{}' (too large, store full, or invalid host)",
                                            path
                                        )
                                        .red()
                                    );
                                }
                            }
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Could not read '{}': {}", path, e).red()
                                );
                            }
                        }
                    } else if rest == "add" {
                        let host = match utils::prompt_required("Host").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let ltype = match utils::prompt_default(
                            "Type (config/password_file/firmware/hash/other)",
                            "other",
                        )
                        .await
                        {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let desc = match utils::prompt_required("Description").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        let data = match utils::prompt_required("Data/content").await {
                            Ok(v) => v,
                            Err(e) => {
                                // A failed prompt must not vanish: the old arm logged at debug only,
                                // so the operator saw the prompts stop with no explanation.
                                crate::meprintln!(
                                    "[!] Add aborted — could not read an answer: {:#}",
                                    e
                                );
                                tracing::debug!("prompt cancelled: {e}");
                                return false;
                            }
                        };
                        if let Some(id) = crate::tenant::resolve()
                            .loot_store()
                            .add_text(&host, &ltype, &desc, &data, "manual")
                            .await
                        {
                            crate::mprintln!("{}", format!("[+] Loot stored (ID: {})", id).green());
                        } else {
                            crate::mprintln!("{}", "[!] Failed to store loot.".red());
                        }
                    } else if let Some(query) = rest.strip_prefix("search ") {
                        let results = crate::tenant::resolve()
                            .loot_store()
                            .search(query.trim())
                            .await;
                        if results.is_empty() {
                            crate::mprintln!("{}", "No matching loot found.".dimmed());
                        } else {
                            for l in &results {
                                crate::mprintln!(
                                    "  [{}] {} ({}) from {} - {}",
                                    l.id.yellow(),
                                    l.loot_type,
                                    l.host.green(),
                                    l.source_module,
                                    l.description
                                );
                            }
                        }
                    } else if let Some(id) = rest.strip_prefix("delete ") {
                        let id = id.trim();
                        if id.is_empty() {
                            crate::mprintln!("{}", "Usage: loot delete <id>".yellow());
                        } else if crate::tenant::resolve().loot_store().delete(id).await {
                            crate::mprintln!("{}", format!("[+] Loot '{}' deleted.", id).green());
                        } else {
                            crate::mprintln!("{}", format!("[-] Loot '{}' not found.", id).red());
                        }
                    } else if rest == "clear" {
                        if crate::tenant::resolve().loot_store().clear().await {
                            crate::mprintln!("{}", "[+] All loot cleared.".green());
                        } else {
                            crate::mprintln!(
                                "{}",
                                "[!] Failed to clear all loot (see errors above).".red()
                            );
                        }
                    } else {
                        crate::mprintln!(
                            "{}",
                            "Usage: loot [add|search <query>|delete <id>|clear]".yellow()
                        );
                    }
                }

                // ═══════════════════════════════════════════════
                // EXPORT (Feature 9)
                // ═══════════════════════════════════════════════
                "export" => {
                    // Split on whitespace runs and require EXACTLY two tokens.
                    //
                    // Two defects fixed here:
                    //  * the format was matched case-sensitively, so
                    //    `export JSON recon.json` printed the usage banner after
                    //    the path had already validated — while every command in
                    //    this shell is documented as case-insensitive;
                    //  * `split_once(whitespace)` folded everything after the
                    //    FIRST space into the filename, so
                    //    `export json a.json b.json` silently created a file
                    //    literally named "a.json b.json".
                    match rest.split_whitespace().collect::<Vec<_>>().as_slice() {
                        [] => crate::mprintln!(
                            "{}",
                            "Usage: export <json|csv|summary|html|sarif> <filename>".yellow()
                        ),
                        [fmt, path] => {
                            let fmt = fmt.trim().to_ascii_lowercase();
                            let path = path.trim();
                            if let Err(e) = crate::export::validate_export_path(path) {
                                crate::mprintln!("{}", format!("[!] {}", e).red());
                            } else {
                                // Check the format BEFORE touching the filesystem
                                // so a bad format never follows a valid-looking
                                // path validation.
                                match fmt.as_str() {
                                    "json" => {
                                        if let Err(e) = crate::export::export_json(path).await {
                                            crate::mprintln!(
                                                "{}",
                                                format!("[!] Export failed: {}", e).red()
                                            );
                                        }
                                    }
                                    "csv" => {
                                        if let Err(e) = crate::export::export_csv(path).await {
                                            crate::mprintln!(
                                                "{}",
                                                format!("[!] Export failed: {}", e).red()
                                            );
                                        }
                                    }
                                    "summary" => {
                                        if let Err(e) = crate::export::export_summary(path).await {
                                            crate::mprintln!(
                                                "{}",
                                                format!("[!] Export failed: {}", e).red()
                                            );
                                        }
                                    }
                                    "html" => {
                                        if let Err(e) = crate::export::export_html(path).await {
                                            crate::mprintln!(
                                                "{}",
                                                format!("[!] Export failed: {}", e).red()
                                            );
                                        }
                                    }
                                    "sarif" => {
                                        if let Err(e) = crate::export::export_sarif(path).await {
                                            crate::mprintln!(
                                                "{}",
                                                format!("[!] Export failed: {}", e).red()
                                            );
                                        }
                                    }
                                    _ => crate::mprintln!(
                                        "{}",
                                        format!(
                                            "[!] Unknown export format '{}'. Usage: export <json|csv|summary|html|sarif> <filename>",
                                            fmt
                                        ).yellow()
                                    ),
                                }
                            }
                        }
                        _ => crate::mprintln!(
                            "{}",
                            "Usage: export <json|csv|summary|html|sarif> <filename> (exactly one filename)"
                                .yellow()
                        ),
                    }
                }

                // ═══════════════════════════════════════════════
                // JOBS (Feature 10)
                // ═══════════════════════════════════════════════
                "jobs" => {
                    // Tenant-scoped, like the other state commands in this
                    // shell: the process-global JOB_MANAGER is not visible to a
                    // job spawned inside a tenant scope.
                    let store = crate::tenant::resolve();
                    let manager = store.job_manager();
                    if rest.is_empty() {
                        manager.display();
                    } else if let Some(id_str) = rest.strip_prefix("-k ") {
                        if let Ok(id) = id_str.trim().parse::<u32>() {
                            // `kill` now refuses an already-finished job, so a
                            // green line here really means this job was live a
                            // moment ago.
                            if manager.kill(id) {
                                crate::mprintln!(
                                    "{}",
                                    format!("[+] Job {} cancelled.", id).green()
                                );
                            } else {
                                crate::mprintln!(
                                    "{}",
                                    format!("[-] Job {} not found, or already finished.", id).red()
                                );
                            }
                        } else {
                            crate::mprintln!("{}", "Usage: jobs -k <id>".yellow());
                        }
                    } else if rest.trim().eq_ignore_ascii_case("clean") {
                        let removed = manager.cleanup();
                        if removed == 0 {
                            crate::mprintln!("{}", "No finished jobs to clean.".dimmed());
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("[+] Removed {} finished job(s).", removed).green()
                            );
                        }
                    } else {
                        crate::mprintln!("{}", "Usage: jobs [-k <id>|clean]".yellow());
                    }
                }

                "sweeps" => {
                    // Accountability trail: the last N mass-sweep entries from
                    // the tenant's sweeps.log (start + finish, with host and
                    // finding counts). `sweeps clean` empties the log.
                    // `sweeps <count>` shows the last COUNT entries. A non-numeric argument
                    // used to fall back to a silent 20, so `sweeps 5e` or
                    // `sweeps all` looked like it had worked while quietly
                    // showing a default the operator never asked for. `clean`
                    // is the one non-numeric form and is matched explicitly.
                    let arg = rest.trim();
                    if arg.eq_ignore_ascii_case("clean") {
                        match crate::tenant::resolve().base_dir() {
                            Ok(base) => {
                                let path = base.join("sweeps.log");
                                match tokio::fs::remove_file(&path).await {
                                    Ok(()) => crate::mprintln!(
                                        "{}",
                                        format!("[+] Sweep log cleared ({}).", path.display())
                                            .green()
                                    ),
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                        crate::mprintln!("{}", "No sweep log to clear.".dimmed());
                                    }
                                    Err(e) => crate::meprintln!(
                                        "[!] Failed to remove sweep log '{}': {}",
                                        path.display(),
                                        e
                                    ),
                                }
                            }
                            Err(e) => crate::meprintln!("[!] Sweep log unavailable: {e:#}"),
                        }
                    } else {
                        // Bare `sweeps` keeps the historical default of 20.
                        let limit: usize = if arg.is_empty() {
                            20
                        } else {
                            match arg.parse::<usize>() {
                                Ok(n) => n.clamp(1, 1000),
                                Err(e) => {
                                    crate::mprintln!(
                                        "{}",
                                        format!(
                                            "[!] '{}' is not a sweep count (expected 1-1000): {}",
                                            arg, e
                                        )
                                        .yellow()
                                    );
                                    return false;
                                }
                            }
                        };
                        let entries = crate::utils::sweeplog::tail(limit).await;
                        if entries.is_empty() {
                            crate::mprintln!(
                                "{}",
                                "No mass scans recorded yet. Sweeps are logged when a module runs against a CIDR/file/multi/random target.".dimmed()
                            );
                        } else {
                            crate::mprintln!();
                            crate::mprintln!("{}", "Recent mass scans:".bold().underline());
                            crate::mprintln!();
                            for entry in &entries {
                                let elapsed = entry
                                    .get("elapsed_secs")
                                    .and_then(|v| v.as_f64())
                                    .map(|s| format!("{:.1}s", s))
                                    .unwrap_or_else(|| "-".to_string());
                                crate::mprintln!(
                                    "  {} {:<7} {:<32} hosts={:<8} findings={:<4} {}",
                                    entry.get("ts").and_then(|v| v.as_str()).unwrap_or("?"),
                                    entry.get("event").and_then(|v| v.as_str()).unwrap_or("?"),
                                    entry.get("module").and_then(|v| v.as_str()).unwrap_or("?"),
                                    entry
                                        .get("hosts_examined")
                                        .and_then(|v| v.as_u64())
                                        .unwrap_or(0),
                                    entry.get("findings").and_then(|v| v.as_u64()).unwrap_or(0),
                                    elapsed.dimmed()
                                );
                            }
                            crate::mprintln!();
                        }
                    }
                }

                // ═══════════════════════════════════════════════
                // RUN (with -j background support)
                // ═══════════════════════════════════════════════
                "run" => {
                    // Parse `run [-j|--job] [--config <file>] [<module>]`.
                    // Reject unknown extra arguments (e.g. `run -j 1.2.3.4`)
                    // instead of silently ignoring flags.
                    let parsed_run = match parse_run_args(&rest) {
                        Ok(p) => p,
                        Err(e) => {
                            crate::meprintln!("{}", format!("[!] {e}").red());
                            return false;
                        }
                    };
                    let background = parsed_run.background;

                    let config_source = parsed_run
                        .config_path
                        .as_deref()
                        .map(std::path::PathBuf::from)
                        .or_else(|| ctx.active_config.clone());
                    let loaded_run_cfg = match config_source {
                        Some(cfg_path) => match crate::profiles::load_run_config(
                            &cfg_path,
                            crate::config::ModuleConfig {
                                api_mode: background,
                                ..Default::default()
                            },
                        ) {
                            Ok((contents, mod_cfg)) => Some((cfg_path, contents, mod_cfg)),
                            Err(e) => {
                                crate::meprintln!(
                                    "{}",
                                    format!(
                                        "[!] Failed to load config profile '{}': {e:#}",
                                        cfg_path.display()
                                    )
                                    .red()
                                );
                                return false;
                            }
                        },
                        None => None,
                    };

                    let resolved_module: Option<String> = if let Some(ref explicit) =
                        parsed_run.module
                    {
                        match sanitize_module_path(explicit) {
                            Some(safe) => {
                                if utils::module_exists(&safe) {
                                    Some(safe)
                                } else if let Some(canonical) =
                                    crate::commands::resolve_full_path(&safe)
                                {
                                    Some(canonical)
                                } else {
                                    crate::meprintln!(
                                        "{}",
                                        format!("[!] Unknown module '{}'.", safe).red()
                                    );
                                    if let Some(suggestion) = crate::commands::suggest_module(&safe)
                                    {
                                        crate::meprintln!(
                                            "{}",
                                            format!("  Did you mean: {}?", suggestion).yellow()
                                        );
                                    }
                                    return false;
                                }
                            }
                            None => {
                                crate::meprintln!(
                                    "{}",
                                    "[!] Module path contains invalid characters.".red()
                                );
                                return false;
                            }
                        }
                    } else if let Some(ref selected) = ctx.current_module {
                        Some(selected.clone())
                    } else if let Some(raw_mod) = loaded_run_cfg
                        .as_ref()
                        .and_then(|(_, contents, _)| contents.module.as_deref())
                    {
                        match sanitize_module_path(raw_mod) {
                            Some(safe) => {
                                if utils::module_exists(&safe) {
                                    Some(safe)
                                } else if let Some(canonical) =
                                    crate::commands::resolve_full_path(&safe)
                                {
                                    Some(canonical)
                                } else {
                                    crate::meprintln!(
                                        "{}",
                                        format!("[!] Profile module '{}' does not exist.", safe)
                                            .red()
                                    );
                                    return false;
                                }
                            }
                            None => {
                                crate::meprintln!(
                                    "{}",
                                    format!(
                                        "[!] Profile module '{}' contains invalid characters.",
                                        raw_mod
                                    )
                                    .red()
                                );
                                return false;
                            }
                        }
                    } else {
                        None
                    };

                    if let Some(ref module_path) = resolved_module {
                        // What does a target *mean* for this module? A radio
                        // module addresses a Bluetooth device; a local-state
                        // module has no target at all; everything else
                        // attacks a network host.
                        let target_kind = crate::module::find(module_path)
                            .map(|m| m.capabilities().effective_target_kind())
                            .unwrap_or(crate::module::TargetKind::Network);

                        // Resolve the target for this run. If no explicit/global
                        // target is set and the config profile supplied `__target`,
                        // validate and use it for this run without mutating GLOBAL_CONFIG.
                        let profile_target = match loaded_run_cfg
                            .as_ref()
                            .and_then(|(_, contents, _)| contents.target.as_deref())
                        {
                            Some(raw_t) => match sanitize_target(raw_t) {
                                Ok(valid) => Some(valid),
                                Err(reason) => {
                                    crate::meprintln!(
                                        "{}",
                                        format!("[!] Invalid profile __target: {}", reason).red()
                                    );
                                    return false;
                                }
                            },
                            None => None,
                        };
                        let target = if target_kind.is_network()
                            && !config::GLOBAL_CONFIG.has_target()
                            && profile_target.is_some()
                        {
                            profile_target
                        } else {
                            resolve_run_target(target_kind, ctx.allow_picker).await
                        };
                        let run_mod_cfg = loaded_run_cfg
                            .as_ref()
                            .map(|(_, _, cfg)| cfg.clone())
                            .unwrap_or_else(|| crate::config::ModuleConfig {
                                api_mode: background,
                                ..Default::default()
                            });

                        // A radio module (local Bluetooth radio) and a
                        // local-state module legitimately run WITHOUT a
                        // target — the radio / the local capture file is what
                        // they work on. Only a network module needs a host.
                        if target.is_none() && target_kind.is_network() {
                            crate::mprintln!(
                                "{}",
                                "No target set. Use 'set target <value>' (or 't <value>') first."
                                    .yellow()
                            );
                            crate::mprintln!("{}", "  Examples:".dimmed());
                            crate::mprintln!("{}", "    set target 192.168.1.1".dimmed());
                            crate::mprintln!("{}", "    set target 192.168.1.0/24".dimmed());
                        } else {
                            // An empty target is legitimate for a radio /
                            // local-state module — it means "no target".
                            let t = match target.clone() {
                                Some(t) => t,
                                None => String::new(),
                            };
                            if background {
                                // Tenant-scoped, like every other state
                                // command in this shell: a job spawned into the
                                // process-global manager is invisible to the
                                // tenant's `jobs` list and to a tenant-scoped
                                // API client (and vice versa).
                                let store = crate::tenant::resolve();
                                let job_manager = store.job_manager();
                                match job_manager.spawn(
                                    module_path.clone(),
                                    t.clone(),
                                    ctx.verbose,
                                    // Run the backgrounded module in api_mode so its
                                    // `cfg_prompt_*` calls resolve from global options /
                                    // defaults instead of blocking on stdin from the
                                    // detached task (which would race the foreground
                                    // shell's readline and corrupt input). A module that
                                    // lacks a required option now fails fast as a
                                    // JobEvent::Failed rather than silently stealing
                                    // stdin. The Some(_) config still installs a
                                    // RUN_CONTEXT carrying the job's cancel token, so
                                    // cooperative cancellation via `jobs -k <id>` is
                                    // unchanged.
                                    Some(run_mod_cfg.clone()),
                                ) {
                                    Ok((job_id, _progress)) => {
                                        crate::mprintln!(
                                            "{}",
                                            format!(
                                                "[*] Job {} started: {} against {}",
                                                job_id, module_path, t
                                            )
                                            .cyan()
                                        );
                                    }
                                    Err(e) => {
                                        crate::meprintln!(
                                            "{}",
                                            format!("[!] Failed to start job: {}", e).red()
                                        );
                                    }
                                }
                            } else {
                                // Normal foreground execution
                                let is_mass_scan = crate::utils::is_mass_scan_target(&t);

                                // Honeypot detection — enabled by default. Note that
                                // scheduler::fanout_single also checks; this provides
                                // interactive confirmation before the module runs.
                                //
                                // Only meaningful for a network host: probing a
                                // Bluetooth device address (or the local radio)
                                // with a TCP port scan is nonsense.
                                let honeypot_on = run_mod_cfg
                                    .custom_prompts
                                    .get("honeypot_detection")
                                    .cloned()
                                    .or_else(|| {
                                        crate::tenant::resolve()
                                            .global_options()
                                            .try_get("honeypot_detection")
                                    })
                                    .map(|v| {
                                        !matches!(
                                            v.trim().to_ascii_lowercase().as_str(),
                                            "n" | "no" | "false" | "0" | "off" | "disabled"
                                        )
                                    })
                                    .unwrap_or(true);

                                let mut skip_target = false;
                                if honeypot_on && !is_mass_scan && target_kind.is_network() {
                                    let verdict = crate::utils::network::honeypot_verdict(&t).await;
                                    if verdict.is_honeypot {
                                        crate::mprintln!(
                                            "{}",
                                            format!(
                                                "[!] Target {} appears to be a honeypot ({})",
                                                t, verdict.reason
                                            )
                                            .red()
                                            .bold()
                                        );
                                        // An answer error (closed/EOF stdin, piped
                                        // input exhausted) must not silently read
                                        // as "yes, skip": abort the run loudly so
                                        // the operator knows nothing ran.
                                        let proceed = match utils::prompt_yes_no(
                                            "Skip this honeypot?",
                                            true,
                                        )
                                        .await
                                        {
                                            Ok(v) => v,
                                            Err(e) => {
                                                crate::meprintln!(
                                                    "[!] Honeypot prompt failed ({e:#}) — aborting run. \
                                                     Set `honeypot_detection off` or run interactively."
                                                );
                                                return false;
                                            }
                                        };
                                        if proceed {
                                            crate::mprintln!(
                                                "{}",
                                                "[*] Skipping honeypot target.".yellow()
                                            );
                                            skip_target = true;
                                        }
                                    }
                                }

                                if !skip_target {
                                    // Say what is actually being attacked: an IP
                                    // host, a Bluetooth device, or nothing at
                                    // all. The old wording claimed every module
                                    // ran "against target '127.0.0.1'" even when
                                    // it never touched it.
                                    match target_kind {
                                        crate::module::TargetKind::Network => {
                                            crate::mprintln!(
                                                "Running module '{}' against target '{}'",
                                                module_path,
                                                t
                                            );
                                        }
                                        crate::module::TargetKind::Radio => {
                                            if t.is_empty() {
                                                // Honest wording: with no device
                                                // set, most radio modules scan or
                                                // report that a target is required —
                                                // "(all devices in range)" promised
                                                // an attack on every peer that never
                                                // happened.
                                                crate::mprintln!(
                                                    "Running module '{}' with no Bluetooth device set (scan / devices in range; setg target_mac <MAC> targets one)",
                                                    module_path
                                                );
                                            } else if crate::utils::is_mass_scan_target(&t) {
                                                // The scheduler refuses a mass
                                                // target for a radio module;
                                                // say what is really being
                                                // run, not what the mass
                                                // target claims.
                                                crate::mprintln!(
                                                    "Running module '{}' on the local Bluetooth radio",
                                                    module_path
                                                );
                                            } else {
                                                crate::mprintln!(
                                                    "Running module '{}' on the local Bluetooth radio (device {})",
                                                    module_path,
                                                    t
                                                );
                                            }
                                        }
                                        crate::module::TargetKind::Local => {
                                            crate::mprintln!(
                                                "Running module '{}' on local state",
                                                module_path
                                            );
                                        }
                                    }
                                    // Terminal title: shows the running module
                                    // in the taskbar entry so an operator who
                                    // alt-tabbed away knows what is going on.
                                    let title_target = match target_kind {
                                        crate::module::TargetKind::Network => t.clone(),
                                        crate::module::TargetKind::Radio => {
                                            if t.is_empty() || crate::utils::is_mass_scan_target(&t)
                                            {
                                                "radio".to_string()
                                            } else {
                                                t.clone()
                                            }
                                        }
                                        crate::module::TargetKind::Local => "local".to_string(),
                                    };
                                    set_terminal_title(&format!(
                                        "rsf: {module_path} → {title_target}"
                                    ));
                                    // A foreground run can take minutes. Ctrl-C used to reach the process's
                                    // default SIGINT disposition and kill rustsploit outright with the
                                    // session state unflushed — no history save, no spool trailer,
                                    // no cleanup. Race the run against `ctrl_c` and cancel the run's
                                    // cancellation token instead: module code polls
                                    // `context::is_cancelled()`, so this is a cooperative stop.
                                    let outcome = {
                                        let cancel = tokio_util::sync::CancellationToken::new();
                                        let cancel_for_signal = cancel.clone();
                                        // Clones for the closure: `module_path`, `t` and the
                                        // verbose flag are still needed by the result handling
                                        // below, so they cannot be moved into the `move` closure.
                                        let module_for_run = module_path.clone();
                                        let target_for_run = t.clone();
                                        let verbose_for_run = run_mod_cfg
                                            .custom_prompts
                                            .get("verbose")
                                            .map(|v| crate::options::OptionSpec::parse_bool(v))
                                            .unwrap_or(ctx.verbose);
                                        let run =
                                            crate::context::run_with_context_target_and_cancel(
                                                run_mod_cfg.clone(),
                                                target_for_run.clone(),
                                                cancel,
                                                || async move {
                                                    commands::run_module(
                                                        &module_for_run,
                                                        &target_for_run,
                                                        verbose_for_run,
                                                    )
                                                    .await
                                                },
                                            );
                                        // Pinned to a local so the Ctrl-C arm can re-poll it while the
                                        // module unwinds instead of dropping it at the first signal.
                                        let mut run = std::pin::pin!(run);
                                        tokio::select! {
                                            result = &mut run => result.0,
                                            _ = tokio::signal::ctrl_c() => {
                                                crate::meprintln!(
                                                    "\n[!] Interrupted — cancelling the run."
                                                );
                                                cancel_for_signal.cancel();
                                                // Give the module a short window to honour the
                                                // cancellation so the findings it already recorded
                                                // still land.
                                                match tokio::time::timeout(
                                                    std::time::Duration::from_secs(2),
                                                    &mut run,
                                                )
                                                .await
                                                {
                                                    Ok((result, _ctx)) => result,
                                                    Err(elapsed) => {
                                                        tracing::debug!(
                                                            "foreground run did not unwind within the 2s grace period: {elapsed}"
                                                        );
                                                        // The module never stopped on its own.
                                                        // The shell itself survives the interrupt
                                                        // (the old behaviour killed the process), so
                                                        // the session state is intact and the exit
                                                        // path still flushes it when the operator
                                                        // leaves.
                                                        Err(anyhow::anyhow!(
                                                            "run cancelled by operator (Ctrl-C); module did not stop within 2s"
                                                        ))
                                                    }
                                                }
                                            }
                                        }
                                    };
                                    match &outcome {
                                        Ok(()) => {
                                            set_terminal_title(&format!("rsf: {module_path} ✓"));
                                            notify_desktop_findings(module_path, &t, false).await;
                                        }
                                        Err(e) => {
                                            set_terminal_title(&format!("rsf: {module_path} ✗"));
                                            notify_desktop_findings(module_path, &t, true).await;
                                            crate::meprintln!("[!] Module failed: {:?}", e);
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        crate::mprintln!(
                            "{}",
                            "No module selected. Use 'use <module>' first.".yellow()
                        );
                    }
                }
                _ => {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "Unknown command: '{}'. Type 'help' or '?' for usage.",
                            cmd_input
                        )
                        .red()
                    );
                    let word = cmd_input.split_whitespace().next().unwrap_or("");
                    if let Some(suggestion) = suggest_shell_command(word) {
                        crate::mprintln!("{}", format!("  Did you mean: {}?", suggestion).yellow());
                    }
                }
            }
        }
        None => {
            crate::mprintln!(
                "{}",
                format!(
                    "Unknown command: '{}'. Type 'help' or '?' for usage.",
                    cmd_input
                )
                .red()
            );
        }
    }
    false
}

/// Maximum resource script nesting depth to prevent infinite recursion.
const MAX_RESOURCE_DEPTH: usize = 16;

/// What became of a resource script run.
enum ScriptOutcome {
    /// The script ran its commands to the end of the file.
    Completed,
    /// A command in the script requested a shell exit (`exit`/`quit`). The
    /// caller must exit the SHELL, not merely stop reading the script —
    /// breaking the script loop alone left an `exit` inside `-r script.rc`
    /// looking like a no-op.
    Quit,
}

/// Execute commands from a resource script file.
/// Uses Box::pin to handle async recursion (resource scripts can call resource).
/// Depth parameter prevents infinite recursion from self-referencing scripts.
///
/// Returns `Err` when the script could not be run at all (bad path, nesting
/// too deep, unreadable file) so a scripted run (`-r`, `startup.rc`) can set
/// a failing process exit code instead of reporting success.
fn execute_resource_file_inner<'a>(
    ctx: &'a mut ShellContext,
    path: &'a str,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ScriptOutcome>> + 'a>> {
    Box::pin(async move {
        if depth >= MAX_RESOURCE_DEPTH {
            crate::mprintln!("{}", format!("[!] Resource script nesting too deep (max {}). Aborting to prevent infinite recursion.", MAX_RESOURCE_DEPTH).red());
            anyhow::bail!(
                "resource script nesting too deep (max {})",
                MAX_RESOURCE_DEPTH
            );
        }
        let safe_path = crate::utils::sanitize::validate_safe_file_path(path)
            .with_context(|| format!("invalid resource file path '{}'", path))?;
        let contents = tokio::fs::read_to_string(&safe_path)
            .await
            .with_context(|| format!("failed to read resource file '{}'", path))?;
        // Scripts run unattended: arrow-key pickers stay out of them (a
        // scripted `use bluetooth` lists candidates textually instead of
        // blocking on keys). Restored on both exits below.
        let previous_allow_picker = ctx.allow_picker;
        ctx.allow_picker = false;
        let mut count = 0;
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            crate::mprintln!("{}", format!("[rc] {}", trimmed).dimmed());
            let should_exit = execute_single_command(ctx, trimmed).await;
            count += 1;
            if should_exit {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[*] Resource script stopped by `exit` ({} command(s) executed)",
                        count
                    )
                    .yellow()
                );
                ctx.allow_picker = previous_allow_picker;
                return Ok(ScriptOutcome::Quit);
            }
        }
        crate::mprintln!(
            "{}",
            format!("[+] Resource script complete ({} commands executed)", count).green()
        );
        ctx.allow_picker = previous_allow_picker;
        Ok(ScriptOutcome::Completed)
    })
}

fn split_command(input: &str) -> Option<(String, String)> {
    let mut parts = input.splitn(2, char::is_whitespace);
    let cmd = parts.next()?.to_lowercase();
    let rest = parts.next().unwrap_or("").trim().to_string();
    Some((cmd, rest))
}

pub(crate) fn resolve_command(cmd: &str) -> String {
    match cmd {
        "?" | "help" | "h" => "help",
        "tommy" | "guide" | "walkthrough" => "tommy",
        "modules" | "list" | "ls" | "m" => "modules",
        "find" | "search" | "f" | "f1" => "find",

        "use" | "u" => "use",
        "set" => "set",
        "target" | "t" => "set_target",
        "subnet" | "sn" => "set_subnet",
        "show_target" | "showtarget" | "st" => "show_target",
        "clear_target" | "cleartarget" | "ct" => "clear_target",
        "run" | "go" | "exec" | "ra" => "run",
        "back" | "b" | "clear" | "reset" => "back",
        "exit" | "quit" | "q" => "exit",

        // New commands
        "info" | "i" => "info",
        "setg" | "sg" => "setg",
        "unsetg" | "ug" | "unset" => "unsetg",
        "save_profile" | "sp" => "save_profile",
        "load_profile" | "lp" => "load_profile",
        "db_import" | "nmap_import" | "di" => "db_import",
        "show_options" | "showoptions" | "so" => "show_options",
        "creds" | "credentials" => "creds",
        "spool" => "spool",
        "resource" | "rc" => "resource",
        "makerc" => "makerc",
        "history" | "hist" => "history",
        "desktop" | "de" => "desktop",
        "hosts" => "hosts",
        "devices" | "devs" | "btdevices" => "devices",
        "services" | "svcs" => "services",
        "sessions" | "ss" => "sessions",
        "socks" => "socks",
        "notes" => "notes",
        "workspace" | "ws" => "workspace",
        "loot" => "loot",
        "export" => "export",
        "jobs" | "j" => "jobs",

        other => other,
    }
    .to_string()
}

/// Display comprehensive options view: target state, global options, and
/// scheduler-relevant defaults. When a module is selected, shows what that
/// module's prompts will read.
async fn display_all_options(ctx: &ShellContext) {
    crate::mprintln!();
    crate::mprintln!("{}", "═══ Current Configuration ═══".bold().cyan());
    crate::mprintln!();

    // Target
    if let Some(t) = config::GLOBAL_CONFIG.get_target() {
        let size = config::GLOBAL_CONFIG.get_target_size().unwrap_or(1);
        if size > 1 {
            crate::mprintln!(
                "  {:<24} {} {} {}",
                "target".green().bold(),
                t,
                format!("({} IPs)", size).dimmed(),
                "(RHOST/RHOSTS)".dimmed()
            );
        } else {
            crate::mprintln!(
                "  {:<24} {} {}",
                "target".green().bold(),
                t,
                "(RHOST)".dimmed()
            );
        }
    } else {
        crate::mprintln!("  {:<24} {}", "target".green().bold(), "<not set>".dimmed());
    }

    // Ephemeral config profile (`set config <file>`)
    match &ctx.active_config {
        Some(p) => crate::mprintln!(
            "  {:<24} {} {}",
            "config".green().bold(),
            p.display(),
            "(ephemeral TOML run profile)".dimmed()
        ),
        None => crate::mprintln!("  {:<24} {}", "config".green().bold(), "<not set>".dimmed()),
    }

    // Global options with human-readable descriptions
    let opts = crate::tenant::resolve().global_options().all().await;
    let known_keys: &[(&str, &str, &str)] = &[
        ("port", "Target port for all modules", "RPORT"),
        ("source_port", "Outgoing source port binding", "LPORT"),
        (
            "concurrency",
            "Max concurrent tasks in mass scan",
            "THREADS",
        ),
        ("timeout", "Per-module timeout (seconds)", ""),
        ("module_timeout", "Alias for timeout", ""),
        ("max_random_hosts", "Max IPs for random target", ""),
        ("wordlist", "Default wordlist path", ""),
        ("verbose", "Verbose output (y/n)", ""),
        ("honeypot_detection", "Skip honeypot hosts (y/n)", ""),
        ("prescan", "Pre-scan tool (auto/masscan/zmap/none)", ""),
        ("scan_order", "Full-sweep order (random/sequential)", ""),
        (
            "exclusions",
            "Extra networks to skip in mass scans (CIDR,CIDR,...)",
            "",
        ),
        (
            "block_internal",
            "Block RFC1918/internal IPs in mass scans (on/off, shell-only)",
            "",
        ),
        (
            "target_rps",
            "Per-target rate limit (req/s, 0 = unlimited)",
            "",
        ),
        (
            "module_rps",
            "Global module rate limit (req/s, 0 = unlimited)",
            "",
        ),
        ("username_wordlist", "Bruteforce username wordlist path", ""),
        ("password_wordlist", "Bruteforce password wordlist path", ""),
        (
            "cred_extras",
            "Bruteforce extra creds: hydra-style n/s/r (null/same/reversed), e.g. nsr",
            "",
        ),
        (
            "credential_file",
            "Bruteforce user:pass combo file (hydra -C)",
            "",
        ),
        (
            "credential_file_only",
            "Use ONLY credential_file, ignore wordlists (exact hydra -C) (y/n)",
            "",
        ),
        (
            "cred_stop_mode",
            "Stop granularity on success: host / user / all (default host)",
            "",
        ),
        (
            "bruteforce_delay_ms",
            "Per-attempt delay to dodge lockout (ms, hydra -w)",
            "",
        ),
        (
            "bruteforce_jitter_ms",
            "Random extra delay added to bruteforce_delay_ms (ms)",
            "",
        ),
        (
            "bruteforce_mask",
            "Mask brute (hydra -x) MIN:MAX:CHARSET, e.g. 1:4:a1",
            "",
        ),
        (
            "bruteforce_resume",
            "Resume large streamed wordlist from last batch (y/n)",
            "",
        ),
        (
            "bruteforce_retries",
            "Retries on transient/connection error per combo (medusa -r, default 1)",
            "",
        ),
    ];

    let mut displayed = std::collections::HashSet::new();
    for &(key, desc, alias) in known_keys {
        let val: &str = match opts.get(key) {
            Some(v) => v.as_str(),
            // An unset option has no value to render; a missing row is not an
            // error worth swallowing silently.
            None => "",
        };
        // The typed registry is the source of truth for framework options:
        // its description and value shape keep `show options` honest with
        // what `setg` will actually accept.
        let (desc, alias) = match crate::options::find(key) {
            Some(spec) if spec.key == key => (spec.description, spec.alias),
            _ => (desc, alias),
        };
        let mut suffix = String::new();
        if !alias.is_empty() {
            suffix.push_str(&format!(" ({})", alias));
        }
        if val.is_empty() {
            suffix.push_str(&format!(" — {}", desc));
        }
        if val.is_empty() {
            crate::mprintln!("  {:<24} {}", key.green(), suffix.dimmed());
        } else {
            crate::mprintln!("  {:<24} {} {}", key.green(), val, suffix.dimmed());
        }
        displayed.insert(key.to_string());
    }

    // Show any extra user-set options not in the known list
    let mut extras: Vec<_> = opts
        .keys()
        .filter(|k| !displayed.contains(k.as_str()))
        .collect();
    extras.sort();
    for key in extras {
        if let Some(val) = opts.get(key) {
            crate::mprintln!("  {:<24} {}", key.green(), val);
        }
    }

    // Current module
    crate::mprintln!();
    if let Some(ref module) = ctx.current_module {
        crate::mprintln!("  {:<24} {}", "module".cyan().bold(), module);
    } else {
        crate::mprintln!(
            "  {:<24} {}",
            "module".cyan().bold(),
            "<none selected>".dimmed()
        );
    }

    crate::mprintln!();
    crate::mprintln!(
        "{}",
        "  Use 'set <key> <value>' or 'setg <key> <value>' to change.".dimmed()
    );
    crate::mprintln!(
        "{}",
        "  Use 'unsetg <key>' to remove a global option.".dimmed()
    );
    crate::mprintln!();
}

/// Normalize Metasploit-style aliases to rustsploit option keys using the
/// single canonical table in `crate::options::canonical_key` (preserving
/// `module_timeout` as a distinct key from `timeout`).
fn normalize_option_alias(input: &str) -> String {
    if let Some((key, val)) = input.split_once(char::is_whitespace) {
        let canonical = fold_option_key(key);
        format!("{} {}", canonical, val)
    } else {
        fold_option_key(input)
    }
}

/// Fold a Metasploit-style alias to its canonical option key and lower-case
/// it. Delegates to `crate::options::canonical_key` (while also folding
/// `RHOSTS` → `target` for interactive `set RHOSTS` ergonomics).
fn fold_option_key(raw_key: &str) -> String {
    let trimmed = raw_key.trim();
    if trimmed.eq_ignore_ascii_case("rhosts") {
        return "target".to_string();
    }
    crate::options::canonical_key(trimmed)
}

/// Keep the live shell verbose flag in sync with the `verbose` global option.
fn sync_verbose(ctx: &mut ShellContext, value: &str) {
    ctx.verbose = crate::options::OptionSpec::parse_bool(value);
}

/// Same as [`sync_verbose`] but reads the option back from the tenant global store.
async fn sync_verbose_from_global(ctx: &mut ShellContext) {
    let verbose = crate::tenant::resolve()
        .global_options()
        .get("verbose")
        .await
        .as_deref()
        .map(crate::options::OptionSpec::parse_bool)
        .unwrap_or(false);
    ctx.verbose = verbose;
}

/// Canonical global-option setter shared by `set` and `setg`.
///
/// Both spellings used to carry their own copy of the alias folding, the
/// reserved-`__` rejection, the port rules and the `verbose` re-sync, and every
/// copy drifted: `set` accepted a reserved `__target` key that `setg` rejects
/// (letting a stray `set __target …` overwrite the API transport's effective
/// target), `set` skipped the framework-key validation `setg` applies, and
/// neither re-synced `verbose` for the spellings it did not own. One
/// implementation cannot drift.
///
/// Returns `true` when the option was stored.
async fn apply_global_option(ctx: &mut ShellContext, raw_key: &str, raw_value: &str) -> bool {
    let key = fold_option_key(raw_key);
    let value = raw_value.trim();
    if key.is_empty() || value.is_empty() {
        crate::mprintln!("{}", format!("Usage: set {} <value>", key).yellow());
        return false;
    }
    if key == "source_ip" {
        // `set LHOST <ip>` normalises to this key, but no code anywhere reads
        // a `source_ip` global option (the outbound bind port reads
        // `source_port`). Name the real option instead of printing a green
        // success for a dead one.
        crate::mprintln!(
            "{}",
            format!(
                "[!] '{}' is not a global option; nothing reads it. \
                 To bind outbound connections use 'set source_port <1-65535>'.",
                key
            )
            .yellow()
        );
        return false;
    }
    if key.starts_with("__") {
        // The reserved `__` namespace carries transport state (the API
        // persists the caller's target under `__target`). The WS set-option
        // RPC and the MCP option tools both reject it; `setg` does too, but
        // `set` used to sail past it — a stray `set __target …` silently
        // overwrote the effective target of later runs.
        crate::mprintln!(
            "{}",
            format!(
                "[!] Option key '{}' is reserved; use 'set target <value>'",
                key
            )
            .red()
        );
        return false;
    }
    match (
        crate::utils::sanitize::sanitize_string_input(&key),
        crate::utils::sanitize::sanitize_string_input(value),
    ) {
        (Ok(skey), Ok(sval)) => {
            // A typo on a *framework* key used to be stored as a dead option
            // with a green success message while the module quietly kept using
            // its default. The registry now validates framework keys and
            // suggests the intended one; module-scoped keys stay free-form
            // (only the module knows them), so this is a warning, never a
            // rejection.
            if !crate::options::is_framework_key(&skey)
                && let Some(guess) = crate::options::suggest(&skey)
            {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[!] '{}' is not a framework option — did you mean '{}'? Module-scoped keys are still accepted.",
                        skey, guess
                    )
                    .yellow()
                );
            }
            let scope = crate::tenant::resolve();
            let gopts = scope.global_options();
            if skey == "port" || skey == "source_port" {
                match sval.parse::<u16>() {
                    Ok(p) if p > 0 => match gopts.set_checked(&skey, &sval).await {
                        Ok(()) => {
                            crate::mprintln!("{} => {}", skey.green(), sval);
                            true
                        }
                        Err(e) => {
                            crate::mprintln!(
                                "{}",
                                format!("[!] Failed to set '{}': {}", skey, e).red()
                            );
                            false
                        }
                    },
                    // `source_port 0` (or empty) clears the outbound bind.
                    _ if skey == "source_port" && (sval == "0" || sval.is_empty()) => {
                        if gopts.unset("source_port").await {
                            crate::mprintln!(
                                "{}",
                                "Source port cleared (will use OS-assigned).".green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                "Source port was not set (OS-assigned).".dimmed()
                            );
                        }
                        true
                    }
                    _ => {
                        crate::mprintln!(
                            "{}",
                            format!("Invalid {}. Must be 1-65535.", skey).yellow()
                        );
                        false
                    }
                }
            } else {
                match gopts.set_checked(&skey, &sval).await {
                    Ok(()) => {
                        crate::mprintln!("{} => {}", skey.green(), sval);
                        if skey == "verbose" {
                            sync_verbose(ctx, &sval);
                        }
                        true
                    }
                    Err(e) => {
                        crate::mprintln!(
                            "{}",
                            format!("[!] Failed to set '{}': {}", skey, e).red()
                        );
                        false
                    }
                }
            }
        }
        (Err(e), _) | (_, Err(e)) => {
            crate::mprintln!("{}", format!("[!] Invalid input: {}", e).red());
            false
        }
    }
}

/// Handle the subnet setter. Shared by `set subnet`, `set sn`, `subnet <CIDR>`
/// and the bare `sn <CIDR>` shortcut so all four documented spellings behave
/// identically.
async fn handle_set_subnet(raw_value: &str) {
    let raw_value = raw_value.trim();

    if raw_value.is_empty() {
        crate::mprintln!("{}", "Usage: set subnet <CIDR>".yellow());
        crate::mprintln!("{}", "  Shortcuts: sn <CIDR>, subnet <CIDR>".dimmed());
        crate::mprintln!("{}", "  Examples:".dimmed());
        crate::mprintln!("{}", "    sn 192.168.1.0/24".dimmed());
        crate::mprintln!("{}", "    set subnet 10.0.0.0/16".dimmed());
    } else if !raw_value.contains('/') {
        // Validate it's a CIDR subnet, not a plain IP
        crate::mprintln!(
            "{}",
            "[!] Not a subnet. Use CIDR notation (e.g. 192.168.1.0/24).".yellow()
        );
        crate::mprintln!("{}", "    For single IPs, use: set target <IP>".dimmed());
    } else {
        match sanitize_target(raw_value) {
            Ok(valid_target) => {
                // Verify it actually parses as CIDR
                if valid_target.parse::<IpNetwork>().is_err() {
                    crate::mprintln!(
                        "{}",
                        format!("[!] Invalid CIDR notation: {}", valid_target).red()
                    );
                } else {
                    match config::GLOBAL_CONFIG.set_target(&valid_target) {
                        Ok(_) => {
                            if let Some(size) = config::GLOBAL_CONFIG.get_target_size() {
                                crate::mprintln!(
                                    "{}",
                                    format!("Subnet set to: {} ({} IPs)", valid_target, size)
                                        .green()
                                );
                            } else {
                                crate::mprintln!(
                                    "{}",
                                    format!("Subnet set to: {}", valid_target).green()
                                );
                            }
                        }
                        Err(e) => {
                            crate::mprintln!(
                                "{}",
                                format!("[!] Failed to set subnet: {}", e).red()
                            );
                        }
                    }
                }
            }
            Err(reason) => {
                crate::mprintln!("{}", format!("[!] {}", reason).yellow());
            }
        }
    }
}

/// Decompose a scheme-less target answer into `(host, port, path)`.
///
/// `utils::is_domain` accepts `example.com:8443/admin`, but
/// [`utils::prompt_domain_target`] reduces any answer to its bare host and
/// then re-asks for protocol/port — silently discarding the port and path the
/// operator just typed. This split recovers them so the caller can preserve
/// them. Returns `None` for anything that is not plain `host[:port][/path]`
/// (a scheme'd URL, an IPv6 literal, or junk).
fn split_host_port_path(raw: &str) -> Option<(String, Option<u16>, Option<String>)> {
    if raw.contains("://") {
        return None;
    }
    let (before_path, path) = match raw.find('/') {
        Some(idx) => (&raw[..idx], Some(raw[idx..].to_string())),
        None => (raw, None),
    };
    let (host, port) = match before_path.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => match p.parse::<u16>() {
            // More than one ':' is an IPv6 literal (or garbage) — leave it to
            // the IP path rather than reading the last group as a port.
            Ok(port) if !h.contains(':') => (h.to_string(), Some(port)),
            _ => (before_path.to_string(), None),
        },
        _ => (before_path.to_string(), None),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

/// Report what a URL-shaped target answer kept.
///
/// A target is `host[:port]` — the request path a module builds comes from the
/// module itself — so a path in the answer cannot be carried in the target.
/// Name it instead of dropping it without a word (which is how an operator
/// ends up believing `/admin` was scanned).
fn note_kept_target_path(target: &str, path: Option<&str>) {
    match path {
        Some(path) if !path.is_empty() && path != "/" => crate::mprintln!(
            "{}",
            format!(
                "[*] Keeping target {} — the path '{}' is not part of a target \
                 (modules build request URLs from the host and port).",
                target, path
            )
            .yellow()
        ),
        _ => crate::mprintln!(
            "{}",
            format!(
                "[*] Keeping target {} — port preserved from the answer.",
                target
            )
            .cyan()
        ),
    }
}

/// Handle `set target <value>` (and aliases RHOST, RHOSTS, t).
async fn handle_set_target(raw_value: &str) {
    let mut raw_value = raw_value.trim().to_string();
    if raw_value.is_empty() {
        crate::mprintln!("{}", "Usage: set target <ip/cidr/file>".yellow());
        return;
    }
    // Accept the documented `file:<path>` prefix as well as the bare path the
    // resolver honours. Without this the prefix fell through to
    // `sanitize_target`, which rejects the `/` and reported the input as a
    // traversal attempt — a documented form that could never work.
    if let Some(rest) = raw_value.strip_prefix("file:") {
        if rest.trim().is_empty() {
            crate::mprintln!("{}", "Usage: set target file:<path>".yellow());
            return;
        }
        crate::mprintln!(
            "{}",
            "[*] 'file:' accepted — a bare path works identically.".dimmed()
        );
        raw_value = rest.trim().to_string();
    }
    let raw_value = raw_value.as_str();
    match sanitize_target(raw_value) {
        Ok(valid_target) => {
            let final_target = if !valid_target.contains(',') && utils::is_domain(&valid_target) {
                // Handle scheme'd URLs (e.g. `https://example.com:8443/admin`)
                // via `url::Url::parse` so explicit port and path notice are
                // preserved instead of discarded by `prompt_domain_target`.
                if valid_target.contains("://") {
                    match url::Url::parse(&valid_target) {
                        Ok(parsed) if parsed.host_str().is_some() => {
                            let host = parsed.host_str().unwrap_or("");
                            let path_opt = match parsed.path() {
                                "" | "/" => None,
                                p => Some(p),
                            };
                            let kept = match parsed.port_or_known_default() {
                                Some(port) => format!("{}:{}", host, port),
                                None => host.to_string(),
                            };
                            note_kept_target_path(&kept, path_opt);
                            kept
                        }
                        _ => valid_target.clone(),
                    }
                } else {
                    // An answer that already carries a port or a path is not a
                    // bare domain: preserve what it states. A bare domain
                    // (`Some((_, None, None))`) falls through to the interactive
                    // protocol/port prompt.
                    match split_host_port_path(&valid_target) {
                        Some((host, Some(port), path)) => {
                            let kept = format!("{}:{}", host, port);
                            note_kept_target_path(&kept, path.as_deref());
                            kept
                        }
                        Some((host, None, Some(path))) => {
                            note_kept_target_path(&host, Some(&path));
                            host
                        }
                        _ => match utils::prompt_domain_target(&valid_target).await {
                            Ok((resolved, _url)) => resolved,
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Domain targeting failed: {}", e).red()
                                );
                                crate::mprintln!("{}", "[*] Falling back to raw target".yellow());
                                valid_target.clone()
                            }
                        },
                    }
                }
            } else {
                valid_target.clone()
            };

            match config::GLOBAL_CONFIG.set_target(&final_target) {
                Ok(_) => {
                    if final_target.contains(',') {
                        let count = final_target.split(',').count();
                        if let Some(size) = config::GLOBAL_CONFIG.get_target_size() {
                            crate::mprintln!(
                                "{}",
                                format!(
                                    "Target set to: {} ({} entries, ~{} IPs)",
                                    final_target, count, size
                                )
                                .green()
                            );
                        } else {
                            crate::mprintln!(
                                "{}",
                                format!("Target set to: {} ({} entries)", final_target, count)
                                    .green()
                            );
                        }
                    } else if let Ok(net) = final_target.parse::<IpNetwork>() {
                        // Only report the subnet form when the value actually
                        // parses as a network. A *file* target also contains a
                        // '/', and the old `contains('/')` test printed
                        // "Target set to:  (subnet: /etc)" for it.
                        crate::mprintln!(
                            "{}",
                            format!(
                                "Target set to: {} (subnet: /{})",
                                final_target,
                                net.prefix()
                            )
                            .green()
                        );
                    } else {
                        crate::mprintln!("{}", format!("Target set to: {}", final_target).green());
                    }
                }
                Err(e) => {
                    crate::mprintln!("{}", format!("[!] Failed to set target: {}", e).red());
                }
            }
            // `0.0.0.0` is an alias for the full-internet sweep `0.0.0.0/0`
            // (== `random`). Flag it so the operator isn't surprised that a
            // bare `0.0.0.0` now sweeps every public host; the scan itself asks
            // for an explicit confirmation before fanning out.
            //
            // When the operator switches to a full sweep we auto-bump
            // `max_random_hosts` to the actual count of reachable public
            // IPv4 addresses (after the reserved-range filter). Without this,
            // the scheduler default of 10_000 would silently cap a "scan
            // everything" target at 10k hosts.
            //
            // We only do this when `max_random_hosts` is currently UNSET — if
            // the operator already chose a value we leave it alone.
            if matches!(final_target.as_str(), "0.0.0.0" | "0.0.0.0/0" | "random") {
                crate::mprintln!(
                    "{}",
                    "    ⚠ Full-internet sweep (every public host). You'll be asked to confirm at run time."
                        .yellow()
                );

                let scope = crate::tenant::resolve();
                let gopts = scope.global_options();
                if gopts.get("max_random_hosts").await.is_none() {
                    let total = crate::utils::cyclic::total_public_ipv4_count();
                    if gopts.set("max_random_hosts", &total.to_string()).await {
                        crate::mprintln!(
                            "{}",
                            format!(
                                "    [+] max_random_hosts auto-set to {} (every reachable public IPv4 — \
                                 RFC1918/multicast/127.0.0.0/8/.0/.255 excluded). \
                                 `setg max_random_hosts <n>` to lower it.",
                                total
                            )
                            .green()
                        );
                    } else {
                        crate::mprintln!(
                            "{}",
                            format!(
                                "    [!] could not persist max_random_hosts={} — falling back to scheduler default",
                                total
                            )
                            .yellow()
                        );
                    }
                } else {
                    crate::mprintln!(
                        "{}",
                        "    [*] max_random_hosts already set — leaving operator value alone."
                            .dimmed()
                    );
                }
            }
        }
        Err(reason) => {
            crate::mprintln!("{}", format!("[!] {}", reason).yellow());
        }
    }
}

pub(crate) fn sanitize_module_path(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("..") || trimmed.contains('\\') {
        return None;
    }
    let valid = trimmed.chars().all(|c| {
        matches!(
            c,
            'a'..='z'
        | 'A'..='Z'
        | '0'..='9'
        | '/'
        | '_'
        | '-'
        )
    });
    if valid {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Delegate to utils for consistent target validation across the codebase
fn sanitize_target(input: &str) -> std::result::Result<String, &'static str> {
    utils::sanitize_target_simple(input)
}

/// Resolve the target for a `run`.
///
/// `kind` says what a target *means* for the module being run:
///
/// * [`TargetKind::Network`] — an IP / hostname / CIDR. The operator is
///   asked for one when none is set (with the classic "continue with
///   localhost?" fallback).
/// * [`TargetKind::Radio`] — a Bluetooth device address
///   (`AA:BB:CC:DD:EE:FF`). The module drives the LOCAL radio and never
///   opens a socket to the target, so asking for an IP address and then
///   falling back to "localhost (127.0.0.1)" produced a run that claimed to
///   attack 127.0.0.1 and touched nothing at all.
/// * [`TargetKind::Local`] — no target at all; the module works on local
///   state (a capture file, the local controller).
///
/// Returns `None` when the module should run without a target.
async fn resolve_run_target(kind: crate::module::TargetKind, allow_picker: bool) -> Option<String> {
    match kind {
        crate::module::TargetKind::Network => {
            // Get target from global config
            let target = if config::GLOBAL_CONFIG.has_target() {
                match config::GLOBAL_CONFIG.get_target() {
                    Some(t) => {
                        crate::mprintln!("{}", format!("[*] Using target: {}", t).cyan());
                        Some(t)
                    }
                    None => {
                        crate::mprintln!("{}", "[!] Error getting target".red());
                        None
                    }
                }
            } else {
                None
            };

            // Interactive prompt if no target is set
            if target.is_some() {
                return target;
            }
            crate::mprintln!("{}", "[!] Warning: No target set.".yellow());

            match utils::prompt_yes_no("Do you want to provide a target address?", true).await {
                Ok(true) => {
                    match prompt_string_default("Enter target", "")
                        .await
                        .map_err(|e| anyhow::anyhow!("{}", e))
                    {
                        Ok(input) => {
                            // Answer through the same canonicalisation `set
                            // target` uses: it accepts the documented
                            // `file:<path>` prefix (this prompt used to reject
                            // it outright as a traversal attempt), asks the
                            // domain protocol question for a bare hostname,
                            // and preserves a port/path from a URL-shaped
                            // answer instead of silently discarding them.
                            let answer = input.trim();
                            let answer = match answer.strip_prefix("file:") {
                                Some(rest) if !rest.trim().is_empty() => rest.trim().to_string(),
                                Some(_) => {
                                    crate::mprintln!("{}", "Usage: file:<path>".yellow());
                                    return None;
                                }
                                None => answer.to_string(),
                            };
                            if answer.is_empty() {
                                crate::mprintln!(
                                    "{}",
                                    "[!] Invalid target: Target cannot be empty.".red()
                                );
                                return None;
                            }
                            handle_set_target(&answer).await;
                            config::GLOBAL_CONFIG.get_target()
                        }
                        Err(e) => {
                            crate::mprintln!("{}", format!("[!] Error reading input: {}", e).red());
                            None
                        }
                    }
                }
                Ok(false) => {
                    match utils::prompt_yes_no("Continue with localhost (127.0.0.1)?", false).await
                    {
                        Ok(true) => Some("127.0.0.1".to_string()),
                        _ => {
                            crate::mprintln!("{}", "[!] Execution aborted.".red());
                            None
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!("prompt error: {e}");
                    None
                }
            }
        }
        crate::module::TargetKind::Radio => {
            // A global target is only usable when it is a device address —
            // an IP left over from the last network module is meaningless
            // here and must not be reported as this module's target.
            match config::GLOBAL_CONFIG.get_target() {
                Some(t) if !t.trim().is_empty() => {
                    let t = t.trim();
                    if utils::is_mac_addr(t) {
                        crate::mprintln!("{}", format!("[*] Using Bluetooth device: {}", t).cyan());
                        return Some(t.to_string());
                    }
                    // A mass target is passed through untouched: the scheduler
                    // refuses it with a message that explains what to do
                    // instead. Silently downgrading "sweep the internet" to
                    // "work on every device in range" would be misleading.
                    if crate::utils::is_mass_scan_target(t) {
                        return Some(t.to_string());
                    }
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[!] Global target '{t}' is not a Bluetooth device address — ignoring it."
                        )
                        .yellow()
                    );
                }
                _ => {}
            }
            crate::mprintln!("{}", "[!] Warning: No Bluetooth device set.".yellow());
            // Arrow-key pick over the devices earlier scans persisted in
            // the Bluetooth inventory — the scan→exploit handoff. This
            // used to require copy-pasting a MAC out of a scan dump (or
            // setting `setg target_mac` blind). Esc falls through to the
            // manual prompt below; scripts/non-tty never reach the picker.
            #[cfg(not(feature = "bluetooth"))]
            tracing::trace!(
                "bluetooth device picker unavailable without `bluetooth` feature (allow_picker={allow_picker})"
            );
            #[cfg(feature = "bluetooth")]
            {
                if allow_picker && utils::picker::picker_available() {
                    match crate::bluetooth::inventory::load() {
                        Ok(entries) if !entries.is_empty() => {
                            let mut macs: Vec<String> = entries.keys().cloned().collect();
                            macs.sort();
                            let labels: Vec<String> = macs
                                .iter()
                                .map(|mac| match entries.get(mac) {
                                    Some(entry) => {
                                        let name = if entry.name.is_empty() {
                                            "(unknown)".to_string()
                                        } else {
                                            entry.name.clone()
                                        };
                                        let kind = match (entry.le, entry.classic) {
                                            (true, false) => "LE",
                                            (false, true) => "classic",
                                            (true, true) => "LE+classic",
                                            _ => "?",
                                        };
                                        format!("{}  {}  [{}]", mac, name, kind)
                                    }
                                    None => mac.clone(),
                                })
                                .collect();
                            if let Some(idx) = utils::picker::pick_async(
                                "Select a Bluetooth device — ↑↓ + Enter, Esc = type a MAC",
                                &labels,
                            )
                            .await
                                && let Some(mac) = macs.get(idx)
                            {
                                let mac = mac.clone();
                                crate::mprintln!(
                                    "{}",
                                    format!("[*] Target set to '{}'", mac).green()
                                );
                                return Some(mac);
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            tracing::debug!(
                                "bluetooth inventory load for device picker failed: {e}"
                            );
                        }
                    }
                }
            }
            match utils::prompt_yes_no_interactive("Target a specific Bluetooth device?", false)
                .await
            {
                Ok(true) => {
                    // Retry empty/invalid answers instead of silently
                    // proceeding untargeted: saying yes and pressing
                    // Enter used to drop through to an untargeted run
                    // with no indication that the device was never set.
                    let mut answer: Option<String> = None;
                    for _attempt in 0..3 {
                        match prompt_string_default("Device address (AA:BB:CC:DD:EE:FF)", "").await
                        {
                            Ok(input) => {
                                let mac = input.trim();
                                if mac.is_empty() {
                                    crate::mprintln!(
                                        "{}",
                                        "[!] Empty device address — no device targeted yet; type one or Ctrl-C to run untargeted.".yellow()
                                    );
                                    continue;
                                }
                                if utils::is_mac_addr(mac) {
                                    crate::mprintln!(
                                        "{}",
                                        format!("[*] Target set to '{}'", mac).green()
                                    );
                                    answer = Some(mac.to_string());
                                } else {
                                    crate::mprintln!(
                                        "{}",
                                        format!(
                                            "[!] '{}' is not a device address (expected AA:BB:CC:DD:EE:FF).",
                                            mac
                                        )
                                        .red()
                                    );
                                    continue;
                                }
                                break;
                            }
                            Err(e) => {
                                crate::mprintln!(
                                    "{}",
                                    format!("[!] Error reading input: {}", e).red()
                                );
                                break;
                            }
                        }
                    }
                    if answer.is_none() {
                        crate::mprintln!(
                            "{}",
                            "[*] Continuing with no specific Bluetooth device (the module will scan / use devices in range, or report that a target is required).".dimmed()
                        );
                        crate::mprintln!(
                            "{}",
                            "    Set one any time with: setg target_mac AA:BB:CC:DD:EE:FF".dimmed()
                        );
                    }
                    answer
                }
                _ => None,
            }
        }
        // Local-state module: no target exists.
        crate::module::TargetKind::Local => None,
    }
}

fn render_help() {
    crate::mprintln!();
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║                      RustSploit Command Reference                       ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();

    // --- Navigation & Discovery ---
    crate::mprintln!("  {}", "Navigation & Discovery".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} Show this screen",
        "help".green(),
        "h | ?".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Friendly walk-through guide (a/d to page)",
        "tommy".green(),
        "guide".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List all available modules",
        "modules".green(),
        "ls | m".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List modules in one category",
        "modules <cat>".green(),
        "exploits | scanners".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Search modules by name, description or CVE, then ↑↓+Enter picks one",
        "find <kw>".green(),
        "f1 <kw>".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Select a module — full path, leaf (wpair), or namespace (bluetooth)",
        "use <path>".green(),
        "u <path> | bare use".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Keys: ↑/↓ history & picker · Tab completes · type filters picker · Esc cancels · Ctrl-R history search",
        "".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Show module metadata (CVE, author, rank)",
        "info [path]".green(),
        "i".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Show the persisted command history",
        "history".green(),
        "hist".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Show detected desktop env / notification support",
        "desktop".green(),
        "de".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Send a test desktop notification",
        "desktop notify <msg>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Deselect the current module (target preserved)",
        "back".green(),
        "b | clear".dimmed()
    );
    crate::mprintln!();

    // --- Targeting ---
    crate::mprintln!("  {}", "Targeting".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} Set global target (IP, domain, CIDR, or comma-separated)",
        "set target".green(),
        "t <val>".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Set target to a CIDR subnet",
        "set subnet".green(),
        "sn <CIDR>".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Set target port for all modules",
        "set port".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Set source port (0 to clear)",
        "set source_port".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Display current targets",
        "show_target".green(),
        "st".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Clear all targets",
        "clear_target".green(),
        "ct".dimmed()
    );
    crate::mprintln!();

    // --- Execution ---
    crate::mprintln!("  {}", "Execution".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} Execute the selected module",
        "run".green(),
        "go, ra".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Run module as background job",
        "run -j".green(),
        "".dimmed()
    );
    crate::mprintln!();

    // --- Global Options ---
    crate::mprintln!("  {}", "Global Options".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} Set a global option (persists across modules)",
        "setg <k> <v>".green(),
        "sg".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Remove a global option",
        "unsetg <key>".green(),
        "ug".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Display all global options",
        "show options".green(),
        "so".dimmed()
    );
    crate::mprintln!();

    // --- Data Management ---
    crate::mprintln!("  {}", "Data Management".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} List stored credentials",
        "creds".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Add a credential interactively",
        "creds add".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Search credentials",
        "creds search <q>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Delete a credential by ID",
        "creds delete <id>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Mark a credential invalid / restored",
        "creds invalidate|validate <id>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Clear all credentials",
        "creds clear".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List tracked hosts",
        "hosts".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Add a host to the workspace",
        "hosts add <ip>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Remove a tracked host",
        "hosts delete <ip>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Clear every tracked host",
        "hosts clear".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List tracked services",
        "services".green(),
        "svcs".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Add a service interactively",
        "services add".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Remove a tracked service by host and port",
        "services delete <host> <port>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Add a note to a host",
        "notes <ip> <text>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List collected loot",
        "loot".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Add loot interactively / search loot",
        "loot add | loot search <q>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Delete loot / clear the loot store",
        "loot delete <id> | loot clear".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Show/switch workspaces",
        "workspace [name]".green(),
        "ws".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List active reverse sessions",
        "sessions".green(),
        "ss".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Start a reverse-TCP listener",
        "sessions start <port>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} List registered SOCKS proxy sessions",
        "socks".green(),
        "".dimmed()
    );
    crate::mprintln!();

    // --- Automation & Export ---
    crate::mprintln!("  {}", "Automation & Export".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} Execute a resource script",
        "resource <file>".green(),
        "rc".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Save command history to file",
        "makerc <file>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Import nmap results into the workspace",
        "db_import <file>".green(),
        "nmap_import | di".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Save session state to a profile",
        "save_profile <file>".green(),
        "sp".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Load a saved session profile",
        "load_profile <file>".green(),
        "lp".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Log console output to file",
        "spool <file>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Stop console logging",
        "spool off".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Export all data to JSON",
        "export json <f>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Export all data to CSV",
        "export csv <f>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Export human-readable report",
        "export summary <f>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Export self-contained HTML report",
        "export html <f>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Export SARIF v2.1.0 JSON report",
        "export sarif <f>".green(),
        "".dimmed()
    );
    crate::mprintln!();

    // --- Jobs ---
    crate::mprintln!("  {}", "Background Jobs".bold().underline());
    crate::mprintln!();
    crate::mprintln!(
        "    {:<20} {:<24} List background jobs",
        "jobs".green(),
        "j".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Kill a background job",
        "jobs -k <id>".green(),
        "".dimmed()
    );
    crate::mprintln!(
        "    {:<20} {:<24} Clean up finished jobs",
        "jobs clean".green(),
        "".dimmed()
    );
    crate::mprintln!();

    // --- Other ---
    crate::mprintln!(
        "    {:<20} {:<24} Leave the shell",
        "exit".green(),
        "quit | q".dimmed()
    );
    crate::mprintln!();

    // --- Tips ---
    crate::mprintln!(
        "{}",
        "┌──────────────────────────────────────────────────────────────────────────┐".dimmed()
    );
    crate::mprintln!(
        "{}",
        "│  Tips                                                                    │".dimmed()
    );
    crate::mprintln!(
        "{}",
        "├──────────────────────────────────────────────────────────────────────────┤".dimmed()
    );
    crate::mprintln!(
        "  {} Type {} for a man-style page with examples (e.g. {}).",
        ">>".dimmed(),
        "help <command>".cyan().bold(),
        "help run".cyan()
    );
    crate::mprintln!(
        "  {} Chain commands with {} or {}: {}",
        ">>".dimmed(),
        "&".cyan().bold(),
        ";".cyan().bold(),
        "set target 10.0.0.1 & use scanners/smtp_user_enum & run ; use exploits/... & run"
            .to_string()
            .cyan()
    );
    crate::mprintln!(
        "  {} Use {} to set options that apply to all modules.",
        ">>".dimmed(),
        "setg".cyan().bold()
    );
    crate::mprintln!(
        "  {} Use {} to save engagement data.",
        ">>".dimmed(),
        "export json report.json".cyan().bold()
    );
    crate::mprintln!(
        "  {} Max {} chained commands per line.",
        ">>".dimmed(),
        MAX_COMMAND_CHAIN_LENGTH
    );
    crate::mprintln!(
        "{}",
        "└──────────────────────────────────────────────────────────────────────────┘".dimmed()
    );
    crate::mprintln!();
    crate::mprintln!(
        "  {} {}",
        "Topics:".bold(),
        "tommy use info modules find target subnet show_target clear_target run set setg unsetg show_options mass-scan jobs creds hosts services notes loot workspace resource makerc spool export back exit help".dimmed()
    );
    crate::mprintln!();
    crate::mprintln!(
        "  {} Any unresolvable topic name prints its own list, so this line can never drift again.",
        ">>".dimmed()
    );
    crate::mprintln!();
}

/// man-style manual page for a single topic.
fn render_help_topic(topic: &str) {
    let key = topic.trim().to_lowercase();
    let key = key.as_str();

    let canonical: &str = match key {
        "?" | "help" | "h" => "help",
        "guide" | "walkthrough" => "tommy",
        "u" => "use",
        "i" => "info",
        "ls" | "list" | "m" => "modules",
        "f" | "f1" | "search" => "find",
        "t" | "target" | "set_target" | "settarget" => "target",
        "sn" | "set_subnet" | "setsubnet" | "subnet" => "subnet",
        "st" | "show_target" => "show_target",
        "ct" | "clear_target" => "clear_target",
        "go" | "exec" => "run",
        "ra" => "run",
        "sg" => "setg",
        "ug" => "unsetg",
        "so" | "show_options" | "showoptions" => "show_options",
        "svcs" => "services",
        "ws" => "workspace",
        "rc" => "resource",
        "j" => "jobs",
        "b" | "clear" | "reset" => "back",
        "mass-scan" => "mass-scan",
        other => other,
    };

    match canonical {
        "use" => man_page(
            "use",
            "Select a module to work with.",
            &[
                "use <category>/<path>",
                "use <short_name>   # matched on the final path segment",
                "use <category>/<short_name>",
            ],
            "Loads the named module into the shell. The prompt changes to show the selected module. \
             Subsequent `run` and `info` commands target it. Use `back` to deselect. \
             An unknown name produces a 'did you mean' suggestion.",
            &[
                ("use scanners/proxy_scanner", "Load the open-proxy scanner"),
                (
                    "use proxy_scanner",
                    "Same thing — matched on the final segment",
                ),
                (
                    "use exploits/bluetooth/knob_probe",
                    "Bluetooth module, full path",
                ),
                ("u exploits/dos/slowloris", "Alias `u` works identically"),
            ],
            &["info", "modules", "find", "back", "run"],
        ),
        "info" => man_page(
            "info",
            "Print module metadata: description, CVE references, author, rank, disclosure date.",
            &["info [<path>]"],
            "With no argument, shows info for the currently-selected module. With a path, shows info \
             for that module without selecting it.",
            &[
                ("info", "Info for the current module"),
                (
                    "info exploits/dos/slowloris",
                    "Look up a module without loading it",
                ),
                ("i scanners/reflect_scanner", "Alias `i`"),
            ],
            &["use", "modules", "find"],
        ),
        "modules" => man_page(
            "modules",
            "List every available module, grouped by category.",
            &["modules"],
            "Walks the full module registry and prints each one under its category heading \
             (scanners, exploits, creds, plugins).",
            &[("modules", "List everything"), ("ls", "Alias")],
            &["find", "use", "info"],
        ),
        "find" => man_page(
            "find",
            "Search the module registry by keyword.",
            &["find <keyword>"],
            "Case-insensitive substring match against module path, name, and description.",
            &[
                ("find ssh", "Everything mentioning ssh"),
                ("f cve-2024", "CVE search"),
                ("search proxy", "Alias `search`"),
            ],
            &["modules", "use"],
        ),
        "target" => man_page(
            "target",
            "Set the global scan target. Accepts a single IP, a hostname, a CIDR subnet, a comma-separated list, a file of targets, or a mass-scan keyword.",
            &[
                "set target <value>",
                "t <value>                  # alias",
                "target <value>             # alias",
            ],
            "The target persists across modules. Use `show_target` to view, `clear_target` to reset. \
             Special values trigger mass-scan mode: `random` / `0.0.0.0` / `0.0.0.0/0` scan random \
             public IPs; a CIDR scans the subnet; a file path reads one target per line.",
            &[
                ("t 10.0.0.5", "Single host"),
                ("t example.com", "Hostname (resolved before probing)"),
                ("t 10.0.0.0/24", "CIDR — fans out across the subnet"),
                ("t 10.0.0.1,10.0.0.2,10.0.0.3", "Comma-separated list"),
                ("t targets.txt", "One target per line from a file"),
                ("t 0.0.0.0/0", "Internet-wide random-IP mass scan"),
                ("t random", "Same as 0.0.0.0/0"),
            ],
            &["show_target", "clear_target", "subnet", "mass-scan", "run"],
        ),
        "subnet" => man_page(
            "subnet",
            "Shortcut to set the target to a CIDR subnet.",
            &["set subnet <CIDR>", "sn <CIDR>"],
            "Equivalent to `set target <CIDR>` but validates that the argument parses as a CIDR network.",
            &[
                ("sn 192.168.1.0/24", "Scan a /24"),
                ("set subnet 2001:db8::/48", "IPv6 subnet"),
            ],
            &["target", "mass-scan", "run"],
        ),
        "show_target" => man_page(
            "show_target",
            "Print the current target and port settings.",
            &["show_target", "st"],
            "Shows what `run` will use. Also displays the global `port` and `source_port` values if set.",
            &[("st", "Quick check")],
            &["target", "clear_target"],
        ),
        "clear_target" => man_page(
            "clear_target",
            "Forget the current target.",
            &["clear_target", "ct"],
            "After clearing, `run` will require an explicit target or a module-specific prompt.",
            &[("ct", "Reset")],
            &["target"],
        ),
        "run" => man_page(
            "run",
            "Execute the selected module against the current target.",
            &[
                "run",
                "run --config <file.toml>   # run with ephemeral TOML config",
                "run <module> --config <f>  # run specified module with config",
                "run -j                     # run as background job",
                "go                         # alias",
            ],
            "The framework dispatches the target to the module's `run()`. CIDR / file / random \
             targets are automatically fanned out across `concurrency` workers. Every task runs under \
             a shared prompt cache (you answer each prompt once) and a per-task `module_timeout` \
             (default 60s) so a hung host cannot stall the scan.",
            &[
                ("run", "Run foreground"),
                ("run -j", "Run as background job; see `jobs`"),
                (
                    "setg concurrency 200 & run",
                    "Raise parallelism for the next run",
                ),
                ("setg module_timeout 30 & run", "Cap per-host time at 30s"),
            ],
            &["mass-scan", "jobs", "setg"],
        ),
        "set" => man_page(
            "set",
            "Set any option. Works for target, port, source_port, and all global options. \
             Accepts Metasploit aliases (RHOST, RPORT, LPORT, THREADS).",
            &["set <key> <value>", "set target <ip/cidr/file>"],
            "The `set` and `setg` commands are interchangeable — both store values in the same \
             global options store (~/.rustsploit/global_options.json). Values persist across modules \
             and shell sessions. Every module prompt checks global options before prompting interactively.\n\n\
             During mass scans (CIDR/file/multi-target), all per-host tasks share the same settings.\n\n\
             Metasploit aliases: RHOST/RHOSTS→target, RPORT→port, LPORT→source_port, THREADS→concurrency.",
            &[
                ("set target 10.0.0.0/24", "Target a subnet"),
                ("set port 8080", "All modules use port 8080"),
                ("set source_port 53", "Bind outgoing TCP/UDP to port 53"),
                ("set concurrency 200", "200 concurrent tasks in mass scan"),
                ("set timeout 15", "15s per-module timeout"),
                ("set threads 100", "Alias for concurrency"),
                ("set RPORT 443", "Metasploit alias for port"),
                (
                    "set wordlist /path/to/list",
                    "Default wordlist for brute-force",
                ),
                (
                    "set config profiles/fast.toml",
                    "Active ephemeral TOML config profile",
                ),
            ],
            &["setg", "unsetg", "show_options", "mass-scan"],
        ),
        "setg" => man_page(
            "setg",
            "Set a global option (identical to `set` — both persist to the same store).",
            &["setg <key> <value>", "sg <key> <value>"],
            "Values are stored in ~/.rustsploit/global_options.json. Consulted by every \
             module prompt after per-run `custom_prompts` but before interactive stdin. \
             Accepts Metasploit aliases (RHOST, RPORT, LPORT, THREADS).\n\n\
             Key options: port, source_port, concurrency, timeout, max_random_hosts, \
             honeypot_detection, prescan, wordlist, verbose.",
            &[
                ("setg concurrency 200", "Run 200 tasks in parallel"),
                ("setg max_random_hosts 100000", "Scan up to 100k random IPs"),
                ("setg timeout 30", "Per-task timeout (seconds)"),
                (
                    "setg honeypot_detection n",
                    "Disable the pre-scan honeypot check",
                ),
                ("setg source_port 53", "Bind TCP/UDP connections to port 53"),
                ("setg THREADS 100", "Metasploit alias for concurrency"),
                (
                    "setg wordlist /usr/share/wordlists/rockyou.txt",
                    "Default wordlist for brute-force modules",
                ),
            ],
            &["set", "unsetg", "show_options", "mass-scan"],
        ),
        "unsetg" => man_page(
            "unsetg",
            "Remove a global option. Also available as 'unset'.",
            &["unsetg <key>", "unset <key>", "ug <key>"],
            "Deletes the key from ~/.rustsploit/global_options.json. Accepts Metasploit aliases.",
            &[
                ("unsetg concurrency", "Revert to default concurrency (50)"),
                ("unset RPORT", "Remove port override"),
            ],
            &["set", "setg", "show_options"],
        ),
        "show_options" => man_page(
            "show_options",
            "Display all current settings: target, port, source_port, concurrency, and more.",
            &["show options", "show_options", "so"],
            "Shows the complete configuration including target state, all global options, \
             Metasploit alias mappings, and the currently selected module.",
            &[("so", "Quick look at all settings")],
            &["set", "setg", "unsetg"],
        ),
        "mass-scan" => man_page(
            "mass-scan",
            "How mass-scan mode works and how to tune it.",
            &[
                "set target 0.0.0.0/0       # internet-wide random IPs",
                "set target random          # same",
                "set target 10.0.0.0/16     # full subnet",
                "set target targets.txt     # one IP or host per line",
            ],
            "When the target is `random`, `0.0.0.0[/0]`, a CIDR, or a readable file path, the \
             framework enters batch mode: it enables a shared prompt cache (first task prompts, the \
             rest read the cached answer), suppresses banners / per-host verbose output, and fans \
             the module out across `concurrency` async tasks. Each task runs under a per-IP \
             `module_timeout` — a slow or hung host cannot starve the scan. Honeypot IPs are skipped \
             unless disabled. Hit lines (`[+] host:port ...`) still print; noise does not.",
            &[
                (
                    "setg concurrency 200 & t 0.0.0.0/0 & use scanners/proxy_scanner & run",
                    "Mass-scan proxies with 200 workers",
                ),
                (
                    "setg max_random_hosts 50000 & t random & use scanners/reflect_scanner & run",
                    "Sample 50k random public IPs for UDP amplifiers",
                ),
                (
                    "t 10.0.0.0/16 & use scanners/ssh_scanner & ra",
                    "Full /16 subnet sweep",
                ),
                (
                    "setg module_timeout 20 & t targets.txt & use creds/generic/ssh_bruteforce & run",
                    "File-based list with aggressive 20s per-host timeout",
                ),
                (
                    "setg honeypot_detection n",
                    "Skip the pre-scan honeypot probe (faster, noisier)",
                ),
            ],
            &["target", "setg", "run", "jobs"],
        ),
        "jobs" => man_page(
            "jobs",
            "Manage background module runs (started with `run -j`).",
            &["jobs", "jobs -k <id>", "jobs clean"],
            "Lists running/completed jobs with their id, module, target, and status. `-k <id>` \
             terminates a running job. `clean` drops finished ones from the table.",
            &[
                (
                    "t 10.0.0.0/24 & use scanners/ping_sweep & run -j",
                    "Kick off a background subnet sweep",
                ),
                ("j", "List jobs"),
                ("jobs -k 3", "Kill job 3"),
                ("jobs clean", "Tidy up"),
            ],
            &["run"],
        ),
        "creds" => man_page(
            "creds",
            "Manage captured credentials in the workspace.",
            &["creds", "creds add", "creds search <query>"],
            "Credentials collected by brute-force and auth-bypass modules land here automatically. \
             Data lives in the active workspace (see `workspace`).",
            &[
                ("creds", "List everything"),
                ("creds add", "Add one interactively"),
                (
                    "creds search admin",
                    "Find creds whose user/pass/service matches",
                ),
            ],
            &["workspace", "export"],
        ),
        "hosts" => man_page(
            "hosts",
            "Manage tracked hosts in the workspace.",
            &["hosts", "hosts add <ip>"],
            "Automatically populated by scanner modules; you can also add entries manually.",
            &[
                ("hosts", "List hosts"),
                ("hosts add 10.0.0.5", "Track a host manually"),
            ],
            &["services", "notes", "workspace"],
        ),
        "services" => man_page(
            "services",
            "Track discovered network services.",
            &[
                "services                                        # list",
                "services add                                    # prompt for each field",
                "services add <host> <port> <service>            # one-shot, tcp",
                "services add <host> <port> <proto> <service>    # one-shot, explicit protocol",
                "services delete <host> <port> [protocol]        # delete by host+port",
                "services clear                                  # drop every service, keep hosts",
                "svcs                                            # alias",
            ],
            "A one-shot `add` never prompts — the remaining fields take their defaults — so it is safe in a resource script. `add` refuses a host that \\
             `hosts` has not tracked, rather than leaving an orphan row that `hosts delete` could never clean up.",
            &[
                (
                    "hosts add 10.0.0.5 & services add 10.0.0.5 22 ssh",
                    "Track the host, then its service",
                ),
                ("services add 10.0.0.5 80 tcp http", "Explicit protocol"),
                ("services delete 10.0.0.5 22", "Remove one service"),
                (
                    "services clear",
                    "Re-enumerate without losing the host list",
                ),
            ],
            &["hosts", "notes", "loot"],
        ),
        "notes" => man_page(
            "notes",
            "Attach a free-text note to a host.",
            &["notes <ip> <text>"],
            "Notes show up alongside the host in `hosts` and in JSON/CSV exports.",
            &[(
                "notes 10.0.0.5 owned via cve-2024-12345",
                "Record the finding",
            )],
            &["hosts", "export"],
        ),
        "loot" => man_page(
            "loot",
            "List collected loot (file contents dumped from exploits).",
            &["loot"],
            "Loot is populated by modules that extract data (LFI, file-read, exfil). Each entry \
             records source IP, path, mime type, and captured bytes.",
            &[("loot", "Browse")],
            &["export"],
        ),
        "workspace" => man_page(
            "workspace",
            "Show or switch the active workspace.",
            &["workspace", "workspace <name>", "ws"],
            "Each workspace has its own hosts/services/creds/loot store under ~/.rustsploit/workspaces.",
            &[
                ("ws", "Show current"),
                (
                    "workspace acme",
                    "Switch to workspace 'acme' (created if absent)",
                ),
            ],
            &["creds", "hosts", "export"],
        ),
        "resource" => man_page(
            "resource",
            "Execute commands from a resource-script file (one command per line).",
            &["resource <file>", "rc <file>"],
            "Behaves as if you typed each line at the prompt. Lines starting with `#` are comments. \
             Use `makerc` to capture history into a new file.",
            &[
                ("rc scans/proxy_sweep.rc", "Replay a recorded session"),
                ("makerc last_run.rc", "Save recent history"),
            ],
            &["makerc", "spool"],
        ),
        "makerc" => man_page(
            "makerc",
            "Save command history into a resource-script file.",
            &["makerc <file>"],
            "Pairs with `resource` to replay sessions.",
            &[("makerc recon.rc", "Snapshot current session")],
            &["resource"],
        ),
        "history" => man_page(
            "history",
            "Show the persisted command history, newest first.",
            &["history"],
            "The history lives in ~/.rustsploit/history.txt and survives across \
             sessions. Ctrl-R searches it interactively while the shell is running.",
            &[("history", "Show the last 200 commands")],
            &["makerc", "resource"],
        ),
        "spool" => man_page(
            "spool",
            "Log all console output to a file.",
            &["spool <file>", "spool off", "spool"],
            "Writes a tee of everything the shell prints (stdout AND diagnostics) until you run `spool off`. The path is relative to the CWD; absolute paths are rejected. Starting a second spool closes the first one with a `# Spool ended …` trailer and warns you — it never silently abandons a transcript.",
            &[
                ("spool session.log", "Start spooling"),
                ("spool", "Show what is currently active"),
                ("spool off", "Stop and finalise the file"),
            ],
            &["export"],
        ),
        "export" => man_page(
            "export",
            "Export the current workspace (hosts, services, creds, loot, notes) to a file.",
            &[
                "export json <file>",
                "export csv <file>",
                "export summary <file>",
                "export html <file>",
                "export sarif <file>",
            ],
            "`json` is machine-readable; `csv` is per-table; `summary` is a human report; \
             `html` is a self-contained HTML report (secrets redacted); `sarif` is SARIF v2.1.0 \
             JSON for code-scanning / IDE tools (secrets redacted).",
            &[
                ("export json report.json", "Full machine-readable dump"),
                ("export csv findings.csv", "Flat CSV for spreadsheets"),
                ("export summary report.md", "Human-readable markdown report"),
                ("export html report.html", "Self-contained HTML report"),
                ("export sarif report.sarif", "SARIF v2.1.0 JSON report"),
            ],
            &["creds", "hosts", "services", "loot", "workspace"],
        ),
        "back" => man_page(
            "back",
            "Deselect the current module (the target is preserved).",
            &["back", "b", "clear", "reset"],
            "Returns to the top-level prompt. The last-used target is preserved; use \
             `clear_target` to drop it.",
            &[("b", "Drop back to the root prompt")],
            &["use", "clear_target"],
        ),
        "exit" => man_page(
            "exit",
            "Leave the rsf shell.",
            &["exit", "quit", "q"],
            "Active background jobs are cancelled; workspace data is persisted.",
            &[("q", "Fastest way out")],
            &[],
        ),
        "help" => man_page(
            "help",
            "Show command help. With no argument prints the full command list; with a topic prints a man-style page with examples.",
            &["help", "help <topic>", "? <topic>"],
            "Topics mirror command names and their aliases, plus the meta-topic `mass-scan`.",
            &[
                ("help", "Full command reference"),
                ("help run", "Man page for `run`"),
                ("help mass-scan", "How mass-scan mode works"),
                ("? setg", "Alias"),
            ],
            &["mass-scan", "setg", "run", "tommy"],
        ),
        "tommy" => man_page(
            "tommy",
            "Friendly interactive walk-through guide for new users. Pages step you through every major rustsploit feature with examples you can copy and try.",
            &["tommy", "guide", "walkthrough"],
            "Navigate with single keys: `d` (or Enter) for the next page, `a` for the previous page, `q` to quit. Type a page number to jump directly to it. Type `h` inside the guide for the full key list. The guide is read-only — running it never changes any settings.",
            &[("tommy", "Start at page 1"), ("guide", "Alias")],
            &["help", "modules", "use", "run"],
        ),
        // ── Reachable commands that had no manual page ─────────────────────
        // Each of these was fully wired in the dispatcher and listed in the
        // command palette, but `help <topic>` answered "No help topic".
        "sessions" => man_page(
            "sessions",
            "Manage reverse sessions and the listener that accepts them.",
            &[
                "sessions                    # list active sessions",
                "sessions start [port]       # start a reverse-TCP listener",
                "ss                          # alias",
            ],
            "`sessions start` binds a TCP listener (default port 4444) and registers it in the \
             session store; every connection it accepts becomes a session with its own reader task. \
             Transient `accept()` failures (ECONNABORTED, EMFILE, ENOBUFS) are logged and retried, so a \
             burst of connections cannot kill the listener. `sessions` lists each session with its id, \
             peer address, type and last-active time.",
            &[
                ("sessions start 4444", "Listen on the default port"),
                ("sessions start 9001", "Listen on a custom port"),
                ("sessions", "See who connected"),
            ],
            &["socks", "set", "run"],
        ),
        "socks" => man_page(
            "socks",
            "List the SOCKS proxy manager's live sessions and their socket state.",
            &["socks"],
            "Mirrors every active session's socket into the proxy manager when the session is accepted, \
             and releases it when the session ends. An entry's `stream` is present while the session's \
             reader still holds it, so a row here is a live socket, not a stale record.",
            &[("socks", "Show registered sessions")],
            &["sessions"],
        ),
        "desktop" => man_page(
            "desktop",
            "Desktop-environment integration: report what was detected and send a test notification.",
            &["desktop", "desktop notify <message>", "de"],
            "Detects the running desktop (KDE Plasma and GNOME both implement \
             org.freedesktop.Notifications) and whether a notification daemon is reachable. \
             `desktop notify` sends a test notification so the operator can confirm the channel \
             works before relying on it. On a headless box this degrades to a no-op.",
            &[
                ("desktop", "Show the detected environment"),
                (
                    "desktop notify engagement started",
                    "Send a test notification",
                ),
            ],
            &["run", "export"],
        ),
        "db_import" => man_page(
            "db_import",
            "Import nmap XML results into the workspace.",
            &["db_import <file>", "nmap_import <file>", "di <file>"],
            "Reads an nmap XML report and merges every discovered host and service into the tracked \
             workspace, so a scan taken elsewhere becomes targetable by every rustsploit module \
             without re-probing. Run nmap with `-oX out.xml` to produce the input. A missing or \
             malformed file is reported as an error, not silently skipped.",
            &[
                ("nmap -oX scan.xml 10.0.0.0/24", "Produce the input first"),
                ("db_import scan.xml", "Import the report"),
            ],
            &["hosts", "services", "target", "run"],
        ),
        "save_profile" => man_page(
            "save_profile",
            "Save the current session state — module, target and options — to a profile file.",
            &["save_profile <file>", "sp <file>"],
            "A profile is a convenient way to restore an engagement's shell state: the selected \
             module, the target and every global option in force. Pair it with `load_profile` to \
             resume a session, or with `makerc` to replay the command history instead.",
            &[(
                "save_profile client-a.toml",
                "Save before switching workspace",
            )],
            &["load_profile", "makerc", "resource", "workspace"],
        ),
        "load_profile" => man_page(
            "load_profile",
            "Restore a session profile saved with `save_profile`.",
            &["load_profile <file>", "lp <file>"],
            "Re-applies the module, target and options the profile recorded. A missing or corrupt \
             file is reported as an error rather than silently leaving the shell in a half-applied \
             state.",
            &[("load_profile client-a.toml", "Resume an engagement")],
            &["save_profile", "workspace", "target"],
        ),
        _ => {
            crate::mprintln!();
            crate::mprintln!("{}", format!("No help topic '{}'.", topic).yellow());
            crate::mprintln!();
            crate::mprintln!(
                "{} {}",
                "Available topics:".bold(),
                "tommy use info modules find target subnet show_target clear_target run set setg unsetg show_options mass-scan jobs creds hosts services notes loot workspace resource makerc spool export back exit help".dimmed()
            );
            crate::mprintln!();
            crate::mprintln!();
        }
    }
}

/// Format a man-style manual page: NAME / SYNOPSIS / DESCRIPTION / EXAMPLES / SEE ALSO.
fn man_page(
    name: &str,
    tagline: &str,
    synopsis: &[&str],
    description: &str,
    examples: &[(&str, &str)],
    see_also: &[&str],
) {
    crate::mprintln!();
    crate::mprintln!(
        "{}",
        format!(
            "{}(1)                                                        RustSploit Manual",
            name.to_uppercase()
        )
        .dimmed()
    );
    crate::mprintln!();
    crate::mprintln!("{}", "NAME".bold());
    crate::mprintln!("    {} — {}", name.green().bold(), tagline);
    crate::mprintln!();
    crate::mprintln!("{}", "SYNOPSIS".bold());
    for line in synopsis {
        crate::mprintln!("    {}", line.cyan());
    }
    crate::mprintln!();
    crate::mprintln!("{}", "DESCRIPTION".bold());
    for line in wrap_paragraph(description, 74) {
        crate::mprintln!("    {}", line);
    }
    crate::mprintln!();
    if !examples.is_empty() {
        crate::mprintln!("{}", "EXAMPLES".bold());
        for (cmd, note) in examples {
            crate::mprintln!("    {}", format!("rsf> {}", cmd).cyan().bold());
            crate::mprintln!("        {}", note.dimmed());
            crate::mprintln!();
        }
    }
    if !see_also.is_empty() {
        crate::mprintln!("{}", "SEE ALSO".bold());
        let list = see_also
            .iter()
            .map(|s| format!("help {}", s))
            .collect::<Vec<_>>()
            .join(", ");
        crate::mprintln!("    {}", list.dimmed());
        crate::mprintln!();
    }
}

/// Wrap a paragraph to `width` columns on whitespace boundaries.
fn wrap_paragraph(text: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if line.is_empty() {
            line.push_str(word);
        } else if line.len() + 1 + word.len() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            out.push(std::mem::take(&mut line));
            line.push_str(word);
        }
    }
    if !line.is_empty() {
        out.push(line);
    }
    out
}

async fn prompt_string_default(message: &str, default: &str) -> io::Result<String> {
    crate::mprint!("{} [{}]: ", message, default);
    io::stdout().flush()?;
    let input = tokio::task::spawn_blocking(|| {
        let mut s = String::new();
        io::stdin().read_line(&mut s).map(|_| s)
    })
    .await
    .map_err(io::Error::other)??;

    // Length check
    if input.len() > MAX_PROMPT_INPUT_LENGTH {
        crate::mprintln!(
            "{}",
            format!(
                "Input too long (max {} characters). Using default.",
                MAX_PROMPT_INPUT_LENGTH
            )
            .yellow()
        );
        return Ok(default.to_string());
    }

    let trimmed = input.trim();

    if trimmed.is_empty() {
        return Ok(default.to_string());
    }

    // Check for control characters
    if trimmed.chars().any(|c| c.is_control()) {
        crate::mprintln!(
            "{}",
            "Input cannot contain control characters. Using default.".yellow()
        );
        return Ok(default.to_string());
    }

    // If this looks like a URL, validate it
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        if trimmed.len() > MAX_URL_LENGTH {
            crate::mprintln!(
                "{}",
                format!(
                    "URL too long (max {} characters). Using default.",
                    MAX_URL_LENGTH
                )
                .yellow()
            );
            return Ok(default.to_string());
        }

        if Url::parse(trimmed).is_err() {
            crate::mprintln!("{}", "Invalid URL format. Using default.".yellow());
            return Ok(default.to_string());
        }
    }

    Ok(trimmed.to_string())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedRunArgs {
    background: bool,
    config_path: Option<String>,
    module: Option<String>,
}

/// Parse `run [-j|--job] [--config <file>] [<module>]` without silently
/// discarding unknown tokens (e.g. `run -j 1.2.3.4` remains an explicit error).
fn parse_run_args(rest: &str) -> Result<ParsedRunArgs> {
    let mut parsed = ParsedRunArgs::default();
    let mut tokens = rest.split_whitespace().peekable();
    while let Some(tok) = tokens.next() {
        if tok == "-j" || tok == "--job" {
            parsed.background = true;
        } else if tok == "--config" || tok == "-c" {
            let Some(path) = tokens.next() else {
                return Err(anyhow::anyhow!(
                    "'run {tok}' requires a TOML config file path"
                ));
            };
            if parsed.config_path.is_some() {
                return Err(anyhow::anyhow!(
                    "'run' accepts at most one --config <file> argument"
                ));
            }
            parsed.config_path = Some(path.to_string());
        } else if let Some(path) = tok.strip_prefix("--config=") {
            if path.is_empty() {
                return Err(anyhow::anyhow!(
                    "'run --config=' requires a non-empty file path"
                ));
            }
            if parsed.config_path.is_some() {
                return Err(anyhow::anyhow!(
                    "'run' accepts at most one --config <file> argument"
                ));
            }
            parsed.config_path = Some(path.to_string());
        } else if tok.starts_with('-') {
            return Err(anyhow::anyhow!("Unknown flag '{}' for 'run'", tok));
        } else if parsed.background && parsed.config_path.is_none() && parsed.module.is_none() {
            // Preserve the existing contract: `run -j 1.2.3.4` is rejected
            // rather than treating an IP/extra argument as a module or target.
            if !tok.contains('/') {
                return Err(anyhow::anyhow!(
                    "'run -j' takes no extra target arguments ('{}'). Set the target separately — e.g. 'set target <value>' then 'run -j'.",
                    tok
                ));
            }
            parsed.module = Some(tok.to_string());
        } else if parsed.module.is_none() {
            parsed.module = Some(tok.to_string());
        } else {
            return Err(anyhow::anyhow!(
                "Unexpected extra argument '{}' for 'run'. Usage: run [-j] [--config <file>] [<module>]",
                tok
            ));
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod run_args_tests {
    use super::{ParsedRunArgs, parse_run_args};

    fn check(cond: bool, msg: &str) -> anyhow::Result<()> {
        if cond {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", msg))
        }
    }

    #[test]
    fn parses_bare_job_config_and_module_forms() -> anyhow::Result<()> {
        check(
            parse_run_args("")? == ParsedRunArgs::default(),
            "bare run failed",
        )?;
        check(
            parse_run_args("-j")?
                == ParsedRunArgs {
                    background: true,
                    config_path: None,
                    module: None,
                },
            "run -j failed",
        )?;
        check(
            parse_run_args("scanners/port_scanner --config fast.toml -j")?
                == ParsedRunArgs {
                    background: true,
                    config_path: Some("fast.toml".to_string()),
                    module: Some("scanners/port_scanner".to_string()),
                },
            "combined form failed",
        )?;
        check(
            parse_run_args("--config=fast.toml")?
                == ParsedRunArgs {
                    background: false,
                    config_path: Some("fast.toml".to_string()),
                    module: None,
                },
            "--config= form failed",
        )
    }

    #[test]
    fn rejects_invalid_run_args() -> anyhow::Result<()> {
        check(
            parse_run_args("-j 1.2.3.4").is_err(),
            "run -j <ip> must fail",
        )?;
        check(
            parse_run_args("--config").is_err(),
            "missing config path must fail",
        )?;
        check(parse_run_args("--bogus").is_err(), "unknown flag must fail")?;
        check(
            parse_run_args("a b").is_err(),
            "multiple positional args must fail",
        )
    }
}
