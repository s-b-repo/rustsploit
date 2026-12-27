// src/utils/creds_helper.rs
//
// Shared single-target credential brute-force harness. Modules supply only
// the protocol probe closure; the harness handles wordlist prompting,
// TCP precheck, generic engine wiring, result printing, loot persistence,
// and workspace tracking.
//
// All scheduler fan-out (CIDR / random / file / multi) happens **outside**
// this helper — modules see one host per `run()` invocation.

use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use colored::Colorize;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::utils::bruteforce::{
    BruteforceResult, StopMode, StreamingInputs, StreamingState, extend_errors_capped,
    resolve_stop_mode_async, run_bruteforce_streaming, run_bruteforce_with_abort,
};
use crate::utils::wordlist::load_lines_cached;
use crate::utils::{
    BruteforceConfig, LoginResult, STREAMING_THRESHOLD, cfg_prompt_default,
    cfg_prompt_existing_file, cfg_prompt_int_range, cfg_prompt_yes_no, file_size,
    generate_combos_mode, generate_mask_passwords, is_mac_addr, load_credential_file,
    normalize_target, parse_combo_mode, run_bruteforce,
};

/// Per-host bruteforce concurrency cap when running inside a mass-scan fan-out.
/// The scheduler already parallelises across hosts, so this keeps the total open
/// socket count (scheduler_hosts x this) well under typical RLIMIT_NOFILE.
const BATCH_PER_HOST_CONCURRENCY: usize = 4;

/// `read_exact` with a wall-clock timeout, flattened to a single
/// `io::Result<()>`. Avoids the nested-match `Ok(Ok(_)) / Ok(Err) / Err(_)`
/// pattern that's easy to miswrite.
pub(crate) async fn read_exact_with_timeout<R>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Duration,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncReadExt + Unpin,
{
    tokio::time::timeout(deadline, reader.read_exact(buf))
        .await
        .map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, format!("read timeout: {e}"))
        })??;
    Ok(())
}

/// TCP connect with a wall-clock timeout and global source port support.
pub(crate) async fn connect_with_timeout(
    addr: &str,
    deadline: Duration,
) -> std::io::Result<tokio::net::TcpStream> {
    crate::utils::network::tcp_connect_str(addr, deadline).await
}

/// Effective service port for a brute-force run, in precedence order:
/// per-request `custom_prompts["port"]` (API/MCP callers) → `setg port` →
/// the module default. Port 0 is never usable and always falls through.
/// Shared by [`run`] and the bespoke single-probe modules (ftp_anonymous)
/// so every creds module resolves the port the same way.
pub(crate) fn effective_port(default_port: u16) -> u16 {
    let config = crate::config::get_module_config();
    if let Some(raw) = config.custom_prompts.get("port") {
        match raw.trim().parse::<u16>() {
            Ok(p) if p > 0 => return p,
            Ok(_) => tracing::warn!("ignoring per-request port prompt '0'"),
            Err(e) => {
                tracing::warn!("ignoring invalid per-request port prompt '{raw}': {e}")
            }
        }
    }
    crate::tenant::resolve()
        .global_options()
        .try_get("port")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(default_port)
}

async fn effective_port_async(default_port: u16) -> u16 {
    let config = crate::config::get_module_config();
    if let Some(raw) = config.custom_prompts.get("port") {
        match raw.trim().parse::<u16>() {
            Ok(p) if p > 0 => return p,
            Ok(_) => tracing::warn!("ignoring per-request port prompt '0'"),
            Err(e) => {
                tracing::warn!("ignoring invalid per-request port prompt '{raw}': {e}")
            }
        }
    }
    crate::tenant::resolve()
        .global_options()
        .get("port")
        .await
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(default_port)
}

/// True only for a genuine SSH authentication rejection (a wrong password),
/// which is a definitive negative. libssh2 surfaces this as
/// LIBSSH2_ERROR_AUTHENTICATION_FAILED (-18) or PUBLICKEY_UNVERIFIED (-19);
/// every other code (socket recv/send, timeout, KEX, method-not-supported)
/// is a transport/negotiation fault that must be retried, not recorded as a
/// wrong credential. Shared by ssh_bruteforce and ssh_spray, which each used
/// to carry a private copy of this classifier.
pub(crate) fn is_ssh_auth_rejection(e: &ssh2::Error) -> bool {
    matches!(
        e.code(),
        ssh2::ErrorCode::Session(-18) | ssh2::ErrorCode::Session(-19)
    )
}

/// Per-module configuration — keeps the call site small.
pub(crate) struct CredsRun {
    pub service_name: &'static str,
    pub default_port: u16,
    /// Module path used as `source_module` in loot, also drives prompt
    /// cache keys (`module_path::option_name`).
    pub source_module: &'static str,
    /// Default credentials always tried first. Empty → wordlist-only.
    pub defaults: &'static [(&'static str, &'static str)],
    /// True if the protocol uses passwords only (no usernames). Disables
    /// the username-wordlist prompt.
    pub password_only: bool,
    /// Skip the TCP precheck. The precheck connects with TCP, which would
    /// always fail for a UDP-only service (L2TP/1701, SNMP, …) and make the
    /// module return before attempting anything.
    pub skip_precheck: bool,
}

/// Run a single-target credential probe with prompt-driven wordlists +
/// the generic `run_bruteforce` engine. The scheduler hands us one target
/// per call (CIDR / random / file fan-out happens at the scheduler tier).
///
/// `probe` receives `(host, port, username, password)` and returns a
/// `LoginResult`. It owns any protocol-specific state (TLS flags, timeouts,
/// session secrets) by capturing in the closure.
pub(crate) async fn run<F, Fut>(ctx: &ModuleCtx, cfg: CredsRun, probe: F) -> Result<ModuleOutcome>
where
    F: Fn(String, u16, String, String, Duration) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = LoginResult> + Send,
{
    let target = ctx
        .target
        .as_single()
        .with_context(|| format!("{} requires a single-host target", cfg.source_module))?;
    if !crate::utils::is_batch_mode() {
        crate::mprintln!(
            "{}",
            format!("=== {} brute-force ===", cfg.service_name)
                .bold()
                .cyan()
        );
    }

    // Parse target → host:port. `effective_port` honours a per-request port
    // prompt, then `setg port`, then the module default — so
    // `setg port 2323; use creds/generic/telnet_bruteforce; run` probes 2323
    // instead of silently falling back to 23, and an API caller's
    // `{"port": "2323"}` prompt is honoured too.
    let (host, port) = parse_host_port(target, effective_port_async(cfg.default_port).await)?;

    // Prompt for wordlists FIRST, before any network work. cfg_prompt_*
    // answers are cached across the batch, so a /16 scan asks once — and the
    // scheduler's prompt-harvest dry run (`ctx.prompt_only`, placeholder host
    // 0.0.0.1) must be able to drive these prompts. The old order ran the TCP
    // precheck first, which against 0.0.0.1 simply reported "closed" and
    // returned before prompting, so mass-scan batches never harvested.
    // batch via the prompt cache, so a /16 scan asks once.
    // Wordlists are OPTIONAL when the module ships built-in defaults. A missing
    // wordlist (e.g. an unattended mass scan with no `setg password_wordlist`)
    // falls back to defaults-only instead of erroring on every host — which is
    // what made bruteforce mass-scans look stuck/broken. If the module has no
    // defaults, a wordlist is still required.
    let have_defaults = !cfg.defaults.is_empty();
    // Hydra `-C` exclusive mode: `setg credential_file_only y` makes the
    // credential file the ONLY credential source. This flag used to be read
    // AFTER the wordlist prompts, so a file-only run still prompted for
    // (and failed on a missing) username/password wordlist before the
    // credential file was ever read. Determine the mode up front and skip
    // the wordlist prompts entirely in file-only mode.
    let cred_file_only = opt_bool("credential_file_only").await;
    if cred_file_only && opt_str("credential_file").await.is_none() {
        return Err(anyhow!(
            "credential_file_only is set but no credential_file is configured — setg credential_file <path>"
        ));
    }
    let username_path: Option<String> = if cfg.password_only || cred_file_only {
        None
    } else {
        match cfg_prompt_existing_file("username_wordlist", "Username wordlist").await {
            Ok(p) => Some(p),
            Err(e) if have_defaults => {
                tracing::debug!(
                    "{}: no username wordlist ({e}); using built-in defaults only",
                    cfg.service_name
                );
                None
            }
            Err(e) => return Err(e),
        }
    };
    let password_path: Option<String> = if cred_file_only {
        None
    } else {
        match cfg_prompt_existing_file("password_wordlist", "Password wordlist").await {
            Ok(p) => Some(p),
            Err(e) if have_defaults => {
                tracing::debug!(
                    "{}: no password wordlist ({e}); using built-in defaults only",
                    cfg.service_name
                );
                None
            }
            Err(e) => return Err(e),
        }
    };
    // `cartesian` = full cross-product (every user × every password);
    // `paired` = user[i] with pass[i]. (cred-file mode is not implemented here.)
    let combo_input =
        cfg_prompt_default("combo_mode", "Combo mode (cartesian / paired)", "cartesian").await?;
    let mode = parse_combo_mode(&combo_input);
    // `cfg_prompt_int_range` already clamps to 1..=256, so the conversion
    // cannot fail; the fallback is the prompt default, never a truncation.
    let mut concurrency = match usize::try_from(
        cfg_prompt_int_range("concurrency", "Concurrency", 16, 1, 256).await?,
    ) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("concurrency out of range ({e}); using 16");
            16
        }
    };
    // In a mass-scan fan-out the scheduler already runs many hosts concurrently,
    // so a high PER-HOST bruteforce concurrency multiplies into the total open
    // socket count (e.g. 50 hosts x 16 = 800) and can blow past RLIMIT_NOFILE.
    // Cap per-host concurrency in batch mode; the scheduler supplies the breadth.
    if crate::utils::is_batch_mode() {
        concurrency = concurrency.min(BATCH_PER_HOST_CONCURRENCY);
    }
    let timeout_secs = match u64::try_from(
        cfg_prompt_int_range("timeout", "Per-attempt timeout (seconds)", 5, 1, 60).await?,
    ) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!("timeout out of range ({e}); using 5");
            5
        }
    };
    let stop_on_success =
        cfg_prompt_yes_no("stop_on_success", "Stop on first success?", true).await?;

    // Prompt-harvest dry run: the scheduler invoked us against a placeholder
    // host purely to collect the answers above. Return before any network
    // work (precheck, wordlist loads, engine) — see `ModuleCtx::prompt_only`.
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    // Quick TCP precheck — skip the attempt loop for closed ports during big
    // batch scans. Skipped for UDP transports, where a TCP connect can never
    // succeed. (Runs after prompting now; the prompt cache makes the
    // prompt-first cost one round-trip per batch, not per host.)
    if !cfg.skip_precheck && !is_port_open(&host, port).await {
        if !crate::utils::is_batch_mode() {
            crate::mprintln!(
                "{}",
                format!("[-] {}:{} closed/filtered — skipping", host, port).dimmed()
            );
        }
        return Ok(ModuleOutcome::ok());
    }

    // Cached loads: in a fan-out the same wordlist files are re-read once per
    // host invocation — the stat-keyed cache turns that into one read per
    // batch (and the eager path below borrows the shared lists in place).
    // Only synthesize an empty username when the protocol is genuinely
    // password-only; otherwise a missing username wordlist (defaults-only
    // fallback) must not cross-product an empty username against passwords.
    let usernames: Arc<Vec<String>> = match username_path.as_deref() {
        Some(p) => load_lines_cached(p)?,
        None if cfg.password_only => Arc::new(vec![String::new()]),
        None => Arc::new(Vec::new()),
    };

    // Large password lists must NOT go through `load_lines` — its 100 MB
    // `MAX_FILE_SIZE` cap turns a big rockyou-class list into a hard error.
    // Instead, route them into the streaming brute-force engine, which reads
    // the file in bounded batches. Small files keep the exact eager path.
    // Hydra `-C` exclusive mode: when `setg credential_file_only y`, the combo
    // file replaces the user/pass lists, so the password wordlist (and its
    // streaming path) is ignored entirely.
    let stream_passwords = !cred_file_only
        && !usernames.is_empty()
        && password_path
            .as_deref()
            .map(|p| file_size(p) >= STREAMING_THRESHOLD)
            .unwrap_or(false);

    // For the small-file path we load eagerly so we can validate emptiness and
    // preserve the historical "defaults first" combo ordering. No password
    // wordlist (defaults-only mode) yields an empty list — the defaults below
    // still run.
    let passwords: Arc<Vec<String>> = if stream_passwords {
        Arc::new(Vec::new())
    } else {
        match password_path.as_deref() {
            Some(p) => load_lines_cached(p)?,
            None => Arc::new(Vec::new()),
        }
    };

    if !cfg.password_only && username_path.is_some() && usernames.is_empty() {
        return Err(anyhow!("Username wordlist is empty"));
    }
    // An empty password set is only an error when there are no built-in defaults
    // to fall back on; otherwise defaults-only is a valid run. In
    // credential-file-only mode the passwords legitimately come from the
    // combo file, never from a wordlist.
    if !stream_passwords && passwords.is_empty() && !have_defaults && !cred_file_only {
        return Err(anyhow!(
            "Password wordlist is empty and module has no built-in defaults"
        ));
    }

    // Defaults are the highest-yield rows. In the eager path they go first; in
    // the streaming path they're passed as `extra_combos` (the engine runs them
    // after the streamed batches).
    let mut defaults: Vec<(String, String)> = cfg
        .defaults
        .iter()
        .map(|(u, p)| (u.to_string(), p.to_string()))
        .collect();

    // Hydra-style `-e nsr`: for each username also try an empty password (null),
    // the username as its own password (same), and the reversed username. Opt in
    // via `setg cred_extras <subset of n/s/r>` (e.g. "nsr"); default off. Appended
    // to the high-yield "defaults first" rows so they run before the wordlist.
    // Skipped for password-only services (no username to derive from).
    if !cfg.password_only {
        let extras = cred_extras().await;
        if extras.any() {
            for u in usernames.iter() {
                if u.is_empty() {
                    continue;
                }
                if extras.null {
                    defaults.push((u.clone(), String::new()));
                }
                if extras.same {
                    defaults.push((u.clone(), u.clone()));
                }
                if extras.reversed {
                    defaults.push((u.clone(), u.chars().rev().collect::<String>()));
                }
            }
        }
    }

    // Hydra `-C`: a colon-separated user:pass credential file, if provided via
    // `setg credential_file`, is loaded and tried alongside the defaults.
    if let Some(cred_file) = opt_str("credential_file").await {
        match load_credential_file(&cred_file) {
            Ok(pairs) => {
                tracing::debug!(
                    "{}: loaded {} credential pair(s) from {}",
                    cfg.service_name,
                    pairs.len(),
                    cred_file
                );
                if cred_file_only {
                    // Exact hydra -C: the file is the ONLY credential source.
                    if pairs.is_empty() {
                        return Err(anyhow!(
                            "credential_file '{}' contained no credential pairs",
                            cred_file
                        ));
                    }
                    defaults = pairs;
                } else {
                    defaults.extend(pairs);
                }
            }
            Err(e) => return Err(anyhow!("credential_file '{}': {}", cred_file, e)),
        }
    }

    // Hydra `-w`-style throttle to dodge account lockout: `setg bruteforce_delay_ms`
    // (fixed delay after each attempt) + `setg bruteforce_jitter_ms` (random extra).
    let delay_ms = opt_u64("bruteforce_delay_ms").await;
    let jitter_ms = opt_u64("bruteforce_jitter_ms").await;

    // medusa `-r`-style connection retries: `setg bruteforce_retries N` re-tries a
    // retryable (transient/connection) error up to N times per combo. Unset → 1
    // (historical default); explicit 0 → no retries; clamped to a sane ceiling so
    // a fat-fingered huge value can't turn one combo into a billion attempts.
    const MAX_BRUTEFORCE_RETRIES: usize = 10;
    let max_retries = match opt_str("bruteforce_retries").await {
        None => 1,
        Some(s) => match s.trim().parse::<usize>() {
            Ok(n) => n.min(MAX_BRUTEFORCE_RETRIES),
            Err(e) => {
                tracing::debug!("bruteforce_retries '{}' invalid ({e}); using 1", s.trim());
                1
            }
        },
    };

    let bf_config = BruteforceConfig {
        target: host.clone(),
        port,
        concurrency,
        stop_on_success,
        verbose: ctx.verbose,
        delay_ms,
        jitter_ms,
        max_retries,
        service_name: cfg.service_name,
        source_module: cfg.source_module,
    };

    let probe_for_engine = {
        let probe = probe.clone();
        let timeout = Duration::from_secs(timeout_secs);
        let outer_timeout = timeout + Duration::from_secs(2);
        // Every attempt — retries included, since the engine re-invokes this
        // wrapper — passes through the hierarchical rate limiter, exactly as
        // the hand-rolled modules did inline. Helper-based modules used to
        // bypass `setg` rate limits entirely.
        let limiter = ctx.limiter.clone();
        let module_path = ctx.module_path.clone();
        move |t: String, p: u16, u: String, pw: String| {
            let probe = probe.clone();
            let limiter = limiter.clone();
            let module_path = module_path.clone();
            async move {
                limiter.acquire(&module_path, &t).await;
                match tokio::time::timeout(outer_timeout, probe(t, p, u, pw, timeout)).await {
                    Ok(r) => r,
                    Err(e) => LoginResult::Error {
                        message: format!(
                            "attempt timed out after {}s: {e}",
                            outer_timeout.as_secs()
                        ),
                        retryable: true,
                    },
                }
            }
        }
    };

    // Hydra `-x`-style mask brute force: `setg bruteforce_mask MIN:MAX:CHARSET`
    // enumerates candidate passwords (e.g. "1:4:a1" = 1–4 chars of [a-z0-9];
    // `a`→a-z, `A`→A-Z, `1`→0-9, other chars literal). These are the lowest-yield
    // rows, so they run AFTER the wordlist. Generated up-front (needs `usernames`
    // before it's moved into the streaming call). Skipped in credential_file_only
    // mode, where the combo file is the sole credential source.
    let mask_combos: Vec<(String, String)> = if cred_file_only {
        Vec::new()
    } else {
        match opt_str("bruteforce_mask").await {
            Some(spec) => {
                let masks = generate_mask_passwords(&spec)?;
                if !crate::utils::is_batch_mode() {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[*] Mask '{}' generated {} candidate password(s)",
                            spec,
                            masks.len()
                        )
                        .cyan()
                    );
                }
                generate_combos_mode(&usernames, &masks, mode)
            }
            None => Vec::new(),
        }
    };

    let result = if stream_passwords {
        // Defaults (and any credential-file pairs) are the highest-yield
        // rows, so they run FIRST as their own engine pass. Share one `abort`
        // flag and per-user found set with the streaming pass so a dead/blocked
        // host, cancelled run, or already-found user never triggers wasted
        // streaming over a multi-GB wordlist.
        let state = StreamingState::new();
        let mut aggregate = BruteforceResult {
            found: Vec::new(),
            errors: Vec::new(),
        };
        if !defaults.is_empty() {
            let r = run_bruteforce_with_abort(
                &bf_config,
                defaults,
                probe_for_engine.clone(),
                state.abort.clone(),
            )
            .await?;
            {
                let mut seen = state.found_users.lock().await;
                for (_, u, _) in &r.found {
                    seen.insert(u.clone());
                }
            }
            aggregate.found.extend(r.found);
            extend_errors_capped(&mut aggregate.errors, r.errors);
        }
        let stop_mode = resolve_stop_mode_async(stop_on_success).await;
        let host_done = stop_mode == StopMode::Host && !aggregate.found.is_empty();
        let aborted = state.abort.load(std::sync::atomic::Ordering::Relaxed)
            || crate::context::is_cancelled();
        if !host_done && !aborted {
            let r = run_bruteforce_streaming(
                &bf_config,
                StreamingInputs {
                    usernames,
                    password_file: password_path.as_deref(),
                    passwords: (*passwords).clone(),
                    mode,
                    extra_combos: mask_combos,
                },
                probe_for_engine,
                state,
            )
            .await?;
            aggregate.found.extend(r.found);
            extend_errors_capped(&mut aggregate.errors, r.errors);
        }
        aggregate
    } else {
        // Defaults first — common cred lists are the highest-yield rows. In
        // credential_file_only mode `defaults` already holds the file's pairs and
        // the user/pass wordlists are intentionally ignored. The mask brute is
        // appended last (lowest yield).
        let mut combos = defaults;
        if !cred_file_only {
            combos.extend(generate_combos_mode(&usernames, &passwords, mode));
            combos.extend(mask_combos);
        }
        run_bruteforce(&bf_config, combos, probe_for_engine).await?
    };
    result.print_found();

    // Auto-store every found credential as loot — operators don't have to
    // remember to run `loot save`. Also build a `ModuleOutcome` with one
    // `Credential` Finding per success so the scheduler routes them through
    // the events bus + Workspace alongside the LootStore write below.
    let mut outcome = ModuleOutcome::ok();
    for (addr, user, pass) in &result.found {
        let payload = serde_json::json!({
            "service": cfg.service_name,
            "host": host,
            "port": port,
            "username": user,
            "password": pass,
        });
        // LootStore + CredStore handled by scheduler::route_findings
        // via FindingKind::Credential payload below
        crate::workspace::track_service(&host, port, "tcp", cfg.service_name, None).await;

        outcome.findings.push(Finding {
            target: host.clone(),
            kind: FindingKind::Credential,
            message: format!(
                "{} login valid for {}:{} @ {}",
                cfg.service_name, user, pass, addr
            ),
            data: Some(payload),
        });
    }
    Ok(outcome)
}

/// Parse a `target` arg as `host[:port]` (handles bare hostnames, IPv4,
/// URLs, and `[v6]:port`). Falls back to `default_port` when none is given.
/// Used by every module that takes a single host/port pair from the scheduler.
pub(crate) fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Target cannot be empty"));
    }
    // URL form (`http://host:port/path`, `https://[2001:db8::1]:8443/`).
    if trimmed.contains("://")
        && let Ok(parsed) = url::Url::parse(trimmed)
        && let Some(host_raw) = parsed.host_str()
    {
        let host = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw);
        if host.is_empty() {
            return Err(anyhow!("Target URL '{}' has an empty host", trimmed));
        }
        let port = parsed
            .port_or_known_default()
            .filter(|p| *p != 0)
            .unwrap_or(default_port);
        return Ok((host.to_string(), port));
    }
    // [v6]:port → (v6, port)
    if let Some(after_brk) = trimmed.strip_prefix('[') {
        let Some((host, after)) = after_brk.split_once(']') else {
            return Err(anyhow!("Malformed bracketed IPv6 target: '{}'", trimmed));
        };
        if host.is_empty() {
            return Err(anyhow!("Empty host in bracketed target: '{}'", trimmed));
        }
        let port = if let Some(port_part) = after.strip_prefix(':') {
            let p: u16 = port_part
                .trim()
                .parse()
                .with_context(|| format!("Invalid port '{}' in '{}'", port_part, trimmed))?;
            if p == 0 { default_port } else { p }
        } else if after.is_empty() {
            default_port
        } else {
            return Err(anyhow!(
                "Unexpected trailing characters '{}' in '{}'",
                after,
                trimmed
            ));
        };
        return Ok((host.to_string(), port));
    }
    // A bare IPv6 literal (`::1`, `2001:db8::1`, or zoned `fe80::1%eth0`) and
    // a Bluetooth device address (`AA:BB:CC:DD:EE:FF`) both contain colons but
    // carry no port: the last-colon split below turned `::1` into host `:` +
    // port `1`, and ate the final octet of every numeric-ending MAC.
    let is_zoned_ipv6 = trimmed
        .split_once('%')
        .is_some_and(|(addr, zone)| !zone.is_empty() && addr.parse::<Ipv6Addr>().is_ok());
    if trimmed.parse::<Ipv6Addr>().is_ok() || is_zoned_ipv6 || is_mac_addr(trimmed) {
        return Ok((trimmed.to_string(), default_port));
    }
    // host:port (only when port is digits — avoids splitting v6 hosts).
    // An explicit `:0` still splits (the host must not keep the suffix) but
    // falls back to the default port — 0 is not a probeable service port.
    if let Some((before, after)) = trimmed.rsplit_once(':')
        && !after.is_empty()
        && after.chars().all(|c| c.is_ascii_digit())
    {
        if before.is_empty() {
            return Err(anyhow!("Empty host in target: '{}'", trimmed));
        }
        let port: u16 = after
            .parse()
            .with_context(|| format!("Invalid port '{}' in '{}'", after, trimmed))?;
        let port = if port == 0 { default_port } else { port };
        return Ok((before.to_string(), port));
    }
    if trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(anyhow!("Target contains invalid control characters"));
    }
    let normalised = normalize_target(trimmed).unwrap_or_else(|e| {
        tracing::warn!("normalize_target failed for '{}': {e}", trimmed);
        trimmed.to_string()
    });
    Ok((normalised, default_port))
}

async fn is_port_open(host: &str, port: u16) -> bool {
    // Use the globally-configured timeout for precheck, clamped to 2-10s
    // to keep the precheck from dominating batch-scan wall time.
    let precheck_timeout = crate::tenant::resolve()
        .global_options()
        .get("timeout")
        .await
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|t| Duration::from_secs(t.clamp(2, 10)))
        .unwrap_or(Duration::from_secs(2));
    match host.parse::<IpAddr>() {
        Ok(ip) => return crate::utils::tcp_port_open(ip, port, precheck_timeout).await,
        Err(e) => {
            tracing::trace!("is_port_open: '{host}' is not an IP literal, resolving DNS: {e}")
        }
    }
    // Route hostname resolution through `network::resolve_host_port` so it
    // honours SSRF DNS pins, IPv6 bracketing, and multi-record dual-stack
    // fallback. Bound the whole multi-address loop to a single deadline so an
    // 8-IP firewalled hostname cannot stall the precheck for 8×timeout.
    let addrs = match crate::utils::network::resolve_host_port(host, port).await {
        Ok(list) => list,
        Err(e) => {
            tracing::warn!("DNS lookup for {host} failed: {e}");
            return false;
        }
    };
    let deadline = tokio::time::Instant::now() + precheck_timeout;
    let total_addrs = addrs.len();
    for (idx, sa) in addrs.into_iter().enumerate() {
        if crate::context::is_cancelled() {
            return false;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        let left = u32::try_from(total_addrs.saturating_sub(idx))
            .unwrap_or(1)
            .max(1);
        let slice = (remaining / left)
            .max(Duration::from_millis(250))
            .min(remaining);
        if crate::utils::tcp_port_open(sa.ip(), port, slice).await {
            return true;
        }
    }
    false
}

/// Hydra-style `-e` extra-credential flags: null password, password == login
/// (same), and reversed login.
struct CredExtras {
    null: bool,
    same: bool,
    reversed: bool,
}

impl CredExtras {
    fn any(&self) -> bool {
        self.null || self.same || self.reversed
    }
}

/// Parse `setg cred_extras` (a hydra-style subset of `n`/`s`/`r`, e.g. "nsr").
/// Empty / "none" / "off" / "no" disables it (the default when unset).
async fn cred_extras() -> CredExtras {
    let none = CredExtras {
        null: false,
        same: false,
        reversed: false,
    };
    let raw = match crate::tenant::resolve()
        .global_options()
        .get("cred_extras")
        .await
    {
        Some(s) => s.to_lowercase(),
        None => return none,
    };
    if matches!(raw.trim(), "" | "none" | "off" | "no" | "0") {
        return none;
    }
    CredExtras {
        null: raw.contains('n'),
        same: raw.contains('s'),
        reversed: raw.contains('r'),
    }
}

/// Read a boolean-ish global option (`setg <key> y`); false when unset.
async fn opt_bool(key: &str) -> bool {
    match crate::tenant::resolve().global_options().get(key).await {
        Some(v) => matches!(
            v.trim().to_lowercase().as_str(),
            "y" | "yes" | "true" | "1" | "on"
        ),
        None => false,
    }
}

/// Read a non-empty global option (`setg <key>`), or `None` if unset/blank.
async fn opt_str(key: &str) -> Option<String> {
    crate::tenant::resolve()
        .global_options()
        .get(key)
        .await
        .filter(|s| !s.trim().is_empty())
}

/// Read a `u64` global option (`setg <key>`), defaulting to 0 when unset or
/// unparseable (the error is surfaced at debug, not silently dropped).
async fn opt_u64(key: &str) -> u64 {
    let raw = match crate::tenant::resolve().global_options().get(key).await {
        Some(v) => v,
        None => return 0,
    };
    match raw.trim().parse::<u64>() {
        Ok(n) => n,
        Err(e) => {
            tracing::debug!("{key} is not a valid u64 ('{}'): {e}; using 0", raw.trim());
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bare IPv6 literal must never be split into host + port: `::1` used
    /// to become host `:` with port `1`.
    #[test]
    fn parse_host_port_keeps_bare_ipv6_intact() {
        let (host, port) = parse_host_port("::1", 23).expect("should parse"); // audit-allow: test
        assert_eq!(host, "::1"); // audit-allow: test
        assert_eq!(port, 23); // audit-allow: test
        let (host, port) = parse_host_port("2001:db8::1", 443).expect("should parse"); // audit-allow: test
        assert_eq!(host, "2001:db8::1"); // audit-allow: test
        assert_eq!(port, 443); // audit-allow: test
    }

    /// A bracketed IPv6 with a port still splits correctly.
    #[test]
    fn parse_host_port_splits_bracketed_ipv6_with_port() {
        let (host, port) = parse_host_port("[2001:db8::1]:8443", 23).expect("should parse"); // audit-allow: test
        assert_eq!(host, "2001:db8::1"); // audit-allow: test
        assert_eq!(port, 8443); // audit-allow: test
    }

    /// A MAC-shaped target must not be split at all — the last-colon split
    /// ate the final octet of every numeric-ending MAC.
    #[test]
    fn parse_host_port_keeps_mac_shaped_targets_intact() {
        for mac in ["AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:11"] {
            let (host, port) = parse_host_port(mac, 22).expect("should parse"); // audit-allow: test
            assert_eq!(host, mac, "MAC {mac} was mangled into {host}"); // audit-allow: test
            assert_eq!(port, 22); // audit-allow: test
        }
    }

    /// An explicit `:0` port is not probeable: the host must still split
    /// cleanly and the port must fall back to the module default (both the
    /// bare and bracketed spellings).
    #[test]
    fn parse_host_port_zero_port_falls_back_to_default() {
        let (host, port) = parse_host_port("10.0.0.1:0", 22).expect("should parse"); // audit-allow: test
        assert_eq!(host, "10.0.0.1"); // audit-allow: test
        assert_eq!(port, 22); // audit-allow: test
        let (host, port) = parse_host_port("[2001:db8::1]:0", 443).expect("should parse"); // audit-allow: test
        assert_eq!(host, "2001:db8::1"); // audit-allow: test
        assert_eq!(port, 443); // audit-allow: test
    }

    /// Ordinary host:port pairs are unaffected.
    #[test]
    fn parse_host_port_still_splits_host_and_port() -> Result<()> {
        let (host, port) = parse_host_port("10.0.0.1:22", 23)?;
        assert_eq!(host, "10.0.0.1"); // audit-allow: test
        assert_eq!(port, 22); // audit-allow: test
        let (host, port) = parse_host_port("example.com", 8080)?;
        assert_eq!(host, "example.com"); // audit-allow: test
        assert_eq!(port, 8080); // audit-allow: test
        let (host, port) = parse_host_port("https://example.com:8443/login", 80)?;
        assert_eq!(host, "example.com"); // audit-allow: test
        assert_eq!(port, 8443); // audit-allow: test
        assert!(parse_host_port("", 22).is_err()); // audit-allow: test
        assert!(parse_host_port(":8080", 22).is_err()); // audit-allow: test
        assert!(parse_host_port("[]", 22).is_err()); // audit-allow: test
        assert!(parse_host_port("10.0.0.1:99999", 22).is_err()); // audit-allow: test
        Ok(())
    }
}
