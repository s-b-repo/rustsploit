use anyhow::{Context, Result, anyhow};
use clap::Parser;
use colored::Colorize;
use tracing_subscriber::EnvFilter;

mod api;
mod cli;
mod commands;
mod config;
mod context;
mod desktop;
mod frameworks;
mod modules;
mod native;

#[cfg(feature = "bluetooth")]
pub mod bluetooth;
mod shell;
mod tommy;
mod utils;

pub mod checkpoint;
pub mod cred_store;
pub mod database;
pub mod events;
pub mod exclusions;
pub mod export;
pub mod global_options;
pub mod jobs;
pub mod loot;
pub mod mcp;
pub mod module;
pub mod module_info;
pub mod nmap_import;
pub mod options;
pub mod output;
pub mod pq_channel;
pub mod pq_middleware;
pub mod prescan;
pub mod profiles;
pub mod rate_limit;
pub mod results_sink;
pub mod scheduler;
pub mod sessions;
pub mod socks;
pub mod spool;
pub mod tenant;
pub mod workspace;
pub mod ws;

/// Maximum length for interface/bind address
const MAX_BIND_ADDRESS_LENGTH: usize = 128;

/// Default API port when the operator names only an interface.
const DEFAULT_API_PORT: u16 = 8080;

/// How long to wait for the bind-address resolver before giving up.
const BIND_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Validate a bind address, accepting every form `ToSocketAddrs` understands.
///
/// The previous implementation parsed `host:port` with `SocketAddr::parse`,
/// which rejects hostnames (`localhost`) and bare IPv6 literals (`::1`): a
/// perfectly reasonable `--interface ::1` died with "Invalid bind address", so
/// loopback API serving over IPv6 — the default posture for a local daemon —
/// was impossible. Resolution is now done once, the same way the bind itself
/// will be done, and the accepted form is returned as a `host:port` string that
/// `TcpListener::bind` can consume directly.
async fn validate_bind_address(addr: &str) -> Result<String> {
    let trimmed = addr.trim();

    if trimmed.is_empty() {
        return Err(anyhow!("Bind address cannot be empty"));
    }
    if trimmed.len() > MAX_BIND_ADDRESS_LENGTH {
        return Err(anyhow!(
            "Bind address too long (max {} characters)",
            MAX_BIND_ADDRESS_LENGTH
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(anyhow!("Bind address cannot contain control characters"));
    }

    let (host, port) = split_bind_address(trimmed)?;
    if host.is_empty() {
        return Err(anyhow!("Bind address has no host component"));
    }

    // Resolve once, exactly as `TcpListener::bind` will, so a hostname that
    // resolves everywhere (or nowhere) is reported here rather than as a bind
    // failure. `lookup_host` accepts IP literals too, so the IPv4 fast path is
    // unchanged.
    // Bracket bare IPv6 hosts so the returned string is a valid bind address
    // (`[::1]:8080`, not `::1:8080` which `TcpListener::bind` rejects).
    let lookup = if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };
    let mut resolved = match tokio::time::timeout(
        BIND_RESOLVE_TIMEOUT,
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        Ok(Err(e)) => {
            return Err(anyhow::anyhow!(
                "Bind address '{}' does not resolve: {}",
                trimmed,
                e
            ));
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "Bind address '{}' resolution timed out after {}s: {}",
                trimmed,
                BIND_RESOLVE_TIMEOUT.as_secs(),
                e
            ));
        }
    };
    if resolved.next().is_none() {
        return Err(anyhow::anyhow!(
            "Bind address '{}' resolved to no addresses",
            trimmed
        ));
    }

    // Keep the operator's spelling for the banner/error messages, not the
    // resolved IP: `localhost` binding is self-documenting, and the literal
    // address is what tokio will re-resolve at bind time anyway.
    Ok(lookup)
}

/// Split a bind address into `(host, port)`.
///
/// A bare IPv6 literal carries more than one colon and is NOT a `host:port`
/// pair, so it has to be recognised before any port is peeled off — splitting
/// `::1` on the last colon yields the host `":"` and the port 1, which is how
/// `--interface ::1` used to be rejected. `[::1]:9000` and `[::1]` are handled
/// first, then a single-colon `host:port`, then the bare-IPv6 and no-port
/// cases.
fn split_bind_address(addr: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        // Bracketed IPv6 with a mandatory port: `[::1]:8080`, `[::1]`.
        match rest.split_once(']') {
            Some((inner, after)) => {
                let port = if after.is_empty() {
                    DEFAULT_API_PORT
                } else if let Some(p) = after.strip_prefix(':') {
                    if p.is_empty() {
                        return Err(anyhow!("Empty port after ':' in bind address '{}'", addr));
                    }
                    p.parse::<u16>()
                        .with_context(|| format!("Invalid port in bind address '{}'", addr))?
                } else {
                    return Err(anyhow!(
                        "Expected ':port' after ']' in bind address '{}'",
                        addr
                    ));
                };
                (inner.to_string(), port)
            }
            None => {
                return Err(anyhow!(
                    "Unterminated '[' in bind address '{}' (expected [ipv6]:port)",
                    addr
                ));
            }
        }
    } else if addr.matches(':').count() == 1 {
        match addr.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() => (
                h.to_string(),
                p.parse::<u16>()
                    .with_context(|| format!("Invalid port in bind address '{}'", addr))?,
            ),
            // A trailing colon with no digits means "default port".
            Some((h, _)) => (h.to_string(), DEFAULT_API_PORT),
            None => (addr.to_string(), DEFAULT_API_PORT),
        }
    } else {
        // No colon at all (hostname / IPv4) or more than one (bare IPv6
        // literal): both take the default port.
        (addr.to_string(), DEFAULT_API_PORT)
    };

    if host.is_empty() {
        return Err(anyhow!("Bind address has no host component"));
    }
    Ok((host, port))
}

/// Category name → the single path component under `src/modules/` a generated
/// module is written into.
///
/// The category is joined onto `src/modules/` before a `.rs` file is written and
/// the category's `mod.rs` is edited, so an unsanitized value is an arbitrary
/// file write: `--import-category ../../etc` (or an absolute path from the
/// template's own `category:` field) escaped `src/modules` entirely. Only a
/// plain directory name is accepted — charset, no separators, no `..`, and not
/// absolute — and the same rule applies whether the name came from the flag or
/// the template.
fn validate_template_category(category: &str) -> Result<()> {
    const MAX_CATEGORY_LEN: usize = 64;
    let trimmed = category.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Module category cannot be empty"));
    }
    if trimmed.len() > MAX_CATEGORY_LEN {
        return Err(anyhow!(
            "Module category too long (max {} characters)",
            MAX_CATEGORY_LEN
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(anyhow!(
            "Invalid module category '{}': use lowercase letters, digits, '_' or '-' only",
            category
        ));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(anyhow!(
            "Invalid module category '{}': a real category name is required",
            category
        ));
    }
    Ok(())
}

/// Decide the URL scheme a template speaks.
///
/// The scheme used to be inferred from the port alone (`port == 443`), so an
/// HTTPS template published on 8443/9443 was executed over plaintext HTTP — a
/// request that leaks the operator's path (and any `{{variable}}`) on the wire
/// and, worse, silently "confirms" a finding that was never actually probed.
/// An absolute URL inside the template is authoritative; otherwise fall back to
/// the conventional port map.
fn template_scheme(template: &crate::frameworks::Template, source: &str, port: u16) -> String {
    // 1. Inspect non-advisory lines of the template source (skipping reference /
    //    advisory URLs like `https://nvd.nist.gov/...` which are always HTTPS
    //    even for plaintext HTTP templates) for an explicit target URL scheme.
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("reference")
            || lower.contains("nvd.nist.gov")
            || lower.contains("github.com")
            || lower.contains("cve.org")
            || lower.contains("cve.mitre.org")
        {
            continue;
        }
        if let Some(scheme) = url_scheme_of(trimmed) {
            return scheme;
        }
    }
    tracing::trace!(
        "inferring URL scheme for template '{}' on port {}",
        template.name,
        port
    );
    // 2. Conventional HTTPS ports, including the ones `port == 443` missed.
    for https_port in [443u16, 8443, 9443] {
        if port == https_port {
            return "https".to_string();
        }
    }
    // 3. Everything else is plaintext HTTP (80, 8080, arbitrary ports).
    "http".to_string()
}

/// The `http`/`https` scheme an absolute URL embedded anywhere in `text` names.
fn url_scheme_of(text: &str) -> Option<String> {
    let mut rest = text;
    while let Some(idx) = rest.find("://") {
        let prefix = rest.get(..idx).unwrap_or("");
        // Take the contiguous ASCII-alphabetic scheme token immediately
        // preceding `://` instead of slicing from byte 0.
        let scheme_rev: String = prefix
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect();
        let scheme: String = scheme_rev.chars().rev().collect();
        if scheme.eq_ignore_ascii_case("https") {
            return Some("https".to_string());
        }
        if scheme.eq_ignore_ascii_case("http") {
            return Some("http".to_string());
        }
        rest = rest.get(idx + 3..).unwrap_or("");
    }
    None
}

/// Returns the path to the PQ host key file. Fails closed when `$HOME` is
/// unset and no explicit `--pq-host-key` path was provided (no `/tmp` fallback).
fn pq_host_key_path(custom: Option<&str>) -> Result<std::path::PathBuf> {
    if let Some(p) = custom {
        Ok(std::path::PathBuf::from(p))
    } else {
        Ok(config::rustsploit_home_dir()?.join("pq_host_key"))
    }
}

/// Returns the path to the PQ authorized keys file. Fails closed when `$HOME`
/// is unset and no explicit `--pq-authorized-keys` path was provided.
fn pq_authorized_keys_path(custom: Option<&str>) -> Result<std::path::PathBuf> {
    if let Some(p) = custom {
        Ok(std::path::PathBuf::from(p))
    } else {
        Ok(config::rustsploit_home_dir()?.join("pq_authorized_keys"))
    }
}

// The main runtime stays multi-thread. io_uring (feature = "io_uring") runs on
// its own dedicated thread via `utils::uring_connect`, NOT by swapping this
// runtime to tokio-uring's current-thread model — see
// docs/perf/io_uring-migration-plan.md for why (tokio-uring's !Send I/O types
// are incompatible with the Send-based Module dispatch).
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{} {}", "❌".red(), e);
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // Parse CLI first: the tracing sink depends on the transport. In MCP
    // stdio mode stdout IS the JSON-RPC channel — the startup TLS warning
    // below (and any other early tracing line) was written to stdout before
    // `run_mcp_server` isolates the protocol fd, corrupting the first line
    // of the stream and failing strict clients' handshake outright (ours
    // included: `McpClient` JSON-parses every line). Logs go to stderr in
    // that mode; every other mode keeps the historical stdout sink.
    let cli_args = cli::Cli::parse();

    // Initialize structured logging
    let filter = if std::env::var("RUST_LOG").is_ok() {
        EnvFilter::from_default_env()
    } else {
        EnvFilter::new("warn")
    };
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if cli_args.mcp {
        subscriber.with_writer(std::io::stderr).init();
    } else {
        subscriber.init();
    }

    tracing::debug!("CLI arguments parsed successfully");

    // P0-2: propagate the strict-TLS flag to the framework's HTTP-client
    // builder so `permissive()` callers automatically pick up the operator's
    // policy. Modules that *legitimately* need to talk to self-signed
    // devices still opt in explicitly via `HttpClientOpts {
    // accept_invalid_certs: true, .. }`. P1-9: same plumbing for the
    // proxy-trust flag used by the handshake rate limiter.
    utils::network::set_global_strict_tls(cli_args.strict_tls);
    utils::network::set_global_trust_proxy(cli_args.trust_proxy);

    // reqwest is built with `rustls-no-provider`, and the direct-rustls paths use
    // `ClientConfig::builder()`; both require a process-default rustls
    // CryptoProvider. Today it is installed only as a side effect of the first
    // `build_http_client*` call, so a module that builds a TLS client/connector
    // directly before any such call (e.g. `-m scanners/ssl_scanner`,
    // `-m scanners/http_title_scanner`, the Tomcat catkiller exploit, or anything
    // using `native::async_tls::make_dangerous_tls_connector`) panics with
    // "No provider set". Install it once, up front, so every interface and module
    // has it. Idempotent (guarded by a `std::sync::Once`).
    utils::network::ensure_crypto_provider();
    if !cli_args.strict_tls {
        tracing::warn!(
            "TLS verification permissive by default for HTTPS exploit modules. \
             Pass --strict-tls to flip the default to strict."
        );
    }

    // Handle list_modules flag
    if cli_args.list_modules {
        tracing::debug!("Listing all modules...");
        utils::list_all_modules("");
        return Ok(());
    }

    // Regenerate docs/Module-Catalog.md from the live registry
    if cli_args.gen_module_catalog {
        let md = module::render_catalog_markdown();
        let out = std::path::Path::new("docs/Module-Catalog.md");
        tokio::fs::write(out, md)
            .await
            .context("Failed to write docs/Module-Catalog.md")?;
        println!(
            "{} Wrote {} ({} modules)",
            "✓".green(),
            out.display(),
            module::count()
        );
        return Ok(());
    }

    // List the framework template dialects the importer understands.
    if cli_args.list_frameworks {
        println!(
            "{} Framework template dialects: {}",
            "✓".green(),
            frameworks::adapter_ids()
        );
        return Ok(());
    }

    // Import an external framework template and generate a native module.
    if let Some(tpl_path) = &cli_args.import_template {
        let source = tokio::fs::read_to_string(tpl_path)
            .await
            .with_context(|| format!("reading template {tpl_path}"))?;
        let template =
            frameworks::Template::from_source_with_path(&source, std::path::Path::new(tpl_path))
                .with_context(|| format!("parsing template {tpl_path}"))?;
        // Fall back to the category the template itself suggests (and finally
        // "exploits") when --import-category was not given. Both sources are
        // validated identically: the category becomes a path component under
        // src/modules/, so `../../etc` from a template's own `category:` field
        // would otherwise write a `.rs` file (and edit a `mod.rs`) anywhere on
        // disk.
        let category = cli_args
            .import_category
            .as_deref()
            .filter(|c| !c.trim().is_empty())
            .unwrap_or_else(|| {
                if template.category.trim().is_empty() {
                    "exploits"
                } else {
                    template.category.as_str()
                }
            });
        validate_template_category(category).context("Invalid module category")?;
        let out_dir = frameworks::generate::default_output_dir(category);
        let generated = frameworks::generate::write_module(&template, &source, &out_dir, category)
            .context("generating module from template")?;
        println!(
            "{} Imported {} template '{}' -> {} ({})",
            "✓".green(),
            template.framework,
            template.name,
            generated.path.display(),
            generated.qualified_name
        );
        println!(
            "  Generated {} lines of Rust.",
            generated.code.lines().count()
        );
        let opts = frameworks::generate::describe_options(&template.options);
        if !opts.trim().is_empty() {
            println!("  Options:\n{opts}");
        }
        if generated.registered_in_parent {
            println!("  Registered in the category mod.rs — rebuild to use it.");
        } else {
            println!("  NOTE: add the `pub mod` line to the category mod.rs, then rebuild.");
        }
        return Ok(());
    }

    // Run an external framework template directly against a target.
    if let Some(tpl_path) = &cli_args.run_template {
        let source = tokio::fs::read_to_string(tpl_path)
            .await
            .with_context(|| format!("reading template {tpl_path}"))?;
        let template =
            frameworks::Template::from_source_with_path(&source, std::path::Path::new(tpl_path))
                .with_context(|| format!("parsing template {tpl_path}"))?;
        let target = cli_args
            .target
            .as_deref()
            .context("--run-template requires a target: -t <host[:port]>")?;
        let default_port = template.default_port.unwrap_or(443);
        let (host, port) = crate::utils::creds_helper::parse_host_port(target, default_port)?;
        if !frameworks::adapter_by_id(&template.framework)
            .map(|a| a.executable())
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "the '{}' dialect cannot be executed natively — use --import-template to generate a module instead",
                template.framework
            ));
        }
        let scheme = template_scheme(&template, &source, port);
        // `--strict-tls` used to be ignored here: the run context hardcoded
        // `insecure: true`, so the operator who explicitly asked for verified
        // TLS still got it disabled, silently. The flag is now honoured and the
        // effective posture is echoed.
        let insecure = !cli_args.strict_tls;
        if !insecure {
            tracing::debug!("--run-template: strict TLS verification enabled");
        }
        let ctx = frameworks::ExecutionCtx {
            host: &host,
            port,
            scheme: &scheme,
            variables: std::collections::BTreeMap::new(),
            timeout: std::time::Duration::from_secs(15),
            insecure,
        };
        let results = template
            .execute(&ctx)
            .await
            .context("running template against target")?;
        println!(
            "{} {} template '{}' vs {}:{} ({}://, TLS {}) — {} result(s)",
            "✓".green(),
            template.framework,
            template.name,
            host,
            port,
            scheme,
            if insecure {
                "verification disabled"
            } else {
                "verified"
            },
            results.len()
        );
        for r in &results {
            let tag = if r.matched {
                "[+]".green().bold()
            } else {
                "[-]".dimmed()
            };
            println!("{} {} ({})", tag, r.message, r.severity.as_str());
            if let Some(ev) = &r.evidence {
                println!("    evidence: {ev}");
            }
            for (k, v) in &r.extracted {
                println!("    {k} = {v}");
            }
        }
        return Ok(());
    }

    // List on-disk scan checkpoints
    if cli_args.list_checkpoints {
        match checkpoint::list_checkpoints() {
            Ok(list) if list.is_empty() => {
                println!("No checkpoints found.");
            }
            Ok(list) => {
                println!("Active checkpoints (resume by re-running the same module + target):\n");
                for cp in list {
                    println!("  {}", cp);
                }
            }
            Err(e) => {
                return Err(anyhow!("Failed to enumerate checkpoints: {e:#}"));
            }
        }
        return Ok(());
    }

    // API server mode — PQ-encrypted, no TLS, no API keys
    if cli_args.api {
        let host_key_path = pq_host_key_path(cli_args.pq_host_key.as_deref())
            .context("Cannot resolve PQ host key path (set $HOME or pass --pq-host-key)")?;
        let auth_keys_path = pq_authorized_keys_path(cli_args.pq_authorized_keys.as_deref())
            .context(
                "Cannot resolve PQ authorized keys path (set $HOME or pass --pq-authorized-keys)",
            )?;

        let interface = cli_args
            .interface
            .clone()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let bind_address = validate_bind_address(&interface)
            .await
            .context("Invalid bind address")?;

        tracing::debug!("Starting PQ-encrypted API server on {}...", bind_address);
        api::start_api_server(
            &bind_address,
            cli_args.verbose,
            &host_key_path,
            &auth_keys_path,
            cli_args.pq_key_passphrase.as_deref(),
        )
        .await?;
        return Ok(());
    }

    // MCP server mode (Streamable HTTP variant for remote agents)
    if let Some(ref bind) = cli_args.mcp_http {
        tracing::debug!("Starting MCP server on Streamable HTTP ({})...", bind);
        mcp::run_mcp_server_http(bind).await?;
        return Ok(());
    }

    // MCP server mode
    if cli_args.mcp {
        tracing::debug!("Starting MCP server on stdio...");
        mcp::run_mcp_server().await?;
        return Ok(());
    }

    // Validate target if provided.
    //
    // Use `Target::parse`, NOT `utils::normalize_target`. `normalize_target`
    // only understands IPs/hostnames/CIDRs, so it rejected a host-list file with
    // "Invalid CIDR format" — even though `Target::parse` handles `Target::File`
    // and the scheduler has `fanout_file` for exactly that. The shell path
    // (`set target <file>`, via `GlobalConfig::set_target`) accepted files all
    // along, so only the CLI form was broken. Keeping ONE authority for what a
    // target means also means the two transports cannot drift again.
    if let Some(ref target) = cli_args.target
        && let Err(e) = crate::module::Target::parse(target)
    {
        return Err(anyhow!("Invalid target '{}': {}", target, e));
    }

    // Set global target if provided
    if let Some(ref target) = cli_args.set_target {
        tracing::debug!("Setting global target to: {}", target);
        config::GLOBAL_CONFIG.set_target(target)?;
        println!("{} Global target set to: {}", "✓".green(), target);
    }

    // Load ephemeral TOML config profile (`--config`) without mutating
    // persisted `~/.rustsploit/global_options.json`.
    let loaded_config = match cli_args.config.as_deref() {
        Some(cfg_path) => {
            let (contents, mod_cfg) = crate::profiles::load_run_config(
                std::path::Path::new(cfg_path),
                config::ModuleConfig {
                    api_mode: false,
                    ..Default::default()
                },
            )?;
            if let Some(ref cfg_target) = contents.target {
                crate::module::Target::parse(cfg_target).with_context(|| {
                    format!(
                        "Invalid __target '{}' in config profile '{}'",
                        cfg_target, cfg_path
                    )
                })?;
            }
            Some((cfg_path.to_string(), contents, mod_cfg))
        }
        None => None,
    };

    let effective_module = cli_args.module.clone().or_else(|| {
        loaded_config
            .as_ref()
            .and_then(|(_, contents, _)| contents.module.clone())
    });

    // Apply `--plan` and `--resume` BEFORE branching on `cli_args.command` vs
    // `effective_module` so positional subcommands (`rustsploit exploit -m ... --plan`)
    // and `--config profile.toml --plan` both honor dry-run and resume flags.
    if cli_args.plan || cli_args.resume.is_some() {
        if effective_module.is_none() {
            return Err(anyhow!(
                "--plan and --resume require a module (pass -m <module> or --config with __module)"
            ));
        }
        if cli_args.plan {
            crate::config::GLOBAL_CONFIG.set_plan_mode(true);
        }
        if let Some(ref scan_id) = cli_args.resume {
            if scan_id.trim().is_empty() {
                return Err(anyhow!("--resume needs a scan id (see --list-checkpoints)"));
            }
            if !crate::checkpoint::request_resume(scan_id.trim()) {
                return Err(anyhow!("--resume was already requested for this run"));
            }
        }
    }

    // Handle subcommands from CLI
    if let Some(cmd) = &cli_args.command {
        tracing::debug!("Executing subcommand: {}", cmd);
        if let Some((_cfg_path, contents, mod_cfg)) = loaded_config {
            let target_hint = cli_args
                .target
                .clone()
                .or(contents.target)
                .or_else(|| config::GLOBAL_CONFIG.get_target());
            let run_target = target_hint.clone().unwrap_or_else(String::new);
            let cancel = tokio_util::sync::CancellationToken::new();
            let (res, _ctx) = crate::context::run_with_context_target_and_cancel(
                mod_cfg,
                run_target,
                cancel,
                || async {
                    if cli_args.module.is_some() {
                        commands::handle_command(cmd, &cli_args).await
                    } else if let Some(ref profile_module) = contents.module {
                        let resolved = commands::resolve_subcommand_module(cmd, profile_module)?;
                        let targetless_ok = crate::module::find(&resolved)
                            .map(|m| m.capabilities().effective_target_kind())
                            .is_some_and(|kind| !kind.is_network());
                        let target = if targetless_ok && cli_args.target.is_none() {
                            String::new()
                        } else {
                            target_hint.unwrap_or_else(String::new)
                        };
                        commands::run_module(&resolved, &target, cli_args.verbose).await
                    } else {
                        commands::handle_command(cmd, &cli_args).await
                    }
                },
            )
            .await;
            res?;
        } else {
            commands::handle_command(cmd, &cli_args).await?;
        }
    }
    // Run module directly if `-m` (or profile `__module`) is provided
    else if let Some(ref module) = effective_module {
        let targetless_ok = crate::module::find(module)
            .map(|m| m.capabilities().effective_target_kind())
            .is_some_and(|kind| !kind.is_network());
        // For targetless radio/local modules with no explicit `-t` and no
        // profile `__target`, do NOT inherit a leftover network `GLOBAL_CONFIG`
        // target (which could be a CIDR/mass target and cause a radio module to
        // error out).
        let target_opt = if targetless_ok {
            cli_args.target.clone().or_else(|| {
                loaded_config
                    .as_ref()
                    .and_then(|(_, contents, _)| contents.target.clone())
            })
        } else {
            cli_args
                .target
                .clone()
                .or_else(|| config::GLOBAL_CONFIG.get_target())
                .or_else(|| {
                    loaded_config
                        .as_ref()
                        .and_then(|(_, contents, _)| contents.target.clone())
                })
        };
        if let Some(target) = target_opt {
            tracing::debug!("Running module '{}' against '{}'", module, target);
            if let Some((_cfg_path, _contents, mod_cfg)) = loaded_config {
                let cancel = tokio_util::sync::CancellationToken::new();
                let (res, _ctx) = crate::context::run_with_context_target_and_cancel(
                    mod_cfg,
                    target.clone(),
                    cancel,
                    || async { commands::run_module(module, &target, cli_args.verbose).await },
                )
                .await;
                res?;
            } else {
                commands::run_module(module, &target, cli_args.verbose).await?;
            }
        } else if targetless_ok {
            // Radio and local-state modules legitimately run without `-t`
            // whether or not `--config` was provided.
            if let Some((_cfg_path, _contents, mod_cfg)) = loaded_config {
                let cancel = tokio_util::sync::CancellationToken::new();
                let (res, _ctx) = crate::context::run_with_context_target_and_cancel(
                    mod_cfg,
                    String::new(),
                    cancel,
                    || async { commands::run_module(module, "", cli_args.verbose).await },
                )
                .await;
                res?;
            } else {
                commands::run_module(module, "", cli_args.verbose).await?;
            }
        } else {
            // `-m` without a target: the module could not run, so it must not be
            // silently dropped. Preselect it in the shell (honouring `-r` and
            // `--config`) and say plainly that nothing was executed.
            eprintln!(
                "{}",
                format!(
                    "⚠ --module '{}' given without --target (and no global target set) — \
                     module preselected in the shell, nothing was executed",
                    module
                )
                .yellow()
            );
            tracing::debug!("Launching interactive shell with module preselected...");
            launch_shell_with_module_selected(
                cli_args.verbose,
                module,
                cli_args.resource.as_deref(),
                cli_args.config.as_deref(),
            )
            .await?;
        }
    }
    // Launch interactive shell
    else {
        tracing::debug!("Launching interactive shell...");
        if cli_args.resource.is_some() || cli_args.config.is_some() {
            shell::interactive_shell_with_config(
                cli_args.verbose,
                cli_args.resource.as_deref(),
                cli_args.config.as_deref(),
            )
            .await?;
        } else {
            shell::interactive_shell(cli_args.verbose).await?;
        }
    }

    Ok(())
}

/// Launch the interactive shell with `module` already selected.
///
/// `-m <module>` without `-t <target>` (and with no global target) cannot run
/// anything: the target only becomes known once the operator is at the prompt.
/// The old code fell through to a bare shell, which silently discarded the `-m`
/// the operator had just typed — nothing said the module was never loaded. The
/// module is now preselected (`use <module>`) through a synthesized resource
/// script, with the operator's own `-r` script appended so both flags are
/// honoured in one pass.
async fn launch_shell_with_module_selected(
    verbose: bool,
    module: &str,
    resource: Option<&str>,
    config_file: Option<&str>,
) -> Result<()> {
    // Resolve canonical path first so short/singular/mixed-case spellings
    // accepted by `module::find` work here too, while typos still fail up front.
    let canonical = crate::commands::resolve_full_path(module).ok_or_else(|| {
        anyhow!(
            "--module '{}' not found in the module registry (see --list-modules)",
            module
        )
    })?;
    if !crate::api::validate_module_name(&canonical)
        || !crate::commands::is_known_module_path(&canonical)
    {
        return Err(anyhow!(
            "--module '{}' is not a valid module path (expected category/name)",
            module
        ));
    }

    // `use` is the shell's own module-selection command, echoed by the resource
    // runner, so the operator sees the selection being applied.
    let mut script = format!("use {}\n", canonical);
    if let Some(rc) = resource {
        let extra = tokio::fs::read_to_string(rc)
            .await
            .with_context(|| format!("reading resource script {}", rc))?;
        script.push_str(&extra);
        if !script.ends_with('\n') {
            script.push('\n');
        }
    }

    // Create an unpredictable, owner-only temp directory (no predictable
    // `/tmp/rustsploit-preselect-<pid>` symlink race) and open the bootstrap
    // script with `create_new(true)` + `O_NOFOLLOW` + `0o600`.
    let nonce: u64 = rand::RngExt::random(&mut rand::rng());
    let dir = std::env::temp_dir().join(format!(
        "rustsploit-preselect-{}-{:016x}",
        std::process::id(),
        nonce
    ));
    let mut dir_builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder
        .create(&dir)
        .context("creating temporary directory for the preselected module")?;
    let script_path = dir.join("bootstrap.rc");
    let mut open_opts = tokio::fs::OpenOptions::new();
    open_opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        open_opts
            .mode(0o600)
            .custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut file = open_opts
        .open(&script_path)
        .await
        .with_context(|| format!("creating {}", script_path.display()))?;
    tokio::io::AsyncWriteExt::write_all(&mut file, script.as_bytes())
        .await
        .with_context(|| format!("writing {}", script_path.display()))?;
    tokio::io::AsyncWriteExt::flush(&mut file)
        .await
        .with_context(|| format!("flushing {}", script_path.display()))?;
    drop(file);

    let script_path_str = script_path.to_string_lossy().to_string();
    let result =
        shell::interactive_shell_with_config(verbose, Some(&script_path_str), config_file).await;
    // Clean up the synthesized script; a failed removal only leaks a file inside
    // the process's own temp directory, so it is traced rather than surfaced
    // over the shell's own exit status.
    if let Err(e) = tokio::fs::remove_file(&script_path).await {
        tracing::debug!(
            "could not remove synthesized resource script {}: {}",
            script_path.display(),
            e
        );
    }
    if let Err(e) = tokio::fs::remove_dir(&dir).await {
        tracing::debug!(
            "could not remove temporary directory {}: {}",
            dir.display(),
            e
        );
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A category is joined onto `src/modules/` before a file is written and a
    /// `mod.rs` is edited, so anything but a plain directory name must be
    /// rejected: `..`, separators, absolute paths and NUL-adjacent junk all
    /// escaped the join and wrote `.rs` files elsewhere on disk.
    #[test]
    fn template_category_validation() {
        for good in ["exploits", "scanners", "post_exploitation", "osint-2", "a"] {
            let accepted = validate_template_category(good).is_ok();
            assert!(accepted, "{good} must be accepted"); // audit-allow: test
        }
        for bad in [
            "",
            "   ",
            "..",
            ".",
            "../etc",
            "exploits/../../root",
            "/etc/cron.d",
            "exploits/scanners",
            "exploits\\windows",
            "Exploits",
            "exploits;rm -rf /",
            "exploits\0.rs",
            &"x".repeat(65),
        ] {
            let rejected = validate_template_category(bad).is_err();
            assert!(rejected, "{bad:?} must be rejected"); // audit-allow: test
        }
    }

    /// Hostnames and bare IPv6 literals must be accepted, and the port must be
    /// split correctly — including the bracketed form, where the old
    /// `SocketAddr::parse` path rejected the input outright.
    #[test]
    fn bind_address_splitting() {
        let cases: [(&str, &str, u16); 8] = [
            ("127.0.0.1", "127.0.0.1", 8080),
            ("127.0.0.1:9000", "127.0.0.1", 9000),
            ("localhost", "localhost", 8080),
            ("localhost:9443", "localhost", 9443),
            ("::1", "::1", 8080),
            ("[::1]", "::1", 8080),
            ("[::1]:9443", "::1", 9443),
            ("0.0.0.0:8080", "0.0.0.0", 8080),
        ];
        for (input, host, port) in cases {
            let (got_host, got_port) =
                split_bind_address(input).unwrap_or_else(|e| panic!("{input}: {e}")); // audit-allow: test
            assert_eq!(got_host, host, "host for {input}"); // audit-allow: test
            assert_eq!(got_port, port, "port for {input}"); // audit-allow: test
        }
        // A trailing colon means "default port", not "empty port".
        let (host, port) = split_bind_address("10.0.0.5:").unwrap_or_else(|e| panic!("{e}")); // audit-allow: test
        assert_eq!(host, "10.0.0.5"); // audit-allow: test
        assert_eq!(port, 8080); // audit-allow: test
        // Malformed ports are errors, not silently-defaulted ports.
        for bad in ["10.0.0.5:http", "[::1]:http", "[::1", "10.0.0.5:99999"] {
            assert!(split_bind_address(bad).is_err(), "{bad} must be rejected"); // audit-allow: test
        }
    }

    #[tokio::test]
    async fn validate_bind_address_brackets_ipv6() {
        let got = validate_bind_address("::1")
            .await
            .unwrap_or_else(|e| panic!("bare ::1 must validate: {e}")); // audit-allow: test
        assert_eq!(got, "[::1]:8080"); // audit-allow: test
        let got2 = validate_bind_address("[::1]:9443")
            .await
            .unwrap_or_else(|e| panic!("bracketed ::1 must validate: {e}")); // audit-allow: test
        assert_eq!(got2, "[::1]:9443"); // audit-allow: test
        let got_v4 = validate_bind_address("127.0.0.1:9000")
            .await
            .unwrap_or_else(|e| panic!("ipv4 must validate: {e}")); // audit-allow: test
        assert_eq!(got_v4, "127.0.0.1:9000"); // audit-allow: test
    }

    /// The run-template scheme must come from an absolute URL in the template
    /// when one is present, and from the conventional port map otherwise —
    /// never from `port == 443` alone, which ran an 8443 HTTPS template over
    /// plaintext HTTP.
    #[test]
    fn run_template_scheme_from_template_url() {
        let source = "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/latest/meta-data/\"";
        // An HTTPS URL in the template's non-advisory lines wins over the port.
        let p = std::path::Path::new("template");
        let tpl =
            crate::frameworks::Template::from_source_with_path(source, p).expect("parse template"); // audit-allow: test
        let https_src = "info:\n  name: Demo\nhttp:\n  - method: GET\n    path:\n      - \"https://example.com/status\"";
        let tpl_https = crate::frameworks::Template::from_source_with_path(https_src, p)
            .expect("parse https template"); // audit-allow: test
        assert_eq!(template_scheme(&tpl_https, https_src, 80), "https"); // audit-allow: test
        assert_eq!(template_scheme(&tpl_https, https_src, 8443), "https"); // audit-allow: test
        // Conventional HTTPS ports, including the ones `port == 443` missed.
        for port in [443u16, 8443, 9443] {
            assert_eq!(template_scheme(&tpl, source, port), "https"); // audit-allow: test
        }
        // Everything else is plaintext.
        for port in [80u16, 8080, 3000, 12345] {
            assert_eq!(template_scheme(&tpl, source, port), "http"); // audit-allow: test
        }
    }
}
