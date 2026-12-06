use std::net::SocketAddr;
use std::process;

use anyhow::{Context, Result, anyhow};
use clap::Parser;
use colored::*;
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
pub mod output;
pub mod output_stream;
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

/// Validates the bind address format
fn validate_bind_address(addr: &str) -> Result<String> {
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

    let with_port = if trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{}:8080", trimmed)
    };

    with_port
        .parse::<SocketAddr>()
        .with_context(|| format!("Invalid bind address '{}'", with_port))?;

    Ok(with_port)
}

/// Returns the path to the PQ host key file.
fn pq_host_key_path(custom: Option<&str>) -> std::path::PathBuf {
    if let Some(p) = custom {
        std::path::PathBuf::from(p)
    } else {
        // Refuse to fall back to CWD for security-sensitive key material —
        // CWD may be world-readable or an attacker-controlled directory.
        let home = home::home_dir().unwrap_or_else(|| {
            eprintln!(
                "[!] $HOME not set — PQ host key will use /tmp/.rustsploit (insecure fallback)"
            );
            std::path::PathBuf::from("/tmp")
        });
        home.join(".rustsploit").join("pq_host_key")
    }
}

/// Returns the path to the PQ authorized keys file.
fn pq_authorized_keys_path(custom: Option<&str>) -> std::path::PathBuf {
    if let Some(p) = custom {
        std::path::PathBuf::from(p)
    } else {
        let home = home::home_dir().unwrap_or_else(|| {
            eprintln!("[!] $HOME not set — PQ authorized keys will use /tmp/.rustsploit (insecure fallback)");
            std::path::PathBuf::from("/tmp")
        });
        home.join(".rustsploit").join("pq_authorized_keys")
    }
}

// The main runtime stays multi-thread. io_uring (feature = "io_uring") runs on
// its own dedicated thread via `utils::uring_connect`, NOT by swapping this
// runtime to tokio-uring's current-thread model — see
// docs/perf/io_uring-migration-plan.md for why (tokio-uring's !Send I/O types
// are incompatible with the Send-based Module dispatch).
#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("{} {}", "❌".red(), e);
        process::exit(1);
    }
}

async fn run() -> Result<()> {
    // Initialize structured logging
    let filter = if std::env::var("RUST_LOG").is_ok() {
        EnvFilter::from_default_env()
    } else {
        EnvFilter::new("warn")
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli_args = cli::Cli::parse();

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
        let template = frameworks::Template::from_source(&source)
            .with_context(|| format!("parsing template {tpl_path}"))?;
        // Fall back to the category the template itself suggests (and finally
        // "exploits") when --import-category was not given.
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
        let template = frameworks::Template::from_source(&source)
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
        let ctx = frameworks::ExecutionCtx {
            host: &host,
            port,
            scheme: if port == 443 { "https" } else { "http" },
            variables: std::collections::BTreeMap::new(),
            timeout: std::time::Duration::from_secs(15),
            insecure: true,
        };
        let results = template
            .execute(&ctx)
            .await
            .context("running template against target")?;
        println!(
            "{} {} template '{}' vs {}:{} — {} result(s)",
            "✓".green(),
            template.framework,
            template.name,
            host,
            port,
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
        let host_key_path = pq_host_key_path(cli_args.pq_host_key.as_deref());
        let auth_keys_path = pq_authorized_keys_path(cli_args.pq_authorized_keys.as_deref());

        let interface = cli_args
            .interface
            .clone()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let bind_address = validate_bind_address(&interface).context("Invalid bind address")?;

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

    // Handle subcommands from CLI
    if let Some(cmd) = &cli_args.command {
        tracing::debug!("Executing subcommand: {}", cmd);
        commands::handle_command(cmd, &cli_args).await?;
    }
    // Run module directly if both -m and -t are provided
    else if let Some(ref module) = cli_args.module {
        if let Some(ref target) = cli_args.target {
            tracing::debug!("Running module '{}' against '{}'", module, target);
            commands::run_module(module, target, cli_args.verbose).await?;
        } else if let Some(target) = config::GLOBAL_CONFIG.get_target() {
            tracing::debug!(
                "Running module '{}' against global target '{}'",
                module,
                target
            );
            commands::run_module(module, &target, cli_args.verbose).await?;
        } else {
            eprintln!(
                "{}",
                "⚠ Warning: --module specified without --target. Launching shell...".yellow()
            );
            tracing::debug!("Launching interactive shell...");
            if let Some(ref rc) = cli_args.resource {
                shell::interactive_shell_with_resource(cli_args.verbose, Some(rc)).await?;
            } else {
                shell::interactive_shell(cli_args.verbose).await?;
            }
        }
    }
    // Launch interactive shell
    else {
        tracing::debug!("Launching interactive shell...");
        if let Some(ref rc) = cli_args.resource {
            shell::interactive_shell_with_resource(cli_args.verbose, Some(rc)).await?;
        } else {
            shell::interactive_shell(cli_args.verbose).await?;
        }
    }

    Ok(())
}
