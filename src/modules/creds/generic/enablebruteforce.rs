use anyhow::{Context, Result};
use colored::Colorize;
use rlimit::Resource;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};

const TARGET_FILE_LIMIT: u64 = 65535;

pub(crate) fn info() -> crate::module_info::ModuleInfo {
    crate::module_info::ModuleInfo {
        name: "System Ulimit Configuration".to_string(),
        description: "Raises file descriptor limits (ulimit) for the current process to support high-concurrency brute-force operations. Provides guidance for persistent system configuration.".to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

fn display_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   System Ulimit Configuration Utility                     ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   Raises file descriptor limits for brute forcing         ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

/// Module entry point for raising ulimit
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    // For ulimit operations, target is informational only.
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }
    let safe_target = crate::utils::sanitize::scrub_stored_text(target);
    if !safe_target.is_empty() {
        crate::mprintln!(
            "{}",
            format!("[*] Target context: {}", safe_target).dimmed()
        );
    }
    raise_ulimit()?;
    let mut outcome = ModuleOutcome::ok();
    match get_current_limits() {
        Ok((soft, hard)) => {
            outcome.findings.push(Finding {
                target: "localhost".to_string(),
                kind: FindingKind::Note,
                message: format!("File descriptor limits — soft: {}, hard: {}", soft, hard),
                data: Some(serde_json::json!({
                    "soft_limit": soft,
                    "hard_limit": hard,
                    "target_limit": TARGET_FILE_LIMIT,
                })),
            });
        }
        Err(e) => {
            crate::meprintln!("[!] Could not read back final limits for the finding: {e:#}");
        }
    }
    Ok(outcome)
}

/// Get current resource limits
fn get_current_limits() -> Result<(u64, u64)> {
    let (soft, hard) = Resource::NOFILE
        .get()
        .context("Failed to get current limits")?;
    Ok((soft, hard))
}

/// Set resource limits directly in the current process
fn set_file_limit(soft: u64, hard: u64) -> Result<()> {
    Resource::NOFILE
        .set(soft, hard)
        .context("Failed to set limits")
}

/// Raise ulimit to 65535 using setrlimit syscall (actually works for current process)
fn raise_ulimit() -> Result<()> {
    display_banner();

    // Get current limits
    let (current_soft, current_hard) = match get_current_limits() {
        Ok(limits) => limits,
        Err(e) => {
            crate::mprintln!(
                "{}",
                format!("[-] Failed to get current limits: {}", e).red()
            );
            (0, 0)
        }
    };

    crate::mprintln!(
        "{}",
        format!(
            "[*] Current limits - Soft: {}, Hard: {}",
            current_soft, current_hard
        )
        .cyan()
    );

    if current_soft >= TARGET_FILE_LIMIT {
        crate::mprintln!(
            "{}",
            format!("[+] Open file limit already at {} or higher.", current_soft)
                .green()
                .bold()
        );
        return Ok(());
    }

    crate::mprintln!(
        "{}",
        format!(
            "[*] Attempting to raise open file limit to {}",
            TARGET_FILE_LIMIT
        )
        .cyan()
    );

    // Try to raise both limits at once; if the caller may not raise its own HARD
    // limit (unprivileged → EPERM), fall back to raising only the soft limit up
    // to the existing hard ceiling.
    let target_hard = if current_hard >= TARGET_FILE_LIMIT {
        current_hard
    } else {
        TARGET_FILE_LIMIT
    };
    let target_soft = TARGET_FILE_LIMIT.min(target_hard);

    // Try to set the limit using setrlimit syscall (works for current process)
    match set_file_limit(target_soft, target_hard) {
        Ok(()) => {
            crate::mprintln!(
                "{}",
                format!("[+] Successfully set file limit to {}", target_soft)
                    .green()
                    .bold()
            );
        }
        Err(e) => {
            // If we can't raise hard limit, try just raising soft to current hard
            crate::mprintln!(
                "{}",
                format!("[-] Could not set to {}: {}", TARGET_FILE_LIMIT, e).yellow()
            );

            if current_hard > current_soft {
                crate::mprintln!(
                    "{}",
                    format!(
                        "[*] Trying to raise soft limit to hard limit ({})...",
                        current_hard
                    )
                    .cyan()
                );
                match set_file_limit(current_hard, current_hard) {
                    Ok(()) => {
                        crate::mprintln!(
                            "{}",
                            format!("[+] Raised soft limit to {}", current_hard).green()
                        );
                    }
                    Err(e2) => {
                        crate::mprintln!(
                            "{}",
                            format!("[-] Could not raise soft limit: {}", e2).red()
                        );
                        crate::mprintln!(
                            "{}",
                            "[!] Try running as root or adjust /etc/security/limits.conf".yellow()
                        );
                    }
                }
            } else {
                crate::mprintln!("{}", "[!] Hard limit is the same as soft limit.".yellow());
                crate::mprintln!(
                    "{}",
                    "[!] To increase further, run as root or edit /etc/security/limits.conf"
                        .yellow()
                );
            }
        }
    }

    // Verify the new limits
    match get_current_limits() {
        Ok((new_soft, new_hard)) => {
            crate::mprintln!(
                "{}",
                format!("[*] New limits - Soft: {}, Hard: {}", new_soft, new_hard).cyan()
            );
            if new_soft >= TARGET_FILE_LIMIT {
                crate::mprintln!(
                    "{}",
                    "[+] File descriptor limit successfully raised!"
                        .green()
                        .bold()
                );
            } else if new_soft > current_soft {
                crate::mprintln!(
                    "{}",
                    format!("[+] Limit raised from {} to {}", current_soft, new_soft).green()
                );
            } else {
                crate::mprintln!("{}", "[-] Limit unchanged.".yellow());
            }
        }
        Err(e) => {
            crate::mprintln!(
                "{}",
                format!("[-] Could not verify new limits: {}", e).yellow()
            );
        }
    }

    // Also show shell instructions for reference
    crate::mprintln!();
    crate::mprintln!("{}", "=== Shell Instructions ===".bold());
    crate::mprintln!(
        "{}",
        "To raise limits in your shell before running rustsploit:".dimmed()
    );
    crate::mprintln!("{}", "  ulimit -n 65535".white());
    crate::mprintln!(
        "{}",
        "Or to make permanent, add to /etc/security/limits.conf:".dimmed()
    );
    crate::mprintln!("{}", "  * soft nofile 65535".white());
    crate::mprintln!("{}", "  * hard nofile 65535".white());

    Ok(())
}

crate::register_native_module!(
    crate::module::Category::Creds,
    "generic/enablebruteforce",
    native
);
