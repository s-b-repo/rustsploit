use anyhow::Result;
use colored::Colorize;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Windows Privilege Escalation Checklist".into(),
        description: "Reference checklist of privilege escalation vectors for Windows \
            (CHECKLIST ONLY — does not execute commands). Lists service paths, token \
            privileges, registry keys, scheduled tasks, unquoted paths, DLL hijacking."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://github.com/carlospolop/PEASS-ng".into()],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    // Local checklist: registered `local`, so the scheduler drops any
    // network target and runs this once on local state (no per-host fan-out).
    let target = ctx.target.as_single().unwrap_or("");
    let target = if target.is_empty() { "local" } else { target };
    let mut outcome = ModuleOutcome::ok();
    crate::mprintln!(
        "{}",
        "[*] Windows Privilege Escalation Checklist".cyan().bold()
    );

    let checks = &[
        ("whoami /all", "current user privileges"),
        ("systeminfo", "system information / hotfixes"),
        (
            "wmic service get name,pathname,startmode,startname",
            "services with unquoted paths",
        ),
        ("schtasks /query /fo LIST /v", "scheduled tasks"),
        (
            "reg query HKLM\\SYSTEM\\CurrentControlSet\\Services",
            "service registry keys",
        ),
        (
            "icacls C:\\* /findsid *S-1-5-32-545",
            "writable paths by Users group",
        ),
        ("cmdkey /list", "stored credentials"),
        (
            "wmic qfe get Caption,Description,HotFixID,InstalledOn",
            "installed patches",
        ),
        (
            "powershell Get-ExecutionPolicy",
            "PowerShell execution policy",
        ),
        ("net localgroup Administrators", "local admin group members"),
    ];

    for (cmd, description) in checks {
        crate::mprintln!("{}", format!("  [*] {}: {}", description, cmd).dimmed());
        outcome.findings.push(Finding {
            target: target.to_string(),
            kind: FindingKind::Note,
            message: format!("WinPE check — {}: {}", description, cmd),
            data: Some(serde_json::json!({"target": target, "check": description, "command": cmd})),
        });
    }
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Post,
    "windows/pe_enum",
    native,
    local
);
