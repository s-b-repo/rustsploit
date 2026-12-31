//! Metasploit Module Translator — MSF .rb → RustSploit native module
//!
//! Reads a subset of Metasploit module metadata (the `MetasploitModule`,
//! `Info`, and `Options` declarations in a `.rb` file) and generates a
//! RustSploit native module stub with equivalent prompts, port defaults,
//! and exploit/check scaffolding.
//!
//! This is NOT a runtime Ruby interpreter. It is a translation tool that
//! converts the *declarative* parts of an MSF module (name, description,
//! author, references, options) into RustSploit's `ModuleInfo` +
//! `cfg_prompt_*` + `register_native_module!` pattern. The actual exploit
//! body must be re-implemented as Rust code — this translator writes the
//! skeleton so you only need to fill in the probe function.
//!
//! Usage:
//!   cargo run -- -p plugin/msf_translator -t /path/to/module.rb
//!   # or from shell:
//!   use plugin/msf_translator
//!   set target /opt/metasploit-framework/modules/exploits/unix/webapp/wp_admin_shell_upload.rb
//!   run
//!
//! Supported MSF metadata:
//!   - 'Name'         → ModuleInfo.name
//!   - 'Description'  → ModuleInfo.description
//!   - 'Author'       → ModuleInfo.authors
//!   - 'References'   → ModuleInfo.references (CVE, BID, OSVDB, URL)
//!   - 'DisclosureDate' → ModuleInfo.disclosure_date
//!   - 'DefaultOptions' → global_options defaults
//!   - register_options(RPORT, etc.) → cfg_prompt_port / cfg_prompt_*
//!
//! Multi-framework support:
//!   The translator accepts a `--framework` flag to target other frameworks:
//!   - `msf` (default): Metasploit Framework .rb modules
//!   - `empire`: PowerShell Empire .py modules
//!   - `cobaltstrike`: Cobalt Strike .cna aggressor scripts (metadata only)
//!   - `generic`: Read a JSON manifest with {name, desc, authors, refs, options}

use anyhow::{Context, Result};
use colored::Colorize;
use std::path::Path;

use crate::module::{ModuleCtx, ModuleOutcome};
use crate::module_info::ModuleInfo;
use crate::utils::cfg_prompt_default;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "MSF → RustSploit Module Translator".to_string(),
        description: "Reads Metasploit .rb module metadata (Name, Description, Author, \
                      References, register_options) and generates a RustSploit native \
                      module stub. Also supports --framework empire/cobaltstrike/generic."
            .to_string(),
        authors: vec!["RustSploit Team".to_string()],
        references: vec![
            "https://docs.metasploit.com/docs/development/developing-modules/".to_string(),
            "https://github.com/rapid7/metasploit-framework".to_string(),
        ],
        disclosure_date: None,
        rank: crate::module_info::ModuleRank::Normal,
        default_port: None,
    }
}

// ── MSF metadata extractors ─────────────────────────────────────────

/// Extracted metadata from an MSF module's `initialize` / `Info` block.
#[derive(Debug, Default)]
struct MsfMeta {
    name: String,
    description: String,
    authors: Vec<String>,
    references: Vec<String>,
    disclosure_date: Option<String>,
    rank: String,
    default_port: Option<u16>,
    category: String,
    options: Vec<MsfOption>,
}

#[derive(Debug)]
struct MsfOption {
    name: String,
    default: String,
    description: String,
    required: bool,
}

/// Extract MSF metadata by delegating to the framework bridge parser
/// (`crate::frameworks::msf`), which already handles single- and
/// double-quoted metadata, bracket-aware reference lists (bounded so an
/// unbalanced block cannot consume the rest of the file), and word-boundary
/// `Opt::` matching (`Opt::RHOST` inside `Opt::RHOSTS`).
fn extract_msf_meta(source: &str, module_path: &str) -> MsfMeta {
    let meta = crate::frameworks::msf::extract_msf_meta(source, Path::new(module_path));
    MsfMeta {
        name: meta.name,
        description: meta.description,
        authors: meta.authors,
        references: meta.references,
        disclosure_date: meta.disclosure_date,
        rank: meta.rank,
        default_port: meta.default_port,
        category: String::new(),
        options: meta
            .options
            .into_iter()
            .map(|o| MsfOption {
                name: o.name,
                default: o.default,
                description: o.description,
                required: o.required,
            })
            .collect(),
    }
}

// ── Code generators ─────────────────────────────────────────────────

/// Generate a RustSploit native module .rs file from extracted MSF metadata.
fn generate_rustsploit_module(meta: &MsfMeta, category: &str, module_name: &str) -> String {
    // Every interpolated string below goes through a real Rust string-literal
    // escaper (doc-comment text additionally has line breaks flattened), so
    // hostile metadata cannot inject code into the generated module.
    let lit = crate::frameworks::generate::rust_string_literal;
    let doc = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c == '\n' || c == '\r' || u32::from(c) < 0x20 {
                    ' '
                } else {
                    c
                }
            })
            .collect::<String>()
            .replace("*/", "* /")
    };
    let mut out = String::new();

    // Module header
    out.push_str(&format!(
        "//! {} — translated from Metasploit module\n",
        doc(&meta.name)
    ));
    out.push_str("//!\n");
    out.push_str(&format!("//! {}\n", doc(&meta.description)));
    if !meta.authors.is_empty() {
        out.push_str(&format!(
            "//! Original authors: {}\n",
            doc(&meta.authors.join(", "))
        ));
    }
    out.push('\n');

    // Imports
    out.push_str("use anyhow::{Context, Result};\n");
    out.push_str("use colored::Colorize;\n");
    out.push_str("use std::time::Duration;\n\n");
    out.push_str("use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};\n");
    out.push_str("use crate::module_info::{ModuleInfo, ModuleRank};\n");
    let has_required_opt = meta.options.iter().any(|o| o.required);
    let has_default_opt = meta.options.iter().any(|o| !o.required);
    let mut util_imports = vec!["build_http_client", "cfg_prompt_port"];
    if has_default_opt {
        util_imports.push("cfg_prompt_default");
    }
    if has_required_opt {
        util_imports.push("cfg_prompt_required");
    }
    util_imports.push("normalize_target");
    out.push_str(&format!(
        "use crate::utils::{{{}}};\n\n",
        util_imports.join(", ")
    ));

    // Default port constant if available
    if let Some(port) = meta.default_port {
        out.push_str(&format!("const DEFAULT_PORT: u16 = {};\n", port));
    }
    out.push_str("const DEFAULT_TIMEOUT: u64 = 10;\n\n");

    // info() function
    out.push_str("pub(crate) fn info() -> ModuleInfo {\n");
    out.push_str("    ModuleInfo {\n");
    out.push_str(&format!("        name: {}.to_string(),\n", lit(&meta.name)));
    out.push_str(&format!(
        "        description: {}.to_string(),\n",
        lit(&meta.description)
    ));
    out.push_str(&format!(
        "        authors: vec![{}],\n",
        meta.authors
            .iter()
            .map(|a| format!("{}.to_string()", lit(a)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "        references: vec![{}],\n",
        meta.references
            .iter()
            .map(|r| format!("{}.to_string()", lit(r)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if let Some(ref date) = meta.disclosure_date {
        out.push_str(&format!(
            "        disclosure_date: Some({}.to_string()),\n",
            lit(date)
        ));
    } else {
        out.push_str("        disclosure_date: None,\n");
    }
    // Map MSF rank to RustSploit rank
    let rank = match meta.rank.as_str() {
        "Excellent" => "Excellent",
        "Great" => "Great",
        "Good" => "Good",
        _ => "Normal",
    };
    out.push_str(&format!("        rank: ModuleRank::{},\n", rank));
    if meta.default_port.is_some() {
        out.push_str("        default_port: None, // configured via cfg_prompt below\n");
    } else {
        out.push_str("        default_port: None,\n");
    }
    out.push_str("    }\n");
    out.push_str("}\n\n");

    // run() function
    out.push_str("pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {\n");
    out.push_str("    let target = ctx.target.as_single()\n");
    out.push_str(&format!(
        "        .context({})?;\n",
        lit(&format!("{module_name} requires a single-host target"))
    ));
    out.push_str("    let normalized = normalize_target(target)?;\n\n");

    out.push_str("    // Mass-scan guard\n");
    out.push_str("    if crate::utils::is_batch_mode() {\n");
    out.push_str(&format!(
        "        anyhow::bail!({});\n",
        lit(&format!(
            "{module_name} interactive mode is not suitable for mass scan."
        ))
    ));
    out.push_str("    }\n\n");

    // Port + option prompts (before prompt_only early return so prompt-harvest
    // discovers every prompt key without network side effects).
    out.push_str("    let port = cfg_prompt_port(\"port\", \"Target port\", ");
    if meta.default_port.is_some() {
        out.push_str("DEFAULT_PORT).await?;\n");
    } else {
        out.push_str("443).await?;\n");
    }

    // Generate prompt calls for each extracted MSF option (using the fields from MsfOption)
    for opt in &meta.options {
        // `opt.name` becomes a variable identifier: keep only [a-z0-9_].
        let ident: String = opt
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let ident = if ident.is_empty() {
            "option".to_string()
        } else {
            ident
        };
        // Required options must be supplied (no silent default): prompt with
        // cfg_prompt_required so a missing required value fails the run
        // instead of probing with an empty string.
        if opt.required {
            out.push_str(&format!(
                "    let _{} = cfg_prompt_required({}, {}).await?;\n",
                ident,
                lit(&opt.name),
                lit(&opt.description)
            ));
        } else {
            out.push_str(&format!(
                "    let _{} = cfg_prompt_default({}, {}, {}).await?;\n",
                ident,
                lit(&opt.name),
                lit(&opt.description),
                lit(&opt.default)
            ));
        }
    }

    out.push_str("\n    // Prompt-harvest dry run\n");
    out.push_str("    if ctx.prompt_only {\n");
    out.push_str("        return Ok(ModuleOutcome::ok());\n");
    out.push_str("    }\n");
    out.push_str("    if ctx.is_cancelled() {\n");
    out.push_str("        return Ok(ModuleOutcome::ok());\n");
    out.push_str("    }\n\n");

    out.push_str("    let client = build_http_client(Duration::from_secs(DEFAULT_TIMEOUT))\n");
    out.push_str("        .context(\"HTTP client\")?;\n\n");

    // Probe stub
    out.push_str("    // ── EXPLOIT PROBE (implement your exploit logic here) ──\n");
    out.push_str("    let scheme = crate::utils::exploit_helper::scheme_for(port);\n");
    out.push_str(
        "    let url = crate::utils::sanitize::build_base_url(scheme, &normalized, port);\n",
    );
    out.push_str("    let resp = client.get(&url).send().await\n");
    out.push_str("        .context(\"HTTP request failed\")?;\n");
    out.push_str("    let body = crate::utils::network::read_http_body_text_capped(resp, crate::utils::network::DEFAULT_BODY_CAP).await\n");
    out.push_str("        .context(\"read response body\")?;\n\n");

    // Evidence-based verdict: this stub has no real exploit logic, so a
    // "vulnerable" substring in the banner is NOT a verdict — it is recorded
    // as a Note for the operator to verify by hand.
    out.push_str("    let mut outcome = ModuleOutcome::ok();\n");
    out.push_str("    let marker = body.contains(\"vulnerable\");\n");
    out.push_str("    crate::mprintln!(\"{}\", format!(\"[*] stub probe responded (HTTP {} bytes, marker={})\", body.len(), marker).cyan());\n");
    out.push_str("    outcome.findings.push(Finding {\n");
    out.push_str("        target: normalized.clone(),\n");
    out.push_str("        kind: FindingKind::Note,\n");
    out.push_str(&format!(
        "        message: {}.into(),\n",
        lit(&format!(
            "{} — stub probe (manual exploit logic required)",
            doc(&meta.name)
        ))
    ));
    out.push_str("        data: Some(serde_json::json!({\"marker_present\": marker, \"body_len\": body.len(), \"stub\": true})),\n");
    out.push_str("    });\n");
    out.push_str("    Ok(outcome)\n");
    out.push_str("}\n\n");

    // Registration — use the category to pick the right Category variant
    let cat_variant = match category {
        "scanners" => "Scanners",
        "creds" => "Creds",
        "plugins" => "Plugins",
        "osint" => "Osint",
        _ => "Exploits",
    };
    out.push_str(&format!(
        "crate::register_native_module!(crate::module::Category::{}, {}, native);\n",
        cat_variant,
        lit(module_name)
    ));

    out
}

// ── Framework-agnostic manifest loader ──────────────────────────────

#[derive(serde::Deserialize)]
struct GenericManifest {
    name: String,
    description: String,
    #[serde(default)]
    authors: Vec<String>,
    #[serde(default)]
    references: Vec<String>,
    disclosure_date: Option<String>,
    #[serde(default)]
    default_port: Option<u16>,
    #[serde(default)]
    category: String,
}

async fn load_generic_manifest(path: &str) -> Result<MsfMeta> {
    let content = tokio::fs::read_to_string(path)
        .await
        .context("read manifest file")?;
    let manifest: GenericManifest =
        serde_json::from_str(&content).context("parse manifest JSON")?;
    Ok(MsfMeta {
        name: manifest.name,
        description: manifest.description,
        authors: manifest.authors,
        references: manifest.references,
        disclosure_date: manifest.disclosure_date,
        rank: "Normal".into(),
        default_port: manifest.default_port,
        category: manifest.category,
        options: Vec::new(),
    })
}

// ── Main ────────────────────────────────────────────────────────────

/// Validate the operator-supplied output directory: it must be a relative
/// path under `src/modules/<category>/` with no `..` components, so a
/// translation cannot overwrite arbitrary files outside the modules tree.
fn validate_output_dir(raw: &str, category: &str) -> Result<std::path::PathBuf> {
    let path = Path::new(raw.trim());
    if path.is_absolute() {
        anyhow::bail!(
            "output_dir '{}' must be a relative path under src/modules/{category}",
            raw
        );
    }
    for component in path.components() {
        match component {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                anyhow::bail!("output_dir '{}' contains a traversal component", raw);
            }
            _ => {}
        }
    }
    let expected_prefix = Path::new("src/modules").join(category);
    if !path.starts_with(&expected_prefix) {
        anyhow::bail!(
            "output_dir '{}' must be under {}",
            raw,
            expected_prefix.display()
        );
    }
    Ok(path.to_path_buf())
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("msf_translator requires a path to an MSF .rb file or manifest.json")?;

    let framework = cfg_prompt_default(
        "framework",
        "Source framework (msf/empire/cobaltstrike/generic)",
        "msf",
    )
    .await?;
    let output_dir = cfg_prompt_default(
        "output_dir",
        "Output directory for generated module",
        "src/modules/exploits/translated/",
    )
    .await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    if !tokio::fs::try_exists(target)
        .await
        .with_context(|| format!("check source file '{}'", target))?
    {
        anyhow::bail!("Source file '{}' not found", target);
    }

    let meta = match framework.as_str() {
        "msf" => {
            let source = tokio::fs::read_to_string(target)
                .await
                .context("read MSF module file")?;
            extract_msf_meta(&source, target)
        }
        "generic" => load_generic_manifest(target).await?,
        "empire" => {
            crate::mprintln!(
                "{}",
                "[*] Empire module translation: metadata-only (PowerShell body needs manual port)"
                    .yellow()
            );
            // Empire modules are Python with a specific class structure.
            // Extract class name, description, options similarly.
            let source = tokio::fs::read_to_string(target)
                .await
                .context("read Empire module file")?;
            extract_empire_meta(&source, target)
        }
        "cobaltstrike" => {
            crate::mprintln!("{}", "[*] Cobalt Strike .cna translation: metadata-only (Aggressor Script body needs manual port)".yellow());
            extract_cs_meta(target).await?
        }
        other => anyhow::bail!(
            "Unknown framework '{}'. Supported: msf, empire, cobaltstrike, generic",
            other
        ),
    };

    if ctx.is_cancelled() {
        return Ok(ModuleOutcome::ok());
    }

    // Derive a safe module name from the filename (shared sanitizer).
    let module_name = crate::frameworks::generate::module_name_from(Path::new(target));

    // Validate the category (rejects traversal/absolute segments outright).
    let category = if meta.category.is_empty() {
        "exploits".to_string()
    } else {
        crate::frameworks::generate::validate_category(&meta.category)
            .with_context(|| format!("translator category '{}'", meta.category))?
    };
    let cat_str = category.clone();
    let qualified = format!("{}/{}", category, module_name);

    // Resolve the output directory: an untouched default follows the
    // category; any explicit value must validate under src/modules/<category>.
    let effective_output_dir = if output_dir.trim() == "src/modules/exploits/translated/" {
        format!("src/modules/{category}/translated")
    } else {
        output_dir.clone()
    };
    let output_path_buf = validate_output_dir(&effective_output_dir, &category)
        .context("validate translator output_dir")?
        .join(format!("{module_name}.rs"));
    let output_dir_buf = output_path_buf
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| Path::new("src/modules").join(&category));
    let code = generate_rustsploit_module(&meta, &cat_str, &qualified);

    // Create output directory and write the module.
    tokio::fs::create_dir_all(&output_dir_buf)
        .await
        .with_context(|| format!("create {}", output_dir_buf.display()))?;
    let output_path = output_path_buf.to_string_lossy().to_string();
    tokio::fs::write(&output_path_buf, &code)
        .await
        .context("write generated module")?;

    // Wire the declaration where the file actually landed
    // (`<output_dir>/mod.rs`, creating it, plus `pub mod translated;` in the
    // category root for the translated subdir) — otherwise the generated
    // module compiles away and can never be run.
    let mod_dir = output_dir_buf.clone();
    let mod_name = module_name.clone();
    let registered = tokio::task::spawn_blocking(move || {
        crate::frameworks::generate::declare_in_parent(&mod_dir, &mod_name)
    })
    .await
    .context("declare generated module in parent mod.rs")?;
    if registered {
        crate::mprintln!(
            "[i] declared in {}",
            output_dir_buf.join("mod.rs").display()
        );
    } else {
        crate::meprintln!(
            "[!] generated module was NOT wired into a mod.rs — add `pub mod {module_name};` to {} manually",
            output_dir_buf.join("mod.rs").display()
        );
    }

    crate::mprintln!(
        "{}",
        format!("[+] Generated RustSploit module: {}", output_path).green()
    );
    crate::mprintln!("[i] module name : {}", qualified);
    crate::mprintln!("[i] authors     : {}", meta.authors.join(", "));
    if !meta.references.is_empty() {
        crate::mprintln!("[i] references  : {}", meta.references.join(", "));
    }
    if let Some(port) = meta.default_port {
        crate::mprintln!("[i] default port: {}", port);
    }

    let safe_name = crate::utils::sanitize::scrub_stored_text(&meta.name);
    let mut outcome = ModuleOutcome::ok();
    outcome.findings.push(crate::module::Finding {
        target: target.to_string(),
        kind: crate::module::FindingKind::Note,
        message: format!("Translated MSF module '{}' → {}", safe_name, output_path),
        data: Some(serde_json::json!({
            "source": target,
            "output": output_path,
            "framework": framework,
            "module_name": qualified,
            "registered_in_parent": registered,
        })),
    });
    Ok(outcome)
}

// ── Empire / Cobalt Strike extractors ───────────────────────────────

fn extract_empire_meta(source: &str, module_path: &str) -> MsfMeta {
    let mut meta = MsfMeta::default();
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with("Name") || t.starts_with("name") {
            if let Some(val) = t.split('=').nth(1) {
                meta.name = val.trim().trim_matches('"').to_string();
            }
        }
        if t.starts_with("Description") || t.starts_with("description") {
            if let Some(val) = t.split('=').nth(1) {
                meta.description = val.trim().trim_matches('"').to_string();
            }
        }
        if t.starts_with("Author") || t.starts_with("author") {
            if let Some(val) = t.split('=').nth(1) {
                meta.authors.push(val.trim().trim_matches('"').to_string());
            }
        }
    }
    if meta.name.is_empty() {
        meta.name = Path::new(module_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("empire_module")
            .to_string();
    }
    meta
}

async fn extract_cs_meta(module_path: &str) -> Result<MsfMeta> {
    // Cobalt Strike .cna files are Aggressor Script (Sleep language).
    // Extract subroutine names and comments as metadata.
    let source = tokio::fs::read_to_string(module_path)
        .await
        .context("read Cobalt Strike .cna file")?;
    let mut meta = MsfMeta::default();
    for line in source.lines() {
        let t = line.trim();
        if t.starts_with("# Name:") {
            meta.name = t.replace("# Name:", "").trim().to_string();
        }
        if t.starts_with("# Description:") {
            meta.description = t.replace("# Description:", "").trim().to_string();
        }
        if t.starts_with("# Author:") {
            meta.authors
                .push(t.replace("# Author:", "").trim().to_string());
        }
    }
    if meta.name.is_empty() {
        meta.name = Path::new(module_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("cs_module")
            .to_string();
    }
    Ok(meta)
}

crate::register_native_module!(crate::module::Category::Plugins, "msf_translator", native);

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> MsfMeta {
        MsfMeta {
            name: "Evil \" \\ \n injected".to_string(),
            description: "desc \"quote\" \n //! injected".to_string(),
            authors: vec!["a\"b".to_string()],
            references: vec!["https://e.example/x\".to_string()".to_string()],
            disclosure_date: Some("2024-01-01".to_string()),
            rank: "Good".to_string(),
            default_port: Some(8443),
            category: "exploits".to_string(),
            options: vec![MsfOption {
                name: "target".to_string(),
                default: "d\"ef".to_string(),
                description: "Target \"host\"".to_string(),
                required: true,
            }],
        }
    }

    #[test]
    fn generated_module_escapes_all_metadata() {
        let code = generate_rustsploit_module(&meta(), "exploits", "exploits/evil");
        // No raw newline-injected doc code, no unescaped quote break-out.
        assert!(!code.contains("\n //! injected")); // audit-allow: test
        assert!(!code.contains("name: \"Evil \"")); // audit-allow: test
        assert!(code.contains("FindingKind::Note")); // audit-allow: test
        assert!(!code.contains("FindingKind::Vulnerable")); // audit-allow: test
        assert!(!code.contains("resp.text()")); // audit-allow: test
        assert!(code.contains("read_http_body_text_capped")); // audit-allow: test
    }

    #[test]
    fn output_dir_validation_rejects_traversal() {
        assert!(validate_output_dir("src/modules/exploits/translated", "exploits").is_ok()); // audit-allow: test
        assert!(validate_output_dir("../../etc", "exploits").is_err()); // audit-allow: test
        assert!(validate_output_dir("/tmp/x", "exploits").is_err()); // audit-allow: test
        assert!(validate_output_dir("src/modules/scanners/translated", "exploits").is_err()); // audit-allow: test
        assert!(validate_output_dir("src/modules/../../x", "exploits").is_err()); // audit-allow: test
    }
}
