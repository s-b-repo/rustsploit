// src/frameworks/generate.rs
//
// The shared template → RustSploit module generator.
//
// One generator for every framework the bridge layer understands. What it
// emits is not a stub that needs hand-editing before it compiles:
//
//   * the **source template is embedded verbatim** and executed through the
//     bridge engine, so a generated module behaves exactly like the template
//     it came from — including its matchers, extractors and variables;
//   * the module is **registered** (`register_native_module!`) and the
//     parent `mod.rs` is updated (`pub mod <name>;`), so it is part of the
//     build the moment it is written — the three-part contract the repo
//     enforces;
//   * the emitted code is **audit-clean**: no `let _ =` swallowing, no
//     panicking constructs, no lint suppression.
//
// A framework whose semantics cannot be reproduced (Metasploit, Empire,
// Cobalt Strike) gets a *scaffold* instead: the metadata, the port default
// and the option prompts, plus a reachability probe — never a fabricated
// "vulnerable" string check.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use super::{Protocol, Template, TemplateOption};

/// What the generator produced.
#[derive(Debug, Clone)]
pub(crate) struct GeneratedModule {
    /// Where the module was written.
    pub path: PathBuf,
    /// The generated source.
    pub code: String,
    /// Qualified module name (`category/name`).
    pub qualified_name: String,
    /// Whether the parent `mod.rs` was updated to declare the module.
    pub registered_in_parent: bool,
}

/// Render a Rust string literal, escaping what has to be escaped.
///
/// The template description regularly contains quotes, backslashes and
/// newlines — interpolating those raw into `"{}"` produces a module that does
/// not compile.
pub(crate) fn rust_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for c in raw.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A raw string literal (`r#"…"#`) that survives any content except the
/// delimiter itself. Falls back to [`rust_string_literal`] if `raw` contains
/// `\r` (rustc E0755 rejects bare `\r` in raw string literals) or would require
/// more than rustc's 255 `#` delimiter limit.
pub(crate) fn rust_raw_string_literal(raw: &str) -> String {
    if raw.contains('\r') {
        return rust_string_literal(raw);
    }
    let mut hashes = String::new();
    while raw.contains(&format!("\"{hashes}")) {
        if hashes.len() >= 255 {
            return rust_string_literal(raw);
        }
        hashes.push('#');
    }
    format!("r{hashes}\"{raw}\"{hashes}")
}

/// Sanitize arbitrary text into a valid ASCII Rust module identifier.
pub(crate) fn sanitize_module_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            if out.is_empty() && c.is_ascii_digit() {
                out.push_str("m_");
            }
            out.push(c.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        return "translated_module".to_string();
    }
    rust_ident(&out)
}

/// Derive a safe Rust module name from a file stem.
pub(crate) fn module_name_from(path: &Path) -> String {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("translated_module");
    sanitize_module_ident(stem)
}

/// Sanitize free text for interpolation into a `//!` doc-comment line.
///
/// Template metadata is untrusted: a newline (or a `*/` sequence) in a name
/// or author would let the following lines escape the doc comment and inject
/// arbitrary code into the generated module. Collapse every line break /
/// control character to a space before interpolation.
fn sanitize_doc_comment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c == '\n' || c == '\r' || u32::from(c) < 0x20 {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    // A doc comment cannot be closed early, but strip the block-comment
    // terminator anyway so the text is inert in every comment context.
    out.replace("*/", "* /")
}

/// Validate a category segment destined for `src/modules/<category>/...`.
///
/// Rejects empty, absolute, traversal, uppercase, or unknown categories so a
/// manifest cannot write outside the compiled module categories.
pub(crate) fn validate_category(category: &str) -> Result<String> {
    let c = category.trim();
    if c.is_empty()
        || c.starts_with('/')
        || c.starts_with('\\')
        || c.contains('/')
        || c.contains('\\')
        || c.contains("..")
        || c != c.to_ascii_lowercase()
    {
        anyhow::bail!(
            "invalid module category '{category}': must be one of scanners, exploits, creds, osint, plugins, post"
        );
    }
    if crate::module::Category::parse(c).is_none() {
        anyhow::bail!(
            "unknown module category '{category}': must be one of scanners, exploits, creds, osint, plugins, post"
        );
    }
    Ok(c.to_string())
}

/// Emit the `disclosure_date:` line for a generated `info()`, carrying over the
/// source template's disclosure date when it states one.
fn disclosure_date_field(template: &Template) -> String {
    match &template.disclosure_date {
        Some(d) => format!(
            "        disclosure_date: Some({}.to_string()),\n",
            rust_string_literal(d)
        ),
        None => "        disclosure_date: None,\n".to_string(),
    }
}

/// Generate the RustSploit module source for a template.
///
/// `source` is the original template file, embedded verbatim so the module
/// can re-parse and execute it.
pub(crate) fn generate(template: &Template, category: &str, source: &str) -> String {
    match &template.protocol {
        Protocol::Http(_) | Protocol::Dns(_) | Protocol::Tcp(_) | Protocol::Combined { .. } => {
            generate_executable(template, category, source)
        }
        Protocol::None => generate_scaffold(template, category),
    }
}

/// A module that executes the embedded template through the bridge engine.
fn generate_executable(template: &Template, category: &str, source: &str) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "//! {} — translated from a {} template\n",
        sanitize_doc_comment(&template.name),
        sanitize_doc_comment(&template.framework)
    ));
    out.push_str("//!\n");
    if !template.description.is_empty() {
        out.push_str(&format!(
            "//! {}\n",
            sanitize_doc_comment(&template.description)
        ));
    }
    if !template.authors.is_empty() {
        out.push_str(&format!(
            "//! Original authors: {}\n",
            sanitize_doc_comment(&template.authors.join(", "))
        ));
    }
    if !template.tags.is_empty() {
        out.push_str(&format!(
            "//! Tags: {}\n",
            sanitize_doc_comment(&template.tags.join(", "))
        ));
    }
    out.push_str("//!\n");
    out.push_str(&format!(
        "//! The template is embedded verbatim and executed by the framework bridge\n\
         //! (`crate::frameworks`), so its matchers, extractors and variables behave\n\
         //! exactly as they do in the source framework.\n"
    ));
    out.push_str("//!\n");
    out.push_str("//! Generated by RustSploit — regenerate instead of hand-editing.\n\n");

    out.push_str("use anyhow::{Context, Result};\n");
    out.push_str("use colored::Colorize;\n\n");
    out.push_str("use crate::frameworks::{ExecutionCtx, Template};\n");
    out.push_str("use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};\n");
    out.push_str("use crate::module_info::{ModuleInfo, ModuleRank};\n\n");

    out.push_str("/// The source template, embedded verbatim.\n");
    out.push_str(&format!(
        "const TEMPLATE_SOURCE: &str = {};\n\n",
        rust_raw_string_literal(source)
    ));

    // info()
    out.push_str("pub(crate) fn info() -> ModuleInfo {\n");
    out.push_str("    ModuleInfo {\n");
    out.push_str(&format!(
        "        name: {}.to_string(),\n",
        rust_string_literal(&template.name)
    ));
    out.push_str(&format!(
        "        description: {}.to_string(),\n",
        rust_string_literal(&format!(
            "{} (translated from a {} template)",
            template.description, template.framework
        ))
    ));
    out.push_str(&format!(
        "        authors: vec![{}],\n",
        template
            .authors
            .iter()
            .map(|a| format!("{}.to_string()", rust_string_literal(a)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "        references: vec![{}],\n",
        template
            .references
            .iter()
            .map(|r| format!("{}.to_string()", rust_string_literal(r)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&disclosure_date_field(template));
    out.push_str(&format!(
        "        rank: ModuleRank::{},\n",
        rank_variant(template.severity.module_rank())
    ));
    out.push_str(&format!(
        "        default_port: Some({}),\n",
        template.default_port.unwrap_or(443)
    ));
    out.push_str("    }\n");
    out.push_str("}\n\n");

    // run()
    out.push_str("pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {\n");
    out.push_str("    let target = ctx.target.as_single()\n");
    out.push_str("        .context(\"this module requires a single-host target\")?;\n");
    out.push_str(
        "    let template = Template::from_source_with_path(TEMPLATE_SOURCE, std::path::Path::new(\"template\"))\n",
    );
    out.push_str("        .context(\"parse embedded template\")?;\n");
    let port = template.default_port.unwrap_or(443);
    out.push_str(&format!(
        "    let port = crate::utils::cfg_prompt_port(\"port\", \"Target port\", {port}).await?;\n"
    ));
    if template.http_based {
        out.push_str("    let scheme = crate::utils::cfg_prompt_default(\n");
        out.push_str("        \"scheme\",\n");
        out.push_str("        \"Scheme (http/https)\",\n");
        out.push_str(&format!(
            "        \"{}\",\n",
            if port == 80 { "http" } else { "https" }
        ));
        out.push_str("    )\n");
        out.push_str("    .await?;\n");
    } else {
        // DNS/TCP templates carry no HTTP scheme, but ExecutionCtx still needs
        // the field — emit a fixed value instead of prompting for one.
        out.push_str(&format!(
            "    let scheme = \"{}\".to_string();\n",
            if port == 80 { "http" } else { "https" }
        ));
    }
    out.push_str("    let timeout = crate::utils::cfg_prompt_int_range(\n");
    out.push_str("        \"timeout\",\n");
    out.push_str("        \"Request timeout in seconds\",\n");
    out.push_str("        10,\n");
    out.push_str("        1,\n");
    out.push_str("        300,\n");
    out.push_str("    )\n");
    out.push_str("    .await?;\n\n");
    // Thread operator variables through ExecutionCtx: prompt for every
    // template variable (defaults carried over) so `{{var}}` placeholders
    // resolve to operator input instead of being sent literally.
    out.push_str("    let mut variables: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();\n");
    for opt in &template.options {
        if opt.required && opt.default.is_empty() {
            out.push_str(&format!(
                "    variables.insert({}.to_string(), crate::utils::cfg_prompt_required(\n",
                rust_string_literal(&opt.name)
            ));
            out.push_str(&format!("        {},\n", rust_string_literal(&opt.name)));
            out.push_str(&format!(
                "        {},\n",
                rust_string_literal(&opt.description)
            ));
            out.push_str("    ).await?);\n");
        } else {
            out.push_str(&format!(
                "    variables.insert({}.to_string(), crate::utils::cfg_prompt_default(\n",
                rust_string_literal(&opt.name)
            ));
            out.push_str(&format!("        {},\n", rust_string_literal(&opt.name)));
            out.push_str(&format!(
                "        {},\n",
                rust_string_literal(&opt.description)
            ));
            out.push_str(&format!("        {},\n", rust_string_literal(&opt.default)));
            out.push_str("    ).await?);\n");
        }
    }
    out.push_str("    if ctx.prompt_only {\n");
    out.push_str("        return Ok(ModuleOutcome::ok());\n");
    out.push_str("    }\n\n");
    out.push_str("    let timeout_secs = u64::try_from(timeout).context(\"invalid timeout\")?;\n");
    out.push_str("    let exec = ExecutionCtx {\n");
    out.push_str("        host: target,\n");
    out.push_str("        port,\n");
    out.push_str("        scheme: &scheme,\n");
    out.push_str("        variables,\n");
    out.push_str("        timeout: std::time::Duration::from_secs(timeout_secs),\n");
    out.push_str("        insecure: false,\n");
    out.push_str("    };\n\n");
    out.push_str("    let results = template.execute(&exec).await?;\n\n");
    out.push_str("    let mut outcome = ModuleOutcome::ok();\n");
    out.push_str("    for result in &results {\n");
    out.push_str("        if !result.matched {\n");
    out.push_str("            continue;\n");
    out.push_str("        }\n");
    out.push_str("        crate::mprintln!(\n");
    out.push_str("            \"{}\",\n");
    out.push_str(
        "            format!(\"[+] {} — {}\", result.severity.as_str(), result.message).green()\n",
    );
    out.push_str("        );\n");
    out.push_str("        outcome.findings.push(Finding {\n");
    out.push_str("            target: target.to_string(),\n");
    out.push_str("            kind: FindingKind::Vulnerable,\n");
    out.push_str("            message: result.message.clone(),\n");
    out.push_str("            data: Some(serde_json::json!({\n");
    out.push_str("                \"severity\": result.severity.as_str(),\n");
    out.push_str("                \"evidence\": result.evidence,\n");
    out.push_str("                \"extracted\": result.extracted,\n");
    out.push_str("            })),\n");
    out.push_str("        });\n");
    out.push_str("    }\n");
    out.push_str("    if outcome.findings.is_empty() {\n");
    out.push_str("        crate::mprintln!(\"{}\", \"[-] template did not match\".yellow());\n");
    out.push_str("    }\n");
    out.push_str("    Ok(outcome)\n");
    out.push_str("}\n\n");

    out.push_str(&registration(
        category,
        &sanitize_module_ident(&template.name),
    ));
    out
}

/// A scaffold module for a framework whose body cannot be reproduced.
fn generate_scaffold(template: &Template, category: &str) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "//! {} — translated from a {} template\n",
        sanitize_doc_comment(&template.name),
        sanitize_doc_comment(&template.framework)
    ));
    out.push_str("//!\n");
    if !template.description.is_empty() {
        out.push_str(&format!(
            "//! {}\n",
            sanitize_doc_comment(&template.description)
        ));
    }
    if !template.authors.is_empty() {
        out.push_str(&format!(
            "//! Original authors: {}\n",
            sanitize_doc_comment(&template.authors.join(", "))
        ));
    }
    if !template.tags.is_empty() {
        out.push_str(&format!(
            "//! Tags: {}\n",
            sanitize_doc_comment(&template.tags.join(", "))
        ));
    }
    out.push_str("//!\n");
    out.push_str(&format!(
        "//! A {} body is {} — the metadata, the port default and the option\n\
         //! prompts were carried over; the probe below is a reachability check\n\
         //! that you are expected to replace with the real exploit logic.\n",
        template.framework,
        match template.framework.as_str() {
            "msf" => "Ruby that drives the Metasploit transport layer",
            "empire" => "PowerShell executed through an agent",
            "cobaltstrike" => "Squirrel callbacks",
            _ => "not reproducible natively",
        }
    ));
    out.push_str("//!\n");
    out.push_str("//! Generated by RustSploit — regenerate instead of hand-editing.\n\n");

    out.push_str("use anyhow::{Context, Result};\n\n");
    out.push_str("use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};\n");
    out.push_str("use crate::module_info::{ModuleInfo, ModuleRank};\n\n");

    // info()
    out.push_str("pub(crate) fn info() -> ModuleInfo {\n");
    out.push_str("    ModuleInfo {\n");
    out.push_str(&format!(
        "        name: {}.to_string(),\n",
        rust_string_literal(&template.name)
    ));
    out.push_str(&format!(
        "        description: {}.to_string(),\n",
        rust_string_literal(&format!(
            "{} (translated from a {} template)",
            template.description, template.framework
        ))
    ));
    out.push_str(&format!(
        "        authors: vec![{}],\n",
        template
            .authors
            .iter()
            .map(|a| format!("{}.to_string()", rust_string_literal(a)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "        references: vec![{}],\n",
        template
            .references
            .iter()
            .map(|r| format!("{}.to_string()", rust_string_literal(r)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&disclosure_date_field(template));
    out.push_str(&format!(
        "        rank: ModuleRank::{},\n",
        rank_variant(template.severity.module_rank())
    ));
    out.push_str(&format!(
        "        default_port: Some({}),\n",
        template.default_port.unwrap_or(443)
    ));
    out.push_str("    }\n");
    out.push_str("}\n\n");

    // run()
    out.push_str("pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {\n");
    out.push_str("    let target = ctx.target.as_single()\n");
    out.push_str("        .context(\"this module requires a single-host target\")?;\n");
    let port = template.default_port.unwrap_or(443);
    out.push_str(&format!(
        "    let port = crate::utils::cfg_prompt_port(\"port\", \"Target port\", {port}).await?;\n"
    ));
    out.push_str("    let mut options: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();\n");
    for opt in &template.options {
        let lower = opt.name.trim().to_ascii_lowercase();
        if lower == "target" || lower == "port" {
            continue;
        }
        if opt.required && opt.default.is_empty() {
            out.push_str(&format!(
                "    options.insert({}.to_string(), crate::utils::cfg_prompt_required(\n",
                rust_string_literal(&opt.name)
            ));
            out.push_str(&format!("        {},\n", rust_string_literal(&opt.name)));
            out.push_str(&format!(
                "        {},\n",
                rust_string_literal(&opt.description)
            ));
            out.push_str("    ).await?);\n");
        } else {
            out.push_str(&format!(
                "    options.insert({}.to_string(), crate::utils::cfg_prompt_default(\n",
                rust_string_literal(&opt.name)
            ));
            out.push_str(&format!("        {},\n", rust_string_literal(&opt.name)));
            out.push_str(&format!(
                "        {},\n",
                rust_string_literal(&opt.description)
            ));
            out.push_str(&format!("        {},\n", rust_string_literal(&opt.default)));
            out.push_str("    ).await?);\n");
        }
    }
    out.push_str("    if ctx.prompt_only {\n");
    out.push_str("        return Ok(ModuleOutcome::ok());\n");
    out.push_str("    }\n\n");
    out.push_str("    // ── PROBE ──────────────────────────────────────────────────────\n");
    out.push_str("    // The source framework's exploit body is not reproducible here.\n");
    out.push_str("    // Replace this reachability check with the real exploit logic.\n");
    out.push_str("    let addr = crate::utils::network::format_host_port(target, port);\n");
    out.push_str("    let reachable = match crate::utils::network::tcp_connect_str(\n");
    out.push_str("        &addr,\n");
    out.push_str("        std::time::Duration::from_secs(5),\n");
    out.push_str("    )\n");
    out.push_str("    .await\n");
    out.push_str("    {\n");
    out.push_str("        Ok(_stream) => true,\n");
    out.push_str("        Err(e) => { crate::meprintln!(\"[!] scaffold probe connect failed: {e}\"); false }\n");
    out.push_str("    };\n\n");
    out.push_str("    let mut outcome = ModuleOutcome::ok();\n");
    out.push_str("    outcome.findings.push(Finding {\n");
    out.push_str("        target: target.to_string(),\n");
    out.push_str("        kind: FindingKind::Note,\n");
    out.push_str("        message: format!(\n");
    out.push_str("            \"translated from a {} template — port {} {}\",\n");
    out.push_str(&format!(
        "            {},\n",
        rust_string_literal(&template.framework)
    ));
    out.push_str("            port,\n");
    out.push_str("            if reachable { \"reachable\" } else { \"closed\" },\n");
    out.push_str("        ),\n");
    out.push_str("        data: Some(serde_json::json!({\n");
    out.push_str("            \"framework\": ");
    out.push_str(&format!("{},\n", rust_string_literal(&template.framework)));
    out.push_str("            \"port\": port,\n");
    out.push_str("            \"reachable\": reachable,\n");
    out.push_str("            \"options\": options,\n");
    out.push_str("        })),\n");
    out.push_str("    });\n");
    out.push_str("    Ok(outcome)\n");
    out.push_str("}\n\n");

    out.push_str(&registration(
        category,
        &sanitize_module_ident(&template.name),
    ));
    out
}

/// The `register_native_module!` call for a generated module.
fn registration(category: &str, module_name: &str) -> String {
    let cat_variant = match category {
        "scanners" => "Scanners",
        "creds" => "Creds",
        "plugins" => "Plugins",
        "osint" => "Osint",
        "post" => "Post",
        _ => "Exploits",
    };
    format!(
        "crate::register_native_module!(crate::module::Category::{cat_variant}, \"{module_name}\", native);\n"
    )
}

/// Rust keyword → the `ModuleRank` variant name.
fn rank_variant(rank: crate::module_info::ModuleRank) -> &'static str {
    match rank {
        crate::module_info::ModuleRank::Excellent => "Excellent",
        crate::module_info::ModuleRank::Great => "Great",
        crate::module_info::ModuleRank::Good => "Good",
        crate::module_info::ModuleRank::Normal => "Normal",
        crate::module_info::ModuleRank::Low => "Low",
        crate::module_info::ModuleRank::Manual => "Manual",
    }
}

/// Turn an option name into a usable Rust identifier.
fn rust_ident(name: &str) -> String {
    let mut ident = String::new();
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_alphanumeric() || c == '_' {
            if i == 0 && c.is_ascii_digit() {
                ident.push('_');
            }
            ident.push(c.to_ascii_lowercase());
        } else {
            ident.push('_');
        }
    }
    if ident.is_empty() {
        return "option".to_string();
    }
    if ident.chars().all(|c| c == '_') {
        return "option_".to_string();
    }
    if matches!(
        ident.as_str(),
        "as" | "break"
            | "const"
            | "continue"
            | "crate"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "gen"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "async"
            | "await"
            | "dyn"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "unsized"
            | "virtual"
            | "yield"
            | "try"
    ) {
        ident.push('_');
    }
    ident
}

/// Write a generated module to disk and declare it in the parent `mod.rs`.
///
/// The parent declaration is the third part of the repo's module contract
/// (file + `register_native_module!` + `pub(crate) mod` in the parent): without it
/// the module compiles away and the operator can never run it.
pub(crate) fn write_module(
    template: &Template,
    source: &str,
    output_dir: &Path,
    category: &str,
) -> Result<GeneratedModule> {
    let category = validate_category(category)?;
    let category = category.as_str();
    let module_name = sanitize_module_ident(&template.name);
    let code = generate(template, category, source);

    std::fs::create_dir_all(output_dir)
        .with_context(|| format!("create {}", output_dir.display()))?;
    let path = output_dir.join(format!("{module_name}.rs"));
    std::fs::write(&path, &code).with_context(|| format!("write {}", path.display()))?; // audit-allow: synchronous generator, not on an async runtime

    let registered_in_parent = declare_in_parent(output_dir, &module_name);

    Ok(GeneratedModule {
        path,
        code,
        qualified_name: format!("{category}/{module_name}"),
        registered_in_parent,
    })
}

/// Add `pub(crate) mod <name>;` to the `mod.rs` that owns the generated file.
///
/// The file lands in `output_dir` (`src/modules/<category>/translated/`), so
/// the declaration must live in THAT directory's `mod.rs` — declaring it in
/// the category root would resolve to `<category>/<name>.rs`, which does not
/// exist. Creates `translated/mod.rs` when missing and, for the `translated`
/// subdir, also declares `pub(crate) mod translated;` in the category root.
pub(crate) fn declare_in_parent(output_dir: &Path, module_name: &str) -> bool {
    let decl_ok = ensure_decl_in_mod_rs(
        &output_dir.join("mod.rs"),
        &format!("pub(crate) mod {module_name};"),
    );
    let parent_ok = match output_dir.file_name().and_then(|s| s.to_str()) {
        Some("translated") => match output_dir.parent() {
            Some(parent) => {
                ensure_decl_in_mod_rs(&parent.join("mod.rs"), "pub(crate) mod translated;")
            }
            None => false,
        },
        _ => true,
    };
    decl_ok && parent_ok
}

/// Idempotently ensure `decl` is present in the `mod.rs` at `mod_rs`,
/// creating the file when it does not exist. Surfaces write errors.
fn ensure_decl_in_mod_rs(mod_rs: &Path, decl: &str) -> bool {
    let existing = match std::fs::read_to_string(mod_rs) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            crate::meprintln!(
                "[!] could not read {} to declare '{decl}': {e}",
                mod_rs.display()
            );
            return false;
        }
    };
    if existing.lines().any(|l| l.trim() == decl) {
        return true;
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(decl);
    updated.push('\n');
    match std::fs::write(mod_rs, updated) {
        // audit-allow: synchronous generator, not on an async runtime
        Ok(()) => true,
        Err(e) => {
            crate::meprintln!(
                "[!] could not declare '{decl}' in {}: {e}",
                mod_rs.display()
            );
            false
        }
    }
}

/// The default output directory for a category.
pub(crate) fn default_output_dir(category: &str) -> PathBuf {
    let safe = match validate_category(category) {
        Ok(c) => c,
        Err(e) => {
            crate::meprintln!("[!] invalid category '{category}': {e} — defaulting to 'scanners'");
            "scanners".to_string()
        }
    };
    PathBuf::from("src/modules").join(safe).join("translated")
}

/// Options of a template rendered as prompt lines (for reporting).
pub(crate) fn describe_options(options: &[TemplateOption]) -> String {
    options
        .iter()
        .map(|o| format!("{}={}", o.name, o.default))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frameworks::{Severity, Template, TemplateOption};

    fn template() -> Template {
        Template {
            framework: "nuclei".to_string(),
            name: "Demo".to_string(),
            description: "A \"quoted\" description\nwith a newline".to_string(),
            authors: vec!["tester".to_string()],
            references: vec!["https://example.com".to_string()],
            tags: Vec::new(),
            severity: Severity::High,
            disclosure_date: None,
            default_port: Some(8443),
            category: "scanners".to_string(),
            options: Vec::new(),
            protocol: Protocol::None,
            http_based: true,
        }
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(rust_string_literal("a\"b"), "\"a\\\"b\""); // audit-allow: test
        assert_eq!(rust_string_literal("a\\b"), "\"a\\\\b\""); // audit-allow: test
        assert_eq!(rust_string_literal("a\nb"), "\"a\\nb\""); // audit-allow: test
    }

    #[test]
    fn raw_strings_survive_quotes() {
        let src = "id: x\ninfo:\n  name: \"quoted\"\n";
        let lit = rust_raw_string_literal(src);
        assert!(lit.starts_with("r#\"")); // audit-allow: test
        assert!(lit.ends_with("\"#")); // audit-allow: test
    }

    #[test]
    fn generated_module_registers_itself() {
        let code = generate(&template(), "scanners", "id: x");
        assert!(code.contains("register_native_module!")); // audit-allow: test
        assert!(code.contains("\"scanners\"") || code.contains("Category::Scanners")); // audit-allow: test
        assert!(!code.contains("let _ =")); // audit-allow: test
    }

    #[test]
    fn option_names_become_identifiers() {
        assert_eq!(rust_ident("RHOSTS"), "rhosts"); // audit-allow: test
        assert_eq!(rust_ident("uri-path"), "uri_path"); // audit-allow: test
        assert_eq!(rust_ident("type"), "type_"); // audit-allow: test
        assert_eq!(rust_ident(""), "option"); // audit-allow: test
    }

    #[test]
    fn disclosure_date_is_carried_over() {
        let mut t = template();
        t.disclosure_date = Some("2024-01-02".to_string());
        let code = generate(&t, "scanners", "id: x");
        assert!(code.contains("disclosure_date: Some(\"2024-01-02\"")); // audit-allow: test
        t.disclosure_date = None;
        let code = generate(&t, "scanners", "id: x");
        assert!(code.contains("disclosure_date: None")); // audit-allow: test
    }

    #[test]
    fn tags_appear_in_the_generated_doc_header() {
        let mut t = template();
        t.tags = vec!["cve".to_string(), "rce".to_string()];
        let code = generate(&t, "scanners", "id: x");
        assert!(code.contains("//! Tags: cve, rce")); // audit-allow: test
    }

    #[test]
    fn doc_comment_injection_is_neutralized() {
        let mut t = template();
        t.name = "Evil\n//! use std::process::Command; */".to_string();
        t.description = "line1\r\n//! injected".to_string();
        let code = generate(&t, "scanners", "id: x");
        assert!(!code.contains("\n//! use std::process")); // audit-allow: test
        assert!(sanitize_doc_comment("a\nb\rc*/d").starts_with("a b c")); // audit-allow: test
        assert!(!sanitize_doc_comment("x*/y").contains("*/")); // audit-allow: test
    }

    #[test]
    fn category_traversal_is_rejected() {
        assert!(validate_category("scanners").is_ok()); // audit-allow: test
        assert!(validate_category("../../x").is_err()); // audit-allow: test
        assert!(validate_category("/etc").is_err()); // audit-allow: test
        assert!(validate_category("a/b").is_err()); // audit-allow: test
        assert!(validate_category("").is_err()); // audit-allow: test
        assert!(validate_category("Scanners").is_err()); // audit-allow: test
    }

    #[test]
    fn executable_generated_code_awaits_and_threads_vars() {
        let mut t = template();
        t.protocol = Protocol::Http(Vec::new());
        t.options = vec![TemplateOption::new("token", "abc", "Token")];
        let code = generate(&t, "scanners", "id: x");
        assert!(code.contains("template.execute(&exec).await?")); // audit-allow: test
        assert!(code.contains("variables.insert")); // audit-allow: test
        assert!(!code.contains("variables: Default::default()")); // audit-allow: test
        assert!(!code.contains("{{token}}")); // audit-allow: test
    }
}
