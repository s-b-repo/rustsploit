// src/frameworks/cobaltstrike.rs
//
// Cobalt Strike adapter.
//
// A `.cna` aggressor script is a Squirrel-language DSL whose behaviour lives
// in callbacks (`on ready`, `on message_received`, `on beacon_http_response`)
// — not reproducible natively. The adapter reads the script's descriptive
// metadata so the script can still be catalogued and turned into a module
// scaffold.

use std::path::Path;

use anyhow::Result;

use super::{FrameworkAdapter, Protocol, Severity, Template, TemplateOption};

/// The Cobalt Strike adapter.
pub(crate) static COBALTSTRIKE: CobaltStrikeAdapter = CobaltStrikeAdapter;

/// Adapter for Cobalt Strike `.cna` aggressor scripts.
pub(crate) struct CobaltStrikeAdapter;

impl FrameworkAdapter for CobaltStrikeAdapter {
    fn id(&self) -> &'static str {
        "cobaltstrike"
    }

    fn display_name(&self) -> &'static str {
        "Cobalt Strike"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cna"]
    }

    fn sniff(&self, source: &str, _: &Path) -> bool {
        let has_beacon = source.contains("on ready") || source.contains("on message_received");
        let has_squirrel = source.contains("println")
            || source.contains("alias ")
            || source.contains("command ")
            || source.contains("beacon_");
        has_beacon && has_squirrel
    }

    fn parse(&self, source: &str, path: &Path) -> Result<Template> {
        let mut name = String::new();
        let mut description = String::new();
        let mut authors: Vec<String> = Vec::new();

        for line in source.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
                continue;
            }
            if name.is_empty()
                && let Some(v) = quoted_value(t, "name")
            {
                name = v;
            }
            if description.is_empty()
                && let Some(v) = quoted_value(t, "description")
            {
                description = v;
            }
            if authors.is_empty()
                && let Some(v) = quoted_value(t, "author")
            {
                authors.push(v);
            }
        }

        if name.is_empty() {
            name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("aggressor_script")
                .to_string();
        }
        if description.is_empty() {
            description = format!(
                "Cobalt Strike aggressor script '{name}' — the callback body requires a manual port."
            );
        }

        Ok(Template {
            framework: "cobaltstrike".to_string(),
            name,
            description,
            authors,
            references: Vec::new(),
            tags: Vec::new(),
            severity: Severity::Info,
            disclosure_date: None,
            default_port: None,
            category: "post".to_string(),
            options: vec![TemplateOption::new(
                "beacon",
                "",
                "Beacon session the script attaches to",
            )],
            protocol: Protocol::None,
            http_based: false,
        })
    }
}

/// Pull `name = "value"` / `name: "value"` out of a Squirrel assignment.
/// Enforces word boundaries around `key`, requires an explicit `=` or `:`
/// separator, and parses matched quotes with backslash-escape handling.
fn quoted_value(line: &str, key: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = line.get(search_from..)?.find(key) {
        let idx = search_from + rel;
        let before_ok = idx == 0
            || !bytes
                .get(idx - 1)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        let after_key = idx + key.len();
        let after_ok = !bytes
            .get(after_key)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if before_ok && after_ok {
            let mut pos = after_key;
            if matches!(bytes.get(pos), Some(b'"') | Some(b'\'')) {
                pos += 1;
            }
            while matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
                pos += 1;
            }
            if !matches!(bytes.get(pos), Some(b'=') | Some(b':')) {
                search_from = after_key;
                continue;
            }
            pos += 1;
            let rest = line.get(pos..)?.trim_start();
            let parsed = parse_quoted_string(rest)?;
            let v = parsed.trim();
            if v.is_empty() {
                return None;
            }
            return Some(v.to_string());
        }
        search_from = after_key;
    }
    None
}

fn parse_quoted_string(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let quote = chars.next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for c in chars {
        if escaped {
            match c {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                other => out.push(other),
            }
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == quote {
            return Some(out);
        }
        out.push(c);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str = r#"
        name = "Demo Aggressor"
        description = "Does a demo thing on beacon"
        author = "operator"
        on ready {
            println("ready");
        }
"#;

    #[test]
    fn script_metadata_is_extracted() {
        let tmpl = COBALTSTRIKE
            .parse(SCRIPT, Path::new("demo.cna"))
            .expect("aggressor script should parse"); // audit-allow: test
        assert_eq!(tmpl.name, "Demo Aggressor"); // audit-allow: test
        assert_eq!(tmpl.description, "Does a demo thing on beacon"); // audit-allow: test
        assert_eq!(tmpl.authors, vec!["operator".to_string()]); // audit-allow: test
    }

    #[test]
    fn script_is_recognised() {
        assert!(COBALTSTRIKE.sniff(SCRIPT, Path::new("x.cna"))); // audit-allow: test
        assert!(!COBALTSTRIKE.sniff("print(1)", Path::new("x.cna"))); // audit-allow: test
    }
}
