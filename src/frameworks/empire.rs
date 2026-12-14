// src/frameworks/empire.rs
//
// PowerShell Empire adapter.
//
// Empire "modules" are Python launcher classes (`class Invoke-XXX:`) whose
// body is PowerShell executed through an agent — not reproducible natively.
// What is carried over is the declarative metadata: the class name, the
// author, the description and the references, which the shared generator
// turns into a RustSploit module scaffold.

use std::path::Path;

use anyhow::Result;

use super::{FrameworkAdapter, Protocol, Severity, Template, TemplateOption};

/// The Empire adapter.
pub static EMPIRE: EmpireAdapter = EmpireAdapter;

/// Adapter for PowerShell Empire launcher modules.
pub struct EmpireAdapter;

impl FrameworkAdapter for EmpireAdapter {
    fn id(&self) -> &'static str {
        "empire"
    }

    fn display_name(&self) -> &'static str {
        "PowerShell Empire"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["py"]
    }

    fn sniff(&self, source: &str, _: &Path) -> bool {
        let has_class = source.contains("class Invoke-") || source.contains("class Get-");
        let has_author = source.contains("Author") || source.contains("author");
        has_class && has_author
    }

    fn parse(&self, source: &str, path: &Path) -> Result<Template> {
        let mut name = String::new();
        let mut description = String::new();
        let mut authors: Vec<String> = Vec::new();
        let mut references: Vec<String> = Vec::new();

        for line in source.lines() {
            let t = line.trim();
            if t.starts_with("class ") && name.is_empty() {
                // class Invoke-Shellcode:
                let class_name = t
                    .trim_start_matches("class ")
                    .split([':', ' ', '('])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !class_name.is_empty() {
                    name = class_name.to_string();
                }
                continue;
            }
            if let Some(v) = quoted_value(t, "Author") {
                authors.push(v);
            }
            if let Some(v) = quoted_value(t, "Description") {
                description = v;
            }
            if let Some(v) = quoted_value(t, "Info") {
                if description.is_empty() {
                    description = v;
                }
            }
            if let Some(v) = quoted_value(t, "Reference") {
                references.push(v);
            }
        }

        if name.is_empty() {
            name = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("empire_module")
                .to_string();
        }
        if description.is_empty() {
            description = format!("Empire launcher '{name}' — body requires manual port.");
        }

        Ok(Template {
            framework: "empire".to_string(),
            name,
            description,
            authors,
            references,
            tags: Vec::new(),
            severity: Severity::Info,
            disclosure_date: None,
            default_port: None,
            category: "exploits".to_string(),
            options: vec![TemplateOption::new(
                "listener",
                "http",
                "Empire listener to bind the launcher to",
            )],
            protocol: Protocol::None,
            http_based: false,
        })
    }
}

/// Pull `Key = 'value'` / `Key: 'value'` out of a line. The key may itself be
/// quoted (`'Key'`) and the value may sit inside a `[ ... ]` list, as in a
/// Python `self.info` dict.
///
/// The key must match on a word boundary (so searching for `Author` does not
/// fire inside `CoAuthorName`) and the value is parsed as a properly quoted
/// string: the closing quote must match the opening quote, and backslash
/// escapes are honoured — an apostrophe inside a single-quoted value
/// (`'don\'t'` / `"don't"`) no longer truncates it.
fn quoted_value(line: &str, key: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = line.get(search_from..)?.find(key) {
        let idx = search_from + rel;
        let before_ok = idx == 0
            || matches!(
                bytes.get(idx - 1),
                Some(b' ') | Some(b'\t') | Some(b'\'') | Some(b'"') | Some(b'[') | Some(b'{')
            );
        let after_key = idx + key.len();
        let after_ok = matches!(
            bytes.get(after_key),
            Some(b'\'') | Some(b'"') | Some(b':') | Some(b'=') | Some(b' ')
        );
        if before_ok && after_ok {
            // Skip an optional closing quote of a quoted key, then the
            // `:`/`=` separator (whitespace tolerant).
            let mut pos = after_key;
            if matches!(bytes.get(pos), Some(b'\'') | Some(b'"')) {
                pos += 1;
            }
            while matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
                pos += 1;
            }
            if matches!(bytes.get(pos), Some(b':') | Some(b'=')) {
                pos += 1;
            }
            let rest = line.get(pos..)?;
            let open_rel = rest.find(['"', '\''])?;
            let value = parse_quoted_string(rest.get(open_rel..)?)?;
            let v = value.trim();
            if v.is_empty() {
                return None;
            }
            return Some(v.to_string());
        }
        search_from = idx + key.len();
    }
    None
}

/// Parse a quoted string at the start of `s`, honouring backslash escapes.
/// Returns the decoded contents, or `None` when unterminated.
fn parse_quoted_string(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let quote = chars.next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    // Triple-quoted strings: closing delimiter is three of the same quote.
    let mut triple = false;
    {
        let mut peek = chars.clone();
        if peek.next() == Some(quote) && peek.next() == Some(quote) {
            triple = true;
            chars = peek;
        }
    }
    let mut out = String::new();
    let mut prev_backslash = false;
    // For triple strings we must see three consecutive quotes to close;
    // track the run length instead of returning on the first quote.
    let mut quote_run = 0usize;
    for c in chars {
        if prev_backslash {
            match c {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                other => out.push(other),
            }
            prev_backslash = false;
            quote_run = 0;
            continue;
        }
        if c == '\\' {
            prev_backslash = true;
            quote_run = 0;
            continue;
        }
        if c == quote {
            quote_run += 1;
            if triple {
                if quote_run >= 3 {
                    return Some(out);
                }
                continue;
            }
            return Some(out);
        }
        if triple && quote_run > 0 {
            for _ in 0..quote_run {
                out.push(quote);
            }
            quote_run = 0;
        }
        out.push(c);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCHER: &str = r#"
class Invoke-Shellcode:
    def __init__(self):
        self.info = {
            'Name': 'Invoke-Shellcode',
            'Author': ['[@darklogin]'],
            'Description': 'Launches shellcode from a remote URL.',
            'Reference': ['https://example.com'],
        }
"#;

    #[test]
    fn launcher_metadata_is_extracted() {
        let tmpl = EMPIRE
            .parse(LAUNCHER, Path::new("invoke_shellcode.py"))
            .expect("empire module should parse"); // audit-allow: test
        assert_eq!(tmpl.name, "Invoke-Shellcode"); // audit-allow: test
        assert_eq!(tmpl.description, "Launches shellcode from a remote URL."); // audit-allow: test
        assert_eq!(tmpl.authors, vec!["[@darklogin]".to_string()]); // audit-allow: test
        assert_eq!(tmpl.references, vec!["https://example.com".to_string()]); // audit-allow: test
    }

    #[test]
    fn apostrophe_inside_value_does_not_truncate() {
        assert_eq!( // audit-allow: test
            quoted_value("'Description': \"don't stop\"", "Description").as_deref(),
            Some("don't stop")
        ); // audit-allow: test
        assert_eq!( // audit-allow: test
            quoted_value(r"'Description': 'don\'t stop'", "Description").as_deref(),
            Some("don't stop")
        ); // audit-allow: test
        // Substring inside a longer word must not match.
        assert_eq!(quoted_value("'CoAuthorName': 'mallory'", "Author"), None); // audit-allow: test
    }

    #[test]
    fn launcher_is_recognised() {
        assert!(EMPIRE.sniff(LAUNCHER, Path::new("x.py"))); // audit-allow: test
        assert!(!EMPIRE.sniff("import os", Path::new("x.py"))); // audit-allow: test
    }
}
