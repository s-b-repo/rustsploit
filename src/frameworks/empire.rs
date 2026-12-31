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
pub(crate) static EMPIRE: EmpireAdapter = EmpireAdapter;

/// Adapter for PowerShell Empire launcher modules.
pub(crate) struct EmpireAdapter;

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

        let mut lines = source.lines().peekable();
        while let Some(raw_line) = lines.next() {
            let t = raw_line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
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
            if authors.is_empty() {
                let vals = quoted_list_values(t, "Author", &mut lines);
                if !vals.is_empty() {
                    authors.extend(vals);
                }
            }
            if description.is_empty()
                && let Some(v) = quoted_value_multiline(t, "Description", &mut lines)
            {
                description = v;
            }
            if description.is_empty()
                && let Some(v) = quoted_value_multiline(t, "Info", &mut lines)
            {
                description = v;
            }
            let ref_vals = quoted_list_values(t, "Reference", &mut lines);
            if !ref_vals.is_empty() {
                references.extend(ref_vals);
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

/// Find the byte offset right after `key` + optional quote + whitespace + `:`/`=`
/// (enforcing word boundaries around `key` and requiring an explicit `:` or `=`).
fn find_key_value_start(line: &str, key: &str) -> Option<usize> {
    if line.trim_start().starts_with('#') {
        return None;
    }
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
            Some(b'\'') | Some(b'"') | Some(b':') | Some(b'=') | Some(b' ') | Some(b'\t')
        );
        if before_ok && after_ok {
            let mut pos = after_key;
            if matches!(bytes.get(pos), Some(b'\'') | Some(b'"')) {
                pos += 1;
            }
            while matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
                pos += 1;
            }
            if matches!(bytes.get(pos), Some(b':') | Some(b'=')) {
                return Some(pos + 1);
            }
        }
        search_from = after_key;
    }
    None
}

/// Pull `Key = 'value'` / `Key: 'value'` out of a line. The key may itself be
/// quoted (`'Key'`) and the value may sit inside a `[ ... ]` list, as in a
/// Python `self.info` dict.
fn quoted_value(line: &str, key: &str) -> Option<String> {
    let pos = find_key_value_start(line, key)?;
    let rest = line.get(pos..)?;
    let open_rel = rest.find(['"', '\''])?;
    let value = parse_quoted_string(rest.get(open_rel..)?)?;
    let v = value.trim();
    if v.is_empty() {
        return None;
    }
    Some(v.to_string())
}

/// Like [`quoted_value`], but if the value starts a multi-line triple-quoted
/// Python string (`"""...` or `'''...`), collects subsequent lines until the
/// closing triple-quote (bounded to 128 lines).
fn quoted_value_multiline<'a>(
    line: &str,
    key: &str,
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) -> Option<String> {
    let pos = find_key_value_start(line, key)?;
    let rest = line.get(pos..)?.trim_start();
    let open_rel = rest.find(['"', '\''])?;
    let from_open = rest.get(open_rel..)?;
    if let Some(value) = parse_quoted_string(from_open) {
        let v = value.trim();
        return if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        };
    }
    if from_open.starts_with("\"\"\"") || from_open.starts_with("'''") {
        let mut combined = String::from(from_open);
        for _ in 0..128 {
            let Some(next) = lines.next() else {
                break;
            };
            combined.push('\n');
            combined.push_str(next);
            if let Some(value) = parse_quoted_string(&combined) {
                let v = value.trim();
                return if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }
        }
    }
    None
}

/// Extract all quoted strings for a scalar or list-valued Python field
/// (e.g. `'Author': ['@a', '@b']`, spanning multiple lines if needed).
fn quoted_list_values<'a>(
    line: &str,
    key: &str,
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) -> Vec<String> {
    let Some(pos) = find_key_value_start(line, key) else {
        return Vec::new();
    };
    let Some(rest) = line.get(pos..).map(str::trim_start) else {
        return Vec::new();
    };
    if rest.starts_with('[') {
        let mut combined = String::from(rest);
        let mut consumed = 0usize;
        while !has_closing_bracket(&combined) && consumed < 64 {
            match lines.next() {
                Some(next) => {
                    combined.push('\n');
                    combined.push_str(next);
                    consumed += 1;
                }
                None => break,
            }
        }
        return super::msf::parse_quoted_strings(&combined)
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    match quoted_value(line, key) {
        Some(v) => vec![v],
        None => Vec::new(),
    }
}

fn has_closing_bracket(s: &str) -> bool {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in s.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth <= 0 {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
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
            continue;
        }
        if c == '\\' {
            if triple && quote_run > 0 {
                for _ in 0..quote_run {
                    out.push(quote);
                }
                quote_run = 0;
            }
            prev_backslash = true;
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
        let q1 = quoted_value("'Description': \"don't stop\"", "Description");
        assert_eq!(q1.as_deref(), Some("don't stop")); // audit-allow: test
        let q2 = quoted_value(r"'Description': 'don\'t stop'", "Description");
        assert_eq!(q2.as_deref(), Some("don't stop")); // audit-allow: test
        // Substring inside a longer word must not match.
        assert_eq!(quoted_value("'CoAuthorName': 'mallory'", "Author"), None); // audit-allow: test
    }

    #[test]
    fn launcher_is_recognised() {
        assert!(EMPIRE.sniff(LAUNCHER, Path::new("x.py"))); // audit-allow: test
        assert!(!EMPIRE.sniff("import os", Path::new("x.py"))); // audit-allow: test
    }
}
