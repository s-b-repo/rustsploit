// src/frameworks/msf.rs
//
// Metasploit adapter — reads the declarative half of a Metasploit module
// (`MetasploitModule`, the `Info` block and `register_options`) and turns it
// into the common [`Template`] model.
//
// A Metasploit module's *body* is Ruby that talks to the framework's own
// socket/transport layer, so it cannot be executed natively here. What can be
// carried over is everything declarative: name, description, authors,
// references, disclosure date, rank, default port and the option set. The
// shared generator ([`super::generate`]) turns that into a RustSploit module
// with the same prompts and port defaults, so the operator only has to fill
// in the probe.

use std::path::Path;

use anyhow::Result;

use super::{FrameworkAdapter, Protocol, Severity, Template, TemplateOption};

/// The Metasploit adapter.
pub(crate) static MSF: MsfAdapter = MsfAdapter;

/// Adapter for Metasploit Framework `.rb` modules.
pub(crate) struct MsfAdapter;

impl FrameworkAdapter for MsfAdapter {
    fn id(&self) -> &'static str {
        "msf"
    }

    fn display_name(&self) -> &'static str {
        "Metasploit Framework"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["rb"]
    }

    fn sniff(&self, source: &str, _: &Path) -> bool {
        let has_class = source.contains("MetasploitModule") || source.contains("Msf::Exploit");
        let has_info = source.contains("'Name'")
            || source.contains("'Description'")
            || source.contains("\"Name\"")
            || source.contains("\"Description\"");
        has_class && has_info
    }

    fn parse(&self, source: &str, path: &Path) -> Result<Template> {
        let meta = extract_msf_meta(source, path);
        let severity = match meta.rank.as_str() {
            "Excellent" => Severity::Critical,
            "Great" => Severity::High,
            "Good" => Severity::Medium,
            "Low" | "Manual" => Severity::Low,
            _ => Severity::Info,
        };
        Ok(Template {
            framework: "msf".to_string(),
            name: meta.name,
            description: meta.description,
            authors: meta.authors,
            references: meta.references,
            tags: Vec::new(),
            severity,
            disclosure_date: meta.disclosure_date,
            default_port: meta.default_port,
            category: "exploits".to_string(),
            options: meta.options,
            protocol: Protocol::None,
            http_based: false,
        })
    }
}

/// Extracted metadata from a Metasploit module's `initialize` / `Info` block.
#[derive(Debug, Default)]
pub(crate) struct MsfMeta {
    /// `Name`
    pub name: String,
    /// `Description`
    pub description: String,
    /// `Author`
    pub authors: Vec<String>,
    /// `References`
    pub references: Vec<String>,
    /// `DisclosureDate`
    pub disclosure_date: Option<String>,
    /// `Rank`
    pub rank: String,
    /// `DefaultOptions` / `Opt::RPORT`
    pub default_port: Option<u16>,
    /// `register_options(...)`
    pub options: Vec<TemplateOption>,
}

/// Extract the declarative metadata of a Metasploit module.
///
/// A line scanner rather than a Ruby parser: it covers the standard module
/// layout, and anything exotic produces an incomplete template (never a
/// wrong one) — the generator still emits a compilable module.
pub(crate) fn extract_msf_meta(source: &str, module_path: &Path) -> MsfMeta {
    let mut meta = MsfMeta::default();
    let mut lines = source.lines().peekable();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();

        // 'Name' => 'Foo Bar',
        if let Some(name) = extract_single_quoted(trimmed, "Name") {
            meta.name = name;
            continue;
        }
        // 'Description' => %q|...| or 'Description' => '...'
        if let Some(desc) = extract_multiline_desc(&mut lines, trimmed) {
            meta.description = desc;
            continue;
        }
        // 'Author' => ['alice', 'bob'],
        if let Some(authors) = extract_array_strings(trimmed, "Author", &mut lines) {
            meta.authors = authors;
            continue;
        }
        // 'References' => [['CVE','2024-1234'], ['URL','https://...']],
        if let Some(refs) = extract_references(trimmed, &mut lines) {
            meta.references = refs;
            continue;
        }
        // 'DisclosureDate' => '2024-01-15',
        if let Some(date) = extract_single_quoted(trimmed, "DisclosureDate") {
            meta.disclosure_date = Some(date);
            continue;
        }
        // 'DefaultOptions' => { 'RPORT' => 8080 },
        if let Some(port) = extract_default_port(trimmed, &mut lines) {
            meta.default_port = Some(port);
            continue;
        }
        // register_options([Opt::RPORT(443), Opt::RHOST(...)]),
        if trimmed.contains("register_options") {
            extract_options(&mut meta, trimmed, &mut lines);
            continue;
        }
        // Rank = NormalRanking / ExcellentRanking / etc.
        if trimmed.contains("Rank") && trimmed.contains("Ranking") {
            if trimmed.contains("Excellent") {
                meta.rank = "Excellent".into();
            } else if trimmed.contains("Great") {
                meta.rank = "Great".into();
            } else if trimmed.contains("Good") {
                meta.rank = "Good".into();
            } else if trimmed.contains("Low") {
                meta.rank = "Low".into();
            } else if trimmed.contains("Manual") {
                meta.rank = "Manual".into();
            } else {
                meta.rank = "Normal".into();
            }
        }
    }

    // Fallback: use filename as module name
    if meta.name.is_empty() {
        meta.name = module_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
    }

    meta
}

fn extract_single_quoted(line: &str, key: &str) -> Option<String> {
    // Accept both 'Key' => 'v' and "Key" => "v" (and mixed key/value quotes).
    let trimmed = line.trim();
    let key_ok =
        trimmed.starts_with(&format!("'{key}'")) || trimmed.starts_with(&format!("\"{key}\""));
    if !key_ok {
        return None;
    }
    let (_, after_arrow) = trimmed.split_once("=>")?;
    let after_arrow = after_arrow.trim_start();
    parse_quoted_at_start(after_arrow)
}

/// Parse the quoted string at the start of `s` (either quote style),
/// honouring backslash escapes so an escaped quote does not end it.
fn parse_quoted_at_start(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let quote = chars.next()?;
    if quote != '\'' && quote != '"' {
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

/// Extract every quoted string in `s`, respecting quote type and escapes.
pub(crate) fn parse_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find(['\'', '"']) {
        let Some(from_open) = rest.get(open..) else {
            break;
        };
        let Some((value, consumed)) = parse_quoted_span(from_open) else {
            break;
        };
        if !value.is_empty() {
            out.push(value);
        }
        // `consumed` counts the raw span (quotes included), so advancing by
        // open+consumed lands just past the closing quote.
        let advance = open + consumed;
        if advance == 0 || advance >= rest.len() {
            break;
        }
        match rest.get(advance..) {
            Some(next) => rest = next,
            None => break,
        }
    }
    out
}

/// Like [`parse_quoted_at_start`] but also reports the raw byte span consumed
/// (opening quote through closing quote inclusive).
fn parse_quoted_span(s: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    let (_, quote) = chars.next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let mut escaped = false;
    for (idx, c) in chars {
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
            return Some((out, idx + c.len_utf8()));
        }
        out.push(c);
    }
    None
}

fn extract_multiline_desc<'a>(
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
    first_line: &str,
) -> Option<String> {
    let trimmed = first_line.trim();
    if !trimmed.starts_with("'Description'") && !trimmed.starts_with("\"Description\"") {
        return None;
    }

    // Could be single-line: 'Description' => '...'
    if let Some(v) = extract_single_quoted(first_line, "Description") {
        return Some(v);
    }
    // Multi-line (or single-line) %q/%Q literal: %q|...|, %q{...}, %q(...), %q[...]
    let (_, after_arrow) = trimmed.split_once("=>")?;
    let (token, close_delim) = [
        ("%q|", '|'),
        ("%Q|", '|'),
        ("%q{", '}'),
        ("%Q{", '}'),
        ("%q(", ')'),
        ("%Q(", ')'),
        ("%q[", ']'),
        ("%Q[", ']'),
    ]
    .into_iter()
    .find(|(tok, _)| after_arrow.contains(tok))?;

    let open_pos = after_arrow.find(token)?;
    let first_rest = after_arrow.get(open_pos + token.len()..).unwrap_or("");
    if let Some(end) = first_rest.find(close_delim) {
        return Some(first_rest.get(..end).unwrap_or("").trim().to_string());
    }

    let mut desc = String::new();
    if !first_rest.is_empty() {
        desc.push_str(first_rest);
        desc.push('\n');
    }
    for _ in 0..500 {
        let Some(line) = lines.next() else {
            break;
        };
        if let Some(end) = line.find(close_delim) {
            if let Some(prefix) = line.get(..end) {
                desc.push_str(prefix);
            }
            break;
        }
        desc.push_str(line);
        desc.push('\n');
    }
    Some(desc.trim().to_string())
}

/// Track quote-aware bracket balance (`[` minus `]`) across `s`.
fn quote_aware_bracket_depth(s: &str) -> i32 {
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
            ']' => depth -= 1,
            _ => {}
        }
    }
    depth
}

fn extract_array_strings<'a>(
    first_line: &str,
    key: &str,
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) -> Option<Vec<String>> {
    let trimmed = first_line.trim();
    if !trimmed.starts_with(&format!("'{key}'")) && !trimmed.starts_with(&format!("\"{key}\"")) {
        return None;
    }
    let mut collector = String::new();
    if let Some(open) = trimmed.find('[') {
        if let Some(rest) = trimmed.get(open..) {
            collector.push_str(rest);
        }
    } else if lines
        .peek()
        .is_some_and(|next| next.trim_start().starts_with('['))
    {
        if let Some(next) = lines.next() {
            collector.push_str(next.trim());
        }
    } else {
        return None;
    }

    let mut consumed = 0usize;
    while quote_aware_bracket_depth(&collector) > 0 && consumed < 100 {
        match lines.next() {
            Some(line) => {
                collector.push('\n');
                collector.push_str(line);
                consumed += 1;
            }
            None => break,
        }
    }

    let inner = collector
        .strip_prefix('[')
        .and_then(|s| s.rsplit_once(']').map(|(head, _)| head))?;
    // Quote-aware extraction: commas inside a quoted author name survive.
    let authors = parse_quoted_strings(inner);
    if authors.is_empty() {
        None
    } else {
        Some(authors)
    }
}

fn extract_references<'a>(
    first_line: &str,
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) -> Option<Vec<String>> {
    let trimmed = first_line.trim();
    if !trimmed.starts_with("'References'") && !trimmed.starts_with("\"References\"") {
        return None;
    }

    let mut refs = Vec::new();
    let mut collector = String::new();

    // If there's content after the opening bracket on the first line, or on the next line
    if let Some(bracket) = trimmed.find('[') {
        if let Some(rest) = trimmed.get(bracket..) {
            collector.push_str(rest);
        }
    } else if lines
        .peek()
        .is_some_and(|next| next.trim_start().starts_with('['))
    {
        if let Some(next) = lines.next() {
            collector.push_str(next.trim());
        }
    } else {
        return None;
    }

    // Collect lines until the outer array is balanced (quote-aware and bounded
    // to 200 lines so URLs containing `[`/`]` cannot corrupt collection).
    let mut consumed = 0usize;
    while quote_aware_bracket_depth(&collector) > 0 && consumed < 200 {
        match lines.next() {
            Some(line) => {
                collector.push_str(line);
                consumed += 1;
            }
            None => break,
        }
    }

    // Bracket-aware pair extraction: find each inner `[...]` group respecting
    // quotes (so a comma or `]` inside a quoted URL value cannot truncate the
    // pair), then take the quoted strings inside it as [TYPE, VALUE].
    for pair_inner in inner_bracket_groups(&collector) {
        let strings = parse_quoted_strings(&pair_inner);
        let (Some(ref_raw), Some(value)) = (strings.first(), strings.get(1)) else {
            continue;
        };
        let ref_raw = ref_raw.as_str();
        let value = value.as_str();
        let ref_type = ref_raw.to_uppercase();
        match ref_type.as_str() {
            "CVE" => refs.push(format!("CVE-{value}")),
            "BID" => refs.push(format!("BID-{value}")),
            "OSVDB" => refs.push(format!("OSVDB-{value}")),
            "URL" => refs.push(value.to_string()),
            _ => refs.push(format!("{ref_type}: {value}")),
        }
    }
    if refs.is_empty() { None } else { Some(refs) }
}

/// Return the contents of every inner (depth-2) `[...]` group in `s`,
/// respecting quoted strings (brackets inside quotes are ignored). The outer
/// array brackets are skipped.
pub(crate) fn inner_bracket_groups(s: &str) -> Vec<String> {
    let mut groups = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut current: Option<String> = None;
    for c in s.chars() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            if let Some(cur) = current.as_mut() {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                if let Some(cur) = current.as_mut() {
                    cur.push(c);
                }
            }
            '[' => {
                depth += 1;
                if depth == 2 {
                    current = Some(String::new());
                } else if depth > 2 {
                    if let Some(cur) = current.as_mut() {
                        cur.push(c);
                    }
                }
            }
            ']' => {
                if depth == 2 {
                    if let Some(cur) = current.take() {
                        groups.push(cur);
                    }
                } else if depth > 2 {
                    if let Some(cur) = current.as_mut() {
                        cur.push(c);
                    }
                }
                depth -= 1;
                if depth < 0 {
                    depth = 0;
                }
            }
            _ => {
                if depth >= 2 {
                    if let Some(cur) = current.as_mut() {
                        cur.push(c);
                    }
                }
            }
        }
    }
    groups
}

fn extract_default_port<'a>(
    first_line: &str,
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) -> Option<u16> {
    let trimmed = first_line.trim();
    if !trimmed.starts_with("'DefaultOptions'") && !trimmed.starts_with("\"DefaultOptions\"") {
        return None;
    }

    let mut collector = String::from(trimmed);
    let mut consumed = 0usize;
    while !collector.contains('}') && consumed < 100 {
        match lines.next() {
            Some(line) => {
                collector.push_str(line.trim());
                consumed += 1;
            }
            None => break,
        }
    }

    // Extract the `{ ... }` hash body before splitting key/value entries so
    // the outer `'DefaultOptions' => { ... }` arrow does not swallow the first
    // inner key.
    let body = match collector.find('{') {
        Some(open) => {
            let after = collector.get(open + 1..).unwrap_or("");
            match after.rfind('}') {
                Some(close) => after.get(..close).unwrap_or(after),
                None => after,
            }
        }
        None => return None,
    };

    // Look for 'RPORT' => <number> or "RPORT" => <number> (key-boundary checked)
    for part in body.split(',') {
        let Some((lhs, rhs)) = part.split_once("=>") else {
            continue;
        };
        let key_clean = lhs.trim().trim_matches('\'').trim_matches('"').trim();
        if key_clean != "RPORT" {
            continue;
        }
        let digits: String = rhs
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        match digits.parse::<u16>() {
            Ok(port) if port != 0 => return Some(port),
            Ok(_) => {}
            Err(e) => {
                tracing::debug!("msf DefaultOptions RPORT not a valid u16: {e}");
            }
        }
    }
    None
}

/// Track quote-aware parenthesis balance starting from the first `(` in `s`.
/// Returns `Some(depth)` if an opening `(` was seen, or `None` otherwise.
fn paren_depth_from_call(s: &str) -> Option<i32> {
    let open_idx = s.find('(')?;
    let slice = s.get(open_idx..)?;
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in slice.chars() {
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
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth <= 0 {
                    return Some(0);
                }
            }
            _ => {}
        }
    }
    Some(depth)
}

fn extract_options<'a>(
    meta: &mut MsfMeta,
    first_line: &str,
    lines: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) {
    let mut collector = String::from(first_line.trim());
    let mut consumed = 0usize;
    while consumed < 200 {
        match paren_depth_from_call(&collector) {
            Some(depth) if depth <= 0 => break,
            _ => {}
        }
        match lines.next() {
            Some(line) => {
                collector.push(' ');
                collector.push_str(line.trim());
                consumed += 1;
            }
            None => break,
        }
    }

    // Parse Opt::NAME(default) patterns across ALL occurrences so `Opt::RHOST`
    // is not masked by an earlier `Opt::RHOSTS`.
    for opt in [
        "RPORT", "RHOST", "RHOSTS", "THREADS", "TIMEOUT", "SSL", "Proxies", "VHOST", "URIPATH",
    ] {
        let needle = format!("Opt::{opt}");
        let mut search_from = 0usize;
        while let Some(rel) = collector.get(search_from..).and_then(|s| s.find(&needle)) {
            let after_pos = search_from + rel + needle.len();
            search_from = after_pos;
            let Some(rest) = collector.get(after_pos..).map(str::trim_start) else {
                break;
            };
            // Read the value from the form right after the option name:
            //   `Opt::NAME(default)`                        -> the parenthesised default;
            //   `Opt::NAME` with no default (`,`/`]`/`}`/`)`/EOL) -> empty default;
            //   anything else is a prefix match (`Opt::RHOST` inside `Opt::RHOSTS`)
            //   and must be skipped, or it emits a bogus duplicate option.
            let val = match rest.chars().next() {
                Some('(') => {
                    let Some(paren_end) = rest.find(')') else {
                        continue;
                    };
                    rest.get(1..paren_end)
                        .unwrap_or("")
                        .trim()
                        .trim_matches('\'')
                        .trim_matches('"')
                }
                Some(',') | Some(']') | Some('}') | Some(')') | None => "",
                _ => continue,
            };
            match opt {
                "RPORT" => match val.parse::<u16>() {
                    Ok(port) => meta.default_port = Some(port),
                    Err(e) => {
                        tracing::debug!(error = %e, default = val, "msf: ignoring non-numeric RPORT default")
                    }
                },
                _ => {
                    let mapped_name = rustsploit_name(opt);
                    if !meta.options.iter().any(|o| o.name == mapped_name) {
                        meta.options.push(TemplateOption {
                            name: mapped_name.to_string(),
                            default: val.to_string(),
                            description: msf_option_description(opt),
                            required: matches!(opt, "RHOST" | "RHOSTS"),
                        });
                    }
                }
            }
            break;
        }
    }
}

fn rustsploit_name(msf_opt: &str) -> &'static str {
    match msf_opt {
        "RHOST" | "RHOSTS" => "target",
        "RPORT" => "port",
        "LPORT" => "source_port",
        "THREADS" => "concurrency",
        "TIMEOUT" => "timeout",
        "SSL" => "ssl",
        "Proxies" => "proxies",
        "VHOST" => "vhost",
        "URIPATH" => "uripath",
        _ => "custom",
    }
}

fn msf_option_description(msf_opt: &str) -> String {
    match msf_opt {
        "RHOST" | "RHOSTS" => "Target host(s)".into(),
        "RPORT" => "Target port".into(),
        "THREADS" => "Number of concurrent threads".into(),
        "TIMEOUT" => "Request timeout in seconds".into(),
        "SSL" => "Use SSL/TLS".into(),
        "Proxies" => "Proxy chain".into(),
        "VHOST" => "Virtual host".into(),
        "URIPATH" => "Target URI path".into(),
        other => format!("{other} (from MSF)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODULE: &str = r#"
require 'msf/core/exploit'

class MetasploitModule < Msf::Exploit::Remote
  Rank = ExcellentRanking

  def initialize
    super
    update_info(
      'Name' => 'Example Webshell Upload',
      'Description' => %q|
        Uploads a web shell to the target.
      |,
      'Author' => ['alice', 'bob'],
      'References' => [
        ['CVE', '2024-12345'],
        ['URL', 'https://example.com/advisory']
      ],
      'DisclosureDate' => '2024-05-01',
      'DefaultOptions' => { 'RPORT' => 8080 }
    )

    register_options(
      Opt::RPORT(8080),
      Opt::RHOSTS,
      Opt::THREADS(5),
      Opt::URIPATH('/upload')
    )
  end
end
"#;

    #[test]
    fn metadata_is_extracted() {
        let tmpl = MSF
            .parse(MODULE, Path::new("exploit.rb"))
            .expect("msf module should parse"); // audit-allow: test
        assert_eq!(tmpl.name, "Example Webshell Upload"); // audit-allow: test
        assert_eq!(tmpl.authors, vec!["alice", "bob"]); // audit-allow: test
        assert_eq!(tmpl.default_port, Some(8080)); // audit-allow: test
        assert_eq!(tmpl.disclosure_date.as_deref(), Some("2024-05-01")); // audit-allow: test
        assert_eq!(tmpl.severity, Severity::Critical); // audit-allow: test
        assert!(tmpl.references.iter().any(|r| r == "CVE-2024-12345")); // audit-allow: test
        let has_advisory_url = tmpl
            .references
            .iter()
            .any(|r| r == "https://example.com/advisory");
        assert!(has_advisory_url); // audit-allow: test
    }

    #[test]
    fn options_are_carried_over() {
        let tmpl = MSF
            .parse(MODULE, Path::new("exploit.rb"))
            .expect("msf module should parse"); // audit-allow: test
        let names: Vec<&str> = tmpl.options.iter().map(|o| o.name.as_str()).collect();
        assert!(names.contains(&"target")); // audit-allow: test
        // RHOST is a prefix of RHOSTS; the split used to match both and emit a
        // duplicate "target". There must be exactly one.
        assert_eq!(names.iter().filter(|n| **n == "target").count(), 1); // audit-allow: test
        assert!(names.contains(&"concurrency")); // audit-allow: test
        assert!(names.contains(&"uripath")); // audit-allow: test
    }

    #[test]
    fn default_port_parses_brace_wrapped_value() {
        // `'DefaultOptions' => { 'RPORT' => 8080 }` has trailing `}` syntax after
        // the number; the parser must still read 8080.
        let line = "'DefaultOptions' => { 'RPORT' => 8080 },";
        let mut rest = std::iter::empty::<&str>().peekable();
        assert_eq!(extract_default_port(line, &mut rest), Some(8080)); // audit-allow: test

        let multi = "'DefaultOptions' => { 'SSL' => true, \"RPORT\" => 8443 },";
        let mut rest2 = std::iter::empty::<&str>().peekable();
        assert_eq!(extract_default_port(multi, &mut rest2), Some(8443)); // audit-allow: test
    }

    #[test]
    fn double_quoted_metadata_and_comma_refs_parse() {
        let src = "class MetasploitModule < Msf::Exploit::Remote\n Rank = GoodRanking\n def initialize\n  update_info(\n   \"Name\" => \"Double Quoted\",\n   \"Description\" => \"desc\",\n   \"Author\" => [\"a, b\", \"c\"],\n   \"References\" => [[\"URL\", \"https://e.example/x?a=1,b=2\"]]\n  )\n end\nend\n";
        let tmpl = MSF.parse(src, Path::new("x.rb")).expect("parse"); // audit-allow: test
        assert_eq!(tmpl.name, "Double Quoted"); // audit-allow: test
        assert!(tmpl.authors.iter().any(|a| a == "a, b")); // audit-allow: test
        let has_ref = tmpl
            .references
            .iter()
            .any(|r| r == "https://e.example/x?a=1,b=2");
        assert!(has_ref); // audit-allow: test
    }

    #[test]
    fn a_module_is_recognised() {
        assert!(MSF.sniff(MODULE, Path::new("exploit.rb"))); // audit-allow: test
        assert!(!MSF.sniff("print('hello')", Path::new("x.rb"))); // audit-allow: test
    }
}
