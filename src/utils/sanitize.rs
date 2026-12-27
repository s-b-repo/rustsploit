// src/utils/sanitize.rs
//
// Input sanitization, validation, and shell escaping utilities.

use std::path::{Component, Path};

use anyhow::{Context, Result, anyhow};
use url::Url;

/// Maximum length for command inputs to prevent DoS
pub(crate) const MAX_COMMAND_LENGTH: usize = 8192;

/// Maximum length for file paths to prevent DoS
const MAX_PATH_LENGTH: usize = 4096;

/// Maximum length for target strings to prevent DoS
pub(crate) const MAX_TARGET_LENGTH: usize = 2048;

/// Maximum length for module paths
pub(crate) const MAX_MODULE_PATH_LENGTH: usize = 512;

// ============================================================
// CORE SANITIZATION
// ============================================================

/// Sanitize an arbitrary string value: strip null bytes, control characters,
/// and enforce maximum length.
pub(crate) fn sanitize_string_input(input: &str) -> Result<String> {
    if input.len() > MAX_COMMAND_LENGTH {
        return Err(anyhow!("Input too long (max {} chars)", MAX_COMMAND_LENGTH));
    }
    if input.contains('\0') {
        return Err(anyhow!("Input contains null bytes"));
    }
    let sanitized: String = input
        .chars()
        .filter(|c| (*c == '\t') || (!c.is_control() && !is_dangerous_format_char(*c)))
        .collect();
    Ok(sanitized)
}

/// Strip ANSI escape sequences (CSI `ESC[..letter`, OSC `ESC]..BEL`, and
/// two-byte escapes) and their trailing final bytes from a string.
///
/// Filtering control characters one by one is not enough: it removes the ESC
/// and leaves the printable remainder (`[A` from an up-arrow keypress, `[2J`
/// from a clear-screen sequence) behind. On a plain line reader with no
/// line-editing library, an arrow key therefore arrived as `[A` and a REPL
/// answered `unknown command '[A'`. Removing the whole sequence makes the
/// line come out empty instead.
pub(crate) fn strip_ansi_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.next() {
                Some('[') => {
                    // CSI: consume until a final byte in @..~
                    for n in chars.by_ref() {
                        if ('@'..='~').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC: consume until BEL or ST (ESC \).
                    let mut prev_esc = false;
                    for n in chars.by_ref() {
                        if n == '\u{7}' || (prev_esc && n == '\\') {
                            break;
                        }
                        prev_esc = n == '\u{1b}';
                    }
                }
                Some('O') => {
                    // SS3 (application cursor/function keys like `ESC O A`):
                    // consume the trailing final byte so it doesn't leak as text.
                    if chars.next().is_none() {
                        break;
                    }
                }
                Some(_) | None => {
                    // Two-byte escape (or trailing ESC): drop it.
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Best-effort scrub of free-text scan data (host notes, service banners,
/// loot descriptions, etc.) for safe storage, export, and terminal display.
pub(crate) fn scrub_stored_text(input: &str) -> String {
    const MAX_STORED_FIELD: usize = 4096;
    // Strip ANSI escape SEQUENCES whole first: filtering control chars one by
    // one leaves the printable remainder (`[2J`) behind, which is still
    // terminal-active when replayed.
    strip_ansi_sequences(input)
        .chars()
        .filter(|c| !c.is_control() && !is_dangerous_format_char(*c))
        .take(MAX_STORED_FIELD)
        .collect()
}

/// Validate a file path for safety: rejects path traversal, null bytes,
/// control characters, symlinks, and excessively long paths.
pub(crate) fn validate_safe_file_path(path: &str) -> Result<String> {
    let sanitized = sanitize_string_input(path)?;
    let trimmed = sanitized.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("File path cannot be empty"));
    }
    if trimmed.len() > MAX_PATH_LENGTH {
        return Err(anyhow!(
            "File path too long (max {} chars)",
            MAX_PATH_LENGTH
        ));
    }
    let p = Path::new(trimmed);
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(anyhow!(
            "Path traversal detected: '..' is not allowed in file paths"
        ));
    }
    // Validate EVERY ancestor, not just the final component: a symlinked
    // directory earlier in the path (`/var/www -> /etc`) was invisible to
    // the old final-component check. Checking each path prefix also shrinks
    // the TOCTOU window; a caller that later opens the file must still do so
    // with O_NOFOLLOW semantics for a real guarantee.
    let mut ancestor = p;
    loop {
        match ancestor.symlink_metadata() {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(anyhow!(
                        "Symlinks are not allowed: {} (symlink at {})",
                        trimmed,
                        ancestor.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // The deepest existing prefix is reached; nothing below it
                // can be a symlink yet.
            }
            Err(e) => {
                // Fail closed on non-NotFound errors (e.g. ELOOP symlink loops,
                // EACCES on parent directories, ENOTDIR) instead of silently
                // accepting a path whose symlink status could not be verified.
                return Err(anyhow!(
                    "Cannot verify path safety at '{}': {e}",
                    ancestor.display()
                ));
            }
        }
        match ancestor.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => ancestor = parent,
            _ => break,
        }
    }
    Ok(trimmed.to_string())
}

// ============================================================
// VALIDATION
// ============================================================

/// Simple target sanitization - trims and validates basic format.
pub(crate) fn sanitize_target_simple(input: &str) -> std::result::Result<String, &'static str> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Target cannot be empty.");
    }
    if trimmed.len() > MAX_TARGET_LENGTH {
        return Err("Target value is too long.");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_dangerous_format_char(c))
    {
        return Err("Target cannot contain control or dangerous format characters.");
    }
    Ok(trimmed.to_string())
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'
            | '\u{202B}'
            | '\u{202C}'
            | '\u{202D}'
            | '\u{202E}'
            | '\u{2066}'
            | '\u{2067}'
            | '\u{2068}'
            | '\u{2069}'
    )
}

/// Dangerous format characters: bidi controls PLUS zero-width and
/// soft-hyphen characters. `char::is_control()` only covers C0/C1, so the
/// Unicode *format* (Cf) characters survived generic sanitization — most
/// dangerously U+202E (right-to-left override), which reorders rendered
/// text so a spilled filename, hostname, or command can display as
/// something innocent while its bytes say otherwise.
fn is_dangerous_format_char(c: char) -> bool {
    is_bidi_control(c)
        || matches!(
            c,
            '\u{00AD}'      // soft hyphen
                | '\u{200B}' // zero-width space
                | '\u{200C}' // zero-width non-joiner
                | '\u{200D}' // zero-width joiner
                | '\u{2060}' // word joiner
                | '\u{2061}' // function application
                | '\u{2062}' // invisible times
                | '\u{2063}' // invisible separator
                | '\u{2064}' // invisible plus
                | '\u{FEFF}' // BOM / zero-width no-break space
        )
}

/// Validates and sanitizes command input to prevent injection attacks and DoS.
pub(crate) fn validate_command_input(command: &str) -> Result<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Command cannot be empty"));
    }
    if trimmed.len() > MAX_COMMAND_LENGTH {
        return Err(anyhow!(
            "Command too long (max {} characters, got {})",
            MAX_COMMAND_LENGTH,
            trimmed.len()
        ));
    }
    if trimmed.contains('\0') {
        return Err(anyhow!("Command input contains null bytes"));
    }
    if trimmed
        .chars()
        .any(|c| (c.is_control() && c != '\t' && c != '\n') || is_dangerous_format_char(c))
    {
        return Err(anyhow!(
            "Command input contains control or dangerous format characters"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validates file path to prevent path traversal attacks.
pub(crate) fn validate_file_path(path: &str, allow_absolute: bool) -> Result<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("File path cannot be empty"));
    }
    if trimmed.len() > MAX_PATH_LENGTH {
        return Err(anyhow!(
            "File path too long (max {} characters, got {})",
            MAX_PATH_LENGTH,
            trimmed.len()
        ));
    }
    if trimmed.contains('\x00') {
        return Err(anyhow!("File path cannot contain null bytes"));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_dangerous_format_char(c))
    {
        return Err(anyhow!(
            "File path cannot contain control or dangerous format characters"
        ));
    }
    let path_obj = Path::new(trimmed);
    if path_obj
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(anyhow!("Path traversal detected: '..' not allowed"));
    }
    let has_windows_drive = trimmed
        .as_bytes()
        .get(..2)
        .is_some_and(|b| b.first().is_some_and(u8::is_ascii_alphabetic) && b.get(1) == Some(&b':'));
    if !allow_absolute
        && (path_obj.is_absolute()
            || path_obj.has_root()
            || trimmed.starts_with('/')
            || trimmed.starts_with('\\')
            || has_windows_drive)
    {
        return Err(anyhow!("Absolute paths not allowed"));
    }
    #[cfg(windows)]
    {
        const INVALID_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];
        let check_slice = if allow_absolute && has_windows_drive {
            trimmed.get(2..).unwrap_or("")
        } else {
            trimmed
        };
        if check_slice.chars().any(|c| INVALID_CHARS.contains(&c)) {
            return Err(anyhow!("File path contains invalid characters for Windows"));
        }
    }
    Ok(trimmed.to_string())
}

/// Validates URL input to prevent injection and ensure proper format.
pub(crate) fn validate_url(url: &str, allowed_schemes: Option<&[&str]>) -> Result<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("URL cannot be empty"));
    }
    if trimmed.len() > MAX_COMMAND_LENGTH {
        return Err(anyhow!(
            "URL too long (max {} characters, got {})",
            MAX_COMMAND_LENGTH,
            trimmed.len()
        ));
    }
    let parsed_url = Url::parse(trimmed).context("Invalid URL format")?;
    // Only http(s) is EVER permitted. With no allowlist configured the old
    // code accepted any scheme, so `file:///etc/passwd` sailed straight
    // through; the allowlist exists to narrow this further, never to widen
    // it.
    let scheme = parsed_url.scheme();
    if !matches!(scheme, "http" | "https") {
        return Err(anyhow!(
            "URL scheme '{}' not allowed (only http/https)",
            scheme
        ));
    }
    if let Some(schemes) = allowed_schemes
        && !schemes.contains(&scheme)
    {
        return Err(anyhow!(
            "URL scheme '{}' not allowed. Allowed schemes: {:?}",
            scheme,
            schemes
        ));
    }
    if parsed_url.host_str().is_none() {
        return Err(anyhow!("URL must contain a host"));
    }
    Ok(trimmed.to_string())
}

// ============================================================
// SHELL ESCAPING
// ============================================================

/// Escapes shell metacharacters in a command string.
pub(crate) fn escape_shell_command(cmd: &str) -> String {
    let mut escaped = String::with_capacity(cmd.len().saturating_mul(2));
    for ch in cmd.chars() {
        match ch {
            '$' | '`' | '|' | '&' | ';' | '>' | '<' | '(' | ')' | '{' | '}' | '[' | ']' | '*'
            | '?' | '~' | '!' | '#' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '"' | '\'' | '\\' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Escapes command for JavaScript/Node.js execSync context.
///
/// The output is a JS **string literal body**, so it passes through two
/// parsers: the JavaScript parser (which un-escapes it) and then the shell
/// (which un-escapes it again). A single backslash only survives one layer:
/// `\$` inside a JS string literal is an *identity escape* and evaluates to a
/// bare `$`, which the shell then treats as command substitution. To make the
/// shell see `\$`, the JS source must contain `\\$`, so the shell metachar
/// escapes below emit **two** backslashes.
pub(crate) fn escape_js_command(cmd: &str, escape_shell_meta: bool) -> String {
    let mut escaped = String::with_capacity(cmd.len().saturating_mul(2));
    for ch in cmd.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\'' => escaped.push_str("\\'"),
            '\0' => escaped.push_str("\\x00"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\u{2028}' => escaped.push_str("\\u2028"),
            '\u{2029}' => escaped.push_str("\\u2029"),
            ch if escape_shell_meta
                && matches!(
                    ch,
                    '$' | '`'
                        | '|'
                        | '&'
                        | ';'
                        | '>'
                        | '<'
                        | '{'
                        | '}'
                        | '['
                        | ']'
                        | '*'
                        | '?'
                        | '~'
                        | '!'
                        | '#'
                ) =>
            {
                // Two backslashes: one is consumed by the JS parser, the other
                // survives into the shell, where it escapes the metachar.
                escaped.push_str("\\\\");
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

// ============================================================
// DOMAIN / HOST HELPERS
// ============================================================

/// Strip scheme, path, and port from a target string, returning a bare hostname.
///
/// The port heuristic must be IPv6-aware. `split(':').next()` was written for
/// `host:port` and silently truncates every IPv6 target — `[2001:db8::1]`
/// became `[2001`, and a bare `2001:db8::1` became `2001`, after which
/// `dmarc_candidates` (parts.len() < 2) skipped the org-domain fallback and
/// the module queried a bogus DNS name, reporting a false negative instead of
/// an error. Bracketed and bare forms are both resolved now.
pub(crate) fn sanitize_host(target: &str) -> String {
    use std::str::FromStr;
    let t = target.trim();
    // Lowercase first, then strip any URI scheme (`scheme://`) case-insensitively:
    // an uppercase `HTTP://…` or non-HTTP scheme like `ftp://…` must not leak
    // the scheme name as the host.
    let lowered = t.to_ascii_lowercase();
    let without_scheme = if let Some((scheme, rest)) = lowered.split_once("://") {
        let valid_scheme = scheme.len() >= 2
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if valid_scheme { rest } else { &lowered }
    } else {
        &lowered
    };
    // Strip path, query, and fragment components before userinfo/port parsing.
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    // Strip any `user:pass@` userinfo — that used to leave "user" as the host.
    let host_port = match authority.rsplit_once('@') {
        Some((_userinfo, host)) => host,
        None => authority,
    };
    // `[v6]` / `[v6]:port` — the bracketed form is the unambiguous one.
    if let Some(rest) = host_port.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest).to_string();
    }
    // Bare IPv6 literal: leave it whole (a port cannot follow without brackets).
    if std::net::Ipv6Addr::from_str(host_port).is_ok() {
        return host_port.to_string();
    }
    // `host:port` — a single colon means port, not address.
    host_port.split(':').next().unwrap_or(host_port).to_string()
}

/// Extract the registrable domain from a hostname. Handles multi-part ccTLDs
/// like .co.za, .co.uk, .com.au, .co.jp, .co.nz.
pub(crate) fn registrable_domain(host: &str) -> String {
    // Lowercase first and strip the trailing root dot: DNS is case-insensitive
    // and "Example.COM" used to come back as "Example.COM", while
    // "example.com." produced a bogus two-label match against the empty
    // last label.
    let mut h = host.trim().to_ascii_lowercase();
    while h.ends_with('.') {
        h.pop();
    }
    if h.is_empty() {
        return String::new();
    }
    // IP literals (bare or bracketed, including IPv4-mapped IPv6) have no
    // registrable domain — return them intact rather than slicing into octets.
    let unbracketed = h
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&h);
    if unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return unbracketed.to_string();
    }
    let parts: Vec<&str> = h.split('.').collect();
    const MULTI_PART_TLDS: &[(&str, &str)] = &[
        ("co", "za"),
        ("ac", "za"),
        ("gov", "za"),
        ("org", "za"),
        ("nom", "za"),
        ("alt", "za"),
        ("school", "za"),
        ("co", "uk"),
        ("org", "uk"),
        ("ac", "uk"),
        ("gov", "uk"),
        ("com", "au"),
        ("net", "au"),
        ("org", "au"),
        ("gov", "au"),
        ("co", "jp"),
        ("co", "nz"),
        ("co", "in"),
    ];
    match parts.as_slice() {
        [.., third, second, tld]
            if tld.len() == 2 && MULTI_PART_TLDS.contains(&(*second, *tld)) =>
        {
            format!("{third}.{second}.{tld}")
        }
        [.., second, tld] => format!("{second}.{tld}"),
        _ => h,
    }
}

/// Build a properly-formed base URL, omitting the port when it matches the
/// scheme default (443 for https, 80 for http).
pub(crate) fn build_base_url(scheme: &str, host: &str, port: u16) -> String {
    // Lowercase the scheme before the default-port lookup: `HTTPS` used to
    // miss the 443 match and emit a needless "HTTPS://host:443".
    let scheme = scheme.trim().to_ascii_lowercase();
    // IPv6 literals must be bracketed inside a URL authority for EVERY
    // scheme — `Url::parse` rejects "ftp://2001:db8::1:21" outright, and
    // the old early-return skipped bracketing for unknown schemes.
    // Only bracket genuine IPv6 literals so non-IPv6 inputs containing ':'
    // are not corrupted into `[host:port]`.
    let host_trimmed = host.trim();
    let is_bare_ipv6 = !host_trimmed.starts_with('[')
        && (host_trimmed.parse::<std::net::Ipv6Addr>().is_ok()
            || host_trimmed
                .split_once('%')
                .is_some_and(|(addr, _)| addr.parse::<std::net::Ipv6Addr>().is_ok()));
    let host = if is_bare_ipv6 {
        format!("[{}]", host_trimmed)
    } else {
        host_trimmed.to_string()
    };
    let default_port = match scheme.as_str() {
        "https" => 443u16,
        "http" => 80u16,
        _ => return format!("{}://{}:{}", scheme, host, port),
    };
    if port == default_port {
        format!("{}://{}", scheme, host)
    } else {
        format!("{}://{}:{}", scheme, host, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `escape_js_command` output is a JS **string literal body**, so it is
    /// un-escaped twice: once by the JavaScript parser, once by the shell.
    ///
    /// A single backslash does not survive both layers: `\$` inside a JS
    /// string literal is an identity escape and evaluates to a bare `$`,
    /// which the shell then treats as command substitution. The shell escape
    /// must therefore be doubled so the shell receives `\$`.
    #[test]
    fn js_shell_escape_survives_the_js_parser() {
        let escaped = escape_js_command("echo $(id)", true);

        // Step 1: the JS parser consumes one backslash level. `\\` -> `\`.
        let after_js = escaped.replace("\\\\", "\\");
        let carries = after_js.contains("\\$");
        assert!(carries, "escaped dollar missing: {after_js}"); // audit-allow: test

        // Step 2: the shell consumes the remaining backslash, yielding a
        // literal `$` — NOT a command substitution.
        let after_shell = after_js.replace("\\$", "$");
        assert_eq!(after_shell, "echo $(id)"); // audit-allow: test
        let bare = after_shell.contains("\\$");
        assert!(!bare, "shell must not see an unescaped metachar"); // audit-allow: test
    }

    /// Without the shell escaping the command must pass through unchanged.
    #[test]
    fn js_escape_without_shell_meta_leaves_metachars_alone() {
        let escaped = escape_js_command("echo $(id)", false);
        assert_eq!(escaped, "echo $(id)"); // audit-allow: test
    }

    /// The double-quote and backslash escapes must keep working.
    #[test]
    fn js_escape_escapes_quotes_and_backslashes() {
        let escaped = escape_js_command("say \"hi\"", false);
        assert_eq!(escaped, "say \\\"hi\\\""); // audit-allow: test
    }

    /// An uppercase scheme and a userinfo password must not leak into the
    /// returned host: "HTTP://user:pass@Host.example.com:443/" used to
    /// yield "HTTP", then "user".
    #[test]
    fn sanitize_host_handles_case_and_userinfo() {
        assert_eq!(sanitize_host("HTTP://example.com"), "example.com"); // audit-allow: test
        let got = sanitize_host("HTTPS://user:pass@Example.COM/x");
        assert_eq!(got, "example.com"); // audit-allow: test
        assert_eq!(sanitize_host("http://example.com:8080/a"), "example.com"); // audit-allow: test
        let ftp_host = sanitize_host("ftp://files.example.com:21/pub");
        assert_eq!(ftp_host, "files.example.com"); // audit-allow: test
        let q_host = sanitize_host("https://example.com?foo=bar#frag");
        assert_eq!(q_host, "example.com"); // audit-allow: test
        // IPv6 forms still work, bracketed and bare.
        assert_eq!(sanitize_host("https://[2001:db8::1]:8443/x"), "2001:db8::1"); // audit-allow: test
        assert_eq!(sanitize_host("2001:db8::1"), "2001:db8::1"); // audit-allow: test
        assert_eq!(sanitize_host("10.0.0.1:22"), "10.0.0.1"); // audit-allow: test
    }

    /// `registrable_domain` must be case-insensitive and tolerate the
    /// trailing root dot.
    #[test]
    fn registrable_domain_is_case_insensitive_and_dot_tolerant() {
        assert_eq!(registrable_domain("Example.COM"), "example.com"); // audit-allow: test
        assert_eq!(registrable_domain("example.com."), "example.com"); // audit-allow: test
        assert_eq!(registrable_domain("sub.Example.co.uk"), "example.co.uk"); // audit-allow: test
        assert_eq!(registrable_domain("a.b.example.com"), "example.com"); // audit-allow: test
        assert_eq!(registrable_domain("192.168.1.1"), "192.168.1.1"); // audit-allow: test
        assert_eq!(registrable_domain("..."), ""); // audit-allow: test
    }

    /// IPv6 must be bracketed for every scheme, and an uppercase HTTPS must
    /// still hit the default-port lookup.
    #[test]
    fn build_base_url_brackets_ipv6_for_every_scheme() {
        let u1 = build_base_url("https", "2001:db8::1", 8443);
        assert_eq!(u1, "https://[2001:db8::1]:8443"); // audit-allow: test
        let u2 = build_base_url("HTTPS", "2001:db8::1", 443);
        assert_eq!(u2, "https://[2001:db8::1]"); // audit-allow: test
        let u3 = build_base_url("ftp", "2001:db8::1", 21);
        assert_eq!(u3, "ftp://[2001:db8::1]:21"); // audit-allow: test
        assert_eq!(build_base_url("https", "[::1]", 443), "https://[::1]"); // audit-allow: test
        let u4 = build_base_url("https", "example.com", 443);
        assert_eq!(u4, "https://example.com"); // audit-allow: test
        let parsed = Url::parse(&build_base_url("https", "2001:db8::1", 8443));
        assert!(parsed.is_ok(), "URL must parse"); // audit-allow: test
    }

    #[test]
    fn validate_file_path_rejects_unc_and_bidi() {
        assert!(validate_file_path("\\\\server\\share\\x", false).is_err()); // audit-allow: test
        assert!(validate_file_path("loot/file\u{202E}txt", false).is_err()); // audit-allow: test
        assert!(validate_file_path("loot/ok.txt", false).is_ok()); // audit-allow: test
    }

    /// `file://` (and every other non-http(s) scheme) must be rejected even
    /// with no allowlist configured.
    #[test]
    fn validate_url_rejects_non_http_schemes() {
        assert!(validate_url("file:///etc/passwd", None).is_err()); // audit-allow: test
        assert!(validate_url("ftp://example.com/x", None).is_err()); // audit-allow: test
        assert!(validate_url("gopher://example.com", None).is_err()); // audit-allow: test
        assert!(validate_url("data:text/plain,hi", None).is_err()); // audit-allow: test
        assert!(validate_url("http://example.com/", None).is_ok()); // audit-allow: test
        // An allowlist can only narrow further.
        assert!(validate_url("https://example.com/", Some(&["http"])).is_err()); // audit-allow: test
    }

    /// Bidi overrides and zero-width format characters must not survive
    /// generic sanitization.
    #[test]
    fn sanitize_string_input_strips_bidi_and_format_chars() {
        let out = sanitize_string_input("ho\u{202E}st.exe").expect("should sanitize"); // audit-allow: test
        assert_eq!(out, "host.exe"); // audit-allow: test
        let out = sanitize_string_input("a\u{200B}b\u{FEFF}c\u{00AD}d").expect("should sanitize"); // audit-allow: test
        assert_eq!(out, "abcd"); // audit-allow: test
        let scrubbed = scrub_stored_text("note\u{202E} text\u{200D}");
        assert_eq!(scrubbed, "note text"); // audit-allow: test
    }

    /// The symlink check must cover every ancestor, not just the final
    /// component.
    #[test]
    fn validate_safe_file_path_rejects_symlinked_ancestor() {
        use std::os::unix::fs::symlink;
        let base =
            std::env::temp_dir().join(format!("rustsploit-symlink-test-{}", std::process::id()));
        let target = base.join("real");
        let link = base.join("link");
        if let Err(e) = std::fs::create_dir_all(&target) {
            tracing::debug!("test setup: create_dir_all failed: {e}");
            return; // nothing to assert without the fixture
        }
        match symlink(&target, &link) {
            Ok(()) => {
                let inner = link.join("file.txt");
                let path = inner.to_string_lossy().to_string();
                let res = validate_safe_file_path(&path);
                assert!(res.is_err(), "symlinked ancestor must be rejected: {path}"); // audit-allow: test
                // The real target itself is fine.
                let real = target.join("file.txt");
                let real_path = real.to_string_lossy().to_string();
                assert!(validate_safe_file_path(&real_path).is_ok()); // audit-allow: test
            }
            Err(e) => {
                tracing::debug!("test setup: symlink failed: {e}");
            }
        }
        if let Err(e) = std::fs::remove_dir_all(&base) {
            tracing::debug!("test teardown: remove_dir_all failed: {e}");
        }
    }

    /// A relative path with no symlinks must still validate.
    #[test]
    fn validate_safe_file_path_accepts_plain_paths() {
        assert!(validate_safe_file_path("loot/creds.txt").is_ok()); // audit-allow: test
        assert!(validate_safe_file_path("../etc/passwd").is_err()); // audit-allow: test
    }

    #[test]
    fn strip_ansi_sequences_removes_arrow_keys_whole() {
        // Up arrow: ESC [ A. The old control-character filter removed only
        // the ESC, leaving `[A` — which a REPL reported as a command.
        assert_eq!(strip_ansi_sequences("\u{1b}[A"), ""); // audit-allow: test
        assert_eq!(strip_ansi_sequences("scan\u{1b}[A"), "scan"); // audit-allow: test
        // CSI with parameters and a final byte.
        assert_eq!(strip_ansi_sequences("\u{1b}[2Jhelp"), "help"); // audit-allow: test
        // OSC title sequence terminated by BEL / ST.
        assert_eq!(strip_ansi_sequences("\u{1b}]0;x\u{7}ok"), "ok"); // audit-allow: test
        assert_eq!(strip_ansi_sequences("\u{1b}]0;x\u{1b}\\ok"), "ok"); // audit-allow: test
        // SS3 application-mode arrow key: ESC O A.
        assert_eq!(strip_ansi_sequences("\u{1b}OA"), ""); // audit-allow: test
        assert_eq!(strip_ansi_sequences("help\u{1b}OB"), "help"); // audit-allow: test
        // Plain text is untouched.
        assert_eq!(strip_ansi_sequences("exploit all"), "exploit all"); // audit-allow: test
    }

    #[test]
    fn js_escape_neutralizes_nul_and_line_separators() {
        let escaped = escape_js_command("a\0b\u{2028}c\u{2029}d", false);
        assert_eq!(escaped, "a\\x00b\\u2028c\\u2029d"); // audit-allow: test
        assert_eq!(registrable_domain("[::ffff:192.0.2.1]"), "::ffff:192.0.2.1"); // audit-allow: test
        assert!(sanitize_target_simple("host\u{200B}.com").is_err()); // audit-allow: test
    }

    #[test]
    fn scrub_stored_text_still_strips_sequences_and_controls() {
        assert_eq!(scrub_stored_text("\u{1b}[2Jphone\n"), "phone"); // audit-allow: test
        assert_eq!(scrub_stored_text("a\tb"), "ab"); // audit-allow: test
    }
}
