//! Recog fingerprint engine — service / product / OS detection from banners.
//!
//! This is a Rust port of the matcher loop from Rapid7's **Recog**
//! (<https://github.com/rapid7/recog>) and the `recog-go` reference
//! implementation. Recog is distributed under the **BSD-2-Clause** license.
//!
//! The vendored XML fingerprint databases under `src/utils/recog_db/` are
//! trimmed subsets of the upstream Recog databases (BSD-2-Clause,
//! <https://github.com/rapid7/recog/tree/main/xml>). They retain the upstream
//! `<fingerprints>` / `<fingerprint>` / `<param>` schema so the matcher logic
//! mirrors Recog exactly.
//!
//! ## Format
//!
//! ```xml
//! <fingerprints matches="...">
//!   <fingerprint pattern="REGEX">
//!     <description>..</description>
//!     <example>..</example>
//!     <param pos="0" name="service.product" value="OpenSSH"/>
//!     <param pos="1" name="service.version"/>
//!   </fingerprint>
//! </fingerprints>
//! ```
//!
//! Matching rule (per Recog):
//! - Compile each `<fingerprint>` `pattern` (case-insensitive) once at load.
//! - For an input banner, the first fingerprint whose regex matches wins.
//! - Build the result map from its `<param>`s:
//!   - `pos="0"` → literal `value` (interpolating `{field}` placeholders that
//!     refer to already-extracted fields).
//!   - `pos>=1` → the value comes from regex capture group N.

use once_cell::sync::Lazy;
use quick_xml::Reader;
use quick_xml::events::Event;
use regex::Regex;
use std::collections::BTreeMap;

/// A single compiled fingerprint: its regex plus the parameter recipe.
struct Fingerprint {
    regex: Regex,
    /// Each entry: (pos, name, literal_value). For `pos == 0` the value is the
    /// literal (possibly with `{field}` placeholders); for `pos >= 1` the value
    /// comes from capture group `pos` and `literal_value` is empty.
    params: Vec<RecogParam>,
}

struct RecogParam {
    pos: usize,
    name: String,
    /// `Some(...)` for a literal/interpolated assignment (`value="..."` was
    /// present in XML, even if empty); `None` for a regex capture group param.
    value: Option<String>,
}

/// One named fingerprint database (e.g. the SSH banners DB).
pub(crate) struct RecogDb {
    name: &'static str,
    fingerprints: Vec<Fingerprint>,
}

/// The outcome of matching a banner against a database.
#[derive(Debug, Clone, Default)]
pub(crate) struct RecogMatch {
    pub matched: bool,
    pub fields: BTreeMap<String, String>,
}

impl RecogMatch {
    /// Convenience accessor for a field (e.g. `"service.product"`).
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(|s| s.as_str())
    }

    /// Detected product name, if any (`service.product`).
    pub(crate) fn product(&self) -> Option<&str> {
        self.get("service.product")
    }

    /// Detected version, if any (`service.version`).
    pub(crate) fn version(&self) -> Option<&str> {
        self.get("service.version")
    }

    /// Detected vendor, if any (`service.vendor`).
    pub(crate) fn vendor(&self) -> Option<&str> {
        self.get("service.vendor")
    }

    /// Detected OS product, if any (`os.product`).
    pub(crate) fn os_product(&self) -> Option<&str> {
        self.get("os.product")
    }

    /// A compact human-readable "product version" summary, falling back to
    /// whatever fields exist. Returns `None` when nothing useful was extracted.
    pub(crate) fn summary(&self) -> Option<String> {
        let product = self.product();
        let version = self.version();
        match (product, version) {
            (Some(p), Some(v)) => Some(format!("{} {}", p, v)),
            (Some(p), None) => Some(p.to_string()),
            (None, Some(v)) => Some(v.to_string()),
            (None, None) => self.os_product().map(|s| s.to_string()),
        }
    }
}

impl RecogDb {
    /// Match a banner against this DB; first matching fingerprint wins.
    pub(crate) fn match_banner(&self, banner: &str) -> RecogMatch {
        let trimmed = banner.trim();
        if trimmed.is_empty() {
            return RecogMatch::default();
        }
        // Recog typically matches against a single line; try the whole banner
        // first, then fall back to the first non-empty line so multi-line
        // greetings (e.g. an FTP 220-multiline banner) still resolve.
        if let Some(m) = self.match_one(trimmed) {
            tracing::trace!(db = self.name, "recog: banner matched");
            return m;
        }
        if let Some(line) = banner.lines().map(str::trim).find(|l| !l.is_empty())
            && line != trimmed
            && let Some(m) = self.match_one(line)
        {
            tracing::trace!(db = self.name, "recog: banner matched (first line)");
            return m;
        }
        RecogMatch::default()
    }

    fn match_one(&self, input: &str) -> Option<RecogMatch> {
        for fp in &self.fingerprints {
            let caps = match fp.regex.captures(input) {
                Some(c) => c,
                None => continue,
            };

            let mut fields: BTreeMap<String, String> = BTreeMap::new();

            // Two passes, matching Recog semantics: a param carrying a `value`
            // attribute is a literal/interpolated assignment; a param without
            // `value` reads regex capture group `pos`. Capture params must run
            // first so `{service.version}`-style placeholders in a literal
            // resolve even when the literal appears before its source field.
            //
            // Pass 1: capture-group params.
            for param in &fp.params {
                if param.value.is_some() {
                    continue;
                }
                // A non-participating optional group is simply skipped.
                if let Some(g) = caps.get(param.pos) {
                    let text = g.as_str();
                    if !text.is_empty() {
                        fields.insert(param.name.clone(), text.to_string());
                    }
                }
            }

            // Pass 2a: plain literal params first so literal-to-literal
            // placeholders resolve regardless of XML declaration order.
            for param in &fp.params {
                if let Some(ref raw_val) = param.value
                    && !raw_val.contains('{')
                {
                    fields.insert(param.name.clone(), raw_val.clone());
                }
            }

            // Pass 2b: interpolated literal params.
            for param in &fp.params {
                if let Some(ref raw_val) = param.value
                    && raw_val.contains('{')
                {
                    let interpolated = interpolate(raw_val, &fields);
                    fields.insert(param.name.clone(), interpolated);
                }
            }

            return Some(RecogMatch {
                matched: true,
                fields,
            });
        }
        None
    }
}

/// Replace `{field.name}` placeholders in a literal param value with previously
/// extracted field values. Unknown placeholders are left untouched.
fn interpolate(value: &str, fields: &BTreeMap<String, String>) -> String {
    if !value.contains('{') {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        match after.split_once('}') {
            Some((key, tail)) => {
                match fields.get(key) {
                    Some(v) => out.push_str(v),
                    None => {
                        // Keep the placeholder verbatim if we can't resolve it.
                        out.push('{');
                        out.push_str(key);
                        out.push('}');
                    }
                }
                rest = tail;
            }
            None => {
                // Unbalanced brace — emit the remainder literally and stop.
                out.push('{');
                out.push_str(after);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse one embedded Recog XML document into a `RecogDb`. A fingerprint whose
/// `pattern` fails to compile is logged and skipped (never panics).
fn parse_db(name: &'static str, xml: &str) -> RecogDb {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    let mut fingerprints: Vec<Fingerprint> = Vec::new();

    // State for the fingerprint currently being assembled.
    let mut cur_pattern: Option<String> = None;
    let mut cur_params: Vec<RecogParam> = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) if e.name().as_ref() == b"fingerprint" => {
                cur_pattern = read_pattern_attr(e, name);
                cur_params.clear();
            }
            Ok(Event::Empty(ref e) | Event::Start(ref e)) if e.name().as_ref() == b"param" => {
                if let Some(param) = read_param(e, name) {
                    cur_params.push(param);
                }
            }
            Ok(Event::End(ref e)) if e.name().as_ref() == b"fingerprint" => {
                if let Some(pattern) = cur_pattern.take() {
                    match build_regex(&pattern) {
                        Ok(regex) => fingerprints.push(Fingerprint {
                            regex,
                            params: std::mem::take(&mut cur_params),
                        }),
                        Err(err) => {
                            tracing::warn!(
                                db = name,
                                pattern = %pattern,
                                "recog: skipping fingerprint with invalid regex: {}",
                                err
                            );
                            cur_params.clear();
                        }
                    }
                } else {
                    cur_params.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                tracing::warn!(db = name, "recog: XML parse error, stopping: {}", err);
                break;
            }
            _ => {}
        }
        buf.clear();
    }

    RecogDb { name, fingerprints }
}

/// Decode a raw attribute value: UTF-8 decode the bytes, then resolve XML
/// entities (`&amp;`, `&lt;`, etc). Avoids quick-xml's deprecated
/// `unescape_value` while still being entity-correct.
fn attr_value(a: &quick_xml::events::attributes::Attribute, db: &str) -> Option<String> {
    let raw = match std::str::from_utf8(a.value.as_ref()) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(db, "recog: attribute value is not valid UTF-8: {}", err);
            return None;
        }
    };
    match quick_xml::escape::unescape(raw) {
        Ok(v) => Some(v.into_owned()),
        Err(err) => {
            tracing::warn!(db, "recog: failed to unescape attribute value: {}", err);
            None
        }
    }
}

/// Read the `pattern` attribute off a `<fingerprint>` start tag.
fn read_pattern_attr(e: &quick_xml::events::BytesStart, db: &str) -> Option<String> {
    for attr in e.attributes() {
        match attr {
            Ok(a) if a.key.as_ref() == b"pattern" => return attr_value(&a, db),
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(db, "recog: bad attribute on <fingerprint>: {}", err);
            }
        }
    }
    None
}

/// Read a `<param pos="N" name="..." value="..."/>` element into a `RecogParam`.
fn read_param(e: &quick_xml::events::BytesStart, db: &str) -> Option<RecogParam> {
    let mut pos: Option<usize> = None;
    let mut pname: Option<String> = None;
    let mut value: Option<String> = None;

    for attr in e.attributes() {
        let a = match attr {
            Ok(a) => a,
            Err(err) => {
                tracing::warn!(db, "recog: bad attribute on <param>: {}", err);
                continue;
            }
        };
        match a.key.as_ref() {
            b"pos" => {
                let raw = match attr_value(&a, db) {
                    Some(v) => v,
                    None => continue,
                };
                match raw.parse::<usize>() {
                    Ok(n) => pos = Some(n),
                    Err(err) => {
                        tracing::warn!(db, pos = %raw, "recog: non-numeric param pos: {}", err);
                    }
                }
            }
            b"name" => {
                if let Some(v) = attr_value(&a, db) {
                    pname = Some(v);
                }
            }
            b"value" => {
                if let Some(v) = attr_value(&a, db) {
                    value = Some(v);
                }
            }
            _ => {}
        }
    }

    match (pos, pname) {
        (Some(pos), Some(name)) => Some(RecogParam { pos, name, value }),
        _ => {
            tracing::warn!(db, "recog: <param> missing pos or name attribute; skipping");
            None
        }
    }
}

/// Compile a Recog pattern. Recog patterns are case-insensitive by default and
/// the `^`/`$` anchors match at string boundaries (not per-line), matching the
/// upstream Ruby `Regexp` defaults used by recog-go.
fn build_regex(pattern: &str) -> Result<Regex, regex::Error> {
    regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
}

// ---------------------------------------------------------------------------
// Lazy registry — parse each embedded XML once, pre-compiling all regexes.
// ---------------------------------------------------------------------------

static SSH_DB: Lazy<RecogDb> =
    Lazy::new(|| parse_db("ssh", include_str!("recog_db/ssh_banners.xml")));
static FTP_DB: Lazy<RecogDb> =
    Lazy::new(|| parse_db("ftp", include_str!("recog_db/ftp_banners.xml")));
static SMTP_DB: Lazy<RecogDb> =
    Lazy::new(|| parse_db("smtp", include_str!("recog_db/smtp_banners.xml")));
static HTTP_DB: Lazy<RecogDb> =
    Lazy::new(|| parse_db("http", include_str!("recog_db/http_servers.xml")));
static MYSQL_DB: Lazy<RecogDb> =
    Lazy::new(|| parse_db("mysql", include_str!("recog_db/mysql_banners.xml")));

/// Look up a fingerprint database by short name (`ssh`, `ftp`, `smtp`, `http`,
/// `mysql`). Returns `None` for unknown names.
pub(crate) fn db(name: &str) -> Option<&'static RecogDb> {
    match name {
        "ssh" => Some(&SSH_DB),
        "ftp" => Some(&FTP_DB),
        "smtp" => Some(&SMTP_DB),
        "http" => Some(&HTTP_DB),
        "mysql" => Some(&MYSQL_DB),
        _ => None,
    }
}

/// Match a banner against the named database. If the database name is unknown
/// the returned `RecogMatch` has `matched == false`.
pub(crate) fn match_banner(db_name: &str, banner: &str) -> RecogMatch {
    match db(db_name) {
        Some(database) => database.match_banner(banner),
        None => {
            tracing::warn!(
                db = db_name,
                "recog: requested unknown fingerprint database"
            );
            RecogMatch::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_openssh_with_os_comment() {
        let m = match_banner("ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6");
        assert!(m.matched, "expected OpenSSH banner to match"); // audit-allow: test
        assert_eq!(m.product(), Some("OpenSSH")); // audit-allow: test
        assert_eq!(m.version(), Some("8.9")); // audit-allow: test
        assert_eq!(m.vendor(), Some("OpenBSD")); // audit-allow: test
        assert_eq!(m.get("service.cpe23"), Some("cpe:/a:openbsd:openssh:8.9")); // audit-allow: test
    }

    #[test]
    fn ssh_openssh_no_comment() {
        let m = match_banner("ssh", "SSH-2.0-OpenSSH_7.4");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("OpenSSH")); // audit-allow: test
        assert_eq!(m.version(), Some("7.4")); // audit-allow: test
    }

    #[test]
    fn ssh_dropbear() {
        let m = match_banner("ssh", "SSH-2.0-dropbear_2020.81");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("Dropbear SSH")); // audit-allow: test
        assert_eq!(m.version(), Some("2020.81")); // audit-allow: test
    }

    #[test]
    fn ssh_routeros_os_fields() {
        let m = match_banner("ssh", "SSH-2.0-ROSSSH");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("RouterOS")); // audit-allow: test
        assert_eq!(m.os_product(), Some("RouterOS")); // audit-allow: test
    }

    #[test]
    fn ftp_proftpd() {
        let m = match_banner(
            "ftp",
            "220 ProFTPD 1.3.5b Server (Debian) [::ffff:10.0.0.1]",
        );
        assert!(m.matched, "expected ProFTPD banner to match"); // audit-allow: test
        assert_eq!(m.product(), Some("ProFTPD")); // audit-allow: test
        assert_eq!(m.version(), Some("1.3.5b")); // audit-allow: test
        let cpe = m.get("service.cpe23");
        assert_eq!(cpe, Some("cpe:/a:proftpd:proftpd:1.3.5b")); // audit-allow: test
    }

    #[test]
    fn ftp_vsftpd() {
        let m = match_banner("ftp", "220 (vsFTPd 3.0.3)");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("vsftpd")); // audit-allow: test
        assert_eq!(m.version(), Some("3.0.3")); // audit-allow: test
    }

    #[test]
    fn ftp_pureftpd_no_version() {
        let m = match_banner("ftp", "220---------- Welcome to Pure-FTPd ----------");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("Pure-FTPd")); // audit-allow: test
        assert_eq!(m.version(), None, "Pure-FTPd hides its version"); // audit-allow: test
    }

    #[test]
    fn smtp_exim() {
        let m = match_banner(
            "smtp",
            "220 mail.example.com ESMTP Exim 4.94.2 Mon, 01 Jan 2024 00:00:00 +0000",
        );
        assert!(m.matched, "expected Exim banner to match"); // audit-allow: test
        assert_eq!(m.product(), Some("Exim")); // audit-allow: test
        assert_eq!(m.version(), Some("4.94.2")); // audit-allow: test
        assert_eq!(m.get("service.cpe23"), Some("cpe:/a:exim:exim:4.94.2")); // audit-allow: test
    }

    #[test]
    fn smtp_postfix() {
        let m = match_banner("smtp", "220 mail.example.com ESMTP Postfix (Ubuntu)");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("Postfix")); // audit-allow: test
    }

    #[test]
    fn smtp_sendmail() {
        let m = match_banner(
            "smtp",
            "220 mail.example.com ESMTP Sendmail 8.15.2/8.15.2; Mon, 1 Jan 2024 00:00:00 GMT",
        );
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("Sendmail")); // audit-allow: test
        assert_eq!(m.version(), Some("8.15.2/8.15.2")); // audit-allow: test
    }

    #[test]
    fn smtp_hmailserver_esmtp() {
        let m = match_banner("smtp", "220 mail ESMTP hMailServer");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("hMailServer")); // audit-allow: test
    }

    #[test]
    fn http_apache_with_os() {
        let m = match_banner("http", "Apache/2.4.52 (Ubuntu)");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("HTTP Server")); // audit-allow: test
        assert_eq!(m.vendor(), Some("Apache")); // audit-allow: test
        assert_eq!(m.version(), Some("2.4.52")); // audit-allow: test
        assert_eq!(m.os_product(), Some("Ubuntu")); // audit-allow: test
    }

    #[test]
    fn http_nginx() {
        let m = match_banner("http", "nginx/1.18.0");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("nginx")); // audit-allow: test
        assert_eq!(m.version(), Some("1.18.0")); // audit-allow: test
    }

    #[test]
    fn http_iis_os_fields() {
        let m = match_banner("http", "Microsoft-IIS/10.0");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("IIS")); // audit-allow: test
        assert_eq!(m.version(), Some("10.0")); // audit-allow: test
        assert_eq!(m.os_product(), Some("Windows")); // audit-allow: test
    }

    #[test]
    fn mysql_mariadb() {
        let m = match_banner("mysql", "10.5.12-MariaDB-1:10.5.12+maria~focal");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("MariaDB")); // audit-allow: test
        assert_eq!(m.version(), Some("10.5.12")); // audit-allow: test
    }

    #[test]
    fn mysql_plain_version() {
        let m = match_banner("mysql", "5.7.38");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("MySQL")); // audit-allow: test
        assert_eq!(m.version(), Some("5.7.38")); // audit-allow: test
    }

    #[test]
    fn unknown_db_does_not_match() {
        let m = match_banner("does-not-exist", "anything");
        assert!(!m.matched); // audit-allow: test
        assert!(m.summary().is_none()); // audit-allow: test
    }

    #[test]
    fn non_matching_banner() {
        let m = match_banner("ssh", "not-an-ssh-banner-at-all");
        assert!(!m.matched); // audit-allow: test
    }

    #[test]
    fn summary_helper() {
        let m = match_banner("ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6");
        assert_eq!(m.summary().as_deref(), Some("OpenSSH 8.9")); // audit-allow: test
    }

    #[test]
    fn malformed_regex_is_skipped_not_panicking() {
        // An unbalanced group is invalid; parse_db must skip it without panic
        // and still load the valid fingerprint that follows.
        let xml = r#"<fingerprints matches="t">
            <fingerprint pattern="(unterminated">
              <param pos="0" name="service.product" value="Broken"/>
            </fingerprint>
            <fingerprint pattern="^GOOD-([\d.]+)$">
              <param pos="0" name="service.product" value="Good"/>
              <param pos="1" name="service.version"/>
            </fingerprint>
        </fingerprints>"#;
        let db = parse_db("test", xml);
        assert_eq!(db.fingerprints.len(), 1); // audit-allow: test
        let m = db.match_banner("GOOD-1.2");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("Good")); // audit-allow: test
        assert_eq!(m.version(), Some("1.2")); // audit-allow: test
    }

    #[test]
    fn empty_value_literal_param_does_not_capture_full_match() {
        let xml = r#"<fingerprints matches="t">
            <fingerprint pattern="^TEST-(.+)$">
              <param pos="0" name="service.product" value=""/>
              <param pos="1" name="service.version"/>
            </fingerprint>
        </fingerprints>"#;
        let db = parse_db("test", xml);
        let m = db.match_banner("TEST-1.0");
        assert!(m.matched); // audit-allow: test
        assert_eq!(m.product(), Some("")); // audit-allow: test
        assert_eq!(m.version(), Some("1.0")); // audit-allow: test
    }

    #[test]
    fn all_databases_load() -> anyhow::Result<()> {
        for name in ["ssh", "ftp", "smtp", "http", "mysql"] {
            let database = db(name).ok_or_else(|| anyhow::anyhow!("db {name} missing"))?;
            let nonempty = !database.fingerprints.is_empty();
            assert!(nonempty, "db {} parsed zero", database.name); // audit-allow: test
        }
        Ok(())
    }

    #[test]
    fn all_xml_examples_match_their_fingerprints_and_attributes() -> anyhow::Result<()> {
        let sources: [(&str, &str); 5] = [
            ("ssh", include_str!("recog_db/ssh_banners.xml")),
            ("ftp", include_str!("recog_db/ftp_banners.xml")),
            ("smtp", include_str!("recog_db/smtp_banners.xml")),
            ("http", include_str!("recog_db/http_servers.xml")),
            ("mysql", include_str!("recog_db/mysql_banners.xml")),
        ];
        for (name, xml) in sources {
            let database = db(name).ok_or_else(|| anyhow::anyhow!("db {name} missing"))?;
            let mut reader = Reader::from_str(xml);
            reader.config_mut().trim_text(true);
            let mut buf = Vec::new();
            let mut fp_count = 0usize;
            let mut in_example = false;
            let mut expected_attrs: Vec<(String, String)> = Vec::new();
            let mut example_text = String::new();
            loop {
                match reader.read_event_into(&mut buf) {
                    Ok(Event::Start(ref e)) if e.name().as_ref() == b"fingerprint" => {
                        fp_count += 1;
                    }
                    Ok(Event::Start(ref e)) if e.name().as_ref() == b"example" => {
                        in_example = true;
                        expected_attrs.clear();
                        example_text.clear();
                        for attr in e.attributes() {
                            let a = attr?;
                            let k = std::str::from_utf8(a.key.as_ref())?.to_string();
                            if let Some(v) = attr_value(&a, name) {
                                expected_attrs.push((k, v));
                            }
                        }
                    }
                    Ok(Event::Text(ref t)) if in_example => {
                        let raw = std::str::from_utf8(t.as_ref())?;
                        example_text.push_str(&quick_xml::escape::unescape(raw)?);
                    }
                    Ok(Event::End(ref e)) if e.name().as_ref() == b"example" => {
                        in_example = false;
                        let m = database.match_banner(&example_text);
                        assert!(m.matched, "{name} example failed: {example_text}"); // audit-allow: test
                        for (k, want) in &expected_attrs {
                            let got = m.get(k);
                            let eq = got == Some(want.as_str());
                            assert!(eq, "{name} '{example_text}' {k}: got {got:?}"); // audit-allow: test
                        }
                    }
                    Ok(Event::Eof) => break,
                    Err(e) => return Err(anyhow::anyhow!("{name} XML error: {e}")),
                    _ => {}
                }
                buf.clear();
            }
            assert_eq!(database.fingerprints.len(), fp_count); // audit-allow: test
        }
        Ok(())
    }
}
