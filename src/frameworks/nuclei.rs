// src/frameworks/nuclei.rs
//
// Nuclei adapter — parses a ProjectDiscovery **nuclei** template and runs it
// natively inside RustSploit.
//
// Unlike the other adapters, a nuclei template is *executable*: it carries a
// protocol (HTTP / DNS / TCP), the request to send and the matchers that
// decide whether the target is vulnerable. All of that is reproduced here, so
// `nuclei` templates work without the nuclei binary and without hand-porting
// anything to Rust.
//
// Supported template surface:
//   * `id`, `info` (name/author/severity/description/reference/tags)
//   * `variables` — interpolated into the request
//   * `http:` / `requests:` — method, path(s), headers, body, matchers,
//     extractors, `matchers-condition`
//   * `dns:` — query name/type with matchers
//   * `tcp:` — host/port/hex payload with matchers
//   * matchers: `word`, `regex`, `status`, `size`, `binary`, and nested
//     `and`/`or` groups; `negative: true` inverts a matcher
//   * extractors: `regex` with a capture group
//
// Not reproduced natively (reported, never silently ignored): `file:`,
// `code:`, `javascript:`, `headless:`, `websocket:`, `ssl:` and `network:`
// request bodies, and DSL matchers.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

use super::{
    ExecutionCtx, FrameworkAdapter, Protocol, Severity, Template, TemplateOption, TemplateResult,
};

/// The nuclei adapter.
pub(crate) static NUCLEI: NucleiAdapter = NucleiAdapter;

/// Adapter for ProjectDiscovery nuclei templates.
pub(crate) struct NucleiAdapter;

#[async_trait::async_trait]
impl FrameworkAdapter for NucleiAdapter {
    fn id(&self) -> &'static str {
        "nuclei"
    }

    fn display_name(&self) -> &'static str {
        "Nuclei"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["yaml", "yml"]
    }

    fn sniff(&self, source: &str, _: &Path) -> bool {
        // A nuclei template carries a top-level `id:` and an `info:` block,
        // and the protocol block (`http:`/`dns:`/`tcp:`) is what makes it
        // executable. Require the protocol block so a plain YAML manifest is
        // not mistaken for a template. A bare protocol block (no `id:`/`info:`)
        // also counts: `http:`/`dns:`/`tcp:`/`requests:` keys are nuclei-shaped
        // enough to be unambiguous, and a minimal hand-written template should
        // not be rejected for metadata it doesn't run on.
        let Ok(doc) = serde_yaml_ng::from_str::<YamlTemplate>(source) else {
            return false;
        };
        doc.has_protocol()
    }

    fn parse(&self, source: &str, path: &Path) -> Result<Template> {
        let doc: YamlTemplate = serde_yaml_ng::from_str(source)
            .with_context(|| format!("parse nuclei template {path:?}"))?;

        let info = doc.info.clone().unwrap_or_else(Default::default);
        let name = match info.name {
            Some(n) if !n.trim().is_empty() => n,
            _ => doc
                .id
                .clone()
                .unwrap_or_else(|| "nuclei template".to_string()),
        };

        let mut options: Vec<TemplateOption> = Vec::new();
        for (key, value) in &doc.variables {
            let mut opt = TemplateOption::new(key, value, &format!("nuclei variable '{key}'"));
            opt.required = false;
            options.push(opt);
        }

        let severity = Severity::parse(info.severity.as_deref().unwrap_or("info"));
        let default_port = doc
            .http
            .as_ref()
            .and_then(|blocks| blocks.first())
            .and_then(|b| b.port);

        let protocol = build_protocol(&doc);
        let http_based = matches!(protocol, Protocol::Http(_) | Protocol::Combined { .. });

        Ok(Template {
            framework: "nuclei".to_string(),
            name,
            description: info.description.unwrap_or_else(String::new),
            authors: info
                .author
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
            references: info
                .reference
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
            tags: info
                .tags
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new)
                .iter()
                .flat_map(|t| t.split(',').map(|s| s.trim().to_string()))
                .filter(|t| !t.is_empty())
                .collect(),
            severity,
            disclosure_date: None,
            default_port,
            category: "scanners".to_string(),
            options,
            protocol,
            http_based,
        })
    }

    fn executable(&self) -> bool {
        true
    }

    async fn execute(
        &self,
        template: &Template,
        ctx: &ExecutionCtx<'_>,
    ) -> Result<Vec<TemplateResult>> {
        match &template.protocol {
            Protocol::Http(blocks) => execute_http(template, blocks, ctx).await,
            Protocol::Dns(specs) => execute_dns_all(template, specs, ctx).await,
            Protocol::Tcp(specs) => execute_tcp_all(template, specs, ctx).await,
            Protocol::Combined { http, dns, tcp } => {
                let mut results = Vec::new();
                if !http.is_empty() {
                    results.extend(execute_http(template, http, ctx).await?);
                }
                if !dns.is_empty() {
                    results.extend(execute_dns_all(template, dns, ctx).await?);
                }
                if !tcp.is_empty() {
                    results.extend(execute_tcp_all(template, tcp, ctx).await?);
                }
                Ok(results)
            }
            Protocol::None => Ok(Vec::new()),
        }
    }
}

// ── Public template model ───────────────────────────────────────────────

/// How several matchers combine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Condition {
    /// Every matcher must fire.
    And,
    /// At least one matcher must fire.
    Or,
}

impl Condition {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "and" => Condition::And,
            _ => Condition::Or,
        }
    }
}

/// Which part of the response a matcher looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MatchPart {
    /// Response body (the default).
    Body,
    /// Response headers.
    Header,
    /// Body and headers together.
    All,
}

impl MatchPart {
    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "header" => MatchPart::Header,
            "all" => MatchPart::All,
            _ => MatchPart::Body,
        }
    }
}

/// A single matcher.
#[derive(Debug, Clone)]
pub(crate) struct Matcher {
    /// What kind of check this is.
    pub kind: MatcherKind,
    /// `negative: true` — the matcher must NOT fire.
    pub negative: bool,
    /// Which part of the response is inspected.
    pub part: MatchPart,
    /// Case-sensitive `word`/`regex`/`binary` matching. Nuclei matchers are
    /// case-sensitive by default; a template sets `case_sensitive: false` to
    /// fold ASCII case.
    pub case_sensitive: bool,
}

/// The check a matcher performs.
#[derive(Debug, Clone)]
pub(crate) enum MatcherKind {
    /// Substring(s) present in the response.
    Word(Vec<String>),
    /// Regular expression(s) matching the response.
    Regex(Vec<String>),
    /// HTTP status code(s) that count as a hit.
    Status(Vec<u16>),
    /// Response length(s) that count as a hit.
    Size(Vec<u64>),
    /// Hex-encoded byte pattern(s).
    Binary(Vec<String>),
    /// Nested group of matchers.
    Group(Vec<Matcher>, Condition),
    /// DSL matcher — a minimal expression set (see `eval_dsl_expr`), combined
    /// with the matcher's own `condition`.
    Dsl(Vec<String>, Condition),
    /// An unrecognised matcher `type:`. Never fires — not even negated: an
    /// unknown matcher must not silently pass a template.
    Unknown(String),
}

/// Which extraction strategy an extractor uses (nuclei `type:`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtractorKind {
    /// Regular-expression capture (the nuclei default).
    Regex,
    /// Key/value lookup against response headers.
    Kval,
    /// JSON field lookup — degraded to regex capture in this bridge.
    Json,
    /// DSL expression — not reproduced natively for extractors.
    Dsl,
    /// XPath query — degraded to regex capture in this bridge.
    Xpath,
}

impl ExtractorKind {
    /// Map a nuclei extractor `type:` onto a strategy. Absent/unknown → `Regex`
    /// (the nuclei default), so templates without a `type:` keep their current
    /// behaviour.
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("kval") => ExtractorKind::Kval,
            Some("json") => ExtractorKind::Json,
            Some("dsl") => ExtractorKind::Dsl,
            Some("xpath") => ExtractorKind::Xpath,
            _ => ExtractorKind::Regex,
        }
    }
}

/// A value extractor.
#[derive(Debug, Clone)]
pub(crate) struct Extractor {
    /// The extraction strategy (nuclei `type:`).
    pub kind: ExtractorKind,
    /// Regular expressions to run against the response — or, for `kval`, the
    /// response-header keys to pull.
    pub regexes: Vec<String>,
    /// Capture group to keep (0 = whole match).
    pub group: u32,
    /// Name the extracted value is stored under.
    pub name: Option<String>,
}

/// One HTTP request block of a nuclei template.
#[derive(Debug, Clone)]
pub(crate) struct HttpRequest {
    /// HTTP method.
    pub method: String,
    /// Request paths — every one is tried, like nuclei does.
    pub paths: Vec<String>,
    /// Extra request headers.
    pub headers: BTreeMap<String, String>,
    /// Request body.
    pub body: Option<String>,
    /// Target port (overrides the framework default).
    pub port: Option<u16>,
    /// How the matchers combine.
    pub condition: Condition,
    /// The matchers.
    pub matchers: Vec<Matcher>,
    /// The extractors.
    pub extractors: Vec<Extractor>,
}

/// A DNS request block of a nuclei template.
#[derive(Debug, Clone)]
pub(crate) struct DnsRequest {
    /// Query name (`{{FQDN}}` is interpolated).
    pub name: String,
    /// Query type (`A`, `AAAA`, …).
    pub query_type: String,
    /// The matchers.
    pub matchers: Vec<Matcher>,
}

/// A TCP request block of a nuclei template.
#[derive(Debug, Clone)]
pub(crate) struct TcpRequest {
    /// Target host (overrides the framework target).
    pub host: Option<String>,
    /// Target port.
    pub port: Option<u16>,
    /// Hex-encoded payload to send.
    pub payload: Option<Vec<u8>>,
    /// How many bytes to read back.
    pub read: u32,
    /// The matchers.
    pub matchers: Vec<Matcher>,
}

// ── YAML wire format ───────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
struct YamlTemplate {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    info: Option<YamlInfo>,
    #[serde(default)]
    variables: BTreeMap<String, String>,
    #[serde(default)]
    http: Option<Vec<YamlHttp>>,
    #[serde(default)]
    requests: Option<Vec<YamlHttp>>,
    #[serde(default)]
    dns: Option<Vec<YamlDns>>,
    #[serde(default)]
    tcp: Option<Vec<YamlTcp>>,
}

impl YamlTemplate {
    /// Does the template carry an executable protocol block?
    fn has_protocol(&self) -> bool {
        self.http.as_ref().is_some_and(|b| !b.is_empty())
            || self.requests.as_ref().is_some_and(|b| !b.is_empty())
            || self.dns.as_ref().is_some_and(|b| !b.is_empty())
            || self.tcp.as_ref().is_some_and(|b| !b.is_empty())
    }

    /// The HTTP blocks, accepting both the legacy `http:` and the newer
    /// `requests:` key.
    fn http_blocks(&self) -> &[YamlHttp] {
        match (&self.http, &self.requests) {
            (Some(b), _) if !b.is_empty() => b,
            (_, Some(b)) if !b.is_empty() => b,
            _ => &[],
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize)]
struct YamlInfo {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    author: Option<StringOrList>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    reference: Option<StringOrList>,
    #[serde(default)]
    tags: Option<StringOrList>,
}

/// Nuclei accepts a bare string or a list in several metadata fields.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum StringOrList {
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringOrList::One(s) => vec![s],
            StringOrList::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
struct YamlHttp {
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<StringOrList>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(rename = "matchers-condition", default)]
    matchers_condition: Option<String>,
    #[serde(default)]
    matchers: Vec<YamlMatcher>,
    #[serde(default)]
    extractors: Vec<YamlExtractor>,
}

#[derive(Debug, Deserialize)]
struct YamlMatcher {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    words: Option<StringOrList>,
    #[serde(default)]
    regex: Option<StringOrList>,
    #[serde(default)]
    status: Option<Vec<u16>>,
    #[serde(default)]
    size: Option<Vec<u64>>,
    #[serde(default)]
    binary: Option<StringOrList>,
    #[serde(default)]
    dsl: Option<StringOrList>,
    #[serde(default)]
    matchers: Option<Vec<YamlMatcher>>,
    #[serde(default)]
    condition: Option<String>,
    #[serde(default)]
    negative: Option<bool>,
    #[serde(default)]
    part: Option<String>,
    #[serde(default)]
    case_sensitive: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct YamlExtractor {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    regex: Option<StringOrList>,
    #[serde(default)]
    group: Option<u32>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct YamlDns {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    query_type: Option<String>,
    #[serde(default)]
    matchers: Vec<YamlMatcher>,
}

#[derive(Debug, Deserialize)]
struct YamlTcp {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    inputs: Option<YamlTcpInputs>,
    #[serde(default)]
    read: Option<u32>,
    #[serde(default)]
    matchers: Vec<YamlMatcher>,
}

/// Nuclei `tcp.inputs`: a bare string or a list of items.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum YamlTcpInputs {
    One(String),
    Many(Vec<YamlTcpInputItem>),
}

/// One `tcp.inputs` list item: a plain string or a `{data, hex}` map.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum YamlTcpInputItem {
    Text(String),
    Map(YamlTcpInputMap),
}

#[derive(Debug, Deserialize)]
struct YamlTcpInputMap {
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    hex: Option<bool>,
}

// ── Conversion ──────────────────────────────────────────────────────────

fn build_protocol(doc: &YamlTemplate) -> Protocol {
    // Every block of every protocol kind is kept: a template may carry
    // several `dns:`/`tcp:` blocks and may mix `http:` with `dns:`/`tcp:`.
    let http: Vec<HttpRequest> = doc
        .http_blocks()
        .iter()
        .map(|b| HttpRequest {
            method: b
                .method
                .clone()
                .unwrap_or_else(|| "GET".to_string())
                .to_uppercase(),
            paths: b
                .path
                .clone()
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
            headers: b.headers.clone(),
            body: b.body.clone(),
            port: b.port,
            condition: b
                .matchers_condition
                .as_deref()
                .map(Condition::parse)
                .unwrap_or(Condition::Or),
            matchers: b.matchers.iter().map(convert_matcher).collect(),
            extractors: b.extractors.iter().map(convert_extractor).collect(),
        })
        .collect();
    let dns: Vec<DnsRequest> = doc
        .dns
        .as_ref()
        .map(|blocks| {
            blocks
                .iter()
                .map(|d| DnsRequest {
                    name: d.name.clone().unwrap_or_else(String::new),
                    query_type: d
                        .query_type
                        .clone()
                        .unwrap_or_else(|| "A".to_string())
                        .to_uppercase(),
                    matchers: d.matchers.iter().map(convert_matcher).collect(),
                })
                .collect()
        })
        .unwrap_or_else(Vec::new);
    let tcp: Vec<TcpRequest> = doc
        .tcp
        .as_ref()
        .map(|blocks| {
            blocks
                .iter()
                .map(|t| TcpRequest {
                    host: t.host.clone(),
                    port: t.port,
                    payload: decode_tcp_inputs(t.inputs.as_ref()),
                    read: t.read.unwrap_or(1024),
                    matchers: t.matchers.iter().map(convert_matcher).collect(),
                })
                .collect()
        })
        .unwrap_or_else(Vec::new);

    let kinds = [http.is_empty(), dns.is_empty(), tcp.is_empty()]
        .iter()
        .filter(|empty| !**empty)
        .count();
    match kinds {
        0 => Protocol::None,
        1 => {
            if !http.is_empty() {
                Protocol::Http(http)
            } else if !dns.is_empty() {
                Protocol::Dns(dns)
            } else {
                Protocol::Tcp(tcp)
            }
        }
        _ => Protocol::Combined { http, dns, tcp },
    }
}

/// Decode nuclei `tcp.inputs` into the bytes to send.
///
/// Accepts both the bare-string form and the list form (`- data: "..."`,
/// optionally with `hex: true`). Text is sent verbatim — hex-looking ASCII
/// (`deadbeef`) is NOT decoded; hex decoding happens only for an explicit
/// `hex: true` item or a `0x`-prefixed bare string.
fn decode_tcp_inputs(inputs: Option<&YamlTcpInputs>) -> Option<Vec<u8>> {
    let inputs = inputs?;
    let mut out: Vec<u8> = Vec::new();
    match inputs {
        YamlTcpInputs::One(text) => {
            if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                match decode_hex(hex) {
                    Some(bytes) => out.extend_from_slice(&bytes),
                    None => {
                        tracing::warn!(
                            "nuclei: 0x-prefixed TCP input is not valid hex; sending as text"
                        );
                        out.extend_from_slice(text.as_bytes());
                    }
                }
            } else {
                out.extend_from_slice(text.as_bytes());
            }
        }
        YamlTcpInputs::Many(items) => {
            for item in items {
                match item {
                    YamlTcpInputItem::Text(text) => out.extend_from_slice(text.as_bytes()),
                    YamlTcpInputItem::Map(map) => {
                        let data = map.data.as_deref().unwrap_or("");
                        if map.hex.unwrap_or(false) {
                            match decode_hex(data) {
                                Some(bytes) => out.extend_from_slice(&bytes),
                                None => {
                                    tracing::warn!(
                                        "nuclei: hex:true TCP input is not valid hex; sending as text"
                                    );
                                    out.extend_from_slice(data.as_bytes());
                                }
                            }
                        } else {
                            out.extend_from_slice(data.as_bytes());
                        }
                    }
                }
            }
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn convert_matcher(m: &YamlMatcher) -> Matcher {
    let kind = m
        .kind
        .clone()
        .unwrap_or_else(String::new)
        .to_ascii_lowercase();
    let inner_condition = m
        .condition
        .as_deref()
        .map(Condition::parse)
        .unwrap_or(Condition::Or);
    let negative = m.negative.unwrap_or(false);
    let part = m
        .part
        .as_deref()
        .map(MatchPart::parse)
        .unwrap_or(MatchPart::Body);
    // Nuclei matchers are case-sensitive unless the template opts out.
    let case_sensitive = match m.case_sensitive {
        Some(cs) => cs,
        None => true,
    };

    let kind = match kind.as_str() {
        "word" => MatcherKind::Word(
            m.words
                .clone()
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
        ),
        "regex" => MatcherKind::Regex(
            m.regex
                .clone()
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
        ),
        "status" => MatcherKind::Status(m.status.clone().unwrap_or_else(Vec::new)),
        "size" => MatcherKind::Size(m.size.clone().unwrap_or_else(Vec::new)),
        "binary" => MatcherKind::Binary(
            m.binary
                .clone()
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
        ),
        "dsl" => MatcherKind::Dsl(
            m.dsl
                .clone()
                .map(StringOrList::into_vec)
                .unwrap_or_else(Vec::new),
            inner_condition,
        ),
        "and" | "or" => {
            // A matcher *group*: the sub-matchers combine with the group's own
            // type (`and` → all must fire, `or` → any).
            let subs: Vec<Matcher> = m
                .matchers
                .as_ref()
                .map(|list| list.iter().map(convert_matcher).collect())
                .unwrap_or_else(Vec::new);
            let group_condition = if kind == "and" {
                Condition::And
            } else {
                inner_condition
            };
            MatcherKind::Group(subs, group_condition)
        }
        other => MatcherKind::Unknown(other.to_string()),
    };

    Matcher {
        kind,
        negative,
        part,
        case_sensitive,
    }
}

fn convert_extractor(e: &YamlExtractor) -> Extractor {
    Extractor {
        kind: ExtractorKind::parse(e.kind.as_deref()),
        regexes: e
            .regex
            .clone()
            .map(StringOrList::into_vec)
            .unwrap_or_else(Vec::new),
        group: e.group.unwrap_or(0),
        name: e.name.clone(),
    }
}

/// Decode a hex string (`48656c6c6f`) into bytes. Returns `None` when the
/// input is not valid hex.
fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hex = std::str::from_utf8(&bytes[i..i + 2]).ok()?;
        let byte = u8::from_str_radix(hex, 16).ok()?;
        out.push(byte);
        i += 2;
    }
    Some(out)
}

// ── Variable interpolation ──────────────────────────────────────────────

/// Build the `{{var}}` substitution map for a run: template option defaults
/// first, then operator-supplied `ctx.variables`, which override the defaults
/// so a `setg`/API-supplied value wins over the template's baked-in default.
fn run_vars(template: &Template, ctx: &ExecutionCtx<'_>) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for opt in &template.options {
        vars.insert(opt.name.clone(), opt.default.clone());
    }
    for (name, value) in &ctx.variables {
        vars.insert(name.clone(), value.clone());
    }
    vars
}

/// Replace nuclei's `{{...}}` placeholders.
///
/// Built-ins: `BaseURL`, `Host`, `Hostname`, `Port`, `Path`, `Scheme`,
/// `RootURL`, `FQDN`. Template variables and operator-supplied values are
/// substituted too (exact, then case-insensitive).
pub(crate) fn interpolate(
    input: &str,
    ctx: &ExecutionCtx<'_>,
    vars: &BTreeMap<String, String>,
) -> String {
    let base = ctx.base_url();
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        if let Some(prefix) = rest.get(..start) {
            out.push_str(prefix);
        }
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            if let Some(tail) = rest.get(start..) {
                out.push_str(tail);
            }
            return out;
        };
        let key = after[..end].trim();
        out.push_str(&resolve_variable(key, ctx, vars, &base));
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn resolve_variable(
    key: &str,
    ctx: &ExecutionCtx<'_>,
    vars: &BTreeMap<String, String>,
    base: &str,
) -> String {
    match key.to_ascii_lowercase().as_str() {
        "baseurl" => base.to_string(),
        "rooturl" => base.to_string(),
        "host" | "hostname" => ctx.host.to_string(),
        "port" => ctx.port.to_string(),
        "path" => "/".to_string(),
        "scheme" => ctx.scheme.to_string(),
        "fqdn" => ctx.host.to_string(),
        _ => {
            if let Some(v) = vars.get(key) {
                return v.clone();
            }
            let lower = key.to_ascii_lowercase();
            for (k, v) in vars {
                if k.to_ascii_lowercase() == lower {
                    return v.clone();
                }
            }
            format!("{{{{{key}}}}}")
        }
    }
}

// ── Matcher evaluation ──────────────────────────────────────────────────

/// The response a matcher is evaluated against.
struct ResponseView<'a> {
    status: Option<u16>,
    body: &'a str,
    /// Raw response-body bytes (pre-lossy-conversion). Binary matchers search
    /// these so patterns containing bytes ≥ 0x80 can actually match.
    body_bytes: &'a [u8],
    headers: &'a BTreeMap<String, String>,
}

impl<'a> ResponseView<'a> {
    /// The text a matcher inspects for the given part.
    fn text(&self, part: MatchPart) -> String {
        match part {
            MatchPart::Body => self.body.to_string(),
            MatchPart::Header => self
                .headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\n"))
                .collect::<String>(),
            MatchPart::All => {
                let mut s = self.body.to_string();
                s.push('\n');
                s.push_str(
                    &self
                        .headers
                        .iter()
                        .map(|(k, v)| format!("{k}: {v}\n"))
                        .collect::<String>(),
                );
                s
            }
        }
    }

    /// Raw bytes a binary matcher inspects for the given part.
    fn bytes(&self, part: MatchPart) -> Vec<u8> {
        match part {
            MatchPart::Body => self.body_bytes.to_vec(),
            MatchPart::Header => self
                .headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\n"))
                .collect::<String>()
                .into_bytes(),
            MatchPart::All => {
                let mut v = self.body_bytes.to_vec();
                v.push(b'\n');
                v.extend_from_slice(
                    self.headers
                        .iter()
                        .map(|(k, val)| format!("{k}: {val}\n"))
                        .collect::<String>()
                        .as_bytes(),
                );
                v
            }
        }
    }
}

/// Byte-substring search (ASCII case-folding when `case_sensitive` is false).
fn contains_bytes(haystack: &[u8], needle: &[u8], case_sensitive: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    if case_sensitive {
        haystack.windows(needle.len()).any(|w| w == needle)
    } else {
        let folded_hay: Vec<u8> = haystack.iter().map(|b| b.to_ascii_lowercase()).collect();
        let folded_needle: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
        folded_hay
            .windows(folded_needle.len())
            .any(|w| w == folded_needle.as_slice())
    }
}

/// Evaluate one matcher against a response.
fn eval_matcher(matcher: &Matcher, view: &ResponseView<'_>) -> bool {
    // Unknown matcher types and matchers with no configured patterns never
    // fire — even when negated. (`negative: true` on an unrecognised matcher
    // used to invert `false` into a pass, so unknown templates "matched".)
    if let MatcherKind::Unknown(kind) = &matcher.kind {
        tracing::debug!("nuclei: unknown matcher type '{kind}' — treating as non-matching");
        return false;
    }
    let configured = match &matcher.kind {
        MatcherKind::Word(w) => !w.is_empty(),
        MatcherKind::Regex(p) => !p.is_empty(),
        MatcherKind::Status(c) => !c.is_empty(),
        MatcherKind::Size(s) => !s.is_empty(),
        MatcherKind::Binary(p) => !p.is_empty(),
        MatcherKind::Group(subs, _) => !subs.is_empty(),
        MatcherKind::Dsl(e, _) => !e.is_empty(),
        MatcherKind::Unknown(_) => false,
    };
    if !configured {
        return false;
    }
    let fired = match &matcher.kind {
        MatcherKind::Word(words) => {
            if matcher.case_sensitive {
                let haystack = view.text(matcher.part);
                words.iter().any(|w| haystack.contains(w))
            } else {
                let haystack = view.text(matcher.part).to_ascii_lowercase();
                words
                    .iter()
                    .any(|w| haystack.contains(&w.to_ascii_lowercase()))
            }
        }
        MatcherKind::Regex(patterns) => {
            let haystack = view.text(matcher.part);
            patterns.iter().any(|p| {
                // Case-insensitive matchers compile with the inline `(?i)` flag.
                let pattern = if matcher.case_sensitive {
                    p.clone()
                } else {
                    format!("(?i){p}")
                };
                match regex::Regex::new(&pattern) {
                    Ok(re) => re.is_match(&haystack),
                    Err(e) => {
                        tracing::debug!("nuclei: invalid regex '{p}': {e}");
                        false
                    }
                }
            })
        }
        MatcherKind::Status(codes) => match view.status {
            Some(status) => codes.contains(&status),
            None => false,
        },
        MatcherKind::Size(sizes) => {
            let len = view.body.len() as u64; // audit-allow: byte length fits in u64
            sizes.contains(&len)
        }
        MatcherKind::Binary(patterns) => {
            // Search raw bytes: converting pattern bytes through `char` made
            // every byte ≥ 0x80 unmatchable (Latin-1 chars UTF-8-expand).
            let haystack = view.bytes(matcher.part);
            patterns.iter().any(|p| match decode_hex(p) {
                Some(bytes) => contains_bytes(&haystack, &bytes, matcher.case_sensitive),
                None => false,
            })
        }
        MatcherKind::Group(subs, condition) => match condition {
            Condition::And => subs.iter().all(|s| eval_matcher(s, view)),
            Condition::Or => subs.iter().any(|s| eval_matcher(s, view)),
        },
        MatcherKind::Dsl(expressions, condition) => {
            if expressions.is_empty() {
                false
            } else {
                match condition {
                    Condition::And => expressions.iter().all(|e| eval_dsl_expr(e, view)),
                    Condition::Or => expressions.iter().any(|e| eval_dsl_expr(e, view)),
                }
            }
        }
        MatcherKind::Unknown(_) => false,
    };
    if matcher.negative { !fired } else { fired }
}

// ── Minimal nuclei-DSL matcher evaluator ─────────────────────────────────
//
// A full nuclei DSL engine (govaluate plus 200+ helpers) is out of scope for
// a template bridge, so this reproduces only the handful of idioms the vast
// majority of `type: dsl` matchers use. Anything it cannot parse evaluates to
// `false` — conservative, never a false positive. Grammar, per expression:
//
//   expr   := or
//   or     := and ("||" and)*
//   and    := atom ("&&" atom)*
//   atom   := "true" | "false"
//           | "contains(" source "," STRING ")"
//           | number_term CMP INT
//   source := "body" | "tolower(body)"      (tolower folds the body only)
//   number_term := "status_code" | "len(body)" | INT
//   CMP    := "==" | "!=" | ">=" | "<=" | ">" | "<"
//
// Not supported (→ false): grouping parentheses, header/duration terms, regex
// helpers and arithmetic. `&&`/`||` must not appear inside a string literal.

/// Evaluate one DSL expression string against the response.
fn eval_dsl_expr(expr: &str, view: &ResponseView<'_>) -> bool {
    let expr = expr.trim();
    if expr.contains("||") {
        return expr.split("||").any(|part| eval_dsl_expr(part, view));
    }
    if expr.contains("&&") {
        return expr.split("&&").all(|part| eval_dsl_expr(part, view));
    }
    eval_dsl_atom(expr, view)
}

/// Evaluate a single DSL atom (already split on `&&`/`||`).
fn eval_dsl_atom(atom: &str, view: &ResponseView<'_>) -> bool {
    let atom = atom.trim();
    match atom {
        "true" => return true,
        "false" => return false,
        _ => {}
    }
    if let Some(inner) = atom
        .strip_prefix("contains(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return eval_dsl_contains(inner, view);
    }
    // Longest operators first so `>=`/`<=`/`==`/`!=` win over `>`/`<`.
    for op in ["==", "!=", ">=", "<=", ">", "<"] {
        if let Some(idx) = atom.find(op) {
            let (lhs, rhs) = match (atom.get(..idx), atom.get(idx + op.len()..)) {
                (Some(l), Some(r)) => (l.trim(), r.trim()),
                _ => continue,
            };
            return eval_dsl_compare(lhs, op, rhs, view);
        }
    }
    false
}

/// Evaluate `contains(<source>, "<needle>")`.
fn eval_dsl_contains(args: &str, view: &ResponseView<'_>) -> bool {
    let Some(comma) = args.find(',') else {
        return false;
    };
    let (source, needle_raw) = match (args.get(..comma), args.get(comma + 1..)) {
        (Some(s), Some(n)) => (s.trim(), n.trim()),
        _ => return false,
    };
    let Some(needle) = dsl_string_literal(needle_raw) else {
        return false;
    };
    match source {
        "tolower(body)" => view.body.to_ascii_lowercase().contains(&needle),
        "body" => view.body.contains(&needle),
        _ => false,
    }
}

/// Resolve a DSL comparison `<number_term> <op> <int-literal>`.
fn eval_dsl_compare(lhs: &str, op: &str, rhs: &str, view: &ResponseView<'_>) -> bool {
    match (dsl_number_term(lhs, view), rhs.parse::<i64>()) {
        (Some(l), Ok(r)) => match op {
            "==" => l == r,
            "!=" => l != r,
            ">=" => l >= r,
            "<=" => l <= r,
            ">" => l > r,
            "<" => l < r,
            _ => false,
        },
        _ => false,
    }
}

/// Resolve a DSL numeric term to an integer, or `None` when it isn't modelled.
fn dsl_number_term(term: &str, view: &ResponseView<'_>) -> Option<i64> {
    match term.trim() {
        "status_code" => view.status.map(i64::from),
        "len(body)" => i64::try_from(view.body.len()).ok(),
        other => other.parse::<i64>().ok(),
    }
}

/// Extract the contents of a single- or double-quoted string literal.
fn dsl_string_literal(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let bytes = raw.as_bytes();
    let first = bytes.first().copied()?;
    let last = bytes.last().copied()?;
    if raw.len() >= 2 && (first == b'"' || first == b'\'') && last == first {
        return raw.get(1..raw.len() - 1).map(str::to_string);
    }
    None
}

/// Evaluate a matcher set with the given combination.
fn eval_matchers(matchers: &[Matcher], condition: Condition, view: &ResponseView<'_>) -> bool {
    if matchers.is_empty() {
        return false;
    }
    match condition {
        Condition::And => matchers.iter().all(|m| eval_matcher(m, view)),
        Condition::Or => matchers.iter().any(|m| eval_matcher(m, view)),
    }
}

/// Run the extractors over a response.
fn run_extractors(
    extractors: &[Extractor],
    view: &ResponseView<'_>,
    out: &mut BTreeMap<String, String>,
) {
    for (idx, extractor) in extractors.iter().enumerate() {
        // `kval` reads response-header values by key (nuclei normalises `-` to
        // `_`). The bridge models no separate key list, so the extractor's
        // string list is reused as the header keys. Every other kind runs the
        // regex engine: `regex` is native, `json`/`xpath` have no engine here
        // and degrade to regex capture, and `dsl` carries no regex (→ nothing).
        if extractor.kind == ExtractorKind::Kval {
            for key in &extractor.regexes {
                let want = key.trim().to_ascii_lowercase().replace('-', "_");
                for (hk, hv) in view.headers.iter() {
                    if hk.to_ascii_lowercase().replace('-', "_") == want {
                        let name = match &extractor.name {
                            Some(n) => n.clone(),
                            None => key.clone(),
                        };
                        out.insert(name, hv.clone());
                    }
                }
            }
            continue;
        }
        let haystack = view.text(MatchPart::All);
        for pattern in &extractor.regexes {
            let Ok(re) = regex::Regex::new(pattern) else {
                continue;
            };
            for caps in re.captures_iter(&haystack) {
                let group = extractor.group as usize; // audit-allow: capture index fits in usize
                // No fallback to the whole match: a missing capture group
                // means the extractor failed, not that group 0 is the value.
                let captured = caps.get(group);
                if captured.is_none() {
                    tracing::debug!(
                        "nuclei: extractor group {group} not present in match — skipping"
                    );
                }
                if let Some(m) = captured {
                    let key = extractor
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("extracted_{idx}"));
                    out.insert(key, m.as_str().to_string());
                }
            }
        }
    }
}

// ── Native execution ────────────────────────────────────────────────────

/// Retarget an absolute template URL to the operator's host:port.
///
/// If the URL authority already names the operator host it is returned
/// unchanged; otherwise the authority is replaced (the template's scheme and
/// path/query are kept). This prevents a template from exfiltrating the probe
/// — headers and body included — to a third-party host baked into the file.
fn retarget_to_operator(url: &str, ctx: &ExecutionCtx<'_>, port: u16) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = &url[scheme_end + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];
    // Strip userinfo, then brackets/port to get the bare host.
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let bare_host = if let Some(bracketed) = hostport.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    if bare_host.eq_ignore_ascii_case(ctx.host.trim_matches(|c| c == '[' || c == ']')) {
        return url.to_string();
    }
    let scheme = &url[..scheme_end];
    let new_authority = crate::utils::network::format_host_port(ctx.host, port);
    format!("{scheme}://{new_authority}{rest}")
}

async fn execute_http(
    template: &Template,
    blocks: &[HttpRequest],
    ctx: &ExecutionCtx<'_>,
) -> Result<Vec<TemplateResult>> {
    let mut results = Vec::new();
    let vars = run_vars(template, ctx);

    // `insecure` turns TLS verification fully off (invalid certs AND
    // hostnames). permissive() already accepts invalid certs unless the
    // operator launched with `--strict-tls`, so OR-ing `ctx.insecure` in leaves
    // the non-insecure path identical to the old build_http_client() behaviour
    // while letting a template run against a self-signed target on opt-in.
    let mut opts = crate::utils::network::HttpClientOpts::permissive();
    opts.accept_invalid_certs |= ctx.insecure;
    opts.accept_invalid_hostnames |= ctx.insecure;
    // Match build_http_client()'s shared-client idle timeout so a long sweep
    // doesn't accumulate idle keep-alives across many distinct hosts.
    opts.pool_idle_timeout = Some(Duration::from_secs(30));
    let client = crate::utils::network::build_http_client_with(ctx.timeout, opts)
        .context("build HTTP client for nuclei template")?;

    for block in blocks {
        for path in &block.paths {
            let port = block.port.unwrap_or(ctx.port);
            let rendered = interpolate(path, ctx, &vars);
            let url = if rendered.starts_with("http://") || rendered.starts_with("https://") {
                // Absolute template URLs are retargeted to the operator's
                // host: a template must not silently send the probe (and its
                // headers/body) to a third-party host baked into the file.
                retarget_to_operator(&rendered, ctx, port)
            } else {
                let authority = crate::utils::network::format_host_port(ctx.host, port);
                let base = format!("{}://{}", ctx.scheme, authority);
                format!("{base}{rendered}")
            };

            let method = reqwest::Method::from_bytes(block.method.as_bytes())
                .unwrap_or(reqwest::Method::GET);
            let mut req = client.request(method, &url);
            for (k, v) in &block.headers {
                let name = interpolate(k, ctx, &vars);
                let value = interpolate(v, ctx, &vars);
                req = req.header(&name, &value);
            }
            if let Some(body) = &block.body {
                let rendered = interpolate(body, ctx, &vars);
                req = req.body(rendered);
            }

            let response = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    crate::meprintln!("[!] nuclei request to {url} failed: {e}");
                    continue;
                }
            };
            let status = response.status().as_u16();
            let mut headers = BTreeMap::new();
            for (k, v) in response.headers() {
                match v.to_str() {
                    Ok(value) => {
                        headers.insert(k.as_str().to_string(), value.to_string());
                    }
                    Err(e) => {
                        crate::meprintln!("[!] nuclei non-utf8 header '{k}' from {url}: {e}");
                    }
                }
            }
            // Capped read: an unbounded `.text()` lets a hostile server OOM
            // the runner. Body-read errors are surfaced and the path skipped
            // rather than evaluating matchers against an empty body.
            let body = match crate::utils::network::read_http_body_text_capped(
                response,
                crate::utils::network::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(text) => text,
                Err(e) => {
                    crate::meprintln!("[!] nuclei response body from {url} unreadable: {e}");
                    continue;
                }
            };

            let view = ResponseView {
                status: Some(status),
                body: &body,
                body_bytes: body.as_bytes(),
                headers: &headers,
            };
            let matched = eval_matchers(&block.matchers, block.condition, &view);
            let mut extracted = BTreeMap::new();
            run_extractors(&block.extractors, &view, &mut extracted);

            let message = if matched {
                format!("{} matched on {url}", template.name)
            } else {
                format!("{} did not match on {url}", template.name)
            };
            results.push(TemplateResult {
                matched,
                message,
                severity: template.severity,
                extracted,
                evidence: Some(format!("HTTP {status} · {} bytes", body.len())),
            });
        }
    }
    Ok(results)
}

async fn execute_dns_all(
    template: &Template,
    specs: &[DnsRequest],
    ctx: &ExecutionCtx<'_>,
) -> Result<Vec<TemplateResult>> {
    let mut results = Vec::new();
    for spec in specs {
        let vars = run_vars(template, ctx);
        let name = interpolate(&spec.name, ctx, &vars);
        // Honour the template's query_type (TXT/MX/CNAME/…): running a TXT
        // template against an A/AAAA answer evaluates the wrong record set.
        match hickory_resolver::lookup(&name, &spec.query_type, ctx.timeout).await {
            Ok(body) => {
                let headers = BTreeMap::new();
                let view = ResponseView {
                    status: None,
                    body: &body,
                    body_bytes: body.as_bytes(),
                    headers: &headers,
                };
                let matched = eval_matchers(&spec.matchers, Condition::Or, &view);
                results.push(TemplateResult {
                    matched,
                    message: format!("{} → DNS {} {}", template.name, spec.query_type, name),
                    severity: template.severity,
                    extracted: BTreeMap::new(),
                    evidence: Some(format!("{} bytes", body.len())),
                });
            }
            Err(e) => {
                crate::meprintln!(
                    "[!] nuclei DNS {} query for {name} failed: {e}",
                    spec.query_type
                );
                results.push(TemplateResult {
                    matched: false,
                    message: format!(
                        "{} → DNS {} {} (error: {e})",
                        template.name, spec.query_type, name
                    ),
                    severity: template.severity,
                    extracted: BTreeMap::new(),
                    evidence: Some(format!("error: {e}")),
                });
            }
        }
    }
    Ok(results)
}

async fn execute_tcp_all(
    template: &Template,
    specs: &[TcpRequest],
    ctx: &ExecutionCtx<'_>,
) -> Result<Vec<TemplateResult>> {
    let mut results = Vec::new();
    for spec in specs {
        results.push(execute_tcp_one(template, spec, ctx).await?);
    }
    Ok(results)
}

async fn execute_tcp_one(
    template: &Template,
    spec: &TcpRequest,
    ctx: &ExecutionCtx<'_>,
) -> Result<TemplateResult> {
    let vars = run_vars(template, ctx);
    let host = spec
        .host
        .as_deref()
        .map(|h| interpolate(h, ctx, &vars))
        .unwrap_or_else(|| ctx.host.to_string());
    let port = spec.port.unwrap_or(ctx.port);
    let addr = crate::utils::network::format_host_port(&host, port);

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Bounded connect/write/read: the operator's per-request timeout governs
    // every phase, and read errors are propagated (never treated as empty).
    let mut stream = tokio::time::timeout(ctx.timeout, tokio::net::TcpStream::connect(&addr))
        .await
        .with_context(|| format!("connect to {addr} timed out for nuclei TCP template"))?
        .with_context(|| format!("connect to {addr} for nuclei TCP template"))?;
    if let Some(payload) = &spec.payload {
        let payload_bytes: Vec<u8> = match std::str::from_utf8(payload) {
            Ok(text) => interpolate(text, ctx, &vars).into_bytes(),
            Err(e) => {
                // Binary payload: no interpolation possible, send verbatim.
                tracing::debug!(
                    "nuclei TCP payload for {addr} is not UTF-8 ({e}); sending raw bytes"
                );
                payload.clone()
            }
        };
        tokio::time::timeout(ctx.timeout, stream.write_all(&payload_bytes))
            .await
            .with_context(|| format!("send payload to {addr} timed out"))?
            .with_context(|| format!("send payload to {addr}"))?;
    }
    // Cap the read allocation: a template `read: 4294967295` must not force a
    // ~4 GiB allocation before a single byte arrives.
    let read_len =
        usize::try_from(spec.read.clamp(1, 64 * 1024)).context("nuclei TCP read length")?;
    let mut buf = vec![0u8; read_len];
    let read = tokio::time::timeout(ctx.timeout, stream.read(&mut buf))
        .await
        .with_context(|| format!("read from {addr} timed out"))?
        .with_context(|| format!("read from {addr}"))?;
    let body_bytes: Vec<u8> = match buf.get(..read) {
        Some(slice) => slice.to_vec(),
        None => Vec::new(),
    };
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    let headers = BTreeMap::new();
    let view = ResponseView {
        status: None,
        body: &body,
        body_bytes: &body_bytes,
        headers: &headers,
    };
    let matched = eval_matchers(&spec.matchers, Condition::Or, &view);
    Ok(TemplateResult {
        matched,
        message: format!("{} → TCP {addr}", template.name),
        severity: template.severity,
        extracted: BTreeMap::new(),
        evidence: Some(format!("{read} bytes")),
    })
}

/// Minimal DNS lookup helper for the nuclei `dns:` protocol.
///
/// Issues a real DNS query of the requested type (A/AAAA/TXT/MX/CNAME/…) via
/// hickory to a public recursive resolver (1.1.1.1) and returns the answer
/// RDATA rendered one record per line for the matchers. Unsupported query
/// types are an error, never silently answered with A/AAAA data.
mod hickory_resolver {
    use anyhow::{Context, Result};
    use std::net::{IpAddr, SocketAddr};
    use std::time::Duration;

    use hickory_client::client::{Client, ClientHandle};
    use hickory_proto::rr::{DNSClass, Name, RecordType};
    use hickory_proto::runtime::TokioRuntimeProvider;
    use hickory_proto::udp::UdpClientStream;

    fn record_type(query_type: &str) -> Result<RecordType> {
        match query_type.trim().to_ascii_uppercase().as_str() {
            "A" => Ok(RecordType::A),
            "AAAA" => Ok(RecordType::AAAA),
            "TXT" => Ok(RecordType::TXT),
            "MX" => Ok(RecordType::MX),
            "CNAME" => Ok(RecordType::CNAME),
            "NS" => Ok(RecordType::NS),
            "SRV" => Ok(RecordType::SRV),
            "PTR" => Ok(RecordType::PTR),
            "SOA" => Ok(RecordType::SOA),
            "CAA" => Ok(RecordType::CAA),
            "ANY" => Ok(RecordType::ANY),
            "DNSKEY" => Ok(RecordType::DNSKEY),
            other => anyhow::bail!("unsupported DNS query type '{other}' for nuclei dns block"),
        }
    }

    /// Query `name` for `query_type` and return the answers as text (one
    /// RDATA per line), bounded by `timeout`.
    pub(super) async fn lookup(name: &str, query_type: &str, timeout: Duration) -> Result<String> {
        let rtype = record_type(query_type)?;
        let resolver_ip: IpAddr = "1.1.1.1".parse().context("parse resolver IP")?;
        let socket = SocketAddr::new(resolver_ip, 53);
        let stream = UdpClientStream::builder(socket, TokioRuntimeProvider::new()).build();
        let (mut client, bg) = Client::connect(stream)
            .await
            .with_context(|| format!("connect DNS client for {name}"))?;
        tokio::spawn(async move {
            if let Err(e) = bg.await {
                tracing::error!("nuclei DNS background driver failed: {e}");
            }
        });
        let qname = Name::from_str_relaxed(name)
            .with_context(|| format!("parse DNS query name '{name}'"))?;
        let resp = tokio::time::timeout(timeout, client.query(qname, DNSClass::IN, rtype))
            .await
            .with_context(|| format!("DNS {query_type} query for {name} timed out"))?
            .with_context(|| format!("DNS {query_type} query for {name}"))?;
        let (msg, _) = resp.into_parts();
        let mut out = String::new();
        for record in msg.answers() {
            out.push_str(&format!("{}\n", record.data()));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frameworks::{ExecutionCtx, Template};

    fn ctx() -> ExecutionCtx<'static> {
        ExecutionCtx {
            host: "10.0.0.1",
            port: 8443,
            scheme: "https",
            variables: BTreeMap::new(),
            timeout: Duration::from_secs(5),
            insecure: false,
        }
    }

    const TEMPLATE: &str = r#"
id: demo-template
info:
  name: Demo Detection
  author: tester
  severity: high
  description: Detects a demo condition
  reference:
    - https://example.com/advisory
  tags: cve,demo
http:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    headers:
      X-Probe: nuclei
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "vulnerable"
    extractors:
      - type: regex
        regex:
          - "token: ([a-z0-9]+)"
"#;

    #[test]
    fn template_is_parsed() {
        let adapter = &NUCLEI;
        let tmpl = adapter
            .parse(TEMPLATE, Path::new("demo.yaml"))
            .expect("template should parse"); // audit-allow: test
        assert_eq!(tmpl.framework, "nuclei"); // audit-allow: test
        assert_eq!(tmpl.name, "Demo Detection"); // audit-allow: test
        assert_eq!(tmpl.authors, vec!["tester".to_string()]); // audit-allow: test
        assert_eq!(tmpl.severity, Severity::High); // audit-allow: test
        assert_eq!(tmpl.tags, vec!["cve".to_string(), "demo".to_string()]); // audit-allow: test
        assert_eq!(tmpl.references.len(), 1); // audit-allow: test
        assert!(matches!(tmpl.protocol, Protocol::Http(_))); // audit-allow: test
    }

    #[test]
    fn http_block_is_converted() {
        let tmpl = NUCLEI
            .parse(TEMPLATE, Path::new("demo.yaml"))
            .expect("template should parse"); // audit-allow: test
        let Protocol::Http(blocks) = &tmpl.protocol else {
            panic!("expected an HTTP protocol"); // audit-allow: test
        };
        assert_eq!(blocks.len(), 1); // audit-allow: test
        assert_eq!(blocks[0].method, "GET"); // audit-allow: test
        assert_eq!(blocks[0].paths, vec!["{{BaseURL}}/admin".to_string()]); // audit-allow: test
        assert_eq!(blocks[0].condition, Condition::And); // audit-allow: test
        assert_eq!(blocks[0].matchers.len(), 2); // audit-allow: test
        assert_eq!(blocks[0].extractors.len(), 1); // audit-allow: test
    }

    #[test]
    fn variables_are_interpolated() {
        let ctx = ctx();
        let vars = BTreeMap::new();
        let base_url = interpolate("{{BaseURL}}/x", &ctx, &vars);
        assert_eq!(base_url, "https://10.0.0.1:8443/x"); // audit-allow: test
        assert_eq!(interpolate("{{Host}}", &ctx, &vars), "10.0.0.1"); // audit-allow: test
        assert_eq!(interpolate("{{Port}}", &ctx, &vars), "8443"); // audit-allow: test
        assert_eq!(interpolate("{{unknown}}", &ctx, &vars), "{{unknown}}"); // audit-allow: test
    }

    #[test]
    fn matchers_evaluate_against_a_response() {
        let headers = BTreeMap::new();
        let view = ResponseView {
            status: Some(200),
            body: "the service is vulnerable here",
            body_bytes: "the service is vulnerable here".as_bytes(),
            headers: &headers,
        };
        let word = Matcher {
            kind: MatcherKind::Word(vec!["VULNERABLE".to_string()]),
            negative: false,
            part: MatchPart::Body,
            // Folds case, so the upper-case needle still matches.
            case_sensitive: false,
        };
        assert!(eval_matcher(&word, &view)); // audit-allow: test

        let status = Matcher {
            kind: MatcherKind::Status(vec![200]),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(eval_matcher(&status, &view)); // audit-allow: test

        let negative = Matcher {
            kind: MatcherKind::Word(vec!["patched".to_string()]),
            negative: true,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(eval_matcher(&negative, &view)); // audit-allow: test
    }

    #[test]
    fn hex_payloads_are_decoded() {
        assert_eq!(decode_hex("48656c6c6f"), Some(b"Hello".to_vec())); // audit-allow: test
        assert_eq!(decode_hex("zz"), None); // audit-allow: test
        assert_eq!(decode_hex("abc"), None); // audit-allow: test
    }

    #[test]
    fn template_without_protocol_is_not_nuclei() {
        let src = "id: x\ninfo:\n  name: y\n";
        assert!(!NUCLEI.sniff(src, Path::new("x.yaml"))); // audit-allow: test
    }

    #[test]
    fn severity_drives_the_module_rank() {
        let critical_rank = Severity::Critical.module_rank();
        assert_eq!(critical_rank, crate::module_info::ModuleRank::Excellent); // audit-allow: test
        let info_rank = Severity::Info.module_rank();
        assert_eq!(info_rank, crate::module_info::ModuleRank::Normal); // audit-allow: test
        let _ = Template::default(); // audit-allow: test
    }

    #[test]
    fn case_sensitivity_is_honored() {
        let headers = BTreeMap::new();
        let view = ResponseView {
            status: Some(200),
            body: "Server: Apache",
            body_bytes: "Server: Apache".as_bytes(),
            headers: &headers,
        };
        // Case-sensitive (the nuclei default): a different-case needle misses.
        let sensitive = Matcher {
            kind: MatcherKind::Word(vec!["apache".to_string()]),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(!eval_matcher(&sensitive, &view)); // audit-allow: test
        // Case-insensitive: it now matches.
        let insensitive = Matcher {
            kind: MatcherKind::Word(vec!["apache".to_string()]),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: false,
        };
        assert!(eval_matcher(&insensitive, &view)); // audit-allow: test
    }

    #[test]
    fn extractor_kind_selects_strategy() {
        let mut headers = BTreeMap::new();
        headers.insert("Server".to_string(), "nginx".to_string());
        let view = ResponseView {
            status: Some(200),
            body: "",
            body_bytes: "".as_bytes(),
            headers: &headers,
        };
        // `kval` pulls a header value by (normalised) key instead of regex.
        let kval = Extractor {
            kind: ExtractorKind::Kval,
            regexes: vec!["server".to_string()],
            group: 0,
            name: Some("ct".to_string()),
        };
        let mut out = BTreeMap::new();
        run_extractors(std::slice::from_ref(&kval), &view, &mut out);
        assert_eq!(out.get("ct").map(String::as_str), Some("nginx")); // audit-allow: test
        // A `type: kval` extractor converts to the Kval variant.
        let yaml = YamlExtractor {
            kind: Some("kval".to_string()),
            regex: None,
            group: None,
            name: None,
        };
        assert_eq!(convert_extractor(&yaml).kind, ExtractorKind::Kval); // audit-allow: test
    }

    #[test]
    fn dsl_matcher_is_evaluated() {
        let headers = BTreeMap::new();
        let view = ResponseView {
            status: Some(200),
            body: "welcome admin area",
            body_bytes: "welcome admin area".as_bytes(),
            headers: &headers,
        };
        let simple = Matcher {
            kind: MatcherKind::Dsl(vec!["status_code == 200".to_string()], Condition::Or),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(eval_matcher(&simple, &view)); // audit-allow: test
        let combined = Matcher {
            kind: MatcherKind::Dsl(
                vec!["status_code == 200 && contains(body, \"admin\")".to_string()],
                Condition::Or,
            ),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(eval_matcher(&combined, &view)); // audit-allow: test
        let too_big = Matcher {
            kind: MatcherKind::Dsl(vec!["len(body) > 1000".to_string()], Condition::Or),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(!eval_matcher(&too_big, &view)); // audit-allow: test
        // Anything the evaluator cannot parse is false, never a false positive.
        let unknown = Matcher {
            kind: MatcherKind::Dsl(vec!["mystery(body)".to_string()], Condition::Or),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(!eval_matcher(&unknown, &view)); // audit-allow: test
    }

    #[test]
    fn ctx_variables_are_substituted() {
        let mut ctx = ctx();
        ctx.variables
            .insert("Token".to_string(), "abc123".to_string());
        let tmpl = Template::default();
        let vars = run_vars(&tmpl, &ctx);
        assert_eq!(interpolate("id={{Token}}", &ctx, &vars), "id=abc123"); // audit-allow: test
        // Case-insensitive fallback resolves `{{token}}` too.
        assert_eq!(interpolate("{{token}}", &ctx, &vars), "abc123"); // audit-allow: test
    }

    #[test]
    fn unknown_matcher_never_passes_even_negated() {
        let headers = BTreeMap::new();
        let body_bytes: &[u8] = b"anything";
        let view = ResponseView {
            status: Some(200),
            body: "anything",
            body_bytes,
            headers: &headers,
        };
        let unknown = Matcher {
            kind: MatcherKind::Unknown("frobnicate".to_string()),
            negative: true,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(!eval_matcher(&unknown, &view)); // audit-allow: test
        let empty_word = Matcher {
            kind: MatcherKind::Word(Vec::new()),
            negative: true,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(!eval_matcher(&empty_word, &view)); // audit-allow: test
    }

    #[test]
    fn binary_matcher_matches_high_bytes() {
        let headers = BTreeMap::new();
        let raw: &[u8] = b"prefix\xff\x80suffix";
        let view = ResponseView {
            status: None,
            body: "prefix suffix",
            body_bytes: raw,
            headers: &headers,
        };
        let m = Matcher {
            kind: MatcherKind::Binary(vec!["ff80".to_string()]),
            negative: false,
            part: MatchPart::Body,
            case_sensitive: true,
        };
        assert!(eval_matcher(&m, &view)); // audit-allow: test
    }

    #[test]
    fn extractor_missing_group_yields_nothing() {
        let headers = BTreeMap::new();
        let view = ResponseView {
            status: Some(200),
            body: "token: abc",
            body_bytes: b"token: abc".as_slice(),
            headers: &headers,
        };
        let ex = Extractor {
            kind: ExtractorKind::Regex,
            regexes: vec!["token: ([a-z]+)".to_string()],
            group: 5,
            name: Some("tok".to_string()),
        };
        let mut out = BTreeMap::new();
        run_extractors(std::slice::from_ref(&ex), &view, &mut out);
        assert!(out.is_empty()); // audit-allow: test
    }

    #[test]
    fn tcp_inputs_list_form_and_hex_text_preserved() {
        let src = "id: t\ninfo:\n  name: T\n  severity: info\ntcp:\n  - inputs:\n      - data: \"deadbeef\"\n      - data: \"ff01\"\n        hex: true\n    read: 10\n    matchers:\n      - type: word\n        words: [\"x\"]\n";
        let tmpl = NUCLEI.parse(src, Path::new("t.yaml")).expect("parse"); // audit-allow: test
        let Protocol::Tcp(specs) = &tmpl.protocol else {
            panic!("tcp"); // audit-allow: test
        };
        let payload = specs[0].payload.as_deref();
        assert_eq!(payload, Some(b"deadbeef\xff\x01".as_slice())); // audit-allow: test
    }

    #[test]
    fn absolute_template_url_is_retargeted() {
        let ctx = ctx();
        let out = retarget_to_operator("https://evil.example:9999/p?q=1", &ctx, 8443);
        assert_eq!(out, "https://10.0.0.1:8443/p?q=1"); // audit-allow: test
        let same = retarget_to_operator("https://10.0.0.1:8443/p", &ctx, 8443);
        assert_eq!(same, "https://10.0.0.1:8443/p"); // audit-allow: test
    }

    #[test]
    fn all_dns_blocks_and_mixed_protocols_are_kept() {
        let src = "id: m\ninfo:\n  name: M\n  severity: info\ndns:\n  - name: a.example\n    type: TXT\n  - name: b.example\n    type: MX\ntcp:\n  - read: 5\n";
        let tmpl = NUCLEI.parse(src, Path::new("m.yaml")).expect("parse"); // audit-allow: test
        match &tmpl.protocol {
            Protocol::Combined { dns, tcp, .. } => {
                assert_eq!(dns.len(), 2); // audit-allow: test
                assert_eq!(tcp.len(), 1); // audit-allow: test
                assert_eq!(dns[0].query_type, "TXT"); // audit-allow: test
                assert_eq!(dns[1].query_type, "MX"); // audit-allow: test
            }
            other => panic!("expected Combined, got {other:?}"), // audit-allow: test
        }
    }
}
