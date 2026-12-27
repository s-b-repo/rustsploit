// Internal MCP payload types — the shapes the tool/resource handlers build.
//
// The wire codec itself is the `rmcp` SDK (see `server.rs`): these are the
// descriptors and results the handlers return before `to_rmcp_*` maps them
// onto the SDK's model types. The hand-rolled JSON-RPC 2.0 request/response
// layer that lived here before the SDK was adopted is gone — nothing
// referenced it, and `cargo` does not warn about unused `pub` items in a bin
// crate, so it sat here unnoticed.

use serde::Serialize;
use serde_json::Value;

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

/// Descriptor returned by `tools/list`.
#[derive(Serialize, Clone)]
pub struct Tool {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Behaviour hints advertised in `tools/list` (`ToolAnnotations` on the wire).
///
/// MCP clients use these to decide whether a call needs operator approval:
/// `read_only_hint` tools run without prompting, `destructive_hint` tools are
/// flagged as environment-modifying. They are hints, not a security boundary —
/// the handlers still validate every argument — but without them every tool
/// looks equally dangerous (or equally safe) to the client, and an agent
/// either stalls on approvals for `list_modules` or sails through
/// `delete_host` unchallenged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolHints {
    /// Tool does not modify its environment (no writes, no target traffic).
    pub read_only: bool,
    /// Tool may perform destructive updates (meaningful when not read-only).
    pub destructive: bool,
    /// Repeating the call with the same arguments has no additional effect.
    pub idempotent: bool,
    /// Tool interacts with external entities (a network target) rather than
    /// only the local engagement stores.
    pub open_world: bool,
}

impl ToolHints {
    /// A pure local read: no writes, no network.
    pub const fn local_read() -> Self {
        Self {
            read_only: true,
            destructive: false,
            idempotent: true,
            open_world: false,
        }
    }

    /// A local write that only adds/upserts and is safe to repeat.
    pub const fn local_upsert() -> Self {
        Self {
            read_only: false,
            destructive: false,
            idempotent: true,
            open_world: false,
        }
    }
}

/// Result payload returned by `tools/call`.
#[derive(Serialize)]
pub struct ToolResult {
    pub content: Vec<ToolContent>,
    /// Machine-readable result (`structuredContent` on the wire), carried
    /// alongside the human-readable text block. Agents (and typed clients)
    /// consume this instead of scraping the text — the 2025-06-18 MCP spec
    /// shape. `server.rs` only attaches it to the wire when present, and
    /// only to object values (arrays are wrapped under `items`).
    #[serde(rename = "structuredContent", skip_serializing_if = "Option::is_none")]
    pub structured: Option<Value>,
    #[serde(rename = "isError", skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

/// A single content block inside a `ToolResult`.
#[derive(Serialize)]
pub struct ToolContent {
    #[serde(rename = "type")]
    pub content_type: String,
    pub text: String,
}

impl ToolResult {
    /// Plain-text result.
    pub fn text(s: String) -> Self {
        Self {
            content: vec![ToolContent {
                content_type: "text".to_string(),
                text: s,
            }],
            structured: None,
            is_error: None,
        }
    }

    /// Text result with a machine-readable payload alongside it. The text
    /// stays the operator-facing rendering; `structured` is what a typed
    /// client (or a model that prefers it) reads.
    pub fn structured_text(text: String, structured: Value) -> Self {
        Self {
            content: vec![ToolContent {
                content_type: "text".to_string(),
                text,
            }],
            structured: Some(structured),
            is_error: None,
        }
    }

    /// Error result carrying a machine-readable payload (e.g. the partial
    /// output and error of a failed `run_module`) so the failure is as
    /// parseable as a success.
    pub fn error_structured(msg: String, structured: Value) -> Self {
        Self {
            content: vec![ToolContent {
                content_type: "text".to_string(),
                text: msg,
            }],
            structured: Some(structured),
            is_error: Some(true),
        }
    }

    /// Serialize any `Serialize` value into pretty-printed JSON text.
    ///
    /// A serialization failure used to be folded into
    /// `format!("{{\"error\": \"{e}\"}}")` and returned as a *successful*
    /// result: the client saw `isError` absent over a payload whose text is
    /// not valid JSON (a `serde_json::Error` Display carries raw quotes and
    /// newlines, neither escaped). Callers cannot tell a real answer from a
    /// broken one, so this now reports the failure as an error result.
    pub fn json(v: &impl Serialize) -> Self {
        match serde_json::to_string_pretty(v) {
            Ok(text) => {
                // The same value as structured content, so a client that
                // understands `structuredContent` never has to re-parse the
                // pretty-printed text. `to_value` failure here mirrors the
                // `to_string_pretty` failure above (same serializer rules),
                // so an `Err` is reported the same way rather than dropped.
                match serde_json::to_value(v) {
                    Ok(value) => Self::structured_text(text, value),
                    Err(e) => Self::error(format!("Failed to serialize tool result: {e}")),
                }
            }
            Err(e) => Self::error(format!("Failed to serialize tool result: {e}")),
        }
    }

    /// Error result — sets `isError` to `true`.
    pub fn error(msg: String) -> Self {
        Self {
            content: vec![ToolContent {
                content_type: "text".to_string(),
                text: msg,
            }],
            structured: None,
            is_error: Some(true),
        }
    }
}

// ---------------------------------------------------------------------------
// Resources
// ---------------------------------------------------------------------------

/// Descriptor returned by `resources/list`.
#[derive(Serialize, Clone)]
pub struct Resource {
    pub uri: String,
    pub name: String,
    pub description: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
}

/// Descriptor returned by `resources/templates/list`.
#[derive(Serialize, Clone)]
pub struct ResourceTemplate {
    #[serde(rename = "uriTemplate")]
    pub uri_template: String,
    pub name: String,
    pub description: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
}

/// Content payload returned by `resources/read`.
#[derive(Serialize)]
pub struct ResourceContent {
    pub uri: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    pub text: String,
}
