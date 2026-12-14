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

/// Result payload returned by `tools/call`.
#[derive(Serialize)]
pub struct ToolResult {
    pub content: Vec<ToolContent>,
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
            is_error: None,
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
            Ok(text) => Self::text(text),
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

/// Content payload returned by `resources/read`.
#[derive(Serialize)]
pub struct ResourceContent {
    pub uri: String,
    #[serde(rename = "mimeType")]
    pub mime_type: String,
    pub text: String,
}
