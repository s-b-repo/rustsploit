use std::sync::Arc;

use anyhow::Context;
use serde_json::{Map, Value, json};

use rmcp::{
    ErrorData as McpError, ServerHandler,
    model::{
        AnnotateAble, CallToolRequestParams, CallToolResult, Content, GetPromptRequestParams,
        GetPromptResult, Implementation, InitializeResult, ListPromptsResult,
        ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
        Prompt, PromptArgument, PromptMessage, PromptMessageRole, RawResource, RawResourceTemplate,
        ReadResourceRequestParams, ReadResourceResult, Resource, ResourceContents,
        ResourceTemplate, ServerCapabilities, ServerInfo, Tool, ToolAnnotations,
    },
    serve_server,
    service::{RequestContext, RoleServer},
};

/// Per-tool-call execution budget. A single hung/slow tool must not be able to
/// wedge the server forever, so `tools/call` dispatch is bounded by this
/// timeout and returns a JSON-RPC error on expiry. Override via the
/// `RUSTSPLOIT_MCP_TIMEOUT_SECS` env var (0 disables the cap).
fn module_timeout() -> Option<std::time::Duration> {
    match std::env::var("RUSTSPLOIT_MCP_TIMEOUT_SECS") {
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(0) => None,
            Ok(secs) => Some(std::time::Duration::from_secs(secs)),
            // Unparseable override falls back to the default rather than panicking.
            Err(e) => {
                tracing::debug!(
                    "RUSTSPLOIT_MCP_TIMEOUT_SECS is not a valid u64, using 300s default: {e}"
                );
                Some(std::time::Duration::from_secs(300))
            }
        },
        // The variable is normally unset (use the default); a NotUnicode read
        // error is the only surprising case, so trace it rather than drop it.
        Err(e) => {
            tracing::trace!("RUSTSPLOIT_MCP_TIMEOUT_SECS unreadable ({e}); using 300s default");
            Some(std::time::Duration::from_secs(300))
        }
    }
}

struct RestoreStdoutGuard;

impl Drop for RestoreStdoutGuard {
    fn drop(&mut self) {
        if let Err(e) = crate::native::io::restore_protocol_stdout() {
            eprintln!("[MCP] failed to restore stdout on shutdown: {e}");
        }
    }
}

/// Run the MCP server over the official `rmcp` SDK on a stdio transport.
///
/// The protocol channel (JSON-RPC over the original stdout) is isolated from
/// fd 1 first, so stray `println!` from library code cannot corrupt the stream;
/// fd 1 is redirected to `/dev/null` and the saved descriptor becomes the
/// transport's writer. Module output is captured through `OUTPUT_BUFFER`.
pub async fn run_mcp_server() -> anyhow::Result<()> {
    let protocol_out = crate::native::io::isolate_protocol_stdout()
        .context("Cannot isolate protocol stdout — aborting to prevent JSON-RPC corruption")?;
    // Restore fd 1 on every exit path (including early `?` errors during
    // handshake or shutdown) so the saved stdout fd never leaks.
    let restore_guard = RestoreStdoutGuard;

    eprintln!("[MCP] RustSploit MCP server started (rmcp SDK, stdio transport)");
    eprintln!("[MCP] Protocol stdout isolated — module output is captured via OUTPUT_BUFFER only");

    // `(reader, writer)` is an rmcp async-RW transport. stdin is the request
    // stream; the saved real-stdout file is the response sink.
    let transport = (tokio::io::stdin(), protocol_out);

    let service = serve_server(RustsploitHandler, transport)
        .await
        .context("MCP server initialization (initialize handshake) failed")?;

    // Block until the client disconnects (stdin EOF) or the connection ends.
    let quit_reason = service
        .waiting()
        .await
        .context("MCP server task failed to join cleanly")?;

    eprintln!("[MCP] server stopped: {quit_reason:?}");

    drop(restore_guard);
    Ok(())
}

/// Parse a `--mcp-http` bind value: `HOST:PORT` or a bare `PORT` (loopback).
fn parse_http_bind(bind: &str) -> anyhow::Result<std::net::SocketAddr> {
    let trimmed = bind.trim();
    match trimmed.parse::<std::net::SocketAddr>() {
        Ok(addr) => return Ok(addr),
        Err(e) => {
            tracing::debug!(
                "--mcp-http '{}' is not a socket address ({}); trying bare port",
                trimmed,
                e
            );
        }
    }
    let port_text = match trimmed.strip_prefix(':') {
        Some(rest) => rest,
        None => trimmed,
    };
    match port_text.parse::<u16>() {
        Ok(port) => Ok(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            port,
        ))),
        Err(e) => Err(anyhow::anyhow!(
            "Invalid --mcp-http address '{}' ({}; expected HOST:PORT, :PORT, or PORT)",
            bind,
            e
        )),
    }
}

/// Constant-time Bearer token check for `--mcp-http`. Compares fixed-size
/// SHA-256 digests with `ct_eq` so response timing does not leak the expected
/// token length and untrusted headers cannot trigger large heap allocations.
fn bearer_token_matches(header_value: &str, expected: &str) -> bool {
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    let supplied = match header_value.strip_prefix("Bearer ") {
        Some(tok) => tok.as_bytes(),
        None => return false,
    };
    let supplied_digest = Sha256::digest(supplied);
    let expected_digest = Sha256::digest(expected.as_bytes());
    bool::from(supplied_digest.ct_eq(&expected_digest))
}

/// Axum middleware enforcing `Authorization: Bearer <token>` on `/mcp` when a
/// token is configured (always required on non-loopback binds; opt-in via
/// `RUSTSPLOIT_MCP_TOKEN` on loopback binds).
async fn mcp_bearer_auth(
    axum::Extension(expected): axum::Extension<Arc<Option<String>>>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    let Some(expected_token) = expected.as_deref() else {
        return Ok(next.run(req).await);
    };
    let auth_header = match req.headers().get(axum::http::header::AUTHORIZATION) {
        Some(v) => match v.to_str() {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::debug!("MCP Authorization header is not valid UTF-8: {e}");
                return Err(axum::http::StatusCode::UNAUTHORIZED);
            }
        },
        None => None,
    };
    match auth_header {
        Some(val) if bearer_token_matches(val, expected_token) => Ok(next.run(req).await),
        _ => Err(axum::http::StatusCode::UNAUTHORIZED),
    }
}

/// Run the MCP server over Streamable HTTP (the remote-agent transport).
///
/// Authentication uses `RUSTSPLOIT_MCP_TOKEN` (Bearer token). On loopback
/// binds, auth is optional unless `RUSTSPLOIT_MCP_TOKEN` is set. On
/// non-loopback binds, auth is always enforced: if `RUSTSPLOIT_MCP_TOKEN` is
/// unset, a fresh random token is generated at startup and printed once to
/// stderr. rmcp's loopback-only `allowed_hosts` default (DNS-rebinding defence)
/// is kept for loopback binds and disabled only when binding non-loopback.
pub async fn run_mcp_server_http(bind: &str) -> anyhow::Result<()> {
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    };

    let addr = parse_http_bind(bind)?;
    let loopback = addr.ip().is_loopback();

    let env_token = match std::env::var("RUSTSPLOIT_MCP_TOKEN") {
        Ok(v) => {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => {
            tracing::warn!("RUSTSPLOIT_MCP_TOKEN unreadable ({e}); treating as unset");
            None
        }
    };

    let mut config = StreamableHttpServerConfig::default();
    let bearer_token = if !loopback {
        config = config.disable_allowed_hosts();
        match env_token {
            Some(tok) => {
                eprintln!(
                    "[MCP] Binding MCP HTTP on {} with Bearer auth from RUSTSPLOIT_MCP_TOKEN.",
                    addr
                );
                Some(tok)
            }
            None => {
                let generated = crate::pq_channel::generate_enrollment_token();
                eprintln!(
                    "[MCP] WARNING: non-loopback bind on {} requires Bearer authentication.\n\
                     [MCP] Generated session token (set RUSTSPLOIT_MCP_TOKEN to choose your own):\n\
                     [MCP]   Authorization: Bearer {}",
                    addr, generated
                );
                Some(generated)
            }
        }
    } else {
        if env_token.is_some() {
            eprintln!(
                "[MCP] Binding MCP HTTP on {} with Bearer auth from RUSTSPLOIT_MCP_TOKEN.",
                addr
            );
        }
        env_token
    };

    let service = StreamableHttpService::<RustsploitHandler, LocalSessionManager>::new(
        || Ok(RustsploitHandler),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let mcp_routes = axum::Router::new()
        .nest_service("/mcp", service)
        .layer(axum::middleware::from_fn(mcp_bearer_auth))
        .layer(axum::Extension(Arc::new(bearer_token)));
    let router = axum::Router::new()
        .route("/health", axum::routing::get(|| async { "ok" }))
        .merge(mcp_routes);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("Failed to bind MCP HTTP server on {}", addr))?;
    let bound_addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!("failed to query MCP HTTP listener local_addr: {e}");
            addr
        }
    };
    eprintln!(
        "[MCP] RustSploit MCP server listening (Streamable HTTP) on http://{}/mcp",
        bound_addr
    );
    axum::serve(listener, router)
        .await
        .context("MCP HTTP server failed")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Handler — adapts the existing tool/resource registry to rmcp's traits.
// ---------------------------------------------------------------------------

/// Stateless MCP handler. All state lives behind the per-tenant stores reached
/// inside `tools::call_tool` / `resources::read_resource`, so this is a unit.
#[derive(Clone)]
struct RustsploitHandler;

impl ServerHandler for RustsploitHandler {
    fn get_info(&self) -> ServerInfo {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();

        InitializeResult::new(capabilities)
            .with_server_info(
                Implementation::new("rustsploit-mcp", env!("CARGO_PKG_VERSION"))
                    .with_title("RustSploit"),
            )
            .with_instructions(
                "RustSploit offensive-security framework over MCP. Discover modules with \
                 `list_modules` / `search_modules`, then call `module_info` before running \
                 anything: it returns the module's capabilities (target_kind: network, radio \
                 or local) and the exact option keys to pass via `run_module`'s `prompts` map. \
                 Set a scope with `set_target`, then execute with `run_module` (set \
                 `background: true` for long-running scans and poll `list_jobs`). Results carry \
                 MCP structuredContent: for run_module, `findings[]` (target/kind/message/data) \
                 is the verdict — prefer it over parsing the text log. Live engagement state is \
                 exposed as resources under the `rustsploit:///` URI scheme, including the \
                 `rustsploit:///module/{path}` and `rustsploit:///host/{ip}` templates. The \
                 `assess_target` / `run_module_safely` / `summarize_engagement` prompts encode \
                 the recommended workflows. Only run modules against targets you are authorized \
                 to test.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools = super::tools::all_tools()
            .into_iter()
            .map(to_rmcp_tool)
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let name = request.name.to_string();
        // rmcp delivers arguments as `Option<JsonObject>`; the existing
        // dispatcher expects a JSON `Value` (defaulting to `{}` when absent).
        let arguments = match request.arguments {
            Some(map) => Value::Object(map),
            None => Value::Object(Map::new()),
        };

        // Bound execution so one hung tool cannot wedge the server. On expiry,
        // surface a JSON-RPC error instead of blocking the connection.
        //
        // `run_module` manages its own bounded foreground deadline (honoring
        // `foreground_run_timeout()` and per-call `timeout: 1..=86400`),
        // cancels its `CancellationToken` cleanly, and returns partial output;
        // wrapping it in the shorter 300s default tool timeout would drop it
        // abruptly and discard partial output.
        let result = if name == "run_module" {
            super::tools::call_tool(&name, arguments).await
        } else {
            match module_timeout() {
                Some(dur) => {
                    match tokio::time::timeout(dur, super::tools::call_tool(&name, arguments)).await
                    {
                        Ok(r) => r,
                        Err(elapsed) => {
                            tracing::debug!("MCP tool '{}' timed out: {elapsed}", name);
                            eprintln!(
                                "[MCP] tool '{}' exceeded {}s timeout — aborting call",
                                name,
                                dur.as_secs()
                            );
                            return Err(McpError::internal_error(
                                format!(
                                    "Tool '{}' timed out after {} seconds",
                                    name,
                                    dur.as_secs()
                                ),
                                None,
                            ));
                        }
                    }
                }
                None => super::tools::call_tool(&name, arguments).await,
            }
        };

        Ok(to_rmcp_tool_result(result))
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let resources = super::resources::all_resources()
            .into_iter()
            .map(to_rmcp_resource)
            .collect();
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResult, McpError> {
        // An unknown URI is a JSON-RPC error, not a successful text blob: a
        // client that typed `rustsploit:///credential` (missing the "s")
        // previously got HTTP-200-style success with the text "Unknown
        // resource", which is indistinguishable from a resource that really
        // returned that string. MCP specifies `-32002` for this case.
        //
        // Bound the read like `call_tool` bounds a tool call: a slow or blocking
        // resource path must not be able to wedge the connection. The bound used
        // to be claimed in a comment but never applied, so `resources/read` on a
        // store whose lock was held (or a huge workspace) hung the session
        // forever — the same budget as a tool call, since a read performs the
        // same store walks.
        let content = match module_timeout() {
            Some(dur) => {
                match tokio::time::timeout(dur, super::resources::read_resource(&request.uri)).await
                {
                    Ok(Ok(Some(content))) => Some(content),
                    Ok(Ok(None)) => None,
                    Ok(Err(e)) => {
                        tracing::warn!("resource {} could not be read: {:#}", request.uri, e);
                        return Err(McpError::internal_error(
                            format!("Failed to read resource {}: {:#}", request.uri, e),
                            None,
                        ));
                    }
                    Err(elapsed) => {
                        tracing::debug!("resource read {} timed out: {}", request.uri, elapsed);
                        return Err(McpError::internal_error(
                            format!(
                                "Resource {} timed out after {} seconds",
                                request.uri,
                                dur.as_secs()
                            ),
                            None,
                        ));
                    }
                }
            }
            None => super::resources::read_resource(&request.uri)
                .await
                .map_err(|e| {
                    McpError::internal_error(
                        format!("Failed to read resource {}: {:#}", request.uri, e),
                        None,
                    )
                })?,
        };
        let content = match content {
            Some(content) => content,
            None => {
                return Err(McpError::resource_not_found(
                    format!("Unknown resource URI: {}", request.uri),
                    None,
                ));
            }
        };
        let contents = ResourceContents::TextResourceContents {
            uri: content.uri,
            mime_type: Some(content.mime_type),
            text: content.text,
            meta: None,
        };
        Ok(ReadResourceResult::new(vec![contents]))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let templates = super::resources::all_resource_templates()
            .into_iter()
            .map(to_rmcp_resource_template)
            .collect();
        Ok(ListResourceTemplatesResult::with_all_items(templates))
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let prompts = super::prompts::all_prompts()
            .iter()
            .map(to_rmcp_prompt)
            .collect();
        Ok(ListPromptsResult::with_all_items(prompts))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResult, McpError> {
        match super::prompts::get_prompt(&request.name, request.arguments.as_ref()) {
            Some((description, texts)) => {
                let messages = texts
                    .into_iter()
                    .map(|text| PromptMessage::new_text(PromptMessageRole::User, text))
                    .collect();
                Ok(GetPromptResult::new(messages).with_description(description))
            }
            // Unknown prompt name, or a required argument was not supplied:
            // both are caller errors (-32602), not server failures.
            None => Err(McpError::invalid_params(
                format!(
                    "Unknown prompt '{}' or missing required argument",
                    request.name
                ),
                None,
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Mapping helpers: internal registry types -> rmcp model types.
// ---------------------------------------------------------------------------

/// Map an internal tool descriptor to an rmcp `Tool`. The hand-authored
/// `inputSchema` JSON is reused verbatim (rmcp expects a JSON-Schema object).
/// Behaviour hints and the output schema are attached from the classification
/// tables in `tools.rs` so clients get approval-grade metadata and a
/// validation contract for `structuredContent`.
fn to_rmcp_tool(t: super::types::Tool) -> Tool {
    let schema: Map<String, Value> = match t.input_schema {
        Value::Object(map) => map,
        // A non-object schema is malformed; advertise an empty object rather
        // than panicking so the rest of the tool list still loads.
        _ => Map::new(),
    };
    let mut tool = Tool::new(t.name.clone(), t.description, Arc::new(schema));
    if let Some(hints) = super::tools::tool_hints(&t.name) {
        tool = tool.with_annotations(
            ToolAnnotations::new()
                .read_only(hints.read_only)
                .destructive(hints.destructive)
                .idempotent(hints.idempotent)
                .open_world(hints.open_world),
        );
    }
    if let Some(output_schema) = super::tools::tool_output_schema(&t.name)
        && let Value::Object(map) = output_schema
    {
        tool = tool.with_raw_output_schema(Arc::new(map));
    }
    tool
}

/// Coerce a structured payload to the JSON object `structuredContent`
/// requires: objects pass through, arrays (the historical list-tool shape)
/// wrap under `items`, scalars under `value`.
fn as_structured_object(value: Value) -> Value {
    match value {
        Value::Object(_) => value,
        Value::Array(_) => json!({ "items": value }),
        other => json!({ "value": other }),
    }
}

/// Map an internal tool result to rmcp's `CallToolResult`. The text blocks
/// stay as they always were; when the handler produced a structured payload
/// it rides along as `structuredContent`. When `r.structured` is `None` (e.g.
/// an argument-validation error on a schema-bearing tool), leave
/// `structuredContent` omitted rather than synthesising an `{"error": …}`
/// payload that would fail strict `outputSchema` validation for required keys.
fn to_rmcp_tool_result(r: super::types::ToolResult) -> CallToolResult {
    let content: Vec<Content> = r
        .content
        .into_iter()
        .map(|c| Content::text(c.text))
        .collect();
    let structured = r.structured.map(as_structured_object);
    let mut result = if r.is_error == Some(true) {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    };
    result.structured_content = structured;
    result
}

/// Map an internal prompt descriptor to an rmcp `Prompt`.
fn to_rmcp_prompt(def: &super::prompts::PromptDef) -> Prompt {
    let arguments: Vec<PromptArgument> = def
        .arguments
        .iter()
        .map(|a| {
            PromptArgument::new(a.name)
                .with_description(a.description)
                .with_required(a.required)
        })
        .collect();
    Prompt::new(def.name, Some(def.description), Some(arguments)).with_title(def.title)
}

/// Map an internal resource-template descriptor to an rmcp `ResourceTemplate`.
fn to_rmcp_resource_template(t: super::types::ResourceTemplate) -> ResourceTemplate {
    RawResourceTemplate::new(t.uri_template, t.name)
        .with_description(t.description)
        .with_mime_type(t.mime_type)
        .no_annotation()
}

/// Map an internal resource descriptor to an rmcp `Resource`.
fn to_rmcp_resource(res: super::types::Resource) -> Resource {
    RawResource::new(res.uri, res.name)
        .with_description(res.description)
        .with_mime_type(res.mime_type)
        .no_annotation()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_check_is_strict() {
        assert!(bearer_token_matches("Bearer s3cr3t-tok", "s3cr3t-tok")); // audit-allow: test
        assert!(!bearer_token_matches("Bearer wrong", "s3cr3t-tok")); // audit-allow: test
        let extra = bearer_token_matches("Bearer s3cr3t-tok-extra", "s3cr3t-tok");
        assert!(!extra); // audit-allow: test
        assert!(!bearer_token_matches("Basic s3cr3t-tok", "s3cr3t-tok")); // audit-allow: test
        assert!(!bearer_token_matches("s3cr3t-tok", "s3cr3t-tok")); // audit-allow: test
        assert!(!bearer_token_matches("Bearer ", "s3cr3t-tok")); // audit-allow: test
    }
}
