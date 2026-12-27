use std::collections::HashMap;

use once_cell::sync::Lazy;
use serde_json::{Value, json};

use super::types::{Tool, ToolHints, ToolResult};

/// Cached tool definitions — built once, reused on every tools/list call.
static TOOL_DEFINITIONS: Lazy<Vec<Tool>> = Lazy::new(build_tool_definitions);

/// Return definitions for all MCP tools (cached).
pub fn all_tools() -> Vec<Tool> {
    TOOL_DEFINITIONS.clone()
}

fn build_tool_definitions() -> Vec<Tool> {
    vec![
        // ── Module tools ──────────────────────────────────────────────
        Tool {
            name: "list_modules".into(),
            description: "List registered module paths (paged: limit/offset; default page 200), \
                          optionally filtered by category. Returns {modules, total, offset, limit}".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "enum": ["exploits", "scanners", "creds", "osint", "plugins", "post"], "description": "Filter by category" },
                    "limit": { "type": "integer", "description": "Max entries per page (default 200)" },
                    "offset": { "type": "integer", "description": "Skip this many entries" }
                }
            }),
        },
        Tool {
            name: "search_modules".into(),
            description: "Search modules by keyword (case-insensitive substring match on the path), \
                          paged like list_modules".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search query (non-empty, max 256 chars)" },
                    "limit": { "type": "integer", "description": "Max entries per page (default 200)" },
                    "offset": { "type": "integer", "description": "Skip this many entries" }
                },
                "required": ["query"]
            }),
        },
        Tool {
            name: "module_info".into(),
            description: "Get everything needed to run a module: metadata (name, description, authors, \
                          references, rank, default port), its capabilities (target_kind — network, radio \
                          or local — requires_root, interactive), and the option keys it reads via \
                          `run_module`'s `prompts` map (e.g. port, username, wordlist)".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "module_path": { "type": "string", "description": "Full module path, e.g. exploits/router_exploit" }
                },
                "required": ["module_path"]
            }),
        },
        // ── Target tools ──────────────────────────────────────────────
        Tool {
            name: "set_target".into(),
            description: "Set the global target: an IP, hostname, CIDR subnet, a comma-separated list, \
                          or a Bluetooth device address (AA:BB:CC:DD:EE:FF) for a radio module".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Target value — IP, hostname, CIDR, comma-list, or Bluetooth MAC" }
                },
                "required": ["target"]
            }),
        },
        Tool {
            name: "get_target".into(),
            description: "Get the current global target, its size, and whether it is a subnet".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "clear_target".into(),
            description: "Clear the global target".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        // ── Execution ─────────────────────────────────────────────────
        Tool {
            name: "run_module".into(),
            description: "Execute a module against a target, returning captured output plus structured \
                          findings (structuredContent.findings: target/kind/message/data). The target may be \
                          an IP, hostname, CIDR, comma-list, 'random' — or a Bluetooth device address \
                          (AA:BB:CC:DD:EE:FF) for a radio module. For mass scans (CIDR / `random` / \
                          comma-separated lists) set background:true to run as a job and return \
                          immediately (avoids the tool-call timeout); poll list_jobs and read \
                          hosts/loot/creds for results.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "module_path": { "type": "string", "description": "Full module path" },
                    "target": { "type": "string", "description": "IP, hostname, CIDR, comma-list, 'random', or a Bluetooth MAC" },
                    "port": { "type": "integer", "description": "Optional port override" },
                    "timeout": { "type": "integer", "description": "Per-call timeout in seconds, 1-86400 (scoped to this run via ModuleConfig)" },
                    "verbose": { "type": "boolean", "description": "Enable verbose output" },
                    "background": { "type": "boolean", "description": "Run as a background job and return a job_id immediately (recommended for mass scans)" },
                    "prompts": {
                        "type": "object",
                        "description": "Key-value prompt overrides (e.g. {\"port\": \"8080\", \"timeout\": \"5\"})",
                        "additionalProperties": { "type": "string" }
                    }
                },
                "required": ["module_path", "target"]
            }),
        },
        // ── Credentials ───────────────────────────────────────────────
        Tool {
            name: "list_creds".into(),
            description: "List stored credentials. Secrets are masked (\"********\") unless reveal:true is passed.".into(),
            input_schema: json!({ "type": "object", "properties": {
                    "limit": { "type": "integer", "description": "Max entries (default 200, max 1000; 0 = default)" },
                    "offset": { "type": "integer", "description": "Skip this many entries" },
                    "reveal": { "type": "boolean", "description": "Return the unredacted secret (default false)" },} }),
        },
        Tool {
            name: "search_creds".into(),
            description: "Search credentials by host, service, or username. Secrets are masked (\"********\") unless reveal:true is passed.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search query" },
                    "reveal": { "type": "boolean", "description": "Return the unredacted secret (default false)" }
                },
                "required": ["query"]
            }),
        },
        Tool {
            name: "add_cred".into(),
            description: "Add a credential to the store".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "username": { "type": "string" },
                    "secret": { "type": "string" },
                    "port": { "type": "integer", "description": "TCP port 1-65535" },
                    "service": { "type": "string", "default": "unknown" },
                    "cred_type": { "type": "string", "enum": ["password", "hash", "key", "token"], "default": "password" }
                },
                // `port` is required: the handler has always refused a missing
                // (or zero) port, so advertising an optional port with a
                // default of 0 — a value the handler itself rejects — made a
                // schema-conformant client think a port-less credential was
                // accepted.
                "required": ["host", "username", "secret", "port"]
            }),
        },
        Tool {
            name: "delete_cred".into(),
            description: "Delete a credential by its ID".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Credential ID" }
                },
                "required": ["id"]
            }),
        },
        // ── Workspace hosts & services ────────────────────────────────
        Tool {
            name: "list_hosts".into(),
            description: "List all tracked hosts in the current workspace".into(),
            input_schema: json!({ "type": "object", "properties": {
                    "limit": { "type": "integer", "description": "Max entries (default 200, max 1000; 0 = default)" },
                    "offset": { "type": "integer", "description": "Skip this many entries" },} }),
        },
        Tool {
            name: "add_host".into(),
            description: "Add or update a host in the workspace".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "hostname": { "type": "string" },
                    "os_guess": { "type": "string" }
                },
                "required": ["ip"]
            }),
        },
        Tool {
            name: "delete_host".into(),
            description: "Delete a host (and its services) from the workspace".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "ip": { "type": "string" }
                },
                "required": ["ip"]
            }),
        },
        Tool {
            name: "list_services".into(),
            description: "List all tracked services in the current workspace".into(),
            input_schema: json!({ "type": "object", "properties": {
                    "limit": { "type": "integer", "description": "Max entries (default 200, max 1000; 0 = default)" },
                    "offset": { "type": "integer", "description": "Skip this many entries" },} }),
        },
        Tool {
            name: "add_service".into(),
            description: "Add or update a service in the workspace".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "service_name": { "type": "string" },
                    "protocol": { "type": "string", "default": "tcp" },
                    "version": { "type": "string" }
                },
                "required": ["host", "port", "service_name"]
            }),
        },
        Tool {
            name: "delete_service".into(),
            description: "Delete a service by host and port. Omit 'protocol' to delete every protocol on that port; name one to delete a single row.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "port": { "type": "integer" },
                    "protocol": { "type": "string", "description": "Optional protocol (tcp/udp). Omitted = delete every protocol on this port." }
                },
                "required": ["host", "port"]
            }),
        },
        // ── Loot ──────────────────────────────────────────────────────
        Tool {
            name: "list_loot".into(),
            description: "List all stored loot entries".into(),
            input_schema: json!({ "type": "object", "properties": {
                    "limit": { "type": "integer", "description": "Max entries (default 200, max 1000; 0 = default)" },
                    "offset": { "type": "integer", "description": "Skip this many entries" },} }),
        },
        Tool {
            name: "search_loot".into(),
            description: "Search loot by host, type, or description".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" }
                },
                "required": ["query"]
            }),
        },
        Tool {
            name: "add_loot".into(),
            description: "Store a loot entry (text data)".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string" },
                    "loot_type": { "type": "string", "description": "e.g. config, password_file, hash, firmware" },
                    "data": { "type": "string", "description": "Loot content (text)" },
                    "description": { "type": "string" }
                },
                "required": ["host", "loot_type", "data"]
            }),
        },
        Tool {
            name: "delete_loot".into(),
            description: "Delete a loot entry by ID".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "string" }
                },
                "required": ["id"]
            }),
        },
        // ── Global options ────────────────────────────────────────────
        Tool {
            name: "list_options".into(),
            description: "List all persistent global options (setg values)".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "set_option".into(),
            description: "Set a persistent global option".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "key": { "type": "string" },
                    "value": { "type": "string" }
                },
                "required": ["key", "value"]
            }),
        },
        Tool {
            name: "unset_option".into(),
            description: "Remove a persistent global option".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "key": { "type": "string" }
                },
                "required": ["key"]
            }),
        },
        // ── Jobs ──────────────────────────────────────────────────────
        Tool {
            name: "list_jobs".into(),
            description: "List active background jobs".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "kill_job".into(),
            description: "Kill a background job by ID".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "id": { "type": "integer" }
                },
                "required": ["id"]
            }),
        },
        // ── Workspace management ──────────────────────────────────────
        Tool {
            name: "list_workspaces".into(),
            description: "List all available workspaces".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "switch_workspace".into(),
            description: "Switch to a different workspace (creates it if it does not exist)".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" }
                },
                "required": ["name"]
            }),
        },
        // ── Export ────────────────────────────────────────────────────
        Tool {
            name: "export_data".into(),
            description: "Export engagement data (workspace, hosts, services, credentials with secrets redacted, loot) as json (default), summary, html, or sarif".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "format": {
                        "type": "string",
                        "enum": ["json", "summary", "html", "sarif"],
                        "description": "Output format (default: json). Credential secrets are always redacted."
                    }
                }
            }),
        },
    ]
}

/// Behaviour hints per tool (`ToolAnnotations` on the wire). Kept as a lookup
/// by name rather than a field on every literal above so the classification
/// reads as one reviewable table; an unlisted tool gets no annotations rather
/// than a guessed one.
pub fn tool_hints(name: &str) -> Option<ToolHints> {
    let hints = match name {
        // Pure local reads.
        "list_modules" | "search_modules" | "module_info" | "get_target" | "list_creds"
        | "search_creds" | "list_hosts" | "list_services" | "list_loot" | "search_loot"
        | "list_options" | "list_jobs" | "list_workspaces" | "export_data" => {
            ToolHints::local_read()
        }
        // Local, additive writes that are safe to repeat verbatim.
        "set_target" | "add_host" | "add_service" | "set_option" | "switch_workspace" => {
            ToolHints::local_upsert()
        }
        // Local, additive writes; repeating creates another entry.
        "add_cred" | "add_loot" => ToolHints {
            read_only: false,
            destructive: false,
            idempotent: false,
            open_world: false,
        },
        // Local deletes: removing what is already gone changes nothing more.
        "clear_target" | "delete_cred" | "delete_host" | "delete_service" | "unset_option"
        | "kill_job" => ToolHints {
            read_only: false,
            destructive: true,
            idempotent: true,
            open_world: false,
        },
        // The one tool that reaches the outside world (and mutates it).
        "run_module" => ToolHints {
            read_only: false,
            destructive: true,
            idempotent: false,
            open_world: true,
        },
        _ => return None,
    };
    Some(hints)
}

/// Loose-but-honest `outputSchema` per tool. Anything `ToolResult::json`
/// produces is attached as structured content — objects verbatim, arrays
/// wrapped under `items` (see `server::as_structured_object`) — so the schemas
/// below describe exactly that wire shape.
///
/// Only tools whose handlers always produce a structured payload are listed.
/// A text-only tool (`set_target`, the deletes, …) deliberately has NO output
/// schema: advertising one obliges the server to return conforming
/// `structuredContent` on every call, and a bare `"Target set to: …"` text
/// result would fail strict client-side validation. For the same reason the
/// wire mapper synthesises an `{"error": …}` structured object for an error
/// result on a schema-bearing tool, instead of omitting the field.
pub fn tool_output_schema(name: &str) -> Option<Value> {
    let schema = match name {
        "list_modules" | "search_modules" => json!({
            "type": "object",
            "properties": {
                "modules": { "type": "array", "items": { "type": "string" } },
                "total": { "type": "integer" },
                "offset": { "type": "integer" },
                "limit": { "type": "integer" }
            },
            "required": ["modules", "total", "offset", "limit"],
            "additionalProperties": true
        }),
        "module_info" => json!({
            "type": "object",
            "properties": {
                "path": { "type": "string" },
                "category": { "type": "string" },
                "name": { "type": "string" },
                "description": { "type": "string" },
                "authors": { "type": "array", "items": { "type": "string" } },
                "references": { "type": "array", "items": { "type": "string" } },
                "rank": { "type": "string" },
                "capabilities": { "type": "object" },
                "options": { "type": "array", "items": { "type": "string" } }
            },
            "required": ["path", "name"],
            "additionalProperties": true
        }),
        "get_target" => json!({
            "type": "object",
            "properties": {
                "target": { "type": ["string", "null"] },
                "size": { "type": "integer" },
                "is_subnet": { "type": "boolean" }
            },
            "required": ["target", "size", "is_subnet"],
            "additionalProperties": true
        }),
        "run_module" => json!({
            "type": "object",
            "properties": {
                "module": { "type": "string" },
                "target": { "type": "string" },
                "success": { "type": "boolean" },
                "findings": { "type": "array" },
                "job_id": { "type": "integer" },
                "status": { "type": "string" }
            },
            "additionalProperties": true
        }),
        "add_cred" | "add_loot" => json!({
            "type": "object",
            "properties": {
                "id": { "type": "string" },
                "status": { "type": "string" }
            },
            "required": ["id", "status"],
            "additionalProperties": true
        }),
        // Array payloads (list/search over the stores, jobs) travel as
        // {"items": [...]} structured content; the text block keeps the
        // bare array for existing text-only clients.
        "list_creds" | "search_creds" | "list_hosts" | "list_services" | "list_loot"
        | "search_loot" | "list_jobs" => json!({
            "type": "object",
            "properties": { "items": { "type": "array" } },
            "required": ["items"],
            "additionalProperties": true
        }),
        // Object payloads with no single shape worth pinning down.
        "list_options" | "list_workspaces" | "export_data" => {
            json!({ "type": "object", "additionalProperties": true })
        }
        _ => return None,
    };
    Some(schema)
}

// ===========================================================================
// Tool dispatch
// ===========================================================================

/// Dispatch a tool call by name.
pub async fn call_tool(name: &str, args: Value) -> ToolResult {
    match name {
        // ── Module tools ──────────────────────────────────────────
        "list_modules" => handle_list_modules(&args),
        "search_modules" => handle_search_modules(&args),
        "module_info" => handle_module_info(&args),

        // ── Target tools ──────────────────────────────────────────
        "set_target" => handle_set_target(&args).await,
        "get_target" => handle_get_target(),
        "clear_target" => handle_clear_target(),

        // ── Execution ─────────────────────────────────────────────
        "run_module" => handle_run_module(&args).await,

        // ── Credentials ───────────────────────────────────────────
        "list_creds" => handle_list_creds(&args).await,
        "search_creds" => handle_search_creds(&args).await,
        "add_cred" => handle_add_cred(&args).await,
        "delete_cred" => handle_delete_cred(&args).await,

        // ── Workspace hosts & services ────────────────────────────
        "list_hosts" => handle_list_hosts(&args).await,
        "add_host" => handle_add_host(&args).await,
        "delete_host" => handle_delete_host(&args).await,
        "list_services" => handle_list_services(&args).await,
        "add_service" => handle_add_service(&args).await,
        "delete_service" => handle_delete_service(&args).await,

        // ── Loot ──────────────────────────────────────────────────
        "list_loot" => handle_list_loot(&args).await,
        "search_loot" => handle_search_loot(&args).await,
        "add_loot" => handle_add_loot(&args).await,
        "delete_loot" => handle_delete_loot(&args).await,

        // ── Global options ────────────────────────────────────────
        "list_options" => handle_list_options().await,
        "set_option" => handle_set_option(&args).await,
        "unset_option" => handle_unset_option(&args).await,

        // ── Jobs ──────────────────────────────────────────────────
        "list_jobs" => handle_list_jobs(),
        "kill_job" => handle_kill_job(&args),

        // ── Workspace management ──────────────────────────────────
        "list_workspaces" => handle_list_workspaces().await,
        "switch_workspace" => handle_switch_workspace(&args).await,

        // ── Export ────────────────────────────────────────────────
        "export_data" => handle_export_data(&args).await,

        _ => ToolResult::error(format!("Unknown tool: {}", name)),
    }
}

// ===========================================================================
// Helpers to extract typed values from serde_json::Value
// ===========================================================================

/// Extract a required string parameter, returning ToolResult::error if missing.
macro_rules! require_str {
    ($args:expr, $key:expr) => {
        match nonempty_str_param($args, $key) {
            Some(v) => v,
            None => return ToolResult::error(format!("Missing required parameter: {}", $key)),
        }
    };
}

fn str_param<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

/// Non-empty string parameter, matching the WebSocket `require_str` contract.
///
/// The WS helper rejects an empty value (`ws.rs`); MCP's `str_param` did not,
/// so `search_modules {"query": ""}` matched every module (`contains("")` is
/// always true) and returned the whole ~690-entry catalog where the operator
/// expected an error. Same for `search_creds` / `search_loot`, which dumped
/// the entire store on an empty query.
fn nonempty_str_param<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Upper bound for a free-text search term. The WS caps its search query at
/// 256 characters; MCP did not, so an unbounded string could be matched
/// against 690 module paths (and every credential row) in one call.
const MAX_QUERY_LEN: usize = 256;

/// Page size for the list tools. A caps-free `list_creds` builds the whole
/// store (up to `MAX_CRED_ENTRIES = 100_000` rows) into one JSON string for a
/// single tool result, so responses stay bounded by `DEFAULT_PAGE`/`MAX_PAGE`.
const DEFAULT_PAGE: usize = 200;
const MAX_PAGE: usize = 1000;

fn u16_param(args: &Value, key: &str) -> Option<u16> {
    // try_from rejects out-of-range — `as u16` would silently wrap, e.g.
    // {"port": 70000} → 4464, bypassing every downstream port check.
    args.get(key)
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
}

fn u32_param(args: &Value, key: &str) -> Option<u32> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
}

fn bool_param(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

/// Page window for a list tool: `(offset, limit)` from `offset`/`limit`
/// arguments. `limit: 0` (or absent) means "the default page"; the caller
/// passes it to `take()`, so no slice bound is ever indexed.
fn page_window(args: &Value) -> (usize, usize) {
    let offset =
        usize::try_from(args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0)).unwrap_or(0);
    // `try_from` rejects a negative or oversized u64 rather than truncating.
    let limit =
        usize::try_from(args.get("limit").and_then(|v| v.as_u64()).unwrap_or(0)).unwrap_or(0);
    let capped = if limit == 0 {
        DEFAULT_PAGE
    } else {
        limit.min(MAX_PAGE)
    };
    (offset, capped)
}

fn prompts_param(args: &Value) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(obj) = args.get("prompts").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    map
}

/// Bound on one prompt key / value. The WS RPC path bounds the map only through
/// the request body limit, so a single prompt is capped here at the same length
/// the credential fields use; an unbounded value would otherwise be matched
/// against, or inlined into, a module's options verbatim.
const MAX_PROMPT_KEY_LEN: usize = 256;
const MAX_PROMPT_VALUE_LEN: usize = 4096;

// ===========================================================================
// Individual tool handlers
// ===========================================================================

// ── Module tools ──────────────────────────────────────────────────────────

fn handle_list_modules(args: &Value) -> ToolResult {
    let modules = crate::commands::discover_modules();
    let filtered: Vec<&String> = if let Some(cat) = str_param(args, "category") {
        let prefix = format!("{}/", cat);
        modules.iter().filter(|m| m.starts_with(&prefix)).collect()
    } else {
        modules.iter().collect()
    };
    paged_module_result(filtered, args)
}

fn handle_search_modules(args: &Value) -> ToolResult {
    let query = require_str!(args, "query");
    if query.len() > MAX_QUERY_LEN {
        return ToolResult::error(format!("query too long (max {MAX_QUERY_LEN} characters)"));
    }
    let q_lower = query.to_lowercase();
    let modules = crate::commands::discover_modules();
    let matched: Vec<&String> = modules
        .iter()
        .filter(|m| m.to_lowercase().contains(&q_lower))
        .collect();
    paged_module_result(matched, args)
}

/// One page of a module-path listing plus its pagination counters. Before
/// this, `list_modules` marshalled the whole registry (~700 paths) into every
/// call — the single largest fixed context cost an agent paid just to
/// discover what exists. The page shape matches `tool_output_schema`.
fn paged_module_result(matched: Vec<&String>, args: &Value) -> ToolResult {
    let total = matched.len();
    let (offset, limit) = page_window(args);
    let page: Vec<&String> = matched.into_iter().skip(offset).take(limit).collect();
    ToolResult::json(&json!({
        "modules": page,
        "total": total,
        "offset": offset,
        "limit": limit,
    }))
}

fn handle_module_info(args: &Value) -> ToolResult {
    let path = require_str!(args, "module_path");
    if !crate::api::validate_module_name(path) {
        return ToolResult::error("Invalid module name".into());
    }
    match module_info_value(path) {
        Some(value) => ToolResult::json(&value),
        None => ToolResult::error(format!("No info available for module '{}'", path)),
    }
}

/// The full agent-facing description of one module: registry metadata plus
/// the two things an MCP caller previously had no way to learn — what kind of
/// target the module expects (`capabilities.target_kind`) and which option
/// keys it reads through `run_module`'s `prompts` (`options`, from the
/// generated table in `super::module_options`). Without `options` an agent
/// had to guess prompt keys like `wordlist`/`username` and burned a failed
/// run per wrong guess.
///
/// Shared with the `rustsploit:///module/{path}` resource template so the
/// tool and the resource can never describe a module differently.
pub(crate) fn module_info_value(path: &str) -> Option<Value> {
    let info = crate::commands::module_info(path)?;
    // Canonical `category/name` for the options lookup and the category
    // field — the caller may have used a short name (`redis_scanner`).
    let canonical = match crate::commands::resolve_full_path(path) {
        Some(resolved) => resolved,
        None => path.trim().to_ascii_lowercase(),
    };
    let category = match canonical.split('/').next() {
        Some(first) => first.to_string(),
        None => canonical.clone(),
    };
    let capabilities = match crate::module::find(path) {
        Some(module_box) => {
            let caps = module_box.capabilities();
            let effective = caps.effective_target_kind();
            json!({
                "target_kind": match effective {
                    crate::module::TargetKind::Network => "network",
                    crate::module::TargetKind::Radio => "radio",
                    crate::module::TargetKind::Local => "local",
                },
                "requires_root": caps.requires_root,
                "interactive": caps.interactive,
                "network": caps.network,
                "safe_for_high_concurrency": caps.safe_for_high_concurrency,
            })
        }
        None => json!({ "target_kind": "network" }),
    };
    let options = super::module_options::options_for(&canonical);
    Some(json!({
        "path": canonical,
        "category": category,
        "name": info.name,
        "description": info.description,
        "authors": info.authors,
        "references": info.references,
        "disclosure_date": info.disclosure_date,
        "rank": format!("{}", info.rank),
        "default_port": info.default_port,
        "capabilities": capabilities,
        "options": options,
        "options_note": "Option keys a module reads via cfg_prompt_*/ctx.options. \
                         Pass them through run_module's `prompts` map (string values); \
                         unset keys fall back to setg globals, then module defaults.",
    }))
}

// ── Target tools ──────────────────────────────────────────────────────────

async fn handle_set_target(args: &Value) -> ToolResult {
    let target = require_str!(args, "target");
    if !crate::api::validate_target(target) {
        return ToolResult::error("Invalid target format".into());
    }
    if crate::api::is_blocked_target(target) {
        return ToolResult::error("Target matches blocked address range".into());
    }
    if let Err((code, msg)) = crate::api::ssrf_gate(target).await {
        return ToolResult::error(format!("[{}] {}", code, msg));
    }
    match crate::config::GLOBAL_CONFIG.set_target(target) {
        Ok(()) => ToolResult::text(format!("Target set to: {}", target)),
        Err(e) => ToolResult::error(format!("Failed to set target: {}", e)),
    }
}

fn handle_get_target() -> ToolResult {
    let target = crate::config::GLOBAL_CONFIG.get_target();
    let size = crate::config::GLOBAL_CONFIG.get_target_size();
    let is_subnet = crate::config::GLOBAL_CONFIG.is_subnet();
    ToolResult::json(&json!({
        "target": target,
        "size": size,
        "is_subnet": is_subnet,
    }))
}

fn handle_clear_target() -> ToolResult {
    crate::config::GLOBAL_CONFIG.clear_target();
    ToolResult::text("Target cleared".into())
}

// ── Execution ─────────────────────────────────────────────────────────────

async fn handle_run_module(args: &Value) -> ToolResult {
    let module_path = require_str!(args, "module_path").to_string();
    let target = require_str!(args, "target").to_string();
    let verbose = bool_param(args, "verbose").unwrap_or(false);

    if !crate::api::validate_module_name(&module_path) {
        return ToolResult::error("Invalid module name".into());
    }
    if !crate::api::validate_target(&target) {
        return ToolResult::error("Invalid target format".into());
    }
    if crate::api::is_blocked_target(&target) {
        return ToolResult::error("Target matches blocked address range".into());
    }
    if let Err((code, msg)) = crate::api::ssrf_gate(&target).await {
        return ToolResult::error(format!("[{}] {}", code, msg));
    }

    if !crate::commands::discover_modules().contains(&module_path) {
        return ToolResult::error(format!("Module '{}' not found", module_path));
    }

    let mut prompts = prompts_param(args);
    // Port is optional: absent or null means "use the module default". If it IS
    // present it must be a valid 1-65535 integer — reject an out-of-range value
    // explicitly rather than silently dropping it (which would fall back to the
    // default and hide the operator's typo).
    if args.get("port").is_some_and(|v| !v.is_null()) {
        match u16_param(args, "port") {
            Some(port) if port != 0 => {
                prompts
                    .entry("port".into())
                    .or_insert_with(|| port.to_string());
            }
            _ => return ToolResult::error("Invalid 'port': must be an integer 1-65535".into()),
        }
    }
    // Strip target-like keys (case-insensitive, incl. `__target`) from prompts
    // to prevent SSRF bypass via prompt override.
    prompts.retain(|k, _| !crate::api::is_target_like_key(k));

    // Prompt shape guard — the SAME checks the WS RPC path applies (an MCP
    // prompt used to be able to carry a non-alphanumeric key, or a value with
    // `` ` `` / `$(...)` that a module inlines into a shell command line).
    // Shared with the WS handler so the two transports cannot drift apart.
    for (k, v) in &prompts {
        if k.len() > MAX_PROMPT_KEY_LEN || v.len() > MAX_PROMPT_VALUE_LEN {
            return ToolResult::error(format!(
                "Prompt '{}' exceeds the maximum length ({} key / {} value)",
                k, MAX_PROMPT_KEY_LEN, MAX_PROMPT_VALUE_LEN
            ));
        }
        if let Err(msg) = crate::api::validate_prompt_key_and_value(k, v) {
            return ToolResult::error(msg.to_string());
        }
    }

    // SSRF guard: many modules read their actual connection destination from a
    // prompt key other than `target` (e.g. url/host/endpoint/lhost). Run the
    // same block-check chain we applied to `target` over every prompt value that
    // looks like a URL or host so a benign `target` can't be used to smuggle a
    // blocked metadata/link-local/loopback destination past the filter.
    //
    // Shared with the REST/WS RPC path (`api::validate_prompt_destinations`)
    // so the two transports cannot drift apart and leave one of them
    // unguarded.
    if let Err((_code, msg)) = crate::api::validate_prompt_destinations(&prompts).await {
        return ToolResult::error(msg);
    }

    // ---- Validate the MERGED prompt map -------------------------------
    //
    // `custom_prompts` has the highest precedence, so a value arriving via the
    // `prompts` map OVERRIDES the equivalent top-level argument. Re-apply the
    // range/path checks to the merged map.
    if let Some(of) = prompts.get("output_file")
        && crate::api::is_unsafe_output_file(of)
    {
        return ToolResult::error(
            "Invalid 'output_file': path traversal or dotfile not permitted".into(),
        );
    }
    if let Some(p) = prompts.get("port")
        && let Ok(port) = p.parse::<u32>()
        && !(1..=65535).contains(&port)
    {
        return ToolResult::error("Invalid 'port': must be an integer 1-65535".into());
    }
    if let Some(c) = prompts.get("concurrency")
        && let Ok(conc) = c.parse::<u32>()
        && (conc == 0 || conc > 4096)
    {
        return ToolResult::error("Invalid 'concurrency': must be 1-4096".into());
    }

    // Carry any per-call `timeout` directly on `ModuleConfig::timeout_secs` so
    // it scopes strictly to this run (foreground or background) without
    // mutating persistent `global_options.json`, racing concurrent calls, or
    // leaking if an outer timeout cancels this future.
    let timeout_secs: Option<u64> = if args.get("timeout").is_some_and(|v| !v.is_null()) {
        match u32_param(args, "timeout") {
            Some(t) if (1..=86_400).contains(&t) => Some(u64::from(t)),
            _ => return ToolResult::error("Invalid 'timeout': must be 1-86400 seconds".into()),
        }
    } else {
        None
    };

    // Final pre-dispatch SSRF check immediately before execution to narrow the
    // DNS-rebinding window after prompt destination checks (matching `ws.rs`).
    if let Err((code, msg)) = crate::api::ssrf_pre_dispatch(&target).await {
        return ToolResult::error(format!("[{}] {}", code, msg));
    }

    let module_config = crate::config::ModuleConfig {
        api_mode: true,
        custom_prompts: prompts,
        timeout_secs,
    };

    // Background mode: spawn a job and return immediately. Essential for mass
    // scans (CIDR / random / lists) whose fan-out can run far longer than the
    // MCP tool-call timeout — running them inline would be cut off mid-scan.
    if bool_param(args, "background").unwrap_or(false) {
        let s = crate::tenant::resolve();
        return match s.job_manager().spawn(
            module_path.clone(),
            target.clone(),
            verbose,
            Some(module_config),
        ) {
            Ok((job_id, _progress)) => ToolResult::json(&serde_json::json!({
                "job_id": job_id,
                "status": "started",
                "note": "poll list_jobs for status; results land in hosts/loot/creds",
            })),
            Err(e) => ToolResult::error_structured(
                format!("Failed to start job: {e}"),
                serde_json::json!({
                    "module": module_path,
                    "target": target,
                    "success": false,
                    "background": true,
                    "error": format!("{e}"),
                }),
            ),
        };
    }

    let output_buf = crate::output::OutputBuffer::new();
    let buf_clone = output_buf.clone();

    // Bounded foreground execution, the same gate the WS/REST path uses: an MCP
    // caller had no limit on concurrent runs and no limit on run length, so one
    // long tool call could starve every other caller of the same server. The
    // permit is released on drop, including on cancellation, and the deadline
    // cut a wedged module off instead of holding the tool call open forever.
    //
    // Background jobs are exempt: they outlive the call by design, which is why
    // the tool advertises `background:true` for mass scans.
    let permit = match crate::rate_limit::acquire_foreground_run().await {
        Ok(permit) => permit,
        Err((_code, msg)) => return ToolResult::error(msg),
    };

    // Collecting variant: the structured `ModuleOutcome` (findings included)
    // rides back in `structuredContent` below. An MCP caller previously got
    // only the console text blob and had to scrape prose (banner art,
    // "[+] ..." lines) to learn what the module actually found — the
    // findings were routed into loot/workspace but never returned.
    let run = crate::context::run_with_context_target(module_config, target.clone(), || async {
        crate::output::OUTPUT_BUFFER
            .scope(buf_clone, async {
                crate::commands::run_module_collecting(&module_path, &target, verbose).await
            })
            .await
    });
    let deadline = crate::rate_limit::foreground_run_timeout();
    let (result, _ctx) = match deadline {
        Some(timeout) => match tokio::time::timeout(timeout, run).await {
            Ok(pair) => pair,
            Err(elapsed) => {
                let mut partial = output_buf.drain_stdout();
                let stderr_partial = output_buf.drain_stderr();
                if !stderr_partial.is_empty() {
                    partial.push_str("\n--- stderr ---\n");
                    partial.push_str(&stderr_partial);
                }
                tracing::warn!(
                    "MCP run_module '{}' against '{}' exceeded the {}s deadline ({})",
                    module_path,
                    target,
                    timeout.as_secs(),
                    elapsed
                );
                let deadline_secs = timeout.as_secs();
                return ToolResult::error_structured(
                    format!(
                        "Module run exceeded the {}s foreground deadline; rerun with background:true{}",
                        deadline_secs,
                        if partial.is_empty() {
                            String::new()
                        } else {
                            format!("\n--- partial output ---\n{}", partial)
                        }
                    ),
                    serde_json::json!({
                        "module": module_path,
                        "target": target,
                        "success": false,
                        "background": false,
                        "error": format!(
                            "foreground deadline exceeded after {}s (partial output in text)",
                            deadline_secs
                        ),
                        "output": partial,
                    }),
                );
            }
        },
        None => run.await,
    };

    let stdout = output_buf.drain_stdout();
    let stderr = output_buf.drain_stderr();

    // The foreground slot is held for the whole run above; release it now
    // that the outcome (and any partial output) is captured.
    drop(permit);

    match result {
        Ok(outcome) => {
            let mut text = stdout;
            if !stderr.is_empty() {
                text.push_str("\n--- stderr ---\n");
                text.push_str(&stderr);
            }
            if text.is_empty() {
                text = "Module completed successfully (no output captured)".into();
            }
            // The text block above stays byte-identical to the historical
            // shape (stdout + stderr sections) for text-only clients; the
            // structured payload carries the same output plus the outcome
            // verdict and machine-readable findings.
            let findings: Vec<Value> = outcome.findings.iter().map(serialize_finding).collect();
            ToolResult::structured_text(
                text.clone(),
                json!({
                    "module": module_path,
                    "target": target,
                    "background": false,
                    "success": outcome.success,
                    "findings": findings,
                    "output": text,
                }),
            )
        }
        Err(e) => {
            let mut msg = format!("Module error: {}\n", e);
            if !stdout.is_empty() {
                msg.push_str("\n--- stdout ---\n");
                msg.push_str(&stdout);
            }
            if !stderr.is_empty() {
                msg.push_str("\n--- stderr ---\n");
                msg.push_str(&stderr);
            }
            ToolResult::error_structured(
                msg,
                json!({
                    "module": module_path,
                    "target": target,
                    "background": false,
                    "success": false,
                    "error": format!("{e}"),
                    "stdout": stdout,
                    "stderr": stderr,
                }),
            )
        }
    }
}

/// One finding as a structured-content object. `kind` is the stable string
/// form (`vulnerable`, `credential`, `open_port`, `banner`, `note`) so an
/// agent can branch on it without parsing the human message.
fn serialize_finding(finding: &crate::module::Finding) -> Value {
    json!({
        "target": finding.target,
        "kind": match finding.kind {
            crate::module::FindingKind::Vulnerable => "vulnerable",
            crate::module::FindingKind::Credential => "credential",
            crate::module::FindingKind::OpenPort => "open_port",
            crate::module::FindingKind::Banner => "banner",
            crate::module::FindingKind::Note => "note",
        },
        "message": finding.message,
        "data": finding.data,
    })
}

// ── Credentials ───────────────────────────────────────────────────────────

/// Credential rows as a tool payload, redacted unless `reveal` is requested.
///
/// The WS RPC path redacts by default and gates the plaintext behind an explicit
/// `reveal=true`. MCP's `list_creds`/`search_creds` serialized the raw store rows
/// instead, so a plain listing returned every password and hash in the
/// workspace. The same masking is applied here — no prefix at all, since even a
/// few leading characters of a short password are a credential-stuffing oracle.
fn creds_payload(creds: &[crate::cred_store::CredEntry], reveal: bool) -> Vec<Value> {
    creds
        .iter()
        .map(|c| {
            if reveal {
                json!({
                    "id": c.id,
                    "host": c.host,
                    "port": c.port,
                    "service": c.service,
                    "username": c.username,
                    "secret": c.secret,
                    "cred_type": format!("{:?}", c.cred_type),
                    "valid": c.valid,
                    "source_module": c.source_module,
                })
            } else {
                json!({
                    "id": c.id,
                    "host": c.host,
                    "port": c.port,
                    "service": c.service,
                    "username": c.username,
                    "secret": "********",
                    "cred_type": format!("{:?}", c.cred_type),
                    "valid": c.valid,
                    "source_module": c.source_module,
                })
            }
        })
        .collect()
}

async fn handle_list_creds(args: &Value) -> ToolResult {
    let creds = crate::tenant::resolve().cred_store().list().await;
    let (offset, limit) = page_window(args);
    let page: Vec<_> = creds.into_iter().skip(offset).take(limit).collect();
    let reveal = bool_param(args, "reveal").unwrap_or(false);
    ToolResult::json(&creds_payload(&page, reveal))
}

async fn handle_search_creds(args: &Value) -> ToolResult {
    let query = require_str!(args, "query");
    if query.len() > MAX_QUERY_LEN {
        return ToolResult::error(format!("query too long (max {MAX_QUERY_LEN} characters)"));
    }
    let results = crate::tenant::resolve().cred_store().search(query).await;
    // Same reveal gate as `list_creds` (and the WS `search_creds` RPC): a search
    // result used to carry the raw secret, so "find the admin password" handed
    // it straight back.
    let reveal = bool_param(args, "reveal").unwrap_or(false);
    ToolResult::json(&creds_payload(&results, reveal))
}

async fn handle_add_cred(args: &Value) -> ToolResult {
    let host = require_str!(args, "host");
    let username = require_str!(args, "username");
    let secret = require_str!(args, "secret");
    // Distinguish "missing" from "out of range": `u16_param` returns None for a
    // absent *or* malformed *or* out-of-range value, and the old single
    // message ("Missing required parameter: port") reported a typo'd
    // `{"port": 99999}` as a missing argument.
    let port = match args.get("port") {
        None => return ToolResult::error("Missing required parameter: port".into()),
        Some(_) => match u16_param(args, "port") {
            Some(p) if p != 0 => p,
            _ => return ToolResult::error("Invalid 'port': must be an integer 1-65535".into()),
        },
    };
    let service = str_param(args, "service").unwrap_or("unknown");
    if host.len() > 4096 || host.chars().any(|c| c.is_control()) {
        return ToolResult::error("host too long (max 4096) or contains control characters".into());
    }
    if username.len() > 4096 || username.chars().any(|c| c.is_control()) {
        return ToolResult::error(
            "username too long (max 4096) or contains control characters".into(),
        );
    }
    if secret.len() > 4096 {
        return ToolResult::error("secret too long (max 4096 chars)".into());
    }
    if service.len() > 4096 || service.chars().any(|c| c.is_control()) {
        return ToolResult::error(
            "service too long (max 4096) or contains control characters".into(),
        );
    }
    let cred_type = match str_param(args, "cred_type").unwrap_or("password") {
        "password" => crate::cred_store::CredType::Password,
        "hash" => crate::cred_store::CredType::Hash,
        "key" => crate::cred_store::CredType::Key,
        "token" => crate::cred_store::CredType::Token,
        other => {
            return ToolResult::error(format!(
                "Invalid 'cred_type': '{}' (valid: password, hash, key, token)",
                other
            ));
        }
    };

    match crate::tenant::resolve()
        .cred_store()
        .add(crate::cred_store::NewCred {
            host,
            port,
            service,
            username,
            secret,
            cred_type,
            source_module: "mcp",
        })
        .await
    {
        Some(id) => ToolResult::json(&json!({ "id": id, "status": "added" })),
        None => {
            ToolResult::error("Failed to add credential (store limit reached or I/O error)".into())
        }
    }
}

async fn handle_delete_cred(args: &Value) -> ToolResult {
    let id = require_str!(args, "id");
    if crate::tenant::resolve().cred_store().delete(id).await {
        ToolResult::text(format!("Credential {} deleted", id))
    } else {
        ToolResult::error(format!("Credential {} not found", id))
    }
}

// ── Workspace hosts & services ────────────────────────────────────────────

async fn handle_list_hosts(args: &Value) -> ToolResult {
    let hosts = crate::tenant::resolve().workspace().hosts().await;
    let (offset, limit) = page_window(args);
    let page: Vec<_> = hosts.into_iter().skip(offset).take(limit).collect();
    ToolResult::json(&page)
}

async fn handle_add_host(args: &Value) -> ToolResult {
    let ip = require_str!(args, "ip");
    if ip.len() > 256 || ip.chars().any(|c| c.is_control()) {
        return ToolResult::error("IP too long (max 256) or contains control characters".into());
    }
    let hostname = str_param(args, "hostname");
    if let Some(h) = hostname
        && (h.len() > 256 || h.chars().any(|c| c.is_control()))
    {
        return ToolResult::error(
            "hostname too long (max 256) or contains control characters".into(),
        );
    }
    let os_guess = str_param(args, "os_guess");
    if let Some(o) = os_guess
        && (o.len() > 256 || o.chars().any(|c| c.is_control()))
    {
        return ToolResult::error(
            "os_guess too long (max 256) or contains control characters".into(),
        );
    }
    // Same contract as the WS `add_host` RPC: report a rejected entry as an
    // error instead of "added/updated" for a host that was never stored.
    if !crate::tenant::resolve()
        .workspace()
        .add_host(ip, hostname, os_guess)
        .await
    {
        return ToolResult::error(format!(
            "'{}' is not a valid IP address or hostname (hostnames need at least one dot)",
            ip
        ));
    }
    ToolResult::text(format!("Host {} added/updated", ip))
}

async fn handle_delete_host(args: &Value) -> ToolResult {
    let ip = require_str!(args, "ip");
    // The workspace normalizes internally, so an unbounded/control-char value
    // used to surface as the misleading "Host … not found" instead of an
    // input error.
    if ip.len() > 256 || ip.chars().any(|c| c.is_control()) {
        return ToolResult::error("ip too long (max 256) or contains control characters".into());
    }
    if crate::tenant::resolve().workspace().delete_host(ip).await {
        ToolResult::text(format!("Host {} deleted", ip))
    } else {
        ToolResult::error(format!("Host {} not found", ip))
    }
}

async fn handle_list_services(args: &Value) -> ToolResult {
    let services = crate::tenant::resolve().workspace().services().await;
    let (offset, limit) = page_window(args);
    let page: Vec<_> = services.into_iter().skip(offset).take(limit).collect();
    ToolResult::json(&page)
}

async fn handle_add_service(args: &Value) -> ToolResult {
    let host = require_str!(args, "host");
    let port = match args.get("port") {
        None => return ToolResult::error("Missing required parameter: port".into()),
        Some(_) => match u16_param(args, "port") {
            Some(v) if v != 0 => v,
            _ => return ToolResult::error("Invalid 'port': must be an integer 1-65535".into()),
        },
    };
    if host.len() > 256 || host.chars().any(|c| c.is_control()) {
        return ToolResult::error("host too long (max 256) or contains control characters".into());
    }
    let service_name = require_str!(args, "service_name");
    let protocol = str_param(args, "protocol").unwrap_or("tcp");
    if protocol.len() > 256 || protocol.chars().any(|c| c.is_control()) {
        return ToolResult::error(
            "protocol too long (max 256) or contains control characters".into(),
        );
    }
    // `service_name` and `version` are bounded and echoed back verbatim in
    // the success text, so an unbounded value would be reflected into the
    // JSON-RPC response. Bound them the same way the WS RPC does.
    if service_name.len() > 256 || service_name.chars().any(|c| c.is_control()) {
        return ToolResult::error(
            "service_name too long (max 256) or contains control characters".into(),
        );
    }
    let version = str_param(args, "version");
    if let Some(v) = version
        && (v.len() > 256 || v.chars().any(|c| c.is_control()))
    {
        return ToolResult::error(
            "version too long (max 256) or contains control characters".into(),
        );
    }
    // The workspace rejects a service whose parent host was never tracked
    // (and a failed persist). Dropping that `Err` reported
    // "Service host:80 (http) added/updated" for a row that was never
    // stored — and `list_services` then contradicted the tool's own answer.
    match crate::tenant::resolve()
        .workspace()
        .add_service(host, port, protocol, service_name, version)
        .await
    {
        Ok(()) => ToolResult::text(format!(
            "Service {}:{} ({}) added/updated",
            host, port, service_name
        )),
        Err(e) => ToolResult::error(format!("Failed to add service: {e}")),
    }
}

async fn handle_delete_service(args: &Value) -> ToolResult {
    let host = require_str!(args, "host");
    if host.len() > 256 || host.chars().any(|c| c.is_control()) {
        return ToolResult::error("host too long (max 256) or contains control characters".into());
    }
    // Port 0 was accepted here and rejected in `add_service`, so
    // `delete_service {"host":…, "port":0}` answered "Service …:0 not found"
    // for what is really an invalid input.
    let port = match u16_param(args, "port") {
        Some(v) if v != 0 => v,
        _ => return ToolResult::error("Invalid 'port': must be an integer 1-65535".into()),
    };
    // `protocol` is accepted but was absent from the published schema —
    // and its semantics differ sharply: `None` deletes every protocol on
    // that port, `Some("udp")` only one row. Advertise it so a client
    // following the schema does not mass-delete by accident.
    let protocol = args
        .get("protocol")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(p) = protocol
        && (p.len() > 64 || p.chars().any(|c| c.is_control()))
    {
        return ToolResult::error(
            "protocol too long (max 64) or contains control characters".into(),
        );
    }
    if crate::tenant::resolve()
        .workspace()
        .delete_service(host, port, protocol)
        .await
    {
        ToolResult::text(format!("Service {}:{} deleted", host, port))
    } else {
        ToolResult::error(format!("Service {}:{} not found", host, port))
    }
}

// ── Loot ──────────────────────────────────────────────────────────────────

async fn handle_list_loot(args: &Value) -> ToolResult {
    let loot = crate::tenant::resolve().loot_store().list().await;
    let (offset, limit) = page_window(args);
    let page: Vec<_> = loot.into_iter().skip(offset).take(limit).collect();
    ToolResult::json(&page)
}

async fn handle_search_loot(args: &Value) -> ToolResult {
    let query = require_str!(args, "query");
    if query.len() > MAX_QUERY_LEN {
        return ToolResult::error(format!("query too long (max {MAX_QUERY_LEN} characters)"));
    }
    let results = crate::tenant::resolve().loot_store().search(query).await;
    ToolResult::json(&results)
}

async fn handle_add_loot(args: &Value) -> ToolResult {
    let host = require_str!(args, "host");
    let loot_type = require_str!(args, "loot_type");
    let data = require_str!(args, "data");
    let description = str_param(args, "description").unwrap_or("");

    if host.len() > 256 || loot_type.len() > 256 {
        return ToolResult::error("host or loot_type too long (max 256)".into());
    }
    if description.len() > 4096 {
        return ToolResult::error("description too long (max 4096)".into());
    }
    const MAX_LOOT_DATA: usize = 100 * 1024 * 1024;
    if data.len() > MAX_LOOT_DATA {
        return ToolResult::error(format!(
            "data too large ({} bytes, max {} MB)",
            data.len(),
            MAX_LOOT_DATA / 1024 / 1024
        ));
    }

    match crate::tenant::resolve()
        .loot_store()
        .add_text(host, loot_type, description, data, "mcp")
        .await
    {
        Some(id) => ToolResult::json(&json!({ "id": id, "status": "stored" })),
        None => ToolResult::error("Failed to store loot (validation or I/O error)".into()),
    }
}

async fn handle_delete_loot(args: &Value) -> ToolResult {
    let id = require_str!(args, "id");
    if crate::tenant::resolve().loot_store().delete(id).await {
        ToolResult::text(format!("Loot {} deleted", id))
    } else {
        ToolResult::error(format!("Loot {} not found", id))
    }
}

// ── Global options ────────────────────────────────────────────────────────

async fn handle_list_options() -> ToolResult {
    let opts = crate::tenant::resolve().global_options().all().await;
    ToolResult::json(&opts)
}

async fn handle_set_option(args: &Value) -> ToolResult {
    let key = require_str!(args, "key");
    let value = require_str!(args, "value");
    // Reserved `__`-prefixed keys carry transport state (the API persists
    // the caller's target under `__target`). The WS set-option RPC rejects
    // them; this tool accepted them, so an MCP caller could overwrite the
    // effective target of later runs.
    if key.starts_with("__") {
        return ToolResult::error(
            "Option keys starting with '__' are reserved for internal state".into(),
        );
    }
    // Route through the typed registry: framework keys are validated and
    // canonicalised here too, so the shell / WS / MCP surfaces cannot drift
    // apart on spelling or value shape again.
    //
    // A persisted option can carry a network destination (`url`, `callback`,
    // `proxy`, …) that `cfg_prompt_*` prefers over the request target, so it
    // bypasses every per-request SSRF check and fires on all later runs. Run the
    // same destination validation request prompts get — shared with the WS
    // set_option RPC so one transport cannot store what the other rejects.
    if let Err((code, msg)) = crate::api::validate_option_destination(key, value).await {
        return ToolResult::error(format!("[{}] {}", code, msg));
    }
    if let Err(e) = crate::tenant::resolve()
        .global_options()
        .set_checked(key, value)
        .await
    {
        return ToolResult::error(format!("Failed to set '{}': {}", key, e));
    }
    ToolResult::text(format!("{} => {}", key, value))
}

async fn handle_unset_option(args: &Value) -> ToolResult {
    let key = require_str!(args, "key");
    if key.starts_with("__") {
        return ToolResult::error(
            "Option keys starting with '__' are reserved for internal state".into(),
        );
    }
    if crate::tenant::resolve().global_options().unset(key).await {
        ToolResult::text(format!("Option '{}' removed", key))
    } else {
        ToolResult::error(format!("Option '{}' not found", key))
    }
}

// ── Jobs ──────────────────────────────────────────────────────────────────

fn handle_list_jobs() -> ToolResult {
    // Use the tenant-scoped job manager — the same one `run_module` spawns into
    // (line ~639) — so a job started under a non-default tenant is visible here
    // instead of vanishing into the process-global manager.
    let jobs = crate::tenant::resolve().job_manager().list();
    let entries: Vec<Value> = jobs
        .into_iter()
        .map(|(id, module, target, started, status)| {
            json!({
                "id": id,
                "module": module,
                "target": target,
                "started": started,
                "status": status,
            })
        })
        .collect();
    ToolResult::json(&entries)
}

fn handle_kill_job(args: &Value) -> ToolResult {
    let id = match u32_param(args, "id") {
        Some(v) => v,
        None => return ToolResult::error("Missing required parameter: id (integer)".into()),
    };
    // Tenant-scoped (matches spawn + list) so tenant jobs are killable.
    //
    // `JobManager::kill` answers false for BOTH a nonexistent id and one that
    // exists but has already finished, so the old single reply ("Job 123 not
    // found") reported a completed job as unknown — with no way for the
    // operator to tell the two apart. Look the id up first.
    let stores = crate::tenant::resolve();
    let manager = stores.job_manager();
    let exists = manager.list().into_iter().any(|(jid, ..)| jid == id);
    if manager.kill(id) {
        return ToolResult::text(format!("Job {} killed", id));
    }
    if exists {
        ToolResult::text(format!("Job {} already finished", id))
    } else {
        ToolResult::error(format!("Job {} not found", id))
    }
}

// ── Workspace management ──────────────────────────────────────────────────

async fn handle_list_workspaces() -> ToolResult {
    let workspaces = crate::tenant::resolve().workspace().list_workspaces().await;
    let current = crate::tenant::resolve().workspace().current_name().await;
    ToolResult::json(&json!({
        "workspaces": workspaces,
        "current": current,
    }))
}

async fn handle_switch_workspace(args: &Value) -> ToolResult {
    let name = require_str!(args, "name");
    if name.is_empty()
        || name.len() > 64
        || name
            .chars()
            .any(|c| !c.is_alphanumeric() && c != '_' && c != '-')
    {
        return ToolResult::error(
            "Workspace name must be 1-64 alphanumeric chars, dashes, or underscores".into(),
        );
    }
    // `Workspace::switch` persists the workspace it is leaving first. A failed
    // save (disk full, EACCES) was dropped in statement position and the tool
    // still reported "Switched to workspace: X" — the operator then lost the
    // previous workspace's unsaved hosts with no diagnostic at all.
    match crate::tenant::resolve().workspace().switch(name).await {
        Ok(()) => ToolResult::text(format!("Switched to workspace: {}", name)),
        Err(e) => ToolResult::error(format!("Failed to switch workspace: {e}")),
    }
}

// ── Export ─────────────────────────────────────────────────────────────────

async fn handle_export_data(args: &Value) -> ToolResult {
    let format = str_param(args, "format")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "json".to_string());

    // Credentials never leave unmasked on any MCP surface, so CSV (which
    // embeds plaintext secrets) is intentionally not offered here.
    match format.as_str() {
        "json" => {
            let workspace_name = crate::tenant::resolve().workspace().current_name().await;
            let workspace_data = crate::tenant::resolve().workspace().get_data().await;
            let creds = crate::tenant::resolve().cred_store().list().await;
            let loot = crate::tenant::resolve().loot_store().list().await;
            ToolResult::json(&json!({
                "workspace": workspace_name,
                "exported_at": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                "hosts": workspace_data.hosts,
                "services": workspace_data.services,
                "credentials": creds_payload(&creds, false),
                "loot": loot,
            }))
        }
        "summary" => match crate::export::export_summary_string().await {
            Ok(data) => ToolResult::json(&json!({ "format": "summary", "data": data })),
            Err(e) => ToolResult::error(format!("Failed to export summary: {e}")),
        },
        "html" => match crate::export::export_html_string().await {
            Ok(data) => ToolResult::json(&json!({ "format": "html", "data": data })),
            Err(e) => ToolResult::error(format!("Failed to export HTML: {e}")),
        },
        "sarif" => match crate::export::export_sarif_string().await {
            Ok(data) => ToolResult::json(&json!({ "format": "sarif", "data": data })),
            Err(e) => ToolResult::error(format!("Failed to export SARIF: {e}")),
        },
        other => ToolResult::error(format!(
            "Unsupported format '{}' (use json, summary, html, or sarif; csv is omitted because it contains unmasked secrets)",
            other
        )),
    }
}
