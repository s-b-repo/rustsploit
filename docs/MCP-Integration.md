# MCP Integration

Rustsploit includes a built-in MCP (Model Context Protocol) server that enables integration with Claude Desktop and other MCP-compatible clients. The server communicates via JSON-RPC 2.0 over stdio (stdin/stdout), with no network listener.

> **As of the 2026-06-13 release the server runs on the official MCP Rust SDK, [`rmcp`](https://crates.io/crates/rmcp) (v1.7, Apache-2.0).** `src/mcp/server.rs` is now a thin adapter implementing rmcp's `ServerHandler` trait — protocol framing, transport, and spec compliance are owned by the SDK (with correct resources/prompts/progress support). The tool and resource logic (`tools.rs`, `resources.rs`, `types.rs`) is unchanged, so the **29 tools and 7 resources** below, the per-call timeout, and the stdout-isolation guard all carry over.

---

## Starting the MCP Server

```bash
cargo run -- --mcp
```

The server reads one JSON-RPC 2.0 request per line from stdin and writes one response per line to stdout. Diagnostic messages go to stderr.

---

## Protocol

- **Transport**: Newline-delimited JSON over stdio
- **Protocol version**: `2024-11-05`
- **Capabilities**: `tools`, `resources`
- **Server name**: `rustsploit-mcp`

### Supported JSON-RPC Methods

| Method | Type | Description |
|--------|------|-------------|
| `initialize` | Request | Capability negotiation handshake |
| `initialized` | Notification | Client acknowledgement (no response) |
| `tools/list` | Request | List all available tools |
| `tools/call` | Request | Execute a tool by name |
| `resources/list` | Request | List all available resources |
| `resources/read` | Request | Read a resource by URI |

---

## Tools (29)

### Module Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_modules` | List all available modules, optionally filtered by category | -- |
| `search_modules` | Search modules by keyword (case-insensitive substring match) | `query` |
| `module_info` | Get metadata for a specific module (name, description, authors, references, rank) | `module_path` |

### Target Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `set_target` | Set the global target: an IP, hostname, CIDR, a comma-separated list, or a Bluetooth device address (`AA:BB:CC:DD:EE:FF`) | `target` |
| `get_target` | Get the current global target, size, and subnet status | -- |
| `clear_target` | Clear the global target | -- |

A Bluetooth device address is a valid target: the SSRF resolver recognises it
(`api::resolve_and_check` returns early for a MAC), so a radio module is
reachable from MCP. Note that `set_target` only feeds a run that supplies no
target — `run_module` requires `target` explicitly, and a radio/local module
does not inherit the global target anyway.

### Execution

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `run_module` | Execute a module against a target, returning captured output | `module_path`, `target` |

Optional params for `run_module`: `port` (integer), `verbose` (boolean),
`timeout` (integer, 1–86400), `background` (boolean), `prompts` (object of
key-value string overrides).

`timeout` is **per-call, not persistent**: the value is applied for the run
and the caller's previous `setg timeout` is restored afterwards (or unset if
there was none). Passing `timeout` to a `background` job sets it for that job
and leaves it in place, because a job outlives the tool call.

### Credential Tools

Credentials are per-workspace -- each workspace maintains its own credential store at `~/.rustsploit/workspaces/{name}_creds.json`. Switching workspaces via `switch_workspace` loads that workspace's credentials.

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_creds` | List stored credentials in the current workspace (paged: `limit`, `offset`) | -- |
| `search_creds` | Search credentials by host, service, or username in the current workspace | `query` |
| `add_cred` | Add a credential to the current workspace's store | `host`, `username`, `secret` |
| `delete_cred` | Delete a credential by its ID from the current workspace | `id` |

Optional params for `add_cred`: `port` (integer), `service` (string), `cred_type` (password/hash/key/token).

### Workspace Host and Service Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_hosts` | List tracked hosts in the current workspace (paged: `limit`, `offset`) | -- |
| `add_host` | Add or update a host in the workspace | `ip` |
| `delete_host` | Delete a host (and its services) from the workspace | `ip` |
| `list_services` | List tracked services in the current workspace (paged: `limit`, `offset`) | -- |
| `add_service` | Add or update a service in the workspace | `host`, `port`, `service_name` |
| `delete_service` | Delete a service by host and port | `host`, `port` |

Optional params for `add_host`: `hostname`, `os_guess`. Optional params for `add_service`: `protocol` (default: tcp), `version`.

### Loot Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_loot` | List stored loot entries (paged: `limit`, `offset`) | -- |
| `search_loot` | Search loot by host, type, or description | `query` |
| `add_loot` | Store a loot entry (text data) | `host`, `loot_type`, `data` |
| `delete_loot` | Delete a loot entry by ID | `id` |

Optional params for `add_loot`: `description`.

### Global Options Tools

Options are per-workspace -- they are scoped to the current workspace and stored at `~/.rustsploit/workspaces/{name}_options.json`. Switching workspaces via `switch_workspace` loads that workspace's options.

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_options` | List all persistent global options (setg values) for the current workspace | -- |
| `set_option` | Set a persistent global option in the current workspace | `key`, `value` |
| `unset_option` | Remove a persistent global option from the current workspace | `key` |

### Job Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_jobs` | List active background jobs | -- |
| `kill_job` | Kill a background job by ID | `id` (integer) |

A job that already finished answers *"Job N already finished"* rather than
*"not found"* — the two cases used to be indistinguishable.

### Workspace Management Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_workspaces` | List all available workspaces | -- |
| `switch_workspace` | Switch to a different workspace (creates if needed) | `name` |

### Export

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `export_data` | Export full engagement data as JSON | -- |

---

## Resources (7)

Resources provide read-only access to framework state.

| URI | Name | Description | MIME Type |
|-----|------|-------------|-----------|
| `rustsploit:///modules` | Module Catalog | Full module list with `info()` metadata | `application/json` |
| `rustsploit:///workspace` | Current Workspace | Tracked hosts and services | `application/json` |
| `rustsploit:///credentials` | Credentials | Credential list with secrets redacted | `application/json` |
| `rustsploit:///loot` | Loot Catalog | Loot metadata (no file content) | `application/json` |
| `rustsploit:///options` | Global Options | Persistent setg key-value pairs | `application/json` |
| `rustsploit:///target` | Current Target | Target value, size, and subnet flag | `application/json` |
| `rustsploit:///status` | Framework Status | Module count, workspace, host/cred/loot counts | `application/json` |

A URI outside this set answers with the JSON-RPC error `-32002`
(`resource not found`), not a successful payload.

---

## Claude Desktop Configuration

Add the following to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "rustsploit": {
      "command": "/path/to/rustsploit",
      "args": ["--mcp"]
    }
  }
}
```

Replace `/path/to/rustsploit` with the absolute path to your compiled binary (e.g., `target/release/rustsploit`).

---

## Security

- **Stdio transport only** -- no network listener, no authentication needed (single-user process)
- **List tools are paged** -- `list_creds` / `list_loot` / `list_hosts` / `list_services` accept `limit` (default 200) and `offset`, so a full store cannot be marshalled into a single tool result in one call
- **Target injection prevention** -- `run_module` strips any `target` key from the `prompts` object to prevent SSRF via prompt injection
- **Module validation** -- module paths are verified against the compile-time `inventory` module registry before execution
- **Credential redaction** -- the `rustsploit:///credentials` resource shows only the first 3 characters of each secret
- **No file system writes** -- MCP tools return data inline; no direct file read/write operations are exposed. (Unlike the console / CLI, MCP runs are not duplicated to the per-run loot auto-save file — their output is returned inline to the caller.)
- **Concurrency bounded** -- module execution is limited by the framework's semaphore (CPU count, minimum 4 concurrent)
- **Per-call timeout** -- each tool call is bounded by `RUSTSPLOIT_MCP_TIMEOUT_SECS` (default 300s)
- **Stdout isolation** -- the JSON-RPC protocol channel is dup'd off fd 1 and fd 1 is redirected to `/dev/null`, so a stray `println!` from a module can never corrupt the JSON-RPC stream

---

## Architecture

```
src/mcp/
  mod.rs         -- Module re-exports
  types.rs       -- MCP capability structs, Tool/Resource/ToolResult types
  server.rs      -- rmcp `ServerHandler` adapter (SDK owns transport + JSON-RPC framing)
  tools.rs       -- 29 tool definitions and dispatch handlers
  resources.rs   -- 7 resource definitions and read handlers
  client.rs      -- MCP client implementation (for connecting to external MCP servers)
```

### Request Flow

1. The `rmcp` SDK reads and frames each JSON-RPC message off the stdio transport
2. The SDK dispatches to the `ServerHandler` adapter in `server.rs` by method (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`)
3. The handler extracts typed parameters and dispatches to `tools.rs` / `resources.rs`
4. Those call framework APIs (the same functions used by the REST API and interactive shell)
5. The SDK serializes the result back onto the stdio transport

---

## Example Session

```
-> {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
<- {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{},"resources":{}},"serverInfo":{"name":"rustsploit-mcp","version":"0.5.1"}}}

-> {"jsonrpc":"2.0","method":"initialized","params":{}}

-> {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
<- {"jsonrpc":"2.0","id":2,"result":{"tools":[...]}}

-> {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"set_target","arguments":{"target":"192.168.1.1"}}}
<- {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"Target set to: 192.168.1.1"}]}}

-> {"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"rustsploit:///status"}}
<- {"jsonrpc":"2.0","id":4,"result":{"uri":"rustsploit:///status","mimeType":"application/json","text":"{...}"}}
```

---

> The MCP server uses the same framework internals as the REST API and interactive shell. Module execution, credential storage, workspace tracking, and all other operations produce identical results regardless of the interface used.
