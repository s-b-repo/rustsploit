# MCP Integration

Rustsploit includes a built-in MCP (Model Context Protocol) server that enables integration with Claude Desktop, Claude Code, Cursor, VS Code, and other MCP-compatible clients. Two transports are available: **stdio** (the client spawns the binary) and **Streamable HTTP** (for remote/cloud agents that cannot spawn a local process).

> The server runs on the official MCP Rust SDK, [`rmcp`](https://crates.io/crates/rmcp) (v1.7, Apache-2.0). `src/mcp/server.rs` is a thin adapter implementing rmcp's `ServerHandler` trait — protocol framing, transport, and spec compliance are owned by the SDK. The tool/resource logic lives in `tools.rs` / `resources.rs` / `prompts.rs`; the per-call timeout and the stdout-isolation guard apply to both transports.

---

## Starting the MCP Server

```bash
cargo run -- --mcp                                   # stdio (local clients)
cargo run --release -- --mcp-http                    # Streamable HTTP on 127.0.0.1:8080
cargo run --release -- --mcp-http 0.0.0.0:8080       # bind a specific address
cargo run --release -- --mcp-http 9000               # bare PORT = loopback on that port
```

The stdio server reads one JSON-RPC 2.0 request per line from stdin and writes one response per line to stdout. Diagnostic/tracing output goes to stderr in this mode (stdout is the protocol channel). The HTTP server serves the same handler at `http://HOST:PORT/mcp` (plus `GET /health`).

---

## Protocol

- **Transports**: stdio (newline-delimited JSON) or Streamable HTTP
- **Protocol versions**: negotiated with the client by rmcp (`2025-06-18` / `2025-11-25` families; older `2024-11-05` clients still work)
- **Capabilities**: `tools`, `resources` (including resource templates), `prompts`
- **Server name**: `rustsploit-mcp`

### Supported JSON-RPC Methods

| Method | Type | Description |
|--------|------|-------------|
| `initialize` | Request | Capability negotiation handshake |
| `initialized` | Notification | Client acknowledgement (no response) |
| `ping` | Request | Liveness |
| `tools/list` | Request | List all available tools (with annotations + output schemas) |
| `tools/call` | Request | Execute a tool by name |
| `resources/list` | Request | List all available resources |
| `resources/templates/list` | Request | List resource templates |
| `resources/read` | Request | Read a resource (or template URI) by URI |
| `prompts/list` | Request | List built-in workflow prompts |
| `prompts/get` | Request | Render a prompt with arguments |

---

## Tools (29)

### Module Tools

| Tool | Description | Required Params |
|------|-------------|-----------------|
| `list_modules` | List module paths (paged: `limit`/`offset`, default page 200; returns `{modules, total, offset, limit}`), optionally filtered by category | -- |
| `search_modules` | Search modules by keyword (case-insensitive substring match, paged like `list_modules`) | `query` |
| `module_info` | Full agent-facing module description: metadata **plus** `capabilities` (`target_kind`: network/radio/local, `requires_root`, `interactive`, …) and `options` — the exact prompt keys the module reads, for `run_module`'s `prompts` map | `module_path` |

> **Breaking shape change:** `list_modules` / `search_modules` used to return a bare JSON array of every path (~700 entries in one result). They now return one page as `{modules, total, offset, limit}`. Page with `offset` until `offset + len(modules) >= total`.

`module_info`'s `options` come from a generated static table (`src/mcp/module_options.rs`, produced by `scripts/gen-module-options.py` scanning each module's literal `cfg_prompt_*` keys) — an agent no longer has to guess prompt keys like `wordlist` or `confirm` and burn a failed run per wrong guess. Keys passed as non-literals in module code are not in the table; unset keys fall back to `setg` globals, then module defaults.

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
key-value string overrides — discover the keys with `module_info`'s `options`).

**Structured findings:** foreground results carry the module's
`ModuleOutcome` in `structuredContent`: `{module, target, background, success,
findings: [{target, kind, message, data}], output}`. `kind` is one of
`vulnerable`, `credential`, `open_port`, `banner`, `note`. The text content
keeps the historical stdout/stderr rendering for text-only clients; prefer
`findings[]` over scraping it. Error results include
`{success: false, error, stdout, stderr}` structured content as well.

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
| `add_cred` | Add a credential to the current workspace's store | `host`, `username`, `secret`, `port` |
| `delete_cred` | Delete a credential by its ID from the current workspace | `id` |

Optional params for `add_cred`: `service` (string), `cred_type` (password/hash/key/token). `port` is required (integer, 1–65535) — the handler has always refused a missing/zero port, and the schema now says so.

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

### Resource Templates (3)

| URI template | Name | Description |
|-----|------|-------------|
| `rustsploit:///module/{path}` | Module Info | One module's full `module_info` payload (metadata + capabilities + options) without downloading the whole catalog |
| `rustsploit:///modules/{category}` | Modules by Category | Catalog filtered to one category (exploits, scanners, creds, osint, plugins, post) |
| `rustsploit:///host/{ip}` | Workspace Host | One tracked host and its services |

An unknown module/category/host under a template also answers `-32002`.

---

## Prompts (4)

Reusable workflow instructions, rendered server-side with the caller's
arguments. The point of each is to make the model do the discovery steps
(`module_info` first, background for broad scans, record with
`add_host`/`add_service`) instead of guessing prompt keys and firing blind.

| Prompt | Arguments | Purpose |
|--------|-----------|---------|
| `assess_target` | `target` (required) | Plan an assessment: discover services first, then pick proven modules, record findings, summarize. |
| `run_module_safely` | `module_path`, `target` (required) | Read capabilities/options for one module, choose foreground vs background, interpret `findings[]`. |
| `summarize_engagement` | `focus` (optional) | Summarize live workspace state from the resources above (secrets stay masked). |
| `check_unauthenticated_exposure` | `service` (optional) | Scanner-first unauthenticated-exposure check for a service, then the matching exploit proof. |

A missing required argument (or unknown prompt) answers JSON-RPC error
`-32602` (invalid params).

---

## Structured Content, Output Schemas & Annotations

Modern MCP clients (2025-06-18+) can consume typed results instead of text:

- **`structuredContent`** — every JSON-producing tool attaches its payload as
  structured content next to the text block. Objects travel verbatim; array
  payloads (list/search tools) wrap under `{"items": [...]}`. `run_module`
  adds the structured findings described above.
- **`outputSchema`** — advertised for the tools that always produce structured
  payloads (`run_module`, `list_modules`, `module_info`, `get_target`, the
  list/search tools, `add_cred`/`add_loot`, `export_data`, …). Text-only tools
  (`set_target`, the delete tools, …) deliberately have **no** output schema:
  advertising one would oblige the server to return conforming structured
  content on every call. Error results on schema-bearing tools synthesise a
  minimal `{"error": …}` structured object so the field still conforms.
- **`annotations`** — every tool carries behaviour hints
  (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) so
  clients can gate approvals sensibly: local reads run unprompted,
  `run_module` is flagged destructive + open-world, deletes are destructive
  but idempotent, credential/loot adds are non-idempotent upserts-by-append.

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

This repository ships an `.mcp.json` at its root with the same registration
using `cargo run`, for clients that auto-discover project-local MCP config
(Claude Code picks it up when the repo is the working directory).

### Other clients

Claude Code (project or user scope):

```bash
claude mcp add rustsploit -- /path/to/rustsploit --mcp          # stdio
claude mcp add --transport http rustsploit http://127.0.0.1:8080/mcp
```

Cursor (`~/.cursor/mcp.json`) and VS Code (`.vscode/mcp.json` — note the
`servers` key instead of `mcpServers`):

```json
{
  "mcpServers": {
    "rustsploit": { "command": "/path/to/rustsploit", "args": ["--mcp"] }
  }
}
```

Remote/cloud agents (Streamable HTTP):

```bash
rustsploit --mcp-http 127.0.0.1:8080        # then connect clients to http://127.0.0.1:8080/mcp
```

---

## Streamable HTTP Transport

`--mcp-http [HOST:PORT]` serves the identical handler over Streamable HTTP
(rmcp's `server-side-http`), at path `/mcp`, with `GET /health` for liveness.
Stateful sessions (rmcp's local session manager); the handler itself is
stateless — all state lives in the per-tenant engagement stores, exactly as
over stdio.

Security posture (read this before binding non-loopback):

- **There is no authentication on this transport.** Anyone who can reach the
  port can list tools and run modules against targets you are authorized to
  test. The server prints a warning on non-loopback binds. Put it behind an
  authenticated tunnel/reverse proxy, or keep it on loopback.
- rmcp's loopback-only `Host` allowlist (DNS-rebinding defence) is kept for
  loopback binds and disabled only when you explicitly bind a non-loopback
  address.
- `--mcp-http` conflicts with `--mcp` and `--api` (one long-running transport
  per process).

---

## Security

- **Stdio transport is local-only** -- no network listener, no authentication needed (single-user process). The `--mcp-http` transport has **no authentication either** (see above) — keep it on loopback or behind an authenticated proxy
- **List tools are paged** -- `list_creds` / `list_loot` / `list_hosts` / `list_services` / `list_modules` / `search_modules` accept `limit` (default 200) and `offset`, so a full store (or the whole ~700-module registry) cannot be marshalled into a single tool result in one call
- **Target injection prevention** -- `run_module` strips any `target` key from the `prompts` object to prevent SSRF via prompt injection
- **Module validation** -- module paths are verified against the compile-time `inventory` module registry before execution
- **Credential redaction** -- credentials are fully masked (`"********"`, no prefix) in the `rustsploit:///credentials` resource, in `list_creds`/`search_creds`, and in `export_data`; plaintext requires the explicit per-call `reveal: true` on the list/search tools
- **Stdout hygiene (stdio)** -- tracing output is routed to stderr in `--mcp` mode so startup log lines can never corrupt the JSON-RPC stream
- **No file system writes** -- MCP tools return data inline; no direct file read/write operations are exposed. (Unlike the console / CLI, MCP runs are not duplicated to the per-run loot auto-save file — their output is returned inline to the caller.)
- **Concurrency bounded** -- module execution is limited by the framework's semaphore (CPU count, minimum 4 concurrent)
- **Per-call timeout** -- each tool call is bounded by `RUSTSPLOIT_MCP_TIMEOUT_SECS` (default 300s)
- **Stdout isolation** -- the JSON-RPC protocol channel is dup'd off fd 1 and fd 1 is redirected to `/dev/null`, so a stray `println!` from a module can never corrupt the JSON-RPC stream

---

## Architecture

```
src/mcp/
  mod.rs            -- Module re-exports
  types.rs          -- MCP capability structs, Tool/ToolHints/ToolResult types (structured content)
  server.rs         -- rmcp `ServerHandler` adapter (SDK owns transport + JSON-RPC framing);
                       stdio + Streamable HTTP entry points
  tools.rs          -- 29 tool definitions (input schemas, annotations, output schemas) and handlers
  resources.rs      -- 7 resources + 3 resource templates and read handlers
  prompts.rs        -- 4 built-in workflow prompts
  module_options.rs -- GENERATED module-path -> option-keys table (scripts/gen-module-options.py)
  client.rs         -- MCP client implementation (for connecting to external MCP servers)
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
<- {"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{},"resources":{},"prompts":{}},"serverInfo":{"name":"rustsploit-mcp","title":"RustSploit","version":"0.8.5"},"instructions":"..."}}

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
