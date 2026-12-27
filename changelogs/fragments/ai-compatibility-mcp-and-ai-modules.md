# AI compatibility: MCP structured outputs, prompts, HTTP transport, and AI/ML modules

## MCP server upgrades (`src/mcp/`)

- **Structured content + output schemas.** JSON-producing tools now also return
  their payload as MCP `structuredContent` (arrays wrapped under `items`),
  with per-tool `outputSchema` advertised for the tools that always produce
  structured payloads. Text-only tools deliberately advertise none, so a bare
  text result can never fail client-side schema validation.
- **Tool behaviour annotations.** Every one of the 29 tools carries
  `readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`, so
  clients gate approvals correctly instead of treating `list_modules` and
  `delete_host` as equally (un)safe.
- **`run_module` returns findings.** Foreground runs now go through
  `run_module_collecting`: `structuredContent` carries
  `{success, findings: [{target, kind, message, data}], output}` instead of
  forcing agents to scrape the console text. Error and deadline results carry
  structured error/partial-output payloads too. The per-call `timeout` restore
  that the deadline path used to skip (leaking the value into persistent
  `setg timeout`) is fixed.
- **`module_info` enrichment.** Returns capabilities (effective `target_kind`,
  `requires_root`, `interactive`, …) and `options` — the exact prompt keys a
  module reads, from the new generated table `src/mcp/module_options.rs`
  (`scripts/gen-module-options.py` statically scans literal `cfg_prompt_*`
  keys; no runtime probing of modules). Agents stop guessing prompt keys.
- **Pagination.** `list_modules` / `search_modules` return one page
  (`{modules, total, offset, limit}`, default 200) instead of the whole
  ~700-entry registry per call. (**Breaking shape change** for those two tools.)
- **Resource templates.** `rustsploit:///module/{path}`,
  `rustsploit:///modules/{category}`, `rustsploit:///host/{ip}` — one module
  or host without downloading the catalog/workspace. Unknown template targets
  answer `-32002` like unknown static URIs.
- **Prompts.** Four built-in workflow prompts: `assess_target`,
  `run_module_safely`, `summarize_engagement`,
  `check_unauthenticated_exposure`.
- **Streamable HTTP transport.** `--mcp-http [HOST:PORT]` (default
  `127.0.0.1:8080`, path `/mcp`) serves the same handler to remote/cloud
  agents that cannot spawn a binary. No authentication — loopback `Host`
  allowlist by default, loud warning on non-loopback binds.
- **Stdio stdout hygiene.** Tracing now goes to stderr in `--mcp` mode; the
  startup TLS warning previously wrote to stdout before protocol isolation
  and corrupted the first JSON-RPC line for strict clients.
- **Credential masking.** `export_data` now masks secrets like every other MCP
  surface instead of embedding the plaintext store.
- Internally, `src/mcp/resources.rs` error type moved from `String` to
  `anyhow::Error` (bad-patterns N count 16 → 7 in the aggregate baseline).

## Agent onboarding files

- `AGENTS.md` — short orientation for coding agents (build/test, MCP usage,
  repo rules); `CLAUDE.md` remains the deep reference.
- `llms.txt` — machine-readable documentation index (llmstxt.org convention).
- `.mcp.json` — project-local MCP registration (`cargo run -- --mcp`) for
  clients that auto-discover it.

## New AI/ML modules (7)

| Module | What it does |
|---|---|
| `scanners/ollama_scan` | Ollama fingerprint: `/api/version` + unauthenticated model catalog via `/api/tags` (exposure finding when enumerable). |
| `exploits/ollama_unauth_api` | Proves unauthenticated Ollama abuse without modifying anything: catalog read + `DELETE /api/delete` with a nonexistent probe model (handler 404 ≠ 401/403). |
| `scanners/vllm_scan` | vLLM fingerprint: `/health` + served-model catalog via `/v1/models`. |
| `exploits/vllm_unauth_api` | Proves unauthenticated inference with a 1-token chat completion (model auto-selected or pinned via `model` prompt). |
| `scanners/mlflow_scan` | MLflow fingerprint: `/health` + unauthenticated experiment registry listing. |
| `scanners/ray_dashboard_scan` | Ray dashboard fingerprint + unauthenticated job-history read (read-only). |
| `exploits/ray_unauth_rce` | ShadowRay-class proof: submits an `echo <canary>` job via the unauthenticated Jobs API, polls to completion, verifies the canary in job logs. |

Exploit modules are gated behind the `confirm` prompt (default no; pass
`{"confirm": "yes"}` via MCP `prompts`). Every module follows the framework
contract: prompts first with a `ctx.prompt_only` early return, capped body
reads, structured findings, and `#[cfg(test)]` unit tests over the pure
parsers/classifiers.
