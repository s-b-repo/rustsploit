# Rustsploit — agent notes

Rustsploit is a Rust offensive-security framework: one binary exposing the same
module library through an interactive shell, a CLI runner, a PQ-encrypted
REST/WebSocket API, and an MCP server. This file is the short orientation for
AI coding/use agents; `CLAUDE.md` is the deep reference (architecture,
dispatch path, banned patterns) and wins on conflict.

## Build / test

```bash
cargo build                        # default features include `bluetooth` (needs libdbus-1-dev)
cargo build --no-default-features  # no Bluetooth (headless)
cargo test --bin rustsploit        # unit tests (bin crate, no lib target)
cargo test --bin rustsploit <name> # single test/module by filter
cargo fmt --check                  # note: repo is not fmt-clean end to end; keep touched files formatted
```

## Using it as an MCP server (for LLM/agent clients)

```bash
cargo run -- --mcp                  # stdio transport (local clients spawn this)
cargo run -- --mcp-http             # Streamable HTTP on 127.0.0.1:8080, path /mcp
cargo run -- --mcp-http 0.0.0.0:8080  # non-loopback: NO auth — warning printed; tunnel/proxy it
```

- `.mcp.json` at the repo root registers the stdio server for clients that
  auto-discover project MCP config.
- 29 tools, 7 resources, 3 resource templates, 4 prompts. Full reference:
  `docs/MCP-Integration.md`. Machine-readable index: `llms.txt`.
- Workflow: `list_modules`/`search_modules` → `module_info` (returns
  `capabilities.target_kind` and the module's `options` prompt keys) →
  `run_module`. Results carry `structuredContent` (`findings[]` for runs);
  `background: true` + `list_jobs` for mass scans.
- Prompts worth using: `assess_target`, `run_module_safely`,
  `summarize_engagement`, `check_unauthenticated_exposure`.
- Resources: `rustsploit:///status`, `rustsploit:///workspace`,
  `rustsploit:///module/{path}`, `rustsploit:///host/{ip}`.

## Working in this repo

- **Modules are exploitation-only.** There is no `check()` phase; do not add one.
- New module = file + `register_native_module!` + `pub mod <name>;` in the
  parent `mod.rs` (all three; the audit script catches a missing third).
- After adding/changing a module's prompts, regenerate the MCP options table:
  `scripts/gen-module-options.py` (writes `src/mcp/module_options.rs`).
- Quality gate: no panics or swallowed errors in new code
  (`scripts/audit-bad-patterns.sh --strict --files <list-file>`; see
  `docs/BAD_PATTERNS.md`). Baselines in `.github/` only ever go down.
- Regenerate `docs/Module-Catalog.md` with `rustsploit --gen-module-catalog`;
  never hand-edit it.
- Module `run()` only ever sees `Target::Single` — the scheduler owns fan-out.
  Declare `target_kind` (network/radio/local) at registration for non-network
  modules.
- Honor `ctx.prompt_only`: answer `cfg_prompt_*` prompts, then return early
  without network/file effects (prompt-harvest dry runs depend on it).
- Cross-interface changes belong in the shared dispatch layer
  (`commands::run_module` → `scheduler::run`), not in one transport.
- Stateful data goes through `tenant::resolve()` stores, never process-global
  singletons.
