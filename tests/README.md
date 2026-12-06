# The end-to-end suite

Five integration-test binaries plus a shared harness. Everything here drives the
**built binary** from outside, so it survives any internal refactor that does
not change observable behaviour.

```
tests/
  common/mod.rs        shared harness ▸ temp HOME, arg/env setup, output capture
  cli_smoke.rs         CLI entry points: help, version, --list-modules, subcommands
  module_registry.rs   registry contracts: no duplicates, known categories, catalog
  target_forms.rs      target handling: the scheduler fixes' observable surface
  execution.rs         termination/liveness: the hang regressions
  protocol_wire.rs     protocol-codec regressions, observable from outside
  shell_repl.rs        the interactive shell, driven non-interactively
```

## Why these are end-to-end, and where the unit tests live

`rustsploit` is a **binary crate** — there is no `[lib]` target and no
`src/lib.rs`. A file in `tests/` is compiled as its own separate crate, and a
bin crate exposes **no library surface**, so `use rustsploit::…` does not
compile and cannot be made to compile. Integration tests therefore cannot reach
`crate::scheduler`, `crate::utils::…`, or any other internal item.

Consequently the two layers cover different ground, and neither replaces the
other:

| Layer | Lives in | Runs with | Can see |
|---|---|---|---|
| **Unit** | `#[cfg(test)] mod tests` beside the code | `cargo test --bin rustsploit` | crate internals, exact bytes, private fns |
| **End-to-end** | `tests/` (this folder) | `cargo test` (all targets) | the binary's CLI, shell, exit codes, files on disk |

The byte-level wire-format invariants are pinned by the unit tests next to each
codec — e.g. `hci::tests::sockaddr_l2_layout_is_little_endian`,
`att::tests::read_by_group_type_response_is_parsed`,
`obex::tests::{connect_pdu_layout, parse_ok_response}`,
`hidp::tests::transaction_constants_sit_in_their_nibbles`,
`ll::tests::ll_control_opcodes_are_the_spec_values`,
`l2cap_ertm::tests::fcr_header_bit_layout_is_the_spec_one`,
`tls_fingerprint::tests::jarm_*`. `tests/protocol_wire.rs` is the outer shell
around those: it verifies the *modules that carry the codecs* stay registered,
that radio/local target kinds are still enforced across transports, and that
the template engine still parses and executes.

## Adding a test

Pick the file by what you are observing, then use the harness:

```rust
mod common;
use common::{Harness, combined, strip_ansi};

#[test]
fn a_refusal_is_reported() {
    let out = Harness::new()
        .args(["-m", "exploits/dos/udp_flood", "-t", "127.0.0.1"])
        .timeout(std::time::Duration::from_secs(60))
        .run();
    assert!(strip_ansi(&combined(&out)).contains("blocked"));
}
```

`Harness` always runs with a **unique throwaway `HOME`**, so a test can never
read or write the developer's real `~/.rustsploit` (global options, loot,
loot, checkpoints). Prefer asserting on *observable* behaviour — exit status,
a message, a file that does or does not exist — over on internal state.

## Two things to avoid

1. **Never invoke `--import-template` here.** It writes a generated module into
   the crate's own `src/modules/<category>/translated/` and appends a
   `pub mod` line to that category's `mod.rs`, which makes the crate fail to
   compile until the tree is reverted. There is no output-directory option for
   it. Use `--run-template` (non-mutating) to exercise the same template engine.
2. **Never let a test depend on a network target that answers.** Use
   `TEST-NET-3` (`203.0.113.0/24`, RFC 5737), closed local ports, or the local
   loopback; assertion failures should come from the framework's own logic, not
   from a peer's mood.

## Running

```bash
cargo test                        # unit + every integration binary
cargo test --test shell_repl     # one binary
cargo test --bin rustsploit      # unit tests only
```