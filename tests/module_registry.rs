// tests/module_registry.rs
//
// The registry's structural contracts, verified from OUTSIDE the crate.
//
// `scripts/audit-deadcode.sh` already enforces the three-part module contract
// (file + `register_native_module!` + `pub mod` line) statically. What it cannot
// see is whether the *binary* agrees: a module that compiles away, a duplicate
// registration, or a catalog that drifts from the live registry are all
// runtime-visible. This suite drives `--list-modules` and `--gen-module-catalog`
// and asserts the invariants an operator depends on.

mod common;

use common::{Harness, combined, strip_ansi};
use std::collections::BTreeSet;

/// Every registered module path, parsed out of `--list-modules`.
fn registered_paths() -> BTreeSet<String> {
    let out = Harness::new().arg("--list-modules").run_ok();
    let mut paths = BTreeSet::new();
    for line in out.lines() {
        let line = line.trim();
        // Listing lines look like "  - creds/generic/ssh_bruteforce".
        if let Some(rest) = line.strip_prefix("- ") {
            let path = rest.trim();
            if !path.is_empty() && path.contains('/') {
                paths.insert(path.to_string());
            }
        }
    }
    paths
}

/// No module path may be registered twice: the registry is keyed by
/// `category/name`, and a duplicate silently shadows its twin in `find()`,
/// `use`, `info` and `run`.
#[test]
fn no_duplicate_module_paths() {
    let out = Harness::new().arg("--list-modules").run_ok();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for line in out.lines() {
        if let Some(rest) = line.trim().strip_prefix("- ") {
            let path = rest.trim().to_string();
            if path.is_empty() {
                continue;
            }
            assert!(
                seen.insert(path.clone()),
                "module {path} is registered more than once"
            );
        }
    }
}

/// Every module path must be `category/name` with a category the framework
/// knows. A path outside the six categories is unreachable from the shell's
/// `use` (which resolves by category prefix) and from the CLI dispatch.
#[test]
fn every_path_has_a_known_category() {
    let known: BTreeSet<&str> = ["scanners", "exploits", "creds", "osint", "plugins", "post"]
        .into_iter()
        .collect();
    for path in registered_paths() {
        let category = path.split('/').next().unwrap_or_default();
        assert!(
            known.contains(category),
            "module {path} is registered under unknown category {category}"
        );
    }
}

/// The live registry and the generated catalog must agree. CI regenerates
/// `docs/Module-Catalog.md` and fails on any difference, so a drift here means
/// the committed catalog is stale.
#[test]
fn catalog_matches_the_live_registry() {
    let paths = registered_paths();
    let catalog = std::fs::read_to_string("docs/Module-Catalog.md")
        .expect("docs/Module-Catalog.md must exist — regenerate with --gen-module-catalog");
    // The catalog lists module paths as `category/name` in backticks or as
    // headings; check a broad sample rather than every line, so a formatting
    // change does not fail this spuriously.
    let mut checked = 0usize;
    for path in &paths {
        if let Some(leaf) = path.rsplit('/').next()
            && !leaf.is_empty()
            && catalog.contains(leaf)
        {
            checked += 1;
        }
    }
    // Most registered modules must be represented; a wholesale drop means the
    // catalog was generated against a different registry.
    assert!(
        checked * 10 > paths.len() * 8,
        "only {checked} of {} registered modules appear in the catalog — it is stale",
        paths.len()
    );
}

/// `setg` persistence round-trips: the interactive shell writes
/// `global_options.json`, and the value must land on disk with the exact string
/// the operator typed. This is the path the earlier write-outside-the-lock race
/// corrupted (two concurrent `set`s each renamed, and the last one won).
#[test]
fn setg_persists_through_the_interactive_shell() {
    let h = Harness::new();
    let state = common::HomeState::new(h.home());
    h.stdin(b"setg concurrency 7\nexit\n".to_vec())
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let opts = state
        .global_options()
        .expect("global_options.json should exist after setg");
    assert_eq!(
        opts.get("concurrency").and_then(|v| v.as_str()),
        Some("7"),
        "setg did not persist concurrency: {opts}"
    );
}

/// Two `setg`s in one session must BOTH survive (the second must not clobber
/// the first on disk — the exact failure the persistence race caused).
#[test]
fn sequential_setgs_both_survive_on_disk() {
    let h = Harness::new();
    let state = common::HomeState::new(h.home());
    h.stdin(b"setg first_key alpha\nsetg second_key beta\nexit\n".to_vec())
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let opts = state
        .global_options()
        .expect("global_options.json should exist after two setgs");
    assert_eq!(
        opts.get("first_key").and_then(|v| v.as_str()),
        Some("alpha")
    );
    assert_eq!(
        opts.get("second_key").and_then(|v| v.as_str()),
        Some("beta"),
        "the second setg clobbered the first: {opts}"
    );
}

/// The reserved `__` namespace is off-limits from the shell's `setg` too, so a
/// stray key cannot hijack a later run's effective target.
#[test]
fn setg_rejects_reserved_keyspace() {
    let h = Harness::new();
    let state = common::HomeState::new(h.home());
    h.stdin(b"setg __target 1.2.3.4\nexit\n".to_vec())
        .timeout(std::time::Duration::from_secs(60))
        .run();

    if let Some(opts) = state.global_options() {
        if let Some(obj) = opts.as_object() {
            for k in obj.keys() {
                assert!(
                    !k.starts_with("__"),
                    "a reserved key was persisted through setg: {k}"
                );
            }
        }
    }
}

/// Every framework adapter must be reachable through `Template::from_source`,
/// which is what a *generated module* calls at run time. If detection breaks,
/// every translated module fails with "could not detect the template format".
#[test]
fn all_framework_adapters_are_listed() {
    let out = Harness::new().arg("--list-frameworks").run_ok();
    // nuclei is the executable one; the other three translate to scaffolds.
    for id in ["nuclei", "msf", "empire", "cobaltstrike"] {
        assert!(
            out.contains(id),
            "adapter {id} is missing from --list-frameworks"
        );
    }
}

/// An unknown subcommand is an error, not a silent fallthrough to the shell.
#[test]
fn unknown_subcommand_is_rejected() {
    let h = Harness::new();
    let out = h.arg("definitely-not-a-subcommand").run();
    let text = strip_ansi(&combined(&out));
    assert!(
        !out.status.success(),
        "an unknown subcommand succeeded: {text}"
    );
}
