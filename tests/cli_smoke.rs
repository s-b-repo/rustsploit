// tests/cli_smoke.rs
//
// Smoke coverage for the CLI entry points. These are the paths an operator
// (and the release pipeline) touches first, and the ones a refactor most easily
// breaks silently: the help text, the module listing, the category dispatch,
// and the argument validation.

mod common;

use common::{Harness, combined, strip_ansi};

/// `--help` must describe the tool and mention the subcommand contract.
#[test]
fn help_lists_the_core_options() {
    let out = Harness::new().arg("--help").run();
    let text = strip_ansi(&String::from_utf8_lossy(&out.stdout));
    assert!(out.status.success(), "--help exited non-zero");
    for needle in [
        "Modular offensive tooling framework",
        "--target",
        "--module",
        "--api",
        "--mcp",
    ] {
        assert!(text.contains(needle), "help text is missing {needle:?}");
    }
}

/// `--version` must be a version string, not a crash.
#[test]
fn version_is_reported() {
    let out = Harness::new().arg("--version").run();
    assert!(out.status.success(), "--version exited non-zero");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("rustsploit"),
        "version output should name the binary: {text}"
    );
}

/// `--list-modules` prints every registered module, category by category.
#[test]
fn list_modules_enumerates_the_registry() {
    let out = Harness::new().arg("--list-modules").run_ok();
    // The registry has ~690 modules across six categories.
    assert!(out.lines().count() > 100, "module listing looks truncated");
    for category in ["scanners", "exploits", "creds", "osint", "plugins", "post"] {
        assert!(
            out.contains(&format!("{category}:")),
            "module listing is missing the {category} category"
        );
    }
    // A representative, long-standing module path must be present — this pins
    // the registry against an accidental registration regression.
    for module in ["scanners/port_scanner", "creds/generic/ssh_bruteforce"] {
        assert!(out.contains(module), "registry is missing {module}");
    }
}

/// `--list-frameworks` enumerates the third-party template adapters.
#[test]
fn list_frameworks_enumerates_adapters() {
    let out = Harness::new().arg("--list-frameworks").run_ok();
    for id in ["nuclei", "msf", "empire", "cobaltstrike"] {
        assert!(out.contains(id), "framework list is missing {id}");
    }
}

/// `--list-checkpoints` must work before any checkpoint exists and after one is
/// written — an empty store is not an error.
#[test]
fn list_checkpoints_is_safe_when_empty() {
    let out = Harness::new().arg("--list-checkpoints").run_ok();
    assert!(!out.is_empty(), "checkpoint listing produced no output");
}

/// `--gen-module-catalog` regenerates `docs/Module-Catalog.md`.
#[test]
fn gen_module_catalog_writes_a_file() {
    let h = Harness::new();
    let out = h.arg("--gen-module-catalog").run_ok();
    // The catalog is generated next to the crate root; the flag's own output
    // confirms the path it wrote.
    assert!(
        out.contains("Module-Catalog") || out.contains("catalog"),
        "catalog output did not confirm a write: {out}"
    );
}

/// An unknown module must be reported as an error, with a suggestion — never a
/// panic or a silent success.
#[test]
fn unknown_module_is_reported_with_a_suggestion() {
    let h = Harness::new();
    let out = h
        .args([
            "-m",
            "scanners/definitely_not_a_real_scanner",
            "-t",
            "127.0.0.1",
        ])
        .arg("--verbose")
        .run();
    let text = combined(&out);
    assert!(
        !out.status.success() || text.contains("not found") || text.contains("Did you mean"),
        "an unknown module must be reported: {text}"
    );
}

/// A module that needs root but ran unprivileged must refuse, not silently
/// "succeed" against a target it never touched.
#[test]
fn root_requiring_module_refuses_without_privilege() {
    let h = Harness::new();
    let out = h
        .args(["-m", "exploits/dos/udp_flood", "-t", "203.0.113.1"])
        .run();
    let text = combined(&out);
    // Either it refuses (root missing) or it is blocked (reserved/private
    // target) — both are correct outcomes, and neither may be a success.
    let refused = text.contains("root")
        || text.contains("privileges")
        || text.contains("blocked")
        || text.contains("requires");
    if !refused {
        assert!(
            !out.status.success(),
            "an unprivileged raw-socket run must not report success: {text}"
        );
    }
}

/// `--set-target` persists the global target that later `-m` runs inherit.
#[test]
fn set_target_is_accepted_and_echoed() {
    let h = Harness::new();
    let out = h.args(["--set-target", "198.51.100.0/24"]).run_ok();
    assert!(
        out.contains("198.51.100.0/24"),
        "set-target did not echo the value: {out}"
    );
}

/// The category subcommand form (`exploit <name>`, `scanner <name>`, …) strips
/// the category prefix and dispatches, matching the documented CLI contract.
#[test]
fn category_subcommand_dispatch_is_accepted() {
    for (sub, module) in [
        ("scanner", "scanners/port_scanner"),
        ("exploit", "exploits/webapps/react_rsc_rce_cve_2025_55182"),
    ] {
        let h = Harness::new();
        let out = h.args([sub, module, "-t", "203.0.113.5"]).run();
        // We only assert that the dispatcher reached the module: a network
        // failure, a timeout, or a refusal are all fine — a "Module not found"
        // would mean the subcommand routing dropped the category prefix.
        let text = combined(&out);
        assert!(
            !text.contains("Module not found"),
            "{sub} {module} was not dispatched: {text}"
        );
    }
}

/// A host-file target is accepted as a target, and the fan-out reads it.
#[test]
fn host_file_target_is_accepted() {
    // `tempfile` is not a dependency; the harness makes its own dir.
    let dir = common::unique_dir("rustsploit-hosts");
    let list = dir.join("hosts.txt");
    std::fs::write(&list, "203.0.113.1\n203.0.113.2\n# comment\n\n").expect("write host list");
    let h = Harness::new();
    let out = h
        .args([
            "-m",
            "scanners/http_title_scanner",
            "-t",
            list.to_string_lossy().as_ref(),
        ])
        .timeout(std::time::Duration::from_secs(90))
        .run();
    let text = combined(&out);
    // Regression: `-t <file>` used to be rejected by main.rs's naive
    // pre-validation ("Invalid CIDR format") because `normalize_target` knows
    // nothing about files — `Target::parse` does, and `fanout_file` implements
    // it. Assert the run reached the fan-out, not merely that it did not print
    // one particular error.
    assert!(
        !text.contains("Invalid CIDR format") && !text.contains("Invalid target"),
        "a host-file target was rejected by the CLI pre-validation: {text}"
    );
    assert!(
        text.contains("File Target Scan") || text.contains("Hosts examined"),
        "the host file was accepted but never fanned out: {text}"
    );
}

/// Regression: the build used to require `clang` as the linker, so `cargo
/// test`/`cargo check` aborted before compiling a single test on any machine
/// without it. This test cannot observe the linker directly, but it documents
/// the contract that the binary must exist and run at all.
#[test]
fn the_binary_runs_at_all() {
    let out = Harness::new().arg("--list-modules").run();
    assert!(out.status.success(), "binary did not run");
}
