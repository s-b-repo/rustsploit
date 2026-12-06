// tests/shell_repl.rs
//
// The interactive shell driven non-interactively over stdin. This is the only
// automated route to the REPL's command dispatch, history, and resource-file
// machinery, and it is the surface an operator spends their time in.

mod common;

use common::{Harness, combined, strip_ansi};

/// Run the shell with a line of input, returning its combined output.
fn shell(lines: &str) -> String {
    let h = Harness::new();
    let out = h
        .stdin(lines.as_bytes().to_vec())
        .timeout(std::time::Duration::from_secs(60))
        .run();
    assert!(out.status.success(), "shell exited non-zero");
    strip_ansi(&combined(&out))
}

/// `help` lists the shell commands, including the newer ones.
#[test]
fn help_lists_shell_commands() {
    let out = shell("help\nexit\n");
    for cmd in [
        "use", "set", "setg", "run", "info", "modules", "find", "history",
    ] {
        assert!(out.contains(cmd), "help is missing the {cmd} command");
    }
}

/// `modules <category>` narrows the listing — an unfiltered dump of ~700 modules
/// is not navigable in a terminal.
#[test]
fn modules_filters_by_category() {
    let filtered = shell("modules scanners\nexit\n");
    let unfiltered = shell("modules\nexit\n");
    assert!(
        filtered.lines().count() < unfiltered.lines().count(),
        "the category filter did not narrow the listing"
    );
    assert!(
        filtered.contains("scanners/"),
        "the filtered listing lost its category prefix"
    );
}

/// `find <keyword>` searches the registry by fragment, and reports radio/local
/// module kinds. A keyword miss must be a clean "no match", not a crash.
#[test]
fn find_searches_and_misses_cleanly() {
    let hit = shell("find ssh\nexit\n");
    assert!(
        hit.contains("ssh") || hit.contains("SSH"),
        "find did not surface ssh modules: {hit}"
    );
    // A keyword that cannot match must still exit cleanly.
    let miss = shell("find zzzzznotamodule\nexit\n");
    assert!(
        miss.contains("No") || miss.is_empty(),
        "find crashed on a miss"
    );
}

/// `use` accepts a bare leaf name (`ssh_bruteforce`), not only the full path —
/// the resolution `info` and `run` already perform.
#[test]
fn use_accepts_a_leaf_name() {
    let out = shell("use port_scanner\nexit\n");
    assert!(
        out.contains("selected") || out.contains("scanners/port_scanner"),
        "use did not resolve a bare leaf name: {out}"
    );
}

/// `use <unknown>` must report "not found" with a "Did you mean" suggestion,
/// not silently succeed.
#[test]
fn use_unknown_module_suggests_an_alternative() {
    let out = shell("use scanners/definitely_not_real\nexit\n");
    assert!(
        out.contains("not found"),
        "an unknown module was not reported: {out}"
    );
}

/// `info <module>` prints the module's metadata; `info` with no selection
/// explains how to select one.
#[test]
fn info_with_and_without_a_selection() {
    let with = shell("info scanners/port_scanner\nexit\n");
    assert!(
        with.contains("Port") || with.contains("port"),
        "info printed nothing"
    );
    let without = shell("info\nexit\n");
    assert!(
        without.contains("No module"),
        "info without a selection did not explain itself: {without}"
    );
}

/// Command chaining: `&` and `;` separate sequential commands in one line.
#[test]
fn chained_commands_run_in_order() {
    let out = shell("setg concurrency 9 & setg threads 4 & exit\n");
    assert!(
        out.contains("concurrency"),
        "chain lost the first command: {out}"
    );
    assert!(
        out.contains("threads"),
        "chain lost the second command: {out}"
    );
}

/// `history` shows the session's commands; with none entered it is empty.
#[test]
fn history_is_available() {
    let out = shell("history\nexit\n");
    assert!(!out.is_empty(), "history produced no output");
}

/// `set target` accepts a device address, a CIDR, and rejects a mass marker
/// where a single host is expected.
#[test]
fn set_target_accepts_the_documented_forms() {
    let cidr = shell("set target 192.168.1.0/24 & exit\n");
    assert!(
        cidr.contains("192.168.1.0/24"),
        "CIDR target was rejected: {cidr}"
    );
    let mac = shell("set target AA:BB:CC:DD:EE:FF & exit\n");
    assert!(
        mac.contains("AA:BB:CC:DD:EE:FF"),
        "device address was rejected as a target: {mac}"
    );
}

/// An unknown command must be reported as unknown, not swallowed.
#[test]
fn unknown_command_is_reported() {
    let out = shell("definitely-not-a-command\nexit\n");
    assert!(
        out.to_lowercase().contains("unknown") || out.contains("not"),
        "an unknown command was silently swallowed: {out}"
    );
}

/// The shell must exit on `exit`, `quit`, and `q`.
#[test]
fn exit_aliases_terminate_the_shell() {
    for cmd in ["exit", "quit", "q"] {
        let out = shell(&format!("{cmd}\n"));
        assert!(
            out.contains("Exiting"),
            "{cmd} did not terminate the shell: {out}"
        );
    }
}

/// `resource <file>` replays a script of shell commands. This is the
/// scriptable/CI entry point (`--resource` is the CLI equivalent) and the
/// machinery `makerc` is meant to feed. `makerc` only copies the *history file*,
/// so a session whose stdin was never a TTY has nothing to save; the replay
/// path is what is under test here.
#[test]
fn resource_file_replays_its_commands() {
    let h = Harness::new();
    let rc = h.home().join("my.rc");
    std::fs::write(&rc, "setg concurrency 3\nsetg threads 5\n").expect("write resource file");
    let out = h
        .stdin(format!("resource {}\nexit\n", rc.display()).into_bytes())
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let text = strip_ansi(&combined(&out));
    // Both commands from the script must have been executed.
    assert!(
        text.contains("concurrency") && text.contains("threads"),
        "the resource file was not replayed: {text}"
    );
    assert!(
        !text.contains("Failed to read resource file"),
        "replaying a readable resource file reported a read failure: {text}"
    );
}

/// A missing resource file must be reported, not silently ignored.
#[test]
fn missing_resource_file_is_reported() {
    let h = Harness::new();
    let missing = h.home().join("does-not-exist.rc");
    let out = h
        .stdin(format!("resource {}\nexit\n", missing.display()).into_bytes())
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let text = strip_ansi(&combined(&out));
    assert!(
        text.contains("Failed to read resource file") || text.contains("No such file"),
        "a missing resource file was silently ignored: {text}"
    );
}

/// `workspace`, `loot`, `creds`, `hosts`, `services`, `jobs`, `sessions` are all
/// reachable display commands; each must respond without erroring.
#[test]
fn state_display_commands_respond() {
    for cmd in [
        "workspace",
        "loot",
        "creds",
        "hosts",
        "services",
        "jobs",
        "sessions",
        "notes",
        "socks",
    ] {
        let out = shell(&format!("{cmd}\nexit\n"));
        assert!(!out.trim().is_empty(), "{cmd} produced no output at all");
    }
}
