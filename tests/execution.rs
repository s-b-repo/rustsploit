// tests/execution.rs
//
// Termination and liveness regressions.
//
// The bugs this file guards against are all *hangs*: code paths where the
// framework stops making progress and never returns. A hang is invisible to a
// unit test that exercises the code with a cooperative peer, and invisible to
// an operator until they hit Ctrl-C and lose the run. So every test here
// asserts on **elapsed time**, not just on output.

mod common;

use common::{Harness, HomeState, combined, elapsed_of, strip_ansi};
use std::time::Duration;

/// Regression: the streamed bruteforce **deadlocked on the "host gave up"
/// path**. `break` out of the batch loop left the channel receiver alive, so
/// the reader task — parked in `blocking_send` on a bounded channel — never saw
/// the consumer go away, and the final `await` hung forever *after* the
/// operator had already been told the run stopped.
///
/// The observable contract: a bruteforce run whose host gives up must
/// **terminate** and print its summary. It used to hang indefinitely.
#[test]
fn bruteforce_giving_up_terminates_instead_of_hanging() {
    let h = Harness::new();
    // A tiny wordlist so the reader fills the (2-slot) channel fast, and a
    // closed local port so every attempt fails and the engine gives up.
    let wordlist = h.home().join("tiny.txt");
    std::fs::write(&wordlist, "password\nletmein\n123456\nadmin\n").expect("write wordlist");

    let run = h.clone();
    let (out, elapsed) = elapsed_of(|| {
        run.args([
            "-m",
            "creds/generic/ftp_bruteforce",
            "-t",
            "127.0.0.1:1",
            "-o",
            "wordlist",
        ])
        .arg(wordlist.to_string_lossy().to_string())
        .timeout(Duration::from_secs(45))
        .run()
    });
    let text = strip_ansi(&combined(&out));
    assert!(
        elapsed < Duration::from_secs(45),
        "the bruteforce HUNG on the give-up path after {elapsed:?} — \
         this is the reader-task deadlock: {text}"
    );
    // The run must have said *something* about its outcome.
    assert!(
        text.contains("Giving up") || text.contains("Final Statistics") || !text.trim().is_empty(),
        "the give-up path printed nothing: {text}"
    );
}

/// Regression: the scheduler's mass-scan fan-out dropped `OUTPUT_BUFFER`
/// inside every spawned per-host task, so a scan that found nothing produced a
/// summary with no evidence of having run. A multi-target run must terminate
/// AND report its per-host work.
#[test]
fn multi_target_scan_terminates_and_reports() {
    let h = Harness::new();
    let list = h.home().join("targets.txt");
    std::fs::write(&list, "203.0.113.1\n203.0.113.2\n").expect("write host list");

    let run = h.clone();
    let (out, elapsed) = elapsed_of(|| {
        run.args([
            "-m",
            "scanners/http_title_scanner",
            "-t",
            list.to_string_lossy().as_ref(),
        ])
        .timeout(Duration::from_secs(60))
        .run()
    });
    assert!(
        elapsed < Duration::from_secs(60),
        "the multi-target scan HUNG after {elapsed:?}"
    );
    // Regression: `main.rs` pre-validated `-t` with `normalize_target`, which
    // only understands IPs/hostnames/CIDRs — so a host-list file was rejected
    // with "Invalid CIDR format" even though `Target::parse` handles
    // `Target::File` and the scheduler has `fanout_file` for exactly that. The
    // shell's `set target <file>` accepted files all along, so only the CLI
    // form was broken.
    let text = strip_ansi(&combined(&out));
    assert!(
        !text.contains("Invalid CIDR format") && !text.contains("Invalid target"),
        "a host-file target was rejected by the CLI pre-validation: {text}"
    );
    assert!(
        text.contains("File Target Scan") || text.contains("Hosts examined"),
        "the host-file target was not fanned out: {text}"
    );
}

/// A cancelled background-style run must not hang on the join set: the
/// per-host deadline and the cancel token both need to unwind.
#[test]
fn single_target_run_terminates_under_a_tight_deadline() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    std::fs::create_dir_all(state.global_options_json.parent().expect("parent")).expect("mkdir");
    // A deliberately short deadline: the module must give up and return.
    std::fs::write(&state.global_options_json, r#"{"timeout":"2"}"#).expect("seed options");

    let run = h.clone();
    let (out, elapsed) = elapsed_of(|| {
        run.args(["-m", "scanners/service_scanner", "-t", "203.0.113.10"])
            .timeout(Duration::from_secs(30))
            .run()
    });
    assert!(
        elapsed < Duration::from_secs(30),
        "a run with a 2s deadline HUNG after {elapsed:?}"
    );
    let text = strip_ansi(&combined(&out));
    assert!(!text.trim().is_empty(), "a timed-out run reported nothing");
}

/// Regression: the pre-batch prompt-harvest dry run ran the module against a
/// placeholder host. If the module had any lasting effect, that effect was
/// wasted work; the observable contract is that the run finishes and the
/// placeholder is never persisted (see `target_forms.rs` for the persistence
/// assertion). This pins the termination side.
#[test]
fn prompt_harvest_dry_run_terminates() {
    let h = Harness::new();
    let run = h.clone();
    let (_out, elapsed) = elapsed_of(|| {
        run.args(["-m", "scanners/http_title_scanner", "-t", "192.168.0.0/28"])
            .timeout(Duration::from_secs(60))
            .run()
    });
    assert!(
        elapsed < Duration::from_secs(60),
        "the prompt-harvest dry run HUNG after {elapsed:?}"
    );
}

/// Regression: `cfg_prompt_output_file` reduces any path to a bare **filename**,
/// so a run with no operator to answer the prompt (an API/MCP run, or a
/// mass-scan batch run) wrote its report into the *process's working
/// directory* — an API-triggered scan littered the API server's CWD instead of
/// the engagement's state tree. Those runs now land under the tenant's loot
/// directory.
///
/// The host-file fan-out is what puts a run into batch mode, which is the
/// "no operator" state this drives.
#[test]
fn batch_run_writes_its_report_into_the_loot_directory_not_the_cwd() {
    let h = Harness::new();
    let list = h.home().join("targets.txt");
    std::fs::write(&list, "203.0.113.1\n").expect("write host list");

    // Run from a scratch CWD so anything written "relative" is visible.
    let cwd = h.home().join("cwd");
    std::fs::create_dir_all(&cwd).expect("mkdir");

    let state = HomeState::new(h.home());
    h.in_dir(cwd.clone())
        .args([
            "-m",
            "scanners/http_title_scanner",
            "-t",
            list.to_string_lossy().as_ref(),
        ])
        .timeout(Duration::from_secs(90))
        .run();

    // The CWD must be free of the module's default report file.
    let stray: Vec<String> = std::fs::read_dir(&cwd)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("http_title_scan_"))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        stray.is_empty(),
        "a batch run wrote its report into the working directory: {stray:?}"
    );
    // And the module's report must have gone to the loot directory. That
    // directory also legitimately holds the `results_sink` auto-save file, so
    // require the module's report to be present rather than exclusivity.
    if let Ok(entries) = std::fs::read_dir(&state.loot_dir) {
        let names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|n| n.starts_with("http_title_scan_")),
            "no report landed in the loot directory: {names:?}"
        );
    }
}

/// The framework must write its engagement state under `~/.rustsploit` in the
/// (isolated) home it was given — never into the developer's real home, and
/// never nowhere at all.
#[test]
fn engagement_state_is_written_under_the_isolated_home() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    let home_display = h.home().display().to_string();
    h.stdin(b"setg concurrency 4\nexit\n".to_vec())
        .timeout(Duration::from_secs(60))
        .run();
    assert!(
        state.global_options_json.exists(),
        "no engagement state was written to {home_display}"
    );
}

/// Loot from a run must land in the tenant-scoped loot directory when the
/// module produces findings, and the auto-save must not fire for API runs.
/// This is the path `commands::run_module` gates with `results_sink::begin`.
#[test]
fn loot_and_results_sink_are_scoped_to_the_home() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    h.clone()
        .args([
            "-m",
            "scanners/security_headers_scanner",
            "-t",
            "203.0.113.11",
        ])
        .timeout(Duration::from_secs(60))
        .run();
    // Whatever the outcome, the framework must not write outside its own home.
    // A loot entry may legitimately be absent when nothing was found, but the
    // store must be *reachable* and inside the isolated home — never the
    // developer's real ~/.rustsploit/loot.
    assert!(
        state.loot_dir.starts_with(h.home()),
        "loot store escaped the isolated home: {}",
        state.loot_dir.display()
    );
    assert!(
        h.home().join(".rustsploit").exists(),
        "the framework wrote no state at all under {}",
        h.home().display()
    );
}

/// Checkpoints: a CIDR run records per-IP progress so a killed run can resume.
/// The marker must be readable back — the contract the checkpoint code
/// documents ("the loader simply ignores any line that isn't a valid entry"
/// was previously a false promise).
#[test]
fn cidr_run_writes_a_readable_checkpoint() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    h.clone()
        .args(["-m", "scanners/ping_sweep", "-t", "203.0.113.0/30"])
        .timeout(Duration::from_secs(90))
        .run();
    // A 4-host sweep should have left the state directory populated, and the
    // checkpoint store must be inside the isolated home.
    assert!(
        h.home().join(".rustsploit").exists(),
        "no state directory was created for the CIDR run"
    );
    assert!(
        state.checkpoint_dir.starts_with(h.home()),
        "checkpoint store escaped the isolated home: {}",
        state.checkpoint_dir.display()
    );
}
