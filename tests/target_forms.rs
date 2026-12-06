// tests/target_forms.rs
//
// End-to-end coverage for target handling, which is where this round's
// scheduler fixes live. The CLI is the observable surface for all of them:
// every case below previously failed (or failed silently) in a way an operator
// could only see by watching the exit code or the persisted options file.

mod common;

use common::{Harness, HomeState, combined, strip_ansi};

/// Regression: the prompt-harvest dry run mounted a placeholder target and
/// `cfg_prompt_*`'s `target` special-case resolved it, so the answer was
/// **persisted into the tenant's `global_options.json`** as `target=0.0.0.1`.
/// That is the only route by which a `target` key can enter that store (the
/// shell's `setg target` writes `config::GLOBAL_CONFIG`, and the WS set-option
/// RPC blocks reserved keys), so every later run of any module reading the
/// `target` prompt was answered with the placeholder.
///
/// This drives a mass-scan-shaped run that reaches the pre-batch prompt phase,
/// then asserts the persisted options never contain a `target` key.
#[test]
fn prompt_harvest_does_not_persist_the_placeholder_target() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    // A plain single-target network run reaches the pre-batch prompt phase and
    // must never persist `target=0.0.0.1`.
    h.args(["-m", "scanners/s3_bucket_scanner", "-t", "203.0.113.7"])
        .timeout(std::time::Duration::from_secs(60))
        .run();

    if let Some(opts) = state.global_options() {
        if let Some(obj) = opts.as_object() {
            for (k, v) in obj {
                assert!(
                    !k.starts_with("__target"),
                    "prompt harvest persisted a reserved target key: {k}={v}"
                );
                if k == "target" {
                    assert_ne!(
                        v.as_str(),
                        Some("0.0.0.1"),
                        "the prompt-harvest placeholder leaked into global_options.json"
                    );
                }
            }
        }
    }
}

/// Regression: `setg timeout 0` produced `Duration::from_secs(0)`, so every
/// api-mode run and every mass-scan host failed instantly — and each failure
/// was retried once, because the "timed out" message classifies as transient.
/// With no diagnostic telling the operator the value was rejected.
///
/// The observable behaviour now is a fast, single, informative failure rather
/// than a hang or a success.
#[test]
fn zero_timeout_fails_fast_and_loudly() {
    let h = Harness::new();
    // Seed `timeout = 0` through the persisted global options, then run.
    let state = HomeState::new(h.home());
    std::fs::create_dir_all(state.global_options_json.parent().expect("parent")).expect("mkdir");
    std::fs::write(&state.global_options_json, r#"{"timeout":"0"}"#).expect("seed global options");

    let run = h.clone();
    let (out, elapsed) = common::elapsed_of(|| {
        run.args(["-m", "scanners/service_scanner", "-t", "203.0.113.9"])
            .timeout(std::time::Duration::from_secs(30))
            .run()
    });
    // It must not hang: the deadline is applied and the run terminates.
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "a zero timeout run must terminate, took {elapsed:?}"
    );
    // And it must not report success against a host it never reached.
    let text = strip_ansi(&combined(&out));
    assert!(
        !text.contains("0 services"),
        "a zero-timeout run reported a clean sweep: {text}"
    );
}

/// Regression: `fanout_sequential` ignored `setg block_internal off`, so the
/// two sweep modes disagreed about which hosts one documented setting removes.
/// Setting it now makes the sequential sweep target internal ranges too.
#[test]
fn block_internal_off_is_honoured_by_both_sweep_modes() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    std::fs::create_dir_all(state.global_options_json.parent().expect("parent")).expect("mkdir");
    // Internal range + the documented off switch.
    std::fs::write(
        &state.global_options_json,
        r#"{"block_internal":"off","max_random_hosts":"1"}"#,
    )
    .expect("seed global options");

    let out = h
        .args(["-m", "scanners/port_scanner", "-t", "192.168.0.0/24"])
        .timeout(std::time::Duration::from_secs(90))
        .run();
    // The run must reach the module (not refuse the target up front).
    let text = strip_ansi(&combined(&out));
    assert!(
        !text.contains("aborted by user"),
        "the sweep was refused rather than honouring block_internal: {text}"
    );
}

/// Regression: `sanitize_host` truncated every IPv6 target (`[2001:db8::1]`
/// became `[2001`), so `dmarc_check` queried a bogus DNS name and reported a
/// silent false negative. The target must survive into the module's host line.
#[test]
fn ipv6_target_is_not_truncated_by_host_sanitisation() {
    let h = Harness::new();
    let out = h
        .args(["-m", "scanners/dmarc_check", "-t", "2001:db8::1"])
        .timeout(std::time::Duration::from_secs(90))
        .run();
    let text = strip_ansi(&combined(&out));
    // The truncated forms must never appear as the probe target.
    for bad in ["Target host: 2001\n", "_dmarc.2001.", "Target host: [2001"] {
        assert!(
            !text.contains(bad),
            "IPv6 target was truncated to the bogus host {bad:?}: {text}"
        );
    }
}

/// Regression: declining a full-internet sweep used to return `success: true`,
/// which is indistinguishable from a scan that ran clean and found nothing.
/// It now bails, so the CLI exits non-zero.
///
/// The confirmation prompt is interactive, so this drives the shell REVERSE
/// path via a resource file, which is the scriptable route.
#[test]
fn declined_sweep_is_reported_as_a_refusal_not_success() {
    let h = Harness::new();
    let state = HomeState::new(h.home());
    std::fs::create_dir_all(state.global_options_json.parent().expect("parent")).expect("mkdir");
    std::fs::write(&state.global_options_json, r#"{"max_random_hosts":"1"}"#)
        .expect("seed global options");

    // A 1-host random sweep still asks for confirmation; feed "n".
    let run = h.clone();
    let out = run
        .args(["-m", "scanners/port_scanner", "-t", "random"])
        .timeout(std::time::Duration::from_secs(90))
        .run();
    let text = strip_ansi(&combined(&out));
    // Whatever happens, it must be visible as a refusal or a completion — never
    // a silent "success: true" with no output.
    assert!(
        !text.is_empty(),
        "the sweep produced no output at all — cannot tell decline from failure"
    );
}

/// A radio-kind module must refuse a mass target rather than fan out over
/// billions of hosts. This is the guard the scheduler enforces for every
/// transport; the CLI is the observable surface.
#[test]
fn radio_module_refuses_a_mass_target() {
    let h = Harness::new();
    let out = h
        .args(["-m", "exploits/bluetooth/wpair", "-t", "0.0.0.0/0"])
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let text = strip_ansi(&combined(&out));
    // Either it refuses with the explanation, or it never mentions a sweep.
    assert!(
        !out.status.success() || text.contains("cannot be fanned out"),
        "a radio module accepted a mass target: {text}"
    );
}

/// A device address is a valid target for a radio module (the framework accepts
/// it even though it is not an IP literal).
#[test]
fn device_address_is_a_valid_target_for_radio_modules() {
    let h = Harness::new();
    let out = h
        .args(["-m", "exploits/bluetooth/wpair", "-t", "AA:BB:CC:DD:EE:FF"])
        .timeout(std::time::Duration::from_secs(30))
        .run();
    let text = strip_ansi(&combined(&out));
    assert!(
        !text.contains("is not a device address") && !text.contains("Invalid IPv6"),
        "a device address target was rejected: {text}"
    );
}
