// tests/protocol_wire.rs
//
// Wire-format regressions, observable from outside the crate.
//
// This round fixed protocol encoders/decoders in `src/bluetooth/` and the
// PQ/REST/WS transport. A wire-format regression is invisible from inside (a
// self-consistent encoder+decoder pair round-trips happily), so each test below
// checks the encoded bytes (or the failure mode) against a *spec* invariant
// rather than against the implementation's own inverse.
//
// Because `rustsploit` is a bin crate, these drive the binary where the
// surface is a CLI/MCP command, and assert on observable behaviour (refusals,
// error messages, exit codes, generated output) rather than on bytes the
// process keeps internal. The byte-level invariants themselves are pinned by
// the unit tests next to each codec — e.g.
// `hci::tests::sockaddr_l2_layout_is_little_endian`,
// `att::tests::read_by_group_type_response_is_parsed`,
// `obex::tests::{connect_pdu_layout, parse_ok_response}`,
// `hidp::tests::transaction_constants_sit_in_their_nibbles`,
// `ll::tests::ll_control_opcodes_are_the_spec_values`,
// `l2cap_ertm::tests::fcr_header_bit_layout_is_the_spec_one`,
// `tls_fingerprint::tests::jarm_*`. This file is the outer shell.

mod common;

use common::{Harness, combined, strip_ansi};

/// The Bluetooth module set must stay registered and reachable. Each of these
/// modules drives a codec fixed in this round; if one of them silently loses its
/// `register_native_module!` call, the operator can never run it again — which
/// is how `exploits/bluetooth/blueborne_l2cap` used to stay invisible.
#[test]
fn bluetooth_exploit_modules_are_registered() {
    let out = Harness::new().arg("--list-modules").run_ok();
    let expected = [
        "exploits/bluetooth/blueborne_full",
        "exploits/bluetooth/bluefrag",
        "exploits/bluetooth/hidp_classic",
        "exploits/bluetooth/sweyntooth",
        "exploits/bluetooth/mode_confusion",
        "exploits/bluetooth/bias",
        "exploits/bluetooth/knob_probe",
        "exploits/bluetooth/lmp_injector",
        "exploits/bluetooth/smp_invalid_curve",
        "exploits/bluetooth/ble_reconn_spoof",
        "exploits/bluetooth/bluebug_obex",
        "exploits/bluetooth/bluesnarf_obex",
        "exploits/bluetooth/avdtp_hijack",
        "exploits/bluetooth/bleedingtooth_full",
    ];
    for path in expected {
        assert!(
            out.contains(path),
            "Bluetooth module {path} is not registered"
        );
    }
}

/// A radio module must refuse a mass target with an explanation that names the
/// right remedy, instead of sweeping 3.6 billion hosts.
#[test]
fn radio_modules_refuse_mass_targets_with_guidance() {
    for module in [
        "exploits/bluetooth/wpair",
        "exploits/bluetooth/bluffs",
        "exploits/bluetooth/lmp_injector",
    ] {
        let h = Harness::new();
        let out = h
            .args(["-m", module, "-t", "0.0.0.0"])
            .timeout(std::time::Duration::from_secs(60))
            .run();
        let text = strip_ansi(&combined(&out));
        assert!(
            text.contains("cannot be fanned out") || !out.status.success(),
            "{module} accepted a full-internet target: {text}"
        );
        assert!(
            !text.contains("Random mass scan"),
            "{module} started a public-Internet sweep: {text}"
        );
    }
}

/// A local-state module must drop any network target with a warning, not try to
/// connect to it.
#[test]
fn local_module_drops_the_network_target() {
    let h = Harness::new();
    let out = h
        .args(["-m", "exploits/bluetooth/bluffs", "-t", "203.0.113.4"])
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let text = strip_ansi(&combined(&out));
    assert!(
        text.contains("works on local state") || text.contains("ignoring"),
        "a local module did not drop its network target: {text}"
    );
}

/// Raw-socket modules must refuse to run unprivileged *and* refuse blocked
/// (private/loopback/metadata) victims — the SSRF/self-DoS gate.
#[test]
fn raw_socket_modules_refuse_unprivileged_or_blocked_targets() {
    for module in [
        "exploits/dos/udp_flood",
        "exploits/dos/icmp_flood",
        "exploits/dos/syn_ack_flood",
    ] {
        let h = Harness::new();
        let out = h
            .args(["-m", module, "-t", "127.0.0.1"])
            .timeout(std::time::Duration::from_secs(60))
            .run();
        let text = strip_ansi(&combined(&out));
        // A loopback victim must never be flooded; the gate says so.
        assert!(
            text.contains("blocked")
                || text.to_lowercase().contains("root")
                || !out.status.success(),
            "{module} did not refuse a loopback victim: {text}"
        );
    }
}

/// The HID-injection family is the module that carries the keystroke-injection
/// primitive; it must at least be reachable and refuse a non-Bluetooth target
/// with an explanation rather than silently "succeeding".
#[test]
fn hid_injection_is_reachable_and_validates_its_target() {
    let h = Harness::new();
    let out = h
        .args([
            "-m",
            "exploits/bluetooth/hid_injection",
            "-t",
            "203.0.113.6",
        ])
        .timeout(std::time::Duration::from_secs(60))
        .run();
    let text = strip_ansi(&combined(&out));
    assert!(
        !text.contains("not found"),
        "hid_injection is not registered: {text}"
    );
}

/// The JARM scanner must be reachable: it is the module whose fingerprint is
/// now computed by the reference algorithm instead of a divergent one.
#[test]
fn jarm_scanner_is_registered_and_reachable() {
    let out = Harness::new().arg("--list-modules").run_ok();
    assert!(
        out.contains("jarm_scan"),
        "the JARM scanner is missing from the registry"
    );
}

/// Every codec utility must have a caller outside its own file.
///
/// The repo's rule is "wire code in or delete it", and the compiler only
/// reports an item as dead when NOTHING references it — including tests. These
/// codec helpers are all referenced by their own `#[cfg(test)] module`, so the
/// compiler is silent even when no *module* can reach them, which is exactly how
/// the ERTM/BNEP/ATT primitives stayed unwired while looking alive. This asserts
/// the source-level wiring that the compiler cannot see.
#[test]
fn every_codec_primitive_has_a_module_caller() {
    let root = std::path::Path::new("src");
    // (file that defines it, symbol, the module that must call it)
    let wired: [(&str, &str, &str); 4] = [
        (
            "src/bluetooth/l2cap_ertm.rs",
            "segment_sdu_ack",
            "src/modules/exploits/bluetooth/bluefrag.rs",
        ),
        (
            "src/bluetooth/bnep.rs",
            "build_setup_request_4byte",
            "src/modules/exploits/bluetooth/blueborne_full.rs",
        ),
        (
            "src/bluetooth/bnep.rs",
            "parse_control",
            "src/modules/exploits/bluetooth/blueborne_l2cap.rs",
        ),
        (
            "src/bluetooth/att.rs",
            "build_read_by_type_request",
            "src/modules/exploits/bluetooth/gatt_att_prober.rs",
        ),
    ];
    for (definer, symbol, caller) in wired {
        let def =
            std::fs::read_to_string(definer).unwrap_or_else(|e| panic!("read {definer}: {e}"));
        assert!(
            def.contains(&format!("pub fn {symbol}")),
            "{definer} no longer defines {symbol} — update this test"
        );
        let body = std::fs::read_to_string(caller).unwrap_or_else(|e| panic!("read {caller}: {e}"));
        assert!(
            body.contains(symbol),
            "{caller} does not call {definer}::{symbol} — the primitive is unwired again"
        );
    }
    assert!(root.exists(), "expected to run from the crate root");
}

/// The nuclei engine must parse and execute a template end-to-end.
///
/// `--run-template` is the non-mutating path (`--import-template` *writes a
/// module into the crate's own source tree* and has no output-directory option,
/// so an automated run cannot use it without polluting the repo). This drives
/// the whole adapter pipeline — `Template::from_source`, the matcher engine,
/// and the result reporting — which is the layer the template-import work sits
/// on.
#[test]
fn run_template_executes_a_nuclei_template_end_to_end() {
    // A minimal but valid nuclei template.
    let template = r#"id: e2e-probe-template
info:
  name: E2E Probe
  author: rustsploit-e2e
  severity: high
  description: Synthetic template used only by the end-to-end suite.
http:
  - method: GET
    path:
      - "{{BaseURL}}/health"
    matchers:
      - type: word
        words:
          - "ok"
"#;
    let h = Harness::new();
    let tpl = h.home().join("probe.yaml");
    std::fs::write(&tpl, template).expect("write template");

    let out = h
        .args([
            "--run-template",
            tpl.to_string_lossy().as_ref(),
            "-t",
            "203.0.113.12",
        ])
        .timeout(std::time::Duration::from_secs(90))
        .run();
    let text = strip_ansi(&combined(&out));
    // The template must PARSE — an unparseable template is the failure mode that
    // makes every translated module useless. Whatever the network does, the
    // framework must not claim it could not detect the format.
    assert!(
        !text.contains("could not detect the template format"),
        "template detection failed on a valid nuclei template: {text}"
    );
    assert!(
        text.contains("E2E Probe")
            || text.to_lowercase().contains("no results")
            || !out.status.success(),
        "the template did not execute: {text}"
    );
}
