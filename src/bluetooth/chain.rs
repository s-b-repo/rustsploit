//! Bluetooth attack chaining — recon → probe → exploit, with feedback.
//!
//! Before this module every Bluetooth attack was an island. The attack matrix
//! (`matrix.rs`) could *recommend* a module for a device class, but it keyed
//! only on what a device **advertised**, and nothing in the tree ever ran a
//! recommendation: the operator read a probe's console output and then typed
//! the next module by hand. Three concrete gaps followed, all observable in
//! real use:
//!
//! 1. **Class tags collapse without SDP browsing.** `BtDevice::uuids` — the
//!    field every profile tag (`obex-paired`, `handsfree`,
//!    `classic-bnep-reachable`, `a2dp*`) is derived from — is only populated
//!    by `classic_scan` when the operator remembered `setg sdp_browse 1`.
//!    Without it a Classic device is tagged `["classic"]` and the matrix can
//!    only offer the generic BR/EDR chain, no matter what the device really
//!    exposes.
//! 2. **Probe outcomes never became tags.** `l2cap_probe` prints "BNEP
//!    reachable — BlueBorne CVE-2017-0781/-0785 surface present" and emits
//!    the open PSM set as structured finding data, yet nothing converts that
//!    observation into a class tag, so `blueborne_full` was never reached by
//!    a discovery that had not seen a BNEP UUID in an advert.
//! 3. **Local capability was never consulted.** `controller_info` reports
//!    whether the radio can service LMP injection / LE advertising, and
//!    nothing consumes the report — `lmp_injector` learned about it only by
//!    failing.
//!
//! This module is the feedback loop:
//!
//! ```text
//! recon      classic_scan (+SDP) / ble_scan   → fills the class-tag gap
//! probe      controller_info / l2cap_probe / knob_probe /
//!            gatt_enumerate / gatt_att_prober → structured findings
//! derive     probe findings → outcome tags    → they extend classes()
//! exploit    matrix rows + outcome rows, gated on device transport and
//!            local radio capability, skipping what already succeeded
//! creds      classic_pin — pre-seeded from any planted account key
//! ```
//!
//! Every step's findings are captured through
//! `commands::run_module_collecting`, so a later step branches on what the
//! previous one actually observed rather than on an advertisement alone. Each
//! step's verdict and the facts it derived are persisted into the device
//! inventory (`inventory::record_attack` / `record_observed`) so a re-run
//! resumes instead of repeating itself.
//!
//! **Scope note.** A chain never invents an attack: every step is an existing
//! registered module dispatched by its canonical path. The chain's job is
//! ordering, gating and remembering.

use anyhow::Result;

use crate::bluetooth::BtDevice;
use crate::module::{Finding, FindingKind, ModuleOutcome};

/// Phases a chain step belongs to, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Discovery / classification — fills the class-tag gap before anything
    /// else is planned.
    Recon,
    /// Surface probing — produces structured findings the rest branches on.
    Probe,
    /// The exploit itself.
    Exploit,
    /// Post-exploitation / credential recovery.
    Creds,
}

/// Did this finding move the chain forward? A `Vulnerable` or `Credential`
/// verdict does; a `Note` only carries information for the tag derivation.
fn hit(f: &Finding) -> bool {
    matches!(f.kind, FindingKind::Vulnerable | FindingKind::Credential)
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Recon => "recon",
            Self::Probe => "probe",
            Self::Exploit => "exploit",
            Self::Creds => "creds",
        }
    }
}

/// What one chain step actually did.
#[derive(Debug, Clone)]
pub struct ChainStep {
    /// Canonical `category/name` module path.
    pub module: String,
    pub phase: Phase,
    /// True when the module ran and reported a hit (Vulnerable or Credential
    /// finding), or when it derived at least one new device fact.
    pub succeeded: bool,
    /// Set when the module could not run at all.
    pub error: Option<String>,
    /// Set when the chain deliberately skipped the step (already run,
    /// transport mismatch, local radio can't service it, interactive,
    /// destructive payload not opted into).
    pub skipped_reason: Option<String>,
    pub findings: Vec<Finding>,
}

impl ChainStep {
    fn ran(module: &str, phase: Phase, findings: Vec<Finding>) -> Self {
        let succeeded = findings.iter().any(|f| hit(f));
        Self {
            module: module.to_string(),
            phase,
            succeeded,
            error: None,
            skipped_reason: None,
            findings,
        }
    }

    fn skipped(module: &str, phase: Phase, reason: impl Into<String>) -> Self {
        Self {
            module: module.to_string(),
            phase,
            succeeded: false,
            error: None,
            skipped_reason: Some(reason.into()),
            findings: Vec::new(),
        }
    }

    fn failed(module: &str, phase: Phase, error: String) -> Self {
        Self {
            module: module.to_string(),
            phase,
            succeeded: false,
            error: Some(error),
            skipped_reason: None,
            findings: Vec::new(),
        }
    }
}

/// Local-radio capabilities a chain gates on, derived from `controller_info`'s
/// structured finding.
#[derive(Debug, Clone, Default)]
pub struct RadioCaps {
    /// The controller supports LE at all.
    pub le: bool,
    /// The controller can service L2CAP/ACL-level probing.
    pub acl: bool,
    /// Whether `controller_info` actually reported anything. When false the
    /// chain treats the radio as *unrestricted* rather than refusing every
    /// step: a headless box with no HCI permission (or no adapter at all)
    /// must not be blocked from the BLE half of a chain, which goes through
    /// BlueZ/btleplug and needs no root.
    pub known: bool,
}

// ---------------------------------------------------------------------------
// Outcome tags — what a probe's findings mean for the next step.
// ---------------------------------------------------------------------------

/// L2CAP PSMs `l2cap_probe` probes, mapped to the surface an open PSM exposes.
///
/// The numbers are duplicated from `l2cap_probe`'s `PSM_TABLE` deliberately:
/// the chain must interpret a probe's findings without reaching into another
/// module's private table, and the mapping is a property of the Bluetooth
/// Assigned Numbers, not of the probe.
fn psm_to_surface(psm: u16) -> Option<&'static str> {
    Some(match psm {
        0x0001 => "sdp-open",
        0x0003 => "rfcomm-open",
        0x0007 => "a2mp-open",
        0x000F => "bnep-open",
        0x0011 | 0x0013 => "hid-open",
        0x0017 | 0x001B => "avctp-open",
        0x0019 => "avdtp-open",
        0x001F => "gatt-open",
        _ => return None,
    })
}

/// Turn one step's findings into device-fact tags.
///
/// This is what closes gap (2): a probe's *observation* becomes a tag the
/// planner can branch on, which the advertisement-derived
/// `BtDevice::classes()` could never express.
pub fn tags_from_findings(findings: &[Finding]) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    let mut add = |t: &str| {
        if !tags.iter().any(|x| x == t) {
            tags.push(t.to_string());
        }
    };

    for f in findings {
        let Some(data) = f.data.as_ref() else {
            continue;
        };
        // l2cap_probe: {"open_psms":[{"psm":15,"label":"BNEP"},...]}
        if let Some(psms) = data.get("open_psms").and_then(|v| v.as_array()) {
            for p in psms {
                let psm = p
                    .get("psm")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u16::try_from(n).ok());
                if let Some(psm) = psm
                    && let Some(surface) = psm_to_surface(psm)
                {
                    add(surface);
                }
            }
        }
        // knob_probe: {"key_size": 3} — a non-zero size below the Core
        // Specification minimum of 7 means the link accepted the KNOB
        // entropy downgrade.
        if let Some(ks) = data.get("key_size").and_then(|v| v.as_u64())
            && ks > 0
            && ks < 7
        {
            add("knob-key-size");
        }
        // gatt_enumerate: {"writable":[...]}
        if let Some(w) = data.get("writable").and_then(|v| v.as_array())
            && !w.is_empty()
        {
            add("gatt-writable");
        }
        // smp_invalid_curve / invalid_curve — the peer accepted an
        // off-curve public key without validating it.
        if matches!(f.kind, FindingKind::Vulnerable)
            && (f.message.to_ascii_lowercase().contains("curve")
                || f.message.to_ascii_lowercase().contains("point"))
        {
            add("invalid-curve-accepted");
        }
        // carwhisperer: {"commands_accepted": n}
        if let Some(n) = data.get("commands_accepted").and_then(|v| v.as_u64())
            && n > 0
        {
            add("hfp-at-accepted");
        }
    }
    tags
}

/// Extract the open-PSM and RFCOMM-channel facts worth persisting for a later
/// engagement.
pub fn facts_from_findings(findings: &[Finding]) -> (Vec<String>, Vec<String>) {
    let mut psms: Vec<String> = Vec::new();
    let mut channels: Vec<String> = Vec::new();
    for f in findings {
        let Some(data) = f.data.as_ref() else {
            continue;
        };
        if let Some(list) = data.get("open_psms").and_then(|v| v.as_array()) {
            for p in list {
                let psm = p
                    .get("psm")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u16::try_from(n).ok());
                if let Some(psm) = psm {
                    let hex = format!("0x{psm:04X}");
                    if !psms.contains(&hex) {
                        psms.push(hex);
                    }
                }
            }
        }
        // OBEX / HFP modules report the RFCOMM channel they resolved from SDP.
        // Persisting it means a follow-up engagement does not have to re-browse.
        if let Some(ch) = data.get("channel").and_then(|v| v.as_u64())
            && let Some(label) = data.get("profile").and_then(|v| v.as_str())
        {
            let entry = format!("{label}:{ch}");
            if !channels.contains(&entry) {
                channels.push(entry);
            }
        }
    }
    (psms, channels)
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

/// One planned step.
#[derive(Debug, Clone)]
pub struct PlannedStep {
    pub module: String,
    pub phase: Phase,
    /// Which class tag or observation selected this step — surfaced in the
    /// plan so the operator can see *why* a module is in the chain.
    pub because: String,
    /// The step needs the operator: an interactive module (`wpair`) owns
    /// stdin, so a chain reports it instead of dispatching it.
    pub interactive: bool,
    /// Destructive by design (crash / payload PoC). Only dispatched when the
    /// operator opted in with `setg bt_chain_destructive 1`.
    pub destructive: bool,
}

/// Read the local controller's capabilities through `controller_info`'s
/// structured finding. Returns defaults (`known: false`) when the probe
/// produced nothing, which the planner treats as "unrestricted" rather than
/// "nothing is possible".
async fn probe_radio_caps() -> RadioCaps {
    let outcome =
        crate::commands::run_module_collecting("scanners/bluetooth/controller_info", "", false)
            .await;
    let Ok(outcome) = outcome else {
        return RadioCaps::default();
    };
    let mut caps = RadioCaps {
        known: true,
        ..RadioCaps::default()
    };
    for f in &outcome.findings {
        let Some(data) = f.data.as_ref() else {
            continue;
        };
        if let Some(v) = data.get("le_supported").and_then(|v| v.as_bool()) {
            caps.le = v;
        }
        if let Some(list) = data.get("capable").and_then(|v| v.as_array()) {
            for c in list.iter().filter_map(|v| v.as_str()) {
                if c.contains("L2CAP/ACL-level") {
                    caps.acl = true;
                }
            }
        }
    }
    caps
}

/// Which Bluetooth transport a step can actually reach.
///
/// `Capabilities::target_kind` collapses "Bluetooth device address" into a
/// single `Radio` variant for both transports, so it cannot tell a BR/EDR
/// exploit from a LE one. The chain needs that distinction — handing a BNEP
/// frame to a LE-only device burns a timeout and teaches nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Classic,
    Le,
    Any,
}

impl Transport {
    fn reached_by(self, dev: &BtDevice) -> bool {
        match self {
            Self::Classic => dev.classic,
            Self::Le => dev.le,
            Self::Any => true,
        }
    }
}

/// Which transport can service a module, or `None` when the chain must not
/// guess (an unknown module is never planned — see `reachable`).
fn transport_for(module: &str, dev: &BtDevice) -> Option<Transport> {
    let tags = crate::bluetooth::matrix::selecting_classes(module);
    if tags.is_empty() {
        // Not a matrix module: fall back to the coarse target-kind gate.
        return match transport_of(module) {
            Some(crate::module::TargetKind::Radio) => Some(Transport::Any),
            Some(crate::module::TargetKind::Local) => Some(Transport::Any),
            _ => None,
        };
    }
    // A module the matrix does mention is reachable when the device carries
    // at least one of the class tags that selected it.
    let classes = dev.classes();
    let any = tags.iter().any(|t| classes.iter().any(|c| *c == *t));
    if !any {
        return None;
    }
    Some(Transport::Any)
}

/// One outcome-driven exploit row: the observation that selects it, the
/// modules it selects, and which transport must reach them.
struct OutcomeRow {
    /// Observation tag (any one of these is enough).
    tags: &'static [&'static str],
    modules: &'static [&'static str],
    because: &'static str,
    transport: Transport,
}

const OUTCOME_ROWS: &[OutcomeRow] = &[
    // A probe that saw the BNEP PSM open has proven the BlueBorne transport
    // exists — an advertisement-derived tag needed the peer to publish the
    // PAN UUID, which most victims do not.
    OutcomeRow {
        tags: &["bnep-open"],
        modules: &["exploits/bluetooth/blueborne_full"],
        because: "observed: BNEP PSM open (BlueBorne CVE-2017-0781/-0785 surface)",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["a2mp-open"],
        modules: &["exploits/bluetooth/bluefrag"],
        because: "observed: A2MP PSM open (fragmentation surface)",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["avdtp-open"],
        modules: &["exploits/bluetooth/avdtp_hijack"],
        because: "observed: AVDTP PSM open (audio sink reachable)",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["hid-open"],
        modules: &["exploits/bluetooth/hidp_classic"],
        because: "observed: Classic HID PSM open",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["knob-key-size"],
        modules: &[
            "exploits/bluetooth/ctkd_probe",
            "exploits/bluetooth/passkey_impersonation",
        ],
        because: "observed: sub-minimum encryption key size (KNOB/BLURtooth surface)",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["gatt-writable"],
        modules: &["exploits/bluetooth/ble_reconn_spoof"],
        because: "observed: writable GATT characteristics (BLESA)",
        transport: Transport::Le,
    },
    OutcomeRow {
        tags: &["gatt-open", "a2mp-open"],
        modules: &["exploits/bluetooth/injectable"],
        because: "observed: an L2CAP data channel open (InjectaBLE window)",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["hfp-at-accepted"],
        modules: &["exploits/bluetooth/carwhisperer"],
        because: "observed: HFP AT commands accepted",
        transport: Transport::Classic,
    },
    OutcomeRow {
        tags: &["invalid-curve-accepted"],
        modules: &["exploits/bluetooth/smp_invalid_curve"],
        because: "observed: the peer accepted an off-curve public key",
        transport: Transport::Le,
    },
];

/// Module-specific facts that make a chain step sound.
fn is_destructive(module: &str) -> bool {
    matches!(
        module,
        "exploits/bluetooth/blueborne_l2cap"
            | "exploits/bluetooth/bluefrag"
            | "exploits/bluetooth/braktooth"
            | "exploits/bluetooth/blueborne_full"
    )
}

/// Whether the module can be dispatched unattended. Interactive modules own
/// the operator's stdin and are reported rather than run.
fn is_interactive(module: &str) -> bool {
    crate::module::find(module)
        .map(|m| m.capabilities().interactive)
        .unwrap_or(false)
}

fn transport_of(module: &str) -> Option<crate::module::TargetKind> {
    crate::module::find(module).map(|m| m.capabilities().target_kind)
}

/// The static half of the plan: recon (which fills the class-tag gap), the
/// surface probes, and every matrix row this device's transport can service.
pub fn static_plan(dev: &BtDevice) -> Vec<PlannedStep> {
    let mut out: Vec<PlannedStep> = Vec::new();
    let mut push = |module: &str, phase: Phase, because: &str| {
        if out.iter().any(|s| s.module == module) {
            return;
        }
        out.push(PlannedStep {
            module: module.to_string(),
            phase,
            because: because.to_string(),
            interactive: is_interactive(module),
            destructive: is_destructive(module),
        });
    };

    let classes = dev.classes();
    let has = |c: &str| classes.iter().any(|x| *x == c);

    // ---- Recon ------------------------------------------------------------
    if dev.classic {
        push(
            "scanners/bluetooth/classic_scan",
            Phase::Recon,
            "Classic device — SDP browse fills uuids/class tags",
        );
    }
    if dev.le {
        push(
            "scanners/bluetooth/ble_scan",
            Phase::Recon,
            "LE device — advert refresh fills class tags",
        );
    }

    // ---- Probe ------------------------------------------------------------
    push(
        "scanners/bluetooth/controller_info",
        Phase::Probe,
        "local radio capability gate",
    );
    if dev.classic {
        push(
            "exploits/bluetooth/l2cap_probe",
            Phase::Probe,
            "Classic L2CAP surface → outcome tags",
        );
        push(
            "exploits/bluetooth/knob_probe",
            Phase::Probe,
            "Classic encryption key size (KNOB)",
        );
    }
    if dev.le {
        push(
            "scanners/bluetooth/gatt_enumerate",
            Phase::Probe,
            "LE GATT surface → outcome tags",
        );
        push(
            "exploits/bluetooth/gatt_att_prober",
            Phase::Probe,
            "raw ATT surface (MTU + malformed request)",
        );
    }

    // ---- Exploit: the matrix ---------------------------------------------
    // A module is only reachable when the device carries a class tag that
    // selected it. `classic-bnep-reachable` is only ever emitted for a
    // Classic device, so this is what keeps a BNEP exploit off a LE-only
    // device — `TargetKind::Radio` cannot, because both transports share it.
    for row in crate::bluetooth::matrix::MATRIX {
        if !has(row.class_tag) {
            continue;
        }
        for m in row.modules {
            // Scanners already ran in recon/probe.
            if m.starts_with("scanners/") {
                continue;
            }
            let reachable = crate::bluetooth::matrix::selecting_classes(m)
                .iter()
                .any(|t| has(t));
            if reachable {
                push(m, Phase::Exploit, &format!("class '{}'", row.class_tag));
            }
        }
    }

    out
}

/// The feedback half of the plan: exploit rows selected by what a probe
/// *observed* rather than by an advertisement.
pub fn outcome_plan(dev: &BtDevice, observed: &[String]) -> Vec<PlannedStep> {
    let mut out: Vec<PlannedStep> = Vec::new();
    let seen = |t: &str| observed.iter().any(|x| x == t);

    for row in OUTCOME_ROWS {
        if !row.tags.iter().any(|t| seen(t)) {
            continue;
        }
        if !row.transport.reached_by(dev) {
            continue;
        }
        for m in row.modules {
            if out.iter().any(|s| s.module == *m) {
                continue;
            }
            out.push(PlannedStep {
                module: (*m).to_string(),
                phase: Phase::Exploit,
                because: row.because.to_string(),
                interactive: is_interactive(m),
                destructive: is_destructive(m),
            });
        }
    }
    out
}

/// The full plan: static rows, then outcome rows, then the credential-recovery
/// step that closes the chain — gated on what the local radio can service.
pub fn build_plan(dev: &BtDevice, caps: &RadioCaps, observed: &[String]) -> Vec<PlannedStep> {
    let mut plan_out = static_plan(dev);
    for row in outcome_plan(dev, observed) {
        if !plan_out.iter().any(|s| s.module == row.module) {
            plan_out.push(row);
        }
    }
    // Capability gate: without ACL-level access the LMP-injection half is
    // unreachable. This is the gap `controller_info` existed to close — it
    // reported the primitive and nothing read the report.
    if caps.known && !caps.acl {
        plan_out.retain(|s| s.module != "exploits/bluetooth/lmp_injector");
    }
    // Final reachability filter, applied once over the whole plan so a step
    // added by an outcome row for the wrong transport cannot survive.
    plan_out.retain(|s| transport_for(&s.module, dev).is_some());
    // Credential recovery is the chain's feedback INTO the pairing path: any
    // Fast Pair account key planted by `wpair` is pre-seeded here by
    // `classic_pin` itself (it reads the inventory sidecar).
    if dev.classic
        && !plan_out
            .iter()
            .any(|s| s.module == "creds/bluetooth/classic_pin")
    {
        plan_out.push(PlannedStep {
            module: "creds/bluetooth/classic_pin".to_string(),
            phase: Phase::Creds,
            because: "Classic device — legacy pairing dictionary, pre-seeded with any planted \
                      Fast Pair account key"
                .to_string(),
            interactive: is_interactive("creds/bluetooth/classic_pin"),
            destructive: false,
        });
    }
    plan_out
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// How a chain resolves its target when the caller passed no device.
pub enum TargetSource {
    /// Use this address.
    Mac(String),
    /// Take the device the operator selected (`setg target_mac`).
    Global,
}

/// Aggregated result of a whole chain run.
#[derive(Debug, Clone)]
pub struct ChainOutcome {
    pub target: String,
    pub steps: Vec<ChainStep>,
    /// Outcome tags derived from probe findings during this run, merged with
    /// the tags persisted from earlier engagements.
    pub tags: Vec<String>,
    pub caps: RadioCaps,
}

impl ChainOutcome {
    pub fn succeeded(&self) -> Vec<&ChainStep> {
        self.steps.iter().filter(|s| s.succeeded).collect()
    }
}

/// Load the inventory, PROPAGATING failure. A `load()` error means the
/// whole engagement history is unreadable; resuming from `{}` would
/// re-attack every device already worked, and — worse — the next save in
/// the loop would overwrite the unreadable file with that empty map,
/// destroying the history outright. The chain refuses to run instead.
fn load_inventory()
-> Result<std::collections::HashMap<String, crate::bluetooth::inventory::InventoryEntry>> {
    load_inventory_from(&crate::bluetooth::inventory::inventory_path()?)
}

fn load_inventory_from(
    path: &std::path::Path,
) -> Result<std::collections::HashMap<String, crate::bluetooth::inventory::InventoryEntry>> {
    use anyhow::Context as _;
    crate::bluetooth::inventory::load_from(path)
        .with_context(|| format!("loading Bluetooth inventory from {}", path.display()))
}

/// True when the device's persisted attack log records a success for `module`
/// — the resume marker.
fn already_succeeded(
    inv: &std::collections::HashMap<String, crate::bluetooth::inventory::InventoryEntry>,
    mac: &str,
    module: &str,
) -> bool {
    inv.get(&mac.to_ascii_uppercase())
        .and_then(|e| e.attack_log.iter().find(|r| r.module == module))
        .map(|r| r.success)
        .unwrap_or(false)
}

/// Fold one step's structured findings back into the working device facts:
/// name, UUIDs, class of device and transports learned by recon/probe
/// steps. This is what lets a replan after discovery select exploit rows
/// the advertisement snapshot never justified.
fn apply_device_facts(dev: &mut BtDevice, findings: &[Finding], mac: &str) {
    for f in findings {
        let Some(data) = f.data.as_ref() else {
            continue;
        };
        let data_mac = data.get("mac").and_then(|v| v.as_str());
        let mine = data_mac.is_some_and(|m| m.eq_ignore_ascii_case(mac))
            || f.target.eq_ignore_ascii_case(mac);
        if !mine {
            continue;
        }
        if let Some(name) = data.get("name").and_then(|v| v.as_str())
            && !name.is_empty()
            && name != "(unknown)"
        {
            dev.name = crate::utils::scrub_stored_text(name);
        }
        if let Some(uuids) = data.get("uuids").and_then(|v| v.as_array()) {
            for u in uuids.iter().filter_map(|v| v.as_str()) {
                if !dev.uuids.iter().any(|x| x == u) {
                    dev.uuids.push(u.to_string());
                }
            }
        }
        if let Some(cod) = data
            .get("class_of_device")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())
        {
            dev.class_of_device = Some(cod);
        }
        if let Some(rssi) = data
            .get("rssi")
            .and_then(|v| v.as_i64())
            .and_then(|n| i16::try_from(n).ok())
        {
            dev.rssi = Some(rssi);
        }
        if let Some(transport) = data.get("transport").and_then(|v| v.as_str()) {
            if transport.contains("BR/EDR") {
                dev.classic = true;
            }
            if transport.contains("BLE") {
                dev.le = true;
            }
        }
        if let Some(mid) = data
            .get("fastpair_model_id")
            .and_then(|v| v.as_u64())
            .and_then(|n| u32::try_from(n).ok())
        {
            dev.fastpair_model_id = Some(mid);
        }
        for (key, slot) in [
            ("fastpair_service", &mut dev.fastpair_service),
            ("fastpair_pairing_mode", &mut dev.fastpair_pairing_mode),
            ("fastpair_steady_state", &mut dev.fastpair_steady_state),
        ] {
            if let Some(v) = data.get(key).and_then(|v| v.as_bool()) {
                *slot |= v;
            }
        }
    }
}

/// Serializes the `sdp_browse` global forcing below: concurrent chains must
/// not restore each other's previous value out from under a running
/// `classic_scan`.
static SDP_BROWSE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Run `classic_scan` with SDP browsing on, without racing other chains.
///
/// The intent is threaded through the run's `RunContext` custom prompts;
/// `classic_scan` currently reads the tenant global instead, so the global
/// is set under [`SDP_BROWSE_LOCK`] and restored afterwards as the fallback
/// channel until the scanner reads prompts — concurrent chains serialize
/// on the lock rather than clobbering each other's setting.
async fn run_classic_scan_with_sdp(
    ctx: &crate::module::ModuleCtx,
    mac: &str,
) -> Result<crate::module::ModuleOutcome> {
    let sdp_guard = SDP_BROWSE_LOCK.lock().await;
    let previous = set_option_restorable("sdp_browse", "1").await;
    let mut rc = ctx.build_run_context(mac.to_string());
    rc.config
        .custom_prompts
        .insert("sdp_browse".to_string(), "1".to_string());
    let ran = crate::context::RUN_CONTEXT
        .scope(
            std::sync::Arc::new(rc),
            crate::commands::run_module_collecting("scanners/bluetooth/classic_scan", mac, false),
        )
        .await;
    let store = crate::tenant::resolve();
    let restored = match previous {
        Some(prev) => store.global_options().set("sdp_browse", &prev).await,
        None => store.global_options().unset("sdp_browse").await,
    };
    if !restored {
        crate::meprintln!(
            "[!] chain could not restore the sdp_browse global option after classic_scan."
        );
    }
    drop(sdp_guard);
    ran
}

/// Persist a tenant-scoped global option, returning the previous value so the
/// caller can restore it.
async fn set_option_restorable(key: &str, value: &str) -> Option<String> {
    let s = crate::tenant::resolve();
    let opts = s.global_options();
    let previous = opts.try_get(key);
    opts.set(key, value).await;
    previous
}

/// Run the full chain against one device.
///
/// `resume` skips steps that already succeeded on this device in a previous
/// engagement — the chain reads the persisted `attack_log` rather than
/// repeating itself (and re-alerting) on a target it has already touched.
pub async fn run_chain(
    ctx: &crate::module::ModuleCtx,
    target: &TargetSource,
    resume: bool,
) -> Result<ChainOutcome> {
    let mac = match target {
        TargetSource::Mac(m) => m.clone(),
        TargetSource::Global => crate::bluetooth::resolve_target_mac(ctx).ok_or_else(|| {
            anyhow::anyhow!(
                "no target device — 'select <AA:BB:CC:DD:EE:FF>' or 'setg target_mac <MAC>'"
            )
        })?,
    };
    if !crate::bluetooth::is_mac_addr(&mac) {
        anyhow::bail!("'{mac}' is not a Bluetooth device address");
    }

    // Propagate: an unreadable inventory must stop the chain here, before
    // any step runs and any save could overwrite the history with `{}`.
    let mut inv = load_inventory()?;
    let entry_observed: Vec<String> = match inv.get(&mac.to_ascii_uppercase()) {
        Some(e) => e.observed.clone(),
        None => Vec::new(),
    };
    let mut dev: BtDevice = inv
        .get(&mac.to_ascii_uppercase())
        .map(BtDevice::from)
        .unwrap_or_else(|| BtDevice {
            mac: mac.clone(),
            ..BtDevice::default()
        });

    // Observed facts the chain starts from: everything this device has ever
    // shown a probe, not just what it advertised.
    let mut tags = entry_observed;
    tags.sort_unstable();
    tags.dedup();

    let mut outcome = ChainOutcome {
        target: mac.clone(),
        steps: Vec::new(),
        tags,
        caps: RadioCaps::default(),
    };

    // ---- discover: a MAC with no inventory entry knows nothing -----------
    // A bare MAC defaults to classic=false/le=false, which planned almost
    // nothing (controller_info twice). Probe discoverability first and fold
    // whatever the scanners observed into the working device facts.
    if !dev.classic && !dev.le {
        crate::meprintln!(
            "[!] chain[{mac}] has no transport facts in inventory — probing with ble_scan + classic_scan first."
        );
        for probe_module in [
            "scanners/bluetooth/ble_scan",
            "scanners/bluetooth/classic_scan",
        ] {
            let ran = if probe_module == "scanners/bluetooth/classic_scan" {
                run_classic_scan_with_sdp(ctx, &mac).await
            } else {
                crate::commands::run_module_collecting(probe_module, &mac, false).await
            };
            match ran {
                Ok(found) => {
                    apply_device_facts(&mut dev, &found.findings, &mac);
                    let new_tags = tags_from_findings(&found.findings);
                    for t in new_tags {
                        if !outcome.tags.contains(&t) {
                            outcome.tags.push(t);
                        }
                    }
                    outcome
                        .steps
                        .push(ChainStep::ran(probe_module, Phase::Recon, found.findings));
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    crate::meprintln!(
                        "[!] chain[{mac}] discovery probe {probe_module} failed: {msg}"
                    );
                    outcome
                        .steps
                        .push(ChainStep::failed(probe_module, Phase::Recon, msg));
                }
            }
        }
        if !dev.classic && !dev.le {
            crate::meprintln!(
                "[!] chain[{mac}] still has no known transport after probing — the plan will be minimal (device out of range, or no radio)."
            );
        }
    }

    // ---- probe: what can this radio do? -----------------------------------
    let caps = probe_radio_caps().await;
    outcome.caps = caps.clone();

    // ---- plan (and re-plan as recon/probe steps report back) -------------
    // `classic_scan` only fills `uuids` (and hence every profile class tag)
    // when SDP browsing is on; that step runs through
    // `run_classic_scan_with_sdp`, which serializes the global forcing.
    let mut planned = build_plan(&dev, &caps, &outcome.tags);
    crate::mprintln!(
        "[*] chain[{mac}] {} step(s): {}",
        planned.len(),
        planned
            .iter()
            .map(|s| s.module.as_str())
            .collect::<Vec<_>>()
            .join(" → ")
    );

    let mut executed: std::collections::HashSet<String> =
        outcome.steps.iter().map(|s| s.module.clone()).collect();
    let mut inventory_save_blocked = false;
    let mut idx = 0usize;
    while let Some(step) = planned.get(idx).cloned() {
        idx += 1;
        if executed.contains(&step.module) {
            continue;
        }
        if ctx.is_cancelled() {
            crate::meprintln!(
                "[!] chain cancelled by the operator — stopping after the current step."
            );
            break;
        }
        if step.interactive {
            executed.insert(step.module.clone());
            outcome.steps.push(ChainStep::skipped(
                &step.module,
                step.phase,
                "interactive module — dispatch it by hand (it owns stdin)",
            ));
            continue;
        }
        if step.destructive
            && !matches!(
                crate::tenant::resolve()
                    .global_options()
                    .try_get("bt_chain_destructive")
                    .as_deref(),
                Some("1") | Some("true") | Some("yes")
            )
        {
            executed.insert(step.module.clone());
            outcome.steps.push(ChainStep::skipped(
                &step.module,
                step.phase,
                "destructive payload — set 'bt_chain_destructive 1' to enable",
            ));
            continue;
        }
        if resume && already_succeeded(&inv, &mac, &step.module) {
            executed.insert(step.module.clone());
            outcome.steps.push(ChainStep::skipped(
                &step.module,
                step.phase,
                "already succeeded on this device in a previous run",
            ));
            continue;
        }

        executed.insert(step.module.clone());
        crate::mprintln!(
            "[*] chain[{mac}] {}/{} {} {} — {}",
            idx,
            planned.len(),
            step.phase.label(),
            step.module,
            step.because
        );
        let ran = if step.module == "scanners/bluetooth/classic_scan" {
            run_classic_scan_with_sdp(ctx, &mac).await
        } else {
            crate::commands::run_module_collecting(&step.module, &mac, false).await
        };
        match ran {
            Ok(out) => {
                let verdict = out
                    .findings
                    .iter()
                    .find(|f| !matches!(f.kind, FindingKind::Note))
                    .map(|f| f.message.clone())
                    .unwrap_or_else(|| "ran, no finding".to_string());
                let new_tags = tags_from_findings(&out.findings);
                let (psms, channels) = facts_from_findings(&out.findings);
                let hit = out.findings.iter().any(hit) || !new_tags.is_empty();
                crate::mprintln!(
                    "[*] chain[{mac}] {} → {}",
                    step.module,
                    if hit { "hit" } else { "no finding" }
                );
                if !new_tags.is_empty() {
                    crate::mprintln!(
                        "[+] chain[{mac}] derived device fact(s): {}",
                        new_tags.join(", ")
                    );
                }
                // Fold recon/probe findings into the working device facts
                // BEFORE the step record consumes them, so the replan below
                // sees the device as it now is known.
                apply_device_facts(&mut dev, &out.findings, &mac);
                let mut step_rec = ChainStep::ran(&step.module, step.phase, out.findings);
                // A step that only derived device facts still "succeeded": it
                // moved the chain forward even without a positive finding.
                step_rec.succeeded = hit;
                outcome.steps.push(step_rec);
                // Persist immediately so a crash mid-chain still leaves the
                // engagement state — and a resumable log — behind. If the
                // inventory became unreadable since the chain started, refuse
                // to save over it: persisting a fresh map would destroy the
                // on-disk history. The failure is surfaced once, loudly.
                match load_inventory() {
                    Ok(mut inv_now) => {
                        crate::bluetooth::inventory::record_attack(
                            &mut inv_now,
                            &mac,
                            &step.module,
                            hit,
                            &verdict,
                        );
                        crate::bluetooth::inventory::record_observed(
                            &mut inv_now,
                            &mac,
                            &new_tags,
                            &psms,
                            &channels,
                        );
                        if !inventory_save_blocked {
                            if let Err(e) = crate::bluetooth::inventory::save(&inv_now) {
                                crate::meprintln!(
                                    "[!] chain[{mac}] could not save inventory: {e:#}"
                                );
                            } else {
                                inv = inv_now;
                            }
                        }
                    }
                    Err(e) => {
                        if !inventory_save_blocked {
                            inventory_save_blocked = true;
                            crate::meprintln!(
                                "[!] chain[{mac}] inventory became unreadable ({e:#}) — \
                                 refusing to save over it; attack history on disk is preserved."
                            );
                        } else {
                            tracing::debug!(
                                "chain[{mac}] inventory still unreadable, saves remain blocked: {e:#}"
                            );
                        }
                    }
                }
                for t in new_tags {
                    if !outcome.tags.contains(&t) {
                        outcome.tags.push(t);
                    }
                }
                // Re-plan after discovery steps: recon findings change the
                // device's classes (SDP UUIDs, transport) and probe findings
                // add outcome tags, either of which can select exploit rows
                // the stale snapshot never justified. Append anything newly
                // selected that has not already run/been planned.
                if matches!(step.phase, Phase::Recon | Phase::Probe) {
                    for cand in build_plan(&dev, &caps, &outcome.tags) {
                        if executed.contains(&cand.module)
                            || planned.iter().any(|p| p.module == cand.module)
                        {
                            continue;
                        }
                        crate::mprintln!(
                            "[+] chain[{mac}] replanned after {} — adding {} ({})",
                            step.module,
                            cand.module,
                            cand.because
                        );
                        planned.push(cand);
                    }
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                crate::meprintln!("[!] chain step {} failed: {msg}", step.module);
                outcome
                    .steps
                    .push(ChainStep::failed(&step.module, step.phase, msg));
            }
        }
    }

    let hits = outcome.succeeded().len();
    crate::mprintln!(
        "[*] chain[{mac}] complete — {} step(s) run, {} hit(s), {} skipped.",
        outcome.steps.len(),
        hits,
        planned.len().saturating_sub(
            outcome
                .steps
                .iter()
                .filter(|s| s.skipped_reason.is_none())
                .count()
        )
    );
    Ok(outcome)
}

// ---------------------------------------------------------------------------
// Module wrapper — lets the chain be driven from the shell, CLI, API and MCP.
// ---------------------------------------------------------------------------

/// Build without the `bluetooth` feature: report why the chain cannot run.
///
/// A headless build is a legitimate configuration (`--no-default-features`),
/// so the caller must be told the feature to rebuild with rather than shown a
/// module that silently does nothing. The module's own `info()`/registration
/// live in `modules/exploits/bluetooth/attack_chain.rs`, alongside every
/// other module's.
pub fn run_unavailable(ctx: &crate::module::ModuleCtx) -> Result<ModuleOutcome> {
    tracing::trace!(
        "attack_chain unavailable without bluetooth feature (target {:?})",
        ctx.target
    );
    anyhow::bail!("attack_chain requires the `bluetooth` feature — rebuild with default features.")
}

/// Run the chain for one device, reading the target from the run context.
///
/// This is the entry `attack_chain` calls; `run_chain` is the reusable core
/// that `blueforge`'s `chain` command drives directly (it can name the target
/// explicitly instead of relying on the selected device).
pub async fn run(ctx: &crate::module::ModuleCtx) -> Result<ModuleOutcome> {
    crate::bluetooth::warn_no_fanout_once("attack_chain");
    // Resume by default: re-running a chain against a device that has already
    // been worked should not repeat the traffic (and the alarms) — the
    // operator opts out with 'setg bt_chain_resume 0'.
    let resume = matches!(
        crate::tenant::resolve()
            .global_options()
            .try_get("bt_chain_resume")
            .as_deref(),
        None | Some("1") | Some("true") | Some("yes")
    );
    let source = match crate::bluetooth::resolve_target_mac(ctx) {
        Some(mac) => TargetSource::Mac(mac),
        None => TargetSource::Global,
    };
    let outcome = run_chain(ctx, &source, resume).await?;
    let mut result = ModuleOutcome::ok();
    for step in outcome.succeeded() {
        for f in &step.findings {
            result.findings.push(f.clone());
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The old bug: `Capabilities::target_kind` is `Radio` for BOTH Bluetooth
    /// transports, so a `Radio`-kind gate happily handed a BNEP frame to a
    /// LE-only device. A matrix-module gate keyed on the device's class tags
    /// cannot make that mistake — `classic-bnep-reachable` is only ever
    /// emitted for a Classic device.
    #[test]
    fn classic_only_modules_are_not_handed_to_a_le_only_device() {
        let le_only = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            ..Default::default()
        };
        // The matrix does select `blueborne_full` for the bnep row, but only via
        // a class tag a LE-only device never carries.
        let bb_classes =
            crate::bluetooth::matrix::selecting_classes("exploits/bluetooth/blueborne_full");
        assert!(!bb_classes.is_empty(), "blueborne_full is a matrix module"); // audit-allow: test
        let plan_out = build_plan(&le_only, &RadioCaps::default(), &["bnep-open".to_string()]);
        let has_bb = plan_out
            .iter()
            .any(|s| s.module == "exploits/bluetooth/blueborne_full");
        assert!(!has_bb, "LE plan must not contain blueborne_full"); // audit-allow: test
        let has_hidp = plan_out
            .iter()
            .any(|s| s.module == "exploits/bluetooth/hidp_classic");
        assert!(!has_hidp, "Classic HID module must not reach a LE device"); // audit-allow: test
    }

    /// `selecting_classes` is the transport oracle: a module recommended only
    /// through a Classic row can never be selected by a LE-only tag set.
    #[test]
    fn selecting_classes_tells_the_two_transports_apart() {
        let bnep = crate::bluetooth::matrix::selecting_classes("exploits/bluetooth/blueborne_full");
        assert_eq!(bnep, vec!["classic-bnep-reachable"]); // audit-allow: test
        let smp =
            crate::bluetooth::matrix::selecting_classes("exploits/bluetooth/smp_invalid_curve");
        assert_eq!(smp, vec!["le-pairing-mode-observed"]); // audit-allow: test
        // A module the matrix never mentions has no selecting classes at all.
        let pin = crate::bluetooth::matrix::selecting_classes("creds/bluetooth/classic_pin");
        assert!(pin.is_empty()); // audit-allow: test
    }

    fn finding(kind: FindingKind, message: &str, data: serde_json::Value) -> Finding {
        Finding {
            target: "AA:BB:CC:DD:EE:FF".into(),
            kind,
            message: message.to_string(),
            data: Some(data),
        }
    }

    fn psm_json(psms: &[(u16, &str)]) -> serde_json::Value {
        let v: Vec<serde_json::Value> = psms
            .iter()
            .map(|(p, l)| serde_json::json!({"psm": p, "label": l}))
            .collect();
        serde_json::json!({ "open_psms": v })
    }

    /// l2cap_probe seeing the BNEP PSM open is what makes BlueBorne
    /// reachable. An advertisement only carries the PAN UUID, which most
    /// victims do not publish — so this is the observation the advertisement
    /// path could never produce.
    #[test]
    fn bnep_psm_open_derives_the_blueborne_tag() {
        let findings = vec![finding(
            FindingKind::Note,
            "L2CAP surface on AA:BB:CC:DD:EE:FF",
            psm_json(&[(0x000F, "BNEP"), (0x0003, "RFCOMM")]),
        )];
        let tags = tags_from_findings(&findings);
        assert!(tags.contains(&"bnep-open".to_string()), "tags: {tags:?}"); // audit-allow: test
        assert!(tags.contains(&"rfcomm-open".to_string()), "tags: {tags:?}"); // audit-allow: test
        assert!(!tags.iter().any(|t| t.starts_with("0x")), "tags: {tags:?}"); // audit-allow: test
    }

    /// An unlisted PSM produces no tag, and a probe that found nothing
    /// produces no tags at all.
    #[test]
    fn unknown_psm_produces_no_tag() {
        let findings = vec![finding(
            FindingKind::Note,
            "surface",
            psm_json(&[(0x1337, "mystery")]),
        )];
        assert!(tags_from_findings(&findings).is_empty()); // audit-allow: test
        assert!(tags_from_findings(&[]).is_empty()); // audit-allow: test
    }

    /// The KNOB verdict is a key size below the Core Specification minimum of
    /// 7 bytes. A zero size means "not encrypted", which is not a KNOB hit,
    /// and 7 bytes is compliant.
    #[test]
    fn knob_key_size_only_under_seven_bytes_counts() {
        let weak = finding(
            FindingKind::Vulnerable,
            "KNOB",
            serde_json::json!({"key_size": 1}),
        );
        assert_eq!(tags_from_findings(&[weak]), vec!["knob-key-size"]); // audit-allow: test
        let unencrypted = finding(
            FindingKind::Note,
            "not encrypted",
            serde_json::json!({"key_size": 0}),
        );
        assert!(tags_from_findings(&[unencrypted]).is_empty()); // audit-allow: test
        let compliant = finding(
            FindingKind::Note,
            "fine",
            serde_json::json!({"key_size": 16}),
        );
        assert!(tags_from_findings(&[compliant]).is_empty()); // audit-allow: test
    }

    /// Writable GATT characteristics are what BLESA needs.
    #[test]
    fn writable_gatt_characteristics_derive_a_tag() {
        let empty = finding(
            FindingKind::Note,
            "enumerate",
            serde_json::json!({"writable": []}),
        );
        assert!(tags_from_findings(&[empty]).is_empty()); // audit-allow: test
        let some = finding(
            FindingKind::Note,
            "enumerate",
            serde_json::json!({"writable": ["0000fff1-0000-1000-8000-00805f9b34fb"]}),
        );
        assert_eq!(tags_from_findings(&[some]), vec!["gatt-writable"]); // audit-allow: test
    }

    /// A note must never be enough to claim a curve was accepted — only a
    /// Vulnerable verdict is.
    #[test]
    fn invalid_curve_needs_a_positive_verdict() {
        let note = finding(
            FindingKind::Note,
            "off-curve point not accepted",
            serde_json::json!({}),
        );
        assert!(tags_from_findings(&[note]).is_empty()); // audit-allow: test
        let vuln = finding(
            FindingKind::Vulnerable,
            "peer accepted an off-curve point",
            serde_json::json!({}),
        );
        assert_eq!(tags_from_findings(&[vuln]), vec!["invalid-curve-accepted"]); // audit-allow: test
    }

    /// The open-PSM fact is persisted as a hex string so the next engagement
    /// does not have to re-derive it.
    #[test]
    fn open_psms_are_persisted_as_hex() {
        let findings = vec![finding(
            FindingKind::Note,
            "surface",
            psm_json(&[(0x000F, "BNEP"), (0x0019, "AVDTP")]),
        )];
        let (psms, channels) = facts_from_findings(&findings);
        assert_eq!(psms, vec!["0x000F", "0x0019"]); // audit-allow: test
        assert!(channels.is_empty()); // audit-allow: test
    }

    /// An OBEX/HFP module's resolved RFCOMM channel is persisted so the next
    /// engagement does not have to re-browse SDP.
    #[test]
    fn resolved_rfcomm_channel_is_persisted() {
        let findings = vec![finding(
            FindingKind::Note,
            "OBEX reachable",
            serde_json::json!({"profile": "OBEX-ObjectPush", "channel": 4}),
        )];
        let (psms, channels) = facts_from_findings(&findings);
        assert!(psms.is_empty()); // audit-allow: test
        assert_eq!(channels, vec!["OBEX-ObjectPush:4"]); // audit-allow: test
    }

    /// The outcome rows are the feedback half of the chain. BNEP open must
    /// select `blueborne_full`; no observation selects nothing.
    #[test]
    fn outcome_rows_select_only_on_a_matching_observation() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            ..Default::default()
        };
        assert!(outcome_plan(&dev, &[]).is_empty()); // audit-allow: test
        let rows = outcome_plan(&dev, &["bnep-open".to_string()]);
        let has_bb = rows
            .iter()
            .any(|r| r.module == "exploits/bluetooth/blueborne_full");
        assert!(has_bb, "rows: {rows:?}"); // audit-allow: test
        let all_obs = rows.iter().all(|r| r.because.contains("observed"));
        assert!(all_obs, "rows: {rows:?}"); // audit-allow: test
    }

    /// A LE-only device must never be handed a BR/EDR-only exploit, even when
    /// an observation matches.
    #[test]
    fn outcome_rows_respect_the_device_transport() {
        let le_only = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            ..Default::default()
        };
        let rows = outcome_plan(&le_only, &["bnep-open".to_string()]);
        assert!(rows.is_empty(), "rows: {rows:?}"); // audit-allow: test
    }

    /// An interactive module is planned but flagged, so the executor reports
    /// it instead of nesting a REPL inside the chain.
    #[test]
    fn wpair_is_planned_but_marked_interactive() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            fastpair_model_id: Some(0x0582FD),
            ..Default::default()
        };
        let plan_out = static_plan(&dev);
        let step = plan_out
            .iter()
            .find(|s| s.module == "exploits/bluetooth/wpair")
            .expect("fastpair chain recommends wpair"); // audit-allow: test
        let interactive = step.interactive;
        assert!(interactive, "wpair owns stdin and must not be dispatched"); // audit-allow: test
    }

    /// Classic devices are re-enumerated with SDP on — the fix for the
    /// class-tag collapse when `uuids` was never populated.
    #[test]
    fn classic_chain_forces_classic_recon_with_sdp() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            ..Default::default()
        };
        let plan_out = build_plan(&dev, &RadioCaps::default(), &[]);
        let has_classic_recon = plan_out
            .iter()
            .any(|s| s.module == "scanners/bluetooth/classic_scan" && s.phase == Phase::Recon);
        assert!(has_classic_recon); // audit-allow: test
        let has_ble = plan_out
            .iter()
            .any(|s| s.module == "scanners/bluetooth/ble_scan");
        assert!(!has_ble); // audit-allow: test
        let has_pin = plan_out
            .iter()
            .any(|s| s.module == "creds/bluetooth/classic_pin");
        assert!(has_pin); // audit-allow: test
    }

    /// The exploit half of a Classic chain is gated on ACL capability: a radio
    /// that reported it cannot service ACL data must not be given the LMP
    /// injection step.
    #[test]
    fn capability_gate_drops_lmp_injection_without_acl() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            ..Default::default()
        };
        let unrestricted = build_plan(&dev, &RadioCaps::default(), &[]);
        let restricted = build_plan(
            &dev,
            &RadioCaps {
                acl: false,
                known: true,
                ..RadioCaps::default()
            },
            &[],
        );
        let has_lmp = restricted
            .iter()
            .any(|s| s.module == "exploits/bluetooth/lmp_injector");
        assert!(!has_lmp, "restricted plan must omit lmp_injector"); // audit-allow: test
        // `known: false` must NOT gate: a headless box is still allowed the
        // BLE/BlueZ half of a chain.
        let headless = build_plan(
            &dev,
            &RadioCaps {
                acl: false,
                known: false,
                ..RadioCaps::default()
            },
            &[],
        );
        let h_cnt = headless
            .iter()
            .filter(|s| s.module == "exploits/bluetooth/lmp_injector")
            .count();
        let u_cnt = unrestricted
            .iter()
            .filter(|s| s.module == "exploits/bluetooth/lmp_injector")
            .count();
        assert_eq!(h_cnt, u_cnt, "unknown capability must not gate anything"); // audit-allow: test
    }

    /// Destructive payloads are flagged so the executor can require the
    /// operator's opt-in.
    #[test]
    fn destructive_payloads_are_flagged() {
        for m in [
            "exploits/bluetooth/blueborne_l2cap",
            "exploits/bluetooth/bluefrag",
            "exploits/bluetooth/braktooth",
            "exploits/bluetooth/blueborne_full",
        ] {
            assert!(is_destructive(m), "{m} must be flagged destructive"); // audit-allow: test
        }
        assert!(!is_destructive("exploits/bluetooth/l2cap_probe")); // audit-allow: test
        assert!(!is_destructive("creds/bluetooth/classic_pin")); // audit-allow: test
    }

    /// A BLE-only device must never receive a Network-kind module: the matrix
    /// contains network-ish entries in some rows and they would be rejected
    /// at run time.
    #[test]
    fn no_network_modules_survive_the_transport_filter() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            classic: false,
            ..Default::default()
        };
        let plan_out = static_plan(&dev);
        for s in &plan_out {
            let kind = transport_of(&s.module);
            let net = Some(crate::module::TargetKind::Network);
            assert_ne!(kind, net, "{} is a Network module", s.module); // audit-allow: test
        }
    }

    /// No module appears twice, so the operator reads a chain they can follow.
    #[test]
    fn plan_has_no_duplicate_steps() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            le: true,
            class_of_device: Some(0x240404),
            fastpair_model_id: Some(0x0582FD),
            ..Default::default()
        };
        let plan_out = build_plan(&dev, &RadioCaps::default(), &[]);
        let mut seen: Vec<&str> = Vec::new();
        for s in &plan_out {
            assert!(!seen.contains(&s.module.as_str()), "duplicate {}", s.module); // audit-allow: test
            seen.push(&s.module);
        }
    }

    /// The plan's phase order is recon → probe → exploit → creds, so a run
    /// that stops early (timeout, cancellation) still leaves the most useful
    /// steps done.
    #[test]
    fn plan_is_ordered_by_phase() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            le: true,
            fastpair_model_id: Some(0x0582FD),
            ..Default::default()
        };
        let plan_out = build_plan(&dev, &RadioCaps::default(), &[]);
        let rank = |p: Phase| match p {
            Phase::Recon => 0,
            Phase::Probe => 1,
            Phase::Exploit => 2,
            Phase::Creds => 3,
        };
        let mut last = 0;
        for s in &plan_out {
            let ok = rank(s.phase) >= last;
            assert!(ok, "{} ({}) out of phase order", s.module, s.phase.label()); // audit-allow: test
            last = rank(s.phase);
        }
    }

    /// Recon findings must populate a bare-MAC device's facts: transport,
    /// UUIDs and CoD learned by a scan are what the replan (8.49) keys on,
    /// instead of the classic=false/le=false defaults.
    #[test]
    fn recon_findings_populate_unknown_device_facts() {
        let mut dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            ..Default::default()
        };
        let findings = vec![finding(
            FindingKind::Note,
            "Classic device",
            serde_json::json!({
                "mac": "AA:BB:CC:DD:EE:FF",
                "name": "target\u{1b}[2Jphone",
                "class_of_device": 0x240404u64,
                "transport": "BR/EDR",
                "uuids": ["00001105-0000-1000-8000-00805f9b34fb"],
            }),
        )];
        apply_device_facts(&mut dev, &findings, "AA:BB:CC:DD:EE:FF");
        assert!(dev.classic); // audit-allow: test
        assert!(!dev.le); // audit-allow: test
        assert!(!dev.name.contains('\u{1b}')); // audit-allow: test
        assert_eq!(dev.uuids.len(), 1); // audit-allow: test
        assert_eq!(dev.class_of_device, Some(0x240404)); // audit-allow: test
        // And the populated device now selects the OBEX matrix row.
        let plan_out = build_plan(&dev, &RadioCaps::default(), &[]);
        let has_obex = plan_out
            .iter()
            .any(|s| s.module == "exploits/bluetooth/bluebug_obex");
        assert!(has_obex); // audit-allow: test
    }

    /// A probe-derived tag must select its outcome exploit when the chain
    /// replans — the stale-snapshot bug meant recon discoveries never did.
    #[test]
    fn replan_after_probe_selects_outcome_exploit() {
        let mut dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            ..Default::default()
        };
        // Before the probe: no outcome row is justified.
        assert!(outcome_plan(&dev, &[]).is_empty()); // audit-allow: test
        let probe_findings = vec![finding(
            FindingKind::Note,
            "L2CAP surface",
            psm_json(&[(0x000F, "BNEP")]),
        )];
        apply_device_facts(&mut dev, &probe_findings, "AA:BB:CC:DD:EE:FF");
        let tags = tags_from_findings(&probe_findings);
        let rows = outcome_plan(&dev, &tags);
        let has_bb = rows
            .iter()
            .any(|r| r.module == "exploits/bluetooth/blueborne_full");
        assert!(has_bb); // audit-allow: test
    }

    /// 8.50: an unreadable inventory must error (so the chain refuses to
    /// run/save over it) and the file must be left byte-for-byte intact.
    #[test]
    fn load_inventory_failure_preserves_unreadable_file() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rustsploit-chain-test-{}-{nanos}",
            std::process::id()
        ));
        let path = dir.join("bluetooth_inventory.json");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("create_dir_all failed: {e}"); // audit-allow: test
        }
        let corrupt = "{corrupt!!";
        if let Err(e) = crate::utils::persistence::atomic_write_private(&path, corrupt.as_bytes()) {
            panic!("write failed: {e}"); // audit-allow: test
        }
        assert!(load_inventory_from(&path).is_err()); // audit-allow: test
        match std::fs::read_to_string(&path) {
            Ok(after) => assert_eq!(after, corrupt), // audit-allow: test
            Err(e) => panic!("read back failed: {e}"), // audit-allow: test
        }
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            tracing::debug!("chain test cleanup failed: {e}");
        }
    }
}
