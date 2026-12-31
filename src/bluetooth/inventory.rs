//! Persistent Bluetooth device inventory.
//!
//! Stores discovered devices as JSON under `~/.rustsploit/bluetooth_inventory.json`
//! so engagements accumulate a device database across sessions. Every device
//! record carries the classification hints the attack matrix keys off.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

use super::BtDevice;

/// A stored inventory entry (device + bookkeeping).
///
/// Every field carries a `serde` default so an inventory written by an older
/// build still loads. Without that, the first field added to this struct
/// (here: `fastpair_pairing_mode`) made every previously-collected inventory
/// unparseable, and the loader silently started from an empty map — the
/// operator lost the whole engagement history on the next scan.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InventoryEntry {
    #[serde(default)]
    pub mac: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub rssi: Option<i16>,
    #[serde(default)]
    pub classic: bool,
    #[serde(default)]
    pub le: bool,
    #[serde(default)]
    pub class_of_device: Option<u32>,
    #[serde(default)]
    pub fastpair_model_id: Option<u32>,
    /// The device advertised service data under a Google Fast Pair service
    /// UUID (`0xFE2C` or `0xFCF1`).
    #[serde(default)]
    pub fastpair_service: bool,
    /// The device was observed in Fast Pair pairing mode.
    #[serde(default)]
    pub fastpair_pairing_mode: bool,
    /// The device advertised a Fast Pair account-key filter (steady state).
    #[serde(default)]
    pub fastpair_steady_state: bool,
    #[serde(default)]
    pub uuids: Vec<String>,
    /// Manufacturer-specific data, keyed by company ID.
    #[serde(default)]
    pub manufacturer_data: Vec<(u16, Vec<u8>)>,
    /// Advertised service data, keyed by service UUID.
    #[serde(default)]
    pub service_data: Vec<(uuid::Uuid, Vec<u8>)>,
    #[serde(default)]
    pub first_seen: String,
    #[serde(default)]
    pub last_seen: String,
    /// Modules that have been run against this device.
    #[serde(default)]
    pub attacks_attempted: Vec<String>,
    /// Device facts learned by **attack** modules rather than from an
    /// advertisement — the only place a probe's *outcome* is remembered.
    ///
    /// `BtDevice`/`classes()` can only ever describe what a device
    /// advertised, so a Classic device that never browsed SDP has an empty
    /// `uuids` list and collapses to the single tag `classic`: the matrix
    /// then cannot recommend `obex-paired`, `handsfree` or
    /// `classic-bnep-reachable` no matter what the device really exposes.
    /// Facts written here (an open BNEP PSM, a browsed OBEX RFCOMM channel,
    /// a sub-minimum encryption key size) persist across sessions so a
    /// later engagement does not have to re-derive them from scratch.
    #[serde(default)]
    pub observed: Vec<String>,
    /// Open L2CAP PSMs reported by `l2cap_probe`, as `0x0019` hex strings.
    #[serde(default)]
    pub open_psms: Vec<String>,
    /// RFCOMM channels resolved from SDP, as `label:channel` strings
    /// (e.g. `OBEX-ObjectPush:4`).
    #[serde(default)]
    pub sdp_channels: Vec<String>,
    /// Verdict log: every attack module that ran against this device, the
    /// RFC3339 timestamp, and whether it reported success.
    #[serde(default)]
    pub attack_log: Vec<AttackRecord>,
}

/// One entry in a device's attack history — what ran, when, and what verdict
/// it reached. `attack_log` is what makes a chained engagement resumable: a
/// re-run reads it and skips the steps that already succeeded instead of
/// repeating them (and alerting the target again).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct AttackRecord {
    /// Canonical `category/name` module path.
    pub module: String,
    /// RFC3339 timestamp.
    pub at: String,
    /// True when the module returned a Vulnerable/Credential finding.
    pub success: bool,
    /// Short verdict text (the finding's message, truncated).
    pub verdict: String,
}

impl From<&BtDevice> for InventoryEntry {
    fn from(d: &BtDevice) -> Self {
        let now = chrono::Utc::now().to_rfc3339();
        InventoryEntry {
            mac: d.mac.clone(),
            // Peer-controlled: an advert name can carry terminal escapes.
            // Scrub at ingest so the persisted record is safe to display
            // verbatim in the shell / API output.
            name: crate::utils::scrub_stored_text(&d.name),
            rssi: d.rssi,
            classic: d.classic,
            le: d.le,
            class_of_device: d.class_of_device,
            fastpair_model_id: d.fastpair_model_id,
            fastpair_service: d.fastpair_service,
            fastpair_pairing_mode: d.fastpair_pairing_mode,
            fastpair_steady_state: d.fastpair_steady_state,
            uuids: d.uuids.clone(),
            manufacturer_data: d.manufacturer_data.clone(),
            service_data: d.service_data.clone(),
            first_seen: now.clone(),
            last_seen: now,
            attacks_attempted: Vec::new(),
            observed: Vec::new(),
            open_psms: Vec::new(),
            sdp_channels: Vec::new(),
            attack_log: Vec::new(),
        }
    }
}

impl From<&InventoryEntry> for BtDevice {
    fn from(e: &InventoryEntry) -> Self {
        BtDevice {
            mac: e.mac.clone(),
            name: e.name.clone(),
            rssi: e.rssi,
            classic: e.classic,
            le: e.le,
            class_of_device: e.class_of_device,
            fastpair_model_id: e.fastpair_model_id,
            fastpair_service: e.fastpair_service,
            fastpair_pairing_mode: e.fastpair_pairing_mode,
            fastpair_steady_state: e.fastpair_steady_state,
            uuids: e.uuids.clone(),
            manufacturer_data: e.manufacturer_data.clone(),
            service_data: e.service_data.clone(),
        }
    }
}

/// Inventory file location.
///
/// Routed through the tenant base dir (`tenant::resolve().base_dir()`) so
/// API tenants cannot read or overwrite each other's device inventory —
/// the same routing loot/creds already use. The legacy `$RUSTSPLOIT_HOME`
/// override is honoured only in unscoped (shell/CLI) mode, where there is
/// no tenant to isolate from.
pub fn inventory_path() -> Result<std::path::PathBuf> {
    if crate::context::current_tenant_id().is_none()
        && let Ok(h) = std::env::var("RUSTSPLOIT_HOME")
        && !h.trim().is_empty()
    {
        return Ok(PathBuf::from(h).join("bluetooth_inventory.json"));
    }
    Ok(crate::tenant::resolve()
        .base_dir()?
        .join("bluetooth_inventory.json"))
}

/// Load the whole inventory from `path`.
///
/// Names are re-scrubbed on load: an inventory written before ingest-time
/// scrubbing (or by another tool) may still carry peer-controlled terminal
/// escapes, and the loader is the last place they can be stripped before
/// the record is displayed or handed to a chain.
pub(crate) fn load_from(path: &Path) -> Result<HashMap<String, InventoryEntry>> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut entries: HashMap<String, InventoryEntry> =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    for entry in entries.values_mut() {
        entry.name = crate::utils::scrub_stored_text(&entry.name);
    }
    Ok(entries)
}

/// Load the whole inventory.
pub fn load() -> Result<HashMap<String, InventoryEntry>> {
    load_from(&inventory_path()?)
}

/// Serializes read-modify-write persistence cycles on the inventory and
/// account-key sidecar so concurrent writers cannot lose updates.
fn inventory_io_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take()
            && let Err(e) = std::fs::remove_file(&p)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            crate::meprintln!(
                "[!] Could not remove temp inventory file {}: {e}",
                p.display()
            );
        }
    }
}

/// Write `bytes` to `path` atomically, owner-only (0600):
///
/// - the temp file is unique per writer (`<path>.tmp.<pid>.<seq>`) and
///   opened `O_EXCL` + `O_NOFOLLOW`, so a pre-planted symlink or a
///   concurrent writer can never be followed or interleaved;
/// - an RAII guard cleans up the temp file on any `write_all`, `sync_all`,
///   or `rename` error;
/// - `sync_all` (fsync) runs BEFORE the rename, so a crash cannot leave
///   the renamed file empty or torn;
/// - the parent directory is fsynced after the rename (best effort,
///   surfaced if it fails) so the rename itself is durable.
fn atomic_write_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
    let tmp = PathBuf::from(tmp_name);
    let mut tmp_guard = TempFileGuard::new(tmp.clone());
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
        }
        let mut file = opts
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    tmp_guard.defuse();
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            match std::fs::File::open(parent) {
                Ok(dir) => {
                    if let Err(e) = dir.sync_all() {
                        crate::meprintln!(
                            "[!] Could not fsync inventory directory {} after rename: {e}",
                            parent.display()
                        );
                    }
                }
                Err(e) => {
                    tracing::debug!(
                        "Could not open inventory directory {} for fsync: {e}",
                        parent.display()
                    );
                }
            }
        }
    }
    Ok(())
}

/// Persist the whole inventory atomically to `path`.
pub(crate) fn save_to(path: &Path, entries: &HashMap<String, InventoryEntry>) -> Result<()> {
    let json = serde_json::to_string_pretty(entries).context("serialising inventory")?;
    atomic_write_sync(path, json.as_bytes())
}

/// Persist the whole inventory atomically.
pub fn save(entries: &HashMap<String, InventoryEntry>) -> Result<()> {
    save_to(&inventory_path()?, entries)
}

/// Upsert one scanned device; preserves `first_seen` and attack history.
pub fn upsert(entries: &mut HashMap<String, InventoryEntry>, dev: &BtDevice) {
    let key = dev.mac.to_ascii_uppercase();
    match entries.get_mut(&key) {
        Some(existing) => {
            if dev.name != "(unknown)" {
                existing.name = crate::utils::scrub_stored_text(&dev.name);
            }
            // Newest RSSI wins — keeping the first sample forever meant the
            // operator never saw a target approach or leave.
            if dev.rssi.is_some() {
                existing.rssi = dev.rssi;
            }
            existing.classic |= dev.classic;
            existing.le |= dev.le;
            existing.class_of_device = existing.class_of_device.or(dev.class_of_device);
            if dev.fastpair_model_id.is_some() {
                existing.fastpair_model_id = dev.fastpair_model_id;
            }
            existing.fastpair_service |= dev.fastpair_service;
            existing.fastpair_pairing_mode |= dev.fastpair_pairing_mode;
            existing.fastpair_steady_state |= dev.fastpair_steady_state;
            for u in &dev.uuids {
                if !existing.uuids.contains(u) {
                    existing.uuids.push(u.clone());
                }
            }
            for (company, data) in &dev.manufacturer_data {
                if !existing
                    .manufacturer_data
                    .iter()
                    .any(|(c, d)| c == company && d == data)
                {
                    existing.manufacturer_data.push((*company, data.clone()));
                }
            }
            for (service, data) in &dev.service_data {
                if !existing
                    .service_data
                    .iter()
                    .any(|(s, d)| s == service && d == data)
                {
                    existing.service_data.push((*service, data.clone()));
                }
            }
            existing.last_seen = chrono::Utc::now().to_rfc3339();
        }
        None => {
            let entry = InventoryEntry::from(dev);
            entries.insert(key, entry);
        }
    }
}

/// Record that an attack module ran against a device.
///
/// Also stamps the outcome into `attack_log` so an engagement can be resumed:
/// a later chain reads the log and skips steps that already succeeded on this
/// device instead of repeating them against a target that has already seen
/// the traffic once.
pub fn record_attack(
    entries: &mut HashMap<String, InventoryEntry>,
    mac: &str,
    module: &str,
    success: bool,
    verdict: &str,
) {
    let key = mac.to_ascii_uppercase();
    let Some(entry) = entries.get_mut(&key) else {
        return;
    };
    if !entry.attacks_attempted.iter().any(|a| a == module) {
        entry.attacks_attempted.push(module.to_string());
    }
    // One verdict per module per run: a re-run replaces the previous entry so
    // the log does not grow without bound over a long engagement.
    entry.attack_log.retain(|r| r.module != module);
    let verdict: String = verdict.chars().take(200).collect();
    entry.attack_log.push(AttackRecord {
        module: module.to_string(),
        at: chrono::Utc::now().to_rfc3339(),
        success,
        verdict,
    });
}

/// Merge device facts observed by probe/attack modules into the inventory.
///
/// Values are merged, never replaced: an open PSM that a later probe failed
/// to re-observe (the device was out of range) must not erase the fact that
/// the surface exists.
pub fn record_observed(
    entries: &mut HashMap<String, InventoryEntry>,
    mac: &str,
    observed: &[String],
    open_psms: &[String],
    sdp_channels: &[String],
) {
    let key = mac.to_ascii_uppercase();
    let Some(entry) = entries.get_mut(&key) else {
        return;
    };
    for tag in observed {
        if !tag.is_empty() && !entry.observed.contains(tag) {
            entry.observed.push(tag.clone());
        }
    }
    for psm in open_psms {
        if !psm.is_empty() && !entry.open_psms.contains(psm) {
            entry.open_psms.push(psm.clone());
        }
    }
    for ch in sdp_channels {
        if !ch.is_empty() && !entry.sdp_channels.contains(ch) {
            entry.sdp_channels.push(ch.clone());
        }
    }
}

/// Record a Fast Pair account key planted on a target BDADDR. The follow-up
/// `classic_pin` / `wpair` modules read this on a later engagement to test
/// the planted key first before going to dictionary. Stored as a hex string
/// in `account_keys` keyed by MAC, alongside the existing inventory entries.
pub fn record_account_key(mac: &str, key: &[u8; 16]) -> Result<()> {
    let io_guard = inventory_io_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut entries = load()?;
    let key_map_key = mac.to_ascii_uppercase();
    let hex_key: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let now = chrono::Utc::now().to_rfc3339();
    let mut entry = match entries.remove(&key_map_key) {
        Some(e) => e,
        None => InventoryEntry {
            first_seen: now.clone(),
            ..InventoryEntry::default()
        },
    };
    entry.mac = key_map_key.clone();
    if entry.first_seen.is_empty() {
        entry.first_seen = now.clone();
    }
    entry.last_seen = now;
    entries.insert(entry.mac.clone(), entry);
    save(&entries)?;
    persist_account_key_sidecar(&key_map_key, &hex_key)?;
    drop(io_guard);
    crate::mprintln!(
        "[*] Account key for {} persisted to inventory sidecar.",
        mac
    );
    Ok(())
}

fn account_key_sidecar_path() -> Result<std::path::PathBuf> {
    let base = inventory_path()?;
    Ok(base.with_extension("account_keys.json"))
}

fn persist_account_key_sidecar(mac: &str, hex_key: &str) -> Result<()> {
    let mut map: std::collections::HashMap<String, String> = {
        let path = account_key_sidecar_path()?;
        if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?
        } else {
            std::collections::HashMap::new()
        }
    };
    map.insert(mac.to_string(), hex_key.to_string());
    // Account keys are pairing secrets: write them with the same
    // owner-only, fsync-before-rename discipline as the inventory itself,
    // never as a plain world-readable `fs::write`.
    let path = account_key_sidecar_path()?;
    let json = serde_json::to_string_pretty(&map).context("serialising account-key sidecar")?;
    atomic_write_sync(&path, json.as_bytes())
}

/// Look up a planted account key for `mac` (returns hex).
pub fn lookup_account_key(mac: &str) -> Result<Option<String>> {
    let path = account_key_sidecar_path()?;
    if !path.exists() {
        return Ok(None);
    }
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let map: std::collections::HashMap<String, String> =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    Ok(map.get(&mac.to_ascii_uppercase()).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `record_attack` is the only writer of `attacks_attempted` /
    /// `attack_log`. It had zero callers in the tree, so a chained
    /// engagement could never see which modules already ran against a
    /// device — the chain had to re-probe everything, every time.
    #[test]
    fn record_attack_populates_history_and_log() {
        let mut entries: HashMap<String, InventoryEntry> = HashMap::new();
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            ..Default::default()
        };
        crate::bluetooth::inventory::upsert(&mut entries, &dev);
        // audit-allow: test
        record_attack(
            &mut entries,
            "AA:BB:CC:DD:EE:FF",
            "exploits/bluetooth/knob_probe",
            true,
            "key size 1 byte",
        );
        record_attack(
            &mut entries,
            "AA:BB:CC:DD:EE:FF",
            "exploits/bluetooth/knob_probe",
            false,
            "second run",
        );
        let entry = entries.get("AA:BB:CC:DD:EE:FF").expect("entry present"); // audit-allow: test
        let expected_attempted = vec!["exploits/bluetooth/knob_probe"];
        assert_eq!(entry.attacks_attempted, expected_attempted); // audit-allow: test
        // One verdict per module — the newer run replaces the older one.
        assert_eq!(entry.attack_log.len(), 1); // audit-allow: test
        assert!(!entry.attack_log[0].success); // audit-allow: test
        assert_eq!(entry.attack_log[0].verdict, "second run"); // audit-allow: test
        // An unknown device must be a no-op, not an insert of a stub record.
        record_attack(&mut entries, "11:22:33:44:55:66", "x/y", true, "z");
        assert!(!entries.contains_key("11:22:33:44:55:66")); // audit-allow: test
    }

    /// Probe outcomes must MERGE, not replace: a device that goes out of
    /// range before a later sweep re-observes an open PSM must not lose it.
    #[test]
    fn record_observed_merges_and_dedups() {
        let mut entries: HashMap<String, InventoryEntry> = HashMap::new();
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            ..Default::default()
        };
        crate::bluetooth::inventory::upsert(&mut entries, &dev);
        record_observed(
            &mut entries,
            "AA:BB:CC:DD:EE:FF",
            &["bnep-open".into(), "avdtp-open".into()],
            &["0x000F".into()],
            &["OBEX-ObjectPush:4".into()],
        );
        record_observed(
            &mut entries,
            "AA:BB:CC:DD:EE:FF",
            &["bnep-open".into(), "hid-open".into()],
            &["0x0019".into()],
            &[],
        );
        let entry = entries.get("AA:BB:CC:DD:EE:FF").expect("entry present"); // audit-allow: test
        assert_eq!(entry.observed, vec!["bnep-open", "avdtp-open", "hid-open"]); // audit-allow: test
        assert_eq!(entry.open_psms, vec!["0x000F", "0x0019"]); // audit-allow: test
        assert_eq!(entry.sdp_channels, vec!["OBEX-ObjectPush:4"]); // audit-allow: test
    }

    /// An inventory written by an older build must still load. The first
    /// field added to `InventoryEntry` (`fastpair_pairing_mode`) otherwise
    /// made every pre-existing inventory unparseable, and the scanner
    /// silently started from an empty map — the operator lost the whole
    /// engagement history.
    #[test]
    fn legacy_inventory_entries_still_parse() {
        let legacy = r#"{
            "AA:BB:CC:DD:EE:FF": {
                "mac": "AA:BB:CC:DD:EE:FF",
                "name": "legacy-tag",
                "rssi": -60,
                "classic": false,
                "le": true,
                "class_of_device": null,
                "fastpair_model_id": null,
                "uuids": ["0000fe2c-0000-1000-8000-00805f9b34fb"],
                "first_seen": "2026-01-01T00:00:00+00:00",
                "last_seen": "2026-01-01T00:00:00+00:00",
                "attacks_attempted": []
            }
        }"#;
        let parsed: HashMap<String, InventoryEntry> =
            serde_json::from_str(legacy).expect("legacy inventory parses"); // audit-allow: test
        let entry = parsed.get("AA:BB:CC:DD:EE:FF").expect("entry present"); // audit-allow: test
        assert_eq!(entry.name, "legacy-tag"); // audit-allow: test
        assert_eq!(entry.rssi, Some(-60)); // audit-allow: test
        assert!(entry.le); // audit-allow: test
        assert!(!entry.fastpair_pairing_mode); // audit-allow: test
        assert!(!entry.fastpair_steady_state); // audit-allow: test
        assert!(!entry.fastpair_service); // audit-allow: test
        assert!(entry.manufacturer_data.is_empty()); // audit-allow: test
        assert!(entry.service_data.is_empty()); // audit-allow: test
    }

    /// The current format must round-trip through the sidecar structures.
    #[test]
    fn entry_round_trips_the_new_fields() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            name: "fp-tag".into(),
            le: true,
            rssi: Some(-42),
            fastpair_model_id: Some(0x0582FD),
            fastpair_service: true,
            fastpair_pairing_mode: true,
            fastpair_steady_state: false,
            manufacturer_data: vec![(0x004C, vec![0x10, 0x01])],
            service_data: vec![(
                super::super::discovery::svc_uuid(0xFE2C),
                vec![0x05, 0x82, 0xFD],
            )],
            ..Default::default()
        };
        let entry = InventoryEntry::from(&dev);
        let json = serde_json::to_string(&entry).expect("serialise"); // audit-allow: test
        let back: InventoryEntry = serde_json::from_str(&json).expect("deserialise"); // audit-allow: test
        assert_eq!(back.mac, dev.mac); // audit-allow: test
        assert_eq!(back.rssi, Some(-42)); // audit-allow: test
        assert_eq!(back.fastpair_model_id, Some(0x0582FD)); // audit-allow: test
        assert!(back.fastpair_service); // audit-allow: test
        assert!(back.fastpair_pairing_mode); // audit-allow: test
        assert_eq!(back.manufacturer_data.len(), 1); // audit-allow: test
        assert_eq!(back.service_data.len(), 1); // audit-allow: test
    }

    fn temp_inventory_path(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rustsploit-inventory-test-{}-{tag}-{nanos}",
            std::process::id()
        ))
    }

    /// Peer-controlled advert names must not retain terminal escapes once
    /// persisted — neither on first insert nor on upsert of a known device.
    #[test]
    fn device_names_are_scrubbed_on_ingest() {
        let mut entries: HashMap<String, InventoryEntry> = HashMap::new();
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            name: "evil\u{1b}[2Jname\u{7}\u{202e}end".into(),
            ..Default::default()
        };
        upsert(&mut entries, &dev);
        let entry = entries.get("AA:BB:CC:DD:EE:FF").expect("entry present"); // audit-allow: test
        assert!(!entry.name.contains('\u{1b}')); // audit-allow: test
        assert!(!entry.name.chars().any(|c| c.is_control())); // audit-allow: test
        assert!(entry.name.contains("evilnameend"), "name: {:?}", entry.name); // audit-allow: test
        let renamed = BtDevice {
            name: "new\u{1b}]8;;http://x\u{7}label".into(),
            ..dev.clone()
        };
        upsert(&mut entries, &renamed);
        let entry = entries.get("AA:BB:CC:DD:EE:FF").expect("entry present"); // audit-allow: test
        assert!(!entry.name.contains('\u{1b}')); // audit-allow: test
        assert!(!entry.name.chars().any(|c| c.is_control())); // audit-allow: test
    }

    /// `save_to` must produce an owner-only file with no temp litter and
    /// round-trip through `load_from`.
    #[test]
    fn save_to_is_owner_only_atomic_and_round_trips() {
        let dir = temp_inventory_path("roundtrip");
        let path = dir.join("bluetooth_inventory.json");
        let mut entries: HashMap<String, InventoryEntry> = HashMap::new();
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            name: "tag".into(),
            le: true,
            ..Default::default()
        };
        upsert(&mut entries, &dev);
        if let Err(e) = save_to(&path, &entries) {
            panic!("save_to failed: {e:#}"); // audit-allow: test
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::metadata(&path) {
                Ok(meta) => assert_eq!(meta.permissions().mode() & 0o777, 0o600), // audit-allow: test
                Err(e) => panic!("metadata failed: {e}"), // audit-allow: test
            }
        }
        // Exactly one file in the directory: the rename consumed the temp.
        match std::fs::read_dir(&dir) {
            Ok(rd) => assert_eq!(rd.count(), 1),      // audit-allow: test
            Err(e) => panic!("read_dir failed: {e}"), // audit-allow: test
        }
        match load_from(&path) {
            Ok(loaded) => {
                assert!(loaded.contains_key("AA:BB:CC:DD:EE:FF")); // audit-allow: test
            }
            Err(e) => panic!("load_from failed: {e:#}"), // audit-allow: test
        }
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            tracing::debug!("inventory test cleanup failed: {e}");
        }
    }

    /// A corrupt inventory must surface as an error and be left byte-for-byte
    /// intact, so a caller that refuses to save over an unloadable file
    /// (the chain) cannot destroy the engagement history by accident.
    #[test]
    fn load_from_rejects_corrupt_file_without_modifying_it() {
        let dir = temp_inventory_path("corrupt");
        let path = dir.join("bluetooth_inventory.json");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            panic!("create_dir_all failed: {e}"); // audit-allow: test
        }
        let corrupt = "{not json";
        if let Err(e) = std::fs::write(&path, corrupt) {
            panic!("write failed: {e}"); // audit-allow: test
        }
        assert!(load_from(&path).is_err()); // audit-allow: test
        match std::fs::read_to_string(&path) {
            Ok(after) => assert_eq!(after, corrupt), // audit-allow: test
            Err(e) => panic!("read back failed: {e}"), // audit-allow: test
        }
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            tracing::debug!("inventory test cleanup failed: {e}");
        }
    }
}
