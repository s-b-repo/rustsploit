//! Persistent Bluetooth device inventory.
//!
//! Stores discovered devices as JSON under `~/.rustsploit/bluetooth_inventory.json`
//! so engagements accumulate a device database across sessions. Every device
//! record carries the classification hints the attack matrix keys off.

use std::collections::HashMap;
use std::path::PathBuf;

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
}

impl From<&BtDevice> for InventoryEntry {
    fn from(d: &BtDevice) -> Self {
        let now = chrono::Utc::now().to_rfc3339();
        InventoryEntry {
            mac: d.mac.clone(),
            name: d.name.clone(),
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

/// Inventory file location: `$RUSTSPLOIT_HOME` or `~/.rustsploit/`.
pub fn inventory_path() -> Result<std::path::PathBuf> {
    let base = match std::env::var("RUSTSPLOIT_HOME") {
        Ok(h) if !h.trim().is_empty() => h,
        _ => {
            let home =
                std::env::var("HOME").map_err(|e| anyhow::anyhow!("resolving $HOME: {e}"))?;
            format!("{home}/.rustsploit")
        }
    };
    Ok(PathBuf::from(base).join("bluetooth_inventory.json"))
}

/// Load the whole inventory.
pub fn load() -> Result<HashMap<String, InventoryEntry>> {
    let path = inventory_path()?;
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
}

/// Persist the whole inventory atomically.
pub fn save(entries: &HashMap<String, InventoryEntry>) -> Result<()> {
    let path = inventory_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(entries).context("serialising inventory")?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("renaming into {}", path.display()))
}

/// Upsert one scanned device; preserves `first_seen` and attack history.
pub fn upsert(entries: &mut HashMap<String, InventoryEntry>, dev: &BtDevice) {
    let key = dev.mac.to_ascii_uppercase();
    match entries.get_mut(&key) {
        Some(existing) => {
            if dev.name != "(unknown)" {
                existing.name = dev.name.clone();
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
pub fn record_attack(entries: &mut HashMap<String, InventoryEntry>, mac: &str, module: &str) {
    let key = mac.to_ascii_uppercase();
    if let Some(entry) = entries.get_mut(&key)
        && !entry.attacks_attempted.iter().any(|a| a == module)
    {
        entry.attacks_attempted.push(module.to_string());
    }
}

/// Record a Fast Pair account key planted on a target BDADDR. The follow-up
/// `classic_pin` / `wpair` modules read this on a later engagement to test
/// the planted key first before going to dictionary. Stored as a hex string
/// in `account_keys` keyed by MAC, alongside the existing inventory entries.
pub fn record_account_key(mac: &str, key: &[u8; 16]) -> Result<()> {
    let mut entries = load()?;
    let key_map_key = mac.to_ascii_uppercase();
    let hex_key: String = key.iter().map(|b| format!("{b:02x}")).collect();
    let mut entry = match entries.remove(&key_map_key) {
        Some(e) => e,
        None => InventoryEntry::default(),
    };
    entry.mac = key_map_key.clone();
    entry.last_seen = chrono::Utc::now().to_rfc3339();
    entries.insert(entry.mac.clone(), entry);
    save(&entries)?;
    persist_account_key_sidecar(&key_map_key, &hex_key)?;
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
    let path = account_key_sidecar_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(&map).context("serialising account-key sidecar")?;
    std::fs::write(&path, json).with_context(|| format!("writing {}", path.display()))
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
}
