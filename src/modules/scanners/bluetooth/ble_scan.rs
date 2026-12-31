//! BLE reconnaissance and classification.

use anyhow::Result;

use crate::module::{ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "BLE Scan & Classifier".to_string(),
        description: "Bluetooth LE reconnaissance: scans the selected adapter, classifies every \
                      advertisement (Fast Pair 0xFE2C/0xFCF1, Apple Find My, iBeacon, Microsoft \
                      Swift Pair, Mesh Proxy, HID-over-GATT) and persists devices into the \
                      engagement inventory. The classification feeds the blueforge attack matrix."
            .to_string(),
        authors: vec!["rustsploit contributors".to_string()],
        references: vec![
            "https://developers.google.com/nearby/fast-pair/specifications/service/provider"
                .to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: None,
    }
}

#[cfg(feature = "bluetooth")]
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    use crate::bluetooth::inventory;
    use crate::module::{Finding, FindingKind};

    let mut outcome = ModuleOutcome::ok();
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(outcome);
    }
    crate::bluetooth::warn_no_fanout_once("ble_scan");
    let devices = crate::bluetooth::discovery::ble_scan(ctx).await?;
    if devices.is_empty() {
        crate::mprintln!("[-] No BLE devices visible. Increase scan_secs or move closer.");
        return Ok(outcome);
    }

    let mut inv = match tokio::task::spawn_blocking(inventory::load).await {
        Ok(Ok(inv)) => inv,
        Ok(Err(e)) => {
            crate::meprintln!("[!] Could not load inventory (starting fresh): {e:#}");
            std::collections::HashMap::new()
        }
        Err(e) => {
            crate::meprintln!("[!] Inventory load task failed (starting fresh): {e:#}");
            std::collections::HashMap::new()
        }
    };
    for d in &devices {
        let safe_name = crate::utils::scrub_stored_text(&d.name);
        let model = match d.fastpair_model_id {
            Some(m) => format!("0x{m:06X}"),
            None => "-".into(),
        };
        let rssi = d.rssi.map(|r| r.to_string()).unwrap_or_else(|| "?".into());
        crate::mprintln!(
            "[+] BLE {} ({}) RSSI {} [{}] classes={}",
            d.mac,
            safe_name,
            rssi,
            d.transport(),
            d.classes().join(",")
        );
        for tag in &d.uuids {
            crate::mprintln!("      advert: {tag}");
        }
        // The advertised payload is what the attack matrix keys on: the
        // Fast Pair account data and the Mesh Beacon ride in service data,
        // the Find My / Swift Pair markers ride in manufacturer data. The
        // scanner used to drop both on the floor, so the operator could see
        // that a device was "Fast Pair" without seeing the bytes that made
        // it so.
        for (service, data) in &d.service_data {
            crate::mprintln!(
                "      service-data: {} ({} bytes) {}",
                service,
                data.len(),
                crate::native::hex::encode(data)
            );
        }
        for (company, data) in &d.manufacturer_data {
            crate::mprintln!(
                "      manufacturer: 0x{company:04X} ({} bytes) {}",
                data.len(),
                crate::native::hex::encode(data)
            );
        }
        if d.fastpair_service {
            // The model ID is only recoverable from the canonical `0xFE2C`
            // payload; a device that only advertises the second Google Fast
            // service UUID (`0xFCF1`) is known to be a provider, but its model
            // stays unknown — say so instead of printing nothing.
            let state = if d.fastpair_pairing_mode {
                "PAIRING MODE"
            } else if d.fastpair_steady_state {
                "STEADY-STATE (prime WhisperPair target)"
            } else {
                "advertising (model unknown)"
            };
            crate::mprintln!("      Fast Pair model {model} [{state}]");
        }
        outcome.findings.push(Finding {
            target: d.mac.clone(),
            kind: FindingKind::Note,
            message: format!(
                "BLE device {} ({}) classes={}",
                d.mac,
                safe_name,
                d.classes().join(",")
            ),
            data: Some(serde_json::json!({
                "mac": d.mac,
                "name": safe_name,
                "rssi": d.rssi,
                "transport": d.transport(),
                "classes": d.classes(),
                "fastpair_service": d.fastpair_service,
                "fastpair_model_id": d.fastpair_model_id,
                "fastpair_pairing_mode": d.fastpair_pairing_mode,
                "fastpair_steady_state": d.fastpair_steady_state,
                "uuids": d.uuids,
                "manufacturer_data": d.manufacturer_data,
                "service_data": d.service_data,
            })),
        });
    }

    for d in &devices {
        inventory::upsert(&mut inv, d);
    }
    let inv_len = inv.len();
    match tokio::task::spawn_blocking(move || inventory::save(&inv)).await {
        Ok(Ok(())) => crate::mprintln!("[*] Inventory saved ({inv_len} devices)."),
        Ok(Err(e)) => crate::meprintln!("[!] Could not persist inventory: {e:#}"),
        Err(e) => crate::meprintln!("[!] Inventory save task failed: {e:#}"),
    }
    Ok(outcome)
}

#[cfg(not(feature = "bluetooth"))]
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    tracing::trace!(
        "ble_scan unavailable without bluetooth feature (target {:?})",
        ctx.target
    );
    anyhow::bail!(
        "ble_scan requires the `bluetooth` feature — rebuild with `--features bluetooth`."
    )
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "bluetooth/ble_scan",
    native,
    radio
);
