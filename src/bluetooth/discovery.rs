//! Unified Bluetooth discovery: BLE advert capture through btleplug plus
//! Classic inquiry through BlueZ (see [`crate::bluetooth::classic`]).
//!
//! The advert classifier recognises the ecosystems relevant to the attack
//! matrix: Google Fast Pair (0xFE2C service data), Apple Find My (0x004C
//! continuity beacons), iBeacon, Microsoft Swift Pair, Bluetooth Mesh Proxy
//! (0x1828) / Provisioning (0x1827) and HID-over-GATT (0x1812). The
//! advertised service-UUID list and the service-data map are carried through
//! verbatim — the attack matrix keys on them.

use std::time::Duration;

use anyhow::Result;
use btleplug::api::{Central, Peripheral as _, ScanFilter};

use super::{BtDevice, adapter};

/// Google Fast Pair service `0xFE2C`.
pub const FAST_PAIR_SERVICE_U16: u16 = 0xFE2C;
/// Second Google Fast Pair service UUID `0xFCF1`.
///
/// Both `0xFE2C` and `0xFCF1` are Bluetooth SIG **member UUIDs assigned to
/// Google LLC**, and devices that advertise service data under `0xFCF1`
/// expose Google's Fast Pair characteristics in the GATT service of the same
/// UUID (verified live against `11:96:95:01:90:F6` / `3E:93:F5:73:45:F4`).
/// Matching `0xFE2C` only produced a false negative: `wpair scan` reported
/// "No Fast Pair devices visible" with a Fast Pair provider in range.
pub const FAST_PAIR_SERVICE_U16_ALT: u16 = 0xFCF1;
/// Bluetooth Mesh Proxy service `0x1828` (SIG: Mesh Proxy Service).
pub const MESH_PROXY_SERVICE_U16: u16 = 0x1828;
/// Bluetooth Mesh Provisioning service `0x1827` (SIG: Mesh Provisioning
/// Service). This is a *different* assignment from the proxy service above —
/// the two were previously conflated.
pub const MESH_PROV_SERVICE_U16: u16 = 0x1827;
/// HID-over-GATT service `0x1812`.
pub const HID_SERVICE_U16: u16 = 0x1812;
/// Apple, Inc. manufacturer ID.
pub const APPLE_COMPANY_ID: u16 = 0x004C;
/// Microsoft manufacturer ID (Swift Pair).
pub const MICROSOFT_COMPANY_ID: u16 = 0x0006;

/// Canonical 128-bit UUID for a Bluetooth SIG 16-bit service UUID.
pub fn svc_uuid(short: u16) -> uuid::Uuid {
    let base: u128 = 0x0000_1000_8000_0080_5f9b_34fb;
    uuid::Uuid::from_u128((u128::from(short) << 96) | base)
}

/// Scan the selected adapter for `scan_secs` (setg) and classify every
/// peripheral in range. No service filter is applied: BlueZ service-filtered
/// scans drop devices whose UUID appears only in service *data*, so match in
/// software instead.
pub async fn ble_scan(ctx: &crate::module::ModuleCtx) -> Result<Vec<BtDevice>> {
    use btleplug::api::Manager as _;

    let manager = btleplug::platform::Manager::new()
        .await
        .map_err(|e| anyhow::anyhow!("btleplug manager init failed: {e}"))?;
    let adapters = manager.adapters().await.map_err(|e| {
        super::adapter_error(anyhow::anyhow!("listing Bluetooth adapters failed: {e}"))
    })?;
    if adapters.is_empty() {
        anyhow::bail!("no BLE adapters found — power a controller with 'bluetoothctl power on'");
    }
    let idx = adapter::adapter_index_async().await;
    let central = adapters
        .into_iter()
        .nth(idx)
        .ok_or_else(|| anyhow::anyhow!("adapter index {idx} out of range"))?;

    let scan_secs = adapter::scan_duration().await;
    let target = super::resolve_target_mac(ctx);

    match tokio::time::timeout(
        Duration::from_secs(10),
        central.start_scan(ScanFilter::default()),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(anyhow::anyhow!("starting BLE scan failed: {e}")),
        Err(e) => {
            return Err(anyhow::anyhow!(
                "starting BLE scan timed out after 10s: {e}"
            ));
        }
    }
    match &target {
        Some(m) => {
            crate::mprintln!("[*] Scanning {scan_secs}s for Bluetooth devices (target {m}) ...")
        }
        None => {
            crate::mprintln!("[*] Scanning {scan_secs}s for Bluetooth devices (all in range) ...")
        }
    }

    // Collect results in an inner scope so the scan is stopped on **every**
    // path out of it: previously an early `?` (e.g. listing peripherals
    // failing) returned with the scan still running, leaving the adapter
    // discovering (and draining battery / swallowing later scans) forever.
    let collected: Result<Vec<BtDevice>> = async {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(scan_secs)) => {}
            _ = ctx.cancel.cancelled() => {
                crate::meprintln!("[!] Scan cancelled before the window elapsed.");
            }
        }

        let peripherals =
            match tokio::time::timeout(Duration::from_secs(10), central.peripherals()).await {
                Ok(Ok(p)) => p,
                Ok(Err(e)) => {
                    return Err(anyhow::anyhow!(
                        "listing discovered peripherals failed: {e}"
                    ));
                }
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "listing discovered peripherals timed out after 10s: {e}"
                    ));
                }
            };

        // Read every peripheral's properties **while the scan is still running**.
        // BlueZ only publishes `org.bluez.Device1.RSSI` for devices it is
        // actively hearing, and it drops the property when the scan stops — the
        // previous order (peripherals -> stop_scan -> properties) therefore
        // returned `RSSI: ?` for every device even though the radio had a
        // perfectly good reading.
        let mut found = Vec::new();
        for p in peripherals {
            let props = match tokio::time::timeout(Duration::from_secs(5), p.properties()).await {
                Ok(Ok(Some(props))) => props,
                Ok(Ok(None)) => continue,
                Ok(Err(e)) => {
                    tracing::debug!("reading peripheral properties: {e:#}");
                    continue;
                }
                Err(e) => {
                    tracing::debug!("reading peripheral properties timed out after 5s: {e:#}");
                    continue;
                }
            };
            let mac = props.address.to_string();
            if let Some(want) = target.as_deref()
                && !mac.eq_ignore_ascii_case(want)
            {
                continue;
            }
            let mut dev = classify_advert(&mac, &props);
            dev.le = true;
            found.push(dev);
        }
        Ok(found)
    }
    .await;

    match tokio::time::timeout(Duration::from_secs(5), central.stop_scan()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!("stop_scan failed: {e:#}"),
        Err(e) => tracing::debug!("stop_scan timed out after 5s: {e:#}"),
    }
    collected
}

/// Unified discovery pass: BLE advertisements plus the BlueZ Classic snapshot.
///
/// The BLE pass is authoritative for Fast Pair / LE classification (including
/// the `0xFE2C`/`0xFCF1` service-data parsing). The Classic pass adds BR/EDR
/// devices BlueZ knows or just discovered, so the attack chain can plan
/// transport-specific modules for them.
///
/// A failure in one pass is reported but does not discard the other — a box
/// with no BlueZ service can still scan LE. When both passes come back empty
/// and the BLE pass itself failed, that error is returned: it carries the
/// actionable "start BlueZ / power on the controller" guidance, which a plain
/// "nothing found" would hide.
pub async fn full_scan(ctx: &crate::module::ModuleCtx) -> Result<Vec<BtDevice>> {
    let mut devices: Vec<BtDevice> = Vec::new();
    let mut ble_error: Option<anyhow::Error> = None;

    match ble_scan(ctx).await {
        Ok(found) => {
            crate::mprintln!("[+] BLE pass: {} device(s).", found.len());
            merge(&mut devices, found);
        }
        Err(e) => {
            crate::meprintln!("[!] BLE pass failed: {e:#}");
            ble_error = Some(e);
        }
    }

    #[cfg(target_os = "linux")]
    match classic_scan_pass(ctx).await {
        Ok(found) if !found.is_empty() => {
            crate::mprintln!("[+] Classic pass: {} device(s).", found.len());
            merge(&mut devices, found);
        }
        Ok(_) => crate::mprintln!("[*] Classic pass: no devices."),
        Err(e) => crate::meprintln!("[!] Classic pass failed: {e:#}"),
    }

    if devices.is_empty()
        && let Some(e) = ble_error
    {
        return Err(e);
    }
    Ok(devices)
}

/// One Classic inquiry window plus the BlueZ device snapshot it produced.
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
async fn classic_scan_pass(ctx: &crate::module::ModuleCtx) -> Result<Vec<BtDevice>> {
    use crate::bluetooth::classic;

    let conn = classic::connect_system_bus().await?;
    match classic::start_discovery(&conn).await {
        Ok(()) => {
            let secs = adapter::scan_duration().await;
            crate::mprintln!("[*] Classic discovery running for {secs}s ...");
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
                _ = ctx.cancel.cancelled() => {}
            }
            classic::stop_discovery(&conn).await;
        }
        Err(e) => crate::meprintln!("[!] StartDiscovery failed: {e:#}"),
    }
    let devices = classic::list_devices(&conn).await?;
    Ok(devices.into_iter().map(Into::into).collect())
}

/// Classify one advertisement set into a [`BtDevice`].
///
/// Exposed to the crate so the fingerprint module can build a device identity
/// from a live advertisement (see [`crate::bluetooth::fingerprint`]).
pub(crate) fn classify_advert(mac: &str, props: &btleplug::api::PeripheralProperties) -> BtDevice {
    let mut dev = BtDevice {
        mac: mac.to_string(),
        name: props
            .local_name
            .clone()
            .unwrap_or_else(|| "(unknown)".into()),
        rssi: props.rssi,
        class_of_device: props.class,
        ..Default::default()
    };

    // Advertised service UUIDs. btleplug fills `props.services` from the
    // controller's service-UUID list (and BlueZ's `Device1.UUIDs`), so this is
    // where the HID / Generic-Access / Mesh / A2DP classifications come from.
    // Without them the matrix could never tag a BLE device.
    for service in &props.services {
        dev.uuids.push(service.to_string());
    }

    // Fast Pair service data: 3-byte model ID (pairing mode) or the
    // account-key filter (steady state). The spec also defines a TLV form
    // (version/flags octet + typed fields) for LE Audio Sharing, which the
    // parser in `fastpair::db` handles.
    apply_fast_pair_service_data(&mut dev, &props.service_data);

    for (company, data) in &props.manufacturer_data {
        match *company {
            APPLE_COMPANY_ID => {
                if let Some(first) = data.first() {
                    match first {
                        0x10 | 0x12 => dev.uuids.push("apple-findmy".to_string()),
                        0x02 => dev.uuids.push("ibeacon".to_string()),
                        _ => dev.uuids.push("apple-continuity".to_string()),
                    }
                }
            }
            MICROSOFT_COMPANY_ID => {
                dev.uuids.push("microsoft-swift-pair".to_string());
            }
            _ => {}
        }
        dev.manufacturer_data.push((*company, data.clone()));
    }

    // Service data (AD type 0x16) — where Fast Pair account data and the
    // Mesh Beacon live. It is not manufacturer data.
    for (service, data) in &props.service_data {
        dev.service_data.push((*service, data.clone()));
    }

    dev.uuids.sort();
    dev.uuids.dedup();
    dev
}

/// Apply the Fast Pair service-data classification to a scanned device.
///
/// Two Google service UUIDs are checked:
///
/// * `0xFE2C` — the canonical Fast Pair service. Its payload is parsed: the
///   bare 3-byte model ID (pairing mode), the account-key filter (steady
///   state) or the LE Audio Sharing TLV.
/// * `0xFCF1` — the second Google member UUID that devices in the field carry
///   Fast Pair under. Its payload has neither of the canonical shapes, so only
///   the *service* is recognised; no model ID is invented from it.
///
/// Matching `0xFE2C` alone produced a **false negative**: `wpair scan`
/// reported "No Fast Pair devices visible" while `11:96:95:01:90:F6` — which
/// advertises Fast Pair service data under `0xFCF1` and exposes Google's Fast
/// Pair GATT characteristics — was in range.
fn apply_fast_pair_service_data(
    dev: &mut BtDevice,
    service_data: &std::collections::HashMap<uuid::Uuid, Vec<u8>>,
) {
    for short in [FAST_PAIR_SERVICE_U16, FAST_PAIR_SERVICE_U16_ALT] {
        let Some(data) = service_data.get(&svc_uuid(short)) else {
            continue;
        };
        dev.fastpair_service = true;
        if short != FAST_PAIR_SERVICE_U16 {
            continue;
        }
        if let Some(mid) = crate::bluetooth::fastpair::db::model_id_from_service_data(data) {
            dev.fastpair_model_id = Some(mid);
            dev.fastpair_pairing_mode = true;
        } else if crate::bluetooth::fastpair::db::is_account_key_filter(data) {
            dev.fastpair_steady_state = true;
        }
    }
}

/// Merge a freshly-scanned device into an existing list (by MAC), preferring
/// the richer record.
pub fn merge(existing: &mut Vec<BtDevice>, incoming: Vec<BtDevice>) {
    for dev in incoming {
        match existing
            .iter_mut()
            .find(|d| d.mac.eq_ignore_ascii_case(&dev.mac))
        {
            Some(existing) => {
                if dev.classic {
                    existing.classic = true;
                    existing.class_of_device = existing.class_of_device.or(dev.class_of_device);
                }
                if dev.le {
                    existing.le = true;
                }
                // The Fast Pair state is merged independently of the model ID:
                // a steady-state advert carries NO model ID, so gating the copy
                // on the model ID kept a stale pairing-mode flag forever.
                if dev.fastpair_model_id.is_some() {
                    existing.fastpair_model_id = dev.fastpair_model_id;
                }
                existing.fastpair_service |= dev.fastpair_service;
                existing.fastpair_pairing_mode |= dev.fastpair_pairing_mode;
                existing.fastpair_steady_state |= dev.fastpair_steady_state;
                // Newest RSSI wins — the previous "first sample forever"
                // behaviour meant the operator could never see a target
                // approach or leave.
                if dev.rssi.is_some() {
                    existing.rssi = dev.rssi;
                }
                for u in dev.uuids {
                    if !existing.uuids.contains(&u) {
                        existing.uuids.push(u);
                    }
                }
                for (company, data) in dev.manufacturer_data {
                    if !existing
                        .manufacturer_data
                        .iter()
                        .any(|(c, d)| *c == company && *d == data)
                    {
                        existing.manufacturer_data.push((company, data));
                    }
                }
                for (service, data) in dev.service_data {
                    if !existing
                        .service_data
                        .iter()
                        .any(|(s, d)| *s == service && *d == data)
                    {
                        existing.service_data.push((service, data));
                    }
                }
                if dev.name != "(unknown)" {
                    existing.name = dev.name;
                }
            }
            None => existing.push(dev),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_constants() {
        assert_eq!(FAST_PAIR_SERVICE_U16, 0xFE2C); // audit-allow: test
        assert_eq!(MESH_PROXY_SERVICE_U16, 0x1828); // audit-allow: test
        assert_eq!(MESH_PROV_SERVICE_U16, 0x1827); // audit-allow: test
        assert_eq!(HID_SERVICE_U16, 0x1812); // audit-allow: test
        assert_eq!(APPLE_COMPANY_ID, 0x004C); // audit-allow: test
    }

    #[test]
    fn svc_uuid_is_canonical() {
        let u = svc_uuid(0xFE2C);
        assert_eq!(u.to_string(), "0000fe2c-0000-1000-8000-00805f9b34fb"); // audit-allow: test
        let u = svc_uuid(FAST_PAIR_SERVICE_U16_ALT);
        assert_eq!(u.to_string(), "0000fcf1-0000-1000-8000-00805f9b34fb"); // audit-allow: test
    }

    /// The canonical Fast Pair service carries the bare 3-byte model ID.
    #[test]
    fn fast_pair_model_id_is_parsed() {
        let mut map = std::collections::HashMap::new();
        map.insert(svc_uuid(FAST_PAIR_SERVICE_U16), vec![0x05, 0x82, 0xFD]);
        let mut dev = BtDevice::default();
        apply_fast_pair_service_data(&mut dev, &map);
        assert!(dev.fastpair_service); // audit-allow: test
        assert_eq!(dev.fastpair_model_id, Some(0x0582FD)); // audit-allow: test
        assert!(dev.fastpair_pairing_mode); // audit-allow: test
        assert!(!dev.fastpair_steady_state); // audit-allow: test
        assert!(dev.classes().contains(&"fastpair")); // audit-allow: test
    }

    /// A device that carries Fast Pair under the second Google service UUID
    /// (`0xFCF1`) is still a Fast Pair provider — this is the live false
    /// negative that made `wpair scan` report an empty range.
    #[test]
    fn alternate_fast_pair_service_is_recognised() {
        let mut map = std::collections::HashMap::new();
        // The 19-byte payload observed on 11:96:95:01:90:F6 / 3E:93:F5:73:45:F4.
        map.insert(
            svc_uuid(FAST_PAIR_SERVICE_U16_ALT),
            vec![
                0x04, 0xe4, 0xfe, 0x65, 0x94, 0xba, 0xd3, 0x90, 0x2f, 0xee, 0x2d, 0x8d, 0x36, 0x05,
                0x7d, 0x7a, 0x59, 0x36, 0xfe,
            ],
        );
        let mut dev = BtDevice::default();
        apply_fast_pair_service_data(&mut dev, &map);
        assert!(dev.fastpair_service); // audit-allow: test
        // No model ID is invented from the non-canonical payload.
        assert_eq!(dev.fastpair_model_id, None); // audit-allow: test
        assert!(!dev.fastpair_pairing_mode); // audit-allow: test
        assert!(!dev.fastpair_steady_state); // audit-allow: test
        // ... but the device still gets the Fast Pair class tag.
        assert!(dev.classes().contains(&"fastpair")); // audit-allow: test
    }

    /// A device with no Fast Pair service data is not classified as Fast Pair.
    #[test]
    fn non_fast_pair_device_is_not_classified() {
        let mut map = std::collections::HashMap::new();
        map.insert(svc_uuid(0x1800), vec![0x00]);
        let mut dev = BtDevice::default();
        apply_fast_pair_service_data(&mut dev, &map);
        assert!(!dev.fastpair_service); // audit-allow: test
        assert!(!dev.classes().contains(&"fastpair")); // audit-allow: test
    }
}
