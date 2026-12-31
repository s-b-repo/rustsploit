//! btleplug GATT plumbing shared by every BLE module: connect with retry and
//! per-attempt timeout, characteristic lookup, read/write, and the
//! write-then-await-notification pattern used by Fast Pair request/response.

use std::time::Duration;

use anyhow::{Result, anyhow};
use btleplug::api::{Central, Characteristic, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Adapter, Peripheral};
use futures::StreamExt;
use uuid::Uuid;

use super::fingerprint::DeviceFingerprint;

/// Marker used by [`connect_once`] to signal "the target is not in the
/// peripheral list" — the one error worth retrying after a scan.
const NOT_FOUND_MARKER: &str = "not found among discovered peripherals";

/// True when the error means "the target was never discovered".
fn is_not_found(e: &anyhow::Error) -> bool {
    e.to_string().contains(NOT_FOUND_MARKER)
}

/// Bounds for the post-connect GATT operations. The initial `connect` was
/// already time-bounded; discovery/read/write/subscribe were not, so a
/// wedged peripheral (or a dropped link that btleplug never reports) could
/// hang a module forever on the first characteristic operation.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DISCOVER_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(10);
const PROPERTIES_TIMEOUT: Duration = Duration::from_secs(5);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Run a btleplug operation under a timeout, keeping its error text and
/// reporting an elapsed deadline as a first-class error.
async fn op_timeout<T, E>(
    label: &str,
    bound: Duration,
    fut: impl std::future::Future<Output = std::result::Result<T, E>>,
) -> Result<T>
where
    E: std::fmt::Display,
{
    match tokio::time::timeout(bound, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(anyhow!("{label}: {e}")),
        Err(e) => Err(anyhow!("{label} timed out after {}s: {e}", bound.as_secs())),
    }
}

/// Whether a scan started by [`scan_for`] is ours to stop.
///
/// `scan_for` used to stop the adapter scan unconditionally — including
/// when its `start_scan` had failed because a scan was *already* running
/// (started by discovery/another module), silently killing that scan.
/// Only a scan this call actually started may be stopped by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanOwnership {
    OwnedByScanFor,
    OwnedElsewhere,
}

fn scan_ownership(start_scan_started: bool) -> ScanOwnership {
    if start_scan_started {
        ScanOwnership::OwnedByScanFor
    } else {
        ScanOwnership::OwnedElsewhere
    }
}

fn should_stop_scan(ownership: ScanOwnership) -> bool {
    ownership == ScanOwnership::OwnedByScanFor
}

/// Connect to a discovered peripheral by MAC, with retry/backoff and a
/// per-attempt timeout — BLE links are flaky, so a single attempt is not
/// production-grade.
///
/// If the target has not been discovered yet, a scan is started on demand
/// (for `setg scan_secs`) and the attempt is retried. Previously the caller
/// had to run a scan first, so every GATT module failed with "device not
/// found among discovered peripherals" when it was the only step run.
pub async fn connect(central: &Adapter, mac: &str) -> Result<Peripheral> {
    let attempts = retry_count().await;
    let backoff_ms = retry_backoff_ms().await;
    let mut last_err: Option<anyhow::Error> = None;
    let mut scanned = false;
    let mut reacquired = false;
    for attempt in 1..=attempts {
        match connect_once(central, mac).await {
            Ok(p) => return Ok(p),
            Err(e) => {
                tracing::debug!("ble connect attempt {attempt}/{attempts} to {mac}: {e:#}");
                let undiscovered = is_not_found(&e);
                last_err = Some(e);
                // Not discovered yet: run a scan and retry immediately rather
                // than failing the whole module.
                if undiscovered && !scanned {
                    scanned = true;
                    scan_for(central, mac).await;
                    // A peer that advertises under a **rotating random
                    // address** can never appear under the target MAC, so the
                    // scan above is useless against it. Re-acquire it by the
                    // stable advertisement fingerprint instead — while the
                    // peripheral list is still fresh from the scan.
                    if !reacquired {
                        reacquired = true;
                        match reacquire_by_fingerprint(central, mac).await {
                            Ok(Some(p)) => return Ok(p),
                            Ok(None) => {}
                            Err(e) => tracing::debug!(
                                "fingerprint re-acquisition for {mac} failed: {e:#}"
                            ),
                        }
                    }
                    continue;
                }
                if attempt < attempts {
                    let delay_ms = backoff_ms.saturating_mul(u64::from(attempt));
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }
        }
    }
    match last_err {
        Some(e) => Err(e),
        None => Err(anyhow!("could not connect to {mac}")),
    }
}

/// `false` when the operator switched fingerprint re-acquisition off.
async fn reacquire_enabled() -> bool {
    crate::tenant::resolve()
        .global_options()
        .get("ble_fingerprint_reacquire")
        .await
        .map(|v| !v.trim().is_empty() && v.trim() != "0" && !v.trim().eq_ignore_ascii_case("false"))
        .unwrap_or(true)
}

/// Re-acquire a peer whose BLE address has rotated since it was first scanned.
///
/// The engagement inventory is keyed by the MAC the operator recorded and
/// holds every advertised payload seen under it. That payload set is the
/// stable identity — the MAC is not. So when a target MAC stops showing up,
/// the fingerprint it left in the inventory is matched against what the radio
/// is currently hearing, and the peer is connected under whatever address it
/// is using now.
///
/// Returns `Ok(None)` when there is nothing to match (no inventory entry, no
/// stored payload) or when no live peripheral matches. The caller reports the
/// original "device not found" error unchanged.
async fn reacquire_by_fingerprint(central: &Adapter, mac: &str) -> Result<Option<Peripheral>> {
    if !reacquire_enabled().await {
        tracing::debug!("fingerprint re-acquisition disabled by `ble_fingerprint_reacquire`");
        return Ok(None);
    }
    let entries = crate::bluetooth::inventory::load().map_err(|e| {
        anyhow!("loading the Bluetooth inventory for fingerprint re-acquisition: {e}")
    })?;
    let key = mac.to_ascii_uppercase();
    let wanted = match entries.get(&key) {
        Some(entry) => DeviceFingerprint::from_entry(entry),
        None => {
            tracing::debug!("no inventory entry for {mac} — no fingerprint to match");
            return Ok(None);
        }
    };
    if wanted.is_empty() {
        tracing::debug!(
            "inventory for {mac} carries no stable payload ({}) — cannot re-acquire by fingerprint",
            wanted.summary()
        );
        return Ok(None);
    }

    let peripherals = op_timeout(
        "listing peripherals for fingerprint re-acquisition",
        CONNECT_TIMEOUT,
        central.peripherals(),
    )
    .await?;

    // Prefer the strongest match, then the strongest RSSI, so a peer that
    // advertises service data as well as a manufacturer ID wins over one that
    // only shares the company ID.
    let mut best: Option<(u8, i16, Peripheral, String)> = None;
    for p in peripherals {
        let props = match tokio::time::timeout(PROPERTIES_TIMEOUT, p.properties()).await {
            Ok(Ok(Some(props))) => props,
            Ok(Ok(None)) => continue,
            Ok(Err(e)) => {
                tracing::debug!("reading properties for fingerprint re-acquisition: {e:#}");
                continue;
            }
            Err(e) => {
                tracing::debug!(
                    "reading properties for fingerprint re-acquisition timed out after 5s: {e:#}"
                );
                continue;
            }
        };
        let addr = props.address.to_string();
        if addr.eq_ignore_ascii_case(mac) {
            continue;
        }
        let live =
            DeviceFingerprint::from_device(&super::discovery::classify_advert(&addr, &props));
        let strength = wanted.match_strength(&live);
        if strength == 0 {
            continue;
        }
        let rssi = props.rssi.unwrap_or(-128);
        let replace = match &best {
            Some((s, r, _, _)) => strength > *s || (strength == *s && rssi > *r),
            None => true,
        };
        if replace {
            best = Some((strength, rssi, p, addr));
        }
    }

    match best {
        Some((strength, _, p, addr)) => {
            let matched = wanted.summary();
            crate::mprintln!(
                "[!] {mac} rotated its address — re-acquired as {addr} by advertisement \
                 fingerprint (strength {strength}/2; {matched})."
            );
            attach(&p, &addr).await?;
            Ok(Some(p))
        }
        None => {
            tracing::debug!("no live peripheral matched the fingerprint of {mac}");
            Ok(None)
        }
    }
}

/// Run a bounded scan and wait for `mac` to appear in the peripheral list.
///
/// Failures are not fatal: the caller retries anyway, and a scan that could
/// not be started (e.g. BlueZ already running one) still refreshes the
/// peripheral list.
async fn scan_for(central: &Adapter, mac: &str) {
    let window = crate::bluetooth::adapter::scan_duration().await;
    tracing::debug!("target {mac} not discovered — starting a {window}s scan");
    // Track ownership: only stop a scan this call actually started. When
    // BlueZ answers "InProgress" a scan started elsewhere is running — the
    // peripheral list is still refreshed by it, and stopping it here would
    // kill the owner's scan under them.
    let start_result = tokio::time::timeout(
        Duration::from_secs(10),
        central.start_scan(ScanFilter::default()),
    )
    .await;
    let ownership = match &start_result {
        Ok(Ok(())) => scan_ownership(true),
        Ok(Err(e)) => {
            tracing::debug!("scan-on-demand start_scan failed: {e:#}");
            scan_ownership(false)
        }
        Err(e) => {
            tracing::debug!("scan-on-demand start_scan timed out after 10s: {e:#}");
            scan_ownership(false)
        }
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(window);
    loop {
        if peripheral_present(central, mac).await {
            tracing::debug!("target {mac} appeared during the scan-on-demand window");
            break;
        }
        if tokio::time::Instant::now() >= deadline {
            tracing::debug!("target {mac} did not appear during the scan-on-demand window");
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if should_stop_scan(ownership) {
        match tokio::time::timeout(Duration::from_secs(5), central.stop_scan()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!("scan-on-demand stop_scan failed: {e:#}"),
            Err(e) => tracing::debug!("scan-on-demand stop_scan timed out after 5s: {e:#}"),
        }
    } else {
        tracing::debug!(
            "scan-on-demand did not start the scan for {mac} — leaving the owner's scan running"
        );
    }
}

/// True when the peripheral list already contains `mac`.
async fn peripheral_present(central: &Adapter, mac: &str) -> bool {
    let peripherals = match op_timeout(
        "listing peripherals during scan-on-demand",
        CONNECT_TIMEOUT,
        central.peripherals(),
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!("{e:#}");
            return false;
        }
    };
    for p in peripherals {
        match tokio::time::timeout(PROPERTIES_TIMEOUT, p.properties()).await {
            Ok(Ok(Some(props))) => {
                if props.address.to_string().eq_ignore_ascii_case(mac) {
                    return true;
                }
            }
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::debug!("reading peripheral properties: {e:#}"),
            Err(e) => {
                tracing::debug!("reading peripheral properties timed out after 5s: {e:#}")
            }
        }
    }
    false
}

async fn retry_count() -> u32 {
    crate::tenant::resolve()
        .global_options()
        .get("wpair_retries")
        .await
        .and_then(|v| v.parse::<u32>().ok())
        .map(|n| n.clamp(1, 20))
        .unwrap_or(3)
}

async fn retry_backoff_ms() -> u64 {
    crate::tenant::resolve()
        .global_options()
        .get("wpair_retry_ms")
        .await
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(400)
}

/// Attach to a peripheral and run service discovery.
///
/// `label` is the address the operator (and the console) knows the peer by, so
/// it is used verbatim in every error message.
async fn attach(p: &Peripheral, label: &str) -> Result<Peripheral> {
    let already_connected = match tokio::time::timeout(Duration::from_secs(5), p.is_connected())
        .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            tracing::debug!("is_connected check on {label} failed, assuming not connected: {e:#}");
            false
        }
        Err(e) => {
            tracing::debug!(
                "is_connected check on {label} timed out after 5s, assuming not connected: {e:#}"
            );
            false
        }
    };
    if !already_connected {
        op_timeout(
            &format!("connecting to {label}"),
            CONNECT_TIMEOUT,
            p.connect(),
        )
        .await?;
    }
    op_timeout(
        &format!("discovering services on {label}"),
        DISCOVER_TIMEOUT,
        p.discover_services(),
    )
    .await?;
    Ok(p.clone())
}

/// One connect attempt: locate the peripheral, connect (bounded by a timeout),
/// and run service discovery.
async fn connect_once(central: &Adapter, mac: &str) -> Result<Peripheral> {
    let peripherals = op_timeout(
        "listing discovered peripherals",
        CONNECT_TIMEOUT,
        central.peripherals(),
    )
    .await?;
    for p in peripherals {
        let addr = match tokio::time::timeout(PROPERTIES_TIMEOUT, p.properties()).await {
            Ok(Ok(Some(props))) => props.address.to_string(),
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
        if !addr.eq_ignore_ascii_case(mac) {
            continue;
        }
        return attach(&p, mac).await;
    }
    Err(anyhow!(
        "device {mac} {NOT_FOUND_MARKER} — a scan was run automatically, so the target \
         may be out of range or not advertising"
    ))
}

/// Find a characteristic by UUID on a connected peripheral.
pub fn find_characteristic(p: &Peripheral, uuid: Uuid) -> Result<Characteristic> {
    p.characteristics()
        .into_iter()
        .find(|c| c.uuid == uuid)
        .ok_or_else(|| anyhow!("characteristic {uuid} not found"))
}

/// Write bytes to a characteristic (with or without response).
pub async fn write(p: &Peripheral, uuid: Uuid, data: &[u8], with_response: bool) -> Result<()> {
    let ch = find_characteristic(p, uuid)?;
    let write_type = if with_response {
        WriteType::WithResponse
    } else {
        WriteType::WithoutResponse
    };
    op_timeout(
        &format!("writing {} bytes to {uuid}", data.len()),
        WRITE_TIMEOUT,
        p.write(&ch, data, write_type),
    )
    .await
}

/// Read a characteristic's value.
pub async fn read(p: &Peripheral, uuid: Uuid) -> Result<Vec<u8>> {
    let ch = find_characteristic(p, uuid)?;
    op_timeout(&format!("reading {uuid}"), READ_TIMEOUT, p.read(&ch)).await
}

/// Write a request and await one notification on `notify_uuid`, bounded by
/// `timeout`. `Ok(None)` = no response arrived in time (the device rejected
/// or ignored the write).
pub async fn write_and_await(
    p: &Peripheral,
    write_uuid: Uuid,
    data: &[u8],
    notify_uuid: Uuid,
    timeout: Duration,
) -> Result<Option<Vec<u8>>> {
    let notify_ch = find_characteristic(p, notify_uuid)?;
    op_timeout(
        &format!("subscribing to {notify_uuid}"),
        SUBSCRIBE_TIMEOUT,
        p.subscribe(&notify_ch),
    )
    .await?;
    let mut stream = op_timeout(
        "opening notification stream",
        SUBSCRIBE_TIMEOUT,
        p.notifications(),
    )
    .await?;

    let result = match write(p, write_uuid, data, true).await {
        Ok(()) => {
            let wait = async {
                while let Some(n) = stream.next().await {
                    if n.uuid == notify_uuid {
                        return Some(n.value);
                    }
                }
                None
            };
            match tokio::time::timeout(timeout, wait).await {
                Ok(value) => Ok(value),
                // The only `Err` is `tokio::time::error::Elapsed` (the deadline passed),
                // which is a valid "no response in time" outcome, not an operation error.
                Err(e) => {
                    tracing::debug!("GATT characteristic read timed out: {e:#}");
                    Ok(None)
                }
            }
        }
        Err(e) => Err(e),
    };
    drop(stream);
    if let Err(e) = op_timeout(
        &format!("unsubscribing from {notify_uuid}"),
        DISCONNECT_TIMEOUT,
        p.unsubscribe(&notify_ch),
    )
    .await
    {
        tracing::debug!("{e:#}");
    }
    result
}

/// Best-effort disconnect — errors are non-fatal (the device may already be gone).
pub async fn disconnect(p: &Peripheral) {
    match tokio::time::timeout(DISCONNECT_TIMEOUT, p.disconnect()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!("ble disconnect failed: {e:#}"),
        Err(e) => tracing::debug!("ble disconnect timed out after 5s: {e:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scan-on-demand must only stop a scan it started itself: a failed
    /// `start_scan` (e.g. BlueZ "InProgress" because discovery/another
    /// module owns the running scan) must leave that scan alone.
    #[test]
    fn scan_ownership_only_stops_scans_we_started() {
        assert_eq!(scan_ownership(true), ScanOwnership::OwnedByScanFor); // audit-allow: test
        assert_eq!(scan_ownership(false), ScanOwnership::OwnedElsewhere); // audit-allow: test
        assert!(should_stop_scan(scan_ownership(true))); // audit-allow: test
        assert!(!should_stop_scan(scan_ownership(false))); // audit-allow: test
        assert!(!should_stop_scan(ScanOwnership::OwnedElsewhere)); // audit-allow: test
    }
}
