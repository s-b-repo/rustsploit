//! BR/EDR (Classic) device discovery, pairing and transport via BlueZ D-Bus.
//!
//! Discovery reads the ObjectManager snapshot after `Adapter1.StartDiscovery`
//! — no per-device property round-trips. Pairing/connecting drive
//! `Device1.Pair`/`Device1.Connect` with explicit cancellation. Linux-only in
//! practice (BlueZ), but the code compiles everywhere and fails gracefully.

use std::time::Duration;

use anyhow::{Result, anyhow};
use zbus::zvariant::OwnedValue;

use super::BtDevice;

/// BlueZ D-Bus well-known name and paths.
pub const BLUEZ_SERVICE: &str = "org.bluez";
pub const OBJECT_MANAGER_PATH: &str = "/";

/// Upper bound for an ordinary BlueZ D-Bus call. A wedged daemon (or a
/// pairing agent that never answers) must fail the module, not hang it
/// forever — every D-Bus call below goes through [`dbus_call`].
pub const DBUS_CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Pairing can legitimately wait on a human entering a PIN/passkey, so it
/// gets a much longer (but still finite) bound.
const DBUS_PAIR_TIMEOUT: Duration = Duration::from_secs(120);
/// Connecting all profiles / one profile can take several seconds of radio
/// negotiation.
const DBUS_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Run a D-Bus call future under a timeout, preserving its error text and
/// reporting an elapsed deadline as a first-class error.
async fn dbus_call<T, E>(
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

/// One BlueZ `Device1` object from an ObjectManager snapshot.
#[derive(Debug, Clone, Default)]
pub struct BluezDevice {
    pub object_path: String,
    pub mac: String,
    pub name: String,
    pub alias: String,
    pub class_of_device: Option<u32>,
    pub rssi: Option<i16>,
    pub paired: bool,
    pub connected: bool,
    pub legacy_pairing: Option<bool>,
    pub uuids: Vec<String>,
}

impl From<BluezDevice> for BtDevice {
    fn from(d: BluezDevice) -> Self {
        BtDevice {
            mac: d.mac,
            name: if d.name.is_empty() { d.alias } else { d.name },
            rssi: d.rssi,
            classic: true,
            le: false,
            class_of_device: d.class_of_device,
            fastpair_model_id: None,
            fastpair_service: false,
            fastpair_pairing_mode: false,
            fastpair_steady_state: false,
            uuids: d.uuids,
            manufacturer_data: Vec::new(),
            service_data: Vec::new(),
        }
    }
}

/// Extract a property out of an ObjectManager interface map.
fn prop_str(iface: &std::collections::HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    iface
        .get(key)
        .and_then(|v| v.try_clone().ok())
        .and_then(|v| <String as TryFrom<OwnedValue>>::try_from(v).ok())
}

fn prop_u32(iface: &std::collections::HashMap<String, OwnedValue>, key: &str) -> Option<u32> {
    iface
        .get(key)
        .and_then(|v| <u32 as TryFrom<OwnedValue>>::try_from(v.try_clone().ok()?).ok())
}

fn prop_i16(iface: &std::collections::HashMap<String, OwnedValue>, key: &str) -> Option<i16> {
    iface
        .get(key)
        .and_then(|v| <i16 as TryFrom<OwnedValue>>::try_from(v.try_clone().ok()?).ok())
}

fn prop_bool(iface: &std::collections::HashMap<String, OwnedValue>, key: &str) -> Option<bool> {
    iface
        .get(key)
        .and_then(|v| <bool as TryFrom<OwnedValue>>::try_from(v.try_clone().ok()?).ok())
}

fn prop_str_array(iface: &std::collections::HashMap<String, OwnedValue>, key: &str) -> Vec<String> {
    iface
        .get(key)
        .and_then(|v| <Vec<String> as TryFrom<OwnedValue>>::try_from(v.try_clone().ok()?).ok())
        .unwrap_or_else(Vec::new)
}

/// Snapshot every BlueZ object the daemon currently knows about, flattened to
/// `(object_path, interface_name, properties)`.
pub async fn managed_objects(
    conn: &zbus::Connection,
) -> Result<
    Vec<(
        String,
        String,
        std::collections::HashMap<String, OwnedValue>,
    )>,
> {
    use zbus::zvariant::OwnedObjectPath;
    let om = zbus::Proxy::new(
        conn,
        BLUEZ_SERVICE,
        OBJECT_MANAGER_PATH,
        "org.freedesktop.DBus.ObjectManager",
    )
    .await
    .map_err(|e| anyhow!("BlueZ ObjectManager proxy: {e} — is the bluetooth service running?"))?;
    let reply: std::collections::HashMap<
        OwnedObjectPath,
        std::collections::HashMap<String, std::collections::HashMap<String, OwnedValue>>,
    > = dbus_call(
        "GetManagedObjects",
        DBUS_CALL_TIMEOUT,
        om.call("GetManagedObjects", &()),
    )
    .await?;

    let mut out = Vec::new();
    for (path, interfaces) in reply {
        for (iface, props) in interfaces {
            out.push((path.to_string(), iface, props));
        }
    }
    // HashMap iteration order is nondeterministic; sort so every consumer
    // (device lists, adapter selection) sees a stable order.
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(out)
}

/// Enumerate BlueZ `Device1` objects from an ObjectManager snapshot.
pub async fn list_devices(conn: &zbus::Connection) -> Result<Vec<BluezDevice>> {
    let objects = managed_objects(conn).await?;
    let mut out = Vec::new();
    for (path, iface, props) in objects {
        if iface != "org.bluez.Device1" {
            continue;
        }
        out.push(BluezDevice {
            object_path: path,
            mac: prop_str(&props, "Address").unwrap_or_else(String::new),
            name: prop_str(&props, "Name").unwrap_or_else(String::new),
            alias: prop_str(&props, "Alias").unwrap_or_else(String::new),
            class_of_device: prop_u32(&props, "Class"),
            rssi: prop_i16(&props, "RSSI"),
            paired: prop_bool(&props, "Paired").unwrap_or(false),
            connected: prop_bool(&props, "Connected").unwrap_or(false),
            legacy_pairing: prop_bool(&props, "LegacyPairing"),
            uuids: prop_str_array(&props, "UUIDs"),
        });
    }
    Ok(out)
}

/// Open a system-bus connection (the only bus BlueZ lives on).
pub async fn connect_system_bus() -> Result<zbus::Connection> {
    match tokio::time::timeout(DBUS_CALL_TIMEOUT, zbus::Connection::system()).await {
        Ok(Ok(c)) => Ok(c),
        Ok(Err(e)) => Err(anyhow!("connecting to the system D-Bus: {e}")),
        Err(e) => Err(anyhow!(
            "connecting to the system D-Bus timed out after {}s: {e}",
            DBUS_CALL_TIMEOUT.as_secs()
        )),
    }
}

/// Start Classic discovery on the default adapter.
pub async fn start_discovery(conn: &zbus::Connection) -> Result<()> {
    let adapter = default_adapter_path(conn).await?;
    let proxy = zbus::Proxy::new(conn, BLUEZ_SERVICE, adapter, "org.bluez.Adapter1")
        .await
        .map_err(|e| anyhow!("Adapter1 proxy: {e}"))?;
    dbus_call(
        "StartDiscovery",
        DBUS_CALL_TIMEOUT,
        proxy.call("StartDiscovery", &()),
    )
    .await
}

/// Stop discovery on the default adapter (errors logged, not fatal).
pub async fn stop_discovery(conn: &zbus::Connection) {
    let adapter = match default_adapter_path(conn).await {
        Ok(a) => a,
        Err(e) => {
            tracing::debug!("no adapter for StopDiscovery: {e:#}");
            return;
        }
    };
    match zbus::Proxy::new(conn, BLUEZ_SERVICE, adapter, "org.bluez.Adapter1").await {
        Ok(proxy) => {
            if let Err(e) = dbus_call(
                "StopDiscovery",
                DBUS_CALL_TIMEOUT,
                proxy.call::<_, _, ()>("StopDiscovery", &()),
            )
            .await
            {
                tracing::debug!("StopDiscovery failed: {e:#}");
            }
        }
        Err(e) => tracing::debug!("Adapter1 proxy for StopDiscovery: {e:#}"),
    }
}

/// Sorted, de-duplicated `Adapter1` object paths from a snapshot.
///
/// The snapshot comes from hash maps, so its iteration order is
/// nondeterministic — picking "the first adapter seen" would silently
/// drive discovery/pairing on a different controller from run to run.
/// Sorting makes the operator's configured index (`setg adapter <n>`)
/// mean the same controller every time, matching
/// [`adapter_object_path`].
fn sorted_adapter_paths(
    objects: &[(
        String,
        String,
        std::collections::HashMap<String, OwnedValue>,
    )],
) -> Vec<String> {
    let mut paths: Vec<String> = objects
        .iter()
        .filter(|(_, iface, _)| iface == "org.bluez.Adapter1")
        .map(|(path, _, _)| path.clone())
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Pick the adapter at `idx` out of the sorted paths, with an actionable
/// error when there is none or the index is out of range.
fn select_adapter_path(paths: &[String], idx: usize) -> Result<String> {
    if paths.is_empty() {
        anyhow::bail!("no org.bluez.Adapter1 present — is a Classic controller available?");
    }
    paths
        .get(idx)
        .cloned()
        .ok_or_else(|| anyhow!("adapter index {idx} out of range — {} present", paths.len()))
}

/// Find the `Adapter1` object path selected by the operator
/// (`/org/bluez/hciX`, honouring `setg adapter <n>` over the sorted paths).
pub async fn default_adapter_path(conn: &zbus::Connection) -> Result<String> {
    let objects = managed_objects(conn).await?;
    let paths = sorted_adapter_paths(&objects);
    select_adapter_path(&paths, super::adapter::adapter_index_async().await)
}

/// The BlueZ object path of the adapter selected by the operator.
///
/// The index from `setg adapter <n>` is mapped onto the sorted `Adapter1`
/// object paths (`/org/bluez/hci0`, `/org/bluez/hci1`, …), so selecting adapter
/// 1 does not silently read adapter 0's address.
pub async fn adapter_object_path() -> Result<String> {
    let conn = connect_system_bus().await?;
    let objects = managed_objects(&conn).await?;
    let paths = sorted_adapter_paths(&objects);
    select_adapter_path(&paths, super::adapter::adapter_index_async().await)
}

/// Read a string property off a BlueZ `Adapter1` object.
///
/// Uses one ObjectManager snapshot rather than a per-property `Properties::Get`
/// round-trip, matching how the rest of this module reads BlueZ. Returns
/// `None` when the object or the property is absent, so a caller that only
/// wants an optional value (the Seeker's BR/EDR address) does not have to treat
/// "not published" as an error.
pub async fn adapter_property_string(path: &str, property: &str) -> Option<String> {
    let conn = match connect_system_bus().await {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("system bus for Adapter1.{property}: {e:#}");
            return None;
        }
    };
    match managed_objects(&conn).await {
        Ok(objects) => objects
            .into_iter()
            .find(|(p, iface, _)| p == path && iface == "org.bluez.Adapter1")
            .and_then(|(_, _, props)| prop_str(&props, property)),
        Err(e) => {
            tracing::debug!("ObjectManager for Adapter1.{property}: {e:#}");
            None
        }
    }
}

/// Pair with a device (blocks until the BlueZ agent finishes; a PIN/passkey
/// agent must be registered for legacy devices — see `creds/bluetooth/classic_pin`).
pub async fn pair(conn: &zbus::Connection, mac: &str) -> Result<()> {
    let path = device_path_for(conn, mac).await?;
    let proxy = zbus::Proxy::new(conn, BLUEZ_SERVICE, path, "org.bluez.Device1")
        .await
        .map_err(|e| anyhow!("Device1 proxy: {e}"))?;
    dbus_call(
        &format!("Pair {mac}"),
        DBUS_PAIR_TIMEOUT,
        proxy.call::<_, _, ()>("Pair", &()),
    )
    .await
}

/// Connect all profiles of a device.
pub async fn connect_device(conn: &zbus::Connection, mac: &str) -> Result<()> {
    let path = device_path_for(conn, mac).await?;
    let proxy = zbus::Proxy::new(conn, BLUEZ_SERVICE, path, "org.bluez.Device1")
        .await
        .map_err(|e| anyhow!("Device1 proxy: {e}"))?;
    dbus_call(
        &format!("Connect {mac}"),
        DBUS_CONNECT_TIMEOUT,
        proxy.call::<_, _, ()>("Connect", &()),
    )
    .await
}

/// A service record as BlueZ reports it through `Device1.GetServices`.
///
/// This is the kernel's own view of the peer's SDP database, so it is far
/// more complete than the framework's minimal SDP client (which only asks
/// for the service-class list and the protocol descriptor list, and whose
/// multi-PDU responses were historically truncated).
#[derive(Debug, Clone, Default)]
pub struct BluezService {
    pub uuid: String,
    pub primary: bool,
    pub classes: Vec<String>,
    pub profiles: Vec<String>,
}

/// Fetch the peer's full service list through BlueZ.
///
/// `Device1.GetServices` returns the record set the kernel already parsed
/// from the peer's SDP responses, so it costs one D-Bus call and no radio
/// time.
pub async fn get_services(conn: &zbus::Connection, mac: &str) -> Result<Vec<BluezService>> {
    let path = device_path_for(conn, mac).await?;
    let proxy = zbus::Proxy::new(conn, BLUEZ_SERVICE, path, "org.bluez.Device1")
        .await
        .map_err(|e| anyhow!("Device1 proxy: {e}"))?;
    let raw: zbus::zvariant::OwnedValue = dbus_call(
        &format!("GetServices {mac}"),
        DBUS_CALL_TIMEOUT,
        proxy.call("GetServices", &()),
    )
    .await?;
    // `GetServices` returns a JSON string.
    let text = <String as TryFrom<zbus::zvariant::OwnedValue>>::try_from(raw)
        .map_err(|e| anyhow!("GetServices {mac}: {e}"))?;
    parse_bluez_services(&text)
}

/// Parse the JSON that `Device1.GetServices` returns, with a real JSON
/// parser and full-input consumption.
///
/// The previous hand-rolled scanner split objects at the first `}` and
/// fields at the first quotes, so escaped characters, nested objects or a
/// truncated payload produced a partial `Ok` (or silently dropped records)
/// instead of an error. `serde_json::from_str` rejects truncated input and
/// trailing garbage, and handles escapes/nesting correctly.
fn parse_bluez_services(json: &str) -> Result<Vec<BluezService>> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| anyhow!("GetServices JSON parse: {e}"))?;
    let array = value
        .as_array()
        .ok_or_else(|| anyhow!("GetServices did not return an array"))?;
    let mut out = Vec::new();
    for (idx, entry) in array.iter().enumerate() {
        let object = entry
            .as_object()
            .ok_or_else(|| anyhow!("GetServices record {idx} is not a JSON object"))?;
        // A record without a UUID is not a service record; skip it rather
        // than pushing an empty identifier downstream.
        let Some(uuid_value) = object.get("UUID") else {
            continue;
        };
        let uuid = uuid_value
            .as_str()
            .ok_or_else(|| anyhow!("GetServices record {idx}: UUID is not a string"))?;
        if uuid.is_empty() {
            continue;
        }
        let primary = match object.get("Primary") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| anyhow!("GetServices record {idx}: Primary is not a boolean"))?,
            None => false,
        };
        out.push(BluezService {
            uuid: uuid.to_string(),
            primary,
            classes: json_string_values(object.get("Class"), idx, "Class")?,
            profiles: json_string_values(
                object.get("ProtocolDescriptorList"),
                idx,
                "ProtocolDescriptorList",
            )?,
        });
    }
    Ok(out)
}

/// Collect the strings in a BlueZ JSON field: a plain string, or every
/// string nested inside an array (descriptor lists nest protocol entries).
/// A field of any other shape is a malformed record, not an empty list.
fn json_string_values(
    value: Option<&serde_json::Value>,
    idx: usize,
    key: &str,
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    match value {
        None => Ok(out),
        Some(v) => {
            collect_json_strings(v, &mut out)
                .map_err(|shape| anyhow!("GetServices record {idx}: {key} {shape}"))?;
            Ok(out)
        }
    }
}

fn collect_json_strings(
    value: &serde_json::Value,
    out: &mut Vec<String>,
) -> std::result::Result<(), &'static str> {
    match value {
        serde_json::Value::String(s) => {
            out.push(s.clone());
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_strings(item, out)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            // BlueZ protocol-descriptor entries are objects
            // (`{"UUID": "...", "ProfileSpecificParameters": [...]}`): the
            // profile identity is the UUID value; other keys are parameters,
            // not profiles.
            match map.get("UUID") {
                Some(serde_json::Value::String(uuid)) => {
                    out.push(uuid.clone());
                    Ok(())
                }
                _ => Err("is an object without a string UUID"),
            }
        }
        _ => Err("is not a string or array of strings"),
    }
}

/// Connect a single profile of a device.
///
/// `Device1.ConnectProfile` lets the operator pick the profile rather than
/// connecting everything, which is what a probe that must not disturb an
/// existing connection needs.
pub async fn connect_profile(conn: &zbus::Connection, mac: &str, profile: &str) -> Result<()> {
    let path = device_path_for(conn, mac).await?;
    let proxy = zbus::Proxy::new(conn, BLUEZ_SERVICE, path, "org.bluez.Device1")
        .await
        .map_err(|e| anyhow!("Device1 proxy: {e}"))?;
    dbus_call(
        &format!("ConnectProfile {profile} on {mac}"),
        DBUS_CONNECT_TIMEOUT,
        proxy.call::<_, _, ()>("ConnectProfile", &profile),
    )
    .await
}

/// Remove pairing/bonding info for a device.
pub async fn remove_device(conn: &zbus::Connection, mac: &str) -> Result<()> {
    let path = device_path_for(conn, mac).await?;
    let parent = path
        .rsplit_once('/')
        .map(|(p, _)| p.to_string())
        .filter(|p| !p.is_empty())
        .ok_or_else(|| anyhow!("malformed device path {path}"))?;
    let adapter = zbus::Proxy::new(conn, BLUEZ_SERVICE, parent, "org.bluez.Adapter1")
        .await
        .map_err(|e| anyhow!("Adapter1 proxy: {e}"))?;
    let object_path = zbus::zvariant::ObjectPath::try_from(path.clone())
        .map_err(|e| anyhow!("RemoveDevice {mac}: bad object path {path}: {e}"))?;
    dbus_call(
        &format!("RemoveDevice {mac}"),
        DBUS_CALL_TIMEOUT,
        adapter.call("RemoveDevice", &object_path),
    )
    .await
}

/// Resolve (or scan for) the BlueZ object path of a device by MAC.
pub async fn device_path_for(conn: &zbus::Connection, mac: &str) -> Result<String> {
    let want = mac.to_ascii_uppercase().replace('-', ":");
    let devices = list_devices(conn).await?;
    if let Some(d) = devices.iter().find(|d| d.mac.eq_ignore_ascii_case(&want)) {
        return Ok(d.object_path.clone());
    }
    // Not known yet: start discovery briefly and re-snapshot.
    let discovery_started = match start_discovery(conn).await {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!("device_path_for: StartDiscovery for {mac} failed: {e:#}");
            false
        }
    };
    if discovery_started {
        tokio::time::sleep(Duration::from_secs(6)).await;
        match list_devices(conn).await {
            Ok(devices) => {
                if let Some(d) = devices.iter().find(|d| d.mac.eq_ignore_ascii_case(&want)) {
                    let p = d.object_path.clone();
                    stop_discovery(conn).await;
                    return Ok(p);
                }
            }
            Err(e) => tracing::debug!("device_path_for: re-snapshot after discovery failed: {e:#}"),
        }
        stop_discovery(conn).await;
    }
    Err(anyhow!(
        "device {mac} unknown to BlueZ — run a discovery first or pair manually once"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bluez_constants() {
        assert_eq!(BLUEZ_SERVICE, "org.bluez"); // audit-allow: test
        assert_eq!(OBJECT_MANAGER_PATH, "/"); // audit-allow: test
    }

    #[test]
    fn bluez_service_list_is_parsed() {
        let json = r#"[
            {"UUID":"00001101-0000-1000-8000-00805f9b34fb","Primary":true,
             "Class":["00001101-0000-1000-8000-00805f9b34fb"]},
            {"UUID":"0000110e-0000-1000-8000-00805f9b34fb","Primary":false,
             "Class":["0000110e-0000-1000-8000-00805f9b34fb"]}
        ]"#;
        let services = parse_bluez_services(json).expect("should parse"); // audit-allow: test
        assert_eq!(services.len(), 2); // audit-allow: test
        assert!(services[0].primary); // audit-allow: test
        assert!(!services[1].primary); // audit-allow: test
        assert!(services[0].uuid.starts_with("00001101")); // audit-allow: test
        assert_eq!(services[0].classes.len(), 1); // audit-allow: test
    }

    #[test]
    fn bluez_service_list_rejects_non_arrays() {
        assert!(parse_bluez_services("{}").is_err()); // audit-allow: test
        assert!(parse_bluez_services("null").is_err()); // audit-allow: test
    }

    #[test]
    fn bluez_service_list_rejects_truncated_and_trailing_garbage() {
        // Truncated mid-object: the old first-`}` scanner returned a
        // partial Ok here; a real parser must error.
        assert!(parse_bluez_services(r#"[{"UUID":"00001101"#).is_err()); // audit-allow: test
        // Trailing garbage after a complete document must not be ignored.
        assert!(parse_bluez_services(r#"[{"UUID":"x"}] trailing"#).is_err()); // audit-allow: test
        assert!(parse_bluez_services(r#"[{"UUID":"x"},]"#).is_err()); // audit-allow: test
    }

    #[test]
    fn bluez_service_list_handles_escapes_nesting_and_nested_descriptors() {
        // An escaped quote/brace inside a string, a nested object carrying a
        // decoy UUID, and a nested ProtocolDescriptorList.
        let json = r#"[
            {"UUID":"00001101-0000-1000-8000-00805f9b34fb","Primary":true,
             "Name":"weird \"} name {\"",
             "Extra":{"UUID":"decoy-not-a-service"},
             "Class":["00001101-0000-1000-8000-00805f9b34fb"],
             "ProtocolDescriptorList":[[{"UUID":"00001001-0000-1000-8000-00805f9b34fb"}]]}
        ]"#;
        let services = parse_bluez_services(json).expect("should parse"); // audit-allow: test
        assert_eq!(services.len(), 1); // audit-allow: test
        assert!(services[0].uuid.starts_with("00001101")); // audit-allow: test
        assert_eq!(services[0].profiles.len(), 1); // audit-allow: test
        assert!(services[0].profiles[0].starts_with("00001001")); // audit-allow: test
    }

    fn adapter_obj(
        path: &str,
    ) -> (
        String,
        String,
        std::collections::HashMap<String, OwnedValue>,
    ) {
        (
            path.to_string(),
            "org.bluez.Adapter1".to_string(),
            std::collections::HashMap::new(),
        )
    }

    #[test]
    fn adapter_selection_is_deterministic_and_honours_index() {
        // Deliberately unsorted input, as a HashMap snapshot would yield.
        let objects = vec![
            adapter_obj("/org/bluez/hci2"),
            adapter_obj("/org/bluez/hci0"),
            adapter_obj("/org/bluez/hci1"),
            adapter_obj("/org/bluez/hci1"),
            (
                "/org/bluez/hci0/dev_X".to_string(),
                "org.bluez.Device1".to_string(),
                std::collections::HashMap::new(),
            ),
        ];
        let paths = sorted_adapter_paths(&objects);
        let expected = vec![
            "/org/bluez/hci0".to_string(),
            "/org/bluez/hci1".to_string(),
            "/org/bluez/hci2".to_string(),
        ];
        assert_eq!(paths, expected); // audit-allow: test
        let idx0 = select_adapter_path(&paths, 0).expect("idx0"); // audit-allow: test
        assert_eq!(idx0, "/org/bluez/hci0"); // audit-allow: test
        let idx2 = select_adapter_path(&paths, 2).expect("idx2"); // audit-allow: test
        assert_eq!(idx2, "/org/bluez/hci2"); // audit-allow: test
        assert!(select_adapter_path(&paths, 3).is_err()); // audit-allow: test
        assert!(select_adapter_path(&[], 0).is_err()); // audit-allow: test
    }
}
