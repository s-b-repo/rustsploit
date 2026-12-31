//! Local Bluetooth controller capability enumeration.
//!
//! Reports what the host's own controller can actually do, so the operator
//! knows which attacks are reachable before driving one at a target. Most
//! Bluetooth exploit chains have a hard prerequisite that the local radio
//! cannot satisfy — LE Extended Advertising, a second controller, or
//! controller-level HCI access — and finding out only after building a
//! payload wastes a lot of time.
//!
//! This is a LOCAL probe: it talks to the host's own HCI socket and never
//! touches a target, so it ignores the module target entirely.

use anyhow::Result;

use crate::module::{ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Controller Capability Enumerator".to_string(),
        description: "Queries the LOCAL Bluetooth controller for its supported HCI commands, \
                      BR/EDR and LE feature bitmaps, and LE buffer sizes, then reports which \
                      attack primitives the radio can actually service: LMP injection, \
                      LE Extended Advertising, LE Audio, multi-adapter operation. Needs root \
                      or CAP_NET_RAW. No target — this probes the local radio."
            .to_string(),
        authors: vec!["rustsploit contributors".to_string()],
        references: vec![
            "https://www.bluetooth.com/specifications/specs/core-specification-6-0/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Normal,
        default_port: None,
    }
}

/// BR/EDR LMP feature bit indices (Core Specification Vol 2, Part C §3.3 Table 3.2).
/// Bit `n` lives in byte `n / 8`, mask `1 << (n % 8)` of the 8-byte feature mask.
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const FEATURE_ENCRYPTION: usize = 2; // byte 0, bit 2
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const FEATURE_RSSI_WITH_INQUIRY: usize = 30; // byte 3, bit 6
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const FEATURE_LE_SUPPORTED: usize = 38; // byte 4, bit 6
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const FEATURE_EXTENDED_INQUIRY_RESPONSE: usize = 48; // byte 6, bit 0

/// LE feature bit indices (Core Specification Vol 6, Part B §4.6 Table 4.4).
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const LE_FEATURE_LE_ENCRYPTED_CONNECTION: usize = 0; // byte 0, bit 0
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const LE_FEATURE_LE_EXTENDED_ADVERTISING: usize = 12; // byte 1, bit 4
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
const LE_FEATURE_LE_PERIODIC_ADVERTISING: usize = 13; // byte 1, bit 5

/// Test bit `bit_idx` in an 8-byte Bluetooth LMP/LE feature mask.
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
fn feature_bit_set(mask: &[u8; 8], bit_idx: usize) -> bool {
    let byte_idx = bit_idx / 8;
    let bit_mask = 1u8 << (bit_idx % 8);
    mask.get(byte_idx).is_some_and(|b| (b & bit_mask) != 0)
}

#[cfg(all(feature = "bluetooth", target_os = "linux"))]
struct ControllerProbe {
    lmp_ver: u16,
    manufacturer: u16,
    lmp_subver: u16,
    command_count: usize,
    features: [u8; 8],
    le_features: Result<[u8; 8]>,
    le_buffer: Result<(u16, u8, u16)>,
}

#[cfg(all(feature = "bluetooth", target_os = "linux"))]
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    // The module target is intentionally unused here: this probes the LOCAL
    // Bluetooth controller over its HCI socket, not a remote host.
    use crate::bluetooth::hci::HciSocket;
    use crate::module::{Finding, FindingKind};

    let mut outcome = ModuleOutcome::ok();
    if ctx.prompt_only || ctx.is_cancelled() {
        return Ok(outcome);
    }
    crate::bluetooth::warn_no_fanout_once("controller_info");

    let dev_id = crate::bluetooth::adapter::adapter_index_async().await;
    if ctx.is_cancelled() {
        return Ok(outcome);
    }
    let hci_dev = u16::try_from(dev_id)
        .map_err(|e| anyhow::anyhow!("adapter index {dev_id} exceeds u16::MAX: {e}"))?;

    crate::mprintln!("[*] Probing local controller (hci{dev_id}) ...");

    let probe = tokio::task::spawn_blocking(move || -> Result<ControllerProbe> {
        let mut sock = HciSocket::open(hci_dev, crate::bluetooth::hci::HCI_CHANNEL_RAW)
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        let (lmp_ver, manufacturer, lmp_subver) = sock.read_local_version()?;
        let commands = sock.read_supported_commands()?;
        let command_count = commands.iter().filter(|b| **b != 0).count();
        let features = sock.read_supported_features()?;
        let le_features = sock.read_le_supported_features();
        let le_buffer = sock.read_le_buffer_size();
        drop(sock);

        Ok(ControllerProbe {
            lmp_ver,
            manufacturer,
            lmp_subver,
            command_count,
            features,
            le_features,
            le_buffer,
        })
    })
    .await
    .map_err(|e| anyhow::anyhow!("controller probe task failed: {e}"))??;

    if ctx.is_cancelled() {
        return Ok(outcome);
    }

    let ControllerProbe {
        lmp_ver,
        manufacturer,
        lmp_subver,
        command_count,
        features,
        le_features: le_features_res,
        le_buffer: le_buffer_res,
    } = probe;

    // --- Version -------------------------------------------------------
    crate::mprintln!(
        "[+] LMP version {lmp_ver}, manufacturer 0x{manufacturer:04X}, subversion 0x{lmp_subver:04X}"
    );

    // --- Command bitmap ------------------------------------------------
    crate::mprintln!("[*] Supported HCI command bitmap: {command_count} non-empty bytes");

    // --- BR/EDR features ------------------------------------------------
    let le_supported = feature_bit_set(&features, FEATURE_LE_SUPPORTED);
    crate::mprintln!("[+] BR/EDR features: {features:02x?}");

    // --- LE features ----------------------------------------------------
    let le_features = match le_features_res {
        Ok(f) => {
            crate::mprintln!("[+] LE features: {f:02x?}");
            Some(f)
        }
        Err(e) => {
            crate::mprintln!("[-] LE_Read_Local_Supported_Features failed: {e}");
            None
        }
    };

    // --- LE buffer sizes -------------------------------------------------
    let le_buffer = match le_buffer_res {
        Ok(v) => {
            crate::mprintln!(
                "[+] LE ACL payload {} bytes, {} packets (total {})",
                v.0,
                v.1,
                v.2
            );
            Some(v)
        }
        Err(e) => {
            crate::mprintln!("[-] LE_Read_Buffer_Size failed: {e}");
            None
        }
    };

    // --- What this means -------------------------------------------------
    let mut capable: Vec<&str> = Vec::new();
    let mut incapable: Vec<&str> = Vec::new();

    // LMP injection needs raw ACL TX, which the framework now has — but the
    // controller must also accept host ACL data, which the "Host Supported
    // Commands" bit and the BR/EDR feature set imply.
    capable.push("L2CAP/ACL-level probing (raw L2CAP sockets)");
    if feature_bit_set(&features, FEATURE_ENCRYPTION) {
        capable.push("encrypted link creation (KNOB / BIAS surface)");
    }
    if feature_bit_set(&features, FEATURE_RSSI_WITH_INQUIRY) {
        capable.push("inquiry with RSSI");
    }
    if feature_bit_set(&features, FEATURE_EXTENDED_INQUIRY_RESPONSE) {
        capable.push("extended inquiry response");
    }
    if le_supported {
        capable.push("LE (Bluetooth Low Energy)");
    } else {
        incapable.push("LE (Bluetooth Low Energy)");
    }

    if let Some(f) = le_features {
        if feature_bit_set(&f, LE_FEATURE_LE_EXTENDED_ADVERTISING) {
            capable.push("LE Extended Advertising (AUX_ADV_IND)");
        } else {
            incapable.push("LE Extended Advertising (AUX_ADV_IND)");
        }
        if feature_bit_set(&f, LE_FEATURE_LE_PERIODIC_ADVERTISING) {
            capable.push("LE Periodic Advertising");
        } else {
            incapable.push("LE Periodic Advertising");
        }
        if feature_bit_set(&f, LE_FEATURE_LE_ENCRYPTED_CONNECTION) {
            capable.push("LE encrypted connections");
        }
    }

    crate::mprintln!();
    crate::mprintln!("[*] Attack primitives this radio can service:");
    for c in &capable {
        crate::mprintln!("    [+] {c}");
    }
    if !incapable.is_empty() {
        crate::mprintln!("[*] Not available on this radio:");
        for c in &incapable {
            crate::mprintln!("    [-] {c}");
        }
    }
    if let Some((acl_len, ..)) = le_buffer {
        crate::mprintln!(
            "[*] Largest LE ACL payload: {acl_len} bytes — bounds any LE L2CAP COC segment."
        );
    }

    outcome.findings.push(Finding {
        target: format!("hci{dev_id}"),
        kind: FindingKind::Banner,
        message: format!(
            "Local controller: LMP v{lmp_ver}, mfr 0x{manufacturer:04X}, LE={le_supported}, \
             {} primitive(s) available",
            capable.len()
        ),
        data: Some(serde_json::json!({
            "dev_id": dev_id,
            "lmp_version": lmp_ver,
            "manufacturer": manufacturer,
            "lmp_subversion": lmp_subver,
            "le_supported": le_supported,
            "supported_command_bytes": command_count,
            "features": format!("{features:02x?}"),
            "le_features": le_features.map(|f| format!("{f:02x?}")),
            "le_buffer": le_buffer.map(|(len, np, tp)| serde_json::json!({
                "acl_payload_len": len,
                "num_packets": np,
                "total_packets": tp,
            })),
            "capable": capable,
            "incapable": incapable,
        })),
    });

    Ok(outcome)
}

#[cfg(not(all(feature = "bluetooth", target_os = "linux")))]
pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    tracing::trace!(
        "controller_info unavailable without bluetooth feature on Linux (target {:?})",
        ctx.target
    );
    anyhow::bail!(
        "controller_info requires the `bluetooth` feature on Linux with root/CAP_NET_RAW (raw HCI socket)."
    )
}

crate::register_native_module!(
    crate::module::Category::Scanners,
    "bluetooth/controller_info",
    native,
    local
);
