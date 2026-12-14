//! Shared Bluetooth core for rustsploit.
//!
//! Every Bluetooth module (BLE and Classic) is built on this layer:
//!
//! - [`adapter`] — local radio enumeration / selection / power.
//! - [`discovery`] — unified BLE advert capture + classification (Fast Pair,
//!   Find My, iBeacon/Eddystone, Mesh Proxy, HID-over-GATT) and Classic
//!   inquiry through BlueZ.
//! - [`gatt_client`] — btleplug GATT plumbing (connect/retry/read/write/notify).
//! - [`fastpair`] — Google Fast Pair protocol + crypto + model database.
//! - [`classic`] — BR/EDR device discovery, pairing and transport via BlueZ D-Bus.
//! - [`hci`] — raw HCI sockets: inquiry, connection setup, encryption-key-size,
//!   plus the `L2capChannel` used by every higher codec below.
//! - [`sdp`] — minimal SDP ServiceSearchAttribute client over L2CAP PSM 1.
//! - [`lmp`] — LMP/L2CAP packet codecs (pure, offline-testable).
//! - [`ll`] — BLE link-layer packet codecs (pure, offline-testable).
//! - [`inventory`] — persistent device store under `~/.rustsploit/`.
//! - [`matrix`] — device-class → attack-path matrix used by `blueforge`.
//!
//! Protocol-stack codecs used by exploit modules:
//!
//! - [`rfcomm`] — RFCOMM 1.2 (ETS 300 916) UIH frame codec + async session.
//! - [`obex`] — OBEX 1.5 client over RFCOMM.
//! - [`bnep`] — BNEP 1.0 codec (used by BlueBorne-class exploits).
//! - [`avdtp`] — AVDTP 1.3 signaling + SBC codec catalog.
//! - [`hfp`] — Hands-Free Profile AT-command client over RFCOMM.
//! - [`smp`] — BLE Security Manager PDU codec + LE SC confirmation helpers
//!   (`smp_c1`, `f6`, `g2`, `h6`, `h7` — the spec defines no `c2`).
//! - [`findmy`] — Apple Find My offline-finder advertisement builder.
//! - [`airoha`] — Airoha / MediaTek vendor HCI command helpers
//!   (CVE-2024-47875 / CVE-2024-21743 surface).
//!
//! Everything here is feature-gated behind `bluetooth` (btleplug). Classic and
//! HCI paths additionally require Linux (AF_BLUETOOTH) and root/CAP_NET_RAW.

#[cfg(feature = "bluetooth")]
pub mod adapter;
#[cfg(feature = "bluetooth")]
pub mod airoha;
#[cfg(feature = "bluetooth")]
pub mod att;
#[cfg(feature = "bluetooth")]
pub mod avdtp;
#[cfg(feature = "bluetooth")]
pub mod bnep;
#[cfg(feature = "bluetooth")]
pub mod btsnoop;
#[cfg(feature = "bluetooth")]
pub mod classic;
#[cfg(feature = "bluetooth")]
pub mod chain;
#[cfg(feature = "bluetooth")]
pub mod crypto_extra;
#[cfg(feature = "bluetooth")]
pub mod discovery;
#[cfg(feature = "bluetooth")]
pub mod fastpair;
#[cfg(feature = "bluetooth")]
pub mod findmy;
#[cfg(feature = "bluetooth")]
pub mod fingerprint;
#[cfg(feature = "bluetooth")]
pub mod gatt_client;
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
pub mod hci;
#[cfg(feature = "bluetooth")]
pub mod hfp;
#[cfg(feature = "bluetooth")]
pub mod hidp;
#[cfg(feature = "bluetooth")]
pub mod inventory;
#[cfg(feature = "bluetooth")]
pub mod l2cap_ertm;
#[cfg(feature = "bluetooth")]
pub mod ll;
#[cfg(feature = "bluetooth")]
pub mod lmp;
#[cfg(feature = "bluetooth")]
pub mod matrix;
#[cfg(feature = "bluetooth")]
pub mod obex;
#[cfg(feature = "bluetooth")]
pub mod rfcomm;
#[cfg(all(feature = "bluetooth", target_os = "linux"))]
pub mod sdp;
#[cfg(feature = "bluetooth")]
pub mod smp;

#[cfg(feature = "bluetooth")]
use anyhow::Result;

/// A Bluetooth device observed during discovery (either transport).
#[cfg(feature = "bluetooth")]
#[derive(Debug, Clone, Default)]
pub struct BtDevice {
    /// `AA:BB:CC:DD:EE:FF`.
    pub mac: String,
    pub name: String,
    /// Last seen RSSI, dBm.
    pub rssi: Option<i16>,
    /// BR/EDR + BLE: device came from a Classic inquiry.
    pub classic: bool,
    /// BLE: came from an advert scan.
    pub le: bool,
    /// 24-bit Class of Device (Classic) if known.
    pub class_of_device: Option<u32>,
    /// Fast Pair model ID if the advert carried one.
    pub fastpair_model_id: Option<u32>,
    /// The advert carried service data under a Google Fast Pair service UUID
    /// (`0xFE2C` or `0xFCF1`).
    ///
    /// This is weaker than a model ID: the payload under the second UUID is
    /// not the canonical Fast Pair shape, so the device is known to belong to
    /// the Fast Pair ecosystem but its model ID stays unknown.
    pub fastpair_service: bool,
    /// Advertising state relative to Fast Pair pairing mode.
    pub fastpair_pairing_mode: bool,
    pub fastpair_steady_state: bool,
    /// Advertised 128-bit service UUIDs (BLE) or SDP UUIDs (Classic).
    pub uuids: Vec<String>,
    /// Manufacturer-specific data, keyed by company ID.
    pub manufacturer_data: Vec<(u16, Vec<u8>)>,
    /// Advertised service data, keyed by the service UUID it was carried under.
    ///
    /// Fast Pair (`0xFE2C`) and Bluetooth Mesh beacons (`0x1828`) live here,
    /// not in `manufacturer_data` — the AD structure is *Service Data*
    /// (type `0x16`), so a manufacturer-data-only search never sees them.
    pub service_data: Vec<(uuid::Uuid, Vec<u8>)>,
}

/// The 96-bit tail every Bluetooth SIG 16-bit UUID expands into:
/// `0000xxxx-0000-1000-8000-00805f9b34fb`.
const BT_BASE_UUID_LOW96: u128 = 0x0000_1000_8000_0080_5f9b_34fb;

/// Mask that keeps the low 96 bits of a 128-bit UUID.
const UUID_LOW96_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF;

/// Normalise a service UUID to its 16-bit Bluetooth SIG short form.
///
/// BlueZ publishes `Device1.UUIDs` in the full 128-bit form
/// (`00001812-0000-1000-8000-00805f9b34fb`), while SDP records, operator input
/// and the GATT world use the bare 16-bit form (`1812`). Comparing the two
/// with a string-prefix match silently missed every bare form, so the
/// `obex-paired` and `handsfree` classifications could never fire from a
/// Classic scan. Both forms now collapse to the same `u16`.
///
/// Returns `None` for a 128-bit UUID outside the Bluetooth base range (a
/// vendor-specific UUID carries no short form).
#[cfg(feature = "bluetooth")]
pub fn uuid_short(s: &str) -> Option<u16> {
    let trimmed = s.trim();
    if trimmed.len() == 4 {
        return u16::from_str_radix(trimmed, 16).ok();
    }
    let parsed = uuid::Uuid::parse_str(trimmed).ok()?;
    let value = parsed.as_u128();
    // Keep the low 96 bits (the Bluetooth base UUID) and compare them with
    // the base; the top 32 bits carry the 16-bit short form.
    if value & UUID_LOW96_MASK != BT_BASE_UUID_LOW96 {
        return None;
    }
    u16::try_from(value >> 96).ok()
}

#[cfg(feature = "bluetooth")]
impl BtDevice {
    /// Human-readable transport string.
    pub fn transport(&self) -> &'static str {
        match (self.classic, self.le) {
            (true, true) => "BR/EDR+BLE",
            (true, false) => "BR/EDR",
            (false, true) => "BLE",
            (false, false) => "?",
        }
    }

    /// Coarse device class from the 24-bit Class of Device
    /// (major service class bits, Bluetooth Assigned Numbers).
    pub fn device_class(&self) -> Option<&'static str> {
        let cod = self.class_of_device?;
        let major = (cod >> 8) & 0x1F;
        Some(match major {
            0x01 => "computer",
            0x02 => "phone",
            0x03 => "lan/network-access",
            0x04 => "audio/video",
            0x05 => "peripheral (HID)",
            0x06 => "imaging",
            0x07 => "wearable",
            0x08 => "toy",
            0x09 => "health",
            0x1F => "uncategorized",
            _ => "unknown",
        })
    }

    /// Classification hints used by the attack matrix.
    pub fn classes(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        // Collapse every advertised UUID to its 16-bit short form so the
        // BlueZ 128-bit form and the bare form match the same entries.
        let shorts: Vec<u16> = self.uuids.iter().filter_map(|u| uuid_short(u)).collect();
        let has = |short: u16| shorts.contains(&short);

        // A steady-state Fast Pair provider carries an account-key filter and
        // NO model ID — that is exactly the prime WhisperPair target, so the
        // tag must not depend on the model ID being present. The same holds
        // for a device that only advertises the second Google Fast Pair
        // service UUID (`0xFCF1`): its model ID is unknown, but it is still a
        // Fast Pair provider and the WhisperPair chain applies to it.
        // Any evidence of the Fast Pair protocol — a model ID, an account-key
        // filter, the service itself, or pairing mode — makes the device a Fast
        // Pair provider. A device caught in pairing mode is exactly what the
        // Key-Based Pairing exploit targets, so it must not be dropped.
        if self.fastpair_model_id.is_some()
            || self.fastpair_steady_state
            || self.fastpair_service
            || self.fastpair_pairing_mode
        {
            out.push("fastpair");
        }
        // HID-over-GATT (0x1812) or the BR/EDR HID profile (0x1124).
        if has(0x1812) || has(0x1124) {
            out.push("hid");
        }
        // Generic Access — the device exposes a GATT server.
        if has(0x1800) {
            out.push("gatt-server");
        }
        // Mesh Proxy (0x1828) and Mesh Provisioning (0x1827). The two are
        // distinct SIG assignments; the proxy UUID is the one a node
        // advertises, provisioning is the one an unprovisioned node exposes.
        if has(0x1828) || has(0x1827) {
            out.push("mesh");
        }
        if self
            .uuids
            .iter()
            .any(|u| u.to_ascii_lowercase().starts_with("apple-findmy"))
        {
            out.push("findmy-target");
        }
        // A2DP: the source/sink role is a *profile* role, not a device class.
        // 0x110B is an Audio Sink (headphones/speaker — the AVDTP hijack
        // target); 0x110A is an Audio Source (phone). The CoD only says
        // "audio/video", so it can no longer pick the role on its own.
        if has(0x110B) {
            out.push("a2dp-sink");
        }
        if has(0x110A) || has(0x110B) || has(0x110D) {
            out.push("a2dp");
        }
        if let Some(c) = self.device_class() {
            match c {
                "audio/video" => out.push("a2dp"),
                "peripheral (HID)" => out.push("hid"),
                "phone" | "computer" => out.push("classic-computing"),
                _ => {}
            }
        }
        if self.classic {
            out.push("classic");
            // OBEX-reachable: Object Push (0x1105), File Transfer (0x1106),
            // Synchronisation (0x1104) and the Phonebook Access profiles
            // (0x112E PCE / 0x112F PSE / 0x1130 PBAP). The actual probe lives
            // in `bluebug_obex` / `bluesnarf_obex`.
            if [0x1104u16, 0x1105, 0x1106, 0x112E, 0x112F, 0x1130]
                .iter()
                .any(|u| has(*u))
            {
                out.push("obex-paired");
            }
            // Hands-Free (0x111E HF / 0x111F AG) and Headset (0x1108 HS /
            // 0x1112 AG) profiles. 0x1203 is *Generic Audio* and was wrongly
            // treated as hands-free.
            if [0x111Eu16, 0x111F, 0x1108, 0x1112].iter().any(|u| has(*u)) {
                out.push("handsfree");
            }
            // BNEP (service UUID 0x000F) or a Personal Area Networking
            // profile — the transport BlueBorne rides on.
            if has(0x000F) || has(0x1115) || has(0x1116) || has(0x1117) {
                out.push("classic-bnep-reachable");
            }
        }
        if self.le {
            out.push("le");
            // A *pairing-mode* advert is what the SMP probe keys on. Fast Pair
            // steady state is deliberately excluded: those devices are
            // advertising precisely in order NOT to be paired with, so the
            // pairing-mode tag was wrong for them — and it produced a false
            // positive on every Fast Pair headset/speaker in range.
            if self.fastpair_pairing_mode {
                out.push("le-pairing-mode-observed");
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Turn a low-level adapter-enumeration failure into an actionable one.
///
/// btleplug reports a stopped BlueZ as `Unit dbus-org.bluez.service not
/// found`, which tells the operator nothing about what to do next — and it is
/// the single most common reason a scan finds nothing on a fresh box.
///
/// The caller supplies the context ("listing Bluetooth adapters failed: …"),
/// so only the remedy is added here.
#[cfg(feature = "bluetooth")]
pub(crate) fn adapter_error(e: anyhow::Error) -> anyhow::Error {
    let msg = e.to_string();
    if msg.contains("dbus-org.bluez.service") || msg.contains("org.bluez") {
        anyhow::anyhow!(
            "{msg} — the BlueZ service is not reachable. Start it with \
             'sudo systemctl enable --now bluetooth' and make sure no other tool holds the \
             controller, then retry."
        )
    } else {
        e
    }
}

/// Parse `AA:BB:CC:DD:EE:FF` (also `-` separated) into 6 bytes.
#[cfg(feature = "bluetooth")]
pub fn parse_mac(s: &str) -> Result<[u8; 6]> {
    crate::utils::mac::parse_mac(s)
}

/// Format 6 bytes as `AA:BB:CC:DD:EE:FF`.
#[cfg(feature = "bluetooth")]
pub fn mac_to_string(bytes: &[u8; 6]) -> String {
    crate::utils::mac::mac_to_string(bytes)
}

/// Loosely validate a Bluetooth MAC (`AA:BB:CC:DD:EE:FF`, also `-` separated).
///
/// Delegates to [`crate::utils::mac::is_mac_addr`] so the framework and the
/// radio modules agree on what a device address looks like — the framework
/// has to recognise one even in a build without Bluetooth support.
#[cfg(feature = "bluetooth")]
pub fn is_mac_addr(s: &str) -> bool {
    crate::utils::mac::is_mac_addr(s)
}

#[cfg(feature = "bluetooth")]
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Unified target-MAC resolution for radio modules: a MAC-shaped `ctx.target`
/// beats the `target_mac` global. `None` = operate on whatever is in range.
#[cfg(feature = "bluetooth")]
pub(crate) fn resolve_target_mac(ctx: &crate::module::ModuleCtx) -> Option<String> {
    ctx.target
        .as_single()
        .map(str::trim)
        .filter(|s| is_mac_addr(s))
        .map(str::to_string)
        .or_else(|| {
            crate::tenant::resolve()
                .global_options()
                .try_get("target_mac")
                .map(|s| s.trim().to_string())
                .filter(|s| is_mac_addr(s))
        })
}

/// Common banner helper for Bluetooth interactive modules.
#[cfg(feature = "bluetooth")]
pub(crate) fn banner(title: &str, subtitle: &str) {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔═══════════════════════════════════════════════════════════╗"
    );
    crate::mprintln!("║   {title}");
    crate::mprintln!("║   {subtitle}");
    crate::mprintln!(
        "{}",
        "╚═══════════════════════════════════════════════════════════╝"
    );
}

/// Refuse scheduler fan-out for radio modules — the local Bluetooth radio is
/// not a per-host resource. Prints guidance at most once per process.
///
/// The framework already refuses to fan a radio module out (the scheduler
/// rejects a mass target for a `TargetKind::Radio` module), so this is the
/// belt-and-braces net for a path that bypasses it. It stays **quiet** on a
/// normal, correctly targeted run: the warning used to print on every single
/// radio-module invocation, which trained operators to ignore it.
#[cfg(feature = "bluetooth")]
pub(crate) fn warn_no_fanout_once(module: &str) {
    if !crate::utils::is_batch_mode() {
        return;
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !WARNED.swap(true, Ordering::Relaxed) {
        crate::meprintln!(
            "[!] {module} drives the LOCAL Bluetooth radio and does not fan out per network host — \
             the per-host copy of this run is a no-op."
        );
    }
}

#[cfg(all(test, feature = "bluetooth"))]
mod tests {
    use super::*;

    #[test]
    fn mac_roundtrip() {
        let m = "AA:BB:CC:DD:EE:FF";
        assert!(is_mac_addr(m)); // audit-allow: test
        assert_eq!(mac_to_string(&parse_mac(m).expect("parse")), m); // audit-allow: test
        assert!(is_mac_addr("AA-BB-CC-DD-EE-FF")); // audit-allow: test
        assert!(!is_mac_addr("AA:BB:CC")); // audit-allow: test
        assert!(!is_mac_addr("AA:BB:CC:DD:EE:GG")); // audit-allow: test
    }

    /// BlueZ publishes the full 128-bit form; the bare 16-bit form must
    /// collapse to the same value or every classification silently misses.
    #[test]
    fn uuid_short_normalises_both_forms() {
        assert_eq!(uuid_short("1812"), Some(0x1812)); // audit-allow: test
        assert_eq!( // audit-allow: test
            uuid_short("00001812-0000-1000-8000-00805f9b34fb"),
            Some(0x1812)
        );
        assert_eq!( // audit-allow: test
            uuid_short("0000fe2c-0000-1000-8000-00805f9b34fb"),
            Some(0xFE2C)
        ); // audit-allow: test
        // A vendor UUID outside the Bluetooth base range has no short form.
        assert_eq!(uuid_short("005eb7ca-4252-0301-0100-2cf875b73dbf"), None); // audit-allow: test
        assert_eq!(uuid_short("not-a-uuid"), None); // audit-allow: test
        assert_eq!(uuid_short(""), None); // audit-allow: test
    }

    /// A Classic device's UUIDs come from BlueZ in the 128-bit form; the
    /// `obex-paired` and `handsfree` tags used to be unreachable because the
    /// prefix match only understood the bare form.
    #[test]
    fn classic_profile_tags_match_bluez_uuid_form() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            uuids: vec![
                "00001105-0000-1000-8000-00805f9b34fb".into(), // OBEX Object Push
                "0000111e-0000-1000-8000-00805f9b34fb".into(), // Hands-Free
            ],
            ..Default::default()
        };
        let classes = dev.classes();
        assert!(classes.contains(&"obex-paired"), "classes: {classes:?}"); // audit-allow: test
        assert!(classes.contains(&"handsfree"), "classes: {classes:?}"); // audit-allow: test
        assert!(classes.contains(&"classic"), "classes: {classes:?}"); // audit-allow: test
    }

    /// Generic Audio (0x1203) is not a hands-free profile; PANU is 0x1115.
    #[test]
    fn generic_audio_is_not_handsfree() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            uuids: vec!["00001203-0000-1000-8000-00805f9b34fb".into()],
            ..Default::default()
        };
        assert!(!dev.classes().contains(&"handsfree")); // audit-allow: test
    }

    /// The A2DP source/sink role comes from the advertised UUID, not the CoD:
    /// a phone acting as an Audio Source is not an AVDTP hijack target.
    #[test]
    fn a2dp_role_comes_from_uuids_not_cod() {
        let sink = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            class_of_device: Some(0x240404), // audio/video major class
            uuids: vec!["0000110b-0000-1000-8000-00805f9b34fb".into()],
            ..Default::default()
        };
        assert!(sink.classes().contains(&"a2dp-sink")); // audit-allow: test

        let source = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            classic: true,
            class_of_device: Some(0x240404),
            uuids: vec!["0000110a-0000-1000-8000-00805f9b34fb".into()],
            ..Default::default()
        };
        let classes = source.classes();
        assert!(classes.contains(&"a2dp"), "classes: {classes:?}"); // audit-allow: test
        assert!(!classes.contains(&"a2dp-sink"), "classes: {classes:?}"); // audit-allow: test
    }

    /// The Mesh Proxy UUID is 0x1828; 0x1827 is Mesh Provisioning.
    #[test]
    fn mesh_tags_use_the_sig_assignments() {
        let proxy = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            uuids: vec!["00001828-0000-1000-8000-00805f9b34fb".into()],
            ..Default::default()
        };
        assert!(proxy.classes().contains(&"mesh")); // audit-allow: test
    }

    /// A steady-state Fast Pair provider carries no model ID but is the prime
    /// WhisperPair target, so it must still get the `fastpair` tag.
    #[test]
    fn steady_state_fastpair_gets_the_tag() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            fastpair_steady_state: true,
            ..Default::default()
        };
        let classes = dev.classes();
        assert!(classes.contains(&"fastpair"), "classes: {classes:?}"); // audit-allow: test
        // Steady state is *not* pairing mode: the device is advertising in
        // order not to be paired with, so the SMP pairing-mode tag must not
        // fire on it.
        let no_pairing_tag = !classes.contains(&"le-pairing-mode-observed");
        assert!(no_pairing_tag, "classes: {classes:?}"); // audit-allow: test
    }

    /// Pairing mode is what the SMP probe keys on, so it must still fire.
    #[test]
    fn pairing_mode_fastpair_gets_the_pairing_tag() {
        let dev = BtDevice {
            mac: "AA:BB:CC:DD:EE:FF".into(),
            le: true,
            fastpair_pairing_mode: true,
            ..Default::default()
        };
        let classes = dev.classes();
        assert!(classes.contains(&"fastpair"), "classes: {classes:?}"); // audit-allow: test
        assert!( // audit-allow: test
            classes.contains(&"le-pairing-mode-observed"),
            "classes: {classes:?}"
        ); // audit-allow: test
    }
}
