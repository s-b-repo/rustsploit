//! Stable identity fingerprints for BLE peripherals that rotate their address.
//!
//! Many BLE peripherals advertise under a **random static / resolvable private
//! address** and re-generate it periodically. The environment this framework
//! was tested in is full of them: between two scans 25 seconds apart the same
//! peripheral was seen as `55:03:FD:33:D2:56`, `5D:96:A0:A0:BD:11`,
//! `71:F2:C7:AB:43:87` and `47:2C:0B:60:FD:7A` — every time carrying the
//! *same* manufacturer payload `356eb1885d0c`.
//!
//! Addressing a peer by MAC therefore breaks: a scan filtered on the operator's
//! target MAC finds nothing, and every GATT module fails with "device not
//! found among discovered peripherals" even though the peer is one metre away
//! and advertising.
//!
//! The advertisement itself is the stable identity. This module derives a
//! fingerprint from the parts of an advert that survive an address change —
//! the advertised service UUIDs, the manufacturer-specific data and the
//! service data — and compares two fingerprints conservatively, so a peer can
//! be re-acquired under its new address.

use uuid::Uuid;

use super::BtDevice;

/// A fingerprint built from the parts of an advertisement that survive an
/// address change.
///
/// Every field is a **set**: a peripheral may advertise several payloads over
/// time (a rotating counter, a changing beacon body), and the fingerprint has
/// to match any of them rather than only the most recent one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceFingerprint {
    /// Advertised 128-bit service UUIDs.
    pub services: Vec<String>,
    /// Manufacturer-specific data blobs ever seen, keyed by company ID.
    pub manufacturer_data: Vec<(u16, Vec<u8>)>,
    /// Service-data blobs ever seen, keyed by service UUID.
    pub service_data: Vec<(Uuid, Vec<u8>)>,
}

/// Minimum manufacturer-payload length that can act as a device identity.
///
/// A 0- or 1-octet manufacturer payload is a type/subtype code shared by
/// every product of a maker (e.g. an Apple Continuity type octet), not a
/// device-specific identity — matching on it connects to whichever device
/// of that product line happens to be loudest. Service data needs no such
/// floor: it is keyed by service UUID, so even a short payload under a
/// specific service is discriminating.
const MIN_MANUFACTURER_IDENTITY_LEN: usize = 2;

fn usable_manufacturer_entry(entry: &(u16, Vec<u8>)) -> bool {
    entry.1.len() >= MIN_MANUFACTURER_IDENTITY_LEN
}

fn usable_service_entry(entry: &(Uuid, Vec<u8>)) -> bool {
    !entry.1.is_empty()
}

impl DeviceFingerprint {
    /// Build a fingerprint from a classified device.
    ///
    /// Empty payload blobs are dropped: an entry with an empty body carries
    /// no identity, and keeping it would let it "match" any other device
    /// advertising the same company/service with an empty body.
    pub fn from_device(dev: &BtDevice) -> Self {
        let mut services = dev.uuids.clone();
        services.sort();
        services.dedup();
        Self {
            services,
            manufacturer_data: dev
                .manufacturer_data
                .iter()
                .filter(|e| !e.1.is_empty())
                .cloned()
                .collect(),
            service_data: dev
                .service_data
                .iter()
                .filter(|e| !e.1.is_empty())
                .cloned()
                .collect(),
        }
    }

    /// Build a fingerprint from a persisted inventory entry.
    pub fn from_entry(entry: &super::inventory::InventoryEntry) -> Self {
        let mut services = entry.uuids.clone();
        services.sort();
        services.dedup();
        Self {
            services,
            manufacturer_data: entry
                .manufacturer_data
                .iter()
                .filter(|e| !e.1.is_empty())
                .cloned()
                .collect(),
            service_data: entry
                .service_data
                .iter()
                .filter(|e| !e.1.is_empty())
                .cloned()
                .collect(),
        }
    }

    /// `true` when the fingerprint carries no usable identity at all.
    ///
    /// A peripheral that advertises no usable manufacturer payload (see
    /// `MIN_MANUFACTURER_IDENTITY_LEN`) and no non-empty service-data
    /// payload cannot be re-acquired by fingerprint — matching it would
    /// mean matching every device in range.
    pub fn is_empty(&self) -> bool {
        !self
            .manufacturer_data
            .iter()
            .any(usable_manufacturer_entry)
            && !self.service_data.iter().any(usable_service_entry)
    }

    fn has_manufacturer_match(&self, other: &Self) -> bool {
        self.manufacturer_data
            .iter()
            .filter(|e| usable_manufacturer_entry(e))
            .any(|e| other.manufacturer_data.contains(e))
    }

    fn has_service_match(&self, other: &Self) -> bool {
        self.service_data
            .iter()
            .filter(|e| usable_service_entry(e))
            .any(|e| other.service_data.contains(e))
    }

    /// `true` when this fingerprint matches the live advertisement `other`.
    ///
    /// The rules are deliberately conservative:
    ///
    /// * The advertised service-UUID sets must overlap. Two peripherals that
    ///   advertise disjoint service sets are different devices; a set that is
    ///   empty on either side is not a discriminator and is ignored.
    /// * At least one **usable payload** must be identical — a non-empty
    ///   service-data blob, or a manufacturer blob long enough to be a
    ///   device-specific identity rather than a shared type code. A matching
    ///   service set alone is not enough, because whole classes of
    ///   accessories advertise the same generic profile, and an empty blob
    ///   "matches" every device that advertises an empty one.
    pub fn matches(&self, other: &Self) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        if !self.services.is_empty()
            && !other.services.is_empty()
            && !self.services.iter().any(|s| other.services.contains(s))
        {
            return false;
        }
        self.has_manufacturer_match(other) || self.has_service_match(other)
    }

    /// Strength of the match: 2 = identical service data, 1 = identical
    /// manufacturer data only, 0 = no match.
    ///
    /// The caller prefers the strongest match, so a peer that advertises both
    /// kinds of payload is preferred over one that only shares a company ID.
    pub fn match_strength(&self, other: &Self) -> u8 {
        if !self.matches(other) {
            return 0;
        }
        match (self.has_service_match(other), self.has_manufacturer_match(other)) {
            (true, _) => 2,
            (false, true) => 1,
            (false, false) => 0,
        }
    }

    /// A short, human-readable summary for the operator's console.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.services.is_empty() {
            parts.push(format!("{} service UUID(s)", self.services.len()));
        }
        if !self.manufacturer_data.is_empty() {
            parts.push(format!("{} mfr blob(s)", self.manufacturer_data.len()));
        }
        if !self.service_data.is_empty() {
            parts.push(format!("{} service blob(s)", self.service_data.len()));
        }
        if parts.is_empty() {
            "no stable payload".to_string()
        } else {
            parts.join(", ")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp_with_service(service: u16, payload: &[u8]) -> DeviceFingerprint {
        let uuid = super::super::discovery::svc_uuid(service);
        DeviceFingerprint {
            services: vec![uuid.to_string()],
            manufacturer_data: Vec::new(),
            service_data: vec![(uuid, payload.to_vec())],
        }
    }

    /// The same payload under a different address is the same device.
    #[test]
    fn identical_payloads_match_across_addresses() {
        let a = fp_with_service(0xFCF1, &[0x04, 0xe4, 0xfe]);
        let b = fp_with_service(0xFCF1, &[0x04, 0xe4, 0xfe]);
        assert!(a.matches(&b)); // audit-allow: test
        assert_eq!(a.match_strength(&b), 2); // audit-allow: test
    }

    /// A different payload under the same service is a different device.
    #[test]
    fn different_payloads_do_not_match() {
        let a = fp_with_service(0xFCF1, &[0x01, 0x02]);
        let b = fp_with_service(0xFCF1, &[0x03, 0x04]);
        assert!(!a.matches(&b)); // audit-allow: test
        assert_eq!(a.match_strength(&b), 0); // audit-allow: test
    }

    /// Disjoint advertised service sets are different devices even when the
    /// company ID matches (every accessory of a brand shares it).
    #[test]
    fn disjoint_service_sets_do_not_match() {
        let a = DeviceFingerprint {
            services: vec!["0000fcf1-0000-1000-8000-00805f9b34fb".to_string()],
            manufacturer_data: vec![(0x0075, vec![0x35, 0x6e])],
            service_data: Vec::new(),
        };
        let b = DeviceFingerprint {
            services: vec!["00001800-0000-1000-8000-00805f9b34fb".to_string()],
            manufacturer_data: vec![(0x0075, vec![0x35, 0x6e])],
            service_data: Vec::new(),
        };
        assert!(!a.matches(&b)); // audit-allow: test
    }

    /// A peripheral with no payload at all cannot be re-acquired.
    #[test]
    fn empty_fingerprints_never_match() {
        let a = DeviceFingerprint::default();
        let b = DeviceFingerprint::default();
        assert!(a.is_empty()); // audit-allow: test
        assert!(!a.matches(&b)); // audit-allow: test
    }

    fn fp_with_manufacturer(company: u16, payload: &[u8]) -> DeviceFingerprint {
        DeviceFingerprint {
            services: Vec::new(),
            manufacturer_data: vec![(company, payload.to_vec())],
            service_data: Vec::new(),
        }
    }

    /// An empty manufacturer blob is not an identity: it must not match a
    /// different device that also advertises an empty blob under the same
    /// company ID (the wrong-device re-acquisition bug).
    #[test]
    fn empty_manufacturer_blob_never_matches() {
        let a = fp_with_manufacturer(0x0075, &[]);
        let b = fp_with_manufacturer(0x0075, &[]);
        assert!(a.is_empty()); // audit-allow: test
        assert!(!a.matches(&b)); // audit-allow: test
        assert_eq!(a.match_strength(&b), 0); // audit-allow: test
        // Empty service-data blobs behave the same way.
        let uuid = super::super::discovery::svc_uuid(0xFEF3);
        let c = DeviceFingerprint {
            services: vec![uuid.to_string()],
            manufacturer_data: Vec::new(),
            service_data: vec![(uuid, Vec::new())],
        };
        let d = c.clone();
        assert!(c.is_empty()); // audit-allow: test
        assert!(!c.matches(&d)); // audit-allow: test
    }

    /// A 1-octet manufacturer payload is a shared type code, not a device
    /// identity; the multi-octet token from the rotating-address case is.
    #[test]
    fn generic_manufacturer_type_code_does_not_match_but_token_does() {
        let a = fp_with_manufacturer(0x004C, &[0x10]);
        let b = fp_with_manufacturer(0x004C, &[0x10]);
        assert!(!a.matches(&b)); // audit-allow: test
        // The 6-octet payload carried across every rotated address in the
        // module docs (`356eb1885d0c`) is device-specific and still matches.
        let token = [0x35u8, 0x6e, 0xb1, 0x88, 0x5d, 0x0c];
        let c = fp_with_manufacturer(0x0075, &token);
        let d = fp_with_manufacturer(0x0075, &token);
        assert!(c.matches(&d)); // audit-allow: test
        assert_eq!(c.match_strength(&d), 1); // audit-allow: test
        // from_device drops empty blobs, so a device advertising only an
        // empty manufacturer body builds an empty fingerprint.
        let mut dev = BtDevice::default();
        dev.manufacturer_data.push((0x0075, Vec::new()));
        assert!(DeviceFingerprint::from_device(&dev).is_empty()); // audit-allow: test
    }

    /// A rotating payload still matches any of the blobs ever seen.
    #[test]
    fn historical_payloads_are_kept() {
        let mut entry = DeviceFingerprint::default();
        let uuid = super::super::discovery::svc_uuid(0xFEF3);
        entry.service_data.push((uuid, vec![0x01]));
        entry.service_data.push((uuid, vec![0x02]));
        let live = DeviceFingerprint {
            services: vec![uuid.to_string()],
            manufacturer_data: Vec::new(),
            service_data: vec![(uuid, vec![0x02])],
        };
        assert!(entry.matches(&live)); // audit-allow: test
    }
}
