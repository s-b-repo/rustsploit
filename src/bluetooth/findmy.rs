//! Apple Find My offline-finder advertisement builder (pure, no I/O).
//!
//! Apple Company ID = 0x004C. Subtypes 0x10 and 0x12 carry the offline-
//! finder payload with a 22-byte body that includes a 28-bit public-key
//! prefix + status hints. Real Find My advertisements rotate the public
//! key every 15 minutes — these builders let exploit modules forge one
//! without owning the rotation schedule (useful for clone/spoof probes).

use anyhow::{Result, anyhow};
use rand::RngExt;

pub const APPLE_COMPANY_ID: u16 = 0x004C;
pub const FINDMY_SUBTYPE_NEAR_OWNER: u8 = 0x10;
pub const FINDMY_SUBTYPE_SEPARATED: u8 = 0x12;

pub mod status {
    pub const BATTERY_HIGH_NIBBLE_FOLLOWS: u8 = 0x01;
    pub const SOUND_PLAYING: u8 = 0x20;
    pub const MOVING: u8 = 0x40;
    pub const PRIMARY_TRACKER: u8 = 0x80;
}

#[derive(Debug, Clone)]
pub struct FindMyStatus {
    pub battery_level: u8,
    pub sound_playing: bool,
    pub moving: bool,
    pub primary_tracker: bool,
    pub battery_high_nibble: bool,
}

impl FindMyStatus {
    pub fn byte(&self) -> u8 {
        let mut b = (self.battery_level & 0x0F) << 1;
        if self.battery_high_nibble {
            b |= status::BATTERY_HIGH_NIBBLE_FOLLOWS;
        }
        if self.sound_playing {
            b |= status::SOUND_PLAYING;
        }
        if self.moving {
            b |= status::MOVING;
        }
        if self.primary_tracker {
            b |= status::PRIMARY_TRACKER;
        }
        b
    }
}

/// 24-byte manufacturer-specific payload (subtype + status + 22-byte body).
pub fn build_findmy_advertisement(
    subtype: u8,
    status_byte: u8,
    payload_prefix: &[u8; 22],
) -> [u8; 24] {
    let mut out = [0u8; 24];
    if let Some((hdr, body)) = out.split_at_mut_checked(2) {
        hdr.copy_from_slice(&[subtype, status_byte]);
        body.copy_from_slice(payload_prefix);
    }
    out
}

/// Wrap the 24-byte payload into a full BLE advertisement data block:
/// Flags(0x06) + Manufacturer Data(0xFF, AD length 27 = 1 type + 2 cid + 24 payload).
pub fn build_findmy_adv_data(subtype: u8, status_byte: u8, payload_prefix: &[u8; 22]) -> Vec<u8> {
    let mut out = Vec::with_capacity(31);
    out.extend_from_slice(&[0x02, 0x01, 0x06]);
    out.push(27); // manufacturer-specific AD length: 0xFF + 2-byte company id + 24-byte payload
    out.push(0xFF);
    out.extend_from_slice(&APPLE_COMPANY_ID.to_le_bytes());
    let mfr = build_findmy_advertisement(subtype, status_byte, payload_prefix);
    out.extend_from_slice(&mfr);
    out.truncate(31);
    out
}

pub fn build_airtag_clone_advertisement() -> [u8; 24] {
    let mut prefix = [0u8; 22];
    rand::rng().fill(&mut prefix);
    let status = FindMyStatus {
        battery_level: 7,
        sound_playing: false,
        moving: false,
        primary_tracker: true,
        battery_high_nibble: false,
    };
    build_findmy_advertisement(FINDMY_SUBTYPE_NEAR_OWNER, status.byte(), &prefix)
}

pub fn parse_findmy_advertisement(payload: &[u8]) -> Result<(u8, u8, [u8; 22])> {
    let [subtype, status_byte, rest @ ..] = payload else {
        return Err(anyhow!(
            "Find My payload too short: {} bytes",
            payload.len()
        ));
    };
    let body_slice = rest.get(..22).ok_or_else(|| {
        anyhow!(
            "Find My payload too short: {} bytes (need >= 24)",
            payload.len()
        )
    })?;
    let body: [u8; 22] = body_slice
        .try_into()
        .map_err(|e| anyhow!("Find My body length mismatch: {e}"))?;
    Ok((*subtype, *status_byte, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_byte_layout() {
        let s = FindMyStatus {
            battery_level: 13,
            sound_playing: true,
            moving: false,
            primary_tracker: true,
            battery_high_nibble: false,
        };
        let b = s.byte();
        assert_eq!(b & 0x1E, 13 << 1); // audit-allow: test
        assert_ne!(b & status::SOUND_PLAYING, 0); // audit-allow: test
        assert_ne!(b & status::PRIMARY_TRACKER, 0); // audit-allow: test
        assert_eq!(b & status::MOVING, 0); // audit-allow: test
        assert_eq!(b & status::BATTERY_HIGH_NIBBLE_FOLLOWS, 0); // audit-allow: test
    }

    #[test]
    fn adv_data_layout() {
        let prefix = [0xAB; 22];
        let adv = build_findmy_adv_data(FINDMY_SUBTYPE_NEAR_OWNER, 0x80, &prefix);
        assert_eq!(adv.len(), 31); // audit-allow: test
        assert_eq!(adv.get(..3), Some([0x02, 0x01, 0x06].as_slice())); // audit-allow: test
        let mfr_len = usize::from(adv.get(3).copied().unwrap_or(0));
        assert!(mfr_len >= 25); // audit-allow: test
        assert_eq!(adv.get(4), Some(&0xFF)); // audit-allow: test
        let cid = u16::from_le_bytes([
            adv.get(5).copied().unwrap_or(0),
            adv.get(6).copied().unwrap_or(0),
        ]);
        assert_eq!(cid, APPLE_COMPANY_ID); // audit-allow: test
        assert_eq!(adv.get(7), Some(&FINDMY_SUBTYPE_NEAR_OWNER)); // audit-allow: test
        assert_eq!(adv.get(8), Some(&0x80)); // audit-allow: test
    }

    #[test]
    fn roundtrip_parse() {
        let prefix = [0x33u8; 22];
        let mfr = build_findmy_advertisement(FINDMY_SUBTYPE_SEPARATED, 0x42, &prefix);
        let (sub, st, body) = parse_findmy_advertisement(&mfr).expect("parse"); // audit-allow: test
        assert_eq!(sub, FINDMY_SUBTYPE_SEPARATED); // audit-allow: test
        assert_eq!(st, 0x42); // audit-allow: test
        assert_eq!(body, prefix); // audit-allow: test
        assert!(parse_findmy_advertisement(&mfr[..23]).is_err()); // audit-allow: test
    }

    #[test]
    fn airtag_clone_advertisement_is_wellformed() {
        let m = build_airtag_clone_advertisement();
        let (sub, st, body) = parse_findmy_advertisement(&m).expect("parse"); // audit-allow: test
        let valid_sub = sub == FINDMY_SUBTYPE_NEAR_OWNER || sub == FINDMY_SUBTYPE_SEPARATED;
        assert!(valid_sub); // audit-allow: test
        assert!(st != 0); // audit-allow: test
        assert_eq!(body.len(), 22); // audit-allow: test
    }
}
