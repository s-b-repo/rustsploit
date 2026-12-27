// src/utils/mac.rs
//
// Bluetooth device-address helpers.
//
// These live OUTSIDE the `bluetooth` feature gate on purpose: the framework
// itself has to recognise a device address as a *target* — `set target
// AA:BB:CC:DD:EE:FF`, `run -t AA:BB:CC:DD:EE:FF` — and it has to be able to
// say "this is not an IP host" even in a `--no-default-features` build that
// has no Bluetooth support at all.
//
// A device address has five colons, so it looks like a malformed IPv6
// literal to the generic target parser. `normalize_target` therefore used to
// reject every MAC with "Invalid IPv6 address format", which made the
// documented per-run Bluetooth targeting unreachable (`setg target_mac` was
// the only working path).

#[cfg(any(feature = "bluetooth", test))]
use anyhow::Result;

/// Split a MAC string using a single consistent separator (`:` or `-`).
/// Mixed separators such as `AA:BB-CC:DD:EE:FF` are rejected.
fn split_mac_parts(s: &str) -> Option<[&str; 6]> {
    let sep = if s.contains(':') {
        if s.contains('-') {
            return None;
        }
        ':'
    } else if s.contains('-') {
        '-'
    } else {
        return None;
    };
    let mut iter = s.split(sep);
    let out = [
        iter.next()?,
        iter.next()?,
        iter.next()?,
        iter.next()?,
        iter.next()?,
        iter.next()?,
    ];
    if iter.next().is_some() {
        return None;
    }
    Some(out)
}

/// True if `s` looks like a Bluetooth device address `AA:BB:CC:DD:EE:FF`.
///
/// `-` separators are accepted as well (`AA-BB-CC-DD-EE-FF`), but mixed
/// separators are rejected.
pub(crate) fn is_mac_addr(s: &str) -> bool {
    let Some(parts) = split_mac_parts(s) else {
        return false;
    };
    parts
        .iter()
        .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Parse `AA:BB:CC:DD:EE:FF` (also `-` separated) into 6 bytes.
#[cfg(any(feature = "bluetooth", test))]
pub(crate) fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let trimmed = s.trim();
    let parts = split_mac_parts(trimmed)
        .ok_or_else(|| anyhow::anyhow!("malformed MAC address: {trimmed}"))?;
    let mut out = [0u8; 6];
    for (slot, p) in out.iter_mut().zip(parts.iter()) {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("bad MAC octet '{p}' in {trimmed}: expected 2 hex digits");
        }
        *slot = u8::from_str_radix(p, 16)
            .map_err(|e| anyhow::anyhow!("bad MAC octet '{p}' in {trimmed}: {e}"))?;
    }
    Ok(out)
}

/// Format 6 bytes as `AA:BB:CC:DD:EE:FF`.
#[cfg(any(feature = "bluetooth", test))]
pub(crate) fn mac_to_string(bytes: &[u8; 6]) -> String {
    let [a, b, c, d, e, f] = *bytes;
    format!("{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_shape_is_recognised() {
        assert!(is_mac_addr("AA:BB:CC:DD:EE:FF")); // audit-allow: test
        assert!(is_mac_addr("aa:bb:cc:dd:ee:ff")); // audit-allow: test
        assert!(is_mac_addr("AA-BB-CC-DD-EE-FF")); // audit-allow: test
        assert!(!is_mac_addr("AA:BB-CC:DD-EE:FF")); // audit-allow: test
        assert!(!is_mac_addr("AA:BB:CC")); // audit-allow: test
        assert!(!is_mac_addr("AA:BB:CC:DD:EE:GG")); // audit-allow: test
        assert!(!is_mac_addr("127.0.0.1")); // audit-allow: test
        assert!(!is_mac_addr("")); // audit-allow: test
    }

    #[test]
    fn mac_roundtrip() -> Result<()> {
        let bytes = parse_mac("AA:BB:CC:DD:EE:FF")?;
        assert_eq!(bytes, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]); // audit-allow: test
        assert_eq!(mac_to_string(&bytes), "AA:BB:CC:DD:EE:FF"); // audit-allow: test
        assert!(parse_mac("AA:BB-CC:DD:EE:FF").is_err()); // audit-allow: test
        assert!(parse_mac("+A:BB:CC:DD:EE:FF").is_err()); // audit-allow: test
        assert!(parse_mac("1:2:3:4:5:6").is_err()); // audit-allow: test
        Ok(())
    }
}
