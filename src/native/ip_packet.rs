//! Shared IPv4 packet-header construction for the raw-socket DoS modules.
//!
//! The 20-byte IPv4 header layout and its per-packet checksum are identical
//! across every raw flood / amplification module — only *which* fields are
//! static vs per-packet differs (spoofers vary the source address; reflectors
//! vary the destination). This module owns those byte offsets + the header
//! checksum so the layout lives in one place. Built on
//! [`crate::native::dos_utils::checksum_16`].

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, anyhow};

use super::dos_utils::{checksum_16, sum_16};

/// IPv4 header length with no options.
pub(crate) const IPV4_HEADER_LEN: usize = 20;

/// Bounds-checked write of the static IPv4 header fields (see
/// [`write_ipv4_static`]). Errors when `buf` is shorter than the header,
/// when `total_len` exceeds the 16-bit IPv4 maximum (65535 — previously
/// silently truncated with `as u8`), is smaller than the header itself, or
/// claims more bytes than `buf` holds.
#[inline]
pub(crate) fn write_ipv4_static_checked(
    buf: &mut [u8],
    total_len: usize,
    ttl: u8,
    protocol: u8,
) -> Result<()> {
    if buf.len() < IPV4_HEADER_LEN {
        return Err(anyhow!(
            "ipv4 header buffer too short: {} bytes, need >= {}",
            buf.len(),
            IPV4_HEADER_LEN
        ));
    }
    if total_len > usize::from(u16::MAX) {
        return Err(anyhow!(
            "ipv4 total length {total_len} exceeds 65535 maximum"
        ));
    }
    if total_len < IPV4_HEADER_LEN {
        return Err(anyhow!(
            "ipv4 total length {total_len} smaller than header ({IPV4_HEADER_LEN})"
        ));
    }
    if total_len > buf.len() {
        return Err(anyhow!(
            "ipv4 total length {total_len} exceeds buffer length {}",
            buf.len()
        ));
    }
    let total_u16 = u16::try_from(total_len).context("ipv4 total length out of range")?;
    let header = buf
        .get_mut(..IPV4_HEADER_LEN)
        .context("ipv4 buffer shorter than header")?;
    let [len_hi, len_lo] = total_u16.to_be_bytes();
    if let [
        v_ihl,
        dscp,
        lh,
        ll,
        _,
        _,
        flags_hi,
        flags_lo,
        ttl_slot,
        proto_slot,
        ..,
    ] = header
    {
        *v_ihl = 0x45; // Version = 4, IHL = 5 (no options)
        *dscp = 0; // DSCP / ECN
        *lh = len_hi;
        *ll = len_lo;
        *flags_hi = 0; // Flags / fragment offset
        *flags_lo = 0;
        *ttl_slot = ttl;
        *proto_slot = protocol;
    }
    Ok(())
}

/// Write the static IPv4 header fields into `buf[..20]`: version/IHL (`0x45`),
/// DSCP/ECN = 0, total length, flags/frag = 0, TTL, protocol. The ID, source,
/// destination, and checksum are written separately because they vary per
/// packet in the spoofing/reflection senders.
///
/// Compatibility wrapper over [`write_ipv4_static_checked`]: `buf` must be at
/// least [`IPV4_HEADER_LEN`] bytes and `total_len` must fit the IPv4 header;
/// violations are reported on stderr instead of panicking or truncating.
#[inline]
pub(crate) fn write_ipv4_static(buf: &mut [u8], total_len: usize, ttl: u8, protocol: u8) {
    if let Err(e) = write_ipv4_static_checked(buf, total_len, ttl, protocol) {
        crate::meprintln!("[!] ip_packet write_ipv4_static: {e}");
    }
}

/// Bounds-checked IPv4 source-address write (offset 12, 4 bytes).
#[inline]
pub(crate) fn set_src_checked(buf: &mut [u8], ip: Ipv4Addr) -> Result<()> {
    let dst = buf
        .get_mut(12..16)
        .context("ipv4 buffer too short for source address (need >= 16 bytes)")?;
    dst.copy_from_slice(&ip.octets());
    Ok(())
}

/// Write the IPv4 source address (offset 12). See [`set_src_checked`].
#[inline]
pub(crate) fn set_src(buf: &mut [u8], ip: Ipv4Addr) {
    if let Err(e) = set_src_checked(buf, ip) {
        crate::meprintln!("[!] ip_packet set_src: {e}");
    }
}

/// Bounds-checked IPv4 destination-address write (offset 16, 4 bytes).
#[inline]
pub(crate) fn set_dst_checked(buf: &mut [u8], ip: Ipv4Addr) -> Result<()> {
    let dst = buf
        .get_mut(16..20)
        .context("ipv4 buffer too short for destination address (need >= 20 bytes)")?;
    dst.copy_from_slice(&ip.octets());
    Ok(())
}

/// Write the IPv4 destination address (offset 16). See [`set_dst_checked`].
#[inline]
pub(crate) fn set_dst(buf: &mut [u8], ip: Ipv4Addr) {
    if let Err(e) = set_dst_checked(buf, ip) {
        crate::meprintln!("[!] ip_packet set_dst: {e}");
    }
}

/// Bounds-checked IPv4 identification write (offset 4, 2 bytes).
#[inline]
pub(crate) fn set_id_checked(buf: &mut [u8], id: u16) -> Result<()> {
    let dst = buf
        .get_mut(4..6)
        .context("ipv4 buffer too short for identification field (need >= 6 bytes)")?;
    dst.copy_from_slice(&id.to_be_bytes());
    Ok(())
}

/// Write the IPv4 identification field (offset 4). See [`set_id_checked`].
#[inline]
pub(crate) fn set_id(buf: &mut [u8], id: u16) {
    if let Err(e) = set_id_checked(buf, id) {
        crate::meprintln!("[!] ip_packet set_id: {e}");
    }
}

/// Bounds-checked checksum finalization (see [`finalize_checksum`]).
#[inline]
pub(crate) fn finalize_checksum_checked(buf: &mut [u8]) -> Result<()> {
    let header = buf
        .get_mut(..IPV4_HEADER_LEN)
        .context("ipv4 buffer too short for checksum (need >= 20 bytes)")?;
    let zero = header
        .get_mut(10..12)
        .context("ipv4 checksum field out of range")?;
    zero.copy_from_slice(&[0, 0]);
    let cksum = checksum_16(header);
    let field = header
        .get_mut(10..12)
        .context("ipv4 checksum field out of range")?;
    field.copy_from_slice(&cksum.to_be_bytes());
    Ok(())
}

/// Zero then compute and write the IPv4 header checksum (offset 10) over
/// `buf[..20]`. Call after every other header field is set. See
/// [`finalize_checksum_checked`].
#[inline]
pub(crate) fn finalize_checksum(buf: &mut [u8]) {
    if let Err(e) = finalize_checksum_checked(buf) {
        crate::meprintln!("[!] ip_packet finalize_checksum: {e}");
    }
}

// ============================================================================
// IPv6 (40-byte fixed header; no header checksum)
// ============================================================================

/// IPv6 fixed header length.
pub(crate) const IPV6_HEADER_LEN: usize = 40;

/// Bounds-checked write of the static IPv6 header fields (see
/// [`write_ipv6_static`]); errors on a buffer shorter than the 40-byte header.
#[inline]
pub(crate) fn write_ipv6_static_checked(
    buf: &mut [u8],
    payload_len: u16,
    hop_limit: u8,
    next_header: u8,
) -> Result<()> {
    if buf.len() < IPV6_HEADER_LEN {
        return Err(anyhow!(
            "ipv6 header buffer too short: {} bytes, need >= {}",
            buf.len(),
            IPV6_HEADER_LEN
        ));
    }
    let header = buf
        .get_mut(..IPV6_HEADER_LEN)
        .context("ipv6 buffer shorter than header")?;
    let [len_hi, len_lo] = payload_len.to_be_bytes();
    if let [b0, b1, b2, b3, lh, ll, nh, hl, ..] = header {
        *b0 = 0x60; // Version = 6, traffic class hi nibble = 0
        *b1 = 0; // traffic class lo / flow label hi
        *b2 = 0; // flow label
        *b3 = 0; // flow label
        *lh = len_hi;
        *ll = len_lo;
        *nh = next_header;
        *hl = hop_limit;
    }
    Ok(())
}

/// Write the static IPv6 header fields into `buf[..40]`: version (6), zero
/// traffic-class/flow-label, payload length, next header, hop limit. Source and
/// destination addresses are written separately. IPv6 has no header checksum.
///
/// `buf` must be at least [`IPV6_HEADER_LEN`] bytes. See
/// [`write_ipv6_static_checked`].
#[inline]
pub(crate) fn write_ipv6_static(buf: &mut [u8], payload_len: u16, hop_limit: u8, next_header: u8) {
    if let Err(e) = write_ipv6_static_checked(buf, payload_len, hop_limit, next_header) {
        crate::meprintln!("[!] ip_packet write_ipv6_static: {e}");
    }
}

/// Bounds-checked IPv6 source-address write (offset 8, 16 bytes).
#[inline]
pub(crate) fn set_src_v6_checked(buf: &mut [u8], ip: Ipv6Addr) -> Result<()> {
    let dst = buf
        .get_mut(8..24)
        .context("ipv6 buffer too short for source address (need >= 24 bytes)")?;
    dst.copy_from_slice(&ip.octets());
    Ok(())
}

/// Write the IPv6 source address (offset 8, 16 bytes). See [`set_src_v6_checked`].
#[inline]
pub(crate) fn set_src_v6(buf: &mut [u8], ip: Ipv6Addr) {
    if let Err(e) = set_src_v6_checked(buf, ip) {
        crate::meprintln!("[!] ip_packet set_src_v6: {e}");
    }
}

/// Bounds-checked IPv6 destination-address write (offset 24, 16 bytes).
#[inline]
pub(crate) fn set_dst_v6_checked(buf: &mut [u8], ip: Ipv6Addr) -> Result<()> {
    let dst = buf
        .get_mut(24..40)
        .context("ipv6 buffer too short for destination address (need >= 40 bytes)")?;
    dst.copy_from_slice(&ip.octets());
    Ok(())
}

/// Write the IPv6 destination address (offset 24, 16 bytes).
/// See [`set_dst_v6_checked`].
#[inline]
pub(crate) fn set_dst_v6(buf: &mut [u8], ip: Ipv6Addr) {
    if let Err(e) = set_dst_v6_checked(buf, ip) {
        crate::meprintln!("[!] ip_packet set_dst_v6: {e}");
    }
}

/// Compute the upper-layer (UDP/TCP/ICMPv6) checksum over the IPv6 pseudo-header
/// (src + dst + 32-bit upper-layer length + next-header) plus `l4_segment`.
/// Returns the folded one's-complement; for UDP the caller maps a 0 result to
/// 0xFFFF (a 0 checksum is illegal in IPv6 UDP).
pub(crate) fn ipv6_upper_checksum(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    l4_segment: &[u8],
) -> u16 {
    let mut sum: u32 = 0;
    let s_octets = src.octets();
    let d_octets = dst.octets();
    for (sw, dw) in s_octets.chunks_exact(2).zip(d_octets.chunks_exact(2)) {
        let word = |c: &[u8]| match c {
            [hi, lo] => u16::from_be_bytes([*hi, *lo]),
            _ => 0,
        };
        sum = sum.wrapping_add(u32::from(word(sw)));
        sum = sum.wrapping_add(u32::from(word(dw)));
    }
    // Upper-layer length (32-bit) + next header (3 zero bytes + nh).
    let ulen = u32::try_from(l4_segment.len()).unwrap_or(u32::MAX);
    sum = sum.wrapping_add((ulen >> 16) & 0xFFFF);
    sum = sum.wrapping_add(ulen & 0xFFFF);
    sum = sum.wrapping_add(u32::from(next_header));
    // Fold in the L4 segment.
    sum = sum_16(l4_segment, sum);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A correct one's-complement checksum makes the 16-bit-word sum of the
    /// covered region (checksum field included) fold to 0xFFFF.
    fn checksum_ok(region: &[u8]) -> bool {
        let mut sum: u32 = 0;
        let mut chunks = region.chunks_exact(2);
        for pair in &mut chunks {
            if let [hi, lo] = *pair {
                sum = sum.wrapping_add(u32::from(u16::from_be_bytes([hi, lo])));
            }
        }
        if let Some(&last) = chunks.remainder().first() {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum == 0xFFFF
    }

    #[test]
    fn ipv4_header_fields_and_checksum() {
        let mut buf = vec![0u8; IPV4_HEADER_LEN + 8];
        let total = buf.len();
        write_ipv4_static(&mut buf, total, 64, 17);
        set_src(&mut buf, Ipv4Addr::new(198, 51, 100, 7));
        set_dst(&mut buf, Ipv4Addr::new(203, 0, 113, 9));
        set_id(&mut buf, 0xABCD);
        finalize_checksum(&mut buf);

        assert_eq!(buf[0], 0x45); // audit-allow: test
        assert_eq!((usize::from(buf[2]) << 8) | usize::from(buf[3]), total); // audit-allow: test
        assert_eq!(buf[8], 64); // audit-allow: test
        assert_eq!(buf[9], 17); // audit-allow: test
        assert_eq!([buf[4], buf[5]], [0xAB, 0xCD]); // audit-allow: test
        assert_eq!(&buf[12..16], &[198, 51, 100, 7]); // audit-allow: test
        assert_eq!(&buf[16..20], &[203, 0, 113, 9]); // audit-allow: test
        assert!(checksum_ok(&buf[..IPV4_HEADER_LEN])); // audit-allow: test
    }

    #[test]
    fn ipv6_header_and_udp_checksum() {
        let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let udp_len: u16 = 8 + 5; // UDP header + 5-byte odd-length payload
        let mut buf = vec![0u8; IPV6_HEADER_LEN + usize::from(udp_len)];
        write_ipv6_static(&mut buf, udp_len, 64, 17);
        set_src_v6(&mut buf, src);
        set_dst_v6(&mut buf, dst);

        let [udp_len_hi, udp_len_lo] = udp_len.to_be_bytes();
        let udp_slice = buf
            .get_mut(IPV6_HEADER_LEN..)
            .expect("udp region in ipv6 buffer"); // audit-allow: test
        udp_slice.copy_from_slice(&[
            0x30, 0x39, // src port 12345
            0x00, 0x35, // dst port 53
            udp_len_hi, udp_len_lo, 0x00, 0x00, // checksum placeholder
            0xDE, 0xAD, 0xBE, 0xEF, 0x42, // odd-length payload
        ]);
        let c = ipv6_upper_checksum(src, dst, 17, udp_slice);
        let c = if c == 0 { 0xFFFF } else { c };
        let [cksum_hi, cksum_lo] = c.to_be_bytes();
        if let Some(csum_field) = udp_slice.get_mut(6..8) {
            csum_field.copy_from_slice(&[cksum_hi, cksum_lo]);
        }

        assert_eq!(buf.first(), Some(&0x60)); // audit-allow: test
        assert_eq!(buf.get(6), Some(&17)); // audit-allow: test
        assert_eq!(buf.get(8..24), Some(src.octets().as_slice())); // audit-allow: test
        assert_eq!(buf.get(24..40), Some(dst.octets().as_slice())); // audit-allow: test
        // Re-summing incl. the checksum field folds to 0 for a valid packet.
        let l4 = buf.get(IPV6_HEADER_LEN..).unwrap_or(&[]);
        assert_eq!(ipv6_upper_checksum(src, dst, 17, l4), 0); // audit-allow: test
    }

    #[test]
    fn checked_ipv4_helpers_reject_short_buffers_and_oversize_total() {
        let mut short = vec![0u8; 10];
        assert!(write_ipv4_static_checked(&mut short, 10, 64, 17).is_err()); // audit-allow: test
        assert!(set_dst_checked(&mut short, Ipv4Addr::new(1, 2, 3, 4)).is_err()); // audit-allow: test
        assert!(set_src_checked(&mut short, Ipv4Addr::new(1, 2, 3, 4)).is_err()); // audit-allow: test
        assert!(finalize_checksum_checked(&mut short).is_err()); // audit-allow: test
        // Legacy wrappers must not panic on the same short buffer.
        write_ipv4_static(&mut short, 10, 64, 17);
        set_dst(&mut short, Ipv4Addr::new(1, 2, 3, 4));
        finalize_checksum(&mut short);

        let mut buf = vec![0u8; 64];
        assert!(write_ipv4_static_checked(&mut buf, 65536, 64, 17).is_err()); // audit-allow: test
        assert!(write_ipv4_static_checked(&mut buf, 19, 64, 17).is_err()); // audit-allow: test
        assert!(write_ipv4_static_checked(&mut buf, 65, 64, 17).is_err()); // audit-allow: test
        assert!(write_ipv4_static_checked(&mut buf, 64, 64, 17).is_ok()); // audit-allow: test
    }

    #[test]
    fn checked_ipv6_helpers_reject_short_buffers() {
        let mut short = vec![0u8; 39];
        let ip = Ipv6Addr::LOCALHOST;
        assert!(write_ipv6_static_checked(&mut short, 8, 64, 17).is_err()); // audit-allow: test
        assert!(set_dst_v6_checked(&mut short, ip).is_err()); // audit-allow: test
        assert!(set_src_v6_checked(&mut short, ip).is_ok()); // audit-allow: test
        write_ipv6_static(&mut short, 8, 64, 17);
        set_dst_v6(&mut short, ip);
    }
}
