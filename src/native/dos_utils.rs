// Native DoS utilities — shared spoofing, RNG, and checksum infrastructure.
//
// Provides a unified FastRng (XorShift128+), random public IPv4 generation,
// Internet checksum (RFC 1071), and a global `spoof_ip` option check.
// Used by all raw-packet DoS modules to eliminate code duplication.

use std::net::Ipv4Addr;
use std::time::SystemTime;

// ============================================================================
// FAST RNG (XorShift128+)
// ============================================================================

/// High-performance non-cryptographic PRNG for packet field randomization.
/// Each worker thread should create its own instance via `with_thread_seed()`.
pub(crate) struct FastRng {
    s0: u64,
    s1: u64,
}

impl FastRng {
    /// Create a new RNG seeded from system time + thread ID.
    /// The 16-round warmup eliminates seed correlation across threads.
    pub(crate) fn with_thread_seed(thread_id: usize) -> Self {
        let time_seed = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let (s0, s1) = seed_from(time_seed, thread_id, u64::from(std::process::id()));
        let mut rng = Self { s0, s1 };
        for _ in 0..16 {
            rng.next_u64();
        }
        rng
    }

    #[inline(always)]
    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.s0;
        let y = self.s1;
        self.s0 = y;
        x ^= x << 23;
        self.s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
        self.s1.wrapping_add(y)
    }

    #[inline(always)]
    pub(crate) fn next_u32(&mut self) -> u32 {
        // Low 32 bits of a fresh 64-bit draw (truncation is the design here:
        // this is a packet-field randomizer, not a cryptographic RNG).
        // Mask BEFORE converting: a bare `try_from(u64)` would Err (→ MAX)
        // on almost every draw instead of taking the low bits.
        u32::try_from(self.next_u64() & 0xFFFF_FFFF).unwrap_or(0)
    }

    #[inline(always)]
    pub(crate) fn next_u16(&mut self) -> u16 {
        u16::try_from(self.next_u64() & 0xFFFF).unwrap_or(0)
    }

    /// Fill a buffer with pseudo-random bytes (8 at a time, remainder copied).
    #[inline]
    pub(crate) fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i + 8 <= buf.len() {
            let val = self.next_u64().to_le_bytes();
            buf[i..i + 8].copy_from_slice(&val);
            i += 8;
        }
        if i < buf.len() {
            let val = self.next_u64().to_le_bytes();
            let remaining = buf.len() - i;
            match (buf.get_mut(i..), val.get(..remaining)) {
                (Some(dst), Some(src)) => dst.copy_from_slice(src),
                _ => {
                    tracing::warn!(
                        "FastRng::fill_bytes slice out of range (i={i}, remaining={remaining}, len={})",
                        buf.len()
                    );
                }
            }
        }
    }

    /// Generate a random public IPv4 address, avoiding private/reserved/multicast ranges.
    #[inline(always)]
    pub(crate) fn gen_ipv4_public(&mut self) -> Ipv4Addr {
        loop {
            let [a, b, c, d] = self.next_u32().to_be_bytes();
            match a {
                0 | 10 | 127 => continue,
                224..=255 => continue,
                172 if (16..=31).contains(&b) => continue,
                192 if b == 168 => continue,
                169 if b == 254 => continue,
                100 if (64..=127).contains(&b) => continue,
                _ => return Ipv4Addr::new(a, b, c, d),
            }
        }
    }

    /// Generate a random ephemeral port (49152–65535).
    #[inline(always)]
    pub(crate) fn gen_ephemeral_port(&mut self) -> u16 {
        (self.next_u16() % 16384) + 49152
    }
}

// ============================================================================
// INTERNET CHECKSUM (RFC 1071)
// ============================================================================

/// Compute the Internet checksum (one's-complement sum) over a byte slice.
/// Used for IP, TCP, UDP, and ICMP header checksums.
#[inline(always)]
pub(crate) fn checksum_16(data: &[u8]) -> u16 {
    let mut sum = sum_16(data, 0);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Accumulate a 16-bit one's-complement sum with an initial value.
/// Processes 4 bytes at a time for throughput.
#[inline(always)]
pub(crate) fn sum_16(data: &[u8], init: u32) -> u32 {
    let mut sum = init;
    let mut i = 0;
    let len = data.len();
    // Fold the carry into the low 16 bits every iteration so `sum` stays bounded
    // (< 2^17). The previous plain `+=` let the accumulator grow unbounded and
    // overflow u32 once the buffer exceeded ~128 KiB — a debug-build panic and a
    // silently-wrong checksum in release.
    while i + 3 < len {
        // Indices are guarded by the loop condition (i+3 < len).
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i + 2], data[i + 3]])));
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 4;
    }
    if i + 1 < len {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
        i += 2;
    }
    if i < len {
        match data.get(i) {
            Some(&last) => {
                sum = sum.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
            }
            None => {
                tracing::warn!("sum_16 tail index {i} out of range (len {len}); ignoring");
            }
        }
    }
    sum
}

/// Derive a non-zero XorShift128+ state from (time, thread, pid). The
/// all-zero state is a fixed point of the recurrence (every draw returns
/// 0, which also made `gen_ipv4_public` loop forever on 0.0.0.0), and a
/// pre-epoch clock used to collapse the seed to thread-id-only — the pid
/// mix keeps distinct processes/seeds apart in that case too.
fn seed_from(time_seed: u64, thread_id: usize, pid: u64) -> (u64, u64) {
    let tid = u64::try_from(thread_id).unwrap_or(u64::MAX);
    let s0 =
        time_seed ^ tid.wrapping_mul(0x9E3779B97F4A7C15) ^ pid.wrapping_mul(0xD1B54A32D192ED03);
    let s1 = time_seed.rotate_left(17) ^ tid.wrapping_mul(0xBF58476D1CE4E5B9) ^ pid.rotate_left(31);
    if s0 == 0 && s1 == 0 {
        (0x9E3779B97F4A7C15, 0xD1B54A32D192ED03)
    } else {
        (s0, s1)
    }
}

#[cfg(test)]
mod tests {
    use super::{FastRng, checksum_16, seed_from, sum_16};
    use std::net::Ipv4Addr;

    #[test]
    fn zero_inputs_never_produce_zero_state() {
        let (s0, s1) = seed_from(0, 0, 0);
        // audit-allow: test
        assert!(s0 != 0 || s1 != 0); // audit-allow: test
        let mut rng = FastRng { s0, s1 };
        let first = rng.next_u64();
        // audit-allow: test
        assert_ne!(first, 0); // audit-allow: test
    }

    #[test]
    fn public_ipv4_never_private() {
        let mut rng = FastRng {
            s0: 0x1234_5678_9abc_def0,
            s1: 0x0fed_cba9_8765_4321,
        };
        for _ in 0..2000 {
            let ip: Ipv4Addr = rng.gen_ipv4_public();
            let o = ip.octets();
            // audit-allow: test
            assert!(o[0] != 0 && o[0] != 10 && o[0] != 127 && o[0] < 224); // audit-allow: test
            // audit-allow: test
            assert!(!(o[0] == 172 && (16..=31).contains(&o[1]))); // audit-allow: test
            // audit-allow: test
            assert!(!(o[0] == 192 && o[1] == 168)); // audit-allow: test
            // audit-allow: test
            assert!(!(o[0] == 169 && o[1] == 254)); // audit-allow: test
            // audit-allow: test
            assert!(!(o[0] == 100 && (64..=127).contains(&o[1]))); // audit-allow: test
        }
    }

    #[test]
    fn checksum_known_vectors() {
        // RFC 1071 example: bytes 00 01 f2 03 f4 f5 f6 f7 -> checksum 0x220d.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        // audit-allow: test
        assert_eq!(checksum_16(&data), 0x220d); // audit-allow: test
        // Odd length: trailing byte is high byte of final word.
        // audit-allow: test
        assert_eq!(checksum_16(&[0x01]), !(0x0100u16)); // audit-allow: test
        // Empty input folds to ~0 == 0xFFFF.
        // audit-allow: test
        assert_eq!(checksum_16(&[]), 0xFFFF); // audit-allow: test
        // Long input exercises the per-iteration fold (no overflow).
        let long = vec![0xFFu8; 300_000];
        let folded = sum_16(&long, 0);
        // audit-allow: test
        assert!(folded < 0x2_0000); // audit-allow: test
    }

    #[test]
    fn fill_bytes_lengths() {
        let mut rng = FastRng {
            s0: 42,
            s1: 0xdead_beef,
        };
        for len in [0usize, 1, 7, 8, 9, 17, 64] {
            let mut buf = vec![0xAAu8; len];
            rng.fill_bytes(&mut buf);
            // audit-allow: test
            assert_eq!(buf.len(), len); // audit-allow: test
        }
    }
}
