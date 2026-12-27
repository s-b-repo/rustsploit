//! Active TLS server fingerprinting: JARM (Salesforce) + JA3/JA3S string builders.
//!
//! This is a from-scratch Rust port of Salesforce's `jarm.py`
//! (BSD-3-Clause). JARM works by sending 10 hand-crafted TLS ClientHello
//! packets to a target, each varying TLS version, cipher list + ordering,
//! GREASE, ALPN, and the extension set. From each ServerHello we record the
//! negotiated TLS version + selected cipher suite, plus a digest of the
//! ServerHello extensions. The 10 per-probe results are concatenated and
//! folded into a 62-character JARM hash:
//!
//!   * the first 30 chars are a per-cipher / per-version "fuzzy" hash, and
//!   * the remaining 32 chars are the first 32 hex chars of the SHA-256 of the
//!     concatenated extension digests.
//!
//! rustls does not let us craft arbitrary ClientHellos, so we build the
//! ClientHello bytes by hand and speak raw TLS over a `tokio::net::TcpStream`.
//!
//! The module also exposes pure JA3 / JA3S string→MD5 helpers. JA3S can be
//! computed by any caller that already has the raw ServerHello bytes; the
//! rustls-based `ssl_scanner` does not (rustls hides the wire bytes), so it
//! does not wire JA3S in — callers with raw bytes use [`ja3s_from_components`]
//! or [`parse_server_hello`] + [`ja3s_hash`].
//!
//! For authorized security testing only.

use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ============================================================
// JARM probe specifications (ported 1:1 from jarm.py)
// ============================================================

/// TLS version a probe negotiates for. Mirrors jarm.py's version strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsVersion {
    Tls1_1,
    Tls1_2,
    Tls1_3,
}

/// Cipher list selection. Mirrors jarm.py's `cipher_list` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherList {
    All,
    No1_3,
}

/// Cipher ordering transform. Mirrors jarm.py's `cipher_order` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherOrder {
    Forward,
    Reverse,
    TopHalf,
    BottomHalf,
    MiddleOut,
}

/// GREASE inclusion. Mirrors jarm.py's `grease` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grease {
    On,
    Off,
}

/// ALPN selection. Mirrors jarm.py's `alpn` argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alpn {
    Rare,
    All,
}

/// Ordering applied to the *value lists inside* the ALPN and
/// `supported_versions` extensions. Mirrors jarm.py's `extension_orders`
/// (`jarm_details[8]`).
///
/// It does NOT reorder the extension block itself: `get_extensions()` emits
/// extensions in one fixed order and only passes this transform to
/// `app_layer_proto_negotiation()` and `supported_versions()`. Reversing the
/// whole extension list — as the previous implementation did — produced a
/// ClientHello that no server sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExtOrder {
    Forward,
    Reverse,
}

/// Which `supported_versions` list a probe offers. Mirrors jarm.py's `support`
/// argument (`jarm_details[7]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Support {
    /// "1.2_support" — `0301,0302,0303` (no TLS 1.3).
    Tls1_2,
    /// "1.3_support" — `0301,0302,0303,0304`.
    Tls1_3,
    /// "no_support" — the extension is omitted entirely.
    None,
}

/// A single JARM probe specification.
#[derive(Clone, Copy, Debug)]
struct ProbeSpec {
    /// The host the probe connects to — jarm.py always sends it as SNI.
    host: &'static [u8],
    version: TlsVersion,
    ciphers: CipherList,
    cipher_order: CipherOrder,
    grease: Grease,
    alpn: Alpn,
    ext_order: ExtOrder,
    support: Support,
}

/// The 10 JARM probes, in the exact order and configuration jarm.py uses.
/// (host/port are filled in at connect time.)
const JARM_PROBES: [ProbeSpec; 10] = [
    // tls1_2_forward — jarm.py: [TLS_1.2, ALL, FORWARD, NO_GREASE, APLN,
    // 1.2_SUPPORT, REVERSE]. The *cipher* order is FORWARD; the extension
    // *value* order is REVERSE.
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_2,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::Forward,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Reverse,
        support: Support::Tls1_2,
    },
    // tls1_2_reverse
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_2,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::Reverse,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Forward,
        support: Support::Tls1_2,
    },
    // tls1_2_top_half
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_2,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::TopHalf,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Forward,
        support: Support::None,
    },
    // tls1_2_bottom_half
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_2,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::BottomHalf,
        grease: Grease::Off,
        alpn: Alpn::Rare,
        ext_order: ExtOrder::Forward,
        support: Support::None,
    },
    // tls1_2_middle_out
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_2,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::MiddleOut,
        grease: Grease::On,
        alpn: Alpn::Rare,
        ext_order: ExtOrder::Reverse,
        support: Support::None,
    },
    // tls1_1_middle_out — despite the name jarm.py sends "TLS_1.1" with
    // cipher_order FORWARD, extension_order FORWARD, and the NO_SUPPORT
    // extension set. (The comment in the previous table also mislabelled this
    // probe as the `No1_3` cipher list; jarm.py uses `ALL` here.)
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_1,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::Forward,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Forward,
        support: Support::None,
    },
    // tls1_3_forward
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_3,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::Forward,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Reverse,
        support: Support::Tls1_3,
    },
    // tls1_3_reverse
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_3,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::Reverse,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Forward,
        support: Support::Tls1_3,
    },
    // tls1_3_invalid — NO1.3 ciphers (no TLS 1.3 suites offered at all).
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_3,
        ciphers: CipherList::No1_3,
        cipher_order: CipherOrder::Forward,
        grease: Grease::Off,
        alpn: Alpn::All,
        ext_order: ExtOrder::Forward,
        support: Support::Tls1_3,
    },
    // tls1_3_middle_out
    ProbeSpec {
        host: b"localhost",
        version: TlsVersion::Tls1_3,
        ciphers: CipherList::All,
        cipher_order: CipherOrder::MiddleOut,
        grease: Grease::On,
        alpn: Alpn::All,
        ext_order: ExtOrder::Reverse,
        support: Support::Tls1_3,
    },
];

// ============================================================
// Cipher / extension byte tables (from jarm.py)
// ============================================================

/// GREASE values jarm.py randomly draws from. We pick deterministically
/// (jarm.py uses random.choice, but the value is excluded from the hash, so
/// any valid GREASE value is equivalent for fingerprint comparability).
const GREASE_VALUE: [u8; 2] = [0x0a, 0x0a];

/// "ALL" cipher list (each entry is a 2-byte cipher suite), in jarm.py order.
const CIPHERS_ALL: &[[u8; 2]] = &[
    [0x00, 0x16],
    [0x00, 0x33],
    [0x00, 0x67],
    [0xc0, 0x9e],
    [0xc0, 0xa2],
    [0x00, 0x9e],
    [0x00, 0x39],
    [0x00, 0x6b],
    [0xc0, 0x9f],
    [0xc0, 0xa3],
    [0x00, 0x9f],
    [0x00, 0x45],
    [0x00, 0xbe],
    [0x00, 0x88],
    [0x00, 0xc4],
    [0x00, 0x9a],
    [0xc0, 0x08],
    [0xc0, 0x09],
    [0xc0, 0x23],
    [0xc0, 0xac],
    [0xc0, 0xae],
    [0xc0, 0x2b],
    [0xc0, 0x0a],
    [0xc0, 0x24],
    [0xc0, 0xad],
    [0xc0, 0xaf],
    [0xc0, 0x2c],
    [0xc0, 0x72],
    [0xc0, 0x73],
    [0xcc, 0xa9],
    [0x13, 0x02],
    [0x13, 0x01],
    [0xcc, 0x14],
    [0xc0, 0x07],
    [0xc0, 0x12],
    [0xc0, 0x13],
    [0xc0, 0x27],
    [0xc0, 0x2f],
    [0xc0, 0x14],
    [0xc0, 0x28],
    [0xc0, 0x30],
    [0xc0, 0x60],
    [0xc0, 0x61],
    [0xc0, 0x76],
    [0xc0, 0x77],
    [0xcc, 0xa8],
    [0x13, 0x05],
    [0x13, 0x04],
    [0x13, 0x03],
    [0xcc, 0x13],
    [0xc0, 0x11],
    [0x00, 0x0a],
    [0x00, 0x2f],
    [0x00, 0x3c],
    [0xc0, 0x9c],
    [0xc0, 0xa0],
    [0x00, 0x9c],
    [0x00, 0x35],
    [0x00, 0x3d],
    [0xc0, 0x9d],
    [0xc0, 0xa1],
    [0x00, 0x9d],
    [0x00, 0x41],
    [0x00, 0xba],
    [0x00, 0x84],
    [0x00, 0xc0],
    [0x00, 0x07],
    [0x00, 0x04],
    [0x00, 0x05],
];

/// "NO1.3" cipher list — jarm.py's ALL list with the TLS 1.3 suites removed
/// (0x1301..0x1305). Same ordering otherwise.
const CIPHERS_NO13: &[[u8; 2]] = &[
    [0x00, 0x16],
    [0x00, 0x33],
    [0x00, 0x67],
    [0xc0, 0x9e],
    [0xc0, 0xa2],
    [0x00, 0x9e],
    [0x00, 0x39],
    [0x00, 0x6b],
    [0xc0, 0x9f],
    [0xc0, 0xa3],
    [0x00, 0x9f],
    [0x00, 0x45],
    [0x00, 0xbe],
    [0x00, 0x88],
    [0x00, 0xc4],
    [0x00, 0x9a],
    [0xc0, 0x08],
    [0xc0, 0x09],
    [0xc0, 0x23],
    [0xc0, 0xac],
    [0xc0, 0xae],
    [0xc0, 0x2b],
    [0xc0, 0x0a],
    [0xc0, 0x24],
    [0xc0, 0xad],
    [0xc0, 0xaf],
    [0xc0, 0x2c],
    [0xc0, 0x72],
    [0xc0, 0x73],
    [0xcc, 0xa9],
    [0xcc, 0x14],
    [0xc0, 0x07],
    [0xc0, 0x12],
    [0xc0, 0x13],
    [0xc0, 0x27],
    [0xc0, 0x2f],
    [0xc0, 0x14],
    [0xc0, 0x28],
    [0xc0, 0x30],
    [0xc0, 0x60],
    [0xc0, 0x61],
    [0xc0, 0x76],
    [0xc0, 0x77],
    [0xcc, 0xa8],
    [0xcc, 0x13],
    [0xc0, 0x11],
    [0x00, 0x0a],
    [0x00, 0x2f],
    [0x00, 0x3c],
    [0xc0, 0x9c],
    [0xc0, 0xa0],
    [0x00, 0x9c],
    [0x00, 0x35],
    [0x00, 0x3d],
    [0xc0, 0x9d],
    [0xc0, 0xa1],
    [0x00, 0x9d],
    [0x00, 0x41],
    [0x00, 0xba],
    [0x00, 0x84],
    [0x00, 0xc0],
    [0x00, 0x07],
    [0x00, 0x04],
    [0x00, 0x05],
];

// ============================================================
// ClientHello construction
// ============================================================

/// jarm.py's `cipher_mung` — the four non-FORWARD orderings, ported exactly:
///
/// ```python
/// if request == "REVERSE":      output = ciphers[::-1]
/// elif request == "BOTTOM_HALF": output = ciphers[len//2 + (1 if odd else 0):]
/// elif request == "TOP_HALF":
///     if odd: output.append(ciphers[len//2])
///     output += cipher_mung(cipher_mung(ciphers, "REVERSE"), "BOTTOM_HALF")
/// elif request == "MIDDLE_OUT":
///     middle = len//2
///     if odd: output.append(ciphers[middle])
///             for i in 1..middle+1: output += ciphers[middle+i], ciphers[middle-i]
///     else:    for i in 1..middle+1: output += ciphers[middle-1+i], ciphers[middle-i]
/// ```
///
/// The previous implementation had `TopHalf` and `BottomHalf` reversed, and
/// `BottomHalf` was computing the *front* half, which is neither of jarm.py's
/// two definitions. Every transformed probe therefore sent a different cipher
/// list than the reference.
fn cipher_mung(list: &[[u8; 2]], request: CipherOrder) -> Vec<[u8; 2]> {
    let len = list.len();
    let mut out: Vec<[u8; 2]> = Vec::with_capacity(len);
    match request {
        CipherOrder::Forward => out.extend_from_slice(list),
        CipherOrder::Reverse => {
            out.extend_from_slice(&list.iter().rev().copied().collect::<Vec<_>>())
        }
        CipherOrder::BottomHalf => {
            // jarm.py: ciphers[len/2:] when even, ciphers[len/2 + 1:] when odd
            // — the BACK half, dropping the middle element for odd lengths.
            let half = if len % 2 == 1 { len / 2 + 1 } else { len / 2 };
            if let Some(rest) = list.get(half..) {
                out.extend_from_slice(rest);
            }
        }
        CipherOrder::TopHalf => {
            // jarm.py: for odd lengths the middle element, THEN the bottom half
            // of the REVERSED list. (Note the composition, which is not the
            // same as the reverse of the back half.)
            if len % 2 == 1 {
                if let Some(mid) = list.get(len / 2) {
                    out.push(*mid);
                }
            }
            let reversed: Vec<[u8; 2]> = list.iter().rev().copied().collect();
            let inner = cipher_mung(&reversed, CipherOrder::BottomHalf);
            out.extend_from_slice(&inner);
        }
        CipherOrder::MiddleOut => {
            if len == 0 {
                return out;
            }
            let middle = len / 2;
            if len % 2 == 1 {
                if let Some(mid) = list.get(middle) {
                    out.push(*mid);
                }
                for i in 1..=middle {
                    if let Some(r) = list.get(middle + i) {
                        out.push(*r);
                    }
                    if let Some(l) = list.get(middle - i) {
                        out.push(*l);
                    }
                }
            } else {
                for i in 1..=middle {
                    if let Some(r) = list.get(middle - 1 + i) {
                        out.push(*r);
                    }
                    if let Some(l) = list.get(middle - i) {
                        out.push(*l);
                    }
                }
            }
        }
    }
    out
}

/// Build the list of 2-byte cipher suites for a probe (selection + ordering +
/// optional GREASE prefix), as a flat byte vector.
fn build_ciphers(spec: &ProbeSpec) -> Vec<u8> {
    let base: &[[u8; 2]] = match spec.ciphers {
        CipherList::All => CIPHERS_ALL,
        CipherList::No1_3 => CIPHERS_NO13,
    };
    let list = if spec.cipher_order == CipherOrder::Forward {
        base.to_vec()
    } else {
        cipher_mung(base, spec.cipher_order)
    };

    let mut bytes = Vec::with_capacity(list.len() * 2 + 2);
    if spec.grease == Grease::On {
        bytes.extend_from_slice(&GREASE_VALUE);
    }
    for c in &list {
        bytes.extend_from_slice(c);
    }
    bytes
}

/// Build the supported_versions extension body for a probe.
fn ext_supported_versions(spec: &ProbeSpec) -> Vec<u8> {
    // Extension 0x002b: supported_versions.
    //
    // The version list is chosen by jarm.py's SUPPORT argument:
    //   "1.2_SUPPORT" → 0301, 0302, 0303   (no TLS 1.3 offered)
    //   "1.3_SUPPORT" → 0301, 0302, 0303, 0304
    // and the list is then ordered by `extension_orders` (jarm_details[8]).
    let mut versions: Vec<[u8; 2]> = match spec.support {
        Support::Tls1_2 => vec![[0x03, 0x01], [0x03, 0x02], [0x03, 0x03]],
        Support::Tls1_3 => vec![[0x03, 0x01], [0x03, 0x02], [0x03, 0x03], [0x03, 0x04]],
        // `build_extensions` never calls this for NO_SUPPORT.
        Support::None => vec![[0x03, 0x01], [0x03, 0x02], [0x03, 0x03]],
    };
    if spec.ext_order == ExtOrder::Reverse {
        versions.reverse();
    }
    let mut body: Vec<u8> = Vec::with_capacity(versions.len() * 2 + 3);
    if spec.grease == Grease::On {
        body.extend_from_slice(&GREASE_VALUE);
    }
    for v in &versions {
        body.extend_from_slice(v);
    }
    let mut ext = Vec::with_capacity(body.len() + 5);
    ext.extend_from_slice(&[0x00, 0x2b]);
    // ext length = 1 (list length byte) + body
    let body_len_u8 = u8::try_from(body.len()).unwrap_or(u8::MAX);
    let inner_len = u16::try_from(body.len().saturating_add(1)).unwrap_or(u16::MAX);
    ext.extend_from_slice(&u16_be(inner_len));
    ext.push(body_len_u8);
    ext.extend_from_slice(&body);
    ext
}

/// Build the ALPN extension body for a probe.
fn ext_alpn(spec: &ProbeSpec) -> Vec<u8> {
    // jarm.py's `RARE_APLN` (7 protocols — "removes h2 and http/1.1") and the
    // `APLN` default (9 protocols). These are the literals from
    // `app_layer_proto_negotiation()`; the previous 18/20-entry lists came from
    // an unrelated source (stun/webrtc/ftp/imap/coap/xmpp/acme-tls).
    let rare: &[&[u8]] = &[
        b"http/0.9",
        b"http/1.0",
        b"spdy/1",
        b"spdy/2",
        b"spdy/3",
        b"h2c",
        b"hq",
    ];
    let all: &[&[u8]] = &[
        b"http/0.9",
        b"http/1.0",
        b"http/1.1",
        b"spdy/1",
        b"spdy/2",
        b"spdy/3",
        b"h2",
        b"h2c",
        b"hq",
    ];
    let mut list: Vec<&[u8]> = match spec.alpn {
        Alpn::All => all.to_vec(),
        Alpn::Rare => rare.to_vec(),
    };
    if spec.ext_order != ExtOrder::Forward {
        list.reverse();
    }
    let mut alpn_list = Vec::new();
    for p in &list {
        alpn_list.push(u8::try_from(p.len()).unwrap_or(u8::MAX));
        alpn_list.extend_from_slice(p);
    }
    let mut ext = Vec::with_capacity(alpn_list.len() + 6);
    ext.extend_from_slice(&[0x00, 0x10]); // ALPN extension id
    let alpn_len = u16::try_from(alpn_list.len()).unwrap_or(u16::MAX);
    let inner_len = alpn_len.saturating_add(2); // + 2 for the ALPN list-length field
    ext.extend_from_slice(&u16_be(inner_len));
    ext.extend_from_slice(&u16_be(alpn_len));
    ext.extend_from_slice(&alpn_list);
    ext
}

/// Build the extension block, in jarm.py's fixed order (`get_extensions()`).
///
/// jarm.py concatenates the extensions in ONE fixed order and only applies the
/// `extension_order` transform to the value lists *inside* ALPN and
/// `supported_versions`. Two extensions the previous implementation omitted
/// are always present in jarm.py: `max_fragment_length` (0x0001) and, when
/// GREASE is on, the GREASE extension itself (`<grease> 0x0000`, emitted
/// *before* the server_name extension).
fn build_extensions(spec: &ProbeSpec, sni: &[u8]) -> Vec<u8> {
    let mut all: Vec<u8> = Vec::new();

    // GREASE extension: `<grease> 0x0000`, emitted first and only when the
    // probe asks for GREASE.
    if spec.grease == Grease::On {
        all.extend_from_slice(&GREASE_VALUE);
        all.extend_from_slice(&[0x00, 0x00]);
    }

    // server_name (0x0000) — always the host the probe is run against.
    all.extend_from_slice(&ext_server_name(sni));

    // extended_master_secret (0x0017), empty.
    all.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    // max_fragment_length (0x0001) value 0x01 — ALWAYS present in jarm.py.
    all.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x01]);
    // renegotiation_info (0xff01) value 0x00.
    all.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    // supported_groups (0x000a): exactly the 4 groups jarm.py sends.
    all.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
    ]);
    // ec_point_formats (0x000b): 01 00.
    all.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // session_ticket (0x0023), empty.
    all.extend_from_slice(&[0x00, 0x23, 0x00, 0x00]);

    // ALPN (0x0010) — value list ordered by ext_order.
    all.extend_from_slice(&ext_alpn(spec));

    // signature_algorithms (0x000d) — jarm.py's literal list (9 algorithms).
    all.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
    ]);

    // key_share (0x0033) — GREASE key share added when GREASE is on.
    all.extend_from_slice(&ext_key_share(spec));

    // psk_key_exchange_modes (0x002d): 01 01.
    all.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    // supported_versions (0x002b) — included when jarm.py's `version` is
    // TLS 1.3 OR the probe declares 1.2_SUPPORT / 1.3_SUPPORT.
    if spec.version == TlsVersion::Tls1_3
        || matches!(spec.support, Support::Tls1_2 | Support::Tls1_3)
    {
        all.extend_from_slice(&ext_supported_versions(spec));
    }

    // Extension block: 2-byte total length + the concatenated extensions.
    let mut out = Vec::with_capacity(all.len() + 2);
    out.extend_from_slice(&u16_be(u16::try_from(all.len()).unwrap_or(u16::MAX)));
    out.extend_from_slice(&all);
    out
}

/// The server_name (SNI) extension, exactly as jarm.py builds it:
/// `0000 | len+5 | len+3 | 00 | len | host`.
/// Caps `host` at 255 bytes (RFC 1035 max hostname length is 253) so length
/// fields can never overflow `u16`.
fn ext_server_name(host: &[u8]) -> Vec<u8> {
    let capped = host.get(..host.len().min(255)).unwrap_or(host);
    let hlen = u16::try_from(capped.len()).unwrap_or(255);
    let mut ext = Vec::with_capacity(capped.len() + 11);
    ext.extend_from_slice(&[0x00, 0x00]);
    ext.extend_from_slice(&u16_be(hlen.saturating_add(5)));
    ext.extend_from_slice(&u16_be(hlen.saturating_add(3)));
    ext.push(0x00);
    ext.extend_from_slice(&u16_be(hlen));
    ext.extend_from_slice(capped);
    ext
}

/// key_share (0x0033) extension with a single x25519 entry (32-byte zero key),
/// optionally GREASE-prefixed (empty-key GREASE entry).
fn ext_key_share(spec: &ProbeSpec) -> Vec<u8> {
    // Extension 0x0033. jarm.py prepends a GREASE key-share entry
    // (`<grease> 0x0001 0x00`) when GREASE is enabled, then the x25519 share.
    let mut body: Vec<u8> = Vec::with_capacity(2 + 2 + 4 + 32);
    if spec.grease == Grease::On {
        body.extend_from_slice(&GREASE_VALUE);
        body.extend_from_slice(&[0x00, 0x01]);
        body.push(0x00);
    }
    body.extend_from_slice(&[0x00, 0x1d]); // group x25519
    body.extend_from_slice(&[0x00, 0x20]); // key exchange length = 32
    // jarm.py uses a random 32-byte key; zeroed here because the key exchange
    // is not part of the fingerprint (the hash is derived from the response).
    body.extend_from_slice(&[0u8; 32]);

    let mut ext = Vec::with_capacity(body.len() + 4);
    ext.extend_from_slice(&[0x00, 0x33]);
    let body_len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    let inner_len = body_len.saturating_add(2);
    ext.extend_from_slice(&u16_be(inner_len));
    ext.extend_from_slice(&u16_be(body_len));
    ext.extend_from_slice(&body);
    ext
}

/// Big-endian 2-byte encoding.
#[inline]
fn u16_be(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// Big-endian 3-byte (24-bit) encoding for TLS handshake message lengths.
#[inline]
fn u24_be(len: usize) -> [u8; 3] {
    let clamped = u32::try_from(len).unwrap_or(0x00ff_ffff).min(0x00ff_ffff);
    let [_, b1, b2, b3] = clamped.to_be_bytes();
    [b1, b2, b3]
}

/// Decode a 2-byte big-endian unsigned integer from a slice at `offset`.
#[inline]
fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let pair: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(pair))
}

/// Decode a 3-byte big-endian unsigned integer (24-bit TLS length) at `offset`.
#[inline]
fn read_u24_be(bytes: &[u8], offset: usize) -> Option<usize> {
    let end = offset.checked_add(3)?;
    let tri: [u8; 3] = bytes.get(offset..end)?.try_into().ok()?;
    let [b0, b1, b2] = tri;
    Some((usize::from(b0) << 16) | (usize::from(b1) << 8) | usize::from(b2))
}

/// Build a complete TLS ClientHello record for one JARM probe using the
/// target hostname as SNI (falling back to `spec.host` when empty).
fn build_client_hello_with_sni(spec: &ProbeSpec, sni: &[u8]) -> Vec<u8> {
    let effective_sni = if sni.is_empty() { spec.host } else { sni };
    // Handshake body (ClientHello), then wrapped in a handshake header, then a
    // TLS record header.

    // client_version: the legacy_version in the ClientHello body. jarm.py's
    // `packet_building` sets it to the probe's own version (0302 for TLS 1.1,
    // 0303 for TLS 1.2, 0303 for TLS 1.3).
    let mut body = Vec::new();
    let client_version: [u8; 2] = match spec.version {
        TlsVersion::Tls1_1 => [0x03, 0x02],
        TlsVersion::Tls1_2 | TlsVersion::Tls1_3 => [0x03, 0x03],
    };
    body.extend_from_slice(&client_version);

    // 32-byte client random — zeroed (excluded from the hash, deterministic).
    body.extend_from_slice(&[0u8; 32]);

    // session_id: jarm.py uses a 32-byte session id.
    body.push(0x20);
    body.extend_from_slice(&[0u8; 32]);

    // cipher suites
    let ciphers = build_ciphers(spec);
    body.extend_from_slice(&u16_be(u16::try_from(ciphers.len()).unwrap_or(u16::MAX)));
    body.extend_from_slice(&ciphers);

    // compression methods: 01 00 (null)
    body.push(0x01);
    body.push(0x00);

    // extensions
    let extensions = build_extensions(spec, effective_sni);
    body.extend_from_slice(&extensions);

    // Handshake header: type (0x01 ClientHello) + 3-byte length.
    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(0x01);
    handshake.extend_from_slice(&u24_be(body.len()));
    handshake.extend_from_slice(&body);

    // TLS record header: content type 0x16 (handshake). jarm.py's
    // `packet_building` sends the record version 0x0301 for TLS 1.3 and for
    // TLS 1 / TLS 1.1, 0x0303 for TLS 1.2 and 0x0300 for SSLv3.
    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(0x16);
    let record_version: [u8; 2] = match spec.version {
        TlsVersion::Tls1_1 => [0x03, 0x01],
        TlsVersion::Tls1_2 => [0x03, 0x03],
        TlsVersion::Tls1_3 => [0x03, 0x01],
    };
    record.extend_from_slice(&record_version);
    record.extend_from_slice(&u16_be(u16::try_from(handshake.len()).unwrap_or(u16::MAX)));
    record.extend_from_slice(&handshake);
    record
}

/// Build a ClientHello using `spec.host` as SNI (convenience for tests).
#[cfg(test)]
fn build_client_hello(spec: &ProbeSpec) -> Vec<u8> {
    build_client_hello_with_sni(spec, spec.host)
}

// ============================================================
// ServerHello parsing
// ============================================================

/// RFC 8446 §4.1.3 HelloRetryRequest sentinel in the ServerHello `random`
/// field. A HelloRetryRequest arrives as a ServerHello (type 0x02) but is not
/// the final ServerHello; its negotiated version lives in
/// `supported_versions`, not in the legacy version field (always 0x0303).
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8A, 0x02, 0xFF, 0x16, 0xB8, 0xCA,
    0x6B, 0xBA, 0x24, 0x3D, 0x89, 0x22, 0xE4, 0x4A, 0x9C, 0xE7, 0x29, 0x72, 0x2E, 0xCF, 0x85, 0x4C,
];

/// Parsed ServerHello fields needed for JARM (and JA3S).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ServerHello {
    /// Legacy TLS version from the ServerHello body (e.g. 0x0303). For
    /// TLS 1.3 this stays 0x0303; the actually negotiated version is in
    /// `supported_version`.
    pub version: [u8; 2],
    /// Version selected via the `supported_versions` extension (0x002b),
    /// when the ServerHello carries one (TLS 1.3 / HelloRetryRequest).
    pub supported_version: Option<[u8; 2]>,
    /// True when this ServerHello is a HelloRetryRequest (RFC 8446 sentinel
    /// random).
    pub hello_retry_request: bool,
    /// Selected cipher suite (2 bytes).
    pub cipher: [u8; 2],
    /// Ordered list of extension type ids present in the ServerHello.
    pub extensions: Vec<u16>,
    /// Raw body of the ALPN extension (0x0010), if present. jarm.py hashes
    /// `values[i][3:]` — the first protocol name after the 2-byte list length
    /// and the 1-byte protocol length.
    pub alpn: Option<Vec<u8>>,
}

impl ServerHello {
    /// The version actually negotiated: the `supported_versions` selection
    /// when present (TLS 1.3), otherwise the legacy version field. JARM's
    /// version segment must use this — a TLS 1.3 ServerHello always carries
    /// legacy 0x0303, so fingerprinting the legacy field misreports every
    /// TLS 1.3 server as TLS 1.2.
    pub(crate) fn negotiated_version(&self) -> [u8; 2] {
        match self.supported_version {
            Some(v) => v,
            None => self.version,
        }
    }
}

/// A single JARM probe outcome. An unreachable / alerting / closing target
/// degrades to `Self::empty()` — never a panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProbeResult {
    /// `"<cipher_hex>|<version_hex>"` (e.g. "c030|0303") or empty on failure.
    cipher_and_version: String,
    /// The negotiated ALPN protocol, as jarm.py's `find_extension` returns it
    /// (the first protocol name in the ALPN list), or empty
    /// when the ServerHello carries no ALPN extension. This is one of the
    /// three components jarm.py hashes.
    alpn: String,
    /// The extension-type list, hyphen-joined (jarm.py's `components[3]`).
    extension_hash: String,
}

impl ProbeResult {
    /// Result for an unreachable / failed probe — the canonical "no response"
    /// marker jarm.py represents as a run of zeros.
    pub(crate) fn empty() -> Self {
        Self {
            cipher_and_version: String::new(),
            alpn: String::new(),
            extension_hash: String::new(),
        }
    }

    /// True if this probe elicited a parseable ServerHello (i.e. the server
    /// negotiated a cipher/version, rather than the connection failing).
    pub(crate) fn responded(&self) -> bool {
        !self.cipher_and_version.is_empty()
    }
}

/// Parse a raw ServerHello handshake message (the bytes *inside* the TLS
/// record, starting at the handshake-type byte 0x02) into [`ServerHello`].
///
/// Bounds-safe: every read uses checked slicing; truncated or garbage input
/// returns `None` rather than panicking.
fn parse_server_hello(handshake: &[u8]) -> Option<ServerHello> {
    // Handshake header: type(1) + length(3).
    let htype = *handshake.first()?;
    if htype != 0x02 {
        return None; // not a ServerHello (could be an alert or other message)
    }
    let body_len = read_u24_be(handshake, 1)?;
    let body_end = 4usize.checked_add(body_len)?;
    let body = handshake.get(4..body_end)?;

    // ServerHello body:
    //   version(2) + random(32) + session_id_len(1) + session_id +
    //   cipher_suite(2) + compression(1) + [extensions...]
    let version: [u8; 2] = body.get(0..2)?.try_into().ok()?;
    let hello_retry_request = body
        .get(2..34)
        .is_some_and(|random| random == HELLO_RETRY_REQUEST_RANDOM.as_slice());
    let sid_len = usize::from(*body.get(34)?);
    let mut cursor = 35usize.checked_add(sid_len)?;
    let cipher_end = cursor.checked_add(2)?;
    let cipher: [u8; 2] = body.get(cursor..cipher_end)?.try_into().ok()?;
    cursor = cipher_end.checked_add(1)?; // compression method (1)

    // Extensions are optional.
    let mut extensions = Vec::new();
    let mut alpn: Option<Vec<u8>> = None;
    let mut supported_version: Option<[u8; 2]> = None;
    if let Some(ext_total_u16) = read_u16_be(body, cursor) {
        let ext_total = usize::from(ext_total_u16);
        cursor = cursor.checked_add(2)?;
        let ext_end = cursor.checked_add(ext_total)?;
        let ext_block = body.get(cursor..ext_end.min(body.len()))?;
        let mut i = 0usize;
        while i.saturating_add(4) <= ext_block.len() {
            let id = read_u16_be(ext_block, i)?;
            let elen = usize::from(read_u16_be(ext_block, i.checked_add(2)?)?);
            extensions.push(id);
            let start = i.checked_add(4)?;
            let val_end = start.saturating_add(elen).min(ext_block.len());
            if id == 0x0010
                && let Some(value) = ext_block.get(start..val_end)
            {
                alpn = Some(value.to_vec());
            }
            if id == 0x002b
                && let Some(value) = ext_block.get(start..val_end)
                && let Some(selected) = value.get(..2)
            {
                match selected.try_into() {
                    Ok(v) => supported_version = Some(v),
                    Err(e) => {
                        tracing::trace!("supported_versions value too short: {}", e);
                    }
                }
            }
            i = start.checked_add(elen)?;
        }
    }

    Some(ServerHello {
        version,
        supported_version,
        hello_retry_request,
        cipher,
        extensions,
        alpn,
    })
}

/// True when `buf` contains a complete TLS Alert record (type 0x15) carrying a
/// fatal alert (level 0x02). Used by `run_probe_inner` to stop reading
/// immediately instead of waiting for the full timeout when a server rejects
/// a probe (e.g. TLS 1.1 or NO1.3) without closing the TCP connection.
fn has_fatal_alert(buf: &[u8]) -> bool {
    let mut offset = 0usize;
    while let Some(header) = buf.get(offset..offset.saturating_add(5)) {
        if header.len() < 5 {
            break;
        }
        let Some(&ctype) = header.first() else {
            break;
        };
        let Some(rec_len_u16) = read_u16_be(header, 3) else {
            break;
        };
        let rec_len = usize::from(rec_len_u16);
        let payload_start = offset.saturating_add(5);
        let payload_end = payload_start.saturating_add(rec_len);
        if payload_end > buf.len() {
            break;
        }
        if ctype == 0x15
            && let Some(payload) = buf.get(payload_start..payload_end)
            && payload.first() == Some(&0x02)
        {
            return true;
        }
        offset = payload_end;
    }
    false
}

/// Reassemble complete handshake messages from a buffer of TLS records.
fn reassemble_handshake_messages(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut stream: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    while let Some(header) = buf.get(offset..offset.saturating_add(5)) {
        if header.len() < 5 {
            break;
        }
        let Some(&ctype) = header.first() else {
            break;
        };
        let Some(rec_len_u16) = read_u16_be(header, 3) else {
            break;
        };
        let rec_len = usize::from(rec_len_u16);
        let payload_start = offset.saturating_add(5);
        let available_end = buf.len();
        let present_end = payload_start.saturating_add(rec_len).min(available_end);
        if ctype == 0x16
            && let Some(payload) = buf.get(payload_start..present_end)
        {
            stream.extend_from_slice(payload);
        }
        if present_end < payload_start.saturating_add(rec_len) {
            break; // incomplete trailing record — reassemble what we have
        }
        offset = present_end;
    }

    let mut messages = Vec::new();
    let mut pos = 0usize;
    while pos.saturating_add(4) <= stream.len() {
        let Some(body_len) = read_u24_be(&stream, pos.saturating_add(1)) else {
            break;
        };
        let msg_end = match pos.checked_add(4).and_then(|p| p.checked_add(body_len)) {
            Some(end) => end,
            None => break,
        };
        match stream.get(pos..msg_end) {
            Some(msg) => {
                messages.push(msg.to_vec());
                pos = msg_end;
            }
            None => break, // incomplete trailing handshake message
        }
    }
    messages
}

/// Pick the ServerHello to fingerprint from reassembled handshake messages:
/// the first non-HelloRetryRequest ServerHello when one is present, otherwise
/// the first ServerHello of any kind (a lone HelloRetryRequest still carries
/// the negotiated version + selected group via `supported_versions`).
fn select_server_hello(messages: &[Vec<u8>]) -> Option<ServerHello> {
    let mut fallback: Option<ServerHello> = None;
    for msg in messages {
        let Some(sh) = parse_server_hello(msg) else {
            continue;
        };
        if !sh.hello_retry_request {
            return Some(sh);
        }
        if fallback.is_none() {
            fallback = Some(sh);
        }
    }
    fallback
}

// ============================================================
// JARM hashing
// ============================================================

/// Turn a parsed ServerHello into a [`ProbeResult`] using jarm.py's scheme:
/// cipher hex + version hex, plus an extension hash string.
fn server_hello_to_probe(sh: &ServerHello) -> ProbeResult {
    let cipher_hex = hex2(sh.cipher);
    // JARM's version segment is the *negotiated* version: for TLS 1.3 the
    // legacy ServerHello version is always 0x0303, so using it would
    // fingerprint every TLS 1.3 server as TLS 1.2.
    let version_hex = hex2(sh.negotiated_version());
    // jarm.py's `components[3]`: the extension type list, hyphen-joined.
    let ext_list: String = sh
        .extensions
        .iter()
        .map(|id| format!("{id:04x}"))
        .collect::<Vec<_>>()
        .join("-");
    // jarm.py's second hash component: the negotiated protocol name, ASCII.
    let alpn: String = match sh.alpn.as_deref().and_then(|body| body.get(3..)) {
        Some(proto) if !proto.is_empty() => String::from_utf8_lossy(proto).into_owned(),
        _ => String::new(),
    };
    ProbeResult {
        cipher_and_version: format!("{cipher_hex}|{version_hex}"),
        alpn,
        extension_hash: ext_list,
    }
}

/// Two-byte → 4-char lowercase hex.
fn hex2(b: [u8; 2]) -> String {
    let [hi, lo] = b;
    format!("{hi:02x}{lo:02x}")
}

/// Assemble the final 62-character JARM hash from the 10 per-probe results.
///
/// jarm.py: the first 30 chars are a fuzzy hash over the (cipher, version)
/// pairs; the last 32 chars are the first 32 hex chars of the SHA-256 of the
/// concatenated extension-hash material. An all-empty set of probes yields the
/// canonical all-zero JARM hash.
/// jarm.py's `cipher_bytes()` — the 1-based index of the negotiated cipher in
/// jarm.py's SORTED 69-entry cipher table, formatted as 2 lowercase hex chars.
///
/// The previous implementation indexed `CIPHERS_ALL` (jarm.py's *sender* list,
/// in its own unsorted order), so 68 of 69 mappings differed — e.g. `c02f`
/// (the single most common TLS 1.2 suite) as index 24 instead of 28.
const JARM_CIPHERS_SORTED: &[[u8; 2]] = &[
    [0x00, 0x04],
    [0x00, 0x05],
    [0x00, 0x07],
    [0x00, 0x0a],
    [0x00, 0x16],
    [0x00, 0x2f],
    [0x00, 0x33],
    [0x00, 0x35],
    [0x00, 0x39],
    [0x00, 0x3c],
    [0x00, 0x3d],
    [0x00, 0x41],
    [0x00, 0x45],
    [0x00, 0x67],
    [0x00, 0x6b],
    [0x00, 0x84],
    [0x00, 0x88],
    [0x00, 0x9a],
    [0x00, 0x9c],
    [0x00, 0x9d],
    [0x00, 0x9e],
    [0x00, 0x9f],
    [0x00, 0xba],
    [0x00, 0xbe],
    [0x00, 0xc0],
    [0x00, 0xc4],
    [0xc0, 0x07],
    [0xc0, 0x08],
    [0xc0, 0x09],
    [0xc0, 0x0a],
    [0xc0, 0x11],
    [0xc0, 0x12],
    [0xc0, 0x13],
    [0xc0, 0x14],
    [0xc0, 0x23],
    [0xc0, 0x24],
    [0xc0, 0x27],
    [0xc0, 0x28],
    [0xc0, 0x2b],
    [0xc0, 0x2c],
    [0xc0, 0x2f],
    [0xc0, 0x30],
    [0xc0, 0x60],
    [0xc0, 0x61],
    [0xc0, 0x72],
    [0xc0, 0x73],
    [0xc0, 0x76],
    [0xc0, 0x77],
    [0xc0, 0x9c],
    [0xc0, 0x9d],
    [0xc0, 0x9e],
    [0xc0, 0x9f],
    [0xc0, 0xa0],
    [0xc0, 0xa1],
    [0xc0, 0xa2],
    [0xc0, 0xa3],
    [0xc0, 0xac],
    [0xc0, 0xad],
    [0xc0, 0xae],
    [0xc0, 0xaf],
    [0xcc, 0x13],
    [0xcc, 0x14],
    [0xcc, 0xa8],
    [0xcc, 0xa9],
    [0x13, 0x01],
    [0x13, 0x02],
    [0x13, 0x03],
    [0x13, 0x04],
    [0x13, 0x05],
];

/// Two hex chars for the cipher index into [`JARM_CIPHERS_SORTED`].
/// Matches `jarm.py`'s `cipher_bytes()`: an empty cipher (failed/unanswered
/// probe) encodes as `"00"`; an unknown non-empty cipher falls past the end
/// of the 69-entry table (`"46"` = 70).
fn cipher_index_code(cipher_hex: &str) -> String {
    if cipher_hex.is_empty() {
        return "00".to_string();
    }
    let mut count: usize = 1;
    for c in JARM_CIPHERS_SORTED.iter() {
        if hex2(*c) == cipher_hex {
            break;
        }
        count += 1;
    }
    format!("{count:02x}")
}

/// jarm.py's `version_byte()` — the SSL/TLS version hex "0300".."0305" maps
/// through `"abcdef"` by its last nibble. Anything outside `0300..=0305` (or
/// empty) yields `"0"`.
fn version_byte(version_hex: &str) -> String {
    if version_hex.len() != 4 || !version_hex.is_ascii() || !version_hex.starts_with("030") {
        return "0".to_string();
    }
    const OPTIONS: [char; 6] = ['a', 'b', 'c', 'd', 'e', 'f'];
    match version_hex.as_bytes().get(3).copied() {
        Some(b @ b'0'..=b'5') => OPTIONS
            .get(usize::from(b - b'0'))
            .map(char::to_string)
            .unwrap_or_else(|| "0".to_string()),
        _ => "0".to_string(),
    }
}

/// The JARM fuzzy hash, computed exactly as jarm.py's `jarm_hash()` does.
///
/// * If every probe failed, the canonical 62 zeroes.
/// * Per probe, in order: `cipher_index_code` (2 chars) + `version_byte`
///   (1 char) = 3 chars, for 30 chars across the 10 probes.
/// * The trailing 32 chars are the first 32 hex chars of the SHA-256 of the
///   per-probe ALPN followed by the per-probe extension-type list, with **no
///   separator and no per-probe delimiter** — the previous implementation
///   omitted the ALPN entirely and appended a `|` after every probe, so two
///   servers that differed only in negotiated ALPN hashed identically.
fn build_jarm_hash(probes: &[ProbeResult]) -> String {
    // jarm.py only emits 62 zeroes when the raw string is exactly the
    // all-failures marker; treat that as "no probe responded".
    if probes.iter().all(|p| p.cipher_and_version.is_empty()) {
        return "0".repeat(62);
    }

    let mut fuzzy = String::with_capacity(30);
    let mut alpns_and_ext = String::new();
    for p in probes {
        let mut parts = p.cipher_and_version.split('|');
        let cipher = parts.next().unwrap_or("");
        let version = parts.next().unwrap_or("");
        fuzzy.push_str(&cipher_index_code(cipher));
        fuzzy.push_str(&version_byte(version));
        // components[2] (ALPN) then components[3] (extension list), concatenated.
        alpns_and_ext.push_str(&p.alpn);
        alpns_and_ext.push_str(&p.extension_hash);
    }

    while fuzzy.len() < 30 {
        fuzzy.push('0');
    }
    let ext_digest = sha256_hex(alpns_and_ext.as_bytes());

    format!(
        "{}{}",
        fuzzy.get(..30).unwrap_or(&fuzzy),
        ext_digest.get(..32).unwrap_or(&ext_digest)
    )
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

// ============================================================
// Network: run the 10 JARM probes
// ============================================================

/// Send one JARM probe to `host:port` and parse the ServerHello. Any
/// connection failure, TLS alert, or truncated response degrades to
/// `(ProbeResult::empty(), None)` — never a panic and never a propagated error
/// (a single dead probe must not abort the whole fingerprint). The parsed
/// [`ServerHello`] is returned alongside so callers can compute JA3S.
async fn run_probe(
    host: &str,
    port: u16,
    spec: &ProbeSpec,
    timeout: Duration,
) -> (ProbeResult, Option<ServerHello>) {
    match run_probe_inner(host, port, spec, timeout).await {
        Ok(Some(sh)) => (server_hello_to_probe(&sh), Some(sh)),
        Ok(None) => (ProbeResult::empty(), None),
        Err(e) => {
            tracing::trace!(host, port, "jarm probe failed: {}", e);
            (ProbeResult::empty(), None)
        }
    }
}

/// Inner probe: returns `Ok(Some(sh))` on a parsed ServerHello, `Ok(None)` on a
/// clean "no usable ServerHello" (alert/close), `Err` on a transport error.
/// Extract the SNI host bytes for `host` (strips surrounding IPv6 brackets and
/// whitespace, falling back to `localhost` if empty).
fn sni_for_host(host: &str) -> Vec<u8> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.is_empty() {
        b"localhost".to_vec()
    } else {
        unbracketed.as_bytes().to_vec()
    }
}

async fn run_probe_inner(
    host: &str,
    port: u16,
    spec: &ProbeSpec,
    timeout: Duration,
) -> Result<Option<ServerHello>> {
    // One overall deadline for the whole probe (connect + write + reads).
    let deadline = tokio::time::Instant::now() + timeout;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        tracing::trace!(host, port, "JARM probe deadline expired before connect");
        return Ok(None);
    }
    let addr = crate::utils::network::format_host_port(host, port);
    let mut stream = crate::utils::network::tcp_connect_str(&addr, remaining)
        .await
        .with_context(|| format!("JARM connect to {} failed", addr))?;

    let sni = sni_for_host(host);
    let hello = build_client_hello_with_sni(spec, &sni);
    tokio::time::timeout_at(deadline, stream.write_all(&hello))
        .await
        .context("JARM write timed out")?
        .context("JARM write failed")?;
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .context("JARM flush timed out")?
        .context("JARM flush failed")?;

    // Read up to 16 KiB of response — enough for any ServerHello + record.
    // Stop as soon as we reassemble a complete ServerHello, receive a fatal
    // TLS alert (so rejected probes don't wait out the full timeout), hit EOF,
    // fill the buffer, or hit the deadline.
    let cancel_token = crate::context::cancellation_token();
    let mut buf = vec![0u8; 16 * 1024];
    let mut filled = 0usize;
    while filled < buf.len() {
        if crate::context::is_cancelled() {
            return Ok(None);
        }
        let Some(received) = buf.get(..filled) else {
            break;
        };
        if select_server_hello(&reassemble_handshake_messages(received)).is_some()
            || has_fatal_alert(received)
        {
            break;
        }
        let tail = match buf.get_mut(filled..) {
            Some(t) if !t.is_empty() => t,
            _ => break, // buffer full
        };
        let read_res = match &cancel_token {
            Some(tok) => {
                tokio::select! {
                    r = tokio::time::timeout_at(deadline, stream.read(tail)) => r,
                    () = tok.cancelled() => return Ok(None),
                }
            }
            None => tokio::time::timeout_at(deadline, stream.read(tail)).await,
        };
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e).context("JARM read failed"),
            Err(elapsed) => {
                tracing::trace!(host, port, "JARM probe deadline expired: {}", elapsed);
                break;
            }
        };
        if n == 0 {
            break; // connection closed
        }
        filled = filled.saturating_add(n);
    }

    if filled == 0 {
        return Ok(None);
    }
    let received = match buf.get(..filled) {
        Some(r) => r,
        None => return Ok(None),
    };
    Ok(select_server_hello(&reassemble_handshake_messages(
        received,
    )))
}

/// Full JARM fingerprint output for a target.
#[derive(Clone, Debug)]
pub(crate) struct JarmReport {
    /// The 62-character JARM hash (62 zeros if nothing responded).
    pub jarm: String,
    /// Per-probe raw results, in probe order.
    pub probes: Vec<ProbeResult>,
    /// JA3S (MD5 hex) of the first probe that produced a parseable ServerHello,
    /// or `None` if no probe got a usable ServerHello. JA3S is a server-side
    /// hash over `SSLVersion,Cipher,Extensions` — exposed here because the
    /// JARM path is one of the few places we hold raw ServerHello bytes
    /// (rustls-based scanners do not).
    pub ja3s: Option<String>,
    /// JA3 (MD5 hex) of the client-side ClientHello this scan presents (the
    /// first JARM probe). Computed from the crafted ClientHello bytes; GREASE
    /// is stripped per the JA3 spec.
    pub client_ja3: Option<String>,
}

/// Run all 10 JARM probes against `host:port` and return the 62-char JARM hash
/// plus the per-probe raw results (and a JA3S derived from the first
/// responding ServerHello). Probes run sequentially (jarm.py opens a fresh
/// connection per probe).
pub(crate) async fn jarm_fingerprint(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<JarmReport> {
    let sni = sni_for_host(host);
    // JA3 of the first crafted ClientHello (the handshake message sits at
    // offset 5, after the 5-byte TLS record header).
    let client_ja3 = JARM_PROBES.first().and_then(|spec| {
        let record = build_client_hello_with_sni(spec, &sni);
        record.get(5..).and_then(ja3_from_client_hello)
    });

    let mut results = Vec::with_capacity(JARM_PROBES.len());
    let mut ja3s: Option<String> = None;
    for spec in JARM_PROBES.iter() {
        if crate::context::is_cancelled() {
            let addr = crate::utils::network::format_host_port(host, port);
            anyhow::bail!("JARM fingerprint cancelled for {}", addr);
        }
        let (probe, server_hello) = run_probe(host, port, spec, timeout).await;
        if ja3s.is_none()
            && let Some(sh) = server_hello.as_ref()
        {
            ja3s = Some(ja3s_from_components(sh));
        }
        results.push(probe);
    }
    let jarm = build_jarm_hash(&results);
    Ok(JarmReport {
        jarm,
        probes: results,
        ja3s,
        client_ja3,
    })
}

// ============================================================
// JA3 / JA3S
// ============================================================

/// Build the JA3 client-hello string from raw component fields.
///
/// JA3 = `SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`
/// where each list is `-`-joined decimal. GREASE values are excluded by the
/// caller (this function does not strip them — pass cleaned lists if needed).
fn ja3_string(
    ssl_version: u16,
    ciphers: &[u16],
    extensions: &[u16],
    elliptic_curves: &[u16],
    ec_point_formats: &[u8],
) -> String {
    format!(
        "{},{},{},{},{}",
        ssl_version,
        join_u16(ciphers),
        join_u16(extensions),
        join_u16(elliptic_curves),
        join_u8(ec_point_formats),
    )
}

/// MD5 of a JA3/JA3S string → lowercase hex (the canonical JA3 hash).
fn ja3_md5(ja3_str: &str) -> String {
    format!("{:x}", md5::compute(ja3_str.as_bytes())) // audit-allow: JA3/JA3S specification mandates MD5
}

/// Convenience: build the JA3 string and hash it in one call.
fn ja3_hash(
    ssl_version: u16,
    ciphers: &[u16],
    extensions: &[u16],
    elliptic_curves: &[u16],
    ec_point_formats: &[u8],
) -> String {
    ja3_md5(&ja3_string(
        ssl_version,
        ciphers,
        extensions,
        elliptic_curves,
        ec_point_formats,
    ))
}

/// Build the JA3S server-hello string from raw component fields.
///
/// JA3S = `SSLVersion,Cipher,Extensions` (`-`-joined decimal extension list).
fn ja3s_string(ssl_version: u16, cipher: u16, extensions: &[u16]) -> String {
    format!("{},{},{}", ssl_version, cipher, join_u16(extensions))
}

/// Build the JA3S string from a parsed [`ServerHello`] and hash it (MD5 hex).
/// This is the entry point for callers (e.g. a raw-bytes TLS scanner) that
/// already have the ServerHello wire bytes.
fn ja3s_from_components(sh: &ServerHello) -> String {
    let version = u16::from_be_bytes(sh.version);
    let cipher = u16::from_be_bytes(sh.cipher);
    ja3s_hash(version, cipher, &sh.extensions)
}

/// Convenience: build the JA3S string and hash it (MD5 hex).
fn ja3s_hash(ssl_version: u16, cipher: u16, extensions: &[u16]) -> String {
    ja3_md5(&ja3s_string(ssl_version, cipher, extensions))
}

fn join_u16(items: &[u16]) -> String {
    items
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn join_u8(items: &[u8]) -> String {
    items
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

/// True if `v` is a GREASE value (RFC 8701): both bytes equal and of the form
/// 0x?A. GREASE entries are excluded from JA3 per the JA3 spec.
#[inline]
fn is_grease_u16(v: u16) -> bool {
    let [hi, lo] = v.to_be_bytes();
    hi == lo && (v & 0x0f0f) == 0x0a0a
}

/// Parse a raw TLS ClientHello *handshake message* (starting at the handshake
/// type byte 0x01) and compute its JA3 (MD5 hex). GREASE ciphers, extensions,
/// and curves are stripped per the JA3 specification. Bounds-safe: truncated
/// or non-ClientHello input returns `None` rather than panicking.
fn ja3_from_client_hello(handshake: &[u8]) -> Option<String> {
    if *handshake.first()? != 0x01 {
        return None;
    }
    let body_len = read_u24_be(handshake, 1)?;
    let body_end = 4usize.checked_add(body_len)?;
    let body = handshake.get(4..body_end)?;

    let version = read_u16_be(body, 0)?;
    let sid_len = usize::from(*body.get(34)?);
    let mut cur = 35usize.checked_add(sid_len)?;

    let cs_len = usize::from(read_u16_be(body, cur)?);
    cur = cur.checked_add(2)?;
    let cs_end = cur.checked_add(cs_len)?;
    let cs_bytes = body.get(cur..cs_end)?;
    let mut ciphers = Vec::new();
    let mut i = 0usize;
    while i.saturating_add(2) <= cs_bytes.len() {
        let c = read_u16_be(cs_bytes, i)?;
        if !is_grease_u16(c) {
            ciphers.push(c);
        }
        i = i.checked_add(2)?;
    }
    cur = cs_end;

    // compression methods
    let comp_len = usize::from(*body.get(cur)?);
    cur = cur.checked_add(1)?.checked_add(comp_len)?;

    // extensions
    let mut extensions = Vec::new();
    let mut curves: Vec<u16> = Vec::new();
    let mut point_formats: Vec<u8> = Vec::new();
    if let Some(ext_total_u16) = read_u16_be(body, cur) {
        let ext_total = usize::from(ext_total_u16);
        cur = cur.checked_add(2)?;
        let ext_end = cur.checked_add(ext_total)?;
        let ext_block = body.get(cur..ext_end.min(body.len()))?;
        let mut j = 0usize;
        while j.saturating_add(4) <= ext_block.len() {
            let id = read_u16_be(ext_block, j)?;
            let elen = usize::from(read_u16_be(ext_block, j.checked_add(2)?)?);
            let val_start = j.checked_add(4)?;
            let val_end = val_start.checked_add(elen)?;
            let val = ext_block.get(val_start..val_end);
            if !is_grease_u16(id) {
                extensions.push(id);
            }
            // supported_groups (0x000a): 2-byte list length, then 2-byte curves.
            if id == 0x000a
                && let Some(v) = val
                && let Some(list_len_u16) = read_u16_be(v, 0)
            {
                let list_end = 2usize
                    .saturating_add(usize::from(list_len_u16))
                    .min(v.len());
                let mut k = 2usize;
                while k.saturating_add(2) <= list_end {
                    if let Some(g) = read_u16_be(v, k)
                        && !is_grease_u16(g)
                    {
                        curves.push(g);
                    }
                    k = k.saturating_add(2);
                }
            }
            // ec_point_formats (0x000b): 1-byte list length, then formats.
            if id == 0x000b
                && let Some(v) = val
                && let Some(&first_len) = v.first()
            {
                let list_end = 1usize.saturating_add(usize::from(first_len)).min(v.len());
                if let Some(fmts) = v.get(1..list_end) {
                    point_formats.extend_from_slice(fmts);
                }
            }
            j = val_end;
        }
    }

    Some(ja3_hash(
        version,
        &ciphers,
        &extensions,
        &curves,
        &point_formats,
    ))
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ja3_known_vector() {
        let s = ja3_string(771, &[4865, 4866, 4867], &[0, 23], &[10, 11], &[0]);
        assert_eq!(s, "771,4865-4866-4867,0-23,10-11,0"); // audit-allow: test
    }

    #[test]
    fn ja3_md5_is_stable() {
        let s = ja3_string(771, &[4865], &[0], &[10], &[0]);
        let h = ja3_md5(&s);
        assert_eq!(h.len(), 32); // audit-allow: test
        assert!(h.chars().all(|c| c.is_ascii_hexdigit())); // audit-allow: test
    }

    #[test]
    fn ja3s_known_vector() {
        // JA3S string 771,49199,65281-16-23 -> MD5 (verified with `md5sum`).
        let s = ja3s_string(771, 49199, &[65281, 16, 23]);
        assert_eq!(s, "771,49199,65281-16-23"); // audit-allow: test
        assert_eq!(ja3_md5(&s), "4cf820cab8f5a2bf61be14f5493233ae"); // audit-allow: test
    }

    #[test]
    fn ja3s_empty_extensions() {
        // SSLVersion,Cipher, (empty extensions list) — string shape is exact.
        let s = ja3s_string(769, 47, &[]);
        assert_eq!(s, "769,47,"); // audit-allow: test
        assert_eq!(ja3s_hash(769, 47, &[]).len(), 32); // audit-allow: test
    }

    #[test]
    fn ja3s_from_parsed_server_hello() {
        let sh = ServerHello {
            version: [0x03, 0x03], // 771
            supported_version: None,
            hello_retry_request: false,
            cipher: [0xc0, 0x2f], // 49199
            extensions: vec![65281, 16, 23],
            alpn: None,
        };
        let got = ja3s_from_components(&sh);
        assert_eq!(got, "4cf820cab8f5a2bf61be14f5493233ae"); // audit-allow: test
    }

    #[test]
    fn jarm_all_empty_is_zero_hash() {
        let probes = vec![ProbeResult::empty(); 10];
        let hash = build_jarm_hash(&probes);
        assert_eq!(hash.len(), 62); // audit-allow: test
        assert_eq!(hash, "0".repeat(62)); // audit-allow: test
    }

    #[test]
    fn jarm_hash_assembly_is_62_chars() {
        // Synthetic per-probe inputs: a mix of real and empty probes.
        let mut probes = Vec::new();
        for i in 0..10u8 {
            if i % 2 == 0 {
                probes.push(ProbeResult {
                    cipher_and_version: "c02f|0303".to_string(),
                    alpn: "h2".to_string(),
                    extension_hash: "0000-0017-ff01".to_string(),
                });
            } else {
                probes.push(ProbeResult::empty());
            }
        }
        let hash = build_jarm_hash(&probes);
        assert_eq!(hash.len(), 62, "JARM hash must be exactly 62 chars"); // audit-allow: test
        // Not all zeros, since some probes responded.
        assert_ne!(hash, "0".repeat(62)); // audit-allow: test
        // First 30 chars are the fuzzy cipher/version section.
        let fuzzy: String = hash.chars().take(30).collect();
        assert_eq!(fuzzy.len(), 30); // audit-allow: test
    }

    #[test]
    fn jarm_hash_deterministic() {
        let probes = vec![
            ProbeResult {
                cipher_and_version: "c030|0303".to_string(),
                alpn: "h2".to_string(),
                extension_hash: "0017-ff01-000b".to_string(),
            };
            10
        ];
        let a = build_jarm_hash(&probes);
        let b = build_jarm_hash(&probes.clone());
        assert_eq!(a, b); // audit-allow: test
    }

    #[test]
    fn parse_server_hello_truncated_returns_none() {
        assert!(parse_server_hello(&[]).is_none()); // audit-allow: test
        assert!(parse_server_hello(&[0x02]).is_none()); // audit-allow: test
        // claims a 60-byte body but has none
        let mut hs = vec![0x02, 0x00, 0x00, 0x3c];
        hs.extend_from_slice(&[0u8; 8]);
        assert!(parse_server_hello(&hs).is_none()); // audit-allow: test
    }

    #[test]
    fn parse_server_hello_minimal_valid() {
        // version(2) random(32) sid_len(1)=0 cipher(2) comp(1), no extensions
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0xc0, 0x2f]);
        body.push(0x00);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&u24_be(body.len()));
        hs.extend_from_slice(&body);
        let sh = parse_server_hello(&hs).expect("should parse"); // audit-allow: test
        assert_eq!(sh.version, [0x03, 0x03]); // audit-allow: test
        assert_eq!(sh.cipher, [0xc0, 0x2f]); // audit-allow: test
        assert!(sh.extensions.is_empty()); // audit-allow: test
    }

    #[test]
    fn parse_server_hello_with_extensions() {
        // ServerHello with two extensions: 0x002b (supported_versions, len 2)
        // and 0xff01 (renegotiation_info, len 1).
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00); // sid len
        body.extend_from_slice(&[0x13, 0x01]); // cipher
        body.push(0x00); // compression
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions
        exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]); // reneg info
        body.extend_from_slice(&u16_be(u16::try_from(exts.len()).unwrap_or(0)));
        body.extend_from_slice(&exts);

        let mut hs = vec![0x02];
        hs.extend_from_slice(&u24_be(body.len()));
        hs.extend_from_slice(&body);

        let sh = parse_server_hello(&hs).expect("should parse"); // audit-allow: test
        assert_eq!(sh.cipher, [0x13, 0x01]); // audit-allow: test
        assert_eq!(sh.extensions, vec![0x002b, 0xff01]); // audit-allow: test
    }

    /// The negotiated ALPN must be captured so the JARM digest can include it.
    #[test]
    fn parse_server_hello_captures_the_alpn() {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0xc0, 0x2f]);
        body.push(0x00);
        // extensions block: 2-byte total length, then the ALPN extension
        // (0x0010, len 6) carrying "h2" (list len 3, protocol len 1).
        let ext = [0x00, 0x10, 0x00, 0x06, 0x00, 0x03, 0x01, 0x68, 0x32];
        body.extend_from_slice(&u16_be(u16::try_from(ext.len()).unwrap_or(0)));
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&u24_be(body.len()));
        hs.extend_from_slice(&body);
        let sh = parse_server_hello(&hs).expect("should parse"); // audit-allow: test
        assert_eq!(sh.alpn, Some(vec![0x00, 0x03, 0x01, 0x68, 0x32])); // audit-allow: test
    }

    /// A real-world hardening case the old parser got wrong: an ALPN extension
    /// whose declared length runs past the bytes actually sent. The old
    /// `ext_block.get(start..start + elen)` returned `None`, so the negotiated
    /// protocol silently vanished from the JARM fingerprint. Clamping keeps it.
    #[test]
    fn parse_server_hello_alpn_survives_an_overlong_length() -> Result<()> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0xc0, 0x2f]);
        body.push(0x00);
        // Declared ext length (0x0006) exceeds the 5 bytes actually present.
        let ext = [0x00, 0x10, 0x00, 0x06, 0x00, 0x03, 0x01, 0x68, 0x32];
        body.extend_from_slice(&u16_be(u16::try_from(ext.len()).unwrap_or(0)));
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&u24_be(body.len()));
        hs.extend_from_slice(&body);

        let sh = parse_server_hello(&hs).ok_or_else(|| anyhow::anyhow!("should parse"))?;
        let alpn = sh
            .alpn
            .ok_or_else(|| anyhow::anyhow!("an overlong ALPN length discarded the protocol"))?;
        anyhow::ensure!(
            alpn == [0x00, 0x03, 0x01, 0x68, 0x32],
            "unexpected ALPN bytes: {alpn:?}"
        );
        Ok(())
    }

    #[test]
    fn client_hello_builds_for_all_probes() {
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            assert!(hello.len() > 5, "ClientHello too short"); // audit-allow: test
            assert_eq!(hello.first().copied(), Some(0x16)); // audit-allow: test
            let expect: [u8; 2] = match spec.version {
                TlsVersion::Tls1_1 | TlsVersion::Tls1_3 => [0x03, 0x01],
                TlsVersion::Tls1_2 => [0x03, 0x03],
            };
            assert_eq!(hello.get(1..3), Some(expect.as_slice())); // audit-allow: test
            let rec_len = read_u16_be(&hello, 3).map(usize::from);
            assert_eq!(rec_len, Some(hello.len() - 5)); // audit-allow: test
            assert_eq!(hello.get(5).copied(), Some(0x01)); // audit-allow: test
        }
    }

    #[test]
    fn jarm_client_hello_matches_jarm_py_literals() {
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            let mfl = [0x00, 0x01, 0x00, 0x01, 0x01];
            let has_mfl = find_sub(&hello, &mfl);
            assert!(has_mfl, "missing mfl for {:?}", spec.version); // audit-allow: test
            let constants: [&[u8]; 4] = [
                &[0xff, 0x01, 0x00, 0x01, 0x00],
                &[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00],
                &[0x00, 0x23, 0x00, 0x00],
                &[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01],
            ];
            for lit in constants {
                let ok = find_sub(&hello, lit);
                assert!(ok, "missing const ext for {:?}", spec.version); // audit-allow: test
            }
            let groups = [
                0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
            ];
            let has_groups = find_sub(&hello, &groups);
            assert!(has_groups, "missing groups {:?}", spec.version); // audit-allow: test
            let sigalgs = [
                0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
            ];
            let has_sig = find_sub(&hello, &sigalgs);
            assert!(has_sig, "missing sigalgs {:?}", spec.version); // audit-allow: test
            let has_sni = find_sub(&hello, &[0x00, 0x00]);
            assert!(has_sni, "missing sni {:?}", spec.version); // audit-allow: test
            let has_grease_ext = hello.windows(4).any(|w| {
                w.get(2..4) == Some([0x00, 0x00].as_slice())
                    && w.get(..2) == Some(GREASE_VALUE.as_slice())
            });
            let want_grease = spec.grease == Grease::On;
            assert_eq!(has_grease_ext, want_grease); // audit-allow: test
        }
    }

    #[test]
    fn jarm_supported_versions_gating_and_list() {
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            let expected = spec.version == TlsVersion::Tls1_3
                || matches!(spec.support, Support::Tls1_2 | Support::Tls1_3);
            let body_len =
                1 + version_count(spec) * 2 + if spec.grease == Grease::On { 2 } else { 0 };
            let present = hello.windows(4).any(|w| {
                w.get(..2) == Some([0x00, 0x2b].as_slice())
                    && read_u16_be(w, 2).map(usize::from) == Some(body_len)
            });
            assert_eq!(present, expected); // audit-allow: test
            if !expected {
                continue;
            }
            let want: &[&[u8]] = match spec.support {
                Support::Tls1_2 => &[&[0x03u8, 0x01], &[0x03, 0x02], &[0x03, 0x03]],
                _ => &[&[0x03u8, 0x01], &[0x03, 0x02], &[0x03, 0x03], &[0x03, 0x04]],
            };
            for v in want.iter() {
                let has_v = find_sub(&hello, v);
                assert!(has_v, "missing version {:?}", v); // audit-allow: test
            }
        }
    }

    #[test]
    fn jarm_alpn_lists_and_ordering() {
        let all_bytes = concat_protocols(&protocol_list(Alpn::All));
        let rare_bytes = concat_protocols(&protocol_list(Alpn::Rare));
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            let list = match spec.alpn {
                Alpn::All => &all_bytes,
                Alpn::Rare => &rare_bytes,
            };
            let ordered = spec.ext_order == ExtOrder::Reverse;
            assert_eq!(find_sub(&hello, list), !ordered); // audit-allow: test
            if ordered {
                let forward: Vec<&[u8]> = protocol_list(spec.alpn);
                let reversed = concat_protocols(&forward.iter().rev().copied().collect::<Vec<_>>());
                let has_rev = find_sub(&hello, &reversed);
                assert!(has_rev, "ALPN not reversed"); // audit-allow: test
            }
        }
    }

    #[test]
    fn jarm_cipher_ordering_matches_cipher_mung() {
        let reversed: Vec<[u8; 2]> = cipher_mung(CIPHERS_ALL, CipherOrder::Reverse);
        let fwd: Vec<[u8; 2]> = cipher_mung(CIPHERS_ALL, CipherOrder::Forward);
        assert_eq!(fwd.as_slice(), CIPHERS_ALL, "FORWARD must be the identity"); // audit-allow: test
        let mut rev_manual = CIPHERS_ALL.to_vec();
        rev_manual.reverse();
        assert_eq!(reversed, rev_manual, "REVERSE must be the plain reverse"); // audit-allow: test

        let bottom = cipher_mung(CIPHERS_ALL, CipherOrder::BottomHalf);
        let expect_bottom: Vec<[u8; 2]> = CIPHERS_ALL.iter().skip(35).copied().collect();
        assert_eq!(bottom, expect_bottom, "BOTTOM_HALF must be the back half"); // audit-allow: test

        let top = cipher_mung(CIPHERS_ALL, CipherOrder::TopHalf);
        assert_eq!(top.len(), 35, "TOP_HALF must keep 35 of 69 ciphers"); // audit-allow: test
        let mid_elem = CIPHERS_ALL.get(34).copied();
        assert_eq!(top.first().copied(), mid_elem); // audit-allow: test

        let mid = cipher_mung(CIPHERS_ALL, CipherOrder::MiddleOut);
        assert_eq!(mid.len(), 69, "MIDDLE_OUT must keep every cipher"); // audit-allow: test
        let mut sorted = mid.clone();
        sorted.sort_unstable();
        let mut all_sorted = CIPHERS_ALL.to_vec();
        all_sorted.sort_unstable();
        assert_eq!(sorted, all_sorted, "MIDDLE_OUT must be a permutation"); // audit-allow: test
    }

    #[test]
    fn jarm_fuzzy_prefix_is_index_then_version() {
        let probes = vec![
            ProbeResult {
                cipher_and_version: "c02f|0303".to_string(),
                alpn: String::new(),
                extension_hash: String::new(),
            };
            10
        ];
        let hash = build_jarm_hash(&probes);
        assert!(hash.starts_with("29d"), "got {:?}", hash.get(..30)); // audit-allow: test
        let probes = vec![
            ProbeResult {
                cipher_and_version: "c030|0303".to_string(),
                alpn: String::new(),
                extension_hash: String::new(),
            };
            10
        ];
        let hash = build_jarm_hash(&probes);
        assert!(hash.starts_with("2ad"), "got {:?}", hash.get(..30)); // audit-allow: test
        let probes = vec![
            ProbeResult {
                cipher_and_version: "1301|0304".to_string(),
                alpn: String::new(),
                extension_hash: String::new(),
            };
            10
        ];
        let hash = build_jarm_hash(&probes);
        assert!(hash.starts_with("41e"), "got {:?}", hash.get(..30)); // audit-allow: test
    }

    #[test]
    fn jarm_ext_digest_includes_the_alpn() {
        let base = |alpn: &str| ProbeResult {
            cipher_and_version: "c02f|0303".to_string(),
            alpn: alpn.to_string(),
            extension_hash: "0000-0017".to_string(),
        };
        let with_h2 = build_jarm_hash(&vec![base("h2"); 10]);
        let with_http11 = build_jarm_hash(&vec![base("http/1.1"); 10]);
        assert_ne!(with_h2, with_http11); // audit-allow: test
        assert_eq!(with_h2, build_jarm_hash(&vec![base("h2"); 10])); // audit-allow: test
    }

    #[test]
    fn jarm_ext_digest_has_no_delimiter() {
        let a = build_jarm_hash(&vec![
            ProbeResult {
                cipher_and_version: "c02f|0303".to_string(),
                alpn: "h2".to_string(),
                extension_hash: "0000".to_string(),
            };
            10
        ]);
        let b = build_jarm_hash(&vec![
            ProbeResult {
                cipher_and_version: "c02f|0303".to_string(),
                alpn: "h2".to_string(),
                extension_hash: "0017".to_string(),
            };
            10
        ]);
        assert_ne!(a, b); // audit-allow: test
        let material = "h20000".repeat(10);
        let mut h = sha2::Sha256::new();
        use sha2::Digest;
        h.update(material.as_bytes());
        let digest = h.finalize();
        let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
        assert_eq!(a.get(30..), Some(hex.as_str())); // audit-allow: test
    }

    /// The 10 probe specs are jarm.py's queue, field for field.
    #[test]
    fn jarm_probe_table_is_jarm_py_queue() {
        let expect: [(
            TlsVersion,
            CipherList,
            CipherOrder,
            Grease,
            Alpn,
            ExtOrder,
            Support,
        ); 10] = [
            (
                TlsVersion::Tls1_2,
                CipherList::All,
                CipherOrder::Forward,
                Grease::Off,
                Alpn::All,
                ExtOrder::Reverse,
                Support::Tls1_2,
            ),
            (
                TlsVersion::Tls1_2,
                CipherList::All,
                CipherOrder::Reverse,
                Grease::Off,
                Alpn::All,
                ExtOrder::Forward,
                Support::Tls1_2,
            ),
            (
                TlsVersion::Tls1_2,
                CipherList::All,
                CipherOrder::TopHalf,
                Grease::Off,
                Alpn::All,
                ExtOrder::Forward,
                Support::None,
            ),
            (
                TlsVersion::Tls1_2,
                CipherList::All,
                CipherOrder::BottomHalf,
                Grease::Off,
                Alpn::Rare,
                ExtOrder::Forward,
                Support::None,
            ),
            (
                TlsVersion::Tls1_2,
                CipherList::All,
                CipherOrder::MiddleOut,
                Grease::On,
                Alpn::Rare,
                ExtOrder::Reverse,
                Support::None,
            ),
            (
                TlsVersion::Tls1_1,
                CipherList::All,
                CipherOrder::Forward,
                Grease::Off,
                Alpn::All,
                ExtOrder::Forward,
                Support::None,
            ),
            (
                TlsVersion::Tls1_3,
                CipherList::All,
                CipherOrder::Forward,
                Grease::Off,
                Alpn::All,
                ExtOrder::Reverse,
                Support::Tls1_3,
            ),
            (
                TlsVersion::Tls1_3,
                CipherList::All,
                CipherOrder::Reverse,
                Grease::Off,
                Alpn::All,
                ExtOrder::Forward,
                Support::Tls1_3,
            ),
            (
                TlsVersion::Tls1_3,
                CipherList::No1_3,
                CipherOrder::Forward,
                Grease::Off,
                Alpn::All,
                ExtOrder::Forward,
                Support::Tls1_3,
            ),
            (
                TlsVersion::Tls1_3,
                CipherList::All,
                CipherOrder::MiddleOut,
                Grease::On,
                Alpn::All,
                ExtOrder::Reverse,
                Support::Tls1_3,
            ),
        ];
        for (n, (spec, want)) in JARM_PROBES.iter().zip(expect.iter()).enumerate() {
            assert_eq!(spec.version, want.0, "probe {n} version"); // audit-allow: test
            assert_eq!(spec.ciphers, want.1, "probe {n} cipher list"); // audit-allow: test
            assert_eq!(spec.cipher_order, want.2, "probe {n} cipher order"); // audit-allow: test
            assert_eq!(spec.grease, want.3, "probe {n} grease"); // audit-allow: test
            assert_eq!(spec.alpn, want.4, "probe {n} alpn"); // audit-allow: test
            assert_eq!(spec.ext_order, want.5, "probe {n} extension order"); // audit-allow: test
            assert_eq!(spec.support, want.6, "probe {n} support"); // audit-allow: test
        }
    }

    #[test]
    fn cipher_index_code_known() {
        // Empty cipher (failed probe) must encode as "00" per jarm.py.
        assert_eq!(cipher_index_code(""), "00"); // audit-allow: test
        // A cipher absent from the table falls past the end (count = 70).
        assert_eq!(cipher_index_code("dead"), "46"); // audit-allow: test
        // First entry of the SORTED table is 0x0004 → "01".
        assert_eq!(cipher_index_code("0004"), "01"); // audit-allow: test
    }

    #[test]
    fn failed_probe_encodes_as_triple_zero_not_460() {
        let mut probes = vec![
            ProbeResult {
                cipher_and_version: "1301|0304".to_string(),
                alpn: "h2".to_string(),
                extension_hash: "002b".to_string(),
            };
            10
        ];
        if let Some(slot) = probes.get_mut(5) {
            *slot = ProbeResult::empty();
        }
        let hash = build_jarm_hash(&probes);
        assert_eq!(hash.get(15..18), Some("000")); // audit-allow: test
    }

    #[test]
    fn client_hello_uses_target_sni_and_detects_fatal_alert() {
        if let Some(spec) = JARM_PROBES.first() {
            let hello = build_client_hello_with_sni(spec, b"example.org");
            assert!(find_sub(&hello, b"example.org")); // audit-allow: test
            assert!(!find_sub(&hello, b"localhost")); // audit-allow: test
        }
        let fatal_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
        assert!(has_fatal_alert(&fatal_alert)); // audit-allow: test
        let warning_alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        assert!(!has_fatal_alert(&warning_alert)); // audit-allow: test
    }

    /// How many versions the probe's `supported_versions` list carries.
    fn version_count(spec: &ProbeSpec) -> usize {
        match spec.support {
            Support::Tls1_2 => 3,
            Support::Tls1_3 | Support::None => 4,
        }
    }

    #[test]
    fn supported_versions_selects_tls13_for_jarm_segment() {
        // TLS 1.3 ServerHello: legacy 0303, supported_versions selects 0304.
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x13, 0x01]); // cipher TLS_AES_128_GCM
        body.push(0x00);
        let ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        body.extend_from_slice(&u16_be(u16::try_from(ext.len()).unwrap_or(0)));
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&u24_be(body.len()));
        hs.extend_from_slice(&body);
        let sh = parse_server_hello(&hs).expect("should parse"); // audit-allow: test
        assert_eq!(sh.version, [0x03, 0x03]); // audit-allow: test
        assert_eq!(sh.supported_version, Some([0x03, 0x04])); // audit-allow: test
        assert_eq!(sh.negotiated_version(), [0x03, 0x04]); // audit-allow: test
        let probe = server_hello_to_probe(&sh);
        assert_eq!(probe.cipher_and_version, "1301|0304"); // audit-allow: test
        assert!(build_jarm_hash(&vec![probe; 10]).starts_with("41e")); // audit-allow: test
    }

    #[test]
    fn fragmented_server_hello_is_reassembled_across_records() {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0xc0, 0x2f]);
        body.push(0x00);
        let ext = [0x00, 0x10, 0x00, 0x06, 0x00, 0x03, 0x01, 0x68, 0x32];
        body.extend_from_slice(&u16_be(u16::try_from(ext.len()).unwrap_or(0)));
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        hs.extend_from_slice(&u24_be(body.len()));
        hs.extend_from_slice(&body);
        let split = 10;
        let mut records = Vec::new();
        for chunk in [
            hs.get(..split).unwrap_or(&[]),
            hs.get(split..).unwrap_or(&[]),
        ] {
            records.push(0x16);
            records.extend_from_slice(&[0x03, 0x03]);
            records.extend_from_slice(&u16_be(u16::try_from(chunk.len()).unwrap_or(0)));
            records.extend_from_slice(chunk);
        }
        let first_record_len = 5 + split;
        let first_slice = records.get(..first_record_len).unwrap_or(&[]);
        assert!(select_server_hello(&reassemble_handshake_messages(first_slice)).is_none()); // audit-allow: test
        let messages = reassemble_handshake_messages(&records);
        assert_eq!(messages.len(), 1); // audit-allow: test
        assert_eq!(messages.first().map(Vec::as_slice), Some(hs.as_slice())); // audit-allow: test
        let sh = select_server_hello(&messages).expect("should parse"); // audit-allow: test
        assert_eq!(sh.cipher, [0xc0, 0x2f]); // audit-allow: test
        assert_eq!(sh.alpn, Some(vec![0x00, 0x03, 0x01, 0x68, 0x32])); // audit-allow: test
    }

    /// Helper: find a byte substring.
    fn find_sub(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// Helper: build the ALPN value bytes for a protocol list.
    fn concat_protocols(protocols: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in protocols {
            out.push(u8::try_from(p.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(p);
        }
        out
    }

    /// Helper: jarm.py's protocol list for a probe's ALPN choice.
    fn protocol_list(alpn: Alpn) -> Vec<&'static [u8]> {
        match alpn {
            Alpn::All => vec![
                b"http/0.9".as_slice(),
                b"http/1.0",
                b"http/1.1",
                b"spdy/1",
                b"spdy/2",
                b"spdy/3",
                b"h2",
                b"h2c",
                b"hq",
            ],
            Alpn::Rare => vec![
                b"http/0.9".as_slice(),
                b"http/1.0",
                b"spdy/1",
                b"spdy/2",
                b"spdy/3",
                b"h2c",
                b"hq",
            ],
        }
    }
}
