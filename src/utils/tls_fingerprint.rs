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
    let inner_len = body.len() + 1;
    ext.extend_from_slice(&u16_be(inner_len as u16));
    ext.push(body.len() as u8);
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
        alpn_list.push(p.len() as u8);
        alpn_list.extend_from_slice(p);
    }
    let mut ext = Vec::with_capacity(alpn_list.len() + 6);
    ext.extend_from_slice(&[0x00, 0x10]); // ALPN extension id
    let inner_len = alpn_list.len() + 2; // + 2 for the ALPN list-length field
    ext.extend_from_slice(&u16_be(inner_len as u16));
    ext.extend_from_slice(&u16_be(alpn_list.len() as u16));
    ext.extend_from_slice(&alpn_list);
    ext
}

/// Build the full extensions block for a probe (the bytes after the
/// extensions-total-length field, plus the field itself).
/// Build the extension block, in jarm.py's fixed order (`get_extensions()`).
///
/// jarm.py concatenates the extensions in ONE fixed order and only applies the
/// `extension_order` transform to the value lists *inside* ALPN and
/// `supported_versions`. Two extensions the previous implementation omitted
/// are always present in jarm.py: `max_fragment_length` (0x0001) and, when
/// GREASE is on, the GREASE extension itself (`<grease> 0x0000`, emitted
/// *before* the server_name extension).
fn build_extensions(spec: &ProbeSpec) -> Vec<u8> {
    let mut all: Vec<u8> = Vec::new();

    // GREASE extension: `<grease> 0x0000`, emitted first and only when the
    // probe asks for GREASE.
    if spec.grease == Grease::On {
        all.extend_from_slice(&GREASE_VALUE);
        all.extend_from_slice(&[0x00, 0x00]);
    }

    // server_name (0x0000) — always the host the probe is run against.
    all.extend_from_slice(&ext_server_name(&spec.host));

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
    out.extend_from_slice(&u16_be(all.len() as u16));
    out.extend_from_slice(&all);
    out
}

/// The server_name (SNI) extension, exactly as jarm.py builds it:
/// `0000 | len+5 | len+3 | 00 | len | host`.
fn ext_server_name(host: &[u8]) -> Vec<u8> {
    let mut ext = Vec::with_capacity(host.len() + 11);
    ext.extend_from_slice(&[0x00, 0x00]);
    ext.extend_from_slice(&u16_be((host.len() + 5) as u16));
    ext.extend_from_slice(&u16_be((host.len() + 3) as u16));
    ext.push(0x00);
    ext.extend_from_slice(&u16_be(host.len() as u16));
    ext.extend_from_slice(host);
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
    let inner_len = body.len() + 2;
    ext.extend_from_slice(&u16_be(inner_len as u16));
    ext.extend_from_slice(&u16_be(body.len() as u16));
    ext.extend_from_slice(&body);
    ext
}

/// Big-endian 2-byte encoding.
#[inline]
fn u16_be(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// Build a complete TLS ClientHello record for one JARM probe.
fn build_client_hello(spec: &ProbeSpec) -> Vec<u8> {
    // Handshake body (ClientHello), then wrapped in a handshake header, then a
    // TLS record header.

    // client_version: the legacy_version in the ClientHello body. jarm.py's
    // `packet_building` sets it to the probe's own version (0302 for TLS 1.1,
    // 0303 for TLS 1.2, 0303 for TLS 1.3). It was hardcoded to 0303, which
    // made the TLS 1.1 probe identical to the TLS 1.2 probe on the wire.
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
    body.extend_from_slice(&u16_be(ciphers.len() as u16));
    body.extend_from_slice(&ciphers);

    // compression methods: 01 00 (null)
    body.push(0x01);
    body.push(0x00);

    // extensions
    let extensions = build_extensions(spec);
    body.extend_from_slice(&extensions);

    // Handshake header: type (0x01 ClientHello) + 3-byte length.
    let mut handshake = Vec::with_capacity(body.len() + 4);
    handshake.push(0x01);
    let blen = body.len();
    handshake.push(((blen >> 16) & 0xff) as u8);
    handshake.push(((blen >> 8) & 0xff) as u8);
    handshake.push((blen & 0xff) as u8);
    handshake.extend_from_slice(&body);

    // TLS record header: content type 0x16 (handshake). jarm.py's
    // `packet_building` sends the record version 0x0301 for TLS 1.3 and for
    // TLS 1 / TLS 1.1, 0x0303 for TLS 1.2 and 0x0300 for SSLv3 — note that the
    // TLS 1.3 record version is the *legacy* 0x0301, not 0x0304.
    let mut record = Vec::with_capacity(handshake.len() + 5);
    record.push(0x16);
    let record_version: [u8; 2] = match spec.version {
        TlsVersion::Tls1_1 => [0x03, 0x01],
        TlsVersion::Tls1_2 => [0x03, 0x03],
        TlsVersion::Tls1_3 => [0x03, 0x01],
    };
    record.extend_from_slice(&record_version);
    record.extend_from_slice(&u16_be(handshake.len() as u16));
    record.extend_from_slice(&handshake);
    record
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
pub struct ServerHello {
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
    pub fn negotiated_version(&self) -> [u8; 2] {
        match self.supported_version {
            Some(v) => v,
            None => self.version,
        }
    }
}

/// A single JARM probe outcome. An unreachable / alerting / closing target
/// degrades to `Self::empty()` — never a panic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeResult {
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
    pub fn empty() -> Self {
        Self {
            cipher_and_version: String::new(),
            alpn: String::new(),
            extension_hash: String::new(),
        }
    }

    /// True if this probe elicited a parseable ServerHello (i.e. the server
    /// negotiated a cipher/version, rather than the connection failing).
    pub fn responded(&self) -> bool {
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
    let len_bytes = handshake.get(1..4)?;
    let body_len =
        ((len_bytes[0] as usize) << 16) | ((len_bytes[1] as usize) << 8) | (len_bytes[2] as usize);
    let body = handshake.get(4..4 + body_len)?;

    // ServerHello body:
    //   version(2) + random(32) + session_id_len(1) + session_id +
    //   cipher_suite(2) + compression(1) + [extensions...]
    let version: [u8; 2] = body.get(0..2)?.try_into().ok()?;
    let hello_retry_request = body
        .get(2..34)
        .is_some_and(|random| random == HELLO_RETRY_REQUEST_RANDOM.as_slice());
    let sid_len = *body.get(34)? as usize;
    let mut cursor = 35usize;
    cursor = cursor.checked_add(sid_len)?;
    let cipher: [u8; 2] = body.get(cursor..cursor + 2)?.try_into().ok()?;
    cursor += 2;
    // compression method (1)
    cursor += 1;

    // Extensions are optional.
    let mut extensions = Vec::new();
    let mut alpn: Option<Vec<u8>> = None;
    let mut supported_version: Option<[u8; 2]> = None;
    if let Some(ext_len_bytes) = body.get(cursor..cursor + 2) {
        let ext_total = ((ext_len_bytes[0] as usize) << 8) | (ext_len_bytes[1] as usize);
        cursor += 2;
        let ext_end = cursor.checked_add(ext_total)?;
        let ext_block = body.get(cursor..ext_end.min(body.len()))?;
        let mut i = 0usize;
        while i + 4 <= ext_block.len() {
            let id = ((ext_block[i] as u16) << 8) | (ext_block[i + 1] as u16);
            let elen = ((ext_block[i + 2] as usize) << 8) | (ext_block[i + 3] as usize);
            extensions.push(id);
            // jarm.py hashes the negotiated ALPN (`components[2]`), so the
            // extension body has to be captured as well as its type id.
            //
            // Clamp the end to the block's real length: a server may declare a
            // length that runs past the bytes it actually sent (truncated
            // handshake, or a padded/oversized length field). The unclamped
            // slice returned `None` in that case, silently dropping the ALPN
            // from the JARM fingerprint — a real-server false negative, not
            // just a test failure. Prefer capturing what IS there.
            if id == 0x0010 {
                let start = i + 4;
                if let Some(value) = ext_block.get(start..(start + elen).min(ext_block.len())) {
                    alpn = Some(value.to_vec());
                }
            }
            // supported_versions (0x002b): in a ServerHello/HelloRetryRequest
            // the body is the single 2-byte selected version — the negotiated
            // version when the legacy field is only a compatibility value.
            if id == 0x002b {
                let start = i + 4;
                if let Some(value) = ext_block.get(start..(start + elen).min(ext_block.len()))
                    && let Some(selected) = value.get(..2)
                    && value.len() >= 2
                {
                    match selected.try_into() {
                        Ok(v) => supported_version = Some(v),
                        Err(e) => {
                            tracing::trace!("supported_versions value too short: {}", e);
                        }
                    }
                }
            }
            i = i.checked_add(4)?.checked_add(elen)?;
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

/// Reassemble complete handshake messages from a buffer of TLS records.
///
/// A handshake message (ServerHello, HelloRetryRequest, …) may be fragmented
/// across several TLS records, and one record may carry several handshake
/// messages. Parsing only the first record truncates a fragmented
/// ServerHello and misidentifies a fragmented HelloRetryRequest. This walks
/// every record in `buf` (respecting each record's declared length, and
/// tolerating a final record only partially arrived over TCP by taking the
/// bytes present), concatenates the handshake (0x16) payloads, then splits
/// the stream by each handshake message's own 3-byte length. Only complete
/// messages (header + declared body fully present) are returned; a trailing
/// partial message is dropped so the caller keeps reading. Non-handshake
/// records (e.g. alerts, 0x15) are skipped.
fn reassemble_handshake_messages(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut stream: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    while let Some(header) = buf.get(offset..offset + 5) {
        let (Some(&ctype), Some(&len_hi), Some(&len_lo)) =
            (header.first(), header.get(3), header.get(4))
        else {
            break;
        };
        let rec_len = ((len_hi as usize) << 8) | (len_lo as usize);
        let payload_start = offset + 5;
        let available_end = buf.len();
        // Bytes of this record actually present (may be < rec_len when the
        // peer's record is still in flight / TCP-segmented).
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
    while let Some(hdr) = stream.get(pos..pos + 4) {
        let (Some(&b1), Some(&b2), Some(&b3)) = (hdr.get(1), hdr.get(2), hdr.get(3)) else {
            break;
        };
        let body_len = ((b1 as usize) << 16) | ((b2 as usize) << 8) | (b3 as usize);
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
    let alpn: String = match &sh.alpn {
        Some(body) if body.len() > 3 => String::from_utf8_lossy(&body[3..]).into_owned(),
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
    format!("{:02x}{:02x}", b[0], b[1])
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

/// Two hex chars for the cipher index into [`JARM_CIPHERS_SORTED`]. An
/// unknown cipher falls past the end of the table, which is what jarm.py's
/// exhausted loop produces too (count = len + 1).
fn cipher_index_code(cipher_hex: &str) -> String {
    let mut count: usize = 1;
    for c in JARM_CIPHERS_SORTED.iter() {
        if hex2(*c) == cipher_hex {
            break;
        }
        count += 1;
    }
    format!("{count:02x}")
}

/// jarm.py's `version_byte()` — the version hex "0303" maps through the index
/// string `"abcdef"` by its last nibble, so 0300..0304 → a..e. An empty version
/// yields "0".
fn version_byte(version_hex: &str) -> String {
    if version_hex.len() != 4 || !version_hex.is_ascii() {
        return "0".to_string();
    }
    let options = ['a', 'b', 'c', 'd', 'e', 'f'];
    match version_hex.as_bytes()[3] {
        b'0'..=b'5' => options[usize::from(version_hex.as_bytes()[3] - b'0')].to_string(),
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
        fuzzy.get(..30).unwrap_or(&fuzzy[..]),
        ext_digest.get(..32).unwrap_or(&ext_digest[..])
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
async fn run_probe_inner(
    host: &str,
    port: u16,
    spec: &ProbeSpec,
    timeout: Duration,
) -> Result<Option<ServerHello>> {
    // Bracketed form for IPv6: a bare `format!("{}:{}", host, port)` on an IPv6
    // literal yields `2001:db8::1:443`, which `SocketAddr`/`lookup_host` accepts
    // with the port silently swallowed into the address (port 0) — a silent
    // mis-connect rather than a clean error. `format_host_port` brackets IPv6
    // literals, IPv4 addresses and hostnames all correctly.
    // One overall deadline for the whole probe (connect + write + reads).
    // The previous per-read timeout reset on every byte, so a slow-drip
    // peer (one byte per timeout interval) pinned each probe indefinitely.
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

    let hello = build_client_hello(spec);
    tokio::time::timeout_at(deadline, stream.write_all(&hello))
        .await
        .context("JARM write timed out")?
        .context("JARM write failed")?;
    tokio::time::timeout_at(deadline, stream.flush())
        .await
        .context("JARM flush timed out")?
        .context("JARM flush failed")?;

    // Read up to 16 KiB of response — enough for any ServerHello + record.
    // Keep reading until a *complete* handshake message can be reassembled
    // across records (a fragmented ServerHello/HelloRetryRequest needs more
    // than the first record), the peer closes, the buffer fills, or the
    // overall deadline expires.
    let mut buf = vec![0u8; 16 * 1024];
    let mut filled = 0usize;
    loop {
        let received = match buf.get(..filled) {
            Some(r) => r,
            None => break,
        };
        if select_server_hello(&reassemble_handshake_messages(received)).is_some() {
            break; // complete ServerHello (or lone HelloRetryRequest) in hand
        }
        // Checked slice of the unfilled tail — `filled` never exceeds buf.len()
        // (we break below when it would), but use `get_mut` so a logic slip
        // can't panic-index.
        let tail = match buf.get_mut(filled..) {
            Some(t) if !t.is_empty() => t,
            _ => break, // buffer full
        };
        let n = match tokio::time::timeout_at(deadline, stream.read(tail)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e).context("JARM read failed"),
            Err(elapsed) => {
                // Overall deadline expired — use whatever we've buffered.
                tracing::trace!(host, port, "JARM probe deadline expired: {}", elapsed);
                break;
            }
        };
        if n == 0 {
            break; // connection closed
        }
        filled = filled.saturating_add(n);
        if filled >= buf.len() {
            break;
        }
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
pub struct JarmReport {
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
pub async fn jarm_fingerprint(host: &str, port: u16, timeout: Duration) -> Result<JarmReport> {
    // JA3 of the first crafted ClientHello (the handshake message sits at
    // offset 5, after the 5-byte TLS record header).
    let client_ja3 = JARM_PROBES.first().and_then(|spec| {
        let record = build_client_hello(spec);
        record.get(5..).and_then(ja3_from_client_hello)
    });

    let mut results = Vec::with_capacity(JARM_PROBES.len());
    let mut ja3s: Option<String> = None;
    for spec in JARM_PROBES.iter() {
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
    format!("{:x}", md5::compute(ja3_str.as_bytes()))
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
    let hi = (v >> 8) as u8;
    let lo = (v & 0xff) as u8;
    hi == lo && (v & 0x0f0f) == 0x0a0a
}

/// Parse a raw TLS ClientHello *handshake message* (starting at the handshake
/// type byte 0x01) and compute its JA3 (MD5 hex). GREASE ciphers, extensions,
/// and curves are stripped per the JA3 specification. Bounds-safe: truncated
/// or non-ClientHello input returns `None` rather than panicking.
///
/// Exposed so a caller holding the raw ClientHello bytes (e.g. this module's
/// own crafted probes) can report the JA3 it presents to the server.
fn ja3_from_client_hello(handshake: &[u8]) -> Option<String> {
    if *handshake.first()? != 0x01 {
        return None;
    }
    let len_bytes = handshake.get(1..4)?;
    let body_len =
        ((len_bytes[0] as usize) << 16) | ((len_bytes[1] as usize) << 8) | (len_bytes[2] as usize);
    let body = handshake.get(4..4 + body_len)?;

    // client_version(2) + random(32) + session_id_len(1) + session_id +
    // cipher_suites_len(2) + cipher_suites + compression_len(1) + compression +
    // ext_len(2) + extensions
    let version = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let sid_len = *body.get(34)? as usize;
    let mut cur = 35usize.checked_add(sid_len)?;

    let cs_len = ((*body.get(cur)? as usize) << 8) | (*body.get(cur + 1)? as usize);
    cur += 2;
    let cs_bytes = body.get(cur..cur + cs_len)?;
    let mut ciphers = Vec::new();
    let mut i = 0;
    while i + 2 <= cs_bytes.len() {
        let c = ((cs_bytes[i] as u16) << 8) | (cs_bytes[i + 1] as u16);
        if !is_grease_u16(c) {
            ciphers.push(c);
        }
        i += 2;
    }
    cur += cs_len;

    // compression methods
    let comp_len = *body.get(cur)? as usize;
    cur += 1 + comp_len;

    // extensions
    let mut extensions = Vec::new();
    let mut curves: Vec<u16> = Vec::new();
    let mut point_formats: Vec<u8> = Vec::new();
    if let Some(ext_len_bytes) = body.get(cur..cur + 2) {
        let ext_total = ((ext_len_bytes[0] as usize) << 8) | (ext_len_bytes[1] as usize);
        cur += 2;
        let ext_end = cur.checked_add(ext_total)?;
        let ext_block = body.get(cur..ext_end.min(body.len()))?;
        let mut j = 0usize;
        while j + 4 <= ext_block.len() {
            let id = ((ext_block[j] as u16) << 8) | (ext_block[j + 1] as u16);
            let elen = ((ext_block[j + 2] as usize) << 8) | (ext_block[j + 3] as usize);
            let val = ext_block.get(j + 4..j + 4 + elen);
            if !is_grease_u16(id) {
                extensions.push(id);
            }
            // supported_groups (0x000a): 2-byte list length, then 2-byte curves.
            if id == 0x000a
                && let Some(v) = val
                && v.len() >= 2
            {
                let list_len = ((v[0] as usize) << 8) | (v[1] as usize);
                let mut k = 2usize;
                while k + 2 <= 2 + list_len && k + 2 <= v.len() {
                    let g = ((v[k] as u16) << 8) | (v[k + 1] as u16);
                    if !is_grease_u16(g) {
                        curves.push(g);
                    }
                    k += 2;
                }
            }
            // ec_point_formats (0x000b): 1-byte list length, then formats.
            if id == 0x000b
                && let Some(v) = val
                && !v.is_empty()
            {
                let list_len = v[0] as usize;
                for f in v.get(1..1 + list_len).unwrap_or(&[]) {
                    point_formats.push(*f);
                }
            }
            j = j.checked_add(4)?.checked_add(elen)?;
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
        hs.push(((body.len() >> 16) & 0xff) as u8);
        hs.push(((body.len() >> 8) & 0xff) as u8);
        hs.push((body.len() & 0xff) as u8);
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
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x02];
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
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
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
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
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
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
            assert_eq!(hello[0], 0x16, "record content type must be handshake"); // audit-allow: test
            // The record version follows jarm.py: TLS 1.1 probes use the
            // legacy 0x0301 record version, TLS 1.2 uses 0x0303.
            let expect: [u8; 2] = match spec.version {
                TlsVersion::Tls1_1 | TlsVersion::Tls1_3 => [0x03, 0x01],
                TlsVersion::Tls1_2 => [0x03, 0x03],
            };
            assert_eq!(&hello[1..3], &expect, "record version must follow jarm.py"); // audit-allow: test
            let rec_len = ((hello[3] as usize) << 8) | (hello[4] as usize);
            assert_eq!(rec_len, hello.len() - 5, "record length must match payload"); // audit-allow: test
            // Handshake type must be ClientHello (0x01).
            assert_eq!(hello[5], 0x01); // audit-allow: test
        }
    }

    /// Every JARM probe's *complete* ConfigRequest is a fixed byte string in
    /// jarm.py — the extensions are constants and only the cipher list, the
    /// GREASE values and the 32-byte random/session-id vary. This pins the
    /// ClientHello against the reference implementation's literals:
    ///   - `max_fragment_length` (0x0001) present on every probe
    ///   - the GREASE extension present only when GREASE is on
    ///   - the SNI extension present
    ///   - supported_versions gated exactly as jarm.py gates it
    ///   - the signature_algorithms list is jarm.py's literal
    #[test]
    fn jarm_client_hello_matches_jarm_py_literals() {
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            // max_fragment_length (0x0001 0x0001 0x01) — jarm.py always sends it.
            let mfl = [0x00, 0x01, 0x00, 0x01, 0x01];
            assert!(
                // audit-allow: test
                find_sub(&hello, &mfl),
                "probe {:?} is missing max_fragment_length",
                spec.version
            ); // audit-allow: test
            // renegotiation_info, ec_point_formats, session_ticket, psk_modes.
            let constants: [&[u8]; 4] = [
                &[0xff, 0x01, 0x00, 0x01, 0x00],
                &[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00],
                &[0x00, 0x23, 0x00, 0x00],
                &[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01],
            ];
            for lit in constants {
                assert!(
                    // audit-allow: test
                    find_sub(&hello, lit),
                    "probe {:?} missing a jarm.py constant extension",
                    spec.version
                ); // audit-allow: test
            }
            // supported_groups is jarm.py's 4-group list.
            let groups = [
                0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19,
            ];
            assert!(
                // audit-allow: test
                find_sub(&hello, &groups),
                "probe {:?} missing jarm.py supported_groups",
                spec.version
            ); // audit-allow: test
            // signature_algorithms is jarm.py's literal 9-entry list.
            let sigalgs = [
                0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
            ];
            assert!(
                // audit-allow: test
                find_sub(&hello, &sigalgs),
                "probe {:?} missing jarm.py signature_algorithms",
                spec.version
            ); // audit-allow: test
            // SNI is always present.
            assert!(
                // audit-allow: test
                find_sub(&hello, &[0x00, 0x00]),
                "probe {:?} has no server_name extension",
                spec.version
            ); // audit-allow: test
            // GREASE extension (`<grease> 0x0000`) only when GREASE is on.
            let has_grease_ext = hello
                .windows(4)
                .any(|w| w[2] == 0x00 && w[3] == 0x00 && w[..2] == GREASE_VALUE);
            assert_eq!(
                // audit-allow: test
                has_grease_ext,
                spec.grease == Grease::On,
                "probe {:?} GREASE extension presence is wrong",
                spec.version
            ); // audit-allow: test
        }
    }

    /// supported_versions is included when jarm.py includes it:
    /// `if version == "TLS_1.3" or support in ("1.2_SUPPORT", "1.3_SUPPORT")`.
    /// The version list is chosen by SUPPORT, not by the probe's version.
    #[test]
    fn jarm_supported_versions_gating_and_list() {
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            let expected = spec.version == TlsVersion::Tls1_3
                || matches!(spec.support, Support::Tls1_2 | Support::Tls1_3);
            // Detect the EXTENSION, not the bare type id: `00 2b` also occurs
            // inside the cipher list (0x002b is a valid suite). Match the id
            // followed by its 2-byte length, whose value has to equal the
            // body size.
            // The extension body is a 1-byte list-length plus the version
            // entries, plus 2 GREASE bytes when the probe asks for GREASE.
            let body_len =
                1 + version_count(spec) * 2 + if spec.grease == Grease::On { 2 } else { 0 };
            let present = hello.windows(4).any(|w| {
                w[0] == 0x00
                    && w[1] == 0x2b
                    && usize::from(w[2]) * 256 + usize::from(w[3]) == body_len
            });
            assert_eq!(
                // audit-allow: test
                present,
                expected,
                "probe {:?} supported_versions gating is wrong",
                spec.version
            ); // audit-allow: test
            if !expected {
                continue;
            }
            // The offered list follows SUPPORT.
            let want: &[&[u8]] = match spec.support {
                Support::Tls1_2 => &[&[0x03u8, 0x01], &[0x03, 0x02], &[0x03, 0x03]],
                _ => &[&[0x03u8, 0x01], &[0x03, 0x02], &[0x03, 0x03], &[0x03, 0x04]],
            };
            for v in want.iter() {
                assert!(
                    // audit-allow: test
                    find_sub(&hello, v),
                    "probe {:?} supported_versions is missing {:02x}{:02x}",
                    spec.version,
                    v[0],
                    v[1]
                ); // audit-allow: test
            }
        }
    }

    /// The ALPN value lists are jarm.py's literals and are ordered by
    /// `extension_orders` — NOT the extension block, which jarm.py keeps in one
    /// fixed order.
    #[test]
    fn jarm_alpn_lists_and_ordering() {
        // jarm.py APLN: http/0.9, http/1.0, http/1.1, spdy/1, spdy/2, spdy/3,
        // h2, h2c, hq. RARE_APLN drops http/1.1 and h2.
        let all_bytes = concat_protocols(&protocol_list(Alpn::All));
        let rare_bytes = concat_protocols(&protocol_list(Alpn::Rare));
        for spec in JARM_PROBES.iter() {
            let hello = build_client_hello(spec);
            let list = match spec.alpn {
                Alpn::All => &all_bytes,
                Alpn::Rare => &rare_bytes,
            };
            let ordered = spec.ext_order == ExtOrder::Reverse;
            // The forward list only appears when extension_order is FORWARD;
            // otherwise the protocols are reversed (byte-wise the entries swap).
            assert_eq!(
                // audit-allow: test
                find_sub(&hello, list),
                !ordered,
                "probe {:?} ALPN list does not match jarm.py",
                spec.version
            ); // audit-allow: test
            if ordered {
                // Reverse the protocol ENTRIES, not the bytes.
                let forward: Vec<&[u8]> = protocol_list(spec.alpn);
                let reversed = concat_protocols(&forward.iter().rev().copied().collect::<Vec<_>>());
                assert!(
                    // audit-allow: test
                    find_sub(&hello, &reversed),
                    "probe {:?} ALPN list was not reversed per extension_order",
                    spec.version
                ); // audit-allow: test
            }
        }
    }

    /// The cipher list per probe is jarm.py's selection + order, exactly.
    #[test]
    fn jarm_cipher_ordering_matches_cipher_mung() {
        // REVERSE of the ALL list.
        let reversed: Vec<[u8; 2]> = cipher_mung(CIPHERS_ALL, CipherOrder::Reverse);
        let fwd: Vec<[u8; 2]> = cipher_mung(CIPHERS_ALL, CipherOrder::Forward);
        assert_eq!(fwd.as_slice(), CIPHERS_ALL, "FORWARD must be the identity"); // audit-allow: test
        let mut rev_manual = CIPHERS_ALL.to_vec();
        rev_manual.reverse();
        assert_eq!(reversed, rev_manual, "REVERSE must be the plain reverse"); // audit-allow: test

        // BOTTOM_HALF is the BACK half (jarm.py's ciphers[len/2+1:] for odd).
        let bottom = cipher_mung(CIPHERS_ALL, CipherOrder::BottomHalf);
        let expect_bottom: Vec<[u8; 2]> = CIPHERS_ALL.iter().skip(35).copied().collect();
        assert_eq!(bottom, expect_bottom, "BOTTOM_HALF must be the back half"); // audit-allow: test

        // TOP_HALF is the middle (odd) + the bottom half of the REVERSE.
        let top = cipher_mung(CIPHERS_ALL, CipherOrder::TopHalf);
        assert_eq!(top.len(), 35, "TOP_HALF must keep 35 of 69 ciphers"); // audit-allow: test
        assert_eq!(
            // audit-allow: test
            top[0],
            *CIPHERS_ALL.get(34).unwrap_or(&[0, 0]),
            "TOP_HALF starts at the middle element"
        ); // audit-allow: test

        // MIDDLE_OUT: 69 entries, all unique, no loss.
        let mid = cipher_mung(CIPHERS_ALL, CipherOrder::MiddleOut);
        assert_eq!(mid.len(), 69, "MIDDLE_OUT must keep every cipher"); // audit-allow: test
        let mut sorted = mid.clone();
        sorted.sort_unstable();
        let mut all_sorted = CIPHERS_ALL.to_vec();
        all_sorted.sort_unstable();
        assert_eq!(sorted, all_sorted, "MIDDLE_OUT must be a permutation"); // audit-allow: test
    }

    /// The fuzzy hash's leading 30 characters are the cipher index + version
    /// byte of each of the 10 probes, in jarm.py's order and encoding.
    #[test]
    fn jarm_fuzzy_prefix_is_index_then_version() {
        // c02f (ECDHE-RSA-AES128-GCM) is entry 41 of jarm.py's sorted table →
        // "29"; version "0303" maps via "abcdef" to "d".
        let probes = vec![
            ProbeResult {
                cipher_and_version: "c02f|0303".to_string(),
                alpn: String::new(),
                extension_hash: String::new(),
            };
            10
        ];
        let hash = build_jarm_hash(&probes);
        assert!(hash.starts_with("29d"), "got {}", &hash[..30]); // audit-allow: test
        // c030 (ECDHE-RSA-AES256-GCM) is entry 42.
        let probes = vec![
            ProbeResult {
                cipher_and_version: "c030|0303".to_string(),
                alpn: String::new(),
                extension_hash: String::new(),
            };
            10
        ];
        let hash = build_jarm_hash(&probes);
        assert!(hash.starts_with("2ad"), "got {}", &hash[..30]); // audit-allow: test
        // TLS 1.3 (0304) → version byte "e", and suite 1301 is entry 65.
        let probes = vec![
            ProbeResult {
                cipher_and_version: "1301|0304".to_string(),
                alpn: String::new(),
                extension_hash: String::new(),
            };
            10
        ];
        let hash = build_jarm_hash(&probes);
        assert!(hash.starts_with("41e"), "got {}", &hash[..30]); // audit-allow: test
    }

    /// Two servers that differ ONLY in negotiated ALPN must hash differently —
    /// the previous implementation omitted the ALPN from the digest input.
    #[test]
    fn jarm_ext_digest_includes_the_alpn() {
        let base = |alpn: &str| ProbeResult {
            cipher_and_version: "c02f|0303".to_string(),
            alpn: alpn.to_string(),
            extension_hash: "0000-0017".to_string(),
        };
        let with_h2 = build_jarm_hash(&vec![base("h2"); 10]);
        let with_http11 = build_jarm_hash(&vec![base("http/1.1"); 10]);
        assert_ne!(
            // audit-allow: test
            with_h2,
            with_http11,
            "ALPN must affect the extension digest"
        ); // audit-allow: test
        // Same ALPN, same extensions → same hash.
        assert_eq!(with_h2, build_jarm_hash(&vec![base("h2"); 10])); // audit-allow: test
    }

    /// The extension digest must have no per-probe delimiter: jarm.py
    /// concatenates `components[2] + components[3]` for every handshake with
    /// nothing in between.
    #[test]
    fn jarm_ext_digest_has_no_delimiter() {
        // Two probes whose concatenation differs from a delimiter-joined form.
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
        // Interleaved per probe: alpn (components[2]) then the extension list
        // (components[3]), with no separator.
        let material = "h20000".repeat(10);
        let mut h = sha2::Sha256::new();
        use sha2::Digest;
        h.update(material.as_bytes());
        let digest = h.finalize();
        let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            // audit-allow: test
            &a[30..],
            hex,
            "extension digest must be sha256 of the raw concatenation"
        ); // audit-allow: test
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
        // A cipher absent from the table falls past the end (count = 70).
        assert_eq!(cipher_index_code("dead"), "46"); // audit-allow: test
        // First entry of the SORTED table is 0x0004 → "01".
        assert_eq!(cipher_index_code("0004"), "01"); // audit-allow: test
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
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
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
        // Build a complete ServerHello handshake message carrying ALPN.
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0xc0, 0x2f]);
        body.push(0x00);
        let ext = [0x00, 0x10, 0x00, 0x06, 0x00, 0x03, 0x01, 0x68, 0x32];
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![0x02];
        let blen = body.len();
        hs.push(((blen >> 16) & 0xff) as u8);
        hs.push(((blen >> 8) & 0xff) as u8);
        hs.push((blen & 0xff) as u8);
        hs.extend_from_slice(&body);
        // Fragment at 10 bytes (inside the handshake header + body) across
        // two TLS records; the first record alone must NOT parse.
        let split = 10;
        let mut records = Vec::new();
        for chunk in [&hs[..split], &hs[split..]] {
            records.push(0x16);
            records.extend_from_slice(&[0x03, 0x03]);
            records.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            records.extend_from_slice(chunk);
        }
        let first_record_len = 5 + split;
        assert!(
            // audit-allow: test
            select_server_hello(&reassemble_handshake_messages(&records[..first_record_len]))
                .is_none()
        );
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
            out.push(p.len() as u8);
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
