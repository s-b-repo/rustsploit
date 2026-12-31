//! Fast Pair device database and Anti-Spoofing public-key resolution.
//!
//! The model-ID → device table is the **KU Leuven COSIC WhisperPair research
//! dataset** (`model_ids.csv`, ~2,900 registered Fast Pair models with names,
//! manufacturer, device type and Find Hub tracking flag), embedded at compile
//! time and parsed lazily on first use.
//!
//! The attack needs the target model's **Anti-Spoofing public key** (secp256r1).
//! Google serves it only to registered Seekers — it is NOT in any public dataset
//! (the CSV carries names, not keys), so a key is resolved at run time:
//!   1. operator override   `setg antispoofing_key <base64>`   (reliable, per-target)
//!   2. Google metadata API `setg gfp_metadata_url <url-template>` (+ `gfp_api_key`)
//!
//! Detection (`testall`) needs no key — see `mod.rs`. The 256-bit Anti-Spoofing
//! *private* key is NOT brute-forceable; "harvesting" enumerates the model-ID
//! space against the metadata API to collect *public* keys.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Result, anyhow};
use p256::PublicKey;

use super::crypto;

/// The COSIC WhisperPair model-ID dataset, embedded at compile time.
static MODEL_DB_CSV: &str = include_str!("model_ids.csv");

/// A registered Fast Pair Provider model (from the research dataset). The model
/// ID itself is the map key, so it is not duplicated here.
#[derive(Debug, Clone)]
pub struct KnownDevice {
    pub name: String,
    pub manufacturer: String,
    pub device_type: String,
    pub supports_tracking: bool,
}

/// Lazily-parsed model-ID → device map (built once on first lookup).
fn device_map() -> &'static HashMap<u32, KnownDevice> {
    static MAP: OnceLock<HashMap<u32, KnownDevice>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut map = HashMap::new();
        for line in MODEL_DB_CSV.lines().skip(1) {
            if line.trim().is_empty() {
                continue;
            }
            let cols = parse_csv_line(line);
            let [c0, c1, c2, c3, _, c5, ..] = cols.as_slice() else {
                continue;
            };
            let Ok(model_id) = c0.trim().parse::<u32>() else {
                continue;
            };
            map.insert(
                model_id,
                KnownDevice {
                    name: c1.trim().to_string(),
                    manufacturer: c2.trim().to_string(),
                    device_type: c3.trim().to_string(),
                    supports_tracking: c5.trim().eq_ignore_ascii_case("true"),
                },
            );
        }
        map
    })
}

/// Minimal RFC-4180-style CSV line parser: comma-separated fields, optionally
/// double-quoted so a field may contain commas; `""` is an escaped quote.
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    fields.push(cur);
    fields
}

/// Look up a model by its 24-bit ID.
pub fn lookup(model_id: u32) -> Option<&'static KnownDevice> {
    device_map().get(&model_id)
}

/// Number of models in the embedded dataset.
pub fn device_count() -> usize {
    device_map().len()
}

/// All known model IDs (used by the `harvest` sweep).
pub fn all_model_ids() -> Vec<u32> {
    device_map().keys().copied().collect()
}

/// Cheap, local report of how an Anti-Spoofing key would be sourced, for the
/// `info` display. Does not fetch and does not error — `None` simply means no
/// key source is configured yet.
pub async fn key_source() -> Option<&'static str> {
    let stores = crate::tenant::resolve();
    let go = stores.global_options();
    if go
        .get("antispoofing_key")
        .await
        .is_some_and(|k| !k.trim().is_empty())
    {
        return Some("operator key");
    }
    if go
        .get("gfp_metadata_url")
        .await
        .is_some_and(|u| !u.trim().is_empty())
    {
        return Some("metadata API");
    }
    None
}

/// Field types inside a Fast Pair Account Data / LE Audio Sharing payload.
///
/// Every TLV field is introduced by a `0bLLLLTTTT` header octet: the length
/// of the field body in the **high** nibble, the field type in the **low**
/// nibble. See the Google Fast Pair provider specification,
/// "Advertising payload: Fast Pair Account Data" and "LE Audio Sharing
/// Advertising payload".
pub mod field_type {
    /// Account Key Filter, "show UI indication" (type `0b0000`).
    pub const ACCOUNT_KEY_FILTER: u8 = 0b0000;
    /// Salt (type `0b0001`), always 2 bytes.
    pub const SALT: u8 = 0b0001;
    /// Account Key Filter, "hide UI indication" (type `0b0010`).
    pub const ACCOUNT_KEY_FILTER_NO_UI: u8 = 0b0010;
    /// Model ID (type `0b0111`), always 3 bytes.
    pub const MODEL_ID: u8 = 0b0111;
    /// FP Capability Map (type `0b1000`).
    pub const CAPABILITY_MAP: u8 = 0b1000;
}

/// A parsed Fast Pair `0xFE2C` service-data payload.
///
/// The provider advertises one of three shapes:
///
/// 1. **Discoverable** — exactly 3 bytes: the 24-bit model ID.
/// 2. **Discoverable, LE Audio Sharing** — a version/flags octet (`0x00`)
///    followed by a Model ID field and an optional FP Capability Map field.
/// 3. **Not discoverable** — a version/flags octet followed by an
///    Account Key Filter field and a Salt field. This is the
///    "steady state" form and carries **no** model ID.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastPairServiceData {
    /// 24-bit model ID, when the advert carried one.
    pub model_id: Option<u32>,
    /// The provider is in pairing mode (discoverable).
    pub pairing_mode: bool,
    /// The provider advertises an account-key filter (not in pairing mode).
    pub steady_state: bool,
    /// FP Capability Map octet, when the LE Audio Sharing form was used.
    pub capability_map: Option<u8>,
    /// Size of the advertised account-key filter, in bytes.
    pub account_key_filter_len: Option<usize>,
    /// Size of the advertised salt field, in bytes (`2` per the spec).
    pub salt_len: Option<usize>,
}

/// Parse a Fast Pair `0xFE2C` service-data payload.
///
/// Returns `None` when the payload matches none of the three shapes the
/// specification defines — a truncated TLV walk, an unknown version octet or
/// a field that runs past the end of the payload all fail here rather than
/// being guessed at.
pub fn parse_service_data(data: &[u8]) -> Option<FastPairServiceData> {
    // Shape 1: the bare 24-bit model ID, no version octet.
    if data.len() == 3 {
        return Some(FastPairServiceData {
            model_id: Some(model_id_from_bytes(data)),
            pairing_mode: true,
            ..Default::default()
        });
    }

    // Shapes 2 and 3: a version/flags octet followed by TLV fields.
    //
    // The leading octet is `version (bits 7-4) | flags (bits 3-0)`. The
    // previous code demanded the literal `0x00`, which dropped every version-1
    // payload — including a JBL PartyBox Club 120 seen live at RSSI -93
    // advertising `10 60 08 42 42 54 43 fe 21 fd a3` (version 1, a 6-byte
    // account-key filter and a 2-byte salt). That is the steady-state shape
    // and the prime WhisperPair target, so the operator never saw it.
    let Some((&ver_flags, mut cursor)) = data.split_first() else {
        return None;
    };
    if cursor.is_empty() {
        return None;
    }
    let version = ver_flags >> 4;
    if version > 1 {
        return None;
    }

    let mut out = FastPairServiceData::default();
    while let Some((&header, after)) = cursor.split_first() {
        let len = usize::from(header >> 4);
        let ftype = header & 0x0F;
        let (body, rest) = after.split_at_checked(len)?;
        cursor = rest;
        match ftype {
            field_type::MODEL_ID => {
                if body.len() == 3 {
                    out.model_id = Some(model_id_from_bytes(body));
                    out.pairing_mode = true;
                }
            }
            field_type::CAPABILITY_MAP => {
                if let Some(first) = body.first() {
                    out.capability_map = Some(*first);
                }
            }
            field_type::ACCOUNT_KEY_FILTER | field_type::ACCOUNT_KEY_FILTER_NO_UI => {
                out.account_key_filter_len = Some(body.len());
                out.steady_state = true;
            }
            field_type::SALT => {
                out.salt_len = Some(body.len());
            }
            _ => {}
        }
    }
    Some(out)
}

/// Pack three bytes into the 24-bit Fast Pair model ID.
fn model_id_from_bytes(bytes: &[u8]) -> u32 {
    let b0 = u32::from(bytes.first().copied().unwrap_or(0));
    let b1 = u32::from(bytes.get(1).copied().unwrap_or(0));
    let b2 = u32::from(bytes.get(2).copied().unwrap_or(0));
    (b0 << 16) | (b1 << 8) | b2
}

/// Extract the 24-bit model ID from Fast Pair service data, but only when the
/// device is **discoverable**. The plain pairing-mode advert carries exactly
/// the 3-byte model ID; the LE Audio Sharing form carries it inside a TLV
/// field. When not in pairing mode the advert carries an account-key filter
/// instead, from which the model ID cannot be recovered.
pub fn model_id_from_service_data(data: &[u8]) -> Option<u32> {
    parse_service_data(data)
        .filter(|p| p.pairing_mode)
        .and_then(|p| p.model_id)
}

/// `true` when the service data is an account-key filter (device advertising
/// but NOT in pairing mode) — the prime WhisperPair "SteadyState" target.
///
/// The detection follows the specification's TLV layout rather than a length
/// heuristic: a version/flags octet, then an Account Key Filter field of type
/// `0b0000`/`0b0010` carrying at least 4 bytes (the Bloom filter size for a
/// single account key), and no model ID.
///
/// Two things this used to get wrong:
///
/// * the salt field was required to be exactly 2 bytes. A real steady-state
///   advertiser seen live (`44:51:D3:E4:17:1F`, `00 40 90 02 70 01 11 69`)
///   emits a **1-byte** salt, and the `== Some(2)` test silently dropped the
///   target from the list.
/// * the version octet had to be `0x00` (see [`parse_service_data`]).
///
/// The filter itself is the signal, so the salt is recorded but optional; a
/// payload carrying a Model ID field is pairing mode, not steady state, and
/// is rejected by the `model_id.is_none()` test.
pub fn is_account_key_filter(data: &[u8]) -> bool {
    let Some(parsed) = parse_service_data(data) else {
        return false;
    };
    if !parsed.steady_state {
        return false;
    }
    let Some(filter_len) = parsed.account_key_filter_len else {
        return false;
    };
    // The Bloom filter holds at least one key: s = floor(1.2 * n) + 3 bytes.
    filter_len >= 4 && parsed.model_id.is_none()
}

/// Resolve the Anti-Spoofing public key for a target. `model_id` may be `None`
/// (e.g. a SteadyState target whose advert has no model ID) — in that case only
/// the operator override can satisfy the request.
pub async fn resolve_antispoofing_key(model_id: Option<u32>) -> Result<PublicKey> {
    let stores = crate::tenant::resolve();
    let go = stores.global_options();

    // 1. Operator-supplied key (the reliable per-target path).
    if let Some(k) = go.get("antispoofing_key").await
        && !k.trim().is_empty()
    {
        return crypto::parse_provider_pubkey_b64(&k);
    }

    // 2. Local key cache (persisted across sessions).
    if let Some(mid) = model_id {
        if let Some(cached) = cached_key(mid) {
            return crypto::parse_provider_pubkey_b64(&cached);
        }
    }

    // 3. Google Nearby Devices metadata API (if configured).
    if let Some(mid) = model_id
        && let Some(k) = fetch_from_metadata_api(mid).await?
    {
        cache_key(mid, &k);
        return crypto::parse_provider_pubkey_b64(&k);
    }

    Err(anyhow!(
        "no Anti-Spoofing public key available{}. Supply one with \
         `setg antispoofing_key <base64>`, or configure the metadata API with \
         `setg gfp_metadata_url <url-template>` (and `setg gfp_api_key <key>`).",
        match model_id {
            Some(m) => format!(" for model 0x{m:06X}"),
            None => String::new(),
        }
    ))
}

/// Fetch the base64 Anti-Spoofing public key for a model from a configurable
/// metadata endpoint. Returns `Ok(None)` when the operator hasn't configured an
/// endpoint (so resolution falls through to a clear error). The URL template
/// may contain `{model_id}` (6-hex-digit upper-case) and `{api_key}`.
pub async fn fetch_from_metadata_api(model_id: u32) -> Result<Option<String>> {
    let stores = crate::tenant::resolve();
    let go = stores.global_options();
    let template = match go.get("gfp_metadata_url").await {
        Some(u) if !u.trim().is_empty() => u,
        _ => return Ok(None),
    };
    let api_key = match go.get("gfp_api_key").await {
        Some(k) if !k.trim().is_empty() => k,
        _ => String::new(),
    };

    let url = template
        .replace("{model_id}", &format!("{model_id:06X}"))
        .replace("{api_key}", api_key.trim());

    let client = crate::utils::network::build_http_client(Duration::from_secs(15))
        .map_err(|e| anyhow!("building HTTP client for metadata fetch: {e}"))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| anyhow!("metadata API request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(anyhow!(
            "metadata API returned HTTP {} for model 0x{model_id:06X}",
            resp.status()
        ));
    }
    const MAX_METADATA_BODY: usize = 256 * 1024;
    let raw = crate::utils::safe_io::read_http_body_capped(resp, MAX_METADATA_BODY)
        .await
        .map_err(|e| anyhow!("reading metadata API response: {e}"))?;
    let body = String::from_utf8(raw)
        .map_err(|e| anyhow!("metadata API response is not valid UTF-8: {e}"))?;

    Ok(extract_antispoofing_key_from_response(&body))
}

/// Pull the base64 Anti-Spoofing public key out of a metadata response. Accepts
/// either a JSON object (trying the field names seen in Nearby metadata) or a
/// raw base64 body.
fn extract_antispoofing_key_from_response(body: &str) -> Option<String> {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(json) => {
            for key in [
                "anti_spoofing_public_key",
                "antiSpoofingPublicKey",
                "anti_spoofing_key_pair",
                "publicKey",
                "public_key",
            ] {
                if let Some(v) = find_string_field(&json, key) {
                    return Some(v);
                }
            }
            None
        }
        Err(e) => {
            tracing::debug!(
                "wpair: metadata API response is not valid JSON ({e}); treating as raw base64"
            );
            let trimmed = body.trim();
            if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
                Some(trimmed.to_string())
            } else {
                None
            }
        }
    }
}

/// Recursively search a JSON value for the first string under `field`.
fn find_string_field(value: &serde_json::Value, field: &str) -> Option<String> {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(s)) = map.get(field) {
                return Some(s.clone());
            }
            for v in map.values() {
                if let Some(found) = find_string_field(v, field) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => arr.iter().find_map(|v| find_string_field(v, field)),
        _ => None,
    }
}

static KEY_CACHE: std::sync::OnceLock<std::sync::Mutex<HashMap<u32, String>>> =
    std::sync::OnceLock::new();

fn key_cache() -> &'static std::sync::Mutex<HashMap<u32, String>> {
    KEY_CACHE.get_or_init(|| {
        let mut map = HashMap::new();
        if let Some(path) = key_cache_path() {
            if path.exists() {
                match std::fs::read_to_string(&path) {
                    Ok(data) => {
                        for line in data.lines() {
                            let trimmed = line.trim();
                            if trimmed.is_empty() || trimmed.starts_with('#') {
                                continue;
                            }
                            if let Some((id_str, key)) = trimmed.split_once(' ') {
                                match u32::from_str_radix(id_str, 16) {
                                    Ok(id) => {
                                        map.insert(id, key.to_string());
                                    }
                                    Err(e) => tracing::warn!(
                                        "wpair: key-cache row '{trimmed}' has a malformed \
                                         model id ({e}) — skipped"
                                    ),
                                }
                            }
                        }
                        tracing::debug!("wpair: loaded {} cached anti-spoofing keys", map.len());
                    }
                    Err(e) => {
                        tracing::debug!("wpair: could not read key cache {}: {e:#}", path.display())
                    }
                }
            }
        }
        std::sync::Mutex::new(map)
    })
}

fn key_cache_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let mut path: std::path::PathBuf = home.into();
    path.push(".rustsploit");
    path.push("wpair_keys");
    Some(path)
}

fn cache_key(model_id: u32, key: &str) {
    let mut guard = match key_cache().lock() {
        Ok(g) => g,
        Err(poisoned) => {
            tracing::warn!("wpair: key cache mutex poisoned — recovering its contents");
            poisoned.into_inner()
        }
    };
    guard.insert(model_id, key.to_string());
    if let Some(path) = key_cache_path() {
        let mut content = String::from("# WhisperPair anti-spoofing key cache\n");
        for (id, k) in guard.iter() {
            content.push_str(&format!("{:06X} {}\n", id, k));
        }
        if let Err(e) = crate::utils::persistence::atomic_write_private(&path, content.as_bytes()) {
            tracing::debug!("wpair: failed to write key cache: {e:#}");
        }
    }
}

fn cached_key(model_id: u32) -> Option<String> {
    let guard = match key_cache().lock() {
        Ok(g) => g,
        Err(poisoned) => {
            tracing::warn!("wpair: key cache mutex poisoned — recovering its contents");
            poisoned.into_inner()
        }
    };
    guard.get(&model_id).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bare 3-byte pairing-mode advert.
    #[test]
    fn bare_model_id_is_pairing_mode() {
        let parsed = parse_service_data(&[0x05, 0x82, 0xFD]);
        let expected = Some(FastPairServiceData {
            model_id: Some(0x0582FD),
            pairing_mode: true,
            ..Default::default()
        });
        assert_eq!(parsed, expected); // audit-allow: test
        let mid = model_id_from_service_data(&[0x05, 0x82, 0xFD]);
        assert_eq!(mid, Some(0x0582FD)); // audit-allow: test
        assert!(!is_account_key_filter(&[0x05, 0x82, 0xFD])); // audit-allow: test
    }

    /// LE Audio Sharing: version octet + Model ID field + capability map.
    #[test]
    fn le_audio_sharing_payload_carries_model_id() {
        // 0x00 | header 0x37 (len 3, type 0b0111 Model ID) | 3 bytes | header
        // 0x18 (len 1, type 0b1000 capability map) | map byte
        let data = [0x00, 0x37, 0x05, 0x82, 0xFD, 0x18, 0x01];
        let parsed = parse_service_data(&data);
        assert_eq!(parsed.and_then(|p| p.model_id), Some(0x0582FD)); // audit-allow: test
        assert!(parsed.is_some_and(|p| p.pairing_mode)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.capability_map), Some(0x01)); // audit-allow: test
        // The LE Audio Sharing payload is NOT an account-key filter — the old
        // length heuristic mislabelled it as a steady-state target.
        assert!(!is_account_key_filter(&data)); // audit-allow: test
    }

    /// Steady state: version octet + filter field (type 0) + 2-byte salt.
    #[test]
    fn account_key_filter_is_steady_state() {
        // s = 4 bytes of Bloom filter (one account key), then header 0x21
        // (len 2, type 0b0001 salt) and the 2 salt bytes.
        let data = [0x00, 0x40, 0xAA, 0xBB, 0xCC, 0xDD, 0x21, 0x12, 0x34];
        let parsed = parse_service_data(&data);
        assert!(parsed.is_some_and(|p| p.steady_state)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.account_key_filter_len), Some(4)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.salt_len), Some(2)); // audit-allow: test
        assert!(is_account_key_filter(&data)); // audit-allow: test
        // No model ID is recoverable from the steady-state form.
        assert_eq!(model_id_from_service_data(&data), None); // audit-allow: test
    }

    /// The "hide UI indication" filter type is equally valid.
    #[test]
    fn account_key_filter_hide_ui_is_steady_state() {
        let data = [0x00, 0x42, 0xAA, 0xBB, 0xCC, 0xDD, 0x21, 0x12, 0x34];
        assert!(is_account_key_filter(&data)); // audit-allow: test
    }

    /// A payload that never completes its TLV walk is rejected. The salt is
    /// no longer required to be present — it is not the discriminator — but a
    /// filter whose body is truncated still fails the walk.
    #[test]
    fn truncated_tlv_walks_are_not_account_key_filters() {
        // Too short.
        assert!(!is_account_key_filter(&[0x00])); // audit-allow: test
        // Filter too short (the Bloom filter needs at least 4 bytes).
        assert!(!is_account_key_filter(&[0x00, 0x30, 1, 2, 3, 0x21, 1, 2])); // audit-allow: test
        // Salt truncated: the filter itself never completes.
        assert!(!is_account_key_filter(&[0x00, 0x40, 1, 2, 3, 4, 0x21, 1])); // audit-allow: test
    }

    /// A version-1 payload is a valid steady-state advert.
    ///
    /// Observed live on a **JBL PartyBox Club 120** (`71:D8:2F:7D:18:85`):
    /// `10 60 08 42 42 54 43 fe 21 fd a3` = version 1, a 6-byte account-key
    /// filter and a 2-byte salt. The old parser rejected it outright because
    /// it demanded the literal version octet `0x00`, and the operator never
    /// saw the device.
    #[test]
    fn version_one_steady_state_is_recognised() {
        let data = [
            0x10, 0x60, 0x08, 0x42, 0x42, 0x54, 0x43, 0xfe, 0x21, 0xfd, 0xa3,
        ];
        let parsed = parse_service_data(&data);
        assert!(parsed.is_some_and(|p| p.steady_state)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.account_key_filter_len), Some(6)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.salt_len), Some(2)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.model_id), None); // audit-allow: test
        assert!(is_account_key_filter(&data)); // audit-allow: test
        // A steady-state advert carries no model ID, so the WhisperPair
        // "SteadyState" branch is the one that applies.
        assert_eq!(model_id_from_service_data(&data), None); // audit-allow: test
    }

    /// A 1-byte salt is still a steady-state advert.
    ///
    /// Observed live on `44:51:D3:E4:17:1F` (`00 40 90 02 70 01 11 69`);
    /// the old `salt_len == Some(2)` test dropped it.
    #[test]
    fn one_byte_salt_is_still_steady_state() {
        let data = [0x00, 0x40, 0x90, 0x02, 0x70, 0x01, 0x11, 0x69];
        let parsed = parse_service_data(&data);
        assert!(parsed.is_some_and(|p| p.steady_state)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.account_key_filter_len), Some(4)); // audit-allow: test
        assert_eq!(parsed.and_then(|p| p.salt_len), Some(1)); // audit-allow: test
        assert!(is_account_key_filter(&data)); // audit-allow: test
    }

    /// A payload that carries a Model ID is pairing mode, not steady state.
    #[test]
    fn payload_with_a_model_id_is_not_steady_state() {
        let data = [0x00, 0x37, 0x05, 0x82, 0xFD];
        assert!(parse_service_data(&data).is_some_and(|p| p.pairing_mode)); // audit-allow: test
        assert!(!is_account_key_filter(&data)); // audit-allow: test
    }

    /// An unknown version is rejected rather than guessed at.
    #[test]
    fn unknown_versions_are_rejected() {
        assert_eq!(parse_service_data(&[0x20, 0x40, 1, 2, 3, 4]), None); // audit-allow: test
        assert!(!is_account_key_filter(&[0x20, 0x40, 1, 2, 3, 4])); // audit-allow: test
    }
}
