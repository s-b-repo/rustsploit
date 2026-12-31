//! Post-Quantum Encrypted Channel — Rustsploit Server Side
//!
//! SSH-style identity model with a TRIPLE-hybrid handshake chaining three
//! independent key-agreement legs into one HKDF input:
//!   1. X25519            — classical ECDH (hybrid safety net per IETF/NIST).
//!   2. ML-KEM-1024       — FIPS 203 lattice KEM (NIST security category 5).
//!   3. Classic McEliece 460896 — code-based KEM, algorithmically independent
//!      of the lattice family, so a break in lattice cryptanalysis does not
//!      compromise the session.
//! All three shared secrets are concatenated into the IKM, so an attacker must
//! break ALL THREE to recover the session key. ChaCha20-Poly1305 AEAD protects
//! records. This is the SOLE transport security — no TLS, no API keys.
//!
//! ## Peer obligations (both added by the transport security audit)
//!
//! 1. **Proof of private-key possession at handshake.** Every
//!    `HandshakeRequest` must carry `client_identity_proof`: a digest that is
//!    only computable with the *private* half of the enrolled X25519 identity
//!    key (see the field's doc comment). Public keys alone no longer mint a
//!    session — a request without a valid proof is rejected before any session
//!    state exists. The server identity public key the client needs for that
//!    derivation is echoed in the handshake response and returned by
//!    `/pq/register-key` (see `RegisterKeyResponse::server_identity_x25519_pub`).
//! 2. **WebSocket per-epoch chain derivation.** WS sub-sessions still use an
//!    in-frame ratchet, but the chains re-derive from the connection's stable
//!    `ws_root` each time the epoch advances (after `WS_REKEY_AFTER` frames in
//!    a direction). The new epoch is carried in the frame nonce, so both ends
//!    resynchronise without an extra round trip. Epoch 0 keeps the original
//!    labels, so the first `WS_REKEY_AFTER` frames stay byte-compatible with
//!    peers that predate the rekey.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context as _;

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use ml_kem::{Encapsulate, Generate, Key, KeyExport, MlKem1024};
use rand::RngExt;
use sha2::{Sha256, Sha512};
use tokio::sync::RwLock;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const PROTOCOL_VERSION: &str = "pqxdh-v3-x25519-mlkem1024-mceliece460896";
// HKDF "labels" — these are the protocol-version domain separators that
// get mixed with the server's long-term identity to produce per-deployment
// salts. They are NOT used directly as HKDF salts; see `derive_salt`. This
// way two independent deployments derive different KDF domains even though
// they speak the same protocol, and the salts are cryptographically bound
// to the host identity (which is verified during the handshake).
const KDF_LABEL_HANDSHAKE: &[u8] = b"Rustsploit-PQXDH-v2/handshake";
const KDF_LABEL_RATCHET: &[u8] = b"Rustsploit-PQXDH-v2/ratchet";
const KDF_LABEL_WS_V1: &[u8] = b"Rustsploit-PQXDH-v2/ws-v1";
const DEFAULT_REKEY_AFTER: u64 = 100;
/// Frames per direction under one WS sub-session epoch before that direction
/// re-derives its chains from the connection's stable root. The epoch rides
/// in the frame nonce, so both ends resynchronise without a round trip.
const WS_REKEY_AFTER: u64 = 256;

/// Produce a per-(server, client) HKDF salt that requires possession of one
/// of the two identity private keys to compute.
///
/// Definition:
///
///   salt = SHA-256(label || server_x25519_pub || client_x25519_pub
///                        || identity_dh)
///
/// where:
///   - `server_x25519_pub` and `client_x25519_pub` are the two long-term
///     identity *public* keys (the "2 keys together" property).
///   - `identity_dh` = `X25519(server_id_priv, client_id_pub)` =
///     `X25519(client_id_priv, server_id_pub)`. The two keypairs only
///     produce matching DH bytes if both sides hold their respective
///     legitimate private keys — that's the "if they match" property.
///   - `label` provides domain separation between handshake / ratchet /
///     ws-subsession contexts so the same identity pair derives distinct
///     salts for each protocol layer.
///
/// ML-KEM keys are no longer mixed in here. They were redundant: the
/// ML-KEM shared secret already enters the handshake IKM directly, and
/// hashing the encapsulation keys into the salt added bytes without
/// adding security. The X25519 identity DH is the right cryptographic
/// hook for "did the peer prove possession of the matching private key".
fn derive_salt(
    label: &[u8],
    server_x25519_pub: &[u8; 32],
    client_x25519_pub: &[u8; 32],
    identity_dh: &[u8; 32],
) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(label);
    h.update(server_x25519_pub);
    h.update(client_x25519_pub);
    h.update(identity_dh);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Identity Keys
// ---------------------------------------------------------------------------

/// Atomically write a sensitive file using a unique `O_EXCL` + `O_NOFOLLOW`
/// temp file created with mode `0o600`, `sync_all()`, and cleanup on failure.
fn atomic_write_secret_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(parent)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(parent)?;
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
    let tmp = std::path::PathBuf::from(tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("create temp file {}", tmp.display()))?;
    let res = match std::io::Write::write_all(&mut file, bytes).and_then(|()| file.sync_all()) {
        Ok(()) => {
            drop(file);
            std::fs::rename(&tmp, path).map_err(anyhow::Error::from)
        }
        Err(e) => {
            drop(file);
            Err(anyhow::Error::from(e))
        }
    };
    if res.is_err()
        && let Err(rm_err) = std::fs::remove_file(&tmp)
        && rm_err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!("failed to clean up temp file {}: {}", tmp.display(), rm_err);
    }
    res
}

/// Derive a 32-byte key from a passphrase and 32-byte salt using Argon2id.
/// Shared by `HostIdentity` and encrypted local stores (`cred_store`).
pub(crate) fn derive_passphrase_key(
    passphrase: &str,
    salt: &[u8; 32],
) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    use argon2::Argon2;
    let argon2 = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(131072, 4, 2, Some(32))
            .map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| anyhow::anyhow!("argon2 KDF failed: {e}"))?;
    Ok(key)
}

pub struct HostIdentity {
    pub x25519_secret: StaticSecret,
    pub x25519_public: PublicKey,
    /// ML-KEM-1024 decapsulation key bytes. Wrapped in `Zeroizing` so the
    /// secret material is wiped on drop — `Vec<u8>` does not zero its
    /// backing buffer, and ml-kem's `DecapsulationKey` zeroes only itself,
    /// not the serialized form we keep here.
    pub mlkem_dk: Zeroizing<Vec<u8>>,
    pub mlkem_ek: Vec<u8>,
}

#[derive(Clone)]
pub struct ClientPublicIdentity {
    pub name: String,
    pub x25519_public: [u8; 32],
    pub mlkem_ek: Vec<u8>,
    /// Classic McEliece 460896 public key (524160 bytes). Enrolled once; the
    /// server encapsulates the code-based KEM leg to this key during handshake.
    pub mceliece_public: Vec<u8>,
}

/// Identity fingerprint over an ordered list of public-key parts. The server's
/// fingerprint covers `[x25519, mlkem]`; a client's covers
/// `[x25519, mlkem, mceliece]`. Concatenation order is fixed, so this is just
/// `SHA-256(part0 || part1 || ...)` truncated to 128 bits.
pub fn fingerprint(parts: &[&[u8]]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    for p in parts {
        hasher.update(p);
    }
    let hash = hasher.finalize();
    format!("PQ256:{}", hex::encode(&hash[..16]))
}

impl HostIdentity {
    /// Generate a fresh host identity. ML-KEM keygen pulls from the OS RNG
    /// — failure is rare but possible (RNG exhaustion, bad entropy source);
    /// propagate as `Result` instead of panicking the daemon at startup.
    pub fn generate() -> anyhow::Result<Self> {
        let x25519_secret = {
            let mut key_bytes = [0u8; 32];
            rand::rng().fill(&mut key_bytes);
            StaticSecret::from(key_bytes)
        };
        let x25519_public = PublicKey::from(&x25519_secret);
        // `rand::rng()` returns `ThreadRng` (ChaCha12 reseeded from `OsRng`)
        // which satisfies `ml-kem`'s `TryCryptoRng` bound.
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::try_generate_from_rng(&mut rand::rng())
            .map_err(|e| anyhow::anyhow!("ML-KEM key generation failed: {e:?}"))?;
        let ek = dk.encapsulation_key().clone();
        // Serialize keys to bytes
        let dk_bytes: Vec<u8> = dk.to_bytes().to_vec();
        let ek_bytes: Vec<u8> = ek.to_bytes().to_vec();

        Ok(HostIdentity {
            x25519_secret,
            x25519_public,
            mlkem_dk: Zeroizing::new(dk_bytes),
            mlkem_ek: ek_bytes,
        })
    }

    pub fn save(&self, path: &Path, passphrase: Option<&str>) -> anyhow::Result<()> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;

        let data = match passphrase {
            Some(pass) => {
                let plaintext_secrets = serde_json::json!({
                    "x25519_secret": b64.encode(self.x25519_secret.as_bytes()),
                    "mlkem_dk": b64.encode(&self.mlkem_dk),
                });
                let plaintext = serde_json::to_vec(&plaintext_secrets)?;

                let salt: [u8; 32] = {
                    let mut s = [0u8; 32];
                    rand::rng().fill(&mut s);
                    s
                };
                let key = Self::derive_key_from_passphrase(pass, &salt)?;
                let nonce_bytes: [u8; 12] = {
                    let mut n = [0u8; 12];
                    rand::rng().fill(&mut n);
                    n
                };

                let cipher = ChaCha20Poly1305::new((&*key).into());
                let nonce: chacha20poly1305::Nonce = nonce_bytes.into();
                let mut aad = Vec::with_capacity(32 + self.mlkem_ek.len() + PROTOCOL_VERSION.len());
                aad.extend_from_slice(self.x25519_public.as_bytes());
                aad.extend_from_slice(&self.mlkem_ek);
                aad.extend_from_slice(PROTOCOL_VERSION.as_bytes());
                let ciphertext = cipher
                    .encrypt(
                        &nonce,
                        Payload {
                            msg: &plaintext,
                            aad: &aad,
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("encryption failed: {e}"))?;

                serde_json::json!({
                    "version": PROTOCOL_VERSION,
                    "encrypted": true,
                    "argon2_salt": b64.encode(salt),
                    "nonce": b64.encode(nonce_bytes),
                    "ciphertext": b64.encode(&ciphertext),
                    "x25519_public": b64.encode(self.x25519_public.as_bytes()),
                    "mlkem_ek": b64.encode(&self.mlkem_ek),
                })
            }
            None => {
                serde_json::json!({
                    "version": PROTOCOL_VERSION,
                    "x25519_secret": b64.encode(self.x25519_secret.as_bytes()),
                    "x25519_public": b64.encode(self.x25519_public.as_bytes()),
                    "mlkem_dk": b64.encode(&self.mlkem_dk),
                    "mlkem_ek": b64.encode(&self.mlkem_ek),
                })
            }
        };

        let serialized = serde_json::to_string_pretty(&data)?;
        atomic_write_secret_file(path, serialized.as_bytes())?;
        Ok(())
    }

    fn derive_key_from_passphrase(
        passphrase: &str,
        salt: &[u8; 32],
    ) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        derive_passphrase_key(passphrase, salt)
    }

    fn read_file_nofollow(path: &Path, warn_perms: bool) -> anyhow::Result<String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(crate::native::io::O_NOFOLLOW);
        }
        let mut file = opts.open(path).map_err(|e| {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                return anyhow::anyhow!(
                    "Refusing to read host identity through symlink: {}",
                    path.display()
                );
            }
            anyhow::Error::new(e).context(format!("open host-key file {}", path.display()))
        })?;
        let meta = file
            .metadata()
            .with_context(|| format!("fstat host-key file {}", path.display()))?;
        if !meta.is_file() {
            anyhow::bail!(
                "Refusing to read non-regular host identity file: {}",
                path.display()
            );
        }
        #[cfg(unix)]
        if warn_perms {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                tracing::warn!(
                    "Host identity file {} has mode {:o} (should be 600). Anyone with read access can impersonate this server.",
                    path.display(),
                    mode
                );
            }
        }
        let mut content = String::new();
        std::io::Read::read_to_string(&mut file, &mut content)
            .with_context(|| format!("read host-key file {}", path.display()))?;
        Ok(content)
    }

    pub fn load(path: &Path, passphrase: Option<&str>) -> anyhow::Result<Self> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD;

        let content = Self::read_file_nofollow(path, true)?;
        let data: serde_json::Value = serde_json::from_str(&content)?;

        let encrypted = data
            .get("encrypted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if encrypted {
            let pass = passphrase.ok_or_else(|| {
                anyhow::anyhow!(
                    "Host key is encrypted but no passphrase provided (use --pq-key-passphrase)"
                )
            })?;

            let salt_bytes = b64.decode(
                data["argon2_salt"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing argon2_salt"))?,
            )?;
            let salt: [u8; 32] = salt_bytes.try_into().map_err(|v: Vec<u8>| {
                anyhow::anyhow!("invalid argon2 salt length (got {} bytes)", v.len())
            })?;
            let nonce_vec = b64.decode(
                data["nonce"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing nonce"))?,
            )?;
            let nonce_arr: [u8; 12] = nonce_vec.try_into().map_err(|v: Vec<u8>| {
                anyhow::anyhow!("invalid nonce length (got {} bytes)", v.len())
            })?;
            let ciphertext = b64.decode(
                data["ciphertext"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing ciphertext"))?,
            )?;

            let x25519_pub_bytes = b64.decode(
                data["x25519_public"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing x25519_public"))?,
            )?;
            let mlkem_ek = b64.decode(
                data["mlkem_ek"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing mlkem_ek"))?,
            )?;
            let version = data["version"].as_str().unwrap_or("");

            let key = Self::derive_key_from_passphrase(pass, &salt)?;
            let cipher = ChaCha20Poly1305::new((&*key).into());
            let nonce: chacha20poly1305::Nonce = nonce_arr.into();
            let mut aad =
                Vec::with_capacity(x25519_pub_bytes.len() + mlkem_ek.len() + version.len());
            aad.extend_from_slice(&x25519_pub_bytes);
            aad.extend_from_slice(&mlkem_ek);
            aad.extend_from_slice(version.as_bytes());
            let plaintext = cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|e| {
                    anyhow::anyhow!(
                        "decryption failed — wrong passphrase or tampered key file? {e:?}"
                    )
                })?;

            let secrets: serde_json::Value = serde_json::from_slice(&plaintext)?;

            let secret_bytes =
                b64.decode(secrets["x25519_secret"].as_str().ok_or_else(|| {
                    anyhow::anyhow!("missing x25519_secret in decrypted payload")
                })?)?;
            let secret_arr: [u8; 32] = secret_bytes.try_into().map_err(|v: Vec<u8>| {
                anyhow::anyhow!("invalid x25519 secret length (got {} bytes)", v.len())
            })?;
            let x25519_secret = StaticSecret::from(secret_arr);
            let x25519_public = PublicKey::from(&x25519_secret);
            let mlkem_dk = b64.decode(
                secrets["mlkem_dk"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing mlkem_dk in decrypted payload"))?,
            )?;

            Ok(HostIdentity {
                x25519_secret,
                x25519_public,
                mlkem_dk: Zeroizing::new(mlkem_dk),
                mlkem_ek,
            })
        } else {
            if passphrase.is_some() {
                tracing::warn!(
                    "Host key at {} is plaintext but a passphrase was provided. \
                     Re-saving with encryption.",
                    path.display()
                );
            }

            let secret_bytes = b64.decode(
                data["x25519_secret"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing x25519_secret"))?,
            )?;
            let secret_arr: [u8; 32] = secret_bytes.try_into().map_err(|v: Vec<u8>| {
                anyhow::anyhow!("invalid x25519 secret length (got {} bytes)", v.len())
            })?;
            let x25519_secret = StaticSecret::from(secret_arr);
            let x25519_public = PublicKey::from(&x25519_secret);
            let mlkem_dk = b64.decode(
                data["mlkem_dk"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing mlkem_dk"))?,
            )?;
            let mlkem_ek = b64.decode(
                data["mlkem_ek"]
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("missing mlkem_ek"))?,
            )?;

            let identity = HostIdentity {
                x25519_secret,
                x25519_public,
                mlkem_dk: Zeroizing::new(mlkem_dk),
                mlkem_ek,
            };

            if passphrase.is_some() {
                identity.save(path, passphrase)?;
            }

            Ok(identity)
        }
    }

    pub fn load_or_generate(path: &Path, passphrase: Option<&str>) -> anyhow::Result<Self> {
        if path.exists() {
            Self::load(path, passphrase)
        } else {
            let id = Self::generate()?;
            id.save(path, passphrase)?;
            Ok(id)
        }
    }

    pub fn fingerprint(&self) -> String {
        // The server has no Classic McEliece keypair (it only encapsulates to the
        // client's enrolled key), so its identity fingerprint covers x25519 + mlkem.
        fingerprint(&[self.x25519_public.as_bytes(), self.mlkem_ek.as_slice()])
    }
}

pub fn load_authorized_keys(path: &Path) -> anyhow::Result<Vec<ClientPublicIdentity>> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    if !path.exists() {
        return Ok(Vec::new());
    }
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat authorized_keys {}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to read authorized_keys through symlink: {}",
            path.display()
        );
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("open authorized_keys {}", path.display()))?;
    let mut content = String::new();
    std::io::Read::read_to_string(&mut file, &mut content)?;
    let mut keys = Vec::new();
    for (i, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let data: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| anyhow::anyhow!("Line {}: invalid JSON: {}", i + 1, e))?;
        let name = data["name"].as_str().unwrap_or("unnamed").to_string();
        let x25519_bytes = b64.decode(
            data["x25519_pub"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Line {}: missing x25519_pub", i + 1))?,
        )?;
        let x25519_pub: [u8; 32] = x25519_bytes.try_into().map_err(|v: Vec<u8>| {
            anyhow::anyhow!(
                "Line {}: invalid x25519 pub length (got {} bytes)",
                i + 1,
                v.len()
            )
        })?;
        let mlkem_ek = b64.decode(
            data["mlkem_ek"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Line {}: missing mlkem_ek", i + 1))?,
        )?;
        // Pre-v3 enrollments have no McEliece key. Rather than abort startup on a
        // stale authorized_keys file, log and skip those entries — the affected
        // client must re-enroll for the X25519 + ML-KEM-1024 + Classic McEliece
        // protocol. (Visible warning, not a silent drop.)
        let mceliece_b64 = match data["mceliece_pub"].as_str() {
            Some(s) => s,
            None => {
                tracing::warn!(
                    "authorized_keys line {}: client '{}' has no mceliece_pub (pre-v3 enrollment); \
                     skipping — it must re-enroll to use the triple-hybrid PQ handshake",
                    i + 1,
                    name
                );
                continue;
            }
        };
        let mceliece_public = b64.decode(mceliece_b64).map_err(|e| {
            anyhow::anyhow!("Line {}: mceliece_pub is not valid base64: {}", i + 1, e)
        })?;
        keys.push(ClientPublicIdentity {
            name,
            x25519_public: x25519_pub,
            mlkem_ek,
            mceliece_public,
        });
    }
    Ok(keys)
}

/// Open `path` without following symlinks and read its UTF-8 contents.
/// Returns `Ok(None)` when the file does not exist.
fn read_secret_text_nofollow(path: &Path) -> anyhow::Result<Option<String>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            #[cfg(unix)]
            if e.raw_os_error() == Some(libc::ELOOP) {
                anyhow::bail!(
                    "refusing to read/write through symlink at {}",
                    path.display()
                );
            }
            return Err(e).with_context(|| format!("open {}", path.display()));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("fstat {}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!("refusing to access non-regular file at {}", path.display());
    }
    let mut content = String::new();
    std::io::Read::read_to_string(&mut file, &mut content)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(Some(content))
}

/// Append (or replace, by `name`) one client identity into the
/// authorized_keys file. Used by `/pq/register-key` so a remote panel can
/// bootstrap itself without filesystem access on the server. Refuses to
/// follow symlinks.
pub fn upsert_authorized_key(path: &Path, key: &ClientPublicIdentity) -> anyhow::Result<()> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    // Read existing entries via O_NOFOLLOW (skip the one we're replacing) and append.
    let mut lines: Vec<String> = Vec::new();
    if let Some(existing) = read_secret_text_nofollow(path)? {
        for line in existing.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                lines.push(line.to_string());
                continue;
            }
            // Replace any existing entry for the same name.
            let keep = match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(v) => v.get("name").and_then(|n| n.as_str()) != Some(key.name.as_str()),
                Err(e) => {
                    tracing::debug!("preserving malformed authorized-key line: {e}");
                    true
                }
            };
            if keep {
                lines.push(line.to_string());
            }
        }
    }
    lines.push(
        serde_json::json!({
            "name": key.name,
            "x25519_pub": b64.encode(key.x25519_public),
            "mlkem_ek": b64.encode(&key.mlkem_ek),
            "mceliece_pub": b64.encode(&key.mceliece_public),
        })
        .to_string(),
    );

    atomic_write_secret_file(path, (lines.join("\n") + "\n").as_bytes())?;
    Ok(())
}

/// Remove an authorized key entry by `name` from the on-disk file. Returns
/// `Ok(true)` if a row was removed, `Ok(false)` if no matching row existed.
/// Refuses to follow symlinks. The in-memory `authorized_keys` list must
/// also be updated by the caller — this helper only touches disk.
pub fn remove_authorized_key(path: &Path, name: &str) -> anyhow::Result<bool> {
    let Some(existing) = read_secret_text_nofollow(path)? else {
        return Ok(false);
    };

    let mut lines: Vec<String> = Vec::new();
    let mut removed = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(line.to_string());
            continue;
        }
        let keep = match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(v) => {
                if v.get("name").and_then(|n| n.as_str()) == Some(name) {
                    removed = true;
                    false
                } else {
                    true
                }
            }
            Err(e) => {
                tracing::debug!("preserving malformed authorized-key line: {e}");
                true
            }
        };
        if keep {
            lines.push(line.to_string());
        }
    }

    if !removed {
        return Ok(false);
    }

    atomic_write_secret_file(path, (lines.join("\n") + "\n").as_bytes())?;
    Ok(true)
}

/// Generate a one-time human-readable enrollment token (URL-safe base64 of
/// 24 random bytes ≈ 32 chars). Compared in constant time on the
/// `/pq/register-key` endpoint via `subtle::ConstantTimeEq`.
pub fn generate_enrollment_token() -> String {
    use base64::Engine;
    let mut buf = [0u8; 24];
    use rand::RngExt;
    rand::rng().fill(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

pub struct PqSession {
    pub session_id: [u8; 16],
    pub client_name: String,
    pub root_key: Zeroizing<Vec<u8>>,
    pub send_chain_key: Zeroizing<Vec<u8>>,
    pub recv_chain_key: Zeroizing<Vec<u8>>,
    pub send_counter: u64,
    pub recv_counter: u64,
    pub my_x25519_secret: StaticSecret,
    pub my_x25519_public: PublicKey,
    pub their_x25519_public: PublicKey,
    pub rekey_after: u64,
    pub created_at: Instant,
    pub last_activity: Instant,
    pub epoch: u64,
    /// Per-deployment HKDF salt for the DH ratchet path (`KDF_LABEL_RATCHET`
    /// hashed with the server's identity). Bound at handshake time so the
    /// ratchet doesn't have to keep the server keys around.
    pub ratchet_salt: [u8; 32],
    /// Per-deployment HKDF salt for WebSocket sub-session derivation
    /// (`KDF_LABEL_WS_V1` hashed with the server's identity).
    pub ws_salt: [u8; 32],
}

/// Sessions are stored as `Arc<Mutex<PqSession>>` so concurrent requests for
/// **different** tenants don't serialize through one top-level lock, and
/// concurrent requests for the **same** tenant serialize on a per-session
/// mutex (independent of the map lock — so the map can stay readable while
/// any single session's chain advances).
pub type SessionStore = Arc<RwLock<HashMap<[u8; 16], Arc<tokio::sync::Mutex<PqSession>>>>>;

pub fn new_session_store() -> SessionStore {
    Arc::new(RwLock::new(HashMap::new()))
}

// ---------------------------------------------------------------------------
// Handshake
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
pub struct HandshakeRequest {
    pub client_name: String,
    pub client_x25519_pub: String,
    pub client_identity_x25519_pub: String,
    pub client_mlkem_ek: String,
    pub protocol_version: String,
    /// OPTIONAL backward-compatible mutual-PQ-authentication leg.
    ///
    /// A base64 ML-KEM-768 ciphertext that the client encapsulated to the
    /// server's advertised `server_mlkem_ek` (returned in `HandshakeResponse`).
    /// When present, the server decapsulates it with its enrolled long-term
    /// `mlkem_dk` and mixes the resulting shared secret into the handshake IKM.
    /// This makes the server's ML-KEM keypair load-bearing (it was previously
    /// dead key material) and authenticates the server to clients that pin its
    /// fingerprint — closing the "server side has no PQ identity" gap.
    ///
    /// Clients that omit it (the default) get the historical handshake with a
    /// byte-identical IKM, so this is fully backward compatible in both
    /// directions.
    #[serde(default)]
    pub client_mlkem_ct: Option<String>,
    /// REQUIRED proof that the client holds the *private* half of the enrolled
    /// X25519 identity key (base64 of the 32-byte digest below).
    ///
    /// Without it, the enrolled *public* key was enough to mint a session
    /// slot: public key material is not secret (it lives in `authorized_keys`
    /// and in the client's own transferable config), so any caller who could
    /// present it got a usable session id — enough to evict a legitimate
    /// session and burn the daemon's session budget. The handshake now requires
    /// the peer to demonstrate possession of the identity private key:
    ///
    /// 1. `ss_id = X25519(client_identity_priv, server_identity_pub)` — the
    ///    same identity DH the server computes with its own private key, so
    ///    the server can verify the answer without a second round trip.
    /// 2. `proof = base64(SHA-256(PROOF_DOMAIN || server_identity_pub ||
    ///    client_identity_pub || client_ephemeral_pub || ss_id))`, where
    ///    `PROOF_DOMAIN` is `b"Rustsploit-PQXDH/v2/pop"`.
    ///
    /// The server recomputes the digest from the public values on the wire plus
    /// its own `ss_id` and compares in constant time. Binding the digest to
    /// this request's ephemeral key stops a captured proof from being replayed
    /// into a different session. The server identity public key is delivered
    /// out of band — it is echoed in `HandshakeResponse::server_identity_x25519_pub`
    /// and returned by `/pq/register-key` — so a client always learns the
    /// identity it is authenticating to before it must produce a proof.
    #[serde(default)]
    pub client_identity_proof: Option<String>,
}

/// Domain separator for the client identity proof-of-possession digest.
const PROOF_DOMAIN: &[u8] = b"Rustsploit-PQXDH/v2/pop";

/// Verify the client's proof of possession of the enrolled X25519 identity
/// private key.
///
/// The expected digest is
/// `SHA-256(PROOF_DOMAIN || server_identity_pub || client_identity_pub ||
/// client_ephemeral_pub || ss_id)`. `ss_id` is the identity DH, so only the
/// holder of the client identity private key can produce a matching value —
/// exactly the property the handshake was missing. Every failure returns a
/// distinct `anyhow::Error` message (logged server-side) while the HTTP layer
/// collapses the response so the client cannot distinguish which check failed.
fn verify_client_identity_proof(
    request: &HandshakeRequest,
    server_identity_pub: &[u8; 32],
    client_id_arr: &[u8; 32],
    client_eph_arr: &[u8; 32],
    ss_id: &[u8; 32],
) -> anyhow::Result<()> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;

    let proof_b64 = request.client_identity_proof.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "handshake request carries no client_identity_proof; \
             a proof of possession of the enrolled X25519 identity key is required"
        )
    })?;
    let supplied = b64
        .decode(proof_b64)
        .map_err(|e| anyhow::anyhow!("client_identity_proof is not valid base64: {e:?}"))?;

    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(PROOF_DOMAIN);
    h.update(server_identity_pub);
    h.update(client_id_arr);
    h.update(client_eph_arr);
    h.update(ss_id);
    let expected: [u8; 32] = h.finalize().into();

    use subtle::ConstantTimeEq;
    let supplied_arr: [u8; 32] = supplied.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!(
            "client_identity_proof must decode to 32 bytes (got {})",
            v.len()
        )
    })?;
    if !bool::from(supplied_arr.ct_eq(&expected)) {
        anyhow::bail!(
            "client_identity_proof does not match the enrolled identity key \
             (the client does not hold its private key, or the server identity \
             it used is not this server)"
        );
    }
    Ok(())
}

#[derive(serde::Serialize)]
pub struct HandshakeResponse {
    pub session_id: String,
    pub server_x25519_pub: String,
    pub server_identity_x25519_pub: String,
    pub server_mlkem_ek: String,
    pub mlkem_ciphertext: String,
    /// Base64 Classic McEliece 460896 ciphertext (156 bytes) encapsulated to the
    /// client's enrolled McEliece public key. The client decapsulates it with its
    /// McEliece secret key and mixes the recovered secret into its IKM.
    pub mceliece_ciphertext: String,
    pub identity_proof: String,
    pub rekey_after: u64,
    pub server_version: String,
    pub server_fingerprint: String,
}

pub fn process_handshake(
    request: &HandshakeRequest,
    host_identity: &HostIdentity,
    authorized_keys: &[ClientPublicIdentity],
    instance_id: &str,
) -> anyhow::Result<(HandshakeResponse, PqSession)> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;

    if request.protocol_version != PROTOCOL_VERSION {
        anyhow::bail!(
            "Protocol mismatch: expected {}, got {}",
            PROTOCOL_VERSION,
            request.protocol_version
        );
    }

    let client_eph_bytes = b64.decode(&request.client_x25519_pub)?;
    let client_eph_arr: [u8; 32] = client_eph_bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!("Invalid ephemeral X25519 pub (got {} bytes)", v.len())
    })?;

    let client_id_bytes = b64.decode(&request.client_identity_x25519_pub)?;
    let client_id_arr: [u8; 32] = client_id_bytes.try_into().map_err(|v: Vec<u8>| {
        anyhow::anyhow!("Invalid identity X25519 pub (got {} bytes)", v.len())
    })?;

    // Verify authorized. The compared value is a public key (not secret), so
    // a non-constant-time compare wouldn't leak anything meaningful — but the
    // cost of `ct_eq` is trivial and it removes the question entirely. Walk
    // the whole list before returning so the failure path doesn't reveal
    // partial-match position via timing either.
    //
    // The walk is exhaustive, so the LAST match wins. `upsert_authorized_key`
    // replaces by NAME, so enrolling one keypair under two names leaves two
    // live entries carrying the same public key — and then only the last name
    // is ever reachable: every handshake from that keypair resolves to that
    // tenant, and the other tenant's store looks permanently empty. Refuse the
    // ambiguity instead of silently picking a winner.
    use subtle::ConstantTimeEq;
    let mut matched: Option<&ClientPublicIdentity> = None;
    for k in authorized_keys.iter() {
        if bool::from(k.x25519_public.ct_eq(&client_id_arr)) {
            if matched.is_some() {
                anyhow::bail!(
                    "authorized_keys holds this identity key under more than one name \
                     ({} and {}) — remove one so the tenant is unambiguous",
                    matched.map(|m| m.name.as_str()).unwrap_or(""),
                    k.name
                );
            }
            matched = Some(k);
        }
    }
    let authorized = matched.ok_or_else(|| anyhow::anyhow!("Client not in authorized_keys"))?;

    // Ephemeral X25519 DH
    let server_eph_secret = {
        let mut key_bytes = [0u8; 32];
        rand::rng().fill(&mut key_bytes);
        StaticSecret::from(key_bytes)
    };
    let server_eph_public = PublicKey::from(&server_eph_secret);
    let ss_eph = server_eph_secret.diffie_hellman(&PublicKey::from(client_eph_arr));
    if !ss_eph.was_contributory() {
        anyhow::bail!("non-contributory ephemeral X25519 shared secret");
    }

    // Identity X25519 DH
    let client_id_pub = PublicKey::from(client_id_arr);
    let ss_id = host_identity.x25519_secret.diffie_hellman(&client_id_pub);
    if !ss_id.was_contributory() {
        anyhow::bail!("non-contributory identity X25519 shared secret");
    }

    // Proof of private-key possession (see `verify_client_identity_proof`).
    // Runs BEFORE the expensive KEM work so an unauthenticated peer that only
    // presents enrolled public keys costs a hash and rejects, and before any
    // session id exists — the old flow minted a session (and could evict the
    // oldest live one purely to make room) from public material alone.
    verify_client_identity_proof(
        request,
        host_identity.x25519_public.as_bytes(),
        &client_id_arr,
        &client_eph_arr,
        ss_id.as_bytes(),
    )?;

    // ML-KEM encapsulation.
    //
    // SECURITY: the request carries a client-supplied ML-KEM encapsulation
    // key, but the PQ leg only authenticates the peer if we bind the KEM to
    // the *enrolled* key for this identity rather than to whatever the caller
    // put in the request. Otherwise an attacker who can forge the classical
    // X25519 identity DH (the very quantum threat the ML-KEM leg defends
    // against) could supply any ek and the registered ML-KEM key would be
    // decorative. So: constant-time compare the request key against the
    // enrolled `authorized.mlkem_ek`, bail on mismatch, and encapsulate to the
    // enrolled key.
    let client_mlkem_bytes = b64.decode(&request.client_mlkem_ek)?;
    if client_mlkem_bytes.len() != authorized.mlkem_ek.len()
        || !bool::from(client_mlkem_bytes.ct_eq(&authorized.mlkem_ek))
    {
        anyhow::bail!(
            "Client ML-KEM encapsulation key does not match the enrolled key for this identity"
        );
    }
    // Encapsulate to the *enrolled* key (proven equal to the request key above).
    let ek_key: Key<ml_kem::EncapsulationKey<MlKem1024>> = authorized
        .mlkem_ek
        .as_slice()
        .try_into()
        .map_err(|e| anyhow::anyhow!("Invalid ML-KEM encapsulation key length: {e:?}"))?;
    let ek = ml_kem::EncapsulationKey::<MlKem1024>::new(&ek_key)
        .map_err(|e| anyhow::anyhow!("Invalid ML-KEM encapsulation key: {e:?}"))?;
    let (ct, ss_mlkem) = ek.encapsulate_with_rng(&mut rand::rng());

    // Combine 3 shared secrets
    let mut ikm = Zeroizing::new(Vec::with_capacity(128));
    ikm.extend_from_slice(ss_eph.as_bytes());
    ikm.extend_from_slice(ss_id.as_bytes());
    ikm.extend_from_slice(ss_mlkem.as_slice());

    // OPTIONAL mutual ML-KEM leg (backward compatible). If the client encapsulated
    // to our advertised `server_mlkem_ek` and sent the ciphertext, decapsulate it
    // with our enrolled decapsulation key and mix the shared secret into the IKM.
    // This makes the server's long-term ML-KEM key (`mlkem_dk`) load-bearing and
    // proves server possession of it (server-side PQ authentication for clients
    // that pin our fingerprint). Absent the field, the IKM is byte-identical to the
    // legacy handshake, so existing clients are unaffected.
    if let Some(ct_b64) = request.client_mlkem_ct.as_deref() {
        use ml_kem::Decapsulate;
        let ct_bytes = b64
            .decode(ct_b64)
            .map_err(|e| anyhow::anyhow!("client_mlkem_ct is not valid base64: {e:?}"))?;
        let seed: ml_kem::Seed = host_identity.mlkem_dk.as_slice().try_into().map_err(|e| {
            anyhow::anyhow!("stored ML-KEM decapsulation seed has wrong length: {e:?}")
        })?;
        let server_dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed);
        let ct: ml_kem::Ciphertext<MlKem1024> = ct_bytes.as_slice().try_into().map_err(|e| {
            anyhow::anyhow!("client_mlkem_ct has wrong ML-KEM-1024 ciphertext length: {e:?}")
        })?;
        let ss_mlkem_c2s = server_dk.decapsulate(&ct);
        ikm.extend_from_slice(ss_mlkem_c2s.as_slice());
    }

    // Classic McEliece leg (code-based KEM — a hardness assumption independent of
    // ML-KEM's lattice problem and of classical X25519). We encapsulate to the
    // client's *enrolled* McEliece public key; only the holder of the matching
    // secret key (the legitimate client) can decapsulate the ciphertext we return
    // and recover this secret. Mixing it into the IKM both authenticates the client
    // via a second, diverse PQ assumption and means an attacker must break ALL of
    // X25519, ML-KEM-1024 AND Classic McEliece to recover the session key.
    let mceliece_ciphertext_b64 = {
        use classic_mceliece_rust::{
            CRYPTO_PUBLICKEYBYTES, PublicKey as McePublicKey, encapsulate_boxed,
        };
        if authorized.mceliece_public.len() != CRYPTO_PUBLICKEYBYTES {
            anyhow::bail!(
                "enrolled Classic McEliece public key for '{}' has wrong length {} (expected {})",
                authorized.name,
                authorized.mceliece_public.len(),
                CRYPTO_PUBLICKEYBYTES
            );
        }
        // Move the ~512 KiB key onto the heap as a fixed-size array (a stack array
        // of that size would overflow), then build the crate's PublicKey from it.
        let pk_boxed: Box<[u8; CRYPTO_PUBLICKEYBYTES]> = authorized
            .mceliece_public
            .clone()
            .into_boxed_slice()
            .try_into()
            .map_err(|e: Box<[u8]>| {
                anyhow::anyhow!(
                    "Classic McEliece public key failed fixed-size conversion: got {} bytes",
                    e.len()
                )
            })?;
        let pk = McePublicKey::from(pk_boxed);
        // The crate is pinned to rand 0.8; supply its OsRng (CSPRNG, OS-seeded).
        let (mce_ct, mce_ss) = encapsulate_boxed(&pk, &mut rand08::rngs::OsRng);
        ikm.extend_from_slice(mce_ss.as_array());
        b64.encode(mce_ct.as_array())
    };

    // Derive per-(server, client) HKDF salts from the protocol label + BOTH
    // long-term identities + the X25519 identity DH. The handshake salt is
    // used here once; the ratchet and ws-subsession salts are stored in the
    // PqSession and used by `dh_ratchet_*` and `derive_ws_subsession`.
    // Mixing in `ss_id` (the identity DH) means an eavesdropper who captures
    // the handshake on the wire still cannot derive the salt without one of
    // the two identity private keys.
    let host_x25519_pub_arr: [u8; 32] = *host_identity.x25519_public.as_bytes();
    let id_dh_bytes: [u8; 32] = *ss_id.as_bytes();
    // New salt scheme (per the operator's request): the two long-term
    // X25519 public keys plus the identity DH. The DH is what enforces
    // "if they match" — without one of the private keys, neither side
    // can compute it. The two pubs ensure each (server, client) pairing
    // gets a distinct salt even if `identity_dh` were ever leaked.
    let handshake_salt = derive_salt(
        KDF_LABEL_HANDSHAKE,
        &host_x25519_pub_arr,
        &authorized.x25519_public,
        &id_dh_bytes,
    );
    let ratchet_salt = derive_salt(
        KDF_LABEL_RATCHET,
        &host_x25519_pub_arr,
        &authorized.x25519_public,
        &id_dh_bytes,
    );
    let ws_salt = derive_salt(
        KDF_LABEL_WS_V1,
        &host_x25519_pub_arr,
        &authorized.x25519_public,
        &id_dh_bytes,
    );

    let hk = Hkdf::<Sha512>::new(Some(&handshake_salt), &ikm);
    let mut root_key = Zeroizing::new(vec![0u8; 64]);
    hk.expand(instance_id.as_bytes(), &mut root_key)
        .map_err(|e| anyhow::anyhow!("HKDF expand failed: {e:?}"))?;

    // Directional labels: s2c (server→client) feeds the server's send chain
    // and the client's recv chain; c2s (client→server) feeds the opposite
    // direction. Using direction labels eliminates the
    // "is 'send' from whose perspective?" footgun that previously caused the
    // initial-handshake/dh-ratchet asymmetry bug.
    let send_chain = derive_chain_key(&root_key, b"s2c")?;
    let recv_chain = derive_chain_key(&root_key, b"c2s")?;

    let mut session_id = [0u8; 16];
    {
        use rand::RngExt;
        rand::rng().fill(&mut session_id);
    }

    // Identity proof
    let proof = {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(ss_id.as_bytes());
        h.update(server_eph_public.as_bytes());
        h.update(client_eph_arr);
        hex::encode(h.finalize())
    };

    // Seed the server's initial DH ratchet keypair from the advertised
    // `server_eph_*` keypair (mirroring `their_x25519_public: client_eph_arr`)
    // so a client-initiated DH ratchet computes the same X25519 shared secret.
    let session = PqSession {
        session_id,
        client_name: authorized.name.clone(),
        root_key,
        send_chain_key: send_chain,
        recv_chain_key: recv_chain,
        send_counter: 0,
        recv_counter: 0,
        my_x25519_secret: server_eph_secret,
        my_x25519_public: server_eph_public,
        their_x25519_public: PublicKey::from(client_eph_arr),
        rekey_after: DEFAULT_REKEY_AFTER,
        created_at: Instant::now(),
        last_activity: Instant::now(),
        epoch: 0,
        ratchet_salt,
        ws_salt,
    };

    let ct_bytes: Vec<u8> = ct.as_slice().to_vec();

    let response = HandshakeResponse {
        session_id: b64.encode(session_id),
        server_x25519_pub: b64.encode(server_eph_public.as_bytes()),
        server_identity_x25519_pub: b64.encode(host_identity.x25519_public.as_bytes()),
        server_mlkem_ek: b64.encode(&host_identity.mlkem_ek),
        mlkem_ciphertext: b64.encode(&ct_bytes),
        mceliece_ciphertext: mceliece_ciphertext_b64,
        identity_proof: proof,
        rekey_after: DEFAULT_REKEY_AFTER,
        server_version: PROTOCOL_VERSION.to_string(),
        server_fingerprint: host_identity.fingerprint(),
    };

    Ok((response, session))
}

// ---------------------------------------------------------------------------
// Double Ratchet
// ---------------------------------------------------------------------------

fn derive_chain_key(root_key: &[u8], label: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let hk = Hkdf::<Sha256>::new(None, root_key);
    let mut out = Zeroizing::new(vec![0u8; 32]);
    hk.expand(label, &mut out)
        .map_err(|e| anyhow::anyhow!("HKDF chain key failed: {e:?}"))?;
    Ok(out)
}

fn ratchet_step(chain_key: &[u8], counter: u64) -> anyhow::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let info = format!("msg:{counter}");
    let hk = Hkdf::<Sha256>::new(None, chain_key);
    let mut derived = Zeroizing::new(vec![0u8; 64]);
    hk.expand(info.as_bytes(), &mut derived)
        .map_err(|e| anyhow::anyhow!("HKDF ratchet step failed: {e:?}"))?;
    let new_chain = Zeroizing::new(derived[..32].to_vec());
    let msg_key = derived[32..64].to_vec();
    Ok((new_chain, msg_key))
}

/// Common HKDF that turns `(root_key, dh_shared, session_id, epoch)` into a
/// fresh root + send/recv chain pair. Both sides of a rekey land here with
/// the same DH input (X25519 commutativity), so they derive identical chains
/// and root.
fn ratchet_root(session: &mut PqSession, dh: &[u8; 32]) -> anyhow::Result<()> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + session.root_key.len()));
    ikm.extend_from_slice(dh);
    ikm.extend_from_slice(&session.root_key);
    // Info = raw 16-byte session_id || ":epoch" ASCII. Matches the TS
    // implementation byte-for-byte (the previous hex-encoded form silently
    // diverged the root key across implementations).
    let mut info = Vec::with_capacity(16 + 8);
    info.extend_from_slice(&session.session_id);
    info.extend_from_slice(format!(":{}", session.epoch).as_bytes());
    let hk = Hkdf::<Sha512>::new(Some(&session.ratchet_salt), &ikm);
    let mut new_root = Zeroizing::new(vec![0u8; 64]);
    hk.expand(&info, &mut new_root)
        .map_err(|e| anyhow::anyhow!("HKDF DH ratchet failed: {e:?}"))?;
    session.send_chain_key = derive_chain_key(&new_root, b"s2c")?;
    session.recv_chain_key = derive_chain_key(&new_root, b"c2s")?;
    session.root_key = new_root;
    session.send_counter = 0;
    session.recv_counter = 0;
    session.epoch += 1;
    Ok(())
}

/// Receive-side ratchet. Triggered when the peer attaches a new public key
/// to a message. Uses **own current** secret + **peer's new** public, so the
/// DH input matches what the sender computed with its new secret + our
/// current public. Does NOT rotate our own keypair.
fn dh_ratchet_receive(session: &mut PqSession, their_new_pub: PublicKey) -> anyhow::Result<()> {
    let dh_shared = session.my_x25519_secret.diffie_hellman(&their_new_pub);
    if !dh_shared.was_contributory() {
        anyhow::bail!("non-contributory X25519 DH ratchet shared secret");
    }
    let dh_bytes: [u8; 32] = *dh_shared.as_bytes();
    session.their_x25519_public = their_new_pub;
    ratchet_root(session, &dh_bytes)?;
    Ok(())
}

/// Send-side ratchet. Generates a fresh own keypair and DH's it against the
/// peer's current public. Returns the new own public so the caller can attach
/// it to the outgoing wire as `rekey_pub`. The peer, on receipt, will run the
/// receive ratchet with our new public + its current secret — the two DHs are
/// equal by X25519 commutativity, so both ends end up with the same new root.
fn dh_ratchet_send(session: &mut PqSession) -> anyhow::Result<PublicKey> {
    let new_secret = {
        let mut key_bytes = [0u8; 32];
        rand::rng().fill(&mut key_bytes);
        StaticSecret::from(key_bytes)
    };
    let new_public = PublicKey::from(&new_secret);
    let dh_shared = new_secret.diffie_hellman(&session.their_x25519_public);
    if !dh_shared.was_contributory() {
        anyhow::bail!("non-contributory X25519 DH ratchet shared secret");
    }
    let dh_bytes: [u8; 32] = *dh_shared.as_bytes();
    session.my_x25519_secret = new_secret;
    session.my_x25519_public = new_public;
    ratchet_root(session, &dh_bytes)?;
    Ok(new_public)
}

// ---------------------------------------------------------------------------
// Encrypt / Decrypt
// ---------------------------------------------------------------------------

/// All receive-path mutable state of a `PqSession`, captured so a failed
/// decrypt can be rolled back. Without this, `decrypt_request` advances the
/// recv chain/counter (and, with `X-PQ-Rekey`, rolls the root key + peer
/// pubkey) *before* the AEAD tag is verified — so any unauthenticated attacker
/// who knows a (sniffable) session id can send one bogus ciphertext and
/// permanently desync/brick the session ("mutate before verify").
struct RecvStateSnapshot {
    root_key: Zeroizing<Vec<u8>>,
    send_chain_key: Zeroizing<Vec<u8>>,
    recv_chain_key: Zeroizing<Vec<u8>>,
    send_counter: u64,
    recv_counter: u64,
    their_x25519_public: PublicKey,
    epoch: u64,
    last_activity: Instant,
}

impl RecvStateSnapshot {
    fn capture(s: &PqSession) -> Self {
        Self {
            root_key: s.root_key.clone(),
            send_chain_key: s.send_chain_key.clone(),
            recv_chain_key: s.recv_chain_key.clone(),
            send_counter: s.send_counter,
            recv_counter: s.recv_counter,
            their_x25519_public: s.their_x25519_public,
            epoch: s.epoch,
            last_activity: s.last_activity,
        }
    }

    fn restore(self, s: &mut PqSession) {
        s.root_key = self.root_key;
        s.send_chain_key = self.send_chain_key;
        s.recv_chain_key = self.recv_chain_key;
        s.send_counter = self.send_counter;
        s.recv_counter = self.recv_counter;
        s.their_x25519_public = self.their_x25519_public;
        s.epoch = self.epoch;
        s.last_activity = self.last_activity;
    }
}

/// Decrypt an inbound message. The AAD is built by the caller-provided
/// closure with the *post-ratchet* epoch so that, when a `rekey_pub` is
/// attached to this very message, the AAD aligns with what the sender used
/// (which was also the post-ratchet epoch).
pub fn decrypt_request<F>(
    session: &mut PqSession,
    ciphertext: &[u8],
    nonce_bytes: &[u8; 12],
    aad_builder: F,
    rekey_pub: Option<&[u8; 32]>,
) -> anyhow::Result<Vec<u8>>
where
    F: FnOnce(u64) -> Vec<u8>,
{
    // Snapshot every receive-path field first; commit nothing unless the AEAD
    // tag verifies. A DH ratchet (or chain step) that runs before verification
    // would otherwise let a single bogus ciphertext — or a forged X-PQ-Rekey
    // header — permanently desync the session.
    let snapshot = RecvStateSnapshot::capture(session);
    let result = (|| {
        if let Some(pub_bytes) = rekey_pub {
            // Peer attached its new pub — advance our recv chain to match.
            dh_ratchet_receive(session, PublicKey::from(*pub_bytes))?;
        }
        let aad = aad_builder(session.epoch);
        let (new_chain, msg_key) = ratchet_step(&session.recv_chain_key, session.recv_counter)?;
        session.recv_chain_key = new_chain;
        session.recv_counter += 1;
        session.last_activity = Instant::now();
        let key: [u8; 32] = msg_key
            .try_into()
            .map_err(|v: Vec<u8>| anyhow::anyhow!("Bad key len (got {} bytes)", v.len()))?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key)?;
        cipher
            .decrypt(
                nonce_bytes.into(),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|e| anyhow::anyhow!("PQ decrypt failed: {e}"))
    })();
    if result.is_err() {
        // Roll the session back to its pre-attempt state so a failed decrypt
        // can't advance the ratchet or refresh liveness.
        snapshot.restore(session);
    }
    result
}

/// Result of encrypting an outbound message: (ciphertext, nonce, rekey_pub, effective_epoch).
type EncryptedResponse = (Vec<u8>, [u8; 12], Option<PublicKey>, u64);

/// Encrypt an outbound message. Returns `(ciphertext, nonce, rekey_pub,
/// effective_epoch)`. The caller MUST surface `effective_epoch` in the
/// `X-PQ-Epoch` header — it is the post-ratchet epoch, which the receiver
/// will use when reconstructing the AAD.
pub fn encrypt_response<F>(
    session: &mut PqSession,
    plaintext: &[u8],
    aad_builder: F,
) -> anyhow::Result<EncryptedResponse>
where
    F: FnOnce(u64) -> Vec<u8>,
{
    // At threshold we MUST advance both our keypair AND chain BEFORE
    // encrypting, because the receiver ratchets on receipt and decrypts the
    // very same message with the new chain. The previous code attached the
    // OLD pub and used the OLD chain — first post-rekey message broke.
    let rekey_pub = if session.send_counter >= session.rekey_after {
        Some(dh_ratchet_send(session)?)
    } else {
        None
    };
    let aad = aad_builder(session.epoch);
    let (new_chain, msg_key) = ratchet_step(&session.send_chain_key, session.send_counter)?;
    session.send_chain_key = new_chain;
    session.send_counter += 1;
    session.last_activity = Instant::now();
    let key: [u8; 32] = msg_key
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("Bad key len (got {} bytes)", v.len()))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)?;
    let mut nonce_bytes = [0u8; 12];
    {
        use rand::RngExt;
        rand::rng().fill(&mut nonce_bytes);
    }
    let ct = cipher
        .encrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| anyhow::anyhow!("PQ encrypt failed: {e}"))?;
    Ok((ct, nonce_bytes, rekey_pub, session.epoch))
}

// ---------------------------------------------------------------------------
// WebSocket Sub-Session
// ---------------------------------------------------------------------------

/// Per-connection symmetric ratchet for WebSocket frames, with per-epoch
/// chain re-derivation (audit finding 3.27).
///
/// **Forward-secrecy property**: frames are protected by the chain ratchet
/// and by periodic re-derivation from the connection's stable `ws_root`. Every
/// `WS_REKEY_AFTER` frames in a direction the epoch advances and that
/// direction's chain is re-derived, so a leaked chain key stops opening up
/// later frames once the epoch turns (the pre-rekey residual concern). The new
/// epoch is derived from the never-mutated `ws_root` and the epoch number —
/// both ends hold the same `ws_root`, so they converge on the identical new
/// chain with **no in-band key exchange**: the epoch travels in the first
/// four bytes of the frame nonce, which the receiver already reads.
///
/// Each WS connection also derives chains bound to a unique 16-byte
/// `connection_nonce` (see `derive_ws_subsession`), so two concurrent
/// connections from the same parent session never derive the same keys.
///
/// Epoch 0 uses the original derivation labels, so the first
/// `WS_REKEY_AFTER` frames of a connection stay wire-compatible with peers
/// that predate the rekey.
pub struct WsSubSession {
    pub session_id: [u8; 16],
    /// Stable per-connection root input. Never mutated by the ratchet or by a
    /// rekey — both ends derive identical per-epoch chains from it, which is
    /// what lets the rekey resynchronise without in-band negotiation.
    pub ws_root: Zeroizing<Vec<u8>>,
    pub role: WsRole,
    pub send_chain_key: Zeroizing<Vec<u8>>,
    pub recv_chain_key: Zeroizing<Vec<u8>>,
    pub send_counter: u64,
    pub recv_counter: u64,
    /// Epoch of the send / receive direction. They advance independently:
    /// the sender bumps its send epoch after `rekey_after` of its own sends,
    /// and the receiver adopts the sender's epoch when it sees it in a frame
    /// nonce. Mixing a single epoch for both directions would let one side's
    /// rekey reset the other side's in-flight chain and desync the channel.
    pub send_epoch: u64,
    pub recv_epoch: u64,
    /// Frames per direction under one epoch before it re-derives.
    pub rekey_after: u64,
}

/// Direction of one WS sub-session chain. Maps `(role, direction)` onto the
/// `s2c` / `c2s` labels so both ends of a connection derive the same chain
/// for the same logical direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WsDirection {
    Send,
    Recv,
}

impl WsSubSession {
    /// Re-derive this direction's chain for `epoch` from the stable
    /// `ws_root`. Epoch 0 keeps the legacy `ws-s2c` / `ws-c2s` labels; later
    /// epochs get a `ws-epoch-<dir>-<n>` label so every epoch has its own
    /// independent chain.
    fn chain_for_epoch(
        &self,
        epoch: u64,
        direction: WsDirection,
    ) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        if epoch == 0 {
            let (send_label, recv_label) = role_chain_labels(self.role);
            let label = match direction {
                WsDirection::Send => send_label,
                WsDirection::Recv => recv_label,
            };
            return derive_chain_key(&self.ws_root, label);
        }
        let dir_tag = match (self.role, direction) {
            (WsRole::Server, WsDirection::Send) | (WsRole::Client, WsDirection::Recv) => "s2c",
            _ => "c2s",
        };
        let label = format!("ws-epoch-{dir_tag}-{epoch}");
        derive_chain_key(&self.ws_root, label.as_bytes())
    }

    /// Advance one direction to `to_epoch`, re-deriving its chain and resetting
    /// only that direction's counter. Only the direction named by the caller is
    /// touched, so the other direction keeps decrypting/encrypting in-flight
    /// frames uninterrupted.
    fn advance_epoch(&mut self, direction: WsDirection, to_epoch: u64) -> anyhow::Result<()> {
        let chain = self.chain_for_epoch(to_epoch, direction)?;
        match direction {
            WsDirection::Send => {
                self.send_epoch = to_epoch;
                self.send_chain_key = chain;
                self.send_counter = 0;
            }
            WsDirection::Recv => {
                self.recv_epoch = to_epoch;
                self.recv_chain_key = chain;
                self.recv_counter = 0;
            }
        }
        Ok(())
    }
}

/// Legacy (epoch 0) chain labels for a role.
fn role_chain_labels(role: WsRole) -> (&'static [u8], &'static [u8]) {
    match role {
        WsRole::Server => (b"ws-s2c", b"ws-c2s"),
        WsRole::Client => (b"ws-c2s", b"ws-s2c"),
    }
}

/// Role of the local end in a WS sub-session. Determines which HKDF label
/// becomes the send chain vs the recv chain — Server: send=s2c, recv=c2s;
/// Client: send=c2s, recv=s2c. Without this distinction both ends would
/// derive identical chains and the first frame each side sent would reuse
/// `(key, nonce)` (the AEAD nonce is `epoch || send_counter`, both starting
/// at zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsRole {
    Server,
    Client,
}

/// Derive a fresh WS sub-session bound to this connection's `connection_nonce`.
///
/// The nonce MUST be unique per WebSocket connection — the server picks it
/// at upgrade time and sends it (in the clear) as the first 16 bytes of the
/// WS stream so the client can derive matching chains. Without it, two
/// concurrent WS opens from the same parent session derive identical chain
/// keys and any send-counter overlap is catastrophic.
pub fn derive_ws_subsession(
    session: &PqSession,
    role: WsRole,
    connection_nonce: &[u8; 16],
) -> anyhow::Result<WsSubSession> {
    let hk = Hkdf::<Sha256>::new(Some(&session.ws_salt), &session.root_key);
    let mut info = Vec::with_capacity(b"ws-channel|".len() + 16);
    info.extend_from_slice(b"ws-channel|");
    info.extend_from_slice(connection_nonce);
    let mut ws_root = Zeroizing::new(vec![0u8; 64]);
    hk.expand(&info, &mut ws_root)
        .map_err(|e| anyhow::anyhow!("HKDF WS sub-session derivation failed: {e:?}"))?;
    let (send_label, recv_label) = role_chain_labels(role);
    let send_chain = derive_chain_key(&ws_root, send_label)?;
    let recv_chain = derive_chain_key(&ws_root, recv_label)?;
    Ok(WsSubSession {
        session_id: session.session_id,
        ws_root,
        role,
        send_chain_key: send_chain,
        recv_chain_key: recv_chain,
        send_counter: 0,
        recv_counter: 0,
        send_epoch: 0,
        recv_epoch: 0,
        rekey_after: WS_REKEY_AFTER,
    })
}

pub fn encrypt_ws_frame(
    sub: &mut WsSubSession,
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    // Epoch gate (audit finding 3.27): the epoch occupies the first 4 bytes of
    // the nonce on both sides, so it must stay inside u32 — rekey before it
    // doesn't, do not silently truncate. Computed AFTER the threshold check
    // below so the frame is tagged with the epoch its chain belongs to.
    //
    // At the threshold advance THIS direction's epoch first, so the frame goes
    // out already tagged with the new epoch and derived from the new chain.
    // The receiver adopts the same epoch from the nonce (see
    // `decrypt_ws_frame`) and re-derives the matching chain.
    if sub.send_counter >= sub.rekey_after {
        let next = sub.send_epoch.checked_add(1).ok_or_else(|| {
            anyhow::anyhow!("WS sub-session send epoch exhausted ({})", sub.send_epoch)
        })?;
        sub.advance_epoch(WsDirection::Send, next)?;
    }
    let epoch_u32 = u32::try_from(sub.send_epoch).map_err(|e| {
        anyhow::anyhow!("WS sub-session epoch exhausted ({}) ({e})", sub.send_epoch)
    })?;
    let (new_chain, msg_key) = ratchet_step(&sub.send_chain_key, sub.send_counter)?;
    sub.send_chain_key = new_chain;
    sub.send_counter += 1;
    let key: [u8; 32] = msg_key
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("Bad key len (got {} bytes)", v.len()))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)?;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[..4].copy_from_slice(&epoch_u32.to_le_bytes());
    nonce_bytes[4..].copy_from_slice(&(sub.send_counter - 1).to_le_bytes());
    let ct = cipher
        .encrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| anyhow::anyhow!("WS encrypt failed: {e}"))?;
    let mut frame = Vec::with_capacity(12 + ct.len());
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&ct);
    Ok(frame)
}

pub fn decrypt_ws_frame(
    sub: &mut WsSubSession,
    frame: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if frame.len() < 12 {
        anyhow::bail!("WS frame too short (need at least 12 bytes for nonce)");
    }
    let nonce_bytes: [u8; 12] = frame[..12]
        .try_into()
        .map_err(|e| anyhow::anyhow!("Invalid nonce slice: {e:?}"))?;
    let ciphertext = &frame[12..];
    // Epoch resynchronisation (audit finding 3.27): the sender's epoch travels
    // in the first 4 nonce bytes. A jump forward means the sender rekeyed its
    // chain; both ends hold the same `ws_root`, so we re-derive the identical
    // new receive chain and reset the counter. A jump of MORE than one means
    // frames were lost (or the peer is lying) — resynchronising to an
    // arbitrary epoch would let a rogue peer choose our chain, so refuse.
    let frame_epoch = u64::from(u32::from_le_bytes([
        nonce_bytes[0],
        nonce_bytes[1],
        nonce_bytes[2],
        nonce_bytes[3],
    ]));
    if frame_epoch < sub.recv_epoch {
        anyhow::bail!(
            "WS frame carries superseded epoch {frame_epoch} (current {})",
            sub.recv_epoch
        );
    }
    let (candidate_epoch, epoch_chain_opt, base_counter) = if frame_epoch > sub.recv_epoch {
        let next = sub.recv_epoch.checked_add(1).ok_or_else(|| {
            anyhow::anyhow!("WS sub-session recv epoch exhausted ({})", sub.recv_epoch)
        })?;
        if frame_epoch > next {
            anyhow::bail!(
                "WS epoch jumped from {} to {frame_epoch}; refusing to resynchronise",
                sub.recv_epoch
            );
        }
        // Derive the candidate receive chain locally without mutating `sub`
        // so a forged or corrupted frame cannot advance `recv_epoch` before
        // AEAD authentication succeeds.
        let epoch_chain = sub.chain_for_epoch(frame_epoch, WsDirection::Recv)?;
        (frame_epoch, Some(epoch_chain), 0u64)
    } else {
        (sub.recv_epoch, None, sub.recv_counter)
    };
    let chain_ref: &[u8] = match epoch_chain_opt.as_deref() {
        Some(c) => c,
        None => &sub.recv_chain_key,
    };
    let (candidate_chain, msg_key) = ratchet_step(chain_ref, base_counter)?;
    let key: [u8; 32] = msg_key
        .try_into()
        .map_err(|v: Vec<u8>| anyhow::anyhow!("Bad key len (got {} bytes)", v.len()))?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)?;
    let plaintext = cipher
        .decrypt(
            (&nonce_bytes).into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| anyhow::anyhow!("WS decrypt failed: {e}"))?;
    sub.recv_epoch = candidate_epoch;
    sub.recv_chain_key = candidate_chain;
    sub.recv_counter = base_counter + 1;
    Ok(plaintext)
}

#[cfg(test)]
mod transactional_decrypt_tests {
    use super::*;

    fn aad(epoch: u64) -> Vec<u8> {
        let mut v = b"test-aad/".to_vec();
        v.extend_from_slice(&epoch.to_le_bytes());
        v
    }

    fn rand_secret() -> StaticSecret {
        let mut b = [0u8; 32];
        rand::rng().fill(&mut b);
        StaticSecret::from(b)
    }

    /// Build a matched server/client session pair sharing a root key, with
    /// crossed send/recv chains and crossed x25519 identities so a DH ratchet
    /// on either side derives the same new root.
    fn session_pair(rekey_after: u64) -> (PqSession, PqSession) {
        let server_sec = rand_secret();
        let client_sec = rand_secret();
        let server_pub = PublicKey::from(&server_sec);
        let client_pub = PublicKey::from(&client_sec);

        let root = vec![7u8; 32];
        let s2c = derive_chain_key(&root, b"s2c").unwrap(); // audit-allow: test
        let c2s = derive_chain_key(&root, b"c2s").unwrap(); // audit-allow: test
        let session_id = [9u8; 16];
        let salt = [3u8; 32];
        let now = Instant::now();

        let server = PqSession {
            session_id,
            client_name: "test".into(),
            root_key: Zeroizing::new(root.clone()),
            send_chain_key: s2c.clone(),
            recv_chain_key: c2s.clone(),
            send_counter: 0,
            recv_counter: 0,
            my_x25519_secret: server_sec,
            my_x25519_public: server_pub,
            their_x25519_public: client_pub,
            rekey_after,
            created_at: now,
            last_activity: now,
            epoch: 0,
            ratchet_salt: salt,
            ws_salt: salt,
        };
        let client = PqSession {
            session_id,
            client_name: "test".into(),
            root_key: Zeroizing::new(root),
            send_chain_key: c2s,
            recv_chain_key: s2c,
            send_counter: 0,
            recv_counter: 0,
            my_x25519_secret: client_sec,
            my_x25519_public: client_pub,
            their_x25519_public: server_pub,
            rekey_after,
            created_at: now,
            last_activity: now,
            epoch: 0,
            ratchet_salt: salt,
            ws_salt: salt,
        };
        (server, client)
    }

    fn server_to_client(
        server: &mut PqSession,
        msg: &[u8],
    ) -> (Vec<u8>, [u8; 12], Option<PublicKey>) {
        let (ct, nonce, rekey, _epoch) = encrypt_response(server, msg, aad).unwrap(); // audit-allow: test
        (ct, nonce, rekey)
    }

    #[test]
    fn plain_roundtrip_succeeds() {
        let (mut server, mut client) = session_pair(u64::MAX);
        let (ct, nonce, rekey) = server_to_client(&mut server, b"hello");
        assert!(rekey.is_none(), "no rekey expected below threshold"); // audit-allow: test
        let pt = decrypt_request(
            &mut client,
            &ct,
            &nonce,
            aad,
            rekey.as_ref().map(|p| p.as_bytes()),
        )
        .unwrap(); // audit-allow: test
        assert_eq!(pt, b"hello"); // audit-allow: test
        assert_eq!(client.recv_counter, 1); // audit-allow: test
    }

    // NOTE: a *successful* cross-role rekey round trip is intentionally not
    // unit-tested here. `PqSession`/`ratchet_root` are server-oriented (the
    // server's send chain is always `s2c`); the client side crosses the
    // labels itself (see `derive_ws_subsession`'s WsRole handling). Since this
    // crate only ever plays the server, simulating the client with the same
    // server-side `ratchet_root` would mis-derive the client's chains — an
    // artifact of the test, not the protocol. The server's receive-rekey path
    // (`dh_ratchet_receive`) is still exercised by
    // `forged_rekey_header_rolls_back_and_session_survives` below.

    #[test]
    fn tampered_ciphertext_rolls_back_and_session_survives() {
        let (mut server, mut client) = session_pair(u64::MAX);
        let (ct, nonce, _rekey) = server_to_client(&mut server, b"genuine");

        // Snapshot the receive state the attacker would try to corrupt.
        let ctr_before = client.recv_counter;
        let chain_before = client.recv_chain_key.to_vec();
        let epoch_before = client.epoch;

        // Attacker flips a ciphertext byte → AEAD verification must fail.
        let mut tampered = ct.clone();
        tampered[0] ^= 0xff;
        assert!(decrypt_request(&mut client, &tampered, &nonce, aad, None).is_err()); // audit-allow: test

        // Nothing advanced: the session is NOT desynced.
        assert_eq!(client.recv_counter, ctr_before); // audit-allow: test
        assert_eq!(client.recv_chain_key.to_vec(), chain_before); // audit-allow: test
        assert_eq!(client.epoch, epoch_before); // audit-allow: test

        // The genuine message still decrypts afterwards (no bricking).
        let pt = decrypt_request(&mut client, &ct, &nonce, aad, None).unwrap(); // audit-allow: test
        assert_eq!(pt, b"genuine"); // audit-allow: test
        assert_eq!(client.recv_counter, ctr_before + 1); // audit-allow: test
    }

    #[test]
    fn forged_rekey_header_rolls_back_and_session_survives() {
        let (mut server, mut client) = session_pair(u64::MAX);

        // Attacker injects a forged X-PQ-Rekey (32 random bytes) + garbage body.
        let forged_pub = [0xABu8; 32];
        let garbage = vec![0u8; 32];
        let nonce = [0u8; 12];

        let root_before = client.root_key.to_vec();
        let their_pub_before = *client.their_x25519_public.as_bytes();
        let epoch_before = client.epoch;
        let ctr_before = client.recv_counter;

        let forged_res = decrypt_request(&mut client, &garbage, &nonce, aad, Some(&forged_pub));
        assert!(forged_res.is_err(), "forged rekey must fail AEAD"); // audit-allow: test

        // The DH ratchet must have been rolled back entirely.
        let root_after = client.root_key.to_vec();
        assert_eq!(root_after, root_before, "root key must be unchanged"); // audit-allow: test
        let pub_after = *client.their_x25519_public.as_bytes();
        assert_eq!(pub_after, their_pub_before, "peer pubkey unchanged"); // audit-allow: test
        assert_eq!(client.epoch, epoch_before); // audit-allow: test
        assert_eq!(client.recv_counter, ctr_before); // audit-allow: test

        // A subsequent genuine message still decrypts — session not bricked.
        let (ct, nonce, _rekey) = server_to_client(&mut server, b"still-alive");
        let pt = decrypt_request(&mut client, &ct, &nonce, aad, None).unwrap(); // audit-allow: test
        assert_eq!(pt, b"still-alive"); // audit-allow: test
    }

    #[test]
    fn replayed_request_is_rejected_by_ratchet() {
        // The HTTP path already has replay protection: the per-message key is
        // derived from `recv_counter`, so once a message is consumed the
        // server's recv chain advances and the *same* captured ciphertext no
        // longer decrypts. No separate replay cache / counter-in-AAD needed.
        let (mut server, mut client) = session_pair(u64::MAX);

        // Client encrypts a request; the server decrypts it (counter 0 → 1).
        let (ct, nonce, rekey, _e) = encrypt_response(&mut client, b"action", aad).unwrap(); // audit-allow: test
        assert!(rekey.is_none()); // audit-allow: test
        let pt = decrypt_request(
            &mut server,
            &ct,
            &nonce,
            aad,
            rekey.as_ref().map(|p| p.as_bytes()),
        )
        .unwrap(); // audit-allow: test
        assert_eq!(pt, b"action"); // audit-allow: test
        assert_eq!(server.recv_counter, 1); // audit-allow: test

        // Replaying the exact captured request is rejected — the chain moved on.
        let replay = decrypt_request(&mut server, &ct, &nonce, aad, None);
        assert!(replay.is_err(), "replayed request must not decrypt"); // audit-allow: test
        // The rejected replay rolled back, so a genuine next request still works.
        assert_eq!(server.recv_counter, 1); // audit-allow: test
        let (ct2, nonce2, _r, _e) = encrypt_response(&mut client, b"action2", aad).unwrap(); // audit-allow: test
        let pt2 = decrypt_request(&mut server, &ct2, &nonce2, aad, None).unwrap(); // audit-allow: test
        assert_eq!(pt2, b"action2"); // audit-allow: test
        assert_eq!(server.recv_counter, 2); // audit-allow: test
    }
}

#[cfg(test)]
mod triple_hybrid_handshake_tests {
    use super::*;
    use base64::Engine;
    use ml_kem::{Generate, KeyExport};

    fn rand_x25519() -> StaticSecret {
        let mut b = [0u8; 32];
        rand::rng().fill(&mut b);
        StaticSecret::from(b)
    }

    /// Build the client side of the proof-of-possession handshake leg:
    /// `base64(SHA-256(PROOF_DOMAIN || server_id_pub || client_id_pub ||
    /// client_eph_pub || X25519(client_id_priv, server_id_pub)))`.
    ///
    /// Mirrors exactly what an external client must compute — the test keeps it
    /// in step with `verify_client_identity_proof` so the handshake proof
    /// cannot silently rot.
    fn client_identity_proof(
        client_id_sec: &StaticSecret,
        server_identity_pub: &PublicKey,
        client_id_pub: &PublicKey,
        client_eph_pub: &PublicKey,
    ) -> String {
        use sha2::Digest;
        let ss = client_id_sec.diffie_hellman(server_identity_pub);
        let mut h = sha2::Sha256::new();
        h.update(PROOF_DOMAIN);
        h.update(server_identity_pub.as_bytes());
        h.update(client_id_pub.as_bytes());
        h.update(client_eph_pub.as_bytes());
        h.update(ss.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(h.finalize())
    }

    /// An enrolled identity: ML-KEM-1024 + Classic McEliece 460896 keypairs
    /// generated locally, plus the X25519 identity keypair.
    struct EnrolledClient {
        id_secret: StaticSecret,
        public: ClientPublicIdentity,
    }

    fn enroll_client(name: &str) -> EnrolledClient {
        let id_secret = rand_x25519();
        let id_pub = PublicKey::from(&id_secret);
        let mlkem_dk =
            match ml_kem::DecapsulationKey::<MlKem1024>::try_generate_from_rng(&mut rand::rng()) {
                Ok(dk) => dk,
                Err(e) => panic!("test ml-kem keygen failed: {e:?}"), // audit-allow: test
            };
        let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes().to_vec();
        let (mce_pub, _mce_sec) = classic_mceliece_rust::keypair_boxed(&mut rand08::rngs::OsRng);
        EnrolledClient {
            id_secret,
            public: ClientPublicIdentity {
                name: name.to_string(),
                x25519_public: *id_pub.as_bytes(),
                mlkem_ek,
                mceliece_public: mce_pub.as_array().to_vec(),
            },
        }
    }

    /// Build a complete handshake request for `client`, including a correct
    /// proof of possession. `proof_override` lets a test forge/garbage the
    /// proof to exercise the rejection paths.
    fn handshake_request(
        server: &HostIdentity,
        client: &EnrolledClient,
        client_name: &str,
        proof_override: Option<Option<String>>,
    ) -> HandshakeRequest {
        let b64 = base64::engine::general_purpose::STANDARD;
        let client_id_pub = PublicKey::from(&client.id_secret);
        let client_eph_pub = PublicKey::from(&rand_x25519());
        let proof = match proof_override {
            Some(explicit) => explicit,
            None => Some(client_identity_proof(
                &client.id_secret,
                &server.x25519_public,
                &client_id_pub,
                &client_eph_pub,
            )),
        };
        HandshakeRequest {
            client_name: client_name.to_string(),
            client_x25519_pub: b64.encode(client_eph_pub.as_bytes()),
            client_identity_x25519_pub: b64.encode(client_id_pub.as_bytes()),
            client_mlkem_ek: b64.encode(&client.public.mlkem_ek),
            protocol_version: PROTOCOL_VERSION.to_string(),
            client_mlkem_ct: None,
            client_identity_proof: proof,
        }
    }

    /// End-to-end server-side handshake exercising ALL THREE legs:
    /// X25519 identity DH + ML-KEM-1024 encapsulation + Classic McEliece
    /// encapsulation, feeding one HKDF. Proves the McEliece leg and the
    /// triple-secret IKM actually run and yield a session + ciphertexts.
    #[test]
    fn full_triple_hybrid_handshake_succeeds() {
        let b64 = base64::engine::general_purpose::STANDARD;

        let server = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let client = enroll_client("test-client");
        let req = handshake_request(&server, &client, "test-client", None);

        let (resp, session) = process_handshake(
            &req,
            &server,
            std::slice::from_ref(&client.public),
            "test-instance",
        )
        .expect("triple-hybrid handshake should succeed"); // audit-allow: test

        // ML-KEM-1024 ciphertext is 1568 bytes; McEliece-460896 ciphertext is 156.
        let mlkem_ct = b64.decode(&resp.mlkem_ciphertext).expect("mlkem ct"); // audit-allow: test
        assert_eq!(mlkem_ct.len(), 1568); // audit-allow: test
        let mce_ct = b64.decode(&resp.mceliece_ciphertext).expect("mceliece ct"); // audit-allow: test
        let mce_expected = classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES;
        assert_eq!(mce_ct.len(), mce_expected); // audit-allow: test
        assert_eq!(session.client_name, "test-client"); // audit-allow: test
        assert!(!resp.session_id.is_empty()); // audit-allow: test
    }

    /// An unenrolled client is rejected before any KEM work.
    #[test]
    fn handshake_rejects_unenrolled_client() {
        let b64 = base64::engine::general_purpose::STANDARD;
        let server = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let stranger_pub = PublicKey::from(&rand_x25519());
        let req = HandshakeRequest {
            client_name: "stranger".into(),
            client_x25519_pub: b64.encode(PublicKey::from(&rand_x25519()).as_bytes()),
            client_identity_x25519_pub: b64.encode(stranger_pub.as_bytes()),
            client_mlkem_ek: b64.encode(vec![0u8; 1568]),
            protocol_version: PROTOCOL_VERSION.to_string(),
            client_mlkem_ct: None,
            client_identity_proof: None,
        };
        let err = process_handshake(&req, &server, &[], "i")
            .err()
            .expect("unenrolled client must be rejected"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("authorized_keys"), "err: {msg}"); // audit-allow: test
    }

    /// 3.8: presenting enrolled PUBLIC keys alone must not mint a session.
    /// The same request with a correct proof succeeds, so the failure above is
    /// specifically the missing possession proof, not the fixture.
    #[test]
    fn handshake_without_possession_proof_is_rejected() {
        let server = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let client = enroll_client("possession-test");
        let req = handshake_request(&server, &client, "possession-test", Some(None));
        let err = process_handshake(
            &req,
            &server,
            std::slice::from_ref(&client.public),
            "test-instance",
        )
        .err()
        .expect("a proof-less handshake must be rejected"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("client_identity_proof"), "err: {msg}"); // audit-allow: test
    }

    /// 3.8: a *wrong* proof (someone replaying enrolled public keys) is
    /// rejected, while the correct proof from the same identity succeeds.
    #[test]
    fn handshake_with_forged_proof_is_rejected() {
        let server = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let client = enroll_client("forged-proof-test");
        let keys = std::slice::from_ref(&client.public);

        let good = handshake_request(&server, &client, "forged-proof-test", None);
        let good_res = process_handshake(&good, &server, keys, "test-instance");
        assert!(good_res.is_ok(), "genuine proof must be accepted"); // audit-allow: test

        // A 32-byte digest that nothing derived — the "I have the public key"
        // attacker.
        let bogus = handshake_request(
            &server,
            &client,
            "forged-proof-test",
            Some(Some(
                base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]),
            )),
        );
        let err = process_handshake(&bogus, &server, keys, "test-instance")
            .err()
            .expect("a forged proof must be rejected"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("client_identity_proof"), "err: {msg}"); // audit-allow: test
    }

    /// 3.8: the proof is bound to THIS request's ephemeral key, so a captured
    /// proof from a different handshake cannot be replayed into a new session.
    #[test]
    fn handshake_proof_is_bound_to_the_request_ephemeral() {
        let server = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let client = enroll_client("replay-test");
        let keys = std::slice::from_ref(&client.public);

        // Take a genuine request, keep its proof, but swap in a new ephemeral.
        let mut replayed = handshake_request(&server, &client, "replay-test", None);
        let fresh_eph = PublicKey::from(&rand_x25519());
        replayed.client_x25519_pub =
            base64::engine::general_purpose::STANDARD.encode(fresh_eph.as_bytes());

        let err = process_handshake(&replayed, &server, keys, "test-instance")
            .err()
            .expect("a proof replayed under a different ephemeral must be rejected"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("client_identity_proof"), "err: {msg}"); // audit-allow: test
    }

    /// 3.8: the proof is bound to the SERVER identity too, so a client of one
    /// server cannot hand-shake against another.
    #[test]
    fn handshake_proof_is_bound_to_the_server_identity() {
        let server_a = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let server_b = HostIdentity::generate().expect("server identity"); // audit-allow: test
        let client = enroll_client("cross-server-test");

        // Proof minted for server A (the enrolled identity), presented to server B.
        // `handshake_request` needs the server whose identity the proof binds
        // to — passing B here would mint a CORRECT proof for B and the test
        // would prove nothing.
        let req = handshake_request(&server_a, &client, "cross-server-test", None);
        let err = process_handshake(
            &req,
            &server_b,
            std::slice::from_ref(&client.public),
            "test-instance",
        )
        .err()
        .expect("a proof minted for another server must be rejected"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("client_identity_proof"), "err: {msg}"); // audit-allow: test
    }
}

/// 3.27: WebSocket sub-sessions re-derive their chains per epoch, and the new
/// epoch travels in the frame nonce so both ends converge without a round trip.
#[cfg(test)]
mod ws_epoch_rekey_tests {
    use super::*;

    /// Derive a matched server/client WS pair from one parent session, as
    /// `ws.rs` does, so the two ends hold identical roots and crossed chains.
    fn ws_pair(rekey_after: u64) -> anyhow::Result<(WsSubSession, WsSubSession)> {
        let session = PqSession {
            session_id: [0x5Au8; 16],
            client_name: "ws-test".into(),
            root_key: Zeroizing::new(vec![9u8; 64]),
            send_chain_key: Zeroizing::new(vec![1u8; 32]),
            recv_chain_key: Zeroizing::new(vec![2u8; 32]),
            send_counter: 0,
            recv_counter: 0,
            my_x25519_secret: StaticSecret::from([3u8; 32]),
            my_x25519_public: PublicKey::from(&StaticSecret::from([3u8; 32])),
            their_x25519_public: PublicKey::from(&StaticSecret::from([4u8; 32])),
            rekey_after: u64::MAX,
            created_at: Instant::now(),
            last_activity: Instant::now(),
            epoch: 0,
            ratchet_salt: [7u8; 32],
            ws_salt: [8u8; 32],
        };
        let nonce = [0x11u8; 16];
        let mut server = derive_ws_subsession(&session, WsRole::Server, &nonce)?;
        let mut client = derive_ws_subsession(&session, WsRole::Client, &nonce)?;
        server.rekey_after = rekey_after;
        client.rekey_after = rekey_after;
        Ok((server, client))
    }

    /// Exchange `n` frames through a pair, asserting each one decrypts.
    fn exchange(pair: &mut (WsSubSession, WsSubSession), n: usize) -> anyhow::Result<()> {
        let (server, client) = pair;
        for i in 0..n {
            let frame = encrypt_ws_frame(server, format!("s2c-{i}").as_bytes(), b"ws-aad")?;
            let pt = decrypt_ws_frame(client, &frame, b"ws-aad")?;
            assert_eq!(pt, format!("s2c-{i}").into_bytes()); // audit-allow: test
            let back = encrypt_ws_frame(client, format!("c2s-{i}").as_bytes(), b"ws-aad")?;
            let pt = decrypt_ws_frame(server, &back, b"ws-aad")?;
            assert_eq!(pt, format!("c2s-{i}").into_bytes()); // audit-allow: test
        }
        Ok(())
    }

    /// Frames below the rekey threshold behave exactly as before (epoch 0,
    /// legacy labels) — wire-compat with peers that predate the rekey.
    #[test]
    fn frames_below_rekey_threshold_stay_on_epoch_zero() -> anyhow::Result<()> {
        let mut pair = ws_pair(8)?;
        exchange(&mut pair, 5)?;
        assert_eq!(pair.0.send_epoch, 0, "no rekey before the threshold"); // audit-allow: test
        assert_eq!(pair.1.recv_epoch, 0, "receiver stays on epoch 0"); // audit-allow: test
        assert_eq!(pair.0.send_counter, 5); // audit-allow: test
        Ok(())
    }

    /// Crossing the threshold re-derives the chains, bumps the epoch, and the
    /// peer resynchronises purely from the frame nonce.
    #[test]
    fn crossing_rekey_threshold_bumps_epoch_and_keys() -> anyhow::Result<()> {
        let (rekey_after, frames) = (8usize, 20usize);
        let mut pair = ws_pair(rekey_after as u64)?;
        let chain_before = pair.0.send_chain_key.to_vec();

        exchange(&mut pair, frames)?;

        assert_eq!(pair.0.send_epoch, 2, "must have crossed into epoch 2"); // audit-allow: test
        assert_eq!(pair.1.recv_epoch, 2, "receiver adopted both epochs"); // audit-allow: test
        let chain_after = pair.0.send_chain_key.to_vec();
        assert_ne!(chain_after, chain_before, "chains must differ"); // audit-allow: test
        let expected_ctr = (frames as u64) - (rekey_after as u64) * 2;
        assert_eq!(pair.0.send_counter, expected_ctr); // audit-allow: test
        Ok(())
    }

    /// Epoch re-derivation is deterministic: both ends compute the SAME chain
    /// for the same epoch from the shared root alone — that is what makes the
    /// no-round-trip resynchronisation sound.
    #[test]
    fn both_ends_derive_identical_chains_for_the_same_epoch() -> anyhow::Result<()> {
        let mut pair = ws_pair(4)?;
        exchange(&mut pair, 10)?;
        let server_recv = pair.0.recv_chain_key.to_vec();
        let client_send = pair.1.send_chain_key.to_vec();
        // Direction swap: what the client sends is what the server receives.
        assert_eq!(server_recv, client_send); // audit-allow: test
        Ok(())
    }

    /// A frame from a superseded epoch (replay across a rekey boundary) is
    /// rejected instead of silently decrypting under the new chain.
    #[test]
    fn frame_from_a_superseded_epoch_is_rejected() -> anyhow::Result<()> {
        let mut pair = ws_pair(4)?;
        exchange(&mut pair, 5)?; // crosses into epoch 1
        let old_frame = {
            let (server, _client) = &mut pair;
            // Rewind the server's send epoch to forge an epoch-0 frame.
            let saved = server.send_epoch;
            server.send_epoch = 0;
            let frame = encrypt_ws_frame(server, b"stale", b"ws-aad")?;
            server.send_epoch = saved;
            frame
        };
        let err = decrypt_ws_frame(&mut pair.1, &old_frame, b"ws-aad")
            .err()
            .expect("a superseded-epoch frame must be refused"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("superseded epoch"), "err: {msg}"); // audit-allow: test
        Ok(())
    }

    /// A jump of more than one epoch means frames were lost or the peer is
    /// lying about its epoch; we refuse to resynchronise rather than let a
    /// rogue peer pick our chain.
    #[test]
    fn multi_epoch_jump_is_rejected() -> anyhow::Result<()> {
        let (server, client) = &mut ws_pair(u64::MAX)?;
        let mut frame = encrypt_ws_frame(server, b"forged", b"ws-aad")?;
        // Force the nonce's epoch field to 3 while both ends are on 0.
        frame[..4].copy_from_slice(&3u32.to_le_bytes());
        let err = decrypt_ws_frame(client, &frame, b"ws-aad")
            .err()
            .expect("a multi-epoch jump must be refused"); // audit-allow: test
        let msg = err.to_string();
        assert!(msg.contains("refusing to resynchronise"), "err: {msg}"); // audit-allow: test
        Ok(())
    }
}
