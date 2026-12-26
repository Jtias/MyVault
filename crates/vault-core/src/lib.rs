//! Encrypted vault core.
//!
//! Format (version 2 when writing; version 1 files are still readable),
//! a single JSON document:
//! ```json
//! {
//!   "magic": "EVAULT",
//!   "version": 1,
//!   "kdf": { "algorithm": "argon2id", "m_cost_kib": 65536, "t_cost": 3,
//!            "p_cost": 1, "salt_b64": "..." },
//!   "wrapped_key_password": { "nonce_b64": "...", "ciphertext_b64": "..." },
//!   "wrapped_key_recovery": { "nonce_b64": "...", "ciphertext_b64": "..." },
//!   "records": [ { "id": "<uuid>", "nonce_b64": "...", "ciphertext_b64": "..." } ],
//!   "blobs": [ { "id": "<file item uuid>", "nonce_b64": "...", "ciphertext_b64": "..." } ]
//! }
//! Version 1 files have no `blobs` array. Each blob is the raw bytes of one
//! file item, encrypted under the vault key with AAD `evault-v2 blob {id}`;
//! blob ciphertexts are kept in memory and decrypted only on demand.
//! ```
//! Only the header above is plaintext. Every note/secret (including its
//! title, tags and timestamps) is serialized to JSON and encrypted as its
//! own record with XChaCha20-Poly1305 under a random 256-bit vault key and
//! a fresh random 192-bit nonce. The vault key itself is wrapped twice:
//! once under an Argon2id-derived key from the master password, and once
//! under a key derived from the random recovery key. Changing the master
//! password therefore only re-wraps the vault key.
//!
//! Associated data binds each ciphertext to its purpose (and, for records,
//! to its record id) so ciphertexts cannot be swapped between slots.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &str = "EVAULT";
pub const FORMAT_VERSION: u32 = 2;
/// Maximum size of a single stored file (100 MiB).
pub const MAX_FILE_BYTES: usize = 100 * 1024 * 1024;
/// Minimum master-password length, enforced in the core (not only UI).
pub const MIN_PASSWORD_LEN: usize = 10;

/// New-password policy (create/change only; unlock is never gated, so
/// existing passwords keep working). Mirrors src/password-policy.ts.
pub fn validate_new_password(password: &str) -> Result<()> {
    let chars: Vec<char> = password.chars().collect();
    if chars.len() < MIN_PASSWORD_LEN {
        return Err(VaultError::Crypto(
            "password must be at least 10 characters".into(),
        ));
    }
    for unit in 1..=4usize {
        if chars.len() < unit * 3 {
            continue;
        }
        if chars.iter().enumerate().all(|(i, c)| *c == chars[i % unit]) {
            return Err(VaultError::Crypto(
                "That password is just a repeated pattern. Choose something less predictable."
                    .into(),
            ));
        }
    }
    const COMMON: &[&str] = &[
        "password", "passw0rd", "qwerty", "letmein", "welcome", "admin",
        "iloveyou", "monkey", "dragon", "football", "baseball", "sunshine",
        "princess", "superman", "trustno1", "starwars", "whatever", "freedom",
        "computer", "internet", "samsung", "killer", "hunter", "charlie",
        "jordan", "michael", "shadow", "master", "secret", "vault",
        "myvault", "changeme", "default", "login", "abc123", "123456",
        "123456789", "12345678", "1234567", "111111", "000000", "654321",
    ];
    let lowered = password.to_lowercase();
    let stripped = lowered.trim_end_matches(|c: char| !c.is_alphanumeric());
    let stripped = stripped.trim_end_matches(|c: char| c.is_ascii_digit());
    if COMMON.contains(&lowered.as_str()) || COMMON.contains(&stripped) {
        return Err(VaultError::Crypto(
            "That password is too common. Choose something less predictable.".into(),
        ));
    }
    Ok(())
}
/// Hostile-file bounds: a crafted vault must not exhaust memory/CPU on
/// import or unlock.
pub const MAX_RECORDS: usize = 100_000;
pub const MAX_BLOBS: usize = 100_000;
/// Per-record ciphertext cap (notes/secrets are JSON documents).
pub const MAX_RECORD_CIPHERTEXT_BYTES: usize = 32 * 1024 * 1024;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("invalid vault file: {0}")]
    InvalidFormat(String),
    #[error("wrong password or recovery key")]
    WrongCredential,
    #[error("vault data failed authentication (tampered or corrupted)")]
    Tampered,
    #[error("item not found")]
    NotFound,
    #[error("file exceeds maximum size of 100 MB")]
    FileTooLarge,
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt_b64: String,
}

impl KdfParams {
    /// Production parameters: Argon2id, 64 MiB, 3 passes, 1 lane.
    pub fn production() -> Self {
        Self::with_costs(65_536, 3, 1)
    }
    /// Fast parameters for unit tests only. Never use for a real vault.
    pub fn test() -> Self {
        Self::with_costs(8_192, 1, 1)
    }
    fn with_costs(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Self {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self {
            algorithm: "argon2id".into(),
            m_cost_kib,
            t_cost,
            p_cost,
            salt_b64: B64.encode(salt),
        }
    }
    /// True when parameters are at least the current production strength.
    fn meets_production(&self) -> bool {
        self.m_cost_kib >= 65_536 && self.t_cost >= 3 && self.p_cost >= 1
    }
    fn fresh_salt(&self) -> Self {
        Self::with_costs(self.m_cost_kib, self.t_cost, self.p_cost)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedKey {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: Uuid,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// An encrypted file blob. `id` is the id of the owning File item; the
/// plaintext is the raw file bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blob {
    pub id: Uuid,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// The on-disk / exported representation. Contains no plaintext item data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFile {
    pub magic: String,
    pub version: u32,
    pub kdf: KdfParams,
    pub wrapped_key_password: WrappedKey,
    pub wrapped_key_recovery: WrappedKey,
    pub records: Vec<Record>,
    /// Absent in version 1 files.
    #[serde(default)]
    pub blobs: Vec<Blob>,
}

impl VaultFile {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(self)?)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let f: VaultFile =
            serde_json::from_slice(bytes).map_err(|e| VaultError::InvalidFormat(e.to_string()))?;
        if f.magic != MAGIC {
            return Err(VaultError::InvalidFormat("bad magic".into()));
        }
        if f.version != 1 && f.version != FORMAT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported version {}",
                f.version
            )));
        }
        if f.kdf.algorithm != "argon2id" {
            return Err(VaultError::InvalidFormat("unsupported kdf".into()));
        }
        // Sanity bounds so a hostile file cannot make unlock allocate
        // unbounded memory / spin forever. Ceilings are a small multiple
        // of production parameters (64 MiB, t=3, p=1).
        if !(8_192..=262_144).contains(&f.kdf.m_cost_kib)
            || !(1..=6).contains(&f.kdf.t_cost)
            || !(1..=8).contains(&f.kdf.p_cost)
            || (f.kdf.m_cost_kib as u64) * (f.kdf.t_cost as u64) > 786_432
        {
            return Err(VaultError::InvalidFormat(
                "kdf parameters out of range".into(),
            ));
        }
        // Structural validation before any Argon2 work: exact salt/nonce/
        // wrapped-key lengths, bounded counts and ciphertext sizes, and
        // unique record/blob ids.
        let bad = |msg: &str| VaultError::InvalidFormat(msg.into());
        let salt = B64.decode(&f.kdf.salt_b64).map_err(|_| bad("bad salt"))?;
        if salt.len() != SALT_LEN {
            return Err(bad("bad salt length"));
        }
        for wrapped in [&f.wrapped_key_password, &f.wrapped_key_recovery] {
            let nonce = B64
                .decode(&wrapped.nonce_b64)
                .map_err(|_| bad("bad nonce"))?;
            let ct = B64
                .decode(&wrapped.ciphertext_b64)
                .map_err(|_| bad("bad wrapped key"))?;
            // 32-byte vault key + 16-byte Poly1305 tag.
            if nonce.len() != NONCE_LEN || ct.len() != KEY_LEN + 16 {
                return Err(bad("bad wrapped key length"));
            }
        }
        if f.records.len() > MAX_RECORDS || f.blobs.len() > MAX_BLOBS {
            return Err(bad("too many records"));
        }
        let mut record_ids = std::collections::HashSet::new();
        for record in &f.records {
            if !record_ids.insert(record.id) {
                return Err(bad("duplicate record id"));
            }
            // Base64 length bound checked without decoding huge strings.
            if record.ciphertext_b64.len() > MAX_RECORD_CIPHERTEXT_BYTES / 3 * 4 + 4 {
                return Err(bad("record too large"));
            }
        }
        let mut blob_ids = std::collections::HashSet::new();
        for blob in &f.blobs {
            if !blob_ids.insert(blob.id) {
                return Err(bad("duplicate blob id"));
            }
            if blob.ciphertext_b64.len() > (MAX_FILE_BYTES + 16) / 3 * 4 + 4 {
                return Err(bad("file blob too large"));
            }
        }
        Ok(f)
    }
}

/// A single vault item. Serialized to JSON, then encrypted as one record.
/// `body`/`notes` are legacy plain-text fields kept for version 1 items;
/// rich text lives in `doc`/`notes_doc` (opaque TipTap/ProseMirror JSON)
/// with `body_text`/`notes_text` as the plain-text projection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Item {
    Note {
        id: Uuid,
        title: String,
        #[serde(default)]
        body: String,
        #[serde(default)]
        doc: Option<serde_json::Value>,
        #[serde(default)]
        body_text: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        attachment_ids: Vec<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin_lock: Option<serde_json::Value>,
        created_at: i64,
        updated_at: i64,
    },
    Secret {
        id: Uuid,
        title: String,
        username: String,
        password: String,
        website: String,
        #[serde(default)]
        notes: String,
        #[serde(default)]
        notes_doc: Option<serde_json::Value>,
        #[serde(default)]
        notes_text: String,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        attachment_ids: Vec<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin_lock: Option<serde_json::Value>,
        created_at: i64,
        updated_at: i64,
    },
    File {
        id: Uuid,
        name: String,
        mime: String,
        size: u64,
        #[serde(default)]
        tags: Vec<String>,
        #[serde(default)]
        parent_id: Option<Uuid>,
        #[serde(default)]
        inline: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pin_lock: Option<serde_json::Value>,
        created_at: i64,
        updated_at: i64,
    },
}

impl Item {
    pub fn id(&self) -> Uuid {
        match self {
            Item::Note { id, .. } | Item::Secret { id, .. } | Item::File { id, .. } => *id,
        }
    }
    fn set_updated(&mut self, ts: i64) {
        match self {
            Item::Note { updated_at, .. }
            | Item::Secret { updated_at, .. }
            | Item::File { updated_at, .. } => *updated_at = ts,
        }
    }
    fn attachment_ids_mut(&mut self) -> Option<&mut Vec<Uuid>> {
        match self {
            Item::Note { attachment_ids, .. } | Item::Secret { attachment_ids, .. } => {
                Some(attachment_ids)
            }
            Item::File { .. } => None,
        }
    }
}

/// Metadata supplied when uploading a new file. `parent_id` is the owning
/// note/secret for attachments and inline images, or `None` for a
/// standalone file. The parent need not exist yet (e.g. an inline image
/// uploaded while its note is still being composed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMeta {
    pub name: String,
    pub mime: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub inline: bool,
}

/// Collect file ids referenced by inline-image nodes anywhere in a rich
/// text document: any object whose `attrs.fileId` is a string.
fn collect_referenced_file_ids(doc: &serde_json::Value, out: &mut Vec<Uuid>) {
    match doc {
        serde_json::Value::Object(map) => {
            if let Some(file_id) = map
                .get("attrs")
                .and_then(|a| a.get("fileId"))
                .and_then(|v| v.as_str())
            {
                if let Ok(id) = Uuid::parse_str(file_id) {
                    out.push(id);
                }
            }
            for value in map.values() {
                collect_referenced_file_ids(value, out);
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                collect_referenced_file_ids(value, out);
            }
        }
        _ => {}
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn derive_password_key(password: &str, kdf: &KdfParams) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let salt = B64
        .decode(&kdf.salt_b64)
        .map_err(|_| VaultError::InvalidFormat("bad salt".into()))?;
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|e| VaultError::Crypto(e.to_string()))?;
    Ok(key)
}

/// Domain-separated key from the high-entropy recovery key bytes.
fn derive_recovery_key(recovery_bytes: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut h = Sha256::new();
    h.update(b"evault-v1 recovery-key wrap");
    h.update(recovery_bytes);
    Zeroizing::new(h.finalize().into())
}

fn encrypt(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<(String, String)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("encryption failed".into()))?;
    Ok((B64.encode(nonce), B64.encode(ct)))
}

fn decrypt(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce_b64: &str,
    ciphertext_b64: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = B64
        .decode(nonce_b64)
        .map_err(|_| VaultError::InvalidFormat("bad nonce".into()))?;
    if nonce.len() != NONCE_LEN {
        return Err(VaultError::InvalidFormat("bad nonce length".into()));
    }
    let ct = B64
        .decode(ciphertext_b64)
        .map_err(|_| VaultError::InvalidFormat("bad ciphertext".into()))?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map_err(|_| VaultError::Tampered)?;
    Ok(Zeroizing::new(pt))
}

fn wrap_vault_key(
    wrapping_key: &[u8; KEY_LEN],
    aad: &[u8],
    vault_key: &[u8; KEY_LEN],
) -> Result<WrappedKey> {
    let (nonce_b64, ciphertext_b64) = encrypt(wrapping_key, aad, vault_key)?;
    Ok(WrappedKey {
        nonce_b64,
        ciphertext_b64,
    })
}

fn unwrap_vault_key(
    wrapping_key: &[u8; KEY_LEN],
    aad: &[u8],
    wrapped: &WrappedKey,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let pt = decrypt(
        wrapping_key,
        aad,
        &wrapped.nonce_b64,
        &wrapped.ciphertext_b64,
    )
    .map_err(|_| VaultError::WrongCredential)?;
    if pt.len() != KEY_LEN {
        return Err(VaultError::WrongCredential);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&pt);
    Ok(key)
}

const AAD_PASSWORD_WRAP: &[u8] = b"evault-v1 wrapped-key password";
const AAD_RECOVERY_WRAP: &[u8] = b"evault-v1 wrapped-key recovery";
const AAD_DRAFT: &[u8] = b"evault-v1 unsaved-draft";
fn record_aad(id: Uuid) -> Vec<u8> {
    format!("evault-v1 record {id}").into_bytes()
}
fn blob_aad(id: Uuid) -> Vec<u8> {
    format!("evault-v2 blob {id}").into_bytes()
}

/// Base64 helpers for the app layer (file bytes cross the Tauri IPC
/// boundary as base64 strings).
pub fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
pub fn b64_decode(text: &str) -> Result<Vec<u8>> {
    B64.decode(text)
        .map_err(|_| VaultError::InvalidFormat("bad base64".into()))
}

// ---- Recovery key encoding (Crockford base32, grouped for humans) ----
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn encode_recovery_key(bytes: &[u8; KEY_LEN]) -> String {
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes.iter() {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(CROCKFORD[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

pub fn decode_recovery_key(text: &str) -> Result<[u8; KEY_LEN]> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for ch in text.chars() {
        if ch == '-' || ch.is_whitespace() {
            continue;
        }
        let up = ch.to_ascii_uppercase();
        let up = match up {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let val = CROCKFORD
            .iter()
            .position(|&c| c as char == up)
            .ok_or(VaultError::WrongCredential)? as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if out.len() != KEY_LEN {
        return Err(VaultError::WrongCredential);
    }
    let mut bytes = [0u8; KEY_LEN];
    bytes.copy_from_slice(&out);
    Ok(bytes)
}

/// An unlocked vault held in memory. The vault key is zeroized on drop.
pub struct UnlockedVault {
    vault_key: Zeroizing<[u8; KEY_LEN]>,
    kdf: KdfParams,
    wrapped_key_password: WrappedKey,
    wrapped_key_recovery: WrappedKey,
    items: Vec<Item>,
    /// Blob ciphertexts, kept encrypted in memory and decrypted on demand.
    blobs: Vec<Blob>,
}

impl UnlockedVault {
    /// Create a brand-new vault. Returns the unlocked vault, the file to
    /// persist, and the recovery key to show the user exactly once.
    pub fn create(password: &str) -> Result<(Self, VaultFile, String)> {
        Self::create_with_params(password, KdfParams::production())
    }

    pub fn create_with_params(password: &str, kdf: KdfParams) -> Result<(Self, VaultFile, String)> {
        validate_new_password(password)?;
        let mut vault_key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(vault_key.as_mut());
        let mut recovery_bytes = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(recovery_bytes.as_mut());

        let pw_key = derive_password_key(password, &kdf)?;
        let wrapped_key_password = wrap_vault_key(&pw_key, AAD_PASSWORD_WRAP, &vault_key)?;
        let rec_key = derive_recovery_key(&recovery_bytes);
        let wrapped_key_recovery = wrap_vault_key(&rec_key, AAD_RECOVERY_WRAP, &vault_key)?;
        let recovery_text = encode_recovery_key(&recovery_bytes);

        let vault = Self {
            vault_key,
            kdf,
            wrapped_key_password,
            wrapped_key_recovery,
            items: Vec::new(),
            blobs: Vec::new(),
        };
        let file = vault.serialize()?;
        Ok((vault, file, recovery_text))
    }

    pub fn unlock_with_password(file: &VaultFile, password: &str) -> Result<Self> {
        let pw_key = derive_password_key(password, &file.kdf)?;
        let vault_key = unwrap_vault_key(&pw_key, AAD_PASSWORD_WRAP, &file.wrapped_key_password)?;
        Self::from_key(file, vault_key)
    }

    pub fn unlock_with_recovery_key(file: &VaultFile, recovery_text: &str) -> Result<Self> {
        let mut recovery_bytes = decode_recovery_key(recovery_text)?;
        let rec_key = derive_recovery_key(&recovery_bytes);
        recovery_bytes.zeroize();
        let vault_key = unwrap_vault_key(&rec_key, AAD_RECOVERY_WRAP, &file.wrapped_key_recovery)?;
        Self::from_key(file, vault_key)
    }

    fn from_key(file: &VaultFile, vault_key: Zeroizing<[u8; KEY_LEN]>) -> Result<Self> {
        let mut items = Vec::with_capacity(file.records.len());
        for record in &file.records {
            let pt = decrypt(
                &vault_key,
                &record_aad(record.id),
                &record.nonce_b64,
                &record.ciphertext_b64,
            )?;
            let item: Item = serde_json::from_slice(&pt)?;
            if item.id() != record.id {
                return Err(VaultError::Tampered);
            }
            items.push(item);
        }
        // Every blob must belong to exactly one File item and vice versa;
        // orphan/oversized blobs are rejected instead of preserved forever.
        {
            let file_ids: std::collections::HashSet<Uuid> = items
                .iter()
                .filter(|i| matches!(i, Item::File { .. }))
                .map(|i| i.id())
                .collect();
            if file_ids.len() != file.blobs.len()
                || file.blobs.iter().any(|b| !file_ids.contains(&b.id))
            {
                return Err(VaultError::InvalidFormat("file blob mismatch".into()));
            }
        }
        Ok(Self {
            vault_key,
            kdf: file.kdf.clone(),
            wrapped_key_password: file.wrapped_key_password.clone(),
            wrapped_key_recovery: file.wrapped_key_recovery.clone(),
            items,
            // Ciphertexts only; blobs are decrypted on demand, never at unlock.
            blobs: file.blobs.clone(),
        })
    }

    /// Encrypt the current state into a VaultFile. Every record gets a
    /// fresh nonce on every save.
    pub fn serialize(&self) -> Result<VaultFile> {
        let mut records = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let pt = Zeroizing::new(serde_json::to_vec(item)?);
            let (nonce_b64, ciphertext_b64) =
                encrypt(&self.vault_key, &record_aad(item.id()), &pt)?;
            records.push(Record {
                id: item.id(),
                nonce_b64,
                ciphertext_b64,
            });
        }
        Ok(VaultFile {
            magic: MAGIC.into(),
            version: FORMAT_VERSION,
            kdf: self.kdf.clone(),
            wrapped_key_password: self.wrapped_key_password.clone(),
            wrapped_key_recovery: self.wrapped_key_recovery.clone(),
            records,
            // Existing blob ciphertexts are preserved as-is; only new or
            // replaced blobs (encrypted at upload time) get fresh nonces.
            blobs: self.blobs.clone(),
        })
    }

    /// Encrypt an unsaved draft under the vault key (auto-lock recovery).
    /// Returns JSON {nonce_b64, ciphertext_b64}; never plaintext.
    pub fn encrypt_draft(&self, text: &str) -> Result<String> {
        let (nonce_b64, ciphertext_b64) = encrypt(&self.vault_key, AAD_DRAFT, text.as_bytes())?;
        Ok(serde_json::json!({"nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64}).to_string())
    }
    pub fn decrypt_draft(&self, ciphertext: &str) -> Result<String> {
        let v: serde_json::Value = serde_json::from_str(ciphertext)?;
        let nonce = v.get("nonce_b64").and_then(|x| x.as_str()).ok_or(VaultError::Tampered)?;
        let ct = v.get("ciphertext_b64").and_then(|x| x.as_str()).ok_or(VaultError::Tampered)?;
        let pt = decrypt(&self.vault_key, AAD_DRAFT, nonce, ct)?;
        String::from_utf8(pt.to_vec()).map_err(|_| VaultError::Tampered)
    }

    pub fn items(&self) -> &[Item] {
        &self.items
    }

    /// Insert or replace an item (matched by id). Stamps updated_at.
    /// For notes/secrets, inline file items belonging to the item that are
    /// no longer referenced from its rich-text doc are garbage-collected
    /// (item and blob).
    pub fn upsert(&mut self, mut item: Item) {
        item.set_updated(now_secs());
        let gc = match &item {
            Item::Note { id, doc, .. } => Some((*id, doc.clone())),
            Item::Secret { id, notes_doc, .. } => Some((*id, notes_doc.clone())),
            Item::File { .. } => None,
        };
        if let Some(existing) = self.items.iter_mut().find(|i| i.id() == item.id()) {
            *existing = item;
        } else {
            self.items.push(item);
        }
        if let Some((parent_id, _doc)) = gc {
            // Referenced by ANY item: a shared image survives removal
            // from one note while another still uses it.
            let mut referenced = Vec::new();
            for item in &self.items {
                let doc = match item {
                    Item::Note { doc, .. } => doc,
                    Item::Secret { notes_doc, .. } => notes_doc,
                    Item::File { .. } => &None,
                };
                if let Some(doc) = doc {
                    collect_referenced_file_ids(doc, &mut referenced);
                }
            }
            let doomed: Vec<Uuid> = self
                .items
                .iter()
                .filter(|i| {
                    matches!(i, Item::File { parent_id: Some(p), inline: true, .. } if *p == parent_id)
                        && !referenced.contains(&i.id())
                })
                .map(|i| i.id())
                .collect();
            if !doomed.is_empty() {
                self.items.retain(|i| !doomed.contains(&i.id()));
                self.blobs.retain(|b| !doomed.contains(&b.id));
            }
        }
    }

    /// Delete an item. Deleting a note/secret also deletes its file items
    /// (attachments and inline images) and their blobs; deleting a file
    /// deletes its blob and unlinks it from any parent's attachment list.
    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        let target = self
            .items
            .iter()
            .find(|i| i.id() == id)
            .ok_or(VaultError::NotFound)?;
        // Inline files referenced by surviving items are kept/reparented.
        let mut referenced_by: std::collections::HashMap<Uuid, Vec<Uuid>> =
            std::collections::HashMap::new();
        for item in &self.items {
            let doc = match item {
                Item::Note { doc, .. } => doc,
                Item::Secret { notes_doc, .. } => notes_doc,
                Item::File { .. } => &None,
            };
            if let Some(doc) = doc {
                let mut refs = Vec::new();
                collect_referenced_file_ids(doc, &mut refs);
                for r in refs {
                    referenced_by.entry(r).or_default().push(item.id());
                }
            }
        }
        if matches!(target, Item::File { inline: true, .. })
            && referenced_by
                .get(&id)
                .map(|users| users.iter().any(|u| *u != id))
                .unwrap_or(false)
        {
            return Err(VaultError::InvalidFormat(
                "image still used in another note or locked item".into(),
            ));
        }
        let cascade = !matches!(target, Item::File { .. });
        let mut doomed = vec![id];
        if cascade {
            let children: Vec<Uuid> = self
                .items
                .iter()
                .filter_map(|i| match i {
                    Item::File {
                        id: fid,
                        parent_id: Some(p),
                        ..
                    } if *p == id => Some(*fid),
                    _ => None,
                })
                .collect();
            for child in children {
                let survivors: Vec<Uuid> = referenced_by
                    .get(&child)
                    .map(|users| users.iter().copied().filter(|u| *u != id).collect())
                    .unwrap_or_default();
                let is_inline = self.items.iter().any(|i| {
                    matches!(i, Item::File { inline: true, .. }) && i.id() == child
                });
                if is_inline && !survivors.is_empty() {
                    for item in &mut self.items {
                        if item.id() == child {
                            if let Item::File { parent_id, .. } = item {
                                *parent_id = Some(survivors[0]);
                            }
                        }
                    }
                } else {
                    doomed.push(child);
                }
            }
        }
        self.items.retain(|i| !doomed.contains(&i.id()));
        self.blobs.retain(|b| !doomed.contains(&b.id));
        for item in &mut self.items {
            if let Some(ids) = item.attachment_ids_mut() {
                ids.retain(|a| !doomed.contains(a));
            }
        }
        Ok(())
    }

    /// Store a new file: encrypts `data` as a blob and adds the File item.
    /// Returns the new file item's id. A non-inline file whose parent
    /// already exists is added to the parent's `attachment_ids`.
    pub fn add_file(&mut self, meta: FileMeta, data: &[u8]) -> Result<Uuid> {
        if data.len() > MAX_FILE_BYTES {
            return Err(VaultError::FileTooLarge);
        }
        let id = Uuid::new_v4();
        let (nonce_b64, ciphertext_b64) = encrypt(&self.vault_key, &blob_aad(id), data)?;
        let now = now_secs();
        let parent_id = meta.parent_id;
        let inline = meta.inline;
        self.blobs.push(Blob {
            id,
            nonce_b64,
            ciphertext_b64,
        });
        self.items.push(Item::File {
            id,
            name: meta.name,
            mime: meta.mime,
            size: data.len() as u64,
            tags: meta.tags,
            parent_id,
            inline,
            pin_lock: None,
            created_at: now,
            updated_at: now,
        });
        if !inline {
            if let Some(parent_id) = parent_id {
                if let Some(parent) = self.items.iter_mut().find(|i| i.id() == parent_id) {
                    if let Some(ids) = parent.attachment_ids_mut() {
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                }
            }
        }
        Ok(id)
    }

    /// Replace a file's contents (and name/mime), re-encrypting its blob
    /// under a fresh nonce. Parent, inline flag and tags are unchanged.
    pub fn replace_file(
        &mut self,
        id: Uuid,
        name: String,
        mime: String,
        data: &[u8],
    ) -> Result<()> {
        if data.len() > MAX_FILE_BYTES {
            return Err(VaultError::FileTooLarge);
        }
        if !self
            .items
            .iter()
            .any(|i| matches!(i, Item::File { id: fid, .. } if *fid == id))
        {
            return Err(VaultError::NotFound);
        }
        let (nonce_b64, ciphertext_b64) = encrypt(&self.vault_key, &blob_aad(id), data)?;
        match self.blobs.iter_mut().find(|b| b.id == id) {
            Some(blob) => {
                blob.nonce_b64 = nonce_b64;
                blob.ciphertext_b64 = ciphertext_b64;
            }
            None => self.blobs.push(Blob {
                id,
                nonce_b64,
                ciphertext_b64,
            }),
        }
        if let Some(Item::File {
            name: n,
            mime: m,
            size,
            updated_at,
            ..
        }) = self.items.iter_mut().find(|i| i.id() == id)
        {
            *n = name;
            *m = mime;
            *size = data.len() as u64;
            *updated_at = now_secs();
        }
        Ok(())
    }

    /// Decrypt and return a file's bytes. This is the only place blob
    /// plaintext is produced.
    pub fn file_data(&self, id: Uuid) -> Result<Zeroizing<Vec<u8>>> {
        if !self
            .items
            .iter()
            .any(|i| matches!(i, Item::File { id: fid, .. } if *fid == id))
        {
            return Err(VaultError::NotFound);
        }
        let blob = self
            .blobs
            .iter()
            .find(|b| b.id == id)
            .ok_or_else(|| VaultError::InvalidFormat("missing file blob".into()))?;
        let declared = self.items.iter().find_map(|i| match i {
            Item::File { id: fid, size, .. } if *fid == id => Some(*size),
            _ => None,
        });
        let data = decrypt(
            &self.vault_key,
            &blob_aad(id),
            &blob.nonce_b64,
            &blob.ciphertext_b64,
        )?;
        if data.len() > MAX_FILE_BYTES || declared.map(|s| s as usize) != Some(data.len()) {
            return Err(VaultError::InvalidFormat("file size mismatch".into()));
        }
        Ok(data)
    }

    /// Re-wrap the vault key under a new master password (fresh salt).
    /// Item records and the recovery wrap are untouched.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<()> {
        validate_new_password(new)?;
        // Verify the current password actually unwraps this vault key.
        let cur_key = derive_password_key(current, &self.kdf)?;
        let unwrapped = unwrap_vault_key(&cur_key, AAD_PASSWORD_WRAP, &self.wrapped_key_password)?;
        if unwrapped.as_ref() != self.vault_key.as_ref() {
            return Err(VaultError::WrongCredential);
        }
        // Upgrade weak imported parameters to production strength; never
        // downgrade stronger-than-production parameters.
        let new_kdf = if self.kdf.meets_production() {
            self.kdf.fresh_salt()
        } else {
            KdfParams::production()
        };
        let new_key = derive_password_key(new, &new_kdf)?;
        self.wrapped_key_password = wrap_vault_key(&new_key, AAD_PASSWORD_WRAP, &self.vault_key)?;
        self.kdf = new_kdf;
        Ok(())
    }

    /// Re-wrap the existing vault key under a fresh recovery key.
    /// Requires the master password (verified against the password
    /// wrap). Returns the new recovery key text and the previous wrap;
    /// if persisting the regenerated vault fails, the caller must pass
    /// the previous wrap to `restore_recovery_wrap` so a half-saved
    /// regeneration never strands the vault. The old recovery key stops
    /// working on files saved after this; older copies are unaffected.
    pub fn regenerate_recovery_key(
        &mut self,
        password: &str,
    ) -> Result<(String, WrappedKey)> {
        let pw_key = derive_password_key(password, &self.kdf)?;
        let unwrapped =
            unwrap_vault_key(&pw_key, AAD_PASSWORD_WRAP, &self.wrapped_key_password)?;
        if unwrapped.as_ref() != self.vault_key.as_ref() {
            return Err(VaultError::WrongCredential);
        }
        let mut recovery_bytes = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(recovery_bytes.as_mut());
        let rec_key = derive_recovery_key(&recovery_bytes);
        let wrapped = wrap_vault_key(&rec_key, AAD_RECOVERY_WRAP, &self.vault_key)?;
        let recovery_text = encode_recovery_key(&recovery_bytes);
        let previous = std::mem::replace(&mut self.wrapped_key_recovery, wrapped);
        Ok((recovery_text, previous))
    }

    /// Roll back a recovery-key regeneration whose persist step failed.
    pub fn restore_recovery_wrap(&mut self, previous: WrappedKey) {
        self.wrapped_key_recovery = previous;
    }
}

/// Generate a random password from an unambiguous-ish alphabet.
/// Uses rejection sampling to avoid modulo bias.
pub fn generate_password(length: usize, include_symbols: bool) -> String {
    let mut alphabet: Vec<u8> =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789".to_vec();
    if include_symbols {
        alphabet.extend_from_slice(b"!@#$%^&*()-_=+[]{}<>?");
    }
    let n = alphabet.len() as u32;
    let limit = u32::MAX - (u32::MAX % n);
    let mut out = String::with_capacity(length);
    while out.len() < length {
        let mut buf = [0u8; 4];
        OsRng.fill_bytes(&mut buf);
        let v = u32::from_le_bytes(buf);
        if v >= limit {
            continue;
        }
        out.push(alphabet[(v % n) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(title: &str) -> Item {
        Item::Note {
            id: Uuid::new_v4(),
            title: title.into(),
            body: "dummy body".into(),
            doc: None,
            body_text: "dummy body".into(),
            tags: vec!["dummy".into()],
            attachment_ids: vec![],
            pin_lock: None,
            created_at: 1,
            updated_at: 1,
        }
    }
    fn secret() -> Item {
        Item::Secret {
            id: Uuid::new_v4(),
            title: "Dummy Service".into(),
            username: "dummy-user".into(),
            password: "dummy-password-123".into(),
            website: "example.invalid".into(),
            notes: "dummy".into(),
            notes_doc: None,
            notes_text: "dummy".into(),
            tags: vec![],
            attachment_ids: vec![],
            pin_lock: None,
            created_at: 1,
            updated_at: 1,
        }
    }
    fn make() -> (UnlockedVault, VaultFile, String) {
        UnlockedVault::create_with_params("correct horse battery staple", KdfParams::test())
            .unwrap()
    }

    #[test]
    fn round_trip_notes_and_secrets() {
        let (mut vault, _file, _rec) = make();
        vault.upsert(note("Shopping"));
        vault.upsert(secret());
        let bytes = vault.serialize().unwrap().to_bytes().unwrap();
        // No plaintext leakage in the file.
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("Shopping"));
        assert!(!text.contains("dummy-password-123"));
        assert!(!text.contains("Dummy Service"));

        let parsed = VaultFile::from_bytes(&bytes).unwrap();
        let reopened =
            UnlockedVault::unlock_with_password(&parsed, "correct horse battery staple").unwrap();
        assert_eq!(reopened.items().len(), 2);
        assert!(reopened
            .items()
            .iter()
            .any(|i| matches!(i, Item::Note { title, .. } if title == "Shopping")));
    }

    #[test]
    fn wrong_password_rejected() {
        let (_v, file, _r) = make();
        assert!(matches!(
            UnlockedVault::unlock_with_password(&file, "wrong"),
            Err(VaultError::WrongCredential)
        ));
    }

    #[test]
    fn tampered_record_detected() {
        let (mut vault, _f, _r) = make();
        vault.upsert(note("A"));
        let mut file = vault.serialize().unwrap();
        // Flip a ciphertext character.
        let mut ct = file.records[0].ciphertext_b64.clone().into_bytes();
        ct[0] = if ct[0] == b'A' { b'B' } else { b'A' };
        file.records[0].ciphertext_b64 = String::from_utf8(ct).unwrap();
        assert!(matches!(
            UnlockedVault::unlock_with_password(&file, "correct horse battery staple"),
            Err(VaultError::Tampered)
        ));
    }

    #[test]
    fn swapped_records_detected() {
        let (mut vault, _f, _r) = make();
        vault.upsert(note("A"));
        vault.upsert(note("B"));
        let mut file = vault.serialize().unwrap();
        file.records.swap(0, 1);
        // ids travel with records, so instead swap only ciphertexts:
        let (a, b) = (
            file.records[0].ciphertext_b64.clone(),
            file.records[1].ciphertext_b64.clone(),
        );
        file.records[0].ciphertext_b64 = b;
        file.records[1].ciphertext_b64 = a;
        assert!(
            UnlockedVault::unlock_with_password(&file, "correct horse battery staple").is_err()
        );
    }

    #[test]
    fn recovery_key_unlocks() {
        let (mut vault, _f, recovery) = make();
        vault.upsert(secret());
        let file = vault.serialize().unwrap();
        let reopened = UnlockedVault::unlock_with_recovery_key(&file, &recovery).unwrap();
        assert_eq!(reopened.items().len(), 1);
        // Case/dash-insensitive entry.
        let messy = recovery.to_lowercase().replace('-', " ");
        assert!(UnlockedVault::unlock_with_recovery_key(&file, &messy).is_ok());
        assert!(UnlockedVault::unlock_with_recovery_key(&file, "AAAA-AAAA").is_err());
    }

    #[test]
    fn password_change_rewraps() {
        let (mut vault, _f, recovery) = make();
        vault.upsert(note("Keep me"));
        assert!(vault.change_password("wrong", "new password").is_err());
        vault
            .change_password("correct horse battery staple", "new password")
            .unwrap();
        let file = vault.serialize().unwrap();
        assert!(
            UnlockedVault::unlock_with_password(&file, "correct horse battery staple").is_err()
        );
        let reopened = UnlockedVault::unlock_with_password(&file, "new password").unwrap();
        assert_eq!(reopened.items().len(), 1);
        // Recovery key still works after password change.
        assert!(UnlockedVault::unlock_with_recovery_key(&file, &recovery).is_ok());
    }

    #[test]
    fn draft_encrypts_and_round_trips() {
        let (vault, _f, _r) = make();
        let ct = vault.encrypt_draft("{\"title\":\"secret draft\"}").unwrap();
        assert!(!ct.contains("secret draft"));
        assert_eq!(
            vault.decrypt_draft(&ct).unwrap(),
            "{\"title\":\"secret draft\"}"
        );
    }

    #[test]
    fn regenerate_recovery_key_rewraps() {
        let (mut vault, _f, old_recovery) = make();
        vault.upsert(note("Keep me"));
        // Wrong password: refused, old key still works.
        assert!(vault.regenerate_recovery_key("wrong").is_err());
        let file = vault.serialize().unwrap();
        assert!(UnlockedVault::unlock_with_recovery_key(&file, &old_recovery).is_ok());
        // Correct password: new key works, old key and items/password intact.
        let (new_recovery, previous) = vault
            .regenerate_recovery_key("correct horse battery staple")
            .unwrap();
        assert_ne!(new_recovery, old_recovery);
        let file = vault.serialize().unwrap();
        let reopened = UnlockedVault::unlock_with_recovery_key(&file, &new_recovery).unwrap();
        assert_eq!(reopened.items().len(), 1);
        assert!(UnlockedVault::unlock_with_recovery_key(&file, &old_recovery).is_err());
        assert!(
            UnlockedVault::unlock_with_password(&file, "correct horse battery staple").is_ok()
        );
        // Rollback restores the previous wrapping.
        vault.restore_recovery_wrap(previous);
        let file = vault.serialize().unwrap();
        assert!(UnlockedVault::unlock_with_recovery_key(&file, &old_recovery).is_ok());
    }

    #[test]
    fn delete_and_upsert() {
        let (mut vault, _f, _r) = make();
        let n = note("X");
        let id = n.id();
        vault.upsert(n);
        vault.upsert(note("Y"));
        assert_eq!(vault.items().len(), 2);
        vault.delete(id).unwrap();
        assert_eq!(vault.items().len(), 1);
        assert!(vault.delete(id).is_err());
    }

    #[test]
    fn recovery_key_codec_round_trip() {
        let mut bytes = [0u8; KEY_LEN];
        OsRng.fill_bytes(&mut bytes);
        let text = encode_recovery_key(&bytes);
        assert_eq!(decode_recovery_key(&text).unwrap(), bytes);
    }

    #[test]
    fn generated_password_shape() {
        let p = generate_password(24, true);
        assert_eq!(p.chars().count(), 24);
        let p2 = generate_password(16, false);
        assert!(p2.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    fn file_meta(name: &str, parent_id: Option<Uuid>, inline: bool) -> FileMeta {
        FileMeta {
            name: name.into(),
            mime: "application/octet-stream".into(),
            tags: vec![],
            parent_id,
            inline,
        }
    }

    #[test]
    fn rich_note_doc_round_trip() {
        let (mut vault, _f, _r) = make();
        let image_id = Uuid::new_v4();
        let doc = serde_json::json!({
            "type": "doc",
            "content": [
                {"type": "heading", "attrs": {"level": 1},
                 "content": [{"type": "text", "text": "Rich title"}]},
                {"type": "paragraph", "content": [
                    {"type": "text", "text": "bold", "marks": [{"type": "bold"}]}]},
                {"type": "vaultImage", "attrs": {
                    "fileId": image_id.to_string(), "width": 320,
                    "align": "center", "caption": "a caption"}},
            ]
        });
        vault.upsert(Item::Note {
            id: Uuid::new_v4(),
            title: "Rich".into(),
            body: String::new(),
            doc: Some(doc.clone()),
            body_text: "Rich title bold".into(),
            tags: vec!["rich".into()],
            attachment_ids: vec![Uuid::new_v4()],
            pin_lock: None,
            created_at: 1,
            updated_at: 1,
        });
        // Rich secret notes too.
        vault.upsert(Item::Secret {
            id: Uuid::new_v4(),
            title: "Svc".into(),
            username: "u".into(),
            password: "p".into(),
            website: String::new(),
            notes: String::new(),
            notes_doc: Some(doc.clone()),
            notes_text: "Rich title bold".into(),
            tags: vec![],
            attachment_ids: vec![],
            pin_lock: None,
            created_at: 1,
            updated_at: 1,
        });
        let file = vault.serialize().unwrap();
        assert_eq!(file.version, 2);
        let reopened =
            UnlockedVault::unlock_with_password(&file, "correct horse battery staple").unwrap();
        match &reopened.items()[0] {
            Item::Note {
                doc: d,
                body_text,
                attachment_ids,
                ..
            } => {
                assert_eq!(d.as_ref().unwrap(), &doc);
                assert_eq!(body_text, "Rich title bold");
                assert_eq!(attachment_ids.len(), 1);
            }
            other => panic!("expected note, got {other:?}"),
        }
        match &reopened.items()[1] {
            Item::Secret {
                notes_doc,
                notes_text,
                ..
            } => {
                assert_eq!(notes_doc.as_ref().unwrap(), &doc);
                assert_eq!(notes_text, "Rich title bold");
            }
            other => panic!("expected secret, got {other:?}"),
        }
    }

    #[test]
    fn file_blob_round_trip_no_plaintext() {
        let (mut vault, _f, _r) = make();
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let marker = b"TOPSECRET-FILE-CONTENT";
        let mut payload = marker.to_vec();
        payload.extend_from_slice(&data);
        let id = vault
            .add_file(file_meta("secret-plan.pdf", None, false), &payload)
            .unwrap();
        let bytes = vault.serialize().unwrap().to_bytes().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("secret-plan.pdf"));
        assert!(!text.contains("TOPSECRET-FILE-CONTENT"));
        assert!(!text.contains(&B64.encode(&payload)));

        let parsed = VaultFile::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.version, 2);
        assert_eq!(parsed.blobs.len(), 1);
        assert_eq!(parsed.blobs[0].id, id);
        let reopened =
            UnlockedVault::unlock_with_password(&parsed, "correct horse battery staple").unwrap();
        assert_eq!(&*reopened.file_data(id).unwrap(), &payload);
        match &reopened.items()[0] {
            Item::File {
                name,
                size,
                parent_id,
                inline,
                ..
            } => {
                assert_eq!(name, "secret-plan.pdf");
                assert_eq!(*size, payload.len() as u64);
                assert_eq!(*parent_id, None);
                assert!(!inline);
            }
            other => panic!("expected file, got {other:?}"),
        }
        // Replace: new bytes, name and size; fresh blob nonce.
        let mut vault = reopened;
        let old_nonce = vault.serialize().unwrap().blobs[0].nonce_b64.clone();
        vault
            .replace_file(
                id,
                "renamed.bin".into(),
                "application/octet-stream".into(),
                b"new bytes",
            )
            .unwrap();
        assert_eq!(&*vault.file_data(id).unwrap(), b"new bytes");
        let file = vault.serialize().unwrap();
        assert_ne!(file.blobs[0].nonce_b64, old_nonce);
        // Unknown / non-file ids are rejected.
        assert!(matches!(
            vault.file_data(Uuid::new_v4()),
            Err(VaultError::NotFound)
        ));
        assert!(matches!(
            vault.replace_file(Uuid::new_v4(), "x".into(), "y".into(), b"z"),
            Err(VaultError::NotFound)
        ));
    }

    #[test]
    fn blob_tamper_detected_on_demand() {
        let (mut vault, _f, _r) = make();
        let id = vault
            .add_file(file_meta("a.bin", None, false), b"payload")
            .unwrap();
        let mut file = vault.serialize().unwrap();
        let mut ct = file.blobs[0].ciphertext_b64.clone().into_bytes();
        ct[0] = if ct[0] == b'A' { b'B' } else { b'A' };
        file.blobs[0].ciphertext_b64 = String::from_utf8(ct).unwrap();
        // Unlock succeeds (blobs decrypt on demand only)...
        let reopened =
            UnlockedVault::unlock_with_password(&file, "correct horse battery staple").unwrap();
        // ...but reading the tampered blob fails authentication.
        assert!(matches!(reopened.file_data(id), Err(VaultError::Tampered)));
    }

    #[test]
    fn v1_file_unlocks_and_reserializes_as_v2() {
        let (vault, _f, _r) = make();
        // Hand-build a version 1 file: legacy note JSON (no doc/body_text/
        // attachment_ids), no blobs key, version: 1.
        let note_id = Uuid::new_v4();
        let legacy = serde_json::json!({
            "kind": "note", "id": note_id, "title": "Legacy",
            "body": "legacy body text", "tags": ["old"],
            "created_at": 10, "updated_at": 11
        });
        let secret_id = Uuid::new_v4();
        let legacy_secret = serde_json::json!({
            "kind": "secret", "id": secret_id, "title": "Old Svc",
            "username": "u", "password": "p", "website": "",
            "notes": "legacy notes", "tags": [],
            "created_at": 10, "updated_at": 11
        });
        let mut records = Vec::new();
        for (id, item) in [(note_id, &legacy), (secret_id, &legacy_secret)] {
            let pt = serde_json::to_vec(item).unwrap();
            let (nonce_b64, ciphertext_b64) =
                encrypt(&vault.vault_key, &record_aad(id), &pt).unwrap();
            records.push(Record {
                id,
                nonce_b64,
                ciphertext_b64,
            });
        }
        let v1 = VaultFile {
            magic: MAGIC.into(),
            version: 1,
            kdf: vault.kdf.clone(),
            wrapped_key_password: vault.wrapped_key_password.clone(),
            wrapped_key_recovery: vault.wrapped_key_recovery.clone(),
            records,
            blobs: vec![],
        };
        // Serialize, then strip the blobs key to match a real v1 file.
        let mut value: serde_json::Value = serde_json::from_slice(&v1.to_bytes().unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("blobs");
        assert_eq!(value["version"], 1);
        let bytes = serde_json::to_vec(&value).unwrap();

        let parsed = VaultFile::from_bytes(&bytes).unwrap();
        let reopened =
            UnlockedVault::unlock_with_password(&parsed, "correct horse battery staple").unwrap();
        match &reopened.items()[0] {
            Item::Note {
                body,
                doc,
                body_text,
                attachment_ids,
                ..
            } => {
                assert_eq!(body, "legacy body text");
                assert_eq!(*doc, None);
                assert_eq!(body_text, "");
                assert!(attachment_ids.is_empty());
            }
            other => panic!("expected note, got {other:?}"),
        }
        match &reopened.items()[1] {
            Item::Secret {
                notes,
                notes_doc,
                notes_text,
                attachment_ids,
                ..
            } => {
                assert_eq!(notes, "legacy notes");
                assert_eq!(*notes_doc, None);
                assert_eq!(notes_text, "");
                assert!(attachment_ids.is_empty());
            }
            other => panic!("expected secret, got {other:?}"),
        }
        // Re-serializing upgrades to v2 with a blobs array.
        let upgraded = reopened.serialize().unwrap();
        assert_eq!(upgraded.version, 2);
        let text = String::from_utf8(upgraded.to_bytes().unwrap()).unwrap();
        assert!(text.contains("\"blobs\""));
        let reparsed = VaultFile::from_bytes(text.as_bytes()).unwrap();
        let again =
            UnlockedVault::unlock_with_password(&reparsed, "correct horse battery staple").unwrap();
        assert_eq!(again.items().len(), 2);
    }

    #[test]
    fn shared_inline_image_survives() {
        let (mut vault, _f, _r) = make();
        let a = note("A");
        let a_id = a.id();
        let b = note("B");
        let b_id = b.id();
        vault.upsert(a);
        vault.upsert(b);
        let img = vault
            .add_file(file_meta("shared.png", Some(a_id), true), b"img")
            .unwrap();
        let doc = serde_json::json!({"type":"doc","content":[{"type":"vaultImage","attrs":{"fileId": img.to_string()}}]});
        for id in [a_id, b_id] {
            let mut n = vault.items().iter().find(|i| i.id() == id).unwrap().clone();
            if let Item::Note { doc: d, .. } = &mut n {
                *d = Some(doc.clone());
            }
            vault.upsert(n);
        }
        // Remove from A: B still references it.
        let mut n = vault.items().iter().find(|i| i.id() == a_id).unwrap().clone();
        if let Item::Note { doc: d, .. } = &mut n {
            *d = Some(serde_json::json!({"type":"doc","content":[]}));
        }
        vault.upsert(n);
        assert!(vault.items().iter().any(|i| i.id() == img));
        vault.delete(a_id).unwrap();
        assert!(vault.items().iter().any(|i| i.id() == img));
        assert!(vault.delete(img).is_err());
        vault.delete(b_id).unwrap();
        assert!(!vault.items().iter().any(|i| i.id() == img));
    }

    #[test]
    fn gc_unreferenced_inline_image_on_upsert() {
        let (mut vault, _f, _r) = make();
        let n = note("With images");
        let note_id = n.id();
        vault.upsert(n);
        let kept = vault
            .add_file(file_meta("kept.png", Some(note_id), true), b"kept")
            .unwrap();
        let dropped = vault
            .add_file(file_meta("dropped.png", Some(note_id), true), b"dropped")
            .unwrap();
        let attachment = vault
            .add_file(file_meta("attach.pdf", Some(note_id), false), b"attach")
            .unwrap();
        let other_parent = Uuid::new_v4();
        let foreign = vault
            .add_file(
                file_meta("foreign.png", Some(other_parent), true),
                b"foreign",
            )
            .unwrap();
        // Attachment was linked into the parent's attachment_ids.
        match vault.items().iter().find(|i| i.id() == note_id).unwrap() {
            Item::Note { attachment_ids, .. } => assert_eq!(attachment_ids, &vec![attachment]),
            other => panic!("expected note, got {other:?}"),
        }
        // Upsert the note with a doc referencing only `kept`.
        let mut updated = vault
            .items()
            .iter()
            .find(|i| i.id() == note_id)
            .unwrap()
            .clone();
        if let Item::Note { doc, .. } = &mut updated {
            *doc = Some(serde_json::json!({
                "type": "doc",
                "content": [{"type": "vaultImage", "attrs": {
                    "fileId": kept.to_string(), "width": null,
                    "align": "left", "caption": ""}}]
            }));
        }
        vault.upsert(updated);
        let ids: Vec<Uuid> = vault.items().iter().map(|i| i.id()).collect();
        assert!(ids.contains(&kept));
        assert!(!ids.contains(&dropped));
        assert!(ids.contains(&attachment));
        assert!(ids.contains(&foreign));
        assert!(vault.file_data(dropped).is_err());
        assert_eq!(vault.serialize().unwrap().blobs.len(), 3);
    }

    #[test]
    fn delete_parent_cascades_attachments() {
        let (mut vault, _f, _r) = make();
        let n = note("Parent");
        let note_id = n.id();
        vault.upsert(n);
        let attachment = vault
            .add_file(file_meta("a.pdf", Some(note_id), false), b"a")
            .unwrap();
        let inline = vault
            .add_file(file_meta("i.png", Some(note_id), true), b"i")
            .unwrap();
        let standalone = vault
            .add_file(file_meta("s.bin", None, false), b"s")
            .unwrap();
        vault.delete(note_id).unwrap();
        let ids: Vec<Uuid> = vault.items().iter().map(|i| i.id()).collect();
        assert_eq!(ids, vec![standalone]);
        assert!(vault.file_data(attachment).is_err());
        assert!(vault.file_data(inline).is_err());
        assert_eq!(&*vault.file_data(standalone).unwrap(), b"s");
        assert_eq!(vault.serialize().unwrap().blobs.len(), 1);
        // Deleting a file removes its blob too.
        vault.delete(standalone).unwrap();
        assert!(vault.items().is_empty());
        assert!(vault.serialize().unwrap().blobs.is_empty());
    }

    #[test]
    fn oversize_file_rejected() {
        let (mut vault, _f, _r) = make();
        let big = vec![0u8; MAX_FILE_BYTES + 1];
        assert!(matches!(
            vault.add_file(file_meta("big.bin", None, false), &big),
            Err(VaultError::FileTooLarge)
        ));
        assert!(vault.items().is_empty());
        let id = vault
            .add_file(file_meta("small.bin", None, false), b"small")
            .unwrap();
        assert!(matches!(
            vault.replace_file(
                id,
                "big.bin".into(),
                "application/octet-stream".into(),
                &big
            ),
            Err(VaultError::FileTooLarge)
        ));
        assert_eq!(&*vault.file_data(id).unwrap(), b"small");
    }

    #[test]
    fn hostile_kdf_params_rejected() {
        let (_v, mut file, _r) = make();
        file.kdf.m_cost_kib = 999_999_999;
        let bytes = file.to_bytes().unwrap();
        assert!(VaultFile::from_bytes(&bytes).is_err());
    }

    #[test]
    fn duplicate_and_orphan_rejected() {
        let (mut vault, _f, _r) = make();
        vault.upsert(note("A"));
        let mut file = vault.serialize().unwrap();
        file.records.push(file.records[0].clone());
        let bytes = file.to_bytes().unwrap();
        assert!(VaultFile::from_bytes(&bytes).is_err());

        let (mut vault2, _f2, _r2) = make();
        vault2.upsert(note("B"));
        let mut file2 = vault2.serialize().unwrap();
        file2.blobs.push(Blob {
            id: Uuid::new_v4(),
            nonce_b64: B64.encode([0u8; NONCE_LEN]),
            ciphertext_b64: B64.encode([0u8; 32]),
        });
        assert!(
            UnlockedVault::unlock_with_password(&file2, "correct horse battery staple").is_err()
        );
    }

    #[test]
    fn short_password_rejected_in_core() {
        assert!(UnlockedVault::create_with_params("short", KdfParams::test()).is_err());
        let (mut vault, _f, _r) = make();
        assert!(vault
            .change_password("correct horse battery staple", "short")
            .is_err());
    }

    #[test]
    fn weak_new_passwords_rejected() {
        assert!(validate_new_password("aaaaaaaaaaaa").is_err());
        assert!(validate_new_password("abcabcabcabc").is_err());
        assert!(validate_new_password("Password123").is_err());
        assert!(validate_new_password("qwerty12345").is_err());
        assert!(validate_new_password("short").is_err());
        assert!(validate_new_password("dummy-password-1").is_ok());
    }

    #[test]
    fn weak_kdf_upgraded_on_password_change() {
        // make() uses test params (8 MiB, t=1) — below production.
        let (mut vault, _f, _r) = make();
        vault
            .change_password("correct horse battery staple", "a brand new password")
            .unwrap();
        let file = vault.serialize().unwrap();
        assert_eq!(file.kdf.m_cost_kib, 65_536);
        assert_eq!(file.kdf.t_cost, 3);
        assert!(UnlockedVault::unlock_with_password(&file, "a brand new password").is_ok());
    }
}
