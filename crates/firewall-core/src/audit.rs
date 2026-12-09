use crate::types::AuditEntry;
use std::sync::OnceLock;

static HMAC_KEY: OnceLock<[u8; 32]> = OnceLock::new();
static LAST_AUDIT_HMAC: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
/// Local audit key file. Deliberately **not** called `*.seal`: the file is a
/// plain hex key, and the old name suggested encryption that never existed.
static HMAC_KEY_PATH: &str = "audit_hmac_key";
static CHAIN_SEAL_PATH: &str = "audit_chain.seal";
/// Durable append-only audit log. One JSON entry per line.
static AUDIT_LOG_PATH: &str = "audit_log.ndjson";

/// SHA-256 fingerprints of the two keys that were committed to the repository
/// (`crates/firewall-core/audit_hmac_key.seal` and
/// `crates/firewall-proxy/audit_hmac_key.seal`). Those keys are public and must
/// never be used again; we refuse to start with them instead of silently
/// producing audit chains that anyone can forge.
const COMPROMISED_KEY_FINGERPRINTS: [&str; 2] = [
    "41f12e1d5e430b24244335beb5de2d89870b678ef2b44e6340d6db237ac88178",
    "c43307777bde698c34ee273150baaf1b58ef4f70a925588f676efcaaadd6ce57",
];

/// Why an audit entry could not be made durable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// `init()` did not run, so no key is available.
    KeyNotInitialised,
    /// The entry could not be serialised.
    Serialize(String),
    /// Appending to the durable audit log failed.
    LogWrite(String),
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyNotInitialised => write!(
                f,
                "audit HMAC key is not initialised (call init() before evaluating)"
            ),
            Self::Serialize(e) => write!(f, "could not serialise audit entry: {e}"),
            Self::LogWrite(e) => write!(f, "could not append to {AUDIT_LOG_PATH}: {e}"),
        }
    }
}

impl std::error::Error for AuditError {}

fn lock_tail() -> std::sync::MutexGuard<'static, Option<String>> {
    match LAST_AUDIT_HMAC.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            // SA-085: a panic while holding the lock must not disable auditing.
            eprintln!("[audit] Mutex poisoned, recovering: {}", poisoned);
            poisoned.into_inner()
        }
    }
}

pub(crate) fn init_audit() -> Result<(), String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if HMAC_KEY.get().is_none() {
            let key = load_or_generate_hmac_key()?;
            HMAC_KEY
                .set(key)
                .map_err(|_| "audit HMAC key was already initialised".to_string())?;
        }

        // Recover the chain tail from the durable log (preferred) or the seal.
        // A corrupt tail aborts init: continuing would silently start a new,
        // unlinked chain and hide the damage.
        if let Some(hmac) = recover_tail_hmac()? {
            *lock_tail() = Some(hmac);
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        if HMAC_KEY.get().is_none() {
            return Err(
                "WASM audit HMAC key is not set. Call set_wasm_hmac_key() before init().".into(),
            );
        }
    }

    Ok(())
}

/// Append the entry to the durable log and advance the chain tail.
///
/// Persistence order matters: the entry is appended (and `fsync`ed) before the
/// in-memory tail advances. If the append fails, the caller gets an error and
/// `entry.chain_hmac` stays `None`, so the returned verdict cannot pretend to
/// be audited.
pub(crate) fn attach_chain_hmac(entry: &mut AuditEntry) -> Result<(), AuditError> {
    let key = HMAC_KEY.get().ok_or(AuditError::KeyNotInitialised)?;
    let mut tail = lock_tail();
    let prev_hmac = tail.clone();
    let current_hmac = compute_audit_hmac(key, entry, prev_hmac.as_deref());

    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut signed = entry.clone();
        signed.chain_hmac = Some(current_hmac.clone());
        append_entry(&signed)?;
    }

    *tail = Some(current_hmac.clone());
    entry.chain_hmac = Some(current_hmac.clone());

    #[cfg(not(target_arch = "wasm32"))]
    if let Err(e) = write_chain_seal(&current_hmac) {
        // The seal is a convenience restart anchor; `audit_log.ndjson` is the
        // authoritative store and was already fsynced, so this is not fatal.
        eprintln!("[audit] Warning: could not persist {CHAIN_SEAL_PATH}: {e}");
    }

    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn append_entry(entry: &AuditEntry) -> Result<(), AuditError> {
    use std::io::Write;

    let mut line =
        serde_json::to_vec(entry).map_err(|e| AuditError::Serialize(e.to_string()))?;
    line.push(b'\n');

    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(AUDIT_LOG_PATH)
        .map_err(|e| AuditError::LogWrite(e.to_string()))?;
    file.write_all(&line)
        .map_err(|e| AuditError::LogWrite(e.to_string()))?;
    // fsync: without it a crash can lose the tail and silently break the chain.
    file.sync_all()
        .map_err(|e| AuditError::LogWrite(e.to_string()))?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn write_chain_seal(hmac: &str) -> Result<(), String> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(CHAIN_SEAL_PATH)
        .map_err(|e| e.to_string())?;
    file.write_all(hmac.as_bytes()).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn last_nonempty_line(path: &str) -> Result<Option<String>, String> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not open {path}: {e}")),
    };
    let len = file
        .metadata()
        .map_err(|e| format!("could not stat {path}: {e}"))?
        .len();
    if len == 0 {
        return Ok(None);
    }

    // Audit entries are small; a 256 KiB window is enough for the last line.
    let window = len.min(256 * 1024);
    file.seek(SeekFrom::End(-(window as i64)))
        .map_err(|e| format!("could not seek {path}: {e}"))?;
    let mut buf = vec![0u8; window as usize];
    file.read_exact(&mut buf)
        .map_err(|e| format!("could not read {path}: {e}"))?;

    let text = String::from_utf8_lossy(&buf);
    Ok(text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string()))
}

#[cfg(not(target_arch = "wasm32"))]
fn recover_tail_hmac() -> Result<Option<String>, String> {
    if let Some(line) = last_nonempty_line(AUDIT_LOG_PATH)? {
        let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
            format!(
                "audit log tail in {AUDIT_LOG_PATH} is corrupt: {e}. Refusing to start with an \
                 unlinked audit chain."
            )
        })?;
        return entry.chain_hmac.map(Some).ok_or_else(|| {
            format!(
                "audit log tail in {AUDIT_LOG_PATH} has no chain_hmac. Refusing to start with an \
                 unlinked audit chain."
            )
        });
    }

    match std::fs::read_to_string(CHAIN_SEAL_PATH) {
        Ok(seal) => {
            let trimmed = seal.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else if trimmed.len() == 64 && hex::decode(trimmed).is_ok() {
                Ok(Some(trimmed.to_string()))
            } else {
                Err(format!(
                    "{CHAIN_SEAL_PATH} is corrupt (expected 64 hex characters). Refusing to start \
                     with an unlinked audit chain."
                ))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not read {CHAIN_SEAL_PATH}: {e}")),
    }
}

/// Domain separator for the audit MAC. Bump this when the scheme changes:
/// entries MACed under the old scheme then fail verification loudly instead of
/// being accepted under a different meaning.
///
/// v2 = the MAC covers the complete serialised entry (F1). v1 hashed only
/// sequence/timestamps/input_hash/prev, which left `verdict_kind`,
/// `block_reason`, `tenant_id` and the channel results tamperable.
const AUDIT_MAC_DOMAIN: &[u8] = b"policy-gate/audit-mac/v2\0";

/// Canonical bytes of an entry for MAC computation.
///
/// We serialise the whole entry with `chain_hmac` cleared and MAC the exact
/// resulting JSON bytes. Field order is the struct declaration order, so the
/// bytes are deterministic for a given schema version; the MAC is therefore a
/// function of every field a reader can see, not a hand-picked subset.
///
/// The output is length-prefixed by the caller so body and prev-link cannot be
/// confused with each other.
fn canonical_body(entry: &AuditEntry) -> Vec<u8> {
    let mut unsigned = entry.clone();
    unsigned.chain_hmac = None;
    serde_json::to_vec(&unsigned)
        .expect("AuditEntry must always be serialisable for audit MAC computation")
}

fn mac_bytes(key: &[u8; 32], entry: &AuditEntry, prev_hmac: Option<&str>) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key size incorrect");
    mac.update(AUDIT_MAC_DOMAIN);

    let body = canonical_body(entry);
    mac.update(&(body.len() as u64).to_le_bytes());
    mac.update(&body);

    match prev_hmac {
        Some(prev) => {
            mac.update(&[1u8]);
            mac.update(prev.as_bytes());
        }
        None => mac.update(&[0u8]),
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub(crate) fn compute_audit_hmac(
    key: &[u8; 32],
    entry: &AuditEntry,
    prev_hmac: Option<&str>,
) -> String {
    hex::encode(mac_bytes(key, entry, prev_hmac))
}

/// Why a chain failed verification.
///
/// Every variant carries the index of the offending entry so an operator can
/// point at a line in the log instead of re-reading everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerifyError {
    /// `init()` did not load a key, so no verification is possible.
    KeyNotInitialised,
    /// Entry was produced under a different schema; the MAC covers the
    /// serialised shape, so versions cannot be mixed.
    UnsupportedSchemaVersion { index: usize, found: u16 },
    /// Entry has no `chain_hmac` at all (e.g. the audit key was missing when
    /// it was written).
    MissingHmac { index: usize },
    /// Recomputed MAC does not match the stored one: the entry or its
    /// predecessor link was modified.
    HmacMismatch { index: usize },
    /// Sequence numbers are not strictly increasing — entries were reordered
    /// or duplicated (gaps are allowed: callers own the counter).
    SequenceNotIncreasing {
        index: usize,
        previous: u64,
        found: u64,
    },
}

impl std::fmt::Display for ChainVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyNotInitialised => write!(f, "audit HMAC key is not initialised"),
            Self::UnsupportedSchemaVersion { index, found } => write!(
                f,
                "entry {index}: unsupported audit schema version {found}"
            ),
            Self::MissingHmac { index } => write!(f, "entry {index}: chain_hmac is missing"),
            Self::HmacMismatch { index } => {
                write!(f, "entry {index}: chain HMAC mismatch (entry was modified)")
            }
            Self::SequenceNotIncreasing {
                index,
                previous,
                found,
            } => write!(
                f,
                "entry {index}: sequence {found} is not greater than previous {previous}"
            ),
        }
    }
}

impl std::error::Error for ChainVerifyError {}

/// Verify an audit chain using the key loaded by `init()`.
///
/// The slice must start at the beginning of the log (no predecessor). Entries
/// written after a restart are verified with [`verify_chain_from`].
pub fn verify_chain(entries: &[AuditEntry]) -> Result<(), ChainVerifyError> {
    let key = HMAC_KEY.get().ok_or(ChainVerifyError::KeyNotInitialised)?;
    verify_chain_with_key(entries, key)
}

/// Same as [`verify_chain`], but with an explicit key. This is the entry point
/// for offline verification where `init()` was never called.
pub fn verify_chain_with_key(
    entries: &[AuditEntry],
    key: &[u8; 32],
) -> Result<(), ChainVerifyError> {
    verify_chain_from_with_key(entries, key, None)
}

/// Verify a chain segment that continues after a restart, anchored on the last
/// HMAC of the preceding segment.
pub fn verify_chain_from(
    entries: &[AuditEntry],
    prev_hmac: Option<&str>,
) -> Result<(), ChainVerifyError> {
    let key = HMAC_KEY.get().ok_or(ChainVerifyError::KeyNotInitialised)?;
    verify_chain_from_with_key(entries, key, prev_hmac)
}

/// Full verifier: explicit key and optional anchor.
///
/// Checks, per entry: the schema version, that a HMAC exists, the MAC over the
/// complete entry and its predecessor link, and strictly increasing sequence
/// numbers. Returns the index of the first bad entry.
pub fn verify_chain_from_with_key(
    entries: &[AuditEntry],
    key: &[u8; 32],
    prev_hmac: Option<&str>,
) -> Result<(), ChainVerifyError> {
    let mut prev: Option<String> = prev_hmac.map(str::to_owned);
    let mut prev_sequence: Option<u64> = None;

    for (index, entry) in entries.iter().enumerate() {
        if entry.schema_version != crate::types::AUDIT_SCHEMA_VERSION {
            return Err(ChainVerifyError::UnsupportedSchemaVersion {
                index,
                found: entry.schema_version,
            });
        }

        let stored = entry
            .chain_hmac
            .as_deref()
            .ok_or(ChainVerifyError::MissingHmac { index })?;

        let expected = mac_bytes(key, entry, prev.as_deref());
        let stored_bytes = hex::decode(stored)
            .map_err(|_| ChainVerifyError::HmacMismatch { index })?;
        // Constant-time comparison: verification runs on attacker-controlled
        // logs, so a byte-wise early-exit compare would leak the MAC prefix.
        use subtle::ConstantTimeEq;
        if stored_bytes.len() != expected.len()
            || expected
                .as_slice()
                .ct_eq(stored_bytes.as_slice())
                .unwrap_u8()
                != 1
        {
            return Err(ChainVerifyError::HmacMismatch { index });
        }

        if let Some(previous) = prev_sequence {
            if entry.sequence <= previous {
                return Err(ChainVerifyError::SequenceNotIncreasing {
                    index,
                    previous,
                    found: entry.sequence,
                });
            }
        }

        prev = Some(stored.to_owned());
        prev_sequence = Some(entry.sequence);
    }

    Ok(())
}

#[cfg(test)]
pub(crate) fn hmac_key() -> Option<&'static [u8; 32]> {
    HMAC_KEY.get()
}

#[cfg(not(feature = "fips"))]
pub(crate) fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(feature = "fips")]
pub(crate) fn sha256_hex(input: &str) -> String {
    use aws_lc_rs::digest;
    let digest = digest::digest(&digest::SHA256, input.as_bytes());
    hex::encode(digest.as_ref())
}

/// Old, misleading name of the key file. It used to be committed to the
/// repository in plaintext; refuse to start if it is still around.
const LEGACY_HMAC_KEY_PATH: &str = "audit_hmac_key.seal";

fn key_fingerprint(key: &[u8; 32]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(key);
    hex::encode(hasher.finalize())
}

fn reject_if_compromised(key: &[u8; 32], source: &str) -> Result<(), String> {
    let fingerprint = key_fingerprint(key);
    if COMPROMISED_KEY_FINGERPRINTS.contains(&fingerprint.as_str()) {
        return Err(format!(
            "audit HMAC key from {source} is one of the keys that were committed to the \
             repository and is therefore public. Refusing to start with a forgeable audit \
             chain. Remove the file and let policy-gate generate a fresh key (or set \
             POLICY_GATE_HMAC_KEY)."
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn write_key_file(key: &[u8; 32]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(HMAC_KEY_PATH)
        .map_err(|e| format!("could not create {}: {}", HMAC_KEY_PATH, e))?;
    file.write_all(hex::encode(key).as_bytes())
        .map_err(|e| format!("could not persist audit HMAC key to {}: {}", HMAC_KEY_PATH, e))
}

#[cfg(not(unix))]
fn write_key_file(key: &[u8; 32]) -> Result<(), String> {
    std::fs::write(HMAC_KEY_PATH, hex::encode(key)).map_err(|e| {
        format!(
            "could not persist audit HMAC key to {}: {}",
            HMAC_KEY_PATH, e
        )
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn load_or_generate_hmac_key() -> Result<[u8; 32], String> {
    if std::path::Path::new(LEGACY_HMAC_KEY_PATH).exists() {
        return Err(format!(
            "found legacy audit key file {LEGACY_HMAC_KEY_PATH}. This name belonged to a key \
             that was committed to the repository in plaintext. Delete the file (and rotate \
             any deployment that used it) before starting policy-gate."
        ));
    }

    if let Ok(key_str) = std::env::var("POLICY_GATE_HMAC_KEY") {
        let key = parse_hmac_key_hex(&key_str)?;
        reject_if_compromised(&key, "POLICY_GATE_HMAC_KEY")?;
        return Ok(key);
    }

    if let Ok(stored_key) = std::fs::read_to_string(HMAC_KEY_PATH) {
        let key = parse_hmac_key_hex(stored_key.trim())?;
        reject_if_compromised(&key, HMAC_KEY_PATH)?;
        return Ok(key);
    }

    use getrandom::getrandom;
    let mut key = [0u8; 32];
    getrandom(&mut key).map_err(|e| {
        format!(
            "could not generate audit HMAC key via getrandom: {}. Refusing to start without audit integrity.",
            e
        )
    })?;

    write_key_file(&key)?;

    Ok(key)
}

/// Parse a 64-character hex string into a 32-byte audit HMAC key.
pub fn parse_hmac_key_hex(input: &str) -> Result<[u8; 32], String> {
    let key_bytes = hex::decode(input)
        .map_err(|e| format!("invalid POLICY_GATE_HMAC_KEY / sealed HMAC key hex: {}", e))?;
    if key_bytes.len() != 32 {
        return Err(format!(
            "invalid HMAC key length: expected 32 bytes, got {} bytes",
            key_bytes.len()
        ));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes);
    Ok(key)
}

#[cfg(target_arch = "wasm32")]
pub fn set_wasm_hmac_key(key_hex: &str) -> Result<(), String> {
    let key = parse_hmac_key_hex(key_hex)?;
    HMAC_KEY
        .set(key)
        .map_err(|_| "WASM audit HMAC key is already initialised".to_string())
}

#[cfg(test)]
mod verify_tests {
    use super::*;
    use crate::types::{AdvisoryTag, AuditEntry, BlockReason, VerdictKind};

    const KEY: [u8; 32] = [0x42; 32];

    fn entry(sequence: u64, kind: VerdictKind) -> AuditEntry {
        AuditEntry::basic(
            sequence,
            kind,
            None,
            format!("hash-{sequence}"),
            AdvisoryTag::None,
            None,
            None,
            None,
            None,
            0,
            0,
            0,
            None,
        )
    }

    fn signed(mut entry: AuditEntry, prev: Option<&str>) -> AuditEntry {
        entry.chain_hmac = Some(compute_audit_hmac(&KEY, &entry, prev));
        entry
    }

    fn valid_chain() -> Vec<AuditEntry> {
        let first = signed(entry(1, VerdictKind::Pass), None);
        let second = signed(entry(2, VerdictKind::Pass), first.chain_hmac.as_deref());
        vec![first, second]
    }

    #[test]
    fn valid_chain_verifies() {
        verify_chain_with_key(&valid_chain(), &KEY).expect("valid chain must verify");
    }

    #[test]
    fn empty_chain_verifies() {
        verify_chain_with_key(&[], &KEY).expect("empty chain is trivially valid");
    }

    #[test]
    fn tampered_verdict_is_detected() {
        let mut chain = valid_chain();
        chain[1].verdict_kind = VerdictKind::Block;
        assert_eq!(
            verify_chain_with_key(&chain, &KEY),
            Err(ChainVerifyError::HmacMismatch { index: 1 })
        );
    }

    #[test]
    fn tampered_tenant_is_detected() {
        let mut chain = valid_chain();
        chain[0].tenant_id = Some("attacker".into());
        assert_eq!(
            verify_chain_with_key(&chain, &KEY),
            Err(ChainVerifyError::HmacMismatch { index: 0 })
        );
    }

    #[test]
    fn tampered_block_reason_is_detected() {
        let mut chain = valid_chain();
        chain[1].block_reason = Some(BlockReason::NoIntentMatch);
        assert_eq!(
            verify_chain_with_key(&chain, &KEY),
            Err(ChainVerifyError::HmacMismatch { index: 1 })
        );
    }

    #[test]
    fn missing_hmac_is_detected() {
        let mut chain = valid_chain();
        chain[0].chain_hmac = None;
        assert_eq!(
            verify_chain_with_key(&chain, &KEY),
            Err(ChainVerifyError::MissingHmac { index: 0 })
        );
    }

    #[test]
    fn malformed_hmac_is_detected() {
        let mut chain = valid_chain();
        chain[0].chain_hmac = Some("not-hex".into());
        assert_eq!(
            verify_chain_with_key(&chain, &KEY),
            Err(ChainVerifyError::HmacMismatch { index: 0 })
        );
    }

    #[test]
    fn wrong_key_is_detected() {
        assert_eq!(
            verify_chain_with_key(&valid_chain(), &[0x24; 32]),
            Err(ChainVerifyError::HmacMismatch { index: 0 })
        );
    }

    #[test]
    fn reordered_sequence_is_detected() {
        let first = signed(entry(2, VerdictKind::Pass), None);
        let second = signed(entry(1, VerdictKind::Pass), first.chain_hmac.as_deref());
        assert_eq!(
            verify_chain_with_key(&[first, second], &KEY),
            Err(ChainVerifyError::SequenceNotIncreasing {
                index: 1,
                previous: 2,
                found: 1,
            })
        );
    }

    #[test]
    fn restart_anchor_links_segments() {
        let first_segment = valid_chain();
        let anchor = first_segment
            .last()
            .and_then(|entry| entry.chain_hmac.clone())
            .expect("chain has a tail");

        let third = signed(entry(3, VerdictKind::Pass), Some(&anchor));
        verify_chain_from_with_key(&[third], &KEY, Some(&anchor))
            .expect("segment must verify against the anchor");
    }

    #[test]
    fn wrong_restart_anchor_is_detected() {
        let third = signed(entry(3, VerdictKind::Pass), None);
        assert_eq!(
            verify_chain_from_with_key(&[third], &KEY, Some("deadbeef")),
            Err(ChainVerifyError::HmacMismatch { index: 0 })
        );
    }

    #[test]
    fn unsupported_schema_is_detected() {
        let mut chain = valid_chain();
        chain[0].schema_version = 3;
        assert_eq!(
            verify_chain_with_key(&chain, &KEY),
            Err(ChainVerifyError::UnsupportedSchemaVersion { index: 0, found: 3 })
        );
    }

    #[test]
    fn key_fingerprint_is_stable() {
        assert_eq!(
            key_fingerprint(&[0u8; 32]),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
    }
}
