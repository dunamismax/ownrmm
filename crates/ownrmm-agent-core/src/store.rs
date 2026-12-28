//! Atomic offline cache, integrity-tagged records, verified policy store, identity persistence, and bounded
//! unsent-result spool (`TM-1`, `TM-19`, `TM-40`, `TM-52`, `PR-80`, `PR-85`, `PR-92` to `PR-96`, `PR-108`,
//! `PR-133`, `PR-137`, `MT-60`, `MT-61`).
//!
//! Every persistent file is sealed with a domain-separated SHA-256 integrity tag and written through an
//! explicit multi-step atomic protocol (`create_temp` → `write_chunk` → `sync_data` → `replace_file` →
//! `sync_dir`). Any failure or power cut at any boundary leaves the previous committed file intact and
//! preserves the last verified policy in memory and on disk.

use std::collections::BTreeMap;
use std::fmt;

use ownrmm_proto::channel::{PolicyRefusal, PolicySet};
use ownrmm_proto::encoding::{Id, Sha256Hex, b64_decode, b64_encode, hex_encode};
use ownrmm_proto::job::{JobResult, Stream};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{JOURNAL_ENTRIES, OUTPUT_CAP_BYTES, POLICY_BYTES};
use ownrmm_proto::policy::{
    CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument, CompiledWindowsUpdateSettings, DEFENDER_FAMILY,
    EnforcementMode, PolicyValue, SchemaVersion, WINDOWS_UPDATE_FAMILY,
};
use sha2::{Digest, Sha256};

use crate::clock::RandomSource;
use crate::inventory::InventoryStore;
use crate::journal::{JobJournal, MAX_RESULT_RECORD_BYTES};
use crate::os::{KeyCustody, KeySlot, PolicyCacheCustody, Storage, StorageError};
use crate::policy_engine::{DEFAULT_DRIFT_INTERVAL_MS, PolicyStore};

/// Logical path for the atomic verified policy cache file.
pub const POLICY_CACHE_PATH: &str = "policy.cache";
/// Logical path for the atomic unsent-result spool index.
pub const RESULTS_SPOOL_PATH: &str = "results.spool";
/// Logical path for the atomic identity / pending-enrollment metadata file.
pub const IDENTITY_CACHE_PATH: &str = "identity.cache";
/// Logical path for the atomic non-secret RustDesk ID cache (`PR-310`, `PR-312.6`, `Q-265`).
///
/// Preserved across [`AgentStore::local_reset_identity`] (`PR-133`, `Q-55`) so re-enrollment on the same PC
/// does not bypass `Q-243`'s 6-hour per-program launch cap, and erased with the state folder on removal
/// (`PK-21`) and fresh install (`PK-13`).
pub const RUSTDESK_ID_CACHE_PATH: &str = "rustdesk-id.cache";

/// Record kind tag for `policy.cache`.
const KIND_POLICY: &str = "policy";
/// Record kind tag for `results.spool`.
const KIND_RESULTS_SPOOL: &str = "results_spool";
/// Record kind tag for per-job `jobs/<id>/output.spool`.
const KIND_JOB_OUTPUT: &str = "job_output";
/// Record kind tag for `identity.cache`.
const KIND_IDENTITY: &str = "identity";

/// Current on-disk integrity-envelope format version.
const RECORD_FORMAT_VERSION: u64 = 1;

/// Maximum encoded size of `policy.cache` (256 KiB raw policy + base64url + integrity envelope).
const MAX_POLICY_RECORD_BYTES: usize = 1024 * 1024;
/// Maximum encoded size of one job's `output.spool` (256 KiB raw output + chunk framing + envelope).
const MAX_JOB_OUTPUT_RECORD_BYTES: usize = 1024 * 1024;
/// Maximum encoded size of `results.spool` index (up to 4,096 compact `JobResult` summaries).
const MAX_RESULTS_SPOOL_RECORD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum encoded size of `identity.cache`.
const MAX_IDENTITY_RECORD_BYTES: usize = 8 * 1024;

/// Default maximum number of unacknowledged results held in the offline spool.
pub const DEFAULT_SPOOL_MAX_ENTRIES: usize = 256;
/// Default maximum total bytes held in the offline result spool (16 MiB).
pub const DEFAULT_SPOOL_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Minimum serialized byte reservation required for one `JobResult` metadata record (safely above the
/// worst-case canonical JSON size of a zero-output `JobResult`), so the agent rejects new work before it
/// could ever need to discard an unacknowledged result.
pub const MIN_RESULT_RESERVATION_BYTES: usize = 512;

/// Why the unsent-result spool refused an entry without discarding any existing unacknowledged result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoolFullReason {
    /// Adding the entry would exceed [`SpoolLimits::max_entries`].
    MaxEntries,
    /// Adding the entry would exceed [`SpoolLimits::max_bytes`].
    MaxBytes,
}

/// Typed error from [`AgentStore`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// Underlying storage failure (short write, full disk, interrupted replace, sync failure, I/O).
    Storage(StorageError),
    /// Cryptographic random source failed while naming a temporary file or generating a `journal_id`.
    Random,
    /// Record integrity tag did not match its contents (tampering, bit flip, or torn record).
    IntegrityMismatch,
    /// Record domain kind did not match the requested cache file (cross-file substitution).
    KindMismatch,
    /// Record format version is not supported by this build.
    UnsupportedFormat,
    /// Record bytes could not be parsed under strict JSON / field validation.
    Corrupt,
    /// Spool is full; no unacknowledged result was discarded.
    SpoolFull(SpoolFullReason),
    /// Supplied output chunks did not match `JobResult`'s kept byte count or SHA-256.
    OutputMismatch,
    /// Value could not be encoded within strict protocol/cache bounds.
    EncodeFailed,
}

impl StoreError {
    /// Whether this error permanently prevents reading a spooled output or parameter record (`PR-148`,
    /// `F012`, `F606`), as opposed to a transient storage failure (such as a scanner lock or temporary I/O error).
    #[must_use]
    pub const fn is_permanent_output_read_error(&self) -> bool {
        matches!(
            self,
            Self::Storage(StorageError::NotFound | StorageError::TooLarge)
                | Self::Corrupt
                | Self::IntegrityMismatch
                | Self::KindMismatch
                | Self::UnsupportedFormat
                | Self::OutputMismatch
        )
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Storage(err) => err.fmt(f),
            Self::Random => f.write_str("random source failed during store operation"),
            Self::IntegrityMismatch => f.write_str("cache record integrity tag mismatch"),
            Self::KindMismatch => f.write_str("cache record kind mismatch"),
            Self::UnsupportedFormat => f.write_str("unsupported cache record format version"),
            Self::Corrupt => f.write_str("cache record is corrupt or malformed"),
            Self::SpoolFull(SpoolFullReason::MaxEntries) => f.write_str("result spool reached entry limit"),
            Self::SpoolFull(SpoolFullReason::MaxBytes) => f.write_str("result spool reached byte limit"),
            Self::OutputMismatch => f.write_str("spooled output does not match result size or SHA-256"),
            Self::EncodeFailed => f.write_str("failed to encode cache record within bounds"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<StorageError> for StoreError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

/// Bounds enforced on the offline unsent-result spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpoolLimits {
    /// Maximum number of unacknowledged results retained (`1..=JOURNAL_ENTRIES`).
    pub max_entries: usize,
    /// Maximum total bytes of unacknowledged results and their spooled output (`>= 1`).
    pub max_bytes: usize,
}

impl SpoolLimits {
    /// Default limits: 256 entries, 16 MiB total bytes.
    pub const DEFAULT: Self = Self { max_entries: DEFAULT_SPOOL_MAX_ENTRIES, max_bytes: DEFAULT_SPOOL_MAX_BYTES };

    /// Clamps limits into valid non-zero ranges.
    #[must_use]
    pub fn normalized(self) -> Self {
        Self { max_entries: self.max_entries.clamp(1, JOURNAL_ENTRIES), max_bytes: self.max_bytes.max(1) }
    }
}

impl Default for SpoolLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

// ---------------------------------------------------------------------------------------------------------
// Atomic write and integrity-tagged record envelope
// ---------------------------------------------------------------------------------------------------------

fn parent_dir_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomicWriteStage {
    PreReplace,
    PostReplaceSyncDir,
}

pub(crate) fn write_atomic_staged(
    storage: &dyn Storage,
    path: &str,
    bytes: &[u8],
    rng: &dyn RandomSource,
) -> Result<(), (AtomicWriteStage, StoreError)> {
    let dir = parent_dir_of(path);
    storage.ensure_dir(dir).map_err(|e| (AtomicWriteStage::PreReplace, StoreError::Storage(e)))?;

    let mut suffix_bytes = [0u8; 8];
    rng.fill_bytes(&mut suffix_bytes).map_err(|_| (AtomicWriteStage::PreReplace, StoreError::Random))?;
    let temp_path = format!("{path}.tmp.{}", hex_encode(&suffix_bytes));

    let mut handle =
        storage.create_temp(&temp_path).map_err(|e| (AtomicWriteStage::PreReplace, StoreError::Storage(e)))?;
    let mut written = 0usize;
    while written < bytes.len() {
        match handle.write_chunk(&bytes[written..]) {
            Ok(0) => {
                drop(handle);
                let _ = storage.remove_file(&temp_path);
                return Err((
                    AtomicWriteStage::PreReplace,
                    StoreError::Storage(StorageError::ShortWrite { expected: bytes.len(), written }),
                ));
            }
            Ok(n) => {
                let remaining = bytes.len() - written;
                if n > remaining {
                    drop(handle);
                    let _ = storage.remove_file(&temp_path);
                    return Err((
                        AtomicWriteStage::PreReplace,
                        StoreError::Storage(StorageError::ShortWrite { expected: bytes.len(), written }),
                    ));
                }
                written += n;
            }
            Err(err) => {
                drop(handle);
                let _ = storage.remove_file(&temp_path);
                return Err((AtomicWriteStage::PreReplace, StoreError::Storage(err)));
            }
        }
    }

    if let Err(err) = handle.sync_data() {
        drop(handle);
        let _ = storage.remove_file(&temp_path);
        return Err((AtomicWriteStage::PreReplace, StoreError::Storage(err)));
    }
    drop(handle);

    if let Err(err) = storage.replace_file(&temp_path, path) {
        let _ = storage.remove_file(&temp_path);
        return Err((AtomicWriteStage::PreReplace, StoreError::Storage(err)));
    }

    storage.sync_dir(dir).map_err(|e| (AtomicWriteStage::PostReplaceSyncDir, StoreError::Storage(e)))?;
    Ok(())
}

/// Writes `bytes` atomically to `path` via `storage`:
/// 1. ensure parent directory exists,
/// 2. create a unique sibling temporary file `<path>.tmp.<hex16>`,
/// 3. write all bytes in a loop, rejecting any short write,
/// 4. sync the temporary file to durable media (`sync_data`),
/// 5. close the temporary file and atomically replace `path` (`replace_file`),
/// 6. sync the parent directory (`sync_dir`).
///
/// Any failure at steps 1–5 cleans up the temporary file (best effort) and leaves any previously committed
/// file at `path` untouched (`TM-40`, `PR-94`).
///
/// # Errors
///
/// Returns [`StoreError::Storage`] or [`StoreError::Random`].
pub fn write_atomic(storage: &dyn Storage, path: &str, bytes: &[u8], rng: &dyn RandomSource) -> Result<(), StoreError> {
    write_atomic_staged(storage, path, bytes, rng).map_err(|(_, err)| err)
}

/// Removes stale `*.tmp.*` files left behind in `dir` by a prior power cut without touching committed files.
pub fn cleanup_stale_temps(storage: &dyn Storage, dir: &str) -> usize {
    let Ok(entries) = storage.list_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for name in entries {
        if name.contains(".tmp.") {
            let rel = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            if storage.remove_file(&rel).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}

fn compute_record_tag(kind: &str, version: u64, payload: &[u8]) -> Sha256Hex {
    let mut hasher = Sha256::new();
    hasher.update(b"ownrmm.v1.cache\0");
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(version.to_be_bytes());
    hasher.update((payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    Sha256Hex(hasher.finalize().into())
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Seals `payload` inside a canonical, integrity-tagged cache record bound to `kind`.
///
/// # Errors
///
/// Returns [`StoreError::EncodeFailed`] if the sealed record exceeds `max_record_bytes`.
pub fn seal_record(kind: &str, payload: &[u8], max_record_bytes: usize) -> Result<Vec<u8>, StoreError> {
    let tag = compute_record_tag(kind, RECORD_FORMAT_VERSION, payload);
    let mut obj = BTreeMap::new();
    obj.insert("kind".to_owned(), Value::Str(kind.to_owned()));
    obj.insert("payload".to_owned(), Value::Str(b64_encode(payload)));
    obj.insert("tag".to_owned(), Value::Str(tag.to_string()));
    obj.insert("v".to_owned(), Value::Int(i64::try_from(RECORD_FORMAT_VERSION).unwrap_or(1)));
    let bytes = json::to_canonical(&Value::Object(obj));
    if bytes.len() > max_record_bytes {
        return Err(StoreError::EncodeFailed);
    }
    Ok(bytes)
}

/// Verifies the format, domain kind, and SHA-256 integrity tag of a cache record and returns its payload.
///
/// # Errors
///
/// Returns [`StoreError::Corrupt`], [`StoreError::UnsupportedFormat`], [`StoreError::KindMismatch`], or
/// [`StoreError::IntegrityMismatch`].
pub fn open_record(
    expected_kind: &str,
    raw: &[u8],
    max_record_bytes: usize,
    max_payload_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    let value = json::parse(raw, max_record_bytes).map_err(|_| StoreError::Corrupt)?;
    let Value::Object(members) = value else {
        return Err(StoreError::Corrupt);
    };
    if members.len() != 4 {
        return Err(StoreError::Corrupt);
    }
    let version = match members.get("v") {
        Some(Value::Int(v)) if *v >= 1 => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };
    if version != RECORD_FORMAT_VERSION {
        return Err(StoreError::UnsupportedFormat);
    }
    let Some(Value::Str(kind)) = members.get("kind") else {
        return Err(StoreError::Corrupt);
    };
    if kind != expected_kind {
        return Err(StoreError::KindMismatch);
    }
    let Some(Value::Str(payload_b64)) = members.get("payload") else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Str(tag_str)) = members.get("tag") else {
        return Err(StoreError::Corrupt);
    };
    let found_tag = Sha256Hex::parse(tag_str).map_err(|_| StoreError::Corrupt)?;
    let payload = b64_decode(payload_b64, max_payload_bytes).map_err(|_| StoreError::Corrupt)?;
    let expected_tag = compute_record_tag(expected_kind, version, &payload);
    if !ct_eq_32(&expected_tag.0, &found_tag.0) {
        return Err(StoreError::IntegrityMismatch);
    }
    Ok(payload)
}

// ---------------------------------------------------------------------------------------------------------
// Verified Policy (`PR-92` to `PR-96`, `MT-60`, `MT-61`, `TM-19`)
// ---------------------------------------------------------------------------------------------------------

/// Adapter implementing [`PolicyCacheCustody`] over any [`Storage`] backend at [`POLICY_CACHE_PATH`].
///
/// Used on platforms/tests where policy cache protection relies on private storage permissions (`0600` on
/// Unix or [`crate::sim::SimulatedStorage`] in fault-injection tests). Windows production services use
/// `WindowsDpapiKeyCustody` (`CryptProtectData` + `SYSTEM`-only DACL).
#[derive(Debug, Clone, Copy)]
pub struct StoragePolicyCache<'a>(pub &'a dyn Storage);

impl PolicyCacheCustody for StoragePolicyCache<'_> {
    fn load_policy_record(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, StorageError> {
        match self.0.read_file(POLICY_CACHE_PATH, max_bytes) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(StorageError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn store_policy_record(&self, record: &[u8], rng: &dyn RandomSource) -> Result<(), StorageError> {
        write_atomic(self.0, POLICY_CACHE_PATH, record, rng).map_err(|err| match err {
            StoreError::Storage(se) => se,
            _ => StorageError::Io(std::io::ErrorKind::Other),
        })
    }

    fn erase_policy_record(&self) -> Result<(), StorageError> {
        match self.0.remove_file(POLICY_CACHE_PATH) {
            Ok(()) | Err(StorageError::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// A compiled policy document that has passed SHA-256, strict canonical JSON, device binding, provenance, and
/// schema major verification (`PR-92`, `PR-93`, `PR-168`, `PR-171`, `MT-60`, `MT-61`, `TM-19`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPolicy {
    /// Server-assigned per-device policy version counter (outside the hashed bytes, `MT-62`).
    pub version: u64,
    /// Verified SHA-256 of `document`.
    pub sha256: Sha256Hex,
    /// Target device identifier named inside the compiled document (`MT-61`, `PR-93`).
    pub device_id: Id,
    /// Family schema versions `(major, minor)` parsed from `families` (`PR-168`, `MT-61`).
    pub schemas: BTreeMap<String, (u16, u16)>,
    /// Exact verified canonical document bytes (`<= POLICY_BYTES`).
    pub document: Vec<u8>,
    /// Decoded compiled policy document (`PR-168`, `PR-171`).
    pub compiled: CompiledPolicyDocument,
}

impl VerifiedPolicy {
    /// Returns the compiled Defender policy `(schema_version, settings)` if present in this document.
    #[must_use]
    pub fn defender_policy(&self) -> Option<(SchemaVersion, &CompiledDefenderSettings)> {
        self.compiled.families.get(DEFENDER_FAMILY).and_then(CompiledFamily::as_defender)
    }

    /// What this document says about Windows updates, if it has that family (`PR-194`).
    #[must_use]
    pub fn windows_update(&self) -> Option<&CompiledWindowsUpdateSettings> {
        let family = self.compiled.families.get(WINDOWS_UPDATE_FAMILY)?;
        family.as_windows_update().map(|(_, settings)| settings)
    }

    /// Returns the Defender drift interval in milliseconds from `drift_interval_minutes` (`15..=60` min,
    /// `DF-50`), falling back to 30 minutes if an unknown minor-schema value is present.
    #[must_use]
    pub fn defender_drift_interval_ms(&self) -> Option<u64> {
        let (_, settings) = self.defender_policy()?;
        let minutes = settings.drift_interval_minutes.value.as_known().copied();
        Some(minutes.map_or(DEFAULT_DRIFT_INTERVAL_MS, |m| m.saturating_mul(60_000)))
    }

    /// Returns `true` when this compiled policy contains a Defender family in explicit observation-only mode
    /// (`enforcement_mode != enforce`, `DF-64`, `P6.4`).
    #[must_use]
    pub fn is_defender_observation_only(&self) -> bool {
        self.defender_policy().is_some_and(|(_, settings)| {
            !matches!(settings.enforcement_mode.value, PolicyValue::Known(EnforcementMode::Enforce))
        })
    }
}

/// Validates a `policy.set` frame against `PR-92`, `PR-93`, `PR-168`, `PR-171`, `MT-60`, and `MT-61`.
///
/// Checks in exact `PR-171` order:
/// 1. `document.len() <= min(max_policy_bytes, POLICY_BYTES)` (`Invalid`), then `sha256` equals
///    `Sha256Hex::of(&document)` (`HashMismatch`),
/// 2. strict canonical JSON + `format_version == 1` envelope across all families (`Invalid` or
///    `UnsupportedSchema` if `format_version > 1`),
/// 3. every family is supported by `supported_schemas` at a major version `>= family_major`
///    (`UnsupportedSchema`; newer minor versions are accepted per `MT-61` / `PR-93`),
/// 4. family-specific settings and inner provenance validation (`Invalid`).
///
/// # Errors
///
/// Returns [`PolicyRefusal`] explaining why the policy was rejected.
pub fn validate_policy_set(
    policy_set: &PolicySet,
    expected_device_id: Option<&Id>,
    supported_schemas: &BTreeMap<String, u16>,
    max_policy_bytes: usize,
) -> Result<VerifiedPolicy, PolicyRefusal> {
    let cap = max_policy_bytes.min(POLICY_BYTES);
    if policy_set.document.0.len() > cap {
        return Err(PolicyRefusal::Invalid);
    }

    let resolved_device_id = if let Some(dev_id) = expected_device_id {
        dev_id.clone()
    } else {
        if !policy_set.hash_matches() {
            return Err(PolicyRefusal::HashMismatch);
        }
        let Ok(Value::Object(root)) = json::parse(&policy_set.document.0, cap) else {
            return Err(PolicyRefusal::Invalid);
        };
        let Some(Value::Str(dev_str)) = root.get("device_id") else {
            return Err(PolicyRefusal::Invalid);
        };
        Id::parse(dev_str).map_err(|_| PolicyRefusal::Invalid)?
    };

    let compiled = CompiledPolicyDocument::decode_canonical_bytes(
        &policy_set.document.0,
        &policy_set.sha256,
        &resolved_device_id,
        supported_schemas,
    )?;

    let mut schemas = BTreeMap::new();
    for (family_name, family) in &compiled.families {
        let ver = family.schema_version();
        schemas.insert(family_name.clone(), (ver.major, ver.minor));
    }

    Ok(VerifiedPolicy {
        version: policy_set.version,
        sha256: policy_set.sha256,
        device_id: compiled.device_id.clone(),
        schemas,
        document: policy_set.document.0.clone(),
        compiled,
    })
}

fn encode_cached_policy(policy: &VerifiedPolicy) -> Result<Vec<u8>, StoreError> {
    let mut obj = BTreeMap::new();
    obj.insert("device_id".to_owned(), Value::Str(policy.device_id.to_string()));
    obj.insert("document".to_owned(), Value::Str(b64_encode(&policy.document)));
    obj.insert("sha256".to_owned(), Value::Str(policy.sha256.to_string()));
    let version = i64::try_from(policy.version).map_err(|_| StoreError::EncodeFailed)?;
    obj.insert("version".to_owned(), Value::Int(version));
    let inner = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_POLICY, &inner, MAX_POLICY_RECORD_BYTES)
}

fn decode_cached_policy(
    raw: &[u8],
    expected_device_id: Option<&Id>,
    supported_schemas: &BTreeMap<String, u16>,
) -> Result<VerifiedPolicy, StoreError> {
    let inner = open_record(KIND_POLICY, raw, MAX_POLICY_RECORD_BYTES, MAX_POLICY_RECORD_BYTES)?;
    let value = json::parse(&inner, MAX_POLICY_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?;
    let Value::Object(members) = value else {
        return Err(StoreError::Corrupt);
    };
    let version = match members.get("version") {
        Some(Value::Int(v)) if *v >= 0 => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };
    let Some(Value::Str(sha_str)) = members.get("sha256") else {
        return Err(StoreError::Corrupt);
    };
    let sha256 = Sha256Hex::parse(sha_str).map_err(|_| StoreError::Corrupt)?;
    let Some(Value::Str(doc_b64)) = members.get("document") else {
        return Err(StoreError::Corrupt);
    };
    let document = b64_decode(doc_b64, POLICY_BYTES).map_err(|_| StoreError::Corrupt)?;
    let Some(Value::Str(stored_dev)) = members.get("device_id") else {
        return Err(StoreError::Corrupt);
    };
    let stored_device_id = Id::parse(stored_dev).map_err(|_| StoreError::Corrupt)?;

    let policy_set = PolicySet { version, sha256, document: ownrmm_proto::encoding::Bytes(document), statement: None };
    let verified = validate_policy_set(&policy_set, expected_device_id, supported_schemas, POLICY_BYTES)
        .map_err(|_| StoreError::Corrupt)?;
    if verified.device_id != stored_device_id {
        return Err(StoreError::Corrupt);
    }
    Ok(verified)
}

// ---------------------------------------------------------------------------------------------------------
// Identity and Journal Metadata (`PR-40`, `PR-41`, `PR-133`, `PR-137`)
// ---------------------------------------------------------------------------------------------------------

/// A pending enrollment attempt saved before sending `POST /v1/agent/enroll` (`PR-133`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAttempt {
    /// SHA-256 of the enrollment token (never the raw token).
    pub token_sha256: Sha256Hex,
    /// Public half of the pending key stored in `KeySlot::Pending`.
    pub public_key: [u8; 32],
}

/// Persistent non-secret identity state (`PR-40`, `PR-41`, `PR-133`).
///
/// Private key seeds live exclusively in [`crate::os::KeyCustody`] and never in this file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityState {
    /// No device identity and no in-flight enrollment attempt.
    Unenrolled,
    /// A pending first-time enrollment attempt saved before `POST /v1/agent/enroll` (`PR-133`).
    PendingEnrollment(PendingAttempt),
    /// Enrolled device identity (`PR-40`).
    Enrolled {
        /// Server-assigned device identifier.
        device_id: Id,
        /// Public half of the active key stored in `KeySlot::Active`.
        public_key: [u8; 32],
        /// Whether the server reported `4403` revoked (`PR-112`, `PR-41`).
        revoked: bool,
        /// Optional in-flight re-enrollment attempt while `revoked == true` (`PR-41`, `PR-133`), so a `403`
        /// refusal of a replacement token preserves the revoked record for `PR-112` hourly checks.
        pending_reenroll: Option<PendingAttempt>,
    },
}

impl IdentityState {
    /// Active `device_id`, if enrolled.
    #[must_use]
    pub fn device_id(&self) -> Option<&Id> {
        match self {
            Self::Enrolled { device_id, .. } => Some(device_id),
            Self::Unenrolled | Self::PendingEnrollment(_) => None,
        }
    }

    /// Pending enrollment attempt, if any (either first-time or re-enrollment after revocation).
    #[must_use]
    pub const fn pending_attempt(&self) -> Option<&PendingAttempt> {
        match self {
            Self::PendingEnrollment(attempt) => Some(attempt),
            Self::Enrolled { pending_reenroll, .. } => pending_reenroll.as_ref(),
            Self::Unenrolled => None,
        }
    }

    /// Whether the device is enrolled and has not been told it is revoked (`PR-133`).
    #[must_use]
    pub const fn is_active_enrolled(&self) -> bool {
        matches!(self, Self::Enrolled { revoked: false, .. })
    }
}

fn encode_identity_state(state: &IdentityState) -> Result<Vec<u8>, StoreError> {
    let mut obj = BTreeMap::new();
    match state {
        IdentityState::Unenrolled => {
            obj.insert("state".to_owned(), Value::Str("unenrolled".to_owned()));
        }
        IdentityState::PendingEnrollment(attempt) => {
            obj.insert("public_key".to_owned(), Value::Str(b64_encode(&attempt.public_key)));
            obj.insert("state".to_owned(), Value::Str("pending".to_owned()));
            obj.insert("token_sha256".to_owned(), Value::Str(attempt.token_sha256.to_string()));
        }
        IdentityState::Enrolled { device_id, public_key, revoked, pending_reenroll } => {
            obj.insert("device_id".to_owned(), Value::Str(device_id.to_string()));
            obj.insert("public_key".to_owned(), Value::Str(b64_encode(public_key)));
            obj.insert("revoked".to_owned(), Value::Bool(*revoked));
            obj.insert("state".to_owned(), Value::Str("enrolled".to_owned()));
            if let Some(attempt) = pending_reenroll {
                let mut p = BTreeMap::new();
                p.insert("public_key".to_owned(), Value::Str(b64_encode(&attempt.public_key)));
                p.insert("token_sha256".to_owned(), Value::Str(attempt.token_sha256.to_string()));
                obj.insert("pending_reenroll".to_owned(), Value::Object(p));
            }
        }
    }
    let inner = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_IDENTITY, &inner, MAX_IDENTITY_RECORD_BYTES)
}

fn decode_pending_fields(members: &BTreeMap<String, Value>) -> Result<PendingAttempt, StoreError> {
    let Some(Value::Str(tok_hex)) = members.get("token_sha256") else {
        return Err(StoreError::Corrupt);
    };
    let token_sha256 = Sha256Hex::parse(tok_hex).map_err(|_| StoreError::Corrupt)?;
    let Some(Value::Str(pk_b64)) = members.get("public_key") else {
        return Err(StoreError::Corrupt);
    };
    let pk_vec = b64_decode(pk_b64, 32).map_err(|_| StoreError::Corrupt)?;
    let public_key: [u8; 32] = pk_vec.try_into().map_err(|_| StoreError::Corrupt)?;
    Ok(PendingAttempt { token_sha256, public_key })
}

/// Reads the identity on the disk without opening the store. A record that is missing or damaged counts as none, as it
/// does when the store is opened.
///
/// # Errors
///
/// The [`StorageError`] if the record is there and cannot be read.
pub fn read_identity_state(storage: &dyn Storage) -> Result<IdentityState, StorageError> {
    match storage.read_file(IDENTITY_CACHE_PATH, MAX_IDENTITY_RECORD_BYTES) {
        Ok(raw) => Ok(decode_identity_state(&raw).unwrap_or(IdentityState::Unenrolled)),
        Err(StorageError::NotFound | StorageError::TooLarge) => Ok(IdentityState::Unenrolled),
        Err(err) => Err(err),
    }
}

/// Reads the identity on disk strictly without collapsing corrupt or oversized records (`F589`, `PK-19`).
///
/// Returns `Ok(None)` only when `identity.cache` is absent (`StorageError::NotFound`), `Ok(Some(state))` on a valid
/// sealed record, and `Err(StoreError)` when the record is corrupt, oversized, or unreadable.
///
/// # Errors
///
/// [`StoreError::Corrupt`] if the file fails seal or JSON decoding, or [`StoreError::Storage`] on read/size failure.
pub fn read_identity_state_strict(storage: &dyn Storage) -> Result<Option<IdentityState>, StoreError> {
    match storage.read_file(IDENTITY_CACHE_PATH, MAX_IDENTITY_RECORD_BYTES) {
        Ok(raw) => decode_identity_state(&raw).map(Some),
        Err(StorageError::NotFound) => Ok(None),
        Err(err) => Err(StoreError::Storage(err)),
    }
}

fn decode_identity_state(raw: &[u8]) -> Result<IdentityState, StoreError> {
    let inner = open_record(KIND_IDENTITY, raw, MAX_IDENTITY_RECORD_BYTES, MAX_IDENTITY_RECORD_BYTES)?;
    let Value::Object(members) = json::parse(&inner, MAX_IDENTITY_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Str(state)) = members.get("state") else {
        return Err(StoreError::Corrupt);
    };
    match state.as_str() {
        "unenrolled" => Ok(IdentityState::Unenrolled),
        "pending" => Ok(IdentityState::PendingEnrollment(decode_pending_fields(&members)?)),
        "enrolled" => {
            let Some(Value::Str(id_str)) = members.get("device_id") else {
                return Err(StoreError::Corrupt);
            };
            let device_id = Id::parse(id_str).map_err(|_| StoreError::Corrupt)?;
            let Some(Value::Str(pk_b64)) = members.get("public_key") else {
                return Err(StoreError::Corrupt);
            };
            let pk_vec = b64_decode(pk_b64, 32).map_err(|_| StoreError::Corrupt)?;
            let public_key: [u8; 32] = pk_vec.try_into().map_err(|_| StoreError::Corrupt)?;
            let Some(Value::Bool(revoked)) = members.get("revoked") else {
                return Err(StoreError::Corrupt);
            };
            let pending_reenroll = match members.get("pending_reenroll") {
                None => None,
                Some(Value::Object(p)) if *revoked => Some(decode_pending_fields(p)?),
                Some(_) => return Err(StoreError::Corrupt),
            };
            Ok(IdentityState::Enrolled { device_id, public_key, revoked: *revoked, pending_reenroll })
        }
        _ => Err(StoreError::Corrupt),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Unsent Results Spool (`PR-80`, `PR-85`, `PR-89`, `PR-129`, `P1.5c`)
// ---------------------------------------------------------------------------------------------------------

/// One ordered piece of captured job output stored in the offline spool (`PR-85`, `PR-86`).
#[derive(Clone, PartialEq, Eq)]
pub struct SpooledOutputChunk {
    /// Standard output or standard error.
    pub stream: Stream,
    /// Raw captured output bytes.
    pub data: Vec<u8>,
}

impl fmt::Debug for SpooledOutputChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpooledOutputChunk").field("stream", &self.stream).field("bytes", &self.data.len()).finish()
    }
}

/// One unacknowledged job result held in the offline spool until `job.result_ack` (`PR-80`, `PR-85`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpooledResult {
    /// Final `job.result` frame payload.
    pub result: JobResult,
    /// Monotonically increasing insertion sequence for deterministic FIFO flushing.
    pub recorded_seq: u64,
    /// Total bytes accounted against [`SpoolLimits::max_bytes`] (serialized result metadata + output bytes).
    pub accounted_bytes: usize,
    /// Whether an accompanying `jobs/<job_id>/output.spool` file holds kept output chunks.
    pub has_output_file: bool,
}

fn job_output_spool_path(job_id: &Id) -> String {
    format!("jobs/{job_id}/output.spool")
}

fn verify_output_matches_result(result: &JobResult, chunks: &[SpooledOutputChunk]) -> Result<usize, StoreError> {
    let mut total_bytes = 0usize;
    let mut hasher = Sha256::new();
    for chunk in chunks {
        if chunk.data.is_empty() {
            return Err(StoreError::OutputMismatch);
        }
        total_bytes = total_bytes.checked_add(chunk.data.len()).ok_or(StoreError::OutputMismatch)?;
        if total_bytes as u64 > OUTPUT_CAP_BYTES {
            return Err(StoreError::OutputMismatch);
        }
        hasher.update(&chunk.data);
    }
    if total_bytes as u64 != result.output_kept_bytes {
        return Err(StoreError::OutputMismatch);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if Sha256Hex(digest) != result.output_sha256 {
        return Err(StoreError::OutputMismatch);
    }
    Ok(total_bytes)
}

fn coalesce_output_chunks(chunks: &[SpooledOutputChunk]) -> Vec<SpooledOutputChunk> {
    let mut merged: Vec<SpooledOutputChunk> = Vec::new();
    for chunk in chunks {
        if let Some(last) = merged.last_mut()
            && last.stream == chunk.stream
        {
            last.data.extend_from_slice(&chunk.data);
        } else {
            merged.push(chunk.clone());
        }
    }
    merged
}

/// Magic prefix identifying compact binary `KIND_JOB_OUTPUT` payloads (`F607`).
/// Legacy v1 payloads are canonical JSON objects starting with `{`, so this prefix is unambiguous.
const JOB_OUTPUT_BIN_MAGIC: &[u8; 6] = b"ORJO2\0";

fn encode_job_output_spool(
    job_id: &Id,
    chunks: &[SpooledOutputChunk],
    total_output_bytes: Option<u64>,
) -> Result<Vec<u8>, StoreError> {
    let coalesced = coalesce_output_chunks(chunks);
    let non_empty: Vec<&SpooledOutputChunk> = coalesced.iter().filter(|c| !c.data.is_empty()).collect();
    let count = u32::try_from(non_empty.len()).map_err(|_| StoreError::EncodeFailed)?;
    let data_bytes: usize = non_empty.iter().fold(0usize, |acc, c| acc.saturating_add(c.data.len()));
    let mut inner =
        Vec::with_capacity(35usize.saturating_add(non_empty.len().saturating_mul(5)).saturating_add(data_bytes));
    inner.extend_from_slice(JOB_OUTPUT_BIN_MAGIC);
    inner.extend_from_slice(&job_id.to_bytes());
    if let Some(total) = total_output_bytes {
        inner.push(1);
        inner.extend_from_slice(&total.to_be_bytes());
    } else {
        inner.push(0);
    }
    inner.extend_from_slice(&count.to_be_bytes());
    for chunk in non_empty {
        let stream_bit: u8 = match chunk.stream {
            Stream::Stdout => 0x00,
            Stream::Stderr => 0x80,
        };
        if chunk.data.len() <= 127 {
            #[expect(clippy::cast_possible_truncation, reason = "chunk.data.len() <= 127 fits in 7 bits")]
            let tag = stream_bit | (chunk.data.len() as u8);
            inner.push(tag);
        } else {
            let len32 = u32::try_from(chunk.data.len()).map_err(|_| StoreError::EncodeFailed)?;
            inner.push(stream_bit);
            inner.extend_from_slice(&len32.to_be_bytes());
        }
        inner.extend_from_slice(&chunk.data);
    }
    seal_record(KIND_JOB_OUTPUT, &inner, MAX_JOB_OUTPUT_RECORD_BYTES)
}

fn decode_job_output_binary(expected_job_id: &Id, inner: &[u8]) -> Result<(Vec<SpooledOutputChunk>, u64), StoreError> {
    let cap = usize::try_from(OUTPUT_CAP_BYTES).unwrap_or(262_144);
    let mut pos = JOB_OUTPUT_BIN_MAGIC.len();
    let id_slice = inner.get(pos..pos + 16).ok_or(StoreError::Corrupt)?;
    pos += 16;
    if id_slice != expected_job_id.to_bytes() {
        return Err(StoreError::Corrupt);
    }
    let flags = *inner.get(pos).ok_or(StoreError::Corrupt)?;
    pos += 1;
    let stored_total = match flags {
        0 => None,
        1 => {
            let bytes: [u8; 8] =
                inner.get(pos..pos + 8).ok_or(StoreError::Corrupt)?.try_into().map_err(|_| StoreError::Corrupt)?;
            pos += 8;
            Some(u64::from_be_bytes(bytes))
        }
        _ => return Err(StoreError::Corrupt),
    };
    let count_bytes: [u8; 4] =
        inner.get(pos..pos + 4).ok_or(StoreError::Corrupt)?.try_into().map_err(|_| StoreError::Corrupt)?;
    pos += 4;
    let count = usize::try_from(u32::from_be_bytes(count_bytes)).map_err(|_| StoreError::Corrupt)?;
    if count > cap {
        return Err(StoreError::Corrupt);
    }
    let mut chunks = Vec::with_capacity(count.min(4_096));
    let mut total = 0usize;
    for _ in 0..count {
        let tag = *inner.get(pos).ok_or(StoreError::Corrupt)?;
        pos += 1;
        let stream = if (tag & 0x80) == 0 { Stream::Stdout } else { Stream::Stderr };
        let len7 = usize::from(tag & 0x7f);
        let chunk_len = if len7 != 0 {
            len7
        } else {
            let len_bytes: [u8; 4] =
                inner.get(pos..pos + 4).ok_or(StoreError::Corrupt)?.try_into().map_err(|_| StoreError::Corrupt)?;
            pos += 4;
            let len = usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| StoreError::Corrupt)?;
            if len == 0 {
                return Err(StoreError::Corrupt);
            }
            len
        };
        total = total.checked_add(chunk_len).ok_or(StoreError::Corrupt)?;
        if total > cap {
            return Err(StoreError::Corrupt);
        }
        let end = pos.checked_add(chunk_len).ok_or(StoreError::Corrupt)?;
        let data = inner.get(pos..end).ok_or(StoreError::Corrupt)?.to_vec();
        pos = end;
        chunks.push(SpooledOutputChunk { stream, data });
    }
    if pos != inner.len() {
        return Err(StoreError::Corrupt);
    }
    let kept_u64 = total as u64;
    let total_bytes = stored_total.map_or(kept_u64, |v| v.max(kept_u64));
    Ok((chunks, total_bytes))
}

fn decode_job_output_spool_with_total(
    expected_job_id: &Id,
    raw: &[u8],
) -> Result<(Vec<SpooledOutputChunk>, u64), StoreError> {
    let inner = open_record(KIND_JOB_OUTPUT, raw, MAX_JOB_OUTPUT_RECORD_BYTES, MAX_JOB_OUTPUT_RECORD_BYTES)?;
    if inner.starts_with(JOB_OUTPUT_BIN_MAGIC) {
        return decode_job_output_binary(expected_job_id, &inner);
    }
    let Value::Object(members) = json::parse(&inner, MAX_JOB_OUTPUT_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let Some(Value::Str(id_str)) = members.get("job_id") else {
        return Err(StoreError::Corrupt);
    };
    let id = Id::parse(id_str).map_err(|_| StoreError::Corrupt)?;
    if &id != expected_job_id {
        return Err(StoreError::Corrupt);
    }
    let Some(Value::Array(items)) = members.get("chunks") else {
        return Err(StoreError::Corrupt);
    };
    let mut chunks = Vec::with_capacity(items.len());
    let mut total = 0usize;
    for item in items {
        let Value::Object(c) = item else {
            return Err(StoreError::Corrupt);
        };
        let stream = match c.get("stream") {
            Some(Value::Str(s)) if s == "stdout" => Stream::Stdout,
            Some(Value::Str(s)) if s == "stderr" => Stream::Stderr,
            _ => return Err(StoreError::Corrupt),
        };
        let Some(Value::Str(data_b64)) = c.get("data") else {
            return Err(StoreError::Corrupt);
        };
        let cap = usize::try_from(OUTPUT_CAP_BYTES).unwrap_or(262_144);
        let data = b64_decode(data_b64, cap).map_err(|_| StoreError::Corrupt)?;
        total = total.checked_add(data.len()).ok_or(StoreError::Corrupt)?;
        if total > cap {
            return Err(StoreError::Corrupt);
        }
        chunks.push(SpooledOutputChunk { stream, data });
    }
    let kept_u64 = total as u64;
    let total_bytes = match members.get("total_bytes") {
        None => kept_u64,
        Some(Value::Int(v)) if *v >= 0 => v.unsigned_abs().max(kept_u64),
        Some(_) => return Err(StoreError::Corrupt),
    };
    Ok((chunks, total_bytes))
}

fn decode_job_output_spool(expected_job_id: &Id, raw: &[u8]) -> Result<Vec<SpooledOutputChunk>, StoreError> {
    decode_job_output_spool_with_total(expected_job_id, raw).map(|(chunks, _)| chunks)
}

/// Durably persists live captured output chunks for a running job to `jobs/<job_id>/output.spool` (`PR-85`)
/// so output survives an agent crash or machine reboot before the job finishes.
///
/// # Errors
///
/// Returns [`StoreError`] if encoding or atomic persistence fails.
pub(crate) fn write_live_output_spool(
    storage: &dyn Storage,
    job_id: &Id,
    chunks: &[SpooledOutputChunk],
    total_output_bytes: u64,
    rng: &dyn RandomSource,
) -> Result<(), StoreError> {
    let encoded = encode_job_output_spool(job_id, chunks, Some(total_output_bytes))?;
    write_atomic(storage, &job_output_spool_path(job_id), &encoded, rng)
}

/// Reads and verifies `jobs/<job_id>/output.spool` directly (used during `PR-78` startup recovery of
/// interrupted jobs).
///
/// # Errors
///
/// Returns [`StoreError`] if the file does not exist or fails integrity checks.
pub(crate) fn read_raw_output_spool(
    storage: &dyn Storage,
    job_id: &Id,
) -> Result<(Vec<SpooledOutputChunk>, u64), StoreError> {
    let raw = storage.read_file(&job_output_spool_path(job_id), MAX_JOB_OUTPUT_RECORD_BYTES)?;
    decode_job_output_spool_with_total(job_id, &raw)
}

fn encode_results_spool(next_seq: u64, entries: &BTreeMap<Id, SpooledResult>) -> Result<Vec<u8>, StoreError> {
    let mut arr = Vec::with_capacity(entries.len());
    for entry in entries.values() {
        let res_bytes = json::encode(&entry.result, MAX_RESULT_RECORD_BYTES).map_err(|_| StoreError::EncodeFailed)?;
        let res_val = json::parse(&res_bytes, MAX_RESULT_RECORD_BYTES).map_err(|_| StoreError::EncodeFailed)?;
        let mut item = BTreeMap::new();
        item.insert(
            "accounted_bytes".to_owned(),
            Value::Int(i64::try_from(entry.accounted_bytes).map_err(|_| StoreError::EncodeFailed)?),
        );
        item.insert("has_output_file".to_owned(), Value::Bool(entry.has_output_file));
        item.insert(
            "recorded_seq".to_owned(),
            Value::Int(i64::try_from(entry.recorded_seq).map_err(|_| StoreError::EncodeFailed)?),
        );
        item.insert("result".to_owned(), res_val);
        arr.push(Value::Object(item));
    }
    let mut obj = BTreeMap::new();
    obj.insert("entries".to_owned(), Value::Array(arr));
    obj.insert("next_seq".to_owned(), Value::Int(i64::try_from(next_seq).map_err(|_| StoreError::EncodeFailed)?));
    let inner = json::to_canonical(&Value::Object(obj));
    seal_record(KIND_RESULTS_SPOOL, &inner, MAX_RESULTS_SPOOL_RECORD_BYTES)
}

fn decode_results_spool(raw: &[u8]) -> Result<(u64, BTreeMap<Id, SpooledResult>), StoreError> {
    let inner = open_record(KIND_RESULTS_SPOOL, raw, MAX_RESULTS_SPOOL_RECORD_BYTES, MAX_RESULTS_SPOOL_RECORD_BYTES)?;
    let Value::Object(mut members) =
        json::parse(&inner, MAX_RESULTS_SPOOL_RECORD_BYTES).map_err(|_| StoreError::Corrupt)?
    else {
        return Err(StoreError::Corrupt);
    };
    let next_seq = match members.remove("next_seq") {
        Some(Value::Int(v)) if v >= 1 => v.unsigned_abs(),
        _ => return Err(StoreError::Corrupt),
    };
    let Some(Value::Array(items)) = members.remove("entries") else {
        return Err(StoreError::Corrupt);
    };
    if items.len() > JOURNAL_ENTRIES {
        return Err(StoreError::Corrupt);
    }
    let mut map = BTreeMap::new();
    for item in items {
        let Value::Object(mut c) = item else {
            return Err(StoreError::Corrupt);
        };
        let recorded_seq = match c.remove("recorded_seq") {
            Some(Value::Int(v)) if v >= 1 => v.unsigned_abs(),
            _ => return Err(StoreError::Corrupt),
        };
        let accounted_bytes = match c.remove("accounted_bytes") {
            Some(Value::Int(v)) if v >= 1 => usize::try_from(v).map_err(|_| StoreError::Corrupt)?,
            _ => return Err(StoreError::Corrupt),
        };
        let Some(Value::Bool(has_output_file)) = c.remove("has_output_file") else {
            return Err(StoreError::Corrupt);
        };
        let Some(res_val) = c.remove("result") else {
            return Err(StoreError::Corrupt);
        };
        let result: JobResult = json::from_value(res_val).map_err(|_| StoreError::Corrupt)?;
        if !result.state.is_final()
            || result.exit_code.is_some_and(|code| !(-2_147_483_648..=4_294_967_295).contains(&code))
            || result.output_kept_bytes > result.output_bytes
            || result.output_kept_bytes > OUTPUT_CAP_BYTES
        {
            return Err(StoreError::Corrupt);
        }
        let job_id = result.job_id.clone();
        if map.contains_key(&job_id) {
            return Err(StoreError::Corrupt);
        }
        map.insert(job_id, SpooledResult { result, recorded_seq, accounted_bytes, has_output_file });
    }
    Ok((next_seq, map))
}

/// Diagnostic summary returned when opening [`AgentStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreLoadReport {
    /// Number of stale `*.tmp.*` files cleaned up from interrupted atomic writes.
    pub stale_temps_removed: usize,
    /// Whether `policy.cache` existed but failed integrity or policy validation (not loaded).
    pub policy_corrupt: bool,
    /// Whether `results.spool` existed but failed integrity or validation (not loaded).
    pub spool_corrupt: bool,
    /// Whether `identity.cache` existed but failed integrity or validation (not loaded).
    pub identity_corrupt: bool,
    /// Whether `journal.cache` was missing or corrupt and a fresh random `journal_id` was generated (`PR-137`).
    pub journal_id_regenerated: bool,
    /// Whether `journal.cache` existed on disk but failed integrity or structural validation (`PR-137`).
    pub journal_corrupt: bool,
    /// Whether `inventory.cache` existed on disk but failed integrity or structural validation (`P1.6f`).
    pub inventory_corrupt: bool,
    /// Whether `defender_state.cache` existed on disk but failed integrity or structural validation (`DF-55`).
    pub defender_state_corrupt: bool,
    /// Whether `policy_reports.spool` existed on disk but failed integrity or structural validation (`DF-55`).
    pub policy_reports_corrupt: bool,
}

/// Durable offline cache for verified policy, `DF-55` Defender enforcement state and report spool,
/// unacknowledged job results, identity state, job journal, and inventory sync state.
#[derive(Debug)]
pub struct AgentStore {
    identity: IdentityState,
    journal: JobJournal,
    policy: Option<VerifiedPolicy>,
    policy_store: PolicyStore,
    inventory: InventoryStore,
    spool_limits: SpoolLimits,
    spool_next_seq: u64,
    spool_entries: BTreeMap<Id, SpooledResult>,
    spool_total_bytes: usize,
}

impl AgentStore {
    /// Opens the durable cache from `storage`, cleaning up stale temporary files and verifying every record's
    /// integrity tag.
    ///
    /// A corrupt `results.spool` never prevents loading a valid `policy.cache` (`TM-19`), and a corrupt
    /// `policy.cache` is never enforced (`PR-93`, `TM-52`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Random`] if generating a fresh `journal_id` fails.
    pub fn open(
        storage: &dyn Storage,
        supported_schemas: &BTreeMap<String, u16>,
        spool_limits: SpoolLimits,
        rng: &dyn RandomSource,
    ) -> Result<(Self, StoreLoadReport), StoreError> {
        let fallback = StoragePolicyCache(storage);
        Self::open_with_policy_cache(storage, &fallback, supported_schemas, spool_limits, rng)
    }

    /// Opens the durable cache from `storage` and protected `policy_cache`, cleaning up stale temporary files
    /// and verifying every record's integrity tag (`DF-55`, `PR-108`, `TM-19`, `TM-52`).
    ///
    /// A corrupt `results.spool`, `defender_state.cache`, or `policy_reports.spool` never prevents loading a
    /// valid cached policy, and a corrupt cached policy is discarded and never enforced.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Random`] if generating a fresh `journal_id` fails.
    pub fn open_with_policy_cache(
        storage: &dyn Storage,
        policy_cache: &dyn PolicyCacheCustody,
        supported_schemas: &BTreeMap<String, u16>,
        spool_limits: SpoolLimits,
        rng: &dyn RandomSource,
    ) -> Result<(Self, StoreLoadReport), StoreError> {
        let spool_limits = spool_limits.normalized();
        let mut stale_temps = cleanup_stale_temps(storage, "");
        if let Ok(job_dirs) = storage.list_dir("jobs") {
            for job_dir in job_dirs {
                let rel = format!("jobs/{job_dir}");
                stale_temps = stale_temps.saturating_add(cleanup_stale_temps(storage, &rel));
            }
        }
        let mut report = StoreLoadReport { stale_temps_removed: stale_temps, ..StoreLoadReport::default() };

        // 1. Identity metadata (loaded first so policy.cache can be checked against device_id).
        let identity = match storage.read_file(IDENTITY_CACHE_PATH, MAX_IDENTITY_RECORD_BYTES) {
            Ok(raw) => match decode_identity_state(&raw) {
                Ok(state) => state,
                Err(_) => {
                    report.identity_corrupt = true;
                    IdentityState::Unenrolled
                }
            },
            Err(StorageError::NotFound) => IdentityState::Unenrolled,
            Err(_) => {
                report.identity_corrupt = true;
                IdentityState::Unenrolled
            }
        };

        // 2. Durable job journal (`PR-73`, `PR-137`: unreadable journal generates a brand-new random journal_id).
        let (journal, journal_report) = JobJournal::open(storage, rng)?;
        report.journal_id_regenerated = journal_report.regenerated;
        report.journal_corrupt = journal_report.corrupt;

        // 3. Verified protected policy cache (`PR-93`, `PR-108`, `DF-55`, `TM-19`, `TM-52`).
        let policy = match policy_cache.load_policy_record(MAX_POLICY_RECORD_BYTES) {
            Ok(Some(raw)) => match decode_cached_policy(&raw, identity.device_id(), supported_schemas) {
                Ok(verified) => Some(verified),
                Err(_) => {
                    report.policy_corrupt = true;
                    None
                }
            },
            Ok(None) => None,
            Err(_) => {
                report.policy_corrupt = true;
                None
            }
        };

        // 4. Unsent results spool (`PR-80`, `PR-85`).
        let (spool_next_seq, spool_entries, spool_total_bytes) =
            match storage.read_file(RESULTS_SPOOL_PATH, MAX_RESULTS_SPOOL_RECORD_BYTES) {
                Ok(raw) => match decode_results_spool(&raw) {
                    Ok((next_seq, map)) => {
                        let total: usize = map.values().fold(0usize, |acc, e| acc.saturating_add(e.accounted_bytes));
                        (next_seq, map, total)
                    }
                    Err(_) => {
                        report.spool_corrupt = true;
                        (1, BTreeMap::new(), 0)
                    }
                },
                Err(StorageError::NotFound) => (1, BTreeMap::new(), 0),
                Err(_) => {
                    report.spool_corrupt = true;
                    (1, BTreeMap::new(), 0)
                }
            };

        // 5. Inventory sync state (`IN-9`, `P1.6f`).
        let (inventory, inventory_corrupt, inv_stale_temps) = InventoryStore::open(storage);
        report.inventory_corrupt = inventory_corrupt;
        report.stale_temps_removed = report.stale_temps_removed.saturating_add(inv_stale_temps);

        // 6. Persisted `DF-55` Defender enforcement state and bounded `policy.report` spool (`P2.4b`).
        let (policy_store, ps_report) = PolicyStore::open(storage);
        report.defender_state_corrupt = ps_report.defender_state_corrupt;
        report.policy_reports_corrupt = ps_report.policy_reports_corrupt;

        Ok((
            Self {
                identity,
                journal,
                policy,
                policy_store,
                inventory,
                spool_limits,
                spool_next_seq,
                spool_entries,
                spool_total_bytes,
            },
            report,
        ))
    }

    /// Current non-secret identity state.
    #[must_use]
    pub const fn identity(&self) -> &IdentityState {
        &self.identity
    }

    /// Current `journal_id` advertised in `hello` (`PR-65`, `PR-137`).
    #[must_use]
    pub const fn journal_id(&self) -> &Id {
        self.journal.journal_id()
    }

    /// Durable job journal (`PR-73`, `PR-81`, `PR-137`).
    #[must_use]
    pub const fn journal(&self) -> &JobJournal {
        &self.journal
    }

    /// Mutably borrows the durable job journal.
    pub fn journal_mut(&mut self) -> &mut JobJournal {
        &mut self.journal
    }

    /// Durable `DF-55` Defender enforcement state and bounded offline `policy.report` spool (`P2.4b`).
    #[must_use]
    pub const fn policy_store(&self) -> &PolicyStore {
        &self.policy_store
    }

    /// Mutably borrows the durable `DF-55` Defender enforcement state and report spool (`P2.4b`).
    pub fn policy_store_mut(&mut self) -> &mut PolicyStore {
        &mut self.policy_store
    }

    /// Durable inventory sync state (`IN-9`, `P1.6f`).
    #[must_use]
    pub const fn inventory(&self) -> &InventoryStore {
        &self.inventory
    }

    /// Mutably borrows the durable inventory sync state (`IN-9`, `P1.6f`).
    pub fn inventory_mut(&mut self) -> &mut InventoryStore {
        &mut self.inventory
    }

    /// Last verified policy currently held in memory and on disk (`TM-19`).
    #[must_use]
    pub const fn policy(&self) -> Option<&VerifiedPolicy> {
        self.policy.as_ref()
    }

    /// SHA-256 of the last verified policy, or `None` if no verified policy is held.
    #[must_use]
    pub fn policy_sha256(&self) -> Option<Sha256Hex> {
        self.policy.as_ref().map(|p| p.sha256)
    }

    /// Configured spool limits.
    #[must_use]
    pub const fn spool_limits(&self) -> SpoolLimits {
        self.spool_limits
    }

    /// Number of unacknowledged results currently in the spool.
    #[must_use]
    pub fn spool_len(&self) -> usize {
        self.spool_entries.len()
    }

    /// Total accounted bytes currently occupied by unacknowledged results and their output in the spool.
    #[must_use]
    pub const fn spool_bytes(&self) -> usize {
        self.spool_total_bytes
    }

    /// Returns `true` if the spool is at or above either its entry limit or its byte limit.
    #[must_use]
    pub fn spool_is_full(&self) -> bool {
        self.spool_entries.len() >= self.spool_limits.max_entries
            || self.spool_total_bytes >= self.spool_limits.max_bytes
    }

    /// Returns `true` if the spool can reserve space for a new job's result alongside `additional_entries` and
    /// `additional_bytes` already reserved for active jobs, without discarding any unacknowledged result.
    #[must_use]
    pub fn can_accept_new_work_with_reserved(
        &self,
        additional_entries: usize,
        additional_bytes: usize,
        min_result_bytes: usize,
    ) -> bool {
        let Some(entries_total) = self.spool_entries.len().checked_add(additional_entries) else {
            return false;
        };
        if entries_total >= self.spool_limits.max_entries {
            return false;
        }
        let needed = min_result_bytes.max(1);
        self.spool_total_bytes
            .checked_add(additional_bytes)
            .and_then(|b| b.checked_add(needed))
            .is_some_and(|total| total <= self.spool_limits.max_bytes)
    }

    /// Returns `true` if the spool can reserve space for a new job's result without discarding any
    /// unacknowledged result.
    #[must_use]
    pub fn can_accept_new_work(&self, min_result_bytes: usize) -> bool {
        self.can_accept_new_work_with_reserved(0, 0, min_result_bytes)
    }

    /// Looks up an unacknowledged result by `job_id`.
    #[must_use]
    pub fn spooled_result(&self, job_id: &Id) -> Option<&SpooledResult> {
        self.spool_entries.get(job_id)
    }

    /// Returns all unacknowledged results ordered by `recorded_seq` (FIFO).
    #[must_use]
    pub fn spooled_results_fifo(&self) -> Vec<&SpooledResult> {
        let mut list: Vec<&SpooledResult> = self.spool_entries.values().collect();
        list.sort_by_key(|entry| entry.recorded_seq);
        list
    }

    /// Atomically persists `identity` to `identity.cache` and updates in-memory state only on success.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encoding or atomic storage write fails.
    pub fn save_identity(
        &mut self,
        storage: &dyn Storage,
        identity: IdentityState,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let record = encode_identity_state(&identity)?;
        write_atomic(storage, IDENTITY_CACHE_PATH, &record, rng)?;
        self.identity = identity;
        Ok(())
    }

    /// Atomically persists a verified policy to `policy.cache` (`PR-94`, `TM-19`, `TM-40`).
    ///
    /// On any storage failure (short write, full disk, interrupted replace, sync error), the previous
    /// verified policy stays intact in memory and on disk.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encoding or atomic persistence fails.
    pub fn save_policy(
        &mut self,
        storage: &dyn Storage,
        policy: VerifiedPolicy,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let fallback = StoragePolicyCache(storage);
        self.save_policy_with_custody(&fallback, policy, rng)
    }

    /// Atomically persists a verified policy via protected `policy_cache` (`DF-55`, `PR-94`, `TM-19`, `TM-40`).
    ///
    /// On any storage or protection failure, the previous verified policy stays intact in memory and on disk.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if encoding or atomic persistence fails.
    pub fn save_policy_with_custody(
        &mut self,
        policy_cache: &dyn PolicyCacheCustody,
        policy: VerifiedPolicy,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let record = encode_cached_policy(&policy)?;
        policy_cache.store_policy_record(&record, rng)?;
        self.policy = Some(policy);
        Ok(())
    }

    /// Erases any corrupt or discarded cached policy from protected `policy_cache` (`DF-55`, `PR-108`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if removal fails.
    pub fn erase_policy_cache_with_custody(&mut self, policy_cache: &dyn PolicyCacheCustody) -> Result<(), StoreError> {
        self.policy = None;
        policy_cache.erase_policy_record()?;
        Ok(())
    }

    /// Reloads `policy.cache` from `storage` and validates its integrity tag, hash, device binding, and
    /// schema versions.
    ///
    /// If the file on disk has an invalid integrity tag or is corrupt, the existing in-memory verified
    /// policy is preserved unchanged (`TM-19`) and [`StoreError`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if reading or verifying `policy.cache` fails.
    pub fn reload_policy(
        &mut self,
        storage: &dyn Storage,
        supported_schemas: &BTreeMap<String, u16>,
    ) -> Result<Option<&VerifiedPolicy>, StoreError> {
        let fallback = StoragePolicyCache(storage);
        self.reload_policy_with_custody(&fallback, supported_schemas)
    }

    /// Reloads the cached policy via protected `policy_cache` and validates its integrity tag, hash, device
    /// binding, and schema versions (`TM-19`, `DF-55`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if reading, unprotecting, or verifying the cached policy fails.
    pub fn reload_policy_with_custody(
        &mut self,
        policy_cache: &dyn PolicyCacheCustody,
        supported_schemas: &BTreeMap<String, u16>,
    ) -> Result<Option<&VerifiedPolicy>, StoreError> {
        match policy_cache.load_policy_record(MAX_POLICY_RECORD_BYTES) {
            Ok(Some(raw)) => {
                let verified = decode_cached_policy(&raw, self.identity.device_id(), supported_schemas)?;
                self.policy = Some(verified);
                Ok(self.policy.as_ref())
            }
            Ok(None) => Ok(self.policy.as_ref()),
            Err(err) => Err(StoreError::Storage(err)),
        }
    }

    /// Persists an unacknowledged job result (and optional kept output chunks) into the bounded offline spool.
    ///
    /// Never discards an existing unacknowledged result: if either [`SpoolLimits::max_entries`] or
    /// [`SpoolLimits::max_bytes`] would be exceeded, returns [`StoreError::SpoolFull`] immediately without
    /// modifying disk or memory. On any storage failure, the previous spool and verified policy stay intact.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::SpoolFull`], [`StoreError::OutputMismatch`], or [`StoreError::Storage`].
    pub fn spool_result(
        &mut self,
        storage: &dyn Storage,
        result: JobResult,
        output_chunks: &[SpooledOutputChunk],
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        if !result.state.is_final() {
            return Err(StoreError::Corrupt);
        }
        let raw_output_bytes = verify_output_matches_result(&result, output_chunks)?;

        // Idempotent if the exact same job result is already durably spooled.
        if let Some(existing) = self.spool_entries.get(&result.job_id) {
            if existing.result == result {
                return Ok(());
            }
            return Err(StoreError::Corrupt);
        }

        if self.spool_entries.len() >= self.spool_limits.max_entries {
            return Err(StoreError::SpoolFull(SpoolFullReason::MaxEntries));
        }

        let res_json = json::encode(&result, MAX_RESULT_RECORD_BYTES).map_err(|_| StoreError::EncodeFailed)?;
        let accounted_bytes =
            res_json.len().checked_add(raw_output_bytes).ok_or(StoreError::SpoolFull(SpoolFullReason::MaxBytes))?;
        let new_total = self
            .spool_total_bytes
            .checked_add(accounted_bytes)
            .ok_or(StoreError::SpoolFull(SpoolFullReason::MaxBytes))?;
        if new_total > self.spool_limits.max_bytes {
            return Err(StoreError::SpoolFull(SpoolFullReason::MaxBytes));
        }

        let has_output_file = !output_chunks.is_empty();
        let output_path = job_output_spool_path(&result.job_id);
        if has_output_file {
            let encoded_output = encode_job_output_spool(&result.job_id, output_chunks, Some(result.output_bytes))?;
            write_atomic(storage, &output_path, &encoded_output, rng)?;
        }

        let recorded_seq = self.spool_next_seq;
        let next_seq = recorded_seq.checked_add(1).ok_or(StoreError::EncodeFailed)?;
        let mut next_entries = self.spool_entries.clone();
        next_entries
            .insert(result.job_id.clone(), SpooledResult { result, recorded_seq, accounted_bytes, has_output_file });

        let encoded_index = encode_results_spool(next_seq, &next_entries)?;
        // F605: do NOT delete `jobs/<id>/output.spool` if replacing `results.spool` fails at PreReplace:
        // `journal.mark_final` may already have committed this job's final state, and `output.spool` is
        // the only durable copy of its output (cleaned up by `sweep_orphan_job_files` once acked/expired).
        write_atomic(storage, RESULTS_SPOOL_PATH, &encoded_index, rng)?;

        self.spool_next_seq = next_seq;
        self.spool_entries = next_entries;
        self.spool_total_bytes = new_total;
        Ok(())
    }

    /// Reads the spooled output chunks for `job_id`, verifying both record integrity and SHA-256 against the
    /// spooled `JobResult` (`PR-85`, `PR-89`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the output file is missing, corrupt, or fails integrity checks.
    pub fn read_spooled_output(
        &self,
        storage: &dyn Storage,
        job_id: &Id,
    ) -> Result<Vec<SpooledOutputChunk>, StoreError> {
        let Some(entry) = self.spool_entries.get(job_id) else {
            return Err(StoreError::Storage(StorageError::NotFound));
        };
        if !entry.has_output_file {
            return Ok(Vec::new());
        }
        let path = job_output_spool_path(job_id);
        let raw = storage.read_file(&path, MAX_JOB_OUTPUT_RECORD_BYTES)?;
        let chunks = decode_job_output_spool(job_id, &raw)?;
        let _ = verify_output_matches_result(&entry.result, &chunks)?;
        Ok(chunks)
    }

    /// Removes `job_id` from the unsent-result spool after the server acknowledges it with `job.result_ack`
    /// (`PR-80`), updating `results.spool` atomically before deleting any per-job output file.
    ///
    /// Returns `Ok(true)` if an entry was removed, or `Ok(false)` if `job_id` was not in the spool.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if the atomic update of `results.spool` fails (leaving the entry intact).
    pub fn acknowledge_result(
        &mut self,
        storage: &dyn Storage,
        job_id: &Id,
        rng: &dyn RandomSource,
    ) -> Result<bool, StoreError> {
        let Some(existing) = self.spool_entries.get(job_id) else {
            return Ok(false);
        };
        let had_output_file = existing.has_output_file;
        let freed_bytes = existing.accounted_bytes;

        let mut next_entries = self.spool_entries.clone();
        next_entries.remove(job_id);
        let encoded_index = encode_results_spool(self.spool_next_seq, &next_entries)?;
        write_atomic(storage, RESULTS_SPOOL_PATH, &encoded_index, rng)?;

        self.spool_entries = next_entries;
        self.spool_total_bytes = self.spool_total_bytes.saturating_sub(freed_bytes);

        if had_output_file {
            let output_path = job_output_spool_path(job_id);
            let _ = storage.remove_file(&output_path);
        }
        Ok(true)
    }

    /// Clears prior-device spooled results, device-bound policy cache, and `DF-55` state when re-enrollment
    /// assigns a brand new `device_id` (`PR-41`, `MT-6`), preventing cross-device/cross-tenant data carryover.
    pub fn clear_for_new_device(&mut self, storage: &dyn Storage, new_device_id: &Id, rng: &dyn RandomSource) {
        let fallback = StoragePolicyCache(storage);
        self.clear_for_new_device_with_custody(storage, &fallback, new_device_id, rng);
    }

    /// Variant of [`Self::clear_for_new_device`] using explicit protected `policy_cache` custody (`PR-41`, `DF-55`).
    pub fn clear_for_new_device_with_custody(
        &mut self,
        storage: &dyn Storage,
        policy_cache: &dyn PolicyCacheCustody,
        new_device_id: &Id,
        rng: &dyn RandomSource,
    ) {
        if let Some(pol) = &self.policy
            && &pol.device_id != new_device_id
        {
            self.policy = None;
            let _ = policy_cache.erase_policy_record();
        }
        if !self.spool_entries.is_empty() {
            let old_ids: Vec<(Id, bool)> =
                self.spool_entries.iter().map(|(id, e)| (id.clone(), e.has_output_file)).collect();
            let empty_map = BTreeMap::new();
            if let Ok(encoded) = encode_results_spool(self.spool_next_seq, &empty_map) {
                let _ = write_atomic(storage, RESULTS_SPOOL_PATH, &encoded, rng);
            }
            for (job_id, has_out) in old_ids {
                if has_out {
                    let _ = storage.remove_file(&job_output_spool_path(&job_id));
                }
            }
            self.spool_entries.clear();
            self.spool_total_bytes = 0;
        }
        self.journal.reset_for_new_device(storage, rng);
        self.inventory.reset(storage);
        self.policy_store.reset(storage);
    }

    /// Deliberate local administrator reset (`Q-55`, `PR-133`): discards `device_id`, erases active and
    /// pending private keys, and clears prior-device policy, `DF-55` state, unsent results, and job journal
    /// state so the agent can enroll fresh with a new token and key pair.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if erasing keys or atomically writing `IdentityState::Unenrolled` fails.
    pub fn local_reset_identity(
        &mut self,
        storage: &dyn Storage,
        keys: &dyn KeyCustody,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        let fallback = StoragePolicyCache(storage);
        self.local_reset_identity_with_custody(storage, keys, &fallback, rng)
    }

    /// Variant of [`Self::local_reset_identity`] using explicit protected `policy_cache` custody (`Q-55`, `DF-55`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if erasing keys or atomically writing `IdentityState::Unenrolled` fails.
    pub fn local_reset_identity_with_custody(
        &mut self,
        storage: &dyn Storage,
        keys: &dyn KeyCustody,
        policy_cache: &dyn PolicyCacheCustody,
        rng: &dyn RandomSource,
    ) -> Result<(), StoreError> {
        self.save_identity(storage, IdentityState::Unenrolled, rng)?;
        keys.erase_seed(KeySlot::Active)?;
        keys.erase_seed(KeySlot::Pending)?;
        self.policy = None;
        let _ = policy_cache.erase_policy_record();
        if !self.spool_entries.is_empty() {
            let old_ids: Vec<(Id, bool)> =
                self.spool_entries.iter().map(|(id, e)| (id.clone(), e.has_output_file)).collect();
            let empty_map = BTreeMap::new();
            if let Ok(encoded) = encode_results_spool(self.spool_next_seq, &empty_map) {
                let _ = write_atomic(storage, RESULTS_SPOOL_PATH, &encoded, rng);
            }
            for (job_id, has_out) in old_ids {
                if has_out {
                    let _ = storage.remove_file(&job_output_spool_path(&job_id));
                }
            }
            self.spool_entries.clear();
            self.spool_total_bytes = 0;
        }
        self.journal.reset_for_new_device(storage, rng);
        self.inventory.reset(storage);
        self.policy_store.reset(storage);
        Ok(())
    }

    /// Reloads `results.spool` from `storage` to verify its integrity tag on disk.
    ///
    /// On integrity failure or corruption, preserves the existing in-memory spool and verified policy.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if reading or verifying `results.spool` fails.
    pub fn verify_spool_on_disk(&self, storage: &dyn Storage) -> Result<usize, StoreError> {
        let raw = storage.read_file(RESULTS_SPOOL_PATH, MAX_RESULTS_SPOOL_RECORD_BYTES)?;
        let (_, map) = decode_results_spool(&raw)?;
        Ok(map.len())
    }
}

/// Reads a file of the state folder only to see whether this program can (`UP-9`). One that is not there is no problem.
pub(crate) fn can_read<T>(
    storage: &dyn Storage,
    path: &str,
    max_bytes: usize,
    decode: impl FnOnce(&[u8]) -> Result<T, StoreError>,
) -> Result<(), StoreError> {
    match storage.read_file(path, max_bytes) {
        Ok(raw) => decode(&raw).map(|_| ()),
        Err(StorageError::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// The identity file must exist and decode cleanly (`UP-9`, item 2): without it neither program can connect after a swap.
pub(crate) fn can_read_identity(storage: &dyn Storage) -> Result<(), StoreError> {
    let raw = storage.read_file(IDENTITY_CACHE_PATH, MAX_IDENTITY_RECORD_BYTES)?;
    decode_identity_state(&raw).map(|_| ())
}

/// A policy in a schema that this program does not know counts as one that it cannot read.
pub(crate) fn can_read_policy(
    storage: &dyn Storage,
    custody: Option<&dyn PolicyCacheCustody>,
    schemas: &BTreeMap<String, u16>,
) -> Result<(), StoreError> {
    let identity = read_identity_state(storage)?;
    let fallback = StoragePolicyCache(storage);
    let raw = custody.unwrap_or(&fallback).load_policy_record(MAX_POLICY_RECORD_BYTES)?;
    raw.map_or(Ok(()), |raw| decode_cached_policy(&raw, identity.device_id(), schemas).map(|_| ()))
}

pub(crate) fn can_read_results(storage: &dyn Storage) -> Result<(), StoreError> {
    can_read(storage, RESULTS_SPOOL_PATH, MAX_RESULTS_SPOOL_RECORD_BYTES, decode_results_spool)
}

pub(crate) fn can_read_output(storage: &dyn Storage, job_id: &Id) -> Result<(), StoreError> {
    can_read(storage, &job_output_spool_path(job_id), MAX_JOB_OUTPUT_RECORD_BYTES, |raw| {
        decode_job_output_spool(job_id, raw)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{SimulatedRandom, SimulatedStorage};

    #[test]
    fn f589_read_identity_state_strict_distinguishes_absent_valid_corrupt_and_oversized() {
        let storage = SimulatedStorage::new();
        let rng = SimulatedRandom::new(7);

        // Missing file -> Ok(None)
        assert_eq!(read_identity_state_strict(&storage), Ok(None));

        // Valid states -> Ok(Some(state))
        let states = [
            IdentityState::Unenrolled,
            IdentityState::PendingEnrollment(PendingAttempt {
                token_sha256: Sha256Hex::of(b"token"),
                public_key: [0x11; 32],
            }),
            IdentityState::Enrolled {
                device_id: Id::from_bytes([0x22; 16]),
                public_key: [0x33; 32],
                revoked: false,
                pending_reenroll: None,
            },
        ];
        let (mut store, _) =
            AgentStore::open(&storage, &BTreeMap::new(), SpoolLimits::default(), &rng).expect("open store");
        for expected in states {
            store.save_identity(&storage, expected.clone(), &rng).expect("save identity");
            assert_eq!(read_identity_state_strict(&storage), Ok(Some(expected)));
        }

        // Corrupt bytes -> Err(StoreError::Corrupt) while legacy helper still collapses to Unenrolled
        storage.overwrite_raw(IDENTITY_CACHE_PATH, b"not-a-valid-sealed-identity-record".to_vec());
        assert_eq!(read_identity_state_strict(&storage), Err(StoreError::Corrupt));
        assert_eq!(read_identity_state(&storage), Ok(IdentityState::Unenrolled));

        // Oversized bytes -> Err(StoreError::Storage(StorageError::TooLarge))
        storage.overwrite_raw(IDENTITY_CACHE_PATH, vec![b'x'; MAX_IDENTITY_RECORD_BYTES + 1]);
        assert_eq!(read_identity_state_strict(&storage), Err(StoreError::Storage(StorageError::TooLarge)));
        assert_eq!(read_identity_state(&storage), Ok(IdentityState::Unenrolled));
    }

    #[test]
    fn pr_312_q_265_local_reset_identity_preserves_rustdesk_id_cache() {
        use crate::sim::SimulatedKeyCustody;

        let storage = SimulatedStorage::new();
        let keys = SimulatedKeyCustody::new();
        let rng = SimulatedRandom::new(11);
        let (mut store, _) =
            AgentStore::open(&storage, &BTreeMap::new(), SpoolLimits::default(), &rng).expect("open store");

        let enrolled = IdentityState::Enrolled {
            device_id: Id::from_bytes([0x44; 16]),
            public_key: [0x55; 32],
            revoked: false,
            pending_reenroll: None,
        };
        store.save_identity(&storage, enrolled, &rng).expect("save identity");

        let sealed_cache = seal_record("rustdesk_id_cache", br#"{"v":1}"#, 4 * 1024).expect("seal");
        write_atomic(&storage, RUSTDESK_ID_CACHE_PATH, &sealed_cache, &rng).expect("write cache");

        // Re-enrollment for a new device ID and deliberate local identity reset (`PR-133`, `Q-55`) must both
        // preserve `rustdesk-id.cache` so re-enrollment on the same PC does not bypass `Q-243`'s 6-hour cap.
        store.clear_for_new_device(&storage, &Id::from_bytes([0x66; 16]), &rng);
        assert_eq!(storage.read_file(RUSTDESK_ID_CACHE_PATH, 4 * 1024), Ok(sealed_cache.clone()));

        store.local_reset_identity(&storage, &keys, &rng).expect("local reset identity");
        assert_eq!(store.identity(), &IdentityState::Unenrolled);
        assert_eq!(storage.read_file(RUSTDESK_ID_CACHE_PATH, 4 * 1024), Ok(sealed_cache));
    }
}
