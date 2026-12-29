//! Out-of-database recovery state: the platform audit watermark, the quarantine latch, and independent
//! audit-chain anchors (TM-33, TM-53, Q-17, Q-48, `P1.9b`).
//!
//! These files live outside PostgreSQL so that a database restore or rewind cannot silently erase them:
//!
//! - `audit-watermark.json` inside `OWNRMM_STATE_DIR` records the highest `(seq, head_hash)` of the platform
//!   audit chain observed by the running server. At startup, a database whose platform chain is behind or
//!   diverges from this mark triggers automatic TM-53 quarantine before any listener binds.
//! - `quarantine.json` inside `OWNRMM_STATE_DIR` is a durable quarantine latch armed either by an operator
//!   before restoring a database or automatically by the server on rewind detection. While present (or
//!   unreadable), `ownrmm-server serve` refuses to bind either listener or start any worker until released by
//!   `ownrmm-cli restore release`.
//! - An anchor file (`AuditAnchor`) captures every audit chain's verified `(entries, head_hash)` from the
//!   exact same PostgreSQL snapshot as a `pg_dump --snapshot` backup (TM-33, Q-17).
//!
//! Every file is encoded as canonical JSON via `ownrmm_proto::json`, parsed strictly with zero unknown
//! members, and written atomically (temporary file in the same directory, `sync_all`, rename, `0600` on
//! Unix).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ownrmm_proto::audit::AuditChain;
use ownrmm_proto::encoding::{Id, hex_encode};
use ownrmm_proto::json::{self, Value};

use crate::audit::ChainHead;
use crate::maintenance::ChainReport;

/// Maximum bytes accepted when reading a watermark or quarantine file.
const STATE_FILE_MAX_BYTES: usize = 4 * 1024;
/// Maximum bytes accepted when reading an audit anchor file (covers tens of thousands of tenants).
const ANCHOR_FILE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Current schema version for `audit-watermark.json`, `quarantine.json` and anchor files.
const FORMAT_VERSION: i64 = 1;

/// Upper bound on `--max-anchor-age-secs` (365 days; `MT-320`).
pub const MAX_ANCHOR_MAX_AGE_SECS: u64 = 31_536_000;
/// Maximum allowed forward clock skew on an anchor's `captured_at_ms` (5 minutes; `MT-320`, `MT-95`).
pub const MAX_ANCHOR_FUTURE_SKEW_MS: u64 = 300_000;

/// Why an [`AuditAnchor`] failed freshness or clock-skew validation (`MT-320`, `TM-33`, `Q-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorFreshnessError {
    /// Caller supplied `max_age_secs` outside `1..=MAX_ANCHOR_MAX_AGE_SECS`.
    InvalidMaxAge,
    /// Current wall clock is unavailable (`now_ms == 0`).
    ClockUnavailable,
    /// Anchor carries `captured_at_ms == 0`.
    MissingTimestamp,
    /// Anchor timestamp lies at or beyond `MAX_ANCHOR_FUTURE_SKEW_MS` ahead of current UTC time.
    FutureTimestamp {
        /// Whole seconds (rounded up) ahead of `now_ms`.
        ahead_secs: u64,
    },
    /// Anchor age is at or above `max_age_secs` (`MT-95` equality-denies).
    Stale {
        /// Observed whole seconds since `captured_at_ms`.
        age_secs: u64,
        /// Caller-enforced maximum age in seconds.
        max_age_secs: u64,
    },
}

impl fmt::Display for AnchorFreshnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidMaxAge => {
                write!(f, "max_anchor_age_secs must be between 1 and {MAX_ANCHOR_MAX_AGE_SECS}")
            }
            Self::ClockUnavailable => f.write_str("current UTC clock is unavailable"),
            Self::MissingTimestamp => f.write_str("anchor captured_at_ms is zero"),
            Self::FutureTimestamp { ahead_secs } => {
                write!(
                    f,
                    "anchor captured_at_ms is ahead of current UTC clock by {ahead_secs}s (limit {}s)",
                    MAX_ANCHOR_FUTURE_SKEW_MS / 1_000
                )
            }
            Self::Stale { age_secs, max_age_secs } => {
                write!(f, "anchor is stale: age={age_secs}s >= max_age={max_age_secs}s")
            }
        }
    }
}

impl std::error::Error for AnchorFreshnessError {}

/// Name of the platform audit watermark file inside `OWNRMM_STATE_DIR`.
pub const WATERMARK_FILE: &str = "audit-watermark.json";
/// Name of the quarantine latch file inside `OWNRMM_STATE_DIR`.
pub const QUARANTINE_FILE: &str = "quarantine.json";

/// Why an instance is in TM-53 quarantine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineReason {
    /// Armed explicitly before or during a database restore (`ownrmm-cli restore arm-quarantine`).
    Restore,
    /// The database's platform audit head is behind the local `audit-watermark.json`.
    DatabaseRewind,
    /// The database's platform audit history disagrees with the local `audit-watermark.json`.
    DatabaseDiverged,
    /// `audit-watermark.json` or `quarantine.json` exists on disk but could not be read or parsed.
    StateCorrupt,
}

impl QuarantineReason {
    /// The fixed wire and log token for this reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Restore => "restore",
            Self::DatabaseRewind => "database_rewind",
            Self::DatabaseDiverged => "database_diverged",
            Self::StateCorrupt => "state_corrupt",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "restore" => Some(Self::Restore),
            "database_rewind" => Some(Self::DatabaseRewind),
            "database_diverged" => Some(Self::DatabaseDiverged),
            "state_corrupt" => Some(Self::StateCorrupt),
            _ => None,
        }
    }
}

/// Errors returned when reading or writing recovery state files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryFileError {
    /// An I/O error with a short static description (never leaks secrets).
    Io(&'static str),
    /// A file exceeded its size ceiling or did not conform to the strict canonical format.
    Format(&'static str),
}

impl fmt::Display for RecoveryFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) | Self::Format(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for RecoveryFileError {}

/// Highest observed position of the platform audit chain kept outside PostgreSQL (TM-53).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditWatermark {
    /// Highest observed platform audit sequence number.
    pub platform_seq: u64,
    /// Hash of the platform audit entry at `platform_seq` (32 zero bytes when `platform_seq == 0`).
    pub platform_head: [u8; 32],
}

impl AuditWatermark {
    /// Constructs a watermark from a [`ChainHead`].
    #[must_use]
    pub const fn from_head(head: ChainHead) -> Self {
        Self { platform_seq: head.seq, platform_head: head.hash }
    }

    /// Returns this watermark as a [`ChainHead`].
    #[must_use]
    pub const fn head(self) -> ChainHead {
        ChainHead { seq: self.platform_seq, hash: self.platform_head }
    }

    /// Encodes this watermark as deterministic canonical JSON bytes with a trailing newline.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] if `platform_seq` exceeds `i64::MAX`.
    pub fn to_bytes(self) -> Result<Vec<u8>, RecoveryFileError> {
        let seq = i64::try_from(self.platform_seq)
            .map_err(|_| RecoveryFileError::Format("platform_seq exceeds JSON integer range"))?;
        let object = BTreeMap::from([
            ("platform_head_hex".to_owned(), Value::Str(hex_encode(&self.platform_head))),
            ("platform_seq".to_owned(), Value::Int(seq)),
            ("version".to_owned(), Value::Int(FORMAT_VERSION)),
        ]);
        let mut bytes = json::to_canonical(&Value::Object(object));
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Parses a watermark strictly from bytes.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] on malformed JSON, unexpected keys, wrong version or invalid hex.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecoveryFileError> {
        let Value::Object(map) = json::parse(bytes, STATE_FILE_MAX_BYTES)
            .map_err(|_| RecoveryFileError::Format("watermark file is not valid JSON"))?
        else {
            return Err(RecoveryFileError::Format("watermark file must be a JSON object"));
        };
        if map.len() != 3 {
            return Err(RecoveryFileError::Format("watermark file has unexpected fields"));
        }
        expect_version(&map)?;
        let seq = read_u64(&map, "platform_seq")?;
        let head = read_hex32(&map, "platform_head_hex")?;
        if seq == 0 && head != [0u8; 32] {
            return Err(RecoveryFileError::Format("watermark with seq 0 must have zero head hash"));
        }
        Ok(Self { platform_seq: seq, platform_head: head })
    }
}

/// Durable quarantine latch stored in `OWNRMM_STATE_DIR/quarantine.json` (TM-53).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineState {
    /// Why quarantine was entered.
    pub reason: QuarantineReason,
    /// Wall-clock timestamp (Unix milliseconds) when quarantine was entered.
    pub entered_at_ms: u64,
    /// Platform audit sequence from `audit-watermark.json`, when relevant.
    pub watermark_seq: Option<u64>,
    /// Platform audit sequence observed in PostgreSQL, when relevant.
    pub observed_seq: Option<u64>,
}

impl QuarantineState {
    /// Encodes this quarantine latch as canonical JSON bytes with a trailing newline.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] if any timestamp or sequence exceeds `i64::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RecoveryFileError> {
        let entered = i64::try_from(self.entered_at_ms)
            .map_err(|_| RecoveryFileError::Format("entered_at_ms exceeds JSON integer range"))?;
        let mut map = BTreeMap::from([
            ("entered_at_ms".to_owned(), Value::Int(entered)),
            ("reason".to_owned(), Value::Str(self.reason.as_str().to_owned())),
            ("version".to_owned(), Value::Int(FORMAT_VERSION)),
        ]);
        if let Some(seq) = self.watermark_seq {
            let seq = i64::try_from(seq)
                .map_err(|_| RecoveryFileError::Format("watermark_seq exceeds JSON integer range"))?;
            map.insert("watermark_seq".to_owned(), Value::Int(seq));
        }
        if let Some(seq) = self.observed_seq {
            let seq =
                i64::try_from(seq).map_err(|_| RecoveryFileError::Format("observed_seq exceeds JSON integer range"))?;
            map.insert("observed_seq".to_owned(), Value::Int(seq));
        }
        let mut bytes = json::to_canonical(&Value::Object(map));
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Parses a quarantine latch strictly from bytes.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] on malformed JSON, unexpected keys or invalid field values.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecoveryFileError> {
        let Value::Object(map) = json::parse(bytes, STATE_FILE_MAX_BYTES)
            .map_err(|_| RecoveryFileError::Format("quarantine file is not valid JSON"))?
        else {
            return Err(RecoveryFileError::Format("quarantine file must be a JSON object"));
        };
        let mut expected_keys = 3usize;
        expect_version(&map)?;
        let reason_str = read_str(&map, "reason")?;
        let reason = QuarantineReason::parse(reason_str)
            .ok_or(RecoveryFileError::Format("quarantine file has unknown reason"))?;
        let entered_at_ms = read_u64(&map, "entered_at_ms")?;
        let watermark_seq = match map.get("watermark_seq") {
            Some(_) => {
                expected_keys += 1;
                Some(read_u64(&map, "watermark_seq")?)
            }
            None => None,
        };
        let observed_seq = match map.get("observed_seq") {
            Some(_) => {
                expected_keys += 1;
                Some(read_u64(&map, "observed_seq")?)
            }
            None => None,
        };
        if map.len() != expected_keys {
            return Err(RecoveryFileError::Format("quarantine file has unexpected fields"));
        }
        Ok(Self { reason, entered_at_ms, watermark_seq, observed_seq })
    }
}

/// One chain's anchored head in an [`AuditAnchor`] (TM-33, Q-17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorChain {
    /// The chain: platform or one tenant.
    pub chain: AuditChain,
    /// Number of verified entries in the chain at snapshot time.
    pub entries: u64,
    /// Hash of the head entry (32 zero bytes when `entries == 0`).
    pub head: [u8; 32],
}

/// Independent audit-chain anchor captured from the same snapshot as a `pg_dump` backup (TM-33, Q-17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditAnchor {
    /// Wall-clock timestamp (Unix milliseconds) when the anchor was captured.
    pub captured_at_ms: u64,
    /// Verified chains: platform first, then each tenant in ascending identifier order.
    pub chains: Vec<AnchorChain>,
}

impl AuditAnchor {
    /// Builds an anchor from verified [`ChainReport`] values. Refuses if any chain has a problem or if the
    /// platform chain is absent.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] when any report is broken or duplicate/missing platform chain.
    pub fn from_reports(reports: &[ChainReport], captured_at_ms: u64) -> Result<Self, RecoveryFileError> {
        let mut platform: Option<AnchorChain> = None;
        let mut tenants: BTreeMap<Id, AnchorChain> = BTreeMap::new();
        for report in reports {
            if report.problem.is_some() {
                return Err(RecoveryFileError::Format("cannot build an anchor from a broken audit chain"));
            }
            let item = AnchorChain { chain: report.chain.clone(), entries: report.entries, head: report.head };
            match &report.chain {
                AuditChain::Platform => {
                    if platform.replace(item).is_some() {
                        return Err(RecoveryFileError::Format("duplicate platform chain in anchor"));
                    }
                }
                AuditChain::Tenant(id) => {
                    if tenants.insert(id.clone(), item).is_some() {
                        return Err(RecoveryFileError::Format("duplicate tenant chain in anchor"));
                    }
                }
            }
        }
        let platform = platform.ok_or(RecoveryFileError::Format("platform chain is missing from anchor"))?;
        let mut chains = Vec::with_capacity(1 + tenants.len());
        chains.push(platform);
        chains.extend(tenants.into_values());
        Ok(Self { captured_at_ms, chains })
    }

    /// Encodes this anchor as deterministic canonical JSON bytes with a trailing newline.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] if any integer exceeds `i64::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RecoveryFileError> {
        let captured = i64::try_from(self.captured_at_ms)
            .map_err(|_| RecoveryFileError::Format("captured_at_ms exceeds JSON integer range"))?;
        let mut list = Vec::with_capacity(self.chains.len());
        for entry in &self.chains {
            let entries = i64::try_from(entry.entries)
                .map_err(|_| RecoveryFileError::Format("entries exceeds JSON integer range"))?;
            let chain_label = match &entry.chain {
                AuditChain::Platform => "platform".to_owned(),
                AuditChain::Tenant(id) => format!("tenant:{}", id.as_str()),
            };
            list.push(Value::Object(BTreeMap::from([
                ("chain".to_owned(), Value::Str(chain_label)),
                ("entries".to_owned(), Value::Int(entries)),
                ("head_hex".to_owned(), Value::Str(hex_encode(&entry.head))),
            ])));
        }
        let root = BTreeMap::from([
            ("captured_at_ms".to_owned(), Value::Int(captured)),
            ("chains".to_owned(), Value::Array(list)),
            ("version".to_owned(), Value::Int(FORMAT_VERSION)),
        ]);
        let mut bytes = json::to_canonical(&Value::Object(root));
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Parses an anchor strictly from bytes.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] on malformed JSON, duplicate chains, missing platform chain, or bad hex.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecoveryFileError> {
        let Value::Object(map) = json::parse(bytes, ANCHOR_FILE_MAX_BYTES)
            .map_err(|_| RecoveryFileError::Format("anchor file is not valid JSON"))?
        else {
            return Err(RecoveryFileError::Format("anchor file must be a JSON object"));
        };
        if map.len() != 3 {
            return Err(RecoveryFileError::Format("anchor file has unexpected fields"));
        }
        expect_version(&map)?;
        let captured_at_ms = read_u64(&map, "captured_at_ms")?;
        let Some(Value::Array(raw_chains)) = map.get("chains") else {
            return Err(RecoveryFileError::Format("anchor file is missing chains array"));
        };
        let mut platform: Option<AnchorChain> = None;
        let mut tenants: BTreeMap<Id, AnchorChain> = BTreeMap::new();
        for item in raw_chains {
            let Value::Object(entry_map) = item else {
                return Err(RecoveryFileError::Format("anchor chain item must be a JSON object"));
            };
            if entry_map.len() != 3 {
                return Err(RecoveryFileError::Format("anchor chain item has unexpected fields"));
            }
            let chain_label = read_str(entry_map, "chain")?;
            let entries = read_u64(entry_map, "entries")?;
            let head = read_hex32(entry_map, "head_hex")?;
            if entries == 0 && head != [0u8; 32] {
                return Err(RecoveryFileError::Format("anchor chain with 0 entries must have zero head hash"));
            }
            if chain_label == "platform" {
                let chain = AnchorChain { chain: AuditChain::Platform, entries, head };
                if platform.replace(chain).is_some() {
                    return Err(RecoveryFileError::Format("anchor file contains duplicate platform chain"));
                }
            } else if let Some(uuid_text) = chain_label.strip_prefix("tenant:") {
                let id = Id::parse(uuid_text)
                    .map_err(|_| RecoveryFileError::Format("anchor chain has invalid tenant identifier"))?;
                let chain = AnchorChain { chain: AuditChain::Tenant(id.clone()), entries, head };
                if tenants.insert(id, chain).is_some() {
                    return Err(RecoveryFileError::Format("anchor file contains duplicate tenant chain"));
                }
            } else {
                return Err(RecoveryFileError::Format("anchor chain has unknown chain label"));
            }
        }
        let platform = platform.ok_or(RecoveryFileError::Format("anchor file is missing platform chain"))?;
        let mut chains = Vec::with_capacity(1 + tenants.len());
        chains.push(platform);
        chains.extend(tenants.into_values());
        Ok(Self { captured_at_ms, chains })
    }

    /// Checks that this anchor's `captured_at_ms` is neither stale (`age >= max_age_secs`) nor ahead of
    /// current UTC time by `MAX_ANCHOR_FUTURE_SKEW_MS` or more (`MT-320`, `MT-95`, `TM-33`, `Q-17`).
    ///
    /// Returns the non-negative anchor age in whole seconds (clamped at `0` when within the allowed future
    /// clock-skew window).
    ///
    /// # Errors
    ///
    /// [`AnchorFreshnessError`] on invalid `max_age_secs`, unavailable clock, missing timestamp, future skew,
    /// or staleness.
    pub fn check_freshness(&self, now_ms: u64, max_age_secs: u64) -> Result<u64, AnchorFreshnessError> {
        if !(1..=MAX_ANCHOR_MAX_AGE_SECS).contains(&max_age_secs) {
            return Err(AnchorFreshnessError::InvalidMaxAge);
        }
        if now_ms == 0 {
            return Err(AnchorFreshnessError::ClockUnavailable);
        }
        if self.captured_at_ms == 0 {
            return Err(AnchorFreshnessError::MissingTimestamp);
        }
        if self.captured_at_ms >= now_ms.saturating_add(MAX_ANCHOR_FUTURE_SKEW_MS) {
            let ahead_secs = (self.captured_at_ms - now_ms).div_ceil(1_000);
            return Err(AnchorFreshnessError::FutureTimestamp { ahead_secs });
        }
        let age_ms = now_ms.saturating_sub(self.captured_at_ms);
        let max_age_ms = max_age_secs.saturating_mul(1_000);
        if age_ms >= max_age_ms {
            return Err(AnchorFreshnessError::Stale { age_secs: age_ms / 1_000, max_age_secs });
        }
        Ok(age_ms / 1_000)
    }

    /// Reads an anchor from disk.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`].
    pub fn read_file(path: &Path) -> Result<Self, RecoveryFileError> {
        let bytes = read_bounded(path, ANCHOR_FILE_MAX_BYTES)?;
        Self::from_bytes(&bytes)
    }

    /// Writes this anchor atomically to disk (`0600` on Unix).
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`].
    pub fn write_file(&self, path: &Path) -> Result<(), RecoveryFileError> {
        let bytes = self.to_bytes()?;
        write_atomic(path, &bytes)
    }
}

/// Handle to the server's local out-of-database state directory (`OWNRMM_STATE_DIR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    /// Creates a handle for an absolute directory path.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Format`] if `root` is not an absolute path.
    pub fn new(root: PathBuf) -> Result<Self, RecoveryFileError> {
        if !root.is_absolute() {
            return Err(RecoveryFileError::Format("state directory path must be absolute"));
        }
        Ok(Self { root })
    }

    /// The directory path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Path to `audit-watermark.json`.
    #[must_use]
    pub fn watermark_path(&self) -> PathBuf {
        self.root.join(WATERMARK_FILE)
    }

    /// Path to `quarantine.json`.
    #[must_use]
    pub fn quarantine_path(&self) -> PathBuf {
        self.root.join(QUARANTINE_FILE)
    }

    /// Ensures the directory exists (`0700` on Unix when created) and is a directory.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] if the directory cannot be created or is not a directory.
    pub fn ensure_dir(&self) -> Result<(), RecoveryFileError> {
        if self.root.exists() {
            let meta = fs::metadata(&self.root)
                .map_err(|_| RecoveryFileError::Io("state directory metadata could not be read"))?;
            if !meta.is_dir() {
                return Err(RecoveryFileError::Io("state directory path is not a directory"));
            }
            return Ok(());
        }
        fs::create_dir_all(&self.root).map_err(|_| RecoveryFileError::Io("state directory could not be created"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
                .map_err(|_| RecoveryFileError::Io("state directory permissions could not be set"))?;
        }
        Ok(())
    }

    /// Whether `quarantine.json` exists on disk (even if unreadable or corrupt — fail safe).
    #[must_use]
    pub fn has_quarantine_file(&self) -> bool {
        self.quarantine_path().try_exists().unwrap_or(true)
    }

    /// Reads `quarantine.json` if it exists.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`] if the file exists and cannot be read/parsed.
    pub fn read_quarantine(&self) -> Result<Option<QuarantineState>, RecoveryFileError> {
        let path = self.quarantine_path();
        if !path.try_exists().map_err(|_| RecoveryFileError::Io("quarantine file could not be checked"))? {
            return Ok(None);
        }
        let bytes = read_bounded(&path, STATE_FILE_MAX_BYTES)?;
        QuarantineState::from_bytes(&bytes).map(Some)
    }

    /// Writes `quarantine.json` atomically (`0600` on Unix).
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`].
    pub fn write_quarantine(&self, state: &QuarantineState) -> Result<(), RecoveryFileError> {
        self.ensure_dir()?;
        let bytes = state.to_bytes()?;
        write_atomic(&self.quarantine_path(), &bytes)
    }

    /// Removes `quarantine.json` if it exists.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] if removal fails for any reason other than `NotFound`.
    pub fn remove_quarantine(&self) -> Result<(), RecoveryFileError> {
        match fs::remove_file(self.quarantine_path()) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(RecoveryFileError::Io("quarantine file could not be removed")),
        }
    }

    /// Reads `audit-watermark.json` if it exists.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`] if the file exists and cannot be read/parsed.
    pub fn read_watermark(&self) -> Result<Option<AuditWatermark>, RecoveryFileError> {
        let path = self.watermark_path();
        if !path.try_exists().map_err(|_| RecoveryFileError::Io("watermark file could not be checked"))? {
            return Ok(None);
        }
        let bytes = read_bounded(&path, STATE_FILE_MAX_BYTES)?;
        AuditWatermark::from_bytes(&bytes).map(Some)
    }

    /// Unconditionally writes `audit-watermark.json` atomically (`0600` on Unix). Used by `ownrmm-cli restore
    /// release` when resetting the authoritative timeline after verified recovery.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`].
    pub fn write_watermark(&self, watermark: AuditWatermark) -> Result<(), RecoveryFileError> {
        self.ensure_dir()?;
        let bytes = watermark.to_bytes()?;
        write_atomic(&self.watermark_path(), &bytes)
    }

    /// Monotonically advances `audit-watermark.json` if no watermark exists yet or `watermark.platform_seq` is
    /// strictly greater than the stored sequence. Never rewinds an existing watermark.
    ///
    /// # Errors
    ///
    /// [`RecoveryFileError::Io`] or [`RecoveryFileError::Format`] if an existing file is corrupt or write fails.
    pub fn advance_watermark(&self, watermark: AuditWatermark) -> Result<bool, RecoveryFileError> {
        self.ensure_dir()?;
        if let Some(existing) = self.read_watermark()?
            && watermark.platform_seq <= existing.platform_seq
        {
            return Ok(false);
        }
        self.write_watermark(watermark)?;
        Ok(true)
    }
}

fn expect_version(map: &BTreeMap<String, Value>) -> Result<(), RecoveryFileError> {
    match map.get("version") {
        Some(Value::Int(v)) if *v == FORMAT_VERSION => Ok(()),
        _ => Err(RecoveryFileError::Format("unsupported or missing format version")),
    }
}

fn read_str<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> Result<&'a str, RecoveryFileError> {
    match map.get(key) {
        Some(Value::Str(text)) => Ok(text.as_str()),
        _ => Err(RecoveryFileError::Format("missing or non-string field")),
    }
}

fn read_u64(map: &BTreeMap<String, Value>, key: &str) -> Result<u64, RecoveryFileError> {
    match map.get(key) {
        Some(Value::Int(number)) => {
            u64::try_from(*number).map_err(|_| RecoveryFileError::Format("negative integer field"))
        }
        _ => Err(RecoveryFileError::Format("missing or non-integer field")),
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn read_hex32(map: &BTreeMap<String, Value>, key: &str) -> Result<[u8; 32], RecoveryFileError> {
    let text = read_str(map, key)?;
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(RecoveryFileError::Format("invalid 32-byte lowercase hex field"));
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (slot, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
        let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) else {
            return Err(RecoveryFileError::Format("invalid 32-byte lowercase hex field"));
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, RecoveryFileError> {
    let meta = fs::metadata(path).map_err(|_| RecoveryFileError::Io("recovery file could not be read"))?;
    if !meta.is_file() {
        return Err(RecoveryFileError::Io("recovery path is not a regular file"));
    }
    if usize::try_from(meta.len()).map_or(true, |len| len > max_bytes) {
        return Err(RecoveryFileError::Format("recovery file exceeds maximum size"));
    }
    let bytes = fs::read(path).map_err(|_| RecoveryFileError::Io("recovery file could not be read"))?;
    if bytes.len() > max_bytes {
        return Err(RecoveryFileError::Format("recovery file exceeds maximum size"));
    }
    Ok(bytes)
}

/// Atomically writes `bytes` to `path` via a sibling temporary file, `sync_all`, and rename (`0600` on Unix).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), RecoveryFileError> {
    let parent = path
        .parent()
        .map(|p| if p.as_os_str().is_empty() { Path::new(".") } else { p })
        .ok_or(RecoveryFileError::Io("recovery file has no parent directory"))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(RecoveryFileError::Io("recovery file name is not valid UTF-8"))?;
    let mut suffix = [0u8; 8];
    // Deterministic fallback is unnecessary here: pid + counter avoids collisions without adding a crate dep.
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    suffix[..4].copy_from_slice(&pid.to_be_bytes());
    suffix[4..].copy_from_slice(&u32::try_from(seq & 0xffff_ffff).unwrap_or(0).to_be_bytes());
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex_encode(&suffix)));

    let write_result = (|| -> Result<(), RecoveryFileError> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file =
            options.open(&tmp_path).map_err(|_| RecoveryFileError::Io("temporary file could not be opened"))?;
        file.write_all(bytes).map_err(|_| RecoveryFileError::Io("temporary file could not be written"))?;
        file.sync_all().map_err(|_| RecoveryFileError::Io("temporary file could not be synced"))?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|_| RecoveryFileError::Io("temporary file could not be renamed"))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state_dir(name: &str) -> PathBuf {
        let unique = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ownrmm-recovery-test-{}-{}-{unique}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn tm_53_watermark_and_quarantine_round_trip_and_reject_corruption() {
        let wm = AuditWatermark { platform_seq: 42, platform_head: [0xab; 32] };
        let encoded = wm.to_bytes().expect("encode");
        assert_eq!(AuditWatermark::from_bytes(&encoded).expect("decode"), wm);
        assert!(
            AuditWatermark::from_bytes(b"{\"version\":2,\"platform_seq\":1,\"platform_head_hex\":\"00\"}").is_err()
        );
        assert!(
            AuditWatermark::from_bytes(
                format!("{{\"version\":1,\"platform_seq\":0,\"platform_head_hex\":\"{}\"}}", "ab".repeat(32))
                    .as_bytes()
            )
            .is_err(),
            "seq 0 must have zero head hash"
        );
        assert!(AuditWatermark::from_bytes(b"not json").is_err());

        let q = QuarantineState {
            reason: QuarantineReason::DatabaseRewind,
            entered_at_ms: 1_800_000_000_000,
            watermark_seq: Some(42),
            observed_seq: Some(12),
        };
        let encoded = q.to_bytes().expect("encode");
        assert_eq!(QuarantineState::from_bytes(&encoded).expect("decode"), q);

        let q_min = QuarantineState {
            reason: QuarantineReason::Restore,
            entered_at_ms: 1_800_000_000_001,
            watermark_seq: None,
            observed_seq: None,
        };
        let encoded = q_min.to_bytes().expect("encode");
        assert_eq!(QuarantineState::from_bytes(&encoded).expect("decode"), q_min);
        assert!(QuarantineState::from_bytes(b"{\"version\":1,\"reason\":\"bogus\",\"entered_at_ms\":1}").is_err());
    }

    #[test]
    fn tm_33_anchor_round_trips_deterministically_and_refuses_broken_reports() {
        let t1 = Id::from_bytes([1; 16]);
        let t2 = Id::from_bytes([2; 16]);
        let reports = vec![
            ChainReport { chain: AuditChain::Tenant(t2.clone()), entries: 5, head: [0x22; 32], problem: None },
            ChainReport { chain: AuditChain::Platform, entries: 10, head: [0x11; 32], problem: None },
            ChainReport { chain: AuditChain::Tenant(t1.clone()), entries: 0, head: [0; 32], problem: None },
        ];
        let anchor = AuditAnchor::from_reports(&reports, 1_800_000_000_000).expect("anchor");
        // Platform first, then tenants sorted ascending.
        assert_eq!(anchor.chains[0].chain, AuditChain::Platform);
        assert_eq!(anchor.chains[1].chain, AuditChain::Tenant(t1));
        assert_eq!(anchor.chains[2].chain, AuditChain::Tenant(t2));
        let bytes = anchor.to_bytes().expect("encode");
        assert_eq!(AuditAnchor::from_bytes(&bytes).expect("decode"), anchor);

        // A broken report cannot become an anchor.
        let broken = vec![ChainReport {
            chain: AuditChain::Platform,
            entries: 3,
            head: [0x11; 32],
            problem: Some(crate::maintenance::ChainProblem::Head),
        }];
        assert!(AuditAnchor::from_reports(&broken, 1).is_err());
    }

    #[test]
    fn mt_320_anchor_freshness_enforces_exact_staleness_skew_and_zero_clock_bounds() {
        let base_ms: u64 = 1_800_000_000_000;
        let make = |captured_at_ms: u64| AuditAnchor {
            captured_at_ms,
            chains: vec![AnchorChain { chain: AuditChain::Platform, entries: 1, head: [0xaa; 32] }],
        };

        // Invalid max_age_secs bounds fail closed.
        assert_eq!(make(base_ms).check_freshness(base_ms, 0), Err(AnchorFreshnessError::InvalidMaxAge));
        assert_eq!(
            make(base_ms).check_freshness(base_ms, MAX_ANCHOR_MAX_AGE_SECS + 1),
            Err(AnchorFreshnessError::InvalidMaxAge)
        );
        assert_eq!(make(base_ms).check_freshness(base_ms, u64::MAX), Err(AnchorFreshnessError::InvalidMaxAge));

        // Zero clock or zero anchor timestamp fail closed.
        assert_eq!(make(base_ms).check_freshness(0, 60), Err(AnchorFreshnessError::ClockUnavailable));
        assert_eq!(make(0).check_freshness(0, 60), Err(AnchorFreshnessError::ClockUnavailable));
        assert_eq!(make(0).check_freshness(base_ms, 60), Err(AnchorFreshnessError::MissingTimestamp));

        // Staleness boundary (MT-95 equality denies): 59_999 ms passes, 60_000 ms fails.
        assert_eq!(make(base_ms - 59_999).check_freshness(base_ms, 60), Ok(59));
        assert_eq!(
            make(base_ms - 60_000).check_freshness(base_ms, 60),
            Err(AnchorFreshnessError::Stale { age_secs: 60, max_age_secs: 60 })
        );
        assert_eq!(
            make(base_ms - 129_600_000).check_freshness(base_ms, 129_600),
            Err(AnchorFreshnessError::Stale { age_secs: 129_600, max_age_secs: 129_600 })
        );
        assert_eq!(make(base_ms - 129_599_999).check_freshness(base_ms, 129_600), Ok(129_599));

        // Future skew boundary (MT-95 equality denies): 299_999 ms ahead passes as 0s, 300_000 ms and 300_001 ms fail.
        assert_eq!(make(base_ms + 299_999).check_freshness(base_ms, 60), Ok(0));
        assert_eq!(
            make(base_ms + 300_000).check_freshness(base_ms, 60),
            Err(AnchorFreshnessError::FutureTimestamp { ahead_secs: 300 })
        );
        assert_eq!(
            make(base_ms + 300_001).check_freshness(base_ms, 60),
            Err(AnchorFreshnessError::FutureTimestamp { ahead_secs: 301 })
        );

        // Upper valid max_age_secs bound succeeds.
        assert_eq!(make(base_ms - 1_000).check_freshness(base_ms, MAX_ANCHOR_MAX_AGE_SECS), Ok(1));
    }

    #[test]
    fn tm_53_state_dir_watermark_is_monotonic_and_quarantine_latch_persists() {
        assert!(StateDir::new(PathBuf::from("relative/path")).is_err());
        let root = temp_state_dir("monotonic");
        let dir = StateDir::new(root.clone()).expect("abs");
        assert!(!dir.has_quarantine_file());
        assert_eq!(dir.read_watermark().expect("read"), None);

        let w10 = AuditWatermark { platform_seq: 10, platform_head: [0x10; 32] };
        let w5 = AuditWatermark { platform_seq: 5, platform_head: [0x05; 32] };
        let w11 = AuditWatermark { platform_seq: 11, platform_head: [0x11; 32] };

        assert!(dir.advance_watermark(w10).expect("write 10"));
        assert_eq!(dir.read_watermark().expect("read"), Some(w10));
        // Never rewinds.
        assert!(!dir.advance_watermark(w5).expect("skip 5"));
        assert!(!dir.advance_watermark(w10).expect("skip 10"));
        assert_eq!(dir.read_watermark().expect("read"), Some(w10));
        assert!(dir.advance_watermark(w11).expect("write 11"));
        assert_eq!(dir.read_watermark().expect("read"), Some(w11));

        let q = QuarantineState {
            reason: QuarantineReason::Restore,
            entered_at_ms: 1234,
            watermark_seq: None,
            observed_seq: None,
        };
        dir.write_quarantine(&q).expect("write q");
        assert!(dir.has_quarantine_file());
        assert_eq!(dir.read_quarantine().expect("read q"), Some(q));
        dir.remove_quarantine().expect("remove q");
        assert!(!dir.has_quarantine_file());

        let _ = fs::remove_dir_all(&root);
    }
}
