//! The update record on the disk (`UP-3`).

use ownrmm_proto::update::{RECORD_BYTES, UpdateRecord};

use crate::clock::RandomSource;
use crate::os::{AgentDriver, LogEvent, Storage, StorageError};
use crate::store::{StoreError, open_record, seal_record, write_atomic};

/// The record's file in the state folder.
pub const UPDATE_RECORD_PATH: &str = "update-trust.cache";
const KIND: &str = "update-trust";
/// The largest file. The seal writes the record as base64url.
const MAX_FILE_BYTES: usize = 2 * RECORD_BYTES;

/// Reads the record. `None` when there is none: this PC has retired and barred nothing.
///
/// # Errors
///
/// A [`StoreError`] when there is one and it cannot be read, whatever the reason.
pub fn read_record(storage: &dyn Storage) -> Result<Option<UpdateRecord>, StoreError> {
    let raw = match storage.read_file(UPDATE_RECORD_PATH, MAX_FILE_BYTES) {
        Ok(raw) => raw,
        Err(StorageError::NotFound) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let inner = open_record(KIND, &raw, MAX_FILE_BYTES, RECORD_BYTES)?;
    UpdateRecord::from_bytes(&inner).map(Some).map_err(|_| StoreError::Corrupt)
}

/// Writes the record whole, or leaves the old one.
///
/// # Errors
///
/// A [`StoreError`]. Nobody may act on this record then.
pub fn write_record(storage: &dyn Storage, rng: &dyn RandomSource, record: &UpdateRecord) -> Result<(), StoreError> {
    let inner = record.to_bytes().map_err(|_| StoreError::EncodeFailed)?;
    write_atomic(storage, UPDATE_RECORD_PATH, &seal_record(KIND, &inner, MAX_FILE_BYTES)?, rng)
}

/// What the agent goes by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// The record.
    Record(Box<UpdateRecord>),
    /// There is one, and it cannot be read. The agent works on and refuses every update.
    Unreadable,
}

impl Kept {
    /// Reads it.
    #[must_use]
    pub fn read(storage: &dyn Storage) -> Self {
        read_record(storage).map_or(Self::Unreadable, |record| Self::Record(Box::new(record.unwrap_or_default())))
    }

    /// The record, if it can be read.
    #[must_use]
    pub fn record(&self) -> Option<&UpdateRecord> {
        match self {
            Self::Record(record) => Some(record),
            Self::Unreadable => None,
        }
    }

    /// Writes a record and only then goes by it. Answers whether that worked.
    pub(super) fn write(&mut self, driver: &dyn AgentDriver, record: UpdateRecord) -> bool {
        match write_record(driver.storage(), driver.rng(), &record) {
            Ok(()) => {
                *self = Self::Record(Box::new(record));
                true
            }
            Err(error) => {
                if let StoreError::Storage(error) = error {
                    driver.log().record(LogEvent::StoreFailure { area: "update_record", error });
                }
                false
            }
        }
    }
}
