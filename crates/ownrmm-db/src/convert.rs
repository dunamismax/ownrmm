//! Conversions between the wire's types and the database's.

use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;

use crate::error::{Error, ErrorKind};

/// An identifier as the database's `uuid`.
pub(crate) fn uuid(id: &Id) -> Result<Uuid, Error> {
    Uuid::try_parse(id.as_str()).map_err(|_| Error::new(ErrorKind::Invalid, "an identifier is not a UUID"))
}

/// A `uuid` from the database as an identifier.
pub(crate) fn id(uuid: Uuid) -> Id {
    Id::from_bytes(uuid.into_bytes())
}

/// A point in time (PR-15) as the `bigint` of milliseconds every statement converts with
/// `'epoch'::timestamptz + $n * interval '1 millisecond'`.
pub(crate) fn ms(time_ms: u64) -> Result<i64, Error> {
    i64::try_from(time_ms)
        .ok()
        .filter(|ms| *ms <= ownrmm_proto::json::MAX_INT)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a time is out of range"))
}

/// A `bigint` the database computed from a timestamp, or a count, as an unsigned number.
pub(crate) fn unsigned(value: i64) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored number is negative"))
}

/// Exactly 32 stored bytes: a hash or a public key.
pub(crate) fn bytes32(bytes: &[u8]) -> Result<[u8; 32], Error> {
    <[u8; 32]>::try_from(bytes).map_err(|_| Error::new(ErrorKind::Invalid, "a stored hash is not 32 bytes"))
}
