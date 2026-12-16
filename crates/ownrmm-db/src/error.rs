//! This crate's error. It never carries the database's own message.

use std::fmt;

/// What went wrong, as far as a caller can act on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// A unique constraint refused a row: the value is taken (MT-17).
    Unique,
    /// A foreign key refused a row: what it points at is not there, in this tenant.
    ForeignKey,
    /// A `CHECK` or `NOT NULL` constraint refused a row.
    Check,
    /// The role may not do this, or row-level security refused the row (MT-31).
    Denied,
    /// A value could not be stored or read: an identifier or a number out of range, or a stored row that
    /// breaks its own rules.
    Invalid,
    /// An audit entry has no canonical form, so nothing was written (MT-46, MT-91).
    Audit,
    /// A lock was asked for out of the order of MT-95, or a row was to be changed without the lock that
    /// guards it. Nothing was sent to the database: it is a mistake in the code that asked, and a test that
    /// walks the path finds it.
    LockOrder,
    /// The database could not be reached, a connection could not be had in time, or the database ended a
    /// wait: a statement over its time limit, a lock not had in time, a deadlock it broke. Nothing was
    /// changed, and asking again may succeed.
    Unavailable,
    /// A migration failed.
    Migration,
    /// Anything else the database reported.
    Database,
}

/// An error from the database layer.
///
/// PostgreSQL's message for a refused row names the value that was refused, so neither `Display` nor `Debug`
/// shows it (MT-17): they show the kind, the SQLSTATE and the constraint's name, which are enough for a log.
/// The server maps an error to its own refusal and never passes one to a client or an agent.
pub struct Error {
    kind: ErrorKind,
    sqlstate: Option<String>,
    constraint: Option<String>,
    context: &'static str,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, context: &'static str) -> Self {
        Self { kind, sqlstate: None, constraint: None, context }
    }

    /// What went wrong.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The name of the constraint that refused a row, when one did.
    #[must_use]
    pub fn constraint(&self) -> Option<&str> {
        self.constraint.as_deref()
    }

    /// The SQLSTATE the database reported, when it reported one.
    #[must_use]
    pub fn sqlstate(&self) -> Option<&str> {
        self.sqlstate.as_deref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "database error ({:?})", self.kind)?;
        if !self.context.is_empty() {
            write!(f, ": {}", self.context)?;
        }
        if let Some(sqlstate) = &self.sqlstate {
            write!(f, " [SQLSTATE {sqlstate}]")?;
        }
        if let Some(constraint) = &self.constraint {
            write!(f, " [constraint {constraint}]")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        match &error {
            sqlx::Error::Database(database) => {
                let sqlstate = database.code().map(|code| code.into_owned());
                let kind = match sqlstate.as_deref() {
                    Some("23505") => ErrorKind::Unique,
                    Some("23503") => ErrorKind::ForeignKey,
                    Some("23514" | "23502") => ErrorKind::Check,
                    Some("42501") => ErrorKind::Denied,
                    Some(code) if code.starts_with("22") => ErrorKind::Invalid,
                    Some(code) if code.starts_with("08") || code.starts_with("57P") || code == "53300" => {
                        ErrorKind::Unavailable
                    }
                    // A wait that the database ended: the statement limit (MT-23), a lock that could not be
                    // had in time, a deadlock it broke, or a snapshot it could not keep. The transaction
                    // changed nothing, and the same request may succeed when it is made again (MT-95).
                    Some("57014" | "55P03" | "40P01" | "40001") => ErrorKind::Unavailable,
                    _ => ErrorKind::Database,
                };
                Self { kind, sqlstate, constraint: database.constraint().map(str::to_owned), context: "" }
            }
            sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) | sqlx::Error::Tls(_) => {
                Self::new(ErrorKind::Unavailable, "no connection")
            }
            sqlx::Error::RowNotFound => Self::new(ErrorKind::Invalid, "a row that must exist was not found"),
            sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) | sqlx::Error::TypeNotFound { .. } => {
                Self::new(ErrorKind::Invalid, "a stored value could not be read")
            }
            sqlx::Error::Configuration(_) => Self::new(ErrorKind::Unavailable, "the connection settings are not valid"),
            _ => Self::new(ErrorKind::Database, ""),
        }
    }
}

impl From<sqlx::migrate::MigrateError> for Error {
    fn from(error: sqlx::migrate::MigrateError) -> Self {
        match error {
            sqlx::migrate::MigrateError::Execute(inner) | sqlx::migrate::MigrateError::ExecuteMigration(inner, _) => {
                let mut mapped = Self::from(inner);
                mapped.kind = ErrorKind::Migration;
                mapped.context = if mapped.sqlstate.as_deref() == Some("55P03") {
                    "a migration lock timed out"
                } else {
                    "a migration's statement failed"
                };
                mapped
            }
            sqlx::migrate::MigrateError::VersionMismatch(_) => {
                Self::new(ErrorKind::Migration, "an applied migration was edited: its checksum no longer matches")
            }
            sqlx::migrate::MigrateError::VersionMissing(_) => {
                Self::new(ErrorKind::Migration, "the database holds a migration this build does not know")
            }
            sqlx::migrate::MigrateError::Dirty(_) => {
                Self::new(ErrorKind::Migration, "an earlier migration stopped half-way")
            }
            _ => Self::new(ErrorKind::Migration, "the migrations could not be applied"),
        }
    }
}
