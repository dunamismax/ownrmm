//! Appending to and reading the audit chains (MT-45 to MT-47, MT-91).
//!
//! The bytes and the hash of an entry are computed by `ownrmm_proto::audit` and nowhere else. This module
//! decides only where an entry goes: its chain, its position, and the row.

use std::collections::BTreeMap;

use ownrmm_proto::audit::{AuditActor, AuditChain, AuditEntry, ENTRY_BYTES, StoredEntry, entry_hash};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value};
use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::convert;
use crate::error::{Error, ErrorKind};

/// One thing to record: an audit entry without its chain and position, which the database layer gives it when
/// the transaction commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// The server's clock (PR-15).
    pub time_ms: u64,
    /// Who did it. Every command has an author.
    pub actor: AuditActor,
    /// What: 1 to 64 characters from `a-z`, `0-9`, `.`, `_` and `-`.
    pub action: String,
    /// The kind of thing it was done to, and that thing's identifier.
    pub target: Option<(String, Option<Id>)>,
    /// Everything else. A secret never goes here (Q-29).
    pub detail: BTreeMap<String, Value>,
}

/// The newest position of a chain and the hash of the entry there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainHead {
    /// How many entries the chain holds.
    pub seq: u64,
    /// The newest entry's hash, or 32 zero bytes for a chain with no entry.
    pub hash: [u8; 32],
}

/// An entry ready to be inserted.
struct Sealed {
    id: Uuid,
    seq: i64,
    time_ms: i64,
    actor_kind: &'static str,
    actor_id: Option<Uuid>,
    target_kind: Option<String>,
    target_id: Option<Uuid>,
    detail: String,
    hash: [u8; 32],
}

fn actor_parts(actor: &AuditActor) -> (&'static str, Option<&Id>) {
    match actor {
        AuditActor::Operator(id) => ("operator", Some(id)),
        AuditActor::Device(id) => ("device", Some(id)),
        AuditActor::Rule(id) => ("rule", Some(id)),
        AuditActor::System => ("system", None),
    }
}

/// Gives a record its chain and position, and computes its hash. An entry that MT-91 gives no canonical form
/// is refused here, before anything is written.
fn seal(chain: &AuditChain, head: ChainHead, record: &AuditRecord) -> Result<Sealed, Error> {
    let audit = || Error::new(ErrorKind::Audit, "an audit entry has no canonical form");
    let seq = head.seq.checked_add(1).ok_or_else(audit)?;
    let entry = AuditEntry {
        chain: chain.clone(),
        seq,
        time_ms: record.time_ms,
        actor: record.actor.clone(),
        action: record.action.clone(),
        target: record.target.clone(),
        detail: record.detail.clone(),
    };
    let canonical = entry.canonical_bytes().map_err(|_| audit())?;
    let hash = entry_hash(&head.hash, &canonical);
    let (actor_kind, actor_id) = actor_parts(&record.actor);
    let (target_kind, target_id) = match &record.target {
        Some((kind, id)) => (Some(kind.clone()), id.as_ref()),
        None => (None, None),
    };
    // The stored `detail` is the canonical text of that member alone: `json`, not `jsonb`, keeps it byte for
    // byte, an escaped U+0000 included, which `jsonb` and `text` would refuse.
    let detail = String::from_utf8(json::to_canonical(&Value::Object(record.detail.clone()))).map_err(|_| audit())?;
    let mut id = [0u8; 16];
    for (to, from) in id.iter_mut().zip(hash.iter()) {
        *to = *from;
    }
    Ok(Sealed {
        id: Uuid::from_bytes(id),
        seq: convert::ms(seq)?,
        time_ms: convert::ms(record.time_ms)?,
        actor_kind,
        actor_id: actor_id.map(convert::uuid).transpose()?,
        target_kind,
        target_id: target_id.map(convert::uuid).transpose()?,
        detail,
        hash,
    })
}

/// Locks the head of one tenant's chain and reads it: the lock a writer appends under (MT-47), and one of the
/// two a transaction takes last (MT-95). Taking it again in the same transaction waits for nothing.
pub(crate) async fn lock_tenant_head(connection: &mut PgConnection, tenant: Uuid) -> Result<ChainHead, Error> {
    let row = sqlx::query!("SELECT seq, head_hash FROM app.audit_chain_heads WHERE tenant_id = $1 FOR UPDATE", tenant)
        .fetch_optional(&mut *connection)
        .await?
        .ok_or_else(|| Error::new(ErrorKind::Audit, "the tenant has no audit chain"))?;
    Ok(ChainHead { seq: convert::unsigned(row.seq)?, hash: convert::bytes32(&row.head_hash)? })
}

/// Locks the head of the platform's chain and reads it, in the same way.
pub(crate) async fn lock_platform_head(connection: &mut PgConnection) -> Result<ChainHead, Error> {
    let row = sqlx::query!("SELECT seq, head_hash FROM app.platform_audit_chain_head FOR UPDATE")
        .fetch_one(&mut *connection)
        .await?;
    Ok(ChainHead { seq: convert::unsigned(row.seq)?, hash: convert::bytes32(&row.head_hash)? })
}

/// Appends records to one tenant's chain. The head's row is locked first, so two writers cannot collide; the
/// unique constraints on `seq` and `prev_hash` are what stop a writer that does not (MT-47).
pub(crate) async fn append_tenant(
    connection: &mut PgConnection,
    tenant: Uuid,
    tenant_id: &Id,
    records: &[AuditRecord],
) -> Result<(), Error> {
    if records.is_empty() {
        return Ok(());
    }
    let chain = AuditChain::Tenant(tenant_id.clone());
    let mut head = lock_tenant_head(connection, tenant).await?;
    for record in records {
        let sealed = seal(&chain, head, record)?;
        sqlx::query!(
            "INSERT INTO app.audit_events
                 (id, tenant_id, seq, time_ms, actor_kind, actor_id, action, target_kind, target_id, detail,
                  prev_hash, entry_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::json, $11, $12)",
            sealed.id,
            tenant,
            sealed.seq,
            sealed.time_ms,
            sealed.actor_kind,
            sealed.actor_id,
            record.action,
            sealed.target_kind,
            sealed.target_id,
            sealed.detail,
            &head.hash[..],
            &sealed.hash[..],
        )
        .execute(&mut *connection)
        .await?;
        head = ChainHead { seq: head.seq + 1, hash: sealed.hash };
    }
    sqlx::query!(
        "UPDATE app.audit_chain_heads SET seq = $2, head_hash = $3 WHERE tenant_id = $1",
        tenant,
        convert::ms(head.seq)?,
        &head.hash[..],
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// Appends records to the platform's chain, in the same way.
pub(crate) async fn append_platform(connection: &mut PgConnection, records: &[AuditRecord]) -> Result<(), Error> {
    if records.is_empty() {
        return Ok(());
    }
    let mut head = lock_platform_head(connection).await?;
    for record in records {
        let sealed = seal(&AuditChain::Platform, head, record)?;
        sqlx::query!(
            "INSERT INTO app.platform_audit_events
                 (id, seq, time_ms, actor_kind, actor_id, action, target_kind, target_id, detail, prev_hash,
                  entry_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::json, $10, $11)",
            sealed.id,
            sealed.seq,
            sealed.time_ms,
            sealed.actor_kind,
            sealed.actor_id,
            record.action,
            sealed.target_kind,
            sealed.target_id,
            sealed.detail,
            &head.hash[..],
            &sealed.hash[..],
        )
        .execute(&mut *connection)
        .await?;
        head = ChainHead { seq: head.seq + 1, hash: sealed.hash };
    }
    sqlx::query!(
        "UPDATE app.platform_audit_chain_head SET seq = $1, head_hash = $2",
        convert::ms(head.seq)?,
        &head.hash[..],
    )
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// One stored row's columns, as a query read them.
pub(crate) struct Row {
    pub(crate) seq: i64,
    pub(crate) time_ms: i64,
    pub(crate) actor_kind: String,
    pub(crate) actor_id: Option<Uuid>,
    pub(crate) action: String,
    pub(crate) target_kind: Option<String>,
    pub(crate) target_id: Option<Uuid>,
    pub(crate) detail: String,
    pub(crate) prev_hash: Vec<u8>,
    pub(crate) entry_hash: Vec<u8>,
}

/// Reads a row back into the members that were hashed. A row whose columns no writer of this crate could have
/// produced is [`ErrorKind::Invalid`]: a verifier reports it as an entry that cannot be read.
pub(crate) fn stored(chain: &AuditChain, row: Row) -> Result<StoredEntry, Error> {
    let invalid = || Error::new(ErrorKind::Invalid, "a stored audit entry cannot be read");
    let actor = match (row.actor_kind.as_str(), row.actor_id) {
        ("operator", Some(id)) => AuditActor::Operator(convert::id(id)),
        ("device", Some(id)) => AuditActor::Device(convert::id(id)),
        ("rule", Some(id)) => AuditActor::Rule(convert::id(id)),
        ("system", None) => AuditActor::System,
        _ => return Err(invalid()),
    };
    let target = match (row.target_kind, row.target_id) {
        (Some(kind), id) => Some((kind, id.map(convert::id))),
        (None, None) => None,
        (None, Some(_)) => return Err(invalid()),
    };
    let Value::Object(detail) = json::parse(row.detail.as_bytes(), ENTRY_BYTES).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    Ok(StoredEntry {
        entry: AuditEntry {
            chain: chain.clone(),
            seq: convert::unsigned(row.seq)?,
            time_ms: convert::unsigned(row.time_ms)?,
            actor,
            action: row.action,
            target,
            detail,
        },
        prev_hash: convert::bytes32(&row.prev_hash)?,
        entry_hash: convert::bytes32(&row.entry_hash)?,
    })
}

impl crate::TenantTx {
    /// Reads up to `limit` (at most 500) entries of this tenant's chain, in order, after position `after_seq`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when a stored entry cannot be read back.
    pub async fn audit_entries(&mut self, after_seq: u64, limit: u32) -> Result<Vec<StoredEntry>, Error> {
        let chain = AuditChain::Tenant(self.tenant_id.clone());
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT seq, time_ms, actor_kind, actor_id, action, target_kind, target_id,
                      detail::text AS "detail!", prev_hash, entry_hash
               FROM app.audit_events
               WHERE tenant_id = $1 AND seq > $2
               ORDER BY seq
               LIMIT $3"#,
            self.tenant,
            convert::ms(after_seq)?,
            i64::from(limit.min(500)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(|row| stored(&chain, row)).collect()
    }

    /// The head of this tenant's chain, or `None` for a tenant that does not exist.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn audit_head(&mut self) -> Result<Option<ChainHead>, Error> {
        let row = sqlx::query!("SELECT seq, head_hash FROM app.audit_chain_heads WHERE tenant_id = $1", self.tenant)
            .fetch_optional(&mut *self.tx)
            .await?;
        row.map(|row| Ok(ChainHead { seq: convert::unsigned(row.seq)?, hash: convert::bytes32(&row.head_hash)? }))
            .transpose()
    }
}
