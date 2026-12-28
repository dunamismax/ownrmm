//! A tenant's root key and key list, and the statement a job was signed with (`docs/spec/multi-tenancy.md`, `MT-163`,
//! `MT-164`; `docs/spec/signed-intent.md`, `SI-51`).

use std::collections::BTreeMap;
use std::fmt;

use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::credentials::{CredentialError, Sealed, SealedPlace, SealingKeys};
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// What the server keeps of who may sign for a tenant (`MT-163`). Every member is public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSigning {
    /// The 32 bytes of the tenant's root public key.
    pub root_key: [u8; 32],
    /// The key list's envelope, as text.
    pub key_list: String,
    /// The list's serial.
    pub serial: u64,
    /// When the list ends.
    pub expires_ms: u64,
}

/// The tenant's signed protection exceptions list (`MT-280`, `MT-285`, `PF-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantProtectionExceptions {
    /// Canonical `ownrmm.v1.protection` `kind = "tenant"` envelope JSON text.
    pub exceptions_list: String,
    /// Signer timestamp (`signed_ms`) from the stored list.
    pub signed_ms: u64,
}

/// The tenant's settings that say who may sign, and whether it is in signed-script mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSigningSettings {
    /// `tenant_settings.signed_script_mode`: what the server records, and not a fact about any PC (`SI-38`).
    pub signed_script_mode: bool,
    /// The root key and the list, if the tenant has them.
    pub signing: Option<TenantSigning>,
}

/// Maximum number of cancelled job identifiers collected in memory for post-commit `output_hub` notification
/// when enabling signed-script mode (`MT-278`, item 3; open streams beyond this cap fall back to periodic status checks).
const CANCELLED_NOTIFY_CAP: usize = 1024;

/// Maximum waiting unsigned script jobs locked and cancelled per SQL statement (`MT-23`, `MT-278`, item 1).
const CANCEL_BATCH_SIZE: i64 = 500;

/// Outcome of [`TenantTx::require_signatures`] (`MT-166`, `MT-278`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequireSignaturesOutcome {
    /// Total number of waiting (`queued`) unsigned script jobs cancelled in the same transaction (`0` when `required == false`).
    pub unsigned_jobs_cancelled: u64,
    /// Up to `CANCELLED_NOTIFY_CAP` cancelled job identifiers for post-commit `output_hub` notification.
    pub cancelled_job_ids: Vec<Id>,
}

/// What a job was signed with, stored beside it (`SI-51`, item 3; `MT-279`).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSignature {
    /// Short 16-hex identifier of the signing operator key (`Envelope::key_id`, `MT-279`).
    pub signed_key_id: String,
    /// The statement's envelope, as text.
    pub statement: String,
    /// The sealed salt of its secret parameters, when it has any ([`seal_statement_salt`]).
    pub salt_sealed: Option<Sealed>,
}

impl fmt::Debug for SealedSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedSignature")
            .field("signed_key_id", &self.signed_key_id)
            .field("statement_bytes", &self.statement.len())
            .field("has_salt", &self.salt_sealed.is_some())
            .finish()
    }
}

/// The signature of each job of one request, by the job's identifier.
pub type JobSignatures = BTreeMap<Id, SealedSignature>;

/// Seals a statement's salt for its job (`SI-18`, `PR-144`).
///
/// # Errors
///
/// [`CredentialError::Sealed`] when the cipher refuses.
pub fn seal_statement_salt(
    keys: &SealingKeys,
    job_id: &Id,
    nonce: [u8; 24],
    salt: &[u8; 32],
) -> Result<Sealed, CredentialError> {
    keys.seal(SealedPlace::JobStatementSalt, job_id, nonce, salt)
}

fn signing_from_row(
    root_key: Option<Vec<u8>>,
    key_list: Option<String>,
    serial: Option<i64>,
    expires_ms: Option<i64>,
) -> Result<Option<TenantSigning>, Error> {
    let (Some(root_key), Some(key_list), Some(serial), Some(expires_ms)) = (root_key, key_list, serial, expires_ms)
    else {
        return Ok(None);
    };
    let root_key = <[u8; 32]>::try_from(root_key)
        .map_err(|_| Error::new(ErrorKind::Invalid, "a stored root key is not 32 bytes"))?;
    Ok(Some(TenantSigning {
        root_key,
        key_list,
        serial: convert::unsigned(serial)?,
        expires_ms: convert::unsigned(expires_ms)?,
    }))
}

impl TenantTx {
    /// Reads who may sign for this tenant. It takes no lock: whoever changes it holds the tenant's row exclusively
    /// (`MT-163`), so a transaction that holds that row shared reads what will stay true until it ends.
    ///
    /// # Errors
    ///
    /// A database or stored-value error.
    pub async fn tenant_signing(&mut self) -> Result<Option<TenantSigningSettings>, Error> {
        let row = sqlx::query!(
            r#"SELECT signed_script_mode, signing_root_key, signing_key_list, signing_list_serial,
                      round(extract(epoch FROM signing_list_expires_at) * 1000)::bigint AS "expires_ms"
               FROM app.tenant_settings
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(TenantSigningSettings {
                signed_script_mode: row.signed_script_mode,
                signing: signing_from_row(
                    row.signing_root_key,
                    row.signing_key_list,
                    row.signing_list_serial,
                    row.expires_ms,
                )?,
            })
        })
        .transpose()
    }

    /// Stores a tenant's root key and key list, with the short names of the keys that may sign scripts, for the sweep of
    /// `MT-170` (`MT-163`, item 2). The caller holds the tenant's row exclusively, has
    /// read [`TenantTx::tenant_signing`] under it, has judged the new list, and writes the audit entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row, [`ErrorKind::Check`] for a value the table refuses, or a
    /// database error.
    pub async fn store_tenant_signing(
        &mut self,
        signing: &TenantSigning,
        key_ids: &[String],
        now_ms: u64,
    ) -> Result<(), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;
        sqlx::query!(
            r#"UPDATE app.tenant_settings
               SET signing_root_key = $2,
                   signing_key_list = $3,
                   signing_list_serial = $4,
                   signing_list_expires_at = 'epoch'::timestamptz + $5::bigint * interval '1 millisecond',
                   signing_key_ids = $7,
                   updated_at = 'epoch'::timestamptz + $6::bigint * interval '1 millisecond'
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
            &signing.root_key[..],
            signing.key_list,
            convert::ms(signing.serial)?,
            convert::ms(signing.expires_ms)?,
            convert::ms(now_ms)?,
            key_ids,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Reads the tenant's stored protection exceptions list, if any (`MT-280`, `MT-281`, `PF-13`).
    ///
    /// # Errors
    ///
    /// A database or stored-value error.
    pub async fn protection_exceptions(&mut self) -> Result<Option<TenantProtectionExceptions>, Error> {
        let row = sqlx::query!(
            r#"SELECT protection_exceptions, protection_exceptions_signed_ms
               FROM app.tenant_settings
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        match row.and_then(|r| r.protection_exceptions.zip(r.protection_exceptions_signed_ms)) {
            Some((exceptions_list, signed_ms)) => {
                Ok(Some(TenantProtectionExceptions { exceptions_list, signed_ms: convert::unsigned(signed_ms)? }))
            }
            None => Ok(None),
        }
    }

    /// Stores a tenant's protection exceptions list when its `signed_ms` is strictly greater than any stored list
    /// (`MT-280`, `MT-285` item 1, `PF-13` item 1). Returns `false` if the stored list has `signed_ms >=` the new one.
    /// The caller holds the tenant's row exclusively and writes the audit entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row, [`ErrorKind::Check`] for a value the table refuses, or a
    /// database error.
    pub async fn store_protection_exceptions(
        &mut self,
        exceptions_list: &str,
        signed_ms: u64,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;
        let updated = sqlx::query!(
            r#"UPDATE app.tenant_settings
               SET protection_exceptions = $2,
                   protection_exceptions_signed_ms = $3,
                   updated_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
               WHERE tenant_id = $1 AND id = $1
                 AND (protection_exceptions_signed_ms IS NULL OR protection_exceptions_signed_ms < $3)"#,
            self.tenant,
            exceptions_list,
            convert::ms(signed_ms)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(updated.rows_affected() == 1)
    }

    /// Writes whether the tenant requires signatures (`MT-166`, `MT-278`). The caller holds the tenant's row
    /// exclusively, has read [`TenantTx::tenant_signing`] under it, and writes the audit entry.
    ///
    /// When `required` is `true`, cancels every waiting (`queued`) unsigned script job of this tenant in
    /// ascending `id` chunks of up to 500 rows under `Place::Job` (place 12) before taking `Place::TenantSettings`
    /// (place 13) (`MT-23`, `MT-95`, `MT-278`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] without the tenant's row or out of lock order, or a database error.
    pub async fn require_signatures(
        &mut self,
        required: bool,
        actor: &Id,
        now_ms: u64,
    ) -> Result<RequireSignaturesOutcome, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let now = convert::ms(now_ms)?;
        let mut unsigned_jobs_cancelled: u64 = 0;
        let mut cancelled_job_ids = Vec::new();
        if required {
            let actor_uuid = convert::uuid(actor)?;
            self.held.take_batch(Place::Job, Hold::Exclusive)?;
            let mut last_id: Option<Uuid> = None;
            loop {
                let batch = sqlx::query_scalar!(
                    r#"WITH targets AS MATERIALIZED (
                           SELECT j.id,
                                  greatest(j.created_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond') AS at
                           FROM app.jobs AS j
                           WHERE j.tenant_id = $1
                             AND j.kind = 'script'
                             AND j.state = 'queued'
                             AND j.statement IS NULL
                             AND j.cancelled_at IS NULL
                             AND ($2::uuid IS NULL OR j.id > $2)
                           ORDER BY j.id
                           LIMIT $5
                           FOR NO KEY UPDATE OF j
                       )
                       UPDATE app.jobs AS j
                       SET state = 'cancelled',
                           cancelled_by = $3,
                           cancelled_at = targets.at,
                           finished_at = targets.at,
                           cancel_resolved_at = targets.at,
                           secret_env_sealed = NULL,
                           secret_key_version = NULL,
                           secret_retry_after = NULL,
                           lease_until = NULL
                       FROM targets
                       WHERE j.tenant_id = $1 AND j.id = targets.id
                       RETURNING j.id"#,
                    self.tenant,
                    last_id,
                    actor_uuid,
                    now,
                    CANCEL_BATCH_SIZE,
                )
                .fetch_all(&mut *self.tx)
                .await?;
                let batch_len = batch.len();
                unsigned_jobs_cancelled =
                    unsigned_jobs_cancelled.saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));
                if let Some(max_id) = batch.iter().max().copied() {
                    last_id = Some(max_id);
                }
                if cancelled_job_ids.len() < CANCELLED_NOTIFY_CAP {
                    let room = CANCELLED_NOTIFY_CAP - cancelled_job_ids.len();
                    cancelled_job_ids.extend(batch.into_iter().take(room).map(convert::id));
                }
                if i64::try_from(batch_len).unwrap_or(i64::MAX) < CANCEL_BATCH_SIZE {
                    break;
                }
            }
        }
        self.held.take(Place::TenantSettings, self.tenant, Hold::Exclusive)?;
        sqlx::query!(
            r#"UPDATE app.tenant_settings
               SET signed_script_mode = $2,
                   updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
               WHERE tenant_id = $1 AND id = $1"#,
            self.tenant,
            required,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(RequireSignaturesOutcome { unsigned_jobs_cancelled, cancelled_job_ids })
    }

    /// Puts a signature beside a job that this transaction has just inserted. No lock is noted: nobody can wait for a
    /// row that is not committed (`MT-95`, "Rows of one kind").
    pub(crate) async fn store_job_signature(&mut self, job: &Id, signature: &SealedSignature) -> Result<(), Error> {
        let version = signature
            .salt_sealed
            .as_ref()
            .map(|sealed| i32::try_from(sealed.key_version))
            .transpose()
            .map_err(|_| Error::new(ErrorKind::Invalid, "a sealing key version is out of range"))?;
        // The salt is sealed under the version that `secret_key_version` names: one column says it for both.
        let stored = sqlx::query!(
            r#"UPDATE app.jobs
               SET statement = $3, statement_salt_sealed = $4, signed_key_id = $6
               WHERE tenant_id = $1 AND id = $2
                 AND state = 'queued' AND statement IS NULL AND signed_key_id IS NULL
                 AND ($5::integer IS NULL OR secret_key_version = $5)
                 AND ($4::bytea IS NULL) = (secret_env_sealed IS NULL)"#,
            self.tenant,
            convert::uuid(job)?,
            signature.statement,
            signature.salt_sealed.as_ref().map(|sealed| sealed.bytes.as_slice()),
            version,
            signature.signed_key_id,
        )
        .execute(&mut *self.tx)
        .await?;
        if stored.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Invalid, "a signature does not go with its job"))
        }
    }

    /// The jobs that an operator's request made, in ascending order of device (`PR-158`, `MT-164`, item 5): what
    /// answers a run whose first answer was lost.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn jobs_of_request(&mut self, author: &Id, request_id: &Id) -> Result<Vec<Id>, Error> {
        let found = sqlx::query_scalar!(
            "SELECT id FROM app.jobs
             WHERE tenant_id = $1 AND author_operator_id = $2 AND request_id = $3
             ORDER BY device_id, id",
            self.tenant,
            convert::uuid(author)?,
            convert::uuid(request_id)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(found.into_iter().map(convert::id).collect())
    }

    /// The name and the public key of each of these devices, and the name of its site, in ascending order of
    /// identifier: what a signing request says about its PCs (`MT-164`, item 2). A device with no name, or none of
    /// this tenant, is left out.
    ///
    /// # Errors
    ///
    /// A database or stored-value error.
    pub async fn signing_devices(&mut self, device_ids: &[Id]) -> Result<Vec<SigningDevice>, Error> {
        let uuids = device_ids.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT d.id, d.hostname AS "hostname!", k.public_key, s.name AS site
               FROM app.devices AS d
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
               WHERE d.tenant_id = $1 AND d.id = ANY($2) AND d.hostname IS NOT NULL
               ORDER BY d.id"#,
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let public_key = <[u8; 32]>::try_from(row.public_key)
                    .map_err(|_| Error::new(ErrorKind::Invalid, "a stored device key is not 32 bytes"))?;
                Ok(SigningDevice { id: convert::id(row.id), hostname: row.hostname, public_key, site: row.site })
            })
            .collect()
    }
}

/// What a signing request says about one PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningDevice {
    /// The device.
    pub id: Id,
    /// The name it reported last.
    pub hostname: String,
    /// Its public key (`D-11`).
    pub public_key: [u8; 32],
    /// Its site's name.
    pub site: String,
}
