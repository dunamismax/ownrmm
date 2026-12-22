//! Enrollment tokens and enrollment admission (PR-27 to PR-39, PR-125, PR-159, MT-38, MT-102 to MT-106).
//!
//! Only the SHA-256 of the whole enrollment token string is ever stored (PR-27, Q-46). Token rows are never
//! deleted so PR-35 active-device repeats keep working after a token is spent, expired or revoked.

use std::collections::BTreeMap;
use std::fmt;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::json::Value;

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::devices::{NewDevice, arch_name, os_family_name};
use crate::error::{Error, ErrorKind};
use crate::rules::RuleEvent;
use crate::scope::TenantTx;

/// Default maximum enrollment tokens (active, spent, expired and revoked together) per tenant (MT-104, Q-96).
pub const ENROLLMENT_TOKENS_PER_TENANT: u32 = 1_000;

/// Default maximum devices (active and revoked together) per tenant (MT-104, Q-96).
pub const DEVICES_PER_TENANT: u32 = 10_000;

/// Default page size for listing enrollment tokens (MT-103).
pub const ENROLLMENT_TOKENS_PAGE: u32 = 100;

/// Minimum interval between `device.enroll_refused` audit entries for one token (PR-125, PR-159).
pub const ENROLL_REFUSAL_AUDIT_COOLDOWN_MS: u64 = 60_000;

/// An enrollment token to store (PR-27, PR-28, MT-102).
///
/// `Debug` omits `token_sha256` so no token digest reaches a log (Q-46, PR-144).
#[derive(Clone, PartialEq, Eq)]
pub struct NewEnrollmentToken {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The site of this tenant that devices enrolled with this token belong to.
    pub site: Id,
    /// SHA-256 of the whole enrollment token string (`EnrollmentToken::sha256`, PR-27).
    pub token_sha256: [u8; 32],
    /// Maximum uses allowed: 1 to 10,000 (PR-28).
    pub max_uses: u32,
    /// The operator who created it.
    pub created_by: Id,
    /// When it was created.
    pub created_ms: u64,
    /// When it expires: after `created_ms`.
    pub expires_ms: u64,
}

impl fmt::Debug for NewEnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewEnrollmentToken")
            .field("id", &self.id)
            .field("site", &self.site)
            .field("max_uses", &self.max_uses)
            .field("created_by", &self.created_by)
            .field("created_ms", &self.created_ms)
            .field("expires_ms", &self.expires_ms)
            .finish_non_exhaustive()
    }
}

/// Stored metadata of an enrollment token (MT-102). Never contains the secret token or its hash (Q-46).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentTokenRecord {
    /// The token's identifier.
    pub id: Id,
    /// The site it binds enrolled devices to.
    pub site: Id,
    /// Maximum uses allowed.
    pub max_uses: u32,
    /// Uses spent so far.
    pub uses: u32,
    /// The operator who created it.
    pub created_by: Id,
    /// When it was created.
    pub created_ms: u64,
    /// When it expires.
    pub expires_ms: u64,
    /// When it was revoked, or `None`.
    pub revoked_ms: Option<u64>,
}

/// An enrollment token row locked exclusively (`FOR NO KEY UPDATE`, place 10) for admission (PR-34, MT-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedEnrollmentToken {
    /// Its public metadata.
    pub record: EnrollmentTokenRecord,
    /// When a refusal on this token was last audited (PR-125).
    pub last_refusal_audit_ms: Option<u64>,
}

/// Outcome of creating an enrollment token (MT-102, MT-104, MT-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatedEnrollmentTokenRecord {
    /// The token row was inserted.
    Created(EnrollmentTokenRecord),
    /// The requested `site_id` does not exist in this tenant (`404 not_found`).
    SiteNotFound,
    /// The tenant has reached `enrollment_tokens_per_tenant` (`409 conflict`, MT-104).
    LimitReached,
}

/// Outcome of revoking an enrollment token (MT-102, MT-105, MT-106, PR-113).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokedEnrollmentToken {
    /// Newly revoked; caller writes one `enrollment_token.revoke` audit entry.
    Revoked(EnrollmentTokenRecord),
    /// Already revoked; nothing changed and caller writes no audit entry (MT-72).
    AlreadyRevoked(EnrollmentTokenRecord),
    /// No token of this tenant has that identifier (`404 not_found`).
    NotFound,
}

/// Why an enrollment against an existing token in an active tenant was refused (PR-36, PR-37, PR-159, MT-106).
///
/// The wire response is identical (`403 enrollment_refused`, PR-39); the word is for the audit entry alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnrollmentRefusalReason {
    /// The token is revoked.
    Revoked,
    /// `now_ms >= expires_ms`.
    Expired,
    /// `uses >= max_uses`.
    Exhausted,
    /// The tenant has reached `devices_per_tenant` (MT-104).
    DeviceLimit,
    /// Another device (in any tenant, active or revoked) or a revoked device of this token holds the key.
    KeyTaken,
}

impl EnrollmentRefusalReason {
    /// The word MT-106 and PR-159 record in `device.enroll_refused`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Exhausted => "exhausted",
            Self::DeviceLimit => "device_limit",
            Self::KeyTaken => "key_taken",
        }
    }
}

/// Verified inputs for completing an enrollment under a locked token (PR-31, PR-35 to PR-37, PR-159).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentAdmission {
    /// The identifier to assign if a new device is admitted (PR-37).
    pub device_id: Id,
    /// The verified Ed25519 public key (32 bytes, PR-33).
    pub public_key: [u8; 32],
    /// Untrusted endpoint hostname (at most 255 bytes, PR-31, PR-66).
    pub hostname: String,
    /// Endpoint OS family (PR-31).
    pub os_family: OsFamily,
    /// Endpoint architecture (PR-31).
    pub arch: Arch,
    /// Endpoint agent version string (PR-17, PR-31).
    pub agent_version: String,
    /// Server clock read after locking the tenant and token rows (PR-15, MT-95).
    pub now_ms: u64,
    /// Eight lowercase hex characters of the salted client hash, for `device.enroll_refused` (MT-106).
    pub client_short: String,
    /// Per-tenant device cap (MT-104; default [`DEVICES_PER_TENANT`]).
    pub max_devices: u32,
}

/// Outcome of [`TenantTx::complete_enrollment`] (PR-35 to PR-37, PR-125, PR-159, MT-106).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionOutcome {
    /// PR-37: new device inserted with its key, one token use spent, and `device.enroll` queued on the tx.
    Admitted {
        /// The newly created device.
        device_id: Id,
        /// The site from the token's row (PR-28, PR-159).
        site_id: Id,
        /// The token that admitted it.
        token_id: Id,
    },
    /// PR-35: an active device already enrolled by this exact token holds this public key.
    /// No use was spent and no audit entry was queued.
    Repeated {
        /// The existing device's identifier.
        device_id: Id,
        /// Its site.
        site_id: Id,
        /// The token that enrolled it.
        token_id: Id,
    },
    /// PR-36, PR-37, PR-159: refused with no token use spent and no device created.
    /// When `audited` is `true`, `last_refusal_audit_at` was updated and `device.enroll_refused` was queued
    /// on the tx, so the caller should commit the transaction to persist the audit entry.
    Refused {
        /// The token that was presented.
        token_id: Id,
        /// Why it was refused (audit detail only; wire answer is always `403 enrollment_refused`).
        reason: EnrollmentRefusalReason,
        /// Whether this refusal fell outside PR-125's 60-second cooldown and queued an audit entry.
        audited: bool,
    },
}

fn u32_from_i32(value: i32) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a stored count is negative"))
}

fn i32_from_u32(value: u32) -> Result<i32, Error> {
    i32::try_from(value).map_err(|_| Error::new(ErrorKind::Invalid, "a count is out of range"))
}

impl TenantTx {
    /// Creates an enrollment token under the tenant's exclusive lock, checking that `site` belongs to this
    /// tenant and enforcing `max_tokens` across all token rows in the tenant (MT-102, MT-104, MT-105).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held exclusively or a lock below place 10 is
    /// held, [`ErrorKind::Unique`] when `token_sha256` or `id` is already taken, [`ErrorKind::Check`] when
    /// `max_uses < 1` or `expires_ms <= created_ms`, or another database error.
    pub async fn create_enrollment_token(
        &mut self,
        token: &NewEnrollmentToken,
        max_tokens: u32,
    ) -> Result<CreatedEnrollmentTokenRecord, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let token_uuid = convert::uuid(&token.id)?;
        let site_uuid = convert::uuid(&token.site)?;
        self.held.take(Place::EnrollmentToken, token_uuid, Hold::Exclusive)?;

        let site_exists = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.sites WHERE tenant_id = $1 AND id = $2
               ) AS "exists!""#,
            self.tenant,
            site_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if !site_exists {
            return Ok(CreatedEnrollmentTokenRecord::SiteNotFound);
        }

        let existing = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM app.enrollment_tokens WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if existing >= i64::from(max_tokens) {
            return Ok(CreatedEnrollmentTokenRecord::LimitReached);
        }

        sqlx::query!(
            "INSERT INTO app.enrollment_tokens
                 (id, tenant_id, site_id, token_sha256, max_uses, created_by, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6,
                     'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $8::bigint * interval '1 millisecond')",
            token_uuid,
            self.tenant,
            site_uuid,
            &token.token_sha256[..],
            i32_from_u32(token.max_uses)?,
            convert::uuid(&token.created_by)?,
            convert::ms(token.created_ms)?,
            convert::ms(token.expires_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(CreatedEnrollmentTokenRecord::Created(EnrollmentTokenRecord {
            id: token.id.clone(),
            site: token.site.clone(),
            max_uses: token.max_uses,
            uses: 0,
            created_by: token.created_by.clone(),
            created_ms: token.created_ms,
            expires_ms: token.expires_ms,
            revoked_ms: None,
        }))
    }

    /// Reads one enrollment token of this tenant by identifier, without its hash (MT-102).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn enrollment_token(&mut self, id: &Id) -> Result<Option<EnrollmentTokenRecord>, Error> {
        let row = sqlx::query!(
            r#"SELECT id, site_id, max_uses, uses, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM revoked_at) * 1000)::bigint AS "revoked_ms?"
               FROM app.enrollment_tokens
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(EnrollmentTokenRecord {
                id: convert::id(row.id),
                site: convert::id(row.site_id),
                max_uses: u32_from_i32(row.max_uses)?,
                uses: u32_from_i32(row.uses)?,
                created_by: convert::id(row.created_by),
                created_ms: convert::unsigned(row.created_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
                revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
    }

    /// Lists up to `limit` (at most 200) enrollment tokens of this tenant, ordered `(created_at DESC, id DESC)`
    /// (MT-103). Run inside [`crate::TenantScope::begin_read`] so the cursor lookup and keyset scan read one
    /// snapshot. Optional `site` filters to one site (an unknown or foreign site yields an empty page).
    /// Optional `after` is the UUID of the last token on the previous page (an unknown UUID yields an empty
    /// page; token rows are never deleted).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn enrollment_tokens(
        &mut self,
        site: Option<&Id>,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Vec<EnrollmentTokenRecord>, Error> {
        let limit = i64::from(limit.min(200));
        if limit == 0 {
            return Ok(Vec::new());
        }
        let site_uuid = site.map(convert::uuid).transpose()?;

        let Some(after_id) = after else {
            let rows = sqlx::query!(
                r#"SELECT e.id, e.site_id, e.max_uses, e.uses, e.created_by,
                          (extract(epoch FROM e.created_at) * 1000)::bigint AS "created_ms!",
                          (extract(epoch FROM e.expires_at) * 1000)::bigint AS "expires_ms!",
                          (extract(epoch FROM e.revoked_at) * 1000)::bigint AS "revoked_ms?"
                   FROM app.enrollment_tokens AS e
                   WHERE e.tenant_id = $1
                     AND ($2::uuid IS NULL OR e.site_id = $2)
                   ORDER BY e.created_at DESC, e.id DESC
                   LIMIT $3"#,
                self.tenant,
                site_uuid,
                limit,
            )
            .fetch_all(&mut *self.tx)
            .await?;
            return rows
                .into_iter()
                .map(|row| {
                    Ok(EnrollmentTokenRecord {
                        id: convert::id(row.id),
                        site: convert::id(row.site_id),
                        max_uses: u32_from_i32(row.max_uses)?,
                        uses: u32_from_i32(row.uses)?,
                        created_by: convert::id(row.created_by),
                        created_ms: convert::unsigned(row.created_ms)?,
                        expires_ms: convert::unsigned(row.expires_ms)?,
                        revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
                    })
                })
                .collect();
        };

        let after_uuid = convert::uuid(after_id)?;
        let cursor = sqlx::query!(
            r#"SELECT (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.enrollment_tokens
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            after_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(cursor) = cursor else {
            return Ok(Vec::new());
        };

        let rows = sqlx::query!(
            r#"SELECT e.id, e.site_id, e.max_uses, e.uses, e.created_by,
                      (extract(epoch FROM e.created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM e.expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM e.revoked_at) * 1000)::bigint AS "revoked_ms?"
               FROM app.enrollment_tokens AS e
               WHERE e.tenant_id = $1
                 AND ($2::uuid IS NULL OR e.site_id = $2)
                 AND (e.created_at, e.id) < (
                     'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     $4
                 )
               ORDER BY e.created_at DESC, e.id DESC
               LIMIT $5"#,
            self.tenant,
            site_uuid,
            cursor.created_ms,
            after_uuid,
            limit,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(EnrollmentTokenRecord {
                    id: convert::id(row.id),
                    site: convert::id(row.site_id),
                    max_uses: u32_from_i32(row.max_uses)?,
                    uses: u32_from_i32(row.uses)?,
                    created_by: convert::id(row.created_by),
                    created_ms: convert::unsigned(row.created_ms)?,
                    expires_ms: convert::unsigned(row.expires_ms)?,
                    revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
                })
            })
            .collect()
    }

    /// Revokes an enrollment token under a shared (or exclusive) tenant lock (PR-113, MT-102, MT-105).
    /// Existing devices enrolled by this token are unaffected.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held or a lock below place 10 is held, or a
    /// database error.
    pub async fn revoke_enrollment_token(&mut self, id: &Id, now_ms: u64) -> Result<RevokedEnrollmentToken, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let token_uuid = convert::uuid(id)?;
        self.held.take(Place::EnrollmentToken, token_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT id, site_id, max_uses, uses, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM revoked_at) * 1000)::bigint AS "revoked_ms?"
               FROM app.enrollment_tokens
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            token_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(RevokedEnrollmentToken::NotFound);
        };
        let mut record = EnrollmentTokenRecord {
            id: convert::id(row.id),
            site: convert::id(row.site_id),
            max_uses: u32_from_i32(row.max_uses)?,
            uses: u32_from_i32(row.uses)?,
            created_by: convert::id(row.created_by),
            created_ms: convert::unsigned(row.created_ms)?,
            expires_ms: convert::unsigned(row.expires_ms)?,
            revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
        };
        if record.revoked_ms.is_some() {
            return Ok(RevokedEnrollmentToken::AlreadyRevoked(record));
        }
        sqlx::query!(
            "UPDATE app.enrollment_tokens
             SET revoked_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL",
            self.tenant,
            token_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        record.revoked_ms = Some(now_ms);
        Ok(RevokedEnrollmentToken::Revoked(record))
    }

    /// Locks an enrollment token by its SHA-256 (`FOR NO KEY UPDATE`, place 10) for enrollment admission
    /// (PR-34, MT-38, MT-105). The caller has already locked the tenant row (`lock_tenant(Hold::Shared)`) and
    /// confirmed it is not archived, and reads its clock after this returns before calling
    /// [`TenantTx::complete_enrollment`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held or a lock at or below place 10 prevents an
    /// ordered lookup, or a database error.
    pub async fn lock_enrollment_token_by_hash(
        &mut self,
        token_sha256: &[u8; 32],
    ) -> Result<Option<LockedEnrollmentToken>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::EnrollmentToken)?;
        let row = sqlx::query!(
            r#"SELECT id, site_id, max_uses, uses, created_by,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM revoked_at) * 1000)::bigint AS "revoked_ms?",
                      (extract(epoch FROM last_refusal_audit_at) * 1000)::bigint AS "last_refusal_audit_ms?"
               FROM app.enrollment_tokens
               WHERE tenant_id = $1 AND token_sha256 = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            &token_sha256[..],
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        self.held.take(Place::EnrollmentToken, row.id, Hold::Exclusive)?;
        Ok(Some(LockedEnrollmentToken {
            record: EnrollmentTokenRecord {
                id: convert::id(row.id),
                site: convert::id(row.site_id),
                max_uses: u32_from_i32(row.max_uses)?,
                uses: u32_from_i32(row.uses)?,
                created_by: convert::id(row.created_by),
                created_ms: convert::unsigned(row.created_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
                revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
            },
            last_refusal_audit_ms: row.last_refusal_audit_ms.map(convert::unsigned).transpose()?,
        }))
    }

    /// Runs PR-35 to PR-37 and PR-159 in exact order under the locked tenant (place 8) and enrollment token
    /// (place 10):
    ///
    /// 1. PR-35 active repeat: lock any device enrolled by this token holding `public_key` (`FOR NO KEY UPDATE`,
    ///    place 11); if active, return [`AdmissionOutcome::Repeated`] with no use spent and no audit entry.
    /// 2. PR-36 same-token revoked device: if that matching device is revoked, refuse `KeyTaken`.
    /// 3. PR-37 token checks: `Revoked` → `Expired` (`now_ms >= expires_ms`) → `Exhausted` (`uses >= max_uses`).
    /// 4. MT-104 per-tenant device cap: refuse `DeviceLimit` if `count >= max_devices`.
    /// 5. PR-36 / PR-37 / MT-38 insert: insert into `device_keys` (`ON CONFLICT (public_key) DO NOTHING`) and
    ///    `devices` (populating `hostname`, `os_family`, `arch`, `agent_version`), spend one token use, and
    ///    queue `device.enroll`; on key conflict, refuse `KeyTaken` without aborting the transaction.
    ///
    /// Every refusal leaves `uses` untouched and queues `device.enroll_refused` at most once every 60,000 ms
    /// per token (PR-125, PR-159).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant or token lock is missing or a lock below place 11 is held,
    /// [`ErrorKind::Check`] when an endpoint string exceeds a column limit, or another database error.
    pub async fn complete_enrollment(
        &mut self,
        token: &LockedEnrollmentToken,
        admission: &EnrollmentAdmission,
    ) -> Result<AdmissionOutcome, Error> {
        let token_uuid = convert::uuid(&token.record.id)?;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.require_exclusive(Place::EnrollmentToken, token_uuid)?;

        // Steps 1 & 2 (PR-35 active repeat / PR-36 same-token revoked device): lock the matching device row
        // so a concurrent device revocation serializes cleanly at place 11 (MT-105).
        self.held.check_unknown_key(Place::Device)?;
        let existing = sqlx::query!(
            r#"SELECT d.id, d.site_id, d.revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices AS d
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               WHERE d.tenant_id = $1 AND d.enrollment_token_id = $2 AND k.public_key = $3
               FOR NO KEY UPDATE OF d"#,
            self.tenant,
            token_uuid,
            &admission.public_key[..],
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if let Some(existing) = existing {
            self.held.take(Place::Device, existing.id, Hold::Exclusive)?;
            if !existing.revoked {
                return Ok(AdmissionOutcome::Repeated {
                    device_id: convert::id(existing.id),
                    site_id: convert::id(existing.site_id),
                    token_id: token.record.id.clone(),
                });
            }
            return self
                .record_enrollment_refusal(
                    token,
                    EnrollmentRefusalReason::KeyTaken,
                    &admission.client_short,
                    admission.now_ms,
                )
                .await;
        }

        // Step 3 (PR-37, PR-159): revoked -> expired -> exhausted.
        if token.record.revoked_ms.is_some() {
            return self
                .record_enrollment_refusal(
                    token,
                    EnrollmentRefusalReason::Revoked,
                    &admission.client_short,
                    admission.now_ms,
                )
                .await;
        }
        if admission.now_ms >= token.record.expires_ms {
            return self
                .record_enrollment_refusal(
                    token,
                    EnrollmentRefusalReason::Expired,
                    &admission.client_short,
                    admission.now_ms,
                )
                .await;
        }
        if token.record.uses >= token.record.max_uses {
            return self
                .record_enrollment_refusal(
                    token,
                    EnrollmentRefusalReason::Exhausted,
                    &admission.client_short,
                    admission.now_ms,
                )
                .await;
        }

        // Step 4 (MT-104, PR-159): per-tenant device cap (active and revoked together).
        let device_count =
            sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.devices WHERE tenant_id = $1"#, self.tenant)
                .fetch_one(&mut *self.tx)
                .await?;
        if device_count >= i64::from(admission.max_devices) {
            return self
                .record_enrollment_refusal(
                    token,
                    EnrollmentRefusalReason::DeviceLimit,
                    &admission.client_short,
                    admission.now_ms,
                )
                .await;
        }

        // Step 5 (PR-36, PR-37, MT-38): atomic device + key insert with ON CONFLICT (public_key) DO NOTHING.
        let new_device = NewDevice {
            id: admission.device_id.clone(),
            site: token.record.site.clone(),
            public_key: admission.public_key,
            enrollment_token: Some(token.record.id.clone()),
            enrolled_ms: admission.now_ms,
            hostname: Some(admission.hostname.clone()),
            os_family: Some(admission.os_family),
            os_version: None,
            arch: Some(admission.arch),
            agent_version: Some(admission.agent_version.clone()),
        };
        if !self.insert_device(&new_device).await? {
            return self
                .record_enrollment_refusal(
                    token,
                    EnrollmentRefusalReason::KeyTaken,
                    &admission.client_short,
                    admission.now_ms,
                )
                .await;
        }

        // Spend one use on the already-locked token row (place 10 is already held exclusively).
        let spent = sqlx::query!(
            "UPDATE app.enrollment_tokens
             SET uses = uses + 1
             WHERE tenant_id = $1 AND id = $2 AND uses < max_uses",
            self.tenant,
            token_uuid,
        )
        .execute(&mut *self.tx)
        .await?;
        if spent.rows_affected() != 1 {
            return Err(Error::new(ErrorKind::Invalid, "an enrollment token's use could not be spent"));
        }

        // Queue device.enroll in this tenant's audit chain (MT-46, MT-106, PR-159).
        self.audit(AuditRecord {
            time_ms: admission.now_ms,
            actor: AuditActor::Device(admission.device_id.clone()),
            action: "device.enroll".to_owned(),
            target: Some(("device".to_owned(), Some(admission.device_id.clone()))),
            detail: BTreeMap::from([
                ("agent_version".to_owned(), Value::Str(admission.agent_version.clone())),
                ("arch".to_owned(), Value::Str(arch_name(admission.arch).to_owned())),
                ("enrollment_token_id".to_owned(), Value::Str(token.record.id.as_str().to_owned())),
                ("os_family".to_owned(), Value::Str(os_family_name(admission.os_family).to_owned())),
                ("site_id".to_owned(), Value::Str(token.record.site.as_str().to_owned())),
            ]),
        });
        // MT-152: only an admission sets rules off. A repeat (PR-35) returned above.
        self.rule_events.push((RuleEvent::Enrollment { device: admission.device_id.clone() }, admission.now_ms));

        Ok(AdmissionOutcome::Admitted {
            device_id: admission.device_id.clone(),
            site_id: token.record.site.clone(),
            token_id: token.record.id.clone(),
        })
    }

    async fn record_enrollment_refusal(
        &mut self,
        token: &LockedEnrollmentToken,
        reason: EnrollmentRefusalReason,
        client_short: &str,
        now_ms: u64,
    ) -> Result<AdmissionOutcome, Error> {
        let audited = token
            .last_refusal_audit_ms
            .is_none_or(|last| last.checked_add(ENROLL_REFUSAL_AUDIT_COOLDOWN_MS).is_some_and(|due| now_ms >= due));
        if audited {
            sqlx::query!(
                "UPDATE app.enrollment_tokens
                 SET last_refusal_audit_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                convert::uuid(&token.record.id)?,
                convert::ms(now_ms)?,
            )
            .execute(&mut *self.tx)
            .await?;
            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::System,
                action: "device.enroll_refused".to_owned(),
                target: Some(("enrollment_token".to_owned(), Some(token.record.id.clone()))),
                detail: BTreeMap::from([
                    ("client".to_owned(), Value::Str(client_short.to_owned())),
                    ("reason".to_owned(), Value::Str(reason.as_str().to_owned())),
                ]),
            });
        }
        Ok(AdmissionOutcome::Refused { token_id: token.record.id.clone(), reason, audited })
    }
}
