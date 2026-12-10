//! `TenantScope`: the only way to a tenant-owned table (MT-24 to MT-28).

use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;
use sqlx::{Postgres, Transaction};

use crate::audit::{self, AuditRecord};
use crate::convert;
use crate::cross_tenant::{self, Claimed};
use crate::db::Db;
use crate::error::{Error, ErrorKind};

/// What an operator is in one tenant (D-7, MT-5, MT-66).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Every tenant, and the platform. A tenant role the same operator holds is ignored (MT-66).
    SuperAdmin,
    /// Everything inside this tenant.
    TenantAdmin,
    /// Devices, approved scripts, patches, RustDesk, and a shell where the tenant allows it.
    Technician,
    /// Read-only.
    Auditor,
}

impl Role {
    pub(crate) fn from_tenant_role(text: &str) -> Result<Self, Error> {
        match text {
            "tenant_admin" => Ok(Self::TenantAdmin),
            "technician" => Ok(Self::Technician),
            "auditor" => Ok(Self::Auditor),
            _ => Err(Error::new(ErrorKind::Invalid, "a stored role is not one of the three")),
        }
    }
}

/// A value that names one tenant, made only in the five ways MT-26 allows. Each constructor says which.
///
/// Nothing an agent sends is ever used as the tenant, and an operator's request names its tenant only after
/// [`TenantScope::for_operator`] has confirmed, for that request, that the operator holds a role there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantScope {
    tenant_id: Id,
    tenant: Uuid,
    role: Option<Role>,
    read_only: bool,
}

impl TenantScope {
    fn new(tenant_id: Id, role: Option<Role>, read_only: bool) -> Result<Self, Error> {
        let tenant = convert::uuid(&tenant_id)?;
        Ok(Self { tenant_id, tenant, role, read_only })
    }

    /// MT-26, way 1: an authenticated operator, and a tenant in which they hold a role, or any tenant for a
    /// `super_admin`. `None` is every other case, and the server answers each of them `404` (MT-65): a tenant
    /// that does not exist, one the operator has no role in, an archived one for anyone but a `super_admin`,
    /// and a disabled operator. The caller has authenticated the operator; this is asked on every request and
    /// its answer is never kept in a session (MT-37).
    ///
    /// A `super_admin` opens an archived tenant only to read (MT-7).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn for_operator(db: &Db, operator: &Id, tenant: &Id) -> Result<Option<Self>, Error> {
        let operator_uuid = convert::uuid(operator)?;
        let row = sqlx::query!(
            r#"SELECT is_super_admin, disabled_at IS NOT NULL AS "disabled!" FROM app.operators WHERE id = $1"#,
            operator_uuid
        )
        .fetch_optional(&db.pool)
        .await?;
        let Some(row) = row.filter(|row| !row.disabled) else {
            return Ok(None);
        };
        if row.is_super_admin {
            // A super_admin may open any tenant that exists. Whether it exists, and whether it is archived, is
            // read inside that tenant's own scope.
            let probe = Self::new(tenant.clone(), Some(Role::SuperAdmin), true)?;
            let mut tx = probe.begin(db).await?;
            let Some(found) = tx.tenant().await? else {
                return Ok(None);
            };
            return Ok(Some(Self::new(tenant.clone(), Some(Role::SuperAdmin), found.archived)?));
        }
        for held in cross_tenant::operator_tenants(db, operator).await? {
            if held.tenant == *tenant {
                return Ok(Some(Self::new(held.tenant, Some(held.role), false)?));
            }
        }
        Ok(None)
    }

    /// MT-26, way 2: an authenticated device. The tenant is found from the device's own identifier (MT-39);
    /// the agent never names it. `None` for an unknown device and for a device of an archived tenant. For the
    /// agent listener alone.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn for_device(db: &Db, device: &Id) -> Result<Option<Self>, Error> {
        cross_tenant::device_tenant(db, device).await?.map(|tenant| Self::new(tenant, None, false)).transpose()
    }

    /// MT-26, way 3: an enrollment token, by its SHA-256 (MT-38). `None` for an unknown token and for a token
    /// of an archived tenant. The caller then locks the token's row inside the scope, which is what makes this
    /// lookup safe to act on.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn for_enrollment_token(db: &Db, token_sha256: &[u8; 32]) -> Result<Option<Self>, Error> {
        cross_tenant::enrollment_token_tenant(db, token_sha256)
            .await?
            .map(|tenant| Self::new(tenant, None, false))
            .transpose()
    }

    /// MT-26, way 4: a pair that a sweep returned (MT-41).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] if the identifier is not a UUID, which no sweep returns.
    pub fn for_claimed(claimed: &Claimed) -> Result<Self, Error> {
        Self::new(claimed.tenant.clone(), None, false)
    }

    /// MT-26, way 5: a tenant that is being created in this transaction, by a `super_admin`, under an
    /// identifier the server has just made (MT-43). [`TenantTx::create_tenant`] is what the transaction then
    /// does.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] if the identifier is not a UUID.
    pub fn for_new_tenant(_by: &SuperAdminView, tenant: &Id) -> Result<Self, Error> {
        Self::new(tenant.clone(), Some(Role::SuperAdmin), false)
    }

    /// The tenant.
    #[must_use]
    pub fn tenant(&self) -> &Id {
        &self.tenant_id
    }

    /// The operator's role here, for a scope an operator opened.
    #[must_use]
    pub fn role(&self) -> Option<Role> {
        self.role
    }

    /// Whether transactions of this scope can only read: an archived tenant (MT-7).
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Begins a transaction in this tenant. The first statement sets `app.tenant_id` for this transaction alone
    /// (MT-24): never for the session, because a pooled connection is handed to the next request with its
    /// session settings intact.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn begin(&self, db: &Db) -> Result<TenantTx, Error> {
        let mut tx = db.pool.begin().await?;
        sqlx::query!("SELECT set_config('app.tenant_id', $1, true) AS tenant", self.tenant_id.as_str())
            .fetch_one(&mut *tx)
            .await?;
        if self.read_only {
            sqlx::query!("SELECT set_config('transaction_read_only', 'on', true) AS read_only")
                .fetch_one(&mut *tx)
                .await?;
        }
        Ok(TenantTx {
            tx,
            tenant: self.tenant,
            tenant_id: self.tenant_id.clone(),
            tenant_audit: Vec::new(),
            platform_audit: Vec::new(),
        })
    }
}

/// A transaction inside one tenant. Every statement it runs names the tenant in its own `WHERE` clause as well
/// (MT-27); row-level security is the second barrier, not the first.
///
/// Dropping it without [`TenantTx::commit`] rolls everything back, the audit entries included.
pub struct TenantTx {
    pub(crate) tx: Transaction<'static, Postgres>,
    pub(crate) tenant: Uuid,
    pub(crate) tenant_id: Id,
    tenant_audit: Vec<AuditRecord>,
    platform_audit: Vec<AuditRecord>,
}

impl std::fmt::Debug for TenantTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantTx")
            .field("tenant", &self.tenant_id)
            .field("audit_entries", &(self.tenant_audit.len() + self.platform_audit.len()))
            .finish_non_exhaustive()
    }
}

impl TenantTx {
    /// The tenant this transaction works in.
    #[must_use]
    pub fn tenant_id(&self) -> &Id {
        &self.tenant_id
    }

    /// Records an action in this tenant's audit chain. The entry is written when the transaction commits, in
    /// the same transaction as the action, so the two happen together or not at all (MT-46).
    pub fn audit(&mut self, record: AuditRecord) {
        self.tenant_audit.push(record);
    }

    /// Records an event that belongs to no tenant in the platform's chain (MT-45), with this transaction.
    pub fn platform_audit(&mut self, record: AuditRecord) {
        self.platform_audit.push(record);
    }

    /// Writes the audit entries and commits. Appending is the last step before the commit, so a chain's head
    /// is locked for an instant; the tenant's head is locked before the platform's (MT-47).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Audit`] when an entry has no canonical form or the tenant has no chain, or a database
    /// error. In every case nothing of the transaction is kept.
    pub async fn commit(mut self) -> Result<(), Error> {
        audit::append_tenant(&mut self.tx, self.tenant, &self.tenant_id, &self.tenant_audit).await?;
        audit::append_platform(&mut self.tx, &self.platform_audit).await?;
        self.tx.commit().await?;
        Ok(())
    }
}

/// Proof that a request comes from an active `super_admin`'s session: what the views across tenants take
/// (MT-44), and what creating a tenant takes (MT-43).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperAdminView {
    pub(crate) operator: Id,
    pub(crate) session: Id,
}

impl SuperAdminView {
    /// `None` unless `operator` is a `super_admin` who is not disabled and `session` is a session of theirs
    /// that is not revoked. The caller has authenticated the session, its expiry included.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn for_session(db: &Db, operator: &Id, session: &Id) -> Result<Option<Self>, Error> {
        let found = sqlx::query_scalar!(
            r#"SELECT true AS "found!"
               FROM app.operators AS o
               JOIN app.sessions AS s ON s.operator_id = o.id
               WHERE o.id = $1 AND s.id = $2 AND o.is_super_admin AND o.disabled_at IS NULL
                 AND s.revoked_at IS NULL"#,
            convert::uuid(operator)?,
            convert::uuid(session)?,
        )
        .fetch_optional(&db.pool)
        .await?;
        Ok(found.map(|_| Self { operator: operator.clone(), session: session.clone() }))
    }

    /// The operator.
    #[must_use]
    pub fn operator(&self) -> &Id {
        &self.operator
    }
}
