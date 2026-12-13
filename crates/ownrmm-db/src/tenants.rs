//! Tenants and sites.

use std::collections::BTreeMap;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::Error;
use crate::scope::TenantTx;

/// A tenant (MT-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenant {
    /// Its identifier.
    pub id: Id,
    /// Its name.
    pub name: String,
    /// When it was created.
    pub created_ms: u64,
    /// Whether it is archived, which is not reversible (MT-7).
    pub archived: bool,
}

/// A site of a tenant (MT-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Its identifier.
    pub id: Id,
    /// Its name, unique in its tenant.
    pub name: String,
}

impl TenantTx {
    /// Creates this transaction's tenant: its row, its settings row and the head of its audit chain, with the
    /// chain's first entry and the platform's record of the same event (MT-43, MT-45, MT-47). The scope must
    /// come from [`crate::TenantScope::for_new_tenant`].
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::Unique`] when the tenant exists already, or another database error.
    pub async fn create_tenant(&mut self, name: &str, by: &Id, now_ms: u64) -> Result<(), Error> {
        let now = convert::ms(now_ms)?;
        // A row this transaction inserts is its own until it commits.
        self.held.take(Place::Tenant, self.tenant, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.tenants (id, name, created_at)
             VALUES ($1, $2, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')",
            self.tenant,
            name,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        sqlx::query!(
            "INSERT INTO app.tenant_settings (id, tenant_id, updated_at)
             VALUES ($1, $1, 'epoch'::timestamptz + $2::bigint * interval '1 millisecond')",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        sqlx::query!("INSERT INTO app.audit_chain_heads (id, tenant_id) VALUES ($1, $1)", self.tenant)
            .execute(&mut *self.tx)
            .await?;
        let record = AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(by.clone()),
            action: "tenant.create".to_owned(),
            target: Some(("tenant".to_owned(), Some(self.tenant_id.clone()))),
            detail: BTreeMap::from([("name".to_owned(), Value::Str(name.to_owned()))]),
        };
        self.audit(record.clone());
        self.platform_audit(record);
        Ok(())
    }

    /// This transaction's tenant, or `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant(&mut self) -> Result<Option<Tenant>, Error> {
        let row = sqlx::query!(
            r#"SELECT name, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      archived_at IS NOT NULL AS "archived!"
               FROM app.tenants
               WHERE id = $1"#,
            self.tenant
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(Tenant {
                id: self.tenant_id.clone(),
                name: row.name,
                created_ms: convert::unsigned(row.created_ms)?,
                archived: row.archived,
            })
        })
        .transpose()
    }

    /// Creates a site. The caller records the action with [`TenantTx::audit`].
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::Unique`] when the tenant has a site of that name, or another database error.
    pub async fn create_site(&mut self, id: &Id, name: &str, now_ms: u64) -> Result<(), Error> {
        sqlx::query!(
            "INSERT INTO app.sites (id, tenant_id, name, created_at)
             VALUES ($1, $2, $3, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')",
            convert::uuid(id)?,
            self.tenant,
            name,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// One site of this tenant, or `None`: an identifier of another tenant's site finds nothing (MT-26).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn site(&mut self, id: &Id) -> Result<Option<Site>, Error> {
        let row = sqlx::query!(
            "SELECT id, name FROM app.sites WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.map(|row| Site { id: convert::id(row.id), name: row.name }))
    }

    /// Up to `limit` (at most 200) sites of this tenant, by name, after the site named `after`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn sites(&mut self, after: Option<&str>, limit: u32) -> Result<Vec<Site>, Error> {
        let rows = sqlx::query!(
            "SELECT id, name
             FROM app.sites
             WHERE tenant_id = $1 AND ($2::text IS NULL OR name > $2)
             ORDER BY name
             LIMIT $3",
            self.tenant,
            after,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows.into_iter().map(|row| Site { id: convert::id(row.id), name: row.name }).collect())
    }
}
