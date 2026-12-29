//! Tenants and sites (MT-1, MT-2, MT-7, MT-43, MT-95, MT-97, MT-102 to MT-106).

use std::collections::BTreeMap;

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Default maximum sites a tenant may hold (MT-104, Q-96).
pub const SITES_PER_TENANT: u32 = 500;

/// Default page size for listing sites (MT-103).
pub const SITES_PAGE: u32 = 100;

/// A tenant (MT-1, MT-277).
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
    /// Whether this tenant requires signed scripts (`MT-166`, `MT-277`).
    pub signed_script_mode: bool,
}

/// A site of a tenant (MT-2, MT-102).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// Its identifier.
    pub id: Id,
    /// Its name, unique in its tenant.
    pub name: String,
    /// When it was created.
    pub created_ms: u64,
}

/// Outcome of creating a site under the tenant's exclusive lock (MT-102, MT-104, MT-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatedSite {
    /// The site was inserted.
    Created(Site),
    /// Another site in this tenant already has that name (`409 conflict`).
    DuplicateName,
    /// The tenant has reached its per-tenant site limit (`409 conflict`, MT-104).
    LimitReached,
}

/// Outcome of renaming a site under the tenant's exclusive lock (MT-95, MT-102, MT-105, MT-106).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenamedSite {
    /// The site's name changed; caller writes one `site.rename` audit entry.
    Renamed {
        /// The updated site.
        site: Site,
        /// The site's name before the rename.
        previous_name: String,
    },
    /// The site already had that name; nothing was changed and caller writes no audit entry (MT-72).
    Unchanged(Site),
    /// Another site in this tenant already has that name (`409 conflict`).
    DuplicateName,
    /// No site of this tenant has that identifier (`404 not_found`).
    NotFound,
}

/// Outcome of deleting a site under the tenant's exclusive lock (MT-16, MT-95, MT-102, MT-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeletedSite {
    /// The site was deleted; caller writes one `site.delete` audit entry with its name.
    Deleted(Site),
    /// At least one device, enrollment token or policy assignment references this site (`409 conflict`).
    InUse,
    /// No site of this tenant has that identifier (`404 not_found`).
    NotFound,
}

/// Counts returned when a tenant is archived (MT-97, MT-102, MT-106).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedTenantCounts {
    /// The archived tenant (`archived == true`).
    pub tenant: Tenant,
    /// Enrollment tokens newly revoked by the archive.
    pub tokens_revoked: u64,
    /// Devices newly revoked by the archive.
    pub devices_revoked: u64,
    /// Unfinished jobs ended as `revoked` by the archive.
    pub jobs_revoked: u64,
}

/// Outcome of archiving a tenant (MT-7, MT-97, MT-100, MT-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveOutcome {
    /// The tenant was archived and both audit entries (`tenant.archive`) were queued on this transaction.
    Archived(ArchivedTenantCounts),
    /// The tenant was already archived (`409 conflict`, no audit entry written).
    AlreadyArchived,
    /// No tenant has this scope's identifier (`404 not_found`).
    NotFound,
}

impl TenantTx {
    /// Creates this transaction's tenant: its row, its settings row (with explicit `signed_script_mode`, MT-277)
    /// and the head of its audit chain, with the chain's first entry and the platform's record of the same event
    /// (MT-43, MT-45, MT-47, MT-277). The scope must come from [`crate::TenantScope::for_new_tenant`].
    ///
    /// # Errors
    ///
    /// [`crate::ErrorKind::Unique`] when the tenant exists already, or another database error.
    pub async fn create_tenant(
        &mut self,
        name: &str,
        signed_script_mode: bool,
        by: &Id,
        now_ms: u64,
    ) -> Result<Tenant, Error> {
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
            "INSERT INTO app.tenant_settings (id, tenant_id, signed_script_mode, updated_at)
             VALUES ($1, $1, $2, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')",
            self.tenant,
            signed_script_mode,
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
            detail: BTreeMap::from([
                ("name".to_owned(), Value::Str(name.to_owned())),
                ("signed_script_mode".to_owned(), Value::Bool(signed_script_mode)),
            ]),
        };
        self.audit(record.clone());
        self.platform_audit(record);
        Ok(Tenant {
            id: self.tenant_id.clone(),
            name: name.to_owned(),
            created_ms: now_ms,
            archived: false,
            signed_script_mode,
        })
    }

    /// This transaction's tenant, or `None` if it does not exist.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tenant(&mut self) -> Result<Option<Tenant>, Error> {
        let row = sqlx::query!(
            r#"SELECT t.name, (extract(epoch FROM t.created_at) * 1000)::bigint AS "created_ms!",
                      t.archived_at IS NOT NULL AS "archived!",
                      coalesce(ts.signed_script_mode, true) AS "signed_script_mode!"
               FROM app.tenants AS t
               LEFT JOIN app.tenant_settings AS ts ON ts.tenant_id = t.id AND ts.id = t.id
               WHERE t.id = $1"#,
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
                signed_script_mode: row.signed_script_mode,
            })
        })
        .transpose()
    }

    /// Creates a site under the tenant's exclusive lock, enforcing `max_sites` (MT-104, MT-105). The caller
    /// holds the tenant's row exclusively ([`TenantTx::lock_tenant`] with [`Hold::Exclusive`], or
    /// [`TenantTx::create_tenant`]) and records `site.create` with [`TenantTx::audit`] when created.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held exclusively or a lock below place 13 is
    /// held, [`ErrorKind::Check`] when the name breaks the table's length check, [`ErrorKind::Unique`] when
    /// `id` is already taken, or another database error.
    pub async fn create_site(
        &mut self,
        id: &Id,
        name: &str,
        now_ms: u64,
        max_sites: u32,
    ) -> Result<CreatedSite, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let site_uuid = convert::uuid(id)?;
        self.held.take(Place::Site, site_uuid, Hold::Exclusive)?;
        let existing =
            sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.sites WHERE tenant_id = $1"#, self.tenant)
                .fetch_one(&mut *self.tx)
                .await?;
        if existing >= i64::from(max_sites) {
            return Ok(CreatedSite::LimitReached);
        }
        let inserted = sqlx::query!(
            "INSERT INTO app.sites (id, tenant_id, name, created_at)
             VALUES ($1, $2, $3, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')
             ON CONFLICT (tenant_id, name) DO NOTHING",
            site_uuid,
            self.tenant,
            name,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        if inserted.rows_affected() == 1 {
            Ok(CreatedSite::Created(Site { id: id.clone(), name: name.to_owned(), created_ms: now_ms }))
        } else {
            Ok(CreatedSite::DuplicateName)
        }
    }

    /// Renames a site under the tenant's exclusive lock (MT-95 "Statements that are stronger by themselves",
    /// MT-102, MT-105). The caller holds the tenant's row exclusively and writes `site.rename` only on
    /// [`RenamedSite::Renamed`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held exclusively or a lock below place 13 is
    /// held, [`ErrorKind::Check`] when `name` breaks the table's length check, or another database error.
    pub async fn rename_site(&mut self, id: &Id, name: &str) -> Result<RenamedSite, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let site_uuid = convert::uuid(id)?;
        self.held.take(Place::Site, site_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT id, name, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.sites
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            site_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(RenamedSite::NotFound);
        };
        let created_ms = convert::unsigned(row.created_ms)?;
        if row.name == name {
            return Ok(RenamedSite::Unchanged(Site { id: id.clone(), name: row.name, created_ms }));
        }
        let taken = sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT 1 FROM app.sites WHERE tenant_id = $1 AND name = $2 AND id <> $3
               ) AS "taken!""#,
            self.tenant,
            name,
            site_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if taken {
            return Ok(RenamedSite::DuplicateName);
        }
        sqlx::query!("UPDATE app.sites SET name = $3 WHERE tenant_id = $1 AND id = $2", self.tenant, site_uuid, name)
            .execute(&mut *self.tx)
            .await?;
        Ok(RenamedSite::Renamed {
            site: Site { id: id.clone(), name: name.to_owned(), created_ms },
            previous_name: row.name,
        })
    }

    /// Deletes a site under the tenant's exclusive lock (MT-16, MT-95, MT-102, MT-105). Refuses with
    /// [`DeletedSite::InUse`] when any device, enrollment token, policy assignment, rule or decision on an update references the site.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held exclusively or a lock below place 13 is
    /// held, [`ErrorKind::ForeignKey`] if another table references the site, or another database error.
    pub async fn delete_site(&mut self, id: &Id) -> Result<DeletedSite, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let site_uuid = convert::uuid(id)?;
        self.held.take(Place::Site, site_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT id, name, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.sites
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            site_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(DeletedSite::NotFound);
        };
        let in_use = sqlx::query_scalar!(
            r#"SELECT (
                   EXISTS (SELECT 1 FROM app.devices WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.enrollment_tokens WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.policy_assignments WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.alerts WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.monitor_states WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.site_offline_members WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.device_uninstall_history WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.rules WHERE tenant_id = $1 AND site_id = $2)
                   OR EXISTS (SELECT 1 FROM app.update_decisions WHERE tenant_id = $1 AND site_id = $2)
               ) AS "in_use!""#,
            self.tenant,
            site_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if in_use {
            return Ok(DeletedSite::InUse);
        }
        sqlx::query!("DELETE FROM app.sites WHERE tenant_id = $1 AND id = $2", self.tenant, site_uuid)
            .execute(&mut *self.tx)
            .await?;
        Ok(DeletedSite::Deleted(Site {
            id: convert::id(row.id),
            name: row.name,
            created_ms: convert::unsigned(row.created_ms)?,
        }))
    }

    /// One site of this tenant, or `None`: an identifier of another tenant's site finds nothing (MT-26).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn site(&mut self, id: &Id) -> Result<Option<Site>, Error> {
        let row = sqlx::query!(
            r#"SELECT id, name, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.sites
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(Site { id: convert::id(row.id), name: row.name, created_ms: convert::unsigned(row.created_ms)? })
        })
        .transpose()
    }

    /// Up to `limit` (at most 200) sites of this tenant, by name ascending, after the site named `after`
    /// (MT-103).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn sites(&mut self, after: Option<&str>, limit: u32) -> Result<Vec<Site>, Error> {
        let rows = sqlx::query!(
            r#"SELECT id, name, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.sites
               WHERE tenant_id = $1 AND ($2::text IS NULL OR name > $2)
               ORDER BY name
               LIMIT $3"#,
            self.tenant,
            after,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(Site { id: convert::id(row.id), name: row.name, created_ms: convert::unsigned(row.created_ms)? })
            })
            .collect()
    }

    /// Archives this tenant irreversibly in MT-95 / MT-105 lock order (MT-7, MT-97, MT-105, MT-106):
    ///
    /// 1. Requires the tenant's row already held exclusively (place 8).
    /// 2. Marks `tenants.archived_at = now_ms`.
    /// 3. Locks and revokes unrevoked enrollment tokens in ascending `id` order (place 10).
    /// 4. Locks all devices in ascending `(tenant_id, id)` order (place 11, matching `x_presence_flush`),
    ///    revoking unrevoked devices and clearing `connected`.
    /// 5. Locks and ends unfinished jobs in ascending `id` order as `revoked` (place 12), erasing any
    ///    sealed secret values and leases.
    /// 6. Locks and clears pending alert deliveries in ascending `id` order (place 13).
    /// 7. Queues the counting `tenant.archive` audit entry in both the tenant chain (place 14) and the
    ///    platform chain (place 15).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held exclusively or a lock below place 8 is
    /// held, or a database error.
    pub async fn archive_tenant(&mut self, actor: &Id, now_ms: u64) -> Result<ArchiveOutcome, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.check_batch(Place::EnrollmentToken)?;
        let Some(before) = self.tenant().await? else {
            return Ok(ArchiveOutcome::NotFound);
        };
        if before.archived {
            return Ok(ArchiveOutcome::AlreadyArchived);
        }
        let now = convert::ms(now_ms)?;

        // Update the tenant row (place 8, already held exclusively; archived_at is not a key column).
        let updated_tenant = sqlx::query!(
            "UPDATE app.tenants
             SET archived_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE id = $1 AND archived_at IS NULL",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?;
        if updated_tenant.rows_affected() != 1 {
            return Err(Error::new(ErrorKind::Invalid, "an unlocked or already archived tenant row changed"));
        }

        // Place 10: unrevoked enrollment tokens in ascending id order.
        self.held.take_batch(Place::EnrollmentToken, Hold::Exclusive)?;
        let tokens_revoked = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT e.id
                 FROM app.enrollment_tokens AS e
                 WHERE e.tenant_id = $1 AND e.revoked_at IS NULL
                 ORDER BY e.id
                 FOR NO KEY UPDATE OF e
             )
             UPDATE app.enrollment_tokens AS e
             SET revoked_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             FROM targets
             WHERE e.tenant_id = $1 AND e.id = targets.id",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        // Place 11: all devices of this tenant in ascending (tenant_id, id) order, matching x_presence_flush
        // (MT-95). Clear `connected` on every device and set `revoked_at` on those not yet revoked.
        self.held.take_batch(Place::Device, Hold::Exclusive)?;
        let devices_revoked = sqlx::query_scalar!(
            r#"WITH targets AS MATERIALIZED (
                   SELECT d.tenant_id, d.id, (d.revoked_at IS NULL) AS newly_revoked
                   FROM app.devices AS d
                   WHERE d.tenant_id = $1
                   ORDER BY d.tenant_id, d.id
                   FOR NO KEY UPDATE OF d
               ),
               updated AS (
                   UPDATE app.devices AS d
                   SET revoked_at = coalesce(d.revoked_at, 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'),
                       connected = false
                   FROM targets
                   WHERE d.tenant_id = targets.tenant_id AND d.id = targets.id
                     AND (d.revoked_at IS NULL OR d.connected)
                   RETURNING targets.newly_revoked
               )
               SELECT count(*) FILTER (WHERE newly_revoked) AS "devices_revoked!"
               FROM updated"#,
            self.tenant,
            now,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let devices_revoked = convert::unsigned(devices_revoked)?;

        // Place 12: unfinished jobs in ascending id order.
        self.held.take_batch(Place::Job, Hold::Exclusive)?;
        let jobs_revoked = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT j.id
                 FROM app.jobs AS j
                 WHERE j.tenant_id = $1
                   AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
                 ORDER BY j.id
                 FOR NO KEY UPDATE OF j
             )
             UPDATE app.jobs AS j
             SET state = 'revoked',
                 finished_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL,
                 cancel_resolved_at = CASE
                     WHEN j.cancelled_at IS NOT NULL THEN coalesce(j.cancel_resolved_at, 'epoch'::timestamptz + $2::bigint * interval '1 millisecond')
                     ELSE NULL
                 END,
                 restore_reconcile_needed = false
             FROM targets
             WHERE j.tenant_id = $1 AND j.id = targets.id",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        // Place 13 (`DeviceUninstallRequest`, MT-140.4): resolve pending remote uninstall requests for this tenant.
        self.held.take_batch(Place::DeviceUninstallRequest, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT r.id
                 FROM app.device_uninstall_requests AS r
                 WHERE r.tenant_id = $1 AND r.status = 'pending'
                 ORDER BY r.id
                 FOR NO KEY UPDATE OF r
             )
             UPDATE app.device_uninstall_requests AS r
             SET status = 'tenant_archived',
                 resolved_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 statement = NULL
             FROM targets
             WHERE r.tenant_id = $1 AND r.id = targets.id",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // Place 13 (MT-131.4): clear site offline leases, monitor stale timers/leases, and alert delivery
        // leases/schedules in strict place-13 sub-order (Site -> MonitorState -> Alert), using FOR NO KEY UPDATE.
        self.held.take_batch(Place::Site, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT s.id
                 FROM app.sites AS s
                 WHERE s.tenant_id = $1 AND s.site_offline_lease_until IS NOT NULL
                 ORDER BY s.id
                 FOR NO KEY UPDATE OF s
             )
             UPDATE app.sites AS s
             SET site_offline_lease_until = NULL
             FROM targets
             WHERE s.tenant_id = $1 AND s.id = targets.id",
            self.tenant,
        )
        .execute(&mut *self.tx)
        .await?;

        self.held.take_batch(Place::MonitorState, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.monitor_states AS m
                 WHERE m.tenant_id = $1 AND (m.stale_due_at IS NOT NULL OR m.lease_until IS NOT NULL)
                 ORDER BY m.id
                 FOR NO KEY UPDATE OF m
             )
             UPDATE app.monitor_states AS m
             SET stale_due_at = NULL, lease_until = NULL
             FROM targets
             WHERE m.tenant_id = $1 AND m.id = targets.id",
            self.tenant,
        )
        .execute(&mut *self.tx)
        .await?;

        self.held.take_batch(Place::Alert, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT a.id
                 FROM app.alerts AS a
                 WHERE a.tenant_id = $1
                   AND (a.notify_due_at IS NOT NULL OR a.lease_until IS NOT NULL OR a.maintenance_silenced_until IS NOT NULL)
                 ORDER BY a.id
                 FOR NO KEY UPDATE OF a
             )
             UPDATE app.alerts AS a
             SET notify_due_at = NULL, lease_until = NULL, maintenance_silenced_until = NULL
             FROM targets
             WHERE a.tenant_id = $1 AND a.id = targets.id",
            self.tenant,
        )
        .execute(&mut *self.tx)
        .await?;

        // MT-136.3: cancel pending/retrying outbound deliveries for the archived tenant so no worker ever
        // dispatches notifications after archiving.
        self.held.take_batch(Place::AlertDelivery, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT d.id
                 FROM app.alert_deliveries AS d
                 WHERE d.tenant_id = $1 AND d.status IN ('pending', 'retrying')
                 ORDER BY d.id
                 FOR NO KEY UPDATE OF d
             )
             UPDATE app.alert_deliveries AS d
             SET status = 'cancelled',
                 next_attempt_at = NULL,
                 lease_until = NULL,
                 completed_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 updated_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             FROM targets
             WHERE d.tenant_id = $1 AND d.id = targets.id",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // MT-160, item 3: nothing can be appended to this chain afterwards, so each open terminal gets its entry now.
        self.end_terminals_of_tenant(now_ms).await?;

        // MT-97, MT-148: no sweep returns an archived tenant's occurrences, so what waits ends here.
        self.held.take_batch(Place::RuleOccurrence, Hold::Exclusive)?;
        let occurrences_cancelled = sqlx::query!(
            "UPDATE app.rule_occurrences
             SET status = 'cancelled', lease_until = NULL,
                 closed_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND status = 'pending'",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        let record = AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor.clone()),
            action: "tenant.archive".to_owned(),
            target: Some(("tenant".to_owned(), Some(self.tenant_id.clone()))),
            detail: BTreeMap::from([
                ("devices_revoked".to_owned(), Value::Int(convert::ms(devices_revoked)?)),
                ("jobs_revoked".to_owned(), Value::Int(convert::ms(jobs_revoked)?)),
                ("rule_occurrences_cancelled".to_owned(), Value::Int(convert::ms(occurrences_cancelled)?)),
                ("tokens_revoked".to_owned(), Value::Int(convert::ms(tokens_revoked)?)),
            ]),
        };
        self.audit(record.clone());
        self.platform_audit(record);

        Ok(ArchiveOutcome::Archived(ArchivedTenantCounts {
            tenant: Tenant { archived: true, ..before },
            tokens_revoked,
            devices_revoked,
            jobs_revoked,
        }))
    }
}
