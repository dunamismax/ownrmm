//! Policy authoring, assignments, tags, device placement, optimistic concurrency (`tenants.policy_revision`),
//! and global policy persistence (`P2.5a`; `docs/spec/multi-tenancy.md`, `MT-116` to `MT-120`).
//!
//! All queries are literal SQL compiled against PostgreSQL 18 via `sqlx`, scoped strictly by `tenant_id`
//! inside [`TenantTx`] (or platform-scoped inside [`PlatformTx`]), and enforce `MT-95` / `MT-119` lock order
//! through [`crate::authority::Held`].

use std::collections::BTreeMap;

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use sqlx::types::Uuid;

use crate::authority::{Hold, ONE, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::platform::PlatformTx;
use crate::policy::{PolicyTarget, parse_policy_schemas_json, parse_ring, ring_str};
use crate::scope::TenantTx;

/// Default page size for `GET /api/v1/tenants/{tenant_id}/policies` (`MT-118`).
pub const POLICIES_PAGE: u32 = 100;
/// Default page size for `GET /api/v1/tenants/{tenant_id}/policy-assignments` (`MT-118`).
pub const POLICY_ASSIGNMENTS_PAGE: u32 = 100;
/// Default page size for `GET /api/v1/tenants/{tenant_id}/tags` (`MT-118`).
pub const TAGS_PAGE: u32 = 100;
/// Maximum tenant policies per tenant (`MT-118`).
pub const POLICIES_PER_TENANT: u32 = 500;
/// Maximum tags per tenant (`MT-118`).
pub const TAGS_PER_TENANT: u32 = 500;

/// One row from `app.global_policies` (`MT-50`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalPolicyRow {
    /// Global policy row identifier.
    pub id: Id,
    /// Policy family (e.g. `"defender"`).
    pub family: String,
    /// Monotonic document version (`>= 1`).
    pub version: u64,
    /// Stored JSON text of the policy document.
    pub document_json: String,
    /// Operator who last modified this global policy.
    pub updated_by: Id,
    /// Server timestamp of last update (ms).
    pub updated_ms: u64,
}

/// Single-statement MVCC snapshot of `app.platform_state` and `app.global_policies` (`MT-95`, `MT-117`, `P1.2s`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalPolicySnapshot {
    /// `platform_state.global_policy_version`.
    pub global_policy_version: u64,
    /// `platform_state.builtin_policy_version` (`MT-121.2`).
    pub builtin_policy_version: u64,
    /// Global policy row for the requested family, if persisted.
    pub policy: Option<GlobalPolicyRow>,
}

/// One row from `app.policies` (`MT-49`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRow {
    /// Policy identifier.
    pub id: Id,
    /// Policy family (e.g. `"defender"`).
    pub family: String,
    /// Unique policy name within `(tenant, family)`.
    pub name: String,
    /// Monotonic document version (`>= 1`).
    pub version: u64,
    /// Stored JSON text of the policy document.
    pub document_json: String,
    /// Operator who last created or modified this policy.
    pub updated_by: Id,
    /// Server timestamp of last update (ms).
    pub updated_ms: u64,
}

/// Summary row for paginated `GET .../policies` (`MT-118`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySummaryRow {
    /// Policy identifier.
    pub id: Id,
    /// Policy family.
    pub family: String,
    /// Policy name.
    pub name: String,
    /// Policy version (`>= 1`).
    pub version: u64,
    /// Last operator who updated the policy.
    pub updated_by: Id,
    /// Server timestamp of last update (ms).
    pub updated_ms: u64,
}

/// One row from `app.policy_assignments` (`MT-50`, `MT-51`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAssignmentRow {
    /// Assignment identifier.
    pub id: Id,
    /// Assigned policy identifier.
    pub policy_id: Id,
    /// Policy family.
    pub family: String,
    /// Cascade target slot.
    pub target: PolicyTarget,
    /// Operator who made this assignment.
    pub assigned_by: Id,
    /// Server timestamp of assignment (ms).
    pub assigned_ms: u64,
}

/// One row from `app.tags` (`MT-4`, `MT-52`, `MT-118`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagRow {
    /// Tag identifier.
    pub id: Id,
    /// Unique tag name within the tenant.
    pub name: String,
    /// Unique signed 32-bit cascade priority within the tenant.
    pub priority: i32,
    /// Server creation timestamp (ms).
    pub created_ms: u64,
}

/// What went with a tag that was deleted ([`TenantTx::delete_tag_cascade`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedTag {
    /// The tag.
    pub tag: TagRow,
    /// Devices, active and revoked, that carried it.
    pub devices_untagged: u64,
    /// Policy assignments that were made to it.
    pub assignments_removed: u64,
    /// Decisions on Windows updates that were made for it, and went to the history (`WU-124`).
    pub decisions_ended: u64,
}

/// Complete tenant Defender cascade state loaded once under an exclusive tenant lock or read snapshot (`MT-117`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDefenderState {
    /// `tenants.policy_revision`.
    pub policy_revision: u64,
    /// All Defender policies in this tenant keyed by `policy_id`.
    pub policies: BTreeMap<Id, PolicyRow>,
    /// All Defender assignments in this tenant ordered by `id ASC`.
    pub assignments: Vec<PolicyAssignmentRow>,
    /// All tags in this tenant keyed by `tag_id`.
    pub tags: BTreeMap<Id, TagRow>,
}

/// Active device metadata needed to compile Defender cascades and persist `compiled_policies` (`MT-117`, `MT-119`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveDevicePolicyInput {
    /// Device identifier.
    pub device_id: Id,
    /// Current site identifier.
    pub site_id: Id,
    /// Current update ring.
    pub ring: DeviceRing,
    /// Agent's latest announced `hello.policy_schemas`.
    pub policy_schemas: BTreeMap<String, u16>,
}

/// Current placement of one device across site, ring, and tags (`MT-118`, `MT-119`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePlacementRow {
    /// Device identifier.
    pub device_id: Id,
    /// Current site identifier.
    pub site_id: Id,
    /// Current update ring.
    pub ring: DeviceRing,
    /// Whether the device is permanently revoked.
    pub revoked: bool,
    /// Agent's latest announced `hello.policy_schemas`.
    pub policy_schemas: BTreeMap<String, u16>,
    /// Tags currently attached to this device, ordered by `priority ASC`.
    pub tags: Vec<TagRow>,
}

/// Result of [`TenantTx::create_policy_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatedPolicy {
    /// The policy was inserted.
    Created(PolicyRow),
    /// Another policy in the same `(tenant, family)` already has that name.
    DuplicateName,
    /// The tenant already holds `policies_per_tenant` policies.
    LimitReached,
}

/// Result of [`TenantTx::update_policy_row`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdatedPolicy {
    /// Policy updated.
    Updated(PolicyRow),
    /// Another policy in the same `(tenant, family)` already has that name.
    DuplicateName,
}

/// Result of [`TenantTx::create_tag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreatedTag {
    /// The tag was inserted.
    Created(TagRow),
    /// Another tag in this tenant already has that name.
    DuplicateName,
    /// Another tag in this tenant already has that priority.
    DuplicatePriority,
    /// The tenant already holds `tags_per_tenant` tags.
    LimitReached,
}

/// Result of [`TenantTx::update_tag`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdatedTag {
    /// Tag updated.
    Updated(TagRow),
    /// Another tag in this tenant already has that name.
    DuplicateName,
    /// Another tag in this tenant already has that priority.
    DuplicatePriority,
}

pub(crate) fn parse_policy_target(
    level: &str,
    site_id: Option<Uuid>,
    ring: Option<&str>,
    tag_id: Option<Uuid>,
    device_id: Option<Uuid>,
) -> Result<PolicyTarget, Error> {
    match level {
        "tenant" => Ok(PolicyTarget::Tenant),
        "site" => Ok(PolicyTarget::Site(convert::id(
            site_id.ok_or_else(|| Error::new(ErrorKind::Invalid, "site assignment missing site_id"))?,
        ))),
        "ring" => Ok(PolicyTarget::Ring(parse_ring(
            ring.ok_or_else(|| Error::new(ErrorKind::Invalid, "ring assignment missing ring"))?,
        )?)),
        "tag" => Ok(PolicyTarget::Tag(convert::id(
            tag_id.ok_or_else(|| Error::new(ErrorKind::Invalid, "tag assignment missing tag_id"))?,
        ))),
        "device" => Ok(PolicyTarget::Device(convert::id(
            device_id.ok_or_else(|| Error::new(ErrorKind::Invalid, "device assignment missing device_id"))?,
        ))),
        _ => Err(Error::new(ErrorKind::Invalid, "stored policy assignment level is invalid")),
    }
}

struct TargetColumns {
    level: &'static str,
    site_id: Option<Uuid>,
    ring: Option<&'static str>,
    tag_id: Option<Uuid>,
    device_id: Option<Uuid>,
}

fn target_columns(target: &PolicyTarget) -> Result<TargetColumns, Error> {
    match target {
        PolicyTarget::Tenant => {
            Ok(TargetColumns { level: "tenant", site_id: None, ring: None, tag_id: None, device_id: None })
        }
        PolicyTarget::Site(id) => Ok(TargetColumns {
            level: "site",
            site_id: Some(convert::uuid(id)?),
            ring: None,
            tag_id: None,
            device_id: None,
        }),
        PolicyTarget::Ring(r) => {
            Ok(TargetColumns { level: "ring", site_id: None, ring: Some(ring_str(*r)), tag_id: None, device_id: None })
        }
        PolicyTarget::Tag(id) => Ok(TargetColumns {
            level: "tag",
            site_id: None,
            ring: None,
            tag_id: Some(convert::uuid(id)?),
            device_id: None,
        }),
        PolicyTarget::Device(id) => Ok(TargetColumns {
            level: "device",
            site_id: None,
            ring: None,
            tag_id: None,
            device_id: Some(convert::uuid(id)?),
        }),
    }
}

struct SplitTargets {
    include_all: bool,
    site_ids: Vec<Uuid>,
    rings: Vec<String>,
    tag_ids: Vec<Uuid>,
    device_ids: Vec<Uuid>,
}

fn split_targets(targets: &[PolicyTarget]) -> Result<SplitTargets, Error> {
    let mut include_all = false;
    let mut site_ids = Vec::new();
    let mut rings = Vec::new();
    let mut tag_ids = Vec::new();
    let mut device_ids = Vec::new();
    for target in targets {
        match target {
            PolicyTarget::Tenant => include_all = true,
            PolicyTarget::Site(id) => site_ids.push(convert::uuid(id)?),
            PolicyTarget::Ring(r) => rings.push(ring_str(*r).to_owned()),
            PolicyTarget::Tag(id) => tag_ids.push(convert::uuid(id)?),
            PolicyTarget::Device(id) => device_ids.push(convert::uuid(id)?),
        }
    }
    Ok(SplitTargets { include_all, site_ids, rings, tag_ids, device_ids })
}

impl TenantTx {
    /// Reads the tenant's current `policy_revision` (`MT-117`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn tenant_policy_revision(&mut self) -> Result<u64, Error> {
        let rev = sqlx::query_scalar!("SELECT policy_revision FROM app.tenants WHERE id = $1", self.tenant,)
            .fetch_one(&mut *self.tx)
            .await?;
        convert::unsigned(rev)
    }

    /// Increments `app.tenants.policy_revision` by `+1` under the already-held exclusive tenant lock (`MT-117`,
    /// `MT-119`) and returns the new revision.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held exclusively, or a database error.
    pub async fn bump_tenant_policy_revision(&mut self) -> Result<u64, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let rev = sqlx::query_scalar!(
            "UPDATE app.tenants SET policy_revision = policy_revision + 1 WHERE id = $1 RETURNING policy_revision",
            self.tenant,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        convert::unsigned(rev)
    }

    /// Reads `app.platform_state` and `app.global_policies` for `family` in a **single** SQL statement so both
    /// share one MVCC snapshot under `READ COMMITTED` (`MT-95`, `MT-117`, `P1.2s`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn load_global_policy_snapshot(&mut self, family: &str) -> Result<GlobalPolicySnapshot, Error> {
        let row = sqlx::query!(
            r#"SELECT s.global_policy_version,
                      s.builtin_policy_version,
                      g.id AS "policy_id?",
                      g.family AS "policy_family?",
                      g.version AS "policy_version?",
                      g.document::text AS "document_json?",
                      g.updated_by AS "updated_by?",
                      (extract(epoch FROM g.updated_at) * 1000)::bigint AS "updated_ms?"
               FROM app.platform_state AS s
               LEFT JOIN app.global_policies AS g ON g.family = $1
               WHERE s.singleton"#,
            family,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let global_policy_version = convert::unsigned(row.global_policy_version)?;
        let builtin_policy_version = convert::unsigned(row.builtin_policy_version)?;
        let policy = match (
            row.policy_id,
            row.policy_family,
            row.policy_version,
            row.document_json,
            row.updated_by,
            row.updated_ms,
        ) {
            (Some(id), Some(fam), Some(ver), Some(doc), Some(by), Some(ms)) => Some(GlobalPolicyRow {
                id: convert::id(id),
                family: fam,
                version: convert::unsigned(ver)?,
                document_json: doc,
                updated_by: convert::id(by),
                updated_ms: convert::unsigned(ms)?,
            }),
            _ => None,
        };
        Ok(GlobalPolicySnapshot { global_policy_version, builtin_policy_version, policy })
    }

    /// Loads this tenant's complete Defender policy state (`policy_revision`, policies, assignments, and tags)
    /// inside the current transaction (`MT-117`).
    ///
    /// # Errors
    ///
    /// A database or stored-data decoding error.
    pub async fn load_tenant_defender_state(&mut self) -> Result<TenantDefenderState, Error> {
        let policy_revision = self.tenant_policy_revision().await?;

        let policy_rows = sqlx::query!(
            r#"SELECT id, family, name, version, document::text AS "document_json!",
                      updated_by, (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.policies
               WHERE tenant_id = $1 AND family = 'defender'
               ORDER BY id ASC"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut policies = BTreeMap::new();
        for row in policy_rows {
            let id = convert::id(row.id);
            policies.insert(
                id.clone(),
                PolicyRow {
                    id,
                    family: row.family,
                    name: row.name,
                    version: convert::unsigned(row.version)?,
                    document_json: row.document_json,
                    updated_by: convert::id(row.updated_by),
                    updated_ms: convert::unsigned(row.updated_ms)?,
                },
            );
        }

        let assign_rows = sqlx::query!(
            r#"SELECT id, policy_id, family, level, site_id, ring, tag_id, device_id,
                      assigned_by, (extract(epoch FROM assigned_at) * 1000)::bigint AS "assigned_ms!"
               FROM app.policy_assignments
               WHERE tenant_id = $1 AND family = 'defender'
               ORDER BY id ASC"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut assignments = Vec::with_capacity(assign_rows.len());
        for row in assign_rows {
            let target = parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?;
            assignments.push(PolicyAssignmentRow {
                id: convert::id(row.id),
                policy_id: convert::id(row.policy_id),
                family: row.family,
                target,
                assigned_by: convert::id(row.assigned_by),
                assigned_ms: convert::unsigned(row.assigned_ms)?,
            });
        }

        let tag_rows = sqlx::query!(
            r#"SELECT id, name, priority, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.tags
               WHERE tenant_id = $1
               ORDER BY priority ASC"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut tags = BTreeMap::new();
        for row in tag_rows {
            let id = convert::id(row.id);
            tags.insert(
                id.clone(),
                TagRow { id, name: row.name, priority: row.priority, created_ms: convert::unsigned(row.created_ms)? },
            );
        }

        Ok(TenantDefenderState { policy_revision, policies, assignments, tags })
    }

    /// Paginated list of tenant policies ordered `(family ASC, name ASC)` (`MT-118`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn policies_page(
        &mut self,
        family: Option<&str>,
        after: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<Vec<PolicySummaryRow>, Error> {
        let cap = i64::from(limit.min(200));
        let after_family = after.map(|(f, _)| f);
        let after_name = after.map(|(_, n)| n);
        let rows = sqlx::query!(
            r#"SELECT id, family, name, version, updated_by,
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.policies
               WHERE tenant_id = $1
                 AND ($2::text IS NULL OR family = $2)
                 AND ($3::text IS NULL OR (family, name) > ($3, $4))
               ORDER BY family ASC, name ASC
               LIMIT $5"#,
            self.tenant,
            family,
            after_family,
            after_name,
            cap,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(PolicySummaryRow {
                id: convert::id(row.id),
                family: row.family,
                name: row.name,
                version: convert::unsigned(row.version)?,
                updated_by: convert::id(row.updated_by),
                updated_ms: convert::unsigned(row.updated_ms)?,
            });
        }
        Ok(out)
    }

    /// Reads one tenant policy by identifier (`MT-118`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn policy_by_id(&mut self, policy_id: &Id) -> Result<Option<PolicyRow>, Error> {
        let policy_uuid = convert::uuid(policy_id)?;
        let Some(row) = sqlx::query!(
            r#"SELECT id, family, name, version, document::text AS "document_json!",
                      updated_by, (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.policies
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            policy_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(PolicyRow {
            id: convert::id(row.id),
            family: row.family,
            name: row.name,
            version: convert::unsigned(row.version)?,
            document_json: row.document_json,
            updated_by: convert::id(row.updated_by),
            updated_ms: convert::unsigned(row.updated_ms)?,
        }))
    }

    /// Creates a tenant policy enforcing `policies_per_tenant` and unique `(family, name)` under an exclusive
    /// tenant lock (`MT-118`, `MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    #[expect(clippy::too_many_arguments, reason = "explicit deterministic DB inputs per ownrmm-db contract")]
    pub async fn create_policy_bounded(
        &mut self,
        policy_id: &Id,
        family: &str,
        name: &str,
        document_json: &str,
        updated_by: &Id,
        now_ms: u64,
        limit: u32,
    ) -> Result<CreatedPolicy, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let policy_uuid = convert::uuid(policy_id)?;
        let actor_uuid = convert::uuid(updated_by)?;

        let duplicate = sqlx::query_scalar!(
            r#"SELECT EXISTS(
                   SELECT 1 FROM app.policies WHERE tenant_id = $1 AND family = $2 AND name = $3
               ) AS "exists!""#,
            self.tenant,
            family,
            name,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if duplicate {
            return Ok(CreatedPolicy::DuplicateName);
        }

        let count =
            sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.policies WHERE tenant_id = $1"#, self.tenant,)
                .fetch_one(&mut *self.tx)
                .await?;
        if count >= i64::from(limit) {
            return Ok(CreatedPolicy::LimitReached);
        }

        self.held.take(Place::Policy, policy_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"INSERT INTO app.policies (id, tenant_id, family, name, version, document, updated_by, updated_at)
               VALUES ($1, $2, $3, $4, 1, $5::text::jsonb, $6, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond')
               RETURNING document::text AS "document_json!""#,
            policy_uuid,
            self.tenant,
            family,
            name,
            document_json,
            actor_uuid,
            convert::ms(now_ms)?,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        Ok(CreatedPolicy::Created(PolicyRow {
            id: policy_id.clone(),
            family: family.to_owned(),
            name: name.to_owned(),
            version: 1,
            document_json: row.document_json,
            updated_by: updated_by.clone(),
            updated_ms: now_ms,
        }))
    }

    /// Updates a tenant policy's name and/or document under the exclusive tenant lock, incrementing `version`
    /// only when `bump_version` is `true` (`MT-117`, `MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    #[expect(clippy::too_many_arguments, reason = "explicit deterministic DB inputs per ownrmm-db contract")]
    pub async fn update_policy_row(
        &mut self,
        policy_id: &Id,
        family: &str,
        name: &str,
        document_json: &str,
        bump_version: bool,
        updated_by: &Id,
        now_ms: u64,
    ) -> Result<UpdatedPolicy, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let policy_uuid = convert::uuid(policy_id)?;
        let actor_uuid = convert::uuid(updated_by)?;

        let duplicate = sqlx::query_scalar!(
            r#"SELECT EXISTS(
                   SELECT 1 FROM app.policies
                   WHERE tenant_id = $1 AND family = $2 AND name = $3 AND id <> $4
               ) AS "exists!""#,
            self.tenant,
            family,
            name,
            policy_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if duplicate {
            return Ok(UpdatedPolicy::DuplicateName);
        }

        self.held.take(Place::Policy, policy_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"UPDATE app.policies
               SET name = $3,
                   document = $4::text::jsonb,
                   version = CASE WHEN $5 THEN version + 1 ELSE version END,
                   updated_by = $6,
                   updated_at = 'epoch'::timestamptz + $7::bigint * interval '1 millisecond'
               WHERE tenant_id = $1 AND id = $2
               RETURNING family, name, version, document::text AS "document_json!""#,
            self.tenant,
            policy_uuid,
            name,
            document_json,
            bump_version,
            actor_uuid,
            convert::ms(now_ms)?,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        Ok(UpdatedPolicy::Updated(PolicyRow {
            id: policy_id.clone(),
            family: row.family,
            name: row.name,
            version: convert::unsigned(row.version)?,
            document_json: row.document_json,
            updated_by: updated_by.clone(),
            updated_ms: now_ms,
        }))
    }

    /// Deletes a tenant policy and any assignments pointing to it in strict `MT-119` order (`Place::Policy`
    /// lock → `Place::PolicyAssignment` delete → delete already-locked `Place::Policy` row under exclusive
    /// tenant lock, respecting `MT-16` no FK cascades).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn delete_policy_with_assignments(&mut self, policy_id: &Id) -> Result<Option<(PolicyRow, u64)>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let policy_uuid = convert::uuid(policy_id)?;
        self.held.take(Place::Policy, policy_uuid, Hold::Exclusive)?;

        let Some(row) = sqlx::query!(
            r#"SELECT id, family, name, version, document::text AS "document_json!",
                      updated_by, (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.policies
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            policy_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        self.held.take_batch(Place::PolicyAssignment, Hold::Exclusive)?;
        let removed = sqlx::query!(
            "DELETE FROM app.policy_assignments WHERE tenant_id = $1 AND policy_id = $2",
            self.tenant,
            policy_uuid,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        self.held.require_exclusive(Place::Policy, policy_uuid)?;
        sqlx::query!("DELETE FROM app.policies WHERE tenant_id = $1 AND id = $2", self.tenant, policy_uuid)
            .execute(&mut *self.tx)
            .await?;

        let deleted = PolicyRow {
            id: convert::id(row.id),
            family: row.family,
            name: row.name,
            version: convert::unsigned(row.version)?,
            document_json: row.document_json,
            updated_by: convert::id(row.updated_by),
            updated_ms: convert::unsigned(row.updated_ms)?,
        };
        Ok(Some((deleted, removed)))
    }

    /// Paginated list of policy assignments ordered `id ASC` (`id > after`, `MT-118`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn policy_assignments_page(
        &mut self,
        family: Option<&str>,
        policy_id: Option<&Id>,
        level: Option<&str>,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Vec<PolicyAssignmentRow>, Error> {
        let cap = i64::from(limit.min(200));
        let policy_uuid = policy_id.map(convert::uuid).transpose()?;
        let after_uuid = after.map(convert::uuid).transpose()?;
        let rows = sqlx::query!(
            r#"SELECT id, policy_id, family, level, site_id, ring, tag_id, device_id,
                      assigned_by, (extract(epoch FROM assigned_at) * 1000)::bigint AS "assigned_ms!"
               FROM app.policy_assignments
               WHERE tenant_id = $1
                 AND ($2::text IS NULL OR family = $2)
                 AND ($3::uuid IS NULL OR policy_id = $3)
                 AND ($4::text IS NULL OR level = $4)
                 AND ($5::uuid IS NULL OR id > $5)
               ORDER BY id ASC
               LIMIT $6"#,
            self.tenant,
            family,
            policy_uuid,
            level,
            after_uuid,
            cap,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let target = parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?;
            out.push(PolicyAssignmentRow {
                id: convert::id(row.id),
                policy_id: convert::id(row.policy_id),
                family: row.family,
                target,
                assigned_by: convert::id(row.assigned_by),
                assigned_ms: convert::unsigned(row.assigned_ms)?,
            });
        }
        Ok(out)
    }

    /// Reads one policy assignment by identifier (`MT-118`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn policy_assignment_by_id(&mut self, assignment_id: &Id) -> Result<Option<PolicyAssignmentRow>, Error> {
        let assign_uuid = convert::uuid(assignment_id)?;
        let Some(row) = sqlx::query!(
            r#"SELECT id, policy_id, family, level, site_id, ring, tag_id, device_id,
                      assigned_by, (extract(epoch FROM assigned_at) * 1000)::bigint AS "assigned_ms!"
               FROM app.policy_assignments
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            assign_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        let target = parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?;
        Ok(Some(PolicyAssignmentRow {
            id: convert::id(row.id),
            policy_id: convert::id(row.policy_id),
            family: row.family,
            target,
            assigned_by: convert::id(row.assigned_by),
            assigned_ms: convert::unsigned(row.assigned_ms)?,
        }))
    }

    /// Assigns (or replaces an existing assignment on) one `(family, target)` slot, returning the created
    /// assignment row and the replaced policy ID, if any (`MT-51`, `MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn set_policy_assignment(
        &mut self,
        assignment_id: &Id,
        policy_id: &Id,
        family: &str,
        target: &PolicyTarget,
        assigned_by: &Id,
        now_ms: u64,
    ) -> Result<(PolicyAssignmentRow, Option<Id>), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let assign_uuid = convert::uuid(assignment_id)?;
        let policy_uuid = convert::uuid(policy_id)?;
        let actor_uuid = convert::uuid(assigned_by)?;
        self.held.take(Place::PolicyAssignment, assign_uuid, Hold::Exclusive)?;

        let TargetColumns { level, site_id, ring, tag_id, device_id } = target_columns(target)?;
        let replaced = sqlx::query_scalar!(
            r#"DELETE FROM app.policy_assignments
               WHERE tenant_id = $1
                 AND family = $2
                 AND level = $3
                 AND site_id IS NOT DISTINCT FROM $4
                 AND ring IS NOT DISTINCT FROM $5
                 AND tag_id IS NOT DISTINCT FROM $6
                 AND device_id IS NOT DISTINCT FROM $7
               RETURNING policy_id"#,
            self.tenant,
            family,
            level,
            site_id,
            ring,
            tag_id,
            device_id,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        .map(convert::id);

        sqlx::query!(
            r#"INSERT INTO app.policy_assignments
                   (id, tenant_id, policy_id, family, level, site_id, ring, tag_id, device_id, assigned_by, assigned_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                       'epoch'::timestamptz + $11::bigint * interval '1 millisecond')"#,
            assign_uuid,
            self.tenant,
            policy_uuid,
            family,
            level,
            site_id,
            ring,
            tag_id,
            device_id,
            actor_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok((
            PolicyAssignmentRow {
                id: assignment_id.clone(),
                policy_id: policy_id.clone(),
                family: family.to_owned(),
                target: target.clone(),
                assigned_by: assigned_by.clone(),
                assigned_ms: now_ms,
            },
            replaced,
        ))
    }

    /// Deletes one policy assignment by identifier (`MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn delete_policy_assignment(&mut self, assignment_id: &Id) -> Result<Option<PolicyAssignmentRow>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let assign_uuid = convert::uuid(assignment_id)?;
        self.held.take(Place::PolicyAssignment, assign_uuid, Hold::Exclusive)?;
        let Some(row) = sqlx::query!(
            r#"DELETE FROM app.policy_assignments
               WHERE tenant_id = $1 AND id = $2
               RETURNING id, policy_id, family, level, site_id, ring, tag_id, device_id,
                         assigned_by, (extract(epoch FROM assigned_at) * 1000)::bigint AS "assigned_ms!""#,
            self.tenant,
            assign_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        let target = parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?;
        Ok(Some(PolicyAssignmentRow {
            id: convert::id(row.id),
            policy_id: convert::id(row.policy_id),
            family: row.family,
            target,
            assigned_by: convert::id(row.assigned_by),
            assigned_ms: convert::unsigned(row.assigned_ms)?,
        }))
    }

    /// Locks the deduplicated union of active (`revoked_at IS NULL`) devices matching ANY target in `targets`
    /// in a single SQL statement `ORDER BY d.id ASC FOR NO KEY UPDATE OF d` at place 11 (`MT-95`, `MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn lock_active_devices_for_targets(
        &mut self,
        targets: &[PolicyTarget],
    ) -> Result<Vec<ActiveDevicePolicyInput>, Error> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        self.held.take_batch(Place::Device, Hold::Exclusive)?;
        let SplitTargets { include_all, site_ids, rings, tag_ids, device_ids } = split_targets(targets)?;
        let rows = sqlx::query!(
            r#"SELECT d.id, d.site_id, d.ring, d.policy_schemas::text AS "policy_schemas_json!"
               FROM app.devices AS d
               WHERE d.tenant_id = $1
                 AND d.revoked_at IS NULL
                 AND (
                     $2::boolean
                     OR d.site_id = ANY($3::uuid[])
                     OR d.ring = ANY($4::text[])
                     OR d.id = ANY($5::uuid[])
                     OR EXISTS (
                         SELECT 1 FROM app.device_tags AS dt
                         WHERE dt.tenant_id = d.tenant_id
                           AND dt.device_id = d.id
                           AND dt.tag_id = ANY($6::uuid[])
                     )
                 )
               ORDER BY d.id ASC
               FOR NO KEY UPDATE OF d"#,
            self.tenant,
            include_all,
            &site_ids,
            &rings,
            &device_ids,
            &tag_ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ActiveDevicePolicyInput {
                device_id: convert::id(row.id),
                site_id: convert::id(row.site_id),
                ring: parse_ring(&row.ring)?,
                policy_schemas: parse_policy_schemas_json(&row.policy_schemas_json)?,
            });
        }
        Ok(out)
    }

    /// Read-only equivalent of [`TenantTx::lock_active_devices_for_targets`] for `REPEATABLE READ, READ ONLY`
    /// previews (`MT-117`). Takes no row lock.
    ///
    /// # Errors
    ///
    /// A database or stored-data decoding error.
    pub async fn read_active_devices_for_targets(
        &mut self,
        targets: &[PolicyTarget],
    ) -> Result<Vec<ActiveDevicePolicyInput>, Error> {
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let SplitTargets { include_all, site_ids, rings, tag_ids, device_ids } = split_targets(targets)?;
        let rows = sqlx::query!(
            r#"SELECT d.id, d.site_id, d.ring, d.policy_schemas::text AS "policy_schemas_json!"
               FROM app.devices AS d
               WHERE d.tenant_id = $1
                 AND d.revoked_at IS NULL
                 AND (
                     $2::boolean
                     OR d.site_id = ANY($3::uuid[])
                     OR d.ring = ANY($4::text[])
                     OR d.id = ANY($5::uuid[])
                     OR EXISTS (
                         SELECT 1 FROM app.device_tags AS dt
                         WHERE dt.tenant_id = d.tenant_id
                           AND dt.device_id = d.id
                           AND dt.tag_id = ANY($6::uuid[])
                     )
                 )
               ORDER BY d.id ASC"#,
            self.tenant,
            include_all,
            &site_ids,
            &rings,
            &device_ids,
            &tag_ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ActiveDevicePolicyInput {
                device_id: convert::id(row.id),
                site_id: convert::id(row.site_id),
                ring: parse_ring(&row.ring)?,
                policy_schemas: parse_policy_schemas_json(&row.policy_schemas_json)?,
            });
        }
        Ok(out)
    }

    /// Loads `device_tags` for a batch of devices in one SQL query (`MT-117`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn device_tags_for_devices(&mut self, device_ids: &[Id]) -> Result<BTreeMap<Id, Vec<Id>>, Error> {
        if device_ids.is_empty() {
            return Ok(BTreeMap::new());
        }
        let uuids: Vec<Uuid> = device_ids.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let rows = sqlx::query!(
            "SELECT device_id, tag_id
             FROM app.device_tags
             WHERE tenant_id = $1 AND device_id = ANY($2::uuid[])
             ORDER BY device_id ASC, tag_id ASC",
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
        for row in rows {
            out.entry(convert::id(row.device_id)).or_default().push(convert::id(row.tag_id));
        }
        Ok(out)
    }

    /// Paginated list of tenant tags ordered by `priority ASC` (`priority > after_priority`, `MT-118`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn tags_page(&mut self, after_priority: Option<i32>, limit: u32) -> Result<Vec<TagRow>, Error> {
        let cap = i64::from(limit.min(200));
        let rows = sqlx::query!(
            r#"SELECT id, name, priority, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.tags
               WHERE tenant_id = $1
                 AND ($2::integer IS NULL OR priority > $2)
               ORDER BY priority ASC
               LIMIT $3"#,
            self.tenant,
            after_priority,
            cap,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(TagRow {
                id: convert::id(row.id),
                name: row.name,
                priority: row.priority,
                created_ms: convert::unsigned(row.created_ms)?,
            });
        }
        Ok(out)
    }

    /// Reads one tenant tag by identifier (`MT-118`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn tag_by_id(&mut self, tag_id: &Id) -> Result<Option<TagRow>, Error> {
        let tag_uuid = convert::uuid(tag_id)?;
        let Some(row) = sqlx::query!(
            r#"SELECT id, name, priority, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.tags
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            tag_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(TagRow {
            id: convert::id(row.id),
            name: row.name,
            priority: row.priority,
            created_ms: convert::unsigned(row.created_ms)?,
        }))
    }

    /// Creates a tenant tag enforcing `tags_per_tenant` and unique name/priority under an exclusive tenant lock
    /// (`MT-4`, `MT-118`, `MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn create_tag(
        &mut self,
        tag_id: &Id,
        name: &str,
        priority: i32,
        now_ms: u64,
        limit: u32,
    ) -> Result<CreatedTag, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let tag_uuid = convert::uuid(tag_id)?;

        let dup_name = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM app.tags WHERE tenant_id = $1 AND name = $2) AS "exists!""#,
            self.tenant,
            name,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if dup_name {
            return Ok(CreatedTag::DuplicateName);
        }

        let dup_priority = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM app.tags WHERE tenant_id = $1 AND priority = $2) AS "exists!""#,
            self.tenant,
            priority,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if dup_priority {
            return Ok(CreatedTag::DuplicatePriority);
        }

        let count =
            sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.tags WHERE tenant_id = $1"#, self.tenant,)
                .fetch_one(&mut *self.tx)
                .await?;
        if count >= i64::from(limit) {
            return Ok(CreatedTag::LimitReached);
        }

        self.held.take(Place::Tag, tag_uuid, Hold::Exclusive)?;
        sqlx::query!(
            "INSERT INTO app.tags (id, tenant_id, name, priority, created_at)
             VALUES ($1, $2, $3, $4, 'epoch'::timestamptz + $5::bigint * interval '1 millisecond')",
            tag_uuid,
            self.tenant,
            name,
            priority,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(CreatedTag::Created(TagRow { id: tag_id.clone(), name: name.to_owned(), priority, created_ms: now_ms }))
    }

    /// Updates a tenant tag's `name` and `priority` under an exclusive tenant lock (`MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn update_tag(&mut self, tag_id: &Id, name: &str, priority: i32) -> Result<UpdatedTag, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let tag_uuid = convert::uuid(tag_id)?;

        let dup_name = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM app.tags WHERE tenant_id = $1 AND name = $2 AND id <> $3) AS "exists!""#,
            self.tenant,
            name,
            tag_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if dup_name {
            return Ok(UpdatedTag::DuplicateName);
        }

        let dup_priority = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM app.tags WHERE tenant_id = $1 AND priority = $2 AND id <> $3) AS "exists!""#,
            self.tenant,
            priority,
            tag_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if dup_priority {
            return Ok(UpdatedTag::DuplicatePriority);
        }

        self.held.take(Place::Tag, tag_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"UPDATE app.tags
               SET name = $3, priority = $4
               WHERE tenant_id = $1 AND id = $2
               RETURNING name, priority, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!""#,
            self.tenant,
            tag_uuid,
            name,
            priority,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        Ok(UpdatedTag::Updated(TagRow {
            id: tag_id.clone(),
            name: row.name,
            priority: row.priority,
            created_ms: convert::unsigned(row.created_ms)?,
        }))
    }

    /// Deletes a tenant tag, explicitly removing all `app.device_tags` (active and revoked devices) and all
    /// `app.policy_assignments` referencing it, and ending the decisions on updates made for it (`WU-124`), in strict
    /// `MT-119` order (`Place::Tag` lock → `Place::DeviceTag` delete → `Place::PolicyAssignment` delete →
    /// `Place::UpdateDecision` → delete already-locked `Place::Tag` row under exclusive tenant lock, respecting `MT-16`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn delete_tag_cascade(
        &mut self,
        tag_id: &Id,
        deleted_by: &Id,
        now_ms: u64,
    ) -> Result<Option<DeletedTag>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let tag_uuid = convert::uuid(tag_id)?;
        self.held.take(Place::Tag, tag_uuid, Hold::Exclusive)?;

        let Some(row) = sqlx::query!(
            r#"SELECT id, name, priority, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.tags
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            tag_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };

        self.held.take_batch(Place::DeviceTag, Hold::Exclusive)?;
        let devices_untagged =
            sqlx::query!("DELETE FROM app.device_tags WHERE tenant_id = $1 AND tag_id = $2", self.tenant, tag_uuid,)
                .execute(&mut *self.tx)
                .await?
                .rows_affected();

        self.held.take_batch(Place::PolicyAssignment, Hold::Exclusive)?;
        let assignments_removed = sqlx::query!(
            "DELETE FROM app.policy_assignments WHERE tenant_id = $1 AND tag_id = $2",
            self.tenant,
            tag_uuid,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        let decisions_ended = self.end_update_decisions_at_tag(tag_uuid, deleted_by, now_ms).await?;

        self.held.require_exclusive(Place::Tag, tag_uuid)?;
        sqlx::query!("DELETE FROM app.tags WHERE tenant_id = $1 AND id = $2", self.tenant, tag_uuid)
            .execute(&mut *self.tx)
            .await?;

        Ok(Some(DeletedTag {
            tag: TagRow {
                id: convert::id(row.id),
                name: row.name,
                priority: row.priority,
                created_ms: convert::unsigned(row.created_ms)?,
            },
            devices_untagged,
            assignments_removed,
            decisions_ended,
        }))
    }

    /// Checks whether a site exists in this tenant (`MT-65`, `MT-118`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn site_exists(&mut self, site_id: &Id) -> Result<bool, Error> {
        let site_uuid = convert::uuid(site_id)?;
        let exists = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM app.sites WHERE tenant_id = $1 AND id = $2) AS "exists!""#,
            self.tenant,
            site_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(exists)
    }

    /// Checks whether every distinct tag ID in `tag_ids` exists in this tenant (`MT-65`, `MT-118`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn tags_exist_all(&mut self, tag_ids: &[Id]) -> Result<bool, Error> {
        if tag_ids.is_empty() {
            return Ok(true);
        }
        let uuids: Vec<Uuid> = tag_ids.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let found = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM app.tags WHERE tenant_id = $1 AND id = ANY($2::uuid[])"#,
            self.tenant,
            &uuids,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        Ok(found == i64::try_from(uuids.len()).unwrap_or(i64::MAX))
    }

    /// Checks whether a device exists in this tenant and whether it is revoked (`None` if missing, `Some(true)`
    /// if revoked, `Some(false)` if active).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_revoked_status(&mut self, device_id: &Id) -> Result<Option<bool>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let row = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!" FROM app.devices WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.map(|r| r.revoked))
    }

    /// Reads one device's placement (site, ring, revoked flag, policy schemas, and tags ordered by `priority ASC`)
    /// without taking row locks (`GET .../placement`, `POST .../policies/preview`).
    ///
    /// # Errors
    ///
    /// A database or stored-data decoding error.
    pub async fn read_device_placement(&mut self, device_id: &Id) -> Result<Option<DevicePlacementRow>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let Some(dev) = sqlx::query!(
            r#"SELECT site_id, ring, revoked_at IS NOT NULL AS "revoked!",
                      policy_schemas::text AS "policy_schemas_json!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        let tags = self.read_tags_of_device(device_uuid).await?;
        Ok(Some(DevicePlacementRow {
            device_id: device_id.clone(),
            site_id: convert::id(dev.site_id),
            ring: parse_ring(&dev.ring)?,
            revoked: dev.revoked,
            policy_schemas: parse_policy_schemas_json(&dev.policy_schemas_json)?,
            tags,
        }))
    }

    /// Locks one device at place 11 (`FOR NO KEY UPDATE`) and loads its current placement (`MT-119`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database/decoding error.
    pub async fn lock_device_for_placement(&mut self, device_id: &Id) -> Result<Option<DevicePlacementRow>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let Some(dev) = sqlx::query!(
            r#"SELECT site_id, ring, revoked_at IS NOT NULL AS "revoked!",
                      policy_schemas::text AS "policy_schemas_json!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        let tags = self.read_tags_of_device(device_uuid).await?;
        Ok(Some(DevicePlacementRow {
            device_id: device_id.clone(),
            site_id: convert::id(dev.site_id),
            ring: parse_ring(&dev.ring)?,
            revoked: dev.revoked,
            policy_schemas: parse_policy_schemas_json(&dev.policy_schemas_json)?,
            tags,
        }))
    }

    async fn read_tags_of_device(&mut self, device_uuid: Uuid) -> Result<Vec<TagRow>, Error> {
        let rows = sqlx::query!(
            r#"SELECT t.id, t.name, t.priority, (extract(epoch FROM t.created_at) * 1000)::bigint AS "created_ms!"
               FROM app.device_tags AS dt
               JOIN app.tags AS t ON t.tenant_id = dt.tenant_id AND t.id = dt.tag_id
               WHERE dt.tenant_id = $1 AND dt.device_id = $2
               ORDER BY t.priority ASC"#,
            self.tenant,
            device_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut tags = Vec::with_capacity(rows.len());
        for row in rows {
            tags.push(TagRow {
                id: convert::id(row.id),
                name: row.name,
                priority: row.priority,
                created_ms: convert::unsigned(row.created_ms)?,
            });
        }
        Ok(tags)
    }

    /// Updates an already-locked device's `site_id`, `ring`, and full `app.device_tags` set (`new_tag_rows` is
    /// `(device_tag_row_id, tag_id)` pairs) in strict `MT-119` order.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn update_device_placement(
        &mut self,
        device_id: &Id,
        site_id: &Id,
        ring: DeviceRing,
        new_tag_rows: &[(Id, Id)],
    ) -> Result<(), Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        let device_uuid = convert::uuid(device_id)?;
        let site_uuid = convert::uuid(site_id)?;
        self.held.require_exclusive(Place::Device, device_uuid)?;

        let old_site_id = sqlx::query_scalar!(
            "SELECT site_id FROM app.devices WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        sqlx::query!(
            "UPDATE app.devices SET site_id = $3, ring = $4 WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
            site_uuid,
            ring_str(ring),
        )
        .execute(&mut *self.tx)
        .await?;

        if let Some(old_site) = old_site_id
            && old_site != site_uuid
        {
            self.held.take(Place::Site, old_site, Hold::Exclusive)?;
            sqlx::query!(
                "UPDATE app.sites
                 SET site_offline_lease_until = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                old_site,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        self.held.take(Place::DeviceTag, device_uuid, Hold::Exclusive)?;
        sqlx::query!("DELETE FROM app.device_tags WHERE tenant_id = $1 AND device_id = $2", self.tenant, device_uuid,)
            .execute(&mut *self.tx)
            .await?;

        for (row_id, tag_id) in new_tag_rows {
            sqlx::query!(
                "INSERT INTO app.device_tags (id, tenant_id, device_id, tag_id) VALUES ($1, $2, $3, $4)",
                convert::uuid(row_id)?,
                self.tenant,
                device_uuid,
                convert::uuid(tag_id)?,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(())
    }
}

impl PlatformTx {
    /// Reads `app.platform_state` and `app.global_policies` for `family` in a single SQL statement on a
    /// read-only platform transaction (`GET /api/v1/policies/global/{family}`, `POST .../preview`).
    ///
    /// # Errors
    ///
    /// A database or conversion error.
    pub async fn read_global_policy(&mut self, family: &str) -> Result<GlobalPolicySnapshot, Error> {
        let row = sqlx::query!(
            r#"SELECT s.global_policy_version,
                      s.builtin_policy_version,
                      g.id AS "policy_id?",
                      g.family AS "policy_family?",
                      g.version AS "policy_version?",
                      g.document::text AS "document_json?",
                      g.updated_by AS "updated_by?",
                      (extract(epoch FROM g.updated_at) * 1000)::bigint AS "updated_ms?"
               FROM app.platform_state AS s
               LEFT JOIN app.global_policies AS g ON g.family = $1
               WHERE s.singleton"#,
            family,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let global_policy_version = convert::unsigned(row.global_policy_version)?;
        let builtin_policy_version = convert::unsigned(row.builtin_policy_version)?;
        let policy = match (
            row.policy_id,
            row.policy_family,
            row.policy_version,
            row.document_json,
            row.updated_by,
            row.updated_ms,
        ) {
            (Some(id), Some(fam), Some(ver), Some(doc), Some(by), Some(ms)) => Some(GlobalPolicyRow {
                id: convert::id(id),
                family: fam,
                version: convert::unsigned(ver)?,
                document_json: doc,
                updated_by: convert::id(by),
                updated_ms: convert::unsigned(ms)?,
            }),
            _ => None,
        };
        Ok(GlobalPolicySnapshot { global_policy_version, builtin_policy_version, policy })
    }

    /// Locks the global policy row for `family` at place 7 (`FOR NO KEY UPDATE`) after `platform_state` (place 1)
    /// and actor/session (places 2–3) are held (`MT-95`, `MT-119`, `P1.2m`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if place 1 is not held or place 7 is out of order, or a database error.
    pub async fn lock_global_policy(&mut self, family: &str) -> Result<GlobalPolicySnapshot, Error> {
        self.held.require_exclusive(Place::PlatformState, ONE)?;
        self.held.check_unknown_key(Place::GlobalPolicy)?;

        let state_row = sqlx::query!(
            "SELECT global_policy_version, builtin_policy_version FROM app.platform_state WHERE singleton",
        )
        .fetch_one(&mut *self.tx)
        .await?;

        let policy_row = sqlx::query!(
            r#"SELECT id, family, version, document::text AS "document_json!",
                      updated_by, (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.global_policies
               WHERE family = $1
               FOR NO KEY UPDATE"#,
            family,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let policy = if let Some(row) = policy_row {
            self.held.take(Place::GlobalPolicy, row.id, Hold::Exclusive)?;
            Some(GlobalPolicyRow {
                id: convert::id(row.id),
                family: row.family,
                version: convert::unsigned(row.version)?,
                document_json: row.document_json,
                updated_by: convert::id(row.updated_by),
                updated_ms: convert::unsigned(row.updated_ms)?,
            })
        } else {
            None
        };

        Ok(GlobalPolicySnapshot {
            global_policy_version: convert::unsigned(state_row.global_policy_version)?,
            builtin_policy_version: convert::unsigned(state_row.builtin_policy_version)?,
            policy,
        })
    }

    /// Upserts `app.global_policies` for `family` (creating version `1` or incrementing `version + 1`) and
    /// increments `app.platform_state.global_policy_version` under the already-held place-1 lock (`MT-86`,
    /// `MT-117`, `MT-119`, `P1.2m`). Returns `(updated_policy, new_global_policy_version)`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] or a database error.
    pub async fn upsert_global_policy(
        &mut self,
        new_id: &Id,
        family: &str,
        document_json: &str,
        updated_by: &Id,
        now_ms: u64,
    ) -> Result<(GlobalPolicyRow, u64), Error> {
        self.held.require_exclusive(Place::PlatformState, ONE)?;
        let new_uuid = convert::uuid(new_id)?;
        let actor_uuid = convert::uuid(updated_by)?;

        let existing = sqlx::query_scalar!("SELECT id FROM app.global_policies WHERE family = $1", family,)
            .fetch_optional(&mut *self.tx)
            .await?;

        let (row_id, row_family, row_version, row_document_json) = if let Some(existing_uuid) = existing {
            self.held.require_exclusive(Place::GlobalPolicy, existing_uuid)?;
            let r = sqlx::query!(
                r#"UPDATE app.global_policies
                   SET version = version + 1,
                       document = $2::text::jsonb,
                       updated_by = $3,
                       updated_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
                   WHERE id = $1
                   RETURNING id, family, version, document::text AS "document_json!""#,
                existing_uuid,
                document_json,
                actor_uuid,
                convert::ms(now_ms)?,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            (r.id, r.family, r.version, r.document_json)
        } else {
            self.held.take(Place::GlobalPolicy, new_uuid, Hold::Exclusive)?;
            let r = sqlx::query!(
                r#"INSERT INTO app.global_policies (id, family, version, document, updated_by, updated_at)
                   VALUES ($1, $2, 1, $3::text::jsonb, $4, 'epoch'::timestamptz + $5::bigint * interval '1 millisecond')
                   RETURNING id, family, version, document::text AS "document_json!""#,
                new_uuid,
                family,
                document_json,
                actor_uuid,
                convert::ms(now_ms)?,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            (r.id, r.family, r.version, r.document_json)
        };

        let new_global_version = sqlx::query_scalar!(
            "UPDATE app.platform_state
             SET global_policy_version = global_policy_version + 1
             WHERE singleton
             RETURNING global_policy_version",
        )
        .fetch_one(&mut *self.tx)
        .await?;

        Ok((
            GlobalPolicyRow {
                id: convert::id(row_id),
                family: row_family,
                version: convert::unsigned(row_version)?,
                document_json: row_document_json,
                updated_by: updated_by.clone(),
                updated_ms: now_ms,
            },
            convert::unsigned(new_global_version)?,
        ))
    }
}
