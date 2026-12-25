//! What devices' policies are compiled from, in every family (`docs/spec/multi-tenancy.md`, `MT-114`, `MT-117`, `MT-186`).
//!
//! The `hello` and the sweep read what applies to one device, and a change by an operator reads the whole tenant. Both get
//! the same types, so that the server has one way to make a device's input of them.

use std::collections::BTreeMap;

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::policy::{DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0};
use sqlx::types::Uuid;

use crate::convert;
use crate::error::Error;
use crate::policy::{parse_policy_schemas_json, parse_ring};
use crate::policy_authoring::{GlobalPolicyRow, PolicyAssignmentRow, PolicyRow, TagRow, parse_policy_target};
use crate::scope::TenantTx;
use crate::update_decisions::{DecisionRow, StoredDecision, TargetedDecision};

/// The families that this server compiles.
pub const POLICY_FAMILIES: [&str; 2] = [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY];

/// The `global` level and the platform's two versions, all read by one statement. What is read before the version could be
/// stored under a version that is newer than it is, and the sweep would never come back (`MT-114`, `MT-186`, item 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalPolicies {
    /// `platform_state.global_policy_version`.
    pub global_policy_version: u64,
    /// `platform_state.builtin_policy_version` (`MT-121.2`).
    pub builtin_policy_version: u64,
    /// The policy of each family that has one.
    pub policies: BTreeMap<String, GlobalPolicyRow>,
    /// The decisions on Windows updates.
    pub decisions: Vec<StoredDecision>,
}

/// The policies, assignments, tags and decisions of one tenant: all of them, or those that apply to one device.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TenantPolicies {
    /// The policies of every family, by identifier.
    pub policies: BTreeMap<Id, PolicyRow>,
    /// Their assignments, by identifier.
    pub assignments: Vec<PolicyAssignmentRow>,
    /// The tags, by identifier.
    pub tags: BTreeMap<Id, TagRow>,
    /// The decisions on Windows updates.
    pub decisions: Vec<TargetedDecision>,
}

/// Everything that one device's policy is compiled from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePolicyCascade {
    /// The device.
    pub device_id: Id,
    /// Its site.
    pub site_id: Id,
    /// Its ring.
    pub ring: DeviceRing,
    /// The families that its agent announced (`hello.policy_schemas`).
    pub policy_schemas: BTreeMap<String, u16>,
    /// The `global` level.
    pub global: GlobalPolicies,
    /// What of its tenant applies to it. Every tag here is one that it carries.
    pub tenant: TenantPolicies,
}

impl TenantTx {
    /// Reads the platform's versions and the `global` level of `families`, in one statement.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for a stored value that is not one.
    pub async fn load_global_policies(&mut self, families: &[&str]) -> Result<GlobalPolicies, Error> {
        let families: Vec<String> = families.iter().map(|family| (*family).to_owned()).collect();
        let rows = sqlx::query!(
            r#"SELECT s.global_policy_version, s.builtin_policy_version,
                      l.id AS "id?", l.family, l.version AS "version?", l.document, l.by_whom AS "by_whom?",
                      l.at_ms AS "at_ms?", l.update_key, l.decision, l.through_revision, l.released_through_ms, l.locked,
                      l.reason
               FROM app.platform_state AS s
               LEFT JOIN (
                   SELECT g.id, g.family, g.version, g.document::text AS document, g.updated_by AS by_whom,
                          (extract(epoch FROM g.updated_at) * 1000)::bigint AS at_ms, NULL::text AS update_key,
                          NULL::text AS decision, NULL::integer AS through_revision, NULL::bigint AS released_through_ms,
                          NULL::boolean AS locked, NULL::text AS reason
                   FROM app.global_policies AS g
                   WHERE g.family = ANY($1::text[])
                   UNION ALL
                   SELECT d.id, NULL, d.version, NULL, d.decided_by,
                          round(extract(epoch FROM d.decided_at) * 1000)::bigint, d.update_key, d.decision,
                          d.through_revision, d.released_through_ms, d.locked, d.reason
                   FROM app.global_update_decisions AS d
                   WHERE $2 = ANY($1::text[])
               ) AS l ON true
               WHERE s.singleton
               ORDER BY l.id"#,
            &families,
            WINDOWS_UPDATE_FAMILY,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let first = rows.first().ok_or(sqlx::Error::RowNotFound)?;
        let mut global = GlobalPolicies {
            global_policy_version: convert::unsigned(first.global_policy_version)?,
            builtin_policy_version: convert::unsigned(first.builtin_policy_version)?,
            policies: BTreeMap::new(),
            decisions: Vec::new(),
        };
        for row in rows {
            // Without a policy and a decision there is one row, with the versions alone.
            let (Some(id), Some(version), Some(by), Some(at_ms)) = (row.id, row.version, row.by_whom, row.at_ms) else {
                continue;
            };
            if let (Some(family), Some(document_json)) = (row.family, row.document) {
                let policy = GlobalPolicyRow {
                    id: convert::id(id),
                    family: family.clone(),
                    version: convert::unsigned(version)?,
                    document_json,
                    updated_by: convert::id(by),
                    updated_ms: convert::unsigned(at_ms)?,
                };
                global.policies.insert(family, policy);
            } else if let (Some(update_key), Some(decision), Some(locked), Some(reason)) =
                (row.update_key, row.decision, row.locked, row.reason)
            {
                let decision = DecisionRow {
                    id,
                    update_key,
                    decision,
                    through_revision: row.through_revision,
                    released_through_ms: row.released_through_ms,
                    locked,
                    reason,
                    version,
                    decided_by: by,
                    decided_ms: at_ms,
                };
                global.decisions.push(decision.read()?);
            }
        }
        Ok(global)
    }

    /// Reads everything of this tenant that a device's policy can be compiled from, and `tenants.policy_revision`.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for a stored value that is not one.
    pub async fn load_tenant_policies(&mut self) -> Result<(u64, TenantPolicies), Error> {
        let policy_revision = self.tenant_policy_revision().await?;
        let policy_rows = sqlx::query!(
            r#"SELECT id, family, name, version, document::text AS "document_json!", updated_by,
                      (extract(epoch FROM updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.policies
               WHERE tenant_id = $1
               ORDER BY id"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let mut tenant = TenantPolicies::default();
        for row in policy_rows {
            let policy = PolicyRow {
                id: convert::id(row.id),
                family: row.family,
                name: row.name,
                version: convert::unsigned(row.version)?,
                document_json: row.document_json,
                updated_by: convert::id(row.updated_by),
                updated_ms: convert::unsigned(row.updated_ms)?,
            };
            tenant.policies.insert(policy.id.clone(), policy);
        }
        let assignment_rows = sqlx::query!(
            r#"SELECT id, policy_id, family, level, site_id, ring, tag_id, device_id, assigned_by,
                      (extract(epoch FROM assigned_at) * 1000)::bigint AS "assigned_ms!"
               FROM app.policy_assignments
               WHERE tenant_id = $1
               ORDER BY id"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in assignment_rows {
            tenant.assignments.push(PolicyAssignmentRow {
                id: convert::id(row.id),
                policy_id: convert::id(row.policy_id),
                family: row.family,
                target: parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?,
                assigned_by: convert::id(row.assigned_by),
                assigned_ms: convert::unsigned(row.assigned_ms)?,
            });
        }
        let tag_rows = sqlx::query!(
            r#"SELECT id, name, priority, (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!"
               FROM app.tags
               WHERE tenant_id = $1"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in tag_rows {
            let tag = TagRow {
                id: convert::id(row.id),
                name: row.name,
                priority: row.priority,
                created_ms: convert::unsigned(row.created_ms)?,
            };
            tenant.tags.insert(tag.id.clone(), tag);
        }
        tenant.decisions = self.update_decisions().await?;
        Ok((policy_revision, tenant))
    }

    /// Reads everything that one device's policy is compiled from (`MT-50` to `MT-62`, `MT-114`). `None` if the tenant has no
    /// such device.
    ///
    /// The family `windows_update` is read only for an agent that announced it: what is stored there cannot keep another one
    /// from its Defender policy (`MT-186`, item 1).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`](crate::ErrorKind::Invalid) for a stored value that is not one.
    pub async fn load_device_policy_cascade(&mut self, device_id: &Id) -> Result<Option<DevicePolicyCascade>, Error> {
        let device = convert::uuid(device_id)?;
        let Some(placed) = sqlx::query!(
            r#"SELECT site_id, ring, policy_schemas::text AS "policy_schemas_json!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(None);
        };
        let policy_schemas = parse_policy_schemas_json(&placed.policy_schemas_json)?;
        let lists_updates =
            policy_schemas.get(WINDOWS_UPDATE_FAMILY).is_some_and(|major| *major >= WINDOWS_UPDATE_SCHEMA_V1_0.major);
        let families = if lists_updates { &POLICY_FAMILIES[..] } else { &[DEFENDER_FAMILY][..] };
        let global = self.load_global_policies(families).await?;

        let mut tenant = TenantPolicies::default();
        for tag in self.read_tags_of_device(device).await? {
            tenant.tags.insert(tag.id.clone(), tag);
        }
        let tags: Vec<Uuid> = tenant.tags.keys().map(convert::uuid).collect::<Result<_, _>>()?;
        let names: Vec<String> = families.iter().map(|family| (*family).to_owned()).collect();
        let rows = sqlx::query!(
            r#"SELECT a.id, a.family, a.level, a.site_id, a.ring, a.tag_id, a.device_id, a.assigned_by,
                      (extract(epoch FROM a.assigned_at) * 1000)::bigint AS "assigned_ms!",
                      p.id AS policy_id, p.name, p.version, p.document::text AS "document_json!", p.updated_by,
                      (extract(epoch FROM p.updated_at) * 1000)::bigint AS "updated_ms!"
               FROM app.policy_assignments AS a
               JOIN app.policies AS p ON p.tenant_id = a.tenant_id AND p.id = a.policy_id AND p.family = a.family
               WHERE a.tenant_id = $1
                 AND a.family = ANY($2::text[])
                 AND (a.level = 'tenant'
                      OR (a.level = 'site' AND a.site_id = $3)
                      OR (a.level = 'ring' AND a.ring = $4)
                      OR (a.level = 'tag' AND a.tag_id = ANY($5::uuid[]))
                      OR (a.level = 'device' AND a.device_id = $6))
               ORDER BY a.id"#,
            self.tenant,
            &names,
            placed.site_id,
            placed.ring,
            &tags,
            device,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for row in rows {
            tenant.assignments.push(PolicyAssignmentRow {
                id: convert::id(row.id),
                policy_id: convert::id(row.policy_id),
                family: row.family.clone(),
                target: parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?,
                assigned_by: convert::id(row.assigned_by),
                assigned_ms: convert::unsigned(row.assigned_ms)?,
            });
            let policy = PolicyRow {
                id: convert::id(row.policy_id),
                family: row.family,
                name: row.name,
                version: convert::unsigned(row.version)?,
                document_json: row.document_json,
                updated_by: convert::id(row.updated_by),
                updated_ms: convert::unsigned(row.updated_ms)?,
            };
            tenant.policies.insert(policy.id.clone(), policy);
        }
        if lists_updates {
            tenant.decisions = self.update_decisions_for(placed.site_id, &placed.ring, &tags, device).await?;
        }
        Ok(Some(DevicePolicyCascade {
            device_id: device_id.clone(),
            site_id: convert::id(placed.site_id),
            ring: parse_ring(&placed.ring)?,
            policy_schemas,
            global,
            tenant,
        }))
    }
}
