//! Devices, their keys, handshake state, revocation and durable `duplicate_identity` alerts
//! (MT-2, MT-3, MT-38 to MT-40, MT-95, MT-102 to MT-106, PR-35 to PR-51, PR-110, PR-127, PR-149, PR-159 to PR-161).

use std::collections::BTreeMap;

use ownrmm_proto::alert::{AlertKind, alert_event_id};
use ownrmm_proto::api::{DeviceUninstallRecord, DeviceUninstallRequestInfo};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::json::{self, Value};

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::cross_tenant::FleetDevice;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Default page size for listing a tenant's devices (MT-103).
pub const DEVICES_PAGE: u32 = 100;

/// Minimum interval between `device.handshake_failed` audit entries for one device (PR-127, PR-161).
pub const HANDSHAKE_FAILURE_AUDIT_COOLDOWN_MS: u64 = 3_600_000;

/// Minimum interval between `duplicate_identity` audit entries after alert open (PR-160).
pub const DUPLICATE_IDENTITY_AUDIT_COOLDOWN_MS: u64 = 3_600_000;

pub(crate) const fn os_family_name(family: OsFamily) -> &'static str {
    match family {
        OsFamily::Windows => "windows",
        OsFamily::Macos => "macos",
        OsFamily::Linux => "linux",
    }
}

pub(crate) fn parse_os_family(text: &str) -> Result<OsFamily, Error> {
    match text {
        "windows" => Ok(OsFamily::Windows),
        "macos" => Ok(OsFamily::Macos),
        "linux" => Ok(OsFamily::Linux),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored os_family is not known")),
    }
}

pub(crate) const fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64",
        Arch::Aarch64 => "aarch64",
    }
}

pub(crate) fn parse_arch(text: &str) -> Result<Arch, Error> {
    match text {
        "x86_64" => Ok(Arch::X86_64),
        "aarch64" => Ok(Arch::Aarch64),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored arch is not known")),
    }
}

/// A device to create at enrollment (PR-31, PR-37, PR-159).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The site of this tenant it belongs to.
    pub site: Id,
    /// Its Ed25519 public key: the 32 bytes `ownrmm_proto::sign::PublicKey` accepts.
    pub public_key: [u8; 32],
    /// The token that enrolled it, which a repeated request is matched against (PR-35).
    pub enrollment_token: Option<Id>,
    /// When it enrolled.
    pub enrolled_ms: u64,
    /// Endpoint-reported hostname (PR-31, PR-66).
    pub hostname: Option<String>,
    /// Endpoint-reported OS family (PR-31).
    pub os_family: Option<OsFamily>,
    /// Endpoint-reported OS version text, if known.
    pub os_version: Option<String>,
    /// Endpoint-reported processor architecture (PR-31).
    pub arch: Option<Arch>,
    /// Endpoint-reported agent version (PR-17, PR-31).
    pub agent_version: Option<String>,
}

/// A device's compact identity row (MT-2, MT-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its identifier.
    pub id: Id,
    /// Its site.
    pub site: Id,
    /// Its ring: `canary`, `standard` or `critical`.
    pub ring: String,
    /// Its public key.
    pub public_key: [u8; 32],
    /// Whether it is revoked. A revoked device's key is never accepted again (PR-111).
    pub revoked: bool,
    /// What the agent says the machine is called: text from an endpoint (PR-66).
    pub hostname: Option<String>,
}

/// One target device locked exclusively at place 11 before creating a job (MT-95, MT-99).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedRunDevice {
    /// Its identifier.
    pub id: Id,
    /// Endpoint-reported operating-system family, if known.
    pub os_family: Option<OsFamily>,
    /// Whether it has been revoked.
    pub revoked: bool,
    /// Whether the agent's uninstall has been confirmed (`MT-139.1`).
    pub agent_removed: bool,
}

/// What the agent channel handshake needs from one read-only lookup inside `TenantScope::for_device`
/// (MT-7, MT-39, PR-47 to PR-49, PR-149, PR-161).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeDevice {
    /// The device's identifier.
    pub id: Id,
    /// Its site.
    pub site: Id,
    /// Its stored Ed25519 public key.
    pub public_key: [u8; 32],
    /// Whether the device is revoked.
    pub revoked: bool,
    /// Whether the agent's uninstall has been confirmed (`MT-139.1`, `PR-186`).
    pub agent_removed: bool,
    /// Whether the device's tenant is archived (MT-7).
    pub tenant_archived: bool,
    /// The last protocol version this device authenticated with (PR-149).
    pub last_protocol_version: Option<u32>,
    /// When a failed handshake was last audited for this device (PR-127, PR-161).
    pub last_handshake_failure_audit_ms: Option<u64>,
}

/// One device in a tenant's device list (`GET /api/v1/tenants/{tenant_id}/devices`, MT-102, MT-103).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSummaryRow {
    /// The device's identifier.
    pub id: Id,
    /// Its site.
    pub site: Id,
    /// Endpoint-reported hostname, or `None`.
    pub hostname: Option<String>,
    /// Endpoint-reported OS family, or `None`.
    pub os_family: Option<OsFamily>,
    /// Endpoint-reported OS version text, or `None`.
    pub os_version: Option<String>,
    /// Endpoint-reported processor architecture, or `None`.
    pub arch: Option<Arch>,
    /// Endpoint-reported agent version, or `None`.
    pub agent_version: Option<String>,
    /// Its update ring: `canary`, `standard` or `critical`.
    pub ring: String,
    /// Whether it is connected on the current presence epoch (MT-40, MT-103).
    pub connected: bool,
    /// When it enrolled.
    pub enrolled_ms: u64,
    /// When the server last heard from it.
    pub last_seen_ms: Option<u64>,
    /// When it was revoked, or `None`.
    pub revoked_ms: Option<u64>,
    /// When a confirmed agent uninstall was recorded, or `None` (`MT-139.1`).
    pub agent_removed_ms: Option<u64>,
}

/// Full metadata for one device (`GET /api/v1/tenants/{tenant_id}/devices/{device_id}` and revoke response,
/// MT-102).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDetail {
    /// The summary fields.
    pub summary: DeviceSummaryRow,
    /// The enrollment token that admitted this device, or `None`.
    pub enrollment_token: Option<Id>,
    /// Capabilities JSON object text, parsed by `ownrmm_proto::json` (PR-67).
    pub capabilities_json: String,
    /// SHA-256 of the policy document last reported by the agent, or `None`.
    pub reported_policy_sha256: Option<[u8; 32]>,
    /// Last protocol version the device authenticated with (PR-149).
    pub last_protocol_version: Option<u32>,
    /// Confirmed immutable agent removal record, if `summary.agent_removed_ms` is `Some` (`MT-139.3`).
    pub agent_removal: Option<DeviceUninstallRecord>,
    /// Pending operator remote uninstall request, if one is currently open (`MT-139.2`).
    pub pending_uninstall_request: Option<DeviceUninstallRequestInfo>,
    /// When the agent last did not see every process of a terminal end (`RT-39`, item 4).
    pub terminal_tree_left_ms: Option<u64>,
}

/// Why a known device's handshake failed (PR-127, PR-161, MT-106).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandshakeFailureReason {
    /// Envelope signature verification failed.
    BadSignature,
    /// Signed payload claims (`device_id`, `nonce`, `audience`, `protocol`) failed.
    BadClaims,
    /// Signature verified, but the device is revoked (`4403`).
    Revoked,
}

impl HandshakeFailureReason {
    /// The word MT-106 and PR-161 record in `device.handshake_failed`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadSignature => "bad_signature",
            Self::BadClaims => "bad_claims",
            Self::Revoked => "revoked",
        }
    }
}

/// Outcome of revoking a device (PR-110, MT-102, MT-105, MT-106).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokedDevice {
    /// Newly revoked; `connected` was cleared, unfinished jobs were ended as `revoked`, and the caller
    /// writes one `device.revoke` audit entry and closes any live or superseded channels with `4403`.
    Revoked {
        /// The updated device detail (`revoked_ms: Some(now_ms)`, `connected: false`).
        device: DeviceDetail,
        /// Unfinished jobs ended as `revoked`.
        jobs_revoked: u64,
    },
    /// Already revoked; nothing was written and the caller writes no audit entry (MT-72), while still
    /// closing any stale live channel with `4403` (MT-102).
    AlreadyRevoked(DeviceDetail),
    /// No device of this tenant has that identifier (`404 not_found`).
    NotFound,
}

/// What triggered a `duplicate_identity` event (PR-51, PR-160, MT-106).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DuplicateTrigger {
    /// The superseded connection answered the 5-second WebSocket ping probe.
    LivePong,
    /// The device's connection was replaced three times within 10 minutes.
    RapidReplace,
}

impl DuplicateTrigger {
    /// The word MT-106 and PR-160 record in the alert and audit detail.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LivePong => "live_pong",
            Self::RapidReplace => "rapid_replace",
        }
    }
}

/// Input for durably storing a `duplicate_identity` alert and its audit entry (PR-51, PR-160, MT-105).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateIdentityEvent {
    /// Identifier to assign if a new open alert row is inserted.
    pub alert_id: Id,
    /// The device whose key was seen on two live holders.
    pub device_id: Id,
    /// Which trigger fired.
    pub trigger: DuplicateTrigger,
    /// Replacements observed in the 10-minute window.
    pub replacements_in_window: u32,
    /// The newer connection's session identifier.
    pub new_session_id: Id,
    /// The displaced connection's session identifier.
    pub previous_session_id: Id,
    /// Server clock read after locking the tenant row.
    pub now_ms: u64,
}

/// Outcome of [`TenantTx::record_duplicate_identity`] (PR-160).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDuplicateIdentity {
    /// The alert row's identifier (the new row's id on open, or the existing open alert's id on upsert).
    pub alert_id: Id,
    /// `true` when a new open alert row was inserted; `false` when an existing open alert was updated.
    pub opened: bool,
    /// The alert's current occurrence count (saturating at `i32::MAX`).
    pub occurrences: u32,
    /// `true` when a `duplicate_identity` audit entry was queued on this transaction.
    pub audited: bool,
}

struct SummaryRaw {
    id: sqlx::types::Uuid,
    site_id: sqlx::types::Uuid,
    hostname: Option<String>,
    os_family: Option<String>,
    os_version: Option<String>,
    arch: Option<String>,
    agent_version: Option<String>,
    ring: String,
    connected: bool,
    enrolled_ms: i64,
    last_seen_ms: Option<i64>,
    revoked_ms: Option<i64>,
    agent_removed_ms: Option<i64>,
}

fn summary_from(row: SummaryRaw) -> Result<DeviceSummaryRow, Error> {
    Ok(DeviceSummaryRow {
        id: convert::id(row.id),
        site: convert::id(row.site_id),
        hostname: row.hostname,
        os_family: row.os_family.as_deref().map(parse_os_family).transpose()?,
        os_version: row.os_version,
        arch: row.arch.as_deref().map(parse_arch).transpose()?,
        agent_version: row.agent_version,
        ring: row.ring,
        connected: row.connected,
        enrolled_ms: convert::unsigned(row.enrolled_ms)?,
        last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
        revoked_ms: row.revoked_ms.map(convert::unsigned).transpose()?,
        agent_removed_ms: row.agent_removed_ms.map(convert::unsigned).transpose()?,
    })
}

impl TenantTx {
    /// Creates a device with its key, in one statement, populating the endpoint facts carried by
    /// `EnrollPayload` (PR-31, PR-37, PR-159). Returns `false`, and creates nothing, when a device in any
    /// tenant already holds this public key (MT-17, PR-36): the key's unique index is consulted with
    /// `ON CONFLICT DO NOTHING`, so the transaction is not aborted and can still write the refusal's audit
    /// entry (MT-38).
    ///
    /// Notes place 11 ([`Place::Device`]) in MT-95's lock order because the insert may wait at
    /// `device_keys_public_key_key` for another uncommitted enrollment with the same public key.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below place 11 is held or another device at or above `device.id`
    /// is already locked, [`ErrorKind::ForeignKey`] when the site or token is not this tenant's,
    /// [`ErrorKind::Check`] when a string exceeds its column limit, or another database error.
    pub async fn insert_device(&mut self, device: &NewDevice) -> Result<bool, Error> {
        let id = convert::uuid(&device.id)?;
        self.held.take(Place::Device, id, Hold::Exclusive)?;
        let inserted = sqlx::query!(
            "WITH key AS (
                 INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
                 VALUES ($1, $2, $1, $3, 'epoch'::timestamptz + $6::bigint * interval '1 millisecond')
                 ON CONFLICT (public_key) DO NOTHING
                 RETURNING device_id
             )
             INSERT INTO app.devices
                 (id, tenant_id, site_id, enrollment_token_id, enrolled_at,
                  hostname, os_family, os_version, arch, agent_version)
             SELECT key.device_id, $2, $4, $5,
                    'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                    $7, $8, $9, $10, $11
             FROM key",
            id,
            self.tenant,
            &device.public_key[..],
            convert::uuid(&device.site)?,
            device.enrollment_token.as_ref().map(convert::uuid).transpose()?,
            convert::ms(device.enrolled_ms)?,
            device.hostname.as_deref(),
            device.os_family.map(os_family_name),
            device.os_version.as_deref(),
            device.arch.map(arch_name),
            device.agent_version.as_deref(),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(inserted.rows_affected() == 1)
    }

    /// One device of this tenant, or `None`: an identifier of another tenant's device finds nothing.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device(&mut self, id: &Id) -> Result<Option<Device>, Error> {
        let row = sqlx::query!(
            r#"SELECT d.site_id, d.ring, d.revoked_at IS NOT NULL AS "revoked!", d.hostname, k.public_key
               FROM app.devices AS d
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(Device {
                id: id.clone(),
                site: convert::id(row.site_id),
                ring: row.ring,
                public_key: convert::bytes32(&row.public_key)?,
                revoked: row.revoked,
                hostname: row.hostname,
            })
        })
        .transpose()
    }

    /// Read-only lookup for the agent channel handshake (MT-7, MT-39, PR-47 to PR-49, PR-149, PR-161).
    /// Returns the device's public key, revocation state, whether its tenant is archived, its last protocol
    /// version and its last failed-handshake audit timestamp in one statement.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_for_handshake(&mut self, id: &Id) -> Result<Option<HandshakeDevice>, Error> {
        let row = sqlx::query!(
            r#"SELECT d.site_id,
                      d.revoked_at IS NOT NULL AS "revoked!",
                      d.agent_removed_at IS NOT NULL AS "agent_removed!",
                      t.archived_at IS NOT NULL AS "tenant_archived!",
                      d.last_protocol_version,
                      (extract(epoch FROM d.last_handshake_failure_audit_at) * 1000)::bigint
                          AS "last_handshake_failure_audit_ms?",
                      k.public_key
               FROM app.devices AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            convert::uuid(id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            let last_protocol_version = row
                .last_protocol_version
                .map(|v| u32::try_from(v).map_err(|_| Error::new(ErrorKind::Invalid, "a protocol version is negative")))
                .transpose()?;
            Ok(HandshakeDevice {
                id: id.clone(),
                site: convert::id(row.site_id),
                public_key: convert::bytes32(&row.public_key)?,
                revoked: row.revoked,
                agent_removed: row.agent_removed,
                tenant_archived: row.tenant_archived,
                last_protocol_version,
                last_handshake_failure_audit_ms: row
                    .last_handshake_failure_audit_ms
                    .map(convert::unsigned)
                    .transpose()?,
            })
        })
        .transpose()
    }

    /// Full metadata for one device of this tenant (`GET .../devices/{device_id}`, MT-102).
    ///
    /// `terminal_tree_left_ms` is there until the PC says that it has started since (MT-243). Both of its starts are by its own
    /// clock. The ten minutes are for one that corrects its clock a little.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_detail(&mut self, id: &Id) -> Result<Option<DeviceDetail>, Error> {
        let row = sqlx::query!(
            r#"SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                      d.ring, (d.connected AND d.presence_epoch = s.presence_epoch) AS "connected!",
                      (extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                      (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                      (extract(epoch FROM d.revoked_at) * 1000)::bigint AS "revoked_ms?",
                      (extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS "agent_removed_ms?",
                      d.enrollment_token_id,
                      d.capabilities::text AS "capabilities_json!",
                      d.reported_policy_sha256,
                      d.last_protocol_version,
                      CASE WHEN then_.boot IS NULL OR now_.boot IS NULL OR now_.boot <= then_.boot + 600000
                           THEN (extract(epoch FROM t.left_at) * 1000)::bigint
                      END AS "terminal_tree_left_ms?"
               FROM app.devices AS d
               CROSS JOIN app.platform_state AS s
               LEFT JOIN LATERAL (
                   SELECT max(tree_left_at) AS left_at FROM app.terminals
                   WHERE tenant_id = d.tenant_id AND device_id = d.id AND tree_left_at IS NOT NULL
               ) AS t ON true
               -- When the PC had started, by its own clock, as the server knew it then: the oldest it still knows if that is gone.
               LEFT JOIN LATERAL (
                   SELECT (payload #>> '{boot_time_ms,value}')::bigint AS boot FROM app.device_inventory_history
                   WHERE tenant_id = d.tenant_id AND device_id = d.id AND section = 'os' AND t.left_at IS NOT NULL
                   ORDER BY received_at <= t.left_at DESC,
                            CASE WHEN received_at <= t.left_at THEN generation END DESC, generation ASC
                   LIMIT 1
               ) AS then_ ON true
               LEFT JOIN LATERAL (
                   SELECT (payload #>> '{boot_time_ms,value}')::bigint AS boot FROM app.device_inventory_current
                   WHERE tenant_id = d.tenant_id AND device_id = d.id AND section = 'os' AND t.left_at IS NOT NULL
               ) AS now_ ON true
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            convert::uuid(id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let summary = summary_from(SummaryRaw {
            id: row.id,
            site_id: row.site_id,
            hostname: row.hostname,
            os_family: row.os_family,
            os_version: row.os_version,
            arch: row.arch,
            agent_version: row.agent_version,
            ring: row.ring,
            connected: row.connected,
            enrolled_ms: row.enrolled_ms,
            last_seen_ms: row.last_seen_ms,
            revoked_ms: row.revoked_ms,
            agent_removed_ms: row.agent_removed_ms,
        })?;
        let reported_policy_sha256 = row.reported_policy_sha256.as_deref().map(convert::bytes32).transpose()?;
        let last_protocol_version = row
            .last_protocol_version
            .map(|v| u32::try_from(v).map_err(|_| Error::new(ErrorKind::Invalid, "a protocol version is negative")))
            .transpose()?;
        let agent_removal = self.device_uninstall_record(id).await?;
        let pending_uninstall_request = self.pending_uninstall_request(id).await?;
        Ok(Some(DeviceDetail {
            summary,
            enrollment_token: row.enrollment_token_id.map(convert::id),
            capabilities_json: row.capabilities_json,
            reported_policy_sha256,
            last_protocol_version,
            agent_removal,
            pending_uninstall_request,
            terminal_tree_left_ms: row.terminal_tree_left_ms.map(convert::unsigned).transpose()?,
        }))
    }

    /// Lists up to `limit` (at most 200) devices of this tenant, ordered `(hostname ASC NULLS LAST, id ASC)`
    /// (MT-103). Run inside [`crate::TenantScope::begin_read`] so the cursor lookup and keyset scan read one
    /// snapshot.
    ///
    /// Unknown or foreign `site` yields an empty page; unknown or foreign `after` yields an empty page;
    /// endpoint hostnames never appear in cursors.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn devices_page(
        &mut self,
        site: Option<&Id>,
        include_revoked: bool,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Vec<DeviceSummaryRow>, Error> {
        let limit = i64::from(limit.min(200));
        if limit == 0 {
            return Ok(Vec::new());
        }
        let site_uuid = site.map(convert::uuid).transpose()?;

        let Some(after_id) = after else {
            let rows = sqlx::query_as!(
                SummaryRaw,
                r#"SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                          d.ring, (d.connected AND d.presence_epoch = s.presence_epoch) AS "connected!",
                          (extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                          (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                          (extract(epoch FROM d.revoked_at) * 1000)::bigint AS "revoked_ms?",
                          (extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS "agent_removed_ms?"
                   FROM app.devices AS d
                   CROSS JOIN app.platform_state AS s
                   WHERE d.tenant_id = $1
                     AND ($2::uuid IS NULL OR d.site_id = $2)
                     AND ($3 OR d.revoked_at IS NULL)
                   ORDER BY d.hostname ASC NULLS LAST, d.id ASC
                   LIMIT $4"#,
                self.tenant,
                site_uuid,
                include_revoked,
                limit,
            )
            .fetch_all(&mut *self.tx)
            .await?;
            return rows.into_iter().map(summary_from).collect();
        };

        let cursor_uuid = convert::uuid(after_id)?;
        let cursor = sqlx::query!(
            "SELECT hostname FROM app.devices WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            cursor_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(cursor) = cursor else {
            return Ok(Vec::new());
        };

        if let Some(cursor_hostname) = cursor.hostname {
            // Non-null cursor: first scan remaining non-null hostnames > (cursor_hostname, cursor_uuid) using
            // devices_tenant_hostname_id directly; only if fewer than `limit` rows remain, append NULL-hostname
            // devices from the tail of the same index.
            let mut rows = sqlx::query_as!(
                SummaryRaw,
                r#"SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                          d.ring, (d.connected AND d.presence_epoch = s.presence_epoch) AS "connected!",
                          (extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                          (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                          (extract(epoch FROM d.revoked_at) * 1000)::bigint AS "revoked_ms?",
                          (extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS "agent_removed_ms?"
                   FROM app.devices AS d
                   CROSS JOIN app.platform_state AS s
                   WHERE d.tenant_id = $1
                     AND ($2::uuid IS NULL OR d.site_id = $2)
                     AND ($3 OR d.revoked_at IS NULL)
                     AND d.hostname IS NOT NULL
                     AND (d.hostname, d.id) > ($4, $5)
                   ORDER BY d.hostname ASC NULLS LAST, d.id ASC
                   LIMIT $6"#,
                self.tenant,
                site_uuid,
                include_revoked,
                cursor_hostname,
                cursor_uuid,
                limit,
            )
            .fetch_all(&mut *self.tx)
            .await?;

            let fetched = i64::try_from(rows.len()).unwrap_or(limit);
            if fetched < limit {
                let remaining = limit - fetched;
                let tail = sqlx::query_as!(
                    SummaryRaw,
                    r#"SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                              d.ring, (d.connected AND d.presence_epoch = s.presence_epoch) AS "connected!",
                              (extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                              (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                              (extract(epoch FROM d.revoked_at) * 1000)::bigint AS "revoked_ms?",
                              (extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS "agent_removed_ms?"
                       FROM app.devices AS d
                       CROSS JOIN app.platform_state AS s
                       WHERE d.tenant_id = $1
                         AND ($2::uuid IS NULL OR d.site_id = $2)
                         AND ($3 OR d.revoked_at IS NULL)
                         AND d.hostname IS NULL
                       ORDER BY d.id ASC
                       LIMIT $4"#,
                    self.tenant,
                    site_uuid,
                    include_revoked,
                    remaining,
                )
                .fetch_all(&mut *self.tx)
                .await?;
                rows.extend(tail);
            }
            rows.into_iter().map(summary_from).collect()
        } else {
            // NULL-hostname cursor: only NULL-hostname rows with id > cursor_uuid follow.
            let rows = sqlx::query_as!(
                SummaryRaw,
                r#"SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                          d.ring, (d.connected AND d.presence_epoch = s.presence_epoch) AS "connected!",
                          (extract(epoch FROM d.enrolled_at) * 1000)::bigint AS "enrolled_ms!",
                          (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                          (extract(epoch FROM d.revoked_at) * 1000)::bigint AS "revoked_ms?",
                          (extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS "agent_removed_ms?"
                   FROM app.devices AS d
                   CROSS JOIN app.platform_state AS s
                   WHERE d.tenant_id = $1
                     AND ($2::uuid IS NULL OR d.site_id = $2)
                     AND ($3 OR d.revoked_at IS NULL)
                     AND d.hostname IS NULL
                     AND d.id > $4
                   ORDER BY d.id ASC
                   LIMIT $5"#,
                self.tenant,
                site_uuid,
                include_revoked,
                cursor_uuid,
                limit,
            )
            .fetch_all(&mut *self.tx)
            .await?;
            rows.into_iter().map(summary_from).collect()
        }
    }

    /// Reads up to `limit` (at most 200) devices of this active tenant ordered by `id ASC` with pure keyset
    /// `id > after`: the building block for a non-`super_admin`'s multi-tenant `GET /api/v1/fleet/devices`
    /// merge (MT-44, MT-100, MT-103). Returns empty if this tenant is archived.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn fleet_devices_page(
        &mut self,
        include_revoked: bool,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Vec<FleetDevice>, Error> {
        let rows = sqlx::query!(
            r#"SELECT d.tenant_id,
                      t.name AS tenant_name,
                      d.id AS device_id,
                      d.site_id,
                      d.hostname,
                      d.ring,
                      (d.connected AND d.presence_epoch = s.presence_epoch) AS "connected!",
                      (extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                      d.revoked_at IS NOT NULL AS "revoked!",
                      (extract(epoch FROM d.agent_removed_at) * 1000)::bigint AS "agent_removed_ms?"
               FROM app.devices AS d
               JOIN app.tenants AS t ON t.id = d.tenant_id
               CROSS JOIN app.platform_state AS s
               WHERE d.tenant_id = $1
                 AND t.archived_at IS NULL
                 AND ($2 OR d.revoked_at IS NULL)
                 AND ($3::uuid IS NULL OR d.id > $3)
               ORDER BY d.id ASC
               LIMIT $4"#,
            self.tenant,
            include_revoked,
            after.map(convert::uuid).transpose()?,
            i64::from(limit.min(200)),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(FleetDevice {
                    tenant: convert::id(row.tenant_id),
                    tenant_name: row.tenant_name,
                    device: convert::id(row.device_id),
                    site: convert::id(row.site_id),
                    hostname: row.hostname,
                    ring: row.ring,
                    connected: row.connected,
                    last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                    revoked: row.revoked,
                    agent_removed_ms: row.agent_removed_ms.map(convert::unsigned).transpose()?,
                })
            })
            .collect()
    }

    /// Records the negotiated protocol version for a device when it changed (PR-149, MT-105). The caller
    /// holds the tenant row shared (or exclusive) and confirmed it is not archived.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or a lock below place 11 is held,
    /// [`ErrorKind::Invalid`] when `version < 1`, or a database error.
    pub async fn record_protocol_version(&mut self, device: &Id, version: u32) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        let version = i32::try_from(version)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| Error::new(ErrorKind::Invalid, "a protocol version is out of range"))?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let updated = sqlx::query!(
            "UPDATE app.devices
             SET last_protocol_version = $3
             WHERE tenant_id = $1 AND id = $2 AND last_protocol_version IS DISTINCT FROM $3",
            self.tenant,
            device_uuid,
            version,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(updated.rows_affected() == 1)
    }

    /// Audits a failed handshake (`4401` or `4403`) for a known device in an active tenant at most once an
    /// hour per device (PR-127, PR-161, MT-105, MT-106). Returns `true` when an entry was queued and
    /// `last_handshake_failure_audit_at` updated, or `false` when within the cooldown or the device is missing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or a lock below place 11 is held, or a
    /// database error.
    pub async fn record_handshake_failure_audit(
        &mut self,
        device: &Id,
        reason: HandshakeFailureReason,
        client_short: &str,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT (extract(epoch FROM last_handshake_failure_audit_at) * 1000)::bigint
                          AS "last_audit_ms?"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let last_ms = row.last_audit_ms.map(convert::unsigned).transpose()?;
        let due = last_ms
            .is_none_or(|last| last.checked_add(HANDSHAKE_FAILURE_AUDIT_COOLDOWN_MS).is_some_and(|at| now_ms >= at));
        if !due {
            return Ok(false);
        }
        sqlx::query!(
            "UPDATE app.devices
             SET last_handshake_failure_audit_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        self.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::System,
            action: "device.handshake_failed".to_owned(),
            target: Some(("device".to_owned(), Some(device.clone()))),
            detail: BTreeMap::from([
                ("client".to_owned(), Value::Str(client_short.to_owned())),
                ("reason".to_owned(), Value::Str(reason.as_str().to_owned())),
            ]),
        });
        Ok(true)
    }

    /// Locks a batch of target devices exclusively in ascending `id` order at place 11 before locking a
    /// script version (place 13) and queueing jobs (MT-95, MT-99), serializing cleanly with device
    /// revocation and tenant archiving.
    ///
    /// Returns only the devices found in this tenant, in ascending `id` order. A missing device means the
    /// caller requested an unknown or foreign-tenant device (`404 not_found`, MT-65).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or locks are out of order,
    /// [`ErrorKind::Invalid`] when `device_ids` is empty, or a database error.
    pub async fn lock_devices_for_run(&mut self, device_ids: &[Id]) -> Result<Vec<LockedRunDevice>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if device_ids.is_empty() {
            return Err(Error::new(ErrorKind::Invalid, "at least one target device is required"));
        }
        let mut uuids: Vec<sqlx::types::Uuid> = device_ids.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        uuids.sort_unstable();
        uuids.dedup();
        for &uuid in &uuids {
            self.held.take(Place::Device, uuid, Hold::Exclusive)?;
        }
        let rows = sqlx::query!(
            r#"SELECT id, os_family,
                      revoked_at IS NOT NULL AS "revoked!",
                      agent_removed_at IS NOT NULL AS "agent_removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = ANY($2)
               ORDER BY id ASC
               FOR NO KEY UPDATE"#,
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(LockedRunDevice {
                    id: convert::id(row.id),
                    os_family: row.os_family.as_deref().map(parse_os_family).transpose()?,
                    revoked: row.revoked,
                    agent_removed: row.agent_removed,
                })
            })
            .collect()
    }

    /// Revokes one device of this tenant, clearing `connected` and ending its unfinished jobs as `revoked`
    /// in ascending `id` order (PR-110, MT-102, MT-105, MT-106). The caller holds the tenant row shared (or
    /// exclusive) and writes `device.revoke` on [`RevokedDevice::Revoked`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or a lock below place 11 is held, or a
    /// database error.
    pub async fn revoke_device(&mut self, device: &Id, now_ms: u64) -> Result<RevokedDevice, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        self.held.check_batch(Place::Job)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let locked = sqlx::query!(
            r#"SELECT site_id, revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(locked) = locked else {
            return Ok(RevokedDevice::NotFound);
        };
        if locked.revoked {
            let detail = self
                .device_detail(device)
                .await?
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "a locked device disappeared"))?;
            return Ok(RevokedDevice::AlreadyRevoked(detail));
        }

        let now = convert::ms(now_ms)?;
        sqlx::query!(
            "UPDATE app.devices
             SET revoked_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 connected = false
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // Place 12: unfinished jobs of this device in ascending id order.
        self.held.take_batch(Place::Job, Hold::Exclusive)?;
        let jobs_revoked = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT j.id
                 FROM app.jobs AS j
                 WHERE j.tenant_id = $1 AND j.device_id = $2
                   AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
                 ORDER BY j.id
                 FOR NO KEY UPDATE OF j
             )
             UPDATE app.jobs AS j
             SET state = 'revoked',
                 finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL,
                 cancel_resolved_at = CASE
                     WHEN j.cancelled_at IS NOT NULL THEN coalesce(j.cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                     ELSE NULL
                 END,
                 restore_reconcile_needed = false
             FROM targets
             WHERE j.tenant_id = $1 AND j.id = targets.id",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        // Place 13 (`DeviceUninstallRequest`, MT-140.4): resolve any pending remote uninstall request.
        self.held.take_batch(Place::DeviceUninstallRequest, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT r.id
                 FROM app.device_uninstall_requests AS r
                 WHERE r.tenant_id = $1 AND r.device_id = $2 AND r.status = 'pending'
                 ORDER BY r.id
                 FOR NO KEY UPDATE OF r
             )
             UPDATE app.device_uninstall_requests AS r
             SET status = 'device_revoked',
                 resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 statement = NULL
             FROM targets
             WHERE r.tenant_id = $1 AND r.id = targets.id",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        // Place 13 (`MT-131.4`, `AL-17.2`): clear site offline lease on `{d.site_id} ∪ active member sites`
        // in ascending UUID order -> reset device monitor states -> resolve open device alerts with
        // `resolved_reason = 'device_revoked'` -> close active `site_offline_members` for this device.
        self.held.take_batch(Place::Site, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT s.id
                 FROM app.sites AS s
                 WHERE s.tenant_id = $1
                   AND (
                       s.id = $2
                       OR EXISTS (
                           SELECT 1
                           FROM app.site_offline_members AS m
                           WHERE m.tenant_id = $1 AND m.device_id = $3
                             AND m.site_id = s.id AND m.recovered_at IS NULL
                       )
                   )
                 ORDER BY s.id ASC
                 FOR NO KEY UPDATE OF s
             )
             UPDATE app.sites AS s
             SET site_offline_lease_until = NULL
             FROM targets
             WHERE s.tenant_id = $1 AND s.id = targets.id",
            self.tenant,
            locked.site_id,
            device_uuid,
        )
        .execute(&mut *self.tx)
        .await?;

        self.held.take_batch(Place::MonitorState, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.monitor_states AS m
                 WHERE m.tenant_id = $1 AND m.device_id = $2
                 ORDER BY m.id ASC
                 FOR NO KEY UPDATE OF m
             )
             UPDATE app.monitor_states AS m
             SET phase = 'healthy',
                 alert_id = NULL,
                 last_resolved_alert_id = COALESCE(m.alert_id, m.last_resolved_alert_id),
                 last_resolved_at = CASE
                     WHEN m.alert_id IS NOT NULL THEN 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                     ELSE m.last_resolved_at
                 END,
                 last_resolved_reason = CASE
                     WHEN m.alert_id IS NOT NULL THEN 'device_revoked'
                     ELSE m.last_resolved_reason
                 END,
                 consecutive_fail = 0,
                 first_fail_at = NULL,
                 consecutive_ok = 0,
                 first_ok_at = NULL,
                 flapping = false,
                 flapping_since = NULL,
                 flap_stable_since = NULL,
                 stale_due_at = NULL,
                 lease_until = NULL,
                 updated_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             FROM targets
             WHERE m.tenant_id = $1 AND m.id = targets.id",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        self.held.take_batch(Place::Alert, Hold::Exclusive)?;
        let open_alerts = sqlx::query!(
            r#"SELECT a.id, a.severity, a.last_event_seq
               FROM app.alerts AS a
               WHERE a.tenant_id = $1 AND a.device_id = $2 AND a.state <> 'resolved'
               ORDER BY a.id ASC
               FOR NO KEY UPDATE OF a"#,
            self.tenant,
            device_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        for alert in open_alerts {
            let next_seq = convert::unsigned(alert.last_event_seq)?.saturating_add(1);
            let alert_id = convert::id(alert.id);
            let event_id = alert_event_id(&self.tenant_id, &alert_id, next_seq);
            let event_uuid = convert::uuid(&event_id)?;
            let next_seq_i64 = convert::ms(next_seq)?;
            sqlx::query!(
                "UPDATE app.alerts
                 SET state = 'resolved',
                     resolved_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     resolved_reason = 'device_revoked',
                     flapping = false,
                     flapping_since = NULL,
                     observation_stale = false,
                     observation_stale_at = NULL,
                     notify_due_at = NULL,
                     lease_until = NULL,
                     last_event_seq = $4,
                     last_event_id = $5,
                     version = CASE WHEN version < 9007199254740991 THEN version + 1 ELSE 9007199254740991 END
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                alert.id,
                now,
                next_seq_i64,
                event_uuid,
            )
            .execute(&mut *self.tx)
            .await?;
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, $4, 'resolved', 'resolved', $5, false, false,
                         'system', NULL, '{\"resolved_reason\":\"device_revoked\"}'::jsonb,
                         'epoch'::timestamptz + $6::bigint * interval '1 millisecond', false)",
                event_uuid,
                self.tenant,
                alert.id,
                next_seq_i64,
                alert.severity,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        self.held.take_batch(Place::SiteOfflineMember, Hold::Exclusive)?;
        sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT m.id
                 FROM app.site_offline_members AS m
                 WHERE m.tenant_id = $1 AND m.device_id = $2 AND m.recovered_at IS NULL
                 ORDER BY m.id ASC
                 FOR NO KEY UPDATE OF m
             )
             UPDATE app.site_offline_members AS m
             SET recovered_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
             FROM targets
             WHERE m.tenant_id = $1 AND m.id = targets.id",
            self.tenant,
            device_uuid,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        let detail = self
            .device_detail(device)
            .await?
            .ok_or_else(|| Error::new(ErrorKind::Invalid, "a locked device disappeared"))?;
        Ok(RevokedDevice::Revoked { device: detail, jobs_revoked })
    }

    /// Durably records a `duplicate_identity` alert and, on open or after an hour, its `duplicate_identity`
    /// audit entry in one transaction (PR-51, PR-160, MT-105, MT-106). Any notification sweep reads only
    /// committed `app.alerts` rows, so the alert is stored durably before any notification can be sent.
    ///
    /// Returns `None` when `event.device_id` does not exist in this tenant.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or a lock below place 11 is held, or a
    /// database error.
    pub async fn record_duplicate_identity(
        &mut self,
        event: &DuplicateIdentityEvent,
    ) -> Result<Option<RecordedDuplicateIdentity>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(&event.device_id)?;
        let alert_uuid = convert::uuid(&event.alert_id)?;
        self.held.check_unknown_key(Place::Alert)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let device_row = sqlx::query!(
            r#"SELECT site_id, (extract(epoch FROM last_duplicate_audit_at) * 1000)::bigint AS "last_audit_ms?"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(device_row) = device_row else {
            return Ok(None);
        };
        let site_uuid = device_row.site_id;
        let last_audit_ms = device_row.last_audit_ms.map(convert::unsigned).transpose()?;

        let dedup_key = format!("duplicate_identity:{}", event.device_id);
        let detail_map = BTreeMap::from([
            ("new_session_id".to_owned(), Value::Str(event.new_session_id.as_str().to_owned())),
            ("previous_session_id".to_owned(), Value::Str(event.previous_session_id.as_str().to_owned())),
            ("replacements_in_window".to_owned(), Value::Int(i64::from(event.replacements_in_window))),
            ("trigger".to_owned(), Value::Str(event.trigger.as_str().to_owned())),
        ]);
        let detail_json = String::from_utf8(json::to_canonical(&Value::Object(detail_map.clone())))
            .map_err(|_| Error::new(ErrorKind::Invalid, "an alert detail is not UTF-8"))?;
        let now = convert::ms(event.now_ms)?;
        let open_event_id = alert_event_id(&self.tenant_id, &event.alert_id, 1);
        let open_event_uuid = convert::uuid(&open_event_id)?;

        // Upsert against alerts_one_open_per_key (state <> 'resolved'). Saturate occurrences at i32::MAX
        // without overflowing PostgreSQL integer addition (PR-160, AL-18).
        let row = sqlx::query!(
            r#"INSERT INTO app.alerts
                   (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, detail,
                    occurrences, opened_at, last_seen_at, notify_due_at, last_event_seq, last_event_id)
               VALUES ($1, $2, $3, $4, 'duplicate_identity', 'high', $5, 'open',
                       'Duplicate device identity detected', $6::text::jsonb,
                       1,
                       'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                       1, $8)
               ON CONFLICT (tenant_id, dedup_key) WHERE state <> 'resolved'
               DO UPDATE SET
                   occurrences = CASE
                       WHEN app.alerts.occurrences < 2147483647 THEN app.alerts.occurrences + 1
                       ELSE 2147483647
                   END,
                   last_seen_at = EXCLUDED.last_seen_at,
                   detail = EXCLUDED.detail
               RETURNING id, occurrences, (xmax = 0) AS "opened!""#,
            alert_uuid,
            self.tenant,
            site_uuid,
            device_uuid,
            dedup_key,
            detail_json,
            now,
            open_event_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        self.held.take(Place::Alert, row.id, Hold::Exclusive)?;

        if row.opened {
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, 1, 'opened', 'open', 'high', false, false,
                         'system', NULL, $4::text::jsonb,
                         'epoch'::timestamptz + $5::bigint * interval '1 millisecond', true)",
                open_event_uuid,
                self.tenant,
                row.id,
                detail_json,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            self.note_opened_alert(
                AlertKind::DuplicateIdentity,
                Some(&event.device_id),
                row.id,
                open_event_id,
                event.now_ms,
            );
        }

        let stored_alert_id = convert::id(row.id);
        let occurrences = u32::try_from(row.occurrences)
            .map_err(|_| Error::new(ErrorKind::Invalid, "a stored alert occurrence count is negative"))?;
        let hourly_due = last_audit_ms.is_none_or(|last| {
            last.checked_add(DUPLICATE_IDENTITY_AUDIT_COOLDOWN_MS).is_some_and(|at| event.now_ms >= at)
        });
        let audited = row.opened || hourly_due;
        if audited {
            sqlx::query!(
                "UPDATE app.devices
                 SET last_duplicate_audit_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                device_uuid,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            let mut audit_detail = detail_map;
            audit_detail.insert("alert_id".to_owned(), Value::Str(stored_alert_id.as_str().to_owned()));
            self.audit(AuditRecord {
                time_ms: event.now_ms,
                actor: AuditActor::System,
                action: "duplicate_identity".to_owned(),
                target: Some(("device".to_owned(), Some(event.device_id.clone()))),
                detail: audit_detail,
            });
        }

        Ok(Some(RecordedDuplicateIdentity { alert_id: stored_alert_id, opened: row.opened, occurrences, audited }))
    }
}
