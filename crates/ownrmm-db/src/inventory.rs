//! Endpoint inventory storage, bounded change history, and tenant-scoped software search
//! (`docs/spec/inventory.md`, IN-1 to IN-15; `docs/spec/multi-tenancy.md`, MT-107 to MT-110; `P1.6b`).
//!
//! Every statement runs inside a [`TenantTx`] and names `tenant_id` explicitly (MT-25, MT-27).
//! Committing a completed section follows MT-109's strict lock order: `Tenant (8, shared)` ->
//! `Device (11, FOR NO KEY UPDATE)` -> `DeviceInventory (13)`. Routine reads use `begin_read`
//! (`REPEATABLE READ, READ ONLY`, no locks).

use std::fmt;

use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::{
    CompletedSection, INVENTORY_HISTORY_PER_SECTION as PROTO_HISTORY_PER_SECTION, InventorySection,
    InventorySectionData, InventoryTimeSource, SoftwareArch, SoftwarePackage, SoftwareScope, SoftwareSource,
    StoredSectionState, decode_stored_section,
};

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// Default number of historical revisions retained per `(device_id, section)` (MT-109, Q-97).
pub const INVENTORY_HISTORY_PER_SECTION: u32 = PROTO_HISTORY_PER_SECTION as u32;

/// Default page size for `GET .../devices/{device_id}/inventory/{section}/history` (MT-107, MT-109).
pub const INVENTORY_HISTORY_PAGE: u32 = 100;

/// Default page size for `GET .../inventory/software` (MT-107, MT-109).
pub const SOFTWARE_SEARCH_PAGE: u32 = 100;

/// Read-only snapshot of a device's tenant archive flag, revocation flag, and committed section state
/// (`MT-109`). Used by the agent channel before allocating a multi-chunk buffer or opening a write
/// transaction. Only a verified daily services match can update monitoring on an exact hit (`P1.6f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionCheck {
    /// Whether the device's tenant is archived (MT-7, IN-9).
    pub tenant_archived: bool,
    /// Whether the device is revoked (PR-110, MT-109).
    pub device_revoked: bool,
    /// Currently committed `(generation, section_sha256)` for this section, if ever reported.
    pub stored: Option<StoredSectionState>,
}

/// Device identity and live presence returned at the top of `GET .../devices/{device_id}/inventory`
/// (`MT-107`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInventoryHeader {
    /// The device's identifier.
    pub device_id: Id,
    /// Its site.
    pub site_id: Id,
    /// Whether the device holds an active channel on the server's current presence epoch (MT-40).
    pub connected: bool,
    /// When the server last heard from the device, or `None`.
    pub last_seen_ms: Option<u64>,
    /// Whether the device has been revoked.
    pub revoked: bool,
}

/// One stored current inventory section row (`device_inventory_current`, MT-107, MT-108).
///
/// `Debug` omits `payload` so accidental logging never dumps endpoint personal/asset data (IN-13).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredInventorySnapshot {
    /// Which section.
    pub section: InventorySection,
    /// Monotonic per-device, per-section generation.
    pub generation: u64,
    /// Domain-separated SHA-256 of the canonical section bytes (IN-6).
    pub section_sha256: Sha256Hex,
    /// Endpoint source collection time in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time in Unix milliseconds (IN-10).
    pub received_at_ms: u64,
    /// Validated typed section payload.
    pub payload: InventorySectionData,
}

impl fmt::Debug for StoredInventorySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredInventorySnapshot")
            .field("section", &self.section)
            .field("generation", &self.generation)
            .field("section_sha256", &self.section_sha256)
            .field("collected_at_ms", &self.collected_at_ms)
            .field("time_source", &self.time_source)
            .field("received_at_ms", &self.received_at_ms)
            .finish_non_exhaustive()
    }
}

/// One immutable historical revision row (`device_inventory_history`, MT-107, MT-108).
///
/// `Debug` omits `payload` so accidental logging never dumps endpoint personal/asset data (IN-13).
#[derive(Clone, PartialEq, Eq)]
pub struct InventoryHistoryRow {
    /// Opaque row identifier (also the pagination cursor).
    pub id: Id,
    /// Which section changed.
    pub section: InventorySection,
    /// Generation at which this revision was recorded.
    pub generation: u64,
    /// Domain-separated SHA-256 of the canonical section bytes (IN-6).
    pub section_sha256: Sha256Hex,
    /// Endpoint source collection time in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time in Unix milliseconds (IN-10).
    pub received_at_ms: u64,
    /// Validated typed section payload.
    pub payload: InventorySectionData,
}

impl fmt::Debug for InventoryHistoryRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryHistoryRow")
            .field("id", &self.id)
            .field("section", &self.section)
            .field("generation", &self.generation)
            .field("section_sha256", &self.section_sha256)
            .field("collected_at_ms", &self.collected_at_ms)
            .field("time_source", &self.time_source)
            .field("received_at_ms", &self.received_at_ms)
            .finish_non_exhaustive()
    }
}

/// Inputs to [`TenantTx::commit_inventory_section`] (MT-108, MT-109, IN-9).
#[derive(Debug)]
pub struct CommitInventoryInput<'a> {
    /// UUID for `device_inventory_current.id` when inserting a section for the first time.
    pub current_row_id: Id,
    /// UUID for `device_inventory_history.id` when appending a new revision.
    pub history_row_id: Id,
    /// Target device inside this tenant.
    pub device_id: Id,
    /// Verified completed section produced by `ownrmm_proto::inventory::SectionAssembler`.
    pub completed: &'a CompletedSection,
    /// One caller-supplied UUID per package in `software.packages.value` (empty for non-software sections or
    /// when `packages.value` is absent).
    pub software_row_ids: &'a [Id],
    /// Server receipt clock in Unix milliseconds, read after locking the device (IN-10).
    pub received_at_ms: u64,
    /// Maximum historical revisions retained per `(device_id, section)` (`Q-97`, default 100).
    pub history_limit: u32,
}

/// Outcome of committing a completed inventory section under the device's exclusive lock (IN-9, MT-109).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitInventoryOutcome {
    /// The device is missing or revoked; the caller must close the channel with `4403`.
    DeviceRevoked,
    /// A newer or conflicting generation already committed; nothing was written.
    Stale(StoredSectionState),
    /// The hash matched the committed state (either exact duplicate or newer generation with the same hash
    /// whose `device_inventory_current` metadata was refreshed without appending history).
    Unchanged,
    /// New section state committed, one history revision appended (and older revisions pruned beyond
    /// `history_limit`), and `device_installed_software` atomically replaced if `section == software`.
    Accepted,
}

/// Query filters for `GET /api/v1/tenants/{tenant_id}/inventory/software` (MT-107).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareSearchFilter {
    /// Optional case-insensitive substring filter on `package.name` (1..=128 bytes).
    pub name: Option<String>,
    /// Optional case-insensitive substring filter on `package.version` (1..=64 bytes).
    pub version: Option<String>,
    /// Optional site filter; an unknown or foreign site yields an empty page.
    pub site_id: Option<Id>,
    /// Whether to include revoked devices (defaults to `false`).
    pub include_revoked: bool,
    /// Optional cursor UUID (`SoftwareSearchHit.id`); unknown UUID yields an empty page.
    pub after: Option<Id>,
    /// Maximum rows to return (clamped to `1..=SOFTWARE_SEARCH_PAGE`).
    pub limit: u32,
}

/// One matched installed-software row returned by [`TenantTx::search_installed_software`] (MT-107).
///
/// `Debug` omits endpoint text (`hostname`, `package`) per IN-13.
#[derive(Clone, PartialEq, Eq)]
pub struct SoftwareSearchRow {
    /// Opaque row identifier (used as `after` cursor).
    pub id: Id,
    /// Device identifier.
    pub device_id: Id,
    /// Endpoint-reported hostname, or `None`.
    pub hostname: Option<String>,
    /// Site identifier.
    pub site_id: Id,
    /// Site display name.
    pub site_name: String,
    /// Whether the device is connected on the current presence epoch (MT-40).
    pub connected: bool,
    /// The matched installed software package.
    pub package: SoftwarePackage,
    /// Endpoint collection time of the device's `software` section (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification of the `software` section (IN-10).
    pub time_source: InventoryTimeSource,
    /// Server receipt time of the `software` section (IN-10).
    pub received_at_ms: u64,
}

impl fmt::Debug for SoftwareSearchRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareSearchRow")
            .field("id", &self.id)
            .field("device_id", &self.device_id)
            .field("site_id", &self.site_id)
            .field("connected", &self.connected)
            .field("collected_at_ms", &self.collected_at_ms)
            .field("time_source", &self.time_source)
            .field("received_at_ms", &self.received_at_ms)
            .finish_non_exhaustive()
    }
}

/// Escapes SQL `LIKE` wildcards (`\`, `%`, `_`) using `\` as the escape character (MT-107).
#[must_use]
pub(crate) fn escape_like(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn parse_section(text: &str) -> Result<InventorySection, Error> {
    InventorySection::parse(text).ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored inventory section is unknown"))
}

fn parse_time_source(text: &str) -> Result<InventoryTimeSource, Error> {
    InventoryTimeSource::parse(text)
        .ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored inventory time_source is unknown"))
}

fn parse_scope(text: &str) -> Result<SoftwareScope, Error> {
    SoftwareScope::parse(text).ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored software scope is unknown"))
}

fn parse_arch(text: &str) -> Result<SoftwareArch, Error> {
    SoftwareArch::parse(text).ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored software arch is unknown"))
}

fn parse_source(text: &str) -> Result<SoftwareSource, Error> {
    SoftwareSource::parse(text).ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored software source is unknown"))
}

fn decode_snapshot(
    section: InventorySection,
    generation: i64,
    section_sha256: &[u8],
    payload_json: &str,
    collected_at_ms: i64,
    time_source: &str,
    received_at_ms: i64,
) -> Result<StoredInventorySnapshot, Error> {
    let payload = decode_stored_section(section, payload_json.as_bytes())
        .map_err(|_| Error::new(ErrorKind::Invalid, "a stored inventory payload is invalid"))?;
    Ok(StoredInventorySnapshot {
        section,
        generation: convert::unsigned(generation)?,
        section_sha256: Sha256Hex(convert::bytes32(section_sha256)?),
        collected_at_ms: convert::unsigned(collected_at_ms)?,
        time_source: parse_time_source(time_source)?,
        received_at_ms: convert::unsigned(received_at_ms)?,
        payload,
    })
}

impl TenantTx {
    /// Read-only check of a device's archive/revocation state and currently committed `(generation,
    /// section_sha256)` for one section (`MT-109`, `IN-9`). Takes no locks.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when stored metadata is malformed, or a database error.
    pub async fn inventory_section_state(
        &mut self,
        device_id: &Id,
        section: InventorySection,
    ) -> Result<Option<SectionCheck>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let row = sqlx::query!(
            r#"SELECT t.archived_at IS NOT NULL AS "tenant_archived!",
                      d.revoked_at IS NOT NULL AS "device_revoked!",
                      c.generation AS "generation?",
                      c.section_sha256 AS "section_sha256?"
               FROM app.tenants t
               JOIN app.devices d ON d.tenant_id = t.id AND d.id = $2
               LEFT JOIN app.device_inventory_current c
                      ON c.tenant_id = d.tenant_id AND c.device_id = d.id AND c.section = $3
               WHERE t.id = $1"#,
            self.tenant,
            device_uuid,
            section.as_str(),
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let stored = match (row.generation, row.section_sha256) {
            (Some(gen_val), Some(sha)) => Some(StoredSectionState {
                generation: convert::unsigned(gen_val)?,
                section_sha256: Sha256Hex(convert::bytes32(&sha)?),
            }),
            (None, None) => None,
            _ => return Err(Error::new(ErrorKind::Invalid, "stored inventory state is incomplete")),
        };
        Ok(Some(SectionCheck { tenant_archived: row.tenant_archived, device_revoked: row.device_revoked, stored }))
    }

    async fn active_services_site(&mut self, device: sqlx::types::Uuid) -> Result<Option<sqlx::types::Uuid>, Error> {
        Ok(sqlx::query_scalar!(
            "SELECT site_id FROM app.devices
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND agent_removed_at IS NULL",
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?)
    }

    /// Lock the current site and existing services row for one daily watch (MT-109, MT-131.3).
    /// The caller checks the tenant is active under its shared lock and compares the returned
    /// snapshot with the frame before evaluating AL-11. No device lock or lease change.
    ///
    /// Returns `None` for a missing or inactive device. A live device without a services row
    /// returns its site and `None`, which cannot supply evidence.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] for a missing guard or out-of-order lock, [`ErrorKind::Invalid`]
    /// for inconsistent stored data, or a database error.
    pub async fn lock_daily_services(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<(Id, Option<StoredInventorySnapshot>)>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device = convert::uuid(device_id)?;
        let Some(site) = self.active_services_site(device).await? else { return Ok(None) };
        self.held.take(Place::Site, site, Hold::Exclusive)?;
        sqlx::query_scalar!(
            "SELECT id FROM app.sites WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
            self.tenant,
            site,
        )
        .fetch_one(&mut *self.tx)
        .await?;

        // Revocation and uninstall take this site before cleaning up monitors. Use a fresh
        // statement snapshot in case either committed while we waited for it.
        if self.active_services_site(device).await? != Some(site) {
            return Ok(None);
        }
        self.held.take(Place::DeviceInventory, device, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT generation, section_sha256, payload::text AS "payload_json!",
                      round(extract(epoch FROM collected_at) * 1000)::bigint AS "collected_ms!",
                      time_source, round(extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!"
               FROM app.device_inventory_current
               WHERE tenant_id = $1 AND device_id = $2 AND section = 'services'
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let snapshot = row
            .map(|row| {
                decode_snapshot(
                    InventorySection::Services,
                    row.generation,
                    &row.section_sha256,
                    &row.payload_json,
                    row.collected_ms,
                    &row.time_source,
                    row.received_ms,
                )
            })
            .transpose()?;
        Ok(Some((convert::id(site), snapshot)))
    }

    /// Commits a verified completed inventory section under MT-109's strict lock order (`Tenant` shared at
    /// place 8 -> `Device` exclusive at place 11 -> `DeviceInventory` at place 13).
    ///
    /// Writes **0** audit entries (MT-110). Enforces stale/unchanged re-checks under the lock, appends a
    /// history row and prunes oldest revisions beyond `history_limit` only when `section_sha256` changed, and
    /// atomically replaces `device_installed_software` when `section == software` and its hash changed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] if the tenant row is not held at least shared or another lock violates MT-95,
    /// [`ErrorKind::Invalid`] if caller inputs are out of bounds, or a database error.
    pub async fn commit_inventory_section(
        &mut self,
        input: &CommitInventoryInput<'_>,
    ) -> Result<CommitInventoryOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if input.history_limit == 0 {
            return Err(Error::new(ErrorKind::Invalid, "inventory history limit must be at least 1"));
        }
        let current_uuid = convert::uuid(&input.current_row_id)?;
        let history_uuid = convert::uuid(&input.history_row_id)?;
        let device_uuid = convert::uuid(&input.device_id)?;
        let generation_i64 = convert::ms(input.completed.generation)?;
        if generation_i64 < 1 {
            return Err(Error::new(ErrorKind::Invalid, "inventory generation must be at least 1"));
        }
        let collected_ms = convert::ms(input.completed.collected_at_ms)?;
        let received_ms = convert::ms(input.received_at_ms)?;
        let section_name = input.completed.section.as_str();
        if input.completed.section != input.completed.data.section() {
            return Err(Error::new(ErrorKind::Invalid, "inventory section tag does not match payload"));
        }
        let time_source_name = input.completed.time_source.as_str();
        let payload_str = std::str::from_utf8(&input.completed.canonical_bytes)
            .map_err(|_| Error::new(ErrorKind::Invalid, "canonical inventory bytes are not UTF-8"))?;

        let software_packages: &[SoftwarePackage] = match &input.completed.data {
            InventorySectionData::Software(sw) => sw.packages.value.as_deref().unwrap_or(&[]),
            _ => &[],
        };
        if input.completed.section == InventorySection::Software {
            if input.software_row_ids.len() != software_packages.len() {
                return Err(Error::new(
                    ErrorKind::Invalid,
                    "software_row_ids length must match software.packages length",
                ));
            }
        } else if !input.software_row_ids.is_empty() {
            return Err(Error::new(ErrorKind::Invalid, "software_row_ids must be empty for non-software sections"));
        }

        // Place 11: lock the device row exclusively and verify it is not revoked (MT-109).
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let device_row = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(device_row) = device_row else {
            return Ok(CommitInventoryOutcome::DeviceRevoked);
        };
        if device_row.revoked {
            return Ok(CommitInventoryOutcome::DeviceRevoked);
        }

        // Place 13: inventory rows for this device (serialized by Place::Device above).
        self.held.take(Place::DeviceInventory, device_uuid, Hold::Exclusive)?;
        let existing = sqlx::query!(
            r#"SELECT generation, section_sha256
               FROM app.device_inventory_current
               WHERE tenant_id = $1 AND device_id = $2 AND section = $3
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
            section_name,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let stored = match existing {
            Some(row) => Some(StoredSectionState {
                generation: convert::unsigned(row.generation)?,
                section_sha256: Sha256Hex(convert::bytes32(&row.section_sha256)?),
            }),
            None => None,
        };

        if let Some(current) = stored {
            if input.completed.generation < current.generation
                || (input.completed.generation == current.generation
                    && input.completed.section_sha256 != current.section_sha256)
            {
                return Ok(CommitInventoryOutcome::Stale(current));
            }
            if input.completed.generation == current.generation
                && input.completed.section_sha256 == current.section_sha256
            {
                return Ok(CommitInventoryOutcome::Unchanged);
            }
            if input.completed.section_sha256 == current.section_sha256 {
                // Newer generation with identical hash (e.g. A -> B -> A while offline): refresh metadata on
                // current row, append NO history row, and leave `device_installed_software` untouched (IN-9,
                // MT-109).
                sqlx::query!(
                    r#"UPDATE app.device_inventory_current
                       SET generation = $4,
                           collected_at = timezone(
                               'UTC',
                               'epoch'::timestamp
                                   + make_interval(days => ($5::bigint / 86400000)::integer)
                                   + ($5::bigint % 86400000) * interval '1 millisecond'
                           ),
                           time_source = $6,
                           received_at = timezone(
                               'UTC',
                               'epoch'::timestamp
                                   + make_interval(days => ($7::bigint / 86400000)::integer)
                                   + ($7::bigint % 86400000) * interval '1 millisecond'
                           )
                       WHERE tenant_id = $1 AND device_id = $2 AND section = $3"#,
                    self.tenant,
                    device_uuid,
                    section_name,
                    generation_i64,
                    collected_ms,
                    time_source_name,
                    received_ms,
                )
                .execute(&mut *self.tx)
                .await?;
                return Ok(CommitInventoryOutcome::Unchanged);
            }
        }

        // First observation or changed hash: upsert current, append history, prune excess history, and
        // replace `device_installed_software` when `section == software`.
        let sha_slice = input.completed.section_sha256.0.as_slice();
        sqlx::query!(
            r#"INSERT INTO app.device_inventory_current
                   (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at,
                    time_source, received_at)
               VALUES (
                   $1, $2, $3, $4, $5, $6, $7::text::jsonb,
                   timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($8::bigint / 86400000)::integer)
                           + ($8::bigint % 86400000) * interval '1 millisecond'
                   ),
                   $9,
                   timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($10::bigint / 86400000)::integer)
                           + ($10::bigint % 86400000) * interval '1 millisecond'
                   )
               )
               ON CONFLICT (tenant_id, device_id, section) DO UPDATE SET
                   generation = EXCLUDED.generation,
                   section_sha256 = EXCLUDED.section_sha256,
                   payload = EXCLUDED.payload,
                   collected_at = EXCLUDED.collected_at,
                   time_source = EXCLUDED.time_source,
                   received_at = EXCLUDED.received_at"#,
            current_uuid,
            self.tenant,
            device_uuid,
            section_name,
            generation_i64,
            sha_slice,
            payload_str,
            collected_ms,
            time_source_name,
            received_ms,
        )
        .execute(&mut *self.tx)
        .await?;

        sqlx::query!(
            r#"INSERT INTO app.device_inventory_history
                   (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at,
                    time_source, received_at)
               VALUES (
                   $1, $2, $3, $4, $5, $6, $7::text::jsonb,
                   timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($8::bigint / 86400000)::integer)
                           + ($8::bigint % 86400000) * interval '1 millisecond'
                   ),
                   $9,
                   timezone(
                       'UTC',
                       'epoch'::timestamp
                           + make_interval(days => ($10::bigint / 86400000)::integer)
                           + ($10::bigint % 86400000) * interval '1 millisecond'
                   )
               )"#,
            history_uuid,
            self.tenant,
            device_uuid,
            section_name,
            generation_i64,
            sha_slice,
            payload_str,
            collected_ms,
            time_source_name,
            received_ms,
        )
        .execute(&mut *self.tx)
        .await?;

        // Prune oldest revisions beyond `history_limit` (MT-109, Q-97) using a materialized CTE (MT-93).
        let keep = i64::from(input.history_limit);
        sqlx::query!(
            r#"WITH excess AS MATERIALIZED (
                   SELECT id
                   FROM app.device_inventory_history
                   WHERE tenant_id = $1 AND device_id = $2 AND section = $3
                   ORDER BY generation ASC, id ASC
                   LIMIT greatest(
                       (SELECT count(*)
                        FROM app.device_inventory_history
                        WHERE tenant_id = $1 AND device_id = $2 AND section = $3) - $4::bigint,
                       0
                   )
               )
               DELETE FROM app.device_inventory_history h
               USING excess e
               WHERE h.tenant_id = $1 AND h.id = e.id"#,
            self.tenant,
            device_uuid,
            section_name,
            keep,
        )
        .execute(&mut *self.tx)
        .await?;

        if input.completed.section == InventorySection::Software {
            sqlx::query!(
                "DELETE FROM app.device_installed_software WHERE tenant_id = $1 AND device_id = $2",
                self.tenant,
                device_uuid,
            )
            .execute(&mut *self.tx)
            .await?;

            if !software_packages.is_empty() {
                let mut ids = Vec::with_capacity(software_packages.len());
                let mut names = Vec::with_capacity(software_packages.len());
                let mut versions = Vec::with_capacity(software_packages.len());
                let mut publishers: Vec<Option<String>> = Vec::with_capacity(software_packages.len());
                let mut install_dates: Vec<Option<i64>> = Vec::with_capacity(software_packages.len());
                let mut scopes = Vec::with_capacity(software_packages.len());
                let mut arches = Vec::with_capacity(software_packages.len());
                let mut sources = Vec::with_capacity(software_packages.len());
                let mut account_names: Vec<Option<String>> = Vec::with_capacity(software_packages.len());
                let mut account_sids: Vec<Option<String>> = Vec::with_capacity(software_packages.len());

                for (row_id, pkg) in input.software_row_ids.iter().zip(software_packages) {
                    ids.push(convert::uuid(row_id)?);
                    names.push(pkg.name.clone());
                    versions.push(pkg.version.clone());
                    publishers.push(pkg.publisher.clone());
                    install_dates.push(pkg.install_date_ms.map(convert::ms).transpose()?);
                    scopes.push(pkg.scope.as_str().to_owned());
                    arches.push(pkg.arch.as_str().to_owned());
                    sources.push(pkg.source.as_str().to_owned());
                    account_names.push(pkg.account_name.clone());
                    account_sids.push(pkg.account_sid.clone());
                }

                sqlx::query!(
                    r#"INSERT INTO app.device_installed_software
                           (id, tenant_id, device_id, name, name_lower, version, version_lower, publisher,
                            install_date_ms, scope, arch, source, account_name, account_sid)
                       SELECT u.id, $1, $2, u.name, lower(u.name), u.version, lower(u.version), u.publisher,
                              u.install_date_ms, u.scope, u.arch, u.source, u.account_name, u.account_sid
                       FROM unnest(
                           $3::uuid[],
                           $4::text[],
                           $5::text[],
                           $6::text[],
                           $7::bigint[],
                           $8::text[],
                           $9::text[],
                           $10::text[],
                           $11::text[],
                           $12::text[]
                       ) AS u (id, name, version, publisher, install_date_ms, scope, arch, source, account_name,
                               account_sid)"#,
                    self.tenant,
                    device_uuid,
                    &ids,
                    &names,
                    &versions,
                    publishers.as_slice() as &[Option<String>],
                    install_dates.as_slice() as &[Option<i64>],
                    &scopes,
                    &arches,
                    &sources,
                    account_names.as_slice() as &[Option<String>],
                    account_sids.as_slice() as &[Option<String>],
                )
                .execute(&mut *self.tx)
                .await?;
            }
        }

        Ok(CommitInventoryOutcome::Accepted)
    }

    /// Reads one device's identity/presence header and all currently stored inventory sections (at most 7)
    /// for `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/inventory` (`MT-107`).
    ///
    /// Returns `Ok(None)` when `device_id` does not belong to this tenant. Serves the last observation even
    /// when the device is offline or revoked.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when stored data is malformed, or a database error.
    pub async fn device_inventory(
        &mut self,
        device_id: &Id,
    ) -> Result<Option<(DeviceInventoryHeader, Vec<StoredInventorySnapshot>)>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let header_row = sqlx::query!(
            r#"SELECT d.id,
                      d.site_id,
                      (d.connected AND d.presence_epoch = ps.presence_epoch) AS "connected!",
                      round(extract(epoch FROM d.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                      d.revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices d
               CROSS JOIN app.platform_state ps
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(header_row) = header_row else {
            return Ok(None);
        };
        let header = DeviceInventoryHeader {
            device_id: convert::id(header_row.id),
            site_id: convert::id(header_row.site_id),
            connected: header_row.connected,
            last_seen_ms: header_row.last_seen_ms.map(convert::unsigned).transpose()?,
            revoked: header_row.revoked,
        };

        let section_rows = sqlx::query!(
            r#"SELECT section,
                      generation,
                      section_sha256,
                      payload::text AS "payload_json!",
                      round(extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms!",
                      time_source,
                      round(extract(epoch FROM received_at) * 1000)::bigint AS "received_at_ms!"
               FROM app.device_inventory_current
               WHERE tenant_id = $1 AND device_id = $2
               ORDER BY section ASC"#,
            self.tenant,
            device_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut snapshots = Vec::with_capacity(section_rows.len());
        for row in section_rows {
            let section = parse_section(&row.section)?;
            snapshots.push(decode_snapshot(
                section,
                row.generation,
                &row.section_sha256,
                &row.payload_json,
                row.collected_at_ms,
                &row.time_source,
                row.received_at_ms,
            )?);
        }
        Ok(Some((header, snapshots)))
    }

    /// Reads one latest section snapshot for `GET .../devices/{device_id}/inventory/{section}` (`MT-107`).
    ///
    /// Returns:
    /// - `Ok(None)` when the device does not exist in this tenant (`404 not_found`);
    /// - `Ok(Some(None))` when the device exists but has never reported this section (`200` with `null`);
    /// - `Ok(Some(Some(snapshot)))` when a snapshot is stored.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when stored data is malformed, or a database error.
    pub async fn device_inventory_section(
        &mut self,
        device_id: &Id,
        section: InventorySection,
    ) -> Result<Option<Option<StoredInventorySnapshot>>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let row = sqlx::query!(
            r#"SELECT d.id AS "device_id!",
                      c.generation AS "generation?",
                      c.section_sha256 AS "section_sha256?",
                      c.payload::text AS "payload_json?",
                      round(extract(epoch FROM c.collected_at) * 1000)::bigint AS "collected_at_ms?",
                      c.time_source AS "time_source?",
                      round(extract(epoch FROM c.received_at) * 1000)::bigint AS "received_at_ms?"
               FROM app.devices d
               LEFT JOIN app.device_inventory_current c
                      ON c.tenant_id = d.tenant_id AND c.device_id = d.id AND c.section = $3
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            device_uuid,
            section.as_str(),
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let _ = row.device_id;
        match (
            row.generation,
            row.section_sha256,
            row.payload_json,
            row.collected_at_ms,
            row.time_source,
            row.received_at_ms,
        ) {
            (
                Some(generation),
                Some(sha),
                Some(payload_json),
                Some(collected_ms),
                Some(time_source),
                Some(received_ms),
            ) => {
                let snapshot =
                    decode_snapshot(section, generation, &sha, &payload_json, collected_ms, &time_source, received_ms)?;
                Ok(Some(Some(snapshot)))
            }
            (None, None, None, None, None, None) => Ok(Some(None)),
            _ => Err(Error::new(ErrorKind::Invalid, "stored inventory snapshot row is incomplete")),
        }
    }

    /// Reads one page of a device's section history ordered `(generation DESC, id DESC)` for
    /// `GET .../devices/{device_id}/inventory/{section}/history` (`MT-107`).
    ///
    /// Returns `Ok(None)` when `device_id` does not belong to this tenant (`404 not_found`). An unknown
    /// cursor UUID returns `Ok(Some(vec![]))`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when stored data is malformed, or a database error.
    pub async fn device_inventory_history_page(
        &mut self,
        device_id: &Id,
        section: InventorySection,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Option<Vec<InventoryHistoryRow>>, Error> {
        let device_uuid = convert::uuid(device_id)?;
        let exists = sqlx::query_scalar!(
            "SELECT id FROM app.devices WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if exists.is_none() {
            return Ok(None);
        }

        let capped = i64::from(limit.clamp(1, INVENTORY_HISTORY_PAGE));
        let section_name = section.as_str();

        let mut rows_out = Vec::new();
        if let Some(cursor_id) = after {
            let cursor_uuid = convert::uuid(cursor_id)?;
            let cursor = sqlx::query!(
                r#"SELECT generation, id
                   FROM app.device_inventory_history
                   WHERE tenant_id = $1 AND device_id = $2 AND section = $3 AND id = $4"#,
                self.tenant,
                device_uuid,
                section_name,
                cursor_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            let Some(cursor) = cursor else {
                return Ok(Some(Vec::new()));
            };
            let rows = sqlx::query!(
                r#"SELECT id,
                          generation,
                          section_sha256,
                          payload::text AS "payload_json!",
                          round(extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms!",
                          time_source,
                          round(extract(epoch FROM received_at) * 1000)::bigint AS "received_at_ms!"
                   FROM app.device_inventory_history
                   WHERE tenant_id = $1 AND device_id = $2 AND section = $3
                     AND (generation, id) < ($4, $5)
                   ORDER BY generation DESC, id DESC
                   LIMIT $6"#,
                self.tenant,
                device_uuid,
                section_name,
                cursor.generation,
                cursor.id,
                capped,
            )
            .fetch_all(&mut *self.tx)
            .await?;
            rows_out.reserve(rows.len());
            for row in rows {
                let snap = decode_snapshot(
                    section,
                    row.generation,
                    &row.section_sha256,
                    &row.payload_json,
                    row.collected_at_ms,
                    &row.time_source,
                    row.received_at_ms,
                )?;
                rows_out.push(InventoryHistoryRow {
                    id: convert::id(row.id),
                    section: snap.section,
                    generation: snap.generation,
                    section_sha256: snap.section_sha256,
                    collected_at_ms: snap.collected_at_ms,
                    time_source: snap.time_source,
                    received_at_ms: snap.received_at_ms,
                    payload: snap.payload,
                });
            }
        } else {
            let rows = sqlx::query!(
                r#"SELECT id,
                          generation,
                          section_sha256,
                          payload::text AS "payload_json!",
                          round(extract(epoch FROM collected_at) * 1000)::bigint AS "collected_at_ms!",
                          time_source,
                          round(extract(epoch FROM received_at) * 1000)::bigint AS "received_at_ms!"
                   FROM app.device_inventory_history
                   WHERE tenant_id = $1 AND device_id = $2 AND section = $3
                   ORDER BY generation DESC, id DESC
                   LIMIT $4"#,
                self.tenant,
                device_uuid,
                section_name,
                capped,
            )
            .fetch_all(&mut *self.tx)
            .await?;
            rows_out.reserve(rows.len());
            for row in rows {
                let snap = decode_snapshot(
                    section,
                    row.generation,
                    &row.section_sha256,
                    &row.payload_json,
                    row.collected_at_ms,
                    &row.time_source,
                    row.received_at_ms,
                )?;
                rows_out.push(InventoryHistoryRow {
                    id: convert::id(row.id),
                    section: snap.section,
                    generation: snap.generation,
                    section_sha256: snap.section_sha256,
                    collected_at_ms: snap.collected_at_ms,
                    time_source: snap.time_source,
                    received_at_ms: snap.received_at_ms,
                    payload: snap.payload,
                });
            }
        }

        Ok(Some(rows_out))
    }

    /// Searches a tenant's installed software index ordered `(lower(name) ASC, lower(version) ASC,
    /// device_id ASC, id ASC)` for `GET /api/v1/tenants/{tenant_id}/inventory/software` (`MT-107`, `MT-108`).
    ///
    /// Uses an index-only CTE over `device_installed_software_tenant_order` so non-matching rows never fetch
    /// heap pages and the result arrives in keyset order with zero sort.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when stored data or an identifier is malformed, or a database error.
    pub async fn search_installed_software(
        &mut self,
        filter: &SoftwareSearchFilter,
    ) -> Result<Vec<SoftwareSearchRow>, Error> {
        let capped = i64::from(filter.limit.clamp(1, SOFTWARE_SEARCH_PAGE));
        let site_uuid = filter.site_id.as_ref().map(convert::uuid).transpose()?;
        let name_pattern = filter.name.as_deref().map(|text| format!("%{}%", escape_like(text)));
        let version_pattern = filter.version.as_deref().map(|text| format!("%{}%", escape_like(text)));

        let cursor = if let Some(cursor_id) = &filter.after {
            let cursor_uuid = convert::uuid(cursor_id)?;
            let found = sqlx::query!(
                r#"SELECT name_lower, version_lower, device_id, id
                   FROM app.device_installed_software
                   WHERE tenant_id = $1 AND id = $2"#,
                self.tenant,
                cursor_uuid,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            match found {
                Some(row) => Some((row.name_lower, row.version_lower, row.device_id, row.id)),
                None => return Ok(Vec::new()),
            }
        } else {
            None
        };

        let rows = if let Some((after_name, after_version, after_device, after_id)) = cursor {
            sqlx::query!(
                r#"WITH matched AS MATERIALIZED (
                       SELECT s.id,
                              s.name_lower AS sort_name,
                              s.version_lower AS sort_version,
                              s.device_id
                       FROM app.device_installed_software s
                       JOIN app.devices d
                         ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                       WHERE s.tenant_id = $1
                         AND ($2::text IS NULL OR s.name_lower LIKE lower($2) ESCAPE '\')
                         AND ($3::text IS NULL OR s.version_lower LIKE lower($3) ESCAPE '\')
                         AND ($4::uuid IS NULL OR d.site_id = $4)
                         AND ($5::boolean OR d.revoked_at IS NULL)
                         AND (s.name_lower, s.version_lower, s.device_id, s.id) > ($6::text, $7::text, $8::uuid, $9::uuid)
                       ORDER BY s.name_lower ASC, s.version_lower ASC, s.device_id ASC, s.id ASC
                       LIMIT $10
                   )
                   SELECT s.id,
                          s.device_id,
                          d.hostname,
                          d.site_id,
                          site.name AS "site_name!",
                          (d.connected AND d.presence_epoch = ps.presence_epoch) AS "connected!",
                          s.name,
                          s.version,
                          s.publisher,
                          s.install_date_ms,
                          s.scope,
                          s.arch,
                          s.source,
                          s.account_name,
                          s.account_sid,
                          round(extract(epoch FROM c.collected_at) * 1000)::bigint AS "collected_at_ms!",
                          c.time_source AS "time_source!",
                          round(extract(epoch FROM c.received_at) * 1000)::bigint AS "received_at_ms!"
                   FROM matched m
                   JOIN app.device_installed_software s
                     ON s.tenant_id = $1 AND s.id = m.id
                   JOIN app.devices d
                     ON d.tenant_id = $1 AND d.id = s.device_id
                   JOIN app.sites site
                     ON site.tenant_id = $1 AND site.id = d.site_id
                   JOIN app.device_inventory_current c
                     ON c.tenant_id = $1 AND c.device_id = s.device_id AND c.section = 'software'
                   CROSS JOIN app.platform_state ps
                   ORDER BY m.sort_name ASC, m.sort_version ASC, m.device_id ASC, m.id ASC"#,
                self.tenant,
                name_pattern,
                version_pattern,
                site_uuid,
                filter.include_revoked,
                after_name,
                after_version,
                after_device,
                after_id,
                capped,
            )
            .fetch_all(&mut *self.tx)
            .await?
            .into_iter()
            .map(|row| {
                Ok(SoftwareSearchRow {
                    id: convert::id(row.id),
                    device_id: convert::id(row.device_id),
                    hostname: row.hostname,
                    site_id: convert::id(row.site_id),
                    site_name: row.site_name,
                    connected: row.connected,
                    package: SoftwarePackage {
                        name: row.name,
                        version: row.version,
                        publisher: row.publisher,
                        install_date_ms: row.install_date_ms.map(convert::unsigned).transpose()?,
                        scope: parse_scope(&row.scope)?,
                        arch: parse_arch(&row.arch)?,
                        source: parse_source(&row.source)?,
                        account_name: row.account_name,
                        account_sid: row.account_sid,
                    },
                    collected_at_ms: convert::unsigned(row.collected_at_ms)?,
                    time_source: parse_time_source(&row.time_source)?,
                    received_at_ms: convert::unsigned(row.received_at_ms)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?
        } else {
            sqlx::query!(
                r#"WITH matched AS MATERIALIZED (
                       SELECT s.id,
                              s.name_lower AS sort_name,
                              s.version_lower AS sort_version,
                              s.device_id
                       FROM app.device_installed_software s
                       JOIN app.devices d
                         ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                       WHERE s.tenant_id = $1
                         AND ($2::text IS NULL OR s.name_lower LIKE lower($2) ESCAPE '\')
                         AND ($3::text IS NULL OR s.version_lower LIKE lower($3) ESCAPE '\')
                         AND ($4::uuid IS NULL OR d.site_id = $4)
                         AND ($5::boolean OR d.revoked_at IS NULL)
                       ORDER BY s.name_lower ASC, s.version_lower ASC, s.device_id ASC, s.id ASC
                       LIMIT $6
                   )
                   SELECT s.id,
                          s.device_id,
                          d.hostname,
                          d.site_id,
                          site.name AS "site_name!",
                          (d.connected AND d.presence_epoch = ps.presence_epoch) AS "connected!",
                          s.name,
                          s.version,
                          s.publisher,
                          s.install_date_ms,
                          s.scope,
                          s.arch,
                          s.source,
                          s.account_name,
                          s.account_sid,
                          round(extract(epoch FROM c.collected_at) * 1000)::bigint AS "collected_at_ms!",
                          c.time_source AS "time_source!",
                          round(extract(epoch FROM c.received_at) * 1000)::bigint AS "received_at_ms!"
                   FROM matched m
                   JOIN app.device_installed_software s
                     ON s.tenant_id = $1 AND s.id = m.id
                   JOIN app.devices d
                     ON d.tenant_id = $1 AND d.id = s.device_id
                   JOIN app.sites site
                     ON site.tenant_id = $1 AND site.id = d.site_id
                   JOIN app.device_inventory_current c
                     ON c.tenant_id = $1 AND c.device_id = s.device_id AND c.section = 'software'
                   CROSS JOIN app.platform_state ps
                   ORDER BY m.sort_name ASC, m.sort_version ASC, m.device_id ASC, m.id ASC"#,
                self.tenant,
                name_pattern,
                version_pattern,
                site_uuid,
                filter.include_revoked,
                capped,
            )
            .fetch_all(&mut *self.tx)
            .await?
            .into_iter()
            .map(|row| {
                Ok(SoftwareSearchRow {
                    id: convert::id(row.id),
                    device_id: convert::id(row.device_id),
                    hostname: row.hostname,
                    site_id: convert::id(row.site_id),
                    site_name: row.site_name,
                    connected: row.connected,
                    package: SoftwarePackage {
                        name: row.name,
                        version: row.version,
                        publisher: row.publisher,
                        install_date_ms: row.install_date_ms.map(convert::unsigned).transpose()?,
                        scope: parse_scope(&row.scope)?,
                        arch: parse_arch(&row.arch)?,
                        source: parse_source(&row.source)?,
                        account_name: row.account_name,
                        account_sid: row.account_sid,
                    },
                    collected_at_ms: convert::unsigned(row.collected_at_ms)?,
                    time_source: parse_time_source(&row.time_source)?,
                    received_at_ms: convert::unsigned(row.received_at_ms)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?
        };

        Ok(rows)
    }
}
