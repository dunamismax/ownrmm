//! What devices say they were offered, for whoever decides about it (`docs/spec/multi-tenancy.md`, `MT-187`, `MT-188`;
//! `docs/spec/patching.md`, `WU-121`, `WU-122`, `WU-125`).
//!
//! A device is *active* here while it is not revoked and its agent was not removed. All of this is the device's own word.

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{
    HoldReport, Moment, OfferedUpdate, PatchDecision, PatchReport, SourceKind, UpdateIdentity, read_hold,
};
use ownrmm_proto::policy::{ApprovalLimit, UpdateKey};
use sqlx::types::Uuid;
use std::collections::BTreeMap;

use crate::convert;

use crate::error::{Error, ErrorKind};
use crate::patch::read_stored;
use crate::platform::PlatformTx;
use crate::scope::{SuperAdminView, TenantTx};

/// What an active device said last, as far as it matters to one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOffers {
    /// The device.
    pub device_id: Id,
    /// When its last snapshot was observed and when the server first received it. `None` if it never sent one.
    pub snapshot: Option<(Moment, u64)>,
    /// The offers that were asked for.
    pub offers: Offers,
}

/// What a device was offered under one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offers {
    /// Nothing that the key matches.
    None,
    /// Its last snapshot has a match. All of the snapshot is here, because one update can replace another.
    Some(SourceKind, Vec<OfferedUpdate>),
    /// Its stored report cannot be read.
    Unreadable,
}

/// One update that devices of a tenant were offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantOffer {
    /// The update, as the device with the lowest identifier describes it.
    pub update: OfferedUpdate,
    /// On how many devices of each ring.
    pub rings: [(DeviceRing, u64); 3],
    /// How many devices report each decision that this server knows.
    pub decisions: BTreeMap<PatchDecision, u64>,
}

/// One page of [`TenantTx::tenant_offers`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferPage {
    /// The updates.
    pub offers: Vec<TenantOffer>,
    /// Where the next page goes on, if this one is full.
    pub next: Option<OfferCursor>,
}

/// Where a page of [`TenantTx::tenant_offers`] goes on: the last row of the page before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferCursor {
    /// Its release date, if it has one.
    pub released_ms: Option<u64>,
    /// The update.
    pub identity: UpdateIdentity,
}

/// When a device was heard from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceContact {
    /// It is connected.
    pub connected: bool,
    /// The last sign of life, by the server's clock.
    pub last_seen_ms: Option<u64>,
}

/// What a device last said about its hold on Windows' own updating (`MT-250`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRow {
    /// The device.
    pub device_id: Id,
    /// Its name.
    pub hostname: Option<String>,
    /// When it was heard from.
    pub contact: DeviceContact,
    /// What it said and by which clock. `None` if this server cannot read it.
    pub hold: Option<(HoldReport, InventoryTimeSource)>,
    /// When it made the report, by that clock.
    pub collected_ms: u64,
    /// When the server received it.
    pub received_ms: u64,
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

/// What a stored report must contain to have an update that `key` matches, and that reports exactly `limit`.
fn pattern(key: &UpdateKey, limit: Option<ApprovalLimit>) -> Result<String, Error> {
    let int = |number: u64| convert::ms(number).map(Value::Int);
    let mut update = BTreeMap::new();
    match key {
        UpdateKey::Kb(number) => update.insert("kbs".to_owned(), Value::Array(vec![int(u64::from(*number))?])),
        UpdateKey::Update(id) => update.insert("update_id".to_owned(), Value::Str(id.as_str().to_owned())),
    };
    match limit {
        None => {}
        Some(ApprovalLimit::ThroughRevision(revision)) => {
            update.insert("revision".to_owned(), int(u64::from(revision))?);
        }
        Some(ApprovalLimit::ReleasedThroughMs(at_ms)) => {
            let evidence = BTreeMap::from([("at_ms".to_owned(), int(at_ms)?)]);
            update.insert("evidence".to_owned(), Value::Object(evidence));
        }
    }
    let updates = Value::Array(vec![Value::Object(update)]);
    let snapshot = Value::Object(BTreeMap::from([("updates".to_owned(), updates)]));
    let report = Value::Object(BTreeMap::from([("snapshot".to_owned(), snapshot)]));
    String::from_utf8(json::to_canonical(&report)).map_err(|_| invalid("a pattern is not UTF-8"))
}

impl TenantTx {
    /// What the active ones among `devices` were offered under `key`, by identifier. With a `limit` only an update that
    /// reports exactly this one counts (`WU-121`). The caller asks for a bounded number of devices at a time.
    ///
    /// # Errors
    ///
    /// A database error. A report that cannot be read is an answer of its own.
    pub async fn device_offers(
        &mut self,
        devices: &[Id],
        key: &UpdateKey,
        limit: Option<ApprovalLimit>,
    ) -> Result<Vec<DeviceOffers>, Error> {
        let ids: Vec<Uuid> = devices.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT d.id,
                      (r.report #>> '{snapshot,observed,at_ms}')::bigint AS observed_ms,
                      r.report #>> '{snapshot,observed,time_source}' AS time_source,
                      round(extract(epoch FROM r.snapshot_received_at) * 1000)::bigint AS received_ms,
                      (r.report @> $3::text::jsonb) AS matches,
                      r.report::text AS report_text
               FROM app.devices AS d
               LEFT JOIN app.device_patch_reports AS r ON r.tenant_id = d.tenant_id AND r.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = ANY($2::uuid[])
                 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               ORDER BY d.id"#,
            self.tenant,
            &ids,
            pattern(key, limit)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let source = row.time_source.as_deref().and_then(InventoryTimeSource::parse);
                let snapshot = match (row.observed_ms, source, row.received_ms) {
                    (Some(at_ms), Some(time_source), Some(received)) => {
                        Some((Moment { at_ms: convert::unsigned(at_ms)?, time_source }, convert::unsigned(received)?))
                    }
                    _ => None,
                };
                // WU-125: decode every non-null stored report so an unreadable report always counts as
                // `Offers::Unreadable` regardless of whether `r.report @> $3` matched the selected key.
                let offers = match row.report_text.as_deref().map(read_stored) {
                    None => Offers::None,
                    Some(Err(_)) => Offers::Unreadable,
                    Some(Ok(PatchReport { snapshot: Some(snapshot), .. })) if row.matches == Some(true) => {
                        Offers::Some(snapshot.source.kind, snapshot.updates)
                    }
                    Some(Ok(PatchReport { snapshot: None, .. })) if row.matches == Some(true) => Offers::Unreadable,
                    Some(Ok(_)) => Offers::None,
                };
                Ok(DeviceOffers { device_id: convert::id(row.id), snapshot, offers })
            })
            .collect()
    }

    /// The updates in the last snapshots of this tenant's active devices (`MT-188`): the newest release first, and what has
    /// no date last. An update whose description this server cannot read is left out, and stops no other (`MT-188`).
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn tenant_offers(&mut self, after: Option<&OfferCursor>, limit: u32) -> Result<OfferPage, Error> {
        // What has no date comes after every date. A date is never below 0.
        let after_ms = after.map(|last| last.released_ms.map_or(Ok(-1), convert::ms)).transpose()?;
        let after_id = after.map(|last| convert::uuid(last.identity.update_id())).transpose()?;
        let after_revision = after
            .map(|last| i32::try_from(last.identity.revision()).map_err(|_| invalid("a revision is out of range")))
            .transpose()?;
        // The first statement carries small values alone, because a tenant can have hundreds of thousands of offers. What
        // the device with the lowest identifier says is taken from its report for the rows of this page.
        let rows = sqlx::query!(
            r#"WITH offered AS (
                   SELECT d.id AS device_id, d.ring, u.place, (u.item ->> 'update_id')::uuid AS update_id,
                          (u.item ->> 'revision')::integer AS revision, u.item ->> 'decision' AS decision,
                          coalesce((u.item #>> '{evidence,at_ms}')::bigint, -1) AS released_ms
                   FROM app.devices AS d
                   JOIN app.device_patch_reports AS r ON r.tenant_id = d.tenant_id AND r.device_id = d.id
                   CROSS JOIN LATERAL jsonb_array_elements(r.report #> '{snapshot,updates}')
                       WITH ORDINALITY AS u (item, place)
                   WHERE d.tenant_id = $1 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               ), counted AS (
                   SELECT update_id, revision,
                          count(*) FILTER (WHERE ring = 'canary') AS canary,
                          count(*) FILTER (WHERE ring = 'standard') AS standard,
                          count(*) FILTER (WHERE ring = 'critical') AS critical,
                          (array_agg(released_ms ORDER BY device_id))[1] AS released_ms,
                          (array_agg(device_id ORDER BY device_id))[1] AS device_id,
                          (array_agg(place ORDER BY device_id))[1] AS place,
                          array_agg(decision) AS decisions
                   FROM offered
                   GROUP BY update_id, revision
               ), page AS (
                   SELECT * FROM counted
                   WHERE $2::bigint IS NULL OR released_ms < $2
                      OR (released_ms = $2 AND (update_id, revision) > ($3::uuid, $4::integer))
                   ORDER BY released_ms DESC, update_id, revision
                   LIMIT $5
               )
               SELECT p.update_id AS "update_id!", p.revision AS "revision!", p.released_ms AS "released_ms!",
                      p.canary AS "canary!", p.standard AS "standard!", p.critical AS "critical!",
                      (r.report #> '{snapshot,updates}' -> (p.place::integer - 1))::text AS "item!",
                      (SELECT coalesce(jsonb_object_agg(n.decision, n.devices), '{}'::jsonb)::text
                       FROM (SELECT decision, count(*) AS devices FROM unnest(p.decisions) AS decision
                             WHERE decision IS NOT NULL GROUP BY decision) AS n) AS "decisions!"
               FROM page AS p
               JOIN app.device_patch_reports AS r ON r.tenant_id = $1 AND r.device_id = p.device_id
               ORDER BY p.released_ms DESC, p.update_id, p.revision"#,
            self.tenant,
            after_ms,
            after_id,
            after_revision,
            i64::from(limit),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let is_full = rows.len() >= usize::try_from(limit).unwrap_or(usize::MAX);
        let next = rows.last().filter(|_| is_full).map(|last| -> Result<_, Error> {
            let revision = u32::try_from(last.revision).map_err(|_| invalid("a stored revision is negative"))?;
            let identity = UpdateIdentity::new(convert::id(last.update_id), revision)
                .map_err(|_| invalid("a stored revision is out of range"))?;
            Ok(OfferCursor { released_ms: u64::try_from(last.released_ms).ok(), identity })
        });
        let mut offers = Vec::with_capacity(rows.len());
        for row in rows {
            let read = |text: &str| json::parse(text.as_bytes(), 64 * 1024).ok();
            let update = read(&row.item).and_then(|item| ownrmm_proto::patch::read_offered_update(item).ok());
            let Some(update) = update else { continue };
            let mut decisions = BTreeMap::new();
            if let Some(Value::Object(counts)) = read(&row.decisions) {
                for (name, count) in counts {
                    if let (Some(decision), Value::Int(count)) = (PatchDecision::parse(&name), count) {
                        decisions.insert(decision, convert::unsigned(count)?);
                    }
                }
            }
            offers.push(TenantOffer {
                update,
                rings: [
                    (DeviceRing::Canary, convert::unsigned(row.canary)?),
                    (DeviceRing::Standard, convert::unsigned(row.standard)?),
                    (DeviceRing::Critical, convert::unsigned(row.critical)?),
                ],
                decisions,
            });
        }
        Ok(OfferPage { offers, next: next.transpose()? })
    }

    /// The active devices of this tenant whose hold on Windows' own updating has gone, or ends at `until_ms` or before
    /// (`MT-250`). A time by a device's own clock is moved by what that clock was off when its report came.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn devices_with_ending_hold(&mut self, until_ms: u64) -> Result<Vec<HoldRow>, Error> {
        let rows = sqlx::query!(
            r#"SELECT d.id, d.hostname, d.connected,
                      round(extract(epoch FROM d.last_seen_at) * 1000)::bigint AS last_seen_ms,
                      (r.report -> 'hold')::text AS "hold!",
                      round(extract(epoch FROM r.collected_at) * 1000)::bigint AS "collected_ms!",
                      r.time_source,
                      round(extract(epoch FROM r.received_at) * 1000)::bigint AS "received_ms!"
               FROM app.devices AS d
               JOIN app.device_patch_reports AS r ON r.tenant_id = d.tenant_id AND r.device_id = d.id
               WHERE d.tenant_id = $1 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
                 AND (r.report #>> '{hold,state}' = 'gone'
                      OR (r.report #>> '{hold,ends_at_ms}')::bigint
                         + CASE WHEN r.time_source = 'server_estimate' THEN 0
                                ELSE round(extract(epoch FROM r.received_at - r.collected_at) * 1000)::bigint END
                         <= $2::bigint)
               ORDER BY d.id"#,
            self.tenant,
            convert::ms(until_ms)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let hold = json::parse(row.hold.as_bytes(), 4_096).ok().and_then(|hold| read_hold(hold).ok());
                Ok(HoldRow {
                    device_id: convert::id(row.id),
                    hostname: row.hostname,
                    contact: DeviceContact {
                        connected: row.connected,
                        last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
                    },
                    // Checked when it was stored. What a newer server stored is left out.
                    hold: hold.zip(InventoryTimeSource::parse(&row.time_source)),
                    collected_ms: convert::unsigned(row.collected_ms)?,
                    received_ms: convert::unsigned(row.received_ms)?,
                })
            })
            .collect()
    }

    /// When a device was heard from last. `None` if there is no such device.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_contact(&mut self, device: &Id) -> Result<Option<DeviceContact>, Error> {
        let row = sqlx::query!(
            r#"SELECT connected, round(extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms
               FROM app.devices WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(device)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            let last_seen_ms = row.last_seen_ms.map(convert::unsigned).transpose()?;
            Ok(DeviceContact { connected: row.connected, last_seen_ms })
        })
        .transpose()
    }

    /// Whether a device of this tenant is active. `None` if there is no such device.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn is_device_active(&mut self, device: &Id) -> Result<Option<bool>, Error> {
        let active = sqlx::query_scalar!(
            r#"SELECT revoked_at IS NULL AND agent_removed_at IS NULL AS "active!"
               FROM app.devices WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(device)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(active)
    }
}

impl PlatformTx {
    /// The tenants that are not archived, by name, at most `most`, and whether there are more (`WU-125`). The database
    /// refuses anybody who is no active `super_admin`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Denied`], or another database error.
    pub async fn tenants_to_read(&mut self, operator: &Id, most: usize) -> Result<(Vec<Id>, bool), Error> {
        const PAGE: i32 = 200;
        let operator = convert::uuid(operator)?;
        let (mut tenants, mut after) = (Vec::new(), None::<Uuid>);
        loop {
            let rows = sqlx::query!(
                r#"SELECT tenant_id AS "tenant_id!", archived AS "archived!"
                   FROM app.x_sa_tenants($1, NULL, $2, $3)"#,
                operator,
                after,
                PAGE,
            )
            .fetch_all(&mut *self.tx)
            .await?;
            let is_last = rows.len() < usize::try_from(PAGE).unwrap_or(usize::MAX);
            after = rows.last().map(|row| row.tenant_id);
            tenants.extend(rows.iter().filter(|row| !row.archived).map(|row| convert::id(row.tenant_id)));
            if tenants.len() > most {
                tenants.truncate(most);
                return Ok((tenants, true));
            }
            if is_last {
                return Ok((tenants, false));
            }
        }
    }

    /// Records that a `super_admin` looked at what a decision does in every tenant: one entry for a session and an hour
    /// (`MT-94`, `MT-185`). The caller holds the operator's row and the session's.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn note_update_decisions_view(&mut self, view: &SuperAdminView, now_ms: u64) -> Result<(), Error> {
        self.note_view(view, "update_decisions", now_ms).await
    }

    /// The version that every change at the `global` level raises (`MT-86`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn global_policy_version(&mut self) -> Result<u64, Error> {
        self.global_version().await
    }
}
