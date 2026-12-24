//! What a device says about signed-script mode (`docs/spec/multi-tenancy.md`, `MT-165`; `docs/spec/protocol.md`,
//! `PR-202`). It is the device's own word: it decides what is shown and which key list is sent, and nothing else.

use ownrmm_proto::api::TrustChangeKind;
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{TrustReport, TrustReportFrame, TrustState};
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;

/// What became of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitTrustReportOutcome {
    /// It is stored, once the transaction commits, and says that the device has carried out a trust change since it reported
    /// last (`MT-175`, item 3): the caller writes the audit entry.
    Stored(Option<CarriedOut>),
    /// The device is gone or revoked.
    DeviceRevoked,
    /// The device's agent was removed (`PR-186`).
    DeviceAgentRemoved,
}

/// A trust change that a device says it has carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarriedOut {
    /// Its serial.
    pub serial: u64,
    /// What it did, or `None` when no stored change has that serial.
    pub kind: Option<TrustChangeKind>,
}

/// A stored report and when the server received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTrustReport {
    /// What the device said.
    pub report: TrustReportFrame,
    /// When the server received it last, by its own clock.
    pub reported_at_ms: u64,
}

/// One row, as the queries below read it.
pub(crate) struct Row {
    pub(crate) state: String,
    pub(crate) anchor_tenant_id: Option<Uuid>,
    pub(crate) root_key: Option<Vec<u8>>,
    pub(crate) list_serial: Option<i64>,
    pub(crate) list_expires_ms: Option<i64>,
    pub(crate) mark_ms: Option<i64>,
    pub(crate) enforces: Option<Vec<String>>,
    pub(crate) change_serial: Option<i64>,
    pub(crate) reported_ms: i64,
}

impl Row {
    pub(crate) fn read(self) -> Result<StoredTrustReport, Error> {
        let invalid = |what| Error::new(ErrorKind::Invalid, what);
        let number = |value: Option<i64>| value.map(convert::unsigned).transpose();
        let state = TrustState::parse(&self.state).ok_or_else(|| invalid("a stored trust state is unknown"))?;
        let anchor = match (self.anchor_tenant_id, self.root_key, self.mark_ms, self.enforces) {
            (Some(tenant), Some(root), Some(mark_ms), Some(enforces)) => Some(TrustReport {
                tenant_id: convert::id(tenant),
                root: FixedBytes(root.try_into().map_err(|_| invalid("a stored root key is not 32 bytes"))?),
                list_serial: number(self.list_serial)?,
                list_expires_ms: number(self.list_expires_ms)?,
                mark_ms: convert::unsigned(mark_ms)?,
                enforces,
            }),
            _ => None,
        };
        Ok(StoredTrustReport {
            report: TrustReportFrame { state, anchor, change_serial: number(self.change_serial)? },
            reported_at_ms: convert::unsigned(self.reported_ms)?,
        })
    }
}

impl TenantTx {
    /// Stores a `trust.report` in the place of the last one (`MT-165`, item 2). The caller holds the tenant's row, shared,
    /// and has found the tenant not archived. `row_id` is used if the device has no row yet.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn commit_trust_report(
        &mut self,
        row_id: &Id,
        device_id: &Id,
        report: &TrustReportFrame,
        received_at_ms: u64,
    ) -> Result<CommitTrustReportOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device = convert::uuid(device_id)?;
        let anchor = report.anchor.as_ref();
        let number = |value: Option<u64>| value.map(convert::ms).transpose();
        let tenant = anchor.map(|anchor| convert::uuid(&anchor.tenant_id)).transpose()?;

        // Place 11: one report of a device at a time.
        self.held.take(Place::Device, device, Hold::Exclusive)?;
        let state = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!", agent_removed_at IS NOT NULL AS "removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        match state {
            None => return Ok(CommitTrustReportOutcome::DeviceRevoked),
            Some(state) if state.revoked => return Ok(CommitTrustReportOutcome::DeviceRevoked),
            Some(state) if state.removed => return Ok(CommitTrustReportOutcome::DeviceAgentRemoved),
            Some(_) => {}
        }

        // Place 13.
        self.held.take(Place::DeviceTrust, device, Hold::Exclusive)?;
        let before = self.device_trust_report(device_id).await?.map(|stored| stored.report.change_serial);
        sqlx::query!(
            r#"INSERT INTO app.device_trust
                   (id, tenant_id, device_id, state, anchor_tenant_id, root_key, list_serial, list_expires_ms, mark_ms,
                    enforces, change_serial, reported_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                       'epoch'::timestamptz + $12::bigint * interval '1 millisecond')
               ON CONFLICT (tenant_id, device_id) DO UPDATE
               SET state = EXCLUDED.state,
                   anchor_tenant_id = EXCLUDED.anchor_tenant_id,
                   root_key = EXCLUDED.root_key,
                   list_serial = EXCLUDED.list_serial,
                   list_expires_ms = EXCLUDED.list_expires_ms,
                   mark_ms = EXCLUDED.mark_ms,
                   enforces = EXCLUDED.enforces,
                   change_serial = EXCLUDED.change_serial,
                   reported_at = EXCLUDED.reported_at"#,
            convert::uuid(row_id)?,
            self.tenant,
            device,
            report.state.as_str(),
            tenant,
            anchor.map(|anchor| &anchor.root.0[..]),
            number(anchor.and_then(|anchor| anchor.list_serial))?,
            number(anchor.and_then(|anchor| anchor.list_expires_ms))?,
            number(anchor.map(|anchor| anchor.mark_ms))?,
            anchor.map(|anchor| &anchor.enforces[..]),
            number(report.change_serial)?,
            convert::ms(received_at_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        let ended = self.follow_trust_report(device_id, report, received_at_ms).await?;
        let carried_out = match (ended, before, report.change_serial) {
            (Some(ended), _, _) => Some(CarriedOut { serial: ended.serial, kind: Some(ended.kind) }),
            // A device that could not read its record said nothing about it, so nothing is concluded from that either.
            (None, Some(Some(before)), Some(serial)) if serial > before => Some(CarriedOut { serial, kind: None }),
            _ => None,
        };
        Ok(CommitTrustReportOutcome::Stored(carried_out))
    }

    /// Takes the report of a device away whose agent does not speak the feature (`MT-165`, item 3): what an earlier agent
    /// said is not true of this one. The caller holds the device's row exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn forget_trust_report(&mut self, device_id: &Id) -> Result<(), Error> {
        let device = convert::uuid(device_id)?;
        self.held.require_exclusive(Place::Device, device)?;
        self.held.take(Place::DeviceTrust, device, Hold::Exclusive)?;
        sqlx::query!("DELETE FROM app.device_trust WHERE tenant_id = $1 AND device_id = $2", self.tenant, device)
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// What a device said last, or `None` when it never said anything.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value this version does not know.
    pub async fn device_trust_report(&mut self, device_id: &Id) -> Result<Option<StoredTrustReport>, Error> {
        let row = sqlx::query_as!(
            Row,
            r#"SELECT state, anchor_tenant_id, root_key, list_serial, list_expires_ms, mark_ms, enforces, change_serial,
                      round(extract(epoch FROM reported_at) * 1000)::bigint AS "reported_ms!"
               FROM app.device_trust
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(Row::read).transpose()
    }

    /// What each device of the tenant said last, in no order, and `None` for one that never said anything. A device that is
    /// revoked, or whose agent was removed, is left out (`MT-165`, item 4). It is read to be counted, so it names none.
    ///
    /// # Errors
    ///
    /// As [`Self::device_trust_report`].
    pub async fn trust_reports(&mut self) -> Result<Vec<Option<StoredTrustReport>>, Error> {
        let rows = sqlx::query!(
            r#"SELECT t.state AS "state?", t.anchor_tenant_id, t.root_key, t.list_serial, t.list_expires_ms, t.mark_ms,
                      t.enforces, t.change_serial,
                      round(extract(epoch FROM t.reported_at) * 1000)::bigint AS reported_ms
               FROM app.devices AS d
               LEFT JOIN app.device_trust AS t ON t.tenant_id = d.tenant_id AND t.device_id = d.id
               WHERE d.tenant_id = $1 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let (Some(state), Some(reported_ms)) = (row.state, row.reported_ms) else { return Ok(None) };
                Row {
                    state,
                    anchor_tenant_id: row.anchor_tenant_id,
                    root_key: row.root_key,
                    list_serial: row.list_serial,
                    list_expires_ms: row.list_expires_ms,
                    mark_ms: row.mark_ms,
                    enforces: row.enforces,
                    change_serial: row.change_serial,
                    reported_ms,
                }
                .read()
                .map(Some)
            })
            .collect()
    }
}
