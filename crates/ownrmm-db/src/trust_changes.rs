//! The trust changes that wait for their PCs (`docs/spec/multi-tenancy.md`, `MT-173` to `MT-175`; `docs/spec/protocol.md`,
//! `PR-207`).
//!
//! The root holder signed each of them for one PC. The server carries it, and what became of it is the PC's own word.

use ownrmm_proto::api::{TrustChangeKind, TrustChangeState};
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{Target, TrustReportFrame, TrustState};
use sqlx::types::Uuid;

use crate::authority::{Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::scope::TenantTx;
use crate::signing::TenantSigning;
use crate::trust::{Row as ReportRow, StoredTrustReport};

/// What is the same for every PC of one act (`SI-94`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustChangeAct {
    /// What it does.
    pub kind: TrustChangeKind,
    /// Its serial.
    pub serial: u64,
    /// When it was signed.
    pub signed_ms: u64,
    /// When it ends.
    pub expires_ms: u64,
    /// The root public key that signed it.
    pub root_key: [u8; 32],
    /// The one that the PC trusts afterwards, and the lowest serial of a list by it that the PC accepts.
    pub new_root: Option<([u8; 32], u64)>,
}

/// Whether the tenant's stored list is one that a PC needs once it trusts this new root key (`PR-207`, item 2). A `leave` has
/// none, and needs none.
#[must_use]
pub fn has_its_list(new_root: Option<([u8; 32], u64)>, signing: Option<&TenantSigning>, now_ms: u64) -> bool {
    new_root.is_none_or(|(root_key, lowest)| {
        signing.is_some_and(|list| list.root_key == root_key && list.serial >= lowest && list.expires_ms > now_ms)
    })
}

/// One PC's change of an act, before it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTrustChange {
    /// The row, if the PC has none yet.
    pub row_id: Id,
    /// The PC.
    pub device_id: Id,
    /// The envelope, as text.
    pub statement: String,
}

/// A stored change (`MT-173`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTrustChange {
    /// What was signed.
    pub act: TrustChangeAct,
    /// The envelope as text, while it can still do something here.
    pub statement: Option<String>,
    /// When it was stored.
    pub stored_ms: u64,
    /// When it was first sent.
    pub sent_ms: Option<u64>,
    /// When the PC refused it for good.
    pub refused_ms: Option<u64>,
    /// When the PC said that it had carried it out.
    pub done_ms: Option<u64>,
    /// What the PC said last when it did not take it.
    pub reason: Option<String>,
    /// The clock that the reason is about.
    pub detail: Option<String>,
}

impl StoredTrustChange {
    /// Whether a PC that says this can still take it (`MT-175`, item 2). `None` when it says too little to tell.
    #[must_use]
    pub fn fits(&self, tenant: &Id, report: Option<&TrustReportFrame>) -> Option<bool> {
        let report = report?;
        let below = |serial: Option<u64>| serial.is_none_or(|serial| serial < self.act.serial);
        match (report.state, &report.anchor) {
            (TrustState::None, _) => Some(false),
            (TrustState::Anchor, Some(anchor)) => {
                Some(anchor.tenant_id == *tenant && anchor.root.0 == self.act.root_key && below(report.change_serial))
            }
            (TrustState::Unreadable | TrustState::Anchor, _) => None,
        }
    }

    /// How far it has come (`MT-175`, item 2).
    #[must_use]
    pub fn state(
        &self,
        tenant: &Id,
        signing: Option<&TenantSigning>,
        report: Option<&TrustReportFrame>,
        now_ms: u64,
    ) -> TrustChangeState {
        if self.done_ms.is_some() {
            TrustChangeState::CarriedOut
        } else if self.refused_ms.is_some() {
            TrustChangeState::Refused
        } else if now_ms >= self.act.expires_ms {
            TrustChangeState::Ended
        } else if self.statement.is_none() || self.fits(tenant, report) == Some(false) {
            TrustChangeState::Overtaken
        } else if !has_its_list(self.act.new_root, signing, now_ms) {
            TrustChangeState::HeldBack
        } else {
            TrustChangeState::Waiting
        }
    }
}

/// A PC that a change is about to be stored for, under its lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustChangeDevice {
    /// Its identifier, key and name. The name is empty when it has reported none.
    pub target: Target,
    /// What it said last.
    pub report: Option<StoredTrustReport>,
    /// The change that is stored for it.
    pub change: Option<StoredTrustChange>,
    /// Whether a removal waits for it (`MT-139`).
    pub removal_waits: bool,
}

/// A PC with its change, as it is listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedTrustChange {
    /// The PC.
    pub device_id: Id,
    /// Its name.
    pub hostname: String,
    /// The name of its site.
    pub site_name: String,
    /// The change.
    pub change: StoredTrustChange,
    /// What the PC said last.
    pub report: Option<StoredTrustReport>,
}

/// A PC that the root holder can sign a change for (`SI-91`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustChangePc {
    /// Its identifier, key and name.
    pub target: Target,
    /// The name of its site.
    pub site_name: String,
    /// The root public key that it says it trusts.
    pub root_key: [u8; 32],
}

/// A change that a PC has just carried out, or refused for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndedTrustChange {
    /// What it did.
    pub kind: TrustChangeKind,
    /// Its serial.
    pub serial: u64,
}

/// One change with the report beside it, as the queries below read them.
struct Row {
    kind: String,
    serial: i64,
    signed_ms: i64,
    expires_ms: i64,
    root_key: Vec<u8>,
    new_root_key: Option<Vec<u8>>,
    new_list_serial: Option<i64>,
    statement: Option<String>,
    stored_ms: i64,
    sent_ms: Option<i64>,
    refused_ms: Option<i64>,
    done_ms: Option<i64>,
    reason: Option<String>,
    detail: Option<String>,
}

fn kind_of(text: &str) -> Result<TrustChangeKind, Error> {
    TrustChangeKind::parse(text).ok_or_else(|| Error::new(ErrorKind::Invalid, "a stored kind of change is unknown"))
}

impl Row {
    fn read(self) -> Result<StoredTrustChange, Error> {
        let time = |value: Option<i64>| value.map(convert::unsigned).transpose();
        Ok(StoredTrustChange {
            act: TrustChangeAct {
                kind: kind_of(&self.kind)?,
                serial: convert::unsigned(self.serial)?,
                signed_ms: convert::unsigned(self.signed_ms)?,
                expires_ms: convert::unsigned(self.expires_ms)?,
                root_key: convert::bytes32(&self.root_key)?,
                new_root: match (self.new_root_key, self.new_list_serial) {
                    (Some(key), Some(lowest)) => Some((convert::bytes32(&key)?, convert::unsigned(lowest)?)),
                    _ => None,
                },
            },
            statement: self.statement,
            stored_ms: convert::unsigned(self.stored_ms)?,
            sent_ms: time(self.sent_ms)?,
            refused_ms: time(self.refused_ms)?,
            done_ms: time(self.done_ms)?,
            reason: self.reason,
            detail: self.detail,
        })
    }
}

impl TenantTx {
    /// The change that is stored for one device, or `None`.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value this version does not know.
    pub async fn device_trust_change(&mut self, device_id: &Id) -> Result<Option<StoredTrustChange>, Error> {
        let row = sqlx::query_as!(
            Row,
            r#"SELECT kind, serial, root_key, new_root_key, new_list_serial, statement, reason, detail,
                      round(extract(epoch FROM signed_at) * 1000)::bigint AS "signed_ms!",
                      round(extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      round(extract(epoch FROM stored_at) * 1000)::bigint AS "stored_ms!",
                      round(extract(epoch FROM sent_at) * 1000)::bigint AS "sent_ms",
                      round(extract(epoch FROM refused_at) * 1000)::bigint AS "refused_ms",
                      round(extract(epoch FROM done_at) * 1000)::bigint AS "done_ms"
               FROM app.device_trust_changes
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(Row::read).transpose()
    }

    /// Locks these devices, in ascending order, and reads what their changes are judged by (`MT-174`, items 3 and 4). A
    /// device that is not there, is revoked or has lost its agent is left out. The caller holds the tenant's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn lock_devices_for_trust_changes(&mut self, devices: &[Id]) -> Result<Vec<TrustChangeDevice>, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let mut ids: Vec<Uuid> = devices.iter().map(convert::uuid).collect::<Result<_, _>>()?;
        ids.sort_unstable();
        ids.dedup();
        for id in &ids {
            self.held.take(Place::Device, *id, Hold::Exclusive)?;
        }
        sqlx::query!(
            r#"SELECT id FROM app.devices
               WHERE tenant_id = $1 AND id = ANY($2)
               ORDER BY id ASC
               FOR NO KEY UPDATE"#,
            self.tenant,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        // Read after the locks: whoever writes a report or a change holds the device's row (`MT-165`, `MT-173`).
        let rows = sqlx::query!(
            r#"SELECT d.id, d.hostname, k.public_key,
                      t.state AS "state?", t.anchor_tenant_id AS "anchor_tenant_id?", t.root_key AS "report_root?",
                      t.list_serial AS "list_serial?", t.list_expires_ms AS "list_expires_ms?", t.mark_ms AS "mark_ms?",
                      t.enforces AS "enforces?", t.change_serial AS "change_serial?",
                      round(extract(epoch FROM t.reported_at) * 1000)::bigint AS "reported_ms",
                      c.kind AS "kind?", c.serial AS "serial?", c.root_key AS "root_key?",
                      c.new_root_key AS "new_root_key?", c.new_list_serial AS "new_list_serial?", c.statement AS "statement?", c.reason AS "reason?",
                      c.detail AS "detail?",
                      round(extract(epoch FROM c.signed_at) * 1000)::bigint AS "signed_ms",
                      round(extract(epoch FROM c.expires_at) * 1000)::bigint AS "expires_ms",
                      round(extract(epoch FROM c.stored_at) * 1000)::bigint AS "stored_ms",
                      round(extract(epoch FROM c.sent_at) * 1000)::bigint AS "sent_ms",
                      round(extract(epoch FROM c.refused_at) * 1000)::bigint AS "refused_ms",
                      round(extract(epoch FROM c.done_at) * 1000)::bigint AS "done_ms",
                      EXISTS (SELECT 1 FROM app.device_uninstall_requests AS u
                              WHERE u.tenant_id = d.tenant_id AND u.device_id = d.id AND u.status = 'pending'
                             ) AS "removal_waits!"
               FROM app.devices AS d
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               LEFT JOIN app.device_trust AS t ON t.tenant_id = d.tenant_id AND t.device_id = d.id
               LEFT JOIN app.device_trust_changes AS c ON c.tenant_id = d.tenant_id AND c.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = ANY($2) AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               ORDER BY d.id ASC"#,
            self.tenant,
            &ids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let report = match (row.state, row.reported_ms) {
                    (Some(state), Some(reported_ms)) => Some(ReportRow {
                        state,
                        anchor_tenant_id: row.anchor_tenant_id,
                        root_key: row.report_root,
                        list_serial: row.list_serial,
                        list_expires_ms: row.list_expires_ms,
                        mark_ms: row.mark_ms,
                        enforces: row.enforces,
                        change_serial: row.change_serial,
                        reported_ms,
                    }),
                    _ => None,
                };
                let change = match (row.kind, row.serial, row.signed_ms, row.expires_ms, row.root_key, row.stored_ms) {
                    (Some(kind), Some(serial), Some(signed_ms), Some(expires_ms), Some(root_key), Some(stored_ms)) => {
                        Some(Row {
                            kind,
                            serial,
                            signed_ms,
                            expires_ms,
                            root_key,
                            new_root_key: row.new_root_key,
                            new_list_serial: row.new_list_serial,
                            statement: row.statement,
                            stored_ms,
                            sent_ms: row.sent_ms,
                            refused_ms: row.refused_ms,
                            done_ms: row.done_ms,
                            reason: row.reason,
                            detail: row.detail,
                        })
                    }
                    _ => None,
                };
                Ok(TrustChangeDevice {
                    target: Target {
                        device_id: convert::id(row.id),
                        device_key: FixedBytes(convert::bytes32(&row.public_key)?),
                        hostname: row.hostname.unwrap_or_default(),
                    },
                    report: report.map(ReportRow::read).transpose()?,
                    change: change.map(Row::read).transpose()?,
                    removal_waits: row.removal_waits,
                })
            })
            .collect()
    }

    /// Stores the changes of one act, each in the place of the one that its device had (`MT-173`, item 2). The caller
    /// holds the devices' rows, has judged each change, and writes the audit entries.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Check`] for a value the table refuses, or a database error.
    pub async fn store_trust_changes(
        &mut self,
        act: &TrustChangeAct,
        changes: &[NewTrustChange],
        operator: &Id,
        now_ms: u64,
    ) -> Result<(), Error> {
        let mut rows: Vec<(Uuid, Uuid, &str)> = Vec::with_capacity(changes.len());
        for change in changes {
            rows.push((convert::uuid(&change.device_id)?, convert::uuid(&change.row_id)?, &change.statement));
        }
        rows.sort_unstable();
        let (mut ids, mut devices, mut statements) = (Vec::new(), Vec::new(), Vec::new());
        for (device, row, statement) in rows {
            self.held.require_exclusive(Place::Device, device)?;
            self.held.take(Place::DeviceTrustChange, device, Hold::Exclusive)?;
            ids.push(row);
            devices.push(device);
            statements.push(statement.to_owned());
        }
        sqlx::query!(
            r#"INSERT INTO app.device_trust_changes
                   (id, tenant_id, device_id, statement, kind, serial, signed_at, expires_at, root_key, new_root_key,
                    new_list_serial, stored_at, stored_by)
               SELECT n.id, $1, n.device_id, n.statement, $5, $6,
                      'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                      'epoch'::timestamptz + $8::bigint * interval '1 millisecond', $9, $10, $11,
                      'epoch'::timestamptz + $12::bigint * interval '1 millisecond', $13
               FROM unnest($2::uuid[], $3::uuid[], $4::text[]) AS n (id, device_id, statement)
               ON CONFLICT (tenant_id, device_id) DO UPDATE
               SET statement = EXCLUDED.statement,
                   kind = EXCLUDED.kind,
                   serial = EXCLUDED.serial,
                   signed_at = EXCLUDED.signed_at,
                   expires_at = EXCLUDED.expires_at,
                   root_key = EXCLUDED.root_key,
                   new_root_key = EXCLUDED.new_root_key,
                   new_list_serial = EXCLUDED.new_list_serial,
                   stored_at = EXCLUDED.stored_at,
                   stored_by = EXCLUDED.stored_by,
                   sent_at = NULL, refused_at = NULL, done_at = NULL, reason = NULL, detail = NULL"#,
            self.tenant,
            &ids,
            &devices,
            &statements,
            act.kind.as_str(),
            convert::ms(act.serial)?,
            convert::ms(act.signed_ms)?,
            convert::ms(act.expires_ms)?,
            &act.root_key[..],
            act.new_root.as_ref().map(|(key, _)| &key[..]),
            act.new_root.map(|(_, lowest)| convert::ms(lowest)).transpose()?,
            convert::ms(now_ms)?,
            convert::uuid(operator)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Takes the change of a device off the server (`MT-174`, item 5). The caller holds the device's row, has seen that it
    /// waits, and writes the audit entry.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn drop_trust_change(&mut self, device_id: &Id) -> Result<(), Error> {
        let device = self.take_trust_change(device_id)?;
        sqlx::query!(
            "DELETE FROM app.device_trust_changes WHERE tenant_id = $1 AND device_id = $2",
            self.tenant,
            device
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Notes when a change was first sent (`PR-207`). The caller holds the device's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn note_trust_change_sent(&mut self, device_id: &Id, serial: u64, now_ms: u64) -> Result<(), Error> {
        let device = self.take_trust_change(device_id)?;
        sqlx::query!(
            "UPDATE app.device_trust_changes
             SET sent_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE tenant_id = $1 AND device_id = $2 AND serial = $3 AND sent_at IS NULL",
            self.tenant,
            device,
            convert::ms(serial)?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Writes why a PC did not take the change with this serial (`MT-175`, item 4). Refused for good, its statement is
    /// erased, and what it was is returned for the audit entry. The caller holds the device's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn refuse_trust_change(
        &mut self,
        device_id: &Id,
        serial: u64,
        (reason, detail): (&str, Option<&str>),
        for_good: bool,
        now_ms: u64,
    ) -> Result<Option<EndedTrustChange>, Error> {
        let device = self.take_trust_change(device_id)?;
        let kind = sqlx::query_scalar!(
            "UPDATE app.device_trust_changes
             SET reason = $4,
                 detail = $5,
                 refused_at = CASE WHEN $6 THEN 'epoch'::timestamptz + $7::bigint * interval '1 millisecond' END,
                 statement = CASE WHEN $6 THEN NULL ELSE statement END
             WHERE tenant_id = $1 AND device_id = $2 AND serial = $3 AND refused_at IS NULL AND done_at IS NULL
             RETURNING kind",
            self.tenant,
            device,
            convert::ms(serial)?,
            reason,
            detail,
            for_good,
            convert::ms(now_ms)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        kind.filter(|_| for_good).map(|kind| Ok(EndedTrustChange { kind: kind_of(&kind)?, serial })).transpose()
    }

    /// Goes by what a PC has just reported (`MT-175`, item 3): the change whose serial it names is carried out, and one that
    /// it cannot take any more loses its statement. The caller holds the device's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub(crate) async fn follow_trust_report(
        &mut self,
        device_id: &Id,
        report: &TrustReportFrame,
        now_ms: u64,
    ) -> Result<Option<EndedTrustChange>, Error> {
        let device = self.take_trust_change(device_id)?;
        let done = sqlx::query!(
            "UPDATE app.device_trust_changes
             SET done_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 statement = NULL, refused_at = NULL, reason = NULL, detail = NULL
             WHERE tenant_id = $1 AND device_id = $2 AND serial = $3 AND done_at IS NULL
             RETURNING kind, serial",
            self.tenant,
            device,
            report.change_serial.map(convert::ms).transpose()?,
            convert::ms(now_ms)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if let Some(done) = done {
            return Ok(Some(EndedTrustChange { kind: kind_of(&done.kind)?, serial: convert::unsigned(done.serial)? }));
        }
        let tenant = convert::id(self.tenant);
        if self
            .device_trust_change(device_id)
            .await?
            .is_some_and(|change| change.statement.is_some() && change.fits(&tenant, Some(report)) == Some(false))
        {
            sqlx::query!(
                "UPDATE app.device_trust_changes SET statement = NULL WHERE tenant_id = $1 AND device_id = $2",
                self.tenant,
                device,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(None)
    }

    /// Every change of the tenant's devices, by name and identifier, with what the device said last. A device that is
    /// revoked or whose agent was removed is left out (`MT-175`, item 5). It is read whole, because all of them are counted.
    ///
    /// # Errors
    ///
    /// As [`Self::device_trust_change`].
    pub async fn trust_changes(&mut self) -> Result<Vec<ListedTrustChange>, Error> {
        let rows = sqlx::query!(
            r#"SELECT d.id, d.hostname, s.name AS site_name,
                      t.state AS "state?", t.anchor_tenant_id AS "anchor_tenant_id?", t.root_key AS "report_root?",
                      t.list_serial AS "list_serial?", t.list_expires_ms AS "list_expires_ms?", t.mark_ms AS "mark_ms?",
                      t.enforces AS "enforces?", t.change_serial AS "change_serial?",
                      round(extract(epoch FROM t.reported_at) * 1000)::bigint AS "reported_ms",
                      c.kind, c.serial, c.root_key, c.new_root_key, c.new_list_serial, c.statement,
                      c.reason, c.detail,
                      round(extract(epoch FROM c.signed_at) * 1000)::bigint AS "signed_ms!",
                      round(extract(epoch FROM c.expires_at) * 1000)::bigint AS "expires_ms!",
                      round(extract(epoch FROM c.stored_at) * 1000)::bigint AS "stored_ms!",
                      round(extract(epoch FROM c.sent_at) * 1000)::bigint AS "sent_ms",
                      round(extract(epoch FROM c.refused_at) * 1000)::bigint AS "refused_ms",
                      round(extract(epoch FROM c.done_at) * 1000)::bigint AS "done_ms"
               FROM app.device_trust_changes AS c
               JOIN app.devices AS d ON d.tenant_id = c.tenant_id AND d.id = c.device_id
               JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
               LEFT JOIN app.device_trust AS t ON t.tenant_id = d.tenant_id AND t.device_id = d.id
               WHERE c.tenant_id = $1 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               ORDER BY lower(d.hostname), d.hostname, d.id"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let report = match (row.state, row.reported_ms) {
                    (Some(state), Some(reported_ms)) => Some(ReportRow {
                        state,
                        anchor_tenant_id: row.anchor_tenant_id,
                        root_key: row.report_root,
                        list_serial: row.list_serial,
                        list_expires_ms: row.list_expires_ms,
                        mark_ms: row.mark_ms,
                        enforces: row.enforces,
                        change_serial: row.change_serial,
                        reported_ms,
                    }),
                    _ => None,
                };
                let change = Row {
                    kind: row.kind,
                    serial: row.serial,
                    signed_ms: row.signed_ms,
                    expires_ms: row.expires_ms,
                    root_key: row.root_key,
                    new_root_key: row.new_root_key,
                    new_list_serial: row.new_list_serial,
                    statement: row.statement,
                    stored_ms: row.stored_ms,
                    sent_ms: row.sent_ms,
                    refused_ms: row.refused_ms,
                    done_ms: row.done_ms,
                    reason: row.reason,
                    detail: row.detail,
                };
                Ok(ListedTrustChange {
                    device_id: convert::id(row.id),
                    hostname: row.hostname.unwrap_or_default(),
                    site_name: row.site_name,
                    change: change.read()?,
                    report: report.map(ReportRow::read).transpose()?,
                })
            })
            .collect()
    }

    /// The devices that say that they trust a root key of this tenant, by name and identifier, at most `limit`
    /// (`MT-174`, item 1).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn trust_change_pcs(&mut self, limit: u32) -> Result<Vec<TrustChangePc>, Error> {
        let rows = sqlx::query!(
            r#"SELECT d.id, d.hostname, k.public_key, s.name AS site_name, t.root_key AS "root_key!"
               FROM app.device_trust AS t
               JOIN app.devices AS d ON d.tenant_id = t.tenant_id AND d.id = t.device_id
               JOIN app.device_keys AS k ON k.tenant_id = d.tenant_id AND k.device_id = d.id
               JOIN app.sites AS s ON s.tenant_id = d.tenant_id AND s.id = d.site_id
               WHERE t.tenant_id = $1 AND t.state = 'anchor' AND t.anchor_tenant_id = $1
                 AND d.hostname <> ''
                 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               ORDER BY lower(d.hostname), d.hostname, d.id
               LIMIT $2"#,
            self.tenant,
            i64::from(limit),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(TrustChangePc {
                    target: Target {
                        device_id: convert::id(row.id),
                        device_key: FixedBytes(convert::bytes32(&row.public_key)?),
                        hostname: row.hostname.unwrap_or_default(),
                    },
                    site_name: row.site_name,
                    root_key: convert::bytes32(&row.root_key)?,
                })
            })
            .collect()
    }

    /// Notes the lock on a device's change. The caller holds the device's row, which guards it.
    fn take_trust_change(&mut self, device_id: &Id) -> Result<Uuid, Error> {
        let device = convert::uuid(device_id)?;
        self.held.require_exclusive(Place::Device, device)?;
        self.held.take(Place::DeviceTrustChange, device, Hold::Exclusive)?;
        Ok(device)
    }
}
