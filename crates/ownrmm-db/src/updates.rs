//! What became of a device's last update (`docs/spec/multi-tenancy.md`, `MT-179`; `docs/spec/protocol.md`, `PR-212`). It is
//! the device's own word. A matched connection rollback also stops the version under `UP-36`.

use ownrmm_proto::channel::{UpdateState, UpdateStatus};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::update::{RollbackReason, UpdateRefusal};
use sqlx::types::Uuid;

use crate::authority::{ConnectionRollbackGuard, Hold, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::rollout::RolloutTimes;
use crate::scope::TenantTx;

/// How an update ended, as the device said it (`UP-30`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOutcome {
    /// `installed`, `failed` or `rolled_back`, with the version and the reason.
    pub status: UpdateStatus,
    /// When the server first heard of it.
    pub reported_at_ms: u64,
}

/// What the server knows about the updates of one device (`app.device_updates`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceUpdate {
    /// The last outcome, unless only a bar was reported.
    pub outcome: Option<UpdateOutcome>,
    /// The highest version that the device rolled back from. It is never offered this one again, nor a lower one (`UP-27`).
    pub barred: Option<Version>,
}

/// What an `update.status` has to say that is kept (`PR-212`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateNews {
    /// Nothing: an update goes on, or an offer was refused.
    Nothing,
    /// An outcome.
    Outcome,
    /// An outcome that bars its version.
    RolledBack,
    /// A refusal that tells of a bar.
    Barred,
}

impl UpdateNews {
    /// Whether this report needs the history check even on a repeat (`UP-36`).
    #[must_use]
    pub fn is_connection_rollback(status: &UpdateStatus) -> bool {
        status.state == UpdateState::RolledBack
            && status.reason.as_deref() == Some(RollbackReason::TimeoutConnect.reason())
    }

    /// What `status` says, or `None` if its reason is not in the form of `PR-212`, item 4.
    #[must_use]
    pub fn of(status: &UpdateStatus) -> Option<Self> {
        let is_plain = |reason: &str| {
            (1..=64).contains(&reason.len())
                && reason.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        };
        if !status.reason.as_deref().is_none_or(is_plain) {
            return None;
        }
        Some(match status.state {
            UpdateState::Installed | UpdateState::Failed => Self::Outcome,
            UpdateState::RolledBack => Self::RolledBack,
            UpdateState::Refused if status.reason.as_deref() == Some(UpdateRefusal::PreviouslyFailed.reason()) => {
                Self::Barred
            }
            UpdateState::Refused | UpdateState::Downloading | UpdateState::Verified => Self::Nothing,
        })
    }
}

/// What became of a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitUpdateStatusOutcome {
    /// It is stored, once the transaction commits.
    Stored,
    /// It says nothing that is not stored already, or nothing that is kept. Nothing was written.
    Unchanged,
    /// The device is gone or revoked.
    DeviceRevoked,
    /// The device's agent was removed (`PR-186`).
    DeviceAgentRemoved,
}

fn state_name(state: UpdateState) -> Option<&'static str> {
    match state {
        UpdateState::Installed => Some("installed"),
        UpdateState::Failed => Some("failed"),
        UpdateState::RolledBack => Some("rolled_back"),
        UpdateState::Refused | UpdateState::Downloading | UpdateState::Verified => None,
    }
}

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

pub(crate) fn numbers(version: Version) -> Vec<i32> {
    vec![version.major.into(), version.minor.into(), version.patch.into()]
}

pub(crate) fn read_version(numbers: &[i32]) -> Result<Version, Error> {
    let number = |value: i32| u16::try_from(value).map_err(|_| invalid("a stored version is out of range"));
    match *numbers {
        [major, minor, patch] => Ok(Version::new(number(major)?, number(minor)?, number(patch)?)),
        _ => Err(invalid("a stored version has not three numbers")),
    }
}

impl TenantTx {
    /// Stores what an `update.status` says (`MT-179`). The caller holds the tenant's row, shared, and has found the tenant
    /// not archived, and before that the report locks (`MT-192`). `row_id` is used if the device has no row yet. `answers` is
    /// the rollout whose offer it is the answer to (`PR-226`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] for a reason in another form, or a database error.
    pub async fn commit_update_status(
        &mut self,
        row_id: &Id,
        device_id: &Id,
        status: &UpdateStatus,
        answers: Option<&Id>,
        times: &RolloutTimes,
        received_at_ms: u64,
    ) -> Result<CommitUpdateStatusOutcome, Error> {
        let news = UpdateNews::of(status).ok_or_else(|| invalid("the reason of an update.status"))?;
        if news == UpdateNews::Nothing && answers.is_none() {
            return Ok(CommitUpdateStatusOutcome::Unchanged);
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        if UpdateNews::is_connection_rollback(status)
            && self.held.connection_rollback_guard == ConnectionRollbackGuard::None
        {
            return Err(Error::new(ErrorKind::LockOrder, "connection rollback without its rollout locks"));
        }
        let device = convert::uuid(device_id)?;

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
            None => return Ok(CommitUpdateStatusOutcome::DeviceRevoked),
            Some(state) if state.revoked => return Ok(CommitUpdateStatusOutcome::DeviceRevoked),
            Some(state) if state.removed => return Ok(CommitUpdateStatusOutcome::DeviceAgentRemoved),
            Some(_) => {}
        }

        // Place 13. The device's row guards it, so what is read here is still so when it is written.
        self.held.take(Place::DeviceUpdate, device, Hold::Exclusive)?;
        let before = self.device_update(device_id).await?;
        let mut after = before.clone();
        if matches!(news, UpdateNews::RolledBack | UpdateNews::Barred) {
            after.barred = after.barred.max(Some(status.version));
        }
        if matches!(news, UpdateNews::Outcome | UpdateNews::RolledBack)
            && before.outcome.as_ref().map(|outcome| &outcome.status) != Some(status)
        {
            after.outcome = Some(UpdateOutcome { status: status.clone(), reported_at_ms: received_at_ms });
        }
        if after != before {
            self.store_device_update(row_id, device, &after).await?;
        }
        // A repeated outcome can still be news to a rollout (`UP-34`, item 1).
        let is_news = self.rollouts_heard_status(device, status, answers, times, received_at_ms).await?;
        Ok(if after != before || is_news {
            CommitUpdateStatusOutcome::Stored
        } else {
            CommitUpdateStatusOutcome::Unchanged
        })
    }

    async fn store_device_update(&mut self, row_id: &Id, device: Uuid, after: &DeviceUpdate) -> Result<(), Error> {
        let outcome = after.outcome.as_ref();
        let version = outcome.map(|outcome| numbers(outcome.status.version));
        let barred = after.barred.map(numbers);
        sqlx::query!(
            r#"INSERT INTO app.device_updates AS u
                   (id, tenant_id, device_id, state, version, reason, reported_at, barred_version)
               VALUES ($1, $2, $3, $4, $5, $6, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond', $8)
               ON CONFLICT (tenant_id, device_id) DO UPDATE
               SET state = EXCLUDED.state,
                   version = EXCLUDED.version,
                   reason = EXCLUDED.reason,
                   reported_at = EXCLUDED.reported_at,
                   barred_version = greatest(u.barred_version, EXCLUDED.barred_version)"#,
            convert::uuid(row_id)?,
            self.tenant,
            device,
            outcome.and_then(|outcome| state_name(outcome.status.state)),
            version.as_deref(),
            outcome.and_then(|outcome| outcome.status.reason.as_deref()),
            outcome.map(|outcome| convert::ms(outcome.reported_at_ms)).transpose()?,
            barred.as_deref(),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// What the server knows about the updates of a device. One that never said anything has neither an outcome nor a bar.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value this version does not know.
    pub async fn device_update(&mut self, device_id: &Id) -> Result<DeviceUpdate, Error> {
        let row = sqlx::query!(
            r#"SELECT state, version, reason, barred_version,
                      round(extract(epoch FROM reported_at) * 1000)::bigint AS reported_ms
               FROM app.device_updates
               WHERE tenant_id = $1 AND device_id = $2"#,
            self.tenant,
            convert::uuid(device_id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(DeviceUpdate::default()) };
        let outcome = match (row.state, row.version, row.reported_ms) {
            (Some(state), Some(version), Some(reported_ms)) => {
                let state = match state.as_str() {
                    "installed" => UpdateState::Installed,
                    "failed" => UpdateState::Failed,
                    "rolled_back" => UpdateState::RolledBack,
                    _ => return Err(invalid("a stored update state is unknown")),
                };
                Some(UpdateOutcome {
                    status: UpdateStatus { version: read_version(&version)?, state, reason: row.reason },
                    reported_at_ms: convert::unsigned(reported_ms)?,
                })
            }
            _ => None,
        };
        let barred = row.barred_version.as_deref().map(read_version).transpose()?;
        Ok(DeviceUpdate { outcome, barred })
    }
}
