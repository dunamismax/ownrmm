//! Decisions on Windows updates and the exceptions beside them (`docs/spec/multi-tenancy.md`, `MT-181`, `MT-182`,
//! `MT-187`; `docs/spec/patching.md`, `WU-59` to `WU-62`, `WU-107`, `WU-124`, `WU-128`).
//!
//! A decision in force is one row, and is never changed. One that ends goes to the history in the same transaction. Who
//! may decide what, and whether an approval's limit is one that somebody saw, is the server's to judge before it calls.

use ownrmm_proto::encoding::Id;
use ownrmm_proto::policy::{ApprovalLimit, UpdateDecision, UpdateKey};
use sqlx::types::Uuid;

use crate::authority::{Hold, ONE, Place};
use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::platform::PlatformTx;
use crate::policy::{PolicyTarget, ring_str};
use crate::policy_authoring::parse_policy_target;
use crate::scope::TenantTx;

/// Most decisions in force in one tenant (`WU-97`).
pub const UPDATE_DECISIONS_PER_TENANT: u32 = 2_000;
/// Most decisions in force at the `global` level (`WU-126`).
pub const GLOBAL_UPDATE_DECISIONS: u32 = 128;
/// Most exceptions of one tenant (`MT-187`).
pub const UPDATE_EXCEPTIONS_PER_TENANT: u32 = 10_000;
/// Rows on one page of a history or of the exceptions (`MT-187`).
pub const UPDATE_DECISIONS_PAGE: u32 = 100;

/// A decision as it is stored, without its target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDecision {
    /// Its identifier, which another decision for the same key never has.
    pub id: Id,
    /// What it is about.
    pub key: UpdateKey,
    /// What it says, with the limit of an approval (`WU-62`).
    pub decision: UpdateDecision,
    /// Whether it binds narrower levels.
    pub locked: bool,
    /// Why, in an operator's words.
    pub reason: String,
    /// One more than that of the decision whose place it took.
    pub version: u64,
    /// Who decided.
    pub decided_by: Id,
    /// When.
    pub decided_ms: u64,
}

/// A decision of a tenant that is in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetedDecision {
    /// The devices it is for.
    pub target: PolicyTarget,
    /// The decision.
    pub decision: StoredDecision,
}

/// How a decision ended (`WU-124`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionEnd {
    /// Somebody took it away.
    Withdrawn,
    /// Another one took its place.
    Replaced,
    /// Its tag was deleted.
    TargetDeleted,
}

impl DecisionEnd {
    /// Its stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Withdrawn => "withdrawn",
            Self::Replaced => "replaced",
            Self::TargetDeleted => "target_deleted",
        }
    }

    fn parse(text: &str) -> Result<Self, Error> {
        [Self::Withdrawn, Self::Replaced, Self::TargetDeleted]
            .into_iter()
            .find(|end| end.as_str() == text)
            .ok_or_else(|| invalid("a stored end of a decision is unknown"))
    }
}

/// A decision that ended. Its target may be gone, so it is only named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedDecision {
    /// The level, or `None` for one of the `global` level.
    pub level: Option<String>,
    /// The site, tag or device by its identifier, or the ring by its name. `None` for a whole tenant.
    pub target: Option<String>,
    /// The decision as it was.
    pub decision: StoredDecision,
    /// How it ended.
    pub ended: DecisionEnd,
    /// Who ended it.
    pub ended_by: Id,
    /// When.
    pub ended_ms: u64,
    /// Why it was withdrawn. Only a withdrawal has one.
    pub ended_reason: Option<String>,
}

/// A decision to store.
#[derive(Debug, Clone, Copy)]
pub struct NewDecision<'a> {
    /// Its new identifier.
    pub id: &'a Id,
    /// What it is about.
    pub key: &'a UpdateKey,
    /// What it says.
    pub decision: UpdateDecision,
    /// Whether it binds narrower levels.
    pub locked: bool,
    /// Why: 1 to 500 characters.
    pub reason: &'a str,
    /// Who decides.
    pub by: &'a Id,
    /// When.
    pub now_ms: u64,
}

impl<'a> NewDecision<'a> {
    /// The end of the one that it replaces.
    const fn in_its_place(&self) -> Ending<'a> {
        Ending { how: DecisionEnd::Replaced, by: self.by, now_ms: self.now_ms, reason: None }
    }
}

/// What became of a decision to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetDecision {
    /// It is in force.
    Set {
        /// Its version.
        version: u64,
        /// The one whose place it took.
        replaced: Option<Box<StoredDecision>>,
    },
    /// There is no room for another one (`WU-97`, `WU-126`). Nothing was written.
    LimitReached,
}

/// Why an update was late or absent (`WU-107`, `WU-112`, `MT-291`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateException {
    /// Its identifier.
    pub id: Id,
    /// `tenant`, `site` or `device`.
    pub level: String,
    /// The site or the device. `None` for the whole tenant.
    pub target: Option<Id>,
    /// Which update.
    pub key: UpdateKey,
    /// Why, in an operator's words.
    pub reason: String,
    /// Who recorded it.
    pub recorded_by: Id,
    /// When.
    pub recorded_ms: u64,
    /// Whether this exception closed matching no-longer-offered missing update evidence (`WU-112` item 3, `MT-291`).
    pub closes_missing: bool,
}

/// Outcome of [`TenantTx::record_closing_update_exception`] (`WU-112` item 3, `MT-291`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordClosingException {
    /// Exception recorded (`closes_missing = true`) and `closed_count >= 1` evidence rows moved to `closed_by_operator`.
    Closed {
        /// Number of `app.device_patch_evidence` rows closed in this transaction.
        closed_count: u64,
    },
    /// Zero matching non-offered missing evidence rows existed in scope (`409 conflict`).
    NothingToClose,
    /// Tenant reached its per-tenant `update_exceptions` limit (`409 update_exceptions_full`).
    LimitReached,
}

/// How a decision ends, who ends it and when.
#[derive(Clone, Copy)]
struct Ending<'a> {
    how: DecisionEnd,
    by: &'a Id,
    now_ms: u64,
    /// Only for one that is withdrawn.
    reason: Option<&'a str>,
}

/// Where a page goes on: the time and the identifier of the last row of the page before.
pub type PageAfter<'a> = Option<(u64, &'a Id)>;

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

/// The columns that say what a decision is.
pub(crate) struct DecisionRow {
    pub(crate) id: Uuid,
    pub(crate) update_key: String,
    pub(crate) decision: String,
    pub(crate) through_revision: Option<i32>,
    pub(crate) released_through_ms: Option<i64>,
    pub(crate) locked: bool,
    pub(crate) reason: String,
    pub(crate) version: i64,
    pub(crate) decided_by: Uuid,
    pub(crate) decided_ms: i64,
}

impl DecisionRow {
    pub(crate) fn read(self) -> Result<StoredDecision, Error> {
        let key = read_key(&self.update_key)?;
        let decision = match (self.decision.as_str(), self.through_revision, self.released_through_ms) {
            ("approve", Some(revision), None) => UpdateDecision::Approve(ApprovalLimit::ThroughRevision(
                u32::try_from(revision).map_err(|_| invalid("a stored revision is negative"))?,
            )),
            ("approve", None, Some(at_ms)) => {
                UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(convert::unsigned(at_ms)?))
            }
            ("hold", None, None) => UpdateDecision::Hold,
            ("decline", None, None) => UpdateDecision::Decline,
            _ => return Err(invalid("a stored decision is not one")),
        };
        if !decision.fits(&key) {
            return Err(invalid("a stored decision does not fit its key"));
        }
        Ok(StoredDecision {
            id: convert::id(self.id),
            key,
            decision,
            locked: self.locked,
            reason: self.reason,
            version: convert::unsigned(self.version)?,
            decided_by: convert::id(self.decided_by),
            decided_ms: convert::unsigned(self.decided_ms)?,
        })
    }
}

/// A decision and the devices it is for.
struct TargetedRow {
    id: Uuid,
    level: String,
    site_id: Option<Uuid>,
    ring: Option<String>,
    tag_id: Option<Uuid>,
    device_id: Option<Uuid>,
    update_key: String,
    decision: String,
    through_revision: Option<i32>,
    released_through_ms: Option<i64>,
    locked: bool,
    reason: String,
    version: i64,
    decided_by: Uuid,
    decided_ms: i64,
}

impl TargetedRow {
    fn read(self) -> Result<TargetedDecision, Error> {
        let target = parse_policy_target(&self.level, self.site_id, self.ring.as_deref(), self.tag_id, self.device_id)?;
        let decision = DecisionRow {
            id: self.id,
            update_key: self.update_key,
            decision: self.decision,
            through_revision: self.through_revision,
            released_through_ms: self.released_through_ms,
            locked: self.locked,
            reason: self.reason,
            version: self.version,
            decided_by: self.decided_by,
            decided_ms: self.decided_ms,
        };
        Ok(TargetedDecision { target, decision: decision.read()? })
    }
}

fn read_key(text: &str) -> Result<UpdateKey, Error> {
    UpdateKey::parse(text).map_err(|_| invalid("a stored key of an update is not one"))
}

/// The two limits as they are stored.
fn limits(decision: UpdateDecision) -> Result<(Option<i32>, Option<i64>), Error> {
    Ok(match decision {
        UpdateDecision::Approve(ApprovalLimit::ThroughRevision(revision)) => {
            (Some(i32::try_from(revision).map_err(|_| invalid("a revision is out of range"))?), None)
        }
        UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(at_ms)) => (None, Some(convert::ms(at_ms)?)),
        UpdateDecision::Hold | UpdateDecision::Decline => (None, None),
    })
}

/// A target in its columns.
struct TargetColumns {
    level: &'static str,
    site: Option<Uuid>,
    ring: Option<&'static str>,
    tag: Option<Uuid>,
    device: Option<Uuid>,
}

impl TargetColumns {
    fn of(target: &PolicyTarget) -> Result<Self, Error> {
        let mut columns = Self { level: "tenant", site: None, ring: None, tag: None, device: None };
        match target {
            PolicyTarget::Tenant => {}
            PolicyTarget::Site(id) => (columns.level, columns.site) = ("site", Some(convert::uuid(id)?)),
            PolicyTarget::Ring(ring) => (columns.level, columns.ring) = ("ring", Some(ring_str(*ring))),
            PolicyTarget::Tag(id) => (columns.level, columns.tag) = ("tag", Some(convert::uuid(id)?)),
            PolicyTarget::Device(id) => (columns.level, columns.device) = ("device", Some(convert::uuid(id)?)),
        }
        Ok(columns)
    }

    /// The target as a history and an exception name it.
    fn text(&self) -> Option<String> {
        let id = self.site.or(self.tag).or(self.device).map(|id| convert::id(id).as_str().to_owned());
        id.or_else(|| self.ring.map(str::to_owned))
    }
}

/// The time and the identifier after which a page begins, as the two parameters of a statement.
fn page_after(after: PageAfter<'_>) -> Result<(Option<i64>, Option<Uuid>), Error> {
    let Some((at_ms, id)) = after else { return Ok((None, None)) };
    Ok((Some(convert::ms(at_ms)?), Some(convert::uuid(id)?)))
}

/// The version of a decision that takes the place of `replaced`.
fn next_version(replaced: Option<&StoredDecision>) -> Result<u64, Error> {
    let last = replaced.map_or(0, |replaced| replaced.version);
    last.checked_add(1).ok_or_else(|| invalid("a decision's version is out of range"))
}

impl TenantTx {
    /// Every decision of this tenant that is in force, by identifier.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn update_decisions(&mut self) -> Result<Vec<TargetedDecision>, Error> {
        let rows = sqlx::query_as!(
            TargetedRow,
            r#"SELECT id, level, site_id, ring, tag_id, device_id, update_key, decision, through_revision,
                      released_through_ms, locked, reason, version, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!"
               FROM app.update_decisions
               WHERE tenant_id = $1
               ORDER BY id"#,
            self.tenant,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(TargetedRow::read).collect()
    }

    /// The decisions of this tenant that apply to a device with this place, by identifier.
    pub(crate) async fn update_decisions_for(
        &mut self,
        site: Uuid,
        ring: &str,
        tags: &[Uuid],
        device: Uuid,
    ) -> Result<Vec<TargetedDecision>, Error> {
        let rows = sqlx::query_as!(
            TargetedRow,
            r#"SELECT id, level, site_id, ring, tag_id, device_id, update_key, decision, through_revision,
                      released_through_ms, locked, reason, version, decided_by,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!"
               FROM app.update_decisions
               WHERE tenant_id = $1
                 AND (level = 'tenant'
                      OR (level = 'site' AND site_id = $2)
                      OR (level = 'ring' AND ring = $3)
                      OR (level = 'tag' AND tag_id = ANY($4::uuid[]))
                      OR (level = 'device' AND device_id = $5))
               ORDER BY id"#,
            self.tenant,
            site,
            ring,
            tags,
            device,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(TargetedRow::read).collect()
    }

    /// Puts a decision into force at `target`, and the one it replaces into the history (`WU-124`). `most` is the bound of
    /// [`UPDATE_DECISIONS_PER_TENANT`]. The caller holds the tenant's row exclusively, and has seen that the target exists.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::ForeignKey`] for a target of another tenant, or another database error.
    pub async fn set_update_decision(
        &mut self,
        target: &PolicyTarget,
        new: &NewDecision<'_>,
        most: u32,
    ) -> Result<SetDecision, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::UpdateDecision, ONE, Hold::Exclusive)?;
        let at = TargetColumns::of(target)?;
        let key = new.key.to_string();
        let found = sqlx::query_scalar!(
            r#"SELECT id FROM app.update_decisions
               WHERE tenant_id = $1 AND update_key = $2 AND level = $3 AND site_id IS NOT DISTINCT FROM $4
                 AND ring IS NOT DISTINCT FROM $5 AND tag_id IS NOT DISTINCT FROM $6
                 AND device_id IS NOT DISTINCT FROM $7"#,
            self.tenant,
            key,
            at.level,
            at.site,
            at.ring,
            at.tag,
            at.device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let replaced = if let Some(found) = found {
            self.end_update_decision(found, new.in_its_place()).await?
        } else {
            let count = sqlx::query_scalar!(
                r#"SELECT count(*) AS "count!" FROM app.update_decisions WHERE tenant_id = $1"#,
                self.tenant,
            )
            .fetch_one(&mut *self.tx)
            .await?;
            if count >= i64::from(most) {
                return Ok(SetDecision::LimitReached);
            }
            None
        };
        let replaced = replaced.map(|ended| ended.decision);
        let version = next_version(replaced.as_ref())?;
        let (through_revision, released_through_ms) = limits(new.decision)?;
        sqlx::query!(
            r#"INSERT INTO app.update_decisions
                   (id, tenant_id, level, site_id, ring, tag_id, device_id, update_key, decision, through_revision,
                    released_through_ms, locked, reason, version, decided_by, decided_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
                       'epoch'::timestamptz + $16::bigint * interval '1 millisecond')"#,
            convert::uuid(new.id)?,
            self.tenant,
            at.level,
            at.site,
            at.ring,
            at.tag,
            at.device,
            key,
            new.decision.as_str(),
            through_revision,
            released_through_ms,
            new.locked,
            new.reason,
            convert::ms(version)?,
            convert::uuid(new.by)?,
            convert::ms(new.now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(SetDecision::Set { version, replaced: replaced.map(Box::new) })
    }

    /// Withdraws a decision for `reason`, 1 to 500 characters, and answers what it was. `None` if this tenant has none in
    /// force with that identifier.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant's row is not held exclusively, or a database error.
    pub async fn withdraw_update_decision(
        &mut self,
        id: &Id,
        reason: &str,
        by: &Id,
        now_ms: u64,
    ) -> Result<Option<TargetedDecision>, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::UpdateDecision, ONE, Hold::Exclusive)?;
        let ending = Ending { how: DecisionEnd::Withdrawn, by, now_ms, reason: Some(reason) };
        self.end_update_decision(convert::uuid(id)?, ending).await
    }

    /// Ends every decision at a tag that is about to be deleted, and answers how many there were (`WU-124`).
    pub(crate) async fn end_update_decisions_at_tag(&mut self, tag: Uuid, by: &Id, now_ms: u64) -> Result<u64, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take(Place::UpdateDecision, ONE, Hold::Exclusive)?;
        let ids = sqlx::query_scalar!(
            "SELECT id FROM app.update_decisions WHERE tenant_id = $1 AND tag_id = $2 ORDER BY id",
            self.tenant,
            tag,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let ending = Ending { how: DecisionEnd::TargetDeleted, by, now_ms, reason: None };
        let mut ended = 0;
        for id in ids {
            let found = self.end_update_decision(id, ending).await?;
            ended += u64::from(found.is_some());
        }
        Ok(ended)
    }

    /// Moves one decision to the history. The tenant's row is held exclusively, so nobody else can want the row.
    async fn end_update_decision(&mut self, id: Uuid, ending: Ending<'_>) -> Result<Option<TargetedDecision>, Error> {
        let row = sqlx::query!(
            r#"DELETE FROM app.update_decisions
               WHERE tenant_id = $1 AND id = $2
               RETURNING id, level, site_id, ring, tag_id, device_id, update_key, decision, through_revision,
                         released_through_ms, locked, reason, version, decided_by,
                         round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!""#,
            self.tenant,
            id,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let target = parse_policy_target(&row.level, row.site_id, row.ring.as_deref(), row.tag_id, row.device_id)?;
        let decision = DecisionRow {
            id: row.id,
            update_key: row.update_key,
            decision: row.decision,
            through_revision: row.through_revision,
            released_through_ms: row.released_through_ms,
            locked: row.locked,
            reason: row.reason,
            version: row.version,
            decided_by: row.decided_by,
            decided_ms: row.decided_ms,
        }
        .read()?;
        let (through_revision, released_through_ms) = limits(decision.decision)?;
        sqlx::query!(
            r#"INSERT INTO app.update_decision_history
                   (id, tenant_id, level, target, update_key, decision, through_revision, released_through_ms, locked,
                    reason, version, decided_by, decided_at, ended, ended_by, ended_at, ended_reason)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                       'epoch'::timestamptz + $13::bigint * interval '1 millisecond', $14, $15,
                       'epoch'::timestamptz + $16::bigint * interval '1 millisecond', $17)"#,
            id,
            self.tenant,
            row.level,
            TargetColumns::of(&target)?.text(),
            decision.key.to_string(),
            decision.decision.as_str(),
            through_revision,
            released_through_ms,
            decision.locked,
            decision.reason,
            convert::ms(decision.version)?,
            convert::uuid(&decision.decided_by)?,
            convert::ms(decision.decided_ms)?,
            ending.how.as_str(),
            convert::uuid(ending.by)?,
            convert::ms(ending.now_ms)?,
            ending.reason,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(Some(TargetedDecision { target, decision }))
    }

    /// The decisions of this tenant that ended, the last one first.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn ended_update_decisions(
        &mut self,
        after: PageAfter<'_>,
        limit: u32,
    ) -> Result<Vec<EndedDecision>, Error> {
        let (after_ms, after_id) = page_after(after)?;
        let rows = sqlx::query!(
            r#"SELECT id, level, target, update_key, decision, through_revision, released_through_ms, locked, reason,
                      version, decided_by, ended, ended_by, ended_reason,
                      round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!",
                      round(extract(epoch FROM ended_at) * 1000)::bigint AS "ended_ms!"
               FROM app.update_decision_history
               WHERE tenant_id = $1
                 AND ($2::bigint IS NULL
                      OR (ended_at, id) < ('epoch'::timestamptz + $2::bigint * interval '1 millisecond', $3::uuid))
               ORDER BY ended_at DESC, id DESC
               LIMIT $4"#,
            self.tenant,
            after_ms,
            after_id,
            i64::from(limit),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let decision = DecisionRow {
                    id: row.id,
                    update_key: row.update_key,
                    decision: row.decision,
                    through_revision: row.through_revision,
                    released_through_ms: row.released_through_ms,
                    locked: row.locked,
                    reason: row.reason,
                    version: row.version,
                    decided_by: row.decided_by,
                    decided_ms: row.decided_ms,
                };
                Ok(EndedDecision {
                    level: Some(row.level),
                    target: row.target,
                    decision: decision.read()?,
                    ended: DecisionEnd::parse(&row.ended)?,
                    ended_by: convert::id(row.ended_by),
                    ended_ms: convert::unsigned(row.ended_ms)?,
                    ended_reason: row.ended_reason,
                })
            })
            .collect()
    }

    /// Records an exception (`WU-128`). `false` if the tenant has `most` of them already, and then nothing is written. The
    /// caller holds the tenant's row exclusively, and has seen that the target exists in this tenant.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn record_update_exception(&mut self, exception: &UpdateException, most: u32) -> Result<bool, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.check_before_heads()?;
        let made = sqlx::query!(
            r#"INSERT INTO app.update_exceptions
                   (id, tenant_id, level, target, update_key, reason, recorded_by, recorded_at, closes_missing)
               SELECT $1, $2, $3, $4, $5, $6, $7, 'epoch'::timestamptz + $8::bigint * interval '1 millisecond', $9
               WHERE (SELECT count(*) FROM app.update_exceptions WHERE tenant_id = $2) < $10"#,
            convert::uuid(&exception.id)?,
            self.tenant,
            exception.level,
            exception.target.as_ref().map(Id::as_str),
            exception.key.to_string(),
            exception.reason,
            convert::uuid(&exception.recorded_by)?,
            convert::ms(exception.recorded_ms)?,
            exception.closes_missing,
            i64::from(most),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(made.rows_affected() == 1)
    }

    /// Records a closing exception (`WU-112` item 3, `MT-291`) and transitions every matching non-offered
    /// `state = 'missing'` row in `app.device_patch_evidence` within scope (`tenant`, `site`, or `device`,
    /// including revoked and agent-removed devices) to `state = 'closed_by_operator'`.
    ///
    /// Acquires `Place::Device` Exclusive (batch in ascending UUID order) before `Place::DevicePatch` Exclusive
    /// (batch) under the caller's exclusive `Place::Tenant` lock (`MT-95`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`] for an unsupported scope level, or a database error.
    pub async fn record_closing_update_exception(
        &mut self,
        exception: &UpdateException,
        most: u32,
    ) -> Result<RecordClosingException, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        if !exception.closes_missing {
            return Err(invalid("record_closing_update_exception requires closes_missing = true"));
        }
        let target_uuid = exception.target.as_ref().map(convert::uuid).transpose()?;
        let (key_update_id, key_kb_number): (Option<Uuid>, Option<i64>) = match &exception.key {
            UpdateKey::Update(id) => (Some(convert::uuid(id)?), None),
            UpdateKey::Kb(kb) => (None, Some(i64::from(*kb))),
        };
        if !matches!(exception.level.as_str(), "tenant" | "site" | "device") {
            return Err(invalid("an exception level must be tenant, site or device"));
        }

        // Identify all devices in scope (active, revoked, and agent-removed alike) that hold a matching
        // non-offered missing evidence row, then lock ALL devices at Place::Device (11) in ascending order
        // before Place::DevicePatch (13) (`MT-95`, `MT-291`).
        let candidate_devices: Vec<Uuid> = sqlx::query_scalar!(
            r#"SELECT DISTINCT e.device_id
               FROM app.device_patch_evidence AS e
               JOIN app.devices AS d ON d.tenant_id = e.tenant_id AND d.id = e.device_id
               WHERE e.tenant_id = $1
                 AND e.state = 'missing'
                 AND e.currently_offered = false
                 AND (
                     ($2::text = 'tenant')
                     OR ($2::text = 'site' AND d.site_id = $3)
                     OR ($2::text = 'device' AND d.id = $3)
                 )
                 AND (
                     ($4::uuid IS NOT NULL AND e.update_id = $4)
                     OR ($5::bigint IS NOT NULL AND $5 = ANY(e.kb_numbers))
                 )
               ORDER BY e.device_id ASC"#,
            self.tenant,
            exception.level,
            target_uuid,
            key_update_id,
            key_kb_number,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        if candidate_devices.is_empty() {
            return Ok(RecordClosingException::NothingToClose);
        }

        // Place 11: lock every candidate device in ascending UUID order.
        self.held.take_batch(Place::Device, Hold::Exclusive)?;
        let locked_devices: Vec<Uuid> = sqlx::query_scalar!(
            "SELECT id
             FROM app.devices
             WHERE tenant_id = $1 AND id = ANY($2)
             ORDER BY id ASC
             FOR NO KEY UPDATE",
            self.tenant,
            &candidate_devices,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        // Place 13: lock all matching non-offered missing evidence rows across those devices.
        self.held.take_batch(Place::DevicePatch, Hold::Exclusive)?;
        let matching_ids: Vec<Uuid> = sqlx::query_scalar!(
            "SELECT id
             FROM app.device_patch_evidence
             WHERE tenant_id = $1
               AND device_id = ANY($2)
               AND state = 'missing'
               AND currently_offered = false
               AND (
                   ($3::uuid IS NOT NULL AND update_id = $3)
                   OR ($4::bigint IS NOT NULL AND $4 = ANY(kb_numbers))
               )
             ORDER BY device_id ASC, id ASC
             FOR NO KEY UPDATE",
            self.tenant,
            &locked_devices,
            key_update_id,
            key_kb_number,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        if matching_ids.is_empty() {
            return Ok(RecordClosingException::NothingToClose);
        }

        let exception_uuid = convert::uuid(&exception.id)?;
        let now = convert::ms(exception.recorded_ms)?;
        let made = sqlx::query!(
            r#"INSERT INTO app.update_exceptions
                   (id, tenant_id, level, target, update_key, reason, recorded_by, recorded_at, closes_missing)
               SELECT $1, $2, $3, $4, $5, $6, $7, 'epoch'::timestamptz + $8::bigint * interval '1 millisecond', true
               WHERE (SELECT count(*) FROM app.update_exceptions WHERE tenant_id = $2) < $9"#,
            exception_uuid,
            self.tenant,
            exception.level,
            exception.target.as_ref().map(Id::as_str),
            exception.key.to_string(),
            exception.reason,
            convert::uuid(&exception.recorded_by)?,
            now,
            i64::from(most),
        )
        .execute(&mut *self.tx)
        .await?;
        if made.rows_affected() != 1 {
            return Ok(RecordClosingException::LimitReached);
        }

        let updated = sqlx::query!(
            "UPDATE app.device_patch_evidence
             SET state = 'closed_by_operator',
                 closed_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                 closed_exception_id = $4,
                 updated_at = greatest(
                     updated_at,
                     'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 )
             WHERE tenant_id = $1 AND id = ANY($2) AND state = 'missing' AND currently_offered = false",
            self.tenant,
            &matching_ids,
            now,
            exception_uuid,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(RecordClosingException::Closed { closed_count: updated.rows_affected() })
    }

    /// The exceptions of this tenant, the last one first.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn update_exceptions(&mut self, after: PageAfter<'_>, limit: u32) -> Result<Vec<UpdateException>, Error> {
        let (after_ms, after_id) = page_after(after)?;
        let rows = sqlx::query!(
            r#"SELECT id, level, target, update_key, reason, recorded_by, closes_missing,
                      round(extract(epoch FROM recorded_at) * 1000)::bigint AS "recorded_ms!"
               FROM app.update_exceptions
               WHERE tenant_id = $1
                 AND ($2::bigint IS NULL
                      OR (recorded_at, id) < ('epoch'::timestamptz + $2::bigint * interval '1 millisecond', $3::uuid))
               ORDER BY recorded_at DESC, id DESC
               LIMIT $4"#,
            self.tenant,
            after_ms,
            after_id,
            i64::from(limit),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let target = row.target.map(|text| Id::parse(&text)).transpose();
                Ok(UpdateException {
                    id: convert::id(row.id),
                    level: row.level,
                    target: target.map_err(|_| invalid("a stored target of an exception is not an identifier"))?,
                    key: read_key(&row.update_key)?,
                    reason: row.reason,
                    recorded_by: convert::id(row.recorded_by),
                    recorded_ms: convert::unsigned(row.recorded_ms)?,
                    closes_missing: row.closes_missing,
                })
            })
            .collect()
    }
}

impl PlatformTx {
    /// Every decision at the `global` level that is in force, by identifier.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn global_update_decisions(&mut self) -> Result<Vec<StoredDecision>, Error> {
        let rows = sqlx::query_as!(
            DecisionRow,
            r#"SELECT id, update_key, decision, through_revision, released_through_ms, locked, reason, version,
                      decided_by, round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!"
               FROM app.global_update_decisions
               ORDER BY id"#,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(DecisionRow::read).collect()
    }

    /// Puts a decision into force at the `global` level, as [`TenantTx::set_update_decision`] does in a tenant. It raises
    /// the platform's global version, which makes the sweep compile every device again (`WU-113`), and answers the new one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the platform's one row is not held exclusively, or a database error.
    pub async fn set_global_update_decision(
        &mut self,
        new: &NewDecision<'_>,
        most: u32,
    ) -> Result<(SetDecision, u64), Error> {
        self.held.require_exclusive(Place::PlatformState, ONE)?;
        self.held.take(Place::GlobalUpdateDecision, ONE, Hold::Exclusive)?;
        let key = new.key.to_string();
        let found = sqlx::query_scalar!("SELECT id FROM app.global_update_decisions WHERE update_key = $1", key)
            .fetch_optional(&mut *self.tx)
            .await?;
        let replaced = if let Some(found) = found {
            self.end_global_update_decision(found, new.in_its_place()).await?
        } else {
            let count = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.global_update_decisions"#)
                .fetch_one(&mut *self.tx)
                .await?;
            if count >= i64::from(most) {
                return Ok((SetDecision::LimitReached, self.global_version().await?));
            }
            None
        };
        let version = next_version(replaced.as_ref())?;
        let (through_revision, released_through_ms) = limits(new.decision)?;
        sqlx::query!(
            r#"INSERT INTO app.global_update_decisions
                   (id, update_key, decision, through_revision, released_through_ms, locked, reason, version, decided_by,
                    decided_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                       'epoch'::timestamptz + $10::bigint * interval '1 millisecond')"#,
            convert::uuid(new.id)?,
            key,
            new.decision.as_str(),
            through_revision,
            released_through_ms,
            new.locked,
            new.reason,
            convert::ms(version)?,
            convert::uuid(new.by)?,
            convert::ms(new.now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok((SetDecision::Set { version, replaced: replaced.map(Box::new) }, self.raise_global_version().await?))
    }

    /// Withdraws a decision of the `global` level, raises the platform's global version, and answers both. `None` if there
    /// is none in force with that identifier.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the platform's one row is not held exclusively, or a database error.
    pub async fn withdraw_global_update_decision(
        &mut self,
        id: &Id,
        reason: &str,
        by: &Id,
        now_ms: u64,
    ) -> Result<Option<(StoredDecision, u64)>, Error> {
        self.held.require_exclusive(Place::PlatformState, ONE)?;
        self.held.take(Place::GlobalUpdateDecision, ONE, Hold::Exclusive)?;
        let ending = Ending { how: DecisionEnd::Withdrawn, by, now_ms, reason: Some(reason) };
        let ended = self.end_global_update_decision(convert::uuid(id)?, ending).await?;
        let Some(ended) = ended else { return Ok(None) };
        Ok(Some((ended, self.raise_global_version().await?)))
    }

    async fn end_global_update_decision(
        &mut self,
        id: Uuid,
        ending: Ending<'_>,
    ) -> Result<Option<StoredDecision>, Error> {
        let row = sqlx::query_as!(
            DecisionRow,
            r#"DELETE FROM app.global_update_decisions
               WHERE id = $1
               RETURNING id, update_key, decision, through_revision, released_through_ms, locked, reason, version,
                         decided_by, round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!""#,
            id,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(decision) = row.map(DecisionRow::read).transpose()? else { return Ok(None) };
        let (through_revision, released_through_ms) = limits(decision.decision)?;
        sqlx::query!(
            r#"INSERT INTO app.global_update_decision_history
                   (id, update_key, decision, through_revision, released_through_ms, locked, reason, version, decided_by,
                    decided_at, ended, ended_by, ended_at, ended_reason)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9,
                       'epoch'::timestamptz + $10::bigint * interval '1 millisecond', $11, $12,
                       'epoch'::timestamptz + $13::bigint * interval '1 millisecond', $14)"#,
            id,
            decision.key.to_string(),
            decision.decision.as_str(),
            through_revision,
            released_through_ms,
            decision.locked,
            decision.reason,
            convert::ms(decision.version)?,
            convert::uuid(&decision.decided_by)?,
            convert::ms(decision.decided_ms)?,
            ending.how.as_str(),
            convert::uuid(ending.by)?,
            convert::ms(ending.now_ms)?,
            ending.reason,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(Some(decision))
    }

    /// The decisions of the `global` level that ended, the last one first.
    ///
    /// # Errors
    ///
    /// A database error, or [`ErrorKind::Invalid`] for a stored value that is not one.
    pub async fn ended_global_update_decisions(
        &mut self,
        after: PageAfter<'_>,
        limit: u32,
    ) -> Result<Vec<EndedDecision>, Error> {
        let (after_ms, after_id) = page_after(after)?;
        let rows = sqlx::query!(
            r#"SELECT id, update_key, decision, through_revision, released_through_ms, locked, reason, version, decided_by,
                      ended, ended_by, ended_reason, round(extract(epoch FROM decided_at) * 1000)::bigint AS "decided_ms!",
                      round(extract(epoch FROM ended_at) * 1000)::bigint AS "ended_ms!"
               FROM app.global_update_decision_history
               WHERE $1::bigint IS NULL
                  OR (ended_at, id) < ('epoch'::timestamptz + $1::bigint * interval '1 millisecond', $2::uuid)
               ORDER BY ended_at DESC, id DESC
               LIMIT $3"#,
            after_ms,
            after_id,
            i64::from(limit),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let decision = DecisionRow {
                    id: row.id,
                    update_key: row.update_key,
                    decision: row.decision,
                    through_revision: row.through_revision,
                    released_through_ms: row.released_through_ms,
                    locked: row.locked,
                    reason: row.reason,
                    version: row.version,
                    decided_by: row.decided_by,
                    decided_ms: row.decided_ms,
                };
                Ok(EndedDecision {
                    level: None,
                    target: None,
                    decision: decision.read()?,
                    ended: DecisionEnd::parse(&row.ended)?,
                    ended_by: convert::id(row.ended_by),
                    ended_ms: convert::unsigned(row.ended_ms)?,
                    ended_reason: row.ended_reason,
                })
            })
            .collect()
    }

    pub(crate) async fn global_version(&mut self) -> Result<u64, Error> {
        let version = sqlx::query_scalar!("SELECT global_policy_version FROM app.platform_state WHERE singleton")
            .fetch_one(&mut *self.tx)
            .await?;
        convert::unsigned(version)
    }

    /// Raises the version that every change at the `global` level raises (`MT-86`). The platform's one row is held.
    async fn raise_global_version(&mut self) -> Result<u64, Error> {
        let version = sqlx::query_scalar!(
            "UPDATE app.platform_state
             SET global_policy_version = global_policy_version + 1
             WHERE singleton
             RETURNING global_policy_version",
        )
        .fetch_one(&mut *self.tx)
        .await?;
        convert::unsigned(version)
    }
}
