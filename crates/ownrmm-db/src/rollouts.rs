//! The rollouts of the agent's releases and their targets (`docs/spec/multi-tenancy.md`, `MT-190` to `MT-193`;
//! `docs/spec/self-update.md`, `UP-32` to `UP-41`). What happens to a target is decided in `rollout.rs`; here it is read and
//! written, each time under the locks of `MT-192`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::UpdateStatus;
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::json::{self, Value};
use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::audit::AuditRecord;
use crate::authority::{self, ConnectionRollbackGuard, Held, Hold, ONE, Place};
use crate::convert;
use crate::db::Db;
use crate::error::{Error, ErrorKind};
use crate::platform::PlatformTx;
use crate::policy::{parse_ring, ring_str};
use crate::rollout::{Answer, Moment, PassedOver, Pc, RolloutProgram, RolloutTimes, Step, Target, TargetState};
use crate::scope::{SuperAdminView, TenantTx};
use crate::updates::{UpdateNews, numbers, read_version};
use crate::withdrawal::set_tenant;

/// Rows on one page of the rollouts, or of the PCs of one (`MT-193`).
pub const ROLLOUTS_PAGE: u32 = 100;
/// The most PCs that one request sets aside (`MT-193`).
pub const ROLLOUT_ASIDE_MAX: usize = 100;

/// How long a start waits for the rows of all tenants together, and then for each statement up to its end (`MT-192`, item 2).
/// It holds the tenants that it already has meanwhile, and with them every PC of theirs that has something to say. So it is
/// well under the 10 seconds for which a request waits for a connection to the database.
pub const ROLLOUT_START_WAIT: Duration = Duration::from_secs(3);

const RINGS: [DeviceRing; 3] = [DeviceRing::Canary, DeviceRing::Standard, DeviceRing::Critical];

fn invalid(what: &'static str) -> Error {
    Error::new(ErrorKind::Invalid, what)
}

/// The state of a rollout (`UP-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutState {
    /// It offers the version.
    Running,
    /// A person holds it.
    Paused,
    /// Every target has passed, or needs nothing more.
    Finished,
    /// A person ended it.
    Ended,
}

impl RolloutState {
    /// Its stored name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Finished => "finished",
            Self::Ended => "ended",
        }
    }

    fn parse(text: &str) -> Result<Self, Error> {
        [Self::Running, Self::Paused, Self::Finished, Self::Ended]
            .into_iter()
            .find(|state| state.as_str() == text)
            .ok_or_else(|| invalid("a stored state of a rollout is unknown"))
    }

    /// Whether it can still go on.
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Running | Self::Paused)
    }
}

/// A rollout as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollout {
    /// Its identifier.
    pub id: Id,
    /// The version.
    pub version: Version,
    /// Its program for each target triple.
    pub programs: BTreeMap<String, RolloutProgram>,
    /// Its state.
    pub state: RolloutState,
    /// How long a PC has to be seen on the version before it has passed (`UP-33`).
    pub waiting_ms: u64,
    /// Why it was started.
    pub reason: String,
    /// Who started it.
    pub started_by: Id,
    /// When.
    pub started_ms: u64,
    /// When the ring `standard` opened.
    pub standard_opened_ms: Option<u64>,
    /// When the ring `critical` opened.
    pub critical_opened_ms: Option<u64>,
    /// Who changed its state last, unless the server did or nobody.
    pub changed_by: Option<Id>,
    /// When that was, or when it started.
    pub changed_ms: u64,
}

impl Rollout {
    /// Whether a ring is open.
    #[must_use]
    pub const fn is_ring_open(&self, ring: DeviceRing) -> bool {
        match ring {
            DeviceRing::Canary => true,
            DeviceRing::Standard => self.standard_opened_ms.is_some(),
            DeviceRing::Critical => self.critical_opened_ms.is_some(),
        }
    }

    /// The ring that opens next, if one is left.
    #[must_use]
    pub const fn next_ring(&self) -> Option<DeviceRing> {
        match (self.standard_opened_ms, self.critical_opened_ms) {
            (None, _) => Some(DeviceRing::Standard),
            (Some(_), None) => Some(DeviceRing::Critical),
            (Some(_), Some(_)) => None,
        }
    }
}

struct RolloutRow {
    id: Uuid,
    version: Vec<i32>,
    programs: String,
    state: String,
    waiting_ms: i64,
    reason: String,
    started_by: Uuid,
    started_ms: i64,
    standard_opened_ms: Option<i64>,
    critical_opened_ms: Option<i64>,
    changed_by: Option<Uuid>,
    changed_ms: i64,
}

impl RolloutRow {
    fn read(self) -> Result<Rollout, Error> {
        Ok(Rollout {
            id: convert::id(self.id),
            version: read_version(&self.version)?,
            programs: read_programs(&self.programs)?,
            state: RolloutState::parse(&self.state)?,
            waiting_ms: convert::unsigned(self.waiting_ms)?,
            reason: self.reason,
            started_by: convert::id(self.started_by),
            started_ms: convert::unsigned(self.started_ms)?,
            standard_opened_ms: self.standard_opened_ms.map(convert::unsigned).transpose()?,
            critical_opened_ms: self.critical_opened_ms.map(convert::unsigned).transpose()?,
            changed_by: self.changed_by.map(convert::id),
            changed_ms: convert::unsigned(self.changed_ms)?,
        })
    }
}

macro_rules! rollouts {
    ($rest:literal $(, $value:expr)* $(,)?) => {
        sqlx::query_as!(
            RolloutRow,
            r#"SELECT id, version, programs::text AS "programs!", state, waiting_ms, reason, started_by, changed_by,
                      round(extract(epoch FROM started_at) * 1000)::bigint AS "started_ms!",
                      round(extract(epoch FROM standard_opened_at) * 1000)::bigint AS standard_opened_ms,
                      round(extract(epoch FROM critical_opened_at) * 1000)::bigint AS critical_opened_ms,
                      round(extract(epoch FROM changed_at) * 1000)::bigint AS "changed_ms!"
               FROM app.agent_rollouts "# + $rest
            $(, $value)*
        )
    };
}

fn read_programs(text: &str) -> Result<BTreeMap<String, RolloutProgram>, Error> {
    let bad = || invalid("the stored programs of a rollout are not in their form");
    let Value::Object(programs) = json::parse(text.as_bytes(), 16 * 1024).map_err(|_| bad())? else {
        return Err(bad());
    };
    let read = |(target, program)| {
        let Value::Object(program) = program else { return Err(bad()) };
        let member = |name: &str| match program.get(name) {
            Some(Value::Str(text)) => Ok(text.as_str()),
            _ => Err(bad()),
        };
        let program = RolloutProgram {
            sha256: Sha256Hex::parse(member("sha256")?).map_err(|_| bad())?,
            min_version: Version::parse(member("min_version")?).map_err(|_| bad())?,
        };
        Ok((target, program))
    };
    programs.into_iter().map(read).collect()
}

fn write_programs(programs: &BTreeMap<String, RolloutProgram>) -> Result<String, Error> {
    let written = programs.iter().map(|(target, program)| {
        let members = [
            ("min_version".to_owned(), Value::Str(program.min_version.to_string())),
            ("sha256".to_owned(), Value::Str(program.sha256.to_string())),
        ];
        (target.clone(), Value::Object(BTreeMap::from(members)))
    });
    String::from_utf8(json::to_canonical(&Value::Object(written.collect())))
        .map_err(|_| invalid("the programs of a rollout are not UTF-8"))
}

/// Where a target is kept in the database.
struct TargetRow {
    ring: String,
    state: String,
    reason: Option<String>,
    offers: i16,
    offered_ms: Option<i64>,
    asked_ms: Option<i64>,
    answer: Option<String>,
    installed_ms: Option<i64>,
    aside_for: Option<String>,
    aside_cause: Option<String>,
}

fn read_state(text: &str) -> Result<TargetState, Error> {
    TargetState::parse(text).ok_or_else(|| invalid("a stored state of a target is unknown"))
}

impl TargetRow {
    fn read(self) -> Result<(DeviceRing, Target), Error> {
        let answer = |text: String| Answer::parse(&text).ok_or_else(|| invalid("a stored answer is unknown"));
        let aside = |text: String| Ok::<_, Error>((read_state(&text)?, self.aside_cause));
        let target = Target {
            state: read_state(&self.state)?,
            reason: self.reason,
            offers: u8::try_from(self.offers).map_err(|_| invalid("a stored number of offers is out of range"))?,
            offered_at_ms: self.offered_ms.map(convert::unsigned).transpose()?,
            asked_at_ms: self.asked_ms.map(convert::unsigned).transpose()?,
            answer: self.answer.map(answer).transpose()?,
            installed_at_ms: self.installed_ms.map(convert::unsigned).transpose()?,
            aside_for: self.aside_for.map(aside).transpose()?,
        };
        Ok((parse_ring(&self.ring)?, target))
    }
}

/// Reads one target in its tenant, locked with `$mode`.
macro_rules! target {
    ($connection:expr, $tenant:expr, $rollout:expr, $device:expr, $mode:literal) => {
        sqlx::query_as!(
            TargetRow,
            r#"SELECT ring, state, reason, offers, answer, aside_for, aside_cause,
                      round(extract(epoch FROM offered_at) * 1000)::bigint AS offered_ms,
                      round(extract(epoch FROM asked_at) * 1000)::bigint AS asked_ms,
                      round(extract(epoch FROM installed_at) * 1000)::bigint AS installed_ms
               FROM app.agent_rollout_targets
               WHERE tenant_id = $1 AND rollout_id = $2 AND device_id = $3 "#
                + $mode,
            $tenant,
            $rollout,
            $device,
        )
        .fetch_optional($connection)
        .await?
        .map(TargetRow::read)
        .transpose()?
    };
}

async fn write_target(
    connection: &mut PgConnection,
    tenant: Uuid,
    rollout: Uuid,
    device: Uuid,
    target: &Target,
) -> Result<(), Error> {
    let ms = |at: Option<u64>| at.map(convert::ms).transpose();
    sqlx::query!(
        "UPDATE app.agent_rollout_targets
         SET was_target = was_target OR (state = 'passed_over' AND reason IS NOT DISTINCT FROM 'by_hand' AND $4 = 'waiting'),
             state = $4, reason = $5, offers = $6, answer = $7,
             offered_at = 'epoch'::timestamptz + $8::bigint * interval '1 millisecond',
             asked_at = 'epoch'::timestamptz + $9::bigint * interval '1 millisecond',
             installed_at = 'epoch'::timestamptz + $10::bigint * interval '1 millisecond',
             aside_for = CASE WHEN $11 THEN aside_for END, aside_cause = $12,
             aside_by = CASE WHEN $11 THEN aside_by END, aside_at = CASE WHEN $11 THEN aside_at END,
             aside_reason = CASE WHEN $11 THEN aside_reason END
         WHERE tenant_id = $1 AND rollout_id = $2 AND device_id = $3",
        tenant,
        rollout,
        device,
        target.state.as_str(),
        target.reason,
        i16::from(target.offers),
        target.answer.map(Answer::as_str),
        ms(target.offered_at_ms)?,
        ms(target.asked_at_ms)?,
        ms(target.installed_at_ms)?,
        target.aside_for.is_some(),
        target.aside_for.as_ref().and_then(|(_, cause)| cause.as_deref()),
    )
    .execute(connection)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------- what the rings look like

/// Some targets of a ring that are alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tallied {
    /// The ring.
    pub ring: DeviceRing,
    /// Their state, or that they were passed over.
    pub state: TargetState,
    /// Whether they are set aside (`UP-35`).
    pub is_set_aside: bool,
    /// Whether they have passed (`UP-33`).
    pub has_passed: bool,
    /// Whether no offer can come to them any more.
    pub is_final: bool,
    /// How many.
    pub pcs: u64,
}

impl Tallied {
    /// Whether they hold the next ring up.
    #[must_use]
    pub const fn blocks(&self) -> bool {
        !matches!(self.state, TargetState::PassedOver) && !self.has_passed && !self.is_set_aside
    }
}

/// The numbers of a rollout, over every tenant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tally(pub Vec<Tallied>, bool);

impl Tally {
    /// Whether an individual rollback or a stop on this version forbids offers (`UP-36`).
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.1
            || self.0.iter().any(|some| {
                matches!(some.state, TargetState::RolledBack | TargetState::WentBack)
                    && !some.is_set_aside
                    && some.pcs > 0
            })
    }

    /// Whether the ring `next` may open (`UP-33`).
    #[must_use]
    pub fn may_open(&self, next: DeviceRing) -> bool {
        let has_proof = self.0.iter().any(|some| some.ring == DeviceRing::Canary && some.has_passed && some.pcs > 0);
        !self.1
            && has_proof
            && !self.0.iter().any(|some| place_of(some.ring) < place_of(next) && some.blocks() && some.pcs > 0)
    }

    /// Whether nothing is left to do once every ring is open (`UP-40`, item 3).
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.0.iter().all(|some| !some.blocks() && (some.has_passed || some.is_final))
    }
}

/// The order of the rings.
const fn place_of(ring: DeviceRing) -> u8 {
    match ring {
        DeviceRing::Canary => 0,
        DeviceRing::Standard => 1,
        DeviceRing::Critical => 2,
    }
}

// The stop is independent of the rows that still count. Keep both in one snapshot (MT-192).
struct TallyRow {
    stopped: bool,
    ring: Option<String>,
    state: Option<String>,
    set_aside: Option<bool>,
    passed: Option<bool>,
    is_final: Option<bool>,
    pcs: Option<i64>,
}

fn read_tally(rows: Vec<TallyRow>) -> Result<Tally, Error> {
    let stopped = rows.first().ok_or_else(|| invalid("missing rollout stop"))?.stopped;
    let mut cells = Vec::with_capacity(rows.len());
    for row in rows {
        // The left join emits a single empty row when there are no groups.
        let Some(pcs) = row.pcs else { continue };
        let missing = || invalid("incomplete rollout tally");
        cells.push(Tallied {
            ring: parse_ring(&row.ring.ok_or_else(missing)?)?,
            state: read_state(&row.state.ok_or_else(missing)?)?,
            is_set_aside: row.set_aside.ok_or_else(missing)?,
            has_passed: row.passed.ok_or_else(missing)?,
            is_final: row.is_final.ok_or_else(missing)?,
            pcs: convert::unsigned(pcs)?,
        });
    }
    Ok(Tally(cells, stopped))
}

async fn tally(
    connection: &mut PgConnection,
    rollout: Uuid,
    times: &RolloutTimes,
    now_ms: u64,
) -> Result<Tally, Error> {
    let rows = sqlx::query_as!(
        TallyRow,
        r#"SELECT stopped AS "stopped!", ring AS "ring?", state AS "state?", set_aside AS "set_aside?",
                  passed AS "passed?", is_final AS "is_final?", pcs AS "pcs?"
           FROM app.x_agent_rollout_connection_stop($1) AS hold(stopped)
           LEFT JOIN app.x_agent_rollout_tally($1, $2, $3, $4) ON true"#,
        rollout,
        convert::ms(now_ms)?,
        convert::ms(times.fresh_ms)?,
        convert::ms(times.offer_life_ms)?,
    )
    .fetch_all(connection)
    .await?;
    read_tally(rows)
}

/// The rollout that is open, if there is one.
///
/// # Errors
///
/// A database error, or [`ErrorKind::Invalid`] for a stored value that this version does not know.
pub async fn open_rollout(db: &Db) -> Result<Option<Rollout>, Error> {
    rollouts!("WHERE state IN ('running', 'paused')").fetch_optional(&db.pool).await?.map(RolloutRow::read).transpose()
}

/// The numbers of a rollout, for the worker (`MT-192`, item 4).
///
/// # Errors
///
/// As [`open_rollout`].
pub async fn rollout_tally(db: &Db, rollout: &Id, times: &RolloutTimes, now_ms: u64) -> Result<Tally, Error> {
    let mut connection = db.pool.acquire().await?;
    tally(&mut connection, convert::uuid(rollout)?, times, now_ms).await
}

/// How many PCs have an offer and no outcome, over all rollouts (`UP-29`).
///
/// # Errors
///
/// A database error.
pub async fn rollout_places(db: &Db, times: &RolloutTimes, now_ms: u64) -> Result<u64, Error> {
    let places = sqlx::query_scalar!(
        r#"SELECT app.x_agent_rollout_places($1, $2) AS "places!""#,
        convert::ms(now_ms)?,
        convert::ms(times.offer_life_ms)?,
    )
    .fetch_one(&db.pool)
    .await?;
    convert::unsigned(places)
}

// ------------------------------------------------------------------- starting one

/// A rollout to start.
#[derive(Debug, Clone, Copy)]
pub struct NewRollout<'a> {
    /// Its new identifier.
    pub id: &'a Id,
    /// The version.
    pub version: Version,
    /// Its program for each target triple, as the store has them.
    pub programs: &'a BTreeMap<String, RolloutProgram>,
    /// The waiting time of `UP-33`.
    pub waiting_ms: u64,
    /// Why.
    pub reason: &'a str,
    /// Who starts it.
    pub by: &'a Id,
    /// When.
    pub now_ms: u64,
}

/// How many PCs a rollout is for, by ring and state, and how many it passes over, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RolloutReach {
    /// The targets.
    pub targets: BTreeMap<(u8, TargetState), u64>,
    /// Those passed over.
    pub passed_over: BTreeMap<PassedOver, u64>,
    /// The PCs that would get the version. Only the look before a start names them (`UP-44`).
    pub waiting: BTreeSet<Id>,
}

impl RolloutReach {
    fn count(&mut self, ring: DeviceRing, stands: Result<TargetState, PassedOver>) {
        match stands {
            Ok(state) => *self.targets.entry((place_of(ring), state)).or_default() += 1,
            Err(why) => *self.passed_over.entry(why).or_default() += 1,
        }
    }

    /// How many targets a ring has in one state.
    #[must_use]
    pub fn of(&self, ring: DeviceRing, state: TargetState) -> u64 {
        self.targets.get(&(place_of(ring), state)).copied().unwrap_or(0)
    }

    /// Whether some PC can prove the version for the others (`UP-32`, item 5).
    #[must_use]
    pub fn has_canary(&self) -> bool {
        self.of(DeviceRing::Canary, TargetState::Waiting) + self.of(DeviceRing::Canary, TargetState::Installed) > 0
    }

    /// Every ring, in order.
    #[must_use]
    pub const fn rings() -> [DeviceRing; 3] {
        RINGS
    }
}

/// What became of a start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartedRollout {
    /// It runs, and is for these PCs.
    Started(RolloutReach),
    /// Another one is open.
    AnotherIsOpen,
    /// No PC of the ring `canary` could prove it. Nothing was written that a rollback does not take back.
    NoCanary,
}

struct PcRow {
    device_id: Uuid,
    ring: String,
    running: Option<String>,
    target: Option<String>,
    speaks: Option<bool>,
    barred: Option<Vec<i32>>,
    kept: Option<Vec<i32>>,
}

impl PcRow {
    fn read(self) -> Result<(Uuid, DeviceRing, Pc), Error> {
        let pc = Pc {
            // What an enrollment stored may be no version; then it is not known.
            running: self.running.and_then(|text| Version::parse(&text).ok()),
            target: self.target,
            speaks: self.speaks,
            barred: self.barred.as_deref().map(read_version).transpose()?,
            kept: self.kept.as_deref().map(read_version).transpose()?,
        };
        Ok((self.device_id, parse_ring(&self.ring)?, pc))
    }
}

/// The PCs of one tenant that have an agent. The connection is in that tenant's scope.
///
/// Only a `barred_version` matching `rollout_version` or an existing `app.agent_rollouts` row counts as a
/// rollout-stopping bar (`SR-014`, `Q-310`), preventing an unoffered forged future bar (e.g. `65535.65535.65535`)
/// from halting rollouts across tenants while preserving the device's own `Q-57` self-bar in `offer_release`.
async fn pcs_of(
    connection: &mut PgConnection,
    tenant: Uuid,
    rollout_version: Version,
) -> Result<Vec<(Uuid, DeviceRing, Pc)>, Error> {
    let version = numbers(rollout_version);
    let rows = sqlx::query_as!(
        PcRow,
        r#"SELECT d.id AS device_id, d.ring, d.agent_version AS running, d.agent_target AS target,
                d.agent_updates AS speaks,
                CASE
                    WHEN u.barred_version IS NULL THEN NULL
                    WHEN u.barred_version = $2
                      OR EXISTS (SELECT 1 FROM app.agent_rollouts AS ar WHERE ar.version = u.barred_version)
                        THEN u.barred_version
                    ELSE NULL
                END AS "barred?",
                CASE WHEN u.state = 'installed' AND u.reason = 'no_predecessor' THEN u.version END AS kept
         FROM app.devices AS d
         LEFT JOIN app.device_updates AS u ON u.tenant_id = d.tenant_id AND u.device_id = d.id
         WHERE d.tenant_id = $1 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
         ORDER BY d.id"#,
        tenant,
        &version,
    )
    .fetch_all(connection)
    .await?;
    rows.into_iter().map(PcRow::read).collect()
}

impl PlatformTx {
    /// How many PCs a rollout of `version` would be for, if it started now (`MT-193`). It writes nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Denied`] when `operator` is no active `super_admin`, or another database error.
    pub async fn rollout_reach(
        &mut self,
        operator: &Id,
        version: Version,
        programs: &BTreeMap<String, RolloutProgram>,
    ) -> Result<RolloutReach, Error> {
        let (tenants, _) = self.tenants_to_read(operator, usize::MAX).await?;
        let result = self.rollout_reach_tenants(&tenants, version, programs).await;
        match result {
            Ok(reach) => {
                set_tenant(&mut self.tx, None).await?;
                Ok(reach)
            }
            Err(err) => {
                let _ = set_tenant(&mut self.tx, None).await;
                Err(err)
            }
        }
    }

    async fn rollout_reach_tenants(
        &mut self,
        tenants: &[Id],
        version: Version,
        programs: &BTreeMap<String, RolloutProgram>,
    ) -> Result<RolloutReach, Error> {
        let mut reach = RolloutReach::default();
        for tenant in tenants {
            let tenant = convert::uuid(tenant)?;
            set_tenant(&mut self.tx, Some(tenant)).await?;
            for (device, ring, pc) in pcs_of(&mut self.tx, tenant, version).await? {
                let stands = pc.stands(version, programs);
                if stands == Ok(TargetState::Waiting) {
                    reach.waiting.insert(convert::id(device));
                }
                reach.count(ring, stands);
            }
        }
        Ok(reach)
    }

    /// Starts a rollout and writes down every PC (`UP-32`, `MT-192`, item 2). The caller holds the platform's one row.
    /// `new_id` gives an identifier for each row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Denied`] when the operator is no active `super_admin`,
    /// [`ErrorKind::Invalid`] when `new_id` gives none, [`ErrorKind::Unavailable`] when something is not to be had in
    /// [`ROLLOUT_START_WAIT`], which also holds for the rest of the transaction, or another database error.
    pub async fn start_rollout(
        &mut self,
        new: &NewRollout<'_>,
        times: &RolloutTimes,
        new_id: &mut (dyn FnMut() -> Option<Id> + Send),
    ) -> Result<StartedRollout, Error> {
        self.held.require_exclusive(Place::PlatformState, ONE)?;
        let rollout = convert::uuid(new.id)?;
        self.held.take(Place::AgentRollout, rollout, Hold::Exclusive)?;
        // The platform's one row orders two starts, so the index is never waited for.
        let is_open = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM app.agent_rollouts WHERE state IN ('running', 'paused')) AS "is_open!""#
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if is_open {
            return Ok(StartedRollout::AnotherIsOpen);
        }
        sqlx::query!(
            "INSERT INTO app.agent_rollouts
                 (id, version, programs, state, waiting_ms, reason, started_by, started_at, changed_at)
             VALUES ($1, $2, $3::text::jsonb, 'running', $4, $5, $6,
                     'epoch'::timestamptz + $7::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $7::bigint * interval '1 millisecond')",
            rollout,
            &numbers(new.version),
            write_programs(new.programs)?,
            convert::ms(new.waiting_ms)?,
            new.reason,
            convert::uuid(new.by)?,
            convert::ms(new.now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;

        let (tenants, _) = self.tenants_to_read(new.by, usize::MAX).await?;
        let mut tenants = tenants.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        tenants.sort_unstable();
        let locked = self.lock_tenants_to_start(tenants).await?;
        let result = self.start_rollout_targets(rollout, &locked, new, times, new_id).await;
        match result {
            Ok(reach) => {
                set_tenant(&mut self.tx, None).await?;
                Ok(if reach.has_canary() { StartedRollout::Started(reach) } else { StartedRollout::NoCanary })
            }
            Err(err) => {
                let _ = set_tenant(&mut self.tx, None).await;
                Err(err)
            }
        }
    }

    async fn start_rollout_targets(
        &mut self,
        rollout: Uuid,
        locked: &[Uuid],
        new: &NewRollout<'_>,
        times: &RolloutTimes,
        new_id: &mut (dyn FnMut() -> Option<Id> + Send),
    ) -> Result<RolloutReach, Error> {
        let mut reach = RolloutReach::default();
        for &tenant in locked {
            set_tenant(&mut self.tx, Some(tenant)).await?;
            let pcs = pcs_of(&mut self.tx, tenant, new.version).await?;
            let mut rows = NewTargets::default();
            for (device, ring, pc) in pcs {
                let stands = pc.stands(new.version, new.programs);
                reach.count(ring, stands);
                let id = new_id().ok_or_else(|| invalid("no new identifier"))?;
                rows.push(convert::uuid(&id)?, device, ring, &Target::at_start(stands, times, new.now_ms))?;
            }
            rows.insert(&mut self.tx, tenant, rollout).await?;
        }
        Ok(reach)
    }

    /// Takes the tenants' rows for a start and gives those that are not archived. They are held exclusively: what a PC says is
    /// stored under its tenant's row held shared, so it is stored before the start reads the PC, or reads what the start
    /// wrote (`MT-192`, item 2).
    async fn lock_tenants_to_start(&mut self, tenants: Vec<Uuid>) -> Result<Vec<Uuid>, Error> {
        self.lock_tenants_to_start_within(tenants, ROLLOUT_START_WAIT).await
    }

    pub(crate) async fn lock_tenants_to_start_within(
        &mut self,
        tenants: Vec<Uuid>,
        budget: Duration,
    ) -> Result<Vec<Uuid>, Error> {
        let prior_timeout: String = sqlx::query_scalar!(r#"SELECT current_setting('statement_timeout') AS "v!""#)
            .fetch_one(&mut *self.tx)
            .await?;
        let result = self.lock_tenants_to_start_loop(tenants, budget).await;
        match result {
            Ok(locked) => {
                // Nothing that comes after may wait for long either: every PC waits with it now.
                sqlx::query_scalar!(
                    r#"SELECT set_config('statement_timeout', $1, true) AS "limit!""#,
                    budget.as_millis().max(1).to_string()
                )
                .fetch_one(&mut *self.tx)
                .await?;
                set_tenant(&mut self.tx, None).await?;
                Ok(locked)
            }
            Err(err) => {
                let _ = sqlx::query_scalar!(
                    r#"SELECT set_config('statement_timeout', $1, true) AS "limit!""#,
                    prior_timeout
                )
                .fetch_one(&mut *self.tx)
                .await;
                let _ = set_tenant(&mut self.tx, None).await;
                Err(err)
            }
        }
    }

    async fn lock_tenants_to_start_loop(&mut self, tenants: Vec<Uuid>, budget: Duration) -> Result<Vec<Uuid>, Error> {
        let limit = |ms: u128| {
            sqlx::query_scalar!(r#"SELECT set_config('statement_timeout', $1, true) AS "limit!""#, ms.to_string())
        };
        let expired = || Error::new(ErrorKind::Unavailable, "rollout start tenant lock wait expired");
        let since = Instant::now();
        let mut locked = Vec::with_capacity(tenants.len());
        for tenant in tenants {
            let Some(remaining) = budget.checked_sub(since.elapsed()) else {
                return Err(expired());
            };
            let left_ms = remaining.as_millis();
            if left_ms == 0 {
                return Err(expired());
            }
            set_tenant(&mut self.tx, Some(tenant)).await?;
            limit(left_ms).fetch_one(&mut *self.tx).await?;
            if authority::lock_tenant(&mut self.tx, &mut self.held, tenant, Hold::Exclusive).await? == Some(false) {
                locked.push(tenant);
            }
        }
        if since.elapsed() >= budget {
            return Err(expired());
        }
        Ok(locked)
    }

    /// A rollout, with its row held exclusively.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or as [`open_rollout`].
    pub async fn lock_rollout(&mut self, rollout: &Id) -> Result<Option<Rollout>, Error> {
        let rollout = convert::uuid(rollout)?;
        self.held.take(Place::AgentRollout, rollout, Hold::Exclusive)?;
        rollouts!("WHERE id = $1 FOR NO KEY UPDATE", rollout)
            .fetch_optional(&mut *self.tx)
            .await?
            .map(RolloutRow::read)
            .transpose()
    }

    /// A rollout, for a read.
    ///
    /// # Errors
    ///
    /// As [`open_rollout`].
    pub async fn rollout(&mut self, rollout: &Id) -> Result<Option<Rollout>, Error> {
        rollouts!("WHERE id = $1", convert::uuid(rollout)?)
            .fetch_optional(&mut *self.tx)
            .await?
            .map(RolloutRow::read)
            .transpose()
    }

    /// The rollouts, the last one first, after the one that started at a time and has an identifier.
    ///
    /// # Errors
    ///
    /// As [`open_rollout`].
    pub async fn rollouts(&mut self, after: Option<(u64, &Id)>, limit: u32) -> Result<Vec<Rollout>, Error> {
        let after_ms = after.map(|(at_ms, _)| convert::ms(at_ms)).transpose()?;
        let after_id = after.map(|(_, id)| convert::uuid(id)).transpose()?;
        rollouts!(
            "WHERE $1::bigint IS NULL
                OR (started_at, id) < ('epoch'::timestamptz + $1::bigint * interval '1 millisecond', $2)
             ORDER BY started_at DESC, id DESC
             LIMIT $3",
            after_ms,
            after_id,
            i64::from(limit.min(ROLLOUTS_PAGE + 1)),
        )
        .fetch_all(&mut *self.tx)
        .await?
        .into_iter()
        .map(RolloutRow::read)
        .collect()
    }

    /// Gives a rollout another state (`UP-40`). The caller holds its row, from [`PlatformTx::lock_rollout`]. `by` is nobody
    /// when the server itself does it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn set_rollout_state(
        &mut self,
        rollout: &Id,
        state: RolloutState,
        by: Option<&Id>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let rollout = convert::uuid(rollout)?;
        self.held.require_exclusive(Place::AgentRollout, rollout)?;
        sqlx::query!(
            "UPDATE app.agent_rollouts
             SET state = $2, changed_by = $3, changed_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
             WHERE id = $1",
            rollout,
            state.as_str(),
            by.map(convert::uuid).transpose()?,
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// Opens the ring that is next, which the caller has read under the lock (`UP-33`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn open_ring(&mut self, rollout: &Id, ring: DeviceRing, now_ms: u64) -> Result<(), Error> {
        let rollout = convert::uuid(rollout)?;
        self.held.require_exclusive(Place::AgentRollout, rollout)?;
        sqlx::query!(
            "UPDATE app.agent_rollouts
             SET standard_opened_at = CASE WHEN $2 = 'standard'
                     THEN 'epoch'::timestamptz + $3::bigint * interval '1 millisecond' ELSE standard_opened_at END,
                 critical_opened_at = CASE WHEN $2 = 'critical'
                     THEN 'epoch'::timestamptz + $3::bigint * interval '1 millisecond' ELSE critical_opened_at END
             WHERE id = $1",
            rollout,
            ring_str(ring),
            convert::ms(now_ms)?,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    /// The numbers of a rollout inside this transaction: whoever opens a ring counts under the rollout's lock (`MT-192`,
    /// item 3).
    ///
    /// # Errors
    ///
    /// As [`open_rollout`].
    pub async fn tally_rollout(&mut self, rollout: &Id, times: &RolloutTimes, now_ms: u64) -> Result<Tally, Error> {
        tally(&mut self.tx, convert::uuid(rollout)?, times, now_ms).await
    }

    /// The numbers of a rollout for an operator, whom the database judges (`MT-44`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Denied`] when `operator` is no active `super_admin`, or as [`open_rollout`].
    pub async fn sa_rollout_tally(
        &mut self,
        operator: &Id,
        rollout: &Id,
        times: &RolloutTimes,
        now_ms: u64,
    ) -> Result<Tally, Error> {
        let rows = sqlx::query_as!(
            TallyRow,
            r#"SELECT stopped AS "stopped!", ring AS "ring?", state AS "state?", set_aside AS "set_aside?",
                      passed AS "passed?", is_final AS "is_final?", pcs AS "pcs?"
               FROM app.x_sa_agent_rollout_connection_stop($1, $2) AS hold(stopped)
               LEFT JOIN app.x_sa_agent_rollout_tally($1, $2, $3, $4, $5) ON true"#,
            convert::uuid(operator)?,
            convert::uuid(rollout)?,
            convert::ms(now_ms)?,
            convert::ms(times.fresh_ms)?,
            convert::ms(times.offer_life_ms)?,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        read_tally(rows)
    }
}

/// The rows of a tenant's PCs, a column at a time.
#[derive(Default)]
struct NewTargets {
    ids: Vec<Uuid>,
    devices: Vec<Uuid>,
    rings: Vec<String>,
    states: Vec<String>,
    reasons: Vec<Option<String>>,
    installed_ms: Vec<Option<i64>>,
}

impl NewTargets {
    fn push(&mut self, id: Uuid, device: Uuid, ring: DeviceRing, target: &Target) -> Result<(), Error> {
        self.ids.push(id);
        self.devices.push(device);
        self.rings.push(ring_str(ring).to_owned());
        self.states.push(target.state.as_str().to_owned());
        self.reasons.push(target.reason.clone());
        self.installed_ms.push(target.installed_at_ms.map(convert::ms).transpose()?);
        Ok(())
    }

    async fn insert(&self, connection: &mut PgConnection, tenant: Uuid, rollout: Uuid) -> Result<(), Error> {
        sqlx::query!(
            "INSERT INTO app.agent_rollout_targets
                 (id, tenant_id, rollout_id, device_id, ring, state, reason, offers, was_target, installed_at)
             SELECT n.id, $1, $2, n.device_id, n.ring, n.state, n.reason, 0, n.state <> 'passed_over',
                    'epoch'::timestamptz + n.installed_ms * interval '1 millisecond'
             FROM unnest($3::uuid[], $4::uuid[], $5::text[], $6::text[], $7::text[], $8::bigint[])
                 AS n (id, device_id, ring, state, reason, installed_ms)",
            tenant,
            rollout,
            &self.ids,
            &self.devices,
            &self.rings,
            &self.states,
            &self.reasons as &[Option<String>],
            &self.installed_ms as &[Option<i64>],
        )
        .execute(connection)
        .await?;
        Ok(())
    }
}

// ------------------------------------------------------------------- what an operator sees and sets aside

/// A PC of a rollout, as an operator sees it (`MT-193`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedTarget {
    /// Its tenant.
    pub tenant: Id,
    /// The tenant's name.
    pub tenant_name: String,
    /// The PC.
    pub device: Id,
    /// Its name.
    pub hostname: Option<String>,
    /// The version of its last `hello`.
    pub agent_version: Option<String>,
    /// When the server saw it last.
    pub last_seen_ms: Option<u64>,
    /// Whether it was revoked, lost its agent, or belongs to an archived tenant.
    pub is_gone: bool,
    /// Whether it still counts (`UP-33`).
    pub counts: bool,
    /// Its ring at the start.
    pub ring: DeviceRing,
    /// Its state.
    pub state: TargetState,
    /// The reason of that state.
    pub reason: Option<String>,
    /// How many offers it had.
    pub offers: u8,
    /// When the last try began.
    pub offered_ms: Option<u64>,
    /// Since when it runs the version.
    pub installed_ms: Option<u64>,
    /// Whether it has passed.
    pub has_passed: bool,
    /// Who set it aside, when and why.
    pub aside: Option<(Id, u64, String)>,
}

/// Which PCs of a rollout to list.
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetFilter<'a> {
    /// Only those that hold the next ring up.
    pub is_blocking: bool,
    /// Only those in this state.
    pub state: Option<TargetState>,
    /// Those after this tenant and PC.
    pub after: Option<(&'a Id, &'a Id)>,
}

/// A PC to set aside, as the operator saw it (`UP-35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsidePc {
    /// Its tenant.
    pub tenant: Id,
    /// The PC.
    pub device: Id,
    /// The state that the operator saw.
    pub state: TargetState,
    /// And its reason.
    pub cause: Option<String>,
}

/// What became of PCs to set aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetAside {
    /// They are.
    Done,
    /// One of them is no target of the rollout.
    Unknown,
    /// One of them has another state by now. The caller drops the transaction.
    Changed,
}

impl PlatformTx {
    /// Records that a `super_admin` looks at a rollout over every tenant: one entry for a session and an hour (`MT-94`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the actor's rows are not held, or a database error.
    pub async fn note_rollout_view(&mut self, view: &SuperAdminView, now_ms: u64) -> Result<(), Error> {
        self.note_view(view, "agent_rollout", now_ms).await
    }

    /// The PCs of a rollout over every tenant, by tenant and identifier (`MT-193`). The view is noted (`MT-94`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the actor's rows are not held, [`ErrorKind::Denied`] when they are no active
    /// `super_admin`, or as [`open_rollout`].
    pub async fn rollout_targets(
        &mut self,
        view: &SuperAdminView,
        rollout: &Id,
        filter: TargetFilter<'_>,
        times: &RolloutTimes,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<ListedTarget>, Error> {
        self.note_rollout_view(view, now_ms).await?;
        let rows = sqlx::query!(
            r#"SELECT tenant_id AS "tenant_id!", tenant_name AS "tenant_name!", device_id AS "device_id!", hostname,
                      agent_version, gone AS "gone!", counts AS "counts!", ring AS "ring!", state AS "state!", reason,
                      offers AS "offers!", passed AS "passed!", aside_by, aside_reason,
                      round(extract(epoch FROM last_seen_at) * 1000)::bigint AS last_seen_ms,
                      round(extract(epoch FROM offered_at) * 1000)::bigint AS offered_ms,
                      round(extract(epoch FROM installed_at) * 1000)::bigint AS installed_ms,
                      round(extract(epoch FROM aside_at) * 1000)::bigint AS aside_ms
               FROM app.x_sa_agent_rollout_targets($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
            convert::uuid(view.operator())?,
            convert::uuid(rollout)?,
            convert::ms(now_ms)?,
            convert::ms(times.fresh_ms)?,
            convert::ms(times.offer_life_ms)?,
            filter.is_blocking,
            filter.state.map(TargetState::as_str),
            filter.after.map(|(tenant, _)| convert::uuid(tenant)).transpose()?,
            filter.after.map(|(_, device)| convert::uuid(device)).transpose()?,
            i32::try_from(limit.min(ROLLOUTS_PAGE)).unwrap_or(0),
        )
        .fetch_all(&mut *self.tx)
        .await?;
        let read = |at: Option<i64>| at.map(convert::unsigned).transpose();
        rows.into_iter()
            .map(|row| {
                let aside = match (row.aside_by, read(row.aside_ms)?, row.aside_reason) {
                    (Some(by), Some(at_ms), Some(reason)) => Some((convert::id(by), at_ms, reason)),
                    _ => None,
                };
                Ok(ListedTarget {
                    tenant: convert::id(row.tenant_id),
                    tenant_name: row.tenant_name,
                    device: convert::id(row.device_id),
                    hostname: row.hostname,
                    agent_version: row.agent_version,
                    last_seen_ms: read(row.last_seen_ms)?,
                    is_gone: row.gone,
                    counts: row.counts,
                    ring: parse_ring(&row.ring)?,
                    state: read_state(&row.state)?,
                    reason: row.reason,
                    offers: u8::try_from(row.offers)
                        .map_err(|_| invalid("a stored number of offers is out of range"))?,
                    offered_ms: read(row.offered_ms)?,
                    installed_ms: read(row.installed_ms)?,
                    has_passed: row.passed,
                    aside,
                })
            })
            .collect()
    }

    /// Sets PCs aside (`UP-35`). The caller holds the rollout's row, from [`PlatformTx::lock_rollout`], and has seen that
    /// each PC is named once.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or as [`open_rollout`].
    pub async fn set_pcs_aside(
        &mut self,
        rollout: &Id,
        pcs: &[AsidePc],
        reason: &str,
        by: &Id,
        times: &RolloutTimes,
        now_ms: u64,
    ) -> Result<SetAside, Error> {
        let result = self.set_pcs_aside_inner(rollout, pcs, reason, by, times, now_ms).await;
        match result {
            Ok(outcome) => {
                set_tenant(&mut self.tx, None).await?;
                Ok(outcome)
            }
            Err(err) => {
                let _ = set_tenant(&mut self.tx, None).await;
                Err(err)
            }
        }
    }

    async fn set_pcs_aside_inner(
        &mut self,
        rollout: &Id,
        pcs: &[AsidePc],
        reason: &str,
        by: &Id,
        times: &RolloutTimes,
        now_ms: u64,
    ) -> Result<SetAside, Error> {
        let rollout = convert::uuid(rollout)?;
        self.held.require_exclusive(Place::AgentRollout, rollout)?;
        // `MT-192`, item 2: the tenants, the devices and their targets. The devices go by tenant and then by identifier, as
        // the presence flush and the withdrawal of a version have them (`MT-95`).
        let mut named = BTreeMap::new();
        for pc in pcs {
            named.insert((convert::uuid(&pc.tenant)?, convert::uuid(&pc.device)?), pc);
        }
        let mut tenants: Vec<Uuid> = named.keys().map(|(tenant, _)| *tenant).collect();
        tenants.dedup();
        for tenant in tenants {
            set_tenant(&mut self.tx, Some(tenant)).await?;
            // One that is archived has PCs that can still hold a rollout up (`UP-33`).
            if authority::lock_tenant(&mut self.tx, &mut self.held, tenant, Hold::Shared).await?.is_none() {
                return Ok(SetAside::Unknown);
            }
        }
        self.held.take_batch(Place::Device, Hold::Exclusive)?;
        for (tenant, device) in named.keys() {
            set_tenant(&mut self.tx, Some(*tenant)).await?;
            let found = sqlx::query_scalar!(
                "SELECT id FROM app.devices WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
                tenant,
                device,
            )
            .fetch_optional(&mut *self.tx)
            .await?;
            if found.is_none() {
                return Ok(SetAside::Unknown);
            }
        }
        self.held.take_batch(Place::AgentRolloutTarget, Hold::Exclusive)?;
        for ((tenant, device), pc) in named {
            set_tenant(&mut self.tx, Some(tenant)).await?;
            let found = target!(&mut *self.tx, tenant, rollout, device, "FOR NO KEY UPDATE");
            let Some((_, mut target)) = found else { return Ok(SetAside::Unknown) };
            target.on_time(times, now_ms);
            if (target.state, &target.reason) != (pc.state, &pc.cause) || target.state == TargetState::PassedOver {
                return Ok(SetAside::Changed);
            }
            write_target(&mut self.tx, tenant, rollout, device, &target).await?;
            sqlx::query!(
                "UPDATE app.agent_rollout_targets
                 SET aside_for = state, aside_cause = reason, aside_by = $4, aside_reason = $5,
                     aside_at = 'epoch'::timestamptz + $6::bigint * interval '1 millisecond'
                 WHERE tenant_id = $1 AND rollout_id = $2 AND device_id = $3",
                tenant,
                rollout,
                device,
                convert::uuid(by)?,
                reason,
                convert::ms(now_ms)?,
            )
            .execute(&mut *self.tx)
            .await?;
        }
        Ok(SetAside::Done)
    }

    /// Records that PCs of one tenant were set aside in that tenant's chain (`MT-46`, `MT-193`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] for an identifier that is none.
    pub fn audit_aside(&mut self, tenant: &Id, record: AuditRecord) -> Result<(), Error> {
        self.audit_in_tenant(convert::uuid(tenant)?, record);
        Ok(())
    }
}

// ------------------------------------------------------------------- what happens to a PC

/// A PC that is connected, as the worker reads it before it locks anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The PC.
    pub device: Id,
    /// Its ring in the rollout.
    pub ring: DeviceRing,
    /// What the rollout knows of it.
    pub target: Target,
    /// What the server knows of it.
    pub pc: Pc,
    /// When another rollout, which ended, asked it last and has heard no end of that.
    pub asked_elsewhere_ms: Option<u64>,
}

impl Candidate {
    /// Whether an offer of another rollout may still be answered, so that a new one could be taken for it (`PR-226`).
    #[must_use]
    pub fn is_asked_elsewhere(&self, times: &RolloutTimes, now_ms: u64) -> bool {
        self.asked_elsewhere_ms.is_some_and(|at_ms| at_ms.saturating_add(times.ask_again_ms) > now_ms)
    }
}

/// What the worker found when it looked at a PC under its locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offering {
    /// Nothing is to be sent. The flag says whether something was written.
    Nothing(bool),
    /// This program is to be offered, once the transaction is committed.
    Offer(Sha256Hex),
    /// The same, on the place that the PC has.
    Repeat(Sha256Hex),
    /// The rollout does not run any more, or a PC that went back has stopped it. No other PC gets an offer either.
    Stopped,
}

/// What an offer rests on beside the rows (`UP-37`).
#[derive(Clone, Copy)]
pub struct Offer<'a> {
    /// When this connection of the PC began with its first `hello`.
    pub hello_at_ms: u64,
    /// Whether that is still its connection. It is asked under the lock of the device, which a newer `hello` waits for.
    pub is_connected: &'a (dyn Fn() -> bool + Sync),
    /// Whether one of the places is free.
    pub has_place: bool,
    /// Whether the store has a program, and may offer it to a PC (`UP-27`).
    pub is_in_store: &'a (dyn Fn(&Sha256Hex, &Pc) -> bool + Sync),
    /// Now.
    pub now_ms: u64,
}

impl std::fmt::Debug for Offer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Offer")
            .field("hello_at_ms", &self.hello_at_ms)
            .field("has_place", &self.has_place)
            .field("now_ms", &self.now_ms)
            .finish_non_exhaustive()
    }
}

async fn hold_rollout(connection: &mut PgConnection, held: &mut Held, rollout: Uuid) -> Result<Option<Rollout>, Error> {
    held.take(Place::AgentRollout, rollout, Hold::Shared)?;
    rollouts!("WHERE id = $1 FOR SHARE", rollout).fetch_optional(connection).await?.map(RolloutRow::read).transpose()
}

impl TenantTx {
    /// Takes the report locks before the tenant (`MT-192`, item 3). An explicit connection rollback
    /// must serialize with starts even when there is no open rollout, and with offers when there is one.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or a database error.
    pub async fn hold_rollout_for_status(&mut self, status: &UpdateStatus) -> Result<(), Error> {
        if !UpdateNews::is_connection_rollback(status) {
            return self.hold_open_rollout().await;
        }
        self.held.take(Place::PlatformState, ONE, Hold::Exclusive)?;
        sqlx::query!("SELECT singleton FROM app.platform_state WHERE singleton FOR NO KEY UPDATE")
            .fetch_one(&mut *self.tx)
            .await?;
        self.held.check_unknown_key(Place::AgentRollout)?;
        let open = sqlx::query_scalar!(
            "SELECT id FROM app.agent_rollouts WHERE state IN ('running', 'paused') FOR NO KEY UPDATE"
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if let Some(id) = open {
            self.held.take(Place::AgentRollout, id, Hold::Exclusive)?;
        }
        self.held.connection_rollback_guard = ConnectionRollbackGuard::Exclusive;
        Ok(())
    }

    /// Takes the report locks for `device_id` before the tenant (`MT-192`, item 3; `SR-017`), escalating to
    /// `Place::PlatformState` (`FOR NO KEY UPDATE`) only when this device has an unmarked, previously offered
    /// (`was_target AND offers > 0 AND NOT connection_rollback`) rollout target for `status.version` and no
    /// already-marked offered target for that version, matching `rollouts_heard_status`.
    /// Returns `true` when the exclusive platform/rollout locks were acquired.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], [`ErrorKind::Invalid`], or a database error.
    pub async fn hold_rollout_for_device_status(
        &mut self,
        device_id: &Id,
        status: &UpdateStatus,
    ) -> Result<bool, Error> {
        if !UpdateNews::is_connection_rollback(status) {
            self.hold_open_rollout().await?;
            return Ok(false);
        }
        let device = convert::uuid(device_id)?;
        let version = numbers(status.version);
        let has_offered_target = sqlx::query_scalar!(
            r#"SELECT (
                   EXISTS (
                       SELECT 1
                       FROM app.agent_rollout_targets AS x
                       JOIN app.agent_rollouts AS r ON r.id = x.rollout_id
                       WHERE x.tenant_id = $1
                         AND x.device_id = $2
                         AND x.was_target
                         AND x.offers > 0
                         AND NOT x.connection_rollback
                         AND r.version = $3
                   )
                   AND NOT EXISTS (
                       SELECT 1
                       FROM app.agent_rollout_targets AS m
                       JOIN app.agent_rollouts AS mr ON mr.id = m.rollout_id
                       WHERE m.tenant_id = $1
                         AND m.device_id = $2
                         AND m.was_target
                         AND m.offers > 0
                         AND m.connection_rollback
                         AND mr.version = $3
                   )
               ) AS "has_target!""#,
            self.tenant,
            device,
            &version,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        if !has_offered_target {
            self.hold_open_rollout().await?;
            self.held.connection_rollback_guard = ConnectionRollbackGuard::NoOfferedTarget;
            return Ok(false);
        }
        self.hold_rollout_for_status(status).await?;
        Ok(true)
    }

    /// Holds the open rollout, if there is one, so that no ring opens before this transaction ends (`MT-192`, item 3). It
    /// comes before the tenant's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or as [`open_rollout`].
    pub async fn hold_open_rollout(&mut self) -> Result<(), Error> {
        self.held.check_unknown_key(Place::AgentRollout)?;
        let id =
            sqlx::query_scalar!("SELECT id FROM app.agent_rollouts WHERE state IN ('running', 'paused') FOR SHARE")
                .fetch_optional(&mut *self.tx)
                .await?;
        if let Some(id) = id {
            self.held.take(Place::AgentRollout, id, Hold::Shared)?;
        }
        Ok(())
    }

    /// What a rollout and the server know of these PCs, for a look without a lock.
    ///
    /// # Errors
    ///
    /// As [`open_rollout`].
    pub async fn rollout_candidates(&mut self, rollout: &Id, devices: &[Id]) -> Result<Vec<Candidate>, Error> {
        let rollout = convert::uuid(rollout)?;
        let devices = devices.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query!(
            r#"SELECT x.device_id, x.ring, x.state, x.reason, x.offers, x.answer, x.aside_for, x.aside_cause,
                      round(extract(epoch FROM x.offered_at) * 1000)::bigint AS offered_ms,
                      round(extract(epoch FROM x.asked_at) * 1000)::bigint AS asked_ms,
                      round(extract(epoch FROM x.installed_at) * 1000)::bigint AS installed_ms,
                      d.agent_version AS running, d.agent_target AS target, d.agent_updates AS speaks,
                      u.barred_version AS "barred?",
                      CASE WHEN u.state = 'installed' AND u.reason = 'no_predecessor' THEN u.version END AS kept,
                      (
                          SELECT round(extract(epoch FROM max(o.asked_at)) * 1000)::bigint
                          FROM app.agent_rollout_targets AS o
                          WHERE o.tenant_id = x.tenant_id AND o.device_id = x.device_id
                            AND o.rollout_id <> x.rollout_id AND o.state = 'offered'
                      ) AS asked_elsewhere_ms
               FROM app.agent_rollout_targets AS x
               JOIN app.devices AS d ON d.tenant_id = x.tenant_id AND d.id = x.device_id
               LEFT JOIN app.device_updates AS u ON u.tenant_id = x.tenant_id AND u.device_id = x.device_id
               WHERE x.tenant_id = $1 AND x.rollout_id = $2 AND x.device_id = ANY ($3)
                 AND d.revoked_at IS NULL AND d.agent_removed_at IS NULL
               ORDER BY x.device_id"#,
            self.tenant,
            rollout,
            &devices,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                let target = TargetRow {
                    ring: row.ring.clone(),
                    state: row.state,
                    reason: row.reason,
                    offers: row.offers,
                    offered_ms: row.offered_ms,
                    asked_ms: row.asked_ms,
                    answer: row.answer,
                    installed_ms: row.installed_ms,
                    aside_for: row.aside_for,
                    aside_cause: row.aside_cause,
                };
                let pc = PcRow {
                    device_id: row.device_id,
                    ring: row.ring,
                    running: row.running,
                    target: row.target,
                    speaks: row.speaks,
                    barred: row.barred,
                    kept: row.kept,
                };
                let ((ring, target), (device, _, pc)) = (target.read()?, pc.read()?);
                let asked_elsewhere_ms = row.asked_elsewhere_ms.map(convert::unsigned).transpose()?;
                Ok(Candidate { device: convert::id(device), ring, target, pc, asked_elsewhere_ms })
            })
            .collect()
    }

    /// Looks at a connected PC once more under its locks, and writes down what becomes of it (`UP-37`, `UP-38`). The frame is
    /// sent by the caller after the commit.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or as [`open_rollout`].
    pub async fn offer_release(
        &mut self,
        rollout: &Id,
        device_id: &Id,
        offer: &Offer<'_>,
        times: &RolloutTimes,
    ) -> Result<Offering, Error> {
        let (rollout_id, device) = (convert::uuid(rollout)?, convert::uuid(device_id)?);
        let Some(rollout) = hold_rollout(&mut self.tx, &mut self.held, rollout_id).await? else {
            return Ok(Offering::Nothing(false));
        };
        if !rollout.state.is_open() {
            return Ok(Offering::Stopped);
        }
        if self.lock_tenant(Hold::Shared).await? != Some(false) {
            return Ok(Offering::Nothing(false));
        }
        self.held.take(Place::Device, device, Hold::Exclusive)?;
        let locked = sqlx::query_scalar!(
            "SELECT id FROM app.devices
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL AND agent_removed_at IS NULL
             FOR NO KEY UPDATE",
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        if locked.is_none() || !(offer.is_connected)() {
            return Ok(Offering::Nothing(false));
        }
        // The device's row guards its target and what is known of its updates.
        self.held.take(Place::AgentRolloutTarget, device, Hold::Exclusive)?;
        let Some(found) = self.rollout_candidates(&rollout.id, std::slice::from_ref(device_id)).await?.pop() else {
            return Ok(Offering::Nothing(false));
        };
        let barred_for_stands = match found.pc.barred {
            Some(barred) if barred == rollout.version => Some(barred),
            Some(barred) => {
                let barred_nums = numbers(barred);
                let known = sqlx::query_scalar!(
                    r#"SELECT EXISTS (SELECT 1 FROM app.agent_rollouts WHERE version = $1) AS "known!""#,
                    &barred_nums,
                )
                .fetch_one(&mut *self.tx)
                .await?;
                known.then_some(barred)
            }
            None => None,
        };
        let pc_for_stands = Pc { barred: barred_for_stands, ..found.pc.clone() };
        let self_barred = found.pc.barred.is_some_and(|barred| barred >= rollout.version);
        let program = found.pc.target.as_ref().and_then(|target| rollout.programs.get(target));
        let moment = Moment {
            hello_at_ms: offer.hello_at_ms,
            stands: pc_for_stands.stands(rollout.version, &rollout.programs),
            is_open: rollout.state == RolloutState::Running
                && rollout.is_ring_open(found.ring)
                && !self_barred
                && program.is_some_and(|program| (offer.is_in_store)(&program.sha256, &found.pc)),
            has_place: offer.has_place && !found.is_asked_elsewhere(times, offer.now_ms),
            now_ms: offer.now_ms,
        };
        let mut target = found.target.clone();
        let step = target.next_step(&moment, times);
        // Every PC of the rollout is counted only where an offer would go out.
        if step != Step::Leave && tally(&mut self.tx, rollout_id, times, offer.now_ms).await?.is_stopped() {
            return Ok(Offering::Stopped);
        }
        let has_changed = target != found.target;
        if has_changed {
            write_target(&mut self.tx, self.tenant, rollout_id, device, &target).await?;
        }
        Ok(match (step, program) {
            (Step::Offer, Some(program)) => Offering::Offer(program.sha256),
            (Step::Repeat, Some(program)) => Offering::Repeat(program.sha256),
            // What was found is written all the same.
            _ if rollout.state != RolloutState::Running => Offering::Stopped,
            _ => Offering::Nothing(has_changed),
        })
    }

    /// Tells the open rollout of the first `hello` of a connection (`UP-34`). The caller holds the device's row.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`], or as [`open_rollout`].
    pub async fn rollout_heard_hello(&mut self, device: &Id, running: Version, speaks: bool) -> Result<(), Error> {
        let device = convert::uuid(device)?;
        self.held.require_exclusive(Place::Device, device)?;
        let open = sqlx::query!(
            "SELECT x.rollout_id, r.version
             FROM app.agent_rollout_targets AS x
             JOIN app.agent_rollouts AS r ON r.id = x.rollout_id
             WHERE x.tenant_id = $1 AND x.device_id = $2 AND r.state IN ('running', 'paused')",
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(open) = open else { return Ok(()) };
        let version = read_version(&open.version)?;
        self.change_target(open.rollout_id, device, |target| target.on_hello(version, running, speaks)).await?;
        Ok(())
    }

    async fn change_target(
        &mut self,
        rollout: Uuid,
        device: Uuid,
        change: impl FnOnce(&mut Target),
    ) -> Result<bool, Error> {
        self.held.take(Place::AgentRolloutTarget, device, Hold::Exclusive)?;
        let Some((_, before)) = target!(&mut *self.tx, self.tenant, rollout, device, "FOR NO KEY UPDATE") else {
            return Ok(false);
        };
        let mut after = before.clone();
        change(&mut after);
        if after == before {
            return Ok(false);
        }
        write_target(&mut self.tx, self.tenant, rollout, device, &after).await?;
        Ok(true)
    }

    /// Tells the rollouts of an `update.status` (`UP-34`, items 1 to 4). `answers` is the rollout whose offer it answers.
    /// The caller holds the device's row and has stored the bar. Returns whether something was written.
    pub(crate) async fn rollouts_heard_status(
        &mut self,
        device: Uuid,
        status: &UpdateStatus,
        answers: Option<&Id>,
        times: &RolloutTimes,
        now_ms: u64,
    ) -> Result<bool, Error> {
        let answers = answers.map(convert::uuid).transpose()?;
        let of_pc = sqlx::query!(
            r#"SELECT x.rollout_id, x.state, x.offers, x.was_target, x.connection_rollback, r.version,
                      r.state IN ('running', 'paused') AS "is_open!"
               FROM app.agent_rollout_targets AS x
               JOIN app.agent_rollouts AS r ON r.id = x.rollout_id
               WHERE x.tenant_id = $1 AND x.device_id = $2
               ORDER BY r.started_at DESC, r.id DESC"#,
            self.tenant,
            device,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        if of_pc.is_empty() {
            return Ok(false);
        }
        // Check before applying the bar to skipped rows. A duplicate can be the first match,
        // even when the stored running version cannot be read (UP-36, MT-190).
        // Require `offers > 0` (`SR-014`, `Q-310`): only a PC that was actually offered this version
        // can trigger a fleet-wide `connection_rollback` stop.
        let mut has_changed = false;
        if UpdateNews::is_connection_rollback(status) {
            let version = numbers(status.version);
            let mut matching = of_pc.iter().filter(|row| row.was_target && row.offers > 0 && row.version == version);
            if let Some(target) = matching.next()
                && !target.connection_rollback
                && !matching.any(|row| row.connection_rollback)
            {
                if self.held.connection_rollback_guard != ConnectionRollbackGuard::Exclusive {
                    return Err(Error::new(
                        ErrorKind::LockOrder,
                        "connection rollback mark without exclusive rollout lock",
                    ));
                }
                self.held.take(Place::AgentRolloutTarget, device, Hold::Exclusive)?;
                sqlx::query!(
                    "UPDATE app.agent_rollout_targets SET connection_rollback = true
                     WHERE tenant_id = $1 AND device_id = $2 AND rollout_id = $3 AND was_target AND offers > 0
                     RETURNING id",
                    self.tenant,
                    device,
                    target.rollout_id,
                )
                .fetch_one(&mut *self.tx)
                .await?;
                has_changed = true;
            }
        }
        let known = sqlx::query!(
            r#"SELECT d.agent_version,
                      u.barred_version AS "barred_version?",
                      (
                          u.barred_version IS NOT NULL
                          AND EXISTS (SELECT 1 FROM app.agent_rollouts AS ar WHERE ar.version = u.barred_version)
                      ) AS "barred_has_rollout!"
               FROM app.devices AS d
               LEFT JOIN app.device_updates AS u ON u.tenant_id = d.tenant_id AND u.device_id = d.id
               WHERE d.tenant_id = $1 AND d.id = $2"#,
            self.tenant,
            device,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let Some(running) = known.agent_version.and_then(|text| Version::parse(&text).ok()) else {
            return Ok(has_changed);
        };
        let barred = known.barred_version.as_deref().map(read_version).transpose()?;
        let mut is_newest = true;
        for of in of_pc {
            let version = read_version(&of.version)?;
            let names_it = version == status.version;
            let is_answer = answers == Some(of.rollout_id);
            let effective_barred = barred.filter(|&b| b == version || known.barred_has_rollout);
            // `UP-34`, item 1: the newest rollout of that version, and wherever the PC still has an offer.
            let is_heard = is_answer || of.is_open || names_it && (is_newest || of.state == "offered");
            is_newest &= !names_it;
            if is_heard {
                has_changed |= self
                    .change_target(of.rollout_id, device, |target| {
                        target.on_time(times, now_ms);
                        target.on_status(version, running, effective_barred, status, is_answer, now_ms);
                    })
                    .await?;
            }
        }
        Ok(has_changed)
    }

    /// The version of a PC's agent and whether it announced `update.v1`, as its last `hello` said (`MT-191`, `MT-194`).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn agent_of(&mut self, device: &Id) -> Result<Option<(Option<String>, Option<bool>)>, Error> {
        let found = sqlx::query!(
            "SELECT agent_version, agent_updates FROM app.devices WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            convert::uuid(device)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(found.map(|row| (row.agent_version, row.agent_updates)))
    }

    /// What the last rollout that has this PC says about it (`MT-194`).
    ///
    /// # Errors
    ///
    /// As [`open_rollout`].
    pub async fn last_rollout_of(
        &mut self,
        device: &Id,
        times: &RolloutTimes,
        now_ms: u64,
    ) -> Result<Option<(Version, RolloutState, DeviceRing, Target)>, Error> {
        let device = convert::uuid(device)?;
        let last = sqlx::query!(
            "SELECT r.id, r.version, r.state
             FROM app.agent_rollout_targets AS x
             JOIN app.agent_rollouts AS r ON r.id = x.rollout_id
             WHERE x.tenant_id = $1 AND x.device_id = $2
             ORDER BY r.started_at DESC, r.id DESC
             LIMIT 1",
            self.tenant,
            device,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(last) = last else { return Ok(None) };
        let Some((ring, mut target)) = target!(&mut *self.tx, self.tenant, last.id, device, "") else {
            return Ok(None);
        };
        target.on_time(times, now_ms);
        Ok(Some((read_version(&last.version)?, RolloutState::parse(&last.state)?, ring, target)))
    }
}
