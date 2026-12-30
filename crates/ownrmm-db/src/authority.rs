//! Authority at use (MT-95): the rows a transaction locks to judge who is acting, and the order of every
//! row lock this crate can wait for.
//!
//! A request's authority is judged at the server's gate, and that judgement proves nothing about the moment
//! the request's change commits. So the transaction that commits a change locks the rows its authority
//! rests on (the operator's, the session's, the tenant's, the role's), reads them again under those locks,
//! and holds the locks until it commits: whatever would withdraw the authority must wait for it, or has
//! already been seen. Whether the rows then say yes is the server's to decide, with its own clock.
//!
//! **The order.** Two transactions that take two rows in opposite orders can wait for each other for ever.
//! MT-95 therefore puts every row a transaction may wait for in one list, and [`Held`] keeps it: each
//! transaction remembers the last place it took a lock at, and a lock that would go back up the list, or
//! strengthen one that is held, is refused before any statement is sent. A path that breaks the order
//! fails the first test that walks it.
//!
//! **One operator at a time** (MT-95, Q-79). Whatever takes an operator's row or a session's row takes it
//! exclusively: neither has a sharer. One operator's changes, sign-ins and whatever changes that operator
//! therefore run one after the other, and what withdraws the operator's authority waits for those that
//! asked for the row before it and not for those that ask after. A tenant's row is still shared by every
//! change in the tenant ([`Hold`]).

use sqlx::postgres::PgConnection;
use sqlx::types::Uuid;

use crate::convert;
use crate::error::{Error, ErrorKind};
use crate::platform::{Operator, Session};
use crate::scope::Role;

/// How a transaction holds a row (MT-95, "The modes"). A caller chooses it for a tenant's row alone: an
/// operator's row and a session's row are always held exclusively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hold {
    /// `FOR SHARE`: the row cannot change until this transaction ends, and others may hold it too.
    Shared,
    /// `FOR NO KEY UPDATE`: this transaction alone holds the row, and may change it. A foreign key's check
    /// of the row still passes.
    Exclusive,
}

/// A place in MT-95's list, in its order. The numbers are the list's. A place is added here with the first
/// statement that locks a row of its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Place {
    /// A `sign_in` ceremony, which is the list's one exception: it is locked before its operator, who is
    /// not known until its response is read (MT-95, "One exception"). It is first here so that nothing can
    /// be held when it is asked for: a transaction that holds an operator's row, or the platform's one row,
    /// never waits for such a ceremony.
    SignInCeremony,
    /// 1: the platform's one row.
    PlatformState,
    /// 2: an operator's row.
    Operator,
    /// 3: a session's row.
    Session,
    /// 4: an operator's setup tokens, noted by their operator, whose row guards them.
    SetupToken,
    /// 5: a ceremony of a session or of a setup token.
    Ceremony,
    /// 6: an operator's passkey rows, noted by their operator.
    Passkey,
    /// 6: an operator's password row.
    Password,
    /// 6: an operator's TOTP row.
    Totp,
    /// 7: `sa_view_uses`, a record of a `super_admin` view across tenants (MT-94, MT-105).
    SaViewUse,
    /// 7: `global_policies`, the platform-wide policy for one family (MT-95, MT-119).
    GlobalPolicy,
    /// 7: the decisions on Windows updates at the `global` level (`global_update_decisions`, MT-95, MT-182). The platform's
    /// one row guards them all, so they are one lock.
    GlobalUpdateDecision,
    /// 7: a rollout of the agent (`agent_rollouts`, MT-95, MT-192). Only an explicit connection rollback needs it exclusively among reports.
    AgentRollout,
    /// 8: the tenant's row.
    Tenant,
    /// 9: a role's row.
    Role,
    /// 10: an enrollment token (PR-34, MT-105).
    EnrollmentToken,
    /// 11: a device (MT-105). Several devices are always taken in ascending order, even under an
    /// exclusive tenant lock, because `x_presence_flush` holds no tenant row (MT-95).
    Device,
    /// 12: a job.
    Job,
    /// 13: a remote operator uninstall request (`device_uninstall_requests`, MT-95, MT-140).
    DeviceUninstallRequest,
    /// 13: an immutable confirmed uninstall history row (`device_uninstall_history`, MT-95, MT-140).
    DeviceUninstallHistory,
    /// 13: a site of a tenant (MT-105).
    Site,
    /// 13: a tenant's single settings row (`tenant_settings`, MT-95, MT-144).
    TenantSettings,
    /// 13: a tag of a tenant (`tags`, MT-95, MT-119).
    Tag,
    /// 13: a device-tag link (`device_tags`, MT-95, MT-119).
    DeviceTag,
    /// 13: a script in a tenant's library (MT-95, MT-99).
    TenantScript,
    /// 13: a version of a tenant's library script (MT-95, MT-99).
    TenantScriptVersion,
    /// 13: a script in the global library (MT-95, MT-99).
    GlobalScript,
    /// 13: a version of a global library script (MT-95, MT-99).
    GlobalScriptVersion,
    /// 13: a rule (`rules`, MT-95, MT-149; after the scripts and their versions, before `MonitorState` and `Alert`).
    Rule,
    /// 13: a device's inventory rows (`device_inventory_current`, `device_inventory_history`,
    /// `device_installed_software`). Writes follow `Device` at place 11. The daily services check
    /// locks the existing row after `Site` without locking `Device` (MT-95, MT-109, MT-131).
    DeviceInventory,
    /// 13: a device's remote-access observation row (`device_remote_access_observations`), always taken
    /// after `Device` at place 11 and before `MonitorState`/`Alert` (MT-95, MT-144).
    DeviceRemoteAccessObservation,
    /// 13: a device's patch rows (`device_patch_reports`, `device_patch_outcomes`), always taken after
    /// `Device` at place 11 (MT-95, MT-158).
    DevicePatch,
    /// 13: a device's last backup report (`device_backup_reports`), always taken after `Device` at place 11 (MT-95, MT-220).
    DeviceBackupReport,
    /// 13: what a device says about signed-script mode (`device_trust`), always taken after `Device` at place 11
    /// (MT-95, MT-165).
    DeviceTrust,
    /// 13: the trust change that waits for a device (`device_trust_changes`), always taken after `Device` at place 11, whose
    /// row guards it (MT-95, MT-173).
    DeviceTrustChange,
    /// 13: what became of a device's last update (`device_updates`), always taken after `Device` at place 11, whose row
    /// guards it (MT-95, MT-179).
    DeviceUpdate,
    /// 13: a device's place in a rollout (`agent_rollout_targets`), always taken after `Device` at place 11, whose row guards
    /// those of every rollout (MT-95, MT-192). It is noted by its device.
    AgentRolloutTarget,
    /// 13: a tenant policy (`policies`, MT-95, MT-114).
    Policy,
    /// 13: a tenant policy assignment (`policy_assignments`, MT-95, MT-114).
    PolicyAssignment,
    /// 13: a tenant's decisions on Windows updates (`update_decisions`, MT-95, MT-182). The tenant's row, held exclusively,
    /// guards them all, so they are one lock.
    UpdateDecision,
    /// 13: a device's compiled effective policy (`compiled_policies`, MT-95, MT-114).
    CompiledPolicy,
    /// 13: a device's policy compliance and report rows (`device_policy_reports`, `compliance`, MT-95, MT-114).
    Compliance,
    /// 13: a monitor evaluation state row (`monitor_states`, MT-95, MT-131).
    MonitorState,
    /// 13: an alert of a tenant (PR-160, MT-105, MT-114, MT-131; after `Compliance` and `MonitorState`).
    Alert,
    /// 13: a site-grouped offline device membership row (`site_offline_members`, MT-95, MT-131; after `Alert`).
    SiteOfflineMember,
    /// 13: a tenant alert route (`alert_routes`, MT-95, MT-136; after `SiteOfflineMember`).
    AlertRoute,
    /// 13: a per-route alert delivery row (`alert_deliveries`, MT-95, MT-136; after `AlertRoute`).
    AlertDelivery,
    /// 13: a terminal (`terminals`, MT-95, MT-160), always taken after `Device` at place 11, whose row guards it. An archive
    /// takes all of a tenant's at once.
    Terminal,
    /// 13: what an operator took back (`signature_withdrawals`, MT-95, MT-176; after the alerts that a stopped rule opens).
    SignatureWithdrawal,
    /// 13: what a device said about it (`signature_withdrawal_devices`, MT-95, MT-176), guarded by the row of `Device` at
    /// place 11.
    SignatureWithdrawalDevice,
    /// 13: one time a rule was set off (`rule_occurrences`, MT-95, MT-149; the last of place 13).
    RuleOccurrence,
    /// An operator's e-mail address, which is no row: the wait of an insert, or of a change, at the unique
    /// index, for another transaction that holds the same address and has not committed. Its turn is after
    /// every row of places 2 to 13 and before the heads (MT-95, "An insert that can meet another").
    OperatorAddress,
    /// 14: the tenant's audit chain head.
    TenantHead,
    /// 15: the platform's audit chain head.
    PlatformHead,
}

/// How a transaction that only reads begins: one snapshot for everything it reads, and no write.
pub(crate) const BEGIN_READ: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY";

/// The key of a row that is the only one of its kind a transaction takes, or of several rows taken by one
/// statement under a guard that serializes them.
pub(crate) const ONE: Uuid = Uuid::nil();

/// The key of an ordered batch statement that locks every matching row of a place in ascending order:
/// greater than every real row identifier, so a later single-row lock at the same ordered place is refused.
pub(crate) const ALL: Uuid = Uuid::max();

/// How the transaction checked rollout locks before storing a `timeout_connect` rollback (`MT-192`, `SR-017`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ConnectionRollbackGuard {
    #[default]
    None,
    /// Pre-check confirmed no matching offered (`offers > 0`) target exists; `platform_state` was not locked.
    NoOfferedTarget,
    /// Acquired `Place::PlatformState` (`E`) and any open `Place::AgentRollout` (`E`).
    Exclusive,
}

/// The locks one transaction holds, in the order it took them.
#[derive(Debug, Default)]
pub(crate) struct Held {
    rows: Vec<(Place, Uuid, Hold)>,
    /// The operators this transaction inserted. Nobody can wait for a row that is not committed, so such a
    /// row and the rows made for it have no turn in the order.
    made: Vec<Uuid>,
    /// MT-192. Tracks whether rollout locks were checked for a `timeout_connect` status report.
    pub(crate) connection_rollback_guard: ConnectionRollbackGuard,
}

fn out_of_order(context: &'static str) -> Error {
    Error::new(ErrorKind::LockOrder, context)
}

impl Held {
    fn held(&self, place: Place, key: Uuid) -> Option<Hold> {
        self.rows.iter().find(|(at, of, _)| *at == place && *of == key).map(|(_, _, hold)| *hold)
    }

    fn has_exclusive_tenant(&self) -> bool {
        self.rows.iter().any(|(at, _, hold)| *at == Place::Tenant && *hold == Hold::Exclusive)
    }

    /// Whether multiple rows at `place` must be locked in ascending order of identifier (MT-95, "Rows of
    /// one kind"). Operators, platform rows at place 7, tenants, devices, and global library rows at place 13 are
    /// always ordered — devices because `x_presence_flush` holds no tenant row, and global library rows
    /// because no tenant's row serializes them. Tenant-owned places 10, 12 and 13 are ordered unless the
    /// tenant's row is held exclusively.
    fn ordered_by_key(&self, place: Place) -> bool {
        match place {
            Place::Operator
            | Place::SaViewUse
            | Place::GlobalPolicy
            | Place::AgentRollout
            | Place::Tenant
            | Place::Device
            | Place::GlobalScript
            | Place::GlobalScriptVersion => true,
            Place::EnrollmentToken
            | Place::Job
            | Place::DeviceUninstallRequest
            | Place::DeviceUninstallHistory
            | Place::Site
            | Place::TenantSettings
            | Place::Tag
            | Place::DeviceTag
            | Place::MonitorState
            | Place::Alert
            | Place::SiteOfflineMember
            | Place::AlertRoute
            | Place::AlertDelivery
            | Place::Terminal
            | Place::SignatureWithdrawal
            | Place::SignatureWithdrawalDevice
            | Place::Rule
            | Place::RuleOccurrence
            | Place::TenantScript
            | Place::TenantScriptVersion
            | Place::DeviceInventory
            | Place::DeviceRemoteAccessObservation
            | Place::DevicePatch
            | Place::DeviceBackupReport
            | Place::DeviceTrust
            | Place::DeviceTrustChange
            | Place::DeviceUpdate
            | Place::AgentRolloutTarget
            | Place::Policy
            | Place::PolicyAssignment
            | Place::CompiledPolicy
            | Place::Compliance => !self.has_exclusive_tenant(),
            _ => false,
        }
    }

    /// Notes a lock that the next statement takes, or refuses it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the row's place is above the last place this transaction took a lock
    /// at, when it is at an ordered place with a lower identifier than one already taken, and when the row
    /// is held shared and is now asked for exclusively.
    pub(crate) fn take(&mut self, place: Place, key: Uuid, hold: Hold) -> Result<(), Error> {
        if let Some(have) = self.held(place, key) {
            // A row this transaction holds is not waited for again; it is never strengthened.
            return if hold > have { Err(out_of_order("a held lock would be strengthened")) } else { Ok(()) };
        }
        let of_an_operator = matches!(place, Place::SetupToken | Place::Passkey | Place::Password | Place::Totp);
        if of_an_operator && self.made.contains(&key) {
            // A row made for an operator this transaction inserted: nobody else can hold it or wait for it.
            self.rows.push((place, key, hold));
            return Ok(());
        }
        if let Some((last, of, _)) = self.rows.iter().max_by_key(|(at, of, _)| (*at, *of)) {
            let behind = place < *last || (place == *last && self.ordered_by_key(place) && key < *of);
            if behind {
                return Err(out_of_order("a lock was asked for above one that is held"));
            }
        }
        self.rows.push((place, key, hold));
        Ok(())
    }

    /// Checks whether a statement that locks one row looked up by a non-UUID key (such as an enrollment
    /// token's hash or a `(token, public_key)` pair) may run at `place` before the row's UUID is known.
    /// Once the statement returns a row, the caller notes its UUID with [`Held::take`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below `place` is held, or when `place` requires ascending key
    /// order and another row at `place` is already held (so the unknown UUID could precede it).
    pub(crate) fn check_unknown_key(&self, place: Place) -> Result<(), Error> {
        if let Some((last, _, _)) = self.rows.iter().max_by_key(|(at, _, _)| *at) {
            if place < *last {
                return Err(out_of_order("a lock was asked for above one that is held"));
            }
            if place == *last && self.ordered_by_key(place) {
                return Err(out_of_order("a row looked up by key cannot follow a lock at the same place"));
            }
        }
        Ok(())
    }

    /// Checks whether an ordered batch lock at `place` may be taken without recording it yet, so callers
    /// that update an earlier row first can refuse an out-of-order call before mutating anything (MT-95).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below `place` is held, or when `place` requires ascending key
    /// order and any row at `place` is already held.
    pub(crate) fn check_batch(&self, place: Place) -> Result<(), Error> {
        if let Some((last, _, _)) = self.rows.iter().max_by_key(|(at, _, _)| *at) {
            if place < *last {
                return Err(out_of_order("a lock was asked for above one that is held"));
            }
            if place == *last && self.ordered_by_key(place) {
                return Err(out_of_order("a batch lock cannot follow a lock at the same place"));
            }
        }
        Ok(())
    }

    /// Notes an ordered batch lock that acquires every matching row at `place` in ascending identifier
    /// order in a single statement (such as revoking a device's jobs or archiving a tenant's rows).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a lock below `place` is held, or when `place` requires ascending key
    /// order and any row at `place` is already held.
    pub(crate) fn take_batch(&mut self, place: Place, hold: Hold) -> Result<(), Error> {
        self.check_batch(place)?;
        if self.held(place, ALL).is_none() {
            self.rows.push((place, ALL, hold));
        }
        Ok(())
    }

    /// Notes one individual row locked by a batch statement already recorded with [`Held::take_batch`], so
    /// subsequent guarded statements at lower places can prove via [`Held::require_exclusive`] or
    /// [`Held::require_held`] that this specific row is held while keeping the `ALL` sentinel in place.
    pub(crate) fn note_batch_row(&mut self, place: Place, key: Uuid, hold: Hold) {
        debug_assert!(self.held(place, ALL).is_some_and(|have| have >= hold));
        if self.held(place, key).is_none() {
            self.rows.push((place, key, hold));
        }
    }

    /// Notes an operator this transaction is about to insert: the address, which is what another
    /// transaction can hold or wait for, and the new row, which is this transaction's own.
    ///
    /// The address has its turn late, after every row and before the heads, so an operator is inserted
    /// when the transaction holds every other row it will take: a row asked for afterwards is refused,
    /// unless it is a head or a row made for the new operator. The new row has no turn among operators'
    /// rows, whichever identifier is the lower, and is noted as held exclusively, so that it is the guard of
    /// the rows made for it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a head is already held.
    pub(crate) fn make_operator(&mut self, operator: Uuid) -> Result<(), Error> {
        // The address is noted by the operator it is for: a second one made later has a turn of its own.
        self.take(Place::OperatorAddress, operator, Hold::Exclusive)?;
        if self.held(Place::Operator, operator).is_none() {
            self.rows.push((Place::Operator, operator, Hold::Exclusive));
        }
        self.made.push(operator);
        Ok(())
    }

    /// Notes a change of an operator's e-mail address, which waits as a new operator's insert does: at the
    /// unique index, for another transaction that holds the same address and has not committed. The
    /// statement also takes a stronger lock on the row than this list knows, whatever it says (MT-95,
    /// "Statements that are stronger by themselves").
    ///
    /// The address has the turn a new operator's has, after every row and before the heads, so it is
    /// changed when the transaction holds every other row it will take: a lock asked for afterwards is
    /// refused, unless it is a head. The row is not this transaction's own making, so it must hold it
    /// already, exclusively, and nothing is excused afterwards as the rows made for a new operator are.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator's row is not held exclusively, and when a head is
    /// already held.
    pub(crate) fn change_address(&mut self, operator: Uuid) -> Result<(), Error> {
        self.require_exclusive(Place::Operator, operator)?;
        // A second change of one operator's address finds its turn noted, and a turn that is held is asked
        // for again freely. The wait is a new one each time, though, so it is refused after a head here
        // and not left to `take`: whoever holds an address asks for the head, and must not find it held by
        // a transaction that waits at that address.
        if self.rows.iter().any(|(at, _, _)| *at > Place::OperatorAddress) {
            return Err(out_of_order("an address would be changed after a head is held"));
        }
        self.take(Place::OperatorAddress, operator, Hold::Exclusive)
    }

    /// Checks that no audit chain head (places 14–15) is held before inserting a new row that has no lock
    /// turn of its own (MT-95, MT-99).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when a tenant or platform audit chain head is already held.
    pub(crate) fn check_before_heads(&self) -> Result<(), Error> {
        if self.rows.iter().any(|(at, _, _)| *at >= Place::TenantHead) {
            return Err(out_of_order("an insert cannot follow a lock on an audit chain head"));
        }
        Ok(())
    }

    /// Where the record stands, for a transaction that sets a savepoint.
    pub(crate) fn mark(&self) -> usize {
        self.rows.len()
    }

    /// Takes back the notes of the locks taken since [`Held::mark`]: the transaction went back to its
    /// savepoint, which gave them up (MT-99).
    pub(crate) fn rewind(&mut self, mark: usize) {
        self.rows.truncate(mark);
    }

    /// Takes back the note of a lock that the statement did not get: one that asked without waiting and
    /// was given no row holds nothing.
    fn forget(&mut self, place: Place, key: Uuid) {
        self.rows.retain(|(at, of, _)| !(*at == place && *of == key));
    }

    /// Requires that this transaction already holds a row in at least `min` mode: the guard of the rows
    /// below it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when it does not.
    pub(crate) fn require_held(&self, place: Place, key: Uuid, min: Hold) -> Result<(), Error> {
        match self.held(place, key) {
            Some(have) if have >= min => Ok(()),
            _ => Err(out_of_order("a guarded row would be changed without its guard")),
        }
    }

    /// Requires that this transaction already holds a row exclusively: the guard of the rows below it.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when it does not.
    pub(crate) fn require_exclusive(&self, place: Place, key: Uuid) -> Result<(), Error> {
        self.require_held(place, key, Hold::Exclusive)
    }
}

/// Locks an operator's row, exclusively, and reads it. `None` when there is no such operator. An
/// operator's row has no sharer (MT-95, Q-79): whoever asks for it waits for everyone who asked before.
pub(crate) async fn lock_operator(
    connection: &mut PgConnection,
    held: &mut Held,
    operator: Uuid,
) -> Result<Option<Operator>, Error> {
    held.take(Place::Operator, operator, Hold::Exclusive)?;
    let row = sqlx::query!(
        r#"SELECT id, email, display_name, is_super_admin, disabled_at IS NOT NULL AS "disabled!"
           FROM app.operators
           WHERE id = $1
           FOR NO KEY UPDATE"#,
        operator
    )
    .fetch_optional(&mut *connection)
    .await?;
    Ok(row.map(|row| Operator {
        id: convert::id(row.id),
        email: row.email,
        display_name: row.display_name,
        is_super_admin: row.is_super_admin,
        disabled: row.disabled,
    }))
}

/// A session's row as it reads under its lock.
struct SessionRow {
    operator: Uuid,
    created_ms: i64,
    expires_ms: i64,
    last_seen_ms: Option<i64>,
    step_up_ms: Option<i64>,
    revoked: bool,
}

/// Locks a session's row, exclusively, and reads it. A session's row has no sharer either.
async fn lock_session(
    connection: &mut PgConnection,
    held: &mut Held,
    session: Uuid,
) -> Result<Option<SessionRow>, Error> {
    held.take(Place::Session, session, Hold::Exclusive)?;
    let row = sqlx::query_as!(
        SessionRow,
        r#"SELECT operator_id AS operator,
                  (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                  (extract(epoch FROM last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                  (extract(epoch FROM step_up_at) * 1000)::bigint AS "step_up_ms?",
                  revoked_at IS NOT NULL AS "revoked!"
           FROM app.sessions
           WHERE id = $1
           FOR NO KEY UPDATE"#,
        session
    )
    .fetch_optional(&mut *connection)
    .await?;
    Ok(row)
}

fn session_from(id: Uuid, operator: Operator, row: &SessionRow) -> Result<Session, Error> {
    Ok(Session {
        id: convert::id(id),
        operator,
        created_ms: convert::unsigned(row.created_ms)?,
        expires_ms: convert::unsigned(row.expires_ms)?,
        last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
        step_up_ms: row.step_up_ms.map(convert::unsigned).transpose()?,
    })
}

/// Locks the rows of whoever is acting, the operator's and then the session's, both exclusively, and reads
/// both under the locks. The first of the pair is `None` when the session cannot act: there is no such
/// operator or session, the session is another operator's or is revoked, or the operator is disabled. The
/// locks that could be taken are held all the same, until the transaction ends.
///
/// `other` is a second operator, whom the change is made to. A session's row comes after every operator's
/// in MT-95's list, so that operator's row is taken here and not afterwards: before the actor's when its
/// identifier is the lower, and between the actor's row and the session's when it is the higher. The second
/// of the pair is that operator as their row reads under its lock, or `None` when `other` is `None` or names
/// nobody. When `other` is the actor, the one row is taken once.
pub(crate) async fn lock_actor(
    connection: &mut PgConnection,
    held: &mut Held,
    operator: Uuid,
    session: Uuid,
    other: Option<Uuid>,
) -> Result<(Option<Session>, Option<Operator>), Error> {
    let mut target = None;
    if let Some(other) = other.filter(|other| *other < operator) {
        target = lock_operator(connection, held, other).await?;
    }
    let found = lock_operator(connection, held, operator).await?;
    if other == Some(operator) {
        target.clone_from(&found);
    }
    if let Some(other) = other.filter(|other| *other > operator) {
        target = lock_operator(connection, held, other).await?;
    }
    let row = lock_session(connection, held, session).await?;
    let actor = match (found, row) {
        (Some(found), Some(row)) if !found.disabled && !row.revoked && row.operator == operator => {
            Some(session_from(session, found, &row)?)
        }
        _ => None,
    };
    Ok((actor, target))
}

/// Locks one session's row, with no row of its operator: what a renewal does, which changes that one row
/// and waits for nothing else. `None` when the session does not exist or is revoked. Whether its operator
/// is disabled is not read: a disabled operator's session is refused wherever it is used.
pub(crate) async fn lock_session_alone(
    connection: &mut PgConnection,
    held: &mut Held,
    session: Uuid,
) -> Result<Option<LockedSession>, Error> {
    let row = lock_session(connection, held, session).await?;
    row.filter(|row| !row.revoked)
        .map(|row| {
            Ok(LockedSession {
                created_ms: convert::unsigned(row.created_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
                last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
            })
        })
        .transpose()
}

/// What a renewal found when it asked for its session's row without waiting (MT-95, "A renewal is a
/// transaction of its own").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renewable {
    /// The row is this transaction's, and the session is not revoked: its times, for the renewal to judge
    /// against a clock it reads now.
    Times(LockedSession),
    /// The row is this transaction's, and the session is revoked: it has ended.
    Revoked,
    /// No row came. Another transaction holds it, or the session is gone: a statement that waits for
    /// nothing cannot tell the two apart. Nothing is held, and nothing may be written.
    NotNow,
}

/// Asks for one session's row without waiting, with no row of its operator: what a renewal does. A row
/// that another transaction holds exclusively or is changing is not waited for. A foreign key's check of
/// the row does not hold it from this (`FOR NO KEY UPDATE`, MT-95, "The modes").
pub(crate) async fn lock_session_at_once(
    connection: &mut PgConnection,
    held: &mut Held,
    session: Uuid,
) -> Result<Renewable, Error> {
    held.take(Place::Session, session, Hold::Exclusive)?;
    let row = sqlx::query!(
        r#"SELECT (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                  (extract(epoch FROM last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                  revoked_at IS NOT NULL AS "revoked!"
           FROM app.sessions
           WHERE id = $1
           FOR NO KEY UPDATE SKIP LOCKED"#,
        session
    )
    .fetch_optional(&mut *connection)
    .await;
    let row = match row {
        Ok(Some(row)) => row,
        Ok(None) => {
            held.forget(Place::Session, session);
            return Ok(Renewable::NotNow);
        }
        Err(error) => {
            held.forget(Place::Session, session);
            return Err(error.into());
        }
    };
    if row.revoked {
        return Ok(Renewable::Revoked);
    }
    Ok(Renewable::Times(LockedSession {
        created_ms: convert::unsigned(row.created_ms)?,
        expires_ms: convert::unsigned(row.expires_ms)?,
        last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
    }))
}

/// The times of a session whose row is locked, for a renewal to judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedSession {
    /// When it was made.
    pub created_ms: u64,
    /// When it ends, whatever happens.
    pub expires_ms: u64,
    /// When it was last renewed.
    pub last_seen_ms: Option<u64>,
}

/// Reads the rows of whoever is acting with no lock, for a transaction that only reads on one snapshot.
/// `None` as [`lock_actor`] gives it.
pub(crate) async fn read_actor(
    connection: &mut PgConnection,
    operator: Uuid,
    session: Uuid,
) -> Result<Option<Session>, Error> {
    let row = sqlx::query!(
        r#"SELECT o.email, o.display_name, o.is_super_admin,
                  (extract(epoch FROM s.created_at) * 1000)::bigint AS "created_ms!",
                  (extract(epoch FROM s.expires_at) * 1000)::bigint AS "expires_ms!",
                  (extract(epoch FROM s.last_seen_at) * 1000)::bigint AS "last_seen_ms?",
                  (extract(epoch FROM s.step_up_at) * 1000)::bigint AS "step_up_ms?"
           FROM app.sessions AS s
           JOIN app.operators AS o ON o.id = s.operator_id
           WHERE s.id = $2 AND o.id = $1 AND s.revoked_at IS NULL AND o.disabled_at IS NULL"#,
        operator,
        session
    )
    .fetch_optional(&mut *connection)
    .await?;
    row.map(|row| {
        Ok(Session {
            id: convert::id(session),
            operator: Operator {
                id: convert::id(operator),
                email: row.email,
                display_name: row.display_name,
                is_super_admin: row.is_super_admin,
                disabled: false,
            },
            created_ms: convert::unsigned(row.created_ms)?,
            expires_ms: convert::unsigned(row.expires_ms)?,
            last_seen_ms: row.last_seen_ms.map(convert::unsigned).transpose()?,
            step_up_ms: row.step_up_ms.map(convert::unsigned).transpose()?,
        })
    })
    .transpose()
}

/// A tenant's row as it reads under its lock: whether it is archived. `None` when there is no such tenant.
pub(crate) async fn lock_tenant(
    connection: &mut PgConnection,
    held: &mut Held,
    tenant: Uuid,
    hold: Hold,
) -> Result<Option<bool>, Error> {
    held.take(Place::Tenant, tenant, hold)?;
    macro_rules! locked {
        ($mode:literal) => {
            sqlx::query_scalar!(
                r#"SELECT archived_at IS NOT NULL AS "archived!" FROM app.tenants WHERE id = $1 "# + $mode,
                tenant
            )
            .fetch_optional(&mut *connection)
            .await?
        };
    }
    Ok(match hold {
        Hold::Shared => locked!("FOR SHARE"),
        Hold::Exclusive => locked!("FOR NO KEY UPDATE"),
    })
}

/// The role an operator holds in a tenant, with its row locked shared: the actor's own. `None` when they
/// hold none.
pub(crate) async fn lock_role(
    connection: &mut PgConnection,
    held: &mut Held,
    tenant: Uuid,
    operator: Uuid,
) -> Result<Option<Role>, Error> {
    // Under the tenant's row held exclusively no role's row can change, and this transaction may be about to
    // change this very row: it is then read and not locked, so that nothing is strengthened later.
    if held.held(Place::Tenant, tenant) == Some(Hold::Exclusive) {
        let role = sqlx::query_scalar!(
            "SELECT role FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2",
            tenant,
            operator
        )
        .fetch_optional(&mut *connection)
        .await?;
        return role.as_deref().map(Role::from_tenant_role).transpose();
    }
    held.take(Place::Role, operator, Hold::Shared)?;
    let role = sqlx::query_scalar!(
        "SELECT role FROM app.operator_tenant_roles WHERE tenant_id = $1 AND operator_id = $2 FOR SHARE",
        tenant,
        operator
    )
    .fetch_optional(&mut *connection)
    .await?;
    role.as_deref().map(Role::from_tenant_role).transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> Uuid {
        Uuid::from_bytes([byte; 16])
    }

    fn refused(result: Result<(), Error>) -> bool {
        result.is_err_and(|error| error.kind() == ErrorKind::LockOrder)
    }

    #[test]
    fn mt_95_locks_are_taken_down_the_list_and_never_back_up_it() {
        // The whole list, top to bottom, in one transaction.
        let mut held = Held::default();
        let down = [
            Place::SignInCeremony,
            Place::PlatformState,
            Place::Operator,
            Place::Session,
            Place::SetupToken,
            Place::Ceremony,
            Place::Passkey,
            Place::Password,
            Place::Totp,
            Place::SaViewUse,
            Place::Tenant,
            Place::Role,
            Place::EnrollmentToken,
            Place::Device,
            Place::Job,
            Place::Site,
            Place::TenantSettings,
            Place::TenantScript,
            Place::TenantScriptVersion,
            Place::GlobalScript,
            Place::GlobalScriptVersion,
            Place::DeviceInventory,
            Place::DeviceRemoteAccessObservation,
            Place::DevicePatch,
            Place::DeviceBackupReport,
            Place::DeviceTrust,
            Place::DeviceTrustChange,
            Place::DeviceUpdate,
            Place::Policy,
            Place::PolicyAssignment,
            Place::CompiledPolicy,
            Place::Compliance,
            Place::Alert,
            Place::OperatorAddress,
            Place::TenantHead,
            Place::PlatformHead,
        ];
        for place in down {
            held.take(place, ONE, Hold::Exclusive).expect("in order");
        }
        // From the last place, every earlier one is refused, and nothing was noted for a refusal.
        for place in &down[..down.len() - 1] {
            assert!(refused(held.take(*place, id(9), Hold::Shared)), "{place:?} after the platform's head");
        }
        assert_eq!(held.rows.len(), down.len());

        // Every pair of places, in both orders: the one order passes and the other is refused.
        for (first_index, first) in down.iter().enumerate() {
            for second in &down[first_index + 1..] {
                let mut forward = Held::default();
                forward.take(*first, id(1), Hold::Shared).expect("the first lock");
                forward.take(*second, id(1), Hold::Shared).expect("a lock below it");
                let mut backward = Held::default();
                backward.take(*second, id(1), Hold::Shared).expect("the first lock");
                assert!(refused(backward.take(*first, id(1), Hold::Shared)), "{first:?} after {second:?}");
            }
        }
    }

    #[test]
    fn mt_95_two_operators_rows_are_taken_in_ascending_order_and_other_rows_of_a_kind_in_any() {
        let mut held = Held::default();
        held.take(Place::Operator, id(2), Hold::Shared).expect("the first operator");
        held.take(Place::Operator, id(5), Hold::Exclusive).expect("a later operator");
        assert!(refused(held.take(Place::Operator, id(3), Hold::Shared)));
        // Sessions and roles are serialized by the row above them, so their own order is free.
        held.take(Place::Session, id(7), Hold::Shared).expect("a session");
        held.take(Place::Session, id(1), Hold::Exclusive).expect("another session");
        held.take(Place::Role, id(9), Hold::Shared).expect("a role");
        held.take(Place::Role, id(4), Hold::Exclusive).expect("another role");
    }

    #[test]
    fn mt_95_a_held_lock_is_taken_again_freely_and_is_never_strengthened() {
        let mut held = Held::default();
        held.take(Place::Operator, id(1), Hold::Shared).expect("shared");
        held.take(Place::Session, id(2), Hold::Exclusive).expect("exclusive");
        held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the last lock");
        // Rows it holds are not waited for again, wherever the transaction has got to.
        held.take(Place::Operator, id(1), Hold::Shared).expect("the same row, the same mode");
        held.take(Place::Session, id(2), Hold::Shared).expect("the same row, a weaker mode");
        held.take(Place::Session, id(2), Hold::Exclusive).expect("the same row, the same mode");
        // Shared and then exclusive is how two transactions come to wait for each other.
        assert!(refused(held.take(Place::Operator, id(1), Hold::Exclusive)));
        assert_eq!(held.rows.len(), 3);
    }

    #[test]
    fn mt_95_a_new_operator_has_an_address_with_a_late_turn_and_a_row_with_none() {
        // After the actor's rows, whichever identifier is the lower: the new row is nobody's to wait for.
        for (actor, made) in [(id(5), id(2)), (id(2), id(5))] {
            let mut held = Held::default();
            held.take(Place::Operator, actor, Hold::Exclusive).expect("the actor's row");
            held.take(Place::Session, id(9), Hold::Exclusive).expect("the actor's session");
            held.make_operator(made).expect("after the actor's rows");
            // The new row is the guard of the rows made for it, and those have no turn either.
            held.require_exclusive(Place::Operator, made).expect("the maker holds the new row");
            held.take(Place::SetupToken, made, Hold::Exclusive).expect("a row made for the new operator");
            held.take(Place::Passkey, made, Hold::Exclusive).expect("another");
            held.take(Place::Password, made, Hold::Exclusive).expect("another");
            held.take(Place::Totp, made, Hold::Exclusive).expect("another");
            // Everything else has had its turn: the address came after it. The actor's own factor rows,
            // another operator's row, a session, the platform's one row and a row of a tenant are refused.
            assert!(refused(held.take(Place::SetupToken, actor, Hold::Exclusive)));
            assert!(refused(held.take(Place::Passkey, actor, Hold::Exclusive)));
            assert!(refused(held.take(Place::Password, actor, Hold::Exclusive)));
            assert!(refused(held.take(Place::Totp, actor, Hold::Exclusive)));
            assert!(refused(held.take(Place::Ceremony, id(6), Hold::Exclusive)));
            assert!(refused(held.take(Place::SignInCeremony, id(6), Hold::Exclusive)));
            assert!(refused(held.take(Place::Operator, id(7), Hold::Exclusive)));
            assert!(refused(held.take(Place::Session, id(8), Hold::Exclusive)));
            assert!(refused(held.take(Place::PlatformState, ONE, Hold::Exclusive)));
            assert!(refused(held.take(Place::Tenant, id(3), Hold::Shared)));
            assert!(refused(held.take(Place::Job, ONE, Hold::Exclusive)));
            // The rows it holds already are asked for again freely, and the heads are still to come.
            held.take(Place::Operator, actor, Hold::Exclusive).expect("held already");
            held.take(Place::Session, id(9), Hold::Exclusive).expect("held already");
            held.take(Place::TenantHead, ONE, Hold::Exclusive).expect("a head");
            held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the last lock");
        }

        // Created before the actor's rows, the actor's rows would be asked for after the address.
        let mut held = Held::default();
        held.make_operator(id(5)).expect("nothing is held yet");
        assert!(refused(held.take(Place::Operator, id(2), Hold::Exclusive)));
        assert!(refused(held.take(Place::Operator, id(7), Hold::Exclusive)));
        assert!(refused(held.take(Place::Session, id(9), Hold::Exclusive)));

        // The first operator of an instance: under the platform's one row, and then its own factor rows.
        let mut held = Held::default();
        held.take(Place::PlatformState, ONE, Hold::Exclusive).expect("place 1");
        held.make_operator(id(4)).expect("the first operator");
        held.take(Place::Password, id(4), Hold::Exclusive).expect("its password");
        held.take(Place::Totp, id(4), Hold::Exclusive).expect("its seed");
        held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the head");
        // No operator is made once a head is held.
        assert!(refused(held.make_operator(id(6))));
        // A second operator made by one transaction waits at one more address, and is its own as well.
        let mut held = Held::default();
        held.make_operator(id(4)).expect("one");
        held.make_operator(id(3)).expect("two");
        held.take(Place::Totp, id(3), Hold::Exclusive).expect("made for the second");
        held.take(Place::Password, id(4), Hold::Exclusive).expect("made for the first");
    }

    #[test]
    fn mt_95_a_changed_address_has_the_late_turn_and_needs_its_operators_row() {
        // The whole of a change one operator makes to another, whichever identifier is the lower: place 1,
        // both operators' rows, the actor's session, the other's sessions and setup token, then the address.
        for (actor, other) in [(id(5), id(2)), (id(2), id(5))] {
            let mut held = Held::default();
            held.take(Place::PlatformState, ONE, Hold::Exclusive).expect("place 1");
            held.take(Place::Operator, actor.min(other), Hold::Exclusive).expect("the lower operator");
            held.take(Place::Operator, actor.max(other), Hold::Exclusive).expect("the higher operator");
            held.take(Place::Session, id(9), Hold::Exclusive).expect("the actor's session");
            held.take(Place::Session, ONE, Hold::Exclusive).expect("the other's sessions");
            held.take(Place::SetupToken, other, Hold::Exclusive).expect("the other's setup token");
            held.change_address(other).expect("after every other row");
            // Nothing is the transaction's own making here: the operator's own rows are refused too.
            assert!(refused(held.take(Place::Passkey, other, Hold::Exclusive)));
            assert!(refused(held.take(Place::Password, other, Hold::Exclusive)));
            assert!(refused(held.take(Place::Totp, other, Hold::Exclusive)));
            assert!(refused(held.take(Place::Ceremony, id(6), Hold::Exclusive)));
            assert!(refused(held.take(Place::Operator, id(7), Hold::Exclusive)));
            assert!(refused(held.take(Place::Session, id(8), Hold::Exclusive)));
            assert!(refused(held.take(Place::Tenant, id(3), Hold::Shared)));
            assert!(refused(held.take(Place::Job, ONE, Hold::Exclusive)));
            // What it holds is asked for again freely, and so is the address; the heads are still to come.
            held.take(Place::Session, ONE, Hold::Exclusive).expect("held already");
            held.take(Place::SetupToken, other, Hold::Exclusive).expect("held already");
            held.change_address(other).expect("noted already");
            held.take(Place::TenantHead, ONE, Hold::Exclusive).expect("a head");
            held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the last lock");
        }

        // Without the operator's row, held exclusively, no address is changed, and nothing is noted.
        let mut held = Held::default();
        assert!(refused(held.change_address(id(4))));
        held.take(Place::Operator, id(4), Hold::Shared).expect("shared");
        assert!(refused(held.change_address(id(4))));
        held.take(Place::Operator, id(6), Hold::Exclusive).expect("another operator's row");
        assert!(refused(held.change_address(id(4))), "another operator's row is no guard");
        assert_eq!(held.rows.len(), 2);
        // Nor once a head is held: whoever holds an address asks for the head, so nobody waits at an
        // address while holding it. That holds for an address whose turn was noted before the head too:
        // a second change of it would wait anew.
        held.change_address(id(6)).expect("before the head");
        held.take(Place::TenantHead, ONE, Hold::Exclusive).expect("a head");
        assert!(refused(held.change_address(id(6))), "noted before, and asked for again after a head");
        let mut held = Held::default();
        held.take(Place::Operator, id(6), Hold::Exclusive).expect("an operator's row");
        held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the head");
        assert!(refused(held.change_address(id(6))));
        // Two addresses in one transaction: each has its own turn, in either order of identifier.
        let mut held = Held::default();
        held.take(Place::Operator, id(2), Hold::Exclusive).expect("one");
        held.take(Place::Operator, id(5), Hold::Exclusive).expect("two");
        held.change_address(id(5)).expect("the higher first");
        held.change_address(id(2)).expect("then the lower");
    }

    #[test]
    fn mt_95_a_sign_in_ceremony_comes_before_its_operator_and_after_nothing() {
        // The one exception: the ceremony, then the operator it turns out to name, then the rest in order.
        let mut held = Held::default();
        held.take(Place::SignInCeremony, id(8), Hold::Exclusive).expect("nothing is held yet");
        held.take(Place::Operator, id(2), Hold::Exclusive).expect("the operator of its response");
        held.take(Place::Passkey, id(2), Hold::Exclusive).expect("that operator's passkey");
        held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("the head");
        // Whoever holds an operator's row, a session's or the platform's one row never waits for one.
        for first in [Place::PlatformState, Place::Operator, Place::Session, Place::SetupToken, Place::Ceremony] {
            let mut held = Held::default();
            held.take(first, id(2), Hold::Exclusive).expect("the first lock");
            assert!(refused(held.take(Place::SignInCeremony, id(8), Hold::Exclusive)), "after {first:?}");
        }
        // A ceremony of a session has the list's place 5: after the actor's rows and a setup token.
        let mut held = Held::default();
        held.take(Place::Operator, id(2), Hold::Exclusive).expect("the actor");
        held.take(Place::Session, id(3), Hold::Exclusive).expect("the session");
        held.take(Place::Ceremony, id(8), Hold::Exclusive).expect("its ceremony");
        assert!(refused(held.take(Place::Session, ONE, Hold::Exclusive)), "a session after a ceremony");
        assert!(refused(held.take(Place::SetupToken, id(2), Hold::Exclusive)), "a token after a ceremony");
        held.take(Place::Passkey, id(2), Hold::Exclusive).expect("a factor");
    }

    #[test]
    fn mt_95_a_guarded_row_needs_its_guard_held_exclusively() {
        let mut held = Held::default();
        assert!(refused(held.require_exclusive(Place::Operator, id(1))));
        assert!(refused(held.require_held(Place::Tenant, id(3), Hold::Shared)));
        held.take(Place::Operator, id(1), Hold::Shared).expect("shared");
        assert!(refused(held.require_exclusive(Place::Operator, id(1))));
        held.take(Place::Tenant, id(3), Hold::Shared).expect("shared tenant");
        held.require_held(Place::Tenant, id(3), Hold::Shared).expect("shared satisfies shared");
        assert!(refused(held.require_exclusive(Place::Tenant, id(3))));
        let mut held = Held::default();
        held.take(Place::Tenant, id(3), Hold::Exclusive).expect("exclusive");
        held.require_held(Place::Tenant, id(3), Hold::Shared).expect("exclusive satisfies shared");
        held.require_exclusive(Place::Tenant, id(3)).expect("the guard is held");
        assert!(refused(held.require_exclusive(Place::Tenant, id(4))), "another tenant's row is no guard");
    }

    #[test]
    fn mt_95_places_7_10_11_and_13_enforce_ascending_order_and_batch_rules() {
        // Place 7 (SaViewUse) is always ordered by key, even under platform_state.
        let mut held = Held::default();
        held.take(Place::PlatformState, ONE, Hold::Exclusive).expect("place 1");
        held.take(Place::SaViewUse, id(5), Hold::Exclusive).expect("first");
        assert!(refused(held.take(Place::SaViewUse, id(3), Hold::Exclusive)));
        held.take(Place::SaViewUse, id(7), Hold::Exclusive).expect("ascending");

        // Places 10 (EnrollmentToken), 12 (Job) and 13 (Site, Alert, TenantScript, TenantScriptVersion):
        // ascending under shared tenant lock.
        for place in [
            Place::EnrollmentToken,
            Place::Job,
            Place::Site,
            Place::TenantSettings,
            Place::DeviceRemoteAccessObservation,
            Place::DevicePatch,
            Place::DeviceBackupReport,
            Place::DeviceTrust,
            Place::DeviceTrustChange,
            Place::DeviceUpdate,
            Place::Alert,
            Place::TenantScript,
            Place::TenantScriptVersion,
        ] {
            let mut held = Held::default();
            held.take(Place::Tenant, id(1), Hold::Shared).expect("shared tenant");
            held.take(place, id(5), Hold::Exclusive).expect("first");
            assert!(refused(held.take(place, id(3), Hold::Exclusive)), "{place:?} descending under shared tenant");
            assert!(refused(held.check_unknown_key(place)), "{place:?} unknown key after held row");
            assert!(refused(held.check_batch(place)), "{place:?} check_batch after held row");
            assert!(refused(held.take_batch(place, Hold::Exclusive)), "{place:?} batch after held row");
            held.take(place, id(7), Hold::Exclusive).expect("ascending");
        }

        // Under exclusive tenant lock, tenant-owned places 10, 12 and 13 are serialized by the tenant row,
        // so any order works.
        for place in [
            Place::EnrollmentToken,
            Place::Job,
            Place::Site,
            Place::TenantSettings,
            Place::DeviceRemoteAccessObservation,
            Place::DevicePatch,
            Place::DeviceBackupReport,
            Place::DeviceTrust,
            Place::DeviceTrustChange,
            Place::DeviceUpdate,
            Place::Alert,
            Place::TenantScript,
            Place::TenantScriptVersion,
        ] {
            let mut held = Held::default();
            held.take(Place::Tenant, id(1), Hold::Exclusive).expect("exclusive tenant");
            held.take(place, id(7), Hold::Exclusive).expect("first");
            held.take(place, id(2), Hold::Exclusive).expect("descending allowed under exclusive tenant");
        }

        // Global library rows at place 13 are ALWAYS ordered by key, even under exclusive tenant lock,
        // because no tenant's row serializes them (MT-95, MT-99).
        for place in [Place::GlobalScript, Place::GlobalScriptVersion] {
            for mode in [Hold::Shared, Hold::Exclusive] {
                let mut held = Held::default();
                held.take(Place::Tenant, id(1), mode).expect("tenant");
                held.take(place, id(5), Hold::Exclusive).expect("first global");
                assert!(refused(held.take(place, id(3), Hold::Exclusive)), "{place:?} descending under {mode:?}");
                held.take(place, id(8), Hold::Exclusive).expect("ascending global");
            }
        }

        // Place 11 (Device) is ALWAYS ordered, even under exclusive tenant lock (x_presence_flush holds no
        // tenant row, MT-95).
        for mode in [Hold::Shared, Hold::Exclusive] {
            let mut held = Held::default();
            held.take(Place::Tenant, id(1), mode).expect("tenant");
            held.take(Place::Device, id(5), Hold::Exclusive).expect("first device");
            assert!(refused(held.take(Place::Device, id(3), Hold::Exclusive)), "descending device under {mode:?}");
            assert!(refused(held.check_unknown_key(Place::Device)), "unknown device after held device");
            assert!(refused(held.take_batch(Place::Device, Hold::Exclusive)), "device batch after held device");
            held.take(Place::Device, id(8), Hold::Exclusive).expect("ascending device");
        }

        // After a batch lock at an ordered place, no individual row at that place may follow, while rows
        // actually locked by the batch can satisfy `require_exclusive` for guarded writes at lower places.
        let mut held = Held::default();
        held.take(Place::Tenant, id(1), Hold::Exclusive).expect("exclusive tenant");
        let mark = held.mark();
        held.take_batch(Place::Device, Hold::Exclusive).expect("ordered device batch");
        held.note_batch_row(Place::Device, id(5), Hold::Exclusive);
        held.require_exclusive(Place::Device, id(5)).expect("noted batch device satisfies guard");
        assert!(refused(held.require_exclusive(Place::Device, id(9))), "unnoted device does not satisfy guard");
        assert!(refused(held.take(Place::Device, id(9), Hold::Exclusive)));
        assert!(refused(held.take_batch(Place::Device, Hold::Exclusive)));
        held.take_batch(Place::Job, Hold::Exclusive).expect("jobs after devices");
        held.take_batch(Place::Alert, Hold::Exclusive).expect("alerts after jobs");
        held.take(Place::TenantHead, ONE, Hold::Exclusive).expect("tenant head");
        held.take(Place::PlatformHead, ONE, Hold::Exclusive).expect("platform head");
        held.rewind(mark);
        assert!(refused(held.require_exclusive(Place::Device, id(5))), "rewind drops batch rows too");
    }
}
