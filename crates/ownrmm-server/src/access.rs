//! What stands between a route and its handler: the session, the tenant, and the permission table (MT-64).
//!
//! Every route names an [`Access`] in the route table, and `gate` enforces it before the handler runs:
//!
//! - [`Access::Open`]: no operator session is asked for. `GET /healthz` and the sign-in itself, and every
//!   agent route, which authenticates a device in its own way.
//! - [`Access::Session`]: any signed-in operator, acting on their own session.
//! - [`Access::Action`]: one row of the permission table. The gate finds the session, opens the tenant the
//!   path names (or answers `404`, MT-65), and refuses a role the row says no to and a session without the
//!   step-up the row always demands. What the row makes depend on the request, the handler settles with
//!   [`Granted::confirm`], which is also the only way it gets at the operator and the tenant.
//!
//! A handler cannot skip the gate: its arguments are the values the gate made.
//!
//! **The gate proves nothing about the commit** (MT-95). A request waits after it: for its body, for a turn
//! at hashing, for a connection, for a row another transaction holds, for the audit chain's head. In any of
//! those waits its session can end, its operator be disabled or demoted, its role be taken away, its tenant
//! archived, its proof go stale. So a handler does not open a transaction itself. It asks for one here:
//!
//! - [`Cleared::platform_change`], [`Cleared::tenant_change`], [`Cleared::tenant_creation`] and
//!   [`Signed::change`] begin the transaction a change commits in. Each first takes the operator's turn
//!   (Q-83, `crate::turns`), so that of one operator's changes one has a connection and the rest wait in
//!   memory, in the order they asked. Each then takes the locks on the rows the authority rests on, in the
//!   order of MT-95, reads those rows again under the locks and the clock after them, and judges as the
//!   gate did. The actor's own rows are taken exclusively (Q-79): one operator's changes run one at a
//!   time, and a sign-out or a disabling waits for those that asked before it. [`Change::commit`] then
//!   locks the audit chain heads, which are the last locks, reads the clock once more and judges every
//!   limit of time against it, and only then commits. The turn is held until the transaction has ended,
//!   by its commit or its rollback, whatever becomes of the request.
//! - [`Cleared::platform_read`] and [`Cleared::tenant_read`] begin a transaction that only reads, on one
//!   snapshot: who is asking and what they are shown are read as of one moment, and no lock is taken.
//! - [`Cleared::platform_change_to`] is [`Cleared::platform_change`] for a change one operator makes to
//!   another: it takes both operators' rows, and the platform's one row first when the request could leave
//!   no usable `super_admin` (OA-7). The turn is the actor's alone.
//!
//! Whatever is refused there is answered as the gate would answer it at that moment.
//!
//! **A setup request has no session** (OA-29). Its token is its authentication, and [`setup_lookup`] and
//! [`FoundSetup::change`] are to it what the gate and a change's transaction are to a session: the token is
//! found and judged on the pool, before any turn; a good one takes its operator's turn, then that operator's
//! row and the token's, and is judged again under them; and [`Setup::commit`] judges it once more after the
//! last lock. A token that is refused at any of the three is one answer, and one `operator.setup_failed`
//! entry (OA-27, OA-28, OA-77).

use axum::RequestExt;
use axum::extract::{RawPathParams, Request};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;
use ownrmm_db::platform::{self, CeremonyBinding, Operator, Session, SetupRefusal, SetupToken, judge_setup_token};
use ownrmm_db::{AuditRecord, Hold, PlatformTx, Role, TenantScope, TenantTx, TerminalEndReason, TerminalFacts};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;

use crate::authz::{Action, Facts, Grant, Section, StepUp, Verdict, decide, role_outside_a_tenant};
use crate::client::ClientKey;
use crate::respond::Refusal;
use crate::session::{Limits, Signed, authenticate, database_refusal, renew};
use crate::state::{AppState, Listener, Shared};
use crate::terminals::{Judged, Moment};
use crate::turns::{Ends, Kept, Turn};

/// The name of the path parameter that names a route's tenant.
pub const TENANT_PARAMETER: &str = "tenant_id";

/// What a route asks of whoever calls it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// No operator session.
    Open,
    /// A signed-in operator.
    Session,
    /// A signed-in operator whom the permission table lets do this.
    Action(Action),
}

/// A request the gate let through for an [`Access::Action`] route, before the handler has said what the
/// row's conditions are for this request.
#[derive(Debug, Clone)]
pub struct Granted {
    signed: Signed,
    action: Action,
    role: Role,
    scope: Option<TenantScope>,
}

/// A request the gate and its handler let through: who is asking, for what, and in which tenant, as they
/// were when it arrived. It may open a transaction, which judges all of it again (MT-95).
#[derive(Debug, Clone)]
pub struct Cleared {
    /// The role the operator was judged by when the request arrived.
    pub role: Role,
    signed: Signed,
    action: Action,
    facts: Facts,
    scope: Option<TenantScope>,
}

/// What a session's rows said under a transaction's locks, kept to judge the limits of time once more
/// before the commit.
#[derive(Debug, Clone)]
struct Standing {
    session: Session,
    role: Role,
    needs_step_up: bool,
    limits: Limits,
}

impl Standing {
    /// Judges the limits of time at `now_ms`: the session's two, and the proof's when the action asks for
    /// one. The answers are the gate's.
    fn at(&self, now_ms: u64) -> Result<(), Refusal> {
        let session = &self.session;
        if !self.limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms) {
            return Err(Refusal::Unauthenticated);
        }
        if self.needs_step_up && self.limits.proof_until_ms(session.step_up_ms, now_ms).is_none() {
            return Err(Refusal::StepUpRequired);
        }
        Ok(())
    }

    /// Judges a role's row of the table for this request, and then the limits of time.
    fn decided(session: Session, action: Action, role: Role, facts: Facts, limits: Limits) -> Result<Self, Refusal> {
        match decide(action, role, facts) {
            Verdict::Denied => Err(Refusal::PermissionDenied),
            Verdict::Allowed { step_up } => Ok(Self { session, role, needs_step_up: step_up, limits }),
        }
    }
}

/// Takes an operator's turn and then begins a transaction that touches the platform's rows, in that order
/// and with nothing between (MT-95, "A turn before a connection"). The caller holds no connection.
///
/// # Errors
///
/// What [`crate::turns::Turns::take`] refuses with, or a database failure.
pub(crate) async fn platform_transaction(state: &Shared, operator: &Id) -> Result<Kept<PlatformTx>, Refusal> {
    let turn = state.turns.take(operator).await?;
    let tx = PlatformTx::begin(&state.db).await.map_err(|error| database_refusal(state, &error))?;
    Ok(Kept::new(tx, Some(turn)))
}

/// The same, for a transaction in a tenant.
async fn tenant_transaction(state: &Shared, scope: &TenantScope, operator: &Id) -> Result<Kept<TenantTx>, Refusal> {
    let turn = state.turns.take(operator).await?;
    let tx = scope.begin(&state.db).await.map_err(|error| database_refusal(state, &error))?;
    Ok(Kept::new(tx, Some(turn)))
}

/// A change in flight: its transaction, with the locks on the rows its authority rests on held and those
/// rows judged under them.
pub(crate) struct Change<T: Ends> {
    /// The transaction, with its operator's turn. The handler makes its change in it and records it with
    /// `audit`. Dropped without a commit, it is rolled back by a task that then lets the turn go.
    pub(crate) tx: Kept<T>,
    /// The wall clock, read after the locks were taken: the time of the change and of its audit entry.
    pub(crate) now_ms: u64,
    standing: Standing,
}

/// The outcome of [`Change::commit_ceremony_or_keep_turn`].
pub(crate) enum CeremonyCommit {
    /// The ceremony was still in its lifetime after the audit head lock and the change committed.
    Committed,
    /// The ceremony was outside `[begun_ms, expires_ms)` after the audit head lock; the transaction was
    /// rolled back and its operator's turn is returned so the caller can record a refusal without taking a
    /// second turn (MT-95).
    Expired(Turn),
}

impl<T: Ends> Change<T> {
    /// Commits the change, if its authority still holds when nothing is left to wait for (MT-95, "Before
    /// the commit"). The audit chain heads are locked, the clock is read again, and the session's limits
    /// and the proof's age are judged against it: a change that waited at any lock past a limit is refused
    /// here, and nothing of it is kept.
    ///
    /// # Errors
    ///
    /// The gate's answer for a session that has ended or a proof that has gone stale, or a database
    /// failure. In every case the transaction is rolled back.
    pub(crate) async fn commit(self, state: &Shared) -> Result<(), Refusal> {
        self.commit_checked(state, None, || {}, false).await
    }

    /// As [`Change::commit`], running a non-blocking `on_commit` hook inside the commit task immediately
    /// after PostgreSQL commits (`PR-110`, `MT-97`, `TM-6`).
    ///
    /// # Errors
    ///
    /// As [`Change::commit`]. On error, `on_commit` is not called.
    pub(crate) async fn commit_then<F>(self, state: &Shared, on_commit: F) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        self.commit_checked(state, None, on_commit, false).await
    }

    /// As [`Change::commit_then`], also running `on_commit` when `tx.finish()` returns an uncertain failure
    /// (for idempotent read-only wakeups such as `wake_policy` and `recompiler.request_sweep`, `MT-62`,
    /// `MT-115`, `PR-95`, `PR-175.3`). Never fires if authority/lock checks fail before `tx.finish()`.
    ///
    /// # Errors
    ///
    /// As [`Change::commit`].
    pub(crate) async fn commit_then_or_uncertain<F>(self, state: &Shared, on_commit: F) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        self.commit_checked(state, None, on_commit, true).await
    }

    /// [`Change::commit`], and also checks that the ceremony this request finished is still within its
    /// lifetime at the clock read after the last lock (OA-13, OA-77). The session's authority is judged
    /// first, so a session that ended or a proof that went stale while waiting still gets the gate's
    /// answer.
    ///
    /// # Errors
    ///
    /// As [`Change::commit`], and then `refusal` when the clock is outside `[begun_ms, expires_ms)`.
    pub(crate) async fn commit_ceremony(
        self,
        state: &Shared,
        begun_ms: u64,
        expires_ms: u64,
        refusal: Refusal,
    ) -> Result<(), Refusal> {
        self.commit_checked(state, Some((begun_ms, expires_ms, refusal)), || {}, false).await
    }

    /// As [`Change::commit_ceremony`], running a non-blocking `on_commit` hook inside the commit task
    /// immediately after PostgreSQL commits (`MT-112`, `OA-40`, `Q-58`).
    ///
    /// # Errors
    ///
    /// As [`Change::commit_ceremony`]. On error, `on_commit` is not called.
    pub(crate) async fn commit_ceremony_then<F>(
        self,
        state: &Shared,
        begun_ms: u64,
        expires_ms: u64,
        refusal: Refusal,
        on_commit: F,
    ) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        self.commit_checked(state, Some((begun_ms, expires_ms, refusal)), on_commit, false).await
    }

    /// [`Change::commit_ceremony`], returning the held [`Turn`] after rolling back when the ceremony is
    /// outside `[begun_ms, expires_ms)` at the last lock, so a caller that records a refusal in a fresh
    /// transaction does not take a second turn (MT-95, OA-13, OA-77).
    ///
    /// # Errors
    ///
    /// As [`Change::commit`] when the session ended, the proof went stale, or the database failed.
    pub(crate) async fn commit_ceremony_or_keep_turn(
        mut self,
        state: &Shared,
        begun_ms: u64,
        expires_ms: u64,
    ) -> Result<CeremonyCommit, Refusal> {
        self.tx.lock_heads().await.map_err(|error| database_refusal(state, &error))?;
        let now_ms = state.wall.now_ms();
        self.standing.at(now_ms)?;
        if now_ms < begun_ms || now_ms >= expires_ms {
            let turn = self.tx.rolled_back_keeping_turn().await.ok_or(Refusal::Internal)?;
            return Ok(CeremonyCommit::Expired(turn));
        }
        self.tx.commit(state).await?;
        Ok(CeremonyCommit::Committed)
    }

    async fn commit_checked<F>(
        mut self,
        state: &Shared,
        ceremony: Option<(u64, u64, Refusal)>,
        on_commit: F,
        run_on_uncertain: bool,
    ) -> Result<(), Refusal>
    where
        F: FnOnce() + Send + 'static,
    {
        self.tx.lock_heads().await.map_err(|error| database_refusal(state, &error))?;
        let now_ms = state.wall.now_ms();
        self.standing.at(now_ms)?;
        if let Some((begun_ms, expires_ms, refusal)) = ceremony
            && (now_ms < begun_ms || now_ms >= expires_ms)
        {
            // Finish the rollback before returning so a caller that records a refusal asks the pool for
            // nothing while holding an operator's row or turn (MT-95, OA-77).
            self.tx.rolled_back().await;
            return Err(refusal);
        }
        // From here the request's end cannot stop the commit, its post-commit hook or freeing the turn.
        if run_on_uncertain {
            self.tx.commit_then_or_uncertain(state, on_commit).await
        } else {
            self.tx.commit_then(state, on_commit).await
        }
    }

    /// Waits for the chains that this change appends to, which a commit does otherwise (MT-95, "Before the commit"). The clock
    /// and the limits of time are still judged by the commit.
    ///
    /// # Errors
    ///
    /// A database failure.
    pub(crate) async fn wait_for_the_chain(&mut self, state: &Shared) -> Result<(), Refusal> {
        self.tx.lock_heads().await.map_err(|error| database_refusal(state, &error))
    }

    /// The session as its row read under the lock.
    pub(crate) fn session(&self) -> &Session {
        &self.standing.session
    }

    /// The operator's role as read under the transaction's locks.
    pub(crate) fn role(&self) -> Role {
        self.standing.role
    }

    /// Re-judges this in-flight transaction against a stricter permission row after locking a target row
    /// (for example, running an unapproved library script version promotes to `Action::RunAdHocScript`,
    /// MT-71 / MT-99). Once `needs_step_up` becomes `true`, [`Change::commit`] re-checks proof age again
    /// after locking the audit chain head (MT-95).
    ///
    /// # Errors
    ///
    /// [`Refusal::PermissionDenied`], [`Refusal::StepUpRequired`] or [`Refusal::Unauthenticated`].
    pub(crate) fn rejudge(&mut self, action: Action, facts: Facts, state: &Shared) -> Result<(), Refusal> {
        match decide(action, self.standing.role, facts) {
            Verdict::Denied => Err(Refusal::PermissionDenied),
            Verdict::Allowed { step_up } => {
                self.standing.needs_step_up |= step_up;
                self.standing.at(state.wall.now_ms())
            }
        }
    }
}

/// A read-only tenant snapshot (`REPEATABLE READ, READ ONLY`) whose conditional permission cell depends on a
/// row read from that same snapshot (MT-64, MT-70, MT-88, MT-95).
pub(crate) struct ConditionalRead<T> {
    /// The read-only transaction.
    pub(crate) tx: T,
    /// The operator's role on this snapshot.
    pub(crate) role: Role,
    /// Whether the tenant was already archived on this snapshot (`MT-7`, `MT-112`).
    pub(crate) tenant_archived: bool,
    session: Session,
    action: Action,
    limits: Limits,
    scope: TenantScope,
}

impl<T> ConditionalRead<T> {
    /// Judges the conditional row on this snapshot using `facts` established from rows read inside `tx`.
    ///
    /// # Errors
    ///
    /// [`Refusal::PermissionDenied`], [`Refusal::StepUpRequired`] or [`Refusal::Unauthenticated`].
    pub(crate) fn confirm(&self, facts: Facts, state: &Shared) -> Result<(), Refusal> {
        Standing::decided(self.session.clone(), self.action, self.role, facts, self.limits)?.at(state.wall.now_ms())
    }

    /// The authenticated session as read on this snapshot.
    pub(crate) fn session(&self) -> &Session {
        &self.session
    }

    /// The session's lifetime/idle limits.
    pub(crate) const fn limits(&self) -> Limits {
        self.limits
    }

    /// The tenant scope opened for this snapshot.
    pub(crate) fn scope(&self) -> &TenantScope {
        &self.scope
    }
}

/// A transaction that only reads, on one snapshot, with whoever asks judged on that snapshot.
pub(crate) struct Reading<T> {
    /// The transaction.
    pub(crate) tx: T,
    /// The role the operator holds as of the snapshot.
    pub(crate) role: Role,
    /// Whether the tenant was archived on this snapshot (`false` for platform reads, `MT-7`, `MT-117`).
    pub(crate) tenant_archived: bool,
}

impl<T> Reading<T> {
    /// Checks the role on this snapshot when a view shows fields only to those who may perform another action.
    /// The route for that action checks permission again.
    pub(crate) fn could(&self, action: Action) -> bool {
        matches!(decide(action, self.role, Facts::none()), Verdict::Allowed { .. })
    }
}

impl Signed {
    /// Begins the transaction of a change an operator makes to their own session: a sign-out, a step-up.
    /// It locks the operator's row and the session's row, exclusively as every change does (MT-95, Q-79),
    /// reads both again and judges the session at a clock read after the locks. It waits there for the
    /// operator's changes that asked before it, and those that ask after it wait for it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unauthenticated`] when the session has ended, by any cause, or a database failure.
    pub(crate) async fn change(&self, state: &Shared) -> Result<Change<PlatformTx>, Refusal> {
        let turn = state.turns.take(&self.session.operator.id).await?;
        self.change_with_turn(state, turn).await
    }

    /// As [`Signed::change`], reusing the operator's turn this request already holds after rolling back its
    /// first transaction (MT-95: a request takes one turn at most).
    pub(crate) async fn change_with_turn(&self, state: &Shared, turn: Turn) -> Result<Change<PlatformTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let raw = PlatformTx::begin(&state.db).await.map_err(failed)?;
        let mut tx = Kept::new(raw, Some(turn));
        let session = tx
            .lock_actor(&self.session.operator.id, &self.session.id)
            .await
            .map_err(failed)?
            .ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing { session, role, needs_step_up: false, limits: self.limits() };
        standing.at(now_ms)?;
        Ok(Change { tx, now_ms, standing })
    }

    /// Begins a transaction that only reads the platform's rows for a signed-in operator, on one snapshot,
    /// and judges the session on that snapshot (MT-95, "Reads"). It takes no lock and no turn.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unauthenticated`] when the session has ended on the snapshot, or a database failure.
    pub(crate) async fn read(&self, state: &Shared) -> Result<PlatformTx, Refusal> {
        self.read_session(state).await.map(|(tx, _)| tx)
    }

    /// As [`Signed::read`], also returning the session as read on that snapshot so a caller that branches on
    /// `is_super_admin` (`GET /api/v1/fleet/devices`, MT-66, MT-95) can re-dispatch on a concurrent role change.
    pub(crate) async fn read_session(&self, state: &Shared) -> Result<(PlatformTx, Session), Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let mut tx = PlatformTx::begin_read(&state.db).await.map_err(failed)?;
        let session = tx
            .read_actor(&self.session.operator.id, &self.session.id)
            .await
            .map_err(failed)?
            .ok_or(Refusal::Unauthenticated)?;
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing { session: session.clone(), role, needs_step_up: false, limits: self.limits() };
        standing.at(state.wall.now_ms())?;
        Ok((tx, session))
    }
}

impl Granted {
    /// Settles the parts of the row that depend on the request, with what the handler established.
    ///
    /// # Errors
    ///
    /// [`Refusal::PermissionDenied`] when the role may act only under a condition that does not hold, and
    /// [`Refusal::StepUpRequired`] when the action needs a fresh proof this session does not have.
    pub fn confirm(self, facts: Facts) -> Result<Cleared, Refusal> {
        match decide(self.action, self.role, facts) {
            Verdict::Denied => Err(Refusal::PermissionDenied),
            Verdict::Allowed { step_up: true } if !self.signed.has_fresh_step_up() => Err(Refusal::StepUpRequired),
            Verdict::Allowed { .. } => {
                Ok(Cleared { role: self.role, signed: self.signed, action: self.action, facts, scope: self.scope })
            }
        }
    }

    /// Opens a single `REPEATABLE READ, READ ONLY` tenant snapshot for a route whose permission cell is
    /// conditional on a resource read from that snapshot (`ReadScriptText`, `ReadJobOutput`, MT-70, MT-88,
    /// MT-95). Re-judges live session, tenant visibility, and unconditional role denial (`Grant::No`) before
    /// the handler touches any target row; the handler then reads the target row and calls
    /// [`ConditionalRead::confirm`] with the established facts.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unauthenticated`], [`Refusal::NotFound`], [`Refusal::PermissionDenied`], or a database
    /// failure.
    pub(crate) async fn begin_tenant_read(self, state: &Shared) -> Result<ConditionalRead<TenantTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let scope = self.scope.as_ref().ok_or(Refusal::Internal)?;
        let operator_id = &self.signed.session.operator.id;
        let session_id = &self.signed.session.id;
        let limits = self.signed.limits();
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session = tx.read_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms) {
            return Err(Refusal::Unauthenticated);
        }
        let tenant = tx.tenant().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        let role = if session.operator.is_super_admin {
            Role::SuperAdmin
        } else if tenant.archived {
            return Err(Refusal::NotFound);
        } else {
            tx.operator_role(operator_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?
        };
        if self.action.row().grant(role) == Grant::No {
            return Err(Refusal::PermissionDenied);
        }
        Ok(ConditionalRead {
            tx,
            role,
            tenant_archived: tenant.archived,
            session,
            action: self.action,
            limits,
            scope: scope.clone(),
        })
    }
}

impl Cleared {
    /// The operator, as their row read when the request arrived.
    #[must_use]
    pub fn operator(&self) -> &Operator {
        &self.signed.session.operator
    }

    /// The session's identifier.
    #[must_use]
    pub fn session_id(&self) -> &Id {
        &self.signed.session.id
    }

    /// The tenant the route's path named, which the operator could open when the request arrived.
    ///
    /// # Errors
    ///
    /// [`Refusal::Internal`] for a route whose action is not a tenant's: a mistake in the route table, which
    /// a test of the table refuses.
    pub fn scope(&self) -> Result<&TenantScope, Refusal> {
        self.scope.as_ref().ok_or(Refusal::Internal)
    }

    fn ids(&self) -> (&Id, &Id) {
        (&self.signed.session.operator.id, &self.signed.session.id)
    }

    /// Begins the transaction of a change to the platform's rows, or to the operator's own account, and
    /// judges the request again under its locks (MT-95). The actor's rows are held exclusively, so the
    /// change may go on to change the operator's factors or end other sessions of theirs.
    ///
    /// # Errors
    ///
    /// The gate's answers, as of now: [`Refusal::Unauthenticated`] for a session that has ended,
    /// [`Refusal::PermissionDenied`] for a role that may not, [`Refusal::StepUpRequired`] for a proof that
    /// is missing or stale; or a database failure.
    pub(crate) async fn platform_change(&self, state: &Shared) -> Result<Change<PlatformTx>, Refusal> {
        self.platform_change_inner(state, false).await
    }

    /// As [`Cleared::platform_change`], taking `platform_state` (place 1) **before** the actor's rows (places
    /// 2–3), for routes whose change moves a platform counter such as `global_policy_version` (`MT-95`,
    /// `MT-119`, `P1.2m`).
    ///
    /// # Errors
    ///
    /// As [`Cleared::platform_change`].
    pub(crate) async fn platform_change_under_state(&self, state: &Shared) -> Result<Change<PlatformTx>, Refusal> {
        self.platform_change_inner(state, true).await
    }

    async fn platform_change_inner(
        &self,
        state: &Shared,
        lock_state_first: bool,
    ) -> Result<Change<PlatformTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let mut tx = platform_transaction(state, operator_id).await?;
        if lock_state_first {
            tx.lock_platform_state().await.map_err(failed)?;
        }
        let session = tx.lock_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        // The clock is read after the locks, and so after every wait for them.
        let now_ms = state.wall.now_ms();
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing::decided(session, self.action, role, self.facts, self.signed.limits())?;
        standing.at(now_ms)?;
        Ok(Change { tx, now_ms, standing })
    }

    /// Begins the transaction of a change this operator makes to another operator, `other`, and judges the
    /// request again under its locks (MT-95, OA-77). The turn is the actor's alone: a disabling, a demotion
    /// or a recovery does not queue behind the requests of the operator it is made to, and meets at that
    /// operator's row the one change that is in flight.
    ///
    /// `could_leave_no_super_admin` is decided from the request alone, before any row is read: a change
    /// whose body says `disabled: true` or `is_super_admin: false`, and an issue whose body says
    /// `recover: true` (OA-7). Such a request takes the platform's one row first, so that two of them cannot
    /// both count a `super_admin` the other is about to take away. Then come both operators' rows, in
    /// ascending order of identifier, and the actor's session's row.
    ///
    /// The actor is judged before the other operator is looked at: a request that lost its authority while
    /// it waited is answered as the gate would answer it now, and only one whose authority stands learns
    /// whether the operator exists (OA-23). The second of the pair is that operator's row as it reads under
    /// its lock.
    ///
    /// # Errors
    ///
    /// As [`Cleared::platform_change`], and then [`Refusal::NotFound`] when `other` names no operator.
    pub(crate) async fn platform_change_to(
        &self,
        state: &Shared,
        other: &Id,
        could_leave_no_super_admin: bool,
    ) -> Result<(Change<PlatformTx>, Operator), Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let mut tx = platform_transaction(state, operator_id).await?;
        if could_leave_no_super_admin {
            tx.lock_platform_state().await.map_err(failed)?;
        }
        let (session, other) = tx.lock_actor_and(operator_id, session_id, other).await.map_err(failed)?;
        let session = session.ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing::decided(session, self.action, role, self.facts, self.signed.limits())?;
        standing.at(now_ms)?;
        let other = other.ok_or(Refusal::NotFound)?;
        Ok((Change { tx, now_ms, standing }, other))
    }

    /// Begins the transaction of a change inside the tenant the path named, and judges the request again
    /// under its locks (MT-95): the actor's rows, then the tenant's row, then the actor's role. `tenant` is
    /// how the tenant's row is held: shared for an ordinary change, exclusive for one that changes anyone's
    /// role there.
    ///
    /// # Errors
    ///
    /// The gate's answers, as of now: [`Refusal::Unauthenticated`]; [`Refusal::NotFound`] for a tenant that
    /// is gone, or archived, or in which the operator holds no role any more (MT-65);
    /// [`Refusal::PermissionDenied`]; [`Refusal::StepUpRequired`]. [`Refusal::Conflict`] for a
    /// `super_admin`'s change to an archived tenant, which they may still read (MT-7). Or a database
    /// failure.
    pub(crate) async fn tenant_change(&self, state: &Shared, tenant: Hold) -> Result<Change<TenantTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let scope = self.scope()?;
        if scope.is_read_only() {
            // Archived when the request arrived, and an archive is not undone. A transaction in it can only
            // read, so the request is judged as a read is, and then refused as a change. It takes no turn:
            // it takes no operator's row.
            self.tenant_read(state).await?;
            return Err(Refusal::Conflict);
        }
        let (operator_id, session_id) = self.ids();
        let mut tx = tenant_transaction(state, scope, operator_id).await?;
        let session = tx.lock_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let limits = self.signed.limits();
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        let archived = tx.lock_tenant(tenant).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        let now_ms = state.wall.now_ms();
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms) {
            return Err(Refusal::Unauthenticated);
        }
        let role = if session.operator.is_super_admin {
            if archived {
                // Re-judge role and proof before returning `409 conflict` so a stale proof still gets
                // `403 step_up_required` (MT-95).
                Standing::decided(session, self.action, Role::SuperAdmin, self.facts, limits)?.at(now_ms)?;
                return Err(Refusal::Conflict);
            }
            Role::SuperAdmin
        } else {
            // An archived tenant's roles stay as they were and are ignored (MT-7).
            if archived {
                return Err(Refusal::NotFound);
            }
            tx.lock_role(operator_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?
        };
        let standing = Standing::decided(session, self.action, role, self.facts, limits)?;
        standing.at(now_ms)?;
        Ok(Change { tx, now_ms, standing })
    }

    /// Begins the transaction that creates a tenant, in the scope of the tenant to be (MT-43). There is no
    /// tenant's row to lock yet: the actor's rows are locked and judged, as for any change to the platform.
    ///
    /// # Errors
    ///
    /// As [`Cleared::platform_change`].
    pub(crate) async fn tenant_creation(
        &self,
        state: &Shared,
        scope: &TenantScope,
    ) -> Result<Change<TenantTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let mut tx = tenant_transaction(state, scope, operator_id).await?;
        let session = tx.lock_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing::decided(session, self.action, role, self.facts, self.signed.limits())?;
        standing.at(now_ms)?;
        Ok(Change { tx, now_ms, standing })
    }

    /// Begins the transaction that archives a tenant (`POST /api/v1/tenants/{tenant_id}/archive`, MT-95,
    /// MT-97, MT-100, MT-105).
    ///
    /// `Archive a tenant` sits in the platform section of the permission table, so the gate checked
    /// `is_super_admin` and fresh step-up without consulting `{tenant_id}`. Here the server resolves
    /// `tenant` on the pool before taking the operator's turn (MT-95, "A lookup before a turn is a read on
    /// the pool"), re-judges the actor's authority first whenever the tenant is missing or already archived
    /// (so a lost session, demotion or stale proof never returns `404` or `409`), and otherwise takes the
    /// operator's turn, locks the actor's rows exclusively, re-judges `super_admin` and step-up before
    /// waiting on place 8, locks the tenant's row exclusively, and re-judges every time limit against the
    /// clock read after that lock.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unauthenticated`], [`Refusal::PermissionDenied`] or [`Refusal::StepUpRequired`] when the
    /// actor's authority no longer holds; [`Refusal::NotFound`] when `tenant` does not exist;
    /// [`Refusal::Conflict`] when `tenant` is already archived; or a database failure.
    pub(crate) async fn tenant_archive(&self, state: &Shared, tenant: &Id) -> Result<Change<TenantTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let scope = TenantScope::for_operator(&state.db, operator_id, tenant).await.map_err(failed)?;
        let Some(scope) = scope else {
            // Either the tenant does not exist or the operator lost authority since the gate. Judge the
            // actor on a read snapshot first so `401`/`403` takes precedence over `404` (MT-95).
            self.platform_read(state).await?;
            return Err(Refusal::NotFound);
        };
        if scope.is_read_only() {
            // Already archived, and an archive is irreversible (MT-7). Re-judge authority on a read
            // snapshot first so a stale proof or ended session gets `401`/`403` rather than `409`.
            self.platform_read(state).await?;
            return Err(Refusal::Conflict);
        }
        let mut tx = tenant_transaction(state, &scope, operator_id).await?;
        let session = tx.lock_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        // Judge role and proof before waiting on the tenant's exclusive lock (place 8).
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing::decided(session, self.action, role, self.facts, self.signed.limits())?;
        standing.at(state.wall.now_ms())?;
        let archived = tx.lock_tenant(Hold::Exclusive).await.map_err(failed)?;
        // Read the clock after all waits and judge every time limit again (MT-95).
        let now_ms = state.wall.now_ms();
        standing.at(now_ms)?;
        match archived {
            None => Err(Refusal::NotFound),
            Some(true) => Err(Refusal::Conflict),
            Some(false) => Ok(Change { tx, now_ms, standing }),
        }
    }

    /// Begins a transaction that only reads the platform's rows, on one snapshot, and judges the request
    /// on that snapshot (MT-95, "Reads"). It is the request's last wait, and it takes no lock.
    ///
    /// # Errors
    ///
    /// The gate's answers, as of the snapshot, or a database failure.
    pub(crate) async fn platform_read(&self, state: &Shared) -> Result<Reading<PlatformTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let mut tx = PlatformTx::begin_read(&state.db).await.map_err(failed)?;
        let session = tx.read_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        Standing::decided(session, self.action, role, self.facts, self.signed.limits())?.at(now_ms)?;
        Ok(Reading { tx, role, tenant_archived: false })
    }

    /// [`Cleared::tenant_read`] in one tenant, for a route of the platform that looks at one after another (`WU-125`). The
    /// operator is judged again on each snapshot. `None` for a tenant that is gone or archived by now.
    ///
    /// # Errors
    ///
    /// As [`Cleared::tenant_read`].
    pub(crate) async fn read_in(&self, state: &Shared, tenant: &Id) -> Result<Option<TenantTx>, Refusal> {
        let scope = TenantScope::for_operator(&state.db, &self.signed.session.operator.id, tenant)
            .await
            .map_err(|error| database_refusal(state, &error))?;
        let Some(scope) = scope else {
            // The tenant is gone, or the operator may no longer look at every tenant. That is said, and not passed over.
            self.platform_read(state).await?;
            return Ok(None);
        };
        let reading = Self { scope: Some(scope), ..self.clone() }.tenant_read(state).await?;
        Ok((!reading.tenant_archived).then_some(reading.tx))
    }

    /// Begins a transaction that only reads inside the tenant the path named, on one snapshot, and judges
    /// the request on that snapshot: the session, the tenant and the role are read as of the moment the
    /// rest is read.
    ///
    /// # Errors
    ///
    /// The gate's answers, as of the snapshot, or a database failure.
    pub(crate) async fn tenant_read(&self, state: &Shared) -> Result<Reading<TenantTx>, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let mut tx = self.scope()?.begin_read(&state.db).await.map_err(failed)?;
        let session = tx.read_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let tenant = tx.tenant().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        let role = if session.operator.is_super_admin {
            Role::SuperAdmin
        } else if tenant.archived {
            return Err(Refusal::NotFound);
        } else {
            tx.operator_role(operator_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?
        };
        let now_ms = state.wall.now_ms();
        Standing::decided(session, self.action, role, self.facts, self.signed.limits())?.at(now_ms)?;
        Ok(Reading { tx, role, tenant_archived: tenant.archived })
    }
}

/// Whom and what an open terminal rests on, for as long as it is open (`RT-9`, `RT-17`). It is made once, when the terminal is
/// opened, and nothing in it changes.
#[derive(Debug, Clone)]
pub(crate) struct TerminalAuthority {
    /// The tenant.
    pub(crate) scope: TenantScope,
    /// The operator.
    pub(crate) operator: Id,
    /// Their session.
    pub(crate) session: Id,
    /// The role that it was opened with (`RT-9`, item 2).
    pub(crate) role: Role,
    /// The device.
    pub(crate) device: Id,
    /// The terminal.
    pub(crate) terminal: Id,
    /// The epoch of this server when it was opened.
    pub(crate) epoch: u64,
    /// The limits of a session.
    pub(crate) limits: Limits,
}

/// What a judgement of an open terminal found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalVerdict {
    /// It may go on.
    Stands(Judged),
    /// It may not, for this reason.
    Falls(TerminalEndReason),
    /// Another server is the active one, or it has ended this terminal's row. This one records nothing (`RT-48`).
    NotOurs,
    /// Nobody could say.
    Unknown,
}

impl TerminalAuthority {
    /// Judges the facts in the order of `MT-242`, item 1. `now_ms` is the wall clock.
    fn judge(&self, facts: &TerminalFacts, now_ms: u64) -> Result<u64, TerminalVerdict> {
        use TerminalEndReason as Why;
        let falls = |why| Err(TerminalVerdict::Falls(why));
        let Some(operator) = facts.operator else { return falls(Why::OperatorChanged) };
        if operator.disabled || operator.is_super_admin != (self.role == Role::SuperAdmin) {
            return falls(Why::OperatorChanged);
        }
        let Some(session) = facts.session.filter(|session| !session.revoked) else { return falls(Why::SignedOut) };
        if !self.limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms) {
            return falls(Why::SessionExpired);
        }
        if facts.tenant_archived {
            return falls(Why::TenantArchived);
        }
        // The role that the terminal was opened with, or a higher one: a technician who became an admin goes on.
        let role = if operator.is_super_admin { Some(Role::SuperAdmin) } else { facts.role };
        let still_holds = match self.role {
            Role::SuperAdmin => role == Some(Role::SuperAdmin),
            Role::TenantAdmin => role == Some(Role::TenantAdmin),
            Role::Technician => matches!(role, Some(Role::TenantAdmin | Role::Technician)),
            Role::Auditor => false,
        };
        if !still_holds {
            return falls(Why::RoleLost);
        }
        if self.role == Role::Technician && !facts.technician_terminals {
            return falls(Why::TerminalsDisabled);
        }
        if facts.signed_script_mode {
            return falls(Why::SignedMode);
        }
        match facts.device {
            Some(device) if device.revoked => return falls(Why::DeviceRevoked),
            Some(device) if device.agent_removed => return falls(Why::AgentRemoved),
            Some(_) => {}
            None => return falls(Why::DeviceRevoked),
        }
        if facts.epoch != self.epoch {
            return Err(TerminalVerdict::NotOurs);
        }
        let idle_ends = session.last_seen_ms.unwrap_or(session.created_ms).saturating_add(self.limits.idle_ms());
        Ok(idle_ends.min(session.expires_ms))
    }

    /// `at` dates it, and `now_ms` is the wall clock as it was read after the facts. `needs_row` is false for a shell that has
    /// exited: its row is ended while its last output is still on its way (`RT-12`, item 1).
    fn verdict(&self, facts: &TerminalFacts, at: Moment, now_ms: u64, needs_row: bool) -> TerminalVerdict {
        match self.judge(facts, now_ms) {
            Ok(_) if needs_row && !facts.is_open => TerminalVerdict::NotOurs,
            Ok(session_ends_ms) => TerminalVerdict::Stands(Judged { at, session_ends_ms }),
            Err(verdict) => verdict,
        }
    }

    /// What fell since the gate, for a terminal that is not opened for another reason (`RT-48`).
    pub(crate) async fn what_fell(&self, state: &Shared) -> Option<TerminalEndReason> {
        match tokio::time::timeout(state.bounds.stream_auth_recheck_interval, self.look(state, true)).await {
            Ok(TerminalVerdict::Falls(why)) => Some(why),
            _ => None,
        }
    }

    /// Judges an open terminal on a snapshot, without a lock and without a turn (`RT-9`). It is dated before the snapshot, and
    /// the session's limits are judged by a reading after it: a renewal in between is not a clock that went back.
    pub(crate) async fn look(&self, state: &Shared, has_exited: bool) -> TerminalVerdict {
        let at = Moment::now(state);
        let read = async {
            let mut tx = self.scope.begin_read(&state.db).await?;
            tx.terminal_facts(&self.operator, &self.session, &self.device, Some(&self.terminal)).await
        };
        match read.await {
            Ok(facts) => self.verdict(&facts, at, state.wall.now_ms(), !has_exited),
            Err(error) => {
                database_refusal(state, &error);
                TerminalVerdict::Unknown
            }
        }
    }

    /// Judges what an operator typed, under the locks of a change (`MT-159`, item 5; `MT-242`), and never keeps anything. The
    /// proof is not asked for: it was, for the opening (`RT-7`). `stands` is told the judgement while the locks are held, so a
    /// withdrawal commits after it or was seen.
    ///
    /// The future may be dropped at any moment. A wait for the turn is then given up, and a transaction goes to a task that rolls
    /// it back.
    pub(crate) async fn judge_typing(&self, state: &Shared, stands: impl FnOnce(Judged) + Send) -> TerminalVerdict {
        // The wait for the turn has a limit of its own (`RT-8`, item 3).
        let Ok(turn) = state.turns.take(&self.operator).await else { return TerminalVerdict::Unknown };
        let judged = async {
            let mut tx = Kept::new(self.scope.begin(&state.db).await?, Some(turn));
            // Whatever is not there under its lock is not there in the facts either, which say why.
            tx.lock_actor(&self.operator, &self.session).await?;
            if tx.lock_tenant(Hold::Shared).await?.is_some() {
                if self.role != Role::SuperAdmin {
                    tx.lock_role(&self.operator).await?;
                }
                if !tx.lock_devices_for_run(std::slice::from_ref(&self.device)).await?.is_empty() {
                    tx.lock_terminal(&self.device, &self.terminal).await?;
                }
            }
            let at = Moment::now(state);
            let facts = tx.terminal_facts(&self.operator, &self.session, &self.device, Some(&self.terminal)).await?;
            let verdict = self.verdict(&facts, at, at.wall_ms, true);
            if let TerminalVerdict::Stands(judged) = verdict {
                stands(judged);
            }
            // Dropped, it is rolled back by a task, and the turn is let go when that is over.
            drop(tx);
            Ok::<_, ownrmm_db::Error>(verdict)
        };
        match tokio::time::timeout(state.bounds.terminal_judgement_timeout, judged).await {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(error)) => {
                database_refusal(state, &error);
                TerminalVerdict::Unknown
            }
            Err(_) => TerminalVerdict::Unknown,
        }
    }
}

/// Why a terminal was not opened, before anything was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotJudged {
    /// The proof is missing or too old by now.
    ProofNeeded,
    /// A fact of `RT-9` does not hold any more.
    Falls(TerminalEndReason),
    /// The database, or another server.
    ServerError,
}

impl Cleared {
    /// Begins the transaction that opens a terminal, and judges it under its locks (`MT-159`, item 4): the actor's rows, the
    /// tenant's, the role's and the device's. The caller writes the row in it and commits it, which judges every limit of time
    /// again, the age of the proof included.
    pub(crate) async fn terminal_opening(
        &self,
        state: &Shared,
        authority: &TerminalAuthority,
    ) -> Result<(Change<TenantTx>, Judged), NotJudged> {
        let refused = |refusal: Refusal| match refusal {
            Refusal::StepUpRequired => NotJudged::ProofNeeded,
            Refusal::Unauthenticated => NotJudged::Falls(TerminalEndReason::SignedOut),
            Refusal::PermissionDenied => NotJudged::Falls(TerminalEndReason::RoleLost),
            // An archived tenant, or no role in it any more. The snapshot says which.
            Refusal::NotFound | Refusal::Conflict => NotJudged::Falls(TerminalEndReason::RoleLost),
            _ => NotJudged::ServerError,
        };
        let failed = |error: ownrmm_db::Error| {
            database_refusal(state, &error);
            NotJudged::ServerError
        };
        let mut change = match self.tenant_change(state, Hold::Shared).await {
            Ok(change) => change,
            Err(refusal) => {
                // What the gate's answer hides is told by the facts, for the code that the browser gets (`RT-48`).
                let refused = refused(refusal);
                return Err(match refused {
                    NotJudged::Falls(why) => NotJudged::Falls(authority.what_fell(state).await.unwrap_or(why)),
                    other => other,
                });
            }
        };
        if change.tx.lock_devices_for_run(std::slice::from_ref(&authority.device)).await.map_err(failed)?.is_empty() {
            return Err(NotJudged::Falls(TerminalEndReason::DeviceRevoked));
        }
        let at = Moment::now(state);
        let facts = change
            .tx
            .terminal_facts(&authority.operator, &authority.session, &authority.device, None)
            .await
            .map_err(failed)?;
        match authority.judge(&facts, at.wall_ms) {
            Ok(session_ends_ms) => Ok((change, Judged { at, session_ends_ms })),
            Err(TerminalVerdict::Falls(why)) => Err(NotJudged::Falls(why)),
            Err(_) => Err(NotJudged::ServerError),
        }
    }
}

/// A setup token that read good on the pool, before any turn: what [`setup_lookup`] found.
#[derive(Debug, Clone)]
pub(crate) struct FoundSetup {
    token: SetupToken,
    token_sha256: [u8; 32],
    client: ClientKey,
}

/// A setup request in flight: its transaction, with its operator's turn, that operator's row and the
/// token's row held, and both read good under them.
pub(crate) struct Setup {
    /// The transaction, with the turn of the token's operator.
    pub(crate) tx: Kept<PlatformTx>,
    /// The wall clock, read after the locks were taken: the time everything of this request is judged
    /// and dated at.
    pub(crate) now_ms: u64,
    /// The token, as its row read under its lock.
    pub(crate) token: SetupToken,
    /// The token's operator, as their row read under its lock.
    pub(crate) operator: Operator,
    client: ClientKey,
}

/// Records a refused setup token: `operator.setup_failed`, by `system`, naming the operator when the token
/// names one, with which check failed and eight characters of the client's salted hash, and never the token
/// (OA-28, OA-75). It is a transaction of its own that holds no operator's row and takes no turn: the
/// platform's head is its one lock. The limit on setup requests bounds how fast these can be written.
async fn setup_failed(
    state: &Shared,
    operator: Option<&Id>,
    reason: SetupRefusal,
    client: &ClientKey,
) -> Result<(), Refusal> {
    let mut tx = Kept::new(PlatformTx::begin(&state.db).await.map_err(|error| database_refusal(state, &error))?, None);
    tx.audit(setup_failure(state.wall.now_ms(), operator, reason, client));
    tx.commit(state).await
}

fn setup_failure(now_ms: u64, operator: Option<&Id>, reason: SetupRefusal, client: &ClientKey) -> AuditRecord {
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::System,
        action: "operator.setup_failed".to_owned(),
        target: Some(("operator".to_owned(), operator.cloned())),
        detail: [("reason", reason.as_str().to_owned()), ("client", client.short())]
            .into_iter()
            .map(|(name, value)| (name.to_owned(), Value::Str(value)))
            .collect(),
    }
}

/// Finds the setup token a request carries, with one statement on a connection from the pool, and judges
/// it there: the lookup a setup request starts with, before it asks for any turn (MT-95, "What takes a
/// turn, and whose"; OA-77). `token_sha256` is `None` for text that is not a token, which names no row.
///
/// A token that does not read good here is refused from this reading, and takes no turn and no operator's
/// row: a dead token stays dead, so nothing is lost, and whoever once held a token cannot queue for its
/// operator's turn with it.
///
/// # Errors
///
/// [`Refusal::SetupRefused`], with the failure recorded, for a token that is unknown, spent, replaced,
/// expired, dated after the clock, or a disabled operator's: one answer for all (OA-28). Or a database
/// failure, in which case nothing says whether the token is good.
pub(crate) async fn setup_lookup(
    state: &Shared,
    token_sha256: Option<[u8; 32]>,
    client: ClientKey,
) -> Result<FoundSetup, Refusal> {
    let Some(token_sha256) = token_sha256 else {
        setup_failed(state, None, SetupRefusal::UnknownToken, &client).await?;
        return Err(Refusal::SetupRefused);
    };
    let found = platform::setup_token_by_hash(&state.db, &token_sha256)
        .await
        .map_err(|error| database_refusal(state, &error))?;
    match (judge_setup_token(found.as_ref(), state.wall.now_ms()), found) {
        (Ok(()), Some(token)) => Ok(FoundSetup { token, token_sha256, client }),
        (refused, found) => {
            let reason = refused.err().unwrap_or(SetupRefusal::UnknownToken);
            setup_failed(state, found.as_ref().map(|token| &token.operator), reason, &client).await?;
            Err(Refusal::SetupRefused)
        }
    }
}

impl FoundSetup {
    /// Begins the transaction a setup request acts in: takes the turn of the token's operator, then that
    /// operator's row and the token's row, both exclusively, reads both again under the locks and judges
    /// the token against the clock read after them (OA-27, OA-77). The request holds no connection when
    /// it asks: what it needed from the pool it read before.
    ///
    /// # Errors
    ///
    /// [`Refusal::SetupRefused`] for a token that is no longer good, with the failure recorded in this
    /// transaction; what a wait for the turn is refused with; or a database failure.
    pub(crate) async fn change(&self, state: &Shared) -> Result<Setup, Refusal> {
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let operator_id = &self.token.operator;
        let mut tx = platform_transaction(state, operator_id).await?;
        let operator = tx.lock_operator(operator_id).await.map_err(failed)?;
        let token = tx.lock_setup_token(&self.token_sha256, operator_id).await.map_err(failed)?;
        // After both locks, and so after every wait for them.
        let now_ms = state.wall.now_ms();
        match (judge_setup_token(token.as_ref(), now_ms), token, operator) {
            (Ok(()), Some(token), Some(operator)) => Ok(Setup { tx, now_ms, token, operator, client: self.client }),
            (refused, _, _) => {
                let reason = refused.err().unwrap_or(SetupRefusal::UnknownToken);
                tx.audit(setup_failure(now_ms, Some(operator_id), reason, &self.client));
                tx.commit(state).await?;
                Err(Refusal::SetupRefused)
            }
        }
    }
}

impl Setup {
    /// What a ceremony of this setup is bound to beside the browser: the token and its operator (OA-12).
    pub(crate) fn binding(&self) -> CeremonyBinding {
        CeremonyBinding::SetupToken { setup_token: self.token.id.clone(), operator: self.operator.id.clone() }
    }

    /// Commits, if the token is still good when nothing is left to wait for (MT-95, "Before the commit";
    /// OA-9, OA-13): the platform's head is locked, the clock is read again, and the token's life is judged
    /// against it, and the life of the ceremony this request finished, if it finished one. `ceremony` is
    /// `(begun_ms, expires_ms, refusal)` for a ceremony that cannot be finished.
    ///
    /// # Errors
    ///
    /// [`Refusal::SetupRefused`], with the failure recorded, for a token that passed its expiry while the
    /// request waited; the ceremony's refusal for a ceremony whose window does not contain `now_ms` (either
    /// backward clock `now_ms < begun_ms` or expiry `now_ms >= expires_ms`); or a database failure. In every
    /// case nothing of the transaction is kept.
    pub(crate) async fn commit(mut self, state: &Shared, ceremony: Option<(u64, u64, Refusal)>) -> Result<(), Refusal> {
        self.tx.lock_audit_chain().await.map_err(|error| database_refusal(state, &error))?;
        let now_ms = state.wall.now_ms();
        if let Some(reason) = self.token.refusal(now_ms) {
            let Self { tx, token, client, .. } = self;
            // The transaction is given up first, and its rollback awaited: the entry is written by another,
            // which asks the pool for a connection and then for the head this one holds. Nothing is asked
            // of the pool while an operator's row is held (MT-95).
            tx.rolled_back().await;
            setup_failed(state, Some(&token.operator), reason, &client).await?;
            return Err(Refusal::SetupRefused);
        }
        if let Some((begun_ms, expires_ms, refusal)) = ceremony
            && (now_ms < begun_ms || now_ms >= expires_ms)
        {
            self.tx.rolled_back().await;
            return Err(refusal);
        }
        self.tx.commit(state).await
    }
}

/// Authorises a signed-in operator for one action, as far as it can be done before the handler runs.
///
/// # Errors
///
/// [`Refusal::NotFound`] when the action is a tenant's and the operator may not open `tenant` (MT-65);
/// [`Refusal::PermissionDenied`] when the role's cell is a plain no; [`Refusal::StepUpRequired`] when the row
/// always demands a proof and the session has none that is fresh.
pub(crate) async fn authorize(
    state: &AppState,
    signed: Signed,
    action: Action,
    tenant: Option<&str>,
) -> Result<Granted, Refusal> {
    let row = action.row();
    let (role, scope) = match row.section {
        Section::Tenant => {
            // A tenant that does not exist, one the operator holds no role in and an identifier that is not
            // one are the same answer, so that nothing confirms a tenant exists.
            let tenant = tenant.and_then(|text| Id::parse(text).ok()).ok_or(Refusal::NotFound)?;
            let scope = TenantScope::for_operator(&state.0.db, &signed.session.operator.id, &tenant)
                .await
                .map_err(|error| database_refusal(&state.0, &error))?
                .ok_or(Refusal::NotFound)?;
            (scope.role().ok_or(Refusal::Internal)?, Some(scope))
        }
        Section::Platform | Section::OwnAccount => {
            (role_outside_a_tenant(signed.session.operator.is_super_admin), None)
        }
    };
    if row.grant(role) == Grant::No {
        return Err(Refusal::PermissionDenied);
    }
    if row.step_up == StepUp::Always && !signed.has_fresh_step_up() {
        return Err(Refusal::StepUpRequired);
    }
    Ok(Granted { signed, action, role, scope })
}

/// The gate of one route. It runs inside the router, after the request guard, and puts what it found in the
/// request's extensions: a [`Signed`] for [`Access::Session`], a [`Granted`] for [`Access::Action`].
pub(crate) async fn gate(access: Access, mut request: Request, next: Next) -> Response {
    let refuse = |refusal: Refusal| refusal.response(Listener::Operator);
    if access == Access::Open {
        return next.run(request).await;
    }
    // The request guard puts the state there for every request it admits.
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        return refuse(Refusal::Internal);
    };
    let signed = match authenticate(&state.0, request.headers()).await {
        Ok(signed) => signed,
        Err(refusal) => return refuse(refusal),
    };
    // Only an act of the operator renews a session, and a read is never one (MT-95, Q-45).
    if !matches!(*request.method(), Method::GET | Method::HEAD)
        && let Err(refusal) = renew(&state.0, &signed).await
    {
        return refuse(refusal);
    }
    match access {
        Access::Open => {}
        Access::Session => {
            request.extensions_mut().insert(signed);
        }
        Access::Action(action) => {
            let tenant = match request.extract_parts::<RawPathParams>().await {
                Ok(parameters) => {
                    parameters.iter().find(|(name, _)| *name == TENANT_PARAMETER).map(|(_, value)| value.to_owned())
                }
                Err(_) => None,
            };
            match authorize(&state, signed, action, tenant.as_deref()).await {
                Ok(granted) => {
                    request.extensions_mut().insert(granted);
                }
                Err(refusal) => return refuse(refusal),
            }
        }
    }
    next.run(request).await
}
