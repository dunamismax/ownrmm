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
//!
//! Whatever is refused there is answered as the gate would answer it at that moment.

use axum::RequestExt;
use axum::extract::{RawPathParams, Request};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;
use ownrmm_db::platform::{Operator, Session};
use ownrmm_db::{Hold, PlatformTx, Role, TenantScope, TenantTx};
use ownrmm_proto::encoding::Id;

use crate::authz::{Action, Facts, Grant, Section, StepUp, Verdict, decide, role_outside_a_tenant};
use crate::respond::Refusal;
use crate::session::{Limits, Signed, authenticate, database_refusal, renew};
use crate::state::{AppState, Listener, Shared};
use crate::turns::{Ends, Kept};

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
            Verdict::Allowed { step_up } => Ok(Self { session, needs_step_up: step_up, limits }),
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
    pub(crate) async fn commit(mut self, state: &Shared) -> Result<(), Refusal> {
        self.tx.lock_heads().await.map_err(|error| database_refusal(state, &error))?;
        self.standing.at(state.wall.now_ms())?;
        // From here the request's end cannot stop the commit or free the turn before its answer.
        self.tx.commit(state).await
    }

    /// The session as its row read under the lock.
    pub(crate) fn session(&self) -> &Session {
        &self.standing.session
    }
}

/// A transaction that only reads, on one snapshot, with whoever asks judged on that snapshot.
pub(crate) struct Reading<T> {
    /// The transaction.
    pub(crate) tx: T,
    /// The role the operator holds as of the snapshot.
    pub(crate) role: Role,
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
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let mut tx = platform_transaction(state, &self.session.operator.id).await?;
        let session = tx
            .lock_actor(&self.session.operator.id, &self.session.id)
            .await
            .map_err(failed)?
            .ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        let standing = Standing { session, needs_step_up: false, limits: self.limits() };
        standing.at(now_ms)?;
        Ok(Change { tx, now_ms, standing })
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
        let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
        let (operator_id, session_id) = self.ids();
        let mut tx = platform_transaction(state, operator_id).await?;
        let session = tx.lock_actor(operator_id, session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        // The clock is read after the locks, and so after every wait for them.
        let now_ms = state.wall.now_ms();
        let role = role_outside_a_tenant(session.operator.is_super_admin);
        let standing = Standing::decided(session, self.action, role, self.facts, self.signed.limits())?;
        standing.at(now_ms)?;
        Ok(Change { tx, now_ms, standing })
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
        let archived = tx.lock_tenant(tenant).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        let role = if session.operator.is_super_admin {
            if archived {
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
        let now_ms = state.wall.now_ms();
        let standing = Standing::decided(session, self.action, role, self.facts, self.signed.limits())?;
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
        Ok(Reading { tx, role })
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
        Ok(Reading { tx, role })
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
