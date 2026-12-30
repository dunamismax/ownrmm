//! Runs that wait for an operator's signatures, and who may sign for a tenant (`docs/spec/multi-tenancy.md`, `MT-163`,
//! `MT-164`; `docs/spec/signed-intent.md`, section 15).
//!
//! **This is the honest server's half, and it protects no PC.** The signing tool believes nothing of what
//! [`open`] answers, and a PC believes nothing but the signature. What is judged here spares an operator a refusal
//! that would come later.
//!
//! A request lives in memory alone ([`Registry`]). The tool's two routes write nothing durable, take no turn and start
//! nothing: the jobs are made by [`run`], in the operator's own session, through the one path that every run of its kind
//! takes (`crate::jobs::plan_library_run`, `crate::jobs::plan_ad_hoc_run`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, Hold, Role, TenantScope, TenantSigning, TenantSigningSettings, TenantTx, secret_env_fits_sealed_bound,
};
use ownrmm_proto::api::{
    CREDENTIAL_REQUEST_BYTES, CreatedJobs, CreatedSigningRequest, EmptyRequest, JOB_REQUEST_BYTES,
    RequireSignaturesRequest, ResolvedParameters, RunAdHocScriptRequest, RunLibraryScriptRequest, SMALL_REQUEST_BYTES,
    ScriptParameter, SignAdHocScriptRequest, SigningKeyInfo, SigningKeyListInfo, SigningRequestInfo,
    SigningRequestState, TenantSigningInfo, UpdateTenantSigningRequest, resolve_library_parameters,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, OsFamily, Sha256Hex};
use ownrmm_proto::intent::{
    AcceptedStatement, KeyList, KeyListFile, OpenSigningRequest, RequestProblem, SIGNED_OFFER_BYTES,
    SIGNED_REQUEST_BYTES, SIGNER_CLOCK_MS, SignedRequest, SigningCode, SigningRequest, SigningTarget, Target,
    TrustAnchor,
};
use ownrmm_proto::job::interpreter_supports_os;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey};
use zeroize::Zeroize;

use crate::access::{Cleared, Granted};
use crate::authz::{Action, Condition, Facts, Verdict, decide};
use crate::client::ClientKey;
use crate::entropy::{new_id, random_bytes};
use crate::jobs::{
    RunPlan, RunSecrets, job_summary, plan_ad_hoc_run, plan_library_run, queue_run, verify_offer_wire_bounds,
};
use crate::ratelimit::Decision;
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::terminal_registry::Withdrawal;

/// The name of the path parameter that names a signing request.
pub const REQUEST_PARAMETER: &str = "request_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == REQUEST_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

// ------------------------------------------------------------------------------------------------- the registry

/// What the console asked to run, with the signing request's identifier and no value of a secret.
enum Asked {
    /// A version of a library.
    Library(RunLibraryScriptRequest),
    /// A one-off script (`MT-168`).
    AdHoc(RunAdHocScriptRequest),
}

impl Asked {
    /// Judges it, through the one path that a run of its kind takes. `signed` is what came with its signatures: the
    /// secrets, and the end that was signed.
    async fn plan(
        &self,
        state: &Shared,
        cleared: &Cleared,
        signed: Option<(&BTreeMap<String, String>, u64)>,
    ) -> Result<RunPlan, Refusal> {
        let kind = if signed.is_some() { RunSecrets::Given } else { RunSecrets::Later };
        let end_ms = signed.map(|(_, end_ms)| end_ms);
        let secrets = signed.into_iter().flat_map(|(secrets, _)| secrets.clone());
        match self {
            Self::Library(run) => {
                let mut run = ZeroizingLibraryRun(run.clone());
                run.0.parameters.extend(secrets);
                plan_library_run(state, cleared, &run.0, kind, end_ms).await
            }
            Self::AdHoc(run) => {
                let mut run = ZeroizingAdHocRun(run.clone());
                run.0.env.extend(secrets);
                plan_ad_hoc_run(state, cleared, &run.0, kind, end_ms).await
            }
        }
    }

    fn device_ids(&self) -> &[Id] {
        match self {
            Self::Library(run) => &run.device_ids,
            Self::AdHoc(run) => &run.device_ids,
        }
    }

    /// Whether somebody with this role may run it at all (`MT-70`). A library's version that is not approved is judged
    /// when it runs.
    fn is_for(&self, role: Role) -> bool {
        let action = match self {
            Self::Library(_) => Action::RunApprovedScript,
            Self::AdHoc(_) => Action::RunAdHocScript,
        };
        !matches!(decide(action, role, Facts::none()), Verdict::Denied)
    }
}

/// What was fixed when a request was prepared (`MT-164`, item 2).
pub(crate) struct Prepared {
    asked: Asked,
    /// The parameters that a library's version declares.
    declared: Vec<ScriptParameter>,
    /// What the tool is shown. Its key list and its time are filled in when it is opened.
    view: SigningRequest,
}

/// The signatures that were handed in, and the secrets that came with them. The secrets are wiped with it.
pub(crate) struct Signed {
    signer: PublicKey,
    statements: Vec<AcceptedStatement>,
    secrets: BTreeMap<String, String>,
}

#[cfg(test)]
static WIPED_SERVER_SECRETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// RAII guard wiping every value in a temporary parameter/environment map on drop (`TM-50`, `SI-51`).
struct ZeroizingMap(BTreeMap<String, String>);

impl Drop for ZeroizingMap {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            value.zeroize();
            #[cfg(test)]
            WIPED_SERVER_SECRETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// RAII guard wiping `ResolvedParameters::secret_values` on drop (`TM-50`, `SI-51`).
struct ZeroizingResolved(ResolvedParameters);

impl Drop for ZeroizingResolved {
    fn drop(&mut self) {
        for value in self.0.secret_values.values_mut() {
            value.zeroize();
            #[cfg(test)]
            WIPED_SERVER_SECRETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// RAII guard wiping secrets cloned into a temporary `RunLibraryScriptRequest` (`TM-50`, `SI-51`).
struct ZeroizingLibraryRun(RunLibraryScriptRequest);

impl Drop for ZeroizingLibraryRun {
    fn drop(&mut self) {
        for value in self.0.parameters.values_mut() {
            value.zeroize();
            #[cfg(test)]
            WIPED_SERVER_SECRETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// RAII guard wiping secrets cloned into a temporary `RunAdHocScriptRequest` (`TM-50`, `SI-51`).
struct ZeroizingAdHocRun(RunAdHocScriptRequest);

impl Drop for ZeroizingAdHocRun {
    fn drop(&mut self) {
        for value in self.0.env.values_mut() {
            value.zeroize();
            #[cfg(test)]
            WIPED_SERVER_SECRETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// RAII guard wiping `SignedRequest` secrets and salts on every exit path of `try_submit` (`TM-50`, `SI-51`).
struct ZeroizingSignedRequest(SignedRequest);

impl Drop for ZeroizingSignedRequest {
    fn drop(&mut self) {
        #[cfg(test)]
        let count = self.0.secrets.len() + self.0.signatures.iter().filter(|s| s.salt.is_some()).count();
        self.0.wipe();
        #[cfg(test)]
        WIPED_SERVER_SECRETS.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for Signed {
    fn drop(&mut self) {
        self.secrets.values_mut().for_each(|v| {
            v.zeroize();
            #[cfg(test)]
            WIPED_SERVER_SECRETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        for salt in self.statements.iter_mut().filter_map(|statement| statement.salt.as_mut()) {
            salt.0.0.zeroize();
            #[cfg(test)]
            WIPED_SERVER_SECRETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

enum Phase<S, R> {
    Waiting,
    Opened,
    /// What was signed, and the signatures as they came, to know the same ones again.
    Signed(Arc<S>, Sha256Hex),
    /// Applied/ran, optionally caching the idempotent response (`MT-288`).
    Ran(Option<Arc<R>>),
}

/// Outcome of storing signatures on a waiting/opened/signed entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignedOutcome {
    /// Stored for the first time.
    Stored,
    /// Identical payload submitted again (idempotent `204`).
    Duplicate,
    /// Different payload submitted after already signed (`409 conflict`).
    Conflict,
    /// Request is missing or already ran (`404`).
    Gone,
}

/// One request: `P` is what was prepared, `S` what was signed, and `R` any cached apply response.
pub(crate) struct Entry<P, S, R = ()> {
    id: Id,
    operator: Id,
    tenant: Id,
    code_sha256: Sha256Hex,
    /// On the monotonic clock.
    ends_mono_ms: u64,
    /// On the wall clock, to be shown.
    ends_ms: u64,
    /// How many devices it is for, to be shown.
    devices: u32,
    prepared: Arc<P>,
    phase: Phase<S, R>,
    /// The runs of it that are being made at this moment.
    running: usize,
}

/// Every signing request for a run (`MT-164`).
pub(crate) type Runs = Registry<Prepared, Signed>;

impl Registry<Prepared, Signed> {
    /// Whether an in-memory, not-yet-run signing request holds a technician-allowed job statement for
    /// `(device_id, job_id)` (`MT-284` item 3, `MT-178`).
    pub(crate) fn has_technician_job(&self, tenant: &Id, device_id: &Id, job_id: &Id, now_mono_ms: u64) -> bool {
        self.living(now_mono_ms).iter().any(|entry| {
            entry.tenant == *tenant
                && !matches!(entry.phase, Phase::Ran(_))
                && entry.prepared.asked.is_for(Role::Technician)
                && entry.prepared.view.targets.iter().any(|t| t.target.device_id == *device_id && t.job_id == *job_id)
        })
    }
}

/// Signing requests of one kind: bounded, in memory, gone with the process (`MT-164`).
pub struct Registry<P, S, R = ()>(Mutex<Vec<Entry<P, S, R>>>);

impl<P, S, R> Default for Registry<P, S, R> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<P, S, R> fmt::Debug for Registry<P, S, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry").field("requests", &self.entries().len()).finish()
    }
}

/// What a code or an operator finds.
pub(crate) struct Found<P> {
    pub(crate) id: Id,
    pub(crate) operator: Id,
    pub(crate) tenant: Id,
    /// On the wall clock.
    pub(crate) ends_ms: u64,
    pub(crate) prepared: Arc<P>,
}

impl<P, S, R> Registry<P, S, R> {
    // Every change under the lock is one assignment or one call of `Vec`, so a panic elsewhere leaves nothing half done.
    fn entries(&self) -> MutexGuard<'_, Vec<Entry<P, S, R>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn living(&self, now_mono_ms: u64) -> MutexGuard<'_, Vec<Entry<P, S, R>>> {
        let mut entries = self.entries();
        entries.retain(|entry| entry.ends_mono_ms > now_mono_ms);
        entries
    }

    /// Adds a request. The operator's oldest gives way when they have as many as they may; a full server refuses.
    pub(crate) fn insert(
        &self,
        entry: Entry<P, S, R>,
        now_mono_ms: u64,
        per_operator: usize,
        most: usize,
    ) -> Result<(), Refusal> {
        let mut entries = self.living(now_mono_ms);
        let own = entries.iter().filter(|other| other.operator == entry.operator).count();
        if own >= per_operator {
            // They are in the order they were made.
            if let Some(oldest) = entries.iter().position(|other| other.operator == entry.operator) {
                entries.remove(oldest);
            }
        }
        if entries.len() >= most {
            return Err(Refusal::Unavailable);
        }
        entries.push(entry);
        Ok(())
    }

    /// The request that waits for this code. One that has run is found by no code any more.
    pub(crate) fn by_code(&self, code_sha256: &Sha256Hex, now_mono_ms: u64) -> Option<Found<P>> {
        self.living(now_mono_ms)
            .iter()
            .find(|entry| entry.code_sha256 == *code_sha256 && !matches!(entry.phase, Phase::Ran(_)))
            .map(Entry::found)
    }

    /// The request that waits for this code, for one use at a time (`MT-211`, item 3). It is counted as running until what
    /// comes with it is dropped. `None` also while somebody else is using the code.
    pub(crate) fn claim(
        self: &Arc<Self>,
        code_sha256: &Sha256Hex,
        now_mono_ms: u64,
    ) -> Option<(Found<P>, Running<P, S, R>)> {
        let mut entries = self.living(now_mono_ms);
        let entry = entries.iter_mut().find(|entry| {
            entry.code_sha256 == *code_sha256 && !matches!(entry.phase, Phase::Ran(_)) && entry.running == 0
        })?;
        entry.running += 1;
        Some((entry.found(), Running { registry: Arc::clone(self), id: entry.id.clone() }))
    }

    /// An operator's own request, under the tenant they made it in.
    pub(crate) fn of_operator<T>(
        &self,
        operator: &Id,
        tenant: &Id,
        id: &Id,
        now_mono_ms: u64,
        read: impl FnOnce(&Entry<P, S, R>) -> T,
    ) -> Option<T> {
        self.living(now_mono_ms)
            .iter()
            .find(|entry| entry.id == *id && entry.operator == *operator && entry.tenant == *tenant)
            .map(read)
    }

    pub(crate) fn opened(&self, id: &Id) {
        if let Some(entry) = self.entries().iter_mut().find(|entry| entry.id == *id)
            && matches!(entry.phase, Phase::Waiting)
        {
            entry.phase = Phase::Opened;
        }
    }

    /// Keeps signatures, reporting whether they were stored, repeated identically, conflicted, or gone.
    pub(crate) fn store_signed(&self, id: &Id, signed: S, came_as: Sha256Hex) -> SignedOutcome {
        let mut entries = self.entries();
        let Some(entry) = entries.iter_mut().find(|entry| entry.id == *id) else {
            return SignedOutcome::Gone;
        };
        match &entry.phase {
            Phase::Waiting | Phase::Opened => {
                entry.phase = Phase::Signed(Arc::new(signed), came_as);
                SignedOutcome::Stored
            }
            Phase::Signed(_, kept) if *kept == came_as => SignedOutcome::Duplicate,
            Phase::Signed(_, _) => SignedOutcome::Conflict,
            Phase::Ran(_) => SignedOutcome::Gone,
        }
    }

    /// Keeps signatures. `false` when others were kept already, or the request is gone.
    pub(crate) fn signed(&self, id: &Id, signed: S, came_as: Sha256Hex) -> bool {
        matches!(self.store_signed(id, signed, came_as), SignedOutcome::Stored | SignedOutcome::Duplicate)
    }

    pub(crate) fn ran(&self, id: &Id) {
        if let Some(entry) = self.entries().iter_mut().find(|entry| entry.id == *id) {
            entry.phase = Phase::Ran(None);
        }
    }

    /// Marks the request as ran and caches its idempotent response for lost-response retries (`MT-288`).
    pub(crate) fn ran_with(&self, id: &Id, result: R) {
        if let Some(entry) = self.entries().iter_mut().find(|entry| entry.id == *id) {
            entry.phase = Phase::Ran(Some(Arc::new(result)));
        }
    }

    /// Returns `(prepared, cached_result)` if the operator's request is alive and in `Phase::Ran`.
    pub(crate) fn ran_result(
        &self,
        operator: &Id,
        tenant: &Id,
        id: &Id,
        now_mono_ms: u64,
    ) -> Option<(Arc<P>, Option<Arc<R>>)> {
        self.living(now_mono_ms).iter().find_map(|entry| {
            if entry.id == *id
                && entry.operator == *operator
                && entry.tenant == *tenant
                && let Phase::Ran(ref result) = entry.phase
            {
                Some((Arc::clone(&entry.prepared), result.clone()))
            } else {
                None
            }
        })
    }

    fn remove(&self, id: &Id) {
        self.entries().retain(|entry| entry.id != *id);
    }

    /// Forgets a request that nobody is running and that has not run. `false` otherwise: `cancelled` would be a lie,
    /// because the jobs are there, or may be on their way into the database.
    pub(crate) fn cancel(&self, id: &Id) -> bool {
        let mut entries = self.entries();
        let too_late =
            entries.iter().any(|entry| entry.id == *id && (entry.running > 0 || matches!(entry.phase, Phase::Ran(_))));
        if !too_late {
            entries.retain(|entry| entry.id != *id);
        }
        !too_late
    }

    /// Finds an operator's own request and counts the run, under one lock: a cancel comes before both or after both.
    pub(crate) fn begin(self: &Arc<Self>, operator: &Id, tenant: &Id, id: &Id, now_mono_ms: u64) -> Begun<P, S, R> {
        let mut entries = self.living(now_mono_ms);
        let Some(entry) =
            entries.iter_mut().find(|entry| entry.id == *id && entry.operator == *operator && entry.tenant == *tenant)
        else {
            return Begun::Gone;
        };
        match &entry.phase {
            Phase::Ran(_) => Begun::Gone,
            Phase::Waiting | Phase::Opened => Begun::NotSigned,
            Phase::Signed(signed, _) => {
                entry.running += 1;
                Begun::Run {
                    prepared: Arc::clone(&entry.prepared),
                    signed: Arc::clone(signed),
                    running: Running { registry: Arc::clone(self), id: id.clone() },
                }
            }
        }
    }

    /// Like [`Self::begin`], but allows only one concurrent apply (`MT-288`), returning [`Begun::Busy`] if another
    /// apply is already in flight.
    pub(crate) fn begin_once(
        self: &Arc<Self>,
        operator: &Id,
        tenant: &Id,
        id: &Id,
        now_mono_ms: u64,
    ) -> Begun<P, S, R> {
        let mut entries = self.living(now_mono_ms);
        let Some(entry) =
            entries.iter_mut().find(|entry| entry.id == *id && entry.operator == *operator && entry.tenant == *tenant)
        else {
            return Begun::Gone;
        };
        match &entry.phase {
            Phase::Ran(_) => Begun::Gone,
            Phase::Waiting | Phase::Opened => Begun::NotSigned,
            Phase::Signed(signed, _) => {
                if entry.running > 0 {
                    return Begun::Busy;
                }
                entry.running += 1;
                Begun::Run {
                    prepared: Arc::clone(&entry.prepared),
                    signed: Arc::clone(signed),
                    running: Running { registry: Arc::clone(self), id: id.clone() },
                }
            }
        }
    }

    fn run_is_over(&self, id: &Id) {
        if let Some(entry) = self.entries().iter_mut().find(|entry| entry.id == *id) {
            entry.running = entry.running.saturating_sub(1);
        }
    }
}

/// What a run finds.
pub(crate) enum Begun<P, S, R = ()> {
    /// It ran, or this server does not know it any more.
    Gone,
    /// Its signatures have not come.
    NotSigned,
    /// Another apply of this request is already in flight.
    Busy,
    /// It can run, and is counted as running.
    Run { prepared: Arc<P>, signed: Arc<S>, running: Running<P, S, R> },
}

/// A run in progress, counted until it is over, however it ends.
pub(crate) struct Running<P, S, R = ()> {
    registry: Arc<Registry<P, S, R>>,
    id: Id,
}

impl<P, S, R> Drop for Running<P, S, R> {
    fn drop(&mut self) {
        self.registry.run_is_over(&self.id);
    }
}

/// What a new request is made of.
pub(crate) struct NewEntry<P> {
    pub(crate) id: Id,
    pub(crate) operator: Id,
    pub(crate) tenant: Id,
    pub(crate) code: SigningCode,
    pub(crate) devices: u32,
    pub(crate) prepared: P,
}

/// Keeps a request until its end, and answers with its code (`MT-164`, items 1 and 6).
pub(crate) fn keep<P: Send + Sync + 'static, S: Send + Sync + 'static, R: Send + Sync + 'static>(
    state: &Shared,
    registry: &Arc<Registry<P, S, R>>,
    new: NewEntry<P>,
    now_ms: u64,
) -> Result<Response, Refusal> {
    let NewEntry { id, operator, tenant, code, devices, prepared } = new;
    let life = state.bounds.signing_request_life;
    let life_ms = u64::try_from(life.as_millis()).unwrap_or(u64::MAX);
    let now_mono_ms = state.clock.monotonic_ms();
    let ends_ms = now_ms.saturating_add(life_ms);
    let entry = Entry {
        id: id.clone(),
        operator,
        tenant,
        code_sha256: code.sha256(),
        ends_mono_ms: now_mono_ms.saturating_add(life_ms),
        ends_ms,
        devices,
        prepared: Arc::new(prepared),
        phase: Phase::Waiting,
        running: 0,
    };
    let bounds = &state.bounds;
    registry.insert(entry, now_mono_ms, bounds.signing_requests_per_operator, bounds.signing_requests)?;
    wipe_at_end(Arc::downgrade(registry), id.clone(), life);
    Ok(respond::body(StatusCode::CREATED, &CreatedSigningRequest { id, code: code.shown(), ends_ms, devices }))
}

impl<P, S, R> Entry<P, S, R> {
    fn found(&self) -> Found<P> {
        Found {
            id: self.id.clone(),
            operator: self.operator.clone(),
            tenant: self.tenant.clone(),
            ends_ms: self.ends_ms,
            prepared: Arc::clone(&self.prepared),
        }
    }

    pub(crate) fn prepared(&self) -> &P {
        &self.prepared
    }

    pub(crate) fn info(&self) -> SigningRequestInfo {
        SigningRequestInfo {
            id: self.id.clone(),
            state: match self.phase {
                Phase::Waiting => SigningRequestState::Waiting,
                Phase::Opened => SigningRequestState::Opened,
                Phase::Signed(..) => SigningRequestState::Signed,
                Phase::Ran(_) => SigningRequestState::Ran,
            },
            ends_ms: self.ends_ms,
            devices: self.devices,
        }
    }
}

/// Wipes a request when it ends, whether or not anybody asks for it again (`MT-164`, item 6).
fn wipe_at_end<P: Send + Sync + 'static, S: Send + Sync + 'static, R: Send + Sync + 'static>(
    registry: Weak<Registry<P, S, R>>,
    id: Id,
    life: Duration,
) {
    tokio::spawn(async move {
        tokio::time::sleep(life).await;
        if let Some(registry) = registry.upgrade() {
            registry.remove(&id);
        }
    });
}

// ----------------------------------------------------------------------------------------- who may sign (MT-163)

/// The stored list, verified under the stored root key. `None` when the tenant has none, or what is stored is none.
pub(crate) fn stored_list(tenant: &Id, signing: &TenantSigning) -> Option<(KeyList, Envelope)> {
    let root = PublicKey::from_bytes(KeyFamily::TenantRoot, &signing.root_key).ok()?;
    let anchor = TrustAnchor::new(tenant.clone(), root, signing.serial).ok()?;
    let envelope: Envelope = json::decode(signing.key_list.as_bytes(), JOB_REQUEST_BYTES).ok()?;
    let list = KeyList::read(&envelope, &anchor).ok()?;
    Some((list, envelope))
}

/// The names of the keys on a tenant's stored key list, keyed by short 16-hex `key_id` (`MT-171`, `MT-279`).
///
/// Parsed once per request via [`stored_list`] (not [`list_in_force`]) so an expired stored list still resolves
/// display names and never errors.
#[derive(Debug, Default)]
pub(crate) struct Signers(BTreeMap<String, String>);

impl Signers {
    /// Reads and parses the tenant's stored key list once on `tx`.
    pub(crate) async fn read(state: &Shared, tx: &mut TenantTx) -> Result<Self, Refusal> {
        let settings = tx.tenant_signing().await.map_err(|error| database_refusal(state, &error))?;
        let list =
            settings.and_then(|settings| settings.signing).and_then(|signing| stored_list(tx.tenant_id(), &signing));
        let names = list.map(|(list, _)| list.signers().map(|(key, name)| (key.key_id(), name.to_owned())).collect());
        Ok(Self(names.unwrap_or_default()))
    }

    /// Display name for `key_id`, if present on the stored key list.
    pub(crate) fn name_of(&self, key_id: &str) -> Option<&str> {
        self.0.get(key_id).map(String::as_str)
    }
}

/// The tenant's list, to be sent to its PCs, unless it has ended.
pub(crate) fn list_to_send(tenant: &Id, signing: &TenantSigning, now_ms: u64) -> Option<Envelope> {
    stored_list(tenant, signing).filter(|(list, _)| list.expires_ms() > now_ms).map(|(_, envelope)| envelope)
}

/// The list that is in force at `now_ms`.
pub(crate) fn list_in_force(
    tenant: &Id,
    settings: Option<TenantSigningSettings>,
    now_ms: u64,
) -> Result<(KeyList, Envelope), Refusal> {
    settings
        .and_then(|settings| settings.signing)
        .and_then(|signing| stored_list(tenant, &signing))
        .filter(|(list, _)| list.expires_ms() > now_ms)
        .ok_or(Refusal::Signing(SigningProblem::NoKeyList))
}

fn signing_info(tenant: &Id, settings: Option<TenantSigningSettings>) -> TenantSigningInfo {
    let signed_script_mode = settings.as_ref().is_some_and(|settings| settings.signed_script_mode);
    let signing = settings.and_then(|settings| settings.signing);
    let key_list = signing.as_ref().and_then(|signing| stored_list(tenant, signing)).zip(signing.as_ref()).map(
        |((list, _), signing)| SigningKeyListInfo {
            serial: list.serial(),
            signed_ms: list.signed_ms(),
            expires_ms: list.expires_ms(),
            keys: list
                .signers()
                .map(|(key, name)| SigningKeyInfo { key_id: key.key_id(), name: name.to_owned() })
                .collect(),
            envelope: signing.key_list.clone(),
        },
    );
    TenantSigningInfo { signed_script_mode, key_list }
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_none_or(str::is_empty) { Ok(()) } else { Err(Refusal::BadRequest) }
}

/// `GET /api/v1/tenants/{tenant_id}/signing`: who may sign scripts for this tenant (`MT-163`, item 1). It answers no
/// trust line: an install takes that from the tool, never from here (`SI-6`).
pub async fn show_keys(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_show_keys(&state.0, granted, request.uri().query()).await)
}

async fn try_show_keys(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let tenant = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let settings = reading.tx.tenant_signing().await.map_err(|error| database_refusal(state, &error))?;
    Ok(respond::body(StatusCode::OK, &signing_info(&tenant, settings)))
}

/// `PUT /api/v1/tenants/{tenant_id}/signing`: stores the list that the root holder signed (`MT-163`, items 2 to 4).
pub async fn store_keys(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_store_keys(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_store_keys(
    state: &Shared,
    granted: Granted,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let request: UpdateTenantSigningRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let not_a_list = Refusal::Signing(SigningProblem::ListFile);
    let file = KeyListFile::parse(&request.file).map_err(|_| not_a_list)?;
    let tenant = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();
    if *file.anchor.tenant_id() != tenant {
        return Err(not_a_list);
    }
    let new = TenantSigning {
        root_key: file.anchor.root().to_bytes(),
        key_list: serde_json::to_string(&file.envelope).map_err(|_| Refusal::Internal)?,
        serial: file.list.serial(),
        expires_ms: file.list.expires_ms(),
    };

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    if file.list.expires_ms() <= now_ms || file.list.signed_ms() > now_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(not_a_list);
    }
    let settings = change.tx.tenant_signing().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let same_root = settings.signing.as_ref().is_none_or(|old| old.root_key == new.root_key);
    if let Some(old) = &settings.signing {
        if *old == new {
            // MT-72: nothing changed, and nothing is written.
            change.commit(state).await?;
            return Ok(respond::body(StatusCode::OK, &signing_info(&tenant, Some(settings))));
        }
        if !same_root && !request.replace_root {
            return Err(Refusal::Signing(SigningProblem::RootDiffers));
        }
        if same_root && new.serial <= old.serial {
            return Err(Refusal::Signing(SigningProblem::ListOld));
        }
    }
    let key_ids: Vec<String> = file.list.signers().map(|(key, _)| key.key_id()).collect();
    change.tx.store_tenant_signing(&new, &key_ids, now_ms).await.map_err(failed)?;
    let number = |value: u64| Value::Int(i64::try_from(value).unwrap_or(i64::MAX));
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tenant.signing_update".to_owned(),
        target: Some(("tenant".to_owned(), Some(tenant.clone()))),
        detail: BTreeMap::from([
            ("expires_ms".to_owned(), number(new.expires_ms)),
            ("keys".to_owned(), Value::Array(file.list.signers().map(|(key, _)| Value::Str(key.key_id())).collect())),
            ("root_key_id".to_owned(), Value::Str(file.anchor.root().key_id())),
            ("root_replaced".to_owned(), Value::Bool(!same_root)),
            ("serial".to_owned(), number(new.serial)),
        ]),
    });
    // MT-165, item 5 & MT-287, item 2: every connected PC that needs the list is sent it now, and connected PCs
    // re-evaluate withheld policies in case the renewed key list restored validity of an exceptions list.
    let (channels, woken) = (Arc::clone(&state.channels), tenant.clone());
    change
        .commit_then(state, move || {
            channels.wake_trust_of_tenant(&woken);
            channels.wake_policy_of_tenant(&woken);
        })
        .await?;
    let settings = TenantSigningSettings { signing: Some(new), ..settings };
    Ok(respond::body(StatusCode::OK, &signing_info(&tenant, Some(settings))))
}

/// `PUT /api/v1/tenants/{tenant_id}/signed-mode`: whether the tenant requires a signature on every script (`MT-166`). It
/// is what the server goes by, and changes nothing on a PC.
pub async fn require(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_require(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_require(state: &Shared, granted: Granted, query: Option<&str>, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let RequireSignaturesRequest { required } = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let tenant = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let settings = change.tx.tenant_signing().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let mut cancelled_job_ids = Vec::new();
    if settings.signed_script_mode != required {
        if required {
            list_in_force(&tenant, Some(settings.clone()), now_ms)?;
        }
        let outcome = change.tx.require_signatures(required, &actor, now_ms).await.map_err(failed)?;
        let mut detail = BTreeMap::from([("required".to_owned(), Value::Bool(required))]);
        if required {
            detail.insert(
                "unsigned_jobs_cancelled".to_owned(),
                Value::Int(i64::try_from(outcome.unsigned_jobs_cancelled).unwrap_or(i64::MAX)),
            );
            cancelled_job_ids = outcome.cancelled_job_ids;
        }
        change.tx.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor),
            action: "tenant.signed_mode_update".to_owned(),
            target: Some(("tenant".to_owned(), Some(tenant.clone()))),
            detail,
        });
    }
    // MT-159, item 9: no terminal stays open in a tenant that runs signed scripts only.
    let terminals = required.then(|| state.terminals.announce(Withdrawal::SignedMode(tenant.clone())));
    let wake_policies = settings.signed_script_mode && !required;
    let channels = Arc::clone(&state.channels);
    let output_hub = state.output_hub.clone();
    let tenant_for_streams = tenant.clone();
    change
        .commit_then(state, move || {
            if let Some(terminals) = terminals {
                terminals.carried_out();
            }
            for job_id in &cancelled_job_ids {
                output_hub.notify_job_ended(&tenant_for_streams, job_id);
            }
            if wake_policies {
                channels.wake_policy_of_tenant(&tenant_for_streams);
            }
        })
        .await?;
    let settings = TenantSigningSettings { signed_script_mode: required, ..settings };
    Ok(respond::body(StatusCode::OK, &signing_info(&tenant, Some(settings))))
}

// ------------------------------------------------------------------------------------- the console's half (MT-164)

/// `POST /api/v1/tenants/{tenant_id}/signing-requests`: prepares a library run for signing (`MT-164`, item 2).
pub async fn prepare(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_prepare(&state.0, granted, request_body).await)
}

async fn try_prepare(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let mut run: RunLibraryScriptRequest = respond::read_json(request_body, JOB_REQUEST_BYTES).await?;
    let id = new_id().map_err(|_| Refusal::Internal)?;
    run.request_id = id.clone();
    prepare_asked(state, &cleared, id, Asked::Library(run)).await
}

/// `POST /api/v1/tenants/{tenant_id}/signing-requests/ad-hoc`: prepares a one-off script for signing (`MT-168`).
pub async fn prepare_ad_hoc(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_prepare_ad_hoc(&state.0, granted, request_body).await)
}

async fn try_prepare_ad_hoc(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: SignAdHocScriptRequest = respond::read_json(request_body, JOB_REQUEST_BYTES).await?;
    let id = new_id().map_err(|_| Refusal::Internal)?;
    let run = request.into_run(id.clone());
    prepare_asked(state, &cleared, id, Asked::AdHoc(run)).await
}

async fn prepare_asked(state: &Shared, cleared: &Cleared, id: Id, asked: Asked) -> Result<Response, Refusal> {
    let code = SigningCode::from_random(random_bytes().map_err(|_| Refusal::Internal)?);
    let operator = cleared.operator().id.clone();
    let tenant = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut plan = asked.plan(state, cleared, None).await?;
    let now_ms = plan.change.now_ms;
    let settings = plan.change.tx.tenant_signing().await.map_err(failed)?;
    let (_, key_list) = list_in_force(&tenant, settings, now_ms)?;
    let devices = plan.change.tx.signing_devices(asked.device_ids()).await.map_err(failed)?;
    // A device that has not said its name yet cannot be signed for: a PC refuses a statement for another name.
    if devices.len() != asked.device_ids().len() {
        return Err(Refusal::Conflict);
    }
    let mut targets = Vec::with_capacity(devices.len());
    for device in devices {
        targets.push(SigningTarget {
            job_id: new_id().map_err(|_| Refusal::Internal)?,
            target: Target {
                device_id: device.id,
                device_key: FixedBytes(device.public_key),
                hostname: device.hostname,
            },
            site: device.site,
        });
    }
    let view = SigningRequest {
        request_id: id.clone(),
        tenant_id: tenant.clone(),
        server_ms: now_ms,
        expires_ms: plan.expires_ms,
        interpreter: plan.interpreter,
        body: std::mem::take(&mut plan.body),
        args: std::mem::take(&mut plan.args),
        env: std::mem::take(&mut plan.resolved.public_env),
        stdin: plan.stdin.take().map(Bytes),
        secrets: std::mem::take(&mut plan.asked),
        timeout_s: plan.timeout_s,
        output_cap_bytes: u64::from(plan.output_cap_bytes),
        targets,
        key_list,
    };
    let declared = std::mem::take(&mut plan.declared);
    // Nothing was changed. The locks and the operator's turn go before anything else is done.
    plan.change.tx.rolled_back().await;
    view.check(now_ms).map_err(|_| Refusal::BadRequest)?;

    let devices = u32::try_from(view.targets.len()).unwrap_or(u32::MAX);
    let new = NewEntry { id, operator, tenant, code, devices, prepared: Prepared { asked, declared, view } };
    keep(state, &state.signing, new, now_ms)
}

/// `GET /api/v1/tenants/{tenant_id}/signing-requests/{request_id}`: what became of an operator's own request. The
/// console asks every few seconds, and a `GET` renews no session (`Q-45`).
pub async fn show_request(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_request(&state.0, granted, &parameters))
}

fn try_show_request(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = named(parameters)?;
    let tenant = cleared.scope()?.tenant();
    let (operator, now_mono_ms) = (&cleared.operator().id, state.clock.monotonic_ms());
    let info = state
        .signing
        .of_operator(operator, tenant, &id, now_mono_ms, Entry::info)
        .or_else(|| state.signing_rules.of_operator(operator, tenant, &id, now_mono_ms, Entry::info))
        .or_else(|| state.signing_protection.of_operator(operator, tenant, &id, now_mono_ms, Entry::info))
        .or_else(|| state.withdrawal_codes.of_operator(operator, tenant, &id, now_mono_ms, Entry::info))
        .ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `POST /api/v1/tenants/{tenant_id}/signing-requests/{request_id}/cancel`: forgets a request.
pub async fn cancel(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_cancel(&state.0, granted, &parameters, request_body).await)
}

async fn try_cancel(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = named(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let tenant = cleared.scope()?.tenant();
    let now_mono_ms = state.clock.monotonic_ms();
    let operator = &cleared.operator().id;
    let cancelled = if state.signing.of_operator(operator, tenant, &id, now_mono_ms, |_| ()).is_some() {
        state.signing.cancel(&id)
    } else if state.signing_rules.of_operator(operator, tenant, &id, now_mono_ms, |_| ()).is_some() {
        state.signing_rules.cancel(&id)
    } else if state.signing_protection.of_operator(operator, tenant, &id, now_mono_ms, |_| ()).is_some() {
        state.signing_protection.cancel(&id)
    } else {
        state.withdrawal_codes.of_operator(operator, tenant, &id, now_mono_ms, |_| ()).ok_or(Refusal::NotFound)?;
        state.withdrawal_codes.cancel(&id)
    };
    if !cancelled {
        return Err(Refusal::Conflict);
    }
    Ok(respond::no_content())
}

/// `POST /api/v1/tenants/{tenant_id}/signing-requests/{request_id}/run`: makes the jobs of a signed request
/// (`MT-164`, item 5).
pub async fn run(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_run(&state.0, granted, &parameters, request_body).await)
}

async fn try_run(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = named(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let operator = cleared.operator().id.clone();
    let tenant = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let (prepared, signed, running) = match state.signing.begin(&operator, &tenant, &id, state.clock.monotonic_ms()) {
        Begun::Run { prepared, signed, running } => (prepared, signed, running),
        Begun::NotSigned => return Err(Refusal::Signing(SigningProblem::NotSigned)),
        Begun::Busy => return Err(Refusal::Conflict),
        // Whatever jobs it made are the answer (PR-158).
        Begun::Gone => {
            let mut reading = cleared.tenant_read(state).await?;
            let ids = reading.tx.jobs_of_request(&operator, &id).await.map_err(failed)?;
            if ids.is_empty() {
                return Err(Refusal::NotFound);
            }
            let records = reading.tx.job_records_by_ids(&ids).await.map_err(failed)?;
            let signers = Signers::read(state, &mut reading.tx).await?;
            let jobs = records.iter().map(|rec| job_summary(rec, &signers)).collect();
            return Ok(respond::body(StatusCode::CREATED, &CreatedJobs { request_id: id, jobs }));
        }
    };
    let mut plan = prepared.asked.plan(state, &cleared, Some((&signed.secrets, prepared.view.expires_ms))).await?;
    // Under the tenant's row: the list, and the names of the devices, are what a PC would judge by now.
    let settings = plan.change.tx.tenant_signing().await.map_err(failed)?;
    let (list, _) = list_in_force(&tenant, settings, plan.change.now_ms)?;
    let stale = Refusal::Signing(SigningProblem::Stale);
    if list.script_key(&signed.signer.key_id()) != Some(&signed.signer) {
        return Err(stale);
    }
    let devices = plan.change.tx.signing_devices(prepared.asked.device_ids()).await.map_err(failed)?;
    let as_signed = |target: &Target| {
        devices.iter().any(|device| {
            device.id == target.device_id
                && device.public_key == target.device_key.0
                && device.hostname == target.hostname
        })
    };
    if !signed.statements.iter().all(|one| as_signed(&one.statement.target)) {
        return Err(stale);
    }
    // `MT-178`, item 3: no PC would run what was taken back meanwhile.
    let statements: Vec<Id> = signed.statements.iter().map(|one| one.statement.statement_id.clone()).collect();
    if plan.change.tx.any_taken_back(&statements).await.map_err(failed)? {
        return Err(stale);
    }
    // In the commit's own step: the secrets go when the jobs are there, whether or not the browser still is. The count
    // goes with it, so that a cancel is refused until the commit has an answer.
    let (registry, ran) = (Arc::clone(&state.signing), id.clone());
    let on_commit = move || {
        registry.ran(&ran);
        drop(running);
    };
    let jobs = queue_run(state, plan, Some(&signed.statements), on_commit).await?;
    Ok(respond::body(StatusCode::CREATED, &CreatedJobs { request_id: id, jobs }))
}

// ---------------------------------------------------------------------------------------- the tool's half (MT-164)

/// The limit on the tool's requests, spent before a body is read.
pub(crate) fn limited(state: &Shared, client: ClientKey) -> Result<(), Refusal> {
    match state.signing_tool.check(client, state.clock.monotonic_ms()) {
        Decision::Allowed => Ok(()),
        Decision::Limited { retry_after_s } => Err(Refusal::RateLimited { retry_after_s }),
    }
}

/// The tenant's list, if the operator of a request that a code found may still do `allowed` there. Every way to fail that is
/// about the code or the operator is one answer (`MT-164`, item 3).
pub(crate) async fn list_for<P>(
    state: &Shared,
    found: &Found<P>,
    allowed: impl Fn(Role) -> bool,
) -> Result<(KeyList, Envelope), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let scope = TenantScope::for_operator(&state.db, &found.operator, &found.tenant)
        .await
        .map_err(failed)?
        .filter(|scope| !scope.is_read_only() && scope.role().is_some_and(&allowed))
        .ok_or(Refusal::NotFound)?;
    let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
    let settings = tx.tenant_signing().await.map_err(failed)?;
    tx.rollback().await;
    list_in_force(&found.tenant, settings, state.wall.now_ms())
}

/// `POST /api/v1/signing/open`: the request that a code stands for, as the signing tool shows it.
pub async fn open(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request_body: Body,
) -> Response {
    answer(try_open(&state.0, client, request_body).await)
}

async fn try_open(state: &Shared, client: ClientKey, request_body: Body) -> Result<Response, Refusal> {
    limited(state, client)?;
    let request: OpenSigningRequest = respond::read_json(request_body, CREDENTIAL_REQUEST_BYTES).await?;
    let code = SigningCode::parse(&request.code.0).map_err(|_| Refusal::NotFound)?.sha256();
    let now_mono_ms = state.clock.monotonic_ms();
    let Some(found) = state.signing.by_code(&code, now_mono_ms) else {
        if state.signing_protection.by_code(&code, now_mono_ms).is_some() {
            return crate::protection::open(state, &code, now_mono_ms).await;
        }
        return crate::signing_rules::open(state, &code, now_mono_ms).await;
    };
    let (_, key_list) = list_for(state, &found, |role| found.prepared.asked.is_for(role)).await?;
    let mut view = found.prepared.view.clone();
    view.server_ms = state.wall.now_ms();
    view.key_list = key_list;
    state.signing.opened(&found.id);
    Ok(respond::body(StatusCode::OK, &view))
}

/// `POST /api/v1/signing/submit`: takes the signatures of a request, and starts nothing (`MT-164`, item 4).
pub async fn submit(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request_body: Body,
) -> Response {
    answer(try_submit(&state.0, client, request_body).await)
}

async fn try_submit(state: &Shared, client: ClientKey, request_body: Body) -> Result<Response, Refusal> {
    limited(state, client)?;
    let mut request = ZeroizingSignedRequest(respond::read_json(request_body, SIGNED_REQUEST_BYTES).await?);
    let code = SigningCode::parse(&request.0.code.0).map_err(|_| Refusal::NotFound)?.sha256();
    let found = state.signing.by_code(&code, state.clock.monotonic_ms()).ok_or(Refusal::NotFound)?;
    let (list, _) = list_for(state, &found, |role| found.prepared.asked.is_for(role)).await?;
    let now_ms = state.wall.now_ms();
    if request.0.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(Refusal::Signing(SigningProblem::Clock));
    }
    let prepared = &found.prepared;
    check_secrets(state, prepared, &request.0.secrets, now_ms)?;
    let statements = prepared.view.accept(&request.0, &list).map_err(|problem| {
        Refusal::Signing(match problem {
            RequestProblem::Signer(_) => SigningProblem::KeyUnknown,
            RequestProblem::Secrets => SigningProblem::Secret,
            RequestProblem::Ended => SigningProblem::Stale,
            _ => SigningProblem::Mismatch,
        })
    })?;
    let signer = *list.script_key(&request.0.key_id).ok_or(Refusal::Signing(SigningProblem::KeyUnknown))?;
    let came_as = Sha256Hex::of(&serde_json::to_vec(&request.0.signatures).map_err(|_| Refusal::Internal)?);
    let signed = Signed { signer, statements, secrets: std::mem::take(&mut request.0.secrets) };
    if state.signing.signed(&found.id, signed, came_as) { Ok(respond::no_content()) } else { Err(Refusal::NotFound) }
}

/// Whether the script takes these secrets, and an agent's frame and the sealed column hold them.
fn check_secrets(
    state: &Shared,
    prepared: &Prepared,
    secrets: &BTreeMap<String, String>,
    now_ms: u64,
) -> Result<(), Refusal> {
    let refused = Refusal::Signing(SigningProblem::Secret);
    let view = &prepared.view;
    let resolved = ZeroizingResolved(match &prepared.asked {
        Asked::Library(run) => {
            let mut parameters = ZeroizingMap(run.parameters.clone());
            parameters.0.extend(secrets.iter().map(|(name, value)| (name.clone(), value.clone())));
            let on_windows = interpreter_supports_os(view.interpreter, OsFamily::Windows);
            resolve_library_parameters(&prepared.declared, &parameters.0, on_windows).map_err(|_| refused)?
        }
        // Exactly the ones that were named, each with a value that a job may have (PR-71).
        Asked::AdHoc(_) => {
            let named = secrets.keys().eq(view.secrets.iter().map(|secret| &secret.name));
            if !named || secrets.values().any(|value| value.len() > 4096 || value.contains('\0')) {
                return Err(refused);
            }
            ResolvedParameters {
                public_env: view.env.clone(),
                secret_values: secrets.clone(),
                secret_env: secrets.keys().cloned().collect(),
            }
        }
    });
    if !secret_env_fits_sealed_bound(&resolved.0.secret_values) {
        return Err(refused);
    }
    verify_offer_wire_bounds(
        now_ms,
        view.expires_ms,
        view.timeout_s,
        u32::try_from(view.output_cap_bytes).unwrap_or(u32::MAX),
        view.interpreter,
        &view.body,
        &view.args,
        &resolved.0.public_env,
        &resolved.0.secret_values,
        &resolved.0.secret_env,
        view.stdin.as_ref().map(|stdin| stdin.0.as_slice()),
        state.bounds.channel_frame_bytes_to_agent.saturating_sub(SIGNED_OFFER_BYTES),
    )
    .map_err(|_| refused)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tm_50_si_18_si_51_check_secrets_and_offer_bounds_zeroize_temporary_secret_maps_on_drop() {
        ownrmm_db::testing::run(async {
            let server = crate::tests::TestServer::start(crate::tests::quick_bounds()).await;
            let id = Id::from_bytes([1; 16]);
            let prepared = Prepared {
                asked: Asked::AdHoc(ownrmm_proto::api::RunAdHocScriptRequest {
                    request_id: id.clone(),
                    device_ids: vec![id.clone()],
                    interpreter: ownrmm_proto::api::Interpreter::Powershell,
                    body: "Write-Output ok".to_owned(),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    secret_env: vec!["API_TOKEN".to_owned()],
                    stdin: None,
                    timeout_s: 30,
                    output_cap_bytes: 1024,
                    expires_in_s: Some(600),
                }),
                declared: Vec::new(),
                view: SigningRequest {
                    request_id: id.clone(),
                    tenant_id: id.clone(),
                    server_ms: 1_000,
                    expires_ms: 600_000,
                    interpreter: ownrmm_proto::api::Interpreter::Powershell,
                    body: "Write-Output ok".to_owned(),
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    stdin: None,
                    secrets: vec![ownrmm_proto::intent::SecretAsked { name: "API_TOKEN".to_owned(), required: true }],
                    timeout_s: 30,
                    output_cap_bytes: 1024,
                    targets: Vec::new(),
                    key_list: Envelope {
                        purpose: String::new(),
                        key_id: String::new(),
                        payload: ownrmm_proto::encoding::Bytes(Vec::new()),
                        signature: FixedBytes([0; 64]),
                    },
                },
            };
            let secrets = BTreeMap::from([("API_TOKEN".to_owned(), "super-secret-value".to_owned())]);
            let before = WIPED_SERVER_SECRETS.load(std::sync::atomic::Ordering::Relaxed);
            check_secrets(&server.running.state.0, &prepared, &secrets, 1_000).expect("valid secrets");
            let after = WIPED_SERVER_SECRETS.load(std::sync::atomic::Ordering::Relaxed);
            assert!(
                after > before,
                "TM-50 / SI-51: check_secrets must zeroize cloned secret maps on drop (delta = {})",
                after - before
            );
            assert!(server.stop().await);
        });
    }

    #[test]
    fn mt_164_a_request_that_is_being_run_is_not_cancelled_and_a_run_that_ends_is_not_counted() {
        let registry: Arc<Runs> = Arc::default();
        let id = Id::from_bytes([1; 16]);
        assert!(registry.cancel(&id), "nothing is there to run");
        let view = SigningRequest {
            request_id: id.clone(),
            tenant_id: id.clone(),
            server_ms: 0,
            expires_ms: 1,
            interpreter: ownrmm_proto::api::Interpreter::Powershell,
            body: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            secrets: Vec::new(),
            timeout_s: 1,
            output_cap_bytes: 0,
            targets: Vec::new(),
            key_list: Envelope {
                purpose: String::new(),
                key_id: String::new(),
                payload: ownrmm_proto::encoding::Bytes(Vec::new()),
                signature: FixedBytes([0; 64]),
            },
        };
        let run = RunLibraryScriptRequest {
            request_id: id.clone(),
            library: ownrmm_proto::api::ScriptLibrary::Tenant,
            script_version_id: id.clone(),
            device_ids: Vec::new(),
            parameters: BTreeMap::new(),
            timeout_s: None,
            output_cap_bytes: None,
            expires_in_s: None,
        };
        let entry = Entry {
            id: id.clone(),
            operator: id.clone(),
            tenant: id.clone(),
            code_sha256: Sha256Hex::of(b"code"),
            ends_mono_ms: 10,
            ends_ms: 10,
            devices: 0,
            prepared: Arc::new(Prepared { asked: Asked::Library(run), declared: Vec::new(), view }),
            phase: Phase::Opened,
            running: 0,
        };
        registry.insert(entry, 0, 4, 64).expect("room");
        assert!(matches!(registry.begin(&id, &id, &id, 0), Begun::NotSigned));
        let signer = ownrmm_proto::sign::SigningKey::from_seed(KeyFamily::Operator, &[7; 32]).public_key();
        let came_as = Sha256Hex::of(b"signatures");
        let signed = Signed { signer, statements: Vec::new(), secrets: BTreeMap::new() };
        assert!(registry.signed(&id, signed, came_as));
        let other = Id::from_bytes([2; 16]);
        for (operator, tenant, request) in [(&other, &id, &id), (&id, &other, &id), (&id, &id, &other)] {
            assert!(matches!(registry.begin(operator, tenant, request, 0), Begun::Gone));
        }
        let run = || match registry.begin(&id, &id, &id, 0) {
            Begun::Run { running, .. } => running,
            _ => panic!("it can run"),
        };
        let (one, two) = (run(), run());
        drop(one);
        assert!(!registry.cancel(&id));
        drop(two);
        assert!(registry.by_code(&Sha256Hex::of(b"code"), 9).is_some());
        // What has run is not cancelled any more: its jobs are there.
        registry.ran(&id);
        assert!(!registry.cancel(&id));
        assert!(matches!(registry.begin(&id, &id, &id, 0), Begun::Gone));
        assert!(registry.of_operator(&id, &id, &id, 9, Entry::info).is_some());
        assert!(registry.of_operator(&id, &id, &id, 10, Entry::info).is_none(), "it ends at its end");
        assert!(registry.cancel(&id), "nothing is left to cancel");
    }
}
