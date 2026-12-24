//! The worker that turns due schedules and waiting occurrences of rules into jobs (`P2.7b`;
//! `docs/spec/multi-tenancy.md`, `MT-89`, `MT-95`, `MT-146` to `MT-154`; `docs/spec/protocol.md`, `PR-70`,
//! `PR-81`, `PR-144`).
//!
//! One sequential task, in active mode only. It claims one pair at a time and handles it in one transaction,
//! so it holds one connection of the pool and a lease never has to outlast more than one transaction. What
//! decides whether a rule may run is judged by `ownrmm_db` from locked rows, and again here against
//! section 10's table and the size of the offer's frame. The audit entries and the alert of a stop are
//! written by the statements that make the jobs and stop the rule.

use std::time::Duration;

use ownrmm_db::cross_tenant::{self, Claimed};
use ownrmm_db::{
    DueScheduleOutcome, Error, ErrorKind, Hold, LockedRuleRun, Role, RuleRunOutcome, RuleRunStep, RuleStopReason,
    TenantScope, TenantTx,
};
use tokio::sync::watch;

use crate::authz::{Action, Facts, Verdict, decide};
use crate::entropy::new_id;
use crate::jobs::rule_offer_fits;
use crate::log::Value as Logged;
use crate::signing_rules::still_signed;
use crate::state::{AppState, Shared};

/// What one [`run_rule_pass`] did (`MT-154`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RulePassReport {
    /// Due schedules that were claimed.
    pub schedules: u32,
    /// Rules whose signature has ended, is missing or is no longer good, that were claimed.
    pub signatures: u32,
    /// Waiting occurrences that were claimed, once for each batch.
    pub occurrences: u32,
    /// Jobs that were made.
    pub jobs: u64,
    /// Rules that were stopped, each with its alert.
    pub stopped_rules: u32,
    /// Pairs whose transaction failed.
    pub errors: u32,
    /// Whether one of the two limits ended the pass while there may have been more to claim.
    pub truncated: bool,
}

/// What came of one claimed pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PairOutcome {
    /// The pair was handled, and this many jobs were made.
    Done(u64),
    /// Its rule was stopped.
    Stopped(RuleStopReason),
    /// Its transaction failed, and nothing of it was kept. The lease ends within a minute.
    Failed,
}

/// Why a pair's transaction failed.
enum PairError {
    Db(Error),
    /// The system gave no random bytes for an identifier.
    Entropy,
}

impl From<Error> for PairError {
    fn from(error: Error) -> Self {
        Self::Db(error)
    }
}

/// Runs a pass every `Bounds::rule_sweep_interval`, or at once after a pass that a limit ended without an
/// error (`MT-154`). The first waits too: the pool opens no connection when the server starts
/// (`docs/security.md`, section 6). A stop ends a pass wherever it is, so a database that does not answer
/// holds no shutdown up. The transaction in hand is then rolled back, and its pair is tried again when the
/// lease ends.
pub async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let mut wait = shared.bounds.rule_sweep_interval;
    loop {
        let pass = async {
            tokio::time::sleep(wait).await;
            run_rule_pass(shared).await
        };
        let report = tokio::select! {
            biased;
            // The sender only ever says stop, and a sender that is gone means the same.
            _ = stop.wait_for(|stopping| *stopping) => return,
            report = pass => report,
        };
        let again = report.truncated && report.errors == 0;
        wait = if again { Duration::ZERO } else { shared.bounds.rule_sweep_interval };
    }
}

/// One pass: first the due schedules, whose occurrences the second half then finds, at most
/// `Bounds::rule_pass_limit` of each. Nothing is claimed while dispatch is frozen after a restore (`TM-53`).
pub(crate) async fn run_rule_pass(state: &Shared) -> RulePassReport {
    let mut report = RulePassReport::default();
    let limit = state.bounds.rule_pass_limit;
    for kind in [Kind::Signature, Kind::Schedule, Kind::Occurrence] {
        let mut claimed_pairs = 0;
        loop {
            if state.scheduler.is_quarantined() {
                return report;
            }
            if claimed_pairs >= limit {
                report.truncated = true;
                break;
            }
            let claimed = match kind {
                Kind::Signature => cross_tenant::due_rule_signatures(&state.db, 1).await,
                Kind::Schedule => cross_tenant::due_schedules(&state.db, 1).await,
                Kind::Occurrence => cross_tenant::due_rule_occurrences(&state.db, 1).await,
            };
            let pair = match claimed {
                Ok(pairs) => pairs.into_iter().next(),
                Err(error) => {
                    state.log.warn("rule_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    report.errors += 1;
                    return report;
                }
            };
            let Some(pair) = pair else { break };
            claimed_pairs += 1;
            let outcome = match kind {
                Kind::Signature => handle_signature(state, &pair).await,
                Kind::Schedule => handle_schedule(state, &pair).await,
                Kind::Occurrence => handle_occurrence(state, &pair).await,
            };
            match outcome {
                PairOutcome::Done(jobs) => report.jobs += jobs,
                PairOutcome::Stopped(_) => {
                    report.stopped_rules += 1;
                    state.delivery.request_fanout();
                }
                PairOutcome::Failed => report.errors += 1,
            }
        }
        match kind {
            Kind::Signature => report.signatures = claimed_pairs,
            Kind::Schedule => report.schedules = claimed_pairs,
            Kind::Occurrence => report.occurrences = claimed_pairs,
        }
    }
    report
}

#[derive(Clone, Copy)]
enum Kind {
    Signature,
    Schedule,
    Occurrence,
}

/// Handles one claimed rule whose signature may be over: judges it again and stops it (`MT-170`, item 3).
pub(crate) async fn handle_signature(state: &Shared, claimed: &Claimed) -> PairOutcome {
    match stop_unsigned(state, claimed).await {
        Ok(Some(reason)) => PairOutcome::Stopped(reason),
        Ok(None) => PairOutcome::Done(0),
        Err(error) => failed(state, claimed, Kind::Signature, &PairError::Db(error)).await,
    }
}

async fn stop_unsigned(state: &Shared, claimed: &Claimed) -> Result<Option<RuleStopReason>, Error> {
    let mut tx = TenantScope::for_claimed(claimed)?.begin(&state.db).await?;
    if tx.lock_tenant(Hold::Shared).await? != Some(false) {
        return Ok(None);
    }
    let stopped = tx.stop_unsigned_rule(&claimed.id, state.wall.now_ms()).await?;
    tx.commit().await?;
    Ok(stopped)
}

/// Handles one claimed schedule: records its occurrence and moves it on (`MT-147`).
pub(crate) async fn handle_schedule(state: &Shared, claimed: &Claimed) -> PairOutcome {
    match record_schedule(state, claimed).await {
        Ok(outcome) => outcome,
        Err(error) => failed(state, claimed, Kind::Schedule, &error).await,
    }
}

async fn record_schedule(state: &Shared, claimed: &Claimed) -> Result<PairOutcome, PairError> {
    let occurrence = new_id().map_err(|_| PairError::Entropy)?;
    let mut tx = TenantScope::for_claimed(claimed)?.begin(&state.db).await?;
    if tx.lock_tenant(Hold::Shared).await? != Some(false) {
        return Ok(PairOutcome::Done(0));
    }
    let outcome = tx.record_due_schedule(&claimed.id, &occurrence, state.wall.now_ms()).await?;
    tx.commit().await?;
    Ok(match outcome {
        DueScheduleOutcome::Stopped(reason) => PairOutcome::Stopped(reason),
        _ => PairOutcome::Done(0),
    })
}

/// Handles one claimed occurrence: judges its rule again and makes one batch of jobs, or stops the rule
/// (`MT-148`).
pub(crate) async fn handle_occurrence(state: &Shared, claimed: &Claimed) -> PairOutcome {
    match dispatch_occurrence(state, claimed).await {
        Ok(outcome) => outcome,
        Err(error) => failed(state, claimed, Kind::Occurrence, &error).await,
    }
}

async fn dispatch_occurrence(state: &Shared, claimed: &Claimed) -> Result<PairOutcome, PairError> {
    let mut tx = TenantScope::for_claimed(claimed)?.begin(&state.db).await?;
    let now_ms = state.wall.now_ms();
    let run = match tx.begin_rule_run(&claimed.id, now_ms).await? {
        RuleRunStep::Ready(run) => run,
        RuleRunStep::Nothing | RuleRunStep::Archived => return Ok(PairOutcome::Done(0)),
        RuleRunStep::Cancelled | RuleRunStep::Missed => {
            tx.commit().await?;
            return Ok(PairOutcome::Done(0));
        }
    };
    let (reason, device) = if let Some(reason) = refusal(state, &mut tx, &run, now_ms).await? {
        (reason, None)
    } else {
        let job_ids = (0..run.devices()).map(|_| new_id()).collect::<Result<Vec<_>, _>>();
        let job_ids = job_ids.map_err(|_| PairError::Entropy)?;
        match tx.make_rule_jobs(&run, &job_ids, now_ms).await? {
            RuleRunOutcome::Made { jobs, .. } => {
                let made = u64::try_from(jobs.len()).unwrap_or(u64::MAX);
                tx.commit().await?;
                return Ok(PairOutcome::Done(made));
            }
            RuleRunOutcome::MustStop { reason, device } => (reason, device),
        }
    };
    tx.stop_rule(&run, reason, device.as_ref(), now_ms).await?;
    tx.commit().await?;
    Ok(PairOutcome::Stopped(reason))
}

/// Why the rule may not run now, judged from the rows that `run` holds locked (`MT-148`, item 4): what the
/// database layer found, then section 10's table for the rule's author, then whether the offer fits a frame.
async fn refusal(
    state: &Shared,
    tx: &mut TenantTx,
    run: &LockedRuleRun,
    now_ms: u64,
) -> Result<Option<RuleStopReason>, Error> {
    if let Some(reason) = run.must_stop() {
        return Ok(Some(reason));
    }
    let role = if run.author().is_super_admin { Some(Role::SuperAdmin) } else { run.author_role() };
    let verdict = role.map(|role| decide(Action::RunApprovedScript, role, Facts::none()));
    // An action that asks for a step-up is not one that a rule can take: nobody is there to confirm it.
    if verdict != Some(Verdict::Allowed { step_up: false }) {
        return Ok(Some(RuleStopReason::RefusedByServer));
    }
    let Some(env) = tx.run_environment(run)? else {
        return Ok(Some(RuleStopReason::ParametersRefused));
    };
    let life_s = run.rule().definition.job_life_s;
    let fits = rule_offer_fits(run.version(), &env, now_ms, life_s, state.bounds.channel_frame_bytes_to_agent);
    if !fits {
        return Ok(Some(RuleStopReason::RefusedByServer));
    }
    let signed = still_signed(state, tx, run, &env, now_ms).await?;
    Ok((!signed).then_some(RuleStopReason::SignatureRefused))
}

/// Logs a pair that failed, and stops its rule when trying again cannot help (`MT-148`, item 6; `MT-154`).
async fn failed(state: &Shared, claimed: &Claimed, kind: Kind, error: &PairError) -> PairOutcome {
    let what = match kind {
        Kind::Signature => "signature",
        Kind::Schedule => "schedule",
        Kind::Occurrence => "occurrence",
    };
    let error = match error {
        PairError::Db(error) => error,
        PairError::Entropy => {
            state.log.warn("rule_run_failed", &[("what", Logged::Text(what)), ("kind", Logged::Text("Entropy"))]);
            return PairOutcome::Failed;
        }
    };
    let text = format!("{:?}", error.kind());
    state.log.warn("rule_run_failed", &[("what", Logged::Text(what)), ("kind", Logged::Text(&text))]);
    if !is_lasting(error.kind()) {
        return PairOutcome::Failed;
    }
    match stop_failing(state, claimed, kind).await {
        Ok(true) => PairOutcome::Stopped(RuleStopReason::RefusedByServer),
        Ok(false) => PairOutcome::Failed,
        Err(error) => {
            let text = format!("{:?}", error.kind());
            state.log.error("rule_stop_failed", &[("what", Logged::Text(what)), ("kind", Logged::Text(&text))]);
            PairOutcome::Failed
        }
    }
}

/// Whether the same transaction would fail again: the database could be reached and refused what it was asked.
fn is_lasting(kind: ErrorKind) -> bool {
    match kind {
        ErrorKind::Unique
        | ErrorKind::ForeignKey
        | ErrorKind::Check
        | ErrorKind::Denied
        | ErrorKind::Invalid
        | ErrorKind::Audit
        | ErrorKind::LockOrder => true,
        ErrorKind::Unavailable | ErrorKind::Migration | ErrorKind::Database => false,
    }
}

async fn stop_failing(state: &Shared, claimed: &Claimed, kind: Kind) -> Result<bool, Error> {
    let mut tx = TenantScope::for_claimed(claimed)?.begin(&state.db).await?;
    if tx.lock_tenant(Hold::Shared).await? != Some(false) {
        return Ok(false);
    }
    let now_ms = state.wall.now_ms();
    let stopped = match kind {
        Kind::Signature | Kind::Schedule => tx.stop_failing_schedule(&claimed.id, now_ms).await?,
        Kind::Occurrence => tx.stop_failing_run(&claimed.id, now_ms).await?,
    };
    tx.commit().await?;
    Ok(stopped)
}
