//! The worker of the open rollout: which PC is offered the version now, and when the next ring opens (`docs/spec/self-update.md`,
//! `UP-29`, `UP-33`, `UP-36` to `UP-41`; `docs/spec/multi-tenancy.md`, `MT-192`).
//!
//! It decides when a PC hears of a release and never what runs there: the owner signed that, and each PC judges it (D-12). It
//! is the only one that offers, one PC after another, so the places are never counted wrong. Everything it knows is in the
//! database, so a server that restarts goes on where it was.

use std::collections::BTreeMap;
use std::sync::Arc;

use ownrmm_db::{
    AuditRecord, Error, Moment, Offer, Offering, Pc, PlatformTx, Rollout, RolloutState, Step, Tally, TenantScope,
    open_rollout, ring_name, rollout_places, rollout_tally,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::json::Value;
use tokio::sync::watch;

use crate::log::Value as Logged;
use crate::state::{AppState, Shared};

/// How many connected PCs of a tenant are read with one statement.
const BATCH: usize = 500;

/// Looks at the open rollout every `Bounds::rollout_interval`, for the first time after `Bounds::rollout_quiet` (`UP-29`).
pub async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    if !shared.releases.can_serve() {
        return;
    }
    let mut wait = shared.bounds.rollout_quiet;
    loop {
        let look = async {
            tokio::time::sleep(wait).await;
            if let Err(error) = look(shared).await {
                shared.log.warn("rollout_look_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            }
        };
        tokio::select! {
            biased;
            _ = stop.wait_for(|stopping| *stopping) => return,
            () = look => {}
        }
        wait = shared.bounds.rollout_interval;
    }
}

/// Whether the store has this program now and may offer it to this PC (`UP-27`, `UP-37`, item 4).
fn may_offer(state: &Shared, sha256: &Sha256Hex, pc: &Pc) -> bool {
    let (Some(running), Some(target)) = (pc.running, &pc.target) else { return false };
    state.releases.find(sha256).is_some_and(|release| release.may_be_offered(running, target, pc.barred))
}

/// One look: opens the ring that is due, or finishes the rollout, and offers the version to whoever may have it.
pub(crate) async fn look(state: &Arc<Shared>) -> Result<(), Error> {
    if !state.releases.can_serve() || state.scheduler.is_quarantined() {
        return Ok(());
    }
    let Some(mut rollout) = open_rollout(&state.db).await? else { return Ok(()) };
    let times = &state.bounds.rollout_times;
    let mut tally = rollout_tally(&state.db, &rollout.id, times, state.wall.now_ms()).await?;
    if next_change(&rollout, &tally).is_some() {
        let Some(changed) = advance(state, &rollout.id).await? else { return Ok(()) };
        (rollout, tally) = changed;
    }
    offer_all(state, &rollout, &tally).await
}

/// What a rollout is ready for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Open(DeviceRing),
    Finish,
}

fn next_change(rollout: &Rollout, tally: &Tally) -> Option<Change> {
    if rollout.state != RolloutState::Running {
        return None;
    }
    match rollout.next_ring() {
        Some(ring) => tally.may_open(ring).then_some(Change::Open(ring)),
        None => tally.is_done().then_some(Change::Finish),
    }
}

/// Counts again under the rollout's lock, and opens what is due (`MT-192`, item 3). Gives the rollout as it is now, unless it
/// is over.
async fn advance(state: &Shared, rollout: &Id) -> Result<Option<(Rollout, Tally)>, Error> {
    let mut tx = PlatformTx::begin(&state.db).await?;
    let Some(rollout) = tx.lock_rollout(rollout).await? else { return Ok(None) };
    // Read after the lock, so that nothing that was stored before it is newer.
    let now_ms = state.wall.now_ms();
    let tally = tx.tally_rollout(&rollout.id, &state.bounds.rollout_times, now_ms).await?;
    let Some(change) = next_change(&rollout, &tally) else {
        let _ = tx.rollback().await;
        return Ok(rollout.state.is_open().then_some((rollout, tally)));
    };
    let mut detail = BTreeMap::from([("version".to_owned(), Value::Str(rollout.version.to_string()))]);
    let action = match change {
        Change::Open(ring) => {
            tx.open_ring(&rollout.id, ring, now_ms).await?;
            detail.insert("ring".to_owned(), Value::Str(ring_name(ring).to_owned()));
            "agent_rollout.ring_opened"
        }
        Change::Finish => {
            tx.set_rollout_state(&rollout.id, RolloutState::Finished, None, now_ms).await?;
            "agent_rollout.finished"
        }
    };
    tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::System,
        action: action.to_owned(),
        target: Some(("agent_rollout".to_owned(), Some(rollout.id.clone()))),
        detail,
    });
    tx.commit().await?;
    match change {
        Change::Open(ring) => {
            state.log.info("rollout_ring_opened", &[("ring", Logged::Text(ring_name(ring)))]);
            let mut opened = rollout;
            match ring {
                DeviceRing::Canary => {}
                DeviceRing::Standard => opened.standard_opened_ms = Some(now_ms),
                DeviceRing::Critical => opened.critical_opened_ms = Some(now_ms),
            }
            Ok(Some((opened, tally)))
        }
        Change::Finish => {
            state.log.info("rollout_finished", &[]);
            Ok(None)
        }
    }
}

/// Looks at every connected PC that speaks `update.v1`, and asks the database for a transaction only where something is to be
/// done.
async fn offer_all(state: &Shared, rollout: &Rollout, tally: &Tally) -> Result<(), Error> {
    let is_going = rollout.state == RolloutState::Running && !tally.is_stopped();
    let mut round = Round {
        is_going,
        places: rollout_places(&state.db, &state.bounds.rollout_times, state.wall.now_ms()).await?,
        sent: 0,
    };
    for (scope, pcs) in state.channels.who_takes_updates() {
        for pcs in pcs.chunks(BATCH) {
            // What goes wrong in one tenant keeps no other from an offer.
            if let Err(error) = offer_some(state, &scope, rollout, pcs, &mut round).await {
                failed(state, &error);
            }
        }
    }
    if round.sent > 0 {
        let counts = [("count", Logged::Number(round.sent)), ("places", Logged::Number(round.places))];
        state.log.info("rollout_offered", &counts);
    }
    Ok(())
}

fn failed(state: &Shared, error: &Error) {
    state.log.warn("rollout_offer_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
}

/// What one look knows and does.
struct Round {
    /// Whether anything may be offered. A PC that goes back in the middle of a look ends that.
    is_going: bool,
    places: u64,
    sent: u64,
}

async fn offer_some(
    state: &Shared,
    scope: &TenantScope,
    rollout: &Rollout,
    pcs: &[Id],
    round: &mut Round,
) -> Result<(), Error> {
    let times = &state.bounds.rollout_times;
    let mut reading = scope.begin_read(&state.db).await?;
    let candidates = reading.rollout_candidates(&rollout.id, pcs).await?;
    let _ = reading.rollback().await;
    for candidate in candidates {
        // The connection that the PC has at this moment. A look takes a while, and a new one has an outcome to tell first.
        let Some((session, hello_at_ms)) = state.channels.hello_of(&candidate.device) else { continue };
        let now_ms = state.wall.now_ms();
        let has_place = round.places < state.bounds.rollout_places;
        let program = candidate.pc.target.as_ref().and_then(|target| rollout.programs.get(target));
        let moment = Moment {
            hello_at_ms,
            stands: candidate.pc.stands(rollout.version, &rollout.programs),
            is_open: round.is_going
                && rollout.is_ring_open(candidate.ring)
                && program.is_some_and(|program| may_offer(state, &program.sha256, &candidate.pc)),
            has_place: has_place && !candidate.is_asked_elsewhere(times, now_ms),
            now_ms,
        };
        let mut after = candidate.target.clone();
        if after.next_step(&moment, times) == Step::Leave && after == candidate.target {
            continue;
        }
        match offer_one(state, scope, rollout, &candidate.device, (&session, hello_at_ms), has_place).await {
            Ok(Offering::Offer(_)) => (round.places, round.sent) = (round.places + 1, round.sent + 1),
            Ok(Offering::Repeat(_)) => round.sent += 1,
            Ok(Offering::Stopped) => round.is_going = false,
            Ok(Offering::Nothing(_)) => {}
            // One PC whose row cannot be had keeps nobody else from an offer.
            Err(error) => failed(state, &error),
        }
    }
    Ok(())
}

/// Looks at one PC under its locks. The offer is sent once it is committed (`UP-37`).
async fn offer_one(
    state: &Shared,
    scope: &TenantScope,
    rollout: &Rollout,
    device: &Id,
    (session, hello_at_ms): (&Id, u64),
    has_place: bool,
) -> Result<Offering, Error> {
    let is_in_store = |sha256: &Sha256Hex, pc: &Pc| may_offer(state, sha256, pc);
    let is_connected = || state.channels.hello_of(device).is_some_and(|(now, _)| now == *session);
    let mut tx = scope.begin(&state.db).await?;
    let offer = Offer {
        hello_at_ms,
        is_connected: &is_connected,
        has_place,
        is_in_store: &is_in_store,
        now_ms: state.wall.now_ms(),
    };
    let offering = tx.offer_release(&rollout.id, device, &offer, &state.bounds.rollout_times).await?;
    if offering == Offering::Nothing(false) {
        let _ = tx.rollback().await;
        return Ok(offering);
    }
    tx.commit().await?;
    if let Offering::Offer(sha256) | Offering::Repeat(sha256) = &offering {
        // What cannot be sent now is asked again on its place (`UP-38`).
        let release = state.releases.find(sha256);
        let sent = release.map(|release| {
            let manifest = release.envelope().clone();
            state.channels.send_offer(device, session, &rollout.id, rollout.version, manifest)
        });
        if !matches!(sent, Some(Ok(()))) {
            state.log.info("rollout_offer_not_sent", &[]);
        }
    }
    Ok(offering)
}
