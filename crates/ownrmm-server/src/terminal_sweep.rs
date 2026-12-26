//! Open rows with nobody behind them, and a server that gets its fence back (`docs/spec/multi-tenancy.md`, `MT-160`, item 4,
//! `MT-161`, `MT-241`; `docs/spec/terminal.md`, `RT-42`; `P4.3c`).

use ownrmm_db::cross_tenant::{LostTerminal, due_lost_terminals};
use ownrmm_db::{Hold, TenantScope, TerminalEndReason, TerminalEnding};
use ownrmm_proto::audit::AuditActor;
use tokio::sync::watch;

use crate::log::Value as Logged;
use crate::state::{AppState, Shared};

/// One look finds at most so many. There are sixteen, and what a dead server left.
const MOST: u32 = 500;
/// How soon a look that failed is made again.
const AGAIN: std::time::Duration = std::time::Duration::from_secs(2);
/// How long one row may take. One that somebody else holds is left for the next look.
const ONE_ROW: std::time::Duration = std::time::Duration::from_secs(2);

/// Looks once with each new epoch, before a terminal is opened under it, and every 30 seconds after that. Without the fence it
/// does nothing.
pub(crate) async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let mut fence = shared.terminals.fence.subscribe();
    while !*stop.borrow() {
        let held = *fence.borrow_and_update();
        let went_well = match held {
            None => true,
            Some(epoch) => tokio::select! {
                biased;
                changed = stop.changed() => if changed.is_err() { return } else { continue },
                went_well = pass(shared, epoch) => went_well,
            },
        };
        let pause = if went_well { shared.bounds.terminal_sweep_interval } else { AGAIN };
        tokio::select! {
            biased;
            changed = stop.changed() => if changed.is_err() { return },
            _ = fence.changed() => {}
            () = shared.terminals.look.notified() => {}
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// One pass. `false` when it has to be made again soon.
async fn pass(state: &Shared, epoch: u64) -> bool {
    match look(state, epoch).await {
        Ok(ended_all) => {
            // One row that cannot be ended now does not keep the door shut for every tenant.
            state.terminals.is_ready(epoch);
            ended_all
        }
        Err(error) => {
            deferred(state, &error);
            false
        }
    }
}

fn deferred(state: &Shared, error: &ownrmm_db::Error) {
    state.log.warn("terminal_look_deferred", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
}

/// Ends every open row that no task of this server is responsible for (`MT-160`, item 4). `false` when one could not be ended.
pub(crate) async fn look(state: &Shared, epoch: u64) -> Result<bool, ownrmm_db::Error> {
    // The rows first and the names second, so that one that is opened in between is not taken for a lost one.
    let rows = due_lost_terminals(&state.db, epoch, MOST).await?;
    let names = state.terminals.names();
    let mut ended_all = true;
    for lost in rows.iter().filter(|lost| !names.contains(&lost.claimed.id)) {
        match tokio::time::timeout(ONE_ROW, end(state, epoch, lost)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                deferred(state, &error);
                ended_all = false;
            }
            Err(_) => {
                state.log.warn("terminal_look_deferred", &[("kind", Logged::Text("Timeout"))]);
                ended_all = false;
            }
        }
    }
    Ok(ended_all)
}

async fn end(state: &Shared, epoch: u64, lost: &LostTerminal) -> Result<(), ownrmm_db::Error> {
    let LostTerminal { claimed, epoch: opened_under } = lost;
    let reason = if *opened_under < epoch { TerminalEndReason::ServerRestart } else { TerminalEndReason::ServerError };
    let now_ms = state.wall.now_ms();
    let ending = TerminalEnding { reason, detail: None, exit_code: None, ended_ms: now_ms };
    let mut tx = TenantScope::for_claimed(claimed)?.begin(&state.db).await?;
    if tx.lock_tenant(Hold::Shared).await? != Some(false) {
        return Ok(());
    }
    let Some(device) = tx.terminal_device(&claimed.id).await? else { return Ok(()) };
    if tx.end_terminal(&device, &claimed.id, &ending, AuditActor::System, now_ms).await? {
        tx.commit().await?;
        let terminal = Logged::Text(claimed.id.as_str());
        let reason = Logged::Text(reason.as_str());
        state.log.warn("terminal_ended_for_nobody", &[("terminal_id", terminal), ("reason", reason)]);
    }
    Ok(())
}
