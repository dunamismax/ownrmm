//! What devices say they were offered by Windows Update (`docs/spec/multi-tenancy.md`, `MT-188`; `docs/spec/patching.md`,
//! `WU-25`, `WU-64`). An operator has to see what to decide about. All of it is the devices' own word.

use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{CompiledPolicyRow, ErrorKind, OfferCursor, TenantOffer};
use ownrmm_policy::{Cause, Decided, Evidence, Offer, UpdateSettings, decide, is_snapshot_current};
use ownrmm_proto::api::{
    DeviceScanAttempt, DeviceSnapshotInfo, DeviceUpdateInfo, DeviceUpdateWindow, DeviceUpdatesResponse,
    IncompleteReason, Page, PatchDecision, RequestedRestartInfo, RingCounts, TenantUpdateInfo, UpdateCause,
};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::{OfferedUpdate, PatchReport, PatchSnapshot, RestartCause, RestartReport, UpdateIdentity};
use ownrmm_proto::policy::{
    CompiledPolicyDocument, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
};

use crate::access::Granted;
use crate::authz::Facts;
use crate::installs::{refusals, settings_in_force};
use crate::policy_api::DEVICE_PARAMETER;
use crate::respond::{self, Refusal};
use crate::restarts;
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::update_decisions::read_ms;
use crate::update_effect::{count_ring, describe};

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// Reads `after=<ms or none>.<UpdateID>.<revision>`.
fn read_cursor(query: Option<&str>) -> Result<Option<OfferCursor>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else { return Ok(None) };
    let cursor = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    let mut parts = cursor.split('.');
    let (Some(released), Some(id), Some(revision), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::BadRequest);
    };
    let released_ms = if released == "none" { None } else { Some(read_ms(released)?) };
    let update_id = Id::parse(id).map_err(|_| Refusal::BadRequest)?;
    let revision = u32::try_from(read_ms(revision)?).map_err(|_| Refusal::BadRequest)?;
    let identity = UpdateIdentity::new(update_id, revision).map_err(|_| Refusal::BadRequest)?;
    Ok(Some(OfferCursor { released_ms, identity }))
}

fn write_cursor(last: &OfferCursor) -> String {
    let released = last.released_ms.map_or_else(|| "none".to_owned(), |at_ms| at_ms.to_string());
    format!("{released}.{}.{}", last.identity.update_id(), last.identity.revision())
}

/// `GET /api/v1/tenants/{tenant_id}/updates` (`MT-188`, item 1).
pub async fn tenant(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant(&state.0, granted, request.uri().query()).await)
}

fn tenant_info(offer: TenantOffer) -> TenantUpdateInfo {
    let mut offered = RingCounts::default();
    for (ring, devices) in offer.rings {
        count_ring(&mut offered, ring, devices);
    }
    TenantUpdateInfo { update: describe(&offer.update), offered, decisions: offer.decisions }
}

async fn try_tenant(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = read_cursor(query)?;
    let limit = state.bounds.update_rows_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.tenant_offers(after.as_ref(), limit).await;
    let found = found.map_err(|error| database_refusal(state, &error))?;
    let next_cursor = found.next.as_ref().map(write_cursor);
    let items: Vec<TenantUpdateInfo> = found.offers.into_iter().map(tenant_info).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/updates` (`MT-188`, item 2).
pub async fn device(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_device(&state.0, granted, &parameters).await)
}

/// The settings that a device judged by, if the server still has them: those of the policy that its report names, or the
/// built-in ones for a report that names none (`WU-64`).
fn settings_of(report: &PatchReport, device: &Id, compiled: Option<&CompiledPolicyRow>) -> Option<UpdateSettings> {
    let Some(named) = report.policy_sha256 else { return Some(UpdateSettings::of(None)) };
    let stored = compiled.filter(|stored| Sha256Hex(stored.sha256) == named)?;
    let families = BTreeMap::from([
        (DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major),
        (WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major),
    ]);
    let document = CompiledPolicyDocument::decode_canonical_bytes(&stored.document, &named, device, &families).ok()?;
    let family = document.families.get(WINDOWS_UPDATE_FAMILY).and_then(|family| family.as_windows_update());
    Some(UpdateSettings::of(family.map(|(_, settings)| settings)))
}

fn cause_info(cause: Cause) -> UpdateCause {
    match cause {
        Cause::NeverInstalled => UpdateCause::NeverInstalled,
        Cause::UnknownClassification => UpdateCause::UnknownClassification,
        Cause::Unreadable => UpdateCause::Unreadable,
        Cause::Key(key, source) => UpdateCause::Decision { key, level: source.level, decision_id: source.decision_id },
        Cause::ReplacedBy(update_id) => UpdateCause::ReplacedBy { update_id },
        Cause::Setting(setting) => UpdateCause::Setting { setting: setting.to_owned() },
        Cause::NoEvidence => UpdateCause::NoEvidence,
    }
}

/// What decided about each update, as far as the server comes to the device's own answer.
fn causes(
    report: &PatchReport,
    snapshot: &PatchSnapshot,
    settings: Option<&UpdateSettings>,
) -> Vec<Option<UpdateCause>> {
    // The device judged at the time of its report, if it was certain of it.
    let is_certain = report.collected.time_source == InventoryTimeSource::ServerEstimate;
    let offered: Vec<Offer<'_>> = snapshot.updates.iter().map(|update| Offer { update, unreadable: false }).collect();
    let evidence = Evidence {
        offered: &offered,
        source: snapshot.source.kind,
        replaces: &BTreeMap::new(),
        verified: &BTreeSet::new(),
        unsettled: &BTreeSet::new(),
        now_ms: is_certain.then_some(report.collected.at_ms),
    };
    let decided: BTreeMap<UpdateIdentity, Decided> =
        settings.map(|settings| decide(settings, &evidence)).unwrap_or_default();
    let was_unreadable = snapshot.incomplete.contains(&IncompleteReason::Unreadable);
    let cause = |update: &OfferedUpdate| {
        let decided = decided.get(&update.identity)?;
        if decided.decision == update.decision {
            Some(cause_info(decided.cause.clone()))
        } else {
            (update.decision == PatchDecision::Held && was_unreadable).then_some(UpdateCause::Unreadable)
        }
    };
    snapshot.updates.iter().map(cause).collect()
}

async fn try_device(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let now_ms = state.wall.now_ms();
    let mut reading = cleared.tenant_read(state).await?;
    let active = reading.tx.is_device_active(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let mut shown = DeviceUpdatesResponse {
        device_id: device_id.clone(),
        active,
        can_install: false,
        can_restart: false,
        restart_refusal: None,
        restarts_left: None,
        requested_restart: None,
        unreadable: false,
        received_ms: None,
        attempt: None,
        snapshot: None,
        next_window: None,
    };
    if active {
        shown.can_install = reading.tx.device_installs(&device_id).await.map_err(failed)?.unwrap_or(false);
        shown.can_restart = reading.tx.device_restarts(&device_id).await.map_err(failed)?.unwrap_or(false);
    }
    let stored = match reading.tx.device_patch_report(&device_id).await {
        _ if !active => None,
        // A report that a newer server stored, for example.
        Err(error) if error.kind() == ErrorKind::Invalid => {
            shown.unreadable = true;
            None
        }
        stored => stored.map_err(failed)?,
    };
    let Some(stored) = stored else { return Ok(respond::body(StatusCode::OK, &shown)) };
    let delivery = reading.tx.device_policy_delivery_state(&device_id).await.map_err(failed)?;
    drop(reading);

    let report = &stored.report;
    let compiled = delivery.and_then(|delivery| delivery.compiled);
    let settings = settings_of(report, &device_id, compiled.as_ref());
    if shown.can_restart {
        shown.restarts_left = report.restarts_left;
        let refusal = restarts::refusal(&device_id, compiled.as_ref(), Some(&stored), now_ms);
        shown.restart_refusal = refusal.map(|why| why.as_str().to_owned());
        shown.requested_restart = requested_restart(report);
    }
    let refusals = refusals(report, &settings_in_force(&device_id, compiled.as_ref()), now_ms);
    shown.received_ms = Some(stored.received_at_ms);
    shown.attempt = report.attempt.as_ref().map(|attempt| DeviceScanAttempt {
        trigger: attempt.trigger,
        finished_ms: attempt.finished.at_ms,
        result: attempt.result,
        hresult: attempt.hresult,
    });
    shown.next_window = report
        .next_window
        .as_ref()
        .map(|window| DeviceUpdateWindow { start_ms: window.start_ms, end_ms: window.end_ms });
    if let (Some(snapshot), Some(received_ms)) = (&report.snapshot, stored.snapshot_received_at_ms) {
        let hours = settings.as_ref().map_or(UpdateSettings::of(None).scan_interval_hours, |s| s.scan_interval_hours);
        let updates = snapshot.updates.iter().zip(causes(report, snapshot, settings.as_ref()));
        shown.snapshot = Some(DeviceSnapshotInfo {
            observed_ms: snapshot.observed.at_ms,
            received_ms,
            current: is_snapshot_current(snapshot.observed, received_ms, now_ms, hours),
            source: snapshot.source.kind,
            incomplete: snapshot.incomplete.clone(),
            offered: snapshot.offered,
            updates: updates
                .map(|(update, cause)| DeviceUpdateInfo {
                    update: describe(update),
                    decision: update.decision,
                    eligible_at_ms: update.eligible_at_ms,
                    cause,
                    attention: update.attention,
                    hidden: update.hidden,
                    downloaded: update.downloaded,
                    install_refusal: refusals.get(&update.identity).map(|reason| reason.as_str().to_owned()),
                })
                .collect(),
        });
    }
    Ok(respond::body(StatusCode::OK, &shown))
}

/// The restart that an operator asked for, as the device's last report has it (`PR-303`).
fn requested_restart(report: &PatchReport) -> Option<RequestedRestartInfo> {
    let RestartReport::Needed(needed) = &report.restart else { return None };
    (needed.cause == RestartCause::Operator).then(|| RequestedRestartInfo {
        state: needed.state.as_str().to_owned(),
        until_ms: needed.until_ms,
        snoozes_used: needed.snoozes_used,
        problem: needed.problem.map(|problem| problem.as_str().to_owned()),
        signed_in: needed.people.map(|people| people.signed_in),
        away: needed.people.map(|people| people.away),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_188_a_page_of_updates_goes_on_after_a_row_that_is_named_in_one_way() {
        const UPDATE: &str = "0f0f0f0f-0000-4000-8000-00000000000a";
        let identity = UpdateIdentity::new(Id::parse(UPDATE).expect("an identifier"), 200).expect("an update");
        let read = |released: &str| read_cursor(Some(&format!("after={released}.{UPDATE}.200")));
        assert_eq!(read_cursor(None), Ok(None));
        assert_eq!(read("17"), Ok(Some(OfferCursor { released_ms: Some(17), identity: identity.clone() })));
        assert_eq!(read("none"), Ok(Some(OfferCursor { released_ms: None, identity })));
        for bad in ["-1", "017", "", "9007199254740992"] {
            assert_eq!(read(bad), Err(Refusal::BadRequest), "{bad}");
        }
        for bad in [
            format!("after=17.{UPDATE}"),
            format!("after=17.{UPDATE}.2147483648"),
            format!("after=17.{UPDATE}.200.1"),
            format!("from=17.{UPDATE}.200"),
            "after=17.x.200".to_owned(),
        ] {
            assert_eq!(read_cursor(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
