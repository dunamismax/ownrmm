//! Rules that wait for an operator's signature (`docs/spec/multi-tenancy.md`, `MT-169` to `MT-171`;
//! `docs/spec/signed-intent.md`, `SI-87` to `SI-89`).
//!
//! It is `crate::signing` for a rule: prepared in the console, signed in the tool, and used by the operator's own session.
//! Using it stores the signature with the rule and enables the rule. **This is the honest server's half, and it protects no
//! PC:** each one judges every run by itself (`SI-84`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    Hold, LockedRuleRun, NewRuleSignature, PolicyTarget, Role, RuleDefinition, RuleSchedule, RuleStatements,
    RuleTrigger, ScriptVersionRecord, TenantTx,
};
use ownrmm_proto::api::{PrepareRuleSigningRequest, SMALL_REQUEST_BYTES, SignRuleRequest, SigningRequestState};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex};
use ownrmm_proto::intent::rule::START_WITHIN_S;
use ownrmm_proto::intent::{
    AcceptedRuleStatement, Action as SignedAction, RULE_SIGNING_TARGETS, RequestProblem, RulePc, RuleSigningRequest,
    RuleStatement, RuleTimes, SIGNED_REQUEST_BYTES, SIGNER_CLOCK_MS, SignedRuleRequest, SignedTrigger, SigningCode,
    Target, UtcOffset,
};
use ownrmm_proto::job::Script;
use ownrmm_proto::json;
use ownrmm_proto::sign::{Envelope, PublicKey};

use crate::access::Granted;
use crate::alert_routes::reject_non_empty_query;
use crate::authz::{Action, Facts, Verdict, decide};
use crate::client::ClientKey;
use crate::entropy::{new_id, random_bytes};
use crate::respond::{self, Refusal, RuleProblem, SigningProblem};
use crate::rules::{self, Before};
use crate::session::database_refusal;
use crate::signing::{Begun, NewEntry, Registry, keep, limited, list_for, list_in_force, stored_list};
use crate::state::{AppState, Listener, Shared};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// How long a signature may be asked for (`Q-160`).
const SIGNATURE_DAYS: std::ops::RangeInclusive<u32> = 7..=365;
/// How far before now the offsets of a time zone begin (`SI-78`): far more than the two days that a statement needs, for a
/// signer whose clock is behind.
const OFFSETS_BEFORE_MS: u64 = 30 * DAY_MS;
/// The shortest life of a job of an alert's signed rule: a PC may ask it to wait for five minutes (`PR-204`).
const ALERT_JOB_LIFE_S: u32 = 600;

/// Every rule that waits for its signature.
pub(crate) type Rules = Registry<PreparedRule, SignedRule>;

/// What was fixed when a rule was prepared.
pub(crate) struct PreparedRule {
    rule: Id,
    revision: u64,
    definition: RuleDefinition,
    /// What the tool is shown. Its key list and its time are filled in when it is opened.
    view: RuleSigningRequest,
}

/// The signature that was handed in.
pub(crate) struct SignedRule {
    signer: PublicKey,
    signed_ms: u64,
    statements: Vec<AcceptedRuleStatement>,
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// Whether somebody with this role may change a rule at all.
fn may_sign_rules(role: Role) -> bool {
    !matches!(decide(Action::EditSchedule, role, Facts::none()), Verdict::Denied)
}

/// Whether a rule is signed for every device of its tenant (`SI-87`, item 1; `Q-161`).
pub(crate) fn is_for_every_device(trigger: &RuleTrigger, target: &PolicyTarget) -> bool {
    matches!(target, PolicyTarget::Tenant) || *trigger == RuleTrigger::Enrollment
}

/// How long after a slot, or after it was set off, a run may still start: as late as the server may begin, and as long as a
/// job then waits for its PC (`SI-79`, `MT-169`).
fn start_within_s(definition: &RuleDefinition) -> u32 {
    definition.late_limit_s.saturating_add(definition.job_life_s).clamp(*START_WITHIN_S.start(), *START_WITHIN_S.end())
}

/// What a signature says of a rule's trigger and its limits.
fn signed_trigger(definition: &RuleDefinition, offsets: Vec<UtcOffset>) -> SignedTrigger {
    match &definition.trigger {
        RuleTrigger::Schedule(schedule) => SignedTrigger::Schedule(RuleTimes {
            weekdays: schedule.weekdays,
            local_minute: schedule.local_minute,
            offsets,
            start_within_s: start_within_s(definition),
        }),
        RuleTrigger::Enrollment => SignedTrigger::Enrollment {},
        RuleTrigger::Alert(kind) => SignedTrigger::Alert {
            alert_kind: kind.as_str().to_owned(),
            gap_s: definition.cooldown_s,
            runs_per_day: definition.cutoff_runs,
        },
    }
}

/// The offsets of a schedule's time zone until `until_ms`, if the times they give are PostgreSQL's own (`MT-169`, item 1).
async fn offsets_of(
    state: &Shared,
    tx: &mut TenantTx,
    schedule: &RuleSchedule,
    now_ms: u64,
    until_ms: u64,
) -> Result<Vec<UtcOffset>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let from_ms = now_ms.saturating_sub(OFFSETS_BEFORE_MS) / 60_000 * 60_000;
    let offsets = tx
        .zone_offsets(&schedule.time_zone, from_ms, until_ms.saturating_add(DAY_MS))
        .await
        .map_err(failed)?
        .ok_or(Refusal::Rule(RuleProblem::Schedule))?;
    let offsets: Vec<UtcOffset> =
        offsets.into_iter().map(|(from_ms, utc_offset_min)| UtcOffset { from_ms, utc_offset_min }).collect();
    let times = RuleTimes {
        weekdays: schedule.weekdays,
        local_minute: schedule.local_minute,
        offsets: offsets.clone(),
        start_within_s: *START_WITHIN_S.start(),
    };
    let mut last_ms = now_ms;
    let ours = std::iter::from_fn(|| {
        last_ms = times.next(last_ms).filter(|slot_ms| *slot_ms < until_ms)?;
        Some(last_ms)
    });
    let theirs = tx.schedule_slots(schedule, now_ms, until_ms).await.map_err(failed)?;
    if ours.eq(theirs) { Ok(offsets) } else { Err(Refusal::Rule(RuleProblem::Schedule)) }
}

/// For whom a rule is, in words, for the tool to show as the server's.
fn aimed_at(definition: &RuleDefinition, name: Option<&str>) -> String {
    let name = name.unwrap_or("without a name");
    match &definition.target {
        PolicyTarget::Site(_) => format!("the site {name}"),
        PolicyTarget::Ring(ring) => format!("the ring {}", ownrmm_db::ring_name(*ring)),
        PolicyTarget::Tag(_) => format!("the tag {name}"),
        PolicyTarget::Device(_) => format!("the PC {name}"),
        PolicyTarget::Tenant => "every PC of the tenant".to_owned(),
    }
}

/// `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/signing-requests`: prepares a rule for signing (`MT-169`, item 1).
pub async fn prepare(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_prepare(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_prepare(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = rules::named(parameters)?;
    let asked: PrepareRuleSigningRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if !SIGNATURE_DAYS.contains(&asked.days) {
        return Err(Refusal::BadRequest);
    }
    let (operator, tenant) = (cleared.operator().id.clone(), cleared.scope()?.tenant().clone());
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let settings = change.tx.tenant_signing().await.map_err(failed)?;
    let (_, key_list) = list_in_force(&tenant, settings, now_ms)?;
    let stored = change.tx.rule(&id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    // Everything that enabling it judges, by the statement that does it. This transaction is rolled back.
    let definition = stored.definition;
    let outcome =
        change.tx.save_rule(&id, asked.revision, &definition, false, &operator, now_ms).await.map_err(failed)?;
    let (_, offer) = rules::saved(outcome)?;
    if !signed_offer_fits(state, &offer.version, &offer.env, now_ms, &definition) {
        return Err(Refusal::Rule(RuleProblem::OfferTooLarge));
    }
    if matches!(definition.trigger, RuleTrigger::Alert(_)) && definition.job_life_s < ALERT_JOB_LIFE_S {
        return Err(Refusal::Rule(RuleProblem::Limits));
    }

    let until_ms = now_ms.saturating_add(u64::from(asked.days) * DAY_MS);
    let (offsets, time_zone) = match &definition.trigger {
        RuleTrigger::Schedule(schedule) => {
            (offsets_of(state, &mut change.tx, schedule, now_ms, until_ms).await?, Some(schedule.time_zone.clone()))
        }
        RuleTrigger::Enrollment | RuleTrigger::Alert(_) => (Vec::new(), None),
    };
    let names = change.tx.rule_names(std::slice::from_ref(&id)).await.map_err(failed)?;
    let pcs = if is_for_every_device(&definition.trigger, &definition.target) {
        None
    } else {
        Some(pcs_of(state, &mut change.tx, &id).await?)
    };
    let request_id = new_id().map_err(|_| Refusal::Internal)?;
    let view = RuleSigningRequest {
        request_id: request_id.clone(),
        tenant_id: tenant.clone(),
        server_ms: now_ms,
        rule_id: id.clone(),
        rule_name: definition.name.clone(),
        signature_ends_ms: until_ms,
        trigger: signed_trigger(&definition, offsets),
        time_zone,
        aimed_at: aimed_at(&definition, names.get(&id).and_then(|names| names.target.as_deref())),
        interpreter: offer.version.interpreter,
        body: offer.version.body,
        env: offer.env,
        timeout_s: offer.version.timeout_s,
        output_cap_bytes: u64::from(offer.version.output_cap_bytes),
        pcs,
        key_list,
    };
    // Nothing was changed. The locks and the operator's turn go before anything else is done.
    change.tx.rolled_back().await;
    view.check(now_ms).map_err(|problem| match problem {
        RequestProblem::NoSlot => Refusal::Rule(RuleProblem::Schedule),
        RequestProblem::TargetCount => Refusal::Rule(RuleProblem::SigningTargets),
        _ => Refusal::BadRequest,
    })?;

    let code = SigningCode::from_random(random_bytes().map_err(|_| Refusal::Internal)?);
    let devices = view.pcs.as_ref().map_or(0, |pcs| u32::try_from(pcs.len()).unwrap_or(u32::MAX));
    let prepared = PreparedRule { rule: id, revision: asked.revision, definition, view };
    let new = NewEntry { id: request_id, operator, tenant, code, devices, prepared };
    keep(state, &state.signing_rules, new, now_ms)
}

/// The PCs that a rule's target has now (`MT-169`, item 1). One that never gave its name cannot be signed for.
async fn pcs_of(state: &Shared, tx: &mut TenantTx, rule: &Id) -> Result<Vec<RulePc>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let ids = tx.rule_target_devices(rule, RULE_SIGNING_TARGETS).await.map_err(failed)?;
    let devices =
        if ids.len() > RULE_SIGNING_TARGETS { Vec::new() } else { tx.signing_devices(&ids).await.map_err(failed)? };
    if devices.is_empty() {
        return Err(Refusal::Rule(RuleProblem::SigningTargets));
    }
    let pcs = devices.into_iter().map(|device| RulePc {
        target: Target { device_id: device.id, device_key: FixedBytes(device.public_key), hostname: device.hostname },
        site: device.site,
    });
    Ok(pcs.collect())
}

/// [`crate::jobs::rule_offer_fits`] with room for the statement (`PR-203`, item 5).
fn signed_offer_fits(
    state: &Shared,
    version: &ScriptVersionRecord,
    env: &BTreeMap<String, String>,
    now_ms: u64,
    definition: &RuleDefinition,
) -> bool {
    let frame = state.bounds.channel_frame_bytes_to_agent.saturating_sub(ownrmm_proto::intent::SIGNED_OFFER_BYTES);
    crate::jobs::rule_offer_fits(version, env, now_ms, definition.job_life_s, frame)
}

/// What a code opens when it stands for a rule.
pub(crate) async fn open(state: &Shared, code: &Sha256Hex, now_mono_ms: u64) -> Result<Response, Refusal> {
    let found = state.signing_rules.by_code(code, now_mono_ms).ok_or(Refusal::NotFound)?;
    let (_, key_list) = list_for(state, &found, may_sign_rules).await?;
    let mut view = found.prepared.view.clone();
    view.server_ms = state.wall.now_ms();
    view.key_list = key_list;
    state.signing_rules.opened(&found.id);
    Ok(respond::body(StatusCode::OK, &view))
}

/// `POST /api/v1/signing/submit-rule`: takes the signature of a rule, and changes no rule (`MT-164`, item 4).
pub async fn submit(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request_body: Body,
) -> Response {
    answer(try_submit(&state.0, client, request_body).await)
}

async fn try_submit(state: &Shared, client: ClientKey, request_body: Body) -> Result<Response, Refusal> {
    limited(state, client)?;
    let request: SignedRuleRequest = respond::read_json(request_body, SIGNED_REQUEST_BYTES).await?;
    let code = SigningCode::parse(&request.code.0).map_err(|_| Refusal::NotFound)?.sha256();
    let found = state.signing_rules.by_code(&code, state.clock.monotonic_ms()).ok_or(Refusal::NotFound)?;
    let (list, _) = list_for(state, &found, may_sign_rules).await?;
    if request.signed_ms > state.wall.now_ms().saturating_add(SIGNER_CLOCK_MS) {
        return Err(Refusal::Signing(SigningProblem::Clock));
    }
    let signer = *list.script_key(&request.key_id).ok_or(Refusal::Signing(SigningProblem::KeyUnknown))?;
    let came_as = Sha256Hex::of(&serde_json::to_vec(&request.signatures).map_err(|_| Refusal::Internal)?);
    let signed_ms = request.signed_ms;
    // Up to a thousand signatures are checked, which is no work for the runtime's own threads.
    let prepared = Arc::clone(&found.prepared);
    let accepted = tokio::task::spawn_blocking(move || prepared.view.accept(&request, &list));
    let statements = accepted.await.map_err(|_| Refusal::Internal)?.map_err(|problem| {
        Refusal::Signing(match problem {
            RequestProblem::Signer(_) => SigningProblem::KeyUnknown,
            RequestProblem::Ended | RequestProblem::NoSlot => SigningProblem::Stale,
            _ => SigningProblem::Mismatch,
        })
    })?;
    let signed = SignedRule { signer, signed_ms, statements };
    if state.signing_rules.signed(&found.id, signed, came_as) {
        Ok(respond::no_content())
    } else {
        Err(Refusal::NotFound)
    }
}

/// `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/sign`: stores the signature with the rule, and enables it
/// (`MT-169`, item 3).
pub async fn sign(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_sign(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_sign(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = rules::named(parameters)?;
    let SignRuleRequest { request_id } = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let (operator, tenant) = (cleared.operator().id.clone(), cleared.scope()?.tenant().clone());
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let now_mono_ms = state.clock.monotonic_ms();
    let (prepared, signed, running) = match state.signing_rules.begin(&operator, &tenant, &request_id, now_mono_ms) {
        Begun::Run { prepared, signed, running } if prepared.rule == id => (prepared, signed, running),
        Begun::NotSigned => return Err(Refusal::Signing(SigningProblem::NotSigned)),
        Begun::Busy => return Err(Refusal::Conflict),
        Begun::Run { .. } => return Err(Refusal::NotFound),
        // An answer that was lost: the rule is signed, and this is it.
        Begun::Gone => {
            let used = state.signing_rules.of_operator(&operator, &tenant, &request_id, now_mono_ms, |entry| {
                entry.info().state == SigningRequestState::Ran && entry.prepared().rule == id
            });
            if used != Some(true) {
                return Err(Refusal::NotFound);
            }
            let mut reading = cleared.tenant_read(state).await?;
            let rule = reading.tx.rule(&id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
            return Ok(respond::body(StatusCode::OK, &rules::read_info(state, &mut reading.tx, rule).await?));
        }
    };

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    // Under the tenant's row: the list, and the names of the devices, are what a PC would judge by now.
    let settings = change.tx.tenant_signing().await.map_err(failed)?;
    let (list, _) = list_in_force(&tenant, settings, now_ms)?;
    if list.script_key(&signed.signer.key_id()) != Some(&signed.signer) {
        return Err(Refusal::Signing(SigningProblem::Stale));
    }
    let statements = statements_to_store(state, &mut change.tx, &signed.statements).await?;
    let covered = prepared.view.pcs.as_ref().map(Vec::len);
    let signature = NewRuleSignature {
        signed_ms: signed.signed_ms,
        until_ms: prepared.view.signature_ends_ms,
        key_id: signed.signer.key_id(),
        statements,
    };
    let stored = change.tx.rule(&id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let before = Before { author: stored.author, stopped: stored.stopped.map(|(reason, _)| reason) };
    let outcome = change
        .tx
        .sign_rule(&id, prepared.revision, &prepared.definition, &signature, &operator, now_ms)
        .await
        .map_err(failed)?;
    let (registry, ran) = (Arc::clone(&state.signing_rules), request_id);
    // In the commit's own step, as a run's: a cancel is refused until the commit has an answer.
    let on_commit = move || {
        registry.ran(&ran);
        drop(running);
    };
    let signed_as = Some((&signature, covered));
    let info = rules::finish(state, &cleared, change, "rule.sign", Some(before), outcome, signed_as, on_commit).await?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// The statements as they are stored. Each device still has the key and the name that were signed, or somebody signs again.
async fn statements_to_store(
    state: &Shared,
    tx: &mut TenantTx,
    signed: &[AcceptedRuleStatement],
) -> Result<RuleStatements, Refusal> {
    let text = |envelope: &Envelope| serde_json::to_string(envelope).map_err(|_| Refusal::Internal);
    if let [AcceptedRuleStatement { statement: RuleStatement { target: None, .. }, envelope }] = signed {
        return Ok(RuleStatements::EveryDevice(text(envelope)?));
    }
    let targets: Vec<&Target> = signed.iter().filter_map(|one| one.statement.target.as_ref()).collect();
    let ids: Vec<Id> = targets.iter().map(|target| target.device_id.clone()).collect();
    let devices = tx.signing_devices(&ids).await.map_err(|error| database_refusal(state, &error))?;
    let devices: BTreeMap<&Id, _> = devices.iter().map(|device| (&device.id, device)).collect();
    let mut stored = Vec::with_capacity(signed.len());
    for (target, one) in targets.iter().zip(signed) {
        let as_signed = devices
            .get(&target.device_id)
            .is_some_and(|device| device.public_key == target.device_key.0 && device.hostname == target.hostname);
        if !as_signed {
            return Err(Refusal::Signing(SigningProblem::Stale));
        }
        stored.push((target.device_id.clone(), target.hostname.clone(), text(&one.envelope)?));
    }
    Ok(RuleStatements::Devices(stored))
}

/// Whether a signed rule's run is still what was signed (`MT-170`, item 2): by a key that is on the tenant's list, for this
/// script, these limits and this slot. A PC judges all of it again. `true` when no device of the batch has a statement, and
/// for a rule that is not signed.
pub(crate) async fn still_signed(
    state: &Shared,
    tx: &mut TenantTx,
    run: &LockedRuleRun,
    env: &BTreeMap<String, String>,
    now_ms: u64,
) -> Result<bool, ownrmm_db::Error> {
    let Some(text) = run.statement() else { return Ok(true) };
    let rule = run.rule();
    if !signed_offer_fits(state, run.version(), env, now_ms, &rule.definition) {
        return Ok(false);
    }
    let signing = tx.tenant_signing().await?.and_then(|settings| settings.signing);
    let Some((list, _)) = signing.and_then(|signing| stored_list(tx.tenant_id(), &signing)) else { return Ok(false) };
    let Ok(envelope) = json::decode::<Envelope>(text.as_bytes(), SIGNED_REQUEST_BYTES) else { return Ok(false) };
    let Ok(statement) = RuleStatement::read(&envelope, &list) else { return Ok(false) };
    let version = run.version();
    let mut script = Script::new(version.interpreter, version.body.clone());
    script.env.clone_from(env);
    let action = SignedAction::of(&script, version.timeout_s, u64::from(version.output_cap_bytes), None);
    let offsets = match &statement.trigger {
        SignedTrigger::Schedule(times) => {
            // The time-zone data can have changed since: the PC goes by what was signed.
            if run.scheduled_ms().is_some_and(|slot_ms| times.latest(slot_ms) != Some(slot_ms)) {
                return Ok(false);
            }
            times.offsets.clone()
        }
        _ => Vec::new(),
    };
    Ok(statement.rule_id == rule.id
        && action.is_ok_and(|action| action == statement.action)
        && signed_trigger(&rule.definition, offsets) == statement.trigger)
}
