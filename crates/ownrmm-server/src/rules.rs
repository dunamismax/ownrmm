//! Rules' API: `/api/v1/tenants/{tenant_id}/rules` (`P2.7`; `docs/spec/multi-tenancy.md`, `MT-155`, `MT-156`;
//! `MT-64`, `MT-65`, `MT-67`, `MT-72`, `MT-89`, `MT-95`, `MT-146`, `MT-151`; Q-39).
//!
//! Reading a rule, the list and its runs is behind `Action::SeeJobs`, which all four roles have. The values of
//! the parameters go only to a role that may read the tenant's audit log. Every change is behind
//! `Action::EditSchedule`, so it needs a proof of the last five minutes, and makes the operator of the session
//! the author of what they save or enable. `ownrmm-db` judges a definition; this module measures the offer and
//! the audit entry, before the commit.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, Hold, NewRuleSignature, Role, RuleDefinition, RuleNames, RuleOffer, RuleRecord, RuleRefusal,
    RuleRunCause, RuleRunRecord, RuleRunStatus, RuleSchedule, RuleScript, RuleStatements, RuleStopReason, RuleTrigger,
    SaveRuleOutcome, TenantTx,
};
use ownrmm_proto::api::{
    EmptyRequest, EnableRuleRequest, Page, RULE_REQUEST_BYTES, RuleInfo, RuleInput, RuleRunInfo, RuleRunState,
    RuleRunTrigger, RuleSignatureInfo, RuleStop, RuleStopCause, RuleSummary, RuleTriggerInfo, RuleWeekday,
    SMALL_REQUEST_BYTES, SaveRuleRequest, ScriptLibrary,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, b64_encode};
use ownrmm_proto::json::{MAX_INT, Value};
use ownrmm_proto::uninstall::UninstallHistoryCursor;

use crate::access::{Change, Cleared, Granted};
use crate::alert_routes::{parse_list_query, reject_non_empty_query};
use crate::alerts::{decode_cursor_param, parse_limit};
use crate::authz::{Action, Facts, Verdict, decide};
use crate::entropy::new_id;
use crate::jobs::rule_offer_fits;
use crate::library::check_tenant_audit_fits;
use crate::policy_api::{audit_target_fields, from_api_target, to_api_target};
use crate::respond::{self, Refusal, RuleProblem};
use crate::session::database_refusal;
use crate::signing::stored_list;
use crate::signing_rules;
use crate::state::{AppState, Listener, Shared};

/// Path parameter naming a rule (`MT-155`).
pub const RULE_PARAMETER: &str = "rule_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The rule named in the path. An identifier that is malformed names nothing (`MT-65`).
pub(crate) fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == RULE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

// ------------------------------------------------------------------------------------ between wire and store

fn trigger_info(trigger: &RuleTrigger) -> RuleTriggerInfo {
    match trigger {
        RuleTrigger::Schedule(schedule) => RuleTriggerInfo::Schedule {
            weekdays: RuleWeekday::ALL.into_iter().filter(|day| schedule.weekdays & bit(*day) != 0).collect(),
            local_minute: schedule.local_minute,
            time_zone: schedule.time_zone.clone(),
        },
        RuleTrigger::Enrollment => RuleTriggerInfo::Enrollment {},
        RuleTrigger::Alert(kind) => RuleTriggerInfo::Alert { alert_kind: *kind },
    }
}

/// The bit of a day in the stored mask: Monday is the lowest (`MT-146`).
const fn bit(day: RuleWeekday) -> u8 {
    1 << day as u8
}

fn stored_trigger(trigger: RuleTriggerInfo) -> Result<RuleTrigger, Refusal> {
    Ok(match trigger {
        RuleTriggerInfo::Schedule { weekdays, local_minute, time_zone } => {
            let mut mask = 0;
            for day in weekdays {
                if mask & bit(day) != 0 {
                    return Err(Refusal::Rule(RuleProblem::Schedule));
                }
                mask |= bit(day);
            }
            RuleTrigger::Schedule(RuleSchedule { weekdays: mask, local_minute, time_zone })
        }
        RuleTriggerInfo::Enrollment {} => RuleTrigger::Enrollment,
        RuleTriggerInfo::Alert { alert_kind } => RuleTrigger::Alert(alert_kind),
    })
}

fn definition_of(input: RuleInput) -> Result<(RuleDefinition, bool), Refusal> {
    let definition = RuleDefinition {
        name: input.name,
        script: match input.library {
            ScriptLibrary::Tenant => RuleScript::Tenant(input.script_version_id),
            ScriptLibrary::Global => RuleScript::Global(input.script_version_id),
        },
        parameters: input.parameters,
        trigger: stored_trigger(input.trigger)?,
        target: from_api_target(&input.target),
        cooldown_s: input.cooldown_s,
        cutoff_runs: input.cutoff_runs,
        late_limit_s: input.late_limit_s,
        job_life_s: input.job_life_s,
    };
    Ok((definition, input.enabled))
}

const fn problem(refusal: RuleRefusal) -> RuleProblem {
    match refusal {
        RuleRefusal::VersionNotFound => RuleProblem::VersionNotFound,
        RuleRefusal::VersionNotApproved => RuleProblem::VersionNotApproved,
        RuleRefusal::ScriptArchived => RuleProblem::ScriptArchived,
        RuleRefusal::SecretParameter => RuleProblem::SecretParameter,
        RuleRefusal::Parameters => RuleProblem::Parameters,
        RuleRefusal::Target => RuleProblem::Target,
        RuleRefusal::Schedule => RuleProblem::Schedule,
        RuleRefusal::AlertKind => RuleProblem::AlertKind,
        RuleRefusal::Limit => RuleProblem::Limits,
        RuleRefusal::Name => RuleProblem::Name,
        RuleRefusal::NeedsSignature => RuleProblem::NeedsSignature,
        RuleRefusal::SignedLater => RuleProblem::SignedLater,
    }
}

const fn stop_cause(reason: RuleStopReason) -> RuleStopCause {
    match reason {
        RuleStopReason::AuthorDisabled => RuleStopCause::AuthorDisabled,
        RuleStopReason::AuthorNotPermitted => RuleStopCause::AuthorNotPermitted,
        RuleStopReason::VersionNotApproved => RuleStopCause::VersionNotApproved,
        RuleStopReason::ScriptArchived => RuleStopCause::ScriptArchived,
        RuleStopReason::LoopCutoff => RuleStopCause::LoopCutoff,
        RuleStopReason::TimeZoneUnknown => RuleStopCause::TimeZoneUnknown,
        RuleStopReason::ParametersRefused => RuleStopCause::ParametersRefused,
        RuleStopReason::RefusedByServer => RuleStopCause::RefusedByServer,
        RuleStopReason::NotSigned => RuleStopCause::NotSigned,
        RuleStopReason::SignatureEnded => RuleStopCause::SignatureEnded,
        RuleStopReason::SignatureRefused => RuleStopCause::SignatureRefused,
        RuleStopReason::SignatureWithdrawn => RuleStopCause::SignatureWithdrawn,
    }
}

const fn library_of(script: &RuleScript) -> (ScriptLibrary, &Id) {
    match script {
        RuleScript::Tenant(version) => (ScriptLibrary::Tenant, version),
        RuleScript::Global(version) => (ScriptLibrary::Global, version),
    }
}

/// A rule and the values of its parameters. The caller decides who gets the second.
fn rule_info(
    rule: RuleRecord,
    names: &mut BTreeMap<Id, RuleNames>,
    signers: &Signers,
    left_out: Option<u32>,
) -> Result<RuleInfo, Refusal> {
    let names = names.remove(&rule.id).ok_or(Refusal::Internal)?;
    let definition = rule.definition;
    let (library, version) = library_of(&definition.script);
    let summary = RuleSummary {
        id: rule.id,
        name: definition.name,
        library,
        script_id: names.script,
        script_name: names.script_name,
        script_version_id: version.clone(),
        script_version: names.script_version,
        parameter_names: definition.parameters.keys().cloned().collect(),
        trigger: trigger_info(&definition.trigger),
        target: to_api_target(&definition.target),
        target_name: names.target,
        cooldown_s: definition.cooldown_s,
        cutoff_runs: definition.cutoff_runs,
        late_limit_s: definition.late_limit_s,
        job_life_s: definition.job_life_s,
        enabled: rule.enabled,
        stop: rule.stopped.map(|(reason, stopped_ms)| RuleStop { reason: stop_cause(reason), stopped_ms }),
        signature: rule.signature.map(|signature| RuleSignatureInfo {
            signed_ms: signature.signed_ms,
            ends_ms: signature.until_ms,
            signer: signers.0.get(&signature.key_id).cloned(),
            key_id: signature.key_id,
            every_device: signing_rules::is_for_every_device(&definition.trigger, &definition.target),
            left_out,
        }),
        next_due_ms: rule.next_due_ms,
        revision: rule.revision,
        created_by: rule.created_by,
        created_ms: rule.created_ms,
        author_operator_id: rule.author,
        updated_ms: rule.updated_ms,
    };
    Ok(RuleInfo { summary, parameters: Some(definition.parameters) })
}

/// The names of the keys on the tenant's list, by their short names.
struct Signers(BTreeMap<String, String>);

impl Signers {
    async fn read(state: &Shared, tx: &mut TenantTx) -> Result<Self, Refusal> {
        let settings = tx.tenant_signing().await.map_err(|error| database_refusal(state, &error))?;
        let list =
            settings.and_then(|settings| settings.signing).and_then(|signing| stored_list(tx.tenant_id(), &signing));
        let names = list.map(|(list, _)| list.signers().map(|(key, name)| (key.key_id(), name.to_owned())).collect());
        Ok(Self(names.unwrap_or_default()))
    }
}

pub(crate) async fn read_info(state: &Shared, tx: &mut TenantTx, rule: RuleRecord) -> Result<RuleInfo, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let ids = [rule.id.clone()];
    let mut names = tx.rule_names(&ids).await.map_err(failed)?;
    let signers = Signers::read(state, tx).await?;
    let left_out = tx.rule_left_out(&rule).await.map_err(failed)?;
    rule_info(rule, &mut names, &signers, Some(left_out))
}

/// Whether this role may see the values of a rule's parameters: whoever may read the audit log, which has
/// them (`MT-155`, item 1).
fn sees_values(role: Role) -> bool {
    matches!(decide(Action::ReadTenantAudit, role, Facts::none()), Verdict::Allowed { .. })
}

fn run_info(run: RuleRunRecord) -> RuleRunInfo {
    RuleRunInfo {
        id: run.id,
        rule_revision: run.rule_revision,
        trigger: match run.cause {
            RuleRunCause::Schedule { scheduled_ms, first_missed_ms } => {
                RuleRunTrigger::Schedule { scheduled_ms, first_missed_ms }
            }
            RuleRunCause::Enrollment { device } => RuleRunTrigger::Enrollment { device_id: device },
            RuleRunCause::Alert { device, alert } => RuleRunTrigger::Alert { device_id: device, alert_id: alert },
        },
        state: match run.status {
            RuleRunStatus::Pending => RuleRunState::Pending,
            RuleRunStatus::Dispatched => RuleRunState::Dispatched,
            RuleRunStatus::Missed => RuleRunState::Missed,
            RuleRunStatus::Stopped => RuleRunState::Stopped,
            RuleRunStatus::Cancelled => RuleRunState::Cancelled,
        },
        created_ms: run.created_ms,
        closed_ms: run.closed_ms,
        devices_considered: run.devices_considered,
        jobs_made: run.jobs_made,
        skipped_cooldown: run.skipped_cooldown,
        skipped_ineligible: run.skipped_ineligible,
        skipped_unsigned: run.skipped_unsigned,
    }
}

// ------------------------------------------------------------------------------------------- audit entries

fn text(value: &str) -> Value {
    Value::Str(value.to_owned())
}

fn trigger_value(trigger: &RuleTrigger) -> Value {
    let mut members = BTreeMap::from([("kind".to_owned(), text(trigger.as_str()))]);
    match trigger {
        RuleTrigger::Schedule(schedule) => {
            members.insert("weekdays".to_owned(), Value::Int(i64::from(schedule.weekdays)));
            members.insert("local_minute".to_owned(), Value::Int(i64::from(schedule.local_minute)));
            members.insert("time_zone".to_owned(), text(&schedule.time_zone));
        }
        RuleTrigger::Enrollment => {}
        RuleTrigger::Alert(kind) => {
            members.insert("alert_kind".to_owned(), text(kind.as_str()));
        }
    }
    Value::Object(members)
}

/// What an entry says of a definition that was stored (`MT-155`, item 7).
fn definition_detail(definition: &RuleDefinition, enabled: bool) -> BTreeMap<String, Value> {
    let (library, version) = library_of(&definition.script);
    let (level, target) = audit_target_fields(&definition.target);
    let parameters = definition.parameters.iter().map(|(name, value)| (name.clone(), text(value))).collect();
    BTreeMap::from([
        ("name".to_owned(), text(&definition.name)),
        (
            "library".to_owned(),
            text(match library {
                ScriptLibrary::Tenant => "tenant",
                ScriptLibrary::Global => "global",
            }),
        ),
        ("script_version_id".to_owned(), text(version.as_str())),
        ("parameters".to_owned(), Value::Object(parameters)),
        ("trigger".to_owned(), trigger_value(&definition.trigger)),
        ("target_level".to_owned(), text(level)),
        ("target_value".to_owned(), target),
        ("cooldown_s".to_owned(), Value::Int(i64::from(definition.cooldown_s))),
        ("cutoff_runs".to_owned(), Value::Int(i64::from(definition.cutoff_runs))),
        ("late_limit_s".to_owned(), Value::Int(i64::from(definition.late_limit_s))),
        ("job_life_s".to_owned(), Value::Int(i64::from(definition.job_life_s))),
        ("enabled".to_owned(), Value::Bool(enabled)),
    ])
}

/// The members that only some entries have.
fn change_detail(
    detail: &mut BTreeMap<String, Value>,
    revision: i64,
    previous_author: Option<&Id>,
    cleared: Option<RuleStopReason>,
) {
    detail.insert("revision".to_owned(), Value::Int(revision));
    if let Some(author) = previous_author {
        detail.insert("previous_author_operator_id".to_owned(), text(author.as_str()));
    }
    if let Some(reason) = cleared {
        detail.insert("cleared_stop_reason".to_owned(), text(reason.as_str()));
    }
}

fn entry(action: &str, by: &Id, now_ms: u64, rule: &Id, detail: BTreeMap<String, Value>) -> AuditRecord {
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(by.clone()),
        action: action.to_owned(),
        target: Some(("rule".to_owned(), Some(rule.clone()))),
        detail,
    }
}

fn revision_value(revision: u64) -> Result<Value, Refusal> {
    i64::try_from(revision).map(Value::Int).map_err(|_| Refusal::Internal)
}

/// Whether the largest entry that any change of this definition could write fits the log: one that takes the
/// rule from another author and clears the longest reason (`MT-91`; `MT-155`, item 7).
fn largest_entry_fits(tenant: &Id, rule: &Id, by: &Id, definition: &RuleDefinition) -> bool {
    let mut detail = definition_detail(definition, false);
    change_detail(&mut detail, MAX_INT, Some(by), Some(RuleStopReason::AuthorNotPermitted));
    // So that a rule that could be created can also be signed.
    let signature = NewRuleSignature {
        signed_ms: u64::MAX,
        until_ms: u64::MAX,
        key_id: "0".repeat(16),
        statements: RuleStatements::Devices(Vec::new()),
    };
    signature_detail(&mut detail, &signature, Some(usize::MAX));
    check_tenant_audit_fits(tenant, &entry("rule.disable", by, 0, rule, detail)).is_ok()
}

// ------------------------------------------------------------------------------------------------- reading

/// `GET /api/v1/tenants/{tenant_id}/rules`: the tenant's rules by name, without their values (`MT-155`).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let page = parse_list_query(query, state.bounds.rules_page, state.bounds.rules_page)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let (rules, more) = reading.tx.list_rules(page.after.as_deref(), page.limit).await.map_err(failed)?;
    let ids: Vec<Id> = rules.iter().map(|rule| rule.id.clone()).collect();
    let mut names = reading.tx.rule_names(&ids).await.map_err(failed)?;
    let signers = Signers::read(state, &mut reading.tx).await?;
    let next_cursor = if more { rules.last().map(|last| b64_encode(last.definition.name.as_bytes())) } else { None };
    let items = rules
        .into_iter()
        .map(|rule| Ok(rule_info(rule, &mut names, &signers, None)?.summary))
        .collect::<Result<Vec<_>, Refusal>>()?;
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/rules/{rule_id}`: one rule (`MT-155`).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_show(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_show(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = named(parameters)?;
    let mut reading = cleared.tenant_read(state).await?;
    let rule = reading.tx.rule(&id).await.map_err(|error| database_refusal(state, &error))?.ok_or(Refusal::NotFound)?;
    let mut info = read_info(state, &mut reading.tx, rule).await?;
    if !sees_values(reading.role) {
        info.parameters = None;
    }
    Ok(respond::body(StatusCode::OK, &info))
}

struct RunsQuery {
    after: Option<UninstallHistoryCursor>,
    limit: u32,
}

/// `?after=` is of the form of the uninstall history's: when a run was recorded, and its identifier.
fn parse_runs_query(query: Option<&str>, default: u32, max: u32) -> Result<RunsQuery, Refusal> {
    let (mut after, mut limit) = (None, None);
    for pair in query.unwrap_or_default().split('&').filter(|_| query.is_some_and(|query| !query.is_empty())) {
        match pair.split_once('=').ok_or(Refusal::BadRequest)? {
            ("after", value) if after.is_none() => {
                let cursor = decode_cursor_param(value)?;
                after = Some(UninstallHistoryCursor::parse(&cursor).map_err(|_| Refusal::BadRequest)?);
            }
            ("limit", value) if limit.is_none() => limit = Some(parse_limit(value, max)?),
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(RunsQuery { after, limit: limit.unwrap_or(default).clamp(1, max) })
}

/// `GET /api/v1/tenants/{tenant_id}/rules/{rule_id}/runs`: what set the rule off and what came of it, newest
/// first (`MT-155`).
pub async fn runs(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_runs(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_runs(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let page = parse_runs_query(query, state.bounds.rule_runs_page, state.bounds.rule_runs_page_max)?;
    let id = named(parameters)?;
    let mut reading = cleared.tenant_read(state).await?;
    let after = page.after.as_ref().map(|cursor| (cursor.confirmed_ms, &cursor.id));
    let (found, more) = reading
        .tx
        .list_rule_runs(&id, after, page.limit)
        .await
        .map_err(|error| database_refusal(state, &error))?
        .ok_or(Refusal::NotFound)?;
    let last = found.last().filter(|_| more);
    let next_cursor =
        last.map(|run| UninstallHistoryCursor { confirmed_ms: run.created_ms, id: run.id.clone() }.encode());
    let items: Vec<RuleRunInfo> = found.into_iter().map(run_info).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

// ------------------------------------------------------------------------------------------------ changing

/// What a save replaced: `None` for a rule that is new.
pub(crate) struct Before {
    pub(crate) author: Id,
    pub(crate) stopped: Option<RuleStopReason>,
}

/// What a save stored and what its jobs will offer, or why it was refused.
pub(crate) fn saved(outcome: SaveRuleOutcome) -> Result<(RuleRecord, RuleOffer), Refusal> {
    let refused = |problem| Err(Refusal::Rule(problem));
    match outcome {
        SaveRuleOutcome::Saved(rule, offer) => Ok((*rule, *offer)),
        SaveRuleOutcome::Refused(refusal) => refused(problem(refusal)),
        SaveRuleOutcome::DuplicateName => refused(RuleProblem::NameTaken),
        SaveRuleOutcome::LimitReached => refused(RuleProblem::LimitReached),
        SaveRuleOutcome::Changed => refused(RuleProblem::Changed),
        SaveRuleOutcome::NotFound => Err(Refusal::NotFound),
    }
}

/// What an entry says of a signature (`MT-169`, item 3). `covered` is the number of devices it names.
fn signature_detail(detail: &mut BTreeMap<String, Value>, signature: &NewRuleSignature, covered: Option<usize>) {
    let number = |value: u64| Value::Int(i64::try_from(value).unwrap_or(MAX_INT));
    detail.insert("signed_by".to_owned(), text(&signature.key_id));
    detail.insert("signed_ms".to_owned(), number(signature.signed_ms));
    detail.insert("signature_ends_ms".to_owned(), number(signature.until_ms));
    // `null` is every device of the tenant, also later ones.
    detail.insert("signed_devices".to_owned(), covered.map_or(Value::Null, |count| number(count as u64)));
}

/// The rest of a creation, a save and an enabling: measures the offer and the entry, writes the entry and
/// commits (`MT-155`, items 6 and 7). Nothing is stored when it refuses.
#[expect(clippy::too_many_arguments, reason = "one end for four routes")]
pub(crate) async fn finish(
    state: &Shared,
    cleared: &Cleared,
    mut change: Change<TenantTx>,
    action: &str,
    before: Option<Before>,
    outcome: SaveRuleOutcome,
    signature: Option<(&NewRuleSignature, Option<usize>)>,
    on_commit: impl FnOnce() + Send + 'static,
) -> Result<RuleInfo, Refusal> {
    let refused = |problem| Err(Refusal::Rule(problem));
    let (rule, offer) = saved(outcome)?;
    let life_s = rule.definition.job_life_s;
    let frame = state.bounds.channel_frame_bytes_to_agent;
    if !rule_offer_fits(&offer.version, &offer.env, change.now_ms, life_s, frame) {
        return refused(RuleProblem::OfferTooLarge);
    }
    let by = &cleared.operator().id;
    if !largest_entry_fits(cleared.scope()?.tenant(), &rule.id, by, &rule.definition) {
        return refused(RuleProblem::Parameters);
    }
    let revision = i64::try_from(rule.revision).map_err(|_| Refusal::Internal)?;
    let mut detail = definition_detail(&rule.definition, rule.enabled);
    let previous_author = before.as_ref().map(|before| &before.author).filter(|author| *author != by);
    change_detail(&mut detail, revision, previous_author, before.as_ref().and_then(|before| before.stopped));
    if let Some((signature, covered)) = signature {
        signature_detail(&mut detail, signature, covered);
    }
    let record = entry(action, by, change.now_ms, &rule.id, detail);
    let info = read_info(state, &mut change.tx, rule).await?;
    change.tx.audit(record);
    change.commit_then(state, on_commit).await?;
    Ok(info)
}

/// `POST /api/v1/tenants/{tenant_id}/rules`: a new rule, whose author is the operator (`MT-155`).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_create(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_create(
    state: &Shared,
    granted: Granted,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let input: RuleInput = respond::read_json(request_body, RULE_REQUEST_BYTES).await?;
    let (definition, enabled) = definition_of(input)?;
    let id = new_id().map_err(|_| Refusal::Internal)?;
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let outcome = change
        .tx
        .create_rule(&id, &definition, enabled, &cleared.operator().id, now_ms)
        .await
        .map_err(|error| database_refusal(state, &error))?;
    let info = finish(state, &cleared, change, "rule.create", None, outcome, None, || ()).await?;
    Ok(respond::body(StatusCode::CREATED, &info))
}

/// `PUT /api/v1/tenants/{tenant_id}/rules/{rule_id}`: replaces the whole rule, and makes the operator its
/// author (`MT-89`, `MT-155`).
pub async fn save(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_save(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_save(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = named(parameters)?;
    let request: SaveRuleRequest = respond::read_json(request_body, RULE_REQUEST_BYTES).await?;
    let (definition, enabled) = definition_of(request.rule)?;
    write(state, &cleared, &id, request.revision, Some((definition, enabled))).await
}

/// `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/enable`: saves the stored rule again, enabled, with the
/// operator as its author (`MT-146`, `MT-155`, item 4).
pub async fn enable(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_enable(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_enable(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = named(parameters)?;
    let request: EnableRuleRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    write(state, &cleared, &id, request.revision, None).await
}

/// Saves a rule: `new`, or without it the definition that is stored, enabled.
async fn write(
    state: &Shared,
    cleared: &Cleared,
    id: &Id,
    revision: u64,
    new: Option<(RuleDefinition, bool)>,
) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    // The tenant's row is held exclusively, and whoever changes a rule holds it at least shared (MT-149,
    // item 8): what is read here is what the save replaces.
    let stored = change.tx.rule(id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let before = Before { author: stored.author, stopped: stored.stopped.map(|(reason, _)| reason) };
    let action = if new.is_some() { "rule.save" } else { "rule.enable" };
    let (definition, enabled) = new.unwrap_or((stored.definition, true));
    let by = &cleared.operator().id;
    let outcome = change.tx.save_rule(id, revision, &definition, enabled, by, now_ms).await.map_err(failed)?;
    let info = finish(state, cleared, change, action, Some(before), outcome, None, || ()).await?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `POST /api/v1/tenants/{tenant_id}/rules/{rule_id}/disable`: no more runs. It names no revision, so it
/// works whatever became of the rule meanwhile (`MT-155`, item 4).
pub async fn disable(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_disable(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_disable(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = named(parameters)?;
    let EmptyRequest {} = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let before = change.tx.disable_rule(&id, now_ms).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let rule = change.tx.rule(&id).await.map_err(failed)?.ok_or(Refusal::Internal)?;
    let detail = BTreeMap::from([
        ("name".to_owned(), text(&rule.definition.name)),
        ("revision".to_owned(), revision_value(rule.revision)?),
    ]);
    let info = read_info(state, &mut change.tx, rule).await?;
    if before.enabled {
        change.tx.audit(entry("rule.disable", &cleared.operator().id, now_ms, &id, detail));
        change.commit(state).await?;
    }
    Ok(respond::body(StatusCode::OK, &info))
}

/// `DELETE /api/v1/tenants/{tenant_id}/rules/{rule_id}`: the rule is gone, and its jobs and its entries stay
/// (`MT-146`, item 1; `MT-155`).
pub async fn delete(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_delete(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_delete(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let id = named(parameters)?;
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let before = change
        .tx
        .delete_rule(&id, now_ms)
        .await
        .map_err(|error| database_refusal(state, &error))?
        .ok_or(Refusal::NotFound)?;
    let detail = BTreeMap::from([
        ("name".to_owned(), text(&before.definition.name)),
        ("revision".to_owned(), revision_value(before.revision.saturating_add(1))?),
    ]);
    change.tx.audit(entry("rule.delete", &cleared.operator().id, now_ms, &id, detail));
    change.commit(state).await?;
    Ok(respond::no_content())
}
