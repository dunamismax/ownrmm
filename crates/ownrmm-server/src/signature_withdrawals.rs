//! What operators took back, on its way to the PCs (`docs/spec/multi-tenancy.md`, `MT-176` to `MT-178`;
//! `docs/spec/signed-intent.md`, section 25).
//!
//! The server carries each withdrawal, and each PC judges it by `SI-21`. What this server stops by itself protects
//! nobody from another one that has the same statements.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Extension;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, CancelledStatement, Hold, ListedWithdrawal, NewSignatureWithdrawal, OwedCancel, Role, RuleWithdrawal,
    SIGNATURE_WITHDRAWALS_PER_TENANT, StoredStatement, TenantTx, withdrawal_ends_ms,
};
use ownrmm_proto::api::{
    EmptyRequest, JOB_REQUEST_BYTES, RuleWithdrawalInfo, RuleWithdrawalOutcome, SMALL_REQUEST_BYTES, ScriptLibrary,
    SignatureWithdrawalInfo, SignatureWithdrawalsPage, SignedStatementsDownload, WithdrawSignaturesRequest,
    WithdrawalPendingPc, WithdrawnSignatures,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::channel::ServerFrame;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    CALLED_BYTES, KeyList, OfferedStatement, SIGNER_CLOCK_MS, STATEMENTS, STATEMENTS_FILE_BYTES, SendWithdrawals,
    SigningCode, StatementsFile, TakenBack, Withdrawal, WithdrawalsFile,
};
use ownrmm_proto::job::{JobOffer, JobRef, Reminder};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::KIB;

use crate::access::{Change, Cleared, Granted};
use crate::authz::Facts;
use crate::client::ClientKey;
use crate::entropy::{new_id, random_bytes};
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::signing::{NewEntry, Registry, Running, keep, limited, stored_list};
use crate::state::{AppState, Listener, Shared};

/// The entries of one page (`MT-177`, item 5).
const PAGE: u32 = 100;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_none_or(str::is_empty) { Ok(()) } else { Err(Refusal::BadRequest) }
}

fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

/// `GET /api/v1/tenants/{tenant_id}/signature-withdrawals` (`MT-177`, item 5).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = match query.unwrap_or_default() {
        "" => None,
        query => {
            let after = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
            Some(Id::parse(after).map_err(|_| Refusal::BadRequest)?)
        }
    };
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    // The entry that the page before ended with may be gone. The caller starts again.
    let found = reading.tx.signature_withdrawals(after.as_ref(), PAGE).await.map_err(failed)?;
    drop(reading);
    let (rows, more) = found.ok_or(Refusal::NotFound)?;
    let list = settings.and_then(|settings| settings.signing).and_then(|signing| stored_list(&tenant, &signing));
    let list = list.map(|(list, _)| list);
    let items: Vec<SignatureWithdrawalInfo> = rows.into_iter().map(|row| info(row, list.as_ref())).collect();
    let next_cursor = items.last().filter(|_| more).map(|last| last.id.clone());
    Ok(respond::body(StatusCode::OK, &SignatureWithdrawalsPage { items, next_cursor }))
}

fn info(row: ListedWithdrawal, list: Option<&KeyList>) -> SignatureWithdrawalInfo {
    let signer = list.and_then(|list| list.signers().find(|(key, _)| key.key_id() == row.key_id));
    let (device_id, job_id) = row.run.unzip();
    SignatureWithdrawalInfo {
        id: row.id,
        device_id,
        job_id,
        rule_id: row.rule,
        name: row.name,
        withdrawn_signed_ms: row.withdrawn_signed_ms,
        ends_ms: row.ends_ms,
        signed_ms: row.signed_ms,
        signer: signer.map(|(_, name)| name.to_owned()),
        key_id: row.key_id,
        stored_ms: row.stored_ms,
        accepted: row.accepted,
        pending: row.pending,
        outside: row.outside,
        unknown: row.unknown,
        other_tenant: row.other_tenant,
        pending_pcs: row
            .pending_devices
            .into_iter()
            .map(|pc| WithdrawalPendingPc { device_id: pc.device, hostname: pc.hostname, reason: pc.reason })
            .collect(),
    }
}

/// `GET /api/v1/tenants/{tenant_id}/signature-withdrawals/statements`: what is signed and still stored here, for the
/// signing tool (`MT-177`, item 4).
pub async fn statements(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_statements(&state.0, granted, request.uri().query()).await)
}

async fn try_statements(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant_id = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let technician = reading.role == Role::Technician;
    let settings = reading.tx.tenant_signing().await.map_err(failed)?;
    let (found, all) = reading.tx.stored_statements(technician, count(STATEMENTS)).await.map_err(failed)?;
    drop(reading);
    let list = settings.and_then(|settings| settings.signing).and_then(|signing| stored_list(&tenant_id, &signing));
    let (_, key_list) = list.ok_or(Refusal::Signing(SigningProblem::NoKeyList))?;
    let made_ms = state.wall.now_ms();
    let mut file = StatementsFile { format: 1, tenant_id, made_ms, key_list, statements: Vec::new() };
    fill(&mut file, found, STATEMENTS_FILE_BYTES).map_err(|_| Refusal::Internal)?;
    let statements = count(file.statements.len());
    let left_out = u32::try_from(all).unwrap_or(u32::MAX).saturating_sub(statements);
    let file = file.to_text().map_err(|_| Refusal::Internal)?;
    Ok(respond::body(StatusCode::OK, &SignedStatementsDownload { file, statements, left_out }))
}

/// Single-statement decode ceiling in `StatementsFile` (`MT-284` item 2): accommodates 128 KiB `kind = "pc"`
/// protection envelopes encoded inside JSON.
const MAX_STATEMENT_DECODE_BYTES: usize = 192 * KIB;

/// Adds the statements in their order, as many as fit into a file of this size.
fn fill(
    file: &mut StatementsFile,
    found: Vec<StoredStatement>,
    bytes: usize,
) -> Result<(), ownrmm_proto::error::EncodeError> {
    let mut room = bytes.saturating_sub(file.to_text()?.len());
    for one in found {
        let Ok(statement) = json::decode(one.statement.as_bytes(), MAX_STATEMENT_DECODE_BYTES) else { continue };
        let end = one.called.floor_char_boundary(CALLED_BYTES);
        let offered = OfferedStatement { statement, called: one.called.get(..end).unwrap_or_default().to_owned() };
        // With the comma. An escape in a name can make it longer than the name.
        let size = json::encode(&offered, MAX_STATEMENT_DECODE_BYTES * 2).map_or(usize::MAX, |bytes| bytes.len() + 1);
        let Some(left) = room.checked_sub(size) else { break };
        room = left;
        file.statements.push(offered);
    }
    Ok(())
}

/// `POST /api/v1/tenants/{tenant_id}/signature-withdrawals`: stores what an operator took back, and stops what this server
/// can stop itself (`MT-177`, `MT-178`).
pub async fn store(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_store(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_store(state: &Shared, granted: Granted, query: Option<&str>, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let request: WithdrawSignaturesRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    store_file(state, &cleared, &request.file, None).await
}

/// The codes that the console shows for the tool (`MT-210`). What each stands for is the request that asked for it, and
/// that is judged again when the code is used.
pub(crate) type Codes = Registry<Cleared, ()>;

/// `POST /api/v1/tenants/{tenant_id}/signature-withdrawals/code`: a code with which the signing tool hands in what this
/// operator takes back (`MT-210`).
pub async fn make_code(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_make_code(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_make_code(state: &Shared, granted: Granted, query: Option<&str>, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let _: EmptyRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let scope = cleared.scope()?;
    if scope.is_read_only() {
        return Err(Refusal::Conflict);
    }
    let new = NewEntry {
        id: new_id().map_err(|_| Refusal::Internal)?,
        operator: cleared.operator().id.clone(),
        tenant: scope.tenant().clone(),
        code: SigningCode::from_random(random_bytes().map_err(|_| Refusal::Internal)?),
        devices: 0,
        prepared: cleared,
    };
    keep(state, &state.withdrawal_codes, new, state.wall.now_ms())
}

/// `POST /api/v1/signing/withdraw`: the upload of [`store`], from the signing tool, in the name of whoever asked for its
/// code (`MT-211`).
pub async fn store_by_code(
    State(state): State<AppState>,
    Extension(client): Extension<ClientKey>,
    request: Request,
) -> Response {
    answer(try_store_by_code(&state.0, client, request.into_body()).await)
}

async fn try_store_by_code(state: &Shared, client: ClientKey, body: Body) -> Result<Response, Refusal> {
    limited(state, client)?;
    let request: SendWithdrawals = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let code = SigningCode::parse(&request.code.0).map_err(|_| Refusal::NotFound)?.sha256();
    let codes = &state.withdrawal_codes;
    let (found, in_use) = codes.claim(&code, state.clock.monotonic_ms()).ok_or(Refusal::NotFound)?;
    let by_code = ByCode { id: found.id, ends_ms: found.ends_ms, in_use };
    store_file(state, &found.prepared, &request.file, Some(by_code)).await
}

/// The code that a file came with.
struct ByCode {
    id: Id,
    ends_ms: u64,
    /// The code is in use until this is dropped. It goes with the commit, which goes on when the tool has hung up.
    in_use: Running<Cleared, ()>,
}

/// Every way in which a code's operator can have lost the right to it is the answer for a code that nobody knows
/// (`MT-211`, item 2).
const fn code_is_over(refusal: Refusal) -> Refusal {
    match refusal {
        Refusal::Unauthenticated | Refusal::PermissionDenied | Refusal::StepUpRequired | Refusal::Conflict => {
            Refusal::NotFound
        }
        other => other,
    }
}

/// Stores a file of withdrawals, whoever brings it. `cleared` is judged again under the locks.
async fn store_file(
    state: &Shared,
    cleared: &Cleared,
    text: &str,
    by_code: Option<ByCode>,
) -> Result<Response, Refusal> {
    let not_a_file = Refusal::Signing(SigningProblem::WithdrawalsFile);
    let is_by_code = by_code.is_some();
    let judged = |refusal: Refusal| if is_by_code { code_is_over(refusal) } else { refusal };
    let tenant = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();
    // Read before the locks. A code that is over is said first (`MT-211`, item 2).
    let file = WithdrawalsFile::parse(text).ok().filter(|file| *file.tenant_id() == tenant).ok_or(not_a_file);
    if !is_by_code && file.is_err() {
        return Err(not_a_file);
    }

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    // Exclusive: no job is made, no rule signed and no key list stored beside it.
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await.map_err(judged)?;
    let file = file?;
    let now_ms = change.now_ms;
    if file.signed_ms() > now_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(Refusal::Signing(SigningProblem::WithdrawalsTime));
    }
    let signing = change.tx.tenant_signing().await.map_err(failed)?.and_then(|settings| settings.signing);
    // A list that has ended is good enough: a PC takes a withdrawal under it too (SI-21).
    let list = signing.and_then(|signing| stored_list(&tenant, &signing));
    let (list, _) = list.ok_or(Refusal::Signing(SigningProblem::NoKeyList))?;
    let key = list.script_key(file.key_id()).ok_or(Refusal::Signing(SigningProblem::KeyUnknown))?;
    if !file.withdrawals().iter().all(|signed| signed.is_signed_by(key)) {
        return Err(Refusal::Signing(SigningProblem::Mismatch));
    }
    let rules: Vec<Id> = file.withdrawals().iter().filter_map(|signed| rule_of(&signed.withdrawal)).collect();
    let technician = change.role() == Role::Technician;
    if technician && !rules.is_empty() {
        return Err(Refusal::PermissionDenied);
    }

    // What ends here: the jobs first, in the order of MT-95 (`Device` -> `Job` -> `DeviceUninstallRequest` ->
    // `TenantScriptVersion` / `GlobalScriptVersion` -> `Rule`).
    let withdrawn: Vec<Withdrawal> = file.withdrawals().iter().map(|signed| signed.withdrawal.clone()).collect();
    let jobs = change.tx.jobs_taken_back(&withdrawn).await.map_err(failed)?;
    let once_pairs: Vec<(Id, Id)> = withdrawn
        .iter()
        .filter_map(|one| match (&one.withdrawn, &one.device_id) {
            (TakenBack::Once(once), Some(device)) => Some((device.clone(), once.statement_id.clone())),
            _ => None,
        })
        .collect();
    let protection_matches = change.tx.protection_statements_matching(&once_pairs).await.map_err(failed)?;
    if technician {
        // MT-284 item 3: withdrawing any non-job (`pc`, `remove_agent`, or unknown) statement requires admin
        // (`403 permission_denied` for technician, closing the zero-matched-jobs bypass while preserving MT-178
        // prepared technician signing requests).
        if !protection_matches.is_empty() {
            return Err(Refusal::PermissionDenied);
        }
        let matched_jobs: BTreeSet<(Id, Id)> = jobs.iter().cloned().collect();
        let now_mono = state.clock.monotonic_ms();
        for (device_id, statement_id) in &once_pairs {
            if !matched_jobs.contains(&(statement_id.clone(), device_id.clone()))
                && !state.signing.has_technician_job(&tenant, device_id, statement_id, now_mono)
            {
                return Err(Refusal::PermissionDenied);
            }
        }
    }
    let named = withdrawn.iter().filter_map(|one| one.device_id.clone());
    let devices: Vec<Id> = named.chain(jobs.iter().map(|(_, device)| device.clone())).collect();
    let there = change.tx.lock_devices_for_withdrawals(&devices).await.map_err(failed)?;
    let cancelled = change.tx.cancel_taken_back(&jobs, &actor, now_ms).await.map_err(failed)?;
    // MT-284 item 4: clear matching unused `policy_statement*` and pending `device_uninstall_requests.statement`
    // after `Device` + `Job` locks and strictly before `TenantScriptVersion` / `GlobalScriptVersion` / `Rule`.
    let clear_pairs: Vec<(Id, Id)> =
        protection_matches.into_iter().filter(|(device, _)| there.contains(device)).collect();
    let _ = change.tx.clear_withdrawn_protection_statements(&clear_pairs).await.map_err(failed)?;
    if technician {
        require_technicians_jobs(state, &mut change, &jobs).await?;
    }
    change.tx.lock_rules(&rules).await.map_err(failed)?;
    let mut stopped = Vec::with_capacity(rules.len());
    for one in &withdrawn {
        if let TakenBack::Rule(rule) = &one.withdrawn {
            let became = change.tx.withdraw_rule_signature(&rule.rule_id, rule.signed_ms, now_ms);
            stopped.push(rule_info(rule.rule_id.clone(), became.await.map_err(failed)?));
        }
    }

    let (mut over, mut no_such_pc) = (0_u32, 0_u32);
    let mut new: Vec<NewSignatureWithdrawal> = Vec::with_capacity(withdrawn.len());
    for signed in file.withdrawals() {
        let withdrawal = &signed.withdrawal;
        if withdrawal_ends_ms(&withdrawal.withdrawn) <= now_ms {
            over = over.saturating_add(1);
            continue;
        }
        if withdrawal.device_id.as_ref().is_some_and(|device| !there.contains(device)) {
            no_such_pc = no_such_pc.saturating_add(1);
            continue;
        }
        new.push(NewSignatureWithdrawal {
            row_id: new_id().map_err(|_| Refusal::Internal)?,
            withdrawal: withdrawal.clone(),
            key_id: signed.envelope.key_id.clone(),
            statement: serde_json::to_string(&signed.envelope).map_err(|_| Refusal::Internal)?,
        });
    }
    let changed = change.tx.store_signature_withdrawals(&new, &actor, now_ms).await.map_err(failed)?;
    // Counted afterwards, because one can take the place of another. A refusal drops the whole change.
    if change.tx.count_signature_withdrawals().await.map_err(failed)? > SIGNATURE_WITHDRAWALS_PER_TENANT {
        return Err(Refusal::Signing(SigningProblem::WithdrawalsFull));
    }
    for (new, _) in new.iter().zip(changed).filter(|(_, changed)| *changed) {
        change.tx.audit(entry(&actor, &new.withdrawal, &new.key_id, is_by_code, now_ms));
    }

    let answer = WithdrawnSignatures {
        stored: count(new.len()),
        over,
        no_such_pc,
        cancelled_jobs: count(cancelled.len()),
        rules: stopped,
    };
    let (channels, hub, codes) =
        (state.channels.clone(), state.output_hub.clone(), Arc::clone(&state.withdrawal_codes));
    // The code's end is judged once more when nothing is left to wait for (`MT-211`, item 3).
    let ends_ms = by_code.as_ref().map_or(u64::MAX, |code| code.ends_ms);
    change
        .commit_ceremony_then(state, 0, ends_ms, Refusal::NotFound, move || {
            if let Some(ByCode { id, in_use, .. }) = by_code {
                codes.ran(&id);
                drop(in_use);
            }
            for CancelledStatement { cancel, owed, ended } in &cancelled {
                let OwedCancel { device, job, expires_ms, received } = cancel;
                if *owed {
                    // PR-156, item 4. What does not go out now is sent on the next connection.
                    let _ = channels.send_frame(device, ServerFrame::JobCancel(JobRef { job_id: job.clone() }));
                    let reminder = Reminder { job_id: job.clone(), expires_ms: *expires_ms, received: *received };
                    let _ = channels.send_frame(device, ServerFrame::JobOffer(JobOffer::Reminder(reminder)));
                    let _ = channels.wake_device(device);
                }
                if *ended {
                    hub.notify_job_ended(&tenant, job);
                }
            }
            // PR-208: each connected PC is sent what waits for it, whether or not this request is still there.
            channels.wake_trust_of_tenant(&tenant);
        })
        .await
        .map_err(judged)?;
    Ok(respond::body(StatusCode::OK, &answer))
}

fn rule_of(withdrawal: &Withdrawal) -> Option<Id> {
    match &withdrawal.withdrawn {
        TakenBack::Rule(rule) => Some(rule.rule_id.clone()),
        TakenBack::Once(_) => None,
    }
}

fn rule_info(rule_id: Id, became: RuleWithdrawal) -> RuleWithdrawalInfo {
    let (name, outcome) = match became {
        RuleWithdrawal::Stopped(name) => (Some(name), RuleWithdrawalOutcome::Stopped),
        RuleWithdrawal::Dropped(name) => (Some(name), RuleWithdrawalOutcome::Dropped),
        RuleWithdrawal::Unsigned(name) => (Some(name), RuleWithdrawalOutcome::Unsigned),
        RuleWithdrawal::Later(name) => (Some(name), RuleWithdrawalOutcome::Later),
        RuleWithdrawal::Unknown => (None, RuleWithdrawalOutcome::Unknown),
    };
    RuleWithdrawalInfo { rule_id, name, outcome }
}

/// `MT-177`, item 2: a technician ends only what they could have started, judged as a cancel is, under the versions' locks.
/// A refusal drops the whole change.
async fn require_technicians_jobs(
    state: &Shared,
    change: &mut Change<TenantTx>,
    jobs: &[(Id, Id)],
) -> Result<(), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    // Tenant versions before global ones, each kind once: the order of MT-95.
    let (mut of_tenant, mut global) = (Vec::new(), Vec::new());
    for (job, _) in jobs {
        let record = change.tx.job_record(job).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        match (record.tenant_script_version, record.global_script_version) {
            (Some(version), None) => of_tenant.push((ScriptLibrary::Tenant, version)),
            (None, Some(version)) => global.push((ScriptLibrary::Global, version)),
            _ => return Err(Refusal::PermissionDenied),
        }
    }
    for versions in [&mut of_tenant, &mut global] {
        versions.sort_by(|(_, one), (_, other)| one.cmp(other));
        versions.dedup();
    }
    for (library, version) in of_tenant.iter().chain(&global) {
        let version = match library {
            ScriptLibrary::Tenant => change.tx.lock_tenant_script_version(version).await.map_err(failed)?,
            ScriptLibrary::Global => change.tx.lock_global_script_version(version).await.map_err(failed)?,
        };
        if !version.is_some_and(|version| version.approved_for_technicians) {
            return Err(Refusal::PermissionDenied);
        }
    }
    Ok(())
}

/// The entry for one withdrawal (`MT-177`, item 3).
fn entry(actor: &Id, withdrawal: &Withdrawal, key_id: &str, by_code: bool, now_ms: u64) -> AuditRecord {
    let number = |value: u64| Value::Int(i64::try_from(value).unwrap_or(i64::MAX));
    let (target, signed_ms) = match &withdrawal.withdrawn {
        TakenBack::Once(once) => (("job", once.statement_id.clone()), once.signed_ms),
        TakenBack::Rule(rule) => (("rule", rule.rule_id.clone()), rule.signed_ms),
    };
    let device = withdrawal.device_id.as_ref().map_or(Value::Null, |device| Value::Str(device.as_str().to_owned()));
    let mut detail = BTreeMap::from([
        ("device_id".to_owned(), device),
        ("key_id".to_owned(), Value::Str(key_id.to_owned())),
        ("signed_ms".to_owned(), number(signed_ms)),
    ]);
    if by_code {
        // `MT-211`, item 4: it came from the signing tool, with a code that this operator asked for.
        detail.insert("by_code".to_owned(), Value::Bool(true));
    }
    AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor.clone()),
        action: "signature.withdraw".to_owned(),
        target: Some((target.0.to_owned(), Some(target.1))),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn mt_177_the_file_of_statements_ends_where_it_is_full() {
        let envelope = json!({ "purpose": "ownrmm.v1.script", "key_id": "0123456789abcdef", "payload": "e30", "signature": "A".repeat(86) });
        let key_list = serde_json::from_value(envelope.clone()).expect("an envelope");
        let mut file = StatementsFile {
            format: 1,
            tenant_id: Id::from_bytes([1; 16]),
            made_ms: 1,
            key_list,
            statements: Vec::new(),
        };
        // A name of control characters is six times as long in the file.
        let one = |called: &str| StoredStatement { statement: envelope.to_string(), called: called.to_owned() };
        let found = vec![one("a"), one(&"\u{1}".repeat(400)), one("c")];
        let mut all = file.clone();
        fill(&mut all, found.clone(), usize::MAX).expect("written");
        assert_eq!(all.statements.len(), 3);
        assert!(all.statements[1].called.len() <= CALLED_BYTES);
        let size = all.to_text().expect("a text").len();
        fill(&mut file, found, size - 1).expect("written");
        assert_eq!(file.statements.len(), 2);
        assert!(file.to_text().expect("a text").len() < size);
    }

    #[test]
    fn mt_284_fill_accepts_large_pc_protection_envelope_up_to_192_kib() {
        let base_env = json!({
            "purpose": "ownrmm.v1.protection",
            "key_id": "0123456789abcdef",
            "payload": "e30",
            "signature": "A".repeat(86)
        });
        let key_list = serde_json::from_value(base_env).expect("envelope");
        let mut file = StatementsFile {
            format: 1,
            tenant_id: Id::from_bytes([1; 16]),
            made_ms: 1,
            key_list,
            statements: Vec::new(),
        };
        // Payload larger than old 48 KiB SIGNED_OFFER_BYTES ceiling, well under new 192 KiB ceiling.
        let large_env = json!({
            "purpose": "ownrmm.v1.protection",
            "key_id": "0123456789abcdef",
            "payload": "A".repeat(120 * 1024),
            "signature": "A".repeat(86)
        });
        let found =
            vec![StoredStatement { statement: large_env.to_string(), called: "PC-1 (protection policy)".to_owned() }];
        fill(&mut file, found, STATEMENTS_FILE_BYTES).expect("written");
        assert_eq!(file.statements.len(), 1, "120 KiB protection envelope must fit under 192 KiB decode ceiling");
    }
}
