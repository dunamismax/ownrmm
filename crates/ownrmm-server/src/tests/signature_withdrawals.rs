//! Taking a signature back, from the tool's file to the PCs, over real sockets against PostgreSQL 18
//! (`docs/spec/multi-tenancy.md`, `MT-176` to `MT-178`; `docs/spec/protocol.md`, `PR-208`).
//!
//! The PC's part is played by hand, so that each order of frames can be made. What a PC judges is tested in
//! `ownrmm-agent-core`, and what the tool makes in `ownrmm-cli`.

use std::time::{Duration, Instant};

use ownrmm_proto::api::{
    CreatedSigningRequest, JobState, RuleStopCause, RuleWithdrawalOutcome, SignatureWithdrawalInfo,
    SignatureWithdrawalsPage, SignedStatementsDownload, WithdrawnSignatures,
};
use ownrmm_proto::channel::{AgentFrame, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    KeyList, SIGNED_MODE_FEATURE, SignedStatement, SignedWithdrawal, StatementsFile, TakenBack, TrustAck, TrustAnchor,
    Withdrawal, WithdrawalsFile, Withdrawn, WithdrawnRule,
};
use ownrmm_proto::job::JobOffer;
use ownrmm_proto::sign::KeyFamily;
use serde_json::json;

use super::client::Reply;
use super::signed_jobs::{becomes, job, signed_run};
use super::signed_mode::{Pc, bounds, holds};
use super::signed_rules::{Bench, FEATURES, read};
use super::signing::{Shop, key, list_file, opened, secrets, sign, signing_script, submit};
use super::world::{World, actions, detail_of};
use super::*;

const MINUTE: u64 = 60 * 1000;
const DAY: u64 = 24 * 60 * MINUTE;

/// Takes back what was signed a moment ago for this job on this PC.
pub(super) fn run_back(tenant: &Id, device: &Id, job: &Id, now_ms: u64) -> Withdrawal {
    let once = Withdrawn { statement_id: job.clone(), signed_ms: now_ms, expires_ms: now_ms + 3 * DAY };
    Withdrawal {
        tenant_id: tenant.clone(),
        device_id: Some(device.clone()),
        every_pc: None,
        signed_ms: now_ms,
        withdrawn: TakenBack::Once(once),
    }
}

pub(super) fn rule_back(tenant: &Id, rule: &Id, now_ms: u64) -> Withdrawal {
    Withdrawal {
        tenant_id: tenant.clone(),
        device_id: None,
        every_pc: Some(true),
        signed_ms: now_ms,
        withdrawn: TakenBack::Rule(WithdrawnRule { rule_id: rule.clone(), signed_ms: now_ms }),
    }
}

/// The file that the tool of operator key `by` writes.
pub(super) fn file(withdrawals: &[Withdrawal], by: u8) -> String {
    let by = key(KeyFamily::Operator, by);
    let signed = |one: &Withdrawal| SignedWithdrawal::read(one.sign(&by).expect("signed")).expect("a withdrawal");
    WithdrawalsFile::new(withdrawals.iter().map(signed).collect()).expect("one act").to_text().expect("a text")
}

async fn post(world: &World, shop: &Shop, cookie: &str, file: &str) -> Reply {
    let body = json!({ "file": file }).to_string();
    world.call("POST", &shop.path("signature-withdrawals"), Some(cookie), Some(&body)).await
}

async fn stored(world: &World, shop: &Shop, cookie: &str, file: &str) -> WithdrawnSignatures {
    let reply = post(world, shop, cookie, file).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    read(&reply)
}

pub(super) async fn page(world: &World, shop: &Shop, cookie: &str) -> Vec<SignatureWithdrawalInfo> {
    let reply = world.call("GET", &shop.path("signature-withdrawals"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    read::<SignatureWithdrawalsPage>(&reply).items
}

fn counts(one: &SignatureWithdrawalInfo) -> (u32, u32, u32, u32, u32) {
    (one.accepted, one.pending, one.outside, one.unknown, one.other_tenant)
}

async fn ack(pc: &mut Pc, re: u64, reason: Option<&str>) {
    let ack = TrustAck { accepted: reason.is_none(), reason: reason.map(str::to_owned), detail: None };
    pc.send(Some(re), AgentFrame::TrustAck(ack)).await;
}

/// What is taken back by the frame that comes next, and its `seq`.
async fn next_withdrawal(pc: &mut Pc) -> (TakenBack, u64) {
    let framed = pc.next().await;
    let ServerFrame::TrustWithdraw(sent) = framed.frame else { panic!("not a withdrawal: {:?}", framed.frame) };
    (SignedWithdrawal::read(sent.withdrawal).expect("a withdrawal").withdrawal.withdrawn, framed.seq)
}

fn id_of(withdrawn: &TakenBack) -> Id {
    match withdrawn {
        TakenBack::Once(once) => once.statement_id.clone(),
        TakenBack::Rule(rule) => rule.rule_id.clone(),
    }
}

/// A PC that has taken the tenant's list, and has said that it is in the mode with this mark.
async fn settled(world: &World, shop: &Shop, which: usize, mark_ms: u64) -> Pc {
    let mut pc = Pc::connect(world, shop, which, &[SIGNED_MODE_FEATURE]).await;
    let list = pc.expect_list(shop).await;
    ack(&mut pc, list, None).await;
    pc.report(marked(world, shop, mark_ms)).await;
    pc
}

fn marked(world: &World, shop: &Shop, mark_ms: u64) -> ownrmm_proto::intent::TrustReportFrame {
    let mut report = holds(&shop.tenant, 1, Some(5), world.now_ms() + DAY);
    report.anchor.as_mut().expect("an anchor").mark_ms = mark_ms;
    report
}

#[test]
fn mt_178_a_run_is_taken_back_here_and_on_its_pcs() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (admin, tech) = (world.session(&shop.admin).await, world.session(&shop.tech).await);
        let jobs = signed_run(world, &shop, &tech).await;
        // The first PC runs its job's offer; the second is off.
        let mut pc = Pc::connect(world, &shop, 0, &FEATURES).await;
        let list = pc.expect_list(&shop).await;
        ack(&mut pc, list, None).await;
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(JobOffer::Signed(_))));
        pc.report(marked(world, &shop, 0)).await;
        let audited = world.tenant_audit(&shop.tenant, &shop.admin).await.len();

        // Somebody else's key takes it back, and a technician uploads it.
        let now_ms = world.now_ms();
        let both: Vec<_> = (0..2).map(|at| run_back(&shop.tenant, &shop.devices[at], &jobs[at], now_ms)).collect();
        let text = file(&both, 3);
        let done = stored(world, &shop, &tech, &text).await;
        assert_eq!((done.stored, done.over, done.no_such_pc, done.cancelled_jobs), (2, 0, 0, 2));
        assert!(done.rules.is_empty());
        for id in &jobs {
            let ended = job(world, &shop, &admin, id).await;
            assert_eq!(ended.summary.state, JobState::Cancelled, "PR-156: nothing was granted yet");
        }
        // PR-208: the lookup prompted by the PC's report can see the withdrawal before the channel
        // drains the cancel and reminder queued at commit. Only those two have a required order.
        let (mut told, mut reminded) = (Vec::new(), Vec::new());
        let mut withdrawal_seq = None;
        for _ in 0..3 {
            let framed = pc.next().await;
            match framed.frame {
                ServerFrame::JobCancel(cancel) => told.push(cancel.job_id),
                ServerFrame::JobOffer(JobOffer::Reminder(reminder)) => {
                    assert_eq!(told.first(), Some(&reminder.job_id), "PR-156, item 4: cancel before reminder");
                    reminded.push(reminder.job_id);
                }
                ServerFrame::TrustWithdraw(sent) => {
                    let read = SignedWithdrawal::read(sent.withdrawal).expect("a withdrawal");
                    assert!(read.is_signed_by(&key(KeyFamily::Operator, 3).public_key()), "as it was signed");
                    assert_eq!(id_of(&read.withdrawal.withdrawn), jobs[0]);
                    assert!(withdrawal_seq.replace(framed.seq).is_none(), "only one withdrawal");
                }
                other => panic!("{other:?}"),
            }
        }
        let seq = withdrawal_seq.expect("PR-208: the signed withdrawal");
        // PR-156, item 4: the job's offer is still unanswered, so the PC is reminded of it.
        assert_eq!((told, reminded), (vec![jobs[0].clone()], vec![jobs[0].clone()]));
        let listed = page(world, &shop, &admin).await;
        assert_eq!(listed.len(), 2);
        let first = listed.iter().find(|one| one.job_id.as_ref() == Some(&jobs[0])).expect("the first PC's");
        assert_eq!((counts(first), first.name.as_deref()), ((0, 1, 0, 0, 0), Some("RECEPTION-1")));
        assert_eq!((first.signer.as_deref(), first.ends_ms), (Some("Bob"), now_ms + 3 * DAY));
        ack(&mut pc, seq, None).await;
        pc.silent().await;
        let listed = page(world, &shop, &admin).await;
        let of = |id: &Id| listed.iter().find(|one| one.job_id.as_ref() == Some(id)).map(counts);
        assert_eq!((of(&jobs[0]), of(&jobs[1])), (Some((1, 0, 0, 0, 0)), Some((0, 0, 0, 1, 0))));

        // One entry for each cancel and each withdrawal. The same file once more writes nothing.
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        let mut done_here = actions(&entries[audited..]);
        done_here.sort_unstable();
        assert_eq!(done_here, ["job.cancel", "job.cancel", "signature.withdraw", "signature.withdraw"]);
        let bob = key(KeyFamily::Operator, 3).public_key().key_id();
        assert_eq!(detail_of(entries.last().expect("an entry"), "key_id"), Some(bob.as_str()));
        let again = stored(world, &shop, &tech, &text).await;
        assert_eq!((again.stored, again.cancelled_jobs), (2, 0));
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), entries.len());

        // The other PC joins the mode later, and gets its own.
        let mut other = settled(world, &shop, 1, 0).await;
        assert_eq!(id_of(&next_withdrawal(&mut other).await.0), jobs[1]);
        owned.stop().await;
    });
}

#[test]
fn pr_208_what_a_pc_does_not_take_comes_again_and_holds_up_nothing() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        let (first, second) = (Id::from_bytes([41; 16]), Id::from_bytes([42; 16]));
        for rule in [&first, &second] {
            let now_ms = world.now_ms();
            let done = stored(world, &shop, &admin, &file(&[rule_back(&shop.tenant, rule, now_ms)], 2)).await;
            assert_eq!((done.stored, done.rules[0].outcome), (1, RuleWithdrawalOutcome::Unknown));
        }
        // Nothing is sent before the PC has said that it is in the mode.
        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        let list = pc.expect_list(&shop).await;
        ack(&mut pc, list, None).await;
        pc.silent().await;
        let said = marked(world, &shop, 7);
        pc.report(said.clone()).await;
        // One at a time, the first stored first. A refusal does not hold up the next.
        let (withdrawn, seq) = next_withdrawal(&mut pc).await;
        assert_eq!(id_of(&withdrawn), first);
        pc.silent().await;
        let refused = Instant::now();
        ack(&mut pc, seq, Some("no_room")).await;
        let (withdrawn, seq) = next_withdrawal(&mut pc).await;
        assert_eq!(id_of(&withdrawn), second);
        ack(&mut pc, seq, Some("malformed")).await;
        pc.silent().await;
        let listed = page(world, &shop, &admin).await;
        assert_eq!(listed[0].pending_pcs[0].reason.as_deref(), Some("malformed"));
        assert_eq!((counts(&listed[0]), counts(&listed[1])), ((0, 1, 0, 1, 0), (0, 1, 0, 1, 0)));

        // What can pass comes again by itself. The other waits until the PC says something else, a newer list or a mark.
        let (withdrawn, seq) = next_withdrawal(&mut pc).await;
        assert_eq!(id_of(&withdrawn), first);
        assert!(refused.elapsed() >= Duration::from_secs(1), "not at once");
        ack(&mut pc, seq, None).await;
        pc.silent().await;
        pc.report(said).await;
        pc.silent().await;
        // Another mark: it may have forgotten the first one too.
        pc.report(marked(world, &shop, 8)).await;
        for rule in [&first, &second] {
            let (withdrawn, seq) = next_withdrawal(&mut pc).await;
            assert_eq!(id_of(&withdrawn), *rule);
            ack(&mut pc, seq, None).await;
        }
        pc.silent().await;
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (1, 0, 0, 1, 0));
        // The PC has nothing to wait for now, so only the upload itself can wake this connection.
        let third = Id::from_bytes([43; 16]);
        stored(world, &shop, &admin, &file(&[rule_back(&shop.tenant, &third, world.now_ms())], 2)).await;
        let (withdrawn, seq) = next_withdrawal(&mut pc).await;
        assert_eq!(id_of(&withdrawn), third);
        // It does not know the signer. Somebody else signs the same, and that comes at once.
        ack(&mut pc, seq, Some("unknown_signer")).await;
        pc.silent().await;
        stored(world, &shop, &admin, &file(&[rule_back(&shop.tenant, &third, world.now_ms())], 3)).await;
        assert_eq!(id_of(&next_withdrawal(&mut pc).await.0), third);
        // On another connection nothing goes out before the PC has said what it trusts: its last word may be old.
        drop(pc);
        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        pc.silent().await;
        pc.report(marked(world, &shop, 8)).await;
        let (withdrawn, seq) = next_withdrawal(&mut pc).await;
        assert_eq!(id_of(&withdrawn), third);
        ack(&mut pc, seq, None).await;
        pc.silent().await;

        // Without an answer it comes again on this connection, and a late answer to the first sending is one to nothing.
        let mut other = settled(world, &shop, 1, 0).await;
        let (_, lost) = next_withdrawal(&mut other).await;
        let (withdrawn, seq) = next_withdrawal(&mut other).await;
        assert_eq!(id_of(&withdrawn), first, "the one that stands first");
        ack(&mut other, lost, Some("malformed")).await;
        ack(&mut other, seq, None).await;
        assert_eq!(id_of(&next_withdrawal(&mut other).await.0), second);

        // A signer who has left the list: no PC would take it, so none is sent it, and the console says so.
        let without = list_file(&shop.tenant, 1, 6, world.now_ms(), &[(3, "Bob")]);
        assert_eq!(shop.store(world, &admin, &without, false).await.status, 200);
        let signers: Vec<_> = page(world, &shop, &admin).await.into_iter().map(|one| one.signer).collect();
        assert_eq!(signers, [Some("Bob".to_owned()), None, None]);
        drop(other);
        let mut other = Pc::connect(world, &shop, 1, &[SIGNED_MODE_FEATURE]).await;
        let framed = other.next().await;
        assert!(matches!(framed.frame, ServerFrame::TrustKeys(_)));
        ack(&mut other, framed.seq, None).await;
        let mut report = marked(world, &shop, 0);
        report.anchor.as_mut().expect("an anchor").list_serial = Some(6);
        other.report(report).await;
        let (withdrawn, seq) = next_withdrawal(&mut other).await;
        assert_eq!(id_of(&withdrawn), third, "and not the second, which Tech signed");
        ack(&mut other, seq, None).await;
        other.silent().await;
        owned.stop().await;
    });
}

#[test]
fn pr_208_a_list_that_the_pc_refuses_does_not_hold_up_a_withdrawal() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        let rules: Vec<Id> = (41..46).map(|byte| Id::from_bytes([byte; 16])).collect();
        let all: Vec<_> = rules.iter().map(|rule| rule_back(&shop.tenant, rule, world.now_ms())).collect();
        stored(world, &shop, &admin, &file(&all, 2)).await;
        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        // It holds an older list, and its clock keeps it from taking the newest.
        let mut report = marked(world, &shop, 0);
        report.anchor.as_mut().expect("an anchor").list_serial = Some(4);
        let list = pc.expect_list(&shop).await;
        pc.report(report.clone()).await;
        ack(&mut pc, list, Some("wrong_tenant")).await;
        // The list is left alone, and does not come again between the withdrawals.
        for _ in &rules {
            let (_, seq) = next_withdrawal(&mut pc).await;
            ack(&mut pc, seq, None).await;
        }
        pc.silent().await;
        assert!(page(world, &shop, &admin).await.iter().all(|one| counts(one).0 == 1));
        // It comes again with the PC's next report.
        pc.report(report).await;
        pc.expect_list(&shop).await;
        owned.stop().await;
    });
}

#[test]
fn mt_178_a_rule_stops_and_its_jobs_end_and_only_a_new_signature_starts_it() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        bench.require().await;
        let everybody = json!({ "level": "tenant" });
        let rule = bench.signed(&bench.rule("nightly", bench.daily(5), everybody.clone()).await, 180).await;
        let beside = bench.signed(&bench.rule("beside", bench.daily(5), everybody.clone()).await, 180).await;
        world.database.make_schedule_due(&rule.id).await;
        world.database.make_schedule_due(&beside.id).await;
        assert_eq!(bench.pass().await.jobs, 4);
        // Signed once more in the console's memory, and not used yet.
        let made: CreatedSigningRequest = read(&bench.prepare(&bench.show(&rule.id).await, 180).await);
        let view = bench.opened(&made.code).await;
        assert_eq!(bench.submit(&view, &made.code, 3, world.now_ms()).await.0, 204);

        // The second operator takes it back, a minute later.
        world.wall().set_ms(world.now_ms() + MINUTE);
        let text = file(&[rule_back(&shop.tenant, &rule.id, world.now_ms())], 3);
        let done = stored(world, shop, &bench.admin, &text).await;
        assert_eq!((done.stored, done.cancelled_jobs), (1, 2), "both PCs' jobs of this rule, and none of the other");
        assert_eq!(
            (done.rules[0].name.as_deref(), done.rules[0].outcome),
            (Some("nightly"), RuleWithdrawalOutcome::Stopped)
        );
        let shown = bench.show(&rule.id).await;
        assert_eq!((shown.enabled, &shown.signature), (false, &None));
        assert_eq!(shown.stop.map(|stop| stop.reason), Some(RuleStopCause::SignatureWithdrawn));
        assert!(bench.show(&beside.id).await.enabled);
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert_eq!(
            actions(&entries[entries.len() - 4..]),
            ["job.cancel", "job.cancel", "rule.stop", "signature.withdraw"]
        );

        // What was handed in before is worth nothing now, and enabling needs a signature.
        assert_eq!(error_code(&bench.use_it(&rule.id, &made.id).await), "rule_changed");
        let enable = format!("rules/{}/enable", rule.id);
        let enabled =
            bench.ask("POST", &enable, Some(&json!({ "revision": bench.show(&rule.id).await.revision }))).await;
        assert_eq!(error_code(&enabled), "rule_needs_signature");
        world.wall().set_ms(world.now_ms() + MINUTE);
        let anew = bench.signed(&bench.show(&rule.id).await, 180).await;
        assert!(anew.enabled);
        // The file of the first time does nothing to it, and says so.
        let again = stored(world, shop, &bench.admin, &text).await;
        assert_eq!((again.rules[0].outcome, again.cancelled_jobs), (RuleWithdrawalOutcome::Later, 0));
        assert!(bench.show(&rule.id).await.enabled);
        // A rule that is off loses its signature without a stop.
        let off = bench.ask("POST", &format!("rules/{}/disable", beside.id), Some(&json!({}))).await;
        assert_eq!(off.status, 200, "{}", off.text());
        let text = file(&[rule_back(&shop.tenant, &beside.id, world.now_ms())], 2);
        let done = stored(world, shop, &bench.admin, &text).await;
        assert_eq!((done.rules[0].outcome, done.cancelled_jobs), (RuleWithdrawalOutcome::Dropped, 2));
        assert_eq!(bench.show(&beside.id).await.signature, None);

        // One that has no signature yet, but has been handed one: that one cannot be used any more.
        let new = bench.rule("new", bench.daily(5), everybody).await;
        let made: CreatedSigningRequest = read(&bench.prepare(&new, 180).await);
        let view = bench.opened(&made.code).await;
        assert_eq!(bench.submit(&view, &made.code, 3, world.now_ms()).await.0, 204);
        let text = file(&[rule_back(&shop.tenant, &new.id, world.now_ms())], 2);
        assert_eq!(stored(world, shop, &bench.admin, &text).await.rules[0].outcome, RuleWithdrawalOutcome::Dropped);
        assert_eq!(error_code(&bench.use_it(&new.id, &made.id).await), "rule_signed_later");
        bench.world.stop().await;
    });
}

#[test]
fn mt_178_the_jobs_of_an_older_signature_end_also_when_the_rule_has_changed_since() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let rule = bench.signed(&bench.rule("nightly", bench.daily(5), json!({ "level": "tenant" })).await, 180).await;
        world.database.make_schedule_due(&rule.id).await;
        assert_eq!(bench.pass().await.jobs, 2);
        let old_ms = world.now_ms();
        world.wall().set_ms(old_ms + 2 * MINUTE);
        // Somebody signs it anew, and somebody else deletes it later. The two jobs wait on.
        bench.signed(&bench.show(&rule.id).await, 180).await;
        let mut older = rule_back(&shop.tenant, &rule.id, world.now_ms());
        older.withdrawn = TakenBack::Rule(WithdrawnRule { rule_id: rule.id.clone(), signed_ms: old_ms - 1 });
        let done = stored(world, shop, &bench.admin, &file(&[older.clone()], 2)).await;
        assert_eq!(
            (done.cancelled_jobs, done.rules[0].outcome),
            (0, RuleWithdrawalOutcome::Later),
            "signed after that"
        );
        older.withdrawn = TakenBack::Rule(WithdrawnRule { rule_id: rule.id.clone(), signed_ms: old_ms });
        let done = stored(world, shop, &bench.admin, &file(&[older], 2)).await;
        assert_eq!((done.cancelled_jobs, done.rules[0].outcome), (2, RuleWithdrawalOutcome::Later));
        assert!(bench.show(&rule.id).await.enabled);

        world.database.make_schedule_due(&rule.id).await;
        let deleted = bench.ask("DELETE", &format!("rules/{}", rule.id), None).await;
        assert_eq!(deleted.status, 204);
        let text = file(&[rule_back(&shop.tenant, &rule.id, world.now_ms())], 2);
        assert_eq!(stored(world, shop, &bench.admin, &text).await.rules[0].outcome, RuleWithdrawalOutcome::Unknown);
        bench.world.stop().await;
    });
}

#[test]
fn mt_178_a_run_that_was_taken_back_before_it_was_started_does_not_start() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let tech = world.session(&shop.tech).await;
        let made = shop.prepare(world, &tech).await;
        let view = opened(world, &made.code).await;
        let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
        assert_eq!(submit(world, &signed).await.0, 204);
        let target = &view.targets[0];
        let back = run_back(&shop.tenant, &target.target.device_id, &target.job_id, world.now_ms());
        let done = stored(world, &shop, &tech, &file(&[back], 2)).await;
        assert_eq!((done.stored, done.cancelled_jobs), (1, 0));
        let reply = shop.run(world, &tech, &made.id).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (409, "signing_stale"));
        owned.stop().await;
    });
}

#[test]
fn mt_177_a_file_that_is_no_good_is_refused_whole() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (admin, tech) = (world.session(&shop.admin).await, world.session(&shop.tech).await);
        let jobs = signed_run(world, &shop, &tech).await;
        let now_ms = world.now_ms();
        let good = run_back(&shop.tenant, &shop.devices[0], &jobs[0], now_ms);
        let refused = async |text: &str| {
            let reply = post(world, &shop, &admin, text).await;
            (reply.status, error_code(&reply))
        };
        let answer = |status: u16, code: &str| (status, code.to_owned());
        assert_eq!(refused("{}").await, answer(400, "withdrawals_file"));
        let elsewhere = Withdrawal { tenant_id: Id::from_bytes([9; 16]), ..good.clone() };
        assert_eq!(refused(&file(&[elsewhere], 2)).await, answer(400, "withdrawals_file"));
        let ahead = Withdrawal { signed_ms: now_ms + 11 * MINUTE, ..good.clone() };
        assert_eq!(refused(&file(&[ahead], 2)).await, answer(400, "withdrawals_time"));
        assert_eq!(refused(&file(std::slice::from_ref(&good), 9)).await, answer(400, "signing_key_unknown"));
        // Under a name that is on the list, and changed after it was signed.
        let named = file(std::slice::from_ref(&good), 9).replace(
            &key(KeyFamily::Operator, 9).public_key().key_id(),
            &key(KeyFamily::Operator, 2).public_key().key_id(),
        );
        assert_eq!(refused(&named).await, answer(400, "signing_mismatch"));
        assert!(page(world, &shop, &admin).await.is_empty());
        assert_eq!(job(world, &shop, &admin, &jobs[0]).await.summary.state, JobState::Queued);

        // What is over, or of a PC that is not here, is said and not stored.
        let mut over = good.clone();
        over.withdrawn = TakenBack::Once(Withdrawn {
            statement_id: Id::from_bytes([7; 16]),
            signed_ms: now_ms - 2 * DAY,
            expires_ms: now_ms - DAY,
        });
        let nowhere = run_back(&shop.tenant, &Id::from_bytes([8; 16]), &jobs[1], now_ms);
        let done = stored(world, &shop, &admin, &file(&[over, nowhere, good.clone()], 2)).await;
        assert_eq!((done.stored, done.over, done.no_such_pc, done.cancelled_jobs), (1, 1, 1, 1));
        let body = json!({ "file": file(&[good], 2) }).to_string();
        let asked = format!("{}?x=1", shop.path("signature-withdrawals"));
        assert_eq!(world.call("POST", &asked, Some(&admin), Some(&body)).await.status, 400);
        owned.stop().await;
    });
}

#[test]
fn mt_177_a_technician_takes_back_and_reads_what_they_could_start() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let tech = world.session(&shop.tech).await;
        let rule = bench.signed(&bench.rule("nightly", bench.daily(5), json!({ "level": "tenant" })).await, 180).await;
        let jobs = signed_run(world, shop, &tech).await;
        let statements = async |cookie: &str| {
            let reply = world.call("GET", &shop.path("signature-withdrawals/statements"), Some(cookie), None).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            read::<SignedStatementsDownload>(&reply)
        };
        let anchor = TrustAnchor::new(shop.tenant.clone(), key(KeyFamily::TenantRoot, 1).public_key(), 5).expect("one");
        let said = |download: &SignedStatementsDownload| -> Vec<(String, Id)> {
            let file = StatementsFile::parse(&download.file).expect("a file");
            let list = KeyList::read(&file.key_list, &anchor).expect("the list as the root signed it");
            let read = |one: &ownrmm_proto::intent::OfferedStatement| {
                let (statement, signer) = list.statement(&one.statement).expect("signed by somebody on the list");
                assert_eq!(signer, "Tech");
                let id = match statement {
                    SignedStatement::Once(once) => once.statement_id,
                    SignedStatement::Rule(rule) => rule.rule_id,
                };
                (one.called.clone(), id)
            };
            file.statements.iter().map(read).collect()
        };
        // The rule first, once, and then each run.
        let all = statements(&bench.admin).await;
        let listed = said(&all);
        assert_eq!((all.statements, all.left_out), (3, 0));
        assert_eq!(listed[0], ("nightly".to_owned(), rule.id.clone()));
        let mut runs: Vec<Id> = listed[1..]
            .iter()
            .map(|(called, id)| {
                assert_eq!(called, "With secrets");
                id.clone()
            })
            .collect();
        runs.sort();
        let mut expected = jobs.clone();
        expected.sort();
        assert_eq!(runs, expected);
        assert!(!all.file.contains("hunter22"));
        let theirs = statements(&tech).await;
        assert_eq!((theirs.statements, said(&theirs).iter().any(|(_, id)| *id == rule.id)), (2, false));

        // A rule is not theirs, and nor is a run of a version that lost its approval.
        let refused = post(world, shop, &tech, &file(&[rule_back(&shop.tenant, &rule.id, world.now_ms())], 2)).await;
        assert_eq!((refused.status, error_code(&refused).as_str()), (403, "permission_denied"));
        assert!(bench.show(&rule.id).await.enabled);
        let draft = signing_script(world, &bench.admin, &shop.tenant, "Draft", json!([])).await;
        let body = shop.body(&draft, json!({}));
        let made = world.call("POST", &shop.path("signing-requests"), Some(&bench.admin), Some(&body)).await;
        let made: CreatedSigningRequest = read(&made);
        let view = opened(world, &made.code).await;
        assert_eq!(submit(world, &sign(&view, &made.code, 2, world.now_ms(), Default::default())).await.0, 204);
        assert_eq!(shop.run(world, &bench.admin, &made.id).await.status, 201);
        assert_eq!((statements(&bench.admin).await.statements, statements(&tech).await.statements), (5, 2));
        let (drafts, theirs) =
            (view.targets[0].clone(), run_back(&shop.tenant, &shop.devices[0], &jobs[0], world.now_ms()));
        let not_theirs = run_back(&shop.tenant, &drafts.target.device_id, &drafts.job_id, world.now_ms());
        let both = file(&[theirs, not_theirs], 2);
        assert_eq!(post(world, shop, &tech, &both).await.status, 403);
        for id in [&jobs[0], &drafts.job_id] {
            let state = job(world, shop, &bench.admin, id).await.summary.state;
            assert_eq!(state, JobState::Queued, "nothing was kept");
        }
        assert!(page(world, shop, &tech).await.is_empty());
        assert_eq!(stored(world, shop, &bench.admin, &both).await.cancelled_jobs, 2);
        // Once a job has ended, its statement is gone.
        assert_eq!(statements(&bench.admin).await.statements, 3);
        assert_eq!(becomes(world, shop, &tech, &jobs[0], JobState::Cancelled).await.summary.id, jobs[0]);
        bench.world.stop().await;
    });
}

#[test]
fn mt_177_there_is_room_for_ten_thousand_and_one_can_take_the_place_of_another() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        let back = |byte: u8| file(&[rule_back(&shop.tenant, &Id::from_bytes([byte; 16]), world.now_ms())], 2);
        stored(world, &shop, &admin, &back(1)).await;
        world.database.fill_signature_withdrawals(&shop.tenant, 10_000).await;
        let refused = post(world, &shop, &admin, &back(2)).await;
        assert_eq!((refused.status, error_code(&refused).as_str()), (409, "withdrawals_full"));
        world.wall().set_ms(world.now_ms() + MINUTE);
        assert_eq!(stored(world, &shop, &admin, &back(1)).await.stored, 1, "it was there");

        // The pages follow one another without a gap.
        let (mut seen, mut path) = (std::collections::BTreeSet::new(), shop.path("signature-withdrawals"));
        for _ in 0..3 {
            let page: SignatureWithdrawalsPage = read(&world.call("GET", &path, Some(&admin), None).await);
            assert_eq!(page.items.len(), 100);
            assert!(page.items.iter().all(|one| seen.insert(one.id.clone())));
            path = shop.path(&format!("signature-withdrawals?after={}", page.next_cursor.expect("there are more")));
        }
        owned.stop().await;
    });
}

#[test]
fn mt_178_two_rules_in_one_file_stop_and_one_without_a_signature_runs_on() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let everybody = json!({ "level": "tenant" });
        let mut rules = Vec::new();
        for name in ["one", "two"] {
            rules.push(bench.signed(&bench.rule(name, bench.daily(5), everybody.clone()).await, 180).await.id);
        }
        // Both orders of their identifiers.
        for _ in 0..2 {
            rules.reverse();
            let both: Vec<_> = rules.iter().map(|rule| rule_back(&shop.tenant, rule, world.now_ms())).collect();
            let done = stored(world, shop, &bench.admin, &file(&both, 2)).await;
            assert!(done.rules.iter().all(|rule| rule.outcome == RuleWithdrawalOutcome::Stopped), "{:?}", done.rules);
            world.wall().set_ms(world.now_ms() + MINUTE);
            for rule in &rules {
                assert!(bench.signed(&bench.show(rule).await, 180).await.enabled);
            }
        }
        // The tenant asks for no signature, and this rule never had one.
        let free = bench.rule("free", bench.daily(5), everybody).await;
        let enable = format!("rules/{}/enable", free.id);
        let enabled = bench.ask("POST", &enable, Some(&json!({ "revision": free.revision }))).await;
        assert_eq!(enabled.status, 200, "{}", enabled.text());
        let text = file(&[rule_back(&shop.tenant, &free.id, world.now_ms())], 2);
        assert_eq!(stored(world, shop, &bench.admin, &text).await.rules[0].outcome, RuleWithdrawalOutcome::Unsigned);
        assert!(bench.show(&free.id).await.enabled);
        bench.world.stop().await;
    });
}

#[test]
fn mt_177_a_job_that_is_named_is_judged_also_when_it_is_of_a_rule_or_has_ended() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let tech = world.session(&shop.tech).await;
        let rule = bench.signed(&bench.rule("nightly", bench.daily(5), json!({ "level": "tenant" })).await, 180).await;
        world.database.make_schedule_due(&rule.id).await;
        assert_eq!(bench.pass().await.jobs, 2);
        let runs: serde_json::Value = read(&bench.ask("GET", "jobs", None).await);
        let runs: Vec<ownrmm_proto::api::JobSummary> = serde_json::from_value(runs["items"].clone()).expect("jobs");
        let back = |of_rule: &ownrmm_proto::api::JobSummary| {
            file(&[run_back(&shop.tenant, &of_rule.device_id, &of_rule.id, world.now_ms())], 2)
        };
        // One run of a rule can be taken back by its job, and ends here as it does on the PC.
        let done = stored(world, shop, &tech, &back(&runs[0])).await;
        assert_eq!((done.stored, done.cancelled_jobs), (1, 1));
        assert_eq!(job(world, shop, &bench.admin, &runs[0].id).await.summary.state, JobState::Cancelled);
        assert!(bench.show(&rule.id).await.enabled);
        // The rule's script loses its approval, so its runs are not a technician's to end, whatever became of them.
        super::signing::approve(world, &shop.admin, &shop.tenant, &shop.plain_version, false).await;
        for of_rule in &runs {
            let refused = post(world, shop, &tech, &back(of_rule)).await;
            assert_eq!((refused.status, error_code(&refused).as_str()), (403, "permission_denied"));
        }
        assert_eq!(page(world, shop, &tech).await.len(), 1);
        bench.world.stop().await;
    });
}

#[test]
fn mt_177_si_38_withdrawal_counts_partition_all_five_trust_states() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        let rule = Id::from_bytes([55; 16]);
        stored(world, &shop, &admin, &file(&[rule_back(&shop.tenant, &rule, world.now_ms())], 2)).await;

        // Neither PC has sent `trust.report` yet -> both are `unknown`, never `outside`.
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (0, 0, 0, 2, 0));

        // PC 0 reports `none` -> moves from `unknown` to `outside`.
        let mut pc0 = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        let list0 = pc0.expect_list(&shop).await;
        ack(&mut pc0, list0, None).await;
        pc0.report(ownrmm_proto::intent::TrustReportFrame {
            state: ownrmm_proto::intent::TrustState::None,
            anchor: None,
            change_serial: Some(0),
        })
        .await;
        pc0.silent().await;
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (0, 0, 1, 1, 0));

        // PC 1 reports an anchor for another tenant -> moves from `unknown` to `other_tenant`, gets no withdrawal.
        let mut pc1 = Pc::connect(world, &shop, 1, &[SIGNED_MODE_FEATURE]).await;
        let list1 = pc1.expect_list(&shop).await;
        ack(&mut pc1, list1, None).await;
        let foreign_tenant = Id::from_bytes([88; 16]);
        let mut foreign = holds(&foreign_tenant, 9, Some(1), world.now_ms() + DAY);
        foreign.anchor.as_mut().expect("anchor").mark_ms = 7;
        pc1.report(foreign.clone()).await;
        pc1.silent().await;
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (0, 0, 1, 0, 1));

        // PC 0 joins this tenant under a different root key -> pending, receives withdrawal (PR-208), then accepted.
        let mut alt_root = holds(&shop.tenant, 9, Some(5), world.now_ms() + DAY);
        alt_root.anchor.as_mut().expect("anchor").mark_ms = 7;
        pc0.report(alt_root).await;
        let (withdrawn, seq) = next_withdrawal(&mut pc0).await;
        assert_eq!(id_of(&withdrawn), rule);
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (0, 1, 0, 0, 1));
        ack(&mut pc0, seq, None).await;
        pc0.silent().await;
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (1, 0, 0, 0, 1));

        // PC 0 turns unreadable after accepting -> moves from accepted to pending with reason `no_record`.
        pc0.report(ownrmm_proto::intent::TrustReportFrame {
            state: ownrmm_proto::intent::TrustState::Unreadable,
            anchor: None,
            change_serial: None,
        })
        .await;
        pc0.silent().await;
        let listed = page(world, &shop, &admin).await;
        assert_eq!(counts(&listed[0]), (0, 1, 0, 0, 1));
        assert_eq!(listed[0].pending_pcs.len(), 1);
        assert_eq!(listed[0].pending_pcs[0].reason.as_deref(), Some("no_record"));

        // PC 0 switches to foreign tenant with the same mark_ms = 7 -> moves to other_tenant (never stays accepted).
        pc0.report(foreign).await;
        pc0.silent().await;
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (0, 0, 0, 0, 2));

        // PC 0 leaves signed-script mode -> moves to outside.
        pc0.report(ownrmm_proto::intent::TrustReportFrame {
            state: ownrmm_proto::intent::TrustState::None,
            anchor: None,
            change_serial: Some(1),
        })
        .await;
        pc0.silent().await;
        assert_eq!(counts(&page(world, &shop, &admin).await[0]), (0, 0, 1, 0, 1));
        owned.stop().await;
    });
}
