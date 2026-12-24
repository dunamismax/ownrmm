//! A rule's signature (`P4.6d2`): MT-9, MT-93, MT-147, MT-156, MT-163, MT-169 to MT-171; SI-78, SI-82; AL-45.
//!
//! The statements are plain text here: `ownrmm-db` keeps them, and the server and the PC judge them.

use ownrmm_proto::alert::AlertKind;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{RuleTimes, UtcOffset};

use super::rules::{Bench, DAY, Dispatched, HOUR, MINUTE, MONDAY, begin, definition, nightly, saved, schedule};
use super::{ADMIN, count, fixture_id, id, must, new_id, text, texts};
use crate::testing::run;
use crate::{
    Hold, NewRuleSignature, PolicyTarget, RuleDefinition, RuleRecord, RuleRefusal, RuleSchedule, RuleStatements,
    RuleStopReason, RuleTrigger, SaveRuleOutcome, cross_tenant,
};

const KEY: &str = "0123456789abcdef";

fn signature(signed_ms: u64, until_ms: u64, statements: RuleStatements) -> NewRuleSignature {
    NewRuleSignature { signed_ms, until_ms, key_id: KEY.to_owned(), statements }
}

fn everywhere() -> RuleStatements {
    RuleStatements::EveryDevice("{\"for\":\"every\"}".to_owned())
}

impl Bench {
    async fn sign(&self, rule: &RuleRecord, signature: &NewRuleSignature, now_ms: u64) -> SaveRuleOutcome {
        let mut tx = self.change(&id(ADMIN)).await;
        let current = tx.rule(&rule.id).await.expect("read").expect("the rule");
        let done = tx
            .sign_rule(&rule.id, current.revision, &rule.definition, signature, &id(ADMIN), now_ms)
            .await
            .expect("judged");
        tx.commit().await.expect("commit");
        done
    }

    async fn try_save(&self, rule: &Id, definition: &RuleDefinition, enabled: bool, now_ms: u64) -> SaveRuleOutcome {
        let mut tx = self.change(&id(ADMIN)).await;
        let current = tx.rule(rule).await.expect("read").expect("the rule");
        let done = tx.save_rule(rule, current.revision, definition, enabled, &id(ADMIN), now_ms).await.expect("judged");
        tx.commit().await.expect("commit");
        done
    }

    async fn require(&mut self, required: bool) {
        must(&mut self.admin, &format!("UPDATE app.tenant_settings SET signed_script_mode = {required}")).await;
    }

    /// The tenant's list names this one key for scripts.
    async fn lists(&mut self, key_id: &str) {
        let list = format!(
            "UPDATE app.tenant_settings
             SET signing_root_key = decode(repeat('00', 32), 'hex'), signing_key_list = '{{}}',
                 signing_list_serial = 1, signing_list_expires_at = now(), signing_key_ids = ARRAY['{key_id}']"
        );
        must(&mut self.admin, &list).await;
    }

    async fn statements(&mut self) -> i64 {
        count(&mut self.admin, "SELECT count(*) FROM app.rule_statements WHERE hostname IS DISTINCT FROM 'LAB-PC'")
            .await
    }

    async fn unsigned(&mut self, occurrence: u32) -> String {
        let of = format!(
            "SELECT concat_ws('/', devices_considered, jobs_made, skipped_unsigned) FROM app.rule_occurrences
             WHERE id = '{}'",
            new_id(occurrence)
        );
        text(&mut self.admin, &of).await
    }

    /// What the worker does with a pair of `x_due_rule_signatures`.
    async fn stop_unsigned(&self, rule: &Id, now_ms: u64) -> Option<RuleStopReason> {
        let mut tx = self.tx().await;
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant's row"), Some(false));
        let stopped = tx.stop_unsigned_rule(rule, now_ms).await.expect("judged");
        tx.commit().await.expect("commit");
        stopped
    }
}

/// The offsets that are signed give the instants that PostgreSQL gives, in every kind of zone.
#[test]
fn si_78_mt_169_signed_offsets_give_the_slots_of_postgresql() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        let mut tx = bench.tx().await;
        let zones = [
            "UTC",
            "America/New_York",
            "America/St_Johns",
            "America/Santiago",
            "Europe/Berlin",
            "Europe/London",
            "Africa/Casablanca",
            "Africa/Cairo",
            "Asia/Kathmandu",
            "Australia/Lord_Howe",
            "Pacific/Chatham",
            "Pacific/Kiritimati",
            "Pacific/Pago_Pago",
        ];
        let (from_ms, until_ms) = (MONDAY + 7 * MINUTE, MONDAY + 366 * DAY);
        let mut changes = 0;
        for zone in zones {
            let offsets =
                tx.zone_offsets(zone, from_ms - 30 * DAY, until_ms + DAY).await.expect("read").expect("a zone");
            assert_eq!(offsets.first().map(|(from, _)| *from), Some(from_ms - 30 * DAY), "{zone}");
            changes += offsets.len() - 1;
            for (weekdays, local_minute) in [(127, 0), (127, 90), (127, 150), (64, 120), (33, 1439)] {
                let schedule = RuleSchedule { weekdays, local_minute, time_zone: zone.to_owned() };
                let theirs = tx.schedule_slots(&schedule, from_ms, until_ms).await.expect("slots");
                let offsets = offsets.iter().map(|&(from_ms, utc_offset_min)| UtcOffset { from_ms, utc_offset_min });
                let times = RuleTimes { weekdays, local_minute, offsets: offsets.collect(), start_within_s: 1_200 };
                let mut ours = Vec::new();
                let mut last = from_ms;
                while let Some(next) = times.next(last).filter(|next| *next < until_ms) {
                    ours.push(next);
                    last = next;
                }
                assert_eq!(ours, theirs, "{zone}, minute {local_minute}");
                assert!(theirs.len() >= 52, "{zone}: {}", theirs.len());
            }
        }
        assert!(changes >= 16, "{changes} changes of an offset");
        for unknown in ["CET", "Nowhere/City", "posix/UTC"] {
            assert_eq!(tx.zone_offsets(unknown, from_ms, until_ms).await.expect("read"), None, "{unknown}");
        }
        tx.rollback().await;
        bench.end().await;
    });
}

/// MT-156, MT-170, item 1; MT-169, items 3 to 5.
#[test]
fn mt_169_a_rule_is_enabled_by_its_signature_and_loses_it_when_it_changes() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.require(true).await;
        assert_eq!(
            bench.try_create(1, &nightly(), MONDAY).await,
            SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature)
        );
        let mut tx = bench.change(&id(ADMIN)).await;
        let made = tx.create_rule(&new_id(1), &nightly(), false, &id(ADMIN), MONDAY).await.expect("judged");
        tx.commit().await.expect("commit");
        let rule = saved(made);
        assert_eq!((rule.enabled, &rule.signature), (false, &None));
        assert_eq!(
            bench.try_save(&rule.id, &rule.definition, true, MONDAY).await,
            SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature)
        );

        let first = signature(MONDAY + 5 * MINUTE, MONDAY + 30 * DAY, everywhere());
        let signed = saved(bench.sign(&rule, &first, MONDAY).await);
        assert!(
            signed.enabled && signed.next_due_ms == Some(MONDAY + 2 * HOUR) && signed.revision == rule.revision + 1
        );
        let kept = signed.signature.clone().expect("a signature");
        assert_eq!((kept.signed_ms, kept.until_ms), (first.signed_ms, first.until_ms));
        assert_eq!((kept.key_id.as_str(), &kept.by), (KEY, &id(ADMIN)));

        // A PC that has used one refuses every older one for good (SI-82), so nobody stores one.
        for signed_ms in [first.signed_ms, first.signed_ms - 1] {
            let older = signature(signed_ms, MONDAY + 60 * DAY, everywhere());
            assert_eq!(bench.sign(&rule, &older, MONDAY).await, SaveRuleOutcome::Refused(RuleRefusal::SignedLater));
        }
        // Disabling, enabling and another name keep it.
        let mut tx = bench.change(&id(ADMIN)).await;
        tx.disable_rule(&rule.id, MONDAY).await.expect("disabled");
        tx.commit().await.expect("commit");
        let renamed = RuleDefinition { name: "another name".to_owned(), ..rule.definition.clone() };
        let again = saved(bench.try_save(&rule.id, &renamed, true, MONDAY).await);
        assert_eq!((again.enabled, again.signature.as_ref()), (true, Some(&kept)));
        assert_eq!(bench.statements().await, 1);

        // Anything else takes it away, and the rule then has to be off.
        let base = renamed;
        let changes: [fn(&mut RuleDefinition); 6] = [
            |rule| rule.trigger = schedule(127, 121, "UTC"),
            |rule| rule.trigger = schedule(127, 120, "Europe/Berlin"),
            |rule| rule.target = PolicyTarget::Site(id(&fixture_id(1, 2))),
            |rule| rule.job_life_s += 1,
            |rule| rule.late_limit_s += 1,
            |rule| rule.cutoff_runs += 1,
        ];
        for (n, change) in (1_u64..).zip(changes) {
            let mut changed = base.clone();
            change(&mut changed);
            assert_eq!(
                bench.try_save(&rule.id, &changed, true, MONDAY).await,
                SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature),
                "{n}"
            );
            assert_eq!(
                bench.rule(&rule.id).await.signature.as_ref().map(|kept| kept.until_ms),
                Some(MONDAY + 30 * DAY)
            );
            let off = saved(bench.try_save(&rule.id, &changed, false, MONDAY).await);
            assert_eq!((off.signature, bench.statements().await), (None, 0), "{n}");
            saved(bench.try_save(&rule.id, &base, false, MONDAY).await);
            // The time of the one that is gone still counts: a PC may have used it.
            let stored = RuleRecord { definition: base.clone(), ..rule.clone() };
            let older = signature(first.signed_ms + n - 1, MONDAY + 30 * DAY, everywhere());
            let refused = SaveRuleOutcome::Refused(RuleRefusal::SignedLater);
            assert_eq!(bench.sign(&stored, &older, MONDAY).await, refused, "{n}");
            let next = signature(first.signed_ms + n, MONDAY + 30 * DAY, everywhere());
            let stored = RuleRecord { definition: base.clone(), ..rule.clone() };
            saved(bench.sign(&stored, &next, MONDAY).await);
        }
        // One that has ended covers nothing, also where nobody requires one: the rule then goes on without.
        let later = MONDAY + 30 * DAY;
        assert_eq!(
            bench.try_save(&rule.id, &base, true, later).await,
            SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature)
        );
        bench.require(false).await;
        let unsigned = saved(bench.try_save(&rule.id, &base, true, later).await);
        assert_eq!((unsigned.enabled, unsigned.signature), (true, None));

        // Nor does one whose key is off the list, or for which the rule was stopped, whatever its end.
        let mut signed_ms = later;
        for (list, stop, kept) in [
            (KEY, "NULL, NULL", true),
            ("fedcba9876543210", "NULL, NULL", false),
            (KEY, "'signature_refused', now()", false),
            (KEY, "'loop_cutoff', now()", true),
        ] {
            bench.lists(KEY).await;
            bench.require(true).await;
            signed_ms += MINUTE;
            let stored = RuleRecord { definition: base.clone(), ..rule.clone() };
            saved(bench.sign(&stored, &signature(signed_ms, later + 30 * DAY, everywhere()), later).await);
            bench.lists(list).await;
            must(
                &mut bench.admin,
                &format!(
                    "UPDATE app.rules SET enabled = false, next_due_at = NULL, (stop_reason, stopped_at) = ({stop})"
                ),
            )
            .await;
            let enabled = bench.try_save(&rule.id, &base, true, later).await;
            if kept {
                assert!(saved(enabled).signature.is_some(), "{list} {stop}");
            } else {
                assert_eq!(enabled, SaveRuleOutcome::Refused(RuleRefusal::NeedsSignature), "{list} {stop}");
                bench.require(false).await;
                assert_eq!(saved(bench.try_save(&rule.id, &base, true, later).await).signature, None, "{list} {stop}");
            }
        }
        bench.require(false).await;

        // A deleted rule keeps nothing that could run.
        let last = signature(later + DAY, later + 30 * DAY, everywhere());
        let stored = RuleRecord { definition: base, ..rule.clone() };
        saved(bench.sign(&stored, &last, later).await);
        let mut tx = bench.change(&id(ADMIN)).await;
        assert!(tx.delete_rule(&rule.id, later).await.expect("deleted").is_some());
        tx.commit().await.expect("commit");
        assert_eq!(bench.statements().await, 0);
        bench.end().await;
    });
}

/// MT-170, items 2 and 4.
#[test]
fn mt_170_a_signed_run_carries_a_statement_to_each_pc_that_it_covers() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.devices(3).await;
        bench.require(true).await;
        let site = RuleDefinition { target: PolicyTarget::Site(id(&fixture_id(1, 2))), ..nightly() };
        let mut tx = bench.change(&id(ADMIN)).await;
        let rule = saved(tx.create_rule(&new_id(1), &site, false, &id(ADMIN), MONDAY).await.expect("judged"));
        assert_eq!(tx.rule_target_devices(&rule.id, 1_000).await.expect("devices").len(), 4);
        assert_eq!(tx.rule_target_devices(&rule.id, 3).await.expect("devices").len(), 4, "one more than was asked for");
        tx.commit().await.expect("commit");
        // Signed for three of the four, one of which has another name by now.
        let more = |n: u32| id(&format!("dddddddd-0000-4000-8000-{n:012}"));
        let covered = vec![
            (more(1), "more-1".to_owned(), "{\"for\":\"more-1\"}".to_owned()),
            (more(2), "more-2".to_owned(), "{\"for\":\"more-2\"}".to_owned()),
            (more(3), "before".to_owned(), "{\"for\":\"more-3\"}".to_owned()),
        ];
        let ends = MONDAY + 2 * HOUR + 30 * MINUTE;
        let signed = signature(MONDAY, ends, RuleStatements::Devices(covered));
        let rule = saved(bench.sign(&rule, &signed, MONDAY).await);
        let left_out = async || {
            let mut tx = bench.tx().await;
            let count = tx.rule_left_out(&rule).await.expect("a count");
            tx.rollback().await;
            count
        };
        assert_eq!(left_out().await, 2);

        bench.record(&rule.id, 100, MONDAY + 2 * HOUR).await;
        let made = bench.dispatch(100, 1_000, MONDAY + 2 * HOUR).await;
        assert_eq!(made, Dispatched::Made { jobs: 2, closed: true });
        assert_eq!(bench.unsigned(100).await, "4/2/2");
        let jobs = texts(
            &mut bench.admin,
            "SELECT concat_ws(' ', d.hostname, j.statement, (extract(epoch FROM j.expires_at) * 1000)::bigint)
             FROM app.jobs AS j JOIN app.devices AS d ON d.id = j.device_id
             WHERE j.rule_id = '00000000-0000-0000-0000-000000000000' OR j.statement IS NOT NULL ORDER BY 1",
        )
        .await;
        assert_eq!(
            jobs,
            [format!("more-1 {{\"for\":\"more-1\"}} {ends}"), format!("more-2 {{\"for\":\"more-2\"}} {ends}")],
            "none outlives the signature"
        );
        let signed_by = "SELECT count(*) FROM app.audit_events
                         WHERE action = 'job.create' AND detail::jsonb ->> 'signed_by' = '0123456789abcdef'";
        assert_eq!(count(&mut bench.admin, signed_by).await, 2);

        // Signed for every PC, also for one that came later.
        let rule = saved(bench.try_save(&rule.id, &nightly(), false, MONDAY + 3 * HOUR).await);
        let signed = signature(MONDAY + 1, MONDAY + 30 * DAY, everywhere());
        let rule = saved(bench.sign(&rule, &signed, MONDAY + 3 * HOUR).await);
        bench.record(&rule.id, 101, MONDAY + 26 * HOUR).await;
        let made = bench.dispatch(101, 2_000, MONDAY + 26 * HOUR).await;
        assert_eq!(made, Dispatched::Made { jobs: 4, closed: true });
        assert_eq!(bench.unsigned(101).await, "4/4/0");

        // A PC that could not run it at all is no PC that nobody signed for, and one that is gone is not missed.
        let some = RuleDefinition { target: PolicyTarget::Site(id(&fixture_id(1, 2))), ..nightly() };
        let rule = saved(bench.try_save(&rule.id, &some, false, MONDAY + 27 * HOUR).await);
        let only = RuleStatements::Devices(vec![(more(1), "more-1".to_owned(), "{\"for\":\"more-1\"}".to_owned())]);
        let rule = saved(bench.sign(&rule, &signature(MONDAY + 2, MONDAY + 30 * DAY, only), MONDAY + 27 * HOUR).await);
        must(&mut bench.admin, "UPDATE app.devices SET os_family = 'linux' WHERE hostname = 'more-2'").await;
        must(&mut bench.admin, "UPDATE app.devices SET revoked_at = now() WHERE hostname = 'more-3'").await;
        let mut tx = bench.tx().await;
        assert_eq!(tx.rule_left_out(&rule).await.expect("a count"), 2);
        tx.rollback().await;
        bench.record(&rule.id, 103, MONDAY + 50 * HOUR).await;
        assert_eq!(bench.dispatch(103, 4_000, MONDAY + 50 * HOUR).await, Dispatched::Made { jobs: 1, closed: true });
        let counts = "SELECT concat_ws('/', devices_considered, jobs_made, skipped_ineligible, skipped_unsigned)
                      FROM app.rule_occurrences WHERE id = ";
        assert_eq!(text(&mut bench.admin, &format!("{counts} '{}'", new_id(103))).await, "3/1/1/1");

        // At its end the next run stops it, if the sweep has not.
        bench.record(&rule.id, 102, MONDAY + 30 * DAY + 2 * HOUR).await;
        let stopped = bench.dispatch(102, 3_000, MONDAY + 30 * DAY + 2 * HOUR).await;
        assert_eq!(stopped, Dispatched::Stopped(RuleStopReason::SignatureEnded));
        bench.end().await;
    });
}

/// MT-170, item 3; AL-45.
#[test]
fn mt_170_the_sweep_stops_a_rule_at_its_end_without_a_signature_and_without_its_signer() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        // The sweep reads the database's clock, so these ends lie long before or after any day the tests run.
        let far = MONDAY + 20 * 365 * DAY;
        let alert = |name: &str| definition(name, RuleTrigger::Alert(AlertKind::DiskSpace));
        let mut rules = Vec::new();
        for (n, name) in (1..).zip(["ended", "good", "unsigned", "signer gone"]) {
            rules.push(bench.create(n, &alert(name), MONDAY).await);
        }
        let [ended, good, unsigned, gone] = &rules[..] else { panic!("four rules") };
        saved(bench.sign(ended, &signature(MONDAY, MONDAY + DAY, everywhere()), MONDAY).await);
        saved(bench.sign(good, &signature(MONDAY, far, everywhere()), MONDAY).await);
        let other = NewRuleSignature { key_id: "fedcba9876543210".to_owned(), ..signature(MONDAY, far, everywhere()) };
        saved(bench.sign(gone, &other, MONDAY).await);
        let sweep = async |bench: &mut Bench| {
            must(&mut bench.admin, "UPDATE app.rules SET lease_until = NULL").await;
            let claimed = cross_tenant::due_rule_signatures(&bench.db, 500).await.expect("a sweep");
            assert!(claimed.iter().all(|pair| pair.tenant == bench.tenant));
            let mut ids: Vec<Id> = claimed.into_iter().map(|pair| pair.id).collect();
            ids.sort();
            ids
        };
        // Nobody requires a signature: only the one that has ended is over. A list from before `0024` says nothing.
        assert_eq!(sweep(&mut bench).await, std::slice::from_ref(&ended.id));
        assert!(cross_tenant::due_rule_signatures(&bench.db, 500).await.expect("a sweep").is_empty(), "leased");
        bench.require(true).await;
        assert_eq!(sweep(&mut bench).await, [ended.id.clone(), unsigned.id.clone()]);
        bench.lists(KEY).await;
        assert_eq!(sweep(&mut bench).await, [ended.id.clone(), unsigned.id.clone(), gone.id.clone()]);
        // An archived tenant has nothing that runs, and nobody to tell.
        let tenant = bench.tenant.clone();
        must(&mut bench.admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant}'")).await;
        assert!(sweep(&mut bench).await.is_empty());
        must(&mut bench.admin, &format!("UPDATE app.tenants SET archived_at = NULL WHERE id = '{tenant}'")).await;

        // A worker whose clock is behind stops nothing early.
        assert_eq!(bench.stop_unsigned(&ended.id, MONDAY + DAY - 1).await, None);
        for (rule, reason) in [
            (ended, RuleStopReason::SignatureEnded),
            (unsigned, RuleStopReason::NotSigned),
            (gone, RuleStopReason::SignatureRefused),
        ] {
            assert_eq!(bench.stop_unsigned(&rule.id, MONDAY + DAY).await, Some(reason));
            let stopped = bench.rule(&rule.id).await;
            assert_eq!((stopped.enabled, stopped.stopped), (false, Some((reason, MONDAY + DAY))));
            assert_eq!(bench.stop_unsigned(&rule.id, MONDAY + DAY).await, None, "once");
        }
        assert_eq!(bench.stop_unsigned(&good.id, MONDAY + DAY).await, None);
        assert!(sweep(&mut bench).await.is_empty());
        let alerts = "SELECT detail ->> 'reason' FROM app.alerts WHERE kind = 'rule_stopped' ORDER BY 1";
        assert_eq!(texts(&mut bench.admin, alerts).await, ["not_signed", "signature_ended", "signature_refused"]);
        bench.end().await;
    });
}

/// MT-26: another tenant finds neither the rule nor its statements.
#[test]
fn mt_169_a_signature_is_its_tenants_own() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        let rule = bench.create(1, &nightly(), MONDAY).await;
        saved(bench.sign(&rule, &signature(MONDAY, MONDAY + DAY, everywhere()), MONDAY).await);
        let signed = bench.rule(&rule.id).await;
        let mut theirs = begin(&bench.db, &id(&fixture_id(2, 1))).await;
        assert!(theirs.rule(&rule.id).await.expect("read").is_none());
        assert_eq!(theirs.rule_left_out(&signed).await.expect("a count"), 0);
        assert!(theirs.rule_target_devices(&rule.id, 10).await.expect("devices").is_empty());
        theirs.rollback().await;
        bench.end().await;
    });
}
