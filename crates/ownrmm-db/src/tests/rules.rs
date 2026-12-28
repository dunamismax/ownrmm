//! Rules and their occurrences (`P2.7a`, `P2.7b`): TM-15, TM-23, TM-50; PR-81, PR-139, PR-144; MT-89, MT-95, MT-97,
//! MT-146 to MT-156; AL-45.
//!
//! Every time a worker judges with is passed in. The sweeps alone read the database's clock, so the fixtures
//! lie in the past, where whatever is due is due on any day the tests run.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_proto::alert::{
    AlertActorKind, AlertEventKind, AlertKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorPhase,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::audit::{AuditActor, AuditEntry};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use sqlx::postgres::PgConnection;
use sqlx::{Connection, Row};

use super::{
    ADMIN, count, count_in_tenant, exec, fixture_id, id, in_tenant, must, new_id, sqlstate, text, texts, two_tenants,
    web,
};
use crate::authority;
use crate::platform::PlatformTx;
use crate::rules::{RuleEvent, RuleEventOutcome};
use crate::testing::{TestDatabase, run, waiting_for_a_lock};
use crate::{
    AlertEventWrite, AlertTransitionWrite, AuditRecord, Db, DeletedSite, DueScheduleOutcome, ErrorKind, Hold,
    LockedRuleRun, PolicyTarget, RuleDefinition, RuleRecord, RuleRefusal, RuleRunOutcome, RuleRunStep, RuleSchedule,
    RuleScript, RuleStopReason, RuleTrigger, SaveRuleOutcome, TenantScope, TenantTx, cross_tenant,
};

pub(super) const MINUTE: u64 = 60_000;
pub(super) const HOUR: u64 = 60 * MINUTE;
pub(super) const DAY: u64 = 24 * HOUR;

/// 2026-06-01T00:00:00Z, a Monday.
pub(super) const MONDAY: u64 = 1_780_272_000_000;

/// Two fixture tenants, with tenant 1 ready to run rules: its version approved and for Windows, its device a
/// Windows one.
pub(super) struct Bench {
    pub(super) database: TestDatabase,
    pub(super) admin: PgConnection,
    pub(super) db: Db,
    pub(super) tenant: Id,
    pub(super) device: Id,
}

impl Bench {
    pub(super) async fn new() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        must(
            &mut admin,
            &format!(
                "UPDATE app.tenant_script_versions
                     SET approved_for_technicians = true, approved_by = '{ADMIN}', approved_at = now(),
                         os_families = ARRAY['windows'];
                 UPDATE app.global_script_versions
                     SET approved_for_technicians = true, approved_by = '{ADMIN}', approved_at = now(),
                         os_families = ARRAY['linux'];
                 UPDATE app.devices SET os_family = 'windows';"
            ),
        )
        .await;
        // The fixture writes an entry past its chain's head. These tests read the chain that the rules write.
        must(&mut admin, "DELETE FROM app.audit_events").await;
        let db = database.connect(10).await;
        Some(Self { database, admin, db, tenant: id(&fixture_id(1, 1)), device: id(&fixture_id(1, 6)) })
    }

    pub(super) async fn end(self) {
        self.admin.close().await.expect("the superuser's connection closes");
        self.db.close().await;
        self.database.destroy().await;
    }

    pub(super) async fn tx(&self) -> TenantTx {
        begin(&self.db, &self.tenant).await
    }

    /// A transaction that may change rules, as `author`.
    pub(super) async fn change(&self, author: &Id) -> TenantTx {
        let mut tx = self.tx().await;
        let uuid = crate::convert::uuid(author).expect("a uuid");
        authority::lock_operator(&mut tx.tx, &mut tx.held, uuid).await.expect("the author's row").expect("an author");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("the tenant's row"), Some(false));
        tx
    }

    pub(super) async fn try_create(&self, n: u32, definition: &RuleDefinition, now_ms: u64) -> SaveRuleOutcome {
        let mut tx = self.change(&id(ADMIN)).await;
        let made = tx.create_rule(&new_id(n), definition, true, &id(ADMIN), now_ms).await.expect("a rule is judged");
        tx.commit().await.expect("commit");
        made
    }

    pub(super) async fn create(&self, n: u32, definition: &RuleDefinition, now_ms: u64) -> RuleRecord {
        saved(self.try_create(n, definition, now_ms).await)
    }

    pub(super) async fn save(&self, rule: &RuleRecord, enabled: bool, author: &Id, now_ms: u64) -> RuleRecord {
        let mut tx = self.change(author).await;
        let current = tx.rule(&rule.id).await.expect("read").expect("the rule");
        let done = tx
            .save_rule(&rule.id, current.revision, &rule.definition, enabled, author, now_ms)
            .await
            .expect("a rule is judged");
        tx.commit().await.expect("commit");
        saved(done)
    }

    pub(super) async fn rule(&self, rule: &Id) -> RuleRecord {
        self.tx().await.rule(rule).await.expect("read").expect("the rule")
    }

    /// Adds `more` devices of the fixture's site, Windows ones.
    pub(super) async fn devices(&mut self, more: u32) {
        must(
            &mut self.admin,
            &format!(
                "INSERT INTO app.devices
                         (id, tenant_id, site_id, enrollment_token_id, enrolled_at, hostname, os_family)
                     SELECT ('dddddddd-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, '{}', '{}', '{}', now(),
                            'more-' || n, 'windows'
                     FROM generate_series(1, {more}) AS n",
                self.tenant.as_str(),
                fixture_id(1, 2),
                fixture_id(1, 5),
            ),
        )
        .await;
    }

    pub(super) async fn record(&self, rule: &Id, occurrence: u32, now_ms: u64) -> DueScheduleOutcome {
        record(&self.db, &self.tenant, rule, &new_id(occurrence), now_ms).await
    }

    /// Records an occurrence of an enrollment or an alert.
    pub(super) async fn event(&self, rule: &Id, event: &RuleEvent, occurrence: u32, now_ms: u64) -> RuleEventOutcome {
        let mut tx = self.tx().await;
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant's row"), Some(false));
        let done = tx.record_rule_event(rule, event, &new_id(occurrence), now_ms).await.expect("recorded");
        tx.commit().await.expect("commit");
        done
    }

    pub(super) async fn dispatch(&self, occurrence: u32, first_job: u32, now_ms: u64) -> Dispatched {
        dispatch(&self.db, &self.tenant, &new_id(occurrence), first_job, now_ms).await
    }

    /// Opens an alert about tenant 1's device: an alert row and its `opened` event.
    pub(super) async fn alert(&mut self, n: u32, kind: AlertKind) -> RuleEvent {
        let (alert, event) = (new_id(n), new_id(n + 1));
        must(
            &mut self.admin,
            &format!(
                "INSERT INTO app.alerts
                         (id, tenant_id, site_id, device_id, kind, severity, dedup_key, title, opened_at,
                          last_seen_at, last_event_seq, last_event_id)
                     VALUES ('{alert}', '{tenant}', '{site}', '{device}', '{kind}', 'warning', '{kind}:{n}', 'x',
                             now(), now(), 1, '{event}');
                 INSERT INTO app.alert_events
                         (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
                     VALUES ('{event}', '{tenant}', '{alert}', 1, 'opened', 'open', 'warning', 'system', now());",
                alert = alert.as_str(),
                event = event.as_str(),
                tenant = self.tenant.as_str(),
                site = fixture_id(1, 2),
                device = self.device.as_str(),
                kind = kind.as_str(),
            ),
        )
        .await;
        RuleEvent::Alert { kind, device: self.device.clone(), alert, event }
    }

    pub(super) async fn jobs_of(&mut self, rule: &Id) -> i64 {
        count(&mut self.admin, &format!("SELECT count(*) FROM app.jobs WHERE rule_id = '{}'", rule.as_str())).await
    }

    async fn occurrences_of(&mut self, rule: &Id) -> i64 {
        count(
            &mut self.admin,
            &format!("SELECT count(*) FROM app.rule_occurrences WHERE rule_id = '{}'", rule.as_str()),
        )
        .await
    }

    pub(super) async fn status(&mut self, occurrence: u32) -> String {
        text(
            &mut self.admin,
            &format!("SELECT status FROM app.rule_occurrences WHERE id = '{}'", new_id(occurrence).as_str()),
        )
        .await
    }

    /// `considered/made/cooling/ineligible` of an occurrence.
    pub(super) async fn counts(&mut self, occurrence: u32) -> String {
        text(
            &mut self.admin,
            &format!(
                "SELECT concat_ws('/', devices_considered, jobs_made, skipped_cooldown, skipped_ineligible)
                 FROM app.rule_occurrences WHERE id = '{}'",
                new_id(occurrence).as_str()
            ),
        )
        .await
    }
}

pub(super) fn saved(outcome: SaveRuleOutcome) -> RuleRecord {
    match outcome {
        SaveRuleOutcome::Saved(rule, _) => *rule,
        other => panic!("the rule was not saved: {other:?}"),
    }
}

pub(super) async fn begin(db: &Db, tenant: &Id) -> TenantTx {
    let claimed = cross_tenant::Claimed { tenant: tenant.clone(), id: tenant.clone() };
    TenantScope::for_claimed(&claimed).expect("a scope").begin(db).await.expect("a transaction")
}

async fn record(db: &Db, tenant: &Id, rule: &Id, occurrence: &Id, now_ms: u64) -> DueScheduleOutcome {
    let mut tx = begin(db, tenant).await;
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant's row"), Some(false));
    let done = tx.record_due_schedule(rule, occurrence, now_ms).await.expect("a due schedule is handled");
    tx.commit().await.expect("commit");
    done
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Dispatched {
    Made { jobs: usize, closed: bool },
    Stopped(RuleStopReason),
    Nothing,
    Archived,
    Cancelled,
    Missed,
}

fn job_ids(first: u32, run: &LockedRuleRun) -> Vec<Id> {
    (first..).take(run.devices()).map(new_id).collect()
}

/// What `P2.7b`'s worker does with one claimed occurrence: one batch.
async fn dispatch(db: &Db, tenant: &Id, occurrence: &Id, first_job: u32, now_ms: u64) -> Dispatched {
    let mut tx = begin(db, tenant).await;
    let run = match tx.begin_rule_run(occurrence, now_ms).await.expect("a run begins") {
        RuleRunStep::Ready(run) => run,
        done => {
            tx.commit().await.expect("commit");
            return match done {
                RuleRunStep::Archived => Dispatched::Archived,
                RuleRunStep::Cancelled => Dispatched::Cancelled,
                RuleRunStep::Missed => Dispatched::Missed,
                _ => Dispatched::Nothing,
            };
        }
    };
    let outcome = match run.must_stop() {
        Some(reason) => RuleRunOutcome::MustStop { reason, device: None },
        None => tx.make_rule_jobs(&run, &job_ids(first_job, &run), now_ms).await.expect("a batch is made"),
    };
    let done = match outcome {
        RuleRunOutcome::Made { jobs, closed } => Dispatched::Made { jobs: jobs.len(), closed },
        RuleRunOutcome::MustStop { reason, device } => {
            tx.stop_rule(&run, reason, device.as_ref(), now_ms).await.expect("the rule stops");
            Dispatched::Stopped(reason)
        }
    };
    tx.commit().await.expect("commit");
    done
}

pub(super) fn schedule(weekdays: u8, local_minute: u16, time_zone: &str) -> RuleTrigger {
    RuleTrigger::Schedule(RuleSchedule { weekdays, local_minute, time_zone: time_zone.to_owned() })
}

pub(super) fn definition(name: &str, trigger: RuleTrigger) -> RuleDefinition {
    RuleDefinition {
        name: name.to_owned(),
        script: RuleScript::Tenant(id(&fixture_id(1, 0x0a))),
        parameters: BTreeMap::new(),
        trigger,
        target: PolicyTarget::Tenant,
        cooldown_s: 3_600,
        cutoff_runs: 5,
        late_limit_s: 3_600,
        job_life_s: 86_400,
    }
}

/// Every day at 02:00 UTC.
pub(super) fn nightly() -> RuleDefinition {
    definition("every night", schedule(127, 120, "UTC"))
}

pub(super) async fn until_waiting(db: &Db, wanted: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await < wanted {
        assert!(began.elapsed() < Duration::from_secs(15), "{wanted} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[test]
fn mt_147_concurrent_workers_record_one_occurrence_for_a_slot() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let rule = bench.create(1, &nightly(), MONDAY).await;
        assert_eq!(rule.next_due_ms, Some(MONDAY + 2 * HOUR));

        // Eight sweeps at once: SKIP LOCKED and the lease give the rule to one of them.
        let mut sweeps = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let db = bench.db.clone();
            sweeps.spawn(async move { cross_tenant::due_schedules(&db, 500).await.expect("a sweep") });
        }
        let claimed: Vec<_> = sweeps.join_all().await.into_iter().flatten().collect();
        assert_eq!(claimed.len(), 1, "one sweep claims the schedule");
        assert_eq!((&claimed[0].tenant, &claimed[0].id), (&bench.tenant, &rule.id));

        // Eight workers that all hold the same pair, as when a lease ran out.
        let now = MONDAY + 2 * HOUR + 7;
        let mut workers = tokio::task::JoinSet::new();
        for n in 0..8 {
            let (db, tenant, rule) = (bench.db.clone(), bench.tenant.clone(), rule.id.clone());
            workers.spawn(async move { record(&db, &tenant, &rule, &new_id(100 + n), now).await });
        }
        let outcomes = workers.join_all().await;
        let recorded =
            DueScheduleOutcome::Recorded { scheduled_ms: MONDAY + 2 * HOUR, first_missed_ms: None, missed: false };
        assert_eq!(outcomes.iter().filter(|outcome| **outcome == recorded).count(), 1, "{outcomes:?}");
        assert_eq!(outcomes.iter().filter(|outcome| **outcome == DueScheduleOutcome::NotDue).count(), 7);
        assert_eq!(bench.occurrences_of(&rule.id).await, 1);
        assert_eq!(bench.rule(&rule.id).await.next_due_ms, Some(MONDAY + DAY + 2 * HOUR));

        // The database holds it too: the slot is due again by force, and finds its occurrence.
        must(&mut bench.admin, &format!(
            "UPDATE app.rules SET next_due_at = 'epoch'::timestamptz + {} * interval '1 millisecond' WHERE id = '{}'",
            MONDAY + 2 * HOUR, rule.id.as_str()
        )).await;
        assert_eq!(bench.record(&rule.id, 200, now).await, DueScheduleOutcome::AlreadyRecorded);
        assert_eq!(bench.occurrences_of(&rule.id).await, 1);
        bench.end().await;
    });
}

#[test]
fn mt_148_concurrent_workers_and_a_restart_make_one_job_for_each_occurrence_and_device() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.devices(149).await;
        let rule = bench.create(1, &nightly(), MONDAY).await;
        let now = MONDAY + 2 * HOUR;
        bench.record(&rule.id, 100, now).await;

        // A worker that dies before its commit leaves nothing but its lease.
        let claimed = cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep");
        assert_eq!(claimed.iter().map(|pair| &pair.id).collect::<Vec<_>>(), [&new_id(100)]);
        {
            let mut tx = bench.tx().await;
            let RuleRunStep::Ready(run) = tx.begin_rule_run(&new_id(100), now).await.expect("a run") else {
                panic!("the run is ready")
            };
            let made = tx.make_rule_jobs(&run, &job_ids(1_000, &run), now).await.expect("a batch");
            assert!(matches!(made, RuleRunOutcome::Made { ref jobs, closed: false } if jobs.len() == 100));
            tx.rollback().await;
        }
        assert_eq!(bench.jobs_of(&rule.id).await, 0);
        assert_eq!(cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep"), [], "still leased");
        must(
            &mut bench.admin,
            "UPDATE app.rule_occurrences SET lease_until = now() - interval '1 second'
                                WHERE status = 'pending'",
        )
        .await;
        assert_eq!(cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep").len(), 1);

        // Then eight workers at once, each with identifiers of its own, until nobody finds anything.
        let mut workers = tokio::task::JoinSet::new();
        for n in 0..8u32 {
            let (db, tenant) = (bench.db.clone(), bench.tenant.clone());
            workers.spawn(async move {
                let mut made = 0;
                for turn in 0..4 {
                    if let Dispatched::Made { jobs, .. } =
                        dispatch(&db, &tenant, &new_id(100), 10_000 * (n + 1) + 1_000 * turn, now).await
                    {
                        made += jobs;
                    }
                }
                made
            });
        }
        assert_eq!(workers.join_all().await.into_iter().sum::<usize>(), 150);
        assert_eq!(bench.jobs_of(&rule.id).await, 150);
        let twice = "SELECT count(*) FROM (SELECT 1 FROM app.jobs WHERE rule_occurrence_id IS NOT NULL
                     GROUP BY tenant_id, rule_occurrence_id, device_id HAVING count(*) > 1) AS twice";
        assert_eq!(count(&mut bench.admin, twice).await, 0);
        assert_eq!(bench.status(100).await, "dispatched");
        assert_eq!(bench.counts(100).await, "150/150/0/0");

        // A restart after the commit: the occurrence is closed, and no sweep returns it.
        assert_eq!(bench.dispatch(100, 90_000, now).await, Dispatched::Nothing);
        assert_eq!(cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep"), []);

        // Whatever a worker did, the database refuses the second job.
        let again = exec(
            &mut bench.admin,
            &format!(
                "INSERT INTO app.jobs
                         (id, tenant_id, device_id, tenant_script_version_id, author_operator_id, interpreter, body,
                          body_sha256, timeout_s, output_cap_bytes, created_at, expires_at, rule_id,
                          rule_occurrence_id)
                     SELECT gen_random_uuid(), tenant_id, device_id, tenant_script_version_id, author_operator_id,
                            interpreter, body, body_sha256, timeout_s, output_cap_bytes, created_at, expires_at,
                            rule_id, rule_occurrence_id
                     FROM app.jobs WHERE rule_id = '{}' LIMIT 1",
                rule.id.as_str()
            ),
        )
        .await
        .expect_err("a second job");
        assert_eq!(sqlstate(&again), "23505");
        bench.end().await;
    });
}

#[test]
fn mt_146_another_tenants_rules_are_out_of_reach_of_the_web_role() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        let rule = bench.create(1, &nightly(), MONDAY).await;
        let now = MONDAY + 2 * HOUR;
        bench.record(&rule.id, 100, now).await;
        let other = id(&fixture_id(2, 1));
        let mut web = web(&bench.database).await;
        let two = Some(other.as_str());

        // Row-level security: nothing of tenant 1 is seen or changed from tenant 2, nor without a tenant.
        for (table, row) in [("rules", rule.id.clone()), ("rule_occurrences", new_id(100))] {
            let row = row.as_str();
            for from in [two, None] {
                let seen = format!("SELECT count(*) FROM app.{table} WHERE id = '{row}'");
                assert_eq!(count_in_tenant(&mut web, from, &seen).await, 0, "{table}");
                let change = format!("UPDATE app.{table} SET lease_until = NULL WHERE id = '{row}'");
                assert_eq!(in_tenant(&mut web, from, &change).await.expect("an update"), 0, "{table}");
            }
            let delete = format!("DELETE FROM app.{table} WHERE id = '{row}'");
            let refused = in_tenant(&mut web, Some(bench.tenant.as_str()), &delete).await.expect_err("no DELETE");
            assert_eq!(sqlstate(&refused), "42501", "{table}");
        }

        // The keys: tenant 2 cannot make an occurrence or a job of tenant 1's rule.
        let occurrence = format!(
            "INSERT INTO app.rule_occurrences
                     (id, tenant_id, rule_id, rule_revision, trigger, scheduled_for, superseded_at, created_at,
                      waiting_since, deadline_at)
                 VALUES (gen_random_uuid(), '{}', '{}', 1, 'schedule', now(), now() + interval '1 day', now(), now(),
                         now() + interval '1 hour')",
            other.as_str(),
            rule.id.as_str()
        );
        assert_eq!(sqlstate(&in_tenant(&mut web, two, &occurrence).await.expect_err("a foreign rule")), "23503");
        assert_eq!(
            sqlstate(&in_tenant(&mut web, Some(bench.tenant.as_str()), &occurrence).await.expect_err("a foreign row")),
            "42501"
        );
        let job = format!(
            "UPDATE app.jobs SET rule_id = '{}', rule_occurrence_id = '{}' WHERE tenant_id = '{}'",
            rule.id.as_str(),
            new_id(100).as_str(),
            other.as_str()
        );
        assert_eq!(sqlstate(&in_tenant(&mut web, two, &job).await.expect_err("a foreign rule")), "23503");
        // Within one tenant, a job cannot name an occurrence of another of its rules.
        let mixed = format!(
            "UPDATE app.jobs SET rule_id = '{}', rule_occurrence_id = '{}' WHERE id = '{}'",
            fixture_id(1, 0x26),
            new_id(100).as_str(),
            fixture_id(1, 0x0b)
        );
        let refused = in_tenant(&mut web, Some(bench.tenant.as_str()), &mixed).await.expect_err("another rule's");
        assert_eq!(sqlstate(&refused), "23503");

        // The typed calls: from tenant 2 neither the rule nor its occurrence exists.
        assert_eq!(record(&bench.db, &other, &rule.id, &new_id(101), now + DAY).await, DueScheduleOutcome::NotDue);
        assert_eq!(dispatch(&bench.db, &other, &new_id(100), 1_000, now).await, Dispatched::Nothing);
        let mut tx = begin(&bench.db, &other).await;
        assert_eq!(tx.rule(&rule.id).await.expect("read"), None);
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant's row"), Some(false));
        assert_eq!(tx.disable_rule(&rule.id, now).await.expect("read"), None);
        assert_eq!(tx.delete_rule(&rule.id, now).await.expect("read"), None);
        tx.rollback().await;

        // A rule of tenant 1 names nothing of tenant 2.
        let foreign = |edit: fn(&mut RuleDefinition)| {
            let mut wrong = nightly();
            wrong.name = "foreign".to_owned();
            edit(&mut wrong);
            wrong
        };
        for (wrong, refusal) in [
            (foreign(|d| d.script = RuleScript::Tenant(id(&fixture_id(2, 0x0a)))), RuleRefusal::VersionNotFound),
            (foreign(|d| d.target = PolicyTarget::Site(id(&fixture_id(2, 2)))), RuleRefusal::Target),
            (foreign(|d| d.target = PolicyTarget::Tag(id(&fixture_id(2, 3)))), RuleRefusal::Target),
            (foreign(|d| d.target = PolicyTarget::Device(id(&fixture_id(2, 6)))), RuleRefusal::Target),
        ] {
            assert_eq!(bench.try_create(2, &wrong, MONDAY).await, SaveRuleOutcome::Refused(refusal));
        }
        web.close().await.expect("close");
        bench.end().await;
    });
}

#[test]
fn mt_147_missed_times_are_one_occurrence_and_late_ones_make_no_job() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let first = MONDAY + 2 * HOUR;

        // Three slots passed while no worker ran; the last of them half an hour ago.
        let rule = bench.create(1, &nightly(), MONDAY).await;
        let now = first + 3 * DAY + 30 * MINUTE;
        assert_eq!(
            bench.record(&rule.id, 100, now).await,
            DueScheduleOutcome::Recorded { scheduled_ms: first + 3 * DAY, first_missed_ms: Some(first), missed: false }
        );
        assert_eq!(bench.rule(&rule.id).await.next_due_ms, Some(first + 4 * DAY));
        assert_eq!(bench.dispatch(100, 1_000, now).await, Dispatched::Made { jobs: 1, closed: true });
        assert_eq!((bench.occurrences_of(&rule.id).await, bench.jobs_of(&rule.id).await), (1, 1));

        // Exactly at the limit it is too late, and a millisecond before it is not.
        let mut late = nightly();
        for (n, by, missed) in [(2, HOUR - 1, false), (3, HOUR, true), (4, 7 * HOUR, true)] {
            late.name = format!("late {n}");
            let rule = bench.create(n, &late, MONDAY).await;
            assert_eq!(
                bench.record(&rule.id, 100 + n, first + by).await,
                DueScheduleOutcome::Recorded { scheduled_ms: first, first_missed_ms: None, missed }
            );
            assert_eq!(bench.status(100 + n).await, if missed { "missed" } else { "pending" });
            assert_eq!(bench.rule(&rule.id).await.next_due_ms, Some(first + DAY));
        }
        assert_eq!(bench.dispatch(103, 2_000, first + HOUR).await, Dispatched::Nothing);

        // One recorded in time whose worker comes too late.
        assert_eq!(bench.dispatch(102, 2_000, first + HOUR).await, Dispatched::Missed);
        assert_eq!(bench.status(102).await, "missed");
        assert_eq!(
            count(&mut bench.admin, "SELECT count(*) FROM app.jobs WHERE rule_occurrence_id IS NOT NULL").await,
            3
        );
        bench.end().await;
    });
}

#[test]
fn pr_81_a_schedules_jobs_and_its_lateness_end_at_the_next_slot() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let first = MONDAY + 2 * HOUR;
        let expiry = |n: u32| {
            format!(
                "SELECT (extract(epoch FROM expires_at) * 1000)::bigint FROM app.jobs WHERE id = '{}'",
                new_id(n).as_str()
            )
        };
        let mut long = nightly();
        long.job_life_s = 30 * 86_400;
        long.late_limit_s = 86_400;
        let rule = bench.create(1, &long, MONDAY).await;
        bench.record(&rule.id, 100, first + 5).await;
        assert_eq!(bench.dispatch(100, 1_000, first + 5).await, Dispatched::Made { jobs: 1, closed: true });
        assert_eq!(count(&mut bench.admin, &expiry(1_000)).await, i64::try_from(first + DAY).expect("ms"));

        let mut short = nightly();
        short.name = "short".to_owned();
        short.job_life_s = 600;
        let rule = bench.create(2, &short, MONDAY).await;
        bench.record(&rule.id, 101, first + 5).await;
        assert_eq!(bench.dispatch(101, 1_001, first + 5).await, Dispatched::Made { jobs: 1, closed: true });
        assert_eq!(count(&mut bench.admin, &expiry(1_001)).await, i64::try_from(first + 5 + 600_000).expect("ms"));

        // The spring day has 23 hours: a limit of 24 ends with the slot after it. 02:30 on 2026-03-07 in New
        // York is 07:30 UTC, and the next is 07:30 UTC on the 8th by the gap; on 11-01 the day has 25.
        long.name = "spring".to_owned();
        long.trigger = schedule(127, 60, "America/New_York");
        let before = 1_772_949_600_000; // 2026-03-08T06:00:00Z, 01:00 there; the next 01:00 is 05:00Z on the 9th.
        let rule = bench.create(3, &long, before - HOUR).await;
        assert_eq!(rule.next_due_ms, Some(before));
        bench.record(&rule.id, 102, before).await;
        let deadline = format!(
            "SELECT (extract(epoch FROM deadline_at) * 1000)::bigint FROM app.rule_occurrences WHERE id = '{}'",
            new_id(102).as_str()
        );
        assert_eq!(count(&mut bench.admin, &deadline).await, i64::try_from(before + 23 * HOUR).expect("ms"));
        bench.end().await;
    });
}

/// Walks a worker through `hours` hours in steps of ten minutes, and returns the instants of its occurrences.
async fn walk(bench: &mut Bench, n: u32, zone: &str, local_minute: u16, from: u64, hours: u64) -> Vec<i64> {
    let mut rule = definition(&format!("walk {n}"), schedule(127, local_minute, zone));
    rule.cooldown_s = 0;
    let rule = bench.create(n, &rule, from).await;
    for step in 0..=hours * 6 {
        bench.record(&rule.id, 10_000 * n + u32::try_from(step).expect("few"), from + step * 10 * MINUTE).await;
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT (extract(epoch FROM scheduled_for) * 1000)::bigint FROM app.rule_occurrences
         WHERE rule_id = '{}' ORDER BY scheduled_for",
        rule.id.as_str()
    )))
    .fetch_all(&mut bench.admin)
    .await
    .expect("the occurrences")
    .iter()
    .map(|row| row.get::<i64, _>(0))
    .collect()
}

#[test]
fn mt_147_a_daylight_saving_fold_and_gap_run_a_schedule_once() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        // (zone, local minute, start of the walk, the one slot of that day). The walk is 26 hours from local
        // midnight or shortly before it, and may meet the next day's slot.
        let cases = [
            // The fold: 01:30 comes twice, at 05:30Z and at 06:30Z. It runs at the second and only there.
            ("America/New_York", 90, 1_793_505_600_000_u64, 1_793_514_600_000_i64),
            // 2026-10-25, 01:30 at 00:30Z and at 01:30Z.
            ("Europe/London", 90, 1_792_882_800_000, 1_792_891_800_000),
            // The gap: 02:30 does not exist. It runs at 07:30Z, which is 03:30 there.
            ("America/New_York", 150, 1_772_946_000_000, 1_772_955_000_000),
            // 2026-03-29, 01:30 does not exist: 01:30Z, which is 02:30 there.
            ("Europe/London", 90, 1_774_742_400_000, 1_774_747_800_000),
        ];
        for (n, (zone, minute, from, slot)) in (1..).zip(cases) {
            let slots = walk(&mut bench, n, zone, minute, from, 20).await;
            assert_eq!(slots, [slot], "{zone} at minute {minute}");
        }
        bench.end().await;
    });
}

#[test]
fn mt_147_weekdays_are_counted_in_the_schedules_own_time_zone() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        // Monday 00:30 in Auckland is still Sunday, 12:30, in UTC.
        let rule = bench.create(1, &definition("auckland", schedule(1, 30, "Pacific/Auckland")), MONDAY).await;
        assert_eq!(rule.next_due_ms, Some(MONDAY + 6 * DAY + 12 * HOUR + 30 * MINUTE));
        // At the very instant of a slot, the next one is a week away.
        let rule = bench.create(2, &definition("weekly", schedule(1, 0, "UTC")), MONDAY).await;
        assert_eq!(rule.next_due_ms, Some(MONDAY + 7 * DAY));
        bench.end().await;
    });
}

#[test]
fn mt_147_a_time_zone_is_a_known_name_and_one_that_vanishes_stops_the_rule() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        // `CET` is also an abbreviation, which PostgreSQL reads as a fixed offset: an hour late all summer.
        for zone in [
            "CET",
            "EST",
            "UTC+5",
            "+05:00",
            "utc",
            "europe/paris",
            "posix/Europe/Paris",
            "right/UTC",
            "Factory",
            "",
            "No/Where",
        ] {
            let refused = bench.try_create(1, &definition("zone", schedule(127, 60, zone)), MONDAY).await;
            assert_eq!(refused, SaveRuleOutcome::Refused(RuleRefusal::Schedule), "{zone}");
        }
        let rule = bench.create(1, &definition("paris", schedule(127, 120, "Europe/Paris")), MONDAY).await;
        assert_eq!(rule.next_due_ms, Some(MONDAY + DAY), "02:00 of summer time is midnight");

        must(
            &mut bench.admin,
            &format!("UPDATE app.rules SET time_zone = 'No/Where' WHERE id = '{}'", rule.id.as_str()),
        )
        .await;
        assert_eq!(
            bench.record(&rule.id, 100, MONDAY + DAY).await,
            DueScheduleOutcome::Stopped(RuleStopReason::TimeZoneUnknown)
        );
        let stopped = bench.rule(&rule.id).await;
        assert_eq!(stopped.stopped, Some((RuleStopReason::TimeZoneUnknown, MONDAY + DAY)));
        assert_eq!((stopped.enabled, stopped.next_due_ms, stopped.revision), (false, None, 2));
        assert_eq!(cross_tenant::due_schedules(&bench.db, 500).await.expect("a sweep"), []);
        bench.end().await;
    });
}

#[test]
fn mt_147_a_due_time_from_a_clock_that_ran_ahead_is_found_and_corrected() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        // Saved while the clock said 2036.
        let rule = bench.create(1, &nightly(), MONDAY + 3_650 * DAY).await;
        let ahead = rule.next_due_ms.expect("due");
        let claimed = cross_tenant::due_schedules(&bench.db, 500).await.expect("a sweep");
        assert_eq!(claimed.len(), 1, "a due time beyond nine days is claimed");
        assert_eq!(bench.record(&rule.id, 100, MONDAY).await, DueScheduleOutcome::NotDue);
        let due = bench.rule(&rule.id).await.next_due_ms;
        assert_eq!(due, Some(MONDAY + 2 * HOUR), "it was {ahead}");
        assert_eq!(bench.occurrences_of(&rule.id).await, 0);
        // The lease is short and not gone, by the database's clock: a worker whose own is far behind would
        // otherwise claim the same schedule again at once, for as long as it is behind (MT-147, MT-154).
        let lease = "SELECT count(*) FROM app.rules
                     WHERE enabled AND lease_until BETWEEN now() + interval '5 seconds' AND now() + interval '10 seconds'";
        assert_eq!(count(&mut bench.admin, lease).await, 1);

        // One that is due within nine days, but not yet, is left alone.
        must(&mut bench.admin, "UPDATE app.rules SET next_due_at = now() + interval '8 days' WHERE enabled").await;
        assert_eq!(cross_tenant::due_schedules(&bench.db, 500).await.expect("a sweep"), []);
        bench.end().await;
    });
}

#[test]
fn mt_150_the_cooldown_spares_a_device_until_exactly_its_end() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let mut remedy = definition("free space", RuleTrigger::Alert(AlertKind::DiskSpace));
        remedy.cooldown_s = 600;
        let rule = bench.create(1, &remedy, MONDAY).await;
        for (n, (at, jobs)) in (0..).zip([
            (MONDAY, 1),
            (MONDAY + 1, 0),
            (MONDAY + 600_000 - 1, 0),
            (MONDAY + 600_000, 1),
            // The clock went back: a job from the future is a recent one.
            (MONDAY + 300_000, 0),
        ]) {
            let event = bench.alert(5_000 + 2 * n, AlertKind::DiskSpace).await;
            assert_eq!(bench.event(&rule.id, &event, 100 + n, at).await, RuleEventOutcome::Recorded);
            assert_eq!(
                bench.dispatch(100 + n, 1_000 + n, at).await,
                Dispatched::Made { jobs, closed: true },
                "at {at}"
            );
            assert_eq!(bench.counts(100 + n).await, format!("1/{jobs}/{}/0", 1 - jobs));
        }
        // Saving the rule again does not end a cooldown.
        bench.save(&rule, true, &id(ADMIN), MONDAY + 700_000).await;
        let event = bench.alert(5_100, AlertKind::DiskSpace).await;
        bench.event(&rule.id, &event, 200, MONDAY + 700_000).await;
        assert_eq!(bench.dispatch(200, 1_100, MONDAY + 700_000).await, Dispatched::Made { jobs: 0, closed: true });
        bench.end().await;
    });
}

#[test]
fn mt_150_the_cutoff_stops_a_loop_and_a_save_starts_it_again() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.devices(1).await;
        let mut remedy = definition("restart", RuleTrigger::Alert(AlertKind::ServiceState));
        remedy.cooldown_s = 300;
        remedy.cutoff_runs = 3;
        let rule = bench.create(1, &remedy, MONDAY).await;

        // Set off every ten minutes, for ever: it runs three times and the fourth stops it.
        let mut outcomes = Vec::new();
        for n in 0..6u32 {
            let at = MONDAY + u64::from(n) * 10 * MINUTE;
            let event = bench.alert(5_000 + 2 * n, AlertKind::ServiceState).await;
            if bench.event(&rule.id, &event, 100 + n, at).await == RuleEventOutcome::NotSetOff {
                break;
            }
            outcomes.push(bench.dispatch(100 + n, 1_000 + n, at).await);
        }
        let one = Dispatched::Made { jobs: 1, closed: true };
        assert_eq!(outcomes, [one.clone(), one.clone(), one.clone(), Dispatched::Stopped(RuleStopReason::LoopCutoff)]);
        assert_eq!(bench.jobs_of(&rule.id).await, 3);
        assert_eq!(bench.status(103).await, "stopped");
        let stopped = bench.rule(&rule.id).await;
        assert!(!stopped.enabled);
        assert_eq!(stopped.stopped, Some((RuleStopReason::LoopCutoff, MONDAY + 30 * MINUTE)));

        // A person saves it: the count starts again, although the three jobs are from the same day.
        let saved = bench.save(&rule, true, &id(ADMIN), MONDAY + HOUR).await;
        assert_eq!((saved.enabled, saved.stopped, saved.revision), (true, None, 3));
        let at = MONDAY + HOUR;
        let event = bench.alert(5_200, AlertKind::ServiceState).await;
        bench.event(&rule.id, &event, 200, at).await;
        assert_eq!(bench.dispatch(200, 1_200, at).await, one);

        // Runs that are 24 hours old no longer count. Two more bring it to three; the first is then a day old.
        for (n, at) in [(201, at + HOUR), (202, at + 2 * HOUR), (203, at + DAY)] {
            let event = bench.alert(5_000 + 2 * n, AlertKind::ServiceState).await;
            bench.event(&rule.id, &event, n, at).await;
            assert_eq!(bench.dispatch(n, 1_000 + n, at).await, one, "occurrence {n}");
        }
        // A millisecond before the second is a day old, there are three.
        let at = at + DAY + HOUR - 1;
        let event = bench.alert(5_300, AlertKind::ServiceState).await;
        bench.event(&rule.id, &event, 204, at).await;
        assert_eq!(bench.dispatch(204, 1_300, at).await, Dispatched::Stopped(RuleStopReason::LoopCutoff));
        bench.end().await;
    });
}

#[test]
fn mt_150_a_schedule_that_loops_on_one_device_stops_for_all_and_makes_no_job_in_that_batch() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.devices(1).await;
        let mut often = nightly();
        often.cooldown_s = 0;
        often.cutoff_runs = 2;
        let rule = bench.create(1, &often, MONDAY).await;
        let slot = MONDAY + 2 * HOUR;
        bench.record(&rule.id, 100, slot).await;
        assert_eq!(bench.dispatch(100, 1_000, slot).await, Dispatched::Made { jobs: 2, closed: true });
        // One device has another run of this rule within the day, from before the clock was put right.
        bench.record(&rule.id, 101, slot + DAY).await;
        assert_eq!(bench.dispatch(101, 1_010, slot + DAY - HOUR).await, Dispatched::Made { jobs: 2, closed: true });
        must(&mut bench.admin, &format!("DELETE FROM app.jobs WHERE id = '{}'", new_id(1_011).as_str())).await;
        must(&mut bench.admin, &format!(
            "UPDATE app.rules SET next_due_at = 'epoch'::timestamptz + {} * interval '1 millisecond' WHERE id = '{}'",
            slot + DAY + HOUR, rule.id.as_str()
        )).await;
        bench.record(&rule.id, 102, slot + DAY + HOUR).await;
        assert_eq!(
            bench.dispatch(102, 1_020, slot + DAY - HOUR + 1).await,
            Dispatched::Stopped(RuleStopReason::LoopCutoff)
        );
        assert_eq!(bench.jobs_of(&rule.id).await, 3, "not even the device that had one run got another");
        bench.end().await;
    });
}

#[test]
fn mt_151_q_39_a_rule_with_a_secret_parameter_is_refused_by_the_save_and_by_the_jobs_row() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let secret = r#"[{"name":"TOKEN","type":"string","required":false,"secret":true},
                         {"name":"MODE","type":"string","required":true,"secret":false}]"#;
        must(&mut bench.admin, &format!("UPDATE app.tenant_script_versions SET parameters = '{secret}'")).await;
        let mut rule = nightly();
        for given in [vec![("MODE", "fast")], vec![("MODE", "fast"), ("TOKEN", "hunter2")], vec![]] {
            rule.parameters = given.into_iter().map(|(name, value)| (name.to_owned(), value.to_owned())).collect();
            assert_eq!(
                bench.try_create(1, &rule, MONDAY).await,
                SaveRuleOutcome::Refused(RuleRefusal::SecretParameter)
            );
        }
        assert!(!format!("{rule:?}{:?}", nightly()).contains("hunter2"));

        // An edit is judged as the creation is.
        must(&mut bench.admin, "UPDATE app.tenant_script_versions SET parameters = '[]'").await;
        rule.parameters.clear();
        let made = bench.create(1, &rule, MONDAY).await;
        must(&mut bench.admin, &format!("UPDATE app.tenant_script_versions SET parameters = '{secret}'")).await;
        let mut tx = bench.change(&id(ADMIN)).await;
        let edited = tx.save_rule(&made.id, 1, &rule, true, &id(ADMIN), MONDAY).await.expect("judged");
        assert_eq!(edited, SaveRuleOutcome::Refused(RuleRefusal::SecretParameter));
        tx.rollback().await;

        // The second barrier: a rule's job has no secret name and no sealed value, whoever writes it.
        let job = fixture_id(1, 0x0b);
        for change in ["secret_env = ARRAY['TOKEN']", "secret_env_sealed = '\\x00', secret_env = ARRAY['TOKEN']"] {
            let refused = exec(&mut bench.admin, &format!("UPDATE app.jobs SET {change} WHERE id = '{job}'"))
                .await
                .expect_err("a secret on a rule's job");
            assert_eq!(sqlstate(&refused), "23514", "{change}");
        }
        bench.end().await;
    });
}

#[test]
fn mt_151_saving_checks_the_version_the_parameters_the_target_and_the_limits() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let limit = SaveRuleOutcome::Refused(RuleRefusal::Limit);
        let alert = || definition("alert", RuleTrigger::Alert(AlertKind::DiskSpace));
        type Edit = fn(&mut RuleDefinition);
        let edits: [(RuleDefinition, Edit, SaveRuleOutcome); 16] = [
            (nightly(), |d| d.cooldown_s = 43_201, limit.clone()),
            (alert(), |d| d.cooldown_s = 299, limit.clone()),
            (alert(), |d| d.cooldown_s = 604_801, limit.clone()),
            (nightly(), |d| d.cutoff_runs = 1, limit.clone()),
            (nightly(), |d| d.cutoff_runs = 101, limit.clone()),
            (nightly(), |d| d.late_limit_s = 299, limit.clone()),
            (nightly(), |d| d.late_limit_s = 86_401, limit.clone()),
            (nightly(), |d| d.job_life_s = 59, limit.clone()),
            (nightly(), |d| d.job_life_s = 2_592_001, limit),
            (nightly(), |d| d.name = " x".to_owned(), SaveRuleOutcome::Refused(RuleRefusal::Name)),
            (nightly(), |d| d.name = "x".repeat(129), SaveRuleOutcome::Refused(RuleRefusal::Name)),
            (nightly(), |d| d.trigger = schedule(0, 0, "UTC"), SaveRuleOutcome::Refused(RuleRefusal::Schedule)),
            (nightly(), |d| d.trigger = schedule(1, 1_440, "UTC"), SaveRuleOutcome::Refused(RuleRefusal::Schedule)),
            // AL-17 and AL-42: neither names a device that a job could reach.
            (
                alert(),
                |d| d.trigger = RuleTrigger::Alert(AlertKind::DeviceOffline),
                SaveRuleOutcome::Refused(RuleRefusal::AlertKind),
            ),
            (
                alert(),
                |d| d.trigger = RuleTrigger::Alert(AlertKind::AgentRemoved),
                SaveRuleOutcome::Refused(RuleRefusal::AlertKind),
            ),
            (
                nightly(),
                |d| d.parameters = BTreeMap::from([("UNKNOWN".to_owned(), "1".to_owned())]),
                SaveRuleOutcome::Refused(RuleRefusal::Parameters),
            ),
        ];
        for (mut wrong, edit, answer) in edits {
            edit(&mut wrong);
            assert_eq!(bench.try_create(1, &wrong, MONDAY).await, answer, "{wrong:?}");
        }
        // An enrolling device has no tag, the default ring, and enrolls once.
        for target in [
            PolicyTarget::Ring(ownrmm_proto::api::DeviceRing::Canary),
            PolicyTarget::Tag(id(&fixture_id(1, 3))),
            PolicyTarget::Device(bench.device.clone()),
        ] {
            let mut wrong = definition("onboard", RuleTrigger::Enrollment);
            wrong.target = target;
            assert_eq!(bench.try_create(1, &wrong, MONDAY).await, SaveRuleOutcome::Refused(RuleRefusal::Target));
        }

        // The version: approval, archive, and one of the global library.
        must(&mut bench.admin, "UPDATE app.tenant_scripts SET archived_at = now()").await;
        assert_eq!(
            bench.try_create(1, &nightly(), MONDAY).await,
            SaveRuleOutcome::Refused(RuleRefusal::ScriptArchived)
        );
        must(
            &mut bench.admin,
            "UPDATE app.tenant_scripts SET archived_at = NULL;
             UPDATE app.tenant_script_versions
                 SET approved_for_technicians = false, approved_by = NULL, approved_at = NULL",
        )
        .await;
        assert_eq!(
            bench.try_create(1, &nightly(), MONDAY).await,
            SaveRuleOutcome::Refused(RuleRefusal::VersionNotApproved)
        );
        let mut global = nightly();
        global.script = RuleScript::Global(id("00000000-0000-4000-8000-0000000000a4"));
        let made = bench.create(1, &global, MONDAY).await;
        assert_eq!(made.definition, global, "what is read is what was saved");

        // Its device is no Linux machine: considered, and no job.
        bench.record(&made.id, 100, MONDAY + 2 * HOUR).await;
        assert_eq!(bench.dispatch(100, 1_000, MONDAY + 2 * HOUR).await, Dispatched::Made { jobs: 0, closed: true });
        assert_eq!(bench.counts(100).await, "1/0/0/1");

        // A name is free again when its rule is deleted, and a stale revision changes nothing.
        assert_eq!(bench.try_create(2, &global, MONDAY).await, SaveRuleOutcome::DuplicateName);
        let mut tx = bench.change(&id(ADMIN)).await;
        let stale = tx.save_rule(&made.id, 7, &global, true, &id(ADMIN), MONDAY).await.expect("judged");
        assert_eq!(stale, SaveRuleOutcome::Changed);
        assert!(tx.delete_rule(&made.id, MONDAY).await.expect("deleted").is_some());
        let gone = tx.save_rule(&made.id, 2, &global, true, &id(ADMIN), MONDAY).await.expect("judged");
        assert_eq!(gone, SaveRuleOutcome::NotFound);
        assert_eq!(tx.rule(&made.id).await.expect("read"), None);
        tx.commit().await.expect("commit");
        bench.create(2, &global, MONDAY).await;

        // The limit counts the rules that are not deleted: three fixtures, this one, and 196 more.
        must(
            &mut bench.admin,
            &format!(
                "INSERT INTO app.rules
                         (id, tenant_id, name, tenant_script_version_id, trigger, level, cooldown_s, cutoff_runs,
                          late_limit_s, job_life_s, enabled, created_by, created_at, author_operator_id, updated_at)
                     SELECT gen_random_uuid(), '{}', 'many ' || n, '{}', 'enrollment', 'tenant', 0, 5, 3600, 3600,
                            false, '{ADMIN}', now(), '{ADMIN}', now()
                     FROM generate_series(1, 195) AS n",
                bench.tenant.as_str(),
                fixture_id(1, 0x0a),
            ),
        )
        .await;
        global.name = "the last".to_owned();
        bench.create(3, &global, MONDAY).await;
        global.name = "one too many".to_owned();
        assert_eq!(bench.try_create(4, &global, MONDAY).await, SaveRuleOutcome::LimitReached);
        bench.end().await;
    });
}

#[test]
fn mt_149_changing_a_rule_without_its_guards_is_refused_before_it_is_sent() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        let mut tx = bench.tx().await;
        tx.lock_tenant(Hold::Exclusive).await.expect("the tenant's row");
        let refused = tx.create_rule(&new_id(1), &nightly(), true, &id(ADMIN), MONDAY).await.expect_err("no author");
        assert_eq!(refused.kind(), ErrorKind::LockOrder);
        tx.rollback().await;
        // A run is begun with nothing held: its author's row comes before the tenant's.
        let rule = bench.create(1, &nightly(), MONDAY).await;
        bench.record(&rule.id, 100, MONDAY + 2 * HOUR).await;
        let mut tx = bench.tx().await;
        tx.lock_tenant(Hold::Shared).await.expect("the tenant's row");
        let refused = tx.begin_rule_run(&new_id(100), MONDAY + 2 * HOUR).await.expect_err("out of order");
        assert_eq!(refused.kind(), ErrorKind::LockOrder);
        tx.rollback().await;
        // A run belongs to the transaction that began it.
        let mut first = bench.tx().await;
        let RuleRunStep::Ready(run) = first.begin_rule_run(&new_id(100), MONDAY + 2 * HOUR).await.expect("a run")
        else {
            panic!("the run is ready")
        };
        first.rollback().await;
        let mut second = bench.tx().await;
        let refused = second.make_rule_jobs(&run, &[new_id(1_000)], MONDAY + 2 * HOUR).await.expect_err("not begun");
        assert_eq!(refused.kind(), ErrorKind::LockOrder);
        second.rollback().await;
        bench.end().await;
    });
}

#[test]
fn mt_89_a_run_stops_the_rule_when_its_authors_authority_or_the_approval_is_gone() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let tech = id(&fixture_id(1, 0x40));
        let foreign_tech = id(&fixture_id(2, 0x40));
        let version = fixture_id(1, 0x0a);
        let now = MONDAY + 2 * HOUR;
        let cases = [
            (
                &tech,
                format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{}'", tech.as_str()),
                format!("UPDATE app.operators SET disabled_at = NULL WHERE id = '{}'", tech.as_str()),
                RuleStopReason::AuthorDisabled,
            ),
            (
                &tech,
                format!(
                    "UPDATE app.operator_tenant_roles SET role = 'auditor' WHERE operator_id = '{}'",
                    tech.as_str()
                ),
                format!(
                    "UPDATE app.operator_tenant_roles SET role = 'technician' WHERE operator_id = '{}'",
                    tech.as_str()
                ),
                RuleStopReason::AuthorNotPermitted,
            ),
            // A role in another tenant is none in this one.
            (&foreign_tech, "SELECT 1".to_owned(), "SELECT 1".to_owned(), RuleStopReason::AuthorNotPermitted),
            (
                &tech,
                format!(
                    "UPDATE app.tenant_script_versions SET approved_for_technicians = false, approved_by = NULL,
                             approved_at = NULL WHERE id = '{version}'"
                ),
                format!(
                    "UPDATE app.tenant_script_versions SET approved_for_technicians = true, approved_by = '{ADMIN}',
                      approved_at = now() WHERE id = '{version}'"
                ),
                RuleStopReason::VersionNotApproved,
            ),
            (
                &tech,
                "UPDATE app.tenant_scripts SET archived_at = now()".to_owned(),
                "UPDATE app.tenant_scripts SET archived_at = NULL".to_owned(),
                RuleStopReason::ScriptArchived,
            ),
        ];
        for (n, (author, take, give, reason)) in (1..).zip(cases) {
            let mut wanted = nightly();
            wanted.name = format!("rule {n}");
            let rule = bench.create(n, &wanted, MONDAY).await;
            bench.save(&rule, true, author, MONDAY).await;
            bench.record(&rule.id, 100 + n, now).await;
            must(&mut bench.admin, &take).await;

            // The database layer makes no job then, whatever its caller says.
            let mut tx = bench.tx().await;
            let RuleRunStep::Ready(run) = tx.begin_rule_run(&new_id(100 + n), now).await.expect("a run") else {
                panic!("the run is ready")
            };
            assert_eq!(run.must_stop(), Some(reason));
            let refused = tx.make_rule_jobs(&run, &[new_id(1_000 + n)], now).await.expect_err("no authority");
            assert_eq!(refused.kind(), ErrorKind::Invalid);
            tx.rollback().await;

            assert_eq!(bench.dispatch(100 + n, 1_000 + n, now).await, Dispatched::Stopped(reason));
            let stopped = bench.rule(&rule.id).await;
            assert_eq!((stopped.enabled, stopped.stopped, stopped.next_due_ms), (false, Some((reason, now)), None));
            assert_eq!(bench.status(100 + n).await, "stopped");
            assert_eq!(bench.jobs_of(&rule.id).await, 0);
            must(&mut bench.admin, &give).await;
        }

        // While they hold, the job carries the author's name, and not the creator's.
        let mut wanted = nightly();
        wanted.name = "allowed".to_owned();
        let rule = bench.create(9, &wanted, MONDAY).await;
        let rule = bench.save(&rule, true, &tech, MONDAY).await;
        assert_eq!((&rule.created_by, &rule.author), (&id(ADMIN), &tech));
        bench.record(&rule.id, 109, now).await;
        assert_eq!(bench.dispatch(109, 1_009, now).await, Dispatched::Made { jobs: 1, closed: true });
        let author = format!("SELECT author_operator_id::text FROM app.jobs WHERE id = '{}'", new_id(1_009).as_str());
        assert_eq!(text(&mut bench.admin, &author).await, tech.as_str());
        bench.end().await;
    });
}

#[test]
fn mt_149_a_run_waits_for_a_change_of_its_author_and_judges_what_that_left() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let tech = id(&fixture_id(1, 0x40));
        let now = MONDAY + 2 * HOUR;
        let rule = bench.create(1, &nightly(), MONDAY).await;
        bench.save(&rule, true, &tech, MONDAY).await;
        bench.record(&rule.id, 100, now).await;

        // The disabling has not committed when the run asks for the author's row.
        let mut disabling = PlatformTx::begin(&bench.db).await.expect("a transaction");
        assert!(disabling.disable_operator(&tech, now).await.expect("disabled"));
        let (db, tenant) = (bench.db.clone(), bench.tenant.clone());
        let run = tokio::spawn(async move { dispatch(&db, &tenant, &new_id(100), 1_000, now).await });
        until_waiting(&bench.db, 1).await;
        disabling.commit().await.expect("commit");
        assert_eq!(run.await.expect("the run"), Dispatched::Stopped(RuleStopReason::AuthorDisabled));
        assert_eq!(bench.jobs_of(&rule.id).await, 0);

        // The other way round: the run is first, and the disabling waits until its jobs are committed.
        must(&mut bench.admin, "UPDATE app.operators SET disabled_at = NULL").await;
        bench.save(&rule, true, &tech, MONDAY + DAY).await;
        bench.record(&rule.id, 101, now + DAY).await;
        let mut tx = bench.tx().await;
        let RuleRunStep::Ready(run) = tx.begin_rule_run(&new_id(101), now + DAY).await.expect("a run") else {
            panic!("the run is ready")
        };
        let (db, author) = (bench.db.clone(), tech.clone());
        let disabling = tokio::spawn(async move {
            let mut change = PlatformTx::begin(&db).await.expect("a transaction");
            change.disable_operator(&author, now + DAY).await.expect("disabled");
            change.commit().await.expect("commit");
        });
        until_waiting(&bench.db, 1).await;
        tx.make_rule_jobs(&run, &[new_id(1_001)], now + DAY).await.expect("a batch");
        tx.commit().await.expect("commit");
        disabling.await.expect("the disabling");
        assert_eq!(bench.jobs_of(&rule.id).await, 1);
        bench.end().await;
    });
}

#[test]
fn mt_148_a_run_waits_for_the_archive_of_its_script() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let now = MONDAY + 2 * HOUR;
        let rule = bench.create(1, &nightly(), MONDAY).await;
        bench.record(&rule.id, 100, now).await;
        let mut archive = bench.tx().await;
        archive.lock_tenant(Hold::Shared).await.expect("the tenant's row");
        assert_eq!(archive.archive_tenant_script(&id(&fixture_id(1, 9)), now).await.expect("archived"), Some(true));
        let (db, tenant) = (bench.db.clone(), bench.tenant.clone());
        let run = tokio::spawn(async move { dispatch(&db, &tenant, &new_id(100), 1_000, now).await });
        until_waiting(&bench.db, 1).await;
        archive.commit().await.expect("commit");
        assert_eq!(run.await.expect("the run"), Dispatched::Stopped(RuleStopReason::ScriptArchived));
        assert_eq!(bench.jobs_of(&rule.id).await, 0);
        bench.end().await;
    });
}

#[test]
fn mt_148_an_edit_a_disabling_a_deletion_and_an_archive_cancel_what_waits() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let now = MONDAY + 2 * HOUR;
        let mut wanted = nightly();
        for n in 1..=4u32 {
            wanted.name = format!("rule {n}");
            let rule = bench.create(n, &wanted, MONDAY).await;
            bench.record(&rule.id, 100 + n, now).await;
            match n {
                1 => drop(bench.save(&rule, true, &id(ADMIN), now).await),
                // Disabled and enabled again: what waited does not come back.
                2 => {
                    let mut tx = bench.change(&id(ADMIN)).await;
                    assert!(tx.disable_rule(&rule.id, now).await.expect("disabled").is_some());
                    tx.commit().await.expect("commit");
                    bench.save(&rule, true, &id(ADMIN), now).await;
                }
                3 => {
                    let mut tx = bench.change(&id(ADMIN)).await;
                    assert!(tx.delete_rule(&rule.id, now).await.expect("deleted").is_some());
                    tx.commit().await.expect("commit");
                }
                _ => break,
            }
            assert_eq!(bench.dispatch(100 + n, 1_000 + n, now).await, Dispatched::Cancelled, "rule {n}");
            assert_eq!(bench.status(100 + n).await, "cancelled");
            assert_eq!(bench.jobs_of(&rule.id).await, 0);
        }

        // MT-97: the archive ends the fourth itself, and no sweep returns anything of the tenant.
        // (The fixture's audit entry is not one of its chain's.)
        must(&mut bench.admin, "DELETE FROM app.audit_events").await;
        let mut tx = bench.change(&id(ADMIN)).await;
        tx.archive_tenant(&id(ADMIN), now).await.expect("archived");
        tx.commit().await.expect("commit");
        assert_eq!(bench.status(104).await, "cancelled");
        assert_eq!(bench.dispatch(104, 1_004, now).await, Dispatched::Nothing);
        must(
            &mut bench.admin,
            &format!(
                "UPDATE app.rule_occurrences SET status = 'pending', closed_at = NULL WHERE id = '{}';
                 UPDATE app.rules SET lease_until = NULL",
                new_id(104).as_str()
            ),
        )
        .await;
        assert_eq!(cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep"), []);
        assert_eq!(cross_tenant::due_schedules(&bench.db, 500).await.expect("a sweep"), []);
        assert_eq!(bench.dispatch(104, 1_004, now).await, Dispatched::Archived);
        assert_eq!(
            count(&mut bench.admin, "SELECT count(*) FROM app.jobs WHERE rule_occurrence_id IS NOT NULL").await,
            2
        );
        bench.end().await;
    });
}

#[test]
fn mt_146_an_enrollment_and_an_alert_set_a_rule_off_once() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let mut onboard = definition("onboard", RuleTrigger::Enrollment);
        onboard.target = PolicyTarget::Site(id(&fixture_id(1, 2)));
        let onboard = bench.create(1, &onboard, MONDAY).await;
        assert_eq!(onboard.next_due_ms, None);
        let enrolled = RuleEvent::Enrollment { device: bench.device.clone() };

        // PR-35 repeats an answer: the second finds the first, however late it comes and in parallel too.
        let mut repeats = tokio::task::JoinSet::new();
        for n in 0..6 {
            let (db, tenant, rule, event) =
                (bench.db.clone(), bench.tenant.clone(), onboard.id.clone(), enrolled.clone());
            repeats.spawn(async move {
                let mut tx = begin(&db, &tenant).await;
                tx.lock_tenant(Hold::Shared).await.expect("the tenant's row");
                let done = tx.record_rule_event(&rule, &event, &new_id(100 + n), MONDAY).await.expect("recorded");
                tx.commit().await.expect("commit");
                done
            });
        }
        let outcomes = repeats.join_all().await;
        assert_eq!(outcomes.iter().filter(|done| **done == RuleEventOutcome::Recorded).count(), 1, "{outcomes:?}");
        assert_eq!(bench.event(&onboard.id, &enrolled, 110, MONDAY + 9 * DAY).await, RuleEventOutcome::AlreadyRecorded);
        assert_eq!(bench.occurrences_of(&onboard.id).await, 1);
        let claimed = cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep");
        assert_eq!(claimed.len(), 1);
        let made = dispatch(&bench.db, &claimed[0].tenant, &claimed[0].id, 1_000, MONDAY + 1).await;
        assert_eq!(made, Dispatched::Made { jobs: 1, closed: true });

        // An alert sets off the rules of its own kind that cover its device, once for each event.
        let remedy = bench.create(2, &definition("remedy", RuleTrigger::Alert(AlertKind::DiskSpace)), MONDAY).await;
        let mut elsewhere = definition("elsewhere", RuleTrigger::Alert(AlertKind::DiskSpace));
        elsewhere.target = PolicyTarget::Ring(ownrmm_proto::api::DeviceRing::Canary);
        let elsewhere = bench.create(3, &elsewhere, MONDAY).await;
        let opened = bench.alert(5_000, AlertKind::DiskSpace).await;
        let other_kind = bench.alert(5_010, AlertKind::PendingReboot).await;
        assert_eq!(bench.event(&remedy.id, &opened, 200, MONDAY).await, RuleEventOutcome::Recorded);
        assert_eq!(bench.event(&remedy.id, &opened, 201, MONDAY + 1).await, RuleEventOutcome::AlreadyRecorded);
        assert_eq!(bench.event(&remedy.id, &other_kind, 202, MONDAY).await, RuleEventOutcome::NotSetOff);
        assert_eq!(bench.event(&elsewhere.id, &opened, 203, MONDAY).await, RuleEventOutcome::NotSetOff);
        assert_eq!(bench.event(&remedy.id, &enrolled, 204, MONDAY).await, RuleEventOutcome::NotSetOff);
        assert_eq!(bench.event(&onboard.id, &opened, 205, MONDAY).await, RuleEventOutcome::NotSetOff);
        let foreign = RuleEvent::Enrollment { device: id(&fixture_id(2, 6)) };
        assert_eq!(bench.event(&onboard.id, &foreign, 206, MONDAY).await, RuleEventOutcome::NotSetOff);

        // It recovered before a worker came: there is nothing left to repair.
        must(
            &mut bench.admin,
            &format!(
                "UPDATE app.alerts SET state = 'resolved', resolved_at = now(), resolved_reason = 'recovered'
                 WHERE id = '{}'",
                new_id(5_000).as_str()
            ),
        )
        .await;
        assert_eq!(bench.dispatch(200, 1_010, MONDAY).await, Dispatched::Cancelled);
        assert_eq!(bench.jobs_of(&remedy.id).await, 0);

        // A disabled rule is not set off.
        bench.save(&remedy, false, &id(ADMIN), MONDAY).await;
        let again = bench.alert(5_020, AlertKind::DiskSpace).await;
        assert_eq!(bench.event(&remedy.id, &again, 207, MONDAY).await, RuleEventOutcome::NotSetOff);
        bench.end().await;
    });
}

#[test]
fn mt_148_devices_are_judged_under_their_locks() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.devices(4).await;
        let now = MONDAY + 2 * HOUR;
        let rule = bench.create(1, &nightly(), MONDAY).await;
        bench.record(&rule.id, 100, now).await;
        must(
            &mut bench.admin,
            "UPDATE app.devices SET os_family = 'linux' WHERE hostname = 'more-1';
             UPDATE app.devices SET os_family = NULL WHERE hostname = 'more-2';
             UPDATE app.devices SET revoked_at = now() WHERE hostname = 'more-3';",
        )
        .await;
        // `more-4` is revoked between the batch's reading and its lock: the run waits, and passes it over.
        let mut revoking = bench.admin.begin().await.expect("a transaction");
        must(&mut revoking, "UPDATE app.devices SET revoked_at = now() WHERE hostname = 'more-4'").await;
        let (db, tenant) = (bench.db.clone(), bench.tenant.clone());
        let run = tokio::spawn(async move { dispatch(&db, &tenant, &new_id(100), 1_000, now).await });
        until_waiting(&bench.db, 1).await;
        revoking.commit().await.expect("commit");
        assert_eq!(run.await.expect("the run"), Dispatched::Made { jobs: 1, closed: true });
        assert_eq!(bench.counts(100).await, "4/1/0/3", "a device revoked before the reading is not considered");
        bench.end().await;
    });
}

#[test]
fn mt_146_a_site_or_a_tag_that_a_rule_targets_stays_until_the_rule_lets_go() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let (site, tag) = (new_id(500), new_id(501));
        let tenant = bench.tenant.as_str().to_owned();
        must(
            &mut bench.admin,
            &format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ('{}', '{tenant}', 'branch', now());
                 INSERT INTO app.tags (id, tenant_id, name, priority, created_at)
                     VALUES ('{}', '{tenant}', 'kiosk', 20, now());",
                site.as_str(),
                tag.as_str()
            ),
        )
        .await;
        let mut at_site = nightly();
        at_site.name = "at the branch".to_owned();
        at_site.target = PolicyTarget::Site(site.clone());
        let mut on_tag = nightly();
        on_tag.name = "on kiosks".to_owned();
        on_tag.target = PolicyTarget::Tag(tag.clone());
        let at_site = bench.create(1, &at_site, MONDAY).await;
        let on_tag = bench.create(2, &on_tag, MONDAY).await;

        let mut tx = bench.change(&id(ADMIN)).await;
        assert_eq!(tx.delete_site(&site).await.expect("judged"), DeletedSite::InUse);
        tx.rollback().await;
        let mut tx = bench.change(&id(ADMIN)).await;
        let refused = tx.delete_tag_cascade(&tag, &id(ADMIN), MONDAY).await.expect_err("a rule targets it");
        assert_eq!(refused.kind(), ErrorKind::ForeignKey);
        tx.rollback().await;

        let mut tx = bench.change(&id(ADMIN)).await;
        tx.delete_rule(&at_site.id, MONDAY).await.expect("deleted");
        tx.delete_rule(&on_tag.id, MONDAY).await.expect("deleted");
        tx.commit().await.expect("commit");
        let mut tx = bench.change(&id(ADMIN)).await;
        assert!(matches!(tx.delete_site(&site).await.expect("judged"), DeletedSite::Deleted(_)));
        tx.commit().await.expect("commit");
        let mut tx = bench.change(&id(ADMIN)).await;
        assert!(tx.delete_tag_cascade(&tag, &id(ADMIN), MONDAY).await.expect("judged").is_some());
        tx.commit().await.expect("commit");
        // The marks stay, for the jobs that point at them.
        let kept =
            texts(&mut bench.admin, "SELECT level FROM app.rules WHERE deleted_at IS NOT NULL ORDER BY level").await;
        assert_eq!(kept, ["site", "tag"]);
        bench.end().await;
    });
}

#[test]
fn mt_93_the_sweeps_of_rules_claim_in_order_within_their_limit_and_by_an_index() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let bench_tenant = bench.tenant.as_str().to_owned();
        let version = fixture_id(1, 0x0a);
        // 3,000 schedules of which 20 are due, and 3,000 occurrences of which 20 wait.
        must(
            &mut bench.admin,
            &format!(
                "INSERT INTO app.rules
                         (id, tenant_id, name, tenant_script_version_id, trigger, weekdays, local_minute, time_zone,
                          level, cooldown_s, cutoff_runs, late_limit_s, job_life_s, enabled, next_due_at, created_by,
                          created_at, author_operator_id, updated_at)
                     SELECT ('cccccccc-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, '{bench_tenant}',
                            'many ' || n, '{version}', 'schedule', 127, 0, 'UTC', 'tenant', 0, 5, 3600, 3600, true,
                            CASE WHEN n <= 20 THEN now() - n * interval '1 minute' ELSE now() + interval '5 hours' END,
                            '{ADMIN}', now(), '{ADMIN}', now()
                     FROM generate_series(1, 3000) AS n;
                 INSERT INTO app.rule_occurrences
                         (id, tenant_id, rule_id, rule_revision, trigger, scheduled_for, superseded_at, created_at,
                          waiting_since, deadline_at, status, closed_at)
                     SELECT ('cccccccc-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, '{bench_tenant}',
                            ('cccccccc-0000-4000-8000-' || lpad(n::text, 12, '0'))::uuid, 1, 'schedule', now(),
                            now() + interval '1 day', now(), now() - n * interval '1 minute', now() + interval '1 hour',
                            CASE WHEN n <= 20 THEN 'pending' ELSE 'dispatched' END,
                            CASE WHEN n > 20 THEN now() END
                     FROM generate_series(1, 3000) AS n;
                 ANALYZE app.rules; ANALYZE app.rule_occurrences;"
            ),
        )
        .await;
        for (what, statement) in [
            (
                "due schedules",
                "SELECT r.id FROM app.rules AS r JOIN app.tenants AS t ON t.id = r.tenant_id
                 WHERE t.archived_at IS NULL AND (r.next_due_at <= now() OR r.next_due_at > now() + interval '9 days')
                   AND (r.lease_until IS NULL OR r.lease_until <= now())
                 ORDER BY r.next_due_at, r.id LIMIT 500 FOR NO KEY UPDATE OF r SKIP LOCKED",
            ),
            (
                "waiting occurrences",
                "SELECT o.id FROM app.rule_occurrences AS o JOIN app.tenants AS t ON t.id = o.tenant_id
                 WHERE t.archived_at IS NULL AND o.status = 'pending'
                   AND (o.lease_until IS NULL OR o.lease_until <= now())
                 ORDER BY o.waiting_since, o.id LIMIT 500 FOR NO KEY UPDATE OF o SKIP LOCKED",
            ),
        ] {
            let plan = texts(&mut bench.admin, &format!("EXPLAIN (COSTS OFF) {statement}")).await.join("\n");
            assert!(!plan.contains("Seq Scan on rule"), "{what} reads a table from end to end:\n{plan}");
            println!("--- {what}\n{plan}");
        }

        let numbered = |pairs: Vec<cross_tenant::Claimed>| {
            let mut numbers: Vec<u32> =
                pairs.iter().map(|pair| pair.id.as_str()[24..].parse().expect("a fixture's number")).collect();
            numbers.sort_unstable();
            numbers
        };
        // The oldest first, no more than was asked, none for zero, and none twice while a lease lasts.
        assert_eq!(cross_tenant::due_schedules(&bench.db, 0).await.expect("a sweep"), []);
        assert_eq!(numbered(cross_tenant::due_schedules(&bench.db, 5).await.expect("a sweep")), [16, 17, 18, 19, 20]);
        assert_eq!(
            numbered(cross_tenant::due_schedules(&bench.db, 500).await.expect("a sweep")),
            (1..=15).collect::<Vec<_>>()
        );
        assert_eq!(cross_tenant::due_rule_occurrences(&bench.db, 0).await.expect("a sweep"), []);
        assert_eq!(
            numbered(cross_tenant::due_rule_occurrences(&bench.db, 5).await.expect("a sweep")),
            [16, 17, 18, 19, 20]
        );
        assert_eq!(
            numbered(cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep")),
            (1..=15).collect::<Vec<_>>()
        );
        let leases = "SELECT count(*) FROM app.rules WHERE lease_until BETWEEN now() + interval '30 seconds'
                      AND now() + interval '1 minute'";
        assert_eq!(count(&mut bench.admin, leases).await, 20);
        bench.end().await;
    });
}

impl Bench {
    /// The tenant's audit entries of `action`, oldest first, each with who did it and what it names.
    async fn audited(&self, action: &str) -> Vec<AuditEntry> {
        let entries = self.tx().await.audit_entries(0, 500).await.expect("the chain");
        entries.into_iter().map(|stored| stored.entry).filter(|entry| entry.action == action).collect()
    }

    /// The alerts that a rule was stopped: `state/occurrences/device/site/what resolved it`, oldest first.
    async fn stopped_alerts(&mut self) -> Vec<String> {
        texts(
            &mut self.admin,
            "SELECT concat_ws('/', state, occurrences, coalesce(device_id::text, '-'), coalesce(site_id::text, '-'),
                              resolved_reason)
             FROM app.alerts WHERE kind = 'rule_stopped' ORDER BY opened_at, id",
        )
        .await
    }

    /// Opens alerts about tenant 1's device in one transaction, through the statement the server uses.
    async fn open_alerts(&self, alerts: &[(u32, AlertKind)], now_ms: u64) {
        let mut tx = self.tx().await;
        tx.lock_tenant(Hold::Shared).await.expect("the tenant's row");
        for (n, kind) in alerts {
            let alert = new_id(*n);
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert.clone(),
                    device_id: Some(self.device.clone()),
                    site_id: Some(id(&fixture_id(1, 2))),
                    kind: kind.as_str().to_owned(),
                    dedup_key: format!("{}:{n}", kind.as_str()),
                    severity: AlertSeverity::Warning,
                    title: "x".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: None,
                },
                &[alert_event(&self.tenant, &alert, 1, AlertEventKind::Opened, now_ms)],
                now_ms,
            )
            .await
            .expect("the alert opens");
        }
        tx.commit().await.expect("commit");
    }
}

fn alert_event(tenant: &Id, alert: &Id, seq: u64, kind: AlertEventKind, now_ms: u64) -> AlertEventWrite {
    AlertEventWrite {
        id: alert_event_id(tenant, alert, seq),
        alert_id: alert.clone(),
        seq,
        event_kind: kind,
        state_after: AlertState::Open,
        severity: AlertSeverity::Warning,
        flapping: false,
        suppressed: false,
        actor_kind: AlertActorKind::System,
        actor_id: None,
        detail_json: "{}".to_owned(),
        occurred_ms: now_ms,
        notify_eligible: true,
        notify_after_ms: None,
    }
}

fn string(entry: &AuditEntry, name: &str) -> Option<String> {
    match entry.detail.get(name) {
        Some(Value::Str(text)) => Some(text.clone()),
        Some(Value::Int(number)) => Some(number.to_string()),
        _ => None,
    }
}

#[test]
fn mt_152_every_alert_of_a_transaction_sets_off_every_rule_of_its_kind_as_it_commits() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let disk = RuleTrigger::Alert(AlertKind::DiskSpace);
        let first = bench.create(1, &definition("first", disk.clone()), MONDAY).await;
        let second = bench.create(2, &definition("second", disk.clone()), MONDAY).await;
        let service =
            bench.create(3, &definition("service", RuleTrigger::Alert(AlertKind::ServiceState)), MONDAY).await;
        let off = bench.create(4, &definition("off", disk), MONDAY).await;
        bench.save(&off, false, &id(ADMIN), MONDAY).await;

        // Three alerts and three rules in one transaction: the place of the occurrences is taken once.
        let opened = [(5_000, AlertKind::DiskSpace), (5_001, AlertKind::ServiceState), (5_002, AlertKind::DiskSpace)];
        bench.open_alerts(&opened, MONDAY).await;
        for (rule, occurrences) in [(&first, 2), (&second, 2), (&service, 1), (&off, 0)] {
            assert_eq!(bench.occurrences_of(&rule.id).await, occurrences, "{}", rule.definition.name);
        }

        // It resolves and opens again: another event, another occurrence. A transaction that fails leaves none.
        must(
            &mut bench.admin,
            &format!(
                "UPDATE app.alerts SET state = 'resolved', resolved_at = now(), resolved_reason = 'recovered'
                 WHERE id = '{}'",
                new_id(5_001).as_str()
            ),
        )
        .await;
        for commits in [false, true] {
            let mut tx = bench.tx().await;
            tx.lock_tenant(Hold::Shared).await.expect("the tenant's row");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Reopen {
                    alert_id: new_id(5_001),
                    severity: AlertSeverity::Warning,
                    title: "x".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: None,
                },
                &[alert_event(&bench.tenant, &new_id(5_001), 2, AlertEventKind::Reopened, MONDAY + 1)],
                MONDAY + 1,
            )
            .await
            .expect("the alert opens again");
            if commits {
                tx.commit().await.expect("commit");
            }
            assert_eq!(bench.occurrences_of(&service.id).await, if commits { 2 } else { 1 });
        }

        // Another tenant's rules of the same kind heard nothing.
        let elsewhere = "SELECT count(*) FROM app.rule_occurrences AS o JOIN app.alerts AS a ON a.id = o.alert_id
                         WHERE a.tenant_id <> o.tenant_id";
        assert_eq!(count(&mut bench.admin, elsewhere).await, 0);
        bench.end().await;
    });
}

#[test]
fn mt_152_no_event_can_be_noted_once_the_heads_are_held() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        let mut tx = bench.tx().await;
        tx.lock_tenant(Hold::Shared).await.expect("the tenant's row");
        tx.audit(AuditRecord {
            time_ms: MONDAY,
            actor: AuditActor::System,
            action: "device.enroll".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        tx.lock_audit_chains().await.expect("the heads");
        tx.rule_events.push((RuleEvent::Enrollment { device: bench.device.clone() }, MONDAY));
        let refused = tx.commit().await.expect_err("an event noted after the heads were taken");
        assert_eq!(refused.kind(), ErrorKind::LockOrder);
        bench.end().await;
    });
}

#[test]
fn al_45_mt_153_a_stop_raises_one_alert_and_names_who_answers_for_the_rule() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        // Created by one super admin and saved by another: the second answers for it.
        let other = new_id(900);
        must(
            &mut bench.admin,
            &format!(
                "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
                     VALUES ('{}', 'other@example.test', 'Other', true, now())",
                other.as_str()
            ),
        )
        .await;
        let made = bench.create(1, &nightly(), MONDAY).await;
        let rule = bench.save(&made, true, &other, MONDAY + 1).await;
        let now = MONDAY + 2 * HOUR;
        bench.record(&rule.id, 100, now).await;
        assert_eq!(bench.dispatch(100, 1_000, now).await, Dispatched::Made { jobs: 1, closed: true });

        // A run that went well: one entry for its job and one for the occurrence, both the rule's.
        for (action, target) in [("job.create", new_id(1_000)), ("rule.occurrence", rule.id.clone())] {
            let entries = bench.audited(action).await;
            let [entry] = entries.as_slice() else { panic!("{action}: {entries:?}") };
            assert_eq!(entry.actor, AuditActor::Rule(rule.id.clone()), "{action}");
            assert_eq!(entry.target.as_ref().and_then(|(_, id)| id.clone()), Some(target), "{action}");
            for (name, value) in [
                ("author_operator_id", other.as_str()),
                ("created_by", ADMIN),
                ("occurrence_id", new_id(100).as_str()),
                ("rule_revision", "2"),
                ("trigger", "schedule"),
            ] {
                assert_eq!(string(entry, name).as_deref(), Some(value), "{action}: {name}");
            }
        }
        let ended = bench.audited("rule.occurrence").await;
        assert_eq!(string(&ended[0], "status").as_deref(), Some("dispatched"));
        assert_eq!(string(&ended[0], "jobs_made").as_deref(), Some("1"));
        assert_eq!(string(&ended[0], "scheduled_ms"), Some(now.to_string()));

        // The author is disabled: the next run stops the rule and raises the alert, about no device.
        must(
            &mut bench.admin,
            &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{}'", other.as_str()),
        )
        .await;
        bench.record(&rule.id, 101, now + DAY).await;
        let stopped = bench.dispatch(101, 1_010, now + DAY).await;
        assert_eq!(stopped, Dispatched::Stopped(RuleStopReason::AuthorDisabled));
        assert_eq!(bench.stopped_alerts().await, ["open/1/-/-"]);
        let entries = bench.audited("rule.stop").await;
        let [entry] = entries.as_slice() else { panic!("{entries:?}") };
        assert_eq!(entry.actor, AuditActor::Rule(rule.id.clone()));
        for (name, value) in [
            ("reason", "author_disabled"),
            ("author_operator_id", other.as_str()),
            ("created_by", ADMIN),
            ("rule_revision", "2"),
            ("jobs_made", "0"),
        ] {
            assert_eq!(string(entry, name).as_deref(), Some(value), "{name}");
        }
        assert_eq!(bench.jobs_of(&rule.id).await, 1);

        // Disabling a stopped rule leaves the alert, enabling it again resolves it, and a second stop opens another.
        let mut tx = bench.change(&id(ADMIN)).await;
        let current = tx.rule(&rule.id).await.expect("read").expect("the rule");
        assert_eq!(current.stopped, Some((RuleStopReason::AuthorDisabled, now + DAY)));
        drop(tx);
        let again = bench.save(&rule, true, &id(ADMIN), now + DAY + 1).await;
        assert_eq!(again.stopped, None);
        assert_eq!(bench.stopped_alerts().await, ["resolved/1/-/-/recovered"]);
        must(
            &mut bench.admin,
            &format!("UPDATE app.operators SET disabled_at = now(), is_super_admin = false WHERE id = '{ADMIN}'"),
        )
        .await;
        bench.record(&rule.id, 102, now + 2 * DAY).await;
        bench.dispatch(102, 1_020, now + 2 * DAY).await;
        assert_eq!(bench.stopped_alerts().await, ["resolved/1/-/-/recovered", "open/1/-/-"]);

        // Deleting it resolves that one too.
        let mut tx = bench.change(&other).await;
        tx.delete_rule(&rule.id, now + 2 * DAY + 1).await.expect("deleted").expect("the rule");
        tx.commit().await.expect("commit");
        assert_eq!(bench.stopped_alerts().await, ["resolved/1/-/-/recovered", "resolved/1/-/-/recovered"]);
        bench.end().await;
    });
}

#[test]
fn mt_153_a_cancelled_run_names_no_author_and_a_device_that_left_is_counted() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let rule = bench.create(1, &definition("remedy", RuleTrigger::Alert(AlertKind::DiskSpace)), MONDAY).await;
        // The rule is saved while an occurrence of its first revision waits.
        bench.open_alerts(&[(5_000, AlertKind::DiskSpace)], MONDAY).await;
        bench.save(&rule, true, &id(ADMIN), MONDAY + 1).await;
        bench.open_alerts(&[(5_001, AlertKind::DiskSpace)], MONDAY + 2).await;
        must(&mut bench.admin, "UPDATE app.devices SET revoked_at = now()").await;
        let mut outcomes = Vec::new();
        for claimed in cross_tenant::due_rule_occurrences(&bench.db, 500).await.expect("a sweep") {
            outcomes.push(dispatch(&bench.db, &claimed.tenant, &claimed.id, 1_000, MONDAY + 3).await);
        }
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.contains(&Dispatched::Cancelled), "{outcomes:?}");
        assert!(outcomes.contains(&Dispatched::Made { jobs: 0, closed: true }), "{outcomes:?}");

        let entries = bench.audited("rule.occurrence").await;
        let find = |status: &str| {
            entries.iter().find(|entry| string(entry, "status").as_deref() == Some(status)).expect("an entry")
        };
        let cancelled = find("cancelled");
        assert_eq!(string(cancelled, "reason").as_deref(), Some("rule_changed"));
        assert_eq!(string(cancelled, "rule_revision").as_deref(), Some("1"));
        assert_eq!(string(cancelled, "author_operator_id"), None, "the first revision's author is not stored");
        assert_eq!(string(cancelled, "alert_id").as_deref(), Some(new_id(5_000).as_str()));
        // The one device was revoked: it was considered, and passed over.
        let empty = find("dispatched");
        assert_eq!(string(empty, "devices_considered").as_deref(), Some("1"));
        assert_eq!(string(empty, "skipped_ineligible").as_deref(), Some("1"));
        bench.end().await;
    });
}

/// A device that is gone gets no jobs, so a rule for it alone would look right and never run (MT-151, item 4).
#[test]
fn mt_151_a_device_that_was_revoked_or_uninstalled_is_no_target() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let mut one = nightly();
        one.target = PolicyTarget::Device(bench.device.clone());
        let made = bench.create(1, &one, MONDAY).await;
        for column in ["revoked_at", "agent_removed_at"] {
            must(&mut bench.admin, &format!("UPDATE app.devices SET {column} = now()")).await;
            let mut tx = bench.change(&id(ADMIN)).await;
            let refused = tx.save_rule(&made.id, 1, &one, true, &id(ADMIN), MONDAY).await.expect("judged");
            assert_eq!(refused, SaveRuleOutcome::Refused(RuleRefusal::Target), "{column}");
            tx.rollback().await;
            must(&mut bench.admin, &format!("UPDATE app.devices SET {column} = NULL")).await;
        }
        bench.save(&made, true, &id(ADMIN), MONDAY).await;
        bench.end().await;
    });
}

/// MT-155: pages end where the next begins, and nothing of another tenant is in them.
#[test]
fn mt_155_rules_names_and_runs_are_the_tenants_own_and_come_in_order() {
    run(async {
        let Some(bench) = Bench::new().await else { return };
        let mut tx = bench.tx().await;
        let (before, _) = tx.list_rules(None, 100).await.expect("a page");
        tx.rollback().await;
        let mut weekly = nightly();
        weekly.name = "~ the last".to_owned();
        let rule = bench.create(1, &weekly, MONDAY).await;
        for day in 0..3 {
            let slot = MONDAY + u64::from(day) * DAY + 2 * HOUR;
            bench.record(&rule.id, 100 + day, slot).await;
        }

        let mut tx = bench.tx().await;
        let (mut all, mut after) = (Vec::new(), None::<String>);
        loop {
            let (page, more) = tx.list_rules(after.as_deref(), 1).await.expect("a page");
            after = page.last().map(|rule| rule.definition.name.clone());
            all.extend(page);
            if !more {
                break;
            }
        }
        assert_eq!(all.len(), before.len() + 1);
        assert_eq!(all.last(), Some(&bench.rule(&rule.id).await));
        assert!(all.windows(2).all(|pair| pair[0].definition.name < pair[1].definition.name));
        let ids: Vec<Id> = all.iter().map(|rule| rule.id.clone()).collect();
        let names = tx.rule_names(&ids).await.expect("names");
        assert_eq!(names.keys().cloned().collect::<std::collections::BTreeSet<_>>(), ids.into_iter().collect());

        let (first, more) = tx.list_rule_runs(&rule.id, None, 2).await.expect("a page").expect("the rule");
        assert_eq!((first.len(), more), (2, true));
        let last = first.last().expect("a run");
        let (second, more) =
            tx.list_rule_runs(&rule.id, Some((last.created_ms, &last.id)), 2).await.expect("a page").expect("the rule");
        assert_eq!((second.len(), more), (1, false));
        let runs: Vec<Id> = first.iter().chain(&second).map(|run| run.id.clone()).collect();
        assert_eq!(runs, [new_id(102), new_id(101), new_id(100)]);
        tx.rollback().await;

        let mut tx = begin(&bench.db, &id(&fixture_id(2, 1))).await;
        assert!(tx.list_rule_runs(&rule.id, None, 2).await.expect("a page").is_none());
        assert!(tx.rule_names(std::slice::from_ref(&rule.id)).await.expect("names").is_empty());
        let (theirs, _) = tx.list_rules(None, 100).await.expect("a page");
        assert!(theirs.iter().all(|theirs| theirs.id != rule.id && all.iter().all(|ours| ours.id != theirs.id)));
        tx.rollback().await;
        bench.end().await;
    });
}

pub(super) async fn daily_result<T>(task: tokio::task::JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(15), task)
        .await
        .expect("daily services deadline")
        .expect("concurrent task")
}

// The server decides which samples count. These fixtures submit the resulting writes to the
// same tenant transaction used for a single watch, including the existing MT-152 commit hook.
async fn daily_watch(
    bench: &Bench,
    n: u32,
    at: u64,
) -> (TenantTx, crate::MonitorStateRecord, crate::MonitorStateWrite) {
    let mut tx = bench.services_tx().await;
    let (site, snapshot) = tx.lock_daily_services(&bench.device).await.expect("lock").expect("active");
    let snapshot = snapshot.expect("services");
    let key = format!("service_state:{}:{}", bench.device, alert_dedup_hash(&format!("required{n}")));
    let kind = AlertKind::ServiceState.as_str();
    let watch = tx
        .ensure_and_lock_monitor_state(&new_id(n), Some(&bench.device), Some(&site), kind, &key, at)
        .await
        .expect("watch");
    let write = crate::MonitorStateWrite {
        id: watch.id.clone(),
        device_id: watch.device_id.clone(),
        site_id: watch.site_id.clone(),
        kind: watch.kind.clone(),
        dedup_key: key,
        phase: MonitorPhase::Debouncing,
        incident_epoch: watch.incident_epoch,
        alert_id: None,
        last_resolved_alert_id: None,
        last_resolved_at_ms: None,
        last_resolved_reason: None,
        consecutive_fail: 1,
        first_fail_at_ms: Some(at),
        consecutive_ok: 0,
        first_ok_at_ms: None,
        flapping: false,
        flapping_since_ms: None,
        flap_stable_since_ms: None,
        flap_transitions_ms: vec![],
        last_observed_at_ms: Some(at),
        last_observation_key: Some(format!("sd:{}:{}:{at}", snapshot.generation, snapshot.section_sha256)),
        last_sample_failing: Some(true),
        last_severity: Some(AlertSeverity::High),
        last_detail_json: "{}".to_owned(),
        last_owners_digest: None,
        stale_due_at_ms: Some(at + 190_080_000),
        lease_until_ms: None,
        updated_at_ms: at,
    };
    (tx, watch, write)
}

async fn open_daily_watch(bench: &Bench, n: u32, at: u64) -> TenantTx {
    let (mut tx, watch, mut write) = daily_watch(bench, n, at).await;
    assert_eq!(watch.phase, MonitorPhase::Debouncing);
    assert_eq!(watch.consecutive_fail, 1);
    assert_eq!(watch.first_fail_at_ms, Some(at - DAY));
    write.phase = MonitorPhase::Open;
    write.consecutive_fail = 0;
    write.first_fail_at_ms = None;
    write.incident_epoch = 1;
    let alert = alert_incident_id(&bench.tenant, &write.dedup_key, 1);
    write.alert_id = Some(alert.clone());
    let mut event = alert_event(&bench.tenant, &alert, 1, AlertEventKind::Opened, at);
    event.severity = AlertSeverity::High;
    tx.apply_alert_transition(
        &AlertTransitionWrite::Open {
            alert_id: alert,
            device_id: write.device_id.clone(),
            site_id: write.site_id.clone(),
            kind: write.kind.clone(),
            dedup_key: write.dedup_key.clone(),
            severity: event.severity,
            title: "Missing service".to_owned(),
            detail_json: "{}".to_owned(),
            flapping: false,
            flapping_since_ms: None,
            notify_due_at_ms: Some(at),
        },
        &[event],
        at,
    )
    .await
    .expect("opening");
    tx.save_monitor_state(&write, true).await.expect("open");
    tx
}

// Include the physical row version so a no-change UPDATE cannot pass as a lock-only read.
async fn row_versions(admin: &mut PgConnection, tables: &[&str]) -> Vec<String> {
    let mut versions = vec![];
    for table in tables {
        let statement = format!("SELECT concat(tableoid, ':', ctid, ':', xmin) FROM app.{table} ORDER BY 1");
        versions.extend(texts(admin, &statement).await);
    }
    versions
}

#[test]
fn mt_109_mt_152_daily_services_preserves_other_rows_and_rolls_back_the_failed_watch() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let at = super::T0 + DAY;
        let service = RuleTrigger::Alert(AlertKind::ServiceState);
        let first = bench.create(1, &definition("first", service.clone()), MONDAY).await;
        let second = bench.create(2, &definition("second", service.clone()), MONDAY).await;
        let off = bench.create(3, &definition("off", service), MONDAY).await;
        bench.save(&off, false, &id(ADMIN), MONDAY).await;
        let other = bench.create(4, &definition("other", RuleTrigger::Alert(AlertKind::DiskSpace)), MONDAY).await;
        bench.write_services(1).await.commit().await.expect("services");
        let preserved = [
            "tenants",
            "sites",
            "devices",
            "device_inventory_current",
            "device_inventory_history",
            "device_installed_software",
            "audit_events",
            "alert_deliveries",
            "rules",
            "jobs",
        ];
        let before = row_versions(&mut bench.admin, &preserved).await;
        let monitored = ["monitor_states", "alerts", "alert_events", "rule_occurrences"];
        let unseeded = row_versions(&mut bench.admin, &monitored).await;
        let (tx, _, _) = daily_watch(&bench, 9000, at).await;
        assert!(matches!(tx.rollback().await, crate::RolledBack::Answered));
        assert_eq!(row_versions(&mut bench.admin, &monitored).await, unseeded);
        for n in [9001, 9002] {
            let (mut tx, _, write) = daily_watch(&bench, n, at).await;
            tx.save_monitor_state(&write, true).await.expect("first failure");
            tx.commit().await.expect("debouncing");
        }
        open_daily_watch(&bench, 9001, at + DAY).await.commit().await.expect("first watch");
        let partial = row_versions(&mut bench.admin, &monitored).await;
        // Reject only the second occurrence of the second watch, after its first rule recorded.
        must(
            &mut bench.admin,
            &format!(
                "ALTER TABLE app.rule_occurrences ADD CONSTRAINT fixture_fail
            CHECK (rule_id <> '{}') NOT VALID",
                second.id
            ),
        )
        .await;
        let error = open_daily_watch(&bench, 9002, at + DAY).await.commit().await.expect_err("recording fails");
        assert_eq!(error.kind(), ErrorKind::Check);
        must(&mut bench.admin, "ALTER TABLE app.rule_occurrences DROP CONSTRAINT fixture_fail").await;
        assert_eq!(row_versions(&mut bench.admin, &monitored).await, partial);
        for (rule, expected) in [(&first, 1), (&second, 1), (&off, 0), (&other, 0)] {
            assert_eq!(bench.occurrences_of(&rule.id).await, expected);
        }
        open_daily_watch(&bench, 9002, at + DAY).await.commit().await.expect("retry");
        for (rule, expected) in [(&first, 2), (&second, 2), (&off, 0), (&other, 0)] {
            assert_eq!(bench.occurrences_of(&rule.id).await, expected);
        }
        assert_eq!(row_versions(&mut bench.admin, &preserved).await, before);
        bench.end().await;
    });
}

#[test]
fn mt_131_daily_services_cleanup_waits_for_a_new_monitor() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        bench.write_services(1).await.commit().await.expect("services");
        let at = super::T0 + DAY;
        let (mut tx, _, write) = daily_watch(&bench, 9001, at).await;
        let mut cleanup = bench.services_tx().await;
        let device = bench.device.clone();
        let revoke = tokio::spawn(async move {
            cleanup.revoke_device(&device, at + 1).await.expect("revoke");
            cleanup.commit().await.expect("cleanup");
        });
        until_waiting(&bench.db, 1).await;
        tx.save_monitor_state(&write, true).await.expect("debouncing");
        tx.commit().await.expect("commit watch");
        daily_result(revoke).await;
        assert_eq!(count(&mut bench.admin, &format!(
            "SELECT count(*) FROM app.monitor_states WHERE id = '{}' AND phase = 'healthy' AND stale_due_at IS NULL",
            write.id)).await, 1);
        bench.end().await;
    });
}

#[test]
fn mt_131_daily_services_refreshes_the_incident_after_an_acknowledgement() {
    run(async {
        let Some(mut bench) = Bench::new().await else { return };
        let at = super::T0 + DAY;
        let rule = bench.create(1, &definition("service", RuleTrigger::Alert(AlertKind::ServiceState)), MONDAY).await;
        bench.write_services(1).await.commit().await.expect("services");
        let (mut tx, _, first) = daily_watch(&bench, 9001, at).await;
        tx.save_monitor_state(&first, true).await.expect("first failure");
        tx.commit().await.expect("debouncing");
        open_daily_watch(&bench, 9001, at + DAY).await.commit().await.expect("opening");

        let (mut tx, mut watch, mut write) = daily_watch(&bench, 9001, at + 2 * DAY).await;
        tx.lock_service_incident(&mut watch).await.expect("active incident");
        write.phase = MonitorPhase::Recovering;
        write.alert_id = watch.alert_id;
        write.consecutive_fail = 0;
        write.first_fail_at_ms = None;
        write.consecutive_ok = 1;
        write.first_ok_at_ms = write.last_observed_at_ms;
        write.last_sample_failing = Some(false);
        tx.save_monitor_state(&write, true).await.expect("first healthy");
        tx.commit().await.expect("recovering");

        let now = at + 3 * DAY;
        let (mut tx, mut record, mut recovered) = daily_watch(&bench, 9001, now).await;
        assert_eq!(record.phase, MonitorPhase::Recovering);
        assert_eq!(record.consecutive_ok, 1);
        assert_eq!(record.last_observation_key, write.last_observation_key);
        assert_eq!(record.stale_due_at_ms, write.stale_due_at_ms);
        assert_eq!(record.alert_state, Some(AlertState::Open));
        assert_eq!(record.alert_last_event_seq, 1);
        let alert = record.alert_id.clone().expect("active");
        let mut ack = bench.services_tx().await;
        assert_eq!(
            ack.lock_service_incident(&mut record).await.expect_err("monitor belongs to the reader").kind(),
            ErrorKind::LockOrder
        );
        assert!(matches!(
            ack.acknowledge_alert(&id(ADMIN), &alert, None, now).await.expect("acknowledge"),
            crate::AcknowledgeOutcome::Acknowledged(_)
        ));
        let refresh = tokio::spawn(async move {
            tx.lock_service_incident(&mut record).await.expect("lock active incident");
            (tx, record)
        });
        until_waiting(&bench.db, 1).await;
        ack.commit().await.expect("commit acknowledgement");

        let (mut tx, record) = daily_result(refresh).await;
        assert_eq!(record.alert_last_event_seq, 2);
        assert_eq!(record.alert_state, Some(AlertState::Acknowledged));
        let mut event =
            alert_event(&bench.tenant, &alert, record.alert_last_event_seq + 1, AlertEventKind::Recovered, now);
        event.state_after = AlertState::Resolved;
        event.severity = AlertSeverity::High;
        tx.apply_alert_transition(
            &AlertTransitionWrite::Resolve {
                alert_id: alert.clone(),
                reason: AlertResolvedReason::Recovered,
                schedule_notify_at_ms: Some(now),
                clear_notify: false,
                delivery_watermark_seq: record.alert_delivery_watermark_seq,
                opened_or_reopened_seq: 0,
            },
            &[event],
            now,
        )
        .await
        .expect("resolve");
        recovered.phase = MonitorPhase::Healthy;
        recovered.consecutive_fail = 0;
        recovered.first_fail_at_ms = None;
        recovered.last_sample_failing = Some(false);
        recovered.last_resolved_alert_id = Some(alert.clone());
        recovered.last_resolved_at_ms = Some(now);
        recovered.last_resolved_reason = Some(AlertResolvedReason::Recovered);
        recovered.stale_due_at_ms = None;
        tx.save_monitor_state(&recovered, true).await.expect("healthy");
        tx.commit().await.expect("recovery");
        assert_eq!(bench.occurrences_of(&rule.id).await, 1);

        let (mut tx, _, mut pending) = daily_watch(&bench, 9001, now + 1).await;
        pending.last_resolved_alert_id = Some(alert.clone());
        pending.last_resolved_at_ms = Some(now);
        pending.last_resolved_reason = Some(AlertResolvedReason::Recovered);
        tx.save_monitor_state(&pending, true).await.expect("first failure after recovery");
        tx.commit().await.expect("debouncing again");

        let (mut tx, mut watch, mut opened) = daily_watch(&bench, 9001, now + MINUTE).await;
        assert_eq!(watch.consecutive_fail, 1);
        assert_eq!(watch.last_resolved_alert_id.as_ref(), Some(&alert));
        // A join from before a wait can miss the incident entirely. Its sequence must be read again.
        watch.last_resolved_event_seq = 0;
        tx.lock_service_incident(&mut watch).await.expect("reopen target");
        assert_eq!(watch.last_resolved_event_seq, 3);
        let mut event = alert_event(
            &bench.tenant,
            &alert,
            watch.last_resolved_event_seq + 1,
            AlertEventKind::Reopened,
            now + MINUTE,
        );
        event.severity = AlertSeverity::High;
        tx.apply_alert_transition(
            &AlertTransitionWrite::Reopen {
                alert_id: alert.clone(),
                severity: event.severity,
                title: "Missing service".to_owned(),
                detail_json: "{}".to_owned(),
                flapping: false,
                flapping_since_ms: None,
                notify_due_at_ms: Some(now + MINUTE),
            },
            &[event],
            now + MINUTE,
        )
        .await
        .expect("reopen");
        opened.phase = MonitorPhase::Open;
        opened.alert_id = Some(alert.clone());
        opened.consecutive_fail = 0;
        opened.first_fail_at_ms = None;
        tx.save_monitor_state(&opened, true).await.expect("open");
        tx.commit().await.expect("reopened");
        assert_eq!(bench.occurrences_of(&rule.id).await, 2);
        assert_eq!(
            texts(
                &mut bench.admin,
                &format!("SELECT event_kind FROM app.alert_events WHERE alert_id = '{alert}' ORDER BY seq")
            )
            .await,
            ["opened", "acknowledged", "recovered", "reopened"]
        );
        bench.end().await;
    });
}

#[test]
fn mt_148_7_mt_153_3_exact_batch_multiples_close_immediately_without_becoming_missed_or_cancelled() {
    run(async {
        for total in [99u32, 100, 101, 200] {
            let Some(mut bench) = Bench::new().await else { return };
            // Fixture already includes 1 Windows device (`bench.device`), so add `total - 1` more.
            bench.devices(total - 1).await;
            let rule = bench.create(1, &nightly(), MONDAY).await;
            let now = MONDAY + 2 * HOUR;
            bench.record(&rule.id, 100, now).await;

            let expected_batches: Vec<(usize, bool)> = match total {
                99 => vec![(99, true)],
                100 => vec![(100, true)],
                101 => vec![(100, false), (1, true)],
                200 => vec![(100, false), (100, true)],
                _ => unreachable!(),
            };

            let mut first_job = 1_000u32;
            for (batch_idx, &(expected_jobs, expected_closed)) in expected_batches.iter().enumerate() {
                let mut tx = bench.tx().await;
                let RuleRunStep::Ready(run) = tx.begin_rule_run(&new_id(100), now).await.expect("begin run") else {
                    panic!("total={total} batch={batch_idx}: expected Ready");
                };
                assert!(
                    run.devices() <= usize::try_from(crate::RULE_BATCH_DEVICES).expect("batch"),
                    "total={total} batch={batch_idx}: never lock > 100 devices"
                );
                let outcome = tx.make_rule_jobs(&run, &job_ids(first_job, &run), now).await.expect("make jobs");
                first_job += 500;
                tx.commit().await.expect("commit batch");
                assert!(
                    matches!(outcome, RuleRunOutcome::Made { ref jobs, closed } if jobs.len() == expected_jobs && closed == expected_closed),
                    "total={total} batch={batch_idx}: got {outcome:?}, expected ({expected_jobs}, closed={expected_closed})"
                );
            }

            assert_eq!(bench.jobs_of(&rule.id).await, i64::from(total), "total={total}");
            assert_eq!(bench.status(100).await, "dispatched", "total={total}");
            assert_eq!(bench.counts(100).await, format!("{total}/{total}/0/0"), "total={total}");
            assert_eq!(
                count(
                    &mut bench.admin,
                    &format!(
                        "SELECT count(*) FROM app.rule_occurrences WHERE id = '{}' AND closed_at IS NOT NULL",
                        new_id(100)
                    )
                )
                .await,
                1,
                "total={total}: closed_at must be set immediately"
            );
            assert_eq!(
                count(
                    &mut bench.admin,
                    &format!(
                        "SELECT count(*) FROM app.audit_events
                         WHERE action = 'rule.occurrence' AND target_id = '{}'
                           AND detail->>'status' = 'dispatched'
                           AND detail->>'devices_considered' = '{total}' AND detail->>'jobs_made' = '{total}'",
                        rule.id.as_str()
                    )
                )
                .await,
                1,
                "total={total}: exactly one dispatched audit entry with exact counts"
            );

            // Advancing `now` to `deadline_at` and running a follow-up sweep must NOT flip it to `missed`.
            let deadline_ms = now + 4 * HOUR;
            assert_eq!(bench.dispatch(100, 90_000, deadline_ms).await, Dispatched::Nothing, "total={total}");
            assert_eq!(bench.status(100).await, "dispatched", "total={total}: must not become missed");

            // Disabling the rule right after must NOT flip the already-dispatched occurrence to `cancelled`.
            let _ = bench.save(&rule, false, &id(ADMIN), now + MINUTE).await;
            assert_eq!(bench.dispatch(100, 95_000, now + 2 * MINUTE).await, Dispatched::Nothing, "total={total}");
            assert_eq!(bench.status(100).await, "dispatched", "total={total}: must not become cancelled");

            bench.end().await;
        }
    });
}
