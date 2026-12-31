//! The rollouts of the agent's releases against PostgreSQL (`MT-190` to `MT-193`; `UP-29`, `UP-32` to `UP-41`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{AgentInfo, UpdateState, UpdateStatus};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use sqlx::PgConnection;

use super::{ADMIN, ADMIN_SESSION, T0, count, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::TakenRequests;
use crate::cross_tenant::Claimed;
use crate::testing::{TestDatabase, run, waiting_for_a_lock};
use crate::{
    AsidePc, CommitUpdateStatusOutcome, Db, ErrorKind, Hold, NewRollout, Offer, Offering, PassedOver, PlatformTx,
    RolloutProgram, RolloutReach, RolloutState, RolloutTimes, SetAside, StartedRollout, SuperAdminView, TargetFilter,
    TargetState, TenantScope, open_rollout, rollout_places, rollout_tally,
};

const X64: &str = "x86_64-pc-windows-msvc";
const ARM: &str = "aarch64-pc-windows-msvc";
const OLD: Version = Version::new(1, 2, 0);
const NEW: Version = Version::new(1, 3, 0);
const HOUR: u64 = 3_600_000;

/// A PC of a test: its tenant, its number, its ring and what its agent is.
struct Made {
    tenant: u8,
    n: u32,
    ring: &'static str,
}

struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    ids: u32,
    times: RolloutTimes,
}

fn scope(tenant: u8) -> TenantScope {
    let tenant = id(&fixture_id(tenant, 1));
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope")
}

fn pc(n: u32) -> Id {
    new_id(50_000 + n)
}

fn programs() -> BTreeMap<String, RolloutProgram> {
    let program = |bytes: &[u8]| RolloutProgram { sha256: Sha256Hex::of(bytes), min_version: Version::new(1, 0, 0) };
    BTreeMap::from([(X64.to_owned(), program(b"x64")), (ARM.to_owned(), program(b"arm"))])
}

fn said(state: UpdateState, reason: Option<&str>) -> UpdateStatus {
    UpdateStatus { version: NEW, state, reason: reason.map(str::to_owned) }
}

impl World {
    /// Two tenants whose own fixture PCs have no agent any more, and these PCs on the old version.
    async fn start(pcs: &[Made]) -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        must(&mut admin, "UPDATE app.devices SET agent_removed_at = now(); DELETE FROM app.agent_rollout_targets")
            .await;
        for made in pcs {
            let sql = format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, ring, enrolled_at, hostname, agent_version,
                                          agent_target, agent_updates, last_seen_at)
                 SELECT '{}', tenant_id, id, '{}', now(), 'pc-{}', '{OLD}', '{X64}', true,
                        'epoch'::timestamptz + {T0} * interval '1 millisecond'
                 FROM app.sites WHERE tenant_id = '{}'",
                pc(made.n).as_str(),
                made.ring,
                made.n,
                fixture_id(made.tenant, 1),
            );
            must(&mut admin, &sql).await;
        }
        let db = database.connect(4).await;
        Some(Self { database, admin, db, ids: 0, times: RolloutTimes::default() })
    }

    async fn begin(&self) -> PlatformTx {
        let mut tx = PlatformTx::begin(&self.db).await.expect("begin");
        tx.lock_platform_state().await.expect("the platform's row");
        tx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("the actor").expect("a session");
        tx
    }

    async fn try_start(&mut self, n: u32, version: Version, now_ms: u64) -> StartedRollout {
        let (rollout, programs) = (new_id(n), programs());
        let new = NewRollout {
            id: &rollout,
            version,
            programs: &programs,
            waiting_ms: 24 * HOUR,
            reason: "the autumn release",
            by: &id(ADMIN),
            now_ms,
        };
        let mut tx = self.begin().await;
        let ids = &mut self.ids;
        let mut next = || {
            *ids += 1;
            Some(new_id(70_000 + *ids))
        };
        let started = tx.start_rollout(&new, &self.times, &mut next).await.expect("no error");
        if matches!(started, StartedRollout::Started(_)) {
            tx.commit().await.expect("commit");
        }
        started
    }

    async fn reach(&mut self, n: u32) -> RolloutReach {
        match self.try_start(n, NEW, T0).await {
            StartedRollout::Started(reach) => reach,
            other => panic!("{other:?}"),
        }
    }

    async fn offer(&self, tenant: u8, n: u32, now_ms: u64, has_place: bool) -> Offering {
        let rollout = open_rollout(&self.db).await.expect("read").expect("an open rollout");
        let mut tx = scope(tenant).begin(&self.db).await.expect("begin");
        let is_in_store = |_: &Sha256Hex, _: &crate::Pc| true;
        let offer =
            Offer { hello_at_ms: now_ms - HOUR, is_connected: &|| true, has_place, is_in_store: &is_in_store, now_ms };
        let offering = tx.offer_release(&rollout.id, &pc(n), &offer, &self.times).await.expect("no error");
        tx.commit().await.expect("commit");
        offering
    }

    async fn hello(&self, tenant: u8, n: u32, version: Version, speaks: bool) {
        let mut tx = scope(tenant).begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        tx.record_hello_policy(&pc(n), &BTreeMap::new(), None, [0; 32]).await.expect("held");
        let agent = AgentInfo { version, target: X64.to_owned() };
        tx.record_hello_name(&pc(n), &format!("pc-{n}"), &agent, speaks, TakenRequests::default())
            .await
            .expect("stored");
        tx.rollout_heard_hello(&pc(n), version, speaks).await.expect("heard");
        tx.commit().await.expect("commit");
    }

    async fn status(&mut self, tenant: u8, n: u32, status: &UpdateStatus, answers: Option<&Id>, now_ms: u64) -> bool {
        self.ids += 1;
        let mut tx = scope(tenant).begin(&self.db).await.expect("begin");
        tx.hold_rollout_for_status(status).await.expect("held");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let outcome = tx
            .commit_update_status(&new_id(80_000 + self.ids), &pc(n), status, answers, &self.times, now_ms)
            .await
            .expect("no error");
        tx.commit().await.expect("commit");
        outcome == CommitUpdateStatusOutcome::Stored
    }

    async fn installs(&mut self, tenant: u8, n: u32, now_ms: u64) {
        self.hello(tenant, n, NEW, true).await;
        assert!(self.status(tenant, n, &said(UpdateState::Installed, None), None, now_ms).await);
    }

    async fn seen(&mut self, n: u32, at_ms: u64) {
        let sql = format!(
            "UPDATE app.devices SET last_seen_at = 'epoch'::timestamptz + {at_ms} * interval '1 millisecond'
             WHERE id = '{}'",
            pc(n).as_str()
        );
        must(&mut self.admin, &sql).await;
    }

    /// The state of a PC in the rollout `n`.
    async fn state(&mut self, rollout: u32, n: u32) -> String {
        let sql = format!(
            "SELECT state || coalesce(' ' || reason, '') || ' ' || offers FROM app.agent_rollout_targets
             WHERE rollout_id = '{}' AND device_id = '{}'",
            new_id(rollout).as_str(),
            pc(n).as_str()
        );
        super::text(&mut self.admin, &sql).await
    }

    async fn may_open(&self, rollout: u32, next: DeviceRing, now_ms: u64) -> bool {
        rollout_tally(&self.db, &new_id(rollout), &self.times, now_ms).await.expect("a tally").may_open(next)
    }

    async fn set_aside(&self, rollout: u32, pcs: &[AsidePc], now_ms: u64) -> SetAside {
        let mut tx = self.begin().await;
        tx.lock_rollout(&new_id(rollout)).await.expect("locked").expect("a rollout");
        let done = tx
            .set_pcs_aside(&new_id(rollout), pcs, "it is in a drawer", &id(ADMIN), &self.times, now_ms)
            .await
            .expect("no error");
        if done == SetAside::Done {
            tx.commit().await.expect("commit");
        }
        done
    }

    async fn end(self) {
        self.db.close().await;
        drop(self.admin);
        self.database.destroy().await;
    }
}

fn aside(tenant: u8, n: u32, state: TargetState, cause: Option<&str>) -> AsidePc {
    AsidePc { tenant: id(&fixture_id(tenant, 1)), device: pc(n), state, cause: cause.map(str::to_owned) }
}

const fn made(tenant: u8, n: u32, ring: &'static str) -> Made {
    Made { tenant, n, ring }
}

#[test]
fn up_32_mt_190_a_start_freezes_every_pc_of_every_tenant_with_its_ring() {
    run(async {
        let pcs = [
            made(1, 1, "canary"),
            made(1, 2, "standard"),
            made(1, 3, "standard"),
            made(2, 4, "critical"),
            made(2, 5, "critical"),
            made(2, 6, "standard"),
            made(2, 7, "standard"),
            made(2, 8, "standard"),
        ];
        let Some(mut world) = World::start(&pcs).await else { return };
        let of = |n: u32| pc(n).as_str().to_owned();
        let tenant = fixture_id(2, 1);
        let sql = format!(
            "UPDATE app.devices SET agent_version = '{NEW}' WHERE id = '{}';
             UPDATE app.devices SET agent_version = '1.4.0' WHERE id = '{}';
             UPDATE app.devices SET agent_updates = false WHERE id = '{}';
             UPDATE app.devices SET agent_target = NULL, agent_updates = NULL WHERE id = '{}';
             UPDATE app.devices SET revoked_at = now() WHERE id = '{}';
             INSERT INTO app.device_updates (id, tenant_id, device_id, barred_version)
                 VALUES (gen_random_uuid(), '{tenant}', '{}', '{{1,3,0}}')",
            of(2),
            of(3),
            of(4),
            of(5),
            of(6),
            of(7),
        );
        must(&mut world.admin, &sql).await;

        // The preview says the same and writes nothing.
        let mut tx = PlatformTx::begin_read(&world.db).await.expect("begin");
        let preview = tx.rollout_reach(&id(ADMIN), NEW, &programs()).await.expect("a preview");
        drop(tx);
        let reach = world.reach(1).await;
        // `UP-44`: only the look before a start names the PCs that would get the version.
        assert_eq!(preview.waiting, BTreeSet::from([pc(1), pc(5), pc(8)]));
        assert!(reach.waiting.is_empty());
        assert_eq!((&preview.targets, &preview.passed_over), (&reach.targets, &reach.passed_over));
        assert_eq!(reach.of(DeviceRing::Canary, TargetState::Waiting), 1);
        assert_eq!(reach.of(DeviceRing::Standard, TargetState::Installed), 1);
        assert_eq!(reach.of(DeviceRing::Standard, TargetState::RolledBack), 1);
        assert_eq!(reach.of(DeviceRing::Standard, TargetState::Waiting), 1);
        assert_eq!(reach.of(DeviceRing::Critical, TargetState::Waiting), 1, "nothing was heard of it yet");
        assert_eq!(reach.passed_over, BTreeMap::from([(PassedOver::Newer, 1), (PassedOver::ByHand, 1)]));
        for (n, state) in [
            (1, "waiting 0"),
            (2, "installed 0"),
            (3, "passed_over newer 0"),
            (4, "passed_over by_hand 0"),
            (5, "waiting 0"),
            (7, "rolled_back 0"),
        ] {
            assert_eq!(world.state(1, n).await, state);
        }
        let rows = "SELECT count(*) FROM app.agent_rollout_targets";
        assert_eq!(count(&mut world.admin, rows).await, 7, "a revoked PC is in no rollout");

        // A ring that is changed, and a PC that comes later, change nothing.
        must(&mut world.admin, "UPDATE app.devices SET ring = 'canary'").await;
        let canaries = "SELECT count(*) FROM app.agent_rollout_targets WHERE ring = 'canary'";
        assert_eq!(count(&mut world.admin, canaries).await, 1);

        // Only one at a time, whatever it is for.
        assert_eq!(world.try_start(2, Version::new(1, 5, 0), T0 + 1).await, StartedRollout::AnotherIsOpen);
        let second = "INSERT INTO app.agent_rollouts
                          (id, version, programs, state, waiting_ms, reason, started_by, started_at, changed_at)
                      SELECT gen_random_uuid(), version, programs, 'paused', 0, reason, started_by, now(), now()
                      FROM app.agent_rollouts WHERE state = 'running'";
        let refused = super::exec(&mut world.admin, second).await.expect_err("a second one is open");
        assert_eq!(sqlstate(&refused), "23505");
        world.end().await;
    });
}

#[test]
fn up_32_it_does_not_start_without_a_canary() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(1, 2, "standard")]).await else { return };
        let bar = format!(
            "INSERT INTO app.device_updates (id, tenant_id, device_id, barred_version)
             VALUES (gen_random_uuid(), '{}', '{}', '{{1,3,0}}')",
            fixture_id(1, 1),
            pc(1).as_str()
        );
        must(&mut world.admin, &bar).await;
        assert_eq!(world.try_start(1, NEW, T0).await, StartedRollout::NoCanary);
        assert_eq!(open_rollout(&world.db).await.expect("read"), None);
        // A higher release is the cure.
        assert!(matches!(world.try_start(2, Version::new(1, 3, 1), T0).await, StartedRollout::Started(_)));
        world.end().await;
    });
}

#[test]
fn up_33_a_ring_opens_only_when_every_pc_before_it_has_passed() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(2, 3, "standard"), made(1, 4, "critical")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let (standard, critical) = (DeviceRing::Standard, DeviceRing::Critical);
        assert!(!world.may_open(1, standard, T0 + HOUR).await, "nobody was asked");
        for (tenant, n) in [(1, 1), (2, 2)] {
            let Offering::Offer(sha256) = world.offer(tenant, n, T0 + HOUR, true).await else { panic!("no offer") };
            assert_eq!(sha256, Sha256Hex::of(b"x64"));
        }
        assert_eq!(world.offer(2, 3, T0 + HOUR, true).await, Offering::Nothing(false), "its ring is closed");
        let installed = T0 + 2 * HOUR;
        world.installs(1, 1, installed).await;
        world.installs(2, 2, installed).await;
        // Seen on the version, but not for long enough. Each alone holds the ring up.
        let after = installed + 24 * HOUR;
        world.seen(1, after).await;
        world.seen(2, after - 1).await;
        assert!(!world.may_open(1, standard, after).await, "one is stale");
        world.seen(2, after).await;
        assert!(world.may_open(1, standard, after).await);
        assert!(!world.may_open(1, critical, after).await, "a PC of the ring before it waits");
        // What is known is too old after 7 days without a sign.
        assert!(world.may_open(1, standard, after + 7 * 24 * HOUR).await);
        assert!(!world.may_open(1, standard, after + 7 * 24 * HOUR + 1).await);

        // An older package was put there, and no `hello` told the rollout.
        for (version, may) in [("1.2.9", false), ("what is this", false), ("1.10.0", true), ("1.3.0", true)] {
            let sql = format!("UPDATE app.devices SET agent_version = '{version}' WHERE id = '{}'", pc(2).as_str());
            must(&mut world.admin, &sql).await;
            assert_eq!(world.may_open(1, standard, after).await, may, "{version}");
        }

        // Every other state of one PC holds it up.
        for state in ["waiting", "offered", "failed", "refused", "missing", "rolled_back", "went_back"] {
            let sql = format!(
                "UPDATE app.agent_rollout_targets
                 SET state = '{state}', offered_at = 'epoch'::timestamptz + {after} * interval '1 millisecond',
                     asked_at = now()
                 WHERE device_id = '{}'",
                pc(2).as_str()
            );
            must(&mut world.admin, &sql).await;
            assert!(!world.may_open(1, standard, after).await, "{state}");
            let tally = rollout_tally(&world.db, &new_id(1), &world.times, after).await.expect("a tally");
            assert_eq!(tally.is_stopped(), matches!(state, "rolled_back" | "went_back"), "{state}");
        }
        world.end().await;
    });
}

#[test]
fn up_33_a_broken_pc_that_is_enrolled_anew_still_stops_the_rollout() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(1, 2, "canary"), made(1, 3, "canary"), made(2, 4, "standard")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let after = T0 + 30 * HOUR;
        world.installs(1, 1, T0 + HOUR).await;
        world.seen(1, after).await;
        world.offer(1, 2, T0 + HOUR, true).await;
        world.hello(1, 2, OLD, true).await;
        world.status(1, 2, &said(UpdateState::RolledBack, Some("timeout_ack")), None, T0 + 2 * HOUR).await;
        assert_eq!(world.state(1, 2).await, "rolled_back timeout_ack 1");
        // Revoked, without its agent, or in an archived tenant: it holds the ring up as before.
        for gone in ["revoked_at = now()", "agent_removed_at = now()"] {
            must(&mut world.admin, &format!("UPDATE app.devices SET {gone} WHERE id = '{}'", pc(2).as_str())).await;
            // The third one never had an offer, and counts no more once it is gone.
            must(&mut world.admin, &format!("UPDATE app.devices SET {gone} WHERE id = '{}'", pc(3).as_str())).await;
            assert!(!world.may_open(1, DeviceRing::Standard, after).await);
        }
        let aside = [aside(1, 2, TargetState::RolledBack, Some("timeout_ack"))];
        assert_eq!(world.set_aside(1, &aside, after).await, SetAside::Done);
        assert!(world.may_open(1, DeviceRing::Standard, after).await);

        // The last canary that passed is revoked: it has passed. Without any that has, nobody's word opens a ring.
        must(&mut world.admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", pc(1).as_str()))
            .await;
        assert!(world.may_open(1, DeviceRing::Standard, after + 30 * 24 * HOUR).await);
        let undone =
            format!("UPDATE app.agent_rollout_targets SET state = 'failed' WHERE device_id = '{}'", pc(1).as_str());
        must(&mut world.admin, &undone).await;
        let last = [self::aside(1, 1, TargetState::Failed, None)];
        assert_eq!(world.set_aside(1, &last, after).await, SetAside::Done);
        assert!(!world.may_open(1, DeviceRing::Standard, after).await, "no canary has passed");
        world.end().await;
    });
}

#[test]
fn up_36_up_37_a_pc_that_went_back_stops_offers_of_every_tenant() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(2, 3, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let at = T0 + HOUR;
        assert!(matches!(world.offer(1, 1, at, true).await, Offering::Offer(_)));
        assert!(matches!(world.offer(2, 2, at, true).await, Offering::Offer(_)));
        assert_eq!(world.offer(2, 3, at, false).await, Offering::Nothing(false), "no place");
        assert_eq!(rollout_places(&world.db, &world.times, at).await.expect("places"), 2);

        world.status(1, 1, &said(UpdateState::RolledBack, Some("exited")), None, at).await;
        assert_eq!(rollout_places(&world.db, &world.times, at).await.expect("places"), 1);
        assert_eq!(world.offer(2, 3, at, true).await, Offering::Stopped);
        // `UP-38`: what is out is not sent again either.
        assert_eq!(world.offer(2, 2, at + 2 * HOUR, true).await, Offering::Stopped);
        let word = [aside(1, 1, TargetState::RolledBack, Some("exited"))];
        assert_eq!(world.set_aside(1, &word, at).await, SetAside::Done);
        assert!(matches!(world.offer(2, 3, at, true).await, Offering::Offer(_)));
        assert!(matches!(world.offer(2, 2, at + 2 * HOUR, true).await, Offering::Repeat(_)));
        // The one with the bar is offered nothing, by nobody's word (`UP-27`).
        assert_eq!(world.offer(1, 1, at + 48 * HOUR, true).await, Offering::Nothing(false));

        // A pause holds everything, and so does an end.
        for state in [RolloutState::Paused, RolloutState::Ended] {
            let mut tx = world.begin().await;
            tx.lock_rollout(&new_id(1)).await.expect("locked");
            tx.set_rollout_state(&new_id(1), state, Some(&id(ADMIN)), at).await.expect("set");
            tx.commit().await.expect("commit");
            let mut tx = scope(2).begin(&world.db).await.expect("begin");
            let in_store = |_: &Sha256Hex, _: &crate::Pc| true;
            let offer = Offer {
                hello_at_ms: at,
                is_connected: &|| true,
                has_place: true,
                is_in_store: &in_store,
                now_ms: at + 9 * HOUR,
            };
            let nothing = tx.offer_release(&new_id(1), &pc(3), &offer, &world.times).await.expect("no error");
            assert!(matches!(nothing, Offering::Nothing(_) | Offering::Stopped), "{state:?}");
        }
        // `UP-29`: the places of a rollout that ended are held as before, for 8 hours each.
        assert_eq!(rollout_places(&world.db, &world.times, at + 2 * HOUR).await.expect("places"), 2);
        assert_eq!(rollout_places(&world.db, &world.times, at + 8 * HOUR).await.expect("places"), 0);
        world.end().await;
    });
}

#[test]
fn q_180_up_36_setting_aside_a_connection_rollback_keeps_other_tenants_stopped() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(2, 3, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let at = T0 + HOUR;
        assert!(matches!(world.offer(1, 1, at, true).await, Offering::Offer(_)));
        assert!(matches!(world.offer(2, 2, at, true).await, Offering::Offer(_)));
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, at + 1).await);
        assert_eq!(world.state(1, 1).await, "rolled_back timeout_connect 1");
        assert_eq!(world.offer(2, 3, at + 2, true).await, Offering::Stopped);

        let word = [aside(1, 1, TargetState::RolledBack, Some("timeout_connect"))];
        assert_eq!(world.set_aside(1, &word, at + 3).await, SetAside::Done);
        // Fresh connections read only what survived the commit.
        world.db.close().await;
        world.db = world.database.connect(4).await;
        let mut reading = scope(1).begin_read(&world.db).await.expect("begin");
        let update = reading.device_update(&pc(1)).await.expect("read");
        drop(reading);
        assert_eq!(update.barred, Some(NEW));
        assert_eq!(update.outcome.expect("outcome").status, back);
        let later = at + 2 * HOUR;
        let tally = rollout_tally(&world.db, &new_id(1), &world.times, later).await.expect("a tally");
        let fresh = world.offer(2, 3, later, true).await;
        let repeat = world.offer(2, 2, later, true).await;
        let states = (world.state(1, 3).await, world.state(1, 2).await);
        world.end().await;
        assert_eq!((fresh, repeat, tally.is_stopped()), (Offering::Stopped, Offering::Stopped, true));
        assert_eq!(states, ("waiting 0".to_owned(), "offered 1".to_owned()));
    });
}

#[test]
fn q_180_up_33_another_canary_cannot_prove_the_same_version_after_a_connection_rollback() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(2, 3, "standard")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
        world.installs(2, 2, T0 + HOUR).await;
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, T0 + 2 * HOUR).await);
        let word = [aside(1, 1, TargetState::RolledBack, Some("timeout_connect"))];
        assert_eq!(world.set_aside(1, &word, T0 + 3 * HOUR).await, SetAside::Done);
        let after = T0 + 25 * HOUR;
        world.seen(2, after).await;
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked");
        let tally = tx.tally_rollout(&new_id(1), &world.times, after).await.expect("count under lock");
        let _ = tx.rollback().await;
        let mut reading = PlatformTx::begin_read(&world.db).await.expect("begin");
        let view = reading.sa_rollout_tally(&id(ADMIN), &new_id(1), &world.times, after).await.expect("read");
        drop(reading);
        world.end().await;
        // The two GROUP BY queries need not return the same row order. Keep all cells, counts and flags.
        let canonical = |mut value: crate::Tally| {
            value.0.sort_unstable_by_key(|r| {
                (crate::policy::ring_str(r.ring), r.state, r.is_set_aside, r.has_passed, r.is_final, r.pcs)
            });
            value
        };
        let (view, tally) = (canonical(view), canonical(tally));
        assert_eq!(view, tally);
        assert!(tally.0.iter().any(|row| row.ring == DeviceRing::Canary && row.has_passed));
        assert!(!tally.may_open(DeviceRing::Standard));
        assert!(view.is_stopped());
    });
}

#[test]
fn q_248_up_40_a_late_connection_rollback_counts_even_when_the_pc_leaves_before_the_next_rollout() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        world.reach(1).await;
        let at = T0 + HOUR;
        assert!(matches!(world.offer(1, 1, at, true).await, Offering::Offer(_)));
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked");
        tx.set_rollout_state(&new_id(1), RolloutState::Ended, Some(&id(ADMIN)), at).await.expect("set");
        tx.commit().await.expect("commit");
        assert_eq!(open_rollout(&world.db).await.expect("read"), None);
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, at + 1).await);
        assert_eq!(world.state(1, 1).await, "rolled_back timeout_connect 1");
        // Only the ended rollout has this PC. Its individual bar cannot stop the new target.
        must(&mut world.admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", pc(1).as_str()))
            .await;
        assert!(matches!(world.try_start(2, NEW, at + 2).await, StartedRollout::Started(_)));
        let next = world.offer(2, 2, at + HOUR, true).await;
        let state = world.state(2, 2).await;
        world.end().await;
        assert_eq!(next, Offering::Stopped);
        assert_eq!(state, "waiting 0");
    });
}

#[test]
fn q_248_mt_179_a_connection_rollback_before_any_target_keeps_only_the_individual_bar() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, T0).await);
        let mut reading = scope(1).begin_read(&world.db).await.expect("begin");
        assert_eq!(reading.device_update(&pc(1)).await.expect("read").barred, Some(NEW));
        drop(reading);
        // UP-32 still applies. The later start is no proof that the PC was a target when it reported.
        assert!(matches!(world.try_start(1, NEW, T0 + 1).await, StartedRollout::Started(_)));
        assert_eq!(world.state(1, 1).await, "rolled_back 0");
        assert_eq!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Stopped);
        let word = [aside(1, 1, TargetState::RolledBack, None)];
        assert_eq!(world.set_aside(1, &word, T0 + HOUR).await, SetAside::Done);
        assert_eq!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Nothing(false));
        assert!(matches!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Offer(_)));
        world.end().await;
    });
}

#[test]
fn q_180_up_33_the_higher_version_has_to_pass_on_a_canary_of_its_own() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "standard")]).await else { return };
        world.reach(1).await;
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, T0 + HOUR).await);
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked");
        tx.set_rollout_state(&new_id(1), RolloutState::Ended, Some(&id(ADMIN)), T0 + 2 * HOUR).await.expect("set");
        tx.commit().await.expect("commit");

        let higher = Version::new(1, 3, 1);
        assert!(matches!(world.try_start(2, higher, T0 + 3 * HOUR).await, StartedRollout::Started(_)));
        let at = T0 + 4 * HOUR;
        assert_eq!(world.offer(2, 2, at, true).await, Offering::Nothing(false));
        assert!(matches!(world.offer(1, 1, at, true).await, Offering::Offer(_)));
        world.hello(1, 1, higher, true).await;
        let installed = UpdateStatus { version: higher, state: UpdateState::Installed, reason: None };
        assert!(world.status(1, 1, &installed, None, at + 1).await);
        let after = at + 1 + 24 * HOUR;
        world.seen(1, after - 1).await;
        assert!(!world.may_open(2, DeviceRing::Standard, after).await);
        world.seen(1, after).await;
        assert!(world.may_open(2, DeviceRing::Standard, after).await);
        world.end().await;
    });
}

#[test]
fn q_255_up_32_a_skip_and_a_bar_do_not_make_a_target_even_on_a_repeat() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        world.hello(1, 1, OLD, false).await;
        world.reach(1).await;
        assert_eq!(world.state(1, 1).await, "passed_over by_hand 0");
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        let at = T0 + HOUR;
        assert!(world.status(1, 1, &back, None, at).await);
        // UP-34 still applies. On a repeat even the reason can look like a target's.
        assert_eq!(world.state(1, 1).await, "rolled_back 0");
        assert!(world.status(1, 1, &back, None, at + 1).await);
        assert_eq!(world.state(1, 1).await, "rolled_back timeout_connect 0");
        assert_eq!(world.offer(2, 2, at + 2, true).await, Offering::Stopped);
        let word = [aside(1, 1, TargetState::RolledBack, Some("timeout_connect"))];
        assert_eq!(world.set_aside(1, &word, at + 3).await, SetAside::Done);
        assert_eq!(world.offer(1, 1, at + 4, true).await, Offering::Nothing(false));
        assert!(matches!(world.offer(2, 2, at + 4, true).await, Offering::Offer(_)));
        world.end().await;
    });
}

#[test]
fn q_255_up_34_a_later_skip_cannot_hide_a_target_of_an_ended_rollout() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        world.reach(1).await;
        assert_eq!(world.state(1, 1).await, "waiting 0");
        let at = T0 + HOUR;
        assert!(matches!(world.offer(1, 1, at, true).await, Offering::Offer(_)));
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked");
        tx.set_rollout_state(&new_id(1), RolloutState::Ended, Some(&id(ADMIN)), at).await.expect("set");
        tx.commit().await.expect("commit");
        world.hello(1, 1, OLD, false).await;
        assert!(matches!(world.try_start(2, NEW, at + 1).await, StartedRollout::Started(_)));
        assert_eq!(world.state(2, 1).await, "passed_over by_hand 0");
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, at + 2).await);
        let word = [aside(1, 1, TargetState::RolledBack, None)];
        assert_eq!(world.set_aside(2, &word, at + 3).await, SetAside::Done);
        let peer = world.offer(2, 2, at + HOUR, true).await;
        world.end().await;
        assert_eq!(peer, Offering::Stopped);
    });
}

#[test]
fn q_255_up_34_a_pc_that_became_a_target_counts_after_its_offer_went_missing() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        world.hello(1, 1, OLD, false).await;
        world.reach(1).await;
        assert_eq!(world.state(1, 1).await, "passed_over by_hand 0");
        world.hello(1, 1, OLD, true).await;
        assert_eq!(world.state(1, 1).await, "waiting 0");
        assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
        let late = T0 + 9 * HOUR;
        let missing = [aside(1, 1, TargetState::Missing, None)];
        assert_eq!(world.set_aside(1, &missing, late).await, SetAside::Done);
        assert_eq!(world.state(1, 1).await, "missing 1");
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, late + 1).await);
        let word = [aside(1, 1, TargetState::RolledBack, Some("timeout_connect"))];
        assert_eq!(world.set_aside(1, &word, late + 2).await, SetAside::Done);
        let peer = world.offer(2, 2, late + 3, true).await;
        world.end().await;
        assert_eq!(peer, Offering::Stopped);
    });
}

async fn end_rollout(world: &World, n: u32, at: u64) {
    let mut tx = world.begin().await;
    tx.lock_rollout(&new_id(n)).await.expect("locked");
    tx.set_rollout_state(&new_id(n), RolloutState::Ended, Some(&id(ADMIN)), at).await.expect("set");
    tx.commit().await.expect("commit");
}

#[test]
fn q_258_up_33_only_a_committed_higher_opening_counts_before_a_late_report() {
    run(async {
        for committed in [true, false] {
            let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(2, 3, "canary")];
            let Some(mut world) = World::start(&pcs).await else { return };
            let (failed, higher) = (Version::new(1, 9, 9), Version::new(1, 10, 0));
            assert!(matches!(world.try_start(1, failed, T0).await, StartedRollout::Started(_)));
            assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
            end_rollout(&world, 1, T0 + HOUR + 1).await;
            assert!(matches!(world.try_start(2, higher, T0 + HOUR + 2).await, StartedRollout::Started(_)));
            let waiting = [aside(1, 1, TargetState::Waiting, None), aside(2, 2, TargetState::Waiting, None)];
            assert_eq!(world.set_aside(2, &waiting, T0 + HOUR + 3).await, SetAside::Done);
            world.hello(2, 3, higher, true).await;
            let installed = UpdateStatus { version: higher, ..said(UpdateState::Installed, None) };
            assert!(world.status(2, 3, &installed, None, T0 + 2 * HOUR).await);
            let proof = T0 + 26 * HOUR;
            world.seen(3, proof).await;
            let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
            tx.lock_rollout(&new_id(2)).await.expect("locked");
            let tally = tx.tally_rollout(&new_id(2), &world.times, proof).await.expect("count under lock");
            assert!(tally.may_open(DeviceRing::Standard));
            tx.open_ring(&new_id(2), DeviceRing::Standard, proof).await.expect("open");
            if committed {
                tx.commit().await.expect("commit");
            } else {
                let _ = tx.rollback().await;
            }
            end_rollout(&world, 2, proof + 1).await;
            assert!(matches!(world.try_start(3, NEW, proof + 2).await, StartedRollout::Started(_)));
            let back = UpdateStatus { version: failed, ..said(UpdateState::RolledBack, Some("timeout_connect")) };
            assert!(world.status(1, 1, &back, None, proof + 3).await);
            let word = [aside(1, 1, TargetState::RolledBack, None)];
            assert_eq!(world.set_aside(3, &word, proof + 4).await, SetAside::Done);
            let peer = world.offer(2, 2, proof + HOUR, true).await;
            world.end().await;
            if committed {
                assert!(matches!(peer, Offering::Offer(_)));
            } else {
                assert_eq!(peer, Offering::Stopped);
            }
        }
    });
}

#[test]
fn up_33_up_36_a_later_ring_blocks_promotion_only_for_a_connection_rollback() {
    run(async {
        for (state, cause, offered, may_open) in [
            (UpdateState::Failed, "timeout_connect", true, true),
            (UpdateState::RolledBack, "timeout_ack", true, true),
            (UpdateState::RolledBack, "timeout_connect", false, true),
            (UpdateState::RolledBack, "timeout_connect", true, false),
        ] {
            let pcs = [made(1, 1, "critical"), made(2, 2, "canary")];
            let Some(mut world) = World::start(&pcs).await else { return };
            world.reach(1).await;
            if offered {
                // Simulate a critical target that already received an offer (e.g., after critical opened previously).
                must(
                    &mut world.admin,
                    &format!("UPDATE app.agent_rollout_targets SET offers = 1 WHERE device_id = '{}'", pc(1).as_str()),
                )
                .await;
            }
            world.installs(2, 2, T0 + HOUR).await;
            assert!(world.status(1, 1, &said(state, Some(cause)), None, T0 + 2 * HOUR).await);
            world.seen(2, T0 + 25 * HOUR).await;
            let tally = rollout_tally(&world.db, &new_id(1), &world.times, T0 + 25 * HOUR).await.expect("tally");
            world.end().await;
            assert_eq!(tally.is_stopped(), state == UpdateState::RolledBack);
            assert_eq!(tally.may_open(DeviceRing::Standard), may_open);
        }
    });
}

#[test]
fn q_254_up_36_a_lower_version_waits_for_a_proven_replacement_above_the_failed_version() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(2, 3, "canary"), made(2, 4, "standard")];
        let Some(mut world) = World::start(&pcs).await else { return };
        let (lower, failed, higher) = (NEW, Version::new(1, 3, 1), Version::new(1, 4, 0));
        assert!(matches!(world.try_start(1, failed, T0).await, StartedRollout::Started(_)));
        assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
        end_rollout(&world, 1, T0 + HOUR + 1).await;
        assert!(matches!(world.try_start(2, lower, T0 + 2 * HOUR).await, StartedRollout::Started(_)));
        let at = T0 + 3 * HOUR;
        assert!(matches!(world.offer(2, 3, at, true).await, Offering::Offer(_)));
        let back = UpdateStatus { version: failed, ..said(UpdateState::RolledBack, Some("timeout_connect")) };
        assert!(world.status(1, 1, &back, None, at + 1).await);
        assert_eq!(world.state(1, 1).await, "rolled_back timeout_connect 1");
        // Set aside the separate stop due to the reporting PC's bar on the lower version.
        let word = [aside(1, 1, TargetState::RolledBack, None)];
        assert_eq!(world.set_aside(2, &word, at + 2).await, SetAside::Done);
        let fresh = world.offer(2, 2, at + HOUR, true).await;
        let repeat = world.offer(2, 3, at + HOUR, true).await;
        let after = at + 26 * HOUR;
        for n in [2, 3] {
            world.installs(2, n, at + 2 * HOUR).await;
            world.seen(n, after).await;
        }
        let opens = world.may_open(2, DeviceRing::Standard, after).await;
        end_rollout(&world, 2, after + 1).await;

        // The higher release has a canary of its own. The other two are waiting and set aside.
        assert!(matches!(world.try_start(3, higher, after + 2).await, StartedRollout::Started(_)));
        let waiting = [aside(2, 2, TargetState::Waiting, None), aside(2, 3, TargetState::Waiting, None)];
        assert_eq!(world.set_aside(3, &waiting, after + 3).await, SetAside::Done);
        world.hello(1, 1, higher, true).await;
        let installed = UpdateStatus { version: higher, ..said(UpdateState::Installed, None) };
        assert!(world.status(1, 1, &installed, None, after + HOUR).await);
        let proof = after + 25 * HOUR;
        world.seen(1, proof - 1).await;
        assert!(!world.may_open(3, DeviceRing::Standard, proof).await);
        world.seen(1, proof).await;
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(3)).await.expect("locked");
        let tally = tx.tally_rollout(&new_id(3), &world.times, proof).await.expect("count under lock");
        assert!(tally.may_open(DeviceRing::Standard));
        tx.open_ring(&new_id(3), DeviceRing::Standard, proof).await.expect("open");
        tx.commit().await.expect("commit");
        end_rollout(&world, 3, proof + 1).await;

        // The lower version must still meet its own waiting time. The failed one stays stopped.
        assert!(matches!(world.try_start(4, lower, proof + 2).await, StartedRollout::Started(_)));
        assert!(!world.may_open(4, DeviceRing::Standard, proof + HOUR).await);
        let later = proof + 26 * HOUR;
        for n in [2, 3] {
            world.seen(n, later).await;
        }
        assert!(world.may_open(4, DeviceRing::Standard, later).await);
        end_rollout(&world, 4, later + 1).await;
        assert!(matches!(world.try_start(5, failed, later + 2).await, StartedRollout::Started(_)));
        let same = world.offer(2, 2, later + HOUR, true).await;
        world.end().await;
        assert_eq!((fresh, repeat, opens, same), (Offering::Stopped, Offering::Stopped, false, Offering::Stopped));
    });
}

#[test]
fn mt_190_up_36_a_repeat_can_supply_only_the_new_mark() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        // MT-192 also guards a lookup that finds no open rollout.
        for shared in [false, true] {
            let mut tx = scope(1).begin(&world.db).await.expect("begin");
            if shared {
                tx.hold_open_rollout().await.expect("ordinary lookup");
            }
            tx.lock_tenant(Hold::Shared).await.expect("tenant");
            let refused = tx.commit_update_status(&new_id(90_001), &pc(1), &back, None, &world.times, T0).await;
            assert_eq!(refused.expect_err("missing guard").kind(), ErrorKind::LockOrder);
        }
        assert!(world.status(1, 1, &back, None, T0).await);
        assert!(matches!(world.try_start(1, NEW, T0 + 1).await, StartedRollout::Started(_)));
        let word = [aside(1, 1, TargetState::RolledBack, None)];
        assert_eq!(world.set_aside(1, &word, T0 + 2).await, SetAside::Done);
        let marks = "SELECT count(*) FROM app.agent_rollout_targets WHERE connection_rollback";
        assert_eq!(count(&mut world.admin, marks).await, 0);
        must(&mut world.admin, &format!("UPDATE app.devices SET agent_version = NULL WHERE id = '{}'", pc(1).as_str()))
            .await;
        // SR-014 (`offers == 0`): repeating without an offer must NOT fabricate `connection_rollback = true`.
        assert!(!world.status(1, 1, &back, None, T0 + 3).await);
        assert_eq!(count(&mut world.admin, marks).await, 0);
        // Once the target actually has `offers = 1` (e.g., offered before a repeat arrived with unreadable agent_version),
        // the repeat commits ONLY the new `connection_rollback` mark and keeps the original outcome timestamp.
        must(
            &mut world.admin,
            &format!("UPDATE app.agent_rollout_targets SET offers = 1 WHERE device_id = '{}'", pc(1).as_str()),
        )
        .await;
        assert!(world.status(1, 1, &back, None, T0 + 4).await);
        assert!(!world.status(1, 1, &back, None, T0 + 5).await);
        assert_eq!(world.state(1, 1).await, "rolled_back 1");
        let mut read = scope(1).begin_read(&world.db).await.expect("begin");
        let last = read.device_update(&pc(1)).await.expect("read").outcome.expect("outcome");
        drop(read);
        assert_eq!((last.status, last.reported_at_ms), (back, T0));
        assert_eq!(count(&mut world.admin, marks).await, 1);
        assert!(world.status(1, 1, &said(UpdateState::Failed, Some("download")), None, T0 + 6).await);
        assert_eq!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Stopped);
        world.end().await;
    });
}

#[test]
fn mt_44_up_36_an_empty_tally_still_checks_authority_and_the_version() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        world.reach(1).await;
        assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        assert!(world.status(1, 1, &back, None, T0 + HOUR + 1).await);
        end_rollout(&world, 1, T0 + HOUR + 2).await;
        for n in [1, 2] {
            must(
                &mut world.admin,
                &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", pc(n).as_str()),
            )
            .await;
            if n == 1 {
                assert!(matches!(world.try_start(2, NEW, T0 + HOUR + 3).await, StartedRollout::Started(_)));
            }
        }
        let worker = rollout_tally(&world.db, &new_id(2), &world.times, T0 + 2 * HOUR).await.expect("worker");
        assert!(worker.0.is_empty() && worker.is_stopped());
        let mut read = PlatformTx::begin_read(&world.db).await.expect("begin");
        let view = read.sa_rollout_tally(&id(ADMIN), &new_id(2), &world.times, T0 + 2 * HOUR).await.expect("operator");
        assert_eq!(view, worker);
        let denied = read.sa_rollout_tally(&id(&fixture_id(1, 0x40)), &new_id(2), &world.times, T0 + 2 * HOUR).await;
        assert_eq!(denied.expect_err("no super_admin").kind(), ErrorKind::Denied);
        drop(read);
        world.end().await;
    });
}

#[test]
fn mt_192_up_36_a_connection_rollback_waits_for_a_start_and_for_the_open_rollout() {
    async fn bounded<T>(future: impl Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(15), future).await.expect("rollout lock timeout")
    }

    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(2, 2, "canary")]).await else { return };
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));
        let mut start = PlatformTx::begin(&world.db).await.expect("begin");
        start.lock_platform_state().await.expect("platform");
        let mut report = scope(1).begin(&world.db).await.expect("begin");
        let pending = tokio::spawn(async move {
            report.hold_rollout_for_status(&back).await.expect("held");
            (report, back)
        });
        bounded(until_waiting(&world.db, 1)).await;
        assert_eq!(crate::testing::waiting_at(&world.db, "FROM app.platform_state").await, 1);
        let _ = start.rollback().await;
        let (report, back) = bounded(pending).await.expect("no open rollout");
        let _ = report.rollback().await;

        world.reach(1).await;
        // Take only the shared rollout lock, as an offer does. No additional platform guard.
        let mut prior = scope(2).begin(&world.db).await.expect("begin");
        prior.hold_open_rollout().await.expect("shared");
        let mut report = scope(1).begin(&world.db).await.expect("begin");
        let pending = tokio::spawn(async move {
            report.hold_rollout_for_status(&back).await.expect("held");
            (report, back)
        });
        bounded(until_waiting(&world.db, 1)).await;
        assert_eq!(crate::testing::waiting_at(&world.db, "FROM app.agent_rollouts").await, 1);
        prior.commit().await.expect("commit");
        let (mut report, back) = bounded(pending).await.expect("open rollout");
        report.lock_tenant(Hold::Shared).await.expect("tenant");
        let outcome = report.commit_update_status(&new_id(90_001), &pc(1), &back, None, &world.times, T0).await;
        assert_eq!(outcome.expect("stored"), CommitUpdateStatusOutcome::Stored);
        let mut opening = PlatformTx::begin(&world.db).await.expect("begin");
        let times = world.times;
        let waits = tokio::spawn(async move {
            opening.lock_rollout(&new_id(1)).await.expect("locked");
            opening.tally_rollout(&new_id(1), &times, T0).await.expect("tally")
        });
        bounded(until_waiting(&world.db, 1)).await;
        // A failed write aborts the transaction. No new mark, bar or outcome may escape.
        let failed = sqlx::query("UPDATE app.agent_rollout_targets SET offers = 4 WHERE tenant_id = $1::uuid")
            .bind(fixture_id(1, 1))
            .execute(&mut *report.tx)
            .await;
        assert_eq!(sqlstate(&failed.expect_err("three offers at most")), "23514");
        let _ = report.rollback().await;
        assert!(!bounded(waits).await.expect("opened").is_stopped());
        assert_eq!(world.state(1, 1).await, "waiting 0");
        let mut read = scope(1).begin_read(&world.db).await.expect("begin");
        let update = read.device_update(&pc(1)).await.expect("read");
        assert!(update.barred.is_none() && update.outcome.is_none());
        drop(read);
        assert!(world.status(1, 1, &back, None, T0 + 1).await);
        assert_eq!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Stopped);
        world.end().await;
    });
}

#[test]
fn up_34_an_outcome_finds_the_newest_rollout_and_each_offer_that_is_out() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(1, 2, "canary")]).await else { return };
        world.reach(1).await;
        assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked");
        tx.set_rollout_state(&new_id(1), RolloutState::Ended, Some(&id(ADMIN)), T0 + HOUR).await.expect("set");
        tx.commit().await.expect("commit");
        world.reach(2).await;
        assert_eq!(
            (world.state(1, 1).await, world.state(2, 1).await),
            ("offered 1".to_owned(), "waiting 0".to_owned())
        );
        // The PC went back from the version. Both rollouts hear of it, also when the outcome was stored before.
        let back = said(UpdateState::RolledBack, Some("restarted"));
        assert!(world.status(1, 1, &back, None, T0 + 2 * HOUR).await);
        assert_eq!(world.state(1, 1).await, "rolled_back restarted 1");
        assert_eq!(world.state(2, 1).await, "rolled_back restarted 0");
        assert!(!world.status(1, 1, &back, None, T0 + 3 * HOUR).await, "nothing is new");
        let undone = "UPDATE app.agent_rollout_targets SET state = 'waiting', reason = NULL";
        must(&mut world.admin, undone).await;
        assert!(world.status(1, 1, &back, None, T0 + 3 * HOUR).await, "it raced the start");
        assert_eq!(world.state(2, 1).await, "rolled_back restarted 0");

        // A refusal counts only as the answer to the offer of a rollout.
        assert_eq!(world.offer(1, 2, T0 + HOUR, true).await, Offering::Stopped);
        let word = [aside(1, 1, TargetState::RolledBack, Some("restarted"))];
        assert_eq!(world.set_aside(2, &word, T0 + 3 * HOUR).await, SetAside::Done);
        assert!(matches!(world.offer(1, 2, T0 + 3 * HOUR, true).await, Offering::Offer(_)));
        let refusal = UpdateStatus {
            version: Version::new(0, 0, 0),
            state: UpdateState::Refused,
            reason: Some("retired_key".to_owned()),
        };
        assert!(!world.status(1, 2, &refusal, None, T0 + 3 * HOUR).await);
        assert!(!world.status(1, 2, &refusal, Some(&new_id(1)), T0 + 3 * HOUR).await, "another rollout's offer");
        assert!(world.status(1, 2, &refusal, Some(&new_id(2)), T0 + 3 * HOUR).await);
        assert_eq!(world.state(2, 2).await, "refused retired_key 1");
        assert_eq!(world.offer(1, 2, T0 + 72 * HOUR, true).await, Offering::Nothing(false), "never in this rollout");
        world.end().await;
    });
}

#[test]
fn up_35_mt_192_setting_aside_changes_all_or_nothing_and_only_what_the_operator_saw() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let good = aside(1, 1, TargetState::Waiting, None);
        let count_aside = "SELECT count(*) FROM app.agent_rollout_targets WHERE aside_for IS NOT NULL";
        for (other, outcome) in [
            (aside(2, 2, TargetState::Missing, None), SetAside::Changed),
            (aside(2, 2, TargetState::Waiting, Some("download")), SetAside::Changed),
            (aside(1, 2, TargetState::Waiting, None), SetAside::Unknown),
            (aside(2, 9, TargetState::Waiting, None), SetAside::Unknown),
        ] {
            assert_eq!(world.set_aside(1, &[good.clone(), other], T0).await, outcome);
            assert_eq!(count(&mut world.admin, count_aside).await, 0);
        }
        let both = [aside(2, 2, TargetState::Waiting, None), good];
        assert_eq!(world.set_aside(1, &both, T0).await, SetAside::Done);
        assert_eq!(count(&mut world.admin, count_aside).await, 2);
        // An offer whose 8 hours are over is seen as `missing`, and is set aside as that.
        world.offer(1, 1, T0 + HOUR, true).await;
        let late = T0 + 9 * HOUR;
        let seen_as = |state| [aside(1, 1, state, None)];
        assert_eq!(world.set_aside(1, &seen_as(TargetState::Offered), late).await, SetAside::Changed);
        assert_eq!(world.set_aside(1, &seen_as(TargetState::Missing), late).await, SetAside::Done);
        assert_eq!(world.state(1, 1).await, "missing 1");

        // Without the rollout's row nothing is changed.
        let mut tx = world.begin().await;
        let refused = tx.set_pcs_aside(&new_id(1), &both, "x", &id(ADMIN), &world.times, T0).await;
        assert_eq!(refused.expect_err("not held").kind(), ErrorKind::LockOrder);
        drop(tx);
        world.end().await;
    });
}

#[test]
fn mt_193_the_list_goes_on_after_a_row_and_knows_what_holds_a_ring_up() {
    run(async {
        let pcs = [made(2, 1, "canary"), made(1, 2, "canary"), made(1, 3, "standard"), made(2, 4, "critical")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        world.installs(1, 2, T0).await;
        world.seen(2, T0 + 24 * HOUR).await;
        let word = [aside(1, 3, TargetState::Waiting, None)];
        assert_eq!(world.set_aside(1, &word, T0).await, SetAside::Done);
        let view = SuperAdminView::for_session(&world.db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("read");
        let view = view.expect("a super_admin");
        let list = async |filter: TargetFilter<'_>, limit| {
            let mut tx = world.begin().await;
            let now = T0 + 24 * HOUR;
            let rows = tx.rollout_targets(&view, &new_id(1), filter, &world.times, now, limit).await.expect("a list");
            tx.commit().await.expect("commit");
            rows
        };
        let all = list(TargetFilter::default(), 100).await;
        let names: Vec<_> = all.iter().filter_map(|row| row.hostname.as_deref()).collect();
        assert_eq!(names, ["pc-2", "pc-3", "pc-1", "pc-4"], "by tenant, then by identifier");
        assert!(all[0].has_passed && all[1].aside.is_some() && !all[2].has_passed);
        let first = list(TargetFilter::default(), 1).await;
        let after = first.last().map(|row| (&row.tenant, &row.device));
        assert_eq!(list(TargetFilter { after, ..TargetFilter::default() }, 100).await, all[1..]);
        let blocking = list(TargetFilter { is_blocking: true, ..TargetFilter::default() }, 100).await;
        assert_eq!(blocking, all[2..]);
        let installed = TargetFilter { state: Some(TargetState::Installed), ..TargetFilter::default() };
        assert_eq!(list(installed, 100).await, all[..1]);
        // One entry for an hour of looking (`MT-94`).
        let entries = "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'";
        assert_eq!(count(&mut world.admin, entries).await, 1);

        // Nobody but an active `super_admin` gets a number (`MT-44`).
        let stranger = id(&fixture_id(1, 0x40));
        let mut tx = PlatformTx::begin_read(&world.db).await.expect("begin");
        let refused = tx.sa_rollout_tally(&stranger, &new_id(1), &world.times, T0).await;
        assert_eq!(refused.expect_err("no super_admin").kind(), ErrorKind::Denied);
        drop(tx);
        world.end().await;
    });
}

/// Waits until so many of the server's connections wait for a lock.
async fn until_waiting(db: &Db, count: u64) {
    for _ in 0..2_000 {
        if waiting_for_a_lock(db).await == count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    panic!("nobody waits");
}

#[test]
fn up_35_a_word_for_one_fault_covers_no_silence_and_no_early_death() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary"), made(1, 3, "standard")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let standard = DeviceRing::Standard;
        world.installs(1, 1, T0).await;
        world.seen(1, T0 + 24 * HOUR).await;
        // The other one is off, and somebody sets it aside.
        let word = [aside(2, 2, TargetState::Waiting, None)];
        assert_eq!(world.set_aside(1, &word, T0).await, SetAside::Done);
        assert!(world.may_open(1, standard, T0 + 24 * HOUR).await);
        // It comes back and gets the offer. As long as it is at it the word counts, and when it is never heard of again not.
        let at = T0 + 24 * HOUR;
        assert!(matches!(world.offer(2, 2, at, true).await, Offering::Offer(_)));
        assert!(world.may_open(1, standard, at + 8 * HOUR - 1).await);
        assert!(!world.may_open(1, standard, at + 8 * HOUR).await, "the update may have broken it");
        // The list says the same.
        let blocking = "SELECT count(*) FROM app.agent_rollout_targets WHERE aside_for IS NOT NULL";
        assert_eq!(count(&mut world.admin, blocking).await, 1, "nothing was written");
        // It has installed the version after all, and dies within the hour: it was never set aside as that.
        world.installs(2, 2, at + 9 * HOUR).await;
        world.seen(2, at + 10 * HOUR).await;
        world.seen(1, at + 40 * HOUR).await;
        assert!(!world.may_open(1, standard, at + 40 * HOUR).await);
        let word = [aside(2, 2, TargetState::Installed, None)];
        assert_eq!(world.set_aside(1, &word, at + 40 * HOUR).await, SetAside::Done);
        assert!(world.may_open(1, standard, at + 40 * HOUR).await);
        world.end().await;
    });
}

#[test]
fn up_32_a_second_rollout_knows_who_kept_the_program_for_want_of_the_old_one() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(1, 2, "canary")]).await else { return };
        world.reach(1).await;
        assert!(matches!(world.offer(1, 1, T0 + HOUR, true).await, Offering::Offer(_)));
        world.hello(1, 1, NEW, true).await;
        world.status(1, 1, &said(UpdateState::Installed, Some("no_predecessor")), None, T0 + 2 * HOUR).await;
        assert_eq!(world.state(1, 1).await, "rolled_back no_predecessor 1");
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked");
        tx.set_rollout_state(&new_id(1), RolloutState::Ended, Some(&id(ADMIN)), T0 + 3 * HOUR).await.expect("set");
        tx.commit().await.expect("commit");
        world.reach(2).await;
        assert_eq!(world.state(2, 1).await, "rolled_back 0");
        assert_eq!(world.offer(1, 2, T0 + 4 * HOUR, true).await, Offering::Stopped);
        world.end().await;
    });
}

#[test]
fn mt_192_a_report_a_ring_and_a_pause_wait_for_each_other() {
    run(async {
        let Some(mut world) = World::start(&[made(1, 1, "canary"), made(1, 2, "standard")]).await else { return };
        world.reach(1).await;
        let rollout = new_id(1);

        // Whoever opens a ring holds the rollout: a rollback that comes meanwhile is stored after it.
        let mut opening = world.begin().await;
        opening.lock_rollout(&rollout).await.expect("locked");
        let mut report = scope(1).begin(&world.db).await.expect("begin");
        let reporting = tokio::spawn(async move {
            report.hold_open_rollout().await.expect("held");
            report
        });
        until_waiting(&world.db, 1).await;
        assert!(!reporting.is_finished());
        opening.commit().await.expect("commit");
        let mut report = reporting.await.expect("it goes on");

        // And while a report is stored, no ring opens and nobody pauses.
        report.lock_tenant(Hold::Shared).await.expect("tenant");
        let back = said(UpdateState::RolledBack, Some("exited"));
        let times = world.times;
        report.commit_update_status(&new_id(90_001), &pc(1), &back, None, &times, T0).await.expect("stored");
        let mut opening = world.begin().await;
        let opens = tokio::spawn(async move {
            opening.lock_rollout(&new_id(1)).await.expect("locked");
            let tally = opening.tally_rollout(&new_id(1), &times, T0 + HOUR).await.expect("a tally");
            let _ = opening.rollback().await;
            tally
        });
        until_waiting(&world.db, 1).await;
        report.commit().await.expect("commit");
        assert!(opens.await.expect("it goes on").is_stopped(), "the rollback is counted");
        world.end().await;
    });
}

#[test]
fn up_37_an_offer_that_waited_sees_the_pause_the_revocation_and_the_new_connection() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(1, 2, "canary"), made(1, 3, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;
        let (db, times) = (world.db.clone(), world.times);
        let offer = |n: u32, still: bool| {
            let (scope, db) = (scope(1), db.clone());
            tokio::spawn(async move {
                let mut tx = scope.begin(&db).await.expect("begin");
                let (is_connected, is_in_store) = (move || still, |_: &Sha256Hex, _: &crate::Pc| true);
                let now_ms = T0 + HOUR;
                let offer = Offer {
                    hello_at_ms: T0,
                    is_connected: &is_connected,
                    has_place: true,
                    is_in_store: &is_in_store,
                    now_ms,
                };
                let offering = tx.offer_release(&new_id(1), &pc(n), &offer, &times).await.expect("no error");
                tx.commit().await.expect("commit");
                offering
            })
        };
        // The device is revoked while the offer waits for its row.
        let hold = world.database.hold_device(&pc(1)).await;
        let revoked = offer(1, true);
        until_waiting(&world.db, 1).await;
        hold.commit_with(&format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", pc(1).as_str())).await;
        assert_eq!(revoked.await.expect("it goes on"), Offering::Nothing(false));
        // The PC has connected anew meanwhile, and has its last outcome to tell first.
        let hold = world.database.hold_device(&pc(2)).await;
        let other = offer(2, false);
        until_waiting(&world.db, 1).await;
        hold.give_back().await;
        assert_eq!(other.await.expect("it goes on"), Offering::Nothing(false));
        assert_eq!(world.state(1, 2).await, "waiting 0");
        // Somebody pauses, and the offer waits for the rollout's row.
        let mut pause = world.begin().await;
        pause.lock_rollout(&new_id(1)).await.expect("locked");
        pause.set_rollout_state(&new_id(1), RolloutState::Paused, Some(&id(ADMIN)), T0).await.expect("set");
        let late = offer(3, true);
        until_waiting(&world.db, 1).await;
        pause.commit().await.expect("commit");
        assert_eq!(late.await.expect("it goes on"), Offering::Stopped);
        assert_eq!(world.state(1, 3).await, "waiting 0");
        drop(db);
        world.end().await;
    });
}

#[test]
fn mt_95_setting_aside_takes_devices_as_the_presence_flush_does() {
    run(async {
        // The PC of the second tenant has the lower identifier.
        let Some(world) = World::start(&[made(1, 9, "canary"), made(2, 1, "canary")]).await else { return };
        let mut world = world;
        world.reach(1).await;
        let hold = world.database.hold_device(&pc(9)).await;
        let mut tx = world.begin().await;
        let times = world.times;
        let setting = tokio::spawn(async move {
            tx.lock_rollout(&new_id(1)).await.expect("locked");
            let both = [aside(2, 1, TargetState::Waiting, None), aside(1, 9, TargetState::Waiting, None)];
            let done = tx.set_pcs_aside(&new_id(1), &both, "why", &id(ADMIN), &times, T0).await.expect("no error");
            tx.commit().await.expect("commit");
            done
        });
        until_waiting(&world.db, 1).await;
        // It waits at the first tenant's PC, and holds nothing of the second's yet.
        let free = format!(
            "SELECT count(*) FROM (SELECT id FROM app.devices WHERE id = '{}' FOR NO KEY UPDATE SKIP LOCKED) AS f",
            pc(1).as_str()
        );
        assert_eq!(count(&mut world.admin, &free).await, 1);
        hold.give_back().await;
        assert_eq!(setting.await.expect("it goes on"), SetAside::Done);
        world.end().await;
    });
}

/// `MT-192.2`: `lock_tenants_to_start` must abort cleanly with `ErrorKind::Unavailable` once its budget is exhausted
/// (both mid-loop across tenants and right after the final lock), instead of clamping `statement_timeout` to 1 ms.
#[test]
fn mt_192_2_lock_tenants_to_start_aborts_when_budget_is_exhausted() {
    use std::time::Duration;

    use sqlx::types::Uuid;

    run(async {
        let Some(mut world) = World::start(&[]).await else { return };
        // Seed 30 active tenants so locking them uncontended exceeds a 1 ms budget cleanly without lock timeouts.
        must(
            &mut world.admin,
            "INSERT INTO app.tenants (id, name, created_at)
             SELECT md5('budget-' || n)::uuid, 'Budget ' || n, now()
             FROM generate_series(1, 30) AS n",
        )
        .await;
        let rows = super::texts(&mut world.admin, "SELECT id::text FROM app.tenants ORDER BY id ASC").await;
        let tenants: Vec<Uuid> = rows.iter().map(|s| Uuid::parse_str(s).expect("uuid")).collect();
        assert!(tenants.len() >= 30);

        // 1. Mid-loop exhaustion: 30 uncontended tenants with a 1 ms budget must abort with Unavailable.
        let mut tx = world.begin().await;
        let err = tx
            .lock_tenants_to_start_within(tenants.clone(), Duration::from_millis(1))
            .await
            .expect_err("mid-loop exhausted budget must abort with Unavailable");
        assert_eq!(err.kind(), ErrorKind::Unavailable);
        let _ = tx.rollback().await;

        // 2. Post-final-lock exhaustion: single tenant held past a 20 ms budget (well below PG's ~150 ms timeout grace)
        //    succeeds on the lock itself, yet must abort with Unavailable before resetting statement_timeout.
        let single = tenants[0];
        let single_id = Id::from_bytes(*single.as_bytes());
        let mut hold = world.db.clone();
        let hold_scope =
            TenantScope::for_claimed(&Claimed { tenant: single_id.clone(), id: single_id }).expect("scope");
        let mut holder = hold_scope.begin(&hold).await.expect("holder");
        assert_eq!(holder.lock_tenant(Hold::Exclusive).await.expect("hold"), Some(false));
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = holder.rollback().await;
        });
        let mut tx = world.begin().await;
        let err = tx
            .lock_tenants_to_start_within(vec![single], Duration::from_millis(20))
            .await
            .expect_err("post-final-lock exhausted budget must abort with Unavailable");
        assert_eq!(err.kind(), ErrorKind::Unavailable);
        let _ = tx.rollback().await;
        releaser.await.expect("release");
        let _ = &mut hold;

        // 3. Control: generous budget locks all active tenants cleanly.
        let mut tx = world.begin().await;
        let locked = tx
            .lock_tenants_to_start_within(tenants.clone(), Duration::from_secs(3))
            .await
            .expect("generous budget succeeds");
        assert_eq!(locked.len(), tenants.len());
        let _ = tx.rollback().await;

        world.end().await;
    });
}

/// `SR-012`, `MT-24`, `MT-26`, `MT-28`: `PlatformTx::set_pcs_aside` and `lock_tenants_to_start_within` must clear
/// `app.tenant_id` (and restore `statement_timeout`) on every early `Ok(...)` or non-aborting `Err(...)` return.
#[test]
fn sr_012_mt_24_mt_26_mt_28_rollout_platform_helpers_clear_tenant_and_timeout_on_early_return() {
    use std::time::Duration;

    use sqlx::types::Uuid;

    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        world.reach(1).await;

        // 1. `set_pcs_aside` returning `Ok(SetAside::Changed)` must clear `app.tenant_id`.
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked").expect("rollout");
        let changed = tx
            .set_pcs_aside(
                &new_id(1),
                &[aside(1, 1, TargetState::Failed, None)],
                "wrong state",
                &id(ADMIN),
                &world.times,
                T0,
            )
            .await
            .expect("no error");
        assert_eq!(changed, SetAside::Changed);
        let leaked: String = sqlx::query_scalar("SELECT coalesce(current_setting('app.tenant_id', true), '')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("setting");
        assert_eq!(leaked, "", "set_pcs_aside must clear app.tenant_id on SetAside::Changed");
        let _ = tx.rollback().await;

        // 2. `set_pcs_aside` returning `Ok(SetAside::Unknown)` must clear `app.tenant_id`.
        let mut tx = world.begin().await;
        tx.lock_rollout(&new_id(1)).await.expect("locked").expect("rollout");
        let unknown = tx
            .set_pcs_aside(
                &new_id(1),
                &[aside(1, 99, TargetState::Waiting, None)],
                "missing device",
                &id(ADMIN),
                &world.times,
                T0,
            )
            .await
            .expect("no error");
        assert_eq!(unknown, SetAside::Unknown);
        let leaked: String = sqlx::query_scalar("SELECT coalesce(current_setting('app.tenant_id', true), '')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("setting");
        assert_eq!(leaked, "", "set_pcs_aside must clear app.tenant_id on SetAside::Unknown");
        let _ = tx.rollback().await;

        // 3. `lock_tenants_to_start_within` returning `Err(Unavailable)` must clear `app.tenant_id` AND restore `statement_timeout`.
        must(
            &mut world.admin,
            "INSERT INTO app.tenants (id, name, created_at)
             SELECT md5('sr012-budget-' || n)::uuid, 'SR012 ' || n, now()
             FROM generate_series(1, 30) AS n",
        )
        .await;
        let rows = super::texts(&mut world.admin, "SELECT id::text FROM app.tenants ORDER BY id ASC").await;
        let tenants: Vec<Uuid> = rows.iter().map(|s| Uuid::parse_str(s).expect("uuid")).collect();
        let mut tx = world.begin().await;
        let timeout_before: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("timeout before");
        let err =
            tx.lock_tenants_to_start_within(tenants, Duration::from_millis(1)).await.expect_err("exhausted budget");
        assert_eq!(err.kind(), ErrorKind::Unavailable);
        let leaked: String = sqlx::query_scalar("SELECT coalesce(current_setting('app.tenant_id', true), '')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("setting");
        let timeout_after: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("timeout after");
        assert_eq!(leaked, "", "lock_tenants_to_start_within must clear app.tenant_id on Unavailable");
        assert_eq!(
            timeout_after, timeout_before,
            "lock_tenants_to_start_within must restore statement_timeout on Unavailable"
        );
        let _ = tx.rollback().await;

        // 4. `start_rollout` returning non-aborting `Err(Invalid)` when `new_id` yields `None` must clear `app.tenant_id`.
        end_rollout(&world, 1, T0 + 1).await;
        let programs = programs();
        let new_rollout_id = new_id(2);
        let new = NewRollout {
            id: &new_rollout_id,
            version: Version::new(1, 4, 0),
            programs: &programs,
            waiting_ms: 24 * HOUR,
            reason: "sr012 id exhaustion",
            by: &id(ADMIN),
            now_ms: T0 + 2,
        };
        let mut tx = world.begin().await;
        let mut no_ids = || None;
        let err = tx.start_rollout(&new, &world.times, &mut no_ids).await.expect_err("exhausted new_id");
        assert_eq!(err.kind(), ErrorKind::Invalid);
        let leaked: String = sqlx::query_scalar("SELECT coalesce(current_setting('app.tenant_id', true), '')")
            .fetch_one(&mut *tx.tx)
            .await
            .expect("setting");
        assert_eq!(leaked, "", "start_rollout must clear app.tenant_id when new_id returns None");
        let _ = tx.rollback().await;

        world.end().await;
    });
}

/// `SR-014`, `Q-180`, `Q-248`, `Q-255`, `Q-310`:
/// - An unoffered PC (`offers == 0`) reporting `rolled_back / timeout_connect` must NEVER set `connection_rollback = true`
///   or permanently burn that version for other tenants; an actually offered PC (`offers > 0`) still triggers `R-5`.
/// - A single compromised endpoint forging `barred_version = 65535.65535.65535` must keep its own per-device bar (`Q-57`)
///   without pre-poisoning/stopping future rollouts across tenants.
#[test]
fn sr_014_q_310_unoffered_pc_cannot_burn_version_or_poison_future_rollouts_with_forged_bar() {
    run(async {
        let pcs = [made(1, 1, "critical"), made(2, 2, "canary"), made(2, 3, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };

        // Part A: forged `barred_version = 65535.65535.65535` from compromised critical PC in Tenant 1.
        let forged = UpdateStatus {
            version: Version::new(65_535, 65_535, 65_535),
            state: UpdateState::RolledBack,
            reason: Some("boot_limit".to_owned()),
        };
        assert!(world.status(1, 1, &forged, None, T0).await);
        let mut read = scope(1).begin_read(&world.db).await.expect("read");
        assert_eq!(
            read.device_update(&pc(1)).await.expect("dev update").barred,
            Some(Version::new(65_535, 65_535, 65_535)),
            "Q-57 self-bar must remain stored for the reporting device"
        );
        drop(read);

        // Start rollout 1 for 1.3.0 (`NEW`): must NOT be stopped by the forged unoffered bar!
        assert!(matches!(world.try_start(1, NEW, T0 + 10).await, StartedRollout::Started(_)));
        let tally1 = rollout_tally(&world.db, &new_id(1), &world.times, T0 + HOUR).await.expect("tally 1");
        assert!(!tally1.is_stopped(), "forged 65535.65535.65535 bar must NOT immediately stop future rollouts");
        assert!(
            matches!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Offer(_)),
            "Tenant 2 canary must receive offer despite Tenant 1 forged bar"
        );
        end_rollout(&world, 1, T0 + 2 * HOUR).await;

        // Part B: unoffered PC (`offers == 0`) in critical ring reporting `timeout_connect` for rollout 2 (`1.4.0`)
        // must NOT set `connection_rollback = true` or burn `1.4.0` globally.
        let v14 = Version::new(1, 4, 0);
        assert!(matches!(world.try_start(2, v14, T0 + 3 * HOUR).await, StartedRollout::Started(_)));
        let forged_conn =
            UpdateStatus { version: v14, state: UpdateState::RolledBack, reason: Some("timeout_connect".to_owned()) };
        assert!(world.status(1, 1, &forged_conn, None, T0 + 3 * HOUR + 1).await);
        assert_eq!(
            count(&mut world.admin, "SELECT count(*) FROM app.agent_rollout_targets WHERE connection_rollback").await,
            0,
            "unoffered PC (offers == 0) must never set connection_rollback = true"
        );
        // Set aside the individual rolled_back row on critical PC 1 -> rollout 2 is NOT stopped and Tenant 2 canaries proceed.
        let word = [aside(1, 1, TargetState::RolledBack, Some("timeout_connect"))];
        assert_eq!(world.set_aside(2, &word, T0 + 3 * HOUR + 2).await, SetAside::Done);
        let tally2 = rollout_tally(&world.db, &new_id(2), &world.times, T0 + 4 * HOUR).await.expect("tally 2");
        assert!(!tally2.is_stopped(), "setting aside unoffered critical PC must clear stop (no permanent burn)");
        assert!(matches!(world.offer(2, 2, T0 + 4 * HOUR, true).await, Offering::Offer(_)));

        // Control (`Q-180`, `R-5`): once canary PC 2 ACTUALLY received an offer (`offers == 1`) and reports
        // `timeout_connect`, `connection_rollback = true` IS recorded and permanently stops `1.4.0` even after set-aside.
        assert!(world.status(2, 2, &forged_conn, None, T0 + 4 * HOUR + 1).await);
        assert_eq!(
            count(&mut world.admin, "SELECT count(*) FROM app.agent_rollout_targets WHERE connection_rollback").await,
            1,
            "actually offered PC (offers > 0) must still record connection_rollback = true (Q-180 / R-5)"
        );
        let word2 = [aside(2, 2, TargetState::RolledBack, Some("timeout_connect"))];
        assert_eq!(world.set_aside(2, &word2, T0 + 4 * HOUR + 2).await, SetAside::Done);
        assert_eq!(world.offer(2, 3, T0 + 4 * HOUR + 3, true).await, Offering::Stopped);

        world.end().await;
    });
}

/// `SR-017`: `TenantTx::hold_rollout_for_device_status` skips locking `app.platform_state` when the device has no
/// offered unmarked target for the reported version, and escalates to the exclusive `platform_state` lock only when
/// an offered unmarked target exists.
#[test]
fn sr_017_hold_rollout_for_device_status_skips_platform_lock_without_offered_target() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        let back = said(UpdateState::RolledBack, Some("timeout_connect"));

        // Hold `app.platform_state` exclusively: an unoffered device calling `hold_rollout_for_device_status`
        // MUST NOT block on `app.platform_state` and returns `Ok(false)`.
        let mut holder = PlatformTx::begin(&world.db).await.expect("begin holder");
        holder.lock_platform_state().await.expect("lock platform_state");

        let mut tx = scope(1).begin(&world.db).await.expect("begin tx");
        let escalated =
            tokio::time::timeout(std::time::Duration::from_secs(2), tx.hold_rollout_for_device_status(&pc(1), &back))
                .await
                .expect("unoffered device must not block on platform_state")
                .expect("no error");
        assert!(!escalated, "no offered target => must not acquire exclusive platform_state lock");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let out = tx
            .commit_update_status(&new_id(91_001), &pc(1), &back, None, &world.times, T0)
            .await
            .expect("commit status");
        assert_eq!(out, CommitUpdateStatusOutcome::Stored);
        tx.commit().await.expect("commit");
        let _ = holder.rollback().await;

        // Now start a rollout for 1.4.0 and actually offer it to `pc(2)`: `hold_rollout_for_device_status`
        // MUST escalate (`Ok(true)`) and serialize against `app.platform_state` before marking `connection_rollback`.
        let v14 = Version::new(1, 4, 0);
        let back14 =
            UpdateStatus { version: v14, state: UpdateState::RolledBack, reason: Some("timeout_connect".to_owned()) };
        assert!(matches!(world.try_start(1, v14, T0 + 10).await, StartedRollout::Started(_)));
        assert!(matches!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Offer(_)));

        let mut tx = scope(2).begin(&world.db).await.expect("begin tx2");
        let escalated = tx.hold_rollout_for_device_status(&pc(2), &back14).await.expect("escalate");
        assert!(escalated, "offered target must acquire exclusive platform_state lock");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let out = tx
            .commit_update_status(&new_id(91_002), &pc(2), &back14, None, &world.times, T0 + HOUR + 1)
            .await
            .expect("commit status 14");
        assert_eq!(out, CommitUpdateStatusOutcome::Stored);
        tx.commit().await.expect("commit 14");
        assert_eq!(
            count(&mut world.admin, "SELECT count(*) FROM app.agent_rollout_targets WHERE connection_rollback").await,
            1
        );

        // Repeat from `pc(2)` AFTER `connection_rollback` is already marked must skip `platform_state` again!
        let mut holder = PlatformTx::begin(&world.db).await.expect("begin holder 2");
        holder.lock_platform_state().await.expect("lock platform_state 2");
        let mut tx = scope(2).begin(&world.db).await.expect("begin tx3");
        let escalated_again =
            tokio::time::timeout(std::time::Duration::from_secs(2), tx.hold_rollout_for_device_status(&pc(2), &back14))
                .await
                .expect("already-marked target must not block on platform_state")
                .expect("no error");
        assert!(!escalated_again, "already-marked target must not re-acquire platform_state lock");
        let _ = tx.rollback().await;
        let _ = holder.rollback().await;

        world.end().await;
    });
}

/// `SR-017` (multi-rollout reopen): when a device was offered version `V` in an ended rollout `R1` and again in
/// rollout `R2`, `rollouts_heard_status` marks only `R2.connection_rollback = true` leaving `R1.connection_rollback = false`.
/// `hold_rollout_for_device_status` must still return `Ok(false)` without locking `app.platform_state` on subsequent
/// `timeout_connect` reports (even after alternating another `update.status` frame).
#[test]
fn sr_017_hold_rollout_for_device_status_skips_platform_lock_across_multiple_rollouts_of_same_version() {
    run(async {
        let pcs = [made(1, 1, "canary"), made(2, 2, "canary")];
        let Some(mut world) = World::start(&pcs).await else { return };
        let v14 = Version::new(1, 4, 0);
        let back14 =
            UpdateStatus { version: v14, state: UpdateState::RolledBack, reason: Some("timeout_connect".to_owned()) };

        // Rollout R1 offers version 1.4.0 to `pc(2)`, then ends without a rollback report.
        assert!(matches!(world.try_start(1, v14, T0 + 10).await, StartedRollout::Started(_)));
        assert!(matches!(world.offer(2, 2, T0 + HOUR, true).await, Offering::Offer(_)));
        end_rollout(&world, 1, T0 + 2 * HOUR).await;

        // Rollout R2 re-runs version 1.4.0 and offers it to `pc(2)` again once `ask_again_ms` has passed.
        assert!(matches!(world.try_start(2, v14, T0 + 3 * HOUR).await, StartedRollout::Started(_)));
        assert!(matches!(world.offer(2, 2, T0 + 72 * HOUR, true).await, Offering::Offer(_)));

        // First `timeout_connect` for 1.4.0 escalates and marks R2 (`connection_rollback = true`), leaving R1 unmarked.
        let mut tx = scope(2).begin(&world.db).await.expect("begin tx");
        assert!(tx.hold_rollout_for_device_status(&pc(2), &back14).await.expect("first report escalates"));
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let out = tx
            .commit_update_status(&new_id(92_001), &pc(2), &back14, None, &world.times, T0 + 72 * HOUR + 1)
            .await
            .expect("commit first report");
        assert_eq!(out, CommitUpdateStatusOutcome::Stored);
        tx.commit().await.expect("commit");

        assert_eq!(
            count(
                &mut world.admin,
                &format!(
                    "SELECT count(*) FROM app.agent_rollout_targets
                     WHERE rollout_id = '{}' AND device_id = '{}' AND offers > 0 AND NOT connection_rollback",
                    new_id(1).as_str(),
                    pc(2).as_str()
                )
            )
            .await,
            1,
            "R1 must remain offered and unmarked"
        );
        assert_eq!(
            count(
                &mut world.admin,
                &format!(
                    "SELECT count(*) FROM app.agent_rollout_targets
                     WHERE rollout_id = '{}' AND device_id = '{}' AND offers > 0 AND connection_rollback",
                    new_id(2).as_str(),
                    pc(2).as_str()
                )
            )
            .await,
            1,
            "R2 must be marked connection_rollback = true"
        );

        // Hold `app.platform_state` exclusively: a repeat `timeout_connect` (and one after an alternating frame)
        // must NOT block on `app.platform_state` and must return `Ok(false)`.
        let mut holder = PlatformTx::begin(&world.db).await.expect("begin holder");
        holder.lock_platform_state().await.expect("lock platform_state");

        let mut tx = scope(2).begin(&world.db).await.expect("begin tx2");
        let escalated =
            tokio::time::timeout(std::time::Duration::from_secs(2), tx.hold_rollout_for_device_status(&pc(2), &back14))
                .await
                .expect("R2 already marked => must not block on platform_state despite unmarked R1")
                .expect("no error");
        assert!(!escalated, "R2 already marked => must not acquire exclusive platform_state lock");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let out = tx
            .commit_update_status(&new_id(92_002), &pc(2), &back14, None, &world.times, T0 + 72 * HOUR + 2)
            .await
            .expect("commit repeat report without LockOrder");
        assert_eq!(out, CommitUpdateStatusOutcome::Unchanged);
        tx.commit().await.expect("commit repeat");

        // Alternate with a different status frame (`Failed / download`) and send `timeout_connect` again:
        // still must NOT acquire `app.platform_state` and must succeed cleanly.
        let alt = UpdateStatus { version: v14, state: UpdateState::Failed, reason: Some("download".to_owned()) };
        let mut tx_alt = scope(2).begin(&world.db).await.expect("begin tx_alt");
        assert!(!tx_alt.hold_rollout_for_device_status(&pc(2), &alt).await.expect("alt no escalation"));
        tx_alt.lock_tenant(Hold::Shared).await.expect("tenant");
        tx_alt
            .commit_update_status(&new_id(92_003), &pc(2), &alt, None, &world.times, T0 + 72 * HOUR + 3)
            .await
            .expect("commit alt");
        tx_alt.commit().await.expect("commit alt");

        let mut tx3 = scope(2).begin(&world.db).await.expect("begin tx3");
        let escalated_after_alt = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tx3.hold_rollout_for_device_status(&pc(2), &back14),
        )
        .await
        .expect("alternating frame must not re-trigger platform_state lock")
        .expect("no error");
        assert!(!escalated_after_alt, "alternating frame must not re-acquire platform_state lock");
        tx3.lock_tenant(Hold::Shared).await.expect("tenant");
        let out3 = tx3
            .commit_update_status(&new_id(92_004), &pc(2), &back14, None, &world.times, T0 + 72 * HOUR + 4)
            .await
            .expect("commit post-alt report");
        assert_eq!(out3, CommitUpdateStatusOutcome::Stored);
        tx3.commit().await.expect("commit post-alt");

        let _ = holder.rollback().await;
        world.end().await;
    });
}

/// What one look of the worker costs, and a start and a page for an operator, with 10,000 PCs of 40 tenants.
/// `OWNRMM_MEASURE_ROLLOUTS=1 cargo test -p ownrmm-db --locked --lib measure_rollouts -- --ignored --nocapture`
#[test]
#[ignore = "a measurement: set OWNRMM_MEASURE_ROLLOUTS=1 and pass --ignored --nocapture"]
fn measure_rollouts_at_10_000_devices() {
    if std::env::var_os("OWNRMM_MEASURE_ROLLOUTS").is_none() {
        eprintln!("SKIPPED: OWNRMM_MEASURE_ROLLOUTS is not set");
        return;
    }
    run(async {
        let Some(mut world) = World::start(&[]).await else { return };
        let fill = format!(
            "INSERT INTO app.tenants (id, name, created_at)
             SELECT md5('t' || n)::uuid, 'T' || n, now() FROM generate_series(1, 40) AS n;
             INSERT INTO app.sites (id, tenant_id, name, created_at)
             SELECT md5('s' || n)::uuid, md5('t' || n)::uuid, 'S', now() FROM generate_series(1, 40) AS n;
             INSERT INTO app.devices (id, tenant_id, site_id, ring, enrolled_at, hostname, agent_version, agent_target,
                                      agent_updates, last_seen_at)
             SELECT md5('d' || n)::uuid, md5('t' || (n % 40 + 1))::uuid, md5('s' || (n % 40 + 1))::uuid,
                    CASE WHEN n % 20 = 0 THEN 'canary' ELSE 'standard' END, now(), 'pc-' || n, '{OLD}', '{X64}', true, now()
             FROM generate_series(1, 10000) AS n;
             ANALYZE"
        );
        must(&mut world.admin, &fill).await;
        let took =
            |what: &str, since: std::time::Instant| eprintln!("{what}: {:.1} ms", since.elapsed().as_secs_f64() * 1e3);
        let since = std::time::Instant::now();
        world.reach(1).await;
        took("a start", since);
        must(&mut world.admin, "ANALYZE").await;
        let since = std::time::Instant::now();
        let tally = rollout_tally(&world.db, &new_id(1), &world.times, T0).await.expect("a tally");
        took("the numbers", since);
        assert_eq!(tally.0.iter().map(|some| some.pcs).sum::<u64>(), 10_000);
        let since = std::time::Instant::now();
        rollout_places(&world.db, &world.times, T0).await.expect("places");
        took("the places", since);
        let rows = "SELECT id::text FROM app.devices WHERE tenant_id = md5('t1')::uuid";
        let devices: Vec<Id> = super::texts(&mut world.admin, rows).await.iter().map(|text| id(text)).collect();
        assert_eq!(devices.len(), 250);
        let tenant = id(&super::text(&mut world.admin, "SELECT md5('t1')::uuid::text").await);
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope");
        let since = std::time::Instant::now();
        let mut tx = scope.begin_read(&world.db).await.expect("begin");
        assert_eq!(tx.rollout_candidates(&new_id(1), &devices).await.expect("read").len(), 250);
        took("the 250 connected PCs of a tenant", since);
        drop(tx);
        let view = SuperAdminView::for_session(&world.db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("read");
        let view = view.expect("a super_admin");
        for (what, is_blocking) in [("a page of its PCs", false), ("a page of those that block", true)] {
            let mut tx = world.begin().await;
            let since = std::time::Instant::now();
            let filter = TargetFilter { is_blocking, ..TargetFilter::default() };
            let rows = tx.rollout_targets(&view, &new_id(1), filter, &world.times, T0, 100).await.expect("a list");
            took(what, since);
            assert_eq!(rows.len(), 100);
        }
        world.end().await;
    });
}
