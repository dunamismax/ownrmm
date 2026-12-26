//! What the server keeps of an `update.status` (`MT-179`), and the version that runs (`MT-180`).

use ownrmm_proto::channel::{AgentInfo, UpdateState, UpdateStatus};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::update::{RollbackReason, UpdateFailure, UpdateRefusal};
use sqlx::PgConnection;

use super::{T0, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::TakenRequests;
use crate::cross_tenant::Claimed;
use crate::testing::{TestDatabase, run};
use crate::{
    CommitUpdateStatusOutcome, Db, DeviceUpdate, ErrorKind, Hold, RolloutTimes, TenantScope, UpdateNews, UpdateOutcome,
};

struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
    device: Id,
}

fn scope(tenant: &Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope")
}

impl World {
    /// Tenant 1, whose device has said nothing yet.
    async fn start() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        let tenant = id(&fixture_id(1, 1));
        must(&mut admin, &format!("DELETE FROM app.device_updates WHERE tenant_id = '{}'", tenant.as_str())).await;
        let db = database.connect(3).await;
        Some(Self { database, admin, db, scope: scope(&tenant), device: id(&fixture_id(1, 6)) })
    }

    async fn send(&self, status: &UpdateStatus, at_ms: u64) -> CommitUpdateStatusOutcome {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let row = new_id(900 + u32::try_from(at_ms - T0).expect("small"));
        let outcome = tx.commit_update_status(&row, &self.device, status, None, &TIMES, at_ms).await.expect("no error");
        if outcome == CommitUpdateStatusOutcome::Stored {
            tx.commit().await.expect("commit");
        }
        outcome
    }

    async fn stored(&self) -> DeviceUpdate {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        tx.device_update(&self.device).await.expect("read")
    }

    async fn end(self) {
        self.db.close().await;
        drop(self.admin);
        self.database.destroy().await;
    }
}

const TIMES: RolloutTimes = RolloutTimes {
    offer_life_ms: 0,
    next_offer_ms: 0,
    ask_again_ms: 0,
    busy_again_ms: 0,
    settle_ms: 0,
    steady_ms: 0,
    fresh_ms: 0,
};

const fn v(major: u16, minor: u16) -> Version {
    Version::new(major, minor, 0)
}

fn status(version: Version, state: UpdateState, reason: Option<&str>) -> UpdateStatus {
    UpdateStatus { version, state, reason: reason.map(str::to_owned) }
}

fn rolled_back(version: Version) -> UpdateStatus {
    status(version, UpdateState::RolledBack, Some(RollbackReason::TimeoutAck.reason()))
}

#[test]
fn pr_212_only_what_ended_an_update_or_tells_of_a_bar_is_news() {
    let news = |state, reason| UpdateNews::of(&status(v(1, 5), state, reason));
    assert_eq!(news(UpdateState::Installed, None), Some(UpdateNews::Outcome));
    assert_eq!(news(UpdateState::Failed, Some(UpdateFailure::Download.reason())), Some(UpdateNews::Outcome));
    for reason in RollbackReason::ALL {
        assert_eq!(news(UpdateState::RolledBack, Some(reason.reason())), Some(UpdateNews::RolledBack));
    }
    for refusal in UpdateRefusal::ALL {
        let expected =
            if refusal == UpdateRefusal::PreviouslyFailed { UpdateNews::Barred } else { UpdateNews::Nothing };
        assert_eq!(news(UpdateState::Refused, Some(refusal.reason())), Some(expected), "{refusal:?}");
    }
    for state in [UpdateState::Refused, UpdateState::Downloading, UpdateState::Verified] {
        assert_eq!(news(state, None), Some(UpdateNews::Nothing));
    }
    // A newer agent may have a reason that this server does not know.
    assert_eq!(news(UpdateState::Failed, Some("a_reason_of_2031")), Some(UpdateNews::Outcome));
    for bad in ["", "Download", "a b", "a-b", "<b>", "é", "a\n", &"a".repeat(65)] {
        for state in [UpdateState::Failed, UpdateState::RolledBack, UpdateState::Refused, UpdateState::Downloading] {
            assert_eq!(news(state, Some(bad)), None, "{bad:?}");
        }
    }
}

#[test]
fn mt_179_up_30_the_same_outcome_twice_changes_nothing_and_another_takes_its_place() {
    run(async {
        let Some(world) = World::start().await else { return };
        assert_eq!(world.stored().await, DeviceUpdate::default());
        // What is no news leaves no row either.
        let busy = status(v(1, 5), UpdateState::Refused, Some("busy"));
        assert_eq!(world.send(&busy, T0).await, CommitUpdateStatusOutcome::Unchanged);
        assert_eq!(world.stored().await, DeviceUpdate::default());

        let steps = [
            status(v(1, 5), UpdateState::Failed, Some("download")),
            status(v(1, 5), UpdateState::Failed, Some("self_check")),
            status(v(1, 5), UpdateState::Installed, None),
            status(v(1, 5), UpdateState::Installed, Some("no_predecessor")),
            // The highest there is, and one that sorts wrongly as text.
            status(Version::new(65_535, 65_535, 65_535), UpdateState::Failed, None),
            status(Version::new(1, 10, 0), UpdateState::Installed, None),
        ];
        for (step, said) in (1_u64..).zip(steps) {
            let at_ms = T0 + 10 * step;
            assert_eq!(world.send(&said, at_ms).await, CommitUpdateStatusOutcome::Stored);
            let expected = DeviceUpdate {
                outcome: Some(UpdateOutcome { status: said.clone(), reported_at_ms: at_ms }),
                barred: None,
            };
            assert_eq!(world.stored().await, expected);
            // `UP-30`: it comes again after every `hello`, and the first time is the one that is kept.
            assert_eq!(world.send(&said, at_ms + 5).await, CommitUpdateStatusOutcome::Unchanged);
            assert_eq!(world.stored().await, expected);
        }
        // MT-35, MT-64: another tenant sees none of it.
        let mut tx = scope(&id(&fixture_id(2, 1))).begin_read(&world.db).await.expect("begin");
        assert_eq!(tx.device_update(&world.device).await.expect("read"), DeviceUpdate::default());
        drop(tx);
        world.end().await;
    });
}

#[test]
fn up_27_the_bar_only_rises_whatever_the_device_says_next() {
    run(async {
        let Some(world) = World::start().await else { return };
        let previously = |version| status(version, UpdateState::Refused, Some("previously_failed"));
        // A server that was restored hears of a bar before it hears of any outcome.
        assert_eq!(world.send(&previously(v(1, 4)), T0).await, CommitUpdateStatusOutcome::Stored);
        assert_eq!(world.stored().await, DeviceUpdate { outcome: None, barred: Some(v(1, 4)) });

        for (step, (said, barred)) in (1_u64..).zip([
            (rolled_back(v(1, 9)), v(1, 9)),
            // 1.10 is above 1.9.
            (rolled_back(v(1, 10)), v(1, 10)),
            // An older one, said late. The outcome is the last one that was said, and the bar stays.
            (rolled_back(v(1, 9)), v(1, 10)),
            (status(v(1, 11), UpdateState::Installed, None), v(1, 10)),
            (status(v(1, 12), UpdateState::Failed, Some("download")), v(1, 10)),
        ]) {
            assert_eq!(world.send(&said, T0 + step).await, CommitUpdateStatusOutcome::Stored);
            let stored = world.stored().await;
            assert_eq!((stored.outcome.map(|outcome| outcome.status), stored.barred), (Some(said), Some(barred)));
        }
        // A bar beside an outcome leaves the outcome alone, and one below the bar changes nothing.
        let before = world.stored().await;
        assert_eq!(world.send(&previously(v(1, 3)), T0 + 20).await, CommitUpdateStatusOutcome::Unchanged);
        assert_eq!(world.stored().await, before);
        assert_eq!(world.send(&previously(v(2, 0)), T0 + 21).await, CommitUpdateStatusOutcome::Stored);
        assert_eq!(world.stored().await, DeviceUpdate { barred: Some(v(2, 0)), ..before });
        world.end().await;
    });
}

#[test]
fn mt_179_a_device_that_is_gone_stores_nothing_and_the_locks_have_their_order() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        let refused =
            tx.commit_update_status(&new_id(901), &world.device, &rolled_back(v(1, 5)), None, &TIMES, T0).await;
        assert_eq!(refused.expect_err("without the tenant's row").kind(), ErrorKind::LockOrder);
        let bad = status(v(1, 5), UpdateState::Failed, Some("A sentence."));
        let refused = tx.commit_update_status(&new_id(901), &world.device, &bad, None, &TIMES, T0).await;
        assert_eq!(refused.expect_err("another form").kind(), ErrorKind::Invalid);
        drop(tx);

        let device = world.device.as_str().to_owned();
        for (column, outcome) in [
            ("agent_removed_at", CommitUpdateStatusOutcome::DeviceAgentRemoved),
            ("revoked_at", CommitUpdateStatusOutcome::DeviceRevoked),
        ] {
            must(&mut world.admin, &format!("UPDATE app.devices SET {column} = now() WHERE id = '{device}'")).await;
            assert_eq!(world.send(&rolled_back(v(1, 5)), T0).await, outcome);
            assert_eq!(world.stored().await, DeviceUpdate::default());
        }
        // A device of another tenant is none of this one's.
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        let theirs = id(&fixture_id(2, 6));
        let outcome = tx.commit_update_status(&new_id(950), &theirs, &rolled_back(v(1, 5)), None, &TIMES, T0).await;
        assert_eq!(outcome.expect("no error"), CommitUpdateStatusOutcome::DeviceRevoked);
        drop(tx);
        world.end().await;
    });
}

#[test]
fn mt_179_the_database_holds_a_row_to_its_form() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let (tenant, device) = (fixture_id(1, 1), world.device.as_str().to_owned());
        must(
            &mut world.admin,
            &format!(
                "INSERT INTO app.device_updates (id, tenant_id, device_id, state, version, reported_at, barred_version)
                 VALUES (gen_random_uuid(), '{tenant}', '{device}', 'failed', '{{1,5,0}}', now(), '{{1,4,0}}')"
            ),
        )
        .await;
        for bad in [
            "state = 'refused'",
            "state = NULL",
            "version = NULL",
            "reported_at = NULL",
            "state = NULL, version = NULL, reported_at = NULL, reason = 'download'",
            "state = NULL, version = NULL, reported_at = NULL, barred_version = NULL",
            "reason = ''",
            "reason = 'Download'",
            "reason = 'a b'",
            "reason = repeat('a', 65)",
            "version = '{}'",
            "version = '{1,5}'",
            "version = '{1,5,0,0}'",
            "version = '{{1,5,0}}'",
            "version = '{1,NULL,0}'",
            "version = '{1,5,-1}'",
            "version = '{1,65536,0}'",
            "barred_version = '{1,4}'",
            "barred_version = '{1,4,NULL}'",
            "barred_version = '{65536,0,0}'",
        ] {
            let changed = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "UPDATE app.device_updates SET {bad} WHERE device_id = '{device}'"
            )))
            .execute(&mut world.admin)
            .await;
            assert_eq!(sqlstate(&changed.expect_err(bad)), "23514", "{bad}");
        }
        world.end().await;
    });
}

#[test]
fn mt_180_a_hello_stores_the_version_that_runs() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let device = world.device.as_str().to_owned();
        let read = format!("SELECT hostname || ' ' || agent_version FROM app.devices WHERE id = '{device}'");
        // The last one goes back to an older version, as after a rollback.
        for (name, version) in
            [("pc-1", v(1, 5)), ("pc-1", v(1, 5)), ("pc-1", v(1, 6)), ("pc-2", v(1, 6)), ("pc-2", v(1, 5))]
        {
            let mut tx = world.scope.begin(&world.db).await.expect("begin");
            let agent = AgentInfo { version, target: "x86_64-pc-windows-msvc".to_owned() };
            let refused = tx.record_hello_name(&world.device, name, &agent, true, TakenRequests::default()).await;
            assert_eq!(refused.expect_err("without the device's row").kind(), ErrorKind::LockOrder);
            tx.lock_tenant(Hold::Shared).await.expect("tenant");
            tx.record_hello_policy(&world.device, &std::collections::BTreeMap::new(), None, [0; 32])
                .await
                .expect("held");
            tx.record_hello_name(&world.device, name, &agent, true, TakenRequests::default()).await.expect("stored");
            tx.commit().await.expect("commit");
            let now: String = sqlx::query_scalar(sqlx::AssertSqlSafe(read.clone()))
                .fetch_one(&mut world.admin)
                .await
                .expect("a device");
            assert_eq!(now, format!("{name} {version}"));
        }
        world.end().await;
    });
}
