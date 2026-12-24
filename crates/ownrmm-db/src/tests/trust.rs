//! What the server keeps of a `trust.report` (`MT-165`).

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{TrustReport, TrustReportFrame, TrustState};
use sqlx::PgConnection;

use super::{T0, fixture_id, id, must, new_id, sqlstate, two_tenants};
use crate::cross_tenant::Claimed;
use crate::testing::{TestDatabase, run};
use crate::{CarriedOut, CommitTrustReportOutcome, Db, ErrorKind, Hold, TenantScope};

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
        must(&mut admin, &format!("DELETE FROM app.device_trust WHERE tenant_id = '{}'", tenant.as_str())).await;
        let db = database.connect(3).await;
        Some(Self { database, admin, db, scope: scope(&tenant), device: id(&fixture_id(1, 6)) })
    }

    async fn send(&self, row: u32, report: &TrustReportFrame, at_ms: u64) -> CommitTrustReportOutcome {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let outcome = tx.commit_trust_report(&new_id(row), &self.device, report, at_ms).await.expect("stored");
        if matches!(outcome, CommitTrustReportOutcome::Stored(_)) {
            tx.commit().await.expect("commit");
        }
        outcome
    }

    async fn end(self) {
        self.db.close().await;
        drop(self.admin);
        self.database.destroy().await;
    }
}

fn plain(state: TrustState, change_serial: Option<u64>) -> TrustReportFrame {
    TrustReportFrame { state, anchor: None, change_serial }
}

fn anchored(serial: Option<u64>) -> TrustReportFrame {
    TrustReportFrame {
        state: TrustState::Anchor,
        anchor: Some(TrustReport {
            // A tenant that this server does not have.
            tenant_id: Id::from_bytes([0xee; 16]),
            root: FixedBytes([7; 32]),
            list_serial: serial,
            // No date holds this one.
            list_expires_ms: serial.map(|_| (1 << 53) - 1),
            mark_ms: (1 << 53) - 1,
            enforces: vec!["script".to_owned()],
        }),
        change_serial: Some(4),
    }
}

#[test]
fn mt_165_the_last_report_takes_the_place_of_the_one_before() {
    run(async {
        let Some(world) = World::start().await else { return };
        // `MT-175`, item 3: a serial that has risen is a change that was carried out, though none is stored here. The first
        // report, and one after a record that could not be read, show no rise.
        let rose = Some(CarriedOut { serial: 6, kind: None });
        for (row, (report, carried_out)) in [
            (anchored(None), None),
            (anchored(Some(3)), None),
            (plain(TrustState::None, Some(6)), rose),
            (plain(TrustState::None, Some(6)), None),
            (plain(TrustState::Unreadable, None), None),
            (plain(TrustState::None, Some(7)), None),
            (anchored(Some((1 << 53) - 1)), None),
        ]
        .into_iter()
        .enumerate()
        {
            let at_ms = T0 + row as u64;
            let row = 900 + u32::try_from(row).expect("small");
            assert_eq!(world.send(row, &report, at_ms).await, CommitTrustReportOutcome::Stored(carried_out));
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            let stored = tx.device_trust_report(&world.device).await.expect("read").expect("a report");
            assert_eq!((stored.report, stored.reported_at_ms), (report, at_ms));
        }
        // MT-35, MT-64: another tenant sees none of it, and counts its own devices alone.
        let other = scope(&id(&fixture_id(2, 1)));
        let mut tx = other.begin_read(&world.db).await.expect("begin");
        assert_eq!(tx.device_trust_report(&world.device).await.expect("read"), None);
        let states: Vec<_> = tx.trust_reports().await.expect("read").into_iter().flatten().collect();
        assert!(states.iter().all(|stored| stored.report.state == TrustState::None));
        drop(tx);
        world.end().await;
    });
}

#[test]
fn mt_165_a_device_that_is_gone_stores_nothing_and_is_not_counted() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let count = async |world: &World| {
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            tx.trust_reports().await.expect("read")
        };
        let all = count(&world).await;
        assert!(all.iter().all(Option::is_none), "a device that said nothing is counted all the same");
        let device = world.device.as_str().to_owned();
        for (column, outcome) in [
            ("agent_removed_at", CommitTrustReportOutcome::DeviceAgentRemoved),
            ("revoked_at", CommitTrustReportOutcome::DeviceRevoked),
        ] {
            must(&mut world.admin, &format!("UPDATE app.devices SET {column} = now() WHERE id = '{device}'")).await;
            assert_eq!(world.send(900, &anchored(None), T0).await, outcome);
            assert_eq!(count(&world).await.len(), all.len() - 1);
        }
        world.end().await;
    });
}

#[test]
fn mt_165_an_older_agent_takes_the_report_away_and_the_locks_have_their_order() {
    run(async {
        let Some(world) = World::start().await else { return };
        world.send(900, &anchored(Some(3)), T0).await;
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        let refused = tx.forget_trust_report(&world.device).await.expect_err("without the device's row");
        assert_eq!(refused.kind(), ErrorKind::LockOrder);
        let refused = tx.commit_trust_report(&new_id(901), &world.device, &anchored(None), T0).await;
        assert_eq!(refused.expect_err("without the tenant's row").kind(), ErrorKind::LockOrder);
        drop(tx);

        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        assert!(matches!(
            tx.commit_trust_report(&new_id(902), &world.device, &anchored(None), T0).await,
            Ok(CommitTrustReportOutcome::Stored(None))
        ));
        tx.forget_trust_report(&world.device).await.expect("the device's row is held");
        tx.commit().await.expect("commit");
        let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
        assert_eq!(tx.device_trust_report(&world.device).await.expect("read"), None);
        drop(tx);
        world.end().await;
    });
}

#[test]
fn mt_165_the_database_holds_a_row_to_its_state() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let (tenant, device) = (fixture_id(1, 1), world.device.as_str().to_owned());
        for bad in [
            "state = 'other'",
            "state = 'anchor'",
            "state = 'unreadable'",
            "change_serial = NULL",
            "change_serial = 9007199254740992",
            "mark_ms = 1",
            "list_serial = 1, list_expires_ms = 1",
            "state = 'anchor', anchor_tenant_id = id, root_key = '\\x00', mark_ms = 0, enforces = '{}'",
            "state = 'anchor', anchor_tenant_id = id, root_key = sha256(''), mark_ms = 0, enforces = '{}', list_serial = 1",
            "state = 'anchor', anchor_tenant_id = id, root_key = sha256(''), mark_ms = 0, \
         enforces = '{a,b,c,d,e,f,g,h,i}'",
        ] {
            must(
                &mut world.admin,
                &format!(
                    "INSERT INTO app.device_trust (id, tenant_id, device_id, state, change_serial, reported_at)
                 VALUES (gen_random_uuid(), '{tenant}', '{device}', 'none', 0, now()) ON CONFLICT DO NOTHING"
                ),
            )
            .await;
            let changed = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "UPDATE app.device_trust SET {bad} WHERE device_id = '{device}'"
            )))
            .execute(&mut world.admin)
            .await;
            assert_eq!(sqlstate(&changed.expect_err(bad)), "23514", "{bad}");
        }
        world.end().await;
    });
}
