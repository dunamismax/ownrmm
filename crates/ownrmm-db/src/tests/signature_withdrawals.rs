//! What operators took back, and which device has it (`MT-176` to `MT-178`; `PR-208`).

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{
    RULE_LIFE_MS, TakenBack, TrustReport, TrustReportFrame, TrustState, Withdrawal, Withdrawn, WithdrawnRule,
};
use sqlx::PgConnection;

use super::{ADMIN, T0, count, fixture_id, id, must, new_id, sqlstate, text, two_tenants};
use crate::cross_tenant::{Claimed, drop_signature_withdrawals};
use crate::testing::{TestDatabase, run};
use crate::{
    Db, ErrorKind, Hold, ListedWithdrawal, NewSignatureWithdrawal, TenantScope, WithdrawalAnswer, withdrawal_ends_ms,
};

const HOUR: u64 = 60 * 60 * 1000;
const DAY: u64 = 24 * HOUR;
const KEY: &str = "0123456789abcdef";

struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
    tenant: Id,
    /// A device in the mode, and one of the same tenant that is not.
    device: Id,
    other: Id,
    rows: std::cell::Cell<u32>,
}

impl World {
    /// Tenant 1 without the fixture's withdrawal, with a list that has [`KEY`].
    async fn start() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        let (tenant, device, other) = (fixture_id(1, 1), fixture_id(1, 6), new_id(60).to_string());
        must(
            &mut admin,
            &format!(
                "DELETE FROM app.signature_withdrawal_devices; DELETE FROM app.signature_withdrawals;
                 DELETE FROM app.device_trust;
                 INSERT INTO app.devices (id, tenant_id, site_id, ring, hostname, enrolled_at)
                     SELECT '{other}', tenant_id, site_id, ring, 'OUTSIDE-1', enrolled_at FROM app.devices WHERE id = '{device}';
                 UPDATE app.tenant_settings
                 SET signing_root_key = decode(repeat('00', 32), 'hex'), signing_key_list = '{{}}',
                     signing_list_serial = 1, signing_list_expires_at = now(), signing_key_ids = ARRAY['{KEY}']"
            ),
        )
        .await;
        let tenant = id(&tenant);
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope");
        let db = database.connect(3).await;
        let rows = std::cell::Cell::new(1_000);
        let world = Self { database, admin, db, scope, tenant, device: id(&device), other: id(&other), rows };
        world.report(Some(7)).await;
        Some(world)
    }

    fn row(&self) -> Id {
        self.rows.set(self.rows.get() + 1);
        new_id(self.rows.get())
    }

    /// The device says that it is in the mode with this mark, or that it is not in it.
    async fn report(&self, mark_ms: Option<u64>) {
        let anchor = mark_ms.map(|mark_ms| TrustReport {
            tenant_id: self.tenant.clone(),
            root: FixedBytes([0; 32]),
            list_serial: None,
            list_expires_ms: None,
            mark_ms,
            enforces: vec!["script".to_owned()],
        });
        let state = if anchor.is_some() { TrustState::Anchor } else { TrustState::None };
        let report = TrustReportFrame { state, anchor, change_serial: Some(0) };
        self.report_for(&self.device, &report).await;
    }

    async fn report_for(&self, device: &Id, report: &TrustReportFrame) {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        tx.commit_trust_report(&self.row(), device, report, T0).await.expect("stored");
        tx.commit().await.expect("commit");
    }

    async fn store(&self, withdrawal: Withdrawal, statement: &str, now_ms: u64) -> bool {
        let new = NewSignatureWithdrawal {
            row_id: self.row(),
            withdrawal,
            key_id: KEY.to_owned(),
            statement: statement.to_owned(),
        };
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("tenant");
        let stored = tx.store_signature_withdrawals(&[new], &id(ADMIN), now_ms).await.expect("stored");
        tx.commit().await.expect("commit");
        stored == [true]
    }

    /// The text of what the device is sent next, and its row.
    async fn due(&self, device: &Id, left_alone: &[Id], now_ms: u64) -> Option<(String, Id)> {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        let due = tx.withdrawal_to_send(device, left_alone, now_ms).await.expect("read");
        due.map(|due| (due.statement, due.id))
    }

    async fn says(&self, withdrawal: &Id, answer: WithdrawalAnswer<'_>) {
        self.says_for(&self.device, withdrawal, answer).await;
    }

    async fn says_for(&self, device: &Id, withdrawal: &Id, answer: WithdrawalAnswer<'_>) {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("tenant");
        tx.lock_devices_for_trust_changes(std::slice::from_ref(device)).await.expect("locked");
        tx.note_withdrawal_answer(&self.row(), device, withdrawal, answer, T0 + 5).await.expect("noted");
        tx.commit().await.expect("commit");
    }

    async fn listed(&self) -> Vec<ListedWithdrawal> {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        tx.signature_withdrawals(None, 100).await.expect("read").expect("a page").0
    }

    async fn end(self) {
        self.db.close().await;
        drop(self.admin);
        self.database.destroy().await;
    }

    fn run(&self, statement: u32, signed_ms: u64, expires_ms: u64) -> Withdrawal {
        Withdrawal {
            tenant_id: self.tenant.clone(),
            device_id: Some(self.device.clone()),
            every_pc: None,
            signed_ms: T0,
            withdrawn: TakenBack::Once(Withdrawn { statement_id: new_id(statement), signed_ms, expires_ms }),
        }
    }

    fn rule(&self, rule: u32, signed_ms: u64) -> Withdrawal {
        let withdrawn = TakenBack::Rule(WithdrawnRule { rule_id: new_id(rule), signed_ms });
        Withdrawal { device_id: None, every_pc: Some(true), withdrawn, ..self.run(1, 0, 1) }
    }
}

fn counts(one: &ListedWithdrawal) -> (u32, u32, u32, u32, u32) {
    (one.accepted, one.pending, one.outside, one.unknown, one.other_tenant)
}

#[test]
fn pr_208_a_device_is_sent_each_until_it_has_it_and_again_when_it_may_have_forgotten() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let device = world.device.clone();
        assert_eq!(world.due(&device, &[], T0).await, None);
        assert!(world.store(world.run(1, T0 - HOUR, T0 + DAY), "a run", T0).await);
        assert!(world.store(world.rule(2, T0 - DAY), "a rule", T0 + 1).await);

        // The one that was stored first, and past the one that is left alone.
        let (text, run) = world.due(&device, &[], T0).await.expect("the run");
        assert_eq!(text, "a run");
        let (text, rule) = world.due(&device, std::slice::from_ref(&run), T0).await.expect("the rule");
        assert_eq!(text, "a rule");
        assert_eq!(world.due(&device, &[run.clone(), rule.clone()], T0).await, None);
        // A device that says nothing, or that it is not in the mode, is sent nothing.
        assert_eq!(world.due(&world.other, &[], T0).await, None);
        // One that has ended is of no use, at the end itself too (PR-157).
        assert_eq!(world.due(&device, &[], T0 + DAY).await.map(|due| due.0), Some("a rule".to_owned()));
        assert_eq!(world.due(&device, &[], T0 - DAY + RULE_LIFE_MS).await, None);

        // A refusal ends nothing, and an acceptance does.
        world.says(&run, WithdrawalAnswer::Refused("no_time", None)).await;
        assert_eq!(world.due(&device, &[], T0).await.map(|due| due.1), Some(run.clone()));
        world.says(&run, WithdrawalAnswer::Accepted).await;
        world.says(&rule, WithdrawalAnswer::Accepted).await;
        assert_eq!(world.due(&device, &[], T0).await, None);
        // Any other mark says that the record may be a new one, an earlier one too. The same mark says nothing.
        for mark_ms in [6, 8] {
            world.report(Some(mark_ms)).await;
            assert_eq!(world.due(&device, &[], T0).await.map(|due| due.1), Some(run.clone()), "{mark_ms}");
        }
        world.report(Some(7)).await;
        assert_eq!(world.due(&device, &[], T0).await, None);
        world.report(None).await;
        assert_eq!(world.due(&device, &[], T0).await, None, "outside the mode");
        world.report(Some(9)).await;
        assert!(world.due(&device, &[], T0).await.is_some(), "it joined again");
        // A device that trusts another tenant's root key would take nothing of this one.
        let elsewhere = format!("UPDATE app.device_trust SET anchor_tenant_id = '{}'", fixture_id(2, 1));
        must(&mut world.admin, &elsewhere).await;
        assert_eq!(world.due(&device, &[], T0).await, None);
        world.report(Some(9)).await;
        assert!(world.due(&device, &[], T0).await.is_some());

        // Nor is one whose signer has left the list: no device would take it.
        must(&mut world.admin, "UPDATE app.tenant_settings SET signing_key_ids = '{}'").await;
        assert_eq!(world.due(&device, &[], T0).await, None);
        // An answer to one that is not there any more is not kept.
        world.says(&new_id(9), WithdrawalAnswer::Accepted).await;
        assert_eq!(count(&mut world.admin, "SELECT count(*) FROM app.signature_withdrawal_devices").await, 2);
        world.end().await;
    });
}

#[test]
fn mt_176_a_later_one_takes_the_place_of_an_earlier_one_and_never_the_reverse() {
    run(async {
        let Some(world) = World::start().await else { return };
        let device = world.device.clone();
        assert!(world.store(world.run(1, T0 - HOUR, T0 + 3 * DAY), "ends late", T0).await);
        assert!(!world.store(world.run(1, T0 - HOUR, T0 + DAY), "ends early", T0 + 1).await);
        let (text, run) = world.due(&device, &[], T0).await.expect("one");
        assert_eq!(text, "ends late");
        world.says(&run, WithdrawalAnswer::Accepted).await;
        // The very same changes nothing. Signed once more, who has it still has it.
        assert!(!world.store(world.run(1, T0 - HOUR, T0 + 3 * DAY), "ends late", T0 + 2).await);
        assert_eq!(world.listed().await[0].id, run);
        assert!(world.store(world.run(1, T0 - HOUR, T0 + 3 * DAY), "by somebody else", T0 + 3).await);
        assert_eq!(world.due(&device, &[], T0).await, None);
        let listed = world.listed().await;
        assert_eq!(listed.iter().map(counts).collect::<Vec<_>>(), [(1, 0, 0, 0, 0)]);
        assert_ne!(listed[0].id, run, "a new name, so that no connection leaves it alone");
        // Who refused the first is sent the second.
        assert!(world.store(world.run(3, T0 - HOUR, T0 + DAY), "by one", T0 + 3).await);
        let (_, first) = world.due(&device, &[], T0).await.expect("one");
        world.says(&first, WithdrawalAnswer::Refused("unknown_signer", None)).await;
        assert!(world.store(world.run(3, T0 - HOUR, T0 + DAY), "by another", T0 + 3).await);
        let (text, second) = world.due(&device, std::slice::from_ref(&first), T0).await.expect("the other's");
        assert_eq!(text, "by another");
        let listed = world.listed().await;
        let of_second = listed.iter().find(|one| one.id == second).expect("listed");
        assert_eq!(of_second.pending_devices[0].reason, None, "it has said nothing about this one yet");
        world.says(&second, WithdrawalAnswer::Accepted).await;

        assert!(world.store(world.rule(2, T0), "until now", T0 + 4).await);
        assert!(!world.store(world.rule(2, T0 - 1), "until before", T0 + 5).await);
        let (_, rule) = world.due(&device, &[], T0).await.expect("the rule");
        world.says(&rule, WithdrawalAnswer::Accepted).await;
        assert_eq!(world.due(&device, &[], T0).await, None);
        // One that takes back more is another one: the answer to the first does not count for it, however late it comes.
        assert!(world.store(world.rule(2, T0 + 1), "until later", T0 + 6).await);
        world.says(&rule, WithdrawalAnswer::Accepted).await;
        let (text, later) = world.due(&device, &[], T0).await.expect("the later one");
        assert_eq!(text, "until later");
        assert_ne!(later, rule);
        world.end().await;
    });
}

#[test]
fn mt_177_the_list_counts_who_has_it_and_names_who_does_not() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        must(&mut world.admin, "UPDATE app.rules SET id = id").await;
        world.store(world.run(1, T0 - HOUR, T0 + DAY), "a run", T0).await;
        world.store(world.rule(2, T0 - DAY), "a rule", T0 + 1).await;
        let listed = world.listed().await;
        let [rule, run] = listed.as_slice() else { panic!("{listed:?}") };
        assert_eq!((run.run.as_ref(), run.rule.as_ref()), (Some(&(world.device.clone(), new_id(1))), None));
        assert_eq!((rule.run.as_ref(), rule.rule.as_ref(), rule.name.as_ref()), (None, Some(&new_id(2)), None));
        assert_eq!((run.withdrawn_signed_ms, run.ends_ms), (T0 - HOUR, T0 + DAY));
        assert_eq!((rule.ends_ms, rule.key_id.as_str()), (T0 - DAY + RULE_LIFE_MS, KEY));
        assert_eq!(
            (counts(run), counts(rule)),
            ((0, 1, 0, 0, 0), (0, 1, 0, 1, 0)),
            "the other device has not reported yet"
        );
        assert_eq!(rule.pending_devices.iter().map(|pc| &pc.device).collect::<Vec<_>>(), [&world.device]);
        assert_eq!(run.name.as_ref(), Some(&rule.pending_devices[0].hostname));

        world.says(&run.id, WithdrawalAnswer::Accepted).await;
        world.says(&rule.id, WithdrawalAnswer::Refused("expired", Some("wall"))).await;
        let listed = world.listed().await;
        assert_eq!((counts(&listed[1]), counts(&listed[0])), ((1, 0, 0, 0, 0), (0, 1, 0, 1, 0)));
        assert_eq!(listed[0].pending_devices[0].reason.as_deref(), Some("expired"));
        // A device that left the mode moves to outside; one with another mark is pending again.
        world.report(None).await;
        assert_eq!(counts(&world.listed().await[1]), (0, 0, 1, 0, 0));
        world.report(Some(8)).await;
        assert_eq!(counts(&world.listed().await[1]), (0, 1, 0, 0, 0));
        // A record that cannot be read is pending with reason `no_record`, even if it accepted before.
        must(
            &mut world.admin,
            "UPDATE app.device_trust SET state = 'unreadable', anchor_tenant_id = NULL, root_key = NULL, mark_ms = NULL,
                    enforces = NULL, change_serial = NULL",
        )
        .await;
        let unreadable = world.listed().await;
        assert_eq!((counts(&unreadable[0]), counts(&unreadable[1])), ((0, 1, 0, 1, 0), (0, 1, 0, 0, 0)));
        assert_eq!(unreadable[0].pending_devices[0].reason.as_deref(), Some("no_record"));
        assert_eq!(unreadable[1].pending_devices[0].reason.as_deref(), Some("no_record"));
        let gone = format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", world.other.as_str());
        must(&mut world.admin, &gone).await;
        assert_eq!(counts(&world.listed().await[0]), (0, 1, 0, 0, 0), "a revoked device is not counted");

        // Pages, the last stored first.
        let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
        let (first, more) = tx.signature_withdrawals(None, 1).await.expect("read").expect("a page");
        assert_eq!((first[0].id.clone(), more), (listed[0].id.clone(), true));
        let (second, more) = tx.signature_withdrawals(Some(&first[0].id), 1).await.expect("read").expect("a page");
        assert_eq!((second[0].id.clone(), more), (listed[1].id.clone(), false));
        assert_eq!(tx.signature_withdrawals(Some(&new_id(3)), 1).await.expect("read"), None);
        assert_eq!(tx.count_signature_withdrawals().await.expect("read"), 2);
        assert!(tx.any_taken_back(&[new_id(1), new_id(5)]).await.expect("read"));
        assert!(!tx.any_taken_back(&[new_id(2)]).await.expect("read"), "that one is a rule");
        tx.rollback().await;
        world.end().await;
    });
}

#[test]
fn mt_176_the_sweep_drops_what_is_of_no_more_use_and_nothing_else() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let (device, tenant) = (world.device.as_str().to_owned(), world.tenant.as_str().to_owned());
        let on = "SELECT count(*) FROM app.signature_withdrawals";
        for (over, back) in [
            ("UPDATE app.signature_withdrawals SET withdrawn_signed_at = 'epoch', ends_at = now() - interval '1 day'".to_owned(), String::new()),
            (
                format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{device}'"),
                format!("UPDATE app.devices SET revoked_at = NULL WHERE id = '{device}'"),
            ),
            (
                format!("UPDATE app.devices SET agent_removed_at = now() WHERE id = '{device}'"),
                format!("UPDATE app.devices SET agent_removed_at = NULL WHERE id = '{device}'"),
            ),
            (
                format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant}'"),
                format!("UPDATE app.tenants SET archived_at = NULL WHERE id = '{tenant}'"),
            ),
        ] {
            must(&mut world.admin, "DELETE FROM app.signature_withdrawal_devices; DELETE FROM app.signature_withdrawals").await;
            world.store(world.run(1, T0 - HOUR, T0 + DAY), "a run", T0).await;
            must(&mut world.admin, "UPDATE app.signature_withdrawals SET ends_at = now() - interval '23 hours', withdrawn_signed_at = 'epoch'").await;
            let row = id(&text(&mut world.admin, "SELECT id::text FROM app.signature_withdrawals").await);
            world.says(&row, WithdrawalAnswer::Accepted).await;
            assert_eq!(drop_signature_withdrawals(&world.db).await.expect("swept"), 0, "a day is left to it");
            must(&mut world.admin, &over).await;
            assert_eq!(drop_signature_withdrawals(&world.db).await.expect("swept"), 1, "{over}");
            assert_eq!(count(&mut world.admin, on).await, 0, "{over}");
            assert_eq!(count(&mut world.admin, "SELECT count(*) FROM app.signature_withdrawal_devices").await, 0);
            if !back.is_empty() {
                must(&mut world.admin, &back).await;
            }
        }
        // A rule's is of no device, and stays when one goes.
        world.store(world.rule(2, T0), "a rule", T0).await;
        must(&mut world.admin, &format!("UPDATE app.signature_withdrawals SET withdrawn_signed_at = 'epoch', ends_at = now() + interval '1 day'; UPDATE app.devices SET revoked_at = now() WHERE id = '{device}'")).await;
        assert_eq!(drop_signature_withdrawals(&world.db).await.expect("swept"), 0);
        world.end().await;
    });
}

#[test]
fn mt_176_the_table_refuses_what_no_withdrawal_is_and_the_layer_asks_for_the_locks() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        world.store(world.run(1, T0 - HOUR, T0 + DAY), "a run", T0).await;
        for bad in [
            "rule_id = gen_random_uuid()",
            "device_id = NULL",
            "statement_id = NULL",
            "device_id = NULL, statement_id = NULL",
            "ends_at = withdrawn_signed_at",
            "key_id = 'Alice'",
            "statement = repeat('x', 8193)",
        ] {
            let changed = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("UPDATE app.signature_withdrawals SET {bad}")));
            assert_eq!(
                changed.execute(&mut world.admin).await.map(|_| ()).map_err(|error| sqlstate(&error)),
                Err("23514".to_owned()),
                "{bad}"
            );
        }
        assert_eq!(withdrawal_ends_ms(&world.rule(2, 5).withdrawn), 5 + RULE_LIFE_MS);
        // Without the tenant's row, or for a rule on one device.
        let new = NewSignatureWithdrawal {
            row_id: world.row(),
            withdrawal: world.rule(2, T0),
            key_id: KEY.to_owned(),
            statement: "x".to_owned(),
        };
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        let refused =
            tx.store_signature_withdrawals(std::slice::from_ref(&new), &id(ADMIN), T0).await.expect_err("no lock");
        assert_eq!(refused.kind(), ErrorKind::LockOrder);
        tx.lock_tenant(Hold::Exclusive).await.expect("tenant");
        let one = Withdrawal { device_id: Some(world.device.clone()), every_pc: None, ..new.withdrawal.clone() };
        let new = NewSignatureWithdrawal { withdrawal: one, ..new };
        let refused =
            tx.store_signature_withdrawals(std::slice::from_ref(&new), &id(ADMIN), T0).await.expect_err("one device");
        assert_eq!(refused.kind(), ErrorKind::Invalid);
        let (row, withdrawal) = (new_id(70), new_id(71));
        let answer = tx.note_withdrawal_answer(&row, &world.device, &withdrawal, WithdrawalAnswer::Accepted, T0).await;
        assert_eq!(answer.expect_err("no device's row").kind(), ErrorKind::LockOrder);
        drop(tx);
        world.end().await;
    });
}

#[test]
fn mt_177_si_38_five_bucket_partition_post_accept_transitions_and_answer_guard() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        // Add four more active devices plus one agent-removed device to exercise every bucket simultaneously.
        let (outside_dev, unreadable_dev, foreign_dev, alt_root_dev, removed_dev) =
            (new_id(61), new_id(62), new_id(63), new_id(64), new_id(65));
        for (dev, name, removed) in [
            (&outside_dev, "OUTSIDE-EXPLICIT", false),
            (&unreadable_dev, "UNREADABLE-1", false),
            (&foreign_dev, "FOREIGN-1", false),
            (&alt_root_dev, "ALT-ROOT-1", false),
            (&removed_dev, "REMOVED-1", true),
        ] {
            let removed_sql = if removed { "now()" } else { "NULL" };
            must(
                &mut world.admin,
                &format!(
                    "INSERT INTO app.devices (id, tenant_id, site_id, ring, hostname, enrolled_at, agent_removed_at)
                     SELECT '{dev}', tenant_id, site_id, ring, '{name}', enrolled_at, {removed_sql}
                     FROM app.devices WHERE id = '{}'",
                    world.device
                ),
            )
            .await;
        }
        let anchor_report = |tenant_id: Id, root_byte: u8, mark_ms: u64| TrustReportFrame {
            state: TrustState::Anchor,
            anchor: Some(TrustReport {
                tenant_id,
                root: FixedBytes([root_byte; 32]),
                list_serial: None,
                list_expires_ms: None,
                mark_ms,
                enforces: vec!["script".to_owned()],
            }),
            change_serial: Some(0),
        };

        world
            .report_for(
                &outside_dev,
                &TrustReportFrame { state: TrustState::None, anchor: None, change_serial: Some(0) },
            )
            .await;
        world
            .report_for(
                &unreadable_dev,
                &TrustReportFrame { state: TrustState::Unreadable, anchor: None, change_serial: None },
            )
            .await;
        world.report_for(&foreign_dev, &anchor_report(id(&fixture_id(2, 1)), 2, 7)).await;
        // Same tenant, different root key: still receives withdrawals under PR-208 and starts in pending.
        world.report_for(&alt_root_dev, &anchor_report(world.tenant.clone(), 9, 11)).await;
        // Removed device has a trust row too, and must still be excluded from every bucket.
        world.report_for(&removed_dev, &anchor_report(world.tenant.clone(), 0, 7)).await;

        assert!(world.store(world.rule(20, T0 - DAY), "partition rule", T0).await);
        let rule_id = world.listed().await[0].id.clone();

        // Guard (MT-177 / Q-87 Minor 2): Accepted ack must never fabricate mark_ms = 0 when not anchored to this tenant.
        for non_anchored in [&world.other, &outside_dev, &unreadable_dev, &foreign_dev] {
            world.says_for(non_anchored, &rule_id, WithdrawalAnswer::Accepted).await;
        }
        assert_eq!(
            count(&mut world.admin, "SELECT count(*) FROM app.signature_withdrawal_devices").await,
            0,
            "Accepted without same-tenant anchor must write nothing"
        );
        // Refusal is still recorded when not anchored.
        world.says_for(&unreadable_dev, &rule_id, WithdrawalAnswer::Refused("no_time", None)).await;
        assert_eq!(count(&mut world.admin, "SELECT count(*) FROM app.signature_withdrawal_devices").await, 1);

        // `world.device` accepts -> 1 accepted, 2 pending (unreadable + alt_root), 1 outside, 1 unknown, 1 other_tenant.
        world.says_for(&world.device, &rule_id, WithdrawalAnswer::Accepted).await;
        let listed = world.listed().await;
        assert_eq!(counts(&listed[0]), (1, 2, 1, 1, 1));
        assert_eq!(listed[0].pending_devices.len(), 2);
        let alt_entry =
            listed[0].pending_devices.iter().find(|pc| pc.device == alt_root_dev).expect("alt root pending");
        let unr_entry =
            listed[0].pending_devices.iter().find(|pc| pc.device == unreadable_dev).expect("unreadable pending");
        assert_eq!(alt_entry.reason, None);
        // Unreadable reports `no_record`, overriding any earlier refusal reason.
        assert_eq!(unr_entry.reason.as_deref(), Some("no_record"));

        // Same-tenant different-root-key PC receives the withdrawal under PR-208 and moves from pending to accepted.
        assert_eq!(world.due(&alt_root_dev, &[], T0).await.map(|due| due.1), Some(rule_id.clone()));
        world.says_for(&alt_root_dev, &rule_id, WithdrawalAnswer::Accepted).await;
        assert_eq!(counts(&world.listed().await[0]), (2, 1, 1, 1, 1));

        // Post-accept downgrade transitions on `world.device` (previously accepted at mark_ms = 7):
        // 1. Leaves signed-script mode -> moves from accepted to outside.
        world
            .report_for(
                &world.device,
                &TrustReportFrame { state: TrustState::None, anchor: None, change_serial: Some(1) },
            )
            .await;
        assert_eq!(counts(&world.listed().await[0]), (1, 1, 2, 1, 1));
        // 2. Becomes unreadable -> moves to pending with reason `no_record`.
        world
            .report_for(
                &world.device,
                &TrustReportFrame { state: TrustState::Unreadable, anchor: None, change_serial: None },
            )
            .await;
        let listed = world.listed().await;
        assert_eq!(counts(&listed[0]), (1, 2, 1, 1, 1));
        let dev_entry = listed[0].pending_devices.iter().find(|pc| pc.device == world.device).expect("device pending");
        assert_eq!(dev_entry.reason.as_deref(), Some("no_record"));
        // 3. Switches to foreign tenant with the SAME mark_ms = 7 -> moves to other_tenant (never accepted).
        world.report_for(&world.device, &anchor_report(id(&fixture_id(2, 1)), 2, 7)).await;
        assert_eq!(counts(&world.listed().await[0]), (1, 1, 1, 1, 2));
        // 4. Loses trust row (`t.state IS NULL`) -> moves to unknown (never accepted or outside).
        must(&mut world.admin, &format!("DELETE FROM app.device_trust WHERE device_id = '{}'", world.device)).await;
        assert_eq!(counts(&world.listed().await[0]), (1, 1, 1, 2, 1));
        world.end().await;
    });
}

/// `SR-009`, `MT-93`, `MT-95`, `PR-208`: `note_withdrawal_answer` racing `x_drop_signature_withdrawals` must wait on
/// `Place::SignatureWithdrawal` (`FOR KEY SHARE`) and succeed cleanly (no `23503 foreign_key_violation`) when the
/// sweep deletes the withdrawal; `x_drop_signature_withdrawals` must use `MATERIALIZED`, `lock_timeout`, and a
/// tenant-scoped child delete.
#[test]
fn sr_009_mt_93_mt_95_pr_208_note_withdrawal_answer_survives_concurrent_sweep_without_23503() {
    use sqlx::Connection;

    use crate::testing::waiting_for_a_lock;

    run(async {
        let Some(mut world) = World::start().await else { return };
        assert!(world.store(world.run(1, T0 - HOUR, T0 + DAY), "expiring run", T0).await);
        must(
            &mut world.admin,
            "UPDATE app.signature_withdrawals SET withdrawn_signed_at = 'epoch', ends_at = now() - interval '2 days'",
        )
        .await;
        let withdrawal_id = id(&text(&mut world.admin, "SELECT id::text FROM app.signature_withdrawals").await);

        // Session A: run the sweep in an open transaction, holding FOR UPDATE on `W` (uncommitted delete).
        let mut sweep = super::web(&world.database).await;
        let mut sweep_tx = sweep.begin().await.expect("sweep begin");
        let dropped: i32 = sqlx::query_scalar("SELECT app.x_drop_signature_withdrawals(500)")
            .fetch_one(&mut *sweep_tx)
            .await
            .expect("sweep call");
        assert_eq!(dropped, 1);

        // Session B: concurrent agent answer on the same withdrawal.
        let db = world.db.clone();
        let scope = world.scope.clone();
        let device = world.device.clone();
        let row_id = world.row();
        let w_clone = withdrawal_id.clone();
        let answer_task = tokio::spawn(async move {
            let mut tx = scope.begin(&db).await.expect("begin");
            tx.lock_tenant(Hold::Shared).await.expect("tenant");
            tx.lock_devices_for_trust_changes(std::slice::from_ref(&device)).await.expect("device");
            let res = tx.note_withdrawal_answer(&row_id, &device, &w_clone, WithdrawalAnswer::Accepted, T0 + 5).await;
            if res.is_ok() {
                tx.commit().await.expect("commit");
            }
            res
        });

        // Wait until Session B blocks on Session A's lock on `W`.
        for _ in 0..400 {
            if waiting_for_a_lock(&world.db).await >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(waiting_for_a_lock(&world.db).await >= 1, "Session B must be waiting on W");

        // Session A commits the deletion.
        sweep_tx.commit().await.expect("sweep commit");
        sweep.close().await.expect("close sweep");

        // Session B must wake up and return Ok(()) cleanly instead of 23503 ForeignKey.
        let res = tokio::time::timeout(std::time::Duration::from_secs(10), answer_task)
            .await
            .expect("answer timeout")
            .expect("join");
        assert!(res.is_ok(), "note_withdrawal_answer must ignore concurrently swept withdrawal, got: {res:?}");
        assert_eq!(count(&mut world.admin, "SELECT count(*) FROM app.signature_withdrawal_devices").await, 0);

        // Verify x_drop_signature_withdrawals uses MATERIALIZED CTE, lock_timeout, and tenant-scoped child delete.
        let def: String =
            sqlx::query_scalar("SELECT pg_get_functiondef('app.x_drop_signature_withdrawals(integer)'::regprocedure)")
                .fetch_one(&mut world.admin)
                .await
                .expect("funcdef");
        assert!(def.contains("MATERIALIZED"), "missing MATERIALIZED CTE in x_drop_signature_withdrawals: {def}");
        assert!(def.contains("lock_timeout"), "missing lock_timeout in x_drop_signature_withdrawals: {def}");
        assert!(def.contains("s.tenant_id"), "missing tenant_id predicate on child delete: {def}");

        world.end().await;
    });
}
