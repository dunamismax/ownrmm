//! The record of the terminals and the facts behind one (`MT-159` to `MT-162`; `RT-39`, `RT-40`, `RT-48`).

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::terminal::TerminalShell;
use sqlx::PgConnection;

use super::{
    ADMIN, ADMIN_SESSION, T0, count, exec, fixture_id, id, in_tenant, must, new_id, sqlstate, text, texts, two_tenants,
    web,
};
use crate::cross_tenant::{Claimed, due_lost_terminals, take_presence_epoch};
use crate::testing::{TestDatabase, run};
use crate::{
    Db, ErrorKind, Hold, NewTerminal, TenantScope, TenantTx, TerminalEndReason, TerminalEnding, TerminalFacts,
};

struct World {
    database: TestDatabase,
    admin: PgConnection,
    db: Db,
    scope: TenantScope,
    device: Id,
}

const ENTRIES: &str = "SELECT action || ' ' || actor_kind || ' ' || detail::text FROM app.audit_events
     WHERE action LIKE 'terminal.%' OR action = 'tenant.archive' ORDER BY tenant_id, seq";

impl World {
    async fn start() -> Option<Self> {
        let (database, mut admin) = two_tenants().await?;
        // The fixture's own rows, which no function of this crate wrote.
        must(&mut admin, "DELETE FROM app.terminals; DELETE FROM app.audit_events").await;
        let tenant = id(&fixture_id(1, 1));
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant }).expect("scope");
        let db = database.connect(3).await;
        Some(Self { database, admin, db, scope, device: id(&fixture_id(1, 6)) })
    }

    async fn begin(&self) -> TenantTx {
        let mut tx = self.scope.begin(&self.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("the tenant"), Some(false));
        tx
    }

    async fn open(&self, terminal: &Id, epoch: u64) {
        let mut tx = self.begin().await;
        tx.lock_devices_for_run(std::slice::from_ref(&self.device)).await.expect("the device");
        let new = NewTerminal {
            id: terminal.clone(),
            device: self.device.clone(),
            operator: id(ADMIN),
            shell: TerminalShell::Cmd,
            epoch,
        };
        tx.open_terminal(&new, T0).await.expect("opened");
        tx.commit().await.expect("committed");
    }

    async fn end(&self, terminal: &Id, ending: &TerminalEnding, at_ms: u64) -> bool {
        let mut tx = self.begin().await;
        let is_ended = tx.end_terminal(&self.device, terminal, ending, AuditActor::System, at_ms).await.expect("ended");
        tx.commit().await.expect("committed");
        is_ended
    }

    async fn facts(&self, terminal: Option<&Id>) -> TerminalFacts {
        let mut tx = self.scope.begin_read(&self.db).await.expect("begin");
        tx.terminal_facts(&id(ADMIN), &id(ADMIN_SESSION), &self.device, terminal).await.expect("facts")
    }
}

fn ending(reason: TerminalEndReason, ended_ms: u64) -> TerminalEnding {
    TerminalEnding { reason, detail: None, exit_code: None, ended_ms }
}

#[test]
fn mt_160_a_terminal_has_one_opening_and_one_end_in_the_record() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let terminal = new_id(1);
        world.open(&terminal, 1).await;
        let exited = TerminalEnding { exit_code: Some(-1), ..ending(TerminalEndReason::Exited, T0 + 5_000) };
        // It is written long after it happened (RT-39, item 3), and two ends at once leave the first.
        assert!(world.end(&terminal, &exited, T0 + 60_000).await);
        assert!(!world.end(&terminal, &ending(TerminalEndReason::AgentLost, T0 + 6_000), T0 + 61_000).await);
        assert!(!world.end(&new_id(2), &exited, T0).await, "one that was never written");
        let who = format!(r#""device_id":"{}","#, world.device.as_str());
        assert_eq!(
            texts(&mut world.admin, ENTRIES).await,
            [
                format!(r#"terminal.open operator {{{who}"operator_id":"{ADMIN}","shell":"cmd"}}"#),
                format!(
                    r#"terminal.close system {{{who}"ended_ms":{},"exit_code":-1,"open_ms":5000,"operator_id":"{ADMIN}","reason":"exited","shell":"cmd"}}"#,
                    T0 + 5_000
                ),
            ]
        );
        // What the agent said about the tree can come after the end, and counts once.
        for expected in [true, false] {
            let mut tx = world.begin().await;
            let noted = tx.note_terminal_tree_left(&world.device, &terminal, T0 + 7_000).await.expect("noted");
            tx.commit().await.expect("committed");
            assert_eq!(noted, expected);
        }
        let left = "SELECT count(*) FROM app.audit_events WHERE action = 'terminal.tree_left'";
        assert_eq!(count(&mut world.admin, left).await, 1);
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-243: the notice stays until the PC has started since. When it started is by its own clock, which may be days wrong.
#[test]
fn mt_243_what_a_terminal_left_is_told_until_the_pc_has_started_again() {
    const DAY: u64 = 86_400_000;
    run(async {
        let Some(mut world) = World::start().await else { return };
        must(&mut world.admin, "DELETE FROM app.device_inventory_history; DELETE FROM app.device_inventory_current")
            .await;
        let terminal = new_id(1);
        world.open(&terminal, 1).await;
        let left = T0 + 1_000_000;
        assert!(world.end(&terminal, &ending(TerminalEndReason::Exited, left), left).await);
        let shown = async |world: &World| {
            let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
            tx.device_detail(&world.device).await.expect("read").expect("a device").terminal_tree_left_ms
        };
        assert_eq!(shown(&world).await, None);
        let mut tx = world.begin().await;
        assert!(tx.note_terminal_tree_left(&world.device, &terminal, left).await.expect("noted"));
        tx.commit().await.expect("committed");
        assert_eq!(shown(&world).await, Some(left), "nothing is known of its starts");

        // What the PC says of its start, and when the server heard it. Its clock is two days ahead.
        let device = world.device.clone();
        let says = async |world: &mut World, generation: u64, boot: u64, received: u64| {
            let values = format!(
                "'{tenant}', '{device}', 'os', {generation}, '\\x{generation:064x}',
                 '{{\"boot_time_ms\":{{\"status\":\"ok\",\"value\":{boot}}}}}',
                 to_timestamp({received} / 1000.0), 'device_wall_clock', to_timestamp({received} / 1000.0)",
                tenant = fixture_id(1, 1),
                device = device.as_str(),
            );
            let columns = "(id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at,
                            time_source, received_at)";
            let (row, old) =
                (new_id(100).to_string(), new_id(100 + u32::try_from(generation).expect("small")).to_string());
            must(
                &mut world.admin,
                &format!(
                    "DELETE FROM app.device_inventory_current;
                     INSERT INTO app.device_inventory_current {columns} VALUES ('{row}', {values});
                     INSERT INTO app.device_inventory_history {columns} VALUES ('{old}', {values})"
                ),
            )
            .await;
        };
        let ahead = 2 * DAY;
        says(&mut world, 1, T0 - DAY + ahead, T0).await;
        assert_eq!(shown(&world).await, Some(left), "its clock is ahead, and it has not started since");
        // Another report of the same start, a little corrected.
        says(&mut world, 2, T0 - DAY + ahead + 30_000, left + 60_000).await;
        assert_eq!(shown(&world).await, Some(left));
        // It starts half an hour later.
        says(&mut world, 3, left + 1_800_000 + ahead, left + 1_860_000).await;
        assert_eq!(shown(&world).await, None);
        // What it had said before is not kept for ever. The oldest that is left counts then.
        must(&mut world.admin, "DELETE FROM app.device_inventory_history WHERE generation = 1").await;
        assert_eq!(shown(&world).await, None);
        must(&mut world.admin, "DELETE FROM app.device_inventory_history WHERE generation = 2").await;
        assert_eq!(shown(&world).await, Some(left), "too long is better than not at all");
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

#[test]
fn rt_48_every_reason_can_be_stored_and_no_other_word() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        for (n, reason) in (10..).zip(TerminalEndReason::ALL) {
            let terminal = new_id(n);
            world.open(&terminal, 1).await;
            let detail = (reason == TerminalEndReason::Refused).then(|| "machine_busy".to_owned());
            assert!(world.end(&terminal, &TerminalEnding { detail, ..ending(reason, T0) }, T0).await, "{reason:?}");
        }
        let words: Vec<_> = TerminalEndReason::ALL.iter().map(|reason| reason.as_str()).collect();
        let mut stored = texts(&mut world.admin, "SELECT end_reason FROM app.terminals").await;
        let mut wanted: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        stored.sort_unstable();
        wanted.sort_unstable();
        assert_eq!(stored, wanted);
        for broken in ["end_reason = 'because'", "end_detail = 'x'", "ended_at = NULL", "exit_code = 1"] {
            let sql = format!("UPDATE app.terminals SET {broken} WHERE end_reason = 'idle'");
            assert_eq!(sqlstate(&exec(&mut world.admin, &sql).await.expect_err(broken)), "23514");
        }
        world.open(&new_id(90), 1).await;
        for broken in ["end_detail = 'x'", "exit_code = 1", "end_reason = 'idle'", "ended_at = now()"] {
            let sql = format!("UPDATE app.terminals SET {broken} WHERE ended_at IS NULL");
            assert_eq!(sqlstate(&exec(&mut world.admin, &sql).await.expect_err(broken)), "23514", "{broken}");
        }
        // The spec's table has the same words, and no other (RT-48).
        let spec = include_str!("../../../../docs/spec/terminal.md");
        let from = spec.find("- **RT-48.**").expect("RT-48");
        let table = &spec[from..from + spec[from..].find("With `4401`").expect("its end")];
        for word in words {
            assert!(table.contains(&format!("`{word}`")), "RT-48 does not name {word}");
        }
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-160, item 1: the server's role can end a row and do nothing else to it.
#[test]
fn mt_160_the_web_role_changes_only_the_end_of_a_row() {
    run(async {
        let Some(world) = World::start().await else { return };
        world.open(&new_id(1), 1).await;
        let mut web = web(&world.database).await;
        let tenant = fixture_id(1, 1);
        for forbidden in [
            "DELETE FROM app.terminals",
            "UPDATE app.terminals SET opened_at = now()",
            "UPDATE app.terminals SET operator_id = operator_id",
            "UPDATE app.terminals SET epoch = 2",
        ] {
            let refused = in_tenant(&mut web, Some(&tenant), forbidden).await.expect_err(forbidden);
            assert_eq!(sqlstate(&refused), "42501", "{forbidden}");
        }
        let other = fixture_id(2, 1);
        let end = "UPDATE app.terminals SET ended_at = now(), end_reason = 'failed'";
        assert_eq!(in_tenant(&mut web, Some(&other), end).await.expect("no error"), 0, "another tenant's");
        assert_eq!(in_tenant(&mut web, Some(&tenant), end).await.expect("its own"), 1);
        drop(web);
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

#[test]
fn mt_159_nothing_is_written_without_the_locks_it_needs() {
    run(async {
        let Some(world) = World::start().await else { return };
        let terminal = new_id(1);
        world.open(&terminal, 1).await;
        let new = NewTerminal {
            id: new_id(2),
            device: world.device.clone(),
            operator: id(ADMIN),
            shell: TerminalShell::Cmd,
            epoch: 1,
        };
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        assert_eq!(tx.open_terminal(&new, T0).await.expect_err("no tenant").kind(), ErrorKind::LockOrder);
        assert_eq!(tx.set_technician_terminals(true, T0).await.expect_err("no tenant").kind(), ErrorKind::LockOrder);
        drop(tx);
        let mut tx = world.begin().await;
        assert_eq!(tx.open_terminal(&new, T0).await.expect_err("no device").kind(), ErrorKind::LockOrder);
        assert_eq!(
            tx.lock_terminal(&world.device, &terminal).await.expect_err("no device").kind(),
            ErrorKind::LockOrder
        );
        // A tenant that is held shared is not enough to change its settings.
        assert_eq!(tx.set_technician_terminals(true, T0).await.expect_err("shared").kind(), ErrorKind::LockOrder);
        drop(tx);
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-161: a server that was replaced finds nothing, and the current one finds its own and older ones.
#[test]
fn mt_161_only_the_current_server_finds_lost_terminals() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let first = take_presence_epoch(&world.db).await.expect("an epoch");
        let second = take_presence_epoch(&world.db).await.expect("another");
        world.open(&new_id(1), first).await;
        world.open(&new_id(2), second).await;
        world.open(&new_id(3), first).await;
        assert!(world.end(&new_id(3), &ending(TerminalEndReason::Idle, T0), T0).await);
        assert_eq!(due_lost_terminals(&world.db, first, 500).await.expect("a look"), []);
        assert_eq!(due_lost_terminals(&world.db, second + 1, 500).await.expect("a look"), []);
        let found = due_lost_terminals(&world.db, second, 500).await.expect("a look");
        let found: Vec<_> = found.into_iter().map(|lost| (lost.claimed.id, lost.epoch)).collect();
        assert_eq!(found, [(new_id(1), first), (new_id(2), second)]);
        assert_eq!(due_lost_terminals(&world.db, second, 1).await.expect("a look").len(), 1);
        assert_eq!(count(&mut world.admin, "SELECT count(*) FROM app.terminals WHERE ended_at IS NULL").await, 2);
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-160, item 3: the archive ends each open row in the same transaction, with an entry before its own.
#[test]
fn mt_160_an_archive_ends_every_open_terminal_before_its_own_entry() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        for n in 1..=3 {
            world.open(&new_id(n), 1).await;
        }
        assert!(world.end(&new_id(2), &ending(TerminalEndReason::Idle, T0), T0).await);
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("the tenant");
        tx.archive_tenant(&id(ADMIN), T0 + 9_000).await.expect("archived");
        tx.commit().await.expect("committed");
        let ended = "SELECT count(*) FROM app.terminals WHERE end_reason = 'tenant_archived'";
        assert_eq!(count(&mut world.admin, ended).await, 2);
        let names =
            "SELECT action FROM app.audit_events WHERE tenant_id = (SELECT tenant_id FROM app.terminals LIMIT 1)
             ORDER BY seq DESC LIMIT 3";
        assert_eq!(texts(&mut world.admin, names).await, ["tenant.archive", "terminal.close", "terminal.close"]);
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-242: whatever is missing reads as a reason to end the terminal, and never as leave to go on.
#[test]
fn mt_242_what_is_missing_counts_against_the_terminal() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let terminal = new_id(1);
        world.open(&terminal, 1).await;
        let facts = world.facts(Some(&terminal)).await;
        assert!(facts.is_open && !facts.tenant_archived && !facts.signed_script_mode);
        assert!(facts.operator.is_some_and(|operator| operator.is_super_admin && !operator.disabled));
        assert!(facts.session.is_some_and(|session| !session.revoked));
        assert!(facts.device.is_some_and(|device| !device.revoked && !device.agent_removed));
        assert!(!world.facts(None).await.is_open);
        assert!(!world.facts(Some(&new_id(9))).await.is_open);

        let mut tx = world.scope.begin_read(&world.db).await.expect("begin");
        // A session of somebody else, a device of another tenant and an operator who does not exist.
        let nobody = new_id(8);
        let facts = tx
            .terminal_facts(&nobody, &id(ADMIN_SESSION), &id(&fixture_id(2, 6)), Some(&terminal))
            .await
            .expect("facts");
        assert_eq!((facts.operator, facts.session, facts.role, facts.device), (None, None, None, None));
        assert!(!facts.is_open);
        drop(tx);
        must(&mut world.admin, "DELETE FROM app.tenant_settings").await;
        let facts = world.facts(Some(&terminal)).await;
        assert!(facts.signed_script_mode && !facts.technician_terminals, "no settings: no terminal");
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-162: the switch is off for a new tenant, and is stored with the time of the change.
#[test]
fn mt_162_the_switch_for_technicians_is_off_until_somebody_turns_it_on() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let default = "SELECT column_default FROM information_schema.columns
             WHERE table_schema = 'app' AND table_name = 'tenant_settings' AND column_name = 'technician_terminals'";
        assert_eq!(text(&mut world.admin, default).await, "false");
        let mut tx = world.scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("the tenant");
        for allowed in [true, false, true] {
            tx.set_technician_terminals(allowed, T0).await.expect("set");
            let policy = tx.terminal_policy().await.expect("read").expect("settings");
            assert_eq!(policy.technician_terminals, allowed);
        }
        drop(tx);
        drop(world.admin);
        world.db.close().await;
        world.database.destroy().await;
    });
}

/// MT-160, item 5; TM-53: what was open when the backup was made is ended before anybody uses the restored database.
#[test]
fn rt_57_restore() {
    run(async {
        let Some(mut world) = World::start().await else { return };
        let (open, over) = (new_id(1), new_id(2));
        world.open(&open, 1).await;
        world.open(&over, 1).await;
        assert!(world.end(&over, &ending(TerminalEndReason::Idle, T0 + 5), T0 + 5).await);
        for terminals_ended in [1, 0] {
            let restored =
                crate::maintenance::restore_quarantine_db_with(world.database.migration_options(), T0 + 30, 1000)
                    .await
                    .expect("quarantined");
            assert_eq!(restored.terminals_ended, terminals_ended);
        }
        let ends = "SELECT end_reason FROM app.terminals ORDER BY end_reason";
        assert_eq!(texts(&mut world.admin, ends).await, ["idle", "server_restart"]);
        let closes = "SELECT count(*) FROM app.audit_events WHERE action = 'terminal.close' AND actor_kind = 'system'";
        assert_eq!(count(&mut world.admin, closes).await, 2, "one for each");
        world.database.destroy().await;
    });
}
