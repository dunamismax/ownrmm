//! Isolation between tenants: MT-75 and MT-76.

use sqlx::Connection;
use sqlx::postgres::PgConnection;

use super::{
    ADMIN, T0, TENANT_TABLES, count, count_in_tenant, exec, fixture_id, id, in_tenant, new_id, sqlstate, text,
    two_tenants, web,
};
use crate::testing::run;
use crate::{CreatedSite, Db, ErrorKind, Hold, NewDevice, NewJob, SITES_PER_TENANT, TenantScope};

/// The tables on which the web role lacks UPDATE, or DELETE (MT-20): there the attempt is refused outright.
const NO_UPDATE: &[&str] = &[
    "alert_events",
    "audit_events",
    "device_inventory_history",
    "device_uninstall_history",
    "job_output",
    "metric_rollups",
    "metric_samples",
    // Of the columns that name its tenant, device and operator (MT-160, item 1).
    "terminals",
    "update_decision_history",
    "update_decisions",
    "update_exceptions",
];
const NO_DELETE: &[&str] = &[
    "agent_rollout_targets",
    "alert_events",
    "audit_chain_heads",
    "audit_events",
    "device_keys",
    "device_uninstall_history",
    "device_uninstall_requests",
    "enrollment_tokens",
    "job_output",
    "metric_rollups",
    "metric_samples",
    "rule_occurrences",
    "rules",
    "tenant_script_versions",
    "tenant_settings",
    "terminals",
    "update_decision_history",
    "update_exceptions",
    "tenants",
];

fn tenant_column(table: &str) -> &'static str {
    if table == "tenants" { "id" } else { "tenant_id" }
}

/// "Changes nothing": no row affected, or, where the web role lacks the privilege, refused.
fn assert_changes_nothing(result: Result<u64, sqlx::Error>, lacks_privilege: bool, what: &str) {
    match result {
        Ok(rows) => {
            assert_eq!(rows, 0, "{what}: changed {rows} rows");
            assert!(!lacks_privilege, "{what}: the web role was expected to lack the privilege");
        }
        Err(error) => {
            assert_eq!(sqlstate(&error), "42501", "{what}");
            assert!(lacks_privilege, "{what}: refused, where an empty result was expected");
        }
    }
}

#[test]
fn mt_75_the_wrong_tenant_and_no_tenant_read_nothing_and_write_nothing() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let mut web = web(&database).await;
        let tenant_1 = fixture_id(1, 1);
        let tenant_2 = fixture_id(2, 1);

        for table in TENANT_TABLES {
            let column = tenant_column(table);
            let own =
                count(&mut admin, &format!("SELECT count(*) FROM app.{table} WHERE {column} = '{tenant_1}'")).await;
            assert!(own > 0, "{table}: the fixture has no row for tenant 1, so nothing was tested");
            let others =
                count(&mut admin, &format!("SELECT count(*) FROM app.{table} WHERE {column} = '{tenant_2}'")).await;
            assert!(others > 0, "{table}: the fixture has no row for tenant 2");
            // A copy of one of tenant 1's rows, to try to insert.
            let row = text(
                &mut admin,
                &format!("SELECT row_to_json(t)::text FROM app.{table} AS t WHERE {column} = '{tenant_1}' LIMIT 1"),
            )
            .await;
            let insert = format!(
                "INSERT INTO app.{table} SELECT * FROM json_populate_record(NULL::app.{table}, '{}'::json)",
                row.replace('\'', "''")
            );

            // With no tenant set: nothing is seen, nothing changes, nothing can be written (MT-28).
            assert_eq!(
                count_in_tenant(&mut web, None, &format!("SELECT count(*) FROM app.{table}")).await,
                0,
                "{table}"
            );
            assert_changes_nothing(
                in_tenant(&mut web, None, &format!("UPDATE app.{table} SET {column} = {column}")).await,
                NO_UPDATE.contains(table),
                &format!("{table}: UPDATE with no tenant"),
            );
            assert_changes_nothing(
                in_tenant(&mut web, None, &format!("DELETE FROM app.{table}")).await,
                NO_DELETE.contains(table),
                &format!("{table}: DELETE with no tenant"),
            );
            let refused = in_tenant(&mut web, None, &insert).await.expect_err("an INSERT with no tenant");
            assert_eq!(sqlstate(&refused), "42501", "{table}: INSERT with no tenant");

            // As tenant 2: tenant 1's rows are not there. Every statement here deliberately has no tenant
            // condition of its own, or names the wrong tenant, so only the policy holds it.
            assert_eq!(
                count_in_tenant(&mut web, Some(&tenant_2), &format!("SELECT count(*) FROM app.{table}")).await,
                others,
                "{table}: tenant 2 sees exactly its own rows"
            );
            assert_eq!(
                count_in_tenant(
                    &mut web,
                    Some(&tenant_2),
                    &format!("SELECT count(*) FROM app.{table} WHERE {column} = '{tenant_1}'")
                )
                .await,
                0,
                "{table}"
            );
            assert_changes_nothing(
                in_tenant(
                    &mut web,
                    Some(&tenant_2),
                    &format!("UPDATE app.{table} SET {column} = {column} WHERE {column} = '{tenant_1}'"),
                )
                .await,
                NO_UPDATE.contains(table),
                &format!("{table}: UPDATE of another tenant's rows"),
            );
            assert_changes_nothing(
                in_tenant(&mut web, Some(&tenant_2), &format!("DELETE FROM app.{table} WHERE {column} = '{tenant_1}'"))
                    .await,
                NO_DELETE.contains(table),
                &format!("{table}: DELETE of another tenant's rows"),
            );
            let refused =
                in_tenant(&mut web, Some(&tenant_2), &insert).await.expect_err("an INSERT for another tenant");
            assert_eq!(sqlstate(&refused), "42501", "{table}: INSERT of a row of tenant 1, as tenant 2");

            // As tenant 1: a row cannot be moved to tenant 2.
            let moved = in_tenant(
                &mut web,
                Some(&tenant_1),
                &format!("UPDATE app.{table} SET {column} = '{tenant_2}' WHERE {column} = '{tenant_1}'"),
            )
            .await
            .expect_err("a row moved to another tenant");
            assert_eq!(sqlstate(&moved), "42501", "{table}: moving a row to tenant 2");

            // And nothing was changed by any of it.
            assert_eq!(
                count(&mut admin, &format!("SELECT count(*) FROM app.{table} WHERE {column} = '{tenant_1}'")).await,
                own,
                "{table}"
            );
        }

        // A value that is not a UUID refuses the statement; it does not open every tenant (MT-30).
        let garbage = in_tenant(&mut web, Some("everything"), "SELECT count(*) FROM app.sites").await;
        assert_eq!(sqlstate(&garbage.expect_err("a tenant that is not a UUID")), "22P02");

        database.destroy().await;
    });
}

/// What tenant 2's scope can do with tenant 1's identifiers through this crate's own functions: nothing.
async fn the_api_reaches_only_its_own_tenant(db: &Db, admin: &mut PgConnection) {
    let scope = TenantScope::for_device(db, &id(&fixture_id(2, 6))).await.expect("the lookup").expect("tenant 2");
    assert_eq!(scope.tenant(), &id(&fixture_id(2, 1)));
    let mut tx = scope.begin(db).await.expect("a transaction");

    assert_eq!(tx.tenant().await.expect("the tenant").expect("exists").name, "tenant 2");
    assert_eq!(tx.site(&id(&fixture_id(1, 2))).await.expect("a lookup"), None);
    assert!(tx.site(&id(&fixture_id(2, 2))).await.expect("a lookup").is_some());
    let sites = tx.sites(None, 200).await.expect("the sites");
    assert_eq!(sites.iter().map(|site| site.id.clone()).collect::<Vec<_>>(), [id(&fixture_id(2, 2))]);
    assert_eq!(tx.device(&id(&fixture_id(1, 6))).await.expect("a lookup"), None);
    assert!(tx.device(&id(&fixture_id(2, 6))).await.expect("a lookup").is_some());
    assert_eq!(tx.job(&id(&fixture_id(1, 0x0b))).await.expect("a lookup"), None);
    assert!(tx.job(&id(&fixture_id(2, 0x0b))).await.expect("a lookup").is_some());
    assert_eq!(tx.job_output(&id(&fixture_id(1, 0x0b)), 0, 10).await.expect("foreign output"), []);
    let own_output = tx.job_output(&id(&fixture_id(2, 0x0b)), 0, 10).await.expect("own output");
    assert_eq!(own_output.len(), 1);
    assert_eq!(own_output.first().map(|c| c.data.as_slice()), Some(&b"ok"[..]));
    let entries = tx.audit_entries(0, 500).await.expect("the chain");
    assert_eq!(entries.len(), 1);
    assert_eq!(tx.audit_head().await.expect("the head").expect("exists").seq, 0);

    // Tenant 1's queued job is not claimed, and not expired, through tenant 2's scope.
    let keys = crate::credentials::SealingKeys::parse(&format!("1:{}", "11".repeat(32))).expect("keys");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    let claimed = tx.claim_queued_jobs(&id(&fixture_id(1, 6)), 4, T0, &keys).await.expect("a claim");
    assert!(claimed.claimed.is_empty() && claimed.unreadable.is_empty());
    tx.commit().await.expect("a commit");
    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert!(!tx.expire_job(&id(&fixture_id(1, 0x0b)), u64::MAX >> 12).await.expect("an expiry"));
    tx.commit().await.expect("a commit");
    let state = text(admin, &format!("SELECT state FROM app.jobs WHERE id = '{}'", fixture_id(1, 0x0b))).await;
    assert_eq!(state, "queued");

    // Tenant 1's job transitions and tenant library rows are invisible and untouchable through tenant 2's
    // scope even when RLS is bypassed (MT-27, MT-75).
    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(tx.job_record(&id(&fixture_id(1, 0x0b))).await.expect("job_record"), None);
    let reconnect = tx.device_reconnect_work(&id(&fixture_id(1, 6)), T0, &keys).await.expect("reconnect");
    assert!(reconnect.owed_cancels.is_empty() && reconnect.reminders.is_empty() && reconnect.sent_offers.is_empty());
    assert_eq!(
        tx.cancel_job(&id(&fixture_id(1, 0x0b)), &id(ADMIN), T0).await.expect("cancel"),
        crate::CancelJobOutcome::NotFound
    );
    tx.commit().await.expect("commit");

    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert!(!tx.erase_job_secret(&id(&fixture_id(1, 0x0b))).await.expect("erase foreign"));
    tx.commit().await.expect("commit");

    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(
        tx.record_job_ack(
            &id(&fixture_id(1, 6)),
            &ownrmm_proto::job::JobAck::Accepted { job_id: id(&fixture_id(1, 0x0b)) },
            T0,
        )
        .await
        .expect("ack foreign"),
        crate::JobAckOutcome::DeviceRevoked
    );
    tx.commit().await.expect("commit");

    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(
        tx.request_job_start(
            &id(&fixture_id(2, 6)),
            &ownrmm_proto::job::StartRequest {
                job_id: id(&fixture_id(1, 0x0b)),
                nonce: ownrmm_proto::job::StartNonce(ownrmm_proto::encoding::FixedBytes([7; 32])),
            },
            T0,
        )
        .await
        .expect("start foreign job on own dev"),
        crate::StartGrantOutcome::NotAllowed
    );
    tx.commit().await.expect("commit");

    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(
        tx.record_job_status(
            &id(&fixture_id(2, 6)),
            &ownrmm_proto::job::JobStatus {
                job_id: id(&fixture_id(1, 0x0b)),
                state: ownrmm_proto::job::AgentJobState::Running,
                started_ms: T0,
            },
            T0,
        )
        .await
        .expect("status foreign"),
        crate::JobStatusOutcome::NotAllowed
    );
    tx.commit().await.expect("commit");

    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(
        tx.append_job_output(
            &id(&fixture_id(2, 6)),
            &new_id(999),
            &ownrmm_proto::job::JobOutput {
                job_id: id(&fixture_id(1, 0x0b)),
                offset: 0,
                stream: ownrmm_proto::job::Stream::Stdout,
                data: ownrmm_proto::encoding::Bytes(b"x".to_vec()),
            },
            T0,
        )
        .await
        .expect("output foreign"),
        crate::JobOutputOutcome::NotAllowed
    );
    tx.commit().await.expect("commit");

    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(
        tx.record_job_result(
            &id(&fixture_id(2, 6)),
            &ownrmm_proto::job::JobResult {
                job_id: id(&fixture_id(1, 0x0b)),
                state: ownrmm_proto::job::AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(T0),
                finished_ms: T0 + 1,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: ownrmm_proto::encoding::Sha256Hex::of(&[]),
                check: None,
                updates: None,
                restart: None,
            },
            T0 + 1,
        )
        .await
        .expect("result foreign"),
        crate::JobResultOutcome::IgnoredForeign
    );
    tx.commit().await.expect("commit");

    // Tenant library isolation across tenants (MT-27, MT-70, MT-75).
    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    assert_eq!(tx.tenant_script(&id(&fixture_id(1, 9))).await.expect("script"), None);
    assert!(tx.tenant_script(&id(&fixture_id(2, 9))).await.expect("own script").is_some());
    assert_eq!(tx.tenant_script_version(&id(&fixture_id(1, 0x0a))).await.expect("ver"), None);
    assert!(tx.tenant_script_version(&id(&fixture_id(2, 0x0a))).await.expect("own ver").is_some());
    assert!(tx.tenant_script_versions(&id(&fixture_id(1, 9))).await.expect("vers").is_empty());
    assert_eq!(tx.tenant_scripts_page(None, 50).await.expect("page").len(), 1);
    assert_eq!(tx.archive_tenant_script(&id(&fixture_id(1, 9)), T0).await.expect("archive foreign"), None);
    assert_eq!(tx.lock_tenant_script_version(&id(&fixture_id(1, 0x0a))).await.expect("lock ver"), None);
    assert_eq!(
        tx.set_tenant_script_version_approval(&id(&fixture_id(1, 0x0a)), true, &id(ADMIN), T0)
            .await
            .expect("approve foreign"),
        None
    );
    tx.commit().await.expect("commit");

    // Tenant 1's inventory rows are invisible and untouchable through tenant 2's scope even with RLS
    // bypassed (MT-27, MT-75, MT-107 to MT-109).
    let mut tx = scope.begin_read(db).await.expect("read tx");
    assert_eq!(
        tx.inventory_section_state(&id(&fixture_id(1, 6)), ownrmm_proto::inventory::InventorySection::Software)
            .await
            .expect("foreign state"),
        None
    );
    assert!(
        tx.inventory_section_state(&id(&fixture_id(2, 6)), ownrmm_proto::inventory::InventorySection::Software)
            .await
            .expect("own state")
            .is_some()
    );
    assert_eq!(tx.device_inventory(&id(&fixture_id(1, 6))).await.expect("foreign inv"), None);
    assert!(tx.device_inventory(&id(&fixture_id(2, 6))).await.expect("own inv").is_some());
    assert_eq!(
        tx.device_inventory_section(&id(&fixture_id(1, 6)), ownrmm_proto::inventory::InventorySection::Software)
            .await
            .expect("foreign section"),
        None
    );
    assert_eq!(
        tx.device_inventory_history_page(
            &id(&fixture_id(1, 6)),
            ownrmm_proto::inventory::InventorySection::Software,
            None,
            100
        )
        .await
        .expect("foreign history"),
        None
    );
    let own_history = tx
        .device_inventory_history_page(
            &id(&fixture_id(2, 6)),
            ownrmm_proto::inventory::InventorySection::Software,
            None,
            100,
        )
        .await
        .expect("own history")
        .expect("own device");
    assert_eq!(own_history.len(), 1);
    let foreign_cursor = tx
        .device_inventory_history_page(
            &id(&fixture_id(2, 6)),
            ownrmm_proto::inventory::InventorySection::Software,
            Some(&id(&fixture_id(1, 0x17))),
            100,
        )
        .await
        .expect("foreign history cursor")
        .expect("own device");
    assert!(foreign_cursor.is_empty());
    let own_sw = tx
        .search_installed_software(&crate::SoftwareSearchFilter {
            name: Some("Fixture".to_owned()),
            version: None,
            site_id: None,
            include_revoked: true,
            after: None,
            limit: 100,
        })
        .await
        .expect("own sw");
    assert_eq!(own_sw.len(), 1);
    assert_eq!(own_sw.first().map(|r| r.device_id.clone()), Some(id(&fixture_id(2, 6))));
    let foreign_site_sw = tx
        .search_installed_software(&crate::SoftwareSearchFilter {
            name: None,
            version: None,
            site_id: Some(id(&fixture_id(1, 2))),
            include_revoked: true,
            after: None,
            limit: 100,
        })
        .await
        .expect("foreign site sw");
    assert!(foreign_site_sw.is_empty());
    let foreign_sw_cursor = tx
        .search_installed_software(&crate::SoftwareSearchFilter {
            name: None,
            version: None,
            site_id: None,
            include_revoked: true,
            after: Some(id(&fixture_id(1, 0x18))),
            limit: 100,
        })
        .await
        .expect("foreign sw cursor");
    assert!(foreign_sw_cursor.is_empty());
    let _ = tx.rollback().await;

    // A device in tenant 1's site, or a job for tenant 1's device: the composite keys refuse both (MT-13).
    let mut tx = scope.begin(db).await.expect("a transaction");
    let device = NewDevice {
        id: new_id(1),
        site: id(&fixture_id(1, 2)),
        public_key: [0xd1; 32],
        enrollment_token: None,
        enrolled_ms: T0,
        hostname: None,
        os_family: None,
        os_version: None,
        arch: None,
        agent_version: None,
    };
    assert_eq!(tx.insert_device(&device).await.expect_err("another tenant's site").kind(), ErrorKind::ForeignKey);
    drop(tx);
    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    let job = NewJob {
        id: new_id(2),
        device: id(&fixture_id(1, 6)),
        author: id(ADMIN),
        tenant_script_version: None,
        global_script_version: None,
        interpreter: ownrmm_proto::job::Interpreter::Sh,
        body: "true".to_owned(),
        args: Vec::new(),
        env: std::collections::BTreeMap::new(),
        stdin: None,
        secret_env: Vec::new(),
        secret_env_sealed: None,
        timeout_s: 60,
        output_cap_bytes: 0,
        created_ms: T0,
        expires_ms: T0 + 60_000,
        request_id: None,
        request_fingerprint: None,
    };
    assert_eq!(tx.enqueue_job(&job).await.expect_err("another tenant's device").kind(), ErrorKind::ForeignKey);
    drop(tx);
    // A job from tenant 1's script version, for tenant 2's own device.
    let mut tx = scope.begin(db).await.expect("a transaction");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant lock"), Some(false));
    let job = NewJob { device: id(&fixture_id(2, 6)), tenant_script_version: Some(id(&fixture_id(1, 0x0a))), ..job };
    assert_eq!(tx.enqueue_job(&job).await.expect_err("another tenant's script").kind(), ErrorKind::ForeignKey);
}

#[test]
fn mt_75_this_crates_statements_hold_with_row_level_security_bypassed() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        // As the web role, behind both barriers.
        let db = database.connect(2).await;
        the_api_reaches_only_its_own_tenant(&db, &mut admin).await;
        db.close().await;
        // As a role that bypasses row-level security: only each statement's own tenant condition and the
        // composite keys hold it now (MT-27), and the answers are the same.
        let bypass = database.connect_bypassing_row_security(2).await;
        let sees_everything = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM app.sites")
            .fetch_one(&bypass.pool)
            .await
            .expect("a count");
        assert_eq!(sees_everything, 2, "the bypass role must really bypass the policy, or this test proves nothing");
        the_api_reaches_only_its_own_tenant(&bypass, &mut admin).await;
        bypass.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_76_a_reused_connection_carries_no_tenant() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        // One connection, so every statement below is forced onto the connection the last one used.
        let db = database.connect(1).await;
        let outside = || async {
            let visible = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM app.sites").fetch_one(&db.pool).await;
            let setting =
                sqlx::query_scalar::<_, String>("SELECT coalesce(current_setting('app.tenant_id', true), '')")
                    .fetch_one(&db.pool)
                    .await;
            (visible.expect("a count"), setting.expect("the setting"))
        };
        let backend = || async {
            sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()").fetch_one(&db.pool).await.expect("the backend")
        };
        let first = backend().await;
        let scope = TenantScope::for_device(&db, &id(&fixture_id(1, 6))).await.expect("the lookup").expect("tenant 1");

        // A transaction that commits.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.sites(None, 10).await.expect("the sites").len(), 1);
        tx.commit().await.expect("a commit");
        assert_eq!(outside().await, (0, String::new()));

        // A transaction that is dropped half-way, as a cancelled request leaves it.
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
        assert!(matches!(
            tx.create_site(&new_id(1), "left half-done", T0, SITES_PER_TENANT).await.expect("a site"),
            CreatedSite::Created(_)
        ));
        assert_eq!(tx.sites(None, 10).await.expect("the sites").len(), 2);
        drop(tx);
        assert_eq!(outside().await, (0, String::new()));
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sites").await, 2, "the dropped transaction rolled back");

        // A transaction whose future is dropped while it waits on the database. The statement goes on running on
        // the server, and the connection is not handed out again until it has ended: the web role's
        // statement_timeout of 30 seconds is what bounds that (MT-23).
        let mut tx = scope.begin(&db).await.expect("a transaction");
        let slow = sqlx::query("SELECT pg_sleep(2)").execute(&mut *tx.tx);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(100), slow).await.is_err(), "it was cancelled");
        drop(tx);
        assert_eq!(outside().await, (0, String::new()));

        // The same for a transaction that failed (a check constraint refusal aborts the transaction).
        let mut tx = scope.begin(&db).await.expect("a transaction");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
        assert!(
            tx.create_site(&new_id(2), "", T0, SITES_PER_TENANT).await.is_err(),
            "an empty name is refused by the check constraint"
        );
        drop(tx);
        assert_eq!(outside().await, (0, String::new()));

        assert_eq!(backend().await, first, "every statement ran on one connection");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_76_a_prepared_statement_does_not_keep_the_tenant_it_was_planned_for() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        // Tenant 1 has three sites and tenant 2 one, so the two answers differ.
        for (row, name) in [(0x31, "branch"), (0x32, "depot")] {
            exec(
                &mut admin,
                &format!(
                    "INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ('{}', '{}', '{name}', now())",
                    fixture_id(1, row),
                    fixture_id(1, 1)
                ),
            )
            .await
            .expect("a site");
        }
        let mut web = web(&database).await;
        // One statement text, with no tenant condition of its own: sqlx prepares it once for the connection,
        // and after five runs PostgreSQL may keep one generic plan for it.
        let statement = "SELECT count(*) FROM app.sites WHERE name <> $1";
        let mut run_as = async |tenant: String| {
            let mut tx = web.begin().await.expect("a transaction");
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(&tenant)
                .execute(&mut *tx)
                .await
                .expect("set");
            let found: i64 = sqlx::query_scalar(statement).bind("nowhere").fetch_one(&mut *tx).await.expect("a count");
            tx.commit().await.expect("a commit");
            found
        };
        for _ in 0..6 {
            assert_eq!(run_as(fixture_id(1, 1)).await, 3);
        }
        assert_eq!(run_as(fixture_id(2, 1)).await, 1, "the seventh run is tenant 2's, and sees only tenant 2");
        assert_eq!(run_as(fixture_id(1, 1)).await, 3);

        // The statement really was prepared once and reused.
        let prepared = count(
            &mut web,
            "SELECT count(*) FROM pg_prepared_statements WHERE statement = 'SELECT count(*) FROM app.sites WHERE name <> $1'",
        )
        .await;
        assert_eq!(prepared, 1);
        database.destroy().await;
    });
}
