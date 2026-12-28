//! Job output monthly partitioning, retention across active and archived tenants, exact 90-day boundary
//! enforcement, restored-data reconciliation before reopening access, and query plans:
//! MT-84, MT-97, MT-111, TM-35, TM-53, PR-86, PR-87, PR-129, Q-11 (`P1.4b`).

use ownrmm_proto::audit::AuditChain;
use ownrmm_proto::encoding::{Arch, Id, OsFamily, sha256};
use ownrmm_proto::job::Stream;
use sqlx::{Connection, Row};

use super::{
    ADMIN, ADMIN_SESSION, T0, count, exec, fixture_id, id, must, new_id, seed_platform, sqlstate, text, two_tenants,
    web,
};
use crate::cross_tenant::{self, OUTPUT_PURGE_BATCH};
use crate::maintenance::{self, OutputRetentionReport};
use crate::testing::{TestDatabase, run};
use crate::{
    ArchiveOutcome, CreatedSite, Db, ErrorKind, Hold, NewDevice, SITES_PER_TENANT, SuperAdminView, TenantScope,
};

/// Creates a historical `job_output_YYYYMM` partition for `months_ago` UTC months before `this_month`,
/// with the exact MT-84 RLS policy and revoked web privileges, as the database owner.
async fn ensure_job_output_partition(
    admin: &mut sqlx::postgres::PgConnection,
    db_name: &str,
    months_ago: i32,
) -> String {
    let owner = format!("{db_name}_owner");
    let web_role = format!("{db_name}_web");
    let partition: String = sqlx::query_scalar(
        "SELECT 'job_output_' || to_char((date_trunc('month', now() AT TIME ZONE 'UTC') - make_interval(months => $1))::date, 'YYYYMM')",
    )
    .bind(months_ago)
    .fetch_one(&mut *admin)
    .await
    .expect("partition name");

    let exists: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
        .bind(format!("app.{partition}"))
        .fetch_one(&mut *admin)
        .await
        .expect("regclass");
    if exists.is_some() {
        return partition;
    }

    let ddl: String = sqlx::query_scalar(
        "SELECT format(
             'CREATE TABLE app.%I PARTITION OF app.job_output FOR VALUES FROM (%L) TO (%L);
              ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY;
              CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I
                  USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant());
              REVOKE ALL ON app.%I FROM %I;',
             'job_output_' || to_char(starts, 'YYYYMM'),
             starts::timestamp AT TIME ZONE 'UTC',
             (starts + interval '1 month')::timestamp AT TIME ZONE 'UTC',
             'job_output_' || to_char(starts, 'YYYYMM'),
             'job_output_' || to_char(starts, 'YYYYMM'),
             $2,
             'job_output_' || to_char(starts, 'YYYYMM'),
             $2
         )
         FROM (
             SELECT (date_trunc('month', now() AT TIME ZONE 'UTC') - make_interval(months => $1))::date AS starts
         ) AS m",
    )
    .bind(months_ago)
    .bind(&web_role)
    .fetch_one(&mut *admin)
    .await
    .expect("partition ddl");
    must(admin, &format!("SET ROLE {owner}; {ddl} RESET ROLE;")).await;
    partition
}

/// Ensures the `job_output_YYYYMM` partition that covers a specific UTC `timestamptz` exists, returning its name.
async fn ensure_partition_for_ts(admin: &mut sqlx::postgres::PgConnection, db_name: &str, ts_expr: &str) -> String {
    let owner = format!("{db_name}_owner");
    let web_role = format!("{db_name}_web");
    let partition = text(
        admin,
        &format!(
            "SELECT 'job_output_' || to_char((date_trunc('month', ({ts_expr}) AT TIME ZONE 'UTC'))::date, 'YYYYMM')"
        ),
    )
    .await;
    let exists: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
        .bind(format!("app.{partition}"))
        .fetch_one(&mut *admin)
        .await
        .expect("regclass");
    if exists.is_some() {
        return partition;
    }
    let ddl = text(
        admin,
        &format!(
            "SELECT format(
                 'CREATE TABLE app.%I PARTITION OF app.job_output FOR VALUES FROM (%L) TO (%L);
                  ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY;
                  CREATE POLICY tenant_isolation ON app.%I FOR ALL TO %I
                      USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant());
                  REVOKE ALL ON app.%I FROM %I;',
                 'job_output_' || to_char(starts, 'YYYYMM'),
                 starts::timestamp AT TIME ZONE 'UTC',
                 (starts + interval '1 month')::timestamp AT TIME ZONE 'UTC',
                 'job_output_' || to_char(starts, 'YYYYMM'),
                 'job_output_' || to_char(starts, 'YYYYMM'),
                 '{web_role}',
                 'job_output_' || to_char(starts, 'YYYYMM'),
                 '{web_role}'
             )
             FROM (
                 SELECT (date_trunc('month', ({ts_expr}) AT TIME ZONE 'UTC'))::date AS starts
             ) AS m"
        ),
    )
    .await;
    must(admin, &format!("SET ROLE {owner}; {ddl} RESET ROLE;")).await;
    partition
}

/// Creates a clean tenant with one site, one device, and a valid tenant+platform audit chain.
async fn create_clean_tenant_with_device(db: &Db, seed: u32, name: &str) -> (Id, Id, Id, TenantScope) {
    let admin_id = id(ADMIN);
    let view = SuperAdminView::for_session(db, &admin_id, &id(ADMIN_SESSION))
        .await
        .expect("super_admin view lookup")
        .expect("active super_admin");
    let tenant_id = new_id(seed * 100 + 1);
    let site_id = new_id(seed * 100 + 2);
    let device_id = new_id(seed * 100 + 3);
    let scope = TenantScope::for_new_tenant(&view, &tenant_id).expect("new tenant scope");
    let mut tx = scope.begin(db).await.expect("tx");
    tx.create_tenant(name, false, &admin_id, T0 + u64::from(seed)).await.expect("create tenant");
    assert!(matches!(
        tx.create_site(&site_id, "HQ", T0 + u64::from(seed), SITES_PER_TENANT).await.expect("site"),
        CreatedSite::Created(_)
    ));
    tx.commit().await.expect("commit tenant and site");

    let mut dtx = scope.begin(db).await.expect("device tx");
    let mut key = [0u8; 32];
    key[0..4].copy_from_slice(&seed.to_be_bytes());
    assert!(
        dtx.insert_device(&NewDevice {
            id: device_id.clone(),
            site: site_id.clone(),
            public_key: key,
            enrollment_token: None,
            enrolled_ms: T0 + u64::from(seed),
            hostname: Some(format!("host-{seed}")),
            os_family: Some(OsFamily::Windows),
            os_version: Some("11".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("1.0.0".to_owned()),
        })
        .await
        .expect("device")
    );
    dtx.commit().await.expect("commit device");
    (tenant_id, site_id, device_id, scope)
}

/// Inserts a finished job with recorded output byte counts and hashes (PR-79, PR-129).
async fn insert_finished_job(
    admin: &mut sqlx::postgres::PgConnection,
    tenant: &Id,
    device: &Id,
    job_id: &Id,
    kept_bytes: &[u8],
) -> [u8; 32] {
    let hash = sha256(kept_bytes);
    let hash_hex = ownrmm_proto::encoding::hex_encode(&hash);
    let len = kept_bytes.len();
    must(
        admin,
        &format!(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                  timeout_s, output_cap_bytes, created_at, expires_at, finished_at, exit_code,
                  output_bytes, output_kept_bytes, output_sha256, agent_output_sha256, output_mismatch)
             VALUES ('{job_id}', '{tenant}', '{device}', '{ADMIN}', 'finished', 'powershell', 'Write-Output ok',
                     decode(repeat('11', 32), 'hex'), 60, 262144, now() - interval '200 days',
                     now() - interval '199 days', now() - interval '199 days', 0,
                     {len}, {len}, decode('{hash_hex}', 'hex'), decode('{hash_hex}', 'hex'), false)"
        ),
    )
    .await;
    hash
}

struct SeedChunk<'a> {
    id: Id,
    tenant: &'a Id,
    job: &'a Id,
    offset_bytes: u64,
    stream: &'a str,
    data: &'a [u8],
    received_at_expr: &'a str,
}

/// Inserts one `job_output` chunk at an exact SQL timestamp expression.
async fn insert_output_chunk(admin: &mut sqlx::postgres::PgConnection, chunk: &SeedChunk<'_>) {
    let hex = ownrmm_proto::encoding::hex_encode(chunk.data);
    must(
        admin,
        &format!(
            "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
             VALUES ('{}', '{}', '{}', {}, '{}', decode('{hex}', 'hex'), {})",
            chunk.id, chunk.tenant, chunk.job, chunk.offset_bytes, chunk.stream, chunk.received_at_expr
        ),
    )
    .await;
}

#[test]
fn mt_111_output_retention_filters_at_exact_expiry_before_pagination_without_a_sweep() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(2).await;
        let (tenant, _, device, scope) = create_clean_tenant_with_device(&db, 1, "Short").await;
        database.set_output_retention_days(&tenant, 2).await;
        let job = new_id(1010);
        insert_finished_job(&mut admin, &tenant, &device, &job, b"oldnew").await;

        // Inserts and reads share PostgreSQL's now(). Both rows fit in the current or preceding month.
        let mut tx = scope.begin(&db).await.expect("tenant transaction");
        tx.lock_tenant(Hold::Shared).await.expect("tenant lock");
        for (offset, data, received_at_expr) in [
            (0, b"old", "now() - interval '48 hours'"),
            (3, b"new", "now() - interval '48 hours' + interval '1 microsecond'"),
        ] {
            insert_output_chunk(
                &mut tx.tx,
                &SeedChunk {
                    id: if offset == 0 { new_id(1011) } else { new_id(1012) },
                    tenant: &tenant,
                    job: &job,
                    offset_bytes: offset,
                    stream: "stdout",
                    data,
                    received_at_expr,
                },
            )
            .await;
        }
        assert_eq!(count(&mut tx.tx, "SELECT count(*) FROM app.job_output").await, 2);
        let retained = tx.job_output(&job, 3, 1).await.expect("one microsecond inside retention");
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, new_id(1012));
        assert_eq!(tx.job_output(&job, 0, 1).await.expect("first page"), retained);
        assert_eq!(tx.job_output(&job, 0, 10).await.expect("all visible output"), retained);
        assert_eq!(count(&mut tx.tx, "SELECT count(*) FROM app.job_output").await, 2);
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_111_output_retention_requires_settings_in_the_read_snapshot() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let scope = TenantScope::for_device(&db, &id(&fixture_id(1, 6))).await.expect("lookup").expect("tenant");
        let job = id(&fixture_id(1, 0x0b));
        let mut before = scope.begin_read(&db).await.expect("original snapshot");
        let visible = before.job_output(&job, 0, 1).await.expect("fresh");
        assert_eq!(visible.len(), 1);
        must(&mut admin, &format!("DELETE FROM app.tenant_settings WHERE tenant_id = '{}'", scope.tenant())).await;
        let mut after = scope.begin_read(&db).await.expect("new snapshot");
        assert_eq!(after.job_output(&job, 0, 1).await.expect("no settings"), []);
        assert_eq!(before.job_output(&job, 0, 1).await.expect("same snapshot"), visible);
        assert_eq!(count(&mut after.tx, "SELECT count(*) FROM app.job_output").await, 1);
        drop(before);
        drop(after);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_84_job_output_partitions_roll_respecting_max_tenant_retention() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let db_name = database.name().to_owned();
        let output_partitions = "SELECT count(*) FROM pg_inherits i JOIN pg_class p ON p.oid = i.inhparent
                                 JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_namespace n ON n.oid = p.relnamespace
                                 WHERE n.nspname = 'app' AND p.relname = 'job_output' AND c.relkind = 'r'";

        // Migration 6 creates last month, this month and next month; a second call changes nothing.
        assert_eq!(count(&mut admin, output_partitions).await, 3);
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("idempotent roll"), 0);
        assert_eq!(count(&mut admin, output_partitions).await, 3);

        // With default 90-day retention: 5 months ago and 6 months ago ended > 90 days ago and must drop;
        // 2 months ago ended <= 62 days ago and must stay.
        let p_6m = ensure_job_output_partition(&mut admin, &db_name, 6).await;
        let p_5m = ensure_job_output_partition(&mut admin, &db_name, 5).await;
        let p_2m = ensure_job_output_partition(&mut admin, &db_name, 2).await;
        assert_eq!(count(&mut admin, output_partitions).await, 6);

        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("drop expired months"), 2);
        assert_eq!(count(&mut admin, output_partitions).await, 4);
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("second roll is no-op"), 0);

        for dropped in [&p_6m, &p_5m] {
            let found = count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{dropped}'")).await;
            assert_eq!(found, 0, "{dropped} must be dropped");
        }
        let kept = count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_2m}'")).await;
        assert_eq!(kept, 1, "{p_2m} must stay inside 90-day retention");

        // Mixed per-tenant retention, including an archived tenant with 240-day retention:
        // x_roll_partitions must honor max(output_retention_days) across ALL tenants (active & archived)
        // so it never drops a partition containing unexpired output for a longer-retention tenant.
        let tenant_2 = fixture_id(2, 1);
        must(
            &mut admin,
            &format!(
                "UPDATE app.tenant_settings SET output_retention_days = 240 WHERE tenant_id = '{tenant_2}';
                 UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant_2}';"
            ),
        )
        .await;
        let p_5m_again = ensure_job_output_partition(&mut admin, &db_name, 5).await;
        let p_10m = ensure_job_output_partition(&mut admin, &db_name, 10).await;
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("drop only >240d partition"), 1);
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_10m}'")).await,
            0,
            "{p_10m} ended >240 days ago and must drop"
        );
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_5m_again}'")).await,
            1,
            "{p_5m_again} is inside archived tenant 2's 240-day retention and must stay"
        );

        // Even with every tenant at the 1-day minimum, partitions in the -1..1 creation window never drop
        // (no create/drop thrash).
        must(&mut admin, "UPDATE app.tenant_settings SET output_retention_days = 1").await;
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("drop 2m and 5m"), 2);
        assert_eq!(count(&mut admin, output_partitions).await, 3);
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("no thrash in -1..1 window"), 0);
        assert_eq!(count(&mut admin, output_partitions).await, 3);

        // Max retention (3,650 days = 10 years): a 110-month partition stays while a 125-month partition drops.
        must(
            &mut admin,
            &format!("UPDATE app.tenant_settings SET output_retention_days = 3650 WHERE tenant_id = '{tenant_2}'"),
        )
        .await;
        let p_110m = ensure_job_output_partition(&mut admin, &db_name, 110).await;
        let p_125m = ensure_job_output_partition(&mut admin, &db_name, 125).await;
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("drop only >3650d"), 1);
        assert_eq!(count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_125m}'")).await, 0);
        assert_eq!(count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_110m}'")).await, 1);

        // Empty app.tenant_settings falls back to the 90-day default (MT-84): 110m drops, 2m stays.
        must(&mut admin, "DELETE FROM app.tenant_settings").await;
        let p_2m_empty = ensure_job_output_partition(&mut admin, &db_name, 2).await;
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("fallback 90d drops 110m"), 1);
        assert_eq!(count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_110m}'")).await, 0);
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{p_2m_empty}'")).await,
            1
        );

        db.close().await;
        database.destroy().await;
    });
}

fn fixture_times(at: &str) -> [String; 3] {
    let cutoff = format!("'{at}'::timestamptz - interval '2160 hours'");
    let kept = format!("{cutoff} + interval '60 seconds'");
    let sixty = format!("'{at}'::timestamptz - interval '1440 hours'");
    [cutoff, kept, sixty]
}

/// Expected rows before and after purge in the UTC month containing the 90-day cutoff.
fn boundary_rows(boundary: &str, retained: &str, sixty: &str) -> (i64, i64) {
    // A and B each lose one chunk at the cutoff and keep one 60 seconds later, possibly next month.
    let kept = if boundary == retained { 2 } else { 0 };
    // In a 31-day month, both 60-day chunks can also be here. Only A keeps its chunk.
    let sixty_here = i64::from(boundary == sixty);
    (2 + kept + 2 * sixty_here, kept + sixty_here)
}

#[test]
fn mt_84_mt_111_boundary_month_counts_include_every_fixture_age() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        super::seed_tenant(&mut admin, 3).await;
        must(
            &mut admin,
            &format!(
                "UPDATE app.tenant_settings SET output_retention_days = 30 WHERE tenant_id = '{}'",
                fixture_id(3, 1)
            ),
        )
        .await;
        for (at, expected) in
            [("2026-12-26 12:00:00Z", (4, 2)), ("2027-01-29 23:59:30Z", (2, 0)), ("2026-12-30 12:00:00Z", (6, 3))]
        {
            let mut tx = admin.begin().await.expect("calendar case");
            let [cutoff, kept, sixty] = fixture_times(at);
            let boundary = ensure_partition_for_ts(&mut tx, database.name(), &cutoff).await;
            let retained = ensure_partition_for_ts(&mut tx, database.name(), &kept).await;
            let sixty_partition = ensure_partition_for_ts(&mut tx, database.name(), &sixty).await;
            for (n, offset, ts) in
                [(1, 10, &cutoff), (2, 10, &cutoff), (1, 11, &kept), (2, 11, &kept), (1, 12, &sixty), (3, 12, &sixty)]
            {
                insert_output_chunk(
                    &mut tx,
                    &SeedChunk {
                        id: new_id(9000 + u32::from(n) * 100 + offset),
                        tenant: &id(&fixture_id(n, 1)),
                        job: &id(&fixture_id(n, 0x0b)),
                        offset_bytes: u64::from(offset),
                        stream: "stdout",
                        data: b"x",
                        received_at_expr: ts,
                    },
                )
                .await;
            }
            // Exclude the seed rows at offset zero. The real purge always uses database time,
            // so count eligible survivors at the fixed instant without changing that clock.
            let rows = format!(
                "SELECT count(*) FROM app.{boundary} o JOIN app.tenant_settings ts
                 ON ts.tenant_id = o.tenant_id WHERE o.offset_bytes > 0"
            );
            let before = count(&mut tx, &rows).await;
            let survivors = count(
                &mut tx,
                &format!(
                    "{rows} AND o.received_at > '{at}'::timestamptz - ts.output_retention_days * interval '24 hours'"
                ),
            )
            .await;
            tx.rollback().await.expect("rollback calendar case");
            assert_eq!((before, survivors), expected, "{at}");
            assert_eq!(boundary_rows(&boundary, &retained, &sixty_partition), (before, survivors), "{at}");
        }
        database.destroy().await;
    });
}

#[test]
fn mt_97_mt_111_purge_active_and_archived_tenants_preserves_hashes_and_audit_chains() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(3).await;
        let db_name = database.name().to_owned();

        // Three clean tenants with real hash-chained audit logs:
        // - Tenant A: active, default 90-day retention (Q-11)
        // - Tenant B: archived via archive_tenant, default 90-day retention (MT-97)
        // - Tenant C: active, 30-day retention (proves per-tenant retention inside shared partitions)
        let (tenant_a, _site_a, device_a, scope_a) = create_clean_tenant_with_device(&db, 1, "Clinic Active").await;
        let (tenant_b, _site_b, device_b, scope_b) = create_clean_tenant_with_device(&db, 2, "Clinic Archived").await;
        let (tenant_c, _site_c, device_c, scope_c) = create_clean_tenant_with_device(&db, 3, "Clinic Short").await;

        // Archive Tenant B through the real TenantTx::archive_tenant path so both tenant & platform chains
        // have valid linked entries.
        let mut atx = scope_b.begin(&db).await.expect("archive tx");
        assert_eq!(atx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        assert!(matches!(
            atx.archive_tenant(&id(ADMIN), T0 + 10_000).await.expect("archive"),
            ArchiveOutcome::Archived(_)
        ));
        atx.commit().await.expect("commit archive");

        // Set Tenant C's retention to 30 days.
        must(
            &mut admin,
            &format!("UPDATE app.tenant_settings SET output_retention_days = 30 WHERE tenant_id = '{tenant_c}'"),
        )
        .await;

        // Whole expired month (5 months ago): dropped in O(1) by roll_partitions.
        let expired_partition = ensure_job_output_partition(&mut admin, &db_name, 5).await;
        // Use one instant for both partition selection and inserts, even across a UTC month change.
        let at =
            text(&mut admin, "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')").await;
        let [expired_boundary_expr, retained_boundary_expr, sixty_days_expr] = fixture_times(&at);
        let boundary_partition = ensure_partition_for_ts(&mut admin, &db_name, &expired_boundary_expr).await;
        let retained_partition = ensure_partition_for_ts(&mut admin, &db_name, &retained_boundary_expr).await;
        let sixty_days_partition = ensure_partition_for_ts(&mut admin, &db_name, &sixty_days_expr).await;
        let (expected_before, expected_after) =
            boundary_rows(&boundary_partition, &retained_partition, &sixty_days_partition);

        // Jobs for Active Tenant A:
        let job_a_old_part = new_id(1001);
        let job_a_boundary = new_id(1002);
        let job_a_60d = new_id(1003);
        let job_a_recent = new_id(1004);
        let hash_a_old =
            insert_finished_job(&mut admin, &tenant_a, &device_a, &job_a_old_part, b"aged-partition-a").await;
        let hash_a_boundary = insert_finished_job(
            &mut admin,
            &tenant_a,
            &device_a,
            &job_a_boundary,
            b"expired-boundary-a|kept-boundary-a",
        )
        .await;
        let hash_a_60d = insert_finished_job(&mut admin, &tenant_a, &device_a, &job_a_60d, b"sixty-days-a").await;
        let hash_a_recent = insert_finished_job(&mut admin, &tenant_a, &device_a, &job_a_recent, b"recent-a").await;

        // Jobs for Archived Tenant B:
        let job_b_old_part = new_id(2001);
        let job_b_boundary = new_id(2002);
        let job_b_recent = new_id(2003);
        let hash_b_old =
            insert_finished_job(&mut admin, &tenant_b, &device_b, &job_b_old_part, b"aged-partition-b").await;
        let hash_b_boundary = insert_finished_job(
            &mut admin,
            &tenant_b,
            &device_b,
            &job_b_boundary,
            b"expired-boundary-b|kept-boundary-b",
        )
        .await;
        let hash_b_recent = insert_finished_job(&mut admin, &tenant_b, &device_b, &job_b_recent, b"recent-b").await;

        // Jobs for 30-day Tenant C:
        let job_c_60d = new_id(3001);
        let job_c_recent = new_id(3002);
        let hash_c_60d =
            insert_finished_job(&mut admin, &tenant_c, &device_c, &job_c_60d, b"sixty-days-c-expired").await;
        let hash_c_recent = insert_finished_job(&mut admin, &tenant_c, &device_c, &job_c_recent, b"recent-c").await;

        // Insert output chunks:
        let old_ts = "date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '5 months' + interval '10 days'";

        for chunk in [
            SeedChunk {
                id: new_id(5001),
                tenant: &tenant_a,
                job: &job_a_old_part,
                offset_bytes: 0,
                stream: "stdout",
                data: b"aged-partition-a",
                received_at_expr: old_ts,
            },
            SeedChunk {
                id: new_id(5002),
                tenant: &tenant_a,
                job: &job_a_boundary,
                offset_bytes: 0,
                stream: "stdout",
                data: b"expired-boundary-a|",
                received_at_expr: &expired_boundary_expr,
            },
            SeedChunk {
                id: new_id(5003),
                tenant: &tenant_a,
                job: &job_a_boundary,
                offset_bytes: 19,
                stream: "stderr",
                data: b"kept-boundary-a",
                received_at_expr: &retained_boundary_expr,
            },
            SeedChunk {
                id: new_id(5004),
                tenant: &tenant_a,
                job: &job_a_60d,
                offset_bytes: 0,
                stream: "stdout",
                data: b"sixty-days-a",
                received_at_expr: &sixty_days_expr,
            },
            SeedChunk {
                id: new_id(5005),
                tenant: &tenant_a,
                job: &job_a_recent,
                offset_bytes: 0,
                stream: "stdout",
                data: b"recent-a",
                received_at_expr: "now()",
            },
            SeedChunk {
                id: new_id(6001),
                tenant: &tenant_b,
                job: &job_b_old_part,
                offset_bytes: 0,
                stream: "stdout",
                data: b"aged-partition-b",
                received_at_expr: old_ts,
            },
            SeedChunk {
                id: new_id(6002),
                tenant: &tenant_b,
                job: &job_b_boundary,
                offset_bytes: 0,
                stream: "stdout",
                data: b"expired-boundary-b|",
                received_at_expr: &expired_boundary_expr,
            },
            SeedChunk {
                id: new_id(6003),
                tenant: &tenant_b,
                job: &job_b_boundary,
                offset_bytes: 19,
                stream: "stdout",
                data: b"kept-boundary-b",
                received_at_expr: &retained_boundary_expr,
            },
            SeedChunk {
                id: new_id(6004),
                tenant: &tenant_b,
                job: &job_b_recent,
                offset_bytes: 0,
                stream: "stdout",
                data: b"recent-b",
                received_at_expr: "now()",
            },
            SeedChunk {
                id: new_id(7001),
                tenant: &tenant_c,
                job: &job_c_60d,
                offset_bytes: 0,
                stream: "stdout",
                data: b"sixty-days-c-expired",
                received_at_expr: &sixty_days_expr,
            },
            SeedChunk {
                id: new_id(7002),
                tenant: &tenant_c,
                job: &job_c_recent,
                offset_bytes: 0,
                stream: "stdout",
                data: b"recent-c",
                received_at_expr: "now()",
            },
        ] {
            insert_output_chunk(&mut admin, &chunk).await;
        }

        let boundary_count = format!("SELECT count(*) FROM app.{boundary_partition}");
        assert_eq!(count(&mut admin, &boundary_count).await, expected_before, "{boundary_partition} before purge");

        // MT-111, Q-249: check the stored pages while every expired chunk is still present.
        let mut active = scope_a.begin_read(&db).await.expect("active read");
        let first = active.job_output(&job_a_boundary, 0, 1).await.expect("first visible chunk");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].offset_bytes, 19);
        assert_eq!(active.job_output(&job_a_60d, 0, 1).await.expect("default retention").len(), 1);
        assert_eq!(active.job_output(&job_b_recent, 0, 1).await.expect("foreign job"), []);
        drop(active);
        let archived =
            TenantScope::for_operator(&db, &id(ADMIN), &tenant_b).await.expect("archived scope").expect("super_admin");
        assert!(archived.is_read_only());
        let mut archived = archived.begin_read(&db).await.expect("archived read");
        let first = archived.job_output(&job_b_boundary, 0, 1).await.expect("archived page");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].offset_bytes, 19);
        drop(archived);
        let mut short = scope_c.begin_read(&db).await.expect("short read");
        assert_eq!(short.job_output(&job_c_60d, 0, 1).await.expect("expired"), []);
        assert_eq!(short.job_output(&job_c_recent, 0, 1).await.expect("recent").len(), 1);
        drop(short);

        // Snapshot audit chains BEFORE purge.
        let reports_before =
            maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify before");
        assert_eq!(reports_before.len(), 4, "platform + 3 tenants");
        for report in &reports_before {
            assert_eq!(report.problem, None, "chain {:?} must verify before purge", report.chain);
        }

        // Verify p_limit edge cases directly (0, negative, NULL) and clamping (> 10,000) under a DST-crossing timezone.
        let mut tz_web = web(&database).await;
        must(&mut tz_web, "SET SESSION TimeZone = 'America/New_York'").await;
        for expr in ["0", "-1", "NULL::integer"] {
            let deleted: i32 =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT app.x_purge_expired_job_output({expr})")))
                    .fetch_one(&mut tz_web)
                    .await
                    .expect("non-positive or null limit");
            assert_eq!(deleted, 0, "limit {expr} must delete 0 rows");
        }
        // Step 1 (pass 1): roll partitions drops the whole 5-month-old partition (2 rows gone in O(1))
        // and keeps `boundary_partition`.
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("roll pass 1"), 1);
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{expired_partition}'")).await,
            0,
            "{expired_partition} must be dropped"
        );
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{boundary_partition}'")).await,
            1,
            "{boundary_partition} must remain"
        );

        // Step 2 (pass 1): purge with a small batch size of 2 (proves batch limit & draining across tenants)
        // under America/New_York session timezone on the first call, then through cross_tenant::purge_expired_job_output.
        let batch_1: i32 = sqlx::query_scalar("SELECT app.x_purge_expired_job_output(2)")
            .fetch_one(&mut tz_web)
            .await
            .expect("purge batch 1");
        assert_eq!(batch_1, 2, "batch limit of 2 must delete at most 2 of the 3 remaining expired rows");
        let batch_2 = cross_tenant::purge_expired_job_output(&db, 25_000).await.expect("purge batch 2 clamped");
        assert_eq!(batch_2, 1, "remaining 1 expired row is deleted (limit > 10,000 clamps cleanly)");

        // Step 3 (pass 2 — idempotency): run both roll_partitions and purge_expired_job_output a SECOND time!
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("roll pass 2"), 0);
        assert_eq!(
            cross_tenant::purge_expired_job_output(&db, OUTPUT_PURGE_BATCH).await.expect("purge pass 2"),
            0,
            "second purge pass must delete 0 rows"
        );

        assert_eq!(count(&mut admin, &boundary_count).await, expected_after, "{boundary_partition} after purge");

        // Verify through the real public TenantScope API:
        // Active Tenant A:
        let mut rtx = scope_a.begin_read(&db).await.expect("read A");
        assert_eq!(rtx.job_output(&job_a_old_part, 0, 100).await.expect("old A"), []);
        let chunks_a = rtx.job_output(&job_a_boundary, 0, 100).await.expect("boundary A");
        assert_eq!(chunks_a.len(), 1);
        assert_eq!(chunks_a[0].offset_bytes, 19);
        assert_eq!(chunks_a[0].stream, Stream::Stderr);
        assert_eq!(chunks_a[0].data, b"kept-boundary-a");
        // Debug must redact raw bytes (Q-11).
        let debug_str = format!("{:?}", chunks_a[0]);
        assert!(!debug_str.contains("kept-boundary-a"), "Debug must omit raw output bytes: {debug_str}");
        assert!(debug_str.contains("data_bytes: 15"), "{debug_str}");
        assert_eq!(rtx.job_output(&job_a_60d, 0, 100).await.expect("60d A").len(), 1);
        assert_eq!(rtx.job_output(&job_a_recent, 0, 100).await.expect("recent A").len(), 1);
        drop(rtx);

        // Archived Tenant B (read-only as super_admin, MT-7):
        let archived_scope = TenantScope::for_operator(&db, &id(ADMIN), &tenant_b)
            .await
            .expect("lookup archived")
            .expect("super_admin read scope");
        assert!(archived_scope.is_read_only());
        let mut btx = archived_scope.begin_read(&db).await.expect("read B");
        assert_eq!(btx.job_output(&job_b_old_part, 0, 100).await.expect("old B"), []);
        let chunks_b = btx.job_output(&job_b_boundary, 0, 100).await.expect("boundary B");
        assert_eq!(chunks_b.len(), 1);
        assert_eq!(chunks_b[0].offset_bytes, 19);
        assert_eq!(chunks_b[0].data, b"kept-boundary-b");
        assert_eq!(btx.job_output(&job_b_recent, 0, 100).await.expect("recent B").len(), 1);
        drop(btx);
        // Archived tenant still refuses any write via TenantScope (MT-7, MT-97).
        let mut b_write = archived_scope.begin(&db).await.expect("read-only begin");
        assert_eq!(b_write.lock_tenant(Hold::Exclusive).await.expect_err("write denied").sqlstate(), Some("25006"));
        drop(b_write);
        // Direct DELETE/UPDATE on app.job_output as web role is refused (MT-20).
        let del_err = exec(&mut tz_web, "DELETE FROM app.job_output").await.expect_err("no direct delete");
        assert_eq!(sqlstate(&del_err), "42501");

        // Short-retention Tenant C (30 days): 60-day chunk is gone, recent chunk remains.
        let mut ctx = scope_c.begin_read(&db).await.expect("read C");
        assert_eq!(ctx.job_output(&job_c_60d, 0, 100).await.expect("60d C"), []);
        assert_eq!(ctx.job_output(&job_c_recent, 0, 100).await.expect("recent C").len(), 1);
        drop(ctx);

        // Verify ALL job hashes and byte counts are preserved byte-for-byte on every job (including purged ones!).
        for (job_id, expected_hash, expected_len) in [
            (&job_a_old_part, hash_a_old, b"aged-partition-a".len()),
            (&job_a_boundary, hash_a_boundary, b"expired-boundary-a|kept-boundary-a".len()),
            (&job_a_60d, hash_a_60d, b"sixty-days-a".len()),
            (&job_a_recent, hash_a_recent, b"recent-a".len()),
            (&job_b_old_part, hash_b_old, b"aged-partition-b".len()),
            (&job_b_boundary, hash_b_boundary, b"expired-boundary-b|kept-boundary-b".len()),
            (&job_b_recent, hash_b_recent, b"recent-b".len()),
            (&job_c_60d, hash_c_60d, b"sixty-days-c-expired".len()),
            (&job_c_recent, hash_c_recent, b"recent-c".len()),
        ] {
            let row = sqlx::query(
                "SELECT output_bytes, output_kept_bytes, output_sha256, agent_output_sha256
                 FROM app.jobs WHERE id = $1::uuid",
            )
            .bind(job_id.as_str())
            .fetch_one(&mut admin)
            .await
            .expect("job row preserved");
            assert_eq!(row.get::<i64, _>(0), i64::try_from(expected_len).expect("len"));
            assert_eq!(row.get::<i64, _>(1), i64::try_from(expected_len).expect("len"));
            assert_eq!(row.get::<Vec<u8>, _>(2), expected_hash.as_slice());
            assert_eq!(row.get::<Vec<u8>, _>(3), expected_hash.as_slice());
        }

        // Verify ALL audit chains are completely preserved and verify identically end-to-end!
        let reports_after =
            maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify after");
        assert_eq!(reports_after, reports_before, "audit chains and heads must be unchanged by retention");

        // Exact 1-microsecond equality (<=) and DST immunity inside ONE transaction sharing PostgreSQL's `now()`.
        // Uses 180-day retention under America/New_York (guaranteed to cross a DST transition on every date of the year!)
        // plus 90-day retention on Tenant A.
        let _p_180d = ensure_partition_for_ts(&mut admin, &db_name, "now() - interval '4320 hours'").await;
        let _p_180d_next =
            ensure_partition_for_ts(&mut admin, &db_name, "now() - interval '4320 hours' + interval '1 microsecond'")
                .await;
        let mut exact_tx = admin.begin().await.expect("exact tx");
        must(&mut exact_tx, "SET LOCAL TimeZone = 'America/New_York'").await;
        must(
            &mut exact_tx,
            &format!("UPDATE app.tenant_settings SET output_retention_days = 180 WHERE tenant_id = '{tenant_c}'"),
        )
        .await;
        // Tenant A (90d = 2160h): exact cutoff (<=) MUST delete; cutoff + 1us MUST stay.
        let id_90_eq = new_id(7501);
        let id_90_gt = new_id(7502);
        // Tenant C (180d = 4320h across DST): exact cutoff (<=) MUST delete; cutoff + 1us MUST stay.
        let id_180_eq = new_id(7503);
        let id_180_gt = new_id(7504);
        for chunk in [
            SeedChunk {
                id: id_90_eq.clone(),
                tenant: &tenant_a,
                job: &job_a_boundary,
                offset_bytes: 100,
                stream: "stdout",
                data: b"eq90",
                received_at_expr: "now() - interval '2160 hours'",
            },
            SeedChunk {
                id: id_90_gt.clone(),
                tenant: &tenant_a,
                job: &job_a_boundary,
                offset_bytes: 104,
                stream: "stdout",
                data: b"gt90",
                received_at_expr: "now() - interval '2160 hours' + interval '1 microsecond'",
            },
            SeedChunk {
                id: id_180_eq.clone(),
                tenant: &tenant_c,
                job: &job_c_recent,
                offset_bytes: 100,
                stream: "stdout",
                data: b"eq180",
                received_at_expr: "now() - interval '4320 hours'",
            },
            SeedChunk {
                id: id_180_gt.clone(),
                tenant: &tenant_c,
                job: &job_c_recent,
                offset_bytes: 105,
                stream: "stdout",
                data: b"gt180",
                received_at_expr: "now() - interval '4320 hours' + interval '1 microsecond'",
            },
        ] {
            insert_output_chunk(&mut exact_tx, &chunk).await;
        }
        let exact_deleted: i32 = sqlx::query_scalar("SELECT app.x_purge_expired_job_output(100)")
            .fetch_one(&mut *exact_tx)
            .await
            .expect("exact purge");
        assert_eq!(exact_deleted, 2, "exact equality (<=) at 90d and DST-crossing 180d deletes 2 and keeps +1us");
        for (cid, expected) in [(&id_90_eq, 0), (&id_90_gt, 1), (&id_180_eq, 0), (&id_180_gt, 1)] {
            assert_eq!(
                count(&mut exact_tx, &format!("SELECT count(*) FROM app.job_output WHERE id = '{cid}'")).await,
                expected,
                "exact boundary check failed for {cid}"
            );
        }
        exact_tx.rollback().await.expect("rollback exact tx");

        // Month-spanning job (chunks across last-month end 23:59:55Z and this-month start 00:00:05Z)
        // plus TenantTx::job_output multi-chunk ordering, from_offset and limit pagination.
        let job_span = new_id(7600);
        let _ = insert_finished_job(&mut admin, &tenant_a, &device_a, &job_span, b"part1|part2|part3").await;
        let month_end_ts = "date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '5 seconds'";
        let month_start_ts = "date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' + interval '5 seconds'";
        for chunk in [
            SeedChunk {
                id: new_id(7601),
                tenant: &tenant_a,
                job: &job_span,
                offset_bytes: 0,
                stream: "stdout",
                data: b"part1|",
                received_at_expr: month_end_ts,
            },
            SeedChunk {
                id: new_id(7602),
                tenant: &tenant_a,
                job: &job_span,
                offset_bytes: 6,
                stream: "stderr",
                data: b"part2|",
                received_at_expr: month_start_ts,
            },
            SeedChunk {
                id: new_id(7603),
                tenant: &tenant_a,
                job: &job_span,
                offset_bytes: 12,
                stream: "stdout",
                data: b"part3",
                received_at_expr: month_start_ts,
            },
        ] {
            insert_output_chunk(&mut admin, &chunk).await;
        }
        let mut span_tx = scope_a.begin_read(&db).await.expect("read span");
        let all_chunks = span_tx.job_output(&job_span, 0, 10).await.expect("all chunks");
        assert_eq!(
            all_chunks.iter().map(|c| (c.offset_bytes, c.stream, c.data.as_slice())).collect::<Vec<_>>(),
            vec![
                (0, Stream::Stdout, &b"part1|"[..]),
                (6, Stream::Stderr, &b"part2|"[..]),
                (12, Stream::Stdout, &b"part3"[..]),
            ]
        );
        let page1 = span_tx.job_output(&job_span, 0, 2).await.expect("limit 2");
        assert_eq!(page1.iter().map(|c| c.offset_bytes).collect::<Vec<_>>(), [0, 6]);
        let page2 = span_tx.job_output(&job_span, 6, 10).await.expect("from_offset 6");
        assert_eq!(page2.iter().map(|c| c.offset_bytes).collect::<Vec<_>>(), [6, 12]);
        drop(span_tx);

        // SKIP LOCKED concurrency: holding FOR UPDATE on one expired row lets x_purge_expired_job_output
        // delete the other expired row without waiting or failing.
        let lock_id_1 = new_id(7701);
        let lock_id_2 = new_id(7702);
        for chunk in [
            SeedChunk {
                id: lock_id_1.clone(),
                tenant: &tenant_a,
                job: &job_a_boundary,
                offset_bytes: 200,
                stream: "stdout",
                data: b"locked",
                received_at_expr: &expired_boundary_expr,
            },
            SeedChunk {
                id: lock_id_2.clone(),
                tenant: &tenant_a,
                job: &job_a_boundary,
                offset_bytes: 206,
                stream: "stdout",
                data: b"free",
                received_at_expr: &expired_boundary_expr,
            },
        ] {
            insert_output_chunk(&mut admin, &chunk).await;
        }
        let mut locker = database.connect_as_superuser(true).await;
        let mut lock_tx = locker.begin().await.expect("lock tx");
        let locked_count = count(
            &mut lock_tx,
            &format!("SELECT count(*) FROM (SELECT 1 FROM app.job_output WHERE id = '{lock_id_1}' FOR UPDATE) AS s"),
        )
        .await;
        assert_eq!(locked_count, 1);
        let purged_unlocked =
            cross_tenant::purge_expired_job_output(&db, OUTPUT_PURGE_BATCH).await.expect("purge skips locked row");
        assert_eq!(purged_unlocked, 1, "must skip locked row and delete the unlocked expired row");
        lock_tx.rollback().await.expect("release lock");
        let purged_rest = cross_tenant::purge_expired_job_output(&db, OUTPUT_PURGE_BATCH)
            .await
            .expect("purge now deletes previously locked row");
        assert_eq!(purged_rest, 1);

        drop(tz_web);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn tm_53_mt_111_restored_database_purges_expired_output_before_access_is_reopened() {
    run(async {
        // 1. Source database ("before backup"): active tenant + archived tenant with real audit chains,
        //    jobs with output hashes, a whole aged monthly partition (5 months old), and rows on both sides
        //    of the 90-day boundary inside the oldest remaining partition.
        let Some(source_db) = TestDatabase::create().await else { return };
        let mut src_admin = source_db.connect_as_superuser(true).await;
        seed_platform(&mut src_admin).await;
        let src_web = source_db.connect(2).await;
        let src_name = source_db.name().to_owned();

        let (tenant_a, _site_a, device_a, _scope_a) = create_clean_tenant_with_device(&src_web, 11, "Active Co").await;
        let (tenant_b, _site_b, device_b, scope_b) = create_clean_tenant_with_device(&src_web, 12, "Archived Co").await;

        let mut atx = scope_b.begin(&src_web).await.expect("archive");
        assert_eq!(atx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        assert!(matches!(
            atx.archive_tenant(&id(ADMIN), T0 + 50_000).await.expect("archive"),
            ArchiveOutcome::Archived(_)
        ));
        atx.commit().await.expect("commit archive");
        src_web.close().await;

        let expired_part = ensure_job_output_partition(&mut src_admin, &src_name, 5).await;
        let boundary_part = ensure_partition_for_ts(&mut src_admin, &src_name, "now() - interval '2160 hours'").await;
        let _next_part =
            ensure_partition_for_ts(&mut src_admin, &src_name, "now() - interval '2160 hours' + interval '60 seconds'")
                .await;

        let boundary_row = sqlx::query(
            "SELECT to_char(date_trunc('month', (now() - interval '2160 hours') AT TIME ZONE 'UTC'),
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char((now() - interval '2160 hours') AT TIME ZONE 'UTC',
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
        )
        .fetch_one(&mut src_admin)
        .await
        .expect("boundary snapshot");
        let boundary_start: String = boundary_row.get(0);
        let cutoff_iso: String = boundary_row.get(1);
        let expired_boundary_expr = format!("greatest('{boundary_start}'::timestamptz, '{cutoff_iso}'::timestamptz)");
        let retained_boundary_expr = format!("'{cutoff_iso}'::timestamptz + interval '60 seconds'");
        let old_ts = "date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '5 months' + interval '5 days'";

        let job_a_old = new_id(8001);
        let job_a_bound = new_id(8002);
        let job_b_old = new_id(8003);
        let job_b_bound = new_id(8004);
        let hash_a_old = insert_finished_job(&mut src_admin, &tenant_a, &device_a, &job_a_old, b"src-aged-a").await;
        let hash_a_bound =
            insert_finished_job(&mut src_admin, &tenant_a, &device_a, &job_a_bound, b"src-exp-a|src-keep-a").await;
        let hash_b_old = insert_finished_job(&mut src_admin, &tenant_b, &device_b, &job_b_old, b"src-aged-b").await;
        let hash_b_bound =
            insert_finished_job(&mut src_admin, &tenant_b, &device_b, &job_b_bound, b"src-exp-b|src-keep-b").await;

        for chunk in [
            SeedChunk {
                id: new_id(8101),
                tenant: &tenant_a,
                job: &job_a_old,
                offset_bytes: 0,
                stream: "stdout",
                data: b"src-aged-a",
                received_at_expr: old_ts,
            },
            SeedChunk {
                id: new_id(8102),
                tenant: &tenant_a,
                job: &job_a_bound,
                offset_bytes: 0,
                stream: "stdout",
                data: b"src-exp-a|",
                received_at_expr: &expired_boundary_expr,
            },
            SeedChunk {
                id: new_id(8103),
                tenant: &tenant_a,
                job: &job_a_bound,
                offset_bytes: 10,
                stream: "stdout",
                data: b"src-keep-a",
                received_at_expr: &retained_boundary_expr,
            },
            SeedChunk {
                id: new_id(8201),
                tenant: &tenant_b,
                job: &job_b_old,
                offset_bytes: 0,
                stream: "stdout",
                data: b"src-aged-b",
                received_at_expr: old_ts,
            },
            SeedChunk {
                id: new_id(8202),
                tenant: &tenant_b,
                job: &job_b_bound,
                offset_bytes: 0,
                stream: "stdout",
                data: b"src-exp-b|",
                received_at_expr: &expired_boundary_expr,
            },
            SeedChunk {
                id: new_id(8203),
                tenant: &tenant_b,
                job: &job_b_bound,
                offset_bytes: 10,
                stream: "stdout",
                data: b"src-keep-b",
                received_at_expr: &retained_boundary_expr,
            },
        ] {
            insert_output_chunk(&mut src_admin, &chunk).await;
        }

        let src_chains =
            maintenance::verify_audit_chains_with(source_db.migration_options()).await.expect("src chains");
        assert_eq!(src_chains.len(), 3);
        for report in &src_chains {
            assert_eq!(report.problem, None);
        }

        // 2. Restored database ("in quarantine, BEFORE any web-role Db connection is opened"):
        let Some(restored_db) = TestDatabase::create().await else {
            source_db.destroy().await;
            return;
        };
        let mut dst_admin = restored_db.connect_as_superuser(true).await;
        let dst_name = restored_db.name().to_owned();
        let _ = ensure_job_output_partition(&mut dst_admin, &dst_name, 5).await;
        let _ = ensure_partition_for_ts(&mut dst_admin, &dst_name, "now() - interval '2160 hours'").await;
        let _ =
            ensure_partition_for_ts(&mut dst_admin, &dst_name, "now() - interval '2160 hours' + interval '60 seconds'")
                .await;

        // Logical restore of all relevant platform & tenant tables from source_db into restored_db.
        for table in [
            "operators",
            "sessions",
            "global_scripts",
            "global_script_versions",
            "platform_audit_events",
            "tenants",
            "tenant_settings",
            "audit_chain_heads",
            "audit_events",
            "sites",
            "devices",
            "device_keys",
            "jobs",
            "job_output",
        ] {
            let rows: Vec<String> =
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT row_to_json(t)::text FROM app.{table} AS t")))
                    .fetch_all(&mut src_admin)
                    .await
                    .expect("dump rows");
            for row_json in rows {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO app.{table} SELECT * FROM json_populate_record(NULL::app.{table}, $1::json)"
                )))
                .bind(row_json)
                .execute(&mut dst_admin)
                .await
                .expect("restore row");
            }
        }
        // Restore the one-row platform audit chain head.
        let head_row = sqlx::query("SELECT seq, head_hash FROM app.platform_audit_chain_head")
            .fetch_one(&mut src_admin)
            .await
            .expect("src head");
        sqlx::query("UPDATE app.platform_audit_chain_head SET seq = $1, head_hash = $2 WHERE singleton")
            .bind(head_row.get::<i64, _>(0))
            .bind(head_row.get::<Vec<u8>, _>(1))
            .execute(&mut dst_admin)
            .await
            .expect("restore head");

        // Confirm restored DB contains all 6 rows (4 expired across active+archived, 2 unexpired) before purge.
        assert_eq!(count(&mut dst_admin, "SELECT count(*) FROM app.job_output").await, 6);
        assert_eq!(
            count(&mut dst_admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{expired_part}'")).await,
            1
        );

        // Reject invalid batch_limit == 0.
        assert_eq!(
            maintenance::purge_expired_job_output_with(restored_db.migration_options(), 0)
                .await
                .expect_err("zero batch")
                .kind(),
            ErrorKind::Invalid
        );

        // Also drop the next-month partition on restored_db (simulating an older backup that predates next
        // month) so maintenance::purge_expired_job_output_with proves both recreating missing current-window
        // partitions AND dropping expired partitions before access reopens.
        let next_month_part = text(
            &mut dst_admin,
            "SELECT 'job_output_' || to_char((date_trunc('month', now() AT TIME ZONE 'UTC') + interval '1 month')::date, 'YYYYMM')",
        )
        .await;
        must(
            &mut dst_admin,
            &format!(
                "ALTER TABLE app.job_output DETACH PARTITION app.{next_month_part}; DROP TABLE app.{next_month_part};"
            ),
        )
        .await;

        // 3. Run pre-reopen maintenance retention TWICE (batch_limit = 1 to prove multi-batch loop)
        //    BEFORE opening any web-role Db access!
        let report_1 = maintenance::purge_expired_job_output_with(restored_db.migration_options(), 1)
            .await
            .expect("restore purge pass 1");
        assert_eq!(
            report_1,
            OutputRetentionReport { partitions_changed: 2, rows_deleted: 2, batches: 2 },
            "pass 1 must recreate the missing next-month partition, drop the 1 expired partition, and delete the 2 boundary rows across 2 batches"
        );
        let report_2 = maintenance::purge_expired_job_output_with(restored_db.migration_options(), 1)
            .await
            .expect("restore purge pass 2");
        assert_eq!(
            report_2,
            OutputRetentionReport { partitions_changed: 0, rows_deleted: 0, batches: 0 },
            "pass 2 must be a complete no-op"
        );
        assert_eq!(
            count(&mut dst_admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{next_month_part}'")).await,
            1,
            "missing current-window partition {next_month_part} must be recreated before reopening access"
        );

        // Verify expired partition is gone and boundary partition still exists.
        assert_eq!(
            count(&mut dst_admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{expired_part}'")).await,
            0
        );
        assert_eq!(
            count(&mut dst_admin, &format!("SELECT count(*) FROM pg_class WHERE relname = '{boundary_part}'")).await,
            1
        );

        // Verify all audit chains on the restored DB BEFORE reopening access.
        let dst_chains =
            maintenance::verify_audit_chains_with(restored_db.migration_options()).await.expect("dst chains");
        assert_eq!(dst_chains, src_chains);
        assert!(dst_chains.iter().any(|r| r.chain == AuditChain::Tenant(tenant_a.clone()) && r.problem.is_none()));
        assert!(dst_chains.iter().any(|r| r.chain == AuditChain::Tenant(tenant_b.clone()) && r.problem.is_none()));

        // 4. Reopen web-role access AFTER pre-reopen retention and confirm zero expired output is visible
        //    while unexpired output and job output_sha256 hashes remain intact.
        let reopened = restored_db.connect(2).await;

        let active_scope = TenantScope::for_operator(&reopened, &id(ADMIN), &tenant_a)
            .await
            .expect("lookup active")
            .expect("active scope");
        assert!(!active_scope.is_read_only());
        let mut rtx = active_scope.begin_read(&reopened).await.expect("read active");
        assert_eq!(rtx.job_output(&job_a_old, 0, 100).await.expect("old A"), []);
        let kept_a = rtx.job_output(&job_a_bound, 0, 100).await.expect("bound A");
        assert_eq!(kept_a.len(), 1);
        assert_eq!(kept_a[0].data, b"src-keep-a");
        drop(rtx);

        let archived_scope = TenantScope::for_operator(&reopened, &id(ADMIN), &tenant_b)
            .await
            .expect("lookup archived")
            .expect("archived scope");
        assert!(archived_scope.is_read_only());
        let mut rtx = archived_scope.begin_read(&reopened).await.expect("read archived");
        assert_eq!(rtx.job_output(&job_b_old, 0, 100).await.expect("old B"), []);
        let kept_b = rtx.job_output(&job_b_bound, 0, 100).await.expect("bound B");
        assert_eq!(kept_b.len(), 1);
        assert_eq!(kept_b[0].data, b"src-keep-b");
        drop(rtx);

        // Preserved hashes and byte counts on restored DB after purge.
        for (job_id, expected_hash, expected_len) in [
            (&job_a_old, hash_a_old, b"src-aged-a".len()),
            (&job_a_bound, hash_a_bound, b"src-exp-a|src-keep-a".len()),
            (&job_b_old, hash_b_old, b"src-aged-b".len()),
            (&job_b_bound, hash_b_bound, b"src-exp-b|src-keep-b".len()),
        ] {
            let row = sqlx::query(
                "SELECT output_bytes, output_kept_bytes, output_sha256, agent_output_sha256
                 FROM app.jobs WHERE id = $1::uuid",
            )
            .bind(job_id.as_str())
            .fetch_one(&mut dst_admin)
            .await
            .expect("job row");
            assert_eq!(row.get::<i64, _>(0), i64::try_from(expected_len).expect("len"));
            assert_eq!(row.get::<i64, _>(1), i64::try_from(expected_len).expect("len"));
            assert_eq!(row.get::<Vec<u8>, _>(2), expected_hash.as_slice());
            assert_eq!(row.get::<Vec<u8>, _>(3), expected_hash.as_slice());
        }

        reopened.close().await;
        restored_db.destroy().await;
        source_db.destroy().await;
    });
}

#[test]
fn mt_84_mt_111_job_output_plans_and_constraints_hold() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db_name = database.name().to_owned();
        let tenant_1 = fixture_id(1, 1);
        let device_1 = fixture_id(1, 6);
        let job_1 = fixture_id(1, 0x0b);

        // Ensure 4 monthly partitions exist (3 months ago through this month) and seed 12,000 chunks
        // across them so the planner chooses real index scans and partition pruning.
        let p_3m = ensure_job_output_partition(&mut admin, &db_name, 3).await;
        let _p_2m = ensure_job_output_partition(&mut admin, &db_name, 2).await;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.jobs
                     (id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                      timeout_s, output_cap_bytes, created_at, expires_at)
                 SELECT ('00000001-' || lpad(to_hex(m), 4, '0') || '-4000-b000-' || lpad(to_hex(j), 12, '0'))::uuid,
                        '{tenant_1}', '{device_1}', '{ADMIN}', 'finished', 'sh', 'true',
                        decode(repeat('00', 32), 'hex'), 60, 262144, now() - interval '120 days', now() - interval '119 days'
                 FROM generate_series(0, 3) AS m, generate_series(1, 1500) AS j;
                 INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                 SELECT ('00000001-' || lpad(to_hex(m), 4, '0') || '-4000-c00' || k::text || '-' || lpad(to_hex(j), 12, '0'))::uuid,
                        '{tenant_1}',
                        ('00000001-' || lpad(to_hex(m), 4, '0') || '-4000-b000-' || lpad(to_hex(j), 12, '0'))::uuid,
                        k * 4096,
                        'stdout',
                        convert_to(repeat('line=' || j::text || E'\n', 200), 'UTF8'),
                        (date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                            - make_interval(months => m) + make_interval(secs => j * 600 + k))
                 FROM generate_series(0, 3) AS m, generate_series(1, 1500) AS j, generate_series(0, 1) AS k;
                 ANALYZE app.job_output;"
            ),
        )
        .await;

        // 1. Web-role read plan (TenantTx::job_output): each populated month uses the offset
        // index. PostgreSQL can sort the matching chunks after appending the indexed results.
        let next_month = text(
            &mut admin,
            "SELECT 'job_output_' || to_char(now() AT TIME ZONE 'UTC' + interval '1 month', 'YYYYMM')",
        )
        .await;
        let mut web_conn = web(&database).await;
        for days in [90, 180] {
            if days == 180 {
                database.set_output_retention_days(&id(&tenant_1), days).await;
            }
            let mut tx = web_conn.begin().await.expect("tx");
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(&tenant_1)
                .execute(&mut *tx)
                .await
                .expect("set");
            let read_plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF)
                 SELECT id, offset_bytes, stream, data, (extract(epoch FROM received_at) * 1000)::bigint
                 FROM app.job_output
                 WHERE tenant_id = '{tenant_1}'
                   AND job_id = '00000001-0001-4000-b000-0000000000fa'
                   AND offset_bytes >= 0
                   AND received_at > (
                       SELECT now() - make_interval(hours => output_retention_days * 24)
                       FROM app.tenant_settings WHERE tenant_id = '{tenant_1}'
                   )
                 ORDER BY offset_bytes ASC
                 LIMIT 1000"
            )))
            .fetch_all(&mut *tx)
            .await
            .expect("read plan")
            .into_iter()
            .map(|r| r.get::<String, _>(0))
            .collect();
            tx.rollback().await.expect("rb");
            let read_plan = read_plan.join("\n");
            println!("MT-111 read {days} days:\n{read_plan}");
            for line in read_plan.lines().filter(|line| line.contains("Seq Scan on job_output_")) {
                assert!(line.contains(&next_month), "populated partition scanned:\n{read_plan}");
            }
            assert!(read_plan.contains("tenant_settings"), "expected settings lookup:\n{read_plan}");
            // At 90 days the oldest populated month may be entirely outside the window.
            // At 180 days every populated month must be visited.
            let scans = read_plan
                .lines()
                .filter(|line| {
                    line.contains("Index Scan using job_output_")
                        && line.contains("tenant_id_job_id_offset_bytes_idx")
                        && !line.contains("never executed")
                })
                .count();
            if days == 90 {
                assert!((3..=4).contains(&scans), "expected indexes on eligible months:\n{read_plan}");
            } else {
                assert_eq!(scans, 4, "all four indexes must be visited:\n{read_plan}");
                // Every populated partition uses its (tenant_id, job_id, offset_bytes) index; only the empty
                // pre-created next-month partition (0 pages, 0 buffers) may use a 0-cost Seq Scan.
                assert_eq!(
                    read_plan.matches("Index Scan using job_output_").count(),
                    4,
                    "all 4 populated partitions must use the tenant_job_offset index:\n{read_plan}"
                );
            }
            assert!(
                read_plan.contains("tenant_id_job_id_offset_bytes_idx"),
                "expected tenant_job_offset index:\n{read_plan}"
            );
            assert!(
                !read_plan.contains("Seq Scan on job_output_20") || read_plan.matches("Seq Scan").count() == 1,
                "only the empty next-month partition may Seq Scan:\n{read_plan}"
            );
            assert!(
                !read_plan.contains(&format!("Seq Scan on {p_3m}")),
                "populated partition {p_3m} Seq Scanned:\n{read_plan}"
            );
        }
        database.set_output_retention_days(&id(&tenant_1), 90).await;

        // 2. Full purge DELETE plan (MT-111): both the MATERIALIZED CTE and the outer DELETE target prune all
        //    4 newer partitions and touch ONLY the oldest partition's primary key (rolled back so rows stay).
        let mut explain_tx = admin.begin().await.expect("explain tx");
        let purge_plan: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
            "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF)
             WITH due AS MATERIALIZED (
                 SELECT o.tenant_id, o.received_at, o.id
                 FROM app.job_output AS o
                 WHERE o.tenant_id = '{tenant_1}'
                   AND o.received_at <= (date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                                         - interval '3 months' + interval '5 days')
                 ORDER BY o.received_at, o.id
                 LIMIT 100
                 FOR UPDATE OF o SKIP LOCKED
             )
             DELETE FROM app.job_output AS o
             USING due
             WHERE o.tenant_id = '{tenant_1}'
               AND o.received_at <= (date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                                     - interval '3 months' + interval '5 days')
               AND o.tenant_id = due.tenant_id
               AND o.received_at = due.received_at
               AND o.id = due.id"
        )))
        .fetch_all(&mut *explain_tx)
        .await
        .expect("purge plan")
        .into_iter()
        .map(|r| r.get::<String, _>(0))
        .collect();
        explain_tx.rollback().await.expect("rollback explain tx");
        let purge_plan = purge_plan.join("\n");
        assert!(!purge_plan.contains("Sort"), "purge DELETE used Sort:\n{purge_plan}");
        assert!(
            purge_plan.contains(&format!("Index Scan using {p_3m}_pkey")),
            "CTE due must scan {p_3m}_pkey:\n{purge_plan}"
        );
        assert_eq!(
            purge_plan.matches("Subplans Removed: 4").count(),
            2,
            "both CTE due and the outer DELETE must prune all 4 newer partitions:\n{purge_plan}"
        );
        assert!(purge_plan.contains(&format!("Delete on {p_3m}")), "DELETE must target {p_3m}:\n{purge_plan}");
        assert_eq!(
            purge_plan.matches("Delete on job_output_").count(),
            1,
            "only the oldest partition {p_3m} may be targeted by DELETE:\n{purge_plan}"
        );
        println!("--- job_output purge plan\n{purge_plan}");

        // 3. CHECK constraints refuse invalid output chunks (offset + length > 262,144; empty data; bad stream).
        let over_cap = exec(
            &mut admin,
            &format!(
                "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                 VALUES ('{}', '{tenant_1}', '{job_1}', 262144, 'stdout', '\\x61', now())",
                new_id(9001)
            ),
        )
        .await
        .expect_err("offset + len > 262144");
        assert_eq!(sqlstate(&over_cap), "23514");
        assert!(over_cap.to_string().contains("job_output_offset_end_range"), "{over_cap}");

        let empty_data = exec(
            &mut admin,
            &format!(
                "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                 VALUES ('{}', '{tenant_1}', '{job_1}', 0, 'stdout', '\\x', now())",
                new_id(9002)
            ),
        )
        .await
        .expect_err("empty data");
        assert_eq!(sqlstate(&empty_data), "23514");

        let bad_stream = exec(
            &mut admin,
            &format!(
                "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                 VALUES ('{}', '{tenant_1}', '{job_1}', 0, 'stdin', '\\x61', now())",
                new_id(9003)
            ),
        )
        .await
        .expect_err("bad stream");
        assert_eq!(sqlstate(&bad_stream), "23514");

        // 4. TenantTx::job_output edge cases: limit == 0 and from_offset > 262,144 return empty without DB error.
        let db = database.connect(2).await;
        let scope = TenantScope::for_device(&db, &id(&device_1)).await.expect("lookup").expect("tenant 1");
        let mut rtx = scope.begin_read(&db).await.expect("read");
        assert_eq!(rtx.job_output(&id(&job_1), 0, 0).await.expect("limit 0"), []);
        assert_eq!(rtx.job_output(&id(&job_1), 262_145, 10).await.expect("past cap"), []);
        drop(rtx);

        db.close().await;
        database.destroy().await;
    });
}
