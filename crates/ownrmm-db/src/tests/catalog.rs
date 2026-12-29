//! What the catalog says about the schema: MT-73, MT-74, MT-77 (the functions' properties), MT-78 and MT-90.

use std::collections::BTreeSet;

use sqlx::Row;
use sqlx::postgres::PgConnection;

use super::{
    CROSS_TENANT_FUNCTIONS, PARTITIONED_TABLES, PLATFORM_TABLES, TENANT_TABLES, count, exec, fixture_id, sqlstate,
    text, texts, two_tenants, web,
};
use crate::testing::{TestDatabase, run};

const POLICY: &str = "(tenant_id = app.current_tenant())";
const TENANTS_POLICY: &str = "(id = app.current_tenant())";

async fn relations(admin: &mut PgConnection, condition: &str) -> Vec<String> {
    texts(
        admin,
        &format!(
            "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'app' AND {condition} ORDER BY 1"
        ),
    )
    .await
}

#[test]
fn mt_74_every_relation_is_listed_and_every_tenant_table_is_keyed_and_guarded() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let web_role = format!("{}_web", database.name());

        // Every table is on one of the two lists, and nothing on a list is missing.
        let tables = relations(&mut admin, "c.relkind IN ('r', 'p') AND NOT c.relispartition").await;
        let listed: BTreeSet<&str> = TENANT_TABLES.iter().chain(PLATFORM_TABLES).copied().collect();
        assert_eq!(tables.iter().map(String::as_str).collect::<BTreeSet<_>>(), listed);
        assert!(TENANT_TABLES.iter().all(|table| !PLATFORM_TABLES.contains(table)));

        // No view of any kind yet. One that arrives must be security_invoker, and never materialized (MT-83).
        assert_eq!(relations(&mut admin, "c.relkind = 'm'").await, Vec::<String>::new());
        let unsafe_views = relations(
            &mut admin,
            "c.relkind = 'v' AND NOT coalesce(c.reloptions @> ARRAY['security_invoker=true'], false)",
        )
        .await;
        assert_eq!(unsafe_views, Vec::<String>::new());

        // The partitioned tables are the ones MT-84 names, and every partition belongs to one of them.
        assert_eq!(relations(&mut admin, "c.relkind = 'p'").await, PARTITIONED_TABLES);
        let partitions = sqlx::query(
            "SELECT c.relname::text, p.relname::text
             FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
             JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'app' AND c.relkind = 'r'",
        )
        .fetch_all(&mut admin)
        .await
        .expect("the partitions");
        assert!(
            partitions.len() >= 11,
            "the migrations make five days of samples, three months of rollups, and three months of job_output"
        );

        let mut guarded: Vec<(String, &str)> =
            TENANT_TABLES.iter().map(|table| ((*table).to_owned(), *table)).collect();
        for partition in &partitions {
            let parent: String = partition.get(1);
            let parent = PARTITIONED_TABLES.iter().find(|table| **table == parent).expect("a partition's parent");
            guarded.push((partition.get(0), parent));
        }

        for (table, kind) in &guarded {
            let is_tenants = *kind == "tenants";
            let is_partition = table != kind;
            // tenant_id uuid NOT NULL, except on `tenants` itself (MT-8).
            let tenant_columns = count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'app'
                     AND table_name = '{table}' AND column_name = 'tenant_id' AND data_type = 'uuid'
                     AND is_nullable = 'NO'"
                ),
            )
            .await;
            assert_eq!(tenant_columns, i64::from(!is_tenants), "{table}: tenant_id");

            // UNIQUE (tenant_id, id), or for a partitioned table the key (tenant_id, <partition key>, id).
            if !is_tenants {
                let keys = texts(
                    &mut admin,
                    &format!(
                        "SELECT (SELECT string_agg(a.attname, ',' ORDER BY k.position)
                                 FROM unnest(x.conkey) WITH ORDINALITY AS k (attnum, position)
                                 JOIN pg_attribute a ON a.attrelid = x.conrelid AND a.attnum = k.attnum)
                         FROM pg_constraint x WHERE x.conrelid = 'app.{table}'::regclass AND x.contype IN ('p', 'u')"
                    ),
                )
                .await;
                let wanted = match *kind {
                    "job_output" => "tenant_id,received_at,id",
                    "metric_samples" => "tenant_id,sampled_at,id",
                    "metric_rollups" => "tenant_id,hour,id",
                    _ => "tenant_id,id",
                };
                assert!(keys.iter().any(|key| key == wanted), "{table}: no key ({wanted}) among {keys:?}");
            }

            // Row-level security is on, is not forced on the owner (MT-32), and there is exactly the one policy
            // of MT-31: for the web role, for every command, permissive, with the same test for reading and
            // writing.
            let flags =
                sqlx::query("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = $1::regclass")
                    .bind(format!("app.{table}"))
                    .fetch_one(&mut admin)
                    .await
                    .expect("the table's flags");
            assert!(flags.get::<bool, _>(0), "{table}: row-level security is off");
            assert!(!flags.get::<bool, _>(1), "{table}: row-level security is forced on the owner");
            let policies = sqlx::query(
                "SELECT policyname::text, permissive::text, roles::text[], cmd::text, qual::text, with_check::text
                 FROM pg_policies WHERE schemaname = 'app' AND tablename = $1",
            )
            .bind(table)
            .fetch_all(&mut admin)
            .await
            .expect("the table's policies");
            assert_eq!(policies.len(), 1, "{table}: exactly one policy");
            let policy = policies.first().expect("one policy");
            let expected = if is_tenants { TENANTS_POLICY } else { POLICY };
            assert_eq!(policy.get::<String, _>(0), "tenant_isolation", "{table}");
            assert_eq!(policy.get::<String, _>(1), "PERMISSIVE", "{table}");
            assert_eq!(policy.get::<Vec<String>, _>(2), vec![web_role.clone()], "{table}");
            assert_eq!(policy.get::<String, _>(3), "ALL", "{table}");
            assert_eq!(policy.get::<String, _>(4), expected, "{table}");
            assert_eq!(policy.get::<String, _>(5), expected, "{table}");

            // The web role reaches a partition's rows only through its parent (MT-84).
            if is_partition {
                let privileges = count(
                    &mut admin,
                    &format!(
                        "SELECT count(*) FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) AS p
                         WHERE has_table_privilege('{web_role}', 'app.{table}', p)"
                    ),
                )
                .await;
                assert_eq!(privileges, 0, "{table}: the web role holds a privilege on a partition");
            }
        }

        // A platform table has no tenant_id and no row-level security (MT-10).
        for table in PLATFORM_TABLES {
            let found = count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM information_schema.columns
                     WHERE table_schema = 'app' AND table_name = '{table}' AND column_name = 'tenant_id'"
                ),
            )
            .await;
            assert_eq!(found, 0, "{table}: a platform table has no tenant_id");
        }

        // MT-30: STABLE, and not SECURITY DEFINER.
        let current_tenant = sqlx::query(
            "SELECT provolatile::text, prosecdef FROM pg_proc WHERE oid = 'app.current_tenant()'::regprocedure",
        )
        .fetch_one(&mut admin)
        .await
        .expect("app.current_tenant()");
        assert_eq!(current_tenant.get::<String, _>(0), "s");
        assert!(!current_tenant.get::<bool, _>(1));

        database.destroy().await;
    });
}

#[test]
fn mt_73_the_database_refuses_every_link_between_two_tenants() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let tenant_1 = fixture_id(1, 1);
        let tenant_2 = fixture_id(2, 1);

        // Every foreign key from one tenant-owned table to another, read from the catalog, with its columns in
        // order. A partition's copy of its parent's key is left out: the parent's is tried.
        let keys = sqlx::query(
            "SELECT x.conname::text, child.relname::text, parent.relname::text,
                    ARRAY(SELECT a.attname::text FROM unnest(x.conkey) WITH ORDINALITY AS k (attnum, position)
                          JOIN pg_attribute a ON a.attrelid = x.conrelid AND a.attnum = k.attnum ORDER BY k.position),
                    ARRAY(SELECT a.attname::text FROM unnest(x.confkey) WITH ORDINALITY AS k (attnum, position)
                          JOIN pg_attribute a ON a.attrelid = x.confrelid AND a.attnum = k.attnum ORDER BY k.position)
             FROM pg_constraint x
             JOIN pg_class child ON child.oid = x.conrelid
             JOIN pg_class parent ON parent.oid = x.confrelid
             JOIN pg_namespace n ON n.oid = child.relnamespace
             WHERE x.contype = 'f' AND n.nspname = 'app' AND x.conparentid = 0 AND NOT child.relispartition
             ORDER BY 2, 1",
        )
        .fetch_all(&mut admin)
        .await
        .expect("the foreign keys");

        let mut tried = 0;
        for key in &keys {
            let (name, child, parent): (String, String, String) = (key.get(0), key.get(1), key.get(2));
            let (columns, referenced): (Vec<String>, Vec<String>) = (key.get(3), key.get(4));
            assert!(TENANT_TABLES.contains(&child.as_str()) || PLATFORM_TABLES.contains(&child.as_str()), "{child}");
            if !TENANT_TABLES.contains(&child.as_str()) || !TENANT_TABLES.contains(&parent.as_str()) {
                // A reference to a platform row is an ordinary key (MT-14).
                continue;
            }
            if parent == "tenants" {
                // The tenant itself: the one reference that is the tenant and nothing else.
                assert_eq!(
                    (columns.as_slice(), referenced.as_slice()),
                    (&["tenant_id".to_owned()][..], &["id".to_owned()][..]),
                    "{name}"
                );
                continue;
            }
            // MT-13: a composite key that includes the tenant, on both sides.
            let position = columns.iter().position(|column| column == "tenant_id");
            assert!(position.is_some(), "{name}: a key between tenant-owned tables without tenant_id");
            assert_eq!(position, referenced.iter().position(|column| column == "tenant_id"), "{name}");

            // The attempt: point tenant 1's row at tenant 2's parent, keeping tenant 1's tenant_id.
            let others: Vec<(&String, &String)> =
                columns.iter().zip(&referenced).filter(|(column, _)| *column != "tenant_id").collect();
            let has_reference =
                others.iter().map(|(column, _)| format!("{column} IS NOT NULL")).collect::<Vec<_>>().join(" AND ");
            let rows = count(
                &mut admin,
                &format!("SELECT count(*) FROM app.{child} WHERE tenant_id = '{tenant_1}' AND {has_reference}"),
            )
            .await;
            assert!(rows > 0, "{name}: the fixture has no row of app.{child} that uses this key, so it was not tried");
            let assignments = others
                .iter()
                .map(|(column, target)| {
                    format!(
                        "{column} = (SELECT p.{target} FROM app.{parent} p WHERE p.tenant_id = '{tenant_2}' LIMIT 1)"
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let attempt =
                format!("UPDATE app.{child} SET {assignments} WHERE tenant_id = '{tenant_1}' AND {has_reference}");
            let refused = exec(&mut admin, &attempt).await.expect_err("a link across tenants must be refused");
            assert_eq!(sqlstate(&refused), "23503", "{name}: refused, and not by the foreign key\n{attempt}");
            tried += 1;
        }
        // The schema has this many keys between tenant-owned tables today; a new one is tried or the fixture
        // check above fails.
        assert!(tried >= 20, "only {tried} keys were tried");

        // MT-16, MT-90: no key cascades or sets null, on delete or on update.
        let acting = count(
            &mut admin,
            "SELECT count(*) FROM pg_constraint x JOIN pg_class c ON c.oid = x.conrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'app' AND x.contype = 'f' AND (x.confdeltype <> 'a' OR x.confupdtype <> 'a')",
        )
        .await;
        assert_eq!(acting, 0);

        database.destroy().await;
    });
}

#[test]
fn mt_77_every_security_definer_function_is_on_the_list_and_built_as_mt_35_says() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        let web_role = format!("{}_web", database.name());

        let definers = texts(
            &mut admin,
            "SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'app' AND p.prosecdef ORDER BY 1",
        )
        .await;
        assert_eq!(definers, CROSS_TENANT_FUNCTIONS);

        // Everything else in the schema is the helper and the one trigger's function (SI-51), and neither is
        // SECURITY DEFINER.
        let others = texts(
            &mut admin,
            "SELECT p.proname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname = 'app' AND NOT p.prosecdef ORDER BY 1",
        )
        .await;
        assert_eq!(others, ["current_tenant", "erase_job_statement"]);

        for function in CROSS_TENANT_FUNCTIONS {
            let row = sqlx::query(
                "SELECT p.proconfig::text[], p.prosrc::text, p.oid::regprocedure::text,
                        has_function_privilege('public', p.oid, 'EXECUTE'),
                        has_function_privilege($2, p.oid, 'EXECUTE'),
                        pg_get_function_arguments(p.oid)
                 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE n.nspname = 'app' AND p.proname = $1",
            )
            .bind(function)
            .bind(&web_role)
            .fetch_one(&mut admin)
            .await
            .expect("the function");
            let config: Vec<String> = row.get(0);
            let source: String = row.get(1);
            assert!(config.contains(&"search_path=app, pg_temp".to_owned()), "{function}: {config:?}");
            assert!(!row.get::<bool, _>(3), "{function}: PUBLIC may execute it");
            assert!(row.get::<bool, _>(4), "{function}: the web role may not execute it");
            // Only typed parameters: never a table's or a column's name (MT-36).
            let arguments: String = row.get(5);
            for refused in ["regclass", "name", "regproc", "anyelement", "json", "record"] {
                assert!(
                    !arguments.split([' ', ',']).any(|word| word == refused),
                    "{function}: takes a {refused} ({arguments})"
                );
            }
            // No statement is built from text, except in the one function that makes partitions (MT-84).
            let builds_sql = source.to_lowercase().contains("execute ");
            assert_eq!(builds_sql, *function == "x_roll_partitions", "{function}");
            // Every table it reads carries its schema (MT-35). What may follow FROM or JOIN without one: the
            // function's own CTE, a set-returning function, a subquery, the bounds of a partition, and a name
            // that format() writes.
            let lowered = source.to_lowercase();
            for keyword in [" from ", " join "] {
                for (at, _) in lowered.match_indices(keyword) {
                    let rest = lowered.get(at + keyword.len()..).unwrap_or_default().trim_start();
                    let relation = rest.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or_default();
                    let allowed = relation.starts_with("app.")
                        || relation.starts_with("pg_catalog.")
                        || rest.starts_with('(')
                        || relation.starts_with('%')
                        || ["unnest", "due"].contains(&relation);
                    assert!(allowed, "{function}: `{relation}` after `{}` has no schema", keyword.trim());
                }
            }
            for keyword in ["update ", "insert into ", "delete from "] {
                for (at, _) in lowered.match_indices(keyword) {
                    let before = lowered.get(..at).unwrap_or_default().trim_end();
                    if before.ends_with("for") || before.ends_with("for no key") || before.ends_with("do") {
                        continue; // FOR [NO KEY] UPDATE OF <alias> or ON CONFLICT ... DO UPDATE SET
                    }
                    let rest = lowered.get(at + keyword.len()..).unwrap_or_default().trim_start();
                    assert!(rest.starts_with("app."), "{function}: `{keyword}` names a table with no schema");
                }
            }
        }

        // x_roll_partitions takes no parameter at all.
        let arguments =
            text(&mut admin, "SELECT pg_get_function_arguments('app.x_roll_partitions()'::regprocedure)").await;
        assert_eq!(arguments, "");

        database.destroy().await;
    });
}

#[test]
fn mt_78_the_web_role_cannot_rewrite_the_audit_log_run_ddl_or_become_the_owner() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let name = database.name().to_owned();
        let mut web = web(&database).await;
        let tenant = fixture_id(1, 1);

        let denied = |result: Result<u64, sqlx::Error>, what: &str| match result {
            Err(error) => assert_eq!(sqlstate(&error), "42501", "{what}"),
            Ok(rows) => panic!("{what}: allowed, {rows} rows"),
        };

        // MT-20, MT-45: neither audit table can be changed or emptied, in a tenant's scope or out of one.
        for table in ["audit_events", "platform_audit_events"] {
            for statement in [
                format!("UPDATE app.{table} SET action = 'edited'"),
                format!("DELETE FROM app.{table}"),
                format!("TRUNCATE app.{table}"),
            ] {
                denied(exec(&mut web, &statement).await, &statement);
                denied(super::in_tenant(&mut web, Some(&tenant), &statement).await, &statement);
            }
        }
        // It can still read and append to both.
        let grants = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM unnest(ARRAY['app.audit_events', 'app.platform_audit_events']) AS t,
                 unnest(ARRAY['SELECT', 'INSERT']) AS p WHERE has_table_privilege('{name}_web', t, p)"
            ),
        )
        .await;
        assert_eq!(grants, 4);

        // MT-20, MT-124.1, MT-124.2: metric_samples is append-only (no UPDATE/DELETE); metric_rollups and
        // metric_rollup_hours are read-only to the web role (written only by x_rollup_metrics /
        // x_insert_metric_samples / x_roll_partitions).
        for statement in [
            "UPDATE app.metric_samples SET cpu_per_mille = 0",
            "DELETE FROM app.metric_samples",
            "INSERT INTO app.metric_rollups (id, tenant_id, device_id, hour, samples, cpu_per_mille_avg, cpu_per_mille_max, memory_used_bytes_avg, memory_used_bytes_max, memory_total_bytes, disk_used_bytes_max, disk_total_bytes) VALUES ('00000000-0000-4000-8000-000000000099', '00000001-0000-4000-8000-000000000001', '00000001-0000-4000-8000-000000000006', date_trunc('hour', now(), 'UTC'), 1, 1, 1, 1, 1, 1, 1, 1)",
            "UPDATE app.metric_rollups SET samples = 1",
            "DELETE FROM app.metric_rollups",
            "INSERT INTO app.metric_rollup_hours (hour) VALUES (date_trunc('hour', now(), 'UTC'))",
            "UPDATE app.metric_rollup_hours SET rolled_seq = dirty_seq",
            "DELETE FROM app.metric_rollup_hours",
        ] {
            denied(exec(&mut web, statement).await, statement);
            denied(super::in_tenant(&mut web, Some(&tenant), statement).await, statement);
        }

        // MT-20, MT-130: alert_events is append-only (SELECT, INSERT only; no UPDATE/DELETE/TRUNCATE).
        for statement in [
            "UPDATE app.alert_events SET event_kind = 'edited'",
            "DELETE FROM app.alert_events",
            "TRUNCATE app.alert_events",
        ] {
            denied(exec(&mut web, statement).await, statement);
            denied(super::in_tenant(&mut web, Some(&tenant), statement).await, statement);
        }
        let alert_event_grants = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM unnest(ARRAY['SELECT', 'INSERT']) AS p
                 WHERE has_table_privilege('{name}_web', 'app.alert_events', p)"
            ),
        )
        .await;
        assert_eq!(alert_event_grants, 2);

        // MT-20, MT-139: device_uninstall_history is append-only (SELECT, INSERT only; no UPDATE/DELETE/TRUNCATE)
        // and device_uninstall_requests cannot be deleted or truncated.
        for statement in [
            "UPDATE app.device_uninstall_history SET source = 'local'",
            "DELETE FROM app.device_uninstall_history",
            "TRUNCATE app.device_uninstall_history",
            "DELETE FROM app.device_uninstall_requests",
            "TRUNCATE app.device_uninstall_requests",
        ] {
            denied(exec(&mut web, statement).await, statement);
            denied(super::in_tenant(&mut web, Some(&tenant), statement).await, statement);
        }
        let uninstall_history_grants = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM unnest(ARRAY['SELECT', 'INSERT']) AS p
                 WHERE has_table_privilege('{name}_web', 'app.device_uninstall_history', p)"
            ),
        )
        .await;
        assert_eq!(uninstall_history_grants, 2);

        // MT-181, WU-100: what was decided, and why something was late, is never rewritten.
        for table in ["update_decision_history", "global_update_decision_history", "update_exceptions"] {
            for statement in [format!("UPDATE app.{table} SET reason = 'x'"), format!("DELETE FROM app.{table}")] {
                denied(exec(&mut web, &statement).await, &statement);
                denied(super::in_tenant(&mut web, Some(&tenant), &statement).await, &statement);
            }
        }
        for table in ["update_decisions", "global_update_decisions"] {
            let statement = format!("UPDATE app.{table} SET reason = 'x'");
            denied(super::in_tenant(&mut web, Some(&tenant), &statement).await, &statement);
        }

        // MT-21: no DDL in schema app, of any kind.
        for statement in [
            "CREATE TABLE app.sneaky (id uuid)",
            "ALTER TABLE app.sites ADD COLUMN sneaky text",
            "ALTER TABLE app.sites DISABLE ROW LEVEL SECURITY",
            "DROP TABLE app.job_output",
            "DROP POLICY tenant_isolation ON app.sites",
            "CREATE POLICY wide ON app.sites FOR ALL USING (true)",
            "CREATE FUNCTION app.sneaky() RETURNS integer LANGUAGE sql RETURN 1",
            "CREATE OR REPLACE FUNCTION app.current_tenant() RETURNS uuid LANGUAGE sql STABLE RETURN NULL::uuid",
            "DROP FUNCTION app.x_device_tenant(uuid)",
            "CREATE INDEX sneaky ON app.sites (name)",
            "TRUNCATE app.sites",
            "CREATE SCHEMA sneaky",
        ] {
            denied(exec(&mut web, statement).await, statement);
        }
        // The migration tool's own table is not the server's to read (MT-19).
        denied(exec(&mut web, "SELECT count(*) FROM app._sqlx_migrations").await, "the bookkeeping table");
        // What the host allows for temporary tables: nothing (MT-21). OwnRMM uses none.
        denied(exec(&mut web, "CREATE TEMPORARY TABLE sneaky (id uuid)").await, "a temporary table");

        // It cannot become the owner, or the migration role.
        for role in ["owner", "migration"] {
            let statement = format!("SET ROLE {name}_{role}");
            denied(exec(&mut web, &statement).await, &statement);
        }

        // What the role is: no BYPASSRLS, not a superuser, a member of nothing, the owner of nothing.
        let role = sqlx::query(
            "SELECT rolbypassrls, rolsuper, rolcreaterole, rolcreatedb,
                    (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid),
                    (SELECT count(*) FROM pg_class c WHERE c.relowner = r.oid),
                    (SELECT count(*) FROM pg_proc p WHERE p.proowner = r.oid)
             FROM pg_roles r WHERE r.rolname = $1",
        )
        .bind(format!("{name}_web"))
        .fetch_one(&mut admin)
        .await
        .expect("the web role");
        for flag in 0..4 {
            assert!(!row_bool(&role, flag), "flag {flag}");
        }
        for counted in 4..7 {
            assert_eq!(role.get::<i64, _>(counted), 0, "count {counted}");
        }

        // The migration role creates nothing until it has said SET ROLE, and everything after (MT-19).
        let mut migration = <PgConnection as sqlx::Connection>::connect_with(&database.migration_options())
            .await
            .expect("the migration role connects");
        denied(exec(&mut migration, "CREATE TABLE app.too_early (id uuid)").await, "DDL before SET ROLE");
        exec(&mut migration, &format!("SET ROLE {name}_owner")).await.expect("SET ROLE");
        exec(&mut migration, "CREATE TABLE app.now_allowed (id uuid); DROP TABLE app.now_allowed")
            .await
            .expect("DDL as the owner");

        database.destroy().await;
    });
}

fn row_bool(row: &sqlx::postgres::PgRow, index: usize) -> bool {
    row.get::<bool, _>(index)
}

#[test]
fn mt_90_the_constraints_refuse_what_they_should() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let t = |row: u8| fixture_id(1, row);
        let job = |id: &str, tenant_version: &str, global_version: &str| {
            format!(
                "INSERT INTO app.jobs
                     (id, tenant_id, device_id, tenant_script_version_id, global_script_version_id,
                      author_operator_id, interpreter, body, body_sha256, timeout_s, output_cap_bytes, created_at,
                      expires_at)
                 VALUES ('{id}', '{}', '{}', {tenant_version}, {global_version}, '{}', 'sh', 'true',
                         decode(repeat('00', 32), 'hex'), 60, 0, now(), now() + interval '1 hour')",
                t(1),
                t(6),
                super::ADMIN,
            )
        };
        let tenant_version = format!("'{}'", t(0x0a));
        let global_version = "'00000000-0000-4000-8000-0000000000a4'";

        // MT-15: a job's script is a tenant's version, a global one, or neither for an ad-hoc script. Never both.
        exec(&mut admin, &job("ee000000-0000-4000-8000-000000000001", &tenant_version, "NULL"))
            .await
            .expect("tenant's");
        exec(&mut admin, &job("ee000000-0000-4000-8000-000000000002", "NULL", global_version)).await.expect("global");
        exec(&mut admin, &job("ee000000-0000-4000-8000-000000000003", "NULL", "NULL")).await.expect("ad hoc");
        let both = exec(&mut admin, &job("ee000000-0000-4000-8000-000000000004", &tenant_version, global_version))
            .await
            .expect_err("both sources");
        assert_eq!(sqlstate(&both), "23514");
        assert!(both.to_string().contains("jobs_one_script_source"), "{both}");

        // MT-50: an assignment names exactly the target its level says.
        let assignment = |row: u8, level: &str, columns: &str, values: &str| {
            format!(
                "INSERT INTO app.policy_assignments
                     (id, tenant_id, policy_id, family, level, assigned_by, assigned_at{columns})
                 VALUES ('ee000000-0000-4000-8000-0000000000{row:02x}', '{}', '{}', 'defender', '{level}', '{}',
                         now(){values})",
                t(1),
                t(0x0d),
                super::ADMIN,
            )
        };
        for (level, columns, values) in [
            ("tenant", ", site_id".to_owned(), format!(", '{}'", t(2))),
            ("site", String::new(), String::new()),
            ("site", ", site_id, ring".to_owned(), format!(", '{}', 'canary'", t(2))),
            ("ring", ", tag_id".to_owned(), format!(", '{}'", t(3))),
            ("tag", ", device_id".to_owned(), format!(", '{}'", t(6))),
            ("device", ", ring".to_owned(), ", 'canary'".to_owned()),
            ("fleet", String::new(), String::new()),
        ] {
            let refused =
                exec(&mut admin, &assignment(0x20, level, &columns, &values)).await.expect_err("a wrong target");
            assert_eq!(sqlstate(&refused), "23514", "{level}{columns}");
        }
        // MT-51: a target has one assignment for each family. The site of the fixture already has one.
        let second = exec(&mut admin, &assignment(0x21, "site", ", site_id", &format!(", '{}'", t(2))))
            .await
            .expect_err("a second assignment for one site");
        assert_eq!(sqlstate(&second), "23505");
        // And the tenant level takes one, then no more; so does a ring.
        exec(&mut admin, &assignment(0x22, "tenant", "", "")).await.expect("the tenant's assignment");
        let again = exec(&mut admin, &assignment(0x23, "tenant", "", "")).await.expect_err("a second for the tenant");
        assert_eq!(sqlstate(&again), "23505");
        exec(&mut admin, &assignment(0x24, "ring", ", ring", ", 'canary'")).await.expect("a ring's assignment");
        let again =
            exec(&mut admin, &assignment(0x25, "ring", ", ring", ", 'canary'")).await.expect_err("a second for a ring");
        assert_eq!(sqlstate(&again), "23505");

        // MT-17: one public key, one device, across the whole instance.
        let stolen = exec(
            &mut admin,
            &format!(
                "INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
                 SELECT 'ee000000-0000-4000-8000-000000000009', tenant_id, device_id,
                        (SELECT public_key FROM app.device_keys WHERE tenant_id = '{}'), now()
                 FROM app.device_keys WHERE tenant_id = '{}'",
                t(1),
                fixture_id(2, 1),
            ),
        )
        .await
        .expect_err("a key that is taken");
        assert_eq!(sqlstate(&stolen), "23505");

        // The audit tables hold only what an entry can be (MT-91): an action with a capital, a system actor
        // with an identifier, an id that is not the hash's first half.
        for (column, value) in [
            ("action", "'Job Create'"),
            ("actor_id", &format!("'{}'", super::ADMIN) as &str),
            ("id", "'ee000000-0000-4000-8000-000000000001'"),
        ] {
            let statement = format!("UPDATE app.audit_events SET {column} = {value} WHERE tenant_id = '{}'", t(1));
            let refused = exec(&mut admin, &statement).await.expect_err("a row no entry could be");
            assert_eq!(sqlstate(&refused), "23514", "{statement}");
        }

        database.destroy().await;
    });
}

/// MT-310: bi-directional PostgreSQL catalog parity for the authoritative sealed-column registry
/// (`SealedPlace::ALL`). Fails if any new `*_sealed`, `*_key_version`, or unclassified `bytea` column is
/// added to schema `app` without updating `SealedPlace::ALL` and the sealing rotation/retirement commands.
#[test]
fn mt_310_every_sealed_and_bytea_column_is_accounted_for() {
    use crate::credentials::SealedPlace;

    // Explicit, reviewed allowlist of non-sealed `bytea` columns in schema `app` (digests, public keys,
    // WebAuthn protocol blobs, audit chain hashes, job stdin/output, compiled policy documents).
    const NON_SEALED_BYTEA_COLUMNS: &[&str] = &[
        "_sqlx_migrations.checksum",
        "audit_chain_heads.head_hash",
        "audit_events.entry_hash",
        "audit_events.prev_hash",
        "ceremonies.browser_sha256",
        "ceremonies.candidate_credential_id",
        "ceremonies.candidate_public_key",
        "ceremonies.challenge",
        "compiled_policies.document",
        "compiled_policies.sha256",
        "compliance.policy_sha256",
        "device_inventory_current.section_sha256",
        "device_inventory_history.section_sha256",
        "device_keys.public_key",
        "device_patch_evidence.verified_policy_sha256",
        "device_patch_outcomes.policy_sha256",
        "device_policy_reports.policy_sha256",
        "device_trust.root_key",
        "device_trust_changes.new_root_key",
        "device_trust_changes.root_key",
        "devices.policy_hello_sha256",
        "devices.policy_refused_hello_sha256",
        "devices.policy_refused_sha256",
        "devices.reported_policy_sha256",
        "enrollment_tokens.token_sha256",
        "global_script_versions.body_sha256",
        "job_output.data",
        "jobs.agent_output_sha256",
        "jobs.body_sha256",
        "jobs.output_sha256",
        "jobs.request_fingerprint",
        "jobs.start_nonce_sha256",
        "jobs.stdin",
        "operator_passkeys.credential_id",
        "operator_passkeys.public_key",
        "operator_setup_tokens.token_sha256",
        "platform_audit_chain_head.head_hash",
        "platform_audit_events.entry_hash",
        "platform_audit_events.prev_hash",
        "sessions.token_sha256",
        "tenant_script_versions.body_sha256",
        "tenant_settings.signing_root_key",
    ];

    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;

        let catalog_rows = sqlx::query(
            "SELECT c.relname::text, a.attname::text, format_type(a.atttypid, a.atttypmod)
             FROM pg_catalog.pg_attribute a
             JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'app'
               AND a.attnum > 0
               AND NOT a.attisdropped
               AND c.relkind IN ('r', 'p')
               AND NOT c.relispartition
             ORDER BY 1, 2",
        )
        .fetch_all(&mut admin)
        .await
        .expect("read pg_attribute");

        let mut col_types: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
        let mut db_sealed_named: BTreeSet<String> = BTreeSet::new();
        let mut db_key_version_named: BTreeSet<String> = BTreeSet::new();
        let mut db_bytea: BTreeSet<String> = BTreeSet::new();

        for row in &catalog_rows {
            let table: String = row.get(0);
            let col: String = row.get(1);
            let ty: String = row.get(2);
            let full = format!("{table}.{col}");
            if col.contains("sealed") {
                assert_eq!(ty, "bytea", "{full} contains `sealed` but is not bytea");
                db_sealed_named.insert(full.clone());
            }
            if col.contains("key_version") {
                assert_eq!(ty, "integer", "{full} contains `key_version` but is not integer");
                db_key_version_named.insert(full.clone());
            }
            if ty == "bytea" {
                db_bytea.insert(full.clone());
            }
            col_types.insert(full, ty);
        }

        // 1. Forward + reverse parity for every SealedPlace::ALL entry.
        let mut registered_sealed: BTreeSet<String> = BTreeSet::new();
        let mut registered_versions: BTreeSet<String> = BTreeSet::new();
        for place in SealedPlace::ALL {
            let sealed_col = format!("{}.{}", place.table_name(), place.sealed_column_name());
            let version_col = format!("{}.{}", place.table_name(), place.version_column_name());
            let row_id_col = format!("{}.{}", place.table_name(), place.row_id_column_name());
            assert_eq!(sealed_col, place.column_name(), "column_name mismatch for {place:?}");
            assert_eq!(col_types.get(&sealed_col).map(String::as_str), Some("bytea"), "missing/wrong {sealed_col}");
            assert_eq!(col_types.get(&version_col).map(String::as_str), Some("integer"), "missing/wrong {version_col}");
            assert_eq!(col_types.get(&row_id_col).map(String::as_str), Some("uuid"), "missing/wrong {row_id_col}");
            assert!(registered_sealed.insert(sealed_col), "duplicate SealedPlace entry: {place:?}");
            registered_versions.insert(version_col);
        }

        assert_eq!(db_sealed_named, registered_sealed, "schema `app` sealed columns must match SealedPlace::ALL 1:1");
        assert_eq!(
            db_key_version_named, registered_versions,
            "schema `app` key_version columns must match SealedPlace::ALL 1:1"
        );

        // 2. Every bytea column in schema `app` is either in SealedPlace::ALL or explicitly allowlisted.
        let non_sealed: BTreeSet<String> = NON_SEALED_BYTEA_COLUMNS.iter().map(|s| (*s).to_owned()).collect();
        assert!(registered_sealed.is_disjoint(&non_sealed), "sealed and non-sealed bytea lists must be disjoint");
        let expected_bytea: BTreeSet<String> = registered_sealed.union(&non_sealed).cloned().collect();
        assert_eq!(
            db_bytea, expected_bytea,
            "every bytea column in schema `app` must be classified in SealedPlace::ALL or NON_SEALED_BYTEA_COLUMNS"
        );

        database.destroy().await;
    });
}
