//! Tests against PostgreSQL 18, each in a throwaway database of its own (`crate::testing`).
//!
//! What must be proven is `docs/spec/multi-tenancy.md`, section 11: each test names the rule it proves. The
//! statements here are unchecked SQL on purpose: most of them are attempts the server must never make, sent
//! on a plain connection as the web role to see the database refuse them.

mod admission;
mod audit_chain;
mod authority;
mod backup;
mod catalog;
mod ceremonies;
mod deliveries;
mod incidents;
mod install_jobs;
mod inventory;
mod isolation;
mod job_transitions;
mod metrics;
mod operators;
mod output_retention;
mod patch;
mod patch_evidence;
mod paths;
mod platform;
mod policy;
mod policy_inputs;
mod protection_floor;
mod queue;
mod recovery;
mod releases;
mod remote_access;
mod rollouts;
mod rules;
mod sealing_and_purge;
mod service_metrics;
mod signature_withdrawals;
mod signed_rules;
mod signing;
mod terminals;
mod trust;
mod trust_changes;
mod uninstall;
mod update_decisions;
mod updates;
mod upgrade;
mod withdrawal;

use ownrmm_proto::encoding::Id;
use sqlx::postgres::PgConnection;
use sqlx::{AssertSqlSafe, Connection, Row};

use crate::testing::TestDatabase;

/// Every tenant-owned table of the schema (MT-9). `catalog::mt_74` fails if a relation of schema `app` is in
/// neither this list nor [`PLATFORM_TABLES`], so a table added later is covered or the tests fail.
pub(crate) const TENANT_TABLES: &[&str] = &[
    "agent_rollout_targets",
    "alert_deliveries",
    "alert_events",
    "alert_routes",
    "alerts",
    "audit_chain_heads",
    "audit_events",
    "compiled_policies",
    "compliance",
    "device_backup_reports",
    "device_installed_software",
    "device_inventory_current",
    "device_inventory_history",
    "device_keys",
    "device_patch_evidence",
    "device_patch_outcomes",
    "device_patch_reports",
    "device_policy_reports",
    "device_remote_access_observations",
    "device_tags",
    "device_trust",
    "device_trust_changes",
    "device_uninstall_history",
    "device_uninstall_requests",
    "device_updates",
    "devices",
    "enrollment_tokens",
    "job_output",
    "jobs",
    "metric_rollups",
    "metric_samples",
    "monitor_states",
    "operator_tenant_roles",
    "patch_status",
    "policies",
    "policy_assignments",
    "rule_occurrences",
    "rule_statements",
    "rules",
    "signature_withdrawal_devices",
    "signature_withdrawals",
    "site_offline_members",
    "sites",
    "tags",
    "tenant_script_versions",
    "tenant_scripts",
    "tenant_settings",
    "tenants",
    "terminals",
    "update_decision_history",
    "update_decisions",
    "update_exceptions",
];

/// The tenant-owned tables that are partitioned by time (MT-84).
pub(crate) const PARTITIONED_TABLES: &[&str] = &["job_output", "metric_rollups", "metric_samples"];

/// Every platform table (MT-10), and the migration tool's own.
pub(crate) const PLATFORM_TABLES: &[&str] = &[
    "_sqlx_migrations",
    "agent_rollouts",
    "ceremonies",
    "global_policies",
    "global_script_versions",
    "global_scripts",
    "global_update_decision_history",
    "global_update_decisions",
    "metric_rollup_hours",
    "operator_passkeys",
    "operator_passwords",
    "operator_setup_tokens",
    "operator_totp",
    "operators",
    "platform_audit_chain_head",
    "platform_audit_events",
    "platform_state",
    "sa_view_uses",
    "server_settings",
    "sessions",
];

/// The functions of the spec's section 7: the complete list of `SECURITY DEFINER` functions (MT-35).
pub(crate) const CROSS_TENANT_FUNCTIONS: &[&str] = &[
    "x_agent_rollout_connection_stop",
    "x_agent_rollout_places",
    "x_agent_rollout_tally",
    "x_backup_sweep_tenants",
    "x_device_tenant",
    "x_drop_signature_withdrawals",
    "x_due_alert_delivery",
    "x_due_alert_delivery_attempts",
    "x_due_job_expiry",
    "x_due_job_expiry_startup",
    "x_due_lost_terminals",
    "x_due_offline_sites",
    "x_due_recompile",
    "x_due_rule_occurrences",
    "x_due_rule_signatures",
    "x_due_schedules",
    "x_due_stale_monitors",
    "x_enrollment_token_tenant",
    "x_erase_trust_changes",
    "x_has_due_job_expiry",
    "x_insert_metric_samples",
    "x_operator_tenants",
    "x_presence_flush",
    "x_purge_expired_job_output",
    "x_purge_expired_patch_evidence",
    "x_purge_stale_auth_data",
    "x_roll_partitions",
    "x_rollup_metrics",
    "x_sa_active_tenant_scope",
    "x_sa_agent_rollout_connection_stop",
    "x_sa_agent_rollout_tally",
    "x_sa_agent_rollout_targets",
    "x_sa_alert_totals",
    "x_sa_alerts",
    "x_sa_defender_compliance_devices",
    "x_sa_defender_compliance_diffs",
    "x_sa_defender_compliance_summary",
    "x_sa_devices",
    "x_sa_fleet_devices",
    "x_sa_tenants",
    "x_sa_tenants_v2",
    "x_service_queue_metrics",
    "x_waiting_job_tenants",
];

/// A fixed time for fixtures: 2027-01-15T08:00:00Z.
pub(crate) const T0: u64 = 1_800_000_000_000;

/// The super_admin of the fixtures, and one operator for each fixture tenant.
pub(crate) const ADMIN: &str = "00000000-0000-4000-8000-0000000000a1";
pub(crate) const ADMIN_SESSION: &str = "00000000-0000-4000-8000-0000000000a2";
/// A rollout that ended long ago, for a version that no other fixture has.
pub(crate) const ROLLOUT: &str = "00000000-0000-4000-8000-0000000000a7";

/// The identifier of fixture row `row` of tenant `tenant` (1 to 9). Row 1 is the tenant itself.
pub(crate) fn fixture_id(tenant: u8, row: u8) -> String {
    format!("0000000{tenant}-0000-4000-8000-0000000000{row:02x}")
}

pub(crate) fn id(text: &str) -> Id {
    Id::parse(text).expect("a fixture identifier is a UUID")
}

/// A new identifier for a test's own rows: `n` must be unique within the test.
pub(crate) fn new_id(n: u32) -> Id {
    let mut bytes = [0xee; 16];
    for (to, from) in bytes.iter_mut().skip(12).zip(n.to_be_bytes()) {
        *to = from;
    }
    Id::from_bytes(bytes)
}

pub(crate) fn sqlstate(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(database) => database.code().map(|code| code.into_owned()).unwrap_or_default(),
        other => format!("not a database error: {other}"),
    }
}

/// Runs statements that need no parameter, as whoever `connection` is. Returns the rows affected.
pub(crate) async fn exec(connection: &mut PgConnection, sql: &str) -> Result<u64, sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(connection).await.map(|done| done.rows_affected())
}

pub(crate) async fn must(connection: &mut PgConnection, sql: &str) -> u64 {
    match exec(connection, sql).await {
        Ok(rows) => rows,
        Err(error) => panic!("a fixture statement failed: {error}\n{sql}"),
    }
}

pub(crate) async fn count(connection: &mut PgConnection, sql: &str) -> i64 {
    match sqlx::query(AssertSqlSafe(sql.to_owned())).fetch_one(connection).await {
        Ok(row) => row.try_get::<i64, _>(0).expect("a count"),
        Err(error) => panic!("a count failed: {error}\n{sql}"),
    }
}

pub(crate) async fn text(connection: &mut PgConnection, sql: &str) -> String {
    match sqlx::query(AssertSqlSafe(sql.to_owned())).fetch_one(connection).await {
        Ok(row) => row.try_get::<String, _>(0).expect("text"),
        Err(error) => panic!("a query failed: {error}\n{sql}"),
    }
}

pub(crate) async fn texts(connection: &mut PgConnection, sql: &str) -> Vec<String> {
    match sqlx::query(AssertSqlSafe(sql.to_owned())).fetch_all(connection).await {
        Ok(rows) => rows.iter().map(|row| row.try_get::<String, _>(0).expect("text")).collect(),
        Err(error) => panic!("a query failed: {error}\n{sql}"),
    }
}

/// Runs one statement inside a transaction whose tenant is `tenant` (or is not set), as the web role does, and
/// rolls it back. Returns the rows affected, or the error.
pub(crate) async fn in_tenant(
    connection: &mut PgConnection,
    tenant: Option<&str>,
    sql: &str,
) -> Result<u64, sqlx::Error> {
    let mut tx = connection.begin().await?;
    if let Some(tenant) = tenant {
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(tenant).execute(&mut *tx).await?;
    }
    let result = sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(&mut *tx).await;
    tx.rollback().await?;
    result.map(|done| done.rows_affected())
}

/// The same, for a statement that returns one count.
pub(crate) async fn count_in_tenant(connection: &mut PgConnection, tenant: Option<&str>, sql: &str) -> i64 {
    let mut tx = connection.begin().await.expect("a transaction");
    if let Some(tenant) = tenant {
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant)
            .execute(&mut *tx)
            .await
            .expect("the tenant is set");
    }
    let found = count(&mut tx, sql).await;
    tx.rollback().await.expect("a rollback");
    found
}

/// A plain connection as the web role: what a server that forgot its `TenantScope` would be.
pub(crate) async fn web(database: &TestDatabase) -> PgConnection {
    PgConnection::connect_with(&database.web_options()).await.expect("the web role connects")
}

/// The platform rows every fixture needs: a super_admin with a session, and a global script with one version.
pub(crate) async fn seed_platform(admin: &mut PgConnection) {
    must(
        admin,
        &format!(
            "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
                 VALUES ('{ADMIN}', 'admin@example.test', 'Admin', true, now());
             INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at)
                 VALUES ('{ADMIN_SESSION}', '{ADMIN}', decode(repeat('a2', 32), 'hex'), now(), now() + interval '1 day');
             INSERT INTO app.global_scripts (id, name, created_by, created_at)
                 VALUES ('00000000-0000-4000-8000-0000000000a3', 'uptime', '{ADMIN}', now());
             INSERT INTO app.global_script_versions
                     (id, script_id, version, interpreter, body, body_sha256, timeout_s, output_cap_bytes,
                      created_by, created_at)
                 VALUES ('00000000-0000-4000-8000-0000000000a4', '00000000-0000-4000-8000-0000000000a3', 1, 'sh',
                         'uptime', decode(repeat('a4', 32), 'hex'), 60, 1024, '{ADMIN}', now());
             INSERT INTO app.agent_rollouts
                     (id, version, programs, state, waiting_ms, reason, started_by, started_at, changed_at)
                 VALUES ('{ROLLOUT}', '{{0,0,1}}', '{{\"x\":{{}}}}', 'ended', 0, 'the first', '{ADMIN}',
                         'epoch'::timestamptz, 'epoch'::timestamptz);"
        ),
    )
    .await;
}

/// One row in every tenant-owned table, for fixture tenant `n`, written by the superuser. Every foreign key
/// between tenant-owned tables has a row here whose reference is not null, so `catalog::mt_73` can try each.
pub(crate) async fn seed_tenant(admin: &mut PgConnection, n: u8) {
    let t = |row: u8| fixture_id(n, row);
    let tenant = t(1);
    let operator = t(0x40);
    let sql = format!(
        "INSERT INTO app.operators (id, email, display_name, created_at)
             VALUES ('{operator}', 'tech{n}@example.test', 'Tech {n}', now());
         INSERT INTO app.tenants (id, name, created_at) VALUES ('{tenant}', 'tenant {n}', now());
         INSERT INTO app.tenant_settings (id, tenant_id, signed_script_mode, updated_at) VALUES ('{tenant}', '{tenant}', false, now());
         INSERT INTO app.audit_chain_heads (id, tenant_id) VALUES ('{tenant}', '{tenant}');
         INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ('{site}', '{tenant}', 'hq', now());
         INSERT INTO app.tags (id, tenant_id, name, priority, created_at)
             VALUES ('{tag}', '{tenant}', 'servers', 10, now());
         INSERT INTO app.operator_tenant_roles (id, tenant_id, operator_id, role, granted_by, granted_at)
             VALUES ('{role}', '{tenant}', '{operator}', 'technician', '{ADMIN}', now());
         INSERT INTO app.enrollment_tokens
                 (id, tenant_id, site_id, token_sha256, max_uses, created_by, created_at, expires_at)
             VALUES ('{token}', '{tenant}', '{site}', decode(repeat('{n}5', 32), 'hex'), 5, '{ADMIN}', now(),
                     now() + interval '1 day');
         INSERT INTO app.devices (id, tenant_id, site_id, enrollment_token_id, enrolled_at, hostname)
             VALUES ('{device}', '{tenant}', '{site}', '{token}', now(), 'pc-{n}');
         INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
             VALUES ('{key}', '{tenant}', '{device}', decode(repeat('{n}7', 32), 'hex'), now());
         INSERT INTO app.device_tags (id, tenant_id, device_id, tag_id)
             VALUES ('{device_tag}', '{tenant}', '{device}', '{tag}');
         INSERT INTO app.device_inventory_current
                 (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at, time_source,
                  received_at)
             VALUES ('{inv_current}', '{tenant}', '{device}', 'software', 1, decode(repeat('{n}b', 32), 'hex'),
                     '{{\"packages\":{{\"status\":\"ok\",\"value\":[]}},\"unloaded_profiles\":{{\"failed_count\":0,\"scanned_count\":0,\"status\":\"not_applicable\"}}}}',
                     now(), 'server_estimate', now());
         INSERT INTO app.device_inventory_history
                 (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at, time_source,
                  received_at)
             VALUES ('{inv_history}', '{tenant}', '{device}', 'software', 1, decode(repeat('{n}b', 32), 'hex'),
                     '{{\"packages\":{{\"status\":\"ok\",\"value\":[]}},\"unloaded_profiles\":{{\"failed_count\":0,\"scanned_count\":0,\"status\":\"not_applicable\"}}}}',
                     now(), 'server_estimate', now());
         INSERT INTO app.device_installed_software
                 (id, tenant_id, device_id, name, name_lower, version, version_lower, scope, arch, source)
             VALUES ('{inv_software}', '{tenant}', '{device}', 'OwnRMM Fixture App', 'ownrmm fixture app', '1.0.0',
                     '1.0.0', 'machine', 'x86_64', 'msi');
         INSERT INTO app.tenant_scripts (id, tenant_id, name, created_by, created_at)
             VALUES ('{script}', '{tenant}', 'restart spooler', '{ADMIN}', now());
         INSERT INTO app.tenant_script_versions
                 (id, tenant_id, script_id, version, interpreter, body, body_sha256, timeout_s,
                  output_cap_bytes, created_by, created_at)
             VALUES ('{version}', '{tenant}', '{script}', 1, 'powershell', 'Restart-Service Spooler',
                     decode(repeat('{n}a', 32), 'hex'), 60, 1024, '{ADMIN}', now());
         INSERT INTO app.jobs
                 (id, tenant_id, device_id, tenant_script_version_id, author_operator_id, interpreter, body,
                  body_sha256, timeout_s, output_cap_bytes, created_at, expires_at)
             VALUES ('{job}', '{tenant}', '{device}', '{version}', '{ADMIN}', 'powershell',
                     'Restart-Service Spooler', decode(repeat('{n}a', 32), 'hex'), 60, 1024, now(),
                     now() + interval '1 day');
         INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
             VALUES ('{output}', '{tenant}', '{job}', 0, 'stdout', '\\x6f6b', now());
         INSERT INTO app.policies (id, tenant_id, family, name, version, document, updated_by, updated_at)
             VALUES ('{policy}', '{tenant}', 'defender', 'base', 1, '{{}}', '{ADMIN}', now());
         INSERT INTO app.policy_assignments
                 (id, tenant_id, policy_id, family, level, site_id, assigned_by, assigned_at)
             VALUES ('{assign_site}', '{tenant}', '{policy}', 'defender', 'site', '{site}', '{ADMIN}', now());
         INSERT INTO app.policy_assignments
                 (id, tenant_id, policy_id, family, level, tag_id, assigned_by, assigned_at)
             VALUES ('{assign_tag}', '{tenant}', '{policy}', 'defender', 'tag', '{tag}', '{ADMIN}', now());
         INSERT INTO app.policy_assignments
                 (id, tenant_id, policy_id, family, level, device_id, assigned_by, assigned_at)
             VALUES ('{assign_device}', '{tenant}', '{policy}', 'defender', 'device', '{device}', '{ADMIN}', now());
         INSERT INTO app.compiled_policies
                 (id, tenant_id, device_id, version, sha256, document, global_policy_version,
                  builtin_policy_version, compiled_at)
             VALUES ('{compiled}', '{tenant}', '{device}', 1, decode(repeat('{n}c', 32), 'hex'), '\\x7b7d', 0, 1,
                     now());
         INSERT INTO app.device_policy_reports
                 (id, tenant_id, device_id, family, report_id, sequence, schema_version, policy_sha256, summary,
                  collected_at, time_source, received_at)
             VALUES ('{policy_report}', '{tenant}', '{device}', 'defender', '{policy_report_id}', 1, '1.0',
                     decode(repeat('{n}c', 32), 'hex'), '{{\"running_mode\":\"active\",\"signature_never_updated\":false}}',
                     now(), 'server_estimate', now());
         INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, reported_at)
             VALUES ('{compliance}', '{tenant}', '{device}', 'defender', 'realtime_protection', 'compliant', now());
         INSERT INTO app.patch_status (id, tenant_id, device_id, update_id, state, reported_at)
             VALUES ('{patch}', '{tenant}', '{device}', 'KB5000001', 'missing', now());
         INSERT INTO app.metric_samples
                 (id, tenant_id, device_id, sampled_at, cpu_per_mille, memory_used_bytes, memory_total_bytes,
                  disk_used_bytes, disk_total_bytes)
             VALUES ('{sample}', '{tenant}', '{device}', now(), 120, 4, 8, 50, 100);
         INSERT INTO app.metric_rollups
                 (id, tenant_id, device_id, hour, samples, cpu_per_mille_avg, cpu_per_mille_max,
                  memory_used_bytes_avg, memory_used_bytes_max, memory_total_bytes, disk_used_bytes_max,
                  disk_total_bytes)
             VALUES ('{rollup}', '{tenant}', '{device}', date_trunc('hour', now(), 'UTC'), 60, 100, 300, 4, 5, 8,
                     50, 100);
         INSERT INTO app.alerts
                 (id, tenant_id, site_id, device_id, kind, severity, dedup_key, title, opened_at, last_seen_at,
                  last_event_seq, last_event_id)
             VALUES ('{alert}', '{tenant}', '{site}', '{device}', 'disk.low', 'warning', 'disk.low:{device}',
                     'Disk is low', now(), now(), 1, '{alert_event}');
         INSERT INTO app.alert_events
                 (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
             VALUES ('{alert_event}', '{tenant}', '{alert}', 1, 'opened', 'open', 'warning', 'system', now());
         INSERT INTO app.monitor_states
                 (id, tenant_id, device_id, site_id, kind, dedup_key, phase, incident_epoch, alert_id,
                  last_resolved_alert_id, last_resolved_at, last_resolved_reason, updated_at)
             VALUES ('{monitor_state}', '{tenant}', '{device}', '{site}', 'disk.low', 'disk.low:{device}',
                     'open', 2, '{alert}', '{alert}', now() - interval '1 hour', 'recovered', now());
         INSERT INTO app.site_offline_members
                 (id, tenant_id, alert_id, site_id, device_id, offline_since, last_seen_at, drop_count)
             VALUES ('{offline_member}', '{tenant}', '{alert}', '{site}', '{device}', now(), now(), 1);
         INSERT INTO app.alert_routes (id, tenant_id, name, channel, updated_at)
             VALUES ('{route}', '{tenant}', 'ops', 'ntfy', now());
         INSERT INTO app.alert_deliveries
                 (id, tenant_id, alert_id, alert_event_id, alert_route_id, status, attempt_count, max_attempts,
                  next_attempt_at, created_at, updated_at)
             VALUES ('{alert_delivery}', '{tenant}', '{alert}', '{alert_event}', '{route}', 'pending', 0, 5,
                     now(), now(), now());
         INSERT INTO app.device_uninstall_requests
                 (id, tenant_id, device_id, requested_by, status, requested_at, dispatched_at, resolved_at)
             VALUES ('{uninstall_request}', '{tenant}', '{device}', '{ADMIN}', 'confirmed', now(), now(), now());
         INSERT INTO app.device_uninstall_history
                 (id, tenant_id, site_id, device_id, report_id, uninstall_request_id, source, mechanism,
                  actor_kind, operator_id, reported_at, time_source, confirmed_at)
             VALUES ('{uninstall_history}', '{tenant}', '{site}', '{device}', '{uninstall_report_id}',
                     '{uninstall_request}', 'remote_operator', 'service_command', 'operator', '{ADMIN}',
                     now(), 'server_estimate', now());
         INSERT INTO app.device_remote_access_observations
                 (id, tenant_id, device_id, report_id, sequence, processes_status, running_processes,
                  rustdesk_status, collected_at, time_source, received_at)
             VALUES ('{remote_access_obs}', '{tenant}', '{device}', '{remote_access_report_id}', 1,
                     'ok', ARRAY['svchost.exe'], 'not_installed', now(), 'server_estimate', now());
         INSERT INTO app.device_patch_reports
                 (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at, report)
             VALUES ('{patch_report}', '{tenant}', '{device}', '{patch_report_id}', 1, now(), 'server_estimate',
                     now(), '{{}}');
         INSERT INTO app.device_backup_reports
                 (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at, report)
             VALUES ('{backup_report}', '{tenant}', '{device}', '{backup_report_id}', 1, now(), 'server_estimate',
                     now(), jsonb_build_object('installations', '[]'::jsonb));
         INSERT INTO app.device_trust (id, tenant_id, device_id, state, change_serial, reported_at)
             VALUES ('{trust}', '{tenant}', '{device}', 'none', 0, now());
         INSERT INTO app.device_updates (id, tenant_id, device_id, state, version, reported_at)
             VALUES ('{update}', '{tenant}', '{device}', 'installed', '{{1,0,0}}', now());
         INSERT INTO app.agent_rollout_targets (id, tenant_id, rollout_id, device_id, ring, state, offers)
             VALUES ('{rollout_target}', '{tenant}', '{ROLLOUT}', '{device}', 'canary', 'waiting', 0);
         INSERT INTO app.device_trust_changes
                 (id, tenant_id, device_id, kind, serial, signed_at, expires_at, root_key, statement, stored_at, stored_by)
             VALUES ('{trust_change}', '{tenant}', '{device}', 'leave', 1, now(), now() + interval '1 day', sha256(''),
                     '{{}}', now(), '{ADMIN}');
         INSERT INTO app.terminals (id, tenant_id, device_id, operator_id, shell, epoch, opened_at, ended_at, end_reason)
             VALUES (gen_random_uuid(), '{tenant}', '{device}', '{ADMIN}', 'cmd', 1, now(), now(), 'exited');
         INSERT INTO app.signature_withdrawals
                 (id, tenant_id, device_id, statement_id, withdrawn_signed_at, ends_at, statement, key_id, signed_at,
                  stored_at, stored_by)
             VALUES ('{withdrawal}', '{tenant}', '{device}', '{job}', now(), now() + interval '1 day', '{{}}',
                     repeat('a', 16), now(), now(), '{ADMIN}');
         INSERT INTO app.signature_withdrawal_devices
                 (id, tenant_id, withdrawal_id, device_id, answered_at, reason)
             VALUES ('{withdrawal_device}', '{tenant}', '{withdrawal}', '{device}', now(), 'no_time');
         INSERT INTO app.device_patch_outcomes
                 (id, tenant_id, device_id, outcome_id, operation, update_id, revision, state, started_at,
                  started_source, changed_at, changed_source, licence_accepted, first_received_at, last_received_at)
             VALUES ('{patch_outcome}', '{tenant}', '{device}', '{patch_outcome_id}', 'install', '{patch_update}',
                     200, 'unknown', now(), 'server_estimate', now(), 'server_estimate', false, now(), now());
         INSERT INTO app.update_decisions
                 (id, tenant_id, level, site_id, tag_id, device_id, update_key, decision, locked, reason, version,
                  decided_by, decided_at)
             VALUES (gen_random_uuid(), '{tenant}', 'site', '{site}', NULL, NULL, 'kb:5000001', 'hold', false, 'fixture',
                     1, '{ADMIN}', now()),
                    (gen_random_uuid(), '{tenant}', 'tag', NULL, '{tag}', NULL, 'kb:5000001', 'hold', false, 'fixture', 1,
                     '{ADMIN}', now()),
                    (gen_random_uuid(), '{tenant}', 'device', NULL, NULL, '{device}', 'kb:5000001', 'hold', false,
                     'fixture', 1, '{ADMIN}', now());
         INSERT INTO app.update_decision_history
                 (id, tenant_id, level, update_key, decision, locked, reason, version, decided_by, decided_at, ended,
                  ended_by, ended_at, ended_reason)
             VALUES (gen_random_uuid(), '{tenant}', 'tenant', 'kb:5000001', 'hold', false, 'fixture', 1, '{ADMIN}', now(),
                     'withdrawn', '{ADMIN}', now(), 'fixture');
         INSERT INTO app.update_exceptions
                 (id, tenant_id, level, update_key, reason, recorded_by, recorded_at, closes_missing)
             VALUES ('{update_exception}', '{tenant}', 'tenant', 'kb:5000001', 'fixture', '{ADMIN}', now(), true);
         INSERT INTO app.device_patch_evidence
                 (id, tenant_id, device_id, update_id, revision, kb_numbers, title, classification, in_scope,
                  first_offered_at, last_offered_at, currently_offered, state, closed_at, closed_exception_id,
                  updated_at)
             VALUES ('{patch_evidence}', '{tenant}', '{device}', '{patch_update}', 200, ARRAY[5000001::bigint],
                     'Fixture security update', 'security_updates', true, now(), now(), false,
                     'closed_by_operator', now(), '{update_exception}', now());
         INSERT INTO app.rules
                 (id, tenant_id, name, tenant_script_version_id, trigger, weekdays, local_minute, time_zone, level,
                  site_id, cooldown_s, cutoff_runs, late_limit_s, job_life_s, enabled, created_by, created_at,
                  author_operator_id, updated_at)
             VALUES ('{rule_site}', '{tenant}', 'nightly', '{version}', 'schedule', 127, 120, 'UTC', 'site',
                     '{site}', 3600, 5, 3600, 86400, false, '{ADMIN}', now(), '{ADMIN}', now());
         INSERT INTO app.rules
                 (id, tenant_id, name, tenant_script_version_id, trigger, alert_kind, level, tag_id, cooldown_s,
                  cutoff_runs, late_limit_s, job_life_s, enabled, created_by, created_at, author_operator_id,
                  updated_at)
             VALUES ('{rule_tag}', '{tenant}', 'tagged', '{version}', 'alert', 'disk_space', 'tag', '{tag}', 3600,
                     5, 3600, 86400, false, '{ADMIN}', now(), '{ADMIN}', now());
         INSERT INTO app.rules
                 (id, tenant_id, name, tenant_script_version_id, trigger, alert_kind, level, device_id, cooldown_s,
                  cutoff_runs, late_limit_s, job_life_s, enabled, created_by, created_at, author_operator_id,
                  updated_at)
             VALUES ('{rule_device}', '{tenant}', 'one device', '{version}', 'alert', 'disk_space', 'device',
                     '{device}', 3600, 5, 3600, 86400, false, '{ADMIN}', now(), '{ADMIN}', now());
         INSERT INTO app.rule_statements (id, tenant_id, rule_id, device_id, hostname, statement)
             VALUES ('{statement}', '{tenant}', '{rule_device}', '{device}', 'LAB-PC', '{{}}');
         INSERT INTO app.rule_occurrences
                 (id, tenant_id, rule_id, rule_revision, trigger, device_id, alert_id, alert_event_id, created_at,
                  waiting_since, deadline_at, status, devices_considered, jobs_made, closed_at)
             VALUES ('{occurrence}', '{tenant}', '{rule_device}', 1, 'alert', '{device}', '{alert}',
                     '{alert_event}', now(), now(), now() + interval '1 hour', 'dispatched', 1, 1, now());
         UPDATE app.jobs SET rule_id = '{rule_device}', rule_occurrence_id = '{occurrence}'
             WHERE tenant_id = '{tenant}' AND id = '{job}';
         INSERT INTO app.audit_events
                 (id, tenant_id, seq, time_ms, actor_kind, action, detail, prev_hash, entry_hash)
             VALUES (encode(decode(repeat('{n}f', 16), 'hex'), 'hex')::uuid, '{tenant}', 1, 1, 'system', 'fixture',
                     '{{}}', decode(repeat('00', 32), 'hex'), decode(repeat('{n}f', 32), 'hex'));",
        site = t(2),
        tag = t(3),
        role = t(4),
        token = t(5),
        device = t(6),
        key = t(7),
        device_tag = t(8),
        script = t(9),
        version = t(0x0a),
        job = t(0x0b),
        output = t(0x0c),
        policy = t(0x0d),
        assign_site = t(0x0e),
        assign_tag = t(0x1e),
        assign_device = t(0x2e),
        compiled = t(0x0f),
        compliance = t(0x10),
        patch = t(0x11),
        sample = t(0x12),
        rollup = t(0x13),
        alert = t(0x14),
        route = t(0x15),
        inv_current = t(0x16),
        inv_history = t(0x17),
        inv_software = t(0x18),
        policy_report = t(0x19),
        policy_report_id = t(0x1a),
        alert_event = t(0x1c),
        monitor_state = t(0x1d),
        offline_member = t(0x1f),
        alert_delivery = t(0x20),
        uninstall_request = t(0x21),
        uninstall_history = t(0x22),
        uninstall_report_id = t(0x23),
        remote_access_obs = t(0x24),
        remote_access_report_id = t(0x25),
        rule_site = t(0x26),
        rule_tag = t(0x27),
        rule_device = t(0x28),
        occurrence = t(0x29),
        statement = t(0x31),
        patch_report = t(0x2a),
        patch_report_id = t(0x2b),
        patch_outcome = t(0x2c),
        patch_outcome_id = t(0x2d),
        patch_update = t(0x2f),
        trust = t(0x30),
        trust_change = t(0x32),
        update = t(0x35),
        rollout_target = t(0x36),
        backup_report = t(0x37),
        backup_report_id = t(0x38),
        withdrawal = t(0x33),
        withdrawal_device = t(0x34),
        update_exception = t(0x39),
        patch_evidence = t(0x3a),
    );
    must(admin, &sql).await;
}

/// A database with the platform rows and two fixture tenants, 1 and 2, and a superuser's connection to it.
pub(crate) async fn two_tenants() -> Option<(TestDatabase, PgConnection)> {
    let database = TestDatabase::create().await?;
    let mut admin = database.connect_as_superuser(true).await;
    seed_platform(&mut admin).await;
    seed_tenant(&mut admin, 1).await;
    seed_tenant(&mut admin, 2).await;
    Some((database, admin))
}

#[test]
fn only_a_database_named_for_tests_is_accepted() {
    use crate::testing::is_test_database_name;
    assert!(is_test_database_name("ownrmm_test"));
    assert!(is_test_database_name("test"));
    for refused in ["ownrmm", "postgres", "", "OwnRMM_test", "ownrmm-test", "1test", "test; drop database x"] {
        assert!(!is_test_database_name(refused), "{refused:?} must be refused");
    }
    // Long enough that the derived database and role names would pass PostgreSQL's 63 bytes.
    assert!(!is_test_database_name("a_test_database_with_a_long_name"));
}
