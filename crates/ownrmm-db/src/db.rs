//! The connection pool, which no other crate can reach (MT-25).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};

use crate::convert;
use crate::credentials::{Sealed, SealedPlace, SealingKeys};
use crate::error::{Error, ErrorKind};

/// How an awaited rollback returned (MT-95, "How an awaited rollback returns"). In each case the
/// transaction's work is over as far as its caller can know, and the rows it held are let go or about to be.
#[derive(Debug)]
pub enum RolledBack {
    /// The database answered the `ROLLBACK`, after it had answered whatever statement was in flight.
    Answered,
    /// The statement that was in flight when the transaction was abandoned failed, by the statement limit
    /// above all, and its error came back in the rollback's place. No `ROLLBACK` was sent yet: PostgreSQL
    /// let the transaction's rows go when the statement failed, and the pool sends the `ROLLBACK` as it
    /// takes the connection back.
    StatementFailed(Error),
    /// The connection failed before an answer came. PostgreSQL ends the transaction when it notices that
    /// its client has gone, and nothing here can say when.
    Unanswered(Error),
}

impl RolledBack {
    pub(crate) fn from_sqlx(result: Result<(), sqlx::Error>) -> Self {
        match result {
            Ok(()) => Self::Answered,
            Err(error) => {
                // A database's error about the connection itself, as when an administrator ends the
                // session, is no answer about the statement.
                let about_the_connection = match &error {
                    sqlx::Error::Database(database) => {
                        database.code().is_some_and(|code| code.starts_with("08") || code.starts_with("57P"))
                    }
                    _ => true,
                };
                if about_the_connection { Self::Unanswered(error.into()) } else { Self::StatementFailed(error.into()) }
            }
        }
    }
}

/// Instantaneous connection counts for [`Db`]'s pool (`MT-316`, `P6.3b`).
///
/// Read directly from the in-process pool without acquiring a database connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    /// Connections currently checked out (`size.saturating_sub(idle)`).
    pub active: usize,
    /// Open connections currently idle in the pool.
    pub idle: usize,
    /// Configured maximum connections for this pool.
    pub max: usize,
}

/// A pool of connections to the database, as the web role (MT-22).
///
/// It has no method that reads or writes a table: that goes through a [`crate::TenantScope`], a
/// [`crate::SuperAdminView`] or a function of [`crate::cross_tenant`]. [`Db::ping`] asks the database for a
/// constant and touches no table.
#[derive(Clone)]
pub struct Db {
    pub(crate) pool: PgPool,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The connection settings hold a password.
        f.debug_struct("Db").field("size", &self.pool.size()).finish_non_exhaustive()
    }
}

/// Validates that `url` parses as a PostgreSQL connection string without opening a connection or exposing
/// any part of `url` in the error (`P1.1`, `docs/security.md`).
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when `url` cannot be parsed as PostgreSQL connection settings.
pub fn validate_database_url(url: &str) -> Result<(), Error> {
    PgConnectOptions::from_str(url)
        .map(|_| ())
        .map_err(|_| Error::new(ErrorKind::Invalid, "the connection settings are not valid"))
}

impl Db {
    /// Opens a pool of at most `max_connections` connections, which must be between 1 and
    /// [`crate::MAX_POOL_CONNECTIONS`]. `url` is the web role's connection string; it is a secret and is never
    /// logged.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when the settings are not valid or the pool size is out of range, and
    /// [`ErrorKind::Unavailable`] when the database cannot be reached.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Invalid, "the connection settings are not valid"))?;
        Self::connect_with(options, max_connections).await
    }

    pub(crate) async fn connect_with(options: PgConnectOptions, max_connections: u32) -> Result<Self, Error> {
        let pool = Self::pool_options(max_connections)?.connect_with(options.application_name("ownrmm-server")).await?;
        Ok(Self { pool })
    }

    /// Makes a pool as [`Db::connect`] does, without opening a connection: the first is opened when one is
    /// first needed. The server starts this way, so that it comes up whether or not the database is up yet,
    /// and says which through [`Db::ping`]. It must be called inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] when the settings are not valid or the pool size is out of range.
    pub fn connect_lazy(url: &str, max_connections: u32) -> Result<Self, Error> {
        let options = PgConnectOptions::from_str(url)
            .map_err(|_| Error::new(ErrorKind::Invalid, "the connection settings are not valid"))?;
        let pool = Self::pool_options(max_connections)?.connect_lazy_with(options.application_name("ownrmm-server"));
        Ok(Self { pool })
    }

    fn pool_options(max_connections: u32) -> Result<PgPoolOptions, Error> {
        if !(1..=crate::MAX_POOL_CONNECTIONS).contains(&max_connections) {
            return Err(Error::new(ErrorKind::Invalid, "the pool size is out of range"));
        }
        Ok(PgPoolOptions::new().max_connections(max_connections).acquire_timeout(Duration::from_secs(10)))
    }

    /// Instantaneous pool connection counts without acquiring a connection (`MT-316`, `P6.3b`).
    #[must_use]
    pub fn pool_stats(&self) -> PoolStats {
        let size = usize::try_from(self.pool.size()).unwrap_or(0);
        let idle = self.pool.num_idle();
        let active = size.saturating_sub(idle);
        let max = usize::try_from(self.pool.options().get_max_connections()).unwrap_or(0);
        PoolStats { active, idle, max }
    }

    /// Asks the database one real question, `SELECT 1`, on a connection from the pool: what `GET /healthz`
    /// reports. It reads no table, so it says that the database answers the web role, not that the schema
    /// is current.
    ///
    /// A pool waits up to 10 seconds for a connection, so a caller that must answer sooner bounds this with
    /// its own timeout.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when no connection could be had, and whatever else the database reported.
    pub async fn ping(&self) -> Result<(), Error> {
        let one = sqlx::query_scalar!(r#"SELECT 1 AS "one!""#).fetch_one(&self.pool).await?;
        if one == 1 { Ok(()) } else { Err(Error::new(ErrorKind::Invalid, "the database did not answer 1 to SELECT 1")) }
    }

    /// Read-only candidate readiness check run by `ownrmm-server serve --candidate` (`TM-56`, `P1.9c`).
    ///
    /// Verifies as `<db>_web` without mutating any table or taking any lock:
    /// 1. PostgreSQL answers and every migration (`0001` through `0009`) has been applied (checked via
    ///    `app.platform_state` and `pg_catalog` since `app._sqlx_migrations` is revoked from `<db>_web`).
    /// 2. Up to 64 stored `app.operator_totp.seed_sealed` rows open cleanly with `sealing_keys` (plaintext
    ///    is discarded immediately; an empty table passes for clean installs).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Unavailable`] when PostgreSQL cannot be reached, or [`ErrorKind::Invalid`] when the
    /// schema is behind this build or `sealing_keys` cannot open stored sealed operator TOTP seeds.
    pub async fn check_candidate_readiness(&self, sealing_keys: &SealingKeys) -> Result<(), Error> {
        let schema_ok = sqlx::query_scalar!(
            r#"SELECT (
                EXISTS (
                    SELECT 1 FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'platform_state'
                )
                AND to_regclass('app.tenants') IS NOT NULL
                AND to_regprocedure('app.x_presence_flush(bigint,uuid[],uuid[],timestamptz[],boolean[])') IS NOT NULL
                AND to_regclass('app.operator_setup_tokens') IS NOT NULL
                AND to_regclass('app.ceremonies') IS NOT NULL
                AND to_regprocedure('app.x_sa_devices(uuid,boolean,uuid,integer)') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'job_output' AND c.relkind = 'p'
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'jobs' AND a.attname = 'restore_lost_at'
                      AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'devices'
                      AND 'fillfactor=45' = ANY(c.reloptions)
                )
                AND to_regclass('app.device_inventory_current') IS NOT NULL
                AND to_regclass('app.device_inventory_history') IS NOT NULL
                AND to_regclass('app.device_installed_software') IS NOT NULL
                AND to_regclass('app.device_policy_reports') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'tenants' AND a.attname = 'policy_revision'
                      AND NOT a.attisdropped
                )
                AND to_regclass('app.metric_rollup_hours') IS NOT NULL
                AND to_regprocedure('app.x_insert_metric_samples(uuid[],uuid[],uuid[],timestamptz[],integer[],bigint[],bigint[],bigint[],bigint[])') IS NOT NULL
                AND to_regprocedure('app.x_rollup_metrics(integer)') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_constraint x
                    JOIN pg_catalog.pg_class c ON c.oid = x.conrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'metric_samples'
                      AND x.conname = 'metric_samples_tenant_device_time_key'
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'compiled_policies'
                      AND a.attname = 'drift_interval_minutes' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'device_policy_reports'
                      AND a.attname = 'settings_total' AND NOT a.attisdropped
                )
                AND to_regprocedure('app.x_sa_defender_compliance_summary(uuid,timestamptz,uuid,uuid)') IS NOT NULL
                AND to_regprocedure('app.x_sa_defender_compliance_devices(uuid,timestamptz,uuid,uuid,text,text,text,text,uuid,integer)') IS NOT NULL
                AND to_regprocedure('app.x_sa_defender_compliance_diffs(uuid,uuid[],uuid[])') IS NOT NULL
                AND to_regclass('app.alert_events') IS NOT NULL
                AND to_regclass('app.monitor_states') IS NOT NULL
                AND to_regclass('app.site_offline_members') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'sites'
                      AND a.attname = 'site_offline_lease_until' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'alerts'
                      AND a.attname = 'delivery_watermark_seq' AND NOT a.attisdropped
                )
                AND to_regprocedure('app.x_due_offline_sites(integer)') IS NOT NULL
                AND to_regprocedure('app.x_due_stale_monitors(integer)') IS NOT NULL
                AND to_regprocedure('app.x_sa_alerts(uuid,uuid,uuid,uuid,text,text,text,text,timestamptz,uuid,integer)') IS NOT NULL
                AND to_regprocedure('app.x_sa_alert_totals(uuid,uuid,uuid,uuid,text,text)') IS NOT NULL
                AND to_regclass('app.alert_deliveries') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'alert_routes'
                      AND a.attname = 'last_delivery_status' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'alert_routes'
                      AND a.attname = 'permanent_failure_count' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'alerts'
                      AND a.attname = 'delivery_permanent_failures' AND NOT a.attisdropped
                )
                AND to_regprocedure('app.x_due_alert_delivery_attempts(integer)') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'devices'
                      AND a.attname = 'agent_removed_at' AND NOT a.attisdropped
                )
                AND to_regclass('app.device_uninstall_requests') IS NOT NULL
                AND to_regprocedure('app.x_due_lost_terminals(bigint,integer)') IS NOT NULL
                AND to_regclass('app.terminals_tree_left') IS NOT NULL
                AND to_regclass('app.device_uninstall_history') IS NOT NULL
                AND to_regprocedure('app.x_sa_fleet_devices(uuid,boolean,uuid,integer)') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'tenant_settings'
                      AND a.attname = 'remote_access_allowed_products' AND NOT a.attisdropped
                )
                AND to_regclass('app.rules') IS NOT NULL
                AND to_regclass('app.rule_occurrences') IS NOT NULL
                AND to_regprocedure('app.x_due_schedules(integer)') IS NOT NULL
                AND to_regprocedure('app.x_due_rule_occurrences(integer)') IS NOT NULL
                AND to_regprocedure('app.x_waiting_job_tenants(uuid)') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'jobs'
                      AND a.attname = 'rule_occurrence_id' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'tenant_settings'
                      AND a.attname = 'rustdesk_relay_public_key' AND NOT a.attisdropped
                )
                AND to_regclass('app.device_remote_access_observations') IS NOT NULL
                AND to_regclass('app.device_patch_reports') IS NOT NULL
                AND to_regclass('app.device_backup_reports') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_constraint x
                    JOIN pg_catalog.pg_class c ON c.oid = x.conrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'device_backup_reports'
                      AND x.conname = 'device_backup_reports_v2_no_free_text'
                )
                AND to_regclass('app.device_patch_outcomes') IS NOT NULL
                AND to_regclass('app.device_trust') IS NOT NULL
                AND to_regprocedure('app.erase_job_statement()') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'jobs'
                      AND a.attname = 'check_reason' AND NOT a.attisdropped
                )
                AND to_regclass('app.rule_statements') IS NOT NULL
                AND to_regclass('app.device_trust_changes') IS NOT NULL
                AND to_regclass('app.signature_withdrawals') IS NOT NULL
                AND to_regclass('app.device_updates') IS NOT NULL
                AND to_regclass('app.update_decisions') IS NOT NULL
                AND to_regclass('app.alert_events_cycle_boundary') IS NOT NULL
                AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                            WHERE attrelid = to_regclass('app.alert_routes') AND NOT attisdropped
                              AND attname = 'route_revision' AND attnotnull AND atttypid = 'bigint'::regtype)
                AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                            WHERE attrelid = to_regclass('app.alert_deliveries') AND NOT attisdropped
                              AND attname = 'group_route_revision' AND NOT attnotnull AND atttypid = 'bigint'::regtype)
                AND to_regclass('app.agent_rollout_targets') IS NOT NULL
                AND to_regprocedure('app.x_agent_rollout_places(bigint,bigint)') IS NOT NULL
                AND has_function_privilege(to_regprocedure('app.x_agent_rollout_connection_stop(uuid)'), 'EXECUTE') IS TRUE
                AND has_function_privilege(
                    to_regprocedure('app.x_sa_agent_rollout_connection_stop(uuid,uuid)'), 'EXECUTE'
                ) IS TRUE
                AND (SELECT count(*) FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass('app.agent_rollout_targets') AND NOT attisdropped
                       AND attname IN ('was_target', 'connection_rollback') AND attnotnull
                       AND atttypid = 'boolean'::regtype) = 2
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'jobs'
                      AND a.attname = 'restart_result' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute a
                    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'app' AND c.relname = 'device_remote_access_observations'
                      AND a.attname = 'rustdesk_service_state' AND NOT a.attisdropped
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.device_policy_reports') AND NOT attisdropped
                      AND attname = 'collected_offline' AND attnotnull AND atttypid = 'boolean'::regtype
                )
                AND (SELECT count(*) FROM pg_catalog.pg_attribute
                     WHERE attrelid = to_regclass('app.jobs') AND NOT attisdropped
                       AND attname IN ('agent_finalized_at', 'secret_retry_after')
                       AND NOT attnotnull
                       AND atttypid = 'timestamptz'::regtype) = 2
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.alert_events') AND NOT attisdropped
                      AND attname = 'notify_after' AND NOT attnotnull
                      AND atttypid = 'timestamptz'::regtype
                )
                AND has_function_privilege(to_regprocedure('app.x_due_job_expiry_startup(integer)'), 'EXECUTE') IS TRUE
                AND has_function_privilege(to_regprocedure('app.x_has_due_job_expiry()'), 'EXECUTE') IS TRUE
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.jobs') AND NOT attisdropped
                      AND attname = 'signed_key_id' AND NOT attnotnull
                      AND atttypid = 'text'::regtype
                )
                AND has_function_privilege(
                    to_regprocedure('app.x_sa_tenants_v2(uuid,text,uuid,integer)'), 'EXECUTE'
                ) IS TRUE
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'protection_exceptions' AND NOT attnotnull
                      AND atttypid = 'text'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.devices') AND NOT attisdropped
                      AND attname = 'policy_statement' AND NOT attnotnull
                      AND atttypid = 'text'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.device_uninstall_requests') AND NOT attisdropped
                      AND attname = 'statement' AND NOT attnotnull
                      AND atttypid = 'text'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.alerts') AND NOT attisdropped
                      AND attname = 'maintenance_silenced_until' AND NOT attnotnull
                      AND atttypid = 'timestamptz'::regtype
                )
                AND to_regclass('app.device_patch_evidence') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'patch_target_critical_days' AND NOT attnotnull
                      AND atttypid = 'integer'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.update_exceptions') AND NOT attisdropped
                      AND attname = 'closes_missing' AND attnotnull
                      AND atttypid = 'boolean'::regtype
                )
                AND has_function_privilege(
                    to_regprocedure('app.x_purge_expired_patch_evidence(integer)'), 'EXECUTE'
                ) IS TRUE
                AND has_function_privilege(
                    to_regprocedure('app.x_sa_active_tenant_scope(uuid,uuid,uuid,integer)'), 'EXECUTE'
                ) IS TRUE
                AND to_regclass('app.device_patch_outcomes_tenant_open') IS NOT NULL
                AND to_regclass('app.monitor_states_tenant_pending_reboot') IS NOT NULL
                AND to_regclass('app.device_inventory_current_tenant_patch_sections') IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'backup_monitor_mode' AND attnotnull
                      AND atttypid = 'text'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'backup_overdue_after_hours' AND attnotnull
                      AND atttypid = 'integer'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'backup_report_stale_after_hours' AND attnotnull
                      AND atttypid = 'integer'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'backup_transient_after_hours' AND attnotnull
                      AND atttypid = 'integer'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'backup_no_report_grace_hours' AND attnotnull
                      AND atttypid = 'integer'::regtype
                )
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_attribute
                    WHERE attrelid = to_regclass('app.tenant_settings') AND NOT attisdropped
                      AND attname = 'backup_settings_updated_at' AND NOT attnotnull
                      AND atttypid = 'timestamptz'::regtype
                )
                AND to_regclass('app.monitor_states_tenant_backup_status') IS NOT NULL
                AND has_function_privilege(
                    to_regprocedure('app.x_backup_sweep_tenants(uuid,integer)'), 'EXECUTE'
                ) IS TRUE
                AND to_regclass('app.operator_setup_tokens_expiry') IS NOT NULL
                AND has_function_privilege(
                    to_regprocedure('app.x_purge_stale_auth_data(integer)'), 'EXECUTE'
                ) IS TRUE
                AND to_regclass('app.jobs_queued_created') IS NOT NULL
                AND has_function_privilege(
                    to_regprocedure('app.x_service_queue_metrics()'), 'EXECUTE'
                ) IS TRUE
                AND EXISTS (
                    SELECT 1 FROM pg_catalog.pg_constraint
                    WHERE conrelid = to_regclass('app.device_uninstall_requests')
                      AND conname = 'device_uninstall_requests_status'
                      AND pg_get_constraintdef(oid) LIKE '%restore_quarantined%'
                )
            ) AS "ready!""#
        )
        .fetch_one(&self.pool)
        .await?;
        if !schema_ok {
            return Err(Error::new(ErrorKind::Invalid, "database schema is not at the expected migration level"));
        }

        let singleton = sqlx::query_scalar!(r#"SELECT count(*) AS "count!" FROM app.platform_state WHERE singleton"#)
            .fetch_one(&self.pool)
            .await?;
        if singleton != 1 {
            return Err(Error::new(ErrorKind::Invalid, "platform_state singleton row is missing"));
        }

        let totp_rows = sqlx::query!(
            "SELECT operator_id, seed_sealed, seed_key_version
             FROM app.operator_totp
             ORDER BY operator_id
             LIMIT 64"
        )
        .fetch_all(&self.pool)
        .await?;
        for row in totp_rows {
            let Ok(key_version) = u32::try_from(row.seed_key_version) else {
                return Err(Error::new(ErrorKind::Invalid, "stored sealing key version is invalid"));
            };
            let id = convert::id(row.operator_id);
            let sealed = Sealed { key_version, bytes: row.seed_sealed };
            if sealing_keys.open(SealedPlace::OperatorTotpSeed, &id, &sealed).is_err() {
                return Err(Error::new(ErrorKind::Invalid, "sealing keys cannot open stored operator_totp data"));
            }
        }
        Ok(())
    }

    /// Closes every connection. A pool that is dropped closes them too; this waits for it.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
