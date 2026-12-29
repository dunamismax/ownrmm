//! A throwaway PostgreSQL database for each test, provisioned and migrated the way the owner's host does it.
//!
//! Compiled for this crate's own tests and, behind the `test-support` feature, for the tests of the server and
//! the operator tool. It is never part of a release build.
//!
//! `OWNRMM_TEST_DATABASE_URL` names a database whose name contains `test`, on a PostgreSQL 18 server, as a role
//! that may create databases and roles. That database itself is never written to: each test gets a database
//! of its own beside it, named `<base>_t<time><random>`, with the three roles of MT-18 derived from that name,
//! schema `app` and the owner's default privileges (`provision/`), and every migration applied by the migration
//! role. A test's tables therefore live in schema `app`, as production's do, and no two tests share a row.
//!
//! A test that finishes drops its database and roles ([`TestDatabase::destroy`]). One that panics leaves them
//! behind, and the next run removes any that are more than an hour old.

use std::future::Future;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, Connection};
use tokio::sync::{OnceCell, Semaphore, SemaphorePermit};

use crate::db::Db;
use crate::platform::PlatformTx;
use crate::scope::TenantTx;

/// The variable that names the database tests may work beside.
pub const URL_VARIABLE: &str = "OWNRMM_TEST_DATABASE_URL";

/// Set to anything, this makes a missing [`URL_VARIABLE`] a failure and not a skip. CI's Linux job sets it, so
/// the database tests can never pass there by not running.
pub const REQUIRED_VARIABLE: &str = "OWNRMM_TEST_DATABASE_REQUIRED";

const CLUSTER_SQL: &str = include_str!("../provision/cluster.sql");
const DATABASE_SQL: &str = include_str!("../provision/database.sql");

/// At most this many test databases exist at once in one test process: each holds a few connections, and a
/// development machine's PostgreSQL allows about a hundred.
static GATE: Semaphore = Semaphore::const_new(4);
static SWEPT: OnceCell<()> = OnceCell::const_new();
static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Whether tests may use a database of this name: only one that says `test` in its name, so that a mistyped
/// variable can never point the tests at real data.
#[must_use]
pub fn is_test_database_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.contains("test")
        && name.len() <= 24
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Runs a test's future to its end on a runtime with several threads, so that concurrent tasks really compete.
///
/// # Panics
///
/// If no runtime can be started.
pub fn run<F: Future>(future: F) -> F::Output {
    match tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() {
        Ok(runtime) => runtime.block_on(future),
        Err(error) => panic!("no runtime for a database test: {error}"),
    }
}

/// One throwaway database, provisioned and migrated.
pub struct TestDatabase {
    name: String,
    password: String,
    /// The superuser's settings, pointed at the base database: used to create and drop.
    base: PgConnectOptions,
    _permit: SemaphorePermit<'static>,
}

impl std::fmt::Debug for TestDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestDatabase").field("name", &self.name).finish_non_exhaustive()
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// Sixty-four bits that differ between runs and between threads, with no random-number crate: the standard
/// library seeds each `RandomState` from the operating system.
fn random_bits() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    hasher.finish()
}

fn statements(file: &str, name: &str, password: &str) -> Vec<String> {
    let rendered =
        file.replace("{db}", name).replace("{web_password}", password).replace("{migration_password}", password);
    let without_comments: String =
        rendered.lines().filter(|line| !line.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
    without_comments.split(';').map(str::trim).filter(|part| !part.is_empty()).map(str::to_owned).collect()
}

async fn execute_each(connection: &mut PgConnection, statements: Vec<String>) {
    for statement in statements {
        if let Err(error) = sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut *connection).await {
            // Never the statement: two of them carry a password.
            panic!("provisioning a test database failed: {}", crate::Error::from(error));
        }
    }
}

async fn drop_database(connection: &mut PgConnection, name: &str) {
    let mut drops = vec![format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")];
    for role in ["web", "migration", "bypass", "owner"] {
        drops.push(format!("DROP ROLE IF EXISTS {name}_{role}"));
    }
    for statement in drops {
        // Best effort: another process may be dropping the same leftover.
        let _ = sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut *connection).await;
    }
}

/// Removes what earlier runs left behind when a test panicked: databases of this harness's naming that are more
/// than an hour old.
async fn sweep(base: &PgConnectOptions, base_name: &str) {
    let Ok(mut connection) = PgConnection::connect_with(base).await else {
        return;
    };
    let names: Vec<String> =
        sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE datname LIKE $1 || '\\_t%'")
            .bind(base_name)
            .fetch_all(&mut connection)
            .await
            .unwrap_or_default();
    let now = unix_seconds();
    for name in names {
        let Some(suffix) = name.strip_prefix(base_name).and_then(|rest| rest.strip_prefix("_t")) else {
            continue;
        };
        let made = suffix.get(..8).and_then(|hex| u64::from_str_radix(hex, 16).ok());
        if suffix.len() == 16 && made.is_some_and(|made| made + 3600 < now) {
            drop_database(&mut connection, &name).await;
        }
    }
    let _ = connection.close().await;
}

/// Alert row fields read by [`TestDatabase::alert_states_of_kind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertStateRow {
    pub id: ownrmm_proto::encoding::Id,
    pub state: String,
    pub severity: String,
    pub occurrences: i32,
    pub detail_json: String,
    pub has_notify_due: bool,
    pub has_lease: bool,
}

/// A lock that a test holds: see [`TestDatabase::hold_audit_entries`] and [`TestDatabase::hold_device`].
#[derive(Debug)]
pub struct HeldLock(PgConnection);

impl HeldLock {
    /// Gives the lock back.
    pub async fn give_back(self) {
        let _ = self.0.close().await;
    }

    /// Runs a statement in the transaction that holds the lock, and commits it.
    ///
    /// # Panics
    ///
    /// If either fails.
    pub async fn commit_with(mut self, statement: &str) {
        for sql in [statement, "COMMIT"] {
            if let Err(error) = sqlx::query(AssertSqlSafe(sql.to_owned())).execute(&mut self.0).await {
                panic!("a held transaction failed: {}", crate::Error::from(error));
            }
        }
        self.give_back().await;
    }
}

impl TestDatabase {
    /// Makes a database for one test. `None` means the test must return at once without asserting anything:
    /// [`URL_VARIABLE`] is not set, and a line on standard error says so.
    ///
    /// # Panics
    ///
    /// If the variable is not set and [`REQUIRED_VARIABLE`] is; if it names a database whose name does not
    /// contain `test`; or if the database cannot be provisioned or migrated.
    pub async fn create() -> Option<Self> {
        let database = Self::create_unmigrated().await?;
        if let Err(error) = crate::migrate::migrate_with(database.migration_options()).await {
            panic!("migrating a test database failed: {error}");
        }
        Some(database)
    }

    /// Makes a database for one test as [`TestDatabase::create`] does, provisioned and with no migration
    /// applied: for a test of the command that applies them.
    ///
    /// # Panics
    ///
    /// As [`TestDatabase::create`] does.
    pub async fn create_unmigrated() -> Option<Self> {
        let Ok(url) = std::env::var(URL_VARIABLE) else {
            assert!(
                std::env::var_os(REQUIRED_VARIABLE).is_none(),
                "{URL_VARIABLE} is not set, and {REQUIRED_VARIABLE} says the database tests must run"
            );
            eprintln!("SKIPPED: {URL_VARIABLE} is not set, so this database test did not run");
            return None;
        };
        let Ok(base) = PgConnectOptions::from_str(&url) else {
            panic!("{URL_VARIABLE} is not a PostgreSQL connection string");
        };
        let base_name = base.get_database().unwrap_or_default().to_owned();
        assert!(
            is_test_database_name(&base_name),
            "{URL_VARIABLE} must name a database whose name contains 'test' (lower-case letters, digits and \
             underscores, at most 24 characters); refusing any other"
        );
        let permit = match GATE.acquire().await {
            Ok(permit) => permit,
            Err(error) => panic!("the test gate is closed: {error}"),
        };
        SWEPT.get_or_init(|| sweep(&base, &base_name)).await;

        let bits = random_bits();
        let name = format!("{base_name}_t{:08x}{:08x}", unix_seconds() & 0xffff_ffff, bits & 0xffff_ffff);
        let password = format!("{:016x}{:016x}", random_bits(), bits);
        let database = Self { name, password, base, _permit: permit };

        let mut connection = database.connect_as_superuser(false).await;
        execute_each(&mut connection, statements(CLUSTER_SQL, &database.name, &database.password)).await;
        let _ = connection.close().await;
        let mut connection = database.connect_as_superuser(true).await;
        execute_each(&mut connection, statements(DATABASE_SQL, &database.name, &database.password)).await;
        let _ = connection.close().await;
        Some(database)
    }

    /// The database's name. The three roles are this name with `_owner`, `_web` and `_migration` (MT-18).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    fn url(&self, role: &str) -> String {
        let host = self.base.get_host();
        let port = self.base.get_port();
        let (name, password) = (&self.name, &self.password);
        if host.starts_with('/') {
            format!("postgres://{name}_{role}:{password}@localhost:{port}/{name}?host={host}")
        } else {
            format!("postgres://{name}_{role}:{password}@{host}:{port}/{name}")
        }
    }

    /// The web role's connection string: what `ownrmm-server serve` is given.
    #[must_use]
    pub fn web_url(&self) -> String {
        self.url("web")
    }

    /// The migration role's connection string: what `ownrmm-server migrate` and the maintenance commands of
    /// `ownrmm-cli` are given.
    #[must_use]
    pub fn migration_url(&self) -> String {
        self.url("migration")
    }

    /// A pool as the web role.
    ///
    /// # Panics
    ///
    /// If the database cannot be reached.
    pub async fn connect(&self, max_connections: u32) -> Db {
        match Db::connect_with(self.web_options(), max_connections).await {
            Ok(db) => db,
            Err(error) => panic!("connecting to a test database as the web role failed: {error}"),
        }
    }

    /// Drops the database and its roles. Call it as a test's last step.
    pub async fn destroy(self) {
        let mut connection = self.connect_as_superuser(false).await;
        drop_database(&mut connection, &self.name).await;
        let _ = connection.close().await;
    }

    pub(crate) fn web_options(&self) -> PgConnectOptions {
        self.base.clone().database(&self.name).username(&format!("{}_web", self.name)).password(&self.password)
    }

    pub(crate) fn migration_options(&self) -> PgConnectOptions {
        self.base.clone().database(&self.name).username(&format!("{}_migration", self.name)).password(&self.password)
    }

    /// A connection as the role [`URL_VARIABLE`] names, which bypasses every privilege and policy: for a test
    /// to arrange what the server's role cannot, and to look at what it did.
    pub(crate) async fn connect_as_superuser(&self, to_test_database: bool) -> PgConnection {
        let options = if to_test_database { self.base.clone().database(&self.name) } else { self.base.clone() };
        match PgConnection::connect_with(&options).await {
            Ok(connection) => connection,
            Err(error) => {
                panic!("connecting to PostgreSQL as the test's superuser failed: {}", crate::Error::from(error))
            }
        }
    }

    /// Archives a tenant as the archive of MT-97 will (`P1.3f`), for a test of what a request does when the
    /// tenant it works in is archived under it. It is one `UPDATE` of the tenant's row, so it waits for
    /// whoever holds that row, as the real one will.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn archive_tenant(&self, tenant: &ownrmm_proto::encoding::Id, now_ms: u64) {
        let statement = format!(
            "UPDATE app.tenants SET archived_at = 'epoch'::timestamptz + {now_ms} * interval '1 millisecond' \
             WHERE id = '{}' AND archived_at IS NULL",
            tenant.as_str()
        );
        self.change_one_row(statement).await;
    }

    /// Gives a tenant a disabled rule that targets one of its tags, for a test of what deletes that tag
    /// (MT-146): the routes of rules are `P2.7`'s.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn rule_on_tag(&self, tag: &ownrmm_proto::encoding::Id) {
        let statement = format!(
            "WITH target AS (
                 SELECT g.tenant_id, g.id AS tag_id, (SELECT o.id FROM app.operators AS o LIMIT 1) AS author,
                        gen_random_uuid() AS script_id, gen_random_uuid() AS version_id
                 FROM app.tags AS g WHERE g.id = '{}'
             ),
             script AS (
                 INSERT INTO app.tenant_scripts (id, tenant_id, name, created_by, created_at)
                 SELECT script_id, tenant_id, 'rule on a tag', author, now() FROM target
             ),
             version AS (
                 INSERT INTO app.tenant_script_versions
                     (id, tenant_id, script_id, version, interpreter, body, body_sha256, timeout_s,
                      output_cap_bytes, created_by, created_at)
                 SELECT version_id, tenant_id, script_id, 1, 'sh', 'true', sha256('true'), 60, 0, author, now()
                 FROM target
             )
             INSERT INTO app.rules
                 (id, tenant_id, name, tenant_script_version_id, trigger, alert_kind, level, tag_id, cooldown_s,
                  cutoff_runs, late_limit_s, job_life_s, enabled, created_by, created_at, author_operator_id,
                  updated_at)
             SELECT gen_random_uuid(), tenant_id, 'rule on a tag', version_id, 'alert', 'disk_space', 'tag', tag_id,
                    3600, 5, 3600, 3600, false, author, now(), author, now()
             FROM target",
            tag.as_str()
        );
        self.change_one_row(statement).await;
    }

    /// Marks the rules that target a tag as deleted, which lets go of the tag (MT-146).
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn delete_rule_on_tag(&self, tag: &ownrmm_proto::encoding::Id) {
        let statement =
            format!("UPDATE app.rules SET deleted_at = now(), tag_id = NULL WHERE tag_id = '{}'", tag.as_str());
        self.change_one_row(statement).await;
    }

    /// Makes the last statement of a `patch.report`'s transaction fail with `code`, a SQLSTATE, or work again
    /// (`MT-158`, item 6). The outcomes are already written when it fails.
    ///
    /// # Panics
    ///
    /// If the statement fails.
    pub async fn refuse_patch_reports(&self, code: Option<&str>) {
        self.refuse_writes("device_patch_reports", code).await;
    }

    /// Makes every insert into a table of schema `app`, and every change of its rows, fail with `code`, a SQLSTATE, or work
    /// again.
    ///
    /// # Panics
    ///
    /// If the statement fails.
    pub async fn refuse_writes(&self, table: &str, code: Option<&str>) {
        let mut admin = self.connect_as_superuser(true).await;
        let sql = match code {
            Some(code) => format!(
                "CREATE OR REPLACE FUNCTION app.test_refuse() RETURNS trigger LANGUAGE plpgsql AS
                     $$ BEGIN RAISE EXCEPTION 'refused by a test' USING ERRCODE = '{code}'; END $$;
                 CREATE OR REPLACE TRIGGER test_refuse BEFORE INSERT OR UPDATE ON app.{table}
                     FOR EACH ROW EXECUTE FUNCTION app.test_refuse();"
            ),
            None => format!("DROP TRIGGER IF EXISTS test_refuse ON app.{table};"),
        };
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&mut admin)
            .await
            .unwrap_or_else(|error| panic!("the trigger is not set: {error}"));
        let _ = admin.close().await;
    }

    /// Leaves a script version's parameters as nothing the server ever stored, so that whoever reads them
    /// fails each time: a run that cannot work (MT-148, item 6).
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn break_script_parameters(&self, version: &ownrmm_proto::encoding::Id) {
        let statement =
            format!("UPDATE app.tenant_script_versions SET parameters = '[1]' WHERE id = '{}'", version.as_str());
        self.change_one_row(statement).await;
    }

    /// Approves a tenant's script version for technicians without the route, and so without an audit entry.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn approve_script_version(
        &self,
        version: &ownrmm_proto::encoding::Id,
        operator: &ownrmm_proto::encoding::Id,
    ) {
        let statement = format!(
            "UPDATE app.tenant_script_versions
                 SET approved_for_technicians = true, approved_by = '{}', approved_at = now() WHERE id = '{}'",
            operator.as_str(),
            version.as_str()
        );
        self.change_one_row(statement).await;
    }

    /// Makes a disabled rule for enrollments of the whole tenant without the route, and so without an audit
    /// entry.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn insert_disabled_rule(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        rule: &ownrmm_proto::encoding::Id,
        version: &ownrmm_proto::encoding::Id,
        operator: &ownrmm_proto::encoding::Id,
    ) {
        let statement = format!(
            "INSERT INTO app.rules
                 (id, tenant_id, name, tenant_script_version_id, trigger, level, cooldown_s, cutoff_runs, late_limit_s,
                  job_life_s, enabled, created_by, created_at, author_operator_id, updated_at)
             VALUES ('{rule}', '{tenant}', 'fixture', '{version}', 'enrollment', 'tenant', 3600, 5, 86400, 3600, false,
                     '{operator}', now(), '{operator}', now())",
            rule = rule.as_str(),
            tenant = tenant.as_str(),
            version = version.as_str(),
            operator = operator.as_str(),
        );
        self.change_one_row(statement).await;
    }

    /// Moves a daily schedule's next slot back by a day, as if it had been saved the day before: the worker
    /// finds the slot of the last 24 hours due.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn make_schedule_due(&self, rule: &ownrmm_proto::encoding::Id) {
        let statement = format!(
            "UPDATE app.rules SET next_due_at = next_due_at - interval '1 day' WHERE id = '{}' AND trigger = 'schedule'",
            rule.as_str()
        );
        self.change_one_row(statement).await;
    }

    /// When the one alert delivery that waits for another try is due, in Unix
    /// milliseconds. Deliveries are due by the database's clock, so a test compares with that one and never sleeps.
    ///
    /// # Panics
    ///
    /// If the query fails, or not exactly one delivery waits.
    pub async fn alert_retry_due_ms(&self) -> i64 {
        self.read_ms(
            "SELECT (extract(epoch FROM next_attempt_at) * 1000)::bigint FROM app.alert_deliveries
             WHERE status = 'retrying'",
        )
        .await
    }

    /// The database's own time, in Unix milliseconds.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn clock_ms(&self) -> i64 {
        self.read_ms("SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint").await
    }

    async fn read_ms(&self, query: &'static str) -> i64 {
        let mut connection = self.connect_as_superuser(true).await;
        let found = sqlx::query_scalar::<_, i64>(query).fetch_all(&mut connection).await;
        let _ = connection.close().await;
        match found.as_deref() {
            Ok([ms]) => *ms,
            Ok(rows) => panic!("one row was expected, and there are {}", rows.len()),
            Err(_) => panic!("reading a time from a test's database failed"),
        }
    }

    /// Makes the one alert delivery that waits for another try due now, however long it had to wait.
    ///
    /// # Panics
    ///
    /// If the statement fails, or not exactly one delivery waits.
    pub async fn make_alert_retry_due(&self) {
        let statement = "UPDATE app.alert_deliveries SET next_attempt_at = now() - interval '1 second'
                         WHERE status = 'retrying'";
        self.change_one_row(statement.to_owned()).await;
    }

    /// Makes a device one of another system, as its next `hello` would.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn set_device_os(&self, device: &ownrmm_proto::encoding::Id, os_family: &str) {
        assert!(matches!(os_family, "windows" | "linux" | "macos"), "{os_family}");
        self.change_one_row(format!("UPDATE app.devices SET os_family = '{os_family}' WHERE id = '{device}'")).await;
    }

    /// Lets the one trust change that is stored end now, by the database's own clock.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn end_trust_change(&self) {
        let ends = "UPDATE app.device_trust_changes SET signed_at = 'epoch', expires_at = now()";
        self.change_one_row(ends.to_owned()).await;
    }

    /// Whether any trust change still has its statement.
    ///
    /// # Panics
    ///
    /// If the statement fails.
    pub async fn has_trust_statement(&self) -> bool {
        let mut admin = self.connect_as_superuser(true).await;
        let found =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app.device_trust_changes WHERE statement IS NOT NULL)");
        match found.fetch_one(&mut admin).await {
            Ok(found) => found,
            Err(error) => panic!("{error}"),
        }
    }

    /// Gives a device another name, as its next `hello` would.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn set_device_name(&self, device: &ownrmm_proto::encoding::Id, name: &str) {
        assert!(name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'), "{name}");
        self.change_one_row(format!("UPDATE app.devices SET hostname = '{name}' WHERE id = '{device}'")).await;
    }

    /// Changes a rule under its signature, as nothing in the program does. `set` is SQL of the test's own.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn change_signed_rule(&self, rule: &ownrmm_proto::encoding::Id, set: &str) {
        self.change_one_row(format!("UPDATE app.rules SET {set} WHERE id = '{rule}'")).await;
    }

    /// Changes the text of a version, as nothing in the program does (MT-70).
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn append_to_script(&self, version: &ownrmm_proto::encoding::Id, more: &str) {
        assert!(!more.contains('\''), "{more}");
        self.change_one_row(format!(
            "UPDATE app.tenant_script_versions
             SET body = body || '{more}', body_sha256 = sha256(convert_to(body || '{more}', 'UTF8'))
             WHERE id = '{version}'"
        ))
        .await;
    }

    /// Gives one rule the statement of another, each signed for every device.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn swap_rule_statement(&self, to: &ownrmm_proto::encoding::Id, from: &ownrmm_proto::encoding::Id) {
        self.change_one_row(format!(
            "UPDATE app.rule_statements SET statement = (SELECT statement FROM app.rule_statements WHERE rule_id = '{from}')
             WHERE rule_id = '{to}'"
        ))
        .await;
    }

    /// Gives a device another key, as an enrollment under the same identifier never does.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn set_device_key(&self, device: &ownrmm_proto::encoding::Id, key: &[u8; 32]) {
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        self.change_one_row(format!(
            "UPDATE app.device_keys SET public_key = decode('{hex}', 'hex') WHERE device_id = '{device}'"
        ))
        .await;
    }

    /// Puts a tenant in signed-script mode, which nothing in the program does before `P4.6` (MT-156).
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn sign_scripts_only(&self, tenant: &ownrmm_proto::encoding::Id) {
        let statement =
            format!("UPDATE app.tenant_settings SET signed_script_mode = true WHERE tenant_id = '{}'", tenant.as_str());
        self.change_one_row(statement).await;
    }

    /// Takes `super_admin` from an operator and leaves their sessions as they are: one `UPDATE` of the
    /// operator's row, which waits for whoever holds it. The route of OA-22 never leaves an operator so:
    /// it ends their sessions in the same transaction, and a request of theirs that is in flight is then
    /// answered `401`. This is how a test reaches the other answer, `403`, for a role that was taken from
    /// under a session that is still live.
    ///
    /// # Panics
    ///
    /// If the statement fails or changes no row.
    pub async fn demote_super_admin(&self, operator: &ownrmm_proto::encoding::Id) {
        let statement = format!(
            "UPDATE app.operators SET is_super_admin = false WHERE id = '{}' AND is_super_admin",
            operator.as_str()
        );
        self.change_one_row(statement).await;
    }

    /// Gives the web role in this database a statement limit of `ms` milliseconds, the way the host sets
    /// its 30 seconds (MT-23): on the role, in the database. A connection has the limit it was opened
    /// with, so a test calls this before its server and its own pools have opened any.
    ///
    /// # Panics
    ///
    /// If the statement fails.
    pub async fn limit_web_statements(&self, ms: u64) {
        let name = &self.name;
        let statement = format!("ALTER ROLE {name}_web IN DATABASE {name} SET statement_timeout = '{ms}ms'");
        let mut connection = self.connect_as_superuser(false).await;
        if let Err(error) = sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut connection).await {
            panic!("setting a test's statement limit failed: {}", crate::Error::from(error));
        }
        let _ = connection.close().await;
    }

    /// Fills a tenant's withdrawals (`MT-176`) with as many rules as are missing to `count`.
    ///
    /// # Panics
    ///
    /// If the insert fails.
    pub async fn fill_signature_withdrawals(&self, tenant: &ownrmm_proto::encoding::Id, count: u32) {
        let mut connection = self.connect_as_superuser(true).await;
        let statement = format!(
            "INSERT INTO app.signature_withdrawals
                 (id, tenant_id, rule_id, withdrawn_signed_at, ends_at, statement, key_id, signed_at, stored_at, stored_by)
             SELECT gen_random_uuid(), '{tenant}', gen_random_uuid(), now(), now() + interval '1 day', '{{}}', repeat('0', 16),
                    now(), now() - n * interval '1 second', (SELECT id FROM app.operators LIMIT 1)
             FROM generate_series(1, {count} - (SELECT count(*) FROM app.signature_withdrawals WHERE tenant_id = '{tenant}')) AS n",
        );
        if let Err(error) = sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut connection).await {
            panic!("filling the withdrawals failed: {}", crate::Error::from(error));
        }
        let _ = connection.close().await;
    }

    /// Adds `count` active devices to a site, in the three rings by turns, whose agents take `schemas` (a JSON object).
    ///
    /// # Panics
    ///
    /// If the insert fails.
    pub async fn fill_devices(&self, site: &ownrmm_proto::encoding::Id, count: u32, schemas: &str) {
        let mut connection = self.connect_as_superuser(true).await;
        let statement = format!(
            "INSERT INTO app.devices (id, tenant_id, site_id, ring, enrolled_at, policy_schemas)
             SELECT gen_random_uuid(), s.tenant_id, s.id, (ARRAY['canary', 'standard', 'critical'])[1 + n % 3], now(),
                    '{schemas}'::jsonb
             FROM app.sites AS s, generate_series(1, {count}) AS n
             WHERE s.id = '{site}'",
        );
        match sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut connection).await {
            Ok(done) => assert_eq!(done.rows_affected(), u64::from(count), "the site is there"),
            Err(error) => panic!("adding devices failed: {}", crate::Error::from(error)),
        }
        let _ = connection.close().await;
    }

    /// Gives every device of a site the same patch report (a JSON object without `outcomes`), received now.
    ///
    /// # Panics
    ///
    /// If the insert fails.
    pub async fn fill_patch_reports(&self, site: &ownrmm_proto::encoding::Id, report: &str) {
        let mut connection = self.connect_as_superuser(true).await;
        let inserted = sqlx::query(
            "INSERT INTO app.device_patch_reports
                 (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at,
                  snapshot_received_at, report)
             SELECT gen_random_uuid(), tenant_id, id, gen_random_uuid(), 1, now(), 'server_estimate', now(), now(),
                    $2::text::jsonb
             FROM app.devices WHERE site_id = $1::uuid",
        )
        .bind(site.as_str())
        .bind(report)
        .execute(&mut connection)
        .await;
        if let Err(error) = inserted {
            panic!("adding reports failed: {}", crate::Error::from(error));
        }
        let _ = connection.close().await;
    }

    /// Lets the sweep try a device again now, and not only after the five minutes that follow a try (`MT-122`).
    ///
    /// # Panics
    ///
    /// If there is no such device.
    pub async fn make_policy_retry_due(&self, device: &ownrmm_proto::encoding::Id) {
        self.change_one_row(format!("UPDATE app.devices SET policy_lease_until = NULL WHERE id = '{device}'")).await;
    }

    /// Replaces the stored document of a policy, a tenant's or a global one, with a text that no route would store.
    ///
    /// # Panics
    ///
    /// If there is no such policy.
    pub async fn set_policy_document(&self, policy: &ownrmm_proto::encoding::Id, is_global: bool, document: &str) {
        let table = if is_global { "global_policies" } else { "policies" };
        self.change_one_row(format!("UPDATE app.{table} SET document = '{document}' WHERE id = '{policy}'")).await;
    }

    /// Replaces the stored document of the global policy of a family with a text that no route would store.
    ///
    /// # Panics
    ///
    /// If there is none.
    pub async fn break_global_policy(&self, family: &str, document: &str) {
        let change = format!("UPDATE app.global_policies SET document = '{document}' WHERE family = '{family}'");
        self.change_one_row(change).await;
    }

    /// Marks a device's agent as removed (`PR-186`), without a report about it.
    ///
    /// # Panics
    ///
    /// If there is no such device.
    pub async fn mark_agent_removed(&self, device: &ownrmm_proto::encoding::Id) {
        self.change_one_row(format!("UPDATE app.devices SET agent_removed_at = now() WHERE id = '{device}'")).await;
    }

    /// Makes a device's stored patch report one that this server cannot read.
    ///
    /// # Panics
    ///
    /// If the device never sent one.
    pub async fn break_patch_report(&self, device: &ownrmm_proto::encoding::Id) {
        let broken = "UPDATE app.device_patch_reports SET report = report - 'manager' WHERE device_id";
        self.change_one_row(format!("{broken} = '{device}'")).await;
    }

    /// Removes stored `device_patch_evidence` rows for one device to test `MT-293` cold-start fallback synthesis.
    ///
    /// # Panics
    ///
    /// If the update fails.
    pub async fn clear_patch_evidence(&self, device: &ownrmm_proto::encoding::Id) {
        let mut connection = self.connect_as_superuser(true).await;
        if let Err(error) =
            sqlx::raw_sql(AssertSqlSafe(format!("DELETE FROM app.device_patch_evidence WHERE device_id = '{device}'")))
                .execute(&mut connection)
                .await
        {
            panic!("clearing patch evidence failed: {}", crate::Error::from(error));
        }
        let _ = connection.close().await;
    }

    /// Seeds a debouncing heartbeat `pending_reboot` monitor row (`AL-15`, `MT-295`) for one device.
    ///
    /// # Panics
    ///
    /// If the insert fails.
    pub async fn seed_pending_reboot_monitor(
        &self,
        id: &ownrmm_proto::encoding::Id,
        tenant: &ownrmm_proto::encoding::Id,
        device: &ownrmm_proto::encoding::Id,
        since_ms: u64,
    ) {
        let mut connection = self.connect_as_superuser(true).await;
        let secs = (since_ms / 1000) as i64;
        if let Err(error) = sqlx::raw_sql(AssertSqlSafe(format!(
            "INSERT INTO app.monitor_states
                (id, tenant_id, dedup_key, kind, device_id, phase, incident_epoch, last_sample_failing,
                 first_fail_at, consecutive_fail, consecutive_ok, last_observed_at, updated_at)
             VALUES
                ('{id}', '{tenant}', 'pending_reboot:{device}', 'pending_reboot', '{device}', 'debouncing', 1, true,
                 to_timestamp({secs}), 1, 0, to_timestamp({secs}), to_timestamp({secs}))"
        )))
        .execute(&mut connection)
        .await
        {
            panic!("seeding pending_reboot monitor failed: {}", crate::Error::from(error));
        }
        let _ = connection.close().await;
    }

    async fn change_one_row(&self, statement: String) {
        let mut connection = self.connect_as_superuser(true).await;
        match sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut connection).await {
            Ok(done) => assert_eq!(done.rows_affected(), 1, "the test's change found its row"),
            Err(error) => panic!("a test's change failed: {}", crate::Error::from(error)),
        }
        let _ = connection.close().await;
    }

    /// Reads every `duplicate_identity` alert row for one device, ordered by `opened_at ASC`:
    /// `(alert_id, severity, occurrences, detail_json)`. Test-only inspection helper.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn duplicate_identity_alerts(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        device: &ownrmm_proto::encoding::Id,
    ) -> Vec<(ownrmm_proto::encoding::Id, String, i32, String)> {
        self.alerts_of_kind(tenant, device, "duplicate_identity").await
    }

    /// Reads every alert row of `kind` for one device, ordered by `opened_at ASC`:
    /// `(alert_id, severity, occurrences, detail_json)`. Test-only inspection helper.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn alerts_of_kind(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        device: &ownrmm_proto::encoding::Id,
        kind: &str,
    ) -> Vec<(ownrmm_proto::encoding::Id, String, i32, String)> {
        let mut connection = self.connect_as_superuser(true).await;
        let tenant_uuid = match crate::convert::uuid(tenant) {
            Ok(uuid) => uuid,
            Err(error) => panic!("invalid tenant id in test helper: {error}"),
        };
        let device_uuid = match crate::convert::uuid(device) {
            Ok(uuid) => uuid,
            Err(error) => panic!("invalid device id in test helper: {error}"),
        };
        let rows: Result<Vec<(sqlx::types::Uuid, String, i32, String)>, sqlx::Error> = sqlx::query_as(
            "SELECT id, severity, occurrences, detail::text
             FROM app.alerts
             WHERE tenant_id = $1 AND device_id = $2 AND kind = $3
             ORDER BY opened_at ASC",
        )
        .bind(tenant_uuid)
        .bind(device_uuid)
        .bind(kind)
        .fetch_all(&mut connection)
        .await;
        let _ = connection.close().await;
        match rows {
            Ok(rows) => rows.into_iter().map(|(id, sev, occ, det)| (crate::convert::id(id), sev, occ, det)).collect(),
            Err(error) => panic!("querying {kind} alerts failed: {}", crate::Error::from(error)),
        }
    }

    /// Returns `(alert_id, state, severity, occurrences, detail_json, notify_due_set, lease_set)` for every
    /// alert of `kind` on `(tenant, device)`. Test-only inspection helper (`MT-123`).
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn alert_states_of_kind(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        device: &ownrmm_proto::encoding::Id,
        kind: &str,
    ) -> Vec<AlertStateRow> {
        let mut connection = self.connect_as_superuser(true).await;
        let tenant_uuid = match crate::convert::uuid(tenant) {
            Ok(uuid) => uuid,
            Err(error) => panic!("invalid tenant id in test helper: {error}"),
        };
        let device_uuid = match crate::convert::uuid(device) {
            Ok(uuid) => uuid,
            Err(error) => panic!("invalid device id in test helper: {error}"),
        };
        type RawAlertRow = (sqlx::types::Uuid, String, String, i32, String, bool, bool);
        let rows: Result<Vec<RawAlertRow>, sqlx::Error> = sqlx::query_as(
            "SELECT id, state, severity, occurrences, detail::text,
                    notify_due_at IS NOT NULL, lease_until IS NOT NULL
             FROM app.alerts
             WHERE tenant_id = $1 AND device_id = $2 AND kind = $3
             ORDER BY opened_at ASC",
        )
        .bind(tenant_uuid)
        .bind(device_uuid)
        .bind(kind)
        .fetch_all(&mut connection)
        .await;
        let _ = connection.close().await;
        match rows {
            Ok(rows) => rows
                .into_iter()
                .map(|(id, state, severity, occurrences, detail_json, has_notify_due, has_lease)| AlertStateRow {
                    id: crate::convert::id(id),
                    state,
                    severity,
                    occurrences,
                    detail_json,
                    has_notify_due,
                    has_lease,
                })
                .collect(),
            Err(error) => panic!("querying {kind} alert states failed: {}", crate::Error::from(error)),
        }
    }

    /// Sets `app.devices.policy_lease_until` to `now() + offset_secs` (or clears it when `None`) for a test
    /// simulating a crashed recompile worker or lease expiry (`MT-41`, `MT-122`).
    ///
    /// # Panics
    ///
    /// If the update fails.
    pub async fn set_device_policy_lease_offset_secs(
        &self,
        device: &ownrmm_proto::encoding::Id,
        offset_secs: Option<i64>,
    ) {
        let mut connection = self.connect_as_superuser(true).await;
        let device_uuid = match crate::convert::uuid(device) {
            Ok(uuid) => uuid,
            Err(error) => panic!("invalid device id in test helper: {error}"),
        };
        let res = match offset_secs {
            Some(secs) => {
                sqlx::query(
                    "UPDATE app.devices
                     SET policy_lease_until = now() + ($2::bigint * interval '1 second')
                     WHERE id = $1",
                )
                .bind(device_uuid)
                .bind(secs)
                .execute(&mut connection)
                .await
            }
            None => {
                sqlx::query("UPDATE app.devices SET policy_lease_until = NULL WHERE id = $1")
                    .bind(device_uuid)
                    .execute(&mut connection)
                    .await
            }
        };
        let _ = connection.close().await;
        if let Err(error) = res {
            panic!("updating policy_lease_until failed: {}", crate::Error::from(error));
        }
    }

    /// Returns whether `app.devices.policy_lease_until` is currently strictly in the future on the DB clock.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn device_policy_lease_active(&self, device: &ownrmm_proto::encoding::Id) -> bool {
        let mut connection = self.connect_as_superuser(true).await;
        let device_uuid = match crate::convert::uuid(device) {
            Ok(uuid) => uuid,
            Err(error) => panic!("invalid device id in test helper: {error}"),
        };
        let active: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT (policy_lease_until IS NOT NULL AND policy_lease_until > now())
             FROM app.devices WHERE id = $1",
        )
        .bind(device_uuid)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match active {
            Ok(v) => v,
            Err(error) => panic!("querying policy_lease_until failed: {}", crate::Error::from(error)),
        }
    }

    /// Returns the number of active PostgreSQL backends connected to this test database with
    /// [`crate::LISTENER_APPLICATION_NAME`] (`MT-23`, `PR-145`).
    ///
    /// # Panics
    ///
    /// If querying `pg_stat_activity` fails.
    pub async fn listener_backend_count(&self) -> u64 {
        let mut connection = self.connect_as_superuser(true).await;
        let count: Result<i64, sqlx::Error> = sqlx::query_scalar(
            "SELECT count(*) FROM pg_catalog.pg_stat_activity
             WHERE datname = current_database() AND application_name = $1",
        )
        .bind(crate::listen::LISTENER_APPLICATION_NAME)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match count {
            Ok(n) => u64::try_from(n).unwrap_or(0),
            Err(error) => panic!("counting listener backends failed: {}", crate::Error::from(error)),
        }
    }

    /// Terminates every PostgreSQL backend connected to this test database with
    /// [`crate::LISTENER_APPLICATION_NAME`] (`pg_terminate_backend`), returning how many backends were
    /// signalled (`PR-145` dropped-listener test helper).
    ///
    /// # Panics
    ///
    /// If querying `pg_stat_activity` fails.
    pub async fn terminate_listener_backends(&self) -> u64 {
        let mut connection = self.connect_as_superuser(true).await;
        let terminated: Result<i64, sqlx::Error> = sqlx::query_scalar(
            "WITH targets AS MATERIALIZED (
                 SELECT pid FROM pg_catalog.pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> pg_backend_pid()
                   AND application_name = $1
             )
             SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM targets",
        )
        .bind(crate::listen::LISTENER_APPLICATION_NAME)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match terminated {
            Ok(n) => u64::try_from(n).unwrap_or(0),
            Err(error) => panic!("terminating listener backends failed: {}", crate::Error::from(error)),
        }
    }

    /// Gives a device another name, as a PC that was renamed reports it (`MT-164`, item 5).
    ///
    /// # Panics
    ///
    /// If the update fails.
    pub async fn rename_device(&self, device: &ownrmm_proto::encoding::Id, name: &str) {
        let mut connection = self.connect_as_superuser(true).await;
        let result = sqlx::query("UPDATE app.devices SET hostname = $2 WHERE id = $1::text::uuid")
            .bind(device.as_str())
            .bind(name)
            .execute(&mut connection)
            .await;
        let _ = connection.close().await;
        match result {
            Ok(done) => assert_eq!(done.rows_affected(), 1),
            Err(error) => panic!("renaming a device failed: {}", crate::Error::from(error)),
        }
    }

    /// Holds the rows that a `SELECT ... FOR UPDATE` names until the hold is given back.
    ///
    /// # Panics
    ///
    /// If they cannot be locked, or there are none.
    pub async fn hold_rows(&self, select: &str) -> HeldLock {
        let mut connection = self.connect_as_superuser(true).await;
        let begun = sqlx::query("BEGIN").execute(&mut connection).await;
        let held = sqlx::query(AssertSqlSafe(select.to_owned())).execute(&mut connection).await;
        match begun.and(held) {
            Ok(done) => assert!(done.rows_affected() > 0, "no such row: {select}"),
            Err(error) => panic!("holding rows failed: {}", crate::Error::from(error)),
        }
        HeldLock(connection)
    }

    /// Lets nobody read or write a table of schema `app` until the hold is given back: a database that does not answer.
    ///
    /// # Panics
    ///
    /// If the table cannot be locked.
    pub async fn hold_table(&self, table: &str) -> HeldLock {
        let mut connection = self.connect_as_superuser(true).await;
        for statement in ["BEGIN".to_owned(), format!("LOCK TABLE app.{table} IN ACCESS EXCLUSIVE MODE")] {
            if let Err(error) = sqlx::query(AssertSqlSafe(statement)).execute(&mut connection).await {
                panic!("holding a table failed: {}", crate::Error::from(error));
            }
        }
        HeldLock(connection)
    }

    /// Lets no audit entry be written until the hold is given back. The entries are the first thing a commit writes, so
    /// a change that has taken every lock then waits inside its commit.
    ///
    /// # Panics
    ///
    /// If the table cannot be locked.
    pub async fn hold_audit_entries(&self) -> HeldLock {
        let mut connection = self.connect_as_superuser(true).await;
        for statement in ["BEGIN", "LOCK TABLE app.audit_events IN SHARE MODE"] {
            if let Err(error) = sqlx::query(statement).execute(&mut connection).await {
                panic!("holding the audit entries failed: {}", crate::Error::from(error));
            }
        }
        HeldLock(connection)
    }

    /// Changes a device's row, such as `ring = 'canary'` or `last_seen_at = ...` (`P4.5d`). Test-only helper.
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn change_device(&self, device: &ownrmm_proto::encoding::Id, set: &str) {
        let mut connection = self.connect_as_superuser(true).await;
        let changed = sqlx::query(AssertSqlSafe(format!("UPDATE app.devices SET {set} WHERE id = $1::text::uuid")))
            .bind(device.as_str())
            .execute(&mut connection)
            .await;
        match changed {
            Ok(done) => assert_eq!(done.rows_affected(), 1, "the device exists"),
            Err(error) => panic!("changing a device failed: {}", crate::Error::from(error)),
        }
    }

    /// Changes an operator's row, such as `disabled_at = now()`, and nothing beside it: the way of somebody at the database.
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn change_operator(&self, operator: &ownrmm_proto::encoding::Id, set: &str) {
        self.change_one_row(format!("UPDATE app.operators SET {set} WHERE id = '{}'", operator.as_str())).await;
    }

    /// Holds a device's row until the hold is given back, as the presence flush or an acknowledgement does for a
    /// moment (`MT-122`, item 4).
    ///
    /// # Panics
    ///
    /// If the row cannot be locked, or does not exist.
    pub async fn hold_device(&self, device: &ownrmm_proto::encoding::Id) -> HeldLock {
        let mut connection = self.connect_as_superuser(true).await;
        let begun = sqlx::query("BEGIN").execute(&mut connection).await;
        let held = sqlx::query("SELECT id FROM app.devices WHERE id = $1::text::uuid FOR NO KEY UPDATE")
            .bind(device.as_str())
            .execute(&mut connection)
            .await;
        match begun.and(held) {
            Ok(done) => assert_eq!(done.rows_affected(), 1, "the device exists"),
            Err(error) => panic!("holding a device failed: {}", crate::Error::from(error)),
        }
        HeldLock(connection)
    }

    /// Moves a job's `expires_at` backward in PostgreSQL so `app.x_due_job_expiry` sees it immediately
    /// against PostgreSQL's own `now()` (`MT-93`, `PR-84`, `PR-146`). Test-only helper.
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn set_job_expires_ms(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        job: &ownrmm_proto::encoding::Id,
        expires_ms: u64,
    ) {
        let statement = format!(
            "UPDATE app.jobs
             SET created_at = LEAST(created_at, 'epoch'::timestamptz + {} * interval '1 millisecond'),
                 expires_at = 'epoch'::timestamptz + {expires_ms} * interval '1 millisecond'
             WHERE tenant_id = '{}' AND id = '{}'",
            expires_ms.saturating_sub(1_000),
            tenant.as_str(),
            job.as_str(),
        );
        self.change_one_row(statement).await;
    }

    /// Returns whether `app.jobs.statement` is `NULL` for `job` (`SI-51`, `MT-279`).
    ///
    /// # Panics
    ///
    /// If the database query fails or `job` does not exist.
    pub async fn job_statement_is_null(&self, job: &ownrmm_proto::encoding::Id) -> bool {
        let mut admin = self.connect_as_superuser(true).await;
        let is_null: bool = match sqlx::query_scalar("SELECT statement IS NULL FROM app.jobs WHERE id = $1::uuid")
            .bind(job.as_str())
            .fetch_one(&mut admin)
            .await
        {
            Ok(value) => value,
            Err(error) => panic!("read job statement nullness failed: {}", crate::Error::from(error)),
        };
        let _ = admin.close().await;
        is_null
    }

    /// Rewrites `output_retention_days` on a tenant's settings row to test retention purging (`Q-11`).
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn set_output_retention_days(&self, tenant: &ownrmm_proto::encoding::Id, days: i32) {
        let statement = format!(
            "UPDATE app.tenant_settings SET output_retention_days = {days} WHERE tenant_id = '{}'",
            tenant.as_str(),
        );
        self.change_one_row(statement).await;
    }

    /// Splits one synthetic output chunk into single bytes without changing its timestamps,
    /// offsets or total content. Returns the chunk count for the MT-111 batch-boundary test.
    ///
    /// # Panics
    ///
    /// If the statement fails or the job has no single chunk to split.
    pub async fn split_job_output(&self, job: &ownrmm_proto::encoding::Id) -> u64 {
        let mut admin = self.connect_as_superuser(true).await;
        let result = sqlx::query(
            "WITH original AS MATERIALIZED (
                 SELECT * FROM app.job_output WHERE job_id = $1::uuid AND offset_bytes = 0
                   AND octet_length(data) BETWEEN 2 AND 16384
             ), first_byte AS (
                 UPDATE app.job_output o SET data = substring(o.data FROM 1 FOR 1)
                 FROM original c
                 WHERE (o.tenant_id, o.received_at, o.id) = (c.tenant_id, c.received_at, c.id)
             )
             INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
             SELECT gen_random_uuid(), tenant_id, job_id, n - 1, stream, substring(data FROM n FOR 1), received_at
             FROM original, generate_series(2, octet_length(data)) AS n",
        )
        .bind(job.as_str())
        .execute(&mut admin)
        .await
        .unwrap_or_else(|error| panic!("splitting a test chunk failed: {}", crate::Error::from(error)));
        assert!(result.rows_affected() > 0);
        result.rows_affected() + 1
    }

    /// The agent of this device has said that it acts on policies for Windows updates (`PR-95`).
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn list_updates(&self, device: &ownrmm_proto::encoding::Id) {
        let schemas = r#"'{"defender": 1, "windows_update": 1}'::jsonb"#;
        let statement = format!("UPDATE app.devices SET policy_schemas = {schemas} WHERE id = '{}'", device.as_str());
        self.change_one_row(statement).await;
    }

    /// Rewrites `secret_key_version` on a job row to test unreadable sealed secrets (`PR-148`).
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn set_job_secret_key_version(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        job: &ownrmm_proto::encoding::Id,
        key_version: i32,
    ) {
        let statement = format!(
            "UPDATE app.jobs SET secret_key_version = {key_version} WHERE tenant_id = '{}' AND id = '{}'",
            tenant.as_str(),
            job.as_str(),
        );
        self.change_one_row(statement).await;
    }

    /// Marks a device revoked directly in `app.devices` without triggering the live channel signal, so a
    /// socket test can prove that in-flight `job.start_request` still enforces `PR-154` and closes `4403`.
    ///
    /// # Panics
    ///
    /// If the update fails or matches no row.
    pub async fn revoke_device_in_db(
        &self,
        tenant: &ownrmm_proto::encoding::Id,
        device: &ownrmm_proto::encoding::Id,
        now_ms: u64,
    ) {
        let statement = format!(
            "UPDATE app.devices
             SET revoked_at = 'epoch'::timestamptz + {now_ms} * interval '1 millisecond'
             WHERE tenant_id = '{}' AND id = '{}' AND revoked_at IS NULL",
            tenant.as_str(),
            device.as_str(),
        );
        self.change_one_row(statement).await;
    }

    /// Whether any row of any table of schema `app` contains `needle`, as text (without regard to case) or as bytes.
    ///
    /// # Panics
    ///
    /// If a query fails.
    pub async fn any_table_contains(&self, needle: &str) -> bool {
        let mut connection = self.connect_as_superuser(true).await;
        let hex: String = needle.bytes().map(|byte| format!("{byte:02x}")).collect();
        let tables: Result<Vec<String>, sqlx::Error> =
            sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'app' ORDER BY tablename")
                .fetch_all(&mut connection)
                .await;
        let tables = tables.unwrap_or_else(|error| panic!("listing the tables failed: {}", crate::Error::from(error)));
        assert!(tables.len() > 20, "every table is looked at: {tables:?}");
        let mut found = false;
        for table in tables {
            let sql = format!(
                "SELECT EXISTS (SELECT 1 FROM app.{table} AS r
                     WHERE position(lower($1) in lower(r::text)) > 0 OR position($2 in r::text) > 0)"
            );
            let answer: Result<bool, sqlx::Error> =
                sqlx::query_scalar(AssertSqlSafe(sql)).bind(needle).bind(&hex).fetch_one(&mut connection).await;
            found |= answer.unwrap_or_else(|error| panic!("reading {table} failed: {}", crate::Error::from(error)));
        }
        let _ = connection.close().await;
        found
    }

    /// Returns `true` if any row in `app.audit_events` contains `needle` (case-insensitive) in its `detail`,
    /// `action`, or `target_id` text (`TM-50` secret non-leakage check).
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn audit_contains_substring(&self, needle: &str) -> bool {
        let mut connection = self.connect_as_superuser(true).await;
        let result: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM app.audit_events
                 WHERE position(lower($1) in lower(detail::text)) > 0
                    OR position(lower($1) in lower(action)) > 0
                    OR position(lower($1) in lower(coalesce(target_id::text, ''))) > 0
             )",
        )
        .bind(needle)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match result {
            Ok(found) => found,
            Err(error) => panic!("checking audit_events for substring failed: {}", crate::Error::from(error)),
        }
    }

    /// Returns `true` if any row in `app.jobs` or `app.job_output` contains `needle` (in plaintext text/JSON
    /// columns case-insensitively, or as raw UTF-8 bytes / hex inside `bytea` columns including
    /// `secret_env_sealed`, `stdin`, `body_sha256`, `request_fingerprint`, and `job_output.data`) (`TM-50`).
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn jobs_and_output_contain_substring(&self, needle: &str) -> bool {
        let mut connection = self.connect_as_superuser(true).await;
        let result: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM app.jobs
                 WHERE position(lower($1) in lower(body)) > 0
                    OR position(lower($1) in lower(args::text)) > 0
                    OR position(lower($1) in lower(env::text)) > 0
                    OR position(lower($1) in lower(array_to_string(secret_env, ','))) > 0
                    OR position(lower($1) in lower(coalesce(refusal_reason, ''))) > 0
                    OR position(lower($1) in lower(coalesce(statement, ''))) > 0
                    OR position(lower($1) in lower(encode(body_sha256, 'hex'))) > 0
                    OR position(lower($1) in lower(coalesce(encode(request_fingerprint, 'hex'), ''))) > 0
                    OR position(lower($1) in lower(coalesce(encode(output_sha256, 'hex'), ''))) > 0
                    OR position(lower($1) in lower(coalesce(encode(agent_output_sha256, 'hex'), ''))) > 0
                    OR (stdin IS NOT NULL AND (
                        position(convert_to($1, 'UTF8') in stdin) > 0
                        OR position(lower($1) in lower(encode(stdin, 'hex'))) > 0
                    ))
                    OR (secret_env_sealed IS NOT NULL AND (
                        position(convert_to($1, 'UTF8') in secret_env_sealed) > 0
                        OR position(lower($1) in lower(encode(secret_env_sealed, 'hex'))) > 0
                    ))
             ) OR EXISTS (
                 SELECT 1 FROM app.job_output
                 WHERE position(convert_to($1, 'UTF8') in data) > 0
                    OR position(lower($1) in lower(encode(data, 'hex'))) > 0
             )",
        )
        .bind(needle)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match result {
            Ok(found) => found,
            Err(error) => panic!("checking jobs/job_output for substring failed: {}", crate::Error::from(error)),
        }
    }

    /// Returns the database clock's current UTC day start in Unix milliseconds (`P2.6a` server tests).
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn utc_today_start_ms(&self) -> u64 {
        let mut connection = self.connect_as_superuser(true).await;
        let result: Result<i64, sqlx::Error> = sqlx::query_scalar(
            "SELECT (extract(epoch FROM ((now() AT TIME ZONE 'UTC')::date::timestamp AT TIME ZONE 'UTC')) * 1000)::bigint",
        )
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match result {
            Ok(ms) => match u64::try_from(ms) {
                Ok(val) => val,
                Err(_) => panic!("utc_today_start_ms returned negative timestamp {ms}"),
            },
            Err(error) => panic!("utc_today_start_ms failed: {}", crate::Error::from(error)),
        }
    }

    /// Creates `app.metric_samples_YYYYMMDD` for `(today + offset_days)` as `<db>_owner` with RLS and
    /// `REVOKE ALL` from `<db>_web` (`MT-84`, `P2.6a` server tests).
    ///
    /// # Panics
    ///
    /// If DDL fails.
    pub async fn create_metric_sample_partition_offset(&self, offset_days: i32) {
        let mut connection = self.connect_as_superuser(true).await;
        let owner = format!("{}_owner", self.name);
        let web = format!("{}_web", self.name);
        let sql = format!(
            "SET ROLE {owner};
             DO $do$
             DECLARE
                 d date := (now() AT TIME ZONE 'UTC')::date + ({offset_days});
                 p name := 'metric_samples_' || to_char(d, 'YYYYMMDD');
             BEGIN
                 IF to_regclass(format('app.%I', p)) IS NULL THEN
                     EXECUTE format(
                         'CREATE TABLE app.%I PARTITION OF app.metric_samples FOR VALUES FROM (%L) TO (%L)',
                         p, d::timestamp AT TIME ZONE 'UTC', (d + 1)::timestamp AT TIME ZONE 'UTC'
                     );
                     EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', p);
                     EXECUTE format(
                         'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO {web} '
                         'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                         p
                     );
                     EXECUTE format('REVOKE ALL ON app.%I FROM {web}', p);
                 END IF;
             END
             $do$;
             RESET ROLE;"
        );
        let result = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut connection).await;
        let _ = connection.close().await;
        if let Err(error) = result {
            panic!("create sample partition failed: {}", crate::Error::from(error));
        }
    }

    /// Detaches and drops `app.metric_samples_YYYYMMDD` for `(today + offset_days)` if present.
    ///
    /// # Panics
    ///
    /// If DDL fails.
    pub async fn drop_metric_sample_partition_offset(&self, offset_days: i32) {
        let mut connection = self.connect_as_superuser(true).await;
        let owner = format!("{}_owner", self.name);
        let sql = format!(
            "SET ROLE {owner};
             DO $do$
             DECLARE
                 d date := (now() AT TIME ZONE 'UTC')::date + ({offset_days});
                 p name := 'metric_samples_' || to_char(d, 'YYYYMMDD');
             BEGIN
                 IF to_regclass(format('app.%I', p)) IS NOT NULL THEN
                     EXECUTE format('ALTER TABLE app.metric_samples DETACH PARTITION app.%I', p);
                     EXECUTE format('DROP TABLE app.%I', p);
                 END IF;
             END
             $do$;
             RESET ROLE;"
        );
        let result = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut connection).await;
        let _ = connection.close().await;
        if let Err(error) = result {
            panic!("drop sample partition failed: {}", crate::Error::from(error));
        }
    }

    /// Detaches and drops `app.metric_rollups_YYYYMM` for `(this_month + offset_months)` if present.
    ///
    /// # Panics
    ///
    /// If DDL fails.
    pub async fn drop_metric_rollup_partition_offset(&self, offset_months: i32) {
        let mut connection = self.connect_as_superuser(true).await;
        let owner = format!("{}_owner", self.name);
        let sql = format!(
            "SET ROLE {owner};
             DO $do$
             DECLARE
                 m date := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => {offset_months}))::date;
                 p name := 'metric_rollups_' || to_char(m, 'YYYYMM');
             BEGIN
                 IF to_regclass(format('app.%I', p)) IS NOT NULL THEN
                     EXECUTE format('ALTER TABLE app.metric_rollups DETACH PARTITION app.%I', p);
                     EXECUTE format('DROP TABLE app.%I', p);
                 END IF;
             END
             $do$;
             RESET ROLE;"
        );
        let result = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut connection).await;
        let _ = connection.close().await;
        if let Err(error) = result {
            panic!("drop rollup partition failed: {}", crate::Error::from(error));
        }
    }

    /// Returns whether `app.metric_samples_YYYYMMDD` for `(today + offset_days)` is currently attached.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn metric_sample_partition_exists_offset(&self, offset_days: i32) -> bool {
        let mut connection = self.connect_as_superuser(true).await;
        let result: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_inherits i
                 JOIN pg_class c ON c.oid = i.inhrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE i.inhparent = 'app.metric_samples'::regclass
                   AND n.nspname = 'app'
                   AND c.relname = 'metric_samples_' || to_char((now() AT TIME ZONE 'UTC')::date + $1, 'YYYYMMDD')
             )",
        )
        .bind(offset_days)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match result {
            Ok(exists) => exists,
            Err(error) => panic!("check sample partition failed: {}", crate::Error::from(error)),
        }
    }

    /// Returns whether `app.metric_rollups_YYYYMM` for `(this_month + offset_months)` is currently attached.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn metric_rollup_partition_exists_offset(&self, offset_months: i32) -> bool {
        let mut connection = self.connect_as_superuser(true).await;
        let result: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_inherits i
                 JOIN pg_class c ON c.oid = i.inhrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE i.inhparent = 'app.metric_rollups'::regclass
                   AND n.nspname = 'app'
                   AND c.relname = 'metric_rollups_' || to_char((date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => $1))::date, 'YYYYMM')
             )",
        )
        .bind(offset_months)
        .fetch_one(&mut connection)
        .await;
        let _ = connection.close().await;
        match result {
            Ok(exists) => exists,
            Err(error) => panic!("check rollup partition failed: {}", crate::Error::from(error)),
        }
    }

    /// A pool as a role that has the web role's grants and `BYPASSRLS`, so that only a statement's own tenant
    /// condition holds it (MT-27, MT-75). The role exists in tests alone.
    #[cfg(test)]
    pub(crate) async fn connect_bypassing_row_security(&self, max_connections: u32) -> Db {
        let name = &self.name;
        let password = &self.password;
        let mut connection = self.connect_as_superuser(true).await;
        let statements = vec![
            format!("CREATE ROLE {name}_bypass LOGIN NOINHERIT BYPASSRLS PASSWORD '{password}'"),
            format!("GRANT CONNECT ON DATABASE {name} TO {name}_bypass"),
            format!("ALTER ROLE {name}_bypass IN DATABASE {name} SET search_path = app, pg_catalog"),
            format!("GRANT USAGE ON SCHEMA app TO {name}_bypass"),
            format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO {name}_bypass"),
            format!("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA app TO {name}_bypass"),
        ];
        execute_each(&mut connection, statements).await;
        let _ = connection.close().await;
        let options = self.base.clone().database(name).username(&format!("{name}_bypass")).password(password);
        match Db::connect_with(options, max_connections).await {
            Ok(db) => db,
            Err(error) => panic!("connecting to a test database as the bypass role failed: {error}"),
        }
    }

    /// Seeds pre-migration-0037 rollout rows (evidence-backed `timeout_connect`, `passed_over`, and an ambiguous
    /// `rolled_back`/`timeout_connect` row with zero participation evidence) on a database migrated to schema 36
    /// (`P4.5` handover test).
    ///
    /// # Panics
    ///
    /// If any seed statement fails.
    pub async fn seed_pre_0037_rollout_handover(&self, ids: &Pre0037RolloutHandoverIds) {
        let Pre0037RolloutHandoverIds {
            tenant_id,
            site_id,
            op_id,
            dev_matched,
            dev_passed,
            dev_ambiguous,
            dev_fresh,
            rollout_matched,
            rollout_passed,
            rollout_ambiguous,
        } = ids;
        let mut admin = self.connect_as_superuser(true).await;
        let programs = r#"{"x86_64-pc-windows-msvc":{"min_version":"0.0.0","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#;
        let statements = vec![
            format!(
                "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
                 VALUES ('{op_id}'::uuid, 'legacy@example.test', 'Legacy', true, now())"
            ),
            format!(
                "INSERT INTO app.tenants (id, name, created_at)
                 VALUES ('{tenant_id}'::uuid, 'Legacy Clinic', now())"
            ),
            format!(
                "INSERT INTO app.audit_chain_heads (id, tenant_id)
                 VALUES ('{tenant_id}'::uuid, '{tenant_id}'::uuid)"
            ),
            format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at)
                 VALUES ('{site_id}'::uuid, '{tenant_id}'::uuid, 'HQ', now())"
            ),
            format!(
                "INSERT INTO app.devices
                     (id, tenant_id, site_id, ring, enrolled_at, hostname, agent_version, agent_target, agent_updates)
                 VALUES
                     ('{dev_matched}'::uuid, '{tenant_id}'::uuid, '{site_id}'::uuid, 'canary', now(), 'legacy-matched',
                      '1.0.0', 'x86_64-pc-windows-msvc', true),
                     ('{dev_passed}'::uuid, '{tenant_id}'::uuid, '{site_id}'::uuid, 'canary', now(), 'legacy-passed',
                      '1.0.0', 'x86_64-pc-windows-msvc', true),
                     ('{dev_ambiguous}'::uuid, '{tenant_id}'::uuid, '{site_id}'::uuid, 'canary', now(), 'legacy-ambiguous',
                      '1.0.0', 'x86_64-pc-windows-msvc', true),
                     ('{dev_fresh}'::uuid, '{tenant_id}'::uuid, '{site_id}'::uuid, 'canary', now(), 'legacy-fresh',
                      '1.0.0', 'x86_64-pc-windows-msvc', true)"
            ),
            format!(
                "INSERT INTO app.device_updates (id, tenant_id, device_id, barred_version)
                 VALUES
                     ('91919191-9191-4191-8191-919191919191'::uuid, '{tenant_id}'::uuid, '{dev_matched}'::uuid, ARRAY[1,5,0]),
                     ('92929292-9292-4192-8192-929292929292'::uuid, '{tenant_id}'::uuid, '{dev_ambiguous}'::uuid, ARRAY[1,7,0])"
            ),
            format!(
                "INSERT INTO app.agent_rollouts
                     (id, version, programs, state, waiting_ms, reason, started_by, started_at, changed_at)
                 VALUES
                     ('{rollout_matched}'::uuid, ARRAY[1,5,0], '{programs}'::jsonb, 'ended', 0, 'pre-0037', '{op_id}'::uuid, now(), now()),
                     ('{rollout_passed}'::uuid, ARRAY[1,6,0], '{programs}'::jsonb, 'ended', 0, 'pre-0037', '{op_id}'::uuid, now(), now()),
                     ('{rollout_ambiguous}'::uuid, ARRAY[1,7,0], '{programs}'::jsonb, 'ended', 0, 'pre-0037', '{op_id}'::uuid, now(), now())"
            ),
            format!(
                "INSERT INTO app.agent_rollout_targets
                     (id, tenant_id, rollout_id, device_id, ring, state, reason, offers, offered_at)
                 VALUES
                     ('81818181-8181-4181-8181-818181818181'::uuid, '{tenant_id}'::uuid, '{rollout_matched}'::uuid,
                      '{dev_matched}'::uuid, 'canary', 'rolled_back', 'timeout_connect', 1, now()),
                     ('82828282-8282-4282-8282-828282828282'::uuid, '{tenant_id}'::uuid, '{rollout_passed}'::uuid,
                      '{dev_passed}'::uuid, 'canary', 'passed_over', NULL, 0, NULL),
                     ('83838383-8383-4383-8383-838383838383'::uuid, '{tenant_id}'::uuid, '{rollout_ambiguous}'::uuid,
                      '{dev_ambiguous}'::uuid, 'canary', 'rolled_back', 'timeout_connect', 0, NULL)"
            ),
        ];
        execute_each(&mut admin, statements).await;
        let _ = admin.close().await;
    }

    /// Drops empty schema `app` on an unmigrated throwaway database so `pg_restore --no-owner --no-privileges`
    /// can restore a `--schema=app` custom dump cleanly (`P6.3a`, `TM-53`).
    ///
    /// # Panics
    ///
    /// If PostgreSQL refuses the drop.
    pub async fn drop_app_schema_for_restore(&self) {
        let mut admin = self.connect_as_superuser(true).await;
        execute_each(&mut admin, vec!["DROP SCHEMA IF EXISTS app CASCADE".to_owned()]).await;
        let _ = admin.close().await;
    }

    /// Consistently rewrites entry `seq = 1` and `app.audit_chain_heads` for a single-entry tenant audit chain
    /// as the database superuser (`P6.3c`, `TM-33`): proves that plain `audit verify` passes while anchored
    /// verification catches the rewritten history (`HashMismatch`).
    ///
    /// # Panics
    ///
    /// If PostgreSQL refuses the rewrite.
    pub async fn rewrite_tenant_audit_chain_seq1(
        &self,
        tenant_id: &ownrmm_proto::encoding::Id,
        action: &str,
        time_ms: i64,
        prev_hash: &[u8; 32],
        entry_hash: &[u8; 32],
    ) {
        let mut admin = self.connect_as_superuser(true).await;
        let tid = tenant_id.as_str();
        let prev_hex = ownrmm_proto::encoding::hex_encode(prev_hash);
        let head_hex = ownrmm_proto::encoding::hex_encode(entry_hash);
        let statements = vec![
            format!(
                "UPDATE app.audit_events
                 SET id = encode(substring(decode('{head_hex}', 'hex') FROM 1 FOR 16), 'hex')::uuid,
                     time_ms = {time_ms}, actor_kind = 'system', actor_id = NULL, action = '{action}',
                     target_kind = NULL, target_id = NULL, detail = '{{}}'::json,
                     prev_hash = decode('{prev_hex}', 'hex'), entry_hash = decode('{head_hex}', 'hex')
                 WHERE tenant_id = '{tid}'::uuid AND seq = 1"
            ),
            format!(
                "UPDATE app.audit_chain_heads
                 SET seq = 1, head_hash = decode('{head_hex}', 'hex')
                 WHERE tenant_id = '{tid}'::uuid"
            ),
        ];
        execute_each(&mut admin, statements).await;
        let _ = admin.close().await;
    }

    /// Seeds both stale (> 30 d sessions/setup tokens, > 24 h ceremonies, with `sa_view_uses`) and
    /// retained (recent/active) auth rows for server maintenance worker tests (`P6.3a`, `MT-313`, `MT-314`).
    ///
    /// # Panics
    ///
    /// If any seed statement fails.
    pub async fn seed_stale_auth_rows(&self, operator_id: &ownrmm_proto::encoding::Id) {
        let op = operator_id.as_str();
        let mut admin = self.connect_as_superuser(true).await;
        let statements = vec![
            format!(
                "INSERT INTO app.sessions
                     (id, operator_id, token_sha256, created_at, expires_at, last_seen_at, step_up_at)
                 VALUES
                     ('f0000001-0000-4000-8000-000000000001'::uuid, '{op}'::uuid, decode(repeat('e1', 32), 'hex'),
                      now() - interval '45 days 12 hours', now() - interval '45 days',
                      now() - interval '45 days 1 hour', now() - interval '45 days 2 hours'),
                     ('f0000001-0000-4000-8000-000000000002'::uuid, '{op}'::uuid, decode(repeat('e2', 32), 'hex'),
                      now() - interval '10 days 12 hours', now() - interval '10 days',
                      now() - interval '10 days 1 hour', NULL)"
            ),
            "INSERT INTO app.sa_view_uses (session_id, view, hour)
             VALUES
                 ('f0000001-0000-4000-8000-000000000001'::uuid, 'tenants', date_trunc('hour', now() - interval '45 days 1 hour', 'UTC')),
                 ('f0000001-0000-4000-8000-000000000002'::uuid, 'tenants', date_trunc('hour', now() - interval '10 days 1 hour', 'UTC'))"
                .to_owned(),
            format!(
                "INSERT INTO app.operator_setup_tokens
                     (id, operator_id, token_sha256, issued_at, expires_at, spent_at)
                 VALUES
                     ('f0000002-0000-4000-8000-000000000001'::uuid, '{op}'::uuid, decode(repeat('f1', 32), 'hex'),
                      now() - interval '40 days 1 hour', now() - interval '40 days', now() - interval '40 days 30 minutes'),
                     ('f0000002-0000-4000-8000-000000000002'::uuid, '{op}'::uuid, decode(repeat('f2', 32), 'hex'),
                      now() - interval '5 days 1 hour', now() - interval '5 days', now() - interval '5 days 30 minutes')"
            ),
            format!(
                "INSERT INTO app.ceremonies
                     (id, purpose, challenge, browser_sha256, session_id, operator_id, begun_at, expires_at)
                 VALUES
                     ('f0000003-0000-4000-8000-000000000001'::uuid, 'step_up', decode(repeat('c1', 32), 'hex'),
                      decode(repeat('d1', 32), 'hex'), 'f0000001-0000-4000-8000-000000000001'::uuid, '{op}'::uuid,
                      now() - interval '45 days 1 hour', now() - interval '45 days')"
            ),
            "INSERT INTO app.ceremonies
                 (id, purpose, challenge, browser_sha256, begun_at, expires_at)
             VALUES
                 ('f0000003-0000-4000-8000-000000000002'::uuid, 'sign_in', decode(repeat('c2', 32), 'hex'),
                  decode(repeat('d2', 32), 'hex'), now() - interval '48 hours', now() - interval '47 hours'),
                 ('f0000003-0000-4000-8000-000000000003'::uuid, 'sign_in', decode(repeat('c3', 32), 'hex'),
                  decode(repeat('d3', 32), 'hex'), now() - interval '2 hours', now() - interval '1 hour')"
                .to_owned(),
        ];
        execute_each(&mut admin, statements).await;
        let _ = admin.close().await;
    }

    /// Returns `(ceremonies, sa_view_uses, sessions, setup_tokens)` row counts for `P6.3a` purge tests.
    ///
    /// # Panics
    ///
    /// If the query fails.
    pub async fn count_auth_tables(&self) -> (i64, i64, i64, i64) {
        let mut admin = self.connect_as_superuser(true).await;
        let counts: (i64, i64, i64, i64) = match sqlx::query_as(
            "SELECT (SELECT count(*) FROM app.ceremonies),
                    (SELECT count(*) FROM app.sa_view_uses),
                    (SELECT count(*) FROM app.sessions),
                    (SELECT count(*) FROM app.operator_setup_tokens)",
        )
        .fetch_one(&mut admin)
        .await
        {
            Ok(counts) => counts,
            Err(error) => panic!("counting auth tables failed: {}", crate::Error::from(error)),
        };
        let _ = admin.close().await;
        counts
    }

    /// Seeds a connected current-epoch device, an aged queued job, and an aged due alert delivery with
    /// recognizable fixture strings for `P6.3b` (`MT-316`–`MT-318`) queue-metric and label-hygiene tests.
    ///
    /// Returns the seeded `(operator_id, tenant_id, site_id, device_id, alert_id, route_id)` UUID strings.
    ///
    /// # Panics
    ///
    /// If any fixture insert fails.
    pub async fn seed_aged_service_queues(
        &self,
        prefix: u8,
        job_age_secs: i32,
        delivery_age_secs: i32,
    ) -> (String, String, String, String, String, String) {
        let mut admin = self.connect_as_superuser(true).await;
        let epoch: i64 = match sqlx::query_scalar("SELECT presence_epoch FROM app.platform_state WHERE singleton")
            .fetch_one(&mut admin)
            .await
        {
            Ok(epoch) => epoch,
            Err(error) => panic!("reading presence_epoch failed: {}", crate::Error::from(error)),
        };
        let id = |n: u8| format!("00000000-0000-4000-8000-00000000{prefix:02x}{n:02x}");
        let op_id = id(1);
        let tenant_id = id(2);
        let site_id = id(3);
        let dev_id = id(4);
        let job_id = id(5);
        let alert_id = id(6);
        let event_id = id(7);
        let route_id = id(8);
        let delivery_id = id(9);

        let statements = vec![
            format!(
                "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
                 VALUES ('{op_id}'::uuid, 'topsecret-admin@clinic.example', 'Secret Admin', true, now())"
            ),
            format!(
                "INSERT INTO app.tenants (id, name, created_at)
                 VALUES ('{tenant_id}'::uuid, 'SecretClinicTenantXYZ', now())"
            ),
            format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at)
                 VALUES ('{site_id}'::uuid, '{tenant_id}'::uuid, 'SecretHQ', now())"
            ),
            format!(
                "INSERT INTO app.devices
                     (id, tenant_id, site_id, enrolled_at, hostname, os_family, connected, presence_epoch)
                 VALUES ('{dev_id}'::uuid, '{tenant_id}'::uuid, '{site_id}'::uuid, now(),
                         'CLINIC-WORKSTATION-SECRET-99', 'windows', true, {epoch})"
            ),
            format!(
                "INSERT INTO app.jobs (
                     id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                     timeout_s, output_cap_bytes, created_at, expires_at
                 ) VALUES (
                     '{job_id}'::uuid, '{tenant_id}'::uuid, '{dev_id}'::uuid, '{op_id}'::uuid, 'queued',
                     'powershell', 'Write-Output topsecret', decode(repeat('44', 32), 'hex'), 60, 4096,
                     now() - make_interval(secs => {job_age_secs}), now() + interval '1 hour'
                 )"
            ),
            format!(
                "INSERT INTO app.alerts
                     (id, tenant_id, device_id, kind, severity, dedup_key, title, opened_at, last_seen_at)
                 VALUES ('{alert_id}'::uuid, '{tenant_id}'::uuid, '{dev_id}'::uuid, 'disk_space', 'high',
                         'secret-dedup-key', 'Secret Alert', now(), now())"
            ),
            format!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
                 VALUES ('{event_id}'::uuid, '{tenant_id}'::uuid, '{alert_id}'::uuid, 1, 'opened', 'open',
                         'high', 'system', now())"
            ),
            format!(
                "INSERT INTO app.alert_routes (id, tenant_id, name, channel, updated_at)
                 VALUES ('{route_id}'::uuid, '{tenant_id}'::uuid, 'SecretNtfyRoute', 'ntfy', now())"
            ),
            format!(
                "INSERT INTO app.alert_deliveries
                     (id, tenant_id, alert_id, alert_event_id, alert_route_id, status, attempt_count,
                      next_attempt_at, created_at, updated_at)
                 VALUES ('{delivery_id}'::uuid, '{tenant_id}'::uuid, '{alert_id}'::uuid, '{event_id}'::uuid,
                         '{route_id}'::uuid, 'pending', 0,
                         now() - make_interval(secs => {delivery_age_secs}),
                         now() - make_interval(secs => {delivery_age_secs}), now())"
            ),
        ];
        execute_each(&mut admin, statements).await;
        let _ = admin.close().await;
        (op_id, tenant_id, site_id, dev_id, alert_id, route_id)
    }

    /// Cancels all queued jobs and completes all pending/retrying alert deliveries for `P6.3b` recovery tests.
    ///
    /// # Panics
    ///
    /// If either update fails.
    pub async fn drain_service_queues(&self) {
        let mut admin = self.connect_as_superuser(true).await;
        let statements = vec![
            "UPDATE app.jobs
             SET state = 'cancelled', cancelled_at = now(), cancelled_by = author_operator_id
             WHERE state = 'queued'"
                .to_owned(),
            "UPDATE app.alert_deliveries
             SET status = 'delivered', next_attempt_at = NULL, completed_at = now(), updated_at = now()
             WHERE status IN ('pending', 'retrying')"
                .to_owned(),
        ];
        execute_each(&mut admin, statements).await;
        let _ = admin.close().await;
    }
}

/// Fixture identifiers for [`TestDatabase::seed_pre_0037_rollout_handover`] (`P4.5`).
#[derive(Debug, Clone)]
pub struct Pre0037RolloutHandoverIds {
    /// Tenant identifier.
    pub tenant_id: ownrmm_proto::encoding::Id,
    /// Site identifier.
    pub site_id: ownrmm_proto::encoding::Id,
    /// Operator identifier.
    pub op_id: ownrmm_proto::encoding::Id,
    /// Device with pre-0037 participation evidence and `timeout_connect`.
    pub dev_matched: ownrmm_proto::encoding::Id,
    /// Device with pre-0037 `passed_over` row.
    pub dev_passed: ownrmm_proto::encoding::Id,
    /// Device with pre-0037 ambiguous `rolled_back` row lacking participation evidence.
    pub dev_ambiguous: ownrmm_proto::encoding::Id,
    /// Fresh unbarred canary device.
    pub dev_fresh: ownrmm_proto::encoding::Id,
    /// Pre-0037 rollout for `dev_matched` (1.5.0).
    pub rollout_matched: ownrmm_proto::encoding::Id,
    /// Pre-0037 rollout for `dev_passed` (1.6.0).
    pub rollout_passed: ownrmm_proto::encoding::Id,
    /// Pre-0037 rollout for `dev_ambiguous` (1.7.0).
    pub rollout_ambiguous: ownrmm_proto::encoding::Id,
}

/// How many of the web role's other connections to this database are inside a transaction that was begun
/// as one, at this moment: between its `BEGIN` and its end, whether it is running a statement, waiting for
/// a lock or idle. A statement that is its own transaction is not counted. A test counts with it how many
/// connections one operator's queue holds (MT-95, "A turn before a connection").
///
/// The statements of the server's own workers are left out by name. PostgreSQL dates a transaction of one
/// statement when its parameters arrive, and the statement when it then runs, some microseconds later: a long
/// one, as `x_roll_partitions` is when a server starts, would pass for a transaction that was begun as one.
///
/// # Panics
///
/// If the database cannot be asked.
pub async fn in_a_transaction(db: &Db) -> u64 {
    let open: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_stat_activity \
         WHERE datname = current_database() AND usename = current_user AND pid <> pg_backend_pid() \
           AND xact_start IS NOT NULL \
           AND (state LIKE 'idle in transaction%' OR xact_start < query_start) \
           AND query !~ 'app[.]x_(due|purge|presence|roll|rollup)_'",
    )
    .fetch_one(&db.pool)
    .await;
    match open {
        Ok(count) => u64::try_from(count).unwrap_or(0),
        Err(error) => panic!("counting the open transactions failed: {error}"),
    }
}

/// How many of the web role's connections to this database are waiting for a lock at this moment. A test that
/// holds a lock asks this until the request it sent is waiting, and so never has to guess with a sleep.
///
/// **It counts whoever waits, for whatever.** Beside a running server that has a device, use [`waiting_at`] or
/// [`waiting_behind`]: the worker that compiles policies locks a new device's row, and a request that locks it
/// too waits for the worker, or the worker for the request, before the request is where the test wants it
/// (`P1.16`).
///
/// It asks the lock table who has yet to be granted a lock. `pg_stat_activity` does not serve: after a wait of
/// `deadlock_timeout`, a second, a waiting connection looks for a deadlock and for that instant is not shown as
/// waiting (measured on 18.7, `P1.12`), so a count at the wrong moment was one short.
///
/// `x_roll_partitions` is left out: a server that starts calls it twice, and the second call waits for the first
/// (MT-126), which is no request at a row.
///
/// # Panics
///
/// If the database cannot be asked.
pub async fn waiting_for_a_lock(db: &Db) -> u64 {
    let waiting: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "SELECT count(DISTINCT a.pid) \
         FROM pg_catalog.pg_locks AS l JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid \
         WHERE NOT l.granted AND a.datname = current_database() AND a.usename = current_user \
           AND a.query NOT LIKE '%app.x_roll_partitions()%'",
    )
    .fetch_one(&db.pool)
    .await;
    match waiting {
        Ok(waiting) => u64::try_from(waiting).unwrap_or(0),
        Err(error) => panic!("asking who waits for a lock failed: {}", crate::Error::from(error)),
    }
}

/// How many of the web role's connections are waiting for a lock with a statement that has `at` in its text: the
/// table of the row that the request a test sent is to wait for, or more of the statement where another one may
/// wait for a row of that table too. PostgreSQL shows the first 1,024 bytes of a statement
/// (`track_activity_query_size`), so `at` has to be in those: a wait for text that comes later never ends well.
///
/// # Panics
///
/// If the database cannot be asked.
pub async fn waiting_at(db: &Db, at: &str) -> u64 {
    count_waiting(db, None, at).await
}

/// [`waiting_at`], and only the connections that get no further until the transaction `hold` ends: those that wait
/// for it, and those that wait behind them, as a request does when a worker came to the same row first. One that
/// waits for such a row because somebody else has it is not counted.
///
/// # Panics
///
/// If the database cannot be asked.
pub async fn waiting_behind(db: &Db, hold: &mut impl Holder, at: &str) -> u64 {
    let holder: Result<i32, sqlx::Error> =
        sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()").fetch_one(hold.connection()).await;
    match holder {
        Ok(holder) => count_waiting(db, Some(holder), at).await,
        Err(error) => panic!("asking a transaction for its backend failed: {}", crate::Error::from(error)),
    }
}

/// A transaction in which a test holds rows that a request is to wait for.
pub trait Holder {
    /// The connection it runs on.
    fn connection(&mut self) -> &mut PgConnection;
}

impl Holder for TenantTx {
    fn connection(&mut self) -> &mut PgConnection {
        &mut self.tx
    }
}

impl Holder for PlatformTx {
    fn connection(&mut self) -> &mut PgConnection {
        &mut self.tx
    }
}

async fn count_waiting(db: &Db, holder: Option<i32>, at: &str) -> u64 {
    let waiting: Result<i64, sqlx::Error> = sqlx::query_scalar(
        "WITH RECURSIVE behind (pid) AS ( \
             SELECT $1::int \
             UNION \
             SELECT w.pid FROM behind AS b JOIN pg_catalog.pg_locks AS w \
               ON NOT w.granted AND b.pid = ANY(pg_catalog.pg_blocking_pids(w.pid)) \
         ) \
         SELECT count(DISTINCT a.pid) \
         FROM pg_catalog.pg_locks AS l JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid \
         WHERE NOT l.granted AND a.datname = current_database() AND a.usename = current_user \
           AND strpos(a.query, $2) > 0 AND ($1::int IS NULL OR a.pid IN (SELECT pid FROM behind))",
    )
    .bind(holder)
    .bind(at)
    .fetch_one(&db.pool)
    .await;
    match waiting {
        Ok(waiting) => u64::try_from(waiting).unwrap_or(0),
        Err(error) => panic!("asking who waits at {at} failed: {}", crate::Error::from(error)),
    }
}
