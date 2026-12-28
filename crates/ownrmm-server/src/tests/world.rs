//! A server on a real database with operators in it: what the sign-in and permission tests start from.
//!
//! Operators are made as `ownrmm-cli bootstrap` makes the first one, through `ownrmm-db`, with a password and
//! a sealed TOTP seed. Everything else a test does goes through the server's sockets, as the reverse proxy
//! would send it.

use std::time::Instant;

use ownrmm_db::credentials::{PasswordHash, PasswordParams, SealedPlace, SealingKeys, TotpSeed};
use ownrmm_db::platform::{NewOperator, PlatformTx};
use ownrmm_db::testing::TestDatabase;
use ownrmm_db::{Db, Role, TenantScope};
use ownrmm_proto::audit::StoredEntry;
use ownrmm_proto::encoding::Id;

use super::client::Payload;
use super::*;
use crate::entropy::{Wall, new_id};
use crate::state::AppState;

/// The parameters the fixtures' passwords are hashed with. A stored hash names its own, so the server checks
/// each at this cost whatever its own setting is.
const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

/// An operator a test made, with the secrets only that operator would hold.
#[derive(Debug, Clone)]
pub(crate) struct Account {
    pub(crate) id: Id,
    pub(crate) email: String,
    pub(crate) password: String,
    pub(crate) seed: TotpSeed,
}

pub(crate) struct World {
    pub(crate) database: TestDatabase,
    pub(crate) server: TestServer,
    /// A pool of the test's own, as the web role, for what `ownrmm-cli` or an earlier request would have done.
    pub(crate) db: Db,
}

impl World {
    /// `None` when no test database is configured: the test then returns at once.
    pub(crate) async fn start(bounds: Bounds) -> Option<Self> {
        Self::start_on_both(bounds, Vec::new(), Vec::new()).await
    }

    /// [`World::start`], with a test's own routes on each listener besides the real ones.
    pub(crate) async fn start_on_both(bounds: Bounds, agent: Vec<Route>, operator: Vec<Route>) -> Option<Self> {
        let database = TestDatabase::create().await?;
        let server = TestServer::start_on_both(bounds, &database.web_url(), agent, operator).await;
        let db = database.connect(2).await;
        Some(Self { database, server, db })
    }

    /// [`World::start`], with a server whose pool holds `pool_size` connections. A request that waits for a
    /// row holds one while it waits, and the gate needs one for every request that arrives: a test that
    /// parks `n` requests at rows asks for `n + 2`. One operator's requests wait for each other in the
    /// server's memory and hold one connection between them, however many they are (`crate::turns`).
    pub(crate) async fn start_with_pool(bounds: Bounds, pool_size: u32) -> Option<Self> {
        Self::start_limited(bounds, pool_size, None).await
    }

    /// [`World::start_with_pool`], in a database whose web role has a statement limit of
    /// `statement_limit_ms`, set before the server or the world opens a connection: every connection has
    /// the limit it was opened with.
    pub(crate) async fn start_limited(bounds: Bounds, pool_size: u32, statement_limit_ms: Option<u64>) -> Option<Self> {
        let database = TestDatabase::create().await?;
        if let Some(ms) = statement_limit_ms {
            database.limit_web_statements(ms).await;
        }
        let url = database.web_url();
        let server = TestServer::start_sized(bounds, &url, pool_size, Vec::new(), Vec::new()).await;
        let db = database.connect(2).await;
        Some(Self { database, server, db })
    }

    /// How many passes the delivery worker has finished: what [`World::until_delivery_woken`] counts from.
    pub(crate) fn delivery_passes(&self) -> u64 {
        self.state().0.delivery.sweeps_completed()
    }

    /// Waits until the delivery worker has made a pass since `before` (`AL-29.2`). A test that calls it gives
    /// `delivery_sweep_interval` an hour, so that only a wake-up causes one. It counts passes and does not look
    /// at the alert: a sign-in moves this server's clock ahead of PostgreSQL's, by which the alert is not due yet.
    pub(crate) async fn until_delivery_woken(&self, before: u64, kind: &str) {
        let started = Instant::now();
        while self.delivery_passes() == before {
            assert!(started.elapsed() < Duration::from_secs(5), "AL-29.2: a new {kind} alert woke no delivery pass");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// [`World::start`], with a console at another origin than [`ORIGIN`].
    pub(crate) async fn start_at_origin(bounds: Bounds, origin: &str) -> Option<Self> {
        let database = TestDatabase::create().await?;
        let config = config_at(origin, &database.web_url(), POOL);
        let server = TestServer::start_configured(&config, bounds, Vec::new(), Vec::new()).await;
        let db = database.connect(2).await;
        Some(Self { database, server, db })
    }

    /// [`World::start`], with a server whose release store is this folder and that takes these keys for the owner's
    /// (`PR-210`).
    pub(crate) async fn start_with_releases(
        bounds: Bounds,
        store: std::path::PathBuf,
        keys: Vec<ownrmm_proto::sign::PublicKey>,
    ) -> Option<Self> {
        let database = TestDatabase::create().await?;
        Some(Self::start_on_database_with_releases(database, bounds, store, keys).await)
    }

    /// Starts a server with a release store on an already-created (and migrated) [`TestDatabase`].
    pub(crate) async fn start_on_database_with_releases(
        database: TestDatabase,
        bounds: Bounds,
        store: std::path::PathBuf,
        keys: Vec<ownrmm_proto::sign::PublicKey>,
    ) -> Self {
        let config = Config { release_dir: Some(store), release_keys: keys, ..config(&database.web_url(), POOL) };
        let server = TestServer::start_configured(&config, bounds, Vec::new(), Vec::new()).await;
        let db = database.connect(2).await;
        Self { database, server, db }
    }

    /// Stops the server and starts another one on the same database and release store. Its clock goes on where this one was.
    pub(crate) async fn restart_with_releases(
        self,
        bounds: Bounds,
        store: std::path::PathBuf,
        keys: Vec<ownrmm_proto::sign::PublicKey>,
    ) -> Self {
        let Self { database, server, db } = self;
        let before_ms = server.running.state.0.wall.now_ms();
        assert!(server.stop().await);
        let config = Config { release_dir: Some(store), release_keys: keys, ..config(&database.web_url(), POOL) };
        let server = TestServer::start_configured(&config, bounds, Vec::new(), Vec::new()).await;
        let wall = &server.running.state.0.wall;
        wall.advance_ms(before_ms.saturating_sub(wall.now_ms()));
        Self { database, server, db }
    }

    pub(crate) fn state(&self) -> &AppState {
        &self.server.running.state
    }

    pub(crate) fn wall(&self) -> &Wall {
        &self.state().0.wall
    }

    pub(crate) fn now_ms(&self) -> u64 {
        self.wall().now_ms()
    }

    /// Makes an operator with a password and a confirmed TOTP seed.
    pub(crate) async fn operator(&self, name: &str, is_super_admin: bool) -> Account {
        let account = Account {
            id: new_id().expect("an identifier"),
            email: format!("{name}@example.test"),
            password: format!("{name}: a long password"),
            seed: TotpSeed::new(crate::entropy::random_bytes().expect("random bytes")),
        };
        let keys = SealingKeys::parse(SEALING_KEYS).expect("sealing keys");
        let nonce = crate::entropy::random_bytes().expect("random bytes");
        let sealed =
            keys.seal(SealedPlace::OperatorTotpSeed, &account.id, nonce, account.seed.bytes()).expect("sealed");
        let salt = crate::entropy::random_bytes().expect("random bytes");
        let hash = PasswordHash::create(account.password.as_bytes(), salt, QUICK).expect("a hash");
        let now_ms = self.now_ms();
        let mut tx = PlatformTx::begin(&self.db).await.expect("a transaction");
        tx.create_operator(&NewOperator {
            id: account.id.clone(),
            email: account.email.clone(),
            display_name: name.to_owned(),
            is_super_admin,
            created_ms: now_ms,
        })
        .await
        .expect("an operator");
        tx.set_password(&account.id, &hash, now_ms).await.expect("a password");
        tx.set_totp(&account.id, &sealed, true, now_ms).await.expect("a seed");
        tx.commit().await.expect("a commit");
        account
    }

    /// The code the operator's authenticator shows now.
    pub(crate) fn code(&self, account: &Account) -> String {
        account.seed.code_text_at(TotpSeed::step_at(self.now_ms()))
    }

    /// Moves the clock one TOTP step on and returns the code of the new step: a code is accepted once, so a
    /// test that proves a second factor twice needs a later one the second time.
    pub(crate) fn next_code(&self, account: &Account) -> String {
        self.wall().advance_ms(30_000);
        self.code(account)
    }

    /// A request as the proxy sends it from the console: marked, from `CLIENT`, with the operator origin on
    /// a method that needs it, a session cookie if given, and a JSON body if given.
    pub(crate) fn build(method: &str, path: &str, cookie: Option<&str>, body: Option<&str>) -> Request {
        let mut built = request(method, path);
        if !matches!(method, "GET" | "HEAD") {
            built = built.origin(ORIGIN);
        }
        if let Some(cookie) = cookie {
            built = built.header("cookie", cookie);
        }
        if let Some(body) = body {
            built = built.header("content-type", "application/json").payload(Payload::Sized(body.as_bytes().to_vec()));
        }
        built
    }

    pub(crate) async fn call(&self, method: &str, path: &str, cookie: Option<&str>, body: Option<&str>) -> Reply {
        self.server.via_proxy(Listener::Operator, Self::build(method, path, cookie, body)).await
    }

    pub(crate) fn sign_in_body(account: &Account, password: &str, code: &str) -> String {
        serde_json::json!({ "email": account.email, "password": password, "totp": code }).to_string()
    }

    /// One sign-in attempt with the account's own password and the code its authenticator shows after the
    /// clock has moved one step.
    pub(crate) async fn sign_in(&self, account: &Account) -> Reply {
        let code = self.next_code(account);
        self.call("POST", "/api/v1/session", None, Some(&Self::sign_in_body(account, &account.password, &code))).await
    }

    /// Signs in and returns what a browser would send back: the `cookie` header's value.
    pub(crate) async fn session(&self, account: &Account) -> String {
        let reply = self.sign_in(account).await;
        assert_eq!(reply.status, 200, "{} signs in: {}", account.email, reply.text());
        cookie_of(&reply)
    }

    /// Creates a tenant as a `super_admin` would, through the API, opting out of signed-script mode so
    /// legacy tests can exercise unsigned scripts, rules, and terminals (`MT-277`).
    pub(crate) async fn tenant(&self, admin_cookie: &str, name: &str) -> Id {
        let body = serde_json::json!({ "name": name, "signed_script_mode": false }).to_string();
        let reply = self.call("POST", "/api/v1/tenants", Some(admin_cookie), Some(&body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let created: ownrmm_proto::api::TenantInfo = serde_json::from_slice(&reply.body).expect("a tenant");
        created.id
    }

    /// Creates a tenant with default settings (`signed_script_mode` omitted -> `true`, `MT-277`).
    pub(crate) async fn tenant_default(&self, admin_cookie: &str, name: &str) -> ownrmm_proto::api::TenantInfo {
        let body = serde_json::json!({ "name": name }).to_string();
        let reply = self.call("POST", "/api/v1/tenants", Some(admin_cookie), Some(&body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("a tenant")
    }

    /// Gives a role as an earlier request by `by` would have, without going through the API.
    pub(crate) async fn give(&self, tenant: &Id, by: &Account, to: &Account, role: Role) {
        let scope = TenantScope::for_operator(&self.db, &by.id, tenant).await.expect("the lookup").expect("a scope");
        let mut tx = scope.begin(&self.db).await.expect("a transaction");
        let row = new_id().expect("an identifier");
        tx.set_operator_role(&row, &to.id, role, &by.id, self.now_ms()).await.expect("a role");
        tx.commit().await.expect("a commit");
    }

    /// Every entry of the platform's audit chain.
    pub(crate) async fn platform_audit(&self) -> Vec<StoredEntry> {
        let mut tx = PlatformTx::begin(&self.db).await.expect("a transaction");
        tx.audit_entries(0, 500).await.expect("the entries")
    }

    /// Every entry of one tenant's audit chain, read as `reader`, who must be able to open it.
    pub(crate) async fn tenant_audit(&self, tenant: &Id, reader: &Account) -> Vec<StoredEntry> {
        let scope =
            TenantScope::for_operator(&self.db, &reader.id, tenant).await.expect("the lookup").expect("a scope");
        let mut tx = scope.begin(&self.db).await.expect("a transaction");
        tx.audit_entries(0, 500).await.expect("the entries")
    }

    /// Stops the current server instance cleanly and starts a fresh server on the same database with
    /// `bounds` and `builtins` (testing release upgrades, downgrades, and sweep stop/resume; `MT-121`, `MT-122`).
    pub(crate) async fn restart_with_builtins(self, bounds: Bounds, builtins: ownrmm_policy::DefenderBuiltins) -> Self {
        let Self { database, server, db } = self;
        let prev_now_ms = server.running.state.0.wall.now_ms();
        assert!(server.stop().await);
        let (log, captured) = Log::captured();
        let cfg = config(&database.web_url(), POOL);
        let running = crate::serve::start_with_builtins(&cfg, bounds, builtins, log).await.expect("restart server");
        let cur_now_ms = running.state.0.wall.now_ms();
        if prev_now_ms > cur_now_ms {
            running.state.0.wall.advance_ms(prev_now_ms - cur_now_ms);
        }
        Self { database, server: TestServer { running, log: captured }, db }
    }

    pub(crate) async fn stop(self) {
        let Self { database, server, db } = self;
        db.close().await;
        assert!(server.stop().await);
        database.destroy().await;
    }
}

/// The `cookie` header a browser sends after a response that set the session cookie.
pub(crate) fn cookie_of(reply: &Reply) -> String {
    let set = reply.header("set-cookie").expect("a set-cookie header");
    set.split(';').next().expect("a name and a value").to_owned()
}

/// The actions of a chain's entries, in order.
pub(crate) fn actions(entries: &[StoredEntry]) -> Vec<&str> {
    entries.iter().map(|stored| stored.entry.action.as_str()).collect()
}

/// One member of an entry's detail, as text.
pub(crate) fn detail_of<'a>(stored: &'a StoredEntry, name: &str) -> Option<&'a str> {
    match stored.entry.detail.get(name) {
        Some(ownrmm_proto::json::Value::Str(text)) => Some(text),
        _ => None,
    }
}
