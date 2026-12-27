//! Signing requests and who may sign, over real sockets (`MT-163`, `MT-164`; `SI-45`, `SI-48`, `SI-50` to `SI-52`).
//!
//! The tool's part is played by `ownrmm_proto::intent`, which is what the tool itself signs with. The tool's own tests are
//! in `ownrmm-cli`.

use std::collections::BTreeMap;

use ownrmm_db::testing::{waiting_at, waiting_for_a_lock};
use ownrmm_db::{Hold, NewDevice, NewEnrollmentToken, Role, TenantScope};
use ownrmm_proto::api::{
    CreatedJobs, CreatedScript, CreatedSigningRequest, SigningRequestInfo, SigningRequestState, TenantSigningInfo,
};
use ownrmm_proto::encoding::{FixedBytes, Id, OsFamily};
use ownrmm_proto::intent::{
    KeyEntry, KeyListDraft, KeyListFile, SecretSalt, SignedRequest, SigningCode, SigningRequest, TrustAnchor,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json;

use super::authority::{RUN_LOCKS_DEVICES, flight, until, until_waiting_at};
use super::client::Reply;
use super::output_stream::step_up;
use super::world::{Account, World, actions, detail_of};
use super::*;
use crate::entropy::new_id;
use crate::ratelimit::Rule;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

pub(super) fn bounds() -> Bounds {
    let roomy = Rule { limit: 100_000, window_ms: 60_000 };
    Bounds { signing_tool: roomy, operator_requests: roomy, ..roomy_bounds() }
}

pub(super) fn key(family: KeyFamily, byte: u8) -> SigningKey {
    SigningKey::from_seed(family, &[byte; 32])
}

/// The file that a root holder's tool writes.
pub(super) fn list_file(tenant: &Id, root: u8, serial: u64, now_ms: u64, keys: &[(u8, &str)]) -> String {
    let root = key(KeyFamily::TenantRoot, root);
    let keys = keys
        .iter()
        .map(|(byte, name)| KeyEntry::for_scripts(&key(KeyFamily::Operator, *byte).public_key(), name))
        .collect();
    let draft =
        KeyListDraft { tenant_id: tenant.clone(), serial, signed_ms: now_ms, expires_ms: now_ms + 90 * DAY_MS, keys };
    let anchor = TrustAnchor::new(tenant.clone(), root.public_key(), serial).expect("an anchor");
    KeyListFile::new(anchor, draft.sign(&root).expect("a list")).expect("a file").to_text().expect("text")
}

/// A tenant with two PCs, one approved script with a public, a secret and an optional secret parameter, and a list with
/// the technician's key.
pub(super) struct Shop {
    pub(super) admin: Account,
    pub(super) tech: Account,
    pub(super) tenant: Id,
    /// Their keys are `key(KeyFamily::Device, 1)` and `2`.
    pub(super) devices: Vec<Id>,
    version: Id,
    pub(super) plain_version: Id,
}

impl Shop {
    /// Its list has the serial 5 and is signed by the root key 1.
    pub(super) async fn open(world: &World) -> Self {
        let admin = world.operator("admin", true).await;
        let tech = world.operator("tech", false).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let devices = vec![device(world, &admin, &tenant, 1).await, device(world, &admin, &tenant, 2).await];
        let parameters = json!([
            { "name": "SERVICE", "type": "string", "required": true, "secret": false },
            { "name": "PASSWORD", "type": "string", "required": true, "secret": true, "max_len": 64 },
            { "name": "TOKEN", "type": "string", "required": false, "secret": true }
        ]);
        let version = signing_script(world, &cookie, &tenant, "With secrets", parameters).await;
        let plain_version = signing_script(world, &cookie, &tenant, "Plain", json!([])).await;
        for id in [&version, &plain_version] {
            approve(world, &admin, &tenant, id, true).await;
        }
        let shop = Self { admin, tech, tenant, devices, version, plain_version };
        let file = list_file(&shop.tenant, 1, 5, world.now_ms(), &[(2, "Tech"), (3, "Bob")]);
        let reply = shop.store(world, &cookie, &file, false).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        shop
    }

    /// One PC more, with the next key and name.
    pub(super) async fn add_device(&mut self, world: &World) {
        let seed = u8::try_from(self.devices.len() + 1).expect("small");
        self.devices.push(device(world, &self.admin, &self.tenant, seed).await);
    }

    pub(super) fn path(&self, rest: &str) -> String {
        format!("/api/v1/tenants/{}/{rest}", self.tenant)
    }

    pub(super) async fn store(&self, world: &World, cookie: &str, file: &str, replace_root: bool) -> Reply {
        let body = json!({ "file": file, "replace_root": replace_root }).to_string();
        world.call("PUT", &self.path("signing"), Some(cookie), Some(&body)).await
    }

    pub(super) fn body(&self, version: &Id, parameters: serde_json::Value) -> String {
        json!({
            "request_id": new_id().expect("an id").as_str(),
            "library": "tenant",
            "script_version_id": version.as_str(),
            "device_ids": self.devices.iter().rev().map(Id::as_str).collect::<Vec<_>>(),
            "parameters": parameters,
            "timeout_s": null,
            "output_cap_bytes": 1000,
            "expires_in_s": 259_200,
        })
        .to_string()
    }

    pub(super) async fn prepare(&self, world: &World, cookie: &str) -> CreatedSigningRequest {
        let body = self.body(&self.version, json!({ "SERVICE": "Spooler" }));
        let reply = world.call("POST", &self.path("signing-requests"), Some(cookie), Some(&body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("a signing request")
    }

    pub(super) async fn state(&self, world: &World, cookie: &str, id: &Id) -> Option<SigningRequestState> {
        let reply = world.call("GET", &self.path(&format!("signing-requests/{id}")), Some(cookie), None).await;
        (reply.status == 200)
            .then(|| serde_json::from_slice::<SigningRequestInfo>(&reply.body).expect("a request").state)
    }

    pub(super) async fn cancel(&self, world: &World, cookie: &str, id: &Id) -> u16 {
        let path = self.path(&format!("signing-requests/{id}/cancel"));
        world.call("POST", &path, Some(cookie), Some("{}")).await.status
    }

    pub(super) async fn run(&self, world: &World, cookie: &str, id: &Id) -> Reply {
        world.call("POST", &self.path(&format!("signing-requests/{id}/run")), Some(cookie), Some("{}")).await
    }
}

async fn device(world: &World, admin: &Account, tenant: &Id, seed: u8) -> Id {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let (site, token) = (new_id().expect("id"), new_id().expect("id"));
    let now_ms = world.now_ms();
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock");
    tx.create_site(&site, &format!("Site {seed}"), now_ms, 500).await.expect("site");
    tx.commit().await.expect("commit");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock");
    let new_token = NewEnrollmentToken {
        id: token.clone(),
        site: site.clone(),
        token_sha256: [seed; 32],
        max_uses: 1,
        created_by: admin.id.clone(),
        created_ms: now_ms,
        expires_ms: now_ms + DAY_MS,
    };
    tx.create_enrollment_token(&new_token, 1_000).await.expect("token");
    tx.commit().await.expect("commit");
    signing_device(world, admin, tenant, &site, &token, seed).await
}

/// A Windows PC with a name and a real public key, which a signing request needs.
pub(super) async fn signing_device(world: &World, admin: &Account, tenant: &Id, site: &Id, token: &Id, seed: u8) -> Id {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let id = new_id().expect("id");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock");
    let made = tx
        .insert_device(&NewDevice {
            id: id.clone(),
            site: site.clone(),
            public_key: key(KeyFamily::Device, seed).public_key().to_bytes(),
            enrollment_token: Some(token.clone()),
            enrolled_ms: world.now_ms(),
            hostname: Some(format!("RECEPTION-{seed}")),
            os_family: Some(OsFamily::Windows),
            os_version: None,
            arch: None,
            agent_version: None,
        })
        .await
        .expect("device");
    assert!(made);
    tx.commit().await.expect("commit");
    id
}

pub(super) async fn signing_script(
    world: &World,
    cookie: &str,
    tenant: &Id,
    name: &str,
    parameters: serde_json::Value,
) -> Id {
    let body = json!({
        "name": name, "description": "", "interpreter": "powershell", "body": "Restart-Service $env:SERVICE",
        "parameters": parameters, "os_families": ["windows"], "timeout_s": 60, "output_cap_bytes": 65_536,
    })
    .to_string();
    let reply = world.call("POST", &format!("/api/v1/tenants/{tenant}/scripts"), Some(cookie), Some(&body)).await;
    assert_eq!(reply.status, 201, "{}", reply.text());
    serde_json::from_slice::<CreatedScript>(&reply.body).expect("a script").version.id
}

pub(super) async fn approve(world: &World, admin: &Account, tenant: &Id, version: &Id, approved: bool) {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock");
    tx.set_tenant_script_version_approval(version, approved, &admin.id, world.now_ms()).await.expect("approval");
    tx.commit().await.expect("commit");
}

pub(super) async fn open(world: &World, code: &str) -> Reply {
    world.call("POST", "/api/v1/signing/open", None, Some(&json!({ "code": code }).to_string())).await
}

pub(super) async fn opened(world: &World, code: &str) -> SigningRequest {
    let reply = open(world, code).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("a request")
}

pub(super) fn secrets() -> BTreeMap<String, String> {
    BTreeMap::from([("PASSWORD".to_owned(), "hunter22-secret".to_owned())])
}

pub(super) fn sign(
    view: &SigningRequest,
    code: &str,
    by: u8,
    at_ms: u64,
    secrets: BTreeMap<String, String>,
) -> SignedRequest {
    let salts: Vec<_> = (0..view.targets.len()).map(|n| SecretSalt(FixedBytes([n as u8 + 1; 32]))).collect();
    let code = SigningCode::parse(code).expect("a code");
    view.sign(&key(KeyFamily::Operator, by), &code, at_ms, secrets, &salts).expect("signed")
}

pub(super) async fn submit(world: &World, signed: &SignedRequest) -> (u16, String) {
    let body = serde_json::to_string(signed).expect("json");
    let reply = world.call("POST", "/api/v1/signing/submit", None, Some(&body)).await;
    (reply.status, if reply.status >= 400 { error_code(&reply) } else { String::new() })
}

#[test]
fn mt_164_a_signed_run_makes_the_jobs_that_were_signed_and_nothing_before_it() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();

        let made = shop.prepare(world, &cookie).await;
        assert_eq!((made.devices, made.code.len()), (2, 9));
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Waiting));
        let reply = shop.run(world, &cookie, &made.id).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (409, "signing_not_signed"));

        // What the tool is shown: everything, and of the secrets only the names.
        let view = opened(world, &made.code.to_lowercase().replace('-', " ")).await;
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Opened));
        assert_eq!((view.request_id.clone(), view.tenant_id.clone()), (made.id.clone(), shop.tenant.clone()));
        assert_eq!(view.env, BTreeMap::from([("SERVICE".to_owned(), "Spooler".to_owned())]));
        let asked: Vec<_> = view.secrets.iter().map(|one| (one.name.as_str(), one.required)).collect();
        assert_eq!(asked, [("PASSWORD", true), ("TOKEN", false)]);
        assert_eq!(
            (view.timeout_s, view.output_cap_bytes, view.body.as_str()),
            (60, 1000, "Restart-Service $env:SERVICE")
        );
        let mut names: Vec<_> =
            view.targets.iter().map(|one| (one.target.hostname.as_str(), one.site.as_str())).collect();
        names.sort_unstable();
        assert_eq!(names, [("RECEPTION-1", "Site 1"), ("RECEPTION-2", "Site 2")]);

        let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
        assert_eq!(submit(world, &signed).await, (204, String::new()));
        assert_eq!(submit(world, &signed).await, (204, String::new()), "the same again, after a lost answer");
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Signed));
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), before, "nothing was made yet");

        let reply = shop.run(world, &cookie, &made.id).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let jobs: CreatedJobs = serde_json::from_slice(&reply.body).expect("jobs");
        assert_eq!(jobs.request_id, made.id);
        for job in &jobs.jobs {
            let target = view.targets.iter().find(|one| one.target.device_id == job.device_id).expect("a target");
            assert_eq!((&job.id, job.expires_ms), (&target.job_id, view.expires_ms));
        }
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert_eq!(actions(&entries[before..]), ["job.create", "job.create"]);
        let key_id = key(KeyFamily::Operator, 2).public_key().key_id();
        for entry in &entries[before..] {
            assert_eq!(detail_of(entry, "signed_by"), Some(key_id.as_str()));
            assert_eq!(entry.entry.detail["secret_env"], Value::Array(vec![Value::Str("PASSWORD".to_owned())]));
        }
        // Run again, by the state and then by the database alone, as after a restart: the same jobs, and no entry.
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Ran));
        for forgotten in [false, true] {
            if forgotten {
                // The jobs are there, so nothing can be cancelled here. The request goes when its time is up.
                assert_eq!(shop.cancel(world, &cookie, &made.id).await, 409);
                world.state().0.clock.advance_ms(30 * 60_000);
                assert_eq!(shop.state(world, &cookie, &made.id).await, None);
            }
            let again: CreatedJobs =
                serde_json::from_slice(&shop.run(world, &cookie, &made.id).await.body).expect("jobs");
            let ids = |jobs: &CreatedJobs| jobs.jobs.iter().map(|job| job.id.clone()).collect::<Vec<_>>();
            assert_eq!(ids(&again), ids(&jobs));
        }
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), before + 2);
        // A code is worth nothing once the jobs are made. Neither secret nor code is in the log or the database.
        assert_eq!(open(world, &made.code).await.status, 404);
        let log = world.server.log.lines().join("\n");
        assert!(!log.contains("hunter22") && !log.contains(&made.code));
        assert!(!world.database.jobs_and_output_contain_substring("hunter22-secret").await);
        assert!(!world.database.audit_contains_substring("hunter22-secret").await);
        owned.stop().await;
    });
}

#[test]
fn mt_164_a_run_whose_commit_waits_is_not_cancelled_and_ends_though_its_browser_has_gone() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let locks = world.database.connect(3).await;
        let made = shop.prepare(world, &cookie).await;
        let view = opened(world, &made.code).await;
        let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
        assert_eq!(submit(world, &signed).await, (204, String::new()));

        let run_path = shop.path(&format!("signing-requests/{}/run", made.id));
        let turns = &world.state().0.turns;
        // A browser that goes before the commit has begun: its run is taken back, and no job is made.
        let scope =
            TenantScope::for_operator(&locks, &shop.admin.id, &shop.tenant).await.expect("read").expect("a role");
        let mut head = scope.begin(&locks).await.expect("a transaction");
        head.lock_tenant(Hold::Shared).await.expect("the tenant");
        // An entry that waits is what takes the chain. It is rolled back below.
        head.audit(ownrmm_db::AuditRecord {
            time_ms: world.now_ms(),
            actor: ownrmm_proto::audit::AuditActor::Operator(shop.admin.id.clone()),
            action: "tenant.test_hold".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        head.lock_audit_chains().await.expect("the chain");
        let running = flight(world, "POST", &run_path, &cookie, Some("{}"));
        // The run has done everything but commit. Before that it can wait for a moment at a device's row, which the
        // server's own worker has while it compiles that device's first policy. A run that goes away there is taken
        // back at once, and nobody sees it.
        until_waiting_at(&locks, "app.audit_chain_heads").await;
        assert_eq!(shop.cancel(world, &cookie, &made.id).await, 409, "its jobs are being made");
        running.abort();
        until("the server has the abandoned transaction", || turns.ending() == 1).await;
        head.rollback().await;
        until("nothing is kept", || turns.ending() == 0).await;
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Signed));

        // The same once more, and this time the commit has begun. It waits to write the audit entries.
        let entries = world.database.hold_audit_entries().await;
        let running = flight(world, "POST", &run_path, &cookie, Some("{}"));
        until("the commit is running and its request waits for it", || turns.committing() == (1, 1)).await;
        assert_eq!(shop.cancel(world, &cookie, &made.id).await, 409, "its jobs are being made");
        // The browser goes, and the commit does not.
        running.abort();
        until("the request has gone and its commit has not", || turns.committing() == (1, 0)).await;
        assert_eq!(shop.cancel(world, &cookie, &made.id).await, 409, "they still are");
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Signed));
        entries.give_back().await;
        until("the commit has its answer", || turns.committing() == (0, 0)).await;
        // It ran, and with that its secrets are gone, though nobody was told.
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Ran));
        assert_eq!(shop.cancel(world, &cookie, &made.id).await, 409, "the jobs are there");
        let jobs: CreatedJobs = serde_json::from_slice(&shop.run(world, &cookie, &made.id).await.body).expect("jobs");
        assert_eq!(jobs.jobs.len(), 2);

        // A run that is refused is counted no more, and its request can be cancelled.
        let made = shop.prepare(world, &cookie).await;
        let view = opened(world, &made.code).await;
        assert_eq!(submit(world, &sign(&view, &made.code, 2, world.now_ms(), secrets())).await.0, 204);
        approve(world, &shop.admin, &shop.tenant, &shop.version, false).await;
        assert!(shop.run(world, &cookie, &made.id).await.status >= 400);
        assert_eq!(shop.cancel(world, &cookie, &made.id).await, 204);
        assert_eq!(shop.state(world, &cookie, &made.id).await, None);
        locks.close().await;
        owned.stop().await;
    });
}

/// The worker that compiles policies has a new device's row for a moment, and a run waits for it there, long before the
/// tenant's chain. The browser may go then too (`P1.16`).
#[test]
fn mt_164_a_run_that_waits_for_a_devices_row_is_taken_back_when_its_browser_has_gone() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let locks = world.database.connect(2).await;
        let made = shop.prepare(world, &cookie).await;
        let view = opened(world, &made.code).await;
        assert_eq!(submit(world, &sign(&view, &made.code, 2, world.now_ms(), secrets())).await.0, 204);
        let turns = &world.state().0.turns;

        let row = world.database.hold_device(&shop.devices[1]).await;
        let running =
            flight(world, "POST", &shop.path(&format!("signing-requests/{}/run", made.id)), &cookie, Some("{}"));
        until_waiting_at(&locks, RUN_LOCKS_DEVICES).await;
        // It waits for a lock, and not where a commit does: a test that counts whoever waits cannot tell the two apart.
        assert!(waiting_for_a_lock(&locks).await >= 1);
        assert_eq!(waiting_at(&locks, "app.audit_chain_heads").await, 0);
        assert_eq!(shop.cancel(world, &cookie, &made.id).await, 409, "its jobs are being made");
        running.abort();
        until("the server has the abandoned transaction", || turns.ending() == 1).await;
        assert!(turns.is_held(&shop.tech.id), "its turn is held until it has ended");
        row.give_back().await;
        until("nothing is kept", || turns.ending() == 0 && !turns.is_held(&shop.tech.id)).await;
        // No job was made, and the request is as it was: it runs, once.
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Signed));
        let jobs: CreatedJobs = serde_json::from_slice(&shop.run(world, &cookie, &made.id).await.body).expect("jobs");
        assert_eq!(jobs.jobs.len(), 2);
        locks.close().await;
        owned.stop().await;
    });
}

#[test]
fn mt_164_signatures_that_do_not_fit_are_not_kept() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let made = shop.prepare(world, &cookie).await;
        let view = opened(world, &made.code).await;
        let now_ms = world.now_ms();
        let good = sign(&view, &made.code, 2, now_ms, secrets());

        let mut other = view.clone();
        other.body = "Get-Date".to_owned();
        let mut swapped = good.clone();
        swapped.signatures.reverse();
        let mut fewer = good.clone();
        fewer.signatures.pop();
        let mut later = good.clone();
        later.signed_ms += 1;
        let mut without_salt = good.clone();
        without_salt.signatures[0].salt = None;
        let mut changed_secret = good.clone();
        changed_secret.secrets.insert("PASSWORD".to_owned(), "another".to_owned());
        let mut hidden_secret = good.clone();
        hidden_secret.secrets.insert("TOKEN".to_owned(), "nobody typed this".to_owned());
        let mut unknown_secret = good.clone();
        unknown_secret.secrets.insert("OTHER".to_owned(), "x".to_owned());
        let mut no_secret = good.clone();
        no_secret.secrets.clear();
        let long = BTreeMap::from([("PASSWORD".to_owned(), "x".repeat(65))]);
        for (what, signed, code) in [
            ("another script", sign(&other, &made.code, 2, now_ms, secrets()), "signing_mismatch"),
            ("in another order", swapped, "signing_mismatch"),
            ("one too few", fewer, "signing_mismatch"),
            ("another time", later, "signing_mismatch"),
            ("no salt", without_salt, "signing_mismatch"),
            ("a changed secret", changed_secret, "signing_mismatch"),
            ("a secret more", hidden_secret, "signing_mismatch"),
            ("a secret nobody asked for", unknown_secret, "signing_secret"),
            ("a secret less", no_secret, "signing_secret"),
            ("a secret that is too long", sign(&view, &made.code, 2, now_ms, long), "signing_secret"),
            ("a key that is not on the list", sign(&view, &made.code, 9, now_ms, secrets()), "signing_key_unknown"),
            ("a clock ahead", sign(&view, &made.code, 2, now_ms + 660_000, secrets()), "signing_clock"),
        ] {
            assert_eq!(submit(world, &signed).await, (400, code.to_owned()), "{what}");
            assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Opened), "{what}");
        }
        assert_eq!(submit(world, &good).await.0, 204);
        // What was accepted is not replaced, not even by another key on the list.
        assert_eq!(submit(world, &sign(&view, &made.code, 3, now_ms, secrets())).await, (404, "not_found".to_owned()));
        owned.stop().await;
    });
}

#[test]
fn mt_164_a_code_is_one_operators_for_a_time_and_every_refusal_is_the_same() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (tech, admin) = (world.session(&shop.tech).await, world.session(&shop.admin).await);
        let made = shop.prepare(world, &tech).await;
        let unknown = open(world, "0000-0000").await;
        assert_eq!((unknown.status, error_code(&unknown).as_str()), (404, "not_found"));
        for text in ["", "K7QF", "K7QF-2MXU", "K7QF-2MXDD", &"0".repeat(33)] {
            assert_eq!(super::client::same_answer(&open(world, text).await, &unknown), Ok(()), "{text}");
        }
        // The request is its operator's alone, a super_admin included, and under its own tenant's path alone.
        assert_eq!(shop.state(world, &admin, &made.id).await, None);
        assert_eq!(shop.run(world, &admin, &made.id).await.status, 404);
        let elsewhere = world.tenant(&admin, "Elsewhere").await;
        world.give(&elsewhere, &shop.admin, &shop.tech, Role::Technician).await;
        let path = format!("/api/v1/tenants/{elsewhere}/signing-requests/{}", made.id);
        assert_eq!(world.call("GET", &path, Some(&tech), None).await.status, 404);

        // An operator who may no longer run a script there: an auditor, nobody, and one who is disabled.
        assert_eq!(open(world, &made.code).await.status, 200);
        let roles = |role: Option<&str>| {
            let body = json!({ "email": shop.tech.email, "role": role }).to_string();
            let (path, admin) = (shop.path("roles"), admin.clone());
            async move { assert_eq!(world.call("PUT", &path, Some(&admin), Some(&body)).await.status, 204) }
        };
        for role in [Some("auditor"), None] {
            roles(role).await;
            assert_eq!(super::client::same_answer(&open(world, &made.code).await, &unknown), Ok(()));
        }
        roles(Some("technician")).await;
        assert_eq!(open(world, &made.code).await.status, 200);

        // The operator's fifth takes the place of the first.
        let tech = world.session(&shop.tech).await;
        let mut later = Vec::new();
        for _ in 0..4 {
            later.push(shop.prepare(world, &tech).await);
        }
        assert_eq!(super::client::same_answer(&open(world, &made.code).await, &unknown), Ok(()));
        assert_eq!(open(world, &later[0].code).await.status, 200);
        // Thirty minutes end them all.
        world.state().0.clock.advance_ms(30 * 60_000);
        for one in &later {
            assert_eq!(super::client::same_answer(&open(world, &one.code).await, &unknown), Ok(()));
        }
        owned.stop().await;
    });
}

#[test]
fn mt_164_what_changed_after_the_signature_stops_the_run() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let signed = |cookie: String| {
            let shop = &shop;
            async move {
                let made = shop.prepare(world, &cookie).await;
                let view = opened(world, &made.code).await;
                assert_eq!(submit(world, &sign(&view, &made.code, 2, world.now_ms(), secrets())).await.0, 204);
                (cookie, made.id)
            }
        };
        let refused = |reply: &Reply, status: u16, code: &str| {
            assert_eq!((reply.status, error_code(reply).as_str()), (status, code), "{}", reply.text());
        };

        // The version loses its approval: the technician may not run it any more.
        let (cookie, id) = signed(world.session(&shop.tech).await).await;
        approve(world, &shop.admin, &shop.tenant, &shop.version, false).await;
        refused(&shop.run(world, &cookie, &id).await, 403, "permission_denied");
        // An administrator may, with a fresh proof. Without one the request stays, and runs when the proof is there.
        let (cookie, id) = signed(world.session(&shop.admin).await).await;
        world.wall().advance_ms(301_000);
        refused(&shop.run(world, &cookie, &id).await, 403, "step_up_required");
        let code = json!({ "totp": world.next_code(&shop.admin) }).to_string();
        assert_eq!(world.call("POST", "/api/v1/session/step-up", Some(&cookie), Some(&code)).await.status, 200);
        assert_eq!(shop.run(world, &cookie, &id).await.status, 201);
        approve(world, &shop.admin, &shop.tenant, &shop.version, true).await;

        // A PC was renamed.
        let (cookie, id) = signed(world.session(&shop.tech).await).await;
        world.database.rename_device(&shop.devices[0], "RECEPTION-9").await;
        refused(&shop.run(world, &cookie, &id).await, 409, "signing_stale");
        world.database.rename_device(&shop.devices[0], "RECEPTION-1").await;

        // The signer was taken off the list: running the already-signed request is `409 signing_stale` (`MT-164`,
        // item 5), while submitting with the removed key remains `400 signing_key_unknown` (`MT-164`, item 4).
        let admin = world.session(&shop.admin).await;
        let file = list_file(&shop.tenant, 1, 6, world.now_ms(), &[(3, "Bob")]);
        assert_eq!(shop.store(world, &admin, &file, false).await.status, 200);
        refused(&shop.run(world, &cookie, &id).await, 409, "signing_stale");
        let fresh = shop.prepare(world, &cookie).await;
        let fresh_view = opened(world, &fresh.code).await;
        assert_eq!(
            submit(world, &sign(&fresh_view, &fresh.code, 2, world.now_ms(), secrets())).await,
            (400, "signing_key_unknown".to_owned())
        );
        let file = list_file(&shop.tenant, 1, 7, world.now_ms(), &[(2, "Tech")]);
        assert_eq!(shop.store(world, &admin, &file, false).await.status, 200);

        // The end that was signed has passed.
        world.wall().advance_ms(4 * DAY_MS);
        let cookie = world.session(&shop.tech).await;
        refused(&shop.run(world, &cookie, &id).await, 409, "signing_stale");
        owned.stop().await;
    });
}

#[test]
fn mt_164_a_request_is_prepared_only_as_a_run_would_be() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let path = shop.path("signing-requests");
        let service = json!({ "SERVICE": "Spooler" });
        let prepare = |body: String| {
            let (path, cookie) = (path.clone(), cookie.clone());
            async move {
                let reply = world.call("POST", &path, Some(&cookie), Some(&body)).await;
                (reply.status, if reply.status >= 400 { error_code(&reply) } else { String::new() })
            }
        };
        // A secret is never sent to be shown: the tool asks for it (`SI-48`).
        let with_secret = json!({ "SERVICE": "Spooler", "PASSWORD": "typed in the browser" });
        assert_eq!(prepare(shop.body(&shop.version, with_secret)).await, (400, "bad_request".to_owned()));
        assert_eq!(prepare(shop.body(&shop.version, json!({}))).await, (400, "bad_request".to_owned()));
        assert_eq!(prepare(shop.body(&new_id().expect("an id"), service.clone())).await, (404, "not_found".to_owned()));
        approve(world, &shop.admin, &shop.tenant, &shop.version, false).await;
        assert_eq!(prepare(shop.body(&shop.version, service.clone())).await, (403, "permission_denied".to_owned()));
        approve(world, &shop.admin, &shop.tenant, &shop.version, true).await;
        assert_eq!(prepare(shop.body(&shop.plain_version, json!({}))).await.0, 201, "a script without a secret");
        // Ninety days later the list is over, and nothing can be signed.
        world.wall().advance_ms(90 * DAY_MS);
        let cookie = world.session(&shop.tech).await;
        let body = shop.body(&shop.plain_version, json!({}));
        let reply = world.call("POST", &path, Some(&cookie), Some(&body)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (409, "signing_no_key_list"));
        owned.stop().await;
    });
}

#[test]
fn mt_163_a_key_list_is_stored_only_when_it_is_newer_and_under_the_same_root() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        let show = || async {
            let reply = world.call("GET", &shop.path("signing"), Some(&cookie), None).await;
            assert_eq!(reply.status, 200);
            // An install takes the trust line from the tool: the server gives none away (`SI-6`).
            assert!(!reply.text().contains("ownrmm-trust"));
            serde_json::from_slice::<TenantSigningInfo>(&reply.body).expect("who may sign")
        };
        let first = show().await;
        let list = first.key_list.clone().expect("a list");
        assert_eq!((first.signed_script_mode, list.serial), (false, 5));
        assert_eq!(list.keys.iter().map(|key| key.name.as_str()).collect::<Vec<_>>(), ["Tech", "Bob"]);
        let entries = || async { world.tenant_audit(&shop.tenant, &shop.admin).await };
        let before = entries().await;
        let last = before.last().expect("an entry");
        assert_eq!(last.entry.action, "tenant.signing_update");
        assert!(!format!("{:?}", last.entry.detail).contains("Bob"), "names are the root holder's text");

        let now_ms = world.now_ms();
        let elsewhere = world.tenant(&cookie, "Elsewhere").await;
        let mut newer_format: serde_json::Value =
            serde_json::from_str(&list_file(&shop.tenant, 1, 9, now_ms, &[])).expect("json");
        newer_format["format"] = json!(2);
        for (what, file, replace, answer) in [
            ("another with its serial", list_file(&shop.tenant, 1, 5, now_ms, &[]), false, (409, "signing_list_old")),
            ("an older one", list_file(&shop.tenant, 1, 4, now_ms, &[(2, "Tech")]), false, (409, "signing_list_old")),
            (
                "another root",
                list_file(&shop.tenant, 7, 99, now_ms, &[(2, "Tech")]),
                false,
                (409, "signing_root_differs"),
            ),
            ("another tenant's", list_file(&elsewhere, 1, 9, now_ms, &[]), false, (400, "signing_list_file")),
            ("from the future", list_file(&shop.tenant, 1, 9, now_ms + DAY_MS, &[]), false, (400, "signing_list_file")),
            ("over", list_file(&shop.tenant, 1, 9, now_ms - 91 * DAY_MS, &[]), false, (400, "signing_list_file")),
            ("another format", newer_format.to_string(), false, (400, "signing_list_file")),
            ("no file", "hello".to_owned(), true, (400, "signing_list_file")),
        ] {
            let reply = shop.store(world, &cookie, &file, replace).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), answer, "{what}");
        }
        assert_eq!(show().await, first);
        assert_eq!(entries().await.len(), before.len());

        // The next one, the same one once more, which writes nothing, and another root when that is what is asked.
        let next = list_file(&shop.tenant, 1, 6, now_ms, &[(2, "Tech")]);
        assert_eq!(shop.store(world, &cookie, &next, false).await.status, 200);
        assert_eq!(shop.store(world, &cookie, &next, false).await.status, 200);
        assert_eq!(entries().await.len(), before.len() + 1);
        let other_root = list_file(&shop.tenant, 7, 1, now_ms, &[(2, "Tech")]);
        assert_eq!(shop.store(world, &cookie, &other_root, true).await.status, 200);
        let entries = entries().await;
        assert_eq!(entries.len(), before.len() + 2);
        assert_eq!(entries.last().expect("an entry").entry.detail["root_replaced"], Value::Bool(true));
        assert_eq!(show().await.key_list.expect("a list").serial, 1);
        // It always takes a fresh proof (MT-71).
        world.wall().advance_ms(301_000);
        let reply = shop.store(world, &cookie, &next, true).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_required"));
        owned.stop().await;
    });
}

#[test]
fn mt_164_the_tools_requests_are_limited_and_carry_the_origin() {
    ownrmm_db::testing::run(async {
        let Some(owned) =
            World::start(Bounds { operator_requests: bounds().operator_requests, ..roomy_bounds() }).await
        else {
            return;
        };
        let world = &owned;
        for _ in 0..20 {
            assert_eq!(open(world, "0000-0000").await.status, 404);
        }
        let reply = open(world, "0000-0000").await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (429, "rate_limited"));
        owned.stop().await;
    });
}

/// A one-off script for the shop's two PCs, as the console asks for it.
fn one_off(shop: &Shop) -> serde_json::Value {
    json!({
        "device_ids": shop.devices.iter().map(Id::as_str).collect::<Vec<_>>(),
        "interpreter": "powershell",
        "body": "Get-Content -; Write-Output marker-one-off",
        "args": [],
        "env": { "SERVICE": "Spooler" },
        "secret_env": ["PASSWORD"],
        "stdin": "bGluZQ",
        "timeout_s": 77,
        "output_cap_bytes": 1000,
        "expires_in_s": 259_200,
    })
}

async fn prepare_one_off(world: &World, shop: &Shop, cookie: &str, body: &serde_json::Value) -> Reply {
    world.call("POST", &shop.path("signing-requests/ad-hoc"), Some(cookie), Some(&body.to_string())).await
}

#[test]
fn mt_168_a_one_off_script_is_signed_without_a_library() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        let reply = world.call("GET", &shop.path("scripts"), Some(&cookie), None).await;
        let library = reply.text();
        let before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();

        let reply = prepare_one_off(world, &shop, &cookie, &one_off(&shop)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        let made: CreatedSigningRequest = serde_json::from_slice(&reply.body).expect("a signing request");

        // The tool is shown all of it, and of the secret its name.
        let view = opened(world, &made.code).await;
        assert_eq!(view.body, "Get-Content -; Write-Output marker-one-off");
        assert_eq!(view.env, BTreeMap::from([("SERVICE".to_owned(), "Spooler".to_owned())]));
        assert_eq!(view.stdin.as_ref().map(|stdin| stdin.0.as_slice()), Some(b"line".as_slice()));
        assert_eq!((view.timeout_s, view.output_cap_bytes, view.targets.len()), (77, 1000, 2));
        let asked: Vec<_> = view.secrets.iter().map(|one| (one.name.as_str(), one.required)).collect();
        assert_eq!(asked, [("PASSWORD", true)]);

        // A secret that the job could not carry is refused at the hand-in.
        let secret = |name: &str, value: String| BTreeMap::from([(name.to_owned(), value)]);
        for wrong in [secret("PASSWORD", "x".repeat(4097)), secret("OTHER", "x".to_owned()), BTreeMap::new()] {
            let mut signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
            signed.secrets = wrong;
            assert_eq!(submit(world, &signed).await, (400, "signing_secret".to_owned()));
        }
        let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
        assert_eq!(submit(world, &signed).await, (204, String::new()));

        // MT-71, MT-168: running asks for a fresh proof again. Looking does not.
        world.wall().advance_ms(301_000);
        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&cookie), Some("{}")).await.status, 204);
        assert_eq!(shop.state(world, &cookie, &made.id).await, Some(SigningRequestState::Signed));
        let reply = shop.run(world, &cookie, &made.id).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_required"));
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), before);
        step_up(world, &shop.admin, &cookie).await;
        let reply = shop.run(world, &cookie, &made.id).await;
        assert_eq!(reply.status, 201, "{}", reply.text());

        // The jobs are ad-hoc jobs, with the record that an unsigned one leaves and the signer beside it.
        let jobs: CreatedJobs = serde_json::from_slice(&reply.body).expect("jobs");
        assert_eq!(jobs.jobs.len(), 2);
        for job in &jobs.jobs {
            assert_eq!((&job.tenant_script_version_id, &job.global_script_version_id), (&None, &None));
        }
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        let entries: Vec<_> = entries.iter().filter(|one| one.entry.action == "job.create").collect();
        assert_eq!(entries.len(), 2);
        let mut unsigned = one_off(&shop);
        unsigned["request_id"] = json!(new_id().expect("an id").as_str());
        unsigned["env"]["PASSWORD"] = json!("hunter22-secret");
        let path = shop.path("jobs/ad-hoc");
        assert_eq!(world.call("POST", &path, Some(&cookie), Some(&unsigned.to_string())).await.status, 201);
        let all = world.tenant_audit(&shop.tenant, &shop.admin).await;
        let plain = &all.last().expect("an entry").entry.detail;
        let key_id = key(KeyFamily::Operator, 2).public_key().key_id();
        for entry in entries {
            assert_eq!(detail_of(entry, "signed_by"), Some(key_id.as_str()));
            assert_eq!(entry.entry.detail.get("ad_hoc"), Some(&Value::Bool(true)));
            let mut members: Vec<_> = entry.entry.detail.keys().collect();
            members.retain(|name| *name != "signed_by");
            assert_eq!(members, plain.keys().collect::<Vec<_>>());
            for same in ["args", "body_sha256", "env", "interpreter", "output_cap_bytes", "secret_env", "timeout_s"] {
                assert_eq!(entry.entry.detail[same], plain[same], "{same}");
            }
        }
        // After a restart, the database alone answers with the same jobs (MT-164, item 5).
        world.state().0.clock.advance_ms(30 * 60_000);
        let again: CreatedJobs = serde_json::from_slice(&shop.run(world, &cookie, &made.id).await.body).expect("jobs");
        assert_eq!(again.jobs.len(), 2);
        assert!(again.jobs.iter().all(|job| jobs.jobs.iter().any(|one| one.id == job.id)));

        // It is in no library, and neither the text nor the secret is in the log.
        assert_eq!(world.call("GET", &shop.path("scripts"), Some(&cookie), None).await.text(), library);
        let log = world.server.log.lines().join("\n");
        assert!(!log.contains("marker-one-off") && !log.contains("hunter22"));
        assert!(!world.database.audit_contains_substring("hunter22-secret").await);
        owned.stop().await;
    });
}

#[test]
fn mt_168_who_may_not_run_a_one_off_script_cannot_sign_or_run_one_either() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.tech).await;
        let refused = |reply: &Reply| (reply.status, error_code(reply));
        let reply = prepare_one_off(world, &shop, &cookie, &one_off(&shop)).await;
        assert_eq!(refused(&reply), (403, "permission_denied".to_owned()));

        // An administrator who becomes a technician while the request waits, before and after the signatures.
        for signed_before in [false, true] {
            world.give(&shop.tenant, &shop.admin, &shop.tech, Role::TenantAdmin).await;
            let cookie = world.session(&shop.tech).await;
            let reply = prepare_one_off(world, &shop, &cookie, &one_off(&shop)).await;
            assert_eq!(reply.status, 201, "{}", reply.text());
            let made: CreatedSigningRequest = serde_json::from_slice(&reply.body).expect("a signing request");
            let view = opened(world, &made.code).await;
            let signed = sign(&view, &made.code, 2, world.now_ms(), secrets());
            if signed_before {
                assert_eq!(submit(world, &signed).await.0, 204);
            }
            world.give(&shop.tenant, &shop.admin, &shop.tech, Role::Technician).await;
            assert_eq!(open(world, &made.code).await.status, 404);
            assert_eq!(submit(world, &signed).await.0, 404);
            let cookie = world.session(&shop.tech).await;
            let reply = shop.run(world, &cookie, &made.id).await;
            let expected = if signed_before { (403, "permission_denied") } else { (409, "signing_not_signed") };
            assert_eq!(refused(&reply), (expected.0, expected.1.to_owned()));
        }
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert!(!actions(&entries).contains(&"job.create"));
        owned.stop().await;
    });
}

#[test]
fn mt_168_a_one_off_request_is_prepared_only_as_a_run_would_be_and_holds_no_secret() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        type Change = fn(&mut serde_json::Value);
        let wrong: [(&str, Change); 14] = [
            ("a secret's value", |body| body["env"]["PASSWORD"] = json!("hunter22-secret")),
            ("a request_id", |body| body["request_id"] = json!("77777777-7777-4777-8777-777777777771")),
            ("a secret twice", |body| body["secret_env"] = json!(["PASSWORD", "PASSWORD"])),
            ("a reserved secret", |body| body["secret_env"] = json!(["PATH"])),
            ("a secret with no name", |body| body["secret_env"] = json!([""])),
            ("names that Windows cannot tell apart", |body| body["secret_env"] = json!(["service"])),
            ("too many names", |body| {
                body["secret_env"] = json!((0..64).map(|n| format!("S{n}")).collect::<Vec<_>>());
            }),
            ("a reserved parameter", |body| body["env"] = json!({ "PATH": "x" })),
            ("arguments for PowerShell", |body| body["args"] = json!(["one"])),
            ("no device", |body| body["device_ids"] = json!([])),
            ("no time", |body| body["timeout_s"] = json!(0)),
            ("a NUL", |body| body["body"] = json!("a\u{0}b")),
            ("a text that is too long", |body| body["body"] = json!("x".repeat(262_145))),
            ("a standard input that is none", |body| body["stdin"] = json!("***")),
        ];
        for (what, change) in wrong {
            let mut body = one_off(&shop);
            change(&mut body);
            let reply = prepare_one_off(world, &shop, &cookie, &body).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "{what}");
        }
        let mut stranger = one_off(&shop);
        stranger["device_ids"] = json!(["77777777-7777-4777-8777-777777777771"]);
        assert_eq!(prepare_one_off(world, &shop, &cookie, &stranger).await.status, 404);
        // Names of secrets that the audit entry cannot hold beside a parameter: as the unsigned route says too, at once.
        let mut names = one_off(&shop);
        names["env"] = json!((0..15).map(|n| (format!("E{n}"), "\\".repeat(2_000))).collect::<BTreeMap<_, _>>());
        names["secret_env"] = json!((0..45).map(|n| format!("S{n}_{}", "N".repeat(123))).collect::<Vec<_>>());
        let status = prepare_one_off(world, &shop, &cookie, &names).await.status;
        assert_eq!(status, 400);
        names["secret_env"] = json!(["PASSWORD"]);
        assert_eq!(prepare_one_off(world, &shop, &cookie, &names).await.status, 201, "without them it fits");
        owned.stop().await;
    });
}

#[test]
fn pr_203_mt_168_a_text_that_fits_only_without_a_signature_is_refused_before_one() {
    ownrmm_db::testing::run(async {
        let frame = ownrmm_proto::intent::SIGNED_OFFER_BYTES + 20_000;
        let Some(owned) = World::start(Bounds { channel_frame_bytes_to_agent: frame, ..bounds() }).await else {
            return;
        };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        // A text that fits a frame only without a statement beside it.
        let mut long = one_off(&shop);
        long["body"] = json!("x".repeat(25_000));
        assert_eq!(prepare_one_off(world, &shop, &cookie, &long).await.status, 400);
        long["request_id"] = json!(new_id().expect("an id").as_str());
        long["env"]["PASSWORD"] = json!("x");
        let path = shop.path("jobs/ad-hoc");
        assert_eq!(world.call("POST", &path, Some(&cookie), Some(&long.to_string())).await.status, 201);
        owned.stop().await;
    });
}
