//! Policies of the family `windows_update` over real sockets, and both families in one compiled policy (`P3.2b2`;
//! `docs/spec/multi-tenancy.md`, `MT-114`, `MT-117`, `MT-186`; `docs/spec/patching.md`, `WU-58`, `WU-119`, `WU-126`, `WU-127`).

use std::collections::BTreeMap;
use std::time::Duration;

use ownrmm_db::platform::PlatformTx;
use ownrmm_db::{GLOBAL_UPDATE_DECISIONS, Hold, NewDecision, PolicyTarget, Role, SetDecision, TenantScope};
use ownrmm_proto::api::{
    DeviceEffectivePolicy, DevicePlacementResponse, DeviceRing, GlobalPolicyPreviewResponse,
    GlobalPolicyUpdateResponse, Page, PolicyAssignmentInfo, PolicyAssignmentResponse, PolicyInfo,
    PolicyPreviewResponse, PolicyUpdateResponse, TagUpdateResponse, WindowsUpdateWarning,
};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    ApprovalLimit, CompiledPolicyDocument, DEFENDER_FAMILY, UpdateDecision, UpdateKey, WINDOWS_UPDATE_FAMILY,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::{Value as Json, json};

use super::authority::until;
use super::channel::{ClientWsEvent, TestWsClient, sample_hello};
use super::client::Reply;
use super::policy_authoring::{create_site, create_tag, enroll_via_api};
use super::world::{Account, World};
use super::*;
use crate::entropy::new_id;
use crate::policy::compile_from_cascade;
use crate::recompiler::run_recompile_sweep_once;
use crate::state::Listener;

/// A tenant with an administrator, and a session with a fresh proof.
pub(super) struct Desk {
    pub(super) world: World,
    pub(super) admin: Account,
    pub(super) owner: Account,
    pub(super) admin_cookie: String,
    pub(super) cookie: String,
    pub(super) tenant: Id,
}

impl Desk {
    async fn open() -> Option<Self> {
        Self::open_with(roomy_bounds()).await
    }

    pub(super) async fn open_with(bounds: Bounds) -> Option<Self> {
        let bounds = Bounds { policy_set_min_interval: Duration::from_millis(1), ..bounds };
        let world = World::start(bounds).await?;
        let admin = world.operator("patch-admin", true).await;
        let owner = world.operator("patch-owner", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Patched Clinic").await;
        world.give(&tenant, &admin, &owner, Role::TenantAdmin).await;
        let cookie = world.session(&owner).await;
        Some(Self { world, admin, owner, admin_cookie, cookie, tenant })
    }

    /// A session of the tenant's administrator whose proof is old, and a new fresh one beside it.
    async fn stale(&mut self) -> String {
        let stale = self.world.session(&self.owner).await;
        self.world.wall().advance_ms(300_000);
        self.cookie = self.world.session(&self.owner).await;
        self.admin_cookie = self.world.session(&self.admin).await;
        stale
    }

    pub(super) async fn send(&self, method: &str, path: &str, cookie: &str, body: Option<&Json>) -> Reply {
        let path = format!("/api/v1/tenants/{}/{path}", self.tenant);
        self.world.call(method, &path, Some(cookie), body.map(Json::to_string).as_deref()).await
    }

    pub(super) async fn ok<T: serde::de::DeserializeOwned>(&self, method: &str, path: &str, body: &Json) -> T {
        let reply = self.send(method, path, &self.cookie, Some(body)).await;
        assert!((200..300).contains(&reply.status), "{method} {path}: {} {}", reply.status, reply.text());
        serde_json::from_slice(&reply.body).expect("the answer")
    }

    pub(super) async fn policy(&self, family: &str, name: &str, document: Json) -> PolicyInfo {
        self.ok("POST", "policies", &json!({ "family": family, "name": name, "document": document })).await
    }

    pub(super) async fn assign(&self, policy: &PolicyInfo, target: Json) -> PolicyAssignmentResponse {
        self.ok("PUT", "policy-assignments", &assignment(policy, target)).await
    }

    async fn preview(&self, body: Json) -> PolicyPreviewResponse {
        self.ok("POST", "policies/preview", &body).await
    }

    async fn preview_with(&self, cookie: &str, body: Json) -> PolicyPreviewResponse {
        let reply = self.send("POST", "policies/preview", cookie, Some(&body)).await;
        assert_eq!(reply.status, 200, "POST policies/preview: {} {}", reply.status, reply.text());
        serde_json::from_slice(&reply.body).expect("the preview")
    }

    pub(super) async fn place(&self, device: &Id, site: &Id, ring: &str, tags: &[&Id]) -> Reply {
        self.send("PUT", &format!("devices/{device}/placement"), &self.cookie, Some(&placement(site, ring, tags))).await
    }

    /// Puts decisions into force without a route, and compiles nobody.
    pub(super) async fn decide_all(
        &self,
        target: &PolicyTarget,
        keys: impl Iterator<Item = u32>,
        decision: UpdateDecision,
    ) {
        let scope = self.scope().await;
        let mut tx = scope.begin(&self.world.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("the tenant"), Some(false));
        for number in keys {
            let (id, key, by, now_ms) = (new_id().expect("an id"), kb(number), &self.owner.id, self.world.now_ms());
            let new = NewDecision { id: &id, key: &key, decision, locked: false, reason: "A test", by, now_ms };
            let set = tx.set_update_decision(target, &new, 10_000).await.expect("a decision");
            assert!(matches!(set, SetDecision::Set { .. }));
        }
        tx.commit().await.expect("commit");
    }

    async fn decide(&self, target: &PolicyTarget, number: u32, decision: UpdateDecision) {
        self.decide_all(target, std::iter::once(number), decision).await;
    }

    pub(super) async fn scope(&self) -> TenantScope {
        TenantScope::for_operator(&self.world.db, &self.owner.id, &self.tenant).await.expect("scope").expect("a role")
    }

    /// The document that is stored for a device, and the one that a `hello` or the sweep would make of the rows now.
    pub(super) async fn stored_and_made(&self, device: &Id) -> (Vec<u8>, Vec<u8>) {
        let mut tx = self.scope().await.begin(&self.world.db).await.expect("begin");
        let stored = tx.device_policy_delivery_state(device).await.expect("state").expect("a device");
        let cascade = tx.load_device_policy_cascade(device).await.expect("rows").expect("a device");
        let made = compile_from_cascade(&cascade, &self.tenant).expect("compiles");
        (stored.compiled.expect("compiled").document, made.compiled.canonical_bytes)
    }

    /// The version and the hash of the policy that is stored for a device.
    pub(super) async fn stored_and_kept(&self, device: &Id) -> (u64, [u8; 32]) {
        let mut tx = self.scope().await.begin(&self.world.db).await.expect("begin");
        let stored = tx.device_policy_delivery_state(device).await.expect("state").expect("a device");
        let compiled = stored.compiled.expect("compiled");
        (compiled.version, compiled.sha256)
    }

    /// Lets the sweep run until a device has the policy that it should have, and gives its bytes.
    ///
    /// One pass is not enough. The server's own worker looks by itself, several times in the minute after a change
    /// (`MT-122`, item 7). A device that it has just claimed is under its lease, so the test's pass finds nothing to do while
    /// the worker still compiles. Nothing here ends a lease: a device that is left behind stays so for five minutes, and this
    /// fails long before.
    async fn swept(&self, device: &Id) -> Vec<u8> {
        let (_stop, stop) = tokio::sync::watch::channel(false);
        let since = std::time::Instant::now();
        loop {
            let swept = run_recompile_sweep_once(&self.world.state().0, &stop).await.expect("a pass");
            assert_eq!((swept.limit_overflowed, swept.errors), (0, 0), "{swept:?}");
            let (stored, made) = self.stored_and_made(device).await;
            if stored == made {
                return stored;
            }
            assert!(since.elapsed() < Duration::from_secs(30), "the device misses what it should have");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub(super) async fn connect(&self, device: &Id, key: &SigningKey, families: &[&str]) -> TestWsClient {
        let world = &self.world;
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(device, key, world.now_ms()).await;
        let mut hello = sample_hello(&[]);
        hello.policy_schemas = families.iter().map(|family| ((*family).to_owned(), 1)).collect();
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
        until("the hello", || world.state().0.channels.connection_info(device).is_some_and(|c| c.hello_received)).await;
        ws
    }

    pub(super) async fn close(self) {
        self.world.stop().await;
    }
}

fn assignment(policy: &PolicyInfo, target: Json) -> Json {
    json!({ "policy_id": policy.id.as_str(), "target": target, "base_policy_version": policy.version,
            "base_tenant_revision": null, "base_global_version": null })
}

fn placement(site: &Id, ring: &str, tags: &[&Id]) -> Json {
    let tags: Vec<&str> = tags.iter().map(|tag| tag.as_str()).collect();
    json!({ "site_id": site.as_str(), "ring": ring, "tag_ids": tags,
            "base_tenant_revision": null, "base_global_version": null })
}

pub(super) fn at_tag(tag: &Id) -> Json {
    json!({ "level": "tag", "tag_id": tag.as_str() })
}

pub(super) fn at_site(site: &Id) -> Json {
    json!({ "level": "site", "site_id": site.as_str() })
}

pub(super) fn mode(value: &str) -> Json {
    json!({ "enforcement_mode": { "value": value, "locked": false } })
}

fn locked_mode(value: &str) -> Json {
    json!({ "enforcement_mode": { "value": value, "locked": true } })
}

pub(super) fn kb(number: u32) -> UpdateKey {
    UpdateKey::Kb(number)
}

pub(super) const BOTH: [&str; 2] = [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY];
const APPROVED: UpdateDecision = UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(1_797_000_000_000));

pub(super) async fn next_policy(ws: &mut TestWsClient) -> CompiledPolicyDocument {
    let framed = ws.recv_server_frame().await;
    let ServerFrame::PolicySet(set) = framed.frame else { panic!("expected a policy, got {:?}", framed.frame) };
    let document: Json = serde_json::from_slice(&set.document.0).expect("JSON");
    let device = Id::parse(document["device_id"].as_str().expect("a device")).expect("an identifier");
    let both = BOTH.map(|family| (family.to_owned(), 1)).into_iter().collect();
    CompiledPolicyDocument::decode_policy_set(&set, &device, &both).expect("an agent reads it")
}

pub(super) async fn nothing_waits(ws: &mut TestWsClient) {
    ws.send_ping(b"quiet").await;
    match ws.recv().await {
        ClientWsEvent::Pong(payload) => assert_eq!(payload, b"quiet"),
        other => panic!("expected no frame, got {other:?}"),
    }
}

/// `MT-186`, items 1 and 5, `TM-24`: the device that a policy is for gets it, a device of another tenant gets nothing, and
/// one whose agent does not list the family gets no new bytes.
#[test]
fn mt_186_the_intended_device_gets_the_family_and_neither_a_foreign_nor_an_old_one_does() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Front desk").await;
        let (new, new_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "new-1", 1).await;
        let (old, old_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "old-1", 2).await;
        let elsewhere = world.tenant(&desk.admin_cookie, "Other Clinic").await;
        world.give(&elsewhere, &desk.admin, &desk.owner, Role::TenantAdmin).await;
        let other_site = create_site(world, &desk.cookie, &elsewhere, "Front desk").await;
        let (foreign, foreign_key) =
            enroll_via_api(world, &desk.cookie, &elsewhere, &other_site.id, "foreign-1", 3).await;

        let mut new_ws = desk.connect(&new, &new_key, &BOTH).await;
        let mut old_ws = desk.connect(&old, &old_key, &[DEFENDER_FAMILY]).await;
        let mut foreign_ws = desk.connect(&foreign, &foreign_key, &BOTH).await;
        let first = next_policy(&mut new_ws).await;
        assert!(first.families[WINDOWS_UPDATE_FAMILY].as_windows_update().is_some(), "both families from the start");
        assert_eq!(next_policy(&mut old_ws).await.families.keys().collect::<Vec<_>>(), [DEFENDER_FAMILY]);
        next_policy(&mut foreign_ws).await;
        let (old_before, _) = desk.stored_and_made(&old).await;
        world.wall().advance_ms(15_000);

        let policy = desk.policy(WINDOWS_UPDATE_FAMILY, "Weekly", mode("enforce")).await;
        assert_eq!(policy.warnings, [WindowsUpdateWarning::NoWindow]);
        let everywhere = json!({ "level": "tenant" });
        let kind = json!({ "kind": "assign_policy", "policy_id": policy.id.as_str(), "target": everywhere });
        let preview = desk.preview(kind).await;
        let counts = (preview.affected_device_count, preview.changed_device_count, preview.patching_device_count);
        assert_eq!((counts, preview.kept_device_count), ((2, 1, 2), 0), "nothing on the PC of the old agent changes");
        let assigned = desk.assign(&policy, everywhere).await;
        assert!(assigned.changes_patching && !assigned.weakened);
        assert_eq!((assigned.compiled_devices, assigned.changed_devices), (2, 1));
        assert_eq!(assigned.warnings, [WindowsUpdateWarning::NoWindow]);

        let sent = next_policy(&mut new_ws).await;
        let (_, settings) = sent.families[WINDOWS_UPDATE_FAMILY].as_windows_update().expect("the family");
        assert_eq!(settings.enforcement_mode.source.policy_id.as_ref(), Some(&policy.id));
        assert_eq!(settings.enforcement_mode.source.policy_version, 1);
        nothing_waits(&mut old_ws).await;
        nothing_waits(&mut foreign_ws).await;
        assert_eq!(desk.stored_and_made(&old).await.0, old_before, "not one byte is another");

        // The console sees for each device what that device has (`MT-117`), and which family its agent does not act on.
        for (device, families, missing) in [(&new, 2, &[][..]), (&old, 1, &[WINDOWS_UPDATE_FAMILY][..])] {
            let reply = desk.send("GET", &format!("devices/{device}/policy"), &desk.cookie, None).await;
            let shown: DeviceEffectivePolicy = serde_json::from_slice(&reply.body).expect("the policy");
            assert_eq!(shown.effective_sha256, shown.compiled_sha256);
            let document = shown.effective_document.expect("a document");
            assert_eq!(document["families"].as_object().expect("families").len(), families);
            assert_eq!(shown.unsupported_families, missing);
        }
        // Another tenant's administrator finds neither the policy nor the device.
        let stranger = world.operator("patch-stranger", false).await;
        world.give(&elsewhere, &desk.admin, &stranger, Role::TenantAdmin).await;
        let cookie = world.session(&stranger).await;
        for (method, path) in [("GET", format!("policies/{}", policy.id)), ("GET", format!("devices/{new}/policy"))] {
            assert_eq!(desk.send(method, &path, &cookie, None).await.status, 404);
        }
        desk.close().await;
    });
}

/// `MT-186`: a change by an operator, the `hello` and the sweep make the same bytes of the same rows, with something of both
/// families at every level.
#[test]
fn mt_186_a_commit_and_the_sweep_compile_the_same_bytes_from_every_level_of_both_families() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let low = create_tag(world, &desk.cookie, &desk.tenant, "Low", 10).await;
        let high = create_tag(world, &desk.cookie, &desk.tenant, "High", 20).await;
        let unused = create_tag(world, &desk.cookie, &desk.tenant, "Not carried", 15).await;
        let (device, key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "all-levels", 4).await;
        let _ws = desk.connect(&device, &key, &BOTH).await;
        assert_eq!(desk.place(&device, &site.id, "canary", &[&low.id, &high.id]).await.status, 200);

        let targets = [
            json!({ "level": "tenant" }),
            at_site(&site.id),
            json!({ "level": "ring", "ring": "canary" }),
            at_tag(&low.id),
            at_tag(&high.id),
            json!({ "level": "device", "device_id": device.as_str() }),
            // What is not the device's own must not reach it.
            json!({ "level": "ring", "ring": "critical" }),
            at_tag(&unused.id),
        ];
        for (n, target) in targets.iter().enumerate() {
            let defender = json!({ "signature_max_age_hours": { "value": 24 + n, "locked": n == 1 } });
            let updates = json!({ "minimum_free_disk_mb": { "value": 20_000 + n, "locked": n == 1 },
                                  "snooze_limit": { "value": n % 5, "locked": false } });
            for (family, document) in [(DEFENDER_FAMILY, defender), (WINDOWS_UPDATE_FAMILY, updates)] {
                desk.assign(&desk.policy(family, &format!("{family} {n}"), document).await, target.clone()).await;
            }
        }
        for (key, locked) in [(1, true), (2, false)] {
            let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
            tx.lock_platform_state().await.expect("the platform");
            let (id, now_ms) = (new_id().expect("an identifier"), world.now_ms());
            let (key, by) = (&kb(key), &desk.admin.id);
            let new =
                NewDecision { id: &id, key, decision: UpdateDecision::Hold, locked, reason: "A test", by, now_ms };
            tx.set_global_update_decision(&new, 128).await.expect("a decision");
            tx.commit().await.expect("commit");
        }
        let places = [
            PolicyTarget::Tenant,
            PolicyTarget::Site(site.id.clone()),
            PolicyTarget::Ring(DeviceRing::Canary),
            PolicyTarget::Tag(low.id.clone()),
            PolicyTarget::Tag(high.id.clone()),
            PolicyTarget::Device(device.clone()),
            PolicyTarget::Ring(DeviceRing::Critical),
            PolicyTarget::Tag(unused.id.clone()),
        ];
        for (n, target) in places.iter().enumerate() {
            let own = 100 + u32::try_from(n).expect("small");
            for key in [1, 2, own] {
                desk.decide(target, key, if n % 2 == 0 { APPROVED } else { UpdateDecision::Hold }).await;
            }
        }

        // A commit that reaches the device, by each of the ways that compile it.
        let other = create_site(world, &desk.cookie, &desk.tenant, "Annex").await;
        for (site, tags) in [(&other.id, vec![&high.id]), (&site.id, vec![&low.id, &high.id])] {
            assert_eq!(desk.place(&device, site, "canary", &tags).await.status, 200);
            let (stored, made) = desk.stored_and_made(&device).await;
            assert_eq!(String::from_utf8(stored), String::from_utf8(made));
        }
        let moved = json!({ "name": "Low", "priority": 30, "base_tenant_revision": null, "base_global_version": null });
        let _: TagUpdateResponse = desk.ok("PUT", &format!("tags/{}", low.id), &moved).await;
        let (stored, made) = desk.stored_and_made(&device).await;
        assert_eq!(String::from_utf8(stored.clone()), String::from_utf8(made));

        let document: Json = serde_json::from_slice(&stored).expect("JSON");
        let sources = document["sources"].as_array().expect("sources");
        for family in BOTH {
            let levels: Vec<_> = sources.iter().filter(|s| s["family"] == family).map(|s| &s["level"]).collect();
            assert_eq!(levels, ["builtin", "tenant", "site", "ring", "tag", "tag", "device"], "{family}");
        }
        let decisions =
            document["families"]["windows_update"]["settings"]["update_decisions"].as_object().expect("a map");
        let keys: Vec<_> = decisions.keys().map(String::as_str).collect();
        assert_eq!(keys, ["kb:1", "kb:100", "kb:101", "kb:102", "kb:103", "kb:104", "kb:105", "kb:2"]);
        let bound = &decisions["kb:1"];
        assert_eq!(bound["lock"]["source"]["level"], "global", "a locked decision for all tenants binds: {bound}");
        assert_eq!(bound["value"]["decision"], "hold");
        desk.close().await;
    });
}

/// `MT-186`: devices that stand in one place share what is compiled, and each still gets its own document.
#[test]
fn mt_186_each_of_many_devices_in_one_place_gets_the_document_that_it_would_get_alone() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let mut devices = Vec::new();
        for n in 0..6 {
            let name = format!("same-{n}");
            let (device, key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, &name, 20 + n).await;
            let families = if n == 5 { &BOTH[..1] } else { &BOTH[..] };
            drop(desk.connect(&device, &key, families).await);
            devices.push(device);
        }
        desk.decide(&PolicyTarget::Tenant, 1, APPROVED).await;
        desk.decide(&PolicyTarget::Device(devices[3].clone()), 1, UpdateDecision::Hold).await;
        // Two of them differ from the first in nothing but the ring and a tag.
        let tag = create_tag(world, &desk.cookie, &desk.tenant, "Held", 10).await;
        desk.decide(&PolicyTarget::Tag(tag.id.clone()), 2, UpdateDecision::Hold).await;
        assert_eq!(desk.place(&devices[1], &site.id, "critical", &[]).await.status, 200);
        assert_eq!(desk.place(&devices[2], &site.id, "standard", &[&tag.id]).await.status, 200);
        let mut hashes = std::collections::BTreeSet::new();
        // The second policy has a text that names one of the devices, as an operator could write it.
        let named = json!({ "notice_message": { "value": format!("Ask about {}", devices[0]), "locked": false } });
        for (n, document) in [mode("enforce"), named].into_iter().enumerate() {
            let policy = desk.policy(WINDOWS_UPDATE_FAMILY, &format!("Policy {n}"), document).await;
            let assigned = desk.assign(&policy, json!({ "level": "tenant" })).await;
            assert_eq!((assigned.compiled_devices, assigned.changed_devices), (6, 5));
            for device in &devices {
                let (stored, made) = desk.stored_and_made(device).await;
                assert_eq!(String::from_utf8(stored.clone()), String::from_utf8(made), "{device}");
                hashes.insert(ownrmm_proto::encoding::Sha256Hex::of(&stored).to_string());
            }
        }
        assert_eq!(
            hashes.len(),
            11,
            "one for each device and policy, and one alone for the agent that takes no updates"
        );
        desk.close().await;
    });
}

/// `MT-186`, item 4: a tag where nothing but a decision is set still concerns the devices that carry it.
#[test]
fn mt_186_a_change_of_a_tag_with_only_a_decision_compiles_its_devices() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let held = create_tag(world, &desk.cookie, &desk.tenant, "Held", 10).await;
        let approved = create_tag(world, &desk.cookie, &desk.tenant, "Approved", 20).await;
        let (device, key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "tagged", 5).await;
        let _ws = desk.connect(&device, &key, &BOTH).await;
        desk.decide(&PolicyTarget::Tag(held.id.clone()), 5, UpdateDecision::Hold).await;
        desk.decide(&PolicyTarget::Tag(approved.id.clone()), 5, APPROVED).await;
        assert_eq!(desk.place(&device, &site.id, "standard", &[&held.id, &approved.id]).await.status, 200);
        let says = || async {
            let (stored, made) = desk.stored_and_made(&device).await;
            assert_eq!(stored, made, "no device keeps an old policy");
            let document: Json = serde_json::from_slice(&stored).expect("JSON");
            let decisions = &document["families"]["windows_update"]["settings"]["update_decisions"];
            decisions["kb:5"]["value"]["decision"].as_str().map(str::to_owned)
        };
        assert_eq!(says().await.as_deref(), Some("approve"), "the higher priority is heard");

        let preview = desk.preview(json!({ "kind": "update_tag", "tag_id": held.id.as_str(), "priority": 30 })).await;
        assert_eq!((preview.affected_device_count, preview.changed_device_count), (1, 1));
        assert_eq!(preview.ended_decision_count, 0);
        let body = json!({ "name": "Held", "priority": 30, "base_tenant_revision": null, "base_global_version": null });
        let raised: TagUpdateResponse = desk.ok("PUT", &format!("tags/{}", held.id), &body).await;
        assert_eq!((raised.compiled_devices, raised.changed_devices), (1, 1));
        assert!(!raised.changes_patching, "a decision never begins or stops patching");
        assert_eq!(says().await.as_deref(), Some("hold"));

        let preview = desk.preview(json!({ "kind": "delete_tag", "tag_id": held.id.as_str() })).await;
        assert_eq!((preview.affected_device_count, preview.changed_device_count), (1, 1));
        assert_eq!(preview.ended_decision_count, 1, "WU-124: of the two tags' decisions, its own");
        assert_eq!(desk.send("DELETE", &format!("tags/{}", held.id), &desk.cookie, None).await.status, 204);
        assert_eq!(says().await.as_deref(), Some("approve"));
        assert_eq!(desk.send("DELETE", &format!("tags/{}", approved.id), &desk.cookie, None).await.status, 204);
        assert_eq!(says().await, None);
        desk.close().await;
    });
}

/// `WU-58`, `WU-127`: what begins or stops patching asks for a fresh proof, in either direction, also where no device stands
/// and under a lock. Nothing else in the family does.
#[test]
fn wu_127_a_change_that_begins_or_stops_patching_asks_for_a_fresh_proof() {
    ownrmm_db::testing::run(async {
        let Some(mut desk) = Desk::open().await else { return };
        let stale = desk.stale().await;
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let empty = create_tag(world, &desk.cookie, &desk.tenant, "Empty", 10).await;
        let (device, _) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "proof-1", 6).await;
        let enforcing = desk.policy(WINDOWS_UPDATE_FAMILY, "Enforcing", mode("enforce")).await;
        let observing = desk.policy(WINDOWS_UPDATE_FAMILY, "Observing", mode("observe")).await;
        let quiet = json!({ "snooze_limit": { "value": 1, "locked": false } });
        let quiet = desk.policy(WINDOWS_UPDATE_FAMILY, "Quiet", quiet).await;
        let put =
            |policy: &PolicyInfo, target: Json| ("PUT", "policy-assignments".to_owned(), assignment(policy, target));

        // Each of these is refused with an old proof, changes nothing then, and is taken with a fresh one.
        let asks = |(method, path, body): (&'static str, String, Json), what: &'static str| {
            let (desk, stale) = (&desk, &stale);
            async move {
                let body = (!body.is_null()).then_some(body);
                let before = desk.world.tenant_audit(&desk.tenant, &desk.owner).await.len();
                let refused = desk.send(method, &path, stale, body.as_ref()).await;
                assert_eq!(refused.status, 403, "{what}: {}", refused.text());
                assert!(refused.text().contains("step_up_required"), "{what}: {}", refused.text());
                assert_eq!(desk.world.tenant_audit(&desk.tenant, &desk.owner).await.len(), before, "{what}");
                let taken = desk.send(method, &path, &desk.cookie, body.as_ref()).await;
                assert!((200..300).contains(&taken.status), "{what}: {}", taken.text());
                let entries = desk.world.tenant_audit(&desk.tenant, &desk.owner).await;
                let last = entries.last().expect("an entry");
                assert_eq!(last.entry.detail.get("changes_patching"), Some(&Value::Bool(true)), "{what}");
                taken
            }
        };
        let passes = |(method, path, body): (&'static str, String, Json), what: &'static str| {
            let (desk, stale) = (&desk, &stale);
            async move {
                let taken = desk.send(method, &path, stale, Some(&body)).await;
                assert_eq!(taken.status, 200, "{what}: {}", taken.text());
            }
        };

        passes(put(&observing, json!({ "level": "tenant" })), "to observe is what the built-in value says").await;
        passes(put(&quiet, json!({ "level": "ring", "ring": "canary" })), "another setting").await;
        // A readable edit with no effective enforcement change leaves `changes_patching` false and needs no fresh proof.
        let quieter = json!({ "snooze_limit": { "value": 2, "locked": false } });
        let audit_before = world.tenant_audit(&desk.tenant, &desk.owner).await.len();
        let preview = desk
            .preview_with(
                &stale,
                json!({ "kind": "update_policy", "policy_id": quiet.id.as_str(), "document": quieter }),
            )
            .await;
        assert!(!preview.changes_patching && !preview.weakens_defender && !preview.requires_step_up);
        assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), audit_before);
        let edit_quiet = json!({ "name": "Quiet", "document": quieter, "base_version": 1,
                                 "base_tenant_revision": preview.tenant_revision,
                                 "base_global_version": preview.global_policy_version });
        let edited_quiet = desk.send("PUT", &format!("policies/{}", quiet.id), &stale, Some(&edit_quiet)).await;
        assert_eq!(edited_quiet.status, 200, "{}", edited_quiet.text());
        let edited_quiet: PolicyUpdateResponse = serde_json::from_slice(&edited_quiet.body).expect("the answer");
        assert!(!edited_quiet.changes_patching && !edited_quiet.weakened);
        assert_eq!(edited_quiet.policy.version, 2);
        let entries = world.tenant_audit(&desk.tenant, &desk.owner).await;
        assert_eq!(entries.len(), audit_before + 1);
        let last = entries.last().expect("an entry");
        assert_eq!(last.entry.action, "policy.update");
        assert_eq!(last.entry.detail.get("changes_patching"), Some(&Value::Bool(false)));
        assert_eq!(last.entry.detail.get("weakened"), Some(&Value::Bool(false)));

        asks(put(&enforcing, at_tag(&empty.id)), "an empty tag").await;
        asks(put(&enforcing, at_site(&site.id)), "a site with a device").await;
        let preview = desk
            .preview(
                json!({ "kind": "assign_policy", "policy_id": observing.id.as_str(), "target": at_site(&site.id) }),
            )
            .await;
        assert!(preview.changes_patching && preview.requires_step_up && !preview.weakens_defender);
        assert_eq!((preview.patching_device_count, preview.weakened_device_count), (1, 0));
        assert!(preview.sample_devices[0].changes_patching && !preview.sample_devices[0].weakens);
        assert!(preview.target_previews[0].changes_patching && preview.warnings.is_empty());

        // A move of the device, a tag's priority, and back to observing.
        let annex = create_site(world, &desk.cookie, &desk.tenant, "Annex").await;
        let place =
            |site: &Id, tags: &[&Id]| ("PUT", format!("devices/{device}/placement"), placement(site, "standard", tags));
        let moved = asks(place(&annex.id, &[]), "out of the site that enforces").await;
        let moved: DevicePlacementResponse = serde_json::from_slice(&moved.body).expect("the answer");
        assert!(moved.changes_patching && !moved.weakened);
        let calm = create_tag(world, &desk.cookie, &desk.tenant, "Calm", 20).await;
        passes(put(&observing, at_tag(&calm.id)), "an empty tag that observes").await;
        passes(place(&annex.id, &[&empty.id, &calm.id]), "both tags, and the narrower one observes").await;
        let raise =
            json!({ "name": "Empty", "priority": 30, "base_tenant_revision": null, "base_global_version": null });
        asks(("PUT", format!("tags/{}", empty.id), raise), "a tag's priority").await;
        asks(("DELETE", format!("tags/{}", empty.id), Json::Null), "the end of a tag").await;
        let edit = json!({ "name": "Enforcing", "document": mode("observe"), "base_version": 1,
                           "base_tenant_revision": null, "base_global_version": null });
        let edited = asks(("PUT", format!("policies/{}", enforcing.id), edit), "an edit, in the other direction").await;
        let edited: PolicyUpdateResponse = serde_json::from_slice(&edited.body).expect("the answer");
        assert!(edited.changes_patching && edited.warnings.is_empty());
        // Both directions of an effective edit (`observe -> enforce` and back `enforce -> observe`).
        for (version, next_mode, what) in
            [(2, "enforce", "effective edit observe -> enforce"), (3, "observe", "effective edit enforce -> observe")]
        {
            let before = world.tenant_audit(&desk.tenant, &desk.owner).await.len();
            let preview = desk
                .preview_with(
                    &stale,
                    json!({ "kind": "update_policy", "policy_id": enforcing.id.as_str(),
                            "document": mode(next_mode) }),
                )
                .await;
            assert!(preview.changes_patching && preview.requires_step_up && !preview.weakens_defender, "{what}");
            assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), before, "{what}");
            let body = json!({ "name": "Enforcing", "document": mode(next_mode), "base_version": version,
                               "base_tenant_revision": preview.tenant_revision,
                               "base_global_version": preview.global_policy_version });
            let edited = asks(("PUT", format!("policies/{}", enforcing.id), body), what).await;
            let edited: PolicyUpdateResponse = serde_json::from_slice(&edited.body).expect("the answer");
            assert!(edited.changes_patching && !edited.weakened, "{what}");
        }

        // Under a lock of the tenant nothing changes now, and it would on the day the lock goes.
        let locked = desk.policy(WINDOWS_UPDATE_FAMILY, "Locked", locked_mode("observe")).await;
        passes(put(&locked, json!({ "level": "tenant" })), "a lock on what is so already").await;
        let parked = desk.policy(WINDOWS_UPDATE_FAMILY, "Parked", mode("enforce")).await;
        asks(put(&parked, json!({ "level": "device", "device_id": device.as_str() })), "parked under a lock").await;
        // Both directions ignoring locks (`enforce -> observe` and `observe -> enforce`) under the tenant lock.
        for (version, next_mode, what) in [
            (1, "observe", "ignoring locks edit enforce -> observe"),
            (2, "enforce", "ignoring locks edit observe -> enforce"),
        ] {
            let before = world.tenant_audit(&desk.tenant, &desk.owner).await.len();
            let preview = desk
                .preview_with(
                    &stale,
                    json!({ "kind": "update_policy", "policy_id": parked.id.as_str(),
                            "document": mode(next_mode) }),
                )
                .await;
            assert!(preview.changes_patching && preview.requires_step_up && !preview.weakens_defender, "{what}");
            assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), before, "{what}");
            let body = json!({ "name": "Parked", "document": mode(next_mode), "base_version": version,
                               "base_tenant_revision": preview.tenant_revision,
                               "base_global_version": preview.global_policy_version });
            let edited = asks(("PUT", format!("policies/{}", parked.id), body), what).await;
            let edited: PolicyUpdateResponse = serde_json::from_slice(&edited.body).expect("the answer");
            assert!(edited.changes_patching && !edited.weakened, "{what}");
        }

        // Taking away what enforces stops it, by its assignment and with the policy itself.
        let page = desk.send("GET", "policy-assignments?family=windows_update&level=device", &desk.cookie, None).await;
        let page: Page<PolicyAssignmentInfo> = serde_json::from_slice(&page.body).expect("a page");
        let own = format!("policy-assignments/{}", page.items[0].id);
        asks(("DELETE", own, Json::Null), "the end of an assignment").await;
        let again = create_site(world, &desk.cookie, &desk.tenant, "Attic").await;
        let whole = desk.policy(WINDOWS_UPDATE_FAMILY, "Whole", locked_mode("enforce")).await;
        asks(put(&whole, at_site(&again.id)), "an empty site").await;
        asks(("DELETE", format!("policies/{}?base_version=1", whole.id), Json::Null), "the end of a policy").await;

        // A technician and an auditor cannot, whatever their proof.
        for (n, role) in [Role::Technician, Role::Auditor].into_iter().enumerate() {
            let person = world.operator(&format!("patch-other-{n}"), false).await;
            world.give(&desk.tenant, &desk.admin, &person, role).await;
            let cookie = world.session(&person).await;
            let (method, path, body) = put(&observing, at_site(&annex.id));
            let refused = desk.send(method, &path, &cookie, Some(&body)).await;
            assert_eq!(refused.status, 403);
            assert!(!refused.text().contains("step_up_required"));
        }
        desk.close().await;
    });
}

/// `WU-127`: a site and a ring are imagined together, because the next device can enroll there. No target alone would show it.
#[test]
fn wu_127_a_site_and_a_ring_are_judged_together_before_a_device_stands_in_both() {
    ownrmm_db::testing::run(async {
        let Some(mut desk) = Desk::open().await else { return };
        let stale = desk.stale().await;
        let site = create_site(&desk.world, &desk.cookie, &desk.tenant, "Main").await;
        let other = create_site(&desk.world, &desk.cookie, &desk.tenant, "Annex").await;
        let locked_on = desk.policy(WINDOWS_UPDATE_FAMILY, "On", locked_mode("enforce")).await;
        let locked_off = desk.policy(WINDOWS_UPDATE_FAMILY, "Off", locked_mode("observe")).await;
        let off = desk.policy(WINDOWS_UPDATE_FAMILY, "Loose", mode("observe")).await;
        let canary = json!({ "level": "ring", "ring": "canary" });
        // For the whole tenant, a site alone and a ring alone are enough.
        let everywhere = json!({ "level": "tenant" });
        let kind = json!({ "kind": "assign_policy", "policy_id": locked_off.id.as_str(), "target": everywhere });
        assert!(!desk.preview(kind.clone()).await.changes_patching);
        for target in [at_site(&site.id), canary.clone()] {
            let assigned = desk.assign(&locked_on, target.clone()).await;
            assert!(desk.preview(kind.clone()).await.changes_patching, "{target}");
            let path = format!("policy-assignments/{}", assigned.assignment.id);
            assert_eq!(desk.send("DELETE", &path, &desk.cookie, None).await.status, 204);
        }
        desk.assign(&locked_on, at_site(&site.id)).await;
        desk.assign(&locked_on, canary.clone()).await;
        // Alone, each of these says what is so already. In the site or the ring that enforces, it stops patching.
        let standard = json!({ "level": "ring", "ring": "standard" });
        for (policy, target) in [(&off, standard), (&locked_off, at_site(&other.id)), (&locked_off, everywhere)] {
            let body = assignment(policy, target.clone());
            let refused = desk.send("PUT", "policy-assignments", &stale, Some(&body)).await;
            assert_eq!(refused.status, 403, "{target}: {}", refused.text());
            let kind = json!({ "kind": "assign_policy", "policy_id": policy.id.as_str(), "target": target });
            let preview = desk.preview(kind).await;
            assert!(preview.changes_patching && preview.target_previews[0].changes_patching);
            assert!(!preview.target_previews[0].weakens);
            let taken: PolicyAssignmentResponse = desk.ok("PUT", "policy-assignments", &body).await;
            assert!(taken.changes_patching);
            assert_eq!(taken.compiled_devices, 0);
        }
        desk.close().await;
    });
}

/// `WU-127`, `MT-117`, item 4: at the `global` level any change of the setting asks, its lock included.
#[test]
fn wu_127_the_global_policy_of_the_family_asks_for_a_proof_when_its_mode_changes() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let stale = world.session(&desk.admin).await;
        world.wall().advance_ms(300_000);
        let fresh = world.session(&desk.admin).await;
        let path = "/api/v1/policies/global/windows_update";
        let locked = json!({ "enforcement_mode": { "value": "observe", "locked": true } });
        let mut version = 0;
        for (document, changes, warnings) in [
            (json!({ "snooze_limit": { "value": 1, "locked": false } }), false, vec![]),
            (mode("observe"), true, vec![]),
            (locked, true, vec![]),
            (mode("enforce"), true, vec![WindowsUpdateWarning::NoWindow]),
            (json!({}), true, vec![]),
        ] {
            let audit_before = world.platform_audit().await.len();
            let body = json!({ "document": document }).to_string();
            let reply = world.call("POST", &format!("{path}/preview"), Some(&stale), Some(&body)).await;
            let preview: GlobalPolicyPreviewResponse = serde_json::from_slice(&reply.body).expect("a preview");
            assert_eq!((preview.changes_patching, preview.requires_step_up), (changes, changes), "{document}");
            assert_eq!((preview.warnings, preview.weakens_defender), (warnings, false));
            assert_eq!(world.platform_audit().await.len(), audit_before, "preview writes no audit: {document}");
            let body = json!({ "base_version": version, "document": document }).to_string();
            if changes {
                let refused = world.call("PUT", path, Some(&stale), Some(&body)).await;
                assert_eq!(refused.status, 403, "{document}");
                assert!(refused.text().contains("step_up_required"));
                assert_eq!(world.platform_audit().await.len(), audit_before, "refusal writes no audit: {document}");
            }
            let taken = world.call("PUT", path, Some(if changes { &fresh } else { &stale }), Some(&body)).await;
            assert_eq!(taken.status, 200, "{}", taken.text());
            let taken: GlobalPolicyUpdateResponse = serde_json::from_slice(&taken.body).expect("the answer");
            assert_eq!((taken.changes_patching, taken.weakened), (changes, false));
            let entries = world.platform_audit().await;
            assert_eq!(entries.len(), audit_before + 1, "{document}");
            let last = entries.last().expect("an entry");
            assert_eq!(last.entry.action, "global_policy.update");
            assert_eq!(last.entry.detail.get("changes_patching"), Some(&Value::Bool(changes)), "{document}");
            assert_eq!(last.entry.detail.get("weakened"), Some(&Value::Bool(false)), "{document}");
            version = taken.policy.version;
        }
        // A document of the other family is refused here, and the policy of that one is untouched.
        let body = json!({ "base_version": version, "document": { "network_protection": { "value": "off", "locked": false } } });
        assert_eq!(world.call("PUT", path, Some(&fresh), Some(&body.to_string())).await.status, 400);
        let defender = world.call("GET", "/api/v1/policies/global/defender", Some(&fresh), None).await;
        assert!(defender.text().contains("\"version\":0"), "{}", defender.text());
        desk.close().await;
    });
}

/// `WU-126`: a change that would leave a device with more than 256 keys of its tenant is refused, whether or not its agent
/// takes the family. What does not make it worse is not.
#[test]
fn wu_126_a_device_cannot_be_given_more_decisions_than_leave_room_for_a_global_hold() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let many = create_tag(world, &desk.cookie, &desk.tenant, "Many", 10).await;
        let more = create_tag(world, &desk.cookie, &desk.tenant, "More", 20).await;
        let (device, key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "full-1", 7).await;
        let _ws = desk.connect(&device, &key, &[DEFENDER_FAMILY]).await;
        for number in 0..200 {
            desk.decide(&PolicyTarget::Tag(many.id.clone()), 1_000 + number, UpdateDecision::Hold).await;
        }
        // 57 other keys, and one that both tags decide about.
        for number in 0..58 {
            desk.decide(&PolicyTarget::Tag(more.id.clone()), 1_199 + number, UpdateDecision::Hold).await;
        }
        assert_eq!(desk.place(&device, &site.id, "standard", &[&many.id]).await.status, 200);
        let both = placement(&site.id, "standard", &[&many.id, &more.id]);
        let refused = desk.place(&device, &site.id, "standard", &[&many.id, &more.id]).await;
        assert_eq!(refused.status, 409, "257 keys: {}", refused.text());
        let mut preview = both.clone();
        preview["kind"] = json!("place_device");
        preview["device_id"] = json!(device.as_str());
        for member in ["base_tenant_revision", "base_global_version"] {
            preview.as_object_mut().expect("an object").remove(member);
        }
        assert_eq!(desk.send("POST", "policies/preview", &desk.cookie, Some(&preview)).await.status, 409);

        // One key less is taken.
        let scope = desk.scope().await;
        let mut tx = scope.begin(&world.db).await.expect("begin");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("the tenant"), Some(false));
        let decisions = tx.update_decisions().await.expect("the decisions");
        let last = decisions.iter().find(|made| made.decision.key == kb(1_256)).expect("the last one");
        tx.withdraw_update_decision(&last.decision.id, "Too many", &desk.owner.id, world.now_ms()).await.expect("ends");
        tx.commit().await.expect("commit");
        assert_eq!(desk.place(&device, &site.id, "standard", &[&many.id, &more.id]).await.status, 200, "256 keys");
        // Past the bound by other means, the device can still be moved, and a policy of the family still be assigned.
        desk.decide(&PolicyTarget::Tenant, 9, UpdateDecision::Hold).await;
        assert_eq!(desk.place(&device, &site.id, "critical", &[&many.id, &more.id]).await.status, 200);
        desk.assign(&desk.policy(WINDOWS_UPDATE_FAMILY, "Any", mode("observe")).await, json!({ "level": "tenant" }))
            .await;
        desk.close().await;
    });
}

/// `WU-126`: whatever a tenant has decided, a hold for all tenants reaches its devices. A tenant can give a device 256 keys and
/// all tenants together 128, and the 129th is refused.
#[test]
fn wu_126_a_global_hold_reaches_a_device_that_has_all_that_its_tenant_may_give_it() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let (device, key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "full-3", 15).await;
        let _ws = desk.connect(&device, &key, &BOTH).await;
        desk.decide_all(&PolicyTarget::Tenant, 1_000..1_256, APPROVED).await;
        assert_eq!(desk.place(&device, &site.id, "critical", &[]).await.status, 200);

        // Half of them are about what the tenant approved.
        let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
        tx.lock_platform_state().await.expect("the platform");
        for number in 1_192..1_321 {
            let (id, key, by, now_ms) = (new_id().expect("an id"), kb(number), &desk.admin.id, world.now_ms());
            let decision = UpdateDecision::Hold;
            let new = NewDecision { id: &id, key: &key, decision, locked: true, reason: "A test", by, now_ms };
            let (set, _) = tx.set_global_update_decision(&new, GLOBAL_UPDATE_DECISIONS).await.expect("answered");
            assert_eq!(matches!(set, SetDecision::LimitReached), number == 1_320, "{number}");
        }
        tx.commit().await.expect("commit");
        let stored = desk.swept(&device).await;
        let document: Json = serde_json::from_slice(&stored).expect("JSON");
        let decisions = &document["families"]["windows_update"]["settings"]["update_decisions"];
        assert_eq!(decisions.as_object().expect("a map").len(), 320);
        for number in 1_192..1_320 {
            assert_eq!(decisions[format!("kb:{number}")]["value"]["decision"], "hold", "{number}");
        }
        assert_eq!(decisions["kb:1191"]["value"]["decision"], "approve");
        desk.close().await;
    });
}

/// `WU-126`, `MT-123`: a device that a global change left with too much of Defender keeps its policy, and does not stand in
/// the way of a Windows Update policy for the others.
#[test]
fn wu_126_a_device_past_a_defender_limit_does_not_stop_an_update_policy() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let (full, full_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "full-2", 8).await;
        let (other, other_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "other-2", 9).await;
        let _full = desk.connect(&full, &full_key, &BOTH).await;
        let _other = desk.connect(&other, &other_key, &BOTH).await;
        let paths = |prefix: &str, count: usize| {
            let members: Vec<_> = (0..count).map(|n| format!("C:\\{prefix}{n}")).collect();
            json!({ "exclusion_paths": { "values": members, "locked": false } })
        };
        let mine = desk.policy(DEFENDER_FAMILY, "Mine", paths("own", 40)).await;
        desk.assign(&mine, json!({ "level": "device", "device_id": full.as_str() })).await;
        let body = json!({ "base_version": 0, "document": paths("all", 40) }).to_string();
        let global = "/api/v1/policies/global/defender";
        let set = world.call("PUT", global, Some(&desk.admin_cookie), Some(&body)).await;
        assert_eq!(set.status, 200, "{}", set.text());
        let policy = desk.policy(WINDOWS_UPDATE_FAMILY, "Any", mode("enforce")).await;
        let target = json!({ "level": "tenant" });
        let preview =
            desk.preview(json!({ "kind": "assign_policy", "policy_id": policy.id.as_str(), "target": target })).await;
        assert_eq!((preview.affected_device_count, preview.patching_device_count), (2, 2));
        assert_eq!((preview.kept_device_count, preview.changed_device_count), (1, 1));
        assert_eq!(preview.sample_devices.len(), 1, "one of them can be shown nothing");
        let assigned = desk.assign(&policy, target).await;
        assert_eq!((assigned.compiled_devices, assigned.kept_devices), (1, 1), "the other keeps what it has");
        let reply = desk.send("GET", &format!("devices/{full}/policy"), &desk.cookie, None).await;
        let shown: DeviceEffectivePolicy = serde_json::from_slice(&reply.body).expect("the policy");
        assert!(shown.compile_error.is_some() && shown.compiled_version.is_some());
        let (stored, made) = desk.stored_and_made(&other).await;
        assert_eq!(stored, made);

        // Nor in the way of a tag that has nothing to do with Defender, or of a move that leaves Defender as it is.
        let tag = create_tag(world, &desk.cookie, &desk.tenant, "Held", 10).await;
        desk.decide(&PolicyTarget::Tag(tag.id.clone()), 1, UpdateDecision::Hold).await;
        let moved = desk.place(&full, &site.id, "critical", &[&tag.id]).await;
        assert_eq!(moved.status, 200, "{}", moved.text());
        let moved: DevicePlacementResponse = serde_json::from_slice(&moved.body).expect("the answer");
        assert_eq!((moved.compiled_version, moved.hash_changed), (shown.compiled_version, false));
        assert_eq!(moved.compiled_sha256, shown.compiled_sha256, "the one that it keeps");
        let raise =
            json!({ "name": "Held", "priority": 20, "base_tenant_revision": null, "base_global_version": null });
        let _: TagUpdateResponse = desk.ok("PUT", &format!("tags/{}", tag.id), &raise).await;
        assert_eq!(desk.send("DELETE", &format!("tags/{}", tag.id), &desk.cookie, None).await.status, 204);
        // A change of its own Defender policy is still held to the limit, and one that repairs it is taken (`MT-117`).
        let edit = |count| {
            json!({ "name": "Mine", "document": paths("own", count), "base_version": 1, "base_tenant_revision": null,
                    "base_global_version": null })
        };
        let path = format!("policies/{}", mine.id);
        assert_eq!(desk.send("PUT", &path, &desk.cookie, Some(&edit(30))).await.status, 409);
        let _: PolicyUpdateResponse = desk.ok("PUT", &path, &edit(20)).await;
        let (stored, made) = desk.stored_and_made(&full).await;
        assert_eq!(stored, made);
        desk.close().await;
    });
}

/// `WU-126`: a Defender change is held to the 196,608 bytes for a device whose agent takes both families, and not for another.
#[test]
fn wu_126_the_bytes_of_the_whole_policy_bound_a_defender_change_where_the_agent_takes_both() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let tags = [
            create_tag(world, &desk.cookie, &desk.tenant, "One", 1).await.id,
            create_tag(world, &desk.cookie, &desk.tenant, "Two", 2).await.id,
        ];
        let (new, new_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "large-1", 11).await;
        let (old, old_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "large-2", 12).await;
        let _new = desk.connect(&new, &new_key, &BOTH).await;
        let _old = desk.connect(&old, &old_key, &BOTH[..1]).await;
        // Each key is approved at every level, so each names all of them.
        let ring = PolicyTarget::Ring(DeviceRing::Standard);
        let mut levels = vec![PolicyTarget::Tenant, PolicyTarget::Site(site.id.clone()), ring];
        levels.extend(tags.iter().cloned().map(PolicyTarget::Tag));
        for target in &levels {
            desk.decide_all(target, 1_000..1_150, APPROVED).await;
        }
        for device in [&new, &old] {
            let placed = desk.place(device, &site.id, "standard", &[&tags[0], &tags[1]]).await;
            assert_eq!(placed.status, 200, "{}", placed.text());
        }
        let size = desk.stored_and_made(&new).await.0.len();
        assert!((150_000..196_608).contains(&size), "{size}");
        let long = |count: usize| {
            let members: Vec<_> = (0..count).map(|n| format!("C:\\{}\\{n}", "x".repeat(480))).collect();
            json!({ "exclusion_paths": { "values": members, "locked": false },
                    "exclusion_processes": { "values": members, "locked": false } })
        };
        let policy = desk.policy(DEFENDER_FAMILY, "Long", long(60)).await;
        let at = |device: &Id| json!({ "level": "device", "device_id": device.as_str() });
        let body = assignment(&policy, at(&new));
        let refused = desk.send("PUT", "policy-assignments", &desk.cookie, Some(&body)).await;
        assert_eq!(refused.status, 409, "{}", refused.text());
        let kind = json!({ "kind": "assign_policy", "policy_id": policy.id.as_str(), "target": at(&new) });
        assert_eq!(desk.send("POST", "policies/preview", &desk.cookie, Some(&kind)).await.status, 409);
        assert_eq!(desk.assign(&policy, at(&old)).await.compiled_devices, 1);
        desk.close().await;
    });
}

/// `MT-186`, items 1 and 8, `Q-260`: a stored policy for Windows updates that this server cannot read stops nothing of
/// Defender, an unassigned unreadable tenant policy can be replaced without fresh proof, and assigned (including empty
/// targets) and global unreadable policies still require fresh proof and matching audit records.
#[test]
fn mt_186_an_unreadable_update_policy_stops_no_other_change_and_can_be_repaired() {
    ownrmm_db::testing::run(async {
        let Some(mut desk) = Desk::open().await else { return };
        let stale_admin = desk.world.session(&desk.admin).await;
        let stale = desk.stale().await;
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let empty_site = create_site(world, &desk.cookie, &desk.tenant, "Empty Site").await;
        let empty_tag = create_tag(world, &desk.cookie, &desk.tenant, "Empty Tag", 10).await;
        let (old, old_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "broken-1", 13).await;
        let (new, new_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "broken-2", 14).await;
        let _old = desk.connect(&old, &old_key, &BOTH[..1]).await;
        let _new = desk.connect(&new, &new_key, &BOTH).await;
        let everywhere = json!({ "level": "tenant" });
        let quiet = json!({ "snooze_limit": { "value": 1, "locked": false } });
        let broken = desk.policy(WINDOWS_UPDATE_FAMILY, "Broken", quiet.clone()).await;
        let unused = desk.policy(WINDOWS_UPDATE_FAMILY, "Unused", quiet.clone()).await;
        let unassigned_replace = desk.policy(WINDOWS_UPDATE_FAMILY, "Unassigned Replace", quiet.clone()).await;
        let empty_tag_broken = desk.policy(WINDOWS_UPDATE_FAMILY, "Empty Tag Broken", quiet.clone()).await;
        let empty_site_broken = desk.policy(WINDOWS_UPDATE_FAMILY, "Empty Site Broken", quiet.clone()).await;
        desk.assign(&broken, everywhere.clone()).await;
        desk.assign(&empty_tag_broken, at_tag(&empty_tag.id)).await;
        desk.assign(&empty_site_broken, at_site(&empty_site.id)).await;
        let global = "/api/v1/policies/global/windows_update";
        let body = json!({ "base_version": 0, "document": quiet }).to_string();
        let set = world.call("PUT", global, Some(&desk.admin_cookie), Some(&body)).await;
        let set: GlobalPolicyUpdateResponse = serde_json::from_slice(&set.body).expect("the answer");
        // Both have it before it can no longer be read. Otherwise the worker could still be compiling when the look below is
        // taken.
        for device in [&old, &new] {
            desk.swept(device).await;
        }
        let later = r#"{"a_later_setting": {"value": 1, "locked": false}}"#;
        for (id, is_global) in [
            (&broken.id, false),
            (&unused.id, false),
            (&unassigned_replace.id, false),
            (&empty_tag_broken.id, false),
            (&empty_site_broken.id, false),
            (set.policy.id.as_ref().expect("saved"), true),
        ] {
            world.database.set_policy_document(id, is_global, later).await;
        }
        let kept = desk.stored_and_kept(&new).await;

        // Defender goes on for the PC whose agent takes nothing else, and the other PC keeps what it has.
        let strict = json!({ "network_protection": { "value": "block", "locked": false } });
        let strict = desk.policy(DEFENDER_FAMILY, "Strict", strict).await;
        let kind = json!({ "kind": "assign_policy", "policy_id": strict.id.as_str(), "target": everywhere });
        let preview = desk.preview(kind).await;
        let counts = (preview.affected_device_count, preview.changed_device_count, preview.kept_device_count);
        assert_eq!((counts, preview.changes_patching), ((2, 1, 1), false));
        let assigned = desk.assign(&strict, everywhere.clone()).await;
        assert_eq!((assigned.compiled_devices, assigned.changed_devices, assigned.changes_patching), (1, 1, false));
        assert_eq!(assigned.kept_devices, 1);
        let (stored, made) = desk.stored_and_made(&old).await;
        assert_eq!(stored, made);
        assert_eq!(desk.stored_and_kept(&new).await, kept);
        assert_eq!(desk.place(&old, &site.id, "critical", &[]).await.status, 200);
        assert_eq!(desk.place(&new, &site.id, "critical", &[]).await.status, 200, "it is kept, and can still be moved");

        // Another version of the server can read it, and nobody changes anything. The PC then gets what it missed.
        for (id, is_global) in [(&broken.id, false), (set.policy.id.as_ref().expect("saved"), true)] {
            world.database.set_policy_document(id, is_global, &quiet.to_string()).await;
        }
        world.database.make_policy_retry_due(&new).await;
        let stored = desk.swept(&new).await;
        assert!(String::from_utf8(stored).expect("text").contains(strict.id.as_str()));
        for (id, is_global) in [(&broken.id, false), (set.policy.id.as_ref().expect("saved"), true)] {
            world.database.set_policy_document(id, is_global, later).await;
        }

        // Independent global unreadable policy: preview flags patching change without auditing, stale save refuses without
        // auditing, and fresh save succeeds with matching platform audit.
        let platform_before = world.platform_audit().await.len();
        let global_preview_body = json!({ "document": quiet }).to_string();
        let reply =
            world.call("POST", &format!("{global}/preview"), Some(&stale_admin), Some(&global_preview_body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let global_preview: GlobalPolicyPreviewResponse = serde_json::from_slice(&reply.body).expect("global preview");
        assert!(global_preview.changes_patching && global_preview.requires_step_up && !global_preview.weakens_defender);
        assert_eq!(world.platform_audit().await.len(), platform_before, "global preview writes no audit");

        let repair = json!({ "base_version": 1, "document": quiet }).to_string();
        let refused = world.call("PUT", global, Some(&stale_admin), Some(&repair)).await;
        assert!(refused.status == 403 && refused.text().contains("step_up_required"), "{}", refused.text());
        assert_eq!(world.platform_audit().await.len(), platform_before, "global step-up refusal writes no audit");
        let taken = world.call("PUT", global, Some(&desk.admin_cookie), Some(&repair)).await;
        assert_eq!(taken.status, 200, "{}", taken.text());
        let taken: GlobalPolicyUpdateResponse = serde_json::from_slice(&taken.body).expect("the answer");
        assert!(taken.changes_patching && !taken.weakened, "nobody knows what it said");
        let platform_entries = world.platform_audit().await;
        assert_eq!(platform_entries.len(), platform_before + 1);
        let global_entry = platform_entries.last().expect("global audit");
        assert_eq!(global_entry.entry.action, "global_policy.update");
        assert_eq!(global_entry.entry.detail.get("changes_patching"), Some(&Value::Bool(true)));
        assert_eq!(global_entry.entry.detail.get("weakened"), Some(&Value::Bool(false)));
        assert_eq!(global_entry.entry.detail.get("previous_version"), Some(&Value::Int(1)));
        assert_eq!(global_entry.entry.detail.get("version"), Some(&Value::Int(2)));

        // `Q-260`, `MT-186`, item 1: replacing an unreadable unassigned tenant policy (zero assignment rows), even with a
        // document that sets enforcement, needs no fresh proof in preview or save, writes one matching `policy.update` audit,
        // and repeating the saved document with current versions is a no-op.
        let tenant_before = world.tenant_audit(&desk.tenant, &desk.owner).await.len();
        let platform_before = world.platform_audit().await.len();
        let enforce_doc = mode("enforce");
        let preview = desk
            .preview_with(
                &stale,
                json!({ "kind": "update_policy", "policy_id": unassigned_replace.id.as_str(),
                        "document": enforce_doc }),
            )
            .await;
        assert_eq!(preview.policy_version, Some(1));
        assert_eq!(
            (
                preview.affected_device_count,
                preview.changed_device_count,
                preview.weakened_device_count,
                preview.patching_device_count,
                preview.kept_device_count,
            ),
            (0, 0, 0, 0, 0)
        );
        assert!(preview.sample_devices.is_empty() && preview.target_previews.is_empty());
        assert!(!preview.empty_target_evaluated && !preview.empty_target_weakened);
        assert!(preview.findings.is_empty() && preview.warnings.is_empty());
        assert!(!preview.changes_patching && !preview.weakens_defender && !preview.requires_step_up);
        assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), tenant_before);
        assert_eq!(world.platform_audit().await.len(), platform_before);

        let replace_path = format!("policies/{}", unassigned_replace.id);
        let replace_body = json!({
            "name": "Unassigned Replace",
            "document": enforce_doc,
            "base_version": preview.policy_version.expect("version"),
            "base_tenant_revision": preview.tenant_revision,
            "base_global_version": preview.global_policy_version,
        });
        let reply = desk.send("PUT", &replace_path, &stale, Some(&replace_body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let replaced: PolicyUpdateResponse = serde_json::from_slice(&reply.body).expect("the answer");
        assert_eq!(replaced.policy.version, 2);
        assert_eq!(replaced.policy.tenant_revision, preview.tenant_revision + 1);
        assert_eq!((replaced.compiled_devices, replaced.kept_devices, replaced.changed_devices), (0, 0, 0));
        assert!(!replaced.weakened && !replaced.changes_patching && replaced.warnings.is_empty());
        assert_eq!(replaced.policy.document, json!({ "enforcement_mode": { "value": "enforce" } }));
        let tenant_entries = world.tenant_audit(&desk.tenant, &desk.owner).await;
        assert_eq!(tenant_entries.len(), tenant_before + 1);
        assert_eq!(world.platform_audit().await.len(), platform_before);
        let entry = tenant_entries.last().expect("policy.update audit");
        assert_eq!(entry.entry.action, "policy.update");
        assert_eq!(entry.entry.target, Some(("policy".to_owned(), Some(unassigned_replace.id.clone()))));
        assert_eq!(entry.entry.detail.get("changes_patching"), Some(&Value::Bool(false)));
        assert_eq!(entry.entry.detail.get("weakened"), Some(&Value::Bool(false)));
        assert_eq!(entry.entry.detail.get("previous_version"), Some(&Value::Int(1)));
        assert_eq!(entry.entry.detail.get("version"), Some(&Value::Int(2)));
        assert_eq!(entry.entry.detail.get("compiled_devices"), Some(&Value::Int(0)));
        assert_eq!(entry.entry.detail.get("kept_devices"), Some(&Value::Int(0)));
        assert_eq!(entry.entry.detail.get("changed_devices"), Some(&Value::Int(0)));

        let repeat_body = json!({
            "name": "Unassigned Replace",
            "document": enforce_doc,
            "base_version": replaced.policy.version,
            "base_tenant_revision": replaced.policy.tenant_revision,
            "base_global_version": preview.global_policy_version,
        });
        let repeat_reply = desk.send("PUT", &replace_path, &stale, Some(&repeat_body)).await;
        assert_eq!(repeat_reply.status, 200, "{}", repeat_reply.text());
        let repeated: PolicyUpdateResponse = serde_json::from_slice(&repeat_reply.body).expect("no-op answer");
        assert_eq!(repeated.policy.version, 2);
        assert_eq!(repeated.policy.tenant_revision, replaced.policy.tenant_revision);
        assert_eq!((repeated.compiled_devices, repeated.kept_devices, repeated.changed_devices), (0, 0, 0));
        assert!(!repeated.weakened && !repeated.changes_patching);
        assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), tenant_before + 1, "repeat is a no-op");

        // Assigned unreadable policy at an empty tag and an empty site (zero devices): preview still flags uncertain patching
        // change, stale save refuses without mutation audit, and fresh save succeeds with matching audit.
        for (policy, name) in [(&empty_tag_broken, "Empty Tag Broken"), (&empty_site_broken, "Empty Site Broken")] {
            let audit_before = world.tenant_audit(&desk.tenant, &desk.owner).await.len();
            let preview = desk
                .preview_with(
                    &stale,
                    json!({ "kind": "update_policy", "policy_id": policy.id.as_str(), "document": quiet }),
                )
                .await;
            assert_eq!(preview.policy_version, Some(1), "{name}");
            assert_eq!(
                (
                    preview.affected_device_count,
                    preview.changed_device_count,
                    preview.weakened_device_count,
                    preview.patching_device_count,
                    preview.kept_device_count,
                ),
                (0, 0, 0, 0, 0),
                "{name}"
            );
            assert!(preview.empty_target_evaluated && !preview.empty_target_weakened, "{name}");
            assert!(preview.sample_devices.is_empty() && preview.target_previews.len() == 1, "{name}");
            assert!(
                preview.target_previews[0].empty_scope
                    && preview.target_previews[0].changes_patching
                    && !preview.target_previews[0].weakens,
                "{name}"
            );
            assert!(preview.changes_patching && preview.requires_step_up && !preview.weakens_defender, "{name}");
            assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), audit_before, "{name}");

            let edit = json!({
                "name": name,
                "document": quiet,
                "base_version": preview.policy_version.expect("version"),
                "base_tenant_revision": preview.tenant_revision,
                "base_global_version": preview.global_policy_version,
            });
            let path = format!("policies/{}", policy.id);
            let refused = desk.send("PUT", &path, &stale, Some(&edit)).await;
            assert!(refused.status == 403 && refused.text().contains("step_up_required"), "{name}: {}", refused.text());
            assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), audit_before, "{name}");

            let edited: PolicyUpdateResponse = desk.ok("PUT", &path, &edit).await;
            assert_eq!(edited.policy.version, 2, "{name}");
            assert_eq!(edited.policy.tenant_revision, preview.tenant_revision + 1, "{name}");
            assert_eq!((edited.compiled_devices, edited.kept_devices, edited.changed_devices), (0, 0, 0), "{name}");
            assert!(edited.changes_patching && !edited.weakened, "{name}");
            let entries = world.tenant_audit(&desk.tenant, &desk.owner).await;
            assert_eq!(entries.len(), audit_before + 1, "{name}");
            let last = entries.last().expect("policy.update audit");
            assert_eq!(last.entry.action, "policy.update", "{name}");
            assert_eq!(last.entry.target, Some(("policy".to_owned(), Some(policy.id.clone()))), "{name}");
            assert_eq!(last.entry.detail.get("changes_patching"), Some(&Value::Bool(true)), "{name}");
            assert_eq!(last.entry.detail.get("weakened"), Some(&Value::Bool(false)), "{name}");
            assert_eq!(last.entry.detail.get("previous_version"), Some(&Value::Int(1)), "{name}");
            assert_eq!(last.entry.detail.get("version"), Some(&Value::Int(2)), "{name}");
            assert_eq!(last.entry.detail.get("compiled_devices"), Some(&Value::Int(0)), "{name}");
            assert_eq!(last.entry.detail.get("kept_devices"), Some(&Value::Int(0)), "{name}");
            assert_eq!(last.entry.detail.get("changed_devices"), Some(&Value::Int(0)), "{name}");
        }

        // Assigned unreadable policy at a populated target (`broken` at `tenant`): preview flags change, stale save refuses
        // without mutation audit, and fresh save repairs and serves the PC again.
        let audit_before = world.tenant_audit(&desk.tenant, &desk.owner).await.len();
        let preview = desk
            .preview_with(
                &stale,
                json!({ "kind": "update_policy", "policy_id": broken.id.as_str(), "document": quiet }),
            )
            .await;
        assert_eq!(preview.policy_version, Some(1));
        assert_eq!(
            (preview.affected_device_count, preview.patching_device_count, preview.kept_device_count),
            (2, 2, 0)
        );
        assert!(preview.changes_patching && preview.requires_step_up && !preview.weakens_defender);
        assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), audit_before);

        let edit = json!({
            "name": "Broken",
            "document": quiet,
            "base_version": preview.policy_version.expect("version"),
            "base_tenant_revision": preview.tenant_revision,
            "base_global_version": preview.global_policy_version,
        });
        let path = format!("policies/{}", broken.id);
        let refused = desk.send("PUT", &path, &stale, Some(&edit)).await;
        assert!(refused.status == 403 && refused.text().contains("step_up_required"), "{}", refused.text());
        assert_eq!(world.tenant_audit(&desk.tenant, &desk.owner).await.len(), audit_before);
        let edited: PolicyUpdateResponse = desk.ok("PUT", &path, &edit).await;
        assert_eq!(
            (edited.changes_patching, edited.weakened, edited.compiled_devices, edited.kept_devices),
            (true, false, 2, 0)
        );
        let entries = world.tenant_audit(&desk.tenant, &desk.owner).await;
        assert_eq!(entries.len(), audit_before + 1);
        let last = entries.last().expect("policy.update audit");
        assert_eq!(last.entry.action, "policy.update");
        assert_eq!(last.entry.target, Some(("policy".to_owned(), Some(broken.id.clone()))));
        assert_eq!(last.entry.detail.get("changes_patching"), Some(&Value::Bool(true)));
        assert_eq!(last.entry.detail.get("weakened"), Some(&Value::Bool(false)));
        assert_eq!(last.entry.detail.get("previous_version"), Some(&Value::Int(1)));
        assert_eq!(last.entry.detail.get("version"), Some(&Value::Int(2)));
        assert_eq!(last.entry.detail.get("compiled_devices"), Some(&Value::Int(2)));
        assert_eq!(last.entry.detail.get("kept_devices"), Some(&Value::Int(0)));
        assert_eq!(
            last.entry.detail.get("changed_devices"),
            Some(&Value::Int(i64::try_from(edited.changed_devices).expect("small")))
        );
        let (stored, made) = desk.stored_and_made(&new).await;
        assert_eq!(stored, made, "and the PC is served again");

        // Unrelated unreadable `unused` policy still cannot be assigned and can still be deleted.
        let refused =
            desk.send("PUT", "policy-assignments", &desk.cookie, Some(&assignment(&unused, everywhere))).await;
        assert_eq!(refused.status, 409, "{}", refused.text());
        let path = format!("policies/{}?base_version=1", unused.id);
        assert_eq!(desk.send("DELETE", &path, &desk.cookie, None).await.status, 204);
        desk.close().await;
    });
}

/// `PR-95`, `MT-186`, item 1: the bytes for an agent that does not take the family are those of before the family existed,
/// whatever is set in it. The hash was taken from the server as it was before `P3.2b2`.
#[test]
fn mt_186_an_old_agent_gets_the_bytes_that_it_got_before_the_family_existed() {
    use ownrmm_db::{DevicePolicyCascade, GlobalPolicies, GlobalPolicyRow, PolicyAssignmentRow, PolicyRow, TagRow};
    use ownrmm_db::{StoredDecision, TargetedDecision, TenantPolicies};
    let id = |n: u8| Id::from_bytes([1, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n]);
    let global_row = |n, family: &str, version, document: &str| GlobalPolicyRow {
        id: id(n),
        family: family.to_owned(),
        version,
        document_json: document.to_owned(),
        updated_by: id(90),
        updated_ms: 1,
    };
    let mut tenant = TenantPolicies::default();
    tenant.tags.insert(id(5), TagRow { id: id(5), name: "T".to_owned(), priority: 7, created_ms: 1 });
    let ring = PolicyTarget::Ring(DeviceRing::Canary);
    for (n, family, version, target, document) in [
        (3, DEFENDER_FAMILY, 2, PolicyTarget::Tenant, r#"{"pua_protection":{"value":"block","locked":false}}"#),
        (4, DEFENDER_FAMILY, 1, ring.clone(), r#"{"network_protection":{"value":"audit","locked":false}}"#),
        (6, DEFENDER_FAMILY, 1, PolicyTarget::Tag(id(5)), r#"{"drift_interval_minutes":{"value":45,"locked":false}}"#),
        (7, WINDOWS_UPDATE_FAMILY, 1, ring, r#"{"enforcement_mode":{"value":"enforce","locked":true}}"#),
    ] {
        let policy = PolicyRow {
            id: id(n),
            family: family.to_owned(),
            name: format!("P{n}"),
            version,
            document_json: document.to_owned(),
            updated_by: id(90),
            updated_ms: 1,
        };
        tenant.policies.insert(id(n), policy);
        let (family, assigned_by) = (family.to_owned(), id(90));
        let assignment =
            PolicyAssignmentRow { id: id(n + 100), policy_id: id(n), family, target, assigned_by, assigned_ms: 1 };
        tenant.assignments.push(assignment);
    }
    let decision = StoredDecision {
        id: id(80),
        key: kb(1),
        decision: UpdateDecision::Hold,
        locked: true,
        reason: "A test".to_owned(),
        version: 1,
        decided_by: id(90),
        decided_ms: 1,
    };
    tenant.decisions.push(TargetedDecision { target: PolicyTarget::Tenant, decision: decision.clone() });
    let network = r#"{"network_protection":{"value":"block","locked":true}}"#;
    let policies = [global_row(1, DEFENDER_FAMILY, 3, network), global_row(8, WINDOWS_UPDATE_FAMILY, 1, "{}")];
    let mut cascade = DevicePolicyCascade {
        device_id: id(9),
        site_id: id(10),
        ring: DeviceRing::Canary,
        policy_schemas: BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)]),
        global: GlobalPolicies {
            global_policy_version: 5,
            builtin_policy_version: 1,
            policies: policies.into_iter().map(|row| (row.family.clone(), row)).collect(),
            decisions: vec![decision],
        },
        tenant,
    };
    let old = compile_from_cascade(&cascade, &id(2)).expect("compiles");
    assert_eq!(old.compiled.canonical_bytes.len(), 4_980);
    let before = "a3b4da80bb11a7aaa0dcfb82d963e735a444ebe4f3c089491e7aea816125f5ab";
    assert_eq!(old.compiled.sha256.to_string(), before);
    assert_eq!(old.unsupported_families, [WINDOWS_UPDATE_FAMILY]);
    cascade.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
    let new = compile_from_cascade(&cascade, &id(2)).expect("compiles");
    assert_ne!(new.compiled.sha256, old.compiled.sha256);
    assert_eq!(new.compiled.document.families.len(), 2);
}

/// How long a commit holds the row of a tenant with 2,500 devices: that long the `hello` of each of them waits. It asserts
/// nothing about time, so it is opt-in and wants a release build on a quiet machine:
/// `OWNRMM_MEASURE_POLICY=1 cargo test --release -p ownrmm-server --locked --lib measure_policy -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement: set OWNRMM_MEASURE_POLICY=1 and pass --ignored --nocapture"]
fn measure_policy_commits_at_2_500_devices() {
    if std::env::var_os("OWNRMM_MEASURE_POLICY").is_none() {
        return;
    }
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let families = json!({ DEFENDER_FAMILY: 1, WINDOWS_UPDATE_FAMILY: 1 }).to_string();
        let mut sites = Vec::new();
        for n in 0..25 {
            let site = create_site(world, &desk.cookie, &desk.tenant, &format!("Site {n:02}")).await;
            world.database.fill_devices(&site.id, 100, &families).await;
            sites.push(site.id);
        }
        // How long somebody waits for the tenant's row who asks for it, over and over, while `work` runs.
        let held = |what: &'static str, method: &'static str, path: String, body: Json| {
            let desk = &desk;
            async move {
                let scope = desk.scope().await;
                let (db, (stop, mut stopped)) = (desk.world.db.clone(), tokio::sync::watch::channel(false));
                let waiter = tokio::spawn(async move {
                    let mut longest = Duration::ZERO;
                    while !*stopped.borrow_and_update() {
                        let mut tx = scope.begin(&db).await.expect("begin");
                        let from = std::time::Instant::now();
                        tx.lock_tenant(Hold::Shared).await.expect("the tenant");
                        longest = longest.max(from.elapsed());
                        let _ = tx.rollback().await;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    longest
                });
                let from = std::time::Instant::now();
                let reply = desk.send(method, &path, &desk.cookie, (!body.is_null()).then_some(&body)).await;
                let whole = from.elapsed();
                stop.send(true).expect("the waiter");
                let longest = waiter.await.expect("the waiter");
                assert!((200..300).contains(&reply.status), "{what}: {}", reply.text());
                let (longest, whole) = (longest.as_millis(), whole.as_millis());
                println!("{what}: the row was held {longest} ms, the request took {whole} ms");
                reply
            }
        };
        let everywhere = json!({ "level": "tenant" });
        let strict = json!({ "network_protection": { "value": "block", "locked": false } });
        let strict = desk.policy(DEFENDER_FAMILY, "Strict", strict).await;
        let assign = || "policy-assignments".to_owned();
        held("first Defender policy", "PUT", assign(), assignment(&strict, everywhere.clone())).await;
        let next = json!({ "network_protection": { "value": "block", "locked": true } });
        let edit = |name: &str, document: Json, version: u64| {
            json!({ "name": name, "document": document, "base_version": version, "base_tenant_revision": null,
                    "base_global_version": null })
        };
        held("Defender edit", "PUT", format!("policies/{}", strict.id), edit("Strict", next, 1)).await;
        let weekly = desk.policy(WINDOWS_UPDATE_FAMILY, "Weekly", mode("enforce")).await;
        held("update policy, no decision", "PUT", assign(), assignment(&weekly, everywhere.clone())).await;

        // The most that WU-126 allows: 128 decisions for all tenants and 256 keys of the device's own.
        for number in 0..256 {
            desk.decide(&PolicyTarget::Tenant, 1_000 + number, APPROVED).await;
        }
        let mut tx = PlatformTx::begin(&world.db).await.expect("begin");
        tx.lock_platform_state().await.expect("the platform");
        for number in 0..128 {
            let (id, key, by, now_ms) = (new_id().expect("an id"), kb(1_000 + number), &desk.admin.id, world.now_ms());
            let decision = UpdateDecision::Hold;
            let new = NewDecision { id: &id, key: &key, decision, locked: false, reason: "A test", by, now_ms };
            tx.set_global_update_decision(&new, 128).await.expect("a decision");
        }
        tx.commit().await.expect("commit");
        let calm = edit("Weekly", mode("observe"), 1);
        held("update policy, 384 decisions", "PUT", format!("policies/{}", weekly.id), calm).await;
        let next = json!({ "network_protection": { "value": "audit", "locked": true } });
        held("Defender edit, 384 decisions", "PUT", format!("policies/{}", strict.id), edit("Strict", next, 2)).await;

        // Something at every site and every ring, so that each combination is imagined.
        for site in &sites {
            desk.decide(&PolicyTarget::Site(site.clone()), 1_000, UpdateDecision::Hold).await;
        }
        for ring in DeviceRing::ALL {
            desk.decide(&PolicyTarget::Ring(ring), 1_001, UpdateDecision::Hold).await;
        }
        let again = edit("Weekly", mode("enforce"), 2);
        held("update policy, 384 decisions, 25 sites and 3 rings", "PUT", format!("policies/{}", weekly.id), again)
            .await;
        let preview = json!({ "kind": "delete_policy", "policy_id": weekly.id.as_str() });
        held("preview of its end", "POST", "policies/preview".to_owned(), preview).await;
        desk.close().await;
    });
}

/// `MT-186.8`: `PUT .../devices/{device_id}/placement` reports `kept_devices` in the response and records both
/// `compiled_devices` and `kept_devices` in the `device.placement` audit detail.
#[test]
fn mt_186_8_device_placement_reports_kept_devices_in_response_and_audit() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site_a = create_site(world, &desk.cookie, &desk.tenant, "Site A").await;
        let site_b = create_site(world, &desk.cookie, &desk.tenant, "Site B").await;
        let tag = create_tag(world, &desk.cookie, &desk.tenant, "Extra", 10).await;

        let (over_dev, over_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site_a.id, "over-dev", 41).await;
        let (ok_dev, ok_key) = enroll_via_api(world, &desk.cookie, &desk.tenant, &site_a.id, "ok-dev", 42).await;
        let _over_ws = desk.connect(&over_dev, &over_key, &BOTH).await;
        let _ok_ws = desk.connect(&ok_dev, &ok_key, &BOTH).await;

        let paths = |prefix: &str, count: usize| {
            let members: Vec<_> = (0..count).map(|n| format!("C:\\{prefix}{n}")).collect();
            json!({ "exclusion_paths": { "values": members, "locked": false } })
        };
        let mine = desk.policy(DEFENDER_FAMILY, "OverMine", paths("own", 40)).await;
        desk.assign(&mine, json!({ "level": "device", "device_id": over_dev.as_str() })).await;
        let global_body = json!({ "base_version": 0, "document": paths("all", 40) }).to_string();
        let set_global =
            world.call("PUT", "/api/v1/policies/global/defender", Some(&desk.admin_cookie), Some(&global_body)).await;
        assert_eq!(set_global.status, 200, "{}", set_global.text());

        // 1. Over-limit device moved to another site/ring/tag: preview and commit both report kept=1, compiled=0.
        let preview = desk
            .preview(json!({
                "kind": "place_device",
                "device_id": over_dev.as_str(),
                "site_id": site_b.id.as_str(),
                "ring": "critical",
                "tag_ids": [tag.id.as_str()],
            }))
            .await;
        assert_eq!(preview.kept_device_count, 1);

        let moved_reply = desk.place(&over_dev, &site_b.id, "critical", &[&tag.id]).await;
        assert_eq!(moved_reply.status, 200, "{}", moved_reply.text());
        let moved: DevicePlacementResponse =
            serde_json::from_slice(&moved_reply.body).expect("DevicePlacementResponse");
        assert!(!moved.hash_changed);
        assert_eq!(moved.kept_devices, 1, "DevicePlacementResponse must report kept_devices == 1");

        let audit_after_kept = world.tenant_audit(&desk.tenant, &desk.owner).await;
        let kept_entry = audit_after_kept
            .iter()
            .rev()
            .find(|e| e.entry.action == "device.placement")
            .expect("device.placement audit entry");
        assert_eq!(kept_entry.entry.detail.get("compiled_devices"), Some(&Value::Int(0)));
        assert_eq!(kept_entry.entry.detail.get("kept_devices"), Some(&Value::Int(1)));

        // 2. Zero-control: healthy device already compiled at current global policy moved between sites with the same
        //    ring (identical compiled policy hash) reports kept_devices == 0, hash_changed == false, compiled_devices == 1.
        let _ = desk.swept(&ok_dev).await;
        let ok_reply = desk.place(&ok_dev, &site_b.id, "standard", &[]).await;
        assert_eq!(ok_reply.status, 200, "{}", ok_reply.text());
        let ok: DevicePlacementResponse = serde_json::from_slice(&ok_reply.body).expect("DevicePlacementResponse");
        assert!(!ok.hash_changed);
        assert_eq!(ok.kept_devices, 0, "DevicePlacementResponse must report kept_devices == 0");

        let audit_after_ok = world.tenant_audit(&desk.tenant, &desk.owner).await;
        let ok_entry = audit_after_ok
            .iter()
            .rev()
            .find(|e| e.entry.action == "device.placement")
            .expect("device.placement audit entry");
        assert_eq!(ok_entry.entry.detail.get("compiled_devices"), Some(&Value::Int(1)));
        assert_eq!(ok_entry.entry.detail.get("kept_devices"), Some(&Value::Int(0)));

        // 3. No-op placement also returns kept_devices == 0.
        let noop_reply = desk.place(&ok_dev, &site_b.id, "standard", &[]).await;
        assert_eq!(noop_reply.status, 200, "{}", noop_reply.text());
        let noop: DevicePlacementResponse = serde_json::from_slice(&noop_reply.body).expect("DevicePlacementResponse");
        assert_eq!(noop.kept_devices, 0);

        desk.close().await;
    });
}

/// `MT-186.1`, `MT-186.8`: an unreadable stored `windows_update` policy during `hello` must not drop the connection
/// or roll back `policy_schemas` for an affected agent (it keeps the old compiled policy, marks due, and sets the
/// 5-minute lease), and must not block an unaffected Defender-only agent from compiling and receiving Defender policy.
#[test]
fn mt_186_1_mt_186_8_unreadable_stored_policy_on_hello_keeps_schemas_and_connection() {
    ownrmm_db::testing::run(async {
        let Some(desk) = Desk::open().await else { return };
        let world = &desk.world;
        let site = create_site(world, &desk.cookie, &desk.tenant, "Main").await;
        let (affected, affected_key) =
            enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "wu-hello", 71).await;
        let (defender_only, defender_only_key) =
            enroll_via_api(world, &desk.cookie, &desk.tenant, &site.id, "def-hello", 72).await;

        // 1. Give `affected` an initial compiled Defender policy while healthy, then disconnect.
        let ws_init = desk.connect(&affected, &affected_key, &BOTH[..1]).await;
        let initial_kept = desk.stored_and_kept(&affected).await;
        drop(ws_init);

        // 2. Corrupt both a tenant-assigned and global `windows_update` policy.
        let quiet = json!({ "snooze_limit": { "value": 1, "locked": false } });
        let broken_tenant = desk.policy(WINDOWS_UPDATE_FAMILY, "BrokenHello", quiet.clone()).await;
        desk.assign(&broken_tenant, json!({ "level": "tenant" })).await;
        let global_path = "/api/v1/policies/global/windows_update";
        let global_body = json!({ "base_version": 0, "document": quiet }).to_string();
        let global_reply = world.call("PUT", global_path, Some(&desk.admin_cookie), Some(&global_body)).await;
        assert_eq!(global_reply.status, 200, "{}", global_reply.text());
        let global_saved: GlobalPolicyUpdateResponse = serde_json::from_slice(&global_reply.body).expect("global");
        let global_id = global_saved.policy.id.expect("global id");

        let unreadable = r#"{"a_later_setting": {"value": 1, "locked": false}}"#;
        world.database.set_policy_document(&broken_tenant.id, false, unreadable).await;
        world.database.set_policy_document(&global_id, true, unreadable).await;

        // 3. Unaffected Defender-only agent connects fresh while global/tenant `windows_update` policies are unreadable:
        //    must compile and receive its Defender policy cleanly (`MT-186.1`).
        let mut ws_def =
            TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.7", SUBPROTOCOL_V1).await;
        let _ = ws_def.authenticate(&defender_only, &defender_only_key, world.now_ms()).await;
        let mut def_hello = sample_hello(&[]);
        def_hello.policy_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        ws_def.send_agent_frame(1, None, AgentFrame::Hello(Box::new(def_hello))).await;
        let def_doc = next_policy(&mut ws_def).await;
        assert!(def_doc.families.contains_key(DEFENDER_FAMILY), "Defender-only agent must receive defender family");
        drop(ws_def);

        // 3b. Direct `compile_from_cascade` check: when a cascade contains unreadable `windows_update` documents
        //     but `policy_schemas` does not support `windows_update` v1 (e.g., Defender-only or unsupported major 0),
        //     `input_of` ignores `windows_update` unreadability and compiles Defender cleanly (`MT-186.1`).
        let scope = desk.scope().await;
        let mut rtx = scope.begin_read(&world.db).await.expect("read cascade");
        let mut loaded_cascade = rtx.load_device_policy_cascade(&affected).await.expect("cascade").expect("device");
        let _ = rtx.rollback().await;
        loaded_cascade.policy_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        let compiled_def_only = compile_from_cascade(&loaded_cascade, &desk.tenant).expect("defender-only compiles");
        assert!(compiled_def_only.compiled.document.families.contains_key(DEFENDER_FAMILY));
        assert!(!compiled_def_only.compiled.document.families.contains_key(WINDOWS_UPDATE_FAMILY));
        loaded_cascade.policy_schemas =
            BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16), (WINDOWS_UPDATE_FAMILY.to_owned(), 0u16)]);
        let compiled_zero = compile_from_cascade(&loaded_cascade, &desk.tenant).expect("major 0 compiles defender");
        assert!(compiled_zero.compiled.document.families.contains_key(DEFENDER_FAMILY));
        assert!(!compiled_zero.compiled.document.families.contains_key(WINDOWS_UPDATE_FAMILY));

        // 4. Affected agent reconnects adding `windows_update: 1`: must NOT close GoingAway, must persist its new
        //    `policy_schemas`, keep existing compiled policy untouched, and arm due+lease for recompiler retry (`MT-186.8`).
        let mut ws_aff =
            TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.8", SUBPROTOCOL_V1).await;
        let _ = ws_aff.authenticate(&affected, &affected_key, world.now_ms()).await;
        let mut aff_hello = sample_hello(&[]);
        aff_hello.policy_schemas =
            BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16), (WINDOWS_UPDATE_FAMILY.to_owned(), 1u16)]);
        aff_hello.policy_sha256 = Some(ownrmm_proto::encoding::Sha256Hex(initial_kept.1));
        ws_aff.send_agent_frame(1, None, AgentFrame::Hello(Box::new(aff_hello))).await;
        nothing_waits(&mut ws_aff).await;
        assert_eq!(desk.stored_and_kept(&affected).await, initial_kept, "existing compiled policy must stay intact");
        assert!(world.database.device_policy_lease_active(&affected).await, "5-minute retry lease must be active");

        // Verify `policy_schemas` persisted in DB (includes windows_update: 1).
        let scope = desk.scope().await;
        let mut rtx = scope.begin_read(&world.db).await.expect("read cascade");
        let cascade = rtx.load_device_policy_cascade(&affected).await.expect("cascade").expect("device");
        let _ = rtx.rollback().await;
        assert_eq!(cascade.policy_schemas.get(WINDOWS_UPDATE_FAMILY), Some(&1u16), "policy_schemas must persist");

        // 5. Repair stored policies and expire lease -> recompiler compiles and delivers the updated policy cleanly.
        world.database.set_policy_document(&broken_tenant.id, false, &quiet.to_string()).await;
        world.database.set_policy_document(&global_id, true, &quiet.to_string()).await;
        world.database.make_policy_retry_due(&affected).await;
        let _ = desk.swept(&affected).await;
        assert_ne!(
            desk.stored_and_kept(&affected).await.1,
            initial_kept.1,
            "repaired policy must compile after lease expiry"
        );
        let _ = next_policy(&mut ws_aff).await;

        drop(ws_aff);
        desk.close().await;
    });
}
