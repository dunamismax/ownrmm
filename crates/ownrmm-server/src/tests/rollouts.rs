//! A rollout from its start to its end on real sockets, with PCs that do what an agent does (`docs/spec/self-update.md`,
//! `UP-27` to `UP-41`; `docs/spec/protocol.md`, `PR-226`; `docs/spec/multi-tenancy.md`, `MT-192` to `MT-194`).
//!
//! The PCs are simulated. What a real one does with an offer, and how it goes back by itself, is proved in
//! `ownrmm-agent-core` (`tests/update*.rs`) and on Windows (`installer/windows/msi/lifecycle.ps1`).

use std::sync::atomic::{AtomicBool, Ordering};

use ownrmm_db::testing::waiting_at;
use ownrmm_proto::api::rollouts::{
    AgentReleasesResponse, AgentRolloutInfo, AgentRolloutPreviewResponse, AgentRolloutResponse,
    AgentRolloutStartedResponse, AgentRolloutState, AgentRolloutTargetInfo, DeviceAgentUpdateResponse,
    RolloutTargetState,
};
use ownrmm_proto::api::{DeviceRing, Page};
use ownrmm_proto::channel::{AgentFrame, Bye, ByeReason, ServerFrame, UpdateState, close, decode_server_frame};
use ownrmm_proto::encoding::{FixedBytes, Id, Version};
use ownrmm_proto::job::{JobRef, START_GRANT_FEATURE, StartNonce, StartRequest};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::manifest::open_manifest;
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::update::UPDATE_FEATURE;
use serde_json::{Value as Json, json};
use tokio::sync::Notify;

use super::channel::{ClientWsEvent, enroll_device};
use super::client::Reply;
use super::releases::{Store, release_keys, until, v};
use super::update_status::{Agent, status};
use super::world::{Account, World, actions};
use super::*;
use crate::channel::JobHookPoint;
use crate::rollout_worker::look;

const HOUR: u64 = 3_600_000;
const NEW: Version = v(1, 5);
const ROLLOUTS: &str = "/api/v1/agent-rollouts";

/// A PC with its identity, its tenant and its connection.
struct SimPc {
    key: (Id, SigningKey),
    tenant: Id,
    agent: Agent,
}

struct Scene {
    world: World,
    store: Store,
    admin: Account,
    tenants: [Id; 2],
}

fn read<T: serde::de::DeserializeOwned>(reply: &Reply) -> T {
    serde_json::from_slice(&reply.body).unwrap_or_else(|_| panic!("{} {}", reply.status, reply.text()))
}

/// The server writes down when it saw a PC only when a test asks for it (`Scene::seen`). Its own flusher does it at any
/// moment, so whether a PC has passed would depend on how fast the machine is.
fn quiet(bounds: Bounds) -> Bounds {
    Bounds {
        // `Agent::hears` asks for an error each time.
        channel_errors_per_minute: 1_000,
        presence_batch_interval: Duration::from_secs(3_600),
        presence_flush_interval: Duration::ZERO,
        ..bounds
    }
}

impl Scene {
    async fn start(bounds: Bounds) -> Option<Self> {
        Self::start_with_versions(bounds, &[NEW]).await
    }

    async fn start_with_versions(bounds: Bounds, versions: &[Version]) -> Option<Self> {
        let store = Store::new();
        for &version in versions {
            let body = format!("the agent, version {version}");
            store.add(version, v(0, 0), body.as_bytes());
        }
        let world = World::start_with_releases(quiet(bounds), store.path(), release_keys()).await?;
        let expected = versions.len();
        until("the look", || world.state().0.releases.count() == expected).await;
        let admin = world.operator("rollouts", true).await;
        let cookie = world.session(&admin).await;
        let tenants = [world.tenant(&cookie, "Clinic").await, world.tenant(&cookie, "Workshop").await];
        Some(Self { world, store, admin, tenants })
    }

    /// Asks as an administrator who has just proved who they are.
    async fn call(&self, method: &str, path: &str, body: Option<&Json>) -> Reply {
        let cookie = self.world.session(&self.admin).await;
        self.world.call(method, path, Some(&cookie), body.map(Json::to_string).as_deref()).await
    }

    async fn pc(&self, tenant: usize, seed: u8, ring: &str) -> SimPc {
        let cookie = self.world.session(&self.admin).await;
        let tenant = self.tenants[tenant].clone();
        let key = enroll_device(&self.world, &cookie, &tenant, &format!("Site {seed}"), seed).await;
        self.world.database.change_device(&key.0, &format!("ring = '{ring}'")).await;
        let agent = Agent::connect(&self.world, &key, v(1, 0), &[UPDATE_FEATURE], true).await;
        let mut pc = SimPc { key, tenant, agent };
        assert_eq!(pc.agent.hears().await, []);
        pc
    }

    async fn begin(&self, waiting_hours: u32) -> Id {
        self.begin_version(NEW, waiting_hours).await
    }

    async fn begin_version(&self, version: Version, waiting_hours: u32) -> Id {
        let body =
            json!({ "version": version.to_string(), "waiting_hours": waiting_hours, "reason": "the autumn release" });
        let reply = self.call("POST", ROLLOUTS, Some(&body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        read::<AgentRolloutStartedResponse>(&reply).rollout.id
    }

    async fn end_rollout(&self, rollout: &Id) {
        let reply = self.call("POST", &format!("{ROLLOUTS}/{rollout}/end"), Some(&json!({}))).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
    }

    async fn look(&self) {
        look(&self.world.state().0).await.expect("a look");
    }

    async fn detail(&self, rollout: &Id) -> AgentRolloutResponse {
        read(&self.call("GET", &format!("{ROLLOUTS}/{rollout}"), None).await)
    }

    /// The state of a PC as the operators see it, and how many offers it had.
    async fn state(&self, rollout: &Id, pc: &SimPc) -> (RolloutTargetState, Option<String>, u32) {
        let page: Page<AgentRolloutTargetInfo> =
            read(&self.call("GET", &format!("{ROLLOUTS}/{rollout}/targets"), None).await);
        let row = page.items.into_iter().find(|row| row.device_id == pc.key.0).expect("a target");
        (row.state, row.reason, row.offers)
    }

    /// The PC says something, and the server writes down when it saw it, as its own flusher does.
    async fn seen(&self, pc: &mut SimPc) {
        assert_eq!(pc.agent.hears().await, []);
        let state = &self.world.state().0;
        let report = state.presence.flush_once(&state.db, state.clock.monotonic_ms()).await.expect("a flush");
        assert_eq!(report.updated, report.attempted as u64, "no write is dropped");
    }

    async fn restart(self, bounds: Bounds) -> Self {
        let expected = self.world.state().0.releases.count();
        let Self { world, store, admin, tenants } = self;
        let world = world.restart_with_releases(quiet(bounds), store.path(), release_keys()).await;
        until("the look", || world.state().0.releases.count() == expected).await;
        Self { world, store, admin, tenants }
    }
}

impl SimPc {
    /// Connects anew, as an agent that restarted does: with the version that runs, and with its last outcome.
    async fn connect(&mut self, scene: &Scene, version: Version, outcome: Option<(UpdateState, Option<&str>)>) {
        self.connect_with(scene, version, outcome.map(|(state, reason)| (NEW, state, reason))).await;
    }

    async fn connect_with(
        &mut self,
        scene: &Scene,
        version: Version,
        outcome: Option<(Version, UpdateState, Option<&str>)>,
    ) {
        self.agent = Agent::connect(&scene.world, &self.key, version, &[UPDATE_FEATURE], true).await;
        if let Some((of_version, state, reason)) = outcome {
            self.agent.say(&status(of_version, state, reason)).await;
        }
        assert_eq!(self.agent.hears().await, []);
    }

    /// The offers that have come. Each is the owner's own.
    async fn offers(&mut self) -> usize {
        self.offers_version(NEW).await
    }

    async fn offers_version(&mut self, expected: Version) -> usize {
        let heard = self.agent.hears().await;
        for frame in &heard {
            let ServerFrame::UpdateOffer(offer) = frame else { panic!("{frame:?}") };
            assert_eq!(open_manifest(&offer.manifest, &release_keys()).expect("signed").version, expected);
        }
        heard.len()
    }

    async fn answers(&mut self, state: UpdateState, reason: Option<&str>) {
        self.answers_version(NEW, state, reason).await;
    }

    async fn answers_version(&mut self, of_version: Version, state: UpdateState, reason: Option<&str>) {
        // Before it knows the key an agent names no version (`UP-6`).
        let version = if state == UpdateState::Refused { v(0, 0) } else { of_version };
        self.agent.say(&status(version, state, reason)).await;
        assert_eq!(self.agent.hears().await, []);
    }

    /// Takes the offer and comes back on the new version.
    async fn updates(&mut self, scene: &Scene) {
        self.updates_to(scene, NEW).await;
    }

    async fn updates_to(&mut self, scene: &Scene, version: Version) {
        assert_eq!(self.offers_version(version).await, 1);
        self.answers_version(version, UpdateState::Downloading, None).await;
        self.connect_with(scene, version, Some((version, UpdateState::Installed, None))).await;
        scene.seen(self).await;
    }

    fn aside(&self, state: &str, reason: Option<&str>) -> Json {
        json!({ "tenant_id": self.tenant, "device_id": self.key.0, "state": state, "state_reason": reason })
    }
}

#[test]
fn q_16_up_33_up_41_the_rings_follow_each_other_and_a_restart_forgets_nothing() {
    check_rollback("timeout_ack");
}

#[test]
fn q_180_up_36_a_connection_rollback_stops_the_version_across_a_restart_and_a_set_aside() {
    check_rollback("timeout_connect");
}

#[test]
fn q_180_up_36_a_repeat_on_the_same_connection_can_be_the_first_match() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut pc = scene.pc(0, 221, "canary").await;
        let mut peer = scene.pc(1, 222, "canary").await;
        // SR-014 (`Q-310`): an unoffered PC (`offers == 0`) repeating `timeout_connect` must NOT burn the version.
        pc.answers(UpdateState::RolledBack, Some("timeout_connect")).await;
        let rollout = scene.begin(24).await;
        let word = json!({ "pcs": [pc.aside("rolled_back", None)], "reason": "prior report" });
        let reply = scene.call("POST", &format!("{ROLLOUTS}/{rollout}/set-aside"), Some(&word)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert!(!read::<AgentRolloutResponse>(&reply).is_stopped);
        pc.answers(UpdateState::RolledBack, Some("timeout_connect")).await;
        let detail = scene.detail(&rollout).await;
        assert_eq!(detail.rings[0].blocking, 1, "the waiting peer alone");
        assert!(!detail.is_stopped, "unoffered PC (offers == 0) repeat must not trigger version stop");

        // Once `peer` is genuinely offered (`offers > 0`), its `timeout_connect` triggers `connection_rollback`
        // and keeps the rollout stopped even after setting `peer` aside (`Q-180`, `R-5`).
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(peer.offers().await, 1);
        peer.answers(UpdateState::RolledBack, Some("timeout_connect")).await;
        let word2 = json!({ "pcs": [peer.aside("rolled_back", Some("timeout_connect"))], "reason": "offered" });
        let reply2 = scene.call("POST", &format!("{ROLLOUTS}/{rollout}/set-aside"), Some(&word2)).await;
        assert_eq!(reply2.status, 200, "{}", reply2.text());
        assert!(read::<AgentRolloutResponse>(&reply2).is_stopped);
        scene.world.stop().await;
    });
}

/// `PR-212.1`, `UP-34.1`, `MT-179`: repeating an identical `Failed` `update.status` on the same connection after a
/// rollout begins must transition the waiting rollout target to `failed` while keeping the device's original outcome
/// timestamp unchanged.
#[test]
fn pr_212_1_up_34_1_mt_179_same_connection_failed_repeat_transitions_new_rollout_target() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut pc = scene.pc(0, 226, "canary").await;

        // 1. Report `Failed` for version NEW on this connection BEFORE any rollout exists.
        pc.answers(UpdateState::Failed, Some("download")).await;
        let path = format!("/api/v1/tenants/{}/devices/{}/agent-update", pc.tenant, pc.key.0);
        let before: DeviceAgentUpdateResponse = read(&scene.call("GET", &path, None).await);
        let original_outcome_ms = before.outcome.expect("original device outcome").reported_ms;

        // 2. Advance wall clock and start a rollout for NEW (target starts waiting, 0 offers).
        scene.world.wall().advance_ms(10_000);
        let rollout = scene.begin(0).await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Waiting, None, 0));

        // 3. Repeat the exact same `Failed` status on the same connection with zero offers sent.
        pc.answers(UpdateState::Failed, Some("download")).await;
        assert_eq!(
            scene.state(&rollout, &pc).await,
            (RolloutTargetState::Failed, Some("download".into()), 0),
            "same-connection Failed repeat must transition the newly started rollout target to failed"
        );
        let after: DeviceAgentUpdateResponse = read(&scene.call("GET", &path, None).await);
        assert_eq!(
            after.outcome.map(|o| o.reported_ms),
            Some(original_outcome_ms),
            "device-level original outcome timestamp must remain unchanged"
        );
        scene.world.stop().await;
    });
}

fn check_rollback(cause: &str) {
    ownrmm_db::testing::run(async {
        let Some(mut scene) = Scene::start(roomy_bounds()).await else { return };
        let mut good = scene.pc(0, 221, "canary").await;
        let mut bad = scene.pc(1, 222, "canary").await;
        let mut standard = [scene.pc(0, 223, "standard").await, scene.pc(1, 224, "standard").await];
        let mut critical = scene.pc(1, 225, "critical").await;
        let rollout = scene.begin(24).await;

        // UP-37, item 2: not before the last outcome of each has come. (Each sign-in moves the clock by 30 seconds.)
        good.connect(&scene, v(1, 0), None).await;
        bad.connect(&scene, v(1, 0), None).await;
        scene.look().await;
        assert_eq!((good.offers().await, bad.offers().await), (0, 0));
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        good.updates(&scene).await;
        // This one goes back by itself. Only the connection failure also stops the version (R-5).
        assert_eq!(bad.offers().await, 1);
        bad.answers(UpdateState::Downloading, None).await;
        bad.connect(&scene, v(1, 0), Some((UpdateState::RolledBack, Some(cause)))).await;
        assert_eq!(scene.state(&rollout, &bad).await, (RolloutTargetState::RolledBack, Some(cause.into()), 1));

        // One PC that went back holds everything up, however long the other works well.
        scene.world.wall().advance_ms(48 * HOUR);
        scene.seen(&mut good).await;
        scene.look().await;
        let detail = scene.detail(&rollout).await;
        let (stopped, proven, missing) = (detail.is_stopped, detail.is_proven, detail.is_program_missing);
        assert_eq!((stopped, proven, missing), (true, true, false), "stopped, proven, program missing");
        assert_eq!(detail.rings[0].blocking, 1);
        assert_eq!(detail.rings[1].opened_ms, None);

        // The server restarts. It knows all of it, and sends the version to nobody who went back from it.
        scene = scene.restart(roomy_bounds()).await;
        good.connect(&scene, NEW, Some((UpdateState::Installed, None))).await;
        bad.connect(&scene, v(1, 0), Some((UpdateState::RolledBack, Some(cause)))).await;
        for pc in &mut standard {
            pc.connect(&scene, v(1, 0), None).await;
        }
        critical.connect(&scene, v(1, 0), None).await;
        scene.world.wall().advance_ms(HOUR);
        scene.look().await;
        for pc in [&mut good, &mut bad, &mut critical].into_iter().chain(&mut standard) {
            assert_eq!(pc.offers().await, 0);
        }

        // A person sets the PC aside. This lifts no bar and clears only the individual hold.
        let word =
            json!({ "pcs": [bad.aside("rolled_back", Some(cause))], "reason": "a firewall, and not the release" });
        let reply = scene.call("POST", &format!("{ROLLOUTS}/{rollout}/set-aside"), Some(&word)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let aside = read::<AgentRolloutResponse>(&reply);
        assert_eq!(aside.rings[0].blocking, 0);
        assert!(aside.is_proven);
        assert_eq!(aside.is_stopped, cause == "timeout_connect");
        scene.seen(&mut good).await;
        scene.look().await;
        if cause == "timeout_connect" {
            let detail = scene.detail(&rollout).await;
            assert!(detail.is_stopped && detail.is_proven);
            assert_eq!(detail.rings[1].opened_ms, None);
            for pc in [&mut good, &mut bad, &mut critical].into_iter().chain(&mut standard) {
                assert_eq!(pc.offers().await, 0);
            }
            // No reporter has reconnected to reconstruct a lost stop.
            scene = scene.restart(roomy_bounds()).await;
            assert!(scene.detail(&rollout).await.is_stopped);
            bad.connect(&scene, v(1, 0), Some((UpdateState::RolledBack, Some(cause)))).await;
            assert!(scene.detail(&rollout).await.is_stopped);
        } else {
            assert!(scene.detail(&rollout).await.rings[1].opened_ms.is_some());
            assert_eq!((good.offers().await, bad.offers().await, critical.offers().await), (0, 0, 0));
            for pc in &mut standard {
                pc.updates(&scene).await;
            }

            // The last ring waits for the whole of the one before, and then the rollout ends by itself.
            scene.world.wall().advance_ms(24 * HOUR);
            scene.seen(&mut good).await;
            scene.seen(&mut standard[0]).await;
            scene.look().await;
            assert_eq!(scene.detail(&rollout).await.rings[2].opened_ms, None);
            scene.seen(&mut standard[1]).await;
            scene.look().await;
            critical.updates(&scene).await;
            scene.world.wall().advance_ms(24 * HOUR);
            for pc in [&mut good, &mut critical].into_iter().chain(&mut standard) {
                scene.seen(pc).await;
            }
            scene.look().await;
            let done = scene.detail(&rollout).await.rollout;
            assert_eq!((done.state, done.changed_by), (AgentRolloutState::Finished, None));
            scene.look().await;
            assert_eq!(bad.offers().await, 0);
        }

        // Every step is in the platform's chain, and the PC that was set aside in its own tenant's alone.
        let all = scene.world.platform_audit().await;
        let of_rollout: Vec<_> =
            actions(&all).into_iter().filter(|action| action.starts_with("agent_rollout")).collect();
        if cause == "timeout_connect" {
            assert_eq!(of_rollout, ["agent_rollout.start", "agent_rollout.set_aside"]);
        } else {
            assert_eq!(
                of_rollout,
                [
                    "agent_rollout.start",
                    "agent_rollout.set_aside",
                    "agent_rollout.ring_opened",
                    "agent_rollout.ring_opened",
                    "agent_rollout.finished"
                ]
            );
        }
        for (tenant, expected) in [(0, 0), (1, 1)] {
            let chain = scene.world.tenant_audit(&scene.tenants[tenant], &scene.admin).await;
            let found = actions(&chain).into_iter().filter(|action| *action == "agent_rollout.set_aside").count();
            assert_eq!(found, expected);
        }
        scene.world.stop().await;
    });
}

#[test]
fn up_38_pr_226_a_pc_that_forgot_its_offer_is_asked_again_and_one_that_is_at_it_is_left_alone() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut pc = scene.pc(0, 231, "canary").await;
        let rollout = scene.begin(0).await;
        scene.world.wall().advance_ms(30_000);
        // Another refusal than the answer to an offer changes nothing.
        pc.answers(UpdateState::Refused, Some("retired_key")).await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Waiting, None, 0));
        scene.look().await;
        assert_eq!(pc.offers().await, 1);
        pc.answers(UpdateState::Downloading, None).await;

        // It restarts during the download and says nothing of it. It is asked again, on its own place.
        scene.world.wall().advance_ms(HOUR);
        pc.connect(&scene, v(1, 0), None).await;
        scene.look().await;
        assert_eq!(pc.offers().await, 0, "its outcome may still come");
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(pc.offers().await, 1);
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Offered, None, 2));

        // Its connection was cut, and it is at the update still. That was no new try, and it is left alone for a while.
        pc.answers(UpdateState::Refused, Some("busy")).await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Offered, None, 1));
        scene.world.wall().advance_ms(25 * 60_000);
        scene.look().await;
        assert_eq!(pc.offers().await, 0);

        // The release is signed with a key that this PC has retired. The refusal names no version, and ends the offers.
        scene.world.wall().advance_ms(5 * 60_000);
        scene.look().await;
        assert_eq!(pc.offers().await, 1);
        pc.answers(UpdateState::Refused, Some("retired_key")).await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Refused, Some("retired_key".into()), 2));
        scene.world.wall().advance_ms(48 * HOUR);
        scene.look().await;
        assert_eq!(pc.offers().await, 0);
        scene.world.stop().await;
    });
}

#[test]
fn up_28_up_30_the_same_failure_a_second_time_is_a_second_failure() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut pc = scene.pc(0, 232, "canary").await;
        let rollout = scene.begin(0).await;
        scene.world.wall().advance_ms(30_000);
        for offers in 1..=3 {
            scene.look().await;
            assert_eq!(pc.offers().await, 1, "offer {offers}");
            pc.answers(UpdateState::Downloading, None).await;
            // On the same connection and in the same words each time.
            pc.answers(UpdateState::Failed, Some("download")).await;
            assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Failed, Some("download".into()), offers));
            scene.world.wall().advance_ms(24 * HOUR - 300_000);
            scene.look().await;
            assert_eq!(pc.offers().await, 0, "a day has not gone by");
            scene.world.wall().advance_ms(300_000);
        }
        scene.look().await;
        assert_eq!(pc.offers().await, 0, "it has had its three");
        scene.world.stop().await;
    });
}

#[test]
fn up_29_no_more_than_the_places_at_once() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { rollout_places: 2, ..roomy_bounds() };
        let Some(scene) = Scene::start(bounds).await else { return };
        let mut pcs = Vec::new();
        for (n, seed) in (233..237).enumerate() {
            pcs.push(scene.pc(n % 2, seed, "canary").await);
        }
        scene.begin(0).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        scene.look().await;
        let mut had = Vec::new();
        for pc in &mut pcs {
            had.push(pc.offers().await);
        }
        assert_eq!(had.iter().sum::<usize>(), 2, "{had:?}");
        // One of the two is done: its place goes to one more, and only that one.
        let first = had.iter().position(|had| *had == 1).expect("one has an offer");
        pcs[first].connect(&scene, NEW, Some((UpdateState::Installed, None))).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        scene.look().await;
        let mut more = 0;
        for pc in &mut pcs {
            more += pc.offers().await;
        }
        assert_eq!(more, 1);
        scene.world.stop().await;
    });
}

#[test]
fn up_44_the_preview_says_on_how_many_pcs_a_saved_policy_begins_to_count() {
    ownrmm_db::testing::run(async {
        for (devices_at_most, known) in [(10_000, true), (0, false)] {
            let turn_wait = std::time::Duration::from_secs(2);
            let bounds = Bounds { update_preview_devices: devices_at_most, turn_wait, ..roomy_bounds() };
            let Some(scene) = Scene::start(bounds).await else { return };
            let days = json!([{ "days": ["sunday"], "start_minute": 120, "length_minutes": 180 }]);
            let set = |value: Json| json!({ "value": value, "locked": false });
            // The first tenant: the policy enforces, in a window, and restarts with a notice. One of its PCs only observes.
            let first = json!({ "enforcement_mode": set(json!("enforce")), "maintenance_windows": set(days.clone()),
                                "restart_policy": set(json!("notify")) });
            let observes = json!({ "enforcement_mode": set(json!("observe")), "maintenance_windows": set(days),
                                   "restart_policy": set(json!("notify")) });
            // The second: it enforces without a window, so nothing installs, and nothing restarts, which it may in one only.
            let second =
                json!({ "enforcement_mode": set(json!("enforce")), "restart_policy": set(json!("window_only")) });
            let policy = async |tenant: usize, name: &str, document: &Json, target: Json| {
                let root = format!("/api/v1/tenants/{}", scene.tenants[tenant]);
                let body = json!({ "family": "windows_update", "name": name, "document": document });
                let made = scene.call("POST", &format!("{root}/policies"), Some(&body)).await;
                assert_eq!(made.status, 201, "{}", made.text());
                let id = read::<Json>(&made)["id"].clone();
                let body = json!({ "policy_id": id, "target": target, "base_policy_version": 1,
                                   "base_tenant_revision": null, "base_global_version": null });
                let reply = scene.call("PUT", &format!("{root}/policy-assignments"), Some(&body)).await;
                assert_eq!(reply.status, 200, "{}", reply.text());
                Id::parse(id.as_str().expect("an identifier")).expect("an identifier")
            };
            let mut pcs = Vec::new();
            for (tenant, seed) in [(0, 161), (0, 162), (0, 163), (1, 164)] {
                pcs.push(scene.pc(tenant, seed, "canary").await);
            }
            policy(0, "All", &first, json!({ "level": "tenant" })).await;
            policy(0, "One", &observes, json!({ "level": "device", "device_id": pcs[2].key.0 })).await;
            let workshop = policy(1, "All", &second, json!({ "level": "tenant" })).await;
            let looks = async || -> AgentRolloutPreviewResponse {
                let asked = json!({ "version": "1.5.0" });
                read(&scene.call("POST", &format!("{ROLLOUTS}/preview"), Some(&asked)).await)
            };
            let begins = looks().await.begins.expect("numbers");
            let expected = if known { (2, 2, 0) } else { (0, 0, 4) };
            assert_eq!((begins.install, begins.restart, begins.not_known), expected);
            if known {
                // One that has the version is not in it, and neither is one whose agent acts on such a policy already.
                pcs[0].connect(&scene, NEW, Some((UpdateState::Installed, None))).await;
                scene.seen(&mut pcs[0]).await;
                scene.world.database.list_updates(&pcs[1].key.0).await;
                let begins = looks().await.begins.expect("numbers");
                assert_eq!((begins.install, begins.restart, begins.not_known), (0, 0, 0));
                // A policy that this server cannot read is no answer. It counts for every PC of that tenant.
                let later = r#"{"a_later_setting": {"value": 1, "locked": false}}"#;
                scene.world.database.set_policy_document(&workshop, false, later).await;
                let begins = looks().await.begins.expect("numbers");
                assert_eq!((begins.install, begins.restart, begins.not_known), (0, 0, 1));
                // Neither are the policies of a tenant that cannot be read at all.
                scene.world.database.set_policy_document(&workshop, false, &second.to_string()).await;
                let path = format!("/api/v1/tenants/{}/policies", scene.tenants[1]);
                let body = json!({ "family": "defender", "name": "Strict", "document": {} });
                let made = scene.call("POST", &path, Some(&body)).await;
                assert_eq!(made.status, 201, "{}", made.text());
                let strict = Id::parse(read::<Json>(&made)["id"].as_str().expect("one")).expect("an identifier");
                scene.world.database.set_policy_document(&strict, false, r#"{"later":{"value":1}}"#).await;
                let begins = looks().await.begins.expect("numbers");
                assert_eq!((begins.install, begins.restart, begins.not_known), (0, 0, 1));
                // While another look at every tenant has the place, the rest of the answer comes all the same.
                let place = std::sync::Arc::clone(&scene.world.state().0.update_preview_of_all);
                let place = place.acquire_owned().await.expect("the place");
                let seen = looks().await;
                let begins = seen.begins.expect("numbers");
                assert_eq!((begins.install, begins.restart, begins.not_known), (0, 0, 3));
                assert_eq!(seen.rings[0].waiting, 3);
                drop(place);
                // Nor does a policy for every tenant that this server cannot read hold up the rollout, as after a step back.
                let blocks = json!({ "pua_protection": { "value": "block", "locked": false } });
                let body = json!({ "base_version": 0, "document": blocks });
                let made = scene.call("PUT", "/api/v1/policies/global/defender", Some(&body)).await;
                assert_eq!(made.status, 200, "{}", made.text());
                let broken = r#"{"later":{"value":1}}"#;
                scene.world.database.break_global_policy("defender", broken).await;
                let begins = looks().await.begins.expect("numbers");
                assert_eq!((begins.install, begins.restart, begins.not_known), (0, 0, 3));
            }
            scene.world.stop().await;
        }
    });
}

#[test]
fn up_32_mt_193_what_the_routes_refuse_and_what_they_say() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let releases: AgentReleasesResponse = read(&scene.call("GET", "/api/v1/agent-releases", None).await);
        assert!(releases.can_serve);
        assert_eq!(releases.releases.iter().map(|release| release.version.as_str()).collect::<Vec<_>>(), ["1.5.0"]);
        let start = |version: &str, hours: u32, reason: &str| json!({ "version": version, "waiting_hours": hours, "reason": reason });
        let refused = async |body: Json, status: u16, code: &str| {
            let reply = scene.call("POST", ROLLOUTS, Some(&body)).await;
            assert_eq!(reply.status, status, "{body}");
            assert!(reply.text().contains(&format!("\"{code}\"")), "{body}: {}", reply.text());
        };
        refused(start("1.6.0", 24, "why"), 409, "rollout_no_release").await;
        refused(start("1.5", 24, "why"), 400, "bad_request").await;
        refused(start("1.5.0", 169, "why"), 400, "bad_request").await;
        refused(start("1.5.0", 24, " "), 400, "rollout_reason").await;
        // Nobody could prove it for the others.
        let standard = scene.pc(0, 241, "standard").await;
        refused(start("1.5.0", 24, "why"), 409, "rollout_no_canary").await;
        let asked = json!({ "version": "1.5.0" });
        let preview: AgentRolloutPreviewResponse =
            read(&scene.call("POST", &format!("{ROLLOUTS}/preview"), Some(&asked)).await);
        assert!(!preview.has_canary && preview.passed_over.is_empty());
        assert_eq!((preview.rings[1].ring, preview.rings[1].waiting), (DeviceRing::Standard, 1));

        let mut canary = scene.pc(1, 242, "canary").await;
        let rollout = scene.begin(24).await;
        refused(start("1.5.0", 24, "why"), 409, "rollout_open").await;

        // UP-40: a pause holds everything, and saying it twice is no second entry.
        let act =
            async |what: &str| scene.call("POST", &format!("{ROLLOUTS}/{rollout}/{what}"), Some(&json!({}))).await;
        for _ in 0..2 {
            assert_eq!(act("pause").await.status, 200);
        }
        scene.world.wall().advance_ms(HOUR);
        scene.look().await;
        assert_eq!(canary.offers().await, 0);
        assert_eq!(act("resume").await.status, 200);
        scene.look().await;
        assert_eq!(canary.offers().await, 1);

        // MT-194: each tenant sees its own PC, and the numbers of nobody else.
        let of = |pc: &SimPc| format!("/api/v1/tenants/{}/devices/{}/agent-update", pc.tenant, pc.key.0);
        canary.answers(UpdateState::RolledBack, Some("exited")).await;
        let seen: DeviceAgentUpdateResponse = read(&scene.call("GET", &of(&canary), None).await);
        assert_eq!(seen.barred_version.as_deref(), Some("1.5.0"));
        assert_eq!((seen.agent_version.as_deref(), seen.needs_package), (Some("1.0.0"), Some(false)));
        let place = seen.rollout.expect("a place");
        assert_eq!((place.state, place.offers, place.ring), (RolloutTargetState::RolledBack, 1, DeviceRing::Canary));
        let seen: DeviceAgentUpdateResponse = read(&scene.call("GET", &of(&standard), None).await);
        assert_eq!((seen.outcome, seen.barred_version), (None, None));
        let foreign = format!("/api/v1/tenants/{}/devices/{}/agent-update", canary.tenant, standard.key.0);
        assert_eq!(scene.call("GET", &foreign, None).await.status, 404);

        // UP-35: only what the operator saw, and only PCs of this rollout.
        let aside = async |pcs: Json| {
            let body = json!({ "pcs": pcs, "reason": "why" });
            scene.call("POST", &format!("{ROLLOUTS}/{rollout}/set-aside"), Some(&body)).await.status
        };
        assert_eq!(aside(json!([canary.aside("missing", None)])).await, 409);
        assert_eq!(aside(json!([canary.aside("rolled_back", Some("timeout_ack"))])).await, 409);
        assert_eq!(aside(json!([])).await, 400);
        let mut wrong = canary.aside("rolled_back", Some("exited"));
        wrong["tenant_id"] = json!(standard.tenant);
        assert_eq!(aside(json!([wrong])).await, 404);
        assert_eq!(aside(json!([canary.aside("rolled_back", Some("exited"))])).await, 200);

        // One that was ended never goes on.
        for (what, status) in [("end", 200), ("end", 200), ("resume", 409), ("pause", 409)] {
            assert_eq!(act(what).await.status, status, "{what}");
        }
        assert_eq!(aside(json!([standard.aside("waiting", None)])).await, 409);
        let all = scene.world.platform_audit().await;
        let of_rollout: Vec<_> =
            actions(&all).into_iter().filter_map(|action| action.strip_prefix("agent_rollout.")).collect();
        assert_eq!(of_rollout, ["start", "pause", "resume", "set_aside", "end"]);
        let unknown = format!("{ROLLOUTS}/{}", canary.key.0);
        assert_eq!(scene.call("GET", &unknown, None).await.status, 404);
        assert_eq!(scene.call("GET", &format!("{unknown}/targets"), None).await.status, 404);
        let page: Page<ownrmm_proto::api::rollouts::AgentRolloutInfo> = read(&scene.call("GET", ROLLOUTS, None).await);
        assert_eq!((page.items.len(), page.next_cursor), (1, None));
        scene.world.stop().await;
    });
}

#[test]
fn up_32_up_37_a_store_that_is_away_offers_nothing_and_opens_nothing() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { release_look_interval: Duration::from_millis(50), ..roomy_bounds() };
        let Some(scene) = Scene::start(bounds).await else { return };
        let mut canary = scene.pc(0, 243, "canary").await;
        let rollout = scene.begin(0).await;
        scene.world.wall().advance_ms(HOUR);
        let (there, away) = (scene.store.path(), scene.store.path().with_extension("away"));
        std::fs::rename(&there, &away).expect("away");
        until("nothing counts", || scene.world.state().0.releases.count() == 0).await;
        scene.look().await;
        assert_eq!(canary.offers().await, 0);
        assert_eq!(scene.state(&rollout, &canary).await, (RolloutTargetState::Waiting, None, 0));
        assert!(scene.detail(&rollout).await.is_program_missing);
        std::fs::rename(&away, &there).expect("back");
        until("it counts again", || scene.world.state().0.releases.count() == 1).await;
        scene.look().await;
        assert_eq!(canary.offers().await, 1);
        scene.world.stop().await;
    });
}

#[test]
fn up_19_up_34_a_heartbeat_on_probation_is_no_proof() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut canary = scene.pc(0, 244, "canary").await;
        let _standard = scene.pc(0, 245, "standard").await;
        let rollout = scene.begin(0).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(canary.offers().await, 1);
        canary.answers(UpdateState::Downloading, None).await;
        // The candidate connects and works, and its update is not over.
        canary.connect(&scene, NEW, None).await;
        let beat = super::channel::sample_heartbeat(scene.world.now_ms());
        canary.agent.send(AgentFrame::Heartbeat(beat)).await;
        assert!(matches!(canary.agent.hears().await[..], [ServerFrame::HeartbeatAck(_)]));
        scene.seen(&mut canary).await;
        scene.world.wall().advance_ms(60_000);
        scene.look().await;
        assert_eq!(scene.state(&rollout, &canary).await.0, RolloutTargetState::Offered);
        assert_eq!(scene.detail(&rollout).await.rings[1].opened_ms, None);
        canary.answers(UpdateState::Installed, None).await;
        scene.seen(&mut canary).await;
        scene.look().await;
        assert!(scene.detail(&rollout).await.rings[1].opened_ms.is_some());
        scene.world.stop().await;
    });
}

#[test]
fn up_29_tm_53_the_worker_waits_first_and_a_quarantine_offers_nothing() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut canary = scene.pc(0, 246, "canary").await;
        scene.begin(0).await;
        scene.world.wall().advance_ms(HOUR);
        scene.world.state().0.scheduler.set_quarantined(true);
        scene.look().await;
        assert_eq!(canary.offers().await, 0);

        let quiet = Duration::from_secs(3);
        let bounds = Bounds {
            rollout_quiet: quiet,
            rollout_interval: Duration::from_millis(50),
            channel_errors_per_minute: 1_000,
            ..roomy_bounds()
        };
        let before = std::time::Instant::now();
        let scene = scene.restart(bounds).await;
        canary.connect(&scene, v(1, 0), None).await;
        scene.world.wall().advance_ms(HOUR);
        // Nobody calls the worker here. However slow this machine is, the offer cannot come before the quiet time is over.
        let came = loop {
            if canary.offers().await > 0 {
                break before.elapsed();
            }
            assert!(before.elapsed() < Duration::from_secs(30), "it never came");
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert!(came >= quiet, "{came:?}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(canary.offers().await, 0, "it offers once");
        scene.world.stop().await;
    });
}

#[test]
fn up_37_a_connection_that_is_new_since_the_look_began_gets_nothing() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut canary = scene.pc(0, 247, "canary").await;
        let rollout = scene.begin(0).await;
        let channels = &scene.world.state().0.channels;
        let (old, _) = channels.hello_of(&canary.key.0).expect("connected");
        canary.connect(&scene, v(1, 0), None).await;
        let release = scene.world.state().0.releases.all().pop().expect("a release");
        let sent = channels.send_offer(&canary.key.0, &old, &rollout, NEW, release.envelope().clone());
        assert!(sent.is_err());
        assert_eq!(canary.offers().await, 0);
        scene.world.stop().await;
    });
}

#[test]
fn pr_226_the_answer_to_an_offer_of_an_ended_rollout_is_not_the_next_ones() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut canary = scene.pc(0, 248, "canary").await;
        let first = scene.begin(0).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(canary.offers().await, 1);
        let ended = scene.call("POST", &format!("{ROLLOUTS}/{first}/end"), Some(&json!({}))).await;
        assert_eq!(ended.status, 200);
        let second = scene.begin(0).await;
        scene.look().await;
        assert_eq!(canary.offers().await, 0, "the first offer may still be answered");
        canary.answers(UpdateState::Refused, Some("retired_key")).await;
        assert_eq!(scene.state(&first, &canary).await, (RolloutTargetState::Refused, Some("retired_key".into()), 1));
        assert_eq!(scene.state(&second, &canary).await, (RolloutTargetState::Waiting, None, 0));
        scene.look().await;
        assert_eq!(canary.offers().await, 1);
        scene.world.stop().await;
    });
}

/// UP-37, UP-38: an offer is committed first and sent then. One that finds the connection's queue full (`PR-115`) is
/// counted and keeps its place, and the PC hears it after it has connected anew.
#[test]
fn up_38_an_offer_that_was_committed_and_not_sent_keeps_its_place_and_is_repeated() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { rollout_places: 1, ..roomy_bounds() };
        let room = bounds.channel_outbound_queue;
        let Some(scene) = Scene::start(bounds).await else { return };
        let mut pc = scene.pc(0, 249, "canary").await;
        let features = [UPDATE_FEATURE, START_GRANT_FEATURE];
        pc.agent = Agent::connect(&scene.world, &pc.key, v(1, 0), &features, true).await;
        assert_eq!(pc.agent.hears().await, []);
        // The other one is away until the only place is taken.
        let mut other = scene.pc(0, 250, "canary").await;
        other.agent.ws.send_close(1000, "").await;
        until("it is away", || scene.world.state().0.channels.connection_info(&other.key.0).is_none()).await;
        let rollout = scene.begin(0).await;
        scene.world.wall().advance_ms(30_000);

        // Its connection is held in the middle of a request, so nothing leaves its queue, and the queue is filled.
        let state = &scene.world.state().0;
        let (held, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let hook = (held.clone(), go_on.clone());
        *state.job_hook.lock().expect("the hook") = Some(Arc::new(move |point, _| {
            let (held, go_on) = hook.clone();
            Box::pin(async move {
                if point == JobHookPoint::BeforeStartGrantTx {
                    held.notify_one();
                    go_on.notified().await;
                }
            })
        }));
        let job_id = Id::from_bytes([0x61; 16]);
        let nonce = StartNonce(FixedBytes([0x62; 32]));
        pc.agent.send(AgentFrame::JobStartRequest(StartRequest { job_id: job_id.clone(), nonce })).await;
        held.notified().await;
        *state.job_hook.lock().expect("the hook") = None;
        for n in 0..room {
            let cancel = ServerFrame::JobCancel(JobRef { job_id: job_id.clone() });
            assert_eq!(state.channels.send_frame(&pc.key.0, cancel), Ok(()), "frame {n} of {room}");
        }
        scene.look().await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Offered, None, 1), "committed");

        // The connection ends, and the offer was not in it.
        go_on.notify_one();
        let mut last = None;
        let code = loop {
            match pc.agent.ws.recv().await {
                ClientWsEvent::Text(bytes) => {
                    let framed = decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a frame");
                    assert!(!matches!(framed.frame, ServerFrame::UpdateOffer(_)), "it was sent");
                    last = Some(framed.frame);
                }
                ClientWsEvent::Closed { code, .. } => break code,
                _ => panic!("no close"),
            }
        };
        assert_eq!(code, Some(close::RATE_LIMITED));
        assert_eq!(last, Some(ServerFrame::Bye(Bye { reason: ByeReason::RateLimited, retry_after_s: 60 })));

        // Nobody else gets the place, and the PC is asked again when the ten minutes are over.
        other.connect(&scene, v(1, 0), None).await;
        pc.connect(&scene, v(1, 0), None).await;
        scene.world.wall().advance_ms(60_000);
        scene.look().await;
        assert_eq!((pc.offers().await, other.offers().await), (0, 0));
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Offered, None, 1));
        scene.world.wall().advance_ms(600_000);
        scene.look().await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Offered, None, 2));
        assert_eq!(other.offers().await, 0);
        pc.updates(&scene).await;
        assert_eq!(scene.state(&rollout, &pc).await, (RolloutTargetState::Installed, None, 2));
        scene.look().await;
        assert_eq!(other.offers().await, 1, "the place is free");
        scene.world.stop().await;
    });
}

/// Stops the commit of the next change by an operator. The first is told when it is there, and the second lets it go on.
fn hold_the_next_commit(scene: &Scene) -> (Arc<Notify>, Arc<Notify>) {
    let (there, go_on) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let hook = (there.clone(), go_on.clone());
    *scene.world.state().0.commit_hook.lock().expect("the hook") = Some(Arc::new(move || {
        let (there, go_on) = hook.clone();
        Box::pin(async move {
            there.notify_one();
            go_on.notified().await;
        })
    }));
    (there, go_on)
}

const fn start_body() -> &'static str {
    r#"{"version":"1.5.0","waiting_hours":0,"reason":"the autumn release"}"#
}

/// Starts a rollout, and a PC speaks when all of it is written and nothing of it is committed. The commit goes on once what
/// the PC said is stored, or waits for the start.
async fn begin_while(scene: &Scene, says: impl Future<Output = ()>) -> Id {
    // Signing in commits as well, so it comes before the hook.
    let cookie = scene.world.session(&scene.admin).await;
    let (written, go_on) = hold_the_next_commit(scene);
    let is_stored = AtomicBool::new(false);
    let starts = scene.world.call("POST", ROLLOUTS, Some(&cookie), Some(start_body()));
    let speaks = async {
        written.notified().await;
        *scene.world.state().0.commit_hook.lock().expect("the hook") = None;
        let lets_go = async {
            let since = std::time::Instant::now();
            while !is_stored.load(Ordering::Relaxed) && waiting_at(&scene.world.db, "FROM app.tenants").await == 0 {
                assert!(since.elapsed() < Duration::from_secs(20), "neither stored nor waiting");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let open = ownrmm_db::open_rollout(&scene.world.db).await.expect("a read");
            assert!(open.is_none(), "the start is not committed");
            go_on.notify_one();
        };
        tokio::join!(
            async {
                says.await;
                is_stored.store(true, Ordering::Relaxed);
            },
            lets_go
        );
    };
    let (reply, ()) = tokio::join!(starts, speaks);
    assert_eq!(reply.status, 201, "{}", reply.text());
    read::<AgentRolloutStartedResponse>(&reply).rollout.id
}

/// UP-32, item 4, UP-36, MT-192, item 2: what a PC says while a rollout starts is heard by that rollout. One that went back
/// from the version stops it before anybody gets an offer, also when it is gone again.
#[test]
fn up_32_mt_192_a_pc_that_went_back_while_a_rollout_starts_stops_it() {
    ownrmm_db::testing::run(async {
        for is_gone in [false, true] {
            let Some(scene) = Scene::start(roomy_bounds()).await else { return };
            let [one, two] = [scene.pc(0, 201, "canary").await, scene.pc(0, 202, "canary").await];
            // A look takes the lower identifier first, so the good one's turn comes before the other is looked at.
            let (mut good, mut bad) = if one.key.0 < two.key.0 { (one, two) } else { (two, one) };
            let rollout = begin_while(&scene, bad.answers(UpdateState::RolledBack, Some("exited"))).await;
            if is_gone {
                bad.agent.ws.send_close(1000, "").await;
                until("it is gone", || scene.world.state().0.channels.connection_info(&bad.key.0).is_none()).await;
            }
            scene.world.wall().advance_ms(HOUR);
            scene.look().await;
            assert_eq!(good.offers().await, 0, "gone: {is_gone}");
            assert!(scene.detail(&rollout).await.is_stopped, "gone: {is_gone}");
            let state = scene.state(&rollout, &bad).await;
            assert_eq!(state, (RolloutTargetState::RolledBack, Some("exited".into()), 0), "gone: {is_gone}");
            scene.world.stop().await;
        }
    });
}

/// UP-32, item 3, MT-192, item 2: an agent that speaks `update.v1` from now on is no PC for its package any more.
#[test]
fn up_32_mt_192_a_pc_that_can_update_since_the_start_gets_its_offer() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut good = scene.pc(0, 203, "canary").await;
        let mut old = scene.pc(0, 204, "canary").await;
        old.agent = Agent::connect(&scene.world, &old.key, v(1, 0), &[], true).await;
        assert_eq!(old.agent.hears().await, []);
        let rollout = begin_while(&scene, old.connect(&scene, v(1, 0), None)).await;
        assert_eq!(scene.state(&rollout, &old).await, (RolloutTargetState::Waiting, None, 0));
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!((good.offers().await, old.offers().await), (1, 1));
        scene.world.stop().await;
    });
}

/// UP-34, MT-192, item 2: one that comes back on another version while a rollout starts is judged by that version.
#[test]
fn up_34_mt_192_a_pc_that_changes_its_version_while_a_rollout_starts() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut down = scene.pc(0, 205, "canary").await;
        let mut up = scene.pc(0, 206, "canary").await;
        down.connect(&scene, NEW, None).await;
        let rollout = begin_while(&scene, async {
            tokio::join!(down.connect(&scene, v(1, 0), None), up.connect(&scene, NEW, None));
        })
        .await;
        // The rollout heard both, and no look had to find it.
        assert_eq!(scene.state(&rollout, &down).await, (RolloutTargetState::WentBack, None, 0));
        assert_eq!(scene.state(&rollout, &up).await, (RolloutTargetState::Waiting, None, 0));
        for wait_ms in [30_000, HOUR] {
            scene.world.wall().advance_ms(wait_ms);
            scene.look().await;
            assert_eq!((down.offers().await, up.offers().await), (0, 0));
        }
        assert_eq!(scene.state(&rollout, &down).await, (RolloutTargetState::WentBack, None, 0));
        assert_eq!(scene.state(&rollout, &up).await, (RolloutTargetState::Installed, None, 0));
        assert!(scene.detail(&rollout).await.is_stopped);
        scene.world.stop().await;
    });
}

/// Waits until so many of the server's connections wait with a statement that has this text.
async fn until_waiting(scene: &Scene, at: &str, count: u64) {
    while waiting_at(&scene.world.db, at).await != count {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// MT-192, item 2: a start that waits, for a tenant or for the last row that it needs, holds the tenants it has meanwhile, and
/// with them all that their PCs say. So it gives up soon, says so, and leaves nothing.
#[test]
fn mt_192_a_start_that_has_to_wait_gives_up_and_leaves_nothing() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        // It takes the tenants in ascending order, and the PC is in the first.
        let (first, last) = if scene.tenants[0] < scene.tenants[1] { (0, 1) } else { (1, 0) };
        let mut pc = scene.pc(first, 207, "canary").await;
        let tenant = format!("SELECT id FROM app.tenants WHERE id = '{}' FOR SHARE", scene.tenants[last]);
        let head = "SELECT seq FROM app.platform_audit_chain_head FOR UPDATE".to_owned();
        for (row, at, reason) in [(tenant, "FROM app.tenants", "download"), (head, "chain_head", "self_check")] {
            let cookie = scene.world.session(&scene.admin).await;
            let held = scene.world.database.hold_rows(&row).await;
            let speaks = async {
                until_waiting(&scene, at, 1).await;
                // What it says waits for the start, and its connection lives on.
                let waits = until_waiting(&scene, "FROM app.tenants", if at == "chain_head" { 1 } else { 2 });
                tokio::join!(pc.answers(UpdateState::Failed, Some(reason)), waits);
            };
            let starts = scene.world.call("POST", ROLLOUTS, Some(&cookie), Some(start_body()));
            // The holder does not let go, so only the start's own limit ends this.
            let both = tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(starts, speaks) });
            let (reply, ()) = both.await.expect("the start gives up");
            assert_eq!(reply.status, 503, "{at}: {}", reply.text());
            held.give_back().await;
            let page: Page<AgentRolloutInfo> = read(&scene.call("GET", ROLLOUTS, None).await);
            assert_eq!(page.items, [], "{at}");
            let written = scene.world.platform_audit().await;
            assert!(!actions(&written).iter().any(|action| action.starts_with("agent_rollout")), "{at}");
        }
        let rollout = scene.begin(0).await;
        assert_eq!(scene.state(&rollout, &pc).await.0, RolloutTargetState::Waiting);
        scene.world.stop().await;
    });
}

/// What a start costs the others (`MT-192`, item 2): 24 PCs in 8 tenants report and connect anew all the time, and another
/// operator makes sites there, while a rollout over 10,000 more PCs of 40 tenants is started five times.
/// `OWNRMM_MEASURE_ROLLOUTS=1 cargo test -p ownrmm-server --locked --lib measure_a_start -- --ignored --nocapture`
#[test]
#[ignore = "a measurement: set OWNRMM_MEASURE_ROLLOUTS=1 and pass --ignored --nocapture"]
fn measure_a_start_beside_pcs_and_operators() {
    if std::env::var_os("OWNRMM_MEASURE_ROLLOUTS").is_none() {
        eprintln!("SKIPPED: OWNRMM_MEASURE_ROLLOUTS is not set");
        return;
    }
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let site = format!("SELECT id FROM app.tenants WHERE id = '{}' FOR UPDATE", scene.tenants[0]);
        let fill = "INSERT INTO app.tenants (id, name, created_at)
             SELECT md5('t' || n)::uuid, 'T' || n, now() FROM generate_series(1, 40) AS n;
             INSERT INTO app.sites (id, tenant_id, name, created_at)
             SELECT md5('s' || n)::uuid, md5('t' || n)::uuid, 'S', now() FROM generate_series(1, 40) AS n;
             INSERT INTO app.devices (id, tenant_id, site_id, ring, enrolled_at, hostname, agent_version, agent_target,
                                      agent_updates, last_seen_at)
             SELECT md5('d' || n)::uuid, md5('t' || (n % 40 + 1))::uuid, md5('s' || (n % 40 + 1))::uuid, 'canary', now(),
                    'pc-' || n, '1.0.0', 'x86_64-pc-windows-msvc', true, now()
             FROM generate_series(1, 10000) AS n";
        let mut hold = Some(scene.world.database.hold_rows(&site).await);
        for statement in fill.split(';') {
            let held = match hold.take() {
                Some(held) => held,
                None => scene.world.database.hold_rows(&site).await,
            };
            held.commit_with(statement).await;
        }
        let mut pcs = Vec::new();
        let cookie = scene.world.session(&scene.admin).await;
        let mut tenants = Vec::new();
        for n in 0..8_u8 {
            let tenant = scene.world.tenant(&cookie, &format!("Busy {n}")).await;
            for m in 0..3 {
                let seed = 100 + n * 3 + m;
                let key = enroll_device(&scene.world, &cookie, &tenant, &format!("Site {seed}"), seed).await;
                let agent = Agent::connect(&scene.world, &key, v(1, 0), &[UPDATE_FEATURE], true).await;
                pcs.push(SimPc { key, tenant: tenant.clone(), agent });
            }
            tenants.push(tenant);
        }
        let other = scene.world.operator("another", true).await;
        let other = scene.world.session(&other).await;
        let cookie = scene.world.session(&scene.admin).await;
        let scene = Arc::new(scene);
        let is_over = Arc::new(AtomicBool::new(false));
        let zero = std::time::Instant::now();
        let mut tasks = tokio::task::JoinSet::new();
        for mut pc in pcs {
            let (scene, is_over) = (scene.clone(), is_over.clone());
            tasks.spawn(async move {
                let mut took = Vec::new();
                for n in 0_u32.. {
                    if is_over.load(Ordering::Relaxed) {
                        break;
                    }
                    let since = zero.elapsed();
                    // A connection that the server closes ends the measurement: `hears` finds no frame.
                    let what = if n % 4 == 3 {
                        pc.connect(&scene, v(1, 0), None).await;
                        "a new connection"
                    } else {
                        let reason = if n % 2 == 0 { "download" } else { "self_check" };
                        pc.answers(UpdateState::Failed, Some(reason)).await;
                        "a report"
                    };
                    took.push((what, since, zero.elapsed()));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                took
            });
        }
        let (scene_, is_over_) = (scene.clone(), is_over.clone());
        tasks.spawn(async move {
            let mut took = Vec::new();
            for n in 0_usize.. {
                if is_over_.load(Ordering::Relaxed) {
                    break;
                }
                let path = format!("/api/v1/tenants/{}/sites", tenants[n % tenants.len()]);
                let body = json!({ "name": format!("More {n}") }).to_string();
                let since = zero.elapsed();
                let reply = scene_.world.call("POST", &path, Some(&other), Some(&body)).await;
                assert_eq!(reply.status, 201, "{}", reply.text());
                took.push(("an operator's change", since, zero.elapsed()));
                tokio::time::sleep(Duration::from_millis(110)).await;
            }
            took
        });
        let mut starts = Vec::new();
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let since = zero.elapsed();
            let reply = scene.world.call("POST", ROLLOUTS, Some(&cookie), Some(start_body())).await;
            let until = zero.elapsed();
            eprintln!("a start: {} after {:?}", reply.status, until.saturating_sub(since));
            starts.push((since, until));
            if reply.status == 201 {
                let id = read::<AgentRolloutStartedResponse>(&reply).rollout.id;
                let ended = scene.world.call("POST", &format!("{ROLLOUTS}/{id}/end"), Some(&cookie), Some("{}")).await;
                assert_eq!(ended.status, 200);
            }
        }
        is_over.store(true, Ordering::Relaxed);
        let took: Vec<_> = tasks.join_all().await.into_iter().flatten().collect();
        for what in ["a report", "a new connection", "an operator's change"] {
            for beside in [false, true] {
                let mut each: Vec<Duration> = took
                    .iter()
                    .filter(|(of, since, until)| {
                        *of == what && beside == starts.iter().any(|(from, to)| since < to && until > from)
                    })
                    .map(|(_, since, until)| until.saturating_sub(*since))
                    .collect();
                each.sort_unstable();
                let (count, middle, longest) = (each.len(), each.get(each.len() / 2), each.last());
                eprintln!("{what}, beside a start: {beside}: {count} times, median {middle:?}, longest {longest:?}");
            }
        }
        let Ok(scene) = Arc::try_unwrap(scene) else { panic!("a task still runs") };
        scene.world.stop().await;
    });
}

/// `P4.5`, `Q-180`, `Q-248`, `Q-255`, `MT-179`:
/// - An unmatched `timeout_connect` report (before any rollout or from a PC enrolled after a rollout began)
///   bars only the reporting PC for that version and lower versions, and never stops offers/promotion for other PCs.
/// - A PC passed over / barred at rollout start (`was_target = false`) repeating `timeout_connect` never turns a
///   skipped row into a version stop.
#[test]
fn q_180_q_255_unmatched_and_skipped_connection_rollbacks_bar_only_the_reporter() {
    ownrmm_db::testing::run(async {
        let v3 = v(1, 5);
        let v4 = v(1, 6);
        let store = Store::new();
        store.add(v3, v(0, 0), b"the agent, version 1.5");
        store.add(v4, v(1, 2), b"the agent, version 1.6 requiring >= 1.2");
        let Some(world) = World::start_with_releases(quiet(roomy_bounds()), store.path(), release_keys()).await else {
            return;
        };
        until("the look", || world.state().0.releases.count() == 2).await;
        let admin = world.operator("rollouts", true).await;
        let cookie = world.session(&admin).await;
        let tenants = [world.tenant(&cookie, "Clinic").await, world.tenant(&cookie, "Workshop").await];
        let scene = Scene { world, store, admin, tenants };

        let mut canary = scene.pc(0, 21, "canary").await;
        let mut standard = scene.pc(1, 22, "standard").await;
        let mut unmatched = scene.pc(1, 23, "canary").await;
        let mut skipped_newer = scene.pc(0, 25, "canary").await;
        // `skipped_newer` already runs a version higher than v3 and v4 so both rollouts skip it (`passed_over` / `newer`, `was_target = false`).
        skipped_newer.connect_with(&scene, v(2, 0), None).await;

        // 1. Unmatched `timeout_connect` BEFORE any rollout of v3 exists.
        unmatched.answers_version(v3, UpdateState::RolledBack, Some("timeout_connect")).await;
        let unmatched_path = format!("/api/v1/tenants/{}/devices/{}/agent-update", unmatched.tenant, unmatched.key.0);
        let u_view: DeviceAgentUpdateResponse = read(&scene.call("GET", &unmatched_path, None).await);
        assert_eq!(u_view.barred_version.as_deref(), Some("1.5.0"), "unmatched report still bars reporter");

        // 2. Start rollout of v3: `unmatched` is already barred (rolled_back with reason None); setting it aside
        //    clears its individual hold and proves NO version-level connection stop exists (`Q-180`).
        let r1 = scene.begin_version(v3, 0).await;
        assert_eq!(scene.state(&r1, &skipped_newer).await.0, RolloutTargetState::PassedOver);
        let aside_prior = json!({ "pcs": [unmatched.aside("rolled_back", None)], "reason": "prior unmatched bar" });
        let aside_reply = scene.call("POST", &format!("{ROLLOUTS}/{r1}/set-aside"), Some(&aside_prior)).await;
        assert_eq!(aside_reply.status, 200, "{}", aside_reply.text());
        assert!(
            !read::<AgentRolloutResponse>(&aside_reply).is_stopped,
            "unmatched report before rollout must never stop other PCs once set aside"
        );

        // Q-255: a `passed_over` (`was_target = false`) PC (here already running newer v4 > v3) sending
        // `timeout_connect` twice for v3 must neither turn its skipped row into a version stop nor stop `r1`!
        skipped_newer.answers_version(v3, UpdateState::RolledBack, Some("timeout_connect")).await;
        skipped_newer.answers_version(v3, UpdateState::RolledBack, Some("timeout_connect")).await;
        assert_eq!(scene.state(&r1, &skipped_newer).await.0, RolloutTargetState::PassedOver);
        assert!(
            !scene.detail(&r1).await.is_stopped,
            "Q-255: skipped (passed_over) row repeat must never trigger a version-level connection stop"
        );

        // `canary` receives offer, installs v3, opens standard, and `standard` finishes; `unmatched` gets 0 offers.
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(unmatched.offers_version(v3).await, 0, "barred reporter must never be offered v3");
        canary.updates_to(&scene, v3).await;
        scene.look().await;
        assert!(scene.detail(&r1).await.rings[1].opened_ms.is_some(), "standard ring must open");
        assert_eq!(unmatched.offers_version(v3).await, 0);
        standard.updates_to(&scene, v3).await;
        // One look opens the empty `critical` ring; the next finishes the rollout (`UP-40`).
        scene.look().await;
        scene.look().await;
        assert_eq!(scene.detail(&r1).await.rollout.state, AgentRolloutState::Finished);

        // 3. Rollout of v4 (requires min_version 1.2.0):
        //    - `unmatched` is still running 1.0.0 (< 1.2.0), so `r2` skips it as `passed_over` (`too_old`, `was_target = false`).
        //    - Even when `unmatched` reports `timeout_connect` for v4 TWICE (transitioning its row to
        //      `rolled_back`/`timeout_connect` via the bar), setting it aside clears `is_stopped` back to `false` (`Q-255`)!
        //    - And a brand-new PC enrolled AFTER `r2` started sending `timeout_connect` bars only itself (`Q-180`).
        let r2 = scene.begin_version(v4, 0).await;
        assert_eq!(scene.state(&r2, &unmatched).await, (RolloutTargetState::PassedOver, Some("too_old".into()), 0));
        unmatched.answers_version(v4, UpdateState::RolledBack, Some("timeout_connect")).await;
        unmatched.answers_version(v4, UpdateState::RolledBack, Some("timeout_connect")).await;
        assert_eq!(
            scene.state(&r2, &unmatched).await,
            (RolloutTargetState::RolledBack, Some("timeout_connect".into()), 0)
        );
        let aside_old = json!({
            "pcs": [unmatched.aside("rolled_back", Some("timeout_connect"))],
            "reason": "too_old skipped row repeat"
        });
        let aside_old_reply = scene.call("POST", &format!("{ROLLOUTS}/{r2}/set-aside"), Some(&aside_old)).await;
        assert_eq!(aside_old_reply.status, 200, "{}", aside_old_reply.text());
        assert!(
            !read::<AgentRolloutResponse>(&aside_old_reply).is_stopped,
            "Q-255: passed_over (too_old) PC repeating timeout_connect must never create a version stop"
        );

        let mut late_unmatched = scene.pc(0, 24, "canary").await;
        late_unmatched.answers_version(v4, UpdateState::RolledBack, Some("timeout_connect")).await;
        let late_path =
            format!("/api/v1/tenants/{}/devices/{}/agent-update", late_unmatched.tenant, late_unmatched.key.0);
        let l_view: DeviceAgentUpdateResponse = read(&scene.call("GET", &late_path, None).await);
        assert_eq!(l_view.barred_version.as_deref(), Some("1.6.0"));
        assert!(!scene.detail(&r2).await.is_stopped, "post-start unenrolled PC must never stop active rollout");

        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        canary.updates_to(&scene, v4).await;
        scene.look().await;
        assert!(scene.detail(&r2).await.rings[1].opened_ms.is_some(), "v4 standard must open for eligible PCs");
        assert_eq!(late_unmatched.offers_version(v4).await, 0);

        scene.world.stop().await;
    });
}

/// `P4.5`, `Q-248`, `Q-254`, `Q-255`, `Q-258`, `UP-32`, `UP-36`:
/// - A late matched `timeout_connect` report for version 3 (even after the rollout ended and a later rollout
///   skipped that PC under `Q-255`) stops version 3 and pauses earlier version 2 across all rings/tenants
///   (blocking new offers, repeat offers, and standard-ring promotion) across restarts and new rollouts.
/// - Promoting a higher replacement (version 4) to committed `standard` lifts the pause on version 2 (whether
///   the higher opening followed OR preceded the late report per `Q-258`) while version 3 stays stopped.
#[test]
fn q_248_q_254_q_258_late_matched_rollback_pauses_lower_versions_until_higher_replacement_opens_standard() {
    ownrmm_db::testing::run(async {
        let v2 = v(1, 4);
        let v3 = v(1, 5);
        let v4 = v(1, 6);
        let Some(mut scene) = Scene::start_with_versions(roomy_bounds(), &[v2, v3, v4]).await else { return };

        let mut c_v3 = scene.pc(0, 31, "canary").await;
        let mut c_v2 = scene.pc(1, 32, "canary").await;
        let mut s_v2 = scene.pc(0, 33, "standard").await;
        let mut c_v4 = scene.pc(1, 34, "canary").await;
        let mut s_v4 = scene.pc(1, 35, "standard").await;

        // 1. Start a rollout of v3, deliver an actual offer to `c_v3` (`offers == 1`, `SR-014`/`Q-310`), then end it
        //    so `c_v3` is a genuinely offered target (`was_target = true, offers > 0`) of ended v3.
        let r_v3 = scene.begin_version(v3, 0).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(c_v3.offers_version(v3).await, 1);
        assert_eq!(c_v2.offers_version(v3).await, 1);
        assert_eq!(c_v4.offers_version(v3).await, 1);
        scene.end_rollout(&r_v3).await;
        // Advance past offer_life so ended v3 offers do not hold rollout places for v2 (`PR-226`).
        scene.world.wall().advance_ms(9 * HOUR);

        // Q-255: bar `c_v3` with a non-connection rollback and run+end a second v3 rollout where `c_v3` is skipped.
        // That later skip must NOT hide `c_v3`'s genuine target row in `r_v3`.
        c_v3.answers_version(v3, UpdateState::RolledBack, Some("exited")).await;
        let r_v3_skip = scene.begin_version(v3, 0).await;
        scene.end_rollout(&r_v3_skip).await;

        // 2. Start rollout of lower version v2; set aside `c_v3`'s pre-existing non-connection bar on `r_v2` so
        //    `r_v2` is running and unstopped, then give `c_v2` and `c_v4` their first offers.
        let r_v2 = scene.begin_version(v2, 0).await;
        let aside_c3 = json!({ "pcs": [c_v3.aside("rolled_back", None)], "reason": "barred by earlier exited v3" });
        let aside_c3_reply = scene.call("POST", &format!("{ROLLOUTS}/{r_v2}/set-aside"), Some(&aside_c3)).await;
        assert_eq!(aside_c3_reply.status, 200, "{}", aside_c3_reply.text());
        assert!(!read::<AgentRolloutResponse>(&aside_c3_reply).is_stopped);
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(c_v2.offers_version(v2).await, 1);
        assert_eq!(c_v4.offers_version(v2).await, 1);

        // 3. `c_v3` sends a LATE matched `timeout_connect` for v3.
        c_v3.answers_version(v3, UpdateState::RolledBack, Some("timeout_connect")).await;
        assert!(
            scene.detail(&r_v2).await.is_stopped,
            "late matched timeout_connect for v3 must immediately pause lower version v2"
        );

        // Individual bar on `c_v3` bars v3 and lower versions (`Q-57`, `MT-179.2`).
        let c3_path = format!("/api/v1/tenants/{}/devices/{}/agent-update", c_v3.tenant, c_v3.key.0);
        let c3_view: DeviceAgentUpdateResponse = read(&scene.call("GET", &c3_path, None).await);
        assert_eq!(c3_view.barred_version.as_deref(), Some("1.5.0"));

        // Repeat offers and new offers for v2 are blocked even after repeat window elapses.
        scene.world.wall().advance_ms(2 * HOUR);
        scene.look().await;
        assert_eq!(c_v2.offers_version(v2).await, 0, "repeat offer for v2 must be stopped while paused by v3");
        assert_eq!(c_v4.offers_version(v2).await, 0);

        // Even if every waiting canary of v2 reports installed on v2, v2's standard ring MUST NOT open while paused.
        c_v2.connect_with(&scene, v2, Some((v2, UpdateState::Installed, None))).await;
        c_v4.connect_with(&scene, v2, Some((v2, UpdateState::Installed, None))).await;
        scene.seen(&mut c_v2).await;
        scene.seen(&mut c_v4).await;
        scene.look().await;
        assert_eq!(
            scene.detail(&r_v2).await.rings[1].opened_ms,
            None,
            "v2 standard ring must NOT open while paused by higher v3 connection rollback"
        );

        // 4. Restart server and start a brand-new rollout of v2: hold and bars survive restart and new rollout.
        scene = scene.restart(roomy_bounds()).await;
        assert!(scene.detail(&r_v2).await.is_stopped, "lower-version pause must survive server restart");
        scene.end_rollout(&r_v2).await;
        let mut c_v2_fresh = scene.pc(0, 36, "canary").await;
        let r_v2_new = scene.begin_version(v2, 0).await;
        let aside_c3_new = json!({ "pcs": [c_v3.aside("rolled_back", None)], "reason": "barred by v3" });
        let aside_new_reply =
            scene.call("POST", &format!("{ROLLOUTS}/{r_v2_new}/set-aside"), Some(&aside_c3_new)).await;
        assert_eq!(aside_new_reply.status, 200, "{}", aside_new_reply.text());
        assert!(
            read::<AgentRolloutResponse>(&aside_new_reply).is_stopped,
            "new rollout of v2 must remain paused by v3 even after setting barred PC aside"
        );
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(c_v2_fresh.offers_version(v2).await, 0);
        scene.end_rollout(&r_v2_new).await;

        // 5. Promote higher replacement v4 (1.6.0 > 1.5.0) through canary to committed standard opening (`Q-254`).
        let r_v4 = scene.begin_version(v4, 0).await;
        assert!(!scene.detail(&r_v4).await.is_stopped, "higher replacement v4 must not be stopped by v3");
        c_v3.connect_with(&scene, v(1, 0), None).await;
        c_v2.connect_with(&scene, v2, None).await;
        c_v4.connect_with(&scene, v2, None).await;
        s_v2.connect_with(&scene, v(1, 0), None).await;
        s_v4.connect_with(&scene, v(1, 0), None).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        for pc in [&mut c_v3, &mut c_v2, &mut c_v4, &mut c_v2_fresh] {
            pc.updates_to(&scene, v4).await;
        }
        scene.look().await;
        assert!(scene.detail(&r_v4).await.rings[1].opened_ms.is_some(), "v4 must open standard ring");
        scene.end_rollout(&r_v4).await;

        // 6. Now v2 may proceed when its own checks allow it, while v3 STAYS stopped!
        let mut c_v2_after = scene.pc(0, 37, "canary").await;
        let r_v2_after = scene.begin_version(v2, 0).await;
        assert!(!scene.detail(&r_v2_after).await.is_stopped, "committed v4 standard opening must lift v2 pause");
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        c_v2_after.updates_to(&scene, v2).await;
        scene.look().await;
        assert!(
            scene.detail(&r_v2_after).await.rings[1].opened_ms.is_some(),
            "v2 standard ring opens once v4 lifted the pause and v2's own canary passed"
        );
        scene.end_rollout(&r_v2_after).await;

        let mut c_v3_after = scene.pc(1, 38, "canary").await;
        let r_v3_after = scene.begin_version(v3, 0).await;
        assert!(scene.detail(&r_v3_after).await.is_stopped, "v3 itself must stay stopped forever");
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!(c_v3_after.offers_version(v3).await, 0);
        scene.world.stop().await;

        // 7. Q-258: a committed standard opening on v4 that PRECEDED a late matched timeout_connect for v3
        //    still lifts the lower-version hold on v2 while v3 itself becomes and stays stopped.
        let Some(scene2) = Scene::start_with_versions(roomy_bounds(), &[v2, v3, v4]).await else { return };
        let mut late_c3 = scene2.pc(0, 41, "canary").await;
        let mut prove_c4 = scene2.pc(1, 42, "canary").await;
        let _std2 = scene2.pc(0, 43, "standard").await;

        let r3_early = scene2.begin_version(v3, 0).await;
        scene2.world.wall().advance_ms(30_000);
        scene2.look().await;
        assert_eq!(late_c3.offers_version(v3).await, 1);
        assert_eq!(prove_c4.offers_version(v3).await, 1);
        scene2.end_rollout(&r3_early).await;
        scene2.world.wall().advance_ms(9 * HOUR);

        // Prove v4 to committed standard opening BEFORE `late_c3` reports.
        let r4_early = scene2.begin_version(v4, 0).await;
        scene2.world.wall().advance_ms(30_000);
        scene2.look().await;
        late_c3.updates_to(&scene2, v4).await;
        prove_c4.updates_to(&scene2, v4).await;
        scene2.look().await;
        assert!(scene2.detail(&r4_early).await.rings[1].opened_ms.is_some());
        scene2.end_rollout(&r4_early).await;

        // Now `late_c3` sends its late `timeout_connect` for v3 AFTER v4 already opened standard.
        late_c3.answers_version(v3, UpdateState::RolledBack, Some("timeout_connect")).await;

        let _fresh_v2 = scene2.pc(0, 44, "canary").await;
        let r2_check = scene2.begin_version(v2, 0).await;
        assert!(
            !scene2.detail(&r2_check).await.is_stopped,
            "Q-258: prior committed standard opening on v4 must keep v2 unpaused"
        );
        scene2.end_rollout(&r2_check).await;

        let r3_check = scene2.begin_version(v3, 0).await;
        assert!(scene2.detail(&r3_check).await.is_stopped, "Q-258: v3 itself must still be stopped");
        scene2.world.stop().await;
    });
}

/// `P4.5`: silence, a rejected/invalid report, or an individual version bar alone (non-connection rollback)
/// never establishes a connectivity-rollback version stop, while other offer/promotion safeguards stay intact.
#[test]
fn p4_5_independent_safeguards_silence_rejected_report_and_bar_alone_never_stop_version() {
    ownrmm_db::testing::run(async {
        let v2 = v(1, 4);
        let v3 = v(1, 5);
        let Some(scene) = Scene::start_with_versions(roomy_bounds(), &[v2, v3]).await else { return };

        let mut silent = scene.pc(0, 51, "canary").await;
        let mut non_conn = scene.pc(1, 52, "canary").await;
        let mut good = scene.pc(0, 53, "canary").await;
        let _standard = scene.pc(1, 54, "standard").await;

        let r1 = scene.begin_version(v3, 24).await;
        scene.world.wall().advance_ms(30_000);
        scene.look().await;
        assert_eq!((silent.offers_version(v3).await, non_conn.offers_version(v3).await), (1, 1));
        good.updates_to(&scene, v3).await;

        // 1. Rejected/invalid `update.status` (rolled_back with non-token reason rejected by `UpdateNews::of`)
        //    returns protocol Error and neither bars the device nor triggers a version stop.
        silent.agent.say(&status(v3, UpdateState::RolledBack, Some("BAD REASON!"))).await;
        let rejected = silent.agent.hears().await;
        assert!(
            matches!(rejected.as_slice(), [ServerFrame::Error(_)]),
            "invalid update.status must be rejected with Error, got {rejected:?}"
        );
        let silent_path = format!("/api/v1/tenants/{}/devices/{}/agent-update", silent.tenant, silent.key.0);
        let silent_view: DeviceAgentUpdateResponse = read(&scene.call("GET", &silent_path, None).await);
        assert_eq!(silent_view.barred_version, None, "rejected report must not bar device");
        assert!(!scene.detail(&r1).await.is_stopped, "silence + rejected report must not trigger version stop");

        // 2. Non-connection rollback (`exited`) bars `non_conn` for v3, holds its ring individually, and
        //    does NOT create a version-level stop once set aside.
        non_conn.answers_version(v3, UpdateState::RolledBack, Some("exited")).await;
        let nc_path = format!("/api/v1/tenants/{}/devices/{}/agent-update", non_conn.tenant, non_conn.key.0);
        assert_eq!(
            read::<DeviceAgentUpdateResponse>(&scene.call("GET", &nc_path, None).await).barred_version.as_deref(),
            Some("1.5.0")
        );

        // Waiting-hours safeguard stays intact: advance 12h so `silent`'s unanswered offer expires to `missing`
        // (while `good` is still within its 24h waiting period). Setting aside `silent` (as `missing`) and
        // `non_conn` (as `rolled_back`/`exited`) clears the individual holds, proving neither silence nor a
        // non-connection bar creates a version stop, yet `standard` still waits for `good`'s 24h window.
        scene.world.wall().advance_ms(12 * HOUR);
        scene.seen(&mut good).await;
        scene.look().await;
        assert_eq!(scene.state(&r1, &silent).await.0, RolloutTargetState::Missing);
        let word = json!({
            "pcs": [silent.aside("missing", None), non_conn.aside("rolled_back", Some("exited"))],
            "reason": "verified independent faults"
        });
        let aside_reply = scene.call("POST", &format!("{ROLLOUTS}/{r1}/set-aside"), Some(&word)).await;
        assert_eq!(aside_reply.status, 200, "{}", aside_reply.text());
        assert!(!read::<AgentRolloutResponse>(&aside_reply).is_stopped, "bar alone must not leave version stopped");
        scene.look().await;
        assert_eq!(scene.detail(&r1).await.rings[1].opened_ms, None, "waiting_hours safeguard must stay enforced");

        // After 24h elapses, standard opens cleanly because no connectivity rollback occurred.
        scene.world.wall().advance_ms(12 * HOUR);
        scene.seen(&mut good).await;
        scene.look().await;
        assert!(scene.detail(&r1).await.rings[1].opened_ms.is_some(), "standard opens after 24h with no conn stop");
        scene.end_rollout(&r1).await;

        // Lower version v2 is also unpaused when only non-connection bars exist on v3 (once `non_conn`'s bar is set aside).
        let r2 = scene.begin_version(v2, 0).await;
        let aside_nc = json!({ "pcs": [non_conn.aside("rolled_back", None)], "reason": "non-connection bar" });
        let aside_nc_reply = scene.call("POST", &format!("{ROLLOUTS}/{r2}/set-aside"), Some(&aside_nc)).await;
        assert_eq!(aside_nc_reply.status, 200, "{}", aside_nc_reply.text());
        assert!(!read::<AgentRolloutResponse>(&aside_nc_reply).is_stopped);
        scene.world.stop().await;
    });
}

/// `P4.5`, migration `0037` handover from older writers:
/// - Pre-`0037` `rolled_back`/`timeout_connect` row WITH participation evidence (`offers = 1`) backfills
///   `was_target = true, connection_rollback = true` and stops its version (and pauses lower versions) via the API.
/// - Pre-`0037` `passed_over` row and ambiguous `rolled_back`/`timeout_connect` row WITHOUT participation evidence
///   (`offers = 0, offered_at IS NULL, installed_at IS NULL`) stay `was_target = false, connection_rollback = false`
///   (confirming migration `0037` cannot reconstruct lost/ambiguous history while preserving individual device bars).
#[test]
fn migration_0037_handover_from_older_writers_through_server_api() {
    use ownrmm_db::testing::{Pre0037RolloutHandoverIds, TestDatabase};
    use ownrmm_db::{migrate_up_to, migrate_with_lock_timeout};

    ownrmm_db::testing::run(async {
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let mig_url = database.migration_url();
        migrate_up_to(&mig_url, 36, Duration::from_secs(5)).await.expect("migrate up to 36");

        let tenant_id = Id::from_bytes([0x60; 16]);
        let dev_ambiguous = Id::from_bytes([0x65; 16]);
        let rollout_matched = Id::from_bytes([0x71; 16]);
        let rollout_passed = Id::from_bytes([0x72; 16]);
        let ids = Pre0037RolloutHandoverIds {
            tenant_id: tenant_id.clone(),
            site_id: Id::from_bytes([0x61; 16]),
            op_id: Id::from_bytes([0x62; 16]),
            dev_matched: Id::from_bytes([0x63; 16]),
            dev_passed: Id::from_bytes([0x64; 16]),
            dev_ambiguous: dev_ambiguous.clone(),
            dev_fresh: Id::from_bytes([0x66; 16]),
            rollout_matched: rollout_matched.clone(),
            rollout_passed: rollout_passed.clone(),
            rollout_ambiguous: Id::from_bytes([0x73; 16]),
        };

        database.seed_pre_0037_rollout_handover(&ids).await;

        // Upgrade through migration 0037 to latest schema and boot a real server on the upgraded database.
        migrate_with_lock_timeout(&mig_url, Duration::from_secs(5)).await.expect("upgrade through 0037");

        let store = Store::new();
        for ver in [v(1, 4), v(1, 5), v(1, 6), v(1, 7)] {
            store.add(ver, v(0, 0), format!("agent {ver}").as_bytes());
        }
        let world =
            World::start_on_database_with_releases(database, quiet(roomy_bounds()), store.path(), release_keys()).await;
        until("the look", || world.state().0.releases.count() == 4).await;
        let sa = world.operator("upgraded-sa", true).await;
        let cookie = world.session(&sa).await;

        let get_rollout = async |rid: &Id| -> AgentRolloutResponse {
            let reply = world.call("GET", &format!("{ROLLOUTS}/{rid}"), Some(&cookie), None).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            read(&reply)
        };

        assert!(
            get_rollout(&rollout_matched).await.is_stopped,
            "pre-0037 evidence-backed timeout_connect must backfill connection_rollback = true"
        );
        // `rollout_passed` is version 1.6.0 (< 1.7.0 `rollout_ambiguous` and > 1.5.0 `rollout_matched`).
        // Its `is_stopped == false` proves BOTH that `passed_over` did not stop 1.6.0 AND that the ambiguous
        // pre-0037 `rolled_back` row on 1.7.0 did NOT fabricate `connection_rollback = true`!
        assert!(
            !get_rollout(&rollout_passed).await.is_stopped,
            "pre-0037 passed_over and ambiguous higher 1.7.0 rows must not fabricate a connection stop"
        );

        // Starting a fresh rollout of 1.7.0 and setting aside `dev_ambiguous`'s individual bar clears `is_stopped`
        // to `false` (confirming migration 0037 did not fabricate a version stop on 1.7.0), while Device 3's
        // individual version bar is preserved across migration 0037.
        let start_v7 = world
            .call(
                "POST",
                ROLLOUTS,
                Some(&cookie),
                Some(
                    &json!({ "version": "1.7.0", "waiting_hours": 0, "reason": "post-0037 ambiguous check" })
                        .to_string(),
                ),
            )
            .await;
        assert_eq!(start_v7.status, 201, "{}", start_v7.text());
        let started_v7 = read::<AgentRolloutStartedResponse>(&start_v7).rollout.id;
        let aside_v7 = json!({
            "pcs": [{ "tenant_id": tenant_id, "device_id": dev_ambiguous, "state": "rolled_back", "state_reason": null }],
            "reason": "ambiguous pre-0037 bar"
        });
        let aside_v7_reply = world
            .call("POST", &format!("{ROLLOUTS}/{started_v7}/set-aside"), Some(&cookie), Some(&aside_v7.to_string()))
            .await;
        assert_eq!(aside_v7_reply.status, 200, "{}", aside_v7_reply.text());
        assert!(
            !read::<AgentRolloutResponse>(&aside_v7_reply).is_stopped,
            "pre-0037 ambiguous row without participation evidence must not fabricate a version stop on 1.7.0"
        );
        let end_v7 = world.call("POST", &format!("{ROLLOUTS}/{started_v7}/end"), Some(&cookie), Some("{}")).await;
        assert_eq!(end_v7.status, 200, "{}", end_v7.text());

        // Device 3's individual version bar is preserved across migration 0037.
        let ambig_dev_reply = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_id}/devices/{dev_ambiguous}/agent-update"),
                Some(&cookie),
                None,
            )
            .await;
        assert_eq!(ambig_dev_reply.status, 200, "{}", ambig_dev_reply.text());
        assert_eq!(read::<DeviceAgentUpdateResponse>(&ambig_dev_reply).barred_version.as_deref(), Some("1.7.0"));

        // Lower version 1.4.0 started after upgrade is paused by rollout_matched's backfilled 1.5.0 stop (`Q-254`).
        let start_v2 = world
            .call(
                "POST",
                ROLLOUTS,
                Some(&cookie),
                Some(&json!({ "version": "1.4.0", "waiting_hours": 0, "reason": "post-0037 check" }).to_string()),
            )
            .await;
        assert_eq!(start_v2.status, 201, "{}", start_v2.text());
        let started_v2 = read::<AgentRolloutStartedResponse>(&start_v2).rollout.id;
        assert!(
            get_rollout(&started_v2).await.is_stopped,
            "lower version 1.4.0 must be paused by backfilled 1.5.0 connection stop"
        );

        world.stop().await;
    });
}

#[test]
fn tm_10_tm_13_tm_56_repeated_unoffered_update_status_does_not_lock_platform_state_or_spin_db() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start(roomy_bounds()).await else { return };
        let mut pc = scene.pc(0, 81, "critical").await;

        // Hold an exclusive lock on `app.platform_state` in a separate transaction.
        let mut hold = ownrmm_db::platform::PlatformTx::begin(&scene.world.db).await.expect("begin hold");
        hold.lock_platform_state().await.expect("lock platform_state");

        scene.world.state().0.update_status_tx_count.store(0, Ordering::Relaxed);
        let repeated = status(NEW, UpdateState::RolledBack, Some("timeout_connect"));
        for _ in 0..10 {
            pc.agent.send(AgentFrame::UpdateStatus(repeated.clone())).await;
        }
        // `hears()` sends a frame that gets answered once all prior frames on the channel have been processed.
        let frames = tokio::time::timeout(Duration::from_secs(3), pc.agent.hears())
            .await
            .expect("unoffered RolledBack update.status must not block on app.platform_state lock");
        assert!(frames.is_empty(), "expected no errors, got {frames:?}");

        let tx_count = scene.world.state().0.update_status_tx_count.load(Ordering::Relaxed);
        assert_eq!(
            tx_count, 2,
            "10 identical RolledBack frames in the same rollout epoch must open at most 2 DB txs (Stored + Unchanged cache)"
        );

        drop(hold);

        // Starting a new rollout advances rollout_epoch, allowing re-evaluation (UP-34.1 / UP-36) and
        // deduplicating subsequent identical frames once Unchanged at the new epoch.
        let _canary = scene.pc(0, 82, "canary").await;
        let _rollout = scene.begin(0).await;
        for _ in 0..5 {
            pc.agent.send(AgentFrame::UpdateStatus(repeated.clone())).await;
        }
        assert_eq!(pc.agent.hears().await, []);
        let after_rollout = scene.world.state().0.update_status_tx_count.load(Ordering::Relaxed);
        assert!(
            (3..=4).contains(&after_rollout),
            "starting a rollout must re-evaluate and then deduplicate at the new epoch, got {after_rollout} txs"
        );

        scene.world.stop().await;
    });
}
