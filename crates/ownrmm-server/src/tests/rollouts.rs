//! A rollout from its start to its end on real sockets, with PCs that do what an agent does (`docs/spec/self-update.md`,
//! `UP-27` to `UP-41`; `docs/spec/protocol.md`, `PR-226`; `docs/spec/multi-tenancy.md`, `MT-192` to `MT-194`).
//!
//! The PCs are simulated. What a real one does with an offer, and how it goes back by itself, is proved in
//! `ownrmm-agent-core` (`tests/update*.rs`) and on Windows (`installer/windows/msi/lifecycle.ps1`).

use ownrmm_proto::api::rollouts::{
    AgentReleasesResponse, AgentRolloutPreviewResponse, AgentRolloutResponse, AgentRolloutStartedResponse,
    AgentRolloutState, AgentRolloutTargetInfo, DeviceAgentUpdateResponse, RolloutTargetState,
};
use ownrmm_proto::api::{DeviceRing, Page};
use ownrmm_proto::channel::{AgentFrame, ServerFrame, UpdateState};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::manifest::open_manifest;
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::update::UPDATE_FEATURE;
use serde_json::{Value as Json, json};

use super::channel::enroll_device;
use super::client::Reply;
use super::releases::{Store, release_keys, until, v};
use super::update_status::{Agent, status};
use super::world::{Account, World, actions};
use super::*;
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
        let store = Store::new();
        store.add(NEW, v(0, 0), b"the agent, version 1.5");
        let world = World::start_with_releases(quiet(bounds), store.path(), release_keys()).await?;
        until("the look", || world.state().0.releases.count() == 1).await;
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
        let body = json!({ "version": "1.5.0", "waiting_hours": waiting_hours, "reason": "the autumn release" });
        let reply = self.call("POST", ROLLOUTS, Some(&body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        read::<AgentRolloutStartedResponse>(&reply).rollout.id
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
        let Self { world, store, admin, tenants } = self;
        let world = world.restart_with_releases(quiet(bounds), store.path(), release_keys()).await;
        until("the look", || world.state().0.releases.count() == 1).await;
        Self { world, store, admin, tenants }
    }
}

impl SimPc {
    /// Connects anew, as an agent that restarted does: with the version that runs, and with its last outcome.
    async fn connect(&mut self, scene: &Scene, version: Version, outcome: Option<(UpdateState, Option<&str>)>) {
        self.agent = Agent::connect(&scene.world, &self.key, version, &[UPDATE_FEATURE], true).await;
        if let Some((state, reason)) = outcome {
            self.agent.say(&status(NEW, state, reason)).await;
        }
        assert_eq!(self.agent.hears().await, []);
    }

    /// The offers that have come. Each is the owner's own.
    async fn offers(&mut self) -> usize {
        let heard = self.agent.hears().await;
        for frame in &heard {
            let ServerFrame::UpdateOffer(offer) = frame else { panic!("{frame:?}") };
            assert_eq!(open_manifest(&offer.manifest, &release_keys()).expect("signed").version, NEW);
        }
        heard.len()
    }

    async fn answers(&mut self, state: UpdateState, reason: Option<&str>) {
        // Before it knows the key an agent names no version (`UP-6`).
        let version = if state == UpdateState::Refused { v(0, 0) } else { NEW };
        self.agent.say(&status(version, state, reason)).await;
        assert_eq!(self.agent.hears().await, []);
    }

    /// Takes the offer and comes back on the new version.
    async fn updates(&mut self, scene: &Scene) {
        assert_eq!(self.offers().await, 1);
        self.answers(UpdateState::Downloading, None).await;
        self.connect(scene, NEW, Some((UpdateState::Installed, None))).await;
        scene.seen(self).await;
    }

    fn aside(&self, state: &str, reason: Option<&str>) -> Json {
        json!({ "tenant_id": self.tenant, "device_id": self.key.0, "state": state, "state_reason": reason })
    }
}

#[test]
fn q_16_up_33_up_41_the_rings_follow_each_other_and_a_restart_forgets_nothing() {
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
        // This one cannot connect with the new version, and goes back by itself (R-5).
        assert_eq!(bad.offers().await, 1);
        bad.answers(UpdateState::Downloading, None).await;
        bad.connect(&scene, v(1, 0), Some((UpdateState::RolledBack, Some("timeout_connect")))).await;
        assert_eq!(
            scene.state(&rollout, &bad).await,
            (RolloutTargetState::RolledBack, Some("timeout_connect".into()), 1)
        );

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
        bad.connect(&scene, v(1, 0), Some((UpdateState::RolledBack, Some("timeout_connect")))).await;
        for pc in &mut standard {
            pc.connect(&scene, v(1, 0), None).await;
        }
        critical.connect(&scene, v(1, 0), None).await;
        scene.world.wall().advance_ms(HOUR);
        scene.look().await;
        for pc in [&mut good, &mut bad, &mut critical].into_iter().chain(&mut standard) {
            assert_eq!(pc.offers().await, 0);
        }

        // A person looks into it and sets the PC aside. That opens the next ring, and lifts no bar.
        let word = json!({ "pcs": [bad.aside("rolled_back", Some("timeout_connect"))], "reason": "a firewall, and not the release" });
        let reply = scene.call("POST", &format!("{ROLLOUTS}/{rollout}/set-aside"), Some(&word)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        scene.seen(&mut good).await;
        scene.look().await;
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

        // Every step is in the platform's chain, and the PC that was set aside in its own tenant's alone.
        let all = scene.world.platform_audit().await;
        let of_rollout: Vec<_> =
            actions(&all).into_iter().filter(|action| action.starts_with("agent_rollout")).collect();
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
