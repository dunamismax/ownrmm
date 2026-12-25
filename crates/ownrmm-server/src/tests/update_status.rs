//! `update.v1` on the channel (`docs/spec/protocol.md`, `PR-209`, `PR-212`; `docs/spec/multi-tenancy.md`, `MT-179`, `MT-180`):
//! who announces it, what is kept of an outcome, and that nobody is offered anything without a rollout.

use ownrmm_db::{ArchiveOutcome, DeviceUpdate, Hold, TenantScope};
use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, ErrorFrame, Hello, SUBPROTOCOL_V1, ServerFrame, UpdateState, UpdateStatus, close,
};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::update::UPDATE_FEATURE;

use super::channel::{TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::releases::{Store, TARGET, release_keys, until, v};
use super::world::{Account, World};
use super::*;

/// One agent's connection.
pub(super) struct Agent {
    pub(super) ws: TestWsClient,
    pub(super) seq: u64,
}

fn hello(version: Version, features: &[&str]) -> Hello {
    Hello { agent: AgentInfo { version, target: TARGET.to_owned() }, ..sample_hello(features) }
}

impl Agent {
    /// Connects, checks whether the server announces the feature, and says `hello`.
    pub(super) async fn connect(
        world: &World,
        pc: &(Id, SigningKey),
        version: Version,
        features: &[&str],
        announced: bool,
    ) -> Self {
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let welcome = ws.authenticate(&pc.0, &pc.1, world.now_ms()).await;
        assert_eq!(welcome.features.iter().any(|name| name == UPDATE_FEATURE), announced);
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello(version, features)))).await;
        Self { ws, seq: 1 }
    }

    pub(super) async fn send(&mut self, frame: AgentFrame) {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, None, frame).await;
    }

    pub(super) async fn say(&mut self, status: &UpdateStatus) {
        self.send(AgentFrame::UpdateStatus(status.clone())).await;
    }

    /// Everything that the server sends up to its answer to a heartbeat, or to a repeated `hello`, which it refuses. So
    /// whatever it had to say to what came before is in it.
    pub(super) async fn hears(&mut self) -> Vec<ServerFrame> {
        self.send(AgentFrame::Hello(Box::new(hello(v(1, 0), &[])))).await;
        let mut heard = Vec::new();
        loop {
            let framed = self.ws.recv_server_frame().await;
            if framed.re == Some(self.seq) {
                return heard;
            }
            if !matches!(framed.frame, ServerFrame::PolicySet(_)) {
                heard.push(framed.frame);
            }
        }
    }
}

pub(super) fn status(version: Version, state: UpdateState, reason: Option<&str>) -> UpdateStatus {
    UpdateStatus { version, state, reason: reason.map(str::to_owned) }
}

fn is_error(frames: &[ServerFrame], code: &str) -> bool {
    matches!(frames, [ServerFrame::Error(error)] if error.code == code)
}

struct Scene {
    world: World,
    /// Held for the server, which reads it.
    _store: Store,
    admin: Account,
    cookie: String,
    tenant: Id,
}

impl Scene {
    /// A server that can serve releases and holds 1.5.0.
    async fn start() -> Option<Self> {
        let store = Store::new();
        store.add(v(1, 5), v(0, 0), b"the agent, version 1.5");
        let bounds = Bounds { channel_errors_per_minute: 1_000, ..roomy_bounds() };
        let world = World::start_with_releases(bounds, store.path(), release_keys()).await?;
        until("the look", || world.state().0.releases.count() == 1).await;
        let admin = world.operator("updates", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        Some(Self { world, _store: store, admin, cookie, tenant })
    }

    async fn pc(&self, site: &str, seed: u8) -> (Id, SigningKey) {
        enroll_device(&self.world, &self.cookie, &self.tenant, site, seed).await
    }

    async fn stored(&self, tenant: &Id, device: &Id) -> DeviceUpdate {
        let scope = TenantScope::for_operator(&self.world.db, &self.admin.id, tenant).await.expect("a lookup");
        let mut tx = scope.expect("a scope").begin_read(&self.world.db).await.expect("a transaction");
        tx.device_update(device).await.expect("a read")
    }

    async fn said(&self, device: &Id) -> Option<UpdateStatus> {
        self.stored(&self.tenant, device).await.outcome.map(|outcome| outcome.status)
    }

    async fn runs(&self, device: &Id) -> Option<String> {
        let path = format!("/api/v1/tenants/{}/devices/{device}", self.tenant);
        let reply = self.world.call("GET", &path, Some(&self.cookie), None).await;
        let shown: serde_json::Value = serde_json::from_slice(&reply.body).expect("a device");
        shown["agent_version"].as_str().map(str::to_owned)
    }
}

#[test]
fn pr_209_up_32_a_server_that_announces_the_feature_offers_nothing_without_a_rollout() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start().await else { return };
        let pc = scene.pc("Site", 211).await;
        // It runs 1.0.0, could take 1.5.0, and says all that an agent says.
        for connection in 0..3 {
            let mut agent = Agent::connect(&scene.world, &pc, v(1, 0), &[UPDATE_FEATURE], true).await;
            agent.send(AgentFrame::Heartbeat(sample_heartbeat(scene.world.now_ms()))).await;
            agent.say(&status(v(1, 4), UpdateState::Failed, Some("download"))).await;
            let heard = agent.hears().await;
            assert!(matches!(heard[..], [ServerFrame::HeartbeatAck(_)]), "{connection}: {heard:?}");
            // And nothing comes later by itself.
            let later = tokio::time::timeout(Duration::from_millis(400), agent.ws.recv_server_frame()).await;
            assert!(later.is_err(), "{connection}: {later:?}");
        }
        scene.world.stop().await;
    });
}

#[test]
fn pr_212_up_30_an_outcome_is_kept_and_comes_again_without_harm() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start().await else { return };
        let pc = scene.pc("Site", 212).await;
        let other = scene.pc("Site B", 213).await;
        let mut agent = Agent::connect(&scene.world, &pc, v(1, 0), &[UPDATE_FEATURE], true).await;
        // What goes on is taken without a word, and not kept.
        for on_its_way in [
            status(v(1, 5), UpdateState::Downloading, None),
            status(v(1, 5), UpdateState::Verified, None),
            status(v(0, 0), UpdateState::Refused, Some("signature")),
        ] {
            agent.say(&on_its_way).await;
        }
        assert_eq!(agent.hears().await, []);
        assert_eq!(scene.stored(&scene.tenant, &pc.0).await, DeviceUpdate::default());

        let back = status(v(1, 5), UpdateState::RolledBack, Some("timeout_ack"));
        agent.say(&back).await;
        assert_eq!(agent.hears().await, []);
        let first = scene.stored(&scene.tenant, &pc.0).await;
        assert_eq!((first.outcome.as_ref().map(|outcome| &outcome.status), first.barred), (Some(&back), Some(v(1, 5))));

        // After every `hello`, for as long as it is the last one.
        for _ in 0..2 {
            scene.world.wall().advance_ms(60_000);
            let mut again = Agent::connect(&scene.world, &pc, v(1, 0), &[UPDATE_FEATURE], true).await;
            again.say(&back).await;
            again.say(&back).await;
            assert_eq!(again.hears().await, []);
            assert_eq!(scene.stored(&scene.tenant, &pc.0).await, first);
        }

        // `UP-27`: a later success leaves the bar where it is. `MT-180`: the version that runs is the `hello`'s.
        assert_eq!(scene.runs(&pc.0).await.as_deref(), Some("1.0.0"));
        let mut updated = Agent::connect(&scene.world, &pc, v(1, 6), &[UPDATE_FEATURE], true).await;
        let installed = status(v(1, 6), UpdateState::Installed, None);
        updated.say(&installed).await;
        assert_eq!(updated.hears().await, []);
        let last = scene.stored(&scene.tenant, &pc.0).await;
        assert_eq!((last.outcome.map(|outcome| outcome.status), last.barred), (Some(installed), Some(v(1, 5))));
        assert_eq!(scene.runs(&pc.0).await.as_deref(), Some("1.6.0"));

        // A device speaks for itself alone, and another tenant sees nothing of it (TM-24, MT-64).
        assert_eq!(scene.stored(&scene.tenant, &other.0).await, DeviceUpdate::default());
        let foreign = scene.world.tenant(&scene.cookie, "Clinic Other").await;
        assert_eq!(scene.stored(&foreign, &pc.0).await, DeviceUpdate::default());
        scene.world.stop().await;
    });
}

#[test]
fn pr_149_pr_209_older_agents_and_older_servers_go_on_as_before() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start().await else { return };
        let pc = scene.pc("Site", 214).await;
        let outcome = status(v(1, 5), UpdateState::Installed, None);
        // PR-58: before `hello`.
        let mut ws = TestWsClient::connect(scene.world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        ws.authenticate(&pc.0, &pc.1, scene.world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::UpdateStatus(outcome.clone())).await;
        assert!(is_error(&[ws.recv_server_frame().await.frame], ErrorFrame::NOT_ALLOWED));
        // An agent that does not announce it is told so and keeps its connection, and what it rolled back from stays known.
        let mut agent = Agent::connect(&scene.world, &pc, v(1, 0), &[UPDATE_FEATURE], true).await;
        let back = status(v(1, 5), UpdateState::RolledBack, Some("exited"));
        agent.say(&back).await;
        assert_eq!(agent.hears().await, []);
        let mut old = Agent::connect(&scene.world, &pc, v(0, 9), &[], true).await;
        old.say(&outcome).await;
        assert!(is_error(&old.hears().await, ErrorFrame::NOT_ALLOWED));
        assert_eq!(scene.said(&pc.0).await, Some(back));
        scene.world.stop().await;

        // A server without a store announces nothing, and is told nothing.
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("updates", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let pc = enroll_device(&world, &cookie, &tenant, "Site", 215).await;
        let mut agent = Agent::connect(&world, &pc, v(1, 0), &[UPDATE_FEATURE], false).await;
        agent.say(&outcome).await;
        assert!(is_error(&agent.hears().await, ErrorFrame::NOT_ALLOWED));
        world.stop().await;
    });
}

#[test]
fn pr_212_what_cannot_be_kept_is_not_passed_over_in_silence() {
    ownrmm_db::testing::run(async {
        let Some(scene) = Scene::start().await else { return };
        let pc = scene.pc("Site", 216).await;
        let (world, outcome) = (&scene.world, status(v(1, 5), UpdateState::Installed, None));
        let mut agent = Agent::connect(world, &pc, v(1, 0), &[UPDATE_FEATURE], true).await;
        agent.say(&status(v(1, 5), UpdateState::Failed, Some("<script>"))).await;
        assert!(is_error(&agent.hears().await, ErrorFrame::INVALID));
        assert_eq!(scene.said(&pc.0).await, None);

        // The database does not take it: the connection ends, and the agent says it again on the next one.
        world.database.refuse_writes("device_updates", Some("57014")).await;
        agent.say(&outcome).await;
        agent.ws.expect_close(close::GOING_AWAY).await;
        assert_eq!(scene.said(&pc.0).await, None);
        world.database.refuse_writes("device_updates", None).await;
        let mut agent = Agent::connect(world, &pc, v(1, 0), &[UPDATE_FEATURE], true).await;
        agent.say(&outcome).await;
        assert_eq!(agent.hears().await, []);
        assert_eq!(scene.said(&pc.0).await, Some(outcome));

        // MT-7: the tenant is archived while the connection is open.
        let scope = TenantScope::for_operator(&world.db, &scene.admin.id, &scene.tenant).await.expect("a lookup");
        let mut tx = scope.expect("a scope").begin(&world.db).await.expect("a transaction");
        tx.lock_tenant(Hold::Exclusive).await.expect("a lock");
        let archived = tx.archive_tenant(&scene.admin.id, world.now_ms()).await.expect("archived");
        assert!(matches!(archived, ArchiveOutcome::Archived { .. }));
        tx.commit().await.expect("a commit");
        agent.say(&status(v(1, 6), UpdateState::Installed, None)).await;
        agent.ws.expect_close(close::REVOKED).await;
        scene.world.stop().await;
    });
}
