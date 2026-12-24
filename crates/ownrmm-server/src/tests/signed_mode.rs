//! The key list on its way to the PCs, and what the PCs say about it, over real sockets against PostgreSQL 18
//! (`docs/spec/protocol.md`, `PR-200` to `PR-202`; `docs/spec/multi-tenancy.md`, `MT-165`).

use std::time::{Duration, Instant};

use ownrmm_db::{ArchiveOutcome, Hold, TenantScope};
use ownrmm_proto::api::{DeviceSignedModeInfo, TenantSignedModeInfo};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, Hello, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{
    Containment, KeyList, SIGNED_MODE_FEATURE, TrustAck, TrustAnchor, TrustReport, TrustReportFrame, TrustState,
};
use ownrmm_proto::inventory::INVENTORY_FEATURE;
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::sign::KeyFamily;
use serde_json::json;

use super::channel::{TestWsClient, sample_hello};
use super::signing::{Shop, key, list_file};
use super::world::World;
use super::*;

const RETRY: Duration = Duration::from_secs(2);

pub(super) fn bounds() -> Bounds {
    Bounds { trust_list_retry: RETRY, channel_errors_per_minute: 1_000, ..super::signing::bounds() }
}

/// One PC of the shop, by its place in the list.
pub(super) struct Pc {
    ws: TestWsClient,
    pub(super) seq: u64,
}

impl Pc {
    pub(super) async fn connect(world: &World, shop: &Shop, which: usize, features: &[&str]) -> Self {
        // The name that it enrolled with. What a `hello` says takes its place (PR-66).
        let hello = Hello { hostname: format!("RECEPTION-{}", which + 1), ..sample_hello(features) };
        Self::connect_as(world, shop, which, hello).await
    }

    pub(super) async fn connect_as(world: &World, shop: &Shop, which: usize, hello: Hello) -> Self {
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let own = key(KeyFamily::Device, u8::try_from(which + 1).expect("small"));
        let welcome = ws.authenticate(&shop.devices[which], &own, world.now_ms()).await;
        assert!(welcome.features.iter().any(|name| name == SIGNED_MODE_FEATURE), "PR-200: the server announces it");
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
        Self { ws, seq: 1 }
    }

    pub(super) async fn send(&mut self, re: Option<u64>, frame: AgentFrame) {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, re, frame).await;
    }

    pub(super) async fn next(&mut self) -> Framed<ServerFrame> {
        loop {
            let framed = tokio::time::timeout(Duration::from_secs(20), self.ws.recv_server_frame()).await;
            let framed = framed.expect("a frame in time");
            if !matches!(framed.frame, ServerFrame::PolicySet(_)) {
                return framed;
            }
        }
    }

    /// The serial of the list that comes next, and the frame's `seq`.
    async fn list(&mut self, shop: &Shop) -> (u64, u64) {
        let framed = self.next().await;
        let ServerFrame::TrustKeys(keys) = framed.frame else { panic!("not a key list: {:?}", framed.frame) };
        let root = key(KeyFamily::TenantRoot, 1).public_key();
        let anchor = TrustAnchor::new(shop.tenant.clone(), root, 1).expect("an anchor");
        (KeyList::read(&keys.key_list, &anchor).expect("the list as it was signed").serial(), framed.seq)
    }

    /// The tenant's first list comes next. Gives the frame's `seq`, which its answer names.
    pub(super) async fn expect_list(&mut self, shop: &Shop) -> u64 {
        let (serial, seq) = self.list(shop).await;
        assert_eq!(serial, 5);
        seq
    }

    /// That nothing else is on its way: the next thing that comes is the answer to a frame that this PC may not send.
    pub(super) async fn silent(&mut self) {
        self.send(None, AgentFrame::PatchReport(Box::new(super::patch_reports::report(1, 1, 1_000)))).await;
        let framed = self.next().await;
        assert!(is_not_allowed(&framed.frame), "{:?}", framed.frame);
        assert_eq!(framed.re, Some(self.seq));
    }

    pub(super) async fn report(&mut self, report: TrustReportFrame) {
        self.send(None, AgentFrame::TrustReport(Box::new(report))).await;
    }

    async fn ack(&mut self, re: u64, reason: Option<&str>) {
        let ack = TrustAck { accepted: reason.is_none(), reason: reason.map(str::to_owned), detail: None };
        self.send(Some(re), AgentFrame::TrustAck(ack)).await;
    }
}

fn is_not_allowed(frame: &ServerFrame) -> bool {
    matches!(frame, ServerFrame::Error(error) if error.code == ErrorFrame::NOT_ALLOWED)
}

fn plain(state: TrustState) -> TrustReportFrame {
    TrustReportFrame { state, anchor: None, change_serial: (state == TrustState::None).then_some(0) }
}

/// A PC that trusts root key `root` for `tenant` and holds the list `serial`.
pub(super) fn holds(tenant: &Id, root: u8, serial: Option<u64>, ends_ms: u64) -> TrustReportFrame {
    TrustReportFrame {
        state: TrustState::Anchor,
        anchor: Some(TrustReport {
            tenant_id: tenant.clone(),
            root: FixedBytes(key(KeyFamily::TenantRoot, root).public_key().to_bytes()),
            list_serial: serial,
            list_expires_ms: serial.map(|_| ends_ms),
            mark_ms: 0,
            enforces: Vec::new(),
        }),
        change_serial: Some(0),
    }
}

async fn one(world: &World, shop: &Shop, cookie: &str, which: usize) -> DeviceSignedModeInfo {
    let path = shop.path(&format!("devices/{}/signed-mode", shop.devices[which]));
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("one PC's state")
}

async fn all(world: &World, shop: &Shop, cookie: &str) -> TenantSignedModeInfo {
    let reply = world.call("GET", &shop.path("signed-mode"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    serde_json::from_slice(&reply.body).expect("the counts")
}

#[test]
fn pr_201_the_newest_list_goes_out_before_any_offer_and_again_only_when_it_is_wanted() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        let run = shop.body(&shop.plain_version, json!({}));
        let reply = world.call("POST", &shop.path("jobs"), Some(&cookie), Some(&run)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());

        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE, START_GRANT_FEATURE]).await;
        let (serial, seq) = pc.list(&shop).await;
        assert_eq!(serial, 5);
        assert!(matches!(pc.next().await.frame, ServerFrame::JobOffer(_)), "the offer comes after the list");

        // While it is not answered, no second one goes out, whatever the PC says.
        let ends_ms = world.now_ms() + 1_000_000;
        pc.report(holds(&shop.tenant, 1, None, 0)).await;
        pc.silent().await;
        assert_eq!(one(world, &shop, &cookie, 0).await.state, Containment::NotEnforcing);
        pc.report(holds(&shop.tenant, 1, Some(5), ends_ms)).await;
        // An answer to something else changes nothing.
        pc.ack(seq + 77, None).await;
        pc.silent().await;
        pc.ack(seq, None).await;
        pc.silent().await;

        // A new list goes out at once.
        let store = async |serial| {
            let file = list_file(&shop.tenant, 1, serial, world.now_ms(), &[(2, "Tech")]);
            assert_eq!(shop.store(world, &cookie, &file, false).await.status, 200);
        };
        store(6).await;
        let (serial, seq) = pc.list(&shop).await;
        assert_eq!(serial, 6);
        // One more is stored meanwhile: it follows when this one is answered.
        store(7).await;
        pc.silent().await;
        pc.ack(seq, None).await;
        let (serial, seq) = pc.list(&shop).await;
        assert_eq!(serial, 7);

        // A reason that can pass: it comes again by itself, and not before its time.
        let refused = Instant::now();
        pc.ack(seq, Some("no_time")).await;
        pc.silent().await;
        let (serial, seq) = pc.list(&shop).await;
        assert_eq!(serial, 7);
        assert!(refused.elapsed() >= RETRY);
        // One that is never answered as well: something else may have been read in its place.
        let sent = Instant::now();
        let (serial, again) = pc.list(&shop).await;
        assert!(again > seq);
        let seq = again;
        assert_eq!(serial, 7);
        assert!(sent.elapsed() >= RETRY / 2);
        // Any other reason waits for the next report.
        pc.ack(seq, Some("bad_signature")).await;
        tokio::time::sleep(RETRY * 2).await;
        pc.silent().await;
        assert_eq!(one(world, &shop, &cookie, 0).await.newest_list, Some(false));
        pc.report(holds(&shop.tenant, 1, Some(6), ends_ms)).await;
        let (serial, seq) = pc.list(&shop).await;
        assert_eq!(serial, 7);
        pc.report(holds(&shop.tenant, 1, Some(7), ends_ms)).await;
        pc.ack(seq, None).await;
        pc.silent().await;
        let shown = one(world, &shop, &cookie, 0).await;
        assert_eq!((shown.list_serial, shown.newest_list, shown.mark_ms), (Some(7), Some(true), Some(0)));
        assert_eq!(shown.list_expires_ms, Some(ends_ms));

        // The next connection goes by what the PC said last.
        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        pc.silent().await;
        owned.stop().await;
    });
}

#[test]
fn mt_165_si_38_each_pc_is_counted_as_what_it_said_last() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        let none = TenantSignedModeInfo::default();
        assert_eq!(all(world, &shop, &cookie).await, TenantSignedModeInfo { unknown: 2, ..none });
        let shown = one(world, &shop, &cookie, 0).await;
        assert_eq!((shown.state, shown.reported_ms), (Containment::Unknown, None));

        let ends_ms = world.now_ms() + 1_000_000;
        let enforcing = |serial, ends_ms| {
            let mut report = holds(&shop.tenant, 1, serial, ends_ms);
            report.anchor.as_mut().expect("an anchor").enforces = vec!["script".to_owned()];
            report
        };
        let with = |change: fn(&mut TenantSignedModeInfo)| {
            let mut info = TenantSignedModeInfo { unknown: 1, ..none.clone() };
            change(&mut info);
            info
        };
        let foreign = Id::from_bytes([0xee; 16]);
        let mut wrong_clock = enforcing(Some(5), ends_ms);
        wrong_clock.anchor.as_mut().expect("an anchor").mark_ms = world.now_ms() + 2 * 60 * 60 * 1000;
        let cases = [
            (plain(TrustState::None), with(|info| info.not_in_mode = 1), false),
            (plain(TrustState::Unreadable), with(|info| info.needs_repair = 1), false),
            (wrong_clock, with(|info| info.needs_repair = 1), false),
            (holds(&shop.tenant, 2, Some(5), ends_ms), with(|info| info.other_anchor = 1), false),
            (holds(&foreign, 1, Some(4), ends_ms), with(|info| info.other_anchor = 1), false),
            (holds(&shop.tenant, 1, Some(5), ends_ms), with(|info| info.not_enforcing = 1), false),
            (enforcing(None, 0), with(|info| info.no_key_list = 1), true),
            (enforcing(Some(5), 1), with(|info| info.no_key_list = 1), false),
            (
                enforcing(Some(4), ends_ms),
                with(|info| {
                    info.contained = 1;
                    info.older_list = 1;
                }),
                true,
            ),
            (enforcing(Some(5), ends_ms), with(|info| info.contained = 1), false),
        ];
        for (report, expected, wanted) in cases {
            // A connection of its own for each, to see what the server sends to a PC that said this last.
            let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
            pc.report(report.clone()).await;
            // Whatever the last connection's report made it send comes first.
            let mut lists = 0;
            pc.send(None, AgentFrame::PatchReport(Box::new(super::patch_reports::report(1, 1, 1_000)))).await;
            while matches!(pc.next().await.frame, ServerFrame::TrustKeys(_)) {
                lists += 1;
            }
            assert!(lists <= 1, "one at a time");
            assert_eq!(all(world, &shop, &cookie).await, expected, "{report:?}");
            let mut again = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
            if wanted {
                again.expect_list(&shop).await;
            } else {
                again.silent().await;
            }
        }

        // MT-165, item 4: a query is refused, and another tenant's device is not found.
        let other = world.tenant(&cookie, "Other clinic").await;
        for (path, status) in [
            (shop.path("signed-mode?x=1"), 400),
            (shop.path("devices/nonsense/signed-mode"), 404),
            (format!("/api/v1/tenants/{other}/devices/{}/signed-mode", shop.devices[0]), 404),
        ] {
            assert_eq!(world.call("GET", &path, Some(&cookie), None).await.status, status, "{path}");
        }
        owned.stop().await;
    });
}

#[test]
fn pr_200_mt_165_old_agents_and_archived_tenants() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;

        // PR-58: before `hello`.
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        ws.authenticate(&shop.devices[1], &key(KeyFamily::Device, 2), world.now_ms()).await;
        let mut early = Pc { ws, seq: 0 };
        early.report(plain(TrustState::None)).await;
        assert!(is_not_allowed(&early.next().await.frame));

        // An agent without the feature is sent no list, may not report, and takes away what the one before it said.
        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        pc.expect_list(&shop).await;
        pc.report(plain(TrustState::None)).await;
        pc.silent().await;
        assert_eq!(one(world, &shop, &cookie, 0).await.state, Containment::NotInMode);
        let mut old = Pc::connect(world, &shop, 0, &[INVENTORY_FEATURE]).await;
        old.report(plain(TrustState::None)).await;
        assert!(is_not_allowed(&old.next().await.frame));
        old.silent().await;
        assert_eq!(one(world, &shop, &cookie, 0).await.state, Containment::Unknown);

        // MT-7: the tenant is archived while the connection is open.
        let mut pc = Pc::connect(world, &shop, 0, &[SIGNED_MODE_FEATURE]).await;
        pc.expect_list(&shop).await;
        let scope = TenantScope::for_operator(&world.db, &shop.admin.id, &shop.tenant).await.expect("lookup");
        let mut tx = scope.expect("scope").begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        let archived = tx.archive_tenant(&shop.admin.id, world.now_ms()).await.expect("archive");
        assert!(matches!(archived, ArchiveOutcome::Archived { .. }));
        tx.commit().await.expect("commit");
        pc.report(plain(TrustState::None)).await;
        pc.ws.expect_close(close::REVOKED).await;
        owned.stop().await;
    });
}
