//! Trust changes from the root holder's file to the PCs and back, over real sockets against PostgreSQL 18
//! (`docs/spec/multi-tenancy.md`, `MT-173` to `MT-175`; `docs/spec/protocol.md`, `PR-207`).
//!
//! The PC's part is played here by hand, so that each order of frames can be made. What a PC judges is tested in
//! `ownrmm-agent-core`.

use std::time::{Duration, Instant};

use ownrmm_db::{Hold, TenantScope};
use ownrmm_proto::api::{
    DeviceSignedModeInfo, StoredTrustChanges, TrustChangeKind, TrustChangeLeftOutReason as LeftOut, TrustChangeState,
    TrustChangesPage, TrustPcsDownload,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::channel::{AgentFrame, Hello, ServerFrame};
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::{
    Containment, NewRoot, SIGNED_MODE_FEATURE, SignedTrustChange, Target, TrustAck, TrustChange, TrustChangesFile,
    TrustPcsFile, TrustReportFrame, TrustState,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::sign::KeyFamily;
use serde_json::json;

use super::channel::sample_hello;
use super::client::Reply;
use super::output_stream::step_up;
use super::signed_mode::{Pc, bounds, holds};
use super::signing::{Shop, key, list_file};
use super::world::{World, actions, detail_of};
use super::*;
use crate::entropy::new_id;

const DAY: u64 = 24 * 60 * 60 * 1000;
const RETRY: Duration = Duration::from_secs(2);

/// A change for the PC at this place in the shop, signed by root key 1.
pub(super) fn change(shop: &Shop, which: usize, serial: u64, now_ms: u64, new_root: Option<u8>) -> TrustChange {
    let seed = u8::try_from(which + 1).expect("small");
    TrustChange {
        tenant_id: shop.tenant.clone(),
        target: Target {
            device_id: shop.devices[which].clone(),
            device_key: FixedBytes(key(KeyFamily::Device, seed).public_key().to_bytes()),
            hostname: format!("RECEPTION-{seed}"),
        },
        serial,
        signed_ms: now_ms,
        expires_ms: now_ms + 7 * DAY,
        new_root: new_root
            .map(|root| NewRoot { root: key(KeyFamily::TenantRoot, root).public_key(), min_list_serial: 5 }),
    }
}

pub(super) fn file(changes: &[TrustChange], root: u8) -> String {
    let root = key(KeyFamily::TenantRoot, root);
    let signed = |change: &TrustChange| SignedTrustChange::read(change.sign(&root).expect("signed")).expect("a change");
    TrustChangesFile::new(changes.iter().map(signed).collect()).expect("one act").to_text().expect("a text")
}

struct Bench {
    world: World,
    shop: Shop,
    cookie: String,
}

impl Bench {
    async fn open() -> Option<Self> {
        let world = World::start(bounds()).await?;
        let shop = Shop::open(&world).await;
        let cookie = world.session(&shop.admin).await;
        Some(Self { world, shop, cookie })
    }

    async fn post(&self, file: &str) -> Reply {
        let body = json!({ "file": file }).to_string();
        self.world.call("POST", &self.shop.path("trust-changes"), Some(&self.cookie), Some(&body)).await
    }

    async fn store(&self, changes: &[TrustChange]) -> StoredTrustChanges {
        let reply = self.post(&file(changes, 1)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("what became of it")
    }

    async fn page(&self, query: &str) -> TrustChangesPage {
        let path = self.shop.path(&format!("trust-changes{query}"));
        let reply = self.world.call("GET", &path, Some(&self.cookie), None).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        serde_json::from_slice(&reply.body).expect("a page")
    }

    async fn device(&self, which: usize) -> DeviceSignedModeInfo {
        let path = self.shop.path(&format!("devices/{}/signed-mode", self.shop.devices[which]));
        let reply = self.world.call("GET", &path, Some(&self.cookie), None).await;
        serde_json::from_slice(&reply.body).expect("one PC")
    }

    async fn state(&self, which: usize) -> TrustChangeState {
        self.device(which).await.change.expect("a change").state
    }

    async fn cancel(&self, which: usize) -> u16 {
        let path = self.shop.path(&format!("trust-changes/{}/cancel", self.shop.devices[which]));
        self.world.call("POST", &path, Some(&self.cookie), Some("{}")).await.status
    }

    /// The newest entries of the tenant's chain, oldest first.
    async fn last_actions(&self, count: usize) -> Vec<String> {
        let entries = self.world.tenant_audit(&self.shop.tenant, &self.shop.admin).await;
        let all = actions(&entries);
        all[all.len() - count..].iter().map(|action| (*action).to_owned()).collect()
    }

    async fn replace_root(&self) {
        let list = list_file(&self.shop.tenant, 2, 5, self.world.now_ms(), &[(3, "Bob")]);
        assert_eq!(self.shop.store(&self.world, &self.cookie, &list, true).await.status, 200);
    }

    /// Stores for every PC that it trusts this root key.
    async fn all_say(&self, root: [u8; 32]) {
        let scope = TenantScope::for_operator(&self.world.db, &self.shop.admin.id, &self.shop.tenant).await;
        let scope = scope.expect("lookup").expect("scope");
        let mut report = self.says(1, Some(5), 0);
        report.anchor.as_mut().expect("an anchor").root = FixedBytes(root);
        for device in &self.shop.devices {
            let mut tx = scope.begin(&self.world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let row = new_id().expect("an id");
            tx.commit_trust_report(&row, device, &report, self.world.now_ms()).await.expect("stored");
            tx.commit().await.expect("commit");
        }
    }

    async fn connect(&self, which: usize) -> Pc {
        Pc::connect(&self.world, &self.shop, which, &[SIGNED_MODE_FEATURE]).await
    }

    /// A PC that has taken the tenant's list and has said that it trusts root key 1.
    async fn settled(&self, which: usize) -> Pc {
        let mut pc = self.connect(which).await;
        pc.expect_list(&self.shop).await;
        // The list was the first frame after the `welcome`.
        ack(&mut pc, 2, None).await;
        pc.report(self.says(1, Some(5), 0)).await;
        pc.silent().await;
        pc
    }

    /// What a PC says that trusts this root key, with the tenant's list of serial 5, and has taken this change.
    fn says(&self, root: u8, list: Option<u64>, change_serial: u64) -> TrustReportFrame {
        let report = holds(&self.shop.tenant, root, list, self.world.now_ms() + DAY);
        TrustReportFrame { change_serial: Some(change_serial), ..report }
    }
}

/// The serial of the trust change that comes next, and the frame's `seq`.
async fn next_change(pc: &mut Pc) -> (u64, u64) {
    let framed = pc.next().await;
    let ServerFrame::TrustChange(sent) = framed.frame else { panic!("not a trust change: {:?}", framed.frame) };
    let read = SignedTrustChange::read(sent.change).expect("a change");
    assert!(read.is_signed_by(&key(KeyFamily::TenantRoot, 1).public_key()), "as it was signed");
    (read.change.serial, framed.seq)
}

async fn ack(pc: &mut Pc, re: u64, reason: Option<&str>) {
    let detail = (reason == Some("expired")).then(|| "wall".to_owned());
    let ack = TrustAck { accepted: reason.is_none(), reason: reason.map(str::to_owned), detail };
    pc.send(Some(re), AgentFrame::TrustAck(ack)).await;
}

fn out(change_serial: u64) -> TrustReportFrame {
    TrustReportFrame { state: TrustState::None, anchor: None, change_serial: Some(change_serial) }
}

#[test]
fn pr_207_a_new_root_key_reaches_a_pc_that_was_off_and_then_its_list() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        // The PC says what it trusts, and goes away.
        drop(bench.settled(0).await);

        let now_ms = bench.world.now_ms();
        let wanted = [change(&bench.shop, 0, 100, now_ms, Some(2))];
        let reply = bench.post(&file(&wanted, 1)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (409, "trust_changes_root_first"));
        bench.replace_root().await;
        let stored = bench.store(&wanted).await;
        assert_eq!((stored.kind, stored.stored), (TrustChangeKind::ReplaceRoot, 1));
        assert!(stored.left_out.is_empty() && stored.removals.is_empty());
        assert_eq!(bench.last_actions(1).await, ["device.trust_change_store"]);
        // MT-72: the same file again changes nothing.
        assert_eq!(bench.store(&wanted).await, stored);
        assert_eq!(bench.last_actions(2).await, ["tenant.signing_update", "device.trust_change_store"]);
        let shown = bench.device(0).await.change.expect("a change");
        assert_eq!((shown.state, shown.sent_ms), (TrustChangeState::Waiting, None));

        // It comes back. Nothing is sent before it has said what it trusts now, and then the change and no list.
        let mut pc = bench.connect(0).await;
        pc.silent().await;
        pc.report(bench.says(1, Some(5), 0)).await;
        let (serial, seq) = next_change(&mut pc).await;
        assert_eq!(serial, 100);
        pc.silent().await;
        assert!(bench.device(0).await.change.is_some_and(|change| change.sent_ms.is_some()));
        // Its `accepted` is no proof, and nothing else is sent on it: the report is.
        ack(&mut pc, seq, None).await;
        pc.silent().await;
        assert_eq!(bench.state(0).await, TrustChangeState::Waiting);
        pc.report(bench.says(2, None, 100)).await;
        let framed = pc.next().await;
        let ServerFrame::TrustKeys(_) = framed.frame else { panic!("the new list follows: {:?}", framed.frame) };
        assert_eq!(bench.state(0).await, TrustChangeState::CarriedOut);
        ack(&mut pc, framed.seq, None).await;
        pc.report(bench.says(2, Some(5), 100)).await;
        pc.silent().await;
        let done = bench.device(0).await;
        assert_eq!(done.state, Containment::NotEnforcing, "it trusts the tenant's root key again");
        assert_eq!(bench.last_actions(2).await, ["device.trust_change_store", "device.trust_change_done"]);
        let entries = bench.world.tenant_audit(&bench.shop.tenant, &bench.shop.admin).await;
        let last = &entries.last().expect("an entry").entry;
        assert_eq!(last.actor, AuditActor::Device(bench.shop.devices[0].clone()));
        assert_eq!(bench.cancel(0).await, 409, "what is done cannot be taken off");
        // The same file cannot be given a second time.
        let again = bench.store(&wanted).await;
        assert_eq!((again.stored, again.left_out[0].reason), (0, LeftOut::OtherRoot));
        bench.world.stop().await;
    });
}

#[test]
fn pr_207_a_connection_that_drops_is_repaired_by_the_next_report() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let mut pc = bench.settled(0).await;
        // A connected PC gets it at once.
        bench.store(&[change(&bench.shop, 0, 100, bench.world.now_ms(), None)]).await;
        next_change(&mut pc).await;
        // It has carried it out, and neither its answer nor its report arrives.
        drop(pc);
        let mut pc = bench.connect(0).await;
        pc.silent().await;
        assert_eq!(bench.state(0).await, TrustChangeState::Waiting);
        pc.report(out(100)).await;
        pc.silent().await;
        assert_eq!(bench.state(0).await, TrustChangeState::CarriedOut);
        assert_eq!(bench.device(0).await.state, Containment::NotInMode);

        // One that is lost on its way comes again: at the next connection, and on this one after a while.
        let mut pc = bench.settled(1).await;
        bench.store(&[change(&bench.shop, 1, 101, bench.world.now_ms(), None)]).await;
        let (serial, first) = next_change(&mut pc).await;
        let sent = Instant::now();
        pc.report(bench.says(1, Some(5), 0)).await;
        pc.silent().await;
        assert_eq!(next_change(&mut pc).await.0, serial);
        assert!(sent.elapsed() >= RETRY / 2);
        // An answer to the first one is an answer to nothing now.
        ack(&mut pc, first, Some("bad_signature")).await;
        pc.silent().await;
        assert_eq!(bench.state(1).await, TrustChangeState::Waiting);
        let mut pc = bench.connect(1).await;
        pc.report(bench.says(1, Some(5), 0)).await;
        assert_eq!(next_change(&mut pc).await.0, serial);
        bench.world.stop().await;
    });
}

#[test]
fn pr_207_mt_175_a_refusal_that_can_pass_waits_and_any_other_ends_it() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let mut pc = bench.connect(0).await;
        pc.expect_list(&bench.shop).await;
        // It lacks the newest list as well: that one goes out while the change is left alone.
        pc.report(bench.says(1, Some(4), 0)).await;
        pc.silent().await;
        bench.store(&[change(&bench.shop, 0, 100, bench.world.now_ms(), None)]).await;
        pc.silent().await;
        let mut pc = bench.settled(0).await;
        ack(&mut pc, 2, None).await;
        let (_, seq) = next_change(&mut pc).await;
        let refused = Instant::now();
        ack(&mut pc, seq, Some("expired")).await;
        pc.silent().await;
        let shown = bench.device(0).await.change.expect("a change");
        assert_eq!(shown.state, TrustChangeState::Waiting);
        assert_eq!((shown.reason.as_deref(), shown.detail.as_deref()), (Some("expired"), Some("wall")));
        // A report does not bring it back before its time, and a new change is not held up by it.
        pc.report(bench.says(1, Some(5), 0)).await;
        pc.silent().await;
        assert!(refused.elapsed() < RETRY, "too slow to see anything");
        bench.store(&[change(&bench.shop, 0, 101, bench.world.now_ms(), None)]).await;
        let (serial, seq) = next_change(&mut pc).await;
        assert_eq!(serial, 101);
        ack(&mut pc, seq, Some("no_time")).await;
        let (serial, seq) = next_change(&mut pc).await;
        assert_eq!(serial, 101, "it comes again by itself");
        ack(&mut pc, seq, Some("wrong_hostname")).await;
        pc.silent().await;
        let shown = bench.device(0).await.change.expect("a change");
        assert_eq!((shown.state, shown.reason.as_deref()), (TrustChangeState::Refused, Some("wrong_hostname")));
        assert_eq!(bench.last_actions(2).await, ["device.trust_change_store", "device.trust_change_refused"]);
        let entries = bench.world.tenant_audit(&bench.shop.tenant, &bench.shop.admin).await;
        assert_eq!(detail_of(entries.last().expect("an entry"), "reason"), Some("wrong_hostname"));
        tokio::time::sleep(RETRY + RETRY / 2).await;
        pc.report(bench.says(1, Some(5), 0)).await;
        pc.silent().await;

        // Another act with the number that was refused does not take its place.
        let other = TrustChange {
            expires_ms: bench.world.now_ms() + DAY,
            ..change(&bench.shop, 0, 101, bench.world.now_ms(), None)
        };
        assert_eq!(bench.store(&[other]).await.left_out[0].reason, LeftOut::StaleSerial);

        // MT-174, item 3: the PC has its old name back. The same file makes it wait again, and it is sent.
        let page = bench.page("?state=refused").await;
        assert_eq!((page.refused, page.items.len()), (1, 1));
        let signed_ms = page.items[0].signed_ms;
        let again = TrustChange {
            signed_ms,
            expires_ms: page.items[0].expires_ms,
            ..change(&bench.shop, 0, 101, signed_ms, None)
        };
        assert_eq!(bench.store(&[again]).await.stored, 1);
        assert_eq!(next_change(&mut pc).await.0, 101);
        bench.world.stop().await;
    });
}

#[test]
fn mt_174_each_pc_is_judged_by_what_it_said() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let shop = &bench.shop;
        let now_ms = bench.world.now_ms();
        let good = || change(shop, 0, 100, now_ms, None);
        let with_target = |edit: fn(&mut Target)| {
            let mut change = good();
            edit(&mut change.target);
            change
        };
        let reason = async |change: TrustChange, root: u8| {
            let reply = bench.post(&file(&[change], root)).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            let stored: StoredTrustChanges = serde_json::from_slice(&reply.body).expect("an answer");
            assert_eq!(stored.stored as usize + stored.left_out.len(), 1);
            stored.left_out.first().map(|left| left.reason)
        };
        let stranger = with_target(|target| target.device_id = Id::from_bytes([0xee; 16]));
        let other_key = with_target(|target| target.device_key = FixedBytes([9; 32]));
        let other_name = with_target(|target| target.hostname = "RECEPTION-9".to_owned());
        assert_eq!(reason(stranger, 1).await, Some(LeftOut::NoSuchPc));
        assert_eq!(reason(other_key, 1).await, Some(LeftOut::WrongDevice));
        assert_eq!(reason(good(), 1).await, Some(LeftOut::NotInMode), "it has said nothing yet");

        let mut pc = bench.connect(0).await;
        pc.expect_list(shop).await;
        let mut say = async |report: TrustReportFrame| {
            pc.report(report).await;
            pc.silent().await;
        };
        say(out(0)).await;
        assert_eq!(reason(good(), 1).await, Some(LeftOut::NotInMode));
        say(TrustReportFrame { state: TrustState::Unreadable, anchor: None, change_serial: None }).await;
        assert_eq!(reason(good(), 1).await, Some(LeftOut::NoRecord));
        let mut foreign = bench.says(1, None, 0);
        foreign.anchor.as_mut().expect("an anchor").tenant_id = Id::from_bytes([0xee; 16]);
        say(foreign).await;
        assert_eq!(reason(good(), 1).await, Some(LeftOut::OtherRoot));
        say(bench.says(2, None, 0)).await;
        // What the PC says decides, and not the root key that the tenant has here.
        assert_eq!(reason(good(), 1).await, Some(LeftOut::OtherRoot));
        let mut marked = bench.says(1, Some(5), 100);
        marked.anchor.as_mut().expect("an anchor").mark_ms = now_ms;
        say(marked).await;
        assert_eq!(reason(good(), 1).await, Some(LeftOut::TooOld), "before the serial, as on the PC");
        say(bench.says(1, Some(5), 100)).await;
        assert_eq!(reason(good(), 1).await, Some(LeftOut::StaleSerial));
        say(bench.says(1, Some(5), 99)).await;
        assert_eq!(reason(good(), 2).await, Some(LeftOut::OtherRoot));
        assert_eq!(reason(other_name, 1).await, Some(LeftOut::WrongHostname), "the last reason");
        assert_eq!(bench.page("").await, TrustChangesPage::default(), "nothing was stored");
        let entries = bench.world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert!(!actions(&entries).contains(&"device.trust_change_store"));

        // One of two is left out, and the other is stored.
        let stored = bench.store(&[good(), change(shop, 1, 100, now_ms, None)]).await;
        assert_eq!((stored.stored, stored.left_out.len()), (1, 1));
        assert_eq!(
            (&stored.left_out[0].device_id, stored.left_out[0].hostname.as_str()),
            (&shop.devices[1], "RECEPTION-2")
        );
        // An older one, and another with its number, do not take its place. A newer one does.
        for (serial, new_root) in [(99, None), (100, None)] {
            let other = TrustChange { expires_ms: now_ms + DAY, ..change(shop, 0, serial, now_ms, new_root) };
            assert_eq!(reason(other, 1).await, Some(LeftOut::StaleSerial), "{serial}");
        }
        assert_eq!(reason(change(shop, 0, 101, now_ms, None), 1).await, None);

        // A removal that the PC refused in the mode is carried out once it has left, so the holder is told.
        let path = shop.path(&format!("devices/{}/uninstall", shop.devices[0]));
        let reply = bench.world.call("POST", &path, Some(&bench.cookie), Some("{}")).await;
        assert!((200..300).contains(&reply.status), "{}", reply.text());
        let stored = bench.store(&[change(shop, 0, 102, now_ms, None)]).await;
        assert_eq!((stored.stored, stored.removals.len()), (1, 1));
        assert_eq!(
            (&stored.removals[0].device_id, stored.removals[0].hostname.as_str()),
            (&shop.devices[0], "RECEPTION-1")
        );
        let stays = change(shop, 0, 103, now_ms, Some(1));
        assert!(bench.store(&[stays]).await.removals.is_empty(), "a new root key lets no removal through");

        // The whole file.
        let elsewhere = bench.world.tenant(&bench.cookie, "Elsewhere").await;
        let foreign = TrustChange { tenant_id: elsewhere, ..good() };
        let over = TrustChange { signed_ms: now_ms - 2 * DAY, expires_ms: now_ms - DAY, ..good() };
        let ahead = TrustChange { signed_ms: now_ms + DAY, ..good() };
        for (what, text, answer) in [
            ("no file", "hello".to_owned(), (400, "trust_changes_file")),
            ("another tenant's", file(&[foreign], 1), (400, "trust_changes_file")),
            ("a key list", list_file(&shop.tenant, 1, 9, now_ms, &[]), (400, "trust_changes_file")),
            ("over", file(&[over], 1), (400, "trust_changes_time")),
            ("a clock that is ahead", file(&[ahead], 1), (400, "trust_changes_time")),
            (
                "a root key that is not the tenant's",
                file(&[change(shop, 0, 200, now_ms, Some(3))], 1),
                (409, "trust_changes_root_first"),
            ),
        ] {
            let reply = bench.post(&text).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), answer, "{what}");
        }
        bench.world.stop().await;
    });
}

#[test]
fn pr_207_a_change_is_held_back_while_the_new_root_key_has_no_good_list_here() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        drop(bench.settled(0).await);
        bench.replace_root().await;
        bench.store(&[change(&bench.shop, 0, 100, bench.world.now_ms(), Some(2))]).await;
        // The holder goes back to the old root key before the PC is there again.
        let old = list_file(&bench.shop.tenant, 1, 6, bench.world.now_ms(), &[(2, "Tech")]);
        assert_eq!(bench.shop.store(&bench.world, &bench.cookie, &old, true).await.status, 200);
        assert_eq!(bench.state(0).await, TrustChangeState::HeldBack);
        assert_eq!(bench.page("").await.held_back, 1);
        let mut pc = bench.connect(0).await;
        let framed = pc.next().await;
        assert!(matches!(framed.frame, ServerFrame::TrustKeys(_)), "it is given the list that it can use");
        ack(&mut pc, framed.seq, None).await;
        pc.report(bench.says(1, Some(6), 0)).await;
        pc.silent().await;
        // The new root key is the tenant's again, and its list wakes the connection.
        let new = list_file(&bench.shop.tenant, 2, 7, bench.world.now_ms(), &[(3, "Bob")]);
        assert_eq!(bench.shop.store(&bench.world, &bench.cookie, &new, true).await.status, 200);
        assert_eq!(next_change(&mut pc).await.0, 100);
        bench.world.stop().await;
    });
}

#[test]
fn mt_174_mt_175_what_is_taken_off_while_it_is_on_its_way_is_still_told() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        assert_eq!(bench.cancel(0).await, 404);
        let mut pc = bench.settled(0).await;
        let now_ms = bench.world.now_ms();
        bench.store(&[change(&bench.shop, 0, 100, now_ms, None)]).await;
        let (_, seq) = next_change(&mut pc).await;
        assert_eq!(bench.cancel(0).await, 204);
        assert_eq!(bench.last_actions(1).await, ["device.trust_change_cancel"]);
        assert_eq!(bench.device(0).await.change, None);
        ack(&mut pc, seq, None).await;
        pc.report(out(100)).await;
        pc.silent().await;
        assert_eq!(bench.last_actions(2).await, ["device.trust_change_cancel", "device.trust_change_done"]);
        let entries = bench.world.tenant_audit(&bench.shop.tenant, &bench.shop.admin).await;
        let detail = &entries.last().expect("an entry").entry.detail;
        assert_eq!((detail.get("kind"), detail.get("serial")), (Some(&Value::Null), Some(&Value::Int(100))));

        // One that is stored while another is on its way: the PC took the first, and the second fits no more.
        let mut pc = bench.settled(1).await;
        bench.store(&[change(&bench.shop, 1, 100, now_ms, None)]).await;
        let (_, seq) = next_change(&mut pc).await;
        bench.store(&[change(&bench.shop, 1, 101, now_ms, None)]).await;
        ack(&mut pc, seq, None).await;
        pc.silent().await;
        pc.report(out(100)).await;
        pc.silent().await;
        assert_eq!(bench.state(1).await, TrustChangeState::Overtaken);
        assert_eq!(bench.last_actions(1).await, ["device.trust_change_done"]);
        assert_eq!(bench.cancel(1).await, 204, "and it can be cleared away");
        bench.world.stop().await;
    });
}

#[test]
fn mt_174_mt_175_the_file_of_pcs_the_pages_and_the_proof() {
    ownrmm_db::testing::run(async {
        let Some(mut bench) = Bench::open().await else { return };
        let pcs = async |bench: &Bench| -> (TrustPcsFile, u32) {
            let reply = bench.world.call("GET", &bench.shop.path("trust-changes/pcs"), Some(&bench.cookie), None).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            let download: TrustPcsDownload = serde_json::from_slice(&reply.body).expect("a download");
            (TrustPcsFile::parse(&download.file).expect("the tool reads it"), download.pcs)
        };
        assert_eq!(pcs(&bench).await.1, 0);
        for _ in 0..100 {
            bench.shop.add_device(&bench.world).await;
        }
        let devices = bench.shop.devices.len();
        assert_eq!(devices, 102);
        bench.all_say([0; 32]).await;
        // 32 zero bytes are no root key: such a PC is of no use to the tool.
        assert_eq!(pcs(&bench).await.1, 0);
        let root = key(KeyFamily::TenantRoot, 1).public_key();
        bench.all_say(root.to_bytes()).await;
        let (found, count) = pcs(&bench).await;
        assert_eq!((found.pcs.len(), count), (devices, 102));
        assert_eq!(found.tenant_id, bench.shop.tenant);
        assert!(found.pcs.iter().all(|pc| pc.root_key_id == root.key_id() && pc.site.starts_with("Site")));
        let wanted = change(&bench.shop, 0, 1, 1, None).target;
        assert!(found.pcs.iter().any(|pc| pc.target == wanted), "as a PC knows itself");

        let now_ms = bench.world.now_ms();
        let all: Vec<_> = (0..devices).map(|which| change(&bench.shop, which, 100, now_ms, None)).collect();
        assert_eq!(bench.store(&all).await.stored, 102);
        let first = bench.page("").await;
        assert_eq!((first.waiting, first.items.len()), (102, 100));
        let cursor = first.next_cursor.clone().expect("there is more");
        let second = bench.page(&format!("?after={cursor}")).await;
        assert_eq!((second.waiting, second.items.len(), second.next_cursor), (102, 2, None));
        let mut seen: Vec<_> = first.items.iter().chain(&second.items).map(|item| item.device_id.clone()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 102);
        assert_eq!(bench.page("?state=refused").await.items, []);
        assert_eq!(bench.page("?state=waiting").await.items.len(), 100);
        for (query, status) in
            [("?state=x", 400), ("?x=1", 400), ("?after=x", 400), ("?state=waiting&state=waiting", 400)]
        {
            let path = bench.shop.path(&format!("trust-changes{query}"));
            assert_eq!(bench.world.call("GET", &path, Some(&bench.cookie), None).await.status, status, "{query}");
        }
        for path in ["trust-changes?x=1", "trust-changes/pcs?x=1"] {
            assert_eq!(bench.world.call("GET", &bench.shop.path(path), Some(&bench.cookie), None).await.status, 400);
        }

        // Storing and taking off ask for a fresh proof, and an answer names no key.
        let list = bench.world.call("GET", &bench.shop.path("trust-changes"), Some(&bench.cookie), None).await;
        assert!(!list.text().contains("root") && !list.text().contains("payload"), "{}", list.text());
        bench.world.wall().advance_ms(6 * 60 * 1000);
        let reply = bench.post(&file(&all[..1], 1)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_required"));
        assert_eq!(bench.cancel(0).await, 403);
        step_up(&bench.world, &bench.shop.admin, &bench.cookie).await;
        assert_eq!(bench.cancel(0).await, 204);
        bench.world.stop().await;
    });
}

#[test]
fn pr_66_mt_174_a_renamed_pc_is_signed_for_under_its_new_name() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        drop(bench.settled(0).await);
        let names = async || {
            let reply = bench.world.call("GET", &bench.shop.path("trust-changes/pcs"), Some(&bench.cookie), None).await;
            let download: TrustPcsDownload = serde_json::from_slice(&reply.body).expect("a download");
            let file = TrustPcsFile::parse(&download.file).expect("the tool reads it");
            file.pcs.into_iter().map(|pc| pc.target.hostname).collect::<Vec<_>>()
        };
        assert_eq!(names().await, ["RECEPTION-1"]);
        let says = async |name: &str| {
            let hello = Hello { hostname: name.to_owned(), ..sample_hello(&[SIGNED_MODE_FEATURE]) };
            let mut pc = Pc::connect_as(&bench.world, &bench.shop, 0, hello).await;
            pc.report(bench.says(1, Some(5), 0)).await;
            pc.silent().await;
            pc
        };
        drop(says("FRONT-DESK").await);
        assert_eq!(names().await, ["FRONT-DESK"]);
        let now_ms = bench.world.now_ms();
        let old = bench.store(&[change(&bench.shop, 0, 100, now_ms, None)]).await;
        assert_eq!(old.left_out[0].reason, LeftOut::WrongHostname);
        let mut new = change(&bench.shop, 0, 100, now_ms, None);
        new.target.hostname = "FRONT-DESK".to_owned();
        assert_eq!(bench.store(&[new]).await.stored, 1);
        assert_eq!(bench.cancel(0).await, 204);
        // One without a name is not in the file, and does not spoil it for the others.
        drop(bench.settled(1).await);
        drop(says("").await);
        assert_eq!(names().await, ["RECEPTION-2"]);
        bench.world.stop().await;
    });
}

#[test]
fn pr_207_nothing_starves_and_nothing_goes_to_a_pc_that_cannot_judge_it() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let mut pc = bench.settled(0).await;
        // A newer list is stored while a change is on its way. It follows as soon as the change is refused.
        bench.store(&[change(&bench.shop, 0, 100, bench.world.now_ms(), None)]).await;
        let (_, seq) = next_change(&mut pc).await;
        let newer = list_file(&bench.shop.tenant, 1, 6, bench.world.now_ms(), &[(2, "Tech")]);
        assert_eq!(bench.shop.store(&bench.world, &bench.cookie, &newer, false).await.status, 200);
        pc.silent().await;
        let refused = Instant::now();
        ack(&mut pc, seq, Some("too_old")).await;
        let framed = pc.next().await;
        assert!(matches!(framed.frame, ServerFrame::TrustKeys(_)), "{:?}", framed.frame);
        assert!(refused.elapsed() < RETRY, "it did not wait for the next try");
        ack(&mut pc, framed.seq, None).await;
        pc.report(bench.says(1, Some(6), 0)).await;

        // `accepted`, and then silence: after a while the change is sent again.
        bench.store(&[change(&bench.shop, 0, 101, bench.world.now_ms(), None)]).await;
        let (_, seq) = next_change(&mut pc).await;
        ack(&mut pc, seq, None).await;
        pc.silent().await;
        let (serial, seq) = next_change(&mut pc).await;
        assert_eq!(serial, 101);
        // It could not read its record for a moment: that passes. While it says so, nothing is sent.
        ack(&mut pc, seq, Some("no_record")).await;
        pc.report(TrustReportFrame { state: TrustState::Unreadable, anchor: None, change_serial: None }).await;
        pc.silent().await;
        tokio::time::sleep(RETRY + RETRY / 2).await;
        pc.silent().await;
        assert_eq!(bench.state(0).await, TrustChangeState::Waiting);
        pc.report(bench.says(1, Some(6), 0)).await;
        assert_eq!(next_change(&mut pc).await.0, 101);
        bench.world.stop().await;
    });
}

#[test]
fn mt_173_the_server_itself_erases_what_has_ended() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        drop(bench.settled(0).await);
        bench.store(&[change(&bench.shop, 0, 100, bench.world.now_ms(), None)]).await;
        let database = &bench.world.database;
        assert!(database.has_trust_statement().await);
        database.end_trust_change().await;
        // It runs with the rollups, the first time as the server starts and then every 15 minutes.
        let (_keep, stop) = tokio::sync::watch::channel(false);
        crate::metrics_maintenance::run_rollup_only_pass(&bench.world.state().0, &stop).await.expect("a pass");
        assert!(!database.has_trust_statement().await);
        bench.world.stop().await;
    });
}
