//! A rule that is signed once, over real sockets against PostgreSQL 18 (`docs/spec/multi-tenancy.md`, `MT-169` to `MT-172`;
//! `docs/spec/signed-intent.md`, `SI-84`, `SI-87` to `SI-89`). The tool's part is played by `ownrmm_proto::intent`, and what
//! a PC would say by `check_script`.

use ownrmm_proto::api::{CreatedSigningRequest, Page, RuleInfo, RuleStopCause, RuleSummary, SigningRequestState};
use ownrmm_proto::channel::ServerFrame;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    Asked, Clocks, KeyList, KeyListFile, Ledger, OpenedRequest, Over, Pc as Judge, Ran, Refusal, RuleRun,
    RuleSigningRequest, SIGNED_MODE_FEATURE, SIGNING_REQUEST_BYTES, SignedTrigger, SigningCode, check_script,
};
use ownrmm_proto::job::{JobOffer, SIGNED_JOB_FEATURE, START_GRANT_FEATURE, SignedOffer};
use ownrmm_proto::sign::KeyFamily;
use serde_json::{Value, json};

use super::client::Reply;
use super::signed_mode::Pc;
use super::signing::{Shop, key, list_file};
use super::world::{World, actions, detail_of};
use super::*;
use crate::rule_worker::run_rule_pass;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
pub(super) const FEATURES: [&str; 3] = [START_GRANT_FEATURE, SIGNED_MODE_FEATURE, SIGNED_JOB_FEATURE];

fn bounds() -> Bounds {
    Bounds { rule_sweep_interval: std::time::Duration::from_secs(3600), ..super::signed_mode::bounds() }
}

pub(super) fn read<T: serde::de::DeserializeOwned>(reply: &Reply) -> T {
    serde_json::from_slice(&reply.body).unwrap_or_else(|error| panic!("{error}: {}", reply.text()))
}

/// A shop, and the operator who looks after its rules.
pub(super) struct Bench {
    pub(super) world: World,
    pub(super) shop: Shop,
    pub(super) admin: String,
}

impl Bench {
    pub(super) async fn open() -> Option<Self> {
        let world = World::start(bounds()).await?;
        world.wall().stop();
        let shop = Shop::open(&world).await;
        let admin = world.session(&shop.admin).await;
        Some(Self { world, shop, admin })
    }

    pub(super) async fn ask(&self, method: &str, rest: &str, body: Option<&Value>) -> Reply {
        let body = body.map(Value::to_string);
        self.world.call(method, &self.shop.path(rest), Some(&self.admin), body.as_deref()).await
    }

    /// A rule that is switched off.
    pub(super) async fn rule(&self, name: &str, trigger: Value, target: Value) -> RuleSummary {
        let body = json!({
            "name": name, "library": "tenant", "script_version_id": self.shop.plain_version.as_str(), "parameters": {},
            "trigger": trigger, "target": target, "cooldown_s": 3_600, "cutoff_runs": 5, "late_limit_s": 3_600,
            "job_life_s": 86_400, "enabled": false,
        });
        let reply = self.ask("POST", "rules", Some(&body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        read::<RuleInfo>(&reply).summary
    }

    /// A schedule whose slot was `minutes` ago.
    pub(super) fn daily(&self, minutes: u64) -> Value {
        json!({
            "kind": "schedule", "local_minute": (self.world.now_ms() / 60_000 - minutes) % 1_440, "time_zone": "UTC",
            "weekdays": ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"],
        })
    }

    pub(super) async fn prepare(&self, rule: &RuleSummary, days: u32) -> Reply {
        let body = json!({ "revision": rule.revision, "days": days });
        self.ask("POST", &format!("rules/{}/signing-requests", rule.id), Some(&body)).await
    }

    /// What the tool is shown for a code.
    pub(super) async fn opened(&self, code: &str) -> RuleSigningRequest {
        let body = json!({ "code": code }).to_string();
        let reply = self.world.call("POST", "/api/v1/signing/open", None, Some(&body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        match OpenedRequest::read(&reply.body, SIGNING_REQUEST_BYTES).expect("a request") {
            OpenedRequest::Rule(request) => *request,
            OpenedRequest::Run(_) => panic!("a run"),
            OpenedRequest::Protection(_) => panic!("a protection request"),
        }
    }

    pub(super) async fn submit(
        &self,
        view: &RuleSigningRequest,
        code: &str,
        signer: u8,
        signed_ms: u64,
    ) -> (u16, String) {
        let code = SigningCode::parse(code).expect("a code");
        let signed = view.sign(&key(KeyFamily::Operator, signer), &code, signed_ms).expect("signs");
        let body = serde_json::to_string(&signed).expect("JSON");
        let reply = self.world.call("POST", "/api/v1/signing/submit-rule", None, Some(&body)).await;
        (reply.status, if reply.status == 204 { String::new() } else { error_code(&reply) })
    }

    pub(super) async fn use_it(&self, rule: &Id, request: &Id) -> Reply {
        self.ask("POST", &format!("rules/{rule}/sign"), Some(&json!({ "request_id": request.as_str() }))).await
    }

    /// The whole way of a signature, by the technician's key.
    pub(super) async fn signed(&self, rule: &RuleSummary, days: u32) -> RuleSummary {
        let made: CreatedSigningRequest = read(&self.prepare(rule, days).await);
        let view = self.opened(&made.code).await;
        assert_eq!(self.submit(&view, &made.code, 2, self.world.now_ms()).await, (204, String::new()));
        let reply = self.use_it(&rule.id, &made.id).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        read::<RuleInfo>(&reply).summary
    }

    pub(super) async fn show(&self, rule: &Id) -> RuleSummary {
        read::<RuleInfo>(&self.ask("GET", &format!("rules/{rule}"), None).await).summary
    }

    pub(super) async fn require(&self) {
        let reply = self.ask("PUT", "signed-mode", Some(&json!({ "required": true }))).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
    }

    pub(super) async fn pass(&self) -> crate::rule_worker::RulePassReport {
        run_rule_pass(&self.world.state().0).await
    }

    /// What a PC of the shop says to an offer, now.
    fn judged(&self, which: usize, offer: &SignedOffer, ledger: &Ledger) -> Result<Over, Refusal> {
        let now_ms = self.world.now_ms();
        let file = KeyListFile::parse(&list_file(&self.shop.tenant, 1, 5, now_ms, &[(2, "Tech"), (3, "Bob")]));
        let KeyListFile { anchor, list, .. } = file.expect("the list");
        let list: KeyList = list;
        let judge = Judge {
            anchor: &anchor,
            keys: Some(&list),
            ledger,
            clocks: Clocks { signed_floor_ms: 0, server_ms: Some(now_ms), wall_ms: now_ms },
            device_id: &self.shop.devices[which],
            device_key: &key(KeyFamily::Device, u8::try_from(which + 1).expect("small")).public_key(),
            hostname: Some(&format!("RECEPTION-{}", which + 1)),
            on_probation: false,
        };
        let SignedOffer { offer, signature } = offer;
        let asked =
            Asked { offer, statement: Some(&signature.statement), salt: signature.salt.as_ref(), accepted: None };
        check_script(&asked, &judge).map(|authorized| authorized.allowed().over())
    }

    async fn offer_to(&self, which: usize) -> SignedOffer {
        let mut pc = Pc::connect(&self.world, &self.shop, which, &FEATURES).await;
        pc.expect_list(&self.shop).await;
        match pc.next().await.frame {
            ServerFrame::JobOffer(JobOffer::Signed(sent)) => *sent,
            other => panic!("no signed job: {other:?}"),
        }
    }
}

#[test]
fn mt_169_a_rule_is_prepared_signed_and_used_and_its_jobs_pass_a_pcs_check() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        bench.require().await;
        let rule = bench.rule("nightly", bench.daily(5), json!({ "level": "tenant" })).await;
        assert_eq!((rule.enabled, &rule.signature), (false, &None));
        let enable = bench.ask("POST", &format!("rules/{}/enable", rule.id), Some(&json!({ "revision": 1 }))).await;
        assert_eq!((enable.status, error_code(&enable).as_str()), (409, "rule_needs_signature"));

        // Preparing changes nothing, and is for whoever may change a rule.
        let before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();
        let tech = world.session(&shop.tech).await;
        let path = shop.path(&format!("rules/{}/signing-requests", rule.id));
        let refused = world.call("POST", &path, Some(&tech), Some(r#"{"revision":1,"days":180}"#)).await;
        assert_eq!(refused.status, 403);
        for days in [0, 6, 366] {
            assert_eq!(bench.prepare(&rule, days).await.status, 400, "{days}");
        }
        let stale = RuleSummary { revision: 9, ..rule.clone() };
        assert_eq!(error_code(&bench.prepare(&stale, 180).await), "rule_changed");
        let made: CreatedSigningRequest = read(&bench.prepare(&rule, 180).await);
        assert_eq!(made.devices, 0, "every PC of the tenant");
        assert_eq!(bench.show(&rule.id).await, rule);
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), before);

        // The tool sees what it signs. A run's route takes no signature for a rule.
        let view = bench.opened(&made.code).await;
        assert_eq!(
            (view.rule_id.clone(), view.rule_name.as_str(), view.pcs.as_ref()),
            (rule.id.clone(), "nightly", None)
        );
        assert_eq!(view.signature_ends_ms, world.now_ms() + 180 * DAY_MS);
        let SignedTrigger::Schedule(times) = &view.trigger else { panic!("a schedule") };
        assert_eq!((times.weekdays, times.start_within_s, times.offsets.len()), (127, 90_000, 1));
        assert_eq!(shop.state(world, &bench.admin, &made.id).await, Some(SigningRequestState::Opened));
        assert_eq!(error_code(&bench.use_it(&rule.id, &made.id).await), "signing_not_signed");
        let mut changed = view.clone();
        changed.timeout_s += 1;
        let now = world.now_ms();
        assert_eq!(bench.submit(&changed, &made.code, 2, now).await, (400, "signing_mismatch".to_owned()));
        assert_eq!(bench.submit(&view, &made.code, 9, now).await, (400, "signing_key_unknown".to_owned()));
        assert_eq!(bench.submit(&view, &made.code, 2, now + 11 * 60_000).await, (400, "signing_clock".to_owned()));
        assert_eq!(bench.submit(&view, &made.code, 2, now).await, (204, String::new()));
        assert_eq!(bench.submit(&view, &made.code, 2, now).await, (204, String::new()), "the same ones again");
        assert_eq!(bench.submit(&view, &made.code, 3, now).await.0, 404, "others are not taken");

        // Using it is one change: the rule is on. A second time answers with the same rule.
        let elsewhere = bench.use_it(&new_id_of(8), &made.id).await;
        assert_eq!(elsewhere.status, 404);
        for _ in 0..2 {
            let reply = bench.use_it(&rule.id, &made.id).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            let on = read::<RuleInfo>(&reply).summary;
            let signature = on.signature.expect("a signature");
            assert_eq!((on.enabled, on.revision), (true, 2));
            assert_eq!((signature.signed_ms, signature.ends_ms), (now, now + 180 * DAY_MS));
            assert_eq!((signature.signer.as_deref(), signature.every_device), (Some("Tech"), true));
            assert_eq!(signature.left_out, Some(0));
        }
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert_eq!(actions(&entries[before..]), ["rule.sign"]);
        let entry = &entries[before];
        assert_eq!(detail_of(entry, "signed_by"), Some(key(KeyFamily::Operator, 2).public_key().key_id().as_str()));
        assert!(!format!("{:?}", entry.entry.detail).contains("signature_sha"));

        // Its next run reaches both PCs with the statement, and each PC takes it once.
        world.database.make_schedule_due(&rule.id).await;
        let report = bench.pass().await;
        assert_eq!((report.jobs, report.stopped_rules, report.errors), (2, 0, 0), "{report:?}");
        for which in 0..2 {
            let sent = bench.offer_to(which).await;
            assert_eq!(sent.signature.salt, None);
            let mut ledger = Ledger::default();
            let over = bench.judged(which, &sent, &ledger).expect("a PC runs it");
            let Over::Run(RuleRun { rule_id, ran: Ran::Slot(slot_ms), .. }) = &over else { panic!("a slot") };
            assert_eq!((rule_id, slot_ms % 60_000), (&rule.id, 0));
            ledger.over(&over);
            assert_eq!(bench.judged(which, &sent, &ledger), Err(Refusal::AlreadyUsed));
        }
        bench.world.stop().await;
    });
}

fn new_id_of(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

#[test]
fn mt_169_mt_171_a_rule_for_some_pcs_names_them_and_says_whom_it_leaves_out() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let shop = &bench.shop;
        let only = json!({ "level": "device", "device_id": shop.devices[0].as_str() });
        let remedy = json!({ "kind": "alert", "alert_kind": "disk_space" });
        let rule = bench.rule("one PC", remedy.clone(), only).await;
        let made: CreatedSigningRequest = read(&bench.prepare(&rule, 30).await);
        let view = bench.opened(&made.code).await;
        let pcs = view.pcs.clone().expect("a list");
        assert_eq!((made.devices, pcs.len(), &pcs[0].target.device_id), (1, 1, &shop.devices[0]));
        assert_eq!(view.aimed_at, format!("the PC {}", pcs[0].target.hostname));
        let limits = SignedTrigger::Alert { alert_kind: "disk_space".to_owned(), gap_s: 3_600, runs_per_day: 5 };
        assert_eq!(view.trigger, limits);

        // A ring has both PCs. One of them leaves it and nobody else comes: nothing is left out.
        let ring = bench.rule("a ring", remedy, json!({ "level": "ring", "ring": "standard" })).await;
        let signed = bench.signed(&ring, 30).await;
        let signature = signed.signature.expect("a signature");
        assert_eq!((signature.every_device, signature.left_out), (false, Some(0)));
        let list: Page<RuleSummary> = read(&bench.ask("GET", "rules", None).await);
        let listed = list.items.iter().find(|rule| rule.id == ring.id).expect("the rule");
        assert_eq!(listed.signature.as_ref().and_then(|signature| signature.left_out), None, "a list does not count");
        bench.world.database.set_device_name(&shop.devices[1], "NEW-NAME").await;
        let signature = bench.show(&ring.id).await.signature.expect("a signature");
        assert_eq!(signature.left_out, Some(1), "a PC under another name refuses the signature");

        // An empty target cannot be signed for.
        let nobody = bench.rule("nobody", bench.daily(10), json!({ "level": "ring", "ring": "critical" })).await;
        let refused = bench.prepare(&nobody, 30).await;
        assert_eq!((refused.status, error_code(&refused).as_str()), (409, "rule_signing_targets"));
        bench.world.stop().await;
    });
}

#[test]
fn mt_170_a_changed_rule_and_a_signer_who_left_stop_and_raise_an_alert() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        bench.require().await;
        let everybody = json!({ "level": "tenant" });
        let first = bench.signed(&bench.rule("first", bench.daily(10), everybody.clone()).await, 180).await;
        let second = bench.signed(&bench.rule("second", bench.daily(10), everybody.clone()).await, 180).await;

        // A change through the console takes the signature away; one that nobody made through it is found at the run.
        let input = json!({
            "name": "first", "library": "tenant", "script_version_id": shop.plain_version.as_str(), "parameters": {},
            "trigger": bench.daily(9), "target": everybody, "cooldown_s": 3_600, "cutoff_runs": 5,
            "late_limit_s": 3_600, "job_life_s": 86_400, "enabled": true,
        });
        let body = json!({ "revision": first.revision, "rule": input });
        let refused = bench.ask("PUT", &format!("rules/{}", first.id), Some(&body)).await;
        assert_eq!((refused.status, error_code(&refused).as_str()), (409, "rule_needs_signature"));
        world.database.change_signed_rule(&first.id, "job_life_s = job_life_s + 1").await;
        world.database.make_schedule_due(&first.id).await;
        let report = bench.pass().await;
        assert_eq!((report.jobs, report.stopped_rules), (0, 1), "{report:?}");
        let stopped = bench.show(&first.id).await;
        assert_eq!(stopped.stop.map(|stop| stop.reason), Some(RuleStopCause::SignatureRefused));

        // A new list without the signer: the sweep stops what they signed, before it is due.
        let file = list_file(&shop.tenant, 1, 6, world.now_ms(), &[(3, "Bob")]);
        assert_eq!(shop.store(world, &bench.admin, &file, false).await.status, 200);
        let report = bench.pass().await;
        assert_eq!((report.signatures, report.jobs, report.stopped_rules), (1, 0, 1), "{report:?}");
        let stopped = bench.show(&second.id).await;
        assert_eq!(stopped.stop.map(|stop| stop.reason), Some(RuleStopCause::SignatureRefused));
        assert_eq!(stopped.signature.and_then(|signature| signature.signer), None);
        // Neither can be switched on by what is left of its signature.
        for rule in [&first.id, &second.id] {
            let body = json!({ "revision": bench.show(rule).await.revision });
            let refused = bench.ask("POST", &format!("rules/{rule}/enable"), Some(&body)).await;
            assert_eq!((refused.status, error_code(&refused).as_str()), (409, "rule_needs_signature"));
        }
        let alerts = world.call("GET", &shop.path("alerts"), Some(&bench.admin), None).await.text();
        assert_eq!(alerts.matches("\"rule_stopped\"").count(), 2, "{alerts}");

        // Signing again starts it, and resolves the alert.
        let made: CreatedSigningRequest = read(&bench.prepare(&bench.show(&second.id).await, 180).await);
        let view = bench.opened(&made.code).await;
        assert_eq!(bench.submit(&view, &made.code, 3, world.now_ms() + 1).await.0, 204);
        let on = read::<RuleInfo>(&bench.use_it(&second.id, &made.id).await).summary;
        assert_eq!((on.enabled, on.stop.is_none()), (true, true));
        bench.world.stop().await;
    });
}

/// What was prepared and signed is judged again when it is used, by the list, the PCs and the operator of that moment.
#[test]
fn mt_169_a_signature_is_used_only_while_everything_it_rests_on_still_holds() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let ring = json!({ "level": "ring", "ring": "standard" });
        let rule = bench.rule("a ring", json!({ "kind": "alert", "alert_kind": "disk_space" }), ring).await;
        let signed = async || {
            let made: CreatedSigningRequest = read(&bench.prepare(&rule, 30).await);
            let view = bench.opened(&made.code).await;
            assert_eq!(bench.submit(&view, &made.code, 2, world.now_ms()).await.0, 204);
            made.id
        };
        let used = async |request: &Id| {
            let reply = bench.use_it(&rule.id, request).await;
            (reply.status, if reply.status == 200 { String::new() } else { error_code(&reply) })
        };
        // A query says nothing on either route.
        for path in ["signing-requests?x=1", "sign?x=1"] {
            let body = json!({ "revision": rule.revision, "days": 30 });
            assert_eq!(
                bench.ask("POST", &format!("rules/{}/{path}", rule.id), Some(&body)).await.status,
                400,
                "{path}"
            );
        }

        // The PC has another name by now, or another key.
        let request = signed().await;
        world.database.set_device_name(&shop.devices[1], "NEW-NAME").await;
        assert_eq!(used(&request).await, (409, "signing_stale".to_owned()));
        world.database.set_device_name(&shop.devices[1], "RECEPTION-2").await;
        let own = key(KeyFamily::Device, 2).public_key().to_bytes();
        world.database.set_device_key(&shop.devices[1], &key(KeyFamily::Device, 9).public_key().to_bytes()).await;
        assert_eq!(used(&request).await, (409, "signing_stale".to_owned()));
        world.database.set_device_key(&shop.devices[1], &own).await;

        // The signer is off the list by now: using the already-signed rule is `409 signing_stale` (`MT-169`,
        // item 3), while submitting with the removed key remains `400 signing_key_unknown` (`MT-164`, item 4).
        let without = list_file(&shop.tenant, 1, 6, world.now_ms(), &[(3, "Bob")]);
        assert_eq!(shop.store(world, &bench.admin, &without, false).await.status, 200);
        assert_eq!(used(&request).await, (409, "signing_stale".to_owned()));
        assert!(!bench.show(&rule.id).await.enabled);
        let fresh: CreatedSigningRequest = read(&bench.prepare(&rule, 30).await);
        let fresh_view = bench.opened(&fresh.code).await;
        assert_eq!(
            bench.submit(&fresh_view, &fresh.code, 2, world.now_ms()).await,
            (400, "signing_key_unknown".to_owned())
        );
        let again = list_file(&shop.tenant, 1, 7, world.now_ms(), &[(2, "Tech"), (3, "Bob")]);
        assert_eq!(shop.store(world, &bench.admin, &again, false).await.status, 200);

        // Somebody else changed the rule by now.
        world.database.change_signed_rule(&rule.id, "revision = revision + 1").await;
        assert_eq!(used(&request).await, (409, "rule_changed".to_owned()));
        world.database.change_signed_rule(&rule.id, "revision = revision - 1").await;
        assert_eq!(used(&request).await, (200, String::new()));
        // Used once, it answers for its own rule and for no other.
        assert_eq!(used(&request).await, (200, String::new()));
        let other = bench.rule("another", bench.daily(5), json!({ "level": "tenant" })).await;
        assert_eq!(bench.use_it(&other.id, &request).await.status, 404);
        bench.world.stop().await;
    });
}

#[test]
fn mt_169_who_may_not_change_a_rule_neither_opens_nor_signs_one_and_limits_are_judged() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let everybody = json!({ "level": "tenant" });
        // An onboarding script for one site is still signed for every PC: which PC joins where is the server's word.
        let sites: Value = read(&bench.ask("GET", "sites", None).await);
        let site = sites["items"][0]["id"].clone();
        let onboarding = bench
            .rule("onboarding", json!({ "kind": "enrollment" }), json!({ "level": "site", "site_id": site }))
            .await;
        let made: CreatedSigningRequest = read(&bench.prepare(&onboarding, 30).await);
        assert_eq!((made.devices, bench.opened(&made.code).await.pcs), (0, None));

        // An alert's job has to be able to wait for its PC.
        let remedy = json!({ "kind": "alert", "alert_kind": "disk_space" });
        let short = bench.rule("short", remedy, everybody.clone()).await;
        world.database.change_signed_rule(&short.id, "job_life_s = 599").await;
        assert_eq!(error_code(&bench.prepare(&short, 30).await), "rule_limits");
        world.database.change_signed_rule(&short.id, "job_life_s = 600").await;
        assert_eq!(bench.prepare(&short, 30).await.status, 201);

        // The operator is no administrator any more: their codes open nothing, though a technician may sign runs.
        let boss = world.operator("boss", false).await;
        world.give(&shop.tenant, &shop.admin, &boss, ownrmm_db::Role::TenantAdmin).await;
        let session = world.session(&boss).await;
        let rule = bench.rule("nightly", bench.daily(5), everybody).await;
        let body = json!({ "revision": rule.revision, "days": 30 }).to_string();
        let path = shop.path(&format!("rules/{}/signing-requests", rule.id));
        let made: CreatedSigningRequest = read(&world.call("POST", &path, Some(&session), Some(&body)).await);
        let view = bench.opened(&made.code).await;
        world.give(&shop.tenant, &shop.admin, &boss, ownrmm_db::Role::Technician).await;
        let open = json!({ "code": made.code }).to_string();
        assert_eq!(world.call("POST", "/api/v1/signing/open", None, Some(&open)).await.status, 404);
        assert_eq!(bench.submit(&view, &made.code, 2, world.now_ms()).await.0, 404);

        // A list that has ended signs nothing.
        let now_ms = world.now_ms();
        let ends = list_file(&shop.tenant, 1, 6, now_ms - 90 * DAY_MS + 1, &[(2, "Tech")]);
        assert_eq!(shop.store(world, &bench.admin, &ends, false).await.status, 200);
        assert_eq!(bench.prepare(&rule, 30).await.status, 201);
        world.wall().advance_ms(1);
        assert_eq!(error_code(&bench.prepare(&rule, 30).await), "signing_no_key_list");
        bench.world.stop().await;
    });
}

/// MT-170, item 2: the last look before the jobs are made, at what no route of the server can bring about.
#[test]
fn mt_170_a_run_that_is_not_what_was_signed_makes_no_job() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let database = &bench.world.database;
        let everybody = json!({ "level": "tenant" });
        let other = bench.signed(&bench.rule("other", bench.daily(5), everybody.clone()).await, 30).await;
        for (name, minutes) in [("statement", 5), ("script", 5), ("slot", 5 + 1_440 - 330)] {
            let rule = bench.signed(&bench.rule(name, bench.daily(minutes), everybody.clone()).await, 30).await;
            match name {
                // That of another rule, which is the same in all but its identifier.
                "statement" => database.swap_rule_statement(&rule.id, &other.id).await,
                "script" => database.append_to_script(&bench.shop.plain_version, " # more").await,
                // The zone has other rules by now: the same local time is another moment, five minutes ago.
                _ => database.change_signed_rule(&rule.id, "time_zone = 'Asia/Kolkata'").await,
            }
            database.make_schedule_due(&rule.id).await;
            let report = bench.pass().await;
            assert_eq!((report.jobs, report.stopped_rules, report.errors), (0, 1, 0), "{name}: {report:?}");
            let stop = bench.show(&rule.id).await.stop.map(|stop| stop.reason);
            assert_eq!(stop, Some(RuleStopCause::SignatureRefused), "{name}");
        }
        bench.world.stop().await;
    });
}
