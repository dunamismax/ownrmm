//! Rules at work, through the real server (`P2.7b`): TM-15, TM-23, TM-50, TM-53; PR-35, PR-70, PR-139, PR-144,
//! PR-145; MT-89, MT-95, MT-97, MT-146 to MT-154; AL-45.
//!
//! A rule is made through `ownrmm_db`, as its author and at a time of the test's choice; the routes have their
//! own tests in `rule_routes`. Everything that
//! takes authority away goes through the routes that exist, and devices speak over real sockets.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_db::cross_tenant::{self, Claimed};
use ownrmm_db::{
    Hold, PolicyTarget, Role, RuleDefinition, RuleRecord, RuleSchedule, RuleScript, RuleStopReason, RuleTrigger,
    SaveRuleOutcome, TenantScope,
};
use ownrmm_proto::alert::AlertKind;
use ownrmm_proto::api::{AlertListResponse, AlertSummary, CreatedEnrollmentToken, CreatedScript, SiteInfo};
use ownrmm_proto::audit::{AuditActor, StoredEntry};
use ownrmm_proto::channel::{AgentFrame, Disk, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};
use ownrmm_proto::job::{JobOffer, START_GRANT_FEATURE};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json;

use super::channel::{TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::enroll::{enroll_body, post_enroll};
use super::pending_reboot_alerts::send_heartbeat_and_wait;
use super::world::{Account, World, detail_of};
use super::*;
use crate::delivery::run_fanout_pass;
use crate::entropy::new_id;
use crate::rule_worker::{PairOutcome, RulePassReport, handle_occurrence, handle_schedule, run_rule_pass};
use crate::serve::start_candidate;
use crate::session::Token;

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const DAY_MS: u64 = 24 * HOUR_MS;

/// The server's own worker does not run within the test, which runs its passes by hand.
pub(super) fn by_hand() -> Bounds {
    Bounds {
        rule_sweep_interval: Duration::from_secs(3_600),
        operator_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        agent_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_upgrades: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        ..roomy_bounds()
    }
}

/// A tenant with a super admin, and an operator who is the author of its rules.
pub(super) struct Bench {
    pub(super) world: World,
    pub(super) admin: Account,
    pub(super) admin_s: String,
    pub(super) tenant: Id,
    pub(super) author: Account,
    pub(super) author_s: String,
}

/// Room for a small script with its signature (`PR-203`, item 5), and not for one with the values of [`too_much`].
pub(super) const SMALL_FRAME: usize = ownrmm_proto::intent::SIGNED_OFFER_BYTES + 2_048;

/// Values that take six bytes for each character on their way, and fit the audit log.
pub(super) fn too_much() -> [(String, String); 3] {
    let odd = "\u{1}".repeat(4_096);
    [("NOTE".to_owned(), odd.clone()), ("MORE".to_owned(), odd), ("REST".to_owned(), "x".repeat(2_500))]
}

impl Bench {
    pub(super) async fn new(bounds: Bounds) -> Option<Self> {
        let world = World::start(bounds).await?;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Acme").await;
        let (author, author_s) = author(&world, &admin, &tenant, "author").await;
        Some(Self { world, admin, admin_s, tenant, author, author_s })
    }

    pub(super) async fn step_up(&self) {
        let body = json!({ "totp": self.world.next_code(&self.admin) }).to_string();
        let reply = self.world.call("POST", "/api/v1/session/step-up", Some(&self.admin_s), Some(&body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
    }

    /// Calls a route as the super admin, who has just confirmed it is them.
    pub(super) async fn admin(&self, method: &str, path: &str, body: &serde_json::Value, status: u16) -> Reply {
        self.step_up().await;
        let reply = self.world.call(method, path, Some(&self.admin_s), Some(&body.to_string())).await;
        assert_eq!(reply.status, status, "{method} {path}: {}", reply.text());
        reply
    }

    /// A script of the tenant's library whose first version is approved for technicians.
    pub(super) async fn script(&self, tenant: &Id, name: &str, body: &str) -> CreatedScript {
        let parameters = ["MORE", "NOTE", "REST"]
            .map(|name| json!({ "name": name, "type": "string", "required": false, "secret": false }));
        let request = json!({
            "name": name, "description": "", "interpreter": "powershell", "body": body,
            "parameters": parameters,
            "os_families": ["windows"], "timeout_s": 60, "output_cap_bytes": 4_096,
        });
        let reply = self.admin("POST", &format!("/api/v1/tenants/{tenant}/scripts"), &request, 201).await;
        let made: CreatedScript = serde_json::from_slice(&reply.body).expect("a script");
        self.approve(tenant, &made, true).await;
        made
    }

    pub(super) async fn approve(&self, tenant: &Id, script: &CreatedScript, approved: bool) {
        let path =
            format!("/api/v1/tenants/{tenant}/scripts/{}/versions/{}/approval", script.script.id, script.version.id);
        let reply = self
            .world
            .call("PUT", &path, Some(&self.admin_s), Some(&json!({ "approved_for_technicians": approved }).to_string()))
            .await;
        assert!((200..300).contains(&reply.status), "{path}: {} {}", reply.status, reply.text());
    }

    /// Makes an enabled rule of `tenant` as `by`, in the transaction its route uses.
    async fn rule(&self, tenant: &Id, by: (&Account, &str), definition: &RuleDefinition, now_ms: u64) -> RuleRecord {
        let token = Token::parse(by.1.split_once('=').expect("a cookie").1).expect("a token");
        let db = &self.world.db;
        let session =
            ownrmm_db::platform::session_by_token(db, &token.sha256()).await.expect("the lookup").expect("a session");
        let scope = TenantScope::for_operator(db, &by.0.id, tenant).await.expect("the lookup").expect("a scope");
        let mut tx = scope.begin(db).await.expect("a transaction");
        tx.lock_actor(&by.0.id, &session.id).await.expect("the author's rows").expect("an author");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("the tenant's row"), Some(false));
        let id = new_id().expect("an identifier");
        let outcome = tx.create_rule(&id, definition, true, &by.0.id, now_ms).await.expect("a rule is judged");
        tx.commit().await.expect("commit");
        match outcome {
            SaveRuleOutcome::Saved(rule, _) => *rule,
            other => panic!("the rule was not saved: {other:?}"),
        }
    }

    async fn stored(&self, tenant: &Id, rule: &Id) -> RuleRecord {
        let mut tx = scope(tenant).begin_read(&self.world.db).await.expect("a transaction");
        tx.rule(rule).await.expect("read").expect("the rule")
    }

    /// The tenant's audit entries of one action about one rule: its own, or its jobs'.
    async fn audited(&self, tenant: &Id, action: &str, rule: &Id) -> Vec<StoredEntry> {
        let entries = self.world.tenant_audit(tenant, &self.admin).await;
        entries
            .into_iter()
            .filter(|stored| stored.entry.action == action && stored.entry.actor == AuditActor::Rule(rule.clone()))
            .collect()
    }

    async fn stopped_alerts(&self, tenant: &Id) -> Vec<AlertSummary> {
        let path = format!("/api/v1/tenants/{tenant}/alerts");
        let reply = self.world.call("GET", &path, Some(&self.admin_s), None).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let list: AlertListResponse = serde_json::from_slice(&reply.body).expect("alerts");
        list.alerts.into_iter().filter(|alert| alert.kind == AlertKind::RuleStopped.as_str()).collect()
    }

    pub(super) async fn jobs(&self, tenant: &Id) -> usize {
        let path = format!("/api/v1/tenants/{tenant}/jobs");
        let reply = self.world.call("GET", &path, Some(&self.admin_s), None).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let page: serde_json::Value = serde_json::from_slice(&reply.body).expect("jobs");
        page["items"].as_array().expect("a list").len()
    }

    pub(super) async fn pass(&self) -> RulePassReport {
        run_rule_pass(&self.world.state().0).await
    }

    /// Claims the one due schedule, records its occurrence and claims that.
    async fn claim_occurrence(&self) -> Claimed {
        let shared = &self.world.state().0;
        let schedules = cross_tenant::due_schedules(&self.world.db, 500).await.expect("a sweep");
        assert_eq!(schedules.len(), 1, "{schedules:?}");
        assert_eq!(handle_schedule(shared, &schedules[0]).await, PairOutcome::Done(0));
        let mut waiting = cross_tenant::due_rule_occurrences(&self.world.db, 500).await.expect("a sweep");
        assert_eq!(waiting.len(), 1, "{waiting:?}");
        waiting.remove(0)
    }
}

pub(super) async fn author(world: &World, admin: &Account, tenant: &Id, name: &str) -> (Account, String) {
    let account = world.operator(name, false).await;
    world.give(tenant, admin, &account, Role::TenantAdmin).await;
    let session = world.session(&account).await;
    (account, session)
}

fn scope(tenant: &Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("a scope")
}

fn definition(name: &str, script: &CreatedScript, trigger: RuleTrigger) -> RuleDefinition {
    RuleDefinition {
        name: name.to_owned(),
        script: RuleScript::Tenant(script.version.id.clone()),
        parameters: BTreeMap::new(),
        trigger,
        target: PolicyTarget::Tenant,
        cooldown_s: 300,
        cutoff_runs: 5,
        late_limit_s: 3_600,
        job_life_s: 3_600,
    }
}

/// A daily schedule in UTC with a slot forty minutes before `now_ms`. A rule saved an hour earlier is due now,
/// also by the database's clock, which is behind the server's: a test moves that one on for each TOTP code.
fn due_at(now_ms: u64) -> RuleTrigger {
    let slot = now_ms - 40 * MINUTE_MS;
    let local_minute = u16::try_from((slot % DAY_MS) / MINUTE_MS).expect("a minute of the day");
    RuleTrigger::Schedule(RuleSchedule { weekdays: 127, local_minute, time_zone: "UTC".to_owned() })
}

async fn connect(world: &World, device: &Id, key: &SigningKey, journal: u8) -> TestWsClient {
    let mut ws = TestWsClient::connect(world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device, key, world.now_ms()).await;
    let mut hello = sample_hello(&[START_GRANT_FEATURE]);
    hello.journal_id = Id::from_bytes([journal; 16]);
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    ws
}

/// The next offer's job, with the body of its script.
async fn offered(ws: &mut TestWsClient) -> (Id, String) {
    loop {
        match ws.recv_server_frame().await.frame {
            ServerFrame::JobOffer(JobOffer::Full(offer)) => return (offer.job_id.clone(), offer.script.body.clone()),
            ServerFrame::PolicySet(_) => {}
            other => panic!("expected an offer, got {other:?}"),
        }
    }
}

/// Everything the server had sent before it answers a heartbeat: none of it an offer.
async fn nothing_offered(world: &World, ws: &mut TestWsClient, seq: u64) {
    ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
    loop {
        match ws.recv_server_frame().await.frame {
            ServerFrame::HeartbeatAck(_) => return,
            ServerFrame::PolicySet(_) => {}
            other => panic!("expected the acknowledgement, got {other:?}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Withdrawal {
    ScriptArchived,
    AuthorDemoted,
    AuthorDisabled,
    ApprovalWithdrawn,
}

impl Withdrawal {
    const ALL: [Self; 4] = [Self::ScriptArchived, Self::AuthorDemoted, Self::AuthorDisabled, Self::ApprovalWithdrawn];

    fn reason(self) -> RuleStopReason {
        match self {
            Self::ScriptArchived => RuleStopReason::ScriptArchived,
            Self::AuthorDemoted => RuleStopReason::AuthorNotPermitted,
            Self::AuthorDisabled => RuleStopReason::AuthorDisabled,
            Self::ApprovalWithdrawn => RuleStopReason::VersionNotApproved,
        }
    }

    /// Takes the authority away through the route an operator would use.
    async fn happen(self, bench: &Bench, script: &CreatedScript, author: &Account) {
        let tenant = &bench.tenant;
        match self {
            Self::ScriptArchived => {
                let path = format!("/api/v1/tenants/{tenant}/scripts/{}/archive", script.script.id);
                let reply = bench.world.call("POST", &path, Some(&bench.admin_s), Some("{}")).await;
                assert!((200..300).contains(&reply.status), "{} {}", reply.status, reply.text());
            }
            Self::AuthorDemoted => {
                let body = json!({ "email": author.email, "role": "auditor" });
                bench.admin("PUT", &format!("/api/v1/tenants/{tenant}/roles"), &body, 204).await;
            }
            Self::AuthorDisabled => {
                let body = json!({
                    "email": author.email, "display_name": "Author", "is_super_admin": false, "disabled": true,
                });
                bench.step_up().await;
                let path = format!("/api/v1/operators/{}", author.id);
                let reply = bench.world.call("PUT", &path, Some(&bench.admin_s), Some(&body.to_string())).await;
                assert!((200..300).contains(&reply.status), "{} {}", reply.status, reply.text());
            }
            Self::ApprovalWithdrawn => bench.approve(tenant, script, false).await,
        }
    }
}

/// Each way to take authority away stops the pending run, once before the sweep claims it and once between
/// the claim and the dispatch: no job, a stopped rule, `MT-89`'s alert, and an entry that names who answers.
#[test]
fn mt_89_mt_148_al_45_each_withdrawal_stops_a_pending_run_also_after_the_claim() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let (_device, _key) = enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x21).await;
        let mut alerts = 0;
        for (n, withdrawal) in Withdrawal::ALL.into_iter().enumerate() {
            for after_the_claim in [false, true] {
                let what = format!("{withdrawal:?}, after the claim: {after_the_claim}");
                let name = format!("author-{n}-{after_the_claim}");
                let (author, author_s) = author(world, &bench.admin, &bench.tenant, &name).await;
                let script = bench.script(&bench.tenant, &name, "Get-Date").await;
                let now = world.now_ms();
                let made = definition(&name, &script, due_at(now));
                let rule = bench.rule(&bench.tenant, (&author, &author_s), &made, now - HOUR_MS).await;

                if after_the_claim {
                    let claimed = bench.claim_occurrence().await;
                    withdrawal.happen(&bench, &script, &author).await;
                    let outcome = handle_occurrence(&world.state().0, &claimed).await;
                    assert_eq!(outcome, PairOutcome::Stopped(withdrawal.reason()), "{what}");
                } else {
                    withdrawal.happen(&bench, &script, &author).await;
                    let report = bench.pass().await;
                    let expected =
                        RulePassReport { schedules: 1, occurrences: 1, stopped_rules: 1, ..RulePassReport::default() };
                    assert_eq!(report, expected, "{what}");
                }

                assert_eq!(bench.jobs(&bench.tenant).await, 0, "{what}");
                let stored = bench.stored(&bench.tenant, &rule.id).await;
                assert!(!stored.enabled, "{what}");
                assert_eq!(stored.stopped.map(|(reason, _)| reason), Some(withdrawal.reason()), "{what}");

                alerts += 1;
                let open = bench.stopped_alerts(&bench.tenant).await;
                assert_eq!(open.len(), alerts, "{what}");
                assert!(open.iter().all(|alert| alert.device_id.is_none() && alert.site_id.is_none()), "{what}");

                let entries = bench.audited(&bench.tenant, "rule.stop", &rule.id).await;
                let [entry] = entries.as_slice() else { panic!("{what}: {entries:?}") };
                assert_eq!(detail_of(entry, "reason"), Some(withdrawal.reason().as_str()), "{what}");
                assert_eq!(detail_of(entry, "author_operator_id"), Some(author.id.as_str()), "{what}");
                assert_eq!(detail_of(entry, "trigger"), Some("schedule"), "{what}");

                // It stays stopped: nothing of it is due, and nothing waits.
                assert_eq!(bench.pass().await, RulePassReport::default(), "{what}");
            }
        }
        bench.world.stop().await;
    });
}

/// Archiving the tenant cancels what waits, also when a worker holds the claim already (`MT-97`), and a pair
/// that names another tenant's occurrence or rule reaches nothing.
#[test]
fn mt_97_mt_31_an_archived_tenant_and_a_foreign_pair_get_no_job() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let shared = &world.state().0;
        enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x22).await;
        let other = world.tenant(&bench.admin_s, "Beta").await;
        enroll_device(world, &bench.admin_s, &other, "Elsewhere", 0x23).await;
        let script = bench.script(&bench.tenant, "daily", "Get-Date").await;
        let now = world.now_ms();
        let made = definition("daily", &script, due_at(now));
        let rule = bench.rule(&bench.tenant, (&bench.author, &bench.author_s), &made, now - HOUR_MS).await;

        // The other tenant's scope sees neither the rule nor its occurrence.
        let foreign = Claimed { tenant: other.clone(), id: rule.id.clone() };
        assert_eq!(handle_schedule(shared, &foreign).await, PairOutcome::Done(0));
        let claimed = bench.claim_occurrence().await;
        let foreign = Claimed { tenant: other.clone(), id: claimed.id.clone() };
        assert_eq!(handle_occurrence(shared, &foreign).await, PairOutcome::Done(0));
        assert_eq!((bench.jobs(&bench.tenant).await, bench.jobs(&other).await), (0, 0));
        assert!(bench.stored(&bench.tenant, &rule.id).await.enabled, "a foreign pair stops nothing");

        bench.admin("POST", &format!("/api/v1/tenants/{}/archive", bench.tenant), &json!({}), 200).await;
        assert_eq!(handle_occurrence(shared, &claimed).await, PairOutcome::Done(0));
        assert_eq!(bench.pass().await, RulePassReport::default());
        let entries = world.tenant_audit(&bench.tenant, &bench.admin).await;
        let archive = entries.iter().find(|stored| stored.entry.action == "tenant.archive").expect("an archive");
        assert_eq!(archive.entry.detail.get("rule_occurrences_cancelled"), Some(&ownrmm_proto::json::Value::Int(1)));
        assert!(entries.iter().all(|stored| stored.entry.action != "job.create"));
        bench.world.stop().await;
    });
}

/// `PR-35` answers a repeated enrollment with the same device: the onboarding script is offered once, over the
/// device's own socket, and only by the rules of its own tenant.
#[test]
fn mt_152_pr_35_onboarding_runs_once_for_a_device_whose_enrollment_is_repeated() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let other = world.tenant(&bench.admin_s, "Beta").await;
        let (elsewhere, elsewhere_s) = author(world, &bench.admin, &other, "elsewhere").await;
        let script = bench.script(&bench.tenant, "onboard", "Write-Output welcome").await;
        let foreign = bench.script(&other, "onboard", "Write-Output foreign").await;
        let now = world.now_ms();
        let onboard = definition("onboard", &script, RuleTrigger::Enrollment);
        let rule = bench.rule(&bench.tenant, (&bench.author, &bench.author_s), &onboard, now).await;
        let onboard = definition("onboard", &foreign, RuleTrigger::Enrollment);
        let foreign_rule = bench.rule(&other, (&elsewhere, &elsewhere_s), &onboard, now).await;

        let sites = format!("/api/v1/tenants/{}/sites", bench.tenant);
        let reply = world.call("POST", &sites, Some(&bench.admin_s), Some(r#"{"name":"Main"}"#)).await;
        let site: SiteInfo = serde_json::from_slice(&reply.body).expect("a site");
        let tokens = format!("/api/v1/tenants/{}/enrollment-tokens", bench.tenant);
        let body = json!({ "site_id": site.id.as_str(), "lifetime_s": 3_600, "max_uses": 2 }).to_string();
        let reply = world.call("POST", &tokens, Some(&bench.admin_s), Some(&body)).await;
        let created: CreatedEnrollmentToken = serde_json::from_slice(&reply.body).expect("a token");
        let token = EnrollmentToken::parse(&created.token).expect("a token");
        let key = SigningKey::from_seed(KeyFamily::Device, &[0x31; 32]);

        let enroll = async || {
            let body = enroll_body(&key, &token, AGENT_ORIGIN, "onboard-01", world.now_ms());
            let reply = post_enroll(world, CLIENT, body).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            EnrollResponse::decode(&reply.body).expect("an answer").device_id
        };
        let device = enroll().await;
        assert_eq!(enroll().await, device, "PR-35: the same device");
        let report = bench.pass().await;
        assert_eq!(report, RulePassReport { occurrences: 1, jobs: 1, ..RulePassReport::default() });
        // The answer is repeated again after the run.
        assert_eq!(enroll().await, device);
        assert_eq!(bench.pass().await, RulePassReport::default());

        let mut ws = connect(world, &device, &key, 0x31).await;
        let (job, script_body) = offered(&mut ws).await;
        assert_eq!(script_body, "Write-Output welcome");
        nothing_offered(world, &mut ws, 2).await;

        let entries = bench.audited(&bench.tenant, "job.create", &rule.id).await;
        let [entry] = entries.as_slice() else { panic!("{entries:?}") };
        assert_eq!(entry.entry.target.as_ref().and_then(|(_, id)| id.clone()), Some(job));
        for (name, value) in [
            ("author_operator_id", bench.author.id.as_str()),
            ("rule_id", rule.id.as_str()),
            ("trigger", "enrollment"),
            ("device_id", device.as_str()),
            ("script_version_id", script.version.id.as_str()),
        ] {
            assert_eq!(detail_of(entry, name), Some(value), "{name}");
        }
        assert_eq!(bench.audited(&other, "job.create", &foreign_rule.id).await.len(), 0);
        assert_eq!(bench.jobs(&other).await, 0);
        drop(ws);
        bench.world.stop().await;
    });
}

/// A device that reports a full disk over its socket opens an alert, which sets off the rule for that kind.
#[test]
fn mt_152_an_alert_that_a_device_opens_sets_off_its_rule() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        world.wall().stop();
        let script = bench.script(&bench.tenant, "clean", "Write-Output clean").await;
        let start = world.now_ms();
        let clean = definition("clean", &script, RuleTrigger::Alert(AlertKind::DiskSpace));
        let rule = bench.rule(&bench.tenant, (&bench.author, &bench.author_s), &clean, start).await;
        let (device, key) = enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x24).await;
        let full = || vec![Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 3_000 }];
        for minutes in 1..=3 {
            send_heartbeat_and_wait(world, &device, &key, &[], start + minutes * MINUTE_MS, false, full()).await;
        }
        let report = bench.pass().await;
        assert_eq!(report, RulePassReport { occurrences: 1, jobs: 1, ..RulePassReport::default() });
        let entries = bench.audited(&bench.tenant, "job.create", &rule.id).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(detail_of(&entries[0], "trigger"), Some("alert"));
        let ended = bench.audited(&bench.tenant, "rule.occurrence", &rule.id).await;
        assert_eq!(ended.len(), 1);
        assert!(detail_of(&ended[0], "alert_id").is_some() && detail_of(&ended[0], "alert_event_id").is_some());
        bench.world.stop().await;
    });
}

/// An offer that would not fit a frame, and a run that fails for a reason that will not pass, stop their rule
/// where somebody sees it (`MT-148`, item 6). The alert, about no device and no site, reaches a route.
#[test]
fn pr_70_mt_148_an_offer_that_does_not_fit_and_a_run_that_cannot_work_stop_the_rule() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { channel_frame_bytes_to_agent: SMALL_FRAME, ..by_hand() };
        let Some(bench) = Bench::new(bounds).await else { return };
        let world = &bench.world;
        enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x25).await;
        let routes = format!("/api/v1/tenants/{}/alert-routes", bench.tenant);
        let route = json!({
            "name": "on call", "min_severity": "high", "enabled": true,
            "config": { "channel": "ntfy", "server_url": "https://ntfy.example.com/", "topic": "rules" },
        });
        let reply = world.call("POST", &routes, Some(&bench.admin_s), Some(&route.to_string())).await;
        assert_eq!(reply.status, 201, "{}", reply.text());

        let large = bench.script(&bench.tenant, "large", "Get-Date").await;
        let broken = bench.script(&bench.tenant, "broken", "Get-Date").await;
        for (name, script) in [("large", &large), ("broken", &broken)] {
            let now = world.now_ms();
            let mut made = definition(name, script, due_at(now));
            if name == "large" {
                // The script was stored because it fits by itself. With this value it does not.
                made.parameters.extend(too_much());
            }
            let rule = bench.rule(&bench.tenant, (&bench.author, &bench.author_s), &made, now - HOUR_MS).await;
            if name == "broken" {
                world.database.break_script_parameters(&script.version.id).await;
            }
            // An alert is due to be sent by the database's clock, so the stop happens at a time that has come.
            world.wall().set_ms(now - 10 * MINUTE_MS);
            let report = bench.pass().await;
            world.wall().set_ms(now);
            let expected =
                RulePassReport { schedules: 1, occurrences: 1, stopped_rules: 1, ..RulePassReport::default() };
            assert_eq!(report, expected, "{name}");
            let stopped = bench.stored(&bench.tenant, &rule.id).await.stopped;
            assert_eq!(stopped.map(|(reason, _)| reason), Some(RuleStopReason::RefusedByServer), "{name}");
            assert_eq!(bench.audited(&bench.tenant, "rule.stop", &rule.id).await.len(), 1, "{name}");
        }
        assert_eq!(bench.jobs(&bench.tenant).await, 0);
        assert_eq!(bench.stopped_alerts(&bench.tenant).await.len(), 2);

        // The worker that sends alerts was woken by the stop, or this pass finds them.
        let (_keep, stop) = tokio::sync::watch::channel(false);
        run_fanout_pass(&world.state().0, &stop).await;
        for alert in bench.stopped_alerts(&bench.tenant).await {
            let path = format!("/api/v1/tenants/{}/alerts/{}/deliveries", bench.tenant, alert.id);
            let start = Instant::now();
            loop {
                let reply = world.call("GET", &path, Some(&bench.admin_s), None).await;
                assert_eq!(reply.status, 200, "{}", reply.text());
                let page: serde_json::Value = serde_json::from_slice(&reply.body).expect("deliveries");
                if page["deliveries"].as_array().expect("a list").len() == 1 {
                    break;
                }
                assert!(start.elapsed() < Duration::from_secs(10), "{page}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        bench.world.stop().await;
    });
}

/// The worker runs by itself in active mode, over a socket that is open, and not in candidate mode, and not
/// while dispatch is frozen after a restore (`TM-53`).
#[test]
fn mt_154_tm_53_the_worker_runs_in_active_mode_and_waits_while_dispatch_is_frozen() {
    ownrmm_db::testing::run(async {
        let quick = || Bounds { rule_sweep_interval: Duration::from_millis(25), ..by_hand() };
        let Some(bench) = Bench::new(quick()).await else { return };
        let world = &bench.world;
        let (device, key) = enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x26).await;
        let mut ws = connect(world, &device, &key, 0x26).await;
        nothing_offered(world, &mut ws, 2).await;
        let daily = async |name: &str| {
            let script = bench.script(&bench.tenant, name, &format!("Write-Output {name}")).await;
            let now = world.now_ms();
            let made = definition(name, &script, due_at(now));
            bench.rule(&bench.tenant, (&bench.author, &bench.author_s), &made, now - HOUR_MS).await
        };

        // Nobody calls the worker, and a device that is connected is offered the job.
        let first = daily("first").await;
        assert_eq!(offered(&mut ws).await.1, "Write-Output first");
        assert_eq!(bench.audited(&bench.tenant, "job.create", &first.id).await.len(), 1);

        let scheduler = &world.state().0.scheduler;
        scheduler.set_quarantined(true);
        // A pass that began before the freeze ends within this time.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let second = daily("second").await;
        let candidate = {
            let (log, _) = Log::captured();
            start_candidate(&config(&world.database.web_url(), 1), quick(), log).await.expect("a candidate starts")
        };
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(bench.stored(&bench.tenant, &second.id).await.next_due_ms, second.next_due_ms, "nobody claimed it");
        assert!(candidate.stop().await);

        scheduler.set_quarantined(false);
        let start = Instant::now();
        while bench.audited(&bench.tenant, "job.create", &second.id).await.is_empty() {
            assert!(start.elapsed() < Duration::from_secs(10), "the worker goes on after the freeze");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(bench.jobs(&bench.tenant).await, 2);
        drop(ws);
        bench.world.stop().await;
    });
}

/// A pass that waits for a database that is not there holds no shutdown up (`docs/security.md`, section 6).
#[test]
fn mt_154_a_pass_that_waits_for_the_database_does_not_hold_up_a_stop() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { rule_sweep_interval: Duration::from_millis(10), ..quick_bounds() };
        let server = TestServer::start_with(bounds, NO_DATABASE, Vec::new()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let began = Instant::now();
        assert!(server.stop().await);
        assert!(began.elapsed() < Duration::from_secs(4), "{:?}", began.elapsed());
    });
}
