//! The routes of rules, through the real server (`P2.7`): MT-64, MT-65, MT-72, MT-89, MT-91, MT-95, MT-146,
//! MT-151, MT-155, MT-156; PR-70; AL-45; Q-39.
//!
//! What each role and each age of a proof may do is walked in `permissions`; the worker is `rules`' subject.

use std::collections::BTreeMap;

use ownrmm_db::{Role, RuleStopReason};
use ownrmm_proto::api::{CreatedScript, Page, RuleInfo, RuleRunInfo, RuleRunState, RuleRunTrigger, RuleSummary};
use ownrmm_proto::audit::{AuditActor, StoredEntry};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value as Audited;
use serde_json::{Value, json};

use super::channel::enroll_device;
use super::rules::{Bench, SMALL_FRAME, author, by_hand, too_much};
use super::world::{actions, detail_of};
use super::*;

const NOWHERE: &str = "00000000-0000-4000-8000-000000000000";

fn rule(name: &str, script: &CreatedScript) -> Value {
    json!({
        "name": name, "library": "tenant", "script_version_id": script.version.id.as_str(),
        "parameters": { "NOTE": "from a rule" }, "trigger": { "kind": "enrollment" },
        "target": { "level": "tenant" }, "cooldown_s": 3_600, "cutoff_runs": 5, "late_limit_s": 86_400,
        "job_life_s": 86_400, "enabled": true,
    })
}

/// `rule` with one member replaced.
fn with(rule: &Value, member: &str, value: Value) -> Value {
    let mut changed = rule.clone();
    changed[member] = value;
    changed
}

fn every_day_at(minute: u32, zone: &str) -> Value {
    json!({
        "kind": "schedule", "local_minute": minute, "time_zone": zone,
        "weekdays": ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"],
    })
}

fn read<T: serde::de::DeserializeOwned>(reply: &Reply) -> T {
    serde_json::from_slice(&reply.body).unwrap_or_else(|error| panic!("{error}: {}", reply.text()))
}

impl Bench {
    fn rules(&self, rest: &str) -> String {
        format!("/api/v1/tenants/{}/rules{rest}", self.tenant)
    }

    /// Calls a route as the author, with a session that has just proved itself.
    async fn ask(&self, method: &str, path: &str, body: Option<&Value>) -> Reply {
        let session = self.world.session(&self.author).await;
        self.world.call(method, path, Some(&session), body.map(Value::to_string).as_deref()).await
    }

    async fn made(&self, body: &Value) -> RuleInfo {
        let reply = self.ask("POST", &self.rules(""), Some(body)).await;
        assert_eq!(reply.status, 201, "{}", reply.text());
        read(&reply)
    }

    /// The tenant's entries about rules, oldest first.
    async fn entries(&self) -> Vec<StoredEntry> {
        let entries = self.world.tenant_audit(&self.tenant, &self.admin).await;
        entries.into_iter().filter(|stored| stored.entry.action.starts_with("rule.")).collect()
    }
}

/// A rule from its creation to its end: each answer, and exactly one entry for each change.
#[test]
fn mt_155_mt_72_a_rule_is_made_read_saved_disabled_enabled_and_deleted() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let script = bench.script(&bench.tenant, "tidy", "Get-Date").await;
        let nightly = with(&rule("nightly", &script), "trigger", every_day_at(120, "Europe/Paris"));
        let nightly = with(&nightly, "late_limit_s", json!(3_600));
        let made = bench.made(&nightly).await;
        let one = bench.rules(&format!("/{}", made.summary.id));
        assert_eq!((made.summary.revision, made.summary.enabled, made.summary.stop.is_none()), (1, true, true));
        assert_eq!(
            (made.summary.created_by.clone(), &made.summary.author_operator_id),
            (bench.author.id.clone(), &bench.author.id)
        );
        assert_eq!((made.summary.script_name.as_str(), made.summary.script_version), ("tidy", 1));
        assert!(made.summary.next_due_ms.is_some_and(|due| due > made.summary.created_ms && due % 60_000 == 0));

        // Everybody reads it; the values are for those who may read the audit log.
        for (role, sees) in [(Role::TenantAdmin, true), (Role::Technician, false), (Role::Auditor, true)] {
            let account = world.operator(&format!("reader-{role:?}").to_lowercase(), false).await;
            world.give(&bench.tenant, &bench.admin, &account, role).await;
            let session = world.session(&account).await;
            let shown = world.call("GET", &one, Some(&session), None).await;
            assert_eq!(shown.status, 200, "{}", shown.text());
            assert_eq!(shown.text().contains("from a rule"), sees, "{role:?}");
            let shown: RuleInfo = read(&shown);
            assert_eq!(shown.summary, made.summary, "{role:?}");
            assert_eq!(shown.parameters.is_some(), sees, "{role:?}");
            assert_eq!(shown.summary.parameter_names, ["NOTE"]);
            let list = world.call("GET", &bench.rules(""), Some(&session), None).await;
            assert!(!list.text().contains("from a rule"), "a list has no values");
            let list: Page<RuleSummary> = read(&list);
            assert_eq!((list.items, list.next_cursor), (vec![made.summary.clone()], None));
        }

        // Another admin saves it and becomes its author. The first one's page is old by then.
        let (second, second_s) = author(world, &bench.admin, &bench.tenant, "second").await;
        let weekly = with(&nightly, "cooldown_s", json!(600));
        let body = json!({ "revision": 1, "rule": weekly }).to_string();
        let saved = world.call("PUT", &one, Some(&second_s), Some(&body)).await;
        assert_eq!(saved.status, 200, "{}", saved.text());
        let saved: RuleInfo = read(&saved);
        assert_eq!((saved.summary.revision, saved.summary.cooldown_s), (2, 600));
        assert_eq!((&saved.summary.created_by, &saved.summary.author_operator_id), (&bench.author.id, &second.id));
        for (method, path, body) in [
            ("PUT", one.clone(), json!({ "revision": 1, "rule": nightly })),
            ("POST", format!("{one}/enable"), json!({ "revision": 1 })),
        ] {
            let stale = bench.ask(method, &path, Some(&body)).await;
            assert_eq!((stale.status, error_code(&stale).as_str()), (409, "rule_changed"), "{method} {path}");
        }

        // Disabling needs no revision, and doing it twice is one change.
        for _ in 0..2 {
            let off = bench.ask("POST", &format!("{one}/disable"), Some(&json!({}))).await;
            assert_eq!(off.status, 200, "{}", off.text());
            let off: RuleInfo = read(&off);
            assert_eq!((off.summary.enabled, off.summary.revision, off.summary.next_due_ms), (false, 3, None));
            assert_eq!(off.summary.author_operator_id, second.id, "disabling makes nobody the author");
        }
        let on = bench.ask("POST", &format!("{one}/enable"), Some(&json!({ "revision": 3 }))).await;
        assert_eq!(on.status, 200, "{}", on.text());
        let on: RuleInfo = read(&on);
        assert_eq!((on.summary.enabled, on.summary.revision, on.summary.cooldown_s), (true, 4, 600));
        assert_eq!(on.summary.author_operator_id, bench.author.id);
        assert!(on.summary.next_due_ms.is_some());

        assert_eq!(bench.ask("DELETE", &one, None).await.status, 204);
        for (method, path, body) in [
            ("GET", one.clone(), None),
            ("GET", format!("{one}/runs"), None),
            ("PUT", one.clone(), Some(json!({ "revision": 5, "rule": nightly }))),
            ("POST", format!("{one}/enable"), Some(json!({ "revision": 5 }))),
            ("POST", format!("{one}/disable"), Some(json!({}))),
            ("DELETE", one.clone(), None),
        ] {
            let gone = bench.ask(method, &path, body.as_ref()).await;
            assert_eq!((gone.status, error_code(&gone).as_str()), (404, "not_found"), "{method} {path}");
        }

        let entries = bench.entries().await;
        assert_eq!(actions(&entries), ["rule.create", "rule.save", "rule.disable", "rule.enable", "rule.delete"]);
        for (index, stored) in entries.iter().enumerate() {
            assert_eq!(stored.entry.target, Some(("rule".to_owned(), Some(made.summary.id.clone()))));
            let by = if index == 1 { &second.id } else { &bench.author.id };
            assert_eq!(stored.entry.actor, AuditActor::Operator(by.clone()));
            let revision = i64::try_from(index).expect("small") + 1;
            assert_eq!(stored.entry.detail.get("revision"), Some(&Audited::Int(revision)));
            assert_eq!(detail_of(stored, "name"), Some("nightly"));
            let whole = matches!(index, 0 | 1 | 3);
            assert_eq!(stored.entry.detail.contains_key("parameters"), whole);
        }
        let previous = |index: usize| detail_of(&entries[index], "previous_author_operator_id").map(str::to_owned);
        assert_eq!((previous(0), previous(1)), (None, Some(bench.author.id.to_string())));
        assert_eq!(previous(3), Some(second.id.to_string()));
        bench.world.stop().await;
    });
}

/// Each reason has its own answer, and none leaves a rule or an entry behind.
#[test]
fn mt_155_mt_151_each_refusal_has_its_own_code_and_writes_nothing() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { channel_frame_bytes_to_agent: SMALL_FRAME, ..by_hand() };
        let Some(bench) = Bench::new(bounds).await else { return };
        let world = &bench.world;
        let script = bench.script(&bench.tenant, "tidy", "Get-Date").await;
        let good = rule("good", &script);

        // What a rule may not run.
        let scripts = format!("/api/v1/tenants/{}/scripts", bench.tenant);
        let secret = json!({
            "name": "secret", "description": "", "interpreter": "powershell", "body": "Get-Date",
            "parameters": [{ "name": "TOKEN", "type": "string", "required": false, "secret": true }],
            "os_families": ["windows"], "timeout_s": 60, "output_cap_bytes": 4_096,
        });
        let secret: CreatedScript = read(&bench.admin("POST", &scripts, &secret, 201).await);
        bench.approve(&bench.tenant, &secret, true).await;
        let unapproved = bench.script(&bench.tenant, "unapproved", "Get-Date").await;
        bench.approve(&bench.tenant, &unapproved, false).await;
        let archived = bench.script(&bench.tenant, "archived", "Get-Date").await;
        bench.admin("POST", &format!("{scripts}/{}/archive", archived.script.id), &json!({}), 200).await;
        let large = bench.script(&bench.tenant, "large", "Get-Date").await;

        // Another tenant's things, and a device that is gone.
        let beta = world.tenant(&bench.admin_s, "Beta").await;
        let foreign = bench.script(&beta, "foreign", "Get-Date").await;
        let (foreign_device, _) = enroll_device(world, &bench.admin_s, &beta, "Elsewhere", 0x41).await;
        let (revoked, _) = enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x42).await;
        let revoke = format!("/api/v1/tenants/{}/devices/{revoked}/revoke", bench.tenant);
        bench.step_up().await;
        let reply = world.call("POST", &revoke, Some(&bench.admin_s), Some("{}")).await;
        assert!((200..300).contains(&reply.status), "{}", reply.text());

        let version = |script: &CreatedScript| json!(script.version.id.as_str());
        let device = |id: &str| json!({ "level": "device", "device_id": id });
        let plain = with(&good, "parameters", json!({}));
        let taken = bench.made(&rule("taken", &script)).await;
        let cases = [
            (with(&good, "name", json!(" padded")), 400, "rule_name"),
            (with(&good, "cutoff_runs", json!(1)), 400, "rule_limits"),
            (with(&good, "trigger", every_day_at(1_440, "UTC")), 400, "rule_schedule"),
            (with(&good, "trigger", every_day_at(1, "Mars/Olympus")), 400, "rule_schedule"),
            (
                with(
                    &good,
                    "trigger",
                    json!({ "kind": "schedule", "weekdays": ["monday", "monday"], "local_minute": 1, "time_zone": "UTC" }),
                ),
                400,
                "rule_schedule",
            ),
            (
                with(&good, "trigger", json!({ "kind": "alert", "alert_kind": "device_offline" })),
                400,
                "rule_alert_kind",
            ),
            (with(&good, "target", json!({ "level": "ring", "ring": "canary" })), 400, "rule_target"),
            (with(&good, "parameters", json!({ "OTHER": "1" })), 400, "rule_parameters"),
            (with(&plain, "script_version_id", version(&secret)), 400, "rule_secret_parameter"),
            (with(&good, "script_version_id", json!(NOWHERE)), 400, "rule_version_not_found"),
            (with(&good, "script_version_id", version(&foreign)), 400, "rule_version_not_found"),
            (with(&good, "library", json!("global")), 400, "rule_version_not_found"),
            (with(&good, "script_version_id", version(&unapproved)), 409, "rule_version_not_approved"),
            (with(&good, "script_version_id", version(&archived)), 409, "rule_script_archived"),
            (with(&good, "name", json!("taken")), 409, "rule_name_taken"),
            (
                with(
                    &with(&good, "script_version_id", version(&large)),
                    "parameters",
                    json!(BTreeMap::from(too_much())),
                ),
                400,
                "rule_offer_too_large",
            ),
            (with(&good, "author_operator_id", json!(bench.admin.id.as_str())), 400, "bad_request"),
            (json!({}), 400, "bad_request"),
        ];
        let at_night = with(&with(&good, "trigger", every_day_at(1, "UTC")), "late_limit_s", json!(3_600));
        let gone = [NOWHERE, foreign_device.as_str(), revoked.as_str()];
        let gone = gone.map(|id| (with(&at_night, "target", device(id)), 400, "rule_target"));
        let one = bench.rules(&format!("/{}", taken.summary.id));
        for (body, status, code) in cases.iter().chain(&gone) {
            let reply = bench.ask("POST", &bench.rules(""), Some(body)).await;
            assert!(reply.status >= 400, "POST {body}: {}", reply.text());
            assert_eq!((reply.status, error_code(&reply).as_str()), (*status, *code), "POST {body}");
            // A save is judged alike. Its own name is no other rule's.
            if *code != "rule_name_taken" {
                let reply = bench.ask("PUT", &one, Some(&json!({ "revision": 1, "rule": body }))).await;
                assert!(reply.status >= 400, "PUT {body}: {}", reply.text());
                assert_eq!((reply.status, error_code(&reply).as_str()), (*status, *code), "PUT {body}");
            }
        }
        let oversized = with(&good, "parameters", json!({ "NOTE": "x".repeat(70_000) }));
        let reply = bench.ask("POST", &bench.rules(""), Some(&oversized)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (413, "too_large"));
        for path in ["?after=", "?limit=0", "?limit=101", "?after=!!", "?limit=1&limit=1", "?other=1"] {
            let reply = bench.ask("GET", &bench.rules(path), None).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "{path}");
        }
        for path in ["?after=", "?limit=201", "?after=MTIz", "?limit=5&limit=5", "?"] {
            let reply = bench.ask("GET", &format!("{one}/runs{path}"), None).await;
            let want = if path == "?" { (200, "") } else { (400, "bad_request") };
            let code = if reply.status == 200 { String::new() } else { error_code(&reply) };
            assert_eq!((reply.status, code.as_str()), want, "{path}");
        }

        let list: Page<RuleSummary> = read(&bench.ask("GET", &bench.rules(""), None).await);
        assert_eq!(list.items, [taken.summary]);
        assert_eq!(actions(&bench.entries().await), ["rule.create"]);
        bench.world.stop().await;
    });
}

/// Nobody reaches a rule through another tenant, whether or not they belong to both (MT-65).
#[test]
fn mt_155_mt_65_a_rule_of_another_tenant_is_not_there() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let script = bench.script(&bench.tenant, "tidy", "Get-Date").await;
        let made = bench.made(&rule("here", &script)).await;
        let beta = world.tenant(&bench.admin_s, "Beta").await;
        let (outsider, _) = author(world, &bench.admin, &beta, "outsider").await;
        for account in [&outsider, &bench.admin] {
            for tenant in [&beta, &bench.tenant] {
                if tenant == &bench.tenant && account.id == bench.admin.id {
                    continue;
                }
                for id in [made.summary.id.as_str(), NOWHERE, "not-an-id"] {
                    let one = format!("/api/v1/tenants/{tenant}/rules/{id}");
                    let save = json!({ "revision": 1, "rule": rule("theirs", &script) });
                    for (method, path, body) in [
                        ("GET", one.clone(), None),
                        ("GET", format!("{one}/runs"), None),
                        ("PUT", one.clone(), Some(save)),
                        ("POST", format!("{one}/enable"), Some(json!({ "revision": 1 }))),
                        ("POST", format!("{one}/disable"), Some(json!({}))),
                        ("DELETE", one.clone(), None),
                    ] {
                        let session = world.session(account).await;
                        let body = body.map(|body| body.to_string());
                        let reply = world.call(method, &path, Some(&session), body.as_deref()).await;
                        // A save judges its version first, which this tenant does not have either.
                        assert_eq!((reply.status, error_code(&reply).as_str()), (404, "not_found"), "{method} {path}");
                    }
                }
            }
        }
        let still: RuleInfo = read(&bench.ask("GET", &bench.rules(&format!("/{}", made.summary.id)), None).await);
        assert_eq!(still, made);
        assert_eq!(actions(&bench.entries().await), ["rule.create"]);
        bench.world.stop().await;
    });
}

/// Pages of rules by name and of runs by age, and a job that says which rule made it.
#[test]
fn mt_155_rules_and_their_runs_are_read_in_pages() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let script = bench.script(&bench.tenant, "tidy", "Get-Date").await;
        let onboard = with(&rule("b", &script), "cooldown_s", json!(0));
        let made = bench.made(&onboard).await;
        for name in ["c", "a", "é"] {
            bench.made(&with(&with(&onboard, "name", json!(name)), "enabled", json!(false))).await;
        }
        let (mut names, mut path) = (Vec::new(), bench.rules("?limit=3"));
        loop {
            let page: Page<RuleSummary> = read(&bench.ask("GET", &path, None).await);
            names.extend(page.items.into_iter().map(|rule| rule.name));
            let Some(cursor) = page.next_cursor else { break };
            path = bench.rules(&format!("?limit=3&after={cursor}"));
        }
        assert_eq!(names, ["a", "b", "c", "é"]);

        let mut devices = Vec::new();
        for seed in 0x51..0x54 {
            devices.push(enroll_device(world, &bench.admin_s, &bench.tenant, &format!("Site {seed}"), seed).await.0);
        }
        assert_eq!(bench.pass().await.jobs, 3);
        let one = bench.rules(&format!("/{}/runs", made.summary.id));
        let (mut runs, mut path) = (Vec::<RuleRunInfo>::new(), format!("{one}?limit=2"));
        loop {
            let page: Page<RuleRunInfo> = read(&bench.ask("GET", &path, None).await);
            runs.extend(page.items);
            let Some(cursor) = page.next_cursor else { break };
            path = format!("{one}?limit=2&after={cursor}");
        }
        assert!(runs.windows(2).all(|pair| pair[0].created_ms >= pair[1].created_ms), "{runs:?}");
        let mut seen: Vec<Id> = Vec::new();
        for run in &runs {
            assert_eq!((run.state, run.rule_revision), (RuleRunState::Dispatched, 1));
            assert_eq!(
                (run.devices_considered, run.jobs_made, run.skipped_cooldown, run.skipped_ineligible),
                (1, 1, 0, 0)
            );
            assert!(run.closed_ms.is_some());
            let RuleRunTrigger::Enrollment { device_id } = &run.trigger else { panic!("{run:?}") };
            seen.push(device_id.clone());
        }
        seen.sort();
        devices.sort();
        assert_eq!(seen, devices);

        let jobs = bench.ask("GET", &format!("/api/v1/tenants/{}/jobs", bench.tenant), None).await;
        let jobs: Value = read(&jobs);
        for job in jobs["items"].as_array().expect("jobs") {
            assert_eq!(job["rule_id"], json!(made.summary.id.as_str()));
            assert_eq!(job["author_operator_id"], json!(bench.author.id.as_str()));
        }
        bench.world.stop().await;
    });
}

/// A stop shows why; a save that leaves the rule disabled clears it too, and its entry says so (item 7). What
/// stopped the rule is judged again when it is enabled.
#[test]
fn mt_155_al_45_a_stopped_rule_says_why_and_a_save_that_clears_it_is_recorded() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let script = bench.script(&bench.tenant, "tidy", "Get-Date").await;
        let made = bench.made(&rule("onboard", &script)).await;
        let one = bench.rules(&format!("/{}", made.summary.id));
        enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x61).await;
        bench.approve(&bench.tenant, &script, false).await;
        assert_eq!(bench.pass().await.stopped_rules, 1);

        let stopped: RuleInfo = read(&bench.ask("GET", &one, None).await);
        let stop = stopped.summary.stop.as_ref().expect("a reason");
        assert_eq!(serde_json::to_value(stop.reason).expect("json"), json!("version_not_approved"));
        assert_eq!((stopped.summary.enabled, stopped.summary.revision), (false, 2));
        // The page an admin had open before the stop does not start it again.
        let old = bench.ask("PUT", &one, Some(&json!({ "revision": 1, "rule": rule("onboard", &script) }))).await;
        assert_eq!((old.status, error_code(&old).as_str()), (409, "rule_changed"));
        let off: RuleInfo = read(&bench.ask("POST", &format!("{one}/disable"), Some(&json!({}))).await);
        assert_eq!(off.summary, stopped.summary, "disabling repairs nothing");
        let enable = bench.ask("POST", &format!("{one}/enable"), Some(&json!({ "revision": 2 }))).await;
        assert_eq!((enable.status, error_code(&enable).as_str()), (409, "rule_version_not_approved"));

        bench.approve(&bench.tenant, &script, true).await;
        let quiet = with(&rule("onboard", &script), "enabled", json!(false));
        let saved = bench.ask("PUT", &one, Some(&json!({ "revision": 2, "rule": quiet }))).await;
        let saved: RuleInfo = read(&saved);
        assert_eq!((saved.summary.enabled, saved.summary.stop), (false, None));
        let entries = bench.entries().await;
        assert_eq!(actions(&entries).last(), Some(&"rule.save"));
        let last = entries.last().expect("an entry");
        let reason = RuleStopReason::VersionNotApproved.as_str();
        assert_eq!(detail_of(last, "cleared_stop_reason"), Some(reason));
        bench.world.stop().await;
    });
}

/// MT-91: whoever could create a rule can hand it over. The largest definition that is accepted can be saved,
/// stopped and enabled by somebody else, and one a little larger is refused at once.
#[test]
fn mt_155_mt_91_a_rule_whose_longest_entry_would_not_fit_is_refused_when_it_is_made() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        let scripts = format!("/api/v1/tenants/{}/scripts", bench.tenant);
        let parameters: Vec<Value> = (0..16)
            .map(|n| json!({ "name": format!("P{n}"), "type": "string", "required": false, "secret": false }))
            .collect();
        let wide = json!({
            "name": "wide", "description": "", "interpreter": "powershell", "body": "Get-Date",
            "parameters": parameters, "os_families": ["windows"], "timeout_s": 60, "output_cap_bytes": 4_096,
        });
        let wide: CreatedScript = read(&bench.admin("POST", &scripts, &wide, 201).await);
        bench.approve(&bench.tenant, &wide, true).await;
        let sized = |bytes: usize| {
            let values: serde_json::Map<String, Value> = (0..16)
                .map(|n| (format!("P{n}"), json!("x".repeat(bytes / 16 + usize::from(n < bytes % 16)))))
                .collect();
            with(&rule("wide", &wide), "parameters", Value::Object(values))
        };
        let (mut fits, mut too_large) = (1_000, 65_000);
        while too_large - fits > 1 {
            let bytes = (fits + too_large) / 2;
            let reply = bench.ask("POST", &bench.rules(""), Some(&sized(bytes))).await;
            if reply.status == 201 {
                fits = bytes;
                let made: RuleInfo = read(&reply);
                let gone = bench.ask("DELETE", &bench.rules(&format!("/{}", made.summary.id)), None).await;
                assert_eq!(gone.status, 204);
            } else {
                assert_eq!((reply.status, error_code(&reply).as_str()), (400, "rule_parameters"), "{bytes}");
                too_large = bytes;
            }
        }
        assert!(fits > 20_000, "the bound found is a real one: {fits}");
        let made = bench.made(&sized(fits)).await;
        let one = bench.rules(&format!("/{}", made.summary.id));
        let (_, second_s) = author(world, &bench.admin, &bench.tenant, "second").await;
        let body = json!({ "revision": 1 }).to_string();
        let on = world.call("POST", &format!("{one}/enable"), Some(&second_s), Some(&body)).await;
        assert_eq!(on.status, 200, "{}", on.text());
        bench.world.stop().await;
    });
}

/// A tenant that requires signatures gets no job from an unsigned rule, whichever of the three triggers sets it off, and
/// no such rule can be enabled (MT-156, MT-170). Saving it switched off, disabling and deleting work.
#[test]
fn mt_156_a_tenant_in_signed_script_mode_gets_nothing_from_unsigned_rules() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::new(by_hand()).await else { return };
        let world = &bench.world;
        world.wall().stop();
        let script = bench.script(&bench.tenant, "tidy", "Get-Date").await;
        let slot = u32::try_from((world.now_ms() / 60_000 - 40) % 1_440).expect("a minute");
        let daily = with(&rule("daily", &script), "trigger", every_day_at(slot, "UTC"));
        let on_alert = json!({ "kind": "alert", "alert_kind": "disk_space" });
        let ids = [
            bench.made(&with(&daily, "late_limit_s", json!(3_600))).await.summary.id,
            bench.made(&rule("onboard", &script)).await.summary.id,
            bench.made(&with(&rule("full", &script), "trigger", on_alert)).await.summary.id,
        ];
        let idle = bench.made(&with(&rule("idle", &script), "enabled", json!(false))).await.summary;

        // Each is set off, and then the mode is set.
        let (device, key) = enroll_device(world, &bench.admin_s, &bench.tenant, "Main", 0x71).await;
        let start = world.now_ms();
        for minutes in 1..=3 {
            let full =
                vec![ownrmm_proto::channel::Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 3_000 }];
            let at = start + minutes * 60_000;
            super::pending_reboot_alerts::send_heartbeat_and_wait(world, &device, &key, &[], at, false, full).await;
        }
        world.database.make_schedule_due(&ids[0]).await;
        world.database.sign_scripts_only(&bench.tenant).await;
        let report = bench.pass().await;
        // The sweep of MT-170 stops all three before anything else, and what waited is cancelled.
        assert_eq!((report.signatures, report.jobs, report.stopped_rules), (3, 0, 3), "{report:?}");
        assert_eq!(bench.jobs(&bench.tenant).await, 0);
        for id in &ids {
            let one = bench.rules(&format!("/{id}"));
            let stopped: RuleInfo = read(&bench.ask("GET", &one, None).await);
            let stop = stopped.summary.stop.expect("a reason");
            assert_eq!(serde_json::to_value(stop.reason).expect("json"), json!("not_signed"));
        }

        let one = bench.rules(&format!("/{}", idle.id));
        for (method, path, body) in [
            ("POST", bench.rules(""), rule("new", &script)),
            ("PUT", one.clone(), json!({ "revision": 1, "rule": rule("idle", &script) })),
            ("POST", format!("{one}/enable"), json!({ "revision": 1 })),
        ] {
            let reply = bench.ask(method, &path, Some(&body)).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (409, "rule_needs_signature"), "{method} {path}");
        }
        assert_eq!(bench.ask("POST", &format!("{one}/disable"), Some(&json!({}))).await.status, 200);
        assert_eq!(bench.ask("DELETE", &one, None).await.status, 204);
        bench.world.stop().await;
    });
}
