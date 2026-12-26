//! What the signing tool hands in with a code (`docs/spec/multi-tenancy.md`, `MT-210` and `MT-211`), over real sockets
//! against PostgreSQL 18. The tool itself is tested in `ownrmm-cli`, and both together in `web/e2e/signing-server.e2e.ts`.

use ownrmm_db::Role;
use ownrmm_proto::api::{CreatedSigningRequest, JobState, SigningRequestState, WithdrawnSignatures};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use serde_json::json;

use super::authority::{flight, until, until_waiting_behind};
use super::client::Reply;
use super::output_stream::step_up;
use super::signature_withdrawals::{file, page, rule_back, run_back};
use super::signed_jobs::{job, signed_run};
use super::signed_rules::{Bench, read};
use super::signing::{Shop, bounds, open, opened, sign, signing_script, submit};
use super::world::{Account, World, actions};
use super::*;
use crate::ratelimit::Rule;

async fn ask(world: &World, shop: &Shop, cookie: &str) -> Reply {
    world.call("POST", &shop.path("signature-withdrawals/code"), Some(cookie), Some("{}")).await
}

async fn code(world: &World, shop: &Shop, cookie: &str) -> CreatedSigningRequest {
    let reply = ask(world, shop, cookie).await;
    assert_eq!(reply.status, 201, "{}", reply.text());
    read(&reply)
}

/// What the tool sends: a code and a file, and no session.
async fn send(world: &World, code: &str, file: &str) -> Reply {
    let body = json!({ "code": code, "file": file }).to_string();
    world.call("POST", "/api/v1/signing/withdraw", None, Some(&body)).await
}

async fn refused(world: &World, code: &str, file: &str) -> (u16, String) {
    let reply = send(world, code, file).await;
    (reply.status, error_code(&reply))
}

fn over() -> (u16, String) {
    (404, "not_found".to_owned())
}

async fn state_of(world: &World, shop: &Shop, reader: &str, id: &Id) -> JobState {
    job(world, shop, reader, id).await.summary.state
}

#[test]
fn mt_211_a_code_stores_what_was_taken_back_once_in_the_name_of_whoever_asked_for_it() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (admin, tech) = (world.session(&shop.admin).await, world.session(&shop.tech).await);
        let jobs = signed_run(world, &shop, &tech).await;
        let back = |which: usize| run_back(&shop.tenant, &shop.devices[which], &jobs[which], world.now_ms());
        let before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();

        let made = code(world, &shop, &tech).await;
        assert_eq!((made.devices, shop.state(world, &tech, &made.id).await), (0, Some(SigningRequestState::Waiting)));
        assert_eq!(shop.state(world, &admin, &made.id).await, None, "it is its operator's");
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), before, "a code changes nothing");

        // As it is typed, in small letters and without the dash.
        let typed = made.code.to_lowercase().replace('-', "");
        let reply = send(world, &typed, &file(&[back(0)], 3)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let done: WithdrawnSignatures = read(&reply);
        assert_eq!((done.stored, done.cancelled_jobs), (1, 1));
        assert_eq!(state_of(world, &shop, &admin, &jobs[0]).await, JobState::Cancelled);
        assert_eq!(state_of(world, &shop, &admin, &jobs[1]).await, JobState::Queued);
        // Bob's key signed it, and the code was the technician's: the entries say both.
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert_eq!(actions(&entries[before..]), ["job.cancel", "signature.withdraw"]);
        for entry in &entries[before..] {
            assert_eq!(entry.entry.actor, AuditActor::Operator(shop.tech.id.clone()));
        }
        assert_eq!(entries[before + 1].entry.detail.get("by_code"), Some(&Value::Bool(true)));

        // It is used, and the console is told. The same file is no reason to take it again.
        assert_eq!(shop.state(world, &tech, &made.id).await, Some(SigningRequestState::Ran));
        assert_eq!(refused(world, &made.code, &file(&[back(1)], 2)).await, over());
        assert_eq!(state_of(world, &shop, &admin, &jobs[1]).await, JobState::Queued);
        // The upload does the same as before, and its entry has no such word.
        let body = json!({ "file": file(&[back(1)], 2) }).to_string();
        let reply = world.call("POST", &shop.path("signature-withdrawals"), Some(&tech), Some(&body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let entries = world.tenant_audit(&shop.tenant, &shop.admin).await;
        assert_eq!(entries.last().expect("an entry").entry.detail.get("by_code"), None);
        // No code is in the log or in the audit.
        assert!(!world.server.log.lines().join("\n").contains(&made.code));
        assert!(!world.database.audit_contains_substring(&made.code).await);
        owned.stop().await;
    });
}

#[test]
fn mt_211_a_code_is_worth_no_more_than_the_upload_of_the_same_operator() {
    ownrmm_db::testing::run(async {
        let Some(bench) = Bench::open().await else { return };
        let (world, shop) = (&bench.world, &bench.shop);
        let tech = world.session(&shop.tech).await;
        let rule = bench.signed(&bench.rule("nightly", bench.daily(5), json!({ "level": "tenant" })).await, 180).await;
        let jobs = signed_run(world, shop, &tech).await;
        let now_ms = world.now_ms();
        let good = file(&[run_back(&shop.tenant, &shop.devices[0], &jobs[0], now_ms)], 2);
        let of_the_rule = file(&[rule_back(&shop.tenant, &rule.id, now_ms)], 2);

        // A technician takes back no rule, and no job of a version that is not approved for them.
        let made = code(world, shop, &tech).await;
        let denied = (403, "permission_denied".to_owned());
        assert_eq!(refused(world, &made.code, &of_the_rule).await, denied);
        assert!(bench.show(&rule.id).await.enabled);
        let draft = signing_script(world, &bench.admin, &shop.tenant, "Draft", json!([])).await;
        let body = shop.body(&draft, json!({}));
        let theirs = world.call("POST", &shop.path("signing-requests"), Some(&bench.admin), Some(&body)).await;
        let theirs: CreatedSigningRequest = read(&theirs);
        let view = opened(world, &theirs.code).await;
        assert_eq!(submit(world, &sign(&view, &theirs.code, 2, world.now_ms(), Default::default())).await.0, 204);
        assert_eq!(shop.run(world, &bench.admin, &theirs.id).await.status, 201);
        let drafts = &view.targets[0];
        let not_theirs = run_back(&shop.tenant, &drafts.target.device_id, &drafts.job_id, now_ms);
        assert_eq!(refused(world, &made.code, &file(&[not_theirs], 2)).await, denied);
        assert_eq!(state_of(world, shop, &bench.admin, &drafts.job_id).await, JobState::Queued);

        // The file is judged as the upload's is.
        let bad = [
            ("{}".to_owned(), 400, "withdrawals_file"),
            (good.replace(shop.tenant.as_str(), Id::from_bytes([9; 16]).as_str()), 400, "withdrawals_file"),
            (file(&[run_back(&shop.tenant, &shop.devices[0], &jobs[0], now_ms + 660_000)], 2), 400, "withdrawals_time"),
            (file(&[run_back(&shop.tenant, &shop.devices[0], &jobs[0], now_ms)], 9), 400, "signing_key_unknown"),
        ];
        for (text, status, word) in bad {
            assert_eq!(refused(world, &made.code, &text).await, (status, word.to_owned()));
        }
        // An administrator's code for another tenant opens nothing here, and theirs for this one stops the rule.
        let other = world.tenant(&bench.admin, "Other clinic").await;
        let path = format!("/api/v1/tenants/{other}/signature-withdrawals/code");
        let elsewhere: CreatedSigningRequest = read(&world.call("POST", &path, Some(&bench.admin), Some("{}")).await);
        assert_eq!(refused(world, &elsewhere.code, &good).await, (400, "withdrawals_file".to_owned()));
        assert!(page(world, shop, &bench.admin).await.is_empty(), "nothing of all that was kept");
        assert_eq!(state_of(world, shop, &bench.admin, &jobs[0]).await, JobState::Queued);

        // None of the refusals has used a code.
        assert_eq!(send(world, &made.code, &good).await.status, 200);
        assert_eq!(send(world, &code(world, shop, &bench.admin).await.code, &of_the_rule).await.status, 200);
        assert!(!bench.show(&rule.id).await.enabled);
        bench.world.stop().await;
    });
}

#[test]
fn mt_211_a_code_that_is_not_good_any_more_is_one_answer_and_changes_nothing() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let admin = world.session(&shop.admin).await;
        let first = world.session(&shop.tech).await;
        let jobs = signed_run(world, &shop, &first).await;
        let good = || file(&[run_back(&shop.tenant, &shop.devices[0], &jobs[0], world.now_ms())], 2);

        // Unknown, altered, no code at all, and the code of a run.
        let made = code(world, &shop, &first).await;
        let mut altered = made.code.clone().into_bytes();
        altered[0] = if altered[0] == b'A' { b'B' } else { b'A' };
        let run = shop.prepare(world, &first).await;
        for wrong in ["K7QF-2MXD", &String::from_utf8(altered).expect("text"), "", "no code", &run.code] {
            assert_eq!(refused(world, wrong, &good()).await, over(), "{wrong}");
        }
        assert_eq!(open(world, &made.code).await.status, 404, "and it opens no run");

        // Cancelled by its operator.
        assert_eq!(shop.cancel(world, &admin, &made.id).await, 404, "it is not theirs");
        assert_eq!(shop.cancel(world, &first, &made.id).await, 204);
        assert_eq!(refused(world, &made.code, &good()).await, over());
        // Over.
        let made = code(world, &shop, &first).await;
        world.state().0.clock.advance_ms(30 * 60_000);
        assert_eq!(refused(world, &made.code, &good()).await, over());
        // The operator signs out, although they are signed in elsewhere.
        let (one, other) = (world.session(&shop.tech).await, world.session(&shop.tech).await);
        let (ended, stays) = (code(world, &shop, &one).await, code(world, &shop, &other).await);
        assert_eq!(world.call("DELETE", "/api/v1/session", Some(&one), None).await.status, 204);
        assert_eq!(refused(world, &ended.code, &good()).await, over());
        // The role is gone, or another one.
        world.give(&shop.tenant, &shop.admin, &shop.tech, Role::Auditor).await;
        assert_eq!(refused(world, &stays.code, &good()).await, over());
        assert_eq!(ask(world, &shop, &world.session(&shop.tech).await).await.status, 403);
        world.give(&shop.tenant, &shop.admin, &shop.tech, Role::Technician).await;
        // The operator is disabled.
        let made = code(world, &shop, &world.session(&shop.tech).await).await;
        disable(world, &shop.admin, &shop.tech).await;
        assert_eq!(refused(world, &made.code, &good()).await, over());
        // The tenant is archived, for somebody who may still read it.
        let made = code(world, &shop, &admin).await;
        assert!(page(world, &shop, &admin).await.is_empty(), "nothing of all that was kept");
        assert_eq!(state_of(world, &shop, &admin, &jobs[0]).await, JobState::Queued);
        let fresh = world.session(&shop.admin).await;
        step_up(world, &shop.admin, &fresh).await;
        let archive = format!("/api/v1/tenants/{}/archive", shop.tenant);
        assert_eq!(world.call("POST", &archive, Some(&fresh), Some("{}")).await.status, 200);
        assert_eq!(refused(world, &made.code, &good()).await, over());
        assert_eq!(ask(world, &shop, &admin).await.status, 409);
        owned.stop().await;
    });
}

async fn disable(world: &World, by: &Account, who: &Account) {
    let cookie = world.session(by).await;
    step_up(world, by, &cookie).await;
    let body = json!({ "email": who.email, "display_name": "Tech", "is_super_admin": false, "disabled": true });
    let path = format!("/api/v1/operators/{}", who.id);
    let reply = world.call("PUT", &path, Some(&cookie), Some(&body.to_string())).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
}

#[test]
fn mt_211_a_code_is_judged_again_after_every_wait_and_used_by_one_request_at_a_time() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (admin, tech) = (world.session(&shop.admin).await, world.session(&shop.tech).await);
        let jobs = signed_run(world, &shop, &tech).await;
        let good = file(&[run_back(&shop.tenant, &shop.devices[0], &jobs[0], world.now_ms())], 2);
        let locks = world.database.connect(2).await;
        for ends in ["the code", "the role"] {
            let made = code(world, &shop, &tech).await;
            // Somebody changes the tenant meanwhile, so the request has to wait for its row.
            let scope = ownrmm_db::TenantScope::for_operator(&locks, &shop.admin.id, &shop.tenant);
            let mut held = scope.await.expect("read").expect("a role").begin(&locks).await.expect("a transaction");
            held.lock_tenant(ownrmm_db::Hold::Exclusive).await.expect("the tenant");
            let (sent, ()) = tokio::join!(send(world, &made.code, &good), async {
                // The policy worker can wait for the same row FOR SHARE. Only the withdrawal needs it exclusively.
                until_waiting_behind(&locks, &mut held, "app.tenants WHERE id = $1 FOR NO KEY UPDATE").await;
                assert_eq!(refused(world, &made.code, &good).await, over(), "it is being used");
                assert_eq!(shop.cancel(world, &tech, &made.id).await, 409, "and not cancelled meanwhile");
                match ends {
                    "the code" => world.wall().advance_ms(30 * 60_000),
                    _ => {
                        let row = crate::entropy::new_id().expect("an id");
                        let now_ms = world.now_ms();
                        held.set_operator_role(&row, &shop.tech.id, Role::Auditor, &shop.admin.id, now_ms)
                            .await
                            .expect("a role");
                    }
                }
                held.commit().await.expect("committed");
            });
            assert_eq!((sent.status, error_code(&sent)), over(), "{ends}");
        }
        assert!(page(world, &shop, &admin).await.is_empty());
        assert_eq!(state_of(world, &shop, &admin, &jobs[0]).await, JobState::Queued);

        // Many at once with one code: one is stored.
        world.give(&shop.tenant, &shop.admin, &shop.tech, Role::Technician).await;
        let good = file(&[run_back(&shop.tenant, &shop.devices[0], &jobs[0], world.now_ms())], 2);
        let made = code(world, &shop, &world.session(&shop.tech).await).await;
        let before = world.tenant_audit(&shop.tenant, &shop.admin).await.len();
        let (a, b, c) = tokio::join!(
            send(world, &made.code, &good),
            send(world, &made.code, &good),
            send(world, &made.code, &good)
        );
        let mut statuses = [a.status, b.status, c.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 404, 404]);
        assert_eq!(world.tenant_audit(&shop.tenant, &shop.admin).await.len(), before + 2);
        until("nobody holds the code", || world.state().0.turns.committing() == (0, 0)).await;
        owned.stop().await;
    });
}

#[test]
fn mt_211_a_tool_that_hangs_up_during_the_commit_leaves_the_code_in_use() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(bounds()).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let (admin, tech) = (world.session(&shop.admin).await, world.session(&shop.tech).await);
        let jobs = signed_run(world, &shop, &tech).await;
        let of = |which: usize| file(&[run_back(&shop.tenant, &shop.devices[which], &jobs[which], world.now_ms())], 2);
        let made = code(world, &shop, &tech).await;
        let turns = &world.state().0.turns;
        let body = json!({ "code": made.code, "file": of(0) }).to_string();
        let entries = world.database.hold_audit_entries().await;
        // The cookie counts for nothing on this route.
        let sending = flight(world, "POST", "/api/v1/signing/withdraw", &tech, Some(&body));
        until("the commit is running and its request waits for it", || turns.committing() == (1, 1)).await;
        sending.abort();
        until("the request has gone and its commit has not", || turns.committing() == (1, 0)).await;
        assert_eq!(refused(world, &made.code, &of(1)).await, over(), "it is in use");
        assert_eq!(shop.cancel(world, &tech, &made.id).await, 409, "what comes of it is stored");
        entries.give_back().await;
        until("the commit has its answer", || turns.committing() == (0, 0)).await;
        until("the code is used", || {
            let (codes, now_mono_ms) = (&world.state().0.withdrawal_codes, world.state().0.clock.monotonic_ms());
            let state =
                codes.of_operator(&shop.tech.id, &shop.tenant, &made.id, now_mono_ms, |entry| entry.info().state);
            state == Some(SigningRequestState::Ran)
        })
        .await;
        assert_eq!(refused(world, &made.code, &of(1)).await, over());
        assert_eq!(page(world, &shop, &admin).await.len(), 1);
        assert_eq!(state_of(world, &shop, &admin, &jobs[0]).await, JobState::Cancelled);
        assert_eq!(state_of(world, &shop, &admin, &jobs[1]).await, JobState::Queued);
        owned.stop().await;
    });
}

#[test]
fn mt_210_mt_211_codes_and_requests_are_bounded() {
    ownrmm_db::testing::run(async {
        let limit = Rule { limit: 6, window_ms: 300_000 };
        let Some(owned) = World::start(Bounds { signing_tool: limit, ..bounds() }).await else { return };
        let world = &owned;
        let shop = Shop::open(world).await;
        let cookie = world.session(&shop.admin).await;
        for (query, body, status) in [("?x=1", "{}", 400), ("", "{\"x\":1}", 400), ("", "", 400)] {
            let path = shop.path(&format!("signature-withdrawals/code{query}"));
            assert_eq!(world.call("POST", &path, Some(&cookie), Some(body)).await.status, status);
        }
        // The fifth takes the place of the first. They are counted apart from the requests for a signature.
        let run = shop.prepare(world, &cookie).await;
        let mut made = Vec::new();
        for _ in 0..5 {
            made.push(code(world, &shop, &cookie).await);
        }
        assert_eq!(shop.state(world, &cookie, &made[0].id).await, None);
        assert_eq!(shop.state(world, &cookie, &made[1].id).await, Some(SigningRequestState::Waiting));
        assert_eq!(shop.state(world, &cookie, &run.id).await, Some(SigningRequestState::Waiting));

        // The tool's requests share one limit, whatever they ask. A body that says it is too large is not even counted.
        assert_eq!(open(world, "K7QF-2MXD").await.status, 404);
        let large = json!({ "code": made[1].code, "file": "x".repeat(520 * 1024) }).to_string();
        assert_eq!(world.call("POST", "/api/v1/signing/withdraw", None, Some(&large)).await.status, 413);
        for _ in 0..5 {
            assert_eq!(refused(world, "K7QF-2MXD", "{}").await, over());
        }
        assert_eq!(send(world, &made[1].code, "{}").await.status, 429);
        assert_eq!(open(world, &run.code).await.status, 429);
        world.state().0.clock.advance_ms(300_000);
        assert_eq!(open(world, &run.code).await.status, 200);
        owned.stop().await;
    });
}
