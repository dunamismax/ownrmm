//! The permission table, walked as each role and as an operator of another tenant (MT-80), and what each
//! change leaves in the audit chains (MT-72).
//!
//! `authz` proves that the server's table is the document's. These tests prove that the table is what
//! answers: for every row through the function every route's gate calls, and for every route that exists
//! through its socket.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::{NewSession, PlatformTx};
use ownrmm_db::{
    Hold, NewDevice, NewEnrollmentToken, NewJob, NewScript, NewScriptVersion, PolicyTarget, Role, TenantScope,
};
use ownrmm_proto::api::{AuditEvent, Interpreter, OsFamily, Page, SessionInfo, TenantInfo};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;

use super::world::{Account, World, actions, detail_of};
use super::*;
use crate::access::{Access, TENANT_PARAMETER, authorize};
use crate::authz::{Action, Facts, Grant, Section, StepUp, TABLE, Verdict, decide, role_outside_a_tenant};
use crate::entropy::new_id;
use crate::respond::Refusal;
use crate::routes::{Verb, operator_routes};
use crate::session::{Signed, Token, authenticate};

/// The five who walk the table: the four roles in tenant A, and an operator who holds a role only in B.
struct Cast {
    admin: Account,
    tenant_admin: Account,
    technician: Account,
    auditor: Account,
    outsider: Account,
    tenant_a: Id,
    tenant_b: Id,
}

impl Cast {
    async fn assemble(world: &World) -> Self {
        let admin = world.operator("admin", true).await;
        let tenant_admin = world.operator("tenant-admin", false).await;
        let technician = world.operator("technician", false).await;
        let auditor = world.operator("auditor", false).await;
        let outsider = world.operator("outsider", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Tenant B").await;
        world.give(&tenant_a, &admin, &tenant_admin, Role::TenantAdmin).await;
        world.give(&tenant_a, &admin, &technician, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        // In their own tenant the outsider is as powerful as a tenant's operator gets.
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;
        Self { admin, tenant_admin, technician, auditor, outsider, tenant_a, tenant_b }
    }

    /// Each of the five, with the role they hold in tenant A, if any.
    fn members(&self) -> [(&Account, Option<Role>); 5] {
        [
            (&self.admin, Some(Role::SuperAdmin)),
            (&self.tenant_admin, Some(Role::TenantAdmin)),
            (&self.technician, Some(Role::Technician)),
            (&self.auditor, Some(Role::Auditor)),
            (&self.outsider, None),
        ]
    }
}

/// What the server makes of a cookie: the request a route's gate would start from.
async fn signed(world: &World, cookie: &str) -> Signed {
    let mut headers = HeaderMap::new();
    headers.insert("cookie", cookie.parse().expect("a header value"));
    authenticate(&world.state().0, &headers).await.expect("a live session")
}

/// A session that never proved a second factor, as a sign-in by a method that proves none would leave it.
async fn session_without_proof(world: &World, account: &Account, token: u8) -> String {
    let token = Token::new([token; 32]);
    let now_ms = world.now_ms();
    let mut tx = PlatformTx::begin(&world.db).await.expect("a transaction");
    tx.create_session(&NewSession {
        id: new_id().expect("an identifier"),
        operator: account.id.clone(),
        token_sha256: token.sha256(),
        created_ms: now_ms,
        expires_ms: now_ms + 3_600_000,
        step_up_ms: None,
    })
    .await
    .expect("a session");
    tx.commit().await.expect("a commit");
    let set = token.set_cookie(3600);
    set.to_str().expect("ASCII").split(';').next().expect("a name and a value").to_owned()
}

/// The facts under which a role's cell lets it act, if any do.
fn enabling(grant: Grant) -> Option<Facts> {
    match grant {
        Grant::Yes => Some(Facts::none()),
        Grant::No => None,
        Grant::When(condition) => Some(Facts::none().holds(condition)),
    }
}

#[test]
fn mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let cast = Cast::assemble(world).await;
        let tenant = cast.tenant_a.as_str().to_owned();

        for (index, (account, role_in_a)) in cast.members().into_iter().enumerate() {
            // Three sessions of one operator: one whose proof is fresh, one whose proof is five minutes old,
            // and one that never made any.
            let stale = world.session(account).await;
            world.wall().advance_ms(300_000);
            let fresh = world.session(account).await;
            let never = session_without_proof(world, account, 0x40 + u8::try_from(index).expect("five")).await;
            let (stale, fresh, never) =
                (signed(world, &stale).await, signed(world, &fresh).await, signed(world, &never).await);
            assert!(fresh.has_fresh_step_up() && !stale.has_fresh_step_up() && !never.has_fresh_step_up());

            for row in &TABLE {
                let who = format!("{} for {}", row.label, account.email);
                let ask = |signed: &Signed| authorize(world.state(), signed.clone(), row.action, Some(&tenant));
                let role = match (row.section, role_in_a) {
                    // MT-65: no role in the tenant is `404` for every row of it, whatever the row and whatever
                    // the session has proved, exactly as for a tenant that does not exist.
                    (Section::Tenant, None) => {
                        for session in [&fresh, &stale, &never] {
                            assert_eq!(ask(session).await.err(), Some(Refusal::NotFound), "{who}");
                        }
                        continue;
                    }
                    (Section::Tenant, Some(role)) => role,
                    (Section::Platform | Section::OwnAccount, _) => role_outside_a_tenant(account.id == cast.admin.id),
                };
                let Some(facts) = enabling(row.grant(role)) else {
                    // A plain no is refused before the handler, with or without a proof.
                    for session in [&fresh, &stale, &never] {
                        assert_eq!(ask(session).await.err(), Some(Refusal::PermissionDenied), "{who}");
                    }
                    continue;
                };
                // A conditional cell is refused until the handler says its condition holds.
                if matches!(row.grant(role), Grant::When(_)) {
                    let unsettled = ask(&fresh).await.expect("the gate leaves a condition to the handler");
                    assert_eq!(unsettled.confirm(Facts::none()).err(), Some(Refusal::PermissionDenied), "{who}");
                }
                let Verdict::Allowed { step_up } = decide(row.action, role, facts) else {
                    panic!("{who}: the enabling facts did not enable");
                };
                // With a fresh proof of this session's own, the action goes ahead.
                let cleared =
                    ask(&fresh).await.expect("allowed at the gate").confirm(facts).expect("and by the handler");
                assert_eq!(cleared.role, role, "{who}");
                assert_eq!(cleared.operator().id, account.id);
                assert_eq!(cleared.scope().is_ok(), row.section == Section::Tenant, "{who}");
                // MT-67, TM-23: without one, a row that asks for step-up is refused: with no proof, with a
                // stale proof, and while another session of the same operator holds a fresh one.
                for (session, which) in [(&never, "no proof"), (&stale, "a stale proof")] {
                    let outcome = match ask(session).await {
                        Ok(granted) => granted.confirm(facts).map(|_| ()),
                        Err(refusal) => Err(refusal),
                    };
                    let expected = if step_up { Err(Refusal::StepUpRequired) } else { Ok(()) };
                    assert_eq!(outcome, expected, "{who} with {which}");
                    // A row that always asks is refused at the gate itself, before any handler runs.
                    if row.step_up == StepUp::Always {
                        assert_eq!(ask(session).await.err(), Some(Refusal::StepUpRequired), "{who} with {which}");
                    }
                }
                // A conditional step-up is lifted only by the handler ruling its condition out.
                if let StepUp::When(condition) = row.step_up {
                    let ruled_out = ask(&never).await.expect("the gate").confirm(facts.rules_out(condition));
                    assert!(ruled_out.is_ok(), "{who}");
                }
            }
        }

        // A tenant the path does not name, or names badly, is no tenant: `404`, even for a super_admin.
        let admin = signed(world, &world.session(&cast.admin).await).await;
        let see = TABLE[0].action;
        for not_a_tenant in [None, Some("not-a-uuid"), Some(""), Some("00000000-0000-4000-8000-000000000000")] {
            let outcome = authorize(world.state(), admin.clone(), see, not_a_tenant).await;
            assert_eq!(outcome.err(), Some(Refusal::NotFound), "{not_a_tenant:?}");
        }
        // The outsider's own tenant is theirs.
        let outsider = signed(world, &world.session(&cast.outsider).await).await;
        assert!(authorize(world.state(), outsider, see, Some(cast.tenant_b.as_str())).await.is_ok());
        owned.stop().await;
    });
}

/// The refusals a route's gate makes. An answer that is none of these came from the handler.
const GATE_REFUSALS: [&str; 4] = ["unauthenticated", "not_found", "permission_denied", "step_up_required"];

fn method_of(verb: Verb) -> &'static str {
    match verb {
        Verb::Get => "GET",
        Verb::Post => "POST",
        Verb::Put => "PUT",
        Verb::Patch => "PATCH",
        Verb::Delete => "DELETE",
    }
}

#[test]
fn mt_80_every_route_is_behind_the_row_it_names() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            operator_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let cast = Cast::assemble(world).await;
        let parameter = format!("{{{TENANT_PARAMETER}}}");
        // A route that names an operator names one who exists, so that its handler's answer is its own and
        // not the `404` of nobody. A passkey deletion names no passkey, so it changes nothing when allowed;
        // the gate of an own-account route never answers `not_found` itself. A site and an already-revoked
        // enrollment token referencing it exist in tenant A without adding tenant audit entries, so site
        // reads return `200`, `DELETE .../sites/{site_id}` returns `409` (in use) without deleting it, and
        // `POST .../revoke` is a `200` no-op that writes no audit entry.
        let fixture_site = new_id().expect("a site id");
        let fixture_token = new_id().expect("a token id");
        let fixture_device = new_id().expect("a device id");
        let fixture_script = new_id().expect("a script id");
        let fixture_version = new_id().expect("a version id");
        let fixture_global_script = new_id().expect("a global script id");
        let fixture_global_version = new_id().expect("a global version id");
        let fixture_job = new_id().expect("a job id");
        let fixture_tag = new_id().expect("a tag id");
        let fixture_policy = new_id().expect("a policy id");
        let fixture_assignment = new_id().expect("an assignment id");
        let fixture_alert = new_id().expect("an alert id");
        let fixture_alert_route = new_id().expect("an alert route id");
        // Disabled, so `POST .../disable` changes nothing and writes no audit entry.
        let fixture_rule = new_id().expect("a rule id");
        {
            let scope = TenantScope::for_operator(&world.db, &cast.admin.id, &cast.tenant_a)
                .await
                .expect("lookup")
                .expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            let now_ms = world.now_ms();
            tx.create_site(&fixture_site, "Walk Fixture Site", now_ms, 500).await.expect("fixture site");
            tx.commit().await.expect("commit fixture site");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            tx.create_enrollment_token(
                &NewEnrollmentToken {
                    id: fixture_token.clone(),
                    site: fixture_site.clone(),
                    token_sha256: [0x33; 32],
                    max_uses: 1,
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                    expires_ms: now_ms + 86_400_000,
                },
                1_000,
            )
            .await
            .expect("fixture token");
            tx.revoke_enrollment_token(&fixture_token, now_ms).await.expect("revoke fixture token");
            tx.commit().await.expect("commit fixture token");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            assert!(
                tx.insert_device(&NewDevice {
                    id: fixture_device.clone(),
                    site: fixture_site.clone(),
                    public_key: [0x44; 32],
                    enrollment_token: Some(fixture_token.clone()),
                    enrolled_ms: now_ms,
                    hostname: Some("walk-fixture-device".to_owned()),
                    os_family: Some(OsFamily::Linux),
                    os_version: None,
                    arch: None,
                    agent_version: None,
                })
                .await
                .expect("insert fixture device")
            );
            tx.commit().await.expect("commit fixture device");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.create_tenant_script(
                &NewScript {
                    id: fixture_script.clone(),
                    name: "Walk Fixture Script".to_owned(),
                    description: String::new(),
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                },
                &NewScriptVersion {
                    id: fixture_version.clone(),
                    interpreter: Interpreter::Bash,
                    body: "echo walk".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 262_144,
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                },
            )
            .await
            .expect("fixture script");
            tx.commit().await.expect("commit fixture script");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.enqueue_job(&NewJob {
                id: fixture_job.clone(),
                device: fixture_device.clone(),
                author: cast.admin.id.clone(),
                tenant_script_version: None,
                global_script_version: None,
                interpreter: Interpreter::Bash,
                body: "echo adhoc".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: 60,
                output_cap_bytes: 262_144,
                created_ms: now_ms,
                expires_ms: now_ms + 86_400_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("fixture job");
            tx.commit().await.expect("commit fixture job");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.revoke_device(&fixture_device, now_ms).await.expect("revoke fixture device");
            tx.commit().await.expect("commit revoked fixture device");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            tx.create_tag(&fixture_tag, "Walk Fixture Tag", 10, now_ms, 500).await.expect("fixture tag");
            tx.create_policy(&fixture_policy, "defender", "Walk Fixture Policy", "{}", &cast.admin.id, now_ms)
                .await
                .expect("fixture policy");
            tx.assign_policy(
                &fixture_assignment,
                &fixture_policy,
                "defender",
                &PolicyTarget::Tag(fixture_tag.clone()),
                &cast.admin.id,
                now_ms,
            )
            .await
            .expect("fixture assignment");
            tx.commit().await.expect("commit fixture policy and tag");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            let open_ev = ownrmm_proto::alert::alert_event_id(&cast.tenant_a, &fixture_alert, 1);
            tx.apply_alert_transition(
                &ownrmm_db::AlertTransitionWrite::Open {
                    alert_id: fixture_alert.clone(),
                    device_id: None,
                    site_id: Some(fixture_site.clone()),
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:walk:{fixture_alert}"),
                    severity: ownrmm_proto::alert::AlertSeverity::Warning,
                    title: "Walk Fixture Alert".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(now_ms),
                },
                &[ownrmm_db::AlertEventWrite {
                    id: open_ev,
                    alert_id: fixture_alert.clone(),
                    seq: 1,
                    event_kind: ownrmm_proto::alert::AlertEventKind::Opened,
                    state_after: ownrmm_proto::alert::AlertState::Open,
                    severity: ownrmm_proto::alert::AlertSeverity::Warning,
                    flapping: false,
                    suppressed: false,
                    actor_kind: ownrmm_proto::alert::AlertActorKind::System,
                    actor_id: None,
                    detail_json: "{}".to_owned(),
                    occurred_ms: now_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                now_ms,
            )
            .await
            .expect("fixture alert");
            tx.commit().await.expect("commit fixture alert");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            tx.create_alert_route(&ownrmm_db::NewAlertRoute {
                id: fixture_alert_route.clone(),
                name: "Walk Fixture Alert Route".to_owned(),
                channel: ownrmm_proto::alert::AlertChannel::Webhook,
                min_severity: ownrmm_proto::alert::AlertSeverity::Warning,
                enabled: false,
                config_json: r#"{"url":"https://hooks.example.com/walk"}"#.to_owned(),
                secret_sealed: None,
                updated_ms: now_ms,
            })
            .await
            .expect("fixture alert route");
            tx.commit().await.expect("commit fixture alert route");

            // Its version is one of its own, so that the walk's other fixture stays unapproved.
            let (rule_script, rule_version) = (new_id().expect("a script id"), new_id().expect("a version id"));
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.create_tenant_script(
                &NewScript {
                    id: rule_script,
                    name: "Walk Fixture Rule Script".to_owned(),
                    description: String::new(),
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                },
                &NewScriptVersion {
                    id: rule_version.clone(),
                    interpreter: Interpreter::Bash,
                    body: "echo rule".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 262_144,
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                },
            )
            .await
            .expect("fixture rule script");
            tx.commit().await.expect("commit fixture rule script");
            world.database.approve_script_version(&rule_version, &cast.admin.id).await;
            world.database.insert_disabled_rule(&cast.tenant_a, &fixture_rule, &rule_version, &cast.admin.id).await;

            let mut ptx = PlatformTx::begin(&world.db).await.expect("ptx");
            ptx.create_global_script(
                &NewScript {
                    id: fixture_global_script.clone(),
                    name: "Walk Fixture Global Script".to_owned(),
                    description: String::new(),
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                },
                &NewScriptVersion {
                    id: fixture_global_version.clone(),
                    interpreter: Interpreter::Bash,
                    body: "echo global walk".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 262_144,
                    created_by: cast.admin.id.clone(),
                    created_ms: now_ms,
                },
            )
            .await
            .expect("fixture global script");
            ptx.commit().await.expect("commit fixture global script");
        }
        let operator = format!("{{{}}}", crate::operators::OPERATOR_PARAMETER);
        let passkey = format!("{{{}}}", crate::account::PASSKEY_PARAMETER);
        let site = format!("{{{}}}", crate::sites::SITE_PARAMETER);
        let token = format!("{{{}}}", crate::enrollment_tokens::TOKEN_PARAMETER);
        let device = format!("{{{}}}", crate::devices::DEVICE_PARAMETER);
        let script = format!("{{{}}}", crate::library::SCRIPT_PARAMETER);
        let version = format!("{{{}}}", crate::library::VERSION_PARAMETER);
        let job = format!("{{{}}}", crate::jobs::JOB_PARAMETER);
        let section = format!("{{{}}}", crate::inventory::SECTION_PARAMETER);
        let policy = format!("{{{}}}", crate::policy_api::POLICY_PARAMETER);
        let assignment = format!("{{{}}}", crate::policy_api::ASSIGNMENT_PARAMETER);
        let tag = format!("{{{}}}", crate::policy_api::TAG_PARAMETER);
        let family = format!("{{{}}}", crate::policy_api::FAMILY_PARAMETER);
        let alert = format!("{{{}}}", crate::alerts::ALERT_PARAMETER);
        let alert_route = format!("{{{}}}", crate::alert_routes::ROUTE_PARAMETER);
        let rule = format!("{{{}}}", crate::rules::RULE_PARAMETER);
        let signing = format!("{{{}}}", crate::signing::REQUEST_PARAMETER);
        let decision = format!("{{{}}}", crate::update_decisions::DECISION_PARAMETER);
        let mut gated: Vec<_> = operator_routes()
            .into_iter()
            .filter(|route| route.access != Access::Open)
            .map(|route| {
                let is_global_script = route.path == "/api/v1/scripts" || route.path.starts_with("/api/v1/scripts/");
                let script_id = if is_global_script { &fixture_global_script } else { &fixture_script };
                let version_id = if is_global_script { &fixture_global_version } else { &fixture_version };
                let path = route
                    .path
                    .replace(&parameter, cast.tenant_a.as_str())
                    .replace(&operator, cast.auditor.id.as_str())
                    .replace(&passkey, "00000000-0000-4000-8000-000000000000")
                    .replace(&site, fixture_site.as_str())
                    .replace(&token, fixture_token.as_str())
                    .replace(&device, fixture_device.as_str())
                    .replace(&script, script_id.as_str())
                    .replace(&version, version_id.as_str())
                    .replace(&job, fixture_job.as_str())
                    .replace(&section, "hardware")
                    .replace(&policy, fixture_policy.as_str())
                    .replace(&assignment, fixture_assignment.as_str())
                    .replace(&tag, fixture_tag.as_str())
                    .replace(&family, "defender")
                    .replace(&alert, fixture_alert.as_str())
                    .replace(&alert_route, fixture_alert_route.as_str())
                    .replace(&rule, fixture_rule.as_str())
                    .replace(&signing, "00000000-0000-4000-8000-000000000000")
                    .replace(&decision, "00000000-0000-4000-8000-000000000000")
                    .replace("{rollout_id}", "00000000-0000-4000-8000-000000000000");
                (method_of(route.verb), path, route.access)
            })
            .collect();
        assert!(gated.iter().all(|(_, path, _)| !path.contains('{')), "a path parameter the walk does not fill");
        // Signing out ends the session the walk is made with, so it is walked last.
        gated.sort_by_key(|(method, path, _)| (*method, path.as_str()) == ("DELETE", "/api/v1/session"));
        assert!(gated.len() >= 9, "the routes of P1.2 are in the table");
        let ask = |method: &'static str, path: String, cookie: Option<String>| async move {
            // A body no credential-mutating, archiving or cancelling handler accepts, so that no credential,
            // tenant, script, job, policy, assignment, tag or audit entry is changed by a request that gets
            // through the gate (beginning a ceremony accepts `{}` and changes none; `/archive` and `/cancel`
            // take `EmptyRequest` so an unexpected member returns `400` after the gate; `DELETE` on
            // `/policy-assignments/` or `/tags/` carries an unexpected query parameter so the query parser
            // returns `400` after the gate instead of deleting fixtures mid-walk).
            let path = if method == "DELETE"
                && ["/policy-assignments/", "/tags/", "/alert-routes/", "/rules/"]
                    .iter()
                    .any(|part| path.contains(part))
            {
                format!("{path}?unexpected=1")
            } else {
                path
            };
            let body = if method == "GET" {
                None
            } else if path.ends_with("/archive")
                || path.ends_with("/cancel")
                || path.ends_with("/acknowledge")
                || path.ends_with("/test")
                || (path.contains("/signing-requests/") && (path.ends_with("/run") || path.ends_with("/apply")))
            {
                Some(r#"{"unexpected":true}"#)
            } else {
                Some("{}")
            };
            let reply = world.call(method, &path, cookie.as_deref(), body).await;
            let code = if reply.status >= 400 { error_code(&reply) } else { String::new() };
            (reply.status, code)
        };

        // Nobody: every route but the health check and the sign-in itself asks who is calling.
        for (method, path, _) in &gated {
            assert_eq!(ask(method, path.clone(), None).await, (401, "unauthenticated".to_owned()), "{method} {path}");
        }

        for stale in [false, true] {
            for (account, role_in_a) in cast.members() {
                let cookie = world.session(account).await;
                if stale {
                    world.wall().advance_ms(300_000);
                }
                for (method, path, access) in &gated {
                    let who = format!("{method} {path} as {} (stale proof: {stale})", account.email);
                    let (status, code) = ask(method, path.clone(), Some(cookie.clone())).await;
                    let Access::Action(action) = access else {
                        // Global script library read routes sit behind `Access::Session` and resolve
                        // `Action::ReadScriptText` across the operator's active tenant roles (MT-37, MT-70):
                        // `auditor` is refused on all four, `technician` is refused on the unapproved
                        // version detail, and `super_admin` / `tenant_admin` (including `outsider`, who is
                        // `tenant_admin` in tenant B) get `200`.
                        if path == "/api/v1/scripts" || path.starts_with("/api/v1/scripts/") {
                            let is_version_detail = path.ends_with(&format!("/versions/{fixture_global_version}"));
                            match role_in_a {
                                Some(Role::Auditor) => {
                                    assert_eq!((status, code.as_str()), (403, "permission_denied"), "{who}");
                                }
                                Some(Role::Technician) if is_version_detail => {
                                    assert_eq!((status, code.as_str()), (403, "permission_denied"), "{who}");
                                }
                                _ => assert_eq!(status, 200, "{who}: {status} {code}"),
                            }
                            continue;
                        }
                        // A route of the operator's own session: any signed-in operator reaches its handler.
                        assert!(!GATE_REFUSALS.contains(&code.as_str()), "{who}: {status} {code}");
                        continue;
                    };
                    let row = action.row();
                    let role = match (row.section, role_in_a) {
                        (Section::Tenant, None) => {
                            // MT-65: `404`, never `403`.
                            assert_eq!((status, code.as_str()), (404, "not_found"), "{who}");
                            continue;
                        }
                        (Section::Tenant, Some(role)) => role,
                        _ => role_outside_a_tenant(account.id == cast.admin.id),
                    };
                    match row.grant(role) {
                        Grant::No => assert_eq!((status, code.as_str()), (403, "permission_denied"), "{who}"),
                        Grant::Yes
                            if stale
                                && (row.step_up == StepUp::Always
                                    || (*method == "POST" && path.ends_with("/enrollment-tokens"))
                                    || (*method == "PUT"
                                        && (path.ends_with("/signing")
                                            || path.ends_with("/signed-mode")
                                            || path.ends_with("/protection-exceptions")))
                                    || (*method == "POST"
                                        && (path.ends_with("/policy-statement")
                                            || (path.contains("/protection-exceptions/signing-requests/")
                                                && path.ends_with("/apply"))
                                            || (path.contains("/policy-statement/signing-requests/")
                                                && path.ends_with("/apply"))))
                                    || (*method == "POST" && path.contains("/trust-changes"))
                                    || (*method == "POST"
                                        && path.starts_with("/api/v1/agent-rollouts")
                                        && !["/preview", "/pause", "/end"]
                                            .iter()
                                            .any(|held| path.ends_with(held)))
                                    || (*action == Action::EditGlobalLibraryAndPolicy
                                        && (path == "/api/v1/scripts" || path.starts_with("/api/v1/scripts/")))) =>
                        {
                            assert_eq!((status, code.as_str()), (403, "step_up_required"), "{who}");
                        }
                        // Allowed by the gate: the handler answers, and its answer is not the gate's. Only
                        // a tenant route's gate answers `not_found` (MT-65); a non-tenant route's `404`
                        // comes from its handler.
                        Grant::Yes => {
                            // A signing request lives in memory, and nobody has one here: its handler says so.
                            if *method == "GET" && path.contains("/signing-requests/") {
                                assert_eq!((status, code.as_str()), (404, "not_found"), "{who}");
                                continue;
                            }
                            let refused_by_gate = if row.section == Section::Tenant {
                                GATE_REFUSALS.contains(&code.as_str())
                            } else {
                                matches!(code.as_str(), "unauthenticated" | "permission_denied" | "step_up_required")
                            };
                            assert!(!refused_by_gate, "{who}: {status} {code}");
                        }
                        // The gate asks for the proof before the handler looks at the condition (MT-159, item 1).
                        Grant::When(_) if stale && row.step_up == StepUp::Always => {
                            assert_eq!((status, code.as_str()), (403, "step_up_required"), "{who}");
                        }
                        Grant::When(_) => {
                            // Script list/metadata/approved-version-list routes return 200 (filtering out
                            // unapproved script text) for technicians, while unapproved version detail and
                            // ad-hoc job output return 403 permission_denied.
                            let metadata_or_filtered_list = *method == "GET"
                                && (path.ends_with("/scripts")
                                    || path.ends_with(&format!("/scripts/{fixture_script}"))
                                    || path.ends_with(&format!("/scripts/{fixture_script}/versions")));
                            if metadata_or_filtered_list {
                                assert_eq!(status, 200, "{who}: {status} {code}");
                            } else {
                                assert_eq!((status, code.as_str()), (403, "permission_denied"), "{who}");
                            }
                        }
                    }
                }
            }
        }

        // The same tenant route with a tenant that does not exist, as a super_admin: the same `404`.
        let cookie = world.session(&cast.admin).await;
        let nowhere = "/api/v1/tenants/00000000-0000-4000-8000-000000000000".to_owned();
        assert_eq!(ask("GET", nowhere, Some(cookie.clone())).await, (404, "not_found".to_owned()));
        assert_eq!(ask("GET", "/api/v1/tenants/not-a-uuid".to_owned(), Some(cookie)).await.0, 404);

        // Nothing the walk did changed anything: beside the fixtures' two tenants, the platform's chain holds
        // sign-ins, the ten sign-outs that ended each walk, and the twelve `super_admin.view` entries from
        // `GET /api/v1/tenants`, `GET /api/v1/fleet/devices`, `GET /api/v1/fleet/compliance/defender`,
        // `GET /api/v1/fleet/alerts`, `GET /api/v1/patch-compliance/*`, and `GET /api/v1/backups/*`
        // (once each per `super_admin` session), and tenant A's holds its first entry alone.
        let platform = world.platform_audit().await;
        let platform = actions(&platform);
        let other: Vec<_> = platform
            .iter()
            .filter(|action| !action.starts_with("operator.sign_") && **action != "super_admin.view")
            .collect();
        assert_eq!(other, [&"tenant.create", &"tenant.create"]);
        assert_eq!(platform.iter().filter(|action| **action == "super_admin.view").count(), 12);
        assert_eq!(platform.iter().filter(|action| **action == "operator.sign_out").count(), 10);
        assert_eq!(actions(&world.tenant_audit(&cast.tenant_a, &cast.admin).await), ["tenant.create"]);
        owned.stop().await;
    });
}

#[test]
fn mt_72_each_change_leaves_exactly_one_audit_entry_in_the_right_chain_and_a_refusal_leaves_none() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let cast = Cast::assemble(world).await;
        let roles = format!("/api/v1/tenants/{}/roles", cast.tenant_a);
        let newcomer = world.operator("newcomer", false).await;
        let set = |cookie: &str, email: &str, role: Option<&str>| {
            let body = serde_json::json!({ "email": email, "role": role }).to_string();
            let (cookie, roles) = (cookie.to_owned(), roles.clone());
            async move { world.call("PUT", &roles, Some(&cookie), Some(&body)).await }
        };
        let tenant_chain = || async { world.tenant_audit(&cast.tenant_a, &cast.admin).await };
        let sign_ins_aside = |entries: Vec<ownrmm_proto::audit::StoredEntry>| -> Vec<String> {
            entries
                .iter()
                .map(|stored| stored.entry.action.clone())
                .filter(|action| !action.starts_with("operator.sign_in") && action != "operator.step_up")
                .collect()
        };

        // Creating a tenant: one entry in the platform's chain, and the first entry of the tenant's own.
        assert_eq!(sign_ins_aside(world.platform_audit().await), ["tenant.create", "tenant.create"]);
        let created = tenant_chain().await;
        assert_eq!(actions(&created), ["tenant.create"]);
        assert_eq!(created[0].entry.actor, AuditActor::Operator(cast.admin.id.clone()));
        assert_eq!(detail_of(&created[0], "name"), Some("Tenant A"));
        // Refused: a tenant_admin creates no tenant, a bad name creates none, and neither leaves an entry.
        let ta = world.session(&cast.tenant_admin).await;
        let reply = world.call("POST", "/api/v1/tenants", Some(&ta), Some(r#"{"name":"Mine"}"#)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "permission_denied"));
        let admin = world.session(&cast.admin).await;
        for bad in [r#"{"name":""}"#, r#"{"name":" padded "}"#, r#"{}"#, r#"{"name":"x","extra":1}"#] {
            assert_eq!(world.call("POST", "/api/v1/tenants", Some(&admin), Some(bad)).await.status, 400, "{bad}");
        }
        assert_eq!(sign_ins_aside(world.platform_audit().await), ["tenant.create", "tenant.create"]);

        // Giving a role: one entry in the tenant's chain, none in the platform's, and it takes effect at once.
        let newcomer_cookie = world.session(&newcomer).await;
        let tenant_path = format!("/api/v1/tenants/{}", cast.tenant_a);
        assert_eq!(world.call("GET", &tenant_path, Some(&newcomer_cookie), None).await.status, 404);
        let given = set(&ta, &newcomer.email, Some("auditor")).await;
        assert_eq!((given.status, given.body.len()), (204, 0));
        let chain = tenant_chain().await;
        assert_eq!(actions(&chain), ["tenant.create", "tenant.role_give"]);
        let entry = &chain[1];
        assert_eq!(entry.entry.actor, AuditActor::Operator(cast.tenant_admin.id.clone()));
        assert_eq!(entry.entry.target, Some(("operator".to_owned(), Some(newcomer.id.clone()))));
        assert_eq!((detail_of(entry, "role"), detail_of(entry, "previous")), (Some("auditor"), None));
        let reply = world.call("GET", &tenant_path, Some(&newcomer_cookie), None).await;
        assert_eq!(reply.status, 200);
        let seen: TenantInfo = serde_json::from_slice(&reply.body).expect("a tenant");
        assert_eq!(
            (seen.name.as_str(), seen.role, seen.archived),
            ("Tenant A", ownrmm_proto::api::Role::Auditor, false)
        );
        let me: SessionInfo =
            serde_json::from_slice(&world.call("GET", "/api/v1/session", Some(&newcomer_cookie), None).await.body)
                .expect("info");
        assert_eq!(me.tenants.len(), 1);
        assert_eq!(
            (me.tenants[0].tenant_id.clone(), me.tenants[0].role),
            (cast.tenant_a.clone(), ownrmm_proto::api::Role::Auditor)
        );

        // The same role again changes nothing and writes nothing. Another role is one entry, with the old one.
        assert_eq!(set(&ta, &newcomer.email, Some("auditor")).await.status, 204);
        assert_eq!(tenant_chain().await.len(), 2);
        assert_eq!(set(&ta, "NEWCOMER@example.test", Some("technician")).await.status, 204);
        let chain = tenant_chain().await;
        assert_eq!(actions(&chain), ["tenant.create", "tenant.role_give", "tenant.role_give"]);
        assert_eq!(
            (detail_of(&chain[2], "role"), detail_of(&chain[2], "previous")),
            (Some("technician"), Some("auditor"))
        );

        // MT-87: an address nobody signs in with gets the same answer, byte for byte, and writes nothing.
        // The two are answered in different seconds on purpose. The transport's time is the one header the
        // server's code does not write, and the comparison sets it itself (`client::same_answer`).
        client::second_after(given.date().expect("a valid date")).await;
        let nobody = set(&ta, "nobody@example.test", Some("auditor")).await;
        assert!(nobody.date().expect("a valid date") > given.date().expect("a valid date"));
        assert_ne!(nobody.headers, given.headers);
        assert_eq!(client::same_answer(&nobody, &given), Ok(()));
        assert_eq!((nobody.status, nobody.body.len()), (204, 0));
        assert_eq!(set(&ta, "nobody@example.test", None).await.status, 204);
        assert_eq!(tenant_chain().await.len(), 3);

        // Refused, each leaving nothing: a role that is no tenant's to give, an address that is not one, a
        // technician, an auditor, an operator of another tenant, and nobody at all.
        for (body, status) in [
            (serde_json::json!({ "email": newcomer.email, "role": "super_admin" }), 400),
            (serde_json::json!({ "email": newcomer.email, "role": "owner" }), 400),
            (serde_json::json!({ "email": "not an address", "role": "auditor" }), 400),
            (serde_json::json!({ "email": newcomer.email }), 400),
        ] {
            let reply = world.call("PUT", &roles, Some(&ta), Some(&body.to_string())).await;
            assert_eq!(reply.status, status, "{body}");
        }
        for (account, status, code) in [
            (&cast.technician, 403, "permission_denied"),
            (&cast.auditor, 403, "permission_denied"),
            (&cast.outsider, 404, "not_found"),
        ] {
            let cookie = world.session(account).await;
            let reply = set(&cookie, &newcomer.email, Some("tenant_admin")).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (status, code), "{}", account.email);
        }
        let reply =
            world.call("PUT", &roles, None, Some(r#"{"email":"newcomer@example.test","role":"tenant_admin"}"#)).await;
        assert_eq!(reply.status, 401);
        assert_eq!(tenant_chain().await.len(), 3);

        // MT-67: giving a role needs a proof made in the last five minutes by the session that gives it.
        world.wall().advance_ms(300_000);
        let reply = set(&ta, &newcomer.email, Some("tenant_admin")).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_required"));
        // Another session of the same operator proves it: that does nothing for this one.
        let second = world.session(&cast.tenant_admin).await;
        assert_eq!(set(&ta, &newcomer.email, Some("tenant_admin")).await.status, 403);
        // A wrong code is no proof, and is itself recorded.
        let wrong = serde_json::json!({ "totp": "000000" }).to_string();
        let right_now = world.code(&cast.tenant_admin);
        let wrong = if right_now == "000000" { wrong.replace("000000", "000001") } else { wrong };
        let reply = world.call("POST", "/api/v1/session/step-up", Some(&ta), Some(&wrong)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_failed"));
        assert_eq!(set(&ta, &newcomer.email, Some("tenant_admin")).await.status, 403);
        // The code that signed the second session in was spent there: it proves nothing a second time.
        let spent = serde_json::json!({ "totp": right_now }).to_string();
        let reply = world.call("POST", "/api/v1/session/step-up", Some(&ta), Some(&spent)).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_failed"));
        assert_eq!(tenant_chain().await.len(), 3, "nothing was changed by any of it");
        // A third session of the same operator, which has proved nothing, exists before the proof is made.
        let unproved = session_without_proof(world, &cast.tenant_admin, 0x71).await;
        // This session's own proof, with a code of its own.
        let proof = serde_json::json!({ "totp": world.next_code(&cast.tenant_admin) }).to_string();
        let reply = world.call("POST", "/api/v1/session/step-up", Some(&ta), Some(&proof)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let proved: SessionInfo = serde_json::from_slice(&reply.body).expect("info");
        assert!(proved.step_up_until_ms.is_some_and(|until| until > world.now_ms() + 299_000));
        assert!(reply.header("set-cookie").is_none(), "a step-up keeps the session's token");
        // The proof is this session's and no other's: a session of the same operator that proved nothing is
        // still refused after it.
        let reply = set(&unproved, &newcomer.email, None).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "step_up_required"));
        assert_eq!(set(&second, &newcomer.email, None).await.status, 204);
        assert_eq!(set(&ta, &newcomer.email, None).await.status, 204);
        let chain = tenant_chain().await;
        assert_eq!(actions(&chain), ["tenant.create", "tenant.role_give", "tenant.role_give", "tenant.role_remove"]);
        assert_eq!(detail_of(&chain[3], "role"), Some("technician"));
        // Removed: the newcomer's next request finds no tenant.
        assert_eq!(world.call("GET", &tenant_path, Some(&newcomer_cookie), None).await.status, 404);
        // The step-ups, failed and made, are the platform's events and the operator's own.
        let platform = world.platform_audit().await;
        let step_ups: Vec<_> =
            platform.iter().filter(|stored| stored.entry.action.starts_with("operator.step_up")).collect();
        assert_eq!(
            step_ups.iter().map(|stored| stored.entry.action.as_str()).collect::<Vec<_>>(),
            ["operator.step_up_failed", "operator.step_up_failed", "operator.step_up"]
        );
        assert!(step_ups.iter().all(|stored| stored.entry.actor == AuditActor::Operator(cast.tenant_admin.id.clone())));

        // MT-48: the tenant's chain is read by its tenant_admin, its auditor and a super_admin, and the
        // platform's by a super_admin alone.
        let audit_path = format!("/api/v1/tenants/{}/audit", cast.tenant_a);
        for (account, status) in [
            (&cast.admin, 200),
            (&cast.tenant_admin, 200),
            (&cast.auditor, 200),
            (&cast.technician, 403),
            (&cast.outsider, 404),
        ] {
            let cookie = world.session(account).await;
            let reply = world.call("GET", &audit_path, Some(&cookie), None).await;
            assert_eq!(reply.status, status, "{} reads the tenant's audit log", account.email);
            let platform_status = world.call("GET", "/api/v1/audit", Some(&cookie), None).await.status;
            assert_eq!(platform_status, if account.id == cast.admin.id { 200 } else { 403 }, "{}", account.email);
            if status == 200 {
                let page: Page<AuditEvent> = serde_json::from_slice(&reply.body).expect("a page");
                assert_eq!(page.items.len(), 4);
                assert_eq!(page.next_cursor, None);
                assert_eq!((page.items[0].seq, page.items[0].action.as_str()), (1, "tenant.create"));
                assert_eq!(page.items[3].detail, serde_json::json!({ "role": "technician" }));
                assert_eq!(page.items[3].entry_hash.len(), 64);
            }
        }
        // A page starts after a position, and a position written badly is refused.
        let auditor = world.session(&cast.auditor).await;
        let reply = world.call("GET", &format!("{audit_path}?after=3"), Some(&auditor), None).await;
        let page: Page<AuditEvent> = serde_json::from_slice(&reply.body).expect("a page");
        assert_eq!(page.items.iter().map(|event| event.seq).collect::<Vec<_>>(), [4]);
        assert_eq!(world.call("GET", &format!("{audit_path}?after=x"), Some(&auditor), None).await.status, 400);
        // The platform's chain is longer than a page here: the cursor leads to the rest.
        let admin = world.session(&cast.admin).await;
        for _ in 0..101 {
            let wrong = r#"{"email":"nobody@example.test","password":"not a password at all","totp":"000000"}"#;
            assert_eq!(world.call("POST", "/api/v1/session", None, Some(wrong)).await.status, 401);
        }
        let total = world.platform_audit().await.len();
        assert!((101..200).contains(&total), "{total}");
        let reply = world.call("GET", "/api/v1/audit", Some(&admin), None).await;
        let first: Page<AuditEvent> = serde_json::from_slice(&reply.body).expect("a page");
        assert_eq!((first.items.len(), first.next_cursor.as_deref()), (100, Some("100")));
        let reply = world.call("GET", "/api/v1/audit?after=100", Some(&admin), None).await;
        let second: Page<AuditEvent> = serde_json::from_slice(&reply.body).expect("a page");
        assert_eq!(second.items.first().map(|event| event.seq), Some(101));
        assert_eq!(first.items.len() + second.items.len(), total);

        // Every chain the test wrote verifies end to end.
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("a verifier");
        assert_eq!(reports.len(), 3);
        assert!(reports.iter().all(|report| report.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

/// P1.2b integration proofs: valid-resource table-driven walk over every route in `operator_routes()`,
/// exact open allowlist and authentication protocol tests, conditional-row real-socket proofs, and exact
/// audit chain deltas and state changes (MT-64 to MT-80, MT-95, MT-98; OA-70, OA-75, OA-76, OA-87, OA-91).
mod integration {
    use std::collections::BTreeSet;

    use axum::Extension;
    use axum::extract::Request as AxumRequest;
    use axum::http::StatusCode;
    use axum::response::Response;
    use ownrmm_db::credentials::TotpSeed;
    use ownrmm_db::maintenance::verify_audit_chains;
    use ownrmm_db::platform::{NewSession, NewSetupToken, PlatformTx};
    use ownrmm_db::{Hold, NewDevice, Role, TenantScope};
    use ownrmm_proto::api::{
        AccountFactors, ArchivedTenant, AuditEvent, CancelJobResponse, CreatedEnrollmentToken, CreatedJobs,
        CreatedOperator, CreatedScript, DeviceEffectivePolicy, DeviceInfo, DevicePlacementInfo,
        DevicePlacementResponse, EnrollmentTokenInfo, GlobalPolicyInfo, GlobalPolicyPreviewResponse,
        GlobalPolicyUpdateResponse, IssuedSetupToken, JobInfo, JobOutputPage, JobOutputStreamFrame, JobSummary,
        OPERATOR_STREAM_SUBPROTOCOL, OperatorInfo, OsFamily, Page, PasskeyAlgorithm, PasskeyInfo, PendingTotp,
        PolicyAssignmentInfo, PolicyAssignmentResponse, PolicyInfo, PolicyPreviewResponse, PolicySummary,
        PolicyUpdateResponse, ScriptInfo, ScriptLibrary, ScriptVersionInfo, SessionInfo, SiteInfo, TagInfo,
        TagUpdateResponse, TenantInfo, TenantSummary,
    };
    use ownrmm_proto::audit::{AuditActor, StoredEntry};
    use ownrmm_proto::encoding::{Id, b64_encode, sha256};
    use ownrmm_proto::json::Value;
    use serde_json::json;

    use super::super::authenticator::{Authenticator, Fault};
    use super::super::channel::TestWsClient;
    use super::super::world::{Account, World, actions, cookie_of};
    use super::super::*;
    use super::Cast;
    use crate::access::{Access, Granted};
    use crate::authz::{Action, Condition, Facts, Grant, Section, StepUp, role_outside_a_tenant};
    use crate::ceremony::COOKIE_NAME as CEREMONY_COOKIE;
    use crate::entropy::{new_id, random_bytes};
    use crate::ratelimit::Rule;
    use crate::respond;
    use crate::routes::{Verb, operator_routes, route};
    use crate::session::Token;

    const MINUTE: u64 = 60_000;
    const PROOF_WINDOW_MS: u64 = 300_000;

    /// Bounds with generous per-client and setup rate limits so exhaustive walks test authorization and
    /// audit accounting rather than per-IP rate limit windows (which have their own dedicated tests),
    /// while keeping production's `health_timeout` so `GET /healthz` does not flake under load (AGENTS.md §9).
    fn walk_bounds() -> Bounds {
        let roomy = Rule { limit: 100_000, window_ms: 60_000 };
        Bounds {
            health_timeout: Bounds::default().health_timeout,
            operator_requests: roomy,
            setup_requests: roomy,
            outbound_test_send_rate: roomy,
            ..roomy_bounds()
        }
    }

    /// Reads every entry of the platform audit chain without truncating at a single page.
    async fn all_platform_audit(world: &World) -> Vec<StoredEntry> {
        let mut out = Vec::new();
        let mut after = 0_u64;
        loop {
            let mut tx = PlatformTx::begin(&world.db).await.expect("a platform tx");
            let page = tx.audit_entries(after, 500).await.expect("platform entries");
            let count = page.len();
            if let Some(last) = page.last() {
                after = last.entry.seq;
            }
            out.extend(page);
            if count < 500 {
                break;
            }
        }
        out
    }

    /// Reads every entry of a tenant's audit chain without truncating at a single page.
    async fn all_tenant_audit(world: &World, tenant: &Id, reader: &Account) -> Vec<StoredEntry> {
        let mut out = Vec::new();
        let mut after = 0_u64;
        loop {
            let scope = TenantScope::for_operator(&world.db, &reader.id, tenant)
                .await
                .expect("scope lookup")
                .expect("a tenant scope");
            let mut tx = scope.begin(&world.db).await.expect("a tenant tx");
            let page = tx.audit_entries(after, 500).await.expect("tenant entries");
            let count = page.len();
            if let Some(last) = page.last() {
                after = last.entry.seq;
            }
            out.extend(page);
            if count < 500 {
                break;
            }
        }
        out
    }

    /// Tracks the platform audit chain and tenant A's audit chain so every single HTTP call asserts the
    /// exact entries added to each chain (MT-72, MT-98, OA-91).
    struct AuditCursor {
        platform_len: usize,
        tenant_a_len: usize,
    }

    impl AuditCursor {
        async fn start(world: &World, tenant_a: &Id, admin: &Account) -> Self {
            Self {
                platform_len: all_platform_audit(world).await.len(),
                tenant_a_len: all_tenant_audit(world, tenant_a, admin).await.len(),
            }
        }

        async fn sync(&mut self, world: &World, tenant_a: &Id, admin: &Account) {
            self.platform_len = all_platform_audit(world).await.len();
            self.tenant_a_len = all_tenant_audit(world, tenant_a, admin).await.len();
        }

        async fn delta(
            &mut self,
            world: &World,
            tenant_a: &Id,
            admin: &Account,
        ) -> (Vec<StoredEntry>, Vec<StoredEntry>) {
            let platform = all_platform_audit(world).await;
            let tenant_a_entries = all_tenant_audit(world, tenant_a, admin).await;
            assert!(platform.len() >= self.platform_len, "platform audit chain shrank");
            assert!(tenant_a_entries.len() >= self.tenant_a_len, "tenant audit chain shrank");
            let p_delta = platform[self.platform_len..].to_vec();
            // The rule worker writes its own entries once a minute, whoever is walking: while signed-script mode is on
            // it stops the rules that nobody signed.
            let of_a_rule = |entry: &&StoredEntry| matches!(entry.entry.actor, AuditActor::Rule(_));
            let t_delta = tenant_a_entries[self.tenant_a_len..].iter().filter(|e| !of_a_rule(e)).cloned().collect();
            self.platform_len = platform.len();
            self.tenant_a_len = tenant_a_entries.len();
            (p_delta, t_delta)
        }
    }

    fn detail_str<'a>(entry: &'a StoredEntry, field: &str) -> Option<&'a str> {
        match entry.entry.detail.get(field) {
            Some(Value::Str(text)) => Some(text.as_str()),
            _ => None,
        }
    }

    fn detail_bool(entry: &StoredEntry, field: &str) -> Option<bool> {
        match entry.entry.detail.get(field) {
            Some(Value::Bool(flag)) => Some(*flag),
            _ => None,
        }
    }

    fn detail_int(entry: &StoredEntry, field: &str) -> Option<i64> {
        match entry.entry.detail.get(field) {
            Some(Value::Int(number)) => Some(*number),
            _ => None,
        }
    }

    fn detail_strings<'a>(entry: &'a StoredEntry, field: &str) -> Vec<&'a str> {
        match entry.entry.detail.get(field) {
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| match item {
                    Value::Str(text) => text.as_str(),
                    other => panic!("expected string in {field}, got {other:?}"),
                })
                .collect(),
            other => panic!("expected string array in {field}, got {other:?}"),
        }
    }

    fn detail_removed(entry: &StoredEntry) -> (i64, bool, bool) {
        let Some(Value::Object(map)) = entry.entry.detail.get("removed") else {
            panic!("expected removed object in {:?}", entry.entry.detail);
        };
        let passkeys = match map.get("passkeys") {
            Some(Value::Int(n)) => *n,
            other => panic!("expected removed.passkeys int, got {other:?}"),
        };
        let password = match map.get("password") {
            Some(Value::Bool(b)) => *b,
            other => panic!("expected removed.password bool, got {other:?}"),
        };
        let totp = match map.get("totp") {
            Some(Value::Bool(b)) => *b,
            other => panic!("expected removed.totp bool, got {other:?}"),
        };
        (passkeys, password, totp)
    }

    /// Picks a 6-digit code that cannot match the current TOTP step or its ±1/+2 neighbour window.
    fn wrong_totp_code(seed: &TotpSeed, now_ms: u64) -> String {
        let step = TotpSeed::step_at(now_ms);
        let valid: Vec<String> = (step.saturating_sub(1)..=step + 2).map(|s| seed.code_text_at(s)).collect();
        for candidate in ["000000", "000001", "000002", "000003", "000004"] {
            if !valid.iter().any(|code| code == candidate) {
                return candidate.to_owned();
            }
        }
        unreachable!("five distinct codes cannot all match four steps")
    }

    fn id_bytes(id: &Id) -> Vec<u8> {
        let mut bytes = [0_u8; 16];
        let mut digits = id.as_str().bytes().filter_map(|byte| char::from(byte).to_digit(16));
        for byte in &mut bytes {
            let (high, low) = (digits.next().unwrap_or(0), digits.next().unwrap_or(0));
            *byte = u8::try_from(high * 16 + low).unwrap_or(0);
        }
        bytes.to_vec()
    }

    fn ceremony_cookie_of(reply: &Reply) -> String {
        let set = reply.header("set-cookie").expect("a set-cookie header");
        assert!(set.starts_with(&format!("{CEREMONY_COOKIE}=")), "expected ceremony cookie, got {set}");
        set.split(';').next().expect("name=value").to_owned()
    }

    fn join_cookies(session: &str, ceremony: &str) -> String {
        format!("{session}; {ceremony}")
    }

    fn id_of(body: &[u8]) -> Id {
        let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
        Id::parse(parsed["ceremony_id"].as_str().expect("ceremony_id")).expect("a UUID")
    }

    fn public_key_of(body: &[u8]) -> serde_json::Value {
        let parsed: serde_json::Value = serde_json::from_slice(body).expect("JSON");
        parsed["public_key"].clone()
    }

    fn decode_base32(base32: &str) -> TotpSeed {
        let (mut bits, mut held, mut bytes) = (0_u32, 0_u32, Vec::new());
        for character in base32.bytes() {
            let value = match character {
                b'A'..=b'Z' => u32::from(character - b'A'),
                b'2'..=b'7' => u32::from(character - b'2') + 26,
                other => panic!("not base32: {other}"),
            };
            bits = (bits << 5) | value;
            held += 5;
            if held >= 8 {
                held -= 8;
                bytes.push(u8::try_from((bits >> held) & 0xff).expect("a byte"));
            }
        }
        TotpSeed::new(bytes.try_into().expect("20 bytes"))
    }

    /// Creates a live session with `step_up_ms: None` directly in the database.
    async fn session_without_step_up(world: &World, operator: &Id) -> String {
        let token = Token::new(random_bytes().expect("random bytes"));
        let now_ms = world.now_ms();
        let mut tx = PlatformTx::begin(&world.db).await.expect("a tx");
        tx.create_session(&NewSession {
            id: new_id().expect("a session id"),
            operator: operator.clone(),
            token_sha256: token.sha256(),
            created_ms: now_ms,
            expires_ms: now_ms + 12 * 60 * MINUTE,
            step_up_ms: None,
        })
        .await
        .expect("a session");
        tx.commit().await.expect("a commit");
        let set = token.set_cookie(43_200);
        set.to_str().expect("ASCII").split(';').next().expect("name=value").to_owned()
    }

    /// Registers and confirms a passkey on an operator through the real 3-step account API.
    async fn add_passkey(world: &World, session: &str, auth: &mut Authenticator, label: &str) -> PasskeyInfo {
        let opts = world.call("POST", "/api/v1/account/passkeys/options", Some(session), Some("{}")).await;
        assert_eq!(opts.status, 200, "options: {}", opts.text());
        let ceremony_cookie = ceremony_cookie_of(&opts);
        let both = join_cookies(session, &ceremony_cookie);
        let reg_cred = auth.register(ORIGIN, &public_key_of(&opts.body), &Fault::default());
        let reg_body = json!({
            "ceremony_id": id_of(&opts.body).as_str(),
            "label": label,
            "credential": reg_cred,
        })
        .to_string();
        let reg = world.call("POST", "/api/v1/account/passkeys", Some(&both), Some(&reg_body)).await;
        assert_eq!(reg.status, 200, "register: {}", reg.text());
        let assert_cred = auth.assert(ORIGIN, &public_key_of(&reg.body), &Fault::default());
        let confirm_body = json!({
            "ceremony_id": id_of(&reg.body).as_str(),
            "credential": assert_cred,
        })
        .to_string();
        let confirm = world.call("POST", "/api/v1/account/passkeys/confirm", Some(&both), Some(&confirm_body)).await;
        assert_eq!(confirm.status, 201, "confirm: {}", confirm.text());
        serde_json::from_slice(&confirm.body).expect("PasskeyInfo")
    }

    /// Signs an operator in via discoverable passkey (`POST /api/v1/session/passkey/options` + `/passkey`).
    async fn sign_in_with_passkey(world: &World, auth: &mut Authenticator) -> (Reply, Option<String>) {
        let opts = world.call("POST", "/api/v1/session/passkey/options", None, Some("{}")).await;
        assert_eq!(opts.status, 200, "sign-in options: {}", opts.text());
        let ceremony_cookie = ceremony_cookie_of(&opts);
        let cred = auth.assert(ORIGIN, &public_key_of(&opts.body), &Fault::default());
        let body = json!({ "ceremony_id": id_of(&opts.body).as_str(), "credential": cred }).to_string();
        let reply = world.call("POST", "/api/v1/session/passkey", Some(&ceremony_cookie), Some(&body)).await;
        let cookie = (reply.status == 200).then(|| cookie_of(&reply));
        (reply, cookie)
    }

    /// Proves step-up on `session` via passkey (`POST /api/v1/session/step-up/passkey/options` + `/passkey`).
    async fn prove_step_up_with_passkey(world: &World, session: &str, auth: &mut Authenticator) -> Reply {
        let opts = world.call("POST", "/api/v1/session/step-up/passkey/options", Some(session), Some("{}")).await;
        assert_eq!(opts.status, 200, "step-up passkey options: {}", opts.text());
        let ceremony_cookie = ceremony_cookie_of(&opts);
        let both = join_cookies(session, &ceremony_cookie);
        let cred = auth.assert(ORIGIN, &public_key_of(&opts.body), &Fault::default());
        let body = json!({ "ceremony_id": id_of(&opts.body).as_str(), "credential": cred }).to_string();
        world.call("POST", "/api/v1/session/step-up/passkey", Some(&both), Some(&body)).await
    }

    /// Proves step-up on `session` via TOTP (`POST /api/v1/session/step-up`).
    async fn prove_step_up_with_totp(world: &World, session: &str, account: &Account) -> Reply {
        let body = json!({ "totp": world.next_code(account) }).to_string();
        world.call("POST", "/api/v1/session/step-up", Some(session), Some(&body)).await
    }

    /// Asserts that no audit entry leaks any of the supplied secret strings.
    fn assert_no_secret_leaked(entries: &[StoredEntry], secrets: &[&str]) {
        for stored in entries {
            let serialized = format!("{:?}", stored.entry);
            for secret in secrets {
                assert!(!secret.is_empty());
                assert!(!serialized.contains(secret), "audit entry leaked secret in {}", stored.entry.action);
            }
        }
    }

    /// OA-70, OA-87, MT-98: the exact 9-route open allowlist, the exact 21-route OA-70 mapping, and each
    /// open route's own authentication protocol, uniform refusals, state changes and exact audit deltas.
    #[test]
    fn oa_70_oa_87_mt_98_open_routes_allowlist_and_authentication_protocols() {
        ownrmm_db::testing::run(async {
            // 1. Exact open-route allowlist (MT-98, OA-70, OA-87, MT-164, MT-288).
            const EXPECTED_OPEN: [(Verb, &str); 14] = [
                (Verb::Get, "/healthz"),
                (Verb::Post, "/api/v1/session"),
                (Verb::Post, "/api/v1/session/passkey/options"),
                (Verb::Post, "/api/v1/session/passkey"),
                (Verb::Post, "/api/v1/setup/passkey/options"),
                (Verb::Post, "/api/v1/setup/passkey"),
                (Verb::Post, "/api/v1/setup/passkey/confirm"),
                (Verb::Post, "/api/v1/setup/password"),
                (Verb::Post, "/api/v1/setup/password/confirm"),
                // The signing tool's five, which its code authenticates (MT-164, MT-211, MT-288). `tests/signing.rs`,
                // `tests/signed_rules.rs`, `tests/protection_floor.rs` and `tests/withdrawal_codes.rs` test them.
                (Verb::Post, "/api/v1/signing/open"),
                (Verb::Post, "/api/v1/signing/submit"),
                (Verb::Post, "/api/v1/signing/submit-rule"),
                (Verb::Post, "/api/v1/signing/submit-protection"),
                (Verb::Post, "/api/v1/signing/withdraw"),
            ];
            let all_routes = operator_routes();
            let actual_open: Vec<(Verb, &str)> =
                all_routes.iter().filter(|r| r.access == Access::Open).map(|r| (r.verb, r.path)).collect();
            assert_eq!(actual_open, EXPECTED_OPEN, "open allowlist must match OA-70 exactly");

            // MT-101 / PR-162: exact agent-listener open allowlist; never present on the operator listener.
            const EXPECTED_AGENT_OPEN: [(Verb, &str); 3] = [
                (Verb::Post, "/v1/agent/enroll"),
                (Verb::Get, "/v1/agent/channel"),
                (Verb::Get, "/v1/agent/releases/{sha256}"),
            ];
            let actual_agent_open: Vec<(Verb, &str)> =
                crate::routes::agent_routes().iter().map(|r| (r.verb, r.path)).collect();
            assert_eq!(actual_agent_open, EXPECTED_AGENT_OPEN, "agent routes must match MT-101 / PR-162 allowlist");
            assert!(crate::routes::agent_routes().iter().all(|r| r.access == Access::Open));
            assert!(all_routes.iter().all(|r| !r.path.starts_with("/v1/agent/")));

            // 2. Every route in OA-70 exists in operator_routes() with its exact Access (OA-70, OA-76, OA-87).
            let expected_oa_70: [(Verb, &str, Access); 21] = [
                (Verb::Post, "/api/v1/session/passkey/options", Access::Open),
                (Verb::Post, "/api/v1/session/passkey", Access::Open),
                (Verb::Post, "/api/v1/session/step-up/passkey/options", Access::Session),
                (Verb::Post, "/api/v1/session/step-up/passkey", Access::Session),
                (Verb::Get, "/api/v1/account/factors", Access::Session),
                (Verb::Post, "/api/v1/account/passkeys/options", Access::Action(Action::ChangeOwnCredentials)),
                (Verb::Post, "/api/v1/account/passkeys", Access::Action(Action::ChangeOwnCredentials)),
                (Verb::Post, "/api/v1/account/passkeys/confirm", Access::Action(Action::ChangeOwnCredentials)),
                (Verb::Delete, "/api/v1/account/passkeys/{passkey_id}", Access::Action(Action::ChangeOwnCredentials)),
                (Verb::Post, "/api/v1/account/totp", Access::Action(Action::ChangeOwnCredentials)),
                (Verb::Put, "/api/v1/account/totp", Access::Action(Action::ChangeOwnCredentials)),
                (Verb::Get, "/api/v1/operators", Access::Action(Action::SeeOperators)),
                (Verb::Get, "/api/v1/operators/{operator_id}", Access::Action(Action::SeeOperators)),
                (Verb::Post, "/api/v1/operators", Access::Action(Action::ManageOperators)),
                (Verb::Put, "/api/v1/operators/{operator_id}", Access::Action(Action::ManageOperators)),
                (Verb::Post, "/api/v1/operators/{operator_id}/setup-token", Access::Action(Action::ManageOperators)),
                (Verb::Post, "/api/v1/setup/passkey/options", Access::Open),
                (Verb::Post, "/api/v1/setup/passkey", Access::Open),
                (Verb::Post, "/api/v1/setup/passkey/confirm", Access::Open),
                (Verb::Post, "/api/v1/setup/password", Access::Open),
                (Verb::Post, "/api/v1/setup/password/confirm", Access::Open),
            ];
            for (verb, path, access) in expected_oa_70 {
                let found = all_routes
                    .iter()
                    .find(|r| r.verb == verb && r.path == path)
                    .unwrap_or_else(|| panic!("OA-70 route missing from operator_routes(): {verb:?} {path}"));
                assert_eq!(found.access, access, "OA-70 access mismatch for {verb:?} {path}");
            }

            let Some(owned) = World::start(walk_bounds()).await else { return };
            let world = &owned;
            let cast = Cast::assemble(world).await;

            // Prepare an active operator with a passkey and a disabled operator with a passkey.
            let mut active_auth = Authenticator::new("p12b-open-active");
            let tech_cookie = world.session(&cast.technician).await;
            let active_pk = add_passkey(world, &tech_cookie, &mut active_auth, "Tech Key").await;

            let disabled_op = world.operator("disabled-open", false).await;
            let disabled_cookie = world.session(&disabled_op).await;
            let mut disabled_auth = Authenticator::new("p12b-open-disabled");
            let _disabled_pk = add_passkey(world, &disabled_cookie, &mut disabled_auth, "Disabled Key").await;
            let disable_body = json!({
                "email": disabled_op.email,
                "display_name": "Disabled Open",
                "is_super_admin": false,
                "disabled": true,
            })
            .to_string();
            let admin_cookie = world.session(&cast.admin).await;
            let disabled_reply = world
                .call("PUT", &format!("/api/v1/operators/{}", disabled_op.id), Some(&admin_cookie), Some(&disable_body))
                .await;
            assert_eq!(disabled_reply.status, 200, "{}", disabled_reply.text());

            let mut audit = AuditCursor::start(world, &cast.tenant_a, &cast.admin).await;

            // --- Open route 1: GET /healthz ---
            let health = world.call("GET", "/healthz", None, None).await;
            assert_eq!(health.status, 200);
            let health_json: serde_json::Value = serde_json::from_slice(&health.body).expect("health JSON");
            assert_eq!(health_json["status"], "ok");
            assert_eq!(health_json["database"], "ok");
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty(), "GET /healthz writes no audit entry");

            // --- Open route 2: POST /api/v1/session (password + TOTP) ---
            let bad_body = world.call("POST", "/api/v1/session", None, Some("{}")).await;
            assert_eq!((bad_body.status, error_code(&bad_body).as_str()), (400, "bad_request"));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty(), "malformed sign-in writes no audit entry");

            let wrong_code = wrong_totp_code(&cast.technician.seed, world.now_ms());
            let pw_refusals = [
                (
                    "unknown_account",
                    None,
                    json!({ "email": "no-one@example.test", "password": "wrong password 1234", "totp": "123456" }),
                ),
                (
                    "password",
                    Some(cast.technician.id.clone()),
                    json!({ "email": cast.technician.email, "password": "not the right password", "totp": world.next_code(&cast.technician) }),
                ),
                (
                    "totp",
                    Some(cast.technician.id.clone()),
                    json!({ "email": cast.technician.email, "password": cast.technician.password, "totp": wrong_code }),
                ),
                (
                    "disabled",
                    Some(disabled_op.id.clone()),
                    json!({ "email": disabled_op.email, "password": disabled_op.password, "totp": world.next_code(&disabled_op) }),
                ),
            ];
            let mut baseline_sign_in_fail: Option<Reply> = None;
            for (expected_reason, expected_target, body) in pw_refusals {
                let waited_second = if let Some(prev) = &baseline_sign_in_fail {
                    // Prove uniform answer holds across a second boundary too.
                    if expected_reason == "password" {
                        client::second_after(prev.date().expect("date")).await;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                let reply = world.call("POST", "/api/v1/session", None, Some(&body.to_string())).await;
                assert_eq!((reply.status, error_code(&reply).as_str()), (401, "sign_in_failed"));
                assert!(reply.header("set-cookie").is_none());
                if let Some(prev) = &baseline_sign_in_fail {
                    if waited_second {
                        assert!(reply.date().expect("date") > prev.date().expect("date"));
                    }
                    assert_eq!(client::same_answer(&reply, prev), Ok(()), "password refusal {expected_reason}");
                } else {
                    baseline_sign_in_fail = Some(reply);
                }
                let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
                assert!(t.is_empty());
                assert_eq!(actions(&p), ["operator.sign_in_failed"]);
                assert_eq!(p[0].entry.actor, AuditActor::System);
                assert_eq!(p[0].entry.target, Some(("operator".to_owned(), expected_target)));
                assert_eq!(detail_str(&p[0], "method"), Some("password_totp"));
                assert_eq!(detail_str(&p[0], "reason"), Some(expected_reason));
                assert_eq!(detail_str(&p[0], "client").map(str::len), Some(8));
            }

            let pw_ok = world.sign_in(&cast.technician).await;
            assert_eq!(pw_ok.status, 200);
            assert!(pw_ok.header("set-cookie").is_some());
            let pw_info: SessionInfo = serde_json::from_slice(&pw_ok.body).expect("SessionInfo");
            assert!(pw_info.step_up_until_ms.is_some());
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.sign_in"]);
            assert_eq!(p[0].entry.actor, AuditActor::Operator(cast.technician.id.clone()));
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(cast.technician.id.clone()))));
            assert_eq!(detail_str(&p[0], "method"), Some("password_totp"));
            assert!(detail_str(&p[0], "session").is_some());

            // --- Open routes 3 & 4: POST /api/v1/session/passkey/options and /api/v1/session/passkey ---
            let pk_opts = world.call("POST", "/api/v1/session/passkey/options", None, Some("{}")).await;
            assert_eq!(pk_opts.status, 200);
            let pk_opts_json = public_key_of(&pk_opts.body);
            assert_eq!(pk_opts_json["allowCredentials"], json!([]));
            assert_eq!(pk_opts_json["userVerification"], "required");
            let pk_ceremony_cookie = ceremony_cookie_of(&pk_opts);
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty(), "beginning sign_in ceremony writes no audit entry");

            // Passkey sign-in failures must answer byte-for-byte identically to password sign-in failures.
            let ref_fail = baseline_sign_in_fail.as_ref().expect("baseline");
            // (a) Missing ceremony cookie -> reason "ceremony", target None.
            let cred = active_auth.assert(ORIGIN, &pk_opts_json, &Fault::default());
            let body = json!({ "ceremony_id": id_of(&pk_opts.body).as_str(), "credential": cred }).to_string();
            let missing_cookie_fail = world.call("POST", "/api/v1/session/passkey", None, Some(&body)).await;
            assert_eq!(client::same_answer(&missing_cookie_fail, ref_fail), Ok(()));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.sign_in_failed"]);
            assert_eq!(p[0].entry.actor, AuditActor::System);
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), None)));
            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
            assert_eq!(detail_str(&p[0], "reason"), Some("ceremony"));
            assert_eq!(detail_str(&p[0], "client").map(str::len), Some(8));

            // (b) Swapped user handle -> reason "ownership", target = handle's operator (auditor).
            let swapped_opts = world.call("POST", "/api/v1/session/passkey/options", None, Some("{}")).await;
            let swapped_cookie = ceremony_cookie_of(&swapped_opts);
            let swapped_fault = Fault { user_handle: Some(id_bytes(&cast.auditor.id)), ..Fault::default() };
            let swapped_cred = active_auth.assert(ORIGIN, &public_key_of(&swapped_opts.body), &swapped_fault);
            let swapped_body =
                json!({ "ceremony_id": id_of(&swapped_opts.body).as_str(), "credential": swapped_cred }).to_string();
            let swapped_fail =
                world.call("POST", "/api/v1/session/passkey", Some(&swapped_cookie), Some(&swapped_body)).await;
            assert_eq!(client::same_answer(&swapped_fail, ref_fail), Ok(()));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.sign_in_failed"]);
            assert_eq!(p[0].entry.actor, AuditActor::System);
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(cast.auditor.id.clone()))));
            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
            assert_eq!(detail_str(&p[0], "reason"), Some("ownership"));
            assert_eq!(detail_str(&p[0], "client").map(str::len), Some(8));

            // (c) Disabled operator's passkey -> reason "disabled", target = disabled_op.
            let dis_opts = world.call("POST", "/api/v1/session/passkey/options", None, Some("{}")).await;
            let dis_cookie = ceremony_cookie_of(&dis_opts);
            let dis_cred = disabled_auth.assert(ORIGIN, &public_key_of(&dis_opts.body), &Fault::default());
            let dis_body = json!({ "ceremony_id": id_of(&dis_opts.body).as_str(), "credential": dis_cred }).to_string();
            let dis_fail = world.call("POST", "/api/v1/session/passkey", Some(&dis_cookie), Some(&dis_body)).await;
            assert_eq!(client::same_answer(&dis_fail, ref_fail), Ok(()));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.sign_in_failed"]);
            assert_eq!(p[0].entry.actor, AuditActor::System);
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(disabled_op.id.clone()))));
            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
            assert_eq!(detail_str(&p[0], "reason"), Some("disabled"));
            assert_eq!(detail_str(&p[0], "client").map(str::len), Some(8));

            // (d) Valid discoverable passkey sign-in using the original unconsumed ceremony!
            let pk_ok_cred = active_auth.assert(ORIGIN, &pk_opts_json, &Fault::default());
            let pk_ok_body =
                json!({ "ceremony_id": id_of(&pk_opts.body).as_str(), "credential": pk_ok_cred }).to_string();
            let pk_ok =
                world.call("POST", "/api/v1/session/passkey", Some(&pk_ceremony_cookie), Some(&pk_ok_body)).await;
            assert_eq!(pk_ok.status, 200, "{}", pk_ok.text());
            let pk_session_cookie = cookie_of(&pk_ok);
            let pk_session_info: SessionInfo = serde_json::from_slice(&pk_ok.body).expect("SessionInfo");
            assert!(pk_session_info.step_up_until_ms.is_some());
            assert_eq!(pk_session_info.operator.id, cast.technician.id);
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.sign_in"]);
            assert_eq!(p[0].entry.actor, AuditActor::Operator(cast.technician.id.clone()));
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(cast.technician.id.clone()))));
            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
            assert_eq!(detail_str(&p[0], "passkey"), Some(active_pk.id.as_str()));
            assert!(detail_str(&p[0], "session").is_some());
            assert_eq!(world.call("GET", "/api/v1/session", Some(&pk_session_cookie), None).await.status, 200);

            // (e) Replaying the exact same assertion fails with reason "ceremony".
            let replay =
                world.call("POST", "/api/v1/session/passkey", Some(&pk_ceremony_cookie), Some(&pk_ok_body)).await;
            assert_eq!(client::same_answer(&replay, ref_fail), Ok(()));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.sign_in_failed"]);
            assert_eq!(p[0].entry.actor, AuditActor::System);
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), None)));
            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
            assert_eq!(detail_str(&p[0], "reason"), Some("ceremony"));
            assert_eq!(detail_str(&p[0], "client").map(str::len), Some(8));

            // --- Open routes 5 to 9: all five /api/v1/setup/... routes ---
            // Build fixtures for every one of OA-28's six causes + empty token (OA-87 "no token"), giving
            // non-expired tokens a long life so advancing to the expired token's exact expiry keeps every
            // other token's primary fault intact (AGENTS.md section 9).
            let admin_cookie = world.session(&cast.admin).await;
            let create_op = |email: &str, lifetime_s: u64| {
                let email = email.to_owned();
                let body = json!({
                    "email": email,
                    "display_name": email,
                    "is_super_admin": false,
                    "setup_lifetime_s": lifetime_s,
                })
                .to_string();
                let cookie = admin_cookie.clone();
                async move {
                    let r = world.call("POST", "/api/v1/operators", Some(&cookie), Some(&body)).await;
                    assert_eq!(r.status, 201, "create {email}: {}", r.text());
                    serde_json::from_slice::<CreatedOperator>(&r.body).expect("CreatedOperator")
                }
            };
            let op_expired = create_op("setup-expired@example.test", 600).await;
            let op_spent = create_op("setup-spent@example.test", 86_400).await;
            let op_replaced = create_op("setup-replaced@example.test", 86_400).await;
            let op_disabled = create_op("setup-disabled@example.test", 86_400).await;
            let op_clock = create_op("setup-clock@example.test", 86_400).await;
            let op_pk_setup = create_op("setup-passkey@example.test", 86_400).await;
            let op_pw_setup = create_op("setup-password@example.test", 86_400).await;

            // Spend op_spent's token via password+TOTP setup.
            let sp_begin = world
                .call(
                    "POST",
                    "/api/v1/setup/password",
                    None,
                    Some(
                        &json!({ "setup_token": op_spent.setup_token, "new_password": "a valid setup password" })
                            .to_string(),
                    ),
                )
                .await;
            assert_eq!(sp_begin.status, 200);
            let sp_cookie = ceremony_cookie_of(&sp_begin);
            let sp_pending: PendingTotp = serde_json::from_slice(&sp_begin.body).expect("PendingTotp");
            let sp_seed = decode_base32(&sp_pending.totp_secret);
            let sp_code = sp_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
            let sp_done = world
                .call(
                    "POST",
                    "/api/v1/setup/password/confirm",
                    Some(&sp_cookie),
                    Some(
                        &json!({
                            "setup_token": op_spent.setup_token,
                            "ceremony_id": sp_pending.ceremony_id,
                            "totp": sp_code,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(sp_done.status, 204);

            // Replace op_replaced's token.
            let rep_reply = world
                .call(
                    "POST",
                    &format!("/api/v1/operators/{}/setup-token", op_replaced.operator.id),
                    Some(&admin_cookie),
                    Some(r#"{"recover":false,"setup_lifetime_s":86400}"#),
                )
                .await;
            assert_eq!(rep_reply.status, 201);

            // Disable op_disabled (which also ends its token, OA-22).
            // Wait: OA-22 sets `replaced_ms` when disabling? Let's test a disabled operator with a live
            // token (not replaced) so OA-27 reaches `disabled` cleanly!
            // First disable op_disabled, then insert an unspent unreplaced token directly for op_disabled
            // so `disabled` is its exact OA-27 cause.
            let dis_op_body = json!({
                "email": op_disabled.operator.email,
                "display_name": "Disabled Setup",
                "is_super_admin": false,
                "disabled": true,
            })
            .to_string();
            assert_eq!(
                world
                    .call(
                        "PUT",
                        &format!("/api/v1/operators/{}", op_disabled.operator.id),
                        Some(&admin_cookie),
                        Some(&dis_op_body),
                    )
                    .await
                    .status,
                200
            );
            let disabled_token_bytes: [u8; 32] = random_bytes().expect("random");
            let disabled_token_text = b64_encode(&disabled_token_bytes);
            {
                let now_ms = world.now_ms();
                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                tx.lock_operator(&op_disabled.operator.id).await.expect("lock");
                tx.issue_setup_token(&NewSetupToken {
                    id: new_id().expect("id"),
                    operator: op_disabled.operator.id.clone(),
                    token_sha256: sha256(&disabled_token_bytes),
                    issued_by: Some(cast.admin.id.clone()),
                    issued_ms: now_ms,
                    expires_ms: now_ms + 86_400_000,
                })
                .await
                .expect("issue disabled token");
                tx.commit().await.expect("commit");
            }

            // Issue a clock-ahead token (issued_ms > now_ms) for op_clock.
            let clock_token_bytes: [u8; 32] = random_bytes().expect("random");
            let clock_token_text = b64_encode(&clock_token_bytes);
            {
                let future_ms = world.now_ms() + 10_000_000;
                let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
                tx.lock_operator(&op_clock.operator.id).await.expect("lock");
                tx.issue_setup_token(&NewSetupToken {
                    id: new_id().expect("id"),
                    operator: op_clock.operator.id.clone(),
                    token_sha256: sha256(&clock_token_bytes),
                    issued_by: Some(cast.admin.id.clone()),
                    issued_ms: future_ms,
                    expires_ms: future_ms + 86_400_000,
                })
                .await
                .expect("issue clock-ahead token");
                tx.commit().await.expect("commit");
            }

            // Stop the wall clock at op_expired's exact expiry millisecond (OA-9, OA-27).
            world.wall().stop();
            let until_expiry = op_expired.setup_expires_ms.saturating_sub(world.now_ms());
            world.wall().advance_ms(until_expiry);
            assert_eq!(world.now_ms(), op_expired.setup_expires_ms);

            audit.sync(world, &cast.tenant_a, &cast.admin).await;

            let unknown_token_text = b64_encode(&[0xab_u8; 32]);
            let dummy_id = Id::from_bytes([7; 16]);
            type SetupBody = fn(&str, &Id) -> serde_json::Value;
            let setup_routes: [(&str, SetupBody); 5] = [
                ("/api/v1/setup/passkey/options", |tok, _| json!({ "setup_token": tok })),
                (
                    "/api/v1/setup/passkey",
                    |tok, cid| json!({ "setup_token": tok, "ceremony_id": cid.as_str(), "label": "Key", "credential": {} }),
                ),
                (
                    "/api/v1/setup/passkey/confirm",
                    |tok, cid| json!({ "setup_token": tok, "ceremony_id": cid.as_str(), "credential": {} }),
                ),
                (
                    "/api/v1/setup/password",
                    |tok, _| json!({ "setup_token": tok, "new_password": "a valid new password" }),
                ),
                (
                    "/api/v1/setup/password/confirm",
                    |tok, cid| json!({ "setup_token": tok, "ceremony_id": cid.as_str(), "totp": "123456" }),
                ),
            ];

            // Missing setup_token field -> 400 bad_request and 0 audit entries on all 5 setup routes.
            for (path, _) in setup_routes {
                let reply = world.call("POST", path, None, Some("{}")).await;
                assert_eq!((reply.status, error_code(&reply).as_str()), (400, "bad_request"), "{path}");
                let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
                assert!(p.is_empty() && t.is_empty(), "missing token field on {path} writes no audit entry");
            }

            // All 6 causes of OA-28 + empty token ("no token" per OA-87) across all 5 setup routes.
            let dead_tokens: [(&str, &str, Option<Id>); 7] = [
                ("unknown_token", "", None),
                ("unknown_token", unknown_token_text.as_str(), None),
                ("expired", op_expired.setup_token.as_str(), Some(op_expired.operator.id.clone())),
                ("spent", op_spent.setup_token.as_str(), Some(op_spent.operator.id.clone())),
                ("replaced", op_replaced.setup_token.as_str(), Some(op_replaced.operator.id.clone())),
                ("clock", clock_token_text.as_str(), Some(op_clock.operator.id.clone())),
                ("disabled", disabled_token_text.as_str(), Some(op_disabled.operator.id.clone())),
            ];
            let mut baseline_setup_fail: Option<Reply> = None;
            let all_dead_secrets: Vec<&str> =
                dead_tokens.iter().map(|(_, tok, _)| *tok).filter(|t| !t.is_empty()).collect();
            for (route_idx, (path, make_body)) in setup_routes.into_iter().enumerate() {
                for (reason, token, target_op) in &dead_tokens {
                    let waited_second = if route_idx == 1
                        && *reason == "expired"
                        && let Some(prev) = &baseline_setup_fail
                    {
                        client::second_after(prev.date().expect("date")).await;
                        true
                    } else {
                        false
                    };
                    let body = make_body(token, &dummy_id).to_string();
                    let reply = world.call("POST", path, None, Some(&body)).await;
                    assert_eq!((reply.status, error_code(&reply).as_str()), (401, "setup_refused"), "{path} {reason}");
                    if let Some(prev) = &baseline_setup_fail {
                        if waited_second {
                            assert!(reply.date().expect("date") > prev.date().expect("date"));
                        }
                        assert_eq!(client::same_answer(&reply, prev), Ok(()), "{path} {reason}");
                    } else {
                        baseline_setup_fail = Some(reply);
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
                    assert!(t.is_empty());
                    assert_eq!(actions(&p), ["operator.setup_failed"], "{path} {reason}");
                    assert_eq!(p[0].entry.actor, AuditActor::System);
                    assert_eq!(p[0].entry.target, Some(("operator".to_owned(), target_op.clone())));
                    assert_eq!(detail_str(&p[0], "reason"), Some(*reason), "{path}");
                    assert_eq!(detail_str(&p[0], "client").map(str::len), Some(8));
                    assert_no_secret_leaked(&p, &all_dead_secrets);
                }
            }

            // Valid passkey setup flow (routes 5, 6, 7), including OA-69 refusal audit delta = 0.
            let mut setup_auth = Authenticator::new("p12b-setup-pk");
            let s_opts = world
                .call(
                    "POST",
                    "/api/v1/setup/passkey/options",
                    None,
                    Some(&json!({ "setup_token": op_pk_setup.setup_token }).to_string()),
                )
                .await;
            assert_eq!(s_opts.status, 200);
            let s_cookie = ceremony_cookie_of(&s_opts);
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty());

            // Wrong browser on /setup/passkey -> 400 passkey_refused, 0 audit, ceremony untouched.
            let s_reg_cred = setup_auth.register(ORIGIN, &public_key_of(&s_opts.body), &Fault::default());
            let s_reg_body = json!({
                "setup_token": op_pk_setup.setup_token,
                "ceremony_id": id_of(&s_opts.body).as_str(),
                "label": "Setup Key",
                "credential": s_reg_cred,
            })
            .to_string();
            let wrong_browser_reg = world.call("POST", "/api/v1/setup/passkey", None, Some(&s_reg_body)).await;
            assert_eq!((wrong_browser_reg.status, error_code(&wrong_browser_reg).as_str()), (400, "passkey_refused"));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty());

            // Valid /setup/passkey -> 200, 0 audit, stores no passkey yet.
            let s_reg = world.call("POST", "/api/v1/setup/passkey", Some(&s_cookie), Some(&s_reg_body)).await;
            assert_eq!(s_reg.status, 200, "{}", s_reg.text());
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty());

            // Wrong browser on /setup/passkey/confirm -> 400 passkey_refused, 0 audit, token still unspent.
            let s_assert_cred = setup_auth.assert(ORIGIN, &public_key_of(&s_reg.body), &Fault::default());
            let s_confirm_body = json!({
                "setup_token": op_pk_setup.setup_token,
                "ceremony_id": id_of(&s_reg.body).as_str(),
                "credential": s_assert_cred,
            })
            .to_string();
            let wrong_browser_confirm =
                world.call("POST", "/api/v1/setup/passkey/confirm", None, Some(&s_confirm_body)).await;
            assert_eq!(
                (wrong_browser_confirm.status, error_code(&wrong_browser_confirm).as_str()),
                (400, "passkey_refused")
            );
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty());

            // Valid /setup/passkey/confirm -> 204, no Set-Cookie, 1 operator.setup_complete.
            let s_confirm =
                world.call("POST", "/api/v1/setup/passkey/confirm", Some(&s_cookie), Some(&s_confirm_body)).await;
            assert_eq!(s_confirm.status, 204, "{}", s_confirm.text());
            assert!(s_confirm.header("set-cookie").is_none());
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.setup_complete"]);
            assert_eq!(p[0].entry.actor, AuditActor::Operator(op_pk_setup.operator.id.clone()));
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(op_pk_setup.operator.id.clone()))));
            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
            assert!(detail_str(&p[0], "passkey").is_some());
            assert_no_secret_leaked(&p, &[&op_pk_setup.setup_token]);
            // New passkey signs in immediately!
            let (pk_login, pk_login_cookie) = sign_in_with_passkey(world, &mut setup_auth).await;
            assert_eq!(pk_login.status, 200, "{}", pk_login.text());
            assert!(pk_login_cookie.is_some());
            audit.sync(world, &cast.tenant_a, &cast.admin).await;

            // Valid password+TOTP setup flow (routes 8, 9), including OA-31 wrong-code delta = 0.
            let pw_setup_pass = "setup password for walk";
            let pw_begin = world
                .call(
                    "POST",
                    "/api/v1/setup/password",
                    None,
                    Some(&json!({ "setup_token": op_pw_setup.setup_token, "new_password": pw_setup_pass }).to_string()),
                )
                .await;
            assert_eq!(pw_begin.status, 200);
            let pw_cookie = ceremony_cookie_of(&pw_begin);
            let pw_pending: PendingTotp = serde_json::from_slice(&pw_begin.body).expect("PendingTotp");
            let pw_seed = decode_base32(&pw_pending.totp_secret);
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty());

            // Wrong code on /setup/password/confirm -> 403 step_up_failed, 0 audit entries (OA-31, P1.2v),
            // and consumes the ceremony so even the right code for that ceremony_id is now refused (OA-14).
            let right_now = pw_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
            let bad_code = wrong_totp_code(&pw_seed, world.now_ms());
            let wrong_pw_confirm = world
                .call(
                    "POST",
                    "/api/v1/setup/password/confirm",
                    Some(&pw_cookie),
                    Some(
                        &json!({
                            "setup_token": op_pw_setup.setup_token,
                            "ceremony_id": pw_pending.ceremony_id,
                            "totp": bad_code,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((wrong_pw_confirm.status, error_code(&wrong_pw_confirm).as_str()), (403, "step_up_failed"));
            let consumed_retry = world
                .call(
                    "POST",
                    "/api/v1/setup/password/confirm",
                    Some(&pw_cookie),
                    Some(
                        &json!({
                            "setup_token": op_pw_setup.setup_token,
                            "ceremony_id": pw_pending.ceremony_id,
                            "totp": right_now,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((consumed_retry.status, error_code(&consumed_retry).as_str()), (403, "step_up_failed"));
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty(), "wrong code for pending setup seed writes no audit entry (OA-31)");

            // Re-begin and confirm with right code -> 204, 1 operator.setup_complete, no Set-Cookie.
            let pw_begin2 = world
                .call(
                    "POST",
                    "/api/v1/setup/password",
                    Some(&pw_cookie),
                    Some(&json!({ "setup_token": op_pw_setup.setup_token, "new_password": pw_setup_pass }).to_string()),
                )
                .await;
            assert_eq!(pw_begin2.status, 200);
            let pw_pending2: PendingTotp = serde_json::from_slice(&pw_begin2.body).expect("PendingTotp");
            let pw_seed2 = decode_base32(&pw_pending2.totp_secret);
            let good_code = pw_seed2.code_text_at(TotpSeed::step_at(world.now_ms()));
            let pw_done = world
                .call(
                    "POST",
                    "/api/v1/setup/password/confirm",
                    Some(&pw_cookie),
                    Some(
                        &json!({
                            "setup_token": op_pw_setup.setup_token,
                            "ceremony_id": pw_pending2.ceremony_id,
                            "totp": good_code,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(pw_done.status, 204, "{}", pw_done.text());
            assert!(pw_done.header("set-cookie").is_none());
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(t.is_empty());
            assert_eq!(actions(&p), ["operator.setup_complete"]);
            assert_eq!(p[0].entry.actor, AuditActor::Operator(op_pw_setup.operator.id.clone()));
            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(op_pw_setup.operator.id.clone()))));
            assert_eq!(detail_str(&p[0], "method"), Some("password_totp"));
            assert_no_secret_leaked(&p, &[&op_pw_setup.setup_token, pw_setup_pass, &pw_pending2.totp_secret]);

            // New password+TOTP signs in cleanly after advancing one step.
            world.wall().advance_ms(30_000);
            let next_totp = pw_seed2.code_text_at(TotpSeed::step_at(world.now_ms()));
            let pw_login = world
                .call(
                    "POST",
                    "/api/v1/session",
                    None,
                    Some(
                        &json!({
                            "email": op_pw_setup.operator.email,
                            "password": pw_setup_pass,
                            "totp": next_totp,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(pw_login.status, 200, "{}", pw_login.text());

            let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
            assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
            owned.stop().await;
        });
    }

    /// One member of the cast for the valid-resource table-driven walk, holding mutable credentials and a
    /// registered passkey so every role can exercise every route with valid resources and both step-up methods.
    struct Member {
        account: Account,
        auth: Authenticator,
        passkey_id: Id,
        role_in_a: Option<Role>,
        is_super_admin: bool,
    }

    impl Member {
        fn effective_role(&self, section: Section) -> Option<Role> {
            match section {
                Section::Tenant => self.role_in_a,
                Section::Platform | Section::OwnAccount => Some(role_outside_a_tenant(self.is_super_admin)),
            }
        }
    }

    /// The proof state of a caller in the table-driven walk.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Proof {
        /// A session that never proved a second factor (`step_up_ms: None`).
        Never,
        /// A session whose proof is exactly 300,000 ms old (stale at boundary).
        Stale,
        /// A session with no/stale proof while another live session of the same operator has a fresh proof.
        WrongSession,
        /// A session with a fresh TOTP proof.
        FreshTotp,
        /// A session with a fresh passkey proof.
        FreshPasskey,
    }

    impl Proof {
        fn is_fresh(self) -> bool {
            matches!(self, Self::FreshTotp | Self::FreshPasskey)
        }
    }

    /// What a route's gate expects for `(access, member, proof)`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum GateExpect {
        Allow,
        NotFound,
        PermissionDenied,
        StepUpRequired,
    }

    fn gate_expect(access: Access, member: &Member, proof: Proof) -> GateExpect {
        let Access::Action(action) = access else {
            return GateExpect::Allow;
        };
        let row = action.row();
        let Some(role) = member.effective_role(row.section) else {
            return GateExpect::NotFound;
        };
        match row.grant(role) {
            Grant::No | Grant::When(_) => GateExpect::PermissionDenied,
            Grant::Yes => {
                if row.step_up == StepUp::Always && !proof.is_fresh() {
                    GateExpect::StepUpRequired
                } else {
                    GateExpect::Allow
                }
            }
        }
    }

    fn assert_gate_refusal(reply: &Reply, expected: GateExpect, label: &str) {
        let want = match expected {
            GateExpect::NotFound => (404, "not_found"),
            GateExpect::PermissionDenied => (403, "permission_denied"),
            GateExpect::StepUpRequired => (403, "step_up_required"),
            GateExpect::Allow => panic!("assert_gate_refusal called with Allow: {label}"),
        };
        assert_eq!((reply.status, error_code(reply).as_str()), want, "{label}: {}", reply.text());
    }

    /// Creates a session of `member` in the exact requested `proof` state (and keeps an optional live
    /// sibling session alive when testing `WrongSession` or verifying OA-40 session revocation).
    async fn session_in_proof(
        world: &World,
        member: &mut Member,
        proof: Proof,
        audit: &mut AuditCursor,
        tenant_a: &Id,
        admin: &Account,
    ) -> (String, Option<String>) {
        let result = match proof {
            Proof::Never => (session_without_step_up(world, &member.account.id).await, None),
            Proof::Stale => {
                let s = world.session(&member.account).await;
                world.wall().advance_ms(PROOF_WINDOW_MS);
                (s, None)
            }
            Proof::WrongSession => {
                let unproved = session_without_step_up(world, &member.account.id).await;
                let sibling_fresh = world.session(&member.account).await;
                (unproved, Some(sibling_fresh))
            }
            Proof::FreshTotp => {
                let sibling = world.session(&member.account).await;
                let s = session_without_step_up(world, &member.account.id).await;
                let step = prove_step_up_with_totp(world, &s, &member.account).await;
                assert_eq!(step.status, 200, "TOTP step-up: {}", step.text());
                (s, Some(sibling))
            }
            Proof::FreshPasskey => {
                let sibling = world.session(&member.account).await;
                let s = session_without_step_up(world, &member.account.id).await;
                let step = prove_step_up_with_passkey(world, &s, &mut member.auth).await;
                assert_eq!(step.status, 200, "passkey step-up: {}", step.text());
                (s, Some(sibling))
            }
        };
        audit.sync(world, tenant_a, admin).await;
        result
    }

    /// MT-80, MT-98, OA-76, OA-91: table-driven valid-resource walk covering EVERY non-open route in
    /// `operator_routes()` across unauthenticated, all 5 cast members (including MT-66 super_admin with a
    /// tenant role row), never/stale/wrong-session/fresh-TOTP/fresh-passkey proofs, wrong-session ceremonies,
    /// no-op zero-audit cases, resource-bound refusals (OA-38, OA-39, OA-67/OA-69, OA-22/OA-26/OA-33),
    /// exact state changes, and exact audit deltas in both chains.
    #[test]
    fn mt_80_mt_98_oa_76_oa_91_valid_resource_table_driven_walk_for_every_non_open_route() {
        // This 52-route valid-resource walk builds a large debug-mode async state machine; run it with an
        // explicit 8 MiB stack so it never overflows default 1-2 MiB test thread stacks on any OS.
        std::thread::Builder::new()
            .name("mt-80-full-walk".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(|| ownrmm_db::testing::run(async {
            // Every non-open route in operator_routes() MUST appear here; adding a new route without a
            // valid-resource case in this walk fails immediately (MT-98).
            const WALKED_NON_OPEN: [(Verb, &str); 195] = [
                (Verb::Get, "/api/v1/session"),
                (Verb::Delete, "/api/v1/session"),
                (Verb::Post, "/api/v1/session/activity"),
                (Verb::Post, "/api/v1/session/step-up"),
                (Verb::Post, "/api/v1/session/step-up/passkey/options"),
                (Verb::Post, "/api/v1/session/step-up/passkey"),
                (Verb::Get, "/api/v1/account/factors"),
                (Verb::Put, "/api/v1/account/password"),
                (Verb::Post, "/api/v1/account/passkeys/options"),
                (Verb::Post, "/api/v1/account/passkeys"),
                (Verb::Post, "/api/v1/account/passkeys/confirm"),
                (Verb::Delete, "/api/v1/account/passkeys/{passkey_id}"),
                (Verb::Post, "/api/v1/account/totp"),
                (Verb::Put, "/api/v1/account/totp"),
                (Verb::Get, "/api/v1/operators"),
                (Verb::Post, "/api/v1/operators"),
                (Verb::Get, "/api/v1/operators/{operator_id}"),
                (Verb::Put, "/api/v1/operators/{operator_id}"),
                (Verb::Post, "/api/v1/operators/{operator_id}/setup-token"),
                (Verb::Get, "/api/v1/tenants"),
                (Verb::Post, "/api/v1/tenants"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/archive"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/roles"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/sites"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/sites"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/sites/{site_id}"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/sites/{site_id}"),
                (Verb::Delete, "/api/v1/tenants/{tenant_id}/sites/{site_id}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/enrollment-tokens"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/enrollment-tokens"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}/revoke"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/revoke"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/uninstall-history"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/policies"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/policies"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/policies/preview"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/policies/{policy_id}"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/policies/{policy_id}"),
                (Verb::Delete, "/api/v1/tenants/{tenant_id}/policies/{policy_id}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/policy-assignments"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/policy-assignments"),
                (Verb::Delete, "/api/v1/tenants/{tenant_id}/policy-assignments/{assignment_id}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/placement"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/devices/{device_id}/placement"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/tags"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/tags"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/tags/{tag_id}"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/tags/{tag_id}"),
                (Verb::Delete, "/api/v1/tenants/{tenant_id}/tags/{tag_id}"),
                (Verb::Get, "/api/v1/policies/global/{family}"),
                (Verb::Post, "/api/v1/policies/global/{family}/preview"),
                (Verb::Put, "/api/v1/policies/global/{family}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/updates"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/updates/hold"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/updates"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/updates/agents"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/updates/install"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/restart"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/update-decisions"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/update-decisions/preview"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/update-decisions"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/update-decisions/{decision_id}/withdraw"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/update-exceptions"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/update-exceptions"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-targets"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/patch-targets"),
                (Verb::Get, "/api/v1/update-decisions/global"),
                (Verb::Post, "/api/v1/update-decisions/global/preview"),
                (Verb::Post, "/api/v1/update-decisions/global"),
                (Verb::Post, "/api/v1/update-decisions/global/{decision_id}/withdraw"),
                (Verb::Get, "/api/v1/agent-releases"),
                (Verb::Get, "/api/v1/agent-rollouts"),
                (Verb::Post, "/api/v1/agent-rollouts/preview"),
                (Verb::Post, "/api/v1/agent-rollouts"),
                (Verb::Get, "/api/v1/agent-rollouts/{rollout_id}"),
                (Verb::Get, "/api/v1/agent-rollouts/{rollout_id}/targets"),
                (Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/pause"),
                (Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/resume"),
                (Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/end"),
                (Verb::Post, "/api/v1/agent-rollouts/{rollout_id}/set-aside"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/agent-update"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}/history"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/inventory/software"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/scripts"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/scripts"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/scripts/{script_id}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}/approval"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/archive"),
                (Verb::Get, "/api/v1/scripts"),
                (Verb::Post, "/api/v1/scripts"),
                (Verb::Get, "/api/v1/scripts/{script_id}"),
                (Verb::Get, "/api/v1/scripts/{script_id}/versions"),
                (Verb::Post, "/api/v1/scripts/{script_id}/versions"),
                (Verb::Get, "/api/v1/scripts/{script_id}/versions/{version_id}"),
                (Verb::Put, "/api/v1/scripts/{script_id}/versions/{version_id}/approval"),
                (Verb::Post, "/api/v1/scripts/{script_id}/archive"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/rules"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/rules"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/rules/{rule_id}"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/rules/{rule_id}"),
                (Verb::Delete, "/api/v1/tenants/{tenant_id}/rules/{rule_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/rules/{rule_id}/enable"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/rules/{rule_id}/disable"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/rules/{rule_id}/signing-requests"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/rules/{rule_id}/sign"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/rules/{rule_id}/runs"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/jobs"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/jobs/ad-hoc"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs/{job_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/cancel"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/output"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream"),
                (Verb::Get, "/api/v1/fleet/devices"),
                (Verb::Get, "/api/v1/fleet/compliance/defender"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/compliance/defender"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/compliance"),
                (Verb::Get, "/api/v1/patch-compliance/summary"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/summary"),
                (Verb::Get, "/api/v1/patch-compliance/devices"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/devices"),
                (Verb::Get, "/api/v1/patch-compliance/pending-reboots"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/pending-reboots"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/patch-history"),
                (Verb::Get, "/api/v1/patch-compliance/export"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/export"),
                (Verb::Get, "/api/v1/fleet/compliance/defender/export"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/compliance/defender/export"),
                (Verb::Get, "/api/v1/fleet/inventory/export"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/inventory/export"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/backup"),
                (Verb::Get, "/api/v1/backups/summary"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/backups/summary"),
                (Verb::Get, "/api/v1/backups/devices"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/backups/devices"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/backups/settings"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/backups/settings"),
                (Verb::Get, "/api/v1/fleet/alerts"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/members"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/alert-routes"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/alert-routes"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}"),
                (Verb::Patch, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}"),
                (Verb::Delete, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/remote-access-policy"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/remote-access-policy"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/rustdesk/connect"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/terminal"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/terminal-policy"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/terminal-policy"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/signing-requests"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/signing-requests/ad-hoc"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}/run"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}/cancel"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/signing"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/signing"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/signed-mode"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/signed-mode"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/signed-mode"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/protection-exceptions"),
                (Verb::Put, "/api/v1/tenants/{tenant_id}/protection-exceptions"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests/{request_id}/apply"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests"),
                (
                    Verb::Post,
                    "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests/{request_id}/apply",
                ),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests"),
                (
                    Verb::Post,
                    "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests/{request_id}/apply",
                ),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/signature-withdrawals"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/signature-withdrawals/statements"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/signature-withdrawals"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/signature-withdrawals/code"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/trust-changes"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/trust-changes/pcs"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/trust-changes"),
                (Verb::Post, "/api/v1/tenants/{tenant_id}/trust-changes/{device_id}/cancel"),
                (Verb::Get, "/api/v1/tenants/{tenant_id}/audit"),
                (Verb::Get, "/api/v1/audit"),
            ];

            let routes = operator_routes();
            let non_open_set: BTreeSet<(Verb, &str)> =
                routes.iter().filter(|r| r.access != Access::Open).map(|r| (r.verb, r.path)).collect();
            let walked_set: BTreeSet<(Verb, &str)> = WALKED_NON_OPEN.into_iter().collect();
            assert_eq!(
                walked_set, non_open_set,
                "every non-open route in operator_routes() must be covered by the MT-98 valid-resource walk"
            );

            let access_of = |verb: Verb, path: &str| -> Access {
                routes
                    .iter()
                    .find(|r| r.verb == verb && r.path == path)
                    .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                    .access
            };

            // With a release in its store, so that a rollout can be started (`MT-193`).
            let store = super::super::releases::Store::new();
            let version = super::super::releases::v(1, 5);
            store.add(version, super::super::releases::v(0, 0), b"the agent, version 1.5");
            let keys = super::super::releases::release_keys();
            let Some(owned) = World::start_with_releases(walk_bounds(), store.path(), keys).await else { return };
            super::super::releases::until("the look", || owned.state().0.releases.count() == 1).await;
            let world = &owned;
            let cast = Cast::assemble(world).await;

            // MT-66: even when a super_admin also holds a lower tenant role row (`Auditor`) in tenant A,
            // that tenant role row is ignored and they keep every super_admin permission in tenant A.
            world.give(&cast.tenant_a, &cast.admin, &cast.admin, Role::Auditor).await;

            // Assemble mutable cast members, each with a registered passkey.
            let mut members = Vec::with_capacity(5);
            for (idx, (account, role_in_a)) in cast.members().into_iter().enumerate() {
                let s = world.session(account).await;
                let mut auth = Authenticator::new(&format!("p12b-cast-{idx}"));
                let pk = add_passkey(world, &s, &mut auth, &format!("Primary {idx}")).await;
                members.push(Member {
                    account: account.clone(),
                    auth,
                    passkey_id: pk.id,
                    role_in_a,
                    is_super_admin: account.id == cast.admin.id,
                });
            }

            // Additional fixture operators for target resources:
            // - `role_subject`: receives/loses roles in tenant A during `PUT /tenants/{id}/roles`
            // - `managed_subject`: read/renamed/recovered during `/operators/{id}` routes
            // - `no_pk_op`: has password+TOTP and 0 passkeys (tests 409 on step-up/passkey/options)
            let role_subject = world.operator("role-subject", false).await;
            let managed_subject = world.operator("managed-subject", false).await;
            let no_pk_op = world.operator("no-passkey-op", false).await;
            let admin_account = cast.admin.clone();

            let mut audit = AuditCursor::start(world, &cast.tenant_a, &admin_account).await;
            let mut walked_seen: BTreeSet<(Verb, &'static str)> = BTreeSet::new();

            // Helper macro to record a walked route and verify unauthenticated rejection with valid path/body.
            let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
                assert_eq!(
                    (reply.status, error_code(reply).as_str()),
                    (401, "unauthenticated"),
                    "unauthenticated {verb:?} {template}: {}",
                    reply.text()
                );
            };

            let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
            let basic_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp];

            // =========================================================================
            // 1. Session routes (7 routes)
            // =========================================================================

            // --- Route: GET /api/v1/session ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/session");
                walked_seen.insert((verb, tmpl));
                let r = world.call("GET", tmpl, None, None).await;
                assert_unauth(&r, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", tmpl, Some(&s), None).await;
                        assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                        let info: SessionInfo = serde_json::from_slice(&r.body).expect("SessionInfo");
                        assert_eq!(info.operator.id, m.account.id);
                        assert_eq!(info.step_up_until_ms.is_some(), proof.is_fresh());
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                    }
                }
            }

            // --- Route: POST /api/v1/session/activity ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/session/activity");
                walked_seen.insert((verb, tmpl));
                let r = world.call("POST", tmpl, None, None).await;
                assert_unauth(&r, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("POST", tmpl, Some(&s), None).await;
                        assert_eq!(r.status, 204, "{tmpl} {} {proof:?}", m.account.email);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                    }
                }
            }

            // --- Route: DELETE /api/v1/session ---
            {
                let (verb, tmpl) = (Verb::Delete, "/api/v1/session");
                walked_seen.insert((verb, tmpl));
                let r = world.call("DELETE", tmpl, None, None).await;
                assert_unauth(&r, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, sibling) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("DELETE", tmpl, Some(&s), None).await;
                        assert_eq!(r.status, 204, "{tmpl} {} {proof:?}", m.account.email);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        assert_eq!(actions(&p), ["operator.sign_out"]);
                        assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                        assert!(detail_str(&p[0], "session").is_some());
                        // State change: signed-out session is revoked; sibling session remains live.
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&s), None).await.status, 401);
                        if let Some(sib) = sibling {
                            assert_eq!(world.call("GET", "/api/v1/session", Some(&sib), None).await.status, 200);
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/session/step-up ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/session/step-up");
                walked_seen.insert((verb, tmpl));
                let r = world.call("POST", tmpl, None, Some(r#"{"totp":"123456"}"#)).await;
                assert_unauth(&r, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    // Wrong TOTP code -> 403 step_up_failed, writes operator.step_up_failed (MT-45, OA-75).
                    let (s, _) =
                        session_in_proof(world, m, Proof::Never, &mut audit, &cast.tenant_a, &admin_account).await;
                    let bad = wrong_totp_code(&m.account.seed, world.now_ms());
                    let fail = world.call("POST", tmpl, Some(&s), Some(&json!({ "totp": bad }).to_string())).await;
                    assert_eq!((fail.status, error_code(&fail).as_str()), (403, "step_up_failed"));
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(t.is_empty());
                    assert_eq!(actions(&p), ["operator.step_up_failed"]);
                    assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                    assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                    assert_eq!(detail_str(&p[0], "method"), Some("totp"));
                    assert!(detail_str(&p[0], "session").is_some());

                    // Valid TOTP step-up for never/stale/fresh -> 200 + operator.step_up.
                    for proof in [Proof::Never, Proof::Stale, Proof::FreshTotp] {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let ok = prove_step_up_with_totp(world, &s, &m.account).await;
                        assert_eq!(ok.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, ok.text());
                        let info: SessionInfo = serde_json::from_slice(&ok.body).expect("SessionInfo");
                        assert!(info.step_up_until_ms.is_some());
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        assert_eq!(actions(&p), ["operator.step_up"]);
                        assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                        assert_eq!(detail_str(&p[0], "method"), Some("totp"));
                        assert!(detail_str(&p[0], "session").is_some());
                    }
                }
            }

            // --- Routes: POST /api/v1/session/step-up/passkey/options and /passkey ---
            {
                let (v_opts, t_opts) = (Verb::Post, "/api/v1/session/step-up/passkey/options");
                let (v_fin, t_fin) = (Verb::Post, "/api/v1/session/step-up/passkey");
                walked_seen.insert((v_opts, t_opts));
                walked_seen.insert((v_fin, t_fin));

                assert_unauth(&world.call("POST", t_opts, None, Some("{}")).await, v_opts, t_opts);
                let dummy_body =
                    json!({ "ceremony_id": Id::from_bytes([9; 16]).as_str(), "credential": {} }).to_string();
                assert_unauth(&world.call("POST", t_fin, None, Some(&dummy_body)).await, v_fin, t_fin);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // Conditional outcome: operator with 0 passkeys -> 409 conflict, 0 audit (OA-43).
                let no_pk_session = world.session(&no_pk_op).await;
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let conflict = world.call("POST", t_opts, Some(&no_pk_session), Some("{}")).await;
                assert_eq!((conflict.status, error_code(&conflict).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in [Proof::Never, Proof::Stale, Proof::WrongSession] {
                        let (s, sibling) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let opts = world.call("POST", t_opts, Some(&s), Some("{}")).await;
                        assert_eq!(opts.status, 200, "{t_opts} {} {proof:?}: {}", m.account.email, opts.text());
                        let c_cookie = ceremony_cookie_of(&opts);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // Wrong-session ceremony: finish s's ceremony from sibling session -> 403 step_up_failed
                        // with reason "ceremony", without consuming s's ceremony (OA-12, OA-14).
                        if let Some(sib) = sibling {
                            let cred = m.auth.assert(ORIGIN, &public_key_of(&opts.body), &Fault::default());
                            let body =
                                json!({ "ceremony_id": id_of(&opts.body).as_str(), "credential": cred }).to_string();
                            let wrong_s =
                                world.call("POST", t_fin, Some(&join_cookies(&sib, &c_cookie)), Some(&body)).await;
                            assert_eq!((wrong_s.status, error_code(&wrong_s).as_str()), (403, "step_up_failed"));
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(t.is_empty());
                            assert_eq!(actions(&p), ["operator.step_up_failed"]);
                            assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                            assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                            assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
                            assert_eq!(detail_str(&p[0], "reason"), Some("ceremony"));
                            assert!(detail_str(&p[0], "session").is_some());
                        }

                        // Original session completes its own ceremony -> 200 + operator.step_up (method=passkey).
                        let cred = m.auth.assert(ORIGIN, &public_key_of(&opts.body), &Fault::default());
                        let body = json!({ "ceremony_id": id_of(&opts.body).as_str(), "credential": cred }).to_string();
                        let ok = world.call("POST", t_fin, Some(&join_cookies(&s, &c_cookie)), Some(&body)).await;
                        assert_eq!(ok.status, 200, "{t_fin} {} {proof:?}: {}", m.account.email, ok.text());
                        let info: SessionInfo = serde_json::from_slice(&ok.body).expect("SessionInfo");
                        assert!(info.step_up_until_ms.is_some());
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        assert_eq!(actions(&p), ["operator.step_up"]);
                        assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                        assert_eq!(detail_str(&p[0], "method"), Some("passkey"));
                        assert_eq!(detail_str(&p[0], "passkey"), Some(m.passkey_id.as_str()));
                        assert!(detail_str(&p[0], "session").is_some());
                    }
                }
            }

            // --- Route: GET /api/v1/account/factors ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/account/factors");
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", tmpl, Some(&s), None).await;
                        assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                        let factors: AccountFactors = serde_json::from_slice(&r.body).expect("AccountFactors");
                        assert!(factors.password && factors.totp);
                        assert_eq!(factors.passkeys.len(), 1);
                        assert_eq!(factors.passkeys[0].id, m.passkey_id);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                    }
                }
            }

            // =========================================================================
            // 2. Own-account Action routes (7 routes: Action::ChangeOwnCredentials,
            //    ALL 4 roles allowed, StepUp::Always)
            // =========================================================================

            // --- Route: PUT /api/v1/account/password ---
            {
                let (verb, tmpl) = (Verb::Put, "/api/v1/account/password");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let unauth_body = r#"{"new_password":"unauth password change"}"#;
                assert_unauth(&world.call("PUT", tmpl, None, Some(unauth_body)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for (idx, m) in members.iter_mut().enumerate() {
                    for (p_idx, proof) in all_proofs.into_iter().enumerate() {
                        let (s, sibling) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let candidate = format!("rotated-pw-{idx}-{p_idx}-valid");
                        let body = json!({ "new_password": candidate }).to_string();
                        let reply = world.call("PUT", tmpl, Some(&s), Some(&body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(reply.status, 204, "{tmpl} {} {proof:?}: {}", m.account.email, reply.text());
                                assert_eq!(actions(&p), ["operator.password_change"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    p[0].entry.target,
                                    Some(("operator".to_owned(), Some(m.account.id.clone())))
                                );
                                let ended_count: u64 = detail_str(&p[0], "other_sessions_ended")
                                    .expect("other_sessions_ended")
                                    .parse()
                                    .expect("numeric other_sessions_ended");
                                assert!(ended_count >= 1, "expected >= 1 sibling session ended");
                                assert_no_secret_leaked(&p, &[&candidate, &m.account.email]);
                                // State change: sibling session ended, caller alive, new password signs in.
                                if let Some(sib) = sibling {
                                    assert_eq!(
                                        world.call("GET", "/api/v1/session", Some(&sib), None).await.status,
                                        401
                                    );
                                }
                                assert_eq!(world.call("GET", "/api/v1/session", Some(&s), None).await.status, 200);
                                m.account.password = candidate;
                                assert_eq!(world.sign_in(&m.account).await.status, 200);
                                audit.sync(world, &cast.tenant_a, &admin_account).await;
                            }
                            other => {
                                assert_gate_refusal(&reply, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty(), "refused {tmpl} writes no audit entry");
                                // Old password still works (state unchanged).
                                assert_eq!(world.sign_in(&m.account).await.status, 200);
                                audit.sync(world, &cast.tenant_a, &admin_account).await;
                            }
                        }
                    }
                }
            }

            // --- Routes: POST /api/v1/account/passkeys/options, /passkeys, /passkeys/confirm,
            //             DELETE /api/v1/account/passkeys/{passkey_id} ---
            {
                let (v_opt, t_opt) = (Verb::Post, "/api/v1/account/passkeys/options");
                let (v_reg, t_reg) = (Verb::Post, "/api/v1/account/passkeys");
                let (v_cnf, t_cnf) = (Verb::Post, "/api/v1/account/passkeys/confirm");
                let (v_del, t_del) = (Verb::Delete, "/api/v1/account/passkeys/{passkey_id}");
                walked_seen.insert((v_opt, t_opt));
                walked_seen.insert((v_reg, t_reg));
                walked_seen.insert((v_cnf, t_cnf));
                walked_seen.insert((v_del, t_del));

                let dummy_cid = Id::from_bytes([11; 16]);
                assert_unauth(&world.call("POST", t_opt, None, Some("{}")).await, v_opt, t_opt);
                assert_unauth(
                    &world
                        .call(
                            "POST",
                            t_reg,
                            None,
                            Some(
                                &json!({"ceremony_id": dummy_cid.as_str(), "label": "K", "credential": {}}).to_string(),
                            ),
                        )
                        .await,
                    v_reg,
                    t_reg,
                );
                assert_unauth(
                    &world
                        .call(
                            "POST",
                            t_cnf,
                            None,
                            Some(&json!({"ceremony_id": dummy_cid.as_str(), "credential": {}}).to_string()),
                        )
                        .await,
                    v_cnf,
                    t_cnf,
                );
                assert_unauth(
                    &world
                        .call("DELETE", &format!("/api/v1/account/passkeys/{}", members[0].passkey_id), None, None)
                        .await,
                    v_del,
                    t_del,
                );
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // Walk all 5 cast members across never, stale, wrong-session, fresh-TOTP, fresh-passkey.
                for (m_idx, m) in members.iter_mut().enumerate() {
                    // Gate refusals with valid resources:
                    // 1. options with never/stale/wrong-session -> 403 step_up_required, 0 audit.
                    for proof in [Proof::Never, Proof::Stale, Proof::WrongSession] {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("POST", t_opt, Some(&s), Some("{}")).await;
                        assert_gate_refusal(
                            &r,
                            GateExpect::StepUpRequired,
                            &format!("{t_opt} {} {proof:?}", m.account.email),
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // DELETE existing real passkey with never/stale/wrong-session -> 403 step_up_required, 0 audit.
                        let del_path = format!("/api/v1/account/passkeys/{}", m.passkey_id);
                        let dr = world.call("DELETE", &del_path, Some(&s), None).await;
                        assert_gate_refusal(
                            &dr,
                            GateExpect::StepUpRequired,
                            &format!("{t_del} {} {proof:?}", m.account.email),
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                    }

                    // 2. Real ceremony begun while fresh, then step-up goes stale (still inside 600s ceremony):
                    //    valid /passkeys body and valid /passkeys/confirm body are refused 403 step_up_required
                    //    without consuming the ceremony (OA-14), then succeed after fresh step-up (both TOTP and passkey)!
                    for (round, fresh_proof) in [Proof::FreshTotp, Proof::FreshPasskey].into_iter().enumerate() {
                        let (s, sibling) =
                            session_in_proof(world, m, fresh_proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let mut extra_auth = Authenticator::new(&format!("p12b-extra-{m_idx}-{round}"));

                        // Step 1: options -> 200, 0 audit.
                        let opts = world.call("POST", t_opt, Some(&s), Some("{}")).await;
                        assert_eq!(opts.status, 200, "{t_opt} {} {fresh_proof:?}", m.account.email);
                        let c_cookie = ceremony_cookie_of(&opts);
                        let both = join_cookies(&s, &c_cookie);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // Build a genuinely valid registration body for this ceremony.
                        let reg_cred = extra_auth.register(ORIGIN, &public_key_of(&opts.body), &Fault::default());
                        let reg_body = json!({
                            "ceremony_id": id_of(&opts.body).as_str(),
                            "label": format!("Extra {m_idx}-{round}"),
                            "credential": reg_cred,
                        })
                        .to_string();

                        // Wrong-session ceremony with fresh step-up -> 400 passkey_refused, 0 audit, s's ceremony intact.
                        if let Some(sib) = &sibling {
                            let ws =
                                world.call("POST", t_reg, Some(&join_cookies(sib, &c_cookie)), Some(&reg_body)).await;
                            assert_eq!((ws.status, error_code(&ws).as_str()), (400, "passkey_refused"));
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                        }

                        // Let step-up go stale (300s < 600s ceremony life), then create a fresh sibling session
                        // so `s` tests Stale+WrongSession and `never_s` tests Never+WrongSession against the valid
                        // /passkeys body — both must be refused 403 step_up_required, 0 audit, unconsumed (OA-14).
                        world.wall().advance_ms(PROOF_WINDOW_MS);
                        let _fresh_sib_reg = world.session(&m.account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        let stale_reg = world.call("POST", t_reg, Some(&both), Some(&reg_body)).await;
                        assert_gate_refusal(
                            &stale_reg,
                            GateExpect::StepUpRequired,
                            "stale+wrong-session /account/passkeys",
                        );
                        let never_s = session_without_step_up(world, &m.account.id).await;
                        let never_reg =
                            world.call("POST", t_reg, Some(&join_cookies(&never_s, &c_cookie)), Some(&reg_body)).await;
                        assert_gate_refusal(
                            &never_reg,
                            GateExpect::StepUpRequired,
                            "never+wrong-session /account/passkeys",
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // Re-prove step-up on `s` using `fresh_proof` and submit the same unconsumed ceremony -> 200, 0 audit!
                        let reproved = match fresh_proof {
                            Proof::FreshTotp => prove_step_up_with_totp(world, &s, &m.account).await,
                            Proof::FreshPasskey => prove_step_up_with_passkey(world, &s, &mut m.auth).await,
                            _ => unreachable!(),
                        };
                        assert_eq!(reproved.status, 200);
                        audit.sync(world, &cast.tenant_a, &admin_account).await;

                        let reg = world.call("POST", t_reg, Some(&both), Some(&reg_body)).await;
                        assert_eq!(reg.status, 200, "{t_reg} {} {fresh_proof:?}: {}", m.account.email, reg.text());
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty(), "/account/passkeys writes no audit entry");

                        // Build valid confirming assertion body.
                        let cnf_cred = extra_auth.assert(ORIGIN, &public_key_of(&reg.body), &Fault::default());
                        let cnf_body = json!({
                            "ceremony_id": id_of(&reg.body).as_str(),
                            "credential": cnf_cred,
                        })
                        .to_string();

                        // Wrong-session ceremony on confirm (sibling with fresh step-up) -> 400 passkey_refused, 0 audit.
                        let fresh_sib = world.session(&m.account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        let ws_cnf = world
                            .call("POST", t_cnf, Some(&join_cookies(&fresh_sib, &c_cookie)), Some(&cnf_body))
                            .await;
                        assert_eq!((ws_cnf.status, error_code(&ws_cnf).as_str()), (400, "passkey_refused"));
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // Stale + Never + WrongSession proof on confirm -> 403 step_up_required, 0 audit,
                        // nothing stored, fresh sibling still alive, ceremony unconsumed (OA-14).
                        world.wall().advance_ms(PROOF_WINDOW_MS);
                        let fresh_sib_cnf = world.session(&m.account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        let stale_cnf = world.call("POST", t_cnf, Some(&both), Some(&cnf_body)).await;
                        assert_gate_refusal(
                            &stale_cnf,
                            GateExpect::StepUpRequired,
                            "stale+wrong-session /account/passkeys/confirm",
                        );
                        let never_cnf_s = session_without_step_up(world, &m.account.id).await;
                        let never_cnf = world
                            .call("POST", t_cnf, Some(&join_cookies(&never_cnf_s, &c_cookie)), Some(&cnf_body))
                            .await;
                        assert_gate_refusal(
                            &never_cnf,
                            GateExpect::StepUpRequired,
                            "never+wrong-session /account/passkeys/confirm",
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib), None).await.status, 200);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib_cnf), None).await.status, 200);

                        // Re-prove step-up on `s`, complete confirm -> 201 PasskeyInfo, 1 operator.passkey_add, siblings ended!
                        let reproved = match fresh_proof {
                            Proof::FreshTotp => prove_step_up_with_totp(world, &s, &m.account).await,
                            Proof::FreshPasskey => prove_step_up_with_passkey(world, &s, &mut m.auth).await,
                            _ => unreachable!(),
                        };
                        assert_eq!(reproved.status, 200);
                        audit.sync(world, &cast.tenant_a, &admin_account).await;

                        let cnf = world.call("POST", t_cnf, Some(&both), Some(&cnf_body)).await;
                        assert_eq!(cnf.status, 201, "{t_cnf} {} {fresh_proof:?}: {}", m.account.email, cnf.text());
                        let added: PasskeyInfo = serde_json::from_slice(&cnf.body).expect("PasskeyInfo");
                        assert_eq!(added.algorithm, PasskeyAlgorithm::Es256);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        assert_eq!(actions(&p), ["operator.passkey_add"]);
                        assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                        assert_eq!(detail_str(&p[0], "passkey"), Some(added.id.as_str()));
                        assert_eq!(detail_str(&p[0], "algorithm"), Some("ES256"));
                        assert_eq!(detail_bool(&p[0], "backup_eligible"), Some(false));
                        assert!(detail_int(&p[0], "sessions_ended").unwrap_or(0) >= 2);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib), None).await.status, 401);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib_cnf), None).await.status, 401);

                        // Verify factors now lists 2 passkeys.
                        let factors_r = world.call("GET", "/api/v1/account/factors", Some(&s), None).await;
                        let factors: AccountFactors = serde_json::from_slice(&factors_r.body).expect("factors");
                        assert_eq!(factors.passkeys.len(), 2);

                        // Now delete the added passkey -> 204, 1 operator.passkey_remove, sibling ended!
                        let del_sib = world.session(&m.account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        let del_reply = world
                            .call("DELETE", &format!("/api/v1/account/passkeys/{}", added.id), Some(&s), None)
                            .await;
                        assert_eq!(
                            del_reply.status,
                            204,
                            "{t_del} {} {fresh_proof:?}: {}",
                            m.account.email,
                            del_reply.text()
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        assert_eq!(actions(&p), ["operator.passkey_remove"]);
                        assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                        assert_eq!(detail_str(&p[0], "passkey"), Some(added.id.as_str()));
                        assert_eq!(detail_str(&p[0], "algorithm"), Some("ES256"));
                        assert_eq!(detail_bool(&p[0], "backup_eligible"), Some(false));
                        assert!(detail_int(&p[0], "sessions_ended").unwrap_or(0) >= 1);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&del_sib), None).await.status, 401);

                        let factors_after: AccountFactors = serde_json::from_slice(
                            &world.call("GET", "/api/v1/account/factors", Some(&s), None).await.body,
                        )
                        .expect("factors");
                        assert_eq!(factors_after.passkeys.len(), 1);
                    }
                }

                // Cross-operator passkey deletion: trying to delete another operator's valid passkey_id -> 404, 0 audit.
                let admin_s = world.session(&members[0].account).await;
                let other_pk_id = members[1].passkey_id.clone();
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let cross_del = world
                    .call("DELETE", &format!("/api/v1/account/passkeys/{other_pk_id}"), Some(&admin_s), None)
                    .await;
                assert_eq!((cross_del.status, error_code(&cross_del).as_str()), (404, "not_found"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());
                let other_s = world.session(&members[1].account).await;
                let other_factors: AccountFactors = serde_json::from_slice(
                    &world.call("GET", "/api/v1/account/factors", Some(&other_s), None).await.body,
                )
                .expect("factors");
                assert_eq!(other_factors.passkeys.len(), 1);

                // OA-67 / OA-69 (P1.2v note): `limit` (11th passkey) is the ONE refusal of registration that is
                // `409 conflict` (not `400 passkey_refused`), writing 0 audit entries.
                let limit_op = world.operator("ten-passkeys", false).await;
                let limit_s = world.session(&limit_op).await;
                for i in 0..10 {
                    let mut auth = Authenticator::new(&format!("p12b-limit-{i}"));
                    let _ = add_passkey(world, &limit_s, &mut auth, &format!("Key {i}")).await;
                }
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let opts_11 = world.call("POST", t_opt, Some(&limit_s), Some("{}")).await;
                assert_eq!(opts_11.status, 200);
                let c_11 = ceremony_cookie_of(&opts_11);
                let mut auth_11 = Authenticator::new("p12b-limit-11");
                let cred_11 = auth_11.register(ORIGIN, &public_key_of(&opts_11.body), &Fault::default());
                let body_11 = json!({
                    "ceremony_id": id_of(&opts_11.body).as_str(),
                    "label": "Eleventh",
                    "credential": cred_11,
                })
                .to_string();
                let reg_11 = world.call("POST", t_reg, Some(&join_cookies(&limit_s, &c_11)), Some(&body_11)).await;
                assert_eq!((reg_11.status, error_code(&reg_11).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty(), "OA-69 limit refusal writes no audit entry");

                // OA-38 & OA-39: passkey-only operator cannot remove their last passkey (409, 0 audit) and
                // cannot begin TOTP replacement without a password (409, 0 audit).
                let admin_s = world.session(&members[0].account).await;
                let created_pk_only_r = world
                    .call(
                        "POST",
                        "/api/v1/operators",
                        Some(&admin_s),
                        Some(r#"{"email":"pk-only-walk@example.test","display_name":"PK Only","is_super_admin":false,"setup_lifetime_s":3600}"#),
                    )
                    .await;
                assert_eq!(created_pk_only_r.status, 201);
                let created_pk_only: CreatedOperator =
                    serde_json::from_slice(&created_pk_only_r.body).expect("CreatedOperator");
                let mut pk_only_auth = Authenticator::new("p12b-pk-only");
                let so = world
                    .call(
                        "POST",
                        "/api/v1/setup/passkey/options",
                        None,
                        Some(&json!({"setup_token": created_pk_only.setup_token}).to_string()),
                    )
                    .await;
                let sc = ceremony_cookie_of(&so);
                let sr_cred = pk_only_auth.register(ORIGIN, &public_key_of(&so.body), &Fault::default());
                let sr = world
                    .call(
                        "POST",
                        "/api/v1/setup/passkey",
                        Some(&sc),
                        Some(&json!({"setup_token": created_pk_only.setup_token, "ceremony_id": id_of(&so.body).as_str(), "label": "Sole", "credential": sr_cred}).to_string()),
                    )
                    .await;
                let sc_cred = pk_only_auth.assert(ORIGIN, &public_key_of(&sr.body), &Fault::default());
                let sc_r = world
                    .call(
                        "POST",
                        "/api/v1/setup/passkey/confirm",
                        Some(&sc),
                        Some(&json!({"setup_token": created_pk_only.setup_token, "ceremony_id": id_of(&sr.body).as_str(), "credential": sc_cred}).to_string()),
                    )
                    .await;
                assert_eq!(sc_r.status, 204);
                let (pk_only_login, pk_only_cookie) = sign_in_with_passkey(world, &mut pk_only_auth).await;
                assert_eq!(pk_only_login.status, 200);
                let pk_only_cookie = pk_only_cookie.expect("session");
                let pk_only_factors: AccountFactors = serde_json::from_slice(
                    &world.call("GET", "/api/v1/account/factors", Some(&pk_only_cookie), None).await.body,
                )
                .expect("factors");
                let sole_pk_id = pk_only_factors.passkeys[0].id.clone();

                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let last_del = world
                    .call("DELETE", &format!("/api/v1/account/passkeys/{sole_pk_id}"), Some(&pk_only_cookie), None)
                    .await;
                assert_eq!((last_del.status, error_code(&last_del).as_str()), (409, "conflict"));
                let no_pw_totp = world.call("POST", "/api/v1/account/totp", Some(&pk_only_cookie), Some("{}")).await;
                assert_eq!((no_pw_totp.status, error_code(&no_pw_totp).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());
            }

            // --- Routes: POST /api/v1/account/totp and PUT /api/v1/account/totp ---
            {
                let (v_beg, t_beg) = (Verb::Post, "/api/v1/account/totp");
                let (v_cnf, t_cnf) = (Verb::Put, "/api/v1/account/totp");
                walked_seen.insert((v_beg, t_beg));
                walked_seen.insert((v_cnf, t_cnf));

                assert_unauth(&world.call("POST", t_beg, None, Some("{}")).await, v_beg, t_beg);
                assert_unauth(
                    &world
                        .call(
                            "PUT",
                            t_cnf,
                            None,
                            Some(
                                &json!({"ceremony_id": Id::from_bytes([12; 16]).as_str(), "totp": "123456"})
                                    .to_string(),
                            ),
                        )
                        .await,
                    v_cnf,
                    t_cnf,
                );
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in [Proof::Never, Proof::Stale, Proof::WrongSession] {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("POST", t_beg, Some(&s), Some("{}")).await;
                        assert_gate_refusal(
                            &r,
                            GateExpect::StepUpRequired,
                            &format!("{t_beg} {} {proof:?}", m.account.email),
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                    }

                    for fresh_proof in [Proof::FreshTotp, Proof::FreshPasskey] {
                        let (s, _) =
                            session_in_proof(world, m, fresh_proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let beg = world.call("POST", t_beg, Some(&s), Some("{}")).await;
                        assert_eq!(beg.status, 200, "{t_beg} {} {fresh_proof:?}: {}", m.account.email, beg.text());
                        let c_cookie = ceremony_cookie_of(&beg);
                        let both = join_cookies(&s, &c_cookie);
                        let pending: PendingTotp = serde_json::from_slice(&beg.body).expect("PendingTotp");
                        let new_seed = decode_base32(&pending.totp_secret);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // Wrong-session ceremony on PUT /account/totp -> 403 step_up_failed, 0 audit, s's ceremony intact.
                        let fresh_sib = world.session(&m.account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        let code_now = new_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
                        let valid_body = json!({ "ceremony_id": pending.ceremony_id, "totp": code_now }).to_string();
                        let ws = world
                            .call("PUT", t_cnf, Some(&join_cookies(&fresh_sib, &c_cookie)), Some(&valid_body))
                            .await;
                        assert_eq!((ws.status, error_code(&ws).as_str()), (403, "step_up_failed"));
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        // Stale + Never + WrongSession proof with valid PUT /account/totp body -> 403 step_up_required,
                        // 0 audit, fresh sibling stays alive, ceremony unconsumed (OA-14).
                        world.wall().advance_ms(PROOF_WINDOW_MS);
                        let fresh_sib_totp = world.session(&m.account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        let code_stale = new_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
                        let stale_body = json!({ "ceremony_id": pending.ceremony_id, "totp": code_stale }).to_string();
                        let stale_r = world.call("PUT", t_cnf, Some(&both), Some(&stale_body)).await;
                        assert_gate_refusal(
                            &stale_r,
                            GateExpect::StepUpRequired,
                            "stale+wrong-session PUT /account/totp",
                        );
                        let never_totp_s = session_without_step_up(world, &m.account.id).await;
                        let never_r = world
                            .call("PUT", t_cnf, Some(&join_cookies(&never_totp_s, &c_cookie)), Some(&stale_body))
                            .await;
                        assert_gate_refusal(
                            &never_r,
                            GateExpect::StepUpRequired,
                            "never+wrong-session PUT /account/totp",
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib_totp), None).await.status, 200);

                        // Re-prove step-up on `s`; test OA-39 wrong code for pending seed -> 403 step_up_failed,
                        // writes ZERO audit entries (P1.2v note!), consumes ceremony, keeps old seed!
                        let reproved = match fresh_proof {
                            Proof::FreshTotp => prove_step_up_with_totp(world, &s, &m.account).await,
                            Proof::FreshPasskey => prove_step_up_with_passkey(world, &s, &mut m.auth).await,
                            _ => unreachable!(),
                        };
                        assert_eq!(reproved.status, 200);
                        audit.sync(world, &cast.tenant_a, &admin_account).await;

                        let right_for_pending = new_seed.code_text_at(TotpSeed::step_at(world.now_ms()));
                        let bad_code = wrong_totp_code(&new_seed, world.now_ms());
                        let wrong_code_r = world
                            .call(
                                "PUT",
                                t_cnf,
                                Some(&both),
                                Some(&json!({ "ceremony_id": pending.ceremony_id, "totp": bad_code }).to_string()),
                            )
                            .await;
                        assert_eq!((wrong_code_r.status, error_code(&wrong_code_r).as_str()), (403, "step_up_failed"));
                        // Ceremony was consumed by the wrong code: retrying with the valid code also fails with 0 audit (OA-14, OA-39).
                        let consumed_totp = world
                            .call(
                                "PUT",
                                t_cnf,
                                Some(&both),
                                Some(
                                    &json!({ "ceremony_id": pending.ceremony_id, "totp": right_for_pending })
                                        .to_string(),
                                ),
                            )
                            .await;
                        assert_eq!(
                            (consumed_totp.status, error_code(&consumed_totp).as_str()),
                            (403, "step_up_failed")
                        );
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty(), "OA-39 wrong code for pending seed writes no entry");
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib), None).await.status, 200);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib_totp), None).await.status, 200);

                        // Re-begin and confirm with right code -> 204, 1 operator.totp_replace, siblings ended!
                        let beg2 = world.call("POST", t_beg, Some(&both), Some("{}")).await;
                        assert_eq!(beg2.status, 200);
                        let pending2: PendingTotp = serde_json::from_slice(&beg2.body).expect("PendingTotp");
                        let seed2 = decode_base32(&pending2.totp_secret);
                        let good_code = seed2.code_text_at(TotpSeed::step_at(world.now_ms()));
                        let ok = world
                            .call(
                                "PUT",
                                t_cnf,
                                Some(&both),
                                Some(&json!({ "ceremony_id": pending2.ceremony_id, "totp": good_code }).to_string()),
                            )
                            .await;
                        assert_eq!(ok.status, 204, "{t_cnf} {} {fresh_proof:?}: {}", m.account.email, ok.text());
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        assert_eq!(actions(&p), ["operator.totp_replace"]);
                        assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(m.account.id.clone()))));
                        assert!(detail_int(&p[0], "sessions_ended").unwrap_or(0) >= 2);
                        assert_no_secret_leaked(&p, &[&pending2.totp_secret, &m.account.email]);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib), None).await.status, 401);
                        assert_eq!(world.call("GET", "/api/v1/session", Some(&fresh_sib_totp), None).await.status, 401);

                        // Old seed rejected; new seed signs in!
                        let old_sign_in = world.sign_in(&m.account).await;
                        assert_eq!(old_sign_in.status, 401);
                        m.account.seed = seed2;
                        assert_eq!(world.sign_in(&m.account).await.status, 200);
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                    }
                }
            }

            // Keep admin_account synced after admin's password & TOTP rotation above.
            let admin_account = members[0].account.clone();

            // =========================================================================
            // 3. Platform Action routes (7 routes)
            // =========================================================================

            // --- Route: GET /api/v1/operators ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/operators");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", tmpl, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                                let page: Page<OperatorInfo> = serde_json::from_slice(&r.body).expect("Page");
                                assert!(page.items.iter().any(|op| op.id == managed_subject.id));
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
            }

            // --- Route: GET /api/v1/operators/{operator_id} ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/operators/{operator_id}");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let target_path = format!("/api/v1/operators/{}", managed_subject.id);
                assert_unauth(&world.call("GET", &target_path, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        // Non-super_admin is refused 403 even when asking for their own operator_id (MT-87, OA-24).
                        let path = if m.is_super_admin {
                            target_path.clone()
                        } else {
                            format!("/api/v1/operators/{}", m.account.id)
                        };
                        let r = world.call("GET", &path, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                                let info: OperatorInfo = serde_json::from_slice(&r.body).expect("OperatorInfo");
                                assert_eq!(info.id, managed_subject.id);
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
                // Unknown operator_id as super_admin -> 404, 0 audit.
                let admin_s = world.session(&members[0].account).await;
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let missing = world
                    .call("GET", "/api/v1/operators/00000000-0000-4000-8000-000000000000", Some(&admin_s), None)
                    .await;
                assert_eq!((missing.status, error_code(&missing).as_str()), (404, "not_found"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());
            }

            // --- Route: POST /api/v1/operators ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/operators");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let unauth_body = r#"{"email":"unauth-op@example.test","display_name":"Unauth","is_super_admin":false,"setup_lifetime_s":null}"#;
                assert_unauth(&world.call("POST", tmpl, None, Some(unauth_body)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for (m_idx, m) in members.iter_mut().enumerate() {
                    for (p_idx, proof) in all_proofs.into_iter().enumerate() {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let email = format!("walk-created-{m_idx}-{p_idx}@example.test");
                        let body = json!({
                            "email": email,
                            "display_name": format!("Created {m_idx}-{p_idx}"),
                            "is_super_admin": false,
                            "setup_lifetime_s": null,
                        })
                        .to_string();
                        let r = world.call("POST", tmpl, Some(&s), Some(&body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let created: CreatedOperator =
                                    serde_json::from_slice(&r.body).expect("CreatedOperator");
                                assert_eq!(created.operator.email, email);
                                assert_eq!(actions(&p), ["operator.create"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    p[0].entry.target,
                                    Some(("operator".to_owned(), Some(created.operator.id.clone())))
                                );
                                assert_eq!(detail_bool(&p[0], "is_super_admin"), Some(false));
                                assert!(detail_str(&p[0], "setup_token").is_some());
                                assert_no_secret_leaked(&p, &[&created.setup_token]);
                                // State change: operator is immediately visible in GET /operators/{id}.
                                let show = world
                                    .call("GET", &format!("/api/v1/operators/{}", created.operator.id), Some(&s), None)
                                    .await;
                                assert_eq!(show.status, 200);
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: PUT /api/v1/operators/{operator_id} ---
            let no_factor_id = {
                let (verb, tmpl) = (Verb::Put, "/api/v1/operators/{operator_id}");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let target_path = format!("/api/v1/operators/{}", managed_subject.id);
                let unauth_body = json!({
                    "email": managed_subject.email,
                    "display_name": "Unauth Rename",
                    "is_super_admin": false,
                    "disabled": false,
                })
                .to_string();
                assert_unauth(&world.call("PUT", &target_path, None, Some(&unauth_body)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut current_name = "managed-subject".to_owned();
                for (m_idx, m) in members.iter_mut().enumerate() {
                    for (p_idx, proof) in all_proofs.into_iter().enumerate() {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let next_name = format!("Renamed {m_idx}-{p_idx}");
                        let body = json!({
                            "email": managed_subject.email,
                            "display_name": next_name,
                            "is_super_admin": false,
                            "disabled": false,
                        })
                        .to_string();
                        let r = world.call("PUT", &target_path, Some(&s), Some(&body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let updated: OperatorInfo = serde_json::from_slice(&r.body).expect("OperatorInfo");
                                assert_eq!(updated.display_name, next_name);
                                assert_eq!(actions(&p), ["operator.change"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    p[0].entry.target,
                                    Some(("operator".to_owned(), Some(managed_subject.id.clone())))
                                );
                                assert_eq!(detail_strings(&p[0], "changed"), ["display_name"]);
                                assert_eq!(detail_int(&p[0], "sessions_ended"), Some(0));
                                current_name = next_name;

                                // No-op PUT with identical fields -> 200, 0 audit entries (MT-72, MT-98, OA-91).
                                let noop = world.call("PUT", &target_path, Some(&s), Some(&body)).await;
                                assert_eq!(noop.status, 200);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty(), "no-op PUT /operators/{{id}} writes no entry");
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }
                // Confirm target's display name matches only the allowed updates.
                let admin_s = world.session(&members[0].account).await;
                let shown: OperatorInfo =
                    serde_json::from_slice(&world.call("GET", &target_path, Some(&admin_s), None).await.body)
                        .expect("OperatorInfo");
                assert_eq!(shown.display_name, current_name);

                // Conditional/resource-bound outcomes on PUT /operators/{id}:
                // 1. Self-disable -> 409 conflict, 0 audit (OA-22).
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let self_disable = json!({
                    "email": members[0].account.email,
                    "display_name": "admin",
                    "is_super_admin": true,
                    "disabled": true,
                })
                .to_string();
                let sd_r = world
                    .call(
                        "PUT",
                        &format!("/api/v1/operators/{}", members[0].account.id),
                        Some(&admin_s),
                        Some(&self_disable),
                    )
                    .await;
                assert_eq!((sd_r.status, error_code(&sd_r).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // 2. Disabling an operator who has an unspent setup token ends that token and records
                //    `setup_token_ended: true` (OA-22, OA-75). Create a fresh operator here so earlier
                //    wall-clock advances in the walk cannot expire its default 1-hour setup token.
                let fresh_tok_r = world
                    .call(
                        "POST",
                        "/api/v1/operators",
                        Some(&admin_s),
                        Some(r#"{"email":"disable-with-token@example.test","display_name":"Has Token","is_super_admin":false,"setup_lifetime_s":null}"#),
                    )
                    .await;
                assert_eq!(fresh_tok_r.status, 201, "{}", fresh_tok_r.text());
                let fresh_tok_op: CreatedOperator = serde_json::from_slice(&fresh_tok_r.body).expect("CreatedOperator");
                let token_op_id = fresh_tok_op.operator.id.clone();
                assert!(fresh_tok_op.operator.setup_expires_ms.is_some());
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let disable_with_tok = json!({
                    "email": fresh_tok_op.operator.email,
                    "display_name": fresh_tok_op.operator.display_name,
                    "is_super_admin": false,
                    "disabled": true,
                })
                .to_string();
                let dt_r = world
                    .call("PUT", &format!("/api/v1/operators/{token_op_id}"), Some(&admin_s), Some(&disable_with_tok))
                    .await;
                assert_eq!(dt_r.status, 200, "{}", dt_r.text());
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(t.is_empty());
                assert_eq!(actions(&p), ["operator.change"]);
                assert_eq!(p[0].entry.actor, AuditActor::Operator(members[0].account.id.clone()));
                assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(token_op_id.clone()))));
                assert_eq!(detail_strings(&p[0], "changed"), ["disabled"]);
                assert_eq!(detail_bool(&p[0], "disabled"), Some(true));
                assert_eq!(detail_int(&p[0], "sessions_ended"), Some(0));
                assert_eq!(detail_bool(&p[0], "setup_token_ended"), Some(true));
                // OA-22: the ended setup token is now refused on setup routes even after re-enabling.
                let dead_setup_r = world
                    .call(
                        "POST",
                        "/api/v1/setup/password",
                        None,
                        Some(
                            &json!({ "setup_token": fresh_tok_op.setup_token, "new_password": "new password 1234" })
                                .to_string(),
                        ),
                    )
                    .await;
                assert_eq!((dead_setup_r.status, error_code(&dead_setup_r).as_str()), (401, "setup_refused"));
                // Also verify OA-26: issuing a setup token to a disabled operator is 409 conflict with 0 audit.
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                for recover_flag in [false, true] {
                    let dis_issue = world
                        .call(
                            "POST",
                            &format!("/api/v1/operators/{token_op_id}/setup-token"),
                            Some(&admin_s),
                            Some(&json!({ "recover": recover_flag, "setup_lifetime_s": null }).to_string()),
                        )
                        .await;
                    assert_eq!((dis_issue.status, error_code(&dis_issue).as_str()), (409, "conflict"));
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                }
                // Re-enable token_op so it has 0 factors and no setup token for the setup-token route walk.
                let reenable = json!({
                    "email": fresh_tok_op.operator.email,
                    "display_name": fresh_tok_op.operator.display_name,
                    "is_super_admin": false,
                    "disabled": false,
                })
                .to_string();
                assert_eq!(
                    world
                        .call("PUT", &format!("/api/v1/operators/{token_op_id}"), Some(&admin_s), Some(&reenable))
                        .await
                        .status,
                    200
                );
                // Even after re-enabling, the ended token stays dead (OA-22).
                let still_dead_r = world
                    .call(
                        "POST",
                        "/api/v1/setup/password",
                        None,
                        Some(
                            &json!({ "setup_token": fresh_tok_op.setup_token, "new_password": "new password 1234" })
                                .to_string(),
                        ),
                    )
                    .await;
                assert_eq!((still_dead_r.status, error_code(&still_dead_r).as_str()), (401, "setup_refused"));
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                token_op_id
            };

            // --- Route: POST /api/v1/operators/{operator_id}/setup-token ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/operators/{operator_id}/setup-token");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let no_factor_path = format!("/api/v1/operators/{no_factor_id}/setup-token");
                let issue_body = r#"{"recover":false,"setup_lifetime_s":null}"#;
                assert_unauth(&world.call("POST", &no_factor_path, None, Some(issue_body)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut issued_before = false;
                for m in &mut members {
                    for proof in all_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("POST", &no_factor_path, Some(&s), Some(issue_body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let issued: IssuedSetupToken =
                                    serde_json::from_slice(&r.body).expect("IssuedSetupToken");
                                assert_eq!(actions(&p), ["operator.setup_issue"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    p[0].entry.target,
                                    Some(("operator".to_owned(), Some(no_factor_id.clone())))
                                );
                                assert!(detail_str(&p[0], "setup_token").is_some());
                                assert_eq!(detail_bool(&p[0], "replaced"), Some(issued_before));
                                assert_eq!(detail_removed(&p[0]), (0, false, false));
                                assert_eq!(detail_int(&p[0], "sessions_ended"), Some(0));
                                assert_no_secret_leaked(&p, &[&issued.setup_token]);
                                issued_before = true;
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }

                // Both outcomes of `recover` on an operator who HAS factors, plus OA-33 last usable super_admin guard:
                let admin_s = world.session(&members[0].account).await;
                let managed_s = world.session(&managed_subject).await;
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                // OA-33: recovering the sole usable super_admin through the API -> 409 conflict, 0 audit, admin_s alive.
                let last_sa_rec = world
                    .call(
                        "POST",
                        &format!("/api/v1/operators/{}/setup-token", members[0].account.id),
                        Some(&admin_s),
                        Some(r#"{"recover":true,"setup_lifetime_s":3600}"#),
                    )
                    .await;
                assert_eq!((last_sa_rec.status, error_code(&last_sa_rec).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());
                assert_eq!(world.call("GET", "/api/v1/session", Some(&admin_s), None).await.status, 200);

                let managed_tok_path = format!("/api/v1/operators/{}/setup-token", managed_subject.id);
                // recover=false -> 409 conflict, 0 audit, managed_s stays alive.
                let ref_r = world
                    .call(
                        "POST",
                        &managed_tok_path,
                        Some(&admin_s),
                        Some(r#"{"recover":false,"setup_lifetime_s":null}"#),
                    )
                    .await;
                assert_eq!((ref_r.status, error_code(&ref_r).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());
                assert_eq!(world.call("GET", "/api/v1/session", Some(&managed_s), None).await.status, 200);
                // recover=true -> 201, 1 operator.setup_issue with full OA-75 detail, removes factors and ends managed_s!
                let rec_r = world
                    .call(
                        "POST",
                        &managed_tok_path,
                        Some(&admin_s),
                        Some(r#"{"recover":true,"setup_lifetime_s":3600}"#),
                    )
                    .await;
                assert_eq!(rec_r.status, 201, "{}", rec_r.text());
                let rec_tok: IssuedSetupToken = serde_json::from_slice(&rec_r.body).expect("IssuedSetupToken");
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(t.is_empty());
                assert_eq!(actions(&p), ["operator.setup_issue"]);
                assert_eq!(p[0].entry.actor, AuditActor::Operator(members[0].account.id.clone()));
                assert_eq!(p[0].entry.target, Some(("operator".to_owned(), Some(managed_subject.id.clone()))));
                assert!(detail_str(&p[0], "setup_token").is_some());
                assert_eq!(detail_bool(&p[0], "replaced"), Some(false));
                assert_eq!(detail_removed(&p[0]), (0, true, true));
                assert!(detail_int(&p[0], "sessions_ended").unwrap_or(0) >= 1);
                assert_no_secret_leaked(&p, &[&rec_tok.setup_token, &managed_subject.email]);
                assert_eq!(world.call("GET", "/api/v1/session", Some(&managed_s), None).await.status, 401);
                // Old password+TOTP of recovered operator no longer signs in (OA-33).
                assert_eq!(world.sign_in(&managed_subject).await.status, 401);
                audit.sync(world, &cast.tenant_a, &admin_account).await;
            }

            // --- Route: POST /api/v1/tenants ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("POST", tmpl, None, Some(r#"{"name":"Unauth Tenant"}"#)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for (m_idx, m) in members.iter_mut().enumerate() {
                    for (p_idx, proof) in basic_proofs.into_iter().enumerate() {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let name = format!("Walk Tenant {m_idx}-{p_idx}");
                        let r = world.call("POST", tmpl, Some(&s), Some(&json!({ "name": name }).to_string())).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty(), "creating another tenant writes nothing in tenant A's chain");
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let created: TenantInfo = serde_json::from_slice(&r.body).expect("TenantInfo");
                                assert_eq!(created.name, name);
                                assert!(created.signed_script_mode, "MT-277: default tenant starts in signed-script mode");
                                // MT-98: tenant creation writes exactly 1 entry in platform chain AND 1 entry in
                                // the new tenant's own chain!
                                assert_eq!(actions(&p), ["tenant.create"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(p[0].entry.target, Some(("tenant".to_owned(), Some(created.id.clone()))));
                                let new_chain = all_tenant_audit(world, &created.id, &admin_account).await;
                                assert_eq!(actions(&new_chain), ["tenant.create"]);
                                assert_eq!(new_chain[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    new_chain[0].entry.target,
                                    Some(("tenant".to_owned(), Some(created.id.clone())))
                                );

                                // MT-277 / Q-131: creating a tenant with `signed_script_mode: false` demands fresh step-up.
                                let opt_out_name = format!("Walk OptOut {m_idx}-{p_idx}");
                                let opt_out = world
                                    .call(
                                        "POST",
                                        tmpl,
                                        Some(&s),
                                        Some(&json!({ "name": opt_out_name, "signed_script_mode": false }).to_string()),
                                    )
                                    .await;
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(t2.is_empty());
                                if proof.is_fresh() {
                                    assert_eq!(opt_out.status, 201, "{tmpl} opt-out fresh: {}", opt_out.text());
                                    let opt_info: TenantInfo = serde_json::from_slice(&opt_out.body).expect("TenantInfo");
                                    assert!(!opt_info.signed_script_mode);
                                    assert_eq!(actions(&p2), ["tenant.create"]);
                                } else {
                                    assert_eq!(
                                        (opt_out.status, error_code(&opt_out).as_str()),
                                        (403, "step_up_required"),
                                        "{tmpl} opt-out without fresh step-up"
                                    );
                                    assert!(p2.is_empty());
                                }
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: GET /api/v1/audit ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/audit");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", tmpl, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                                let page: Page<AuditEvent> = serde_json::from_slice(&r.body).expect("Page");
                                assert!(!page.items.is_empty());
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
            }

            // =========================================================================
            // 4. Tenant Action routes (3 routes)
            // =========================================================================

            // --- Route: GET /api/v1/tenants/{tenant_id} ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let path = format!("/api/v1/tenants/{}", cast.tenant_a);
                assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", &path, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                                let info: TenantInfo = serde_json::from_slice(&r.body).expect("TenantInfo");
                                assert_eq!(info.id, cast.tenant_a);
                                // MT-66: super_admin sees Role::SuperAdmin even with an Auditor row in tenant A!
                                if m.is_super_admin {
                                    assert_eq!(info.role, ownrmm_proto::api::Role::SuperAdmin);
                                }
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
            }

            // --- Route: PUT /api/v1/tenants/{tenant_id}/roles ---
            {
                let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/roles");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let path = format!("/api/v1/tenants/{}/roles", cast.tenant_a);
                let unauth_body = json!({ "email": role_subject.email, "role": "auditor" }).to_string();
                assert_unauth(&world.call("PUT", &path, None, Some(&unauth_body)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut subject_has_role = false;
                for m in &mut members {
                    for proof in all_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let desired = if subject_has_role { None } else { Some("auditor") };
                        let body = json!({ "email": role_subject.email, "role": desired }).to_string();
                        let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty(), "tenant role change writes nothing in platform chain");
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 204, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let expected_action =
                                    if desired.is_some() { "tenant.role_give" } else { "tenant.role_remove" };
                                assert_eq!(actions(&t), [expected_action]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    t[0].entry.target,
                                    Some(("operator".to_owned(), Some(role_subject.id.clone())))
                                );
                                subject_has_role = desired.is_some();

                                // Verify state change on role_subject's access to tenant A.
                                let subj_s = world.session(&role_subject).await;
                                let seen = world
                                    .call("GET", &format!("/api/v1/tenants/{}", cast.tenant_a), Some(&subj_s), None)
                                    .await;
                                assert_eq!(seen.status, if subject_has_role { 200 } else { 404 });
                                audit.sync(world, &cast.tenant_a, &admin_account).await;

                                // No-op (same role again) AND unknown email (MT-87) -> 204, 0 audit in both chains!
                                assert_eq!(world.call("PUT", &path, Some(&s), Some(&body)).await.status, 204);
                                let unknown_body = r#"{"email":"nobody-here@example.test","role":"auditor"}"#;
                                assert_eq!(world.call("PUT", &path, Some(&s), Some(unknown_body)).await.status, 204);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty(), "no-op/unknown role write leaves no entry");
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: GET /api/v1/tenants/{tenant_id}/audit ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/audit");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let path = format!("/api/v1/tenants/{}/audit", cast.tenant_a);
                assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", &path, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                                let page: Page<AuditEvent> = serde_json::from_slice(&r.body).expect("Page");
                                assert!(!page.items.is_empty());
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
            }

            // =========================================================================
            // 5. Tenant list, site and enrollment-token routes (P1.3c: 10 routes)
            // =========================================================================

            // --- Route: GET /api/v1/tenants ---
            {
                let (verb, tmpl) = (Verb::Get, "/api/v1/tenants");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", tmpl, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let page: Page<TenantSummary> = serde_json::from_slice(&r.body).expect("tenants page");
                                assert!(page.items.iter().any(|item| item.id == cast.tenant_a));
                                assert_eq!(actions(&p), ["super_admin.view"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert!(matches!(
                                    &p[0].entry.target,
                                    Some((kind, Some(_))) if kind == "session"
                                ));
                                assert_eq!(detail_str(&p[0], "view"), Some("tenants"));
                                // Second call in the same session & UTC hour writes 0 entries (MT-94, MT-106).
                                assert_eq!(world.call("GET", tmpl, Some(&s), None).await.status, 200);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/tenants/{tenant_id}/sites ---
            let mut walked_site: Option<SiteInfo> = None;
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/sites");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let path = format!("/api/v1/tenants/{}/sites", cast.tenant_a);
                assert_unauth(&world.call("POST", &path, None, Some(r#"{"name":"Unauth Site"}"#)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut seq = 0_u32;
                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        seq += 1;
                        let name = format!("Walk Site {seq}");
                        let body = json!({ "name": name }).to_string();
                        let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let created: SiteInfo = serde_json::from_slice(&r.body).expect("SiteInfo");
                                assert_eq!(created.name, name);
                                assert_eq!(actions(&t), ["site.create"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(t[0].entry.target, Some(("site".to_owned(), Some(created.id.clone()))));
                                assert_eq!(detail_str(&t[0], "name"), Some(name.as_str()));
                                if walked_site.is_none() {
                                    walked_site = Some(created);
                                }
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }
            let primary_site = walked_site.expect("primary site created");

            // --- Routes: GET .../sites and GET .../sites/{site_id} ---
            for (verb, tmpl, path) in [
                (Verb::Get, "/api/v1/tenants/{tenant_id}/sites", format!("/api/v1/tenants/{}/sites", cast.tenant_a)),
                (
                    Verb::Get,
                    "/api/v1/tenants/{tenant_id}/sites/{site_id}",
                    format!("/api/v1/tenants/{}/sites/{}", cast.tenant_a, primary_site.id),
                ),
            ] {
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", &path, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
            }

            // --- Route: PUT /api/v1/tenants/{tenant_id}/sites/{site_id} ---
            {
                let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/sites/{site_id}");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let path = format!("/api/v1/tenants/{}/sites/{}", cast.tenant_a, primary_site.id);
                assert_unauth(&world.call("PUT", &path, None, Some(r#"{"name":"Renamed"}"#)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut current_name = primary_site.name.clone();
                let mut rev = 0_u32;
                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        rev += 1;
                        let next_name = format!("Primary Renamed {rev}");
                        let body = json!({ "name": next_name }).to_string();
                        let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let renamed: SiteInfo = serde_json::from_slice(&r.body).expect("SiteInfo");
                                assert_eq!(renamed.name, next_name);
                                assert_eq!(actions(&t), ["site.rename"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(t[0].entry.target, Some(("site".to_owned(), Some(primary_site.id.clone()))));
                                assert_eq!(detail_str(&t[0], "name"), Some(next_name.as_str()));
                                assert_eq!(detail_str(&t[0], "previous_name"), Some(current_name.as_str()));
                                current_name = next_name;
                                // No-op rename to same name -> 200, 0 audit (MT-72, MT-102).
                                assert_eq!(world.call("PUT", &path, Some(&s), Some(&body)).await.status, 200);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/tenants/{tenant_id}/enrollment-tokens ---
            // `StepUp::When(CreatesToken)` holds here, so `Never`/`Stale`/`WrongSession` MUST be 403 step_up_required.
            let mut issued_tokens: Vec<Id> = Vec::new();
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/enrollment-tokens");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let path = format!("/api/v1/tenants/{}/enrollment-tokens", cast.tenant_a);
                let body =
                    json!({ "site_id": primary_site.id.as_str(), "lifetime_s": null, "max_uses": null }).to_string();
                assert_unauth(&world.call("POST", &path, None, Some(&body)).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in all_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                        let expect = match gate_expect(access, m, proof) {
                            GateExpect::Allow if !proof.is_fresh() => GateExpect::StepUpRequired,
                            other => other,
                        };
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let created: CreatedEnrollmentToken =
                                    serde_json::from_slice(&r.body).expect("CreatedEnrollmentToken");
                                assert!(created.token.starts_with(ownrmm_proto::enroll::TOKEN_PREFIX));
                                assert_eq!(created.enrollment_token.site_id, primary_site.id);
                                assert_eq!(actions(&t), ["enrollment_token.create"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    t[0].entry.target,
                                    Some(("enrollment_token".to_owned(), Some(created.enrollment_token.id.clone())))
                                );
                                assert_eq!(detail_str(&t[0], "site_id"), Some(primary_site.id.as_str()));
                                assert_eq!(detail_int(&t[0], "max_uses"), Some(1));
                                assert_eq!(
                                    detail_int(&t[0], "expires_ms"),
                                    i64::try_from(created.enrollment_token.expires_ms).ok()
                                );
                                assert_eq!(t[0].entry.detail.len(), 3);
                                assert_no_secret_leaked(&t, &[&created.token]);
                                issued_tokens.push(created.enrollment_token.id);
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }
            let primary_token_id = issued_tokens[0].clone();

            // --- Routes: GET .../enrollment-tokens and GET .../enrollment-tokens/{token_id} ---
            for (verb, tmpl, path) in [
                (
                    Verb::Get,
                    "/api/v1/tenants/{tenant_id}/enrollment-tokens",
                    format!("/api/v1/tenants/{}/enrollment-tokens", cast.tenant_a),
                ),
                (
                    Verb::Get,
                    "/api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}",
                    format!("/api/v1/tenants/{}/enrollment-tokens/{}", cast.tenant_a, primary_token_id),
                ),
            ] {
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let r = world.call("GET", &path, Some(&s), None).await;
                        let expect = gate_expect(access, m, proof);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}", m.account.email);
                            }
                            other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}/revoke ---
            // Rules out `CreatesToken` -> NO step-up required even with `Never`/`Stale`/`WrongSession`.
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/enrollment-tokens/{token_id}/revoke");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let unauth_path =
                    format!("/api/v1/tenants/{}/enrollment-tokens/{}/revoke", cast.tenant_a, primary_token_id);
                assert_unauth(&world.call("POST", &unauth_path, None, Some("{}")).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // Create one fresh unrevoked token per allowed `(member, proof)` pair (2 admins * 4 basic proofs = 8).
                let admin_fresh = world.session(&admin_account).await;
                let mut fresh_tokens = Vec::new();
                for _ in 0..8 {
                    let body = json!({ "site_id": primary_site.id.as_str(), "lifetime_s": null, "max_uses": null })
                        .to_string();
                    let r = world
                        .call(
                            "POST",
                            &format!("/api/v1/tenants/{}/enrollment-tokens", cast.tenant_a),
                            Some(&admin_fresh),
                            Some(&body),
                        )
                        .await;
                    assert_eq!(r.status, 201);
                    let created: CreatedEnrollmentToken =
                        serde_json::from_slice(&r.body).expect("CreatedEnrollmentToken");
                    fresh_tokens.push(created.enrollment_token.id);
                }
                audit.sync(world, &cast.tenant_a, &admin_account).await;

                let mut next_tok = fresh_tokens.into_iter();
                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let expect = gate_expect(access, m, proof);
                        let target_id = if expect == GateExpect::Allow {
                            next_tok.next().expect("a fresh token")
                        } else {
                            primary_token_id.clone()
                        };
                        let path = format!("/api/v1/tenants/{}/enrollment-tokens/{}/revoke", cast.tenant_a, target_id);
                        let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let revoked: EnrollmentTokenInfo =
                                    serde_json::from_slice(&r.body).expect("EnrollmentTokenInfo");
                                assert!(revoked.revoked_ms.is_some());
                                assert_eq!(actions(&t), ["enrollment_token.revoke"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(
                                    t[0].entry.target,
                                    Some(("enrollment_token".to_owned(), Some(target_id.clone())))
                                );
                                assert_eq!(detail_str(&t[0], "site_id"), Some(primary_site.id.as_str()));
                                assert_eq!(detail_int(&t[0], "uses"), Some(0));
                                assert_eq!(detail_int(&t[0], "max_uses"), Some(1));
                                // Repeat revoke -> 200, 0 audit (MT-72, MT-102).
                                let repeat = world.call("POST", &path, Some(&s), Some("{}")).await;
                                assert_eq!(repeat.status, 200);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: DELETE /api/v1/tenants/{tenant_id}/sites/{site_id} ---
            {
                let (verb, tmpl) = (Verb::Delete, "/api/v1/tenants/{tenant_id}/sites/{site_id}");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                let in_use_path = format!("/api/v1/tenants/{}/sites/{}", cast.tenant_a, primary_site.id);
                assert_unauth(&world.call("DELETE", &in_use_path, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // In-use site (referenced by tokens) -> 409 conflict, 0 audit (MT-16, MT-102).
                let admin_s = world.session(&admin_account).await;
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                let conflict = world.call("DELETE", &in_use_path, Some(&admin_s), None).await;
                assert_eq!((conflict.status, error_code(&conflict).as_str()), (409, "conflict"));
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // Create one unreferenced site per allowed `(member, proof)` pair (2 admins * 4 basic proofs = 8).
                let mut disposable_sites = Vec::new();
                for idx in 0..8 {
                    let name = format!("Delete Walk Site {idx}");
                    let r = world
                        .call(
                            "POST",
                            &format!("/api/v1/tenants/{}/sites", cast.tenant_a),
                            Some(&admin_s),
                            Some(&json!({ "name": name }).to_string()),
                        )
                        .await;
                    assert_eq!(r.status, 201);
                    disposable_sites.push(serde_json::from_slice::<SiteInfo>(&r.body).expect("SiteInfo"));
                }
                audit.sync(world, &cast.tenant_a, &admin_account).await;

                let mut next_site = disposable_sites.into_iter();
                for m in &mut members {
                    for proof in basic_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let expect = gate_expect(access, m, proof);
                        let target = if expect == GateExpect::Allow {
                            next_site.next().expect("a disposable site")
                        } else {
                            primary_site.clone()
                        };
                        let path = format!("/api/v1/tenants/{}/sites/{}", cast.tenant_a, target.id);
                        let r = world.call("DELETE", &path, Some(&s), None).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 204, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                assert_eq!(actions(&t), ["site.delete"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(t[0].entry.target, Some(("site".to_owned(), Some(target.id.clone()))));
                                assert_eq!(detail_str(&t[0], "name"), Some(target.name.as_str()));
                                assert_eq!(world.call("GET", &path, Some(&s), None).await.status, 404);
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/tenants/{tenant_id}/devices/{device_id}/revoke ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/revoke");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));

                // Create 4 fresh devices in tenant A (2 admins * 2 fresh proof types) + 1 fallback target.
                let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
                    .await
                    .expect("lookup")
                    .expect("scope");
                let mut fresh_devices = Vec::new();
                for seed in 0..5_u8 {
                    let dev_id = new_id().expect("device id");
                    let mut tx = scope.begin(&world.db).await.expect("tx");
                    tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
                    assert!(
                        tx.insert_device(&NewDevice {
                            id: dev_id.clone(),
                            site: primary_site.id.clone(),
                            public_key: [0x70 + seed; 32],
                            enrollment_token: Some(primary_token_id.clone()),
                            enrolled_ms: world.now_ms(),
                            hostname: Some(format!("walk-dev-{seed}")),
                            os_family: None,
                            os_version: None,
                            arch: None,
                            agent_version: None,
                        })
                        .await
                        .expect("insert walk device")
                    );
                    tx.commit().await.expect("commit walk device");
                    fresh_devices.push(dev_id);
                }
                let fallback_device = fresh_devices.pop().expect("fallback device");

                // --- Routes: GET /api/v1/tenants/{tenant_id}/devices and /{device_id} ---
                for (rverb, rtmpl, rpath) in [
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/devices",
                        format!("/api/v1/tenants/{}/devices", cast.tenant_a),
                    ),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/devices/{device_id}",
                        format!("/api/v1/tenants/{}/devices/{}", cast.tenant_a, fallback_device),
                    ),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory",
                        format!("/api/v1/tenants/{}/devices/{}/inventory", cast.tenant_a, fallback_device),
                    ),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}",
                        format!("/api/v1/tenants/{}/devices/{}/inventory/hardware", cast.tenant_a, fallback_device),
                    ),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}/history",
                        format!(
                            "/api/v1/tenants/{}/devices/{}/inventory/hardware/history",
                            cast.tenant_a, fallback_device
                        ),
                    ),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/inventory/software",
                        format!("/api/v1/tenants/{}/inventory/software", cast.tenant_a),
                    ),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/uninstall-history",
                        format!("/api/v1/tenants/{}/uninstall-history", cast.tenant_a),
                    ),
                ] {
                    let raccess = access_of(rverb, rtmpl);
                    walked_seen.insert((rverb, rtmpl));
                    assert_unauth(&world.call("GET", &rpath, None, None).await, rverb, rtmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &rpath, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty(), "{rtmpl} read never audits");
                            match gate_expect(raccess, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{rtmpl} {} {proof:?}: {}", m.account.email, r.text());
                                }
                                other => {
                                    assert_gate_refusal(&r, other, &format!("{rtmpl} {} {proof:?}", m.account.email));
                                }
                            }
                        }
                    }
                }

                // --- Route: GET /api/v1/fleet/devices (Access::Session; MT-44, MT-94, MT-100) ---
                {
                    let (fverb, ftmpl) = (Verb::Get, "/api/v1/fleet/devices");
                    let _ = access_of(fverb, ftmpl);
                    walked_seen.insert((fverb, ftmpl));
                    assert_unauth(&world.call("GET", ftmpl, None, None).await, fverb, ftmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", ftmpl, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(t.is_empty(), "fleet devices never audits in tenant chain");
                            assert_eq!(r.status, 200, "{ftmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let page: Page<ownrmm_proto::api::FleetDeviceInfo> =
                                serde_json::from_slice(&r.body).expect("Page<FleetDeviceInfo>");
                            if m.is_super_admin {
                                assert!(page.items.iter().any(|d| d.device_id == fallback_device));
                                if !p.is_empty() {
                                    assert_eq!(actions(&p), ["super_admin.view"]);
                                    assert_eq!(detail_str(&p[0], "view"), Some("devices"));
                                }
                            } else {
                                assert!(p.is_empty(), "non-super_admin fleet read writes 0 platform audit entries");
                                if m.role_in_a.is_some() {
                                    assert!(page.items.iter().any(|d| d.device_id == fallback_device));
                                } else {
                                    assert!(page.items.is_empty());
                                }
                            }
                        }
                    }
                }

                // --- Route: GET /api/v1/fleet/compliance/defender (Access::Session; MT-44, MT-94, MT-127, MT-128) ---
                {
                    let (fverb, ftmpl) = (Verb::Get, "/api/v1/fleet/compliance/defender");
                    let _ = access_of(fverb, ftmpl);
                    walked_seen.insert((fverb, ftmpl));
                    assert_unauth(&world.call("GET", ftmpl, None, None).await, fverb, ftmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", ftmpl, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(t.is_empty(), "fleet compliance never audits in tenant chain");
                            assert_eq!(r.status, 200, "{ftmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let matrix: ownrmm_proto::api::DefenderComplianceMatrixResponse =
                                serde_json::from_slice(&r.body).expect("DefenderComplianceMatrixResponse");
                            if m.is_super_admin {
                                assert!(matrix.devices.iter().any(|d| d.device_id == fallback_device));
                                if !p.is_empty() {
                                    assert_eq!(actions(&p), ["super_admin.view"]);
                                    assert_eq!(detail_str(&p[0], "view"), Some("defender_compliance"));
                                }
                            } else {
                                assert!(p.is_empty(), "non-super_admin fleet compliance read writes 0 platform audit entries");
                                if m.role_in_a.is_some() {
                                    assert!(matrix.devices.iter().any(|d| d.device_id == fallback_device));
                                } else {
                                    assert!(matrix.devices.is_empty());
                                }
                            }
                        }
                    }
                }

                // --- Route: GET /api/v1/tenants/{tenant_id}/compliance/defender (Action::SeeDevices; MT-128) ---
                {
                    let (cverb, ctmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/compliance/defender");
                    let caccess = access_of(cverb, ctmpl);
                    walked_seen.insert((cverb, ctmpl));
                    let path = format!("/api/v1/tenants/{}/compliance/defender", cast.tenant_a);
                    assert_unauth(&world.call("GET", &path, None, None).await, cverb, ctmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &path, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                            match gate_expect(caccess, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{ctmpl} {} {proof:?}: {}", m.account.email, r.text());
                                    let matrix: ownrmm_proto::api::DefenderComplianceMatrixResponse =
                                        serde_json::from_slice(&r.body).expect("DefenderComplianceMatrixResponse");
                                    assert!(matrix.devices.iter().any(|d| d.device_id == fallback_device));
                                }
                                GateExpect::NotFound => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                }
                                GateExpect::PermissionDenied => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                }
                                GateExpect::StepUpRequired => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                }
                            }
                        }
                    }
                }

                // --- Route: GET /api/v1/tenants/{tenant_id}/devices/{device_id}/compliance (Action::SeeDevices; MT-128) ---
                {
                    let (dverb, dtmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/compliance");
                    let daccess = access_of(dverb, dtmpl);
                    walked_seen.insert((dverb, dtmpl));
                    let path = format!("/api/v1/tenants/{}/devices/{}/compliance", cast.tenant_a, fallback_device);
                    assert_unauth(&world.call("GET", &path, None, None).await, dverb, dtmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    let admin_fresh = world.session(&admin_account).await;
                    audit.sync(world, &cast.tenant_a, &admin_account).await;
                    for bad_id in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                        let r = world
                            .call(
                                "GET",
                                &format!("/api/v1/tenants/{}/devices/{bad_id}/compliance", cast.tenant_a),
                                Some(&admin_fresh),
                                None,
                            )
                            .await;
                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_id}");
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &path, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                            match gate_expect(daccess, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{dtmpl} {} {proof:?}: {}", m.account.email, r.text());
                                    let detail: ownrmm_proto::api::DeviceDefenderComplianceDetail =
                                        serde_json::from_slice(&r.body).expect("DeviceDefenderComplianceDetail");
                                    assert_eq!(detail.device_id, fallback_device);
                                }
                                GateExpect::NotFound => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                }
                                GateExpect::PermissionDenied => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                }
                                GateExpect::StepUpRequired => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                }
                            }
                        }
                    }
                }

                // --- Routes: Patch compliance, pending reboots & device patch history (MT-293..MT-297) ---
                {
                    // Fleet summary
                    let (verb, tmpl) = (Verb::Get, "/api/v1/patch-compliance/summary");
                    let _ = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", tmpl, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(t.is_empty(), "fleet patch compliance summary never audits in tenant chain");
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let summary: ownrmm_proto::api::PatchComplianceSummaryResponse =
                                serde_json::from_slice(&r.body).expect("PatchComplianceSummaryResponse");
                            if m.is_super_admin {
                                assert!(summary.totals.total_devices >= 1);
                                if !p.is_empty() {
                                    assert_eq!(actions(&p), ["super_admin.view"]);
                                    assert_eq!(detail_str(&p[0], "view"), Some("patch_compliance"));
                                }
                            } else {
                                assert!(p.is_empty(), "non-super_admin patch compliance summary writes 0 platform audits");
                                if m.role_in_a.is_some() {
                                    assert!(summary.totals.total_devices >= 1);
                                } else {
                                    assert_eq!(summary.totals.total_devices, 0);
                                }
                            }
                        }
                    }

                    // Tenant summary
                    let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/summary");
                    let access = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    let path = format!("/api/v1/tenants/{}/patch-compliance/summary", cast.tenant_a);
                    assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &path, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                            match gate_expect(access, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                    let summary: ownrmm_proto::api::PatchComplianceSummaryResponse =
                                        serde_json::from_slice(&r.body).expect("PatchComplianceSummaryResponse");
                                    assert!(summary.totals.total_devices >= 1);
                                }
                                GateExpect::NotFound => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                }
                                GateExpect::PermissionDenied => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                }
                                GateExpect::StepUpRequired => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                }
                            }
                        }
                    }

                    // Fleet devices
                    let (verb, tmpl) = (Verb::Get, "/api/v1/patch-compliance/devices");
                    let _ = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", tmpl, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(t.is_empty(), "fleet patch compliance devices never audits in tenant chain");
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let page: ownrmm_proto::api::PatchComplianceDevicesResponse =
                                serde_json::from_slice(&r.body).expect("PatchComplianceDevicesResponse");
                            if m.is_super_admin {
                                assert!(page.devices.iter().any(|d| d.device_id == fallback_device));
                                if !p.is_empty() {
                                    assert_eq!(actions(&p), ["super_admin.view"]);
                                    assert_eq!(detail_str(&p[0], "view"), Some("patch_compliance"));
                                }
                            } else {
                                assert!(p.is_empty(), "non-super_admin patch compliance devices writes 0 platform audits");
                                if m.role_in_a.is_some() {
                                    assert!(page.devices.iter().any(|d| d.device_id == fallback_device));
                                } else {
                                    assert!(page.devices.is_empty());
                                }
                            }
                        }
                    }

                    // Tenant devices
                    let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/devices");
                    let access = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    let path = format!("/api/v1/tenants/{}/patch-compliance/devices", cast.tenant_a);
                    assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &path, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                            match gate_expect(access, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                    let page: ownrmm_proto::api::PatchComplianceDevicesResponse =
                                        serde_json::from_slice(&r.body).expect("PatchComplianceDevicesResponse");
                                    assert!(page.devices.iter().any(|d| d.device_id == fallback_device));
                                }
                                GateExpect::NotFound => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                }
                                GateExpect::PermissionDenied => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                }
                                GateExpect::StepUpRequired => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                }
                            }
                        }
                    }

                    // Fleet pending reboots
                    let (verb, tmpl) = (Verb::Get, "/api/v1/patch-compliance/pending-reboots");
                    let _ = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", tmpl, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(t.is_empty(), "fleet pending reboots never audits in tenant chain");
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let page: ownrmm_proto::api::PendingRebootsResponse =
                                serde_json::from_slice(&r.body).expect("PendingRebootsResponse");
                            if m.is_super_admin {
                                if !p.is_empty() {
                                    assert_eq!(actions(&p), ["super_admin.view"]);
                                    assert_eq!(detail_str(&p[0], "view"), Some("patch_compliance"));
                                }
                            } else {
                                assert!(p.is_empty(), "non-super_admin pending reboots writes 0 platform audits");
                                if m.role_in_a.is_none() {
                                    assert_eq!(page.total_matching, 0);
                                    assert!(page.devices.is_empty());
                                }
                            }
                        }
                    }

                    // Tenant pending reboots
                    let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/patch-compliance/pending-reboots");
                    let access = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    let path = format!("/api/v1/tenants/{}/patch-compliance/pending-reboots", cast.tenant_a);
                    assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &path, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                            match gate_expect(access, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                    let _page: ownrmm_proto::api::PendingRebootsResponse =
                                        serde_json::from_slice(&r.body).expect("PendingRebootsResponse");
                                }
                                GateExpect::NotFound => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                }
                                GateExpect::PermissionDenied => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                }
                                GateExpect::StepUpRequired => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                }
                            }
                        }
                    }

                    // Device rolling-year patch history
                    let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/patch-history");
                    let access = access_of(verb, tmpl);
                    walked_seen.insert((verb, tmpl));
                    let path = format!("/api/v1/tenants/{}/devices/{}/patch-history", cast.tenant_a, fallback_device);
                    assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    let admin_fresh = world.session(&admin_account).await;
                    audit.sync(world, &cast.tenant_a, &admin_account).await;
                    for bad_id in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                        let r = world
                            .call(
                                "GET",
                                &format!("/api/v1/tenants/{}/devices/{bad_id}/patch-history", cast.tenant_a),
                                Some(&admin_fresh),
                                None,
                            )
                            .await;
                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_id}");
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                    assert!(p.is_empty() && t.is_empty());

                    for m in &mut members {
                        for proof in basic_proofs {
                            let (s, _) =
                                session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                            let r = world.call("GET", &path, Some(&s), None).await;
                            let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                            assert!(p.is_empty() && t.is_empty());
                            match gate_expect(access, m, proof) {
                                GateExpect::Allow => {
                                    assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                    let history: ownrmm_proto::api::DevicePatchHistoryResponse =
                                        serde_json::from_slice(&r.body).expect("DevicePatchHistoryResponse");
                                    assert_eq!(history.device.device_id, fallback_device);
                                }
                                GateExpect::NotFound => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                }
                                GateExpect::PermissionDenied => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                }
                                GateExpect::StepUpRequired => {
                                    assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                }
                            }
                        }
                    }
                    // --- Routes: Frozen-scope CSV & PDF exports (MT-298..MT-303) ---
                    for (fleet_tmpl, tenant_tmpl, expected_view) in [
                        (
                            "/api/v1/patch-compliance/export",
                            "/api/v1/tenants/{tenant_id}/patch-compliance/export",
                            "patch_compliance_export",
                        ),
                        (
                            "/api/v1/fleet/compliance/defender/export",
                            "/api/v1/tenants/{tenant_id}/compliance/defender/export",
                            "defender_compliance_export",
                        ),
                        (
                            "/api/v1/fleet/inventory/export",
                            "/api/v1/tenants/{tenant_id}/inventory/export",
                            "inventory_export",
                        ),
                    ] {
                        let verb = Verb::Get;
                        let _ = access_of(verb, fleet_tmpl);
                        walked_seen.insert((verb, fleet_tmpl));
                        let fleet_csv = format!("{fleet_tmpl}?format=csv");
                        assert_unauth(&world.call("GET", &fleet_csv, None, None).await, verb, fleet_tmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let bad = world.call("GET", fleet_tmpl, Some(&s), None).await;
                                assert_eq!((bad.status, error_code(&bad).as_str()), (400, "bad_request"));
                                let (p0, t0) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p0.is_empty() && t0.is_empty(), "{fleet_tmpl} missing format must write 0 audits");

                                let r = world.call("GET", &fleet_csv, Some(&s), None).await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(t.is_empty(), "fleet export never audits in tenant chain");
                                assert_eq!(r.status, 200, "{fleet_tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                assert_eq!(r.header("content-type"), Some("text/csv; charset=utf-8"));
                                assert!(
                                    r.header("content-disposition")
                                        .is_some_and(|v| v.starts_with("attachment; filename=\"ownrmm-")),
                                    "{fleet_tmpl} missing attachment Content-Disposition"
                                );
                                if m.is_super_admin {
                                    if !p.is_empty() {
                                        assert_eq!(actions(&p), ["super_admin.view"]);
                                        assert_eq!(detail_str(&p[0], "view"), Some(expected_view));
                                    }
                                } else {
                                    assert!(p.is_empty(), "non-super_admin fleet export writes 0 platform audits");
                                }
                            }
                        }

                        // Tenant export route (`Action::ExportReports`)
                        let access = access_of(verb, tenant_tmpl);
                        walked_seen.insert((verb, tenant_tmpl));
                        let tenant_base = tenant_tmpl.replace("{tenant_id}", cast.tenant_a.as_str());
                        let tenant_csv = format!("{tenant_base}?format=csv");
                        let tenant_pdf = format!("{tenant_base}?format=pdf");
                        assert_unauth(&world.call("GET", &tenant_csv, None, None).await, verb, tenant_tmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let r = world.call("GET", &tenant_csv, Some(&s), None).await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p.is_empty() && t.is_empty());
                                match gate_expect(access, m, proof) {
                                    GateExpect::Allow => {
                                        assert_eq!(r.status, 200, "{tenant_tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                        assert_eq!(r.header("content-type"), Some("text/csv; charset=utf-8"));
                                        let r_pdf = world.call("GET", &tenant_pdf, Some(&s), None).await;
                                        let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                        assert!(p2.is_empty() && t2.is_empty());
                                        assert_eq!(r_pdf.status, 200, "{tenant_pdf} {} {proof:?}", m.account.email);
                                        assert_eq!(r_pdf.header("content-type"), Some("application/pdf"));
                                    }
                                    GateExpect::NotFound => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                    }
                                    GateExpect::PermissionDenied => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                    }
                                    GateExpect::StepUpRequired => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                    }
                                }
                            }
                        }
                    }
                }

                // --- Routes: Incident tracking & operator alerts (AL-9, AL-19, AL-20, MT-94, MT-133, MT-134) ---
                {
                    let seed_alert_for_walk = |kind: &'static str, dedup: String, site: Option<Id>, dev: Option<Id>| {
                        let tenant_a = cast.tenant_a.clone();
                        let admin_id = admin_account.id.clone();
                        async move {
                            let alert_id = new_id().expect("walk alert id");
                            let now_ms = world.now_ms();
                            let scope = TenantScope::for_operator(&world.db, &admin_id, &tenant_a)
                                .await
                                .expect("lookup")
                                .expect("scope");
                            let mut tx = scope.begin(&world.db).await.expect("tx");
                            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
                            let ev_id = ownrmm_proto::alert::alert_event_id(&tenant_a, &alert_id, 1);
                            tx.apply_alert_transition(
                                &ownrmm_db::AlertTransitionWrite::Open {
                                    alert_id: alert_id.clone(),
                                    device_id: dev,
                                    site_id: site,
                                    kind: kind.to_owned(),
                                    dedup_key: dedup,
                                    severity: ownrmm_proto::alert::AlertSeverity::High,
                                    title: "Walk Alert".to_owned(),
                                    detail_json: "{}".to_owned(),
                                    flapping: false,
                                    flapping_since_ms: None,
                                    notify_due_at_ms: Some(now_ms),
                                },
                                &[ownrmm_db::AlertEventWrite {
                                    id: ev_id,
                                    alert_id: alert_id.clone(),
                                    seq: 1,
                                    event_kind: ownrmm_proto::alert::AlertEventKind::Opened,
                                    state_after: ownrmm_proto::alert::AlertState::Open,
                                    severity: ownrmm_proto::alert::AlertSeverity::High,
                                    flapping: false,
                                    suppressed: false,
                                    actor_kind: ownrmm_proto::alert::AlertActorKind::System,
                                    actor_id: None,
                                    detail_json: "{}".to_owned(),
                                    occurred_ms: now_ms,
                                    notify_eligible: true,
                                    notify_after_ms: None,
                                }],
                                now_ms,
                            )
                            .await
                            .expect("seed alert");
                            tx.commit().await.expect("commit seed alert");
                            alert_id
                        }
                    };

                    let read_alert = seed_alert_for_walk(
                        "device_offline",
                        format!("device_offline:site:{}", primary_site.id),
                        Some(primary_site.id.clone()),
                        None,
                    )
                    .await;
                    {
                        let now_ms = world.now_ms();
                        let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
                            .await
                            .expect("lookup")
                            .expect("scope");
                        let mut tx = scope.begin(&world.db).await.expect("tx");
                        tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
                        tx.upsert_site_offline_members(
                            &read_alert,
                            &primary_site.id,
                            &[ownrmm_db::SiteOfflineMemberUpsert {
                                row_id: new_id().expect("member id"),
                                device_id: fallback_device.clone(),
                                last_seen_ms: now_ms.saturating_sub(200_000),
                            }],
                            now_ms,
                        )
                        .await
                        .expect("seed offline member");
                        tx.commit().await.expect("commit member");
                    }

                    // 1. GET /api/v1/fleet/alerts (Access::Session; MT-44, MT-94, MT-133, MT-134)
                    {
                        let (averb, atmpl) = (Verb::Get, "/api/v1/fleet/alerts");
                        let _ = access_of(averb, atmpl);
                        walked_seen.insert((averb, atmpl));
                        assert_unauth(&world.call("GET", atmpl, None, None).await, averb, atmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let r = world.call("GET", atmpl, Some(&s), None).await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(t.is_empty(), "fleet alerts never audit in tenant chain");
                                assert_eq!(r.status, 200, "{atmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let page: ownrmm_proto::api::AlertListResponse =
                                    serde_json::from_slice(&r.body).expect("AlertListResponse");
                                if m.is_super_admin {
                                    assert!(page.alerts.iter().any(|a| a.id == read_alert));
                                    if !p.is_empty() {
                                        assert_eq!(actions(&p), ["super_admin.view"]);
                                        assert_eq!(detail_str(&p[0], "view"), Some("alerts"));
                                    }
                                } else {
                                    assert!(p.is_empty(), "non-super_admin fleet alerts write 0 platform audits");
                                    if m.role_in_a.is_some() {
                                        assert!(page.alerts.iter().any(|a| a.id == read_alert));
                                    } else {
                                        assert!(!page.alerts.iter().any(|a| a.id == read_alert));
                                    }
                                }
                            }
                        }
                    }

                    // 2. GET /api/v1/tenants/{tenant_id}/alerts (Action::SeeDevices)
                    {
                        let (averb, atmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts");
                        let aaccess = access_of(averb, atmpl);
                        walked_seen.insert((averb, atmpl));
                        let path = format!("/api/v1/tenants/{}/alerts", cast.tenant_a);
                        assert_unauth(&world.call("GET", &path, None, None).await, averb, atmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let r = world.call("GET", &path, Some(&s), None).await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p.is_empty() && t.is_empty());
                                match gate_expect(aaccess, m, proof) {
                                    GateExpect::Allow => {
                                        assert_eq!(r.status, 200, "{atmpl} {} {proof:?}: {}", m.account.email, r.text());
                                        let page: ownrmm_proto::api::AlertListResponse =
                                            serde_json::from_slice(&r.body).expect("AlertListResponse");
                                        assert!(page.alerts.iter().any(|a| a.id == read_alert));
                                    }
                                    GateExpect::NotFound => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                    }
                                    GateExpect::PermissionDenied => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                    }
                                    GateExpect::StepUpRequired => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                    }
                                }
                            }
                        }
                    }

                    // 3. GET /api/v1/tenants/{tenant_id}/alerts/{alert_id} (Action::SeeDevices)
                    {
                        let (averb, atmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}");
                        let aaccess = access_of(averb, atmpl);
                        walked_seen.insert((averb, atmpl));
                        let path = format!("/api/v1/tenants/{}/alerts/{}", cast.tenant_a, read_alert);
                        assert_unauth(&world.call("GET", &path, None, None).await, averb, atmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        let admin_fresh = world.session(&admin_account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        for bad_id in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                            let r = world
                                .call(
                                    "GET",
                                    &format!("/api/v1/tenants/{}/alerts/{bad_id}", cast.tenant_a),
                                    Some(&admin_fresh),
                                    None,
                                )
                                .await;
                            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_id}");
                        }
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let r = world.call("GET", &path, Some(&s), None).await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p.is_empty() && t.is_empty());
                                match gate_expect(aaccess, m, proof) {
                                    GateExpect::Allow => {
                                        assert_eq!(r.status, 200, "{atmpl} {} {proof:?}: {}", m.account.email, r.text());
                                        let detail: ownrmm_proto::api::AlertDetailResponse =
                                            serde_json::from_slice(&r.body).expect("AlertDetailResponse");
                                        assert_eq!(detail.alert.id, read_alert);
                                        assert_eq!(detail.offline_members.len(), 1);
                                    }
                                    GateExpect::NotFound => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                    }
                                    GateExpect::PermissionDenied => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                    }
                                    GateExpect::StepUpRequired => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                    }
                                }
                            }
                        }
                    }

                    // 4. GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members (Action::SeeDevices)
                    {
                        let (averb, atmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/members");
                        let aaccess = access_of(averb, atmpl);
                        walked_seen.insert((averb, atmpl));
                        let path = format!("/api/v1/tenants/{}/alerts/{}/members", cast.tenant_a, read_alert);
                        assert_unauth(&world.call("GET", &path, None, None).await, averb, atmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let r = world.call("GET", &path, Some(&s), None).await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p.is_empty() && t.is_empty());
                                match gate_expect(aaccess, m, proof) {
                                    GateExpect::Allow => {
                                        assert_eq!(r.status, 200, "{atmpl} {} {proof:?}: {}", m.account.email, r.text());
                                        let page: ownrmm_proto::api::SiteOfflineMembersPage =
                                            serde_json::from_slice(&r.body).expect("SiteOfflineMembersPage");
                                        assert_eq!(page.members.len(), 1);
                                        assert_eq!(page.members[0].device_id, fallback_device);
                                    }
                                    GateExpect::NotFound => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                    }
                                    GateExpect::PermissionDenied => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                    }
                                    GateExpect::StepUpRequired => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                    }
                                }
                            }
                        }
                    }

                    // 5. POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge (Action::AcknowledgeAlert)
                    {
                        let (averb, atmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge");
                        let aaccess = access_of(averb, atmpl);
                        walked_seen.insert((averb, atmpl));
                        let unauth_path = format!("/api/v1/tenants/{}/alerts/{}/acknowledge", cast.tenant_a, read_alert);
                        assert_unauth(&world.call("POST", &unauth_path, None, Some("{}")).await, averb, atmpl);
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        let admin_fresh = world.session(&admin_account).await;
                        audit.sync(world, &cast.tenant_a, &admin_account).await;
                        for bad_id in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                            let r = world
                                .call(
                                    "POST",
                                    &format!("/api/v1/tenants/{}/alerts/{bad_id}/acknowledge", cast.tenant_a),
                                    Some(&admin_fresh),
                                    Some("{}"),
                                )
                                .await;
                            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_id}");
                        }
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty() && t.is_empty());

                        let mut ack_idx = 0u32;
                        for m in &mut members {
                            for proof in basic_proofs {
                                let (s, _) =
                                    session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                                let expect = gate_expect(aaccess, m, proof);
                                let target_alert = if expect == GateExpect::Allow {
                                    ack_idx += 1;
                                    seed_alert_for_walk(
                                        "disk_space",
                                        format!("disk_space:walk_ack:{ack_idx}"),
                                        Some(primary_site.id.clone()),
                                        Some(fallback_device.clone()),
                                    )
                                    .await
                                } else {
                                    read_alert.clone()
                                };
                                let path = format!("/api/v1/tenants/{}/alerts/{}/acknowledge", cast.tenant_a, target_alert);
                                let r = world
                                    .call("POST", &path, Some(&s), Some(r#"{"note":"Acknowledged in walk"}"#))
                                    .await;
                                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p.is_empty());
                                match expect {
                                    GateExpect::Allow => {
                                        assert_eq!(r.status, 200, "{atmpl} {} {proof:?}: {}", m.account.email, r.text());
                                        let acked: ownrmm_proto::api::AcknowledgeAlertResponse =
                                            serde_json::from_slice(&r.body).expect("AcknowledgeAlertResponse");
                                        assert_eq!(acked.alert.id, target_alert);
                                        assert_eq!(acked.alert.state, ownrmm_proto::alert::AlertState::Acknowledged);
                                        assert_eq!(acked.alert.acknowledged_by, Some(m.account.id.clone()));
                                        assert_eq!(actions(&t), ["alert.acknowledge"]);
                                        assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                        assert_eq!(
                                            t[0].entry.target,
                                            Some(("alert".to_owned(), Some(target_alert.clone())))
                                        );
                                        // Repeat acknowledge returns 409 alert_already_acknowledged with 0 audit.
                                        let repeat = world.call("POST", &path, Some(&s), Some("{}")).await;
                                        assert_eq!(
                                            (repeat.status, error_code(&repeat).as_str()),
                                            (409, "alert_already_acknowledged")
                                        );
                                        let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                        assert!(p2.is_empty() && t2.is_empty());
                                    }
                                    GateExpect::NotFound => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"));
                                        assert!(t.is_empty());
                                    }
                                    GateExpect::PermissionDenied => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"));
                                        assert!(t.is_empty());
                                    }
                                    GateExpect::StepUpRequired => {
                                        assert_eq!((r.status, error_code(&r).as_str()), (403, "step_up_required"));
                                        assert!(t.is_empty());
                                    }
                                }
                            }
                        }
                    }
                }

                let unauth_path = format!("/api/v1/tenants/{}/devices/{}/revoke", cast.tenant_a, fallback_device);
                assert_unauth(&world.call("POST", &unauth_path, None, Some("{}")).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // Unknown / malformed device id -> 404, 0 audit (MT-65, MT-102).
                let admin_fresh = world.session(&admin_account).await;
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                for bad_id in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                    let r = world
                        .call(
                            "POST",
                            &format!("/api/v1/tenants/{}/devices/{bad_id}/revoke", cast.tenant_a),
                            Some(&admin_fresh),
                            Some("{}"),
                        )
                        .await;
                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_id}");
                }
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut next_dev = fresh_devices.into_iter();
                for m in &mut members {
                    for proof in all_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let expect = gate_expect(access, m, proof);
                        let target_id = if expect == GateExpect::Allow {
                            next_dev.next().expect("a fresh device")
                        } else {
                            fallback_device.clone()
                        };
                        let path = format!("/api/v1/tenants/{}/devices/{}/revoke", cast.tenant_a, target_id);
                        let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let revoked: DeviceInfo = serde_json::from_slice(&r.body).expect("DeviceInfo");
                                assert_eq!(revoked.id, target_id);
                                assert!(revoked.revoked_ms.is_some());
                                assert!(!revoked.connected);
                                assert_eq!(actions(&t), ["device.revoke"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(t[0].entry.target, Some(("device".to_owned(), Some(target_id.clone()))));
                                assert_eq!(detail_str(&t[0], "site_id"), Some(primary_site.id.as_str()));
                                assert_eq!(detail_int(&t[0], "jobs_revoked"), Some(0));
                                // Repeat revoke -> 200, 0 audit (MT-72, MT-102).
                                let repeat = world.call("POST", &path, Some(&s), Some("{}")).await;
                                assert_eq!(repeat.status, 200);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));

                let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
                    .await
                    .expect("lookup")
                    .expect("scope");
                let mut uninstall_devices = Vec::new();
                for seed in 0..5_u8 {
                    let dev_id = new_id().expect("uninstall walk device id");
                    let mut tx = scope.begin(&world.db).await.expect("tx");
                    tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
                    assert!(
                        tx.insert_device(&NewDevice {
                            id: dev_id.clone(),
                            site: primary_site.id.clone(),
                            public_key: [0x90 + seed; 32],
                            enrollment_token: Some(primary_token_id.clone()),
                            enrolled_ms: world.now_ms(),
                            hostname: Some(format!("walk-uninstall-dev-{seed}")),
                            os_family: None,
                            os_version: None,
                            arch: None,
                            agent_version: None,
                        })
                        .await
                        .expect("insert uninstall walk device")
                    );
                    tx.commit().await.expect("commit uninstall walk device");
                    uninstall_devices.push(dev_id);
                }
                let fallback_uninstall_dev = uninstall_devices.pop().expect("fallback uninstall device");
                let fallback_path =
                    format!("/api/v1/tenants/{}/devices/{}/uninstall", cast.tenant_a, fallback_uninstall_dev);
                assert_unauth(&world.call("POST", &fallback_path, None, Some("{}")).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let admin_fresh = world.session(&admin_account).await;
                audit.sync(world, &cast.tenant_a, &admin_account).await;
                for bad_id in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                    let r = world
                        .call(
                            "POST",
                            &format!("/api/v1/tenants/{}/devices/{bad_id}/uninstall", cast.tenant_a),
                            Some(&admin_fresh),
                            Some("{}"),
                        )
                        .await;
                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_id}");
                }
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut next_uninstall = uninstall_devices.into_iter();
                for m in &mut members {
                    for proof in all_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let expect = gate_expect(access, m, proof);
                        let target_id = if expect == GateExpect::Allow {
                            next_uninstall.next().expect("a fresh uninstall walk device")
                        } else {
                            fallback_uninstall_dev.clone()
                        };
                        let path = format!("/api/v1/tenants/{}/devices/{}/uninstall", cast.tenant_a, target_id);
                        let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(p.is_empty());
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let resp: ownrmm_proto::api::DeviceUninstallRequestResponse =
                                    serde_json::from_slice(&r.body).expect("DeviceUninstallRequestResponse");
                                assert_eq!(resp.request.device_id, target_id);
                                assert!(!resp.already_pending);
                                assert!(!resp.dispatched);
                                assert!(!resp.device_connected);
                                assert_eq!(resp.agent_supports_uninstall, None);
                                assert_eq!(actions(&t), ["device.uninstall_request"]);
                                assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(t[0].entry.target, Some(("device".to_owned(), Some(target_id.clone()))));
                                assert_eq!(detail_str(&t[0], "request_id"), Some(resp.request.id.as_str()));
                                // Repeat request on pending device -> 200 `already_pending: true`, 0 audit (`MT-72`).
                                let repeat = world.call("POST", &path, Some(&s), Some("{}")).await;
                                assert_eq!(repeat.status, 200);
                                let repeat_resp: ownrmm_proto::api::DeviceUninstallRequestResponse =
                                    serde_json::from_slice(&repeat.body).expect("repeat response");
                                assert!(repeat_resp.already_pending);
                                assert_eq!(repeat_resp.request.id, resp.request.id);
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(t.is_empty());
                            }
                        }
                    }
                }
            }

            // --- Route: POST /api/v1/tenants/{tenant_id}/archive ---
            {
                let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/archive");
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));

                // Create 2 disposable tenants for the 2 allowed `(super_admin, fresh proof)` pairs so
                // tenant A stays active throughout the walk.
                let admin_fresh = world.session(&admin_account).await;
                let mut disposable_tenants = Vec::new();
                for idx in 0..2 {
                    let tid = world.tenant(&admin_fresh, &format!("Archive Walk Tenant {idx}")).await;
                    disposable_tenants.push(tid);
                }
                audit.sync(world, &cast.tenant_a, &admin_account).await;

                let fallback_path = format!("/api/v1/tenants/{}/archive", cast.tenant_a);
                assert_unauth(&world.call("POST", &fallback_path, None, Some("{}")).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                // Super-admin with malformed/unknown tenant_id -> 404, 0 audit (MT-100).
                for bad_tid in ["not-a-uuid", "00000000-0000-4000-8000-000000000000"] {
                    let r = world
                        .call("POST", &format!("/api/v1/tenants/{bad_tid}/archive"), Some(&admin_fresh), Some("{}"))
                        .await;
                    assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{bad_tid}");
                }
                let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                let mut next_tenant = disposable_tenants.into_iter();
                for m in &mut members {
                    for proof in all_proofs {
                        let (s, _) =
                            session_in_proof(world, m, proof, &mut audit, &cast.tenant_a, &admin_account).await;
                        let expect = gate_expect(access, m, proof);
                        let target_tenant = if expect == GateExpect::Allow {
                            next_tenant.next().expect("a disposable tenant")
                        } else {
                            cast.tenant_a.clone()
                        };
                        let path = format!("/api/v1/tenants/{target_tenant}/archive");
                        let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                        assert!(t.is_empty(), "archiving a disposable tenant never touches tenant A's chain");
                        match expect {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                                let archived: ArchivedTenant = serde_json::from_slice(&r.body).expect("ArchivedTenant");
                                assert_eq!(archived.tenant.id, target_tenant);
                                assert!(archived.tenant.archived);
                                assert_eq!(archived.tenant.role, ownrmm_proto::api::Role::SuperAdmin);
                                assert_eq!(
                                    (archived.tokens_revoked, archived.devices_revoked, archived.jobs_revoked),
                                    (0, 0, 0)
                                );
                                // MT-97, MT-98: +1 in platform chain AND +1 in archived tenant's chain.
                                assert_eq!(actions(&p), ["tenant.archive"]);
                                assert_eq!(p[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                                assert_eq!(p[0].entry.target, Some(("tenant".to_owned(), Some(target_tenant.clone()))));
                                let disp_chain = all_tenant_audit(world, &target_tenant, &admin_account).await;
                                assert_eq!(actions(&disp_chain), ["tenant.create", "tenant.archive"]);
                                // Repeat archive -> 409 conflict, 0 audit (MT-100, MT-106).
                                let again = world.call("POST", &path, Some(&s), Some("{}")).await;
                                assert_eq!((again.status, error_code(&again).as_str()), (409, "conflict"));
                                let (p2, t2) = audit.delta(world, &cast.tenant_a, &admin_account).await;
                                assert!(p2.is_empty() && t2.is_empty());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }
            }

            // =========================================================================
            // 6. Tenant script library, global script library and job routes (P1.4d + P1.4l: 22 routes)
            // =========================================================================
            Box::pin(walk_library_and_job_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &primary_site,
                &primary_token_id,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            Box::pin(walk_global_script_library_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &no_pk_op,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // =========================================================================
            // 7. Policy authoring, preview, tags, device placement & global policy (P2.5a: 20 routes)
            // =========================================================================
            Box::pin(walk_policy_and_tag_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &primary_site,
                &primary_token_id,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // 7b. Decisions on Windows updates and exceptions (`P3.2b3`: 12 routes, `P3.2d4`: one).
            Box::pin(walk_update_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &primary_site,
                &primary_token_id,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // 7c. The rollouts of the agent (`P4.5d`: 11 routes).
            Box::pin(walk_rollout_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &primary_site,
                &primary_token_id,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // =========================================================================
            // 8. Alert routes CRUD, test-send & alert deliveries inspection (P2.6e Session 1: 7 routes)
            // =========================================================================
            Box::pin(walk_alert_route_and_delivery_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &primary_site,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // =========================================================================
            // 9. Tenant remote-access policy allowlist & RustDesk relay (P2.6 Session 2: 2 routes)
            // =========================================================================
            Box::pin(walk_remote_access_policy_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // =========================================================================
            // 10. Who may sign, and signing requests (P4.6s, MT-163, MT-164: 6 routes)
            // =========================================================================
            Box::pin(walk_signing_routes(
                world,
                &cast,
                &admin_account,
                &mut members,
                &primary_site,
                &primary_token_id,
                &mut audit,
                &routes,
                &mut walked_seen,
            ))
            .await;

            // =========================================================================
            // 11. The interactive terminal (P4.3c, MT-159, MT-162: 3 routes)
            // =========================================================================
            let machine = (&primary_site.id, &primary_token_id);
            let who = &mut members;
            let terminals =
                walk_terminal_routes(world, &cast.tenant_a, &admin_account, who, machine, &mut audit, &mut walked_seen);
            Box::pin(terminals).await;

            // Assert we actually executed every single one of the non-open routes.
            assert_eq!(walked_seen, non_open_set);

            // Verify every single audit chain written during the walk end-to-end (MT-79).
            // Exact count: 1 platform + tenant A + tenant B + 5 created tenants + 2 archive-walk tenants = 10.
            let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
            assert_eq!(reports.len(), 10, "platform + tenant A + tenant B + 7 created tenants");
            assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
            owned.stop().await;
        }))
            .expect("spawn walk thread")
            .join()
            .expect("walk thread panicked");
    }

    #[allow(clippy::too_many_arguments)]
    async fn walk_library_and_job_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        primary_site: &SiteInfo,
        primary_token_id: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        // Seed one active Linux device in tenant A for job execution walks.
        let run_device_id = new_id().expect("run device id");
        {
            let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
                .await
                .expect("lookup")
                .expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            assert!(
                tx.insert_device(&NewDevice {
                    id: run_device_id.clone(),
                    site: primary_site.id.clone(),
                    public_key: [0x99; 32],
                    enrollment_token: Some(primary_token_id.clone()),
                    enrolled_ms: world.now_ms(),
                    hostname: Some("walk-job-linux".to_owned()),
                    os_family: Some(OsFamily::Linux),
                    os_version: None,
                    arch: None,
                    agent_version: None,
                })
                .await
                .expect("insert run device")
            );
            tx.commit().await.expect("commit run device");
        }

        let (unapproved_version, approved_version) =
            Box::pin(walk_script_library_routes(world, cast, admin_account, members, audit, routes, walked_seen)).await;

        Box::pin(walk_rule_routes(world, cast, admin_account, members, &approved_version, audit, routes, walked_seen))
            .await;

        Box::pin(walk_job_routes(
            world,
            cast,
            admin_account,
            members,
            &run_device_id,
            &unapproved_version,
            &approved_version,
            audit,
            routes,
            walked_seen,
        ))
        .await;
    }

    /// The eight routes of MT-155 with a rule that exists, for every member and every state of the proof.
    #[allow(clippy::too_many_arguments)]
    async fn walk_rule_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        version: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        const ROUTES: [(Verb, &str, &str, Option<&str>); 8] = [
            (Verb::Get, "GET", "/api/v1/tenants/{tenant_id}/rules", None),
            (Verb::Post, "POST", "/api/v1/tenants/{tenant_id}/rules", Some("rule.create")),
            (Verb::Get, "GET", "/api/v1/tenants/{tenant_id}/rules/{rule_id}", None),
            (Verb::Put, "PUT", "/api/v1/tenants/{tenant_id}/rules/{rule_id}", Some("rule.save")),
            (Verb::Post, "POST", "/api/v1/tenants/{tenant_id}/rules/{rule_id}/enable", Some("rule.enable")),
            (Verb::Post, "POST", "/api/v1/tenants/{tenant_id}/rules/{rule_id}/disable", Some("rule.disable")),
            (Verb::Get, "GET", "/api/v1/tenants/{tenant_id}/rules/{rule_id}/runs", None),
            (Verb::Delete, "DELETE", "/api/v1/tenants/{tenant_id}/rules/{rule_id}", Some("rule.delete")),
        ];
        let rule_body = |name: &str| {
            serde_json::json!({
                "name": name, "library": "tenant", "script_version_id": version.as_str(), "parameters": {},
                "trigger": { "kind": "enrollment" }, "target": { "level": "tenant" }, "cooldown_s": 3_600,
                "cutoff_runs": 5, "late_limit_s": 86_400, "job_life_s": 86_400, "enabled": true,
            })
        };
        let base = format!("/api/v1/tenants/{}/rules", cast.tenant_a);
        let (mut made, mut names) = (None::<ownrmm_proto::api::RuleInfo>, 0_u32);
        for (verb, method, template, action) in ROUTES {
            let access = routes
                .iter()
                .find(|route| route.verb == verb && route.path == template)
                .unwrap_or_else(|| panic!("missing route {verb:?} {template}"))
                .access;
            walked_seen.insert((verb, template));
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey] {
                    // A rule that is there for this request, enabled, and its revision.
                    if made.is_none() {
                        let admin = world.session(admin_account).await;
                        names += 1;
                        let body = rule_body(&format!("walk {names}")).to_string();
                        let reply = world.call("POST", &base, Some(&admin), Some(&body)).await;
                        assert_eq!(reply.status, 201, "{}", reply.text());
                        made = Some(serde_json::from_slice(&reply.body).expect("a rule"));
                    }
                    let rule = made.clone().expect("a rule").summary;
                    let path =
                        template.replace("{tenant_id}", cast.tenant_a.as_str()).replace("{rule_id}", rule.id.as_str());
                    let body = match (method, action) {
                        ("POST", Some("rule.create")) => {
                            names += 1;
                            Some(rule_body(&format!("walk {names}")))
                        }
                        ("PUT", _) => {
                            Some(serde_json::json!({ "revision": rule.revision, "rule": rule_body(&rule.name) }))
                        }
                        ("POST", Some("rule.enable")) => Some(serde_json::json!({ "revision": rule.revision })),
                        ("POST", _) => Some(serde_json::json!({})),
                        _ => None,
                    }
                    .map(|body| body.to_string());
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    audit.sync(world, &cast.tenant_a, admin_account).await;
                    let label = format!("{method} {template} {} {proof:?}", m.account.email);
                    let nobody = world.call(method, &path, None, body.as_deref()).await;
                    assert_eq!((nobody.status, error_code(&nobody).as_str()), (401, "unauthenticated"), "{label}");
                    let reply = world.call(method, &path, Some(&s), body.as_deref()).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty(), "{label}");
                    match (gate_expect(access, m, proof), action) {
                        (GateExpect::Allow, None) => {
                            assert_eq!(reply.status, 200, "{label}: {}", reply.text());
                            assert!(t.is_empty(), "{label}");
                        }
                        (GateExpect::Allow, Some(action)) => {
                            assert!((200..=204).contains(&reply.status), "{label}: {}", reply.text());
                            assert_eq!(actions(&t), [action], "{label}");
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()), "{label}");
                            made = None;
                        }
                        (other, _) => {
                            assert_gate_refusal(&reply, other, &label);
                            assert!(t.is_empty(), "{label}");
                        }
                    }
                }
            }
        }
    }

    async fn walk_script_library_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) -> (Id, Id) {
        let access_of = |verb: Verb, path: &str| -> Access {
            routes
                .iter()
                .find(|r| r.verb == verb && r.path == path)
                .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                .access
        };
        let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
            assert_eq!(
                (reply.status, error_code(reply).as_str()),
                (401, "unauthenticated"),
                "unauthenticated {verb:?} {template}: {}",
                reply.text()
            );
        };
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let basic_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp];

        let mut created_scripts: Vec<CreatedScript> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/scripts");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/scripts", cast.tenant_a);
            let unauth_body = json!({
                "name": "Unauth Script",
                "description": "",
                "interpreter": "bash",
                "body": "echo hi",
                "parameters": [],
                "os_families": ["linux"],
                "timeout_s": 60,
                "output_cap_bytes": 262_144,
            })
            .to_string();
            assert_unauth(&world.call("POST", &path, None, Some(&unauth_body)).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut seq = 0_u32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    seq += 1;
                    let name = format!("Walk Script {seq}");
                    let body = json!({
                        "name": name,
                        "description": "walk script",
                        "interpreter": "bash",
                        "body": "echo walk",
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 262_144,
                    })
                    .to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let expect = gate_expect(access, m, proof);
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let created: CreatedScript = serde_json::from_slice(&r.body).expect("CreatedScript");
                            assert!(!created.version.approved_for_technicians);
                            assert_eq!(actions(&t), ["tenant_script.create"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                            created_scripts.push(created);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
        let primary_script = created_scripts[0].script.id.clone();
        let unapproved_version = created_scripts[0].version.id.clone();

        // --- Route: POST /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions ---
        let mut approved_version: Option<Id> = None;
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/scripts/{}/versions", cast.tenant_a, primary_script);
            let body = json!({
                "interpreter": "bash",
                "body": "echo v2",
                "parameters": [],
                "os_families": ["linux"],
                "timeout_s": 60,
                "output_cap_bytes": 262_144,
            })
            .to_string();
            assert_unauth(&world.call("POST", &path, None, Some(&body)).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let expect = gate_expect(access, m, proof);
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let ver: ScriptVersionInfo = serde_json::from_slice(&r.body).expect("ScriptVersionInfo");
                            assert!(!ver.approved_for_technicians);
                            assert_eq!(actions(&t), ["tenant_script_version.create"]);
                            if approved_version.is_none() {
                                approved_version = Some(ver.id);
                            }
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
        let approved_version = approved_version.expect("version to approve");
        // --- Route: PUT /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}/approval ---
        {
            let (verb, tmpl) =
                (Verb::Put, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}/approval");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!(
                "/api/v1/tenants/{}/scripts/{}/versions/{}/approval",
                cast.tenant_a, primary_script, approved_version
            );
            assert_unauth(
                &world.call("PUT", &path, None, Some(r#"{"approved_for_technicians":true}"#)).await,
                verb,
                tmpl,
            );
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut desired = true;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let body = json!({ "approved_for_technicians": desired }).to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: ScriptVersionInfo = serde_json::from_slice(&r.body).expect("ScriptVersionInfo");
                            assert_eq!(info.approved_for_technicians, desired);
                            let expected_action = if desired {
                                "tenant_script_version.approve"
                            } else {
                                "tenant_script_version.unapprove"
                            };
                            assert_eq!(actions(&t), [expected_action]);
                            // Repeat same approval state -> 200 no-op with 0 audit entries (MT-72, MT-98).
                            let repeat = world.call("PUT", &path, Some(&s), Some(&body)).await;
                            assert_eq!(repeat.status, 200);
                            let (p2, t2) = audit.delta(world, &cast.tenant_a, admin_account).await;
                            assert!(p2.is_empty() && t2.is_empty());
                            desired = !desired;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
            // Leave `approved_version` approved so subsequent GET and job walks exercise both arms.
            if !desired {
                // Already left true (desired flipped to false after last approve).
            } else {
                let s = world.session(admin_account).await;
                let r = world.call("PUT", &path, Some(&s), Some(r#"{"approved_for_technicians":true}"#)).await;
                assert_eq!(r.status, 200);
            }
            audit.sync(world, &cast.tenant_a, admin_account).await;
        }

        // --- Routes: GET .../scripts, GET .../scripts/{script_id}, GET .../scripts/{script_id}/versions ---
        for (verb, tmpl, path) in [
            (Verb::Get, "/api/v1/tenants/{tenant_id}/scripts", format!("/api/v1/tenants/{}/scripts", cast.tenant_a)),
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/scripts/{script_id}",
                format!("/api/v1/tenants/{}/scripts/{}", cast.tenant_a, primary_script),
            ),
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions",
                format!("/api/v1/tenants/{}/scripts/{}/versions", cast.tenant_a, primary_script),
            ),
        ] {
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match m.role_in_a {
                        None => assert_gate_refusal(&r, GateExpect::NotFound, tmpl),
                        Some(Role::Auditor) => assert_gate_refusal(&r, GateExpect::PermissionDenied, tmpl),
                        Some(Role::Technician) => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            if tmpl.ends_with("/versions") {
                                let list: Page<ScriptVersionInfo> = serde_json::from_slice(&r.body).expect("versions");
                                assert!(list.items.iter().all(|v| v.approved_for_technicians));
                                assert_eq!(list.items.len(), 1);
                            }
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                        }
                    }
                }
            }
        }

        // --- Route: GET /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id} ---
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}");
            walked_seen.insert((verb, tmpl));
            let unapp_path =
                format!("/api/v1/tenants/{}/scripts/{}/versions/{}", cast.tenant_a, primary_script, unapproved_version);
            let app_path =
                format!("/api/v1/tenants/{}/scripts/{}/versions/{}", cast.tenant_a, primary_script, approved_version);
            assert_unauth(&world.call("GET", &unapp_path, None, None).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r_unapp = world.call("GET", &unapp_path, Some(&s), None).await;
                    let r_app = world.call("GET", &app_path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match m.role_in_a {
                        None => {
                            assert_gate_refusal(&r_unapp, GateExpect::NotFound, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::NotFound, tmpl);
                        }
                        Some(Role::Auditor) => {
                            assert_gate_refusal(&r_unapp, GateExpect::PermissionDenied, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::PermissionDenied, tmpl);
                        }
                        Some(Role::Technician) => {
                            assert_gate_refusal(&r_unapp, GateExpect::PermissionDenied, tmpl);
                            assert_eq!(r_app.status, 200, "{tmpl} approved tech: {}", r_app.text());
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) => {
                            assert_eq!(r_unapp.status, 200);
                            assert_eq!(r_app.status, 200);
                        }
                    }
                }
            }
        }

        // --- Route: POST /api/v1/tenants/{tenant_id}/scripts/{script_id}/archive ---
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/scripts/{script_id}/archive");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let fallback_script = created_scripts[0].script.id.clone();
            let unauth_path = format!("/api/v1/tenants/{}/scripts/{}/archive", cast.tenant_a, fallback_script);
            assert_unauth(&world.call("POST", &unauth_path, None, Some("{}")).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let admin_fresh = world.session(admin_account).await;
            let extra_r = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{}/scripts", cast.tenant_a),
                    Some(&admin_fresh),
                    Some(
                        &json!({
                            "name": "Walk Archive Disposable",
                            "description": "",
                            "interpreter": "bash",
                            "body": "echo dispose",
                            "parameters": [],
                            "os_families": ["linux"],
                            "timeout_s": 60,
                            "output_cap_bytes": 262_144,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(extra_r.status, 201);
            let extra_created: CreatedScript = serde_json::from_slice(&extra_r.body).expect("CreatedScript");
            let mut archivable: Vec<Id> = created_scripts[1..].iter().map(|c| c.script.id.clone()).collect();
            archivable.push(extra_created.script.id);
            audit.sync(world, &cast.tenant_a, admin_account).await;

            let mut next_script = archivable.into_iter();
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let target_id = if expect == GateExpect::Allow {
                        next_script.next().expect("a disposable script")
                    } else {
                        fallback_script.clone()
                    };
                    let path = format!("/api/v1/tenants/{}/scripts/{}/archive", cast.tenant_a, target_id);
                    let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: ScriptInfo = serde_json::from_slice(&r.body).expect("ScriptInfo");
                            assert!(info.archived_ms.is_some());
                            assert_eq!(actions(&t), ["tenant_script.archive"]);
                            assert_eq!(world.call("POST", &path, Some(&s), Some("{}")).await.status, 200);
                            let (p2, t2) = audit.delta(world, &cast.tenant_a, admin_account).await;
                            assert!(p2.is_empty() && t2.is_empty());
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        (unapproved_version, approved_version)
    }

    #[allow(clippy::too_many_arguments)]
    async fn walk_global_script_library_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        zero_role_op: &Account,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        let access_of = |verb: Verb, path: &str| -> Access {
            routes
                .iter()
                .find(|r| r.verb == verb && r.path == path)
                .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                .access
        };
        let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
            assert_eq!(
                (reply.status, error_code(reply).as_str()),
                (401, "unauthenticated"),
                "unauthenticated {verb:?} {template}: {}",
                reply.text()
            );
        };
        let global_write_expect = |member: &Member, proof: Proof| -> GateExpect {
            if !member.is_super_admin {
                GateExpect::PermissionDenied
            } else if !proof.is_fresh() {
                GateExpect::StepUpRequired
            } else {
                GateExpect::Allow
            }
        };
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let basic_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp];

        // --- Route: POST /api/v1/scripts ---
        let mut created_globals: Vec<CreatedScript> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/scripts");
            let _ = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let sample_body = json!({
                "name": "Global Unauth",
                "description": "",
                "interpreter": "bash",
                "body": "echo global",
                "parameters": [],
                "os_families": ["linux"],
                "timeout_s": 60,
                "output_cap_bytes": 262_144,
            })
            .to_string();
            assert_unauth(&world.call("POST", tmpl, None, Some(&sample_body)).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut idx = 0_u32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    idx += 1;
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "name": format!("Global Walk Script {idx}"),
                        "description": "Global library walk fixture",
                        "interpreter": "bash",
                        "body": format!("echo global {idx}"),
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 262_144,
                    })
                    .to_string();
                    let r = world.call("POST", tmpl, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(t.is_empty(), "global library writes must never audit to tenant chain");
                    match global_write_expect(m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let created: CreatedScript = serde_json::from_slice(&r.body).expect("CreatedScript");
                            assert_eq!(created.script.library, ScriptLibrary::Global);
                            assert_eq!(created.version.library, ScriptLibrary::Global);
                            assert!(!created.version.approved_for_technicians);
                            assert_eq!(actions(&p), ["global_script.create"]);
                            created_globals.push(created);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(p.is_empty());
                        }
                    }
                }
            }
        }
        assert!(created_globals.len() >= 2);
        let primary_global = created_globals[0].script.id.clone();
        let unapproved_global_ver = created_globals[0].version.id.clone();

        // --- Route: POST /api/v1/scripts/{script_id}/versions ---
        let mut approved_global_ver: Option<Id> = None;
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/scripts/{script_id}/versions");
            let _ = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/scripts/{primary_global}/versions");
            let sample_body = json!({
                "interpreter": "bash",
                "body": "echo gv",
                "parameters": [],
                "os_families": ["linux"],
                "timeout_s": 60,
                "output_cap_bytes": 262_144,
            })
            .to_string();
            assert_unauth(&world.call("POST", &path, None, Some(&sample_body)).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut idx = 0_u32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    idx += 1;
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "interpreter": "bash",
                        "body": format!("echo global v {idx}"),
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 262_144,
                    })
                    .to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(t.is_empty());
                    match global_write_expect(m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let ver: ScriptVersionInfo = serde_json::from_slice(&r.body).expect("ScriptVersionInfo");
                            assert_eq!(ver.library, ScriptLibrary::Global);
                            assert!(!ver.approved_for_technicians);
                            assert_eq!(actions(&p), ["global_script_version.create"]);
                            if approved_global_ver.is_none() {
                                approved_global_ver = Some(ver.id);
                            }
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(p.is_empty());
                        }
                    }
                }
            }
        }
        let approved_global_ver = approved_global_ver.expect("global version to approve");

        // --- Route: PUT /api/v1/scripts/{script_id}/versions/{version_id}/approval ---
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/scripts/{script_id}/versions/{version_id}/approval");
            let _ = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/scripts/{primary_global}/versions/{approved_global_ver}/approval");
            assert_unauth(
                &world.call("PUT", &path, None, Some(r#"{"approved_for_technicians":true}"#)).await,
                verb,
                tmpl,
            );
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut desired = true;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({ "approved_for_technicians": desired }).to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(t.is_empty());
                    match global_write_expect(m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: ScriptVersionInfo = serde_json::from_slice(&r.body).expect("ScriptVersionInfo");
                            assert_eq!(info.library, ScriptLibrary::Global);
                            assert_eq!(info.approved_for_technicians, desired);
                            let expected_action = if desired {
                                "global_script_version.approve"
                            } else {
                                "global_script_version.unapprove"
                            };
                            assert_eq!(actions(&p), [expected_action]);
                            // Repeat same state -> 200 with 0 audit entries (MT-72, MT-98).
                            let repeat = world.call("PUT", &path, Some(&s), Some(&body)).await;
                            assert_eq!(repeat.status, 200);
                            let (p2, t2) = audit.delta(world, &cast.tenant_a, admin_account).await;
                            assert!(p2.is_empty() && t2.is_empty());
                            desired = !desired;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(p.is_empty());
                        }
                    }
                }
            }
            if desired {
                let s = world.session(admin_account).await;
                let r = world.call("PUT", &path, Some(&s), Some(r#"{"approved_for_technicians":true}"#)).await;
                assert_eq!(r.status, 200);
            }
            audit.sync(world, &cast.tenant_a, admin_account).await;
        }

        // --- Routes: GET /api/v1/scripts, GET /api/v1/scripts/{script_id}, GET /api/v1/scripts/{script_id}/versions ---
        for (verb, tmpl, path) in [
            (Verb::Get, "/api/v1/scripts", "/api/v1/scripts".to_owned()),
            (Verb::Get, "/api/v1/scripts/{script_id}", format!("/api/v1/scripts/{primary_global}")),
            (Verb::Get, "/api/v1/scripts/{script_id}/versions", format!("/api/v1/scripts/{primary_global}/versions")),
        ] {
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            // Zero-active-tenant operator is refused (403 permission_denied); fresh session per route because
            // the member loop advances the test wall clock past idle timeout (Q-45).
            let zero_s = world.session(zero_role_op).await;
            audit.sync(world, &cast.tenant_a, admin_account).await;
            assert_gate_refusal(
                &world.call("GET", &path, Some(&zero_s), None).await,
                GateExpect::PermissionDenied,
                tmpl,
            );
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match m.role_in_a {
                        Some(Role::Auditor) => assert_gate_refusal(&r, GateExpect::PermissionDenied, tmpl),
                        Some(Role::Technician) => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            if tmpl.ends_with("/versions") {
                                let list: Page<ScriptVersionInfo> = serde_json::from_slice(&r.body).expect("versions");
                                assert!(list.items.iter().all(|v| v.approved_for_technicians));
                                assert_eq!(list.items.len(), 1);
                                assert_eq!(list.items[0].id, approved_global_ver);
                            }
                        }
                        // SuperAdmin, TenantAdmin in A, and Outsider (who is TenantAdmin in active tenant B).
                        Some(Role::SuperAdmin | Role::TenantAdmin) | None => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                        }
                    }
                }
            }
        }

        // --- Route: GET /api/v1/scripts/{script_id}/versions/{version_id} ---
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/scripts/{script_id}/versions/{version_id}");
            walked_seen.insert((verb, tmpl));
            let unapp_path = format!("/api/v1/scripts/{primary_global}/versions/{unapproved_global_ver}");
            let app_path = format!("/api/v1/scripts/{primary_global}/versions/{approved_global_ver}");
            assert_unauth(&world.call("GET", &unapp_path, None, None).await, verb, tmpl);
            let zero_s = world.session(zero_role_op).await;
            audit.sync(world, &cast.tenant_a, admin_account).await;
            assert_gate_refusal(
                &world.call("GET", &app_path, Some(&zero_s), None).await,
                GateExpect::PermissionDenied,
                tmpl,
            );
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r_unapp = world.call("GET", &unapp_path, Some(&s), None).await;
                    let r_app = world.call("GET", &app_path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match m.role_in_a {
                        Some(Role::Auditor) => {
                            assert_gate_refusal(&r_unapp, GateExpect::PermissionDenied, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::PermissionDenied, tmpl);
                        }
                        Some(Role::Technician) => {
                            assert_gate_refusal(&r_unapp, GateExpect::PermissionDenied, tmpl);
                            assert_eq!(r_app.status, 200, "{tmpl} approved tech: {}", r_app.text());
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) | None => {
                            assert_eq!(r_unapp.status, 200);
                            assert_eq!(r_app.status, 200);
                        }
                    }
                }
            }
        }

        // --- Route: POST /api/v1/scripts/{script_id}/archive ---
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/scripts/{script_id}/archive");
            let _ = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let fallback_global = created_globals[0].script.id.clone();
            let unauth_path = format!("/api/v1/scripts/{fallback_global}/archive");
            assert_unauth(&world.call("POST", &unauth_path, None, Some("{}")).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            // Ensure we have enough disposable global scripts for every Allow arm (2: FreshTotp + FreshPasskey).
            let admin_fresh = world.session(admin_account).await;
            let extra_r = world
                .call(
                    "POST",
                    "/api/v1/scripts",
                    Some(&admin_fresh),
                    Some(
                        &json!({
                            "name": "Global Walk Archive Disposable",
                            "description": "",
                            "interpreter": "bash",
                            "body": "echo dispose",
                            "parameters": [],
                            "os_families": ["linux"],
                            "timeout_s": 60,
                            "output_cap_bytes": 262_144,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(extra_r.status, 201);
            let extra_created: CreatedScript = serde_json::from_slice(&extra_r.body).expect("CreatedScript");
            let mut archivable: Vec<Id> = created_globals[1..].iter().map(|c| c.script.id.clone()).collect();
            archivable.push(extra_created.script.id);
            audit.sync(world, &cast.tenant_a, admin_account).await;

            let mut next_script = archivable.into_iter();
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = global_write_expect(m, proof);
                    let target_id = if expect == GateExpect::Allow {
                        next_script.next().expect("a disposable global script")
                    } else {
                        fallback_global.clone()
                    };
                    let path = format!("/api/v1/scripts/{target_id}/archive");
                    let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(t.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: ScriptInfo = serde_json::from_slice(&r.body).expect("ScriptInfo");
                            assert_eq!(info.library, ScriptLibrary::Global);
                            assert!(info.archived_ms.is_some());
                            assert_eq!(actions(&p), ["global_script.archive"]);
                            // Repeat archive -> 200 no-op with 0 audit entries (MT-72, MT-98).
                            assert_eq!(world.call("POST", &path, Some(&s), Some("{}")).await.status, 200);
                            let (p2, t2) = audit.delta(world, &cast.tenant_a, admin_account).await;
                            assert!(p2.is_empty() && t2.is_empty());
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(p.is_empty());
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn walk_job_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        run_device_id: &Id,
        unapproved_version: &Id,
        approved_version: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        let access_of = |verb: Verb, path: &str| -> Access {
            routes
                .iter()
                .find(|r| r.verb == verb && r.path == path)
                .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                .access
        };
        let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
            assert_eq!(
                (reply.status, error_code(reply).as_str()),
                (401, "unauthenticated"),
                "unauthenticated {verb:?} {template}: {}",
                reply.text()
            );
        };
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let basic_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp];

        // --- Route: POST /api/v1/tenants/{tenant_id}/jobs (library run: approved + unapproved) ---
        let mut approved_jobs: Vec<Id> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/jobs");
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/jobs", cast.tenant_a);
            let req_id = new_id().expect("req id");
            let unauth_body = json!({
                "request_id": req_id.as_str(),
                "library": "tenant",
                "script_version_id": approved_version.as_str(),
                "device_ids": [run_device_id.as_str()],
                "parameters": {},
                "timeout_s": null,
                "output_cap_bytes": null,
                "expires_in_s": null,
            })
            .to_string();
            assert_unauth(&world.call("POST", &path, None, Some(&unauth_body)).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let rid = new_id().expect("req id");
                    let body = json!({
                        "request_id": rid.as_str(),
                        "library": "tenant",
                        "script_version_id": approved_version.as_str(),
                        "device_ids": [run_device_id.as_str()],
                        "parameters": {},
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match m.role_in_a {
                        None => {
                            assert_gate_refusal(&r, GateExpect::NotFound, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::Auditor) => {
                            assert_gate_refusal(&r, GateExpect::PermissionDenied, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician) => {
                            assert_eq!(r.status, 201, "{tmpl} approved {} {proof:?}: {}", m.account.email, r.text());
                            let created: CreatedJobs = serde_json::from_slice(&r.body).expect("CreatedJobs");
                            assert_eq!(created.jobs.len(), 1);
                            assert_eq!(actions(&t), ["job.create"]);
                            approved_jobs.push(created.jobs[0].id.clone());
                        }
                    }
                }
            }

            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let rid = new_id().expect("req id");
                    let body = json!({
                        "request_id": rid.as_str(),
                        "library": "tenant",
                        "script_version_id": unapproved_version.as_str(),
                        "device_ids": [run_device_id.as_str()],
                        "parameters": {},
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match m.role_in_a {
                        None => {
                            assert_gate_refusal(&r, GateExpect::NotFound, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::Auditor | Role::Technician) => {
                            assert_gate_refusal(&r, GateExpect::PermissionDenied, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) if !proof.is_fresh() => {
                            assert_gate_refusal(&r, GateExpect::StepUpRequired, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) => {
                            assert_eq!(r.status, 201, "{tmpl} unapproved {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["job.create"]);
                        }
                    }
                }
            }
        }

        // --- Route: POST /api/v1/tenants/{tenant_id}/jobs/ad-hoc (Action::RunAdHocScript, StepUp::Always) ---
        let mut adhoc_jobs: Vec<Id> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/jobs/ad-hoc");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/jobs/ad-hoc", cast.tenant_a);
            let rid = new_id().expect("req id");
            let unauth_body = json!({
                "request_id": rid.as_str(),
                "device_ids": [run_device_id.as_str()],
                "interpreter": "bash",
                "body": "echo adhoc",
                "args": [],
                "env": {},
                "stdin": null,
                "secret_env": [],
                "timeout_s": 60,
                "output_cap_bytes": 262_144,
                "expires_in_s": null,
            })
            .to_string();
            assert_unauth(&world.call("POST", &path, None, Some(&unauth_body)).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let rid = new_id().expect("req id");
                    let body = json!({
                        "request_id": rid.as_str(),
                        "device_ids": [run_device_id.as_str()],
                        "interpreter": "bash",
                        "body": "echo adhoc",
                        "args": [],
                        "env": {},
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 262_144,
                        "expires_in_s": null,
                    })
                    .to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let expect = gate_expect(access, m, proof);
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let created: CreatedJobs = serde_json::from_slice(&r.body).expect("CreatedJobs");
                            assert_eq!(actions(&t), ["job.create"]);
                            adhoc_jobs.push(created.jobs[0].id.clone());
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
        let primary_approved_job = approved_jobs[0].clone();
        let primary_adhoc_job = adhoc_jobs[0].clone();

        // --- Routes: GET .../jobs and GET .../jobs/{job_id} (Action::SeeJobs) ---
        for (verb, tmpl, path) in [
            (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs", format!("/api/v1/tenants/{}/jobs", cast.tenant_a)),
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/jobs/{job_id}",
                format!("/api/v1/tenants/{}/jobs/{}", cast.tenant_a, primary_adhoc_job),
            ),
        ] {
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            if tmpl.ends_with("/jobs") {
                                let page: Page<JobSummary> = serde_json::from_slice(&r.body).expect("jobs");
                                assert!(!page.items.is_empty());
                            } else {
                                let info: JobInfo = serde_json::from_slice(&r.body).expect("JobInfo");
                                assert_eq!(info.summary.id, primary_adhoc_job);
                            }
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route: GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output (Action::ReadJobOutput) ---
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/output");
            walked_seen.insert((verb, tmpl));
            let adhoc_out = format!("/api/v1/tenants/{}/jobs/{}/output", cast.tenant_a, primary_adhoc_job);
            let app_out = format!("/api/v1/tenants/{}/jobs/{}/output", cast.tenant_a, primary_approved_job);
            assert_unauth(&world.call("GET", &adhoc_out, None, None).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r_adhoc = world.call("GET", &adhoc_out, Some(&s), None).await;
                    let r_app = world.call("GET", &app_out, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match m.role_in_a {
                        None => {
                            assert_gate_refusal(&r_adhoc, GateExpect::NotFound, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::NotFound, tmpl);
                        }
                        Some(Role::Auditor) => {
                            assert_gate_refusal(&r_adhoc, GateExpect::PermissionDenied, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::PermissionDenied, tmpl);
                        }
                        Some(Role::Technician) => {
                            assert_gate_refusal(&r_adhoc, GateExpect::PermissionDenied, tmpl);
                            assert_eq!(r_app.status, 200);
                            let page: JobOutputPage = serde_json::from_slice(&r_app.body).expect("output");
                            assert_eq!(page.job_id, primary_approved_job);
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) => {
                            assert_eq!(r_adhoc.status, 200);
                            assert_eq!(r_app.status, 200);
                        }
                    }
                }
            }
        }

        // --- Route: GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream (Action::ReadJobOutput) ---
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream");
            walked_seen.insert((verb, tmpl));
            let adhoc_stream = format!("/api/v1/tenants/{}/jobs/{}/output/stream", cast.tenant_a, primary_adhoc_job);
            let app_stream = format!("/api/v1/tenants/{}/jobs/{}/output/stream", cast.tenant_a, primary_approved_job);
            let ws_headers = [
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ("sec-websocket-protocol", OPERATOR_STREAM_SUBPROTOCOL),
            ];
            let op_addr = world.server.running.operator;
            let (unauth_reply, _) =
                TestWsClient::upgrade_operator(op_addr, CLIENT, &adhoc_stream, None, Some(ORIGIN), &ws_headers).await;
            assert_unauth(&unauth_reply, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let (r_adhoc, mut ws_adhoc) = TestWsClient::upgrade_operator(
                        op_addr,
                        CLIENT,
                        &adhoc_stream,
                        Some(&s),
                        Some(ORIGIN),
                        &ws_headers,
                    )
                    .await;
                    let (r_app, mut ws_app) = TestWsClient::upgrade_operator(
                        op_addr,
                        CLIENT,
                        &app_stream,
                        Some(&s),
                        Some(ORIGIN),
                        &ws_headers,
                    )
                    .await;
                    match m.role_in_a {
                        None => {
                            assert_gate_refusal(&r_adhoc, GateExpect::NotFound, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::NotFound, tmpl);
                        }
                        Some(Role::Auditor) => {
                            assert_gate_refusal(&r_adhoc, GateExpect::PermissionDenied, tmpl);
                            assert_gate_refusal(&r_app, GateExpect::PermissionDenied, tmpl);
                        }
                        Some(Role::Technician) => {
                            assert_gate_refusal(&r_adhoc, GateExpect::PermissionDenied, tmpl);
                            assert_eq!(r_app.status, 101, "{tmpl} tech approved: {}", r_app.text());
                            let raw = ws_app.expect_text().await;
                            let frame: JobOutputStreamFrame = serde_json::from_slice(&raw).expect("stream frame");
                            assert!(matches!(frame, JobOutputStreamFrame::CaughtUp { next_offset: 0, .. }));
                            ws_app.send_close(1000, "").await;
                            let _ = ws_app.recv().await;
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin) => {
                            assert_eq!(r_adhoc.status, 101, "{tmpl} admin adhoc: {}", r_adhoc.text());
                            let raw_a = ws_adhoc.expect_text().await;
                            let frame_a: JobOutputStreamFrame = serde_json::from_slice(&raw_a).expect("stream frame");
                            assert!(matches!(frame_a, JobOutputStreamFrame::CaughtUp { next_offset: 0, .. }));
                            ws_adhoc.send_close(1000, "").await;
                            let _ = ws_adhoc.recv().await;

                            assert_eq!(r_app.status, 101, "{tmpl} admin approved: {}", r_app.text());
                            let raw_b = ws_app.expect_text().await;
                            let frame_b: JobOutputStreamFrame = serde_json::from_slice(&raw_b).expect("stream frame");
                            assert!(matches!(frame_b, JobOutputStreamFrame::CaughtUp { next_offset: 0, .. }));
                            ws_app.send_close(1000, "").await;
                            let _ = ws_app.recv().await;
                        }
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                }
            }
        }

        // --- Route: POST /api/v1/tenants/{tenant_id}/jobs/{job_id}/cancel (Action::CancelJob) ---
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/jobs/{job_id}/cancel");
            walked_seen.insert((verb, tmpl));
            let unauth_path = format!("/api/v1/tenants/{}/jobs/{}/cancel", cast.tenant_a, primary_approved_job);
            assert_unauth(&world.call("POST", &unauth_path, None, Some("{}")).await, verb, tmpl);
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut next_job = approved_jobs.into_iter();
            for m in members.iter_mut() {
                for proof in basic_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    if m.role_in_a == Some(Role::Technician) {
                        let adhoc_cancel =
                            format!("/api/v1/tenants/{}/jobs/{}/cancel", cast.tenant_a, primary_adhoc_job);
                        let denied = world.call("POST", &adhoc_cancel, Some(&s), Some("{}")).await;
                        assert_gate_refusal(&denied, GateExpect::PermissionDenied, "tech cancel adhoc");
                        let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                    }
                    let target_id =
                        if matches!(m.role_in_a, Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician)) {
                            next_job.next().expect("a cancellable approved job")
                        } else {
                            primary_adhoc_job.clone()
                        };
                    let path = format!("/api/v1/tenants/{}/jobs/{}/cancel", cast.tenant_a, target_id);
                    let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match m.role_in_a {
                        None => {
                            assert_gate_refusal(&r, GateExpect::NotFound, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::Auditor) => {
                            assert_gate_refusal(&r, GateExpect::PermissionDenied, tmpl);
                            assert!(t.is_empty());
                        }
                        Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician) => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let res: CancelJobResponse = serde_json::from_slice(&r.body).expect("CancelJobResponse");
                            assert!(res.changed);
                            assert_eq!(actions(&t), ["job.cancel"]);
                            let again = world.call("POST", &path, Some(&s), Some("{}")).await;
                            assert_eq!(again.status, 200);
                            let res2: CancelJobResponse =
                                serde_json::from_slice(&again.body).expect("CancelJobResponse");
                            assert!(!res2.changed);
                            let (p2, t2) = audit.delta(world, &cast.tenant_a, admin_account).await;
                            assert!(p2.is_empty() && t2.is_empty());
                        }
                    }
                }
            }
        }
    }

    /// Synthetic handler behind `Action::OpenTerminal`: tests both outcomes of `Grant::When(TenantAllowsTechnicianTerminals)`
    /// combined with `StepUp::Always` over real sockets.
    async fn test_conditional_terminal(Extension(granted): Extension<Granted>, request: AxumRequest) -> Response {
        let allowed = request.uri().query() == Some("allowed=true");
        let facts =
            if allowed { Facts::none().holds(Condition::TenantAllowsTechnicianTerminals) } else { Facts::none() };
        match granted.confirm(facts) {
            Ok(_) => respond::body(StatusCode::OK, &json!({ "ok": true })),
            Err(refusal) => refusal.response(Listener::Operator),
        }
    }

    /// Synthetic handler behind `Action::ManageEnrollmentTokens`: tests both outcomes of
    /// `StepUp::When(CreatesToken)` over real sockets.
    async fn test_conditional_tokens(Extension(granted): Extension<Granted>, request: AxumRequest) -> Response {
        let create = request.uri().query() == Some("create=true");
        let facts = if create {
            Facts::none().holds(Condition::CreatesToken)
        } else {
            Facts::none().rules_out(Condition::CreatesToken)
        };
        match granted.confirm(facts) {
            Ok(_) => respond::body(StatusCode::OK, &json!({ "ok": true })),
            Err(refusal) => refusal.response(Listener::Operator),
        }
    }

    /// Synthetic handler behind `Action::ReadJobOutput`: tests both outcomes of
    /// `Grant::When(JobATechnicianCouldStart)` combined with `StepUp::Never` over real sockets.
    async fn test_conditional_output(Extension(granted): Extension<Granted>, request: AxumRequest) -> Response {
        let tech_job = request.uri().query() == Some("tech_job=true");
        let facts = if tech_job { Facts::none().holds(Condition::JobATechnicianCouldStart) } else { Facts::none() };
        match granted.confirm(facts) {
            Ok(_) => respond::body(StatusCode::OK, &json!({ "ok": true })),
            Err(refusal) => refusal.response(Listener::Operator),
        }
    }

    /// `P3.2b`, `MT-183`, `WU-94`, `WU-123`: every approval, hold and exception action through its row, for each role and each
    /// state of a proof: none of them asks for a fresh one. What touches a locked decision is an administrator's.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn walk_update_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        primary_site: &SiteInfo,
        primary_token_id: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        const T: &str = "/api/v1/tenants/{tenant_id}";
        let access_of = |verb: Verb, path: &str| -> Access {
            routes.iter().find(|r| r.verb == verb && r.path == path).unwrap_or_else(|| panic!("missing {path}")).access
        };
        let template = |verb: Verb, path: &str| -> &'static str {
            routes.iter().find(|r| r.verb == verb && r.path == path).unwrap_or_else(|| panic!("missing {path}")).path
        };
        let device = new_id().expect("a device");
        let released = world.now_ms();
        let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
            .await
            .expect("lookup")
            .expect("scope");
        {
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("the tenant");
            let new = NewDevice {
                id: device.clone(),
                site: primary_site.id.clone(),
                public_key: [0xA6; 32],
                enrollment_token: Some(primary_token_id.clone()),
                enrolled_ms: released,
                hostname: Some("walk-updates".to_owned()),
                os_family: Some(OsFamily::Windows),
                os_version: None,
                arch: None,
                agent_version: None,
            };
            assert!(tx.insert_device(&new).await.expect("a device"));
            let mut told = super::super::patch_reports::report(0x77, 1, released);
            let snapshot = told.snapshot.as_mut().expect("a snapshot");
            snapshot.offered = 1;
            snapshot.updates = vec![super::super::update_decisions::offered(9, 200, 5_031_234, released)];
            let input = ownrmm_db::CommitPatchReportInput {
                row_id: &new_id().expect("a row"),
                outcome_row_ids: &[],
                device_id: &device,
                report: &told,
                received_at_ms: released,
            };
            tx.commit_patch_report(&input).await.expect("stored");
            tx.commit().await.expect("commit");
        }
        let versions = || async {
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let global = tx.load_global_policies(&[]).await.expect("the versions").global_policy_version;
            (tx.load_tenant_policies().await.expect("the tenant").0, global)
        };
        let is_admin = |m: &Member| m.is_super_admin || m.role_in_a == Some(Role::TenantAdmin);
        let basic_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp];
        let everywhere = json!({ "level": "tenant" });
        let decision = |kind: &str, key: String, locked: bool| {
            let limit = (kind == "approve").then_some(released);
            json!({ "key": key, "decision": kind, "through_revision": null, "released_through_ms": limit,
                    "locked": locked })
        };
        let mut number = 1_000_u32;
        for m in members.iter_mut() {
            for proof in basic_proofs {
                let who = format!("{} {proof:?}", m.account.email);
                // --- What is only read.
                for (tenant_wide, path) in [
                    (true, "updates"),
                    (true, "updates/hold"),
                    (true, "devices/{device_id}/updates"),
                    (true, "updates/agents"),
                    (true, "update-decisions"),
                    (true, "update-exceptions"),
                    (true, "patch-targets"),
                    (false, "/api/v1/update-decisions/global"),
                ] {
                    let path = if tenant_wide { format!("{T}/{path}") } else { path.to_owned() };
                    let access = access_of(Verb::Get, &path);
                    walked_seen.insert((Verb::Get, template(Verb::Get, &path)));
                    let filled =
                        path.replace("{tenant_id}", cast.tenant_a.as_str()).replace("{device_id}", device.as_str());
                    assert_eq!(world.call("GET", &filled, None, None).await.status, 401, "{path}");
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let reply = world.call("GET", &filled, Some(&s), None).await;
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => assert_eq!(reply.status, 200, "{path} {who}: {}", reply.text()),
                        other => assert_gate_refusal(&reply, other, &format!("{path} {who}")),
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty(), "{path} {who}");
                }

                // --- Installing by name (`MT-197`) and restarting (`MT-261`). The agent of this device never said that it can,
                // so whoever may ask hears that, and nothing is made. `tests/installs.rs` and `tests/restarts.rs` have the
                // requests that make a job.
                let named = super::super::update_decisions::update_id(9);
                let updates = json!([{ "update_id": named.as_str(), "revision": 200 }]);
                for (last, more, refusal) in [
                    ("updates/install", Some(("updates", updates)), "install_unsupported"),
                    ("restart", None, "restart_unsupported"),
                ] {
                    let path = format!("{T}/devices/{{device_id}}/{last}");
                    walked_seen.insert((Verb::Post, template(Verb::Post, &path)));
                    let filled =
                        path.replace("{tenant_id}", cast.tenant_a.as_str()).replace("{device_id}", device.as_str());
                    let mut body = json!({ "request_id": new_id().expect("an id").as_str() });
                    if let Some((member, value)) = more {
                        body[member] = value;
                    }
                    let body = body.to_string();
                    assert_eq!(world.call("POST", &filled, None, Some(&body)).await.status, 401);
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let reply = world.call("POST", &filled, Some(&s), Some(&body)).await;
                    match gate_expect(access_of(Verb::Post, &path), m, proof) {
                        GateExpect::Allow => {
                            let heard = super::super::update_decisions::code(&reply);
                            assert_eq!(heard, (409, refusal.to_owned()), "{who}");
                            if last == "restart" {
                                // Q-239 / MT-261: `away_sessions = "after_notice"` demands fresh step-up.
                                let after_body = json!({
                                    "request_id": new_id().expect("an id").as_str(),
                                    "away_sessions": "after_notice",
                                })
                                .to_string();
                                let after_reply = world.call("POST", &filled, Some(&s), Some(&after_body)).await;
                                if proof.is_fresh() {
                                    let heard = super::super::update_decisions::code(&after_reply);
                                    assert_eq!(heard, (409, refusal.to_owned()), "after_notice fresh {who}");
                                } else {
                                    assert_eq!(
                                        (after_reply.status, error_code(&after_reply).as_str()),
                                        (403, "step_up_required"),
                                        "after_notice stale {who}"
                                    );
                                }
                            }
                        }
                        other => assert_gate_refusal(&reply, other, &format!("{last} {who}")),
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty(), "{last} {who}");
                }

                // --- Audited RustDesk connect (`MT-273` to `MT-275`). This device has no RustDesk observation yet,
                // so allowed roles hear `409 rustdesk_unavailable` with zero audit entries; `tests/remote_access.rs`
                // proves the full 200 OK launch + `device.rustdesk_launch_request` audit path.
                {
                    let path = format!("{T}/devices/{{device_id}}/rustdesk/connect");
                    walked_seen.insert((Verb::Post, template(Verb::Post, &path)));
                    let filled =
                        path.replace("{tenant_id}", cast.tenant_a.as_str()).replace("{device_id}", device.as_str());
                    assert_eq!(world.call("POST", &filled, None, Some("{}")).await.status, 401);
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let reply = world.call("POST", &filled, Some(&s), Some("{}")).await;
                    match gate_expect(access_of(Verb::Post, &path), m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(
                                (reply.status, error_code(&reply).as_str()),
                                (409, "rustdesk_unavailable"),
                                "rustdesk/connect {who}: {}",
                                reply.text()
                            );
                        }
                        other => assert_gate_refusal(&reply, other, &format!("rustdesk/connect {who}")),
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty(), "rustdesk/connect {who}");
                }

                // --- Deciding in the tenant: an approval, a hold and a decline, open and locked, and each withdrawn again.
                for (kind, locked) in
                    [("approve", false), ("hold", false), ("decline", false), ("approve", true), ("hold", true)]
                {
                    number += 1;
                    let key = if kind == "approve" { "kb:5031234".to_owned() } else { format!("kb:{number}") };
                    let label = format!("{kind} locked={locked} {who}");
                    let expected = |access: Access, m: &Member| match gate_expect(access, m, proof) {
                        GateExpect::Allow if locked && !is_admin(m) => GateExpect::PermissionDenied,
                        other => other,
                    };
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let mut wanted = decision(kind, key, locked);
                    wanted["target"] = everywhere.clone();

                    let preview = format!("{T}/update-decisions/preview");
                    walked_seen.insert((Verb::Post, template(Verb::Post, &preview)));
                    let mut look = wanted.clone();
                    look["kind"] = json!("decide");
                    let filled = preview.replace("{tenant_id}", cast.tenant_a.as_str());
                    assert_eq!(world.call("POST", &filled, None, Some(&look.to_string())).await.status, 401);
                    let reply = world.call("POST", &filled, Some(&s), Some(&look.to_string())).await;
                    match expected(access_of(Verb::Post, &preview), m) {
                        GateExpect::Allow => assert_eq!(reply.status, 200, "{label}: {}", reply.text()),
                        other => assert_gate_refusal(&reply, other, &label),
                    }
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty(), "a preview writes nothing");

                    let decide = format!("{T}/update-decisions");
                    walked_seen.insert((Verb::Post, template(Verb::Post, &decide)));
                    let filled = decide.replace("{tenant_id}", cast.tenant_a.as_str());
                    let (revision, global) = versions().await;
                    wanted["reason"] = json!("A walk");
                    wanted["base_tenant_revision"] = json!(revision);
                    wanted["base_global_version"] = json!(global);
                    assert_eq!(world.call("POST", &filled, None, Some(&wanted.to_string())).await.status, 401);
                    let reply = world.call("POST", &filled, Some(&s), Some(&wanted.to_string())).await;
                    let allowed = match expected(access_of(Verb::Post, &decide), m) {
                        GateExpect::Allow => {
                            assert_eq!(reply.status, 200, "{label}: {}", reply.text());
                            true
                        }
                        other => {
                            assert_gate_refusal(&reply, other, &label);
                            false
                        }
                    };
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    let wrote: &[&str] = if allowed { &["update_decision.set"] } else { &[] };
                    assert!(p.is_empty());
                    assert_eq!(actions(&t), wrote, "{label}");
                    if !allowed {
                        // Somebody who may makes it, so that whoever may not finds one to withdraw.
                        let s = world.session(admin_account).await;
                        let reply = world.call("POST", &filled, Some(&s), Some(&wanted.to_string())).await;
                        assert_eq!(reply.status, 200, "{label}: {}", reply.text());
                        let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                    }
                    let made: Vec<_> = {
                        let mut tx = scope.begin_read(&world.db).await.expect("tx");
                        tx.update_decisions().await.expect("the decisions")
                    };
                    assert_eq!(made.len(), 1, "{label}");
                    let id = made[0].decision.id.clone();

                    let withdraw = format!("{T}/update-decisions/{{decision_id}}/withdraw");
                    walked_seen.insert((Verb::Post, template(Verb::Post, &withdraw)));
                    let filled =
                        withdraw.replace("{tenant_id}", cast.tenant_a.as_str()).replace("{decision_id}", id.as_str());
                    let (revision, global) = versions().await;
                    let end = json!({ "reason": "The walk goes on", "base_tenant_revision": revision,
                                      "base_global_version": global })
                    .to_string();
                    assert_eq!(world.call("POST", &filled, None, Some(&end)).await.status, 401);
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let reply = world.call("POST", &filled, Some(&s), Some(&end)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expected(access_of(Verb::Post, &withdraw), m) {
                        GateExpect::Allow => {
                            assert_eq!(reply.status, 200, "{label}: {}", reply.text());
                            assert_eq!(actions(&t), ["update_decision.withdraw"]);
                        }
                        other => {
                            assert_gate_refusal(&reply, other, &label);
                            assert!(t.is_empty());
                            let cookie = world.session(admin_account).await;
                            assert_eq!(world.call("POST", &filled, Some(&cookie), Some(&end)).await.status, 200);
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                    }
                }

                // --- Patch latency targets (`WU-106`, `MT-290`): `ChangeTenantSettings`, no step-up.
                {
                    let path = format!("{T}/patch-targets");
                    walked_seen.insert((Verb::Put, template(Verb::Put, &path)));
                    let filled = path.replace("{tenant_id}", cast.tenant_a.as_str());
                    let days = 7 + (number % 30);
                    let body = json!({
                        "critical_days": days,
                        "important_days": 30,
                        "moderate_days": null,
                        "low_days": null,
                        "not_rated_days": null
                    })
                    .to_string();
                    assert_eq!(world.call("PUT", &filled, None, Some(&body)).await.status, 401);
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let reply = world.call("PUT", &filled, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    let expected = gate_expect(access_of(Verb::Put, &path), m, proof);
                    match expected {
                        GateExpect::Allow => {
                            assert_eq!(reply.status, 200, "patch-targets {who}: {}", reply.text());
                            assert_eq!(actions(&t), ["tenant.patch_targets_update"]);
                        }
                        other => {
                            assert_gate_refusal(&reply, other, &format!("patch-targets {who}"));
                            assert!(t.is_empty());
                        }
                    }
                }

                // --- An exception uses the row of a decision (`Q-122`).
                {
                    let path = format!("{T}/update-exceptions");
                    walked_seen.insert((Verb::Post, template(Verb::Post, &path)));
                    let filled = path.replace("{tenant_id}", cast.tenant_a.as_str());
                    let body = json!({ "key": "kb:5031234", "target": everywhere, "reason": "A walk" }).to_string();
                    assert_eq!(world.call("POST", &filled, None, Some(&body)).await.status, 401);
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let reply = world.call("POST", &filled, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match gate_expect(access_of(Verb::Post, &path), m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(reply.status, 201, "{who}: {}", reply.text());
                            assert_eq!(actions(&t), ["update_exception.create"]);
                        }
                        other => {
                            assert_gate_refusal(&reply, other, &format!("exception {who}"));
                            assert!(t.is_empty());
                        }
                    }
                }

                // --- For every tenant: a `super_admin` alone.
                {
                    let (preview, decide) =
                        ("/api/v1/update-decisions/global/preview", "/api/v1/update-decisions/global");
                    let withdraw = "/api/v1/update-decisions/global/{decision_id}/withdraw";
                    for path in [preview, decide, withdraw] {
                        walked_seen.insert((Verb::Post, template(Verb::Post, path)));
                    }
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let mut wanted = decision("hold", format!("kb:{number}"), false);
                    let mut look = wanted.clone();
                    look["kind"] = json!("decide");
                    wanted["reason"] = json!("A walk");
                    wanted["base_global_version"] = json!(versions().await.1);
                    let mut nobody = "00000000-0000-4000-8000-000000000000".to_owned();
                    for path in [preview, decide, withdraw] {
                        let end = json!({ "reason": "Over", "base_global_version": versions().await.1 });
                        let body = match path {
                            _ if path == preview => &look,
                            _ if path == decide => &wanted,
                            _ => &end,
                        };
                        let filled = path.replace("{decision_id}", &nobody);
                        assert_eq!(world.call("POST", &filled, None, Some(&body.to_string())).await.status, 401);
                        let reply = world.call("POST", &filled, Some(&s), Some(&body.to_string())).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                        assert!(t.is_empty());
                        match gate_expect(access_of(Verb::Post, path), m, proof) {
                            GateExpect::Allow => {
                                assert_eq!(reply.status, 200, "{path} {who}: {}", reply.text());
                                let wrote = match path {
                                    _ if path == preview => "super_admin.view",
                                    _ if path == decide => "global_update_decision.set",
                                    _ => "global_update_decision.withdraw",
                                };
                                assert_eq!(actions(&p), [wrote]);
                                if path == decide {
                                    let made: serde_json::Value =
                                        serde_json::from_slice(&reply.body).expect("an answer");
                                    nobody = made["decision"]["id"].as_str().expect("an identifier").to_owned();
                                }
                            }
                            other => {
                                assert_gate_refusal(&reply, other, &format!("{path} {who}"));
                                assert!(p.is_empty());
                            }
                        }
                    }
                }
            }
        }
    }

    /// MT-80, MT-98, MT-193, MT-194: every route of the rollouts with a request that changes something, for each member and
    /// each proof. Starting one, going on and setting aside ask for a fresh proof, and pausing and ending do not.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn walk_rollout_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        primary_site: &SiteInfo,
        primary_token_id: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        const ONE: &str = "/api/v1/agent-rollouts/{rollout_id}";
        let route = |verb: Verb, path: &str| {
            routes.iter().find(|r| r.verb == verb && r.path == path).unwrap_or_else(|| panic!("missing {path}"))
        };
        let device = new_id().expect("a device");
        {
            let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a).await.expect("lookup");
            let mut tx = scope.expect("scope").begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("the tenant");
            let new = NewDevice {
                id: device.clone(),
                site: primary_site.id.clone(),
                public_key: [0xA7; 32],
                enrollment_token: Some(primary_token_id.clone()),
                enrolled_ms: world.now_ms(),
                hostname: Some("walk-rollouts".to_owned()),
                os_family: Some(OsFamily::Windows),
                os_version: None,
                arch: None,
                agent_version: None,
            };
            assert!(tx.insert_device(&new).await.expect("a device"));
            tx.commit().await.expect("commit");
            world.database.change_device(&device, "ring = 'canary'").await;
        }
        let start = json!({ "version": "1.5.0", "waiting_hours": 24, "reason": "A walk" }).to_string();
        let aside = json!({
            "pcs": [{ "tenant_id": cast.tenant_a, "device_id": device, "state": "waiting", "state_reason": null }],
            "reason": "A walk",
        });
        let started = |reply: &Reply| -> String {
            assert_eq!(reply.status, 201, "{}", reply.text());
            let made: serde_json::Value = serde_json::from_slice(&reply.body).expect("an answer");
            made["rollout"]["id"].as_str().expect("an identifier").to_owned()
        };
        for m in members.iter_mut() {
            for proof in [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp] {
                let who = format!("{} {proof:?}", m.account.email);
                let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                let admin = world.session(admin_account).await;
                let rollout = started(&world.call("POST", "/api/v1/agent-rollouts", Some(&admin), Some(&start)).await);
                let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                let mut views = 0;
                let steps = [
                    (Verb::Get, "/api/v1/agent-releases".to_owned(), None, false, None),
                    (Verb::Get, "/api/v1/agent-rollouts".to_owned(), None, false, None),
                    (Verb::Get, ONE.to_owned(), None, false, None),
                    (Verb::Get, format!("{ONE}/targets"), None, false, None),
                    (
                        Verb::Get,
                        "/api/v1/tenants/{tenant_id}/devices/{device_id}/agent-update".to_owned(),
                        None,
                        false,
                        None,
                    ),
                    (
                        Verb::Post,
                        "/api/v1/agent-rollouts/preview".to_owned(),
                        Some(json!({ "version": "1.5.0" })),
                        false,
                        None,
                    ),
                    (Verb::Post, format!("{ONE}/pause"), Some(json!({})), false, Some("agent_rollout.pause")),
                    (Verb::Post, format!("{ONE}/resume"), Some(json!({})), true, Some("agent_rollout.resume")),
                    (
                        Verb::Post,
                        format!("{ONE}/set-aside"),
                        Some(aside.clone()),
                        true,
                        Some("agent_rollout.set_aside"),
                    ),
                    (Verb::Post, format!("{ONE}/end"), Some(json!({})), false, Some("agent_rollout.end")),
                ];
                for (verb, path, body, needs_proof, wrote) in steps {
                    let route = route(verb, &path);
                    walked_seen.insert((verb, route.path));
                    let filled = path
                        .replace("{rollout_id}", &rollout)
                        .replace("{tenant_id}", cast.tenant_a.as_str())
                        .replace("{device_id}", device.as_str());
                    let (method, body) = (if verb == Verb::Get { "GET" } else { "POST" }, body.map(|b| b.to_string()));
                    assert_eq!(world.call(method, &filled, None, body.as_deref()).await.status, 401, "{path}");
                    let expected = match gate_expect(route.access, m, proof) {
                        GateExpect::Allow if needs_proof && !proof.is_fresh() => GateExpect::StepUpRequired,
                        other => other,
                    };
                    let reply = world.call(method, &filled, Some(&s), body.as_deref()).await;
                    let (mut p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    // MT-94: a look across tenants is one entry for a session and an hour.
                    let before = p.len();
                    p.retain(|entry| entry.entry.action != "super_admin.view");
                    views += before - p.len();
                    let (mut platform, mut tenant) = (Vec::new(), Vec::new());
                    match expected {
                        GateExpect::Allow => {
                            assert_eq!(reply.status, 200, "{path} {who}: {}", reply.text());
                            platform.extend(wrote);
                            tenant.extend(wrote.filter(|wrote| *wrote == "agent_rollout.set_aside"));
                        }
                        other => assert_gate_refusal(&reply, other, &format!("{path} {who}")),
                    }
                    // A pause that was refused leaves nothing to go on with, and saying so writes nothing.
                    assert_eq!((actions(&p), actions(&t)), (platform, tenant), "{path} {who}");
                }
                let looks = if m.is_super_admin { 1..=2 } else { 0..=0 };
                assert!(looks.contains(&views), "{who}: {views}");
                // The next one can start only when this one is over.
                let end = format!("{}/end", ONE.replace("{rollout_id}", &rollout));
                assert_eq!(world.call("POST", &end, Some(&admin), Some("{}")).await.status, 200);
                let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

                let path = "/api/v1/agent-rollouts";
                let route = route(Verb::Post, path);
                walked_seen.insert((Verb::Post, route.path));
                assert_eq!(world.call("POST", path, None, Some(&start)).await.status, 401);
                let reply = world.call("POST", path, Some(&s), Some(&start)).await;
                let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                assert!(t.is_empty());
                match gate_expect(route.access, m, proof) {
                    GateExpect::Allow if proof.is_fresh() => {
                        assert_eq!(actions(&p), ["agent_rollout.start"], "{who}");
                        let end = format!("{path}/{}/end", started(&reply));
                        assert_eq!(world.call("POST", &end, Some(&admin), Some("{}")).await.status, 200);
                        let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                    }
                    other => {
                        let other = if matches!(other, GateExpect::Allow) { GateExpect::StepUpRequired } else { other };
                        assert_gate_refusal(&reply, other, &format!("start {who}"));
                        assert!(p.is_empty(), "{who}");
                    }
                }
            }
        }
    }

    /// MT-80, MT-98, MT-116 to MT-120: valid-resource walk of all 20 policy authoring, preview, assignment,
    /// tag, device placement, and global policy routes across all roles, proofs, and conditional weakening outcomes.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn walk_policy_and_tag_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        primary_site: &SiteInfo,
        primary_token_id: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        let t_id = cast.tenant_a.as_str();
        let access_of = |verb: Verb, path: &str| -> Access {
            routes
                .iter()
                .find(|r| r.verb == verb && r.path == path)
                .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                .access
        };
        let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
            assert_eq!(
                (reply.status, error_code(reply).as_str()),
                (401, "unauthenticated"),
                "unauthenticated {verb:?} {template}: {}",
                reply.text()
            );
        };
        let expect_conditional = |access: Access, member: &Member, proof: Proof, needs_step_up: bool| -> GateExpect {
            match gate_expect(access, member, proof) {
                GateExpect::Allow if needs_step_up && !proof.is_fresh() => GateExpect::StepUpRequired,
                other => other,
            }
        };
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let basic_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp];

        // Seed one active Windows device and one extra site in tenant A (no audit entries).
        let walk_site_2 = new_id().expect("walk site 2");
        let walk_device = new_id().expect("walk policy device");
        {
            let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
                .await
                .expect("lookup")
                .expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            tx.create_site(&walk_site_2, "Walk Policy Site 2", world.now_ms(), 500).await.expect("site 2");
            tx.commit().await.expect("commit site 2");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            assert!(
                tx.insert_device(&NewDevice {
                    id: walk_device.clone(),
                    site: primary_site.id.clone(),
                    public_key: [0xA5; 32],
                    enrollment_token: Some(primary_token_id.clone()),
                    enrolled_ms: world.now_ms(),
                    hostname: Some("walk-policy-win".to_owned()),
                    os_family: Some(OsFamily::Windows),
                    os_version: None,
                    arch: None,
                    agent_version: None,
                })
                .await
                .expect("insert policy walk device")
            );
            tx.commit().await.expect("commit policy walk device");
        }

        // --- Route 1: POST /api/v1/tenants/{tenant_id}/tags ---
        let mut created_tags: Vec<TagInfo> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/tags");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/tags");
            assert_unauth(
                &world.call("POST", &path, None, Some(r#"{"name":"Unauth Tag","priority":500}"#)).await,
                verb,
                tmpl,
            );
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());

            let mut prio = 500_i32;
            for m in members.iter_mut() {
                for proof in basic_proofs {
                    prio += 10;
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({ "name": format!("Walk Tag {prio}"), "priority": prio }).to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: TagInfo = serde_json::from_slice(&r.body).expect("TagInfo");
                            assert_eq!(actions(&t), ["tag.create"]);
                            created_tags.push(info);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
        assert!(created_tags.len() >= 4);
        let tag_a = created_tags[0].clone();
        let tag_b = created_tags[1].clone();
        let tag_del_non_weak = created_tags[2].clone();
        let tag_del_weak = created_tags[3].clone();

        // --- Route 2 & 3: GET /tags and GET /tags/{tag_id} ---
        for (verb, tmpl, path) in [
            (Verb::Get, "/api/v1/tenants/{tenant_id}/tags", format!("/api/v1/tenants/{t_id}/tags")),
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/tags/{tag_id}",
                format!("/api/v1/tenants/{t_id}/tags/{}", tag_a.id),
            ),
        ] {
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            if tmpl.ends_with("/tags") {
                                let page: Page<TagInfo> = serde_json::from_slice(&r.body).expect("Page<TagInfo>");
                                assert!(page.items.iter().any(|x| x.id == tag_a.id));
                            } else {
                                let info: TagInfo = serde_json::from_slice(&r.body).expect("TagInfo");
                                assert_eq!(info.id, tag_a.id);
                            }
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route 4: POST /api/v1/tenants/{tenant_id}/policies ---
        let mut created_policies: Vec<PolicyInfo> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/policies");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/policies");
            assert_unauth(
                &world
                    .call("POST", &path, None, Some(r#"{"family":"defender","name":"Unauth Pol","document":{}}"#))
                    .await,
                verb,
                tmpl,
            );
            let mut idx = 0_u32;
            for m in members.iter_mut() {
                for proof in basic_proofs {
                    idx += 1;
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "family": "defender",
                        "name": format!("Walk Policy {idx}"),
                        "document": { "network_protection": { "value": "block", "locked": true } }
                    })
                    .to_string();
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: PolicyInfo = serde_json::from_slice(&r.body).expect("PolicyInfo");
                            assert_eq!(actions(&t), ["policy.create"]);
                            created_policies.push(info);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
        assert!(created_policies.len() >= 4);
        let strict_pol = created_policies[0].clone();
        let edit_pol = created_policies[1].clone();
        let del_non_weak_pol = created_policies[2].clone();
        let del_weak_pol = created_policies[3].clone();

        // Create one explicitly weak unassigned policy (requires no step-up until assigned).
        let admin_fresh =
            session_in_proof(world, &mut members[0], Proof::FreshTotp, audit, &cast.tenant_a, admin_account).await.0;
        let weak_pol_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{t_id}/policies"),
                Some(&admin_fresh),
                Some(
                    &json!({
                        "family": "defender",
                        "name": "Walk Weak Policy",
                        "document": { "network_protection": { "value": "off", "locked": false } }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(weak_pol_r.status, 201, "{}", weak_pol_r.text());
        let weak_pol: PolicyInfo = serde_json::from_slice(&weak_pol_r.body).expect("weak PolicyInfo");
        let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

        // --- Route 5 & 6: GET /policies and GET /policies/{policy_id} ---
        for (verb, tmpl, path) in [
            (Verb::Get, "/api/v1/tenants/{tenant_id}/policies", format!("/api/v1/tenants/{t_id}/policies")),
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/policies/{policy_id}",
                format!("/api/v1/tenants/{t_id}/policies/{}", strict_pol.id),
            ),
        ] {
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            if tmpl.ends_with("/policies") {
                                let page: Page<PolicySummary> =
                                    serde_json::from_slice(&r.body).expect("Page<PolicySummary>");
                                assert!(page.items.iter().any(|x| x.id == strict_pol.id));
                            } else {
                                let info: PolicyInfo = serde_json::from_slice(&r.body).expect("PolicyInfo");
                                assert_eq!(info.id, strict_pol.id);
                            }
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route 7: PUT /api/v1/tenants/{tenant_id}/policy-assignments (both non-weakening & weakening) ---
        let strict_assign_id: Id;
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/policy-assignments");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/policy-assignments");
            let sample = json!({
                "policy_id": strict_pol.id.as_str(),
                "target": { "level": "site", "site_id": primary_site.id.as_str() },
                "base_policy_version": strict_pol.version,
                "base_tenant_revision": null,
                "base_global_version": null,
            })
            .to_string();
            assert_unauth(&world.call("PUT", &path, None, Some(&sample)).await, verb, tmpl);

            // 7a. Non-weakening assignment (strict policy on primary_site) succeeds even with Stale/Never.
            let mut last_assign: Option<Id> = None;
            let mut toggle = false;
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let pol = if toggle { &edit_pol } else { &strict_pol };
                    let body = json!({
                        "policy_id": pol.id.as_str(),
                        "target": { "level": "site", "site_id": primary_site.id.as_str() },
                        "base_policy_version": pol.version,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: PolicyAssignmentResponse =
                                serde_json::from_slice(&r.body).expect("PolicyAssignmentResponse");
                            assert!(!resp.weakened);
                            assert_eq!(actions(&t), ["policy_assignment.set"]);
                            last_assign = Some(resp.assignment.id);
                            toggle = !toggle;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
            strict_assign_id = last_assign.expect("strict assignment id");

            // 7b. Weakening assignment (weak_pol onto tag_a) requires fresh TOTP or passkey step-up.
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "policy_id": weak_pol.id.as_str(),
                        "target": { "level": "tag", "tag_id": tag_a.id.as_str() },
                        "base_policy_version": weak_pol.version,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: PolicyAssignmentResponse =
                                serde_json::from_slice(&r.body).expect("PolicyAssignmentResponse");
                            assert!(resp.weakened);
                            assert_eq!(actions(&t), ["policy_assignment.set"]);
                            // Reset tag_a to unassigned so the next member/proof also sees weakening!
                            let del_r = world
                                .call(
                                    "DELETE",
                                    &format!("/api/v1/tenants/{t_id}/policy-assignments/{}", resp.assignment.id),
                                    Some(&s),
                                    None,
                                )
                                .await;
                            assert_eq!(del_r.status, 204, "reset weak assign: {}", del_r.text());
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // Leave weak_pol assigned on tag_a (with fresh proof) and strict_pol on tag_b (non-weakening) for
        // placement and tag-reorder walks below.
        {
            let (s, _) =
                session_in_proof(world, &mut members[0], Proof::FreshTotp, audit, &cast.tenant_a, admin_account).await;
            let r1 = world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                    Some(&s),
                    Some(
                        &json!({
                            "policy_id": weak_pol.id.as_str(),
                            "target": { "level": "tag", "tag_id": tag_a.id.as_str() },
                            "base_policy_version": weak_pol.version,
                            "base_tenant_revision": null,
                            "base_global_version": null,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(r1.status, 200, "{}", r1.text());
            let r2 = world
                .call(
                    "PUT",
                    &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                    Some(&s),
                    Some(
                        &json!({
                            "policy_id": strict_pol.id.as_str(),
                            "target": { "level": "tag", "tag_id": tag_b.id.as_str() },
                            "base_policy_version": strict_pol.version,
                            "base_tenant_revision": null,
                            "base_global_version": null,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(r2.status, 200, "{}", r2.text());
            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
        }

        // --- Route 8: GET /api/v1/tenants/{tenant_id}/policy-assignments ---
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/policy-assignments");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/policy-assignments");
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let page: Page<PolicyAssignmentInfo> =
                                serde_json::from_slice(&r.body).expect("Page<PolicyAssignmentInfo>");
                            assert!(!page.items.is_empty());
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route 9: POST /api/v1/tenants/{tenant_id}/policies/preview ---
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/policies/preview");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/policies/preview");
            let body = json!({
                "kind": "place_device",
                "device_id": walk_device.as_str(),
                "site_id": walk_site_2.as_str(),
                "ring": "canary",
                "tag_ids": [tag_a.id.as_str()],
            })
            .to_string();
            assert_unauth(&world.call("POST", &path, None, Some(&body)).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let preview: PolicyPreviewResponse =
                                serde_json::from_slice(&r.body).expect("PolicyPreviewResponse");
                            assert!(preview.weakens_defender);
                            assert!(preview.requires_step_up);
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route 10 & 11: GET .../devices/{device_id}/policy and .../placement ---
        for (verb, tmpl, path) in [
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy",
                format!("/api/v1/tenants/{t_id}/devices/{walk_device}/policy"),
            ),
            (
                Verb::Get,
                "/api/v1/tenants/{tenant_id}/devices/{device_id}/placement",
                format!("/api/v1/tenants/{t_id}/devices/{walk_device}/placement"),
            ),
        ] {
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            if tmpl.ends_with("/policy") {
                                let eff: DeviceEffectivePolicy =
                                    serde_json::from_slice(&r.body).expect("DeviceEffectivePolicy");
                                assert_eq!(eff.device_id, walk_device);
                                assert!(eff.effective_document.is_some());
                            } else {
                                let pl: DevicePlacementInfo =
                                    serde_json::from_slice(&r.body).expect("DevicePlacementInfo");
                                assert_eq!(pl.device_id, walk_device);
                            }
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route 12: PUT /api/v1/tenants/{tenant_id}/devices/{device_id}/placement ---
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/devices/{device_id}/placement");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/devices/{walk_device}/placement");
            let sample = json!({
                "site_id": primary_site.id.as_str(),
                "ring": "canary",
                "tag_ids": [],
                "base_tenant_revision": null,
                "base_global_version": null,
            })
            .to_string();
            assert_unauth(&world.call("PUT", &path, None, Some(&sample)).await, verb, tmpl);

            // 12a. Non-weakening move (toggle ring while staying on primary_site) succeeds with Never/Stale.
            let mut ring_toggle = false;
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let ring = if ring_toggle { "standard" } else { "canary" };
                    let body = json!({
                        "site_id": primary_site.id.as_str(),
                        "ring": ring,
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: DevicePlacementResponse =
                                serde_json::from_slice(&r.body).expect("DevicePlacementResponse");
                            assert!(!resp.weakened);
                            assert_eq!(actions(&t), ["device.placement"]);
                            ring_toggle = !ring_toggle;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // 12b. Weakening move (move to walk_site_2 without strict_pol + attach tag_a with weak_pol).
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "site_id": walk_site_2.as_str(),
                        "ring": "standard",
                        "tag_ids": [tag_a.id.as_str()],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: DevicePlacementResponse =
                                serde_json::from_slice(&r.body).expect("DevicePlacementResponse");
                            assert!(resp.weakened);
                            assert_eq!(actions(&t), ["device.placement"]);
                            // Restore device to primary_site with no tags (strengthening, needs no step-up).
                            let restore = world
                                .call(
                                    "PUT",
                                    &path,
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "site_id": primary_site.id.as_str(),
                                            "ring": "standard",
                                            "tag_ids": [],
                                            "base_tenant_revision": null,
                                            "base_global_version": null,
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(restore.status, 200, "restore placement: {}", restore.text());
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // --- Route 13: PUT /api/v1/tenants/{tenant_id}/policies/{policy_id} ---
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/policies/{policy_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{t_id}/policies/{}", edit_pol.id);
            // First assign edit_pol to walk_site_2 so document weakening is real.
            let (s_init, _) =
                session_in_proof(world, &mut members[0], Proof::FreshTotp, audit, &cast.tenant_a, admin_account).await;
            assert_eq!(
                world
                    .call(
                        "PUT",
                        &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                        Some(&s_init),
                        Some(
                            &json!({
                                "policy_id": edit_pol.id.as_str(),
                                "target": { "level": "site", "site_id": walk_site_2.as_str() },
                                "base_policy_version": edit_pol.version,
                                "base_tenant_revision": null,
                                "base_global_version": null,
                            })
                            .to_string(),
                        ),
                    )
                    .await
                    .status,
                200
            );
            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

            let sample = json!({
                "base_version": edit_pol.version,
                "base_tenant_revision": null,
                "base_global_version": null,
                "name": "Unauth Rename",
                "document": { "network_protection": { "value": "block", "locked": true } }
            })
            .to_string();
            assert_unauth(&world.call("PUT", &path, None, Some(&sample)).await, verb, tmpl);

            // 13a. Non-weakening cosmetic rename succeeds with Never/Stale.
            let mut cur_ver = edit_pol.version;
            let mut rename_idx = 0_u32;
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale] {
                    rename_idx += 1;
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "base_version": cur_ver,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                        "name": format!("Walk Edit Rename {rename_idx}"),
                        "document": { "network_protection": { "value": "block", "locked": true } }
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: PolicyUpdateResponse =
                                serde_json::from_slice(&r.body).expect("PolicyUpdateResponse");
                            assert!(!resp.weakened);
                            assert_eq!(resp.policy.version, cur_ver);
                            assert_eq!(actions(&t), ["policy.update"]);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // 13b. Weakening edit (network_protection -> disabled) requires fresh step-up.
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "base_version": cur_ver,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                        "name": "Walk Edit Weakened",
                        "document": { "network_protection": { "value": "off", "locked": false } }
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: PolicyUpdateResponse =
                                serde_json::from_slice(&r.body).expect("PolicyUpdateResponse");
                            assert!(resp.weakened);
                            cur_ver = resp.policy.version;
                            assert_eq!(actions(&t), ["policy.update"]);
                            // Re-tighten so next member/proof also weakens.
                            let tighten = world
                                .call(
                                    "PUT",
                                    &path,
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "base_version": cur_ver,
                                            "base_tenant_revision": null,
                                            "base_global_version": null,
                                            "name": "Walk Edit Tightened",
                                            "document": { "network_protection": { "value": "block", "locked": true } }
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(tighten.status, 200, "re-tighten: {}", tighten.text());
                            let tr: PolicyUpdateResponse =
                                serde_json::from_slice(&tighten.body).expect("tighten PolicyUpdateResponse");
                            cur_ver = tr.policy.version;
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // --- Route 14: PUT /api/v1/tenants/{tenant_id}/tags/{tag_id} ---
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/tags/{tag_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            // Place walk_device on walk_site_2 (wait — remove edit_pol from walk_site_2 or move walk_device to
            // a clean site? Better: place walk_device on primary_site with BOTH tag_a [weak, prio 510] and
            // tag_b [strict, prio 520]; since tag_b has higher priority (520 > 510), tag_b wins! Moving tag_a's
            // priority above tag_b's (e.g. 525) makes tag_a win -> weakens!)
            // Wait: primary_site has strict_pol with locked: true, which would lock network_protection!
            // Let's assign an UNLOCKED strict policy on tag_b (prio 520) and weak_pol on tag_a (prio 510), and
            // put walk_device on walk_site_2 after unassigning edit_pol? Even simpler: create a third clean site
            // OR remove site assignment? We can unassign primary_site first? No, we need strict_assign_id for
            // DELETE assignment walk! So seed a clean 3rd site `tag_reorder_site` in DB.
            let tag_reorder_site = new_id().expect("tag reorder site");
            {
                let scope = TenantScope::for_operator(&world.db, &admin_account.id, &cast.tenant_a)
                    .await
                    .expect("lookup")
                    .expect("scope");
                let mut tx = scope.begin(&world.db).await.expect("tx");
                tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
                tx.create_site(&tag_reorder_site, "Walk Tag Reorder Site", world.now_ms(), 500)
                    .await
                    .expect("tag reorder site");
                tx.commit().await.expect("commit tag reorder site");
            }
            let (s_fresh, _) =
                session_in_proof(world, &mut members[0], Proof::FreshTotp, audit, &cast.tenant_a, admin_account).await;
            // Create unlocked strict policy for tag_b so higher-priority tag_a can override it!
            let unlocked_strict_r = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{t_id}/policies"),
                    Some(&s_fresh),
                    Some(
                        &json!({
                            "family": "defender",
                            "name": "Walk Unlocked Strict",
                            "document": { "network_protection": { "value": "block", "locked": false } }
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(unlocked_strict_r.status, 201);
            let unlocked_strict: PolicyInfo = serde_json::from_slice(&unlocked_strict_r.body).expect("PolicyInfo");
            assert_eq!(
                world
                    .call(
                        "PUT",
                        &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                        Some(&s_fresh),
                        Some(
                            &json!({
                                "policy_id": unlocked_strict.id.as_str(),
                                "target": { "level": "tag", "tag_id": tag_b.id.as_str() },
                                "base_policy_version": unlocked_strict.version,
                                "base_tenant_revision": null,
                                "base_global_version": null,
                            })
                            .to_string(),
                        ),
                    )
                    .await
                    .status,
                200
            );
            assert_eq!(
                world
                    .call(
                        "PUT",
                        &format!("/api/v1/tenants/{t_id}/devices/{walk_device}/placement"),
                        Some(&s_fresh),
                        Some(
                            &json!({
                                "site_id": tag_reorder_site.as_str(),
                                "ring": "standard",
                                "tag_ids": [tag_a.id.as_str(), tag_b.id.as_str()],
                                "base_tenant_revision": null,
                                "base_global_version": null,
                            })
                            .to_string(),
                        ),
                    )
                    .await
                    .status,
                200
            );
            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

            let path = format!("/api/v1/tenants/{t_id}/tags/{}", tag_a.id);
            assert_unauth(
                &world
                    .call(
                        "PUT",
                        &path,
                        None,
                        Some(
                            &json!({
                                "name": "Unauth Tag Rename",
                                "priority": tag_a.priority,
                                "base_tenant_revision": null,
                                "base_global_version": null,
                            })
                            .to_string(),
                        ),
                    )
                    .await,
                verb,
                tmpl,
            );

            // 14a. Non-weakening rename (same priority) succeeds with Never/Stale.
            let mut r_idx = 0_u32;
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale] {
                    r_idx += 1;
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "name": format!("Tag A Renamed {r_idx}"),
                        "priority": tag_a.priority,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: TagUpdateResponse = serde_json::from_slice(&r.body).expect("TagUpdateResponse");
                            assert!(!resp.weakened);
                            assert_eq!(actions(&t), ["tag.update"]);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // 14b. Weakening priority reorder (move tag_a above tag_b: priority tag_b.priority + 5).
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "name": "Tag A Above B",
                        "priority": tag_b.priority + 5,
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string();
                    let r = world.call("PUT", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: TagUpdateResponse = serde_json::from_slice(&r.body).expect("TagUpdateResponse");
                            assert!(resp.weakened);
                            assert_eq!(actions(&t), ["tag.update"]);
                            // Restore tag_a priority below tag_b.
                            let restore = world
                                .call(
                                    "PUT",
                                    &path,
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "name": "Tag A Restored",
                                            "priority": tag_a.priority,
                                            "base_tenant_revision": null,
                                            "base_global_version": null,
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(restore.status, 200, "restore tag_a: {}", restore.text());
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // --- Route 15: DELETE /api/v1/tenants/{tenant_id}/policy-assignments/{assignment_id} ---
        {
            let (verb, tmpl) = (Verb::Delete, "/api/v1/tenants/{tenant_id}/policy-assignments/{assignment_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(
                &world
                    .call(
                        "DELETE",
                        &format!("/api/v1/tenants/{t_id}/policy-assignments/{strict_assign_id}"),
                        None,
                        None,
                    )
                    .await,
                verb,
                tmpl,
            );

            // 15a. Non-weakening delete (unassigning weak_pol from ring strengthens/does not weaken).
            for m_idx in 0..members.len() {
                for proof in [Proof::Never, Proof::Stale] {
                    let (s_fresh, _) = session_in_proof(
                        world,
                        &mut members[0],
                        Proof::FreshTotp,
                        audit,
                        &cast.tenant_a,
                        admin_account,
                    )
                    .await;
                    let a_r = world
                        .call(
                            "PUT",
                            &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                            Some(&s_fresh),
                            Some(
                                &json!({
                                    "policy_id": weak_pol.id.as_str(),
                                    "target": { "level": "ring", "ring": "canary" },
                                    "base_policy_version": weak_pol.version,
                                    "base_tenant_revision": null,
                                    "base_global_version": null,
                                })
                                .to_string(),
                            ),
                        )
                        .await;
                    assert_eq!(a_r.status, 200, "{}", a_r.text());
                    let a_info: PolicyAssignmentResponse =
                        serde_json::from_slice(&a_r.body).expect("PolicyAssignmentResponse");
                    let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

                    let m = &mut members[m_idx];
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let path = format!("/api/v1/tenants/{t_id}/policy-assignments/{}", a_info.assignment.id);
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["policy_assignment.delete"]);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // 15b. Weakening delete (removing strict_pol from primary_site weakens target baseline).
            let mut active_strict_assign = strict_assign_id;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let path = format!("/api/v1/tenants/{t_id}/policy-assignments/{active_strict_assign}");
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["policy_assignment.delete"]);
                            // Re-assign strict_pol onto primary_site for next iteration.
                            let re = world
                                .call(
                                    "PUT",
                                    &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "policy_id": strict_pol.id.as_str(),
                                            "target": { "level": "site", "site_id": primary_site.id.as_str() },
                                            "base_policy_version": strict_pol.version,
                                            "base_tenant_revision": null,
                                            "base_global_version": null,
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(re.status, 200);
                            let re_resp: PolicyAssignmentResponse =
                                serde_json::from_slice(&re.body).expect("re-assign");
                            active_strict_assign = re_resp.assignment.id;
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // --- Route 16: DELETE /api/v1/tenants/{tenant_id}/policies/{policy_id} ---
        {
            let (verb, tmpl) = (Verb::Delete, "/api/v1/tenants/{tenant_id}/policies/{policy_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(
                &world
                    .call(
                        "DELETE",
                        &format!("/api/v1/tenants/{t_id}/policies/{}?base_version=1", del_non_weak_pol.id),
                        None,
                        None,
                    )
                    .await,
                verb,
                tmpl,
            );

            // 16a. Non-weakening delete (unassigned policy) succeeds with Never/Stale.
            let mut unassigned_target = del_non_weak_pol.clone();
            let mut u_idx = 0_u32;
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let path = format!(
                        "/api/v1/tenants/{t_id}/policies/{}?base_version={}",
                        unassigned_target.id, unassigned_target.version
                    );
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["policy.delete"]);
                            u_idx += 1;
                            let next_r = world
                                .call(
                                    "POST",
                                    &format!("/api/v1/tenants/{t_id}/policies"),
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "family": "defender",
                                            "name": format!("Walk Unassigned Del {u_idx}"),
                                            "document": {}
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(next_r.status, 201);
                            unassigned_target = serde_json::from_slice(&next_r.body).expect("next PolicyInfo");
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // 16b. Weakening delete (assigned strengthening policy) requires fresh step-up.
            let mut weak_del_pol = del_weak_pol.clone();
            let assign_pol_for_del = |pol: &PolicyInfo, cookie: String| {
                let pol_id = pol.id.clone();
                let pol_ver = pol.version;
                let t_id = t_id.to_owned();
                async move {
                    let r = world
                        .call(
                            "PUT",
                            &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                            Some(&cookie),
                            Some(
                                &json!({
                                    "policy_id": pol_id.as_str(),
                                    "target": { "level": "ring", "ring": "critical" },
                                    "base_policy_version": pol_ver,
                                    "base_tenant_revision": null,
                                    "base_global_version": null,
                                })
                                .to_string(),
                            ),
                        )
                        .await;
                    assert_eq!(r.status, 200, "assign for del: {}", r.text());
                }
            };
            let (s_init, _) =
                session_in_proof(world, &mut members[0], Proof::FreshTotp, audit, &cast.tenant_a, admin_account).await;
            assign_pol_for_del(&weak_del_pol, s_init).await;
            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

            let mut w_idx = 0_u32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let path = format!(
                        "/api/v1/tenants/{t_id}/policies/{}?base_version={}",
                        weak_del_pol.id, weak_del_pol.version
                    );
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["policy.delete"]);
                            w_idx += 1;
                            let next_r = world
                                .call(
                                    "POST",
                                    &format!("/api/v1/tenants/{t_id}/policies"),
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "family": "defender",
                                            "name": format!("Walk Assigned Del {w_idx}"),
                                            "document": { "network_protection": { "value": "block", "locked": true } }
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(next_r.status, 201);
                            weak_del_pol = serde_json::from_slice(&next_r.body).expect("next weak del PolicyInfo");
                            assign_pol_for_del(&weak_del_pol, s).await;
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // --- Route 17: DELETE /api/v1/tenants/{tenant_id}/tags/{tag_id} ---
        {
            let (verb, tmpl) = (Verb::Delete, "/api/v1/tenants/{tenant_id}/tags/{tag_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(
                &world
                    .call("DELETE", &format!("/api/v1/tenants/{t_id}/tags/{}", tag_del_non_weak.id), None, None)
                    .await,
                verb,
                tmpl,
            );

            // 17a. Non-weakening delete (unassigned tag) succeeds with Never/Stale.
            let mut unassigned_tag = tag_del_non_weak.clone();
            let mut t_prio = 2000_i32;
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let path = format!("/api/v1/tenants/{t_id}/tags/{}", unassigned_tag.id);
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["tag.delete"]);
                            t_prio += 1;
                            let next_r = world
                                .call(
                                    "POST",
                                    &format!("/api/v1/tenants/{t_id}/tags"),
                                    Some(&s),
                                    Some(
                                        &json!({ "name": format!("Walk Del Tag {t_prio}"), "priority": t_prio })
                                            .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(next_r.status, 201);
                            unassigned_tag = serde_json::from_slice(&next_r.body).expect("next TagInfo");
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // 17b. Weakening delete (tag assigned strict_pol) requires fresh step-up.
            let mut assigned_tag = tag_del_weak.clone();
            let (s_init, _) =
                session_in_proof(world, &mut members[0], Proof::FreshTotp, audit, &cast.tenant_a, admin_account).await;
            assert_eq!(
                world
                    .call(
                        "PUT",
                        &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                        Some(&s_init),
                        Some(
                            &json!({
                                "policy_id": strict_pol.id.as_str(),
                                "target": { "level": "tag", "tag_id": assigned_tag.id.as_str() },
                                "base_policy_version": strict_pol.version,
                                "base_tenant_revision": null,
                                "base_global_version": null,
                            })
                            .to_string(),
                        ),
                    )
                    .await
                    .status,
                200
            );
            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;

            let mut wt_prio = 3000_i32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let path = format!("/api/v1/tenants/{t_id}/tags/{}", assigned_tag.id);
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["tag.delete"]);
                            wt_prio += 1;
                            let next_r = world
                                .call(
                                    "POST",
                                    &format!("/api/v1/tenants/{t_id}/tags"),
                                    Some(&s),
                                    Some(
                                        &json!({ "name": format!("Walk Weak Del Tag {wt_prio}"), "priority": wt_prio })
                                            .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(next_r.status, 201);
                            assigned_tag = serde_json::from_slice(&next_r.body).expect("next assigned TagInfo");
                            assert_eq!(
                                world
                                    .call(
                                        "PUT",
                                        &format!("/api/v1/tenants/{t_id}/policy-assignments"),
                                        Some(&s),
                                        Some(
                                            &json!({
                                                "policy_id": strict_pol.id.as_str(),
                                                "target": { "level": "tag", "tag_id": assigned_tag.id.as_str() },
                                                "base_policy_version": strict_pol.version,
                                                "base_tenant_revision": null,
                                                "base_global_version": null,
                                            })
                                            .to_string(),
                                        ),
                                    )
                                    .await
                                    .status,
                                200
                            );
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // --- Route 18 & 19: GET /api/v1/policies/global/{family} and POST .../preview ---
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/policies/global/{family}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = "/api/v1/policies/global/defender";
            assert_unauth(&world.call("GET", path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("GET", path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: GlobalPolicyInfo = serde_json::from_slice(&r.body).expect("GlobalPolicyInfo");
                            assert_eq!(info.family, "defender");
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/policies/global/{family}/preview");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = "/api/v1/policies/global/defender/preview";
            let body = r#"{"document":{"network_protection":{"value":"block","locked":true}}}"#;
            assert_unauth(&world.call("POST", path, None, Some(body)).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in [Proof::Never, Proof::Stale, Proof::FreshTotp] {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let r = world.call("POST", path, Some(&s), Some(body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: GlobalPolicyPreviewResponse =
                                serde_json::from_slice(&r.body).expect("GlobalPolicyPreviewResponse");
                            assert!(!resp.weakens_defender);
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // --- Route 20: PUT /api/v1/policies/global/{family} (both non-weakening & weakening) ---
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/policies/global/{family}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = "/api/v1/policies/global/defender";
            let sample = r#"{"base_version":0,"document":{"network_protection":{"value":"block","locked":true}}}"#;
            assert_unauth(&world.call("PUT", path, None, Some(sample)).await, verb, tmpl);

            // 20a. Non-weakening global tighten succeeds for super_admin even with Never/Stale.
            let mut global_ver = 0_u64;
            for (idx, proof) in [Proof::Never, Proof::Stale].into_iter().enumerate() {
                let doc = if idx == 0 {
                    json!({ "network_protection": { "value": "block", "locked": true } })
                } else {
                    json!({
                        "network_protection": { "value": "block", "locked": true },
                        "pua_protection": { "value": "block", "locked": true },
                    })
                };
                for m in members.iter_mut() {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({ "base_version": global_ver, "document": doc }).to_string();
                    let r = world.call("PUT", path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(t.is_empty());
                    match expect_conditional(access, m, proof, false) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "non-weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: GlobalPolicyUpdateResponse =
                                serde_json::from_slice(&r.body).expect("GlobalPolicyUpdateResponse");
                            assert!(!resp.weakened);
                            global_ver = resp.policy.version;
                            assert_eq!(actions(&p), ["global_policy.update"]);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("non-weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(p.is_empty());
                        }
                    }
                }
            }

            // 20b. Weakening global loosen requires super_admin + fresh TOTP/passkey step-up.
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let body = json!({
                        "base_version": global_ver,
                        "document": { "network_protection": { "value": "off", "locked": false } }
                    })
                    .to_string();
                    let r = world.call("PUT", path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(t.is_empty());
                    match expect_conditional(access, m, proof, true) {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "weak {tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: GlobalPolicyUpdateResponse =
                                serde_json::from_slice(&r.body).expect("GlobalPolicyUpdateResponse");
                            assert!(resp.weakened);
                            global_ver = resp.policy.version;
                            assert_eq!(actions(&p), ["global_policy.update"]);
                            // Re-tighten so the next proof also weakens.
                            let tighten = world
                                .call(
                                    "PUT",
                                    path,
                                    Some(&s),
                                    Some(
                                        &json!({
                                            "base_version": global_ver,
                                            "document": {
                                                "network_protection": { "value": "block", "locked": true },
                                                "pua_protection": { "value": "block", "locked": true },
                                            }
                                        })
                                        .to_string(),
                                    ),
                                )
                                .await;
                            assert_eq!(tighten.status, 200, "re-tighten global: {}", tighten.text());
                            let tr: GlobalPolicyUpdateResponse =
                                serde_json::from_slice(&tighten.body).expect("GlobalPolicyUpdateResponse");
                            global_ver = tr.policy.version;
                            let _ = audit.delta(world, &cast.tenant_a, admin_account).await;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("weak {tmpl} {} {proof:?}", m.account.email));
                            assert!(p.is_empty());
                        }
                    }
                }
            }
        }
    }

    /// MT-80, MT-98: proves both outcomes of conditional permission rows (`Grant::When` and `StepUp::When`)
    /// through the real HTTP route gate and `Granted::confirm(facts)` over real sockets for unauthenticated,
    /// wrong-role, foreign-tenant, never-proved, stale, wrong-session, and fresh-proof callers.
    #[test]
    fn mt_80_mt_98_conditional_rows_prove_both_outcomes_over_real_sockets() {
        ownrmm_db::testing::run(async {
            let extra = vec![
                route(
                    Verb::Post,
                    "/api/v1/tenants/{tenant_id}/_test/terminal",
                    Access::Action(Action::OpenTerminal),
                    test_conditional_terminal,
                ),
                route(
                    Verb::Post,
                    "/api/v1/tenants/{tenant_id}/_test/tokens",
                    Access::Action(Action::ManageEnrollmentTokens),
                    test_conditional_tokens,
                ),
                route(
                    Verb::Get,
                    "/api/v1/tenants/{tenant_id}/_test/output",
                    Access::Action(Action::ReadJobOutput),
                    test_conditional_output,
                ),
            ];
            let Some(owned) = World::start_on_both(walk_bounds(), Vec::new(), extra).await else { return };
            let world = &owned;
            let cast = Cast::assemble(world).await;
            let t_id = cast.tenant_a.as_str();

            // Register a passkey on each cast member so conditional step-up routes test BOTH TOTP and passkey proofs.
            let mut auths = Vec::with_capacity(5);
            for (idx, (account, _)) in cast.members().into_iter().enumerate() {
                let s = world.session(account).await;
                let mut auth = Authenticator::new(&format!("p12b-cond-{idx}"));
                let _ = add_passkey(world, &s, &mut auth, &format!("Cond Key {idx}")).await;
                auths.push(auth);
            }

            let mut audit = AuditCursor::start(world, &cast.tenant_a, &cast.admin).await;

            // Unauthenticated -> 401 on all three, both outcomes, 0 audit entries.
            for (method, path) in [
                ("POST", format!("/api/v1/tenants/{t_id}/_test/terminal?allowed=false")),
                ("POST", format!("/api/v1/tenants/{t_id}/_test/terminal?allowed=true")),
                ("POST", format!("/api/v1/tenants/{t_id}/_test/tokens?create=true")),
                ("POST", format!("/api/v1/tenants/{t_id}/_test/tokens?create=false")),
                ("GET", format!("/api/v1/tenants/{t_id}/_test/output?tech_job=false")),
                ("GET", format!("/api/v1/tenants/{t_id}/_test/output?tech_job=true")),
            ] {
                let r = world.call(method, &path, None, None).await;
                assert_eq!((r.status, error_code(&r).as_str()), (401, "unauthenticated"), "{method} {path}");
            }
            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            assert!(p.is_empty() && t.is_empty());

            async fn assert_conditional_matrix(
                world: &World,
                t_id: &str,
                account: &Account,
                role_in_a: Option<Role>,
                proof_name: &str,
                cookie: &str,
                is_fresh: bool,
            ) {
                let email = &account.email;
                // 1. OpenTerminal (`Grant::When(TenantAllowsTechnicianTerminals)`, `StepUp::Always`):
                for allowed in [false, true] {
                    let path = format!("/api/v1/tenants/{t_id}/_test/terminal?allowed={allowed}");
                    let r = world.call("POST", &path, Some(cookie), None).await;
                    // OpenTerminal has StepUp::Always, which the gate enforces before running the handler
                    // for any role not statically denied (`Grant::Yes` or `Grant::When`). Once fresh
                    // step-up passes the gate, `granted.confirm(facts)` enforces `allowed` for technicians.
                    let want = match role_in_a {
                        None => (404, "not_found"),
                        Some(Role::Auditor) => (403, "permission_denied"),
                        Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician) if !is_fresh => {
                            (403, "step_up_required")
                        }
                        Some(Role::Technician) if !allowed => (403, "permission_denied"),
                        Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician) => (200, ""),
                    };
                    let got_code = if r.status >= 400 { error_code(&r) } else { String::new() };
                    assert_eq!(
                        (r.status, got_code.as_str()),
                        want,
                        "terminal allowed={allowed} {email} ({proof_name})"
                    );
                }

                // 2. ManageEnrollmentTokens (`ADMINS`, `StepUp::When(CreatesToken)`):
                for create in [true, false] {
                    let path = format!("/api/v1/tenants/{t_id}/_test/tokens?create={create}");
                    let r = world.call("POST", &path, Some(cookie), None).await;
                    let want = match role_in_a {
                        None => (404, "not_found"),
                        Some(Role::Technician | Role::Auditor) => (403, "permission_denied"),
                        Some(Role::SuperAdmin | Role::TenantAdmin) if create && !is_fresh => (403, "step_up_required"),
                        Some(Role::SuperAdmin | Role::TenantAdmin) => (200, ""),
                    };
                    let got_code = if r.status >= 400 { error_code(&r) } else { String::new() };
                    assert_eq!((r.status, got_code.as_str()), want, "tokens create={create} {email} ({proof_name})");
                }

                // 3. ReadJobOutput (`Grant::When(JobATechnicianCouldStart)`, `StepUp::Never`, MT-88):
                for tech_job in [false, true] {
                    let path = format!("/api/v1/tenants/{t_id}/_test/output?tech_job={tech_job}");
                    let r = world.call("GET", &path, Some(cookie), None).await;
                    let want = match role_in_a {
                        None => (404, "not_found"),
                        Some(Role::Auditor) => (403, "permission_denied"),
                        Some(Role::Technician) if !tech_job => (403, "permission_denied"),
                        Some(Role::SuperAdmin | Role::TenantAdmin | Role::Technician) => (200, ""),
                    };
                    let got_code = if r.status >= 400 { error_code(&r) } else { String::new() };
                    assert_eq!(
                        (r.status, got_code.as_str()),
                        want,
                        "output tech_job={tech_job} {email} ({proof_name})"
                    );
                }
            }

            for ((account, role_in_a), auth) in cast.members().into_iter().zip(auths.iter_mut()) {
                // Phase 1: `never` and `stale` BEFORE any fresh session of this operator exists.
                let stale = world.session(account).await;
                world.wall().advance_ms(PROOF_WINDOW_MS);
                let never = session_without_step_up(world, &account.id).await;
                assert_conditional_matrix(world, t_id, account, role_in_a, "never", &never, false).await;
                assert_conditional_matrix(world, t_id, account, role_in_a, "stale", &stale, false).await;

                // Phase 2: create a fresh TOTP session, then test `wrong_session` (unproved session while
                // `fresh_totp` of the exact same operator is live), then `fresh_totp`, then `fresh_passkey`.
                let fresh_totp = world.session(account).await;
                assert_conditional_matrix(world, t_id, account, role_in_a, "wrong_session", &never, false).await;
                assert_conditional_matrix(world, t_id, account, role_in_a, "fresh_totp", &fresh_totp, true).await;

                let fresh_passkey_s = session_without_step_up(world, &account.id).await;
                let pk_step = prove_step_up_with_passkey(world, &fresh_passkey_s, auth).await;
                assert_eq!(pk_step.status, 200, "{}", pk_step.text());
                assert_conditional_matrix(world, t_id, account, role_in_a, "fresh_passkey", &fresh_passkey_s, true)
                    .await;
            }

            let (p, t) = audit.delta(world, &cast.tenant_a, &cast.admin).await;
            // Only the cast sign-ins and passkey step-ups wrote platform entries; zero tenant entries were written.
            assert!(t.is_empty());
            assert!(p.iter().all(|e| matches!(e.entry.action.as_str(), "operator.sign_in" | "operator.step_up")));
            owned.stop().await;
        });
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "MT-98 valid-resource walk over all 7 alert-route & delivery routes"
    )]
    async fn walk_alert_route_and_delivery_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        primary_site: &SiteInfo,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let access_of = |verb: Verb, path: &str| -> Access {
            routes
                .iter()
                .find(|r| r.verb == verb && r.path == path)
                .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                .access
        };
        let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
            assert_eq!(
                (reply.status, error_code(reply).as_str()),
                (401, "unauthenticated"),
                "unauthenticated {verb:?} {template}: {}",
                reply.text()
            );
        };

        // Seed one alert and one statically blocked SMTP route (`mail.internal` with sealed password,
        // rejected before DNS/socket dials as `destination_blocked`) so GET .../deliveries, GET .../alert-routes,
        // GET/PATCH/POST .../test walk against real resources without contacting any external endpoint.
        let seeded_alert = new_id().expect("alert id");
        let seeded_route = new_id().expect("route id");
        {
            let scope = TenantScope::for_operator(&world.db, &cast.admin.id, &cast.tenant_a)
                .await
                .expect("lookup")
                .expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            let now_ms = world.now_ms();
            let ev_id = ownrmm_proto::alert::alert_event_id(&cast.tenant_a, &seeded_alert, 1);
            tx.apply_alert_transition(
                &ownrmm_db::AlertTransitionWrite::Open {
                    alert_id: seeded_alert.clone(),
                    device_id: None,
                    site_id: Some(primary_site.id.clone()),
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:route-walk:{seeded_alert}"),
                    severity: ownrmm_proto::alert::AlertSeverity::High,
                    title: "Route Walk Alert".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: None,
                },
                &[ownrmm_db::AlertEventWrite {
                    id: ev_id,
                    alert_id: seeded_alert.clone(),
                    seq: 1,
                    event_kind: ownrmm_proto::alert::AlertEventKind::Opened,
                    state_after: ownrmm_proto::alert::AlertState::Open,
                    severity: ownrmm_proto::alert::AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: ownrmm_proto::alert::AlertActorKind::System,
                    actor_id: None,
                    detail_json: "{}".to_owned(),
                    occurred_ms: now_ms,
                    notify_eligible: false,
                    notify_after_ms: None,
                }],
                now_ms,
            )
            .await
            .expect("seed alert");
            let keys = ownrmm_db::credentials::SealingKeys::parse(SEALING_KEYS).expect("keys");
            let seeded_secret = r#"{"password":"walk-smtp-placeholder"}"#;
            let sealed = keys
                .seal(
                    ownrmm_db::credentials::SealedPlace::AlertRouteSecret,
                    &seeded_route,
                    [0x11u8; 24],
                    seeded_secret.as_bytes(),
                )
                .expect("seal");
            tx.create_alert_route(&ownrmm_db::NewAlertRoute {
                id: seeded_route.clone(),
                name: "Walk Seeded Route".to_owned(),
                channel: ownrmm_proto::alert::AlertChannel::Smtp,
                min_severity: ownrmm_proto::alert::AlertSeverity::Warning,
                enabled: false,
                config_json: r#"{"from_address":"alerts@example.com","host":"mail.internal","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"],"username":"mailer"}"#.to_owned(),
                secret_sealed: Some(sealed),
                updated_ms: now_ms,
            })
            .await
            .expect("seed route");
            tx.commit().await.expect("commit");
        }
        audit.sync(world, &cast.tenant_a, admin_account).await;

        // 1. GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries (Action::SeeDevices)
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/alerts/{}/deliveries", cast.tenant_a, seeded_alert);
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let list: ownrmm_proto::api::AlertDeliveryListResponse =
                                serde_json::from_slice(&r.body).expect("AlertDeliveryListResponse");
                            assert!(!list.truncated);
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // 2. GET /api/v1/tenants/{tenant_id}/alert-routes (Action::ManageTenantObjects, no step-up)
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/alert-routes");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/alert-routes", cast.tenant_a);
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let page: Page<ownrmm_proto::api::AlertRouteInfo> =
                                serde_json::from_slice(&r.body).expect("Page<AlertRouteInfo>");
                            assert!(page.items.iter().any(|item| item.id == seeded_route));
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // 3. POST /api/v1/tenants/{tenant_id}/alert-routes (Action::ManageTenantObjects, no step-up)
        let mut created_routes: Vec<Id> = Vec::new();
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/alert-routes");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/alert-routes", cast.tenant_a);
            assert_unauth(&world.call("POST", &path, None, Some("{}")).await, verb, tmpl);
            let mut seq = 0u32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    seq += 1;
                    let body = format!(
                        r#"{{"name":"Walk Created Route {seq}","min_severity":"warning","enabled":false,"config":{{"channel":"webhook","url":"https://hooks.example.com/walk/{seq}"}}}}"#
                    );
                    let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 201, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: ownrmm_proto::api::AlertRouteInfo =
                                serde_json::from_slice(&r.body).expect("AlertRouteInfo");
                            assert_eq!(actions(&t), ["alert_route.create"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                            assert_eq!(t[0].entry.target, Some(("alert_route".to_owned(), Some(info.id.clone()))));
                            created_routes.push(info.id);
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // 4. GET /api/v1/tenants/{tenant_id}/alert-routes/{route_id} (Action::ManageTenantObjects, no step-up)
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/alert-routes/{}", cast.tenant_a, seeded_route);
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let info: ownrmm_proto::api::AlertRouteInfo =
                                serde_json::from_slice(&r.body).expect("AlertRouteInfo");
                            assert_eq!(info.id, seeded_route);
                            assert!(info.has_secret);
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
        }

        // 5. PATCH /api/v1/tenants/{tenant_id}/alert-routes/{route_id} (Action::ManageTenantObjects, no step-up)
        {
            let (verb, tmpl) = (Verb::Patch, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/alert-routes/{}", cast.tenant_a, seeded_route);
            assert_unauth(&world.call("PATCH", &path, None, Some(r#"{"enabled":false}"#)).await, verb, tmpl);
            let mut patch_seq = 0u32;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    patch_seq += 1;
                    let body = format!(r#"{{"name":"Walk Seeded Route v{patch_seq}"}}"#);
                    let r = world.call("PATCH", &path, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["alert_route.update"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // 6. POST /api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test (Action::ManageTenantObjects, no step-up)
        {
            let (verb, tmpl) = (Verb::Post, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let path = format!("/api/v1/tenants/{}/alert-routes/{}/test", cast.tenant_a, seeded_route);
            assert_unauth(&world.call("POST", &path, None, Some("{}")).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: ownrmm_proto::api::TestAlertRouteResponse =
                                serde_json::from_slice(&r.body).expect("TestAlertRouteResponse");
                            assert!(!resp.delivered);
                            assert_eq!(resp.error_code.as_deref(), Some("destination_blocked"));
                            assert_eq!(actions(&t), ["alert_route.test"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }

        // 7. DELETE /api/v1/tenants/{tenant_id}/alert-routes/{route_id} (Action::ManageTenantObjects, no step-up)
        {
            let (verb, tmpl) = (Verb::Delete, "/api/v1/tenants/{tenant_id}/alert-routes/{route_id}");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let fallback_path = format!("/api/v1/tenants/{}/alert-routes/{}", cast.tenant_a, seeded_route);
            assert_unauth(&world.call("DELETE", &fallback_path, None, None).await, verb, tmpl);
            let mut next_route = created_routes.into_iter();
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let target = if expect == GateExpect::Allow {
                        next_route.next().expect("a created route to delete")
                    } else {
                        seeded_route.clone()
                    };
                    let path = format!("/api/v1/tenants/{}/alert-routes/{}", cast.tenant_a, target);
                    let r = world.call("DELETE", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 204, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["alert_route.delete"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
    }

    /// Storing a trust change and taking it off again (`MT-174`), for every member and proof. Both ask for a fresh proof.
    async fn walk_trust_changes(
        world: &World,
        tenant: &Id,
        admin_account: &Account,
        members: &mut [Member],
        device: &Id,
        audit: &mut AuditCursor,
        (store, take_off): (Access, Access),
    ) {
        use super::super::{signed_mode::holds, signing::key, trust_changes::file};
        let scope = TenantScope::for_operator(&world.db, &admin_account.id, tenant).await.expect("lookup");
        let mut tx = scope.expect("scope").begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let row = crate::entropy::new_id().expect("an id");
        tx.commit_trust_report(&row, device, &holds(tenant, 1, None, 0), world.now_ms()).await.expect("stored");
        tx.commit().await.expect("commit");
        let changes = format!("/api/v1/tenants/{tenant}/trust-changes");
        let own = format!("{changes}/{device}/cancel");
        for path in [&changes, &own] {
            assert_eq!(world.call("POST", path, None, Some("{}")).await.status, 401, "{path}");
        }
        let mut serial = 1;
        for m in members.iter_mut() {
            for proof in [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey] {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let fresh = matches!(proof, Proof::FreshTotp | Proof::FreshPasskey);
                let now_ms = world.now_ms();
                let change = ownrmm_proto::intent::TrustChange {
                    tenant_id: tenant.clone(),
                    target: ownrmm_proto::intent::Target {
                        device_id: device.clone(),
                        device_key: ownrmm_proto::encoding::FixedBytes(
                            key(ownrmm_proto::sign::KeyFamily::Device, 77).public_key().to_bytes(),
                        ),
                        hostname: "RECEPTION-77".to_owned(),
                    },
                    serial,
                    signed_ms: now_ms,
                    expires_ms: now_ms + 60_000_000,
                    new_root: None,
                };
                let body = json!({ "file": file(&[change], 1) }).to_string();
                for (path, body, access, status, action) in [
                    (&changes, body.as_str(), store, 200, "device.trust_change_store"),
                    (&own, "{}", take_off, 204, "device.trust_change_cancel"),
                ] {
                    let who = format!("{action} {} {proof:?}", m.account.email);
                    let expect = match gate_expect(access, m, proof) {
                        GateExpect::Allow if !fresh => GateExpect::StepUpRequired,
                        other => other,
                    };
                    let r = world.call("POST", path, Some(&s), Some(body)).await;
                    let (p, t) = audit.delta(world, tenant, admin_account).await;
                    assert!(p.is_empty(), "{who}");
                    if expect == GateExpect::Allow {
                        assert_eq!(r.status, status, "{who}: {}", r.text());
                        assert_eq!(actions(&t), [action], "{who}");
                        assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        serial += 1;
                    } else {
                        assert_gate_refusal(&r, expect, &who);
                        assert!(t.is_empty(), "{who}");
                    }
                }
            }
        }
        assert!(serial > 1, "somebody stored one");
    }

    /// Storing what was taken back (`MT-177`), for every member and proof. It can only stop something, and asks for none.
    async fn walk_withdrawals(
        world: &World,
        tenant: &Id,
        admin_account: &Account,
        members: &mut [Member],
        device: &Id,
        audit: &mut AuditCursor,
        store: Access,
    ) {
        use super::super::signature_withdrawals::file;
        use ownrmm_proto::intent::{TakenBack, Withdrawal, Withdrawn};
        let path = format!("/api/v1/tenants/{tenant}/signature-withdrawals");
        assert_eq!(world.call("POST", &path, None, Some("{}")).await.status, 401);
        let mut stored = 0;
        for m in members.iter_mut() {
            for proof in [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey] {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let now_ms = world.now_ms();
                let once = Withdrawn {
                    statement_id: crate::entropy::new_id().expect("an id"),
                    signed_ms: now_ms,
                    expires_ms: now_ms + 60_000_000,
                };
                let withdrawal = Withdrawal {
                    tenant_id: tenant.clone(),
                    device_id: Some(device.clone()),
                    every_pc: None,
                    signed_ms: now_ms,
                    withdrawn: TakenBack::Once(once),
                };
                let body = json!({ "file": file(&[withdrawal], 2) }).to_string();
                let who = format!("signature.withdraw {} {proof:?}", m.account.email);
                let r = world.call("POST", &path, Some(&s), Some(&body)).await;
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty(), "{who}");
                match gate_expect(store, m, proof) {
                    GateExpect::Allow if m.role_in_a == Some(Role::Technician) && !m.is_super_admin => {
                        // MT-284 item 3: withdrawing any non-job (pc, remove_agent, or unknown) statement
                        // requires tenant_admin or super_admin.
                        assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"), "{who}");
                        assert!(t.is_empty(), "{who}");
                    }
                    GateExpect::Allow => {
                        assert_eq!(r.status, 200, "{who}: {}", r.text());
                        assert_eq!(actions(&t), ["signature.withdraw"], "{who}");
                        assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        stored += 1;
                    }
                    expect => {
                        assert_gate_refusal(&r, expect, &who);
                        assert!(t.is_empty(), "{who}");
                    }
                }
            }
        }
        assert!(stored > 0, "somebody stored one");
    }

    /// The six routes of `MT-163` and `MT-164`, each with resources that exist, for every member and proof.
    /// Turns technicians' terminals on or off without the API.
    async fn set_technicians(world: &World, tenant: &Id, admin: &Account, allowed: bool) {
        let scope =
            TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("the lookup").expect("a scope");
        let mut tx = scope.begin(&world.db).await.expect("begin");
        tx.lock_tenant(ownrmm_db::Hold::Exclusive).await.expect("the tenant");
        tx.set_technician_terminals(allowed, world.now_ms()).await.expect("set");
        tx.commit().await.expect("committed");
    }

    /// The three routes of the terminals (MT-159, MT-162), with technicians let in and not.
    async fn walk_terminal_routes(
        world: &World,
        tenant: &Id,
        admin_account: &Account,
        members: &mut [Member],
        (site, token): (&Id, &Id),
        audit: &mut AuditCursor,
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let device = super::super::signing::signing_device(world, admin_account, tenant, site, token, 78).await;
        let policy = format!("/api/v1/tenants/{tenant}/terminal-policy");
        let terminal = format!("/api/v1/tenants/{tenant}/devices/{device}/terminal");
        let mut access_of = |verb: Verb, path: &'static str| -> Access {
            walked_seen.insert((verb, path));
            let routes = operator_routes();
            let found = routes.iter().find(|r| r.verb == verb && r.path == path);
            found.unwrap_or_else(|| panic!("missing route {verb:?} {path}")).access
        };
        let open = access_of(Verb::Get, "/api/v1/tenants/{tenant_id}/devices/{device_id}/terminal");
        let see = access_of(Verb::Get, "/api/v1/tenants/{tenant_id}/terminal-policy");
        let change = access_of(Verb::Put, "/api/v1/tenants/{tenant_id}/terminal-policy");
        for (method, path) in [("GET", &policy), ("PUT", &policy), ("GET", &terminal)] {
            let reply = world.call(method, path, None, (method == "PUT").then_some("{}")).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (401, "unauthenticated"), "{method} {path}");
        }
        audit.sync(world, tenant, admin_account).await;
        for allowed in [true, false] {
            set_technicians(world, tenant, admin_account, !allowed).await;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                    let who = format!("terminals {} {proof:?} {allowed}", m.account.email);
                    let body = json!({ "technician_terminals": allowed }).to_string();
                    // Turning it on asks for a proof, and turning it off does not.
                    let expect = match gate_expect(change, m, proof) {
                        GateExpect::Allow if allowed && !proof.is_fresh() => GateExpect::StepUpRequired,
                        other => other,
                    };
                    let r = world.call("PUT", &policy, Some(&s), Some(&body)).await;
                    let (p, t) = audit.delta(world, tenant, admin_account).await;
                    assert!(p.is_empty(), "{who}");
                    if expect == GateExpect::Allow {
                        assert_eq!(r.status, 200, "{who}: {}", r.text());
                        assert_eq!(actions(&t), ["tenant.terminal_policy_update"], "{who}");
                    } else {
                        assert_gate_refusal(&r, expect, &who);
                        assert!(t.is_empty(), "{who}");
                    }
                    let is_admin =
                        matches!(m.effective_role(Section::Tenant), Some(Role::SuperAdmin | Role::TenantAdmin));
                    assert_eq!(gate_expect(change, m, Proof::FreshTotp) == GateExpect::Allow, is_admin, "{who}");

                    let r = world.call("GET", &policy, Some(&s), None).await;
                    match gate_expect(see, m, proof) {
                        GateExpect::Allow => assert_eq!(r.status, 200, "{who}: {}", r.text()),
                        other => assert_gate_refusal(&r, other, &who),
                    }

                    // Whoever may gets past the gate, and is told there that this is no upgrade.
                    for technicians in [false, true] {
                        set_technicians(world, tenant, admin_account, technicians).await;
                        let is_technician = m.effective_role(Section::Tenant) == Some(Role::Technician);
                        let expect = match gate_expect(open, m, proof) {
                            // The gate asks for the proof before the handler looks at the condition (MT-159, item 1).
                            GateExpect::PermissionDenied if is_technician && !proof.is_fresh() => {
                                GateExpect::StepUpRequired
                            }
                            GateExpect::PermissionDenied if is_technician && technicians => GateExpect::Allow,
                            other => other,
                        };
                        let r = world.call("GET", &terminal, Some(&s), None).await;
                        match expect {
                            GateExpect::Allow => {
                                // No upgrade: the page asks whether it may (MT-159, item 1).
                                assert_eq!((r.status, r.body.len()), (204, 0), "{who}");
                            }
                            other => assert_gate_refusal(&r, other, &who),
                        }
                    }
                    let (p, t) = audit.delta(world, tenant, admin_account).await;
                    assert!(p.is_empty() && t.is_empty(), "{who}");
                    // The next one makes a change of it again.
                    set_technicians(world, tenant, admin_account, !allowed).await;
                }
            }
        }
        set_technicians(world, tenant, admin_account, false).await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn walk_signing_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        site: &SiteInfo,
        token: &Id,
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        use super::super::signing::{list_file, signing_device, signing_script};
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let tenant = &cast.tenant_a;
        let keys = format!("/api/v1/tenants/{tenant}/signing");
        let mode = format!("/api/v1/tenants/{tenant}/signed-mode");
        let requests = format!("/api/v1/tenants/{tenant}/signing-requests");
        let nobodys = format!("{requests}/00000000-0000-4000-8000-000000000000");
        let (one, run, cancel) = (
            "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}",
            "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}/run",
            "/api/v1/tenants/{tenant_id}/signing-requests/{request_id}/cancel",
        );
        let mut access_of = |verb: Verb, path: &'static str| -> Access {
            walked_seen.insert((verb, path));
            let found = routes.iter().find(|r| r.verb == verb && r.path == path);
            found.unwrap_or_else(|| panic!("missing route {verb:?} {path}")).access
        };
        let device = signing_device(world, admin_account, tenant, &site.id, token, 77).await;
        let admin_s = world.session(admin_account).await;
        let version = signing_script(world, &admin_s, tenant, "Walk Signed", json!([])).await;
        world.database.approve_script_version(&version, &admin_account.id).await;
        for (method, path) in [
            ("GET", keys.clone()),
            ("PUT", keys.clone()),
            ("PUT", mode.clone()),
            ("POST", requests.clone()),
            ("POST", format!("{requests}/ad-hoc")),
            ("GET", nobodys.clone()),
            ("POST", format!("{nobodys}/run")),
            ("POST", format!("{nobodys}/cancel")),
        ] {
            let body = (method != "GET").then_some("{}");
            let reply = world.call(method, &path, None, body).await;
            assert_eq!((reply.status, error_code(&reply).as_str()), (401, "unauthenticated"), "{method} {path}");
        }
        audit.sync(world, tenant, admin_account).await;

        // PUT and GET .../signing. Storing always asks for a fresh proof: the condition holds whatever the body says.
        let put = access_of(Verb::Put, "/api/v1/tenants/{tenant_id}/signing");
        let get = access_of(Verb::Get, "/api/v1/tenants/{tenant_id}/signing");
        let mut serial = 1;
        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("signing {} {proof:?}", m.account.email);
                let fresh = matches!(proof, Proof::FreshTotp | Proof::FreshPasskey);
                let expect = match gate_expect(put, m, proof) {
                    GateExpect::Allow if !fresh => GateExpect::StepUpRequired,
                    other => other,
                };
                let file = list_file(tenant, 1, serial, world.now_ms(), &[(2, "Walk")]);
                let body = json!({ "file": file, "replace_root": false }).to_string();
                let r = world.call("PUT", &keys, Some(&s), Some(&body)).await;
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty(), "{who}");
                match expect {
                    GateExpect::Allow => {
                        assert_eq!(r.status, 200, "{who}: {}", r.text());
                        assert_eq!(actions(&t), ["tenant.signing_update"], "{who}");
                        assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                        serial += 1;
                    }
                    other => {
                        assert_gate_refusal(&r, other, &who);
                        assert!(t.is_empty(), "{who}");
                    }
                }
                let r = world.call("GET", &keys, Some(&s), None).await;
                match gate_expect(get, m, proof) {
                    GateExpect::Allow => assert_eq!(r.status, 200, "{who}: {}", r.text()),
                    other => assert_gate_refusal(&r, other, &who),
                }
            }
        }
        assert!(serial > 1, "somebody stored a list");

        // PUT .../signed-mode (MT-166). It asks for a fresh proof in both directions.
        let put = access_of(Verb::Put, "/api/v1/tenants/{tenant_id}/signed-mode");
        let mut required = false;
        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("signed-mode {} {proof:?}", m.account.email);
                let fresh = matches!(proof, Proof::FreshTotp | Proof::FreshPasskey);
                let expect = match gate_expect(put, m, proof) {
                    GateExpect::Allow if !fresh => GateExpect::StepUpRequired,
                    other => other,
                };
                let body = json!({ "required": !required }).to_string();
                let r = world.call("PUT", &mode, Some(&s), Some(&body)).await;
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty(), "{who}");
                if expect == GateExpect::Allow {
                    assert_eq!(r.status, 200, "{who}: {}", r.text());
                    assert_eq!(actions(&t), ["tenant.signed_mode_update"], "{who}");
                    required = !required;
                } else {
                    assert_gate_refusal(&r, expect, &who);
                    assert!(t.is_empty(), "{who}");
                }
            }
        }
        assert!(!required, "the tenant is as it was for the rest of the walk");

        let store = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/trust-changes");
        let take_off = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/trust-changes/{device_id}/cancel");
        walk_trust_changes(world, tenant, admin_account, members, &device, audit, (store, take_off)).await;

        let withdraw = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/signature-withdrawals");
        walk_withdrawals(world, tenant, admin_account, members, &device, audit, withdraw).await;

        // A code for the signing tool (MT-210): the same row, and no entry.
        let access = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/signature-withdrawals/code");
        assert_eq!(access, withdraw);
        let path = format!("/api/v1/tenants/{tenant}/signature-withdrawals/code");
        assert_eq!(world.call("POST", &path, None, Some("{}")).await.status, 401);
        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("{path} {} {proof:?}", m.account.email);
                let r = world.call("POST", &path, Some(&s), Some("{}")).await;
                match gate_expect(access, m, proof) {
                    GateExpect::Allow => assert_eq!(r.status, 201, "{who}: {}", r.text()),
                    other => assert_gate_refusal(&r, other, &who),
                }
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty() && t.is_empty(), "{who}");
            }
        }

        // What the PCs say (MT-165, MT-174), and what was taken back (MT-177): six reads, and never an entry.
        let taken_back = format!("/api/v1/tenants/{tenant}/signature-withdrawals");
        let one_mode = format!("/api/v1/tenants/{tenant}/devices/{device}/signed-mode");
        let changes = format!("/api/v1/tenants/{tenant}/trust-changes");
        for (path, route) in [
            (changes.clone(), "/api/v1/tenants/{tenant_id}/trust-changes"),
            (format!("{changes}/pcs"), "/api/v1/tenants/{tenant_id}/trust-changes/pcs"),
            (taken_back.clone(), "/api/v1/tenants/{tenant_id}/signature-withdrawals"),
            (format!("{taken_back}/statements"), "/api/v1/tenants/{tenant_id}/signature-withdrawals/statements"),
            (format!("/api/v1/tenants/{tenant}/signed-mode"), "/api/v1/tenants/{tenant_id}/signed-mode"),
            (one_mode, "/api/v1/tenants/{tenant_id}/devices/{device_id}/signed-mode"),
        ] {
            let access = access_of(Verb::Get, route);
            assert_eq!(world.call("GET", &path, None, None).await.status, 401, "{path}");
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                    let who = format!("{path} {} {proof:?}", m.account.email);
                    let r = world.call("GET", &path, Some(&s), None).await;
                    match gate_expect(access, m, proof) {
                        GateExpect::Allow => assert_eq!(r.status, 200, "{who}: {}", r.text()),
                        other => assert_gate_refusal(&r, other, &who),
                    }
                    let (p, t) = audit.delta(world, tenant, admin_account).await;
                    assert!(p.is_empty() && t.is_empty(), "{who}");
                }
            }
        }

        // A one-off script (MT-168): the row of the unsigned route, and no entry before it runs.
        let access = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/signing-requests/ad-hoc");
        let unsigned = routes.iter().find(|r| r.path == "/api/v1/tenants/{tenant_id}/jobs/ad-hoc").expect("a route");
        assert_eq!(access, unsigned.access);
        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("signing-requests/ad-hoc {} {proof:?}", m.account.email);
                let body = json!({
                    "device_ids": [device.as_str()], "interpreter": "powershell", "body": "whoami", "args": [],
                    "env": {}, "secret_env": [], "stdin": null, "timeout_s": 60, "output_cap_bytes": 100,
                    "expires_in_s": null,
                })
                .to_string();
                let r = world.call("POST", &format!("{requests}/ad-hoc"), Some(&s), Some(&body)).await;
                match gate_expect(access, m, proof) {
                    GateExpect::Allow => assert_eq!(r.status, 201, "{who}: {}", r.text()),
                    other => assert_gate_refusal(&r, other, &who),
                }
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty() && t.is_empty(), "{who}");
            }
        }

        // Preparing, looking, running and cancelling. None of them writes an entry, as nothing here is signed.
        let prepare = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/signing-requests");
        let rest = [access_of(Verb::Get, one), access_of(Verb::Post, run), access_of(Verb::Post, cancel)];
        assert!(rest.iter().all(|access| *access == prepare), "one row of the table for the four");
        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("signing-requests {} {proof:?}", m.account.email);
                let body = json!({
                    "request_id": new_id().expect("id").as_str(), "library": "tenant",
                    "script_version_id": version.as_str(), "device_ids": [device.as_str()], "parameters": {},
                    "timeout_s": null, "output_cap_bytes": null, "expires_in_s": null,
                })
                .to_string();
                let r = world.call("POST", &requests, Some(&s), Some(&body)).await;
                match gate_expect(prepare, m, proof) {
                    GateExpect::Allow => {
                        assert_eq!(r.status, 201, "{who}: {}", r.text());
                        let made: ownrmm_proto::api::CreatedSigningRequest =
                            serde_json::from_slice(&r.body).expect("a signing request");
                        let own = format!("{requests}/{}", made.id);
                        assert_eq!(world.call("GET", &own, Some(&s), None).await.status, 200, "{who}");
                        let r = world.call("POST", &format!("{own}/run"), Some(&s), Some("{}")).await;
                        assert_eq!((r.status, error_code(&r).as_str()), (409, "signing_not_signed"), "{who}");
                        let r = world.call("POST", &format!("{own}/cancel"), Some(&s), Some("{}")).await;
                        assert_eq!(r.status, 204, "{who}");
                        assert_eq!(world.call("GET", &own, Some(&s), None).await.status, 404, "{who}");
                    }
                    other => {
                        for (method, path) in [
                            ("GET", nobodys.clone()),
                            ("POST", format!("{nobodys}/run")),
                            ("POST", format!("{nobodys}/cancel")),
                        ] {
                            let r = world.call(method, &path, Some(&s), (method != "GET").then_some("{}")).await;
                            assert_gate_refusal(&r, other, &who);
                        }
                        assert_gate_refusal(&r, other, &who);
                    }
                }
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty() && t.is_empty(), "{who}");
            }
        }

        // A rule is signed by whoever may change it (MT-169). Nothing is signed here, so none of it writes an entry.
        let change = access_of(Verb::Put, "/api/v1/tenants/{tenant_id}/rules/{rule_id}");
        for path in ["signing-requests", "sign"] {
            let template = match path {
                "sign" => "/api/v1/tenants/{tenant_id}/rules/{rule_id}/sign",
                _ => "/api/v1/tenants/{tenant_id}/rules/{rule_id}/signing-requests",
            };
            assert_eq!(access_of(Verb::Post, template), change, "{path}");
        }
        let body = json!({
            "name": "Walk Signed Rule", "library": "tenant", "script_version_id": version.as_str(), "parameters": {},
            "trigger": { "kind": "enrollment" }, "target": { "level": "tenant" }, "cooldown_s": 3_600,
            "cutoff_runs": 5, "late_limit_s": 86_400, "job_life_s": 86_400, "enabled": false,
        });
        let admin_s = world.session(admin_account).await;
        let all = format!("/api/v1/tenants/{tenant}/rules");
        let r = world.call("POST", &all, Some(&admin_s), Some(&body.to_string())).await;
        let rule: ownrmm_proto::api::RuleInfo = serde_json::from_slice(&r.body).expect("a rule");
        let base = format!("{all}/{}", rule.summary.id);
        let ask = json!({ "revision": rule.summary.revision, "days": 180 }).to_string();
        for (path, body) in [("signing-requests", ask.as_str()), ("sign", "{}")] {
            let r = world.call("POST", &format!("{base}/{path}"), None, Some(body)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (401, "unauthenticated"), "{path}");
        }
        audit.sync(world, tenant, admin_account).await;

        // Protection floor status, signed exceptions, per-PC policy statements, and signing requests (MT-285, MT-286, MT-288).
        let get_exc = access_of(Verb::Get, "/api/v1/tenants/{tenant_id}/protection-exceptions");
        let put_exc = access_of(Verb::Put, "/api/v1/tenants/{tenant_id}/protection-exceptions");
        let prep_exc = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests");
        let apply_exc = access_of(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/protection-exceptions/signing-requests/{request_id}/apply",
        );
        let post_stmt = access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement");
        let prep_stmt =
            access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests");
        let apply_stmt = access_of(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/policy-statement/signing-requests/{request_id}/apply",
        );
        let prep_rm =
            access_of(Verb::Post, "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests");
        let apply_rm = access_of(
            Verb::Post,
            "/api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall/signing-requests/{request_id}/apply",
        );
        let fake_req = "00000000-0000-4000-8000-000000000000";
        let exc_path = format!("/api/v1/tenants/{tenant}/protection-exceptions");
        let prep_exc_path = format!("{exc_path}/signing-requests");
        let apply_exc_path = format!("{prep_exc_path}/{fake_req}/apply");
        let stmt_path = format!("/api/v1/tenants/{tenant}/devices/{device}/policy-statement");
        let prep_stmt_path = format!("{stmt_path}/signing-requests");
        let apply_stmt_path = format!("{prep_stmt_path}/{fake_req}/apply");
        let prep_rm_path = format!("/api/v1/tenants/{tenant}/devices/{device}/uninstall/signing-requests");
        let apply_rm_path = format!("{prep_rm_path}/{fake_req}/apply");

        assert_eq!(world.call("GET", &exc_path, None, None).await.status, 401);
        assert_eq!(world.call("PUT", &exc_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &prep_exc_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &apply_exc_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &stmt_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &prep_stmt_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &apply_stmt_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &prep_rm_path, None, Some("{}")).await.status, 401);
        assert_eq!(world.call("POST", &apply_rm_path, None, Some("{}")).await.status, 401);

        let expect_always = |access: Access, m: &Member, proof: Proof| -> GateExpect {
            match gate_expect(access, m, proof) {
                GateExpect::Allow if !matches!(proof, Proof::FreshTotp | Proof::FreshPasskey) => {
                    GateExpect::StepUpRequired
                }
                other => other,
            }
        };
        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("protection-floor {} {proof:?}", m.account.email);

                let r_get = world.call("GET", &exc_path, Some(&s), None).await;
                match gate_expect(get_exc, m, proof) {
                    GateExpect::Allow => assert_eq!(r_get.status, 200, "{who}: {}", r_get.text()),
                    other => assert_gate_refusal(&r_get, other, &who),
                }

                let r_exc = world.call("PUT", &exc_path, Some(&s), Some("{}")).await;
                let r_stmt = world.call("POST", &stmt_path, Some(&s), Some("{}")).await;
                let r_apply_exc = world.call("POST", &apply_exc_path, Some(&s), Some("{}")).await;
                let r_apply_stmt = world.call("POST", &apply_stmt_path, Some(&s), Some("{}")).await;
                let r_prep_exc = world.call("POST", &prep_exc_path, Some(&s), Some("{}")).await;
                let r_prep_stmt = world.call("POST", &prep_stmt_path, Some(&s), Some("{}")).await;
                let r_prep_rm = world.call("POST", &prep_rm_path, Some(&s), Some(r#"{"expires_in_days": 0}"#)).await;
                let r_apply_rm = world.call("POST", &apply_rm_path, Some(&s), Some("{}")).await;

                match expect_always(put_exc, m, proof) {
                    GateExpect::Allow => assert_eq!(r_exc.status, 400, "{who}: {}", r_exc.text()),
                    other => assert_gate_refusal(&r_exc, other, &who),
                }
                match expect_always(post_stmt, m, proof) {
                    GateExpect::Allow => assert_eq!(r_stmt.status, 400, "{who}: {}", r_stmt.text()),
                    other => assert_gate_refusal(&r_stmt, other, &who),
                }
                match gate_expect(prep_exc, m, proof) {
                    GateExpect::Allow => assert_eq!(r_prep_exc.status, 400, "{who}: {}", r_prep_exc.text()),
                    other => assert_gate_refusal(&r_prep_exc, other, &who),
                }
                match expect_always(apply_exc, m, proof) {
                    GateExpect::Allow => assert_eq!(r_apply_exc.status, 404, "{who}: {}", r_apply_exc.text()),
                    other => assert_gate_refusal(&r_apply_exc, other, &who),
                }
                match gate_expect(prep_stmt, m, proof) {
                    GateExpect::Allow => assert_eq!(r_prep_stmt.status, 400, "{who}: {}", r_prep_stmt.text()),
                    other => assert_gate_refusal(&r_prep_stmt, other, &who),
                }
                match expect_always(apply_stmt, m, proof) {
                    GateExpect::Allow => assert_eq!(r_apply_stmt.status, 404, "{who}: {}", r_apply_stmt.text()),
                    other => assert_gate_refusal(&r_apply_stmt, other, &who),
                }
                match gate_expect(prep_rm, m, proof) {
                    GateExpect::Allow => assert_eq!(r_prep_rm.status, 400, "{who}: {}", r_prep_rm.text()),
                    other => assert_gate_refusal(&r_prep_rm, other, &who),
                }
                match gate_expect(apply_rm, m, proof) {
                    GateExpect::Allow => assert_eq!(r_apply_rm.status, 404, "{who}: {}", r_apply_rm.text()),
                    other => assert_gate_refusal(&r_apply_rm, other, &who),
                }
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty() && t.is_empty(), "{who}");
            }
        }

        for m in members.iter_mut() {
            for proof in all_proofs {
                let (s, _) = session_in_proof(world, m, proof, audit, tenant, admin_account).await;
                let who = format!("signing a rule {} {proof:?}", m.account.email);
                let r = world.call("POST", &format!("{base}/signing-requests"), Some(&s), Some(&ask)).await;
                let nobodys = json!({ "request_id": "00000000-0000-4000-8000-000000000000" }).to_string();
                let sign = async |body: &str| world.call("POST", &format!("{base}/sign"), Some(&s), Some(body)).await;
                match gate_expect(change, m, proof) {
                    GateExpect::Allow => {
                        assert_eq!(r.status, 201, "{who}: {}", r.text());
                        let made: ownrmm_proto::api::CreatedSigningRequest =
                            serde_json::from_slice(&r.body).expect("a signing request");
                        let r = sign(&json!({ "request_id": made.id.as_str() }).to_string()).await;
                        assert_eq!((r.status, error_code(&r).as_str()), (409, "signing_not_signed"), "{who}");
                        assert_eq!(sign(&nobodys).await.status, 404, "{who}");
                        let cancel = format!("{requests}/{}/cancel", made.id);
                        assert_eq!(world.call("POST", &cancel, Some(&s), Some("{}")).await.status, 204, "{who}");
                    }
                    other => {
                        assert_gate_refusal(&r, other, &who);
                        assert_gate_refusal(&sign(&nobodys).await, other, &who);
                    }
                }
                let (p, t) = audit.delta(world, tenant, admin_account).await;
                assert!(p.is_empty() && t.is_empty(), "{who}");
            }
        }
    }

    async fn walk_remote_access_policy_routes(
        world: &World,
        cast: &Cast,
        admin_account: &Account,
        members: &mut [Member],
        audit: &mut AuditCursor,
        routes: &[crate::routes::Route],
        walked_seen: &mut BTreeSet<(Verb, &'static str)>,
    ) {
        let all_proofs = [Proof::Never, Proof::Stale, Proof::WrongSession, Proof::FreshTotp, Proof::FreshPasskey];
        let access_of = |verb: Verb, path: &str| -> Access {
            routes
                .iter()
                .find(|r| r.verb == verb && r.path == path)
                .unwrap_or_else(|| panic!("missing route {verb:?} {path}"))
                .access
        };
        let assert_unauth = |reply: &Reply, verb: Verb, template: &str| {
            assert_eq!(
                (reply.status, error_code(reply).as_str()),
                (401, "unauthenticated"),
                "unauthenticated {verb:?} {template}: {}",
                reply.text()
            );
        };
        let path = format!("/api/v1/tenants/{}/remote-access-policy", cast.tenant_a);

        // 1. GET /api/v1/tenants/{tenant_id}/remote-access-policy (Action::SeeDevices, all 4 roles, no step-up)
        {
            let (verb, tmpl) = (Verb::Get, "/api/v1/tenants/{tenant_id}/remote-access-policy");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            assert_unauth(&world.call("GET", &path, None, None).await, verb, tmpl);
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let r = world.call("GET", &path, Some(&s), None).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty() && t.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: ownrmm_proto::api::TenantRemoteAccessPolicyResponse =
                                serde_json::from_slice(&r.body).expect("TenantRemoteAccessPolicyResponse");
                            assert_eq!(
                                resp.catalog_version,
                                ownrmm_policy::remote_access::REMOTE_ACCESS_CATALOG_VERSION
                            );
                            assert_eq!(resp.catalog.len(), 23);
                        }
                        other => assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email)),
                    }
                }
            }
            // Query parameter refusal (`MT-145.1`: 400 bad_request, 0 audit entries).
            let s_admin = world.session(admin_account).await;
            audit.sync(world, &cast.tenant_a, admin_account).await;
            let bad_q = world.call("GET", &format!("{path}?foo=bar"), Some(&s_admin), None).await;
            assert_eq!((bad_q.status, error_code(&bad_q).as_str()), (400, "bad_request"));
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty());
        }

        // 2. PUT /api/v1/tenants/{tenant_id}/remote-access-policy (Action::ChangeTenantSettings, no step-up)
        {
            let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/remote-access-policy");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let valid_a = r#"{"allowed_products":["teamviewer","anydesk"],"rustdesk_relay":{"host":"relay.walk.example","port":21116,"public_key":"WalkPubKeyA123456=="}}"#;
            let valid_b = r#"{"allowed_products":["screenconnect"],"rustdesk_relay":null}"#;
            assert_unauth(&world.call("PUT", &path, None, Some(valid_a)).await, verb, tmpl);
            let mut toggle = false;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let body = if toggle { valid_b } else { valid_a };
                    let r = world.call("PUT", &path, Some(&s), Some(body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            let resp: ownrmm_proto::api::TenantRemoteAccessPolicyResponse =
                                serde_json::from_slice(&r.body).expect("TenantRemoteAccessPolicyResponse");
                            if !toggle {
                                assert_eq!(resp.allowed_products, vec!["anydesk", "teamviewer"]);
                                assert_eq!(
                                    resp.rustdesk_relay.as_ref().map(|cfg| cfg.host.as_str()),
                                    Some("relay.walk.example")
                                );
                            } else {
                                assert_eq!(resp.allowed_products, vec!["screenconnect"]);
                                assert!(resp.rustdesk_relay.is_none());
                            }
                            assert_eq!(actions(&t), ["tenant.remote_access_policy_update"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                            assert_eq!(t[0].entry.target, Some(("tenant".to_owned(), Some(cast.tenant_a.clone()))));
                            assert!(
                                !t[0].entry.detail.contains_key("rustdesk_relay_public_key"),
                                "audit detail must not embed raw public key value"
                            );
                            toggle = !toggle;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }

            // Verify pure no-op (0 audit entries, MT-72) and invalid payload rejections (400, 0 audit entries).
            let s_admin = world.session(admin_account).await;
            audit.sync(world, &cast.tenant_a, admin_account).await;
            let same_body = if toggle { valid_a } else { valid_b };
            let noop = world.call("PUT", &path, Some(&s_admin), Some(same_body)).await;
            assert_eq!(noop.status, 200, "no-op PUT: {}", noop.text());
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty(), "no-op PUT must write 0 audit entries");

            for bad_body in [
                r#"{"allowed_products":[]}"#,
                r#"{"allowed_products":["unknown_rmm"],"rustdesk_relay":null}"#,
                r#"{"allowed_products":["AnyDesk"],"rustdesk_relay":null}"#,
                r#"{"allowed_products":["anydesk","anydesk"],"rustdesk_relay":null}"#,
                r#"{"allowed_products":[],"rustdesk_relay":{"host":"not valid host!","port":21116,"public_key":"Key=="}}"#,
                r#"{"allowed_products":[],"rustdesk_relay":{"host":"relay.example.com","port":0,"public_key":"Key=="}}"#,
                r#"{"allowed_products":[],"rustdesk_relay":{"host":"relay.example.com","port":21116,"public_key":"bad key!"}}"#,
            ] {
                let r = world.call("PUT", &path, Some(&s_admin), Some(bad_body)).await;
                assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "bad body {bad_body}");
            }
            let bad_q = world.call("PUT", &format!("{path}?extra=1"), Some(&s_admin), Some(valid_a)).await;
            assert_eq!((bad_q.status, error_code(&bad_q).as_str()), (400, "bad_request"));
            let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
            assert!(p.is_empty() && t.is_empty(), "invalid PUTs must write 0 audit entries");
        }

        // --- Routes: Backup monitors, device detail, fleet/tenant views, and settings (BK-18..BK-28, MT-305..MT-309) ---
        {
            let device_id = {
                let cookie = world.session(admin_account).await;
                let list = world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{}/devices?include_revoked=true", cast.tenant_a),
                        Some(&cookie),
                        None,
                    )
                    .await;
                assert_eq!(list.status, 200, "list devices for backup walk: {}", list.text());
                let page: ownrmm_proto::api::Page<ownrmm_proto::api::DeviceSummary> =
                    serde_json::from_slice(&list.body).expect("DeviceSummary page");
                if let Some(first) = page.items.first() {
                    first.id.clone()
                } else {
                    let (dev, _) =
                        super::channel::enroll_device(world, &cookie, &cast.tenant_a, "BackupWalkSite", 249).await;
                    dev
                }
            };
            audit.sync(world, &cast.tenant_a, admin_account).await;

            // 1. Fleet backup routes (`Access::Session`, hourly `super_admin.view` with `view = "backups"`).
            for tmpl in ["/api/v1/backups/summary", "/api/v1/backups/devices"] {
                let verb = Verb::Get;
                let _ = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", tmpl, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in members.iter_mut() {
                    for proof in all_proofs {
                        let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                        let r = world.call("GET", tmpl, Some(&s), None).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                        assert!(t.is_empty(), "fleet backup read never audits in tenant chain");
                        assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                        if m.is_super_admin {
                            if !p.is_empty() {
                                assert_eq!(actions(&p), ["super_admin.view"]);
                                assert_eq!(detail_str(&p[0], "view"), Some("backups"));
                            }
                        } else {
                            assert!(p.is_empty(), "non-super_admin fleet backup read writes 0 platform audits");
                        }
                    }
                }
            }

            // 2. Tenant-scoped read-only backup routes (`Action::SeeDevices`, all 4 roles including `auditor`).
            let tenant_reads = [
                (
                    "/api/v1/tenants/{tenant_id}/devices/{device_id}/backup",
                    format!("/api/v1/tenants/{}/devices/{}/backup", cast.tenant_a, device_id),
                ),
                (
                    "/api/v1/tenants/{tenant_id}/backups/summary",
                    format!("/api/v1/tenants/{}/backups/summary", cast.tenant_a),
                ),
                (
                    "/api/v1/tenants/{tenant_id}/backups/devices",
                    format!("/api/v1/tenants/{}/backups/devices", cast.tenant_a),
                ),
                (
                    "/api/v1/tenants/{tenant_id}/backups/settings",
                    format!("/api/v1/tenants/{}/backups/settings", cast.tenant_a),
                ),
            ];
            for (tmpl, url) in tenant_reads {
                let verb = Verb::Get;
                let access = access_of(verb, tmpl);
                walked_seen.insert((verb, tmpl));
                assert_unauth(&world.call("GET", &url, None, None).await, verb, tmpl);
                let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                assert!(p.is_empty() && t.is_empty());

                for m in members.iter_mut() {
                    for proof in all_proofs {
                        let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                        let r = world.call("GET", &url, Some(&s), None).await;
                        let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                        assert!(p.is_empty() && t.is_empty());
                        match gate_expect(access, m, proof) {
                            GateExpect::Allow => {
                                assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            }
                            other => {
                                assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            }
                        }
                    }
                }
            }

            // 3. PUT /api/v1/tenants/{tenant_id}/backups/settings (`Action::ManageTenantObjects`, no step-up).
            let (verb, tmpl) = (Verb::Put, "/api/v1/tenants/{tenant_id}/backups/settings");
            let access = access_of(verb, tmpl);
            walked_seen.insert((verb, tmpl));
            let settings_url = format!("/api/v1/tenants/{}/backups/settings", cast.tenant_a);
            let body_a = r#"{"mode":"required","overdue_after_hours":24,"report_stale_after_hours":3,"transient_after_hours":6,"no_report_grace_hours":2}"#;
            let body_b = r#"{"mode":"detected","overdue_after_hours":36,"report_stale_after_hours":3,"transient_after_hours":6,"no_report_grace_hours":3}"#;
            assert_unauth(&world.call("PUT", &settings_url, None, Some(body_a)).await, verb, tmpl);
            let mut toggle = false;
            for m in members.iter_mut() {
                for proof in all_proofs {
                    let (s, _) = session_in_proof(world, m, proof, audit, &cast.tenant_a, admin_account).await;
                    let expect = gate_expect(access, m, proof);
                    let body = if toggle { body_b } else { body_a };
                    let r = world.call("PUT", &settings_url, Some(&s), Some(body)).await;
                    let (p, t) = audit.delta(world, &cast.tenant_a, admin_account).await;
                    assert!(p.is_empty());
                    match expect {
                        GateExpect::Allow => {
                            assert_eq!(r.status, 200, "{tmpl} {} {proof:?}: {}", m.account.email, r.text());
                            assert_eq!(actions(&t), ["tenant.backup_settings_update"]);
                            assert_eq!(t[0].entry.actor, AuditActor::Operator(m.account.id.clone()));
                            toggle = !toggle;
                        }
                        other => {
                            assert_gate_refusal(&r, other, &format!("{tmpl} {} {proof:?}", m.account.email));
                            assert!(t.is_empty());
                        }
                    }
                }
            }
        }
    }
}
