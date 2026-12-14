//! The permission table, walked as each role and as an operator of another tenant (MT-80), and what each
//! change leaves in the audit chains (MT-72).
//!
//! `authz` proves that the server's table is the document's. These tests prove that the table is what
//! answers: for every row through the function every route's gate calls, and for every route that exists
//! through its socket.

use axum::http::HeaderMap;
use ownrmm_db::Role;
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::{NewSession, PlatformTx};
use ownrmm_proto::api::{AuditEvent, Page, SessionInfo, TenantInfo};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;

use super::world::{Account, World, actions, detail_of};
use super::*;
use crate::access::{Access, TENANT_PARAMETER, authorize};
use crate::authz::{Facts, Grant, Section, StepUp, TABLE, Verdict, decide, role_outside_a_tenant};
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
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let cast = Cast::assemble(world).await;
        let parameter = format!("{{{TENANT_PARAMETER}}}");
        // A route that names an operator names one who exists, so that its handler's answer is its own and
        // not the `404` of nobody. A passkey deletion names no passkey, so it changes nothing when allowed;
        // the gate of an own-account route never answers `not_found` itself.
        let operator = format!("{{{}}}", crate::operators::OPERATOR_PARAMETER);
        let passkey = format!("{{{}}}", crate::account::PASSKEY_PARAMETER);
        let mut gated: Vec<_> = operator_routes()
            .into_iter()
            .filter(|route| route.access != Access::Open)
            .map(|route| {
                let path = route
                    .path
                    .replace(&parameter, cast.tenant_a.as_str())
                    .replace(&operator, cast.auditor.id.as_str())
                    .replace(&passkey, "00000000-0000-4000-8000-000000000000");
                (method_of(route.verb), path, route.access)
            })
            .collect();
        assert!(gated.iter().all(|(_, path, _)| !path.contains('{')), "a path parameter the walk does not fill");
        // Signing out ends the session the walk is made with, so it is walked last.
        gated.sort_by_key(|(method, path, _)| (*method, path.as_str()) == ("DELETE", "/api/v1/session"));
        assert!(gated.len() >= 9, "the routes of P1.2 are in the table");
        let ask = |method: &'static str, path: String, cookie: Option<String>| async move {
            // A body no credential-mutating handler accepts, so that no credential or audit entry is changed
            // by a request that gets through the gate (beginning a ceremony accepts `{}` and changes none).
            let body = (method != "GET").then_some("{}");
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
                        Grant::Yes if stale && row.step_up == StepUp::Always => {
                            assert_eq!((status, code.as_str()), (403, "step_up_required"), "{who}");
                        }
                        // Allowed by the gate: the handler answers, and its answer is not the gate's. Only
                        // a tenant route's gate answers `not_found` (MT-65); a non-tenant route's `404`
                        // comes from its handler.
                        Grant::Yes => {
                            let refused_by_gate = if row.section == Section::Tenant {
                                GATE_REFUSALS.contains(&code.as_str())
                            } else {
                                matches!(code.as_str(), "unauthenticated" | "permission_denied" | "step_up_required")
                            };
                            assert!(!refused_by_gate, "{who}: {status} {code}");
                        }
                        Grant::When(_) => assert_eq!((status, code.as_str()), (403, "permission_denied"), "{who}"),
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
        // sign-ins and the ten sign-outs that ended each walk, and tenant A's holds its first entry alone.
        let platform = world.platform_audit().await;
        let platform = actions(&platform);
        let other: Vec<_> = platform.iter().filter(|action| !action.starts_with("operator.sign_")).collect();
        assert_eq!(other, [&"tenant.create", &"tenant.create"]);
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
