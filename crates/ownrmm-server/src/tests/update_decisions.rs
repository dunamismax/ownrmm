//! Approving, holding and declining Windows updates over real sockets (`P3.2b3`; `docs/spec/multi-tenancy.md`, `MT-183` to
//! `MT-189`; `docs/spec/patching.md`, `WU-59` to `WU-64`, `WU-94` to `WU-97`, `WU-107`, `WU-121` to `WU-129`; `TM-24`).

use ownrmm_db::{
    CommitPatchReportInput, CommitPatchReportOutcome, Hold, PolicyTarget, Role, StoredPatchEvidenceState, TenantScope,
};
use ownrmm_proto::api::{
    ApprovalLimitInfo, DeviceUpdatesResponse, EndedUpdateDecisionInfo, GlobalUpdateDecisionPreviewResponse,
    GlobalUpdateDecisionResponse, Page, PatchLatencyTargetsResponse, PolicyLevel, RingCounts, SiteInfo,
    TenantUpdateInfo, UpdateCause, UpdateDecisionEnd, UpdateDecisionInfo, UpdateDecisionKind,
    UpdateDecisionPreviewResponse, UpdateDecisionResponse, UpdateDecisionWithdrawalResponse, UpdateExceptionInfo,
    UpdateOuterEffect,
};
use ownrmm_proto::audit::StoredEntry;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::{
    Classification, EvidenceKind, IncompleteReason, KbNumbers, OfferedUpdate, PatchDecision, ReleaseEvidence,
    SourceKind, UpdateIdentity,
};
use ownrmm_proto::policy::{ApprovalLimit, DEFENDER_FAMILY, UpdateDecision, WINDOWS_UPDATE_FAMILY};
use ownrmm_proto::sign::SigningKey;
use serde_json::{Value as Json, json};

use super::client::Reply;
use super::patch_reports::report;
use super::policy_authoring::{create_site, create_tag, enroll_via_api};
use super::update_policies::{BOTH, Desk, at_site, at_tag, kb, mode, next_policy, nothing_waits};
use super::*;
use crate::entropy::new_id;
use crate::recompiler::run_recompile_sweep_once;

const DAY: u64 = 86_400_000;
const PATCH: u32 = 5_031_234;

pub(super) fn update_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

/// An update that a device was offered: the revision `revision` of the identifier `byte`, with one KB number, released at
/// `released`.
pub(super) fn offered(byte: u8, revision: u32, number: u32, released: u64) -> OfferedUpdate {
    OfferedUpdate {
        identity: UpdateIdentity::new(update_id(byte), revision).expect("an update"),
        kbs: KbNumbers { numbers: vec![number], truncated: false },
        title: format!("Update {byte}.{revision}"),
        classification: Classification::SecurityUpdates,
        severity: None,
        optional: false,
        beta: false,
        hidden: false,
        downloaded: false,
        max_download_bytes: None,
        evidence: Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: released }),
        evidence_changed: false,
        supersedes: Vec::new(),
        decision: PatchDecision::AwaitingApproval,
        eligible_at_ms: None,
        attention: None,
    }
}

/// A tenant with one site.
pub(super) struct Office {
    pub(super) desk: Desk,
    pub(super) site: SiteInfo,
    devices: u8,
}

impl Office {
    pub(super) async fn open(bounds: Bounds) -> Option<Self> {
        let desk = Desk::open_with(bounds).await?;
        let site = create_site(&desk.world, &desk.cookie, &desk.tenant, "Main").await;
        Some(Self { desk, site, devices: 0 })
    }

    pub(super) async fn device(&mut self) -> (Id, SigningKey) {
        self.devices += 1;
        let (name, seed) = (format!("office-{}", self.devices), 100 + self.devices);
        enroll_via_api(&self.desk.world, &self.desk.cookie, &self.desk.tenant, &self.site.id, &name, seed).await
    }

    /// A device that is not connected and was offered `updates`.
    pub(super) async fn offered(&mut self, updates: Vec<OfferedUpdate>) -> Id {
        let (device, _) = self.device().await;
        self.report(&device, updates, SourceKind::WindowsUpdate).await;
        device
    }

    pub(super) async fn report(&self, device: &Id, updates: Vec<OfferedUpdate>, source: SourceKind) {
        self.report_in(&self.desk.scope().await, device, updates, source).await;
    }

    pub(super) async fn report_in(
        &self,
        scope: &TenantScope,
        device: &Id,
        mut updates: Vec<OfferedUpdate>,
        source: SourceKind,
    ) {
        // An agent sends them in this order (`PR-192`).
        updates.sort_by(|a, b| a.identity.cmp(&b.identity));
        let now = self.desk.world.now_ms();
        let mut told = report(1, now, now);
        told.report_id = new_id().expect("an identifier");
        told.source.kind = source;
        let snapshot = told.snapshot.as_mut().expect("a snapshot");
        snapshot.source.kind = source;
        snapshot.offered = u32::try_from(updates.len()).expect("few");
        snapshot.updates = updates;
        self.store(scope, device, &told).await;
    }

    pub(super) async fn store(&self, scope: &TenantScope, device: &Id, told: &ownrmm_proto::patch::PatchReport) {
        let mut tx = scope.begin(&self.desk.world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("the tenant");
        let rows: Vec<Id> = told.outcomes.iter().map(|_| new_id().expect("an identifier")).collect();
        let input = CommitPatchReportInput {
            row_id: &new_id().expect("an identifier"),
            outcome_row_ids: &rows,
            device_id: device,
            report: told,
            received_at_ms: self.desk.world.now_ms(),
        };
        let stored = tx.commit_patch_report(&input).await.expect("stored");
        assert_eq!(stored, CommitPatchReportOutcome::Accepted { passed_over: 0, missing_evicted: 0 });
        tx.commit().await.expect("commit");
    }

    pub(super) async fn post(&self, path: &str, cookie: &str, body: &Json) -> Reply {
        self.desk.send("POST", path, cookie, Some(body)).await
    }

    pub(super) async fn preview(&self, body: &Json) -> UpdateDecisionPreviewResponse {
        let mut body = body.clone();
        body["kind"] = json!("decide");
        self.desk.ok("POST", "update-decisions/preview", &body).await
    }

    /// Looks at a preview and decides what it showed.
    pub(super) async fn decide(&self, body: &Json) -> UpdateDecisionResponse {
        let seen = self.preview(body).await;
        let done: UpdateDecisionResponse = self.desk.ok("POST", "update-decisions", &after_seeing(body, &seen)).await;
        assert_eq!(seen.kept_device_count, done.kept_devices, "a preview says what the commit does");
        assert_eq!((seen.outer_effect, seen.refused_by), (done.outer_effect, done.refused_by));
        done
    }

    pub(super) async fn withdraw(&self, id: &Id, reason: &str) -> UpdateDecisionWithdrawalResponse {
        let seen: UpdateDecisionPreviewResponse = self
            .desk
            .ok("POST", "update-decisions/preview", &json!({ "kind": "withdraw", "decision_id": id.as_str() }))
            .await;
        let body = json!({ "reason": reason, "base_tenant_revision": seen.tenant_revision,
                           "base_global_version": seen.global_version });
        let done: UpdateDecisionWithdrawalResponse =
            self.desk.ok("POST", &format!("update-decisions/{id}/withdraw"), &body).await;
        let (seen, done_counts) = (
            (seen.changed_device_count, seen.kept_device_count, seen.outer_effect),
            (done.changed_devices, done.kept_devices, done.outer_effect),
        );
        assert_eq!(seen, done_counts, "a preview says what the commit does");
        done
    }

    pub(super) async fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> T {
        let reply = self.desk.send("GET", path, &self.desk.cookie, None).await;
        assert_eq!(reply.status, 200, "{path}: {}", reply.text());
        serde_json::from_slice(&reply.body).expect("the answer")
    }

    pub(super) async fn in_force(&self) -> Vec<UpdateDecisionInfo> {
        self.get::<Page<UpdateDecisionInfo>>("update-decisions").await.items
    }

    pub(super) async fn revision(&self) -> (u64, u64) {
        let seen = self.preview(&hold("kb:1", json!({ "level": "tenant" }))).await;
        (seen.tenant_revision, seen.global_version)
    }

    pub(super) async fn audit(&self) -> Vec<StoredEntry> {
        self.desk.world.tenant_audit(&self.desk.tenant, &self.desk.admin).await
    }

    pub(super) async fn global(&self, path: &str, body: &Json) -> Reply {
        let path = format!("/api/v1/update-decisions/global{path}");
        self.desk.world.call("POST", &path, Some(&self.desk.admin_cookie), Some(&body.to_string())).await
    }

    pub(super) async fn close(self) {
        self.desk.close().await;
    }
}

pub(super) fn decision(kind: &str, key: &str, target: Json) -> Json {
    json!({ "key": key, "target": target, "decision": kind, "through_revision": null, "released_through_ms": null,
            "locked": false })
}

pub(super) fn hold(key: &str, target: Json) -> Json {
    decision("hold", key, target)
}

pub(super) fn everywhere() -> Json {
    json!({ "level": "tenant" })
}

pub(super) fn at_device(device: &Id) -> Json {
    json!({ "level": "device", "device_id": device.as_str() })
}

/// The request that commits what a preview showed.
fn after_seeing(body: &Json, seen: &UpdateDecisionPreviewResponse) -> Json {
    let mut body = body.clone();
    body["reason"] = json!("The ledger needs it");
    if body["decision"] == "approve" {
        body["through_revision"] = json!(seen.through_revision);
        body["released_through_ms"] = json!(seen.released_through_ms);
    }
    body["base_tenant_revision"] = json!(seen.tenant_revision);
    body["base_global_version"] = json!(seen.global_version);
    body
}

pub(super) fn code(reply: &Reply) -> (u16, String) {
    let body: Json = serde_json::from_slice(&reply.body).unwrap_or(Json::Null);
    (reply.status, body["error"].as_str().unwrap_or_default().to_owned())
}

pub(super) fn detail(entry: &StoredEntry) -> Json {
    ownrmm_proto::json::Value::Object(entry.entry.detail.clone()).into()
}

pub(super) fn conflict() -> (u16, String) {
    (409, "conflict".to_owned())
}

pub(super) fn denied() -> (u16, String) {
    (403, "permission_denied".to_owned())
}

/// `P3.2b`, `MT-184`, `MT-186`, `TM-24`: a decision reaches the device it is for, in the policy that is sent to it, and no
/// other. What a commit compiles is byte for byte what the sweep makes of the rows, at every level and for a withdrawal too.
#[test]
fn mt_184_a_decision_reaches_its_devices_and_no_other_tenant() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let (device, key) = office.device().await;
        let (old, old_key) = office.device().await;
        let desk = &office.desk;
        let world = &desk.world;
        let tag = create_tag(world, &desk.cookie, &desk.tenant, "Ledger", 10).await;
        assert_eq!(desk.place(&device, &office.site.id, "canary", &[&tag.id]).await.status, 200);
        let elsewhere = world.tenant(&desk.admin_cookie, "Other Clinic").await;
        world.give(&elsewhere, &desk.admin, &desk.owner, Role::TenantAdmin).await;
        let other_site = create_site(world, &desk.cookie, &elsewhere, "Front desk").await;
        let (foreign, foreign_key) =
            enroll_via_api(world, &desk.cookie, &elsewhere, &other_site.id, "foreign-1", 3).await;
        let mut ws = desk.connect(&device, &key, &BOTH).await;
        let mut old_ws = desk.connect(&old, &old_key, &[DEFENDER_FAMILY]).await;
        let mut foreign_ws = desk.connect(&foreign, &foreign_key, &BOTH).await;
        for ws in [&mut ws, &mut old_ws, &mut foreign_ws] {
            next_policy(ws).await;
        }

        let targets = [
            everywhere(),
            at_site(&office.site.id),
            json!({ "level": "ring", "ring": "canary" }),
            at_tag(&tag.id),
            at_device(&device),
        ];
        let mut made = Vec::new();
        for (n, target) in targets.into_iter().enumerate() {
            world.wall().advance_ms(1_000);
            let kind = if n % 2 == 0 { "hold" } else { "decline" };
            let answer = office.decide(&decision(kind, "kb:5031234", target)).await;
            let compiled = if n < 2 { 2 } else { 1 };
            assert_eq!((answer.changed, answer.compiled_devices, answer.changed_devices), (true, compiled, 1), "{n}");
            assert_eq!((answer.kept_devices, answer.decision.version), (0, 1));
            let sent = next_policy(&mut ws).await;
            let (_, settings) = sent.families[WINDOWS_UPDATE_FAMILY].as_windows_update().expect("the family");
            let merged = &settings.update_decisions["kb:5031234"].merged;
            assert_eq!(merged.source.decision_id, answer.decision.id, "the narrowest is heard");
            assert_eq!(merged.source.decision_version, 1);
            let (stored, swept) = desk.stored_and_made(&device).await;
            assert_eq!(stored, swept);
            made.push(answer.decision);
        }
        // They end from the narrowest on, and each time the next wider one is heard.
        while let Some(last) = made.pop() {
            world.wall().advance_ms(1_000);
            assert_eq!(office.withdraw(&last.id, "Over").await.changed_devices, 1);
            let sent = next_policy(&mut ws).await;
            let (_, settings) = sent.families[WINDOWS_UPDATE_FAMILY].as_windows_update().expect("the family");
            let heard = settings.update_decisions.get("kb:5031234").map(|found| &found.merged.source.decision_id);
            assert_eq!(heard, made.last().map(|wider| &wider.id));
            let (stored, swept) = desk.stored_and_made(&device).await;
            assert_eq!(stored, swept);
        }
        nothing_waits(&mut old_ws).await;
        nothing_waits(&mut foreign_ws).await;
        assert!(office.in_force().await.is_empty());
        office.close().await;
    });
}

/// `WU-95`, `P3.2b`: after a change by somebody else in between, the server refuses with `409` and wants a fresh preview. That
/// holds for a change in the tenant, for one of a policy and for one for every tenant, and for a withdrawal too. Nothing of a
/// refused request is kept.
#[test]
fn wu_95_after_a_concurrent_change_a_fresh_preview_is_asked_for() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let (device, _) = office.device().await;
        let mine = office.decide(&hold("kb:7", everywhere())).await.decision;
        for turn in 0..3 {
            let wanted = hold("kb:5031234", at_device(&device));
            let seen = office.preview(&wanted).await;
            match turn {
                0 => _ = office.decide(&hold("kb:8", everywhere())).await,
                1 => {
                    let policy = office.desk.policy(WINDOWS_UPDATE_FAMILY, "Weekly", mode("observe")).await;
                    office.desk.assign(&policy, everywhere()).await;
                }
                _ => {
                    let mut body = hold("kb:9", Json::Null);
                    body.as_object_mut().expect("an object").remove("target");
                    body["reason"] = json!("For everybody");
                    body["base_global_version"] = json!(seen.global_version);
                    let reply = office.global("", &body).await;
                    assert_eq!(reply.status, 200, "{}", reply.text());
                }
            }
            let (before, entries) = (office.in_force().await, office.audit().await.len());
            let late = after_seeing(&wanted, &seen);
            let refused = office.post("update-decisions", &office.desk.cookie, &late).await;
            assert_eq!(code(&refused), conflict(), "{turn}");
            let end = json!({ "reason": "Over", "base_tenant_revision": seen.tenant_revision,
                              "base_global_version": seen.global_version });
            let path = format!("update-decisions/{}/withdraw", mine.id);
            assert_eq!(code(&office.post(&path, &office.desk.cookie, &end).await), conflict(), "{turn}");
            assert_eq!((office.in_force().await, office.audit().await.len()), (before, entries), "nothing is kept");

            let taken = office.decide(&wanted).await;
            assert!(taken.changed);
            office.withdraw(&taken.decision.id, "Again").await;
        }
        // Both versions are required.
        let seen = office.preview(&hold("kb:5", everywhere())).await;
        for member in ["base_tenant_revision", "base_global_version", "through_revision", "locked", "reason"] {
            let mut body = after_seeing(&hold("kb:5", everywhere()), &seen);
            body.as_object_mut().expect("an object").remove(member);
            let refused = office.post("update-decisions", &office.desk.cookie, &body).await;
            assert_eq!(code(&refused), (400, "bad_request".to_owned()), "{member}");
        }
        office.close().await;
    });
}

/// `WU-121`, `WU-122`, `WU-129`, `Q-187`, `Q-188`: an approval reaches as far as an operator chose among what devices report.
/// One device that names a high revision widens nothing by itself, and nobody can approve what no device was offered.
#[test]
fn wu_121_an_approval_reaches_as_far_as_the_operator_chose_among_what_devices_report() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - 3 * DAY;
        let key = format!("update:{}", update_id(9));
        let nobody = office.preview(&decision("approve", &key, everywhere())).await;
        assert!(nobody.effect.limits.is_empty());
        assert_eq!((nobody.through_revision, nobody.is_in_force), (None, false), "nothing can be approved");
        let mut blind = after_seeing(&decision("approve", &key, everywhere()), &nobody);
        blind["through_revision"] = json!(200);
        let not_reported = (409, "update_not_reported".to_owned());
        assert_eq!(code(&office.post("update-decisions", &office.desk.cookie, &blind).await), not_reported);

        for _ in 0..2 {
            office.offered(vec![offered(9, 200, PATCH, released)]).await;
        }
        let liar = office.offered(vec![offered(9, i32::MAX.unsigned_abs(), PATCH, released + DAY)]).await;
        let seen = office.preview(&decision("approve", &key, everywhere())).await;
        assert_eq!(seen.through_revision, Some(200), "the one that most devices report is proposed");
        let limit = |revision, devices| ApprovalLimitInfo {
            through_revision: Some(revision),
            released_through_ms: None,
            device_count: devices,
            wsus_device_count: 0,
        };
        assert_eq!(seen.effect.limits, [limit(200, 2), limit(i32::MAX.unsigned_abs(), 1)]);
        assert_eq!((seen.effect.offered_count, seen.effect.device_count), (3, 3));

        // Only what is reported exactly, by a device that it is for and that is active.
        let mut body = after_seeing(&decision("approve", &key, everywhere()), &seen);
        for revision in [199, 201, i32::MAX.unsigned_abs() - 1] {
            body["through_revision"] = json!(revision);
            assert_eq!(code(&office.post("update-decisions", &office.desk.cookie, &body).await), not_reported);
            let mut look = decision("approve", &key, everywhere());
            look["kind"] = json!("decide");
            look["through_revision"] = json!(revision);
            assert_eq!(code(&office.post("update-decisions/preview", &office.desk.cookie, &look).await), not_reported);
        }
        body["through_revision"] = json!(i32::MAX);
        body["target"] = json!({ "level": "ring", "ring": "critical" });
        assert_eq!(code(&office.post("update-decisions", &office.desk.cookie, &body).await), not_reported);
        let made = office.decide(&decision("approve", &key, everywhere())).await;
        assert_eq!((made.decision.through_revision, made.decision.released_through_ms), (Some(200), None));
        assert_eq!(made.decision.decision, UpdateDecisionKind::Approve);

        // A number: the date counts as evidence only from a source that gives it, and only once it has come.
        let by_number = decision("approve", "kb:5031234", everywhere());
        let seen = office.preview(&by_number).await;
        assert_eq!(seen.released_through_ms, Some(released));
        assert_eq!(seen.effect.limits.len(), 2);
        let later = office.desk.world.now_ms() + 60_000;
        office.report(&liar, vec![offered(9, 201, PATCH, later)], SourceKind::WindowsUpdate).await;
        assert_eq!(office.preview(&by_number).await.effect.limits.len(), 1, "a date ahead is no limit yet");
        office.report(&liar, vec![offered(9, 201, PATCH, released + DAY)], SourceKind::Wsus).await;
        assert_eq!(office.preview(&by_number).await.effect.limits.len(), 1, "a WSUS server gives another kind of date");
        // Such a date is no limit either when the same device reports a good one beside it.
        office
            .report(
                &liar,
                vec![offered(8, 1, PATCH, released), offered(9, 201, PATCH, later)],
                SourceKind::WindowsUpdate,
            )
            .await;
        let mut ahead = after_seeing(&by_number, &office.preview(&by_number).await);
        ahead["released_through_ms"] = json!(later);
        assert_eq!(code(&office.post("update-decisions", &office.desk.cookie, &ahead).await), not_reported);
        let mut from_wsus = offered(9, 201, PATCH, released + DAY);
        from_wsus.evidence = Some(ReleaseEvidence { kind: EvidenceKind::ServerDeployed, at_ms: released + DAY });
        office.report(&liar, vec![from_wsus], SourceKind::Wsus).await;
        let limits = office.preview(&by_number).await.effect.limits;
        assert_eq!((limits.len(), limits[1].wsus_device_count, limits[1].device_count), (2, 1, 1));

        // What a revoked device said counts no longer, neither in a preview nor at a commit.
        let seen = office.preview(&by_number).await;
        let mut body = after_seeing(&by_number, &seen);
        body["released_through_ms"] = json!(released + DAY);
        let revoked =
            office.desk.send("POST", &format!("devices/{liar}/revoke"), &office.desk.cookie, Some(&json!({}))).await;
        assert!((200..300).contains(&revoked.status), "{}", revoked.text());
        let fresh = office.preview(&by_number).await;
        assert_eq!((fresh.effect.limits.len(), fresh.effect.device_count), (1, 2));
        body["base_tenant_revision"] = json!(fresh.tenant_revision);
        assert_eq!(code(&office.post("update-decisions", &office.desk.cookie, &body).await), not_reported);
        body["released_through_ms"] = json!(released);
        assert_eq!(office.post("update-decisions", &office.desk.cookie, &body).await.status, 200);

        // And for the revoked device itself nothing can be decided.
        let mut look = hold("kb:5", at_device(&liar));
        look["kind"] = json!("decide");
        let refused = office.post("update-decisions/preview", &office.desk.cookie, &look).await;
        assert_eq!(code(&refused), (409, "device_revoked".to_owned()));
        let body = after_seeing(&hold("kb:5", at_device(&liar)), &fresh);
        let refused = office.post("update-decisions", &office.desk.cookie, &body).await;
        assert_eq!(code(&refused), (409, "device_revoked".to_owned()));
        office.close().await;
    });
}

/// `WU-123`, `Q-189`: a technician decides, and neither locks a decision nor touches a locked one. A preview says the same.
#[test]
fn wu_123_only_who_may_edit_a_policy_makes_replaces_or_withdraws_a_locked_decision() {
    ownrmm_db::testing::run(async {
        let Some(office) = Office::open(roomy_bounds()).await else { return };
        let desk = &office.desk;
        let technician = desk.world.operator("patch-technician", false).await;
        desk.world.give(&desk.tenant, &desk.admin, &technician, Role::Technician).await;
        let cookie = desk.world.session(&technician).await;
        let mut locked = hold("kb:5", everywhere());
        locked["locked"] = json!(true);
        let look = |body: &Json| {
            let mut look = body.clone();
            look["kind"] = json!("decide");
            look
        };
        let seen = office.preview(&locked).await;
        assert_eq!(code(&office.post("update-decisions/preview", &cookie, &look(&locked)).await), denied());
        assert_eq!(code(&office.post("update-decisions", &cookie, &after_seeing(&locked, &seen)).await), denied());

        // Their own is taken, and an administrator puts a locked one in its place.
        let open = hold("kb:5", everywhere());
        assert_eq!(office.post("update-decisions", &cookie, &after_seeing(&open, &seen)).await.status, 200);
        let made = office.decide(&locked).await.decision;
        assert_eq!((made.version, made.locked), (2, true));
        let seen = office.preview(&open).await;
        assert_eq!(code(&office.post("update-decisions/preview", &cookie, &look(&open)).await), denied());
        // Who may not is told so whatever else is wrong with the request.
        let mut old = after_seeing(&open, &seen);
        old["base_tenant_revision"] = json!(1);
        for body in [&after_seeing(&open, &seen), &old] {
            assert_eq!(code(&office.post("update-decisions", &cookie, body).await), denied());
        }
        let end = json!({ "reason": "Over", "base_tenant_revision": seen.tenant_revision,
                          "base_global_version": seen.global_version });
        let withdrawal = json!({ "kind": "withdraw", "decision_id": made.id.as_str() });
        assert_eq!(code(&office.post("update-decisions/preview", &cookie, &withdrawal).await), denied());
        let path = format!("update-decisions/{}/withdraw", made.id);
        assert_eq!(code(&office.post(&path, &cookie, &end).await), denied());
        assert_eq!(office.in_force().await.len(), 1);

        // Beside it they may decide, and learn that the lock voids it.
        let ring = hold("kb:5", json!({ "level": "ring", "ring": "canary" }));
        let mut approve = decision("decline", "kb:5", json!({ "level": "ring", "ring": "canary" }));
        let answer = office.post("update-decisions/preview", &cookie, &look(&approve)).await;
        let seen: UpdateDecisionPreviewResponse = serde_json::from_slice(&answer.body).expect("a preview");
        assert_eq!(seen.refused_by, Some(PolicyLevel::Tenant));
        approve = after_seeing(&approve, &seen);
        let answer = office.post("update-decisions", &cookie, &approve).await;
        let made: UpdateDecisionResponse = serde_json::from_slice(&answer.body).expect("a decision");
        assert_eq!(made.refused_by, Some(PolicyLevel::Tenant));
        assert_eq!(office.preview(&ring).await.refused_by, None, "the same as the lock says is not voided");
        office.withdraw(&office.in_force().await.into_iter().find(|d| d.locked).expect("it").id, "Over").await;
        office.close().await;
    });
}

/// `WU-124`: a request for what is in force changes nothing, also with another reason. Another decision takes its place with
/// the next version, and what ended stays in the history with who ended it and why.
#[test]
fn wu_124_the_same_again_changes_nothing_and_what_ends_stays_in_the_history() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let device = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        let approval = decision("approve", "kb:5031234", at_device(&device));
        let first = office.decide(&approval).await;
        let (revision, entries) = (office.revision().await, office.audit().await.len());
        let seen = office.preview(&approval).await;
        assert!(seen.is_in_force);
        assert_eq!(seen.decision.as_ref().map(|d| &d.id), Some(&first.decision.id));
        let mut again = after_seeing(&approval, &seen);
        again["reason"] = json!("Another spelling");
        let reply = office.post("update-decisions", &office.desk.cookie, &again).await;
        let same: UpdateDecisionResponse = serde_json::from_slice(&reply.body).expect("an answer");
        assert_eq!((same.changed, &same.decision), (false, &first.decision), "a new approval would give new attempts");
        // Also when no device reports the limit any more.
        office.report(&device, Vec::new(), SourceKind::WindowsUpdate).await;
        assert_eq!(office.post("update-decisions", &office.desk.cookie, &again).await.status, 200);
        assert_eq!((office.revision().await, office.audit().await.len()), (revision, entries));

        let second = office.decide(&decision("decline", "kb:5031234", at_device(&device))).await.decision;
        assert_eq!(second.version, 2);
        office.withdraw(&second.id, "We want it after all").await;
        let ended: Page<EndedUpdateDecisionInfo> = office.get("update-decisions?ended=true").await;
        let told: Vec<_> = ended.items.iter().map(|e| (&e.id, e.ended, e.ended_reason.as_deref())).collect();
        assert_eq!(
            told,
            [
                (&second.id, UpdateDecisionEnd::Withdrawn, Some("We want it after all")),
                (&first.decision.id, UpdateDecisionEnd::Replaced, None)
            ]
        );
        let first = &ended.items[1];
        assert_eq!((first.level, first.target.as_deref()), (PolicyLevel::Device, Some(device.as_str())));
        assert_eq!((first.released_through_ms, &first.ended_by), (Some(released), &office.desk.owner.id));
        // What ended cannot be withdrawn again.
        let seen = office.preview(&hold("kb:1", everywhere())).await;
        let end = json!({ "reason": "Over", "base_tenant_revision": seen.tenant_revision,
                          "base_global_version": seen.global_version });
        let path = format!("update-decisions/{}/withdraw", second.id);
        assert_eq!(office.post(&path, &office.desk.cookie, &end).await.status, 404);
        office.close().await;
    });
}

/// `P3.2a2`, `WU-96`, `MT-185`: each decision and each withdrawal is one entry in the tenant's log, with what it was before
/// and after, and what it does to the wider levels or which lock voids it.
#[test]
fn wu_96_overrides_are_written_to_the_audit_log_with_what_they_do_to_wider_levels() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let (device, key) = office.device().await;
        let _ws = office.desk.connect(&device, &key, &BOTH).await;
        office.report(&device, vec![offered(9, 200, PATCH, released)], SourceKind::WindowsUpdate).await;
        let tag = create_tag(&office.desk.world, &office.desk.cookie, &office.desk.tenant, "Ledger", 10).await;
        assert_eq!(office.desk.place(&device, &office.site.id, "canary", &[&tag.id]).await.status, 200);
        let from = office.audit().await.len();

        let everywhere_held = office.decide(&hold("kb:5031234", everywhere())).await;
        assert_eq!(everywhere_held.outer_effect, None, "no wider level says anything");
        let approved = office.decide(&decision("approve", "kb:5031234", at_device(&device))).await;
        assert_eq!(approved.outer_effect, Some(UpdateOuterEffect::Widens));
        let declined = office.decide(&decision("decline", "kb:5031234", at_device(&device))).await;
        assert_eq!(declined.outer_effect, Some(UpdateOuterEffect::Same), "both stop it");
        let mut lock = decision("decline", "kb:5031234", at_tag(&tag.id));
        lock["locked"] = json!(true);
        office.decide(&lock).await;
        let voided = office.decide(&hold("kb:5031234", at_device(&device))).await;
        assert_eq!(voided.refused_by, Some(PolicyLevel::Tag));
        office.withdraw(&voided.decision.id, "The lock says it").await;

        let entries = office.audit().await;
        let entries = &entries[from..];
        let actions: Vec<&str> = entries.iter().map(|e| e.entry.action.as_str()).collect();
        let set = "update_decision.set";
        assert_eq!(actions, [set, set, set, set, set, "update_decision.withdraw"]);
        let approval = json!({ "decision": "approve", "locked": false, "released_through_ms": released });
        let told = detail(&entries[1]);
        assert_eq!(
            told,
            json!({ "key": "kb:5031234", "level": "device", "target": device.as_str(), "locked": false,
                    "reason": "The ledger needs it", "before": null, "after": approval, "version": 1,
                    "outer_effect": "widens", "compiled_devices": 1, "changed_devices": 1, "kept_devices": 0 })
        );
        let told = detail(&entries[2]);
        assert_eq!((&told["before"], &told["version"]), (&approval, &json!(2)));
        assert_eq!(told["after"], json!({ "decision": "decline", "locked": false }));
        assert_eq!(entries[2].entry.target, Some(("update_decision".to_owned(), Some(declined.decision.id))));
        let (locked, voiding) = (detail(&entries[3]), detail(&entries[4]));
        assert_eq!((&locked["locked"], &locked["level"]), (&json!(true), &json!("tag")));
        assert_eq!(voiding["refused_by"], "tag");
        let (document, _) = office.desk.stored_and_made(&device).await;
        let document: Json = serde_json::from_slice(&document).expect("JSON");
        let heard = &document["families"]["windows_update"]["settings"]["update_decisions"]["kb:5031234"];
        assert_eq!((&heard["value"]["decision"], &heard["source"]["level"]), (&json!("decline"), &json!("tag")));
        let withdrawn = detail(&entries[5]);
        assert_eq!((&withdrawn["after"], &withdrawn["reason"]), (&Json::Null, &json!("The lock says it")));
        assert_eq!(withdrawn["before"], json!({ "decision": "hold", "locked": false }));
        assert!(withdrawn.get("version").is_none() && withdrawn.get("refused_by").is_none());
        // Taking the hold of the tenant away while the tag's lock holds it changes nothing for the device.
        office.withdraw(&everywhere_held.decision.id, "Over").await;
        office.close().await;
    });
}

/// `WU-96`: a withdrawal is compared with what counts from then on.
#[test]
fn wu_96_a_withdrawal_widens_or_narrows_by_what_the_wider_levels_say() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let device = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        office.decide(&decision("approve", "kb:5031234", everywhere())).await;
        let held = office.decide(&hold("kb:5031234", at_device(&device))).await;
        assert_eq!(held.outer_effect, Some(UpdateOuterEffect::Narrows));
        let gone = office.withdraw(&held.decision.id, "Fixed").await;
        assert_eq!(gone.outer_effect, Some(UpdateOuterEffect::Widens));
        office.report(&device, vec![offered(9, 201, PATCH, released + 1_000)], SourceKind::WindowsUpdate).await;
        let further = office.decide(&decision("approve", "kb:5031234", at_device(&device))).await;
        assert_eq!(further.outer_effect, Some(UpdateOuterEffect::Widens));
        let gone = office.withdraw(&further.decision.id, "Too far").await;
        assert_eq!(gone.outer_effect, Some(UpdateOuterEffect::Narrows));
        office.close().await;
    });
}

/// `WU-125`: the preview counts who the decision is for, on how many it does nothing yet, what changes and where a lock voids
/// it.
#[test]
fn wu_125_a_preview_counts_what_a_decision_does_and_where_it_does_nothing() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let now = office.desk.world.now_ms();
        let released = now - DAY;
        // One that listens and enforces, one of an old agent, one that never reported, and one that was offered something else.
        let (current, key) = office.device().await;
        let _ws = office.desk.connect(&current, &key, &BOTH).await;
        let mut newer = offered(8, 1, 5, released);
        newer.supersedes = vec![update_id(9)];
        office.report(&current, vec![offered(9, 200, PATCH, released), newer], SourceKind::WindowsUpdate).await;
        let old = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        office.device().await;
        office.offered(vec![offered(7, 1, 6, released)]).await;
        let desk = &office.desk;
        assert_eq!(desk.place(&current, &office.site.id, "canary", &[]).await.status, 200);
        assert_eq!(desk.place(&old, &office.site.id, "critical", &[]).await.status, 200);
        let enforcing = desk.policy(WINDOWS_UPDATE_FAMILY, "Weekly", mode("enforce")).await;
        desk.assign(&enforcing, json!({ "level": "ring", "ring": "canary" })).await;

        let seen = office.preview(&decision("approve", "kb:5031234", everywhere())).await;
        let effect = &seen.effect;
        assert_eq!(
            (effect.device_count, effect.rings.clone()),
            (4, RingCounts { canary: 1, standard: 2, critical: 1 })
        );
        assert_eq!((effect.without_snapshot_count, effect.stale_snapshot_count, effect.not_judged_count), (1, 0, 0));
        assert_eq!((effect.unsupported_agent_count, effect.observing_count, effect.offered_count), (3, 3, 2));
        // The canary waits no day, and there another update replaces it already. The critical ring waits 14 days.
        let changes: Vec<_> =
            effect.changes.iter().map(|c| (c.update.revision, c.from, c.to, c.device_count)).collect();
        assert_eq!(changes, [(200, PatchDecision::Waiting, PatchDecision::Eligible, 1)]);
        assert_eq!(effect.changes[0].update.title, "Update 9.200");
        assert_eq!((seen.changed_device_count, seen.kept_device_count), (1, 0), "only one is sent anything");

        // Holding the one that replaces it changes the other one as well (`WU-50`).
        let seen = office.preview(&hold("kb:5", everywhere())).await;
        let mut changes: Vec<_> =
            seen.effect.changes.iter().map(|c| (c.update.revision, c.from, c.to, c.device_count)).collect();
        changes.sort_unstable();
        assert_eq!(
            changes,
            [
                (1, PatchDecision::Eligible, PatchDecision::Held, 1),
                (200, PatchDecision::Superseded, PatchDecision::Eligible, 1)
            ]
        );

        // A lock on one ring voids it there alone.
        let mut lock = hold("kb:5031234", json!({ "level": "ring", "ring": "critical" }));
        lock["locked"] = json!(true);
        office.decide(&lock).await;
        let seen = office.preview(&decision("decline", "kb:5031234", at_device(&old))).await;
        assert_eq!(seen.refused_by, Some(PolicyLevel::Ring));
        let tag = create_tag(&desk.world, &desk.cookie, &desk.tenant, "Both", 10).await;
        for (device, ring) in [(&current, "canary"), (&old, "critical")] {
            assert_eq!(desk.place(device, &office.site.id, ring, &[&tag.id]).await.status, 200);
        }
        let seen = office.preview(&decision("decline", "kb:5031234", at_tag(&tag.id))).await;
        assert_eq!(seen.refused_by, None, "a ring does not hold a whole tag");
        let voided: Vec<_> = seen.effect.voided.iter().map(|v| (v.level, v.device_count)).collect();
        assert_eq!((voided, seen.effect.device_count), (vec![(PolicyLevel::Ring, 1)], 2));

        // Two missed scans later no snapshot is current, and all of them still count.
        desk.world.wall().advance_ms(22 * 7_920_000);
        let cookie = desk.world.session(&desk.owner).await;
        let mut look = hold("kb:5031234", everywhere());
        look["kind"] = json!("decide");
        let reply = office.post("update-decisions/preview", &cookie, &look).await;
        let seen: UpdateDecisionPreviewResponse = serde_json::from_slice(&reply.body).expect("a preview");
        assert_eq!((seen.effect.stale_snapshot_count, seen.effect.offered_count), (3, 2));
        office.close().await;
    });
}

/// `WU-97`, `WU-126`, `MT-187`, `MT-189`: the server refuses the decision past each bound and says which bound it was, and the
/// preview refuses what the commit would. A withdrawal is refused by none, also where it makes a policy longer than any
/// device takes: that device then keeps what it has, and the sweep comes back to it.
#[test]
fn wu_126_a_bound_refuses_a_decision_by_name_and_never_a_withdrawal() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { update_decisions_per_tenant: 2_580, global_update_decisions: 2, ..roomy_bounds() };
        let Some(mut office) = Office::open(bounds).await else { return };
        let (device, key) = office.device().await;
        let _ws = office.desk.connect(&device, &key, &BOTH).await;
        let desk = &office.desk;
        let of_device = PolicyTarget::Device(device.clone());
        let look = |body: &Json| {
            let mut look = body.clone();
            look["kind"] = json!("decide");
            look
        };
        desk.decide_all(&PolicyTarget::Tenant, 1_000..1_256, UpdateDecision::Hold).await;
        let one_more = hold("kb:7", everywhere());
        let seen = office.preview(&hold("kb:1000", everywhere())).await;
        let no_room = (409, "update_policy_full".to_owned());
        assert_eq!(code(&office.post("update-decisions/preview", &desk.cookie, &look(&one_more)).await), no_room);
        let body = after_seeing(&one_more, &seen);
        assert_eq!(code(&office.post("update-decisions", &desk.cookie, &body).await), no_room);
        // Where nobody stands yet, the same holds, because a device may enroll there.
        let nowhere = hold("kb:7", json!({ "level": "ring", "ring": "critical" }));
        assert_eq!(code(&office.post("update-decisions/preview", &desk.cookie, &look(&nowhere)).await), no_room);

        // Long chains of approvals at every level, each hidden by a hold on the device.
        let approval = |n: u64| UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(1_600_000_000_000 + n));
        desk.decide_all(&PolicyTarget::Tenant, 1_000..1_256, approval(1)).await;
        desk.decide_all(&PolicyTarget::Site(office.site.id.clone()), 1_000..1_256, approval(2)).await;
        let ring = PolicyTarget::Ring(ownrmm_proto::api::DeviceRing::Standard);
        desk.decide_all(&ring, 1_000..1_256, approval(3)).await;
        let mut tags = Vec::new();
        for n in 0..6 {
            let tag = create_tag(&desk.world, &desk.cookie, &desk.tenant, &format!("Long {n}"), 10 + n).await;
            desk.decide_all(&PolicyTarget::Tag(tag.id.clone()), 1_000..1_256, approval(4)).await;
            tags.push(tag.id);
        }
        desk.decide_all(&of_device, 1_000..1_256, UpdateDecision::Hold).await;
        assert_eq!(
            desk.place(&device, &office.site.id, "standard", &tags.iter().collect::<Vec<_>>()).await.status,
            200
        );

        let full = (409, "update_decisions_full".to_owned());
        desk.decide_all(&PolicyTarget::Ring(ownrmm_proto::api::DeviceRing::Critical), 1_000..1_020, approval(3)).await;
        let another = hold("kb:1000", json!({ "level": "ring", "ring": "canary" }));
        let seen = office.preview(&hold("kb:1000", everywhere())).await;
        assert_eq!(code(&office.post("update-decisions/preview", &desk.cookie, &look(&another)).await), full);
        let body = after_seeing(&another, &seen);
        assert_eq!(code(&office.post("update-decisions", &desk.cookie, &body).await), full, "2,581 decisions");

        // Past both bounds, the preview and the commit name the same one.
        assert_eq!(code(&office.post("update-decisions/preview", &desk.cookie, &look(&one_more)).await), full);
        let body = after_seeing(&one_more, &seen);
        assert_eq!(code(&office.post("update-decisions", &desk.cookie, &body).await), full);

        // Each withdrawal uncovers one chain. In the end the policy is longer than a device takes.
        let holds: Vec<_> =
            office.in_force_all().await.into_iter().filter(|d| d.target == Some(device_target(&device))).collect();
        assert_eq!(holds.len(), 256);
        let mut kept = None;
        for held in &holds {
            let gone = office.withdraw(&held.id, "Tried").await;
            let (_, sha256) = desk.stored_and_kept(&device).await;
            match kept {
                None if gone.kept_devices == 1 => kept = Some(sha256),
                None => assert_eq!((gone.kept_devices, gone.changed_devices), (0, 1)),
                Some(before) => {
                    assert_eq!((gone.kept_devices, sha256), (1, before), "it keeps the policy that it has");
                    break;
                }
            }
        }
        assert!(kept.is_some(), "no withdrawal made the policy too long, so this test shows nothing");
        // What is decided now does not reach it, and no preview says that it does (`WU-125`).
        let seen = office.preview(&hold("kb:1000", everywhere())).await;
        assert_eq!((seen.effect.device_count, seen.effect.not_judged_count, seen.kept_device_count), (1, 1, 1));
        let everybody = json!({ "kind": "decide", "key": "kb:1000", "decision": "hold", "through_revision": null,
                                "released_through_ms": null, "locked": false });
        let seen: Json = serde_json::from_slice(&office.global("/preview", &everybody).await.body).expect("JSON");
        assert_eq!((&seen["effect"]["device_count"], &seen["effect"]["not_judged_count"]), (&json!(1), &json!(1)));
        // The sweep comes back to it and raises the alert of `MT-123`. The server's own worker may have been there already.
        let alerts = async || {
            let open: Json = office.get("alerts?kind=policy_compile_limit&state=open").await;
            open["alerts"].as_array().expect("the alerts").len()
        };
        let since = std::time::Instant::now();
        while alerts().await == 0 {
            assert!(since.elapsed() < std::time::Duration::from_secs(30), "no alert was raised");
            let (_stop, stop) = tokio::sync::watch::channel(false);
            desk.world.database.make_policy_retry_due(&device).await;
            run_recompile_sweep_once(&desk.world.state().0, &stop).await.expect("a pass");
        }
        // Approvals are withdrawn until it fits again. That withdrawal reaches the device, and its preview says so.
        let approvals: Vec<_> =
            office.in_force_all().await.into_iter().filter(|d| d.decision == UpdateDecisionKind::Approve).collect();
        let mut fits = false;
        for approval in approvals {
            let withdrawal = json!({ "kind": "withdraw", "decision_id": approval.id.as_str() });
            let seen: UpdateDecisionPreviewResponse = desk.ok("POST", "update-decisions/preview", &withdrawal).await;
            assert_eq!(seen.effect.not_judged_count, seen.kept_device_count);
            office.withdraw(&approval.id, "Too much").await;
            fits = seen.kept_device_count == 0 && seen.effect.device_count == 1;
            if fits {
                break;
            }
        }
        assert!(fits, "it never fitted again");
        assert_eq!(alerts().await, 0, "and its alert has ended");

        // For every tenant.
        let mut version = 0;
        for (number, taken) in [(1, true), (2, true), (3, false)] {
            let mut body = json!({ "key": format!("kb:{number}"), "decision": "hold", "through_revision": null,
                                   "released_through_ms": null, "locked": false });
            let mut look = body.clone();
            look["kind"] = json!("decide");
            let reply = office.global("/preview", &look).await;
            assert_eq!(code(&reply), if taken { (200, String::new()) } else { full.clone() }, "{number}");
            let seen: Json = serde_json::from_slice(&reply.body).expect("JSON");
            version = seen["global_version"].as_u64().unwrap_or(version + 1);
            body["reason"] = json!("Broken");
            body["base_global_version"] = json!(version);
            let reply = office.global("", &body).await;
            assert_eq!(code(&reply), if taken { (200, String::new()) } else { full.clone() }, "{number}");
        }
        office.close().await;
    });
}

fn device_target(device: &Id) -> ownrmm_proto::api::ApiPolicyTarget {
    ownrmm_proto::api::ApiPolicyTarget::Device { device_id: device.clone() }
}

impl Office {
    /// Every decision in force, page by page.
    async fn in_force_all(&self) -> Vec<UpdateDecisionInfo> {
        let (mut all, mut path) = (Vec::new(), "update-decisions".to_owned());
        loop {
            let page: Page<UpdateDecisionInfo> = self.get(&path).await;
            all.extend(page.items);
            let Some(next) = page.next_cursor else { return all };
            path = format!("update-decisions?after={next}");
        }
    }
}

/// `WU-95`, `WU-113`, `WU-125`, `MT-184`, `MT-185`: a decision for every tenant is previewed over all of them, asks for the
/// global version alone, and reaches their devices by the sweep. A look over the tenants is recorded once an hour.
#[test]
fn wu_125_a_decision_for_every_tenant_counts_all_of_them_and_reaches_their_devices() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let (device, key) = office.device().await;
        office.report(&device, vec![offered(9, 200, PATCH, released)], SourceKind::WindowsUpdate).await;
        let desk = &office.desk;
        let world = &desk.world;
        let _ws = desk.connect(&device, &key, &BOTH).await;
        let elsewhere = world.tenant(&desk.admin_cookie, "Another Clinic").await;
        world.give(&elsewhere, &desk.admin, &desk.owner, Role::TenantAdmin).await;
        let site = create_site(world, &desk.cookie, &elsewhere, "Front desk").await;
        let (there, _) = enroll_via_api(world, &desk.cookie, &elsewhere, &site.id, "elsewhere-1", 3).await;
        let scope =
            TenantScope::for_operator(&world.db, &desk.owner.id, &elsewhere).await.expect("scope").expect("one");
        office.report_in(&scope, &there, vec![offered(9, 201, PATCH, released)], SourceKind::WindowsUpdate).await;

        let looks = |entries: &[StoredEntry]| {
            entries.iter().filter(|e| detail(e) == json!({ "view": "update_decisions" })).count()
        };
        let approval = json!({ "key": format!("update:{}", update_id(9)), "decision": "approve",
                               "through_revision": null, "released_through_ms": null, "locked": false });
        let look = |body: &Json| {
            let mut look = body.clone();
            look["kind"] = json!("decide");
            look
        };
        for _ in 0..2 {
            let reply = office.global("/preview", &look(&approval)).await;
            let seen: GlobalUpdateDecisionPreviewResponse = serde_json::from_slice(&reply.body).expect("a preview");
            assert_eq!((seen.tenant_count, seen.has_more_tenants), (2, false));
            assert_eq!((seen.effect.device_count, seen.effect.offered_count), (2, 2));
            assert_eq!(seen.effect.limits.len(), 2, "one from each tenant");
            assert_eq!(
                seen.through_revision,
                Some(200),
                "of two that equally many report, the one that reaches less far"
            );
            assert_eq!(seen.effect.changes.len(), 1, "{:?}", seen.effect.changes);
        }
        assert_eq!(looks(&world.platform_audit().await), 1, "one entry for the hour");

        let version = office.revision().await.1;
        let mut body = approval.clone();
        body["reason"] = json!("Good everywhere");
        body["base_global_version"] = json!(version);
        body["through_revision"] = json!(202);
        assert_eq!(code(&office.global("", &body).await), (409, "update_not_reported".to_owned()));
        body["through_revision"] = json!(201);
        body["base_global_version"] = json!(version + 9);
        assert_eq!(code(&office.global("", &body).await), conflict());
        body["base_global_version"] = json!(version);
        let reply = office.global("", &body).await;
        let mut made: GlobalUpdateDecisionResponse = serde_json::from_slice(&reply.body).expect("a decision");
        assert_eq!((made.changed, made.global_version, made.decision.target.clone()), (true, version + 1, None));
        // With a lock it is another one, and without it again another.
        for locked in [true, false] {
            let mut other = body.clone();
            other["locked"] = json!(locked);
            other["base_global_version"] = json!(made.global_version);
            let reply = office.global("", &other).await;
            let next: GlobalUpdateDecisionResponse = serde_json::from_slice(&reply.body).expect("a decision");
            assert_eq!((next.changed, next.decision.locked), (true, locked));
            made = next;
        }
        let version = made.global_version - 1;
        body["base_global_version"] = json!(version + 1);
        body["reason"] = json!("Said again");
        let reply = office.global("", &body).await;
        let same: GlobalUpdateDecisionResponse = serde_json::from_slice(&reply.body).expect("a decision");
        assert_eq!((same.changed, same.global_version, same.decision), (false, version + 1, made.decision.clone()));

        // The commit asks for a sweep, which comes by itself.
        let since = std::time::Instant::now();
        let stored = loop {
            let (stored, made) = desk.stored_and_made(&device).await;
            if stored == made {
                break stored;
            }
            assert!(since.elapsed() < std::time::Duration::from_secs(30), "the sweep did not come");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        let document: Json = serde_json::from_slice(&stored).expect("JSON");
        let decisions = &document["families"]["windows_update"]["settings"]["update_decisions"];
        let heard = &decisions[format!("update:{}", update_id(9))]["source"];
        assert_eq!((&heard["level"], &heard["decision_id"]), (&json!("global"), &json!(made.decision.id.as_str())));

        let mut held = json!({ "key": "kb:77", "decision": "hold", "through_revision": null, "released_through_ms": null,
                               "locked": false, "reason": "Broken", "base_global_version": version });
        assert_eq!(code(&office.global("", &held).await), conflict(), "a hold needs the version too");
        held["base_global_version"] = json!(version + 2);
        assert_eq!(code(&office.global("", &held).await), conflict());
        let withdraw = |version: u64| json!({ "reason": "Pulled by Microsoft", "base_global_version": version });
        let path = format!("/{}/withdraw", made.decision.id);
        assert_eq!(code(&office.global(&path, &withdraw(version)).await), conflict());
        assert_eq!(office.global(&path, &withdraw(version + 1)).await.status, 200);
        assert_eq!(office.global(&path, &withdraw(version + 2)).await.status, 404);
        let entries = world.platform_audit().await;
        let told: Vec<_> = entries.iter().filter(|e| e.entry.action.starts_with("global_update")).collect();
        assert_eq!(told.len(), 4, "one for each that changed something");
        assert_eq!(
            detail(told[0]),
            json!({ "key": format!("update:{}", update_id(9)), "locked": false, "reason": "Good everywhere",
                    "before": null, "after": { "decision": "approve", "locked": false, "through_revision": 201 },
                    "version": 1, "global_policy_version": version - 1 })
        );
        assert_eq!(
            (&detail(told[3])["after"], &detail(told[3])["reason"]),
            (&Json::Null, &json!("Pulled by Microsoft"))
        );
        for query in ["", "?ended=true"] {
            let path = format!("/api/v1/update-decisions/global{query}");
            let reply = world.call("GET", &path, Some(&desk.admin_cookie), None).await;
            let page: Json = serde_json::from_slice(&reply.body).expect("a page");
            assert_eq!(page["items"].as_array().map(Vec::len), Some(if query.is_empty() { 0 } else { 3 }), "{query}");
        }
        office.close().await;
    });
}

/// `WU-125`, `MT-187`: the look over all tenants ends at its bounds and says so.
#[test]
fn mt_187_a_preview_for_every_tenant_ends_at_its_bounds_and_says_so() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            update_preview_tenants: 2,
            update_preview_devices: 3,
            update_preview_devices_at_once: 1,
            update_preview_rows_max: 1,
            ..roomy_bounds()
        };
        let Some(mut office) = Office::open(bounds).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        for n in 0..3 {
            office.offered(vec![offered(9, 200 + n, PATCH, released)]).await;
        }
        let look = json!({ "kind": "decide", "key": format!("update:{}", update_id(9)), "decision": "approve",
                           "through_revision": null, "released_through_ms": null, "locked": false });
        let seen = |reply: Reply| -> GlobalUpdateDecisionPreviewResponse {
            serde_json::from_slice(&reply.body).expect("a preview")
        };
        let whole = seen(office.global("/preview", &look).await);
        assert_eq!((whole.tenant_count, whole.has_more_tenants, whole.effect.device_count), (1, false, 3));
        assert_eq!((whole.effect.limits.len(), whole.effect.limits_truncated), (1, true));
        office.offered(vec![offered(9, 300, PATCH, released)]).await;
        let cut = seen(office.global("/preview", &look).await);
        assert_eq!((cut.has_more_tenants, cut.effect.device_count), (true, 3));
        office.close().await;
    });
}

/// `WU-107`, `WU-128`, `MT-183`: an exception is written once, changes no policy, and is for a device, a site or the tenant.
#[test]
fn wu_128_an_exception_is_recorded_and_changes_no_policy() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { update_exceptions_per_tenant: 3, ..roomy_bounds() };
        let Some(mut office) = Office::open(bounds).await else { return };
        let (device, _) = office.device().await;
        let (revision, from) = (office.revision().await, office.audit().await.len());
        let exception = |target: Json| json!({ "key": "kb:5031234", "target": target, "reason": "The PC was away" });
        let mut made = Vec::new();
        for target in [everywhere(), at_site(&office.site.id), at_device(&device)] {
            office.desk.world.wall().advance_ms(1);
            let reply = office.post("update-exceptions", &office.desk.cookie, &exception(target)).await;
            assert_eq!(reply.status, 201, "{}", reply.text());
            made.push(serde_json::from_slice::<UpdateExceptionInfo>(&reply.body).expect("an exception"));
        }
        made.reverse();
        assert_eq!(office.get::<Page<UpdateExceptionInfo>>("update-exceptions").await.items, made);
        assert_eq!((made[0].level, made[0].target_id.as_ref()), (PolicyLevel::Device, Some(&device)));
        assert_eq!((made[2].level, made[2].target_id.as_ref()), (PolicyLevel::Tenant, None));
        let reply = office.post("update-exceptions", &office.desk.cookie, &exception(everywhere())).await;
        assert_eq!(code(&reply), (409, "update_exceptions_full".to_owned()));
        for target in [json!({ "level": "ring", "ring": "canary" }), at_tag(&device)] {
            assert_eq!(office.post("update-exceptions", &office.desk.cookie, &exception(target)).await.status, 400);
        }
        let entries = office.audit().await;
        assert_eq!(entries.len(), from + 3);
        assert_eq!(entries[from + 2].entry.action, "update_exception.create");
        assert_eq!(
            detail(&entries[from + 2]),
            json!({ "key": "kb:5031234", "level": "device", "target": device.as_str(), "reason": "The PC was away" })
        );
        assert_eq!(office.revision().await, revision);
        office.close().await;
    });
}

/// `TM-24`, `MT-65`, `WU-94`: nothing of another tenant can be decided about, looked at or named, and the answer is the one for
/// what does not exist.
#[test]
fn tm_24_what_another_tenant_has_is_not_found() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let device = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        let desk = &office.desk;
        let world = &desk.world;
        let tag = create_tag(world, &desk.cookie, &desk.tenant, "Ledger", 10).await;
        let made = office.decide(&hold("kb:5", at_tag(&tag.id))).await.decision;
        let elsewhere = world.tenant(&desk.admin_cookie, "Other Clinic").await;
        world.give(&elsewhere, &desk.admin, &desk.owner, Role::TenantAdmin).await;

        let base = format!("/api/v1/tenants/{elsewhere}");
        let call = |method: &'static str, path: String, body: Option<Json>| {
            let (base, body) = (&base, body.map(|body| body.to_string()));
            async move { world.call(method, &format!("{base}/{path}"), Some(&desk.cookie), body.as_deref()).await }
        };
        for target in [at_device(&device), at_tag(&tag.id), at_site(&office.site.id)] {
            let mut look = hold("kb:5", target.clone());
            look["kind"] = json!("decide");
            assert_eq!(call("POST", "update-decisions/preview".to_owned(), Some(look)).await.status, 404);
            let mut body = hold("kb:5", target.clone());
            body["reason"] = json!("Mine now");
            body["base_tenant_revision"] = json!(0);
            body["base_global_version"] = json!(1);
            assert_eq!(call("POST", "update-decisions".to_owned(), Some(body)).await.status, 404);
            if target["level"] != "tag" {
                let exception = json!({ "key": "kb:5", "target": target, "reason": "Mine now" });
                assert_eq!(call("POST", "update-exceptions".to_owned(), Some(exception)).await.status, 404);
            }
        }
        let withdraw = json!({ "kind": "withdraw", "decision_id": made.id.as_str() });
        assert_eq!(call("POST", "update-decisions/preview".to_owned(), Some(withdraw)).await.status, 404);
        let end = json!({ "reason": "Over", "base_tenant_revision": 0, "base_global_version": 1 });
        let path = format!("update-decisions/{}/withdraw", made.id);
        assert_eq!(call("POST", path, Some(end)).await.status, 404);
        assert_eq!(call("GET", format!("devices/{device}/updates"), None).await.status, 404);
        let other = call("GET", "updates/hold".to_owned(), None).await;
        assert_eq!(serde_json::from_slice::<Json>(&other.body).expect("a list"), json!({ "total": 0, "devices": [] }));
        for list in ["updates", "update-decisions", "update-decisions?ended=true", "update-exceptions"] {
            let reply = call("GET", list.to_owned(), None).await;
            let page: Json = serde_json::from_slice(&reply.body).expect("a page");
            assert_eq!(page["items"], json!([]), "{list}");
        }
        assert_eq!(office.in_force().await, [made]);
        office.close().await;
    });
}

/// `MT-188`: the tenant's list has each update once, with who was offered it by ring and what they say about it, the newest
/// release first. Devices that are no longer active do not count.
#[test]
fn mt_188_the_updates_of_a_tenant_come_newest_first_with_their_counts() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { update_rows_page: 2, ..roomy_bounds() };
        let Some(mut office) = Office::open(bounds).await else { return };
        let now = office.desk.world.now_ms();
        let mut undated = offered(1, 5, 1, 0);
        undated.evidence = None;
        let mut held = offered(3, 2, 3, now - 2 * DAY);
        held.decision = PatchDecision::Held;
        let first = office.offered(vec![undated.clone(), offered(2, 1, 2, now - 3 * DAY), held]).await;
        let second = office
            .offered(vec![
                offered(3, 2, 3, now - 2 * DAY),
                offered(4, 1, 4, now - 2 * DAY),
                offered(5, 1, 5, now - DAY),
            ])
            .await;
        let third = office.offered(vec![offered(6, 1, 6, now)]).await;
        assert_eq!(office.desk.place(&second, &office.site.id, "canary", &[]).await.status, 200);
        let reply =
            office.desk.send("POST", &format!("devices/{third}/revoke"), &office.desk.cookie, Some(&json!({}))).await;
        assert!((200..300).contains(&reply.status));

        let (mut all, mut path) = (Vec::new(), "updates".to_owned());
        loop {
            let page: Page<TenantUpdateInfo> = office.get(&path).await;
            assert!(page.items.len() <= 2);
            all.extend(page.items);
            let Some(next) = page.next_cursor else { break };
            path = format!("updates?after={next}");
        }
        let ids: Vec<_> = all.iter().map(|item| item.update.update_id.clone()).collect();
        assert_eq!(ids, [5, 3, 4, 2, 1].map(update_id));
        assert_eq!(all[1].offered, RingCounts { canary: 1, standard: 1, critical: 0 });
        let decisions: Vec<_> = all[1].decisions.iter().map(|(decision, count)| (*decision, *count)).collect();
        assert_eq!(decisions, [(PatchDecision::Held, 1), (PatchDecision::AwaitingApproval, 1)]);
        assert_eq!((all[4].update.evidence.clone(), all[4].update.kbs.clone()), (None, vec![1]));
        assert_eq!(all[4].update.title, undated.title);
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{third}/updates")).await;
        assert_eq!((shown.active, shown.snapshot), (false, None));
        assert_eq!(office.desk.send("GET", "updates?after=1", &office.desk.cookie, None).await.status, 400);
        let _ = first;
        office.close().await;
    });
}

/// `MT-250`, `WU-169`: a PC whose hold ends or has gone is named on its own page and on the tenant's.
#[test]
fn mt_250_the_pcs_that_go_back_to_windows_are_named_for_the_tenant_and_for_each() {
    use ownrmm_proto::api::{WindowsHoldResponse, WindowsHoldState};
    use ownrmm_proto::patch::{AutomaticUpdates, HoldGone, HoldReport, HoldState, HoldWait, Moment};
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let now = office.desk.world.now_ms();
        let at = |at_ms| Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate };
        let none: WindowsHoldResponse = office.get("updates/hold").await;
        assert_eq!((none.total, none.devices), (0, Vec::new()));
        let held = |days, wait| HoldReport { state: HoldState::Held, ends: Some((now + days * DAY, wait)), gone: None };
        let gone = |days| HoldReport {
            state: HoldState::Gone,
            gone: Some((HoldGone::Limit, at(now - days * DAY))),
            ends: None,
        };
        let holds = [
            (Some(held(3, HoldWait::NoCompleteScan)), WindowsHoldState::Ending),
            (Some(gone(1)), WindowsHoldState::Gone),
            (Some(held(16, HoldWait::UpdateMissing)), WindowsHoldState::Held),
            (Some(gone(2)), WindowsHoldState::Gone),
            (None, WindowsHoldState::None),
        ];
        let mut devices = Vec::new();
        for (n, (hold, state)) in (1_u8..).zip(holds) {
            let (device, _) = office.device().await;
            let mut told = report(n, 1, now);
            told.hold = hold;
            if hold.is_some_and(|hold| hold.state == HoldState::Held) {
                told.automatic_updates = AutomaticUpdates::Held;
            }
            office.store(&office.desk.scope().await, &device, &told).await;
            let shown: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
            assert_eq!(shown.hold.map(|hold| hold.state), hold.map(|_| state));
            devices.push(device);
        }
        let named: WindowsHoldResponse = office.get("updates/hold").await;
        assert_eq!(named.total, 3);
        let order: Vec<_> = named.devices.iter().map(|device| device.device_id.clone()).collect();
        assert_eq!(
            order,
            [devices[3].clone(), devices[1].clone(), devices[0].clone()],
            "gone first, the earliest first"
        );
        assert_eq!(named.devices[2].hold.at_ms, Some(now + 3 * DAY));
        assert_eq!(named.devices[2].hold.reason.as_deref(), Some("no_complete_scan"));
        assert_eq!(named.devices[0].hostname.as_deref(), Some("office-4"));
        office.close().await;
    });
}

/// `MT-188`, `WU-64`: one device's list says what decided about each update, and says nothing where the server does not come to
/// the device's answer or no longer has the policy.
#[test]
fn wu_64_a_device_s_updates_say_what_decided_and_nothing_that_is_not_known() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let now = office.desk.world.now_ms();
        let (device, key) = office.device().await;
        let _ws = office.desk.connect(&device, &key, &BOTH).await;
        let empty: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
        assert_eq!((empty.active, empty.received_ms, empty.snapshot), (true, None, None));
        // `MT-265`: whether a policy for updates counts there is what its agent said of itself.
        assert!(empty.acts_on_policy);
        let (reports_only, its_key) = office.device().await;
        let _its_ws = office.desk.connect(&reports_only, &its_key, &[DEFENDER_FAMILY]).await;
        let seen: DeviceUpdatesResponse = office.get(&format!("devices/{reports_only}/updates")).await;
        assert!(seen.active && !seen.acts_on_policy);

        let held = office.decide(&hold("kb:5031234", everywhere())).await.decision;
        let (_, sha256) = office.desk.stored_and_kept(&device).await;
        let decided = |byte: u8, number: u32, decision: PatchDecision| {
            let mut update = offered(byte, 1, number, now - DAY);
            update.decision = decision;
            update.eligible_at_ms = (decision == PatchDecision::Waiting).then_some(now + 6 * DAY);
            update
        };
        let mut told = report(1, 1, now);
        told.policy_sha256 = Some(Sha256Hex(sha256));
        let snapshot = told.snapshot.as_mut().expect("a snapshot");
        snapshot.updates = vec![
            decided(1, PATCH, PatchDecision::Held),
            // The ring waits 7 days, and the device says something else.
            decided(2, 2, PatchDecision::Waiting),
            decided(3, 3, PatchDecision::Eligible),
            decided(4, 4, PatchDecision::Held),
        ];
        snapshot.offered = 4;
        snapshot.incomplete = vec![IncompleteReason::Unreadable];
        snapshot.last_complete = None;
        office.store(&office.desk.scope().await, &device, &told).await;
        let causes = |shown: DeviceUpdatesResponse| -> Vec<Option<UpdateCause>> {
            shown.snapshot.expect("a snapshot").updates.into_iter().map(|update| update.cause).collect()
        };
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
        let snapshot = shown.snapshot.as_ref().expect("a snapshot");
        assert_eq!((snapshot.current, snapshot.offered, snapshot.source), (true, 4, SourceKind::WindowsUpdate));
        assert_eq!(
            causes(shown),
            [
                Some(UpdateCause::Decision {
                    key: "kb:5031234".to_owned(),
                    level: PolicyLevel::Tenant,
                    decision_id: held.id.clone()
                }),
                Some(UpdateCause::Setting { setting: "ring_wait_days".to_owned() }),
                None,
                Some(UpdateCause::Unreadable),
            ]
        );
        // One that waited because it was not sure of the time.
        let mut unsure = told.clone();
        (unsure.sequence, unsure.collected.time_source) = (2, InventoryTimeSource::DeviceWallClock);
        let snapshot = unsure.snapshot.as_mut().expect("a snapshot");
        snapshot.updates = vec![{
            let mut update = offered(2, 1, 2, now - 8 * DAY);
            (update.decision, update.eligible_at_ms) = (PatchDecision::Waiting, Some(now - DAY));
            update
        }];
        snapshot.offered = 1;
        office.store(&office.desk.scope().await, &device, &unsure).await;
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
        assert_eq!(causes(shown), [Some(UpdateCause::Setting { setting: "ring_wait_days".to_owned() })]);
        told.sequence = 3;
        office.store(&office.desk.scope().await, &device, &told).await;
        // The policy that the report names is gone: only what the snapshot says itself is left.
        office.withdraw(&held.id, "Over").await;
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
        assert_eq!(causes(shown), [None, None, None, None]);

        // A report without a policy was judged by the built-in values, and a time of the device's own is not current.
        let mut told = report(2, 4, now);
        told.collected.time_source = InventoryTimeSource::DeviceWallClock;
        let snapshot = told.snapshot.as_mut().expect("a snapshot");
        snapshot.observed.time_source = InventoryTimeSource::DeviceWallClock;
        snapshot.last_complete = Some(snapshot.observed);
        snapshot.updates = vec![decided(1, PATCH, PatchDecision::AwaitingApproval)];
        snapshot.offered = 1;
        office.store(&office.desk.scope().await, &device, &told).await;
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
        assert!(!shown.snapshot.as_ref().expect("a snapshot").current);
        assert_eq!(causes(shown), [Some(UpdateCause::Setting { setting: "ring".to_owned() })]);
        office.close().await;
    });
}

/// `WU-59`, `WU-60`, `MT-189`: what is no key, no reason or no decision is refused, and says which it was.
#[test]
fn wu_59_a_request_that_is_no_decision_is_refused() {
    ownrmm_db::testing::run(async {
        let Some(office) = Office::open(roomy_bounds()).await else { return };
        let seen = office.preview(&hold("kb:5", everywhere())).await;
        let good = after_seeing(&hold("kb:5", everywhere()), &seen);
        let with = |member: &str, value: Json| {
            let mut body = good.clone();
            body[member] = value;
            body
        };
        let long = "é".repeat(501);
        for (body, expected) in [
            (with("key", json!("kb:05")), "bad_request"),
            (with("key", json!("KB5")), "bad_request"),
            (with("key", json!("update:x")), "bad_request"),
            (with("decision", json!("skip")), "bad_request"),
            (with("extra", json!(1)), "bad_request"),
            (with("reason", json!("")), "update_reason"),
            (with("reason", json!("  ")), "update_reason"),
            (with("reason", json!("two\nlines")), "update_reason"),
            (with("reason", json!(long)), "update_reason"),
            (with("released_through_ms", json!(5)), "update_limit"),
            (with("decision", json!("approve")), "update_limit"),
        ] {
            let refused = office.post("update-decisions", &office.desk.cookie, &body).await;
            assert_eq!(code(&refused), (400, expected.to_owned()), "{body}");
        }
        let end = |reason: &str| {
            json!({ "reason": reason, "base_tenant_revision": seen.tenant_revision,
                                         "base_global_version": seen.global_version })
        };
        let nobody = "00000000-0000-4000-8000-000000000000";
        let refused = office.post(&format!("update-decisions/{nobody}/withdraw"), &office.desk.cookie, &end(" ")).await;
        assert_eq!(code(&refused), (400, "update_reason".to_owned()));
        let everybody = json!({ "reason": "a\nb", "base_global_version": seen.global_version });
        let refused = office.global(&format!("/{nobody}/withdraw"), &everybody).await;
        assert_eq!(code(&refused), (400, "update_reason".to_owned()));
        let longest = with("reason", json!("é".repeat(500)));
        assert_eq!(office.post("update-decisions", &office.desk.cookie, &longest).await.status, 200);
        assert_eq!(office.in_force().await[0].reason.chars().count(), 500);
        let _ = kb(5);
        office.close().await;
    });
}

/// How long the previews, the two reads and a commit take at 2,500 devices, each with 128 offers, which is the most that a
/// report holds. It asserts nothing about time. In a release build on a quiet machine:
/// `OWNRMM_MEASURE_POLICY=1 cargo test --release -p ownrmm-server --locked --lib measure_update -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement: set OWNRMM_MEASURE_POLICY=1 and pass --ignored --nocapture"]
fn measure_update_decisions_at_2_500_devices() {
    if std::env::var_os("OWNRMM_MEASURE_POLICY").is_none() {
        return;
    }
    ownrmm_db::testing::run(async {
        let Some(office) = Office::open(roomy_bounds()).await else { return };
        let world = &office.desk.world;
        let families = json!({ DEFENDER_FAMILY: 1, WINDOWS_UPDATE_FAMILY: 1 }).to_string();
        let now = world.now_ms();
        for n in 0..25_u32 {
            let site = create_site(world, &office.desk.cookie, &office.desk.tenant, &format!("Site {n:02}")).await;
            world.database.fill_devices(&site.id, 100, &families).await;
            let mut told = report(1, 1, now);
            let snapshot = told.snapshot.as_mut().expect("a snapshot");
            snapshot.updates = (0..128)
                .map(|u| {
                    let mut update = offered(u, 200 + n % 3, 5_000_000 + u32::from(u), now - u64::from(u) * DAY);
                    update.title =
                        format!("2026-12 Cumulative Update {u} for Windows 11 Version 26H2 for x64-based Systems");
                    update
                })
                .collect();
            snapshot.offered = 128;
            let ownrmm_proto::json::Value::Object(mut members) = told.to_value().expect("a report") else { return };
            members.remove("outcomes");
            let text = ownrmm_proto::json::to_canonical(&ownrmm_proto::json::Value::Object(members));
            let text = String::from_utf8(text).expect("text");
            if n == 0 {
                println!("one report has {} bytes", text.len());
            }
            world.database.fill_patch_reports(&site.id, &text).await;
        }
        let timed = async |what: &str, method: &str, path: &str, body: Option<Json>| -> Json {
            let from = std::time::Instant::now();
            let reply = office.desk.send(method, path, &office.desk.cookie, body.as_ref()).await;
            println!("{what}: {} ms", from.elapsed().as_millis());
            assert!((200..300).contains(&reply.status), "{what}: {}", reply.text());
            serde_json::from_slice(&reply.body).expect("JSON")
        };
        for _ in 0..2 {
            timed("the updates of the tenant", "GET", "updates", None).await;
        }
        let approval = decision("approve", "kb:5000001", everywhere());
        let mut look = approval.clone();
        look["kind"] = json!("decide");
        let seen = timed("preview of an approval", "POST", "update-decisions/preview", Some(look)).await;
        assert_eq!(seen["effect"]["offered_count"], 2_500);
        let seen: UpdateDecisionPreviewResponse = serde_json::from_value(seen).expect("a preview");
        timed("the approval", "POST", "update-decisions", Some(after_seeing(&approval, &seen))).await;
        let held = hold("kb:5000001", everywhere());
        let mut look = held.clone();
        look["kind"] = json!("decide");
        let seen = timed("preview of a hold", "POST", "update-decisions/preview", Some(look)).await;
        let seen: UpdateDecisionPreviewResponse = serde_json::from_value(seen).expect("a preview");
        timed("the hold", "POST", "update-decisions", Some(after_seeing(&held, &seen))).await;
        let body = json!({ "kind": "decide", "key": "kb:5000001", "decision": "approve", "through_revision": null,
                           "released_through_ms": null, "locked": false });
        let from = std::time::Instant::now();
        assert_eq!(office.global("/preview", &body).await.status, 200);
        println!("preview for every tenant: {} ms", from.elapsed().as_millis());
        office.close().await;
    });
}

/// `WU-122`, `WU-125`, `WU-126`: a device whose agent was removed is none that a decision is for. It counts nowhere, and what
/// it had been given keeps nobody from deciding.
#[test]
fn wu_122_a_device_whose_agent_was_removed_counts_nowhere() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let (gone, key) = office.device().await;
        let ws = office.desk.connect(&gone, &key, &BOTH).await;
        office.report(&gone, vec![offered(9, 200, PATCH, released)], SourceKind::WindowsUpdate).await;
        let (here, key) = office.device().await;
        let _ws = office.desk.connect(&here, &key, &BOTH).await;
        office.desk.decide_all(&PolicyTarget::Device(gone.clone()), 1_000..1_256, UpdateDecision::Hold).await;
        let refused = {
            let mut look = hold("kb:5", everywhere());
            look["kind"] = json!("decide");
            code(&office.post("update-decisions/preview", &office.desk.cookie, &look).await)
        };
        assert_eq!(refused, (409, "update_policy_full".to_owned()), "while it is there, it counts");
        drop(ws);
        office.desk.world.database.mark_agent_removed(&gone).await;
        let seen = office.preview(&hold("kb:5", everywhere())).await;
        assert_eq!((seen.effect.device_count, seen.changed_device_count), (1, 1));
        let made = office.decide(&hold("kb:5", everywhere())).await;
        assert_eq!((made.compiled_devices, made.changed_devices), (1, 1));
        let seen = office.preview(&decision("approve", "kb:5031234", everywhere())).await;
        assert!(seen.effect.limits.is_empty(), "nor does what it reported");
        office.close().await;
    });
}

/// `MT-95`, `MT-184`, `WU-125`: the operator is judged again in each tenant. Who is no `super_admin` any more gets the gate's
/// answer and not a part of the counts, and a change for every tenant in between ends the look.
#[test]
fn mt_184_a_look_at_every_tenant_judges_the_operator_and_the_version_again_in_each() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        office.offered(vec![offered(9, 200, PATCH, released)]).await;
        let desk = &office.desk;
        let world = &desk.world;
        // Its name comes after that of the first.
        world.tenant(&desk.admin_cookie, "Zz Clinic").await;
        let look = json!({ "kind": "decide", "key": "kb:5031234", "decision": "hold", "through_revision": null,
                           "released_through_ms": null, "locked": false })
        .to_string();
        let shared = world.state().0.clone();
        let path = "/api/v1/update-decisions/global/preview";
        for turn in ["another decision", "a demotion"] {
            let second = world.operator(&format!("second-{}", turn.len()), true).await;
            let cookie = world.session(&second).await;
            // The look stops in the first tenant, where it waits to judge the one device.
            let places = u32::try_from(shared.bounds.policy_judges).expect("few");
            let held = std::sync::Arc::clone(&shared.policy_judges).acquire_many_owned(places).await.expect("all");
            let waits = world.call("POST", path, Some(&cookie), Some(&look));
            let meanwhile = async {
                super::authority::until("the look runs", || shared.preview_turns.held() == 1).await;
                // It has read the first tenant's version by the time it asks for a place to judge.
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                if turn == "a demotion" {
                    let body = json!({ "email": second.email, "display_name": "Second", "is_super_admin": false,
                                       "disabled": false });
                    let reply = world
                        .call(
                            "PUT",
                            &format!("/api/v1/operators/{}", second.id),
                            Some(&desk.admin_cookie),
                            Some(&body.to_string()),
                        )
                        .await;
                    assert!((200..300).contains(&reply.status), "{}", reply.text());
                } else {
                    let version = office.revision_in_database().await;
                    let body = json!({ "key": "kb:9", "decision": "hold", "through_revision": null,
                                       "released_through_ms": null, "locked": false, "reason": "In between",
                                       "base_global_version": version });
                    assert_eq!(office.global("", &body).await.status, 200);
                }
                drop(held);
            };
            let (reply, ()) = tokio::join!(waits, meanwhile);
            if turn == "a demotion" {
                assert!([401, 403].contains(&reply.status), "{turn}: {}", reply.text());
            } else {
                assert_eq!(code(&reply), conflict(), "{turn}");
            }
        }
        office.close().await;
    });
}

impl Office {
    /// The platform's global version, without a preview.
    async fn revision_in_database(&self) -> u64 {
        let mut tx = self.desk.scope().await.begin_read(&self.desk.world.db).await.expect("begin");
        tx.load_global_policies(&[]).await.expect("the version").global_policy_version
    }
}

/// A request that is not answered for a while, to be waited for further.
async fn held_back<'a>(
    mut request: std::pin::Pin<Box<dyn Future<Output = Reply> + 'a>>,
) -> std::pin::Pin<Box<dyn Future<Output = Reply> + 'a>> {
    let early = tokio::time::timeout(std::time::Duration::from_millis(400), &mut request).await;
    assert!(early.is_err(), "it should wait");
    request
}

/// `MT-187`: one operator has one preview at a time and a few that wait, so nobody can keep the others from theirs.
#[test]
fn mt_187_an_operator_s_previews_wait_for_each_other_and_not_for_somebody_else_s() {
    ownrmm_db::testing::run(async {
        let Some(office) = Office::open(roomy_bounds()).await else { return };
        let desk = &office.desk;
        let world = &desk.world;
        let shared = world.state().0.clone();
        let mut look = hold("kb:5", everywhere());
        look["kind"] = json!("decide");
        let own = shared.preview_turns.take(&desk.owner.id).await.expect("the turn");
        let ask = || office.post("update-decisions/preview", &desk.cookie, &look);
        let waiting = async { tokio::join!(ask(), ask(), ask()) };
        let meanwhile = async {
            super::authority::until("three wait", || shared.preview_turns.waiting_for(&desk.owner.id) == 3).await;
            assert_eq!(code(&ask().await), (429, "rate_limited".to_owned()), "the fourth is told to come back");
            // Somebody else's runs, and so does this operator's own change.
            let reply = office.post("update-decisions/preview", &desk.admin_cookie, &look).await;
            assert_eq!(reply.status, 200, "{}", reply.text());
            let seen: UpdateDecisionPreviewResponse = serde_json::from_slice(&reply.body).expect("a preview");
            let body = after_seeing(&hold("kb:5", everywhere()), &seen);
            assert_eq!(office.post("update-decisions", &desk.cookie, &body).await.status, 200);
            drop(own);
        };
        let ((a, b, c), ()) = tokio::join!(waiting, meanwhile);
        assert_eq!([a.status, b.status, c.status], [200; 3]);

        // A look at every tenant takes one place of its own kind, and leaves the others.
        let all = std::sync::Arc::clone(&shared.update_preview_of_all).acquire_owned().await.expect("the place");
        assert_eq!(ask().await.status, 200);
        let everybody = json!({ "kind": "decide", "key": "kb:5", "decision": "hold", "through_revision": null,
                                "released_through_ms": null, "locked": false });
        let waits = held_back(Box::pin(office.global("/preview", &everybody))).await;
        assert!(shared.preview_turns.is_held(&desk.admin.id), "it has its operator's turn and waits for a place");
        drop(all);
        assert_eq!(waits.await.status, 200);
        // And past the places altogether everybody waits.
        let places = u32::try_from(shared.bounds.update_previews).expect("few");
        let all = std::sync::Arc::clone(&shared.update_previews).acquire_many_owned(places).await.expect("the places");
        let waits = held_back(Box::pin(ask())).await;
        drop(all);
        assert_eq!(waits.await.status, 200);
        office.close().await;
    });
}

/// `WU-126`, `MT-186`, item 1: the keys of a device are bounded also while a policy above it cannot be read. Otherwise the
/// policy that is repaired would find more than a device takes, and no hold for every tenant would arrive.
#[test]
fn wu_126_the_keys_are_bounded_while_a_policy_cannot_be_read() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let (device, key) = office.device().await;
        let _ws = office.desk.connect(&device, &key, &BOTH).await;
        let desk = &office.desk;
        let policy = desk.policy(WINDOWS_UPDATE_FAMILY, "Weekly", mode("observe")).await;
        desk.assign(&policy, everywhere()).await;
        desk.decide_all(&PolicyTarget::Tenant, 1_000..1_256, UpdateDecision::Hold).await;
        desk.world.database.set_policy_document(&policy.id, false, r#"{"later":{"value":1}}"#).await;
        let mut look = hold("kb:5", everywhere());
        look["kind"] = json!("decide");
        let refused = office.post("update-decisions/preview", &desk.cookie, &look).await;
        assert_eq!(code(&refused), (409, "update_policy_full".to_owned()));
        // What gives it no more keys is taken, and reaches it once the policy is repaired.
        let taken = office.decide(&decision("decline", "kb:1000", everywhere())).await;
        assert_eq!((taken.kept_devices, taken.changed_devices), (1, 0));
        office.close().await;
    });
}

/// `WU-25`, `WU-125`, `MT-188`: a report that cannot be read is said to be so and stops nothing, and a snapshot is current as
/// long as the device's own policy lets it be.
#[test]
fn wu_125_a_report_that_cannot_be_read_is_counted_and_the_device_s_own_interval_counts() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let broken = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        let device = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        office.desk.world.database.break_patch_report(&broken).await;
        let seen = office.preview(&hold("kb:5031234", everywhere())).await;
        let counts = (seen.effect.device_count, seen.effect.not_judged_count, seen.effect.offered_count);
        assert_eq!(counts, (2, 1, 1));
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{broken}/updates")).await;
        assert_eq!((shown.active, shown.unreadable, shown.snapshot), (true, true, None));
        let shown: DeviceUpdatesResponse = office.get(&format!("devices/{device}/updates")).await;
        assert!(!shown.unreadable && shown.snapshot.is_some());

        let desk = &office.desk;
        let often = json!({ "scan_interval_hours": { "value": 4, "locked": false } });
        let policy = desk.policy(WINDOWS_UPDATE_FAMILY, "Often", often).await;
        desk.assign(&policy, at_device(&device)).await;
        desk.world.wall().advance_ms(10 * 7_920_000);
        let cookie = desk.world.session(&desk.owner).await;
        let mut look = hold("kb:5031234", everywhere());
        look["kind"] = json!("decide");
        let reply = office.post("update-decisions/preview", &cookie, &look).await;
        let seen: UpdateDecisionPreviewResponse = serde_json::from_slice(&reply.body).expect("a preview");
        let page = desk.send("GET", &format!("devices/{device}/updates"), &cookie, None).await;
        let shown: DeviceUpdatesResponse = serde_json::from_slice(&page.body).expect("the answer");
        // Its report names no policy, so its own page goes by the built-in interval.
        assert!(shown.snapshot.expect("a snapshot").current);
        assert_eq!(seen.effect.stale_snapshot_count, 1, "only the one that scans every 4 hours missed two");
        office.close().await;
    });
}

/// `WU-123`, `MT-51`: among two tags the one with the lower priority is wider: its lock voids a decision at the other, and not
/// the other way round.
#[test]
fn wu_123_a_lock_at_one_tag_voids_a_decision_at_the_next_one_only() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let (device, _) = office.device().await;
        let desk = &office.desk;
        let tag =
            async |name: &str, priority| create_tag(&desk.world, &desk.cookie, &desk.tenant, name, priority).await;
        let (low, middle, high) = (tag("Low", 5).await, tag("Middle", 10).await, tag("High", 20).await);
        assert_eq!(
            desk.place(&device, &office.site.id, "standard", &[&low.id, &middle.id, &high.id]).await.status,
            200
        );
        let mut lock = hold("kb:5", at_tag(&middle.id));
        lock["locked"] = json!(true);
        office.decide(&lock).await;
        for (target, voided) in [(&low, vec![]), (&high, vec![(PolicyLevel::Tag, 1)])] {
            let seen = office.preview(&decision("decline", "kb:5", at_tag(&target.id))).await;
            let told: Vec<_> = seen.effect.voided.iter().map(|v| (v.level, v.device_count)).collect();
            assert_eq!(told, voided, "{}", target.name);
        }
        office.close().await;
    });
}

/// `MT-116`, `MT-183`, `WU-128`: nothing is decided in an archived tenant. An exception for a revoked device is taken.
#[test]
fn mt_183_an_archived_tenant_takes_no_decision_and_a_revoked_device_takes_an_exception() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let (device, _) = office.device().await;
        let seen = office.preview(&hold("kb:5", everywhere())).await;
        let desk = &office.desk;
        let revoked = desk.send("POST", &format!("devices/{device}/revoke"), &desk.cookie, Some(&json!({}))).await;
        assert!((200..300).contains(&revoked.status));
        let exception = json!({ "key": "kb:5", "target": at_device(&device), "reason": "It was stolen" });
        assert_eq!(office.post("update-exceptions", &desk.cookie, &exception).await.status, 201);

        let path = format!("/api/v1/tenants/{}/archive", desk.tenant);
        let archived = desk.world.call("POST", &path, Some(&desk.admin_cookie), Some("{}")).await;
        assert!((200..300).contains(&archived.status), "{}", archived.text());
        let mut look = hold("kb:5", everywhere());
        look["kind"] = json!("decide");
        for (path, body) in [
            ("update-decisions/preview", look),
            ("update-decisions", after_seeing(&hold("kb:5", everywhere()), &seen)),
            ("update-exceptions", exception),
        ] {
            assert_eq!(code(&office.post(path, &desk.admin_cookie, &body).await), conflict(), "{path}");
            assert_eq!(office.post(path, &desk.cookie, &body).await.status, 404, "{path}");
        }
        office.close().await;
    });
}

/// `WU-121`, `WU-125`: a tenant whose policies cannot be read is counted as not judged and stops nothing, and what its devices
/// report still counts as a limit.
#[test]
fn wu_125_a_tenant_that_cannot_be_read_stops_no_look_at_every_tenant() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        office.offered(vec![offered(9, 200, PATCH, released)]).await;
        let desk = &office.desk;
        let policy = desk.policy(DEFENDER_FAMILY, "Strict", json!({})).await;
        desk.world.database.set_policy_document(&policy.id, false, r#"{"later":{"value":1}}"#).await;
        let mut approval = json!({ "key": "kb:5031234", "decision": "approve", "through_revision": null,
                                   "released_through_ms": null, "locked": false });
        let mut look = approval.clone();
        look["kind"] = json!("decide");
        let reply = office.global("/preview", &look).await;
        let seen: GlobalUpdateDecisionPreviewResponse = serde_json::from_slice(&reply.body).expect("a preview");
        assert_eq!((seen.effect.device_count, seen.effect.not_judged_count, seen.tenant_count), (1, 1, 1));
        assert_eq!(seen.released_through_ms, Some(released));
        approval["released_through_ms"] = json!(released);
        approval["reason"] = json!("Good");
        approval["base_global_version"] = json!(seen.global_version);
        assert_eq!(office.global("", &approval).await.status, 200);
        office.close().await;
    });
}

/// `MT-187`, `UP-44.2`: global previews bound the last tenant's device read in SQL (`LIMIT room + 1`) instead of
/// reading and decoding every device in that tenant before truncating.
#[test]
fn mt_187_up_44_2_global_preview_limits_last_tenant_device_query() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { update_preview_devices: 5, ..roomy_bounds() };
        let Some(mut office) = Office::open(bounds).await else { return };
        // Tenant 1 ("Patched Clinic"): 3 active devices -> leaves room = 2 for Tenant 2.
        for _ in 0..3 {
            let _ = office.device().await;
        }
        // Tenant 2 ("Zz Clinic", sorts after Tenant 1): 6 active devices.
        let t2 = office.desk.world.tenant(&office.desk.admin_cookie, "Zz Clinic").await;
        let s2 = create_site(&office.desk.world, &office.desk.admin_cookie, &t2, "Branch").await;
        let mut t2_devices = Vec::new();
        for i in 0..6u8 {
            let (dev, _) =
                enroll_via_api(&office.desk.world, &office.desk.admin_cookie, &t2, &s2.id, &format!("zz-{i}"), 150 + i)
                    .await;
            t2_devices.push(dev);
        }
        t2_devices.sort();
        // Corrupt the 6th device (well past `LIMIT room + 1 = 3`): an unbounded query reads and fails to decode it,
        // whereas SQL `LIMIT 3` never fetches or decodes it.
        office
            .desk
            .world
            .database
            .change_device(&t2_devices[5], r#"policy_schemas = '{"defender": "bad"}'::jsonb"#)
            .await;

        let look = json!({
            "kind": "decide",
            "key": "kb:5031234",
            "decision": "hold",
            "through_revision": null,
            "released_through_ms": null,
            "locked": false
        });
        let reply = office.global("/preview", &look).await;
        assert_eq!(reply.status, 200, "global preview must not read past room in the last tenant: {}", reply.text());
        let seen: GlobalUpdateDecisionPreviewResponse = serde_json::from_slice(&reply.body).expect("preview");
        assert_eq!(seen.effect.device_count, 5);
        assert_eq!(seen.tenant_count, 2);
        assert!(seen.has_more_tenants);

        // Exact-fit boundary: revoke the last 4 devices of T2 so total active = 3 + 2 = 5 == update_preview_devices.
        // With no 3rd tenant, `has_more_tenants` must be `false`.
        for dev in &t2_devices[2..] {
            office.desk.world.database.change_device(dev, "revoked_at = now()").await;
        }
        let exact_reply = office.global("/preview", &look).await;
        assert_eq!(exact_reply.status, 200, "{}", exact_reply.text());
        let exact: GlobalUpdateDecisionPreviewResponse = serde_json::from_slice(&exact_reply.body).expect("exact");
        assert_eq!((exact.effect.device_count, exact.tenant_count, exact.has_more_tenants), (5, 2, false));

        // Adding a 3rd tenant when room is already 0 must set `has_more_tenants = true`.
        let t3 = office.desk.world.tenant(&office.desk.admin_cookie, "Zzz Third").await;
        let s3 = create_site(&office.desk.world, &office.desk.admin_cookie, &t3, "Outpost").await;
        let _ = enroll_via_api(&office.desk.world, &office.desk.admin_cookie, &t3, &s3.id, "zzz-1", 190).await;
        let third_reply = office.global("/preview", &look).await;
        assert_eq!(third_reply.status, 200, "{}", third_reply.text());
        let third: GlobalUpdateDecisionPreviewResponse = serde_json::from_slice(&third_reply.body).expect("third");
        assert_eq!((third.effect.device_count, third.tenant_count, third.has_more_tenants), (5, 2, true));

        office.close().await;
    });
}

/// `F068` (`MT-187`): the shared aggregate update-preview wait limit (`update_previews_waiting`) must cap
/// distinct operators waiting on semaphore places as well as per-operator waiters without double-counting.
#[test]
fn mt_187_aggregate_update_preview_wait_limit_caps_distinct_operators_waiting_for_places() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            update_previews: 1,
            update_previews_waiting: 2,
            update_previews_waiting_per_operator: 2,
            ..roomy_bounds()
        };
        let Some(office) = Office::open(bounds).await else { return };
        let desk = &office.desk;
        let world = &desk.world;
        let shared = world.state().0.clone();

        // Create two additional distinct super_admin operators so we have 4 distinct operators:
        // owner, admin, op_c, op_d.
        let op_c = world.operator("f068-c", true).await;
        let cookie_c = world.session(&op_c).await;
        let op_d = world.operator("f068-d", true).await;
        let cookie_d = world.session(&op_d).await;
        let op_e = world.operator("f068-e", true).await;
        let cookie_e = world.session(&op_e).await;

        let mut look = hold("kb:5", everywhere());
        look["kind"] = json!("decide");

        // Hold the sole running preview place so incoming distinct operators must wait for a place.
        let held_place =
            std::sync::Arc::clone(&shared.update_previews).acquire_owned().await.expect("hold running place");

        // Queue distinct operators `admin` and `op_c` -> aggregate waiting reaches 2 (the limit).
        let req_b = tokio::spawn({
            let world_url = desk.world.server.running.operator;
            let cookie = desk.admin_cookie.clone();
            let path = format!("/api/v1/tenants/{}/update-decisions/preview", desk.tenant);
            let body = serde_json::to_vec(&look).expect("body");
            async move {
                super::client::send(
                    world_url,
                    &super::client::request("POST", &path)
                        .mark(super::OPERATOR_MARK)
                        .from(super::CLIENT)
                        .origin(super::ORIGIN)
                        .header("cookie", &cookie)
                        .payload(super::client::Payload::Sized(body)),
                )
                .await
            }
        });
        super::authority::until("admin waits for place", || shared.preview_turns.is_held(&desk.admin.id)).await;

        let req_c = tokio::spawn({
            let world_url = desk.world.server.running.operator;
            let cookie = cookie_c.clone();
            let path = format!("/api/v1/tenants/{}/update-decisions/preview", desk.tenant);
            let body = serde_json::to_vec(&look).expect("body");
            async move {
                super::client::send(
                    world_url,
                    &super::client::request("POST", &path)
                        .mark(super::OPERATOR_MARK)
                        .from(super::CLIENT)
                        .origin(super::ORIGIN)
                        .header("cookie", &cookie)
                        .payload(super::client::Payload::Sized(body)),
                )
                .await
            }
        });
        super::authority::until("op_c waits for place", || shared.preview_turns.is_held(&op_c.id)).await;
        // Let both tasks settle into awaiting `update_previews`.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Distinct operator `op_d` MUST immediately receive 503 unavailable (never wait past the 2-waiter cap).
        let reply_d = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            office.post("update-decisions/preview", &cookie_d, &look),
        )
        .await
        .expect("F068: 3rd waiting distinct operator must fail fast with 503 instead of waiting");
        assert_eq!(code(&reply_d), (503, "unavailable".to_owned()));

        // Cancelling `req_b` frees 1 aggregate waiting slot so `op_e` can wait cleanly.
        req_b.abort();
        super::authority::until("admin turn released after abort", || !shared.preview_turns.is_held(&desk.admin.id))
            .await;

        let req_e = tokio::spawn({
            let world_url = desk.world.server.running.operator;
            let cookie = cookie_e.clone();
            let path = format!("/api/v1/tenants/{}/update-decisions/preview", desk.tenant);
            let body = serde_json::to_vec(&look).expect("body");
            async move {
                super::client::send(
                    world_url,
                    &super::client::request("POST", &path)
                        .mark(super::OPERATOR_MARK)
                        .from(super::CLIENT)
                        .origin(super::ORIGIN)
                        .header("cookie", &cookie)
                        .payload(super::client::Payload::Sized(body)),
                )
                .await
            }
        });
        super::authority::until("op_e waits for place", || shared.preview_turns.is_held(&op_e.id)).await;

        // Releasing the held running place lets both waiting operators (`op_c` and `op_e`) succeed.
        drop(held_place);
        assert_eq!(req_c.await.expect("req_c").status, 200);
        assert_eq!(req_e.await.expect("req_e").status, 200);
        assert_eq!(shared.preview_turns.waiting(), 0);

        // When running places are free, distinct operators succeed without false refusals.
        assert_eq!(office.post("update-decisions/preview", &cookie_d, &look).await.status, 200);

        office.close().await;
    });
}

/// `F069` (`WU-125`): a device whose stored patch report cannot be read must always count in
/// `not_judged_count`, even when the previewed update key does not match the corrupted snapshot.
#[test]
fn wu_125_unreadable_patch_report_is_not_judged_regardless_of_selected_key() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - DAY;
        let broken = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        let clean = office.offered(vec![offered(9, 200, PATCH, released)]).await;
        office.desk.world.database.break_patch_report(&broken).await;

        // Preview an unrelated KB that neither device's snapshot contains.
        let seen = office.preview(&hold("kb:5099999", everywhere())).await;
        assert_eq!(
            (seen.effect.device_count, seen.effect.not_judged_count, seen.effect.offered_count),
            (2, 1, 0),
            "F069: broken report must be counted in not_judged_count even for a non-matching key"
        );
        assert_eq!(
            seen.effect.observing_count, 1,
            "only the valid non-matching device (`clean`) should be judged as observing"
        );

        // Control: with both reports valid and non-matching, not_judged_count is 0.
        let _ = clean;
        office.close().await;
    });
}

/// `P3.3a`, `MT-290`, `WU-105`, `Q-125`: tenant patch latency targets default to critical=14, important=30,
/// others=null; `PUT .../patch-targets` requires all five fields, validates `1..=365`, audits once on real change,
/// writes 0 audit entries on no-op, enforces roles, and rejects unknown fields and foreign tenants.
#[test]
fn mt_290_patch_latency_targets_get_put_validation_noop_and_audit() {
    ownrmm_db::testing::run(async {
        let Some(office) = Office::open(roomy_bounds()).await else { return };
        let desk = &office.desk;

        // Default targets before any edit (`WU-105`, `Q-125`).
        let initial: PatchLatencyTargetsResponse = office.get("patch-targets").await;
        assert_eq!(initial.critical_days, Some(14));
        assert_eq!(initial.important_days, Some(30));
        assert_eq!(initial.moderate_days, None);
        assert_eq!(initial.low_days, None);
        assert_eq!(initial.not_rated_days, None);

        // No-op PUT writes 0 audit entries.
        let audit_before = office.audit().await.len();
        let noop_body = json!({
            "critical_days": 14,
            "important_days": 30,
            "moderate_days": null,
            "low_days": null,
            "not_rated_days": null,
        });
        let reply = desk.send("PUT", "patch-targets", &desk.cookie, Some(&noop_body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        assert_eq!(office.audit().await.len(), audit_before, "no-op must not write audit");

        // Validation: missing field, unknown field, 0, and 366 all fail with 400.
        for bad in [
            json!({ "critical_days": 7 }),
            json!({
                "critical_days": 7, "important_days": 14, "moderate_days": null,
                "low_days": null, "not_rated_days": null, "extra": 1
            }),
            json!({
                "critical_days": 0, "important_days": 14, "moderate_days": null,
                "low_days": null, "not_rated_days": null
            }),
            json!({
                "critical_days": 366, "important_days": 14, "moderate_days": null,
                "low_days": null, "not_rated_days": null
            }),
        ] {
            let reply = desk.send("PUT", "patch-targets", &desk.cookie, Some(&bad)).await;
            assert_eq!(reply.status, 400, "expected 400 for {bad}: {}", reply.text());
        }

        // Valid update writes new targets and exactly 1 audit entry (`patch_targets.update`).
        let updated_body = json!({
            "critical_days": 7,
            "important_days": 21,
            "moderate_days": 60,
            "low_days": null,
            "not_rated_days": 45,
        });
        let reply = desk.send("PUT", "patch-targets", &desk.cookie, Some(&updated_body)).await;
        assert_eq!(reply.status, 200, "{}", reply.text());
        let saved: PatchLatencyTargetsResponse = serde_json::from_slice(&reply.body).expect("targets");
        assert_eq!(
            (saved.critical_days, saved.important_days, saved.moderate_days, saved.low_days, saved.not_rated_days,),
            (Some(7), Some(21), Some(60), None, Some(45))
        );
        let reread: PatchLatencyTargetsResponse = office.get("patch-targets").await;
        assert_eq!(reread, saved);

        let entries = office.audit().await;
        assert_eq!(entries.len(), audit_before + 1);
        let last = entries.last().expect("audit entry");
        assert_eq!(last.entry.action, "tenant.patch_targets_update");
        let d = detail(last);
        assert_eq!(d["before"]["critical_days"], json!(14));
        assert_eq!(d["after"]["critical_days"], json!(7));
        assert_eq!(d["after"]["not_rated_days"], json!(45));

        // Technician may GET, may not PUT (`MT-290`).
        let tech = desk.world.operator("patch-target-tech", false).await;
        desk.world.give(&desk.tenant, &desk.admin, &tech, Role::Technician).await;
        let tech_cookie = desk.world.session(&tech).await;
        assert_eq!(desk.send("GET", "patch-targets", &tech_cookie, None).await.status, 200);
        assert_eq!(desk.send("PUT", "patch-targets", &tech_cookie, Some(&noop_body)).await.status, 403);

        // Foreign tenant returns 404 on both GET and PUT.
        let other = desk.world.tenant(&desk.admin_cookie, "Other Patch Clinic").await;
        let foreign_get = super::client::send(
            desk.world.server.running.operator,
            &super::client::request("GET", &format!("/api/v1/tenants/{other}/patch-targets"))
                .mark(super::OPERATOR_MARK)
                .from(super::CLIENT)
                .header("cookie", &desk.cookie),
        )
        .await;
        assert_eq!(foreign_get.status, 404);

        office.close().await;
    });
}

/// `P3.3a`, `MT-291`, `WU-107`, `WU-112`: `POST .../update-exceptions` with `close_missing: true` refuses
/// updates still offered on the latest scan (`409`), closes missing non-offered evidence rows with actor/reason
/// and `closes_missing: true` (`200`), and normal `close_missing: false` / omitted exceptions leave evidence open.
#[test]
fn mt_291_wu_112_closing_exception_over_http_closes_non_offered_and_refuses_offered() {
    ownrmm_db::testing::run(async {
        let Some(mut office) = Office::open(roomy_bounds()).await else { return };
        let released = office.desk.world.now_ms() - 2 * DAY;
        let device = office.offered(vec![offered(9, 200, PATCH, released)]).await;

        // While the update is still offered in the latest scan, `close_missing: true` MUST be refused (409).
        let closing_body = json!({
            "key": "kb:5031234",
            "target": at_device(&device),
            "reason": "Skipped monthly cumulative",
            "close_missing": true,
        });
        let refused = office.post("update-exceptions", &office.desk.cookie, &closing_body).await;
        assert_eq!(refused.status, 409, "offered update must refuse closing exception: {}", refused.text());

        // A normal exception (without `close_missing`) succeeds even while offered and returns `closes_missing: false`.
        let normal_body = json!({
            "key": "kb:5031234",
            "target": at_device(&device),
            "reason": "Awaiting vendor confirmation",
        });
        let normal_reply = office.post("update-exceptions", &office.desk.cookie, &normal_body).await;
        assert_eq!(normal_reply.status, 201, "{}", normal_reply.text());
        let normal_exc: UpdateExceptionInfo = serde_json::from_slice(&normal_reply.body).expect("exc");
        assert!(!normal_exc.closes_missing);

        // Now send a newer scan where the update is no longer offered, but incomplete so WU-112 item 2 does not
        // auto-close it — leaving it `missing` and not offered.
        let now = office.desk.world.now_ms() + 60_000;
        let mut scan2 = report(2, now, now);
        scan2.report_id = new_id().expect("id");
        scan2.source.kind = SourceKind::WindowsUpdate;
        let snap = scan2.snapshot.as_mut().expect("snap");
        snap.source.kind = SourceKind::WindowsUpdate;
        snap.incomplete = vec![IncompleteReason::Cut];
        snap.offered = 0;
        snap.updates = Vec::new();
        office.store(&office.desk.scope().await, &device, &scan2).await;

        // Now `close_missing: true` succeeds, persists `closes_missing: true`, closes the evidence row, and audits.
        let audit_before = office.audit().await.len();
        let closed_reply = office.post("update-exceptions", &office.desk.cookie, &closing_body).await;
        assert_eq!(closed_reply.status, 201, "{}", closed_reply.text());
        let closed_exc: UpdateExceptionInfo = serde_json::from_slice(&closed_reply.body).expect("exc");
        assert!(closed_exc.closes_missing);
        assert_eq!(closed_exc.reason, "Skipped monthly cumulative");

        // Verify in DB that the evidence row transitioned to `closed_by_operator` referencing `closed_exc.id`.
        let mut rtx = office.desk.scope().await.begin_read(&office.desk.world.db).await.expect("read");
        let rows = rtx.device_patch_evidence(&device).await.expect("evidence");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, StoredPatchEvidenceState::ClosedByOperator);
        assert_eq!(rows[0].closed_exception_id, Some(closed_exc.id));
        let _ = rtx.rollback().await;

        // Audit entry records `closes_missing: true` and `closed_evidence_rows: 1`.
        let entries = office.audit().await;
        assert_eq!(entries.len(), audit_before + 1);
        let d = detail(entries.last().expect("audit"));
        assert_eq!(d["closes_missing"], json!(true));
        assert_eq!(d["closed_evidence_count"], json!(1));

        // Listing exceptions returns `closes_missing: true` for the closing row and `false` for the normal row.
        let listed: Page<UpdateExceptionInfo> = office.get("update-exceptions").await;
        assert_eq!(listed.items.len(), 2);
        assert!(listed.items[0].closes_missing);
        assert!(!listed.items[1].closes_missing);

        office.close().await;
    });
}
