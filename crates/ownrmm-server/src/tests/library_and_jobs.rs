//! Real-socket integration tests for `P1.4d`: tenant script library and job creation, listing,
//! cancellation and output APIs (`docs/spec/threat-model.md`, TM-15, TM-35, TM-50;
//! `docs/spec/protocol.md`, PR-69 to PR-90, PR-129, PR-135, PR-139, PR-144 to PR-150, PR-153 to PR-158;
//! `docs/spec/multi-tenancy.md`, MT-23, MT-70, MT-71, MT-80, MT-88, MT-91, MT-93, MT-95, MT-98, MT-99).

use std::collections::BTreeMap;

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::platform::PlatformTx;
use ownrmm_db::{
    Hold, JobResultOutcome, NewDevice, NewEnrollmentToken, NewScript, NewScriptVersion, Role, TenantScope,
    worst_case_result_audit_bytes,
};
use ownrmm_proto::api::{
    CancelJobResponse, CreatedJobs, CreatedScript, Interpreter, JobInfo, JobOutputPage, JobState, JobSummary, OsFamily,
    Page, ScriptInfo, ScriptLibrary, ScriptVersionInfo,
};
use ownrmm_proto::audit::ENTRY_BYTES;
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, b64_encode, hex_encode, sha256};
use ownrmm_proto::job::{JobAck, JobOutput, JobResult, StartNonce, StartRequest, Stream};
use ownrmm_proto::json::{MAX_INT, Value};
use serde_json::json;

use super::authority::{flight, landed, until_waiting};
use super::world::{Account, World};
use super::*;
use crate::entropy::new_id;
use crate::ratelimit::Rule;

fn p14d_bounds() -> Bounds {
    let roomy = Rule { limit: 100_000, window_ms: 60_000 };
    Bounds { health_timeout: Bounds::default().health_timeout, operator_requests: roomy, ..roomy_bounds() }
}

fn sealing_keys() -> SealingKeys {
    SealingKeys::parse(SEALING_KEYS).expect("sealing keys")
}

async fn seed_device(world: &World, admin: &Account, tenant: &Id, os: Option<OsFamily>, seed: u8) -> Id {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let site_id = new_id().expect("site id");
    let tok_id = new_id().expect("tok id");
    let dev_id = new_id().expect("dev id");
    let now_ms = world.now_ms();

    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock");
    tx.create_site(&site_id, &format!("Site-{seed}"), now_ms, 500).await.expect("site");
    tx.commit().await.expect("commit site");

    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock");
    tx.create_enrollment_token(
        &NewEnrollmentToken {
            id: tok_id.clone(),
            site: site_id.clone(),
            token_sha256: [seed; 32],
            max_uses: 1,
            created_by: admin.id.clone(),
            created_ms: now_ms,
            expires_ms: now_ms + 86_400_000,
        },
        1_000,
    )
    .await
    .expect("token");
    tx.commit().await.expect("commit token");

    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock");
    assert!(
        tx.insert_device(&NewDevice {
            id: dev_id.clone(),
            site: site_id,
            public_key: [seed.wrapping_add(0x40); 32],
            enrollment_token: Some(tok_id),
            enrolled_ms: now_ms,
            hostname: Some(format!("host-{seed}")),
            os_family: os,
            os_version: None,
            arch: None,
            agent_version: None,
        })
        .await
        .expect("insert device")
    );
    tx.commit().await.expect("commit device");
    dev_id
}

async fn approve_tenant_version(world: &World, admin: &Account, tenant: &Id, version_id: &Id, approved: bool) {
    let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock");
    let changed =
        tx.set_tenant_script_version_approval(version_id, approved, &admin.id, world.now_ms()).await.expect("approval");
    assert!(changed.is_some());
    tx.commit().await.expect("commit approval");
}

#[test]
fn p14d_script_library_lifecycle_pagination_versioning_and_archive() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { scripts_page: 2, ..p14d_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let tech = world.operator("tech", false).await;
        let auditor = world.operator("auditor", false).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Acme").await;
        let tenant_b = world.tenant(&admin_s, "Beta").await;
        world.give(&tenant_a, &admin, &tech, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        let tech_s = world.session(&tech).await;
        let auditor_s = world.session(&auditor).await;

        let scripts_url = format!("/api/v1/tenants/{tenant_a}/scripts");
        let mut created_ids = Vec::new();
        for name in ["Alpha Script", "Beta Script", "Gamma Script"] {
            let body = json!({
                "name": name,
                "description": format!("Desc for {name}"),
                "interpreter": "bash",
                "body": format!("echo '{name}'"),
                "parameters": [],
                "os_families": ["linux"],
                "timeout_s": 60,
                "output_cap_bytes": 65_536,
            })
            .to_string();
            let r = world.call("POST", &scripts_url, Some(&admin_s), Some(&body)).await;
            assert_eq!(r.status, 201, "{}", r.text());
            let created: CreatedScript = serde_json::from_slice(&r.body).expect("CreatedScript");
            assert_eq!(created.script.name, name);
            assert_eq!(created.script.library, ScriptLibrary::Tenant);
            assert_eq!(created.version.version, 1);
            assert!(!created.version.approved_for_technicians);
            created_ids.push(created);
        }

        // Duplicate name -> 409 conflict.
        let dup = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Alpha Script",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo dup",
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((dup.status, error_code(&dup).as_str()), (409, "conflict"));

        // Paginated script list ordered by name ASC (page size = 2).
        let p1_r = world.call("GET", &scripts_url, Some(&admin_s), None).await;
        assert_eq!(p1_r.status, 200);
        let p1: Page<ScriptInfo> = serde_json::from_slice(&p1_r.body).expect("page 1");
        assert_eq!(p1.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Alpha Script", "Beta Script"]);
        let cursor = p1.next_cursor.expect("next_cursor");
        let p2_r = world.call("GET", &format!("{scripts_url}?after={cursor}"), Some(&admin_s), None).await;
        assert_eq!(p2_r.status, 200);
        let p2: Page<ScriptInfo> = serde_json::from_slice(&p2_r.body).expect("page 2");
        assert_eq!(p2.items.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Gamma Script"]);
        assert!(p2.next_cursor.is_none());

        // Malformed cursor -> 400.
        assert_eq!(world.call("GET", &format!("{scripts_url}?foo=bar"), Some(&admin_s), None).await.status, 400);
        assert_eq!(world.call("GET", &format!("{scripts_url}?after=!!!"), Some(&admin_s), None).await.status, 400);

        // Add version 2 to Alpha Script; approve only v2.
        let alpha_id = created_ids[0].script.id.clone();
        let v1_id = created_ids[0].version.id.clone();
        let versions_url = format!("{scripts_url}/{alpha_id}/versions");
        let v2_r = world
            .call(
                "POST",
                &versions_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "interpreter": "bash",
                        "body": "echo v2",
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 120,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(v2_r.status, 201, "{}", v2_r.text());
        let v2: ScriptVersionInfo = serde_json::from_slice(&v2_r.body).expect("v2");
        assert_eq!(v2.version, 2);
        assert!(!v2.approved_for_technicians);
        approve_tenant_version(world, &admin, &tenant_a, &v2.id, true).await;

        // Admin sees both versions; technician sees only approved v2; auditor is 403.
        let admin_vers: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &versions_url, Some(&admin_s), None).await.body).expect("vers");
        assert_eq!(admin_vers.items.len(), 2);
        let tech_vers: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &versions_url, Some(&tech_s), None).await.body).expect("vers");
        assert_eq!(tech_vers.items.len(), 1);
        assert_eq!(tech_vers.items[0].id, v2.id);
        assert_eq!(world.call("GET", &versions_url, Some(&auditor_s), None).await.status, 403);

        // Version detail: technician 403 on unapproved v1, 200 on approved v2; wrong parent script -> 404; foreign tenant -> 404.
        assert_eq!(world.call("GET", &format!("{versions_url}/{v1_id}"), Some(&tech_s), None).await.status, 403);
        assert_eq!(world.call("GET", &format!("{versions_url}/{}", v2.id), Some(&tech_s), None).await.status, 200);
        assert_eq!(world.call("GET", &format!("{versions_url}/{v1_id}"), Some(&admin_s), None).await.status, 200);
        let beta_id = created_ids[1].script.id.clone();
        assert_eq!(
            world
                .call("GET", &format!("{scripts_url}/{beta_id}/versions/{}", v2.id), Some(&admin_s), None)
                .await
                .status,
            404
        );
        assert_eq!(
            world
                .call("GET", &format!("/api/v1/tenants/{tenant_b}/scripts/{alpha_id}"), Some(&admin_s), None)
                .await
                .status,
            404
        );

        // Archive Alpha Script: 200, writes 1 `script.archive`; repeat is 200 with 0 audit; new version -> 409.
        let before_audit = world.tenant_audit(&tenant_a, &admin).await.len();
        let arch_url = format!("{scripts_url}/{alpha_id}/archive");
        let arch1 = world.call("POST", &arch_url, Some(&admin_s), Some("{}")).await;
        assert_eq!(arch1.status, 200);
        let arch_info: ScriptInfo = serde_json::from_slice(&arch1.body).expect("ScriptInfo");
        assert!(arch_info.archived_ms.is_some());
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), before_audit + 1);
        let arch2 = world.call("POST", &arch_url, Some(&admin_s), Some("{}")).await;
        assert_eq!(arch2.status, 200);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), before_audit + 1);
        let after_arch_ver = world
            .call(
                "POST",
                &versions_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "interpreter": "bash",
                        "body": "echo v3",
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((after_arch_ver.status, error_code(&after_arch_ver).as_str()), (409, "conflict"));

        // Running an approved version of an archived script is refused with 409.
        let dev = seed_device(world, &admin, &tenant_a, Some(OsFamily::Linux), 1).await;
        let run_arch = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/jobs"),
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": v2.id.as_str(),
                        "device_ids": [dev.as_str()],
                        "parameters": {},
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((run_arch.status, error_code(&run_arch).as_str()), (409, "conflict"));

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}
#[test]
fn p14d_pr_150_pr_135_reserved_env_names_os_validation_and_parameter_ranges() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(p14d_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Validation Tenant").await;
        let linux_dev = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 1).await;
        let win_dev = seed_device(world, &admin, &tenant, Some(OsFamily::Windows), 2).await;
        let unknown_os_dev = seed_device(world, &admin, &tenant, None, 3).await;

        let scripts_url = format!("/api/v1/tenants/{tenant}/scripts");
        let adhoc_url = format!("/api/v1/tenants/{tenant}/jobs/ad-hoc");
        let jobs_url = format!("/api/v1/tenants/{tenant}/jobs");

        // 1. PR-150 reserved parameter / env names refused case-insensitively on BOTH script save AND job queue.
        for reserved in [
            "PATH",
            "path",
            "Path",
            "SystemRoot",
            "SYSTEMROOT",
            "LD_PRELOAD",
            "ld_preload",
            "DYLD_INSERT_LIBRARIES",
            "PSModulePath",
            "ComSpec",
            "TEMP",
            "TMP",
            "TMPDIR",
            "HOME",
            "USERPROFILE",
            "OWNRMM_AGENT",
            "ownrmm_token",
            "COR_ENABLE_PROFILING",
            "COMPLUS_Version",
            "DOTNET_STARTUP_HOOKS",
            "POWERSHELL_TELEMETRY_OPTOUT",
            "BASH_FUNC_evil",
            "SHELLOPTS",
            "PS4",
            "GCONV_PATH",
            "LOCPATH",
            "NLSPATH",
            "HOSTALIASES",
            "RES_OPTIONS",
            "TZDIR",
        ] {
            let save_r = world
                .call(
                    "POST",
                    &scripts_url,
                    Some(&admin_s),
                    Some(
                        &json!({
                            "name": format!("Bad-{reserved}"),
                            "description": "",
                            "interpreter": "bash",
                            "body": "echo hi",
                            "parameters": [{
                                "name": reserved,
                                "type": "string",
                                "required": true,
                                "secret": false,
                                "max_len": 64,
                            }],
                            "os_families": ["linux"],
                            "timeout_s": 60,
                            "output_cap_bytes": 65_536,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((save_r.status, error_code(&save_r).as_str()), (400, "bad_request"), "save {reserved}");

            let run_r = world
                .call(
                    "POST",
                    &adhoc_url,
                    Some(&admin_s),
                    Some(
                        &json!({
                            "request_id": new_id().expect("id").as_str(),
                            "device_ids": [linux_dev.as_str()],
                            "interpreter": "bash",
                            "body": "echo hi",
                            "args": [],
                            "env": { reserved: "x" },
                            "stdin": null,
                            "secret_env": [],
                            "timeout_s": 60,
                            "output_cap_bytes": 65_536,
                            "expires_in_s": null,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((run_r.status, error_code(&run_r).as_str()), (400, "bad_request"), "adhoc {reserved}");
        }

        // 2. Invalid OS families & interpreter-OS mismatches on script save.
        for (interp, os_list) in [
            ("powershell", json!(["linux"])),
            ("cmd", json!(["macos"])),
            ("bash", json!(["windows"])),
            ("osascript", json!(["linux"])),
            ("bash", json!([])),
            ("bash", json!(["linux", "linux"])),
        ] {
            let r = world
                .call(
                    "POST",
                    &scripts_url,
                    Some(&admin_s),
                    Some(
                        &json!({
                            "name": format!("BadOS-{interp}"),
                            "description": "",
                            "interpreter": interp,
                            "body": "echo x",
                            "parameters": [],
                            "os_families": os_list,
                            "timeout_s": 60,
                            "output_cap_bytes": 65_536,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{interp} {os_list}");
        }

        // 3. PR-135 Windows case-insensitive env collision rejected on save and ad-hoc, allowed on Linux.
        let win_collision_save = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Win Collide",
                        "description": "",
                        "interpreter": "powershell",
                        "body": "Write-Output ok",
                        "parameters": [
                            { "name": "Foo", "type": "string", "required": true, "secret": false },
                            { "name": "FOO", "type": "string", "required": true, "secret": false }
                        ],
                        "os_families": ["windows"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((win_collision_save.status, error_code(&win_collision_save).as_str()), (400, "bad_request"));

        let win_collision_adhoc = world
            .call(
                "POST",
                &adhoc_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [win_dev.as_str()],
                        "interpreter": "powershell",
                        "body": "Write-Output ok",
                        "args": [],
                        "env": { "Foo": "1", "foo": "2" },
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((win_collision_adhoc.status, error_code(&win_collision_adhoc).as_str()), (400, "bad_request"));

        // Non-empty args on Windows powershell/cmd -> 400 (PR-135).
        let win_args = world
            .call(
                "POST",
                &adhoc_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [win_dev.as_str()],
                        "interpreter": "powershell",
                        "body": "Write-Output ok",
                        "args": ["nope"],
                        "env": {},
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((win_args.status, error_code(&win_args).as_str()), (400, "bad_request"));

        // Exact case-distinct env names on Linux-only script/run succeed.
        let linux_distinct = world
            .call(
                "POST",
                &adhoc_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [linux_dev.as_str()],
                        "interpreter": "bash",
                        "body": "echo $Foo $foo",
                        "args": ["--flag"],
                        "env": { "Foo": "1", "foo": "2" },
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(linux_distinct.status, 201, "{}", linux_distinct.text());

        // 4. Typed parameter ranges, defaults, secret-with-default refusal, and device OS matching.
        let secret_default = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Bad Secret Default",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo ok",
                        "parameters": [{
                            "name": "API_KEY",
                            "type": "string",
                            "required": false,
                            "secret": true,
                            "default": "hardcoded",
                        }],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((secret_default.status, error_code(&secret_default).as_str()), (400, "bad_request"));

        // Save a valid typed script with integer (min..max), choice, boolean (default), and string (max_len).
        let typed_r = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Typed Script",
                        "description": "Checks all parameter types",
                        "interpreter": "bash",
                        "body": "echo $COUNT $MODE $VERBOSE $TAG",
                        "parameters": [
                            { "name": "COUNT", "type": "integer", "required": true, "secret": false, "min": 1, "max": 10 },
                            { "name": "MODE", "type": "choice", "required": true, "secret": false, "choices": ["fast", "safe"] },
                            { "name": "VERBOSE", "type": "boolean", "required": false, "secret": false, "default": "false" },
                            { "name": "TAG", "type": "string", "required": false, "secret": false, "default": "std", "max_len": 5 }
                        ],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(typed_r.status, 201, "{}", typed_r.text());
        let typed: CreatedScript = serde_json::from_slice(&typed_r.body).expect("CreatedScript");
        let vid = typed.version.id;

        // Invalid runtime parameter values, missing required, undeclared extra, wrong target OS, unknown device OS.
        let bad_runs = [
            (linux_dev.as_str(), json!({ "COUNT": "11", "MODE": "fast" })),
            (linux_dev.as_str(), json!({ "COUNT": "0", "MODE": "fast" })),
            (linux_dev.as_str(), json!({ "COUNT": "abc", "MODE": "fast" })),
            (linux_dev.as_str(), json!({ "COUNT": "5", "MODE": "turbo" })),
            (linux_dev.as_str(), json!({ "COUNT": "5", "MODE": "fast", "VERBOSE": "yes" })),
            (linux_dev.as_str(), json!({ "COUNT": "5", "MODE": "fast", "TAG": "too-long" })),
            (linux_dev.as_str(), json!({ "MODE": "fast" })),
            (linux_dev.as_str(), json!({ "COUNT": "5", "MODE": "fast", "EXTRA": "1" })),
            (win_dev.as_str(), json!({ "COUNT": "5", "MODE": "fast" })),
            (unknown_os_dev.as_str(), json!({ "COUNT": "5", "MODE": "fast" })),
        ];
        for (dev_id, params) in bad_runs {
            let r = world
                .call(
                    "POST",
                    &jobs_url,
                    Some(&admin_s),
                    Some(
                        &json!({
                            "request_id": new_id().expect("id").as_str(),
                            "library": "tenant",
                            "script_version_id": vid.as_str(),
                            "device_ids": [dev_id],
                            "parameters": params,
                            "timeout_s": null,
                            "output_cap_bytes": null,
                            "expires_in_s": null,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "{dev_id} {params}");
        }

        // Valid run applies defaults (`VERBOSE=false`, `TAG=std`), verified via `claim_queued_jobs`.
        let ok_r = world
            .call(
                "POST",
                &jobs_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": vid.as_str(),
                        "device_ids": [linux_dev.as_str()],
                        "parameters": { "COUNT": "5", "MODE": "safe" },
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(ok_r.status, 201, "{}", ok_r.text());
        let created: CreatedJobs = serde_json::from_slice(&ok_r.body).expect("CreatedJobs");
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let claimed = tx.claim_queued_jobs(&linux_dev, 4, world.now_ms(), &sealing_keys()).await.expect("claim");
        let offer = claimed.claimed.iter().find(|c| c.offer.job_id == created.jobs[0].id).expect("offer");
        assert_eq!(offer.offer.script.env.get("COUNT").map(String::as_str), Some("5"));
        assert_eq!(offer.offer.script.env.get("MODE").map(String::as_str), Some("safe"));
        assert_eq!(offer.offer.script.env.get("VERBOSE").map(String::as_str), Some("false"));
        assert_eq!(offer.offer.script.env.get("TAG").map(String::as_str), Some("std"));
        drop(tx);

        owned.stop().await;
    });
}

#[test]
fn p14d_mt_70_mt_71_mt_99_approval_pinning_global_library_and_race_against_withdrawal() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_limited(p14d_bounds(), 8, None).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let tadmin = world.operator("tadmin", false).await;
        let tech = world.operator("tech", false).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Race Tenant").await;
        world.give(&tenant, &admin, &tadmin, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let dev_a = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 11).await;
        let dev_b = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 12).await;

        // 1. Seed a tenant script (v1 approved) AND a global script (v1 approved).
        let scripts_url = format!("/api/v1/tenants/{tenant}/scripts");
        let t_script_r = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Pinned Tenant Script",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo pinned-v1",
                        "parameters": [],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(t_script_r.status, 201);
        let t_script: CreatedScript = serde_json::from_slice(&t_script_r.body).expect("CreatedScript");
        let t_ver_id = t_script.version.id.clone();

        let g_script_id = new_id().expect("global script id");
        let g_ver_id = new_id().expect("global ver id");
        {
            let mut ptx = PlatformTx::begin(&world.db).await.expect("ptx");
            ptx.create_global_script(
                &NewScript {
                    id: g_script_id.clone(),
                    name: "Pinned Global Script".to_owned(),
                    description: String::new(),
                    created_by: admin.id.clone(),
                    created_ms: world.now_ms(),
                },
                &NewScriptVersion {
                    id: g_ver_id.clone(),
                    interpreter: Interpreter::Bash,
                    body: "echo global-v1".to_owned(),
                    parameters: Vec::new(),
                    os_families: vec![OsFamily::Linux],
                    timeout_s: 60,
                    output_cap_bytes: 65_536,
                    created_by: admin.id.clone(),
                    created_ms: world.now_ms(),
                },
            )
            .await
            .expect("global script");
            ptx.commit().await.expect("commit global");
        }

        let jobs_url = format!("/api/v1/tenants/{tenant}/jobs");
        let tech_s = world.session(&tech).await;
        let tadmin_stale_s = world.session(&tadmin).await;
        world.wall().advance_ms(300_000); // make both sessions stale

        // Unapproved global script: technician -> 403 permission_denied; stale tenant_admin -> 403 step_up_required.
        let unapp_global_body = |rid: &Id| {
            json!({
                "request_id": rid.as_str(),
                "library": "global",
                "script_version_id": g_ver_id.as_str(),
                "device_ids": [dev_a.as_str()],
                "parameters": {},
                "timeout_s": null,
                "output_cap_bytes": null,
                "expires_in_s": null,
            })
            .to_string()
        };
        let r_tech =
            world.call("POST", &jobs_url, Some(&tech_s), Some(&unapp_global_body(&new_id().expect("id")))).await;
        assert_eq!((r_tech.status, error_code(&r_tech).as_str()), (403, "permission_denied"));
        let r_stale = world
            .call("POST", &jobs_url, Some(&tadmin_stale_s), Some(&unapp_global_body(&new_id().expect("id"))))
            .await;
        assert_eq!((r_stale.status, error_code(&r_stale).as_str()), (403, "step_up_required"));

        // Approve BOTH tenant v1 and global v1.
        approve_tenant_version(world, &admin, &tenant, &t_ver_id, true).await;
        {
            let mut ptx = PlatformTx::begin(&world.db).await.expect("ptx");
            assert!(
                ptx.set_global_script_version_approval(&g_ver_id, true, &admin.id, world.now_ms())
                    .await
                    .expect("approve global")
                    .is_some()
            );
            ptx.commit().await.expect("commit global approval");
        }

        // Approved global version succeeds for technician WITHOUT fresh step-up, and pins global_script_version_id.
        let ok_g = world.call("POST", &jobs_url, Some(&tech_s), Some(&unapp_global_body(&new_id().expect("id")))).await;
        assert_eq!(ok_g.status, 201, "{}", ok_g.text());
        let g_created: CreatedJobs = serde_json::from_slice(&ok_g.body).expect("CreatedJobs");
        assert_eq!(g_created.jobs[0].global_script_version_id.as_ref(), Some(&g_ver_id));
        assert!(g_created.jobs[0].tenant_script_version_id.is_none());

        // Approved tenant version succeeds for technician WITHOUT fresh step-up, and pins tenant_script_version_id + body_sha256.
        let t_ok = world
            .call(
                "POST",
                &jobs_url,
                Some(&tech_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": t_ver_id.as_str(),
                        "device_ids": [dev_a.as_str()],
                        "parameters": {},
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(t_ok.status, 201, "{}", t_ok.text());
        let t_created: CreatedJobs = serde_json::from_slice(&t_ok.body).expect("CreatedJobs");
        assert_eq!(t_created.jobs[0].tenant_script_version_id.as_ref(), Some(&t_ver_id));
        assert_eq!(t_created.jobs[0].body_sha256, hex_encode(&sha256(b"echo pinned-v1")));

        // 2. MT-99 Place-13 concurrency race on TENANT script version: withdraw approval while technician's run waits on Place 13!
        let before_audit = world.tenant_audit(&tenant, &admin).await.len();
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut withdraw_tx = scope.begin(&world.db).await.expect("withdraw tx");
        withdraw_tx.lock_tenant(Hold::Shared).await.expect("tenant shared");
        assert!(
            withdraw_tx
                .set_tenant_script_version_approval(&t_ver_id, false, &admin.id, world.now_ms())
                .await
                .expect("withdraw")
                .is_some()
        );
        // Fire technician's run while `withdraw_tx` holds Place 13 exclusively.
        let race_body = json!({
            "request_id": new_id().expect("id").as_str(),
            "library": "tenant",
            "script_version_id": t_ver_id.as_str(),
            "device_ids": [dev_a.as_str()],
            "parameters": {},
            "timeout_s": null,
            "output_cap_bytes": null,
            "expires_in_s": null,
        })
        .to_string();
        let in_flight = flight(world, "POST", &jobs_url, &tech_s, Some(&race_body));
        until_waiting(&world.db, 1).await;
        withdraw_tx.commit().await.expect("commit withdrawal");
        let reply = landed(in_flight).await;
        assert_eq!((reply.status, error_code(&reply).as_str()), (403, "permission_denied"), "{}", reply.text());
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_audit, "refused race writes 0 audit");

        // 3. MT-99 Place-13 concurrency race on GLOBAL script version: withdraw approval while stale tenant_admin's run waits!
        let before_audit_g = world.tenant_audit(&tenant, &admin).await.len();
        let mut p_withdraw = PlatformTx::begin(&world.db).await.expect("p_withdraw");
        assert!(
            p_withdraw
                .set_global_script_version_approval(&g_ver_id, false, &admin.id, world.now_ms())
                .await
                .expect("withdraw global")
                .is_some()
        );
        let g_race_body = unapp_global_body(&new_id().expect("id"));
        let g_flight = flight(world, "POST", &jobs_url, &tadmin_stale_s, Some(&g_race_body));
        until_waiting(&world.db, 1).await;
        p_withdraw.commit().await.expect("commit global withdrawal");
        let g_reply = landed(g_flight).await;
        assert_eq!((g_reply.status, error_code(&g_reply).as_str()), (403, "step_up_required"), "{}", g_reply.text());
        assert_eq!(
            world.tenant_audit(&tenant, &admin).await.len(),
            before_audit_g,
            "refused global race writes 0 audit"
        );

        // 4. Place-11 device lock race against revoke_device (multi-device unsorted order [dev_b, dev_a]).
        approve_tenant_version(world, &admin, &tenant, &t_ver_id, true).await;
        let mut revoke_tx = scope.begin(&world.db).await.expect("revoke tx");
        revoke_tx.lock_tenant(Hold::Shared).await.expect("tenant shared");
        revoke_tx.revoke_device(&dev_a, world.now_ms()).await.expect("revoke dev_a");
        let multi_body = json!({
            "request_id": new_id().expect("id").as_str(),
            "library": "tenant",
            "script_version_id": t_ver_id.as_str(),
            "device_ids": [dev_b.as_str(), dev_a.as_str()],
            "parameters": {},
            "timeout_s": null,
            "output_cap_bytes": null,
            "expires_in_s": null,
        })
        .to_string();
        let rev_flight = flight(world, "POST", &jobs_url, &tech_s, Some(&multi_body));
        until_waiting(&world.db, 1).await;
        revoke_tx.commit().await.expect("commit revoke");
        let rev_reply = landed(rev_flight).await;
        assert_eq!((rev_reply.status, error_code(&rev_reply).as_str()), (409, "conflict"), "{}", rev_reply.text());

        owned.stop().await;
    });
}

#[test]
fn p14d_pr_144_tm_50_secret_custody_and_pr_158_idempotency() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(p14d_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let tech = world.operator("tech", false).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Secret Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_s = world.session(&tech).await;
        let dev = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 21).await;

        let scripts_url = format!("/api/v1/tenants/{tenant}/scripts");
        let jobs_url = format!("/api/v1/tenants/{tenant}/jobs");
        let adhoc_url = format!("/api/v1/tenants/{tenant}/jobs/ad-hoc");

        // Create & approve a script with one public param and one secret param.
        let sc_r = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Deploy Secret",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo $PUBLIC_NAME",
                        "parameters": [
                            { "name": "PUBLIC_NAME", "type": "string", "required": true, "secret": false, "max_len": 64 },
                            { "name": "DB_PASS", "type": "string", "required": true, "secret": true, "max_len": 128 }
                        ],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(sc_r.status, 201);
        let sc: CreatedScript = serde_json::from_slice(&sc_r.body).expect("CreatedScript");
        let ver_id = sc.version.id;
        approve_tenant_version(world, &admin, &tenant, &ver_id, true).await;

        let secret_val = "top-secret-password-9f8e7d6c";
        let secret_sha = ownrmm_proto::encoding::hex_encode(&sha256(secret_val.as_bytes()));
        let req_id = new_id().expect("request id");
        let run_body = |pass: &str, pub_val: &str| {
            json!({
                "request_id": req_id.as_str(),
                "library": "tenant",
                "script_version_id": ver_id.as_str(),
                "device_ids": [dev.as_str()],
                "parameters": { "PUBLIC_NAME": pub_val, "DB_PASS": pass },
                "timeout_s": null,
                "output_cap_bytes": null,
                "expires_in_s": null,
            })
            .to_string()
        };

        let before_audit = world.tenant_audit(&tenant, &admin).await.len();
        let r1 = world.call("POST", &jobs_url, Some(&tech_s), Some(&run_body(secret_val, "alpha"))).await;
        assert_eq!(r1.status, 201, "{}", r1.text());
        assert!(!r1.text().contains(secret_val), "response must not echo secret");
        let created1: CreatedJobs = serde_json::from_slice(&r1.body).expect("CreatedJobs");
        assert_eq!(created1.jobs.len(), 1);
        let job_id = created1.jobs[0].id.clone();

        // Check GET /jobs/{job_id}: secret value absent, secret name present.
        let show_r = world.call("GET", &format!("{jobs_url}/{job_id}"), Some(&tech_s), None).await;
        assert_eq!(show_r.status, 200);
        assert!(!show_r.text().contains(secret_val));
        let info: JobInfo = serde_json::from_slice(&show_r.body).expect("JobInfo");
        assert_eq!(info.secret_env, ["DB_PASS"]);

        // Check DB record: secret is sealed (`has_sealed_secret == true`) and `claim_queued_jobs` opens it with `sealing_keys`.
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let rec = tx.job_record(&job_id).await.expect("record").expect("exists");
        assert!(rec.has_sealed_secret, "secret must be sealed at rest");
        let claimed = tx.claim_queued_jobs(&dev, 4, world.now_ms(), &sealing_keys()).await.expect("claim");
        let offer = claimed.claimed.iter().find(|c| c.offer.job_id == job_id).expect("claimed offer");
        assert_eq!(offer.offer.script.env.get("PUBLIC_NAME").map(String::as_str), Some("alpha"));
        assert_eq!(offer.offer.script.env.get("DB_PASS").map(String::as_str), Some(secret_val));
        assert_eq!(offer.offer.script.secret_env, ["DB_PASS"]);
        drop(tx);

        // Check audit entry & server logs: zero trace of secret value OR its SHA-256 hash (TM-50).
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(audit_entries.len(), before_audit + 1);
        let create_entry = audit_entries.last().expect("job.create");
        assert_eq!(create_entry.entry.action, "job.create");
        let audit_json = String::from_utf8(create_entry.entry.canonical_bytes().expect("canonical")).expect("utf8");
        assert!(!audit_json.contains(secret_val), "audit leaked secret value");
        assert!(!audit_json.contains(&secret_sha), "audit leaked secret hash");
        assert!(audit_json.contains("DB_PASS"), "audit records secret parameter name");
        for line in world.server.log.lines() {
            assert!(!line.contains(secret_val), "server log leaked secret");
        }

        // PR-158: exact repeat returns identical job_id with 0 new audit entries.
        let r2 = world.call("POST", &jobs_url, Some(&tech_s), Some(&run_body(secret_val, "alpha"))).await;
        assert_eq!(r2.status, 201);
        let created2: CreatedJobs = serde_json::from_slice(&r2.body).expect("CreatedJobs");
        assert_eq!(created2.jobs[0].id, job_id);
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_audit + 1);

        // TM-50 + PR-158: repeat differing ONLY in secret value is still treated as the same request (no secret hash stored).
        let r3 = world.call("POST", &jobs_url, Some(&tech_s), Some(&run_body("different-secret-value", "alpha"))).await;
        assert_eq!(r3.status, 201);
        let created3: CreatedJobs = serde_json::from_slice(&r3.body).expect("CreatedJobs");
        assert_eq!(created3.jobs[0].id, job_id);
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_audit + 1);

        // PR-158: repeat differing in ANY non-secret field -> 409 conflict, 0 new audit.
        let r_conflict = world.call("POST", &jobs_url, Some(&tech_s), Some(&run_body(secret_val, "beta"))).await;
        assert_eq!((r_conflict.status, error_code(&r_conflict).as_str()), (409, "conflict"));
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_audit + 1);

        // Different operator reusing the same request_id UUID gets their own independent job.
        let r_admin = world.call("POST", &jobs_url, Some(&admin_s), Some(&run_body(secret_val, "beta"))).await;
        assert_eq!(r_admin.status, 201);
        let created_admin: CreatedJobs = serde_json::from_slice(&r_admin.body).expect("CreatedJobs");
        assert_ne!(created_admin.jobs[0].id, job_id);

        // PR-158: repeat by technician AFTER approval withdrawal is refused (403), not replayed.
        approve_tenant_version(world, &admin, &tenant, &ver_id, false).await;
        let r_after_withdraw = world.call("POST", &jobs_url, Some(&tech_s), Some(&run_body(secret_val, "alpha"))).await;
        assert_eq!((r_after_withdraw.status, error_code(&r_after_withdraw).as_str()), (403, "permission_denied"));

        // Ad-hoc secret custody + PR-158 idempotency + conflict.
        let adhoc_req = new_id().expect("adhoc req id");
        let adhoc_secret = "adhoc-secret-token-xyz";
        let adhoc_body = |token: &str, timeout: u32| {
            json!({
                "request_id": adhoc_req.as_str(),
                "device_ids": [dev.as_str()],
                "interpreter": "bash",
                "body": "echo ok",
                "args": [],
                "env": { "PLAIN": "1", "TOKEN": token },
                "stdin": null,
                "secret_env": ["TOKEN"],
                "timeout_s": timeout,
                "output_cap_bytes": 65_536,
                "expires_in_s": null,
            })
            .to_string()
        };
        let a1 = world.call("POST", &adhoc_url, Some(&admin_s), Some(&adhoc_body(adhoc_secret, 60))).await;
        assert_eq!(a1.status, 201);
        assert!(!a1.text().contains(adhoc_secret));
        let a1_jobs: CreatedJobs = serde_json::from_slice(&a1.body).expect("CreatedJobs");
        let a2 = world.call("POST", &adhoc_url, Some(&admin_s), Some(&adhoc_body("other-secret", 60))).await;
        assert_eq!(a2.status, 201);
        let a2_jobs: CreatedJobs = serde_json::from_slice(&a2.body).expect("CreatedJobs");
        assert_eq!(a2_jobs.jobs[0].id, a1_jobs.jobs[0].id);
        let a_conf = world.call("POST", &adhoc_url, Some(&admin_s), Some(&adhoc_body(adhoc_secret, 120))).await;
        assert_eq!((a_conf.status, error_code(&a_conf).as_str()), (409, "conflict"));

        owned.stop().await;
    });
}

/// Computes an env map of `K00..` entries whose exact worst-case `job.result_corrected` canonical audit
/// size equals `target_bytes` (so `65_536` fits and `65_537` overflows `ENTRY_BYTES` by 1 byte, MT-91).
fn build_env_for_exact_audit_bytes(tenant: &Id, device: &Id, target_bytes: usize) -> BTreeMap<String, String> {
    let dummy_job = Id::from_bytes([0x11; 16]);
    let mut env = BTreeMap::new();
    // Fill with 4,000-byte values until within ~4,500 bytes of target.
    for i in 0..20_u32 {
        let key = format!("K{i:02}");
        let mut trial = env.clone();
        trial.insert(key.clone(), "a".repeat(4000));
        if let Ok(sz) = worst_case_result_audit_bytes(tenant, &dummy_job, device, &[], &trial, &[])
            && sz + 200 <= target_bytes
        {
            env = trial;
        } else {
            break;
        }
    }
    // Add one final key `PAD` whose value length hits `target_bytes` exactly.
    let mut base = env.clone();
    base.insert("PAD".to_owned(), String::new());
    let base_sz =
        worst_case_result_audit_bytes(tenant, &dummy_job, device, &[], &base, &[]).expect("base fits under 65,536");
    assert!(target_bytes >= base_sz, "target {target_bytes} < base {base_sz}");
    let pad_len = target_bytes - base_sz;
    assert!(pad_len <= 4096, "pad_len {pad_len} exceeds 4096 per-value bound");
    env.insert("PAD".to_owned(), "z".repeat(pad_len));
    env
}

#[test]
fn p14d_mt_91_exact_65536_byte_audit_boundary_refused_without_truncation() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(p14d_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Boundary Tenant").await;
        let dev = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 31).await;
        let adhoc_url = format!("/api/v1/tenants/{tenant}/jobs/ad-hoc");

        // 1. Exact 65,536-byte worst-case canonical audit entry -> ACCEPTED (201) and untruncated!
        let env_exact = build_env_for_exact_audit_bytes(&tenant, &dev, ENTRY_BYTES);
        let dummy_job = Id::from_bytes([0x11; 16]);
        assert_eq!(
            worst_case_result_audit_bytes(&tenant, &dummy_job, &dev, &[], &env_exact, &[]).expect("fits"),
            ENTRY_BYTES
        );

        let before_audit = world.tenant_audit(&tenant, &admin).await.len();
        let ok_r = world
            .call(
                "POST",
                &adhoc_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [dev.as_str()],
                        "interpreter": "bash",
                        "body": "echo exact",
                        "args": [],
                        "env": env_exact,
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(ok_r.status, 201, "exact 65,536-byte worst-case audit must be accepted: {}", ok_r.text());
        let created: CreatedJobs = serde_json::from_slice(&ok_r.body).expect("CreatedJobs");
        let exact_job_id = created.jobs[0].id.clone();
        let audit_after_ok = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(audit_after_ok.len(), before_audit + 1);
        let create_bytes = audit_after_ok.last().expect("job.create").entry.canonical_bytes().expect("valid");
        assert!(create_bytes.len() <= ENTRY_BYTES);

        // Drive this exact-boundary job through worst-case `job.result_corrected` (output_mismatch +
        // replaced_server_state + without_grant + result_omitted_observed_start) to prove the audit
        // entry commits untruncated at <= 65,536 bytes!
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let claimed = tx.claim_queued_jobs(&dev, 4, world.now_ms(), &sealing_keys()).await.expect("claim");
            assert_eq!(claimed.claimed.len(), 1);
            tx.commit().await.expect("commit claim");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.record_job_ack(&dev, &JobAck::Accepted { job_id: exact_job_id.clone() }, world.now_ms())
                .await
                .expect("ack");
            tx.commit().await.expect("commit ack");

            // Cancel before grant so the job becomes `cancelled`, then let the agent report a mismatched result
            // (`job.result_corrected` — the largest possible audit event for a job!).
            let cancel_r = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant}/jobs/{exact_job_id}/cancel"),
                    Some(&admin_s),
                    Some("{}"),
                )
                .await;
            assert_eq!(cancel_r.status, 200);

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let outcome = tx
                .record_job_result(
                    &dev,
                    &JobResult {
                        job_id: exact_job_id.clone(),
                        state: ownrmm_proto::job::AgentJobState::FailedToStart,
                        exit_code: Some(-2_147_483_648),
                        started_ms: Some(u64::try_from(MAX_INT).expect("max_int")),
                        finished_ms: world.now_ms(),
                        output_bytes: u64::try_from(MAX_INT).expect("max_int"),
                        output_kept_bytes: 262_144,
                        output_sha256: Sha256Hex::of(b"wrong"),
                    },
                    world.now_ms(),
                )
                .await
                .expect("record worst-case result");
            assert!(matches!(outcome, JobResultOutcome::Recorded { output_mismatch: true, .. }));
            tx.commit().await.expect("commit result");
        }
        let audit_after_res = world.tenant_audit(&tenant, &admin).await;
        let res_entry = audit_after_res.last().expect("result_corrected");
        assert_eq!(res_entry.entry.action, "job.result_corrected");
        let res_bytes = res_entry.entry.canonical_bytes().expect("fits");
        assert!(res_bytes.len() <= ENTRY_BYTES, "canonical bytes {}", res_bytes.len());
        // Verify full env survived completely untruncated!
        if let Some(Value::Object(stored_env)) = res_entry.entry.detail.get("env") {
            assert_eq!(stored_env.len(), env_exact.len(), "env must never be truncated");
        } else {
            panic!("missing env object in job.result_corrected");
        }

        // 2. Add ONE byte (65,537 bytes) -> REFUSED (400 bad_request) BEFORE queueing, 0 jobs queued, 0 audit!
        let mut env_over = env_exact.clone();
        env_over.get_mut("PAD").expect("PAD").push('x');
        assert!(worst_case_result_audit_bytes(&tenant, &dummy_job, &dev, &[], &env_over, &[]).is_err());

        let before_refused_audit = world.tenant_audit(&tenant, &admin).await.len();
        let before_jobs: Page<JobSummary> = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&admin_s), None).await.body,
        )
        .expect("jobs");
        let over_r = world
            .call(
                "POST",
                &adhoc_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [dev.as_str()],
                        "interpreter": "bash",
                        "body": "echo over",
                        "args": [],
                        "env": env_over,
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((over_r.status, error_code(&over_r).as_str()), (400, "bad_request"), "65,537 bytes must be refused");
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_refused_audit, "0 audit entries on refusal");
        let after_jobs: Page<JobSummary> = serde_json::from_slice(
            &world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs"), Some(&admin_s), None).await.body,
        )
        .expect("jobs");
        assert_eq!(after_jobs.items.len(), before_jobs.items.len(), "0 jobs queued on 65,537-byte refusal");

        // 3. Also prove the exact 65,536 vs 65,537 boundary on library runs (`POST .../jobs`).
        let params_def: Vec<_> = env_exact
            .keys()
            .map(|k| {
                json!({
                    "name": k,
                    "type": "string",
                    "required": true,
                    "secret": false,
                    "max_len": 4096,
                })
            })
            .collect();
        let lib_sc_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/scripts"),
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Boundary Library Script",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo lib",
                        "parameters": params_def,
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(lib_sc_r.status, 201, "{}", lib_sc_r.text());
        let lib_sc: CreatedScript = serde_json::from_slice(&lib_sc_r.body).expect("CreatedScript");
        let jobs_url = format!("/api/v1/tenants/{tenant}/jobs");
        let lib_ok = world
            .call(
                "POST",
                &jobs_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": lib_sc.version.id.as_str(),
                        "device_ids": [dev.as_str()],
                        "parameters": env_exact,
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(lib_ok.status, 201, "library 65,536-byte run must succeed: {}", lib_ok.text());
        let lib_over = world
            .call(
                "POST",
                &jobs_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": lib_sc.version.id.as_str(),
                        "device_ids": [dev.as_str()],
                        "parameters": env_over,
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((lib_over.status, error_code(&lib_over).as_str()), (400, "bad_request"));

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}
#[test]
fn p14d_jobs_list_detail_cancel_and_output_pagination() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { jobs_page: 2, job_output_page: 2, ..p14d_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let tech = world.operator("tech", false).await;
        let auditor = world.operator("auditor", false).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Ops Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;
        let tech_s = world.session(&tech).await;
        let auditor_s = world.session(&auditor).await;

        let dev1 = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 41).await;
        let dev2 = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 42).await;

        // Create & approve a library script.
        let sc_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/scripts"),
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Output Script",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo out",
                        "parameters": [{
                            "name": "SECRET_TOKEN",
                            "type": "string",
                            "required": true,
                            "secret": true,
                            "max_len": 64,
                        }],
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        let sc: CreatedScript = serde_json::from_slice(&sc_r.body).expect("CreatedScript");
        approve_tenant_version(world, &admin, &tenant, &sc.version.id, true).await;

        let jobs_url = format!("/api/v1/tenants/{tenant}/jobs");
        // Queue 2 approved library jobs (on dev1 and dev2) and 1 ad-hoc job (on dev1).
        let lib_run = world
            .call(
                "POST",
                &jobs_url,
                Some(&tech_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": sc.version.id.as_str(),
                        "device_ids": [dev1.as_str(), dev2.as_str()],
                        "parameters": { "SECRET_TOKEN": "shh-123" },
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(lib_run.status, 201, "{}", lib_run.text());
        let lib_jobs: CreatedJobs = serde_json::from_slice(&lib_run.body).expect("CreatedJobs");
        assert_eq!(lib_jobs.jobs.len(), 2);
        let job_dev1 = lib_jobs.jobs.iter().find(|j| j.device_id == dev1).expect("dev1 job").id.clone();
        let job_dev2 = lib_jobs.jobs.iter().find(|j| j.device_id == dev2).expect("dev2 job").id.clone();

        let adhoc_run = world
            .call(
                "POST",
                &format!("{jobs_url}/ad-hoc"),
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [dev1.as_str()],
                        "interpreter": "bash",
                        "body": "echo adhoc",
                        "args": [],
                        "env": {},
                        "stdin": null,
                        "secret_env": [],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(adhoc_run.status, 201);
        let adhoc_job = serde_json::from_slice::<CreatedJobs>(&adhoc_run.body).expect("CreatedJobs").jobs[0].id.clone();

        // 1. Pagination and device_id filtering on GET .../jobs.
        let p1: Page<JobSummary> =
            serde_json::from_slice(&world.call("GET", &jobs_url, Some(&auditor_s), None).await.body).expect("p1");
        assert_eq!(p1.items.len(), 2);
        let after = p1.next_cursor.expect("cursor");
        let p2: Page<JobSummary> = serde_json::from_slice(
            &world.call("GET", &format!("{jobs_url}?after={after}"), Some(&auditor_s), None).await.body,
        )
        .expect("p2");
        assert_eq!(p2.items.len(), 1);
        assert!(p2.next_cursor.is_none());

        let filtered: Page<JobSummary> = serde_json::from_slice(
            &world.call("GET", &format!("{jobs_url}?device_id={dev2}"), Some(&auditor_s), None).await.body,
        )
        .expect("filtered");
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].id, job_dev2);

        // 2. Cancel queued `job_dev2` before grant -> immediately `cancelled`, secret erased, `cancel_owed: false`.
        let c1_r = world.call("POST", &format!("{jobs_url}/{job_dev2}/cancel"), Some(&tech_s), Some("{}")).await;
        assert_eq!(c1_r.status, 200, "{}", c1_r.text());
        let c1: CancelJobResponse = serde_json::from_slice(&c1_r.body).expect("CancelJobResponse");
        assert!(c1.changed);
        assert!(!c1.cancel_owed);
        assert_eq!(c1.job.summary.state, JobState::Cancelled);
        assert_eq!(c1.job.cancelled_by.as_ref(), Some(&tech.id));
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            let rec = tx.job_record(&job_dev2).await.expect("rec").expect("exists");
            assert!(!rec.has_sealed_secret, "cancel must erase sealed secret (PR-144)");
        }

        // 3. Claim, ack, and grant `job_dev1` -> `GET .../jobs/{job_id}` shows `granted` (PR-155);
        //    append 3 output pieces and paginate via `?from_offset=`; cancel after grant keeps `granted` + `cancel_owed: true`.
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let _ = tx.claim_queued_jobs(&dev1, 4, world.now_ms(), &sealing_keys()).await.expect("claim");
            tx.commit().await.expect("commit claim");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.record_job_ack(&dev1, &JobAck::Accepted { job_id: job_dev1.clone() }, world.now_ms())
                .await
                .expect("ack");
            tx.commit().await.expect("commit ack");

            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let _ = tx
                .request_job_start(
                    &dev1,
                    &StartRequest { job_id: job_dev1.clone(), nonce: StartNonce(FixedBytes([0x77; 32])) },
                    world.now_ms(),
                )
                .await
                .expect("grant");
            tx.commit().await.expect("commit grant");
        }

        // Before output arrives, `GET .../jobs/{job_id}` reflects the PR-155 `granted` state!
        let granted_info: JobInfo = serde_json::from_slice(
            &world.call("GET", &format!("{jobs_url}/{job_dev1}"), Some(&auditor_s), None).await.body,
        )
        .expect("JobInfo");
        assert_eq!(granted_info.summary.state, JobState::Granted);

        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            for (offset, stream, bytes) in [
                (0_u64, Stream::Stdout, &b"hello "[..]),
                (6_u64, Stream::Stdout, &b"world"[..]),
                (11_u64, Stream::Stderr, &b"!\n"[..]),
            ] {
                let mut tx = scope.begin(&world.db).await.expect("tx");
                tx.lock_tenant(Hold::Shared).await.expect("lock");
                tx.append_job_output(
                    &dev1,
                    &new_id().expect("chunk"),
                    &JobOutput { job_id: job_dev1.clone(), stream, offset, data: Bytes(bytes.to_vec()) },
                    world.now_ms(),
                )
                .await
                .expect("append output");
                tx.commit().await.expect("commit output");
            }
        }

        // After output arrives, state moves to `running` (PR-79).
        let running_info: JobInfo = serde_json::from_slice(
            &world.call("GET", &format!("{jobs_url}/{job_dev1}"), Some(&auditor_s), None).await.body,
        )
        .expect("JobInfo");
        assert_eq!(running_info.summary.state, JobState::Running);

        // Output pagination (page size = 2): technician reads approved job output, auditor refused 403.
        assert_eq!(
            world.call("GET", &format!("{jobs_url}/{job_dev1}/output"), Some(&auditor_s), None).await.status,
            403
        );
        assert_eq!(world.call("GET", &format!("{jobs_url}/{adhoc_job}/output"), Some(&tech_s), None).await.status, 403);
        assert_eq!(
            world.call("GET", &format!("{jobs_url}/{adhoc_job}/output"), Some(&admin_s), None).await.status,
            200
        );

        let out_p1_r = world.call("GET", &format!("{jobs_url}/{job_dev1}/output"), Some(&tech_s), None).await;
        assert_eq!(out_p1_r.status, 200);
        let out_p1: JobOutputPage = serde_json::from_slice(&out_p1_r.body).expect("out p1");
        assert_eq!(out_p1.items.len(), 2);
        assert_eq!(out_p1.items[0].data_b64, b64_encode(b"hello "));
        assert_eq!(out_p1.items[1].data_b64, b64_encode(b"world"));
        assert_eq!(out_p1.next_offset, Some(11));

        let out_p2_r =
            world.call("GET", &format!("{jobs_url}/{job_dev1}/output?from_offset=11"), Some(&tech_s), None).await;
        assert_eq!(out_p2_r.status, 200);
        let out_p2: JobOutputPage = serde_json::from_slice(&out_p2_r.body).expect("out p2");
        assert_eq!(out_p2.items.len(), 1);
        assert_eq!(out_p2.items[0].stream, Stream::Stderr);
        assert_eq!(out_p2.items[0].data_b64, b64_encode(b"!\n"));
        assert!(out_p2.next_offset.is_none());

        // Cancel after grant/running -> keeps state `running`, `cancel_owed: true`, `changed: true`; repeat -> `changed: false`.
        let cg1_r = world.call("POST", &format!("{jobs_url}/{job_dev1}/cancel"), Some(&tech_s), Some("{}")).await;
        assert_eq!(cg1_r.status, 200);
        let cg1: CancelJobResponse = serde_json::from_slice(&cg1_r.body).expect("CancelJobResponse");
        assert!(cg1.changed);
        assert!(cg1.cancel_owed);
        assert_eq!(cg1.job.summary.state, JobState::Running);
        assert!(cg1.job.summary.cancelled_ms.is_some());
        let cg2_r = world.call("POST", &format!("{jobs_url}/{job_dev1}/cancel"), Some(&tech_s), Some("{}")).await;
        assert_eq!(cg2_r.status, 200);
        let cg2: CancelJobResponse = serde_json::from_slice(&cg2_r.body).expect("CancelJobResponse");
        assert!(!cg2.changed);
        assert!(cg2.cancel_owed);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn p14d_review_regressions_cancel_race_versions_pagination_jsonb_roundtrip_and_secret_expansion() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { script_versions_page: 2, ..p14d_bounds() };
        let Some(owned) = World::start_limited(bounds, 8, None).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let tadmin = world.operator("tadmin", false).await;
        let tech = world.operator("tech", false).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Regression Tenant").await;
        world.give(&tenant, &admin, &tadmin, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_s = world.session(&tech).await;
        let dev = seed_device(world, &admin, &tenant, Some(OsFamily::Linux), 61).await;

        let scripts_url = format!("/api/v1/tenants/{tenant}/scripts");
        let jobs_url = format!("/api/v1/tenants/{tenant}/jobs");
        let adhoc_url = format!("/api/v1/tenants/{tenant}/jobs/ad-hoc");

        // 1. Finding #3: bounded pagination on GET .../scripts/{script_id}/versions with `?before=` cursor
        //    and SQL-side approval filtering for technicians.
        let s1: CreatedScript = serde_json::from_slice(
            &world
                .call(
                    "POST",
                    &scripts_url,
                    Some(&admin_s),
                    Some(
                        &json!({
                            "name": "Paged Versions Script",
                            "description": "",
                            "interpreter": "bash",
                            "body": "echo v1",
                            "parameters": [],
                            "os_families": ["linux"],
                            "timeout_s": 60,
                            "output_cap_bytes": 65_536,
                        })
                        .to_string(),
                    ),
                )
                .await
                .body,
        )
        .expect("CreatedScript");
        let sid = s1.script.id;
        let v1_id = s1.version.id;
        let v_url = format!("{scripts_url}/{sid}/versions");
        let mut ver_ids = vec![v1_id.clone()];
        for n in 2..=5_u32 {
            let r = world
                .call(
                    "POST",
                    &v_url,
                    Some(&admin_s),
                    Some(
                        &json!({
                            "interpreter": "bash",
                            "body": format!("echo v{n}"),
                            "parameters": [],
                            "os_families": ["linux"],
                            "timeout_s": 60,
                            "output_cap_bytes": 65_536,
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!(r.status, 201);
            let v: ScriptVersionInfo = serde_json::from_slice(&r.body).expect("ScriptVersionInfo");
            ver_ids.push(v.id);
        }
        // Approve v1, v3, v5 (leave v2, v4 unapproved).
        for idx in [0, 2, 4] {
            approve_tenant_version(world, &admin, &tenant, &ver_ids[idx], true).await;
        }
        // Admin pages 5 versions with page size 2: [5,4], [3,2], [1].
        let ap1: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &v_url, Some(&admin_s), None).await.body).expect("ap1");
        assert_eq!(ap1.items.iter().map(|v| v.version).collect::<Vec<_>>(), [5, 4]);
        assert_eq!(ap1.next_cursor.as_deref(), Some("4"));
        let ap2: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &format!("{v_url}?before=4"), Some(&admin_s), None).await.body)
                .expect("ap2");
        assert_eq!(ap2.items.iter().map(|v| v.version).collect::<Vec<_>>(), [3, 2]);
        assert_eq!(ap2.next_cursor.as_deref(), Some("2"));
        let ap3: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &format!("{v_url}?before=2"), Some(&admin_s), None).await.body)
                .expect("ap3");
        assert_eq!(ap3.items.iter().map(|v| v.version).collect::<Vec<_>>(), [1]);
        assert!(ap3.next_cursor.is_none());
        // Technician sees only approved [5, 3] then [1] directly from SQL.
        let tp1: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &v_url, Some(&tech_s), None).await.body).expect("tp1");
        assert_eq!(tp1.items.iter().map(|v| v.version).collect::<Vec<_>>(), [5, 3]);
        assert_eq!(tp1.next_cursor.as_deref(), Some("3"));
        let tp2: Page<ScriptVersionInfo> =
            serde_json::from_slice(&world.call("GET", &format!("{v_url}?before=3"), Some(&tech_s), None).await.body)
                .expect("tp2");
        assert_eq!(tp2.items.iter().map(|v| v.version).collect::<Vec<_>>(), [1]);
        assert!(tp2.next_cursor.is_none());
        // Malformed `?before=` cursor -> 400.
        assert_eq!(world.call("GET", &format!("{v_url}?before=0"), Some(&admin_s), None).await.status, 400);
        assert_eq!(world.call("GET", &format!("{v_url}?before=abc"), Some(&admin_s), None).await.status, 400);

        // 2. Finding #2: round-trip a script version whose compact canonical `parameters` is near 262,144 bytes
        //    (PostgreSQL `jsonb::text` inserts spaces after every `:` and `,`, expanding past 262,160 bytes).
        let big_choices: Vec<String> = (0..64_u32).map(|i| format!("c{i:02}-{}", "x".repeat(55))).collect();
        let big_params: Vec<_> = (0..64_u32)
            .map(|i| {
                json!({
                    "name": format!("P{i:02}"),
                    "type": "choice",
                    "description": "d",
                    "required": false,
                    "secret": false,
                    "choices": big_choices,
                })
            })
            .collect();
        let big_r = world
            .call(
                "POST",
                &scripts_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "name": "Big Params Script",
                        "description": "",
                        "interpreter": "bash",
                        "body": "echo big",
                        "parameters": big_params,
                        "os_families": ["linux"],
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(big_r.status, 201, "{}", big_r.text());
        let big: CreatedScript = serde_json::from_slice(&big_r.body).expect("big script");
        let read_big = world
            .call("GET", &format!("{scripts_url}/{}/versions/{}", big.script.id, big.version.id), Some(&admin_s), None)
            .await;
        assert_eq!(read_big.status, 200, "expanded jsonb::text must read back cleanly: {}", read_big.text());
        let big_ver: ScriptVersionInfo = serde_json::from_slice(&read_big.body).expect("ScriptVersionInfo");
        assert_eq!(big_ver.parameters.len(), 64);

        // 3. Finding #4: 3x canonical escape expansion of secret env returns 400 BadRequest, never 500 Internal.
        let mut newline_secrets = serde_json::Map::new();
        let mut secret_names = Vec::new();
        let newlines = "\n".repeat(3000);
        for i in 0..40_u32 {
            let name = format!("S{i:02}");
            newline_secrets.insert(name.clone(), json!(newlines));
            secret_names.push(name);
        }
        let exp_r = world
            .call(
                "POST",
                &adhoc_url,
                Some(&admin_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [dev.as_str()],
                        "interpreter": "bash",
                        "body": "echo ok",
                        "args": [],
                        "env": newline_secrets,
                        "stdin": null,
                        "secret_env": secret_names,
                        "timeout_s": 60,
                        "output_cap_bytes": 65_536,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!((exp_r.status, error_code(&exp_r).as_str()), (400, "bad_request"), "{}", exp_r.text());

        // 4. Finding #1: MT-95 / MT-99 Place-13 concurrency race on technician `POST .../jobs/{job_id}/cancel`
        //    against approval withdrawal: technician blocks on Place 13, sees withdrawal, rolls back cancel (`403`),
        //    leaves job `queued` with 0 audit entries.
        let run_ok = world
            .call(
                "POST",
                &jobs_url,
                Some(&tech_s),
                Some(
                    &json!({
                        "request_id": new_id().expect("id").as_str(),
                        "library": "tenant",
                        "script_version_id": v1_id.as_str(),
                        "device_ids": [dev.as_str()],
                        "parameters": {},
                        "timeout_s": null,
                        "output_cap_bytes": null,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(run_ok.status, 201);
        let target_job = serde_json::from_slice::<CreatedJobs>(&run_ok.body).expect("CreatedJobs").jobs[0].id.clone();

        let before_cancel_audit = world.tenant_audit(&tenant, &admin).await.len();
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut withdraw_tx = scope.begin(&world.db).await.expect("withdraw tx");
        withdraw_tx.lock_tenant(Hold::Shared).await.expect("tenant shared");
        assert!(
            withdraw_tx
                .set_tenant_script_version_approval(&v1_id, false, &admin.id, world.now_ms())
                .await
                .expect("withdraw")
                .is_some()
        );
        let cancel_flight = flight(world, "POST", &format!("{jobs_url}/{target_job}/cancel"), &tech_s, Some("{}"));
        until_waiting(&world.db, 1).await;
        withdraw_tx.commit().await.expect("commit withdrawal");
        let cancel_reply = landed(cancel_flight).await;
        assert_eq!(
            (cancel_reply.status, error_code(&cancel_reply).as_str()),
            (403, "permission_denied"),
            "{}",
            cancel_reply.text()
        );
        assert_eq!(
            world.tenant_audit(&tenant, &admin).await.len(),
            before_cancel_audit,
            "rolled-back cancel writes 0 audit"
        );
        let still_queued: JobInfo = serde_json::from_slice(
            &world.call("GET", &format!("{jobs_url}/{target_job}"), Some(&admin_s), None).await.body,
        )
        .expect("JobInfo");
        assert_eq!(still_queued.summary.state, JobState::Queued, "job must remain queued after rolled-back cancel");

        // 5. Test gap #3: `Change::rejudge` re-checks step-up expiry at `Change::commit` after waiting on Place 14
        //    (`TenantHead`) when a fresh proof crosses the 5-minute boundary while waiting!
        let tadmin_fresh_s = world.session(&tadmin).await;
        let unapproved_v2 = ver_ids[1].clone();
        let before_stepup_audit = world.tenant_audit(&tenant, &admin).await.len();
        let mut head_tx = scope.begin(&world.db).await.expect("head tx");
        head_tx.lock_tenant(Hold::Shared).await.expect("tenant shared");
        // Queue a pending tenant audit record so `lock_audit_chains()` locks Place 14 (`TenantHead`), then
        // roll back `head_tx` after advancing the wall clock so 0 extra audit entries remain.
        head_tx.audit(ownrmm_db::AuditRecord {
            time_ms: world.now_ms(),
            actor: ownrmm_proto::audit::AuditActor::Operator(admin.id.clone()),
            action: "tenant.test_hold".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        head_tx.lock_audit_chains().await.expect("lock tenant head");
        let stepup_body = json!({
            "request_id": new_id().expect("id").as_str(),
            "library": "tenant",
            "script_version_id": unapproved_v2.as_str(),
            "device_ids": [dev.as_str()],
            "parameters": {},
            "timeout_s": null,
            "output_cap_bytes": null,
            "expires_in_s": null,
        })
        .to_string();
        let commit_flight = flight(world, "POST", &jobs_url, &tadmin_fresh_s, Some(&stepup_body));
        until_waiting(&world.db, 1).await;
        // Advance wall clock past the 5-minute step-up proof window before releasing Place 14!
        world.wall().advance_ms(300_000);
        drop(head_tx);
        let stepup_reply = landed(commit_flight).await;
        assert_eq!(
            (stepup_reply.status, error_code(&stepup_reply).as_str()),
            (403, "step_up_required"),
            "{}",
            stepup_reply.text()
        );
        // Rolled back cleanly: 0 audit entries added.
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), before_stepup_audit);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}
