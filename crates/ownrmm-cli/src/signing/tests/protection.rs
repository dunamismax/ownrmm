//! Protection-floor signing commands (`SI-118` to `SI-120`, `PF-13`, `PF-14`, `PF-17`, `PF-23`, `Q-155`):
//! verified diffs, removed-signer handling, 365-day default / 400-day cap, target verification against a lying
//! server (`SI-111` to `SI-116`), offline files, and round-trips into `ownrmm-cli signing take-back`.

use ownrmm_proto::api::{PolicyStatementRequest, ProtectionExceptionsRequest, UninstallDeviceRequest};
use ownrmm_proto::encoding::Sha256Hex;
use ownrmm_proto::intent::protection::{Exception, PcAct, TenantExceptions, in_order};
use ownrmm_proto::intent::{
    ProtectionSigningAct, ProtectionSigningRequest, SIGNER_CLOCK_MS, SignedProtectionRequest, WithdrawalsFile,
};
use ownrmm_proto::json::Value;

use super::*;

fn exc(setting: &str, value: &str) -> Exception {
    Exception {
        family: "defender".to_owned(),
        setting: setting.to_owned(),
        value: Value::Str(value.to_owned()),
        until_ms: None,
    }
}

fn signed_tenant_exceptions(tenant: Id, signer: &SigningKey, signed_ms: u64, items: Vec<Exception>) -> Envelope {
    let doc = TenantExceptions {
        tenant_id: tenant,
        signed_ms,
        expires_ms: signed_ms + 365 * DAY,
        exceptions: in_order(items),
    };
    doc.sign(signer).expect("sign tenant exceptions")
}

fn exceptions_req(current: Option<Envelope>, desired: Vec<Exception>) -> ProtectionSigningRequest {
    ProtectionSigningRequest {
        request_id: id(71),
        tenant_id: id(9),
        server_ms: NOW,
        key_list: good_list(),
        protection_act: ProtectionSigningAct::TenantExceptions {
            current_exceptions: current,
            desired_exceptions: desired,
        },
    }
}

fn pc_exception_req(byte: u8, name: &str, statement_id: Id, items: Vec<Exception>) -> ProtectionSigningRequest {
    ProtectionSigningRequest {
        request_id: id(72),
        tenant_id: id(9),
        server_ms: NOW,
        key_list: good_list(),
        protection_act: ProtectionSigningAct::PcException {
            target: pc_target(byte, name).target,
            site: "Front desk".to_owned(),
            statement_id,
            policy_sha256: Sha256Hex([0x42; 32]),
            exceptions: items,
            expires_ms: NOW + 7 * DAY,
        },
    }
}

fn remove_agent_req(byte: u8, name: &str, uninstall_id: Id) -> ProtectionSigningRequest {
    ProtectionSigningRequest {
        request_id: id(73),
        tenant_id: id(9),
        server_ms: NOW,
        key_list: good_list(),
        protection_act: ProtectionSigningAct::RemoveAgent {
            target: pc_target(byte, name).target,
            site: "Front desk".to_owned(),
            uninstall_request_id: uninstall_id,
            expires_ms: NOW + 7 * DAY,
        },
    }
}

fn answers_for(req: &ProtectionSigningRequest) -> Vec<String> {
    vec![http("200 OK", &serde_json::to_string(req).expect("json")), DONE.to_owned()]
}

fn unbroken(text: &str) -> String {
    let mut joined = String::new();
    for line in text.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("+ ") {
            joined.push_str(rest);
        } else {
            joined.push('\n');
            joined.push_str(line);
        }
    }
    joined
}

fn run_cmd(
    folder: &Folder,
    answers: Vec<String>,
    does: Vec<Does>,
    cmd: Command,
) -> (Result<(), End>, String, Option<SignedProtectionRequest>) {
    let (address, told) = server(answers);
    let home = alices_home_once(folder, &address);
    let mut screen = Scripted::new(does);
    let end = carry_out(&mut screen, &AROUND, &home, &cmd);
    let submitted = told
        .try_iter()
        .find(|one| one.head.starts_with("POST /api/v1/signing/submit-protection "))
        .map(|one| json::decode(&one.body, 1 << 20).expect("SignedProtectionRequest"));
    (end, unbroken(&screen.text()), submitted)
}

#[test]
fn si_118_exceptions_diff_365_default_400_cap_empty_and_unknown_signer() {
    // 1. Verified diff (ADDED / UNCHANGED / REMOVED), 400-day cap rejection then 365-day default on Enter.
    let current = signed_tenant_exceptions(
        id(9),
        &alice(),
        NOW - HOUR,
        vec![exc("realtime_protection", "off"), exc("cloud_protection", "off")],
    );
    let req = exceptions_req(Some(current), vec![exc("realtime_protection", "off"), exc("pua_protection", "audit")]);
    let folder = Folder::new();
    let (end, text, submitted) = run_cmd(
        &folder,
        answers_for(&req),
        vec![
            Does::Types("k7qf-2mxd"),
            Does::Types("401"), // rejected: > 400 days
            Does::Types(""),    // Enter accepts 365-day default (Q-155)
            Does::Hides(PASSPHRASE),
        ],
        Command::Exceptions(None),
    );
    assert_eq!(end, Ok(()), "{text}");
    assert!(text.contains("ADDED (1):"), "{text}");
    assert!(text.contains("pua_protection"), "{text}");
    assert!(text.contains("UNCHANGED (1):"), "{text}");
    assert!(text.contains("realtime_protection"), "{text}");
    assert!(text.contains("REMOVED (1):"), "{text}");
    assert!(text.contains("cloud_protection"), "{text}");
    assert!(text.contains("1 to 400"), "{text}");

    let hand_in = submitted.expect("submitted");
    assert_eq!(hand_in.request_id, req.request_id);
    let list = KeyList::read(&req.key_list, &anchor()).expect("list");
    let parsed = list.protection_exceptions(&hand_in.envelope).expect("valid tenant exceptions");
    assert_eq!(parsed.signed_ms, NOW);
    assert_eq!(parsed.expires_ms, NOW + 365 * DAY);
    assert_eq!(parsed.exceptions.len(), 2);

    // Saved file exists with `{"exceptions_list": ...}` matching `ProtectionExceptionsRequest`.
    let saved_path = folder.home().protection_exceptions_path(NOW);
    let saved_text = fs::read_to_string(&saved_path).expect("saved file");
    let saved: ProtectionExceptionsRequest = serde_json::from_str(&saved_text).expect("ProtectionExceptionsRequest");
    assert_eq!(saved.exceptions_list, hand_in.envelope);

    // 2. Previous list signed by a removed key (`UnknownSigner`, PF-13 item 3): warns loudly & shows full list.
    let removed_key = key(KeyFamily::Operator, 99);
    let removed_current =
        signed_tenant_exceptions(id(9), &removed_key, NOW - 1_000, vec![exc("realtime_protection", "off")]);
    let req_removed = exceptions_req(Some(removed_current), vec![]);
    let folder2 = Folder::new();
    let (end2, text2, sub2) = run_cmd(
        &folder2,
        answers_for(&req_removed),
        vec![Does::Types("k7qf-2mxd"), Does::Types("30"), Does::Hides(PASSPHRASE)],
        Command::Exceptions(None),
    );
    assert_eq!(end2, Ok(()), "{text2}");
    assert!(text2.contains("no longer on this tenant's key list"), "{text2}");
    assert!(text2.contains("EMPTY (0 items)"), "{text2}");
    let parsed2 = list.protection_exceptions(&sub2.expect("sub2").envelope).expect("valid empty list");
    assert!(parsed2.exceptions.is_empty());
    assert_eq!(parsed2.expires_ms, parsed2.signed_ms + 30 * DAY);
}

#[test]
fn si_118_lying_server_wrong_tenant_tampered_future_and_hidden_history() {
    // 1. Lying server sends a current_exceptions envelope from another tenant -> refused before display.
    let foreign_current =
        signed_tenant_exceptions(id(88), &alice(), NOW - HOUR, vec![exc("realtime_protection", "off")]);
    let req_foreign = exceptions_req(Some(foreign_current), vec![]);
    let (end, text, sub) =
        run_cmd(&Folder::new(), answers_for(&req_foreign), vec![Does::Types("k7qf-2mxd")], Command::Exceptions(None));
    assert!(matches!(end, Err(End::Cannot(_))), "{end:?}\n{text}");
    assert!(sub.is_none());
    assert!(!text.contains("TENANT PROTECTION EXCEPTIONS LIST"), "{text}");

    // 2. Lying server tampers with signature of current_exceptions -> refused before display.
    let mut tampered = signed_tenant_exceptions(id(9), &alice(), NOW - HOUR, vec![exc("realtime_protection", "off")]);
    tampered.signature.0[0] ^= 0xff;
    let req_tampered = exceptions_req(Some(tampered), vec![]);
    let (end, text, sub) =
        run_cmd(&Folder::new(), answers_for(&req_tampered), vec![Does::Types("k7qf-2mxd")], Command::Exceptions(None));
    assert!(matches!(end, Err(End::Cannot(_))), "{end:?}\n{text}");
    assert!(sub.is_none());

    // 3. Lying server sends current_exceptions with signed_ms >= NOW + SIGNER_CLOCK_MS -> refused (`SI-118`).
    let far_future = signed_tenant_exceptions(id(9), &alice(), NOW + SIGNER_CLOCK_MS, vec![]);
    let req_future = exceptions_req(Some(far_future), vec![]);
    let (end, text, sub) =
        run_cmd(&Folder::new(), answers_for(&req_future), vec![Does::Types("k7qf-2mxd")], Command::Exceptions(None));
    assert!(matches!(end, Err(End::Cannot(_))), "{end:?}\n{text}");
    assert!(sub.is_none());

    // 4. Lying server hides previous list that this tool signed earlier (`signed.json` history):
    // warns loudly AND bumps `signed_ms = local_signed_ms + 1`!
    let folder = Folder::new();
    let mut rec = Record::default();
    rec.add_tenant_exceptions(&id(9), NOW + 500, NOW + 365 * DAY, 2);
    folder.home().put_record(&rec).expect("seed record");

    let req_hidden = exceptions_req(None, vec![exc("realtime_protection", "off")]);
    let (end, text, sub) = run_cmd(
        &folder,
        answers_for(&req_hidden),
        vec![Does::Types("k7qf-2mxd"), Does::Types(""), Does::Hides(PASSPHRASE)],
        Command::Exceptions(None),
    );
    assert_eq!(end, Ok(()), "{text}");
    assert!(text.contains("hiding active exceptions"), "{text}");
    let list = KeyList::read(&req_hidden.key_list, &anchor()).expect("list");
    let parsed = list.protection_exceptions(&sub.expect("sub").envelope).expect("valid");
    assert_eq!(parsed.signed_ms, NOW + 501, "signed_ms must strictly exceed local history");
}

#[test]
fn si_119_pc_exception_verified_pin_lying_server_swap_and_take_back_round_trip() {
    let folder = Folder::new();
    let real_pc = pc_target(1, "RECEPTION-1").target;
    let fake_pc = pc_target(2, "RECEPTION-1").target; // same hostname, different device key!
    pin_targets_at(folder.home().folder(), &id(9), &[&real_pc], None);

    // 1. Lying server swaps RECEPTION-1 to another device key -> hard conflict warning, refuses when real PC's code is typed!
    let swapped_req = pc_exception_req(2, "RECEPTION-1", id(81), vec![exc("realtime_protection", "off")]);
    let real_pin: &'static str = Box::leak(real_pc.pin_code(&id(9)).to_string().into_boxed_str());
    let (end_swap, text_swap, sub_swap) = run_cmd(
        &folder,
        answers_for(&swapped_req),
        vec![
            Does::Types("k7qf-2mxd"),
            Does::Types(real_pin),
            Does::Types(""), // abort on second prompt
        ],
        Command::PcException(None),
    );
    assert!(end_swap.is_err(), "{text_swap}");
    assert!(sub_swap.is_none(), "must NOT sign swapped target PC");
    assert_ne!(fake_pc.pin_code(&id(9)).to_string(), real_pin);

    // 2. Honest target (pinned RECEPTION-1) signs cleanly, writes PolicyStatementRequest file, and round-trips into take-back!
    let stmt_id = id(82);
    let honest_req = pc_exception_req(1, "RECEPTION-1", stmt_id.clone(), vec![exc("realtime_protection", "off")]);
    let (end_ok, text_ok, sub_ok) = run_cmd(
        &folder,
        answers_for(&honest_req),
        vec![Does::Types("k7qf-2mxd"), Does::Hides(PASSPHRASE)],
        Command::PcException(None),
    );
    assert_eq!(end_ok, Ok(()), "{text_ok}");
    let hand_in = sub_ok.expect("submitted");
    let list = KeyList::read(&honest_req.key_list, &anchor()).expect("list");
    let stmt = list.protection_statement(&hand_in.envelope).expect("valid pc statement");
    assert_eq!(stmt.statement_id, stmt_id);
    assert!(matches!(stmt.act, PcAct::Exceptions(_)));

    let saved_path = folder.home().pc_exception_path(&stmt_id, NOW);
    let saved: PolicyStatementRequest =
        serde_json::from_str(&fs::read_to_string(&saved_path).expect("saved")).expect("PolicyStatementRequest");
    assert_eq!(saved.policy_sha256, Sha256Hex([0x42; 32]));
    assert_eq!(saved.statement, hand_in.envelope);

    // 3. Round-trip directly into `ownrmm-cli signing take-back` from local `signed.json` (zero server file needed!).
    let mut tb_screen = Scripted::new([
        Does::Types("yes"),      // clock confirmation
        Does::Types("1"),        // pick the signed pc-exception
        Does::Hides(PASSPHRASE), // passphrase
        Does::Types(""),         // Enter alone: skip network upload, keep file
    ]);
    let tb_end = carry_out(&mut tb_screen, &AROUND, &folder.home(), &Command::TakeBack(None));
    let tb_text = unbroken(&tb_screen.text());
    assert_eq!(tb_end, Ok(()), "{tb_text}");
    assert!(tb_text.contains("protection exceptions for RECEPTION-1"), "{tb_text}");
    assert!(!tb_text.contains("the script can run"), "SI-105 protection wording must not say 'script': {tb_text}");

    let wb_text = fs::read_to_string(folder.home().taken_back_path(NOW)).expect("taken-back file");
    let wb = WithdrawalsFile::parse(&wb_text).expect("WithdrawalsFile");
    assert_eq!(wb.withdrawals().len(), 1);
    assert_eq!(wb.withdrawals()[0].withdrawal.device_id.as_ref(), Some(&id(1)));
}

#[test]
fn si_120_remove_agent_verified_pin_and_take_back_round_trip() {
    let folder = Folder::new();
    let real_pc = pc_target(3, "BILLING-1").target;
    pin_targets_at(folder.home().folder(), &id(9), &[&real_pc], None);

    let uninstall_id = id(83);
    let req = remove_agent_req(3, "BILLING-1", uninstall_id.clone());
    let (end, text, sub) = run_cmd(
        &folder,
        answers_for(&req),
        vec![Does::Types("k7qf-2mxd"), Does::Hides(PASSPHRASE)],
        Command::RemoveAgent(None),
    );
    assert_eq!(end, Ok(()), "{text}");
    assert!(text.contains("SIGNED AGENT REMOVAL"), "{text}");
    assert!(text.contains("signed-script mode until removal"), "{text}");

    let hand_in = sub.expect("submitted");
    let list = KeyList::read(&req.key_list, &anchor()).expect("list");
    let stmt = list.protection_statement(&hand_in.envelope).expect("valid remove_agent");
    assert_eq!(stmt.statement_id, uninstall_id);
    assert!(matches!(stmt.act, PcAct::RemoveAgent));

    let saved_path = folder.home().remove_agent_path(&uninstall_id, NOW);
    let saved: UninstallDeviceRequest =
        serde_json::from_str(&fs::read_to_string(&saved_path).expect("saved")).expect("UninstallDeviceRequest");
    assert_eq!(saved.statement, Some(hand_in.envelope));

    // Round-trip into `signing take-back` from local `signed.json`.
    let mut tb_screen = Scripted::new([Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE), Does::Types("")]);
    let tb_end = carry_out(&mut tb_screen, &AROUND, &folder.home(), &Command::TakeBack(None));
    let tb_text = unbroken(&tb_screen.text());
    assert_eq!(tb_end, Ok(()), "{tb_text}");
    assert!(tb_text.contains("signed agent removal for BILLING-1"), "{tb_text}");
    assert!(tb_text.contains("agent can still be removed"), "{tb_text}");
}

#[test]
fn si_118_cross_command_refusal_sign_refuses_protection_and_vice_versa() {
    // `ownrmm-cli sign` refuses a protection request and names the right command.
    let req = exceptions_req(None, vec![exc("realtime_protection", "off")]);
    let (end, _text, sub) = run_cmd(&Folder::new(), answers_for(&req), vec![Does::Types("k7qf-2mxd")], Command::Sign);
    match end {
        Err(End::Cannot(msg)) => assert!(msg.contains("ownrmm-cli signing exceptions"), "{msg}"),
        other => panic!("expected refusal, got {other:?}"),
    }
    assert!(sub.is_none());

    // `ownrmm-cli signing pc-exception` refuses a `RemoveAgent` request.
    let rm_req = remove_agent_req(1, "RECEPTION-1", id(84));
    let (end2, _text2, sub2) =
        run_cmd(&Folder::new(), answers_for(&rm_req), vec![Does::Types("k7qf-2mxd")], Command::PcException(None));
    assert!(matches!(end2, Err(End::Cannot(_))), "{end2:?}");
    assert!(sub2.is_none());
}
