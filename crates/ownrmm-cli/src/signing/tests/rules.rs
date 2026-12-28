//! A rule in the tool: what is shown, what is refused, what is remembered, and what a PC makes of it (`SI-87`).

use ownrmm_proto::intent::{Over, RulePc, RuleSigningRequest, RuleTimes, SignedRuleRequest, SignedTrigger, UtcOffset};

use super::*;

/// 2027-03-28 01:00 UTC and 2027-10-31 01:00 UTC: when the clocks of Berlin change.
const SUMMER: u64 = 1_806_195_600_000;
const WINTER: u64 = 1_824_944_400_000;

fn berlin(weekdays: u8, local_minute: u16) -> SignedTrigger {
    let offset = |from_ms, utc_offset_min| UtcOffset { from_ms, utc_offset_min };
    SignedTrigger::Schedule(RuleTimes {
        weekdays,
        local_minute,
        offsets: vec![offset(NOW - 30 * DAY, 60), offset(SUMMER, 120), offset(WINTER, 60)],
        start_within_s: 90_000,
    })
}

/// An honest rule: every working day at 02:30 in Berlin, for the whole tenant, for 180 days.
pub fn rule() -> RuleSigningRequest {
    RuleSigningRequest {
        request_id: id(50),
        tenant_id: id(9),
        server_ms: NOW,
        rule_id: id(60),
        rule_name: "Nightly cleanup".to_owned(),
        signature_ends_ms: NOW + 180 * DAY,
        trigger: berlin(0b001_1111, 150),
        time_zone: Some("Europe/Berlin".to_owned()),
        aimed_at: "every PC of the tenant".to_owned(),
        interpreter: Interpreter::Powershell,
        body: "Remove-Item $env:FOLDER -Recurse".to_owned(),
        env: BTreeMap::from([("FOLDER".to_owned(), "C:\\Temp".to_owned())]),
        timeout_s: 300,
        output_cap_bytes: 65_536,
        pcs: None,
        key_list: list_of(&root(), 5, NOW - DAY, 300 * DAY, &[(&alice(), "Alice")]),
    }
}

fn for_two(mut rule: RuleSigningRequest) -> RuleSigningRequest {
    let pc = |byte, name| RulePc { target: pc_target(byte, name).target, site: "Front desk".to_owned() };
    rule.pcs = Some(vec![pc(1, "RECEPTION-1"), pc(2, "RECEPTION-2")]);
    rule.aimed_at = "the site Front desk".to_owned();
    rule
}

struct Seen {
    end: Result<(), End>,
    /// Without the breaks that the narrow screen makes.
    text: String,
    handed_in: Option<SignedRuleRequest>,
}

fn sign_in(folder: &Folder, answers: Vec<String>, does: Vec<Does>) -> Seen {
    let (address, told) = server(answers);
    let home = alices_home_once(folder, &address);
    let mut screen = Scripted::new(does);
    let end = carry_out(&mut screen, &AROUND, &home, &Command::Sign);
    let handed_in = told
        .try_iter()
        .find(|one| one.head.starts_with("POST /api/v1/signing/submit-rule "))
        .map(|one| json::decode(&one.body, 1 << 20).expect("a hand-in"));
    let text = unbroken(&screen.text());
    Seen { end, text, handed_in }
}

/// Joins the lines that the tool broke: each goes on after spaces and a plus sign.
fn unbroken(text: &str) -> String {
    let mut joined = String::new();
    for line in text.lines() {
        match line.trim_start().strip_prefix("+ ") {
            Some(rest) if line.starts_with(' ') => joined.push_str(rest),
            _ => {
                joined.push('\n');
                joined.push_str(line);
            }
        }
    }
    joined
}

fn answers(rule: &RuleSigningRequest) -> Vec<String> {
    vec![http("200 OK", &serde_json::to_string(rule).expect("json")), DONE.to_owned()]
}

fn pin_rule_targets(home: &Home, rule: &RuleSigningRequest) {
    if let Some(pcs) = &rule.pcs {
        let targets: Vec<&Target> = pcs.iter().map(|pc| &pc.target).collect();
        pin_targets_at(home.folder(), &rule.tenant_id, &targets, None);
    }
}

fn sign_rule(rule: &RuleSigningRequest, folder: &Folder) -> Seen {
    if rule.check(NOW).is_ok() && !folder.home().verified_pcs_path().exists() {
        pin_rule_targets(&folder.home(), rule);
    }
    sign_in(folder, answers(rule), typed())
}

fn refused(rule: &RuleSigningRequest) -> String {
    let seen = sign_in(&Folder::new(), answers(rule), vec![Does::Types("k7qf-2mxd")]);
    assert!(!seen.text.contains("A RULE FOR"), "{}", seen.text);
    match seen.end {
        Err(End::Cannot(why)) => why,
        other => panic!("{other:?}\n{}", seen.text),
    }
}

fn contains(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "{part:?} is missing:\n{text}");
    }
}

/// What the PC number `byte` says at `now_ms` to a run of the rule, as the server sends it.
fn pc_runs(byte: u8, rule: &RuleSigningRequest, seen: &Seen, now_ms: u64) -> Result<Over, Refusal> {
    let anchor = anchor();
    let list = KeyList::read(&rule.key_list, &anchor).expect("the list");
    let accepted = rule.accept(seen.handed_in.as_ref().expect("signatures"), &list).expect("they fit");
    let one = match &rule.pcs {
        None => &accepted[0],
        Some(pcs) => &accepted[pcs.iter().position(|pc| pc.target.device_id == id(byte)).unwrap_or(0)],
    };
    let mut script = Script::new(rule.interpreter, rule.body.clone());
    script.env.clone_from(&rule.env);
    let offer = FullOffer {
        job_id: id(99),
        created_ms: now_ms,
        expires_ms: now_ms + DAY,
        timeout_s: rule.timeout_s,
        output_cap_bytes: rule.output_cap_bytes,
        script,
    };
    let (ledger, device_id, device_key) = (Ledger::default(), id(byte), device_key(byte));
    let name = format!("RECEPTION-{byte}");
    let pc = Pc {
        anchor: &anchor,
        keys: Some(&list),
        ledger: &ledger,
        clocks: Clocks { signed_floor_ms: NOW - DAY, server_ms: Some(now_ms), wall_ms: now_ms },
        device_id: &device_id,
        device_key: &device_key,
        hostname: Some(&name),
        on_probation: false,
    };
    let asked = Asked { offer: &offer, statement: Some(&one.envelope), salt: None, accepted: None };
    check_script(&asked, &pc).map(|authorized| authorized.allowed().over())
}

#[test]
fn si_87_a_schedule_is_shown_with_its_times_and_a_pc_runs_it_at_one_of_them() {
    let rule = rule();
    let seen = sign_rule(&rule, &Folder::new());
    assert_eq!(seen.end, Ok(()), "{}", seen.text);
    contains(
        &seen.text,
        &[
            "A RULE FOR EVERY PC OF Clinic A",
            "IT WILL RUN AGAIN AND AGAIN WITHOUT ANYBODY SIGNING.",
            "A NEW RULE: this tool has not signed it before.",
            "Signature ends  2027-06-21 14:05 UTC (in 180 days)",
            "every Monday, Tuesday, Wednesday, Thursday, Friday at 02:30",
            "up to 25 hours after its time, once for each time",
            "Europe/Berlin (the server's word",
            "UTC+01:00 from now",
            "UTC+02:00 from 2027-03-28 01:00 UTC",
            "The first times:",
            // 2026-12-23 was a Wednesday: Saturday and Sunday are left out.
            "Thursday 2026-12-24 02:30 (UTC+01:00) = 2026-12-24 01:30 UTC",
            "Friday 2026-12-25 02:30 (UTC+01:00) = 2026-12-25 01:30 UTC",
            "Monday 2026-12-28 02:30 (UTC+01:00) = 2026-12-28 01:30 UTC",
            "Wednesday 2026-12-30 02:30 (UTC+01:00) = 2026-12-30 01:30 UTC",
            "The last time:",
            "Monday 2027-06-21 02:30 (UTC+02:00) = 2027-06-21 00:30 UTC",
            "These names are not signed:",
            "Nightly cleanup",
            id(60).as_str(),
            "PowerShell, as SYSTEM",
            "300 seconds",
            "65536 bytes",
            "FOLDER = C:\\Temp",
            "Runs on EVERY PC OF Clinic A.",
            "Also on each PC that joins later. The server chooses which.",
            "     1 | Remove-Item $env:FOLDER -Recurse",
            "You sign a rule for EVERY PC OF Clinic A.",
            "again and again without anybody signing, until 2027-06-21 14:05 UTC",
            "Go back to the console: it switches the rule on.",
        ],
    );
    // The offset of the next winter never comes before the end, and five runs are enough.
    assert!(!seen.text.contains("2027-10-31") && !seen.text.contains("2026-12-31"), "{}", seen.text);
    assert_eq!(seen.handed_in.as_ref().expect("signatures").signatures.len(), 1);
    // The time that was shown is one at which a PC runs it, whichever PC it is. Just before, no PC does.
    let shown = 1_798_034_700_000 + (11 * 60 + 25) * MINUTE;
    for byte in [1, 7] {
        assert!(pc_runs(byte, &rule, &seen, shown).is_ok());
        assert!(pc_runs(byte, &rule, &seen, shown - 5 * MINUTE).is_err());
    }
}

#[test]
fn si_87_a_slot_of_the_last_ten_minutes_is_shown_first() {
    let mut rule = rule();
    // 15:00 in Berlin is 14:00 UTC, five minutes ago. A PC would still run it.
    rule.trigger = berlin(127, 15 * 60);
    let seen = sign_rule(&rule, &Folder::new());
    contains(&seen.text, &["every day at 15:00", "Wednesday 2026-12-23 15:00 (UTC+01:00) = 2026-12-23 14:00 UTC"]);
    assert!(pc_runs(1, &rule, &seen, NOW).is_ok());
    // One of eleven minutes ago is not shown, and no PC runs it.
    rule.trigger = berlin(127, 14 * 60 + 54);
    let seen = sign_rule(&rule, &Folder::new());
    assert!(!seen.text.contains("2026-12-23 14:54") && !seen.text.contains("2026-12-23 13:54"), "{}", seen.text);
    assert!(pc_runs(1, &rule, &seen, NOW).is_err());
    // With few times, all of them are there, and none is called the last.
    let mut short = rule.clone();
    (short.trigger, short.signature_ends_ms) = (berlin(1, 150), NOW + 7 * DAY);
    let seen = sign_rule(&short, &Folder::new());
    contains(&seen.text, &["All its times:", "Monday 2026-12-28 02:30"]);
    assert!(!seen.text.contains("The last time"));
}

#[test]
fn si_87_the_words_say_what_only_the_server_knows() {
    let mut alert = for_two(rule());
    alert.trigger = SignedTrigger::Alert { alert_kind: "disk.low".to_owned(), gap_s: 3_600, runs_per_day: 5 };
    alert.time_zone = None;
    let seen = sign_rule(&alert, &Folder::new());
    contains(
        &seen.text,
        &[
            "A RULE FOR 2 PCs of Clinic A",
            "when there is an alert of the kind disk.low",
            "5 times in any 24 hours on each PC, at least 1 hour apart",
            "The server alone says when there is an alert.",
            "that often for no reason, until the signature ends.",
            "Runs on 2 PCs, and on no PC that is added later:",
            "RECEPTION-1",
            "RECEPTION-2",
            "site Front desk",
            id(2).as_str(),
            "the site Front desk",
            "You sign a rule for 2 PCs of Clinic A.",
        ],
    );
    assert!(!seen.text.contains("EVERY PC OF"), "{}", seen.text);
    assert_eq!(seen.handed_in.as_ref().expect("signatures").signatures.len(), 2);
    // Each PC runs its own, and a third one neither.
    assert!(pc_runs(1, &alert, &seen, NOW + DAY).is_ok() && pc_runs(2, &alert, &seen, NOW + DAY).is_ok());
    assert_eq!(pc_runs(3, &alert, &seen, NOW + DAY), Err(Refusal::WrongDevice));

    let mut joined = rule();
    (joined.trigger, joined.time_zone) = (SignedTrigger::Enrollment {}, None);
    let seen = sign_rule(&joined, &Folder::new());
    contains(&seen.text, &["once on each PC, when it joins", "The server alone says when a PC joins."]);
    assert!(pc_runs(4, &joined, &seen, NOW + DAY).is_ok());
}

type RuleLie = fn(&mut RuleSigningRequest);

#[test]
fn si_87_a_rule_that_is_not_what_it_should_be_is_refused_before_it_is_shown() {
    let lies: [(&str, RuleLie, &str); 14] = [
        ("401 days", |r| r.signature_ends_ms = NOW + 401 * DAY, "more than 400 days"),
        ("over", |r| r.signature_ends_ms = NOW, "ended already"),
        (
            "no time before the end",
            |r| (r.trigger, r.signature_ends_ms) = (berlin(1, 150), NOW + DAY),
            "no time at all",
        ),
        ("no day", |r| r.trigger = berlin(0, 150), "no time at all"),
        ("no PC", |r| r.pcs = Some(Vec::new()), "no PC"),
        (
            "a PC twice",
            |r| {
                *r = for_two(r.clone());
                let twice = r.pcs.as_ref().map(|pcs| pcs[0].clone());
                r.pcs.iter_mut().for_each(|pcs| pcs.extend(twice.clone()));
            },
            "twice",
        ),
        (
            "a key twice",
            |r| {
                *r = for_two(r.clone());
                r.pcs.iter_mut().for_each(|pcs| pcs[1].target.device_key = pcs[0].target.device_key);
            },
            "twice",
        ),
        (
            "1,001 PCs",
            |r| {
                let one = for_two(r.clone()).pcs.expect("two").remove(0);
                r.pcs = Some(vec![one; 1_001]);
            },
            "more than 1,000",
        ),
        (
            "runs without end",
            |r| r.trigger = SignedTrigger::Alert { alert_kind: "disk.low".to_owned(), gap_s: 0, runs_per_day: 5 },
            "not one that a PC would run",
        ),
        ("no time limit", |r| r.timeout_s = 0, "not one that a PC would run"),
        ("PATH", |r| drop(r.env.insert("PATH".to_owned(), "C:\\evil".to_owned())), "not one that a PC would run"),
        ("another tenant", |r| r.tenant_id = id(8), "does not know"),
        (
            "a list of another root",
            |r| r.key_list = list_of(&key(KeyFamily::TenantRoot, 6), 9, NOW, DAY, &[]),
            "root key",
        ),
        ("a clock behind", |r| r.server_ms = NOW - 11 * MINUTE, "One of them is wrong"),
    ];
    for (what, lie, words) in lies {
        let mut asked = rule();
        lie(&mut asked);
        let why = refused(&asked);
        assert!(why.contains(words), "{what}: {why}");
    }
}

#[test]
fn si_87_what_was_signed_before_is_told() {
    let folder = Folder::new();
    let first = sign_rule(&rule(), &folder);
    assert!(!first.text.contains("!!"), "{}", first.text);

    // The same rule again: replaced, and nothing to warn of.
    let mut changed = rule();
    (changed.rule_name, changed.body) = ("Nightly, new".to_owned(), "Get-Date".to_owned());
    let seen = sign_rule(&changed, &folder);
    contains(
        &seen.text,
        &[
            "REPLACES what you signed on 2026-12-23 14:05 UTC, then called \"Nightly cleanup\"",
            "good there, until 2027-06-21",
        ],
    );
    assert!(!seen.text.contains("!!") && !seen.text.contains("A NEW RULE"), "{}", seen.text);

    // The same script, or the same name, under an identifier that the server made up: the old one is not replaced.
    for (name, body) in [("Something else", "Get-Date"), ("NIGHTLY, new", "Get-Item C:\\")] {
        let mut beside = rule();
        (beside.rule_id, beside.rule_name, beside.body) = (id(61), name.to_owned(), body.to_owned());
        let folder = Folder::new();
        sign_rule(&changed, &folder);
        let seen = sign_rule(&beside, &folder);
        contains(
            &seen.text,
            &["A NEW RULE", "you signed the rule \"Nightly, new\", with the same script or the same name"],
        );
        contains(&seen.text, &["good until 2027-06-21, and this one does not replace it: both can run"]);
        // It is no matter of another tenant, and none once it has ended.
        let record = folder.home().record().expect("read").expect("a record");
        let mut elsewhere = beside.clone();
        (elsewhere.tenant_id, elsewhere.rule_id) = (id(8), id(62));
        assert_eq!(record.about_rule(&elsewhere, NOW).beside, []);
        elsewhere.tenant_id = id(9);
        assert_eq!(record.about_rule(&elsewhere, NOW).beside.len(), 2);
        assert_eq!(record.about_rule(&elsewhere, NOW + 180 * DAY).beside, []);
    }

    // A known identifier with something else that sets it off.
    let mut other = changed.clone();
    (other.trigger, other.time_zone) = (SignedTrigger::Enrollment {}, None);
    let seen = sign_rule(&other, &folder);
    contains(&seen.text, &["!! When you signed this rule before, something else set it off."]);

    // A name that was another PC, as for a run (`SI-49`).
    let mut run = request();
    run.targets = vec![pc_target(7, "reception-1")];
    let folder = Folder::new();
    pin_request(&folder.home(), &run);
    assert_eq!(sign_with(&AROUND, vec![ok(&run), DONE.to_owned()], typed(), &folder).end, Ok(()));
    let named_rule = for_two(rule());
    let pcs = named_rule.pcs.as_ref().expect("two");
    let pin1 = pcs[0].target.pin_code(&id(9)).canonical();
    let pin2 = pcs[1].target.pin_code(&id(9)).canonical();
    let seen = sign_in(
        &folder,
        answers(&named_rule),
        vec![
            Does::Types("k7qf-2mxd"),
            Does::TypesOwned(pin1),
            Does::Types("replace"),
            Does::Types(""),
            Does::TypesOwned(pin2),
            Does::Types(""),
            Does::Hides(PASSPHRASE),
        ],
    );
    contains(&seen.text, &["RECEPTION-1 was another PC when you last signed for it on 2026-12-23"]);

    // Without a readable record nobody can say that a rule is new.
    fs::write(folder.0.join("home").join("signed.json"), "{").expect("written");
    let seen = sign_rule(&rule(), &folder);
    contains(&seen.text, &["This tool does not know whether the rule is new.", "What was signed before is not known"]);
}

#[test]
fn si_87_a_record_from_before_rules_is_read() {
    let folder = Folder::new();
    folder.home().make().expect("a folder");
    let path = folder.0.join("home").join("signed.json");
    fs::write(&path, r#"{"format":1,"acts":[],"names":[]}"#).expect("written");
    let record = folder.home().record().expect("read").expect("a record");
    assert_eq!(record, Record::default());
    sign_rule(&rule(), &folder);
    assert!(fs::read_to_string(&path).expect("text").contains(id(60).as_str()));
    assert!(!fs::read_to_string(&path).expect("text").contains("Remove-Item"), "no script is kept");
}

#[test]
fn si_87_what_is_odd_is_said_above_the_passphrase() {
    let mut odd = for_two(rule());
    odd.key_list = list_of(&root(), 5, NOW - DAY, 90 * DAY, &[(&alice(), "Alice")]);
    odd.rule_name = "Nightly cle\u{430}nup".to_owned();
    odd.env.insert("NOTE".to_owned(), "a\u{202e}b\u{1b}[2J".to_owned());
    odd.pcs.as_mut().expect("two")[1].target.hostname = "reception-1".to_owned();
    (odd.aimed_at, odd.time_zone) = ("the site \u{430}".to_owned(), Some("Europe/Berlin\u{200b}".to_owned()));
    odd.body.push('\u{200b}');
    let folder = Folder::new();
    pin_rule_targets(&folder.home(), &odd);
    let seen = sign_in(
        &folder,
        answers(&odd),
        vec![Does::Types("k7qf-2mxd"), Does::Types("Note 1"), Does::Types("Note 2"), Does::Hides(PASSPHRASE)],
    );
    let summary = seen.text.split_once("You sign a rule for").expect("a summary").1;
    contains(
        summary,
        &[
            "!! The tenant's list of keys ends on 2027-03-22, before this signature. From then on the rule runs nowhere",
            "Two or more PCs here have the name reception-1",
            "3 of the server's names for this rule have characters",
            "1 of the parameters have characters",
            "The script has 1 character that cannot be seen",
        ],
    );
    assert!(seen.text.contains("a<U+202E>b<U+001B>[2J"));
}

#[test]
fn si_87_after_a_failed_hand_in_signing_again_is_safe_and_said_to_be() {
    let folder = Folder::new();
    let no = http("400 Bad Request", r#"{"error":"signing_mismatch","message":"evil"}"#);
    let seen = sign_in(&folder, vec![answers(&rule()).remove(0), no], typed());
    assert_eq!(seen.end, Err(End::Failed));
    contains(
        &seen.text,
        &[
            "Whatever happens now, they are good until 2027-06-21 14:05 UTC.",
            "may have your signatures all the same",
            "the newer signature replaces this one",
        ],
    );
    assert!(!seen.text.contains("evil") && !seen.text.contains("run twice"));
    // It is remembered, because it is signed.
    contains(&sign_rule(&rule(), &folder).text, &["REPLACES what you signed on 2026-12-23"]);
}

#[test]
fn si_87_whoever_leaves_before_the_end_signs_no_rule() {
    let folder = Folder::new();
    let (address, told) = server(answers(&rule()));
    let home = alices_home(&folder, &address);
    let mut screen = Scripted::new([Does::Types("k7qf-2mxd"), Does::Turns(Turn::Page), Does::Leaves]);
    (screen.size, screen.turns_by_itself) = ((80, 15), false);
    assert_eq!(carry_out(&mut screen, &AROUND, &home, &Command::Sign), Err(End::Stopped(Stop::Left)));
    assert_eq!(told.try_iter().count(), 1, "nothing was handed in");
    assert_eq!(folder.home().record(), Ok(Some(Record::default())), "and nothing is remembered");
}

#[test]
fn si_87_a_thousand_pcs_are_one_act_and_fit_the_hand_in() {
    let mut many = for_two(rule());
    let pcs = (0..1_000_u32).map(|number| {
        let seed = {
            let mut seed = [7; 32];
            seed[..4].copy_from_slice(&number.to_be_bytes());
            seed
        };
        let device_key = SigningKey::from_seed(KeyFamily::Device, &seed).public_key();
        let mut device_id = [9; 16];
        device_id[..4].copy_from_slice(&number.to_be_bytes());
        let hostname = format!("PC-{number}");
        let target =
            Target { device_id: Id::from_bytes(device_id), device_key: FixedBytes(device_key.to_bytes()), hostname };
        RulePc { target, site: "Front desk".to_owned() }
    });
    many.pcs = Some(pcs.collect());
    let seen = sign_rule(&many, &Folder::new());
    assert_eq!(seen.end, Ok(()));
    assert_eq!(seen.handed_in.expect("signatures").signatures.len(), 1_000);
}

/// Every offset that holds before the end is shown: they are what gives a server away that signs for other times.
#[test]
fn si_87_every_offset_until_the_end_is_shown() {
    let mut long = rule();
    long.signature_ends_ms = NOW + 365 * DAY;
    let offset = |days, utc_offset_min| UtcOffset { from_ms: NOW - 5 * MINUTE + days * DAY, utc_offset_min };
    let SignedTrigger::Schedule(times) = &mut long.trigger else { panic!("a schedule") };
    times.offsets = [(0, 0), (100, 60), (200, 120), (300, 180), (400, 240)].map(|(days, min)| offset(days, min)).into();
    times.offsets[0].from_ms = NOW - 5 * MINUTE - 30 * DAY;
    let seen = sign_rule(&long, &Folder::new());
    assert_eq!(seen.end, Ok(()), "{}", seen.text);
    contains(&seen.text, &["UTC+00:00 from now", "UTC+01:00 from 2027-04-02", "UTC+02:00 from 2027-07-11"]);
    contains(&seen.text, &["UTC+03:00 from 2027-10-19"]);
    assert!(!seen.text.contains("UTC+04:00"), "{}", seen.text);
}

#[test]
fn si_87_the_record_keeps_tenants_apart_and_the_newest_rules() {
    let mut record = Record::default();
    let mut one = rule();
    record.add_rule(&one, NOW);
    one.tenant_id = id(8);
    record.add_rule(&one, NOW + 1);
    assert_eq!(
        record.about_rule(&rule(), NOW).before.map(|rule| rule.signed_ms),
        Some(NOW),
        "the other tenant's stays"
    );
    for number in 0..5_000_u32 {
        let mut bytes = [3; 16];
        bytes[..4].copy_from_slice(&number.to_be_bytes());
        one.rule_id = Id::from_bytes(bytes);
        record.add_rule(&one, NOW + 2);
    }
    assert_eq!(record.about_rule(&rule(), NOW).before, None, "the oldest went");
    assert!(record.about_rule(&one, NOW).before.is_some());
}

#[test]
fn si_87_a_rule_whose_signature_has_ended_is_replaced_and_said_to_have_ended() {
    let folder = Folder::new();
    let home = alices_home(&folder, "http://127.0.0.1:1");
    let mut old = rule();
    old.signature_ends_ms = NOW - DAY;
    let mut record = Record::default();
    record.add_rule(&old, NOW - 40 * DAY);
    home.put_record(&record).expect("stored");
    let seen = sign_rule(&rule(), &folder);
    contains(&seen.text, &["REPLACES what you signed on 2026-11-13 14:05 UTC", "It ended on 2026-12-22."]);
    assert!(!seen.text.contains("the older one is good there"), "{}", seen.text);
}

/// The server takes only what was signed for this very request.
#[test]
fn mt_169_signatures_of_another_request_are_not_taken() {
    let rule = rule();
    let seen = sign_rule(&rule, &Folder::new());
    let list = KeyList::read(&rule.key_list, &anchor()).expect("the list");
    let mut signed = seen.handed_in.expect("signatures");
    assert!(rule.accept(&signed, &list).is_ok());
    signed.request_id = id(51);
    assert!(rule.accept(&signed, &list).is_err());
}
