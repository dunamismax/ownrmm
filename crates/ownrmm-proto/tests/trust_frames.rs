//! The frames about a PC's trust and the form of its record (`docs/spec/protocol.md`, `PR-200` to `PR-202`;
//! `docs/spec/signed-intent.md`, `SI-56`).

use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::ledger::LEDGER_ENTRIES;
use ownrmm_proto::intent::{
    KEY_LIST_ENTRIES, KeyEntry, KeyListDraft, Ledger, Refusal, SIGNED_MODE_FEATURE, StoredTrust, TRUST_RECORD_BYTES,
    TrustAck, TrustAnchor, TrustChangeFrame, TrustKeys, TrustRefusal, TrustReport, TrustReportFrame, TrustState,
    TrustWithdraw, Withdrawn,
};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::sign::{Envelope, KeyFamily, SigningKey};

const LIMITS: EffectiveLimits = EffectiveLimits::BUILT_IN;

fn root() -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32])
}

#[expect(clippy::expect_used, reason = "a fixture")]
/// The largest list there can be: every entry with the longest name.
fn largest_list() -> Envelope {
    let mut entry = 0_u16;
    let keys = std::iter::repeat_with(|| {
        entry += 1;
        let mut seed = [7; 32];
        seed[..2].copy_from_slice(&entry.to_be_bytes());
        let key = SigningKey::from_seed(KeyFamily::Operator, &seed).public_key();
        KeyEntry::for_scripts(&key, &"n".repeat(128))
    });
    KeyListDraft {
        tenant_id: Id::from_bytes([2; 16]),
        serial: 5,
        signed_ms: 1_000,
        expires_ms: 2_000,
        keys: keys.take(KEY_LIST_ENTRIES).collect(),
    }
    .sign(&root())
    .expect("a list")
}

fn report() -> TrustReportFrame {
    TrustReportFrame {
        state: TrustState::Anchor,
        anchor: Some(TrustReport {
            tenant_id: Id::from_bytes([2; 16]),
            root: FixedBytes(root().public_key().to_bytes()),
            list_serial: Some(5),
            list_expires_ms: Some(2_000),
            mark_ms: 3,
            enforces: vec!["protection".to_owned(), "script".to_owned()],
        }),
        change_serial: Some(0),
    }
}

#[test]
fn pr_201_each_frame_reads_as_it_was_written_and_belongs_to_the_feature() {
    let envelope = largest_list();
    for (name, frame) in [
        ("trust.keys", ServerFrame::TrustKeys(Box::new(TrustKeys { key_list: envelope.clone() }))),
        ("trust.change", ServerFrame::TrustChange(Box::new(TrustChangeFrame { change: envelope.clone() }))),
        ("trust.withdraw", ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal: envelope.clone() }))),
    ] {
        assert_eq!((frame.type_name(), frame.feature()), (name, Some(SIGNED_MODE_FEATURE)));
        let framed = Framed { seq: 4, re: None, frame };
        let bytes = framed.encode(&LIMITS).expect("the largest list fits a frame");
        assert_eq!(decode_server_frame(&bytes, &LIMITS), Ok(framed));
    }
    for (re, frame) in [
        (None, AgentFrame::TrustReport(Box::new(report()))),
        (Some(4), AgentFrame::TrustAck(TrustAck::of(Ok(())))),
        (Some(4), AgentFrame::TrustAck(TrustAck::of(Err(TrustRefusal::Check(Refusal::StaleSerial))))),
    ] {
        assert_eq!(frame.feature(), Some(SIGNED_MODE_FEATURE));
        let framed = Framed { seq: 9, re, frame };
        assert_eq!(decode_agent_frame(&framed.encode(&LIMITS).expect("a frame"), &LIMITS), Ok(framed));
    }
}

#[test]
fn pr_201_an_answer_names_its_frame_and_gives_a_reason_exactly_when_it_refuses() {
    let read = |text: &str| decode_agent_frame(text.as_bytes(), &LIMITS).map(|framed| framed.frame);
    for good in [
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":true}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":false,"reason":"a_later_reason","detail":"wall","more":1}"#,
    ] {
        assert!(read(good).is_ok(), "{good}");
    }
    for bad in [
        r#"{"t":"trust.ack","seq":1,"accepted":true}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":false}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":true,"reason":"expired"}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":true,"detail":"wall"}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":true,"reason":null}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":false,"reason":"<b>no</b>"}"#,
        r#"{"t":"trust.ack","seq":1,"re":2,"accepted":false,"reason":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
    ] {
        assert_eq!(read(bad), Err(FrameError::Invalid { seq: 1 }), "{bad}");
    }
}

#[test]
fn pr_202_a_report_holds_what_goes_with_its_state() {
    let plain = |state, change_serial| TrustReportFrame { state, anchor: None, change_serial };
    assert_eq!(plain(TrustState::None, Some(3)).validate(), Ok(()));
    assert_eq!(plain(TrustState::Unreadable, None).validate(), Ok(()));
    assert_eq!(report().validate(), Ok(()));
    let anchor = report().anchor.expect("an anchor");
    let with = |anchor: TrustReport| TrustReportFrame { anchor: Some(anchor), ..report() };
    let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>();
    for bad in [
        plain(TrustState::None, None),
        plain(TrustState::Unreadable, Some(3)),
        plain(TrustState::Anchor, Some(3)),
        plain(TrustState::None, Some(1 << 53)),
        TrustReportFrame { state: TrustState::None, ..report() },
        with(TrustReport { list_serial: None, ..anchor.clone() }),
        with(TrustReport { list_serial: Some(0), ..anchor.clone() }),
        with(TrustReport { list_expires_ms: Some(1 << 53), ..anchor.clone() }),
        with(TrustReport { mark_ms: 1 << 53, ..anchor.clone() }),
        with(TrustReport { enforces: names(&["script", "protection"]), ..anchor.clone() }),
        with(TrustReport { enforces: names(&["script", "script"]), ..anchor.clone() }),
        with(TrustReport { enforces: names(&["Script"]), ..anchor.clone() }),
        with(TrustReport { enforces: names(&["a", "b", "c", "d", "e", "f", "g", "h", "i"]), ..anchor }),
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
        assert!(Framed { seq: 1, re: None, frame: AgentFrame::TrustReport(Box::new(bad)) }.encode(&LIMITS).is_err());
    }
    let null = br#"{"t":"trust.report","seq":1,"state":"none","change_serial":0,"anchor":null}"#;
    assert_eq!(decode_agent_frame(null, &LIMITS), Err(FrameError::Invalid { seq: 1 }));
    let later = br#"{"t":"trust.report","seq":1,"state":"none","change_serial":0,"more":{"x":[1]}}"#;
    assert!(decode_agent_frame(later, &LIMITS).is_ok(), "PR-12: an unknown member is ignored");
}

#[test]
fn si_56_the_largest_record_leaves_most_of_the_room() {
    let mut ledger = Ledger::default();
    for number in 0..LEDGER_ENTRIES {
        let mut id = [0xff; 16];
        id[..8].copy_from_slice(&(number as u64).to_be_bytes());
        let time = 9_007_199_254_740_000 + number as u64 % 900;
        ledger.withdraw(&Withdrawn { statement_id: Id::from_bytes(id), signed_ms: time, expires_ms: time });
    }
    assert_eq!(ledger.len(), LEDGER_ENTRIES);
    let anchor = TrustAnchor::new(Id::from_bytes([2; 16]), root().public_key(), 5).expect("an anchor");
    let stored = StoredTrust {
        anchor: Some(anchor),
        key_list: Some(largest_list()),
        change_serial: (1 << 53) - 1,
        floor_ms: (1 << 53) - 1,
        ledger,
        protection_floor: None,
        exceptions_list: None,
        newest_exceptions: None,
        removal_in_progress: None,
    };
    let bytes = stored.to_bytes().expect("a record");
    assert!(bytes.len() * 5 < TRUST_RECORD_BYTES, "PF-13: {} bytes", bytes.len());
    assert_eq!(StoredTrust::from_bytes(&bytes), Ok(stored));
}

#[test]
fn si_56_a_record_with_anything_unknown_in_it_is_not_read() {
    let line = TrustAnchor::new(Id::from_bytes([2; 16]), root().public_key(), 5).expect("an anchor").to_string();
    let read = |members: &str| {
        let text = format!(r#"{{"change_serial":0,"floor_ms":0,"ledger":{{"entries":{{}},"mark_ms":0}},{members}}}"#);
        StoredTrust::from_bytes(text.as_bytes()).is_ok()
    };
    assert!(read(r#""format":1,"state":"left""#));
    assert!(read(&format!(r#""format":1,"state":"in_mode","anchor":"{line}""#)));
    for bad in [
        r#""format":2,"state":"left""#.to_owned(),
        r#""state":"left""#.to_owned(),
        r#""format":1,"state":"left","floor":{}"#.to_owned(),
        r#""format":1,"state":"left","key_list":null"#.to_owned(),
        r#""format":1,"state":"in_mode""#.to_owned(),
        r#""format":1,"state":"in_mode","anchor":"ownrmm-trust-v1.x""#.to_owned(),
        format!(r#""format":1,"state":"left","anchor":"{line}""#),
        r#""format":1,"state":"gone""#.to_owned(),
    ] {
        assert!(!read(&bad), "{bad}");
    }
}
