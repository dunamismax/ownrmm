//! Trust changes on their way from the root holder to the PCs (`SI-90` to `SI-99`; `MT-173`, `MT-174`).
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::*;
use ownrmm_proto::sign::{KeyFamily, SigningKey};

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

fn root(byte: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::TenantRoot, &[byte; 32])
}

fn id(number: u16) -> Id {
    let mut bytes = [7; 16];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    Id::from_bytes(bytes)
}

fn target(number: u16, hostname: String) -> Target {
    let mut seed = [0x42; 32];
    seed[..2].copy_from_slice(&number.to_be_bytes());
    let key = SigningKey::from_seed(KeyFamily::Device, &seed).public_key().to_bytes();
    Target { device_id: id(number), device_key: FixedBytes(key), hostname }
}

fn change(number: u16, new_root: Option<u8>) -> TrustChange {
    TrustChange {
        tenant_id: Id::from_bytes([9; 16]),
        target: target(number, format!("PC-{number}")),
        serial: NOW / 1000,
        signed_ms: NOW,
        expires_ms: NOW + 30 * DAY,
        new_root: new_root.map(|byte| NewRoot { root: root(byte).public_key(), min_list_serial: 5 }),
    }
}

fn signed(change: &TrustChange, by: u8) -> SignedTrustChange {
    SignedTrustChange::read(change.sign(&root(by)).expect("a change")).expect("reads")
}

#[test]
fn si_96_a_file_of_changes_is_one_act_and_reads_as_it_was_written() {
    let file = TrustChangesFile::new((1..=3).map(|number| signed(&change(number, Some(2)), 1)).collect());
    let file = file.expect("one act");
    let text = file.to_text().expect("a text");
    assert_eq!(TrustChangesFile::parse(&text), Ok(file.clone()));
    assert_eq!(TrustChangesFile::parse(&format!("{text}\r\n")), Ok(file.clone()));
    assert_eq!((file.serial(), file.signed_ms(), file.expires_ms()), (NOW / 1000, NOW, NOW + 30 * DAY));
    assert_eq!(file.new_root().map(|new| new.min_list_serial), Some(5));
    assert!(file.changes().iter().all(|one| one.is_signed_by(&root(1).public_key())));
    assert!(!file.changes().iter().any(|one| one.is_signed_by(&root(2).public_key())));

    let one = change(1, Some(2));
    for (what, other) in [
        ("another kind", TrustChange { new_root: None, ..change(2, None) }),
        ("another new root", change(2, Some(3))),
        ("another serial", TrustChange { serial: 9, ..change(2, Some(2)) }),
        ("another time", TrustChange { signed_ms: NOW + 1, ..change(2, Some(2)) }),
        ("another end", TrustChange { expires_ms: NOW + DAY, ..change(2, Some(2)) }),
        ("another tenant", TrustChange { tenant_id: id(1), ..change(2, Some(2)) }),
        ("the same PC again", change(1, Some(2))),
    ] {
        assert!(TrustChangesFile::new(vec![signed(&one, 1), signed(&other, 1)]).is_err(), "{what}");
    }
    assert!(TrustChangesFile::new(vec![signed(&one, 1), signed(&change(2, Some(2)), 3)]).is_err(), "another signer");
    assert!(TrustChangesFile::new(Vec::new()).is_err(), "none");

    // The tenant in the clear is that of the changes, and nothing beside the three members is read.
    let other = text.replace(&Id::from_bytes([9; 16]).to_string(), &id(1).to_string());
    assert_eq!(TrustChangesFile::parse(&other), Err(Refusal::WrongTenant));
    for bad in ["", "{}", r#"{"format":1,"tenant_id":"x","changes":[]}"#, &text.replace("\"format\":1", "\"format\":2")]
    {
        assert!(TrustChangesFile::parse(bad).is_err(), "{bad}");
    }
    assert!(TrustChangesFile::parse(&text.replacen('{', "{\"more\":1,", 1)).is_err());
}

#[test]
fn si_96_no_changed_bit_passes_for_a_signature() {
    let good = signed(&change(1, None), 1);
    let key = root(1).public_key();
    assert!(good.is_signed_by(&key));
    for at in 0..good.envelope.payload.0.len() + 64 {
        let mut envelope = good.envelope.clone();
        match at.checked_sub(envelope.payload.0.len()) {
            None => envelope.payload.0[at] ^= 1,
            Some(at) => envelope.signature.0[at] ^= 1,
        }
        // It may still read as a change. It is never one that the root key signed.
        assert!(!SignedTrustChange::read(envelope).is_ok_and(|other| other.is_signed_by(&key)), "{at}");
    }
}

#[test]
fn si_92_five_hundred_pcs_fit_and_one_more_is_refused() {
    // Names as long as a DNS name's part can be.
    let act = |count: u16| {
        let long = |number: u16| TrustChange { target: target(number, "N".repeat(63)), ..change(number, Some(2)) };
        (0..count).map(|number| signed(&long(number), 1)).collect::<Vec<_>>()
    };
    let file = TrustChangesFile::new(act(500)).expect("five hundred");
    let text = file.to_text().expect("they fit");
    assert!(text.len() < TRUST_CHANGES_FILE_BYTES, "{}", text.len());
    assert_eq!(TrustChangesFile::parse(&text).map(|file| file.changes().len()), Ok(500));
    assert!(TrustChangesFile::new(act(501)).is_err());

    // What the server keeps of one is bounded by the statement's own size, whatever its name is.
    let worst = TrustChange { target: target(1, "\u{1}".repeat(255)), ..change(1, Some(2)) };
    let stored = serde_json::to_string(&signed(&worst, 1).envelope).expect("a text");
    assert!(stored.len() < TRUST_CHANGE_TEXT_BYTES, "{}", stored.len());
    assert_eq!(stored_trust_change(&stored).as_ref(), Ok(&signed(&worst, 1).envelope));
    assert!(stored_trust_change(&" ".repeat(TRUST_CHANGE_TEXT_BYTES + 1)).is_err());
}

#[test]
fn si_91_a_file_of_pcs_has_each_pc_once() {
    let pc = |number: u16| TrustPc {
        target: target(number, format!("PC-{number}")),
        site: "Front desk".to_owned(),
        root_key_id: root(1).public_key().key_id(),
    };
    let file = |pcs: Vec<TrustPc>| TrustPcsFile { format: 1, tenant_id: Id::from_bytes([9; 16]), made_ms: NOW, pcs };
    let read = |file: &TrustPcsFile| TrustPcsFile::parse(&file.to_text().expect("a text"));
    let good = file(vec![pc(1), pc(2)]);
    assert_eq!(read(&good), Ok(good.clone()));
    assert_eq!(read(&file(Vec::new())), Ok(file(Vec::new())));
    // Two PCs may have one name: that is for the tool to say.
    let mut same_name = good.clone();
    same_name.pcs[1].target.hostname = "PC-1".to_owned();
    assert!(read(&same_name).is_ok());

    let mut same_id = good.clone();
    same_id.pcs[1].target.device_id = id(1);
    let mut same_key = good.clone();
    same_key.pcs[1].target.device_key = same_key.pcs[0].target.device_key;
    let mut no_name = good.clone();
    no_name.pcs[1].target.hostname = String::new();
    for bad in [same_id, same_key, no_name, TrustPcsFile { format: 2, ..good.clone() }] {
        assert!(read(&bad).is_err(), "{bad:?}");
    }
    let template = pc(1);
    let most = file(
        (0..10_001)
            .map(|number| {
                let mut entry = template.clone();
                entry.target.device_id = id(number);
                entry.target.hostname = format!("PC-{number}");
                entry
            })
            .collect(),
    );
    assert!(most.to_text().is_ok_and(|text| text.len() < TRUST_PCS_FILE_BYTES && TrustPcsFile::parse(&text).is_err()));
    let more = good.to_text().expect("a text").replacen('{', "{\"more\":1,", 1);
    assert!(TrustPcsFile::parse(&more).is_err());
}

/// The fuzz target's first inputs for the two files.
#[test]
fn si_91_si_96_the_fuzz_seeds_go_through_the_readers() {
    let pcs = include_bytes!("../fuzz/seeds/intent-trust-pcs-file.json");
    let changes = include_bytes!("../fuzz/seeds/intent-trust-changes-file.json");
    assert!(std::str::from_utf8(pcs).is_ok_and(|text| TrustPcsFile::parse(text).is_ok()));
    assert!(std::str::from_utf8(changes).is_ok_and(|text| TrustChangesFile::parse(text).is_ok()));
    ownrmm_proto::fuzz::decode_everything(pcs);
    ownrmm_proto::fuzz::decode_everything(changes);
}

#[test]
#[ignore = "prints the two fuzz seeds"]
fn print_the_seeds() {
    let changes = TrustChangesFile::new(vec![signed(&change(1, Some(2)), 1), signed(&change(2, Some(2)), 1)]);
    println!("{}", changes.and_then(|file| file.to_text().map_err(|_| Refusal::Malformed)).expect("a file"));
    let pc = TrustPc {
        target: target(1, "PC-1".to_owned()),
        site: "Front".to_owned(),
        root_key_id: root(1).public_key().key_id(),
    };
    let file = TrustPcsFile { format: 1, tenant_id: Id::from_bytes([9; 16]), made_ms: NOW, pcs: vec![pc] };
    println!("{}", file.to_text().expect("a file"));
}

#[test]
fn si_91_pr_20_trust_pcs_file_rejects_invalid_device_key() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let invalid_keys =
        [("all-zero small-order point", [0u8; 32]), ("identity point", identity), ("non-canonical y >= p", [0xff; 32])];

    for (label, bad_key) in invalid_keys {
        let pc = TrustPc {
            target: Target { device_id: id(1), device_key: FixedBytes(bad_key), hostname: "PC-1".to_owned() },
            site: "Front desk".to_owned(),
            root_key_id: root(1).public_key().key_id(),
        };
        let file = TrustPcsFile { format: 1, tenant_id: Id::from_bytes([9; 16]), made_ms: NOW, pcs: vec![pc] };
        let text = file.to_text().expect("serializes");
        assert_eq!(TrustPcsFile::parse(&text), Err(Refusal::Malformed), "TrustPcsFile must reject {label}");
    }
}
