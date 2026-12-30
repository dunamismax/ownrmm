//! A request between the server and the signing tool (`SI-45` to `SI-52`): what each side makes of the same value.
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use std::collections::BTreeMap;

use ownrmm_proto::encoding::{FixedBytes, Id};
use ownrmm_proto::intent::*;
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::sign::{Envelope, KeyFamily, SigningKey};
use proptest::prelude::*;

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

fn key(family: KeyFamily, byte: u8) -> SigningKey {
    SigningKey::from_seed(family, &[byte; 32])
}

fn envelope(serial: u64, signer: u8) -> Envelope {
    let keys = vec![KeyEntry::for_scripts(&key(KeyFamily::Operator, signer).public_key(), "Alice")];
    let draft =
        KeyListDraft { tenant_id: Id::from_bytes([9; 16]), serial, signed_ms: NOW, expires_ms: NOW + DAY, keys };
    draft.sign(&key(KeyFamily::TenantRoot, 1)).expect("a list")
}

fn anchor(serial: u64) -> TrustAnchor {
    TrustAnchor::new(Id::from_bytes([9; 16]), key(KeyFamily::TenantRoot, 1).public_key(), serial).expect("an anchor")
}

fn list() -> KeyList {
    KeyList::read(&envelope(1, 2), &anchor(1)).expect("the list")
}

fn request(targets: u8) -> SigningRequest {
    SigningRequest {
        request_id: Id::from_bytes([1; 16]),
        tenant_id: Id::from_bytes([9; 16]),
        server_ms: NOW,
        expires_ms: NOW + 3 * DAY,
        interpreter: Interpreter::Powershell,
        body: "Get-Date".to_owned(),
        args: Vec::new(),
        env: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
        stdin: None,
        secrets: vec![SecretAsked { name: "S".to_owned(), required: false }],
        timeout_s: 60,
        output_cap_bytes: 10,
        targets: (1..=targets)
            .map(|byte| SigningTarget {
                job_id: Id::from_bytes([byte; 16]),
                target: Target {
                    device_id: Id::from_bytes([byte; 16]),
                    device_key: FixedBytes(key(KeyFamily::Device, byte).public_key().to_bytes()),
                    hostname: format!("PC-{byte}"),
                },
                site: String::new(),
            })
            .collect(),
        key_list: envelope(1, 2),
    }
}

fn code() -> SigningCode {
    SigningCode::from_random([1, 2, 3, 4, 5])
}

fn salts(count: usize) -> Vec<SecretSalt> {
    (0..count).map(|index| SecretSalt(FixedBytes([u8::try_from(index).expect("small"); 32]))).collect()
}

#[test]
fn si_45_a_code_is_read_as_a_person_types_it_and_shows_itself_nowhere() {
    assert_eq!(SigningCode::from_random([0; 5]).shown(), "0000-0000");
    assert_eq!(SigningCode::from_random([0xff; 5]).shown(), "ZZZZ-ZZZZ");
    let code = SigningCode::parse("k7qf-2mxd").expect("a code");
    for same in ["K7QF-2MXD", "k7qf2mxd", " K7QF 2MXD ", "K7-QF-2M-XD"] {
        assert_eq!(SigningCode::parse(same), Ok(code.clone()), "{same}");
    }
    // The letters that a code never holds are read as the digits they look like.
    assert_eq!(SigningCode::parse("OoIi-LlAA"), SigningCode::parse("0011-11AA"));
    for bad in ["", "K7QF-2MX", "K7QF-2MXDD", "K7QF-2MXU", "K7QF_2MXD", "K7QF-2MXé", &"0".repeat(40)] {
        assert!(SigningCode::parse(bad).is_err(), "{bad}");
    }
    assert!(!format!("{code:?} {:?}", CodeText(code.shown())).contains("K7QF"));
}

#[test]
fn si_50_what_the_tool_signs_is_what_the_server_makes_again() {
    let request = request(100);
    for secrets in [BTreeMap::new(), BTreeMap::from([("S".to_owned(), "hunter22".to_owned())])] {
        let with_secret = !secrets.is_empty();
        let signed =
            request.sign(&key(KeyFamily::Operator, 2), &code(), NOW + 5, secrets.clone(), &salts(100)).expect("signed");
        let wire = serde_json::to_vec(&signed).expect("json");
        assert!(wire.len() <= SIGNED_REQUEST_BYTES);
        assert!(!format!("{signed:?}").contains("hunter22"));
        let accepted = request.accept(&signed, &list()).expect("accepted");
        assert_eq!(accepted.len(), 100);
        for (one, target) in accepted.iter().zip(&request.targets) {
            assert_eq!((&one.statement.statement_id, &one.statement.target), (&target.job_id, &target.target));
            assert_eq!((one.statement.signed_ms, one.salt.is_some()), (NOW + 5, with_secret));
            assert_eq!(one.statement.action.secret_env.len(), usize::from(with_secret));
        }
        // No two PCs' commitments to the one secret are alike.
        if with_secret {
            assert_ne!(accepted[0].statement.action.secret_env, accepted[1].statement.action.secret_env);
        }
    }
}

#[test]
fn si_50_a_key_of_another_family_or_off_the_list_signs_nothing() {
    let request = request(1);
    let root = request.sign(&key(KeyFamily::TenantRoot, 1), &code(), NOW, BTreeMap::new(), &salts(1));
    assert_eq!(root.err(), Some(RequestProblem::Form));
    let other = request.sign(&key(KeyFamily::Operator, 5), &code(), NOW, BTreeMap::new(), &salts(1)).expect("signed");
    assert_eq!(request.accept(&other, &list()).err(), Some(RequestProblem::Signer(Refusal::UnknownSigner)));
    // Naming a key that is on the list does not make it that key's signature.
    let mut forged = other;
    forged.key_id = key(KeyFamily::Operator, 2).public_key().key_id();
    assert_eq!(request.accept(&forged, &list()).err(), Some(RequestProblem::Mismatch));
}

#[test]
fn si_49_an_end_of_30_days_leaves_room_for_a_clock_that_is_behind() {
    let mut request = request(1);
    request.expires_ms = NOW + 30 * DAY;
    assert_eq!(request.check(NOW - SIGNER_CLOCK_MS), Ok(()));
    assert_eq!(request.check(NOW - SIGNER_CLOCK_MS - 1), Err(RequestProblem::TooLong));
    assert_eq!(request.check(request.expires_ms - 1), Ok(()));
    assert_eq!(request.check(request.expires_ms), Err(RequestProblem::Ended));
}

#[test]
fn si_52_a_list_file_reads_back_and_refuses_what_does_not_belong_together() {
    let file = KeyListFile::new(anchor(1), envelope(1, 2)).expect("a file");
    let text = file.to_text().expect("text");
    assert_eq!(KeyListFile::parse(&text), Ok(file.clone()));
    assert_eq!(KeyListFile::parse(&format!("{text}\r\n")), Ok(file));
    // A trust line with another lowest serial, another tenant or another root key does not go with this list.
    assert_eq!(KeyListFile::new(anchor(2), envelope(1, 2)).err(), Some(Refusal::StaleSerial));
    assert_eq!(KeyListFile::new(anchor(1), envelope(2, 2)).err(), Some(Refusal::StaleSerial));
    let other = TrustAnchor::new(Id::from_bytes([8; 16]), key(KeyFamily::TenantRoot, 1).public_key(), 1).expect("one");
    assert_eq!(KeyListFile::new(other, envelope(1, 2)).err(), Some(Refusal::WrongTenant));
    let other = TrustAnchor::new(Id::from_bytes([9; 16]), key(KeyFamily::TenantRoot, 7).public_key(), 1).expect("one");
    assert!(KeyListFile::new(other, envelope(1, 2)).is_err());
    for bad in ["", "{}", &text.replace("\"format\":1", "\"format\":2"), &text.replace("format", "formal")] {
        assert!(KeyListFile::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn si_111_device_pin_code_is_deterministic_independent_of_device_id_and_strict_on_disk() {
    use ownrmm_proto::intent::{DevicePinCode, Target};

    let tenant = Id::from_bytes([0x09; 16]);
    let other_tenant = Id::from_bytes([0x0a; 16]);
    let dev_key = FixedBytes(key(KeyFamily::Device, 1).public_key().to_bytes());
    let other_key = FixedBytes(key(KeyFamily::Device, 2).public_key().to_bytes());

    let t1 = Target { device_id: Id::from_bytes([0x01; 16]), device_key: dev_key, hostname: "RECEPTION-1".to_owned() };
    let t2 = Target { device_id: Id::from_bytes([0x07; 16]), device_key: dev_key, hostname: "OTHER-NAME".to_owned() };
    let t_other_key =
        Target { device_id: Id::from_bytes([0x01; 16]), device_key: other_key, hostname: "RECEPTION-1".to_owned() };

    let pin = t1.pin_code(&tenant);
    // M-1: server-chosen device_id and hostname have zero effect on pin_code; tenant_id and device_key bind it.
    assert_eq!(pin, t2.pin_code(&tenant));
    assert_ne!(pin, t1.pin_code(&other_tenant));
    assert_ne!(pin, t_other_key.pin_code(&tenant));

    // Exact deterministic vector for SHA-256("ownrmm.v1.device-pin\0" || "00000000-0000-0000-0000-000000000000" || "\0" || [0u8; 32]):
    let zero_tenant = Id::from_bytes([0; 16]);
    let zero_pin = DevicePinCode::derive(&zero_tenant, &[0; 32]);
    let shown = zero_pin.canonical();
    assert_eq!(shown.len(), 19);
    assert_eq!(DevicePinCode::parse_canonical(&shown), Ok(zero_pin));
    assert_eq!(zero_pin.to_string(), shown);
    assert!(zero_pin.ct_eq(&zero_pin));
    assert!(!zero_pin.ct_eq(&pin));

    // Verify exact SHA-256 MSB-first 80-bit Crockford Base32 vector independently:
    // SHA-256("ownrmm.v1.device-pin\000000000-0000-0000-0000-000000000000\0" + 32 zero bytes)
    let raw = [b"ownrmm.v1.device-pin\0".as_slice(), b"00000000-0000-0000-0000-000000000000\0".as_slice(), &[0_u8; 32]]
        .concat();
    let digest = ownrmm_proto::encoding::sha256(&raw);
    let alphabet = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut expected = String::new();
    let (chunks, _) = digest[..10].as_chunks::<5>();
    for (half, chunk) in chunks.iter().enumerate() {
        let bits = chunk.iter().fold(0_u64, |acc, b| (acc << 8) | u64::from(*b));
        for pos in 0..8 {
            let idx = usize::try_from((bits >> (35 - 5 * pos)) & 0x1f).unwrap();
            let char_idx = half * 8 + pos;
            if char_idx > 0 && char_idx % 4 == 0 {
                expected.push('-');
            }
            expected.push(char::from(alphabet[idx]));
        }
    }
    assert_eq!(shown, expected);

    // Human input parsing (SI-111 item 3): case-insensitive, ignores '-' and ' ', maps O->0, I/L->1.
    let canonical = pin.canonical();
    let noisy = format!("  {}  ", canonical.to_ascii_lowercase().replace('-', " ").replace('0', "o").replace('1', "l"));
    assert_eq!(DevicePinCode::parse_input(&noisy), Ok(pin));
    let with_i = canonical.replace('1', "i").replace('-', "");
    assert_eq!(DevicePinCode::parse_input(&with_i), Ok(pin));

    // Rejects invalid input lengths/characters (including U, tabs, >64 bytes).
    for bad in [
        "",
        "AAAA-AAAA-AAAA-AAA",
        "AAAA-AAAA-AAAA-AAAAA",
        "AAAA-AAAA-AAAA-AAAU",
        "AAAA\tAAAA-AAAA-AAAA",
        &format!("{canonical}{}", " ".repeat(50)),
    ] {
        assert!(DevicePinCode::parse_input(bad).is_err(), "{bad:?}");
    }

    // Strict canonical on-disk parsing (SI-112 item 1, m-3): rejects lowercase, spaces, ungrouped, I/L/O/U.
    assert_eq!(DevicePinCode::parse_canonical(&canonical), Ok(pin));
    for non_canonical in [
        canonical.to_ascii_lowercase(),
        canonical.replace('-', ""),
        format!(" {canonical}"),
        format!("{canonical} "),
        "0000-0000-0000-000O".to_owned(),
        "0000-0000-0000-000I".to_owned(),
        "0000-0000-0000-000L".to_owned(),
        "0000-0000-0000-000U".to_owned(),
    ] {
        assert!(DevicePinCode::parse_canonical(&non_canonical).is_err(), "{non_canonical:?}");
    }

    // Wire form of Target is unchanged (SI-111 item 5).
    let encoded = serde_json::to_string(&t1).expect("json");
    assert!(!encoded.contains("pin_code"));
}

#[test]
fn tm_50_si_18_secret_salt_and_signed_request_have_zeroizing_drop() {
    assert!(std::mem::needs_drop::<SecretSalt>(), "SecretSalt must implement Drop to wipe salt bytes");
    assert!(std::mem::needs_drop::<SignedRequest>(), "SignedRequest must implement Drop to wipe secret parameters");
    assert!(std::mem::needs_drop::<CodeText>(), "CodeText must implement Drop to wipe signing code text");
    assert!(std::mem::needs_drop::<SigningCode>(), "SigningCode must implement Drop to wipe signing code");

    // Explicit wipe clears salt bytes, secret parameter values, code text, and Script secret_env values.
    let mut salt = SecretSalt(FixedBytes([0xA5; 32]));
    salt.wipe();
    assert_eq!(salt.0.0, [0u8; 32]);

    let req = request(2);
    let secrets = BTreeMap::from([("S".to_owned(), "hunter22-secret".to_owned())]);
    let mut signed = req.sign(&key(KeyFamily::Operator, 2), &code(), NOW + 5, secrets, &salts(2)).expect("signed");
    signed.wipe();
    assert!(signed.code.0.is_empty());
    assert!(signed.secrets.values().all(String::is_empty));
    assert!(signed.signatures.iter().all(|sig| sig.salt.as_ref().is_some_and(|s| s.0.0 == [0u8; 32])));

    let mut script = ownrmm_proto::job::Script::new(Interpreter::Powershell, "Write-Output 1".to_owned());
    script.env.insert("PUBLIC".to_owned(), "keep-me".to_owned());
    script.env.insert("SECRET".to_owned(), "wipe-me".to_owned());
    script.secret_env = vec!["SECRET".to_owned()];
    script.wipe_secrets();
    assert_eq!(script.env.get("PUBLIC").map(String::as_str), Some("keep-me"));
    assert_eq!(script.env.get("SECRET").map(String::as_str), Some(""));
}

proptest! {
    /// Whatever one member of a hand-in is changed to, the server takes it only if it is what was signed.
    #[test]
    fn si_50_no_changed_hand_in_is_accepted(which in 0_usize..4, byte in 0_usize..64, bit in 0_u32..8) {
        let request = request(4);
        let secrets = BTreeMap::from([("S".to_owned(), "hunter22".to_owned())]);
        let mut signed = request
            .sign(&key(KeyFamily::Operator, 2), &code(), NOW, secrets, &salts(4))
            .expect("signed");
        let flip = 1_u8 << bit;
        signed.signatures[which].signature.0[byte] ^= flip;
        prop_assert!(request.accept(&signed, &list()).is_err());
        signed.signatures[which].signature.0[byte] ^= flip;
        prop_assert!(request.accept(&signed, &list()).is_ok());
        if let Some(salt) = &mut signed.signatures[which].salt {
            salt.0.0[byte / 2] ^= flip;
        }
        prop_assert!(request.accept(&signed, &list()).is_err());
    }
}
