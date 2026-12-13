//! Ceremonies, setup tokens and passkeys as `P1.2d` persists them (`docs/spec/operator-accounts.md`,
//! OA-78): what is stored, what each is bound to, who wins a race, and that the tables stay within their
//! bounds.
//!
//! Every race is run two ways. Freely, many times, where the two requests meet wherever the schedule puts
//! them; and once with the second request seen waiting for the first, in `pg_stat_activity`, before the
//! first is let go, so that the order is known and nothing is shown by a sleep.

use std::time::{Duration, Instant};

use ownrmm_proto::encoding::{Id, hex_encode, sha256};
use sqlx::postgres::PgConnection;

use super::{ADMIN, ADMIN_SESSION, T0, count, exec, fixture_id, id, must, new_id, text, two_tenants, web};
use crate::credentials::{PasswordHash, PasswordParams, Sealed, SealedPlace, SealingKeys, TotpSeed};
use crate::platform::{
    Candidate, CeremonyBinding, CeremonyBounds, CeremonyCarries, CeremonyPurpose, NewCeremony, NewOperator, NewPasskey,
    NewSession, NewSetupToken, PlatformTx, SetupRefusal, StoredPasskey, judge_setup_token,
};
use crate::testing::{TestDatabase, run, waiting_for_a_lock};
use crate::{Db, ErrorKind};

const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };
const BOUNDS: CeremonyBounds = CeremonyBounds::OA_16;
/// A ceremony's life (OA-13).
const LIFE: u64 = 600_000;

fn keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "5a".repeat(32))).expect("keys")
}

fn tech(tenant: u8) -> Id {
    id(&fixture_id(tenant, 0x40))
}

/// Waits, by wall-clock time, until exactly `count` of the web role's connections wait for a lock.
async fn until_waiting(db: &Db, count: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await != count {
        assert!(began.elapsed() < Duration::from_secs(20), "{count} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn candidate(n: u8) -> Candidate {
    Candidate {
        credential_id: vec![n; 16],
        public_key: vec![0xa5, n, 1, 2, 3],
        sign_count: 0,
        backup_eligible: true,
        backup_state: false,
        label: format!("Key {n}"),
    }
}

fn sealed(n: u8) -> Sealed {
    Sealed { key_version: 1, bytes: vec![n; 60] }
}

fn password_hash() -> PasswordHash {
    PasswordHash::create(b"correct horse battery staple", [3; 16], QUICK).expect("a hash")
}

/// A ceremony of `purpose` with what that purpose asks for, begun at `begun_ms`. `n` makes its identifier
/// and its challenge.
fn ceremony(
    n: u32,
    purpose: CeremonyPurpose,
    browser: [u8; 32],
    binding: CeremonyBinding,
    begun_ms: u64,
) -> NewCeremony {
    let mut challenge = [0x77; 32];
    for (to, from) in challenge.iter_mut().zip(n.to_be_bytes()) {
        *to = from;
    }
    let carries = match purpose {
        CeremonyPurpose::PasskeyConfirm | CeremonyPurpose::SetupConfirm => CeremonyCarries::Candidate(candidate(9)),
        CeremonyPurpose::TotpReplace => CeremonyCarries::PendingSeed(sealed(7)),
        CeremonyPurpose::SetupPassword => {
            CeremonyCarries::PendingPassword { password: password_hash(), seed: sealed(8) }
        }
        _ => CeremonyCarries::Nothing,
    };
    NewCeremony {
        id: new_id(n),
        purpose,
        browser_sha256: browser,
        binding,
        challenge: purpose.has_challenge().then_some(challenge),
        carries,
        begun_ms,
        expires_ms: begun_ms + LIFE,
    }
}

fn session_binding(operator: &Id, session: &Id) -> CeremonyBinding {
    CeremonyBinding::Session { session: session.clone(), operator: operator.clone() }
}

fn token_binding(operator: &Id, setup_token: &Id) -> CeremonyBinding {
    CeremonyBinding::SetupToken { setup_token: setup_token.clone(), operator: operator.clone() }
}

fn setup_token(n: u32, operator: &Id, hash: [u8; 32], issued_ms: u64) -> NewSetupToken {
    NewSetupToken {
        id: new_id(n),
        operator: operator.clone(),
        token_sha256: hash,
        issued_by: Some(id(ADMIN)),
        issued_ms,
        expires_ms: issued_ms + 3_600_000,
    }
}

fn passkey(n: u32, operator: &Id, credential: u8) -> NewPasskey {
    NewPasskey {
        id: new_id(n),
        operator: operator.clone(),
        credential_id: vec![credential; 20],
        public_key: vec![0xa5, credential],
        sign_count: 0,
        backup_eligible: false,
        backup_state: false,
        label: format!("Passkey {n}"),
        created_ms: T0,
    }
}

/// A session for an operator, committed.
async fn make_session(db: &Db, n: u32, operator: &Id) -> Id {
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    let mut token = [0x5e; 32];
    for (to, from) in token.iter_mut().zip(n.to_be_bytes()) {
        *to = from;
    }
    tx.create_session(&NewSession {
        id: new_id(n),
        operator: operator.clone(),
        token_sha256: token,
        created_ms: T0,
        expires_ms: T0 + 43_200_000,
        step_up_ms: Some(T0),
    })
    .await
    .expect("a session");
    tx.commit().await.expect("a commit");
    new_id(n)
}

/// Issues a setup token for an operator, committed, and returns its identifier.
async fn issue(db: &Db, n: u32, operator: &Id, hash: [u8; 32], issued_ms: u64) -> Id {
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    tx.lock_operator(operator).await.expect("the lock").expect("an operator");
    tx.issue_setup_token(&setup_token(n, operator, hash, issued_ms)).await.expect("issued");
    tx.commit().await.expect("a commit");
    new_id(n)
}

/// A transaction that holds what a ceremony of `binding` is begun and consumed under: nothing for a
/// `sign_in` ceremony, the actor's rows for a session's, the operator's row and the token for a setup's.
async fn holding(db: &Db, binding: &CeremonyBinding, token_hash: Option<&[u8; 32]>) -> PlatformTx {
    let mut tx = PlatformTx::begin(db).await.expect("a transaction");
    match binding {
        CeremonyBinding::Browser => {}
        CeremonyBinding::Session { session, operator } => {
            tx.lock_actor(operator, session).await.expect("the locks").expect("an actor");
        }
        CeremonyBinding::SetupToken { operator, .. } => {
            tx.lock_operator(operator).await.expect("the lock").expect("an operator");
            let hash = token_hash.expect("a setup ceremony's test names its token");
            tx.lock_setup_token(hash, operator).await.expect("the lock").expect("a token");
        }
    }
    tx
}

/// Begins a ceremony in a transaction of its own and commits it.
async fn begin(
    db: &Db,
    new: &NewCeremony,
    token_hash: Option<&[u8; 32]>,
    bounds: CeremonyBounds,
) -> crate::platform::BegunCeremony {
    let mut tx = holding(db, &new.binding, token_hash).await;
    let begun = tx.begin_ceremony(new, bounds).await.expect("begun");
    tx.commit().await.expect("a commit");
    begun
}

/// One finishing request: its own transaction, the locks its binding asks for, the consuming statement and
/// a commit. `true` when it consumed the ceremony.
fn finish(db: &Db, new: &NewCeremony, token_hash: Option<[u8; 32]>, now_ms: u64) -> tokio::task::JoinHandle<bool> {
    let (db, new) = (db.clone(), new.clone());
    tokio::spawn(async move {
        let mut tx = holding(&db, &new.binding, token_hash.as_ref()).await;
        let consumed = tx
            .consume_ceremony(&new.id, new.purpose, &new.browser_sha256, &new.binding, now_ms)
            .await
            .expect("the statement");
        tx.commit().await.expect("a commit");
        consumed.is_some()
    })
}

#[test]
fn oa_14_two_finishes_race_for_one_ceremony_and_exactly_one_consumes_it() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(6).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let hash = [0x51; 32];
        let token = issue(&db, 900, &tech(1), hash, T0).await;
        let consumed = "SELECT count(*) FROM app.ceremonies WHERE consumed_at IS NOT NULL";

        // Freely, many times, for each kind of binding. Nothing above a `sign_in` ceremony serializes its
        // two finishes: they meet at the ceremony's own row. The others meet at their operator's row first.
        let kinds = [
            (CeremonyPurpose::SignIn, CeremonyBinding::Browser, None),
            (CeremonyPurpose::StepUp, session_binding(&admin, &session), None),
            (CeremonyPurpose::SetupRegister, token_binding(&tech(1), &token), Some(hash)),
        ];
        let mut expected = 0;
        for round in 0..12_u32 {
            for (kind, (purpose, binding, token_hash)) in kinds.iter().enumerate() {
                let n = 1000 + round * 10 + u32::try_from(kind).expect("a small number");
                let new = ceremony(n, *purpose, [0xb1; 32], binding.clone(), T0);
                // No cleanup, so that every consumed ceremony stays to be counted.
                begin(&db, &new, token_hash.as_ref(), CeremonyBounds { cleanup: 0, open: 1000, ..BOUNDS }).await;
                let (one, two) = (finish(&db, &new, *token_hash, T0 + 1), finish(&db, &new, *token_hash, T0 + 1));
                let (one, two) = (one.await.expect("a finish"), two.await.expect("a finish"));
                assert_eq!(u8::from(one) + u8::from(two), 1, "{purpose:?}: exactly one finish consumes it");
                expected += 1;
                assert_eq!(count(&mut superuser, consumed).await, expected);
            }
        }

        // Seen waiting. The first finish consumes and does not commit yet; the second waits at the
        // ceremony's row, and gets nothing once the first commits.
        let new = ceremony(1, CeremonyPurpose::SignIn, [0xb1; 32], CeremonyBinding::Browser, T0);
        begin(&db, &new, None, BOUNDS).await;
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        let got = first
            .consume_ceremony(&new.id, new.purpose, &new.browser_sha256, &new.binding, T0 + 1)
            .await
            .expect("the statement")
            .expect("the first finish consumes it");
        assert_eq!((got.challenge, got.begun_ms, got.expires_ms), (new.challenge, T0, T0 + LIFE));
        assert_eq!(got.carries, CeremonyCarries::Nothing);
        let second = finish(&db, &new, None, T0 + 2);
        until_waiting(&db, 1).await;
        first.commit().await.expect("a commit");
        assert!(!second.await.expect("the task"), "the second finish finds the ceremony consumed");

        // An abandoned finish consumes nothing (OA-14): the one that waited behind it consumes the ceremony.
        let new = ceremony(2, CeremonyPurpose::SignIn, [0xb1; 32], CeremonyBinding::Browser, T0);
        begin(&db, &new, None, CeremonyBounds { cleanup: 0, ..BOUNDS }).await;
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(
            first
                .consume_ceremony(&new.id, new.purpose, &new.browser_sha256, &new.binding, T0 + 1)
                .await
                .expect("the statement")
                .is_some()
        );
        let second = finish(&db, &new, None, T0 + 2);
        until_waiting(&db, 1).await;
        drop(first);
        assert!(second.await.expect("the task"), "the ceremony was as it had been");
        // And once consumed and committed it stays consumed, for a valid request as for any other.
        assert!(!finish(&db, &new, None, T0 + 3).await.expect("the task"));
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_12_a_ceremony_is_bound_to_its_browser_purpose_account_session_and_token() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let other_session = make_session(&db, 800, &admin).await;
        let tech_session = make_session(&db, 801, &tech(1)).await;
        let (hash, other_hash) = ([0x51; 32], [0x52; 32]);
        let token = issue(&db, 900, &tech(2), hash, T0).await;
        let browser = [0xb1; 32];

        // One ceremony of every purpose, each with what OA-12 binds it to, and what the row then holds.
        let of_session = session_binding(&admin, &session);
        let of_token = token_binding(&tech(2), &token);
        let mut all = Vec::new();
        for (n, purpose) in (1_u32..).zip(CeremonyPurpose::ALL) {
            let binding = match purpose {
                CeremonyPurpose::SignIn => CeremonyBinding::Browser,
                CeremonyPurpose::StepUp
                | CeremonyPurpose::PasskeyRegister
                | CeremonyPurpose::PasskeyConfirm
                | CeremonyPurpose::TotpReplace => of_session.clone(),
                CeremonyPurpose::SetupRegister | CeremonyPurpose::SetupConfirm | CeremonyPurpose::SetupPassword => {
                    of_token.clone()
                }
            };
            let new = ceremony(n, purpose, browser, binding, T0);
            begin(&db, &new, Some(&hash), BOUNDS).await;
            let stored = text(
                &mut superuser,
                &format!(
                    "SELECT concat_ws(' ', purpose, encode(browser_sha256, 'hex'), coalesce(session_id::text, '-'),
                            coalesce(operator_id::text, '-'), coalesce(setup_token_id::text, '-'),
                            challenge IS NOT NULL, consumed_at IS NULL,
                            (extract(epoch FROM begun_at) * 1000)::bigint, (extract(epoch FROM expires_at) * 1000)::bigint)
                     FROM app.ceremonies WHERE id = '{}'",
                    new.id
                ),
            )
            .await;
            let (bound_session, bound_operator, bound_token) = match &new.binding {
                CeremonyBinding::Browser => ("-".to_owned(), "-".to_owned(), "-".to_owned()),
                CeremonyBinding::Session { session, operator } => {
                    (session.to_string(), operator.to_string(), "-".to_owned())
                }
                CeremonyBinding::SetupToken { setup_token, operator } => {
                    ("-".to_owned(), operator.to_string(), setup_token.to_string())
                }
            };
            assert_eq!(
                stored,
                format!(
                    "{} {} {bound_session} {bound_operator} {bound_token} {} t {T0} {}",
                    purpose.as_str(),
                    hex_encode(&browser),
                    if purpose.has_challenge() { "t" } else { "f" },
                    T0 + LIFE
                ),
                "{purpose:?}"
            );
            all.push(new);
        }

        // A second token of the same operator, which replaces the first on the token's side only: the
        // ceremonies begun with the first stay bound to the first.
        let second_token = issue(&db, 901, &tech(2), other_hash, T0 + 1).await;

        // Every request below is refused, whatever else about it is right, and consumes nothing.
        let now = T0 + 1000;
        for new in &all {
            let purpose = new.purpose;
            // Another purpose's route, for every other purpose that is bound to the same kind of thing. A
            // purpose that is bound to another kind cannot even be asked for: the request has no such
            // binding to give.
            for other in CeremonyPurpose::ALL {
                if other == purpose {
                    continue;
                }
                let mut tx = holding(&db, &new.binding, Some(&hash)).await;
                match tx.consume_ceremony(&new.id, other, &browser, &new.binding, now).await {
                    Ok(found) => assert_eq!(found, None, "{purpose:?} on the route of {other:?}"),
                    Err(error) => assert_eq!(error.kind(), ErrorKind::Invalid, "{purpose:?} as {other:?}"),
                }
            }
            // Another browser.
            let mut tx = holding(&db, &new.binding, Some(&hash)).await;
            let found = tx.consume_ceremony(&new.id, purpose, &[0xb2; 32], &new.binding, now).await;
            assert_eq!(found.expect("the statement"), None, "{purpose:?} from another browser");
            // At its expiry, after it, and before it began (OA-13).
            for at in [T0 + LIFE, T0 + LIFE + 1, T0 - 1] {
                let found = tx.consume_ceremony(&new.id, purpose, &browser, &new.binding, at).await;
                assert_eq!(found.expect("the statement"), None, "{purpose:?} at {at}");
            }
            // Another ceremony's identifier.
            let found = tx.consume_ceremony(&new_id(7777), purpose, &browser, &new.binding, now).await;
            assert_eq!(found.expect("the statement"), None, "{purpose:?} by another identifier");
            drop(tx);

            // Another session of the same operator, another operator with a session of their own, and
            // another token of the same operator.
            let strangers: Vec<(CeremonyBinding, Option<[u8; 32]>)> = match &new.binding {
                CeremonyBinding::Browser => Vec::new(),
                CeremonyBinding::Session { .. } => vec![
                    (session_binding(&admin, &other_session), None),
                    (session_binding(&tech(1), &tech_session), None),
                ],
                CeremonyBinding::SetupToken { .. } => vec![(token_binding(&tech(2), &second_token), Some(other_hash))],
            };
            for (stranger, stranger_hash) in strangers {
                let mut tx = holding(&db, &stranger, stranger_hash.as_ref()).await;
                let found = tx.consume_ceremony(&new.id, purpose, &browser, &stranger, now).await;
                assert_eq!(found.expect("the statement"), None, "{purpose:?} for {stranger:?}");
            }
        }
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies WHERE consumed_at IS NOT NULL").await, 0);

        // A binding that is not the purpose's is refused before anything is sent, when beginning as well.
        let mut tx = holding(&db, &of_session, None).await;
        let wrong = NewCeremony {
            binding: of_session.clone(),
            ..ceremony(50, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, T0)
        };
        assert_eq!(
            tx.begin_ceremony(&wrong, BOUNDS).await.expect_err("a session's sign-in").kind(),
            ErrorKind::Invalid
        );
        let wrong =
            NewCeremony { challenge: None, ..ceremony(51, CeremonyPurpose::StepUp, browser, of_session.clone(), T0) };
        assert_eq!(tx.begin_ceremony(&wrong, BOUNDS).await.expect_err("no challenge").kind(), ErrorKind::Invalid);
        let wrong = NewCeremony {
            carries: CeremonyCarries::PendingSeed(sealed(1)),
            ..ceremony(52, CeremonyPurpose::StepUp, browser, of_session.clone(), T0)
        };
        assert_eq!(tx.begin_ceremony(&wrong, BOUNDS).await.expect_err("a seed").kind(), ErrorKind::Invalid);
        // A session that is not that operator's is refused by the database: the pair is a foreign key.
        let wrong = ceremony(53, CeremonyPurpose::StepUp, browser, session_binding(&admin, &tech_session), T0);
        let error = tx.begin_ceremony(&wrong, BOUNDS).await.expect_err("another operator's session");
        assert_eq!((error.kind(), error.constraint()), (ErrorKind::ForeignKey, Some("ceremonies_session_fkey")));
        drop(tx);

        // The request that carries everything the ceremony is bound to consumes it, once, and is given what
        // the ceremony carried.
        for new in &all {
            let mut tx = holding(&db, &new.binding, Some(&hash)).await;
            let got = tx
                .consume_ceremony(&new.id, new.purpose, &browser, &new.binding, T0 + LIFE - 1)
                .await
                .expect("the statement")
                .expect("consumed");
            assert_eq!((got.id.clone(), got.challenge, &got.carries), (new.id.clone(), new.challenge, &new.carries));
            let again = tx.consume_ceremony(&new.id, new.purpose, &browser, &new.binding, T0 + LIFE - 1).await;
            assert_eq!(again.expect("the statement"), None, "{:?} twice in one transaction", new.purpose);
            tx.commit().await.expect("a commit");
        }
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies WHERE consumed_at IS NULL").await, 0);
        db.close().await;
        database.destroy().await;
    });
}

/// One request that completes a setup with a token: the lookup before the locks, the operator's row, the
/// token again under both, and the spending. `Ok` when it committed, or why the token was refused.
fn complete_setup(db: &Db, hash: [u8; 32], now_ms: u64) -> tokio::task::JoinHandle<Result<(), SetupRefusal>> {
    let db = db.clone();
    tokio::spawn(async move {
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.setup_token(&hash).await.expect("the lookup");
        judge_setup_token(found.as_ref(), now_ms)?;
        let operator = found.expect("judged good").operator;
        tx.lock_operator(&operator).await.expect("the lock").expect("an operator");
        let locked = tx.lock_setup_token(&hash, &operator).await.expect("the lock");
        judge_setup_token(locked.as_ref(), now_ms)?;
        assert!(tx.spend_setup_token(&locked.expect("judged good"), now_ms).await.expect("spent"));
        tx.commit().await.expect("a commit");
        Ok(())
    })
}

#[test]
fn oa_32_two_completions_race_for_one_setup_token_and_exactly_one_commits() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(6).await;
        let operator = tech(1);
        let spent = "SELECT count(*) FROM app.operator_setup_tokens WHERE spent_at IS NOT NULL";

        // Freely, many times: each round issues a token, which replaces the one before it.
        for round in 0..16_u32 {
            let hash = sha256(&round.to_be_bytes());
            issue(&db, 100 + round, &operator, hash, T0).await;
            let (one, two) = (complete_setup(&db, hash, T0 + 1), complete_setup(&db, hash, T0 + 1));
            let (one, two) = (one.await.expect("a completion"), two.await.expect("a completion"));
            let lost = match (one, two) {
                (Ok(()), Err(lost)) | (Err(lost), Ok(())) => lost,
                other => panic!("exactly one completion commits, not {other:?}"),
            };
            assert_eq!(lost, SetupRefusal::Spent);
            assert_eq!(count(&mut superuser, spent).await, i64::from(round) + 1);
        }

        // Seen waiting: the first completion has spent the token and not committed. The second read the
        // token as good before the locks, waits at the operator's row, and reads it again as spent.
        let hash = [0x61; 32];
        issue(&db, 200, &operator, hash, T0).await;
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        first.lock_operator(&operator).await.expect("the lock").expect("an operator");
        let locked = first.lock_setup_token(&hash, &operator).await.expect("the lock").expect("a token");
        assert_eq!(locked.refusal(T0 + 1), None);
        assert!(first.spend_setup_token(&locked, T0 + 1).await.expect("spent"));
        assert!(!first.spend_setup_token(&locked, T0 + 1).await.expect("spent already"));
        let second = complete_setup(&db, hash, T0 + 1);
        until_waiting(&db, 1).await;
        first.commit().await.expect("a commit");
        assert_eq!(second.await.expect("the task"), Err(SetupRefusal::Spent));

        // A completion that is abandoned spends nothing, and the one behind it completes.
        let hash = [0x62; 32];
        issue(&db, 201, &operator, hash, T0).await;
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        first.lock_operator(&operator).await.expect("the lock").expect("an operator");
        let locked = first.lock_setup_token(&hash, &operator).await.expect("the lock").expect("a token");
        assert!(first.spend_setup_token(&locked, T0 + 1).await.expect("spent"));
        let second = complete_setup(&db, hash, T0 + 1);
        until_waiting(&db, 1).await;
        drop(first);
        assert_eq!(second.await.expect("the task"), Ok(()));

        // A token that does not read good before the locks takes no operator's row (MT-95): with that row
        // held by another transaction, the refusal comes from the first lookup and waits for nothing.
        let mut holder = PlatformTx::begin(&db).await.expect("a transaction");
        holder.lock_operator(&operator).await.expect("the lock").expect("an operator");
        assert_eq!(complete_setup(&db, hash, T0 + 2).await.expect("the task"), Err(SetupRefusal::Spent));
        assert_eq!(complete_setup(&db, [0x00; 32], T0 + 2).await.expect("the task"), Err(SetupRefusal::UnknownToken));
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        drop(holder);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_27_a_setup_token_is_good_until_it_is_spent_replaced_expired_or_its_operator_disabled() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let mut web = web(&database).await;
        let operator = tech(1);
        let (first_hash, second_hash) = (sha256(b"the first token"), sha256(b"the second token"));
        let live = format!(
            "SELECT count(*) FROM app.operator_setup_tokens WHERE operator_id = '{operator}' AND spent_at IS NULL AND replaced_at IS NULL"
        );

        // A token is issued under its operator's row, held exclusively, and under nothing less.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let error = tx.issue_setup_token(&setup_token(1, &operator, first_hash, T0)).await.expect_err("no guard");
        assert_eq!(error.kind(), ErrorKind::LockOrder);
        assert_eq!(
            tx.lock_setup_token(&first_hash, &operator).await.expect_err("no guard").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(tx.end_setup_tokens(&operator, T0).await.expect_err("no guard").kind(), ErrorKind::LockOrder);
        tx.lock_operator(&operator).await.expect("the lock").expect("an operator");
        assert_eq!(tx.outstanding_setup_token(&operator).await.expect("the lookup"), None);
        assert!(!tx.issue_setup_token(&setup_token(1, &operator, first_hash, T0)).await.expect("issued"));
        assert_eq!(tx.outstanding_setup_token(&operator).await.expect("the lookup"), Some((new_id(1), T0 + 3_600_000)));
        tx.commit().await.expect("a commit");

        // Good from its issue until just before its expiry, at every reading. At its expiry and after it,
        // it is expired; before its issue, it is dated after the clock (OA-9, OA-27).
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.setup_token(&first_hash).await.expect("the lookup").expect("a token");
        assert_eq!((found.id.clone(), found.operator.clone()), (new_id(1), operator.clone()));
        assert_eq!(
            (found.issued_ms, found.expires_ms, found.spent, found.replaced),
            (T0, T0 + 3_600_000, false, false)
        );
        for good in [T0, T0 + 1, T0 + 3_599_999] {
            assert_eq!(judge_setup_token(Some(&found), good), Ok(()), "at {good}");
        }
        for (at, why) in [
            (T0 + 3_600_000, SetupRefusal::Expired),
            (T0 + 3_600_001, SetupRefusal::Expired),
            (T0 - 1, SetupRefusal::Clock),
        ] {
            assert_eq!(judge_setup_token(Some(&found), at), Err(why), "at {at}");
        }
        // A hash the server does not hold, and a token that is another operator's when it is locked.
        assert_eq!(tx.setup_token(&[0x00; 32]).await.expect("the lookup"), None);
        assert_eq!(judge_setup_token(None, T0), Err(SetupRefusal::UnknownToken));
        tx.lock_operator(&tech(2)).await.expect("the lock").expect("an operator");
        assert_eq!(tx.lock_setup_token(&first_hash, &tech(2)).await.expect("the lock"), None);
        drop(tx);

        // Only the hash is stored: 32 bytes, and nothing else of the token.
        let stored = text(&mut superuser, "SELECT encode(token_sha256, 'hex') FROM app.operator_setup_tokens").await;
        assert_eq!(stored, hex_encode(&first_hash));

        // A second issue replaces the first for good, and one operator has one live token: by the
        // statement, and by the index when a statement forgets.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&operator).await.expect("the lock").expect("an operator");
        assert!(tx.issue_setup_token(&setup_token(2, &operator, second_hash, T0 + 10)).await.expect("issued"));
        tx.commit().await.expect("a commit");
        assert_eq!(count(&mut superuser, &live).await, 1);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let replaced = tx.setup_token(&first_hash).await.expect("the lookup").expect("a token");
        assert_eq!(judge_setup_token(Some(&replaced), T0 + 11), Err(SetupRefusal::Replaced));
        // Replaced and expired is still `replaced`: the first of OA-27's checks that fails.
        assert_eq!(judge_setup_token(Some(&replaced), T0 + 9_000_000), Err(SetupRefusal::Replaced));
        drop(tx);
        let second_live = format!(
            "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at)
             VALUES ('{}', '{operator}', decode(repeat('ab', 32), 'hex'), now(), now() + interval '1 hour')",
            new_id(3)
        );
        let error = exec(&mut web, &second_live).await.expect_err("a second live token");
        assert_eq!(super::sqlstate(&error), "23505");
        // The same token's hash is taken once, across the instance.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&tech(2)).await.expect("the lock").expect("an operator");
        let error = tx.issue_setup_token(&setup_token(4, &tech(2), second_hash, T0)).await.expect_err("taken");
        assert_eq!((error.kind(), error.constraint()), (ErrorKind::Unique, Some("operator_setup_tokens_token_key")));
        drop(tx);
        // A row is never removed through the server.
        let error = exec(&mut web, "DELETE FROM app.operator_setup_tokens").await.expect_err("a delete");
        assert_eq!(super::sqlstate(&error), "42501");

        // Spent: refused from then on, and `spent` whatever else is true of it.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&operator).await.expect("the lock").expect("an operator");
        let locked = tx.lock_setup_token(&second_hash, &operator).await.expect("the lock").expect("a token");
        assert_eq!(locked.refusal(T0 + 20), None);
        assert!(tx.spend_setup_token(&locked, T0 + 20).await.expect("spent"));
        tx.commit().await.expect("a commit");
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let spent = tx.setup_token(&second_hash).await.expect("the lookup").expect("a token");
        assert_eq!(judge_setup_token(Some(&spent), T0 + 21), Err(SetupRefusal::Spent));
        assert_eq!(judge_setup_token(Some(&spent), T0 + 9_000_000), Err(SetupRefusal::Spent));
        assert_eq!(tx.outstanding_setup_token(&operator).await.expect("the lookup"), None);
        drop(tx);
        assert_eq!(count(&mut superuser, &live).await, 0);

        // Disabling ends an operator's token in the same transaction (OA-22), so enabling them again brings
        // none back. A live token of a disabled operator is a row something else changed, and is refused.
        let third_hash = sha256(b"the third token");
        issue(&db, 5, &operator, third_hash, T0 + 30).await;
        must(&mut superuser, &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{operator}'")).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let tampered = tx.setup_token(&third_hash).await.expect("the lookup").expect("a token");
        assert!(tampered.operator_disabled);
        assert_eq!(judge_setup_token(Some(&tampered), T0 + 31), Err(SetupRefusal::Disabled));
        assert!(tx.lock_operator(&operator).await.expect("the lock").expect("an operator").disabled);
        let locked = tx.lock_setup_token(&third_hash, &operator).await.expect("the lock").expect("a token");
        assert_eq!(locked.refusal(T0 + 31), Some(SetupRefusal::Disabled));
        assert!(tx.end_setup_tokens(&operator, T0 + 31).await.expect("ended"));
        assert!(!tx.end_setup_tokens(&operator, T0 + 32).await.expect("none left"));
        tx.commit().await.expect("a commit");
        must(&mut superuser, &format!("UPDATE app.operators SET disabled_at = NULL WHERE id = '{operator}'")).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let ended = tx.setup_token(&third_hash).await.expect("the lookup").expect("a token");
        assert_eq!(judge_setup_token(Some(&ended), T0 + 33), Err(SetupRefusal::Replaced));
        drop(tx);
        // Every word of OA-75 is one of these.
        let words: Vec<&str> = [
            SetupRefusal::UnknownToken,
            SetupRefusal::Expired,
            SetupRefusal::Spent,
            SetupRefusal::Replaced,
            SetupRefusal::Clock,
            SetupRefusal::Disabled,
        ]
        .iter()
        .map(|refusal| refusal.as_str())
        .collect();
        assert_eq!(words, ["unknown_token", "expired", "spent", "replaced", "clock", "disabled"]);
        db.close().await;
        database.destroy().await;
    });
}

/// Every column of every row of a table, as text, for a search of what must not be there.
async fn dump(superuser: &mut PgConnection, table: &str) -> String {
    super::texts(superuser, &format!("SELECT row_to_json(t)::text FROM app.{table} AS t")).await.join("\n")
}

#[test]
fn oa_18_no_ceremony_and_no_setup_token_holds_a_secret_in_the_clear() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let operator = tech(1);
        // What a real request would carry: a token, a browser's cookie value, a password and a seed.
        let token = b"0123456789abcdef0123456789abcdef";
        let cookie = b"fedcba9876543210fedcba9876543210";
        let password = b"correct horse battery staple";
        let seed = TotpSeed::new(*b"12345678901234567890");
        let (token_hash, browser) = (sha256(token), sha256(cookie));
        let token_id = issue(&db, 900, &operator, token_hash, T0).await;

        // A `setup_password` ceremony carries the password's hash and the seed, sealed for the ceremony's row.
        let ceremony_id = new_id(1);
        let pending =
            keys().seal(SealedPlace::CeremonyPendingSeed, &ceremony_id, [4; 24], seed.bytes()).expect("sealed");
        let new = NewCeremony {
            carries: CeremonyCarries::PendingPassword {
                password: PasswordHash::create(password, [3; 16], QUICK).expect("a hash"),
                seed: pending.clone(),
            },
            ..ceremony(1, CeremonyPurpose::SetupPassword, browser, token_binding(&operator, &token_id), T0)
        };
        begin(&db, &new, Some(&token_hash), BOUNDS).await;
        // And one of each other kind, so that every column has been written.
        let confirm = ceremony(2, CeremonyPurpose::SetupConfirm, browser, token_binding(&operator, &token_id), T0);
        begin(&db, &confirm, Some(&token_hash), BOUNDS).await;
        let sign_in = ceremony(3, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, T0);
        begin(&db, &sign_in, None, BOUNDS).await;

        // Nothing of the four is in either table, as text, as hexadecimal or as base32.
        let stored = format!(
            "{}\n{}",
            dump(&mut superuser, "ceremonies").await,
            dump(&mut superuser, "operator_setup_tokens").await
        );
        for (what, secret) in [
            ("the token", &token[..]),
            ("the cookie", &cookie[..]),
            ("the password", &password[..]),
            ("the seed", &seed.bytes()[..]),
        ] {
            assert!(!stored.contains(std::str::from_utf8(secret).expect("text")), "{what}, as text");
            assert!(!stored.contains(&hex_encode(secret)), "{what}, in hexadecimal");
        }
        assert!(!stored.contains(&seed.base32()), "the seed, in base32");
        // What is there: the two hashes, an Argon2id string, and a sealed value of a nonce, the seed's
        // length and a tag. The challenge is no secret and is stored as it is (OA-15).
        assert!(stored.contains(&hex_encode(&token_hash)) && stored.contains(&hex_encode(&browser)));
        assert!(stored.contains("$argon2id$v=19$m=64,t=1,p=1$"));
        let columns = text(
            &mut superuser,
            &format!(
                "SELECT concat_ws(' ', octet_length(pending_seed_sealed), pending_seed_key_version,
                        encode(challenge, 'hex') IS NULL)
                 FROM app.ceremonies WHERE id = '{ceremony_id}'"
            ),
        )
        .await;
        assert_eq!(columns, format!("{} 1 t", 24 + 20 + 16));
        let challenge = text(
            &mut superuser,
            &format!("SELECT encode(challenge, 'hex') FROM app.ceremonies WHERE id = '{}'", sign_in.id),
        )
        .await;
        assert_eq!(challenge, hex_encode(&sign_in.challenge.expect("a challenge")));

        // The request that completes the setup consumes the ceremony and is given what it carried. The
        // pending seed opens for the ceremony's own row and column and for no other.
        let mut tx = holding(&db, &new.binding, Some(&token_hash)).await;
        let got = tx
            .consume_ceremony(&ceremony_id, CeremonyPurpose::SetupPassword, &browser, &new.binding, T0 + 5)
            .await
            .expect("the statement")
            .expect("consumed");
        let CeremonyCarries::PendingPassword { password: hash, seed: carried } = got.carries else {
            panic!("a `setup_password` ceremony carries a password's hash and a seed");
        };
        assert!(hash.verify(password) && !hash.verify(b"correct horse battery stapl3"));
        assert_eq!(carried, pending);
        let opened = keys().open(SealedPlace::CeremonyPendingSeed, &ceremony_id, &carried).expect("opens");
        assert_eq!(TotpSeed::from_opened(&opened).expect("a seed"), seed);
        assert!(keys().open(SealedPlace::CeremonyPendingSeed, &confirm.id, &carried).is_err(), "another ceremony");
        assert!(keys().open(SealedPlace::OperatorTotpSeed, &ceremony_id, &carried).is_err(), "another column");
        assert!(keys().open(SealedPlace::OperatorTotpSeed, &operator, &carried).is_err(), "the operator's row");

        // It is sealed again for the operator's row, never copied there (OA-18), and stored with the hash,
        // the step of the code that proved it, and the spent token, in the one transaction (OA-31, OA-32).
        let moved = keys().seal(SealedPlace::OperatorTotpSeed, &operator, [5; 24], &opened).expect("sealed");
        tx.set_password(&operator, &hash, T0 + 5).await.expect("set");
        tx.set_totp(&operator, &moved, true, T0 + 5).await.expect("set");
        tx.record_totp_step(&operator, TotpSeed::step_at(T0 + 5), T0 + 5).await.expect("recorded");
        let locked = tx.lock_setup_token(&token_hash, &operator).await.expect("held already").expect("a token");
        assert!(tx.spend_setup_token(&locked, T0 + 5).await.expect("spent"));
        let methods = tx.sign_in_methods(&operator).await.expect("the count");
        assert!(methods.password_with_totp() && methods.usable() && methods.passkeys == 0);
        tx.commit().await.expect("a commit");

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let row = tx.lock_totp(&operator).await.expect("the row").expect("a row");
        assert_eq!((row.confirmed, row.last_step), (true, Some(TotpSeed::step_at(T0 + 5))));
        assert_ne!(row.seed.bytes, pending.bytes, "the stored seed is not the ceremony's bytes");
        let opened = keys().open(SealedPlace::OperatorTotpSeed, &operator, &row.seed).expect("opens");
        assert_eq!(TotpSeed::from_opened(&opened).expect("a seed"), seed);
        drop(tx);
        // The other ceremony of that token is dead with it: its binding is a token that is no longer good.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.setup_token(&token_hash).await.expect("the lookup");
        assert_eq!(judge_setup_token(found.as_ref(), T0 + 6), Err(SetupRefusal::Spent));
        drop(tx);

        // The types that pass through show sizes and never bytes.
        let shown = format!("{:?} {:?} {:?}", new.carries, candidate(9), passkey(1, &operator, 0x33));
        assert!(!shown.contains("argon2id") && !shown.contains("165"), "{shown}");
        db.close().await;
        database.destroy().await;
    });
}

/// One confirmation that stores a passkey for an operator, in a transaction of its own.
fn confirm(db: &Db, new: NewPasskey, limit: u32) -> tokio::task::JoinHandle<StoredPasskey> {
    let db = db.clone();
    tokio::spawn(async move {
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&new.operator).await.expect("the lock").expect("an operator");
        let stored = tx.store_passkey(&new, limit).await.expect("the statements");
        tx.commit().await.expect("a commit");
        stored
    })
}

#[test]
fn oa_68_two_confirmations_at_nine_passkeys_store_one_and_a_credential_id_is_stored_once() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(6).await;
        let admin = id(ADMIN);
        let passkeys = format!("SELECT count(*) FROM app.operator_passkeys WHERE operator_id = '{admin}'");

        // A passkey is stored under its operator's row, and under nothing less.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let error = tx.store_passkey(&passkey(1, &admin, 1), 10).await.expect_err("no guard");
        assert_eq!(error.kind(), ErrorKind::LockOrder);
        assert_eq!(tx.sign_in_methods(&admin).await.expect_err("no guard").kind(), ErrorKind::LockOrder);
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        assert!(!tx.sign_in_methods(&admin).await.expect("the count").any());
        for n in 1..=9_u8 {
            assert_eq!(
                tx.store_passkey(&passkey(u32::from(n), &admin, n), 10).await.expect("stored"),
                StoredPasskey::Stored
            );
        }
        let methods = tx.sign_in_methods(&admin).await.expect("the count");
        assert!(methods.passkeys == 9 && methods.usable() && methods.any() && !methods.password_with_totp());
        tx.commit().await.expect("a commit");

        // Two confirmations that were both accepted at nine passkeys: freely, many times. One is stored
        // and the other meets the limit, whichever comes first.
        for round in 0..12_u32 {
            let (one, two) = (
                confirm(&db, passkey(100 + round * 2, &admin, 0x40), 10),
                confirm(&db, passkey(101 + round * 2, &admin, 0x41), 10),
            );
            let mut outcomes = [one.await.expect("a confirmation"), two.await.expect("a confirmation")];
            outcomes.sort_by_key(|outcome| *outcome == StoredPasskey::Limit);
            assert_eq!(outcomes, [StoredPasskey::Stored, StoredPasskey::Limit]);
            assert_eq!(count(&mut superuser, &passkeys).await, 10);
            // The tenth is removed again for the next round, under the same row.
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
            let all = tx.passkeys(&admin).await.expect("the list");
            let tenth = all.last().expect("ten passkeys");
            assert!(tenth.credential_id == vec![0x40; 20] || tenth.credential_id == vec![0x41; 20]);
            assert_eq!(
                tx.remove_passkey(&admin, &tenth.id).await.expect("removed").map(|gone| gone.id),
                Some(tenth.id.clone())
            );
            assert_eq!(tx.remove_passkey(&admin, &tenth.id).await.expect("gone already"), None);
            tx.commit().await.expect("a commit");
        }

        // Seen waiting: the first confirmation has stored the tenth and not committed; the second waits
        // at the operator's row and then counts ten.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        first.lock_operator(&admin).await.expect("the lock").expect("an operator");
        assert_eq!(first.store_passkey(&passkey(50, &admin, 0x50), 10).await.expect("stored"), StoredPasskey::Stored);
        let second = confirm(&db, passkey(51, &admin, 0x51), 10);
        until_waiting(&db, 1).await;
        first.commit().await.expect("a commit");
        assert_eq!(second.await.expect("the task"), StoredPasskey::Limit);
        assert_eq!(count(&mut superuser, &passkeys).await, 10);

        // A credential id that any operator's passkey has is a duplicate, whoever's it is (OA-67).
        assert_eq!(confirm(&db, passkey(60, &tech(1), 0x50), 10).await.expect("the task"), StoredPasskey::Duplicate);
        assert_eq!(confirm(&db, passkey(61, &tech(1), 0x60), 10).await.expect("the task"), StoredPasskey::Stored);
        assert_eq!(confirm(&db, passkey(62, &tech(1), 0x60), 10).await.expect("the task"), StoredPasskey::Duplicate);
        // Two operators who store one credential id at once meet at its unique index, which decides: the
        // second waits for the first, and is a duplicate when the first commits.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        first.lock_operator(&tech(1)).await.expect("the lock").expect("an operator");
        assert_eq!(first.store_passkey(&passkey(63, &tech(1), 0x61), 10).await.expect("stored"), StoredPasskey::Stored);
        let second = confirm(&db, passkey(64, &tech(2), 0x61), 10);
        until_waiting(&db, 1).await;
        first.commit().await.expect("a commit");
        assert_eq!(second.await.expect("the task"), StoredPasskey::Duplicate);
        // And is stored when the first is abandoned.
        let mut first = PlatformTx::begin(&db).await.expect("a transaction");
        first.lock_operator(&tech(1)).await.expect("the lock").expect("an operator");
        assert_eq!(first.store_passkey(&passkey(65, &tech(1), 0x62), 10).await.expect("stored"), StoredPasskey::Stored);
        let second = confirm(&db, passkey(66, &tech(2), 0x62), 10);
        until_waiting(&db, 1).await;
        drop(first);
        assert_eq!(second.await.expect("the task"), StoredPasskey::Stored);
        assert_eq!(waiting_for_a_lock(&db).await, 0);

        // What a stored passkey reads as, and whose it is.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        let found = tx.passkey_by_credential(&[0x62; 20]).await.expect("the lookup").expect("a passkey");
        assert_eq!(
            (found.id.clone(), found.operator.clone(), found.label.as_str()),
            (new_id(66), tech(2), "Passkey 66")
        );
        assert_eq!((found.created_ms, found.last_used_ms, found.sign_count), (T0, Some(T0), 0));
        assert_eq!(tx.passkey_by_credential(&[0x99; 20]).await.expect("the lookup"), None);
        tx.lock_operator(&tech(2)).await.expect("the lock").expect("an operator");
        assert_eq!(tx.lock_passkey(&tech(2), &new_id(61)).await.expect("the lock"), None, "another operator's");
        assert_eq!(tx.lock_passkey(&tech(2), &new_id(66)).await.expect("the lock"), Some(found));
        assert_eq!(tx.remove_passkey(&tech(2), &new_id(61)).await.expect("the statement"), None, "another operator's");
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_58_a_passkeys_counter_never_goes_back_and_only_its_use_is_recorded() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let admin = id(ADMIN);
        let eligible = NewPasskey { backup_eligible: true, sign_count: 5, ..passkey(1, &admin, 1) };
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        assert_eq!(tx.store_passkey(&eligible, 10).await.expect("stored"), StoredPasskey::Stored);
        assert_eq!(tx.store_passkey(&passkey(2, &admin, 2), 10).await.expect("stored"), StoredPasskey::Stored);
        tx.commit().await.expect("a commit");

        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        // Recording a use needs the operator's row, as every change to a factor does.
        let error = tx.record_passkey_use(&admin, &new_id(1), 6, false, T0 + 1).await.expect_err("no guard");
        assert_eq!(error.kind(), ErrorKind::LockOrder);
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        let before = tx.lock_passkey(&admin, &new_id(1)).await.expect("the lock").expect("a passkey");
        assert_eq!((before.sign_count, before.backup_eligible, before.backup_state), (5, true, false));
        // An equal or a lower counter changes nothing (OA-58); a greater one is recorded with the backup
        // state and the time, and nothing else of the record changes (OA-59).
        assert!(!tx.record_passkey_use(&admin, &new_id(1), 5, true, T0 + 1).await.expect("the statement"));
        assert!(!tx.record_passkey_use(&admin, &new_id(1), 4, true, T0 + 1).await.expect("the statement"));
        assert!(!tx.record_passkey_use(&admin, &new_id(1), 0, true, T0 + 1).await.expect("the statement"));
        assert!(tx.record_passkey_use(&admin, &new_id(1), 6, true, T0 + 2).await.expect("the statement"));
        let after = tx.lock_passkey(&admin, &new_id(1)).await.expect("the lock").expect("a passkey");
        assert_eq!((after.sign_count, after.backup_state, after.last_used_ms), (6, true, Some(T0 + 2)));
        assert_eq!(
            (after.credential_id, after.public_key, after.backup_eligible, after.label, after.created_ms),
            (before.credential_id, before.public_key, true, before.label, T0)
        );
        // A credential whose counter is always zero is not judged by it.
        assert!(tx.record_passkey_use(&admin, &new_id(2), 0, false, T0 + 3).await.expect("the statement"));
        assert!(tx.record_passkey_use(&admin, &new_id(2), 0, false, T0 + 4).await.expect("the statement"));
        // Backed up without being eligible is a combination WebAuthn does not allow (OA-53).
        let error = tx.record_passkey_use(&admin, &new_id(2), 0, true, T0 + 5).await.expect_err("not eligible");
        assert_eq!((error.kind(), error.constraint()), (ErrorKind::Check, Some("operator_passkeys_backup_flags")));
        drop(tx);
        // Nothing of the abandoned transaction was kept.
        assert_eq!(
            count(&mut superuser, "SELECT sign_count FROM app.operator_passkeys ORDER BY sign_count DESC LIMIT 1")
                .await,
            5
        );
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_16_the_ceremonies_stay_within_their_bounds_and_a_beginning_waits_for_no_other() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let other_session = make_session(&db, 800, &admin).await;
        let hash = [0x51; 32];
        let token = issue(&db, 900, &tech(1), hash, T0).await;
        let open = |scope: &str| format!("SELECT count(*) FROM app.ceremonies WHERE {scope} AND consumed_at IS NULL");
        let exists = |n: u32| format!("SELECT count(*) FROM app.ceremonies WHERE id = '{}'", new_id(n));
        // No cleanup and no bound on those without a session, to see the bound of four alone.
        let four = CeremonyBounds { open: 4, without_session: 1_000_000, cleanup: 0 };

        // Four open ceremonies of one purpose for one session, one setup token and one browser. A fifth
        // removes the oldest, and the sixth the next.
        let of_session = session_binding(&admin, &session);
        let of_token = token_binding(&tech(1), &token);
        let scopes = [
            (CeremonyPurpose::StepUp, of_session.clone(), "purpose = 'step_up'"),
            (CeremonyPurpose::SetupRegister, of_token.clone(), "purpose = 'setup_register'"),
            (CeremonyPurpose::SignIn, CeremonyBinding::Browser, "purpose = 'sign_in'"),
        ];
        for (scope, (purpose, binding, counted)) in (0_u32..).zip(&scopes) {
            for nth in 0..6_u32 {
                let n = 100 * (scope + 1) + nth;
                let begun = begin(
                    &db,
                    &ceremony(n, *purpose, [0xb1; 32], binding.clone(), T0 + u64::from(nth)),
                    Some(&hash),
                    four,
                )
                .await;
                assert_eq!(
                    (begun.replaced, begun.cleaned, begun.evicted),
                    (u64::from(nth >= 4), 0, 0),
                    "{purpose:?} {nth}"
                );
                assert_eq!(count(&mut superuser, &open(counted)).await, i64::from(nth.min(3)) + 1);
            }
            let first = 100 * (scope + 1);
            assert_eq!(count(&mut superuser, &exists(first)).await, 0, "{purpose:?}: the oldest is gone");
            assert_eq!(count(&mut superuser, &exists(first + 1)).await, 0, "{purpose:?}: and the next");
            assert_eq!(count(&mut superuser, &exists(first + 2)).await, 1);
        }
        // Each bound is its own: another purpose of the same session, another session, and another browser
        // remove nothing of these.
        let apart = [
            ceremony(400, CeremonyPurpose::PasskeyRegister, [0xb1; 32], of_session.clone(), T0 + 9),
            ceremony(401, CeremonyPurpose::StepUp, [0xb1; 32], session_binding(&admin, &other_session), T0 + 9),
            ceremony(402, CeremonyPurpose::SetupConfirm, [0xb1; 32], of_token.clone(), T0 + 9),
            ceremony(403, CeremonyPurpose::SignIn, [0xb2; 32], CeremonyBinding::Browser, T0 + 9),
        ];
        for new in &apart {
            let begun = begin(&db, new, Some(&hash), four).await;
            assert_eq!(begun.replaced, 0, "{:?}", new.purpose);
        }
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies").await, 16);
        // A ceremony that is consumed or expired is not open and does not count against the four: at a
        // time when the first twelve have expired, a session begins four more and removes none.
        let later = T0 + LIFE + 10;
        for nth in 0..4_u32 {
            let begun = begin(
                &db,
                &ceremony(500 + nth, CeremonyPurpose::StepUp, [0xb1; 32], of_session.clone(), later + u64::from(nth)),
                None,
                four,
            )
            .await;
            assert_eq!(begun.replaced, 0);
        }

        // The cleanup: each beginning deletes up to 64 that are no longer open, consumed ones included,
        // the oldest first, and no more. Twenty are there now, sixteen of them expired at `later`.
        let mut tx = holding(&db, &of_session, None).await;
        let last = ceremony(503, CeremonyPurpose::StepUp, [0xb1; 32], of_session.clone(), later + 3);
        assert!(
            tx.consume_ceremony(&last.id, last.purpose, &[0xb1; 32], &of_session, later + 5)
                .await
                .expect("the statement")
                .is_some()
        );
        tx.commit().await.expect("a commit");
        let begun = begin(
            &db,
            &ceremony(600, CeremonyPurpose::SignIn, [0xb3; 32], CeremonyBinding::Browser, later + 6),
            None,
            CeremonyBounds { cleanup: 10, ..four },
        )
        .await;
        assert_eq!(begun.cleaned, 10);
        let begun = begin(
            &db,
            &ceremony(601, CeremonyPurpose::SignIn, [0xb3; 32], CeremonyBinding::Browser, later + 6),
            None,
            CeremonyBounds { cleanup: 64, ..four },
        )
        .await;
        assert_eq!(begun.cleaned, 7, "the six that were left expired, and the consumed one");
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies").await, 5);
        assert_eq!(count(&mut superuser, &exists(503)).await, 0, "a consumed ceremony is cleaned up before it expires");

        // The bound on those that have no session, at a small number: a seventh removes the oldest of
        // them, whatever its purpose, and never a session's.
        let seven = CeremonyBounds { open: 4, without_session: 6, cleanup: 0 };
        must(&mut superuser, "DELETE FROM app.ceremonies WHERE session_id IS NULL").await;
        for nth in 0..8_u32 {
            let (purpose, binding, browser) = if nth == 1 {
                (CeremonyPurpose::SetupPassword, of_token.clone(), [0xc0; 32])
            } else {
                (CeremonyPurpose::SignIn, CeremonyBinding::Browser, [0xc0 + u8::try_from(nth).expect("small"); 32])
            };
            let begun = begin(
                &db,
                &ceremony(700 + nth, purpose, browser, binding, later + 10 + u64::from(nth)),
                Some(&hash),
                seven,
            )
            .await;
            assert_eq!(begun.evicted, u64::from(nth >= 6), "the {nth}th");
        }
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies WHERE session_id IS NULL").await, 6);
        assert_eq!(
            count(&mut superuser, &exists(700)).await + count(&mut superuser, &exists(701)).await,
            0,
            "the two oldest"
        );
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies WHERE session_id IS NOT NULL").await, 3);
        // A session's ceremony evicts none of them.
        let begun = begin(
            &db,
            &ceremony(710, CeremonyPurpose::TotpReplace, [0xb1; 32], of_session.clone(), later + 20),
            None,
            seven,
        )
        .await;
        assert_eq!(begun.evicted, 0);

        // At the spec's own numbers: 4,096 without a session, of which 100 are no longer open. One
        // beginning deletes 64 of those and evicts none; the next deletes the other 36; and at 4,096 again
        // one more evicts exactly the oldest.
        must(&mut superuser, "DELETE FROM app.ceremonies").await;
        must(
            &mut superuser,
            &format!(
                "INSERT INTO app.ceremonies (id, purpose, challenge, browser_sha256, begun_at, expires_at, consumed_at)
                 SELECT substring(encode(sha256(n::text::bytea), 'hex') FOR 32)::uuid, 'sign_in', sha256(n::text::bytea),
                        sha256(('browser' || n)::bytea),
                        'epoch'::timestamptz + ({later} + n) * interval '1 millisecond',
                        'epoch'::timestamptz + ({later} + n + {LIFE}) * interval '1 millisecond',
                        CASE WHEN n <= 100 THEN 'epoch'::timestamptz + ({later} + 5000) * interval '1 millisecond' END
                 FROM generate_series(1, 4096) AS n"
            ),
        )
        .await;
        let at = later + 10_000;
        let begun =
            begin(&db, &ceremony(801, CeremonyPurpose::SignIn, [0xd1; 32], CeremonyBinding::Browser, at), None, BOUNDS)
                .await;
        assert_eq!((begun.cleaned, begun.replaced, begun.evicted), (64, 0, 0));
        let begun =
            begin(&db, &ceremony(802, CeremonyPurpose::SignIn, [0xd2; 32], CeremonyBinding::Browser, at), None, BOUNDS)
                .await;
        assert_eq!((begun.cleaned, begun.replaced, begun.evicted), (36, 0, 0));
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies").await, 3998);
        for nth in 0..98_u32 {
            let browser = sha256(&nth.to_be_bytes());
            let begun = begin(
                &db,
                &ceremony(810 + nth, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, at),
                None,
                BOUNDS,
            )
            .await;
            assert_eq!((begun.cleaned, begun.evicted), (0, 0), "the {nth}th fits");
        }
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies").await, 4096);
        let oldest = text(&mut superuser, "SELECT id::text FROM app.ceremonies ORDER BY begun_at, id LIMIT 1").await;
        let begun =
            begin(&db, &ceremony(990, CeremonyPurpose::SignIn, [0xd3; 32], CeremonyBinding::Browser, at), None, BOUNDS)
                .await;
        assert_eq!((begun.cleaned, begun.replaced, begun.evicted), (0, 0, 1));
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies").await, 4096);
        assert_eq!(
            count(&mut superuser, &format!("SELECT count(*) FROM app.ceremonies WHERE id = '{oldest}'")).await,
            0
        );

        // A beginning waits for no other request (MT-95, "Rows of one kind"). With the oldest ceremony of
        // a browser held by a finish that has not committed, a fifth beginning from that browser returns
        // at once: it skips the held row and removes the next oldest.
        must(&mut superuser, "DELETE FROM app.ceremonies").await;
        let browser = [0xe1; 32];
        for nth in 0..4_u32 {
            begin(
                &db,
                &ceremony(1000 + nth, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, at + u64::from(nth)),
                None,
                four,
            )
            .await;
        }
        let mut finishing = PlatformTx::begin(&db).await.expect("a transaction");
        let held = ceremony(1000, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, at);
        assert!(
            finishing
                .consume_ceremony(&held.id, held.purpose, &browser, &held.binding, at + 5)
                .await
                .expect("the statement")
                .is_some()
        );
        let begun = begin(
            &db,
            &ceremony(1004, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, at + 6),
            None,
            CeremonyBounds { cleanup: 64, ..four },
        )
        .await;
        assert_eq!((begun.cleaned, begun.replaced), (0, 1));
        assert_eq!(waiting_for_a_lock(&db).await, 0);
        assert_eq!(count(&mut superuser, &exists(1001)).await, 0, "the oldest that nobody held");
        finishing.commit().await.expect("a commit");
        assert_eq!(count(&mut superuser, &open("purpose = 'sign_in'")).await, 3);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn oa_7_the_counts_that_keep_an_operator_and_an_instance_from_being_locked_out() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let seed = |operator: &Id| {
            keys().seal(SealedPlace::OperatorTotpSeed, operator, [4; 24], b"12345678901234567890").expect("sealed")
        };
        let operator = |n: u32, email: &str| NewOperator {
            id: new_id(n),
            email: email.to_owned(),
            display_name: format!("Operator {n}"),
            is_super_admin: true,
            created_ms: T0,
        };

        // Five `super_admin`s: the fixtures' own with a password and a confirmed seed; one with a passkey;
        // one with a password and a seed nobody confirmed; one with a password alone; and one with a
        // passkey who is disabled. And a technician with a passkey, who is no `super_admin`.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_actor(&admin, &session).await.expect("the locks").expect("an actor");
        tx.set_password(&admin, &password_hash(), T0).await.expect("set");
        tx.set_totp(&admin, &seed(&admin), true, T0).await.expect("set");
        tx.create_operator(&operator(1, "passkey@example.test")).await.expect("created");
        tx.store_passkey(&passkey(11, &new_id(1), 0x11), 10).await.expect("stored");
        tx.create_operator(&operator(2, "unconfirmed@example.test")).await.expect("created");
        tx.set_password(&new_id(2), &password_hash(), T0).await.expect("set");
        tx.set_totp(&new_id(2), &seed(&new_id(2)), false, T0).await.expect("set");
        tx.create_operator(&operator(3, "password@example.test")).await.expect("created");
        tx.set_password(&new_id(3), &password_hash(), T0).await.expect("set");
        tx.create_operator(&operator(4, "disabled@example.test")).await.expect("created");
        tx.store_passkey(&passkey(14, &new_id(4), 0x14), 10).await.expect("stored");
        tx.commit().await.expect("a commit");
        must(&mut superuser, &format!("UPDATE app.operators SET disabled_at = now() WHERE id = '{}'", new_id(4))).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&tech(1)).await.expect("the lock").expect("an operator");
        tx.store_passkey(&passkey(15, &tech(1), 0x15), 10).await.expect("stored");
        tx.commit().await.expect("a commit");

        // The count is made under the platform's one row, which is place 1: before any operator's row.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(tx.usable_super_admins_besides(&admin).await.expect_err("no lock").kind(), ErrorKind::LockOrder);
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        assert_eq!(tx.lock_platform_state().await.expect_err("place 1 after place 2").kind(), ErrorKind::LockOrder);
        drop(tx);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_platform_state().await.expect("place 1");
        // Two are usable: the fixtures' own and the one with a passkey.
        assert_eq!(tx.usable_super_admins_besides(&admin).await.expect("the count"), 1);
        assert_eq!(tx.usable_super_admins_besides(&new_id(1)).await.expect("the count"), 1);
        assert_eq!(tx.usable_super_admins_besides(&new_id(2)).await.expect("the count"), 2);
        assert_eq!(tx.usable_super_admins_besides(&tech(1)).await.expect("the count"), 2);
        // What each has (OA-1), read under that operator's row. Ascending order of identifier, as MT-95
        // asks of two operators' rows.
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        let own = tx.sign_in_methods(&admin).await.expect("the count");
        assert_eq!((own.passkeys, own.password, own.totp, own.totp_confirmed), (0, true, true, true));
        assert!(own.usable() && own.any() && own.password_with_totp());
        for (n, usable, any) in [(1_u32, true, true), (2, false, true), (3, false, true)] {
            tx.lock_operator(&new_id(n)).await.expect("the lock").expect("an operator");
            let methods = tx.sign_in_methods(&new_id(n)).await.expect("the count");
            assert_eq!((methods.usable(), methods.any()), (usable, any), "operator {n}");
        }
        drop(tx);

        // Recovery (OA-33), in MT-95's order: the sessions, the token, then the factors. It removes every
        // factor and ends every session, and says what there was.
        make_session(&db, 20, &admin).await;
        let sessions =
            format!("SELECT count(*) FROM app.sessions WHERE operator_id = '{admin}' AND revoked_at IS NULL");
        assert_eq!(count(&mut superuser, &sessions).await, 2);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_platform_state().await.expect("place 1");
        tx.lock_actor(&admin, &session).await.expect("the locks").expect("an actor");
        assert_eq!(tx.usable_super_admins_besides(&admin).await.expect("the count"), 1, "another usable one remains");
        assert_eq!(tx.revoke_sessions(&admin, T0 + 1).await.expect("revoked"), 2);
        assert!(!tx.issue_setup_token(&setup_token(30, &admin, [0x71; 32], T0 + 1)).await.expect("issued"));
        let had = tx.remove_sign_in_methods(&admin).await.expect("removed");
        assert_eq!((had.passkeys, had.password, had.totp), (0, true, true));
        assert!(!tx.sign_in_methods(&admin).await.expect("the count").any());
        // A session's row has had its turn: ending sessions after the factors is refused.
        assert_eq!(
            tx.revoke_sessions(&new_id(1), T0 + 1).await.expect_err("out of order").kind(),
            ErrorKind::LockOrder
        );
        tx.commit().await.expect("a commit");
        assert_eq!(count(&mut superuser, &sessions).await, 0);
        for table in ["operator_passwords", "operator_totp", "operator_passkeys"] {
            let left =
                count(&mut superuser, &format!("SELECT count(*) FROM app.{table} WHERE operator_id = '{admin}'")).await;
            assert_eq!(left, 0, "{table}");
        }
        // The same for an operator with passkeys: each is removed and counted.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&new_id(1)).await.expect("the lock").expect("an operator");
        assert_eq!(tx.remove_sign_in_methods(&new_id(1)).await.expect("removed").passkeys, 1);
        assert_eq!(tx.passkeys(&new_id(1)).await.expect("the list"), Vec::new());
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_95_the_new_rows_are_locked_at_their_places_and_a_sign_in_ceremony_before_its_operator() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let (admin, session) = (id(ADMIN), id(ADMIN_SESSION));
        let other_session = make_session(&db, 800, &admin).await;
        let browser = [0xb1; 32];
        let order = |result: Result<_, crate::Error>| result.err().map(|error| error.kind());
        let of_session = session_binding(&admin, &session);
        let hash = [0x51; 32];
        let token = issue(&db, 900, &tech(1), hash, T0).await;
        let of_token = token_binding(&tech(1), &token);

        // A ceremony of a session is begun and consumed under its operator's row, and a setup's under the
        // operator's row and the token. Without them nothing is sent.
        let step_up = ceremony(1, CeremonyPurpose::StepUp, browser, of_session.clone(), T0);
        let setup = ceremony(2, CeremonyPurpose::SetupRegister, browser, of_token.clone(), T0);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert_eq!(order(tx.begin_ceremony(&step_up, BOUNDS).await.map(|_| ())), Some(ErrorKind::LockOrder));
        assert_eq!(
            order(tx.consume_ceremony(&step_up.id, step_up.purpose, &browser, &of_session, T0).await.map(|_| ())),
            Some(ErrorKind::LockOrder)
        );
        tx.lock_operator(&tech(1)).await.expect("the lock").expect("an operator");
        assert_eq!(
            order(tx.begin_ceremony(&setup, BOUNDS).await.map(|_| ())),
            Some(ErrorKind::LockOrder),
            "the token is not locked"
        );
        drop(tx);
        assert_eq!(count(&mut superuser, "SELECT count(*) FROM app.ceremonies").await, 0);
        begin(&db, &step_up, None, BOUNDS).await;
        begin(&db, &setup, Some(&hash), BOUNDS).await;

        // The one exception. A `sign_in` ceremony is consumed before any row is held, and its operator's
        // row, the passkey's and the head follow: a whole passkey sign-in, in the order it takes its locks.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        assert_eq!(tx.store_passkey(&passkey(10, &admin, 0x10), 10).await.expect("stored"), StoredPasskey::Stored);
        tx.commit().await.expect("a commit");
        let sign_in = ceremony(3, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, T0);
        begin(&db, &sign_in, None, BOUNDS).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        assert!(
            tx.consume_ceremony(&sign_in.id, sign_in.purpose, &browser, &sign_in.binding, T0 + 1)
                .await
                .expect("the statement")
                .is_some()
        );
        let record = tx.passkey_by_credential(&[0x10; 20]).await.expect("the lookup").expect("a passkey");
        assert!(!tx.lock_operator(&record.operator).await.expect("the lock").expect("an operator").disabled);
        let locked = tx.lock_passkey(&record.operator, &record.id).await.expect("the lock").expect("still theirs");
        assert_eq!(locked, record, "and unchanged");
        assert!(tx.record_passkey_use(&admin, &record.id, 0, false, T0 + 1).await.expect("recorded"));
        tx.create_session(&NewSession {
            id: new_id(20),
            operator: admin.clone(),
            token_sha256: [0x20; 32],
            created_ms: T0 + 1,
            expires_ms: T0 + 43_200_000,
            step_up_ms: Some(T0 + 1),
        })
        .await
        .expect("a session");
        tx.lock_audit_chain().await.expect("the head");
        tx.commit().await.expect("a commit");
        // Whoever holds an operator's row, or the platform's one row, never waits for a `sign_in` ceremony.
        let again = ceremony(4, CeremonyPurpose::SignIn, browser, CeremonyBinding::Browser, T0);
        begin(&db, &again, None, BOUNDS).await;
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_operator(&admin).await.expect("the lock").expect("an operator");
        assert_eq!(
            order(tx.consume_ceremony(&again.id, again.purpose, &browser, &again.binding, T0 + 1).await.map(|_| ())),
            Some(ErrorKind::LockOrder)
        );
        drop(tx);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_platform_state().await.expect("place 1");
        assert_eq!(
            order(tx.consume_ceremony(&again.id, again.purpose, &browser, &again.binding, T0 + 1).await.map(|_| ())),
            Some(ErrorKind::LockOrder)
        );
        drop(tx);

        // A change that ends the operator's other sessions after it has consumed a ceremony (OA-40) locks
        // those sessions first: a session's row is place 3 and a ceremony place 5.
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_actor(&admin, &session).await.expect("the locks").expect("an actor");
        assert!(
            tx.consume_ceremony(&step_up.id, step_up.purpose, &browser, &of_session, T0 + 1)
                .await
                .expect("the statement")
                .is_some()
        );
        assert_eq!(
            order(tx.revoke_other_sessions(&admin, &session, T0 + 1).await.map(|_| ())),
            Some(ErrorKind::LockOrder)
        );
        assert_eq!(order(tx.lock_other_sessions(&admin, &session).await.map(|_| ())), Some(ErrorKind::LockOrder));
        drop(tx);
        let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
        tx.lock_actor(&admin, &session).await.expect("the locks").expect("an actor");
        assert_eq!(tx.lock_other_sessions(&admin, &session).await.expect("the locks"), 2);
        assert!(
            tx.consume_ceremony(&step_up.id, step_up.purpose, &browser, &of_session, T0 + 1)
                .await
                .expect("the statement")
                .is_some()
        );
        assert_eq!(tx.revoke_other_sessions(&admin, &session, T0 + 1).await.expect("held already"), 2);
        assert_eq!(tx.store_passkey(&passkey(11, &admin, 0x11), 10).await.expect("stored"), StoredPasskey::Stored);
        assert!(tx.mark_step_up(&session, T0 + 1).await.expect("the session's row is held"));
        tx.lock_audit_chain().await.expect("the head");
        tx.commit().await.expect("a commit");
        let live = format!(
            "SELECT count(*) FROM app.sessions WHERE id IN ('{other_session}', '{}') AND revoked_at IS NULL",
            new_id(20)
        );
        assert_eq!(count(&mut superuser, &live).await, 0);

        // A setup: the operator's row, the token, the ceremony, the factor, and the token spent, which is
        // held already. A session's row, or another operator's, is refused after the token.
        let mut tx = holding(&db, &of_token, Some(&hash)).await;
        assert_eq!(order(tx.revoke_sessions(&tech(1), T0 + 1).await.map(|_| ())), Some(ErrorKind::LockOrder));
        assert_eq!(order(tx.lock_operator(&tech(2)).await.map(|_| ())), Some(ErrorKind::LockOrder));
        assert!(
            tx.consume_ceremony(&setup.id, setup.purpose, &browser, &of_token, T0 + 1)
                .await
                .expect("the statement")
                .is_some()
        );
        assert_eq!(tx.store_passkey(&passkey(12, &tech(1), 0x12), 10).await.expect("stored"), StoredPasskey::Stored);
        let locked = tx.lock_setup_token(&hash, &tech(1)).await.expect("held already").expect("a token");
        assert!(tx.spend_setup_token(&locked, T0 + 1).await.expect("spent"));
        tx.lock_audit_chain().await.expect("the head");
        tx.commit().await.expect("a commit");

        // A new operator and the setup token made for them (OA-20), after the actor's rows, with the new
        // identifier below the actor's and above it: the new row is its maker's, and so are its rows.
        for (n, made) in [(40_u32, id("00000000-0000-4000-8000-000000000011")), (41, new_id(41))] {
            let mut tx = PlatformTx::begin(&db).await.expect("a transaction");
            tx.lock_actor(&admin, &session).await.expect("the locks").expect("an actor");
            tx.create_operator(&NewOperator {
                id: made.clone(),
                email: format!("new{n}@example.test"),
                display_name: "A newcomer".to_owned(),
                is_super_admin: false,
                created_ms: T0,
            })
            .await
            .expect("created");
            let new = NewSetupToken { id: new_id(n), ..setup_token(n, &made, sha256(&n.to_be_bytes()), T0) };
            assert!(!tx.issue_setup_token(&new).await.expect("issued"));
            // Nothing else is taken after the address: not a token of the actor's own.
            assert_eq!(
                order(tx.issue_setup_token(&setup_token(n + 10, &admin, [0x99; 32], T0)).await.map(|_| ())),
                Some(ErrorKind::LockOrder)
            );
            tx.lock_audit_chain().await.expect("the head");
            tx.commit().await.expect("a commit");
        }
        assert_eq!(
            count(
                &mut superuser,
                "SELECT count(*) FROM app.operator_setup_tokens WHERE spent_at IS NULL AND replaced_at IS NULL"
            )
            .await,
            2
        );
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_90_the_new_tables_refuse_rows_that_break_their_rules() {
    run(async {
        let Some((database, mut superuser)) = two_tenants().await else { return };
        let db = database.connect(2).await;
        let operator = tech(1);
        let session = make_session(&db, 800, &operator).await;
        let admin_session = id(ADMIN_SESSION);
        let token = issue(&db, 900, &operator, [0x51; 32], T0).await;
        let other_token = issue(&db, 901, &tech(2), [0x52; 32], T0).await;
        db.close().await;

        // One row for a ceremony: `what` names the columns it sets beside the four every row has.
        let row = |n: u32, purpose: &str, what: &str, values: &str| {
            format!(
                "INSERT INTO app.ceremonies (id, purpose, browser_sha256, begun_at, expires_at{what})
                 VALUES ('{}', '{purpose}', decode(repeat('b1', 32), 'hex'), now(), now() + interval '10 minutes'{values})",
                new_id(n)
            )
        };
        let challenge = |n: u8| format!(", decode(repeat('{n:02x}', 32), 'hex')");
        let candidate = ", '\\x01', '\\xa5', 0, false, false, 'Key'";
        let candidate_columns = ", candidate_credential_id, candidate_public_key, candidate_sign_count, candidate_backup_eligible, candidate_backup_state, candidate_label";
        let hash = "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNo";
        let seed = ", decode(repeat('07', 60), 'hex'), 1";

        // First, a row of each shape that the constraints accept, so that a refusal below is the fault it
        // names and not a mistake in the statement.
        let good = [
            row(1, "sign_in", ", challenge", &challenge(1)),
            row(
                2,
                "step_up",
                ", challenge, session_id, operator_id",
                &format!("{}, '{session}', '{operator}'", challenge(2)),
            ),
            row(
                3,
                "setup_register",
                ", challenge, setup_token_id, operator_id",
                &format!("{}, '{token}', '{operator}'", challenge(3)),
            ),
            row(
                4,
                "passkey_confirm",
                &format!(", challenge, session_id, operator_id{candidate_columns}"),
                &format!("{}, '{session}', '{operator}'{candidate}", challenge(4)),
            ),
            row(
                5,
                "totp_replace",
                ", session_id, operator_id, pending_seed_sealed, pending_seed_key_version",
                &format!(", '{session}', '{operator}'{seed}"),
            ),
            row(
                6,
                "setup_password",
                ", setup_token_id, operator_id, pending_seed_sealed, pending_seed_key_version, pending_password_hash",
                &format!(", '{token}', '{operator}'{seed}, '{hash}'"),
            ),
        ];
        for statement in &good {
            must(&mut superuser, statement).await;
        }

        let bad: Vec<(&str, &str, String)> = vec![
            (
                "a purpose that is none of OA-11's",
                "ceremonies_purpose",
                row(10, "recovery", ", challenge, operator_id", &format!("{}, '{operator}'", challenge(10))),
            ),
            ("a sign-in with no challenge", "ceremonies_challenge", row(11, "sign_in", "", "")),
            (
                "a challenge of 31 bytes",
                "ceremonies_challenge",
                row(12, "sign_in", ", challenge", ", decode(repeat('0c', 31), 'hex')"),
            ),
            (
                "a challenge for a seed's proof",
                "ceremonies_challenge",
                row(
                    13,
                    "totp_replace",
                    ", challenge, session_id, operator_id, pending_seed_sealed, pending_seed_key_version",
                    &format!("{}, '{session}', '{operator}'{seed}", challenge(13)),
                ),
            ),
            (
                "a challenge that another ceremony has",
                "ceremonies_challenge_key",
                row(14, "sign_in", ", challenge", &challenge(1)),
            ),
            (
                "a browser hash of 31 bytes",
                "ceremonies_browser_length",
                format!(
                    "INSERT INTO app.ceremonies (id, purpose, browser_sha256, begun_at, expires_at, challenge) VALUES ('{}', 'sign_in', decode(repeat('b1', 31), 'hex'), now(), now() + interval '10 minutes'{})",
                    new_id(15),
                    challenge(15)
                ),
            ),
            (
                "a sign-in bound to an operator",
                "ceremonies_binding",
                row(16, "sign_in", ", challenge, operator_id", &format!("{}, '{operator}'", challenge(16))),
            ),
            (
                "a sign-in bound to a session",
                "ceremonies_binding",
                row(
                    17,
                    "sign_in",
                    ", challenge, session_id, operator_id",
                    &format!("{}, '{session}', '{operator}'", challenge(17)),
                ),
            ),
            (
                "a step-up with no session",
                "ceremonies_binding",
                row(18, "step_up", ", challenge, operator_id", &format!("{}, '{operator}'", challenge(18))),
            ),
            (
                "a step-up with no operator",
                "ceremonies_binding",
                row(19, "step_up", ", challenge, session_id", &format!("{}, '{session}'", challenge(19))),
            ),
            (
                "a step-up bound to a setup token",
                "ceremonies_binding",
                row(
                    20,
                    "step_up",
                    ", challenge, session_id, operator_id, setup_token_id",
                    &format!("{}, '{session}', '{operator}', '{token}'", challenge(20)),
                ),
            ),
            (
                "a setup with no token",
                "ceremonies_binding",
                row(21, "setup_register", ", challenge, operator_id", &format!("{}, '{operator}'", challenge(21))),
            ),
            (
                "a setup bound to a session",
                "ceremonies_binding",
                row(
                    22,
                    "setup_register",
                    ", challenge, session_id, operator_id",
                    &format!("{}, '{session}', '{operator}'", challenge(22)),
                ),
            ),
            (
                "another operator's session",
                "ceremonies_session_fkey",
                row(
                    23,
                    "step_up",
                    ", challenge, session_id, operator_id",
                    &format!("{}, '{admin_session}', '{operator}'", challenge(23)),
                ),
            ),
            (
                "another operator's setup token",
                "ceremonies_setup_token_fkey",
                row(
                    24,
                    "setup_register",
                    ", challenge, setup_token_id, operator_id",
                    &format!("{}, '{other_token}', '{operator}'", challenge(24)),
                ),
            ),
            (
                "an expiry that is not after the beginning",
                "ceremonies_expiry_after_beginning",
                format!(
                    "INSERT INTO app.ceremonies (id, purpose, browser_sha256, begun_at, expires_at, challenge) VALUES ('{}', 'sign_in', decode(repeat('b1', 32), 'hex'), now(), now(){})",
                    new_id(25),
                    challenge(25)
                ),
            ),
            (
                "a candidate for a step-up",
                "ceremonies_candidate",
                row(
                    26,
                    "step_up",
                    &format!(", challenge, session_id, operator_id{candidate_columns}"),
                    &format!("{}, '{session}', '{operator}'{candidate}", challenge(26)),
                ),
            ),
            (
                "a confirmation with no candidate",
                "ceremonies_candidate",
                row(
                    27,
                    "passkey_confirm",
                    ", challenge, session_id, operator_id",
                    &format!("{}, '{session}', '{operator}'", challenge(27)),
                ),
            ),
            (
                "half a candidate",
                "ceremonies_candidate",
                row(
                    28,
                    "passkey_confirm",
                    ", challenge, session_id, operator_id, candidate_credential_id, candidate_public_key",
                    &format!("{}, '{session}', '{operator}', '\\x01', '\\xa5'", challenge(28)),
                ),
            ),
            (
                "a candidate backed up and not eligible",
                "ceremonies_candidate_form",
                row(
                    29,
                    "passkey_confirm",
                    &format!(", challenge, session_id, operator_id{candidate_columns}"),
                    &format!("{}, '{session}', '{operator}', '\\x01', '\\xa5', 0, false, true, 'Key'", challenge(29)),
                ),
            ),
            (
                "a candidate with a label of 65 bytes",
                "ceremonies_candidate_form",
                row(
                    30,
                    "passkey_confirm",
                    &format!(", challenge, session_id, operator_id{candidate_columns}"),
                    &format!(
                        "{}, '{session}', '{operator}', '\\x01', '\\xa5', 0, false, false, repeat('a', 65)",
                        challenge(30)
                    ),
                ),
            ),
            (
                "a candidate with a counter of 2^32",
                "ceremonies_candidate_form",
                row(
                    31,
                    "passkey_confirm",
                    &format!(", challenge, session_id, operator_id{candidate_columns}"),
                    &format!(
                        "{}, '{session}', '{operator}', '\\x01', '\\xa5', 4294967296, false, false, 'Key'",
                        challenge(31)
                    ),
                ),
            ),
            (
                "a seed's proof with no seed",
                "ceremonies_pending",
                row(32, "totp_replace", ", session_id, operator_id", &format!(", '{session}', '{operator}'")),
            ),
            (
                "a seed with no key version",
                "ceremonies_pending",
                row(
                    33,
                    "totp_replace",
                    ", session_id, operator_id, pending_seed_sealed",
                    &format!(", '{session}', '{operator}', decode(repeat('07', 60), 'hex')"),
                ),
            ),
            (
                "a password's hash for a seed's replacement",
                "ceremonies_pending",
                row(
                    34,
                    "totp_replace",
                    ", session_id, operator_id, pending_seed_sealed, pending_seed_key_version, pending_password_hash",
                    &format!(", '{session}', '{operator}'{seed}, '{hash}'"),
                ),
            ),
            (
                "a setup password with no hash",
                "ceremonies_pending",
                row(
                    35,
                    "setup_password",
                    ", setup_token_id, operator_id, pending_seed_sealed, pending_seed_key_version",
                    &format!(", '{token}', '{operator}'{seed}"),
                ),
            ),
            (
                "a seed for a sign-in",
                "ceremonies_pending",
                row(
                    36,
                    "sign_in",
                    ", challenge, pending_seed_sealed, pending_seed_key_version",
                    &format!("{}{seed}", challenge(36)),
                ),
            ),
            (
                "a pending password in the clear",
                "ceremonies_pending_form",
                row(
                    37,
                    "setup_password",
                    ", setup_token_id, operator_id, pending_seed_sealed, pending_seed_key_version, pending_password_hash",
                    &format!(", '{token}', '{operator}'{seed}, 'correct horse battery staple, in the clear'"),
                ),
            ),
            (
                "a pending seed too short to be sealed",
                "ceremonies_pending_form",
                row(
                    38,
                    "totp_replace",
                    ", session_id, operator_id, pending_seed_sealed, pending_seed_key_version",
                    &format!(", '{session}', '{operator}', decode(repeat('07', 20), 'hex'), 1"),
                ),
            ),
            (
                "a token's hash of 31 bytes",
                "operator_setup_tokens_token_length",
                format!(
                    "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at) VALUES ('{}', '{ADMIN}', decode(repeat('ab', 31), 'hex'), now(), now() + interval '1 hour')",
                    new_id(40)
                ),
            ),
            (
                "a token in the clear, 43 characters",
                "operator_setup_tokens_token_length",
                format!(
                    "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at) VALUES ('{}', '{ADMIN}', 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ'::bytea, now(), now() + interval '1 hour')",
                    new_id(41)
                ),
            ),
            (
                "a token that expires as it is issued",
                "operator_setup_tokens_expiry_after_issue",
                format!(
                    "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at) VALUES ('{}', '{ADMIN}', decode(repeat('ab', 32), 'hex'), now(), now())",
                    new_id(42)
                ),
            ),
            (
                "a token both spent and replaced",
                "operator_setup_tokens_one_end",
                format!(
                    "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at, spent_at, replaced_at) VALUES ('{}', '{ADMIN}', decode(repeat('ab', 32), 'hex'), now(), now() + interval '1 hour', now(), now())",
                    new_id(43)
                ),
            ),
            (
                "a second live token for one operator",
                "operator_setup_tokens_one_live",
                format!(
                    "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at) VALUES ('{}', '{operator}', decode(repeat('ab', 32), 'hex'), now(), now() + interval '1 hour')",
                    new_id(44)
                ),
            ),
            (
                "a token issued by nobody who exists",
                "operator_setup_tokens_issued_by_fkey",
                format!(
                    "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_by, issued_at, expires_at) VALUES ('{}', '{ADMIN}', decode(repeat('ab', 32), 'hex'), '{}', now(), now() + interval '1 hour')",
                    new_id(45),
                    new_id(4444)
                ),
            ),
            (
                "a passkey backed up and not eligible",
                "operator_passkeys_backup_flags",
                format!(
                    "INSERT INTO app.operator_passkeys (id, operator_id, credential_id, public_key, label, created_at, backup_eligible, backup_state) VALUES ('{}', '{ADMIN}', '\\x01', '\\xa5', 'Key', now(), false, true)",
                    new_id(50)
                ),
            ),
            (
                "a passkey with a label of 65 bytes",
                "operator_passkeys_label_length",
                format!(
                    "INSERT INTO app.operator_passkeys (id, operator_id, credential_id, public_key, label, created_at, backup_eligible, backup_state) VALUES ('{}', '{ADMIN}', '\\x01', '\\xa5', repeat('a', 65), now(), false, false)",
                    new_id(51)
                ),
            ),
            (
                "a passkey with a counter of 2^32",
                "operator_passkeys_sign_count_range",
                format!(
                    "INSERT INTO app.operator_passkeys (id, operator_id, credential_id, public_key, sign_count, label, created_at, backup_eligible, backup_state) VALUES ('{}', '{ADMIN}', '\\x01', '\\xa5', 4294967296, 'Key', now(), false, false)",
                    new_id(52)
                ),
            ),
            (
                "a passkey with no backup flags",
                "",
                format!(
                    "INSERT INTO app.operator_passkeys (id, operator_id, credential_id, public_key, label, created_at) VALUES ('{}', '{ADMIN}', '\\x01', '\\xa5', 'Key', now())",
                    new_id(53)
                ),
            ),
        ];
        let before = count(&mut superuser, "SELECT (SELECT count(*) FROM app.ceremonies) + (SELECT count(*) FROM app.operator_setup_tokens) + (SELECT count(*) FROM app.operator_passkeys)").await;
        for (what, constraint, statement) in &bad {
            let error = match exec(&mut superuser, statement).await {
                Err(error) => error,
                Ok(rows) => panic!("{what}: accepted, {rows} rows"),
            };
            let sqlx::Error::Database(refusal) = &error else { panic!("{what}: {error}") };
            let class = refusal.code().map(|code| code.into_owned()).unwrap_or_default();
            assert!(["23502", "23503", "23505", "23514"].contains(&class.as_str()), "{what}: SQLSTATE {class}");
            if !constraint.is_empty() {
                assert_eq!(refusal.constraint(), Some(*constraint), "{what}");
            }
        }
        let after = count(&mut superuser, "SELECT (SELECT count(*) FROM app.ceremonies) + (SELECT count(*) FROM app.operator_setup_tokens) + (SELECT count(*) FROM app.operator_passkeys)").await;
        assert_eq!(after, before, "nothing that was refused was kept");
        database.destroy().await;
    });
}

/// A database with no fixture row is enough for this one: the migration alone decides it.
#[test]
fn tm_22_a_fresh_database_holds_no_setup_token_and_no_ceremony() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut superuser = database.connect_as_superuser(true).await;
        for table in ["operator_setup_tokens", "ceremonies"] {
            assert_eq!(count(&mut superuser, &format!("SELECT count(*) FROM app.{table}")).await, 0, "{table}");
        }
        database.destroy().await;
    });
}
