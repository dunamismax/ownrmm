# WebAuthn fixtures

`cases.json` holds 207 synthetic WebAuthn ceremonies: 34 that a server following [docs/spec/operator-accounts.md](../../../../docs/spec/operator-accounts.md) accepts, and 173 that it refuses, each for one named reason. They are the fixtures of that document's section 9 (OA-80 to OA-83). The verifier of operators' passkeys is tested against every one of them.

| File | What it is |
| --- | --- |
| `cases.json` | The fixtures. Written by `make.mjs`: change the script, never this file |
| `make.mjs` | Writes `cases.json`. `--check` fails when the file is not what the script writes |
| `check.mjs` | Decides every case again from its inputs and fails on a disagreement. `--self-test` proves that it can fail |

```sh
node crates/ownrmm-proto/fixtures/webauthn/make.mjs --check
node crates/ownrmm-proto/fixtures/webauthn/check.mjs
node crates/ownrmm-proto/fixtures/webauthn/check.mjs --self-test
cargo test -p ownrmm-proto --locked --test webauthn_fixtures
```

Both scripts need Node (the version in `web/.node-version`) and no package.

## The keys are test material

Nothing here is a real credential, hostname or identity. The relying party is `console.ownrmm.test`, the operators are `ada` and `grace`, and every identifier and challenge is the SHA-256 of a label.

**Every private key is derived from a label that is printed in `make.mjs`,** so anyone can recompute it. No private key is stored in this repository, in this directory or anywhere else: the script derives each one again when it runs. No build of OwnRMM trusts any of these keys, and none may ever be registered with a real instance.

| Key | How it is made |
| --- | --- |
| `es256_a`, `es256_b` | A P-256 private scalar taken from the SHA-256 of a label |
| `rs256_a` | 2,048 bits. Each prime is the first probable prime at or after a 1,024-bit number taken from the SHA-256 of a label |
| `rs256_3482`, `rs256_1128`, `rs256_4484` | The product of two Mersenne primes (exponents 1279 and 2203; 521 and 607; 2203 and 2281): sizes that are not powers of two, with factors anyone can name |

ECDSA signatures use the deterministic nonce of RFC 6979 and RSA signatures are RSASSA-PKCS1-v1_5, so `make.mjs` writes the same bytes every time.

## A case

```text
name, ceremony      "assertion" or "registration"
expect              "accept", or the one reason of OA-44 the server gives
rules, why          the rules the case proves, and one sentence
now_ms              the server's clock when the response arrives
presented           the route's purpose, and the browser, session and setup token the request carries
ceremony_record     what the server holds for the ceremony the request names, or null
sessions            which operator each session belongs to
operators           each operator's user handle, whether disabled, and their passkeys as stored
setup_tokens        each setup token's operator, issue time, expiry and state (setup cases only)
response            the JSON that PublicKeyCredential.toJSON() writes
accepted            what the server records (accepted cases only)
```

Browsers, sessions and setup tokens are named (`b1`, `s1`, `t1`), not shown: a test maps each name to a real cookie, session or token of its own. A sign-in presents no session: its routes read none (OA-41). Every refused case has exactly one fault, with three exceptions that have two and prove the order of the checks: `assert_expired_and_badly_signed`, and `register_five_levels_of_cbor` and `register_extension_with_eight_byte_integer`, whose CBOR could not be valid in any other way. The file is JSON under the rules of `docs/spec/protocol.md`, section 3, so `ownrmm_proto::json` reads it.

## How they were checked

1. **Two implementations.** `make.mjs` writes CBOR, DER and signatures with its own arithmetic. `check.mjs` reads them with its own readers, verifies every signature with Node's `crypto` (OpenSSL), and shares no code with `make.mjs`. It agrees with all 207 cases.
2. **The check can fail.** `check.mjs --self-test` damages each accepted case in up to eight places (the challenge, the client data, the RP ID, the origin, the clock, the signature, the signed data, the attested key). All 224 damaged copies are refused, or are accepted with a different result where nothing signs the damaged part.
3. **WebAuthn's own vectors.** On 2026-12-13 `check.mjs`'s readers and rules were run over the test vectors of WebAuthn Level 3 (W3C Recommendation, 25 August 2026), sections 16.2 to 16.7 and 16.10: ES256 with no attestation, with self attestation, with `crossOrigin`, with `topOrigin` and with a 1,023-byte credential id; packed attestation with ES256; and RS256. Every signature verified, and every vector was judged as its own flags and client data call for (22 results). The independent reading ran them again the same day, after it changed `check.mjs`, with the same results. Those vectors are W3C's and are not copied here.
4. **The candidate verifiers.** On the same day the 40 signatures of the fixtures (20 valid, 20 not) were run, in a scratch build outside this repository, through `p256` 0.14.0 with `rsa` 0.10.0 and through `ring` 0.17.14. Both agreed with every one.

5. **A second reader.** On the same day a reader who did not write the rules or these files read `check.mjs` beside sections 6 and 7 of the spec, rule by rule, corrected it where it differed from a rule, and added eighteen cases for what the reading found. The spec's last section lists them.

6. **The server's own readers and verifier.** On the same day `P1.2x` built both, and each gives every one of the 207 cases its `expect`: the readers in `crates/ownrmm-proto/tests/webauthn_readers.rs`, the verifier in `crates/ownrmm-db/src/credentials/passkey/tests.rs`. A reader of that code found `check.mjs` laxer than the rules in two places that no case shows: it took `credProps` as an array, and it stripped a byte order mark from CBOR text. Both are corrected, and it agrees with all 207 cases as before.

`check.mjs` is a check of the fixtures. It is not the server's verifier and nothing ships with it.
