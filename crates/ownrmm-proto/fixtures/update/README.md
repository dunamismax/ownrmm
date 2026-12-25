# Fixtures for the agent's own update

For [self-update.md](../../../../docs/spec/self-update.md) (`UP-n`).

- `manifests.json` holds signed release manifests and what an agent has to answer to each. `make.mjs` writes it with Node alone and shares no code with the crate. `by_itself` is the answer to the manifest alone, which `tests/update.rs` asks for today. `answer` also counts what the PC remembers (`UP-3`): the check of `P4.5b` has to give it.
- `recovery.json` is the table of `UP-25`, written by hand: what the recovery service does with an update that it finds. `tests/update.rs` checks that it has an answer for every case and that no answer breaks a rule. The function of `P4.5b` has to give the same answers.

```sh
node crates/ownrmm-proto/fixtures/update/make.mjs            # writes manifests.json
node crates/ownrmm-proto/fixtures/update/make.mjs --check    # fails if it is not what it would write
```

The keys come from public words in `make.mjs`. They are for tests and protect nothing.
