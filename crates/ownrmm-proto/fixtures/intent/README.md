# Vectors for signed intent

`vectors.json` holds 293 signed statements, key lists, withdrawals, trust changes and protection exceptions, and what a PC has to answer to each ([signed-intent.md](../../../../docs/spec/signed-intent.md), `SI-n`; [protection-floor.md](../../../../docs/spec/protection-floor.md), `PF-n`). `make.mjs` writes it with Node alone and shares no code with the crate. `tests/intent.rs` asks the Rust code for every answer, and compares the bytes and signatures of what both can write. `slots` holds the times of schedules in seven time zones over 400 days, and over the day that Samoa skipped, worked out from Node's own list of zones (`SI-78`).

```sh
node crates/ownrmm-proto/fixtures/intent/make.mjs            # writes vectors.json
node crates/ownrmm-proto/fixtures/intent/make.mjs --check    # fails if vectors.json is not what it would write
```

The keys come from public words in `make.mjs`. They are for tests and protect nothing.
