//! Hands the fuzzer's bytes to every decoder in `ownrmm-proto`. A decoder may refuse anything; it may not
//! panic, and whatever it accepts must survive its own encoder.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ownrmm_proto::fuzz::decode_everything(data);
});
