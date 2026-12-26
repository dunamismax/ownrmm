//! Hands the fuzzer's bytes to the reader of Duplicati's databases as a file, and as a file with its write-ahead log.
//! It may refuse anything. It may not panic, go on for ever, or make a report that is not valid.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    ownrmm_agent_core::backup::fuzz::read_everything(data);
});
