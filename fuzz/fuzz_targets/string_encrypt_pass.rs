#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    obf_passes::fuzzing::fuzz_string_encrypt_pass(data);
});
