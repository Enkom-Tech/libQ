#![no_main]

use lib_q_zkp::membership::verify_membership_envelope;
use lib_q_zkp::stark_baby_bear::verify_membership_envelope_bb;

// Both byte-only membership verifiers take untrusted bytes and must never panic. The first
// byte of the input splits the rest into (statement, envelope).
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((&split, rest)) = data.split_first() else {
        return;
    };
    let (statement, envelope) = rest.split_at(usize::from(split).min(rest.len()));
    let _ = verify_membership_envelope(statement, envelope);
    let _ = verify_membership_envelope_bb(statement, envelope);
});
