//! The check every public prover must pass: its proof verifies for the public inputs it was made
//! for, and for no change to them.
//!
//! `scripts/ci-guard-prover-tamper-tests.sh` requires every public `prove*` function to be called by
//! a test that also calls [`assert_rejects_changed_public_inputs`].

use alloc::vec::Vec;
use core::fmt::Debug;

use lib_q_stark_field::PrimeCharacteristicRing;

/// Assert that `verifies` accepts `honest` and rejects every entry of `changed`, each of which is a
/// copy of `honest` with one public input changed. The label of an accepted entry is reported.
///
/// # Panics
///
/// If `honest` is rejected, if a changed input is accepted, or if `changed` is empty.
pub fn assert_rejects_changed_public_inputs<I, L: Debug>(
    honest: &I,
    changed: impl IntoIterator<Item = (L, I)>,
    mut verifies: impl FnMut(&I) -> bool,
) {
    assert!(verifies(honest), "the honest public inputs must verify");
    let mut tried = 0usize;
    for (label, inputs) in changed {
        assert!(
            !verifies(&inputs),
            "accepted with a changed public input: {label:?}"
        );
        tried += 1;
    }
    assert!(tried > 0, "no changed public input was tried");
}

/// `values` with one element at a time increased by one, labelled with the element's index.
pub fn each_incremented<F: PrimeCharacteristicRing>(
    values: &[F],
) -> impl Iterator<Item = (usize, Vec<F>)> + '_ {
    (0..values.len()).map(move |i| {
        let mut changed = values.to_vec();
        changed[i] += F::ONE;
        (i, changed)
    })
}
