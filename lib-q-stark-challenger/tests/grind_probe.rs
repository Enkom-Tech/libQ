//! The prefix-state grind fast path must return the same witness as the generic path, for short
//! and long transcripts, because the witness is absorbed into the Fiat-Shamir transcript.

use lib_q_stark_challenger::{
    CanObserve, CanSampleBits, GrindingChallenger, HashChallenger, SerializingChallenger32,
};
use lib_q_stark_mersenne31::Mersenne31;
use lib_q_stark_shake256::Shake256Hash;
use lib_q_stark_symmetric::CryptographicHasher;

/// Same digest as `Shake256Hash` but without the prefix-state fast path.
#[derive(Clone)]
struct NoProbe;

impl CryptographicHasher<u8, [u8; 32]> for NoProbe {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
        Shake256Hash.hash_iter(input)
    }
}

fn observed<H: CryptographicHasher<u8, [u8; 32]>>(
    h: H,
    n: u32,
) -> SerializingChallenger32<Mersenne31, HashChallenger<u8, H, 32>> {
    let mut c = SerializingChallenger32::from_hasher(Vec::new(), h);
    for i in 0..n {
        c.observe(Mersenne31::new(i.wrapping_mul(2_654_435) % 0x7FFF_FFF0));
    }
    c
}

#[test]
fn fast_grind_matches_generic_grind() {
    for (n, bits) in [(0u32, 8usize), (1, 9), (40, 10), (1500, 9)] {
        let mut fast = observed(Shake256Hash, n);
        let mut slow = observed(NoProbe, n);
        let wf = fast.grind(bits);
        let ws = slow.grind(bits);
        assert_eq!(wf, ws, "witness differs for n={n}");
        // Both challengers end in the same state: the next sample agrees.
        assert_eq!(
            CanSampleBits::<usize>::sample_bits(&mut fast, 20),
            CanSampleBits::<usize>::sample_bits(&mut slow, 20)
        );
        let mut verifier = observed(NoProbe, n);
        assert!(verifier.check_witness(bits, wf));
    }
}
