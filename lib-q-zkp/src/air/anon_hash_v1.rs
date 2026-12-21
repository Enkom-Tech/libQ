//! Injective fixed-length Poseidon2-BabyBear hash of the `libq.anon.v1` statements.
//!
//! Sponge geometry as `wide_sponge_baby_bear` (width 16, rate 7, capacity 9, 9-cell digest) with
//! one change: there is no `10*1` padding. Instead the capacity is initialised to
//! `lane 7 = role`, `lane 8 = input length`, and the input is zero-extended to a multiple of
//! the rate. For a fixed `(role, length)` the map is a permutation-chain over distinct blocks, so
//! inputs of different length or role never share a first-permutation state, and two different
//! inputs of one `(role, length)` collide only through a Poseidon2 collision. (The v0 padding
//! maps `m` and `m ‖ 1` to the same block when `|m| ≡ 5 (mod 7)`.)
//!
//! Every hash of the v1 AIRs is a 3-permutation hash (inputs of 15..=21 cells).
#![cfg_attr(not(feature = "anon"), allow(dead_code))]

extern crate alloc;

use alloc::vec::Vec;

use lib_q_poseidon::poseidon2_baby_bear::WIDTH;
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::PrimeCharacteristicRing;

use crate::air::narrow_credential_baby_bear::domain_of;
use crate::air::poseidon2_rows_baby_bear::perm_output;
use crate::air::wide_merkle_path_baby_bear::WideDigestBb;
use crate::air::wide_sponge_baby_bear::{RATE, WIDE_DIGEST_ELEMS};

/// Cells of the holder secret `t` (9 cells ≈ 278 bits; 139-bit Grover bound).
pub const T_CELLS_V1: usize = 9;
/// Cells of the issuer identity (6 cells = 185.4 bits: about `2^185` classical and about `2^92.7`
/// Grover work to find a second issuer id with equal cells; no post-quantum level above that is
/// claimed for issuer-id collisions).
pub const ISSUER_CELLS_V1: usize = 6;
/// Cells of a context / scope.
pub const CTX_CELLS_V1: usize = 4;
/// Credential attribute cells.
pub const ATTR_CELLS_V1: usize = 4;
/// Domain cells of the credential leaf (the other hashes use only the first: the role number in
/// the capacity separates roles as well, and one cell keeps the 21-cell token nullifier at 3
/// permutations; the 2-cell leaf prefix keeps its 15-cell input at 3 permutations).
pub const DOM_CELLS_V1: usize = 2;
/// Permutations per v1 hash.
pub const PERMS_PER_HASH: usize = 3;

/// Hash roles (capacity lane 7).
pub const ROLE_COMMIT: u32 = 1;
/// `L = H(dom_leaf ‖ C ‖ attrs)`.
pub const ROLE_LEAF: u32 = 2;
/// Credential nullifier.
pub const ROLE_CRED_NULL: u32 = 3;
/// Membership / registry nullifier.
pub const ROLE_MEMBER_NULL: u32 = 4;
/// Token nullifier.
pub const ROLE_TOKEN_NULL: u32 = 5;
/// Merkle node.
pub const ROLE_NODE: u32 = 6;

/// Domain string of the holder commitment.
pub const DOM_COMMIT_STR: &str = "libq.anon.v1.commit";
/// Domain string of the credential leaf.
pub const DOM_LEAF_STR: &str = "libq.anon.v1.leaf";
/// Domain string of the credential nullifier.
pub const DOM_NULL_STR: &str = "libq.anon.v1.nullifier";
/// Domain string of the membership nullifier.
pub const DOM_MEMBER_STR: &str = "libq.anon.v1.membership";
/// Domain string of the token nullifier.
pub const DOM_TOKEN_STR: &str = "libq.anon.v1.token";

/// Domain cells of `s`.
pub fn dom_v1(s: &str) -> [BabyBear; DOM_CELLS_V1] {
    let d = domain_of(s);
    core::array::from_fn(|i| d[i])
}

/// Permutation inputs and digest of `H_role(input)`: the state fed to each permutation (blocks
/// already added) and the 9-cell digest. `input` must be non-empty.
pub fn hash_v1_perms(role: u32, input: &[BabyBear]) -> (Vec<[BabyBear; WIDTH]>, WideDigestBb) {
    assert!(!input.is_empty(), "v1 hash input must be non-empty");
    let mut state = [BabyBear::ZERO; WIDTH];
    state[RATE] = BabyBear::new(role);
    state[RATE + 1] = BabyBear::new(input.len() as u32);
    let mut perms = Vec::with_capacity(input.len().div_ceil(RATE));
    for chunk in input.chunks(RATE) {
        for (lane, v) in chunk.iter().enumerate() {
            state[lane] += *v;
        }
        perms.push(state);
        state = perm_output(state);
    }
    (perms, core::array::from_fn(|i| state[i]))
}

/// `H_role(input)`.
pub fn hash_v1(role: u32, input: &[BabyBear]) -> WideDigestBb {
    hash_v1_perms(role, input).1
}

/// Holder commitment `C = H_1(dom_commit ‖ issuer ‖ t)`.
pub fn commitment_v1(
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    t: &[BabyBear; T_CELLS_V1],
) -> WideDigestBb {
    let mut v = Vec::with_capacity(1 + ISSUER_CELLS_V1 + T_CELLS_V1);
    v.push(dom_v1(DOM_COMMIT_STR)[0]);
    v.extend_from_slice(issuer);
    v.extend_from_slice(t);
    hash_v1(ROLE_COMMIT, &v)
}

/// Credential leaf `L = H_2(dom_leaf ‖ C ‖ attrs)`.
pub fn leaf_v1(c: &WideDigestBb, attrs: &[BabyBear; ATTR_CELLS_V1]) -> WideDigestBb {
    let mut v = Vec::with_capacity(DOM_CELLS_V1 + WIDE_DIGEST_ELEMS + ATTR_CELLS_V1);
    v.extend_from_slice(&dom_v1(DOM_LEAF_STR));
    v.extend_from_slice(c);
    v.extend_from_slice(attrs);
    hash_v1(ROLE_LEAF, &v)
}

#[cfg(test)]
fn null_input(
    dom: &str,
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    t: &[BabyBear; T_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
) -> Vec<BabyBear> {
    let mut v = Vec::with_capacity(1 + ISSUER_CELLS_V1 + T_CELLS_V1 + CTX_CELLS_V1 + 1);
    v.push(dom_v1(dom)[0]);
    v.extend_from_slice(issuer);
    v.extend_from_slice(t);
    v.extend_from_slice(ctx);
    v
}

/// Credential nullifier `N = H_3(dom_null ‖ issuer ‖ t ‖ ctx)`.
#[cfg(test)]
pub fn nullifier_v1(
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    t: &[BabyBear; T_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
) -> WideDigestBb {
    hash_v1(ROLE_CRED_NULL, &null_input(DOM_NULL_STR, issuer, t, ctx))
}

/// Membership / registry nullifier `H_4(dom_member ‖ issuer ‖ t ‖ ctx)`.
#[cfg(test)]
pub fn membership_null_v1(
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    t: &[BabyBear; T_CELLS_V1],
    ctx: &[BabyBear; CTX_CELLS_V1],
) -> WideDigestBb {
    hash_v1(
        ROLE_MEMBER_NULL,
        &null_input(DOM_MEMBER_STR, issuer, t, ctx),
    )
}

/// Token nullifier `N = H_5(dom_token ‖ issuer ‖ t ‖ scope ‖ j)`.
#[cfg(test)]
pub fn token_null_v1(
    issuer: &[BabyBear; ISSUER_CELLS_V1],
    t: &[BabyBear; T_CELLS_V1],
    scope: &[BabyBear; CTX_CELLS_V1],
    j: u32,
) -> WideDigestBb {
    let mut v = null_input(DOM_TOKEN_STR, issuer, t, scope);
    v.push(BabyBear::new(j));
    hash_v1(ROLE_TOKEN_NULL, &v)
}

/// Merkle node `H_6(left ‖ right)`.
pub fn node_hash_v1(left: &WideDigestBb, right: &WideDigestBb) -> WideDigestBb {
    let mut v = Vec::with_capacity(2 * WIDE_DIGEST_ELEMS);
    v.extend_from_slice(left);
    v.extend_from_slice(right);
    hash_v1(ROLE_NODE, &v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::air::wide_sponge_baby_bear::poseidon2_wide_hash_bb;

    fn cells(seed: u32, n: usize) -> Vec<BabyBear> {
        (0..n as u32)
            .map(|i| BabyBear::new(seed * 977 + i * 31 + 5))
            .collect()
    }

    /// The v0 padding collision (`|m| ≡ 5 mod 7`, `H(m) = H(m ‖ 1)`) does not exist in v1.
    #[test]
    fn v0_padding_collision_does_not_carry_over() {
        let m = cells(1, 5);
        let mut m1 = m.clone();
        m1.push(BabyBear::ONE);
        assert_eq!(
            poseidon2_wide_hash_bb(&m),
            poseidon2_wide_hash_bb(&m1),
            "v0 collides"
        );
        assert_ne!(hash_v1(ROLE_COMMIT, &m), hash_v1(ROLE_COMMIT, &m1));
    }

    #[test]
    fn role_and_length_are_bound() {
        let m = cells(2, 15);
        assert_ne!(hash_v1(ROLE_COMMIT, &m), hash_v1(ROLE_LEAF, &m));
        assert_ne!(hash_v1(ROLE_COMMIT, &m), hash_v1(ROLE_COMMIT, &m[..14]));
        let mut z = m.clone();
        z.push(BabyBear::ZERO);
        assert_ne!(
            hash_v1(ROLE_COMMIT, &m),
            hash_v1(ROLE_COMMIT, &z),
            "zero extension"
        );
        assert_eq!(hash_v1_perms(ROLE_COMMIT, &m).0.len(), PERMS_PER_HASH);
    }

    #[test]
    fn statement_hashes_are_distinct_and_deterministic() {
        let iss: [BabyBear; 6] = cells(3, 6).try_into().unwrap();
        let t: [BabyBear; 9] = cells(4, 9).try_into().unwrap();
        let ctx: [BabyBear; 4] = cells(5, 4).try_into().unwrap();
        let c = commitment_v1(&iss, &t);
        assert_eq!(c, commitment_v1(&iss, &t));
        let mut iss2 = iss;
        iss2[0] += BabyBear::ONE;
        assert_ne!(c, commitment_v1(&iss2, &t), "issuer bound");
        let n = nullifier_v1(&iss, &t, &ctx);
        assert_ne!(n, membership_null_v1(&iss, &t, &ctx));
        assert_ne!(n, token_null_v1(&iss, &t, &ctx, 0));
        assert_ne!(
            token_null_v1(&iss, &t, &ctx, 0),
            token_null_v1(&iss, &t, &ctx, 1)
        );
        assert_ne!(node_hash_v1(&c, &n), node_hash_v1(&n, &c));
        let attrs: [BabyBear; 4] = cells(6, 4).try_into().unwrap();
        assert_ne!(leaf_v1(&c, &attrs), c);
        let doms = [
            DOM_COMMIT_STR,
            DOM_LEAF_STR,
            DOM_NULL_STR,
            DOM_MEMBER_STR,
            DOM_TOKEN_STR,
        ];
        for (i, a) in doms.iter().enumerate() {
            for b in &doms[i + 1..] {
                assert_ne!(dom_v1(a), dom_v1(b));
            }
        }
    }
}
