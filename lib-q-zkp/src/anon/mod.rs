//! Post-quantum anonymous credentials, proof of personhood and rate-limited tokens
//! (`libq.anon.v1`), hash-only: Poseidon2-BabyBear Merkle trees, SHAKE256-committed hiding FRI.
//!
//! RED until independently reviewed. See `lib-q-zkp/docs/anon-cred-v1.md` for the statements,
//! the issuance model, the privacy properties and their preconditions, the computed security
//! level and the limitations.
//!
//! # Roles
//!
//! * [`Issuer`] keeps a tree of credential leaves `L = H(dom_leaf ‖ C ‖ attrs)` and publishes its
//!   [`PublicRoot`]. Revocation is publishing a new root ([`Issuer::revoke`]).
//! * [`Holder`] owns the secret `t` and its commitment `C = H(t)`; it proves possession with
//!   [`present`] and the verifier checks with [`verify_presentation`].
//! * [`PersonRegistry`] is a tree of bare commitments `C`; [`prove_unique`] gives a per-context
//!   nullifier and [`NullifierStore`] rejects its reuse.
//! * [`issuance`] / [`tokens`] add hidden-attribute issuance and rate-limited anonymous tokens.
//!
//! Every proof is produced with the hiding (zero-knowledge) PCS and fresh OS entropy
//! ([`params::prover_config`]); the transparent prover of the AIR modules is never used here.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use digest::{ExtendableOutput, Update, XofReader};
use lib_q_sha3::CShake256;
use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::PrimeField32;

use crate::air::wide_sponge_baby_bear::WIDE_DIGEST_ELEMS;

pub mod credential;
pub mod issuance;
pub mod params;
pub mod personhood;
pub mod quota;
pub mod signed_root;
pub mod tokens;
pub mod tree;
pub mod wire;

pub use credential::{
    Credential, Holder, Issuer, Predicate, Predicates, Presentation, present, verify_presentation,
    verify_presentation_at_root,
};
pub use issuance::{IssuanceRequest, issue_blind, request_issuance, verify_issuance_request};
pub use personhood::{
    InMemoryNullifierStore, NullifierStore, PersonRegistry, UniquenessProof, accept_unique,
    prove_unique, verify_unique, verify_unique_at_root,
};
pub use quota::{
    MAX_QUOTA_LIMIT, QUOTA_TOKEN_BYTES, QUOTA_WIRE_TAG, QuotaToken, QuotaVerifier,
    accept_spend_for_quota,
};
pub use signed_root::{Freshness, IssuerKey, IssuerPublicKey, Purpose, SignedRoot};
pub use tokens::{
    SpendProof, TokenIssuer, TokenWallet, accept_spend, scope_context, spend, verify_spend,
    verify_spend_at_root,
};
pub use tree::{AnonTree, AuthPath, MAX_DEPTH};

/// A BabyBear cell.
pub type Cell = BabyBear;
/// A wide digest: [`WIDE_DIGEST_ELEMS`] = 9 cells (279 bits).
pub type Digest = [BabyBear; WIDE_DIGEST_ELEMS];

/// Bytes per serialized cell (canonical little-endian `u32`).
pub const CELL_BYTES: usize = 4;
/// Bytes per serialized [`Digest`].
pub const DIGEST_BYTES: usize = WIDE_DIGEST_ELEMS * CELL_BYTES; // 36
/// Cells of a [`Context`] (the public scope a nullifier is bound to).
pub const CTX_CELLS: usize = crate::air::unlinkable_membership_baby_bear::CTX_ELEMS;
/// Cells of a [`Signal`].
pub const SIGNAL_CELLS: usize = crate::air::narrow_credential_baby_bear::CRED_SIGNAL_ELEMS;
/// Bytes per serialized [`Context`].
pub const CTX_BYTES: usize = CTX_CELLS * CELL_BYTES; // 16
/// Bytes per serialized [`Signal`].
pub const SIGNAL_BYTES: usize = SIGNAL_CELLS * CELL_BYTES; // 32

/// BabyBear modulus `2^31 - 2^27 + 1`.
pub(crate) const MODULUS: u32 = 0x7800_0001;

/// Everything that can go wrong in the anonymous-credential API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnonError {
    /// A parameter is out of range (depth, attribute, bound, index, ...).
    InvalidParameter(&'static str),
    /// The range predicate is false for the attribute, or a bound is `>= 2^29`.
    PredicateFalse,
    /// The credential's authentication path does not reach the given root.
    NotInTree,
    /// The tree has no free leaf.
    TreeFull,
    /// The hiding prover failed.
    Prover(String),
    /// No OS entropy source is available for the hiding randomness.
    Entropy,
    /// The proof, or the public statement it is checked against, is invalid.
    Rejected,
    /// The nullifier was already accepted in this context.
    Replay,
    /// A wire encoding is malformed (the reason names the first failed check).
    Wire(&'static str),
}

impl fmt::Display for AnonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameter(what) => write!(f, "invalid parameter: {what}"),
            Self::PredicateFalse => f.write_str("range predicate is false or out of range"),
            Self::NotInTree => f.write_str("authentication path does not reach the root"),
            Self::TreeFull => f.write_str("tree is full"),
            Self::Prover(why) => write!(f, "prover failed: {why}"),
            Self::Entropy => f.write_str("no OS entropy source for hiding randomness"),
            Self::Rejected => f.write_str("proof rejected"),
            Self::Replay => f.write_str("nullifier already used in this context"),
            Self::Wire(why) => write!(f, "malformed wire encoding: {why}"),
        }
    }
}

impl std::error::Error for AnonError {}

/// `Result` alias of this module.
pub type Result<T, E = AnonError> = core::result::Result<T, E>;

// ---------------------------------------------------------------------------
// Canonical cell / digest codecs
// ---------------------------------------------------------------------------

pub(crate) fn put_cells(out: &mut Vec<u8>, cells: &[Cell]) {
    for c in cells {
        out.extend_from_slice(&c.as_canonical_u32().to_le_bytes());
    }
}

/// Decode `N` cells, rejecting any limb `>= p` so the encoding is injective, and any length
/// other than exactly `N * 4`.
pub(crate) fn get_cells<const N: usize>(bytes: &[u8]) -> Result<[Cell; N]> {
    if bytes.len() != N * CELL_BYTES {
        return Err(AnonError::Wire("wrong field-element block length"));
    }
    let mut out = [Cell::default(); N];
    for (slot, chunk) in out.iter_mut().zip(bytes.as_chunks::<CELL_BYTES>().0) {
        let v = u32::from_le_bytes(*chunk);
        if v >= MODULUS {
            return Err(AnonError::Wire("non-canonical field element"));
        }
        *slot = Cell::new(v);
    }
    Ok(out)
}

/// Rejection-sample `N` uniform cells from a cSHAKE256 stream (31-bit words, `>= p` skipped).
pub(crate) fn derive_cells<const N: usize>(customization: &[u8], parts: &[&[u8]]) -> [Cell; N] {
    let mut hasher = CShake256::new_with_function_name(&[], customization);
    for part in parts {
        // Length-prefix every part so concatenation ambiguity cannot collide two inputs.
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let mut reader = hasher.finalize_xof();
    let mut out = [Cell::default(); N];
    let mut filled = 0;
    while filled < N {
        let mut word = [0u8; 4];
        reader.read(&mut word);
        let v = u32::from_le_bytes(word) & 0x7FFF_FFFF;
        if v < MODULUS {
            out[filled] = Cell::new(v);
            filled += 1;
        }
    }
    out
}

/// The 4 field cells an issuer or registry id maps to (the issuer binding of the v1 hashes).
pub(crate) fn issuer_cells(id: &[u8; 32]) -> [Cell; crate::air::anon_hash_v1::ISSUER_CELLS_V1] {
    derive_cells(b"libq.anon.v1.issuer", &[id])
}

/// Draw `N` uniform cells from the OS CSPRNG (rejection sampling).
pub(crate) fn random_cells<const N: usize>() -> Result<[Cell; N]> {
    let mut out = [Cell::default(); N];
    let mut filled = 0;
    while filled < N {
        let mut word = [0u8; 4];
        lib_q_random::fill_entropy(&mut word).map_err(|_| AnonError::Entropy)?;
        let v = u32::from_le_bytes(word) & 0x7FFF_FFFF;
        if v < MODULUS {
            out[filled] = Cell::new(v);
            filled += 1;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Public scalar types
// ---------------------------------------------------------------------------

/// The public scope (verifier, election, epoch, ...) a nullifier is bound to. One holder yields
/// exactly one nullifier per context; different contexts give unlinkable nullifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Context(pub(crate) [Cell; CTX_CELLS]);

impl Context {
    /// Derive a context from an application label (cSHAKE256, customization
    /// `libq.anon.v1.ctx`). Fold the issuer root / tree id into `label` when nullifiers must not be
    /// linkable across issuers (see the privacy preconditions in the docs).
    pub fn from_label(label: &[u8]) -> Self {
        Self(derive_cells(b"libq.anon.v1.ctx", &[label]))
    }

    /// Canonical bytes.
    pub fn to_bytes(&self) -> [u8; CTX_BYTES] {
        let mut v = Vec::with_capacity(CTX_BYTES);
        put_cells(&mut v, &self.0);
        let mut out = [0u8; CTX_BYTES];
        out.copy_from_slice(&v);
        out
    }

    /// Canonical-checked decode.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        get_cells::<CTX_CELLS>(bytes).map(Self)
    }
}

/// Digest of the payload a proof accompanies (a message, a ballot, a request). It is bound
/// through the Fiat–Shamir transcript: a proof made for one signal fails for any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signal(pub(crate) [Cell; SIGNAL_CELLS]);

impl Signal {
    /// Derive the signal of `payload` (cSHAKE256, customization `libq.anon.v1.signal`). The
    /// verifier MUST compute it from the payload it received, never take it from the prover.
    pub fn from_payload(payload: &[u8]) -> Self {
        Self(derive_cells(b"libq.anon.v1.signal", &[payload]))
    }

    /// Canonical bytes.
    pub fn to_bytes(&self) -> [u8; SIGNAL_BYTES] {
        let mut v = Vec::with_capacity(SIGNAL_BYTES);
        put_cells(&mut v, &self.0);
        let mut out = [0u8; SIGNAL_BYTES];
        out.copy_from_slice(&v);
        out
    }

    /// Canonical-checked decode.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        get_cells::<SIGNAL_CELLS>(bytes).map(Self)
    }
}

/// A per-context nullifier (a wide digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nullifier(pub(crate) Digest);

impl Nullifier {
    /// Canonical bytes.
    pub fn to_bytes(&self) -> [u8; DIGEST_BYTES] {
        digest_to_bytes(&self.0)
    }

    /// Canonical-checked decode.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        digest_from_bytes(bytes).map(Self)
    }
}

/// Serialize a digest.
pub fn digest_to_bytes(d: &Digest) -> [u8; DIGEST_BYTES] {
    let mut v = Vec::with_capacity(DIGEST_BYTES);
    put_cells(&mut v, d);
    let mut out = [0u8; DIGEST_BYTES];
    out.copy_from_slice(&v);
    out
}

/// Canonical-checked digest decode (exactly [`DIGEST_BYTES`] bytes).
pub fn digest_from_bytes(bytes: &[u8]) -> Result<Digest> {
    get_cells::<WIDE_DIGEST_ELEMS>(bytes)
}

/// A published tree root: the digest and the tree depth. The verifier takes both from its trusted
/// publication channel; the depth is never read from a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicRoot {
    /// Number of Merkle levels (`1..=`[`MAX_DEPTH`]).
    pub depth: u8,
    /// Root digest.
    pub digest: Digest,
}

/// Bytes per serialized [`PublicRoot`].
pub const ROOT_BYTES: usize = 1 + DIGEST_BYTES;

impl PublicRoot {
    /// `depth ‖ digest` (37 bytes).
    pub fn to_bytes(&self) -> [u8; ROOT_BYTES] {
        let mut out = [0u8; ROOT_BYTES];
        out[0] = self.depth;
        out[1..].copy_from_slice(&digest_to_bytes(&self.digest));
        out
    }

    /// Canonical-checked decode; rejects depth `0` or `> MAX_DEPTH`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ROOT_BYTES {
            return Err(AnonError::Wire("wrong root length"));
        }
        let depth = bytes[0];
        if depth == 0 || usize::from(depth) > MAX_DEPTH {
            return Err(AnonError::Wire("root depth out of range"));
        }
        Ok(Self {
            depth,
            digest: digest_from_bytes(&bytes[1..])?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_roundtrip_and_reject_noncanonical() {
        let ctx = Context::from_label(b"vote-2026");
        assert_eq!(Context::from_bytes(&ctx.to_bytes()).unwrap(), ctx);
        let mut bad = ctx.to_bytes();
        bad[..4].copy_from_slice(&MODULUS.to_le_bytes());
        assert!(matches!(Context::from_bytes(&bad), Err(AnonError::Wire(_))));
        assert!(Context::from_bytes(&bad[..15]).is_err());
    }

    #[test]
    fn derivation_is_domain_separated_and_length_prefixed() {
        let a: [Cell; 4] = derive_cells(b"x", &[b"ab", b"c"]);
        let b: [Cell; 4] = derive_cells(b"x", &[b"a", b"bc"]);
        let c: [Cell; 4] = derive_cells(b"y", &[b"ab", b"c"]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(
            Context::from_label(b"m").0.to_vec(),
            Signal::from_payload(b"m").0[..4].to_vec()
        );
    }

    #[test]
    fn public_root_codec_rejects_bad_depth() {
        let root = PublicRoot {
            depth: 5,
            digest: derive_cells(b"r", &[b"1"]),
        };
        assert_eq!(PublicRoot::from_bytes(&root.to_bytes()).unwrap(), root);
        let mut zero = root.to_bytes();
        zero[0] = 0;
        assert!(PublicRoot::from_bytes(&zero).is_err());
        let mut deep = root.to_bytes();
        deep[0] = (MAX_DEPTH + 1) as u8;
        assert!(PublicRoot::from_bytes(&deep).is_err());
    }
}

#[cfg(test)]
mod tests_cred;
#[cfg(test)]
mod tests_flows;

#[cfg(test)]
mod tests_f1;
#[cfg(test)]
mod tests_public_inputs;
#[cfg(test)]
mod tests_review;
