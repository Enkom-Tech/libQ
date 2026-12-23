//! Anonymous credentials with selective disclosure (`libq.anon.v1` credential statement).
//!
//! Issuance list model: the [`Issuer`] inserts `L = H_leaf(dom ‖ C ‖ attrs)` into its tree, where
//! `C = H_commit(dom ‖ issuer ‖ t)` is bound to the issuer, and publishes the root signed with
//! ML-DSA-65. A [`Holder`] proves, in zero knowledge, that some leaf under the signed root was
//! built from its own secret `t` and that the attributes satisfy the verifier's [`Predicates`],
//! and reveals one nullifier `N = H_null(dom ‖ issuer ‖ t ‖ ctx)` per context. Revocation is the
//! issuer publishing a new signed root without the leaf.
//!
//! Attribute slots: 0 = application attribute (range-checkable), 1 = expiry epoch
//! (range-checkable, `AtLeast(now)`), 2 and 3 = free application attributes (committed, never
//! revealed). Selective disclosure is a predicate with `lo = hi` ([`Predicate::Equals`]) on slot 0
//! or 1. The issuer is bound into `C` and `N`, so a leaf cannot move between issuers and the same
//! context under two issuers gives unlinkable nullifiers.

use alloc::vec::Vec;
use core::fmt;

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::PrimeField32;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::params::{Statement, prover_config, require_hiding_rows, verifier_config};
use super::signed_root::{Freshness, IssuerPublicKey, Purpose, SignedRoot};
use super::tree::{AnonTree, AuthPath, MAX_DEPTH};
use super::{
    AnonError, Cell, Context, Digest, Nullifier, PublicRoot, Result, Signal, derive_cells,
    issuer_cells, random_cells,
};
use crate::air::anon_hash_v1::{ATTR_CELLS_V1, T_CELLS_V1, commitment_v1, leaf_v1};
use crate::air::anon_v1_trace::{V1Error, V1Witness};
use crate::air::narrow_credential_baby_bear::{CredentialBounds, RANGE_LIMIT};
use crate::air::narrow_credential_v1::{
    CredentialStatementV1, credential_trace_height_v1, prove_credential_v1_zk,
    verify_credential_v1_zk,
};
use crate::stark_baby_bear::ZkBbConfig;

/// Attribute cells per credential.
pub const CRED_ATTRS: usize = ATTR_CELLS_V1;
/// BabyBear modulus as `u32`.
const P: u32 = 0x7800_0001;

/// Attribute slot 0: an application attribute (range-checkable, e.g. a birth day).
pub const SLOT_ATTRIBUTE: usize = 0;
/// Attribute slot 1: the credential expiry epoch (range-checkable: `AtLeast(now)` proves
/// "not expired" without revealing the expiry).
pub const SLOT_EXPIRY: usize = 1;

/// The holder's secret `t` (9 BabyBear cells, ~278 bits). Never leaves the holder.
pub struct Holder {
    t: Zeroizing<[u32; T_CELLS_V1]>,
}

impl fmt::Debug for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Holder(<secret>)")
    }
}

impl Holder {
    /// A fresh holder secret from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self::from_cells(random_cells::<T_CELLS_V1>()?))
    }

    /// Deterministic holder from secret `seed` bytes (cSHAKE256, customization
    /// `libq.anon.v1.holder`). The commitment is issuer-bound, so one holder can serve several
    /// issuers without their lists being linkable through `C`.
    pub fn from_seed(seed: &[u8]) -> Self {
        Self::from_cells(derive_cells(b"libq.anon.v1.holder", &[seed]))
    }

    fn from_cells(t: [Cell; T_CELLS_V1]) -> Self {
        Self {
            t: Zeroizing::new(t.map(|c| c.as_canonical_u32())),
        }
    }

    pub(crate) fn secret(&self) -> [Cell; T_CELLS_V1] {
        (*self.t).map(Cell::new)
    }

    /// The commitment `C = H_commit(dom ‖ issuer ‖ t)` handed to the issuer or registry
    /// identified by `issuer_id`.
    pub fn commitment(&self, issuer_id: &[u8; 32]) -> Digest {
        commitment_v1(&issuer_cells(issuer_id), &self.secret())
    }

    /// `true` iff `commitment` is this holder's `C` for `issuer_id` (constant time).
    pub fn owns(&self, issuer_id: &[u8; 32], commitment: &Digest) -> bool {
        let mine = self.commitment(issuer_id);
        let mut ok = subtle::Choice::from(1);
        for (a, b) in mine.iter().zip(commitment) {
            ok &= a.as_canonical_u32().ct_eq(&b.as_canonical_u32());
        }
        bool::from(ok)
    }
}

/// Validate attributes: slots 0 and 1 are range-checkable (`< 2^29`), all are canonical cells.
pub(crate) fn attrs_to_cells(attrs: &[u32; CRED_ATTRS]) -> Result<[Cell; CRED_ATTRS]> {
    if attrs[0] >= RANGE_LIMIT || attrs[1] >= RANGE_LIMIT {
        return Err(AnonError::InvalidParameter(
            "attribute slots 0 and 1 must be < 2^29",
        ));
    }
    if attrs.iter().any(|&a| a >= P) {
        return Err(AnonError::InvalidParameter(
            "attribute is not a canonical field element",
        ));
    }
    Ok(attrs.map(BabyBear::new))
}

/// One range predicate on an attribute slot. The verifier chooses it; the holder cannot weaken it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Predicate {
    /// No constraint (`0 ..= 2^29 - 1`).
    Any,
    /// `attr >= lo`.
    AtLeast(u32),
    /// `attr <= hi`.
    AtMost(u32),
    /// `lo <= attr <= hi`.
    Between(u32, u32),
    /// `attr == v`: discloses the attribute value to the verifier.
    Equals(u32),
}

impl Predicate {
    /// Inclusive bounds, refusing any bound `>= 2^29` or an empty range.
    pub fn bounds(self) -> Result<(u32, u32)> {
        let max = RANGE_LIMIT - 1;
        let (lo, hi) = match self {
            Self::Any => (0, max),
            Self::AtLeast(lo) => (lo, max),
            Self::AtMost(hi) => (0, hi),
            Self::Between(lo, hi) => (lo, hi),
            Self::Equals(v) => (v, v),
        };
        if lo > hi || hi >= RANGE_LIMIT {
            return Err(AnonError::InvalidParameter(
                "predicate bound out of range or empty",
            ));
        }
        Ok((lo, hi))
    }
}

/// The verifier's predicates on attribute slots 0 and 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Predicates {
    /// Predicate on `attrs[0]`.
    pub slot0: Predicate,
    /// Predicate on `attrs[1]`.
    pub slot1: Predicate,
}

impl Predicates {
    /// No constraint on either slot.
    pub const ANY: Self = Self {
        slot0: Predicate::Any,
        slot1: Predicate::Any,
    };

    pub(crate) fn to_bounds(self) -> Result<CredentialBounds> {
        let (lo0, hi0) = self.slot0.bounds()?;
        let (lo1, hi1) = self.slot1.bounds()?;
        Ok(CredentialBounds { lo0, hi0, lo1, hi1 })
    }
}

/// What the holder keeps after issuance: the issuer id, the attributes and an authentication path
/// against some root. Fetch a fresh path with [`Issuer::auth_path`] whenever the issuer
/// publishes a new root. The attributes are private: `Debug` does not print them.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// Id of the issuing key.
    pub issuer_id: [u8; 32],
    /// The attested attributes.
    pub attrs: [u32; CRED_ATTRS],
    /// Path of the leaf against the root it was fetched for.
    pub path: AuthPath,
}

impl Drop for Credential {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.attrs);
    }
}

impl zeroize::ZeroizeOnDrop for Credential {}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("index", &self.path.index)
            .finish_non_exhaustive()
    }
}

/// The issuer: a tree of credential leaves plus the attributes it attested.
#[derive(Clone)]
pub struct Issuer {
    issuer_id: [u8; 32],
    purpose: Purpose,
    tree: AnonTree,
    attrs: Vec<Option<[u32; CRED_ATTRS]>>,
}

/// Never prints the holders' attributes.
impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issuer").finish_non_exhaustive()
    }
}

impl Issuer {
    /// An issuer with room for `2^depth` credentials. `issuer_id` is the id of the signing key
    /// ([`IssuerPublicKey::id`]).
    pub fn new(depth: usize, issuer_id: [u8; 32]) -> Result<Self> {
        Self::with_purpose(depth, issuer_id, Purpose::Credential)
    }

    /// An issuer whose tree holds only blind-issued leaves (`issue_blind`), published under
    /// [`Purpose::BlindCredential`] so verifiers can require attested or blind leaves.
    pub fn new_blind(depth: usize, issuer_id: [u8; 32]) -> Result<Self> {
        Self::with_purpose(depth, issuer_id, Purpose::BlindCredential)
    }

    pub(crate) fn with_purpose(
        depth: usize,
        issuer_id: [u8; 32],
        purpose: Purpose,
    ) -> Result<Self> {
        Ok(Self {
            issuer_id,
            purpose,
            tree: AnonTree::new(depth)?,
            attrs: Vec::new(),
        })
    }

    /// The issuer id.
    pub fn id(&self) -> &[u8; 32] {
        &self.issuer_id
    }

    /// The root to publish. Verifiers must obtain it signed ([`Self::sign_root`]).
    pub fn root(&self) -> PublicRoot {
        self.tree.root()
    }

    /// Number of leaf slots used (revoked included).
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// `true` iff nothing was issued yet.
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Issue a credential for the holder commitment `C` (computed for this issuer's id) with
    /// attributes `[attribute, expiry, free2, free3]`; returns the leaf index. The issuer MUST
    /// check the attributes out of band before calling.
    pub fn issue(&mut self, commitment: &Digest, attrs: [u32; CRED_ATTRS]) -> Result<usize> {
        if self.purpose == Purpose::BlindCredential {
            return Err(AnonError::InvalidParameter(
                "a blind-credential tree takes only blind leaves",
            ));
        }
        let cells = attrs_to_cells(&attrs)?;
        let index = self.tree.push(leaf_v1(commitment, &cells))?;
        self.attrs.push(Some(attrs));
        Ok(index)
    }

    /// Insert a leaf computed by the holder, without learning its attributes (blind issuance; see
    /// [`super::issuance`]).
    pub fn insert_leaf(&mut self, leaf: Digest) -> Result<usize> {
        if self.purpose != Purpose::BlindCredential {
            return Err(AnonError::InvalidParameter(
                "blind leaves go into a blind-credential tree",
            ));
        }
        let index = self.tree.push(leaf)?;
        self.attrs.push(None);
        Ok(index)
    }

    /// Authentication path of leaf `index` against the current root.
    pub fn auth_path(&self, index: usize) -> Result<AuthPath> {
        self.tree.path(index)
    }

    /// The credential (attributes and fresh path) of a non-blind issuance.
    pub fn credential(&self, index: usize) -> Result<Credential> {
        let attrs = self
            .attrs
            .get(index)
            .copied()
            .flatten()
            .ok_or(AnonError::InvalidParameter(
                "no attributes recorded for this leaf",
            ))?;
        Ok(Credential {
            issuer_id: self.issuer_id,
            attrs,
            path: self.tree.path(index)?,
        })
    }

    /// Sign the current root for publication at `epoch`. The key must be the one whose id this
    /// issuer was created with.
    pub fn sign_root(&self, key: &super::signed_root::IssuerKey, epoch: u64) -> Result<SignedRoot> {
        if key.public().id() != self.issuer_id {
            return Err(AnonError::InvalidParameter(
                "signing key does not match the issuer id",
            ));
        }
        key.sign_root(self.purpose, epoch, &self.root())
    }

    /// Revoke leaf `index` and return the new root to publish. Every path and every presentation
    /// made against an older root stops verifying against the new one.
    pub fn revoke(&mut self, index: usize) -> Result<PublicRoot> {
        self.tree.set(index, super::tree::EMPTY_LEAF)?;
        self.attrs[index] = None;
        Ok(self.tree.root())
    }
}

/// A credential presentation: the nullifier and the hiding proof. The verifier supplies root,
/// issuer, context, predicates and signal; nothing in a presentation is trusted beyond the proof.
pub struct Presentation {
    /// `N = H_null(dom ‖ issuer ‖ t ‖ ctx)`, constrained by the proof.
    pub nullifier: Nullifier,
    /// The hiding STARK proof.
    pub proof: lib_q_stark::Proof<ZkBbConfig>,
}

pub(crate) fn check_root_depth(root: &PublicRoot) -> Result<usize> {
    let depth = usize::from(root.depth);
    if depth == 0 || depth > MAX_DEPTH {
        return Err(AnonError::InvalidParameter("root depth out of range"));
    }
    Ok(depth)
}

pub(crate) fn map_v1_err(e: V1Error) -> AnonError {
    match e {
        V1Error::PredicateFalse => AnonError::PredicateFalse,
        V1Error::InvalidBounds => AnonError::InvalidParameter("predicate bound >= 2^29"),
        V1Error::BadPath => AnonError::InvalidParameter("malformed authentication path"),
        V1Error::TraceTooShort => {
            AnonError::InvalidParameter("trace too short to hide the witness")
        }
        V1Error::InvalidBudget => AnonError::InvalidParameter("token budget k must be 1..=2^16"),
        V1Error::CounterOutOfRange => AnonError::InvalidParameter("token counter >= k"),
        V1Error::Prover(p) => AnonError::Prover(alloc::format!("{p:?}")),
    }
}

/// Present `cred` against `root` in context `ctx`, proving the verifier's `predicates` and binding
/// `signal`. Fresh OS entropy for the hiding randomness.
pub fn present(
    holder: &Holder,
    cred: &Credential,
    root: &PublicRoot,
    ctx: &Context,
    predicates: &Predicates,
    signal: &Signal,
) -> Result<Presentation> {
    let depth = check_root_depth(root)?;
    require_hiding_rows(credential_trace_height_v1(depth))?;
    let cfg = prover_config(Statement::Credential, root.depth)?;
    present_with_config(holder, cred, root, ctx, predicates, signal, &cfg)
}

/// [`present`] with explicit hiding seeds (known-answer tests only; reuse voids zero knowledge).
#[cfg(test)]
pub(crate) fn present_with_seeds(
    holder: &Holder,
    cred: &Credential,
    root: &PublicRoot,
    ctx: &Context,
    predicates: &Predicates,
    signal: &Signal,
    seeds: ([u8; 32], [u8; 32]),
) -> Result<Presentation> {
    let cfg = super::params::prover_config_with_seeds(
        Statement::Credential,
        root.depth,
        seeds.0,
        seeds.1,
    );
    present_with_config(holder, cred, root, ctx, predicates, signal, &cfg)
}

fn present_with_config(
    holder: &Holder,
    cred: &Credential,
    root: &PublicRoot,
    ctx: &Context,
    predicates: &Predicates,
    signal: &Signal,
    config: &ZkBbConfig,
) -> Result<Presentation> {
    check_root_depth(root)?;
    let bounds = predicates.to_bounds()?;
    let attrs = attrs_to_cells(&cred.attrs)?;
    let issuer = issuer_cells(&cred.issuer_id);
    let leaf = leaf_v1(&commitment_v1(&issuer, &holder.secret()), &attrs);
    if !cred.path.reaches(&leaf, root) {
        return Err(AnonError::NotInTree);
    }
    let witness = V1Witness {
        t: holder.secret(),
        attrs,
        ctr: 0,
        path_bits: cred.path.bits.clone(),
        siblings: cred.path.siblings.clone(),
    };
    let (st, proof) = prove_credential_v1_zk(config, &witness, &issuer, &ctx.0, &bounds, &signal.0)
        .map_err(map_v1_err)?;
    Ok(Presentation {
        nullifier: Nullifier(st.nullifier),
        proof,
    })
}

/// Verify a presentation against a signed root (signature, issuer key and freshness checked
/// first; the issuer identity bound into the proof is the signed `issuer_id`) and the verifier's
/// own `ctx`, `predicates` and `signal` (recomputed from the payload the verifier received).
/// Returns the verified nullifier, which the caller feeds to a [`super::NullifierStore`] if it
/// enforces one use per context.
pub fn verify_presentation(
    signed: &SignedRoot,
    issuer: &IssuerPublicKey,
    freshness: &Freshness,
    purpose: Purpose,
    ctx: &Context,
    predicates: &Predicates,
    signal: &Signal,
    presentation: &Presentation,
) -> Result<Nullifier> {
    if !matches!(purpose, Purpose::Credential | Purpose::BlindCredential) {
        return Err(AnonError::InvalidParameter("not a credential-tree purpose"));
    }
    let root = signed.verify(issuer, freshness, purpose)?;
    verify_presentation_at_root(
        &signed.issuer_id,
        &root,
        ctx,
        predicates,
        signal,
        presentation,
    )
}

/// [`verify_presentation`] for a root the caller already authenticated by other means.
pub fn verify_presentation_at_root(
    issuer_id: &[u8; 32],
    root: &PublicRoot,
    ctx: &Context,
    predicates: &Predicates,
    signal: &Signal,
    presentation: &Presentation,
) -> Result<Nullifier> {
    let depth = check_root_depth(root)?;
    let bounds = predicates.to_bounds()?;
    let st = CredentialStatementV1 {
        root: root.digest,
        ctx: ctx.0,
        issuer: issuer_cells(issuer_id),
        nullifier: presentation.nullifier.0,
        bounds,
        signal: signal.0,
    };
    let cfg = verifier_config(Statement::Credential, root.depth);
    if verify_credential_v1_zk(&cfg, depth, &presentation.proof, &st) {
        Ok(presentation.nullifier)
    } else {
        Err(AnonError::Rejected)
    }
}
