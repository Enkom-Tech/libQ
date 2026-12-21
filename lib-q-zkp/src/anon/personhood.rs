//! Proof of personhood: anonymous membership in a registry plus a per-context nullifier
//! (`libq.anon.v1` membership statement).
//!
//! A [`PersonRegistry`] holds one commitment `C = H_commit(dom ‖ registry ‖ t)` per enrolled
//! person. A member proves `C ∈ root` and reveals `N = H_member(dom ‖ registry ‖ t ‖ ctx)`; two
//! proofs by one member under one context share `N`, so a verifier-side [`NullifierStore`] admits
//! one action per person per context while learning nothing else. Uniqueness of the person
//! behind a commitment is administrative: the registrar must enrol one commitment per human.

use std::collections::BTreeSet;

use super::credential::Holder;
use super::params::{Statement, prover_config, require_hiding_rows, verifier_config};
use super::signed_root::{Freshness, IssuerKey, IssuerPublicKey, Purpose, SignedRoot};
use super::tree::{AnonTree, AuthPath, EMPTY_LEAF, MAX_DEPTH};
use super::{AnonError, Context, Digest, Nullifier, PublicRoot, Result, Signal, issuer_cells};
use crate::air::narrow_membership_v1::{
    MembershipStatementV1, MembershipWitnessV1, membership_trace_height_v1, prove_membership_v1_zk,
    verify_membership_v1_zk,
};
use crate::stark_baby_bear::ZkBbConfig;

/// A tree of enrolled holder commitments.
#[derive(Debug, Clone)]
pub struct PersonRegistry {
    registry_id: [u8; 32],
    tree: AnonTree,
}

impl PersonRegistry {
    /// A registry with room for `2^depth` people. `registry_id` is the id of the registrar's
    /// signing key ([`IssuerPublicKey::id`]); it is bound into every commitment and nullifier.
    pub fn new(depth: usize, registry_id: [u8; 32]) -> Result<Self> {
        Ok(Self {
            registry_id,
            tree: AnonTree::new(depth)?,
        })
    }

    /// The registry id.
    pub fn id(&self) -> &[u8; 32] {
        &self.registry_id
    }

    /// The root to publish.
    pub fn root(&self) -> PublicRoot {
        self.tree.root()
    }

    /// Enrol commitment `C` (computed for this registry's id); returns the leaf index.
    pub fn register(&mut self, commitment: &Digest) -> Result<usize> {
        self.tree.push(*commitment)
    }

    /// Authentication path of `index` against the current root.
    pub fn auth_path(&self, index: usize) -> Result<AuthPath> {
        self.tree.path(index)
    }

    /// Sign the current root for publication at `epoch`.
    pub fn sign_root(&self, key: &IssuerKey, epoch: u64) -> Result<SignedRoot> {
        if key.public().id() != self.registry_id {
            return Err(AnonError::InvalidParameter(
                "signing key does not match the registry id",
            ));
        }
        key.sign_root(Purpose::Registry, epoch, &self.root())
    }

    /// Remove member `index`; returns the new root to publish.
    pub fn revoke(&mut self, index: usize) -> Result<PublicRoot> {
        self.tree.set(index, EMPTY_LEAF)?;
        Ok(self.tree.root())
    }

    /// Number of slots used (revoked included).
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// `true` iff nobody enrolled yet.
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }
}

/// A uniqueness proof: the context nullifier and the hiding proof.
pub struct UniquenessProof {
    /// `N = H_member(dom ‖ registry ‖ t ‖ ctx)`, constrained by the proof.
    pub nullifier: Nullifier,
    /// The hiding STARK proof.
    pub proof: lib_q_stark::Proof<ZkBbConfig>,
}

fn depth_of(root: &PublicRoot) -> Result<usize> {
    let depth = usize::from(root.depth);
    if depth == 0 || depth > MAX_DEPTH {
        return Err(AnonError::InvalidParameter("root depth out of range"));
    }
    Ok(depth)
}

/// Prove membership of `holder` in the registry `root` (registry id `registry_id`) and derive the
/// nullifier for `ctx`, binding `signal`. Fresh OS entropy for the hiding randomness.
pub fn prove_unique(
    holder: &Holder,
    registry_id: &[u8; 32],
    path: &AuthPath,
    root: &PublicRoot,
    ctx: &Context,
    signal: &Signal,
) -> Result<UniquenessProof> {
    let depth = depth_of(root)?;
    require_hiding_rows(membership_trace_height_v1(depth))?;
    let cfg = prover_config(Statement::Membership, root.depth)?;
    prove_with_config(holder, registry_id, path, root, ctx, signal, &cfg)
}

/// [`prove_unique`] with explicit hiding seeds (known-answer tests only).
#[cfg(test)]
pub(crate) fn prove_unique_with_seeds(
    holder: &Holder,
    registry_id: &[u8; 32],
    path: &AuthPath,
    root: &PublicRoot,
    ctx: &Context,
    signal: &Signal,
    seeds: ([u8; 32], [u8; 32]),
) -> Result<UniquenessProof> {
    let cfg = super::params::prover_config_with_seeds(
        Statement::Membership,
        root.depth,
        seeds.0,
        seeds.1,
    );
    prove_with_config(holder, registry_id, path, root, ctx, signal, &cfg)
}

fn prove_with_config(
    holder: &Holder,
    registry_id: &[u8; 32],
    path: &AuthPath,
    root: &PublicRoot,
    ctx: &Context,
    signal: &Signal,
    config: &ZkBbConfig,
) -> Result<UniquenessProof> {
    depth_of(root)?;
    if !path.reaches(&holder.commitment(registry_id), root) {
        return Err(AnonError::NotInTree);
    }
    let w = MembershipWitnessV1 {
        t: holder.secret(),
        path_bits: path.bits.clone(),
        siblings: path.siblings.clone(),
    };
    let (st, proof) =
        prove_membership_v1_zk(config, &w, &issuer_cells(registry_id), &ctx.0, &signal.0)
            .map_err(super::credential::map_v1_err)?;
    Ok(UniquenessProof {
        nullifier: Nullifier(st.nullifier),
        proof,
    })
}

/// Verify a uniqueness proof against a signed registry root, the verifier's own `ctx` and
/// `signal`. Returns the verified nullifier. No store is consulted; see [`accept_unique`].
pub fn verify_unique(
    signed: &SignedRoot,
    registrar: &IssuerPublicKey,
    freshness: &Freshness,
    ctx: &Context,
    signal: &Signal,
    proof: &UniquenessProof,
) -> Result<Nullifier> {
    let root = signed.verify(registrar, freshness, Purpose::Registry)?;
    verify_unique_at_root(&signed.issuer_id, &root, ctx, signal, proof)
}

/// [`verify_unique`] for a root the caller already authenticated by other means.
pub fn verify_unique_at_root(
    registry_id: &[u8; 32],
    root: &PublicRoot,
    ctx: &Context,
    signal: &Signal,
    proof: &UniquenessProof,
) -> Result<Nullifier> {
    let depth = depth_of(root)?;
    let st = MembershipStatementV1 {
        root: root.digest,
        ctx: ctx.0,
        nullifier: proof.nullifier.0,
        issuer: issuer_cells(registry_id),
        signal: signal.0,
    };
    let cfg = verifier_config(Statement::Membership, root.depth);
    if verify_membership_v1_zk(&cfg, depth, &proof.proof, &st) {
        Ok(proof.nullifier)
    } else {
        Err(AnonError::Rejected)
    }
}

/// Verifier-side memory of accepted nullifiers.
pub trait NullifierStore {
    /// Record `(ctx, nullifier)`. `Err(`[`AnonError::Replay`]`)` if it was already recorded.
    fn try_insert(&mut self, ctx: &Context, nullifier: &Nullifier) -> Result<()>;

    /// `true` iff `(ctx, nullifier)` was recorded.
    fn contains(&self, ctx: &Context, nullifier: &Nullifier) -> bool;
}

/// In-memory [`NullifierStore`].
#[derive(Debug, Default, Clone)]
pub struct InMemoryNullifierStore {
    seen: BTreeSet<([u8; 16], [u8; 36])>,
}

impl InMemoryNullifierStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of recorded nullifiers.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// `true` iff nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

impl NullifierStore for InMemoryNullifierStore {
    fn try_insert(&mut self, ctx: &Context, nullifier: &Nullifier) -> Result<()> {
        if self.seen.insert((ctx.to_bytes(), nullifier.to_bytes())) {
            Ok(())
        } else {
            Err(AnonError::Replay)
        }
    }

    fn contains(&self, ctx: &Context, nullifier: &Nullifier) -> bool {
        self.seen.contains(&(ctx.to_bytes(), nullifier.to_bytes()))
    }
}

/// Verify, then record the nullifier. A proof that fails verification never touches the store, so
/// an attacker cannot burn a member's nullifier without a valid proof.
pub fn accept_unique<S: NullifierStore>(
    store: &mut S,
    signed: &SignedRoot,
    registrar: &IssuerPublicKey,
    freshness: &Freshness,
    ctx: &Context,
    signal: &Signal,
    proof: &UniquenessProof,
) -> Result<Nullifier> {
    let n = verify_unique(signed, registrar, freshness, ctx, signal, proof)?;
    store.try_insert(ctx, &n)?;
    Ok(n)
}
