//! Rate-limited anonymous tokens (`libq.anon.v1` token statement): a credential holder can mint at
//! most `k` distinct unlinkable tokens per scope, each a nullifier
//! `H_token(dom ‖ issuer ‖ t ‖ scope ‖ j)` with `0 <= j < k` proven in circuit by an exact 29-bit
//! decomposition (no field wrap). The scope is `scope_context(label, epoch)`; the **verifier**
//! derives it from its own label and clock, never from the prover. A verifier that records spent
//! nullifiers per scope ([`super::NullifierStore`]) limits every holder to `k` accepted tokens per
//! scope without learning which holder spent them. `k` is verifier policy, not read from the
//! proof. Duplicate spends can only be detected and linked to each other: v1 has no identity tag
//! that would reveal a double-spender.

use std::collections::BTreeMap;

use super::credential::{Credential, Holder, Issuer, attrs_to_cells, check_root_depth, map_v1_err};
use super::params::{Statement, prover_config, require_hiding_rows, verifier_config};
use super::personhood::NullifierStore;
use super::signed_root::{Freshness, IssuerKey, IssuerPublicKey, Purpose, SignedRoot};
use super::{AnonError, Context, Nullifier, PublicRoot, Result, Signal, issuer_cells};
use crate::air::anon_hash_v1::{commitment_v1, leaf_v1};
use crate::air::anon_v1_trace::V1Witness;
use crate::air::rate_limited_token_baby_bear::{
    TOKEN_MAX_K, TokenStatement, prove_token_zk, token_budget_is_valid, token_trace_height,
    verify_token_zk,
};
use crate::stark_baby_bear::ZkBbConfig;

/// The scope context of `(scope label, epoch)`: tokens of one scope and epoch share a budget.
pub fn scope_context(scope: &[u8], epoch: u64) -> Context {
    Context(super::derive_cells(
        b"libq.anon.v1.scope",
        &[scope, &epoch.to_le_bytes()],
    ))
}

/// A token issuer: an [`Issuer`] whose credentials carry a per-scope budget `k`.
#[derive(Debug, Clone)]
pub struct TokenIssuer {
    issuer: Issuer,
    k: u32,
}

impl TokenIssuer {
    /// A token issuer with `2^depth` slots and budget `k` (`1..=2^16`) per scope.
    pub fn new(depth: usize, issuer_id: [u8; 32], k: u32) -> Result<Self> {
        if !token_budget_is_valid(k) {
            return Err(AnonError::InvalidParameter(
                "token budget k must be 1..=2^16",
            ));
        }
        Ok(Self {
            issuer: Issuer::with_purpose(depth, issuer_id, Purpose::Token)?,
            k,
        })
    }

    /// Per-scope budget the verifiers must use.
    pub fn budget(&self) -> u32 {
        self.k
    }

    /// Enrol a holder commitment (computed for this issuer's id) with an expiry epoch (`< 2^29`);
    /// returns the leaf index.
    pub fn enroll(&mut self, commitment: &super::Digest, expiry: u32) -> Result<usize> {
        self.issuer.issue(commitment, [0, expiry, 0, 0])
    }

    /// The issuer id.
    pub fn id(&self) -> &[u8; 32] {
        self.issuer.id()
    }

    /// Current root.
    pub fn root(&self) -> PublicRoot {
        self.issuer.root()
    }

    /// Credential (attributes and fresh path) of leaf `index`.
    pub fn credential(&self, index: usize) -> Result<Credential> {
        self.issuer.credential(index)
    }

    /// Revoke leaf `index`; returns the new root.
    pub fn revoke(&mut self, index: usize) -> Result<PublicRoot> {
        self.issuer.revoke(index)
    }

    /// Sign the current root for publication at `epoch`.
    pub fn sign_root(&self, key: &IssuerKey, epoch: u64) -> Result<SignedRoot> {
        self.issuer.sign_root(key, epoch)
    }
}

/// A spend: the token nullifier and the hiding proof.
pub struct SpendProof {
    /// `N = H_token(dom ‖ issuer ‖ t ‖ scope ‖ j)`, constrained by the proof.
    pub nullifier: Nullifier,
    /// The hiding STARK proof.
    pub proof: lib_q_stark::Proof<ZkBbConfig>,
}

/// Spend token number `counter` (`< k`) of `scope`, binding `signal`. Fresh OS entropy.
pub fn spend(
    holder: &Holder,
    cred: &Credential,
    root: &PublicRoot,
    scope: &Context,
    k: u32,
    counter: u32,
    signal: &Signal,
) -> Result<SpendProof> {
    let depth = check_root_depth(root)?;
    require_hiding_rows(token_trace_height(depth))?;
    let cfg = prover_config(Statement::Token, root.depth)?;
    spend_with_config(holder, cred, root, (scope, k, counter), signal, &cfg)
}

/// [`spend`] with explicit hiding seeds (known-answer tests only).
#[cfg(test)]
pub(crate) fn spend_with_seeds(
    holder: &Holder,
    cred: &Credential,
    root: &PublicRoot,
    args: (&Context, u32, u32),
    signal: &Signal,
    seeds: ([u8; 32], [u8; 32]),
) -> Result<SpendProof> {
    let cfg =
        super::params::prover_config_with_seeds(Statement::Token, root.depth, seeds.0, seeds.1);
    spend_with_config(holder, cred, root, args, signal, &cfg)
}

fn spend_with_config(
    holder: &Holder,
    cred: &Credential,
    root: &PublicRoot,
    (scope, k, counter): (&Context, u32, u32),
    signal: &Signal,
    config: &ZkBbConfig,
) -> Result<SpendProof> {
    check_root_depth(root)?;
    let attrs = attrs_to_cells(&cred.attrs)?;
    let issuer = issuer_cells(&cred.issuer_id);
    let leaf = leaf_v1(&commitment_v1(&issuer, &holder.secret()), &attrs);
    if !cred.path.reaches(&leaf, root) {
        return Err(AnonError::NotInTree);
    }
    let w = V1Witness {
        t: holder.secret(),
        attrs,
        ctr: counter,
        path_bits: cred.path.bits.clone(),
        siblings: cred.path.siblings.clone(),
    };
    let (st, proof) =
        prove_token_zk(config, &w, &issuer, &scope.0, k, &signal.0).map_err(map_v1_err)?;
    Ok(SpendProof {
        nullifier: Nullifier(st.nullifier),
        proof,
    })
}

/// Verify a spend against a signed root, the verifier's scope label (the epoch is the verifier's
/// own `freshness.now_epoch`), budget `k` and signal. Returns the nullifier together with the
/// scope it must be recorded under; [`accept_spend`] does both.
pub fn verify_spend(
    signed: &SignedRoot,
    issuer: &IssuerPublicKey,
    freshness: &Freshness,
    scope_label: &[u8],
    k: u32,
    signal: &Signal,
    spend: &SpendProof,
) -> Result<Nullifier> {
    let root = signed.verify(issuer, freshness, Purpose::Token)?;
    let scope = scope_context(scope_label, freshness.now_epoch);
    verify_spend_at_root(&signed.issuer_id, &root, &scope, k, signal, spend)
}

/// [`verify_spend`] for a root the caller already authenticated and a scope it derived itself.
pub fn verify_spend_at_root(
    issuer_id: &[u8; 32],
    root: &PublicRoot,
    scope: &Context,
    k: u32,
    signal: &Signal,
    spend: &SpendProof,
) -> Result<Nullifier> {
    let depth = check_root_depth(root)?;
    if !token_budget_is_valid(k) {
        return Err(AnonError::InvalidParameter(
            "token budget k must be 1..=2^16",
        ));
    }
    let st = TokenStatement {
        root: root.digest,
        scope: scope.0,
        issuer: issuer_cells(issuer_id),
        nullifier: spend.nullifier.0,
        k,
        signal: signal.0,
    };
    if verify_token_zk(
        &verifier_config(Statement::Token, root.depth),
        depth,
        &spend.proof,
        &st,
    ) {
        Ok(spend.nullifier)
    } else {
        Err(AnonError::Rejected)
    }
}

/// Verify a spend, then record its nullifier under the verifier-derived scope. At most `k` spends
/// per holder per scope pass.
pub fn accept_spend<S: NullifierStore>(
    store: &mut S,
    signed: &SignedRoot,
    issuer: &IssuerPublicKey,
    freshness: &Freshness,
    scope_label: &[u8],
    k: u32,
    signal: &Signal,
    proof: &SpendProof,
) -> Result<Nullifier> {
    let n = verify_spend(signed, issuer, freshness, scope_label, k, signal, proof)?;
    store.try_insert(&scope_context(scope_label, freshness.now_epoch), &n)?;
    Ok(n)
}

/// Holder-side wallet: tracks the next unused counter per scope so honest spends never collide.
pub struct TokenWallet {
    holder: Holder,
    credential: Credential,
    k: u32,
    used: BTreeMap<[u8; 16], u32>,
}

impl TokenWallet {
    /// A wallet for `holder`'s `credential` under budget `k` (`1..=2^16`).
    pub fn new(holder: Holder, credential: Credential, k: u32) -> Result<Self> {
        if k == 0 || k > TOKEN_MAX_K {
            return Err(AnonError::InvalidParameter(
                "token budget k must be 1..=2^16",
            ));
        }
        Ok(Self {
            holder,
            credential,
            k,
            used: BTreeMap::new(),
        })
    }

    /// Replace the authentication path after the issuer published a new root.
    pub fn refresh(&mut self, credential: Credential) {
        self.credential = credential;
    }

    /// Tokens still spendable in `scope`.
    pub fn remaining(&self, scope: &Context) -> u32 {
        self.k
            - self
                .used
                .get(&scope.to_bytes())
                .copied()
                .unwrap_or(0)
                .min(self.k)
    }

    /// Spend the next token of `scope`; the counter advances only when the proof was produced.
    pub fn spend(
        &mut self,
        root: &PublicRoot,
        scope: &Context,
        signal: &Signal,
    ) -> Result<SpendProof> {
        let i = self.used.get(&scope.to_bytes()).copied().unwrap_or(0);
        if i >= self.k {
            return Err(AnonError::InvalidParameter(
                "token budget exhausted for this scope",
            ));
        }
        let proof = spend(
            &self.holder,
            &self.credential,
            root,
            scope,
            self.k,
            i,
            signal,
        )?;
        self.used.insert(scope.to_bytes(), i + 1);
        Ok(proof)
    }
}
