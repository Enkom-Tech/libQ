//! Blind issuance (`libq.anon.v1` issuance statement): the holder proves a leaf `L` is well formed
//! and its hidden attributes meet the issuer's policy; the issuer inserts `L` without seeing the
//! attributes or `t`.
//!
//! The issuer binds the request to one session through the `signal` (a digest of the session's
//! challenge and the holder's channel data, chosen by the issuer per request). A request is a
//! bearer object: the issuer should accept each `(session, leaf)` once. Only the policy on
//! slots 0 and 1 is checked; slots 2 and 3 stay free.

use super::credential::{Credential, Holder, Issuer, Predicates, attrs_to_cells, map_v1_err};
use super::params::{Statement, prover_config, require_hiding_rows, verifier_config};
use super::tree::AuthPath;
use super::{AnonError, Digest, Result, Signal, issuer_cells};
use crate::air::narrow_credential_baby_bear::RANGE_LIMIT;

/// An issuance policy must bound the expiry (slot 1) from above, or blind-issued credentials
/// never expire.
fn check_policy(policy: &Predicates) -> Result<()> {
    if policy.slot1.bounds()?.1 >= RANGE_LIMIT - 1 {
        return Err(AnonError::InvalidParameter(
            "issuance policy must bound the expiry (slot 1)",
        ));
    }
    Ok(())
}
use crate::air::anon_hash_v1::{ATTR_CELLS_V1, commitment_v1, leaf_v1};
use crate::air::issuance_request_baby_bear::{
    IssuanceStatement, IssuanceWitness, issuance_trace_height, prove_issuance_zk,
    verify_issuance_zk,
};
use crate::stark_baby_bear::ZkBbConfig;

/// A blind-issuance request: the leaf to insert and the hiding proof.
pub struct IssuanceRequest {
    /// The leaf `L = H_leaf(dom ‖ C ‖ attrs)` the issuer will insert.
    pub leaf: Digest,
    /// The hiding STARK proof.
    pub proof: lib_q_stark::Proof<ZkBbConfig>,
}

/// Holder side: build `L` from `attrs` for the issuer `issuer_id` and prove it satisfies the
/// issuer's `policy`. Returns the request and the credential (its path is empty until the issuer
/// has inserted the leaf; fill it from [`Issuer::auth_path`]).
pub fn request_issuance(
    holder: &Holder,
    issuer_id: &[u8; 32],
    attrs: [u32; ATTR_CELLS_V1],
    policy: &Predicates,
    signal: &Signal,
) -> Result<(IssuanceRequest, Credential)> {
    require_hiding_rows(issuance_trace_height())?;
    let cfg = prover_config(Statement::Issuance, 0)?;
    request_with_config(holder, issuer_id, attrs, policy, signal, &cfg)
}

fn request_with_config(
    holder: &Holder,
    issuer_id: &[u8; 32],
    attrs: [u32; ATTR_CELLS_V1],
    policy: &Predicates,
    signal: &Signal,
    config: &ZkBbConfig,
) -> Result<(IssuanceRequest, Credential)> {
    check_policy(policy)?;
    let bounds = policy.to_bounds()?;
    let cells = attrs_to_cells(&attrs)?;
    let issuer = issuer_cells(issuer_id);
    let witness = IssuanceWitness {
        t: holder.secret(),
        attrs: cells,
    };
    let (st, proof) =
        prove_issuance_zk(config, &witness, &issuer, &bounds, &signal.0).map_err(map_v1_err)?;
    debug_assert_eq!(
        st.leaf,
        leaf_v1(&commitment_v1(&issuer, &holder.secret()), &cells)
    );
    let credential = Credential {
        issuer_id: *issuer_id,
        attrs,
        path: AuthPath {
            index: 0,
            bits: Vec::new(),
            siblings: Vec::new(),
        },
    };
    Ok((
        IssuanceRequest {
            leaf: st.leaf,
            proof,
        },
        credential,
    ))
}

/// Issuer side: verify the request against the issuer's own `policy` and `signal`. Returns the
/// leaf to insert.
pub fn verify_issuance_request(
    issuer_id: &[u8; 32],
    policy: &Predicates,
    signal: &Signal,
    request: &IssuanceRequest,
) -> Result<Digest> {
    check_policy(policy)?;
    let bounds = policy.to_bounds()?;
    let st = IssuanceStatement {
        leaf: request.leaf,
        bounds,
        issuer: issuer_cells(issuer_id),
        signal: signal.0,
    };
    if verify_issuance_zk(
        &verifier_config(Statement::Issuance, 0),
        &request.proof,
        &st,
    ) {
        Ok(request.leaf)
    } else {
        Err(AnonError::Rejected)
    }
}

/// Verify `request` and insert its leaf; returns the leaf index. The holder then fetches
/// [`Issuer::auth_path`] against the next signed root.
pub fn issue_blind(
    issuer: &mut Issuer,
    policy: &Predicates,
    signal: &Signal,
    request: &IssuanceRequest,
) -> Result<usize> {
    let id = *issuer.id();
    let leaf = verify_issuance_request(&id, policy, signal, request)?;
    issuer.insert_leaf(leaf)
}
