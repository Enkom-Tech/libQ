//! lib-Q ZKP - hash-based STARK proofs
//!
//! # What is zero-knowledge here, and what is not
//!
//! Zero knowledge comes from the hiding PCS, not from using a STARK. The privacy statements in
//! this crate are proven with hiding configs only:
//!
//! - [`membership`] (Arm A) and the Arm B membership prover in [`stark_baby_bear`]: unlinkable set
//!   membership with a nullifier;
//! - the narrow-trace credential in [`air::narrow_credential_baby_bear`];
//! - `anon` (feature `anon`): the `libq.anon.v1` credential, blind issuance, personhood and
//!   rate-limited token statements.
//!
//! [`stark`] also exposes the **transparent** STARK core ([`stark::StarkProver`],
//! [`stark::StarkVerifier`], [`stark::default_config`]). It proves computational integrity and is
//! **not zero-knowledge**: its proofs open trace values, so it must not be given a secret witness.
//!
//! The statements are unreviewed (see each module's freeze-gate note). The proof system rests on
//! hash and algebraic assumptions; no zero-knowledge proof system is NIST-approved, and the
//! Poseidon/Poseidon2 gadgets are not NIST-standardized primitives.
//!
//! ## Example
//!
//! ```rust,ignore
//! use lib_q_zkp::stark::{StarkProver, StarkVerifier, default_config};
//!
//! let prover = StarkProver::new(default_config());
//! let verifier = StarkVerifier::new(default_config());
//! // `air` implements `Air`; nothing in the trace may be secret.
//! // let proof = prover.prove(&air, trace, &public_values)?;
//! // verifier.verify(&air, &proof, &public_values)?;
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
// Bounds on generic type parameters in aliases are not enforced by the type checker (Rust RFC
// follow-up); we still document constraints via `C: StarkGenericConfig` / `F: Field` on aliases.
#![allow(type_alias_bounds)]
#![deny(unsafe_code)]
#![deny(unused_qualifications)]
#![allow(clippy::bool_assert_comparison)]
#![allow(clippy::clone_on_copy)]
#![allow(clippy::collapsible_if)]
#![allow(clippy::get_first)]
#![allow(clippy::iter_cloned_collect)]
#![allow(clippy::manual_is_multiple_of)]
#![allow(clippy::too_many_arguments)]
#![allow(clippy::unnecessary_lazy_evaluations)]
// AIR trace/gadget construction reads clearest with explicit indexing and `a = a + b`
// accumulation; suppress these style lints crate-wide (same approach as lib-q-hqc's SIMD code).
#![allow(clippy::assign_op_pattern)]
#![allow(clippy::needless_range_loop)]
#![allow(clippy::manual_memcpy)]
#![allow(clippy::double_must_use)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "zkp")]
use alloc::string::ToString;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

pub use lib_q_core::Result;
/// Plonky3-derived components (Keccak AIR, lookup, batch STARK, etc.).
///
/// Enabled when any of `plonky` or the granular `plonky-*` features is on (each pulls in
/// `lib-q-plonky` with the corresponding sub-features; `plonky` enables the full set).
#[cfg(any(
    feature = "plonky",
    feature = "plonky-keccak-air",
    feature = "plonky-lookup",
    feature = "plonky-uni-stark",
    feature = "plonky-batch-stark",
))]
pub use lib_q_plonky as plonky;

/// zk-STARK implementation
#[cfg(feature = "zkp")]
pub mod stark;

/// BabyBear / Poseidon2 zk-STARK config + membership prover/verifier (Arm B).
#[cfg(feature = "zkp")]
pub mod stark_baby_bear;

/// Phone-profile FRI parameters for the hiding BabyBear config (S1/S2 proofs).
#[cfg(feature = "zkp")]
pub mod stark_phone_profile;

/// AIR constraint systems of the privacy statements
#[cfg(feature = "zkp")]
pub mod air;

/// Wide-digest Poseidon-256 Merkle tree (Arm A membership)
#[cfg(feature = "zkp")]
pub mod merkle;

/// BabyBear / Poseidon2 wide-digest Merkle tree builder (Arm B analogue of `merkle`).
#[cfg(feature = "zkp")]
pub mod merkle_baby_bear;

#[cfg(feature = "zkp")]
pub mod wire;

/// Unlinkable set-membership proofs (`libq.zkfri.membership.v0`): Semaphore/Tornado
/// nullifier shape over the Poseidon-256 wide-digest Merkle tree. RED (membership freeze-gate).
#[cfg(feature = "zkp")]
pub mod membership;

#[cfg(all(test, feature = "zkp"))]
mod hiding_attack;

/// Anonymous credentials, blind issuance, proof of personhood and rate-limited tokens
/// (`libq.anon.v1`) over the Poseidon2-BabyBear narrow-trace STARKs. RED until reviewed.
#[cfg(feature = "anon")]
pub mod anon;

#[cfg(feature = "zkp")]
pub use lib_q_stark::{
    Proof as StarkProof, StarkConfig, StarkGenericConfig, check_constraints, prove, verify,
};
#[cfg(feature = "zkp")]
pub use lib_q_stark_air::Air;
#[cfg(feature = "zkp")]
use lib_q_stark_field::extension::Complex;
#[cfg(feature = "zkp")]
use lib_q_stark_mersenne31::Mersenne31;
#[cfg(feature = "zkp")]
use serde::{Deserialize, Serialize};

/// The field type used for ZKP operations
///
/// Uses `Complex<Mersenne31>` which provides TWO_ADICITY = 32, sufficient for
/// FRI protocol and efficient FFT operations.
#[cfg(feature = "zkp")]
pub type ZkpField = Complex<Mersenne31>;

/// Proof-specific parameters the verifier needs, serialized alongside the proof.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "zkp", derive(Serialize, Deserialize))]
pub enum ProofMetadata {
    /// No metadata
    #[default]
    None,
    /// Unlinkable set-membership proof metadata (`libq.zkfri.membership.v0`)
    UnlinkableMembership {
        /// Real Merkle path depth. The verifier authenticates this against the proof's actual
        /// STARK trace height so the declared depth cannot be relabelled (the depth-confusion
        /// guard; see `membership::verify_unlinkable_membership_with_config`).
        tree_depth: u8,
        /// Wide-digest width in field elements (5 for Poseidon-256)
        digest_width: u8,
    },
}

/// A serialized STARK proof with its metadata
#[derive(Debug, Clone)]
#[cfg_attr(feature = "zkp", derive(serde::Serialize, serde::Deserialize))]
pub struct ZkpProof {
    /// The proof data (serialized STARK proof)
    pub data: Vec<u8>,
    /// The proof type
    pub proof_type: ProofType,
    /// Security level
    pub security_level: u32,
    /// Proof-specific metadata (required for verification)
    pub metadata: ProofMetadata,
}

#[cfg(feature = "zkp")]
impl ZkpProof {
    /// Serialize a STARK proof into a ZkpProof with metadata
    pub fn from_stark_proof<C: StarkGenericConfig>(
        proof: &StarkProof<C>,
        metadata: ProofMetadata,
    ) -> Result<Self>
    where
        StarkProof<C>: Serialize,
    {
        let data = postcard::to_allocvec(proof).map_err(|_| lib_q_core::Error::InternalError {
            operation: "ZKP proof serialization".to_string(),
            details: "Failed to serialize STARK proof".to_string(),
        })?;
        Ok(Self {
            data,
            proof_type: ProofType::Stark,
            security_level: 1,
            metadata,
        })
    }

    /// Deserialize a ZkpProof into a STARK proof
    pub fn to_stark_proof<C: StarkGenericConfig>(&self) -> Result<StarkProof<C>>
    where
        StarkProof<C>: for<'de> Deserialize<'de>,
    {
        postcard::from_bytes(&self.data).map_err(|_| lib_q_core::Error::InternalError {
            operation: "ZKP proof deserialization".to_string(),
            details: "Failed to deserialize STARK proof".to_string(),
        })
    }

    /// The declared Merkle tree depth of a membership proof, `None` for other proofs.
    pub fn merkle_tree_depth(&self) -> Option<u8> {
        match &self.metadata {
            ProofMetadata::UnlinkableMembership { tree_depth, .. } => Some(*tree_depth),
            ProofMetadata::None => None,
        }
    }
}

/// Types of zero-knowledge proofs supported by lib-Q
///
/// No zero-knowledge proof system is NIST-approved or NIST-standardized -- NIST has not
/// standardized any ZK proof system, PQC or otherwise. Only hash-based, transparent-setup
/// proof systems (believed post-quantum secure because they rely on collision-resistant
/// hashing rather than number-theoretic assumptions) are included here. Classical
/// pairing/discrete-log-based schemes (SNARKs, Bulletproofs) are intentionally excluded
/// because those assumptions are broken by a quantum computer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "zkp", derive(serde::Serialize, serde::Deserialize))]
pub enum ProofType {
    /// zk-STARK proof (transparent setup, post-quantum assumptions)
    Stark,
}
