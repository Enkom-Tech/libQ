//! Signed roots: the issuer authenticates `(issuer_id, epoch, root)` with ML-DSA-65 (FIPS 204),
//! verified outside the circuit.
//!
//! The to-be-signed bytes are
//! `"libq.anon.v1.root" ‖ issuer_id(32) ‖ purpose(1) ‖ epoch(u64 LE) ‖ depth ‖ root`
//! (the [`Purpose`] says what kind of tree the root commits to; every verifier requires its own,
//! so a registry root cannot be replayed as a credential or token root even under one key.
//! One key per purpose is still recommended)
//! and the ML-DSA context string is `libq.anon.v1.signed-root`, so a root signature cannot be
//! replayed as any other signed object. `issuer_id` is derived from the public key
//! ([`IssuerPublicKey::id`]), so a verifier holding the wrong key fails on the id before the
//! signature is even checked.

use alloc::vec::Vec;

use digest::{ExtendableOutput, Update, XofReader};
use lib_q_ml_dsa::Zeroizing;
use lib_q_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use lib_q_sha3::CShake256;

use super::{AnonError, PublicRoot, ROOT_BYTES, Result};

/// ML-DSA-65 public key bytes.
pub const PK_BYTES: usize = 1952;
/// ML-DSA-65 signature bytes.
pub const SIG_BYTES: usize = 3309;
/// Issuer id bytes.
pub const ID_BYTES: usize = 32;
/// Bytes of a serialized [`SignedRoot`]: `id(32) ‖ purpose(1) ‖ epoch(8) ‖ root(37) ‖
/// signature(3309)` = 3387.
pub const SIGNED_ROOT_BYTES: usize = ID_BYTES + 1 + 8 + ROOT_BYTES + SIG_BYTES;

/// What a signed root's tree contains. Part of the signed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    /// Attested credential tree (leaves inserted by [`super::Issuer::issue`]).
    Credential = 1,
    /// Blind-issued credential tree (leaves inserted by `issue_blind`; attributes are
    /// holder-chosen within the issuance policy).
    BlindCredential = 2,
    /// Rate-limited token tree.
    Token = 3,
    /// Personhood registry.
    Registry = 4,
}

impl Purpose {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Credential),
            2 => Ok(Self::BlindCredential),
            3 => Ok(Self::Token),
            4 => Ok(Self::Registry),
            _ => Err(AnonError::Wire("unknown root purpose")),
        }
    }
}

const TBS_TAG: &[u8] = b"libq.anon.v1.root";
const SIG_CONTEXT: &[u8] = b"libq.anon.v1.signed-root";

/// The issuer's ML-DSA-65 signing key pair. Keep it offline-ish: it only signs roots.
pub struct IssuerKey {
    keypair: ml_dsa_65::MLDSA65KeyPair,
}

impl core::fmt::Debug for IssuerKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("IssuerKey(<secret>)")
    }
}

/// The issuer's ML-DSA-65 public key, distributed to verifiers out of band.
#[derive(Clone)]
pub struct IssuerPublicKey(MLDSA65VerificationKey);

impl PartialEq for IssuerPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref() == other.0.as_ref()
    }
}

impl Eq for IssuerPublicKey {}

impl core::fmt::Debug for IssuerPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IssuerPublicKey({:02x?}..)", &self.0.as_ref()[..4])
    }
}

impl IssuerKey {
    /// Generate a key from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        lib_q_random::fill_entropy(seed.as_mut()).map_err(|_| AnonError::Entropy)?;
        Ok(Self::from_seed(&seed))
    }

    /// Deterministic key from a 32-byte seed (FIPS 204 `ξ`).
    pub fn from_seed(seed: &Zeroizing<[u8; 32]>) -> Self {
        Self {
            keypair: ml_dsa_65::generate_key_pair_from_seed(seed),
        }
    }

    /// The public key.
    pub fn public(&self) -> IssuerPublicKey {
        IssuerPublicKey(self.keypair.verification_key.clone())
    }

    /// Sign `(public.id(), purpose, epoch, root)`.
    pub fn sign_root(&self, purpose: Purpose, epoch: u64, root: &PublicRoot) -> Result<SignedRoot> {
        let mut rnd = [0u8; 32];
        lib_q_random::fill_entropy(&mut rnd).map_err(|_| AnonError::Entropy)?;
        self.sign_root_with_randomness(purpose, epoch, root, rnd)
    }

    /// [`Self::sign_root`] with explicit signing randomness (known-answer tests).
    pub fn sign_root_with_randomness(
        &self,
        purpose: Purpose,
        epoch: u64,
        root: &PublicRoot,
        randomness: [u8; 32],
    ) -> Result<SignedRoot> {
        let issuer_id = self.public().id();
        let tbs = tbs(&issuer_id, purpose, epoch, root);
        let sig = ml_dsa_65::sign(&self.keypair.signing_key, &tbs, SIG_CONTEXT, randomness)
            .map_err(|_| AnonError::Prover("ML-DSA signing failed".into()))?;
        Ok(SignedRoot {
            issuer_id,
            purpose,
            epoch,
            root: *root,
            signature: *sig.as_ref(),
        })
    }
}

impl IssuerPublicKey {
    /// `id = cSHAKE256(pk, "libq.anon.v1.issuer-id")[..32]`.
    pub fn id(&self) -> [u8; ID_BYTES] {
        let mut h = CShake256::new_with_function_name(&[], b"libq.anon.v1.issuer-id");
        h.update(self.0.as_ref());
        let mut out = [0u8; ID_BYTES];
        h.finalize_xof().read(&mut out);
        out
    }

    /// Raw key bytes.
    pub fn to_bytes(&self) -> [u8; PK_BYTES] {
        *self.0.as_ref()
    }

    /// Decode raw key bytes (exact length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; PK_BYTES] = bytes
            .try_into()
            .map_err(|_| AnonError::Wire("wrong public key length"))?;
        Ok(Self(MLDSA65VerificationKey::new(arr)))
    }
}

fn tbs(issuer_id: &[u8; ID_BYTES], purpose: Purpose, epoch: u64, root: &PublicRoot) -> Vec<u8> {
    let mut m = Vec::with_capacity(TBS_TAG.len() + ID_BYTES + 1 + 8 + ROOT_BYTES);
    m.extend_from_slice(TBS_TAG);
    m.extend_from_slice(issuer_id);
    m.push(purpose as u8);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&root.to_bytes());
    m
}

/// A root with its issuer id, epoch and ML-DSA-65 signature.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRoot {
    /// Id of the issuing key.
    pub issuer_id: [u8; ID_BYTES],
    /// What the tree contains.
    pub purpose: Purpose,
    /// Publication epoch (caller-defined unit, monotone per issuer).
    pub epoch: u64,
    /// The signed root.
    pub root: PublicRoot,
    /// ML-DSA-65 signature over the to-be-signed bytes.
    pub signature: [u8; SIG_BYTES],
}

impl core::fmt::Debug for SignedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignedRoot")
            .field("epoch", &self.epoch)
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

/// Caller policy for how old a signed root may be: accepted iff
/// `epoch <= now_epoch && now_epoch - epoch <= max_age`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    /// The verifier's current epoch.
    pub now_epoch: u64,
    /// Largest accepted age in epochs (`0` = current epoch only).
    pub max_age: u64,
}

impl SignedRoot {
    /// Verify the purpose, the signature under `key` and the freshness window; returns the
    /// authenticated root.
    pub fn verify(
        &self,
        key: &IssuerPublicKey,
        freshness: &Freshness,
        expected: Purpose,
    ) -> Result<PublicRoot> {
        if self.issuer_id != key.id() || self.purpose != expected {
            return Err(AnonError::Rejected);
        }
        let depth = usize::from(self.root.depth);
        if depth == 0 || depth > super::MAX_DEPTH {
            return Err(AnonError::Rejected);
        }
        let sig = MLDSA65Signature::new(self.signature);
        ml_dsa_65::verify(
            &key.0,
            &tbs(&self.issuer_id, self.purpose, self.epoch, &self.root),
            SIG_CONTEXT,
            &sig,
        )
        .map_err(|_| AnonError::Rejected)?;
        if self.epoch > freshness.now_epoch || freshness.now_epoch - self.epoch > freshness.max_age
        {
            return Err(AnonError::Rejected);
        }
        Ok(self.root)
    }

    /// Canonical bytes: `issuer_id ‖ purpose(1) ‖ epoch(u64 LE) ‖ root(37) ‖ signature(3309)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNED_ROOT_BYTES);
        out.extend_from_slice(&self.issuer_id);
        out.push(self.purpose as u8);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.root.to_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode, rejecting any other length and non-canonical roots.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SIGNED_ROOT_BYTES {
            return Err(AnonError::Wire("wrong signed-root length"));
        }
        let mut issuer_id = [0u8; ID_BYTES];
        issuer_id.copy_from_slice(&bytes[..ID_BYTES]);
        let purpose = Purpose::from_byte(bytes[ID_BYTES])?;
        let o = ID_BYTES + 1;
        let mut e = [0u8; 8];
        e.copy_from_slice(&bytes[o..o + 8]);
        let root = PublicRoot::from_bytes(&bytes[o + 8..o + 8 + ROOT_BYTES])?;
        let mut signature = [0u8; SIG_BYTES];
        signature.copy_from_slice(&bytes[o + 8 + ROOT_BYTES..]);
        Ok(Self {
            issuer_id,
            purpose,
            epoch: u64::from_le_bytes(e),
            root,
            signature,
        })
    }
}
