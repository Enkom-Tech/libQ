use ::signature::rand_core::TryCryptoRng;
use ::signature::{
    Error, KeypairRef, MultipartSigner, RandomizedMultipartSigner, RandomizedSigner, Signer,
};
use hybrid_array::{Array, ArraySize};
use pkcs8::der::AnyRef;
use pkcs8::spki::{
    AlgorithmIdentifier, AssociatedAlgorithmIdentifier, SignatureAlgorithmIdentifier,
};
#[cfg(feature = "alloc")]
use pkcs8::{
    EncodePrivateKey,
    der::{self, asn1::OctetStringRef},
};
use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use typenum::{U, U16, U24, U32, Unsigned};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::address::{ForsTree, WotsHash};
use crate::signature_encoding::Signature;
use crate::util::{array_u8_try_from_exact, split_digest};
use crate::verifying_key::VerifyingKey;
use crate::{ParameterSet, PkSeed, Shake, VerifyingKeyLen};

// NewTypes for ensuring hash argument order correctness
/// Secret key seed for SLH-DSA
#[derive(Clone)]
pub struct SkSeed<N: ArraySize>(pub(crate) Array<u8, N>);

/// Never prints the secret.
impl<N: ArraySize> core::fmt::Debug for SkSeed<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SkSeed").finish_non_exhaustive()
    }
}

// Hand-written (not `#[derive(PartialEq)]`) so equality on this secret seed is constant-time:
// derived `PartialEq` on a byte array is `memcmp`-backed and short-circuits on the first
// differing byte, which is a timing oracle on secret key material.
impl<N: ArraySize> ConstantTimeEq for SkSeed<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}
impl<N: ArraySize> PartialEq for SkSeed<N> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl<N: ArraySize> Eq for SkSeed<N> {}

impl<N: ArraySize> AsRef<[u8]> for SkSeed<N> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<N: ArraySize> From<&[u8]> for SkSeed<N> {
    /// Panics if `slice` length differs from the secret key seed size `N`.
    fn from(slice: &[u8]) -> Self {
        Self(array_u8_try_from_exact(slice).expect("slice length must equal secret key seed size"))
    }
}
impl<N: ArraySize> SkSeed<N> {
    pub(crate) fn new<R: CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = Array::<u8, N>::default();
        rng.fill_bytes(bytes.as_mut_slice());
        Self(bytes)
    }
}

/// Secret key PRF for SLH-DSA
#[derive(Clone)]
pub struct SkPrf<N: ArraySize>(pub(crate) Array<u8, N>);

/// Never prints the secret.
impl<N: ArraySize> core::fmt::Debug for SkPrf<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SkPrf").finish_non_exhaustive()
    }
}

// Hand-written (not `#[derive(PartialEq)]`) so equality on this secret PRF key is
// constant-time: derived `PartialEq` on a byte array is `memcmp`-backed and short-circuits on
// the first differing byte, which is a timing oracle on secret key material.
impl<N: ArraySize> ConstantTimeEq for SkPrf<N> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}
impl<N: ArraySize> PartialEq for SkPrf<N> {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl<N: ArraySize> Eq for SkPrf<N> {}

impl<N: ArraySize> AsRef<[u8]> for SkPrf<N> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl<N: ArraySize> From<&[u8]> for SkPrf<N> {
    /// Panics if `slice` length differs from the secret PRF key size `N`.
    fn from(slice: &[u8]) -> Self {
        Self(array_u8_try_from_exact(slice).expect("slice length must equal secret PRF key size"))
    }
}
impl<N: ArraySize> SkPrf<N> {
    pub(crate) fn new<R: CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = Array::<u8, N>::default();
        rng.fill_bytes(bytes.as_mut_slice());
        Self(bytes)
    }
}

/// A SLH-DSA signing key for a specific parameter set
///
/// This struct provides the ability to sign messages using the SLH-DSA algorithm
/// with a fixed parameter set. The key contains sensitive cryptographic material
/// and is automatically zeroized when dropped.
///
/// # Security
///
/// The signing key contains sensitive cryptographic material and is automatically
/// zeroized when dropped. Never expose the raw key material.
///
/// # Performance Characteristics
///
/// Signing performance varies by parameter set:
/// - **128-bit security**: ~1-2ms per signature
/// - **192-bit security**: ~2-4ms per signature  
/// - **256-bit security**: ~4-8ms per signature
///
/// # Example: Basic Usage
///
/// ```rust
/// use lib_q_random::new_secure_rng;
/// use lib_q_slh_dsa::{
///     Shake128f,
///     SigningKey,
/// };
/// use signature::*;
///
/// let mut rng = new_secure_rng().expect("Failed to create RNG");
/// let sk = SigningKey::<Shake128f>::new(&mut rng);
/// let vk = sk.verifying_key();
///
/// let message = b"Hello, SLH-DSA!";
/// let sig = sk.sign_with_rng(&mut rng, message);
/// assert!(vk.verify(message, &sig).is_ok());
/// ```
///
/// # Example: Multiple Messages
///
/// ```rust
/// use lib_q_random::new_secure_rng;
/// use lib_q_slh_dsa::{
///     Shake128f,
///     SigningKey,
/// };
/// use signature::*;
///
/// let mut rng = new_secure_rng().expect("Failed to create RNG");
/// let sk = SigningKey::<Shake128f>::new(&mut rng);
/// let vk = sk.verifying_key();
///
/// let messages: &[&[u8]] =
///     &[b"First message", b"Second message", b"Third message"];
///
/// for message in messages {
///     let sig = sk.sign_with_rng(&mut rng, message);
///     assert!(vk.verify(message, &sig).is_ok());
/// }
/// ```
///
/// # Example: `no_std` Environment
///
/// ```rust,no_run
/// use lib_q_slh_dsa::{
///     Shake128f,
///     SigningKey,
/// };
/// use signature::*;
///
/// // In no_std environments, you must provide randomness externally
/// let key_randomness = [0u8; 48]; // 3 * 16 bytes for Shake128f
/// let signing_randomness = [0u8; 16]; // 16 bytes for signing
///
/// let sk = SigningKey::<Shake128f>::try_from(&key_randomness[..])
///     .expect("Invalid key randomness");
/// let vk = sk.verifying_key();
///
/// let message = b"Hello, no_std SLH-DSA!";
/// // Note: In real no_std environments, you'd need to provide your own RNG
/// // let mut rng = YourCustomRng::new(&signing_randomness);
/// // let sig = sk.sign_with_rng(&mut rng, message).expect("Signing failed");
/// // assert!(vk.verify(message, &sig).is_ok());
/// ```
#[derive(Clone, Debug)]
pub struct SigningKey<P: ParameterSet> {
    pub(crate) sk_seed: SkSeed<P::N>,
    pub(crate) sk_prf: SkPrf<P::N>,
    pub(crate) verifying_key: VerifyingKey<P>,
}

// Hand-written to avoid the `derive` adding a spurious `P: PartialEq/Eq` bound; the hash
// suite `P` is not `Eq`, but the key material is.
//
// Also constant-time on the secret fields: `sk_seed`/`sk_prf` are compared via `ConstantTimeEq`
// and folded with `&` (not `&&`), so the comparison neither short-circuits on `sk_seed` nor
// skips `sk_prf` when `sk_seed` already differs. `verifying_key` is public key material, so it
// is compared with ordinary `==`.
impl<P: ParameterSet> ConstantTimeEq for SigningKey<P> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.sk_seed.ct_eq(&other.sk_seed) & self.sk_prf.ct_eq(&other.sk_prf)
    }
}
impl<P: ParameterSet> PartialEq for SigningKey<P> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other)) && self.verifying_key == other.verifying_key
    }
}
impl<P: ParameterSet> Eq for SigningKey<P> {}

impl<P: ParameterSet> Drop for SigningKey<P> {
    fn drop(&mut self) {
        self.sk_seed.0.zeroize();
        self.sk_prf.0.zeroize();
    }
}

impl<P: ParameterSet> ZeroizeOnDrop for SigningKey<P> {}

/// A trait specifying the length of a serialized signing key for a given parameter set
pub trait SigningKeyLen: VerifyingKeyLen {
    /// The length of the serialized signing key in bytes
    type SkLen: ArraySize;
}

impl<P: ParameterSet> SigningKey<P> {
    /// Create a new `SigningKey` from a cryptographic random number generator
    ///
    /// This method generates a new signing key using cryptographically secure
    /// randomness. The key generation follows the SLH-DSA specification in
    /// NIST FIPS-205.
    ///
    /// # Arguments
    ///
    /// * `rng` - A cryptographically secure random number generator
    ///
    /// # Returns
    ///
    /// A new `SigningKey` instance with associated verifying key
    ///
    /// # Example
    ///
    /// ```rust
    /// use lib_q_random::new_secure_rng;
    /// use lib_q_slh_dsa::{
    ///     Shake128f,
    ///     SigningKey,
    /// };
    /// use signature::*;
    ///
    /// let mut rng = new_secure_rng().expect("Failed to create RNG");
    /// let sk = SigningKey::<Shake128f>::new(&mut rng);
    /// let vk = sk.verifying_key();
    /// ```
    ///
    /// # Security Considerations
    ///
    /// - The RNG must be cryptographically secure
    /// - Never reuse randomness between key generations
    /// - The generated key is automatically zeroized when dropped
    pub fn new<R: CryptoRng>(rng: &mut R) -> Self {
        let sk_seed = SkSeed::new(rng);
        let sk_prf = SkPrf::new(rng);
        let pk_seed = PkSeed::new(rng);
        Self::from_seed(sk_seed, sk_prf, pk_seed)
    }

    fn from_seed(sk_seed: SkSeed<P::N>, sk_prf: SkPrf<P::N>, pk_seed: PkSeed<P::N>) -> Self {
        let mut adrs = WotsHash::default();
        adrs.layer_adrs.set(P::D::U32 - 1);

        let hasher = P::new_from_pk_seed(&pk_seed);
        let pk_root = P::xmss_node(&hasher, &sk_seed, 0, P::HPrime::U32, &adrs);
        let verifying_key = VerifyingKey { pk_seed, pk_root };
        SigningKey {
            sk_seed,
            sk_prf,
            verifying_key,
        }
    }

    #[doc(hidden)]
    #[allow(clippy::must_use_candidate)]
    /// Construct a new SigningKey from pre-chosen seeds.
    /// Implements [slh_keygen_internal] as defined in FIPS-205.
    /// Published for KAT validation purposes but not intended for general use.
    /// All three seeds must be P::N length slices, panics otherwise.
    pub fn slh_keygen_internal(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Self {
        let sk_seed = SkSeed::from(sk_seed);
        let sk_prf = SkPrf::from(sk_prf);
        let pk_seed = PkSeed::from(pk_seed);
        Self::from_seed(sk_seed, sk_prf, pk_seed)
    }

    #[doc(hidden)]
    /// Sign a message with a pre-chosen randomizer.
    /// Implements [slh_sign_internal] as defined in FIPS-205.
    /// Published for KAT validation purposes but not intended for general use.
    /// opt_rand must be a P::N length slice, panics otherwise.
    pub fn slh_sign_internal(&self, msg: &[&[u8]], opt_rand: Option<&[u8]>) -> Signature<P> {
        self.raw_slh_sign_internal(&[msg], opt_rand)
    }

    fn raw_slh_sign_internal(&self, msg: &[&[&[u8]]], opt_rand: Option<&[u8]>) -> Signature<P> {
        let rand = opt_rand
            .unwrap_or(&self.verifying_key.pk_seed.0)
            .try_into()
            .unwrap();

        let sk_seed = &self.sk_seed;
        let pk_seed = &self.verifying_key.pk_seed;
        let hasher = P::new_from_pk_seed(pk_seed);

        let randomizer = hasher.prf_msg(&self.sk_prf, rand, msg);

        let digest = hasher.h_msg(&randomizer, &self.verifying_key.pk_root, msg);
        let (md, idx_tree, idx_leaf) = split_digest::<P>(&digest);
        let adrs = ForsTree::new(idx_tree, idx_leaf);
        let fors_sig = P::fors_sign(&hasher, md, sk_seed, &adrs);

        let fors_pk = P::fors_pk_from_sig(&hasher, &fors_sig, md, &adrs);
        let ht_sig = P::ht_sign(&hasher, &fors_pk, sk_seed, idx_tree, idx_leaf);

        Signature {
            randomizer,
            fors_sig,
            ht_sig,
        }
    }

    /// Implements [slh-sign] as defined in FIPS-205, using a context string.
    /// Context strings must be 255 bytes or less.
    /// # Errors
    /// Returns an error if the context string is too long.
    pub fn try_sign_with_context(
        &self,
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8]>,
    ) -> Result<Signature<P>, Error> {
        self.raw_try_sign_with_context(&[msg], ctx, opt_rand)
    }

    fn raw_try_sign_with_context(
        &self,
        msg: &[&[u8]],
        ctx: &[u8],
        opt_rand: Option<&[u8]>,
    ) -> Result<Signature<P>, Error> {
        let ctx_len = u8::try_from(ctx.len()).map_err(|_| Error::new())?;
        let ctx_len_bytes = ctx_len.to_be_bytes();

        let ctx_msg = [&[&[0], &ctx_len_bytes, ctx], msg];
        Ok(self.raw_slh_sign_internal(&ctx_msg, opt_rand))
    }

    /// Serialize the signing key to a new stack-allocated array
    ///
    /// This clones the underlying fields. The returned buffer is wrapped in
    /// `zeroize::Zeroizing` so secret key material is cleared from the stack when the
    /// value is dropped.
    pub fn to_bytes(&self) -> Zeroizing<Array<u8, P::SkLen>> {
        let mut bytes = Zeroizing::new(Array::<u8, P::SkLen>::default());
        bytes[..P::N::USIZE].copy_from_slice(&self.sk_seed.0);
        bytes[P::N::USIZE..2 * P::N::USIZE].copy_from_slice(&self.sk_prf.0);
        bytes[2 * P::N::USIZE..].copy_from_slice(&self.verifying_key.to_bytes());
        bytes
    }

    /// Serialize the signing key to a new heap-allocated vector
    ///
    /// Like [`Self::to_bytes`], the returned `zeroize::Zeroizing` vector clears key
    /// material on drop.
    #[cfg(feature = "alloc")]
    pub fn to_vec(&self) -> Zeroizing<alloc::vec::Vec<u8>>
    where
        P: VerifyingKeyLen,
    {
        Zeroizing::new(alloc::vec::Vec::from(self.to_bytes().as_slice()))
    }
}

impl<P: ParameterSet> TryFrom<&[u8]> for SigningKey<P> {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != P::SkLen::USIZE {
            return Err(Error::new());
        }

        let (sk_seed_bytes, rest) = bytes.split_at(P::N::USIZE);
        let (sk_prf_bytes, verifying_key_bytes) = rest.split_at(P::N::USIZE);
        let verifying_key = VerifyingKey::try_from(verifying_key_bytes)?;

        Ok(SigningKey {
            sk_seed: SkSeed::from(sk_seed_bytes),
            sk_prf: SkPrf::from(sk_prf_bytes),
            verifying_key,
        })
    }
}

impl<P: ParameterSet> Signer<Signature<P>> for SigningKey<P> {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature<P>, Error> {
        self.try_multipart_sign(&[msg])
    }
}

impl<P: ParameterSet> MultipartSigner<Signature<P>> for SigningKey<P> {
    fn try_multipart_sign(&self, msg: &[&[u8]]) -> Result<Signature<P>, Error> {
        self.raw_try_sign_with_context(msg, &[], None)
    }
}

impl<P: ParameterSet> RandomizedSigner<Signature<P>> for SigningKey<P> {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Signature<P>, signature::Error> {
        self.try_multipart_sign_with_rng(rng, &[msg])
    }
}

impl<P: ParameterSet> RandomizedMultipartSigner<Signature<P>> for SigningKey<P> {
    fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[&[u8]],
    ) -> Result<Signature<P>, Error> {
        let mut randomizer = Array::<u8, P::N>::default();
        rng.try_fill_bytes(randomizer.as_mut_slice())
            .map_err(|_| signature::Error::new())?;
        self.raw_try_sign_with_context(msg, &[], Some(&randomizer))
    }
}

impl<P: ParameterSet> AsRef<VerifyingKey<P>> for SigningKey<P> {
    fn as_ref(&self) -> &VerifyingKey<P> {
        &self.verifying_key
    }
}

impl<P: ParameterSet> KeypairRef for SigningKey<P> {
    type VerifyingKey = VerifyingKey<P>;
}

impl<P> TryFrom<pkcs8::PrivateKeyInfoRef<'_>> for SigningKey<P>
where
    P: ParameterSet,
{
    type Error = pkcs8::Error;

    fn try_from(private_key_info: pkcs8::PrivateKeyInfoRef<'_>) -> pkcs8::Result<Self> {
        private_key_info
            .algorithm
            .assert_algorithm_oid(P::ALGORITHM_OID)?;

        Self::try_from(private_key_info.private_key.as_bytes())
            .map_err(|_| pkcs8::Error::from(pkcs8::KeyError::Invalid))
    }
}

#[cfg(feature = "alloc")]
impl<P> EncodePrivateKey for SigningKey<P>
where
    P: ParameterSet,
{
    fn to_pkcs8_der(&self) -> pkcs8::Result<der::SecretDocument> {
        let algorithm_identifier = pkcs8::AlgorithmIdentifierRef {
            oid: P::ALGORITHM_OID,
            parameters: None,
        };

        let private_key = self.to_bytes();
        let pkcs8_key = pkcs8::PrivateKeyInfoRef::new(
            algorithm_identifier,
            OctetStringRef::new(private_key.as_slice())?,
        );
        Ok(der::SecretDocument::encode_msg(&pkcs8_key)?)
    }
}

impl<P: ParameterSet> SignatureAlgorithmIdentifier for SigningKey<P> {
    type Params = AnyRef<'static>;

    const SIGNATURE_ALGORITHM_IDENTIFIER: AlgorithmIdentifier<Self::Params> =
        Signature::<P>::ALGORITHM_IDENTIFIER;
}

impl<M> SigningKeyLen for Shake<U16, M> {
    type SkLen = U<{ 4 * 16 }>;
}
impl<M> SigningKeyLen for Shake<U24, M> {
    type SkLen = U<{ 4 * 24 }>;
}
impl<M> SigningKeyLen for Shake<U32, M> {
    type SkLen = U<{ 4 * 32 }>;
}

#[cfg(test)]
mod tests {
    use lib_q_random::new_secure_rng;

    use crate::util::macros::test_parameter_sets;
    use crate::{ParameterSet, SigningKey};

    fn test_serialize_deserialize<P: ParameterSet>() {
        let mut rng = new_secure_rng().expect("Failed to create secure RNG");
        let sk = SigningKey::<P>::new(&mut rng);
        let bytes = sk.to_bytes();
        let sk2 = SigningKey::<P>::try_from(bytes.as_slice()).unwrap();
        assert_eq!(sk, sk2);
    }
    test_parameter_sets!(test_serialize_deserialize);

    #[cfg(feature = "alloc")]
    fn test_serialize_deserialize_vec<P: ParameterSet>() {
        let mut rng = new_secure_rng().expect("Failed to create secure RNG");
        let sk = SigningKey::<P>::new(&mut rng);
        let vec = sk.to_vec();
        let sk2 = SigningKey::<P>::try_from(vec.as_slice()).unwrap();
        assert_eq!(sk, sk2);
    }
    #[cfg(feature = "alloc")]
    test_parameter_sets!(test_serialize_deserialize_vec);

    fn test_documentation_example_basic_usage<P: ParameterSet>() {
        use lib_q_random::new_secure_rng;
        use signature::*;

        use crate::SigningKey;

        let mut rng = new_secure_rng().expect("Failed to create RNG");
        let sk = SigningKey::<P>::new(&mut rng);
        let vk = sk.verifying_key();

        let message = b"Hello, SLH-DSA!";
        let sig = sk.sign_with_rng(&mut rng, message);
        assert!(vk.verify(message, &sig).is_ok());
    }
    test_parameter_sets!(test_documentation_example_basic_usage);

    fn test_documentation_example_multiple_messages<P: ParameterSet>() {
        use lib_q_random::new_secure_rng;
        use signature::*;

        use crate::SigningKey;

        let mut rng = new_secure_rng().expect("Failed to create RNG");
        let sk = SigningKey::<P>::new(&mut rng);
        let vk = sk.verifying_key();

        let messages: &[&[u8]] = &[b"First message", b"Second message", b"Third message"];

        for message in messages {
            let sig = sk.sign_with_rng(&mut rng, message);
            assert!(vk.verify(message, &sig).is_ok());
        }
    }
    test_parameter_sets!(test_documentation_example_multiple_messages);

    fn test_documentation_example_new_method<P: ParameterSet>() {
        use lib_q_random::new_secure_rng;
        use signature::Keypair;

        use crate::SigningKey;

        let mut rng = new_secure_rng().expect("Failed to create RNG");
        let sk = SigningKey::<P>::new(&mut rng);
        let vk = sk.verifying_key();

        // Verify the key was created successfully
        assert_eq!(sk.verifying_key(), vk);
    }
    test_parameter_sets!(test_documentation_example_new_method);

    #[test]
    fn test_deserialize_fail_on_incorrect_length() {
        let mut rng = new_secure_rng().expect("Failed to create secure RNG");
        let sk = SigningKey::<Shake128f>::new(&mut rng);
        let bytes = sk.to_bytes();
        let incorrect_bytes = &bytes[..bytes.len() - 1];
        assert!(SigningKey::<Shake128f>::try_from(incorrect_bytes).is_err());
    }

    #[test]
    #[should_panic(expected = "slice length must equal secret key seed size")]
    fn slh_keygen_internal_panics_on_wrong_length_seed() {
        let short = [0u8; 15]; // Shake128f wants 16
        let ok = [0u8; 16];
        let _ = SigningKey::<Shake128f>::slh_keygen_internal(&short, &ok, &ok);
    }

    // --- F2 constant-time-equality regression tests -------------------------------------------
    //
    // These prove the CODE SHAPE (the type implements `ConstantTimeEq` and `PartialEq` is
    // defined in terms of it), not timing: wall-clock timing is not reliably measurable in a
    // unit test, which is why a timing-based test was deliberately not written here.

    /// Compile-time assertion that `T` implements `subtle::ConstantTimeEq`. Fails to compile
    /// (not a runtime failure) if the bound is not satisfied.
    fn assert_impls_constant_time_eq<T: subtle::ConstantTimeEq>() {}

    #[test]
    fn sk_seed_sk_prf_signing_key_implement_constant_time_eq() {
        assert_impls_constant_time_eq::<super::SkSeed<hybrid_array::typenum::U16>>();
        assert_impls_constant_time_eq::<super::SkPrf<hybrid_array::typenum::U16>>();
        assert_impls_constant_time_eq::<SigningKey<Shake128f>>();
    }

    #[test]
    fn signing_key_partial_eq_delegates_to_ct_eq() {
        use subtle::ConstantTimeEq;

        let mut rng = new_secure_rng().expect("Failed to create secure RNG");
        let sk_a = SigningKey::<Shake128f>::new(&mut rng);
        let sk_b = SigningKey::<Shake128f>::new(&mut rng);

        // `==` and `ct_eq` must agree in both directions (reflexive true, distinct false), i.e.
        // `PartialEq::eq` is exactly `bool::from(self.ct_eq(other) & ...)`, not an independent
        // (and potentially short-circuiting) implementation.
        assert_eq!(sk_a == sk_a, bool::from(sk_a.ct_eq(&sk_a)));
        assert_eq!(sk_a == sk_b, bool::from(sk_a.ct_eq(&sk_b)));
        assert_eq!(sk_a, sk_a);
        assert_ne!(sk_a, sk_b);
    }

    #[test]
    fn fors_mt_sig_implements_constant_time_eq() {
        assert_impls_constant_time_eq::<crate::fors::ForsMTSig<Shake128f>>();
    }
}

#[cfg(test)]
mod debug_redaction {
    extern crate std;

    use hybrid_array::typenum::U16;

    use super::*;

    #[test]
    fn debug_prints_no_secret() {
        assert_eq!(
            std::format!("{:?}", SkSeed::<U16>(Array::default())),
            "SkSeed { .. }"
        );
        assert_eq!(
            std::format!("{:?}", SkPrf::<U16>(Array::default())),
            "SkPrf { .. }"
        );
    }
}
