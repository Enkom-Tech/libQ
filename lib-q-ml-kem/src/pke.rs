use hybrid_array::typenum::{U1, Unsigned};
use zeroize::Zeroize;

use crate::algebra::{NttMatrix, NttVector, Polynomial, PolynomialVector};
use crate::compress::Compress;
use crate::crypto::{G, PRF};
use crate::encode::Encode;
use crate::param::{EncodedCiphertext, EncodedDecryptionKey, EncodedEncryptionKey, PkeParams};
use crate::util::B32;

/// A `DecryptionKey` provides the ability to generate a new key pair, and decrypt an
/// encrypted value.
#[derive(Clone, Default, PartialEq)]
pub struct DecryptionKey<P>
where
    P: PkeParams,
{
    s_hat: NttVector<P::K>,
}

/// Never prints the secret.
impl<P> core::fmt::Debug for DecryptionKey<P>
where
    P: PkeParams,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptionKey").finish_non_exhaustive()
    }
}

impl<P> Zeroize for DecryptionKey<P>
where
    P: PkeParams,
{
    fn zeroize(&mut self) {
        self.s_hat.zeroize();
    }
}

#[cfg(all(test, feature = "hardened"))]
impl<P> DecryptionKey<P>
where
    P: PkeParams,
{
    pub(crate) fn test_s_hat(&self) -> &crate::algebra::NttVector<P::K> {
        &self.s_hat
    }
}

impl<P> DecryptionKey<P>
where
    P: PkeParams,
{
    /// Generate a new random decryption key according to the `K-PKE.KeyGen` procedure.
    // Algorithm 12. K-PKE.KeyGen()
    pub fn generate(d: &B32) -> (Self, EncryptionKey<P>) {
        // Generate random seeds
        let k = P::K::U8;
        let (rho, mut sigma) = G(&[&d[..], &[k]]);

        // Sample pseudo-random matrix and vectors
        let A_hat: NttMatrix<P::K> = NttMatrix::sample_uniform(&rho, false);
        let mut s: PolynomialVector<P::K> = PolynomialVector::sample_cbd::<P::Eta1>(&sigma, 0);
        let mut e: PolynomialVector<P::K> =
            PolynomialVector::sample_cbd::<P::Eta1>(&sigma, P::K::U8);
        sigma.zeroize();

        // NTT the vectors
        let s_hat = s.ntt();
        let mut e_hat = e.ntt();
        s.zeroize();
        e.zeroize();

        // Compute the public value
        let mut As = &A_hat * &s_hat;
        let t_hat = &As + &e_hat;
        As.zeroize();
        e_hat.zeroize();

        // Assemble the keys
        let dk = DecryptionKey { s_hat };
        let ek = EncryptionKey { t_hat, rho };
        (dk, ek)
    }

    /// Decrypt ciphertext to obtain the encrypted value, according to the K-PKE.Decrypt procedure.
    // Algorithm 14. kK-PKE.Decrypt(dk_PKE, c)
    pub fn decrypt(&self, ciphertext: &EncodedCiphertext<P>) -> B32 {
        let (c1, c2) = P::split_ct(ciphertext);

        let mut u: PolynomialVector<P::K> = Encode::<P::Du>::decode(c1);
        u.decompress::<P::Du>();

        let mut v: Polynomial = Encode::<P::Dv>::decode(c2);
        v.decompress::<P::Dv>();

        let u_hat = u.ntt();
        // Products of the secret key get a name so that they can be wiped.
        #[cfg(feature = "hardened")]
        let mut sTu_hat = {
            let mut rng = crate::masking::OsRngFill;
            crate::masking::ntt_vector_dot_masked(&self.s_hat, &u_hat, &mut rng)
        };
        #[cfg(not(feature = "hardened"))]
        let mut sTu_hat = &self.s_hat * &u_hat;
        let mut sTu = sTu_hat.ntt_inverse();
        sTu_hat.zeroize();
        let mut w = &v - &sTu;
        let message = Encode::<U1>::encode(w.compress::<U1>());
        sTu.zeroize();
        w.zeroize();
        message
    }

    /// Represent this decryption key as a byte array `(s_hat)`
    pub fn as_bytes(&self) -> EncodedDecryptionKey<P> {
        P::encode_u12(&self.s_hat)
    }

    /// Parse an decryption key from a byte array `(s_hat)`
    pub fn from_bytes(enc: &EncodedDecryptionKey<P>) -> Self {
        let s_hat = P::decode_u12(enc);
        Self { s_hat }
    }
}

/// An `EncryptionKey` provides the ability to encrypt a value so that it can only be
/// decrypted by the holder of the corresponding decapsulation key.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct EncryptionKey<P>
where
    P: PkeParams,
{
    t_hat: NttVector<P::K>,
    rho: B32,
}

impl<P> EncryptionKey<P>
where
    P: PkeParams,
{
    /// Encrypt the specified message for the holder of the corresponding decryption key, using the
    /// provided randomness, according the `K-PKE.Encrypt` procedure.
    pub fn encrypt(&self, message: &B32, randomness: &B32) -> EncodedCiphertext<P> {
        // Everything derived from `randomness` or `message` is wiped once it has been used.
        let mut r = PolynomialVector::<P::K>::sample_cbd::<P::Eta1>(randomness, 0);
        let mut e1 = PolynomialVector::<P::K>::sample_cbd::<P::Eta2>(randomness, P::K::U8);

        let mut prf_output = PRF::<P::Eta2>(randomness, 2 * P::K::U8);
        let mut e2: Polynomial = Polynomial::sample_cbd::<P::Eta2>(&prf_output);
        prf_output.zeroize();

        let A_hat_t = NttMatrix::<P::K>::sample_uniform(&self.rho, true);
        let mut r_hat: NttVector<P::K> = r.ntt();
        r.zeroize();
        #[cfg(feature = "hardened")]
        let mut ATr_hat = {
            let mut rng = crate::masking::OsRngFill;
            crate::masking::ntt_matrix_vector_masked(&A_hat_t, &r_hat, &mut rng)
        };
        #[cfg(not(feature = "hardened"))]
        let mut ATr_hat = &A_hat_t * &r_hat;
        let mut ATr: PolynomialVector<P::K> = ATr_hat.ntt_inverse();
        ATr_hat.zeroize();
        let mut u = &ATr + &e1;
        ATr.zeroize();
        e1.zeroize();

        let mut mu: Polynomial = Encode::<U1>::decode(message);
        mu.decompress::<U1>();

        #[cfg(feature = "hardened")]
        let mut tTr_hat = {
            let mut rng = crate::masking::OsRngFill;
            crate::masking::ntt_vector_dot_masked(&self.t_hat, &r_hat, &mut rng)
        };
        #[cfg(not(feature = "hardened"))]
        let mut tTr_hat = &self.t_hat * &r_hat;
        let mut tTr: Polynomial = tTr_hat.ntt_inverse();
        tTr_hat.zeroize();
        r_hat.zeroize();
        let mut noise = &tTr + &e2;
        let mut v = &noise + &mu;
        tTr.zeroize();
        e2.zeroize();
        noise.zeroize();
        mu.zeroize();

        let c1 = Encode::<P::Du>::encode(u.compress::<P::Du>());
        let c2 = Encode::<P::Dv>::encode(v.compress::<P::Dv>());
        u.zeroize();
        v.zeroize();
        P::concat_ct(c1, c2)
    }

    /// Represent this encryption key as a byte array `(t_hat || rho)`
    pub fn as_bytes(&self) -> EncodedEncryptionKey<P> {
        let t_hat = P::encode_u12(&self.t_hat);
        P::concat_ek(t_hat, self.rho.clone())
    }

    /// Parse an encryption key from a byte array `(t_hat || rho)`
    pub fn from_bytes(enc: &EncodedEncryptionKey<P>) -> Self {
        let (t_hat, rho) = P::split_ek(enc);
        let t_hat = P::decode_u12(t_hat);
        Self {
            t_hat,
            rho: rho.clone(),
        }
    }

    /// Parse and FIPS-203 validate an encryption key from `(t_hat || rho)`.
    ///
    /// Valid keys decode identically to [`Self::from_bytes`].
    ///
    /// # Errors
    /// Returns [`crate::Error::InvalidKey`] if any 12-bit coefficient is non-canonical (`>= q`),
    /// i.e. the input does not re-encode to itself (the FIPS-203 "modulus check").
    pub fn try_from_bytes(enc: &EncodedEncryptionKey<P>) -> Result<Self, crate::Error> {
        // `decode_u12` reduces each limb mod q, so a non-canonical limb (>= q) is silently
        // changed; re-encoding and comparing detects exactly those limbs.
        let key = Self::from_bytes(enc);
        if key.as_bytes() == *enc {
            Ok(key)
        } else {
            Err(crate::Error::InvalidKey)
        }
    }
}

#[cfg(test)]
mod test {
    #[cfg(feature = "random")]
    use super::*;
    #[cfg(feature = "random")]
    use crate::crypto::rand;
    #[cfg(feature = "random")]
    use crate::{MlKem512Params, MlKem768Params, MlKem1024Params};

    #[cfg(feature = "random")]
    fn round_trip_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = lib_q_random::LibQRng::new_secure().expect("Failed to create secure RNG");
        let d: B32 = rand(&mut rng);
        let original = B32::default();
        let randomness = B32::default();

        let (dk, ek) = DecryptionKey::<P>::generate(&d);
        let encrypted = ek.encrypt(&original, &randomness);
        let decrypted = dk.decrypt(&encrypted);
        assert_eq!(original, decrypted);
    }

    #[test]
    #[cfg(feature = "random")]
    fn round_trip() {
        round_trip_test::<MlKem512Params>();
        round_trip_test::<MlKem768Params>();
        round_trip_test::<MlKem1024Params>();
    }

    #[cfg(feature = "random")]
    fn codec_test<P>()
    where
        P: PkeParams,
    {
        let mut rng = lib_q_random::LibQRng::new_secure().expect("Failed to create secure RNG");
        let d: B32 = rand(&mut rng);
        let (dk_original, ek_original) = DecryptionKey::<P>::generate(&d);

        let dk_encoded = dk_original.as_bytes();
        let dk_decoded = DecryptionKey::from_bytes(&dk_encoded);
        assert_eq!(dk_original, dk_decoded);

        let ek_encoded = ek_original.as_bytes();
        let ek_decoded = EncryptionKey::from_bytes(&ek_encoded);
        assert_eq!(ek_original, ek_decoded);
    }

    #[test]
    #[cfg(feature = "random")]
    fn codec() {
        codec_test::<MlKem512Params>();
        codec_test::<MlKem768Params>();
        codec_test::<MlKem1024Params>();
    }
}
