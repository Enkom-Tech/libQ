//! Wire format v0 of the anonymous-credential proofs.
//!
//! ```text
//! tag "libq.anon.v0" (12) ‖ kind (1) ‖ public digest (36) ‖ proof_len (u32 LE) ‖ proof
//! ```
//!
//! `kind` is the statement (`0x01` presentation, `0x02` uniqueness, `0x03` spend, `0x04`
//! issuance request); the digest is the nullifier (kinds 1 to 3) or the leaf (kind 4); `proof` is
//! the postcard encoding of the hiding STARK proof. Everything else (root, context, predicates,
//! signal, budget) is verifier policy and is never read from the wire. Decoding rejects a wrong
//! tag or kind, a length that is not exact (truncation and trailing bytes), non-canonical field
//! elements, and any proof whose re-encoding differs from the received bytes. Signed roots use
//! [`SignedRoot::to_bytes`](super::SignedRoot::to_bytes) and carry their own fixed length.

use alloc::vec::Vec;

use super::credential::Presentation;
use super::issuance::IssuanceRequest;
use super::personhood::UniquenessProof;
use super::tokens::SpendProof;
use super::{
    AnonError, DIGEST_BYTES, Digest, Nullifier, Result, digest_from_bytes, digest_to_bytes,
};
use crate::stark_baby_bear::ZkBbConfig;

/// Domain-separated version tag.
pub const WIRE_TAG: &[u8; 12] = b"libq.anon.v0";
/// Kind byte: credential presentation.
pub const KIND_PRESENTATION: u8 = 0x01;
/// Kind byte: proof of personhood.
pub const KIND_UNIQUE: u8 = 0x02;
/// Kind byte: token spend.
pub const KIND_SPEND: u8 = 0x03;
/// Kind byte: blind-issuance request.
pub const KIND_ISSUANCE: u8 = 0x04;
/// Header bytes before the proof.
pub const HEADER_BYTES: usize = WIRE_TAG.len() + 1 + DIGEST_BYTES + 4;
/// Largest proof accepted on the wire (the production proofs are below 1 MiB).
pub const MAX_PROOF_BYTES: usize = 4 << 20;

type Proof = lib_q_stark::Proof<ZkBbConfig>;

fn encode(kind: u8, digest: &Digest, proof: &Proof) -> Result<Vec<u8>> {
    let body = postcard::to_allocvec(proof).map_err(|_| AnonError::Wire("proof not encodable"))?;
    let len = u32::try_from(body.len()).map_err(|_| AnonError::Wire("proof too large"))?;
    let mut out = Vec::with_capacity(HEADER_BYTES + body.len());
    out.extend_from_slice(WIRE_TAG);
    out.push(kind);
    out.extend_from_slice(&digest_to_bytes(digest));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode(kind: u8, bytes: &[u8]) -> Result<(Digest, Proof)> {
    if bytes.len() < HEADER_BYTES {
        return Err(AnonError::Wire("truncated header"));
    }
    if &bytes[..WIRE_TAG.len()] != WIRE_TAG {
        return Err(AnonError::Wire("bad version tag"));
    }
    if bytes[WIRE_TAG.len()] != kind {
        return Err(AnonError::Wire("wrong statement kind"));
    }
    let d0 = WIRE_TAG.len() + 1;
    let digest = digest_from_bytes(&bytes[d0..d0 + DIGEST_BYTES])?;
    let l0 = d0 + DIGEST_BYTES;
    let len = u32::from_le_bytes([bytes[l0], bytes[l0 + 1], bytes[l0 + 2], bytes[l0 + 3]]) as usize;
    let body = &bytes[HEADER_BYTES..];
    if len > MAX_PROOF_BYTES {
        return Err(AnonError::Wire("proof length over limit"));
    }
    if body.len() != len {
        return Err(AnonError::Wire(
            "proof length mismatch (truncated or trailing bytes)",
        ));
    }
    let (proof, rest) = postcard::take_from_bytes::<Proof>(body)
        .map_err(|_| AnonError::Wire("undecodable proof"))?;
    if !rest.is_empty() {
        return Err(AnonError::Wire("trailing bytes after proof"));
    }
    let again =
        postcard::to_allocvec(&proof).map_err(|_| AnonError::Wire("proof not encodable"))?;
    check_canonical(&proof)?;
    if again != body {
        return Err(AnonError::Wire("non-canonical proof encoding"));
    }
    Ok((digest, proof))
}

impl Presentation {
    /// Wire v0 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(KIND_PRESENTATION, &self.nullifier.0, &self.proof)
    }

    /// Decode wire v0 bytes (no verification).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (d, proof) = decode(KIND_PRESENTATION, bytes)?;
        Ok(Self {
            nullifier: Nullifier(d),
            proof,
        })
    }
}

impl UniquenessProof {
    /// Wire v0 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(KIND_UNIQUE, &self.nullifier.0, &self.proof)
    }

    /// Decode wire v0 bytes (no verification).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (d, proof) = decode(KIND_UNIQUE, bytes)?;
        Ok(Self {
            nullifier: Nullifier(d),
            proof,
        })
    }
}

impl SpendProof {
    /// Wire v0 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(KIND_SPEND, &self.nullifier.0, &self.proof)
    }

    /// Decode wire v0 bytes (no verification).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (d, proof) = decode(KIND_SPEND, bytes)?;
        Ok(Self {
            nullifier: Nullifier(d),
            proof,
        })
    }
}

impl IssuanceRequest {
    /// Wire v0 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(KIND_ISSUANCE, &self.leaf, &self.proof)
    }

    /// Decode wire v0 bytes (no verification).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (leaf, proof) = decode(KIND_ISSUANCE, bytes)?;
        Ok(Self { leaf, proof })
    }
}

/// Serde sink that fails on any `u32` at or above the BabyBear modulus. The only `u32` values a
/// proof serializes are (Montgomery-form) field elements, which are `< p` when canonical; the
/// proof deserializer accepts any `u32`, and the re-encode comparison cannot catch that because the
/// serializer writes the raw value back.
struct Canon;

#[derive(Debug)]
struct NonCanonical;

impl core::fmt::Display for NonCanonical {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("non-canonical field element")
    }
}

impl std::error::Error for NonCanonical {}

impl serde::ser::Error for NonCanonical {
    fn custom<T: core::fmt::Display>(_: T) -> Self {
        Self
    }
}

macro_rules! accept {
    ($($f:ident($t:ty)),* $(,)?) => {
        $(fn $f(self, _: $t) -> core::result::Result<(), NonCanonical> {
            Ok(())
        })*
    };
}

impl serde::Serializer for &mut Canon {
    type Ok = ();
    type Error = NonCanonical;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    accept!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u64(u64),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
    );

    fn serialize_u32(self, v: u32) -> core::result::Result<(), NonCanonical> {
        if v < super::MODULUS {
            Ok(())
        } else {
            Err(NonCanonical)
        }
    }
    fn serialize_none(self) -> core::result::Result<(), NonCanonical> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + serde::Serialize>(
        self,
        v: &T,
    ) -> core::result::Result<(), NonCanonical> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> core::result::Result<(), NonCanonical> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> core::result::Result<(), NonCanonical> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> core::result::Result<(), NonCanonical> {
        Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
        self,
        _: &'static str,
        v: &T,
    ) -> core::result::Result<(), NonCanonical> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        v: &T,
    ) -> core::result::Result<(), NonCanonical> {
        v.serialize(self)
    }
    fn serialize_seq(self, _: Option<usize>) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
    fn serialize_tuple(self, _: usize) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
    fn serialize_map(self, _: Option<usize>) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> core::result::Result<Self, NonCanonical> {
        Ok(self)
    }
}

macro_rules! compound {
    ($tr:ident, $m:ident) => {
        impl serde::ser::$tr for &mut Canon {
            type Ok = ();
            type Error = NonCanonical;
            fn $m<T: ?Sized + serde::Serialize>(
                &mut self,
                v: &T,
            ) -> core::result::Result<(), NonCanonical> {
                v.serialize(&mut **self)
            }
            fn end(self) -> core::result::Result<(), NonCanonical> {
                Ok(())
            }
        }
    };
}

compound!(SerializeSeq, serialize_element);
compound!(SerializeTuple, serialize_element);
compound!(SerializeTupleStruct, serialize_field);
compound!(SerializeTupleVariant, serialize_field);

impl serde::ser::SerializeMap for &mut Canon {
    type Ok = ();
    type Error = NonCanonical;
    fn serialize_key<T: ?Sized + serde::Serialize>(
        &mut self,
        k: &T,
    ) -> core::result::Result<(), NonCanonical> {
        k.serialize(&mut **self)
    }
    fn serialize_value<T: ?Sized + serde::Serialize>(
        &mut self,
        v: &T,
    ) -> core::result::Result<(), NonCanonical> {
        v.serialize(&mut **self)
    }
    fn end(self) -> core::result::Result<(), NonCanonical> {
        Ok(())
    }
}

macro_rules! keyed {
    ($tr:ident) => {
        impl serde::ser::$tr for &mut Canon {
            type Ok = ();
            type Error = NonCanonical;
            fn serialize_field<T: ?Sized + serde::Serialize>(
                &mut self,
                _: &'static str,
                v: &T,
            ) -> core::result::Result<(), NonCanonical> {
                v.serialize(&mut **self)
            }
            fn end(self) -> core::result::Result<(), NonCanonical> {
                Ok(())
            }
        }
    };
}

keyed!(SerializeStruct);
keyed!(SerializeStructVariant);

fn check_canonical(proof: &Proof) -> Result<()> {
    serde::Serialize::serialize(proof, &mut Canon)
        .map_err(|_| AnonError::Wire("non-canonical field element in proof"))
}
