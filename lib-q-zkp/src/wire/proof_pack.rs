//! Lossless repeat elimination for serialized STARK proofs.
//!
//! A FRI proof carries, for every query, the sibling digests of several Merkle paths. The upper
//! levels of a path are shared by many queries, so the same 32-byte digest appears many times in
//! the postcard bytes. [`pack`] replaces every repeat of at least [`MIN_MATCH`] bytes with a
//! back-reference; [`unpack`] restores the exact input. The transform works on bytes and knows
//! nothing about the proof: the verifier still checks the unpacked postcard bytes, so no
//! soundness argument changes. [`unpack`] accepts only the encoding [`pack`] produces, so a proof
//! has exactly one packed form (no wire malleability from the packing layer).

use alloc::vec::Vec;

/// Shortest repeat that is worth a back-reference (one SHAKE256 digest).
pub const MIN_MATCH: usize = 32;
/// Largest unpacked size [`unpack`] will allocate (16 MiB; a proof is under 1 MiB).
pub const MAX_UNPACKED: usize = 16 * 1024 * 1024;

const TABLE_BITS: u32 = 18;

/// Why [`unpack`] refused its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackError {
    /// The input ended inside a token or the declared length is above [`MAX_UNPACKED`].
    Malformed,
    /// A back-reference points before the start of the output or past its declared end.
    BadReference,
    /// The input decodes, but it is not the encoding [`pack`] would produce.
    NonCanonical,
}

fn put_varint(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_varint(input: &[u8], pos: &mut usize) -> Result<usize, PackError> {
    let mut v = 0usize;
    for shift in (0..35).step_by(7) {
        let b = *input.get(*pos).ok_or(PackError::Malformed)?;
        *pos += 1;
        let group = usize::from(b & 0x7F);
        // On 32-bit targets the fifth group has room for 4 bits; refuse to drop the rest.
        if group > usize::MAX >> shift {
            return Err(PackError::Malformed);
        }
        v |= group << shift;
        if b & 0x80 == 0 {
            // A minimal varint never ends in a zero group (except the single byte 0).
            if b == 0 && shift > 0 {
                return Err(PackError::NonCanonical);
            }
            return Ok(v);
        }
    }
    Err(PackError::Malformed)
}

fn window_slot(w: &[u8]) -> usize {
    // FNV-1a over the 32-byte window.
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in w {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3);
    }
    (h >> (64 - TABLE_BITS)) as usize
}

/// Replace repeats of at least [`MIN_MATCH`] bytes by back-references.
///
/// Layout: `varint(len)`, then tokens `varint(literals) ‖ literal bytes ‖ varint(match - 32) ‖
/// varint(distance)`; the last token has no match part (the output is complete after its literals).
pub fn pack(input: &[u8]) -> Vec<u8> {
    let n = input.len();
    let mut out = Vec::with_capacity(n);
    put_varint(&mut out, n);
    let mut table = alloc::vec![0u32; 1usize << TABLE_BITS];
    let (mut i, mut lit_start) = (0usize, 0usize);
    while i + MIN_MATCH <= n {
        let slot = window_slot(&input[i..i + MIN_MATCH]);
        let cand = table[slot] as usize;
        table[slot] = (i + 1) as u32;
        if cand != 0 && input[cand - 1..cand - 1 + MIN_MATCH] == input[i..i + MIN_MATCH] {
            let j = cand - 1;
            let mut l = MIN_MATCH;
            while i + l < n && input[j + l] == input[i + l] {
                l += 1;
            }
            put_varint(&mut out, i - lit_start);
            out.extend_from_slice(&input[lit_start..i]);
            put_varint(&mut out, l - MIN_MATCH);
            put_varint(&mut out, i - j);
            i += l;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    put_varint(&mut out, n - lit_start);
    out.extend_from_slice(&input[lit_start..]);
    out
}

/// Inverse of [`pack`]. Rejects anything [`pack`] would not have produced.
pub fn unpack(packed: &[u8]) -> Result<Vec<u8>, PackError> {
    let mut pos = 0usize;
    let n = get_varint(packed, &mut pos)?;
    if n > MAX_UNPACKED {
        return Err(PackError::Malformed);
    }
    let mut out: Vec<u8> = Vec::with_capacity(n);
    loop {
        let lits = get_varint(packed, &mut pos)?;
        let end = pos.checked_add(lits).ok_or(PackError::Malformed)?;
        let src = packed.get(pos..end).ok_or(PackError::Malformed)?;
        if lits > n - out.len() {
            return Err(PackError::BadReference);
        }
        out.extend_from_slice(src);
        pos = end;
        if out.len() == n {
            break;
        }
        let l = get_varint(packed, &mut pos)?
            .checked_add(MIN_MATCH)
            .ok_or(PackError::BadReference)?;
        let dist = get_varint(packed, &mut pos)?;
        if dist == 0 || dist > out.len() || l > n - out.len() {
            return Err(PackError::BadReference);
        }
        let start = out.len() - dist;
        for k in 0..l {
            let b = out[start + k];
            out.push(b);
        }
    }
    if pack(&out) != packed {
        return Err(PackError::NonCanonical);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(seed: u8) -> [u8; 32] {
        core::array::from_fn(|i| {
            seed.wrapping_mul(31)
                .wrapping_add((i as u8).wrapping_mul(7))
                ^ 0xA5
        })
    }

    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        for q in 0..20u8 {
            v.extend_from_slice(&[q, 1, 2]);
            v.extend_from_slice(&digest(q % 3)); // shared "upper levels"
            v.extend_from_slice(&digest(100 + q)); // unique "lower levels"
        }
        v
    }

    #[test]
    fn round_trip_shrinks_repeated_digests_and_is_exact() {
        let raw = sample();
        let p = pack(&raw);
        assert!(
            p.len() < raw.len() - 17 * 25,
            "packed {} raw {}",
            p.len(),
            raw.len()
        );
        assert_eq!(unpack(&p).unwrap(), raw);
    }

    #[test]
    fn edge_inputs_round_trip() {
        for raw in [
            Vec::new(),
            alloc::vec![7u8; 5],
            alloc::vec![9u8; 32],
            alloc::vec![9u8; 5000], // overlapping self-reference
            (0..=255u8).collect::<Vec<_>>(),
        ] {
            assert_eq!(unpack(&pack(&raw)).unwrap(), raw);
        }
    }

    /// Lengths around the top of a 32-bit `usize` must be refused, not overflow or wrap.
    #[test]
    fn rejects_lengths_at_the_32_bit_boundary() {
        // 40 bytes declared, one 8-byte literal run, then a back-reference of `extra + 32` bytes.
        let prefix = |lits: usize| {
            let mut v = Vec::new();
            put_varint(&mut v, 40);
            put_varint(&mut v, lits);
            v.extend_from_slice(&[7u8; 8]);
            v
        };
        let max = u32::MAX as usize;
        for extra in [max - MIN_MATCH, max - MIN_MATCH + 1, max] {
            let mut bad = prefix(8);
            put_varint(&mut bad, extra);
            put_varint(&mut bad, 8);
            assert_eq!(unpack(&bad), Err(PackError::BadReference), "extra {extra}");
        }
        // A literal length of u32::MAX runs off the input.
        assert_eq!(unpack(&prefix(max)), Err(PackError::Malformed));
        // A match length of 2^32 + 0 does not fit a 32-bit usize; it must not wrap to 0.
        let mut wide = prefix(8);
        wide.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
        wide.push(8);
        assert!(matches!(
            unpack(&wide),
            Err(PackError::Malformed | PackError::BadReference)
        ));
    }

    #[test]
    fn rejects_truncation_bad_reference_trailing_bytes_and_noncanonical_forms() {
        let raw = sample();
        let p = pack(&raw);
        assert!(unpack(&p[..p.len() - 1]).is_err());
        let mut trailing = p.clone();
        trailing.push(0);
        assert_eq!(unpack(&trailing), Err(PackError::NonCanonical));
        // Same bytes spelled as one literal run: decodes, but it is not the canonical form.
        let mut lit = Vec::new();
        put_varint(&mut lit, raw.len());
        put_varint(&mut lit, raw.len());
        lit.extend_from_slice(&raw);
        assert_eq!(unpack(&lit), Err(PackError::NonCanonical));
        // Reference to before the start of the output.
        let mut bad = Vec::new();
        put_varint(&mut bad, 40);
        put_varint(&mut bad, 0);
        put_varint(&mut bad, 8);
        put_varint(&mut bad, 5);
        assert_eq!(unpack(&bad), Err(PackError::BadReference));
        // Declared size above the allocation cap.
        let mut huge = Vec::new();
        put_varint(&mut huge, MAX_UNPACKED + 1);
        assert_eq!(unpack(&huge), Err(PackError::Malformed));
    }
}
