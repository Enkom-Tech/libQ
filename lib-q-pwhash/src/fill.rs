//! The TSMH-1 core: Argon2id's memory layout, passes, slices and index mapping (RFC 9106 sec. 3),
//! with every BLAKE2b use replaced by TurboSHAKE256 under a role-specific domain byte.
//!
//! Inputs are validated by the caller ([`crate::derive_with_secret`]); this module assumes them.

use alloc::vec::Vec;

use digest::{ExtendableOutput, Update, XofReader};
use lib_q_sha3::{TurboShake256, TurboShake256Reader};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::Error;
use crate::params::Params;
use crate::{ALG_TSMH1, DS_ADDR, DS_G, DS_H0, DS_INIT, DS_TAG};

/// 64-bit words per 1024-byte block.
const WORDS: usize = 128;
/// Bytes per block.
const BLOCK_BYTES: usize = 1024;
/// Slices per pass; lanes synchronise at slice boundaries.
const SYNC_POINTS: u32 = 4;

/// One 1 KiB memory block, as 128 little-endian 64-bit words.
#[derive(Clone)]
struct Block([u64; WORDS]);

impl Block {
    const ZERO: Self = Self([0; WORDS]);

    fn from_le_bytes(bytes: &[u8; BLOCK_BYTES]) -> Self {
        let mut out = Self::ZERO;
        for (w, chunk) in out.0.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *w = u64::from_le_bytes(*chunk);
        }
        out
    }

    fn write_le_bytes(&self, bytes: &mut [u8; BLOCK_BYTES]) {
        for (w, chunk) in self.0.iter().zip(bytes.as_chunks_mut::<8>().0) {
            chunk.copy_from_slice(&w.to_le_bytes());
        }
    }

    fn xor_assign(&mut self, other: &Self) {
        for (a, b) in self.0.iter_mut().zip(other.0.iter()) {
            *a ^= b;
        }
    }
}

impl Zeroize for Block {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Compile-time pin: the hasher and its reader wipe their state on drop.
///
/// The `H0` hasher buffers password, secret and context bytes; its reader's state holds `H0`,
/// which with the header is enough to recompute the key; the tag reader's state holds the key.
/// lib-q-sha3 wipes them only under its `zeroize` feature, so a build without that feature fails
/// here instead of silently leaving them on the stack.
const _: () = {
    const fn wiped_on_drop<T: ZeroizeOnDrop>() {}
    wiped_on_drop::<TurboShake256<DS_H0>>();
    wiped_on_drop::<TurboShake256Reader>();
};

/// TurboSHAKE256 with domain byte `DS` over the concatenation of `parts`, squeezed into `out`.
fn ts256<const DS: u8>(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = TurboShake256::<DS>::default();
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().read(out);
}

/// TurboSHAKE256 squeezed to exactly one block.
fn ts256_block<const DS: u8>(parts: &[&[u8]]) -> Block {
    let mut bytes = [0u8; BLOCK_BYTES];
    ts256::<DS>(parts, &mut bytes);
    let block = Block::from_le_bytes(&bytes);
    bytes.zeroize();
    block
}

/// The compression function `G(X, Y) = TS(DS_G, X xor Y, 1024) xor X xor Y`.
fn compress(x: &Block, y: &Block) -> Block {
    let mut r = x.clone();
    r.xor_assign(y);
    let mut bytes = [0u8; BLOCK_BYTES];
    r.write_le_bytes(&mut bytes);
    let mut z = ts256_block::<DS_G>(&[&bytes]);
    z.xor_assign(&r);
    bytes.zeroize();
    r.zeroize();
    z
}

/// The memory geometry derived from the parameters, as in Argon2.
struct Geometry {
    /// Lanes.
    p: u32,
    /// Passes.
    t: u32,
    /// Total blocks: `m_kib` rounded down to a multiple of `4 * p`.
    blocks: u32,
    /// Blocks per lane.
    lane_len: u32,
    /// Blocks per segment (one lane, one slice).
    seg_len: u32,
}

impl Geometry {
    fn new(params: &Params) -> Self {
        let p = params.p();
        let blocks = (params.m_kib() / (SYNC_POINTS * p)) * (SYNC_POINTS * p);
        let lane_len = blocks / p;
        Self {
            p,
            t: params.t(),
            blocks,
            lane_len,
            seg_len: lane_len / SYNC_POINTS,
        }
    }

    fn offset(&self, lane: u32, index: u32) -> usize {
        (lane as usize) * (self.lane_len as usize) + index as usize
    }
}

/// The position of the segment being filled.
#[derive(Clone, Copy)]
struct Position {
    pass: u32,
    lane: u32,
    slice: u32,
}

/// Generates data-independent pseudo-random words for Argon2id's first half of pass 0.
struct AddressStream {
    prefix: [u8; 48],
    counter: u64,
    block: Block,
}

impl AddressStream {
    fn new(geo: &Geometry, pos: Position) -> Self {
        let mut prefix = [0u8; 48];
        let fields = [
            u64::from(pos.pass),
            u64::from(pos.lane),
            u64::from(pos.slice),
            u64::from(geo.blocks),
            u64::from(geo.t),
            u64::from(ALG_TSMH1),
        ];
        for (chunk, v) in prefix.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            chunk.copy_from_slice(&v.to_le_bytes());
        }
        Self {
            prefix,
            counter: 0,
            block: Block::ZERO,
        }
    }

    /// Advances the counter and computes the next block of 128 address words.
    fn refill(&mut self) {
        self.counter += 1;
        self.block = ts256_block::<DS_ADDR>(&[&self.prefix, &self.counter.to_le_bytes()]);
    }
}

/// Argon2's reference-index mapping (RFC 9106 sec. 3.4.1.2), unchanged.
fn reference_index(geo: &Geometry, pos: Position, index: u32, j1: u32, same_lane: bool) -> u32 {
    let area: u32 = if pos.pass == 0 {
        if pos.slice == 0 {
            index - 1
        } else if same_lane {
            pos.slice * geo.seg_len + index - 1
        } else {
            pos.slice * geo.seg_len - u32::from(index == 0)
        }
    } else if same_lane {
        geo.lane_len - geo.seg_len + index - 1
    } else {
        geo.lane_len - geo.seg_len - u32::from(index == 0)
    };
    let x = (u64::from(j1) * u64::from(j1)) >> 32;
    let rel = u64::from(area) - 1 - ((u64::from(area) * x) >> 32);
    // After the first pass the window starts at the segment after the current slice. In the last
    // slice that is `SYNC_POINTS * seg_len == lane_len`, which the modulus below folds to 0, so no
    // separate arm is needed for it.
    let start = if pos.pass == 0 {
        0
    } else {
        (pos.slice + 1) * geo.seg_len
    };
    // rel < area <= lane_len, so the sum fits in u64 and the result in u32.
    ((u64::from(start) + rel) % u64::from(geo.lane_len)) as u32
}

/// Fills one segment.
fn fill_segment(memory: &mut [Block], geo: &Geometry, pos: Position) {
    let independent = pos.pass == 0 && pos.slice < SYNC_POINTS / 2;
    let mut addresses = AddressStream::new(geo, pos);
    let mut start = 0;
    if pos.pass == 0 && pos.slice == 0 {
        start = 2;
        if independent {
            addresses.refill();
        }
    }
    for index in start..geo.seg_len {
        let j = pos.slice * geo.seg_len + index;
        let prev = if j > 0 { j - 1 } else { geo.lane_len - 1 };
        let prev_off = geo.offset(pos.lane, prev);
        let rand = if independent {
            if (index as usize).is_multiple_of(WORDS) {
                addresses.refill();
            }
            addresses.block.0[index as usize % WORDS]
        } else {
            memory[prev_off].0[0]
        };
        let j1 = (rand & 0xFFFF_FFFF) as u32;
        let j2 = (rand >> 32) as u32;
        let ref_lane = if pos.pass == 0 && pos.slice == 0 {
            pos.lane
        } else {
            j2 % geo.p
        };
        let ref_index = reference_index(geo, pos, index, j1, ref_lane == pos.lane);
        let mut next = compress(&memory[prev_off], &memory[geo.offset(ref_lane, ref_index)]);
        let cur = &mut memory[geo.offset(pos.lane, j)];
        // On pass 0 `cur` is still all-zero, so this XOR is a no-op there. Keeping it
        // unconditional removes a branch that mutation testing cannot distinguish.
        next.xor_assign(cur);
        *cur = next;
    }
    addresses.block.zeroize();
}

/// Working memory that is wiped when dropped, including on early return.
struct Memory(Vec<Block>);

impl Memory {
    fn allocate(blocks: usize) -> Result<Self, Error> {
        let mut v = Vec::new();
        v.try_reserve_exact(blocks)
            .map_err(|_| Error::AllocationFailed)?;
        v.resize(blocks, Block::ZERO);
        Ok(Self(v))
    }

    /// Overwrites every block with zeroes. `Drop` calls this; it is a separate method so the wipe
    /// can be exercised on a live instance (after `drop` there is nothing left to inspect).
    fn wipe(&mut self) {
        for b in self.0.iter_mut() {
            b.zeroize();
        }
    }
}

impl Drop for Memory {
    // A value's drop is unobservable from safe code, so cargo-mutants cannot distinguish this body
    // from `()`. The wipe it performs is tested directly through `Memory::wipe` above.
    #[cfg_attr(test, mutants::skip)]
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The full TSMH-1 computation. Every input is assumed to be within its validated range.
pub(crate) fn tsmh1(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let geo = Geometry::new(params);
    let mut memory = Memory::allocate(geo.blocks as usize)?;

    // H0: the parameters and every input, length-prefixed, in Argon2's order.
    let le32 = |n: usize| (n as u32).to_le_bytes();
    let mut h0 = [0u8; 64];
    ts256::<DS_H0>(
        &[
            &params.p().to_le_bytes(),
            &le32(out.len()),
            &params.m_kib().to_le_bytes(),
            &params.t().to_le_bytes(),
            &u32::from(ALG_TSMH1).to_le_bytes(),
            &le32(password.len()),
            password,
            &le32(salt.len()),
            salt,
            &le32(secret.len()),
            secret,
            &le32(context.len()),
            context,
        ],
        &mut h0,
    );

    for lane in 0..geo.p {
        for j in 0..2u32 {
            memory.0[geo.offset(lane, j)] =
                ts256_block::<DS_INIT>(&[&h0, &j.to_le_bytes(), &lane.to_le_bytes()]);
        }
    }
    h0.zeroize();

    // Lanes are filled one after another within each slice. A segment only reads blocks of other
    // lanes outside the current slice, so the result is the one a parallel fill would give.
    for pass in 0..geo.t {
        for slice in 0..SYNC_POINTS {
            for lane in 0..geo.p {
                fill_segment(&mut memory.0, &geo, Position { pass, lane, slice });
            }
        }
    }

    let mut c = memory.0[geo.offset(0, geo.lane_len - 1)].clone();
    for lane in 1..geo.p {
        c.xor_assign(&memory.0[geo.offset(lane, geo.lane_len - 1)]);
    }
    let mut c_bytes = [0u8; BLOCK_BYTES];
    c.write_le_bytes(&mut c_bytes);
    ts256::<DS_TAG>(&[&le32(out.len()), &c_bytes], out);
    c.zeroize();
    c_bytes.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_zeroize_clears_every_word() {
        let mut block = Block([0xDEAD_BEEF_DEAD_BEEF; WORDS]);
        block.zeroize();
        assert_eq!(block.0, [0u64; WORDS]);
    }

    #[test]
    fn memory_wipe_clears_every_block() {
        let mut memory = Memory::allocate(3).expect("allocates");
        memory.0[1] = Block([0xA5; WORDS]);
        memory.wipe();
        for block in &memory.0 {
            assert_eq!(block.0, [0u64; WORDS]);
        }
    }
}
