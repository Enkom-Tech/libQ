//! Fixed-depth, append-and-update Poseidon2-BabyBear Merkle tree for issuer and registry roots.
//!
//! Node hash is [`compress_bb`], the function the narrow AIRs constrain. Unused leaves are the
//! all-zero digest, which is not the output of any hash call whose preimage is known; revoking a
//! leaf overwrites it with that value. Only populated nodes are stored (`O(n)` memory); every
//! update rehashes one path (`O(depth)`).

use alloc::vec;
use alloc::vec::Vec;

use lib_q_stark_baby_bear::BabyBear;
use lib_q_stark_field::PrimeCharacteristicRing;

use super::{AnonError, Digest, PublicRoot, Result};
use crate::air::anon_hash_v1::node_hash_v1 as compress_bb;
use crate::air::wide_sponge_baby_bear::WIDE_DIGEST_ELEMS;

/// Maximum tree depth (`2^32` leaves; the proof trace height grows with the depth).
pub const MAX_DEPTH: usize = 32;

/// The leaf value of an empty or revoked slot.
pub const EMPTY_LEAF: Digest = [BabyBear::ZERO; WIDE_DIGEST_ELEMS];

/// An authentication path: the sibling digests and direction bits from leaf to root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPath {
    /// Leaf index in the tree.
    pub index: u64,
    /// `true` where the running node is the right child, leaf to root.
    pub bits: Vec<bool>,
    /// Sibling digests, leaf to root.
    pub siblings: Vec<Digest>,
}

impl AuthPath {
    /// Fold `leaf` up the path to the root it reaches.
    pub fn fold(&self, leaf: &Digest) -> Digest {
        let mut cur = *leaf;
        for (bit, sib) in self.bits.iter().zip(&self.siblings) {
            cur = if *bit {
                compress_bb(sib, &cur)
            } else {
                compress_bb(&cur, sib)
            };
        }
        cur
    }

    /// `true` iff `leaf` folds to `root` along a path of exactly `root.depth` levels.
    pub fn reaches(&self, leaf: &Digest, root: &PublicRoot) -> bool {
        self.bits.len() == usize::from(root.depth)
            && self.siblings.len() == self.bits.len()
            && self.fold(leaf) == root.digest
    }
}

/// A fixed-depth Merkle tree with `2^depth` leaf slots.
#[derive(Debug, Clone)]
pub struct AnonTree {
    depth: usize,
    /// `levels[l]` holds the populated prefix of level `l` (`levels[0]` = leaves).
    levels: Vec<Vec<Digest>>,
    /// `empty[l]` = root of an all-empty subtree of height `l`.
    empty: Vec<Digest>,
}

impl AnonTree {
    /// An empty tree of `depth` levels (`1..=`[`MAX_DEPTH`]).
    pub fn new(depth: usize) -> Result<Self> {
        if depth == 0 || depth > MAX_DEPTH {
            return Err(AnonError::InvalidParameter("tree depth must be 1..=32"));
        }
        let mut empty = vec![EMPTY_LEAF];
        for l in 0..depth {
            let e = empty[l];
            empty.push(compress_bb(&e, &e));
        }
        Ok(Self {
            depth,
            levels: vec![Vec::new(); depth + 1],
            empty,
        })
    }

    /// Tree depth.
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Number of populated leaf slots (including revoked ones).
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    /// `true` iff no leaf was ever inserted.
    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    /// The root to publish.
    pub fn root(&self) -> PublicRoot {
        let digest = self.levels[self.depth]
            .first()
            .copied()
            .unwrap_or(self.empty[self.depth]);
        PublicRoot {
            depth: self.depth as u8,
            digest,
        }
    }

    /// The leaf at `index`, if populated.
    pub fn leaf(&self, index: usize) -> Option<&Digest> {
        self.levels[0].get(index)
    }

    /// Append `leaf` and return its index.
    pub fn push(&mut self, leaf: Digest) -> Result<usize> {
        let index = self.len();
        if (index as u64) >> self.depth != 0 {
            return Err(AnonError::TreeFull);
        }
        self.levels[0].push(leaf);
        self.rehash(index);
        Ok(index)
    }

    /// Overwrite the populated leaf at `index` (use [`EMPTY_LEAF`] to revoke).
    pub fn set(&mut self, index: usize, leaf: Digest) -> Result<()> {
        if index >= self.len() {
            return Err(AnonError::InvalidParameter("leaf index not populated"));
        }
        self.levels[0][index] = leaf;
        self.rehash(index);
        Ok(())
    }

    fn rehash(&mut self, leaf_index: usize) {
        let mut idx = leaf_index;
        for l in 0..self.depth {
            let left = self.levels[l][idx & !1];
            let right = self.levels[l]
                .get(idx | 1)
                .copied()
                .unwrap_or(self.empty[l]);
            let parent = compress_bb(&left, &right);
            idx >>= 1;
            let up = &mut self.levels[l + 1];
            if idx < up.len() {
                up[idx] = parent;
            } else {
                up.push(parent);
            }
        }
    }

    /// The authentication path of the populated leaf at `index` against the current root.
    pub fn path(&self, index: usize) -> Result<AuthPath> {
        if index >= self.len() {
            return Err(AnonError::InvalidParameter("leaf index not populated"));
        }
        let (mut bits, mut siblings) = (Vec::new(), Vec::new());
        let mut idx = index;
        for l in 0..self.depth {
            bits.push(idx & 1 == 1);
            siblings.push(
                self.levels[l]
                    .get(idx ^ 1)
                    .copied()
                    .unwrap_or(self.empty[l]),
            );
            idx >>= 1;
        }
        Ok(AuthPath {
            index: index as u64,
            bits,
            siblings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anon::derive_cells;

    fn leaf(i: u32) -> Digest {
        derive_cells(b"tree-test", &[&i.to_le_bytes()])
    }

    #[test]
    fn paths_reach_the_current_root_for_every_leaf() {
        let mut t = AnonTree::new(3).unwrap();
        for i in 0..6 {
            t.push(leaf(i)).unwrap();
        }
        let root = t.root();
        for i in 0..6 {
            let p = t.path(i as usize).unwrap();
            assert!(p.reaches(&leaf(i), &root), "leaf {i}");
            assert!(!p.reaches(&leaf(i + 100), &root));
        }
    }

    #[test]
    fn incremental_root_equals_dense_rebuild_and_fills_exactly() {
        let mut t = AnonTree::new(2).unwrap();
        let mut leaves: Vec<Digest> = (0..4).map(leaf).collect();
        for l in &leaves {
            t.push(*l).unwrap();
        }
        let dense = compress_bb(
            &compress_bb(&leaves[0], &leaves[1]),
            &compress_bb(&leaves[2], &leaves[3]),
        );
        assert_eq!(t.root().digest, dense);
        assert_eq!(t.push(leaf(9)), Err(AnonError::TreeFull));
        // Revocation changes the root and the old root no longer verifies the old path.
        let old_root = t.root();
        let old_path = t.path(1).unwrap();
        t.set(1, EMPTY_LEAF).unwrap();
        leaves[1] = EMPTY_LEAF;
        assert_ne!(t.root(), old_root);
        assert!(old_path.reaches(&leaf(1), &old_root));
        assert!(!old_path.reaches(&leaf(1), &t.root()));
    }

    #[test]
    fn empty_tree_root_matches_empty_subtree_and_depth_is_checked() {
        let t = AnonTree::new(4).unwrap();
        let mut e = EMPTY_LEAF;
        for _ in 0..4 {
            e = compress_bb(&e, &e);
        }
        assert_eq!(t.root().digest, e);
        assert!(AnonTree::new(0).is_err());
        assert!(AnonTree::new(MAX_DEPTH + 1).is_err());
        assert!(t.path(0).is_err());
    }
}
