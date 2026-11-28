//! Merkle commitments to the owner-sealed ciphertext, separate from its whole
//! ciphertext digest. Callers own CPU admission and authenticated challenges.
//!
//! Leaves commit total size, index and actual block length. An odd level repeats
//! its last node as its right sibling; proofs carry that duplicate explicitly.
//! The verifier requires the duplicate to equal the current node. A one-block
//! tree has no siblings. The final root also commits the fixed block size and
//! leaf count, so a proof cannot reinterpret the tree's shape or short tail.
use sha2::{Digest, Sha256};

pub(crate) const BLOCK_BYTES: usize = 65_536;
pub(crate) const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_PROOF_SIBLINGS: usize = 10;

const LEAF_DOMAIN: &[u8] = b"backdit/sealed-audit/leaf/v1\0";
const NODE_DOMAIN: &[u8] = b"backdit/sealed-audit/node/v1\0";
const ROOT_DOMAIN: &[u8] = b"backdit/sealed-audit/root/v1\0";
type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum AuditError {
    #[error("Sealed audit ciphertext size is outside bounds")]
    InvalidSize,
    #[error("Sealed audit block index is outside the tree")]
    InvalidIndex,
    #[error("Sealed audit block has the wrong length")]
    InvalidBlockLength,
    #[error("Sealed audit proof has the wrong shape")]
    InvalidProof,
    #[error("Sealed audit proof differs from its committed root")]
    RootMismatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    size: u64,
    count: u32,
}
impl Layout {
    fn new(size: u64) -> Result<Self, AuditError> {
        if size == 0 || size > MAX_CIPHERTEXT_BYTES as u64 {
            return Err(AuditError::InvalidSize);
        }
        Ok(Self {
            size,
            count: size.div_ceil(BLOCK_BYTES as u64) as u32,
        })
    }

    fn block_length(self, index: u32) -> Result<usize, AuditError> {
        if index >= self.count {
            return Err(AuditError::InvalidIndex);
        }
        Ok((self.size - index as u64 * BLOCK_BYTES as u64).min(BLOCK_BYTES as u64) as usize)
    }
}

pub(crate) fn block_count(sealed_size: u64) -> Result<u32, AuditError> {
    Ok(Layout::new(sealed_size)?.count)
}

pub(crate) fn block_length(sealed_size: u64, index: u32) -> Result<usize, AuditError> {
    Layout::new(sealed_size)?.block_length(index)
}

pub(crate) fn proof_length(sealed_size: u64) -> Result<usize, AuditError> {
    Ok(proof_depth(Layout::new(sealed_size)?.count))
}

/// At most 2,047 hashes (65,504 bytes), plus small level metadata. The tree owns
/// no ciphertext copy; the caller retains the immutable bytes for block replies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SealedAuditTree {
    layout: Layout,
    levels: Vec<Vec<Hash>>,
    root: Hash,
}
impl SealedAuditTree {
    pub(crate) fn new(ciphertext: &[u8]) -> Result<Self, AuditError> {
        let layout = Layout::new(ciphertext.len() as u64)?;
        let mut leaves = Vec::with_capacity(layout.count as usize);
        for (index, block) in ciphertext.chunks(BLOCK_BYTES).enumerate() {
            leaves.push(leaf(layout.size, index as u32, block));
        }
        let mut levels = Vec::with_capacity(MAX_PROOF_SIBLINGS + 1);
        levels.push(leaves);
        while let Some(current) = levels.last()
            && current.len() > 1
        {
            let mut next = Vec::with_capacity(current.len().div_ceil(2));
            for pair in current.chunks(2) {
                next.push(node(pair[0], *pair.get(1).unwrap_or(&pair[0])));
            }
            levels.push(next);
        }
        let root_hash = levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .ok_or(AuditError::InvalidSize)?;
        let root = commitment(layout, root_hash);
        Ok(Self {
            layout,
            levels,
            root,
        })
    }

    pub(crate) fn root(&self) -> Hash {
        self.root
    }

    pub(crate) fn proof(&self, index: u32) -> Result<Vec<Hash>, AuditError> {
        self.layout.block_length(index)?;
        let mut index = index as usize;
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        for level in self.levels.iter().take(self.levels.len() - 1) {
            siblings.push(*level.get(index ^ 1).unwrap_or(&level[index]));
            index /= 2;
        }
        Ok(siblings)
    }
}

/// `index` must be the authenticated request's index and `expected_root` the
/// signed receipt's root. Nonce/session/signature correlation belongs to the
/// wire/client layer. This verifier allocates no buffers and hashes one block.
pub(crate) fn verify(
    sealed_size: u64,
    index: u32,
    block: &[u8],
    siblings: &[Hash],
    expected_root: Hash,
) -> Result<(), AuditError> {
    let layout = Layout::new(sealed_size)?;
    if block.len() != layout.block_length(index)? {
        return Err(AuditError::InvalidBlockLength);
    }
    if siblings.len() > MAX_PROOF_SIBLINGS || siblings.len() != proof_depth(layout.count) {
        return Err(AuditError::InvalidProof);
    }
    let mut current = leaf(layout.size, index, block);
    let mut position = index;
    let mut width = layout.count;
    for sibling in siblings {
        if position % 2 == 1 {
            current = node(*sibling, current);
        } else {
            if position + 1 == width && *sibling != current {
                return Err(AuditError::InvalidProof);
            }
            current = node(current, *sibling);
        }
        position /= 2;
        width = width.div_ceil(2);
    }
    if commitment(layout, current) != expected_root {
        return Err(AuditError::RootMismatch);
    }
    Ok(())
}

fn proof_depth(mut count: u32) -> usize {
    let mut depth = 0;
    while count > 1 {
        count = count.div_ceil(2);
        depth += 1;
    }
    depth
}

fn leaf(size: u64, index: u32, block: &[u8]) -> Hash {
    let mut hash = Sha256::new();
    hash.update(LEAF_DOMAIN);
    hash.update(size.to_be_bytes());
    hash.update(index.to_be_bytes());
    hash.update((block.len() as u32).to_be_bytes());
    hash.update(block);
    hash.finalize().into()
}

fn node(left: Hash, right: Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update(NODE_DOMAIN);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

fn commitment(layout: Layout, tree_root: Hash) -> Hash {
    let mut hash = Sha256::new();
    hash.update(ROOT_DOMAIN);
    hash.update((BLOCK_BYTES as u32).to_be_bytes());
    hash.update(layout.size.to_be_bytes());
    hash.update(layout.count.to_be_bytes());
    hash.update(tree_root);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_all(bytes: &[u8]) -> SealedAuditTree {
        let tree = SealedAuditTree::new(bytes).unwrap();
        for (index, block) in bytes.chunks(BLOCK_BYTES).enumerate() {
            verify(
                bytes.len() as u64,
                index as u32,
                block,
                &tree.proof(index as u32).unwrap(),
                tree.root(),
            )
            .unwrap();
        }
        tree
    }

    #[test]
    fn commitment_transcript_has_a_stable_big_endian_vector() {
        // Independently calculated from the documented domains and fixed-width
        // big-endian fields, rather than from this module's proof builder.
        let tree = SealedAuditTree::new(&[7; 72]).unwrap();
        assert_eq!(
            hex::encode(tree.root()),
            "79f0bc98221de2bb6b0f9c0106b12a1f8af7943710fde30e2cc3cb936dd6daf4"
        );
    }

    #[test]
    fn one_block_and_short_tail_verify_with_exact_lengths() {
        for size in [1, 72, BLOCK_BYTES] {
            let bytes = vec![7; size];
            let tree = verify_all(&bytes);
            assert!(tree.proof(0).unwrap().is_empty());
            assert_eq!(block_count(size as u64).unwrap(), 1);
        }
        let bytes = vec![8; BLOCK_BYTES + 17];
        let tree = verify_all(&bytes);
        assert_eq!(block_count(bytes.len() as u64).unwrap(), 2);
        assert_eq!(block_length(bytes.len() as u64, 0).unwrap(), BLOCK_BYTES);
        assert_eq!(block_length(bytes.len() as u64, 1).unwrap(), 17);
        assert_eq!(
            verify(
                bytes.len() as u64,
                1,
                &[8; 16],
                &tree.proof(1).unwrap(),
                tree.root()
            ),
            Err(AuditError::InvalidBlockLength)
        );
    }

    #[test]
    fn odd_levels_require_the_explicit_duplicate_sibling() {
        let bytes = vec![9; 4 * BLOCK_BYTES + 23];
        let tree = verify_all(&bytes);
        let mut proof = tree.proof(4).unwrap();
        assert_eq!(proof.len(), 3);
        proof[0][0] ^= 1;
        assert_eq!(
            verify(
                bytes.len() as u64,
                4,
                &bytes[4 * BLOCK_BYTES..],
                &proof,
                tree.root()
            ),
            Err(AuditError::InvalidProof)
        );
        let mut proof = tree.proof(4).unwrap();
        proof[1][0] ^= 1;
        assert_eq!(
            verify(
                bytes.len() as u64,
                4,
                &bytes[4 * BLOCK_BYTES..],
                &proof,
                tree.root()
            ),
            Err(AuditError::InvalidProof)
        );
    }

    #[test]
    fn committed_size_index_bytes_siblings_and_root_cannot_be_changed() {
        let bytes = vec![11; 2 * BLOCK_BYTES + 37];
        let tree = verify_all(&bytes);
        let block = &bytes[..BLOCK_BYTES];
        let proof = tree.proof(0).unwrap();
        let size = bytes.len() as u64;
        assert_eq!(
            verify(size + 1, 0, block, &proof, tree.root()),
            Err(AuditError::RootMismatch)
        );
        // Equal block contents still commit to distinct positions.
        assert_eq!(
            verify(size, 1, block, &proof, tree.root()),
            Err(AuditError::RootMismatch)
        );
        assert_eq!(
            verify(size, 3, block, &proof, tree.root()),
            Err(AuditError::InvalidIndex)
        );
        let mut changed = block.to_vec();
        changed[0] ^= 1;
        assert_eq!(
            verify(size, 0, &changed, &proof, tree.root()),
            Err(AuditError::RootMismatch)
        );
        let mut changed = proof.clone();
        changed[0][0] ^= 1;
        assert_eq!(
            verify(size, 0, block, &changed, tree.root()),
            Err(AuditError::RootMismatch)
        );
        changed = proof.clone();
        changed.swap(0, 1);
        assert_eq!(
            verify(size, 0, block, &changed, tree.root()),
            Err(AuditError::RootMismatch)
        );
        let mut changed = tree.root();
        changed[0] ^= 1;
        assert_eq!(
            verify(size, 0, block, &proof, changed),
            Err(AuditError::RootMismatch)
        );
        assert_eq!(
            verify(size, 0, block, &proof[..1], tree.root()),
            Err(AuditError::InvalidProof)
        );
        let mut extra = proof;
        extra.push([0; 32]);
        assert_eq!(
            verify(size, 0, block, &extra, tree.root()),
            Err(AuditError::InvalidProof)
        );
    }

    #[test]
    fn empty_and_oversized_layouts_are_rejected_without_allocating_a_tree() {
        for size in [0, MAX_CIPHERTEXT_BYTES as u64 + 1, u64::MAX] {
            assert_eq!(block_count(size), Err(AuditError::InvalidSize));
            assert_eq!(block_length(size, 0), Err(AuditError::InvalidSize));
            assert_eq!(
                verify(size, 0, &[], &[], [0; 32]),
                Err(AuditError::InvalidSize)
            );
        }
        assert!(matches!(
            SealedAuditTree::new(&[]),
            Err(AuditError::InvalidSize)
        ));
        assert_eq!(block_count(MAX_CIPHERTEXT_BYTES as u64).unwrap(), 1024);
        assert_eq!(
            block_length(MAX_CIPHERTEXT_BYTES as u64, 1024),
            Err(AuditError::InvalidIndex)
        );
    }

    #[test]
    fn maximum_ciphertext_has_ten_siblings_and_a_bounded_hash_cache() {
        let bytes = vec![13; MAX_CIPHERTEXT_BYTES];
        let tree = SealedAuditTree::new(&bytes).unwrap();
        assert_eq!(tree.levels.iter().map(Vec::len).sum::<usize>(), 2047);
        for index in [0, 511, 1023] {
            let proof = tree.proof(index).unwrap();
            assert_eq!(proof.len(), MAX_PROOF_SIBLINGS);
            let offset = index as usize * BLOCK_BYTES;
            verify(
                bytes.len() as u64,
                index,
                &bytes[offset..offset + BLOCK_BYTES],
                &proof,
                tree.root(),
            )
            .unwrap();
        }
        assert_eq!(tree.proof(1024), Err(AuditError::InvalidIndex));
    }
}
