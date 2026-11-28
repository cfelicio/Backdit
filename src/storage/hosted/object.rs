use super::*;
use sha2::Digest;

/// Opaque receiver-sealed ciphertext and its minimal public binding.
/// Fields are private; callers cannot promote arbitrary remote bytes into this
/// capability. Only the receiver sealing child module constructs production objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedHostedObject {
    pub(super) placement_id: PlacementId,
    pub(super) owner: AccountId,
    pub(super) recipient: [u8; 32],
    pub(super) ciphertext: Vec<u8>,
    // Ciphertext is immutable after construction; compute this on its producer.
    pub(super) sealed_root: [u8; 32],
    pub(super) sealed_audit_tree: SealedAuditTree,
}
impl SealedHostedObject {
    // Opaque structural fixture; confidentiality tests use the receiver sealer.
    #[cfg(test)]
    pub(crate) fn fixture_for_storage_tests(placement_id: PlacementId, owner: AccountId) -> Self {
        Self::fixture_with_ciphertext_len(placement_id, owner, 64)
    }

    #[cfg(test)]
    pub(crate) fn fixture_with_ciphertext_len(
        placement_id: PlacementId,
        owner: AccountId,
        ciphertext_len: usize,
    ) -> Self {
        let ciphertext = vec![3; ciphertext_len];
        let sealed_root = Sha256::digest(&ciphertext).into();
        let sealed_audit_tree = SealedAuditTree::new(&ciphertext).unwrap();
        Self {
            placement_id,
            owner,
            recipient: [2; 32],
            ciphertext,
            sealed_root,
            sealed_audit_tree,
        }
    }

    pub fn placement_id(&self) -> PlacementId {
        self.placement_id
    }
    pub fn owner(&self) -> AccountId {
        self.owner
    }
    pub fn storage_recipient(&self) -> &[u8; 32] {
        &self.recipient
    }
    /// Returns only the still owner-sealed container, never inner shard bytes.
    pub fn sealed_bytes(&self) -> &[u8] {
        &self.ciphertext
    }
    pub fn sealed_root(&self) -> [u8; 32] {
        self.sealed_root
    }
    pub fn sealed_audit_root(&self) -> [u8; 32] {
        self.sealed_audit_tree.root()
    }
    /// Call on an admitted CPU worker: copies only the selected sealed block.
    pub(crate) fn audit_block(
        &self,
        index: u32,
    ) -> Result<(Vec<u8>, Vec<[u8; 32]>), HostedStorageError> {
        let len = audit::block_length(self.ciphertext.len() as u64, index)
            .map_err(|_| HostedStorageError::InvalidObject("invalid audit block index"))?;
        let proof = self
            .sealed_audit_tree
            .proof(index)
            .map_err(|_| HostedStorageError::InvalidObject("invalid audit block index"))?;
        let start = index as usize * audit::BLOCK_BYTES;
        Ok((self.ciphertext[start..start + len].to_vec(), proof))
    }
    /// Move the owner-sealed container into a Get reply without copying it.
    pub(crate) fn into_sealed_bytes(self) -> Vec<u8> {
        self.ciphertext
    }
    /// Size of the owner-sealed frame, before optional local disk wrapping.
    pub fn framed_size(&self) -> u64 {
        (HEADER_BYTES + self.ciphertext.len()) as u64
    }

    pub(super) fn validate(&self) -> Result<(), HostedStorageError> {
        if self.owner.as_bytes() == &[0; 32] || self.recipient == [0; 32] {
            return Err(HostedStorageError::InvalidObject(
                "empty owner or recipient",
            ));
        }
        if self.ciphertext.len() < 16 || self.ciphertext.len() > MAX_SEALED_BYTES {
            return Err(HostedStorageError::InvalidObject(
                "sealed size outside bounds",
            ));
        }
        Ok(())
    }
    pub(super) fn encode(&self) -> Result<Vec<u8>, HostedStorageError> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(self.framed_size() as usize);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&VERSION.to_be_bytes());
        bytes.extend_from_slice(self.placement_id.as_bytes());
        bytes.extend_from_slice(self.owner.as_bytes());
        bytes.extend_from_slice(&self.recipient);
        bytes.extend_from_slice(&(self.ciphertext.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&self.sealed_root());
        bytes.extend_from_slice(&self.sealed_audit_root());
        let mut checksum = Sha256::new();
        checksum.update(&bytes);
        checksum.update(&self.ciphertext);
        bytes.extend_from_slice(&checksum.finalize());
        bytes.extend_from_slice(&self.ciphertext);
        Ok(bytes)
    }
    pub(super) fn decode(bytes: &[u8]) -> Result<Self, HostedStorageError> {
        const V1_CHECKSUM_OFFSET: usize = 146;
        const V1_HEADER_BYTES: usize = 178;
        if bytes.len() < V1_HEADER_BYTES || &bytes[..8] != MAGIC {
            return Err(HostedStorageError::InvalidObject("missing header"));
        }
        let version = crate::common::bytes::read_u16_be(bytes, 8)
            .ok_or(HostedStorageError::InvalidObject("missing version"))?;
        if version == 1 {
            let size = crate::common::bytes::read_u64_be(bytes, 106)
                .ok_or(HostedStorageError::InvalidObject("missing length"))?;
            if size <= MAX_SEALED_BYTES as u64 && bytes.len() == V1_HEADER_BYTES + size as usize {
                let mut v1_checksum = Sha256::new();
                v1_checksum.update(&bytes[..V1_CHECKSUM_OFFSET]);
                v1_checksum.update(&bytes[V1_HEADER_BYTES..]);
                if v1_checksum.finalize()[..] == bytes[V1_CHECKSUM_OFFSET..V1_HEADER_BYTES] {
                    return Err(HostedStorageError::UnsupportedVersion(1));
                }
            }
            return Err(HostedStorageError::InvalidObject(
                "binding checksum mismatch",
            ));
        }
        if bytes.len() < HEADER_BYTES {
            return Err(HostedStorageError::InvalidObject("missing header"));
        }
        let size = crate::common::bytes::read_u64_be(bytes, 106)
            .ok_or(HostedStorageError::InvalidObject("missing length"))?;
        if size > MAX_SEALED_BYTES as u64 || bytes.len() != HEADER_BYTES + size as usize {
            return Err(HostedStorageError::InvalidObject("length mismatch"));
        }
        let mut checksum = Sha256::new();
        checksum.update(&bytes[..CHECKSUM_OFFSET]);
        checksum.update(&bytes[HEADER_BYTES..]);
        if checksum.finalize()[..] != bytes[CHECKSUM_OFFSET..HEADER_BYTES] {
            return Err(HostedStorageError::InvalidObject(
                "binding checksum mismatch",
            ));
        }
        // Only classify as UnsupportedVersion after header+payload checksum passes
        // so bit-rot in bytes 8..10 is treated as InvalidObject.
        if version != VERSION {
            return Err(HostedStorageError::UnsupportedVersion(version));
        }
        let placement_bytes = crate::common::bytes::read_array::<32>(bytes, 10)
            .ok_or(HostedStorageError::InvalidObject("missing placement id"))?;
        let owner_bytes = crate::common::bytes::read_array::<32>(bytes, 42)
            .ok_or(HostedStorageError::InvalidObject("missing owner key"))?;
        let recipient = crate::common::bytes::read_array::<32>(bytes, 74)
            .ok_or(HostedStorageError::InvalidObject("missing recipient"))?;
        let object = Self {
            placement_id: PlacementId::from_bytes(placement_bytes),
            owner: AccountId::from_public_key(owner_bytes)
                .map_err(|_| HostedStorageError::InvalidObject("invalid owner key"))?,
            recipient,
            ciphertext: bytes[HEADER_BYTES..].to_vec(),
            sealed_root: Sha256::digest(&bytes[HEADER_BYTES..]).into(),
            sealed_audit_tree: SealedAuditTree::new(&bytes[HEADER_BYTES..])
                .map_err(|_| HostedStorageError::InvalidObject("sealed audit tree size"))?,
        };
        object.validate()?;
        if object.sealed_root()[..] != bytes[114..146] {
            return Err(HostedStorageError::InvalidObject(
                "ciphertext digest mismatch",
            ));
        }
        if object.sealed_audit_root()[..] != bytes[146..178] {
            return Err(HostedStorageError::InvalidObject(
                "sealed audit root mismatch",
            ));
        }
        Ok(object)
    }
}
