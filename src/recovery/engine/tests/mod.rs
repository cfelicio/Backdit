use super::publish::{TestPublishFault, publish_recovery_capsule_internal};
use super::*;
use crate::config::{BackditConfig, MetadataConfig};
use crate::metadata::{FileManifest, FileStorage, PlacementRecord, PlacementState, StripeProfile};
use crate::network::NetworkCommand;
use crate::network::protocol::{HostService, Response};
use crate::recovery::DEFAULT_CAPSULE_SEGMENT_TARGET_BYTES;
use crate::recovery::capsule::RecoveryCapsulePayload;
use crate::recovery::segment::{CapsuleSegmentKind, seal_root_capsule};
use crate::runtime_config::RuntimeConfig;
use crate::storage::HostedObjectStore;
use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::mpsc;

fn test_identity(seed: u16, now: u64) -> Arc<IdentityBundle> {
    let mut entropy = [0u8; 32];
    entropy[0..2].copy_from_slice(&seed.to_le_bytes());
    entropy[31] = 0x5A;
    Arc::new(
        IdentityBundle::from_mnemonic(&bip39::Mnemonic::from_entropy(&entropy).unwrap(), now - 10)
            .unwrap(),
    )
}

fn dir_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total = total.saturating_add(dir_bytes(&p));
        } else if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

struct InMemMockHost {
    id: Arc<IdentityBundle>,
    admission: crate::network::protocol::Admission,
    objects: StdMutex<HashMap<PlacementId, (StorageReceipt, Vec<u8>)>>,
}

fn server_update_max(target: &AtomicUsize, candidate: usize) {
    let mut cur = target.load(Ordering::Acquire);
    while candidate > cur {
        match target.compare_exchange_weak(cur, candidate, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

mod tests_compact;
mod tests_publish;
mod tests_restore;
