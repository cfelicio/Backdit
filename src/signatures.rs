//! Strict Ed25519 policy for Backdit account and device authorization.
//! Network identity's compatibility verifier deliberately remains inside libp2p.
use ed25519_dalek::{Signature, VerifyingKey};
use std::cell::RefCell;

const STRONG_KEY_CACHE_SLOTS: usize = 1024;

thread_local! {
    static VALID_STRONG_KEY_CACHE: RefCell<[Option<[u8; 32]>; STRONG_KEY_CACHE_SLOTS]> =
        const { RefCell::new([None; STRONG_KEY_CACHE_SLOTS]) };
}

fn cache_slot(bytes: &[u8; 32]) -> usize {
    ((bytes[0] as usize) | (((bytes[1] as usize) & 0x03) << 8)) & (STRONG_KEY_CACHE_SLOTS - 1)
}

fn strong_key(bytes: &[u8; 32]) -> Option<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).ok()?;
    // Accounts are byte-identified: reject alternate encodings of the same point.
    (!key.is_weak() && key.to_edwards().compress().to_bytes() == *bytes).then_some(key)
}

pub(crate) fn is_strong_public_key(bytes: &[u8; 32]) -> bool {
    let slot = cache_slot(bytes);
    let hit = VALID_STRONG_KEY_CACHE
        .try_with(|cache| cache.borrow()[slot].as_ref() == Some(bytes))
        .unwrap_or(false);
    if hit {
        return true;
    }
    if strong_key(bytes).is_some() {
        let _ = VALID_STRONG_KEY_CACHE.try_with(|cache| {
            cache.borrow_mut()[slot] = Some(*bytes);
        });
        true
    } else {
        false
    }
}

pub(crate) fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Some(key) = strong_key(public) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(signature) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}
