//! Fail-closed Android `SecureStore` placeholder.
//!
//! Retained only while the Tauri mobile shell (`#775`) is pending removal;
//! refuses all keystore operations with `SecureStoreError::Unavailable` rather
//! than accepting any software or passphrase fallback.

use super::{KeyTier, SecureStore, SecureStoreError};

pub struct AndroidSecureStore;

impl AndroidSecureStore {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for AndroidSecureStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureStore for AndroidSecureStore {
    fn wrap(
        &self,
        _alias: &str,
        _key: &[u8; 32],
        _tier: KeyTier,
    ) -> Result<Vec<u8>, SecureStoreError> {
        Err(SecureStoreError::Unavailable)
    }

    fn unwrap(
        &self,
        _alias: &str,
        _blob: &[u8],
        _tier: KeyTier,
        _reason: &str,
    ) -> Result<[u8; 32], SecureStoreError> {
        Err(SecureStoreError::Unavailable)
    }

    fn clear(&self, _alias: &str) -> Result<(), SecureStoreError> {
        Err(SecureStoreError::Unavailable)
    }

    fn available(&self, _tier: KeyTier) -> bool {
        false
    }
}
