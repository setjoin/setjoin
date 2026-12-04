//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) `SecureStore`
//! backend for Model M `DeviceUnlock` custody.
//!
//! No interactive prompt is shown (`CRYPTPROTECT_UI_FORBIDDEN`) and per-user
//! DPAPI protection is used (never `CRYPTPROTECT_LOCAL_MACHINE`). `alias` is
//! bound via `pOptionalEntropy` so a wrapped blob is cryptographically tied to
//! both the logged-in Windows user and the vault alias.

use super::{KeyTier, SecureStore, SecureStoreError};
use core::ffi::c_void;
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
struct CryptIntegerBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        p_data_in: *const CryptIntegerBlob,
        sz_data_descr: *const u16,
        p_optional_entropy: *const CryptIntegerBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut CryptIntegerBlob,
    ) -> i32;

    fn CryptUnprotectData(
        p_data_in: *const CryptIntegerBlob,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const CryptIntegerBlob,
        pv_reserved: *mut c_void,
        p_prompt_struct: *mut c_void,
        dw_flags: u32,
        p_data_out: *mut CryptIntegerBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

pub struct WindowsSecureStore;

impl WindowsSecureStore {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for WindowsSecureStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureStore for WindowsSecureStore {
    fn wrap(
        &self,
        alias: &str,
        key: &[u8; 32],
        tier: KeyTier,
    ) -> Result<Vec<u8>, SecureStoreError> {
        if tier != KeyTier::DeviceUnlock {
            return Err(SecureStoreError::Unavailable);
        }
        let mut key_copy = Zeroizing::new(*key);
        let mut entropy_bytes = alias.as_bytes().to_vec();
        let data_in = CryptIntegerBlob {
            cb_data: u32::try_from(key_copy.len())
                .map_err(|_| SecureStoreError::Failed("key too large".into()))?,
            pb_data: key_copy.as_mut_ptr(),
        };
        let entropy = CryptIntegerBlob {
            cb_data: u32::try_from(entropy_bytes.len())
                .map_err(|_| SecureStoreError::Failed("alias too long".into()))?,
            pb_data: entropy_bytes.as_mut_ptr(),
        };
        let mut data_out = CryptIntegerBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };

        // SAFETY: `data_in` and `entropy` point to valid initialized slices for the
        // duration of the Win32 call; `data_out` is allocated by DPAPI via LocalAlloc
        // and freed below with `LocalFree`.
        let ok = unsafe {
            CryptProtectData(
                &data_in,
                core::ptr::null(),
                &entropy,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return Err(SecureStoreError::Failed("dpapi wrap failed".into()));
        }

        // SAFETY: DPAPI returned non-zero with `cb_data` valid bytes at `pb_data`.
        let wrapped = unsafe {
            let slice = core::slice::from_raw_parts(data_out.pb_data, data_out.cb_data as usize);
            let out = slice.to_vec();
            LocalFree(data_out.pb_data.cast::<c_void>());
            out
        };
        Ok(wrapped)
    }

    fn unwrap(
        &self,
        alias: &str,
        blob: &[u8],
        tier: KeyTier,
        _reason: &str,
    ) -> Result<[u8; 32], SecureStoreError> {
        if tier != KeyTier::DeviceUnlock {
            return Err(SecureStoreError::Unavailable);
        }
        if blob.is_empty() {
            return Err(SecureStoreError::Failed("empty dpapi blob".into()));
        }

        let mut blob_copy = blob.to_vec();
        let mut entropy_bytes = alias.as_bytes().to_vec();
        let data_in = CryptIntegerBlob {
            cb_data: u32::try_from(blob_copy.len())
                .map_err(|_| SecureStoreError::Failed("blob too large".into()))?,
            pb_data: blob_copy.as_mut_ptr(),
        };
        let entropy = CryptIntegerBlob {
            cb_data: u32::try_from(entropy_bytes.len())
                .map_err(|_| SecureStoreError::Failed("alias too long".into()))?,
            pb_data: entropy_bytes.as_mut_ptr(),
        };
        let mut data_out = CryptIntegerBlob {
            cb_data: 0,
            pb_data: core::ptr::null_mut(),
        };

        // SAFETY: `data_in` and `entropy` point to initialized memory; `data_out` is
        // freed below after copying out and zeroizing the decrypted key material.
        let ok = unsafe {
            CryptUnprotectData(
                &data_in,
                core::ptr::null_mut(),
                &entropy,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut data_out,
            )
        };
        if ok == 0 || data_out.pb_data.is_null() {
            return Err(SecureStoreError::Failed("dpapi unwrap failed".into()));
        }

        // SAFETY: DPAPI returned non-zero with `cb_data` plaintext bytes at `pb_data`.
        let result = unsafe {
            let slice =
                core::slice::from_raw_parts_mut(data_out.pb_data, data_out.cb_data as usize);
            let res = if slice.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(slice);
                Ok(key)
            } else {
                Err(SecureStoreError::Failed("unexpected key length".into()))
            };
            slice.zeroize();
            LocalFree(data_out.pb_data.cast::<c_void>());
            res
        };
        result
    }

    fn clear(&self, _alias: &str) -> Result<(), SecureStoreError> {
        // DPAPI blobs are self-contained ciphertext encrypted under the user's
        // Windows DPAPI master key; there is no separate OS keyring slot to purge.
        Ok(())
    }

    fn available(&self, tier: KeyTier) -> bool {
        matches!(tier, KeyTier::DeviceUnlock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_and_alias_binding() {
        let store = WindowsSecureStore::new();
        assert!(store.available(KeyTier::DeviceUnlock));
        assert!(!store.available(KeyTier::Biometric));
        assert!(!store.available(KeyTier::DomainSso));

        let key = [0x42u8; 32];
        let blob = store
            .wrap("setjoin.guard.v1", &key, KeyTier::DeviceUnlock)
            .expect("dpapi wrap");
        assert_ne!(blob, key);

        let unwrapped = store
            .unwrap("setjoin.guard.v1", &blob, KeyTier::DeviceUnlock, "open")
            .expect("dpapi unwrap");
        assert_eq!(unwrapped, key);

        let wrong_alias = store.unwrap("other.alias", &blob, KeyTier::DeviceUnlock, "open");
        assert!(wrong_alias.is_err());

        let tampered = vec![0xFFu8; blob.len()];
        assert!(store
            .unwrap("setjoin.guard.v1", &tampered, KeyTier::DeviceUnlock, "open")
            .is_err());

        assert!(matches!(
            store.wrap("a", &key, KeyTier::Biometric),
            Err(SecureStoreError::Unavailable)
        ));
        assert!(matches!(
            store.wrap("a", &key, KeyTier::DomainSso),
            Err(SecureStoreError::Unavailable)
        ));
        store.clear("setjoin.guard.v1").expect("clear idempotent");
    }
}
