//! Linux `org.freedesktop.secrets` (`secret-tool`) `SecureStore` backend for
//! Model M `DeviceUnlock` custody.
//!
//! Uses `secret-tool` (D-Bus Secret Service) — never `keyctl` — to store a
//! per-alias 256-bit KEK in the unlocked desktop keyring, and wraps/unwraps the
//! 32-byte vault key with AES-256-GCM bound to `alias` as AAD.
//!
//! Fail-closed: if `DBUS_SESSION_BUS_ADDRESS` is unset or `secret-tool` is
//! unavailable/locked, `available(DeviceUnlock)` returns `false` and
//! `wrap`/`unwrap` return `Err(SecureStoreError::Unavailable)`.

use super::{KeyTier, SecureStore, SecureStoreError};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use std::io::Write;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const ATTR_NAME: &str = "setjoin-vault";
const NONCE_LEN: usize = 12;

pub struct LinuxSecureStore;

impl LinuxSecureStore {
    pub const fn new() -> Self {
        Self
    }
}

impl Default for LinuxSecureStore {
    fn default() -> Self {
        Self::new()
    }
}

fn has_session_bus() -> bool {
    std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty())
}

fn lookup_kek(alias: &str) -> Result<Option<Zeroizing<[u8; 32]>>, SecureStoreError> {
    if !has_session_bus() {
        return Err(SecureStoreError::Unavailable);
    }
    let output = Command::new("secret-tool")
        .args(["lookup", ATTR_NAME, alias])
        .output()
        .map_err(|_| SecureStoreError::Unavailable)?;

    if !output.status.success() {
        // `secret-tool lookup` exits 1 with empty stderr when the item is simply absent.
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(None);
        }
        return Err(SecureStoreError::Unavailable);
    }

    let hex_str = Zeroizing::new(
        String::from_utf8(output.stdout)
            .map_err(|_| SecureStoreError::Failed("invalid kek encoding".into()))?
            .trim()
            .to_string(),
    );
    let raw = Zeroizing::new(
        hex::decode(hex_str.as_str())
            .map_err(|_| SecureStoreError::Failed("invalid kek hex".into()))?,
    );
    if raw.len() != 32 {
        return Err(SecureStoreError::Failed("unexpected kek length".into()));
    }
    let mut kek = Zeroizing::new([0u8; 32]);
    kek.copy_from_slice(&raw);
    Ok(Some(kek))
}

fn store_kek(alias: &str, kek: &[u8; 32]) -> Result<(), SecureStoreError> {
    if !has_session_bus() {
        return Err(SecureStoreError::Unavailable);
    }
    let label = format!("Setjoin Vault Key ({alias})");
    let mut child = Command::new("secret-tool")
        .args(["store", "--label", &label, ATTR_NAME, alias])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| SecureStoreError::Unavailable)?;

    let hex_kek = Zeroizing::new(hex::encode(kek));
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(hex_kek.as_bytes())
            .map_err(|_| SecureStoreError::Unavailable)?;
    }

    let output = child
        .wait_with_output()
        .map_err(|_| SecureStoreError::Unavailable)?;
    if !output.status.success() {
        return Err(SecureStoreError::Unavailable);
    }
    Ok(())
}

fn wrap_with_kek(alias: &str, key: &[u8; 32], kek: &[u8; 32]) -> Result<Vec<u8>, SecureStoreError> {
    let cipher = Aes256Gcm::new_from_slice(kek)
        .map_err(|_| SecureStoreError::Failed("invalid kek".into()))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: key,
                aad: alias.as_bytes(),
            },
        )
        .map_err(|_| SecureStoreError::Failed("wrap encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn unwrap_with_kek(alias: &str, blob: &[u8], kek: &[u8; 32]) -> Result<[u8; 32], SecureStoreError> {
    if blob.len() <= NONCE_LEN {
        return Err(SecureStoreError::Failed("truncated wrapped blob".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(kek)
        .map_err(|_| SecureStoreError::Failed("invalid kek".into()))?;
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&blob[..NONCE_LEN]);
    let nonce = Nonce::from(nonce_arr);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &blob[NONCE_LEN..],
                    aad: alias.as_bytes(),
                },
            )
            .map_err(|_| SecureStoreError::Failed("unwrap decryption failed".into()))?,
    );
    if pt.len() != 32 {
        return Err(SecureStoreError::Failed("unexpected key length".into()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&pt);
    Ok(out)
}

impl SecureStore for LinuxSecureStore {
    fn wrap(
        &self,
        alias: &str,
        key: &[u8; 32],
        tier: KeyTier,
    ) -> Result<Vec<u8>, SecureStoreError> {
        if tier != KeyTier::DeviceUnlock {
            return Err(SecureStoreError::Unavailable);
        }
        let kek = match lookup_kek(alias)? {
            Some(existing) => existing,
            None => {
                let mut fresh = Zeroizing::new([0u8; 32]);
                rand::Rng::fill_bytes(&mut rand::rng(), &mut *fresh);
                store_kek(alias, &fresh)?;
                fresh
            }
        };
        wrap_with_kek(alias, key, &kek)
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
        let kek = lookup_kek(alias)?.ok_or(SecureStoreError::Invalidated)?;
        unwrap_with_kek(alias, blob, &kek)
    }

    fn clear(&self, alias: &str) -> Result<(), SecureStoreError> {
        if !has_session_bus() {
            return Err(SecureStoreError::Unavailable);
        }
        let output = Command::new("secret-tool")
            .args(["clear", ATTR_NAME, alias])
            .output()
            .map_err(|_| SecureStoreError::Unavailable)?;
        if !output.status.success()
            && !(output.status.code() == Some(1) && output.stderr.is_empty())
        {
            return Err(SecureStoreError::Unavailable);
        }
        Ok(())
    }

    fn available(&self, tier: KeyTier) -> bool {
        if tier != KeyTier::DeviceUnlock || !has_session_bus() {
            return false;
        }
        Command::new("secret-tool")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kek_wrap_unwrap_roundtrip_and_alias_aad() {
        let kek = [0x11u8; 32];
        let key = [0x22u8; 32];
        let blob = wrap_with_kek("setjoin.guard.v1", &key, &kek).expect("wrap");
        assert_eq!(
            unwrap_with_kek("setjoin.guard.v1", &blob, &kek).expect("unwrap"),
            key
        );
        assert!(unwrap_with_kek("wrong.alias", &blob, &kek).is_err());
        assert!(unwrap_with_kek("setjoin.guard.v1", &[0u8; 8], &kek).is_err());
    }

    #[test]
    fn non_device_tiers_are_unavailable() {
        let store = LinuxSecureStore::new();
        assert!(!store.available(KeyTier::Biometric));
        assert!(!store.available(KeyTier::DomainSso));
        assert!(matches!(
            store.wrap("a", &[0u8; 32], KeyTier::Biometric),
            Err(SecureStoreError::Unavailable)
        ));
    }
}
