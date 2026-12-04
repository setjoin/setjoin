# Platform biometric key-custody APIs — curated cheatsheet

Offline reference for the `SecureStore` per-platform impls (biometric-gated KEK that
releases the vault key). Distilled from the vendored crate in this dir + the
official docs (linked for refresh — those are proprietary HTML, not clonable).

Load-bearing binding decision (from the /autoplan review, C1): **the unwrap ACL must
be biometry-ONLY, no device-credential fallback** — else a passcode holder unwraps
without enrolling a biometric and the new-enrollment invalidation never fires.

---

## macOS — Keychain + Secure Enclave + LocalAuthentication

Vendored binding: `clients/rust/refs/ios-security-framework/` (kornelski/rust-security-framework)
— see `src/access_control.rs` (`SecAccessControl`), `src/key.rs`, `src/passwords*.rs`.

**Access control (the ACL on the KEK keychain item / Secure Enclave key):**
- `SecAccessControlCreateFlags.biometryCurrentSet` — **USE THIS.** Item becomes permanently
  inaccessible (SE discards the key) when the Face/Touch enrollment set changes. This is the
  control C1 depends on. `.biometryAny` skips invalidation — do NOT use.
- Do **not** OR in `.devicePasscode` / do not use `.userPresence` (accepts passcode → routes
  around invalidation).
- Docs: https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset

**Accessibility class (backup/migration — binding M1):**
- `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` — **USE THIS.** Not migratable, excluded
  from encrypted backups, requires a device passcode set. `biometryCurrentSet` governs *release*,
  NOT device-binding — the accessibility class is a separate axis and must be `*ThisDeviceOnly`.
- Docs: https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly

**Secure Enclave key wrap (the canonical KEK pattern, per 1Password):**
- `kSecAttrTokenIDSecureEnclave` P-256 keypair; seal the master key with `SecKeyCreateEncryptedData`
  (ECIES); key never leaves hardware. Docs: https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
- `LAContext` / `LAError`: userCancel, biometryNotAvailable, biometryNotEnrolled, biometryLockout,
  appCancel, systemCancel, passcodeNotSet — map to SecureStoreError {Cancelled, Unavailable, Failed}.
  Docs: https://developer.apple.com/documentation/localauthentication/laerror

---

## Electron desktop — OUT (per design)

No comparable hardware key-release. `systemPreferences.promptTouchID()` (macOS gate-only, no key
binding) + `safeStorage` (DPAPI/Keychain string enc, not per-call biometric) = the "Bitwarden Heist"
app-level-wrap pitfall. Windows Hello has no first-class Electron binding. Passphrase-only on desktop.
