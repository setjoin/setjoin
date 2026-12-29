// guard-core — SetJoin secure-value core (Rust)
// Vault · TOTP · ECDH push · secure-store · wipe.
//
// This crate owns secure values, not the device-auth lifecycle. Device
// checkin / token refresh / registration is HTTP that the platform bridge
// owns (Electron `mam.ts`), not guard-core.

pub mod db;
pub mod ecdh;
pub mod error;
pub mod offline_posture_guard;
pub mod pdfset_redaction_client_guard;
pub mod provider;
pub mod securestore;
pub mod totp;
pub mod types;
pub mod vault;

pub use error::GuardError;
pub use provider::MamPolicy;
pub use securestore::{KeyTier, SecureStore, SecureStoreError};
pub use types::{PushApprovalAssertion, TotpAccount, TotpCode};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use vault::kdf::derive_subkey;
use zeroize::Zeroizing;

/// In-memory device/MAM state, not persisted to the vault SQLite DB.
///
/// Held for the MAM lifecycle (device id + cached policy); the
/// vault-wipe flag latches the secure store closed after a remote wipe.
struct DeviceState {
    device_id: Option<String>,
    mam_policy: Option<MamPolicy>,
    wipe_requested: bool,
    took_device_fallback: bool,
}

pub struct GuardCore {
    conn: Mutex<Connection>,
    key: Zeroizing<[u8; 32]>,
    state: Mutex<DeviceState>,
}

// ── Bridge-exported methods (TOTP + ECDH + SecureStore) ─────────────────

impl GuardCore {
    fn check_wipe(conn: &Connection) -> Result<(), GuardError> {
        // Clearing the latch deletes the row. A malformed value cannot clear it.
        let wiped: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key='wiped')",
            [],
            |r| r.get(0),
        )?;
        if wiped {
            return Err(GuardError::Wiped);
        }
        Ok(())
    }

    // Check the durable latch in the same snapshot as the write, including
    // when a second handle performed the wipe or replaced the vault key.
    fn active_transaction<'a>(
        &self,
        conn: &'a Connection,
    ) -> Result<rusqlite::Transaction<'a>, GuardError> {
        let tx = conn.unchecked_transaction()?;
        Self::check_wipe(&tx)?;
        if self.state.lock().map(|s| s.wipe_requested).unwrap_or(true) {
            return Err(GuardError::Wiped);
        }
        self.check_vault_key(&tx)?;
        Ok(tx)
    }

    // A wiped vault reads as empty even if encrypted rows are still present.
    fn read_transaction<'a>(
        &self,
        conn: &'a Connection,
    ) -> Result<Option<rusqlite::Transaction<'a>>, GuardError> {
        match self.active_transaction(conn) {
            Ok(tx) => Ok(Some(tx)),
            Err(GuardError::Wiped) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn check_vault_key(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), GuardError> {
        if let Some(ct) = Self::meta_text(tx, "kek_check")? {
            if matches!(db::store::dec_text(&self.key, &ct).as_deref(), Ok("ok")) {
                return Ok(());
            }
        } else if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key IN
             ('kek_tier','kek_wrapped','kek_bio_wrapped','kek_domain_wrapped'))",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return self.check_raw_key(tx);
        }
        Err(GuardError::Crypto("keystore key mismatch".into()))
    }

    // Older raw-key handles could write under different roots, so one
    // matching record cannot authorize a wipe of a vault without a sentinel.
    fn check_raw_key(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), GuardError> {
        let mut stmt = tx.prepare(
            "SELECT label, 1 FROM totp_accounts
             UNION ALL SELECT issuer, 1 FROM totp_accounts
             UNION ALL SELECT seed_enc, 0 FROM totp_accounts
             UNION ALL SELECT uri_enc, 0 FROM totp_accounts
             UNION ALL SELECT value, 1 FROM meta WHERE key GLOB 'ss:*'
             UNION ALL SELECT value, 0 FROM meta WHERE key='ecdh_sk_enc'
             UNION ALL SELECT kind, 1 FROM vault_items
             UNION ALL SELECT data_enc, 0 FROM vault_items",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if row.get::<_, bool>(1)? {
                let encoded: String = row.get(0)?;
                let _value = Zeroizing::new(db::store::dec_text(&self.key, &encoded)?);
            } else {
                let encrypted: Vec<u8> = row.get(0)?;
                let _value = Zeroizing::new(db::store::decrypt(&self.key, &encrypted)?);
            }
        }
        Ok(())
    }

    // Pin the root with the first encrypted write so subsequent operations
    // need only authenticate the sentinel, even before keystore enrollment.
    fn encrypted_write<'a>(
        &self,
        conn: &'a Connection,
    ) -> Result<rusqlite::Transaction<'a>, GuardError> {
        let tx = self.active_transaction(conn)?;
        if Self::meta_text(&tx, "kek_check")?.is_none() {
            tx.execute(
                "INSERT OR IGNORE INTO meta (key,value) VALUES ('vault_id',?1), ('kek_check',?2)",
                rusqlite::params![
                    hex::encode(rand::random::<[u8; 16]>()),
                    db::store::enc_text(&self.key, "ok")?
                ],
            )?;
        }
        Ok(tx)
    }

    fn meta_text(conn: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
        conn.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()
    }

    pub fn add_totp_account(&self, uri: String) -> Result<String, GuardError> {
        let parsed = totp::parser::parse_otpauth_uri(&uri)?;
        let id = uuid::Uuid::new_v4().to_string();
        let seed = parsed.totp.get_secret_base32();
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.encrypted_write(&conn)?;
        db::store::insert_totp(
            &tx,
            &self.key,
            &id,
            &parsed.label,
            &parsed.issuer,
            &uri,
            &seed,
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn generate_totp(&self, account_id: String) -> Result<TotpCode, GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.read_transaction(&conn)?.ok_or(GuardError::NotFound)?;
        let uri = db::store::get_totp_uri(&tx, &self.key, &account_id)?;
        let parsed = totp::parser::parse_otpauth_uri(&uri)?;
        totp::engine::generate(&parsed.totp)
    }

    pub fn list_accounts(&self) -> Result<Vec<TotpAccount>, GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let Some(tx) = self.read_transaction(&conn)? else {
            return Ok(Vec::new());
        };
        db::store::list_totp_accounts(&tx, &self.key)
    }

    pub fn remove_account(&self, account_id: String) -> Result<(), GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.active_transaction(&conn)?;
        db::store::delete_totp(&tx, &account_id)?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_or_create_ecdh_public_key(&self) -> Result<Vec<u8>, GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.encrypted_write(&conn)?;
        if let Some(enc_sk) = tx
            .query_row("SELECT value FROM meta WHERE key='ecdh_sk_enc'", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .optional()?
        {
            let sk_der = db::store::decrypt(&self.key, &enc_sk)?;
            let sk = p256::SecretKey::from_pkcs8_der(&sk_der)
                .map_err(|e| GuardError::Crypto(e.to_string()))?;
            let pk_der = sk
                .public_key()
                .to_public_key_der()
                .map_err(|e| GuardError::Crypto(e.to_string()))?;
            return Ok(pk_der.as_bytes().to_vec());
        }
        let (sk_der, pk_der) = ecdh::generate_keypair()?;
        let enc_sk = db::store::encrypt(&self.key, &sk_der)?;
        tx.execute(
            "INSERT INTO meta (key,value) VALUES ('ecdh_sk_enc',?1)",
            rusqlite::params![enc_sk],
        )?;
        tx.commit()?;
        Ok(pk_der)
    }

    /// The device's ECDH public key as **raw 65-byte uncompressed SEC1**
    /// (`0x04‖X‖Y`), hex-encoded — the exact form authserver's `EncryptECIES`
    /// parses via `ecdh.P256().NewPublicKey` and the golden vector locks
    /// (`docs/standards/PUSH_ECIES_CONTRACT.md`). This is what the device POSTs
    /// as `device_public_key` to `/auth/device/register`, NOT the SPKI/DER that
    /// `get_or_create_ecdh_public_key` returns: `dispatchToNativeDevices` passes
    /// the stored bytes straight to `EncryptECIES` with no DER→raw65 conversion,
    /// so a DER registration would fail the server's key parse. Lazily creates +
    /// persists the keypair on first call (delegates to the getter above, so
    /// both encodings describe the same persisted private key).
    pub fn push_registration_public_key_hex(&self) -> Result<String, GuardError> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        use p256::pkcs8::DecodePublicKey;
        let der = self.get_or_create_ecdh_public_key()?;
        let pk = p256::PublicKey::from_public_key_der(&der)
            .map_err(|e| GuardError::Crypto(e.to_string()))?;
        Ok(hex::encode(pk.to_sec1_point(false).as_bytes()))
    }

    pub fn decrypt_push_challenge(&self, encrypted_payload: Vec<u8>) -> Result<String, GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let no_key =
            || GuardError::Crypto("no ECDH key — call get_or_create_ecdh_public_key first".into());
        let tx = self.read_transaction(&conn)?.ok_or_else(no_key)?;
        let enc_sk: Vec<u8> = tx
            .query_row("SELECT value FROM meta WHERE key='ecdh_sk_enc'", [], |r| {
                r.get(0)
            })
            .map_err(|_| no_key())?;
        let sk_der = db::store::decrypt(&self.key, &enc_sk)?;
        let plain = ecdh::decrypt_ecies(&sk_der, &encrypted_payload)?;
        String::from_utf8(plain).map_err(|e| GuardError::Crypto(e.to_string()))
    }

    /// Build and sign the closed push-approval assertion. The caller supplies
    /// values from the ECIES-authenticated native notification; it cannot ask
    /// this API to sign an arbitrary byte string or another protocol envelope.
    pub fn sign_push_approval(
        &self,
        assertion: PushApprovalAssertion,
    ) -> Result<String, GuardError> {
        let mut envelope = BTreeMap::new();
        envelope.insert("code", serde_json::json!(assertion.code));
        envelope.insert("decision", serde_json::json!("approve"));
        envelope.insert("device_id", serde_json::json!(assertion.device_id));
        envelope.insert("expires_at", serde_json::json!(assertion.expires_at));
        envelope.insert("issued_at", serde_json::json!(assertion.issued_at));
        envelope.insert("nonce", serde_json::json!(assertion.nonce));
        envelope.insert("protocol", serde_json::json!("setjoin.push-approval.v1"));
        envelope.insert("session_id", serde_json::json!(assertion.session_id));
        envelope.insert("user_id", serde_json::json!(assertion.user_id));
        let canonical =
            serde_json::to_vec(&envelope).map_err(|e| GuardError::Crypto(e.to_string()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.active_transaction(&conn)?;
        let enc_sk: Vec<u8> = tx
            .query_row("SELECT value FROM meta WHERE key='ecdh_sk_enc'", [], |r| {
                r.get(0)
            })
            .map_err(|_| GuardError::Crypto("no push device key is registered".into()))?;
        let private_key = db::store::decrypt(&self.key, &enc_sk)?;
        let signature = ecdh::sign_push_approval(&private_key, &canonical)?;
        Ok(URL_SAFE_NO_PAD.encode(signature))
    }

    /// Secure key/value get — returns the decrypted value, or `None` if absent.
    /// Backs the desktop/mobile `secureStore` bridge: small tokens persisted
    /// AES-256-GCM-encrypted in the vault, readable only while unlocked.
    pub fn meta_get(&self, key: String) -> Result<Option<String>, GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let Some(tx) = self.read_transaction(&conn)? else {
            return Ok(None);
        };
        db::store::meta_get(&tx, &self.key, &key)
    }

    /// Secure key/value set — encrypts and persists the value, overwriting any prior entry.
    pub fn meta_set(&self, key: String, value: String) -> Result<(), GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.encrypted_write(&conn)?;
        db::store::meta_set(&tx, &self.key, &key, &value)?;
        tx.commit()?;
        Ok(())
    }

    /// Retire one key and the non-empty suffixes of a reserved namespace
    /// atomically. Only trusted native callers can request this operation.
    pub fn meta_retire(&self, key: &str, namespace: &str) -> Result<(), GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.active_transaction(&conn)?;
        db::store::meta_retire(&tx, key, namespace)?;
        tx.commit()?;
        Ok(())
    }

    /// Secure key/value remove — deletes the value if present.
    pub fn meta_delete(&self, key: String) -> Result<(), GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.active_transaction(&conn)?;
        db::store::meta_delete(&tx, &key)?;
        tx.commit()?;
        Ok(())
    }
}

// ── Device / MAM state + vault wipe ────────────────────────────────────
//
// In-memory state for the MAM lifecycle. guard-core only caches these values;
// the device checkin / policy fetch that produces them is HTTP owned by the
// platform bridge, not this crate.

impl GuardCore {
    /// Provision a per-store SQLCipher key for `app_key` ('mail', 'drive', …),
    /// scoped so distinct apps get distinct keys. Biometric-gated upstream; the
    /// 32 bytes are consumed IN-PROCESS by offline-core's PRAGMA key and NEVER
    /// returned to JS or over the bridge.
    ///
    /// Intentional: key must not cross the bridge. offline-core calls this in-process.
    pub fn provision_store_key(&self, app_key: &str) -> Result<[u8; 32], GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        // The offline store may be the first encrypted data for a raw-key vault.
        let tx = self.encrypted_write(&conn)?;
        // self.key is the vault key unwrapped from the platform secure element
        // (Secure Enclave / DPAPI / freedesktop Secret Service).
        // Derive a per-appKey subkey via HKDF-SHA256 so 'mail' and 'drive' are
        // independently keyed and neither reveals the vault root.
        let key = Zeroizing::new(derive_subkey(&self.key, app_key.as_bytes()));
        tx.commit()?;
        Ok(*key)
    }

    fn valid_alias(alias: &str) -> bool {
        alias.len() == 32 && alias.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn decode_wrap(encoded: &str) -> Result<Vec<u8>, GuardError> {
        if encoded.is_empty() {
            return Err(GuardError::Crypto("empty key wrap".into()));
        }
        hex::decode(encoded).map_err(|e| GuardError::Crypto(e.to_string()))
    }

    fn recovery_wrap(encoded: Option<&str>) -> Result<Vec<u8>, GuardError> {
        let encoded =
            encoded.ok_or_else(|| GuardError::Crypto("no device recovery wrap".into()))?;
        Self::decode_wrap(encoded)
    }

    fn check_biometric_recovery(tx: &rusqlite::Transaction<'_>) -> Result<(), GuardError> {
        Self::recovery_wrap(Self::meta_text(tx, "kek_wrapped")?.as_deref())?;
        if Self::meta_text(tx, "kek_domain_wrapped")?.is_some() {
            return Err(GuardError::Crypto("conflicting key wraps".into()));
        }
        Ok(())
    }

    fn existing_alias(tx: &rusqlite::Transaction<'_>) -> Result<Option<String>, GuardError> {
        if let Some(v) = Self::meta_text(tx, "vault_id")? {
            if !Self::valid_alias(&v) {
                return Err(GuardError::Crypto("bad vault alias".into()));
            }
            return Ok(Some(v));
        }
        if Self::meta_text(tx, "kek_check")?.is_some() {
            return Err(GuardError::Crypto("missing vault alias".into()));
        }
        Ok(None)
    }

    /// Stable per-vault id (random, persisted in meta on first read) — the
    /// SecureStore alias. NOT hash(db_path): container paths move on restore.
    pub fn vault_alias(&self) -> Result<String, GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.active_transaction(&conn)?;
        if let Some(id) = Self::existing_alias(&tx)? {
            return Ok(id);
        }
        let id = hex::encode(rand::random::<[u8; 16]>());
        tx.execute(
            "INSERT INTO meta (key,value) VALUES ('vault_id',?1)",
            rusqlite::params![id],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Construct with a key obtained OUT-OF-BAND (keystore unwrap), skipping the
    /// passphrase KDF. Refuses on the wipe latch.
    pub fn new_with_key(db_path: String, key: [u8; 32]) -> Result<Arc<Self>, GuardError> {
        let conn = Connection::open(&db_path)?;
        db::schema::apply_migrations(&conn)?;
        Self::check_wipe(&conn)?;
        Ok(Self::from_connection(conn, key))
    }

    fn from_connection(conn: Connection, key: [u8; 32]) -> Arc<Self> {
        Arc::new(Self {
            conn: Mutex::new(conn),
            key: Zeroizing::new(key),
            state: Mutex::new(DeviceState {
                device_id: None,
                mam_policy: None,
                wipe_requested: false,
                took_device_fallback: false,
            }),
        })
    }

    /// Model M production open using the platform's OS keystore.
    pub fn open_keystore(db_path: String, reason: &str) -> Result<Arc<Self>, GuardError> {
        Self::new_with_keystore(db_path, crate::securestore::platform_secure_store(), reason)
    }

    /// Model M default open (design B). First run: random key → device-unlock wrap
    /// (`kek_wrapped`, ALWAYS the recovery root) + tier tag + RAW encrypted sentinel.
    /// Reopen: try the active tier's wrap; on biometric Invalidated/Unavailable fall
    /// back to `kek_wrapped`, drop the dead bio wrap, record tier=device, flag it.
    pub fn new_with_keystore(
        db_path: String,
        store: &dyn SecureStore,
        reason: &str,
    ) -> Result<Arc<Self>, GuardError> {
        use crate::securestore::SecureStoreError as S;
        // Single peek: latch + tier + ALL THREE wraps + alias, one connection (DRY, #10).
        let peek = {
            let conn = Connection::open(&db_path)?;
            db::schema::apply_migrations(&conn)?;
            let tx = conn.unchecked_transaction()?;
            Self::check_wipe(&tx)?;
            (
                Self::meta_text(&tx, "kek_wrapped")?,
                Self::meta_text(&tx, "kek_bio_wrapped")?,
                Self::meta_text(&tx, "kek_domain_wrapped")?,
                Self::meta_text(&tx, "kek_tier")?,
                Self::meta_text(&tx, "vault_id")?,
            )
        };
        let (device_hex, bio_hex, domain_hex, tier_tag, alias) = peek;

        // Re-open path: ANY wrap present ⇒ provisioned (a domain switch removes kek_wrapped,
        // so keying on device_hex alone would wrongly fall into first-run re-keying — #1 BLOCKER).
        if let (Some(tag), Some(alias)) = (tier_tag, alias) {
            if device_hex.is_some() || bio_hex.is_some() || domain_hex.is_some() {
                let tier = KeyTier::from_tag(&tag)
                    .ok_or_else(|| GuardError::Crypto("bad kek_tier".into()))?;
                if !Self::valid_alias(&alias) {
                    return Err(GuardError::Crypto("bad vault alias".into()));
                }
                if (domain_hex.is_some() && (device_hex.is_some() || bio_hex.is_some()))
                    || (tier == KeyTier::DeviceUnlock && bio_hex.is_some())
                {
                    return Err(GuardError::Crypto("conflicting key wraps".into()));
                }
                let mut fell_back = false;
                let key = match tier {
                    KeyTier::Biometric => {
                        let recovery = Self::recovery_wrap(device_hex.as_deref())?;
                        let biometric = match bio_hex.as_deref() {
                            Some(bio) => store.unwrap(
                                &alias,
                                &Self::decode_wrap(bio)?,
                                KeyTier::Biometric,
                                reason,
                            ),
                            None => Err(S::Invalidated),
                        };
                        match biometric {
                            Ok(k) => Zeroizing::new(k),
                            Err(S::Invalidated) | Err(S::Unavailable) => {
                                fell_back = true;
                                Zeroizing::new(store.unwrap(
                                    &alias,
                                    &recovery,
                                    KeyTier::DeviceUnlock,
                                    reason,
                                )?)
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    KeyTier::DomainSso => {
                        // domain wrap ONLY — no device fallback (off-domain lockout is the point)
                        let dom = domain_hex.as_ref().ok_or_else(|| {
                            GuardError::Crypto("domain tier without domain wrap".into())
                        })?;
                        Zeroizing::new(store.unwrap(
                            &alias,
                            &Self::decode_wrap(dom)?,
                            KeyTier::DomainSso,
                            reason,
                        )?) // Unavailable off-domain → SecureStoreUnavailable, NOT re-provision
                    }
                    KeyTier::DeviceUnlock => {
                        let dev = device_hex
                            .as_ref()
                            .ok_or_else(|| GuardError::Crypto("no device wrap".into()))?;
                        Zeroizing::new(store.unwrap(
                            &alias,
                            &Self::decode_wrap(dev)?,
                            KeyTier::DeviceUnlock,
                            reason,
                        )?)
                    }
                };
                let guard = Self::new_with_key(db_path, *key)?;
                // Recheck the snapshot after the provider call. A concurrent
                // tier change or wipe must also prevent a persistent fallback.
                {
                    let conn = guard
                        .conn
                        .lock()
                        .map_err(|_| GuardError::Database("lock".into()))?;
                    let tx = guard.active_transaction(&conn)?;
                    if Self::meta_text(&tx, "kek_tier")?.as_ref() != Some(&tag)
                        || Self::meta_text(&tx, "vault_id")?.as_ref() != Some(&alias)
                        || Self::meta_text(&tx, "kek_wrapped")? != device_hex
                        || Self::meta_text(&tx, "kek_bio_wrapped")? != bio_hex
                        || Self::meta_text(&tx, "kek_domain_wrapped")? != domain_hex
                    {
                        return Err(GuardError::Crypto("vault metadata changed".into()));
                    }
                    if fell_back {
                        tx.execute("DELETE FROM meta WHERE key='kek_bio_wrapped'", [])?;
                        tx.execute("UPDATE meta SET value='device' WHERE key='kek_tier'", [])?;
                        tx.commit()?;
                        guard
                            .state
                            .lock()
                            .map_err(|_| GuardError::Database("lock".into()))?
                            .took_device_fallback = true;
                    }
                }
                return Ok(guard);
            }
        }

        Self::provision(db_path, store, false)
    }

    // Never replace a partial vault on ordinary open. Stage a fresh alias so a
    // failed recovery cannot invalidate the old provider entry or clear a wipe.
    fn provision(
        db_path: String,
        store: &dyn SecureStore,
        replace: bool,
    ) -> Result<Arc<Self>, GuardError> {
        let conn = Connection::open(db_path)?;
        db::schema::apply_migrations(&conn)?;
        let tx = conn.unchecked_transaction()?;
        let old_alias = if replace {
            Self::meta_text(&tx, "vault_id")?
        } else {
            Self::check_wipe(&tx)?;
            let occupied: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM meta) OR EXISTS(SELECT 1 FROM totp_accounts)
                 OR EXISTS(SELECT 1 FROM vault_items)",
                [],
                |r| r.get(0),
            )?;
            if occupied {
                return Err(GuardError::Crypto("incomplete vault metadata".into()));
            }
            None
        };

        let key = Zeroizing::new(rand::random::<[u8; 32]>());
        let alias = hex::encode(rand::random::<[u8; 16]>());
        let check = db::store::enc_text(&key, "ok")?;
        let blob = store.wrap(&alias, &key, KeyTier::DeviceUnlock)?;
        let persist = || -> Result<(), GuardError> {
            if replace {
                Self::purge(&tx)?;
            }
            tx.execute(
                "INSERT INTO meta (key,value) VALUES ('vault_id',?1), ('kek_check',?2)",
                rusqlite::params![alias, check],
            )?;
            Self::persist_wrapped_key(&tx, KeyTier::DeviceUnlock, &blob)?;
            tx.commit()?;
            Ok(())
        };
        if let Err(error) = persist() {
            let _ = store.clear(&alias);
            return Err(error);
        }
        if let Some(old) = old_alias.filter(|alias| Self::valid_alias(alias)) {
            let _ = store.clear(&old);
        }
        Ok(Self::from_connection(conn, *key))
    }

    pub fn took_device_fallback(&self) -> bool {
        self.state
            .lock()
            .map(|s| s.took_device_fallback)
            .unwrap_or(false)
    }

    fn persist_wrapped_key(
        tx: &rusqlite::Transaction<'_>,
        tier: KeyTier,
        blob: &[u8],
    ) -> Result<(), GuardError> {
        if blob.is_empty() {
            return Err(GuardError::Crypto("empty key wrap".into()));
        }
        let slot = match tier {
            KeyTier::DeviceUnlock => "kek_wrapped",
            KeyTier::Biometric => "kek_bio_wrapped",
            KeyTier::DomainSso => "kek_domain_wrapped",
        };
        tx.execute(
            "INSERT OR REPLACE INTO meta (key,value) VALUES (?1,?2), ('kek_tier',?3)",
            rusqlite::params![slot, hex::encode(blob), tier.as_tag()],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn exported_key_for_test(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn store_device_id(&self, device_id: String) {
        if let Ok(mut state) = self.state.lock() {
            state.device_id = Some(device_id);
        }
    }

    pub fn store_mam_policy(&self, policy: MamPolicy) {
        if let Ok(mut state) = self.state.lock() {
            state.mam_policy = Some(policy);
        }
    }

    pub fn get_mam_policy(&self) -> Option<MamPolicy> {
        self.state.lock().ok()?.mam_policy.clone()
    }

    fn purge(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
        tx.execute("DELETE FROM totp_accounts", [])?;
        tx.execute("DELETE FROM vault_items", [])?;
        tx.execute("DELETE FROM meta WHERE key IS NOT 'kdf_params'", [])?;
        Ok(())
    }

    /// Remote wipe: irreversibly destroy every secret in the vault and latch the
    /// device closed DURABLY. Deletes all TOTP seeds, vault items, the ECDH push
    /// secret key, and every secure-store entry; only the non-secret KDF salt and
    /// the wiped latch survive. The latch is persisted (`meta.wiped`), so a
    /// force-quit + relaunch cannot resurrect access — `new()` reads it back and
    /// `is_wiped()` stays true until `clear_wiped()` on a successful re-enrolment.
    pub fn mark_wiped(&self) -> Result<(), GuardError> {
        self.wipe(None)
    }

    fn wipe(&self, store: Option<&dyn SecureStore>) -> Result<(), GuardError> {
        let (alias, result) = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| GuardError::Database("lock".into()))?;
            let tx = conn.unchecked_transaction()?;
            self.check_vault_key(&tx)?;
            let alias = store
                .and_then(|_| Self::meta_text(&tx, "vault_id").ok().flatten())
                .filter(|id| Self::valid_alias(id));
            Self::purge(&tx)?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (key,value) VALUES ('wiped','1')",
                [],
            )?;
            tx.commit()?;
            (alias, self.finish_wipe(&conn))
        };
        // Commit removed the alias, so a retry cannot clear it after a cleanup error.
        if let (Some(store), Some(alias)) = (store, alias) {
            let _ = store.clear(&alias);
        }
        result
    }

    fn finish_wipe(&self, conn: &Connection) -> Result<(), GuardError> {
        // The logical wipe is durable even if physical cleanup fails.
        self.state
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?
            .wipe_requested = true;
        // secure_delete (set at open) zeroed the freed rows; VACUUM rebuilds the
        // file so no stale ciphertext lingers on the free list, and the WAL
        // checkpoint(TRUNCATE) drops the -wal frames that held the deletes — so
        // the ciphertext is gone from disk, not just logically deleted.
        conn.execute_batch("VACUUM")?;
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy != 0 {
            return Err(GuardError::Database("wipe checkpoint busy".into()));
        }
        Ok(())
    }

    pub fn is_wiped(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return true;
        };
        Self::check_wipe(&conn).is_err()
            || self.state.lock().map(|s| s.wipe_requested).unwrap_or(true)
    }

    /// mark_wiped + best-effort clear of the hardware KEK. The meta-wipe (which
    /// deletes kek_wrapped/kek_tier) is authoritative and runs first; clear is best-effort.
    pub fn mark_wiped_with_store(&self, store: &dyn SecureStore) -> Result<(), GuardError> {
        self.wipe(Some(store))
    }

    /// Recovery for a wiped or domain-orphaned vault: clear the latch, drop stale
    /// wraps, generate a fresh random key, wrap device-unlock. Caller re-syncs the
    /// (now empty) offline cache + re-enrols server-side secrets.
    pub fn reprovision(db_path: String, store: &dyn SecureStore) -> Result<Arc<Self>, GuardError> {
        Self::provision(db_path, store, true)
    }

    /// Re-wrap self.key at `tier` (design B). Caller must already be unlocked.
    ///   Biometric  → ADD kek_bio_wrapped (device recovery wrap kept)
    ///   DeviceUnlock → DELETE kek_bio_wrapped (device wrap kept), tier=device
    ///   DomainSso  → REPLACE: write kek_domain_wrapped, DELETE kek_wrapped + kek_bio_wrapped (off-domain lockout, no fallback)
    pub fn set_unlock_tier(
        &self,
        store: &dyn SecureStore,
        tier: KeyTier,
    ) -> Result<(), GuardError> {
        if !store.available(tier) {
            return Err(GuardError::SecureStoreUnavailable);
        }
        let existing = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| GuardError::Database("lock".into()))?;
            let tx = self.active_transaction(&conn)?;
            if tier == KeyTier::Biometric {
                Self::check_biometric_recovery(&tx)?;
            }
            Self::existing_alias(&tx)?
        };
        // Publish a first alias only with its wrap. An alias alone blocks ordinary open.
        let fresh = existing.is_none();
        let alias = existing.unwrap_or_else(|| hex::encode(rand::random::<[u8; 16]>()));
        let blob = store.wrap(&alias, &self.key, tier)?;
        let result = self.commit_unlock_tier(&alias, fresh, tier, &blob);
        if fresh && result.is_err() {
            let _ = store.clear(&alias);
        }
        result
    }

    fn commit_unlock_tier(
        &self,
        alias: &str,
        fresh: bool,
        tier: KeyTier,
        blob: &[u8],
    ) -> Result<(), GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = self.active_transaction(&conn)?;
        if Self::existing_alias(&tx)?.as_deref() != (!fresh).then_some(alias) {
            return Err(GuardError::Crypto("vault alias changed".into()));
        }
        if fresh {
            tx.execute(
                "INSERT INTO meta (key,value) VALUES ('vault_id',?1)",
                [alias],
            )?;
        }
        // A raw-key vault needs its sentinel when it acquires its first wrap.
        if Self::meta_text(&tx, "kek_check")?.is_none() {
            tx.execute(
                "INSERT INTO meta (key,value) VALUES ('kek_check',?1)",
                [db::store::enc_text(&self.key, "ok")?],
            )?;
        }
        Self::persist_wrapped_key(&tx, tier, blob)?;
        match tier {
            KeyTier::Biometric => Self::check_biometric_recovery(&tx)?,
            KeyTier::DeviceUnlock => {
                tx.execute(
                    "DELETE FROM meta WHERE key IN ('kek_bio_wrapped','kek_domain_wrapped')",
                    [],
                )?;
            }
            KeyTier::DomainSso => {
                tx.execute(
                    "DELETE FROM meta WHERE key IN ('kek_wrapped','kek_bio_wrapped')",
                    [],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Clear the wipe latch after a successful re-enrolment (a fresh device
    /// checkin with valid credentials). Without this a wiped device would be
    /// permanently bricked even for its legitimate owner.
    pub fn clear_wiped(&self) -> Result<(), GuardError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?;
        let tx = conn.unchecked_transaction()?;
        // Clearing a latch must never make pre-wipe secrets readable again.
        tx.execute(
            "DELETE FROM meta WHERE key='wiped'
             AND NOT EXISTS(SELECT 1 FROM totp_accounts)
             AND NOT EXISTS(SELECT 1 FROM vault_items)
             AND NOT EXISTS(SELECT 1 FROM meta
                            WHERE key IS NOT 'kdf_params' AND key IS NOT 'wiped')",
            [],
        )?;
        Self::check_wipe(&tx)?;
        tx.commit()?;
        self.state
            .lock()
            .map_err(|_| GuardError::Database("lock".into()))?
            .wipe_requested = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_alias_is_stable_and_random() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        let a1 = g.vault_alias().unwrap();
        let a2 = g.vault_alias().unwrap();
        assert_eq!(a1, a2, "alias stable within a vault");
        assert!(a1.len() >= 16, "alias is a real random id, not a path");
    }

    #[test]
    fn new_with_key_opens_same_vault_as_keystore() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        g.meta_set("probe".into(), "hi".into()).unwrap();
        let key = *g.exported_key_for_test(); // test-only accessor, see Step 2
        drop(g);
        let g2 = GuardCore::new_with_key(db, key).unwrap();
        assert_eq!(g2.meta_get("probe".into()).unwrap().as_deref(), Some("hi"));
    }

    #[test]
    fn keystore_provisions_then_reopens_silently() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        {
            // first run: provisions a random key at device-unlock tier
            let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
            g.meta_set("probe".into(), "hi".into()).unwrap();
            let conn = g.conn.lock().unwrap();
            let tier: String = conn
                .query_row("SELECT value FROM meta WHERE key='kek_tier'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(tier, "device");
            assert!(conn
                .query_row("SELECT value FROM meta WHERE key='kek_wrapped'", [], |r| {
                    r.get::<_, String>(0)
                })
                .is_ok());
            // sentinel is NOT in the ss: KV namespace (a raw meta row), so a bridge meta_delete can't reach it (#4)
            assert!(conn
                .query_row("SELECT value FROM meta WHERE key='kek_check'", [], |r| {
                    r.get::<_, String>(0)
                })
                .is_ok());
            assert!(conn
                .query_row("SELECT value FROM meta WHERE key='ss:kek_check'", [], |r| r
                    .get::<_, String>(0))
                .is_err());
        }
        let g2 = GuardCore::new_with_keystore(db, &store, "open").unwrap();
        assert_eq!(g2.meta_get("probe".into()).unwrap().as_deref(), Some("hi"));
        assert!(
            !g2.took_device_fallback(),
            "clean device reopen is not a fallback"
        );
    }

    #[test]
    fn keystore_generated_key_is_random_not_passphrase_derived() {
        let dir = tempfile::tempdir().unwrap();
        let db1 = dir.path().join("a.db").to_string_lossy().to_string();
        let db2 = dir.path().join("b.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let g1 = GuardCore::new_with_keystore(db1, &store, "open").unwrap();
        let g2 = GuardCore::new_with_keystore(db2, &store, "open").unwrap();
        assert_ne!(
            g1.exported_key_for_test(),
            g2.exported_key_for_test(),
            "each vault gets an independent random key"
        );
    }

    #[test]
    fn failed_first_wrap_leaves_empty_vault_ready_for_ordinary_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().into_owned();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let raw = GuardCore::new_with_key(db.clone(), rand::random()).unwrap();
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER reject_wrap BEFORE INSERT ON meta WHEN NEW.key='kek_wrapped'
             BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
        assert!(matches!(
            raw.set_unlock_tier(&store, KeyTier::DeviceUnlock),
            Err(GuardError::Database(message)) if message.contains("fixture")
        ));
        assert!(GuardCore::meta_text(&conn, "vault_id").unwrap().is_none());
        conn.execute_batch("DROP TRIGGER reject_wrap").unwrap();
        GuardCore::new_with_keystore(db, &store, "retry").unwrap();
    }

    #[test]
    fn first_wrap_preserves_raw_key_data_and_replaced_handles_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().into_owned();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let raw = GuardCore::new_with_key(db.clone(), rand::random()).unwrap();
        raw.meta_set("probe".into(), "original".into()).unwrap();
        raw.set_unlock_tier(&store, KeyTier::DeviceUnlock).unwrap();
        let reopened = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        assert_eq!(
            reopened.meta_get("probe".into()).unwrap().as_deref(),
            Some("original")
        );
        let replacement = GuardCore::reprovision(db, &store).unwrap();
        replacement.meta_set("probe".into(), "new".into()).unwrap();
        assert!(matches!(
            raw.meta_delete("probe".into()),
            Err(GuardError::Crypto(_))
        ));
        assert!(matches!(
            reopened.provision_store_key("mail"),
            Err(GuardError::Crypto(_))
        ));
        assert!(matches!(raw.mark_wiped(), Err(GuardError::Crypto(_))));
        assert!(matches!(
            reopened.mark_wiped_with_store(&store),
            Err(GuardError::Crypto(_))
        ));
        assert!(!replacement.is_wiped());
        assert_eq!(
            replacement.meta_get("probe".into()).unwrap().as_deref(),
            Some("new")
        );
    }

    #[test]
    fn failed_provisioning_preserves_the_previous_vault_or_wipe() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().into_owned();
        let store = crate::securestore::fake::FakeSecureStore::new();
        store.set_available(KeyTier::DeviceUnlock, false);
        assert!(matches!(
            GuardCore::new_with_keystore(db.clone(), &store, "create"),
            Err(GuardError::SecureStoreUnavailable)
        ));
        let conn = Connection::open(&db).unwrap();
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);

        store.set_available(KeyTier::DeviceUnlock, true);
        let vault = GuardCore::new_with_keystore(db.clone(), &store, "retry").unwrap();
        vault.meta_set("probe".into(), "original".into()).unwrap();
        let alias = vault.vault_alias().unwrap();
        conn.execute_batch(
            "CREATE TRIGGER reject_wrap BEFORE INSERT ON meta WHEN NEW.key='kek_wrapped'
             BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
        assert!(matches!(
            GuardCore::reprovision(db.clone(), &store),
            Err(GuardError::Database(_))
        ));
        let reopened = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        assert_eq!(reopened.vault_alias().unwrap(), alias);
        assert_eq!(
            reopened.meta_get("probe".into()).unwrap().as_deref(),
            Some("original")
        );
        conn.execute_batch("DROP TRIGGER reject_wrap").unwrap();
        vault.mark_wiped().unwrap();
        store.set_available(KeyTier::DeviceUnlock, false);
        assert!(matches!(
            GuardCore::reprovision(db.clone(), &store),
            Err(GuardError::SecureStoreUnavailable)
        ));
        assert!(matches!(
            GuardCore::new_with_keystore(db, &store, "open"),
            Err(GuardError::Wiped)
        ));
    }

    #[test]
    fn reprovision_recovers_a_wiped_vault_with_a_fresh_key() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let old_key = {
            let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
            let k = *g.exported_key_for_test();
            // ponytail: Task 7's mark_wiped_with_store doesn't exist yet — mark_wiped()
            // sets the same durable 'wiped' latch this test needs; upgrade when T7 lands.
            g.mark_wiped().unwrap(); // remote wipe
            k
        };
        // normal open is refused
        assert!(matches!(
            GuardCore::new_with_keystore(db.clone(), &store, "x"),
            Err(GuardError::Wiped)
        ));
        // reprovision recovers with a NEW random key
        let g2 = GuardCore::reprovision(db, &store).unwrap();
        assert!(!g2.is_wiped());
        assert_ne!(
            g2.exported_key_for_test(),
            &old_key,
            "reprovision generates a fresh key"
        );
    }

    #[test]
    fn upgrade_to_biometric_then_reopen_uses_biometric_tier() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        {
            let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
            g.meta_set("probe".into(), "hi".into()).unwrap();
            g.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
            let conn = g.conn.lock().unwrap();
            assert_eq!(
                conn.query_row("SELECT value FROM meta WHERE key='kek_tier'", [], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap(),
                "biometric"
            );
            // design B: the device recovery wrap is STILL present alongside the bio wrap
            assert!(conn
                .query_row("SELECT value FROM meta WHERE key='kek_wrapped'", [], |r| {
                    r.get::<_, String>(0)
                })
                .is_ok());
            assert!(conn
                .query_row(
                    "SELECT value FROM meta WHERE key='kek_bio_wrapped'",
                    [],
                    |r| r.get::<_, String>(0)
                )
                .is_ok());
        }
        let g2 = GuardCore::new_with_keystore(db, &store, "unlock").unwrap();
        assert_eq!(g2.meta_get("probe".into()).unwrap().as_deref(), Some("hi"));
    }

    #[test]
    fn biometric_invalidation_falls_back_to_device_and_reverts_tier() {
        // THE design-B path: enter biometric tier, invalidate the biometric KEK, reopen.
        // Open must SUCCEED via the device wrap (no data loss), revert to device tier, and flag it.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        {
            let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
            g.meta_set("probe".into(), "hi".into()).unwrap();
            g.set_unlock_tier(&store, KeyTier::Biometric).unwrap();
        }
        store.invalidate(); // user added a fingerprint → biometric KEK dead
        let g2 = GuardCore::new_with_keystore(db.clone(), &store, "unlock").unwrap();
        assert_eq!(
            g2.meta_get("probe".into()).unwrap().as_deref(),
            Some("hi"),
            "no data loss — device wrap recovered self.key"
        );
        assert!(g2.took_device_fallback(), "UI is told to offer re-enrol");
        // tier reverted to device + the dead bio wrap was dropped
        let conn = g2.conn.lock().unwrap();
        assert_eq!(
            conn.query_row("SELECT value FROM meta WHERE key='kek_tier'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
            "device"
        );
        assert!(conn
            .query_row(
                "SELECT value FROM meta WHERE key='kek_bio_wrapped'",
                [],
                |r| r.get::<_, String>(0)
            )
            .is_err());
    }

    #[test]
    fn domain_tier_replaces_device_wrap() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let g = GuardCore::new_with_keystore(db, &store, "open").unwrap();
        g.set_unlock_tier(&store, KeyTier::DomainSso).unwrap();
        let conn = g.conn.lock().unwrap();
        assert_eq!(
            conn.query_row("SELECT value FROM meta WHERE key='kek_tier'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
            "domain"
        );
        assert!(conn
            .query_row(
                "SELECT value FROM meta WHERE key='kek_domain_wrapped'",
                [],
                |r| r.get::<_, String>(0)
            )
            .is_ok());
        assert!(
            conn.query_row("SELECT value FROM meta WHERE key='kek_wrapped'", [], |r| {
                r.get::<_, String>(0)
            })
            .is_err(),
            "domain replaces device (no fallback — off-domain lockout)"
        );
    }

    #[test]
    fn domain_tier_reopen_uses_domain_wrap_not_reprovision() {
        // #1 regression: after a domain switch, kek_wrapped is gone; reopen MUST unwrap the
        // domain wrap and preserve data — NOT fall through to first-run re-keying.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let key0 = {
            let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
            g.meta_set("probe".into(), "hi".into()).unwrap();
            g.set_unlock_tier(&store, KeyTier::DomainSso).unwrap();
            *g.exported_key_for_test()
        };
        let g2 = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        assert_eq!(
            g2.exported_key_for_test(),
            &key0,
            "same key recovered via domain wrap, NOT a fresh re-provision"
        );
        assert_eq!(
            g2.meta_get("probe".into()).unwrap().as_deref(),
            Some("hi"),
            "no data loss"
        );
        // off-domain: domain unwrap unavailable → error, still NOT a silent re-provision
        store.set_available(KeyTier::DomainSso, false);
        assert!(matches!(
            GuardCore::new_with_keystore(db, &store, "open"),
            Err(GuardError::SecureStoreUnavailable)
        ));
    }

    #[test]
    fn reopen_wrong_key_fails_fast_with_mismatch_not_wrongpassphrase() {
        struct BadStore;
        impl crate::securestore::SecureStore for BadStore {
            fn wrap(
                &self,
                _a: &str,
                _k: &[u8; 32],
                _t: crate::securestore::KeyTier,
            ) -> Result<Vec<u8>, crate::securestore::SecureStoreError> {
                Ok(vec![1])
            }
            fn unwrap(
                &self,
                _a: &str,
                _b: &[u8],
                _t: crate::securestore::KeyTier,
                _r: &str,
            ) -> Result<[u8; 32], crate::securestore::SecureStoreError> {
                Ok([9u8; 32])
            }
            fn clear(&self, _a: &str) -> Result<(), crate::securestore::SecureStoreError> {
                Ok(())
            }
            fn available(&self, _t: crate::securestore::KeyTier) -> bool {
                true
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        {
            let _ = GuardCore::new_with_keystore(
                db.clone(),
                &crate::securestore::fake::FakeSecureStore::new(),
                "open",
            )
            .unwrap();
        }
        // garbage key → sentinel dec fails (WrongPassphrase internally) → surfaced as the mismatch Crypto error, not WrongPassphrase (#8)
        // ponytail: .err().unwrap() not .unwrap_err() — GuardCore isn't Debug (holds a
        // rusqlite::Connection), so unwrap_err()'s Ok-side Debug bound won't compile.
        let e = GuardCore::new_with_keystore(db, &BadStore, "x")
            .err()
            .unwrap();
        assert!(
            matches!(e, GuardError::Crypto(ref m) if m.contains("mismatch")),
            "wrong key must fail-fast as key-mismatch, got {e:?}"
        );
    }

    #[test]
    fn reprovision_of_a_non_wiped_vault_purges_stale_old_key_ciphertext() {
        // domain-orphan path: NO wipe preceded, so old-key rows (TOTP/ECDH/ss:*) exist.
        // reprovision must clear them, else get_or_create_ecdh_public_key errors forever (#3).
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        {
            let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
            // ponytail: plan's demo secret (JBSWY3DPEHPK3PXP, 80 bits) is rejected by the
            // totp-rs 128-bit-minimum check this repo's parser enforces; doubled to 160 bits.
            g.add_totp_account("otpauth://totp/x?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP".into())
                .unwrap();
            g.get_or_create_ecdh_public_key().unwrap(); // writes ecdh_sk_enc under the OLD key
        }
        // reprovision WITHOUT a prior wipe (simulates leaving the domain)
        let g2 = GuardCore::reprovision(db, &store).unwrap();
        assert!(g2.list_accounts().unwrap().is_empty(), "stale TOTP purged");
        // regeneration works: the old ecdh_sk_enc is gone, so this creates a fresh one under the new key
        assert!(
            g2.get_or_create_ecdh_public_key().is_ok(),
            "no stale-ciphertext poison"
        );
    }

    #[test]
    fn wipe_removes_wrapped_key_and_blocks_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let g = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        g.mark_wiped_with_store(&store).unwrap();
        assert!(g.is_wiped());
        // reopen refused by the durable latch → Wiped (NOT NotFound — the bridge 'wiped' discriminant, #2/#7)
        assert!(matches!(
            GuardCore::new_with_keystore(db, &store, "x"),
            Err(GuardError::Wiped)
        ));
    }

    fn assert_wipe_rollback(conn: &Connection, vault: &GuardCore, store: &dyn SecureStore) {
        conn.execute_batch(
            "CREATE TRIGGER reject_latch BEFORE INSERT ON meta WHEN NEW.key='wiped'
             BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )
        .unwrap();
        assert!(matches!(
            vault.mark_wiped_with_store(store),
            Err(GuardError::Database(_))
        ));
        conn.execute_batch("DROP TRIGGER reject_latch").unwrap();
    }

    #[test]
    fn failed_wipe_does_not_create_an_alias_in_an_empty_vault() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().into_owned();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let vault = GuardCore::new_with_key(db.clone(), rand::random()).unwrap();
        let conn = Connection::open(&db).unwrap();
        assert_wipe_rollback(&conn, &vault, &store);
        assert!(GuardCore::meta_text(&conn, "vault_id").unwrap().is_none());
        GuardCore::new_with_keystore(db, &store, "create").unwrap();
    }

    #[test]
    fn wipe_clears_provider_only_after_commit_even_when_checkpoint_is_busy() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().into_owned();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let vault = GuardCore::new_with_keystore(db.clone(), &store, "open").unwrap();
        let alias = vault.vault_alias().unwrap();
        let reader = Connection::open(&db).unwrap();
        assert_wipe_rollback(&reader, &vault, &store);
        GuardCore::new_with_keystore(db, &store, "reopen").unwrap();

        vault
            .conn
            .lock()
            .unwrap()
            .busy_timeout(std::time::Duration::ZERO)
            .unwrap();
        let snapshot = reader.unchecked_transaction().unwrap();
        let wrapped = GuardCore::meta_text(&snapshot, "kek_wrapped").unwrap();
        let blob = GuardCore::recovery_wrap(wrapped.as_deref()).unwrap();
        assert!(matches!(
            vault.mark_wiped_with_store(&store),
            Err(GuardError::Database(message)) if message == "wipe checkpoint busy"
        ));
        assert!(vault.is_wiped());
        assert!(matches!(
            store.unwrap(&alias, &blob, KeyTier::DeviceUnlock, "reopen"),
            Err(SecureStoreError::Invalidated)
        ));
        drop(snapshot);
        assert!(matches!(
            GuardCore::check_wipe(&reader),
            Err(GuardError::Wiped)
        ));
        vault.mark_wiped_with_store(&store).unwrap();
    }

    #[test]
    fn wipe_still_succeeds_when_clear_errors() {
        struct ErrClear;
        impl SecureStore for ErrClear {
            fn wrap(
                &self,
                _a: &str,
                _k: &[u8; 32],
                _t: KeyTier,
            ) -> Result<Vec<u8>, SecureStoreError> {
                Ok(vec![1])
            }
            fn unwrap(
                &self,
                _a: &str,
                _b: &[u8],
                _t: KeyTier,
                _r: &str,
            ) -> Result<[u8; 32], SecureStoreError> {
                Ok([0u8; 32])
            }
            fn clear(&self, _a: &str) -> Result<(), SecureStoreError> {
                Err(SecureStoreError::Failed("keystore down".into()))
            }
            fn available(&self, _t: KeyTier) -> bool {
                true
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("guard.db").to_string_lossy().to_string();
        let store = crate::securestore::fake::FakeSecureStore::new();
        let g = GuardCore::new_with_keystore(db, &store, "open").unwrap();
        g.mark_wiped_with_store(&ErrClear).unwrap(); // clear errs, wipe still succeeds
        assert!(g.is_wiped());
    }

    #[test]
    fn errors_never_contain_key_bytes() {
        // Both the GuardError conversion AND SecureStoreError's own Debug must not embed key bytes.
        let inner = SecureStoreError::Failed(format!("{:?}", [0xABu8; 32]));
        let converted = GuardError::from(SecureStoreError::Failed(format!("{:?}", [0xABu8; 32])));
        let s = format!("{inner:?} {converted} {converted:?}"); // SecureStoreError Debug is hand-written (Task 1) == Display → checks the raw type too (#12)
        assert!(
            !s.contains("171, 171"),
            "error text must not carry key bytes"
        );
        assert!(!s.to_lowercase().contains("ab, ab"));
        // the GuardError conversion drops the inner string entirely (Display + Debug are the static variant text)
        assert!(!format!("{converted} {converted:?}").contains("171"));
    }
}
