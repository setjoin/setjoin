//! Native capability session authority for the Electron desktop adapter.
//!
//! The session owns the security guard and the lazily-created offline engine.
//! Runtime adapters supply paths and marshal errors; keys never cross this API.
//! Token-bound callers use [`CapabilitySession::open_scoped_keystore`] and
//! present the original [`SessionScope`] on each borrow.
//! [`revocation_company_fence`] binds an owned scoped session to a verified
//! ERP grant and checks live authority before each operation.

#![forbid(unsafe_code)]

mod epoch;
pub mod revocation_company_fence;

pub use epoch::SessionScope;

use guard_core::GuardCore;
use offline_core::OfflineCore;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("vault locked")]
    Locked,
    #[error(transparent)]
    Guard(#[from] guard_core::GuardError),
    #[error(transparent)]
    Offline(#[from] offline_core::OfflineError),
}

/// Normalize the bridge's intentionally small crypto-profile vocabulary.
/// Unknown profiles pass through so `OfflineCore` remains the cipher authority.
pub fn normalize_profile(profile: Option<&str>) -> String {
    match profile.unwrap_or_default() {
        "" => "standard".into(),
        "SMx" => "smx".into(),
        value => value.into(),
    }
}

const RETIRED_DEVICE_KEY: &str = "recovery_device_id_v1";
const RETIRED_WITNESSES: &str = "continuity-token:";

#[derive(Default)]
pub struct CapabilitySession {
    fence: epoch::SessionFence,
    guard: Option<Arc<GuardCore>>,
    offline: Option<Arc<OfflineCore>>,
}

impl CapabilitySession {
    /// Open or provision the vault via an injected `SecureStore`, replacing any
    /// prior capability generation. A failed attempt is fail-closed and cannot
    /// leave an older unlocked core reachable.
    pub fn open_keystore(
        &mut self,
        db_path: String,
        store: &dyn guard_core::SecureStore,
        reason: &str,
    ) -> Result<bool, SessionError> {
        self.retire();
        if self.fence.is_scoped() {
            return Err(SessionError::Locked);
        }
        self.guard = Some(Self::unlock(db_path, store, reason)?);
        Ok(true)
    }

    fn unlock(
        db_path: String,
        store: &dyn guard_core::SecureStore,
        reason: &str,
    ) -> Result<Arc<GuardCore>, SessionError> {
        let core = GuardCore::new_with_keystore(db_path, store, reason)?;
        // Independent stores may be interrupted between unlock and mail open.
        // Retrying this one statement does not depend on a mail version marker.
        core.meta_retire(RETIRED_DEVICE_KEY, RETIRED_WITNESSES)?;
        Ok(core)
    }

    /// Open or provision the vault using the platform OS keystore (Model M).
    pub fn open(&mut self, db_path: String, reason: &str) -> Result<bool, SessionError> {
        self.open_keystore(
            db_path,
            guard_core::securestore::platform_secure_store(),
            reason,
        )
    }

    /// Availability to unscoped callers. Scoped access always requires a fresh check.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked_guard().is_some()
    }

    /// An absent or scoped vault exposes no wipe status to the desktop bridge.
    pub fn unscoped_vault_is_wiped(&self) -> bool {
        !self.fence.is_scoped() && self.guard.as_ref().is_some_and(|guard| guard.is_wiped())
    }

    fn unlocked_guard(&self) -> Option<&Arc<GuardCore>> {
        self.guard
            .as_ref()
            .filter(|guard| !self.fence.is_scoped() && !guard.is_wiped())
    }

    /// Trusted native capabilities such as TOTP, push, and MAM may borrow the
    /// guard without receiving any key material.
    pub fn guard_core(&self) -> Result<Arc<GuardCore>, SessionError> {
        self.guard_core_if_unlocked().ok_or(SessionError::Locked)
    }

    /// Null form used only by operations whose established locked contract is
    /// an absent result rather than an exception.
    pub fn guard_core_if_unlocked(&self) -> Option<Arc<GuardCore>> {
        self.unlocked_guard().cloned()
    }

    pub fn offline_core(&mut self) -> Result<Arc<OfflineCore>, SessionError> {
        if !self.is_unlocked() {
            return Err(SessionError::Locked);
        }
        self.cached_offline().cloned()
    }

    fn cached_offline(&mut self) -> Result<&Arc<OfflineCore>, SessionError> {
        let guard = self.guard.as_ref().ok_or(SessionError::Locked)?;
        Ok(self
            .offline
            .get_or_insert_with(|| OfflineCore::for_shell(guard.clone())))
    }

    pub fn secure_get(&self, key: String) -> Result<Option<String>, SessionError> {
        let Some(core) = self.guard_core_if_unlocked() else {
            return Ok(None);
        };
        core.meta_get(key).map_err(SessionError::Guard)
    }

    pub fn secure_set(&self, key: String, value: String) -> Result<(), SessionError> {
        let guard = self.guard_core()?;
        if key == RETIRED_DEVICE_KEY
            || key
                .strip_prefix(RETIRED_WITNESSES)
                .is_some_and(|suffix| !suffix.is_empty())
        {
            return Err(SessionError::Guard(guard_core::GuardError::Database(
                "retired device key".into(),
            )));
        }
        guard.meta_set(key, value).map_err(SessionError::Guard)
    }

    pub fn secure_remove(&self, key: String) -> Result<(), SessionError> {
        self.guard_core()?
            .meta_delete(key)
            .map_err(SessionError::Guard)
    }

    pub fn open_store(
        &mut self,
        app_key: String,
        db_path: String,
        profile: Option<&str>,
    ) -> Result<(), SessionError> {
        self.offline_core()?
            .open_store(app_key, db_path, normalize_profile(profile))
            .map_err(map_offline)
    }

    pub fn is_store_open(&mut self, app_key: String) -> Result<bool, SessionError> {
        Ok(self.offline_core()?.is_open(app_key))
    }

    pub fn exec(
        &mut self,
        app_key: String,
        sql: String,
        params_json: String,
    ) -> Result<u64, SessionError> {
        self.offline_core()?
            .exec(app_key, sql, params_json)
            .map_err(map_offline)
    }

    pub fn query(
        &mut self,
        app_key: String,
        sql: String,
        params_json: String,
    ) -> Result<String, SessionError> {
        self.offline_core()?
            .query(app_key, sql, params_json)
            .map_err(map_offline)
    }

    pub fn wipe_store(&mut self, app_key: String) -> Result<(), SessionError> {
        self.offline_core()?.wipe(app_key).map_err(map_offline)
    }

    /// E4-I authorized atomic job batch: validate + execute ONE bounded batch
    /// in ONE native transaction (`statements_json` = array of {sql, params?};
    /// `budget_json` = {maxStatements, maxParamBytes}). Returns total rows
    /// changed; the batch commits entirely or applies nothing.
    pub fn transaction_batch(
        &mut self,
        app_key: String,
        statements_json: String,
        budget_json: String,
    ) -> Result<u64, SessionError> {
        self.offline_core()?
            .transaction_batch(app_key, statements_json, budget_json)
            .map_err(map_offline)
    }

    /// E4-I versioned store migration: drive the bundled per-app manifest to
    /// `target_version`; each step commits atomically with its version row.
    /// Returns the resulting schema version.
    pub fn migrate_store(
        &mut self,
        app_key: String,
        target_version: i64,
    ) -> Result<i64, SessionError> {
        self.offline_core()?
            .migrate_store(app_key, target_version)
            .map_err(map_offline)
    }

    /// The shell never supplies an application key for cache operations.
    pub fn attachment_offset(&mut self, sha: &str, size: u64) -> Result<Option<u64>, SessionError> {
        self.offline_core()?
            .attachment_offset("mail", sha, size)
            .map_err(map_offline)
    }

    pub fn append_attachment(
        &mut self,
        sha: &str,
        size: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, SessionError> {
        self.offline_core()?
            .append_attachment("mail", sha, size, offset, bytes)
            .map_err(map_offline)
    }
}

fn map_offline(error: offline_core::OfflineError) -> SessionError {
    SessionError::Offline(error)
}
