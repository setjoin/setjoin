//! Process-local token fence. The native host authenticates the token and chooses
//! its vault. Only identifiers and a deadline enter the session, never a bearer secret.

use super::{CapabilitySession, GuardCore, OfflineCore, SessionError};
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Identity captured when an operation starts. Carry it across awaits and recheck
/// it before using the result. Generations increase across *all* account switches.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionScope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub token_id: i64,
    pub generation: i64,
}

impl fmt::Debug for SessionScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionScope([redacted])")
    }
}

struct Lease {
    scope: SessionScope,
    expires_at_ms: i64,
}

#[derive(Default)]
pub(super) struct SessionFence {
    // None denotes legacy use. Some(0) blocks downgrade before the first valid generation.
    last_generation: Option<i64>,
    last_seen_ms: i64,
    active: Option<Lease>,
}

impl SessionFence {
    pub(super) fn is_scoped(&self) -> bool {
        self.last_generation.is_some()
    }
}

fn now_ms() -> Option<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(elapsed.as_millis()).ok()
}

impl CapabilitySession {
    pub(super) fn retire(&mut self) {
        self.fence.active = None;
        self.offline = None;
        self.guard = None;
    }

    /// Install a verified token or switch accounts. The deadline is exclusive,
    /// in Unix milliseconds. A new generation retires both cores before any I/O
    /// and is consumed even on failure. This session cannot downgrade to unscoped use.
    pub fn open_scoped_keystore(
        &mut self,
        scope: SessionScope,
        expires_at_ms: i64,
        db_path: String,
        store: &dyn guard_core::SecureStore,
        reason: &str,
    ) -> Result<(), SessionError> {
        self.install(scope, expires_at_ms, now_ms, || {
            Self::unlock(db_path, store, reason)
        })
    }

    pub(super) fn install(
        &mut self,
        scope: SessionScope,
        expires_at_ms: i64,
        mut clock: impl FnMut() -> Option<i64>,
        unlock: impl FnOnce() -> Result<Arc<GuardCore>, SessionError>,
    ) -> Result<(), SessionError> {
        let now = self.observe_time(clock());
        // Ignore delayed installs without evicting a newer scoped session.
        if self
            .fence
            .last_generation
            .is_some_and(|last| scope.generation <= last)
        {
            return Err(SessionError::Locked);
        }
        self.retire();
        // Even a malformed identity consumes a new generation.
        self.fence.last_generation = Some(scope.generation.max(0));
        if scope.generation <= 0 {
            return Err(SessionError::Locked);
        }
        if scope.tenant_id <= 0 || scope.owner_id <= 0 || scope.token_id <= 0 {
            return Err(SessionError::Locked);
        }
        if now.ok_or(SessionError::Locked)? >= expires_at_ms {
            return Err(SessionError::Locked);
        }

        let result = unlock();
        // Even a failed prompt can outlive the token and must advance the clock floor.
        let after_unlock = self.observe_time(clock());
        let guard = result?;
        if after_unlock.ok_or(SessionError::Locked)? >= expires_at_ms {
            return Err(SessionError::Locked);
        }
        self.guard = Some(guard);
        self.fence.active = Some(Lease {
            scope,
            expires_at_ms,
        });
        Ok(())
    }

    /// Called by the host's expiry timer, including after resume. Every scoped
    /// borrow also checks the deadline, even for a mismatched request.
    pub fn expire_if_needed(&mut self) {
        let _ = self.observe_time(now_ms());
    }

    // Keep the clock floor across replacements too. A rollback must not make
    // an already expired replacement appear fresh during a switch.
    fn observe_time(&mut self, now: Option<i64>) -> Option<i64> {
        let now = now.filter(|&ms| ms > 0 && ms >= self.fence.last_seen_ms);
        if let Some(ms) = now {
            self.fence.last_seen_ms = ms;
        }
        self.check_lease(now);
        now
    }

    fn check_lease(&mut self, now: Option<i64>) {
        if self.fence.active.as_ref().is_some_and(|lease| {
            now.is_none_or(|ms| ms >= lease.expires_at_ms)
                || self.guard.as_ref().is_none_or(|guard| guard.is_wiped())
        }) {
            self.retire();
        }
    }

    fn authorize(&mut self, scope: SessionScope) -> Result<(), SessionError> {
        self.observe_time(now_ms()).ok_or(SessionError::Locked)?;
        self.require_scope(scope)
    }

    // The owning company fence enforces its own monotonic UTC samples. Check
    // the same lease without reading or advancing the keystore wall clock.
    pub(super) fn authorize_at(
        &mut self,
        scope: SessionScope,
        now_utc_ms: i64,
    ) -> Result<(), SessionError> {
        self.check_lease(Some(now_utc_ms));
        self.require_scope(scope)
    }

    fn require_scope(&self, scope: SessionScope) -> Result<(), SessionError> {
        if self
            .fence
            .active
            .as_ref()
            .is_some_and(|lease| lease.scope == scope)
        {
            Ok(())
        } else {
            Err(SessionError::Locked)
        }
    }

    /// A delayed logout for an earlier generation cannot retire its replacement.
    pub fn revoke(&mut self, scope: SessionScope) -> Result<(), SessionError> {
        self.authorize(scope)?;
        self.retire();
        Ok(())
    }

    /// Borrow for one synchronous operation. No clonable core handle escapes.
    pub fn scoped_guard(&mut self, scope: SessionScope) -> Result<&GuardCore, SessionError> {
        self.authorize(scope)?;
        self.guard.as_deref().ok_or(SessionError::Locked)
    }

    /// Revalidate even when the session already has an open offline engine.
    pub fn scoped_offline(&mut self, scope: SessionScope) -> Result<&OfflineCore, SessionError> {
        self.authorize(scope)?;
        self.cached_offline().map(Arc::as_ref)
    }
}

#[cfg(test)]
mod tests;
