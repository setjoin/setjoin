//! Per-session ERP admission for the native host. Times are UTC Unix milliseconds.
//!
//! Bind a verified server grant once. Serialize live notifications and operations
//! on the same fence, including after wake or an await. The host obtains live
//! facts independently of the request and classifies writes by their effects.
//! CompanyTx and the audited consolidation reducer remain authoritative.

use crate::{CapabilitySession, GuardCore, OfflineCore, SessionError, SessionScope};

/// Maximum number of companies in a consolidation grant or request.
pub const MAX_CONSOLIDATION_COMPANIES: usize = 256;

/// Mirrors the server's effective grant. Consolidation requires a verified
/// read role in every active company, even for a tenant with just one company.
pub enum CompanyScope {
    ReadOnly(i64),
    ReadWrite(i64),
    GroupConsolidationReadOnly(Vec<i64>),
}

/// Authenticated claims, never renderer-supplied. The grant may expire before
/// the underlying session, whose own deadline is also checked at every use.
pub struct CompanyGrant {
    pub session: SessionScope,
    pub scope: CompanyScope,
    pub revocation_epoch: i64,
    pub issued_at_utc_ms: i64,
    pub expires_at_utc_ms: i64,
}

/// Fresh result from the trusted authority for this check. Stamp it with the
/// same UTC sample used for admission. An epoch advance invalidates all grants
/// issued under the previous epoch, even without a flag.
#[derive(Clone, Copy)]
pub struct LiveAuthority {
    pub session: SessionScope,
    pub revocation_epoch: i64,
    pub checked_at_utc_ms: i64,
    pub revoked: bool,
}

pub enum Target<'a> {
    Company(i64),
    /// Exact, strictly increasing company IDs in server grant order.
    GroupConsolidation(&'a [i64]),
}

#[derive(Clone, Copy)]
pub enum Operation {
    Read,
    Write,
}

impl CompanyScope {
    fn valid(&self) -> bool {
        match self {
            Self::ReadOnly(id) | Self::ReadWrite(id) => *id > 0,
            Self::GroupConsolidationReadOnly(ids) => {
                (1..=MAX_CONSOLIDATION_COMPANIES).contains(&ids.len())
                    && ids.iter().all(|&id| id > 0)
                    && ids.windows(2).all(|pair| pair[0] < pair[1])
            }
        }
    }

    fn permits(&self, target: Target<'_>, operation: Operation) -> bool {
        match (self, target, operation) {
            (Self::ReadOnly(id), Target::Company(requested), Operation::Read)
            | (Self::ReadWrite(id), Target::Company(requested), _) => *id == requested,
            (
                Self::GroupConsolidationReadOnly(ids),
                Target::GroupConsolidation(requested),
                Operation::Read,
            ) => requested.len() <= MAX_CONSOLIDATION_COMPANIES && ids.as_slice() == requested,
            _ => false,
        }
    }
}

/// One synchronous operation. Keep the session private even during the callback
/// so callers cannot take or replace it, or retain an owned core handle.
pub struct AuthorizedSession<'a> {
    session: &'a mut CapabilitySession,
}

impl AuthorizedSession<'_> {
    pub fn guard(&self) -> Result<&GuardCore, SessionError> {
        self.session
            .guard
            .as_deref()
            .filter(|guard| !guard.is_wiped())
            .ok_or(SessionError::Locked)
    }

    pub fn offline(&mut self) -> Result<&OfflineCore, SessionError> {
        self.guard()?;
        self.session.cached_offline().map(|core| core.as_ref())
    }
}

/// Owns the scoped session so no unchecked core borrow can bypass the fence.
/// Retirement is terminal. A fresh sign-in needs a new session generation and
/// verified grant. The host owns durable revocation across process restarts.
pub struct RevocationCompanyFence {
    session: CapabilitySession,
    grant: CompanyGrant,
    highest_epoch: i64,
    last_now_utc_ms: i64,
}

impl RevocationCompanyFence {
    /// Consume the session even on failure. Both grant and session deadlines
    /// are exclusive. Absolute timestamps avoid TTL arithmetic or narrowing.
    /// This first trusted UTC sample starts the fence's clock independently of
    /// the wall time sampled by `open_scoped_keystore`. Supply nondecreasing
    /// samples from the same source for all later notifications and operations.
    pub fn bind(
        mut session: CapabilitySession,
        grant: CompanyGrant,
        now_utc_ms: i64,
    ) -> Result<Self, SessionError> {
        if grant.revocation_epoch <= 0
            || grant.issued_at_utc_ms <= 0
            || !(grant.issued_at_utc_ms..grant.expires_at_utc_ms).contains(&now_utc_ms)
            || !grant.scope.valid()
        {
            return Err(SessionError::Locked);
        }
        session.authorize_at(grant.session, now_utc_ms)?;
        Ok(Self {
            session,
            highest_epoch: grant.revocation_epoch,
            grant,
            last_now_utc_ms: now_utc_ms,
        })
    }

    pub fn revocation_epoch(&self) -> i64 {
        self.highest_epoch
    }

    /// Apply notifications immediately, without waiting for the next operation.
    /// Pass `None` on lookup failure. A delayed notification for another session
    /// cannot revoke this one. A matching stop takes precedence over clock errors.
    /// Success here alone never authorizes an operation.
    pub fn observe_live(
        &mut self,
        live: Option<LiveAuthority>,
        now_utc_ms: i64,
    ) -> Result<(), SessionError> {
        let Some(live) = live else {
            self.session.retire();
            return Err(SessionError::Locked);
        };
        if live.session == self.grant.session {
            self.highest_epoch = self.highest_epoch.max(live.revocation_epoch);
            if live.revoked
                || live.revocation_epoch != self.grant.revocation_epoch
                || live.checked_at_utc_ms != now_utc_ms
            {
                self.session.retire();
                return Err(SessionError::Locked);
            }
        }
        // Even a misrouted event must observe expiry and clock rollback.
        // The underlying lease is pinned to grant.session at bind time.
        if now_utc_ms < self.last_now_utc_ms || now_utc_ms >= self.grant.expires_at_utc_ms {
            self.session.retire();
            return Err(SessionError::Locked);
        }
        self.last_now_utc_ms = now_utc_ms;
        self.session.authorize_at(live.session, now_utc_ms)
    }

    /// Recheck the original operation's identity and exact target at point of use.
    /// A bad request cannot mask a revocation. A write under a consolidation
    /// grant retires the bound session even if the target is also invalid.
    pub fn authorize(
        &mut self,
        session: SessionScope,
        target: Target<'_>,
        operation: Operation,
        live: Option<LiveAuthority>,
        now_utc_ms: i64,
    ) -> Result<(), SessionError> {
        let live_result = self.observe_live(live, now_utc_ms);
        if session != self.grant.session {
            return Err(SessionError::Locked);
        }
        if matches!(
            self.grant.scope,
            CompanyScope::GroupConsolidationReadOnly(_)
        ) && matches!(operation, Operation::Write)
        {
            self.session.retire();
            return Err(SessionError::Locked);
        }
        live_result?;
        if !self.grant.scope.permits(target, operation) {
            return Err(SessionError::Locked);
        }
        Ok(())
    }

    /// Revalidate at point of use and lend the cores only for this call.
    /// After an await, request fresh authority and call this method again.
    pub fn with_authorized<R>(
        &mut self,
        session: SessionScope,
        target: Target<'_>,
        operation: Operation,
        live: Option<LiveAuthority>,
        now_utc_ms: i64,
        f: impl FnOnce(AuthorizedSession<'_>) -> R,
    ) -> Result<R, SessionError> {
        self.authorize(session, target, operation, live, now_utc_ms)?;
        Ok(f(AuthorizedSession {
            session: &mut self.session,
        }))
    }
}

#[cfg(test)]
mod tests;
