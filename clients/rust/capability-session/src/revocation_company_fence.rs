//! Per-session ERP admission for the native host. Times are UTC Unix milliseconds.
//!
//! Bind a verified server grant once. Serialize live notifications and operations
//! on the same fence, including after wake or an await. The host obtains live
//! facts independently of the request and classifies writes by their effects.
//! CompanyTx and the audited consolidation reducer remain authoritative.

use crate::{CapabilitySession, SessionError, SessionScope};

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
                !ids.is_empty()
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
            ) => ids.as_slice() == requested,
            _ => false,
        }
    }
}

/// Owns the scoped session so no unchecked core borrow can bypass the fence.
/// Retirement is terminal. A fresh sign-in needs a new session generation and
/// verified grant. The host owns durable revocation across process restarts.
pub struct RevocationCompanyFence {
    session: CapabilitySession,
    grant: CompanyGrant,
    highest_epoch: i64,
}

impl RevocationCompanyFence {
    /// Consume the session even on failure. Both grant and session deadlines
    /// are exclusive. Absolute timestamps avoid TTL arithmetic or narrowing.
    pub fn bind(
        mut session: CapabilitySession,
        grant: CompanyGrant,
        now_utc_ms: i64,
    ) -> Result<Self, SessionError> {
        session.authorize_at(grant.session, Some(now_utc_ms))?;
        if grant.revocation_epoch <= 0
            || grant.issued_at_utc_ms <= 0
            || !(grant.issued_at_utc_ms..grant.expires_at_utc_ms).contains(&now_utc_ms)
            || !grant.scope.valid()
        {
            return Err(SessionError::Locked);
        }
        Ok(Self {
            session,
            highest_epoch: grant.revocation_epoch,
            grant,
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
        if now_utc_ms >= self.grant.expires_at_utc_ms {
            self.session.retire();
            return Err(SessionError::Locked);
        }
        self.session.authorize_at(live.session, Some(now_utc_ms))
    }

    /// Recheck the original operation's identity and exact target at point of use.
    /// A bad request cannot mask a revocation or promote a read-only grant.
    pub fn authorize(
        &mut self,
        session: SessionScope,
        target: Target<'_>,
        operation: Operation,
        live: Option<LiveAuthority>,
        now_utc_ms: i64,
    ) -> Result<(), SessionError> {
        self.observe_live(live, now_utc_ms)?;
        if session != self.grant.session || !self.grant.scope.permits(target, operation) {
            return Err(SessionError::Locked);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
