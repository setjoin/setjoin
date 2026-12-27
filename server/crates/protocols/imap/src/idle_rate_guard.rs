//! In-memory RFC 2177 watcher accounting. Serialize calls across listeners
//! and sample elapsed time from one monotonic origin inside that lock.
//! Register once per authenticated connection after registry admission.
//! Start before subscribing or sending the continuation, check before each
//! push, and release on DONE. The host owns socket deadlines, revocation
//! watermarks and cancellation. Revoke on disconnect or registry closure
//! even between IDLE commands. Never hold the lock across I/O.
#![forbid(unsafe_code)]

use crate::{conn::READ_TIMEOUT, connection_budget::MAX_CONNECTIONS};
use std::{
    collections::HashMap,
    hash::BuildHasher,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

/// RFC 2177 recommends renewing at least every 29 minutes.
pub const MAX_INTERVAL: Duration = Duration::from_secs(29 * 60);

/// All caps are positive. User, tenant and session caps must be in
/// nondecreasing order, up to the connection budget's hard limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Bounds all registrations, including connections between watches.
    pub max_sessions: usize,
    pub max_per_tenant: usize,
    pub max_per_user: usize,
    /// Minimum spacing between IDLE starts on the same connection, at least one second.
    pub min_interval: Duration,
    /// Inclusive renewal ceiling, at most [`MAX_INTERVAL`].
    pub max_interval: Duration,
    /// Maximum deviation from the clamped request in either direction.
    /// Must fit within the interval range. Zero disables jitter.
    pub max_jitter: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidScope,
    ClockRegressed,
    Overflow,
    Capacity,
    SessionLimit,
    TenantLimit,
    UserLimit,
    AlreadyIdle,
    TooSoon { retry_at: Duration },
    Closed,
    Expired,
}

/// A process-unique registration. A stale handle cannot be reused after
/// disconnect, revocation or replacement of the guard.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SessionId(u64);

/// A single IDLE command. Only the guard can issue or change its deadlines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Watch {
    session: SessionId,
    renew_at: Duration,
    expires_at: Duration,
}

impl Watch {
    /// Suggested DONE and re-entry time. Only the client can send DONE.
    pub fn renew_at(self) -> Duration {
        self.renew_at
    }

    /// Absolute, exclusive transport deadline, unaffected by pushes.
    pub fn expires_at(self) -> Duration {
        self.expires_at
    }
}

struct Session {
    tenant_id: i64,
    user_id: i64,
    retry_at: Duration,
    watch: Option<Watch>,
}

impl Policy {
    fn validate(self) -> Result<(), Error> {
        let width = self
            .max_interval
            .checked_sub(self.min_interval)
            .ok_or(Error::InvalidPolicy)?;
        if !(1..=MAX_CONNECTIONS).contains(&self.max_sessions)
            || !(1..=self.max_sessions).contains(&self.max_per_tenant)
            || !(1..=self.max_per_tenant).contains(&self.max_per_user)
            || self.min_interval < Duration::from_secs(1)
            || self.max_interval > MAX_INTERVAL
            || self.max_jitter > width
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn interval(self, requested: Duration, sample: u64) -> Result<Duration, Error> {
        // Sample inside the intersection so clients requesting the maximum
        // still spread out instead of piling up at the upper boundary.
        let base = requested.max(self.min_interval).min(self.max_interval);
        let low = base.saturating_sub(self.max_jitter).max(self.min_interval);
        let high = base
            .checked_add(self.max_jitter)
            .ok_or(Error::Overflow)?
            .min(self.max_interval);
        let span = high.checked_sub(low).ok_or(Error::InvalidPolicy)?;
        let offset = u64::try_from(span.as_nanos())
            .ok()
            .and_then(|n| n.checked_add(1))
            .and_then(|range| sample.checked_rem(range))
            .ok_or(Error::Overflow)?;
        low.checked_add(Duration::from_nanos(offset))
            .ok_or(Error::Overflow)
    }
}

/// One bounded record per authenticated transport. Only active watches
/// consume tenant and user slots. No history survives session removal.
pub struct IdleRateGuard {
    policy: Policy,
    sessions: HashMap<SessionId, Session>,
    now: Duration,
}

impl IdleRateGuard {
    pub fn new(policy: Policy) -> Result<Self, Error> {
        policy.validate()?;
        Ok(Self {
            policy,
            sessions: HashMap::new(),
            now: Duration::ZERO,
        })
    }

    fn observe(&mut self, now: Duration) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::ClockRegressed);
        }
        self.now = now;
        Ok(())
    }

    /// Bind identities from the verified principal, never from IMAP input.
    pub fn register(
        &mut self,
        tenant_id: i64,
        user_id: i64,
        now: Duration,
    ) -> Result<SessionId, Error> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        if tenant_id <= 0 || user_id <= 0 {
            return Err(Error::InvalidScope);
        }
        self.observe(now)?;
        if self.sessions.len() >= self.policy.max_sessions && self.evict_expired(now)? == 0 {
            return Err(Error::SessionLimit);
        }
        self.sessions.try_reserve(1).map_err(|_| Error::Capacity)?;
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map(SessionId)
            .map_err(|_| Error::Overflow)?;
        self.sessions.insert(
            id,
            Session {
                tenant_id,
                user_id,
                retry_at: now,
                watch: None,
            },
        );
        Ok(id)
    }

    /// Charge both caps together. A refused attempt never moves the next
    /// allowed start or extends an existing watch.
    pub fn start(
        &mut self,
        id: SessionId,
        requested: Duration,
        now: Duration,
    ) -> Result<Watch, Error> {
        let expires_at = now.checked_add(READ_TIMEOUT).ok_or(Error::Overflow)?;
        self.observe(now)?;
        let session = self.sessions.get(&id).ok_or(Error::Closed)?;
        if let Some(watch) = session.watch {
            self.check(watch, now)?;
            return Err(Error::AlreadyIdle);
        }
        if now < session.retry_at {
            return Err(Error::TooSoon {
                retry_at: session.retry_at,
            });
        }
        // Expired watches stop counting even if the timer hasn't run yet.
        let mut tenant_slots = self.policy.max_per_tenant;
        let mut user_slots = self.policy.max_per_user;
        for peer in self.sessions.values().filter(|peer| {
            peer.tenant_id == session.tenant_id
                && peer.watch.is_some_and(|watch| now < watch.expires_at)
        }) {
            if peer.user_id == session.user_id {
                user_slots = user_slots.saturating_sub(1);
            }
            tenant_slots = tenant_slots.saturating_sub(1);
        }
        if user_slots == 0 {
            return Err(Error::UserLimit);
        }
        if tenant_slots == 0 {
            return Err(Error::TenantLimit);
        }
        let sample = self.sessions.hasher().hash_one((id, now));
        let interval = self.policy.interval(requested, sample)?;
        let watch = Watch {
            session: id,
            renew_at: now.checked_add(interval).ok_or(Error::Overflow)?,
            expires_at,
        };
        let session = self.sessions.get_mut(&id).ok_or(Error::Closed)?;
        session.retry_at = now
            .checked_add(self.policy.min_interval)
            .ok_or(Error::Overflow)?;
        session.watch = Some(watch);
        Ok(watch)
    }

    /// Check queued work against the exact command. Positive start spacing
    /// makes successive absolute deadlines distinct even on the same socket.
    pub fn check(&mut self, watch: Watch, now: Duration) -> Result<(), Error> {
        self.observe(now)?;
        let session = self.sessions.get(&watch.session).ok_or(Error::Closed)?;
        if session.watch != Some(watch) {
            return Err(Error::Closed);
        }
        if now >= watch.expires_at {
            self.sessions.remove(&watch.session);
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// Always honor an early DONE. Keep the start-time floor across commands.
    pub fn done(&mut self, watch: Watch, now: Duration) -> Result<(), Error> {
        self.check(watch, now)?;
        let session = self.sessions.get_mut(&watch.session).ok_or(Error::Closed)?;
        session.watch = None;
        Ok(())
    }

    /// Clock-independent and idempotent, including during a clock fault.
    pub fn revoke_session(&mut self, id: SessionId) -> bool {
        self.sessions.remove(&id).is_some()
    }

    /// For unconditional account revocation. For a cutoff, revoke only
    /// the individual sessions identified by the registry.
    pub fn revoke_user(&mut self, tenant_id: i64, user_id: i64) -> Result<usize, Error> {
        if tenant_id <= 0 || user_id <= 0 {
            return Err(Error::InvalidScope);
        }
        let before = self.sessions.len();
        self.sessions
            .retain(|_, s| s.tenant_id != tenant_id || s.user_id != user_id);
        before
            .checked_sub(self.sessions.len())
            .ok_or(Error::Overflow)
    }

    /// Reclaim silent sessions on a timer and when the table fills. The host
    /// must independently close transports at their absolute deadlines.
    pub fn evict_expired(&mut self, now: Duration) -> Result<usize, Error> {
        self.observe(now)?;
        let before = self.sessions.len();
        self.sessions
            .retain(|_, s| s.watch.is_none_or(|watch| now < watch.expires_at));
        before
            .checked_sub(self.sessions.len())
            .ok_or(Error::Overflow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: Duration = Duration::ZERO;
    const SECOND: Duration = Duration::from_secs(1);
    const MIN: Duration = Duration::from_secs(10);
    const POLICY: Policy = Policy {
        max_sessions: 5,
        max_per_tenant: 2,
        max_per_user: 1,
        min_interval: MIN,
        max_interval: MAX_INTERVAL,
        max_jitter: ZERO,
    };

    #[test]
    fn rejects_unbounded_or_inconsistent_policies() {
        for policy in [
            Policy {
                max_sessions: 0,
                ..POLICY
            },
            Policy {
                max_sessions: MAX_CONNECTIONS + 1,
                ..POLICY
            },
            Policy {
                max_per_tenant: 0,
                ..POLICY
            },
            Policy {
                max_per_tenant: 6,
                ..POLICY
            },
            Policy {
                max_per_user: 0,
                ..POLICY
            },
            Policy {
                max_per_user: 3,
                ..POLICY
            },
            Policy {
                min_interval: ZERO,
                ..POLICY
            },
            Policy {
                min_interval: Duration::from_millis(999),
                ..POLICY
            },
            Policy {
                max_interval: SECOND,
                ..POLICY
            },
            Policy {
                max_interval: MAX_INTERVAL + SECOND,
                ..POLICY
            },
            Policy {
                max_jitter: MAX_INTERVAL,
                ..POLICY
            },
        ] {
            assert!(matches!(
                IdleRateGuard::new(policy),
                Err(Error::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn scope_validation_precedes_capacity_and_empty_revocation() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(Policy {
            max_sessions: 2,
            ..POLICY
        })?;
        let id = guard.register(1, 1, ZERO)?;
        guard.register(1, 2, ZERO)?;
        for (tenant, user) in [(0, 1), (1, 0), (-1, 1), (1, -1)] {
            assert_eq!(guard.register(tenant, user, ZERO), Err(Error::InvalidScope));
            assert_eq!(guard.revoke_user(tenant, user), Err(Error::InvalidScope));
        }
        assert_eq!(guard.register(2, 3, ZERO), Err(Error::SessionLimit));
        assert!(guard.revoke_session(id));
        guard.register(2, 3, ZERO)?;
        Ok(())
    }

    #[test]
    fn caps_count_only_active_watches_and_isolate_equal_user_ids() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let a = guard.register(1, 1, ZERO)?;
        let b = guard.register(1, 1, ZERO)?;
        let c = guard.register(1, 2, ZERO)?;
        let d = guard.register(1, 3, ZERO)?;
        let other = guard.register(2, 1, ZERO)?;
        let first = guard.start(a, MIN, ZERO)?;
        assert_eq!(guard.start(a, MIN, ZERO), Err(Error::AlreadyIdle));
        assert_eq!(guard.start(b, MIN, ZERO), Err(Error::UserLimit));
        let second = guard.start(c, MIN, ZERO)?;
        assert_eq!(guard.start(d, MIN, ZERO), Err(Error::TenantLimit));
        guard.start(other, MIN, ZERO)?;
        guard.done(first, ZERO)?;
        guard.start(b, MIN, ZERO)?;
        guard.done(second, ZERO)?;
        guard.start(d, MIN, ZERO)?;
        Ok(())
    }

    #[test]
    fn done_releases_immediately_but_cannot_bypass_minimum_spacing() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let id = guard.register(1, 1, ZERO)?;
        let first = guard.start(id, Duration::MAX, ZERO)?;
        assert_eq!(first.renew_at(), MAX_INTERVAL);
        guard.done(first, ZERO)?;
        for now in [ZERO, SECOND, MIN - Duration::from_nanos(1)] {
            assert_eq!(
                guard.start(id, ZERO, now),
                Err(Error::TooSoon { retry_at: MIN })
            );
        }
        let next = guard.start(id, ZERO, MIN)?;
        assert_eq!(next.renew_at(), MIN + MIN);
        assert_eq!(guard.done(first, MIN), Err(Error::Closed));
        guard.check(next, MIN)?;
        guard.done(next, next.renew_at())?;
        let third = guard.start(id, MAX_INTERVAL, next.renew_at())?;
        assert_eq!(third.renew_at(), next.renew_at() + MAX_INTERVAL);
        Ok(())
    }

    #[test]
    fn jitter_stays_inside_both_bounds_even_for_extreme_requests() -> Result<(), Error> {
        let policy = Policy {
            max_jitter: SECOND,
            ..POLICY
        };
        let middle = Duration::from_secs(60);
        for (request, low, high) in [
            (ZERO, MIN, MIN + SECOND),
            (middle, middle - SECOND, middle + SECOND),
            (Duration::MAX, MAX_INTERVAL - SECOND, MAX_INTERVAL),
        ] {
            let width = u64::try_from((high - low).as_nanos()).map_err(|_| Error::Overflow)?;
            assert_eq!(policy.interval(request, 0)?, low);
            assert_eq!(policy.interval(request, width)?, high);
            assert_eq!(policy.interval(request, width + 1)?, low);
            assert!((low..=high).contains(&policy.interval(request, u64::MAX)?));
        }
        let mut guard = IdleRateGuard::new(policy)?;
        let id = guard.register(1, 1, SECOND)?;
        let watch = guard.start(id, middle, SECOND)?;
        assert!((middle..=middle + SECOND + SECOND).contains(&watch.renew_at()));
        assert_eq!(watch.expires_at(), SECOND + READ_TIMEOUT);
        Ok(())
    }

    #[test]
    fn targeted_revocation_frees_one_of_several_user_slots() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(Policy {
            max_per_tenant: 3,
            max_per_user: 2,
            ..POLICY
        })?;
        let a = guard.register(1, 1, ZERO)?;
        let b = guard.register(1, 1, ZERO)?;
        let c = guard.register(1, 1, ZERO)?;
        guard.start(a, MIN, ZERO)?;
        let surviving = guard.start(b, MIN, ZERO)?;
        assert_eq!(guard.start(c, MIN, ZERO), Err(Error::UserLimit));
        assert!(guard.revoke_session(a));
        guard.start(c, MIN, ZERO)?;
        guard.check(surviving, ZERO)?;
        assert_eq!(guard.revoke_user(1, 1)?, 2);
        assert_eq!(guard.check(surviving, ZERO), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn revoked_handles_cannot_resume_or_cancel_replacements() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let old = guard.register(1, 2, ZERO)?;
        let watch = guard.start(old, MIN, ZERO)?;
        assert!(guard.revoke_session(old));
        let new = guard.register(1, 2, ZERO)?;
        let replacement = guard.start(new, MIN, ZERO)?;
        assert!(!guard.revoke_session(old));
        assert_eq!(guard.check(watch, ZERO), Err(Error::Closed));
        assert_eq!(guard.done(watch, ZERO), Err(Error::Closed));
        assert_eq!(guard.start(old, MIN, ZERO), Err(Error::Closed));
        guard.check(replacement, ZERO)?;
        guard.done(replacement, ZERO)?;
        assert!(guard.revoke_session(new));
        assert_eq!(guard.start(new, MIN, MIN), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn account_revocation_includes_sessions_between_commands() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let first = guard.register(1, 1, ZERO)?;
        let pending = guard.register(1, 1, ZERO)?;
        let peer = guard.register(1, 2, ZERO)?;
        let other = guard.register(2, 1, ZERO)?;
        let revoked = guard.start(first, ZERO, ZERO)?;
        let same_tenant = guard.start(peer, ZERO, ZERO)?;
        let same_user = guard.start(other, ZERO, ZERO)?;
        assert_eq!(guard.revoke_user(1, 1)?, 2);
        assert_eq!(guard.revoke_user(1, 1)?, 0);
        assert_eq!(guard.check(revoked, ZERO), Err(Error::Closed));
        assert_eq!(guard.start(pending, ZERO, ZERO), Err(Error::Closed));
        guard.check(same_tenant, ZERO)?;
        guard.check(same_user, ZERO)
    }

    #[test]
    fn pushes_do_not_extend_the_absolute_deadline() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let id = guard.register(1, 1, ZERO)?;
        let watch = guard.start(id, MIN, ZERO)?;
        guard.check(watch, watch.renew_at())?;
        guard.check(watch, READ_TIMEOUT - Duration::from_nanos(1))?;
        assert_eq!(guard.done(watch, READ_TIMEOUT), Err(Error::Expired));
        assert_eq!(guard.start(id, MIN, READ_TIMEOUT), Err(Error::Closed));
        Ok(())
    }

    #[test]
    fn expired_sessions_block_neither_cap_nor_registration() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(Policy {
            max_sessions: 2,
            ..POLICY
        })?;
        let old = guard.register(1, 1, ZERO)?;
        let next = guard.register(1, 1, ZERO)?;
        guard.start(old, MIN, ZERO)?;
        let active = guard.start(next, MIN, READ_TIMEOUT)?;
        guard.register(2, 1, READ_TIMEOUT)?;
        assert!(!guard.revoke_session(old));
        assert_eq!(guard.evict_expired(READ_TIMEOUT)?, 0);
        assert_eq!(guard.evict_expired(active.expires_at())?, 1);
        assert_eq!(guard.evict_expired(active.expires_at())?, 0);
        Ok(())
    }

    #[test]
    fn clock_regression_never_grants_or_releases_slots() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let id = guard.register(1, 1, SECOND)?;
        assert_eq!(guard.register(1, 2, ZERO), Err(Error::ClockRegressed));
        assert_eq!(guard.start(id, MIN, ZERO), Err(Error::ClockRegressed));
        let watch = guard.start(id, MIN, SECOND)?;
        assert_eq!(guard.done(watch, ZERO), Err(Error::ClockRegressed));
        assert_eq!(guard.check(watch, ZERO), Err(Error::ClockRegressed));
        assert_eq!(guard.evict_expired(ZERO), Err(Error::ClockRegressed));
        guard.check(watch, SECOND)?;
        assert!(guard.revoke_session(id));
        Ok(())
    }

    #[test]
    fn overflow_does_not_poison_the_clock_or_consume_slots() -> Result<(), Error> {
        let mut guard = IdleRateGuard::new(POLICY)?;
        let id = guard.register(1, 1, ZERO)?;
        assert_eq!(guard.start(id, ZERO, Duration::MAX), Err(Error::Overflow));
        let start = Duration::MAX - READ_TIMEOUT;
        let watch = guard.start(id, Duration::MAX, start)?;
        assert_eq!(watch.expires_at(), Duration::MAX);
        assert_eq!(guard.check(watch, Duration::MAX), Err(Error::Expired));
        Ok(())
    }
}
