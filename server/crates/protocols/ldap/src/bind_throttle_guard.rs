//! Process-local LDAP Bind admission. Share one guard across connections and
//! sample trusted monotonic seconds under its lock. Release the lock during
//! verification. Deny on any error, including a refused completion.
//!
//! Reserve once per authentication exchange, including multi-step SASL. The
//! caller still enforces listener TLS, SASL mechanism policy and threat checks.
//! Restart loses the history.
#![forbid(unsafe_code)]

use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_CHARGES: usize = 4096;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Total space for failures and outstanding verifications across tenants.
    pub capacity: usize,
    /// Caps both a single tenant and a single peer across all tenants.
    /// One peer must also leave two slots for others (one for a two-slot guard).
    pub max_per_tenant: usize,
    /// Per peer across all principals within one tenant.
    pub max_per_peer: usize,
    /// Across all peers in a tenant.
    pub max_per_principal: usize,
    /// Count failures in `(now - window_seconds, now]`. Also the maximum
    /// lifetime of a pending verification.
    pub window_seconds: i64,
    pub require_tls_for_simple: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindMethod {
    Simple,
    Sasl,
}

#[derive(Clone, Copy)]
pub struct Scope {
    /// Positive ID from trusted routing.
    pub tenant_id: i64,
    /// Source address from the transport.
    pub peer: IpAddr,
    /// Stable server-keyed digest of the canonical login, even for unknown
    /// users. Resolve equivalent names and ASCII-fold mailbox local parts
    /// before hashing. Never use a credential or its digest.
    pub principal_hash: [u8; 32],
}

impl Scope {
    fn validated(mut self) -> Result<Self, Rejection> {
        self.peer = self.peer.to_canonical();
        if self.tenant_id <= 0
            || self.principal_hash == [0; 32]
            || self.peer.is_unspecified()
            || self.peer.is_multicast()
            || matches!(self.peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        Ok(self)
    }
}

/// Internal diagnostics only. Return a generic refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    InvalidClock,
    Overflow,
    TlsRequired,
    Throttled,
    Capacity,
    StaleAttempt,
}

/// Single-use proof of admission. Dropping it leaves the charge in place
/// until expiry so disconnecting cannot refund a verification.
#[must_use]
pub struct Attempt(u64);

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attempt([redacted])")
    }
}

struct Charge {
    scope: Scope,
    pending: Option<u64>,
    until: i64,
}

/// Each attempt occupies one slot across all limits. A bounded scan
/// avoids allocating separate histories for attacker-controlled identities.
pub struct BindThrottleGuard {
    policy: Policy,
    charges: Vec<Charge>,
    last_now: i64,
}

impl BindThrottleGuard {
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        if !(2..=MAX_CHARGES).contains(&policy.capacity)
            || !(1..policy.capacity).contains(&policy.max_per_tenant)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_peer)
            || !(1..=policy.max_per_tenant).contains(&policy.max_per_principal)
            || !(1..=MAX_WINDOW_SECONDS).contains(&policy.window_seconds)
        {
            return Err(Rejection::InvalidPolicy);
        }
        let mut charges = Vec::new();
        charges
            .try_reserve_exact(policy.capacity)
            .map_err(|_| Rejection::Capacity)?;
        Ok(Self {
            policy,
            charges,
            last_now: 0,
        })
    }

    fn deadline(&self, now: i64) -> Result<i64, Rejection> {
        if now < 0 || now < self.last_now {
            return Err(Rejection::InvalidClock);
        }
        now.checked_add(self.policy.window_seconds)
            .ok_or(Rejection::Overflow)
    }

    fn check_limits(&self, scope: Scope, now: i64) -> Result<(), Rejection> {
        let mut total = self.policy.capacity;
        let mut tenant = self.policy.max_per_tenant;
        let mut peer = self.policy.max_per_peer;
        let mut principal = self.policy.max_per_principal;
        // Even a permissive tenant policy must leave room for other peers.
        let mut source = tenant.min(total.saturating_sub(2).max(1));
        for charge in self.charges.iter().rev().filter(|c| now < c.until) {
            total = total.saturating_sub(1);
            let other = &charge.scope;
            let same_peer = other.peer == scope.peer;
            if same_peer {
                source = source.saturating_sub(1);
            }
            if other.tenant_id == scope.tenant_id {
                tenant = tenant.saturating_sub(1);
                if same_peer {
                    peer = peer.saturating_sub(1);
                }
                if other.principal_hash == scope.principal_hash {
                    principal = principal.saturating_sub(1);
                }
            }
            if tenant == 0 || peer == 0 || principal == 0 || source == 0 {
                return Err(Rejection::Throttled);
            }
        }
        if total == 0 {
            return Err(Rejection::Capacity);
        }
        Ok(())
    }

    /// Check before touching credentials. Both methods share the same limits.
    /// Use the actual transport state for `tls_active`.
    pub fn begin(
        &mut self,
        scope: Scope,
        method: BindMethod,
        tls_active: bool,
        now: i64,
    ) -> Result<Attempt, Rejection> {
        // Process-wide uniqueness prevents completion against a different guard.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.begin_with_ids(scope, method, tls_active, now, &NEXT)
    }

    fn begin_with_ids(
        &mut self,
        scope: Scope,
        method: BindMethod,
        tls_active: bool,
        now: i64,
        ids: &AtomicU64,
    ) -> Result<Attempt, Rejection> {
        let scope = scope.validated()?;
        let until = self.deadline(now)?;
        if method == BindMethod::Simple && self.policy.require_tls_for_simple && !tls_active {
            self.last_now = now;
            return Err(Rejection::TlsRequired);
        }
        if let Err(reason) = self.check_limits(scope, now) {
            self.last_now = now;
            return Err(reason);
        }
        // No sweep or clock change on exhaustion. The fixed allocation and
        // live count guarantee room for this charge after expired slots go.
        let id = ids
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Rejection::Overflow)?;
        self.last_now = now;
        self.charges.retain(|c| now < c.until);
        self.charges.push(Charge {
            scope,
            pending: Some(id),
            until,
        });
        Ok(Attempt(id))
    }

    fn pending(&mut self, id: u64, now: i64) -> Result<&mut Charge, Rejection> {
        self.last_now = now;
        self.charges
            .iter_mut()
            .rev()
            .find(|c| c.pending == Some(id) && now < c.until)
            .ok_or(Rejection::StaleAttempt)
    }

    /// Count the failure for a full window starting at completion.
    pub fn record_failure(&mut self, attempt: Attempt, now: i64) -> Result<(), Rejection> {
        let until = self.deadline(now)?;
        let charge = self.pending(attempt.0, now)?;
        charge.pending = None;
        charge.until = until;
        Ok(())
    }

    /// Release only this reservation. A valid login never erases failures.
    pub fn record_success(&mut self, attempt: Attempt, now: i64) -> Result<(), Rejection> {
        self.deadline(now)?;
        self.pending(attempt.0, now)?;
        self.charges.retain(|c| c.pending != Some(attempt.0));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use BindMethod::{Sasl, Simple};
    use Rejection::*;

    const POLICY: Policy = Policy {
        capacity: 6,
        max_per_tenant: 4,
        max_per_peer: 2,
        max_per_principal: 2,
        window_seconds: 10,
        require_tls_for_simple: true,
    };

    fn scope(tenant_id: i64, peer: u8, principal: u8) -> Scope {
        Scope {
            tenant_id,
            peer: IpAddr::from([192, 0, 2, peer]),
            principal_hash: [principal; 32],
        }
    }

    fn fail(guard: &mut BindThrottleGuard, key: Scope, now: i64) {
        let attempt = guard.begin(key, Simple, true, now).unwrap();
        guard.record_failure(attempt, now).unwrap();
    }

    #[test]
    fn policy_requires_bounded_nonzero_limits_and_room_for_other_tenants() {
        let p = POLICY;
        for bad in [
            Policy { capacity: 0, ..p },
            Policy {
                capacity: MAX_CHARGES + 1,
                ..p
            },
            Policy {
                max_per_tenant: 0,
                ..p
            },
            Policy {
                max_per_tenant: p.capacity,
                ..p
            },
            Policy {
                max_per_peer: 0,
                ..p
            },
            Policy {
                max_per_peer: 5,
                ..p
            },
            Policy {
                max_per_principal: 0,
                ..p
            },
            Policy {
                max_per_principal: 5,
                ..p
            },
            Policy {
                window_seconds: -1,
                ..p
            },
            Policy {
                window_seconds: 0,
                ..p
            },
            Policy {
                window_seconds: MAX_WINDOW_SECONDS + 1,
                ..p
            },
        ] {
            assert!(matches!(BindThrottleGuard::new(bad), Err(InvalidPolicy)));
        }
        assert!(BindThrottleGuard::new(Policy {
            capacity: MAX_CHARGES,
            window_seconds: MAX_WINDOW_SECONDS,
            ..p
        })
        .is_ok());
    }

    #[test]
    fn scope_validation_precedes_tls_and_clock_observation() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        let key = scope(1, 1, 1);
        for bad in [
            scope(0, 1, 1),
            scope(-1, 1, 1),
            scope(1, 1, 0),
            Scope {
                peer: IpAddr::from([0; 16]),
                ..key
            },
            Scope {
                peer: IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
                ..key
            },
            Scope {
                peer: IpAddr::from([224, 0, 0, 1]),
                ..key
            },
            Scope {
                peer: IpAddr::from([255; 4]),
                ..key
            },
        ] {
            assert_eq!(
                guard.begin(bad, Simple, false, 99).unwrap_err(),
                InvalidScope
            );
        }
        assert_eq!(guard.begin(key, Simple, false, 0).unwrap_err(), TlsRequired);
        assert!(guard.charges.is_empty());
        let attempt = guard.begin(key, Sasl, false, 0).unwrap();
        assert_eq!(format!("{attempt:?}"), "Attempt([redacted])");
        guard.record_success(attempt, 0).unwrap();
        let mut optional = BindThrottleGuard::new(Policy {
            require_tls_for_simple: false,
            ..POLICY
        })
        .unwrap();
        let attempt = optional.begin(key, Simple, false, 0).unwrap();
        optional.record_success(attempt, 0).unwrap();
    }

    #[test]
    fn rotating_principals_methods_and_ip_spellings_cannot_fill_the_table() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        fail(&mut guard, scope(1, 1, 1), 0);
        let mapped = Scope {
            peer: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            ..scope(1, 1, 2)
        };
        let attempt = guard.begin(mapped, Sasl, true, 1).unwrap();
        guard.record_failure(attempt, 1).unwrap();
        for principal in 3..=255 {
            assert_eq!(
                guard
                    .begin(scope(1, 1, principal), Simple, true, 2)
                    .unwrap_err(),
                Throttled
            );
        }
        assert_eq!(guard.charges.len(), 2);
        fail(&mut guard, scope(1, 2, 3), 2);
        fail(&mut guard, scope(2, 1, 1), 2);
    }

    #[test]
    fn peer_and_principal_limits_can_differ() {
        let mut guard = BindThrottleGuard::new(Policy {
            max_per_peer: 1,
            max_per_principal: 3,
            ..POLICY
        })
        .unwrap();
        let ipv6 = Scope {
            peer: IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]),
            ..scope(1, 1, 1)
        };
        fail(&mut guard, ipv6, 0);
        let other = Scope {
            principal_hash: [2; 32],
            ..ipv6
        };
        assert_eq!(guard.begin(other, Sasl, true, 0).unwrap_err(), Throttled);
        fail(&mut guard, scope(1, 2, 1), 0);
        fail(&mut guard, scope(1, 3, 1), 0);
        assert_eq!(
            guard.begin(scope(1, 4, 1), Sasl, true, 0).unwrap_err(),
            Throttled
        );
        fail(&mut guard, scope(1, 4, 2), 0);
    }

    #[test]
    fn principal_and_tenant_limits_hold_across_peers() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        fail(&mut guard, scope(1, 1, 1), 0);
        fail(&mut guard, scope(1, 2, 1), 0);
        assert_eq!(
            guard.begin(scope(1, 3, 1), Sasl, true, 0).unwrap_err(),
            Throttled
        );
        fail(&mut guard, scope(1, 3, 2), 0);
        fail(&mut guard, scope(1, 4, 3), 0);
        assert_eq!(
            guard.begin(scope(1, 5, 4), Simple, true, 0).unwrap_err(),
            Throttled
        );
        fail(&mut guard, scope(2, 1, 1), 0);
    }

    #[test]
    fn pending_attempts_reserve_budgets_and_success_refunds_only_itself() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        let key = scope(1, 1, 1);
        let slow = guard.begin(key, Simple, true, 0).unwrap();
        let fast = guard.begin(key, Sasl, true, 1).unwrap();
        for other in [scope(1, 1, 2), scope(1, 2, 1)] {
            assert_eq!(guard.begin(other, Simple, true, 2).unwrap_err(), Throttled);
        }
        guard.record_failure(fast, 3).unwrap();
        guard.record_success(slow, 4).unwrap();
        fail(&mut guard, key, 5);
        // Failure windows are [3,13) and [5,15). Refusals do not slide them.
        assert_eq!(guard.begin(key, Simple, true, 12).unwrap_err(), Throttled);
        fail(&mut guard, key, 13);
        assert_eq!(guard.begin(key, Sasl, true, 14).unwrap_err(), Throttled);
        fail(&mut guard, key, 15);
    }

    #[test]
    fn peer_shares_one_tenant_budget_across_tenants_and_ip_spellings() {
        let mut guard = BindThrottleGuard::new(Policy {
            capacity: 10,
            ..POLICY
        })
        .unwrap();
        for tenant in 1..=3 {
            fail(&mut guard, scope(tenant, 1, 1), tenant);
        }
        let mapped = Scope {
            peer: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            ..scope(4, 1, 2)
        };
        let pending = guard.begin(mapped, Sasl, true, 4).unwrap();
        assert_eq!(
            guard.begin(scope(5, 1, 3), Simple, true, 5).unwrap_err(),
            Throttled
        );
        assert_eq!(guard.charges.len(), POLICY.max_per_tenant);
        guard.record_success(pending, 5).unwrap();
        fail(&mut guard, scope(5, 1, 3), 5);
    }

    #[test]
    fn permissive_tenant_limits_still_reserve_space_for_other_peers() {
        for (capacity, slots) in [(2, 1), (3, 1), (6, 4)] {
            let mut guard = BindThrottleGuard::new(Policy {
                capacity,
                max_per_tenant: capacity - 1,
                max_per_peer: 1,
                max_per_principal: 1,
                ..POLICY
            })
            .unwrap();
            for tenant in 1..=slots {
                fail(&mut guard, scope(tenant, 1, 1), 0);
            }
            assert_eq!(
                guard.begin(scope(7, 1, 1), Simple, true, 0).unwrap_err(),
                Throttled
            );
            fail(&mut guard, scope(7, 2, 1), 0);
            if capacity > 2 {
                fail(&mut guard, scope(8, 3, 1), 0);
            }
            assert_eq!(guard.charges.len(), capacity);
        }
    }

    #[test]
    fn full_guard_never_evicts_live_work() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        for tenant in 1..=4 {
            fail(&mut guard, scope(tenant, 1, 1), tenant);
        }
        fail(&mut guard, scope(5, 2, 1), 5);
        let last = guard.begin(scope(6, 2, 1), Simple, true, 5).unwrap();
        assert_eq!(
            guard.begin(scope(7, 3, 1), Simple, true, 10).unwrap_err(),
            Capacity
        );
        guard.record_failure(last, 10).unwrap();
        fail(&mut guard, scope(7, 3, 1), 11);
        assert_eq!(guard.charges.len(), POLICY.capacity);
    }

    #[test]
    fn abandoned_expired_foreign_and_replayed_attempts_cannot_refund_a_slot() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        let mut other = BindThrottleGuard::new(POLICY).unwrap();
        let key = scope(1, 1, 1);
        let expired = guard.begin(key, Simple, true, 0).unwrap();
        let _abandoned = guard.begin(key, Sasl, true, 0).unwrap();
        assert_eq!(guard.begin(key, Simple, true, 9).unwrap_err(), Throttled);
        let fresh = guard.begin(key, Sasl, true, 10).unwrap();
        let foreign = other.begin(key, Simple, true, 10).unwrap();
        assert_eq!(guard.record_success(expired, 10), Err(StaleAttempt));
        assert_eq!(guard.record_success(foreign, 10), Err(StaleAttempt));
        let replay = Attempt(fresh.0);
        guard.record_failure(fresh, 10).unwrap();
        assert_eq!(guard.record_success(replay, 10), Err(StaleAttempt));
        fail(&mut guard, key, 10);
        assert_eq!(guard.begin(key, Simple, true, 10).unwrap_err(), Throttled);
        let late = other.begin(key, Sasl, true, 10).unwrap();
        assert_eq!(other.record_failure(late, 20), Err(StaleAttempt));
    }

    #[test]
    fn clock_errors_do_not_sweep_or_rewind_even_on_completion() {
        let mut guard = BindThrottleGuard::new(POLICY).unwrap();
        let key = scope(1, 1, 1);
        assert_eq!(
            guard.begin(key, Simple, true, -1).unwrap_err(),
            InvalidClock
        );
        let first = guard.begin(key, Simple, true, 0).unwrap();
        let second = guard.begin(key, Sasl, true, 1).unwrap();
        assert_eq!(guard.begin(key, Simple, true, 4).unwrap_err(), Throttled);
        assert_eq!(guard.begin(key, Simple, true, 3).unwrap_err(), InvalidClock);
        assert_eq!(guard.record_success(first, 3), Err(InvalidClock));
        assert_eq!(guard.record_failure(second, i64::MAX), Err(Overflow));
        assert_eq!(
            guard.begin(key, Sasl, true, i64::MAX).unwrap_err(),
            Overflow
        );
        assert_eq!(guard.last_now, 4);
        assert_eq!(guard.charges.len(), 2);
        assert_eq!(guard.begin(key, Simple, true, 4).unwrap_err(), Throttled);
    }

    #[test]
    fn only_admitted_binds_consume_ids_and_exhaustion_precedes_sweep() {
        let ids = AtomicU64::new(u64::MAX - 1);
        let mut guard = BindThrottleGuard::new(Policy {
            max_per_peer: 1,
            ..POLICY
        })
        .unwrap();
        let key = scope(1, 1, 1);
        let mut begin = |tls, now| guard.begin_with_ids(key, Simple, tls, now, &ids);
        assert_eq!(begin(false, 0).unwrap_err(), TlsRequired);
        assert_eq!(begin(true, -1).unwrap_err(), InvalidClock);
        let attempt = begin(true, 0).unwrap();
        assert_eq!(attempt.0, u64::MAX - 1);
        assert_eq!(begin(true, 1).unwrap_err(), Throttled);
        assert_eq!(begin(true, 10).unwrap_err(), Overflow);
        assert_eq!(ids.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(guard.last_now, 1);
        assert_eq!(guard.charges.len(), 1);
        guard.record_success(attempt, 1).unwrap();
    }
}
