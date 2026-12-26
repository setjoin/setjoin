//! Process-local SMTP AUTH backoff for an exact tenant, principal and peer.
//! Keep submission's independent account and source limits and threat checks.
//! Share one guard across sessions and sample the monotonic clock under its
//! lock. Release the lock during verification. Deny on any error, including
//! a refused completion. Restart loses this local history.
#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const MAX_BUCKETS: usize = 16_384;
pub const MAX_FAILURES: usize = 64;
pub const MAX_INTERVAL: Duration = Duration::from_secs(86_400);

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Includes outstanding verifications and all tenants. Both local caps
    /// must be positive and strictly smaller than this global capacity.
    pub capacity: usize,
    /// Maximum buckets for one canonical peer across all tenants.
    pub per_peer_capacity: usize,
    /// Maximum buckets for one tenant across all peers.
    pub per_tenant_capacity: usize,
    /// Count failures in (now - failure_window, now].
    pub failure_window: Duration,
    pub base_delay: Duration,
    pub max_delay: Duration,
    /// This failure starts a lockout instead of another exponential delay.
    pub lockout_threshold: usize,
    /// Also the maximum lifetime of an outstanding verification.
    pub lockout: Duration,
}

impl Policy {
    // One delay per failure preceding the lockout. Share the schedule between
    // policy validation and enforcement, including non-power-of-two ceilings.
    fn backoffs(self) -> impl Iterator<Item = Duration> {
        std::iter::successors(Some(self.base_delay), move |delay| {
            Some(delay.saturating_mul(2).min(self.max_delay))
        })
        .take(self.lockout_threshold.saturating_sub(1))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Scope {
    /// Positive tenant ID from trusted server routing.
    pub tenant_key: i64,
    /// Stable keyed digest of the canonical login, including unknown accounts.
    /// Never supply credentials or a digest of a password or bearer token.
    pub principal_hash: [u8; 32],
    /// Trusted socket peer without a port. IPv4-mapped IPv6 shares its IPv4 bucket.
    pub peer_bucket: IpAddr,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

impl Scope {
    fn validated(mut self) -> Result<Self, Rejection> {
        self.peer_bucket = self.peer_bucket.to_canonical();
        if self.tenant_key <= 0
            || self.principal_hash == [0; 32]
            || self.peer_bucket.is_unspecified()
            || self.peer_bucket.is_multicast()
            || matches!(self.peer_bucket, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        Ok(self)
    }
}

/// Internal diagnostics only. Keep SMTP refusals generic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    ClockRegression,
    Capacity,
    InFlight,
    StaleAttempt,
    Backoff { retry_after: Duration },
    Locked { retry_after: Duration },
}

/// Single-use proof of admission. Dropping it leaves the reservation in place.
#[must_use]
pub struct Attempt {
    scope: Scope,
    id: u64,
}

impl fmt::Debug for Attempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attempt([redacted])")
    }
}

enum State {
    Pending(u64),
    Backoff(Duration),
    Locked,
}

struct Bucket {
    since: Instant,
    state: State,
    failures: VecDeque<Instant>,
}

impl Bucket {
    fn lifetime(&self, policy: Policy) -> Duration {
        match self.state {
            State::Pending(_) | State::Locked => policy.lockout,
            State::Backoff(_) => policy.failure_window,
        }
    }

    // Return whether the history should be reset once an ID is secured.
    fn admit(&self, now: Instant, policy: Policy) -> Result<bool, Rejection> {
        let age = now
            .checked_duration_since(self.since)
            .ok_or(Rejection::ClockRegression)?;
        if age >= self.lifetime(policy) {
            return Ok(true);
        }
        match self.state {
            State::Pending(_) => Err(Rejection::InFlight),
            State::Locked => Err(Rejection::Locked {
                retry_after: policy.lockout.saturating_sub(age),
            }),
            State::Backoff(delay) if age < delay => Err(Rejection::Backoff {
                retry_after: delay.saturating_sub(age),
            }),
            State::Backoff(_) => Ok(false),
        }
    }

    fn fail(&mut self, now: Instant, policy: Policy) {
        while self.failures.front().is_some_and(|at| {
            now.checked_duration_since(*at)
                .is_some_and(|age| age >= policy.failure_window)
        }) {
            self.failures.pop_front();
        }
        self.since = now;
        if let Some(delay) = policy.backoffs().nth(self.failures.len()) {
            // Capacity for the entire window was reserved before verification.
            self.failures.push_back(now);
            self.state = State::Backoff(delay);
        } else {
            self.state = State::Locked;
            self.failures.clear();
        }
    }
}

pub struct AuthRateGuard {
    policy: Policy,
    buckets: HashMap<Scope, Bucket>,
    by_peer: HashMap<IpAddr, usize>,
    by_tenant: HashMap<i64, usize>,
    last_seen: Option<Instant>,
    deny_since: Option<Instant>,
    next_sweep: Option<Instant>,
}

// Each index entry accounts for at least one bucket, including pending checks.
// Remove idle keys so churn cannot grow either index beyond the global cap.
fn release<K: Eq + Hash>(counts: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

impl fmt::Debug for AuthRateGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthRateGuard")
            .field("bucket_count", &self.buckets.len())
            .finish_non_exhaustive()
    }
}

impl AuthRateGuard {
    /// Require positive bounds and a window long enough to reach lockout.
    /// At equality the first failure would expire just as the last arrives.
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        if !(2..=MAX_BUCKETS).contains(&policy.capacity)
            || !(1..policy.capacity).contains(&policy.per_peer_capacity)
            || !(1..policy.capacity).contains(&policy.per_tenant_capacity)
            || !(1..=MAX_FAILURES).contains(&policy.lockout_threshold)
            || policy.base_delay.is_zero()
            || policy.base_delay > policy.max_delay
            || policy.max_delay > policy.failure_window
            || policy.max_delay > policy.lockout
            || policy.failure_window > MAX_INTERVAL
            || policy.lockout > MAX_INTERVAL
            || policy
                .backoffs()
                .fold(Duration::ZERO, Duration::saturating_add)
                >= policy.failure_window
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(Self {
            policy,
            buckets: HashMap::new(),
            by_peer: HashMap::new(),
            by_tenant: HashMap::new(),
            last_seen: None,
            deny_since: None,
            next_sweep: None,
        })
    }

    // A regression puts the entire guard in deny mode for one lockout
    // starting at the high-water mark. Never rewind or discard live buckets.
    fn observe(&mut self, now: Instant) -> Result<(), Rejection> {
        if let Some(last) = self.last_seen {
            if now < last {
                self.deny_since = Some(last);
                return Err(Rejection::ClockRegression);
            }
        }
        self.last_seen = Some(now);
        if let Some(start) = self.deny_since {
            if now
                .checked_duration_since(start)
                .is_none_or(|age| age < self.policy.lockout)
            {
                return Err(Rejection::ClockRegression);
            }
            self.deny_since = None;
        }
        Ok(())
    }

    fn counts_after_insert(&self, scope: Scope) -> Option<(usize, usize)> {
        let peer = self
            .by_peer
            .get(&scope.peer_bucket)
            .copied()
            .unwrap_or(0)
            .checked_add(1)?;
        let tenant = self
            .by_tenant
            .get(&scope.tenant_key)
            .copied()
            .unwrap_or(0)
            .checked_add(1)?;
        (self.buckets.len() < self.policy.capacity
            && peer <= self.policy.per_peer_capacity
            && tenant <= self.policy.per_tenant_capacity)
            .then_some((peer, tenant))
    }

    // A new deadline can bring a sweep forward. Never postpone a sweep on
    // account of an unrelated admission or completion.
    fn note_expiry(&mut self, now: Instant, lifetime: Duration) {
        if let Some(next) = self.next_sweep {
            self.next_sweep = now.checked_add(lifetime).map(|at| next.min(at));
        }
    }

    // Avoid scanning the full table for every new identity during a flood.
    // A deadline is only a sweep hint. Actual eviction always checks age.
    fn make_room(&mut self, scope: Scope, now: Instant) -> Result<(usize, usize), Rejection> {
        let counts = if let Some(counts) = self.counts_after_insert(scope) {
            counts
        } else {
            if self.next_sweep.is_some_and(|at| now < at) {
                return Err(Rejection::Capacity);
            }
            let mut next = None;
            self.buckets.retain(|key, bucket| {
                let lifetime = bucket.lifetime(self.policy);
                if now
                    .checked_duration_since(bucket.since)
                    .is_some_and(|age| age >= lifetime)
                {
                    release(&mut self.by_peer, &key.peer_bucket);
                    release(&mut self.by_tenant, &key.tenant_key);
                    return false;
                }
                if let Some(at) = bucket.since.checked_add(lifetime) {
                    next = Some(next.map_or(at, |old: Instant| old.min(at)));
                }
                true
            });
            self.next_sweep = next;
            self.counts_after_insert(scope).ok_or(Rejection::Capacity)?
        };
        self.by_peer
            .try_reserve(1)
            .map_err(|_| Rejection::Capacity)?;
        self.by_tenant
            .try_reserve(1)
            .map_err(|_| Rejection::Capacity)?;
        self.buckets
            .try_reserve(1)
            .map_err(|_| Rejection::Capacity)?;
        Ok(counts)
    }

    /// Reserve one verification before checking credentials. Refused attempts
    /// neither count as failures nor extend a running delay or lockout.
    pub fn begin(&mut self, scope: Scope, now: Instant) -> Result<Attempt, Rejection> {
        // Unique across guards, including a replacement with identical policy.
        static NEXT: AtomicU64 = AtomicU64::new(1);
        self.begin_with_counter(scope, now, &NEXT)
    }

    fn begin_with_counter(
        &mut self,
        scope: Scope,
        now: Instant,
        next: &AtomicU64,
    ) -> Result<Attempt, Rejection> {
        let scope = scope.validated()?;
        // Check exhaustion before observing time or sweeping. The atomic update
        // below also handles another guard taking the last ID during admission.
        if next.load(Ordering::Relaxed) == u64::MAX {
            return Err(Rejection::Capacity);
        }
        self.observe(now)?;
        let allocate = || {
            next.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| Rejection::Capacity)
        };
        let id;
        if let Some(bucket) = self.buckets.get_mut(&scope) {
            let expired = bucket.admit(now, self.policy)?;
            id = allocate()?;
            if expired {
                bucket.failures.clear();
            }
            bucket.since = now;
            bucket.state = State::Pending(id);
        } else {
            let (peer_count, tenant_count) = self.make_room(scope, now)?;
            let mut failures = VecDeque::new();
            failures
                .try_reserve_exact(self.policy.lockout_threshold)
                .map_err(|_| Rejection::Capacity)?;
            id = allocate()?;
            self.by_peer.insert(scope.peer_bucket, peer_count);
            self.by_tenant.insert(scope.tenant_key, tenant_count);
            self.buckets.insert(
                scope,
                Bucket {
                    since: now,
                    state: State::Pending(id),
                    failures,
                },
            );
        }
        self.note_expiry(now, self.policy.lockout);
        Ok(Attempt { scope, id })
    }

    fn pending(&mut self, attempt: &Attempt, now: Instant) -> Result<&mut Bucket, Rejection> {
        self.observe(now)?;
        self.buckets
            .get_mut(&attempt.scope)
            .filter(|bucket| {
                matches!(bucket.state, State::Pending(id) if id == attempt.id)
                    && now
                        .checked_duration_since(bucket.since)
                        .is_some_and(|age| age < self.policy.lockout)
            })
            .ok_or(Rejection::StaleAttempt)
    }

    /// Start the penalty at completion. Ok means the refusal was recorded.
    pub fn record_failure(&mut self, attempt: Attempt, now: Instant) -> Result<(), Rejection> {
        let policy = self.policy;
        let bucket = self.pending(&attempt, now)?;
        bucket.fail(now, policy);
        let lifetime = bucket.lifetime(policy);
        self.note_expiry(now, lifetime);
        Ok(())
    }

    /// Only a fully verified, still-current attempt can clear its own history.
    pub fn record_success(&mut self, attempt: Attempt, now: Instant) -> Result<(), Rejection> {
        self.pending(&attempt, now)?;
        self.buckets.remove(&attempt.scope);
        release(&mut self.by_peer, &attempt.scope.peer_bucket);
        release(&mut self.by_tenant, &attempt.scope.tenant_key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rejection::*;

    const fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn policy() -> Policy {
        Policy {
            capacity: 4,
            per_peer_capacity: 2,
            per_tenant_capacity: 3,
            failure_window: secs(60),
            base_delay: secs(2),
            max_delay: secs(5),
            lockout_threshold: 5,
            lockout: secs(30),
        }
    }

    fn small_policy() -> Policy {
        Policy {
            capacity: 2,
            per_peer_capacity: 1,
            per_tenant_capacity: 1,
            ..policy()
        }
    }

    fn scope() -> Scope {
        Scope {
            tenant_key: 1,
            principal_hash: [7; 32],
            peer_bucket: IpAddr::from([192, 0, 2, 1]),
        }
    }

    fn fail(guard: &mut AuthRateGuard, key: Scope, now: Instant) {
        let attempt = guard.begin(key, now).unwrap();
        guard.record_failure(attempt, now).unwrap();
    }

    #[test]
    fn policy_bounds_are_enforced_at_construction() {
        let p = policy();
        for bad in [
            Policy { capacity: 0, ..p },
            Policy {
                capacity: 1,
                ..small_policy()
            },
            Policy {
                capacity: MAX_BUCKETS + 1,
                ..p
            },
            Policy {
                per_peer_capacity: 0,
                ..p
            },
            Policy {
                per_peer_capacity: p.capacity,
                ..p
            },
            Policy {
                per_tenant_capacity: 0,
                ..p
            },
            Policy {
                per_tenant_capacity: p.capacity,
                ..p
            },
            Policy {
                lockout_threshold: 0,
                ..p
            },
            Policy {
                lockout_threshold: MAX_FAILURES + 1,
                ..p
            },
            Policy {
                base_delay: Duration::ZERO,
                ..p
            },
            Policy {
                max_delay: secs(1),
                ..p
            },
            Policy {
                failure_window: secs(4),
                ..p
            },
            Policy {
                lockout: secs(4),
                ..p
            },
            Policy {
                failure_window: Duration::MAX,
                ..p
            },
            Policy {
                lockout: Duration::MAX,
                ..p
            },
        ] {
            assert_eq!(AuthRateGuard::new(bad).unwrap_err(), InvalidPolicy);
        }
        assert!(AuthRateGuard::new(Policy {
            capacity: MAX_BUCKETS,
            lockout_threshold: MAX_FAILURES,
            failure_window: MAX_INTERVAL,
            lockout: MAX_INTERVAL,
            ..p
        })
        .is_ok());
    }

    #[test]
    fn failure_window_must_exceed_the_clamped_backoff_schedule() {
        // Five failures require four delays of 2, 4, 5 and 5 seconds.
        let mut p = Policy {
            failure_window: secs(16),
            ..policy()
        };
        assert_eq!(AuthRateGuard::new(p).unwrap_err(), InvalidPolicy);
        p.failure_window += Duration::from_millis(1);
        let mut guard = AuthRateGuard::new(p).unwrap();
        let start = Instant::now();
        for t in [0, 2, 6, 11, 16] {
            fail(&mut guard, scope(), start + secs(t));
        }
        assert!(matches!(
            guard.begin(scope(), start + secs(16)),
            Err(Locked { .. })
        ));
    }

    #[test]
    fn invalid_scopes_are_rejected_before_clock_or_capacity_checks() {
        let mut guard = AuthRateGuard::new(small_policy()).unwrap();
        let now = Instant::now();
        let good = scope();
        fail(&mut guard, good, now + secs(1));
        for bad in [
            Scope {
                tenant_key: 0,
                ..good
            },
            Scope {
                tenant_key: -1,
                ..good
            },
            Scope {
                principal_hash: [0; 32],
                ..good
            },
            Scope {
                peer_bucket: IpAddr::from([0; 4]),
                ..good
            },
            Scope {
                peer_bucket: IpAddr::from([0; 16]),
                ..good
            },
            Scope {
                peer_bucket: IpAddr::from([224, 0, 0, 1]),
                ..good
            },
            Scope {
                peer_bucket: IpAddr::from([255; 4]),
                ..good
            },
        ] {
            assert_eq!(guard.begin(bad, now).unwrap_err(), InvalidScope);
            assert_eq!(guard.begin(bad, now + secs(99)).unwrap_err(), InvalidScope);
        }
        assert_eq!(guard.buckets.len(), 1);
        assert_eq!(
            guard.begin(good, now + secs(1)).unwrap_err(),
            Backoff {
                retry_after: secs(2)
            }
        );
    }

    #[test]
    fn each_tuple_is_independent_but_mapped_ipv4_has_one_history() {
        let mut guard = AuthRateGuard::new(policy()).unwrap();
        let now = Instant::now();
        let key = scope();
        fail(&mut guard, key, now);
        for other in [
            Scope {
                tenant_key: 2,
                ..key
            },
            Scope {
                principal_hash: [8; 32],
                ..key
            },
            Scope {
                peer_bucket: IpAddr::from([192, 0, 2, 2]),
                ..key
            },
        ] {
            let attempt = guard.begin(other, now).unwrap();
            guard.record_success(attempt, now).unwrap();
        }
        let mapped = Scope {
            peer_bucket: IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            ..key
        };
        assert_eq!(
            guard.begin(mapped, now).unwrap_err(),
            Backoff {
                retry_after: secs(2)
            }
        );
    }

    #[test]
    fn rotating_principals_and_tenants_share_the_canonical_peer_cap() {
        let mut guard = AuthRateGuard::new(policy()).unwrap();
        let now = Instant::now();
        let key = scope();
        fail(&mut guard, key, now);
        let second = Scope {
            principal_hash: [8; 32],
            ..key
        };
        let pending = guard.begin(second, now).unwrap();
        for n in 9..=255 {
            let rotated = Scope {
                principal_hash: [n; 32],
                ..key
            };
            assert_eq!(guard.begin(rotated, now).unwrap_err(), Capacity);
        }
        let mapped = Scope {
            tenant_key: 2,
            peer_bucket: IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            ..key
        };
        assert_eq!(guard.begin(mapped, now).unwrap_err(), Capacity);
        assert_eq!(guard.buckets.len(), 2);
        let other = Scope {
            peer_bucket: IpAddr::from([192, 0, 2, 2]),
            ..mapped
        };
        fail(&mut guard, other, now);
        guard.record_success(pending, now).unwrap();
        fail(&mut guard, mapped, now);
        // Retrying an existing bucket needs no additional slot.
        fail(&mut guard, key, now + secs(2));
        assert_eq!(guard.begin(second, now + secs(2)).unwrap_err(), Capacity);
        // The mapped scope expires two seconds before the retried scope.
        fail(&mut guard, second, now + secs(60));
        assert_eq!(guard.begin(mapped, now + secs(60)).unwrap_err(), Capacity);
    }

    #[test]
    fn tenant_cap_spans_peers_and_reclaims_expired_slots_below_global_capacity() {
        let mut guard = AuthRateGuard::new(policy()).unwrap();
        let now = Instant::now();
        let key = scope();
        for n in 1..=3 {
            let peer = Scope {
                peer_bucket: IpAddr::from([192, 0, 2, n]),
                ..key
            };
            fail(&mut guard, peer, now);
        }
        let fourth = Scope {
            peer_bucket: IpAddr::from([192, 0, 2, 4]),
            ..key
        };
        assert_eq!(guard.begin(fourth, now).unwrap_err(), Capacity);
        let other = Scope {
            tenant_key: 2,
            ..fourth
        };
        let attempt = guard.begin(other, now).unwrap();
        guard.record_success(attempt, now).unwrap();
        assert_eq!(guard.begin(fourth, now + secs(59)).unwrap_err(), Capacity);
        let later = now + secs(60);
        let attempt = guard.begin(fourth, later).unwrap();
        guard.record_success(attempt, later).unwrap();
        assert!(guard.buckets.is_empty());
        assert!(guard.by_peer.is_empty());
        assert!(guard.by_tenant.is_empty());
    }

    #[test]
    fn only_admitted_attempts_consume_ids_and_exhaustion_precedes_sweeping() {
        // Isolate this counter from concurrent tests using the process-wide one.
        let next = AtomicU64::new(u64::MAX - 3);
        let mut guard = AuthRateGuard::new(Policy {
            lockout_threshold: 2,
            ..small_policy()
        })
        .unwrap();
        let now = Instant::now();
        let key = scope();
        let first = guard.begin_with_counter(key, now, &next).unwrap();
        assert_eq!(
            guard.begin_with_counter(key, now, &next).unwrap_err(),
            InFlight
        );
        guard.record_failure(first, now).unwrap();
        assert!(matches!(
            guard.begin_with_counter(key, now, &next),
            Err(Backoff { .. })
        ));
        let later = now + secs(2);
        let second = guard.begin_with_counter(key, later, &next).unwrap();
        assert_eq!(second.id, u64::MAX - 2);
        guard.record_failure(second, later).unwrap();
        assert!(matches!(
            guard.begin_with_counter(key, later, &next),
            Err(Locked { .. })
        ));
        let rotated = Scope {
            principal_hash: [8; 32],
            ..key
        };
        assert_eq!(
            guard.begin_with_counter(rotated, later, &next).unwrap_err(),
            Capacity
        );
        let other = Scope {
            tenant_key: 2,
            peer_bucket: IpAddr::from([192, 0, 2, 2]),
            ..key
        };
        let last = guard.begin_with_counter(other, later, &next).unwrap();
        assert_eq!(last.id, u64::MAX - 1);
        assert_eq!(
            guard
                .begin_with_counter(rotated, later + secs(30), &next)
                .unwrap_err(),
            Capacity
        );
        assert_eq!(next.load(Ordering::Relaxed), u64::MAX);
        assert_eq!(guard.buckets.len(), 2);
        guard.record_success(last, later).unwrap();
    }

    #[test]
    fn delay_starts_at_completion_doubles_clamps_then_locks_and_resets() {
        let mut guard = AuthRateGuard::new(policy()).unwrap();
        let start = Instant::now();
        let key = scope();
        let attempt = guard.begin(key, start).unwrap();
        assert_eq!(guard.begin(key, start + secs(2)).unwrap_err(), InFlight);
        guard.record_failure(attempt, start + secs(3)).unwrap();
        let mut now = start + secs(3);
        for delay in [2, 4, 5, 5] {
            assert_eq!(
                guard.begin(key, now).unwrap_err(),
                Backoff {
                    retry_after: secs(delay)
                }
            );
            now += secs(delay);
            let tick = Duration::from_millis(1);
            assert_eq!(
                guard.begin(key, now - tick).unwrap_err(),
                Backoff { retry_after: tick }
            );
            fail(&mut guard, key, now);
        }
        for elapsed in [0, 1, 29] {
            assert_eq!(
                guard.begin(key, now + secs(elapsed)).unwrap_err(),
                Locked {
                    retry_after: secs(30 - elapsed)
                }
            );
        }
        now += secs(30);
        fail(&mut guard, key, now);
        assert_eq!(
            guard.begin(key, now).unwrap_err(),
            Backoff {
                retry_after: secs(2)
            }
        );
    }

    #[test]
    fn rolling_window_drops_only_expired_failures_and_success_clears_history() {
        let mut guard = AuthRateGuard::new(Policy {
            failure_window: secs(10),
            lockout_threshold: 3,
            ..policy()
        })
        .unwrap();
        let start = Instant::now();
        let key = scope();
        for t in [0, 5, 10] {
            fail(&mut guard, key, start + secs(t));
        }
        assert_eq!(
            guard.begin(key, start + secs(10)).unwrap_err(),
            Backoff {
                retry_after: secs(4)
            }
        );
        let later = start + secs(14);
        let attempt = guard.begin(key, later).unwrap();
        guard.record_success(attempt, later).unwrap();
        assert!(guard.buckets.is_empty());
        fail(&mut guard, key, later);
        assert_eq!(
            guard.begin(key, later).unwrap_err(),
            Backoff {
                retry_after: secs(2)
            }
        );
    }

    #[test]
    fn full_guard_never_discards_a_lockout_or_a_live_failure_window() {
        let mut guard = AuthRateGuard::new(Policy {
            failure_window: secs(10),
            lockout_threshold: 2,
            ..small_policy()
        })
        .unwrap();
        let start = Instant::now();
        let key = scope();
        let second = Scope {
            tenant_key: 2,
            peer_bucket: IpAddr::from([192, 0, 2, 2]),
            ..key
        };
        let third = Scope {
            tenant_key: 3,
            peer_bucket: IpAddr::from([192, 0, 2, 3]),
            ..key
        };
        fail(&mut guard, key, start);
        fail(&mut guard, second, start);
        fail(&mut guard, key, start + secs(2));
        for tenant_key in 3..=1000 {
            let other = Scope {
                tenant_key,
                ..third
            };
            assert_eq!(guard.begin(other, start + secs(9)).unwrap_err(), Capacity);
        }
        assert_eq!(guard.buckets.len(), 2);
        let pending = guard.begin(third, start + secs(10)).unwrap();
        assert_eq!(guard.begin(second, start + secs(31)).unwrap_err(), Capacity);
        assert_eq!(
            guard.begin(key, start + secs(31)).unwrap_err(),
            Locked {
                retry_after: secs(1)
            }
        );
        fail(&mut guard, second, start + secs(32));
        guard.record_success(pending, start + secs(32)).unwrap();
        assert_eq!(guard.buckets.len(), 1);
    }

    #[test]
    fn abandoned_foreign_and_late_attempts_cannot_clear_or_charge_a_replacement() {
        let mut guard = AuthRateGuard::new(small_policy()).unwrap();
        let mut foreign = AuthRateGuard::new(policy()).unwrap();
        let now = Instant::now();
        let key = scope();
        let abandoned = guard.begin(key, now).unwrap();
        let other = foreign.begin(key, now).unwrap();
        assert_eq!(guard.record_success(other, now), Err(StaleAttempt));
        assert_eq!(guard.begin(key, now + secs(29)).unwrap_err(), InFlight);
        let later = now + secs(30);
        let replacement = guard.begin(key, later).unwrap();
        assert_eq!(guard.record_failure(abandoned, later), Err(StaleAttempt));
        guard.record_failure(replacement, later).unwrap();
        let stale = guard.begin(key, later + secs(2)).unwrap();
        fail(&mut guard, key, later + secs(32));
        assert_eq!(
            guard.record_success(stale, later + secs(32)),
            Err(StaleAttempt)
        );
        assert_eq!(
            guard.begin(key, later + secs(32)).unwrap_err(),
            Backoff {
                retry_after: secs(2)
            }
        );
    }

    #[test]
    fn regression_on_admission_or_completion_denies_from_the_high_water_mark() {
        let now = Instant::now();
        let key = scope();
        let other = Scope {
            tenant_key: 2,
            ..key
        };
        for completion in [false, true] {
            let mut guard = AuthRateGuard::new(policy()).unwrap();
            let attempt = guard.begin(key, now + secs(1)).unwrap();
            assert_eq!(guard.begin(key, now + secs(10)).unwrap_err(), InFlight);
            if completion {
                assert_eq!(guard.record_success(attempt, now), Err(ClockRegression));
            } else {
                assert_eq!(guard.begin(other, now).unwrap_err(), ClockRegression);
                assert_eq!(
                    guard.record_failure(attempt, now + secs(10)),
                    Err(ClockRegression)
                );
            }
            for t in [10, 11, 39] {
                assert_eq!(
                    guard.begin(other, now + secs(t)).unwrap_err(),
                    ClockRegression
                );
            }
            fail(&mut guard, other, now + secs(40));
        }
    }

    #[test]
    fn maximum_failure_history_stays_bounded_without_large_shifts() {
        let mut guard = AuthRateGuard::new(Policy {
            lockout_threshold: MAX_FAILURES,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(10),
            ..policy()
        })
        .unwrap();
        let key = scope();
        let mut now = Instant::now();
        for _ in 0..MAX_FAILURES {
            fail(&mut guard, key, now);
            now += Duration::from_millis(10);
        }
        assert!(matches!(guard.begin(key, now), Err(Locked { .. })));
    }

    #[test]
    fn diagnostics_exclude_scope_and_attempt_material() {
        let mut guard = AuthRateGuard::new(Policy {
            lockout_threshold: 1,
            ..policy()
        })
        .unwrap();
        let key = scope();
        let now = Instant::now();
        let attempt = guard.begin(key, now).unwrap();
        assert_eq!(format!("{key:?}"), "Scope([redacted])");
        assert_eq!(format!("{attempt:#?}"), "Attempt([redacted])");
        guard.record_failure(attempt, now).unwrap();
        assert_eq!(
            format!("{guard:?}"),
            "AuthRateGuard { bucket_count: 1, .. }"
        );
        assert_eq!(
            format!("{:?}", guard.begin(key, now)),
            "Err(Locked { retry_after: 30s })"
        );
    }
}
