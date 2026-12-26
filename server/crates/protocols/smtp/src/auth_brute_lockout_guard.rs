//! Process-local SMTP AUTH failure limits. Share one guard across connections.
//! Sample strictly increasing monotonic milliseconds under the guard's lock.
//! Run the real or dummy password verifier outside that lock. Recheck current
//! account evidence at completion. Keep submission's shared limits, threat
//! checks and authorization. Restart loses this history and requires replay
//! of authoritative fences before serving requests.
//!
//! Only a successful `verify` passes this guard. Keep all refusals generic on
//! the wire and apply tarpit delays outside the lock without blocking a thread.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use subtle::ConstantTimeEq;

pub const MAX_BUCKETS: usize = 16_384;
pub const MAX_FAILURES: usize = 64;
pub const MAX_INTERVAL_MS: i64 = 86_400_000;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Each tenant has a separate budget for timed buckets and the same
    /// budget for terminal account fences. Each pool is bounded by MAX_BUCKETS.
    pub max_tenants: usize,
    pub buckets_per_tenant: usize,
    /// Count failures in (now - window_ms, now] independently in each scope.
    pub per_tuple: usize,
    pub per_ip: usize,
    pub per_account: usize,
    pub per_tenant: usize,
    pub window_ms: i64,
    pub lockout_ms: i64,
    /// Exponential delay on the exact tuple, up to max_tarpit_ms.
    pub base_tarpit_ms: i64,
    pub max_tarpit_ms: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Rejection> {
        let total = self.max_tenants.checked_mul(self.buckets_per_tenant);
        if self.max_tenants == 0
            || self.buckets_per_tenant < 4
            || total.is_none_or(|n| n > MAX_BUCKETS)
            || [
                self.per_tuple,
                self.per_ip,
                self.per_account,
                self.per_tenant,
            ]
            .iter()
            .any(|n| !(1..=MAX_FAILURES).contains(n))
            || !(1..=MAX_INTERVAL_MS).contains(&self.window_ms)
            || !(1..=MAX_INTERVAL_MS).contains(&self.lockout_ms)
            || !(1..=self.lockout_ms.min(self.window_ms)).contains(&self.max_tarpit_ms)
            || !(1..=self.max_tarpit_ms).contains(&self.base_tarpit_ms)
        {
            return Err(Rejection::InvalidPolicy);
        }
        // Even at the earliest permitted retries the first failure must
        // still count when the tuple reaches its threshold.
        let mut elapsed = 0_i64;
        for n in 1..self.per_tuple {
            elapsed = elapsed
                .checked_add(self.delay(n)?)
                .ok_or(Rejection::InvalidPolicy)?;
        }
        if elapsed >= self.window_ms {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(())
    }

    fn delay(self, failures: usize) -> Result<i64, Rejection> {
        let mut delay = self.base_tarpit_ms;
        for _ in 1..failures {
            if delay >= self.max_tarpit_ms {
                break;
            }
            delay = delay.checked_mul(2).ok_or(Rejection::InvalidPolicy)?;
        }
        Ok(delay.min(self.max_tarpit_ms))
    }
}

/// Trusted routing and directory IDs plus the socket peer. Never use a
/// client-supplied account number or a reusable ID for a different account.
#[derive(Clone, Copy)]
pub struct Scope {
    pub tenant_id: i64,
    pub account_id: i64,
    pub peer: IpAddr,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

/// Bind the directory result to the requested scope before accepting either
/// a positive verdict or a terminal signal. Keep directory IDs out of Debug.
#[derive(Clone, Copy)]
pub struct AccountEvidence {
    pub tenant_id: i64,
    pub account_id: i64,
    pub state: AccountState,
}

/// Locked and Revoked are terminal for this guard, independent of timed penalties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountState {
    Eligible,
    Ineligible,
    Locked,
    Revoked,
}

/// Borrow fixed-width outputs of the trusted password verifier. Use dummy
/// outputs and clear the corresponding presence flag for missing material.
/// Never pass plaintext, bearer tokens or an unsalted password digest.
pub struct Verification<'a> {
    pub candidate_hash: &'a [u8; 32],
    pub expected_hash: &'a [u8; 32],
    pub secret_present: bool,
    pub hash_present: bool,
}

impl Verification<'_> {
    fn matches(&self) -> bool {
        let flags = [u8::from(self.secret_present), u8::from(self.hash_present)];
        bool::from(
            self.candidate_hash.ct_eq(self.expected_hash)
                & flags.ct_eq(&[1, 1])
                & !self.expected_hash.ct_eq(&[0; 32]),
        )
    }
}

/// Internal classifications only. Never expose the account state to peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidScope,
    Ineligible,
    Fenced,
    InvalidTime,
    ClockRegression,
    Capacity,
    InvalidCredentials { tarpit_ms: i64 },
    Tarpitted { retry_after_ms: i64 },
    Locked { retry_after_ms: i64 },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Tuple(i64, IpAddr),
    Ip(IpAddr),
    Account(i64),
    Tenant,
}

type Limits = [(Key, usize); 4];

#[derive(Clone, Copy)]
struct Bucket {
    // Zero slots are free even at time zero. A locked bucket has no history.
    expiries: [i64; MAX_FAILURES],
    expires_at: i64,
    locked: bool,
    tarpit_until: i64,
}

impl Bucket {
    const EMPTY: Self = Self {
        expiries: [0; MAX_FAILURES],
        expires_at: 0,
        locked: false,
        tarpit_until: 0,
    };

    fn fail(&mut self, key: Key, limit: usize, policy: Policy, now: i64) -> Result<(), Rejection> {
        let count = self
            .expiries
            .iter()
            .filter(|&&at| at > now)
            .count()
            .checked_add(1)
            .ok_or(Rejection::Capacity)?;
        if count >= limit {
            *self = Self {
                locked: true,
                expires_at: now
                    .checked_add(policy.lockout_ms)
                    .ok_or(Rejection::InvalidTime)?,
                ..Self::EMPTY
            };
        } else {
            self.locked = false;
            self.expires_at = now
                .checked_add(policy.window_ms)
                .ok_or(Rejection::InvalidTime)?;
            let slot = self
                .expiries
                .iter_mut()
                .find(|at| **at <= now)
                .ok_or(Rejection::Capacity)?;
            *slot = self.expires_at;
            if matches!(key, Key::Tuple(..)) {
                self.tarpit_until = now
                    .checked_add(policy.delay(count)?)
                    .ok_or(Rejection::InvalidTime)?;
            }
        }
        Ok(())
    }
}

type Buckets = HashMap<Key, Bucket>;

pub struct AuthBruteLockoutGuard {
    policy: Policy,
    last_seen: Option<i64>,
    tenants: HashMap<i64, Buckets>,
    next_sweep: Option<i64>,
    // Separate storage keeps failure floods from consuming fence capacity.
    // None means the entire tenant must stay denied.
    fences: HashMap<i64, Option<HashSet<i64>>>,
    closed: bool,
}

impl fmt::Debug for AuthBruteLockoutGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthBruteLockoutGuard([redacted])")
    }
}

impl AuthBruteLockoutGuard {
    pub fn new(policy: Policy) -> Result<Self, Rejection> {
        policy.validate()?;
        Ok(Self {
            policy,
            last_seen: None,
            tenants: HashMap::new(),
            next_sweep: None,
            fences: HashMap::new(),
            closed: false,
        })
    }

    // Terminal evidence requires only the account binding. A bad clock,
    // malformed peer or exhausted allocator cannot undo a revocation.
    fn check_account(&mut self, scope: Scope, evidence: AccountEvidence) -> Result<(), Rejection> {
        let Scope {
            tenant_id,
            account_id,
            ..
        } = scope;
        if tenant_id <= 0
            || account_id <= 0
            || tenant_id != evidence.tenant_id
            || account_id != evidence.account_id
        {
            return Err(Rejection::InvalidScope);
        }
        if self.closed
            || self
                .fences
                .get(&tenant_id)
                .is_some_and(|set| set.as_ref().is_none_or(|ids| ids.contains(&account_id)))
        {
            return Err(Rejection::Fenced);
        }
        match evidence.state {
            AccountState::Eligible => Ok(()),
            AccountState::Ineligible => Err(Rejection::Ineligible),
            AccountState::Locked | AccountState::Revoked => {
                if !self.fences.contains_key(&tenant_id)
                    && (self.fences.len() >= self.policy.max_tenants
                        || self.fences.try_reserve(1).is_err())
                {
                    self.closed = true;
                    return Err(Rejection::Fenced);
                }
                let set = self
                    .fences
                    .entry(tenant_id)
                    .or_insert_with(|| Some(HashSet::new()));
                if let Some(ids) = set {
                    if ids.len() >= self.policy.buckets_per_tenant || ids.try_reserve(1).is_err() {
                        *set = None;
                    } else {
                        ids.insert(account_id);
                    }
                }
                Err(Rejection::Fenced)
            }
        }
    }

    // Scan only under pressure and at most once per observed expiry.
    fn sweep(&mut self, now: i64) {
        let mut next = None;
        self.tenants.retain(|_, buckets| {
            buckets.retain(|_, bucket| {
                if bucket.expires_at <= now {
                    return false;
                }
                next = Some(next.map_or(bucket.expires_at, |at: i64| at.min(bucket.expires_at)));
                true
            });
            !buckets.is_empty()
        });
        self.next_sweep = next;
    }

    // Count missing keys in the same pass that checks all outstanding penalties.
    fn check_buckets(&self, tenant: i64, limits: &Limits, now: i64) -> Result<usize, Rejection> {
        let Some(buckets) = self.tenants.get(&tenant) else {
            return (self.tenants.len() < self.policy.max_tenants)
                .then_some(limits.len())
                .ok_or(Rejection::Capacity);
        };
        let mut locked_until = 0;
        let mut tarpit_until = 0;
        let mut missing = 0_usize;
        for (key, _) in limits {
            if let Some(bucket) = buckets.get(key) {
                if bucket.locked {
                    locked_until = locked_until.max(bucket.expires_at);
                }
                tarpit_until = tarpit_until.max(bucket.tarpit_until);
            } else {
                missing = missing.checked_add(1).ok_or(Rejection::Capacity)?;
            }
        }
        if locked_until > now {
            return Err(Rejection::Locked {
                retry_after_ms: locked_until
                    .checked_sub(now)
                    .ok_or(Rejection::InvalidTime)?,
            });
        }
        if tarpit_until > now {
            return Err(Rejection::Tarpitted {
                retry_after_ms: tarpit_until
                    .checked_sub(now)
                    .ok_or(Rejection::InvalidTime)?,
            });
        }
        let required = buckets
            .len()
            .checked_add(missing)
            .ok_or(Rejection::Capacity)?;
        (required <= self.policy.buckets_per_tenant)
            .then_some(missing)
            .ok_or(Rejection::Capacity)
    }

    fn admit(
        &mut self,
        scope: Scope,
        evidence: AccountEvidence,
        now: i64,
    ) -> Result<(Limits, usize), Rejection> {
        self.check_account(scope, evidence)?;
        let peer = scope.peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Rejection::InvalidScope);
        }
        let p = self.policy;
        if now < 0 || now.checked_add(p.window_ms.max(p.lockout_ms)).is_none() {
            return Err(Rejection::InvalidTime);
        }
        if self.last_seen.is_some_and(|last| now <= last) {
            return Err(Rejection::ClockRegression);
        }
        self.last_seen = Some(now);
        let limits = [
            (Key::Tuple(scope.account_id, peer), p.per_tuple),
            (Key::Ip(peer), p.per_ip),
            (Key::Account(scope.account_id), p.per_account),
            (Key::Tenant, p.per_tenant),
        ];
        let tenant = scope.tenant_id;
        let missing = match self.check_buckets(tenant, &limits, now) {
            Err(Rejection::Capacity) if self.next_sweep.is_some_and(|at| at <= now) => {
                self.sweep(now);
                self.check_buckets(tenant, &limits, now)?
            }
            result => result?,
        };
        Ok((limits, missing))
    }

    /// Optional early refusal before expensive work. Does not reserve a slot
    /// or authorize anything. Completion must recheck with a fresh clock.
    pub fn preflight(
        &mut self,
        scope: Scope,
        evidence: AccountEvidence,
        now: i64,
    ) -> Result<(), Rejection> {
        self.admit(scope, evidence, now).map(|_| ())
    }

    /// Check and charge atomically. Success cannot erase failures in the
    /// sliding window, including those against other accounts on the same IP.
    pub fn verify(
        &mut self,
        scope: Scope,
        evidence: AccountEvidence,
        verification: Verification<'_>,
        now: i64,
    ) -> Result<(), Rejection> {
        let (limits, missing) = self.admit(scope, evidence, now)?;
        if verification.matches() {
            return Ok(());
        }

        // Stage all four transitions and reserve before publishing any of them.
        let tenant = scope.tenant_id;
        let current = self.tenants.get(&tenant);
        let mut updates = [Bucket::EMPTY; 4];
        let mut tarpit_ms = self.policy.max_tarpit_ms;
        for ((key, limit), bucket) in limits.into_iter().zip(&mut updates) {
            if let Some(previous) = current.and_then(|map| map.get(&key)) {
                *bucket = *previous;
            }
            bucket.fail(key, limit, self.policy, now)?;
            if matches!(key, Key::Tuple(..)) && !bucket.locked {
                tarpit_ms = bucket
                    .tarpit_until
                    .checked_sub(now)
                    .ok_or(Rejection::InvalidTime)?;
            }
        }

        if current.is_none() {
            self.tenants
                .try_reserve(1)
                .map_err(|_| Rejection::Capacity)?;
        }
        let mut fresh = Buckets::new();
        let buckets = self.tenants.get_mut(&tenant).unwrap_or(&mut fresh);
        buckets
            .try_reserve(missing)
            .map_err(|_| Rejection::Capacity)?;
        for ((key, _), bucket) in limits.into_iter().zip(updates) {
            let expiry = bucket.expires_at;
            self.next_sweep = Some(self.next_sweep.map_or(expiry, |at| at.min(expiry)));
            buckets.insert(key, bucket);
        }
        if !fresh.is_empty() {
            self.tenants.insert(tenant, fresh);
        }
        Err(Rejection::InvalidCredentials { tarpit_ms })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use AccountState::Eligible;
    use Rejection::*;

    const POLICY: Policy = Policy {
        max_tenants: 2,
        buckets_per_tenant: 32,
        per_tuple: 4,
        per_ip: 8,
        per_account: 8,
        per_tenant: 16,
        window_ms: 100,
        lockout_ms: 200,
        base_tarpit_ms: 2,
        max_tarpit_ms: 5,
    };

    fn guard(policy: Policy) -> AuthBruteLockoutGuard {
        AuthBruteLockoutGuard::new(policy).unwrap()
    }

    fn scope(account_id: i64, host: u8) -> Scope {
        Scope {
            tenant_id: 1,
            account_id,
            peer: IpAddr::from([192, 0, 2, host]),
        }
    }

    fn evidence(s: Scope, state: AccountState) -> AccountEvidence {
        AccountEvidence {
            tenant_id: s.tenant_id,
            account_id: s.account_id,
            state,
        }
    }

    fn valid() -> Verification<'static> {
        Verification {
            candidate_hash: &[7; 32],
            expected_hash: &[7; 32],
            secret_present: true,
            hash_present: true,
        }
    }

    fn attempt(g: &mut AuthBruteLockoutGuard, s: Scope, now: i64) -> Result<(), Rejection> {
        g.verify(s, evidence(s, Eligible), valid(), now)
    }

    fn fail(g: &mut AuthBruteLockoutGuard, s: Scope, now: i64) -> Rejection {
        let wrong = Verification {
            candidate_hash: &[9; 32],
            ..valid()
        };
        g.verify(s, evidence(s, Eligible), wrong, now).unwrap_err()
    }

    #[test]
    fn rejects_invalid_or_unreachable_policy_instead_of_clamping() {
        let p = POLICY;
        for bad in [
            Policy {
                max_tenants: 0,
                ..p
            },
            Policy {
                max_tenants: usize::MAX,
                ..p
            },
            Policy {
                buckets_per_tenant: 3,
                ..p
            },
            Policy {
                buckets_per_tenant: MAX_BUCKETS,
                ..p
            },
            Policy { per_tuple: 0, ..p },
            Policy {
                per_account: usize::MAX,
                ..p
            },
            Policy {
                per_ip: MAX_FAILURES + 1,
                ..p
            },
            Policy { per_tenant: 0, ..p },
            Policy {
                window_ms: MAX_INTERVAL_MS + 1,
                ..p
            },
            Policy {
                lockout_ms: -1,
                ..p
            },
            Policy {
                base_tarpit_ms: 0,
                ..p
            },
            Policy {
                max_tarpit_ms: 1,
                ..p
            },
            Policy {
                max_tarpit_ms: 101,
                ..p
            },
            Policy { window_ms: 11, ..p }, // 2 + 4 + 5
        ] {
            assert_eq!(AuthBruteLockoutGuard::new(bad).unwrap_err(), InvalidPolicy);
        }
    }

    #[test]
    fn all_bytes_and_both_presence_flags_are_required_even_for_dummy_matches() {
        let s = scope(1, 1);
        let mut g = guard(POLICY);
        for i in 0..32 {
            let mut changed = [7; 32];
            changed[i] ^= 1;
            assert!(!Verification {
                candidate_hash: &changed,
                ..valid()
            }
            .matches());
        }
        for v in [
            Verification {
                secret_present: false,
                ..valid()
            },
            Verification {
                hash_present: false,
                ..valid()
            },
            Verification {
                hash_present: false,
                secret_present: false,
                ..valid()
            },
            Verification {
                candidate_hash: &[0; 32],
                expected_hash: &[0; 32],
                ..valid()
            },
        ] {
            assert_eq!(
                guard(POLICY).verify(s, evidence(s, Eligible), v, 0),
                Err(InvalidCredentials { tarpit_ms: 2 })
            );
        }
        assert_eq!(attempt(&mut g, s, 0), Ok(()));
        assert!(g.tenants.is_empty());
    }

    #[test]
    fn mapped_tuple_tarpit_doubles_caps_and_never_extends_on_refusal() {
        let mut g = guard(POLICY);
        let s = scope(1, 1);
        let mapped = Scope {
            peer: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            ..s
        };
        assert_eq!(fail(&mut g, s, 0), InvalidCredentials { tarpit_ms: 2 });
        assert_eq!(
            attempt(&mut g, mapped, 1),
            Err(Tarpitted { retry_after_ms: 1 })
        );
        assert_eq!(fail(&mut g, mapped, 2), InvalidCredentials { tarpit_ms: 4 });
        assert_eq!(fail(&mut g, s, 6), InvalidCredentials { tarpit_ms: 5 });
        assert_eq!(fail(&mut g, s, 11), InvalidCredentials { tarpit_ms: 5 });
        assert_eq!(g.tenants[&1].len(), 4);
        assert_eq!(attempt(&mut g, scope(2, 1), 12), Ok(()));
        assert_eq!(attempt(&mut g, scope(1, 2), 13), Ok(()));
        assert_eq!(fail(&mut g, mapped, 210), Locked { retry_after_ms: 1 });
        assert_eq!(attempt(&mut g, s, 211), Ok(()));
    }

    #[test]
    fn rotating_accounts_peers_and_both_hit_independent_tenant_scoped_locks() {
        let s = scope(1, 1);
        let mapped = Scope {
            peer: IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
            ..scope(3, 1)
        };
        for (policy, second, blocked, other) in [
            (
                Policy {
                    per_ip: 2,
                    ..POLICY
                },
                scope(2, 1),
                mapped,
                scope(3, 2),
            ),
            (
                Policy {
                    per_account: 2,
                    ..POLICY
                },
                scope(1, 2),
                scope(1, 3),
                scope(2, 3),
            ),
            (
                Policy {
                    per_tenant: 2,
                    ..POLICY
                },
                scope(2, 2),
                scope(3, 3),
                scope(4, 4),
            ),
        ] {
            let mut g = guard(policy);
            assert_eq!(fail(&mut g, s, 0), InvalidCredentials { tarpit_ms: 2 });
            assert_eq!(attempt(&mut g, s, 2), Ok(()));
            assert_eq!(fail(&mut g, second, 3), InvalidCredentials { tarpit_ms: 2 });
            assert_eq!(
                attempt(&mut g, blocked, 4),
                Err(Locked {
                    retry_after_ms: 199
                })
            );
            assert_eq!(
                attempt(
                    &mut g,
                    Scope {
                        tenant_id: 2,
                        ..blocked
                    },
                    5
                ),
                Ok(())
            );
            if policy.per_tenant > 2 {
                assert_eq!(attempt(&mut g, other, 6), Ok(()));
            }
            assert_eq!(attempt(&mut g, blocked, 203), Ok(()));
        }
    }

    #[test]
    fn exact_window_expiry_drops_only_the_oldest_failure() {
        let mut g = guard(Policy {
            per_tuple: 3,
            ..POLICY
        });
        let s = scope(1, 1);
        assert_eq!(fail(&mut g, s, 0), InvalidCredentials { tarpit_ms: 2 });
        assert_eq!(fail(&mut g, s, 90), InvalidCredentials { tarpit_ms: 4 });
        assert_eq!(fail(&mut g, s, 100), InvalidCredentials { tarpit_ms: 4 });
        assert_eq!(fail(&mut g, s, 104), InvalidCredentials { tarpit_ms: 5 });
        assert_eq!(
            attempt(&mut g, s, 105),
            Err(Locked {
                retry_after_ms: 199
            })
        );
    }

    #[test]
    fn negative_equal_regressed_and_overflowing_ticks_cannot_change_history() {
        let s = scope(1, 1);
        let mut g = guard(POLICY);
        assert_eq!(attempt(&mut g, s, -1), Err(InvalidTime));
        assert_eq!(fail(&mut g, s, 0), InvalidCredentials { tarpit_ms: 2 });
        assert_eq!(attempt(&mut g, s, 1), Err(Tarpitted { retry_after_ms: 1 }));
        for t in [0, 1] {
            assert_eq!(attempt(&mut g, scope(2, 1), t), Err(ClockRegression));
        }
        for t in [i64::MIN, i64::MAX - 199, i64::MAX] {
            assert_eq!(fail(&mut g, s, t), InvalidTime);
        }
        assert_eq!(fail(&mut g, s, 2), InvalidCredentials { tarpit_ms: 4 });
        assert_eq!(
            fail(&mut g, s, i64::MAX - 200),
            InvalidCredentials { tarpit_ms: 2 }
        );
    }

    #[test]
    fn invalid_or_foreign_bindings_cannot_poison_clocks_or_fences() {
        let s = scope(1, 1);
        let mut g = guard(POLICY);
        for other in [scope(2, 1), Scope { tenant_id: 2, ..s }] {
            for state in [Eligible, AccountState::Revoked] {
                assert_eq!(
                    g.verify(s, evidence(other, state), valid(), 50),
                    Err(InvalidScope)
                );
            }
        }
        for invalid in [
            scope(0, 1),
            Scope { tenant_id: -1, ..s },
            Scope {
                peer: IpAddr::from([0; 16]),
                ..s
            },
            Scope {
                peer: IpAddr::from([224, 0, 0, 1]),
                ..s
            },
            Scope {
                peer: IpAddr::V6(Ipv4Addr::BROADCAST.to_ipv6_mapped()),
                ..s
            },
        ] {
            assert_eq!(fail(&mut g, invalid, 50), InvalidScope);
        }
        assert_eq!(
            g.preflight(s, evidence(s, AccountState::Ineligible), 50),
            Err(Ineligible)
        );
        assert!(g.tenants.is_empty() && g.fences.is_empty());
        assert_eq!(attempt(&mut g, s, 0), Ok(()));
    }

    #[test]
    fn terminal_evidence_wins_over_bad_clock_peer_and_stale_eligibility() {
        let s = scope(1, 1);
        let bad_peer = Scope {
            peer: IpAddr::from([0; 4]),
            ..s
        };
        for state in [AccountState::Locked, AccountState::Revoked] {
            for now in [-1, 0, i64::MAX] {
                let mut g = guard(POLICY);
                assert_eq!(g.preflight(s, evidence(s, Eligible), 1), Ok(()));
                assert_eq!(g.preflight(bad_peer, evidence(s, state), now), Err(Fenced));
                assert_eq!(
                    g.preflight(s, evidence(s, AccountState::Ineligible), -1),
                    Err(Fenced)
                );
                assert_eq!(attempt(&mut g, s, i64::MAX), Err(Fenced));
                assert_eq!(attempt(&mut g, scope(1, 2), 2), Err(Fenced));
                assert_eq!(attempt(&mut g, scope(2, 1), 3), Ok(()));
                assert_eq!(attempt(&mut g, Scope { tenant_id: 2, ..s }, 4), Ok(()));
                assert_eq!(attempt(&mut g, s, 100_000), Err(Fenced));
            }
        }
    }

    #[test]
    fn capacity_reclaims_only_expired_buckets_and_never_partially_charges() {
        let mut g = guard(Policy {
            buckets_per_tenant: 4,
            per_tuple: 1,
            ..POLICY
        });
        let a = scope(1, 1);
        let b = Scope { tenant_id: 2, ..a };
        let c = Scope { tenant_id: 3, ..a };
        assert_eq!(fail(&mut g, a, 0), InvalidCredentials { tarpit_ms: 5 });
        assert_eq!(fail(&mut g, scope(2, 2), 1), Capacity);
        assert_eq!(g.tenants[&1].len(), 4);
        assert_eq!(fail(&mut g, b, 2), InvalidCredentials { tarpit_ms: 5 });
        assert_eq!(attempt(&mut g, c, 100), Err(Capacity));
        assert_eq!(fail(&mut g, scope(2, 2), 101), Capacity);
        assert_eq!(g.tenants[&1].len(), 1);
        assert_eq!(attempt(&mut g, a, 199), Err(Locked { retry_after_ms: 1 }));
        assert_eq!(fail(&mut g, c, 200), InvalidCredentials { tarpit_ms: 5 });
        assert_eq!(attempt(&mut g, b, 201), Err(Locked { retry_after_ms: 1 }));
        assert_eq!(attempt(&mut g, a, 202), Ok(()));
    }

    #[test]
    fn fence_exhaustion_fails_closed_without_evicting_prior_bindings() {
        let mut g = guard(Policy {
            buckets_per_tenant: 4,
            ..POLICY
        });
        for id in 1..=5 {
            let s = scope(id, 1);
            assert_eq!(
                g.verify(s, evidence(s, AccountState::Revoked), valid(), -1),
                Err(Fenced)
            );
        }
        assert_eq!(attempt(&mut g, scope(6, 1), 0), Err(Fenced));
        let other = Scope {
            tenant_id: 2,
            ..scope(1, 1)
        };
        assert_eq!(attempt(&mut g, other, 1), Ok(()));
        for tenant_id in [2, 3] {
            let s = Scope { tenant_id, ..other };
            assert_eq!(
                g.preflight(s, evidence(s, AccountState::Locked), -1),
                Err(Fenced)
            );
        }
        assert_eq!(
            attempt(
                &mut g,
                Scope {
                    account_id: 2,
                    ..other
                },
                2
            ),
            Err(Fenced)
        );
    }

    #[test]
    fn last_allowed_failure_locks_even_after_an_earlier_preflight() {
        let mut g = guard(Policy {
            per_tuple: MAX_FAILURES,
            per_ip: MAX_FAILURES,
            per_account: MAX_FAILURES,
            per_tenant: MAX_FAILURES,
            window_ms: 1_000,
            ..POLICY
        });
        let s = scope(1, 1);
        assert_eq!(g.preflight(s, evidence(s, Eligible), 0), Ok(()));
        let mut now = 0;
        for _ in 0..MAX_FAILURES {
            now += POLICY.max_tarpit_ms;
            assert!(matches!(fail(&mut g, s, now), InvalidCredentials { .. }));
        }
        assert_eq!(
            attempt(&mut g, s, now + 1),
            Err(Locked {
                retry_after_ms: 199
            })
        );
        assert_eq!(attempt(&mut g, s, now + POLICY.lockout_ms), Ok(()));
    }

    #[test]
    fn debug_never_displays_identifiers_or_buckets() {
        let s = scope(1, 1);
        let mut g = guard(POLICY);
        assert_eq!(fail(&mut g, s, 0), InvalidCredentials { tarpit_ms: 2 });
        assert_eq!(format!("{s:?}"), "Scope([redacted])");
        assert_eq!(format!("{g:#?}"), "AuthBruteLockoutGuard([redacted])");
    }
}
