//! Serialize login attempts through one TenantBuckets per tenant and retain one
//! PasswordSprayBucketGuard per account generation under the identity fence.
//! Use fresh server projections, the trusted transport peer and Unix seconds.
//! Multiple writers need shared atomic state. Restore history and terminal
//! observations from durable authority before serving after a restart.
//!
//! Check before password verification and again before issuance. Charge only
//! actual failures. Use the login dummy verification path for unknown or denied
//! users and apply the same response deadline outside the lock. This guard
//! neither authenticates a user nor changes durable account status.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

pub const MAX_PREFIXES_PER_TENANT: usize = 1_024;
pub const MAX_ACCOUNTS_PER_TENANT: usize = 4_096;
pub const MAX_DISTINCT_ACCOUNTS: usize = 64;
pub const MAX_ACCOUNT_FAILURES: usize = 10;
pub const MAX_WINDOW_SECS: i64 = 900;

/// Internal diagnostics for configuration and lifecycle events only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    Compromised,
    Revoked,
    Ineligible,
    InvalidPolicy,
    InvalidTime,
    InvalidAttempt,
    Capacity,
    Spray,
    Locked,
}

/// The only public login failure. Pad from request start, including dummy
/// verification time. Never add per-account retry hints or reason headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Refusal;

impl Refusal {
    pub const STATUS: u16 = 401;
    pub const MESSAGE: &'static str = "invalid credentials";
    pub const MIN_DELAY_MS: u64 = 1_000;

    /// Delay remaining after real or dummy verification. The transport owns
    /// the timer and must release the tenant lock before waiting.
    pub fn tarpit(self, elapsed: Duration) -> Duration {
        Duration::from_millis(Self::MIN_DELAY_MS)
            .checked_sub(elapsed)
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, user_id: ActorId, generation: Generation) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            generation,
        })
    }
}

/// Pin this policy for the lifetime of the tenant table. Each threshold is
/// inclusive. Familiar devices get extra attempts only during smart lockout.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub prefix_limit: usize,
    pub account_limit: usize,
    pub distinct_limit: usize,
    pub max_failures: usize,
    pub trusted_grace: usize,
    pub window_secs: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            prefix_limit: MAX_PREFIXES_PER_TENANT,
            account_limit: MAX_ACCOUNTS_PER_TENANT,
            distinct_limit: 5,
            max_failures: 5,
            trusted_grace: 2,
            window_secs: 300,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_PREFIXES_PER_TENANT).contains(&self.prefix_limit)
            || !(1..=MAX_ACCOUNTS_PER_TENANT).contains(&self.account_limit)
            || !(2..=MAX_DISTINCT_ACCOUNTS).contains(&self.distinct_limit)
            || !(1..=MAX_ACCOUNT_FAILURES).contains(&self.max_failures)
            || !(1..=self.max_failures).contains(&self.trusted_grace)
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Server authority only. Resolve aliases to the same account. An eligible
/// target is an enabled direct local user, never a guest or a delegation.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub eligible: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Policy,
}

/// Supply a principal only with independent, fresh device trust evidence
/// for this login. An ordinary pre-auth attempt has no authenticated user.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    peer: &'a str,
    trusted_device_user: Option<Actor>,
}

impl<'a> Attempt<'a> {
    pub fn new(peer: &'a str, trusted_device_user: Option<&UserPrincipal>) -> Self {
        Self {
            peer,
            trusted_device_user: trusted_device_user.map(Actor::from),
        }
    }
}

#[derive(Clone, Copy)]
struct Actor {
    tenant: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    direct: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            tenant: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct
            || self.tenant != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
        {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Prefix {
    V4([u8; 3]),
    V6([u8; 8]),
}

impl Prefix {
    fn parse(peer: &str) -> Result<Self, Denial> {
        if !(2..=39).contains(&peer.len()) || !peer.is_ascii() {
            return Err(Denial::InvalidAttempt);
        }
        let ip = peer.parse::<IpAddr>().map_err(|_| Denial::InvalidAttempt)?;
        if ip.is_unspecified() || ip.is_multicast() {
            return Err(Denial::InvalidAttempt);
        }
        match ip {
            IpAddr::V4(v4) => {
                // The strict dotted-quad parser must agree with the URL layer.
                if v4.is_broadcast() || url::Host::parse(peer) != Ok(url::Host::Ipv4(v4)) {
                    return Err(Denial::InvalidAttempt);
                }
                let [a, b, c, _] = v4.octets();
                Ok(Self::V4([a, b, c]))
            }
            IpAddr::V6(v6) => {
                // Reject mapped and deprecated compatible forms, even in hex.
                if v6.to_ipv4().is_some() && !v6.is_loopback() {
                    return Err(Denial::InvalidAttempt);
                }
                let mut canonical = [0; 39];
                let mut out = canonical.as_mut_slice();
                write!(out, "{v6}").map_err(|_| Denial::InvalidAttempt)?;
                if out.len().checked_add(peer.len()) != Some(canonical.len())
                    || canonical.get(..peer.len()) != Some(peer.as_bytes())
                {
                    return Err(Denial::InvalidAttempt);
                }
                let [a, b, c, d, e, f, g, h, ..] = v6.octets();
                Ok(Self::V6([a, b, c, d, e, f, g, h]))
            }
        }
    }
}

#[derive(Eq, PartialEq)]
enum Target {
    Known(ActorId),
    Unknown(CtOutput<Sha256>),
}

// Only the most recent failure for each distinct target matters in a
// prefix. Account windows keep every failure, including same-second ones.
type Window<T> = Vec<(T, i64)>;
type AccountKey = (ActorId, u64);

pub struct TenantBuckets {
    tenant_id: i64,
    policy: Policy,
    last_now: i64,
    prefixes: HashMap<Prefix, Window<Target>>,
    accounts: HashMap<AccountKey, Window<bool>>,
}

impl TenantBuckets {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::InvalidBinding);
        }
        policy.validate()?;
        Ok(Self {
            tenant_id,
            policy,
            last_now: 0,
            prefixes: HashMap::new(),
            accounts: HashMap::new(),
        })
    }

    /// Charge a failed dummy verification to the source only. Supply a
    /// tenant-keyed HMAC of the canonical login (fold the ASCII local part).
    /// Never use a password, a plain hash or a request-supplied identifier.
    pub fn record_unknown_failure(
        &mut self,
        tenant_id: i64,
        policy: Policy,
        peer: &str,
        tag: [u8; 32],
        now: i64,
    ) -> Refusal {
        let tag = CtOutput::<Sha256>::new(tag.into());
        if tenant_id == self.tenant_id && tag != CtOutput::new([0; 32].into()) {
            let _ = self.evaluate(policy, peer, Target::Unknown(tag), None, now, true);
        }
        Refusal
    }

    fn evaluate(
        &mut self,
        policy: Policy,
        peer: &str,
        target: Target,
        account: Option<(AccountKey, bool)>,
        now: i64,
        failed: bool,
    ) -> Result<(), Denial> {
        if policy != self.policy {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now
            .checked_add(policy.window_secs)
            .filter(|end| *end < i64::MAX)
            .ok_or(Denial::InvalidTime)?;
        let prefix = Prefix::parse(peer)?;

        // The newest expiry is last. Sweep whole buckets at most once per
        // second and trim individual events only when their bucket is used.
        if now > self.last_now {
            self.prefixes
                .retain(|_, w| w.last().is_some_and(|(_, end)| now < *end));
            self.accounts
                .retain(|_, w| w.last().is_some_and(|(_, end)| now < *end));
            self.last_now = now;
        }
        if active(&mut self.prefixes, prefix, policy.prefix_limit, now)?.len()
            >= policy.distinct_limit
        {
            return Err(Denial::Spray);
        }
        let charge = if let Some((key, trusted)) = account {
            let failures = active(&mut self.accounts, key, policy.account_limit, now)?;
            // Every device uses the normal budget first. Grace failures
            // neither renew the lock nor exhaust newly available normal slots.
            let grace = failures.iter().filter(|(extra, _)| !extra).count() >= policy.max_failures;
            if grace
                && (!trusted
                    || failures.iter().filter(|(extra, _)| *extra).count() >= policy.trusted_grace)
            {
                return Err(Denial::Locked);
            }
            Some((key, grace))
        } else {
            None
        };
        if !failed {
            return Ok(());
        }

        // Reserve both writes before publishing either. No empty bucket
        // survives a failed reservation or a refusal on the other dimension.
        let new_prefix = reserve(&mut self.prefixes, prefix)?;
        if let Some((key, grace)) = charge {
            let new_account = reserve(&mut self.accounts, key)?;
            self.accounts
                .entry(key)
                .or_insert(new_account)
                .push((grace, expires));
        }
        let targets = self.prefixes.entry(prefix).or_insert(new_prefix);
        targets.retain(|(old, _)| *old != target);
        targets.push((target, expires));
        Ok(())
    }
}

fn active<K: Eq + std::hash::Hash, T>(
    table: &mut HashMap<K, Window<T>>,
    key: K,
    limit: usize,
    now: i64,
) -> Result<&[(T, i64)], Denial> {
    let full = table.len() >= limit;
    match table.get_mut(&key) {
        Some(events) => {
            events.retain(|(_, end)| now < *end);
            Ok(events)
        }
        None if full => Err(Denial::Capacity),
        None => Ok(&[]),
    }
}

// For a vacant key return a preallocated window, otherwise reserve in place.
fn reserve<K: Eq + std::hash::Hash, T>(
    table: &mut HashMap<K, Window<T>>,
    key: K,
) -> Result<Window<T>, Denial> {
    let mut fresh = Vec::new();
    let events = match table.get_mut(&key) {
        Some(events) => events,
        None => {
            table.try_reserve(1).map_err(|_| Denial::Capacity)?;
            &mut fresh
        }
    };
    events.try_reserve(1).map_err(|_| Denial::Capacity)?;
    Ok(fresh)
}

/// Fixed-size lifecycle state, independent of the expiring failure tables.
pub struct PasswordSprayBucketGuard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl PasswordSprayBucketGuard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
        }
    }

    /// Apply matching lifecycle evidence even without a login or a valid clock.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if live.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if live.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !live.eligible {
            return Err(Denial::Ineligible);
        }
        Ok(())
    }

    /// Admission only permits independent password verification.
    pub fn check(
        &mut self,
        buckets: &mut TenantBuckets,
        live: Live,
        attempt: Attempt<'_>,
        now: i64,
    ) -> Result<(), Refusal> {
        self.evaluate(buckets, live, attempt, now, false)
            .map_err(|_| Refusal)
    }

    /// A failed verification can never become an admission, even on error.
    pub fn record_failure(
        &mut self,
        buckets: &mut TenantBuckets,
        live: Live,
        attempt: Attempt<'_>,
        now: i64,
    ) -> Refusal {
        let _ = self.evaluate(buckets, live, attempt, now, true);
        Refusal
    }

    fn evaluate(
        &mut self,
        buckets: &mut TenantBuckets,
        live: Live,
        attempt: Attempt<'_>,
        now: i64,
        failed: bool,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        let binding = self.binding;
        if buckets.tenant_id != binding.tenant_id {
            return Err(Denial::WrongBinding);
        }
        if let Some(user) = attempt.trusted_device_user {
            user.require_direct_user(binding)?;
        }
        let key = (binding.user_id, binding.generation.0);
        buckets.evaluate(
            live.policy,
            attempt.peer,
            Target::Known(binding.user_id),
            Some((key, attempt.trusted_device_user.is_some())),
            now,
            failed,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const A: &str = "192.0.2.1";
    const B: &str = "198.51.100.2";
    const C: &str = "203.0.113.3";
    const POLICY: Policy = Policy {
        prefix_limit: 8,
        account_limit: 8,
        distinct_limit: 3,
        max_failures: 3,
        trusted_grace: 2,
        window_secs: 60,
    };

    fn live(id: i64) -> Live {
        Live {
            binding: Binding::new(7, ActorId::new(id).unwrap(), Generation(1)).unwrap(),
            eligible: true,
            revoked: false,
            compromised: false,
            policy: POLICY,
        }
    }

    fn table() -> TenantBuckets {
        TenantBuckets::new(7, POLICY).unwrap()
    }

    fn ordinary(peer: &str) -> Attempt<'_> {
        Attempt::new(peer, None)
    }

    fn actor(binding: Binding) -> Actor {
        Actor {
            tenant: Some(binding.tenant_id),
            user_id: binding.user_id,
            generation: binding.generation,
            direct: true,
        }
    }

    #[test]
    fn distinct_targets_slide_by_last_failure_across_hosts_and_generations() {
        for (first, rotated, other) in [
            (A, "192.0.2.254", B),
            ("2001:db8:1::1", "2001:db8:1:0:ffff::1", "2001:db8:1:1::1"),
        ] {
            let mut buckets = table();
            for (time, id, peer, generation) in [
                (0, 1, first, 1),
                (10, 2, rotated, 1),
                (59, 1, rotated, 2),
                (60, 3, first, 1),
            ] {
                let mut l = live(id);
                l.binding.generation = Generation(generation);
                let mut g = PasswordSprayBucketGuard::new(l.binding);
                assert_eq!(g.check(&mut buckets, l, ordinary(peer), time), Ok(()));
                assert_eq!(
                    g.record_failure(&mut buckets, l, ordinary(peer), time),
                    Refusal
                );
            }
            let l = live(4);
            let mut g = PasswordSprayBucketGuard::new(l.binding);
            assert_eq!(
                g.evaluate(&mut buckets, l, ordinary(rotated), 69, false),
                Err(Spray)
            );
            assert_eq!(g.check(&mut buckets, l, ordinary(other), 69), Ok(()));
            assert_eq!(
                g.record_failure(&mut buckets, l, ordinary(first), 69),
                Refusal
            );
            assert_eq!(g.check(&mut buckets, l, ordinary(rotated), 70), Ok(()));
            assert_eq!(buckets.prefixes.len(), 1);
            assert_eq!(buckets.accounts.len(), 2);
        }
    }

    #[test]
    fn distributed_failures_lock_only_one_account_and_leave_bounded_trusted_grace() {
        let mut buckets = table();
        let l = live(1);
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        let trusted = Attempt {
            peer: A,
            trusted_device_user: Some(actor(l.binding)),
        };
        for (now, peer) in [(0, A), (1, B), (59, C)] {
            assert_eq!(g.check(&mut buckets, l, ordinary(peer), now), Ok(()));
            assert_eq!(
                g.record_failure(&mut buckets, l, ordinary(peer), now),
                Refusal
            );
        }
        let elsewhere = ordinary("2001:db8::1");
        assert_eq!(
            g.evaluate(&mut buckets, l, elsewhere, 59, false),
            Err(Locked)
        );
        assert_eq!(g.record_failure(&mut buckets, l, elsewhere, 59), Refusal);
        assert_eq!(buckets.prefixes.len(), 3);
        let other = live(2);
        let mut second = PasswordSprayBucketGuard::new(other.binding);
        assert_eq!(second.check(&mut buckets, other, ordinary(A), 59), Ok(()));
        for _ in 0..2 {
            assert_eq!(g.check(&mut buckets, l, trusted, 59), Ok(()));
            assert_eq!(g.record_failure(&mut buckets, l, trusted, 59), Refusal);
        }
        assert_eq!(g.check(&mut buckets, l, trusted, 59), Err(Refusal));
        assert_eq!(g.check(&mut buckets, l, elsewhere, 60), Ok(()));
        assert_eq!(g.record_failure(&mut buckets, l, elsewhere, 60), Refusal);
        assert_eq!(g.check(&mut buckets, l, elsewhere, 60), Err(Refusal));
        assert_eq!(g.check(&mut buckets, l, elsewhere, 61), Ok(()));
        assert_eq!(g.check(&mut buckets, l, trusted, 118), Ok(()));
        assert_eq!(g.check(&mut buckets, l, trusted, 119), Ok(()));
        assert_eq!(g.check(&mut buckets, l, trusted, 120), Ok(()));
        assert!(buckets.accounts.is_empty() && buckets.prefixes.is_empty());
    }

    #[test]
    fn familiar_device_gets_the_normal_budget_before_grace() {
        let l = live(1);
        let mut buckets = table();
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        let trusted = Attempt {
            peer: A,
            trusted_device_user: Some(actor(l.binding)),
        };
        for _ in 0..POLICY.max_failures {
            assert_eq!(g.check(&mut buckets, l, trusted, 0), Ok(()));
            assert_eq!(g.record_failure(&mut buckets, l, trusted, 0), Refusal);
        }
        assert_eq!(g.check(&mut buckets, l, ordinary(B), 1), Err(Refusal));
        for _ in 0..POLICY.trusted_grace {
            assert_eq!(g.check(&mut buckets, l, trusted, 1), Ok(()));
            assert_eq!(g.record_failure(&mut buckets, l, trusted, 1), Refusal);
        }
        assert_eq!(g.check(&mut buckets, l, trusted, 1), Err(Refusal));
        assert_eq!(g.check(&mut buckets, l, ordinary(B), 60), Ok(()));
        assert_eq!(g.check(&mut buckets, l, trusted, 60), Ok(()));
    }

    #[test]
    fn terminal_observation_checks_binding_first_and_compromise_dominates() {
        let l = live(1);
        let mut buckets = table();
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        let mut bad = Live {
            eligible: false,
            ..l
        };
        assert_eq!(g.observe(bad), Err(Ineligible));
        assert_eq!(g.observe(l), Ok(()));
        bad.policy.max_failures = usize::MAX;
        bad.revoked = true;
        let mut foreign = bad;
        foreign.binding.tenant_id = 9;
        let mut stale = bad;
        stale.binding.generation = Generation(2);
        let others = [
            foreign,
            stale,
            Live {
                binding: live(2).binding,
                ..bad
            },
        ];
        for other in others {
            assert_eq!(g.observe(other), Err(WrongBinding));
        }
        assert_eq!(g.observe(l), Ok(()));
        let invalid = Attempt {
            peer: "",
            trusted_device_user: Some(actor(live(2).binding)),
        };
        assert_eq!(
            g.record_failure(&mut buckets, bad, invalid, i64::MAX),
            Refusal
        );
        assert_eq!(
            g.evaluate(&mut buckets, l, invalid, -1, false),
            Err(Revoked)
        );
        bad.compromised = true;
        assert_eq!(g.observe(bad), Err(Compromised));
        assert_eq!(g.observe(l), Err(Compromised));
        for other in others {
            assert_eq!(g.observe(other), Err(WrongBinding));
        }
        let mut fresh = PasswordSprayBucketGuard::new(l.binding);
        assert_eq!(fresh.check(&mut buckets, bad, invalid, -1), Err(Refusal));
        assert_eq!(fresh.observe(l), Err(Compromised));
        assert_eq!(buckets.last_now, 0);
        assert!(buckets.accounts.is_empty() && buckets.prefixes.is_empty());
        let other = live(2);
        let mut second = PasswordSprayBucketGuard::new(other.binding);
        assert_eq!(second.check(&mut buckets, other, ordinary(A), 100), Ok(()));
        assert_eq!(g.check(&mut buckets, l, ordinary(A), 100), Err(Refusal));
    }

    #[test]
    fn invalid_scope_time_or_policy_cannot_expire_history_or_poison_clock() {
        let l = live(1);
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        let mut buckets = table();
        let a = ordinary(A);
        assert_eq!(g.record_failure(&mut buckets, l, a, 2), Refusal);
        for now in [-1, 1, i64::MAX - POLICY.window_secs, i64::MAX - 1, i64::MAX] {
            assert_eq!(g.evaluate(&mut buckets, l, a, now, true), Err(InvalidTime));
        }
        for limit in [0, 2, MAX_ACCOUNT_FAILURES + 1, usize::MAX] {
            let mut bad = l;
            bad.policy.max_failures = limit;
            assert_eq!(
                g.evaluate(&mut buckets, bad, a, 500, true),
                Err(InvalidPolicy)
            );
        }
        let valid = actor(l.binding);
        for invalid in [
            Actor {
                tenant: None,
                ..valid
            },
            Actor {
                tenant: Some(8),
                ..valid
            },
            actor(live(2).binding),
            Actor {
                generation: Generation(0),
                ..valid
            },
            Actor {
                generation: Generation(2),
                ..valid
            },
            Actor {
                direct: false,
                ..valid
            },
        ] {
            let attempt = Attempt {
                trusted_device_user: Some(invalid),
                ..a
            };
            assert_eq!(
                g.evaluate(&mut buckets, l, attempt, 500, true),
                Err(Ineligible)
            );
        }
        let mut foreign = TenantBuckets::new(8, POLICY).unwrap();
        assert_eq!(g.evaluate(&mut foreign, l, a, 500, true), Err(WrongBinding));
        assert_eq!(foreign.last_now, 0);
        assert_eq!(buckets.last_now, 2);
        for _ in 0..2 {
            assert_eq!(g.record_failure(&mut buckets, l, a, 2), Refusal);
        }
        assert_eq!(g.check(&mut buckets, l, a, 2), Err(Refusal));
    }

    #[test]
    fn only_canonical_unicast_peers_reach_tables() {
        let l = live(1);
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        let mut buckets = table();
        for peer in [
            "",
            "192.0.2.01",
            "192.0.513",
            "0xc0000201",
            "3221225985",
            "192.0.2.1.",
            "192.0.2.1:80",
            " 192.0.2.1",
            "192.0.2.1\u{c}",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::",
            "ff02::1",
            "::ffff:192.0.2.1",
            "::ffff:0.0.0.0",
            "::ffff:c000:201",
            "::192.0.2.1",
            "::c000:201",
            "2001:0db8::1",
            "2001:DB8::1",
            "[2001:db8::1]",
            "2001:db8::1%1",
            "2001:db8:0:0:0:0:0:1",
            "2001:db8::1\u{fe0f}",
            &"1".repeat(40),
        ] {
            assert_eq!(
                g.evaluate(&mut buckets, l, ordinary(peer), 300, true),
                Err(InvalidAttempt)
            );
        }
        assert_eq!(buckets.last_now, 0);
        assert!(buckets.prefixes.is_empty() && buckets.accounts.is_empty());
        for peer in [A, "::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"] {
            assert_eq!(g.check(&mut buckets, l, ordinary(peer), 1), Ok(()));
        }
    }

    #[test]
    fn both_caps_reclaim_expired_keys_without_evicting_live_ones() {
        for (prefix_limit, account_limit) in [(2, 8), (8, 2)] {
            let policy = Policy {
                prefix_limit,
                account_limit,
                ..POLICY
            };
            let mut buckets = TenantBuckets::new(7, policy).unwrap();
            for (id, peer, now) in [(1, A, 0), (2, B, 1)] {
                let l = Live { policy, ..live(id) };
                let mut g = PasswordSprayBucketGuard::new(l.binding);
                assert_eq!(
                    g.record_failure(&mut buckets, l, ordinary(peer), now),
                    Refusal
                );
            }
            let l = Live { policy, ..live(3) };
            let mut g = PasswordSprayBucketGuard::new(l.binding);
            assert_eq!(
                g.evaluate(&mut buckets, l, ordinary(C), 59, true),
                Err(Capacity)
            );
            assert_eq!(buckets.prefixes.len(), 2);
            assert_eq!(buckets.accounts.len(), 2);
            assert_eq!(g.check(&mut buckets, l, ordinary(C), 60), Ok(()));
            assert_eq!(buckets.prefixes.len(), 1);
            assert_eq!(buckets.accounts.len(), 1);
            assert_eq!(g.record_failure(&mut buckets, l, ordinary(C), 60), Refusal);
            let old = Live { policy, ..live(2) };
            let mut second = PasswordSprayBucketGuard::new(old.binding);
            for _ in 0..2 {
                assert_eq!(
                    second.record_failure(&mut buckets, old, ordinary(B), 60),
                    Refusal
                );
            }
            assert_eq!(
                second.check(&mut buckets, old, ordinary(B), 60),
                Err(Refusal)
            );
            assert_eq!(second.check(&mut buckets, old, ordinary(B), 61), Ok(()));
            assert_eq!(g.check(&mut buckets, l, ordinary(C), 120), Ok(()));
            assert!(buckets.accounts.is_empty() && buckets.prefixes.is_empty());
        }
    }

    #[test]
    fn failed_real_dummy_locked_and_invalid_attempts_share_one_refusal() {
        let mut buckets = table();
        let l = live(1);
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        let real = g.record_failure(&mut buckets, l, ordinary(A), 1);
        for (tenant, tag) in [(8, 1), (7, 0)] {
            assert_eq!(
                buckets.record_unknown_failure(tenant, POLICY, A, [tag; 32], 300),
                real
            );
        }
        assert_eq!(buckets.last_now, 1);
        for tag in [1, 1, 2] {
            assert_eq!(g.check(&mut buckets, l, ordinary(A), 1), Ok(()));
            assert_eq!(
                buckets.record_unknown_failure(7, POLICY, A, [tag; 32], 1),
                real
            );
        }
        assert_eq!(buckets.accounts.len(), 1);
        assert_eq!(g.check(&mut buckets, l, ordinary(A), 1), Err(real));
        assert_eq!(g.check(&mut buckets, l, ordinary(""), 1), Err(real));
        assert_eq!(g.check(&mut buckets, l, ordinary(B), 1), Ok(()));
        assert_eq!(g.check(&mut buckets, l, ordinary(A), 61), Ok(()));
        assert_eq!(Refusal::STATUS, 401);
        assert_eq!(Refusal::MESSAGE, "invalid credentials");
        assert_eq!(Refusal::MIN_DELAY_MS, 1000);
        assert_eq!(
            real.tarpit(Duration::from_millis(150)),
            Duration::from_millis(850)
        );
        assert_eq!(real.tarpit(Duration::from_secs(2)), Duration::ZERO);
        assert_eq!(format!("{real:?}"), "Refusal");
    }

    #[test]
    fn binding_and_policy_limits_are_never_clamped() {
        let id = live(1).binding.user_id;
        for (tenant, generation) in [(0, 1), (-1, 1), (1, 0)] {
            assert!(matches!(
                Binding::new(tenant, id, Generation(generation)),
                Err(InvalidBinding)
            ));
        }
        assert!(matches!(TenantBuckets::new(0, POLICY), Err(InvalidBinding)));
        let p = POLICY;
        for invalid in [
            Policy {
                prefix_limit: 0,
                ..p
            },
            Policy {
                prefix_limit: MAX_PREFIXES_PER_TENANT + 1,
                ..p
            },
            Policy {
                account_limit: 0,
                ..p
            },
            Policy {
                account_limit: MAX_ACCOUNTS_PER_TENANT + 1,
                ..p
            },
            Policy {
                distinct_limit: 1,
                ..p
            },
            Policy {
                distinct_limit: MAX_DISTINCT_ACCOUNTS + 1,
                ..p
            },
            Policy {
                max_failures: 0,
                ..p
            },
            Policy {
                max_failures: MAX_ACCOUNT_FAILURES + 1,
                ..p
            },
            Policy {
                trusted_grace: 0,
                ..p
            },
            Policy {
                trusted_grace: p.max_failures + 1,
                ..p
            },
            Policy {
                window_secs: 0,
                ..p
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..p
            },
        ] {
            assert!(matches!(TenantBuckets::new(7, invalid), Err(InvalidPolicy)));
        }
        let policy = Policy {
            distinct_limit: MAX_DISTINCT_ACCOUNTS,
            max_failures: MAX_ACCOUNT_FAILURES,
            trusted_grace: MAX_ACCOUNT_FAILURES,
            window_secs: MAX_WINDOW_SECS,
            ..Policy::default()
        };
        let mut buckets = TenantBuckets::new(7, policy).unwrap();
        let l = Live { policy, ..live(1) };
        let mut g = PasswordSprayBucketGuard::new(l.binding);
        for _ in 0..MAX_ACCOUNT_FAILURES {
            assert_eq!(g.check(&mut buckets, l, ordinary(A), 0), Ok(()));
            assert_eq!(g.record_failure(&mut buckets, l, ordinary(A), 0), Refusal);
        }
        assert_eq!(g.check(&mut buckets, l, ordinary(B), 0), Err(Refusal));
        for tag in 1..u8::try_from(MAX_DISTINCT_ACCOUNTS).unwrap() {
            assert_eq!(
                buckets.record_unknown_failure(7, policy, A, [tag; 32], 0),
                Refusal
            );
        }
        assert_eq!(
            g.evaluate(&mut buckets, l, ordinary(A), 0, false),
            Err(Spray)
        );
        assert_eq!(
            g.check(&mut buckets, l, ordinary(A), MAX_WINDOW_SECS),
            Ok(())
        );
    }
}
