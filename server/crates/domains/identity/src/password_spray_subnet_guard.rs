//! Serialize all password entry points for one tenant generation through one
//! guard. Use trusted peer addresses and Unix seconds. Multiple processes need
//! shared atomic state. Restart loses history, so restore fences before use.
//!
//! Check before verification and record each failed real or dummy verification.
//! Deny on error, keep responses uniform and apply challenges outside the lock.
//! This pre-authentication guard neither authenticates nor disables accounts.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

pub const MAX_SUBNETS_PER_TENANT: usize = 1_024;
pub const MAX_DISTINCT_TARGETS: usize = 64;
pub const MAX_SUBNET_FAILURES: u16 = 128;
pub const MAX_ACCOUNT_FAILURES: u16 = 10;
pub const MAX_WINDOW_SECS: i64 = 900;
pub const MAX_COOLDOWN_SECS: i64 = 60;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum Status {
    Active,
    Revoked,
    TenantSuspended,
}

/// Pin the approved policy for the generation. Thresholds are inclusive.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub subnet_limit: usize,
    pub distinct_limit: usize,
    pub subnet_failure_limit: u16,
    pub account_failure_limit: u16,
    pub window_secs: i64,
    /// Maximum duration of the single source-local cooldown per window.
    pub cooldown_secs: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            subnet_limit: MAX_SUBNETS_PER_TENANT,
            distinct_limit: 5,
            subnet_failure_limit: 20,
            account_failure_limit: 5,
            window_secs: 300,
            cooldown_secs: 30,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_SUBNETS_PER_TENANT).contains(&self.subnet_limit)
            || !(2..=MAX_DISTINCT_TARGETS).contains(&self.distinct_limit)
            || !(2..=MAX_ACCOUNT_FAILURES).contains(&self.account_failure_limit)
            || !(2..=MAX_SUBNET_FAILURES).contains(&self.subnet_failure_limit)
            || self.subnet_failure_limit < self.account_failure_limit
            || usize::from(self.subnet_failure_limit) < self.distinct_limit
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_COOLDOWN_SECS).contains(&self.cooldown_secs)
            || self.cooldown_secs > self.window_secs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh tenant authority. Revocation applies to the entire guard generation,
/// never to an individual target of a failed login.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Server-resolved scope. Use a tenant-keyed HMAC of the canonical target,
/// including for unknown logins. Fold ASCII local parts and resolve aliases
/// before tagging. Never use a request-supplied ID or password material.
#[derive(Clone, Copy)]
pub struct Attempt {
    pub binding: Binding,
    pub peer: IpAddr,
    pub target_tag: [u8; 32],
}

/// Internal outcomes only. Every login still requires independent verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Penalty {
    None,
    AccountCooldown { until: i64 },
    SubnetChallenge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    WrongBinding,
    InvalidPolicy,
    InvalidTime,
    InvalidAttempt,
    Capacity,
    Revoked,
    TenantSuspended,
}

type Tag = CtOutput<Sha256>;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Subnet {
    V4([u8; 3]),
    V6([u8; 8]),
}

impl Subnet {
    fn from_peer(peer: IpAddr) -> Result<Self, Denial> {
        let peer = peer.to_canonical();
        if peer.is_unspecified() || peer.is_multicast() {
            return Err(Denial::InvalidAttempt);
        }
        match peer {
            IpAddr::V4(ip) if ip.is_broadcast() => Err(Denial::InvalidAttempt),
            IpAddr::V4(ip) => {
                let [a, b, c, _] = ip.octets();
                Ok(Self::V4([a, b, c]))
            }
            IpAddr::V6(ip) => {
                let [a, b, c, d, e, f, g, h, ..] = ip.octets();
                Ok(Self::V6([a, b, c, d, e, f, g, h]))
            }
        }
    }
}

struct Target {
    tag: Tag,
    failures: u16,
}

#[derive(Default)]
struct Window {
    expires_at: i64,
    targets: Vec<Target>,
    failures: u16,
    cooldown: Option<(Tag, i64)>,
    challenged: bool,
}

impl Window {
    fn penalty(&self, tag: &Tag, now: i64) -> Penalty {
        if self.challenged {
            return Penalty::SubnetChallenge;
        }
        if let Some((target, until)) = &self.cooldown {
            if now < *until && target == tag {
                return Penalty::AccountCooldown { until: *until };
            }
        }
        Penalty::None
    }

    fn challenge(&mut self) -> Penalty {
        self.challenged = true;
        self.cooldown = None;
        self.targets.clear();
        Penalty::SubnetChallenge
    }

    fn fail(&mut self, tag: Tag, policy: Policy, now: i64, until: i64) -> Result<Penalty, Denial> {
        if self.challenged {
            return Ok(Penalty::SubnetChallenge);
        }
        let failures = self.failures.checked_add(1).ok_or(Denial::Capacity)?;
        if failures >= policy.subnet_failure_limit {
            return Ok(self.challenge());
        }
        // In-flight verifications can finish during a cooldown. Count them
        // against the source without extending or rearming the account penalty.
        let current = self.penalty(&tag, now);
        if current != Penalty::None {
            self.failures = failures;
            return Ok(current);
        }
        let penalty = match self.targets.iter_mut().find(|target| target.tag == tag) {
            Some(target) => {
                let count = target.failures.checked_add(1).ok_or(Denial::Capacity)?;
                if count < policy.account_failure_limit {
                    target.failures = count;
                    Penalty::None
                } else if self.cooldown.is_some() {
                    // Never renew a cooldown or lock a second target.
                    return Ok(self.challenge());
                } else {
                    let until = until.min(self.expires_at);
                    target.failures = 0;
                    self.cooldown = Some((tag, until));
                    Penalty::AccountCooldown { until }
                }
            }
            None => {
                let distinct = self.targets.len().checked_add(1).ok_or(Denial::Capacity)?;
                if distinct >= policy.distinct_limit {
                    return Ok(self.challenge());
                }
                self.targets.try_reserve(1).map_err(|_| Denial::Capacity)?;
                self.targets.push(Target { tag, failures: 1 });
                Penalty::None
            }
        };
        self.failures = failures;
        Ok(penalty)
    }
}

pub struct PasswordSpraySubnetGuard {
    binding: Binding,
    policy: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    windows: HashMap<Subnet, Window>,
    // Fixed windows expire in insertion order, one entry per live subnet.
    expiries: VecDeque<(i64, Subnet)>,
}

impl PasswordSpraySubnetGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate()?;
        Ok(Self {
            binding,
            policy,
            terminal: None,
            last_now: 0,
            windows: HashMap::new(),
            expiries: VecDeque::new(),
        })
    }

    /// Apply trusted lifecycle evidence even in the absence of a login.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Active => return Ok(()),
            Status::Revoked => Denial::Revoked,
            Status::TenantSuspended => Denial::TenantSuspended,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Inspect existing penalties without charging a failure or reserving a slot.
    pub fn check(&mut self, live: Live, attempt: Attempt, now: i64) -> Result<Penalty, Denial> {
        self.evaluate(live, attempt, now, false)
    }

    /// The login has already failed regardless of the returned penalty.
    pub fn record_failure(
        &mut self,
        live: Live,
        attempt: Attempt,
        now: i64,
    ) -> Result<Penalty, Denial> {
        self.evaluate(live, attempt, now, true)
    }

    fn evaluate(
        &mut self,
        live: Live,
        attempt: Attempt,
        now: i64,
        failed: bool,
    ) -> Result<Penalty, Denial> {
        self.observe(live.binding, live.status)?;
        if attempt.binding != self.binding {
            return Err(Denial::WrongBinding);
        }
        if live.policy != self.policy {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let expires = now
            .checked_add(self.policy.window_secs)
            .ok_or(Denial::InvalidTime)?;
        let until = now
            .checked_add(self.policy.cooldown_secs)
            .ok_or(Denial::InvalidTime)?;
        let subnet = Subnet::from_peer(attempt.peer)?;
        let tag = Tag::new(attempt.target_tag.into());
        if tag == Tag::new([0; 32].into()) {
            return Err(Denial::InvalidAttempt);
        }

        self.last_now = now;
        while let Some((_, expired)) = self.expiries.pop_front_if(|(end, _)| *end <= now) {
            self.windows.remove(&expired);
        }
        if let Some(window) = self.windows.get_mut(&subnet) {
            if !failed {
                return Ok(window.penalty(&tag, now));
            }
            return window.fail(tag, self.policy, now, until);
        }
        // Unknown sources must solve a challenge under pressure. Preserve
        // existing histories and never turn capacity into a tenant lockout.
        if self.windows.len() >= self.policy.subnet_limit {
            return Ok(Penalty::SubnetChallenge);
        }
        if !failed {
            return Ok(Penalty::None);
        }
        self.windows.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.expiries.try_reserve(1).map_err(|_| Denial::Capacity)?;
        let mut window = Window {
            expires_at: expires,
            ..Window::default()
        };
        let penalty = window.fail(tag, self.policy, now, until)?;
        self.windows.insert(subnet, window);
        self.expiries.push_back((expires, subnet));
        Ok(penalty)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Denial::*;
    use Penalty::{AccountCooldown, SubnetChallenge};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(1),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        status: Status::Active,
        policy: Policy {
            subnet_limit: 8,
            distinct_limit: 3,
            subnet_failure_limit: 8,
            account_failure_limit: 3,
            window_secs: 60,
            cooldown_secs: 10,
        },
    };

    fn guard(live: Live) -> PasswordSpraySubnetGuard {
        PasswordSpraySubnetGuard::new(live.binding, live.policy).unwrap()
    }

    fn attempt(target: u8) -> Attempt {
        Attempt {
            binding: BINDING,
            peer: Ipv4Addr::new(192, 0, 2, 1).into(),
            target_tag: [target; 32],
        }
    }

    fn v6(subnet: u16, host: u16) -> IpAddr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, subnet, host, 0, 0, host).into()
    }

    #[test]
    fn rotated_hosts_and_mapped_addresses_count_distinct_targets_once() {
        let mut g = guard(LIVE);
        let mapped = Ipv4Addr::new(192, 0, 2, 254).to_ipv6_mapped();
        let other = Ipv4Addr::new(192, 0, 3, 1);
        for (first, last, adjacent) in [
            (attempt(1).peer, mapped.into(), other.into()),
            (v6(0, 1), v6(0, u16::MAX), v6(1, 1)),
        ] {
            for (peer, target) in [(first, 1), (last, 1), (last, 2)] {
                let a = Attempt {
                    peer,
                    ..attempt(target)
                };
                assert_eq!(g.record_failure(LIVE, a, 0), Ok(Penalty::None));
            }
            let third = Attempt {
                peer: first,
                ..attempt(3)
            };
            assert_eq!(g.record_failure(LIVE, third, 0), Ok(SubnetChallenge));
            let next = Attempt {
                peer: last,
                ..attempt(4)
            };
            assert_eq!(g.check(LIVE, next, 0), Ok(SubnetChallenge));
            let unrelated = Attempt {
                peer: adjacent,
                ..next
            };
            assert_eq!(g.check(LIVE, unrelated, 0), Ok(Penalty::None));
        }
        assert_eq!(g.windows.len(), 2);
    }

    #[test]
    fn cooldown_is_local_nonrenewable_and_superseded_by_spray() {
        let mut g = guard(LIVE);
        let a = attempt(1);
        let elsewhere = Attempt {
            peer: v6(0, 1),
            ..a
        };
        for now in [0, 1] {
            assert_eq!(g.record_failure(LIVE, a, now), Ok(Penalty::None));
        }
        let locked = Ok(AccountCooldown { until: 12 });
        assert_eq!(g.record_failure(LIVE, a, 2), locked);
        assert_eq!(g.record_failure(LIVE, a, 11), locked);
        assert_eq!(g.check(LIVE, elsewhere, 11), Ok(Penalty::None));
        assert_eq!(g.check(LIVE, attempt(2), 11), Ok(Penalty::None));
        assert_eq!(g.record_failure(LIVE, attempt(2), 11), Ok(Penalty::None));
        assert_eq!(g.check(LIVE, a, 12), Ok(Penalty::None));
        assert_eq!(g.record_failure(LIVE, attempt(3), 12), Ok(SubnetChallenge));
        for target in 1..=u8::MAX {
            assert_eq!(
                g.record_failure(LIVE, attempt(target), 59),
                Ok(SubnetChallenge)
            );
        }
        assert_eq!(g.check(LIVE, elsewhere, 59), Ok(Penalty::None));
        assert_eq!(g.check(LIVE, a, 60), Ok(Penalty::None));
        assert!(g.windows.is_empty());
    }

    #[test]
    fn in_flight_failures_during_cooldown_still_charge_the_subnet() {
        let mut live = LIVE;
        live.policy.subnet_failure_limit = 5;
        let mut g = guard(live);
        let a = attempt(1);
        for _ in 0..5 {
            assert_eq!(g.check(live, a, 0), Ok(Penalty::None));
        }
        assert!(g.windows.is_empty());
        for now in [0, 1] {
            assert_eq!(g.record_failure(live, a, now), Ok(Penalty::None));
        }
        for now in [2, 3] {
            assert_eq!(
                g.record_failure(live, a, now),
                Ok(AccountCooldown { until: 12 })
            );
        }
        assert_eq!(g.record_failure(live, a, 4), Ok(SubnetChallenge));
        assert_eq!(g.check(live, attempt(2), 4), Ok(SubnetChallenge));
    }

    #[test]
    fn second_lock_in_one_window_becomes_a_source_challenge() {
        for second in [1, 2] {
            let mut g = guard(LIVE);
            for _ in 0..2 {
                assert_eq!(g.record_failure(LIVE, attempt(1), 0), Ok(Penalty::None));
            }
            assert_eq!(
                g.record_failure(LIVE, attempt(1), 0),
                Ok(AccountCooldown { until: 10 })
            );
            let now = if second == 1 { 10 } else { 1 };
            for _ in 0..2 {
                assert_eq!(
                    g.record_failure(LIVE, attempt(second), now),
                    Ok(Penalty::None)
                );
            }
            assert_eq!(
                g.record_failure(LIVE, attempt(second), now),
                Ok(SubnetChallenge)
            );
            assert_eq!(g.check(LIVE, attempt(1), now), Ok(SubnetChallenge));
        }
    }

    #[test]
    fn late_cooldown_and_total_failure_threshold_respect_window_boundaries() {
        let mut g = guard(LIVE);
        let a = attempt(1);
        assert_eq!(g.record_failure(LIVE, a, 0), Ok(Penalty::None));
        assert_eq!(g.record_failure(LIVE, a, 58), Ok(Penalty::None));
        assert_eq!(
            g.record_failure(LIVE, a, 59),
            Ok(AccountCooldown { until: 60 })
        );
        assert_eq!(g.check(LIVE, a, 60), Ok(Penalty::None));

        let mut live = LIVE;
        live.policy.subnet_failure_limit = 4;
        let mut g = guard(live);
        for target in [1, 1, 2] {
            assert_eq!(
                g.record_failure(live, attempt(target), 0),
                Ok(Penalty::None)
            );
        }
        assert_eq!(g.record_failure(live, attempt(1), 0), Ok(SubnetChallenge));
    }

    #[test]
    fn full_tenant_reclaims_only_expired_subnets_before_admission() {
        let mut live = LIVE;
        live.policy.subnet_limit = MAX_SUBNETS_PER_TENANT;
        let mut g = guard(live);
        let max = u16::try_from(MAX_SUBNETS_PER_TENANT).unwrap();
        for subnet in 0..max {
            let a = Attempt {
                peer: v6(subnet, 1),
                ..attempt(1)
            };
            let now = i64::from(subnet != 0);
            assert_eq!(g.record_failure(live, a, now), Ok(Penalty::None));
        }
        let extra = attempt(1);
        assert_eq!(g.check(live, extra, 59), Ok(SubnetChallenge));
        assert_eq!(g.record_failure(live, extra, 59), Ok(SubnetChallenge));
        let existing = Attempt {
            peer: v6(1, 2),
            ..extra
        };
        assert_eq!(g.record_failure(live, existing, 59), Ok(Penalty::None));
        assert_eq!(g.record_failure(live, extra, 60), Ok(Penalty::None));
        assert_eq!(g.windows.len(), MAX_SUBNETS_PER_TENANT);
        assert_eq!(g.expiries.len(), MAX_SUBNETS_PER_TENANT);
        assert_eq!(
            g.record_failure(live, existing, 60),
            Ok(AccountCooldown { until: 61 })
        );
        assert_eq!(g.check(live, existing, 61), Ok(Penalty::None));
        assert_eq!(g.windows.len(), 1);
        assert_eq!(g.expiries.len(), 1);
    }

    #[test]
    fn maximum_distinct_threshold_and_custom_capacity_are_tenant_local() {
        let mut live = LIVE;
        live.policy = Policy {
            subnet_limit: 1,
            distinct_limit: MAX_DISTINCT_TARGETS,
            subnet_failure_limit: MAX_SUBNET_FAILURES,
            account_failure_limit: MAX_ACCOUNT_FAILURES,
            window_secs: MAX_WINDOW_SECS,
            cooldown_secs: MAX_COOLDOWN_SECS,
        };
        let mut g = guard(live);
        let max = u8::try_from(MAX_DISTINCT_TARGETS).unwrap();
        for target in 1..max {
            assert_eq!(
                g.record_failure(live, attempt(target), 0),
                Ok(Penalty::None)
            );
        }
        assert_eq!(g.record_failure(live, attempt(max), 0), Ok(SubnetChallenge));
        let extra = Attempt {
            peer: v6(0, 1),
            ..attempt(1)
        };
        assert_eq!(g.record_failure(live, extra, 1), Ok(SubnetChallenge));

        let mut other = live;
        other.binding.tenant_id = 8;
        let mut separate = guard(other);
        let same_source = Attempt {
            binding: other.binding,
            ..attempt(1)
        };
        assert_eq!(
            separate.record_failure(other, same_source, 0),
            Ok(Penalty::None)
        );
        assert_eq!(g.check(other, same_source, 1), Err(WrongBinding));
        assert_eq!(g.check(live, attempt(1), 1), Ok(SubnetChallenge));
    }

    #[test]
    fn invalid_configuration_is_never_clamped() {
        let p = LIVE.policy;
        for policy in [
            Policy {
                subnet_limit: 0,
                ..p
            },
            Policy {
                subnet_limit: MAX_SUBNETS_PER_TENANT + 1,
                ..p
            },
            Policy {
                distinct_limit: 1,
                ..p
            },
            Policy {
                distinct_limit: MAX_DISTINCT_TARGETS + 1,
                subnet_failure_limit: MAX_SUBNET_FAILURES,
                ..p
            },
            Policy {
                account_failure_limit: 1,
                ..p
            },
            Policy {
                account_failure_limit: MAX_ACCOUNT_FAILURES + 1,
                subnet_failure_limit: MAX_SUBNET_FAILURES,
                ..p
            },
            Policy {
                subnet_failure_limit: 2,
                ..p
            },
            Policy {
                subnet_failure_limit: MAX_SUBNET_FAILURES + 1,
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
            Policy {
                cooldown_secs: 0,
                ..p
            },
            Policy {
                cooldown_secs: MAX_COOLDOWN_SECS + 1,
                window_secs: MAX_WINDOW_SECS,
                ..p
            },
            Policy {
                window_secs: p.cooldown_secs - 1,
                ..p
            },
        ] {
            assert!(matches!(
                PasswordSpraySubnetGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                PasswordSpraySubnetGuard::new(binding, p),
                Err(InvalidBinding)
            ));
        }
    }

    #[test]
    fn invalid_inputs_cannot_advance_time_or_evict_live_history() {
        let mut g = guard(LIVE);
        let a = attempt(1);
        assert_eq!(g.record_failure(LIVE, a, 2), Ok(Penalty::None));
        for now in [-1, 1, i64::MAX - 59, i64::MAX] {
            assert_eq!(g.record_failure(LIVE, a, now), Err(InvalidTime));
        }
        for secs in [0, 59, MAX_WINDOW_SECS + 1] {
            let mut changed = LIVE;
            changed.policy.window_secs = secs;
            assert_eq!(g.check(changed, a, 100), Err(InvalidPolicy));
        }
        let mut foreign = a;
        foreign.binding.tenant_id = 8;
        assert_eq!(g.record_failure(LIVE, foreign, 100), Err(WrongBinding));
        assert_eq!(g.record_failure(LIVE, attempt(0), 100), Err(InvalidAttempt));
        for peer in [
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::BROADCAST.to_ipv6_mapped().into(),
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv4Addr::new(224, 0, 0, 1).into(),
        ] {
            assert_eq!(
                g.check(LIVE, Attempt { peer, ..a }, 100),
                Err(InvalidAttempt)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.record_failure(LIVE, a, 2), Ok(Penalty::None));
        assert_eq!(
            g.record_failure(LIVE, a, 2),
            Ok(AccountCooldown { until: 12 })
        );
    }

    #[test]
    fn terminal_evidence_precedes_attempt_time_and_policy_but_never_crosses_bindings() {
        let foreign = Binding {
            tenant_id: 8,
            ..BINDING
        };
        let stale = Binding {
            generation: Generation(2),
            ..BINDING
        };
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::TenantSuspended, TenantSuspended),
        ] {
            let mut g = guard(LIVE);
            assert_eq!(g.observe(foreign, status), Err(WrongBinding));
            assert_eq!(g.observe(stale, status), Err(WrongBinding));
            assert_eq!(g.check(LIVE, attempt(1), 0), Ok(Penalty::None));
            assert_eq!(g.observe(BINDING, status), Err(reason));
            assert_eq!(g.observe(foreign, Status::Active), Err(WrongBinding));
            assert_eq!(g.check(LIVE, attempt(1), -1), Err(reason));
            assert_eq!(g.record_failure(LIVE, attempt(1), 0), Err(reason));

            let mut g = guard(LIVE);
            let mut live = LIVE;
            live.status = status;
            live.policy.distinct_limit = 0;
            let bad = Attempt {
                binding: foreign,
                ..attempt(0)
            };
            assert_eq!(g.record_failure(live, bad, i64::MAX), Err(reason));
            assert_eq!(g.observe(BINDING, Status::Active), Err(reason));
            assert_eq!(g.last_now, 0);
            assert!(g.windows.is_empty());
        }
    }
}
