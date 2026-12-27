//! In-memory spam penalties. Keep one serialized guard per verified tenant,
//! replay durable bans before use and stop on any error. Supply the resolved
//! target and independent, authoritative list evidence for each sender and IP.
//! Observe all terminal evidence even if another check already denied delivery.
//! A score is an internal signal, never permission to deliver or a public lookup.
#![forbid(unsafe_code)]

use std::{collections::HashMap, net::IpAddr};

pub const MAX_BUCKETS_PER_TENANT: usize = 4096;
/// One reputation signal fits the header scoring guard's rule budget.
pub const MAX_SCORE: f64 = 15.0;
pub const MAX_HALF_LIFE_SECONDS: i64 = 365 * 86_400;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub half_life_seconds: i64,
    pub max_score: f64,
}

impl Policy {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || !(1..=MAX_HALF_LIFE_SECONDS).contains(&self.half_life_seconds)
            || !self.max_score.is_finite()
            || self.max_score <= 0.0
            || self.max_score > MAX_SCORE
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    InvalidSender,
    Forbidden,
    Blocked,
    UnknownState,
    InvalidTime,
    InvalidPolicy,
    InvalidScore,
    TableFull,
    Allocation,
}

pub enum Subject<'a> {
    /// Bare ASCII dot-atom mailbox with a dotted DNS domain.
    Sender(&'a str),
    Ip(IpAddr),
}

#[derive(Eq, Hash, PartialEq)]
enum Key {
    Sender(String),
    Ip(IpAddr),
}

/// Only the guard can construct canonical keys. Never format identity data.
pub struct Binding {
    tenant_id: i64,
    key: Key,
}

#[derive(Clone, Copy)]
pub enum Status {
    Clear,
    Unknown,
    Blocklisted,
    AbuseBanned,
}

pub struct Evidence {
    pub binding: Binding,
    /// Either terminal finding takes precedence over missing or stale data.
    pub status: Status,
}

#[derive(Default)]
struct Bucket {
    score: f64,
    as_of: i64,
    blocked: bool,
}

impl Bucket {
    fn updated(&self, policy: Policy, points: f64, now: i64) -> Result<f64, Denial> {
        // Subtract before conversion to preserve single seconds near i64::MAX.
        // The exponent is finite and non-positive, so even a very long gap
        // can only reduce the score (possibly to positive zero).
        let elapsed = now
            .checked_sub(self.as_of)
            .filter(|&seconds| seconds >= 0)
            .ok_or(Denial::InvalidTime)?;
        let factor = (-(elapsed as f64) / policy.half_life_seconds as f64).exp2();
        let total = self.score * factor + points;
        if !total.is_finite() || total.is_sign_negative() {
            return Err(Denial::InvalidScore);
        }
        Ok(total.min(policy.max_score))
    }
}

/// Construct in the mail-security host with the sealed authz principal and
/// the workspace URL parser. Pass trusted tenant configuration, never request IDs.
#[macro_export]
macro_rules! spam_reputation_decay_cap_guard {
    ($tenant:expr, $capacity:expr $(,)?) => {
        $crate::reputation_decay_cap_guard::ReputationDecayCapGuard::with_host(
            $tenant,
            $capacity,
            |user: &::setjoin_authz::principals::UserPrincipal, tenant_id| {
                user.domain_id() == Some(tenant_id)
                    && user.user().get() > 0
                    && user.generation().0 != 0
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none()
            },
            |domain| {
                matches!(::url::Host::parse(domain), Ok(::url::Host::Domain(host)) if host == domain)
            },
        )
    };
}

pub struct ReputationDecayCapGuard<User> {
    tenant_id: i64,
    capacity: usize,
    require_direct_user: fn(&User, i64) -> bool,
    is_domain: fn(&str) -> bool,
    buckets: HashMap<Key, Bucket>,
    last_now: i64,
}

impl<User> ReputationDecayCapGuard<User> {
    /// Trusted adapter for the host macro. Reserve all slots before admitting
    /// observations so a terminal update never requires a new allocation.
    #[doc(hidden)]
    pub fn with_host(
        tenant_id: i64,
        capacity: usize,
        require_direct_user: fn(&User, i64) -> bool,
        is_domain: fn(&str) -> bool,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        if !(1..=MAX_BUCKETS_PER_TENANT).contains(&capacity) {
            return Err(Denial::InvalidPolicy);
        }
        let mut buckets = HashMap::new();
        buckets
            .try_reserve(capacity)
            .map_err(|_| Denial::Allocation)?;
        Ok(Self {
            tenant_id,
            capacity,
            require_direct_user,
            is_domain,
            buckets,
            last_now: 0,
        })
    }

    pub fn bind(&self, tenant_id: i64, subject: Subject<'_>) -> Result<Binding, Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        let key = match subject {
            Subject::Ip(ip) => Key::Ip(ip.to_canonical()),
            Subject::Sender(raw) => Key::Sender(self.canonical_sender(raw)?),
        };
        Ok(Binding { tenant_id, key })
    }

    fn canonical_sender(&self, raw: &str) -> Result<String, Denial> {
        if raw.len() > 254 || !raw.is_ascii() {
            return Err(Denial::InvalidSender);
        }
        let mut sender = String::new();
        sender
            .try_reserve(raw.len())
            .map_err(|_| Denial::Allocation)?;
        sender.push_str(raw);
        sender.make_ascii_lowercase();
        let (local, domain) = sender.split_once('@').ok_or(Denial::InvalidSender)?;
        if local.len() > 64
            || !local.split('.').all(|atom| {
                !atom.is_empty()
                    && atom
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'+-/=?^_`{|}~".contains(&b))
            })
            || !domain.contains('.')
            || !domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !(self.is_domain)(domain)
        {
            return Err(Denial::InvalidSender);
        }
        Ok(sender)
    }

    /// Latch authoritative bans even without a usable principal, policy or
    /// clock. Success here says only that the list check cleared.
    pub fn observe(&mut self, target: &Binding, live: Evidence) -> Result<(), Denial> {
        if target.tenant_id != self.tenant_id
            || live.binding.tenant_id != self.tenant_id
            || live.binding.key != target.key
        {
            return Err(Denial::BindingMismatch);
        }
        let terminal = matches!(live.status, Status::Blocklisted | Status::AbuseBanned);
        if let Some(bucket) = self.buckets.get_mut(&target.key) {
            if terminal {
                bucket.blocked = true;
            }
            if bucket.blocked {
                return Err(Denial::Blocked);
            }
        } else if terminal {
            if self.buckets.len() < self.capacity {
                self.buckets.insert(
                    live.binding.key,
                    Bucket {
                        blocked: true,
                        ..Bucket::default()
                    },
                );
            }
            // Do not set a tenant-wide block on clean untracked subjects when
            // the table is full; callers supply durable blocklist state on each call.
            return Err(Denial::Blocked);
        }
        if matches!(live.status, Status::Unknown) {
            return Err(Denial::UnknownState);
        }
        Ok(())
    }

    /// Apply the live half-life over the elapsed interval, then add one
    /// locally assigned penalty. Zero reads the decayed score. Successful
    /// calls advance the tenant clock even for a previously unseen subject.
    pub fn record(
        &mut self,
        user: &User,
        target: Binding,
        live: Evidence,
        policy: Policy,
        points: f64,
        now: i64,
    ) -> Result<f64, Denial> {
        self.observe(&target, live)?;
        if !(self.require_direct_user)(user, self.tenant_id) {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        policy.validate(self.tenant_id)?;
        if !points.is_finite() || points.is_sign_negative() || points > policy.max_score {
            return Err(Denial::InvalidScore);
        }

        let score = if let Some(bucket) = self.buckets.get_mut(&target.key) {
            let score = bucket.updated(policy, points, now)?;
            bucket.score = score;
            bucket.as_of = now;
            score
        } else {
            if points > 0.0 {
                if self.buckets.len() >= self.capacity {
                    // Reclaim only fully decayed unblocked buckets; never evict bans.
                    self.buckets.retain(|_, b| {
                        b.blocked || b.updated(policy, 0.0, now).map_or(true, |s| s > 0.0)
                    });
                    if self.buckets.len() >= self.capacity {
                        return Err(Denial::TableFull);
                    }
                }
                self.buckets.insert(
                    target.key,
                    Bucket {
                        score: points,
                        as_of: now,
                        blocked: false,
                    },
                );
            }
            points
        };
        self.last_now = now;
        Ok(score)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use Denial::*;
    use Status::{AbuseBanned, Blocklisted, Clear, Unknown};
    use Subject::{Ip, Sender};

    const TENANT: i64 = 7;
    const POLICY: Policy = Policy {
        tenant_id: TENANT,
        max_score: 10.0,
        half_life_seconds: 10,
    };
    const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 8);
    const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 8);
    const MAIL: &str = "Sender+Tag@Mail.Example.test";

    // Production uses the sealed principal and URL parser in the host macro.
    struct User(Option<i64>);
    const USER: User = User(Some(TENANT));
    type Guard = ReputationDecayCapGuard<User>;

    fn guard(tenant: i64, capacity: usize) -> Result<Guard, Denial> {
        Guard::with_host(
            tenant,
            capacity,
            |user, id| user.0 == Some(id),
            |name| name.ends_with(".test") && !name.contains("xn--"),
        )
    }

    fn evidence(g: &Guard, subject: Subject<'_>, status: Status) -> Result<Evidence, Denial> {
        Ok(Evidence {
            binding: g.bind(g.tenant_id, subject)?,
            status,
        })
    }

    fn update(g: &mut Guard, ip: IpAddr, points: f64, now: i64) -> Result<f64, Denial> {
        g.record(
            &USER,
            g.bind(TENANT, Ip(ip))?,
            evidence(g, Ip(ip), Clear)?,
            POLICY,
            points,
            now,
        )
    }

    #[test]
    fn mapped_ip_shares_decay_cap_and_latch_but_native_v6_is_independent() -> Result<(), Denial> {
        let mut g = guard(TENANT, 2)?;
        let mapped = V4.to_ipv6_mapped().into();
        assert_eq!(update(&mut g, V4.into(), 8.0, 0), Ok(8.0));
        assert_eq!(update(&mut g, mapped, 1.0, 10), Ok(5.0));
        assert_eq!(update(&mut g, V4.into(), 9.0, 10), Ok(10.0));
        assert_eq!(update(&mut g, mapped, 0.0, 30), Ok(2.5));
        assert_eq!(g.buckets.len(), 1);
        assert_eq!(
            g.observe(
                &g.bind(TENANT, Ip(mapped))?,
                evidence(&g, Ip(V4.into()), AbuseBanned)?
            ),
            Err(Blocked)
        );
        assert_eq!(update(&mut g, V4.into(), 0.0, i64::MAX), Err(Blocked));
        assert_eq!(update(&mut g, V6.into(), 1.0, 30), Ok(1.0));
        Ok(())
    }

    #[test]
    fn sender_case_folds_without_merging_other_local_parts() -> Result<(), Denial> {
        let mut g = guard(TENANT, 2)?;
        let lower = "sender+tag@mail.example.test";
        let other = "sender@mail.example.test";
        for (mail, expected) in [(MAIL, 1.0), (lower, 2.0), (other, 1.0)] {
            let target = g.bind(TENANT, Sender(mail))?;
            let live = evidence(&g, Sender(mail), Clear)?;
            assert_eq!(g.record(&USER, target, live, POLICY, 1.0, 0), Ok(expected));
        }
        let target = g.bind(TENANT, Sender(MAIL))?;
        assert_eq!(
            g.observe(&target, evidence(&g, Sender(lower), Blocklisted)?),
            Err(Blocked)
        );
        assert_eq!(
            g.observe(&target, evidence(&g, Sender(MAIL), Clear)?),
            Err(Blocked)
        );
        let other_target = g.bind(TENANT, Sender(other))?;
        g.observe(&other_target, evidence(&g, Sender(other), Clear)?)?;
        Ok(())
    }

    #[test]
    fn malformed_or_oversized_senders_return_only_a_fixed_code() -> Result<(), Denial> {
        let g = guard(TENANT, 1)?;
        for raw in [
            "",
            "a..b@mail.test",
            "@mail.test",
            "a@b@mail.test",
            "a@-bad.test",
            "a@bad..test",
            "a@xn--.test",
            "a@xn--abc.test",
            "a@192.0.2.8",
            "a\r\n@mail.test",
            "a\t@mail.test",
            "a\u{85}@mail.test",
            "a\u{202e}@mail.test",
            "a\u{115f}@mail.test",
            "a\u{1160}@mail.test",
            "a\u{3164}@mail.test",
            "a\u{ffa0}@mail.test",
            "a\u{fe0f}@mail.test",
            "a\u{e0100}@mail.test",
            "a\u{e0fff}@mail.test",
            &format!("{}@mail.test", "x".repeat(65)),
            &format!("a@{}.test", "x".repeat(64)),
            &"x".repeat(255),
        ] {
            let error = g.bind(TENANT, Sender(raw)).err();
            assert_eq!(error, Some(InvalidSender));
            assert_eq!(format!("{error:?}"), "Some(InvalidSender)");
        }
        Ok(())
    }

    #[test]
    fn matching_bans_latch_before_user_time_policy_and_nonterminal_state() -> Result<(), Denial> {
        for terminal in [Blocklisted, AbuseBanned] {
            let mut g = guard(TENANT, 1)?;
            let target = g.bind(TENANT, Sender(MAIL))?;
            let live = evidence(&g, Sender(MAIL), terminal)?;
            let bad = Policy {
                max_score: f64::NAN,
                ..POLICY
            };
            assert_eq!(
                g.record(&User(None), target, live, bad, -0.0, -1),
                Err(Blocked)
            );
            for status in [Unknown, Clear] {
                let target = g.bind(TENANT, Sender(MAIL))?;
                let live = evidence(&g, Sender(MAIL), status)?;
                assert_eq!(g.record(&USER, target, live, POLICY, 1.0, -1), Err(Blocked));
            }
            assert_eq!(g.last_now, 0);
        }
        Ok(())
    }

    #[test]
    fn check_binding_before_latching_or_disclosing_a_block() -> Result<(), Denial> {
        let mut g = guard(TENANT, 1)?;
        let foreign = guard(TENANT + 1, 1)?;
        assert!(matches!(
            g.bind(TENANT + 1, Sender("")),
            Err(BindingMismatch)
        ));
        let target = g.bind(TENANT, Ip(V4.into()))?;
        let wrong = foreign.bind(TENANT + 1, Ip(V4.into()))?;
        for status in [Blocklisted, Clear] {
            let cross = evidence(&foreign, Ip(V4.into()), status)?;
            assert_eq!(g.observe(&target, cross), Err(BindingMismatch));
            let both = evidence(&foreign, Ip(V4.into()), status)?;
            assert_eq!(g.observe(&wrong, both), Err(BindingMismatch));
            let other = evidence(&g, Ip(V6.into()), status)?;
            assert_eq!(g.observe(&target, other), Err(BindingMismatch));
            if matches!(status, Blocklisted) {
                assert!(g.buckets.is_empty());
                g.observe(&target, evidence(&g, Ip(V4.into()), Clear)?)?;
                assert_eq!(
                    g.observe(&target, evidence(&g, Ip(V4.into()), status)?),
                    Err(Blocked)
                );
            }
        }
        assert_eq!(update(&mut g, V4.into(), 1.0, 0), Err(Blocked));
        Ok(())
    }

    #[test]
    fn policy_ceilings_are_inclusive_and_lower_caps_apply_immediately() -> Result<(), Denial> {
        let mut g = guard(TENANT, MAX_BUCKETS_PER_TENANT)?;
        let ceiling = Policy {
            max_score: MAX_SCORE,
            half_life_seconds: MAX_HALF_LIFE_SECONDS,
            ..POLICY
        };
        let target = g.bind(TENANT, Ip(V4.into()))?;
        let live = evidence(&g, Ip(V4.into()), Clear)?;
        assert_eq!(
            g.record(&USER, target, live, ceiling, MAX_SCORE, 0),
            Ok(MAX_SCORE)
        );
        assert_eq!(update(&mut g, V4.into(), 0.0, 0), Ok(POLICY.max_score));
        assert_eq!(
            update(&mut g, V4.into(), 0.0, 10),
            Ok(POLICY.max_score / 2.0)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_and_points_preserve_time_and_score() -> Result<(), Denial> {
        let mut g = guard(TENANT, 1)?;
        assert_eq!(update(&mut g, V4.into(), 8.0, 5), Ok(8.0));
        let mut reject_policy = |policy| -> Result<(), Denial> {
            let target = g.bind(TENANT, Ip(V4.into()))?;
            let live = evidence(&g, Ip(V4.into()), Clear)?;
            assert_eq!(
                g.record(&USER, target, live, policy, 0.0, i64::MAX),
                Err(InvalidPolicy)
            );
            Ok(())
        };
        for max_score in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            0.0,
            -1.0,
            MAX_SCORE.next_up(),
        ] {
            reject_policy(Policy {
                max_score,
                ..POLICY
            })?;
        }
        for half_life_seconds in [-1, 0, MAX_HALF_LIFE_SECONDS + 1, i64::MAX] {
            reject_policy(Policy {
                half_life_seconds,
                ..POLICY
            })?;
        }
        reject_policy(Policy {
            tenant_id: TENANT + 1,
            ..POLICY
        })?;
        for points in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
            -1.0,
            POLICY.max_score.next_up(),
        ] {
            assert_eq!(
                update(&mut g, V4.into(), points, i64::MAX),
                Err(InvalidScore)
            );
        }
        assert_eq!(g.last_now, 5);
        assert_eq!(update(&mut g, V4.into(), 0.0, 15), Ok(4.0));
        Ok(())
    }

    #[test]
    fn checked_tenant_clock_handles_epoch_rollback_and_extreme_gaps() -> Result<(), Denial> {
        let mut g = guard(TENANT, 2)?;
        assert_eq!(update(&mut g, V4.into(), 1.0, -1), Err(InvalidTime));
        assert!(g.buckets.is_empty());
        assert_eq!(update(&mut g, V4.into(), 8.0, 0), Ok(8.0));
        assert_eq!(update(&mut g, V6.into(), 0.0, 10), Ok(0.0));
        assert_eq!(update(&mut g, V4.into(), 1.0, 9), Err(InvalidTime));
        assert_eq!(update(&mut g, V4.into(), 0.0, 10), Ok(4.0));
        assert_eq!(update(&mut g, V4.into(), 0.0, i64::MAX - 1)?.to_bits(), 0);
        assert_eq!(update(&mut g, V4.into(), 8.0, i64::MAX - 1), Ok(8.0));
        let score = update(&mut g, V4.into(), 0.0, i64::MAX)?;
        assert!(score > 7.0 && score < 8.0);
        assert_eq!(
            update(&mut g, V6.into(), 1.0, i64::MAX - 1),
            Err(InvalidTime)
        );
        Ok(())
    }

    #[test]
    fn unauthorized_or_unknown_observations_do_not_create_scores() -> Result<(), Denial> {
        let mut g = guard(TENANT, 1)?;
        for (user, status, refusal) in [
            (User(None), Clear, Forbidden),
            (User(Some(TENANT + 1)), Clear, Forbidden),
            (USER, Unknown, UnknownState),
        ] {
            let target = g.bind(TENANT, Sender(MAIL))?;
            let live = evidence(&g, Sender(MAIL), status)?;
            assert_eq!(
                g.record(&user, target, live, POLICY, 1.0, 100),
                Err(refusal)
            );
        }
        assert!(g.buckets.is_empty());
        assert_eq!(g.last_now, 0);
        Ok(())
    }

    #[test]
    fn bounded_table_never_evicts_and_fences_overflow_bans_per_tenant() -> Result<(), Denial> {
        assert!(matches!(guard(0, 1), Err(BindingMismatch)));
        for capacity in [0, MAX_BUCKETS_PER_TENANT + 1, usize::MAX] {
            assert!(matches!(guard(TENANT, capacity), Err(InvalidPolicy)));
        }
        let mut g = guard(TENANT, 1)?;
        assert_eq!(update(&mut g, V4.into(), 4.0, 0), Ok(4.0));
        assert_eq!(update(&mut g, V6.into(), 1.0, 500), Err(TableFull));
        let target = g.bind(TENANT, Ip(V6.into()))?;
        assert_eq!(
            g.observe(&target, evidence(&g, Ip(V6.into()), Blocklisted)?),
            Err(Blocked)
        );
        // Overflow ban denies the banned subject without bricking clean untracked traffic.
        assert_eq!(update(&mut g, V6.into(), 0.0, 10), Ok(0.0));
        assert_eq!(update(&mut g, V4.into(), 0.0, 10), Ok(2.0));
        assert_eq!(g.buckets.len(), 1);
        // Once V4 fully decays to 0.0, its unblocked slot can be reclaimed.
        assert_eq!(update(&mut g, V6.into(), 1.0, 20_000), Ok(1.0));
        assert_eq!(g.buckets.len(), 1);

        let id = TENANT + 1;
        let mut other = guard(id, 1)?;
        let live = evidence(&other, Ip(V6.into()), Clear)?;
        let policy = Policy {
            tenant_id: id,
            ..POLICY
        };
        let target = other.bind(id, Ip(V6.into()))?;
        assert_eq!(
            other.record(&User(Some(id)), target, live, policy, 1.0, 0),
            Ok(1.0)
        );
        Ok(())
    }
}
