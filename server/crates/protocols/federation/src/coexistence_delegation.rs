//! Hybrid free/busy and Autodiscover delegation for one tenant (#1565).
//!
//! Build from a complete trusted snapshot. Advance the tenant epoch on every
//! policy change or withdrawal. Serialize each check and dispatch with those
//! changes, including retries. Refuse on missing authority or invalid refresh.
//! Supply a trusted nondecreasing UTC clock and verified forwarding history.
//! Keep denial reasons internal. This guard performs no discovery or I/O.
#![forbid(unsafe_code)]

use crate::federation_allowlist_guard::canonical_domain;
use setjoin_contracts::ids::Generation;
use std::collections::BTreeMap;

pub const MAX_HOPS: usize = 4;
pub const MAX_TTL_SECONDS: i64 = 300;
pub const MAX_RULES: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Operation {
    FreeBusy,
    Autodiscover,
}

/// One exact destination and operation. Times are UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct Rule<'a> {
    pub domain: &'a str,
    pub operation: Operation,
    pub issued_at_utc: i64,
    pub ttl_seconds: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// Authenticated tenant and its current epoch, independent of the snapshot.
    pub tenant_id: i64,
    pub live_revocation_epoch: Generation,
    pub domain: &'a str,
    pub operation: Operation,
    pub origin: Origin,
}

/// Resolve from trusted routing history. Missing or malformed forwarding
/// evidence must never be treated as a locally originated request.
#[derive(Clone, Copy)]
pub enum Origin {
    Local,
    Forwarded(Admission),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidDomain,
    DuplicateRule,
    WrongTenant,
    EpochMismatch,
    NotAllowed,
    HopLimit,
    InvalidTime,
    Expired,
}

/// Carry the reserved hop and original exclusive deadline through forwarding.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub hop_count: usize,
    pub expires_at_utc: i64,
}

struct Window {
    issued_at_utc: i64,
    expires_at_utc: i64,
}

/// An immutable allowlist for a single tenant and revocation epoch.
pub struct DelegationGuard<'a> {
    tenant_id: i64,
    revocation_epoch: Generation,
    max_hops: usize,
    allowed: BTreeMap<(&'a str, Operation), Window>,
}

// Require canonical lowercase DNS names. As in accepted-domain routing,
// exclude IDNA A-labels without a trusted IDNA validation step.
fn valid_domain(domain: &str) -> bool {
    canonical_domain(domain) && !domain.split('.').any(|label| label.starts_with("xn--"))
}

impl<'a> DelegationGuard<'a> {
    /// Reject the entire snapshot on ambiguity, even for an unrelated domain.
    pub fn new(
        tenant_id: i64,
        revocation_epoch: Generation,
        max_hops: usize,
        rules: &[Rule<'a>],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || revocation_epoch == Generation(0)
            || !(1..=MAX_HOPS).contains(&max_hops)
            || !(1..=MAX_RULES).contains(&rules.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut allowed = BTreeMap::new();
        for rule in rules {
            if !valid_domain(rule.domain) {
                return Err(Denial::InvalidDomain);
            }
            if rule.issued_at_utc < 0 || !(1..=MAX_TTL_SECONDS).contains(&rule.ttl_seconds) {
                return Err(Denial::InvalidTime);
            }
            let expires_at_utc = rule
                .issued_at_utc
                .checked_add(rule.ttl_seconds)
                .filter(|end| *end <= MAX_UNIX_SECONDS)
                .ok_or(Denial::InvalidTime)?;
            let window = Window {
                issued_at_utc: rule.issued_at_utc,
                expires_at_utc,
            };
            if allowed
                .insert((rule.domain, rule.operation), window)
                .is_some()
            {
                return Err(Denial::DuplicateRule);
            }
        }
        Ok(Self {
            tenant_id,
            revocation_epoch,
            max_hops,
            allowed,
        })
    }

    /// Check one outbound hop at trusted UTC Unix seconds. No suffix match,
    /// cross-operation fallback or grace period after expiry or revocation.
    pub fn authorize(&self, request: Request<'_>, now_utc: i64) -> Result<Admission, Denial> {
        if request.tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        if request.live_revocation_epoch != self.revocation_epoch {
            return Err(Denial::EpochMismatch);
        }
        if !valid_domain(request.domain) {
            return Err(Denial::InvalidDomain);
        }
        let window = self
            .allowed
            .get(&(request.domain, request.operation))
            .ok_or(Denial::NotAllowed)?;
        if !(window.issued_at_utc..=MAX_UNIX_SECONDS).contains(&now_utc) {
            return Err(Denial::InvalidTime);
        }
        // Switching services must neither reset the counter nor extend the TTL.
        let (prior_hops, expires_at_utc) = match request.origin {
            Origin::Local => (0, window.expires_at_utc),
            Origin::Forwarded(previous) => {
                if previous.hop_count == 0 {
                    return Err(Denial::HopLimit);
                }
                if !(1..=MAX_UNIX_SECONDS).contains(&previous.expires_at_utc)
                    || previous
                        .expires_at_utc
                        .checked_sub(now_utc)
                        .is_none_or(|ttl| ttl > MAX_TTL_SECONDS)
                {
                    return Err(Denial::InvalidTime);
                }
                (
                    previous.hop_count,
                    window.expires_at_utc.min(previous.expires_at_utc),
                )
            }
        };
        if now_utc >= expires_at_utc {
            return Err(Denial::Expired);
        }
        let hop_count = prior_hops
            .checked_add(1)
            .filter(|count| *count <= self.max_hops)
            .ok_or(Denial::HopLimit)?;
        Ok(Admission {
            hop_count,
            expires_at_utc,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Operation::{Autodiscover, FreeBusy};
    use super::*;

    const EPOCH: Generation = Generation(7);
    const BUSY: Rule<'static> = Rule {
        domain: "remote.test",
        operation: FreeBusy,
        issued_at_utc: 100,
        ttl_seconds: 30,
    };
    const DISCOVER: Rule<'static> = Rule {
        operation: Autodiscover,
        ttl_seconds: 60,
        ..BUSY
    };
    const REQUEST: Request<'static> = Request {
        tenant_id: 1,
        live_revocation_epoch: EPOCH,
        domain: BUSY.domain,
        operation: FreeBusy,
        origin: Origin::Local,
    };

    fn guard<'a>(rules: &[Rule<'a>]) -> Result<DelegationGuard<'a>, Denial> {
        DelegationGuard::new(1, EPOCH, MAX_HOPS, rules)
    }

    fn forwarded(hop_count: usize, expires_at_utc: i64) -> Request<'static> {
        Request {
            origin: Origin::Forwarded(Admission {
                hop_count,
                expires_at_utc,
            }),
            ..REQUEST
        }
    }

    #[test]
    fn approvals_are_exact_and_independent() -> Result<(), Denial> {
        let other = Rule {
            domain: "other.test",
            ..DISCOVER
        };
        let policy = guard(&[BUSY, other])?;
        assert_eq!(
            policy.authorize(REQUEST, 100)?,
            Admission {
                hop_count: 1,
                expires_at_utc: 130
            }
        );
        let discovery = Request {
            operation: Autodiscover,
            ..REQUEST
        };
        assert_eq!(policy.authorize(discovery, 100), Err(Denial::NotAllowed));
        assert_eq!(
            policy.authorize(
                Request {
                    domain: other.domain,
                    ..discovery
                },
                100
            )?,
            Admission {
                hop_count: 1,
                expires_at_utc: 160
            }
        );
        for domain in [
            "other.test",
            "unknown.test",
            "sub.remote.test",
            "notremote.test",
            "remote.test.example",
        ] {
            assert_eq!(
                policy.authorize(Request { domain, ..REQUEST }, 100),
                Err(Denial::NotAllowed)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_malformed_domains_in_rules_and_requests() -> Result<(), Denial> {
        let policy = guard(&[BUSY])?;
        let long_label = format!("{}.test", "a".repeat(64));
        for domain in [
            "",
            ".",
            "test",
            ".test",
            "a..test",
            "remote.test.",
            "*.test",
            "Remote.test",
            " remote.test",
            "remote.test\n",
            "remote.test\0",
            "a_b.test",
            "-a.test",
            "a-.test",
            "a@remote.test",
            "remote.test:443",
            "remote.test/path",
            "xn--a.test",
            "r\u{e9}mote.test",
            "192.0.2.1",
            "a.0xff",
            &long_label,
        ] {
            assert_eq!(
                guard(&[BUSY, Rule { domain, ..DISCOVER }]).err(),
                Some(Denial::InvalidDomain)
            );
            assert_eq!(
                policy.authorize(Request { domain, ..REQUEST }, 100),
                Err(Denial::InvalidDomain)
            );
        }
        Ok(())
    }

    #[test]
    fn capacity_is_inclusive_and_never_truncates_rules() -> Result<(), Denial> {
        let domains: Vec<_> = (0..MAX_RULES).map(|i| format!("d{i}.test")).collect();
        let mut rules: Vec<_> = domains
            .iter()
            .map(|domain| Rule { domain, ..BUSY })
            .collect();
        let policy = guard(&rules)?;
        let last = format!("d{}.test", MAX_RULES - 1);
        let request = Request {
            domain: &last,
            ..REQUEST
        };
        assert_eq!(policy.authorize(request, 100)?.hop_count, 1);
        rules.push(BUSY);
        assert_eq!(guard(&rules).err(), Some(Denial::InvalidPolicy));
        Ok(())
    }

    #[test]
    fn empty_or_ambiguous_snapshots_are_unusable() {
        assert_eq!(guard(&[]).err(), Some(Denial::InvalidPolicy));
        let conflict = Rule {
            ttl_seconds: 1,
            ..BUSY
        };
        for rules in [[BUSY, BUSY], [BUSY, conflict], [conflict, BUSY]] {
            assert_eq!(guard(&rules).err(), Some(Denial::DuplicateRule));
        }
        for (tenant, epoch, hops) in [
            (0, EPOCH, 1),
            (-1, EPOCH, 1),
            (1, Generation(0), 1),
            (1, EPOCH, 0),
            (1, EPOCH, MAX_HOPS + 1),
            (1, EPOCH, usize::MAX),
        ] {
            assert_eq!(
                DelegationGuard::new(tenant, epoch, hops, &[BUSY]).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn requires_the_live_tenant_and_exact_epoch_even_before_expiry() -> Result<(), Denial> {
        let policy = guard(&[BUSY])?;
        for tenant_id in [-1, 0, 2] {
            assert_eq!(
                policy.authorize(
                    Request {
                        tenant_id,
                        ..REQUEST
                    },
                    101
                ),
                Err(Denial::WrongTenant)
            );
        }
        for live_revocation_epoch in [
            Generation(0),
            Generation(6),
            Generation(8),
            Generation(u64::MAX),
        ] {
            assert_eq!(
                policy.authorize(
                    Request {
                        live_revocation_epoch,
                        ..REQUEST
                    },
                    101
                ),
                Err(Denial::EpochMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn ttl_includes_issue_time_and_excludes_expiry() -> Result<(), Denial> {
        let policy = guard(&[BUSY, DISCOVER])?;
        for now in [i64::MIN, -1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(policy.authorize(REQUEST, now), Err(Denial::InvalidTime));
        }
        assert_eq!(
            policy.authorize(REQUEST, 100)?,
            policy.authorize(REQUEST, 129)?
        );
        for now in [130, 131, MAX_UNIX_SECONDS] {
            assert_eq!(policy.authorize(REQUEST, now), Err(Denial::Expired));
        }
        let discovery = Request {
            operation: Autodiscover,
            ..REQUEST
        };
        assert_eq!(policy.authorize(discovery, 130)?.expires_at_utc, 160);
        Ok(())
    }

    #[test]
    fn checks_time_bounds_without_clamping_or_wrapping() -> Result<(), Denial> {
        for (issued_at_utc, ttl_seconds) in [
            (-1, 1),
            (0, -1),
            (0, 0),
            (0, MAX_TTL_SECONDS + 1),
            (0, i64::MAX),
            (MAX_UNIX_SECONDS, 1),
            (i64::MAX, 1),
        ] {
            assert_eq!(
                guard(&[Rule {
                    issued_at_utc,
                    ttl_seconds,
                    ..BUSY
                }])
                .err(),
                Some(Denial::InvalidTime)
            );
        }
        for (issued_at_utc, ttl_seconds) in [
            (0, 1),
            (MAX_UNIX_SECONDS - MAX_TTL_SECONDS, MAX_TTL_SECONDS),
        ] {
            let policy = guard(&[Rule {
                issued_at_utc,
                ttl_seconds,
                ..BUSY
            }])?;
            assert_eq!(
                policy.authorize(REQUEST, issued_at_utc)?.expires_at_utc,
                issued_at_utc + ttl_seconds
            );
        }
        Ok(())
    }

    #[test]
    fn switching_operations_preserves_the_hop_budget_and_earliest_deadline() -> Result<(), Denial> {
        let policy = DelegationGuard::new(1, EPOCH, 2, &[BUSY, DISCOVER])?;
        let first = policy.authorize(REQUEST, 100)?;
        let next = Request {
            operation: Autodiscover,
            origin: Origin::Forwarded(first),
            ..REQUEST
        };
        let second = policy.authorize(next, 110)?;
        assert_eq!(
            second,
            Admission {
                hop_count: 2,
                expires_at_utc: 130
            }
        );
        assert_eq!(policy.authorize(next, 130), Err(Denial::Expired));
        let loopback = Request {
            origin: Origin::Forwarded(second),
            ..REQUEST
        };
        assert_eq!(policy.authorize(loopback, 110), Err(Denial::HopLimit));
        assert_eq!(
            policy.authorize(forwarded(1, 160), 110)?.expires_at_utc,
            130
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_forwarding_history_and_counter_overflow() -> Result<(), Denial> {
        let policy = guard(&[BUSY])?;
        assert_eq!(
            policy
                .authorize(forwarded(MAX_HOPS - 1, 130), 100)?
                .hop_count,
            MAX_HOPS
        );
        for hops in [0, MAX_HOPS, MAX_HOPS + 1, usize::MAX] {
            assert_eq!(
                policy.authorize(forwarded(hops, 130), 100),
                Err(Denial::HopLimit)
            );
        }
        for expiry in [i64::MIN, 0, 101 + MAX_TTL_SECONDS, i64::MAX] {
            assert_eq!(
                policy.authorize(forwarded(1, expiry), 100),
                Err(Denial::InvalidTime)
            );
        }
        Ok(())
    }

    #[test]
    fn decisions_are_repeatable_and_independent_of_rule_order() -> Result<(), Denial> {
        let a = guard(&[BUSY, DISCOVER])?;
        let b = guard(&[DISCOVER, BUSY])?;
        for now in [99, 100, 129, 130, 160] {
            for operation in [FreeBusy, Autodiscover] {
                let request = Request {
                    operation,
                    ..REQUEST
                };
                let result = a.authorize(request, now);
                assert_eq!(result, b.authorize(request, now));
                assert_eq!(result, a.authorize(request, now));
            }
        }
        Ok(())
    }
}
