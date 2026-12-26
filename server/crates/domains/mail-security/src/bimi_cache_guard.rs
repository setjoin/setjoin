//! In-memory BIMI indicators. Supply fresh authenticated DMARC evidence on
//! every lookup and use one monotonic clock. A hit applies to this message only.
//! The caller binds DNS records and transport observations to the requested
//! selector and domain. Only the exact SVG admitted by the VMC policy is kept.
#![forbid(unsafe_code)]

use crate::bimi_vmc_policy::{Denial, Dmarc, FetchPlan, Response, MAX_CACHE_TTL_SECS};
use std::collections::VecDeque;
use std::sync::{Arc, Weak};
use std::time::Duration;

// Independent budgets keep failed lookups from evicting approved logos.
// At the policy's 32 KiB SVG limit, approved bodies occupy at most 4 MiB.
pub const MAX_APPROVALS: usize = 128;
pub const MAX_NEGATIVES: usize = 64;
pub const MAX_PENDING: usize = 32;
pub const MAX_NEGATIVE_TTL_SECS: u32 = 300;
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheError {
    InvalidDomain,
    InvalidSelector,
    InvalidPolicyHash,
    DmarcRequired,
    ClockRegression,
    DeadlineOverflow,
    Busy,
    StaleMiss,
    Denied(Denial),
}

/// Display a logo only for `Approved`. Start a fetch only for `Miss`.
pub enum Lookup<'a> {
    Approved(&'a [u8]),
    /// An authoritative absence is still fresh.
    Negative,
    /// Another fetch for this key is in progress.
    Pending,
    Miss(Miss),
}

/// Single-use permission to fill one cache miss. Drop on transient failure.
/// Allocation identity prevents reuse after invalidation, even if the original
/// policy is restored or the result is sent to a different cache.
pub struct Miss(Arc<()>);

/// Responses to the plan for this miss. Supply the shortest remaining
/// freshness across DNS and both HTTPS responses at admission time.
pub struct Fetched<'a> {
    pub plan: FetchPlan<'a>,
    pub logo: Response<'a>,
    pub vmc: Response<'a>,
    pub ttl_secs: u32,
}

enum State {
    Pending(Weak<()>),
    Negative,
    Approved(Box<[u8]>),
}

struct Entry {
    domain: Box<str>,
    selector: Box<str>,
    dmarc_policy_hash: [u8; 32],
    policy: &'static str,
    expires_at: Duration,
    state: State,
}

#[derive(Default)]
pub struct BimiCache {
    entries: VecDeque<Entry>,
    last_now: Duration,
}

impl BimiCache {
    /// Hash the complete effective DMARC policy upstream. An all-zero digest
    /// denotes missing evidence. DNS names compare case-insensitively, with
    /// no parent-domain or default-selector fallback. Any loss of enforcement
    /// or policy change invalidates the entire domain before selector lookup.
    pub fn lookup(
        &mut self,
        now: Duration,
        domain: &str,
        selector: &str,
        dmarc: Dmarc<'_>,
        dmarc_policy_hash: [u8; 32],
    ) -> Result<Lookup<'_>, CacheError> {
        self.advance(now)?;
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        if !valid_domain(domain) {
            return Err(CacheError::InvalidDomain);
        }

        // Invalidate across all selectors before checking this selector.
        // A policy change must also cancel any outstanding fetches.
        let policy = match dmarc {
            Dmarc::Pass { policy, pct: 100 } if policy.eq_ignore_ascii_case("reject") => "reject",
            Dmarc::Pass { policy, pct: 100 } if policy.eq_ignore_ascii_case("quarantine") => {
                "quarantine"
            }
            _ => {
                self.invalidate(domain);
                return Err(CacheError::DmarcRequired);
            }
        };
        if dmarc_policy_hash == [0; 32] {
            self.invalidate(domain);
            return Err(CacheError::InvalidPolicyHash);
        }
        self.entries.retain(|e| {
            !e.domain.eq_ignore_ascii_case(domain)
                || (e.policy == policy && e.dmarc_policy_hash == dmarc_policy_hash)
        });
        if !valid_label(selector)
            || domain
                .len()
                .checked_add("._bimi.".len())
                .and_then(|n| n.checked_add(selector.len()))
                .is_none_or(|n| n > 253)
        {
            return Err(CacheError::InvalidSelector);
        }

        if let Some(at) = self.entries.iter().position(|e| {
            e.domain.eq_ignore_ascii_case(domain) && e.selector.eq_ignore_ascii_case(selector)
        }) {
            let entry = self.entries.get(at).ok_or(CacheError::StaleMiss)?;
            return Ok(match &entry.state {
                State::Approved(svg) => Lookup::Approved(svg),
                State::Negative => Lookup::Negative,
                State::Pending(_) => Lookup::Pending,
            });
        }

        if self
            .entries
            .iter()
            .filter(|e| matches!(e.state, State::Pending(_)))
            .count()
            >= MAX_PENDING
        {
            return Err(CacheError::Busy);
        }
        let expires_at = now
            .checked_add(FETCH_TIMEOUT)
            .ok_or(CacheError::DeadlineOverflow)?;
        let ticket = Arc::new(());
        self.entries.push_back(Entry {
            domain: domain.to_ascii_lowercase().into_boxed_str(),
            selector: selector.to_ascii_lowercase().into_boxed_str(),
            dmarc_policy_hash,
            policy,
            expires_at,
            state: State::Pending(Arc::downgrade(&ticket)),
        });
        Ok(Lookup::Miss(Miss(ticket)))
    }

    /// Purge a domain on an out-of-band policy or trust change.
    pub fn invalidate(&mut self, domain: &str) {
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        self.entries
            .retain(|e| !e.domain.eq_ignore_ascii_case(domain));
    }

    /// Verify the VMC for the miss's aligned domain, certificate and exact
    /// SVG. The verifier must follow FetchPlan::admit's trust contract and
    /// return remaining validity in seconds. Look up the result with fresh
    /// DMARC evidence before displaying it.
    pub fn admit(
        &mut self,
        now: Duration,
        miss: Miss,
        fetched: Fetched<'_>,
        verify_vmc: impl FnOnce(&str, &[u8], &[u8]) -> Option<u32>,
    ) -> Result<(), CacheError> {
        let mut entry = self.take_pending(now, miss)?;
        let ttl = fetched
            .plan
            .admit(
                fetched.logo,
                fetched.vmc,
                fetched.ttl_secs.min(MAX_CACHE_TTL_SECS),
                |vmc, svg| verify_vmc(&entry.domain, vmc, svg),
            )
            .map_err(CacheError::Denied)?;
        entry.expires_at = now.checked_add(ttl).ok_or(CacheError::DeadlineOverflow)?;
        entry.state = State::Approved(fetched.logo.body.into());
        self.store(entry, MAX_APPROVALS);
        Ok(())
    }

    /// Only for authoritative NXDOMAIN or NODATA at this exact BIMI name.
    /// Use the remaining negative DNS TTL. Zero forbids caching. Drop the
    /// miss instead on timeouts, ambiguous answers or verification errors.
    pub fn record_absence(
        &mut self,
        now: Duration,
        miss: Miss,
        ttl_secs: u32,
    ) -> Result<(), CacheError> {
        let mut entry = self.take_pending(now, miss)?;
        if ttl_secs == 0 {
            return Err(CacheError::Denied(Denial::InvalidTtl));
        }
        let ttl = Duration::from_secs(ttl_secs.min(MAX_NEGATIVE_TTL_SECS).into());
        entry.expires_at = now.checked_add(ttl).ok_or(CacheError::DeadlineOverflow)?;
        entry.state = State::Negative;
        self.store(entry, MAX_NEGATIVES);
        Ok(())
    }

    fn advance(&mut self, now: Duration) -> Result<(), CacheError> {
        if now < self.last_now {
            self.entries.clear();
            return Err(CacheError::ClockRegression);
        }
        self.last_now = now;
        self.entries.retain(|e| {
            now < e.expires_at
                && !matches!(&e.state, State::Pending(ticket) if ticket.strong_count() == 0)
        });
        Ok(())
    }

    fn take_pending(&mut self, now: Duration, miss: Miss) -> Result<Entry, CacheError> {
        self.advance(now)?;
        let ticket = Arc::downgrade(&miss.0);
        let at = self
            .entries
            .iter()
            .position(|e| matches!(&e.state, State::Pending(id) if id.ptr_eq(&ticket)))
            .ok_or(CacheError::StaleMiss)?;
        self.entries.remove(at).ok_or(CacheError::StaleMiss)
    }

    fn store(&mut self, entry: Entry, limit: usize) {
        let same_kind =
            |e: &Entry| std::mem::discriminant(&e.state) == std::mem::discriminant(&entry.state);
        if self.entries.iter().filter(|e| same_kind(e)).count() >= limit {
            if let Some(at) = self.entries.iter().position(same_kind) {
                self.entries.remove(at);
            }
        }
        self.entries.push_back(entry);
    }
}

fn valid_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(valid_label)
        && domain
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bimi_vmc_policy::{plan, Target};
    use std::net::{IpAddr, Ipv4Addr};

    const DOMAIN: &str = "example.org";
    const HASH: [u8; 32] = [7; 32];
    const REJECT: Dmarc<'static> = Dmarc::Pass {
        policy: "reject",
        pct: 100,
    };
    const QUARANTINE: Dmarc<'static> = Dmarc::Pass {
        policy: "Quarantine",
        pct: 100,
    };
    const ZERO: Duration = Duration::ZERO;
    const SVG: &[u8] = br#"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 8 8"><title>Brand</title><circle r="2"/></svg>"#;

    fn response(target: &Target<'static>, body: &'static [u8]) -> Response<'static> {
        Response {
            url: target.url,
            peer: target.connect_to,
            status: 200,
            redirects: 0,
            body,
        }
    }

    fn fetched(ttl_secs: u32) -> Fetched<'static> {
        const RECORD: &str = "v=BIMI1;l=https://example.org/brand.svg;a=https://example.org/vmc";
        const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let plan = plan(REJECT, &[RECORD], |_| &[IP]).unwrap();
        Fetched {
            logo: response(plan.logo(), SVG),
            vmc: response(plan.vmc(), b"certificate"),
            plan,
            ttl_secs,
        }
    }

    fn lookup<'a>(cache: &'a mut BimiCache, now: Duration, selector: &str) -> Lookup<'a> {
        cache.lookup(now, DOMAIN, selector, REJECT, HASH).unwrap()
    }

    fn miss(result: Lookup<'_>) -> Miss {
        let Lookup::Miss(ticket) = result else {
            panic!("expected a cache miss")
        };
        ticket
    }

    fn approve(cache: &mut BimiCache, ticket: Miss) {
        cache
            .admit(ZERO, ticket, fetched(600), |_, _, _| Some(600))
            .unwrap();
    }

    #[test]
    fn exact_dns_key_and_policy_changes_do_not_resurrect_old_approvals() {
        let mut cache = BimiCache::default();
        let ticket = miss(
            cache
                .lookup(ZERO, "EXAMPLE.org.", "Default", REJECT, HASH)
                .unwrap(),
        );
        cache
            .admit(ZERO, ticket, fetched(60), |domain, vmc, svg| {
                assert_eq!(domain, DOMAIN);
                assert_eq!(vmc, b"certificate");
                assert_eq!(svg, SVG);
                Some(30)
            })
            .unwrap();
        assert!(matches!(
            lookup(&mut cache, ZERO, "default"),
            Lookup::Approved(SVG)
        ));
        assert!(matches!(lookup(&mut cache, ZERO, "other"), Lookup::Miss(_)));
        for domain in ["sub.example.org", "otherexample.org", "example.org.com"] {
            assert!(matches!(
                cache.lookup(ZERO, domain, "default", REJECT, HASH),
                Ok(Lookup::Miss(_))
            ));
        }
        assert!(matches!(
            cache.lookup(ZERO, DOMAIN, "default", REJECT, [8; 32]),
            Ok(Lookup::Miss(_))
        ));
        assert!(matches!(
            lookup(&mut cache, ZERO, "default"),
            Lookup::Miss(_)
        ));
    }

    #[test]
    fn downgrade_purges_all_selectors_and_cancels_pending_even_with_bad_selector() {
        for enforced in [REJECT, QUARANTINE] {
            let mut cache = BimiCache::default();
            let start = |cache: &mut BimiCache, name, selector| {
                miss(cache.lookup(ZERO, name, selector, enforced, HASH).unwrap())
            };
            for selector in ["default", "mail"] {
                let ticket = start(&mut cache, DOMAIN, selector);
                approve(&mut cache, ticket);
            }
            let absent = start(&mut cache, DOMAIN, "absent");
            cache.record_absence(ZERO, absent, 60).unwrap();
            let pending = start(&mut cache, DOMAIN, "pending");
            let other = start(&mut cache, "sub.example.org", "default");
            approve(&mut cache, other);

            let none = Dmarc::Pass {
                policy: "none",
                pct: 100,
            };
            assert!(matches!(
                cache.lookup(ZERO, "Example.ORG", "", none, [0; 32]),
                Err(CacheError::DmarcRequired)
            ));
            for selector in ["default", "mail", "absent"] {
                drop(start(&mut cache, DOMAIN, selector));
            }
            let fresh = start(&mut cache, DOMAIN, "pending");
            assert_eq!(
                cache.admit(ZERO, pending, fetched(60), |_, _, _| unreachable!()),
                Err(CacheError::StaleMiss)
            );
            approve(&mut cache, fresh);
            assert!(matches!(
                cache.lookup(ZERO, "sub.example.org", "default", enforced, HASH),
                Ok(Lookup::Approved(SVG))
            ));
        }
    }

    #[test]
    fn enforcement_change_and_explicit_invalidation_revoke_outstanding_work() {
        let mut cache = BimiCache::default();
        let ticket = miss(lookup(&mut cache, ZERO, "a"));
        approve(&mut cache, ticket);
        let old = miss(lookup(&mut cache, ZERO, "b"));
        // Even an incorrectly reused digest cannot conceal a policy change.
        let fresh = miss(cache.lookup(ZERO, DOMAIN, "a", QUARANTINE, HASH).unwrap());
        assert_eq!(
            cache.record_absence(ZERO, old, 60),
            Err(CacheError::StaleMiss)
        );
        cache.invalidate("EXAMPLE.ORG.");
        assert_eq!(
            cache.record_absence(ZERO, fresh, 60),
            Err(CacheError::StaleMiss)
        );
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn missing_or_partial_evidence_never_serves_or_preserves_a_hit() {
        for (dmarc, hash) in [
            (Dmarc::Unconfirmed, HASH),
            (
                Dmarc::Pass {
                    policy: "reject",
                    pct: 99,
                },
                HASH,
            ),
            (
                Dmarc::Pass {
                    policy: "reject ",
                    pct: 100,
                },
                HASH,
            ),
            (REJECT, [0; 32]),
        ] {
            let mut cache = BimiCache::default();
            let ticket = miss(lookup(&mut cache, ZERO, "a"));
            approve(&mut cache, ticket);
            assert!(cache.lookup(ZERO, DOMAIN, "a", dmarc, hash).is_err());
            assert!(matches!(lookup(&mut cache, ZERO, "a"), Lookup::Miss(_)));
        }
    }

    #[test]
    fn absolute_deadline_uses_shortest_of_freshness_vmc_and_policy_cap() {
        for (ttl, validity, lifetime) in [
            (1, 600, 1),
            (600, 2, 2),
            (u32::MAX, u32::MAX, MAX_CACHE_TTL_SECS),
        ] {
            let mut cache = BimiCache::default();
            let ticket = miss(lookup(&mut cache, ZERO, "a"));
            let now = Duration::from_secs(10);
            cache
                .admit(now, ticket, fetched(ttl), |_, _, _| Some(validity))
                .unwrap();
            let deadline = now + Duration::from_secs(lifetime.into());
            assert!(matches!(
                lookup(&mut cache, deadline - Duration::from_nanos(1), "a"),
                Lookup::Approved(SVG)
            ));
            assert!(matches!(lookup(&mut cache, deadline, "a"), Lookup::Miss(_)));
        }
    }

    #[test]
    fn failed_admission_never_caches_a_logo_or_suppresses_a_retry() {
        let mut cache = BimiCache::default();
        for (ttl, body, validity, denial) in [
            (0, SVG, Some(1), Denial::InvalidTtl),
            (60, b"<script/>", Some(1), Denial::InvalidSvg),
            (60, SVG, None, Denial::InvalidVmc),
            (60, SVG, Some(0), Denial::InvalidVmc),
        ] {
            let ticket = miss(lookup(&mut cache, ZERO, "a"));
            let mut result = fetched(ttl);
            result.logo.body = body;
            assert_eq!(
                cache.admit(ZERO, ticket, result, |_, _, _| validity),
                Err(CacheError::Denied(denial))
            );
        }
        assert!(matches!(lookup(&mut cache, ZERO, "a"), Lookup::Miss(_)));
    }

    #[test]
    fn authoritative_absence_is_short_exact_and_non_sliding() {
        for (ttl, lifetime) in [(1, 1), (u32::MAX, MAX_NEGATIVE_TTL_SECS)] {
            let mut cache = BimiCache::default();
            let ticket = miss(lookup(&mut cache, ZERO, "a"));
            cache.record_absence(ZERO, ticket, ttl).unwrap();
            assert!(matches!(lookup(&mut cache, ZERO, "b"), Lookup::Miss(_)));
            let deadline = Duration::from_secs(lifetime.into());
            assert!(matches!(
                lookup(&mut cache, deadline - Duration::from_nanos(1), "a"),
                Lookup::Negative
            ));
            let retry = miss(lookup(&mut cache, deadline, "a"));
            assert_eq!(
                cache.record_absence(deadline, retry, 0),
                Err(CacheError::Denied(Denial::InvalidTtl))
            );
            let fresh = miss(lookup(&mut cache, deadline, "a"));
            cache.record_absence(deadline, fresh, 60).unwrap();
            assert!(matches!(
                cache.lookup(deadline, DOMAIN, "a", REJECT, [2; 32]),
                Ok(Lookup::Miss(_))
            ));
        }
    }

    #[test]
    fn pending_is_single_use_local_and_time_limited() {
        let mut cache = BimiCache::default();
        let ticket = miss(lookup(&mut cache, ZERO, "a"));
        assert!(matches!(lookup(&mut cache, ZERO, "a"), Lookup::Pending));
        drop(ticket);
        let abandoned = miss(lookup(&mut cache, ZERO, "a"));
        let mut other = BimiCache::default();
        let foreign = miss(lookup(&mut other, ZERO, "a"));
        assert_eq!(
            cache.record_absence(ZERO, foreign, 60),
            Err(CacheError::StaleMiss)
        );
        let retry = miss(lookup(&mut cache, FETCH_TIMEOUT, "a"));
        assert_eq!(
            cache.record_absence(FETCH_TIMEOUT, abandoned, 60),
            Err(CacheError::StaleMiss)
        );
        cache.record_absence(FETCH_TIMEOUT, retry, 60).unwrap();
    }

    #[test]
    fn malformed_or_oversized_keys_never_allocate_entries() {
        let mut cache = BimiCache::default();
        for domain in [
            "",
            "localhost",
            "a..org",
            "a.org..",
            "-a.org",
            "a-.org",
            "a.org\n",
            "192.0.2.1",
            "é.org",
            &"a".repeat(254),
        ] {
            assert!(matches!(
                cache.lookup(ZERO, domain, "a", REJECT, HASH),
                Err(CacheError::InvalidDomain)
            ));
        }
        for selector in ["", ".", "a.b", "-a", "a-", "a\0", "_bimi", &"x".repeat(64)] {
            assert!(matches!(
                cache.lookup(ZERO, DOMAIN, selector, REJECT, HASH),
                Err(CacheError::InvalidSelector)
            ));
        }
        let label = "x".repeat(63);
        let long = format!("{label}.{label}.{label}.org");
        assert!(matches!(
            cache.lookup(ZERO, &long, &"s".repeat(63), REJECT, HASH),
            Err(CacheError::InvalidSelector)
        ));
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn regression_clears_evidence_and_deadlines_never_wrap() {
        let mut cache = BimiCache::default();
        let ticket = miss(lookup(&mut cache, ZERO, "a"));
        approve(&mut cache, ticket);
        let later = Duration::from_secs(1);
        assert!(matches!(
            lookup(&mut cache, later, "a"),
            Lookup::Approved(_)
        ));
        assert!(matches!(
            cache.lookup(ZERO, DOMAIN, "a", REJECT, HASH),
            Err(CacheError::ClockRegression)
        ));
        assert!(matches!(lookup(&mut cache, later, "a"), Lookup::Miss(_)));
        let near_max = Duration::MAX - FETCH_TIMEOUT;
        let ticket = miss(lookup(&mut cache, near_max, "a"));
        assert_eq!(
            cache.admit(near_max, ticket, fetched(61), |_, _, _| Some(61)),
            Err(CacheError::DeadlineOverflow)
        );
        let ticket = miss(lookup(&mut cache, near_max, "a"));
        assert_eq!(
            cache.record_absence(near_max, ticket, 61),
            Err(CacheError::DeadlineOverflow)
        );
        assert!(matches!(
            cache.lookup(Duration::MAX, DOMAIN, "a", REJECT, HASH),
            Err(CacheError::DeadlineOverflow)
        ));
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn separate_budgets_evict_oldest_and_bound_outstanding_work() {
        let mut cache = BimiCache::default();
        for n in 0..=MAX_APPROVALS {
            let ticket = miss(lookup(&mut cache, ZERO, &format!("p{n}")));
            approve(&mut cache, ticket);
        }
        for n in 0..=MAX_NEGATIVES {
            let ticket = miss(lookup(&mut cache, ZERO, &format!("n{n}")));
            cache.record_absence(ZERO, ticket, 60).unwrap();
        }
        assert!(matches!(lookup(&mut cache, ZERO, "p0"), Lookup::Miss(_)));
        assert!(matches!(lookup(&mut cache, ZERO, "n0"), Lookup::Miss(_)));
        let requests: Vec<_> = (0..MAX_PENDING)
            .map(|n| miss(lookup(&mut cache, ZERO, &format!("m{n}"))))
            .collect();
        assert!(matches!(
            cache.lookup(ZERO, DOMAIN, "extra", REJECT, HASH),
            Err(CacheError::Busy)
        ));
        assert_eq!(
            cache.entries.len(),
            MAX_APPROVALS + MAX_NEGATIVES + MAX_PENDING
        );
        assert!(matches!(
            lookup(&mut cache, ZERO, "p1"),
            Lookup::Approved(SVG)
        ));
        assert!(matches!(lookup(&mut cache, ZERO, "n1"), Lookup::Negative));
        drop(requests);
        assert!(matches!(lookup(&mut cache, ZERO, "extra"), Lookup::Miss(_)));
    }
}
