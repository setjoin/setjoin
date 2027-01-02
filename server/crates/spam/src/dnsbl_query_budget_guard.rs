//! One guard per verified tenant delivery, shared across providers, retries,
//! and both record types. Supply binding, status, policy and zones from the
//! receiving service, never from mail. Do not restart a budget after denial.
//!
//! Submit exactly one absolute question to a trusted resolver per admission.
//! Bound the wire reader separately, disable search paths and implicit retries,
//! and pass the complete matching RRset and its remaining TTL to finish.
//! Validate borrowed records in place. No answer buffer is allocated here.
//! Errors (including missing or truncated data) are never clean verdicts.
#![forbid(unsafe_code)]

use setjoin_mime::header_folding_abuse_guard::validate_unfolded_value;
use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr},
    sync::{Mutex, MutexGuard},
};

const MAX_NAME_BYTES: usize = 253;
pub const MAX_RECORDS: usize = 64;

/// Inclusive hard ceilings. A records cost four octets each. TXT costs the
/// total decoded UTF-8 octets across all records, including duplicates.
pub const LIMITS: Policy = Policy {
    max_queries: 64,
    max_concurrent: 8,
    max_txt_bytes: 4096,
    max_a_bytes: 4 * MAX_RECORDS,
    max_ttl_seconds: 86_400,
};

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_queries: usize,
    pub max_concurrent: usize,
    pub max_txt_bytes: usize,
    pub max_a_bytes: usize,
    pub max_ttl_seconds: i64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_queries).contains(&self.max_queries)
            || !(1..=ceiling.max_concurrent).contains(&self.max_concurrent)
            || self.max_concurrent > self.max_queries
            || !(1..=ceiling.max_txt_bytes).contains(&self.max_txt_bytes)
            || !(4..=ceiling.max_a_bytes).contains(&self.max_a_bytes)
            || !(1..=ceiling.max_ttl_seconds).contains(&self.max_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Server-issued delivery identity, independent of the Message-ID header.
    pub message_id: [u8; 16],
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub policy: Policy,
    pub blocklisted: bool,
    pub rate_banned: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Blocklisted,
    RateBanned,
    InvalidPolicy,
    InvalidClock,
    QueryLimit,
    ConcurrentLimit,
    InvalidName,
    InvalidIp,
    UnsafeIp,
    InvalidAnswer,
    AnswerTooLarge,
    InvalidTtl,
    Capacity,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordType {
    A,
    Txt,
}

#[derive(Clone, Copy)]
pub enum Target<'a> {
    /// Bare IP literal, without brackets, zone identifier or port.
    Dnsbl(&'a str),
    /// Original ASCII host spelling, before URL normalization. International
    /// names and A-labels are outside this guard's accepted subset.
    Uribl(&'a str),
}

pub struct Query<'a> {
    pub target: Target<'a>,
    /// Configured provider suffix without the root dot.
    pub zone: &'a str,
    pub kind: RecordType,
}

pub enum Answer<'a> {
    /// DNSBL return codes may themselves be loopback addresses.
    A(&'a [Ipv4Addr]),
    /// Each entry is one complete record with its character strings joined.
    Txt(&'a [&'a str]),
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Receipt {
    pub bytes: usize,
    /// Exclusive Unix timestamp. This does not authorize reuse after a ban.
    pub expires_at: i64,
}

/// Construct in the host owning the workspace url dependency. Both the
/// original label checks and the special-host parser must accept a domain.
#[macro_export]
macro_rules! dnsbl_query_budget_guard {
    ($binding:expr, $ceiling:expr $(,)?) => {
        $crate::dnsbl_query_budget_guard::DnsblQueryBudgetGuard::with_parser(
            $binding,
            $ceiling,
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
        )
    };
}

#[derive(Default)]
struct State {
    terminal: Option<Denial>,
    last_now: i64,
    issued: usize,
    active: usize,
}

pub struct DnsblQueryBudgetGuard {
    binding: Binding,
    ceiling: Policy,
    is_domain: fn(&str) -> bool,
    state: Mutex<State>,
}

/// One outstanding question. Cancellation releases only the concurrent slot.
/// No name or answer data is retained in the handle or the guard.
#[must_use = "hold until completion or cancellation of this lookup"]
pub struct Lookup<'a> {
    guard: &'a DnsblQueryBudgetGuard,
    policy: Policy,
    kind: RecordType,
}

impl DnsblQueryBudgetGuard {
    /// Constructor hook for the host macro. The parser must be a pure
    /// domain check and reject IP literals and unexpected normalization.
    #[doc(hidden)]
    pub fn with_parser(
        binding: Binding,
        ceiling: Policy,
        is_domain: fn(&str) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.message_id == [0; 16] {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(LIMITS)?;
        Ok(Self {
            binding,
            ceiling,
            is_domain,
            state: Mutex::default(),
        })
    }

    /// Record trusted evidence even outside a lookup. No valid policy or
    /// clock is required. The first terminal reason wins for this delivery.
    pub fn observe(&self, live: Live) -> Result<(), Denial> {
        self.observed(live).map(drop)
    }

    // Keep observation and admission under the same lock.
    fn observed(&self, live: Live) -> Result<MutexGuard<'_, State>, Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let mut state = self.state.lock().map_err(|_| Denial::Unavailable)?;
        if let Some(reason) = state.terminal {
            return Err(reason);
        }
        let reason = if live.blocklisted {
            Denial::Blocklisted
        } else if live.rate_banned {
            Denial::RateBanned
        } else {
            return Ok(state);
        };
        state.terminal = Some(reason);
        Err(reason)
    }

    fn check(&self, live: Live, now: i64) -> Result<MutexGuard<'_, State>, Denial> {
        let state = self.observed(live)?;
        live.policy.validate(self.ceiling)?;
        if now < 0 || now < state.last_now {
            return Err(Denial::InvalidClock);
        }
        Ok(state)
    }

    /// Charge before dispatch, including duplicates, cancellations and failures.
    /// Only the resolver callback sees the absolute name. It runs unlocked.
    pub fn begin(
        &self,
        live: Live,
        now: i64,
        query: Query<'_>,
        dispatch: impl FnOnce(&str, RecordType),
    ) -> Result<Lookup<'_>, Denial> {
        let mut state = self.check(live, now)?;
        now.checked_add(live.policy.max_ttl_seconds)
            .ok_or(Denial::InvalidClock)?;
        let issued = state
            .issued
            .checked_add(1)
            .filter(|&n| n <= live.policy.max_queries)
            .ok_or(Denial::QueryLimit)?;
        let active = state
            .active
            .checked_add(1)
            .filter(|&n| n <= live.policy.max_concurrent)
            .ok_or(Denial::ConcurrentLimit)?;
        let name = question(&query, self.is_domain)?;
        state.issued = issued;
        state.active = active;
        state.last_now = now;
        drop(state);

        let lookup = Lookup {
            guard: self,
            policy: live.policy,
            kind: query.kind,
        };
        dispatch(&name, query.kind);
        Ok(lookup)
    }
}

impl Lookup<'_> {
    /// Consume exactly one admission. Both the original and live limits
    /// apply so neither a policy change nor a retry can widen a lookup.
    pub fn finish(
        self,
        live: Live,
        now: i64,
        ttl_seconds: i64,
        answer: Answer<'_>,
    ) -> Result<Receipt, Denial> {
        let mut state = self.guard.check(live, now)?;
        if !(1..=self.policy.max_ttl_seconds).contains(&ttl_seconds)
            || ttl_seconds > live.policy.max_ttl_seconds
        {
            return Err(Denial::InvalidTtl);
        }
        let expires_at = now.checked_add(ttl_seconds).ok_or(Denial::InvalidClock)?;
        let bytes = match (self.kind, answer) {
            (RecordType::A, Answer::A(records)) if !records.is_empty() => records
                .len()
                .checked_mul(4)
                .filter(|&n| n <= self.policy.max_a_bytes && n <= live.policy.max_a_bytes)
                .ok_or(Denial::AnswerTooLarge)?,
            (RecordType::Txt, Answer::Txt(records)) if !records.is_empty() => {
                if records.len() > MAX_RECORDS {
                    return Err(Denial::AnswerTooLarge);
                }
                let mut total = 0usize;
                for record in records {
                    total = total
                        .checked_add(record.len())
                        .filter(|&n| {
                            n <= self.policy.max_txt_bytes && n <= live.policy.max_txt_bytes
                        })
                        .ok_or(Denial::AnswerTooLarge)?;
                    if record.is_empty()
                        || record.contains('\t')
                        || validate_unfolded_value(record).is_err()
                    {
                        return Err(Denial::InvalidAnswer);
                    }
                }
                total
            }
            _ => return Err(Denial::InvalidAnswer),
        };
        state.last_now = now;
        Ok(Receipt { bytes, expires_at })
    }
}

impl Drop for Lookup<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.guard.state.lock() {
            if let Some(active) = state.active.checked_sub(1) {
                state.active = active;
            }
        }
    }
}

fn domain(name: &str, is_domain: fn(&str) -> bool) -> Result<(), Denial> {
    if name.len() > MAX_NAME_BYTES {
        return Err(Denial::InvalidName);
    }
    let (_, tld) = name.rsplit_once('.').ok_or(Denial::InvalidName)?;
    if tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || [
            "localhost",
            "local",
            "internal",
            "localdomain",
            "lan",
            "home",
            "arpa",
            "onion",
            "invalid",
            "alt",
        ]
        .iter()
        .any(|suffix| tld.eq_ignore_ascii_case(suffix))
    {
        return Err(Denial::InvalidName);
    }
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || label
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
            || label.eq_ignore_ascii_case("localhost")
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Denial::InvalidName);
        }
    }
    if !is_domain(name) {
        return Err(Denial::InvalidName);
    }
    Ok(())
}

fn question(query: &Query<'_>, is_domain: fn(&str) -> bool) -> Result<String, Denial> {
    domain(query.zone, is_domain)?;
    // The root dot is included for the resolver. Both possible IP reversals
    // fit in 64 bytes including the separator before the zone.
    let mut name = String::new();
    name.try_reserve_exact(MAX_NAME_BYTES + 1)
        .map_err(|_| Denial::Capacity)?;
    match query.target {
        Target::Dnsbl(raw) => {
            if raw.len() > 45 {
                return Err(Denial::InvalidIp);
            }
            // std rejects abbreviated, integer, octal and hex IPv4 forms,
            // including malformed dotted tails embedded in IPv6.
            let ip = raw
                .parse::<IpAddr>()
                .map_err(|_| Denial::InvalidIp)?
                .to_canonical();
            if !public_address(ip) {
                return Err(Denial::UnsafeIp);
            }
            match ip {
                IpAddr::V4(ip) => {
                    for byte in ip.octets().into_iter().rev() {
                        write!(name, "{byte}.").map_err(|_| Denial::Capacity)?;
                    }
                }
                IpAddr::V6(ip) => {
                    for byte in ip.octets().into_iter().rev() {
                        write!(name, "{:x}.{:x}.", byte & 15, byte >> 4)
                            .map_err(|_| Denial::Capacity)?;
                    }
                }
            }
        }
        Target::Uribl(host) => {
            domain(host, is_domain)?;
            name.push_str(host);
            name.push('.');
        }
    }
    if name
        .len()
        .checked_add(query.zone.len())
        .is_none_or(|n| n > MAX_NAME_BYTES)
    {
        return Err(Denial::InvalidName);
    }
    name.push_str(query.zone);
    name.push('.');
    name.make_ascii_lowercase();
    Ok(name)
}

// Keep the same special-use, transition and metadata exclusions as the
// spam URL shortener guard. Input has already passed through to_canonical.
fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && !matches!(
                    ip.octets(),
                    [0 | 240..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use RecordType::{Txt, A};
    use Target::{Dnsbl, Uribl};

    const BINDING: Binding = Binding {
        tenant_id: 7,
        message_id: [1; 16],
    };
    const POLICY: Policy = Policy {
        max_queries: 3,
        max_concurrent: 2,
        max_txt_bytes: 8,
        max_a_bytes: 8,
        max_ttl_seconds: 60,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        policy: POLICY,
        blocklisted: false,
        rate_banned: false,
    };

    // The host supplies url::Host. Accept only the reserved test suffix here.
    fn guard() -> Result<DnsblQueryBudgetGuard, Denial> {
        DnsblQueryBudgetGuard::with_parser(BINDING, POLICY, |s| {
            s.rsplit_once('.')
                .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("test"))
        })
    }

    fn query(kind: RecordType) -> Query<'static> {
        Query {
            target: Dnsbl("8.8.4.4"),
            zone: "Bl.TEST",
            kind,
        }
    }

    fn start(
        g: &DnsblQueryBudgetGuard,
        live: Live,
        now: i64,
        kind: RecordType,
    ) -> Result<Lookup<'_>, Denial> {
        g.begin(live, now, query(kind), |_, _| {})
    }

    #[test]
    fn canonical_questions_visible_only_on_dispatch() -> Result<(), Denial> {
        let g = guard()?;
        for ip in ["8.8.4.4", "::ffff:8.8.4.4", "::ffff:808:404"] {
            let mut called = false;
            let q = Query {
                target: Dnsbl(ip),
                ..query(A)
            };
            let lookup = g.begin(LIVE, 0, q, |name, kind| {
                assert_eq!(name, "4.4.8.8.bl.test.");
                assert_eq!(kind, A);
                called = true;
            })?;
            assert!(called);
            drop(lookup);
        }
        let g = guard()?;
        for (target, expected) in [
            (
                Dnsbl("2606:4700:4700:1234:5678:90ab:cdef:0123"),
                "3.2.1.0.f.e.d.c.b.a.0.9.8.7.6.5.4.3.2.1.0.0.7.4.0.0.7.4.6.0.6.2.bl.test.",
            ),
            (Uribl("A-b.Example.TEST"), "a-b.example.test.bl.test."),
        ] {
            let q = Query {
                target,
                ..query(Txt)
            };
            assert_eq!(question(&q, g.is_domain)?, expected);
        }
        Ok(())
    }

    #[test]
    fn special_use_and_mapped_ips_never_reach_the_resolver() -> Result<(), Denial> {
        let g = guard()?;
        for ip in [
            "0.0.0.0",
            "0.2.3.4",
            "10.0.0.1",
            "127.0.0.2",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            for raw in [ip.to_owned(), format!("::ffff:{ip}")] {
                let q = Query {
                    target: Dnsbl(&raw),
                    ..query(A)
                };
                assert_eq!(g.begin(LIVE, 99, q, |_, _| panic!()).err(), Some(UnsafeIp));
            }
        }
        for ip in [
            "::",
            "::1",
            "::ffff:7f00:1",
            "::8.8.4.4",
            "fe80::2",
            "fc00::1",
            "fd00:ec2::254",
            "ff02::1",
            "64:ff9b::1",
            "2002::1",
            "2001:db8::1",
        ] {
            let q = Query {
                target: Dnsbl(ip),
                ..query(A)
            };
            assert_eq!(g.begin(LIVE, 99, q, |_, _| panic!()).err(), Some(UnsafeIp));
        }
        drop(start(&g, LIVE, 0, A)?);
        Ok(())
    }

    #[test]
    fn no_legacy_literal_or_normalization_escape() -> Result<(), Denial> {
        let g = guard()?;
        for raw in [
            "008.8.4.4",
            "8.8.4",
            "8.8.4.4.",
            "8.8.4.0x04",
            "0x08080404",
            "134743044",
            "8.08.4.4",
            "+8.8.4.4",
            "::ffff:008.8.4.4",
            "[::1]",
            "fe80::1%1",
            "8.8.4.4:53",
            " 8.8.4.4",
        ] {
            for target in [Dnsbl(raw), Uribl(raw)] {
                assert!(question(&Query { target, ..query(A) }, |_| true).is_err());
            }
        }
        for raw in [
            "",
            "localhost",
            "x.local",
            "metadata.google.internal",
            "8.8.4.4",
            "a..test",
            ".test",
            "a.test.",
            "a-.test",
            "-b.test",
            "a_b.test",
            "a%2eb.test",
            "xn--abc.test",
            "a.test:53",
            "x@a.test",
            "a.com",
            &format!("{}.test", "a".repeat(64)),
            &"x".repeat(4096),
        ] {
            for q in [
                Query {
                    target: Uribl(raw),
                    ..query(A)
                },
                Query {
                    zone: raw,
                    ..query(A)
                },
            ] {
                assert_eq!(
                    g.begin(LIVE, 1, q, |_, _| panic!()).err(),
                    Some(InvalidName)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn non_dns_names_never_dispatch_or_charge() -> Result<(), Denial> {
        let g = DnsblQueryBudgetGuard::with_parser(BINDING, POLICY, |_| true)?;
        for name in ["bl.OnIoN", "bl.INVALID", "bl.alt"] {
            for q in [
                Query {
                    zone: name,
                    ..query(A)
                },
                Query {
                    target: Uribl(name),
                    ..query(A)
                },
            ] {
                let mut dispatched = false;
                let result = g.begin(LIVE, 1, q, |_, _| dispatched = true);
                assert_eq!(result.err(), Some(InvalidName));
                assert!(!dispatched);
            }
        }
        for _ in 0..POLICY.max_queries {
            drop(start(&g, LIVE, 0, A)?);
        }
        Ok(())
    }

    #[test]
    fn combined_dns_wire_limit_includes_zone_and_root() -> Result<(), Denial> {
        let g = guard()?;
        // 245 host octets + ".bl.test" + final root dot.
        let prefix = format!("{}.", "a".repeat(63)).repeat(3);
        let host = format!("{prefix}{}.test", "b".repeat(48));
        let q = Query {
            target: Uribl(&host),
            ..query(A)
        };
        assert_eq!(question(&q, g.is_domain)?.len(), 254);
        let q = Query {
            zone: "bll.test",
            ..q
        };
        assert_eq!(question(&q, g.is_domain), Err(InvalidName));
        Ok(())
    }

    #[test]
    fn policy_bounds_and_live_ceiling_are_strict() -> Result<(), Denial> {
        let new = |p| DnsblQueryBudgetGuard::with_parser(BINDING, p, |_| true);
        assert!(new(LIMITS).is_ok());
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                message_id: [0; 16],
                ..BINDING
            },
        ] {
            assert_eq!(
                DnsblQueryBudgetGuard::with_parser(binding, POLICY, |_| true).err(),
                Some(InvalidBinding)
            );
        }
        for p in [
            Policy {
                max_queries: 0,
                ..POLICY
            },
            Policy {
                max_queries: LIMITS.max_queries + 1,
                ..POLICY
            },
            Policy {
                max_concurrent: 0,
                ..POLICY
            },
            Policy {
                max_concurrent: LIMITS.max_concurrent + 1,
                ..LIMITS
            },
            Policy {
                max_concurrent: POLICY.max_queries + 1,
                ..POLICY
            },
            Policy {
                max_txt_bytes: 0,
                ..POLICY
            },
            Policy {
                max_txt_bytes: usize::MAX,
                ..POLICY
            },
            Policy {
                max_a_bytes: 3,
                ..POLICY
            },
            Policy {
                max_a_bytes: LIMITS.max_a_bytes + 1,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: LIMITS.max_ttl_seconds + 1,
                ..POLICY
            },
        ] {
            assert_eq!(new(p).err(), Some(InvalidPolicy));
        }
        let g = guard()?;
        let bad = Live {
            policy: LIMITS,
            ..LIVE
        };
        assert_eq!(start(&g, bad, 500, A).err(), Some(InvalidPolicy));
        let lookup = start(&g, LIVE, 5, A)?;
        assert_eq!(
            lookup.finish(bad, 500, 1, Answer::A(&[])),
            Err(InvalidPolicy)
        );
        drop(start(&g, LIVE, 5, A)?);
        Ok(())
    }

    #[test]
    fn duplicate_retry_failure_and_cancellation_share_one_budget() -> Result<(), Denial> {
        let g = guard()?;
        let first = start(&g, LIVE, 0, A)?;
        let second = start(&g, LIVE, 1, Txt)?;
        assert_eq!(start(&g, LIVE, 1, A).err(), Some(ConcurrentLimit));
        drop(first);
        let third = start(&g, LIVE, 1, A)?;
        assert_eq!(
            second.finish(LIVE, 2, 1, Answer::Txt(&[])),
            Err(InvalidAnswer)
        );
        drop(third);
        assert_eq!(start(&g, LIVE, 2, A).err(), Some(QueryLimit));
        Ok(())
    }

    #[test]
    fn parallel_admissions_cannot_oversubscribe_slots() -> Result<(), Denial> {
        let g = guard()?;
        let shared = &g;
        std::thread::scope(|scope| {
            let workers =
                [A, Txt, A, Txt].map(|kind| scope.spawn(move || start(shared, LIVE, 0, kind)));
            // Keep successes alive through all joins, regardless of scheduling.
            let results = workers.map(|worker| worker.join());
            let mut admitted = 0;
            for result in &results {
                match result {
                    Ok(Ok(_)) => admitted += 1,
                    Ok(Err(ConcurrentLimit)) => {}
                    _ => panic!("unexpected admission result"),
                }
            }
            assert_eq!(admitted, POLICY.max_concurrent);
        });
        drop(start(&g, LIVE, 0, A)?);
        assert_eq!(start(&g, LIVE, 0, A).err(), Some(QueryLimit));
        Ok(())
    }

    #[test]
    fn live_and_admitted_limits_both_apply_to_the_complete_rrset() -> Result<(), Denial> {
        let g = guard()?;
        let codes = [Ipv4Addr::LOCALHOST; 2];
        let receipt = start(&g, LIVE, 0, A)?.finish(LIVE, 1, 60, Answer::A(&codes))?;
        assert_eq!(
            receipt,
            Receipt {
                bytes: 8,
                expires_at: 61
            }
        );
        let txt = Answer::Txt(&["secret", "é"]);
        let receipt = start(&g, LIVE, 1, Txt)?.finish(LIVE, 1, 1, txt)?;
        assert_eq!(
            format!("{receipt:?}"),
            "Receipt { bytes: 8, expires_at: 2 }"
        );
        let tight = Live {
            policy: Policy {
                max_a_bytes: 7,
                max_txt_bytes: 7,
                max_ttl_seconds: 1,
                ..POLICY
            },
            ..LIVE
        };
        for (before, after) in [(LIVE, tight), (tight, LIVE)] {
            let g = guard()?;
            let a = start(&g, before, 1, A)?;
            assert_eq!(
                a.finish(after, 1, 1, Answer::A(&codes)),
                Err(AnswerTooLarge)
            );
            let t = start(&g, before, 1, Txt)?;
            assert_eq!(
                t.finish(after, 1, 1, Answer::Txt(&["secret", "é"])),
                Err(AnswerTooLarge)
            );
            let t = start(&g, before, 1, Txt)?;
            assert_eq!(t.finish(after, 1, 2, Answer::Txt(&["ok"])), Err(InvalidTtl));
        }
        Ok(())
    }

    #[test]
    fn malformed_mismatched_or_oversized_data_never_returns_a_receipt() -> Result<(), Denial> {
        for (kind, answer, error) in [
            (A, Answer::A(&[]), InvalidAnswer),
            (A, Answer::Txt(&["x"]), InvalidAnswer),
            (Txt, Answer::A(&[Ipv4Addr::LOCALHOST]), InvalidAnswer),
            (Txt, Answer::Txt(&["ok", ""]), InvalidAnswer),
            (Txt, Answer::Txt(&["x"; MAX_RECORDS + 1]), AnswerTooLarge),
            (Txt, Answer::Txt(&[&"x".repeat(8192)]), AnswerTooLarge),
            (A, Answer::A(&[Ipv4Addr::LOCALHOST; 3]), AnswerTooLarge),
        ] {
            let g = guard()?;
            let lookup = start(&g, LIVE, 0, kind)?;
            assert_eq!(lookup.finish(LIVE, 0, 1, answer), Err(error));
        }
        Ok(())
    }

    #[test]
    fn reject_controls_and_invisibles_in_every_text_field() -> Result<(), Denial> {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let g = guard()?;
            let value = format!("a{c}b");
            let host = format!("{value}.test");
            for q in [
                Query {
                    target: Dnsbl(&format!("8.8.4.4{c}")),
                    ..query(A)
                },
                Query {
                    target: Uribl(&host),
                    ..query(A)
                },
                Query {
                    zone: &host,
                    ..query(A)
                },
            ] {
                assert!(g.begin(LIVE, 0, q, |_, _| panic!()).is_err());
            }
            let lookup = start(&g, LIVE, 0, Txt)?;
            assert_eq!(
                lookup.finish(LIVE, 0, 1, Answer::Txt(&["ok", &value])),
                Err(InvalidAnswer)
            );
        }
        Ok(())
    }

    #[test]
    fn clock_and_ttl_boundaries_are_checked_before_commit() -> Result<(), Denial> {
        let g = guard()?;
        for now in [-1, i64::MAX] {
            assert_eq!(start(&g, LIVE, now, A).err(), Some(InvalidClock));
        }
        let txt = || Answer::Txt(&["ok"]);
        let first = start(&g, LIVE, 3, Txt)?;
        let second = start(&g, LIVE, 4, Txt)?;
        assert_eq!(first.finish(LIVE, 3, 1, txt()), Err(InvalidClock));
        assert_eq!(second.finish(LIVE, i64::MAX, 1, txt()), Err(InvalidClock));
        let third = start(&g, LIVE, 4, Txt)?;
        assert_eq!(
            third.finish(LIVE, i64::MAX - 60, 60, txt())?.expires_at,
            i64::MAX
        );
        assert_eq!(start(&g, LIVE, 4, A).err(), Some(InvalidClock));
        for ttl in [-1, 0, 61, i64::MAX] {
            let g = guard()?;
            let lookup = start(&g, LIVE, 0, Txt)?;
            assert_eq!(lookup.finish(LIVE, 1, ttl, txt()), Err(InvalidTtl));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_wins_even_with_bad_time_policy_or_answer() -> Result<(), Denial> {
        let banned = Live {
            rate_banned: true,
            policy: LIMITS,
            ..LIVE
        };
        let blocked = Live {
            blocklisted: true,
            ..banned
        };
        for (event, other, reason) in [
            (banned, blocked, RateBanned),
            (blocked, banned, Blocklisted),
        ] {
            let g = guard()?;
            let lookup = start(&g, LIVE, 0, A)?;
            assert_eq!(start(&g, event, -1, A).err(), Some(reason));
            assert_eq!(lookup.finish(LIVE, -1, 0, Answer::A(&[])), Err(reason));
            assert_eq!(g.observe(other), Err(reason));
            assert_eq!(start(&g, LIVE, 1, A).err(), Some(reason));

            let g = guard()?;
            let lookup = start(&g, LIVE, 0, A)?;
            assert_eq!(lookup.finish(event, -1, 0, Answer::A(&[])), Err(reason));
            assert_eq!(start(&g, LIVE, 0, A).err(), Some(reason));
        }
        Ok(())
    }

    #[test]
    fn binding_precedes_both_new_and_existing_latches() -> Result<(), Denial> {
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                message_id: [2; 16],
                ..BINDING
            },
        ] {
            let g = guard()?;
            let blocked = Live {
                blocklisted: true,
                ..LIVE
            };
            let foreign = Live { binding, ..blocked };
            assert_eq!(g.observe(foreign), Err(InvalidBinding));
            drop(start(&g, LIVE, 0, A)?);
            assert_eq!(g.observe(blocked), Err(Blocklisted));
            assert_eq!(start(&g, foreign, -1, A).err(), Some(InvalidBinding));
            assert_eq!(g.observe(LIVE), Err(Blocklisted));
        }
        Ok(())
    }
}
