//! ResolveRecipients admission for one tenant. Share across all connections,
//! serialize with device changes and feed committed terminal events to refresh.
//! The host owns provisioning, live directory and certificate permissions,
//! bounded decoding and restoring fences and rolling usage after a restart.
//! Only execute the admitted lookups within the authenticated owner's scope.
//! Check the complete response before delivery. Never refund misses or errors.
#![forbid(unsafe_code)]

pub use crate::eas_folder_sync_cap::Device;
use crate::exchange_mobile_policy::State;
use crate::remote_wipe_ledger::Binding;
use setjoin_http_wire::eas_sync::RemoteWipe;

pub const MAX_QUERIES: usize = 100;
pub const MAX_QUERY_BYTES: usize = 254;
pub const MAX_AMBIGUOUS_MATCHES: usize = 100;
pub const MAX_CERTIFICATES: usize = 100;
pub const MAX_DEVICE_LOOKUPS_PER_MINUTE: usize = 600;
pub const MAX_TENANT_LOOKUPS_PER_MINUTE: usize = 4096;
const MAX_FENCES: usize = 4096;
const WINDOW_SECONDS: i64 = 60;

/// Immutable tenant limits. Zero disables ambiguous results or certificates.
/// Query and rate limits must be positive. At least two searchable characters
/// are required even when a tenant would otherwise allow a shorter prefix.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_queries: usize,
    pub min_prefix_chars: usize,
    pub max_ambiguous_matches: usize,
    pub max_certificates: usize,
    pub device_lookups_per_minute: usize,
    pub tenant_lookups_per_minute: usize,
}

/// Supply every decoded To in order, including repeats. Resolve omitted
/// options before admission. Zero means no such results may be returned.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub queries: &'a [&'a str],
    pub max_ambiguous_matches: usize,
    pub max_certificates: usize,
}

/// Never reinterpret a mailbox as a prefix, or a prefix as a pattern.
pub enum Lookup<'a> {
    Prefix(&'a str),
    Mailbox(String),
}

#[must_use]
pub struct Plan<'a> {
    binding: Binding,
    lookups: Vec<Lookup<'a>>,
    max_ambiguous_matches: usize,
    max_certificates: usize,
}

/// One entry per To, including misses. A unique resolution has zero
/// ambiguous matches. Count every certificate, including repeats.
#[derive(Clone, Copy)]
pub struct Counts {
    pub ambiguous_matches: usize,
    pub certificates: usize,
}

impl Plan<'_> {
    pub fn lookups(&self) -> &[Lookup<'_>] {
        &self.lookups
    }

    /// Supply the admitting guard and fresh evidence immediately before
    /// delivery. Enforce MaxAmbiguousRecipients per To and MaxCertificates
    /// across the response. Apply the same bounds during lookup and encoding.
    pub fn check_response(
        self,
        guard: &mut Guard,
        device: Device,
        results: &[Counts],
    ) -> Result<(), Denial> {
        guard.refresh(self.binding, device)?;
        if results.len() != self.lookups.len() {
            return Err(Denial::InvalidResponse);
        }
        let mut remaining = self.max_certificates;
        for (lookup, result) in self.lookups.iter().zip(results) {
            if result.ambiguous_matches > self.max_ambiguous_matches
                || (matches!(lookup, Lookup::Mailbox(_)) && result.ambiguous_matches != 0)
            {
                return Err(Denial::TooManyMatches);
            }
            remaining = remaining
                .checked_sub(result.certificates)
                .ok_or(Denial::TooManyCertificates)?;
        }
        Ok(())
    }
}

/// Fixed audit codes contain no identities, query text, counts or results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    BindingMismatch,
    WipeFenced,
    Revoked,
    DeviceNotAllowed,
    InvalidClock,
    InvalidQuery,
    PrefixTooShort,
    TooManyQueries,
    TooManyMatches,
    TooManyCertificates,
    RateLimited,
    InvalidResponse,
    Capacity,
}

struct Charge {
    device_id: i64,
    expires_at: i64,
    queries: usize,
}

pub struct Guard {
    policy: Policy,
    last_seen: i64,
    charges: Vec<Charge>,
    fences: Vec<(Binding, Denial)>,
    sealed: bool,
}

impl Guard {
    pub fn new(policy: Policy) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_QUERIES).contains(&policy.max_queries)
            || !(2..=MAX_QUERY_BYTES).contains(&policy.min_prefix_chars)
            || policy.max_ambiguous_matches > MAX_AMBIGUOUS_MATCHES
            || policy.max_certificates > MAX_CERTIFICATES
            || !(1..=MAX_DEVICE_LOOKUPS_PER_MINUTE).contains(&policy.device_lookups_per_minute)
            || !(1..=MAX_TENANT_LOOKUPS_PER_MINUTE).contains(&policy.tenant_lookups_per_minute)
        {
            return Err(Denial::InvalidPolicy);
        }
        // Each live batch costs at least one tenant lookup. No global pool
        // and no separate unbounded map of devices or query strings.
        let mut charges = Vec::new();
        charges
            .try_reserve_exact(policy.tenant_lookups_per_minute)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            policy,
            last_seen: 0,
            charges,
            fences: Vec::new(),
            sealed: false,
        })
    }

    /// The target is the authenticated binding. Resolve device evidence
    /// independently. Terminal observations have no clock or policy horizon.
    pub fn refresh(&mut self, target: Binding, device: Device) -> Result<(), Denial> {
        self.observe(target, device)
    }

    fn observe(&mut self, target: Binding, device: Device) -> Result<(), Denial> {
        if target.tenant_id != self.policy.tenant_id || device.binding != target {
            return Err(Denial::BindingMismatch);
        }
        let wipe = device.remote_wipe != RemoteWipe::None
            || matches!(
                device.state,
                Some(State::WipeRequested(_) | State::WipeAcknowledged(_) | State::WipeExecuted(_))
            );
        if wipe || device.state == Some(State::Revoked) {
            let reason = if wipe {
                Denial::WipeFenced
            } else {
                Denial::Revoked
            };
            if let Some((_, closed)) = self.fences.iter_mut().find(|(b, _)| *b == target) {
                if wipe {
                    *closed = reason;
                }
                return Err(*closed);
            }
            if self.fences.len() >= MAX_FENCES || self.fences.try_reserve(1).is_err() {
                // Never evict a terminal binding or lose a stop on overflow.
                // Require a rebuild from durable state before serving again.
                self.sealed = true;
            } else {
                self.fences.push((target, reason));
            }
            return Err(reason);
        }
        self.check_fence(target)?;
        if device.state != Some(State::Allowed) {
            return Err(Denial::DeviceNotAllowed);
        }
        Ok(())
    }

    fn check_fence(&self, target: Binding) -> Result<(), Denial> {
        if self.sealed {
            return Err(Denial::Capacity);
        }
        if let Some((_, reason)) = self.fences.iter().find(|(b, _)| *b == target) {
            return Err(*reason);
        }
        Ok(())
    }

    /// Use nondecreasing server Unix seconds. Reserve both budgets atomically
    /// before any directory work, even for duplicates or failed lookups.
    pub fn admit<'a>(
        &mut self,
        target: Binding,
        device: Device,
        request: Request<'a>,
        now: i64,
    ) -> Result<Plan<'a>, Denial> {
        self.observe(target, device)?;
        if now < 0 || now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        let expires_at = now
            .checked_add(WINDOW_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        if request.queries.is_empty() {
            return Err(Denial::InvalidQuery);
        }
        if request.queries.len() > self.policy.max_queries {
            return Err(Denial::TooManyQueries);
        }
        if request.max_ambiguous_matches > self.policy.max_ambiguous_matches {
            return Err(Denial::TooManyMatches);
        }
        if request.max_certificates > self.policy.max_certificates {
            return Err(Denial::TooManyCertificates);
        }

        // Keep the device budget across enrollment generation changes.
        let device_id = target.enrollment.device_id();
        let queries = request.queries.len();
        let mut tenant_total = queries;
        let mut device_total = queries;
        for charge in self.charges.iter().filter(|c| c.expires_at > now) {
            tenant_total = tenant_total
                .checked_add(charge.queries)
                .ok_or(Denial::RateLimited)?;
            if charge.device_id == device_id {
                device_total = device_total
                    .checked_add(charge.queries)
                    .ok_or(Denial::RateLimited)?;
            }
        }
        if tenant_total > self.policy.tenant_lookups_per_minute
            || device_total > self.policy.device_lookups_per_minute
        {
            return Err(Denial::RateLimited);
        }

        let mut lookups = Vec::new();
        lookups
            .try_reserve_exact(queries)
            .map_err(|_| Denial::Capacity)?;
        for query in request.queries {
            lookups.push(lookup(query, self.policy.min_prefix_chars)?);
        }

        self.charges.retain(|c| c.expires_at > now);
        self.charges.push(Charge {
            device_id,
            expires_at,
            queries,
        });
        self.last_seen = now;
        Ok(Plan {
            binding: target,
            lookups,
            max_ambiguous_matches: request.max_ambiguous_matches,
            max_certificates: request.max_certificates,
        })
    }
}

fn lookup(value: &str, minimum: usize) -> Result<Lookup<'_>, Denial> {
    if value.is_empty() || value.len() > MAX_QUERY_BYTES {
        return Err(Denial::InvalidQuery);
    }
    if let Some((local, domain)) = value.split_once('@') {
        if local.len() > 64
            || !local.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
            })
            || !valid_domain(domain)
        {
            return Err(Denial::InvalidQuery);
        }
        return Ok(Lookup::Mailbox(value.to_ascii_lowercase()));
    }
    // Count searchable characters, never UTF-8 bytes, spaces or punctuation.
    // Exclude invisible alphabetic fillers as well as formatting controls.
    if value != value.trim()
        || value.chars().any(|c| {
            matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
                || !(c.is_alphanumeric() || matches!(c, ' ' | '-' | '.' | '\''))
        })
    {
        return Err(Denial::InvalidQuery);
    }
    if value.chars().filter(|c| c.is_alphanumeric()).count() < minimum {
        return Err(Denial::PrefixTooShort);
    }
    Ok(Lookup::Prefix(value))
}

fn valid_domain(domain: &str) -> bool {
    if setjoin_http_wire::input::domain(domain).is_err() {
        return false;
    }
    let Some((_, last)) = domain.rsplit_once('.') else {
        return false;
    };
    // The shared HTTPS validator uses the same parser as url::Host::parse
    // for IDNA, but accepts public IPs. Exclude numeric and hex endings first.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    setjoin_authz::ssrf::valid_url(&format!("https://{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::{Enrollment, WipeLevel};
    use setjoin_contracts::ids::ActorId;

    const POLICY: Policy = Policy {
        tenant_id: 1,
        max_queries: 2,
        min_prefix_chars: 2,
        max_ambiguous_matches: 4,
        max_certificates: 3,
        device_lookups_per_minute: 3,
        tenant_lookups_per_minute: 4,
    };

    const REQUEST: Request<'static> = Request {
        queries: &["Li", "Li"],
        max_ambiguous_matches: 2,
        max_certificates: 2,
    };

    fn device(tenant_id: i64, owner: i64, id: i64, generation: u64) -> Device {
        Device {
            binding: Binding {
                tenant_id,
                enrollment: Enrollment::new(ActorId::new(owner).unwrap(), id, generation).unwrap(),
            },
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn fixture() -> (Guard, Device) {
        (Guard::new(POLICY).unwrap(), device(1, 7, 11, 1))
    }

    fn attempt(guard: &mut Guard, d: Device, queries: &[&str], now: i64) -> Result<(), Denial> {
        guard
            .admit(d.binding, d, Request { queries, ..REQUEST }, now)
            .map(|_| ())
    }

    #[test]
    fn rejects_out_of_range_policy_without_clamping() {
        for policy in [
            Policy {
                tenant_id: 0,
                ..POLICY
            },
            Policy {
                max_queries: 0,
                ..POLICY
            },
            Policy {
                max_queries: MAX_QUERIES + 1,
                ..POLICY
            },
            Policy {
                min_prefix_chars: 1,
                ..POLICY
            },
            Policy {
                min_prefix_chars: MAX_QUERY_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_ambiguous_matches: usize::MAX,
                ..POLICY
            },
            Policy {
                max_certificates: usize::MAX,
                ..POLICY
            },
            Policy {
                device_lookups_per_minute: 0,
                ..POLICY
            },
            Policy {
                device_lookups_per_minute: MAX_DEVICE_LOOKUPS_PER_MINUTE + 1,
                ..POLICY
            },
            Policy {
                tenant_lookups_per_minute: 0,
                ..POLICY
            },
            Policy {
                tenant_lookups_per_minute: MAX_TENANT_LOOKUPS_PER_MINUTE + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(Guard::new(policy), Err(Denial::InvalidPolicy)));
        }
    }

    #[test]
    fn validates_entire_batch_before_reserving_either_budget() {
        let (mut guard, d) = fixture();
        for (request, denial) in [
            (
                Request {
                    queries: &[],
                    ..REQUEST
                },
                Denial::InvalidQuery,
            ),
            (
                Request {
                    queries: &["Li"; 3],
                    ..REQUEST
                },
                Denial::TooManyQueries,
            ),
            (
                Request {
                    queries: &["Li", "林"],
                    ..REQUEST
                },
                Denial::PrefixTooShort,
            ),
            (
                Request {
                    max_ambiguous_matches: 5,
                    ..REQUEST
                },
                Denial::TooManyMatches,
            ),
            (
                Request {
                    max_certificates: 4,
                    ..REQUEST
                },
                Denial::TooManyCertificates,
            ),
        ] {
            assert_eq!(guard.admit(d.binding, d, request, 100).err(), Some(denial));
        }
        assert!(guard.charges.is_empty());
        assert_eq!(attempt(&mut guard, d, &["李明", "Li"], 0), Ok(()));
        assert_eq!(attempt(&mut guard, d, &["Li"], 0), Ok(()));
    }

    #[test]
    fn prefix_is_literal_single_line_and_counts_searchable_characters() {
        for short in ["a", "é", "王", "a.-", "..."] {
            assert_eq!(lookup(short, 2).err(), Some(Denial::PrefixTooShort));
        }
        for invalid in ["", " ab", "ab ", "ab*", "ab%", "ab_", "ab?", "ab,cd", "a@b"] {
            assert_eq!(lookup(invalid, 2).err(), Some(Denial::InvalidQuery));
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            assert_eq!(
                lookup(&format!("ab{c}cd"), 2).err(),
                Some(Denial::InvalidQuery)
            );
        }
        assert_eq!(lookup("O'B", 3).err(), Some(Denial::PrefixTooShort));
        assert!(matches!(lookup("O'Br", 3), Ok(Lookup::Prefix("O'Br"))));
        assert!(lookup(&"a".repeat(MAX_QUERY_BYTES), 2).is_ok());
        assert_eq!(
            lookup(&"a".repeat(MAX_QUERY_BYTES + 1), 2).err(),
            Some(Denial::InvalidQuery)
        );
    }

    #[test]
    fn exact_mailboxes_are_case_folded_and_never_fall_back_to_prefixes() {
        let (mut guard, d) = fixture();
        let request = Request {
            queries: &["A+Tag@Example.TEST", "a+tag@example.test"],
            ..REQUEST
        };
        let plan = guard.admit(d.binding, d, request, 0).unwrap();
        assert!(
            matches!(plan.lookups(), [Lookup::Mailbox(a), Lookup::Mailbox(b)]
            if a == "a+tag@example.test" && a == b)
        );
        assert!(lookup("a@xn--bcher-kva.test", 2).is_ok());
        for value in [
            "@example.test",
            "a..b@example.test",
            "ab@@example.test",
            "a\tb@example.test",
            "a@0x08080808",
            "a@0x8.0X8.0x8.0x8",
            "a@8.8.8.8",
            "a@xn--a.example",
        ] {
            assert_eq!(lookup(value, 2).err(), Some(Denial::InvalidQuery));
        }
    }

    #[test]
    fn response_honors_client_limits_and_total_certificate_budget() {
        let result = Counts {
            ambiguous_matches: 2,
            certificates: 1,
        };
        let check = |results: &[Counts]| {
            let (mut guard, d) = fixture();
            guard
                .admit(d.binding, d, REQUEST, 0)
                .unwrap()
                .check_response(&mut guard, d, results)
        };
        assert_eq!(check(&[result; 2]), Ok(()));
        assert_eq!(check(&[result]), Err(Denial::InvalidResponse));
        let extra = Counts {
            certificates: 2,
            ..result
        };
        assert_eq!(check(&[result, extra]), Err(Denial::TooManyCertificates));
        let extra = Counts {
            ambiguous_matches: 3,
            ..result
        };
        assert_eq!(check(&[result, extra]), Err(Denial::TooManyMatches));
    }

    #[test]
    fn disabled_options_never_mean_unlimited() {
        let mut guard = Guard::new(Policy {
            max_ambiguous_matches: 0,
            max_certificates: 0,
            ..POLICY
        })
        .unwrap();
        let d = device(1, 7, 11, 1);
        let request = Request {
            queries: &["Li"],
            max_ambiguous_matches: 0,
            max_certificates: 0,
        };
        let none = Counts {
            ambiguous_matches: 0,
            certificates: 0,
        };
        for (counts, expected) in [
            (none, Ok(())),
            (
                Counts {
                    certificates: 1,
                    ..none
                },
                Err(Denial::TooManyCertificates),
            ),
            (
                Counts {
                    ambiguous_matches: 1,
                    ..none
                },
                Err(Denial::TooManyMatches),
            ),
        ] {
            let plan = guard.admit(d.binding, d, request, 0).unwrap();
            assert_eq!(plan.check_response(&mut guard, d, &[counts]), expected);
        }
        assert_eq!(
            attempt(&mut guard, d, &["Li"], 0),
            Err(Denial::TooManyMatches)
        );
        assert_eq!(
            guard.admit(d.binding, d, request, 0).err(),
            Some(Denial::RateLimited)
        );
    }

    #[test]
    fn rolling_window_counts_each_to_across_devices_and_reenrollment() {
        let (mut guard, a) = fixture();
        let b = device(1, 8, 12, 1);
        let replacement = device(1, 7, 11, 2);
        let one = &["Li"];
        let two = REQUEST.queries;
        assert_eq!(attempt(&mut guard, a, two, 10), Ok(()));
        assert_eq!(
            attempt(&mut guard, replacement, two, 59),
            Err(Denial::RateLimited)
        );
        assert_eq!(attempt(&mut guard, a, one, 59), Ok(()));
        assert_eq!(attempt(&mut guard, b, two, 60), Err(Denial::RateLimited));
        assert_eq!(attempt(&mut guard, b, one, 60), Ok(()));
        assert_eq!(attempt(&mut guard, b, one, 69), Err(Denial::RateLimited));
        // Exactly the first two queries expire at 70. Later charges survive.
        assert_eq!(attempt(&mut guard, replacement, two, 70), Ok(()));
        assert_eq!(attempt(&mut guard, b, one, 70), Err(Denial::RateLimited));
        assert_eq!(attempt(&mut guard, b, one, 119), Ok(()));
        assert_eq!(attempt(&mut guard, b, two, 130), Ok(()));
    }

    #[test]
    fn clock_errors_do_not_expire_or_consume_capacity() {
        let (mut guard, d) = fixture();
        let two = REQUEST.queries;
        assert_eq!(attempt(&mut guard, d, two, -1), Err(Denial::InvalidClock));
        assert_eq!(attempt(&mut guard, d, two, 1), Ok(()));
        for now in [0, i64::MAX] {
            assert_eq!(attempt(&mut guard, d, two, now), Err(Denial::InvalidClock));
        }
        assert_eq!(attempt(&mut guard, d, two, 60), Err(Denial::RateLimited));
        assert_eq!(attempt(&mut guard, d, two, 61), Ok(()));
        assert_eq!(
            attempt(&mut guard, d, two, i64::MAX - WINDOW_SECONDS),
            Ok(())
        );
    }

    #[test]
    fn only_matching_live_allowed_evidence_can_admit_or_see_fences() {
        let (mut guard, d) = fixture();
        for mut other in [
            device(2, 7, 11, 1),
            device(1, 8, 11, 1),
            device(1, 7, 12, 1),
            device(1, 7, 11, 2),
        ] {
            other.remote_wipe = RemoteWipe::Pending;
            assert_eq!(
                guard.admit(d.binding, other, REQUEST, -1).err(),
                Some(Denial::BindingMismatch)
            );
        }
        for state in [None, Some(State::Quarantined), Some(State::Blocked)] {
            let blocked = Device { state, ..d };
            assert_eq!(
                attempt(&mut guard, blocked, &["Li"], 100),
                Err(Denial::DeviceNotAllowed)
            );
        }
        let foreign = device(2, 7, 11, 1);
        assert_eq!(
            attempt(&mut guard, foreign, &["Li"], 0),
            Err(Denial::BindingMismatch)
        );
        assert!(guard.fences.is_empty());
        assert_eq!(attempt(&mut guard, d, REQUEST.queries, 0), Ok(()));
    }

    #[test]
    fn terminal_evidence_preempts_bad_clocks_invalid_options_and_exhausted_budgets() {
        for (state, remote_wipe, reason) in [
            (Some(State::Revoked), RemoteWipe::None, Denial::Revoked),
            (
                Some(State::WipeRequested(None)),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Account)),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Device)),
                RemoteWipe::None,
                Denial::WipeFenced,
            ),
            (None, RemoteWipe::Pending, Denial::WipeFenced),
            (Some(State::Revoked), RemoteWipe::Acked, Denial::WipeFenced),
            (Some(State::Allowed), RemoteWipe::Wiped, Denial::WipeFenced),
        ] {
            for now in [-1, 0, i64::MAX] {
                let (mut guard, d) = fixture();
                assert_eq!(attempt(&mut guard, d, REQUEST.queries, 1), Ok(()));
                assert_eq!(attempt(&mut guard, d, &["Li"], 1), Ok(()));
                let stopped = Device {
                    state,
                    remote_wipe,
                    ..d
                };
                let bad = Request {
                    queries: &[],
                    max_certificates: usize::MAX,
                    ..REQUEST
                };
                assert_eq!(
                    guard.admit(d.binding, stopped, bad, now).err(),
                    Some(reason)
                );
                assert_eq!(attempt(&mut guard, d, &["Li"], 62), Err(reason));
                for bad_now in [-1, 0, i64::MAX] {
                    assert_eq!(guard.admit(d.binding, d, bad, bad_now).err(), Some(reason));
                }
                for stale_state in [None, Some(State::Quarantined), Some(State::Blocked)] {
                    let stale = Device {
                        state: stale_state,
                        ..d
                    };
                    assert_eq!(guard.refresh(d.binding, stale), Err(reason));
                    assert_eq!(guard.admit(d.binding, stale, bad, 62).err(), Some(reason));
                }
                assert_eq!(
                    attempt(&mut guard, device(1, 7, 11, 2), &["Li"], 62),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn delivery_rechecks_the_original_binding_and_latches_even_on_bad_results() {
        let (mut guard, d) = fixture();
        let request = Request {
            queries: &["Li"],
            ..REQUEST
        };
        let first = guard.admit(d.binding, d, request, 0).unwrap();
        let second = guard.admit(d.binding, d, request, 0).unwrap();
        let third = guard.admit(d.binding, d, request, 0).unwrap();
        let other = device(1, 7, 11, 2);
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        let results = [Counts {
            ambiguous_matches: 0,
            certificates: 0,
        }];
        assert_eq!(
            first.check_response(&mut guard, other, &results),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            second.check_response(&mut guard, wiped, &[]),
            Err(Denial::WipeFenced)
        );
        assert_eq!(
            third.check_response(&mut guard, d, &results),
            Err(Denial::WipeFenced)
        );
    }

    #[test]
    fn notifications_upgrade_revocation_to_wipe_without_evicting_prior_stops() {
        let (mut guard, d) = fixture();
        let revoked = Device {
            state: Some(State::Revoked),
            ..d
        };
        let wiped = Device {
            remote_wipe: RemoteWipe::Pending,
            ..d
        };
        assert_eq!(guard.refresh(d.binding, revoked), Err(Denial::Revoked));
        assert_eq!(guard.refresh(d.binding, wiped), Err(Denial::WipeFenced));
        assert_eq!(guard.refresh(d.binding, revoked), Err(Denial::WipeFenced));
        assert_eq!(guard.fences.len(), 1);
        assert_eq!(guard.refresh(d.binding, d), Err(Denial::WipeFenced));
    }

    #[test]
    fn terminal_capacity_failure_seals_only_its_tenant() {
        let (mut guard, d) = fixture();
        for id in 1..=MAX_FENCES as i64 {
            guard
                .fences
                .push((device(1, 7, id, 1).binding, Denial::Revoked));
        }
        let mut next = device(1, 7, 11, 2);
        next.remote_wipe = RemoteWipe::Pending;
        assert_eq!(guard.refresh(next.binding, next), Err(Denial::WipeFenced));
        next.remote_wipe = RemoteWipe::None;
        assert_eq!(
            attempt(&mut guard, next, &["Li"], 60),
            Err(Denial::Capacity)
        );
        assert_eq!(attempt(&mut guard, d, &["Li"], 60), Err(Denial::Capacity));
        let mut other = Guard::new(Policy {
            tenant_id: 2,
            ..POLICY
        })
        .unwrap();
        assert_eq!(
            attempt(&mut other, device(2, 7, 11, 2), REQUEST.queries, 0),
            Ok(())
        );
    }
}
