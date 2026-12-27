//! All-or-nothing admission for one outbound DMARC aggregate (RFC 7489 §§6.2, 7.1).
//! Keep one guard per trusted tenant, policy domain and generation. Serialize
//! retries and restore terminal observations and clock/policy floors upstream.
//! The worker supplies the complete rua value, measured report and fresh DNS
//! evidence. This module does no I/O and grants no user or admin permissions.
//!
//! Dispatch only the checked batch, using the same immutable envelope and
//! pinned SMTP routes. Recheck on retries and whenever the route changes.
#![forbid(unsafe_code)]

use crate::dmarc_rua_target_guard as target;
use setjoin_authz::ssrf::blocked;
use setjoin_contracts::ids::Generation;
use std::net::IpAddr;

pub use crate::dmarc_rua_parser::MAX_RECORDS;
pub use target::{TxtAnswer, MAX_RECORD_BYTES, MAX_URIS as MAX_RECIPIENTS};

/// Local transport ceiling for a complete encoded message, independent of
/// the inbound XML parser's bound on decompressed input.
pub const MAX_REPORT_BYTES: u64 = 150 * 1024 * 1024;
pub const MAX_ROUTE_ADDRESSES: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_report_bytes: u64,
    pub max_recipients: usize,
    pub max_records: usize,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Disabled,
    Revoked,
}

/// Trusted state from the reporting authority, independent of the queued job.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Aggregate<'a> {
    pub binding: Binding,
    /// Unsplit tag value, without the "rua=" prefix.
    pub rua: &'a str,
    /// Largest complete encoded message across the recipient list.
    pub wire_bytes: u64,
    /// Number of emitted XML record elements, not weighted message counts.
    pub record_count: usize,
}

/// One complete, current set of SMTP next-hop addresses per recipient domain,
/// including implicit MX. Never substitute a fresh resolution after admission.
#[derive(Clone, Copy)]
pub struct Route<'a> {
    pub domain: &'a str,
    pub addresses: &'a [IpAddr],
}

#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    /// One complete TXT answer per distinct external destination.
    pub authorizations: &'a [TxtAnswer<'a>],
    /// Include the policy domain if it receives a copy.
    pub routes: &'a [Route<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    InvalidClock,
    ClockRegression,
    InvalidPolicy,
    InvalidReport,
    TooManyRecords,
    ReportTooLarge,
    SizeAbovePolicy,
    DuplicateRecipient,
    UnsafeTarget,
    InvalidRoute,
    Target(target::Denial),
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Summary {
    pub recipients: usize,
    pub records: usize,
    pub wire_bytes: u64,
    /// Earliest exclusive TXT expiry. Local-only batches have no TXT deadline.
    pub expires_at: Option<i64>,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.max_report_bytes).contains(&self.max_report_bytes)
            || !(1..=ceiling.max_recipients).contains(&self.max_recipients)
            || !(1..=ceiling.max_records).contains(&self.max_records)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

fn check_clock(now: i64, floor: i64) -> Result<(), Denial> {
    // Leave room for the full positive DNS TTL range, even for local mail.
    if now < 0 || now.checked_add(i64::from(i32::MAX)).is_none() {
        return Err(Denial::InvalidClock);
    }
    if now < floor {
        return Err(Denial::ClockRegression);
    }
    Ok(())
}

pub struct Guard<'a> {
    binding: Binding,
    policy_domain: &'a str,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl<'a> Guard<'a> {
    /// Pin the canonical DNS name where the policy was found. A job cannot
    /// supply a different name to bypass external destination authorization.
    pub fn new(
        binding: Binding,
        policy_domain: &'a str,
        policy: Policy,
        now: i64,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        check_clock(now, 0)?;
        policy.validate(Policy {
            max_report_bytes: MAX_REPORT_BYTES,
            max_recipients: MAX_RECIPIENTS,
            max_records: MAX_RECORDS,
        })?;
        if policy_domain.len() > 253 - "_dmarc.".len() || !public_domain(policy_domain) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            policy_domain,
            held_floor: policy,
            last_now: now,
            terminal: None,
        })
    }

    /// Deliver matching terminal evidence even without a job, policy or clock.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// A generation may tighten limits but cannot relax them. Neither an
    /// expired answer nor a rejected delivery may roll the trusted clock back.
    pub fn admit(
        &mut self,
        live: Live,
        report: Aggregate<'_>,
        now: i64,
        evidence: Evidence<'_>,
    ) -> Result<Summary, Denial> {
        // Even a misrouted job must deliver independent authority evidence,
        // but it must never learn the state of a different binding.
        let bound_job = report.binding == self.binding;
        let observed = self.observe(live.binding, live.state);
        if !bound_job {
            return Err(Denial::InvalidBinding);
        }
        observed?;
        check_clock(now, self.last_now)?;
        live.policy.validate(self.held_floor)?;
        let decision = report.check(self.policy_domain, live.policy, now, evidence);
        // A tighter limit can reject the very job that first observes it.
        // Preserve that limit, and never revive expired DNS via clock rollback.
        // Malformed input (including suffix overflow) cannot advance either.
        if matches!(
            decision,
            Ok(_)
                | Err(Denial::TooManyRecords
                    | Denial::ReportTooLarge
                    | Denial::SizeAbovePolicy
                    | Denial::InvalidRoute
                    | Denial::Target(target::Denial::Unauthorized | target::Denial::TooManyUris))
        ) {
            self.last_now = now;
            self.held_floor = live.policy;
        }
        decision
    }
}

impl<'a> Aggregate<'a> {
    fn check(
        self,
        policy_domain: &str,
        policy: Policy,
        now: i64,
        evidence: Evidence<'_>,
    ) -> Result<Summary, Denial> {
        let recipients = self.recipients(policy)?;
        if evidence.authorizations.len() > recipients.len()
            || evidence.routes.len() > recipients.len()
        {
            return Err(Denial::InvalidRoute);
        }

        // The shared parser checks all URI syntax, binary suffix arithmetic
        // and absolute owner lengths before consulting any TXT evidence.
        let checked = target::validate(
            target::ReportingRecord {
                policy_domain,
                rua: Some(self.rua),
                ruf: None,
            },
            target::Limits {
                max_uris: policy.max_recipients,
                max_dns_lookups: policy.max_recipients,
            },
            now,
            |name| {
                evidence
                    .authorizations
                    .iter()
                    .find(|a| a.owner == name)
                    .copied()
            },
        )
        .map_err(Denial::Target)?;
        if checked.dns_lookups != evidence.authorizations.len() {
            return Err(Denial::Target(target::Denial::Unauthorized));
        }
        for cap in checked.targets.iter().filter_map(|t| t.max_bytes) {
            if cap > policy.max_report_bytes {
                return Err(Denial::SizeAbovePolicy);
            }
            if self.wire_bytes > cap {
                return Err(Denial::ReportTooLarge);
            }
        }
        check_routes(&recipients, evidence.routes)?;
        Ok(Summary {
            recipients: recipients.len(),
            records: self.record_count,
            wire_bytes: self.wire_bytes,
            expires_at: checked.expires_at,
        })
    }

    // Keep only borrowed spans for duplicate and route checks. The shared
    // validator requires canonical lowercase ASCII mailboxes without escapes.
    fn recipients(self, policy: Policy) -> Result<Vec<(&'a str, &'a str)>, Denial> {
        if self.wire_bytes == 0
            || self.record_count == 0
            || !(1..=MAX_RECORD_BYTES).contains(&self.rua.len())
        {
            return Err(Denial::InvalidReport);
        }
        if self.record_count > policy.max_records {
            return Err(Denial::TooManyRecords);
        }
        if self.wire_bytes > policy.max_report_bytes {
            return Err(Denial::ReportTooLarge);
        }
        let mut recipients = Vec::new();
        recipients
            .try_reserve(policy.max_recipients)
            .map_err(|_| Denial::Capacity)?;
        for entry in self.rua.split(',') {
            if recipients.len() >= policy.max_recipients {
                return Err(Denial::Target(target::Denial::TooManyUris));
            }
            let uri = entry.trim_matches(' ');
            let mailbox = uri.split_once('!').map_or(uri, |(address, _)| address);
            let (_, host) = mailbox.split_once('@').ok_or(Denial::UnsafeTarget)?;
            if !public_domain(host) {
                return Err(Denial::UnsafeTarget);
            }
            if recipients.contains(&(mailbox, host)) {
                return Err(Denial::DuplicateRecipient);
            }
            recipients.push((mailbox, host));
        }
        Ok(recipients)
    }
}

fn public_domain(name: &str) -> bool {
    name.len() <= 253
        && name.rsplit_once('.').is_some_and(|(_, tld)| {
            tld.len() >= 2
                && tld.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(
                    tld,
                    "alt"
                        | "arpa"
                        | "cluster"
                        | "corp"
                        | "home"
                        | "internal"
                        | "intra"
                        | "intranet"
                        | "invalid"
                        | "lan"
                        | "local"
                        | "localdomain"
                        | "localnet"
                        | "onion"
                        | "private"
                        | "svc"
                )
        })
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

fn check_routes(recipients: &[(&str, &str)], routes: &[Route<'_>]) -> Result<(), Denial> {
    for (index, route) in routes.iter().enumerate() {
        if !recipients.iter().any(|(_, host)| *host == route.domain)
            || routes
                .iter()
                .take(index)
                .any(|other| other.domain == route.domain)
            || !(1..=MAX_ROUTE_ADDRESSES).contains(&route.addresses.len())
            || !route.addresses.iter().copied().all(public_address)
        {
            return Err(Denial::InvalidRoute);
        }
    }
    if recipients
        .iter()
        .any(|(_, host)| !routes.iter().any(|route| route.domain == *host))
    {
        return Err(Denial::InvalidRoute);
    }
    Ok(())
}

// As for BIMI, exclude the platform virtual IP and allow only native global
// IPv6 unicast outside protocol assignments, transition and special-use ranges.
fn public_address(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const POLICY: Policy = Policy {
        max_report_bytes: 2 << 20,
        max_recipients: 3,
        max_records: 4,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: POLICY,
    };
    const LOCAL: &str = "mailto:reports+tag@sender.test";
    const REMOTE: &str = "mailto:box@collector.test";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const LOCAL_ROUTE: Route<'static> = Route {
        domain: "sender.test",
        addresses: &[PUBLIC],
    };
    const REMOTE_ROUTE: Route<'static> = Route {
        domain: "collector.test",
        addresses: &[PUBLIC],
    };
    const TXT: TxtAnswer<'static> = TxtAnswer {
        owner: "sender.test._report._dmarc.collector.test.",
        records: &["v=DMARC1;"],
        observed_at: 0,
        ttl_secs: 60,
    };
    const LOCAL_DNS: Evidence<'static> = Evidence {
        authorizations: &[],
        routes: &[LOCAL_ROUTE],
    };
    const REMOTE_DNS: Evidence<'static> = Evidence {
        authorizations: &[TXT],
        routes: &[REMOTE_ROUTE],
    };

    fn guard() -> Result<Guard<'static>, Denial> {
        Guard::new(BINDING, LOCAL_ROUTE.domain, POLICY, 0)
    }

    fn report(rua: &str) -> Aggregate<'_> {
        Aggregate {
            binding: BINDING,
            rua,
            wire_bytes: 1024,
            record_count: 4,
        }
    }

    #[test]
    fn scope_precedes_latches_and_foreign_evidence_cannot_poison_state() -> Result<(), Denial> {
        let mut guard = guard()?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                Guard::new(binding, "sender.test", POLICY, 0),
                Err(Denial::InvalidBinding)
            ));
        }
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                domain_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                guard.observe(binding, State::Disabled),
                Err(Denial::InvalidBinding)
            );
            let job = Aggregate {
                binding,
                ..report(LOCAL)
            };
            assert_eq!(
                guard.admit(LIVE, job, 90, LOCAL_DNS),
                Err(Denial::InvalidBinding)
            );
        }
        assert!(guard.admit(LIVE, report(LOCAL), 0, LOCAL_DNS).is_ok());
        let foreign = Binding {
            tenant_id: 2,
            ..BINDING
        };
        let wrong_job = Aggregate {
            binding: foreign,
            ..report(LOCAL)
        };
        let revoked = Live {
            state: State::Revoked,
            ..LIVE
        };
        assert_eq!(
            guard.admit(revoked, wrong_job, -1, LOCAL_DNS),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.admit(LIVE, wrong_job, 0, LOCAL_DNS),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(foreign, State::Active),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(guard.observe(BINDING, State::Active), Err(Denial::Revoked));
        Ok(())
    }

    #[test]
    fn terminal_evidence_survives_invalid_policy_clock_and_reactivation() -> Result<(), Denial> {
        for (state, denial) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
        ] {
            for now in [-1, i64::MAX] {
                let mut guard = guard()?;
                let live = Live {
                    state,
                    policy: Policy {
                        max_records: 0,
                        ..POLICY
                    },
                    ..LIVE
                };
                assert_eq!(guard.admit(live, report(""), now, LOCAL_DNS), Err(denial));
                assert_eq!(guard.admit(LIVE, report(LOCAL), 1, LOCAL_DNS), Err(denial));
                assert_eq!(guard.admit(LIVE, report(LOCAL), -1, LOCAL_DNS), Err(denial));
            }
        }
        Ok(())
    }

    #[test]
    fn bad_times_and_limits_cannot_move_either_floor() -> Result<(), Denial> {
        let mut guard = guard()?;
        let tighter = Policy {
            max_records: 1,
            ..POLICY
        };
        for now in [i64::MIN, -1, i64::MAX, i64::MAX - 1] {
            assert!(matches!(
                Guard::new(BINDING, "sender.test", POLICY, now),
                Err(Denial::InvalidClock)
            ));
            let live = Live {
                policy: tighter,
                ..LIVE
            };
            assert_eq!(
                guard.admit(live, report(LOCAL), now, LOCAL_DNS),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_report_bytes: 0,
                ..POLICY
            },
            Policy {
                max_report_bytes: MAX_REPORT_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_recipients: 0,
                ..POLICY
            },
            Policy {
                max_recipients: MAX_RECIPIENTS + 1,
                ..POLICY
            },
            Policy {
                max_records: 0,
                ..POLICY
            },
            Policy {
                max_records: MAX_RECORDS + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                Guard::new(BINDING, "sender.test", policy, 0),
                Err(Denial::InvalidPolicy)
            ));
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, report(LOCAL), 90, LOCAL_DNS),
                Err(Denial::InvalidPolicy)
            );
        }
        assert!(guard.admit(LIVE, report(LOCAL), 10, LOCAL_DNS).is_ok());
        let live = Live {
            policy: tighter,
            ..LIVE
        };
        let one = Aggregate {
            record_count: 1,
            ..report(LOCAL)
        };
        assert_eq!(
            guard.admit(live, report(LOCAL), 11, LOCAL_DNS),
            Err(Denial::TooManyRecords)
        );
        assert_eq!(
            guard.admit(LIVE, one, 100, LOCAL_DNS),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            guard.admit(live, one, 10, LOCAL_DNS),
            Err(Denial::ClockRegression)
        );
        assert!(guard.admit(live, one, 11, LOCAL_DNS).is_ok());
        Ok(())
    }

    #[test]
    fn binary_suffix_and_local_policy_are_independent_inclusive_ceilings() -> Result<(), Denial> {
        let mut guard = guard()?;
        for (tag, bytes) in [
            ("1024", 1024),
            ("1K", 1024),
            ("1m", 1 << 20),
            ("2M", 2 << 20),
        ] {
            let rua = format!("{LOCAL}!{tag}");
            let job = Aggregate {
                wire_bytes: bytes,
                ..report(&rua)
            };
            assert_eq!(guard.admit(LIVE, job, 0, LOCAL_DNS)?.wire_bytes, bytes);
            let larger = Aggregate {
                wire_bytes: bytes + 1,
                ..job
            };
            assert_eq!(
                guard.admit(LIVE, larger, 0, LOCAL_DNS),
                Err(Denial::ReportTooLarge)
            );
        }
        for tag in ["2097153", "1g", "1T", "18446744073709551615"] {
            let rua = format!("{LOCAL}!{tag}");
            assert_eq!(
                guard.admit(LIVE, report(&rua), 0, LOCAL_DNS),
                Err(Denial::SizeAbovePolicy)
            );
        }
        for tag in [
            "",
            "0",
            "0m",
            "1kb",
            "1.5k",
            "+2",
            "-1",
            "1!1",
            "18446744073709551616",
            "16777216t",
        ] {
            let rua = format!("{LOCAL}!{tag}");
            assert_eq!(
                guard.admit(LIVE, report(&rua), 99, LOCAL_DNS),
                Err(Denial::Target(target::Denial::InvalidSize))
            );
        }
        let late = format!("{LOCAL},mailto:b@sender.test!1023");
        assert_eq!(
            guard.admit(LIVE, report(&late), 0, LOCAL_DNS),
            Err(Denial::ReportTooLarge)
        );
        Ok(())
    }

    #[test]
    fn reject_empty_oversized_or_repeated_inputs_without_truncation() -> Result<(), Denial> {
        let mut guard = guard()?;
        let job = report(LOCAL);
        for invalid in [
            Aggregate {
                wire_bytes: 0,
                ..job
            },
            Aggregate {
                record_count: 0,
                ..job
            },
            report(""),
            report(&" ".repeat(MAX_RECORD_BYTES + 1)),
        ] {
            assert_eq!(
                guard.admit(LIVE, invalid, 0, LOCAL_DNS),
                Err(Denial::InvalidReport)
            );
        }
        let oversized = Aggregate {
            wire_bytes: u64::MAX,
            ..job
        };
        assert_eq!(
            guard.admit(LIVE, oversized, 0, LOCAL_DNS),
            Err(Denial::ReportTooLarge)
        );
        let too_many = Aggregate {
            record_count: usize::MAX,
            ..job
        };
        assert_eq!(
            guard.admit(LIVE, too_many, 0, LOCAL_DNS),
            Err(Denial::TooManyRecords)
        );
        let duplicate = format!("{LOCAL}!1k, {LOCAL}");
        assert_eq!(
            guard.admit(LIVE, report(&duplicate), 0, LOCAL_DNS),
            Err(Denial::DuplicateRecipient)
        );
        let extra =
            "mailto:a@sender.test,mailto:b@sender.test,mailto:c@sender.test,mailto:d@sender.test";
        assert_eq!(
            guard.admit(LIVE, report(extra), 0, LOCAL_DNS),
            Err(Denial::Target(target::Denial::TooManyUris))
        );
        Ok(())
    }

    #[test]
    fn hard_limits_are_inclusive_and_a_single_extra_recipient_fails() -> Result<(), Denial> {
        let policy = Policy {
            max_report_bytes: MAX_REPORT_BYTES,
            max_recipients: MAX_RECIPIENTS,
            max_records: MAX_RECORDS,
        };
        let mut guard = Guard::new(BINDING, "sender.test", policy, 0)?;
        let live = Live { policy, ..LIVE };
        let rua = (0..MAX_RECIPIENTS)
            .map(|n| format!("mailto:box{n}@sender.test"))
            .collect::<Vec<_>>()
            .join(",");
        let job = Aggregate {
            wire_bytes: MAX_REPORT_BYTES,
            record_count: MAX_RECORDS,
            ..report(&rua)
        };
        assert_eq!(
            guard.admit(live, job, 0, LOCAL_DNS)?,
            Summary {
                recipients: MAX_RECIPIENTS,
                records: MAX_RECORDS,
                wire_bytes: MAX_REPORT_BYTES,
                expires_at: None,
            }
        );
        let extra = format!("{rua},{LOCAL}");
        assert_eq!(
            guard.admit(live, report(&extra), 0, LOCAL_DNS),
            Err(Denial::Target(target::Denial::TooManyUris))
        );
        assert_eq!(
            guard.observe(BINDING, State::Disabled),
            Err(Denial::Disabled)
        );
        assert_eq!(guard.admit(live, job, 0, LOCAL_DNS), Err(Denial::Disabled));
        Ok(())
    }

    #[test]
    fn exact_cross_domain_authorization_is_shared_only_by_same_host() -> Result<(), Denial> {
        let mut guard = guard()?;
        let rua = format!("{LOCAL}, {REMOTE}!1k,mailto:other@collector.test");
        let dns = Evidence {
            routes: &[LOCAL_ROUTE, REMOTE_ROUTE],
            ..REMOTE_DNS
        };
        let result = guard.admit(LIVE, report(&rua), 59, dns)?;
        assert_eq!(
            result,
            Summary {
                recipients: 3,
                records: 4,
                wire_bytes: 1024,
                expires_at: Some(60)
            }
        );
        let unauthorized = Err(Denial::Target(target::Denial::Unauthorized));
        for authorizations in [
            &[][..],
            &[TXT, TXT],
            &[TxtAnswer {
                owner: "other.test._report._dmarc.collector.test.",
                ..TXT
            }],
            &[TxtAnswer {
                records: &["v=DMARC1", "v=DMARC1"],
                ..TXT
            }],
            &[TxtAnswer {
                records: &["v=DMARC1;rua=mailto:x@sender.test"],
                ..TXT
            }],
            &[TxtAnswer {
                observed_at: 60,
                ..TXT
            }],
            &[TxtAnswer { ttl_secs: 0, ..TXT }],
        ] {
            assert_eq!(
                guard.admit(
                    LIVE,
                    report(&rua),
                    59,
                    Evidence {
                        authorizations,
                        ..dns
                    }
                ),
                unauthorized
            );
        }
        let subdomain = "mailto:box@child.sender.test";
        assert_eq!(
            guard.admit(LIVE, report(subdomain), 59, LOCAL_DNS),
            unauthorized
        );
        assert_eq!(
            guard.admit(LIVE, report(REMOTE), 60, REMOTE_DNS),
            unauthorized
        );
        assert_eq!(
            guard.admit(LIVE, report(REMOTE), 59, REMOTE_DNS),
            Err(Denial::ClockRegression)
        );
        Ok(())
    }

    #[test]
    fn rejects_private_names_literals_uri_ambiguity_and_invisibles() -> Result<(), Denial> {
        let mut guard = guard()?;
        for name in [
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "2130706433",
            "[::1]",
            "169.254.169.254",
            "metadata.google.internal",
            "instance-data.example.org",
            "metadata.example.org",
            "localhost.example.org",
            "a.private",
            "a.local",
            "a.lan",
            "x.internal",
        ] {
            assert!(matches!(
                Guard::new(BINDING, name, POLICY, 0),
                Err(Denial::InvalidBinding)
            ));
            let rua = format!("mailto:box@{name}");
            assert_eq!(
                guard.admit(LIVE, report(&rua), 0, LOCAL_DNS),
                Err(Denial::UnsafeTarget)
            );
        }
        for rua in [
            "mailto:Upper@sender.test",
            "mailto:x%0a@sender.test",
            "mailto:x@sender.test?bcc=y",
            "mailto:x@sender.test,",
            "mailto:x@sender.test\r\n",
            "https://sender.test",
        ] {
            assert!(guard.admit(LIVE, report(rua), 0, LOCAL_DNS).is_err());
        }
        for ch in [
            '\0',
            '\t',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let rua = format!("mailto:x{ch}y@sender.test");
            assert_eq!(
                guard.admit(LIVE, report(&rua), 0, LOCAL_DNS),
                Err(Denial::Target(target::Denial::InvalidUri))
            );
        }
        Ok(())
    }

    #[test]
    fn all_next_hops_must_be_present_unique_by_domain_and_public() -> Result<(), Denial> {
        let mut guard = guard()?;
        let invalid = Err(Denial::InvalidRoute);
        for routes in [
            &[][..],
            &[REMOTE_ROUTE],
            &[LOCAL_ROUTE, LOCAL_ROUTE],
            &[Route {
                addresses: &[],
                ..LOCAL_ROUTE
            }],
            &[Route {
                addresses: &[PUBLIC; MAX_ROUTE_ADDRESSES + 1],
                ..LOCAL_ROUTE
            }],
        ] {
            let dns = Evidence {
                routes,
                ..LOCAL_DNS
            };
            assert_eq!(guard.admit(LIVE, report(LOCAL), 0, dns), invalid);
        }
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        ] {
            let route = Route {
                addresses: &[PUBLIC, ip],
                ..REMOTE_ROUTE
            };
            let dns = Evidence {
                routes: &[route],
                ..REMOTE_DNS
            };
            assert_eq!(guard.admit(LIVE, report(REMOTE), 0, dns), invalid);
        }
        Ok(())
    }

    #[test]
    fn outcomes_expose_only_counts_expiry_and_fixed_errors() -> Result<(), Denial> {
        let mut guard = guard()?;
        let accepted = guard.admit(LIVE, report(REMOTE), 0, REMOTE_DNS)?;
        assert_eq!(
            format!("{accepted:?}"),
            "Summary { recipients: 1, records: 4, wire_bytes: 1024, expires_at: Some(60) }"
        );
        let denied = guard.admit(LIVE, report(REMOTE), 0, LOCAL_DNS);
        assert_eq!(format!("{denied:?}"), "Err(Target(Unauthorized))");
        Ok(())
    }
}
