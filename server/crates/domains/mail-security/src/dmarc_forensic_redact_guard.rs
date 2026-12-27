//! RFC 7489 failure-report admission. Serialize all sends and retries through
//! one guard per tenant. Provision pins independently of the discovered ruf
//! value. The caller owns policy discovery, fresh resolver and route evidence,
//! durable counters and terminal state across restarts or roster changes.
//!
//! Only render the admitted failure metadata in a fixed, redacted template.
//! Never forward original message parts. Dispatch once to the exact checked
//! URI under the same lock, without redirects or a second resolution. SMTP
//! delivery must independently enforce MX and peer safety. No network I/O here.
#![forbid(unsafe_code)]

use crate::dmarc_align_policy_guard::{Decision, Disposition};
pub use crate::dmarc_rua_target_guard::{TxtAnswer, MAX_URIS};
use setjoin_authz::{
    principals::{AdminPrincipal, UserPrincipal},
    ssrf::blocked,
};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr};

pub const MAX_DOMAINS_PER_TENANT: usize = 256;
pub const MAX_URI_BYTES: usize = 2048;
pub const MAX_ANSWERS: usize = 32;
const DAY: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

/// One trusted policy owner and its complete set of permitted destinations.
/// Use canonical ASCII, including lowercase mailbox local parts.
pub struct Registration<'a> {
    pub binding: Binding,
    pub policy_domain: &'a str,
    pub pins: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub daily_reports: u32,
    pub daily_bytes: u64,
}

impl Policy {
    pub const MAX: Self = Self {
        daily_reports: 10_000,
        daily_bytes: 64 * 1024 * 1024,
    };

    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if !(1..=ceiling.daily_reports).contains(&self.daily_reports)
            || !(1..=ceiling.daily_bytes).contains(&self.daily_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted domain snapshot. Missing policy must not suppress stop signals.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub disabled: bool,
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// Describe the complete proposed export. Any original header, including
/// Cookie, Set-Cookie, Authorization or proxy credentials, is forbidden.
#[derive(Clone, Copy)]
pub enum Export {
    Redacted,
    Addresses,
    Subject,
    OriginalHeaders,
    Cookies,
    AuthHeaders,
    Body,
    Attachments,
}

/// For HTTPS supply all fresh answers for this exact name and the selected
/// peer. Use TLS for the original host on port 443, with no ambient credentials.
#[derive(Clone, Copy)]
pub enum Route<'a> {
    Mailto,
    Https {
        host: &'a str,
        answers: &'a [IpAddr],
        peer: IpAddr,
    },
}

#[derive(Clone, Copy)]
pub struct Report<'a> {
    pub binding: Binding,
    /// One complete, unmodified destination from the current ruf tag.
    pub uri: &'a str,
    pub route: Route<'a>,
    pub authorization: Option<TxtAnswer<'a>>,
    /// Receiver-computed result, never an inbound Authentication-Results field.
    pub decision: Decision,
    pub export: Export,
    /// Trusted measurement of the entire encoded report, including framing.
    pub wire_bytes: u64,
}

#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub disposition: Disposition,
    pub wire_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidTarget,
    PinMismatch,
    UnsafeRoute,
    Unauthorized,
    NotFailure,
    RedactionRequired,
    InvalidSize,
    DailyLimit,
    Capacity,
}

// Security column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. Reject unclassified and cross-class grants even if the
// assignment itself carries a security label.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

// An unrelated unconfined assignment cannot widen an OU-only grant.
fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&crate::MAIL_SECURITY))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
    {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        |wanted| admin.global_any(wanted),
    )
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2
                && suffix.bytes().all(|b| b.is_ascii_lowercase())
                && !matches!(suffix, "local" | "localdomain" | "internal" | "lan" | "home"
                    | "corp" | "onion" | "arpa" | "svc" | "private" | "intranet")
        })
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        // IP literals, including alternate IPv4 spellings, cannot be DNS owners.
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
}

fn public_peer(ip: IpAddr) -> bool {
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

enum Target<'a> {
    Mailto(&'a str),
    Https(&'a str),
}

impl<'a> Target<'a> {
    // Parse the original spelling. No list padding, percent escapes, query
    // fields, size suffixes, userinfo or URL normalization before pinning.
    fn parse(uri: &'a str) -> Result<Self, Denial> {
        if uri.len() > MAX_URI_BYTES || !uri.is_ascii() {
            return Err(Denial::InvalidTarget);
        }
        if let Some(address) = uri.strip_prefix("mailto:") {
            let (local, host) = address.split_once('@').ok_or(Denial::InvalidTarget)?;
            if address.len() <= 254
                && local.len() <= 64
                && local.split('.').all(|atom| {
                    !atom.is_empty()
                        && atom.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b"_+-".contains(&b)
                        })
                })
                && valid_domain(host)
            {
                return Ok(Self::Mailto(host));
            }
        } else if let Some(rest) = uri.strip_prefix("https://") {
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let host = authority.strip_suffix(":443").unwrap_or(authority);
            if valid_domain(host)
                && (path.is_empty()
                    || path.split('/').all(|part| {
                        !matches!(part, "" | "." | "..")
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                    }))
            {
                return Ok(Self::Https(host));
            }
        }
        Err(Denial::InvalidTarget)
    }

    fn check_route(self, route: Route<'_>) -> Result<&'a str, Denial> {
        match (self, route) {
            (Self::Mailto(name), Route::Mailto) => Ok(name),
            (
                Self::Https(name),
                Route::Https {
                    host,
                    answers,
                    peer,
                },
            ) if name == host
                && (1..=MAX_ANSWERS).contains(&answers.len())
                && answers.contains(&peer)
                && answers.iter().copied().all(public_peer) =>
            {
                Ok(name)
            }
            _ => Err(Denial::UnsafeRoute),
        }
    }
}

// Same strict §7.1 TXT profile as dmarc_rua_target_guard. Compare the
// absolute owner in place, including the root dot, for either transport.
fn authorize_target(
    policy: &str,
    host: &str,
    answer: Option<TxtAnswer<'_>>,
    now: i64,
) -> Result<(), Denial> {
    if policy == host {
        return Ok(());
    }
    let answer = answer.ok_or(Denial::Unauthorized)?;
    if answer.owner.len() > 254
        || answer
            .owner
            .strip_prefix(policy)
            .and_then(|s| s.strip_prefix("._report._dmarc."))
            .and_then(|s| s.strip_suffix('.'))
            != Some(host)
        || !matches!(answer.records, ["v=DMARC1" | "v=DMARC1;"])
        || !(0..=now).contains(&answer.observed_at)
        || !(1..=0x7fff_ffff).contains(&answer.ttl_secs)
        || answer
            .observed_at
            .checked_add(i64::from(answer.ttl_secs))
            .is_none_or(|end| end <= now)
    {
        return Err(Denial::Unauthorized);
    }
    Ok(())
}

fn pin(uri: &str) -> Result<CtOutput<Sha256>, Denial> {
    let digest = CtOutput::new(Sha256::digest(uri.as_bytes()));
    if digest == CtOutput::<Sha256>::new(Default::default()) {
        return Err(Denial::InvalidTarget);
    }
    Ok(digest)
}

#[derive(Default)]
struct Usage {
    day: i64,
    reports: u32,
    bytes: u64,
}

impl Usage {
    fn charged(&self, day: i64, size: u64, limit: Policy) -> Result<Self, Denial> {
        let (reports, bytes) = if day == self.day {
            (self.reports, self.bytes)
        } else {
            (0, 0)
        };
        Ok(Self {
            day,
            reports: reports
                .checked_add(1)
                .filter(|&n| n <= limit.daily_reports)
                .ok_or(Denial::DailyLimit)?,
            bytes: bytes
                .checked_add(size)
                .filter(|&n| n <= limit.daily_bytes)
                .ok_or(Denial::DailyLimit)?,
        })
    }
}

struct Domain<'a> {
    binding: Binding,
    policy_domain: &'a str,
    pins: Vec<CtOutput<Sha256>>,
    disabled: bool,
    revoked: bool,
    held_floor: Policy,
    usage: Usage,
}

/// Fixed roster. Attempts cannot allocate new buckets, evict a stop flag,
/// or reset the daily charge by changing destination, transport or actor.
pub struct Guard<'a> {
    tenant_id: i64,
    domains: Vec<Domain<'a>>,
    ceiling: Policy,
    usage: Usage,
    last_now: i64,
}

impl<'a> Guard<'a> {
    /// The tenant ceiling also bounds each domain's live limits.
    pub fn new(
        tenant_id: i64,
        ceiling: Policy,
        roster: &[Registration<'a>],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::InvalidBinding);
        }
        if roster.len() > MAX_DOMAINS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        ceiling.validate(Policy::MAX)?;
        let mut domains: Vec<Domain<'a>> = Vec::new();
        domains
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for entry in roster {
            let binding = entry.binding;
            if binding.tenant_id != tenant_id
                || binding.domain_id <= 0
                || binding.generation == Generation(0)
                || entry.policy_domain.len() > 253 - "_dmarc.".len()
                || !valid_domain(entry.policy_domain)
                || domains.iter().any(|d| {
                    d.binding.domain_id == binding.domain_id
                        || d.policy_domain == entry.policy_domain
                })
            {
                return Err(Denial::InvalidBinding);
            }
            if !(1..=MAX_URIS).contains(&entry.pins.len()) {
                return Err(Denial::InvalidTarget);
            }
            let mut pins = Vec::new();
            pins.try_reserve(entry.pins.len())
                .map_err(|_| Denial::Capacity)?;
            for uri in entry.pins {
                Target::parse(uri)?;
                let digest = pin(uri)?;
                if pins.contains(&digest) {
                    return Err(Denial::InvalidTarget);
                }
                pins.push(digest);
            }
            domains.push(Domain {
                binding,
                policy_domain: entry.policy_domain,
                pins,
                disabled: false,
                revoked: false,
                held_floor: ceiling,
                usage: Usage::default(),
            });
        }
        Ok(Self {
            tenant_id,
            domains,
            ceiling,
            usage: Usage::default(),
            last_now: 0,
        })
    }

    /// Feed authoritative events even without a clock, policy or principal.
    /// Only the exact enrolled generation may set or see its terminal flags.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding.tenant_id != self.tenant_id
            || live.binding.domain_id <= 0
            || live.binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        let domain = self
            .domains
            .iter_mut()
            .find(|d| d.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;
        domain.disabled |= live.disabled;
        domain.revoked |= live.revoked;
        if domain.revoked {
            Err(Denial::Revoked)
        } else if domain.disabled {
            Err(Denial::Disabled)
        } else {
            Ok(())
        }
    }

    /// Use fresh sealed principals for the dispatch approval, independent of
    /// the policy generation. Charge both UTC-day budgets once, without refunds.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        report: Report<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        self.admit_with(live, report, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn admit_with(
        &mut self,
        live: Live,
        report: Report<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Admission, Denial> {
        let observed = self.observe(live);
        if report.binding != live.binding {
            return Err(Denial::InvalidBinding);
        }
        observed?;
        if now < 0 || now < self.last_now || now.checked_add(DAY).is_none() {
            return Err(Denial::InvalidClock);
        }
        authorize(self.tenant_id)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.ceiling)?;
        if report.wire_bytes == 0 {
            return Err(Denial::InvalidSize);
        }
        // Bound both operands before updating the clock or policy floor.
        if report.wire_bytes > self.ceiling.daily_bytes {
            return Err(Denial::DailyLimit);
        }
        let domain = self
            .domains
            .iter_mut()
            .find(|d| d.binding == live.binding)
            .ok_or(Denial::InvalidBinding)?;

        // A fresh, valid restriction survives a refused report and later
        // stale policy snapshots. Invalid ceilings never advance either fence.
        let floor = &mut domain.held_floor;
        floor.daily_reports = floor.daily_reports.min(policy.daily_reports);
        floor.daily_bytes = floor.daily_bytes.min(policy.daily_bytes);
        self.last_now = now;

        if !matches!(report.export, Export::Redacted) {
            return Err(Denial::RedactionRequired);
        }
        if report.decision.passed() {
            return Err(Denial::NotFailure);
        }
        let target = Target::parse(report.uri)?;
        if !domain.pins.contains(&pin(report.uri)?) {
            return Err(Denial::PinMismatch);
        }
        let host = target.check_route(report.route)?;
        authorize_target(domain.policy_domain, host, report.authorization, now)?;

        let day = now / DAY;
        let local = domain.usage.charged(day, report.wire_bytes, *floor)?;
        let total = self.usage.charged(day, report.wire_bytes, self.ceiling)?;
        domain.usage = local;
        self.usage = total;
        Ok(Admission {
            disposition: report.decision.disposition,
            wire_bytes: report.wire_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const KEY: Binding = Binding {
        tenant_id: 7,
        domain_id: 9,
        generation: Generation(3),
    };
    const SECOND: Binding = Binding {
        domain_id: 10,
        ..KEY
    };
    const LOCAL: &str = "mailto:private+case@sender.test";
    const REMOTE: &str = "mailto:private@collector.test";
    const HTTPS: &str = "https://collector.test:443/v1/private";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const LIMIT: Policy = Policy {
        daily_reports: 3,
        daily_bytes: 1000,
    };
    const LIVE: Live = Live {
        binding: KEY,
        disabled: false,
        revoked: false,
        policy: Some(LIMIT),
    };
    const REPORT: Report<'static> = Report {
        binding: KEY,
        uri: LOCAL,
        route: Route::Mailto,
        authorization: None,
        decision: Decision {
            spf_aligned: false,
            dkim_aligned: false,
            sampled: true,
            disposition: Disposition::Reject,
        },
        export: Export::Redacted,
        wire_bytes: 300,
    };
    const DNS: TxtAnswer<'static> = TxtAnswer {
        owner: "sender.test._report._dmarc.collector.test.",
        records: &["v=DMARC1;"],
        observed_at: 1,
        ttl_secs: 60,
    };
    const WEB: Report<'static> = Report {
        uri: HTTPS,
        route: Route::Https {
            host: "collector.test",
            answers: &[PUBLIC],
            peer: PUBLIC,
        },
        authorization: Some(DNS),
        ..REPORT
    };

    fn registration() -> Registration<'static> {
        Registration {
            binding: KEY,
            policy_domain: "sender.test",
            pins: &[LOCAL, REMOTE, HTTPS],
        }
    }

    fn guard() -> Result<Guard<'static>, Denial> {
        Guard::new(
            7,
            LIMIT,
            &[
                registration(),
                Registration {
                    binding: SECOND,
                    policy_domain: "other.test",
                    pins: &["mailto:r@other.test"],
                },
            ],
        )
    }

    fn admit(
        g: &mut Guard<'_>,
        live: Live,
        report: Report<'_>,
        now: i64,
    ) -> Result<Admission, Denial> {
        g.admit_with(live, report, now, |tenant| {
            assert_eq!(tenant, KEY.tenant_id);
            Ok(())
        })
    }

    #[test]
    fn binding_precedes_terminal_state_and_terminal_state_precedes_every_other_check(
    ) -> Result<(), Denial> {
        for (disabled, revoked, denial) in [
            (true, false, Denial::Disabled),
            (false, true, Denial::Revoked),
            (true, true, Denial::Revoked),
        ] {
            let mut g = guard()?;
            let stop = Live {
                disabled,
                revoked,
                policy: None,
                ..LIVE
            };
            for binding in [
                Binding {
                    tenant_id: 8,
                    ..KEY
                },
                Binding {
                    domain_id: 99,
                    ..KEY
                },
                Binding {
                    generation: Generation(0),
                    ..KEY
                },
                Binding {
                    generation: Generation(4),
                    ..KEY
                },
            ] {
                assert_eq!(
                    g.observe(Live { binding, ..stop }),
                    Err(Denial::InvalidBinding)
                );
            }
            g.observe(LIVE)?;
            assert_eq!(
                g.admit_with(stop, REPORT, -1, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(
                g.admit_with(LIVE, REPORT, i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(g.observe(LIVE), Err(denial));
            let foreign = Binding {
                generation: Generation(5),
                ..KEY
            };
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..LIVE
                }),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(
                admit(
                    &mut g,
                    LIVE,
                    Report {
                        binding: SECOND,
                        ..REPORT
                    },
                    1
                ),
                Err(Denial::InvalidBinding)
            );
            assert!(admit(
                &mut g,
                Live {
                    binding: SECOND,
                    ..LIVE
                },
                Report {
                    binding: SECOND,
                    uri: "mailto:r@other.test",
                    ..REPORT
                },
                1
            )
            .is_ok());
        }
        let mut g = guard()?;
        assert_eq!(
            g.admit_with(
                Live {
                    disabled: true,
                    ..LIVE
                },
                Report {
                    binding: SECOND,
                    ..REPORT
                },
                0,
                |_| unreachable!()
            ),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(g.observe(LIVE), Err(Denial::Disabled));
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..LIVE
            }),
            Err(Denial::Revoked)
        );
        assert_eq!(g.observe(LIVE), Err(Denial::Revoked));
        Ok(())
    }

    #[test]
    fn registration_is_bounded_and_unambiguous() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                domain_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert!(matches!(
                Guard::new(
                    7,
                    LIMIT,
                    &[Registration {
                        binding,
                        ..registration()
                    }]
                ),
                Err(Denial::InvalidBinding)
            ));
        }
        assert!(matches!(
            Guard::new(7, LIMIT, &[registration(), registration()]),
            Err(Denial::InvalidBinding)
        ));
        let many: Vec<_> = (0..=MAX_DOMAINS_PER_TENANT)
            .map(|_| registration())
            .collect();
        assert!(matches!(Guard::new(7, LIMIT, &many), Err(Denial::Capacity)));
        for pins in [&[][..], &[LOCAL, LOCAL], &[LOCAL; MAX_URIS + 1]] {
            assert!(matches!(
                Guard::new(
                    7,
                    LIMIT,
                    &[Registration {
                        pins,
                        ..registration()
                    }]
                ),
                Err(Denial::InvalidTarget)
            ));
        }
    }

    #[test]
    fn policy_clock_and_actor_failures_do_not_poison_either_fence() -> Result<(), Denial> {
        let mut g = guard()?;
        assert!(admit(&mut g, LIVE, REPORT, 2).is_ok());
        for now in [i64::MIN, -1, 1, i64::MAX - 1, i64::MAX] {
            let tight = Policy {
                daily_reports: 1,
                daily_bytes: 1,
            };
            assert_eq!(
                admit(
                    &mut g,
                    Live {
                        policy: Some(tight),
                        ..LIVE
                    },
                    REPORT,
                    now
                ),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            None,
            Some(Policy {
                daily_reports: 0,
                daily_bytes: 1,
            }),
            Some(Policy {
                daily_reports: 1,
                daily_bytes: 0,
            }),
            Some(Policy {
                daily_reports: LIMIT.daily_reports + 1,
                daily_bytes: 1,
            }),
            Some(Policy {
                daily_reports: 1,
                daily_bytes: LIMIT.daily_bytes + 1,
            }),
        ] {
            assert_eq!(
                admit(&mut g, Live { policy, ..LIVE }, REPORT, DAY),
                Err(Denial::InvalidPolicy)
            );
        }
        for ceiling in [
            Policy {
                daily_reports: Policy::MAX.daily_reports + 1,
                ..LIMIT
            },
            Policy {
                daily_bytes: Policy::MAX.daily_bytes + 1,
                ..LIMIT
            },
        ] {
            assert!(matches!(
                Guard::new(7, ceiling, &[registration()]),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert_eq!(
            g.admit_with(LIVE, REPORT, DAY, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.last_now, 2);
        assert!(admit(&mut g, LIVE, REPORT, 2).is_ok());
        Ok(())
    }

    #[test]
    fn only_failure_metadata_can_cross_the_boundary() -> Result<(), Denial> {
        let mut g = guard()?;
        for export in [
            Export::Addresses,
            Export::Subject,
            Export::OriginalHeaders,
            Export::Cookies,
            Export::AuthHeaders,
            Export::Body,
            Export::Attachments,
        ] {
            let result = admit(&mut g, LIVE, Report { export, ..WEB }, 1);
            assert_eq!(format!("{result:?}"), "Err(RedactionRequired)");
        }
        for decision in [
            Decision {
                spf_aligned: true,
                ..REPORT.decision
            },
            Decision {
                dkim_aligned: true,
                ..REPORT.decision
            },
        ] {
            assert_eq!(
                admit(&mut g, LIVE, Report { decision, ..REPORT }, 1),
                Err(Denial::NotFailure)
            );
        }
        assert_eq!(g.usage.reports, 0);
        for report in [REPORT, WEB] {
            let result = admit(&mut g, LIVE, report, 1);
            assert_eq!(
                format!("{result:?}"),
                "Ok(Admission { disposition: Reject, wire_bytes: 300 })"
            );
        }
        Ok(())
    }

    #[test]
    fn exact_pin_and_live_absolute_authorization_are_both_required() -> Result<(), Denial> {
        let mut g = guard()?;
        for uri in [
            "mailto:other@sender.test",
            "https://collector.test:443/v1/Private",
            "https://collector.test/v1/private",
            "mailto:private@sub.sender.test",
        ] {
            let denied = admit(&mut g, LIVE, Report { uri, ..WEB }, 1);
            assert_eq!(format!("{denied:?}"), "Err(PinMismatch)");
        }
        let mail = Report {
            uri: REMOTE,
            authorization: Some(DNS),
            ..REPORT
        };
        for report in [mail, WEB] {
            for authorization in [
                None,
                Some(TxtAnswer {
                    owner: "sender.test._report._dmarc.collector.test",
                    ..DNS
                }),
                Some(TxtAnswer {
                    owner: "other.test._report._dmarc.collector.test.",
                    ..DNS
                }),
                Some(TxtAnswer {
                    owner: "sender.test._report._dmarc.sub.collector.test.",
                    ..DNS
                }),
                Some(TxtAnswer {
                    records: &["v=DMARC1", "v=DMARC1"],
                    ..DNS
                }),
                Some(TxtAnswer {
                    records: &["v=DMARC1;ruf=mailto:override@collector.test"],
                    ..DNS
                }),
                Some(TxtAnswer {
                    observed_at: -1,
                    ..DNS
                }),
                Some(TxtAnswer {
                    observed_at: 61,
                    ..DNS
                }),
                Some(TxtAnswer { ttl_secs: 0, ..DNS }),
                Some(TxtAnswer {
                    ttl_secs: u32::MAX,
                    ..DNS
                }),
            ] {
                assert_eq!(
                    admit(
                        &mut g,
                        LIVE,
                        Report {
                            authorization,
                            ..report
                        },
                        60
                    ),
                    Err(Denial::Unauthorized)
                );
            }
            assert!(admit(&mut g, LIVE, report, 60).is_ok());
        }
        assert_eq!(admit(&mut g, LIVE, WEB, 61), Err(Denial::Unauthorized));
        assert!(admit(&mut g, LIVE, REPORT, 61).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_targets_before_pinning() {
        for uri in [
            "",
            "mailto://a@sender.test",
            "mailto:a@sender.test,b@sender.test",
            "mailto:Upper@sender.test",
            "mailto:a..b@sender.test",
            "mailto:a%0d%0a@sender.test",
            "mailto:x@sender.test?bcc=y",
            "mailto:x@sender.test!1",
            "mailto:a@sender.test.",
            "mailto:x@localhost",
            "https://metadata.google.internal/",
            "http://sender.test",
            "https://collector.test:80",
            "https://x@collector.test/",
            "https://collector.test/%2e",
            "https://collector.test/../x",
            "https://collector.test//x",
            "https://collector.test\\@other.test",
            "https://collector.test/x?q",
            "https://collector.test/#y",
            "https://169.254.169.254",
            "https://[::1]",
            "https://8.8.8.8",
            "https://0x7f.1",
            "https://0177.0.0.1",
            "https://2130706433",
            "https://127.1",
            &format!("https://sender.test/{}", "a".repeat(MAX_URI_BYTES)),
            &format!("mailto:{}@sender.test", "a".repeat(65)),
        ] {
            assert!(matches!(
                Guard::new(
                    7,
                    LIMIT,
                    &[Registration {
                        pins: &[uri],
                        ..registration()
                    }]
                ),
                Err(Denial::InvalidTarget)
            ));
        }
        for bad in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{200b}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            for uri in [
                format!("{HTTPS}{bad}"),
                format!("mailto:a{bad}b@sender.test"),
            ] {
                assert!(Target::parse(&uri).is_err());
            }
        }
    }

    #[test]
    fn https_requires_a_public_pinned_peer_and_complete_safe_answer() -> Result<(), Denial> {
        let mut g = guard()?;
        for blocked in [
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "192.168.0.1",
            "::1",
            "::ffff:8.8.8.8",
            "fc00::1",
            "fe80::1",
            "2002::1",
        ] {
            let answers = [PUBLIC, blocked.parse().map_err(|_| Denial::InvalidTarget)?];
            let route = Route::Https {
                host: "collector.test",
                answers: &answers,
                peer: PUBLIC,
            };
            assert_eq!(
                admit(&mut g, LIVE, Report { route, ..WEB }, 1),
                Err(Denial::UnsafeRoute)
            );
        }
        for route in [
            Route::Mailto,
            Route::Https {
                host: "other.test",
                answers: &[PUBLIC],
                peer: PUBLIC,
            },
            Route::Https {
                host: "collector.test",
                answers: &[],
                peer: PUBLIC,
            },
            Route::Https {
                host: "collector.test",
                answers: &[PUBLIC; MAX_ANSWERS + 1],
                peer: PUBLIC,
            },
            Route::Https {
                host: "collector.test",
                answers: &[PUBLIC],
                peer: IpAddr::from([1, 1, 1, 1]),
            },
        ] {
            assert_eq!(
                admit(&mut g, LIVE, Report { route, ..WEB }, 1),
                Err(Denial::UnsafeRoute)
            );
        }
        assert_eq!(g.usage.bytes, 0);
        Ok(())
    }

    #[test]
    fn daily_charges_are_atomic_across_domains_and_reset_at_utc_midnight() -> Result<(), Denial> {
        let mut g = guard()?;
        let second = Live {
            binding: SECOND,
            ..LIVE
        };
        let other = Report {
            binding: SECOND,
            uri: "mailto:r@other.test",
            ..REPORT
        };
        assert_eq!(
            admit(
                &mut g,
                LIVE,
                Report {
                    wire_bytes: 0,
                    ..REPORT
                },
                0
            ),
            Err(Denial::InvalidSize)
        );
        assert!(admit(&mut g, LIVE, REPORT, 0).is_ok());
        assert!(admit(&mut g, LIVE, WEB, 1).is_ok());
        for wire_bytes in [401, u64::MAX] {
            assert_eq!(
                admit(
                    &mut g,
                    second,
                    Report {
                        wire_bytes,
                        ..other
                    },
                    2
                ),
                Err(Denial::DailyLimit)
            );
        }
        assert!(admit(
            &mut g,
            second,
            Report {
                wire_bytes: 400,
                ..other
            },
            DAY - 1
        )
        .is_ok());
        assert_eq!((g.usage.reports, g.usage.bytes), (3, 1000));
        assert!(admit(&mut g, LIVE, REPORT, DAY).is_ok());
        assert_eq!(
            admit(&mut g, second, other, DAY - 1),
            Err(Denial::InvalidClock)
        );
        assert!(admit(&mut g, second, other, DAY).is_ok());
        assert!(admit(&mut g, second, other, DAY).is_ok());
        assert_eq!(
            admit(
                &mut g,
                LIVE,
                Report {
                    wire_bytes: 1,
                    ..REPORT
                },
                DAY
            ),
            Err(Denial::DailyLimit)
        );
        assert_eq!((g.usage.reports, g.usage.bytes), (3, 900));
        Ok(())
    }

    #[test]
    fn valid_tightening_survives_denial_stale_policy_and_rollover() -> Result<(), Denial> {
        let mut g = guard()?;
        let strict = Live {
            policy: Some(Policy {
                daily_reports: 1,
                daily_bytes: 300,
            }),
            ..LIVE
        };
        let big = Report {
            wire_bytes: 301,
            ..REPORT
        };
        assert_eq!(admit(&mut g, strict, big, 0), Err(Denial::DailyLimit));
        assert!(admit(&mut g, LIVE, REPORT, 0).is_ok());
        assert_eq!(admit(&mut g, LIVE, REPORT, 0), Err(Denial::DailyLimit));
        assert_eq!(admit(&mut g, LIVE, big, DAY), Err(Denial::DailyLimit));
        assert!(admit(&mut g, LIVE, REPORT, DAY).is_ok());
        Ok(())
    }

    #[test]
    fn exact_security_class_and_unconfined_grant_are_mandatory() {
        let security = BTreeSet::from(["security".to_owned()]);
        let grants = BTreeSet::from(["mail.security".to_owned()]);
        let check = |scope, roles, unconfined, classes, permissions, global| {
            require_security(
                7,
                scope,
                roles,
                unconfined,
                classes,
                permissions,
                |wanted| {
                    assert_eq!(wanted, ["mail.security"]);
                    global
                },
            )
        };
        let ok = Some(&security);
        assert!(check(Some(7), 1, true, ok, &grants, false).is_ok());
        assert!(check(None, 2, true, ok, &grants, true).is_ok());
        for denied in [
            check(Some(8), 1, true, ok, &grants, true),
            check(Some(7), 2, true, ok, &grants, false),
            check(Some(7), 1, false, ok, &grants, true),
            check(None, 1, true, None, &grants, true),
            check(
                None,
                1,
                true,
                Some(&BTreeSet::from(["security".into(), "audit".into()])),
                &grants,
                true,
            ),
            check(
                None,
                1,
                true,
                ok,
                &BTreeSet::from(["mail.security.extra".into()]),
                true,
            ),
            check(
                None,
                1,
                true,
                ok,
                &BTreeSet::from(["mail.security".into(), "users.create".into()]),
                true,
            ),
            check(
                None,
                1,
                true,
                ok,
                &BTreeSet::from(["mail.security".into(), "users.impersonate".into()]),
                true,
            ),
        ] {
            assert_eq!(denied, Err(Denial::Forbidden));
        }
    }
}
